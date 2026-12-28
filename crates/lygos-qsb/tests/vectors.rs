//! Byte-exact agreement with the vectors of `tests/vectors/pqsb-v1/gen/gen_vectors.py`: derivation spec v1 from an
//! independent Python implementation, and the locks, scriptSigs and witnesses from Espresso's own code (944bc93).
//! A change here is a change to every vault already funded: regenerate only with a new derivation version.

use std::str::FromStr;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::kind::{test_lengths, Family, Layout, LockKind, VaultLock};
use lygos_qsb::legacy::{LegacyChoice, LegacyLock};
use lygos_qsb::pins::PinsLock;
use lygos_qsb::spend::{Funding, SearchSeed, SpendTemplate};
use lygos_qsb::{gate, reference, Network};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/pqsb-v1/vectors.json")).unwrap()
}

fn layout(id: &str) -> Layout {
    match id {
        "legacy-test" => Layout::Legacy(test_lengths::legacy()),
        "pins-test" => Layout::Pins(test_lengths::pins()),
        _ => LockKind::from_id(id).unwrap().layout(),
    }
}

fn hex32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn derive_case(c: &Value) -> (VaultKey, VaultLock) {
    let seed = hex::decode(c["seed"].as_str().unwrap()).unwrap();
    let network = Network::from_label(c["network"].as_str().unwrap()).unwrap();
    let id = c["layout"].as_str().unwrap();
    let layout = layout(id);
    let index = u32::try_from(c["index"].as_u64().unwrap()).unwrap();
    let s21 = derive::slip21_key(&seed);
    assert_eq!(hex::encode(*s21), c["slip21_key"].as_str().unwrap());
    assert_eq!(
        derive::fixtures::vault_label(network, &layout, index).unwrap(),
        c["label"].as_str().unwrap()
    );
    let vk = derive::fixtures::vault_key(&s21, network, &layout, index).unwrap();
    assert_eq!(hex::encode(vk.0), c["vault_key"].as_str().unwrap());
    let hexes = |v: &[lygos_qsb::u256::U256]| {
        v.iter()
            .map(|s| hex::encode(s.to_be_bytes()))
            .collect::<Vec<_>>()
    };
    let want_scalars: Vec<Vec<String>> = serde_json::from_value(c["scalars"].clone()).unwrap();
    let want_list: Vec<String> = serde_json::from_value(c["list"].clone()).unwrap();
    let lock = match layout {
        Layout::Legacy(l) => {
            let s = derive::fixtures::legacy(&vk, &l).unwrap();
            let got: Vec<Vec<String>> = s.scalars.iter().map(|v| hexes(v)).collect();
            assert_eq!(got, want_scalars);
            assert_eq!(
                s.list.iter().map(hex::encode).collect::<Vec<_>>(),
                want_list
            );
            assert_eq!(hex::encode(s.key.to_be_bytes()), c["key"].as_str().unwrap());
            VaultLock::Legacy(Box::new(LegacyLock::new(l, s).unwrap()))
        }
        Layout::Pins(l) => {
            let s = derive::fixtures::pins(&vk, &l).unwrap();
            assert_eq!(vec![hexes(&s.scalars)], want_scalars);
            assert!(want_list.is_empty());
            assert_eq!(hex::encode(s.key.to_be_bytes()), c["key"].as_str().unwrap());
            VaultLock::Pins(Box::new(PinsLock::new(l, s).unwrap()))
        }
    };
    // A real kind's vector through the production path: (SLIP-21 key, network, kind, index) and nothing else.
    if let Ok(kind) = LockKind::from_id(id) {
        assert_eq!(
            derive::vault_label(network, kind, index).unwrap(),
            c["label"].as_str().unwrap()
        );
        assert_eq!(
            derive::vault_key(&s21, network, kind, index).unwrap().0,
            vk.0
        );
        let restored = VaultLock::derive(&s21, network, kind, index).unwrap();
        assert_eq!(restored.script_hash(), lock.script_hash());
        assert_eq!(restored.script_pubkey(), lock.script_pubkey());
    }
    (vk, lock)
}

#[test]
fn derivation_and_locks_match_the_independent_vectors() {
    let v = vectors();
    assert_eq!(v["espresso_revision"], "944bc93");
    assert_eq!(v["derivation_version"], 1);
    let cases = v["derivation"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let (_, lock) = derive_case(c);
        let (script, spk, hash) = match &lock {
            VaultLock::Legacy(l) => (
                l.public().script.clone(),
                l.public().script.clone(),
                l.public().script_hash(),
            ),
            VaultLock::Pins(p) => (
                p.public().script.clone(),
                p.public().script_pubkey(),
                p.public().script_hash(),
            ),
        };
        assert_eq!(
            hex::encode(&script),
            c["script"].as_str().unwrap(),
            "{}",
            c["label"]
        );
        assert_eq!(hex::encode(&spk), c["script_pubkey"].as_str().unwrap());
        assert_eq!(hash, c["script_hash"].as_str().unwrap());
    }
}

#[test]
fn spends_match_espresso_byte_for_byte() {
    let v = vectors();
    let cases = v["derivation"].as_array().unwrap();
    let spends = v["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 4);
    for s in spends {
        let c = &cases[usize::try_from(s["case"].as_u64().unwrap()).unwrap()];
        let (_, lock) = derive_case(c);
        let funding = OutPoint {
            txid: Txid::from_str(s["funding_txid"].as_str().unwrap()).unwrap(),
            vout: u32::try_from(s["funding_vout"].as_u64().unwrap()).unwrap(),
        };
        let amount = s["amount"].as_u64().unwrap();
        let outputs: Vec<TxOut> = s["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| TxOut {
                value: Amount::from_sat(o[0].as_u64().unwrap()),
                script_pubkey: ScriptBuf::from_bytes(hex::decode(o[1].as_str().unwrap()).unwrap()),
            })
            .collect();
        let seed = hex32(&s["job_seed"]);
        let want_k = s["k"].as_u64().unwrap();
        let want_tx: Transaction =
            deserialize(&hex::decode(s["tx"].as_str().unwrap()).unwrap()).unwrap();
        let funding_of = |spk: Vec<u8>| {
            Funding::unverified(
                funding,
                TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: ScriptBuf::from_bytes(spk),
                },
            )
        };
        let signed = match &lock {
            VaultLock::Legacy(l) => {
                let tpl = SpendTemplate::new(Family::Legacy, funding, amount, outputs).unwrap();
                let found = reference::legacy(l, &tpl, &SearchSeed::saved(seed), 0, 10_000)
                    .unwrap()
                    .unwrap();
                assert_eq!(found.k, want_k);
                let want = LegacyChoice {
                    pick: serde_json::from_value(s["pick"].clone()).unwrap(),
                    subs: serde_json::from_value(s["subs"].clone()).unwrap(),
                };
                assert_eq!(found.choice, want);
                let fu = funding_of(l.public().script.clone());
                let signed = l.assemble(&found.tx, &fu, &found.choice).unwrap();
                gate::verify_legacy(l.public(), &fu, &signed).unwrap();
                // The fee bound holds for every frozen spend (the first is 1,806 bytes).
                let scripts: Vec<&[u8]> = tpl
                    .outputs
                    .iter()
                    .map(|o| o.script_pubkey.as_bytes())
                    .collect();
                assert!(signed.vsize() as u64 <= l.public().spend_size(&scripts));
                signed
            }
            VaultLock::Pins(p) => {
                let tpl = SpendTemplate::new(Family::Pins, funding, amount, outputs).unwrap();
                let found = reference::pins(p, &tpl, &SearchSeed::saved(seed), 0, 1_000_000)
                    .unwrap()
                    .unwrap();
                assert_eq!(found.k, want_k);
                let want: Vec<(usize, i8)> = serde_json::from_value(s["sol"].clone()).unwrap();
                assert_eq!(found.sol, want);
                let fu = funding_of(p.public().script_pubkey());
                let signed = p.assemble(&found.tx, &fu, &found.sol).unwrap();
                gate::verify_pins(p.public(), &fu, &signed).unwrap();
                let scripts: Vec<&[u8]> = tpl
                    .outputs
                    .iter()
                    .map(|o| o.script_pubkey.as_bytes())
                    .collect();
                assert!(signed.vsize() as u64 <= p.public().spend_vsize(&scripts));
                signed
            }
        };
        assert_eq!(hex::encode(serialize(&signed)), s["tx"].as_str().unwrap());
        assert_eq!(
            signed.compute_txid().to_string(),
            s["txid"].as_str().unwrap()
        );
        assert_eq!(signed, want_tx);
    }
}

#[test]
fn the_specs_parts_match_the_independent_edge_cases() {
    let v = vectors();
    let e = &v["edges"];
    let key = VaultKey(hex32(&e["key"]));
    let u = |x: &Value| lygos_qsb::u256::U256::from_be_bytes(&hex32(x));
    // The signature-encoding predicate, every condition, including the length byte 18 that plain DER would want.
    for c in e["predicate"].as_array().unwrap() {
        let bytes = hex::decode(c["c"].as_str().unwrap()).unwrap();
        assert_eq!(
            lygos_qsb::script::is_strict_der(&bytes),
            c["reads_as_signature"].as_bool().unwrap(),
            "{}",
            c["why"]
        );
    }
    // Openings: DER with the fixed r and the type byte, padding where the first byte is 0x80 or more.
    for o in e["openings"].as_array().unwrap() {
        assert_eq!(
            hex::encode(derive::opening(&u(&o["s"]))),
            o["sigma"].as_str().unwrap()
        );
    }
    // below(m): the value and the blocks used, rejections included.
    for b in e["below"].as_array().unwrap() {
        let (got, used) =
            derive::fixtures::below(&key, b["purpose"].as_str().unwrap(), &u(&b["m"])).unwrap();
        assert_eq!(got, u(&b["value"]), "{}", b["purpose"]);
        assert_eq!(
            u64::from(used),
            b["blocks"].as_u64().unwrap(),
            "{}",
            b["purpose"]
        );
    }
    for sh in e["shuffle"].as_array().unwrap() {
        let count = usize::try_from(sh["count"].as_u64().unwrap()).unwrap();
        let want: Vec<usize> = serde_json::from_value(sh["cells"].clone()).unwrap();
        assert_eq!(
            derive::fixtures::shuffle(&key, sh["purpose"].as_str().unwrap(), count).unwrap(),
            want
        );
    }
    // The stream's last block, and nothing after it.
    let end = &e["stream_end"];
    let j = u32::try_from(end["j"].as_u64().unwrap()).unwrap();
    let (block, more) =
        derive::fixtures::block_at(&key, end["purpose"].as_str().unwrap(), j).unwrap();
    assert_eq!(hex::encode(block), end["block"].as_str().unwrap());
    assert!(!more, "a block after 2^32 - 1");
    // A commitment already seen is refused and drawn again.
    let seen_case = &e["seen"];
    let mut seen = std::collections::HashSet::new();
    let prefix = seen_case["prefix"].as_str().unwrap();
    let d_max = u8::try_from(seen_case["d_max"].as_u64().unwrap()).unwrap();
    let count = usize::try_from(seen_case["count"].as_u64().unwrap()).unwrap();
    for part in ["first", "second"] {
        let got = derive::fixtures::pins_vector(&key, prefix, d_max, count, &mut seen).unwrap();
        let want: Vec<lygos_qsb::u256::U256> =
            seen_case[part].as_array().unwrap().iter().map(u).collect();
        assert_eq!(got, want, "{part}");
    }
}

/// mpins-80-dev has no independent vector: Espresso publishes no multi-pins code, so its production lock is pinned to
/// what this implementation derived when the kind was added (b3f589853). A change to its script or derivation that
/// keeps every length (which the size tests would miss) breaks here before a restored wallet misses a funded address.
/// The seed is the pins-80 testnet4 case's; the network and index are the kind's own.
#[test]
fn the_multi_pins_production_lock_is_pinned() {
    let v = vectors();
    let c = &v["derivation"][1];
    assert_eq!(c["layout"], "pins-80");
    let seed = hex::decode(c["seed"].as_str().unwrap()).unwrap();
    let s21 = derive::slip21_key(&seed);
    let (network, kind, index) = (Network::Mainnet, LockKind::Mpins80Dev, 1);
    assert_eq!(
        derive::vault_label(network, kind, index).unwrap(),
        "pqsb/mainnet/mpins-dev/80/v1/vault/1"
    );
    assert_eq!(
        hex::encode(derive::vault_key(&s21, network, kind, index).unwrap().0),
        "8cbeb2addbf57f8460143af4a6a8786bd739966af35a6cb76d9f924b34c10607"
    );
    let lock = VaultLock::derive(&s21, network, kind, index).unwrap();
    assert_eq!(
        hex::encode(lock.script_pubkey()),
        "002035ebd0eb5fce1d7c0750b5af0942053dfdaebc22cc2acea7ad2531e91c837c85"
    );
    assert_eq!(
        lock.script_hash(),
        "1499babb484359bf476ee28b85a9ffcf15ab4ccb1b25cd8487ce43b404ed5ee4"
    );
}
