//! Tags over groups (`tags-80`, dev only): byte-for-byte agreement with Espresso's `qsb2/p2wsh_tags.py` (PR #36,
//! 7f04250) through `tests/vectors/tags113`, the 21 draws its Lean file checks, whole spends at test lengths through
//! the gate and Core's own check, the red tests, and the pool rule against Script: every pair of an order of a spend's
//! openings and an aim of its tags, run through both interpreters, accepted exactly when the model counts it.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    reason = "test data cut to size: pool depths and script numbers under 256"
)]

use std::str::FromStr;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{hash160, ripemd160, sha256, Hash};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::interp::{verify_input, Flags};
use lygos_qsb::kind::{test_lengths, Family, Layout, LockKind, PinRule, VaultLock};
use lygos_qsb::pins::{PinsLock, MAX_STANDARD_P2WSH_ITEM, MAX_STANDARD_P2WSH_ITEMS};
use lygos_qsb::script::{count_ops, decode_num, encode_num};
use lygos_qsb::spend::{nonce_at, Funding, SearchSeed, SpendTemplate};
use lygos_qsb::tags::{self, H, N};
use lygos_qsb::tx::p2wsh_script_pubkey;
use lygos_qsb::{gate, predicate, reference, Network};
use serde_json::Value;

const SEED: [u8; 32] = [0x6b; 32];

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/tags113/vectors.json")).unwrap()
}

fn list(v: &Value) -> Vec<usize> {
    serde_json::from_value(v.clone()).unwrap()
}

fn funding() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([0x12; 32]),
        vout: 1,
    }
}

fn fund(spk: &[u8]) -> Funding {
    Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
        },
    )
}

fn template() -> SpendTemplate {
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    SpendTemplate::new(Family::Pins, funding(), 100_000, vec![out]).unwrap()
}

fn core(tx: &Transaction, spk: &[u8], amount: u64) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    }
    .consensus_bits();
    bitcoinconsensus::verify_with_flags(spk, amount, &serialize(tx), None, 0, flags).is_ok()
}

fn lock(fill: u8) -> PinsLock {
    let layout = test_lengths::tags();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// The witness slot of position i's group (the signature, then the three tags, then position 7's group first) and
/// its number, last in the group.
fn group_at(i: usize) -> usize {
    1 + tags::GROUPS + 5 * (H - 1 - i)
}

fn number_at(i: usize) -> usize {
    group_at(i) + 4
}

fn opening_at(i: usize) -> usize {
    group_at(i) + 2
}

fn with_witness(tx: &Transaction, w: &[Vec<u8>]) -> Transaction {
    let mut t = tx.clone();
    t.input[0].witness = Witness::from_slice(w);
    t
}

fn items(tx: &Transaction) -> Vec<Vec<u8>> {
    tx.input[0].witness.iter().map(<[u8]>::to_vec).collect()
}

#[test]
fn tags_80_has_espressos_sizes() {
    let VaultLock::Pins(lock) =
        VaultLock::derive(&[1; 32], Network::Mainnet, LockKind::Tags80, 0).unwrap()
    else {
        panic!("a pins family lock")
    };
    let p = lock.public();
    assert_eq!(p.layout.rule, PinRule::Tags);
    assert_eq!((p.layout.n, p.layout.d.len(), p.layout.pins), (113, 8, 3));
    assert_eq!(p.layout.d, [56, 59, 59, 59, 59, 59, 59, 59]);
    // docs/tags.md, level 80: 2,686 bytes, 201 operations, cap 1.
    assert_eq!(p.script.len(), 2_686);
    assert!(p.script.len() <= lygos_qsb::pins::MAX_STANDARD_P2WSH_SCRIPT);
    assert_eq!(count_ops(&p.script).unwrap(), 201);
    assert_eq!(p.cutoff(), 1);
    assert_eq!(p.codes.len(), 9);
    assert_eq!(p.layout.tags_below(), 3);
    assert!((0..H).all(|i| p.layout.pin_of(i).is_none()));
    // 44 items under the script: the ordinary signature, the three tags, 5 a position.
    assert_eq!(group_at(0) + 5, 44);
    const { assert!(44 <= MAX_STANDARD_P2WSH_ITEMS) };
    // Espresso's spend_vsize gives 1,180 vB with one P2WPKH output; the OP_RETURN nonce output adds 43.
    let p2wpkh = [0u8; 22];
    assert_eq!(p.spend_vsize(&[&p2wpkh]), 1_223);
    assert_eq!(
        LockKind::Tags80.spend_vsize_bound(&[&p2wpkh]).unwrap(),
        1_223
    );
    assert_eq!(
        derive::vault_label(Network::Mainnet, LockKind::Tags80, 0).unwrap(),
        "pqsb/mainnet/tags/80/v1/vault/0"
    );
    assert_eq!(LockKind::from_id("tags-80").unwrap(), LockKind::Tags80);
}

/// The fixed depths in script order (group A's three numbers and its tag, positions 0 and 1's openings, group B's two
/// numbers and tag, position 2's opening, group C's, positions 3 to 6's openings, position 7's number and opening),
/// each with its margin over the pool (`tags::FixedDepth`): every roll keeps a margin of 0 or more, so no fixed roll
/// takes a commitment even if every variable roll before it left the pool. One pick does not: position 0's opening
/// (depth 115, margin -1) copies the deepest commitment when both group A's tag roll and position 0's own roll left
/// the pool. A pick removes nothing, so those two extra commitments still sit on top after the `OP_2DROP`s and the
/// first distance block refuses them (a 20-byte commitment as its signature, then as its key B), as for any roll out
/// of the pool. Not proved upstream; `a_roll_past_the_pool_fails_whatever_it_finds` tests the single rolls.
#[test]
fn the_fixed_depths_and_their_margins() {
    let coms = vec![[7u8; 20]; N];
    let (_, fixed) = tags::script_of(&coms, &[2; 33], &[56, 59, 59, 59, 59, 59, 59, 59]).unwrap();
    let depths: Vec<i64> = fixed.iter().map(|f| f.depth).collect();
    let margins: Vec<i64> = fixed.iter().map(|f| f.margin).collect();
    assert_eq!(
        depths,
        [
            143, 119, 115, 155, 115, 117, 134, 120, 149, 120, 127, 123, 145, 123, 125, 127, 129,
            131, 132
        ]
    );
    assert_eq!(
        margins,
        [30, 5, 0, 38, -1, 2, 20, 5, 32, 4, 12, 7, 27, 6, 9, 12, 15, 18, 18]
    );
    let picks = [4usize, 5, 9, 13, 14, 15, 16, 18];
    assert!(margins
        .iter()
        .enumerate()
        .all(|(i, m)| *m >= 0 || picks.contains(&i)));
    assert_eq!(margins.iter().filter(|m| **m < 0).count(), 1);
}

#[test]
fn scripts_match_espressos_bytes() {
    let v = vectors();
    assert_eq!(v["espresso_revision"], "7f04250");
    assert_eq!(
        (v["schedule"].as_str(), v["joins"].as_str()),
        (Some(tags::SCHEDULE), Some(tags::JOINS))
    );
    let s = &v["scripts"];
    let coms: Vec<[u8; 20]> = s["coms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            hex::decode(c.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();
    let pubkey: [u8; 33] = hex::decode(s["pubkey"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let (level_80, _) = tags::script_of(&coms, &pubkey, &[56, 59, 59, 59, 59, 59, 59, 59]).unwrap();
    assert_eq!(hex::encode(&level_80), s["level_80"].as_str().unwrap());
    let (test, _) = tags::script_of(&coms, &pubkey, &[59; 8]).unwrap();
    assert_eq!(hex::encode(&test), s["test"].as_str().unwrap());
    let selection = tags::selection_script(&coms).unwrap();
    assert_eq!(hex::encode(&selection), s["selection"].as_str().unwrap());
}

fn derive_case(c: &Value) -> PinsLock {
    let seed = hex::decode(c["seed"].as_str().unwrap()).unwrap();
    let network = Network::from_label(c["network"].as_str().unwrap()).unwrap();
    let id = c["layout"].as_str().unwrap();
    let layout = match id {
        "tags-test" => test_lengths::tags(),
        _ => match LockKind::from_id(id).unwrap().layout() {
            Layout::Pins(l) => l,
            Layout::Legacy(_) => panic!("a pins layout"),
        },
    };
    let index = u32::try_from(c["index"].as_u64().unwrap()).unwrap();
    let s21 = derive::slip21_key(&seed);
    assert_eq!(hex::encode(*s21), c["slip21_key"].as_str().unwrap());
    let pins_layout = Layout::Pins(layout.clone());
    assert_eq!(
        derive::fixtures::vault_label(network, &pins_layout, index).unwrap(),
        c["label"].as_str().unwrap()
    );
    let vk = derive::fixtures::vault_key(&s21, network, &pins_layout, index).unwrap();
    assert_eq!(hex::encode(vk.0), c["vault_key"].as_str().unwrap());
    let s = derive::fixtures::pins(&vk, &layout).unwrap();
    let got: Vec<String> = s
        .scalars
        .iter()
        .map(|x| hex::encode(x.to_be_bytes()))
        .collect();
    let want: Vec<String> = serde_json::from_value(c["scalars"].clone()).unwrap();
    assert_eq!(got, want);
    assert_eq!(hex::encode(s.key.to_be_bytes()), c["key"].as_str().unwrap());
    let lock = PinsLock::new(layout, s).unwrap();
    if let Ok(kind) = LockKind::from_id(id) {
        let restored = VaultLock::derive(&s21, network, kind, index).unwrap();
        assert_eq!(restored.script_pubkey(), lock.public().script_pubkey());
    }
    lock
}

#[test]
fn derivation_and_locks_match_espresso() {
    let v = vectors();
    let cases = v["derivation"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let lock = derive_case(c);
        let p = lock.public();
        assert_eq!(
            hex::encode(&p.script),
            c["script"].as_str().unwrap(),
            "{}",
            c["label"]
        );
        assert_eq!(
            hex::encode(p.script_pubkey()),
            c["script_pubkey"].as_str().unwrap()
        );
        assert_eq!(p.script_hash(), c["script_hash"].as_str().unwrap());
    }
}

#[test]
fn spends_match_espresso_byte_for_byte() {
    let v = vectors();
    let cases = v["derivation"].as_array().unwrap();
    let spends = v["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 2);
    for s in spends {
        let lock = derive_case(&cases[usize::try_from(s["case"].as_u64().unwrap()).unwrap()]);
        let outpoint = OutPoint {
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
        let seed: [u8; 32] = hex::decode(s["job_seed"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let tpl = SpendTemplate::new(Family::Pins, outpoint, amount, outputs).unwrap();
        let found = reference::pins(&lock, &tpl, &SearchSeed::saved(seed), 0, 100_000)
            .unwrap()
            .unwrap();
        assert_eq!(found.k, s["k"].as_u64().unwrap());
        let want: Vec<(usize, i8)> = serde_json::from_value(s["sol"].clone()).unwrap();
        assert_eq!(found.sol, want);
        let entries: Vec<usize> = found.sol.iter().map(|x| x.0).collect();
        let (w, tg) = tags::picks(N, &entries).unwrap();
        assert_eq!((w, tg), (list(&s["w"]), list(&s["tags"])));
        assert_eq!(
            tags::arrangements(N, &entries, &list(&s["tags"]), 1),
            s["arrangements"].as_u64().unwrap()
        );
        let f = Funding::unverified(
            outpoint,
            TxOut {
                value: Amount::from_sat(amount),
                script_pubkey: ScriptBuf::from_bytes(lock.public().script_pubkey()),
            },
        );
        let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
        gate::verify_pins(lock.public(), &f, &signed).unwrap();
        let want_tx: Transaction =
            deserialize(&hex::decode(s["tx"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(hex::encode(serialize(&signed)), s["tx"].as_str().unwrap());
        assert_eq!(
            signed.compute_txid().to_string(),
            s["txid"].as_str().unwrap()
        );
        assert_eq!(signed, want_tx);
    }
}

/// A release's identity includes its disclosure: Espresso's two signed level-80 spends disclose exactly their own
/// selection (the numbers, the entries and the version 1 tags), and the same unsigned body under another selection
/// that leaves one arrangement (Lean's `tagExample`) is a different disclosure. A witness whose position numbers are
/// another selection's is read as that selection, never as the recipe's.
#[test]
fn a_spend_discloses_its_own_selection_and_no_other() {
    let v = vectors();
    let cases = v["derivation"].as_array().unwrap();
    let lean = [58, 18, 112, 82, 90, 91, 73, 39];
    for s in v["spends"].as_array().unwrap() {
        let lock = derive_case(&cases[usize::try_from(s["case"].as_u64().unwrap()).unwrap()]);
        // What a witness discloses depends on the pool and the groups, not on T's lengths: the same at test lengths
        // as at level 80.
        let layout = lock.public().layout.clone();
        assert_eq!(layout.n, N);
        assert!(gate::recipe_disclosure(&layout, &lean).is_ok());
        let signed: Transaction =
            deserialize(&hex::decode(s["tx"].as_str().unwrap()).unwrap()).unwrap();
        let sol: Vec<(usize, i8)> = serde_json::from_value(s["sol"].clone()).unwrap();
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        let seen = gate::pins_disclosure(&layout, &signed).unwrap();
        assert_eq!(seen.entries, entries);
        assert_eq!(seen.numbers, list(&s["w"]));
        assert_eq!(seen.tags, list(&s["tags"]));
        assert_eq!(seen, gate::recipe_disclosure(&layout, &entries).unwrap());
        assert!(gate::pins_discloses(&layout, &signed, &entries));
        // The same body, another selection: not this release.
        assert_ne!(entries, lean);
        assert!(!gate::pins_discloses(&layout, &signed, &lean));
        // The recipe's entries in another order are another selection too.
        let mut turned = entries.clone();
        turned.swap(0, 1);
        assert!(!gate::pins_discloses(&layout, &signed, &turned));
        // A witness carrying the other selection's numbers reads as that selection.
        let other = gate::recipe_disclosure(&layout, &lean).unwrap();
        let mut w = items(&signed);
        for i in 0..H {
            w[number_at(i)] = encode_num(other.numbers[i] as i64);
        }
        let moved = with_witness(&signed, &w);
        assert_eq!(gate::pins_disclosure(&layout, &moved).unwrap(), other);
        assert!(!gate::pins_discloses(&layout, &moved, &entries));
        assert!(gate::pins_discloses(&layout, &moved, &lean));
        // No witness: nothing is disclosed, so nothing matches.
        let bare = with_witness(&signed, &[]);
        assert!(gate::pins_disclosure(&layout, &bare).is_err());
        assert!(!gate::pins_discloses(&layout, &bare, &entries));

        // The signs are the recipe's too. The witness shows each position's sign; a recipe naming the right entries
        // with one sign turned is another recipe, which the signer could never assemble over this body.
        let amount = s["amount"].as_u64().unwrap();
        let signs: Vec<i8> = sol.iter().map(|x| x.1).collect();
        assert_eq!(gate::pins_signs(&layout, &signed, amount).unwrap(), signs);
        assert!(gate::pins_discloses_picks(&layout, &signed, amount, &sol));
        let outpoint = OutPoint {
            txid: Txid::from_str(s["funding_txid"].as_str().unwrap()).unwrap(),
            vout: u32::try_from(s["funding_vout"].as_u64().unwrap()).unwrap(),
        };
        let f = Funding::unverified(
            outpoint,
            TxOut {
                value: Amount::from_sat(amount),
                script_pubkey: ScriptBuf::from_bytes(lock.public().script_pubkey()),
            },
        );
        let mut unsigned = signed.clone();
        unsigned.input[0].witness = Witness::new();
        lock.check(&unsigned, &f, &sol).unwrap();
        for i in 0..H {
            let mut turned = sol.clone();
            turned[i].1 = -turned[i].1;
            assert!(
                !gate::pins_discloses_picks(&layout, &signed, amount, &turned),
                "position {i}'s sign turned"
            );
            assert!(lock.check(&unsigned, &f, &turned).is_err(), "position {i}");
        }
        // At another amount the digests are another body's: the signs don't read as the recipe's.
        assert!(!gate::pins_discloses_picks(
            &layout,
            &signed,
            amount + 1,
            &sol
        ));
        // An opening that isn't DER: the signs can't be read.
        let mut w = items(&signed);
        w[opening_at(0)] = vec![0x30];
        assert!(gate::pins_signs(&layout, &with_witness(&signed, &w), amount).is_err());
    }
}

/// The 21 draws of `pqsb-lean/scripts/tag113_vectors.py`, the ones `MultiPins113.lean`'s section CrossCheck checks in
/// its kernel: the tags found and the witness numbers, the only tag triple the check accepts, and the arrangements.
#[test]
fn the_lean_cross_check_vectors() {
    let v = vectors();
    let lean = v["lean"].as_array().unwrap();
    assert_eq!(lean.len(), 21);
    let counts: Vec<u64> = lean
        .iter()
        .map(|x| x["arrangements"].as_u64().unwrap())
        .collect();
    assert_eq!(
        counts,
        [0, 0, 2, 0, 1, 0, 2, 1, 0, 0, 0, 1, 2, 0, 0, 1, 0, 1, 2, 0, 3]
    );
    for x in lean {
        let entries = list(&x["entries"]);
        let got = tags::solve_tags(N, &entries);
        if x["tags"].is_null() {
            assert!(got.is_none(), "{entries:?}");
            assert!(x["all_tags"].as_array().unwrap().is_empty());
            let probe = list(&x["probe"]);
            assert!(!tags::run(N, &entries, &probe).is_some_and(|(_, ok)| ok));
            continue;
        }
        let (tg, w) = got.unwrap();
        assert_eq!(tg, list(&x["tags"]), "{entries:?}");
        assert_eq!(w, list(&x["w"]), "{entries:?}");
        let all: Vec<Vec<usize>> = serde_json::from_value(x["all_tags"].clone()).unwrap();
        assert_eq!(all, std::slice::from_ref(&tg));
        assert_eq!(tags::run(N, &entries, &tg), Some((w.clone(), true)));
        assert_eq!(tags::entries_of(N, &w), Some((entries.clone(), tg.clone())));
        let count = tags::arrangements(N, &entries, &tg, 1_000_000);
        assert_eq!(count, x["arrangements"].as_u64().unwrap(), "{entries:?}");
        assert_eq!(count, x["pairs"].as_array().unwrap().len() as u64);
        // Every pair Espresso lists is one the model takes.
        for pair in x["pairs"].as_array().unwrap() {
            let (order, aim) = (list(&pair[0]), list(&pair[1]));
            assert!(tags::run(N, &order, &aim).is_some_and(|(_, ok)| ok));
        }
        // Counted to a cap, the count stops one past it.
        assert_eq!(tags::arrangements(N, &entries, &tg, 0), count.min(1));
    }
}

/// 400 more draws of Espresso's own code: the tags and numbers `solve_tags` finds, the exact arrangements, and the
/// model's run with the first entries outside the openings as tags.
#[test]
fn four_hundred_draws_agree_with_espresso() {
    let v = vectors();
    let draws = v["draws"].as_array().unwrap();
    assert_eq!(draws.len(), 400);
    let mut hist = [0u32; 8];
    for x in draws {
        let entries = list(&x["entries"]);
        let got = tags::solve_tags(N, &entries);
        match got {
            None => assert!(x["tags"].is_null(), "{entries:?}"),
            Some((tg, w)) => {
                assert_eq!(tg, list(&x["tags"]), "{entries:?}");
                assert_eq!(w, list(&x["w"]), "{entries:?}");
                let count = tags::arrangements(N, &entries, &tg, 1_000_000);
                assert_eq!(count, x["arrangements"].as_u64().unwrap(), "{entries:?}");
                hist[count.min(7) as usize] += 1;
            }
        }
        let probe = list(&x["probe"]);
        let ran = tags::run(N, &entries, &probe);
        if x["probe_run"].is_null() {
            assert!(ran.is_none());
        } else {
            let (w, ok) = ran.unwrap();
            assert_eq!(w, list(&x["probe_run"][0]));
            assert_eq!(ok, x["probe_run"][1].as_bool().unwrap());
        }
    }
    assert_eq!(hist[1], 142);
}

#[test]
fn a_tags_spend_passes_both_interpreters_and_its_mutations_fail() {
    let lock = lock(1);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .expect("a spend at test lengths");
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    assert_eq!(
        gate::verify_pins(lock.public(), &f, &signed).unwrap(),
        nonce_at(&SEED, found.k)
    );
    assert!(core(&signed, &spk, tpl.amount));
    assert_eq!(signed.input[0].witness.len(), 45);
    // Standard as it is: every policy rule Core relays by, and every item but the script within 80 bytes.
    assert!(verify_input(&signed, 0, &spk, tpl.amount, Flags::STANDARD).is_ok());
    let w = items(&signed);
    assert!(w[..w.len() - 1]
        .iter()
        .all(|item| item.len() <= MAX_STANDARD_P2WSH_ITEM));
    assert!(
        signed.vsize() as u64
            <= lock
                .public()
                .spend_vsize(&[tpl.tx(&[0; 32]).output[0].script_pubkey.as_bytes()])
    );
    // The tags sit under the groups, in group order.
    let entries: Vec<usize> = found.sol.iter().map(|x| x.0).collect();
    let (_, tg) = tags::picks(N, &entries).unwrap();
    let secrets = derive::fixtures::pins(&VaultKey([1; 32]), &test_lengths::tags()).unwrap();
    for (g, t) in tg.iter().enumerate() {
        let opening = derive::opening(&secrets.scalars[*t]);
        assert_eq!(
            w[1 + g],
            sha256::Hash::hash(&opening).to_byte_array().to_vec()
        );
    }
    // Every byte of every witness item but the script matters to one interpreter or the other.
    for (i, item) in w.iter().enumerate().take(w.len() - 1) {
        let mut m = w.clone();
        if item.is_empty() {
            m[i] = vec![1];
        } else {
            m[i][item.len() / 2] ^= 0x01;
        }
        let t = with_witness(&signed, &m);
        assert!(
            gate::verify_pins(lock.public(), &f, &t).is_err(),
            "item {i}: gate"
        );
        assert!(!core(&t, &spk, tpl.amount), "item {i}: Core");
    }
    // Two tags exchanged.
    let mut m = w.clone();
    m.swap(1, 2);
    assert!(!core(&with_witness(&signed, &m), &spk, tpl.amount));
    // Every other value of every position's number, from -1 past the pool and the witness: refused by both.
    for i in 0..H {
        let at = number_at(i);
        let honest = decode_num(&w[at]);
        for v in -1..=170i64 {
            if v == honest {
                continue;
            }
            let mut m = w.clone();
            m[at] = encode_num(v);
            let t = with_witness(&signed, &m);
            assert!(!core(&t, &spk, tpl.amount), "position {i} at {v}: Core");
            assert!(
                verify_input(&t, 0, &spk, tpl.amount, Flags::CONSENSUS).is_err(),
                "position {i} at {v}: interpreter"
            );
        }
    }
    // The openings do not carry to another nonce.
    let moved = with_witness(&tpl.tx(&nonce_at(&SEED, found.k + 1)), &w);
    assert!(gate::verify_pins(lock.public(), &f, &moved).is_err());
    assert!(!core(&moved, &spk, tpl.amount));
}

/// A solution of distinct entries passing every position, whose tags fit, the cap not looked at.
fn raw_solution(
    lock: &PinsLock,
    scalars: &[lygos_qsb::u256::U256],
    tx: &Transaction,
    amount: u64,
) -> Option<Vec<(usize, i8)>> {
    let dig = lock.public().digests(tx, amount).ok()?;
    let table = lock.table();
    let mut sol = Vec::new();
    for (i, d) in lock.public().layout.d.iter().enumerate() {
        let (a, l) = predicate::bounds(*d).ok()?;
        let id = predicate::lookup(&table, &predicate::distance(&dig[i + 1], &dig[i]), &a, &l)?;
        sol.push(predicate::id_parts(id));
    }
    let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
    let mut e = entries.clone();
    e.sort_unstable();
    e.dedup();
    (e.len() == H
        && sol.iter().enumerate().all(|(i, (j, s))| {
            predicate::items(&dig[i + 1], &dig[i], &scalars[*j], *s)
                .ok()
                .flatten()
                .is_some()
        }))
    .then_some(sol)
}

/// A witness for `sol` from the secrets with no signer's check: what a forger holding the openings could lay out.
fn raw_witness(
    fill: u8,
    lock: &PinsLock,
    tx: &Transaction,
    sol: &[(usize, i8)],
    tg: &[usize],
    numbers: &[usize],
) -> Vec<Vec<u8>> {
    let secrets = derive::fixtures::pins(&VaultKey([fill; 32]), &lock.public().layout).unwrap();
    let dig = lock.public().digests(tx, 100_000).unwrap();
    let mut out = vec![lygos_qsb::ec::sign(&secrets.key, dig.last().unwrap()).unwrap()];
    for t in tg {
        let opening = derive::opening(&secrets.scalars[*t]);
        out.push(sha256::Hash::hash(&opening).to_byte_array().to_vec());
    }
    for i in (0..H).rev() {
        let (entry, sign) = sol[i];
        let scalar = &secrets.scalars[entry];
        let (t, a, b) = predicate::items(&dig[i + 1], &dig[i], scalar, sign)
            .unwrap()
            .unwrap();
        out.extend([
            t,
            a.to_vec(),
            derive::opening(scalar),
            b.to_vec(),
            encode_num(numbers[i] as i64),
        ]);
    }
    out.push(lock.public().script.clone());
    out
}

#[test]
fn the_signer_refuses_what_it_must_not_publish() {
    let fill = 2;
    let lock = lock(fill);
    let scalars = derive::fixtures::pins(&VaultKey([fill; 32]), &lock.public().layout)
        .unwrap()
        .scalars
        .clone();
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let f = fund(&lock.public().script_pubkey());
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let mut twice = found.sol.clone();
    twice[1] = twice[0];
    assert!(lock.assemble(&found.tx, &f, &twice).is_err());
    let mut past = found.sol.clone();
    past[2].0 = N;
    assert!(lock.assemble(&found.tx, &f, &past).is_err());
    let tx2 = tpl.tx(&nonce_at(&SEED, found.k + 1));
    assert!(lock.assemble(&tx2, &f, &found.sol).is_err());
    for bad in [0i8, 2, -2] {
        let mut one = found.sol.clone();
        one[4].1 = bad;
        assert!(lock.assemble(&found.tx, &f, &one).is_err(), "sign {bad}");
    }
    let mut short = found.sol.clone();
    short.pop();
    assert!(lock.assemble(&found.tx, &f, &short).is_err());
    // A solution whose tags cannot be met, and one whose tags leave a forger a second arrangement: the signer refuses
    // both, and consensus takes the second's witness while the gate refuses it.
    let (mut no_tags, mut over_cap) = (false, false);
    let spk = lock.public().script_pubkey();
    for k in 0..400_000u64 {
        if no_tags && over_cap {
            break;
        }
        let tx = tpl.tx(&nonce_at(&SEED, k));
        let Some(sol) = raw_solution(&lock, &scalars, &tx, tpl.amount) else {
            continue;
        };
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        match tags::solve_tags(N, &entries) {
            None => {
                assert!(lock.try_tx(&tx, tpl.amount).unwrap().is_none());
                let err = lock.assemble(&tx, &f, &sol).unwrap_err();
                assert!(err.to_string().contains("pins"), "{err}");
                no_tags = true;
            }
            Some((tg, w)) if tags::arrangements(N, &entries, &tg, 1) > 1 => {
                assert!(lock.try_tx(&tx, tpl.amount).unwrap().is_none());
                assert!(lock.assemble(&tx, &f, &sol).is_err());
                let t = with_witness(&tx, &raw_witness(fill, &lock, &tx, &sol, &tg, &w));
                assert!(core(&t, &spk, tpl.amount), "consensus takes the witness");
                let err = gate::verify_pins(lock.public(), &f, &t).unwrap_err();
                assert!(err.to_string().contains("arrangements"), "{err}");
                over_cap = true;
            }
            Some(_) => {}
        }
    }
    assert!(
        no_tags && over_cap,
        "no tagless or over-cap solution in range"
    );
}

/// A roll that reaches past the pool into the witness, with the very commitment the opening needs planted at every
/// witness slot it could reach: unproven upstream (the paper's appendix D argues it), tested here. Every such witness
/// fails.
#[test]
fn a_roll_past_the_pool_fails_whatever_it_finds() {
    let lock = lock(3);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let w = items(&signed);
    let coms = &lock.public().coms;
    let mut tried = 0;
    for i in 0..H {
        let honest = decode_num(&w[number_at(i)]);
        let want = coms[found.sol[i].0].to_vec();
        // Numbers from the pool's end (as it stands at the lookup, at most N - 3 - i) past the whole witness.
        for v in (N as i64 - 12)..(N as i64 + 48) {
            if v == honest {
                continue;
            }
            for slot in 0..w.len() - 1 {
                if slot == number_at(i) {
                    continue;
                }
                let mut m = w.clone();
                m[number_at(i)] = encode_num(v);
                m[slot].clone_from(&want);
                let t = with_witness(&signed, &m);
                assert!(
                    !core(&t, &spk, tpl.amount),
                    "position {i} at {v}, slot {slot}"
                );
                tried += 1;
            }
        }
    }
    assert!(tried > 10_000);
}

/// The one pick short of the pool: group A's tag roll and position 0's roll both sent past the pool (by position 6's
/// and position 0's numbers), with the items that would pass their checks (the RIPEMD-160 of group A's tag, the
/// HASH160 of the deepest commitment) planted at every pair of witness slots. The selection can pass; the extra
/// commitments left on top fail the first distance block, every time.
#[test]
fn group_a_and_position_0_past_the_pool_fail() {
    let lock = lock(7);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let w = items(&signed);
    let last = hash160::Hash::hash(&lock.public().coms[N - 1])
        .to_byte_array()
        .to_vec();
    let tag_a = ripemd160::Hash::hash(&w[1]).to_byte_array().to_vec();
    let w1 = decode_num(&w[number_at(1)]);
    let mut tried = 0;
    for w0 in [115i64, 118] {
        for joined in [116i64, 131, 150] {
            let w6 = joined + w1 - w0;
            for a in 0..w.len() - 1 {
                for b in 0..w.len() - 1 {
                    if a == b
                        || [a, b]
                            .iter()
                            .any(|x| [number_at(0), number_at(6)].contains(x))
                    {
                        continue;
                    }
                    let mut m = w.clone();
                    m[number_at(0)] = encode_num(w0);
                    m[number_at(6)] = encode_num(w6);
                    m[a].clone_from(&tag_a);
                    m[b].clone_from(&last);
                    let t = with_witness(&signed, &m);
                    assert!(!core(&t, &spk, tpl.amount), "{w0} {joined} {a} {b}");
                    tried += 1;
                }
            }
        }
    }
    assert!(tried > 10_000);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Random witnesses near an honest one: numbers moved, items swapped, commitments and their hashes planted. Only the
/// honest witness passes.
#[test]
fn adversarial_witnesses_fail() {
    let lock = lock(4);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let w = items(&signed);
    let coms = &lock.public().coms;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for run in 0..4_000 {
        let mut m = w.clone();
        for _ in 0..=rng.below(3) {
            let slot = rng.below(w.len() - 1);
            match rng.below(6) {
                0 => m[number_at(rng.below(H))] = encode_num(rng.below(170) as i64),
                1 => {
                    let other = rng.below(w.len() - 1);
                    m.swap(slot, other);
                }
                2 => m[slot] = coms[rng.below(N)].to_vec(),
                3 => {
                    let c = rng.below(H);
                    m[slot] = ripemd160::Hash::hash(&w[opening_at(c)])
                        .to_byte_array()
                        .to_vec();
                }
                4 => {
                    let c = rng.below(H);
                    m[1 + rng.below(3)] = sha256::Hash::hash(&w[opening_at(c)])
                        .to_byte_array()
                        .to_vec();
                }
                _ => m[slot] = hash160::Hash::hash(&w[slot]).to_byte_array().to_vec(),
            }
        }
        if m == w {
            continue;
        }
        let t = with_witness(&signed, &m);
        assert!(!core(&t, &spk, tpl.amount), "run {run}: Core");
        assert!(
            verify_input(&t, 0, &spk, tpl.amount, Flags::CONSENSUS).is_err(),
            "run {run}: interpreter"
        );
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for at in 0..=p.len() {
            let mut q = p.clone();
            q.insert(at, n - 1);
            out.push(q);
        }
    }
    out
}

/// The pool rule against Script: for a spend's 8 openings and 3 tags, every order of the openings and every aim of
/// the tags, through the selection script under our interpreter (Core on every accepted pair and a sample of the
/// rest). Script takes a pair exactly when the model does, and the pairs it takes are `arrangements`.
#[test]
fn script_accepts_exactly_the_models_pairs() {
    let openings: Vec<Vec<u8>> = (0..N)
        .map(|e| {
            let mut o = vec![0x30, 0x44];
            o.extend(sha256::Hash::hash(&[e as u8, 0xa5]).to_byte_array());
            o
        })
        .collect();
    let coms: Vec<[u8; 20]> = openings
        .iter()
        .map(|o| hash160::Hash::hash(o).to_byte_array())
        .collect();
    let tag_of = |e: usize| sha256::Hash::hash(&openings[e]).to_byte_array().to_vec();
    let script = tags::selection_script(&coms).unwrap();
    let spk = p2wsh_script_pubkey(&script);
    let base = template().tx(&[0; 32]);
    let orders = permutations(H);
    let aims = permutations(3);
    // Lean vectors 5 (one arrangement), 3 (two) and 21 (three).
    for entries in [
        [45usize, 22, 79, 97, 28, 77, 34, 82],
        [38, 16, 76, 63, 36, 55, 43, 50],
        [55, 53, 8, 30, 11, 70, 54, 7],
    ] {
        let (tg, _) = tags::solve_tags(N, &entries).unwrap();
        let mut accepted = 0u64;
        for (n, perm) in orders.iter().enumerate() {
            let order: Vec<usize> = perm.iter().map(|k| entries[*k]).collect();
            for aim in &aims {
                let shown: Vec<usize> = aim.iter().map(|k| tg[*k]).collect();
                let (w, model) = tags::run(N, &order, &shown).unwrap();
                let mut wit: Vec<Vec<u8>> = shown.iter().map(|t| tag_of(*t)).collect();
                for i in (0..H).rev() {
                    wit.extend([openings[order[i]].clone(), encode_num(w[i] as i64)]);
                }
                wit.push(script.clone());
                let t = with_witness(&base, &wit);
                let ours = verify_input(&t, 0, &spk, 1_000, Flags::CONSENSUS).is_ok();
                assert_eq!(ours, model, "{order:?} {shown:?}: interpreter");
                if model || n % 512 == 0 {
                    assert_eq!(core(&t, &spk, 1_000), ours, "{order:?} {shown:?}: Core");
                }
                accepted += u64::from(ours);
            }
        }
        assert_eq!(
            accepted,
            tags::arrangements(N, &entries, &tg, 1_000_000),
            "{entries:?}"
        );
    }
}

/// The CPU search (the fast rounds, any thread count) finds the plain search's tags spend, and its scan gives the
/// definition's candidates try by try.
#[test]
fn the_fast_search_finds_the_plain_searchs_tags_spend() {
    use lygos_qsb::job;
    use lygos_qsb::search::{self, Control, Options, Outcome};
    let seed = SearchSeed::saved(SEED);
    for fill in [5u8, 6] {
        let lock = lock(fill);
        let tpl = template();
        let want = reference::pins(&lock, &tpl, &seed, 0, 100_000)
            .unwrap()
            .unwrap();
        for (threads, batch) in [(1, 1 << 12), (7, 333)] {
            let o = Options {
                threads,
                nonce_batch: batch,
                ..Options::default()
            };
            let Outcome::Found(got) =
                search::pins(&lock, &tpl, &seed, None, &Control::new(), &o).unwrap()
            else {
                panic!("not cancelled")
            };
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
        let j = job::pins_nonce_job(&lock, &tpl, &seed).unwrap();
        let o = Options {
            threads: 3,
            nonce_batch: 1,
            ..Options::default()
        };
        let fast = search::scan(&j, 0, 3_000, &Control::new(), &o)
            .unwrap()
            .unwrap();
        let def: Vec<_> = (0..3_000).filter_map(|i| j.try_index(i)).collect();
        assert_eq!(fast, def);
        assert!(!def.is_empty());
    }
}
