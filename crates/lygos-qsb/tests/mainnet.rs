//! Espresso's fundings and spends mined on mainnet (`mainnet/*.hex` of the reference at 944bc93, copied to
//! `tests/vectors/espresso-mainnet/`): each parsed and re-serialised, each spend accepted by the gate and by Core,
//! and the scripts of the legacy-124 and pins-88 locks rebuilt byte for byte from their commitments and keys by this
//! crate's ports. Their spends searched the locktime and sequence (before the nonce output); the scripts are the same.
#![cfg(not(target_arch = "wasm32"))]

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::Transaction;
use lygos_qsb::interp::{verify_input, Flags};
use lygos_qsb::kind::{LegacyLayout, PinsLayout};
use lygos_qsb::legacy::LegacyPublic;
use lygos_qsb::pins::PinsPublic;
use lygos_qsb::script::tokenize;

fn tx(name: &str) -> Transaction {
    let path = format!(
        "{}/tests/vectors/espresso-mainnet/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
    let t: Transaction = deserialize(&raw).unwrap();
    assert_eq!(serialize(&t), raw, "{name} re-serialises");
    t
}

/// The spend's input 0 against the funding's output it spends: `(scriptPubKey, amount)`.
fn spent(funding: &Transaction, spend: &Transaction) -> (Vec<u8>, u64) {
    let prev = spend.input[0].previous_output;
    assert_eq!(prev.txid, funding.compute_txid());
    let out = &funding.output[prev.vout as usize];
    (out.script_pubkey.to_bytes(), out.value.to_sat())
}

fn core(spend: &Transaction, spk: &[u8], amount: u64) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    }
    .consensus_bits();
    bitcoinconsensus::verify_with_flags(spk, amount, &serialize(spend), None, 0, flags).is_ok()
}

fn pushes(script: &[u8], len: usize) -> Vec<Vec<u8>> {
    tokenize(script)
        .unwrap()
        .iter()
        .filter_map(|t| t.data.filter(|d| d.len() == len).map(<[u8]>::to_vec))
        .collect()
}

#[test]
fn legacy_124_on_mainnet() {
    let funding = tx("legacy-124-1-funding");
    let spend = tx("legacy-124-1-spend");
    let (spk, amount) = spent(&funding, &spend);
    assert_eq!(spk.len(), 9_987);
    assert_eq!(
        verify_input(&spend, 0, &spk, amount, Flags::CONSENSUS),
        Ok(())
    );
    assert!(core(&spend, &spk, amount));
    // Rebuild: the 20-byte pushes are the vectors' commitments (vector 0, then 3, 2, 1, each from its last entry)
    // and then the list's (entry K first); the first 33-byte push is the co-signature key.
    let layout = LegacyLayout {
        kind_label: "legacy",
        level: "124",
        d: [56; 4],
        t: [4; 3],
        k: 206,
        n: [30, 37, 40, 43],
    };
    let twenty: Vec<[u8; 20]> = pushes(&spk, 20)
        .into_iter()
        .map(|p| p.try_into().unwrap())
        .collect();
    assert_eq!(twenty.len(), 30 + 37 + 40 + 43 + 206);
    let mut it = twenty.into_iter();
    let mut take = |n: usize| -> Vec<[u8; 20]> {
        let mut v: Vec<[u8; 20]> = it.by_ref().take(n).collect();
        v.reverse();
        v
    };
    let v0 = take(30);
    let v3 = take(43);
    let v2 = take(40);
    let v1 = take(37);
    let coms = take(206);
    let pubkey: [u8; 33] = pushes(&spk, 33)[0].clone().try_into().unwrap();
    let rebuilt = LegacyPublic::new(layout, [v0, v1, v2, v3], coms, pubkey).unwrap();
    assert_eq!(
        rebuilt.script, spk,
        "the legacy port rebuilds the mined lock"
    );
    // The fee bound covers the mined spend, which carries no nonce output (the bound counts one: 43 bytes).
    let scripts: Vec<&[u8]> = spend
        .output
        .iter()
        .map(|o| o.script_pubkey.as_bytes())
        .collect();
    assert!(spend.vsize() as u64 + 43 <= rebuilt.spend_size(&scripts));
}

#[test]
fn pins_88_on_mainnet() {
    let funding = tx("pins-88-1-funding");
    let spend = tx("pins-88-1-spend");
    let (spk, amount) = spent(&funding, &spend);
    assert_eq!(
        verify_input(&spend, 0, &spk, amount, Flags::CONSENSUS),
        Ok(())
    );
    assert_eq!(
        verify_input(&spend, 0, &spk, amount, Flags::STANDARD),
        Ok(())
    );
    assert!(core(&spend, &spk, amount));
    let ws = spend.input[0].witness.last().unwrap().to_vec();
    let mut d = vec![59u8; 9];
    d[0] = 55;
    let layout = PinsLayout {
        kind_label: "pins",
        level: "88",
        d,
        n: 79,
        pins: 4,
        rule: lygos_qsb::kind::PinRule::First,
    };
    let mut coms: Vec<[u8; 20]> = pushes(&ws, 20)
        .into_iter()
        .map(|p| p.try_into().unwrap())
        .collect();
    coms.reverse();
    let pubkey: [u8; 33] = pushes(&ws, 33).last().unwrap().clone().try_into().unwrap();
    let rebuilt = PinsPublic::new(layout, coms, pubkey).unwrap();
    assert_eq!(rebuilt.script, ws, "the pins port rebuilds the mined lock");
    let scripts: Vec<&[u8]> = spend
        .output
        .iter()
        .map(|o| o.script_pubkey.as_bytes())
        .collect();
    assert!(spend.vsize() as u64 + 43 <= rebuilt.spend_vsize(&scripts));
    assert_eq!(rebuilt.script_pubkey(), spk);
    // The witness script's sigops, as Core counts them, sit far below the relay limit the gate holds a spend to.
    let prev = funding.output[spend.input[0].previous_output.vout as usize].clone();
    let sigops = spend.total_sigop_cost(|_| Some(prev.clone()));
    assert!(
        sigops <= lygos_qsb::spend::MAX_STANDARD_TX_SIGOPS_COST / 10,
        "{sigops}"
    );
}

#[test]
fn the_earlier_p2wsh_locks_on_mainnet() {
    for (f, s) in [
        ("p2wsh-funding", "p2wsh-spend"),
        ("p2wsh-2-funding", "p2wsh-2-spend"),
    ] {
        let funding = tx(f);
        let spend = tx(s);
        let (spk, amount) = spent(&funding, &spend);
        assert_eq!(
            verify_input(&spend, 0, &spk, amount, Flags::CONSENSUS),
            Ok(()),
            "{s}"
        );
        assert_eq!(
            verify_input(&spend, 0, &spk, amount, Flags::STANDARD),
            Ok(()),
            "{s}"
        );
        assert!(core(&spend, &spk, amount), "{s}");
        // One byte of the witness changed: refused by both.
        let mut bad = spend.clone();
        let mut w: Vec<Vec<u8>> = bad.input[0].witness.iter().map(<[u8]>::to_vec).collect();
        w[3][5] ^= 1;
        bad.input[0].witness = bitcoin::Witness::from_slice(&w);
        assert!(verify_input(&bad, 0, &spk, amount, Flags::CONSENSUS).is_err());
        assert!(!core(&bad, &spk, amount));
    }
}
