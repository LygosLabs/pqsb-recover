//! The gate (`interp.rs`) against Bitcoin Core 26's own script check (`libbitcoinconsensus`): random scripts, and
//! signature checks built around `OP_CODESEPARATOR`, FindAndDelete and BIP 143, each run by both. Every case must
//! get the same answer. Native only.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    reason = "random test data, cut to size on purpose"
)]

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use lygos_qsb::interp::{verify_input, Flags, ScriptError};
use lygos_qsb::script::{find_and_delete, num, push, strip_separators};
use lygos_qsb::tx::{bip143_digest, legacy_digest};
use lygos_qsb::u256::U256;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, k: u64) -> bool {
        self.below(k) == 0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

const FLAGS: Flags = Flags {
    taproot: false,
    ..Flags::CONSENSUS
};

fn tx(
    version: i32,
    lock: u32,
    seq: u32,
    script_sig: Vec<u8>,
    witness: Vec<Vec<u8>>,
) -> Transaction {
    Transaction {
        version: Version(version),
        lock_time: LockTime::from_consensus(lock),
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([7; 32]),
                    vout: 1,
                },
                script_sig: ScriptBuf::from_bytes(script_sig),
                sequence: Sequence(seq),
                witness: Witness::from_slice(&witness),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([8; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffe),
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

/// `(gate, core)`; `None` for the gate when it does not run the case.
fn both(t: &Transaction, spk: &[u8], amount: u64) -> (Option<bool>, bool) {
    let gate = match verify_input(t, 0, spk, amount, FLAGS) {
        Ok(()) => Some(true),
        Err(ScriptError::Unsupported) => None,
        Err(_) => Some(false),
    };
    let core = bitcoinconsensus::verify_with_flags(
        spk,
        amount,
        &serialize(t),
        None,
        0,
        FLAGS.consensus_bits(),
    )
    .is_ok();
    (gate, core)
}

const OPS: &[u8] = &[
    0x00, 0x4f, 0x51, 0x52, 0x53, 0x60, 0x61, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6b, 0x6c, 0x6d, 0x6e,
    0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x82,
    0x87, 0x88, 0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb9,
];
const RARE: &[u8] = &[
    0x50, 0x62, 0x65, 0x66, 0x6a, 0x7e, 0x83, 0x89, 0x8d, 0x95, 0xba, 0xff,
];

fn random_script(r: &mut Rng, len: usize) -> Vec<u8> {
    let mut s = Vec::new();
    for _ in 0..len {
        match r.below(10) {
            0..=2 => {
                let n = [0usize, 1, 1, 2, 3, 4, 5, 20, 32, 33][r.below(10) as usize];
                let mut d = r.bytes(n);
                if n == 1 && r.chance(2) {
                    d[0] = r.below(20) as u8;
                }
                if r.chance(8) && n > 0 {
                    s.push(0x4c);
                    s.push(n as u8);
                    s.extend(d);
                } else {
                    s.extend(push(&d));
                }
            }
            3 => s.extend(num(r.below(40) as i64 - 3)),
            _ => {
                if r.chance(30) {
                    s.push(RARE[r.below(RARE.len() as u64) as usize]);
                } else {
                    s.push(OPS[r.below(OPS.len() as u64) as usize]);
                }
            }
        }
    }
    if r.chance(10) {
        s.push(0x4d); // a truncated push
    }
    s
}

#[test]
fn random_scripts_agree() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut accepted, mut cases) = (0u32, 0u32);
    for _ in 0..200_000 {
        let n = r.below(8) as usize;
        let sig = random_script(&mut r, n);
        let sig: Vec<u8> = if r.chance(2) {
            sig.into_iter().filter(|op| *op <= 0x60).collect()
        } else {
            sig
        };
        let n = 1 + r.below(14) as usize;
        let mut spk = random_script(&mut r, n);
        if r.chance(3) {
            spk.push(0x51);
        }
        let (version, lock, seq) = (
            [1, 2][r.below(2) as usize],
            r.below(3) as u32 * 300,
            [0xffff_ffff, 5, 0x40_0005][r.below(3) as usize],
        );
        let t = tx(version, lock, seq, sig, Vec::new());
        let (gate, core) = both(&t, &spk, 5_000);
        cases += 1;
        accepted += u32::from(core);
        assert_eq!(
            gate,
            Some(core),
            "scriptSig {} scriptPubKey {}",
            hex::encode(t.input[0].script_sig.as_bytes()),
            hex::encode(&spk)
        );
    }
    assert!(accepted > cases / 50, "only {accepted} of {cases} accepted");
}

fn key(r: &mut Rng) -> U256 {
    let mut b = [0u8; 32];
    b.copy_from_slice(&r.bytes(32));
    b[0] &= 0x7f;
    b[31] |= 1;
    U256::from_be_bytes(&b)
}

/// A legacy signature check after separators, with a copy of the signature inside the script (FindAndDelete), the
/// signer's script code chosen right or wrong; and the same for OP_CHECKMULTISIG.
#[test]
fn legacy_separators_and_find_and_delete_agree() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut accepted = 0;
    for case in 0..3_000 {
        let k1 = key(&mut r);
        let k2 = key(&mut r);
        let pk1 = lygos_qsb::ec::mul_g(&k1).unwrap();
        let pk2 = lygos_qsb::ec::mul_g(&k2).unwrap();
        let ht = [0x01u8, 0x02, 0x03, 0x81, 0x83, 0x41][r.below(6) as usize];
        let t0 = tx(1, 0, 0xffff_ffff, Vec::new(), Vec::new());
        let multisig = case % 2 == 1;
        // Template with a placeholder for each signature copy: `P` marks where `<sig>` goes.
        let seps = r.below(3) as usize;
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for i in 0..3 {
            if r.chance(2) {
                parts.push(vec![0xee]); // copy of signature 1, dropped
            }
            if r.chance(3) {
                parts.push(
                    r.bytes(1)
                        .iter()
                        .map(|b| b & 0x0f | 0x51)
                        .collect::<Vec<u8>>(),
                ); // OP_n
                parts.push(vec![0x75]);
            }
            if i < seps {
                parts.push(vec![0xab]);
            }
        }
        let render = |sigs: &[Vec<u8>], parts: &[Vec<u8>]| -> Vec<u8> {
            let mut s = Vec::new();
            for p in parts {
                if p == &[0xee] {
                    s.extend(push(&sigs[0]));
                    s.push(0x75);
                } else {
                    s.extend(p);
                }
            }
            if multisig {
                s.extend([0x52]);
                s.extend(push(&pk1));
                s.extend(push(&pk2));
                s.extend([0x52, 0xae]);
            } else {
                s.extend(push(&pk1));
                s.push(0xac);
            }
            s
        };
        // The code the signer signs: from the last separator, signature copies deleted (or not, sometimes).
        let placeholder = vec![vec![0u8; 72], vec![1u8; 72]];
        let script_ph = render(&placeholder, &parts);
        let _ = last_sep_of(&script_ph);
        let wrong = r.chance(4);
        let code_for = |sigs: &[Vec<u8>]| -> Vec<u8> {
            let script = render(sigs, &parts);
            let from = if wrong && r.0.is_multiple_of(2) {
                0
            } else {
                last_sep_of(&script)
            };
            let mut code = script[from..].to_vec();
            if !(wrong && r.0.is_multiple_of(3)) {
                for s in sigs {
                    code = find_and_delete(&code, s);
                }
            }
            code
        };
        // Signatures are found by fixed point: the code without them does not depend on them.
        let z_code = {
            let mut sigs = placeholder.clone();
            for _ in 0..2 {
                let code = strip_separators(&code_for(&sigs));
                let z = legacy_digest(&t0, 0, &code, u32::from(ht)).unwrap();
                let s1 = sign(&k1, &z, ht);
                let s2 = sign(&k2, &z, ht);
                sigs = vec![s1, s2];
            }
            sigs
        };
        let spk = render(&z_code, &parts);
        let mut ss = Vec::new();
        if multisig {
            ss.push(0x00);
            ss.extend(push(&z_code[0]));
            ss.extend(push(&z_code[1]));
        } else {
            ss.extend(push(&z_code[0]));
        }
        let t = tx(1, 0, 0xffff_ffff, ss, Vec::new());
        let (gate, core) = both(&t, &spk, 5_000);
        accepted += u32::from(core);
        assert_eq!(
            gate,
            Some(core),
            "case {case}: scriptPubKey {}",
            hex::encode(&spk)
        );
    }
    assert!(accepted > 1_000, "only {accepted} accepted");
}

fn last_sep_of(script: &[u8]) -> usize {
    let mut at = 0;
    for t in lygos_qsb::script::tokenize(script).unwrap() {
        if t.data.is_none() && t.op == 0xab {
            at = t.pos + 1;
        }
    }
    at
}

fn sign(key: &U256, z: &[u8; 32], ht: u8) -> Vec<u8> {
    let mut s = lygos_qsb::ec::sign(key, z).unwrap();
    *s.last_mut().unwrap() = ht;
    s
}

/// P2WSH: a witness script with separators; the signer signs BIP 143 over the code after the last separator (kept),
/// or a wrong code (stripped, or the whole script).
#[test]
fn p2wsh_separators_agree() {
    let mut r = Rng(0xdead_beef_cafe_f00d);
    let mut accepted = 0;
    for case in 0..2_000 {
        let k1 = key(&mut r);
        let pk1 = lygos_qsb::ec::mul_g(&k1).unwrap();
        let ht = [0x01u8, 0x02, 0x03, 0x81, 0x82, 0x83][r.below(6) as usize];
        let mut ws = Vec::new();
        for _ in 0..r.below(4) {
            if r.chance(2) {
                ws.extend([0x51, 0x75]);
            }
            ws.push(0xab);
        }
        ws.extend(push(&pk1));
        ws.push(if r.chance(2) { 0xac } else { 0xad });
        if ws.last() == Some(&0xad) {
            ws.push(0x51);
        }
        let spk = lygos_qsb::tx::p2wsh_script_pubkey(&ws);
        let amount = 10_000 + r.below(1_000);
        let t0 = tx(2, 0, 0xffff_fffd, Vec::new(), Vec::new());
        let last = last_sep_of(&ws);
        let code: Vec<u8> = match r.below(6) {
            0 => strip_separators(&ws[last..]),
            1 => ws.clone(),
            _ => ws[last..].to_vec(),
        };
        let signed_amount = if r.chance(8) { amount + 1 } else { amount };
        let z = bip143_digest(&t0, 0, &code, signed_amount, u32::from(ht)).unwrap();
        let sig = sign(&k1, &z, ht);
        let t = tx(2, 0, 0xffff_fffd, Vec::new(), vec![sig, ws.clone()]);
        let (gate, core) = both(&t, &spk, amount);
        accepted += u32::from(core);
        assert_eq!(
            gate,
            Some(core),
            "case {case}: witness script {}",
            hex::encode(&ws)
        );
        // A random witness program script too.
        let n = 1 + r.below(10) as usize;
        let rs = random_script(&mut r, n);
        let spk = lygos_qsb::tx::p2wsh_script_pubkey(&rs);
        let mut items: Vec<Vec<u8>> = Vec::new();
        for _ in 0..r.below(4) {
            let n = r.below(3) as usize;
            items.push(r.bytes(n));
        }
        items.push(rs.clone());
        let t = tx(2, 0, 0xffff_fffd, Vec::new(), items);
        let (gate, core) = both(&t, &spk, amount);
        assert_eq!(
            gate,
            Some(core),
            "case {case}: random witness script {}",
            hex::encode(&rs)
        );
    }
    assert!(accepted > 500, "only {accepted} accepted");
}
