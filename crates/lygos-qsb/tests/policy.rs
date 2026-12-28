//! The interpreter's standard rules, one red test each: a spend that consensus takes (this crate's interpreter and
//! Core's own check agree) and `Flags::STANDARD` refuses, with Core's error name. The gate runs these rules on every
//! pins spend and all but `cleanstack` and `const_scriptcode` on every legacy spend (`gate::LEGACY_FLAGS`).
#![cfg(not(target_arch = "wasm32"))]

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use lygos_qsb::gate::LEGACY_FLAGS;
use lygos_qsb::interp::{verify_input, Flags, ScriptError};
use lygos_qsb::script::push;
use lygos_qsb::tx::{bip143_digest, legacy_digest, p2wsh_script_pubkey};
use lygos_qsb::u256::U256;
use lygos_qsb::{ec, script::strip_separators};

const AMOUNT: u64 = 50_000;
const KEY: U256 = U256([0x1234_5678_9abc_def1, 7, 0, 0]);

fn spend(script_sig: Vec<u8>, witness: &[Vec<u8>]) -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence(0xffff_ffff),
            witness: Witness::from_slice(witness),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::from_bytes(
                vec![0x00, 0x14].into_iter().chain([3; 20]).collect(),
            ),
        }],
    }
}

fn core(tx: &Transaction, spk: &[u8]) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    };
    bitcoinconsensus::verify_with_flags(
        spk,
        AMOUNT,
        &serialize(tx),
        None,
        0,
        flags.consensus_bits(),
    )
    .is_ok()
}

/// Consensus takes it (both interpreters), the standard rules refuse it with `want`.
fn refused_by_policy(name: &str, tx: &Transaction, spk: &[u8], want: ScriptError) {
    assert_eq!(
        verify_input(tx, 0, spk, AMOUNT, Flags::CONSENSUS),
        Ok(()),
        "{name}: consensus"
    );
    assert!(core(tx, spk), "{name}: Core's consensus");
    assert_eq!(
        verify_input(tx, 0, spk, AMOUNT, Flags::STANDARD),
        Err(want),
        "{name}: policy"
    );
}

fn pubkey() -> [u8; 33] {
    ec::mul_g(&KEY).unwrap()
}

fn uncompressed() -> [u8; 65] {
    let sk = SecretKey::from_slice(&KEY.to_be_bytes()).unwrap();
    PublicKey::from_secret_key(&Secp256k1::new(), &sk).serialize_uncompressed()
}

/// A legacy signature over `tx`'s input 0 with this script code.
fn legacy_sig(tx: &Transaction, code: &[u8]) -> Vec<u8> {
    let z = legacy_digest(tx, 0, &strip_separators(code), 1).unwrap();
    ec::sign(&KEY, &z).unwrap()
}

/// `(r, n - s)` of a DER signature, same hash type.
fn high_s(sig: &[u8]) -> Vec<u8> {
    let int = |b: &[u8]| U256::from_be_slice(b.strip_prefix(&[0]).unwrap_or(b)).unwrap();
    let len_r = usize::from(sig[3]);
    let r = int(&sig[4..4 + len_r]);
    let len_s = usize::from(sig[5 + len_r]);
    let s = int(&sig[6 + len_r..6 + len_r + len_s]);
    ec::der(&r, &s.neg_mod(), *sig.last().unwrap())
}

#[test]
fn low_s() {
    let spk: Vec<u8> = push(&pubkey()).into_iter().chain([0xac]).collect();
    let mut tx = spend(vec![], &[]);
    tx.input[0].script_sig = ScriptBuf::from_bytes(push(&high_s(&legacy_sig(&tx, &spk))));
    refused_by_policy("high S", &tx, &spk, ScriptError::SigHighS);
}

#[test]
fn strictenc_hash_type_and_key() {
    // OP_CHECKSIG OP_NOT: under consensus a failed check passes.
    let spk: Vec<u8> = push(&pubkey()).into_iter().chain([0xac, 0x91]).collect();
    let mut tx = spend(vec![], &[]);
    let mut sig = legacy_sig(&tx, &spk);
    *sig.last_mut().unwrap() = 0x05;
    tx.input[0].script_sig = ScriptBuf::from_bytes(push(&sig));
    refused_by_policy("undefined hash type", &tx, &spk, ScriptError::SigHashtype);

    let mut hybrid = uncompressed();
    hybrid[0] = 0x06 | (hybrid[64] & 1);
    // Consensus reads a hybrid key; the signature (well encoded, over another digest) fails, so OP_NOT passes. The key's
    // encoding is checked before the signature is.
    let spk: Vec<u8> = push(&hybrid).into_iter().chain([0xac, 0x91]).collect();
    let tx = spend(push(&ec::sign(&KEY, &[0x42; 32]).unwrap()), &[]);
    refused_by_policy("hybrid key", &tx, &spk, ScriptError::PubkeyType);
}

#[test]
fn nullfail() {
    let spk: Vec<u8> = push(&pubkey()).into_iter().chain([0xac, 0x91]).collect();
    let wrong = ec::sign(&KEY, &[0x42; 32]).unwrap();
    let tx = spend(push(&wrong), &[]);
    refused_by_policy(
        "a failed signature not empty",
        &tx,
        &spk,
        ScriptError::SigNullfail,
    );
}

#[test]
fn sigpushonly_minimaldata_and_cleanstack() {
    // OP_1 OP_NOP in the scriptSig.
    refused_by_policy(
        "an opcode in the scriptSig",
        &spend(vec![0x51, 0x61], &[]),
        &[0x51],
        ScriptError::SigPushonly,
    );
    // 5 pushed as one data byte where OP_5 belongs.
    refused_by_policy(
        "a padded push",
        &spend(vec![0x01, 0x05], &[]),
        &[0x55, 0x87],
        ScriptError::MinimalData,
    );
    // Two items left.
    refused_by_policy(
        "two items left",
        &spend(vec![0x51], &[]),
        &[0x51],
        ScriptError::CleanStack,
    );
}

#[test]
fn upgradable_nops_and_witness_programs() {
    refused_by_policy(
        "OP_NOP10",
        &spend(vec![], &[]),
        &[0xb9, 0x51],
        ScriptError::DiscourageUpgradableNops,
    );
    let mut v2 = vec![0x52, 0x20];
    v2.extend([5; 32]);
    refused_by_policy(
        "a version 2 program",
        &spend(vec![], &[]),
        &v2,
        ScriptError::DiscourageUpgradableWitnessProgram,
    );
}

#[test]
fn minimalif_and_witness_pubkeytype() {
    // OP_IF OP_1 OP_ELSE OP_1 OP_ENDIF, taking 0x02 for true.
    let ws = vec![0x63, 0x51, 0x67, 0x51, 0x68];
    let tx = spend(vec![], &[vec![0x02], ws.clone()]);
    refused_by_policy(
        "OP_IF on 0x02",
        &tx,
        &p2wsh_script_pubkey(&ws),
        ScriptError::MinimalIf,
    );

    let ws: Vec<u8> = push(&uncompressed()).into_iter().chain([0xac]).collect();
    let mut tx = spend(vec![], &[]);
    let z = bip143_digest(&tx, 0, &ws, AMOUNT, 1).unwrap();
    tx.input[0].witness = Witness::from_slice(&[ec::sign(&KEY, &z).unwrap(), ws.clone()]);
    refused_by_policy(
        "an uncompressed key in SegWit",
        &tx,
        &p2wsh_script_pubkey(&ws),
        ScriptError::WitnessPubkeyType,
    );
}

#[test]
fn const_scriptcode_and_what_legacy_keeps() {
    let tx = spend(vec![], &[]);
    refused_by_policy(
        "OP_CODESEPARATOR",
        &tx,
        &[0xab, 0x51],
        ScriptError::OpCodeseparator,
    );
    // The legacy gate leaves these two rules off (its lock needs them off) and keeps the rest.
    assert_eq!(
        verify_input(&tx, 0, &[0xab, 0x51], AMOUNT, LEGACY_FLAGS),
        Ok(())
    );
    assert_eq!(
        verify_input(&spend(vec![0x51], &[]), 0, &[0x51], AMOUNT, LEGACY_FLAGS),
        Ok(())
    );
    let spk: Vec<u8> = push(&pubkey()).into_iter().chain([0xac]).collect();
    let mut tx = spend(vec![], &[]);
    tx.input[0].script_sig = ScriptBuf::from_bytes(push(&high_s(&legacy_sig(&tx, &spk))));
    assert_eq!(
        verify_input(&tx, 0, &spk, AMOUNT, LEGACY_FLAGS),
        Err(ScriptError::SigHighS)
    );
}
