//! The consensus gate: a pure-Rust script interpreter for legacy scripts and SegWit v0 (P2WPKH, P2WSH), after Bitcoin
//! Core 26's `interpreter.cpp` (`EvalScript`, `VerifyScript`, `VerifyWitnessProgram`). Every spend the crate builds is
//! run through it before it is handed out; the tests hold it against Core's own `libbitcoinconsensus` (26.0) on
//! random scripts and on every spend shape.
//!
//! What the PQSB locks need and the earlier interpreter (`origin/feat/quantum-copy`) lacked:
//! - `OP_CODESEPARATOR`: the script code of a signature check begins after the last executed separator; legacy
//!   digests serialise it with every separator left out, BIP 143 keeps them.
//! - FindAndDelete in legacy `OP_CHECKSIG` and `OP_CHECKMULTISIG`: every signature checked is deleted from the script
//!   code before it is signed over (not in SegWit).
//! - SegWit v0: the witness program, P2WSH's script hash, the witness stack's item size, the implied clean stack,
//!   BIP 143 digests.
//!
//! Flow control, the arithmetic, the stack and hash opcodes and `OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`
//! follow Core too, so the differential tests can run any script. Taproot (witness v1) is out of scope: a v1 program
//! under the taproot flag is refused as [`ScriptError::Unsupported`], never accepted.

use bitcoin::hashes::{hash160, ripemd160, sha1, sha256, sha256d, Hash};
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::Transaction;

use crate::ec;
use crate::script::{
    count, int, is_minimal_push, is_strict_der, strip_separators, tokenize, tokenize_prefix, Token,
    MAX_ELEMENT_SIZE, MAX_OPS,
};
use crate::tx::{bip143_digest, legacy_digest};

/// Verification flags, Core's `SCRIPT_VERIFY_*`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "one bool per Core flag, as Core names them"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    /// BIP 16.
    pub p2sh: bool,
    /// Canonical signature and key encodings.
    pub strictenc: bool,
    /// BIP 66.
    pub dersig: bool,
    /// Low S.
    pub low_s: bool,
    /// BIP 147.
    pub nulldummy: bool,
    /// The scriptSig is pushes only.
    pub sigpushonly: bool,
    /// Minimal pushes and numbers.
    pub minimaldata: bool,
    /// Upgradable NOPs fail.
    pub discourage_upgradable_nops: bool,
    /// One item left.
    pub cleanstack: bool,
    /// BIP 65.
    pub checklocktimeverify: bool,
    /// BIP 112.
    pub checksequenceverify: bool,
    /// BIP 141.
    pub witness: bool,
    /// Witness versions above 0 fail.
    pub discourage_upgradable_witness_program: bool,
    /// `OP_IF`'s argument is empty or `0x01` in SegWit.
    pub minimalif: bool,
    /// A failed check's signature is empty.
    pub nullfail: bool,
    /// Compressed keys in SegWit.
    pub witness_pubkeytype: bool,
    /// No `OP_CODESEPARATOR` and no FindAndDelete match in legacy scripts.
    pub const_scriptcode: bool,
    /// BIP 341/342: a v1 program of 32 bytes is taproot.
    pub taproot: bool,
}

impl Flags {
    /// The consensus rules in force on every network the vaults use (Core's `GetBlockScriptFlags` at the tip).
    pub const CONSENSUS: Self = Self {
        p2sh: true,
        strictenc: false,
        dersig: true,
        low_s: false,
        nulldummy: true,
        sigpushonly: false,
        minimaldata: false,
        discourage_upgradable_nops: false,
        cleanstack: false,
        checklocktimeverify: true,
        checksequenceverify: true,
        witness: true,
        discourage_upgradable_witness_program: false,
        minimalif: false,
        nullfail: false,
        witness_pubkeytype: false,
        const_scriptcode: false,
        taproot: true,
    };

    /// The script part of Core's standard policy (`STANDARD_SCRIPT_VERIFY_FLAGS`): what a relayed spend meets.
    pub const STANDARD: Self = Self {
        strictenc: true,
        low_s: true,
        sigpushonly: true,
        minimaldata: true,
        discourage_upgradable_nops: true,
        cleanstack: true,
        discourage_upgradable_witness_program: true,
        minimalif: true,
        nullfail: true,
        witness_pubkeytype: true,
        const_scriptcode: true,
        ..Self::CONSENSUS
    };

    /// As `libbitcoinconsensus` takes them (`bitcoinconsensus_SCRIPT_FLAGS_VERIFY_*`); only the flags it knows.
    pub fn consensus_bits(self) -> u32 {
        let mut b = 0u32;
        let mut set = |on: bool, bit: u32| {
            if on {
                b |= bit;
            }
        };
        set(self.p2sh, 1 << 0);
        set(self.dersig, 1 << 2);
        set(self.nulldummy, 1 << 4);
        set(self.checklocktimeverify, 1 << 9);
        set(self.checksequenceverify, 1 << 10);
        set(self.witness, 1 << 11);
        set(self.taproot, 1 << 17);
        b
    }
}

/// Why a script fails, Core's `ScriptError_t` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "Core's names")]
pub enum ScriptError {
    EvalFalse,
    OpReturn,
    ScriptSize,
    PushSize,
    OpCount,
    StackSize,
    SigCount,
    PubkeyCount,
    Verify,
    EqualVerify,
    CheckMultisigVerify,
    CheckSigVerify,
    NumEqualVerify,
    BadOpcode,
    DisabledOpcode,
    InvalidStackOperation,
    InvalidAltstackOperation,
    UnbalancedConditional,
    NegativeLocktime,
    UnsatisfiedLocktime,
    SigHashtype,
    SigDer,
    MinimalData,
    SigPushonly,
    SigHighS,
    SigNulldummy,
    PubkeyType,
    CleanStack,
    MinimalIf,
    SigNullfail,
    DiscourageUpgradableNops,
    DiscourageUpgradableWitnessProgram,
    WitnessProgramWrongLength,
    WitnessProgramWitnessEmpty,
    WitnessProgramMismatch,
    WitnessMalleated,
    WitnessMalleatedP2sh,
    WitnessUnexpected,
    WitnessPubkeyType,
    OpCodeseparator,
    SigFindAndDelete,
    /// A script number that does not decode (Core's `scriptnum_error`, `SCRIPT_ERR_UNKNOWN_ERROR`).
    UnknownError,
    /// Outside what this gate runs (taproot); never an acceptance.
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigVersion {
    Base,
    WitnessV0,
}

/// What a signature check signs: the spending transaction, the input and its value.
struct Checker<'a> {
    tx: &'a Transaction,
    index: usize,
    amount: u64,
    secp: Secp256k1<VerifyOnly>,
}

impl Checker<'_> {
    fn check_ecdsa(&self, sig: &[u8], pubkey: &[u8], script_code: &[u8], sv: SigVersion) -> bool {
        let Some((&ht, body)) = sig.split_last() else {
            return false;
        };
        let z = match sv {
            SigVersion::Base => legacy_digest(
                self.tx,
                self.index,
                &strip_separators(script_code),
                u32::from(ht),
            ),
            SigVersion::WitnessV0 => {
                bip143_digest(self.tx, self.index, script_code, self.amount, u32::from(ht))
            }
        };
        z.is_ok_and(|z| ec::verify_consensus(&self.secp, pubkey, body, &z))
    }

    fn check_locktime(&self, lock: i64) -> bool {
        let tx_lock = i64::from(self.tx.lock_time.to_consensus_u32());
        let threshold = 500_000_000i64;
        if (tx_lock < threshold) != (lock < threshold) || lock > tx_lock {
            return false;
        }
        self.tx
            .input
            .get(self.index)
            .is_some_and(|i| i.sequence.0 != 0xFFFF_FFFF)
    }

    fn check_sequence(&self, seq: i64) -> bool {
        const DISABLE: i64 = 1 << 31;
        const TYPE: i64 = 1 << 22;
        const MASK: i64 = TYPE | 0xffff;
        let Some(input) = self.tx.input.get(self.index) else {
            return false;
        };
        let tx_seq = i64::from(input.sequence.0);
        if self.tx.version.0.cast_unsigned() < 2 || tx_seq & DISABLE != 0 {
            return false;
        }
        let (a, b) = (seq & MASK, tx_seq & MASK);
        if (a < TYPE) != (b < TYPE) {
            return false;
        }
        a <= b
    }
}

/// Core's `CastToBool`.
fn as_bool(v: &[u8]) -> bool {
    match v.split_last() {
        None => false,
        Some((last, rest)) => rest.iter().any(|b| *b != 0) || (*last != 0 && *last != 0x80),
    }
}

/// `CScriptNum(v, require_minimal, max_len)`.
fn script_num(v: &[u8], minimal: bool, max_len: usize) -> Result<i64, ScriptError> {
    if v.len() > max_len {
        return Err(ScriptError::UnknownError);
    }
    if minimal {
        if let Some((last, rest)) = v.split_last() {
            if last.trailing_zeros() >= 7 && rest.last().is_none_or(|b| b & 0x80 == 0) {
                return Err(ScriptError::UnknownError);
            }
        }
    }
    Ok(crate::script::decode_num(v))
}

/// `CScriptNum::getint`.
fn getint(v: i64) -> i64 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX))
}

fn encode(v: i64) -> Vec<u8> {
    crate::script::encode_num(v)
}

/// `IsDefinedHashtypeSignature`.
fn defined_hashtype(sig: &[u8]) -> bool {
    sig.last().is_some_and(|ht| (1..=3).contains(&(ht & !0x80)))
}

const DISABLED: [u8; 15] = [
    0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99,
];

struct Machine<'c, 'a> {
    stack: Vec<Vec<u8>>,
    alt: Vec<Vec<u8>>,
    flags: Flags,
    checker: &'c Checker<'a>,
}

impl Machine<'_, '_> {
    fn top(&self, depth: usize) -> Result<&Vec<u8>, ScriptError> {
        self.stack
            .len()
            .checked_sub(depth)
            .and_then(|i| self.stack.get(i))
            .ok_or(ScriptError::InvalidStackOperation)
    }

    fn need(&self, n: usize) -> Result<(), ScriptError> {
        if self.stack.len() < n {
            Err(ScriptError::InvalidStackOperation)
        } else {
            Ok(())
        }
    }

    fn pop(&mut self) -> Result<Vec<u8>, ScriptError> {
        self.stack.pop().ok_or(ScriptError::InvalidStackOperation)
    }

    fn sig_encoding(&self, sig: &[u8]) -> Result<(), ScriptError> {
        if sig.is_empty() {
            return Ok(());
        }
        let f = self.flags;
        if (f.dersig || f.low_s || f.strictenc) && !is_strict_der(sig) {
            return Err(ScriptError::SigDer);
        }
        if f.low_s && ec::is_high_s(sig) {
            return Err(ScriptError::SigHighS);
        }
        if f.strictenc && !defined_hashtype(sig) {
            return Err(ScriptError::SigHashtype);
        }
        Ok(())
    }

    fn key_encoding(&self, key: &[u8], sv: SigVersion) -> Result<(), ScriptError> {
        if self.flags.strictenc && !ec::is_strict_pubkey(key) {
            return Err(ScriptError::PubkeyType);
        }
        let compressed = matches!((key.len(), key.first()), (33, Some(0x02 | 0x03)));
        if self.flags.witness_pubkeytype && sv == SigVersion::WitnessV0 && !compressed {
            return Err(ScriptError::WitnessPubkeyType);
        }
        Ok(())
    }

    /// `FindAndDelete` of each signature's push; refused under CONST_SCRIPTCODE when one matches.
    fn delete_sigs(
        &self,
        code: &mut Vec<u8>,
        sigs: &[Vec<u8>],
        sv: SigVersion,
    ) -> Result<(), ScriptError> {
        if sv != SigVersion::Base {
            return Ok(());
        }
        for sig in sigs {
            let after = crate::script::find_and_delete(code, sig);
            if after.len() != code.len() && self.flags.const_scriptcode {
                return Err(ScriptError::SigFindAndDelete);
            }
            *code = after;
        }
        Ok(())
    }

    fn eval(&mut self, script: &[u8], sv: SigVersion) -> Result<(), ScriptError> {
        if script.len() > crate::script::MAX_SCRIPT_SIZE {
            return Err(ScriptError::ScriptSize);
        }
        // Core runs the ops before an element that does not decode, then fails on it.
        let (tokens, bad) = tokenize_prefix(script);
        self.run_tokens(script, &tokens, sv, bad.is_some())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "EvalScript's one switch, as Core writes it"
    )]
    #[allow(
        clippy::cognitive_complexity,
        reason = "EvalScript's one switch, as Core writes it"
    )]
    fn run_tokens(
        &mut self,
        script: &[u8],
        tokens: &[Token<'_>],
        sv: SigVersion,
        truncated: bool,
    ) -> Result<(), ScriptError> {
        let f = self.flags;
        let mut exec: Vec<bool> = Vec::new();
        let mut ops = 0usize;
        let mut code_start = 0usize;
        for t in tokens {
            let running = exec.iter().all(|b| *b);
            let op = t.op;
            if let Some(data) = t.data {
                if data.len() > MAX_ELEMENT_SIZE {
                    return Err(ScriptError::PushSize);
                }
            }
            if op > 0x60 {
                ops += 1;
                if ops > MAX_OPS {
                    return Err(ScriptError::OpCount);
                }
            }
            if DISABLED.contains(&op) {
                return Err(ScriptError::DisabledOpcode);
            }
            if op == 0xab && sv == SigVersion::Base && f.const_scriptcode {
                return Err(ScriptError::OpCodeseparator);
            }
            if running && op <= 0x4e {
                if f.minimaldata && !is_minimal_push(t) {
                    return Err(ScriptError::MinimalData);
                }
                self.stack.push(t.data.unwrap_or_default().to_vec());
            } else if running || (0x63..=0x68).contains(&op) {
                match op {
                    0x4f => self.stack.push(encode(-1)),
                    0x51..=0x60 => self.stack.push(encode(i64::from(op) - 0x50)),
                    0x61 => {}
                    0xb1 => {
                        if f.checklocktimeverify {
                            let v = script_num(self.top(1)?, f.minimaldata, 5)?;
                            if v < 0 {
                                return Err(ScriptError::NegativeLocktime);
                            }
                            if !self.checker.check_locktime(v) {
                                return Err(ScriptError::UnsatisfiedLocktime);
                            }
                        }
                    }
                    0xb2 => {
                        if f.checksequenceverify {
                            let v = script_num(self.top(1)?, f.minimaldata, 5)?;
                            if v < 0 {
                                return Err(ScriptError::NegativeLocktime);
                            }
                            if v & (1 << 31) == 0 && !self.checker.check_sequence(v) {
                                return Err(ScriptError::UnsatisfiedLocktime);
                            }
                        }
                    }
                    0xb0 | 0xb3..=0xb9 => {
                        if f.discourage_upgradable_nops {
                            return Err(ScriptError::DiscourageUpgradableNops);
                        }
                    }
                    0x63 | 0x64 => {
                        let mut value = false;
                        if running {
                            let v = self
                                .top(1)
                                .map_err(|_| ScriptError::UnbalancedConditional)?;
                            if sv == SigVersion::WitnessV0
                                && f.minimalif
                                && (v.len() > 1 || (v.len() == 1 && v.first() != Some(&1)))
                            {
                                return Err(ScriptError::MinimalIf);
                            }
                            value = as_bool(v);
                            if op == 0x64 {
                                value = !value;
                            }
                            self.stack.pop();
                        }
                        exec.push(value);
                    }
                    0x67 => {
                        let last = exec.last_mut().ok_or(ScriptError::UnbalancedConditional)?;
                        *last = !*last;
                    }
                    0x68 => {
                        exec.pop().ok_or(ScriptError::UnbalancedConditional)?;
                    }
                    0x69 => {
                        let v = self.top(1)?;
                        if as_bool(v) {
                            self.stack.pop();
                        } else {
                            return Err(ScriptError::Verify);
                        }
                    }
                    0x6a => return Err(ScriptError::OpReturn),
                    0x6b => {
                        let v = self.pop()?;
                        self.alt.push(v);
                    }
                    0x6c => {
                        let v = self
                            .alt
                            .pop()
                            .ok_or(ScriptError::InvalidAltstackOperation)?;
                        self.stack.push(v);
                    }
                    0x6d => {
                        self.need(2)?;
                        self.stack.truncate(self.stack.len() - 2);
                    }
                    0x6e => {
                        let (a, b) = (self.top(2)?.clone(), self.top(1)?.clone());
                        self.stack.extend([a, b]);
                    }
                    0x6f => {
                        let (a, b, c) = (
                            self.top(3)?.clone(),
                            self.top(2)?.clone(),
                            self.top(1)?.clone(),
                        );
                        self.stack.extend([a, b, c]);
                    }
                    0x70 => {
                        let (a, b) = (self.top(4)?.clone(), self.top(3)?.clone());
                        self.stack.extend([a, b]);
                    }
                    0x71 => {
                        self.need(6)?;
                        let at = self.stack.len() - 6;
                        let moved: Vec<Vec<u8>> = self.stack.drain(at..at + 2).collect();
                        self.stack.extend(moved);
                    }
                    0x72 => {
                        self.need(4)?;
                        let at = self.stack.len() - 4;
                        let moved: Vec<Vec<u8>> = self.stack.drain(at..at + 2).collect();
                        self.stack.extend(moved);
                    }
                    0x73 => {
                        let v = self.top(1)?.clone();
                        if as_bool(&v) {
                            self.stack.push(v);
                        }
                    }
                    0x74 => self.stack.push(encode(int(self.stack.len()))),
                    0x75 => {
                        self.pop()?;
                    }
                    0x76 => {
                        let v = self.top(1)?.clone();
                        self.stack.push(v);
                    }
                    0x77 => {
                        self.need(2)?;
                        let at = self.stack.len() - 2;
                        self.stack.remove(at);
                    }
                    0x78 => {
                        let v = self.top(2)?.clone();
                        self.stack.push(v);
                    }
                    0x79 | 0x7a => {
                        self.need(2)?;
                        let n = getint(script_num(self.top(1)?, f.minimaldata, 4)?);
                        self.stack.pop();
                        let len = int(self.stack.len());
                        if n < 0 || n >= len {
                            return Err(ScriptError::InvalidStackOperation);
                        }
                        let at = count(len - 1 - n);
                        let v = if op == 0x7a {
                            self.stack.remove(at)
                        } else {
                            self.stack.get(at).cloned().unwrap_or_default()
                        };
                        self.stack.push(v);
                    }
                    0x7b => {
                        self.need(3)?;
                        let at = self.stack.len() - 3;
                        let v = self.stack.remove(at);
                        self.stack.push(v);
                    }
                    0x7c => {
                        self.need(2)?;
                        let len = self.stack.len();
                        self.stack.swap(len - 1, len - 2);
                    }
                    0x7d => {
                        self.need(2)?;
                        let v = self.top(1)?.clone();
                        let at = self.stack.len() - 2;
                        self.stack.insert(at, v);
                    }
                    0x82 => {
                        let n = int(self.top(1)?.len());
                        self.stack.push(encode(n));
                    }
                    0x87 | 0x88 => {
                        self.need(2)?;
                        let (b, a) = (self.pop()?, self.pop()?);
                        let eq = a == b;
                        self.stack.push(if eq { vec![1] } else { vec![] });
                        if op == 0x88 {
                            if eq {
                                self.stack.pop();
                            } else {
                                return Err(ScriptError::EqualVerify);
                            }
                        }
                    }
                    0x8b..=0x92 => {
                        self.need(1)?;
                        let v = script_num(self.top(1)?, f.minimaldata, 4)?;
                        let r = match op {
                            0x8b => v + 1,
                            0x8c => v - 1,
                            0x8f => -v,
                            0x90 => v.abs(),
                            0x91 => i64::from(v == 0),
                            _ => i64::from(v != 0),
                        };
                        self.stack.pop();
                        self.stack.push(encode(r));
                    }
                    0x93 | 0x94 | 0x9a..=0xa4 => {
                        self.need(2)?;
                        let a = script_num(self.top(2)?, f.minimaldata, 4)?;
                        let b = script_num(self.top(1)?, f.minimaldata, 4)?;
                        let r = match op {
                            0x93 => a + b,
                            0x94 => a - b,
                            0x9a => i64::from(a != 0 && b != 0),
                            0x9b => i64::from(a != 0 || b != 0),
                            0x9c | 0x9d => i64::from(a == b),
                            0x9e => i64::from(a != b),
                            0x9f => i64::from(a < b),
                            0xa0 => i64::from(a > b),
                            0xa1 => i64::from(a <= b),
                            0xa2 => i64::from(a >= b),
                            0xa3 => a.min(b),
                            _ => a.max(b),
                        };
                        self.stack.truncate(self.stack.len() - 2);
                        self.stack.push(encode(r));
                        if op == 0x9d {
                            if as_bool(self.top(1)?) {
                                self.stack.pop();
                            } else {
                                return Err(ScriptError::NumEqualVerify);
                            }
                        }
                    }
                    0xa5 => {
                        self.need(3)?;
                        let x = script_num(self.top(3)?, f.minimaldata, 4)?;
                        let lo = script_num(self.top(2)?, f.minimaldata, 4)?;
                        let hi = script_num(self.top(1)?, f.minimaldata, 4)?;
                        self.stack.truncate(self.stack.len() - 3);
                        self.stack.push(encode(i64::from(lo <= x && x < hi)));
                    }
                    0xa6..=0xaa => {
                        let v = self.pop()?;
                        let h = match op {
                            0xa6 => ripemd160::Hash::hash(&v).to_byte_array().to_vec(),
                            0xa7 => sha1::Hash::hash(&v).to_byte_array().to_vec(),
                            0xa8 => sha256::Hash::hash(&v).to_byte_array().to_vec(),
                            0xa9 => hash160::Hash::hash(&v).to_byte_array().to_vec(),
                            _ => sha256d::Hash::hash(&v).to_byte_array().to_vec(),
                        };
                        self.stack.push(h);
                    }
                    0xab => code_start = t.pos + 1,
                    0xac | 0xad => {
                        self.need(2)?;
                        let (sig, key) = (self.top(2)?.clone(), self.top(1)?.clone());
                        let mut code = script.get(code_start..).unwrap_or_default().to_vec();
                        self.delete_sigs(&mut code, std::slice::from_ref(&sig), sv)?;
                        self.sig_encoding(&sig)?;
                        self.key_encoding(&key, sv)?;
                        let ok = self.checker.check_ecdsa(&sig, &key, &code, sv);
                        if !ok && f.nullfail && !sig.is_empty() {
                            return Err(ScriptError::SigNullfail);
                        }
                        self.stack.truncate(self.stack.len() - 2);
                        if op == 0xad {
                            if !ok {
                                return Err(ScriptError::CheckSigVerify);
                            }
                        } else {
                            self.stack.push(if ok { vec![1] } else { vec![] });
                        }
                    }
                    0xae | 0xaf => {
                        let ok = self.checkmultisig(script, code_start, sv, &mut ops)?;
                        if op == 0xaf {
                            if !ok {
                                return Err(ScriptError::CheckMultisigVerify);
                            }
                        } else {
                            self.stack.push(if ok { vec![1] } else { vec![] });
                        }
                    }
                    _ => return Err(ScriptError::BadOpcode),
                }
            }
            if self.stack.len() + self.alt.len() > crate::script::MAX_STACK {
                return Err(ScriptError::StackSize);
            }
        }
        if truncated {
            return Err(ScriptError::BadOpcode);
        }
        if !exec.is_empty() {
            return Err(ScriptError::UnbalancedConditional);
        }
        Ok(())
    }

    /// `OP_CHECKMULTISIG` as Core runs it; the result, not yet pushed.
    fn checkmultisig(
        &mut self,
        script: &[u8],
        code_start: usize,
        sv: SigVersion,
        ops: &mut usize,
    ) -> Result<bool, ScriptError> {
        let f = self.flags;
        let mut i = 1usize;
        self.need(i)?;
        let mut keys = getint(script_num(self.top(i)?, f.minimaldata, 4)?);
        if !(0..=20).contains(&keys) {
            return Err(ScriptError::PubkeyCount);
        }
        *ops += count(keys);
        if *ops > MAX_OPS {
            return Err(ScriptError::OpCount);
        }
        i += 1;
        let mut ikey = i;
        let mut ikey2 = count(keys) + 2;
        i += count(keys);
        self.need(i)?;
        let mut sigs = getint(script_num(self.top(i)?, f.minimaldata, 4)?);
        if sigs < 0 || sigs > keys {
            return Err(ScriptError::SigCount);
        }
        i += 1;
        let mut isig = i;
        i += count(sigs);
        self.need(i)?;
        let mut code = script.get(code_start..).unwrap_or_default().to_vec();
        let all_sigs: Vec<Vec<u8>> = (0..count(sigs))
            .map(|k| self.top(isig + k).cloned())
            .collect::<Result<_, _>>()?;
        self.delete_sigs(&mut code, &all_sigs, sv)?;
        let mut ok = true;
        while ok && sigs > 0 {
            let sig = self.top(isig)?.clone();
            let key = self.top(ikey)?.clone();
            self.sig_encoding(&sig)?;
            self.key_encoding(&key, sv)?;
            if self.checker.check_ecdsa(&sig, &key, &code, sv) {
                isig += 1;
                sigs -= 1;
            }
            ikey += 1;
            keys -= 1;
            if sigs > keys {
                ok = false;
            }
        }
        while i > 1 {
            i -= 1;
            if !ok && f.nullfail && ikey2 == 0 && !self.top(1)?.is_empty() {
                return Err(ScriptError::SigNullfail);
            }
            ikey2 = ikey2.saturating_sub(1);
            self.pop()?;
        }
        let dummy = self.pop()?;
        if f.nulldummy && !dummy.is_empty() {
            return Err(ScriptError::SigNulldummy);
        }
        Ok(ok)
    }
}

/// `IsPushOnly`: every op at or below `OP_16`, and the script decodes.
fn is_push_only(script: &[u8]) -> bool {
    tokenize(script).is_ok_and(|t| t.iter().all(|x| x.op <= 0x60))
}

/// `(version, program)` of a witness program scriptPubKey.
fn witness_program(spk: &[u8]) -> Option<(u8, &[u8])> {
    let (&v, rest) = spk.split_first()?;
    let (&len, program) = rest.split_first()?;
    let version = match v {
        0 => 0,
        0x51..=0x60 => v - 0x50,
        _ => return None,
    };
    ((4..=42).contains(&spk.len()) && usize::from(len) == program.len())
        .then_some((version, program))
}

fn is_p2sh(spk: &[u8]) -> bool {
    spk.len() == 23
        && spk.first() == Some(&0xa9)
        && spk.get(1) == Some(&0x14)
        && spk.last() == Some(&0x87)
}

fn run_witness(
    checker: &Checker<'_>,
    flags: Flags,
    witness: &[Vec<u8>],
    version: u8,
    program: &[u8],
    in_p2sh: bool,
) -> Result<(), ScriptError> {
    if version == 0 {
        let (script, stack): (Vec<u8>, Vec<Vec<u8>>) = match program.len() {
            32 => {
                let Some((script, rest)) = witness.split_last() else {
                    return Err(ScriptError::WitnessProgramWitnessEmpty);
                };
                if sha256::Hash::hash(script).to_byte_array().as_slice() != program {
                    return Err(ScriptError::WitnessProgramMismatch);
                }
                (script.clone(), rest.to_vec())
            }
            20 => {
                if witness.len() != 2 {
                    return Err(ScriptError::WitnessProgramMismatch);
                }
                let mut s = vec![0x76, 0xa9, 0x14];
                s.extend_from_slice(program);
                s.extend([0x88, 0xac]);
                (s, witness.to_vec())
            }
            _ => return Err(ScriptError::WitnessProgramWrongLength),
        };
        if stack.iter().any(|x| x.len() > MAX_ELEMENT_SIZE) {
            return Err(ScriptError::PushSize);
        }
        let mut m = Machine {
            stack,
            alt: Vec::new(),
            flags,
            checker,
        };
        m.eval(&script, SigVersion::WitnessV0)?;
        if m.stack.len() != 1 {
            return Err(ScriptError::CleanStack);
        }
        if !m.stack.first().is_some_and(|v| as_bool(v)) {
            return Err(ScriptError::EvalFalse);
        }
        return Ok(());
    }
    if version == 1 && program.len() == 32 && !in_p2sh {
        return if flags.taproot {
            Err(ScriptError::Unsupported)
        } else {
            Ok(())
        };
    }
    if flags.discourage_upgradable_witness_program {
        return Err(ScriptError::DiscourageUpgradableWitnessProgram);
    }
    Ok(())
}

/// Core's `VerifyScript` for input `index` of `tx`, spending an output of `amount` sats locked by `script_pubkey`.
pub fn verify_input(
    tx: &Transaction,
    index: usize,
    script_pubkey: &[u8],
    amount: u64,
    flags: Flags,
) -> Result<(), ScriptError> {
    let input = tx.input.get(index).ok_or(ScriptError::UnknownError)?;
    let checker = Checker {
        tx,
        index,
        amount,
        secp: Secp256k1::verification_only(),
    };
    let script_sig = input.script_sig.as_bytes();
    let witness: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
    if flags.sigpushonly && !is_push_only(script_sig) {
        return Err(ScriptError::SigPushonly);
    }
    let mut m = Machine {
        stack: Vec::new(),
        alt: Vec::new(),
        flags,
        checker: &checker,
    };
    m.eval(script_sig, SigVersion::Base)?;
    let copy = if flags.p2sh {
        m.stack.clone()
    } else {
        Vec::new()
    };
    m.alt.clear();
    m.eval(script_pubkey, SigVersion::Base)?;
    if !m.stack.last().is_some_and(|v| as_bool(v)) {
        return Err(ScriptError::EvalFalse);
    }
    let mut had_witness = false;
    if flags.witness {
        if let Some((version, program)) = witness_program(script_pubkey) {
            had_witness = true;
            if !script_sig.is_empty() {
                return Err(ScriptError::WitnessMalleated);
            }
            run_witness(&checker, flags, &witness, version, program, false)?;
            m.stack.truncate(1);
        }
    }
    if flags.p2sh && is_p2sh(script_pubkey) {
        if !is_push_only(script_sig) {
            return Err(ScriptError::SigPushonly);
        }
        m.stack = copy;
        m.alt.clear();
        let redeem = m.pop().map_err(|_| ScriptError::EvalFalse)?;
        m.eval(&redeem, SigVersion::Base)?;
        if !m.stack.last().is_some_and(|v| as_bool(v)) {
            return Err(ScriptError::EvalFalse);
        }
        if flags.witness {
            if let Some((version, program)) = witness_program(&redeem) {
                had_witness = true;
                if script_sig != crate::script::push(&redeem).as_slice() {
                    return Err(ScriptError::WitnessMalleatedP2sh);
                }
                run_witness(&checker, flags, &witness, version, program, true)?;
                m.stack.truncate(1);
            }
        }
    }
    if flags.cleanstack && m.stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    if flags.witness && !had_witness && !witness.is_empty() {
        return Err(ScriptError::WitnessUnexpected);
    }
    Ok(())
}
