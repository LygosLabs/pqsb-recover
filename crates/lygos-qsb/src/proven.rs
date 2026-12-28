//! The SegWit witness scripts as the Lean proofs write them, rebuilt here with no help from the builders in
//! [`crate::pins`] and [`crate::tags`], so a funding is checked against bytes the proof is about before anything pays
//! a vault (docs/business-logic/quantum-vaults.md, "The script check before funding").
//!
//! - `tags-80`: `PQSB/Script/Tag113Certificates.lean` (pqsb-lean 31d0071), `tag113Script_d80_bytes`. For any 113
//!   commitments of 20 bytes and any 33-byte key the script is the commitments pushed last first (`0x14 <C_j>`, j from
//!   113 down to 1), then the 278 bytes of [`TAGS80_BODY`], then `0x21 <key> OP_CHECKSIG`. The body is a constant: the
//!   kernel checks `tag113PickPhase ++ segwitDropPool 102 ++ segwitGatesFrom tag113D80 0 = tag113BodyD80Expected`, and
//!   [`TAGS80_BODY`] is that constant copied byte for byte.
//! - `pins-80`: `PQSB/Script/SegwitBytecode.lean`, `segwitPinScript` (the script Standard's theorems are about), with
//!   N = 79, h = 9, p = 4 and the layout's lengths: the commitments pushed last first, `segwitPickStep` for each
//!   position (its depths in closed form), `segwitDropPool`, `segwitGate` for each position, the key. No kernel
//!   certificate fixes a pins-80 script's bytes the way `tag113Script_d80_bytes` does for tags-80, so this is the
//!   definition transcribed: tests hold it to the builder and to Espresso's vectors.
//!
//! `mpins-80-dev` has no Lean script and no new vault of it is ever made; legacy is out of scope.

use bitcoin::hashes::{sha256, Hash};

use crate::kind::{PinRule, PinsLayout};
use crate::QsbError;

const OP_0: u8 = 0x00;
const OP_2DROP: u8 = 0x6d;
const OP_DROP: u8 = 0x75;
const OP_OVER: u8 = 0x78;
const OP_PICK: u8 = 0x79;
const OP_ROLL: u8 = 0x7a;
const OP_SIZE: u8 = 0x82;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_ADD: u8 = 0x93;
const OP_RIPEMD160: u8 = 0xa6;
const OP_HASH160: u8 = 0xa9;
const OP_CODESEPARATOR: u8 = 0xab;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;

/// Commitments in a tags-80 pool (`Fin 113`).
pub const TAGS80_N: usize = 113;

/// T's lengths by position at level 80 (`tag113D80`): 56 bytes, then seven of 59.
pub const TAGS80_D: [u8; 8] = [56, 59, 59, 59, 59, 59, 59, 59];

/// `tag113BodyD80Expected` (`PQSB/Script/Tag113Certificates.lean`, pqsb-lean 31d0071): the 278 bytes between the
/// commitments and the key of every tags-80 script. Copied from the certificate; the test
/// `the_body_is_leans_certificate` holds it to the derived vault Lean certifies whole (`vec_deriv_0`, sha256
/// `5b27fcdf…`), and `the_body_matches_the_lean_file` to the file itself when `PQSB_LEAN_DIR` names it.
pub const TAGS80_BODY: [u8; 278] = [
    0x02, 0x8f, 0x00, 0x7a, 0x01, 0x77, 0x7a, 0x01, 0x73, 0x7a, 0x6f, 0x94, 0x94, 0x7a, 0x02, 0x9b,
    0x00, 0x7a, 0xa6, 0x88, 0x7a, 0x01, 0x73, 0x79, 0xa9, 0x88, 0x7a, 0x01, 0x75, 0x79, 0xa9, 0x88,
    0x02, 0x86, 0x00, 0x7a, 0x01, 0x78, 0x7a, 0x6e, 0x94, 0x90, 0x7a, 0x02, 0x95, 0x00, 0x7a, 0xa6,
    0x88, 0x7a, 0x01, 0x78, 0x79, 0xa9, 0x88, 0x01, 0x7f, 0x7a, 0x01, 0x7b, 0x7a, 0x6e, 0x94, 0x90,
    0x7a, 0x02, 0x91, 0x00, 0x7a, 0xa6, 0x88, 0x7a, 0x01, 0x7b, 0x79, 0xa9, 0x88, 0x7a, 0x01, 0x7d,
    0x79, 0xa9, 0x88, 0x7a, 0x01, 0x7f, 0x79, 0xa9, 0x88, 0x7a, 0x02, 0x81, 0x00, 0x79, 0xa9, 0x88,
    0x02, 0x83, 0x00, 0x7a, 0x7a, 0x02, 0x84, 0x00, 0x79, 0xa9, 0x88, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d,
    0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d,
    0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d,
    0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x78, 0x53,
    0x79, 0xad, 0x53, 0x79, 0x82, 0x01, 0x38, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79,
    0xad, 0x53, 0x79, 0x82, 0x01, 0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad,
    0x53, 0x79, 0x82, 0x01, 0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad, 0x53,
    0x79, 0x82, 0x01, 0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad, 0x53, 0x79,
    0x82, 0x01, 0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad, 0x53, 0x79, 0x82,
    0x01, 0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad, 0x53, 0x79, 0x82, 0x01,
    0x3b, 0x88, 0x78, 0xad, 0xab, 0xad, 0xad, 0x78, 0x53, 0x79, 0xad, 0x53, 0x79, 0x82, 0x01, 0x3b,
    0x88, 0x78, 0xad, 0xab, 0xad, 0xad,
];

/// Where position 0's length sits in the body: `OP_SIZE 0x01 <56>` of its gate. `tag113BodyDTestExpected`, every T
/// at 59 (`tags-test`), is [`TAGS80_BODY`] with 59 there and nothing else changed.
const TAGS_BODY_D0: usize = 166;

/// The body for these lengths: level 80's, or under test builds `tags-test`'s (every T at 59,
/// `tag113BodyDTestExpected`, also kernel-checked). Any other is refused: no proof is about it.
fn tags_body(limits: &[u8]) -> Result<[u8; 278], QsbError> {
    if limits == TAGS80_D {
        return Ok(TAGS80_BODY);
    }
    #[cfg(any(test, feature = "test-lengths"))]
    if limits == [59; 8] {
        let mut body = TAGS80_BODY;
        if let Some(d0) = body.get_mut(TAGS_BODY_D0) {
            *d0 = 59;
        }
        return Ok(body);
    }
    let _ = TAGS_BODY_D0;
    Err(QsbError::Setup(
        "tags-80: no proven script for these lengths".into(),
    ))
}

/// The tags-80 script of `tag113Script_d80_bytes`: `coms` are `C_1 .. C_113` in pool order (entry j at index j - 1),
/// pushed `C_113` first so `C_1` ends nearest the top.
pub fn tags_script(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
) -> Result<Vec<u8>, QsbError> {
    if coms.len() != TAGS80_N {
        return Err(QsbError::Setup("tags-80 takes 113 commitments".into()));
    }
    let body = tags_body(limits)?;
    let mut s = Vec::with_capacity(TAGS80_N * 21 + body.len() + 35);
    for c in coms.iter().rev() {
        s.push(0x14);
        s.extend_from_slice(c);
    }
    s.extend_from_slice(&body);
    s.push(0x21);
    s.extend_from_slice(pubkey);
    s.push(OP_CHECKSIG);
    Ok(s)
}

/// Lean's `encodeNum` for a natural: little-endian, a zero byte added when the top bit is set, nothing for 0.
fn encode_num(v: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut v = v;
    while v > 0 {
        out.push(u8::try_from(v & 0xff).unwrap_or_default());
        v >>= 8;
    }
    if out.last().is_some_and(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out
}

/// Lean's `encodePush` for at most 75 bytes, the only sizes these scripts push.
fn encode_push(b: &[u8]) -> Result<Vec<u8>, QsbError> {
    if b.is_empty() {
        return Ok(vec![OP_0]);
    }
    let n = u8::try_from(b.len())
        .ok()
        .filter(|n| *n <= 75)
        .ok_or_else(|| QsbError::Setup("a push past 75 bytes".into()))?;
    let mut out = vec![n];
    out.extend_from_slice(b);
    Ok(out)
}

/// Lean's `encodeSmallInt`.
fn small_int(v: usize) -> Result<Vec<u8>, QsbError> {
    match u8::try_from(v) {
        Ok(0) => Ok(vec![OP_0]),
        Ok(n @ 1..=16) => Ok(vec![0x50 + n]),
        _ => encode_push(&encode_num(v)),
    }
}

/// `segwitPickStep N p i`.
fn pick_step(n: usize, p: usize, i: usize, s: &mut Vec<u8>) -> Result<(), QsbError> {
    let under = || QsbError::Setup("pins: a depth under the pool".into());
    let pool = n.checked_sub(i + i.min(p)).ok_or_else(under)?;
    let base = pool + 4 * i;
    if i < p {
        let last = (pool.checked_sub(1).ok_or_else(under)?) + 4 * i;
        s.extend(small_int(base)?);
        s.extend([OP_PICK, OP_ROLL]);
        s.extend(small_int(base + 2)?);
        s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
        s.extend(small_int(last)?);
        s.push(OP_ROLL);
        if i != 0 {
            s.extend(small_int(i)?);
            s.push(OP_ADD);
        }
        s.push(OP_ROLL);
        s.extend(small_int(last + 4)?);
        s.extend([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]);
    } else {
        s.extend(small_int(base)?);
        s.extend([OP_ROLL, OP_ROLL]);
        s.extend(small_int(base + 1)?);
        s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
    }
    Ok(())
}

/// `segwitGate limit`.
fn gate(limit: u8, s: &mut Vec<u8>) -> Result<(), QsbError> {
    s.push(OP_OVER);
    s.extend(small_int(3)?);
    s.extend([OP_PICK, OP_CHECKSIGVERIFY]);
    s.extend(small_int(3)?);
    s.extend([OP_PICK, OP_SIZE]);
    s.extend(small_int(usize::from(limit))?);
    s.extend([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY]);
    s.push(OP_CODESEPARATOR);
    s.extend([OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]);
    Ok(())
}

/// `segwitPinScript coms pub limits p`: `coms` are `C_1 .. C_N` in pool order, `limits` T's length by position.
pub fn pins_script(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
    p: usize,
) -> Result<Vec<u8>, QsbError> {
    let (n, h) = (coms.len(), limits.len());
    if p > h || n < h + p {
        return Err(QsbError::Setup("pins: more picks than the pool".into()));
    }
    let mut s = Vec::with_capacity(n * 21 + 512);
    for c in coms.iter().rev() {
        s.extend(encode_push(c)?);
    }
    for i in 0..h {
        pick_step(n, p, i, &mut s)?;
    }
    let rem = n - h - h.min(p);
    s.extend(std::iter::repeat_n(OP_2DROP, rem / 2));
    s.extend(std::iter::repeat_n(OP_DROP, rem % 2));
    for d in limits {
        gate(*d, &mut s)?;
    }
    s.extend(encode_push(pubkey)?);
    s.push(OP_CHECKSIG);
    Ok(s)
}

/// The proven script of a layout's public parts: [`tags_script`] or [`pins_script`]. `mpins-80-dev` has none.
pub fn script(
    layout: &PinsLayout,
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
) -> Result<Vec<u8>, QsbError> {
    if coms.len() != layout.n {
        return Err(QsbError::Setup("commitments of another layout".into()));
    }
    match layout.rule {
        PinRule::Tags => tags_script(coms, pubkey, &layout.d),
        PinRule::First => pins_script(coms, pubkey, &layout.d, layout.pins),
        PinRule::Multi => Err(QsbError::Setup(
            "multi-pins has no proven script, and no new vault of it is made".into(),
        )),
    }
}

/// `OP_0 PUSH32 SHA256(script)`: the P2WSH output that pays `script`.
pub fn p2wsh(script: &[u8]) -> [u8; 34] {
    let hash = sha256::Hash::hash(script).to_byte_array();
    let mut out = [0u8; 34];
    for (o, b) in out.iter_mut().zip([OP_0, 0x20].into_iter().chain(hash)) {
        *o = b;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        encode_num, small_int, tags_body, tags_script, TAGS80_BODY, TAGS80_D, TAGS_BODY_D0,
    };

    #[test]
    fn numbers_are_leans() {
        assert_eq!(encode_num(0), Vec::<u8>::new());
        assert_eq!(encode_num(0x7f), [0x7f]);
        assert_eq!(encode_num(0x80), [0x80, 0x00]);
        assert_eq!(encode_num(143), [0x8f, 0x00]);
        assert_eq!(encode_num(0x1234), [0x34, 0x12]);
        assert_eq!(small_int(0).unwrap(), [0x00]);
        assert_eq!(small_int(16).unwrap(), [0x60]);
        assert_eq!(small_int(17).unwrap(), [0x01, 0x11]);
        assert_eq!(small_int(143).unwrap(), [0x02, 0x8f, 0x00]);
    }

    #[test]
    fn the_test_body_differs_in_position_0s_length_only() {
        let test = tags_body(&[59; 8]).unwrap();
        assert_eq!(
            TAGS80_BODY.get(TAGS_BODY_D0 - 1..=TAGS_BODY_D0),
            Some(&[0x01, 56][..])
        );
        let diff: Vec<usize> = (0..278)
            .filter(|i| test.get(*i) != TAGS80_BODY.get(*i))
            .collect();
        assert_eq!(diff, [TAGS_BODY_D0]);
        assert!(tags_body(&[59, 56, 59, 59, 59, 59, 59, 59]).is_err());
        assert!(tags_script(&[[0; 20]; 112], &[2; 33], &TAGS80_D).is_err());
    }
}
