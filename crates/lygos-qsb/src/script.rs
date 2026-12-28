//! Bitcoin Script as the locks build and read it: opcodes, minimal pushes and numbers, decoding, Core's
//! `FindAndDelete`, the separators, the operation count and BIP 66's strict DER rule. Ported from Espresso's
//! `qsb2/script.py` (944bc93); the decoder and `FindAndDelete` are the PQB crate's (`script_tokens.rs`, `tx.rs`).

use crate::QsbError;

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_PUSHDATA4: u8 = 0x4e;
pub const OP_1NEGATE: u8 = 0x4f;
pub const OP_1: u8 = 0x51;
pub const OP_16: u8 = 0x60;
pub const OP_RETURN: u8 = 0x6a;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_2DUP: u8 = 0x6e;
pub const OP_DEPTH: u8 = 0x74;
pub const OP_DROP: u8 = 0x75;
pub const OP_DUP: u8 = 0x76;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ABS: u8 = 0x90;
pub const OP_ADD: u8 = 0x93;
pub const OP_SUB: u8 = 0x94;
pub const OP_MIN: u8 = 0xa3;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_SHA1: u8 = 0xa7;
pub const OP_SHA256: u8 = 0xa8;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
pub const OP_CHECKMULTISIG: u8 = 0xae;
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

/// Core's limits (`script.h`).
pub const MAX_SCRIPT_SIZE: usize = 10_000;
pub const MAX_ELEMENT_SIZE: usize = 520;
pub const MAX_OPS: usize = 201;
pub const MAX_STACK: usize = 1_000;

/// The shortest push of a byte string.
pub fn push(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 5);
    if n == 0 {
        out.push(OP_0);
    } else if let Some(direct) = u8::try_from(n).ok().filter(|b| *b <= 0x4b) {
        out.push(direct);
    } else if let Ok(one) = u8::try_from(n) {
        out.extend_from_slice(&[OP_PUSHDATA1, one]);
    } else if let Ok(two) = u16::try_from(n) {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&two.to_le_bytes());
    } else {
        out.push(OP_PUSHDATA4);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// A script number in its shortest form (CScriptNum).
pub fn encode_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let negative = v < 0;
    let mut abs = v.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push(u8::try_from(abs & 0xff).unwrap_or(0));
        abs >>= 8;
    }
    match out.last_mut() {
        Some(last) if *last & 0x80 != 0 => out.push(if negative { 0x80 } else { 0x00 }),
        Some(last) if negative => *last |= 0x80,
        _ => {}
    }
    out
}

/// A script number's value (no length or minimality check).
pub fn decode_num(data: &[u8]) -> i64 {
    let Some(&last) = data.last() else { return 0 };
    let mut result: i64 = 0;
    for (i, b) in data.iter().enumerate().take(8) {
        result |= i64::from(*b) << (8 * i);
    }
    if last & 0x80 != 0 {
        let top = 0x80i64 << (8 * (data.len().min(8) - 1));
        -(result & !top)
    } else {
        result
    }
}

/// A count as a script number's value (counts here are far below `i64::MAX`).
pub fn int(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A non-negative script number as a count (0 for a negative one, which no caller passes).
pub fn count(n: i64) -> usize {
    usize::try_from(n).unwrap_or(0)
}

/// The shortest push of a number: `OP_0`, `OP_1` to `OP_16`, or bytes (`num` in `script.py`).
pub fn num(v: i64) -> Vec<u8> {
    match v {
        0 => vec![OP_0],
        1..=16 => vec![OP_1 + u8::try_from(v - 1).unwrap_or(0)],
        _ => push(&encode_num(v)),
    }
}

/// A decoded script element: a data push (`data` set) or a bare opcode, at byte `pos`, `len` bytes long.
#[derive(Debug, Clone, Copy)]
pub struct Token<'a> {
    pub op: u8,
    pub data: Option<&'a [u8]>,
    pub pos: usize,
    pub len: usize,
}

/// Decode a script. `OP_0`, `OP_1NEGATE` and `OP_1..OP_16` are opcodes without data here; `0x01..0x4b` and the
/// PUSHDATAs carry data. A truncated push refuses.
pub fn tokenize(script: &[u8]) -> Result<Vec<Token<'_>>, QsbError> {
    let (tokens, bad) = tokenize_prefix(script);
    match bad {
        Some(e) => Err(e),
        None => Ok(tokens),
    }
}

/// The elements before the first that does not decode, and that element's error: what Core's `GetScriptOp` steps
/// through before it fails.
pub fn tokenize_prefix(script: &[u8]) -> (Vec<Token<'_>>, Option<QsbError>) {
    let mut tokens = Vec::new();
    match tokenize_into(script, &mut tokens) {
        Ok(()) => (tokens, None),
        Err(e) => (tokens, Some(e)),
    }
}

fn tokenize_into<'a>(script: &'a [u8], tokens: &mut Vec<Token<'a>>) -> Result<(), QsbError> {
    let mut cursor = 0usize;
    while let Some(&op) = script.get(cursor) {
        let pos = cursor;
        cursor += 1;
        let (header, length) = match op {
            0x01..=0x4b => (0, Some(usize::from(op))),
            OP_PUSHDATA1 => (1, Some(usize::from(read_le::<1>(script, cursor, pos)?[0]))),
            OP_PUSHDATA2 => (
                2,
                Some(usize::from(u16::from_le_bytes(read_le::<2>(
                    script, cursor, pos,
                )?))),
            ),
            OP_PUSHDATA4 => (
                4,
                Some(
                    usize::try_from(u32::from_le_bytes(read_le::<4>(script, cursor, pos)?))
                        .map_err(|_| {
                            QsbError::ScriptDecode(format!("PUSHDATA4 length at byte {pos}"))
                        })?,
                ),
            ),
            _ => (0, None),
        };
        cursor += header;
        let Some(length) = length else {
            tokens.push(Token {
                op,
                data: None,
                pos,
                len: 1,
            });
            continue;
        };
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= script.len())
            .ok_or_else(|| QsbError::ScriptDecode(format!("truncated push at byte {pos}")))?;
        let data = script
            .get(cursor..end)
            .ok_or_else(|| QsbError::ScriptDecode(format!("truncated push at byte {pos}")))?;
        cursor = end;
        tokens.push(Token {
            op,
            data: Some(data),
            pos,
            len: end - pos,
        });
    }
    Ok(())
}

fn read_le<const K: usize>(script: &[u8], at: usize, pos: usize) -> Result<[u8; K], QsbError> {
    script
        .get(at..at.saturating_add(K))
        .and_then(|b| <[u8; K]>::try_from(b).ok())
        .ok_or_else(|| QsbError::ScriptDecode(format!("truncated push length at byte {pos}")))
}

/// Whether a push token is the minimal push of its data (MINIMALDATA).
pub fn is_minimal_push(token: &Token<'_>) -> bool {
    let Some(data) = token.data else {
        return true;
    };
    match data {
        [] => token.op == OP_0,
        [b] if (1..=16).contains(b) || *b == 0x81 => false,
        _ if data.len() <= 0x4b => usize::from(token.op) == data.len(),
        _ if data.len() <= 0xff => token.op == OP_PUSHDATA1,
        _ if data.len() <= 0xffff => token.op == OP_PUSHDATA2,
        _ => token.op == OP_PUSHDATA4,
    }
}

/// The byte length of the element starting at `pc`, as Core's `GetScriptOp` steps (a truncated tail runs to the
/// end).
fn element_end(script: &[u8], pc: usize) -> usize {
    let len = script.len();
    let Some(&op) = script.get(pc) else {
        return len;
    };
    let data_end =
        |header: usize, size: usize| pc.saturating_add(header).saturating_add(size).min(len);
    let le = |k: usize| -> Option<usize> {
        let b = script.get(pc + 1..pc + 1 + k)?;
        let mut v = 0usize;
        for (i, x) in b.iter().enumerate() {
            v |= usize::from(*x) << (8 * i);
        }
        Some(v)
    };
    match op {
        0x01..=0x4b => data_end(1, usize::from(op)),
        OP_PUSHDATA1 => le(1).map_or(len, |s| data_end(2, s)),
        OP_PUSHDATA2 => le(2).map_or(len, |s| data_end(3, s)),
        OP_PUSHDATA4 => le(4).map_or(len, |s| data_end(5, s)),
        _ => pc + 1,
    }
}

/// Core's `FindAndDelete` of the push of `sig`: matches only at element boundaries, removes greedily, copies a
/// truncated tail as it stands.
pub fn find_and_delete(script: &[u8], sig: &[u8]) -> Vec<u8> {
    let pattern = push(sig);
    if pattern.len() > script.len()
        || !script
            .windows(pattern.len())
            .any(|w| w == pattern.as_slice())
    {
        return script.to_vec();
    }
    let len = script.len();
    let mut out = Vec::with_capacity(len);
    let mut pc = 0usize;
    let matches_at = |at: usize| {
        script
            .get(at..)
            .is_some_and(|rest| rest.starts_with(&pattern))
    };
    while pc < len {
        while matches_at(pc) {
            pc += pattern.len();
        }
        if pc >= len {
            break;
        }
        let end = element_end(script, pc);
        out.extend_from_slice(script.get(pc..end).unwrap_or_default());
        pc = end;
    }
    out
}

/// The script as a legacy digest serialises it: `OP_CODESEPARATOR` left out (Core's
/// `CTransactionSignatureSerializer::SerializeScriptCode`, which stops at a truncated push and copies the rest).
pub fn strip_separators(script: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(script.len());
    let mut pc = 0usize;
    while pc < script.len() {
        let end = element_end(script, pc);
        if script.get(pc) != Some(&OP_CODESEPARATOR) {
            out.extend_from_slice(script.get(pc..end).unwrap_or_default());
        }
        pc = end;
    }
    out
}

/// The byte offsets just after each `OP_CODESEPARATOR`.
pub fn separators_after(script: &[u8]) -> Result<Vec<usize>, QsbError> {
    Ok(tokenize(script)?
        .iter()
        .filter(|t| t.data.is_none() && t.op == OP_CODESEPARATOR)
        .map(|t| t.pos + 1)
        .collect())
}

/// Counted operations for the 201 limit, as `script.py` counts them statically: every opcode above `OP_16`, and the
/// keys of each `OP_CHECKMULTISIG` read from the small number in front of it (20 if none).
pub fn count_ops(script: &[u8]) -> Result<usize, QsbError> {
    let mut n = 0usize;
    let mut last: Option<usize> = None;
    for t in tokenize(script)? {
        let bare = t.data.is_none();
        if bare && t.op > OP_16 {
            n += 1;
        }
        if bare && (t.op == OP_CHECKMULTISIG || t.op == OP_CHECKMULTISIGVERIFY) {
            n += last.unwrap_or(20);
        }
        last = (bare && (OP_1..=OP_16).contains(&t.op)).then(|| usize::from(t.op - 0x50));
    }
    Ok(n)
}

/// BIP 66's `IsValidSignatureEncoding`: whether Core reads these bytes, type byte included, as a strict DER
/// signature.
pub fn is_strict_der(sig: &[u8]) -> bool {
    let at = |i: usize| sig.get(i).copied().map_or(0usize, usize::from);
    let len = sig.len();
    if !(9..=73).contains(&len) || at(0) != 0x30 || at(1) != len - 3 {
        return false;
    }
    let len_r = at(3);
    if 5 + len_r >= len {
        return false;
    }
    let len_s = at(5 + len_r);
    if len_r + len_s + 7 != len || at(2) != 0x02 || len_r == 0 || at(4) & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && at(4) == 0 && at(5) & 0x80 == 0 {
        return false;
    }
    if at(4 + len_r) != 0x02 || len_s == 0 || at(6 + len_r) & 0x80 != 0 {
        return false;
    }
    !(len_s > 1 && at(6 + len_r) == 0 && at(7 + len_r) & 0x80 == 0)
}

#[cfg(test)]
mod tests {
    use super::{count_ops, decode_num, encode_num, find_and_delete, num, push, strip_separators};

    #[test]
    fn numbers_and_pushes() {
        for v in [
            0i64,
            1,
            -1,
            16,
            17,
            127,
            128,
            255,
            256,
            -128,
            32767,
            2_147_483_647,
        ] {
            assert_eq!(decode_num(&encode_num(v)), v);
        }
        assert_eq!(num(0), vec![0x00]);
        assert_eq!(num(16), vec![0x60]);
        assert_eq!(num(17), vec![0x01, 0x11]);
        assert_eq!(num(128), vec![0x02, 0x80, 0x00]);
        assert_eq!(push(&[7; 76])[..2], [0x4c, 76]);
    }

    #[test]
    fn find_and_delete_at_boundaries_only() {
        let sig = [0xaa, 0xbb];
        // A push of sig, OP_CODESEPARATOR, a push whose data holds the pattern, then the push again.
        let script = [
            0x02, 0xaa, 0xbb, 0xab, 0x03, 0x02, 0xaa, 0xbb, 0x02, 0xaa, 0xbb,
        ];
        assert_eq!(
            find_and_delete(&script, &sig),
            vec![0xab, 0x03, 0x02, 0xaa, 0xbb]
        );
        assert_eq!(
            strip_separators(&[0x51, 0xab, 0x01, 0xab, 0xab]),
            vec![0x51, 0x01, 0xab]
        );
        assert_eq!(count_ops(&[0x52, 0xae, 0x76, 0x51]).unwrap(), 4);
    }
}
