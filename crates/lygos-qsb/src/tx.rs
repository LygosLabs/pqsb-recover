//! Transactions: the legacy and BIP 143 signature digests for every hash type, as preimages (the search cuts them
//! into midstates and tails) and as digests. Ported from Espresso's `qsb2/tx.py` (944bc93) and the PQB crate's
//! `legacy_sighash` (origin/feat/quantum-copy), with BIP 143 added.

use bitcoin::hashes::Hash;
use bitcoin::Transaction;

use crate::sha256::{sha256, sha256d};
use crate::QsbError;

/// SIGHASH_ALL.
pub const SIGHASH_ALL: u8 = 0x01;

/// Core returns `uint256::ONE` for SIGHASH_SINGLE past the last output: its first byte is 1, and secp256k1 reads
/// those 32 bytes as the big-endian message 2^248.
pub const SIGHASH_SINGLE_BUG: [u8; 32] = {
    let mut z = [0u8; 32];
    z[0] = 1;
    z
};

/// Bitcoin's CompactSize.
pub fn varint(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![u8::try_from(n).unwrap_or(0)],
        0xfd..=0xffff => {
            let mut out = vec![0xfd];
            out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
            out
        }
        _ => {
            if let Ok(v) = u32::try_from(n) {
                let mut out = vec![0xfe];
                out.extend_from_slice(&v.to_le_bytes());
                out
            } else {
                let mut out = vec![0xff];
                out.extend_from_slice(&(n as u64).to_le_bytes());
                out
            }
        }
    }
}

fn outpoint_bytes(input: &bitcoin::TxIn) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..32].copy_from_slice(&input.previous_output.txid.to_byte_array());
    out[32..].copy_from_slice(&input.previous_output.vout.to_le_bytes());
    out
}

/// The serialised outputs, without their count.
pub fn outputs_bytes(outputs: &[bitcoin::TxOut]) -> Vec<u8> {
    let mut b = Vec::new();
    for out in outputs {
        b.extend_from_slice(&out.value.to_sat().to_le_bytes());
        b.extend(varint(out.script_pubkey.len()));
        b.extend_from_slice(out.script_pubkey.as_bytes());
    }
    b
}

/// The legacy digest's preimage at `index` over `script_code` (FindAndDelete applied, separators stripped), or
/// `None` when SIGHASH_SINGLE's bug fires.
pub fn legacy_preimage(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> Result<Option<Vec<u8>>, QsbError> {
    if index >= tx.input.len() {
        return Err(QsbError::Range(format!("no input {index}")));
    }
    let base = hash_type & 0x1f;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let mut pre: Vec<u8> = Vec::with_capacity(script_code.len() + 256);
    pre.extend_from_slice(&tx.version.0.to_le_bytes());
    let chosen: Vec<usize> = if anyone_can_pay {
        vec![index]
    } else {
        (0..tx.input.len()).collect()
    };
    pre.extend(varint(chosen.len()));
    for i in chosen {
        let Some(input) = tx.input.get(i) else {
            return Err(QsbError::Range(format!("no input {i}")));
        };
        let (code, sequence): (&[u8], u32) = if i == index {
            (script_code, input.sequence.0)
        } else if base == 0x02 || base == 0x03 {
            (&[], 0)
        } else {
            (&[], input.sequence.0)
        };
        pre.extend_from_slice(&outpoint_bytes(input));
        pre.extend(varint(code.len()));
        pre.extend_from_slice(code);
        pre.extend_from_slice(&sequence.to_le_bytes());
    }
    match base {
        0x02 => pre.extend(varint(0)),
        0x03 => {
            if index >= tx.output.len() {
                return Ok(None);
            }
            pre.extend(varint(index + 1));
            for (i, out) in tx.output.iter().enumerate().take(index + 1) {
                if i < index {
                    pre.extend_from_slice(&(-1i64).to_le_bytes());
                    pre.extend(varint(0));
                } else {
                    pre.extend(outputs_bytes(std::slice::from_ref(out)));
                }
            }
        }
        _ => {
            pre.extend(varint(tx.output.len()));
            pre.extend(outputs_bytes(&tx.output));
        }
    }
    pre.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    pre.extend_from_slice(&hash_type.to_le_bytes());
    Ok(Some(pre))
}

/// The legacy digest as secp256k1 reads the message: 32 big-endian bytes.
pub fn legacy_digest(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> Result<[u8; 32], QsbError> {
    Ok(match legacy_preimage(tx, index, script_code, hash_type)? {
        Some(pre) => sha256d(&pre),
        None => SIGHASH_SINGLE_BUG,
    })
}

/// BIP 143's preimage at `index` over `script_code` (the witness script from after the last executed separator,
/// kept as it is), for an input worth `amount` sats.
pub fn bip143_preimage(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Result<Vec<u8>, QsbError> {
    let input = tx
        .input
        .get(index)
        .ok_or_else(|| QsbError::Range(format!("no input {index}")))?;
    let base = hash_type & 0x1f;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let zero = [0u8; 32];
    let prevouts = if anyone_can_pay {
        zero
    } else {
        let mut b = Vec::new();
        for i in &tx.input {
            b.extend_from_slice(&outpoint_bytes(i));
        }
        sha256d(&b)
    };
    let sequences = if anyone_can_pay || base == 0x02 || base == 0x03 {
        zero
    } else {
        let mut b = Vec::new();
        for i in &tx.input {
            b.extend_from_slice(&i.sequence.0.to_le_bytes());
        }
        sha256d(&b)
    };
    let outputs = if base != 0x02 && base != 0x03 {
        sha256d(&outputs_bytes(&tx.output))
    } else if base == 0x03 && index < tx.output.len() {
        sha256d(&outputs_bytes(
            tx.output.get(index..=index).unwrap_or_default(),
        ))
    } else {
        zero
    };
    let mut pre = Vec::with_capacity(script_code.len() + 200);
    pre.extend_from_slice(&tx.version.0.to_le_bytes());
    pre.extend_from_slice(&prevouts);
    pre.extend_from_slice(&sequences);
    pre.extend_from_slice(&outpoint_bytes(input));
    pre.extend(varint(script_code.len()));
    pre.extend_from_slice(script_code);
    pre.extend_from_slice(&amount.to_le_bytes());
    pre.extend_from_slice(&input.sequence.0.to_le_bytes());
    pre.extend_from_slice(&outputs);
    pre.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    pre.extend_from_slice(&hash_type.to_le_bytes());
    Ok(pre)
}

/// BIP 143's digest.
pub fn bip143_digest(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Result<[u8; 32], QsbError> {
    Ok(sha256d(&bip143_preimage(
        tx,
        index,
        script_code,
        amount,
        hash_type,
    )?))
}

/// The P2WSH scriptPubKey of a witness script: `0020 <sha256(ws)>`.
pub fn p2wsh_script_pubkey(witness_script: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x20];
    out.extend_from_slice(&sha256(witness_script));
    out
}

#[cfg(test)]
mod tests {
    use bitcoin::consensus::deserialize;
    use bitcoin::hashes::Hash;
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bitcoin::{Amount, ScriptBuf, Transaction};

    use super::{bip143_digest, legacy_digest};

    #[test]
    fn digests_agree_with_rust_bitcoin_for_every_hash_type() {
        // A two-input, two-output transaction.
        let raw = hex::decode(
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
        )
        .unwrap();
        let tx: Transaction = deserialize(&raw).unwrap();
        let code = hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
        let spk = ScriptBuf::from_bytes(code.clone());
        for ht in [0x01u32, 0x02, 0x03, 0x81, 0x82, 0x83] {
            let cache = SighashCache::new(&tx);
            for index in 0..2 {
                let want = cache.legacy_signature_hash(index, &spk, ht).unwrap();
                let got = legacy_digest(&tx, index, &code, ht).unwrap();
                assert_eq!(got, *want.as_byte_array(), "legacy {ht:#x} input {index}");
                let mut c2 = SighashCache::new(&tx);
                let st = EcdsaSighashType::from_consensus(ht);
                let want = c2
                    .p2wsh_signature_hash(index, &spk, Amount::from_sat(600_000_000), st)
                    .unwrap();
                let got = bip143_digest(&tx, index, &code, 600_000_000, ht).unwrap();
                assert_eq!(got, *want.as_byte_array(), "bip143 {ht:#x} input {index}");
            }
        }
    }
}
