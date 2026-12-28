//! secp256k1 as the locks and the gate use it: DER signatures, points from scalars, the dummy signatures' keys,
//! the co-signature, and Core's consensus verification. Ported from Espresso's `qsb2/ecc.py` and `qsb2/legacy.py`
//! (944bc93); the consensus checks are the PQB crate's `ec.rs` (origin/feat/quantum-copy).

use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{Message, PublicKey, Scalar, Secp256k1, SecretKey, Verification};

use zeroize::Zeroizing;

use crate::u256::{N, U256};
use crate::QsbError;

/// Half the group order, `(n - 1) / 2`: a signature's `s` above it is high.
pub const HALF_N: U256 = U256([
    0xDFE9_2F46_681B_20A0,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// A positive number as a DER integer's content: big-endian, minimal, with a zero byte when the top bit is set.
pub fn der_int(v: &U256) -> Vec<u8> {
    let mut b = v.to_be_minimal();
    if b.is_empty() {
        b.push(0);
    }
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        b.insert(0, 0);
    }
    b
}

/// A signature `(r, s)` in strict DER with its hash-type byte. For public values: a secret `s` (an opening) goes
/// through [`der_into`], into a buffer the caller wipes.
pub fn der(r: &U256, s: &U256, hash_type: u8) -> Vec<u8> {
    let mut b = [0u8; DER_MAX];
    let n = der_into(r, s, hash_type, &mut b);
    b.get(..n).unwrap_or_default().to_vec()
}

/// The longest strict-DER signature with its hash type: two 33-byte integers, six bytes of headers, the type.
pub const DER_MAX: usize = 73;

/// [`der`] written into `out` with no heap allocation, the length returned: for a secret `s`, whose every copy the
/// caller can then wipe (wrap `out` in `Zeroizing`). The integers' working copies are wiped here.
pub fn der_into(r: &U256, s: &U256, hash_type: u8, out: &mut [u8; DER_MAX]) -> usize {
    let mut a = Zeroizing::new([0u8; 33]);
    let mut b = Zeroizing::new([0u8; 33]);
    let (la, lb) = (der_int_into(r, &mut a), der_int_into(s, &mut b));
    let byte = |n: usize| u8::try_from(n).unwrap_or(0);
    let head = [0x30, byte(4 + la + lb), 0x02, byte(la)];
    let parts: [&[u8]; 5] = [
        &head,
        a.get(..la).unwrap_or_default(),
        &[0x02, byte(lb)],
        b.get(..lb).unwrap_or_default(),
        &[hash_type],
    ];
    let mut n = 0;
    for part in parts {
        if let Some(dst) = out.get_mut(n..n + part.len()) {
            dst.copy_from_slice(part);
        }
        n += part.len();
    }
    n
}

/// [`der_int`] into a fixed buffer, the length returned; the big-endian copy it reads from is wiped.
fn der_int_into(v: &U256, out: &mut [u8; 33]) -> usize {
    let be = Zeroizing::new(v.to_be_bytes());
    let lead = be.iter().take_while(|x| **x == 0).count();
    let body = be.get(lead..).unwrap_or_default();
    // A zero byte first when the top bit is set, or for zero itself (an empty body).
    let pad = usize::from(body.first().is_none_or(|x| x & 0x80 != 0));
    out.fill(0);
    if let Some(dst) = out.get_mut(pad..pad + body.len()) {
        dst.copy_from_slice(body);
    }
    pad + body.len()
}

/// The bytes of a positive number in a DER signature.
pub fn der_len(v: &U256) -> usize {
    der_int(v).len()
}

fn secret(k: &U256) -> Result<SecretKey, QsbError> {
    SecretKey::from_slice(&k.to_be_bytes())
        .map_err(|_| QsbError::Range("a scalar of zero or past n".into()))
}

/// `k G`, compressed, for `0 < k < n`.
pub fn mul_g(k: &U256) -> Result<[u8; 33], QsbError> {
    let secp = Secp256k1::signing_only();
    Ok(PublicKey::from_secret_key(&secp, &secret(k)?).serialize())
}

/// The key under which the nine-byte dummy signature `(x, y)` verifies at digest `z`: `x^-1 (y R - z G)` with R the
/// point of x-coordinate x and even y (`legacy._dummy_key`).
pub fn dummy_key(x: u8, y: u8, z: &[u8; 32]) -> Result<[u8; 33], QsbError> {
    let secp = Secp256k1::new();
    let mut xb = [0u8; 33];
    xb[0] = 0x02;
    xb[32] = x;
    let r = PublicKey::from_slice(&xb)
        .map_err(|_| QsbError::Range(format!("{x} is not an x-coordinate")))?;
    let xinv = U256::from_u64(u64::from(x)).inv_mod();
    let ty = U256::from_u64(u64::from(y)).mul_mod(&xinv);
    let tz = U256::from_be_bytes(z).reduce().mul_mod(&xinv).neg_mod();
    let ty =
        Scalar::from_be_bytes(ty.to_be_bytes()).map_err(|_| QsbError::Range("scalar".into()))?;
    let yr = r
        .mul_tweak(&secp, &ty)
        .map_err(|_| QsbError::Range("y R".into()))?;
    let q = if tz.is_zero() {
        yr
    } else {
        let zg = PublicKey::from_secret_key(&secp, &secret(&tz)?);
        yr.combine(&zg)
            .map_err(|_| QsbError::Range("the dummy key is the point at infinity".into()))?
    };
    Ok(q.serialize())
}

/// ECDSA with RFC 6979's nonce and a low `s` (libsecp256k1's), in DER with SIGHASH_ALL.
pub fn sign(key: &U256, z: &[u8; 32]) -> Result<Vec<u8>, QsbError> {
    let secp = Secp256k1::signing_only();
    let sig = secp.sign_ecdsa(&Message::from_digest(*z), &secret(key)?);
    let mut out = sig.serialize_der().to_vec();
    out.push(0x01);
    Ok(out)
}

/// A canonical compressed or uncompressed point (STRICTENC's `IsCompressedOrUncompressedPubKey`, then on the curve).
pub fn is_strict_pubkey(data: &[u8]) -> bool {
    matches!(
        (data.len(), data.first()),
        (33, Some(0x02 | 0x03)) | (65, Some(0x04))
    )
}

/// Core's public key for CHECKSIG: `CPubKey::IsValid` (the size its header byte names) and libsecp256k1's parse,
/// which takes the hybrid `06`/`07` forms when the tag's parity is y's.
pub fn parse_consensus_pubkey(data: &[u8]) -> Option<PublicKey> {
    match (data.len(), data.first()) {
        (65, Some(tag @ (0x06 | 0x07))) => {
            let mut uncompressed = [0u8; 65];
            uncompressed.copy_from_slice(data);
            uncompressed[0] = 0x04;
            let odd = data.last().is_some_and(|y| y & 1 == 1);
            (odd == (*tag == 0x07))
                .then(|| PublicKey::from_slice(&uncompressed).ok())
                .flatten()
        }
        (33, Some(0x02 | 0x03)) | (65, Some(0x04)) => PublicKey::from_slice(data).ok(),
        _ => None,
    }
}

fn der_integers(body: &[u8]) -> Option<(&[u8], &[u8])> {
    if body.first() != Some(&0x30) || body.get(2) != Some(&0x02) {
        return None;
    }
    let len_r = usize::from(*body.get(3)?);
    let r = body.get(4..4 + len_r)?;
    let at_s = 4 + len_r;
    if body.get(at_s) != Some(&0x02) {
        return None;
    }
    let len_s = usize::from(*body.get(at_s + 1)?);
    let s = body.get(at_s + 2..at_s + 2 + len_s)?;
    Some((r, s))
}

fn int_of(bytes: &[u8]) -> Option<U256> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    U256::from_be_slice(bytes.get(start..)?)
}

/// `(r, s)` as Core's `ecdsa_signature_parse_der_lax` leaves them for a strict-DER body: both zero when either
/// overflows the group order. `None` only when the body is not two DER integers.
pub fn lax_scalars(body: &[u8]) -> Option<(U256, U256)> {
    let (r, s) = der_integers(body)?;
    Some(match (int_of(r), int_of(s)) {
        (Some(r), Some(s)) if r < N && s < N => (r, s),
        _ => (U256::ZERO, U256::ZERO),
    })
}

/// LOW_S on a strict-DER signature with its hash-type byte (`IsLowDERSignature`).
pub fn is_high_s(sig: &[u8]) -> bool {
    let Some((_, body)) = sig.split_last() else {
        return true;
    };
    match lax_scalars(body) {
        Some((_, s)) => s > HALF_N,
        None => true,
    }
}

/// Core's `CheckECDSASignature` after the hash-type byte is removed: the key as consensus parses it, the lax DER
/// body, `s` normalised, then verify.
pub fn verify_consensus<C: Verification>(
    secp: &Secp256k1<C>,
    pubkey: &[u8],
    body: &[u8],
    z: &[u8; 32],
) -> bool {
    let Some(key) = parse_consensus_pubkey(pubkey) else {
        return false;
    };
    let Some((r, s)) = lax_scalars(body) else {
        return false;
    };
    if r.is_zero() || s.is_zero() {
        return false;
    }
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&r.to_be_bytes());
    compact[32..].copy_from_slice(&s.to_be_bytes());
    let Ok(mut sig) = Signature::from_compact(&compact) else {
        return false;
    };
    sig.normalize_s();
    secp.verify_ecdsa(&Message::from_digest(*z), &sig, &key)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::{der, der_int, sign, HALF_N};
    use crate::u256::{N, U256};

    #[test]
    fn half_n_is_half() {
        assert_eq!(HALF_N.shl(1).overflowing_add(&U256::ONE).0, N);
        assert_eq!(der_int(&U256::from_u64(0x80)), vec![0, 0x80]);
        // The fixed-buffer writer gives the integers' own encoding at every length, a 33-byte one included.
        let top = N.overflowing_sub(&U256::ONE).0;
        for v in [0u64, 1, 0x7f, 0x80, 0xff, 0x0100, u64::MAX] {
            for s in [HALF_N, top, U256::from_u64(v)] {
                let r = U256::from_u64(v);
                let (a, b) = (der_int(&r), der_int(&s));
                let want = [
                    &[0x30, u8::try_from(4 + a.len() + b.len()).unwrap(), 0x02][..],
                    &[u8::try_from(a.len()).unwrap()],
                    &a,
                    &[0x02, u8::try_from(b.len()).unwrap()],
                    &b,
                    &[1],
                ]
                .concat();
                let mut out = [0u8; super::DER_MAX];
                let n = super::der_into(&r, &s, 1, &mut out);
                assert_eq!(out[..n], want[..], "{v}");
                assert_eq!(der(&r, &s, 1), want);
            }
        }
        assert_eq!(
            der(&U256::from_u64(1), &U256::from_u64(2), 1),
            vec![0x30, 6, 2, 1, 1, 2, 1, 2, 1]
        );
        let s = sign(&U256::from_u64(7), &[3; 32]).unwrap();
        assert!(crate::script::is_strict_der(&s));
    }
}
