//! The short-distance predicate and its ECDSA form. Ported from Espresso's `qsb2/predicate.py` (944bc93).
//!
//! `k = (n + 1) / 2` is public, `R = kG`, and `r = X(R)` has 21 bytes. A committed opening is the signature
//! `Sigma = (r, s)`. For a digest pair `(z0, z1)` put `d = (z0 - z1) / k = 2 (z0 - z1)`. The opening passes with
//! sign `e` when `t = d + e s`, folded to `u = min(t, n - t)`, gives a short signature `T = (r, u)` of exactly `D`
//! bytes. The keys `A`, `B` then make the four checks `(Sigma, A)` at z1, `(T, B)` at z1, `(Sigma, B)` at z0 and
//! `(T, A)` at z0 hold.

use zeroize::Zeroizing;

use crate::ec;
use crate::u256::{N, U256};
use crate::QsbError;

/// `r = X(kG)`, `k = (n + 1) / 2`.
pub const R: U256 = U256([
    0xad0d_96d6_795f_9c63,
    0x89a0_ed94_14f5_aa28,
    0x3b_78ce_563f,
    0,
]);

/// `k = (n + 1) / 2`, the inverse of 2.
pub fn k_half() -> U256 {
    N.overflowing_add(&U256::ONE).0.shr(1)
}

/// `r^-1 mod n`.
pub fn r_inv() -> U256 {
    R.inv_mod()
}

/// `(a, L)`: `T = (r, u)` has exactly `D` bytes when `a <= u <= L`, with `b = D - 28` bytes for `u`.
pub fn bounds(d: u8) -> Result<(U256, U256), QsbError> {
    let b = u32::from(d)
        .checked_sub(28)
        .filter(|b| (2..=32).contains(b))
        .ok_or_else(|| QsbError::Range(format!("T of {d} bytes")))?;
    Ok((U256::pow2(8 * b - 9), U256::mask(8 * b - 1)))
}

/// `d = 2 (z0 - z1) mod n` for digests read as big-endian numbers.
pub fn distance(z0: &[u8; 32], z1: &[u8; 32]) -> U256 {
    let (z0, z1) = (
        U256::from_be_bytes(z0).reduce(),
        U256::from_be_bytes(z1).reduce(),
    );
    let diff = z0.sub_mod(&z1);
    diff.add_mod(&diff)
}

/// `min(t, n - t)` for `t` below n.
pub fn fold(t: &U256) -> U256 {
    let neg = t.neg_mod();
    if neg < *t {
        neg
    } else {
        *t
    }
}

/// The sign `e` (1 or -1) for which the opening `(r, s)` gives T of exactly `D` bytes, or 0.
pub fn sign_of(z0: &[u8; 32], z1: &[u8; 32], s: &U256, d_len: u8) -> Result<i8, QsbError> {
    let (a, l) = bounds(d_len)?;
    let d = distance(z0, z1);
    for e in [1i8, -1] {
        let es = if e == 1 { *s } else { s.neg_mod() };
        let u = fold(&d.add_mod(&es));
        if a <= u && u <= l {
            return Ok(e);
        }
    }
    Ok(0)
}

/// Whether `e` is a sign: 1 or -1. `0` is [`sign_of`]'s "no match", never a sign.
pub fn is_sign(e: i8) -> bool {
    e == 1 || e == -1
}

/// `(T, A, B)` for an opening `(r, s)` that passes with sign `e`: T in strict DER with SIGHASH_ALL, the keys
/// compressed. `None` when a key would be the point at infinity (`items` in `predicate.py`). Refuses a sign other
/// than 1 or -1. It does not check T's length: callers check `sign_of(...) == e` first.
pub fn items(z0: &[u8; 32], z1: &[u8; 32], s: &U256, e: i8) -> Result<Option<Items>, QsbError> {
    if !is_sign(e) {
        return Err(QsbError::Solution(format!("{e} is not a sign")));
    }
    let es = if e == 1 { *s } else { s.neg_mod() };
    let t = distance(z0, z1).add_mod(&es);
    let c = es.mul_mod(&k_half());
    let rinv = r_inv();
    let (z0n, z1n) = (
        U256::from_be_bytes(z0).reduce(),
        U256::from_be_bytes(z1).reduce(),
    );
    let a = c.sub_mod(&z1n).mul_mod(&rinv);
    let b = c.neg_mod().sub_mod(&z0n).mul_mod(&rinv);
    if a.is_zero() || b.is_zero() {
        return Ok(None);
    }
    Ok(Some((
        ec::der(&R, &fold(&t), 1),
        ec::mul_g(&a)?,
        ec::mul_g(&b)?,
    )))
}

/// A position's witness items `(T, A, B)`.
pub type Items = (Vec<u8>, [u8; 33], [u8; 33]);

/// A vector's signed scalars `e s mod n`, ascending, each with its id `2 j + (e < 0)`: what the search looks a
/// distance up in (`Lock.table`, `_keys` in `legacy_four_solver.py`).
pub fn signed_table(scalars: &[U256]) -> Vec<(U256, u32)> {
    let mut rows: Vec<(U256, u32)> = Vec::with_capacity(2 * scalars.len());
    for (j, s) in scalars.iter().enumerate() {
        let j = u32::try_from(j).unwrap_or(u32::MAX);
        rows.push((*s, 2 * j));
        rows.push((s.neg_mod(), 2 * j + 1));
    }
    // In place: a stable sort allocates scratch holding secret rows and frees it unwiped. Ordering by the id after
    // the scalar is the stable order by scalar (rows are pushed in id order), so the table is unchanged.
    rows.sort_unstable();
    rows
}

/// The id of the signed scalar that gives `d` a T of exactly the length between `a` and `L`, or `None`: only the
/// two neighbours of `n - d` can (`legacy._lookup`). `keys` sorted ascending.
pub fn lookup(keys: &[(U256, u32)], d: &U256, a: &U256, l: &U256) -> Option<u32> {
    let x = d.neg_mod();
    let i = keys.partition_point(|(k, _)| *k < x);
    let n = keys.len();
    if n == 0 {
        return None;
    }
    for t in [(i + n - 1) % n, i % n] {
        let (k, id) = keys.get(t)?;
        let u = fold(&k.sub_mod(&x));
        if *a <= u && u <= *l {
            return Some(*id);
        }
    }
    None
}

/// `(j, e)` from a signed-scalar id.
pub fn id_parts(id: u32) -> (usize, i8) {
    ((id / 2) as usize, if id & 1 == 1 { -1 } else { 1 })
}

/// The window rule of key generation for one vector: every scalar in `L < s <= (n - 1) / 2`, and the 2N signed
/// scalars pairwise more than 2L apart around the circle.
pub fn check_windows(scalars: &[U256], d_max: u8) -> Result<(), QsbError> {
    let (_, l) = bounds(d_max)?;
    let half = N.shr(1);
    if !scalars.iter().all(|s| *s > l && *s <= half) {
        return Err(QsbError::Setup(
            "a scalar outside L < s <= (n - 1) / 2".into(),
        ));
    }
    // Secret: wiped on drop, allocated once at its length and sorted in place (no scratch left unwiped).
    let mut signed: Zeroizing<Vec<U256>> = Zeroizing::new(Vec::with_capacity(2 * scalars.len()));
    signed.extend(scalars.iter().flat_map(|s| [*s, s.neg_mod()]));
    signed.sort_unstable();
    let two_l = l.shl(1);
    let wrap = signed
        .first()
        .zip(signed.last())
        .map(|(f, la)| f.overflowing_add(&N).0.overflowing_sub(la).0);
    let gaps = signed.windows(2).filter_map(|w| match w {
        [a, b] => Some(b.overflowing_sub(a).0),
        _ => None,
    });
    if gaps.chain(wrap).any(|g| g <= two_l) {
        return Err(QsbError::Setup("two acceptance windows overlap".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{bounds, k_half, R};
    use crate::ec;

    #[test]
    fn r_is_the_x_of_k_g() {
        let p = ec::mul_g(&k_half()).unwrap();
        let mut x = [0u8; 32];
        x.copy_from_slice(&p[1..]);
        assert_eq!(crate::u256::U256::from_be_bytes(&x), R);
        assert_eq!(ec::der_len(&R), 21);
        let (a, l) = bounds(56).unwrap();
        assert_eq!(a.bits(), 216);
        assert_eq!(l.bits(), 223);
    }
}
