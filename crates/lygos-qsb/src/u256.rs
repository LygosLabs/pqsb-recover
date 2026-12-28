//! 256-bit integers and arithmetic modulo the group order n of secp256k1: what the predicate, the derivation and the
//! search need (Espresso's `predicate.py` and the limb arithmetic of `solver/search.metal`, 944bc93). Four 64-bit
//! limbs, least significant first, as the job bytes carry them.
//!
//! Not constant time. The search compares scalars against digests billions of times; the scalars never leave the
//! device, and a timing channel needs a local attacker who already holds the phone.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "limb arithmetic keeps the low 64 bits of a u128 on purpose, over fixed-size limb arrays"
)]

use std::cmp::Ordering;

/// An unsigned 256-bit integer, limbs least significant first.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct U256(pub [u64; 4]);

/// The group order n.
pub const N: U256 = U256([
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// 2^256 - n, which 2^256 is congruent to modulo n.
const C: [u64; 3] = [0x402D_A173_2FC9_BEBF, 0x4551_2319_50B7_5FC4, 1];

impl U256 {
    /// Zero.
    pub const ZERO: Self = Self([0; 4]);
    /// One.
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// A small value.
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    /// From 32 big-endian bytes.
    pub fn from_be_bytes(b: &[u8; 32]) -> Self {
        let mut out = [0u64; 4];
        for (limb, chunk) in out.iter_mut().rev().zip(b.as_chunks::<8>().0) {
            *limb = u64::from_be_bytes(*chunk);
        }
        Self(out)
    }

    /// From at most 32 big-endian bytes; `None` when longer.
    pub fn from_be_slice(b: &[u8]) -> Option<Self> {
        let pad = 32usize.checked_sub(b.len())?;
        let mut full = [0u8; 32];
        full.get_mut(pad..)?.copy_from_slice(b);
        Some(Self::from_be_bytes(&full))
    }

    /// 32 big-endian bytes.
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, limb) in out
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.0.iter().rev())
        {
            *chunk = limb.to_be_bytes();
        }
        out
    }

    /// The big-endian bytes without leading zeros (empty for zero).
    pub fn to_be_minimal(&self) -> Vec<u8> {
        let b = self.to_be_bytes();
        let first = b.iter().position(|x| *x != 0).unwrap_or(32);
        b.get(first..).unwrap_or_default().to_vec()
    }

    /// Whether this is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    /// The number of significant bits.
    pub fn bits(&self) -> u32 {
        for (i, limb) in self.0.iter().enumerate().rev() {
            if *limb != 0 {
                let i = u32::try_from(i).unwrap_or(0);
                return 64 * i + (64 - limb.leading_zeros());
            }
        }
        0
    }

    /// `self + other` and the carry out.
    pub fn overflowing_add(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = false;
        for ((o, a), b) in out.iter_mut().zip(self.0).zip(other.0) {
            let (s1, c1) = a.overflowing_add(b);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            *o = s2;
            carry = c1 || c2;
        }
        (Self(out), carry)
    }

    /// `self - other` and the borrow out.
    pub fn overflowing_sub(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = false;
        for ((o, a), b) in out.iter_mut().zip(self.0).zip(other.0) {
            let (d1, b1) = a.overflowing_sub(b);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            *o = d2;
            borrow = b1 || b2;
        }
        (Self(out), borrow)
    }

    /// `self << k` for k below 256, bits past 2^256 dropped.
    pub fn shl(&self, k: u32) -> Self {
        let mut out = [0u64; 4];
        let (words, bits) = ((k / 64) as usize, k % 64);
        for (i, o) in out.iter_mut().enumerate() {
            let Some(src) = i.checked_sub(words) else {
                continue;
            };
            let lo = self.0.get(src).copied().unwrap_or(0);
            let below = src
                .checked_sub(1)
                .and_then(|j| self.0.get(j))
                .copied()
                .unwrap_or(0);
            *o = if bits == 0 {
                lo
            } else {
                (lo << bits) | (below >> (64 - bits))
            };
        }
        Self(out)
    }

    /// `self >> k` for k below 256.
    pub fn shr(&self, k: u32) -> Self {
        let mut out = [0u64; 4];
        let (words, bits) = ((k / 64) as usize, k % 64);
        for (i, o) in out.iter_mut().enumerate() {
            let src = i + words;
            let lo = self.0.get(src).copied().unwrap_or(0);
            let above = self.0.get(src + 1).copied().unwrap_or(0);
            *o = if bits == 0 {
                lo
            } else {
                (lo >> bits) | (above << (64 - bits))
            };
        }
        Self(out)
    }

    /// `2^k - 1` for k up to 256.
    pub fn mask(k: u32) -> Self {
        if k >= 256 {
            return Self([u64::MAX; 4]);
        }
        Self::ONE.shl(k).overflowing_sub(&Self::ONE).0
    }

    /// `2^k` for k below 256.
    pub fn pow2(k: u32) -> Self {
        Self::ONE.shl(k)
    }

    /// The value below n: `self - n` when `self >= n`.
    pub fn reduce(&self) -> Self {
        if *self >= N {
            self.overflowing_sub(&N).0
        } else {
            *self
        }
    }

    /// `(self + other) mod n` for inputs below n.
    pub fn add_mod(&self, other: &Self) -> Self {
        let (s, carry) = self.overflowing_add(other);
        if carry || s >= N {
            s.overflowing_sub(&N).0
        } else {
            s
        }
    }

    /// `(self - other) mod n` for inputs below n.
    pub fn sub_mod(&self, other: &Self) -> Self {
        let (d, borrow) = self.overflowing_sub(other);
        if borrow {
            d.overflowing_add(&N).0
        } else {
            d
        }
    }

    /// `-self mod n` for an input below n.
    pub fn neg_mod(&self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            N.overflowing_sub(self).0
        }
    }

    /// `(self * other) mod n` for any inputs.
    pub fn mul_mod(&self, other: &Self) -> Self {
        let mut wide = [0u64; 8];
        for (i, a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, b) in other.0.iter().enumerate() {
                let Some(slot) = wide.get_mut(i + j) else {
                    continue;
                };
                let t = u128::from(*a) * u128::from(*b) + u128::from(*slot) + carry;
                *slot = t as u64;
                carry = t >> 64;
            }
            if let Some(slot) = wide.get_mut(i + 4) {
                *slot = carry as u64;
            }
        }
        reduce_wide(wide)
    }

    /// `self^e mod n`.
    pub fn pow_mod(&self, e: &Self) -> Self {
        let mut acc = Self::ONE;
        let base = self.reduce();
        for bit in (0..256).rev() {
            acc = acc.mul_mod(&acc);
            if e.shr(bit).0[0] & 1 == 1 {
                acc = acc.mul_mod(&base);
            }
        }
        acc
    }

    /// `self^-1 mod n` (Fermat), zero for zero.
    pub fn inv_mod(&self) -> Self {
        let e = N.overflowing_sub(&Self::from_u64(2)).0;
        self.pow_mod(&e)
    }
}

/// An eight-limb product modulo n: fold the high half down with 2^256 = C (mod n) until it is gone.
fn reduce_wide(mut wide: [u64; 8]) -> U256 {
    loop {
        let hi = [wide[4], wide[5], wide[6], wide[7]];
        if hi == [0; 4] {
            break;
        }
        let mut next = [0u64; 8];
        next[..4].copy_from_slice(&wide[..4]);
        for (i, h) in hi.iter().enumerate() {
            let mut carry = 0u128;
            for (j, c) in C.iter().enumerate() {
                let slot = &mut next[i + j];
                let t = u128::from(*h) * u128::from(*c) + u128::from(*slot) + carry;
                *slot = t as u64;
                carry = t >> 64;
            }
            let mut k = i + C.len();
            while carry != 0 && k < 8 {
                let t = u128::from(next[k]) + carry;
                next[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        wide = next;
    }
    U256([wide[0], wide[1], wide[2], wide[3]]).reduce()
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for (a, b) in self.0.iter().rev().zip(other.0.iter().rev()) {
            match a.cmp(b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl zeroize::Zeroize for U256 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for U256 {
    /// Redacted: a `U256` is often a secret scalar.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("U256(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::{N, U256};

    fn hex(s: &str) -> U256 {
        let b = hex::decode(format!("{s:0>64}")).unwrap();
        U256::from_be_slice(&b).unwrap()
    }

    #[test]
    fn arithmetic_agrees_with_known_values() {
        // (n - 1)^2 = 1 mod n.
        let m1 = N.overflowing_sub(&U256::ONE).0;
        assert_eq!(m1.mul_mod(&m1), U256::ONE);
        // 2 * inverse(2) = 1.
        let two = U256::from_u64(2);
        assert_eq!(two.mul_mod(&two.inv_mod()), U256::ONE);
        // (n + 1) / 2 is the inverse of 2.
        let half = N.overflowing_add(&U256::ONE).0.shr(1);
        assert_eq!(half, two.inv_mod());
        // A product past 2^256 folds down: 2^255 * 4 = 2^257 mod n.
        let big = U256::pow2(255).mul_mod(&U256::from_u64(4));
        assert_eq!(big, hex("28aa24632a16ebf88805b42e65f937d7e"));
        assert_eq!(U256::mask(8), U256::from_u64(255));
        assert_eq!(U256::pow2(200).bits(), 201);
        assert_eq!(U256::pow2(200).shr(199), two);
        let x = hex("0123456789abcdef");
        assert_eq!(x.add_mod(&x.neg_mod()), U256::ZERO);
        assert_eq!(U256::ZERO.sub_mod(&U256::ONE), m1);
    }
}
