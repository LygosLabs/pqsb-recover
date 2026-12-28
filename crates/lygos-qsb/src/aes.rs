//! The `fresh-aligned` spend mode's nonce: a fresh 256-bit value per try from AES-128, the sum (XOR) of two
//! independent permutations, `E0(c) ^ E1(c)`, over two counter blocks. The sum of two PRPs is a PRF up to about
//! `q / 2^128` (Patarin; Dai, Hoang and Tessaro, CRYPTO 2017), so every try still carries an independent uniform
//! nonce, as the paper's retry bound asks (docs/business-logic/quantum-vaults.md, Experimental spend modes).
//!
//! The keys come from the job seed under two domain tags, so they are never equal (two equal keys would cancel to
//! zero). Round `k`'s nonce is `(E0(c0) ^ E1(c0)) || (E0(c1) ^ E1(c1))` with `c_i = LE64(k) || LE64(i)`.
//!
//! This module is the definition, in the T-table form the Metal kernel runs (`metal/search.metal`, `aes_*`): one
//! table of 256 words, the other three its rotations, the S-box read out of it. The CPU search runs the same rounds
//! on the AES instructions it has (x86-64 AES-NI, ARMv8 AES) and is tested against this.

#![allow(
    clippy::indexing_slicing,
    reason = "fixed-size AES tables, state words and round keys, indexed by constants or bytes"
)]

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::sha256::Sha256;
use crate::spend::NONCE_LEN;

/// The AES S-box (FIPS-197, figure 7).
pub const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// `x * 2` in AES's field.
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

/// The round table: `TE0[x]` holds `S[x]` times the column `(2, 1, 1, 3)`, big-endian. `TE1 .. TE3` are its
/// rotations right by 8, 16 and 24 bits, and `S[x]` is its byte 1 (`TE0[x] >> 16 & 0xff`).
pub const TE0: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        let s2 = xtime(s);
        let s3 = s2 ^ s;
        t[i] = (s2 as u32) << 24 | (s as u32) << 16 | (s as u32) << 8 | s3 as u32;
        i += 1;
    }
    t
};

/// An AES-128 key's 44 round-key words (FIPS-197's `w`), big-endian. Secret: wiped on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RoundKeys(pub [u32; 44]);

impl std::fmt::Debug for RoundKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoundKeys(<redacted>)")
    }
}

fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes().map(|x| SBOX[usize::from(x)]);
    u32::from_be_bytes(b)
}

impl RoundKeys {
    /// The key schedule of a 16-byte key.
    pub fn expand(key: &[u8; 16]) -> Self {
        let mut w = [0u32; 44];
        for (dst, c) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*c);
        }
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                t = sub_word(t.rotate_left(8)) ^ (RCON[i / 4 - 1] << 24);
            }
            w[i] = w[i - 4] ^ t;
        }
        Self(w)
    }

    /// The round keys as 11 blocks of bytes, for the AES instructions.
    pub fn bytes(&self) -> [[u8; 16]; 11] {
        let mut out = [[0u8; 16]; 11];
        for (r, blk) in out.iter_mut().enumerate() {
            for (c, chunk) in blk.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *chunk = self.0[4 * r + c].to_be_bytes();
            }
        }
        out
    }
}

/// One block through AES-128 with these round keys, as four big-endian words (the T-table rounds the GPU runs).
pub fn encrypt_words(rk: &RoundKeys, input: [u32; 4]) -> [u32; 4] {
    let te = |i: u32, rot: u32| TE0[(i & 0xff) as usize].rotate_right(rot);
    let sb = |i: u32| (TE0[(i & 0xff) as usize] >> 16) & 0xff;
    let k = &rk.0;
    let mut s = [
        input[0] ^ k[0],
        input[1] ^ k[1],
        input[2] ^ k[2],
        input[3] ^ k[3],
    ];
    for r in 1..10 {
        let mut t = [0u32; 4];
        for (c, slot) in t.iter_mut().enumerate() {
            *slot = te(s[c] >> 24, 0)
                ^ te(s[(c + 1) % 4] >> 16, 8)
                ^ te(s[(c + 2) % 4] >> 8, 16)
                ^ te(s[(c + 3) % 4], 24)
                ^ k[4 * r + c];
        }
        s = t;
    }
    let mut out = [0u32; 4];
    for (c, slot) in out.iter_mut().enumerate() {
        *slot = (sb(s[c] >> 24) << 24)
            ^ (sb(s[(c + 1) % 4] >> 16) << 16)
            ^ (sb(s[(c + 2) % 4] >> 8) << 8)
            ^ sb(s[(c + 3) % 4])
            ^ k[40 + c];
    }
    out
}

/// One block of bytes through AES-128.
pub fn encrypt(rk: &RoundKeys, block: &[u8; 16]) -> [u8; 16] {
    let mut w = [0u32; 4];
    for (dst, c) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *dst = u32::from_be_bytes(*c);
    }
    let o = encrypt_words(rk, w);
    let mut out = [0u8; 16];
    for (dst, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(o) {
        *dst = v.to_be_bytes();
    }
    out
}

/// The two keys of a job seed: `SHA-256(tag_i || seed)`, first 16 bytes, under distinct tags.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NonceKeys {
    /// `E0`'s round keys.
    pub k0: RoundKeys,
    /// `E1`'s round keys.
    pub k1: RoundKeys,
}

impl std::fmt::Debug for NonceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NonceKeys(<redacted>)")
    }
}

/// The domain tags of the two keys.
pub const KEY_TAGS: [&[u8]; 2] = [
    b"lqsb/fresh-aligned/aes-key/0",
    b"lqsb/fresh-aligned/aes-key/1",
];

impl NonceKeys {
    /// The keys of a job seed.
    pub fn of(seed: &[u8; 32]) -> Self {
        let key = |tag: &[u8]| {
            let mut h = Sha256::new();
            h.update(tag);
            h.update(seed);
            let mut d = h.finalize();
            let mut k = [0u8; 16];
            k.copy_from_slice(&d[..16]);
            d.zeroize();
            let rk = RoundKeys::expand(&k);
            k.zeroize();
            rk
        };
        Self {
            k0: key(KEY_TAGS[0]),
            k1: key(KEY_TAGS[1]),
        }
    }

    /// Round `k`'s nonce.
    pub fn nonce(&self, k: u64) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        for (i, half) in (0u64..).zip(out.as_chunks_mut::<16>().0) {
            let c = counter(k, i);
            let (a, b) = (encrypt(&self.k0, &c), encrypt(&self.k1, &c));
            for (dst, (x, y)) in half.iter_mut().zip(a.iter().zip(b.iter())) {
                *dst = x ^ y;
            }
        }
        out
    }
}

/// Counter block `i` of round `k`: `LE64(k) || LE64(i)`.
pub fn counter(k: u64, i: u64) -> [u8; 16] {
    let mut c = [0u8; 16];
    c[..8].copy_from_slice(&k.to_le_bytes());
    c[8..].copy_from_slice(&i.to_le_bytes());
    c
}

/// Round `k`'s nonce of a job with this seed: the definition every engine agrees with.
pub fn aligned_nonce(seed: &[u8; 32], k: u64) -> [u8; NONCE_LEN] {
    NonceKeys::of(seed).nonce(k)
}

/// Four nonces at once on x86-64 AES-NI (`aes`, `sse2`), the same bytes as [`NonceKeys::nonce`].
#[cfg(target_arch = "x86_64")]
#[allow(
    unsafe_code,
    reason = "x86-64 AES-NI intrinsics, called only after `aes` was detected"
)]
pub(crate) mod ni {
    use std::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    use super::{counter, NonceKeys};

    /// Whether this CPU has AES-NI.
    pub(crate) fn available() -> bool {
        std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2")
    }

    /// The round keys loaded once.
    pub(crate) struct Keys {
        k0: [__m128i; 11],
        k1: [__m128i; 11],
    }

    impl Drop for Keys {
        fn drop(&mut self) {
            // SAFETY: plain stores of zero into registers' memory.
            unsafe {
                for k in self.k0.iter_mut().chain(self.k1.iter_mut()) {
                    std::ptr::write_volatile(k, std::mem::zeroed());
                }
            }
        }
    }

    impl Keys {
        /// # Safety
        /// The CPU has AES-NI ([`available`]).
        #[target_feature(enable = "aes,sse2")]
        pub(crate) unsafe fn new(keys: &NonceKeys) -> Self {
            let load = |rk: &super::RoundKeys| {
                let mut b = rk.bytes();
                let out = b.map(|blk| _mm_loadu_si128(blk.as_ptr().cast()));
                zeroize::Zeroize::zeroize(&mut b);
                out
            };
            Self {
                k0: load(&keys.k0),
                k1: load(&keys.k1),
            }
        }

        #[inline]
        #[target_feature(enable = "aes,sse2")]
        unsafe fn enc(k: &[__m128i; 11], b: __m128i) -> __m128i {
            let mut s = _mm_xor_si128(b, k[0]);
            for rk in &k[1..10] {
                s = _mm_aesenc_si128(s, *rk);
            }
            _mm_aesenclast_si128(s, k[10])
        }

        /// Nonces of rounds `ks`.
        ///
        /// # Safety
        /// The CPU has AES-NI.
        #[target_feature(enable = "aes,sse2")]
        pub(crate) unsafe fn nonces_x4(&self, ks: [u64; 4]) -> [[u8; 32]; 4] {
            let mut out = [[0u8; 32]; 4];
            for (o, k) in out.iter_mut().zip(ks) {
                for (i, half) in (0u64..).zip(o.as_chunks_mut::<16>().0) {
                    let c = counter(k, i);
                    let b = _mm_loadu_si128(c.as_ptr().cast());
                    let v = _mm_xor_si128(Self::enc(&self.k0, b), Self::enc(&self.k1, b));
                    _mm_storeu_si128(half.as_mut_ptr().cast(), v);
                }
            }
            out
        }
    }
}

/// Two nonces at once on ARMv8's AES instructions (`aes`), the same bytes as [`NonceKeys::nonce`].
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[allow(
    unsafe_code,
    reason = "ARMv8 AES intrinsics, called only after `aes` was detected"
)]
pub(crate) mod arm {
    use std::arch::aarch64::{
        uint8x16_t, vaeseq_u8, vaesmcq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vst1q_u8,
    };

    use super::{counter, NonceKeys};

    /// Whether this CPU has the AES instructions.
    pub(crate) fn available() -> bool {
        std::arch::is_aarch64_feature_detected!("aes")
    }

    /// The round keys loaded once.
    pub(crate) struct Keys {
        k0: [uint8x16_t; 11],
        k1: [uint8x16_t; 11],
    }

    impl Drop for Keys {
        fn drop(&mut self) {
            // SAFETY: plain stores of zero into the keys' memory.
            unsafe {
                for k in self.k0.iter_mut().chain(self.k1.iter_mut()) {
                    std::ptr::write_volatile(k, vdupq_n_u8(0));
                }
            }
        }
    }

    impl Keys {
        /// # Safety
        /// The CPU has the AES instructions ([`available`]).
        #[target_feature(enable = "neon,aes")]
        pub(crate) unsafe fn new(keys: &NonceKeys) -> Self {
            let load = |rk: &super::RoundKeys| {
                let mut b = rk.bytes();
                let out = b.map(|blk| vld1q_u8(blk.as_ptr()));
                zeroize::Zeroize::zeroize(&mut b);
                out
            };
            Self {
                k0: load(&keys.k0),
                k1: load(&keys.k1),
            }
        }

        #[inline]
        #[target_feature(enable = "neon,aes")]
        unsafe fn enc(k: &[uint8x16_t; 11], b: uint8x16_t) -> uint8x16_t {
            // AESE adds the round key before SubBytes and ShiftRows; AESMC is MixColumns.
            let mut s = b;
            for rk in &k[..9] {
                s = vaesmcq_u8(vaeseq_u8(s, *rk));
            }
            veorq_u8(vaeseq_u8(s, k[9]), k[10])
        }

        /// The nonce of round `k` as bytes.
        ///
        /// # Safety
        /// The CPU has the AES instructions.
        #[target_feature(enable = "neon,aes")]
        pub(crate) unsafe fn nonces_2x(&self, ks: [u64; 2]) -> [[u8; 32]; 2] {
            let mut out = [[0u8; 32]; 2];
            for (o, k) in out.iter_mut().zip(ks) {
                for (i, half) in (0u64..).zip(o.as_chunks_mut::<16>().0) {
                    let c = counter(k, i);
                    let b = vld1q_u8(c.as_ptr());
                    let v = veorq_u8(Self::enc(&self.k0, b), Self::enc(&self.k1, b));
                    vst1q_u8(half.as_mut_ptr(), v);
                }
            }
            out
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    reason = "test vectors built from small indices"
)]
mod tests {
    use super::{aligned_nonce, encrypt, NonceKeys, RoundKeys, SBOX, TE0};

    /// FIPS-197 appendix C.1, and the key schedule's last word from appendix A.1.
    #[test]
    fn aes_128_matches_fips_197() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        let rk = RoundKeys::expand(&key);
        assert_eq!(
            hex::encode(encrypt(&rk, &pt)),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        let a1 = RoundKeys::expand(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        assert_eq!(a1.0[43], 0xb663_0ca6);
        let b = RoundKeys::expand(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        let pt2 = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        assert_eq!(
            hex::encode(encrypt(&b, &pt2)),
            "3925841d02dc09fbdc118597196a0b32"
        );
    }

    #[test]
    fn the_table_holds_the_sbox() {
        for (i, s) in SBOX.iter().enumerate() {
            assert_eq!((TE0[i] >> 16) & 0xff, u32::from(*s));
        }
    }

    /// The keys differ, a nonce is the XOR of the two encryptions, and nonces of nearby rounds differ.
    #[test]
    fn the_nonce_is_the_sum_of_two_permutations() {
        let seed = [9u8; 32];
        let keys = NonceKeys::of(&seed);
        assert_ne!(keys.k0.0, keys.k1.0);
        let n = aligned_nonce(&seed, 5);
        let c0 = super::counter(5, 0);
        let lo: Vec<u8> = encrypt(&keys.k0, &c0)
            .iter()
            .zip(encrypt(&keys.k1, &c0))
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(&n[..16], lo.as_slice());
        assert_ne!(aligned_nonce(&seed, 6), n);
        assert_ne!(aligned_nonce(&[8u8; 32], 5), n);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn aes_ni_agrees_with_the_definition() {
        if !super::ni::available() {
            return;
        }
        let keys = NonceKeys::of(&[3u8; 32]);
        let ks = [0, 1, u64::from(u32::MAX), u64::MAX];
        // SAFETY: available() was checked.
        #[allow(unsafe_code, reason = "the AES-NI path under test")]
        let got = unsafe { super::ni::Keys::new(&keys).nonces_x4(ks) };
        for (g, k) in got.iter().zip(ks) {
            assert_eq!(*g, keys.nonce(k));
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn arm_aes_agrees_with_the_definition() {
        if !super::arm::available() {
            return;
        }
        let keys = NonceKeys::of(&[3u8; 32]);
        let ks = [7, u64::MAX];
        // SAFETY: available() was checked.
        #[allow(unsafe_code, reason = "the ARMv8 AES path under test")]
        let got = unsafe { super::arm::Keys::new(&keys).nonces_2x(ks) };
        for (g, k) in got.iter().zip(ks) {
            assert_eq!(*g, keys.nonce(k));
        }
    }
}
