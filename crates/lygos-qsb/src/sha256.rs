//! SHA-256 with its state in the open, for midstates and the search: one compression of a 64-byte block from a
//! state, three ways. The SHA-256 instructions of x86-64 (SHA-NI) and of ARMv8 (FEAT_SHA256) are found at run time
//! and used where the core has them; everywhere else (and on wasm32) the portable rounds run.
//!
//! Ported from Espresso's `solver/sha256_x86.h`, `solver/sha256_armv8.h` and the rounds of `solver/shared.h`
//! (944bc93). The intrinsics are the same; the blocks here are bytes, swapped to big-endian words on load.
//!
//! For the search, two more shapes (Espresso's `sha256_compress_kw` and `sha256_compress_kw_x4`, `solver/cpu_wide.h`):
//! a block every try shares is scheduled once ([`kw_of`], the 64 words `K[i] + W[i]`) and compressed from that
//! ([`compress_kw`]); and four independent states go through the rounds together ([`compress_x4`],
//! [`compress_kw_x4`]), so the SHA instructions of one state run while another's wait on their latency.

#![allow(
    clippy::indexing_slicing,
    reason = "the rounds index fixed 64-entry tables and 16-word rings by construction"
)]

use std::sync::atomic::{AtomicU8, Ordering};

/// The initial state.
pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The round constants.
pub const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Which compression runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The portable rounds.
    Portable,
    /// x86-64's SHA extensions.
    ShaNi,
    /// ARMv8's SHA-256 instructions.
    ArmSha2,
}

const UNKNOWN: u8 = 0;
const PORTABLE: u8 = 1;
const SHA_NI: u8 = 2;
const ARM_SHA2: u8 = 3;

static BACKEND: AtomicU8 = AtomicU8::new(UNKNOWN);

/// The backend this core runs, found once.
pub fn backend() -> Backend {
    match BACKEND.load(Ordering::Relaxed) {
        PORTABLE => Backend::Portable,
        SHA_NI => Backend::ShaNi,
        ARM_SHA2 => Backend::ArmSha2,
        _ => {
            let found = detect();
            BACKEND.store(
                match found {
                    Backend::Portable => PORTABLE,
                    Backend::ShaNi => SHA_NI,
                    Backend::ArmSha2 => ARM_SHA2,
                },
                Ordering::Relaxed,
            );
            found
        }
    }
}

/// Force a backend (benchmarks and the agreement tests). One the core does not have falls back to the portable
/// rounds.
pub fn force_backend(b: Backend) {
    let usable = match b {
        Backend::Portable => true,
        other => detect() == other,
    };
    BACKEND.store(
        match (usable, b) {
            (true, Backend::ShaNi) => SHA_NI,
            (true, Backend::ArmSha2) => ARM_SHA2,
            _ => PORTABLE,
        },
        Ordering::Relaxed,
    );
}

fn detect() -> Backend {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
        {
            return Backend::ShaNi;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return Backend::ArmSha2;
        }
    }
    Backend::Portable
}

/// One compression of `block` into `state`, on the backend this core runs.
#[inline]
pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => {
            // SAFETY: `backend()` returns ShaNi only after the CPU reported sha, sse4.1 and ssse3.
            #[allow(
                unsafe_code,
                reason = "the SHA-NI intrinsics; the features were detected"
            )]
            unsafe {
                x86::compress(state, block);
            }
        }
        #[cfg(target_arch = "aarch64")]
        Backend::ArmSha2 => {
            // SAFETY: `backend()` returns ArmSha2 only after the CPU reported sha2.
            #[allow(
                unsafe_code,
                reason = "the ARMv8 SHA-256 intrinsics; the feature was detected"
            )]
            unsafe {
                arm::compress(state, block);
            }
        }
        _ => compress_portable(state, block),
    }
}

/// A block's schedule with the round constants added: `kw[i] = K[i] + W[i]`. A block every try shares is scheduled
/// once with it.
pub type Kw = [u32; 64];

/// The schedule of `block`.
pub fn kw_of(block: &[u8; 64]) -> Kw {
    let mut w = [0u32; 64];
    for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    for (x, k) in w.iter_mut().zip(K256) {
        *x = x.wrapping_add(k);
    }
    w
}

/// One compression from a block's schedule ([`kw_of`]).
#[inline]
pub fn compress_kw(state: &mut [u32; 8], kw: &Kw) {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => {
            // SAFETY: `backend()` returns ShaNi only after the CPU reported sha, sse4.1 and ssse3.
            #[allow(
                unsafe_code,
                reason = "the SHA-NI intrinsics; the features were detected"
            )]
            unsafe {
                x86::compress_kw::<1>(std::array::from_mut(state), kw);
            }
        }
        #[cfg(target_arch = "aarch64")]
        Backend::ArmSha2 => {
            // SAFETY: `backend()` returns ArmSha2 only after the CPU reported sha2.
            #[allow(
                unsafe_code,
                reason = "the ARMv8 SHA-256 intrinsics; the feature was detected"
            )]
            unsafe {
                arm::compress_kw::<1>(std::array::from_mut(state), kw);
            }
        }
        _ => rounds_kw(state, kw),
    }
}

/// Four states, each through one compression of its own block, side by side.
#[inline]
pub fn compress_x4(states: &mut [[u32; 8]; 4], blocks: [&[u8; 64]; 4]) {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => {
            // SAFETY: `backend()` returns ShaNi only after the CPU reported sha, sse4.1 and ssse3.
            #[allow(
                unsafe_code,
                reason = "the SHA-NI intrinsics; the features were detected"
            )]
            unsafe {
                x86::compress_n(states, blocks);
            }
        }
        #[cfg(target_arch = "aarch64")]
        Backend::ArmSha2 => {
            // SAFETY: `backend()` returns ArmSha2 only after the CPU reported sha2.
            #[allow(
                unsafe_code,
                reason = "the ARMv8 SHA-256 intrinsics; the feature was detected"
            )]
            unsafe {
                arm::compress_n(states, blocks);
            }
        }
        _ => {
            for (st, b) in states.iter_mut().zip(blocks) {
                compress_portable(st, b);
            }
        }
    }
}

/// Four states, each through one compression of the same shared block's schedule, side by side.
#[inline]
pub fn compress_kw_x4(states: &mut [[u32; 8]; 4], kw: &Kw) {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => {
            // SAFETY: `backend()` returns ShaNi only after the CPU reported sha, sse4.1 and ssse3.
            #[allow(
                unsafe_code,
                reason = "the SHA-NI intrinsics; the features were detected"
            )]
            unsafe {
                x86::compress_kw(states, kw);
            }
        }
        #[cfg(target_arch = "aarch64")]
        Backend::ArmSha2 => {
            // SAFETY: `backend()` returns ArmSha2 only after the CPU reported sha2.
            #[allow(
                unsafe_code,
                reason = "the ARMv8 SHA-256 intrinsics; the feature was detected"
            )]
            unsafe {
                arm::compress_kw(states, kw);
            }
        }
        _ => {
            for st in states.iter_mut() {
                rounds_kw(st, kw);
            }
        }
    }
}

/// SHA-256 of four 32-byte digests side by side: the outer hash of four sighashes.
#[inline]
pub fn sha256_of_32_x4(d: [&[u8; 32]; 4]) -> [[u8; 32]; 4] {
    let block = |d: &[u8; 32]| {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(d);
        b[32] = 0x80;
        b[62] = 0x01;
        b
    };
    let blocks = d.map(block);
    let mut st = [IV; 4];
    compress_x4(&mut st, [&blocks[0], &blocks[1], &blocks[2], &blocks[3]]);
    st.map(|s| state_bytes(&s))
}

/// The portable rounds from a schedule.
fn rounds_kw(state: &mut [u32; 8], kw: &Kw) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for x in kw {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*x);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// The portable rounds.
pub fn compress_portable(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        if i >= 16 {
            let w15 = w[(i + 1) & 15];
            let w2 = w[(i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            w[i & 15] = w[i & 15]
                .wrapping_add(s0)
                .wrapping_add(w[(i + 9) & 15])
                .wrapping_add(s1);
        }
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i & 15]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code, reason = "the SHA-NI intrinsics")]
mod x86 {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_set_epi64x,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
        _mm_shuffle_epi8, _mm_storeu_si128,
    };

    use super::K256;

    #[inline]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    unsafe fn quad(abef: &mut __m128i, cdgh: &mut __m128i, wk: __m128i) {
        *cdgh = _mm_sha256rnds2_epu32(*cdgh, *abef, wk);
        *abef = _mm_sha256rnds2_epu32(*abef, *cdgh, _mm_shuffle_epi32(wk, 0x0E));
    }

    #[inline]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    unsafe fn sched(m0: __m128i, m1: __m128i, m2: __m128i, m3: __m128i) -> __m128i {
        _mm_sha256msg2_epu32(
            _mm_add_epi32(_mm_sha256msg1_epu32(m0, m1), _mm_alignr_epi8(m3, m2, 4)),
            m3,
        )
    }

    /// One compression with the SHA extensions.
    ///
    /// # Safety
    /// The CPU must have sha, sse4.1 and ssse3.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "every load and store is the unaligned loadu/storeu"
    )]
    pub(super) unsafe fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        // Big-endian words from bytes: reverse the bytes of each 32-bit lane.
        let bswap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        let p = block.as_ptr().cast::<__m128i>();
        let mut w = [
            _mm_shuffle_epi8(_mm_loadu_si128(p), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(1)), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(2)), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(3)), bswap),
        ];
        // (a, b, c, d, e, f, g, h) as ABEF and CDGH.
        let s = state.as_ptr().cast::<__m128i>();
        let dcba = _mm_loadu_si128(s);
        let hgfe = _mm_loadu_si128(s.add(1));
        let cdab = _mm_shuffle_epi32(dcba, 0xB1);
        let efgh = _mm_shuffle_epi32(hgfe, 0x1B);
        let mut abef = _mm_alignr_epi8(cdab, efgh, 8);
        let mut cdgh = _mm_blend_epi16(efgh, cdab, 0xF0);
        let (abef0, cdgh0) = (abef, cdgh);
        let k = K256.as_ptr().cast::<__m128i>();
        for q in 0..16 {
            let wk = _mm_add_epi32(w[q & 3], _mm_loadu_si128(k.add(q)));
            quad(&mut abef, &mut cdgh, wk);
            if q < 12 {
                w[q & 3] = sched(w[q & 3], w[(q + 1) & 3], w[(q + 2) & 3], w[(q + 3) & 3]);
            }
        }
        let abef = _mm_add_epi32(abef, abef0);
        let cdgh = _mm_add_epi32(cdgh, cdgh0);
        let feba = _mm_shuffle_epi32(abef, 0x1B);
        let dchg = _mm_shuffle_epi32(cdgh, 0xB1);
        let out = state.as_mut_ptr().cast::<__m128i>();
        _mm_storeu_si128(out, _mm_blend_epi16(feba, dchg, 0xF0));
        _mm_storeu_si128(out.add(1), _mm_alignr_epi8(dchg, feba, 8));
    }

    /// A state as ABEF and CDGH.
    #[inline]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    #[allow(clippy::cast_ptr_alignment, reason = "an unaligned loadu")]
    unsafe fn load(state: &[u32; 8]) -> (__m128i, __m128i) {
        let s = state.as_ptr().cast::<__m128i>();
        let cdab = _mm_shuffle_epi32(_mm_loadu_si128(s), 0xB1);
        let efgh = _mm_shuffle_epi32(_mm_loadu_si128(s.add(1)), 0x1B);
        (
            _mm_alignr_epi8(cdab, efgh, 8),
            _mm_blend_epi16(efgh, cdab, 0xF0),
        )
    }

    /// ABEF and CDGH added to the state they started from, stored back.
    #[inline]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    #[allow(clippy::cast_ptr_alignment, reason = "an unaligned storeu")]
    unsafe fn store(state: &mut [u32; 8], abef: __m128i, cdgh: __m128i) {
        let (abef0, cdgh0) = load(state);
        let feba = _mm_shuffle_epi32(_mm_add_epi32(abef, abef0), 0x1B);
        let dchg = _mm_shuffle_epi32(_mm_add_epi32(cdgh, cdgh0), 0xB1);
        let out = state.as_mut_ptr().cast::<__m128i>();
        _mm_storeu_si128(out, _mm_blend_epi16(feba, dchg, 0xF0));
        _mm_storeu_si128(out.add(1), _mm_alignr_epi8(dchg, feba, 8));
    }

    /// `L` states through one shared schedule, their rounds interleaved.
    ///
    /// # Safety
    /// The CPU must have sha, sse4.1 and ssse3.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    #[allow(clippy::cast_ptr_alignment, reason = "unaligned loadu of the schedule")]
    pub(super) unsafe fn compress_kw<const L: usize>(states: &mut [[u32; 8]; L], kw: &super::Kw) {
        let mut ab = [_mm_set_epi64x(0, 0); L];
        let mut cd = [_mm_set_epi64x(0, 0); L];
        for ((a, c), st) in ab.iter_mut().zip(cd.iter_mut()).zip(states.iter()) {
            (*a, *c) = load(st);
        }
        let p = kw.as_ptr().cast::<__m128i>();
        for q in 0..16 {
            let wk = _mm_loadu_si128(p.add(q));
            for (a, c) in ab.iter_mut().zip(cd.iter_mut()) {
                quad(a, c, wk);
            }
        }
        for ((a, c), st) in ab.into_iter().zip(cd).zip(states.iter_mut()) {
            store(st, a, c);
        }
    }

    /// Four states through their own blocks, their rounds and schedules interleaved.
    ///
    /// # Safety
    /// The CPU must have sha, sse4.1 and ssse3.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    #[allow(clippy::cast_ptr_alignment, reason = "unaligned loadu of the blocks")]
    pub(super) unsafe fn compress_n(states: &mut [[u32; 8]; 4], blocks: [&[u8; 64]; 4]) {
        let bswap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        let mut w = [[_mm_set_epi64x(0, 0); 4]; 4];
        let mut ab = [_mm_set_epi64x(0, 0); 4];
        let mut cd = [_mm_set_epi64x(0, 0); 4];
        for l in 0..4 {
            let p = blocks[l].as_ptr().cast::<__m128i>();
            for (i, x) in w[l].iter_mut().enumerate() {
                *x = _mm_shuffle_epi8(_mm_loadu_si128(p.add(i)), bswap);
            }
            (ab[l], cd[l]) = load(&states[l]);
        }
        let k = K256.as_ptr().cast::<__m128i>();
        for q in 0..16 {
            let kq = _mm_loadu_si128(k.add(q));
            for l in 0..4 {
                let wk = _mm_add_epi32(w[l][q & 3], kq);
                quad(&mut ab[l], &mut cd[l], wk);
                if q < 12 {
                    w[l][q & 3] = sched(
                        w[l][q & 3],
                        w[l][(q + 1) & 3],
                        w[l][(q + 2) & 3],
                        w[l][(q + 3) & 3],
                    );
                }
            }
        }
        for l in 0..4 {
            store(&mut states[l], ab[l], cd[l]);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code, reason = "the ARMv8 SHA-256 intrinsics")]
mod arm {
    use std::arch::aarch64::{
        uint32x4_t, vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8,
        vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    use super::K256;

    /// One compression with the ARMv8 SHA-256 instructions.
    ///
    /// # Safety
    /// The CPU must have sha2.
    #[target_feature(enable = "neon,sha2")]
    pub(super) unsafe fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let p = block.as_ptr();
        let mut m: [uint32x4_t; 4] = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48)))),
        ];
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));
        let (abcd0, efgh0) = (abcd, efgh);
        for q in 0..16 {
            let wk = vaddq_u32(m[q & 3], vld1q_u32(K256.as_ptr().add(4 * q)));
            let abcd_prev = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, abcd_prev, wk);
            if q < 12 {
                m[q & 3] = vsha256su1q_u32(
                    vsha256su0q_u32(m[q & 3], m[(q + 1) & 3]),
                    m[(q + 2) & 3],
                    m[(q + 3) & 3],
                );
            }
        }
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }

    /// `L` states through one shared schedule, their rounds interleaved.
    ///
    /// # Safety
    /// The CPU must have sha2.
    #[target_feature(enable = "neon,sha2")]
    pub(super) unsafe fn compress_kw<const L: usize>(states: &mut [[u32; 8]; L], kw: &super::Kw) {
        let mut abcd = [vld1q_u32(states[0].as_ptr()); L];
        let mut efgh = [vld1q_u32(states[0].as_ptr().add(4)); L];
        for l in 0..L {
            abcd[l] = vld1q_u32(states[l].as_ptr());
            efgh[l] = vld1q_u32(states[l].as_ptr().add(4));
        }
        let (abcd0, efgh0) = (abcd, efgh);
        for q in 0..16 {
            let wk = vld1q_u32(kw.as_ptr().add(4 * q));
            for l in 0..L {
                let prev = abcd[l];
                abcd[l] = vsha256hq_u32(abcd[l], efgh[l], wk);
                efgh[l] = vsha256h2q_u32(efgh[l], prev, wk);
            }
        }
        for l in 0..L {
            vst1q_u32(states[l].as_mut_ptr(), vaddq_u32(abcd[l], abcd0[l]));
            vst1q_u32(states[l].as_mut_ptr().add(4), vaddq_u32(efgh[l], efgh0[l]));
        }
    }

    /// Four states through their own blocks, their rounds and schedules interleaved.
    ///
    /// # Safety
    /// The CPU must have sha2.
    #[target_feature(enable = "neon,sha2")]
    pub(super) unsafe fn compress_n(states: &mut [[u32; 8]; 4], blocks: [&[u8; 64]; 4]) {
        let mut m = [[vld1q_u32(states[0].as_ptr()); 4]; 4];
        let mut abcd = [vld1q_u32(states[0].as_ptr()); 4];
        let mut efgh = [vld1q_u32(states[0].as_ptr().add(4)); 4];
        for l in 0..4 {
            let p = blocks[l].as_ptr();
            for (i, x) in m[l].iter_mut().enumerate() {
                *x = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16 * i))));
            }
            abcd[l] = vld1q_u32(states[l].as_ptr());
            efgh[l] = vld1q_u32(states[l].as_ptr().add(4));
        }
        let (abcd0, efgh0) = (abcd, efgh);
        for q in 0..16 {
            let kq = vld1q_u32(K256.as_ptr().add(4 * q));
            for l in 0..4 {
                let wk = vaddq_u32(m[l][q & 3], kq);
                let prev = abcd[l];
                abcd[l] = vsha256hq_u32(abcd[l], efgh[l], wk);
                efgh[l] = vsha256h2q_u32(efgh[l], prev, wk);
                if q < 12 {
                    m[l][q & 3] = vsha256su1q_u32(
                        vsha256su0q_u32(m[l][q & 3], m[l][(q + 1) & 3]),
                        m[l][(q + 2) & 3],
                        m[l][(q + 3) & 3],
                    );
                }
            }
        }
        for l in 0..4 {
            vst1q_u32(states[l].as_mut_ptr(), vaddq_u32(abcd[l], abcd0[l]));
            vst1q_u32(states[l].as_mut_ptr().add(4), vaddq_u32(efgh[l], efgh0[l]));
        }
    }
}

/// A streaming SHA-256 whose state can be read and copied: the midstate of a preimage's prefix is what the jobs
/// carry, and the search copies a state to try many endings.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// A fresh hash.
    pub fn new() -> Self {
        Self {
            state: IV,
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }

    /// A hash resumed from a state at a block boundary, `total` bytes in.
    pub fn from_state(state: [u32; 8], total: u64) -> Self {
        Self {
            state,
            buf: [0; 64],
            buf_len: 0,
            total,
        }
    }

    /// The state, valid as a midstate when `len()` is a multiple of 64.
    pub fn state(&self) -> [u32; 8] {
        self.state
    }

    /// Bytes hashed so far.
    pub fn len(&self) -> u64 {
        self.total
    }

    /// Whether nothing was hashed.
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Hash more bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 64 {
                return;
            }
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// The digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let zeros = (55usize.wrapping_sub(self.buf_len)) % 64;
        pad[1 + zeros..9 + zeros].copy_from_slice(&bits.to_be_bytes());
        let total = self.total;
        self.update(&pad[..9 + zeros]);
        self.total = total;
        debug_assert_eq!(self.buf_len, 0);
        state_bytes(&self.state)
    }
}

/// A state as the 32 digest bytes.
pub fn state_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = w.to_be_bytes();
    }
    out
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// SHA-256 of SHA-256 of `data`.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// SHA-256 of a 32-byte digest, one block from the IV with its padding fixed: the outer hash of every sighash.
#[inline]
pub fn sha256_of_32(d: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(d);
    block[32] = 0x80;
    block[62] = 0x01; // 256 bits
    let mut s = IV;
    compress(&mut s, &block);
    state_bytes(&s)
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "bytes of test data wrap on purpose"
)]
mod tests {
    use super::{
        compress, compress_kw, compress_kw_x4, compress_portable, compress_x4, kw_of, sha256,
        sha256_of_32, sha256_of_32_x4, sha256d, Sha256, IV,
    };

    #[test]
    fn known_digests() {
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(sha256d(b"hello")),
            "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"
        );
    }

    #[test]
    fn every_length_and_split_agrees_with_bitcoin_hashes() {
        use bitcoin::hashes::{sha256 as bh, Hash};
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in 0..data.len() {
            let want = bh::Hash::hash(&data[..len]).to_byte_array();
            assert_eq!(sha256(&data[..len]), want, "len {len}");
            let mut h = Sha256::new();
            let cut = len / 3;
            h.update(&data[..cut]);
            h.update(&data[cut..len]);
            assert_eq!(h.finalize(), want, "split len {len}");
        }
    }

    #[test]
    fn the_detected_backend_agrees_with_the_portable_rounds() {
        let mut block = [0u8; 64];
        for k in 0..200u32 {
            for (i, b) in block.iter_mut().enumerate() {
                *b = (k.wrapping_mul(31) ^ (i as u32).wrapping_mul(17)) as u8;
            }
            let (mut a, mut b) = (IV, IV);
            a[k as usize % 8] ^= k;
            b[k as usize % 8] ^= k;
            compress(&mut a, &block);
            compress_portable(&mut b, &block);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn schedules_and_four_lanes_agree_with_the_portable_rounds() {
        let blocks: Vec<[u8; 64]> = (0..8u32)
            .map(|k| {
                core::array::from_fn(|i| (k.wrapping_mul(97) ^ (i as u32).wrapping_mul(13)) as u8)
            })
            .collect();
        let start = |l: usize| {
            let mut s = IV;
            s[l % 8] ^= 0x9e37_79b9_u32.wrapping_mul(l as u32 + 1);
            s
        };
        for b in &blocks {
            let mut want = start(1);
            compress_portable(&mut want, b);
            let mut got = start(1);
            compress_kw(&mut got, &kw_of(b));
            assert_eq!(got, want, "one state from a schedule");
            let mut portable = start(1);
            super::rounds_kw(&mut portable, &kw_of(b));
            assert_eq!(portable, want, "the portable rounds from a schedule");
            let mut four = [start(0), start(1), start(2), start(3)];
            compress_kw_x4(&mut four, &kw_of(b));
            for (l, s) in four.iter().enumerate() {
                let mut w = start(l);
                compress_portable(&mut w, b);
                assert_eq!(*s, w, "four lanes on one schedule, lane {l}");
            }
        }
        let mut four = [start(4), start(5), start(6), start(7)];
        compress_x4(&mut four, [&blocks[0], &blocks[3], &blocks[5], &blocks[7]]);
        for (l, (s, b)) in four.iter().zip([0, 3, 5, 7]).enumerate() {
            let mut w = start(l + 4);
            compress(&mut w, &blocks[b]);
            assert_eq!(*s, w, "four lanes on their own blocks, lane {l}");
        }
        let d: [[u8; 32]; 4] = core::array::from_fn(|l| sha256(&[l as u8]));
        let got = sha256_of_32_x4([&d[0], &d[1], &d[2], &d[3]]);
        for l in 0..4 {
            assert_eq!(got[l], sha256_of_32(&d[l]));
        }
    }
}
