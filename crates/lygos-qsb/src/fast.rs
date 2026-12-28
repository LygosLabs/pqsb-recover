//! The CPU search's fast rounds: the same tries as [`Job::try_index`], hashed four at a time with the blocks every try
//! shares scheduled once, and most tries turned away by a test on the digests' top words before the lookup. Ported
//! from Espresso's `solver/cpu_wide.h` (944bc93): the filter is its `WideFilter` and `wide_near`, the shared blocks
//! its `kw` schedules, the subset suffix its `full_kw`.
//!
//! Nothing here decides a hit: a try the filter passes still goes through [`Job::check`], and the search checks every
//! hit again against the transaction. `tests/search.rs` runs these rounds against the definition try by try.

#![allow(
    clippy::indexing_slicing,
    reason = "lane arrays are [_; 4] indexed by 0..4; every other index is checked when the plan is built"
)]

use crate::job::{
    unrank, Body, Hit, Job, LegacyNonce, LegacySubset, NoncePrf, PinsEpoch, PinsNonce, Template,
    Window, PUSH,
};
use crate::sha256::{
    self, compress, compress_kw, compress_kw_x4, compress_x4, kw_of, sha256_of_32, sha256_of_32_x4,
    state_bytes, Kw, Sha256, IV,
};
use crate::u256::{N, U256};
use zeroize::Zeroize;

/// Lanes hashed together.
const LANES: usize = 4;

/// The test in front of the lookup: the set of top 16 bits of every value within the widest window of a key, with each
/// member's neighbours. A try passes only if its `x = 2 (z1 - z0) mod n` lies within a window of a key, so a try whose
/// estimated top 16 bits (from the digests' top 32 bits alone) are outside the set cannot pass.
pub(crate) struct Filter {
    near: Box<[u64; 1024]>,
}

impl Filter {
    /// The filter of these keys under the widest of these windows.
    pub(crate) fn new(keys: &[U256], windows: &[Window]) -> Self {
        let bound = windows.iter().map(|w| w.bound).max().unwrap_or(U256::ZERO);
        // Windows of a quarter of the group or more, or a key out of range: no try is turned away.
        if bound.0[3] >> 62 != 0 || keys.iter().any(|k| *k >= N) {
            return Self {
                near: Box::new([u64::MAX; 1024]),
            };
        }
        let mut bits = [0u64; 1024];
        let mut mark = |a: u64, b: u64| {
            for v in a..=b {
                bits[(v >> 6) as usize] |= 1 << (v & 63);
            }
        };
        for k in keys {
            let (lo, hi) = (k.sub_mod(&bound), k.add_mod(&bound));
            let (a, b) = (lo.0[3] >> 48, hi.0[3] >> 48);
            if lo <= hi {
                mark(a, b);
            } else {
                // The window wraps around n.
                mark(a, 0xffff);
                mark(0, b);
            }
        }
        let mut near = Box::new([0u64; 1024]);
        for (i, slot) in near.iter_mut().enumerate() {
            let (b, lo, hi) = (bits[i], bits[(i + 1023) & 1023], bits[(i + 1) & 1023]);
            *slot = b | (b << 1) | (lo >> 63) | (b >> 1) | (hi << 63);
        }
        // The top bits of every signed scalar: wiped here, and `near` when the filter drops.
        bits.zeroize();
        Self { near }
    }

    /// Whether the try with these digests may pass. With both below n, the top 32 bits of `z1 - z0 mod n` are those of
    /// `z1` less those of `z0`, less 0, 1 or 2; doubling mod n moves the top 16 bits by at most one more. So the top 16
    /// bits of x are those of `2 (a0 - b0)` or a neighbour, which `near` holds. A digest at or above n has its top 32
    /// bits all set: passed on.
    #[inline]
    pub(crate) fn pass(&self, z0: &[u8; 32], z1: &[u8; 32]) -> bool {
        let top32 = |z: &[u8; 32]| u32::from_be_bytes([z[0], z[1], z[2], z[3]]);
        self.pass_top32(top32(z0), top32(z1))
    }

    /// Same check directly from the big-endian top 32 bits of `z0` and `z1`.
    #[inline]
    pub(crate) fn pass_top32(&self, z0_top: u32, z1_top: u32) -> bool {
        let top = (z1_top.wrapping_sub(z0_top) >> 15) & 0xffff;
        (self.near[(top >> 6) as usize] >> (top & 63)) & 1 == 1
            || z1_top == u32::MAX
            || z0_top == u32::MAX
    }

    /// The table as the GPU reads it: 2048 little-endian u32 words, bit `v` of the set at word `v / 32`, bit `v % 32`.
    pub(crate) fn words(&self) -> impl Iterator<Item = u32> + '_ {
        self.near.iter().flat_map(|w| {
            let b = w.to_le_bytes();
            [
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            ]
        })
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        self.near.zeroize();
    }
}

/// A template with its padding laid out: the blocks the slot touches, as bytes to write each try's value into, then
/// the blocks after them, the same every try, as schedules.
pub(crate) struct Fast {
    mid: [u32; 8],
    slot: usize,
    head: Vec<[u8; 64]>,
    kw: Vec<Kw>,
}

impl Fast {
    fn new(t: &Template) -> Self {
        let mut tail = t.tail.clone();
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&(u64::from(t.total) * 8).to_be_bytes());
        let blocks: Vec<[u8; 64]> = tail.as_chunks::<64>().0.to_vec();
        let slot = t.slot as usize;
        let var = (slot + 32).div_ceil(64).min(blocks.len());
        let (head, rest) = blocks.split_at(var);
        Self {
            mid: t.mid,
            slot,
            head: head.to_vec(),
            kw: rest.iter().map(kw_of).collect(),
        }
    }

    /// Block `bi` of the slot's blocks with `value` in the slot.
    fn block(&self, bi: usize, value: &[u8; 32]) -> [u8; 64] {
        let mut b = self.head[bi];
        let (lo, hi) = (bi * 64, bi * 64 + 64);
        for (j, v) in value.iter().enumerate() {
            let at = self.slot + j;
            if (lo..hi).contains(&at) {
                b[at - lo] = *v;
            }
        }
        b
    }

    fn digest(&self, value: &[u8; 32]) -> [u8; 32] {
        let mut st = self.mid;
        for bi in 0..self.head.len() {
            compress(&mut st, &self.block(bi, value));
        }
        for kw in &self.kw {
            compress_kw(&mut st, kw);
        }
        sha256_of_32(&state_bytes(&st))
    }

    fn digest_x4(&self, values: &[[u8; 32]; LANES]) -> [[u8; 32]; LANES] {
        let mut st = [self.mid; LANES];
        for bi in 0..self.head.len() {
            let b = [0, 1, 2, 3].map(|l| self.block(bi, &values[l]));
            compress_x4(&mut st, [&b[0], &b[1], &b[2], &b[3]]);
        }
        for kw in &self.kw {
            compress_kw_x4(&mut st, kw);
        }
        let inner = st.map(|s| state_bytes(&s));
        sha256_of_32_x4([&inner[0], &inner[1], &inner[2], &inner[3]])
    }
}

impl Drop for Fast {
    fn drop(&mut self) {
        self.mid.zeroize();
        self.head.zeroize();
        self.kw.zeroize();
    }
}

/// Four nonces `SHA-256(seed || LE64(k))`, one block each.
fn nonces_x4(seed: &[u8; 32], ks: [u64; LANES]) -> [[u8; 32]; LANES] {
    let block = |k: u64| {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(seed);
        b[32..40].copy_from_slice(&k.to_le_bytes());
        b[40] = 0x80;
        b[62] = 0x01; // 320 bits
        b[63] = 0x40;
        b
    };
    let b = ks.map(block);
    let mut st = [IV; LANES];
    compress_x4(&mut st, [&b[0], &b[1], &b[2], &b[3]]);
    st.map(|s| state_bytes(&s))
}

/// Mode 4's nonces: the AES keys, and loaded into the AES instructions when the CPU has them.
pub(crate) struct Aes {
    pub(crate) keys: crate::aes::NonceKeys,
    #[cfg(target_arch = "x86_64")]
    ni: Option<crate::aes::ni::Keys>,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    pub(crate) arm: Option<crate::aes::arm::Keys>,
}

impl Aes {
    fn new(seed: &[u8; 32]) -> Self {
        let keys = crate::aes::NonceKeys::of(seed);
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code, reason = "AES-NI, after available() found it")]
        // SAFETY: available() checked the CPU has AES-NI.
        let ni = crate::aes::ni::available().then(|| unsafe { crate::aes::ni::Keys::new(&keys) });
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        #[allow(unsafe_code, reason = "ARMv8 AES, after available() found it")]
        // SAFETY: available() checked the CPU has the AES instructions.
        let arm =
            crate::aes::arm::available().then(|| unsafe { crate::aes::arm::Keys::new(&keys) });
        Self {
            keys,
            #[cfg(target_arch = "x86_64")]
            ni,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            arm,
        }
    }

    fn nonces_x4(&self, ks: [u64; LANES]) -> [[u8; 32]; LANES] {
        #[cfg(target_arch = "x86_64")]
        if let Some(ni) = &self.ni {
            #[allow(unsafe_code, reason = "AES-NI keys exist only when the CPU has it")]
            // SAFETY: `ni` was built after available() found AES-NI.
            return unsafe { ni.nonces_x4(ks) };
        }
        ks.map(|k| self.keys.nonce(k))
    }
}

/// What a job's fast rounds need, built once a scan.
pub(crate) struct Plan {
    filter: Filter,
    mode: Mode,
}

enum Mode {
    Pins {
        outputs: Fast,
        digests: Vec<Fast>,
        first_filter: Filter,
        aes: Option<Box<Aes>>,
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        arm: Option<(
            crate::fast_arm::ArmFast,
            crate::fast_arm::ArmFast,
            crate::fast_arm::ArmFast,
        )>,
    },
    Epoch {
        digests: Vec<Fast>,
        first_filter: Filter,
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        arm: Option<(crate::fast_arm::ArmFast, crate::fast_arm::ArmFast)>,
    },
    LegacyNonce {
        w: Fast,
        v: Fast,
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        arm: Option<(crate::fast_arm::ArmFast, crate::fast_arm::ArmFast)>,
    },
    Subset(Option<Suffix>),
}

/// The filter of a pins job's first (strictest) position: its window alone. The widest of the windows would let
/// through about two in three tries at pins-80 instead of one in 140.
fn first_filter(job: &Job, order: &[u32]) -> Filter {
    order
        .first()
        .and_then(|&i| job.windows.get(i as usize))
        .map_or_else(
            || Filter::new(&job.keys, &job.windows),
            |w| Filter::new(&job.keys, std::slice::from_ref(w)),
        )
}

impl Plan {
    pub(crate) fn new(job: &Job) -> Self {
        let mode = match &job.body {
            Body::PinsNonce(p) => {
                let first_filter = first_filter(job, &p.order);
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                let arm = (sha256::backend() == sha256::Backend::ArmSha2)
                    .then(|| {
                        p.order.first().and_then(|&first| {
                            let i0 = first as usize;
                            Some((
                                crate::fast_arm::ArmFast::new(&p.outputs)?,
                                crate::fast_arm::ArmFast::new(p.digests.get(i0)?)?,
                                crate::fast_arm::ArmFast::new(p.digests.get(i0 + 1)?)?,
                            ))
                        })
                    })
                    .flatten();
                Mode::Pins {
                    outputs: Fast::new(&p.outputs),
                    digests: p.digests.iter().map(Fast::new).collect(),
                    first_filter,
                    aes: (p.prf == NoncePrf::AesXor).then(|| Box::new(Aes::new(&p.seed))),
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                }
            }
            Body::PinsEpoch(e) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                let arm = (sha256::backend() == sha256::Backend::ArmSha2)
                    .then(|| {
                        let i0 = *e.order.first()? as usize;
                        crate::fast_arm::ArmFast::new(e.digests.get(i0)?)
                            .zip(crate::fast_arm::ArmFast::new(e.digests.get(i0 + 1)?))
                    })
                    .flatten();
                Mode::Epoch {
                    digests: e.digests.iter().map(Fast::new).collect(),
                    first_filter: first_filter(job, &e.order),
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                }
            }
            Body::LegacyNonce(b) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                let arm = (sha256::backend() == sha256::Backend::ArmSha2)
                    .then(|| {
                        crate::fast_arm::ArmFast::new(&b.w).zip(crate::fast_arm::ArmFast::new(&b.v))
                    })
                    .flatten();
                Mode::LegacyNonce {
                    w: Fast::new(&b.w),
                    v: Fast::new(&b.v),
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                }
            }
            Body::LegacySubset(s) => Mode::Subset(Suffix::new(s)),
        };
        Self {
            filter: Filter::new(&job.keys, &job.windows),
            mode,
        }
    }

    /// The tries `[a, b)` of the job, candidates pushed to `out`.
    #[allow(
        clippy::too_many_lines,
        reason = "one dispatch: each mode's ARMv8 fast path, then its portable rounds"
    )]
    pub(crate) fn run(&self, job: &Job, a: u64, b: u64, out: &mut Vec<Hit>) {
        match (&self.mode, &job.body) {
            (
                Mode::Pins {
                    outputs,
                    digests,
                    first_filter,
                    aes,
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                },
                Body::PinsNonce(p),
            ) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                if sha256::backend() == sha256::Backend::ArmSha2 {
                    if let (Some((ao, ad1, ad0)), Some(&first)) = (arm.as_ref(), p.order.first()) {
                        let i0 = first as usize;
                        // SAFETY: backend() confirmed ArmSha2.
                        #[allow(
                            unsafe_code,
                            reason = "ARMv8 SHA-256 fast path; backend() confirmed ArmSha2"
                        )]
                        unsafe {
                            crate::fast_arm::pins(
                                self,
                                job,
                                p,
                                aes.as_deref(),
                                ao,
                                ad1,
                                ad0,
                                digests,
                                first_filter,
                                i0,
                                a,
                                b,
                                out,
                            );
                        }
                        return;
                    }
                }
                self.pins(
                    job,
                    p,
                    aes.as_deref(),
                    outputs,
                    digests,
                    first_filter,
                    a,
                    b,
                    out,
                );
            }
            (
                Mode::Epoch {
                    digests,
                    first_filter,
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                },
                Body::PinsEpoch(e),
            ) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                if sha256::backend() == sha256::Backend::ArmSha2 {
                    if let (Some((ad1, ad0)), Some(&first)) = (arm.as_ref(), e.order.first()) {
                        // SAFETY: backend() confirmed ArmSha2.
                        #[allow(
                            unsafe_code,
                            reason = "ARMv8 SHA-256 fast path; backend() confirmed ArmSha2"
                        )]
                        unsafe {
                            crate::fast_arm::epoch(
                                self,
                                job,
                                e,
                                ad1,
                                ad0,
                                digests,
                                first_filter,
                                first as usize,
                                a,
                                b,
                                out,
                            );
                        }
                        return;
                    }
                }
                self.epoch(job, e, digests, first_filter, a, b, out);
            }
            (
                Mode::LegacyNonce {
                    w,
                    v,
                    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                    arm,
                },
                Body::LegacyNonce(n),
            ) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                if sha256::backend() == sha256::Backend::ArmSha2 {
                    if let Some((aw, av)) = arm.as_ref() {
                        // SAFETY: backend() confirmed ArmSha2.
                        #[allow(
                            unsafe_code,
                            reason = "ARMv8 SHA-256 fast path; backend() confirmed ArmSha2"
                        )]
                        unsafe {
                            crate::fast_arm::legacy_nonce(job, n, aw, av, &self.filter, a, b, out);
                        }
                        return;
                    }
                }
                self.legacy_nonce(job, n, w, v, a, b, out);
            }
            (Mode::Subset(suffix), Body::LegacySubset(s)) => {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                if sha256::backend() == sha256::Backend::ArmSha2 {
                    if let Some(x) = suffix.as_ref() {
                        // SAFETY: backend() confirmed ArmSha2.
                        #[allow(
                            unsafe_code,
                            reason = "ARMv8 SHA-256 fast path; backend() confirmed ArmSha2"
                        )]
                        unsafe {
                            crate::fast_arm::subset(job, s, x, &self.filter, a, b, out);
                        }
                        return;
                    }
                }
                self.subset(job, s, suffix.as_ref(), a, b, out);
            }
            // A plan is built from its own job; anything else runs the definition.
            _ => out.extend((a..b).filter_map(|k| job.try_index(k))),
        }
    }

    fn check(&self, job: &Job, w: &Window, z0: &[u8; 32], z1: &[u8; 32]) -> Option<u32> {
        if self.filter.pass(z0, z1) {
            job.check(w, z0, z1)
        } else {
            None
        }
    }

    /// Mode 1: the first position (the strictest) four nonces at a time; the rest, for the few that pass it, one at a
    /// time with the digests already made.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one plan, passed apart to keep the borrows simple"
    )]
    fn pins(
        &self,
        job: &Job,
        p: &PinsNonce,
        aes: Option<&Aes>,
        outputs: &Fast,
        digests: &[Fast],
        first_filter: &Filter,
        a: u64,
        b: u64,
        out: &mut Vec<Hit>,
    ) {
        let Some(&first) = p.order.first() else {
            return;
        };
        let i0 = first as usize;
        let (Some(d1), Some(d0), Some(w0)) =
            (digests.get(i0), digests.get(i0 + 1), job.windows.get(i0))
        else {
            return;
        };
        let mut k = a;
        while k < b {
            let ks = [0, 1, 2, 3].map(|l| k.saturating_add(l));
            let nonces = match aes {
                Some(aes) => aes.nonces_x4(ks),
                None => nonces_x4(&p.seed, ks),
            };
            let outs = outputs.digest_x4(&nonces);
            let (z1, z0) = (d1.digest_x4(&outs), d0.digest_x4(&outs));
            for l in 0..LANES {
                if ks[l] >= b {
                    break;
                }
                let Some(kid) = first_filter
                    .pass(&z0[l], &z1[l])
                    .then(|| job.check(w0, &z0[l], &z1[l]))
                    .flatten()
                else {
                    continue;
                };
                if let Some(kid) =
                    self.pins_rest(job, &p.order, digests, &outs[l], (i0, z1[l], z0[l]), kid)
                {
                    out.push(Hit { index: ks[l], kid });
                }
            }
            k = k.saturating_add(LANES as u64);
        }
    }

    /// Mode 5: the first position four locktimes at a time, straight from the slot's value (no nonce, no
    /// hashOutputs); the rest as mode 1.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one plan, passed apart to keep the borrows simple"
    )]
    fn epoch(
        &self,
        job: &Job,
        e: &PinsEpoch,
        digests: &[Fast],
        first_filter: &Filter,
        a: u64,
        b: u64,
        out: &mut Vec<Hit>,
    ) {
        let Some(&first) = e.order.first() else {
            return;
        };
        let i0 = first as usize;
        let (Some(d1), Some(d0), Some(w0)) =
            (digests.get(i0), digests.get(i0 + 1), job.windows.get(i0))
        else {
            return;
        };
        let b = b.min(crate::spend::EPOCH_TRIES);
        let mut k = a;
        while k < b {
            let ks = [0, 1, 2, 3].map(|l| k.saturating_add(l));
            let vals = ks.map(|j| e.value_at(u32::try_from(j).unwrap_or(u32::MAX)));
            let (z1, z0) = (d1.digest_x4(&vals), d0.digest_x4(&vals));
            for l in 0..LANES {
                if ks[l] >= b {
                    break;
                }
                let Some(kid) = first_filter
                    .pass(&z0[l], &z1[l])
                    .then(|| job.check(w0, &z0[l], &z1[l]))
                    .flatten()
                else {
                    continue;
                };
                if let Some(kid) =
                    self.pins_rest(job, &e.order, digests, &vals[l], (i0, z1[l], z0[l]), kid)
                {
                    out.push(Hit { index: ks[l], kid });
                }
            }
            k = k.saturating_add(LANES as u64);
        }
    }

    /// Positions after the first, for one try with `outs` in every digest's slot: the last position's kid, or `None`
    /// at the first that fails.
    pub(crate) fn pins_rest(
        &self,
        job: &Job,
        order: &[u32],
        digests: &[Fast],
        outs: &[u8; 32],
        (i0, z1, z0): (usize, [u8; 32], [u8; 32]),
        mut kid: u32,
    ) -> Option<u32> {
        let mut dig: Vec<Option<[u8; 32]>> = vec![None; digests.len()];
        *dig.get_mut(i0)? = Some(z1);
        *dig.get_mut(i0 + 1)? = Some(z0);
        let mut get = |j: usize| -> Option<[u8; 32]> {
            let slot = dig.get_mut(j)?;
            if slot.is_none() {
                *slot = Some(digests.get(j)?.digest(outs));
            }
            *slot
        };
        for &i in order.iter().skip(1) {
            let i = i as usize;
            let (z1, z0) = (get(i)?, get(i + 1)?);
            kid = self.check(job, job.windows.get(i)?, &z0, &z1)?;
        }
        Some(kid)
    }

    /// Mode 2, four nonces at a time.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one plan, passed apart to keep the borrows simple"
    )]
    fn legacy_nonce(
        &self,
        job: &Job,
        n: &LegacyNonce,
        w: &Fast,
        v: &Fast,
        a: u64,
        b: u64,
        out: &mut Vec<Hit>,
    ) {
        let Some(win) = job.windows.first() else {
            return;
        };
        let mut k = a;
        while k < b {
            let ks = [0, 1, 2, 3].map(|l| k.saturating_add(l));
            let nonces = nonces_x4(&n.seed, ks);
            let (z1, z0) = (w.digest_x4(&nonces), v.digest_x4(&nonces));
            for l in 0..LANES {
                if ks[l] >= b {
                    break;
                }
                if let Some(kid) = self.check(job, win, &z0[l], &z1[l]) {
                    out.push(Hit { index: ks[l], kid });
                }
            }
            k = k.saturating_add(LANES as u64);
        }
    }

    /// Mode 3, ranks `[a, b)` in order. The hash of the message up to the last deletion is kept as the last deletion
    /// moves on (Espresso's `_search_subset`); a try hashes the rest of the block it stands in, and from the next
    /// block on the message is the same for every subset, so its blocks run from schedules made once, four tries side
    /// by side.
    fn subset(
        &self,
        job: &Job,
        s: &LegacySubset,
        suffix: Option<&Suffix>,
        a: u64,
        b: u64,
        out: &mut Vec<Hit>,
    ) {
        let n = s.pos.len();
        let t = s.picks as usize;
        let (Some(mut sub), Some(w)) = (unrank(a, n, t), job.windows.first()) else {
            return;
        };
        let head_len = s.head.len();
        let pos = |c: usize| s.pos.get(c).copied().unwrap_or(0) as usize;
        // The state over the message up to pos[sub[t-1]] (in base), earlier deletions applied: (hasher, base offset).
        let prefix = |sub: &[usize]| -> (Sha256, usize) {
            let first = sub.first().copied().unwrap_or(0);
            let at = s.mid_at.get(first).copied().unwrap_or(0) as usize;
            let mut h =
                Sha256::from_state(s.mid.get(first).copied().unwrap_or(sha256::IV), at as u64);
            let mut cursor = at;
            if cursor < head_len {
                h.update(s.head.get(cursor..).unwrap_or_default());
                cursor = head_len;
            }
            let mut bo = cursor - head_len;
            for c in sub.iter().take(sub.len().saturating_sub(1)) {
                h.update(s.base.get(bo..pos(*c)).unwrap_or_default());
                bo = pos(*c) + PUSH;
            }
            let last = pos(sub.last().copied().unwrap_or(0));
            h.update(s.base.get(bo..last).unwrap_or_default());
            (h, last)
        };
        let (mut run, mut run_at) = prefix(&sub);
        let mut lanes = Lanes::default();
        let mut r = a;
        loop {
            if let Some((x, (state, block))) = suffix.and_then(|x| x.start(&run).map(|st| (x, st)))
            {
                lanes.push(r, state, block);
                if lanes.len == LANES {
                    lanes.flush(x, |rank, z1| self.found(job, w, &s.z0, &z1, rank, out));
                }
            } else {
                // No shared suffix to run from: the plain rounds.
                let mut h = run.clone();
                h.update(s.base.get(run_at + PUSH..).unwrap_or_default());
                h.update(&s.tail);
                let z1 = sha256::sha256_of_32(&h.finalize());
                self.found(job, w, &s.z0, &z1, r, out);
            }
            r += 1;
            if r >= b {
                break;
            }
            // Next combination; when only the last moves, extend the running hash over the push it leaves.
            let last = t - 1;
            if let Some(c) = sub.get_mut(last).filter(|c| **c + 1 < n) {
                run.update(s.base.get(pos(*c)..pos(*c + 1)).unwrap_or_default());
                *c += 1;
                run_at = pos(*c);
            } else {
                if !crate::reference::next_combination(&mut sub, n) {
                    break;
                }
                (run, run_at) = prefix(&sub);
            }
        }
        if let Some(x) = suffix {
            lanes.flush(x, |rank, z1| self.found(job, w, &s.z0, &z1, rank, out));
        }
    }

    fn found(
        &self,
        job: &Job,
        w: &Window,
        z0: &[u8; 32],
        z1: &[u8; 32],
        rank: u64,
        out: &mut Vec<Hit>,
    ) {
        if let Some(kid) = self.check(job, w, z0, z1) {
            out.push(Hit { index: rank, kid });
        }
    }
}

/// The subset message from the earliest point every subset agrees on: the message with the first t free pushes
/// deleted, padded, its blocks from `from` on as schedules. A subset whose last deletion ends at message offset A
/// has exactly these bytes from A on.
pub(crate) struct Suffix {
    pub(crate) full: Vec<u8>,
    pub(crate) len: usize,
    pub(crate) from: usize,
    pub(crate) kw: Vec<Kw>,
}

impl Suffix {
    fn new(s: &LegacySubset) -> Option<Self> {
        let t = s.picks as usize;
        let last = *s.pos.get(t.checked_sub(1)?)? as usize;
        let mut full = s.head.clone();
        let mut bo = 0usize;
        for p in s.pos.iter().take(t) {
            full.extend_from_slice(s.base.get(bo..*p as usize)?);
            bo = *p as usize + PUSH;
        }
        full.extend_from_slice(s.base.get(bo..)?);
        full.extend_from_slice(&s.tail);
        let len = full.len();
        full.push(0x80);
        while full.len() % 64 != 56 {
            full.push(0);
        }
        full.extend_from_slice(&(len as u64 * 8).to_be_bytes());
        // Where the first t deletions end: every subset's last deletion ends there or later.
        let a_min = (s.head.len() + last + PUSH).checked_sub(PUSH * t)?;
        let from = a_min.div_ceil(64);
        let kw = full
            .as_chunks::<64>()
            .0
            .get(from..)?
            .iter()
            .map(kw_of)
            .collect();
        Some(Self {
            full,
            len,
            from,
            kw,
        })
    }

    /// From the running hash (the message up to the last deletion): the state at the next block boundary and that
    /// block's index. `None` when the boundary would run into the padding (a tail under one block), which the plain
    /// rounds then take.
    fn start(&self, run: &Sha256) -> Option<([u32; 8], usize)> {
        let at = usize::try_from(run.len()).ok()?;
        let need = (64 - at % 64) % 64;
        if at + need > self.len || (at + need) / 64 < self.from {
            return None;
        }
        let mut h = run.clone();
        h.update(self.full.get(at..at + need)?);
        Some((h.state(), (at + need) / 64))
    }
}

impl Drop for Suffix {
    fn drop(&mut self) {
        self.full.zeroize();
        self.kw.zeroize();
    }
}

/// Up to four tries waiting for their shared blocks: rank, state, and the block index the state stands at.
#[derive(Default)]
struct Lanes {
    rank: [u64; LANES],
    state: [[u32; 8]; LANES],
    block: [usize; LANES],
    len: usize,
}

impl Lanes {
    fn push(&mut self, rank: u64, state: [u32; 8], block: usize) {
        self.rank[self.len] = rank;
        self.state[self.len] = state;
        self.block[self.len] = block;
        self.len += 1;
    }

    /// Runs the waiting tries to the end of the message and hands each `(rank, z1)` to `hit`. Each lane first takes
    /// the blocks only it still needs; the last blocks, which every lane needs, run four side by side.
    fn flush(&mut self, x: &Suffix, mut hit: impl FnMut(u64, [u8; 32])) {
        if self.len == 0 {
            return;
        }
        let end = x.from + x.kw.len();
        // Empty lanes copy lane 0 and are dropped at the end.
        for l in self.len..LANES {
            self.state[l] = self.state[0];
            self.block[l] = self.block[0];
        }
        let shared_from = self.block.iter().copied().max().unwrap_or(end).min(end);
        for l in 0..LANES {
            for kw in
                x.kw.get(self.block[l] - x.from..shared_from - x.from)
                    .unwrap_or_default()
            {
                compress_kw(&mut self.state[l], kw);
            }
        }
        for kw in x.kw.get(shared_from - x.from..).unwrap_or_default() {
            compress_kw_x4(&mut self.state, kw);
        }
        let inner = self.state.map(|s| state_bytes(&s));
        let z1 = sha256_of_32_x4([&inner[0], &inner[1], &inner[2], &inner[3]]);
        for (rank, z) in self.rank.iter().zip(z1).take(self.len) {
            hit(*rank, z);
        }
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{Fast, Filter};
    use crate::job::{Template, Window};
    use crate::u256::U256;

    /// The filter (the top bits of every signed scalar) and a template's laid-out blocks are wiped before they are
    /// freed.
    #[test]
    fn the_filter_and_the_templates_are_wiped_when_they_drop() {
        let keys: Vec<U256> = (1..40u64)
            .map(|i| U256([i, i.wrapping_mul(0x9e37), i << 7, (i << 56) | 0x1234]))
            .collect();
        let w = Window::of(57).unwrap();
        let f = Filter::new(&keys, &[w]);
        let at = f
            .near
            .chunks(2)
            .position(|c| c.iter().any(|w| *w != 0) && c.iter().any(|w| *w != u64::MAX))
            .unwrap();
        let needle: Vec<u8> = f.near[2 * at..2 * at + 2]
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .collect();
        assert_eq!(crate::freed::holding(&needle, || drop(f)), 0);
        // The watch itself sees an unwiped copy.
        let copy = needle.clone();
        assert!(crate::freed::holding(&needle, || drop(copy)) > 0);
        let tail: Vec<u8> = (0..150u8).map(|i| i.wrapping_mul(29) ^ 0x5a).collect();
        let t = Template {
            mid: [7; 8],
            skip: 64,
            total: 64 + 150,
            slot: 8,
            tail: tail.clone(),
        };
        let fast = Fast::new(&t);
        assert_eq!(crate::freed::holding(&tail[40..56], || drop(fast)), 0);
    }

    /// The filter never turns away a try whose x lies within a window of a key: x built from a key and an offset
    /// within the bound, z0 at random and z1 = z0 + x / 2 mod n, at the edges of the window and of the group.
    #[test]
    fn the_filter_passes_every_try_within_a_window() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let rand =
            |next: &mut dyn FnMut() -> u64| U256([next(), next(), next(), next() >> 1]).reduce();
        let half = U256::from_u64(2).inv_mod();
        for d in [49u8, 56, 59] {
            let w = Window::of(d).unwrap();
            let keys: Vec<U256> = {
                let mut k: Vec<U256> = (0..60).map(|_| rand(&mut next)).collect();
                k.push(U256::ZERO.sub_mod(&U256::ONE));
                k.push(U256::ONE);
                k.sort_unstable();
                k
            };
            let f = Filter::new(&keys, &[w]);
            for k in &keys {
                for off in [
                    U256::ZERO,
                    w.bound,
                    w.floor,
                    w.bound.neg_mod(),
                    w.floor.neg_mod(),
                ] {
                    let x = k.add_mod(&off);
                    for _ in 0..20 {
                        let z0 = rand(&mut next);
                        let z1 = z0.add_mod(&x.mul_mod(&half));
                        assert!(f.pass(&z0.to_be_bytes(), &z1.to_be_bytes()), "d {d}");
                    }
                }
            }
        }
    }
}
