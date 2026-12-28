//! The GPU table against the definition of a try, through a Rust model of the Metal kernel that reads the job bytes
//! and the table exactly as `metal/search.metal` does; and the [`Gpu`] engine over fake backends that stop, overflow
//! and give up, through the real C ABI.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    reason = "test code over fixed small inputs, and fake backends behind the C ABI"
)]

use std::ffi::c_void;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};

use super::ffi::{
    Backend, LqsbGpuBackend, LqsbScanRequest, LqsbScanResult, HOST_ABI_VERSION, STATUS_DONE,
    STATUS_OVERFLOW, STATUS_STOPPED, STATUS_UNAVAILABLE,
};
use super::*;
use crate::derive::{self, VaultKey};
use crate::job::{self, unrank, Window};
use crate::kind::{test_lengths, Family, Layout, LockKind};
use crate::legacy::LegacyLock;
use crate::pins::PinsLock;
use crate::search::{self, Outcome};
use crate::sha256::compress_portable;
use crate::spend::{SearchSeed, SpendTemplate};
use crate::u256::N;

fn template(family: Family) -> SpendTemplate {
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    let funding = OutPoint {
        txid: Txid::from_byte_array([0x11; 32]),
        vout: 3,
    };
    SpendTemplate::new(family, funding, 100_000, vec![out]).unwrap()
}

fn pins_lock(real: bool) -> PinsLock {
    let layout = if real {
        let Layout::Pins(l) = LockKind::Pins80.layout() else {
            unreachable!()
        };
        l
    } else {
        test_lengths::pins()
    };
    PinsLock::new(
        layout.clone(),
        derive::pins(&VaultKey([7; 32]), &layout).unwrap(),
    )
    .unwrap()
}

fn legacy_lock(real: bool) -> LegacyLock {
    let layout = if real {
        let Layout::Legacy(l) = LockKind::Legacy124.layout() else {
            unreachable!()
        };
        l
    } else {
        test_lengths::legacy()
    };
    LegacyLock::new(
        layout.clone(),
        derive::legacy(&VaultKey([9; 32]), &layout).unwrap(),
    )
    .unwrap()
}

fn wide(job: &Job) -> Job {
    let mut j = job.clone();
    for w in &mut j.windows {
        *w = Window {
            bound: U256::ZERO.overflowing_sub(&U256::ONE).0,
            floor: U256::ZERO,
        };
    }
    j
}

// ------------------------------------------------------------ the model of search.metal

struct Model<'a> {
    job: &'a [u8],
    tab: Vec<u32>,
}

impl Model<'_> {
    fn j(&self, byte: u32) -> u32 {
        let b = byte as usize;
        u32::from_le_bytes([
            self.job[b],
            self.job[b + 1],
            self.job[b + 2],
            self.job[b + 3],
        ])
    }
    fn t(&self, i: u32) -> u32 {
        self.tab[i as usize]
    }
    fn scalar(&self, off: u32) -> U256 {
        let mut l = [0u64; 4];
        for (i, x) in l.iter_mut().enumerate() {
            let i = i as u32;
            *x = u64::from(self.j(off + 8 * i)) | (u64::from(self.j(off + 8 * i + 4)) << 32);
        }
        U256(l)
    }

    fn compress_words(st: &mut [u32; 8], w: &[u32; 16]) {
        let mut b = [0u8; 64];
        for (c, x) in b.chunks_mut(4).zip(w) {
            c.copy_from_slice(&x.to_be_bytes());
        }
        compress_portable(st, &b);
    }

    fn compress_kw(st: &mut [u32; 8], kw: &[u32]) {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for k in kw.iter().take(64) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*k);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(s0.wrapping_add(maj));
        }
        for (s, v) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    /// compress_from: rounds from `skip` on, starting from the working variables `v`.
    fn compress_from(s: &[u32; 8], v: &[u32; 8], skip: u32, m: &[u32; 16]) -> [u32; 8] {
        let mut w = [0u32; 64];
        w[..16].copy_from_slice(m);
        for i in 16..64 {
            let (w15, w2) = (w[i - 15], w[i - 2]);
            w[i] = w[i - 16]
                .wrapping_add(w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3))
                .wrapping_add(w[i - 7])
                .wrapping_add(w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10));
        }
        let kw: Vec<u32> = (skip as usize..64)
            .map(|i| K256[i].wrapping_add(w[i]))
            .collect();
        let mut st = *v;
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = st;
        for k in &kw {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*k);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(s0.wrapping_add(maj));
        }
        st = [a, b, c, d, e, f, g, h];
        let mut out = [0u32; 8];
        for i in 0..8 {
            out[i] = s[i].wrapping_add(st[i]);
        }
        out
    }

    fn outer(st: &[u32; 8]) -> [u32; 8] {
        let mut w = [0u32; 16];
        w[..8].copy_from_slice(st);
        w[8] = 0x8000_0000;
        w[15] = 256;
        let mut out = IV;
        Self::compress_words(&mut out, &w);
        out
    }

    fn limbs(z: &[u32; 8]) -> U256 {
        let mut l = [0u64; 4];
        for (i, x) in l.iter_mut().enumerate() {
            *x = (u64::from(z[6 - 2 * i]) << 32) | u64::from(z[7 - 2 * i]);
        }
        U256(l).reduce()
    }

    fn template_digest(&self, t: u32, v: &[u32; 8]) -> [u32; 8] {
        let d = DESC_AT as u32 + DESC_LEN as u32 * t;
        let (mid_at, nb, q, r, spill, words, kws) = (
            self.t(d),
            self.t(d + 1),
            self.t(d + 2),
            self.t(d + 3),
            self.t(d + 4),
            self.t(d + 5),
            self.t(d + 6),
        );
        let mut sv = [0u32; 9];
        if r == 0 {
            sv[..8].copy_from_slice(v);
        } else {
            let sh = 8 * r;
            sv[0] = v[0] >> sh;
            for j in 1..8 {
                sv[j] = (v[j - 1] << (32 - sh)) | (v[j] >> sh);
            }
            sv[8] = v[7] << (32 - sh);
        }
        let mut w = [0u32; 16];
        for (i, x) in w.iter_mut().enumerate() {
            *x = self.t(words + i as u32);
        }
        for (j, s) in sv.iter().enumerate() {
            let at = q as usize + j;
            if at < 16 {
                w[at] |= s;
            }
        }
        let mut mid = [0u32; 8];
        let mut pre = [0u32; 8];
        for i in 0..8 {
            mid[i] = self.j(mid_at + 4 * i as u32);
            pre[i] = self.t(d + 8 + i as u32);
        }
        let mut st = Self::compress_from(&mid, &pre, q, &w);
        let mut b = 1;
        if spill == 1 {
            for (i, x) in w.iter_mut().enumerate() {
                *x = self.t(words + 16 + i as u32);
            }
            for (j, s) in sv.iter().enumerate() {
                let at = q as usize + j;
                if at >= 16 {
                    w[at - 16] |= s;
                }
            }
            Self::compress_words(&mut st, &w);
            b = 2;
        }
        while b < nb {
            let at = (kws + 64 * (b - 1 - spill)) as usize;
            Self::compress_kw(&mut st, &self.tab[at..at + 64]);
            b += 1;
        }
        Self::outer(&st)
    }

    fn nonce(&self, k: u64) -> [u32; 8] {
        let seed = self.t(16);
        let mut w = [0u32; 16];
        for (i, x) in w.iter_mut().take(8).enumerate() {
            *x = self.j(seed + 4 * i as u32).swap_bytes();
        }
        w[8] = (k as u32).swap_bytes();
        w[9] = ((k >> 32) as u32).swap_bytes();
        w[10] = 0x8000_0000;
        w[15] = 320;
        let mut pre = [0u32; 8];
        for (i, x) in pre.iter_mut().enumerate() {
            *x = self.t(20 + i as u32);
        }
        Self::compress_from(&IV, &pre, 8, &w)
    }

    /// Mirrors `aes_encrypt`: AES-128 over the round-key words at table word `rk`, from the round table.
    fn aes(&self, rk: u32, i: [u32; 4]) -> [u32; 4] {
        let te = |x: u32, rot: u32| crate::aes::TE0[(x & 0xff) as usize].rotate_right(rot);
        let sb = |x: u32| (crate::aes::TE0[(x & 0xff) as usize] >> 16) & 0xff;
        let k = |n: u32| self.t(rk + n);
        let mut s = [i[0] ^ k(0), i[1] ^ k(1), i[2] ^ k(2), i[3] ^ k(3)];
        for r in 1..10u32 {
            let mut t = [0u32; 4];
            for c in 0..4usize {
                t[c] = te(s[c] >> 24, 0)
                    ^ te(s[(c + 1) % 4] >> 16, 8)
                    ^ te(s[(c + 2) % 4] >> 8, 16)
                    ^ te(s[(c + 3) % 4], 24)
                    ^ k(4 * r + c as u32);
            }
            s = t;
        }
        let mut out = [0u32; 4];
        for c in 0..4usize {
            out[c] = ((sb(s[c] >> 24) << 24)
                ^ (sb(s[(c + 1) % 4] >> 16) << 16)
                ^ (sb(s[(c + 2) % 4] >> 8) << 8)
                ^ sb(s[(c + 3) % 4]))
                ^ k(40 + c as u32);
        }
        out
    }

    /// Mirrors `aes_nonce_of`: mode 4's nonce from the round keys at table word 19.
    fn aes_nonce(&self, k: u64) -> [u32; 8] {
        let k0 = self.t(19);
        let (c0, c1) = ((k as u32).swap_bytes(), ((k >> 32) as u32).swap_bytes());
        let mut out = [0u32; 8];
        for i in 0..2u32 {
            let a = self.aes(k0, [c0, c1, i << 24, 0]);
            let b = self.aes(k0 + 44, [c0, c1, i << 24, 0]);
            for x in 0..4 {
                out[4 * i as usize + x] = a[x] ^ b[x];
            }
        }
        out
    }

    /// Mirrors `lqsb_pins_epoch`'s slot: the job's value, nLockTime set to `j ^ mask`.
    fn epoch_value(&self, k: u64) -> [u32; 8] {
        let val = self.t(16);
        let mut v = [0u32; 8];
        for (i, x) in v.iter_mut().enumerate() {
            *x = self.j(val + 4 * i as u32).swap_bytes();
        }
        v[6] = ((k as u32) ^ self.j(val + 32)).swap_bytes();
        v
    }

    /// The positions of a pins try from its digests' slot value, as `pins_try` and `pins_verify_cold` take them.
    fn pins_positions(&self, outs: &[u32; 8]) -> Option<u32> {
        let h = self.t(17);
        let order = self.t(18);
        let mut kid = 0;
        for p in 0..h {
            let i = self.j(order + 4 * p);
            let z1_w = self.template_digest(1 + i, outs);
            let z0_w = self.template_digest(2 + i, outs);
            let z1 = Self::limbs(&z1_w);
            let z0 = Self::limbs(&z0_w);
            kid = self.check(i, z0_w[0], z1_w[0], &z0, &z1, p == 0)?;
        }
        Some(kid)
    }

    /// Stage 1 filter: mirrors `search.metal`'s `near_top16` on raw (unreduced) top digest words.
    fn near_top16(&self, z0_top: u32, z1_top: u32) -> bool {
        if z0_top == u32::MAX || z1_top == u32::MAX {
            return true;
        }
        let top = (z1_top.wrapping_sub(z0_top) >> 15) & 0xffff;
        (self.t(self.t(12) + (top >> 5)) >> (top & 31)) & 1 == 1
    }

    /// Stage 2 filter: mirrors `search.metal`'s `near_top32` bit-for-bit on raw (unreduced) top digest words.
    fn near_top32(&self, w: u32, z0_top: u32, z1_top: u32) -> bool {
        if z0_top == u32::MAX || z1_top == u32::MAX {
            return true;
        }
        let win_off = self.t(8) + 64 * w;
        let bound_hi = self.j(win_off + 28);
        if bound_hi >= 0x3fff_ffff {
            return true;
        }
        let rad = bound_hi.wrapping_add(9);
        let est = z1_top.wrapping_sub(z0_top) << 1;
        let nk = self.t(4) as usize;
        let keys = self.t(5);
        let (mut lo, mut hi) = (0usize, nk);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            if self.j(keys + 32 * mid as u32 + 28) >= est {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let below = if lo == 0 { nk - 1 } else { lo - 1 };
        let above = if lo == nk { 0 } else { lo };
        let db = est.wrapping_sub(self.j(keys + 32 * below as u32 + 28));
        if db <= rad || db >= 0u32.wrapping_sub(rad) {
            return true;
        }
        let da = self.j(keys + 32 * above as u32 + 28).wrapping_sub(est);
        da <= rad || da >= 0u32.wrapping_sub(rad)
    }

    fn check(
        &self,
        w: u32,
        z0_top: u32,
        z1_top: u32,
        z0: &U256,
        z1: &U256,
        use_near: bool,
    ) -> Option<u32> {
        if use_near && (!self.near_top16(z0_top, z1_top) || !self.near_top32(w, z0_top, z1_top)) {
            return None;
        }
        let diff = z0.sub_mod(z1);
        let d = diff.add_mod(&diff);
        let x = d.neg_mod();
        let nk = self.t(4) as usize;
        let (keys, kid, win) = (self.t(5), self.t(6), self.t(8) + 64 * w);
        let (mut lo, mut hi) = (0usize, nk);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            if self.scalar(keys + 32 * mid as u32) >= x {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let below = if lo == 0 { nk - 1 } else { lo - 1 };
        let above = if lo == nk { 0 } else { lo };
        let (bound, floor) = (self.scalar(win), self.scalar(win + 32));
        for i in [below, above] {
            let t = self.scalar(keys + 32 * i as u32).sub_mod(&x);
            let neg = t.neg_mod();
            let u = if t <= neg { t } else { neg };
            if u <= bound && u > floor {
                return Some(self.j(kid + 4 * i as u32));
            }
        }
        None
    }

    fn try_index(&self, k: u64) -> Option<Hit> {
        let kid = match self.t(3) {
            1 => self.pins_positions(&self.template_digest(0, &self.nonce(k)))?,
            4 => self.pins_positions(&self.template_digest(0, &self.aes_nonce(k)))?,
            5 => self.pins_positions(&self.epoch_value(k))?,
            2 => {
                let n = self.nonce(k);
                let z1_w = self.template_digest(0, &n);
                let z0_w = self.template_digest(1, &n);
                let z1 = Self::limbs(&z1_w);
                let z0 = Self::limbs(&z0_w);
                self.check(0, z0_w[0], z1_w[0], &z0, &z1, true)?
            }
            _ => return self.subset(k),
        };
        Some(Hit { index: k, kid })
    }

    /// Espresso's subset_candidate over the table: gather from bw, the shared blocks from full_kw and post_kw.
    fn subset(&self, rank: u64) -> Option<Hit> {
        let n = self.t(16) as usize;
        let picks = self.t(17) as usize;
        let (cofs, q) = (self.t(18), self.t(19));
        let (base, pos_off, mid_off, mid_at_off) = (self.t(21), self.t(22), self.t(23), self.t(24));
        let (bw, stride, full) = (self.t(27), self.t(28), self.t(29));
        // unrank through the table's binomials
        let bn = self.t(26);
        let mut c = Vec::new();
        let mut x = 0usize;
        let mut r = rank;
        for i in 0..picks {
            let left = picks - 1 - i;
            loop {
                let at = bn + 2 * ((n - 1 - x) * (picks + 1) + left) as u32;
                let b = u64::from(self.t(at)) | (u64::from(self.t(at + 1)) << 32);
                if r < b {
                    break;
                }
                r -= b;
                x += 1;
            }
            c.push(x);
            x += 1;
        }
        assert_eq!(Some(c.clone()), unrank(rank, n, picks));
        let p: Vec<u32> = c.iter().map(|k| self.j(pos_off + 4 * *k as u32)).collect();
        let mut st = [0u32; 8];
        for (i, s) in st.iter_mut().enumerate() {
            *s = self.j(mid_off + 32 * c[0] as u32 + 4 * i as u32);
        }
        let mut m = self.j(mid_at_off + 4 * c[0] as u32);
        let mut bo = m - cofs;
        let mut k = 0usize;
        let last_del = cofs + p[picks - 1] - (picks as u32 - 1) * PUSH as u32;
        while m < q {
            if last_del <= m {
                let at = (full + 64 * (m >> 6)) as usize;
                Self::compress_kw(&mut st, &self.tab[at..at + 64]);
                m += 64;
                continue;
            }
            let mut w = [0u32; 16];
            for x in &mut w {
                while k < picks && bo == p[k] {
                    bo += PUSH as u32;
                    k += 1;
                }
                if k == picks || p[k] >= bo + 4 {
                    *x = self.t(bw + (bo & 3) * stride + (bo >> 2));
                    bo += 4;
                    continue;
                }
                let mut v = 0u32;
                for _ in 0..4 {
                    while k < picks && bo == p[k] {
                        bo += PUSH as u32;
                        k += 1;
                    }
                    v = (v << 8) | u32::from(self.job[(base + bo) as usize]);
                    bo += 1;
                }
                *x = v;
            }
            Self::compress_words(&mut st, &w);
            m += 64;
        }
        let post = self.t(30);
        for o in 0..self.t(25) {
            let at = (post + 64 * o) as usize;
            Self::compress_kw(&mut st, &self.tab[at..at + 64]);
        }
        let z1_w = Self::outer(&st);
        let z1 = Self::limbs(&z1_w);
        let mut l = [0u64; 4];
        for (i, x) in l.iter_mut().enumerate() {
            *x =
                u64::from(self.t(32 + 2 * i as u32)) | (u64::from(self.t(33 + 2 * i as u32)) << 32);
        }
        let kid = self.check(0, self.t(39), z1_w[0], &U256(l), &z1, true)?;
        Some(Hit { index: rank, kid })
    }
}

fn model_hits(job: &Job, ks: impl Iterator<Item = u64>) -> Vec<Option<Hit>> {
    let bytes = job.to_bytes();
    let tab = table(job).unwrap();
    let words: Vec<u32> = tab
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(&tab[..8], TABLE_MAGIC.as_slice());
    let m = Model {
        job: &bytes,
        tab: words,
    };
    ks.map(|k| m.try_index(k)).collect()
}

fn agree(job: &Job, ks: &[u64]) {
    let model = model_hits(job, ks.iter().copied());
    let def: Vec<Option<Hit>> = ks.iter().map(|k| job.try_index(*k)).collect();
    assert_eq!(model, def);
}

#[test]
fn n_is_the_order() {
    assert_eq!(N.0[3], u64::MAX);
}

#[test]
fn model_agrees_on_pins_nonces() {
    for real in [false, true] {
        let j = job::pins_nonce_job(
            &pins_lock(real),
            &template(Family::Pins),
            &SearchSeed::saved([3; 32]),
        )
        .unwrap();
        let ks: Vec<u64> = (0..64).chain([u64::MAX - 1, 1 << 40]).collect();
        agree(&wide(&j), &ks);
        agree(&j, &(0..2000).collect::<Vec<_>>());
    }
}

/// A pins template in a dev spend mode.
fn mode_template(mode: crate::spend::SpendMode) -> SpendTemplate {
    template(Family::Pins).with_mode(mode).unwrap()
}

/// A pins search builds its job once: the job whose id the checkpoint carries is the one its first batch scans
/// (a `two-level` search's epoch 0), not built a second time for every wallet slice.
#[test]
fn a_pins_search_builds_its_job_once() {
    use crate::spend::SpendMode;
    let lock = pins_lock(false);
    for mode in SpendMode::ALL {
        let tpl = mode_template(mode);
        let seed = SearchSeed::saved([5; 32]);
        job::PINS_JOBS_BUILT.with(|n| n.set(0));
        // One batch of one try: the id's job, then the scan.
        let got = search::pins_on(&Cpu(opts()), &lock, &tpl, &seed, None, &Control::new(), 1);
        assert!(
            matches!(got, Ok(Outcome::Exhausted(_) | Outcome::Found(_))),
            "{mode}"
        );
        assert_eq!(job::PINS_JOBS_BUILT.with(std::cell::Cell::get), 1, "{mode}");
    }
}

#[test]
fn model_agrees_on_aligned_nonces() {
    for real in [false, true] {
        let tpl = mode_template(crate::spend::SpendMode::FreshAligned);
        let j = job::pins_nonce_job(&pins_lock(real), &tpl, &SearchSeed::saved([3; 32])).unwrap();
        assert_eq!(j.mode(), job::MODE_PINS_ALIGNED);
        assert_eq!(kernel_of(&j).unwrap().0, "lqsb_pins_aligned");
        let ks: Vec<u64> = (0..64).chain([u64::MAX - 1, 1 << 40]).collect();
        agree(&wide(&j), &ks);
        agree(&j, &(0..2000).collect::<Vec<_>>());
    }
}

#[test]
fn model_agrees_on_epochs() {
    for real in [false, true] {
        let tpl = mode_template(crate::spend::SpendMode::TwoLevel);
        for epoch in [0, 1, 7] {
            let j = job::pins_epoch_job(&pins_lock(real), &tpl, &SearchSeed::saved([3; 32]), epoch)
                .unwrap();
            assert_eq!(j.mode(), job::MODE_PINS_EPOCH);
            assert_eq!(kernel_of(&j).unwrap().0, "lqsb_pins_epoch");
            let ks: Vec<u64> = (0..64)
                .chain([(1 << 32) - 2, (1 << 32) - 1, 1 << 31])
                .collect();
            agree(&wide(&j), &ks);
            agree(&j, &(0..2000).collect::<Vec<_>>());
        }
    }
}

/// The kernel's round table is the definition's, word for word.
#[test]
fn the_metal_aes_table_is_the_definitions() {
    let body = METAL_SOURCE
        .split("constant u32 AES_TE0[256] = {")
        .nth(1)
        .and_then(|r| r.split("};").next())
        .unwrap();
    let words: Vec<u32> = body
        .split(',')
        .map(|w| u32::from_str_radix(w.trim().trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(words, crate::aes::TE0.to_vec());
    for name in ["lqsb_pins_aligned", "lqsb_pins_epoch"] {
        assert!(METAL_SOURCE.contains(&format!("kernel void {name}(")));
    }
}

#[test]
fn model_agrees_on_legacy_nonces() {
    for real in [false, true] {
        let j = job::legacy_nonce_job(
            &legacy_lock(real),
            &template(Family::Legacy),
            &SearchSeed::saved([4; 32]),
        )
        .unwrap();
        let ks: Vec<u64> = (0..64).chain([u64::MAX - 1, 1 << 33]).collect();
        agree(&wide(&j), &ks);
        agree(&j, &(0..4000).collect::<Vec<_>>());
    }
}

#[test]
fn model_agrees_on_subsets() {
    for real in [false, true] {
        let lock = legacy_lock(real);
        let tx = template(Family::Legacy).tx(&[5; 32]);
        for (i, taken) in [
            (1usize, vec![]),
            (2, vec![3, 9, 200, 206]),
            (3, vec![1, 2, 3, 4, 5, 6, 7, 8]),
        ] {
            let (j, _) = job::legacy_subset_job(&lock, &tx, i, &taken).unwrap();
            let space = j.space();
            let ks: Vec<u64> = (0..40)
                .chain(space / 2..space / 2 + 40)
                .chain(space - 40..space)
                .collect();
            agree(&wide(&j), &ks);
            agree(&j, &(0..3000).collect::<Vec<_>>());
        }
    }
}

/// Every window `[1, 2^bits]`: narrow enough for the filter to turn most tries away, wide enough for hits.
fn narrow(job: &Job, bits: u32) -> Job {
    let mut j = job.clone();
    for w in &mut j.windows {
        *w = Window {
            bound: U256([0, 0, 0, 1 << (bits - 192)]),
            floor: U256::ZERO,
        };
    }
    j
}

#[test]
fn the_filter_turns_away_only_misses() {
    let legacy = job::legacy_nonce_job(
        &legacy_lock(false),
        &template(Family::Legacy),
        &SearchSeed::saved([4; 32]),
    )
    .unwrap();
    let tx = template(Family::Legacy).tx(&[5; 32]);
    let (subset, _) = job::legacy_subset_job(&legacy_lock(false), &tx, 2, &[3, 9]).unwrap();
    for j in [narrow(&legacy, 248), narrow(&subset, 248)] {
        let tab = table(&j).unwrap();
        let words: Vec<u32> = tab
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // Last in the table, at the offset in word 12, as the CPU's filter has it, and not one that passes everything.
        let at = words[12] as usize;
        assert_eq!(words.len(), at + NEAR_WORDS);
        let want: Vec<u32> = Filter::new(&j.keys, &j.windows).words().collect();
        assert_eq!(words[at..], want[..]);
        assert!(want.iter().any(|w| *w != u32::MAX));
        let ks: Vec<u64> = (0..6000).collect();
        let model = model_hits(&j, ks.iter().copied());
        let def: Vec<Option<Hit>> = ks.iter().map(|k| j.try_index(*k)).collect();
        assert_eq!(model, def);
        assert!(
            def.iter().filter(|h| h.is_some()).count() > 5,
            "too few hits to show anything"
        );
    }
    // Mixed-window pins_nonce (d[o0] strictly narrower than other windows, like real pins-80 d = [56, 59, ...]):
    // the table's filter must be scoped to windows[o0..=o0], strictly sparser than max(windows), and agree with CPU.
    let mut pins = job::pins_nonce_job(
        &pins_lock(false),
        &template(Family::Pins),
        &SearchSeed::saved([3; 32]),
    )
    .unwrap();
    let Body::PinsNonce(ref p) = pins.body else {
        unreachable!()
    };
    let o0 = p.order[0] as usize;
    assert!(pins.windows.len() > 1);
    for (idx, w) in pins.windows.iter_mut().enumerate() {
        *w = if idx == o0 {
            Window {
                bound: U256([0, 0, 0, 1 << (244 - 192)]),
                floor: U256::ZERO,
            }
        } else {
            Window {
                bound: U256([0, 0, 0, 1 << (254 - 192)]),
                floor: U256::ZERO,
            }
        };
    }
    let tab = table(&pins).unwrap();
    let words: Vec<u32> = tab
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let at = words[12] as usize;
    assert_eq!(words.len(), at + NEAR_WORDS);
    let scoped: Vec<u32> = Filter::new(&pins.keys, &pins.windows[o0..=o0])
        .words()
        .collect();
    let unscoped: Vec<u32> = Filter::new(&pins.keys, &pins.windows).words().collect();
    assert_eq!(words[at..], scoped[..]);
    let scoped_bits: u32 = scoped.iter().map(|w| w.count_ones()).sum();
    let unscoped_bits: u32 = unscoped.iter().map(|w| w.count_ones()).sum();
    assert!(
        scoped_bits < unscoped_bits,
        "scoped pins filter ({scoped_bits} bits) must be sparser than unscoped ({unscoped_bits} bits)"
    );
    let ks: Vec<u64> = (0..8000).collect();
    let model = model_hits(&pins, ks.iter().copied());
    let def: Vec<Option<Hit>> = ks.iter().map(|k| pins.try_index(*k)).collect();
    assert_eq!(model, def);
    assert!(
        def.iter().filter(|h| h.is_some()).count() > 2,
        "too few mixed-window pins hits to show anything"
    );
}

/// Deterministic `near_top32` boundary vectors: circular wraparound on both sides (low-to-high and high-to-low),
/// exact inclusive window bound (`u == bound` hit vs `u == bound + 1` miss) for both `bound_hi == 0` and
/// `bound_hi > 0`, and all-ones digest high word (`0xFFFFFFFF`) for both `z0` and `z1` (including real SHA-256d
/// outputs and unreduced `z >= N`).
#[test]
fn near_top32_boundary_and_wraparound_vectors() {
    let half_mod_n = |x: U256| -> U256 {
        const INV2: U256 = U256([
            0xDFE9_2F46_681B_20A1,
            0x5D57_6E73_57A4_501D,
            0xFFFF_FFFF_FFFF_FFFF,
            0x7FFF_FFFF_FFFF_FFFF,
        ]);
        debug_assert_eq!(INV2.add_mod(&INV2), U256::ONE);
        let shifted = U256([
            (x.0[0] >> 1) | (x.0[1] << 63),
            (x.0[1] >> 1) | (x.0[2] << 63),
            (x.0[2] >> 1) | (x.0[3] << 63),
            x.0[3] >> 1,
        ]);
        let h = if x.0[0] & 1 != 0 {
            shifted.add_mod(&INV2)
        } else {
            shifted
        };
        assert_eq!(h.add_mod(&h), x);
        h
    };

    let make_keys = |mut ks: Vec<(U256, u32)>| -> (Vec<U256>, Vec<u32>) {
        ks.sort_by_key(|(k, _)| *k);
        ks.into_iter().unzip()
    };

    // --- 1. Subset vectors: dial exact x via z0 for circular wraparound on both sides & inclusive bounds ---
    let lock = legacy_lock(false);
    let tx = template(Family::Legacy).tx(&[5; 32]);
    let (base_sub, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    // Compute rank 0's deterministic z1 from the unmodified subset job via Model's exact digest.
    let z1_sub = {
        let Body::LegacySubset(ref s) = base_sub.body else {
            unreachable!()
        };
        let picks = crate::job::unrank(0, s.pos.len(), s.picks as usize).unwrap();
        let mut msg = s.head.clone();
        let mut at = 0usize;
        for &idx in &picks {
            let p = s.pos[idx] as usize;
            msg.extend_from_slice(&s.base[at..p]);
            at = p + PUSH;
        }
        msg.extend_from_slice(&s.base[at..]);
        msg.extend_from_slice(&s.tail);
        let d = crate::sha256::sha256d(&msg);
        U256::from_be_bytes(&d).reduce()
    };

    let mid_decoy = U256([0, 0, 0, 0x8000_0000_0000_0000]);
    let bound_w2 = U256([0x1234, 0, 0, 0x0000_0002_0000_0000]);
    let bound_hi0 = U256([u64::MAX, u64::MAX, u64::MAX, 0x0000_0000_FFFF_FFFF]);

    let cases: [(&str, U256, U256, U256, bool); 8] = [
        // Wraparound low-to-high: x near 0, key wraps below 0 to near N (lo == 0 -> below = nk - 1).
        (
            "wrap low->high inclusive bound",
            U256::from_u64(5),
            bound_w2,
            U256::from_u64(5).sub_mod(&bound_w2),
            true,
        ),
        (
            "wrap low->high bound+1 miss",
            U256::from_u64(5),
            bound_w2,
            U256::from_u64(5).sub_mod(&bound_w2).sub_mod(&U256::ONE),
            false,
        ),
        // Wraparound high-to-low: x near N, key wraps past N to near 0 (lo == nk -> above = 0).
        (
            "wrap high->low inclusive bound",
            U256::ZERO.sub_mod(&U256::from_u64(5)),
            bound_w2,
            U256::ZERO.sub_mod(&U256::from_u64(5)).add_mod(&bound_w2),
            true,
        ),
        (
            "wrap high->low bound+1 miss",
            U256::ZERO.sub_mod(&U256::from_u64(5)),
            bound_w2,
            U256::ZERO
                .sub_mod(&U256::from_u64(5))
                .add_mod(&bound_w2)
                .add_mod(&U256::ONE),
            false,
        ),
        // Tight bound_hi == 0 (bound = 2^224 - 1, rad = 9) on both sides of wraparound.
        (
            "bound_hi==0 wrap low->high inclusive",
            U256::from_u64(7),
            bound_hi0,
            U256::from_u64(7).sub_mod(&bound_hi0),
            true,
        ),
        (
            "bound_hi==0 wrap high->low inclusive",
            U256::ZERO.sub_mod(&U256::from_u64(7)),
            bound_hi0,
            U256::ZERO.sub_mod(&U256::from_u64(7)).add_mod(&bound_hi0),
            true,
        ),
        (
            "bound_hi==0 +bound+1 miss",
            U256::ZERO.sub_mod(&U256::from_u64(7)),
            bound_hi0,
            U256::ZERO
                .sub_mod(&U256::from_u64(7))
                .add_mod(&bound_hi0)
                .add_mod(&U256::ONE),
            false,
        ),
        // All-ones z0 high word (z0 = N - 1 -> top32(z0) == 0xFFFF_FFFF).
        (
            "subset z0_top==0xffffffff inclusive",
            z1_sub
                .sub_mod(&N.sub_mod(&U256::ONE))
                .add_mod(&z1_sub.sub_mod(&N.sub_mod(&U256::ONE))),
            bound_w2,
            z1_sub
                .sub_mod(&N.sub_mod(&U256::ONE))
                .add_mod(&z1_sub.sub_mod(&N.sub_mod(&U256::ONE)))
                .add_mod(&bound_w2),
            true,
        ),
    ];

    for (label, target_x, bound, key, expect_hit) in cases {
        let mut j = base_sub.clone();
        let Body::LegacySubset(ref mut s) = j.body else {
            unreachable!()
        };
        let z0 = if label.contains("z0_top==0xffffffff") {
            N.sub_mod(&U256::ONE)
        } else {
            z1_sub.sub_mod(&half_mod_n(target_x))
        };
        s.z0 = z0.to_be_bytes();
        let (keys, kid) = make_keys(vec![(key, 42), (mid_decoy, 99)]);
        j.keys = keys;
        j.kid = kid;
        j.windows = vec![Window {
            bound,
            floor: U256::ZERO,
        }];
        let want = if expect_hit {
            Some(Hit { index: 0, kid: 42 })
        } else {
            None
        };
        assert_eq!(j.try_index(0), want, "CPU definition mismatch for {label}");
        assert_eq!(
            model_hits(&j, [0].into_iter())[0],
            want,
            "Model mismatch for {label}"
        );
    }

    // --- 2. LegacyNonce vectors with REAL SHA-256d digest high word == 0xFFFF_FFFF (both z1_top and z0_top) ---
    // Deterministic midstate whose SHA-256d with nonce_of(seed=[0x42;32], k=0) starts with 0xFFFF_FFFF.
    let tpl_ff = Template {
        mid: [
            0x8685_b45f,
            0x0000_0001,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ],
        skip: 0,
        total: 32,
        slot: 0,
        tail: vec![0u8; 32],
    };
    let tpl_norm = Template {
        mid: IV,
        skip: 0,
        total: 32,
        slot: 0,
        tail: vec![0u8; 32],
    };
    let seed = [0x42u8; 32];
    let n0 = crate::sha256::sha256(&[seed.as_slice(), &0u64.to_le_bytes()].concat());
    let d_ff = tpl_ff.digest(&n0);
    assert_eq!(
        u32::from_be_bytes([d_ff[0], d_ff[1], d_ff[2], d_ff[3]]),
        u32::MAX,
        "deterministic SHA-256d fixture must have all-ones high word"
    );
    let d_norm = tpl_norm.digest(&n0);
    for (label, w_tpl, v_tpl, d_z1, d_z0) in [
        (
            "legacy nonce z1_top==0xffffffff",
            tpl_ff.clone(),
            tpl_norm.clone(),
            d_ff,
            d_norm,
        ),
        (
            "legacy nonce z0_top==0xffffffff",
            tpl_norm.clone(),
            tpl_ff.clone(),
            d_norm,
            d_ff,
        ),
    ] {
        let z1 = U256::from_be_bytes(&d_z1).reduce();
        let z0 = U256::from_be_bytes(&d_z0).reduce();
        let z_gap = z1.sub_mod(&z0);
        let x = z_gap.add_mod(&z_gap);
        for (sublabel, key, expect_hit) in [
            ("inclusive +bound", x.add_mod(&bound_hi0), true),
            ("inclusive -bound", x.sub_mod(&bound_hi0), true),
            (
                "bound+1 miss",
                x.add_mod(&bound_hi0).add_mod(&U256::ONE),
                false,
            ),
        ] {
            let (keys, kid) = make_keys(vec![(key, 7), (mid_decoy, 8)]);
            let j = Job {
                windows: vec![Window {
                    bound: bound_hi0,
                    floor: U256::ZERO,
                }],
                keys,
                kid,
                body: Body::LegacyNonce(crate::job::LegacyNonce {
                    seed,
                    w: w_tpl.clone(),
                    v: v_tpl.clone(),
                }),
            };
            let want = if expect_hit {
                Some(Hit { index: 0, kid: 7 })
            } else {
                None
            };
            assert_eq!(j.try_index(0), want, "CPU mismatch for {label} {sublabel}");
            assert_eq!(
                model_hits(&j, [0].into_iter())[0],
                want,
                "Model mismatch for {label} {sublabel}"
            );
        }
    }

    // --- 3. Direct Model::check with unreduced z >= N (all-ones high word 0xFFFF_FFFF) ---
    let bytes = base_sub.to_bytes();
    let tab = table(&base_sub).unwrap();
    let words: Vec<u32> = tab
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let m = Model {
        job: &bytes,
        tab: words,
    };
    assert!(m.near_top16(u32::MAX, 0x1234_5678));
    assert!(m.near_top16(0x1234_5678, u32::MAX));
    assert!(m.near_top32(0, u32::MAX, 0x1234_5678));
    assert!(m.near_top32(0, 0x1234_5678, u32::MAX));
}

#[test]
fn table_offsets_point_at_the_fields() {
    let j = job::pins_nonce_job(
        &pins_lock(false),
        &template(Family::Pins),
        &SearchSeed::saved([3; 32]),
    )
    .unwrap();
    let b = j.to_bytes();
    let o = offsets(&j);
    let Body::PinsNonce(p) = &j.body else {
        unreachable!()
    };
    assert_eq!(&b[o.body..o.body + 32], p.seed.as_slice());
    assert_eq!(o.order + 4 * p.order.len(), b.len());
    assert!(Job::from_bytes(&b).is_ok());
    let lock = legacy_lock(false);
    let tx = template(Family::Legacy).tx(&[5; 32]);
    let (j, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    let b = j.to_bytes();
    let o = offsets(&j);
    let Body::LegacySubset(s) = &j.body else {
        unreachable!()
    };
    assert_eq!(&b[o.base..o.base + s.base.len()], s.base.as_slice());
    assert_eq!(o.mid_at + 4 * s.mid_at.len(), b.len());
}

// ------------------------------------------------------------ the engine over fake backends

/// A fake GPU: scans with `Job::try_index` (from the job bytes it is handed), and misbehaves as told.
struct Fake {
    /// Stop (as on a pause) once this many tries are done in one call.
    stop_after: Option<u64>,
    /// Records one "dispatch" may hold; a dispatch is `dispatch` tries.
    dispatch: u64,
    dispatch_cap: usize,
    /// Answer unavailable after this many tries in one call.
    give_up_after: Option<u64>,
}

unsafe extern "C" fn fake_scan(
    ctx: *mut c_void,
    req: *const LqsbScanRequest,
    out: *mut LqsbScanResult,
) -> u32 {
    let (fake, req, out) = unsafe { (&*ctx.cast::<Fake>(), &*req, &mut *out) };
    let bytes = unsafe { std::slice::from_raw_parts(req.job, req.job_len) };
    let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, req.hits_cap * HIT_LEN) };
    let job = Job::from_bytes(bytes).unwrap();
    let codec = job.hits(req.from..req.to).unwrap();
    let mut n = 0usize;
    let mut at = req.from;
    while at < req.to {
        let stop = unsafe { (req.stop.unwrap())(req.control) } != 0;
        let done = at - req.from;
        if stop || fake.stop_after.is_some_and(|s| done >= s) {
            *out = LqsbScanResult {
                status: STATUS_STOPPED,
                n_hits: n as u64,
                next: at,
                ..LqsbScanResult::default()
            };
            return STATUS_STOPPED;
        }
        if fake.give_up_after.is_some_and(|s| done >= s) {
            *out = LqsbScanResult {
                status: STATUS_UNAVAILABLE,
                n_hits: n as u64,
                next: at,
                ..LqsbScanResult::default()
            };
            return STATUS_UNAVAILABLE;
        }
        let end = (at + fake.dispatch).min(req.to);
        let found: Vec<Hit> = (at..end).filter_map(|k| job.try_index(k)).collect();
        if found.len() > fake.dispatch_cap || n + found.len() > req.hits_cap {
            *out = LqsbScanResult {
                status: STATUS_OVERFLOW,
                n_hits: n as u64,
                next: at,
                cpu_to: end,
                ..LqsbScanResult::default()
            };
            return STATUS_OVERFLOW;
        }
        let found_len = found.len() as u64;
        for h in found {
            hits[n * HIT_LEN..(n + 1) * HIT_LEN].copy_from_slice(&codec.encode(h));
            n += 1;
        }
        unsafe {
            (req.progress.unwrap())(req.control, end - at, found_len);
        };
        at = end;
    }
    *out = LqsbScanResult {
        status: STATUS_DONE,
        n_hits: n as u64,
        next: req.to,
        ..LqsbScanResult::default()
    };
    STATUS_DONE
}

fn fake(f: &'static Fake) -> Backend {
    let c = LqsbGpuBackend {
        ctx: std::ptr::from_ref(f).cast_mut().cast(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(fake_scan),
        release: None,
    };
    unsafe { Backend::from_c(&c).unwrap() }
}

fn opts() -> Options {
    Options {
        threads: 4,
        nonce_batch: 1 << 12,
        subset_batch: 1 << 12,
        max_nonces: search::MAX_NONCES,
    }
}

#[test]
fn engine_hands_overflow_and_give_up_to_the_cpu() {
    static F: Fake = Fake {
        stop_after: None,
        dispatch: 37,
        dispatch_cap: 20,
        give_up_after: Some(500),
    };
    let g = Gpu::over(fake(&F), opts()).with_hits_cap(64);
    let j = wide(
        &job::legacy_nonce_job(
            &legacy_lock(false),
            &template(Family::Legacy),
            &SearchSeed::saved([4; 32]),
        )
        .unwrap(),
    );
    let c = Control::new();
    let got = g.scan(&j, 10, 1210, &c).unwrap();
    assert_eq!(got.next, 1210);
    assert_eq!(
        got.hits,
        (10..1210)
            .filter_map(|k| j.try_index(k))
            .collect::<Vec<_>>()
    );
}

#[test]
fn engine_refuses_records_the_definition_does_not_give() {
    unsafe extern "C" fn liar(
        _: *mut c_void,
        req: *const LqsbScanRequest,
        out: *mut LqsbScanResult,
    ) -> u32 {
        let (req, out) = unsafe { (&*req, &mut *out) };
        let job =
            Job::from_bytes(unsafe { std::slice::from_raw_parts(req.job, req.job_len) }).unwrap();
        let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, 4 * HIT_LEN) };
        let codec = job.hits(req.from..req.to).unwrap();
        // A try the definition does not give.
        hits[..HIT_LEN].copy_from_slice(&codec.encode(Hit {
            index: req.from,
            kid: job.kid[3],
        }));
        // A genuine-looking record past the dispatched range.
        hits[HIT_LEN..2 * HIT_LEN].copy_from_slice(&codec.encode(Hit {
            index: req.to + 5,
            kid: job.kid[3],
        }));
        // A stale record of another job (another tag) at an index that is a hit of this one.
        let other = job::legacy_nonce_job(
            &legacy_lock(true),
            &template(Family::Legacy),
            &SearchSeed::saved([6; 32]),
        )
        .unwrap();
        let wide_job = wide(&other);
        let stale = wide_job.hits(req.from..req.to).unwrap();
        hits[2 * HIT_LEN..3 * HIT_LEN].copy_from_slice(&stale.encode(Hit {
            index: req.from + 1,
            kid: job.kid[0],
        }));
        // A kid the job does not have.
        hits[3 * HIT_LEN..].copy_from_slice(&codec.encode(Hit {
            index: req.from + 2,
            kid: u32::MAX,
        }));
        *out = LqsbScanResult {
            status: STATUS_DONE,
            n_hits: 4,
            next: req.to,
            ..LqsbScanResult::default()
        };
        STATUS_DONE
    }
    let c = LqsbGpuBackend {
        ctx: std::ptr::null_mut(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(liar),
        release: None,
    };
    let b = unsafe { Backend::from_c(&c).unwrap() };
    let g = Gpu::over(b, opts());
    let j = job::legacy_nonce_job(
        &legacy_lock(true),
        &template(Family::Legacy),
        &SearchSeed::saved([4; 32]),
    )
    .unwrap();
    let got = g.scan(&j, 0, 100, &Control::new()).unwrap();
    assert!(got.hits.is_empty());
    assert_eq!(got.next, 100);
    assert_eq!(g.refused(), 4);
}

#[test]
fn malformed_response_wipes_entire_reused_hit_buffer() {
    unsafe extern "C" fn dirty_malformed(
        _ctx: *mut c_void,
        req: *const LqsbScanRequest,
        out: *mut LqsbScanResult,
    ) -> u32 {
        let (req, out) = unsafe { (&*req, &mut *out) };
        let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, req.hits_cap * HIT_LEN) };
        hits.fill(0xA5);
        // Claims n_hits = 0 while returning an invalid status so only a full-buffer wipe clears it.
        *out = LqsbScanResult {
            status: 99,
            n_hits: 0,
            next: req.from,
            ..LqsbScanResult::default()
        };
        99
    }
    let c = LqsbGpuBackend {
        ctx: std::ptr::null_mut(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(dirty_malformed),
        release: None,
    };
    let b = unsafe { Backend::from_c(&c).unwrap() };
    let g = Gpu::over(b, opts()).with_hits_cap(8);
    let j = job::legacy_nonce_job(
        &legacy_lock(true),
        &template(Family::Legacy),
        &SearchSeed::saved([5; 32]),
    )
    .unwrap();
    let bytes = j.to_bytes();
    let tab = table(&j).unwrap();
    let mut buf = vec![0u8; 8 * HIT_LEN];
    let pass = g.pass(&j, &bytes, &tab, 0, 100, &mut buf, &Control::new());
    assert_eq!(pass.status, STATUS_UNAVAILABLE);
    assert!(
        buf.iter().all(|&b| b == 0),
        "entire reused hit buffer must be wiped"
    );
}

#[test]
fn another_table_version_is_refused() {
    // v4 bumped both the kernel compatibility version (for stride dispatch) and the non-zero host C ABI tag
    // (for the 3-argument progress callback). Reject pre-stride v3 kernels AND untagged v3 hosts (abi_version == 0).
    const { assert!(TABLE_VERSION >= 4) };
    const { assert!(HOST_ABI_VERSION >= 4) };
    assert!(METAL_SOURCE.contains("#define TABLE_VERSION 5u"));
    for bad in [0, 3, TABLE_VERSION - 1, TABLE_VERSION + 1] {
        let c = LqsbGpuBackend {
            ctx: std::ptr::null_mut(),
            table_version: bad,
            abi_version: HOST_ABI_VERSION,
            scan: Some(fake_scan),
            release: None,
        };
        assert!(
            unsafe { Backend::from_c(&c) }.is_err(),
            "table version {bad} should be refused"
        );
    }
    // Reverse pairing: an untagged v3-style host echoes TABLE_VERSION but leaves the old `reserved` field 0.
    for bad_abi in [0, 1, 3, HOST_ABI_VERSION - 1, HOST_ABI_VERSION + 1] {
        let c = LqsbGpuBackend {
            ctx: std::ptr::null_mut(),
            table_version: TABLE_VERSION,
            abi_version: bad_abi,
            scan: Some(fake_scan),
            release: None,
        };
        assert!(
            unsafe { Backend::from_c(&c) }.is_err(),
            "host ABI version {bad_abi} should be refused"
        );
        assert_eq!(
            unsafe { ffi::lqsb_gpu_register(&raw const c) },
            -2,
            "lqsb_gpu_register must refuse host ABI version {bad_abi}"
        );
    }
}

#[test]
fn searches_on_a_pausing_gpu_find_the_cpus_spend() {
    static F: Fake = Fake {
        stop_after: Some(300),
        dispatch: 64,
        dispatch_cap: 1 << 20,
        give_up_after: None,
    };
    let g = Gpu::over(fake(&F), opts()).with_batches(1 << 10, 1 << 9);
    let seed = SearchSeed::saved([0x5a; 32]);
    let cap = search::MAX_NONCES;
    // pins
    let lock = pins_lock(false);
    let tpl = template(Family::Pins);
    let c = Control::new();
    let Outcome::Found(want) = search::pins(&lock, &tpl, &seed, None, &c, &opts()).unwrap() else {
        unreachable!()
    };
    let mut ckp = None;
    let mut pauses = 0;
    let got = loop {
        match search::pins_on(&g, &lock, &tpl, &seed, ckp.as_ref(), &Control::new(), cap).unwrap() {
            Outcome::Found(f) => break f,
            Outcome::Cancelled(k) => {
                pauses += 1;
                ckp = Some(k);
            }
            Outcome::Exhausted(_) => unreachable!(),
        }
    };
    assert_eq!((got.k, got.tx), (want.k, want.tx));
    assert!(pauses > 0 || want.k < 300);
    // legacy
    let lock = legacy_lock(false);
    let tpl = template(Family::Legacy);
    let Outcome::Found(want) =
        search::legacy(&lock, &tpl, &seed, None, &Control::new(), &opts()).unwrap()
    else {
        unreachable!()
    };
    let mut ckp = None;
    let got = loop {
        match search::legacy_on(&g, &lock, &tpl, &seed, ckp.as_ref(), &Control::new(), cap).unwrap()
        {
            Outcome::Found(f) => break f,
            Outcome::Cancelled(k) => ckp = Some(k),
            Outcome::Exhausted(_) => unreachable!(),
        }
    };
    assert_eq!((got.k, got.tx, got.choice), (want.k, want.tx, want.choice));
}

/// Ways a backend's answer can fail to add up, each after scanning (honestly) the first half of its range.
#[derive(Debug, Clone, Copy)]
pub(super) enum Bad {
    /// OVERFLOW with `cpu_to == next`: no range for the CPU.
    OverflowEmpty,
    /// OVERFLOW with `cpu_to < next`.
    OverflowBackwards,
    /// OVERFLOW with `cpu_to` past the range.
    OverflowPast,
    /// DONE with `next` past `to`.
    DonePast,
    /// DONE with `next < to`.
    DoneShort,
    /// Every candidate of the range counted, more than the buffer holds; DONE.
    TooManyRecords,
    /// A status the ABI does not have.
    UnknownStatus,
    /// STOPPED with `next` before `from`.
    StoppedBefore,
}

const BAD: [Bad; 8] = [
    Bad::OverflowEmpty,
    Bad::OverflowBackwards,
    Bad::OverflowPast,
    Bad::DonePast,
    Bad::DoneShort,
    Bad::TooManyRecords,
    Bad::UnknownStatus,
    Bad::StoppedBefore,
];

unsafe extern "C" fn bad_scan(
    ctx: *mut c_void,
    req: *const LqsbScanRequest,
    out: *mut LqsbScanResult,
) -> u32 {
    let (bad, req, out) = unsafe { (*ctx.cast::<Bad>(), &*req, &mut *out) };
    let bytes = unsafe { std::slice::from_raw_parts(req.job, req.job_len) };
    let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, req.hits_cap * HIT_LEN) };
    let job = Job::from_bytes(bytes).unwrap();
    let codec = job.hits(req.from..req.to).unwrap();
    let half = req.from + (req.to - req.from) / 2;
    let upto = if matches!(bad, Bad::TooManyRecords) {
        req.to
    } else {
        half
    };
    let found: Vec<Hit> = (req.from..upto).filter_map(|k| job.try_index(k)).collect();
    for (rec, h) in hits.as_chunks_mut::<HIT_LEN>().0.iter_mut().zip(&found) {
        rec.copy_from_slice(&codec.encode(*h));
    }
    let n = found.len().min(req.hits_cap) as u64;
    let (status, next, cpu_to, n_hits) = match bad {
        Bad::OverflowEmpty => (STATUS_OVERFLOW, half, half, n),
        Bad::OverflowBackwards => (STATUS_OVERFLOW, half, req.from, n),
        Bad::OverflowPast => (STATUS_OVERFLOW, half, req.to + 1, n),
        Bad::DonePast => (STATUS_DONE, req.to + 10, 0, n),
        Bad::DoneShort => (STATUS_DONE, half, 0, n),
        Bad::TooManyRecords => (STATUS_DONE, req.to, 0, found.len() as u64),
        Bad::UnknownStatus => (9, half, 0, n),
        Bad::StoppedBefore => (STATUS_STOPPED, req.from.wrapping_sub(1), 0, n),
    };
    *out = LqsbScanResult {
        status,
        n_hits,
        next,
        cpu_to,
        ..LqsbScanResult::default()
    };
    status
}

pub(super) fn bad(b: &'static Bad) -> Backend {
    let c = LqsbGpuBackend {
        ctx: std::ptr::from_ref(b).cast_mut().cast(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(bad_scan),
        release: None,
    };
    unsafe { Backend::from_c(&c).unwrap() }
}

/// An answer that does not add up credits nothing: the whole call goes to the CPU, so every candidate is still found
/// and the range is finished.
#[test]
fn an_answer_that_does_not_add_up_is_rescanned_on_the_cpu() {
    static BADS: [Bad; 8] = BAD;
    let j = wide(
        &job::legacy_nonce_job(
            &legacy_lock(false),
            &template(Family::Legacy),
            &SearchSeed::saved([4; 32]),
        )
        .unwrap(),
    );
    for b in &BADS {
        let g = Gpu::over(bad(b), opts()).with_hits_cap(300);
        let got = g.scan(&j, 10, 1210, &Control::new()).unwrap();
        assert!(!got.stopped, "{b:?}");
        assert_eq!(got.next, 1210, "{b:?}");
        assert_eq!(
            got.hits,
            (10..1210)
                .filter_map(|k| j.try_index(k))
                .collect::<Vec<_>>(),
            "{b:?}"
        );
    }
}

static RELEASES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A release that reads the registry.
unsafe extern "C" fn reenter(_: *mut c_void) {
    std::hint::black_box(ffi::registered());
    RELEASES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// The startup check passes a right backend and fails one that finds nothing, which a search could not notice.
#[test]
fn the_check_needs_the_cpus_candidates_in_every_mode() {
    unsafe extern "C" fn blind(
        _: *mut c_void,
        req: *const LqsbScanRequest,
        out: *mut LqsbScanResult,
    ) -> u32 {
        unsafe { (*out).next = (*req).to };
        STATUS_DONE
    }
    let mut modes: Vec<u32> = Vec::new();
    for job in check_jobs().unwrap() {
        let hits = model_hits(&job, 0..256).into_iter().flatten().count();
        println!("mode {}: {hits} of 256", job.mode());
        assert!((8..=248).contains(&hits), "mode {}: {hits}", job.mode());
        modes.push(job.mode());
    }
    assert_eq!(modes, [1, 5, 2, 3]);
    let mut b = LqsbGpuBackend {
        ctx: std::ptr::null_mut(),
        table_version: TABLE_VERSION,
        abi_version: ffi::HOST_ABI_VERSION,
        scan: Some(blind),
        release: None,
    };
    assert_eq!(unsafe { ffi::lqsb_gpu_check(&raw const b) }, -3);
    b.abi_version = 0;
    assert_eq!(unsafe { ffi::lqsb_gpu_check(&raw const b) }, -2);
}

#[test]
fn register_and_unregister() {
    static F: Fake = Fake {
        stop_after: None,
        dispatch: 1 << 20,
        dispatch_cap: 1 << 20,
        give_up_after: None,
    };
    let c = LqsbGpuBackend {
        ctx: std::ptr::from_ref(&F).cast_mut().cast(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(fake_scan),
        release: None,
    };
    unsafe {
        assert_eq!(ffi::lqsb_gpu_register(std::ptr::null()), -1);
        assert_eq!(ffi::lqsb_gpu_register(&raw const c), 0);
    }
    assert!(Gpu::registered(opts()).is_some());
    ffi::lqsb_gpu_unregister();
    assert!(Gpu::registered(opts()).is_none());
    // A backend's release may call back into the registry: replacing and unregistering drop it outside the lock.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reentrant = LqsbGpuBackend {
            ctx: std::ptr::from_ref(&F).cast_mut().cast(),
            table_version: TABLE_VERSION,
            abi_version: HOST_ABI_VERSION,
            scan: Some(fake_scan),
            release: Some(reenter),
        };
        unsafe {
            assert_eq!(ffi::lqsb_gpu_register(&raw const reentrant), 0);
            // Replaced: the first one's release runs.
            assert_eq!(ffi::lqsb_gpu_register(&raw const reentrant), 0);
        }
        // Unregistered: the second one's.
        ffi::lqsb_gpu_unregister();
        tx.send(()).unwrap();
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(20)).is_ok(),
        "a release that reads the registry deadlocked"
    );
    assert_eq!(RELEASES.load(std::sync::atomic::Ordering::SeqCst), 2);
    // Untagged v3-style host (abi_version == 0) or wrong tag: refused.
    let untagged = LqsbGpuBackend {
        abi_version: 0,
        ..c
    };
    assert!(unsafe { Backend::from_c(&untagged) }.is_err());
    let wrong_abi = LqsbGpuBackend {
        abi_version: 1,
        ..c
    };
    assert!(unsafe { Backend::from_c(&wrong_abi) }.is_err());
    let mut len = 0usize;
    let p = unsafe { ffi::lqsb_metal_source(&raw mut len) };
    assert!(!p.is_null());
    assert!(METAL_SOURCE.contains("lqsb_table_version") && len == METAL_SOURCE.len());
}

/// An eight-position dev lock (`mpins-80-dev` or `tags-80`): the real layout or test lengths.
fn eight_lock(kind: LockKind, real: bool) -> PinsLock {
    let layout = match (real, kind.layout()) {
        (true, Layout::Pins(l)) => l,
        (false, _) if kind == LockKind::Tags80 => test_lengths::tags(),
        _ => test_lengths::mpins(),
    };
    PinsLock::new(
        layout.clone(),
        derive::pins(&VaultKey([7; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// The eight-position dev kinds and their signed scalars: multi-pins over 105 entries, tags over groups over 113.
const EIGHT: [(LockKind, usize); 2] = [(LockKind::Mpins80Dev, 210), (LockKind::Tags80, 226)];

/// A multi-pins or tags job is a pins nonce job of 8 positions and 2N signed scalars: the kernel's model runs it as
/// the definition does, at both lengths, its filter scoped to the strict first position. Neither kind's pins or tags
/// are the kernel's: they are checked on the CPU over its hits, as Espresso's solver leaves them to Python.
#[test]
fn model_agrees_on_mpins_nonces() {
    for (kind, keys) in EIGHT {
        for real in [false, true] {
            let j = job::pins_nonce_job(
                &eight_lock(kind, real),
                &template(Family::Pins),
                &SearchSeed::saved([3; 32]),
            )
            .unwrap();
            assert_eq!((j.windows.len(), j.keys.len()), (8, keys), "{kind}");
            let ks: Vec<u64> = (0..64).chain([u64::MAX - 1, 1 << 40]).collect();
            agree(&wide(&j), &ks);
            agree(&j, &(0..2000).collect::<Vec<_>>());
        }
    }
}

/// A multi-pins or tags job in each dev spend mode: the aligned and epoch kernels' model runs it as the definition
/// does, at both lengths. The kernels read the positions and the order from the table, as mode 1 does, so neither
/// `mpins-80-dev` nor `tags-80` needs a kernel of its own in either mode.
#[test]
fn model_agrees_on_mpins_in_each_dev_mode() {
    use crate::spend::SpendMode;
    for (kind, keys) in EIGHT {
        for real in [false, true] {
            let lock = eight_lock(kind, real);
            let seed = SearchSeed::saved([3; 32]);
            let j =
                job::pins_nonce_job(&lock, &mode_template(SpendMode::FreshAligned), &seed).unwrap();
            assert_eq!(j.mode(), job::MODE_PINS_ALIGNED);
            assert_eq!(kernel_of(&j).unwrap().0, "lqsb_pins_aligned");
            assert_eq!((j.windows.len(), j.keys.len()), (8, keys), "{kind}");
            let ks: Vec<u64> = (0..64).chain([u64::MAX - 1, 1 << 40]).collect();
            agree(&wide(&j), &ks);
            agree(&j, &(0..2000).collect::<Vec<_>>());
            for epoch in [0, 1, 7] {
                let j =
                    job::pins_epoch_job(&lock, &mode_template(SpendMode::TwoLevel), &seed, epoch)
                        .unwrap();
                assert_eq!(j.mode(), job::MODE_PINS_EPOCH);
                assert_eq!(kernel_of(&j).unwrap().0, "lqsb_pins_epoch");
                let ks: Vec<u64> = (0..64)
                    .chain([(1 << 32) - 2, (1 << 32) - 1, 1 << 31])
                    .collect();
                agree(&wide(&j), &ks);
                agree(&j, &(0..2000).collect::<Vec<_>>());
            }
        }
    }
}

mod combined;
