//! The seam a GPU search plugs into. The app registers a backend through a C ABI ([`ffi`]); the search hands it a
//! job's bytes and a table derived from them, both from Rust, and gets candidate hits back, which it checks again in
//! Rust. JavaScript never sees either buffer: the wallet's search thread calls the backend directly, inside the
//! native library. docs/business-logic/quantum-vault-gpu.md has the whole design, and the table's layout.
//!
//! - [`table`] derives the GPU table from a job: offsets into the job bytes, the template tails as padded big-endian
//!   words, the precomputed schedules of blocks no slot reaches, and for subsets the tables of Espresso's `SubJob`
//!   (`solver/search.cu`, upstream 944bc93). The kernel reads the job bytes themselves for everything secret.
//! - [`METAL_SOURCE`] is the Metal kernel (`metal/search.metal`), compiled by the app at first use, so the kernel and
//!   the table it reads always come from one build of this crate.
//! - [`Gpu`] is the [`Engine`] over the registered backend. A range the backend cannot finish (its hit buffer
//!   overflowed, or it is unavailable) runs on the CPU; a range it stopped on its own (the app went to the
//!   background) ends the scan early, and the search checkpoints there.
//!
//! The job and the table hold secrets (the job seed, the signed scalars): both are zeroed when a scan returns, and
//! the backend must zero its own copies once its command buffers complete.

#![allow(
    clippy::indexing_slicing,
    reason = "the table's fixed header and the 16- and 64-word SHA-256 blocks are indexed by construction"
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut};
use zeroize::{Zeroize, Zeroizing};

use crate::fast::Filter;
use crate::job::{
    self, binom, Body, Hit, Job, LegacySubset, NoncePrf, Template, HIT_LEN, LAYOUT_VERSION, PUSH,
};
use crate::kind::{Family, LockKind, VaultLock};
use crate::search::{Control, Cpu, Engine, Options, Scanned};
use crate::sha256::{IV, K256};
use crate::spend::{SearchSeed, SpendMode, SpendTemplate};
use crate::u256::U256;
use crate::{Network, QsbError};

/// The Metal kernel's source, for the app to compile.
pub const METAL_SOURCE: &str = include_str!("../metal/search.metal");

/// The table's magic, its first 8 bytes.
pub const TABLE_MAGIC: [u8; 8] = *b"LQSBGPU1";

/// Compatibility version covering both the GPU table layout and the kernel dispatch/buffer ABI (including
/// nonces-per-thread stride and `progress(control, tries, hits)`). Version 5 added the dev spend modes' kernels
/// (`lqsb_pins_aligned`, mode 4; `lqsb_pins_epoch`, mode 5). The kernel reports the version it implements
/// (`lqsb_table_version`); a backend or metallib whose version differs is refused at probe and registration.
pub const TABLE_VERSION: u32 = 5;

/// Words of the fixed header and body before the template descriptors.
const DESC_AT: usize = 48;
/// Words of one template descriptor.
const DESC_LEN: usize = 16;
/// Digests a pins job may have for the kernel (h + 1).
pub const MAX_DIGESTS: usize = 16;
/// Ranks one GPU thread tries in a row in a subset job (Espresso's `--run`, best on an M3 at 64).
pub const SUBSET_RUN: u32 = 64;
/// The filter's bitmask at the end of the table: one bit for each value of the top 16 bits of `x`.
const NEAR_WORDS: usize = 2048;
/// The numbers of deletions the subset kernels are built for.
pub const SUBSET_PICKS: [u32; 3] = [3, 4, 5];

/// Where a job's fields sit in its bytes (docs/business-logic/quantum-vault-search.md, layout version 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Offsets {
    win: usize,
    keys: usize,
    kid: usize,
    /// Mode 1, 2, 4: the seed. Mode 3: z0. Mode 5: the slot's value, then the mask.
    body: usize,
    /// Each template's start (its `mid`), in the mode's order.
    templates: Vec<usize>,
    /// Mode 1, 4, 5: the order list.
    order: usize,
    /// Mode 3: base's bytes, pos, mid, mid_at.
    base: usize,
    pos: usize,
    mid: usize,
    mid_at: usize,
}

fn pad4(n: usize) -> usize {
    n.div_ceil(4) * 4
}

/// A template's length in the job: mid, skip, total, slot, then the tail as a bytes field.
fn template_len(t: &Template) -> usize {
    32 + 12 + 4 + pad4(t.tail.len())
}

fn offsets(job: &Job) -> Offsets {
    // magic, mode, version, tag, n_win and its zero pad; then the windows, n_keys and its pad.
    let win = 8 + 4 + 4 + 8 + 4 + 4;
    let keys = win + 64 * job.windows.len() + 4 + 4;
    let kid = keys + 32 * job.keys.len();
    let body = kid + 4 * job.kid.len();
    let mut o = Offsets {
        win,
        keys,
        kid,
        body,
        ..Offsets::default()
    };
    match &job.body {
        Body::PinsNonce(b) => {
            let mut at = body + 32;
            o.templates.push(at);
            at += template_len(&b.outputs) + 4;
            for t in &b.digests {
                o.templates.push(at);
                at += template_len(t);
            }
            o.order = at;
        }
        Body::PinsEpoch(b) => {
            // value (32), mask, the position count; then the digests and the order.
            let mut at = body + 32 + 4 + 4;
            for t in &b.digests {
                o.templates.push(at);
                at += template_len(t);
            }
            o.order = at;
        }
        Body::LegacyNonce(b) => {
            let w = body + 32;
            o.templates.push(w);
            o.templates.push(w + template_len(&b.w));
        }
        Body::LegacySubset(b) => {
            let head = body + 32 + 4 + 4;
            o.base = head + 4 + pad4(b.head.len()) + 4;
            o.pos = o.base + pad4(b.base.len());
            let tail = o.pos + 4 * b.pos.len();
            o.mid = tail + 4 + pad4(b.tail.len());
            o.mid_at = o.mid + 32 * b.mid.len();
        }
    }
    o
}

/// SHA-256's message schedule of one block, with the round constants added: `K[i] + W[i]`.
fn block_kw(m: &[u32; 16]) -> [u32; 64] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(m);
    for i in 16..64 {
        let (w15, w2) = (w[i - 15], w[i - 2]);
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut kw = [0u32; 64];
    for i in 0..64 {
        kw[i] = K256[i].wrapping_add(w[i]);
    }
    kw
}

/// The working variables after the first `n` rounds (n <= 16) of a block from `state`.
fn rounds(state: &[u32; 8], m: &[u32; 16], n: usize) -> [u32; 8] {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..n.min(16) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(m[i]);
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
    [a, b, c, d, e, f, g, h]
}

/// Bytes as big-endian words, zero past the end.
fn be_words(b: &[u8]) -> Vec<u32> {
    b.chunks(4)
        .map(|c| {
            let mut w = [0u8; 4];
            w[..c.len()].copy_from_slice(c);
            u32::from_be_bytes(w)
        })
        .collect()
}

/// `bytes` with SHA-256's padding for a message of `total` bytes that ends with them.
fn padded(bytes: &[u8], total: usize) -> Vec<u8> {
    let mut p = bytes.to_vec();
    p.push(0x80);
    p.extend(std::iter::repeat_n(0u8, (55usize.wrapping_sub(total)) % 64));
    p.extend_from_slice(&((total as u64) * 8).to_be_bytes());
    p
}

/// A u64 as its low and high u32 words.
fn halves(v: u64) -> [u32; 2] {
    let b = v.to_le_bytes();
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    ]
}

fn word(n: usize) -> Result<u32, QsbError> {
    u32::try_from(n).map_err(|_| QsbError::Job("a GPU table past 4 GB".into()))
}

struct Builder {
    w: Vec<u32>,
}

impl Builder {
    /// Words appended at the end; their index.
    fn push(&mut self, words: &[u32]) -> Result<u32, QsbError> {
        let at = word(self.w.len())?;
        self.w.extend_from_slice(words);
        Ok(at)
    }

    fn set(&mut self, at: usize, v: u32) {
        self.w[at] = v;
    }

    /// Template `t` at job offset `off` into descriptor `i`.
    fn template(&mut self, i: usize, t: &Template, off: usize) -> Result<(), QsbError> {
        let s = t.slot as usize;
        if s >= 64 || !t.skip.is_multiple_of(64) {
            return Err(QsbError::Job(
                "a template's slot outside its first block".into(),
            ));
        }
        let pad = padded(&t.tail, t.total as usize);
        let words = be_words(&pad);
        let nb = words.len() / 16;
        let spill = usize::from(s + 32 > 64);
        let (q, r) = (s / 4, s % 4);
        let mut b0 = [0u32; 16];
        b0.copy_from_slice(&words[..16]);
        let pre = rounds(&t.mid, &b0, q);
        let words_at = self.push(&words)?;
        let mut kws = Vec::new();
        for b in (1 + spill)..nb {
            let mut m = [0u32; 16];
            m.copy_from_slice(&words[16 * b..16 * b + 16]);
            kws.extend_from_slice(&block_kw(&m));
        }
        let kw_at = self.push(&kws)?;
        let d = DESC_AT + DESC_LEN * i;
        self.set(d, word(off)?);
        self.set(d + 1, word(nb)?);
        self.set(d + 2, word(q)?);
        self.set(d + 3, word(r)?);
        self.set(d + 4, word(spill)?);
        self.set(d + 5, words_at);
        self.set(d + 6, kw_at);
        for (k, v) in pre.iter().enumerate() {
            self.set(d + 8 + k, *v);
        }
        Ok(())
    }

    /// The working variables after the 8 rounds of the nonce's block that only the seed reaches.
    fn nonce_pre(&mut self, seed: &[u8; 32]) {
        let mut m = [0u32; 16];
        for (w, c) in m.iter_mut().zip(seed.chunks(4)) {
            let mut b = [0u8; 4];
            b.copy_from_slice(c);
            *w = u32::from_be_bytes(b);
        }
        let mut pre = rounds(&IV, &m, 8);
        for (k, v) in pre.iter().enumerate() {
            self.set(20 + k, *v);
        }
        pre.zeroize();
        m.zeroize();
    }

    /// Mode 4: the AES nonce's two keys, `E0` then `E1` (44 big-endian round-key words each), at the word header 19
    /// names. Room is made first, so neither push leaves a copy of the first key behind.
    fn aes_keys(&mut self, seed: &[u8; 32]) -> Result<(), QsbError> {
        let keys = crate::aes::NonceKeys::of(seed);
        self.w.reserve(2 * 44);
        let at = self.push(&keys.k0.0)?;
        self.push(&keys.k1.0)?;
        self.set(19, at);
        Ok(())
    }
}

impl Drop for Builder {
    fn drop(&mut self) {
        self.w.zeroize();
    }
}

/// The GPU table of a job (layout version [`TABLE_VERSION`], in docs/business-logic/quantum-vault-gpu.md), as
/// little-endian bytes. Refused for a job the kernels are not built for (more than [`MAX_DIGESTS`] digests, a
/// subset of a size outside [`SUBSET_PICKS`], a script code whose deletions do not end before its shared tail); the
/// search then runs that job on the CPU.
pub fn table(job: &Job) -> Result<Zeroizing<Vec<u8>>, QsbError> {
    // The offsets below are layout version 2's; a new job layout must come with a new table.
    const _: () = assert!(LAYOUT_VERSION == 2);
    let o = offsets(job);
    let mut b = Builder {
        w: vec![0u32; DESC_AT],
    };
    let [m0, m1] = halves(u64::from_le_bytes(TABLE_MAGIC));
    b.set(0, m0);
    b.set(1, m1);
    b.set(2, TABLE_VERSION);
    b.set(3, job.mode());
    b.set(4, word(job.keys.len())?);
    b.set(5, word(o.keys)?);
    b.set(6, word(o.kid)?);
    b.set(7, word(job.windows.len())?);
    b.set(8, word(o.win)?);
    b.set(10, 1);
    if job.keys.is_empty() || job.keys.len() != job.kid.len() || job.windows.is_empty() {
        return Err(QsbError::Job("a job without keys or windows".into()));
    }
    match &job.body {
        Body::PinsNonce(p) => {
            let h = p.order.len();
            if p.digests.len() != h + 1 || p.digests.len() > MAX_DIGESTS {
                return Err(QsbError::Job("more digests than the kernel holds".into()));
            }
            b.set(11, word(h + 2)?);
            b.set(16, word(o.body)?);
            b.set(17, word(h)?);
            b.set(18, word(o.order)?);
            b.w.resize(DESC_AT + DESC_LEN * (h + 2), 0);
            b.template(0, &p.outputs, o.templates[0])?;
            for (j, t) in p.digests.iter().enumerate() {
                b.template(1 + j, t, o.templates[1 + j])?;
            }
            // Last, after every push: a reallocation would leave a copy of these seed-derived words behind.
            match p.prf {
                NoncePrf::Sha256 => b.nonce_pre(&p.seed),
                NoncePrf::AesXor => b.aes_keys(&p.seed)?,
            }
        }
        Body::PinsEpoch(e) => {
            // The digests sit at descriptors 1 .. h + 1, as in mode 1, so position `i` reads `1 + i` and `2 + i`;
            // descriptor 0 (mode 1's outputs) is a copy of the first digest's, which the kernel never reads.
            let h = e.order.len();
            if e.digests.len() != h + 1 || e.digests.len() > MAX_DIGESTS {
                return Err(QsbError::Job("more digests than the kernel holds".into()));
            }
            b.set(11, word(h + 2)?);
            b.set(16, word(o.body)?);
            b.set(17, word(h)?);
            b.set(18, word(o.order)?);
            b.w.resize(DESC_AT + DESC_LEN * (h + 2), 0);
            b.template(0, &e.digests[0], o.templates[0])?;
            for (j, t) in e.digests.iter().enumerate() {
                b.template(1 + j, t, o.templates[j])?;
            }
        }
        Body::LegacyNonce(l) => {
            b.set(11, 2);
            b.set(16, word(o.body)?);
            b.w.resize(DESC_AT + DESC_LEN * 2, 0);
            b.template(0, &l.w, o.templates[0])?;
            b.template(1, &l.v, o.templates[1])?;
            b.nonce_pre(&l.seed);
        }
        Body::LegacySubset(s) => subset(&mut b, &o, s)?,
    }
    // The filter in front of the lookup (fast.rs, Espresso's `wide_near`), last and straight into the sized output,
    // so no growth leaves a copy of the words above or of the filter behind.
    // For pins, the filter gates only the first (strictest) position `order[0]`: taking max over all windows would use
    // d=59 (L ≈ 2^247) instead of d=56 (L ≈ 2^223), turning a 0.7% pass rate into ~46% (~100% of GPU SIMD-groups).
    let near = b.w.len();
    b.set(12, word(near)?);
    let order = match &job.body {
        Body::PinsNonce(p) => Some(&p.order),
        Body::PinsEpoch(e) => Some(&e.order),
        _ => None,
    };
    let filter_windows = match order {
        Some(order) => {
            let o0 = order.first().copied().unwrap_or(0) as usize;
            job.windows.get(o0..=o0).unwrap_or(&job.windows)
        }
        None => &job.windows,
    };
    let filter = Filter::new(&job.keys, filter_windows);
    let mut out = Zeroizing::new(Vec::with_capacity(4 * (near + NEAR_WORDS)));
    for v in b.w.iter().copied().chain(filter.words()) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// The subset part of the table (mode 3): Espresso's `SubJob` tables (`solver/search.cu`, upstream 944bc93) for our
/// job bytes.
fn subset(b: &mut Builder, o: &Offsets, s: &LegacySubset) -> Result<(), QsbError> {
    let t = s.picks as usize;
    let n = s.pos.len();
    if !SUBSET_PICKS.contains(&s.picks) || n < t || n == 0 {
        return Err(QsbError::Job(
            "a subset size the kernels are not built for".into(),
        ));
    }
    let cofs = s.head.len();
    let last = s.pos[n - 1] as usize + PUSH;
    let q = (cofs + last - PUSH * t).div_ceil(64) * 64;
    // The message with the first t free pushes deleted: from q on every subset's message is these bytes.
    let mut msg = s.head.clone();
    let mut at = 0usize;
    for p in s.pos.iter().take(t) {
        msg.extend_from_slice(&s.base[at..*p as usize]);
        at = *p as usize + PUSH;
    }
    msg.extend_from_slice(&s.base[at..]);
    msg.extend_from_slice(&s.tail);
    let total = msg.len();
    let all = padded(&msg, total);
    msg.zeroize();
    if q >= total || q - cofs + PUSH * t > s.base.len() || !all.len().is_multiple_of(64) {
        return Err(QsbError::Job(
            "the subset's deletions run into its shared tail".into(),
        ));
    }
    if s.mid_at.iter().any(|m| (*m as usize) < cofs || m % 64 != 0) {
        return Err(QsbError::Job(
            "a subset's hash state before its script code".into(),
        ));
    }
    let post = be_words(&all[q..]);
    let mut post_kw = Vec::with_capacity(post.len() * 4);
    for blk in post.chunks(16) {
        let mut m = [0u32; 16];
        m.copy_from_slice(blk);
        post_kw.extend_from_slice(&block_kw(&m));
    }
    let mut bn = Vec::with_capacity(2 * (n + 1) * (t + 1));
    for m in 0..=n {
        for k in 0..=t {
            bn.extend_from_slice(&halves(binom(m as u64, k as u64)));
        }
    }
    let stride = s.base.len() / 4 + 2;
    let mut bw = vec![0u32; 4 * stride];
    for off in 0..4 {
        for i in 0..stride {
            let mut v = 0u32;
            for k in 0..4 {
                let at = 4 * i + off + k;
                v = (v << 8) | u32::from(s.base.get(at).copied().unwrap_or(0));
            }
            bw[off * stride + i] = v;
        }
    }
    let mut full = vec![0u32; 64 * (q / 64)];
    for blk in 0..q / 64 {
        if 64 * blk < cofs {
            continue;
        }
        let at = 64 * blk - cofs + t * PUSH;
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = bw[(at & 3) * stride + (at >> 2) + i];
        }
        full[64 * blk..64 * blk + 64].copy_from_slice(&block_kw(&m));
    }
    b.set(9, s.picks);
    b.set(10, SUBSET_RUN);
    b.set(16, word(n)?);
    b.set(17, s.picks);
    b.set(18, word(cofs)?);
    b.set(19, word(q)?);
    b.set(20, word(s.base.len())?);
    b.set(21, word(o.base)?);
    b.set(22, word(o.pos)?);
    b.set(23, word(o.mid)?);
    b.set(24, word(o.mid_at)?);
    b.set(25, word(post.len() / 16)?);
    let at = b.push(&bn)?;
    b.set(26, at);
    let at = b.push(&bw)?;
    b.set(27, at);
    b.set(28, word(stride)?);
    let at = b.push(&full)?;
    b.set(29, at);
    let at = b.push(&post_kw)?;
    b.set(30, at);
    let z0 = U256::from_be_bytes(&s.z0).reduce();
    for (i, limb) in z0.0.iter().enumerate() {
        let [lo, hi] = halves(*limb);
        b.set(32 + 2 * i, lo);
        b.set(33 + 2 * i, hi);
    }
    Ok(())
}

/// The Metal kernel a job runs on: its function name in [`METAL_SOURCE`], and the tries one thread makes.
pub fn kernel_of(job: &Job) -> Option<(String, u32)> {
    match &job.body {
        Body::PinsNonce(p) if p.prf == NoncePrf::AesXor => Some(("lqsb_pins_aligned".into(), 1)),
        Body::PinsNonce(_) => Some(("lqsb_pins".into(), 1)),
        Body::PinsEpoch(_) => Some(("lqsb_pins_epoch".into(), 1)),
        Body::LegacyNonce(_) => Some(("lqsb_legacy_nonce".into(), 1)),
        Body::LegacySubset(s) if SUBSET_PICKS.contains(&s.picks) => {
            Some((format!("lqsb_subset_{}", s.picks), SUBSET_RUN))
        }
        Body::LegacySubset(_) => None,
    }
}

pub mod ffi;

pub use ffi::{register, registered, unregister};

/// The engine over the registered GPU backend, with the CPU for what the backend cannot do.
pub struct Gpu {
    backend: ffi::Backend,
    cpu: Cpu,
    nonce_batch: u64,
    subset_batch: u64,
    hits_cap: usize,
    refused: AtomicU64,
}

impl std::fmt::Debug for Gpu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gpu")
            .field("nonce_batch", &self.nonce_batch)
            .field("subset_batch", &self.subset_batch)
            .finish_non_exhaustive()
    }
}

/// What a backend's scan said, after Rust checked it.
#[derive(Debug, Default)]
struct Pass {
    status: u32,
    next: u64,
    cpu_to: u64,
    hits: Vec<Hit>,
    /// Records the backend returned that Rust did not confirm (a kernel bug; dropped).
    refused: u64,
}

impl Gpu {
    /// The engine over the backend registered now, if one is; `opts` is the CPU's, for ranges the GPU hands back.
    pub fn registered(opts: Options) -> Option<Self> {
        Some(Self::over(registered()?, opts))
    }

    fn over(backend: ffi::Backend, opts: Options) -> Self {
        Self {
            backend,
            cpu: Cpu(opts),
            nonce_batch: 1 << 28,
            subset_batch: 1 << 26,
            hits_cap: 1 << 16,
            refused: AtomicU64::new(0),
        }
    }

    /// Hit records the backend returned that Rust did not confirm and dropped, since this engine was made. Anything
    /// but zero is a kernel bug.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Batch sizes (nonces, subsets): how often the search checks its candidates and can checkpoint.
    pub fn with_batches(mut self, nonces: u64, subsets: u64) -> Self {
        self.nonce_batch = nonces.max(1);
        self.subset_batch = subsets.max(1);
        self
    }

    /// The hit records one call to the backend may return (tests set it small to reach the overflow path).
    pub fn with_hits_cap(mut self, cap: usize) -> Self {
        self.hits_cap = cap.max(1);
        self
    }

    /// One call to the backend over `[from, to)` using a caller-owned hit buffer (reused across calls);
    /// `watch` gets its `stop` and `progress` callbacks.
    #[allow(
        clippy::too_many_arguments,
        reason = "one backend call's job, buffers, range, and watch callbacks"
    )]
    fn pass(
        &self,
        job: &Job,
        bytes: &[u8],
        table: &[u8],
        from: u64,
        to: u64,
        buf: &mut [u8],
        watch: &dyn ffi::Watch,
    ) -> Pass {
        let cap = buf.len() / HIT_LEN;
        let raw = self
            .backend
            .scan(bytes, table, job.mode(), from, to, buf, watch);
        let n = usize::try_from(raw.n_hits).unwrap_or(usize::MAX).min(cap);
        if !well_formed(&raw, from, to, cap) {
            // An answer that does not add up says nothing about what was scanned or how much of
            // `buf` the backend touched: wipe the entire reused hit buffer, credit nothing, drop
            // all records, and hand the range to the CPU from `from`.
            buf.zeroize();
            return Pass {
                status: ffi::STATUS_UNAVAILABLE,
                next: from,
                cpu_to: from,
                hits: Vec::new(),
                refused: n as u64,
            };
        }
        let mut pass = Pass {
            status: raw.status,
            next: raw.next,
            cpu_to: raw.cpu_to,
            ..Pass::default()
        };
        if n == 0 {
            return pass;
        }
        // One codec for this call's range: a record of another job, mode or dispatch is refused by it.
        let Ok(codec) = job.hits(from..to) else {
            pass.refused = n as u64;
            buf.zeroize();
            return pass;
        };
        for rec in buf.as_chunks::<HIT_LEN>().0.iter().take(n) {
            // Every record is checked here, try by try, before the search sees it: one the codec refuses, one past
            // where the backend says it stopped, or one the definition does not give, is dropped.
            match codec.decode(rec) {
                Ok(hit) if hit.index < pass.next && job.try_index(hit.index) == Some(hit) => {
                    pass.hits.push(hit);
                }
                _ => pass.refused += 1,
            }
        }
        if let Some(used) = buf.get_mut(..n.saturating_mul(HIT_LEN)) {
            used.zeroize();
        }
        pass
    }
}

/// Whether a backend's answer to a call over `[from, to)` adds up: a known status, `next` within the range, `DONE` only
/// with `next == to`, `OVERFLOW` only with `next < cpu_to <= to`, and no more records than there was room for.
fn well_formed(raw: &ffi::LqsbScanResult, from: u64, to: u64, cap: usize) -> bool {
    let room = u64::try_from(cap).unwrap_or(u64::MAX);
    if raw.reserved != 0 || raw.n_hits > room || raw.next < from || raw.next > to {
        return false;
    }
    match raw.status {
        ffi::STATUS_DONE => raw.next == to,
        ffi::STATUS_STOPPED | ffi::STATUS_UNAVAILABLE => true,
        ffi::STATUS_OVERFLOW => raw.next < raw.cpu_to && raw.cpu_to <= to,
        _ => false,
    }
}

impl Engine for Gpu {
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError> {
        let to = to.min(job.space()).max(from);
        if from == to {
            return Ok(Scanned {
                hits: Vec::new(),
                next: to,
                stopped: false,
            });
        }
        let (Ok(table), Some(_)) = (table(job), kernel_of(job)) else {
            return self.cpu.scan(job, from, to, control);
        };
        let bytes = job.to_bytes();
        let mut hits = Vec::new();
        // This engine only ends early when it stops (a cancel, the backend's pause).
        let done = |mut hits: Vec<Hit>, next: u64| {
            hits.sort_unstable();
            hits.dedup();
            Ok(Scanned {
                hits,
                next,
                stopped: next < to,
            })
        };
        let mut buf = Zeroizing::new(vec![0u8; HIT_LEN * self.hits_cap]);
        let mut at = from;
        while at < to {
            if control.is_cancelled() {
                return done(hits, at);
            }
            let pass = self.pass(job, &bytes, &table, at, to, &mut buf, control);
            self.refused.fetch_add(pass.refused, Ordering::Relaxed);
            hits.extend_from_slice(&pass.hits);
            // `pass` is well formed: DONE ends at `to`, OVERFLOW has `next < cpu_to`.
            match pass.status {
                ffi::STATUS_DONE => at = to,
                ffi::STATUS_STOPPED => return done(hits, pass.next),
                ffi::STATUS_OVERFLOW => {
                    let cpu = self.cpu.scan(job, pass.next, pass.cpu_to, control)?;
                    hits.extend(cpu.hits);
                    if cpu.next < pass.cpu_to {
                        return done(hits, cpu.next);
                    }
                    at = pass.cpu_to;
                }
                _ => {
                    // Unavailable, or an answer that did not add up (then `next` is where the call started): the rest
                    // of the range on the CPU.
                    let cpu = self.cpu.scan(job, pass.next.max(at), to, control)?;
                    hits.extend(cpu.hits);
                    return done(hits, cpu.next);
                }
            }
        }
        done(hits, to)
    }

    fn batches(&self) -> (u64, u64) {
        (self.nonce_batch, self.subset_batch)
    }
}

/// Whether the backend finds exactly the candidates the definition gives, on a fixed public job of each mode the
/// wallet signs with: the real layouts, with windows wide enough that tries both pass and fail. A kernel that a
/// driver builds wrongly can return nothing, which a search cannot tell from bad luck.
fn answers(backend: ffi::Backend) -> Result<bool, QsbError> {
    const TRIES: u64 = 256;
    let gpu = Gpu::over(backend, Options::default());
    let mut buf = vec![0u8; HIT_LEN * 4096];
    for job in check_jobs()? {
        let want: Vec<Hit> = (0..TRIES).filter_map(|k| job.try_index(k)).collect();
        let mut pass = gpu.pass(
            &job,
            &job.to_bytes(),
            &table(&job)?,
            0,
            TRIES,
            &mut buf,
            &Control::new(),
        );
        pass.hits.sort_unstable();
        if pass.status != ffi::STATUS_DONE || pass.refused > 0 || pass.hits != want {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The jobs of [`answers`], under a key that is no wallet's.
fn check_jobs() -> Result<Vec<Job>, QsbError> {
    let vault = |kind| VaultLock::derive(&[0x51; 32], Network::Regtest, kind, 0);
    let (VaultLock::Pins(pins), VaultLock::Legacy(legacy)) =
        (vault(LockKind::Tags80)?, vault(LockKind::Legacy124)?)
    else {
        return Err(QsbError::Job("a check vault of another family".into()));
    };
    let pay = || {
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x22; 20]].concat()),
        }]
    };
    let spend = |family| SpendTemplate::new(family, OutPoint::null(), 100_000, pay());
    let seed = SearchSeed::saved([0x51; 32]);
    let fresh = spend(Family::Pins)?;
    let epoch = spend(Family::Pins)?.with_mode(SpendMode::TwoLevel)?;
    let old = spend(Family::Legacy)?;
    let mut jobs = vec![
        job::pins_nonce_job(&pins, &fresh, &seed)?,
        job::pins_epoch_job(&pins, &epoch, &seed, 0)?,
        job::legacy_nonce_job(&legacy, &old, &seed)?,
        job::legacy_subset_job(&legacy, &old.tx(&[0x51; 32]), 1, &[])?.0,
    ];
    for job in &mut jobs {
        // Keys are about 2^256 / n apart. A pins try must pass every position, so each takes most distances; the
        // legacy modes make one check, which takes about half.
        let n = job.keys.len() as u64 * if job.windows.len() > 1 { 2 } else { 4 };
        for w in &mut job.windows {
            w.floor = U256::ZERO;
            w.bound = U256([0, 0, 0, u64::MAX / n.max(1)]);
        }
    }
    Ok(jobs)
}

/// The engine the wallet searches on: the registered GPU and the CPU together ([`Combined`]), else the CPU.
pub fn engine(opts: Options) -> Box<dyn Engine> {
    match Combined::registered(opts) {
        Some(g) => Box::new(g),
        None => Box::new(Cpu(opts)),
    }
}

mod combined;

pub use combined::Combined;

#[cfg(test)]
mod tests;
