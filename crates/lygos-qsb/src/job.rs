//! Search jobs as plain bytes: what the CPU search here runs, and what a GPU kernel (Metal, later) can be handed as
//! one buffer. The layout is normative in docs/business-logic/quantum-vault-search.md; this module writes it, reads it
//! back, and runs one try of it ([`Job::try_index`]), the definition every search engine must agree with.
//!
//! Five modes:
//! 1. pins nonce: try k gives nonce `SHA-256(seed || LE64(k))`; `hashOutputs = SHA-256d(outputs)` with the nonce in
//!    its slot; `D_0 .. D_h` each `SHA-256d` of its BIP 143 preimage with hashOutputs in its slot; every position i,
//!    strictest first, must find a signed scalar for `z1 = D_i`, `z0 = D_(i+1)`.
//! 2. legacy nonce: the nonce sits in the legacy preimage itself; repetition 0's two digests W and V must find one.
//! 3. legacy subset: the nonce is fixed; try r is the r-th t-subset (lexicographic) of the free dummy signatures, all
//!    deleted from the script code of repetition i's first digest; with the fixed second digest it must find one.
//! 4. pins aligned (dev): mode 1 with the AES nonce of [`crate::aes`] and the nonce output padded so the nonce starts
//!    a block of the outputs. The same body as mode 1.
//! 5. pins epoch (dev, `two-level`): one epoch, up to `2^32` tries (a search scans its first `2^28`, or `2^32` for a
//!    search started at that width). hashOutputs is fixed (the epoch's salt); try j puts
//!    the locktime `j ^ mask` into the last 32 bytes of each digest's preimage (hashOutputs' last 24, the locktime,
//!    the hash type), the digests' slot. No nonce or hashOutputs is hashed per try.
//!
//! Mode 3's midstates per push follow Espresso's GPU `SubJob` (upstream 944bc93); modes 1 and 2 are new here, for
//! the OP_RETURN nonce Espresso's spends did not use.
//!
//! Jobs hold secrets (the job seed and the signed scalars): zeroed on drop, never printed. A hit is a candidate only;
//! the caller checks it again against the transaction itself before using it.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use bitcoin::hashes::Hash;
use bitcoin::Transaction;

use crate::kind::Family;
use crate::legacy::{LegacyChoice, LegacyLock};
use crate::pins::PinsLock;
use crate::predicate::{bounds, distance, lookup};
use crate::script::push;
use crate::sha256::{self, Sha256};
use crate::spend::{epoch_mask, epoch_salt, SearchSeed, SpendMode, SpendTemplate};
use crate::tx::{
    bip143_preimage, legacy_digest, legacy_preimage, outputs_bytes, varint, SIGHASH_ALL,
};
use crate::u256::U256;
use crate::QsbError;

/// The job's magic, first 8 bytes.
pub const MAGIC: [u8; 8] = *b"LQSBJOB1";

/// The layout version after the magic. Version 2 puts every scalar on an 8-byte boundary and adds the job's tag.
pub const LAYOUT_VERSION: u32 = 2;

/// Where the job's tag sits in its bytes: `magic, mode, version`, then the tag.
pub const TAG_AT: usize = 16;

/// A hit record's size: `index: u64, kid: u32, mode: u32, tag: u64`, little-endian.
pub const HIT_LEN: usize = 24;

/// Mode 1: pins nonce.
pub const MODE_PINS_NONCE: u32 = 1;
/// Mode 2: legacy nonce.
pub const MODE_LEGACY_NONCE: u32 = 2;
/// Mode 3: legacy subset.
pub const MODE_LEGACY_SUBSET: u32 = 3;
/// Mode 4: pins aligned (the `fresh-aligned` spend mode).
pub const MODE_PINS_ALIGNED: u32 = 4;
/// Mode 5: pins epoch (the `two-level` spend mode).
pub const MODE_PINS_EPOCH: u32 = 5;

/// A dummy signature's push length (`0x09` and nine bytes).
pub const PUSH: usize = 10;

/// A SHA-256d preimage cut where the hash can start from a midstate, with one 32-byte slot that changes each try.
#[derive(Clone, Default, PartialEq, Eq, Zeroize)]
pub struct Template {
    /// The SHA-256 state after the first `skip` bytes.
    pub mid: [u32; 8],
    /// Bytes hashed into `mid`, a multiple of 64.
    pub skip: u32,
    /// The whole preimage's length.
    pub total: u32,
    /// Where the slot begins in `tail`.
    pub slot: u32,
    /// The preimage from `skip` on, the slot's bytes zero.
    pub tail: Vec<u8>,
}

impl std::fmt::Debug for Template {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Template")
            .field("skip", &self.skip)
            .field("total", &self.total)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

impl Template {
    /// The template of `pre` with its slot at byte `at`: the midstate after the last whole block before the slot.
    pub fn new(pre: &[u8], at: usize) -> Result<Self, QsbError> {
        if at + 32 > pre.len() {
            return Err(QsbError::Job("the slot runs past the preimage".into()));
        }
        let skip = at / 64 * 64;
        let mut h = Sha256::new();
        h.update(pre.get(..skip).unwrap_or_default());
        let mut tail = pre.get(skip..).unwrap_or_default().to_vec();
        if let Some(slot) = tail.get_mut(at - skip..at - skip + 32) {
            slot.fill(0);
        }
        Ok(Self {
            mid: h.state(),
            skip: u32::try_from(skip).map_err(|_| QsbError::Job("too long".into()))?,
            total: u32::try_from(pre.len()).map_err(|_| QsbError::Job("too long".into()))?,
            slot: u32::try_from(at - skip).map_err(|_| QsbError::Job("too long".into()))?,
            tail,
        })
    }

    /// `SHA-256d` of the preimage with `value` in the slot, as 32 bytes (big-endian as secp256k1 reads a digest).
    pub fn digest(&self, value: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::from_state(self.mid, u64::from(self.skip));
        let at = self.slot as usize;
        h.update(self.tail.get(..at).unwrap_or_default());
        h.update(value);
        h.update(self.tail.get(at + 32..).unwrap_or_default());
        sha256::sha256_of_32(&h.finalize())
    }
}

/// One window a lookup must land in: `floor < u <= bound`, `u = min(t, n - t)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Zeroize)]
pub struct Window {
    /// L.
    pub bound: U256,
    /// a - 1.
    pub floor: U256,
}

impl Window {
    /// The window of T at exactly `d` bytes.
    pub fn of(d: u8) -> Result<Self, QsbError> {
        let (a, l) = bounds(d)?;
        Ok(Self {
            bound: l,
            floor: a.overflowing_sub(&U256::ONE).0,
        })
    }

    fn a(&self) -> U256 {
        self.floor.overflowing_add(&U256::ONE).0
    }
}

/// How a nonce job turns an index into a nonce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoncePrf {
    /// `SHA-256(seed || LE64(k))`: modes 1 and 2.
    #[default]
    Sha256,
    /// The AES sum of two permutations ([`crate::aes`]): mode 4.
    AesXor,
}

impl NoncePrf {
    /// Round `k`'s nonce under this seed.
    pub fn nonce(self, seed: &[u8; 32], k: u64) -> [u8; 32] {
        match self {
            Self::Sha256 => crate::spend::nonce_at(seed, k),
            Self::AesXor => crate::aes::aligned_nonce(seed, k),
        }
    }
}

/// Mode 1's and mode 4's body.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct PinsNonce {
    /// The nonce: mode 1's SHA-256, mode 4's AES. Not in the bytes; the mode number says it.
    #[zeroize(skip)]
    pub prf: NoncePrf,
    /// The job seed (secret).
    pub seed: [u8; 32],
    /// `outputs` with the nonce in its slot; `SHA-256d` of it is hashOutputs.
    pub outputs: Template,
    /// `D_0 .. D_h`, hashOutputs in each slot.
    pub digests: Vec<Template>,
    /// The positions, strictest first.
    pub order: Vec<u32>,
}

/// Mode 5's body: one `two-level` epoch.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct PinsEpoch {
    /// What every digest's slot holds with the locktime's four bytes (24 .. 28) zero: hashOutputs' last 24 bytes, the
    /// locktime, the hash type.
    pub value: [u8; 32],
    /// The epoch's locktime mask (secret): try j's locktime is `j ^ mask`.
    pub mask: u32,
    /// `D_0 .. D_h`, their slot the last 32 bytes of the preimage.
    pub digests: Vec<Template>,
    /// The positions, strictest first.
    pub order: Vec<u32>,
}

impl PinsEpoch {
    /// The slot's 32 bytes at try `j`.
    pub fn value_at(&self, j: u32) -> [u8; 32] {
        let mut v = self.value;
        if let Some(lt) = v.get_mut(24..28) {
            lt.copy_from_slice(&(j ^ self.mask).to_le_bytes());
        }
        v
    }
}

impl std::fmt::Debug for PinsEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinsEpoch")
            .field("digests", &self.digests.len())
            .field("order", &self.order)
            .finish_non_exhaustive()
    }
}

/// Mode 2's body.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct LegacyNonce {
    /// The job seed (secret).
    pub seed: [u8; 32],
    /// W: the whole script, the nonce in the slot.
    pub w: Template,
    /// V: after the first separator.
    pub v: Template,
}

impl std::fmt::Debug for PinsNonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinsNonce")
            .field("digests", &self.digests.len())
            .field("order", &self.order)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LegacyNonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyNonce").finish_non_exhaustive()
    }
}

/// Mode 3's body.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize)]
pub struct LegacySubset {
    /// The repetition's second digest (big-endian, as signed).
    pub z0: [u8; 32],
    /// Pushes a try deletes.
    pub picks: u32,
    /// The preimage before the script code: version, input count, outpoint, the code's length after deletion.
    pub head: Vec<u8>,
    /// The script code from the repetition's first digest start, separators stripped, nothing deleted.
    pub base: Vec<u8>,
    /// Offsets in `base` of the free dummy-signature pushes, ascending.
    pub pos: Vec<u32>,
    /// The preimage after the script code: sequence, outputs, locktime, hash type.
    pub tail: Vec<u8>,
    /// The SHA-256 state at the last block boundary at or before `head.len() + pos[k]`.
    pub mid: Vec<[u32; 8]>,
    /// That boundary's offset in the message.
    pub mid_at: Vec<u32>,
}

/// A job's body.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize)]
pub enum Body {
    /// Mode 1, or mode 4 with the AES nonce.
    PinsNonce(PinsNonce),
    /// Mode 5.
    PinsEpoch(PinsEpoch),
    /// Mode 2.
    LegacyNonce(LegacyNonce),
    /// Mode 3.
    LegacySubset(LegacySubset),
}

/// A search job.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Job {
    /// One window per check: mode 1 one per position (by position index), modes 2 and 3 one.
    pub windows: Vec<Window>,
    /// The signed scalars, ascending (secret).
    pub keys: Vec<U256>,
    /// Their ids, `2 j + (e < 0)`.
    pub kid: Vec<u32>,
    /// The mode's body.
    pub body: Body,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

/// A candidate: the try's index (nonce index or rank) and the signed scalar's id of the last check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    /// The nonce index (modes 1, 2) or the subset's rank (mode 3).
    pub index: u64,
    /// The signed scalar's id.
    pub kid: u32,
}

/// Reads and writes one dispatch's hit records: one job, one half-open range of indices. A record carries the job's
/// mode and tag, so a record left in a buffer by another job or mode is refused, not read in this job's space; and
/// its index must lie in the dispatched range, so a genuine hit of another batch of the same job is refused too (it
/// would change which hit comes first, or reach past the round cap).
#[derive(Debug, Clone)]
pub struct HitCodec<'a> {
    job: &'a Job,
    mode: u32,
    tag: u64,
    range: std::ops::Range<u64>,
}

impl HitCodec<'_> {
    /// The 24-byte record.
    pub fn encode(&self, hit: Hit) -> [u8; HIT_LEN] {
        let mut b = [0u8; HIT_LEN];
        let (index, rest) = b.split_at_mut(8);
        index.copy_from_slice(&hit.index.to_le_bytes());
        let (kid, rest) = rest.split_at_mut(4);
        kid.copy_from_slice(&hit.kid.to_le_bytes());
        let (mode, tag) = rest.split_at_mut(4);
        mode.copy_from_slice(&self.mode.to_le_bytes());
        tag.copy_from_slice(&self.tag.to_le_bytes());
        b
    }

    /// A record back, refused unless its mode and tag are this job's, its index is inside the dispatched range (so
    /// inside the job's space) and its kid is one of the job's keys. Still a candidate only: the host checks it
    /// against the transaction.
    pub fn decode(&self, b: &[u8; HIT_LEN]) -> Result<Hit, QsbError> {
        let (index, rest) = b.split_at(8);
        let (kid, rest) = rest.split_at(4);
        let (mode, tag) = rest.split_at(4);
        let le = |s: &[u8]| s.iter().rev().fold(0u64, |a, x| (a << 8) | u64::from(*x));
        let hit = Hit {
            index: le(index),
            kid: u32::try_from(le(kid)).unwrap_or(u32::MAX),
        };
        if le(mode) != u64::from(self.mode) || le(tag) != self.tag {
            return Err(QsbError::Job("a hit from another dispatch".into()));
        }
        if !self.range.contains(&hit.index) {
            return Err(QsbError::Job("a hit outside the dispatched range".into()));
        }
        if !self.job.kid.contains(&hit.kid) {
            return Err(QsbError::Job(
                "a hit with a key the job does not have".into(),
            ));
        }
        Ok(hit)
    }
}

/// `C(n, k)`, saturating.
pub fn binom(n: u64, k: u64) -> u64 {
    if k > n {
        return 0;
    }
    let k = k.min(n - k);
    let mut r: u128 = 1;
    for i in 0..k {
        r = r * u128::from(n - i) / u128::from(i + 1);
        if r > u128::from(u64::MAX) {
            return u64::MAX;
        }
    }
    u64::try_from(r).unwrap_or(u64::MAX)
}

/// The r-th t-subset of `0 .. n` in lexicographic order.
pub fn unrank(mut r: u64, n: usize, t: usize) -> Option<Vec<usize>> {
    let mut out = Vec::with_capacity(t);
    let mut x = 0usize;
    for i in 0..t {
        loop {
            if x >= n {
                return None;
            }
            let rest = binom((n - x - 1) as u64, (t - i - 1) as u64);
            if r < rest {
                break;
            }
            r -= rest;
            x += 1;
        }
        out.push(x);
        x += 1;
    }
    Some(out)
}

/// The rank of a t-subset of `0 .. n` (ascending) in lexicographic order.
pub fn rank(sub: &[usize], n: usize) -> u64 {
    let t = sub.len();
    let mut r = 0u64;
    let mut x = 0usize;
    for (i, &c) in sub.iter().enumerate() {
        while x < c {
            r += binom((n - x - 1) as u64, (t - i - 1) as u64);
            x += 1;
        }
        x = c + 1;
    }
    r
}

impl Job {
    /// The mode number.
    pub fn mode(&self) -> u32 {
        match &self.body {
            Body::PinsNonce(p) if p.prf == NoncePrf::AesXor => MODE_PINS_ALIGNED,
            Body::PinsNonce(_) => MODE_PINS_NONCE,
            Body::PinsEpoch(_) => MODE_PINS_EPOCH,
            Body::LegacyNonce(_) => MODE_LEGACY_NONCE,
            Body::LegacySubset(_) => MODE_LEGACY_SUBSET,
        }
    }

    /// The number of tries the job has: nonce modes `2^64` (capped at `u64::MAX`), an epoch job `2^32` (a search
    /// uses the first `2^bits` of it, [`crate::spend::EpochWidth`]), subset mode
    /// `C(n_ent, picks)`.
    pub fn space(&self) -> u64 {
        match &self.body {
            Body::LegacySubset(s) => binom(s.pos.len() as u64, u64::from(s.picks)),
            Body::PinsEpoch(_) => crate::spend::EPOCH_TRIES,
            _ => u64::MAX,
        }
    }

    /// The signed scalar's id whose window `z0, z1` land in, if any.
    pub fn check(&self, window: &Window, z0: &[u8; 32], z1: &[u8; 32]) -> Option<u32> {
        let d = distance(z0, z1);
        self.lookup(&d, window)
    }

    fn lookup(&self, d: &U256, w: &Window) -> Option<u32> {
        let x = d.neg_mod();
        let i = self.keys.partition_point(|k| *k < x);
        let n = self.keys.len();
        if n == 0 {
            return None;
        }
        let a = w.a();
        for t in [(i + n - 1) % n, i % n] {
            let k = self.keys.get(t)?;
            let u = crate::predicate::fold(&k.sub_mod(&x));
            if a <= u && u <= w.bound {
                return self.kid.get(t).copied();
            }
        }
        None
    }

    /// One try, by definition: the hit if try `index` passes every check of the job. Engines may run it faster;
    /// they must agree with this.
    pub fn try_index(&self, index: u64) -> Option<Hit> {
        match &self.body {
            Body::PinsNonce(b) => {
                let nonce = b.prf.nonce(&b.seed, index);
                let outs = b.outputs.digest(&nonce);
                let kid = self.positions(&b.digests, &b.order, &outs)?;
                Some(Hit { index, kid })
            }
            Body::PinsEpoch(b) => {
                let value = b.value_at(u32::try_from(index).ok()?);
                let kid = self.positions(&b.digests, &b.order, &value)?;
                Some(Hit { index, kid })
            }
            Body::LegacyNonce(b) => {
                let nonce = crate::spend::nonce_at(&b.seed, index);
                let (z1, z0) = (b.w.digest(&nonce), b.v.digest(&nonce));
                let kid = self.check(self.windows.first()?, &z0, &z1)?;
                Some(Hit { index, kid })
            }
            Body::LegacySubset(b) => {
                let sub = unrank(index, b.pos.len(), b.picks as usize)?;
                let z1 = b.digest(&sub);
                let kid = self.check(self.windows.first()?, &b.z0, &z1)?;
                Some(Hit { index, kid })
            }
        }
    }

    /// Every position, strictest first, with `value` in each digest's slot: the last position's kid, or `None` at the
    /// first that fails.
    fn positions(&self, digests: &[Template], order: &[u32], value: &[u8; 32]) -> Option<u32> {
        let mut dig: Vec<Option<[u8; 32]>> = vec![None; digests.len()];
        let mut get = |j: usize| -> Option<[u8; 32]> {
            if let Some(Some(d)) = dig.get(j) {
                return Some(*d);
            }
            let d = digests.get(j)?.digest(value);
            if let Some(slot) = dig.get_mut(j) {
                *slot = Some(d);
            }
            Some(d)
        };
        let mut kid = 0;
        for &i in order {
            let i = i as usize;
            let (z1, z0) = (get(i)?, get(i + 1)?);
            kid = self.check(self.windows.get(i)?, &z0, &z1)?;
        }
        Some(kid)
    }

    /// The job as bytes (the layout of docs/business-logic/quantum-vault-search.md). They hold the job's secrets (the
    /// seed, the signed scalars): wiped when dropped. A GPU host copies them into its own buffer, and wipes that
    /// buffer itself once the dispatch is done.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut b = self.encode();
        let tag = tag_of(&sha256::sha256(&b));
        if let Some(slot) = b.get_mut(TAG_AT..TAG_AT + 8) {
            slot.copy_from_slice(&tag.to_le_bytes());
        }
        b
    }

    /// The job's tag: the first 8 bytes of its id, little-endian. It is in the job bytes and in every hit record.
    pub fn tag(&self) -> u64 {
        tag_of(&self.id())
    }

    /// The codec of the hit records of one dispatch of this job over the indices `range` (half-open, as dispatched).
    /// Refused when the range is empty or runs past the job's space.
    pub fn hits(&self, range: std::ops::Range<u64>) -> Result<HitCodec<'_>, QsbError> {
        if range.is_empty() || range.end > self.space() {
            return Err(QsbError::Job(
                "a dispatch range that is empty or past the job's space".into(),
            ));
        }
        Ok(HitCodec {
            job: self,
            mode: self.mode(),
            tag: self.tag(),
            range,
        })
    }

    /// The bytes with the tag zeroed.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer(Zeroizing::new(Vec::with_capacity(16_384)));
        w.raw(&MAGIC);
        w.u32(self.mode());
        w.u32(LAYOUT_VERSION);
        w.raw(&[0; 8]);
        // Counts are followed by a zero u32 so the scalars after them start on an 8-byte boundary (Metal's u64).
        w.len(self.windows.len());
        w.u32(0);
        for win in &self.windows {
            w.scalar(&win.bound);
            w.scalar(&win.floor);
        }
        w.len(self.keys.len());
        w.u32(0);
        for k in &self.keys {
            w.scalar(k);
        }
        for k in &self.kid {
            w.u32(*k);
        }
        match &self.body {
            Body::PinsNonce(b) => {
                w.raw(&b.seed);
                w.template(&b.outputs);
                w.len(b.order.len());
                for t in &b.digests {
                    w.template(t);
                }
                for o in &b.order {
                    w.u32(*o);
                }
            }
            Body::PinsEpoch(b) => {
                w.raw(&b.value);
                w.u32(b.mask);
                w.len(b.order.len());
                for t in &b.digests {
                    w.template(t);
                }
                for o in &b.order {
                    w.u32(*o);
                }
            }
            Body::LegacyNonce(b) => {
                w.raw(&b.seed);
                w.template(&b.w);
                w.template(&b.v);
            }
            Body::LegacySubset(b) => {
                w.raw(&b.z0);
                w.u32(b.picks);
                w.len(b.pos.len());
                w.bytes(&b.head);
                w.bytes(&b.base);
                for p in &b.pos {
                    w.u32(*p);
                }
                w.bytes(&b.tail);
                for m in &b.mid {
                    for x in m {
                        w.u32(*x);
                    }
                }
                for m in &b.mid_at {
                    w.u32(*m);
                }
            }
        }
        w.0
    }

    /// A job back from its bytes, every length checked, and the tag checked against them.
    pub fn from_bytes(b: &[u8]) -> Result<Self, QsbError> {
        let mut r = Reader { b, at: 0 };
        if r.take(8)? != MAGIC.as_slice() {
            return Err(QsbError::Job("not a job".into()));
        }
        let mode = r.u32()?;
        if r.u32()? != LAYOUT_VERSION {
            return Err(QsbError::Job("another layout version".into()));
        }
        let tag = r.u64()?;
        let n_win = r.count(1 << 10)?;
        r.pad()?;
        let mut windows = Vec::with_capacity(n_win);
        for _ in 0..n_win {
            windows.push(Window {
                bound: r.scalar()?,
                floor: r.scalar()?,
            });
        }
        let n_keys = r.count(1 << 12)?;
        r.pad()?;
        let keys = (0..n_keys)
            .map(|_| r.scalar())
            .collect::<Result<Vec<_>, _>>()?;
        let kid = (0..n_keys)
            .map(|_| r.u32())
            .collect::<Result<Vec<_>, _>>()?;
        let body = match mode {
            MODE_PINS_NONCE => r.pins_nonce(windows.len(), NoncePrf::Sha256)?,
            MODE_PINS_ALIGNED => r.pins_nonce(windows.len(), NoncePrf::AesXor)?,
            MODE_PINS_EPOCH => r.pins_epoch(windows.len())?,
            MODE_LEGACY_NONCE => {
                if windows.len() != 1 {
                    return Err(QsbError::Job("a legacy job has one window".into()));
                }
                Body::LegacyNonce(LegacyNonce {
                    seed: r.arr32()?,
                    w: r.template()?,
                    v: r.template()?,
                })
            }
            MODE_LEGACY_SUBSET => {
                if windows.len() != 1 {
                    return Err(QsbError::Job("a legacy job has one window".into()));
                }
                r.legacy_subset()?
            }
            _ => return Err(QsbError::Job(format!("mode {mode}"))),
        };
        if r.at != b.len() {
            return Err(QsbError::Job("bytes after the job".into()));
        }
        if !keys.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
            return Err(QsbError::Job("keys out of order".into()));
        }
        let mut zeroed = Zeroizing::new(b.to_vec());
        if let Some(slot) = zeroed.get_mut(TAG_AT..TAG_AT + 8) {
            slot.fill(0);
        }
        if tag_of(&sha256::sha256(&zeroed)) != tag {
            return Err(QsbError::Job("the tag is not the job's".into()));
        }
        Ok(Self {
            windows,
            keys,
            kid,
            body,
        })
    }

    /// The job's id: SHA-256 of its bytes with the tag zeroed. A checkpoint names the job it belongs to by it.
    pub fn id(&self) -> [u8; 32] {
        sha256::sha256(&self.encode())
    }
}

fn tag_of(id: &[u8; 32]) -> u64 {
    id.iter()
        .take(8)
        .rev()
        .fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

impl LegacySubset {
    /// The first digest with the pushes at `sub` (indices into `pos`, ascending) deleted.
    pub fn digest(&self, sub: &[usize]) -> [u8; 32] {
        let first = sub.first().copied().unwrap_or(0);
        let at = self.mid_at.get(first).copied().unwrap_or(0) as usize;
        let mut h = Sha256::from_state(
            self.mid.get(first).copied().unwrap_or(sha256::IV),
            at as u64,
        );
        let head_len = self.head.len();
        let mut cursor = at;
        if cursor < head_len {
            h.update(self.head.get(cursor..).unwrap_or_default());
            cursor = head_len;
        }
        let mut b = cursor - head_len;
        for c in sub {
            let p = self.pos.get(*c).copied().unwrap_or(0) as usize;
            h.update(self.base.get(b..p).unwrap_or_default());
            b = p + PUSH;
        }
        h.update(self.base.get(b..).unwrap_or_default());
        h.update(&self.tail);
        sha256::sha256_of_32(&h.finalize())
    }
}

/// The job's bytes as they are written. The signed scalars go in early, so the buffer never grows in place: growing
/// moves the bytes to a larger buffer and wipes the old one, and no copy of a scalar is left in freed memory.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// Room for `n` more bytes.
    fn room(&mut self, n: usize) {
        let need = self.0.len().saturating_add(n);
        if need > self.0.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(need.max(2 * self.0.capacity())));
            grown.extend_from_slice(&self.0);
            // The old buffer is wiped (its whole capacity) as it drops.
            self.0 = grown;
        }
    }
    fn raw(&mut self, b: &[u8]) {
        self.room(b.len());
        self.0.extend_from_slice(b);
    }
    fn u32(&mut self, v: u32) {
        self.raw(&v.to_le_bytes());
    }
    /// A count or length; past u32 it writes u32::MAX, which no reader takes.
    fn len(&mut self, n: usize) {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
    fn scalar(&mut self, v: &U256) {
        self.room(32);
        for limb in v.0 {
            self.0.extend_from_slice(&limb.to_le_bytes());
        }
    }
    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.raw(b);
        let pad = (4 - b.len() % 4) % 4;
        self.raw([0u8; 3].get(..pad).unwrap_or_default());
    }
    fn template(&mut self, t: &Template) {
        for x in t.mid {
            self.u32(x);
        }
        self.u32(t.skip);
        self.u32(t.total);
        self.u32(t.slot);
        self.bytes(&t.tail);
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], QsbError> {
        let out = self
            .b
            .get(self.at..self.at.saturating_add(n))
            .ok_or_else(|| QsbError::Job("the job ends early".into()))?;
        self.at += n;
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, QsbError> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }
    fn count(&mut self, max: usize) -> Result<usize, QsbError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(QsbError::Job("a count past its limit".into()));
        }
        Ok(n)
    }
    fn u64(&mut self) -> Result<u64, QsbError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    /// The zero u32 after a count.
    fn pad(&mut self) -> Result<(), QsbError> {
        if self.u32()? != 0 {
            return Err(QsbError::Job("padding that is not zero".into()));
        }
        Ok(())
    }
    fn arr32(&mut self) -> Result<[u8; 32], QsbError> {
        let mut b = [0u8; 32];
        b.copy_from_slice(self.take(32)?);
        Ok(b)
    }
    fn scalar(&mut self) -> Result<U256, QsbError> {
        let mut out = [0u64; 4];
        for limb in &mut out {
            let mut b = [0u8; 8];
            b.copy_from_slice(self.take(8)?);
            *limb = u64::from_le_bytes(b);
        }
        Ok(U256(out))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, QsbError> {
        let n = self.count(1 << 16)?;
        let out = self.take(n)?.to_vec();
        self.take((4 - n % 4) % 4)?;
        Ok(out)
    }
    /// Mode 1's or mode 4's body, for a job with `n_win` windows.
    fn pins_nonce(&mut self, n_win: usize, prf: NoncePrf) -> Result<Body, QsbError> {
        let seed = self.arr32()?;
        let outputs = self.template()?;
        let (digests, order) = self.positions(n_win)?;
        Ok(Body::PinsNonce(PinsNonce {
            prf,
            seed,
            outputs,
            digests,
            order,
        }))
    }

    /// Mode 5's body, for a job with `n_win` windows.
    fn pins_epoch(&mut self, n_win: usize) -> Result<Body, QsbError> {
        let value = self.arr32()?;
        let mask = self.u32()?;
        let (digests, order) = self.positions(n_win)?;
        if digests.iter().any(|t| t.slot as usize + 32 != t.tail.len()) {
            return Err(QsbError::Job(
                "an epoch digest's slot is not its last 32 bytes".into(),
            ));
        }
        Ok(Body::PinsEpoch(PinsEpoch {
            value,
            mask,
            digests,
            order,
        }))
    }

    /// The position count, `h + 1` digests and the order, each position once.
    fn positions(&mut self, n_win: usize) -> Result<(Vec<Template>, Vec<u32>), QsbError> {
        let h = self.count(64)?;
        let digests = (0..=h)
            .map(|_| self.template())
            .collect::<Result<Vec<_>, _>>()?;
        let order = (0..h).map(|_| self.u32()).collect::<Result<Vec<_>, _>>()?;
        let mut placed = vec![false; h];
        let each_once = order.iter().all(|o| {
            placed
                .get_mut(*o as usize)
                .is_some_and(|s| !std::mem::replace(s, true))
        });
        if h == 0 || !each_once || n_win != h {
            return Err(QsbError::Job("positions".into()));
        }
        Ok((digests, order))
    }

    /// Mode 3's body.
    fn legacy_subset(&mut self) -> Result<Body, QsbError> {
        let z0 = self.arr32()?;
        let picks = self.u32()?;
        let n_ent = self.count(1 << 12)?;
        let head = self.bytes()?;
        let base = self.bytes()?;
        let pos = (0..n_ent)
            .map(|_| self.u32())
            .collect::<Result<Vec<_>, _>>()?;
        let tail = self.bytes()?;
        let mut mid = Vec::with_capacity(n_ent);
        for _ in 0..n_ent {
            let mut m = [0u32; 8];
            for x in &mut m {
                *x = self.u32()?;
            }
            mid.push(m);
        }
        let mid_at = (0..n_ent)
            .map(|_| self.u32())
            .collect::<Result<Vec<_>, _>>()?;
        // Offsets in u64: on a 32-bit target (wasm) a u32 offset plus a length could wrap a usize.
        let push = PUSH as u64;
        let head_len = head.len() as u64;
        let fits = pos
            .windows(2)
            .all(|w| matches!(w, [a, b] if u64::from(*a) + push <= u64::from(*b)))
            && pos
                .last()
                .is_none_or(|p| u64::from(*p) + push <= base.len() as u64)
            && picks >= 1
            && (picks as usize) <= n_ent;
        // Each midstate sits on a block boundary in the last block before its push: `mid_at <= at < mid_at
        // + 64` for `at = head + pos`.
        let mids = pos.iter().zip(&mid_at).all(|(p, m)| {
            let (at, m) = (head_len + u64::from(*p), u64::from(*m));
            m % 64 == 0 && m <= at && at < m + 64
        });
        if !fits || !mids {
            return Err(QsbError::Job("push offsets".into()));
        }
        Ok(Body::LegacySubset(LegacySubset {
            z0,
            picks,
            head,
            base,
            pos,
            tail,
            mid,
            mid_at,
        }))
    }

    fn template(&mut self) -> Result<Template, QsbError> {
        let mut mid = [0u32; 8];
        for x in &mut mid {
            *x = self.u32()?;
        }
        let skip = self.u32()?;
        let total = self.u32()?;
        let slot = self.u32()?;
        let tail = self.bytes()?;
        if skip % 64 != 0
            || u64::from(skip) + tail.len() as u64 != u64::from(total)
            || u64::from(slot) + 32 > tail.len() as u64
        {
            return Err(QsbError::Job("a template's lengths".into()));
        }
        Ok(Template {
            mid,
            skip,
            total,
            slot,
            tail,
        })
    }
}

/// Lookup over a table, for builders: the same as [`crate::predicate::lookup`].
pub fn lookup_table(table: &[(U256, u32)], d: &U256, w: &Window) -> Option<u32> {
    lookup(table, d, &w.a(), &w.bound)
}

fn split_table(table: &[(U256, u32)]) -> (Vec<U256>, Vec<u32>) {
    table.iter().copied().unzip()
}

/// The windows (one per position), the signed scalars and their ids, and the order, of a pins lock.
type PinsParts = (Vec<Window>, Vec<U256>, Vec<u32>, Vec<u32>);

fn pins_parts(lock: &PinsLock) -> Result<PinsParts, QsbError> {
    let p = lock.public();
    let windows = p
        .layout
        .d
        .iter()
        .map(|d| Window::of(*d))
        .collect::<Result<Vec<_>, _>>()?;
    let (keys, kid) = split_table(&lock.table());
    let order = p
        .order()
        .into_iter()
        .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
        .collect();
    Ok((windows, keys, kid, order))
}

/// Each digest's BIP 143 preimage of `tx`, as a template with its slot `back` bytes before the end.
fn digest_templates(
    lock: &PinsLock,
    tx: &Transaction,
    amount: u64,
    back: usize,
) -> Result<Vec<Template>, QsbError> {
    let p = lock.public();
    let mut digests = Vec::with_capacity(p.codes.len());
    for at in &p.codes {
        let code = p.script.get(*at..).unwrap_or_default();
        let pre = bip143_preimage(tx, 0, code, amount, u32::from(SIGHASH_ALL))?;
        digests.push(Template::new(&pre, pre.len() - back)?);
    }
    Ok(digests)
}

#[cfg(test)]
thread_local! {
    /// Tests: the pins jobs built on this thread, to count how often a search builds one.
    pub(crate) static PINS_JOBS_BUILT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Tests: one more pins job built on this thread.
fn count_pins_job() {
    #[cfg(test)]
    PINS_JOBS_BUILT.with(|n| n.set(n.get() + 1));
}

/// Mode 1 for a pins lock and a `fresh` spend template, or mode 4 for a `fresh-aligned` one. A `two-level` template
/// takes [`pins_epoch_job`].
pub fn pins_nonce_job(
    lock: &PinsLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
) -> Result<Job, QsbError> {
    tpl.expect_family(Family::Pins)?;
    count_pins_job();
    let prf = match tpl.mode() {
        SpendMode::Fresh => NoncePrf::Sha256,
        SpendMode::FreshAligned => NoncePrf::AesXor,
        SpendMode::TwoLevel => {
            return Err(QsbError::Job("a two-level spend runs epoch jobs".into()))
        }
    };
    let tx = tpl.tx(&[0u8; 32]);
    let outs = outputs_bytes(&tx.output);
    let outputs = Template::new(&outs, outs.len() - 32)?;
    let digests = digest_templates(lock, &tx, tpl.amount, 40)?;
    let (windows, keys, kid, order) = pins_parts(lock)?;
    Ok(Job {
        windows,
        keys,
        kid,
        body: Body::PinsNonce(PinsNonce {
            prf,
            seed: *seed.expose(),
            outputs,
            digests,
            order,
        }),
    })
}

/// Mode 5 for a pins lock and a `two-level` spend template: epoch `epoch` of the search with this seed. Try j of it is
/// the search's try `epoch * 2^bits + j` for the template's [`crate::spend::EpochWidth`] ([`SpendTemplate::tx_at`]).
/// The job itself holds every 32-bit j and is the same at either width; the search scans only its first `2^bits`.
pub fn pins_epoch_job(
    lock: &PinsLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    epoch: u64,
) -> Result<Job, QsbError> {
    tpl.expect_family(Family::Pins)?;
    count_pins_job();
    if tpl.mode() != SpendMode::TwoLevel {
        return Err(QsbError::Job(
            "an epoch job is for a two-level spend".into(),
        ));
    }
    let tx = tpl.tx_with(&epoch_salt(seed.expose(), epoch), 0);
    let p = lock.public();
    let first = p
        .script
        .get(p.codes.first().copied().unwrap_or(0)..)
        .unwrap_or_default();
    let pre = bip143_preimage(&tx, 0, first, tpl.amount, u32::from(SIGHASH_ALL))?;
    let mut value = [0u8; 32];
    value.copy_from_slice(pre.get(pre.len() - 32..).unwrap_or(&[0; 32]));
    let digests = digest_templates(lock, &tx, tpl.amount, 32)?;
    let (windows, keys, kid, order) = pins_parts(lock)?;
    Ok(Job {
        windows,
        keys,
        kid,
        body: Body::PinsEpoch(PinsEpoch {
            value,
            mask: epoch_mask(seed.expose(), epoch),
            digests,
            order,
        }),
    })
}

/// Mode 2 for a legacy lock and a spend template. Refused for a template in any mode but `fresh`: a legacy spend
/// has no other, and its search would otherwise run `fresh` under another mode's name.
pub fn legacy_nonce_job(
    lock: &LegacyLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
) -> Result<Job, QsbError> {
    tpl.expect_family(Family::Legacy)?;
    if !tpl.mode().allowed_for(Family::Legacy) {
        return Err(QsbError::Job(format!(
            "a legacy spend is searched only in the fresh mode, not {}",
            tpl.mode()
        )));
    }
    let p = lock.public();
    let tx = tpl.tx(&[0u8; 32]);
    let ht = u32::from(SIGHASH_ALL);
    let choice = LegacyChoice::default();
    let pre_w = legacy_preimage(&tx, 0, &p.first_code(0, &choice), ht)?
        .ok_or_else(|| QsbError::Job("SIGHASH_ALL has no bug".into()))?;
    let pre_v = legacy_preimage(&tx, 0, &p.second_code(0), ht)?
        .ok_or_else(|| QsbError::Job("SIGHASH_ALL has no bug".into()))?;
    let (keys, kid) = split_table(&lock.table(0));
    Ok(Job {
        windows: vec![Window::of(p.layout.d[0])?],
        keys,
        kid,
        body: Body::LegacyNonce(LegacyNonce {
            seed: *seed.expose(),
            w: Template::new(&pre_w, pre_w.len() - 40)?,
            v: Template::new(&pre_v, pre_v.len() - 40)?,
        }),
    })
}

/// Mode 3 for repetition `i` (1 to 3) of a legacy lock at the spend `tx`, given the entries earlier repetitions
/// took; and the free entries in script order (the subset of rank r takes `free[c]` for each c of `unrank(r)`).
pub fn legacy_subset_job(
    lock: &LegacyLock,
    tx: &Transaction,
    i: usize,
    taken: &[usize],
) -> Result<(Job, Vec<usize>), QsbError> {
    let p = lock.public();
    if !(1..4).contains(&i) {
        return Err(QsbError::Job("a subset repetition is 1, 2 or 3".into()));
    }
    // The head below lays out exactly one input.
    if tx.input.len() != 1 {
        return Err(QsbError::Job("a subset job's spend has one input".into()));
    }
    let (Some(&t), Some(&d)) = (p.layout.t.get(i - 1), p.layout.d.get(i)) else {
        return Err(QsbError::Job("a subset repetition is 1, 2 or 3".into()));
    };
    let ht = u32::from(SIGHASH_ALL);
    let base = p.first_code(i, &LegacyChoice::default());
    let free = crate::reference::free_entries(p.layout.k, taken);
    let mut pos = Vec::with_capacity(free.len());
    for e in &free {
        let j = p
            .dummies
            .get(e - 1)
            .ok_or_else(|| QsbError::Job("entry".into()))?;
        let pat = push(j);
        let mut found = base
            .windows(PUSH)
            .enumerate()
            .filter(|(_, w)| *w == pat.as_slice())
            .map(|(at, _)| at);
        let (Some(at), None) = (found.next(), found.next()) else {
            return Err(QsbError::Job(format!(
                "entry {e}'s dummy signature is not in the code exactly once"
            )));
        };
        pos.push(u32::try_from(at).map_err(|_| QsbError::Job("offset".into()))?);
    }
    // Script order: entry K is pushed first, so the free entries' offsets ascend as listed.
    if !pos.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
        return Err(QsbError::Job("dummy signatures out of order".into()));
    }
    let code_len = base.len() - PUSH * t;
    let full =
        legacy_preimage(tx, 0, &base, ht)?.ok_or_else(|| QsbError::Job("no preimage".into()))?;
    let input = tx
        .input
        .first()
        .ok_or_else(|| QsbError::Job("no input".into()))?;
    let mut head = Vec::new();
    head.extend_from_slice(&tx.version.0.to_le_bytes());
    head.extend(varint(1));
    head.extend_from_slice(&input.previous_output.txid.to_byte_array());
    head.extend_from_slice(&input.previous_output.vout.to_le_bytes());
    head.extend(varint(code_len));
    // The preimage is version, one input, the outpoint, the code with its length, then the tail.
    let tail_at = 4 + 1 + 36 + varint(base.len()).len() + base.len();
    let tail = full.get(tail_at..).unwrap_or_default().to_vec();
    let mut mid = Vec::with_capacity(pos.len());
    let mut mid_at = Vec::with_capacity(pos.len());
    let mut h = Sha256::new();
    let mut hashed = 0usize;
    let msg: Vec<u8> = head.iter().chain(base.iter()).copied().collect();
    for q in &pos {
        let boundary = (head.len() + *q as usize) / 64 * 64;
        h.update(msg.get(hashed..boundary).unwrap_or_default());
        hashed = boundary;
        mid.push(h.state());
        mid_at.push(u32::try_from(boundary).map_err(|_| QsbError::Job("offset".into()))?);
    }
    let z0 = legacy_digest(tx, 0, &p.second_code(i), ht)?;
    let (keys, kid) = split_table(&lock.table(i));
    let job = Job {
        windows: vec![Window::of(d)?],
        keys,
        kid,
        body: Body::LegacySubset(LegacySubset {
            z0,
            picks: u32::try_from(t).map_err(|_| QsbError::Job("picks".into()))?,
            head,
            base,
            pos,
            tail,
            mid,
            mid_at,
        }),
    };
    Ok((job, free))
}
