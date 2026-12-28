//! The CPU search: every core, the SHA-256 instructions the CPU has (SHA-NI on x86-64, the ARMv8 SHA-2 extension on
//! aarch64, found at run time) or the portable rounds. Never built for wasm32. The rounds themselves are in
//! `fast.rs`: four tries at a time, shared blocks scheduled once, and a test on the digests' top words before each
//! lookup (Espresso's `solver/cpu_wide.h`, upstream 944bc93); they are tested try by try against [`Job::try_index`].
//!
//! A search runs [`crate::job`] jobs in batches of consecutive indices; every thread takes chunks of the batch, and a
//! batch's candidates are checked again in Rust against the transaction, lowest index first. So the result is the
//! lowest index that passes, whatever the thread count, and is the one the plain search ([`crate::reference`]) finds.
//! Between batches the search can stop: on cancel it returns a [`Checkpoint`] from which a later run resumes and
//! finds the same spend. [`Control::done`] counts the tries made, nonces and subsets alike.
//!
//! A search never runs forever: [`Options::max_nonces`] caps the rounds (the paper's finite T_max), and at the cap
//! the search ends with [`Outcome::Exhausted`] and a checkpoint. A worker thread that panics fails the search (its
//! range was not searched) rather than reading as a range with no candidate.
//!
//! Each try takes a fresh nonce (`SHA-256(seed || LE64(k))`): the openings of a round that fails are never signed or
//! shown, and a legacy repetition with no passing subset sends the search to the next nonce.
//!
//! What scans a batch is an [`Engine`]: [`Cpu`] here, a GPU the app registered ([`crate::gpu::Gpu`]), or both at
//! once ([`crate::gpu::Combined`]). An engine only lists candidates; the search checks each again in Rust, so an engine's bug can only fail to find a spend. An
//! engine may also stop part way through a batch on its own (the app went to the background): the search then
//! returns a checkpoint at the engine's cursor, as on cancel.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bitcoin::Transaction;

use crate::job::{self, unrank, Body, Hit, Job};
use crate::legacy::{LegacyChoice, LegacyLock};
use crate::pins::PinsLock;
use crate::predicate::{self, bounds, id_parts};
use crate::reference::{LegacyFound, PinsFound};
use crate::spend::{EpochWidth, SearchSeed, SpendMode, SpendTemplate};
use crate::QsbError;

/// Shared with the caller while a search runs: cancel it, and read the tries done.
#[derive(Debug, Default)]
pub struct Control {
    cancel: AtomicBool,
    done: AtomicU64,
}

impl Control {
    /// A fresh control.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the search to stop at the next batch boundary.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Whether a cancel was asked for.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Tries done so far.
    pub fn done(&self) -> u64 {
        self.done.load(Ordering::Relaxed)
    }

    /// Count `n` more tries done (an engine reports its progress here).
    pub fn add_done(&self, n: u64) {
        self.done.fetch_add(n, Ordering::Relaxed);
    }
}

/// What an engine's scan of `[from, to)` gives: every candidate of `[from, next)`, ascending. `next == to` when the
/// range was scanned to its end (`to` clamped to the job's space). It is less in two cases:
///
/// - `stopped`: the engine stopped early (a cancel, or its own pause). The search checkpoints at `next`.
/// - not `stopped`: the engine ended at a candidate, once everything below it was scanned. The last hit is at
///   `next - 1`; the search checks the hits and, if none passes, scans on from `next`. Only an engine that runs
///   several scanners at once ([`crate::gpu::Combined`]) does this, so a hit one scanner finds early does not wait for
///   the rest of the batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scanned {
    /// The candidates, ascending by index.
    pub hits: Vec<Hit>,
    /// The first index not scanned.
    pub next: u64,
    /// The scan stopped early (cancel or pause) rather than at a candidate.
    pub stopped: bool,
}

impl Scanned {
    /// Where the search goes on after checking these hits, for a batch `[from, end)`: `Ok(next)` to scan on, `Err`
    /// with the checkpoint's index when the engine stopped. A partial scan that is not `stopped` but made no
    /// progress counts as stopped, so it can never repeat forever.
    fn resume(&self, from: u64, end: u64) -> Result<u64, u64> {
        let reached = self.next.clamp(from, end);
        if reached < end && (self.stopped || reached == from) {
            Err(reached)
        } else {
            Ok(reached)
        }
    }
}

/// What scans a job's index range: the CPU ([`Cpu`]), a registered GPU ([`crate::gpu::Gpu`]), or both at once
/// ([`crate::gpu::Combined`]).
pub trait Engine: Sync {
    /// Every candidate of `job` in `[from, to)`, as [`Job::try_index`] defines a try, with where the scan stopped.
    /// Tries made are counted in `control`, and a cancel in `control` is honoured between chunks. An error (a worker
    /// that panicked) fails the search: the range it covered was not searched.
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError>;

    /// The nonces and the subsets a batch holds.
    fn batches(&self) -> (u64, u64);
}

/// The CPU engine: [`Options::threads`] workers, the SHA-256 instructions the CPU has.
#[derive(Debug, Clone, Copy, Default)]
pub struct Cpu(pub Options);

impl Engine for Cpu {
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError> {
        let to = to.min(job.space()).max(from);
        scan_prefix(job, from, to, control, &self.0)
    }

    fn batches(&self) -> (u64, u64) {
        (self.0.nonce_batch, self.0.subset_batch)
    }
}

/// The default cap on nonce rounds, 2^48: about 2^16 times a pins-80 spend's mean of 2^31.8 tries, so a search that
/// reaches it is broken, not unlucky.
pub const MAX_NONCES: u64 = 1 << 48;

/// How a search runs. Every field is at least 1 ([`Options::check`]).
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Worker threads.
    pub threads: usize,
    /// Nonces a batch holds.
    pub nonce_batch: u64,
    /// Subsets a batch holds.
    pub subset_batch: u64,
    /// Nonce indices the search may reach: it tries `0 .. max_nonces` and then ends with [`Outcome::Exhausted`].
    pub max_nonces: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            nonce_batch: 1 << 23,
            subset_batch: 1 << 20,
            max_nonces: MAX_NONCES,
        }
    }
}

impl Options {
    /// Refuses a zero anywhere: no threads would search nothing, a zero batch would repeat forever.
    pub fn check(&self) -> Result<(), QsbError> {
        if self.threads == 0
            || self.nonce_batch == 0
            || self.subset_batch == 0
            || self.max_nonces == 0
        {
            return Err(QsbError::Search(
                "threads, batches and the round cap must each be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// Where a search stands; bytes the wallet may store and hand back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The nonce job's id: the lock, the spend template and the seed it belongs to. A `two-level` search names its
    /// epoch 0 job.
    pub job: [u8; 32],
    /// The spend mode the search runs in. A checkpoint without one (every checkpoint before the dev modes) is
    /// `fresh`.
    pub mode: SpendMode,
    /// A `two-level` search's epoch width, None in a mode without epochs. A `two-level` checkpoint stored without
    /// one (every one before [`EpochWidth::Bits28`]) is [`EpochWidth::Bits32`], and resumes at that width.
    pub width: Option<EpochWidth>,
    /// The next nonce index to scan from. In a `two-level` search it is the epoch state too: epoch
    /// `next_k >> bits`, try `next_k mod 2^bits` of it ([`Checkpoint::epoch`]); the epoch's salt and mask come from
    /// the seed.
    pub next_k: u64,
    /// A legacy search inside a nonce's subsets: that nonce, the repetition, the choice so far and the next rank.
    pub stage: Option<Stage>,
    /// Tries done before this checkpoint.
    pub done: u64,
}

/// A legacy search between subset batches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// The nonce index.
    pub k: u64,
    /// The repetition being searched, 1 to 3.
    pub i: usize,
    /// The choice so far.
    pub choice: LegacyChoice,
    /// The next rank.
    pub next_rank: u64,
}

const CKP_MAGIC: [u8; 8] = *b"LQSBCKP1";
/// A checkpoint of a dev spend mode: version 1's fields, then the mode's byte.
const CKP_MAGIC_MODE: [u8; 8] = *b"LQSBCKP2";
/// A `two-level` checkpoint at a width other than `2^32`: version 2's fields, then the width's bits.
const CKP_MAGIC_WIDTH: [u8; 8] = *b"LQSBCKP3";

impl Checkpoint {
    /// A `two-level` search's epoch and the try within it it resumes at: `(next_k >> bits, next_k mod 2^bits)`.
    pub fn epoch(&self) -> (u64, u64) {
        let (epoch, j) = self.width.unwrap_or(EpochWidth::LEGACY).split(self.next_k);
        (epoch, u64::from(j))
    }

    /// The width byte this checkpoint's bytes carry: only a `two-level` one at a width other than `2^32`, so a
    /// `2^32` checkpoint is exactly the bytes builds before the narrower width wrote.
    fn width_byte(&self) -> Option<u8> {
        (self.mode == SpendMode::TwoLevel)
            .then_some(self.width)
            .flatten()
            .filter(|w| *w != EpochWidth::LEGACY)
            .map(EpochWidth::bits)
    }

    /// As bytes: magic, job id, next k, done, a stage flag, then the stage; a dev mode's checkpoint ends with the
    /// mode's byte, under its own magic, and a `two-level` one at a width other than `2^32` with the width's bits
    /// after it, under a third. A `fresh` checkpoint is exactly the bytes builds before the modes wrote.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(128);
        let width = self.width_byte();
        b.extend_from_slice(if self.mode == SpendMode::Fresh {
            &CKP_MAGIC
        } else if width.is_some() {
            &CKP_MAGIC_WIDTH
        } else {
            &CKP_MAGIC_MODE
        });
        b.extend_from_slice(&self.job);
        b.extend_from_slice(&self.next_k.to_le_bytes());
        b.extend_from_slice(&self.done.to_le_bytes());
        match &self.stage {
            None => b.push(0),
            Some(s) => {
                b.push(1);
                b.extend_from_slice(&s.k.to_le_bytes());
                b.push(u8::try_from(s.i).unwrap_or(0));
                b.extend_from_slice(&s.next_rank.to_le_bytes());
                for j in s.choice.pick {
                    b.extend_from_slice(&u16::try_from(j).unwrap_or(u16::MAX).to_le_bytes());
                }
                for sub in &s.choice.subs {
                    b.push(u8::try_from(sub.len()).unwrap_or(0));
                    for e in sub {
                        b.extend_from_slice(&u16::try_from(*e).unwrap_or(u16::MAX).to_le_bytes());
                    }
                }
            }
        }
        if self.mode != SpendMode::Fresh {
            b.push(self.mode.byte());
        }
        if let Some(bits) = width {
            b.push(bits);
        }
        b
    }

    /// From bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, QsbError> {
        let bad = || QsbError::Checkpoint("a checkpoint's bytes".into());
        let mut at = 0usize;
        let mut take = |n: usize| -> Result<&[u8], QsbError> {
            let out = b.get(at..at + n).ok_or_else(bad)?;
            at += n;
            Ok(out)
        };
        let (with_mode, with_width) = match take(8)? {
            m if m == CKP_MAGIC.as_slice() => (false, false),
            m if m == CKP_MAGIC_MODE.as_slice() => (true, false),
            m if m == CKP_MAGIC_WIDTH.as_slice() => (true, true),
            _ => return Err(bad()),
        };
        let mut job = [0u8; 32];
        job.copy_from_slice(take(32)?);
        let u64_of =
            |s: &[u8]| -> u64 { s.iter().rev().fold(0u64, |a, x| (a << 8) | u64::from(*x)) };
        let u16_of = |s: &[u8]| -> usize {
            usize::from(s.first().copied().unwrap_or(0))
                | usize::from(s.get(1).copied().unwrap_or(0)) << 8
        };
        let next_k = u64_of(take(8)?);
        let done = u64_of(take(8)?);
        let stage = match take(1)?.first() {
            Some(0) => None,
            Some(1) => {
                let k = u64_of(take(8)?);
                let i = usize::from(*take(1)?.first().ok_or_else(bad)?);
                let next_rank = u64_of(take(8)?);
                let mut choice = LegacyChoice::default();
                for j in &mut choice.pick {
                    *j = u16_of(take(2)?);
                }
                for sub in &mut choice.subs {
                    let n = usize::from(*take(1)?.first().ok_or_else(bad)?);
                    for _ in 0..n {
                        sub.push(u16_of(take(2)?));
                    }
                }
                if !(1..4).contains(&i) {
                    return Err(bad());
                }
                Some(Stage {
                    k,
                    i,
                    choice,
                    next_rank,
                })
            }
            _ => return Err(bad()),
        };
        let mode = if with_mode {
            let m = take(1)?
                .first()
                .copied()
                .and_then(SpendMode::from_byte)
                .ok_or_else(bad)?;
            // Version 2 is only for a dev mode, and no dev mode stops inside a legacy nonce's subsets.
            if m == SpendMode::Fresh || stage.is_some() {
                return Err(bad());
            }
            m
        } else {
            SpendMode::Fresh
        };
        let width = if with_width {
            let w = take(1)?
                .first()
                .copied()
                .and_then(EpochWidth::from_bits)
                .ok_or_else(bad)?;
            // Version 3 is only for a two-level search at a width other than 2^32, which version 2 holds.
            if mode != SpendMode::TwoLevel || w == EpochWidth::LEGACY {
                return Err(bad());
            }
            Some(w)
        } else {
            (mode == SpendMode::TwoLevel).then_some(EpochWidth::LEGACY)
        };
        if at != b.len() {
            return Err(bad());
        }
        Ok(Self {
            job,
            mode,
            width,
            next_k,
            stage,
            done,
        })
    }
}

/// What a search ends with.
#[derive(Debug)]
pub enum Outcome<T> {
    /// A spend that passes.
    Found(T),
    /// Stopped on cancel; resume from the checkpoint.
    Cancelled(Checkpoint),
    /// Every nonce below [`Options::max_nonces`] tried, no spend. The checkpoint resumes past the cap under a larger
    /// one.
    Exhausted(Checkpoint),
}

/// Set the current worker thread to `QOS_CLASS_USER_INITIATED` on Apple platforms so iOS/macOS
/// schedules search workers onto performance/super cores first rather than inheriting a lower QoS.
pub(crate) fn set_worker_qos() {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        #[allow(
            unsafe_code,
            reason = "Darwin libSystem pthread_set_qos_class_self_np sets the calling thread's QoS class"
        )]
        unsafe {
            extern "C" {
                fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
            }
            const QOS_CLASS_USER_INITIATED: u32 = 0x19;
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
        }
    }
}

/// Scans `[from, to)` across `opts.threads` workers. On cancellation, returns the completed
/// contiguous prefix `[from, next)` and every candidate within it so large batches do not discard
/// completed work or hits when checkpointing.
fn scan_prefix(
    job: &Job,
    from: u64,
    to: u64,
    control: &Control,
    opts: &Options,
) -> Result<Scanned, QsbError> {
    type WorkerOut = (Vec<Hit>, Vec<(u64, u64)>);
    opts.check()?;
    if from >= to {
        return Ok(Scanned {
            hits: Vec::new(),
            next: from,
            stopped: false,
        });
    }
    let base_chunk: u64 = match job.body {
        Body::LegacySubset(_) => 1 << 12,
        _ => 1 << 15,
    };
    let span = to.saturating_sub(from);
    let target = (opts.threads as u64).saturating_mul(16).max(1);
    let chunk = base_chunk.min((span / target).max(1024));
    let plan = crate::fast::Plan::new(job);
    let next = AtomicU64::new(from);
    let joined: Vec<std::thread::Result<WorkerOut>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..opts.threads)
            .map(|_| {
                s.spawn(|| {
                    set_worker_qos();
                    let mut out = Vec::new();
                    let mut done_ranges = Vec::new();
                    loop {
                        if control.is_cancelled() {
                            return (out, done_ranges);
                        }
                        // The cursor stops at `to` and never wraps.
                        let mut a = next.load(Ordering::Relaxed);
                        let claimed = loop {
                            if a >= to {
                                break None;
                            }
                            let end = a.saturating_add(chunk).min(to);
                            match next.compare_exchange_weak(
                                a,
                                end,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break Some((a, end)),
                                Err(cur) => a = cur,
                            }
                        };
                        let Some((a, b)) = claimed else {
                            return (out, done_ranges);
                        };
                        plan.run(job, a, b, &mut out);
                        done_ranges.push((a, b));
                        control.done.fetch_add(b - a, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .map(std::thread::ScopedJoinHandle::join)
            .collect()
    });
    let mut hits = Vec::new();
    let mut ranges = Vec::new();
    for worker in joined {
        let (w_hits, w_ranges) = worker.map_err(|_| {
            QsbError::Search("a search thread panicked; its range was not searched".into())
        })?;
        hits.extend(w_hits);
        ranges.extend(w_ranges);
    }
    let cancelled = control.is_cancelled();
    // What was scanned is what the workers report back, not what the cursor handed out: the contiguous prefix of
    // their finished chunks. A scan that was not cancelled must have covered `[from, to)` whole; one that did not is
    // an error, never a range read as having no candidate, so a hit is only released once every lower index of its
    // batch was tried.
    ranges.sort_unstable_by_key(|&(a, _)| a);
    let mut prefix = from;
    for (a, b) in ranges {
        if a > prefix {
            break;
        }
        prefix = prefix.max(b);
    }
    let reached = prefix.min(to);
    if !cancelled && reached < to {
        return Err(QsbError::Search(
            "a search thread left part of its range unscanned".into(),
        ));
    }
    if reached < to {
        hits.retain(|h| h.index < reached);
    }
    hits.sort_unstable();
    Ok(Scanned {
        hits,
        next: reached,
        stopped: reached < to,
    })
}

/// Every candidate of `job` in `[from, to)`, ascending; `Ok(None)` when cancelled first. The same hits as
/// [`Job::try_index`] over the range: a candidate still has to be checked against the transaction. A worker that
/// panics fails the scan.
pub fn scan(
    job: &Job,
    from: u64,
    to: u64,
    control: &Control,
    opts: &Options,
) -> Result<Option<Vec<Hit>>, QsbError> {
    let scanned = scan_prefix(job, from, to, control, opts)?;
    if control.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(scanned.hits))
}

/// The pins search from a checkpoint (or from nonce 0), on the CPU.
pub fn pins(
    lock: &PinsLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    resume: Option<&Checkpoint>,
    control: &Control,
    opts: &Options,
) -> Result<Outcome<PinsFound>, QsbError> {
    opts.check()?;
    pins_on(
        &Cpu(*opts),
        lock,
        tpl,
        seed,
        resume,
        control,
        opts.max_nonces,
    )
}

/// Refuses a zero cap or a zero batch.
fn check_engine(engine: &dyn Engine, max_nonces: u64) -> Result<(u64, u64), QsbError> {
    let (nb, sb) = engine.batches();
    if max_nonces == 0 || nb == 0 || sb == 0 {
        return Err(QsbError::Search(
            "threads, batches and the round cap must each be at least 1".into(),
        ));
    }
    Ok((nb, sb))
}

/// The pins search's jobs: one nonce job for `fresh` and `fresh-aligned`; for `two-level`, the job of the epoch the
/// search stands in, built again as the search crosses into the next.
struct PinsJobs<'a> {
    lock: &'a PinsLock,
    tpl: &'a SpendTemplate,
    seed: &'a SearchSeed,
    /// The job and the first index of the search it covers (its epoch's start; 0 for a nonce job).
    cur: Option<(Job, u64)>,
}

impl PinsJobs<'_> {
    /// The id a checkpoint carries: the nonce job's, or a `two-level` search's epoch 0 job's. The job built for it
    /// is kept as the current one, so the first batch scans it instead of building it again.
    fn id(&mut self) -> Result<[u8; 32], QsbError> {
        let job = match self.tpl.mode() {
            SpendMode::TwoLevel => job::pins_epoch_job(self.lock, self.tpl, self.seed, 0)?,
            SpendMode::Fresh | SpendMode::FreshAligned => {
                job::pins_nonce_job(self.lock, self.tpl, self.seed)?
            }
        };
        let id = job.id();
        self.cur = Some((job, 0));
        Ok(id)
    }

    /// The job that holds index `k` of the search, the index its try 0 is, and the end of the indices it holds: an
    /// epoch's end at the template's [`EpochWidth`], though its job holds `2^32` tries.
    fn at(&mut self, k: u64) -> Result<(&Job, u64, u64), QsbError> {
        let width = self.tpl.width();
        let start = match self.tpl.mode() {
            SpendMode::TwoLevel => width.start_of(k),
            SpendMode::Fresh | SpendMode::FreshAligned => 0,
        };
        if self.cur.as_ref().is_none_or(|(_, s)| *s != start) {
            let job = match self.tpl.mode() {
                SpendMode::TwoLevel => {
                    job::pins_epoch_job(self.lock, self.tpl, self.seed, width.split(start).0)?
                }
                SpendMode::Fresh | SpendMode::FreshAligned => {
                    job::pins_nonce_job(self.lock, self.tpl, self.seed)?
                }
            };
            self.cur = Some((job, start));
        }
        let (job, start) = self
            .cur
            .as_ref()
            .ok_or_else(|| QsbError::Search("no job".into()))?;
        let space = match self.tpl.mode() {
            SpendMode::TwoLevel => job.space().min(width.tries()),
            SpendMode::Fresh | SpendMode::FreshAligned => job.space(),
        };
        Ok((job, *start, start.saturating_add(space)))
    }

    /// The width a checkpoint of this search carries: the template's for `two-level`, else none.
    fn width(&self) -> Option<EpochWidth> {
        (self.tpl.mode() == SpendMode::TwoLevel).then(|| self.tpl.width())
    }
}

/// The pins search from a checkpoint (or from nonce 0), on `engine`, trying nonces `0 .. max_nonces`, in the spend
/// template's mode. A `two-level` search runs one epoch job at a time and never scans across an epoch's end; its
/// index `k` is try `k mod 2^bits` of epoch `k >> bits` at the template's [`EpochWidth`], and it resumes only a
/// checkpoint of that width.
pub fn pins_on(
    engine: &dyn Engine,
    lock: &PinsLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    resume: Option<&Checkpoint>,
    control: &Control,
    max_nonces: u64,
) -> Result<Outcome<PinsFound>, QsbError> {
    let (nonce_batch, _) = check_engine(engine, max_nonces)?;
    tpl.expect_family(crate::kind::Family::Pins)?;
    let mut jobs = PinsJobs {
        lock,
        tpl,
        seed,
        cur: None,
    };
    let id = jobs.id()?;
    let width = jobs.width();
    let mut k = 0u64;
    let mut done0 = 0u64;
    if let Some(c) = resume {
        if c.job != id || c.stage.is_some() || c.mode != tpl.mode() || c.width != width {
            return Err(QsbError::Checkpoint(
                "the checkpoint is another search's".into(),
            ));
        }
        k = c.next_k;
        done0 = c.done;
    }
    let base = control.done();
    loop {
        let ckp = |k: u64| Checkpoint {
            job: id,
            mode: tpl.mode(),
            width,
            next_k: k,
            stage: None,
            done: done0 + control.done() - base,
        };
        if control.is_cancelled() {
            return Ok(Outcome::Cancelled(ckp(k)));
        }
        if k >= max_nonces {
            return Ok(Outcome::Exhausted(ckp(k)));
        }
        let (job, start, job_end) = jobs.at(k)?;
        let end = k.saturating_add(nonce_batch).min(max_nonces).min(job_end);
        let scanned = engine.scan(job, k - start, end - start, control)?;
        let after = scanned
            .resume(k - start, end - start)
            .map(|n| n + start)
            .map_err(|n| n + start);
        let reached = after.unwrap_or_else(|r| r);
        // An engine's list is checked, not trusted: only `[k, reached)` was scanned, and its candidates are tried
        // lowest first whatever order the engine gave, so the spend released is the lowest index that passes.
        let mut indices: Vec<u64> = scanned
            .hits
            .iter()
            .map(|hit| hit.index.saturating_add(start))
            .filter(|index| (k..reached).contains(index))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        for index in indices {
            let tx = tpl.tx_at(seed, index);
            if let Some(sol) = lock.try_tx(&tx, tpl.amount)? {
                return Ok(Outcome::Found(PinsFound { k: index, tx, sol }));
            }
        }
        match after {
            Ok(next) => k = next,
            Err(at) => return Ok(Outcome::Cancelled(ckp(at))),
        }
    }
}

/// Repetition i's candidate subset of `rank` checked against the transaction: `(sorted entries, scalar)`.
fn check_subset(
    lock: &LegacyLock,
    tx: &Transaction,
    i: usize,
    free: &[usize],
    rank: u64,
) -> Result<Option<(Vec<usize>, usize)>, QsbError> {
    let p = lock.public();
    let (Some(t), Some(d)) = (
        i.checked_sub(1).and_then(|r| p.layout.t.get(r)),
        p.layout.d.get(i),
    ) else {
        return Err(QsbError::Job("a subset repetition is 1, 2 or 3".into()));
    };
    let Some(idx) = unrank(rank, free.len(), *t) else {
        return Ok(None);
    };
    let mut sub: Vec<usize> = idx.iter().filter_map(|c| free.get(*c).copied()).collect();
    let mut choice = LegacyChoice::default();
    if let Some(s) = choice.subs.get_mut(i - 1) {
        s.clone_from(&sub);
    }
    let (z1, z0) = p.digests(tx, i, &choice)?;
    let (a, l) = bounds(*d)?;
    let Some(id) = predicate::lookup(&lock.table(i), &predicate::distance(&z0, &z1), &a, &l) else {
        return Ok(None);
    };
    let (j, e) = id_parts(id);
    if !lock.items_at(i, j, e, &z0, &z1)? {
        return Ok(None);
    }
    sub.sort_unstable();
    Ok(Some((sub, j)))
}

/// How a nonce's subsets end.
enum Subsets {
    Found(LegacyChoice),
    Exhausted,
    Cancelled(Stage),
}

/// Repetitions `st.i ..= 3` of nonce `st.k` at `tx`, from rank `st.next_rank`.
fn subsets(
    engine: &dyn Engine,
    subset_batch: u64,
    lock: &LegacyLock,
    tx: &Transaction,
    st: Stage,
    control: &Control,
    tries: &mut [u64; 3],
) -> Result<Subsets, QsbError> {
    let Stage {
        k,
        mut i,
        mut choice,
        next_rank: mut rank,
    } = st;
    loop {
        if !(1..4).contains(&i) {
            return Err(QsbError::Checkpoint("a repetition outside 1 to 3".into()));
        }
        let taken: Vec<usize> = choice.subs.iter().take(i - 1).flatten().copied().collect();
        let (sjob, free) = job::legacy_subset_job(lock, tx, i, &taken)?;
        let space = sjob.space();
        // Only a resumed stage starts past rank 0, and a search stops only below the space: a rank at or past it is
        // not one this search stored, and scanning from it would drop the nonce unsearched.
        if rank != 0 && rank >= space {
            return Err(QsbError::Checkpoint(
                "the stage's next rank is past its repetition's subsets".into(),
            ));
        }
        let mut got = None;
        while rank < space && got.is_none() {
            let stop = |choice, next_rank| {
                Ok(Subsets::Cancelled(Stage {
                    k,
                    i,
                    choice,
                    next_rank,
                }))
            };
            if control.is_cancelled() {
                return stop(choice, rank);
            }
            let end = rank.saturating_add(subset_batch).min(space);
            let scanned = engine.scan(&sjob, rank, end, control)?;
            let after = scanned.resume(rank, end);
            let reached = after.unwrap_or_else(|r| r);
            let mut done = reached - rank;
            for hit in scanned.hits {
                if hit.index < rank || hit.index >= reached {
                    continue;
                }
                if let Some(g) = check_subset(lock, tx, i, &free, hit.index)? {
                    done = hit.index + 1 - rank;
                    got = Some(g);
                    break;
                }
            }
            if let Some(t) = tries.get_mut(i - 1) {
                *t += done;
            }
            if got.is_some() {
                break;
            }
            match after {
                Ok(next) => rank = next,
                // Stopped part way (a cancel, the engine's own pause): resume from the first rank not scanned, which
                // lies below the space.
                Err(at) => return stop(choice, at),
            }
        }
        let Some((sub, j)) = got else {
            return Ok(Subsets::Exhausted);
        };
        if let (Some(p), Some(s)) = (choice.pick.get_mut(i), choice.subs.get_mut(i - 1)) {
            *p = j;
            *s = sub;
        }
        if i == 3 {
            return Ok(Subsets::Found(choice));
        }
        i += 1;
        rank = 0;
    }
}

/// Whether a stored stage is one this search could have stopped at: the checkpoint's next nonce follows it, nothing
/// past repetition `i - 1` is filled, the finished repetitions' entries are distinct, in range and sorted, and each
/// finished repetition (0 included) passes at the stage's nonce with its scalar. A stage that fails any of it is
/// refused, not searched from.
fn check_stage(
    lock: &LegacyLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    next_k: u64,
    st: &Stage,
) -> Result<(), QsbError> {
    let bad = || {
        Err(QsbError::Checkpoint(
            "the stage is not one this search stops at".into(),
        ))
    };
    let p = lock.public();
    let ch = &st.choice;
    if !(1..4).contains(&st.i) || st.k.checked_add(1) != Some(next_k) {
        return bad();
    }
    // Repetitions st.i and later: untouched.
    let later_empty = ch.pick.iter().skip(st.i).all(|j| *j == 0)
        && ch.subs.iter().skip(st.i - 1).all(Vec::is_empty);
    // Repetitions 1 .. st.i - 1: t entries each, sorted, in 1..=K, distinct across repetitions.
    let mut entries = std::collections::HashSet::new();
    let subs_ok = ch
        .subs
        .iter()
        .zip(p.layout.t)
        .take(st.i - 1)
        .all(|(sub, t)| {
            sub.len() == t
                && sub.windows(2).all(|w| matches!(w, [a, b] if a < b))
                && sub
                    .iter()
                    .all(|e| (1..=p.layout.k).contains(e) && entries.insert(*e))
        });
    let picks_ok = ch
        .pick
        .iter()
        .zip(p.layout.n)
        .take(st.i)
        .all(|(j, n)| *j < n);
    if !(later_empty && subs_ok && picks_ok) {
        return bad();
    }
    let tx = tpl.tx(&seed.nonce(st.k));
    if crate::reference::legacy_nonce_hit(lock, &tx)? != ch.pick.first().copied() {
        return bad();
    }
    for (r, (j, d)) in ch
        .pick
        .iter()
        .zip(p.layout.d)
        .enumerate()
        .take(st.i)
        .skip(1)
    {
        let (z1, z0) = p.digests(&tx, r, ch)?;
        let (a, l) = bounds(d)?;
        let Some(id) = predicate::lookup(&lock.table(r), &predicate::distance(&z0, &z1), &a, &l)
        else {
            return bad();
        };
        let (jj, e) = id_parts(id);
        if jj != *j || !lock.items_at(r, jj, e, &z0, &z1)? {
            return bad();
        }
    }
    Ok(())
}

/// The legacy search from a checkpoint (or from nonce 0), on the CPU.
pub fn legacy(
    lock: &LegacyLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    resume: Option<&Checkpoint>,
    control: &Control,
    opts: &Options,
) -> Result<Outcome<LegacyFound>, QsbError> {
    opts.check()?;
    legacy_on(
        &Cpu(*opts),
        lock,
        tpl,
        seed,
        resume,
        control,
        opts.max_nonces,
    )
}

/// The legacy search from a checkpoint (or from nonce 0), on `engine`, trying nonces `0 .. max_nonces`.
pub fn legacy_on(
    engine: &dyn Engine,
    lock: &LegacyLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    resume: Option<&Checkpoint>,
    control: &Control,
    max_nonces: u64,
) -> Result<Outcome<LegacyFound>, QsbError> {
    let (nonce_batch, subset_batch) = check_engine(engine, max_nonces)?;
    let job = job::legacy_nonce_job(lock, tpl, seed)?;
    let id = job.id();
    let (mut k, mut stage, done0) = match resume {
        Some(c) if c.job == id && c.mode == SpendMode::Fresh => {
            if let Some(st) = &c.stage {
                check_stage(lock, tpl, seed, c.next_k, st)?;
            }
            (c.next_k, c.stage.clone(), c.done)
        }
        Some(_) => {
            return Err(QsbError::Checkpoint(
                "the checkpoint is another search's".into(),
            ))
        }
        None => (0, None, 0),
    };
    let base = control.done();
    let mut subset_tries = [0u64; 3];
    let ckp = |k: u64, stage: Option<Stage>| Checkpoint {
        job: id,
        mode: SpendMode::Fresh,
        width: None,
        next_k: k,
        stage,
        done: done0 + control.done() - base,
    };
    loop {
        if let Some(st) = stage.take() {
            let at = st.k;
            // A stage stored under a larger cap, its nonce past this one: nothing past the cap is returned, and the
            // stage is kept, so a resume under a larger cap goes on from it.
            if at >= max_nonces {
                return Ok(Outcome::Exhausted(ckp(at.saturating_add(1), Some(st))));
            }
            let tx = tpl.tx(&seed.nonce(at));
            match subsets(
                engine,
                subset_batch,
                lock,
                &tx,
                st,
                control,
                &mut subset_tries,
            )? {
                Subsets::Found(choice) => {
                    return Ok(Outcome::Found(LegacyFound {
                        k: at,
                        tx,
                        choice,
                        subset_tries,
                    }))
                }
                Subsets::Cancelled(st) => {
                    return Ok(Outcome::Cancelled(ckp(at.saturating_add(1), Some(st))))
                }
                Subsets::Exhausted => k = at.saturating_add(1),
            }
        }
        // The nonce: the next batch, its candidates in order; the first that passes goes to its subsets.
        if control.is_cancelled() {
            return Ok(Outcome::Cancelled(ckp(k, None)));
        }
        if k >= max_nonces {
            return Ok(Outcome::Exhausted(ckp(k, None)));
        }
        let end = k.saturating_add(nonce_batch).min(max_nonces);
        let scanned = engine.scan(&job, k, end, control)?;
        let after = scanned.resume(k, end);
        let reached = after.unwrap_or_else(|r| r);
        let mut next = reached;
        let mut passed = false;
        for hit in scanned.hits {
            if hit.index < k || hit.index >= reached {
                continue;
            }
            let tx = tpl.tx(&seed.nonce(hit.index));
            if let Some(j0) = crate::reference::legacy_nonce_hit(lock, &tx)? {
                let mut choice = LegacyChoice::default();
                choice.pick[0] = j0;
                stage = Some(Stage {
                    k: hit.index,
                    i: 1,
                    choice,
                    next_rank: 0,
                });
                next = hit.index.saturating_add(1);
                passed = true;
                break;
            }
        }
        if !passed {
            if let Err(at) = after {
                return Ok(Outcome::Cancelled(ckp(at, None)));
            }
        }
        k = next;
    }
}
