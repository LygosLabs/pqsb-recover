//! The CPU and the GPU on one job at once. Apple GPUs have no SHA-256 instructions, so on a Mac or a phone the GPU
//! is only somewhat faster than the CPU's SHA-2 instructions; running both nearly adds their rates.
//!
//! One scan of `[from, to)` is a pool of indices handed out lowest first:
//!
//! - the GPU takes a claim of about sixteen of its dispatches and runs it through the registered backend;
//! - each CPU worker takes chunks of a few thousand tries (as [`crate::search::scan`] does);
//! - a worker that finds nothing left to take steals the top half of what remains of the GPU's claim; the GPU stops at
//!   the new end between dispatches, and what it gives back (the rest of a claim, a dispatch whose hits overflowed)
//!   goes back into the pool, overflowed dispatches to the CPU only.
//!
//! First hit: once any scanner finds a candidate at `h`, nothing at or past `h + 1` is handed out, the GPU stops once
//! its dispatches reach it, and the scan ends when everything below `h + 1` is scanned. So a candidate one scanner finds
//! early waits for the lower indices the other is still on, and the scan returns every candidate below `h + 1`, `h`
//! included: the search checks them lowest first, as for any engine, and gets the lowest index that passes. If none
//! passes it scans on from `h + 1` ([`Scanned`]).
//!
//! Cancel, pause and checkpoint are shared: a cancel stops both sides; a backend that stops on its own (the app went to
//! the background, a critical thermal state) stops the CPU too, and the scan ends with the scanned prefix, from which
//! the search checkpoints. The CPU side runs one thread fewer than the machine has, so the UI keeps a core.
//!
//! A GPU that does not pay for that core: once warm, a GPU slower than one CPU worker is dropped for as long as this
//! engine lives (the wallet makes one per slice) and its thread scans on the CPU instead, as it also does when the
//! backend gives up.
//!
//! Heat: the CPU workers read the thermal state the app reports ([`ffi::thermal`]). At serious each worker rests as
//! long as its last chunk took (half duty, as the GPU does); at critical they stop as on a pause.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::{ffi, kernel_of, table, Gpu, Pass};
use crate::job::{Body, Hit, Job, HIT_LEN};
use crate::search::{set_worker_qos, Control, Cpu, Engine, Options, Scanned};
use crate::QsbError;
use zeroize::Zeroizing;

/// Dispatches in one GPU claim. Large enough to amortize scan buffer setup and avoid frequent GPU queue drains;
/// `Watch::stop` and work stealing still stop the GPU at the next dispatch boundary on a hit, steal, or cancel.
const CLAIM_DISPATCHES: u64 = 16;
/// The backend's first dispatch sizes (`LQSBMetal.m`), until a scan has seen the real ones.
const FIRST_DISPATCH: [u64; 2] = [1 << 18, 1 << 16];
/// GPU time before its rate counts: a backend starts with small dispatches and grows them.
const WARM_UP: Duration = Duration::from_secs(1);
/// GPU time the rate is then measured over.
const MEASURED: Duration = Duration::from_secs(1);

/// A half-open range of indices.
type Range = (u64, u64);

/// The CPU and the registered GPU on disjoint parts of each scan, with work stealing and the first-hit rule.
pub struct Combined {
    gpu: Gpu,
    cpu: Options,
    nonce_batch: u64,
    subset_batch: u64,
    first_hit: bool,
    /// The GPU's dispatch size last seen, nonce jobs then subset jobs.
    dispatch: [AtomicU64; 2],
    /// The GPU's rate, nonce jobs then subset jobs.
    pace: [Mutex<Pace>; 2],
    gpu_tries: AtomicU64,
    cpu_tries: AtomicU64,
    /// The thermal state the CPU workers follow: the app's ([`ffi::THERMAL`]) unless a test gives its own.
    thermal: &'static AtomicU8,
    /// Nanoseconds the CPU workers rested for the heat.
    rested: AtomicU64,
}

impl std::fmt::Debug for Combined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Combined")
            .field("cpu_threads", &self.cpu.threads)
            .field("nonce_batch", &self.nonce_batch)
            .field("subset_batch", &self.subset_batch)
            .field("first_hit", &self.first_hit)
            .finish_non_exhaustive()
    }
}

impl Combined {
    /// Both engines over the backend registered now, if one is. `opts` is the machine's CPU: the CPU side runs
    /// `opts.threads - 1` workers (at least one), leaving a core for the UI and the GPU's host thread.
    pub fn registered(opts: Options) -> Option<Self> {
        Some(Self::over(ffi::registered()?, opts))
    }

    pub(super) fn over(backend: ffi::Backend, opts: Options) -> Self {
        let cpu = Options {
            threads: opts.threads.saturating_sub(1).max(1),
            ..opts
        };
        Self {
            gpu: Gpu::over(backend, cpu),
            cpu,
            nonce_batch: 1 << 30,
            subset_batch: 1 << 26,
            first_hit: true,
            dispatch: [AtomicU64::new(0), AtomicU64::new(0)],
            pace: [Mutex::default(), Mutex::default()],
            gpu_tries: AtomicU64::new(0),
            cpu_tries: AtomicU64::new(0),
            thermal: &ffi::THERMAL,
            rested: AtomicU64::new(0),
        }
    }

    /// Follow this thermal state instead of the app's (tests).
    #[cfg(test)]
    pub(super) fn with_thermal(mut self, state: &'static AtomicU8) -> Self {
        self.thermal = state;
        self
    }

    /// Time the CPU workers rested for the heat, over every scan so far.
    pub fn rested(&self) -> Duration {
        Duration::from_nanos(self.rested.load(Ordering::Relaxed))
    }

    /// Batch sizes (nonces, subsets). With the first-hit rule a batch rarely runs to its end, so they can be large.
    pub fn with_batches(mut self, nonces: u64, subsets: u64) -> Self {
        self.nonce_batch = nonces.max(1);
        self.subset_batch = subsets.max(1);
        self
    }

    /// Whether a scan ends at its first candidate once everything below it is scanned (on by default). Off, a scan
    /// always covers its whole range; benchmarks compare the two.
    pub fn with_first_hit(mut self, on: bool) -> Self {
        self.first_hit = on;
        self
    }

    /// The CPU workers (tests and benchmarks).
    pub fn with_cpu_threads(mut self, threads: usize) -> Self {
        self.cpu.threads = threads.max(1);
        self.gpu.cpu.0.threads = self.cpu.threads;
        self
    }

    /// The hit records one call to the backend may return (tests set it small to reach the overflow path).
    pub fn with_hits_cap(mut self, cap: usize) -> Self {
        self.gpu = self.gpu.with_hits_cap(cap);
        self
    }

    /// Hit records the backend returned that Rust did not confirm and dropped. Anything but zero is a kernel bug.
    pub fn refused(&self) -> u64 {
        self.gpu.refused()
    }

    /// Tries scanned so far on the GPU and on the CPU (a range both scanned, after a steal, counts twice).
    pub fn split(&self) -> (u64, u64) {
        (
            self.gpu_tries.load(Ordering::Relaxed),
            self.cpu_tries.load(Ordering::Relaxed),
        )
    }

    fn slot(job: &Job) -> usize {
        usize::from(matches!(job.body, Body::LegacySubset(_)))
    }
}

/// The GPU's claim in progress.
#[derive(Debug, Clone, Copy)]
struct Claim {
    /// Where the GPU stops: the claim's end, lowered by steals.
    end: u64,
    /// The first index not yet reported done.
    cursor: u64,
    /// The last completed dispatch's size, about what is in flight past `cursor`; 0 before the first completes.
    inflight: u64,
    /// The dispatch size expected before one completes.
    expect: u64,
}

#[derive(Debug, Default)]
struct State {
    /// The first index never handed out.
    next: u64,
    to: u64,
    /// Nothing at or past it is handed out: the lowest candidate + 1 (with the first-hit rule), else `to`.
    limit: u64,
    /// Overflowed GPU dispatches: the CPU's alone.
    cpu_only: Vec<Range>,
    /// Ranges handed back: stolen from the GPU's claim, or what a GPU call left.
    free: Vec<Range>,
    gpu: Option<Claim>,
    /// The GPU thread still runs, so it may hand work back.
    gpu_live: bool,
    done: Vec<Range>,
    hits: Vec<Hit>,
    /// A cancel or the backend's pause: everyone stops.
    halt: bool,
}

impl State {
    fn bound(&self) -> u64 {
        self.limit.min(self.to)
    }

    /// The lowest range of `list` that starts below `bound`, at most `n` long; the rest stays in the list.
    fn take(list: &mut Vec<Range>, bound: u64, n: u64) -> Option<Range> {
        let (i, &(a, b)) = list
            .iter()
            .enumerate()
            .filter(|(_, r)| r.0 < bound && r.0 < r.1)
            .min_by_key(|(_, r)| r.0)?;
        let end = b.min(a.saturating_add(n)).min(bound);
        if end < b {
            if let Some(r) = list.get_mut(i) {
                r.0 = end;
            }
        } else {
            list.swap_remove(i);
        }
        Some((a, end))
    }

    fn fresh(&mut self, n: u64) -> Option<Range> {
        let bound = self.bound();
        if self.next >= bound {
            return None;
        }
        let a = self.next;
        let b = a.saturating_add(n).min(bound);
        self.next = b;
        Some((a, b))
    }

    /// Hand the top half of what remains of the GPU's claim to the pool, past what it has in flight.
    fn steal(&mut self, n: u64) -> bool {
        let bound = self.bound();
        let Some(g) = self.gpu.as_mut() else {
            return false;
        };
        let ahead = if g.inflight > 0 { g.inflight } else { g.expect };
        let lo = g.cursor.saturating_add(ahead.saturating_mul(2)).min(g.end);
        let hi = g.end.min(bound);
        if hi <= lo || hi - lo < n.saturating_mul(4) {
            return false;
        }
        let mid = lo + (hi - lo) / 2;
        self.free.push((mid, g.end));
        g.end = mid;
        true
    }

    fn found(&mut self, hits: &[Hit], first_hit: bool) {
        if first_hit {
            if let Some(h) = hits.iter().map(|h| h.index).min() {
                self.limit = self.limit.min(h.saturating_add(1));
            }
        }
        self.hits.extend_from_slice(hits);
    }

    /// The scanned prefix from `from`.
    fn prefix(&mut self, from: u64) -> u64 {
        self.done.sort_unstable();
        let mut p = from;
        for &(a, b) in &self.done {
            if a > p {
                break;
            }
            p = p.max(b);
        }
        p
    }
}

/// The scan's shared state.
struct Pool {
    state: Mutex<State>,
    moved: Condvar,
    first_hit: bool,
    /// The CPU workers' tries and the nanoseconds they took, rests excluded: together, one worker's rate.
    cpu_tries: AtomicU64,
    cpu_ns: AtomicU64,
}

impl Pool {
    /// Whether a GPU that made `tries` in `took` is slower than one CPU worker.
    fn outpaces(&self, tries: u64, took: Duration) -> bool {
        let cpu = u128::from(self.cpu_tries.load(Ordering::Relaxed)) * took.as_nanos();
        cpu > u128::from(tries) * u128::from(self.cpu_ns.load(Ordering::Relaxed))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next chunk for a CPU worker; `None` when there is nothing left to take and the GPU can give nothing back.
    fn claim_cpu(&self, n: u64, control: &Control) -> Option<Range> {
        let mut st = self.lock();
        loop {
            if st.halt || control.is_cancelled() {
                return None;
            }
            let bound = st.bound();
            if let Some(r) = State::take(&mut st.cpu_only, bound, n)
                .or_else(|| State::take(&mut st.free, bound, n))
                .or_else(|| st.fresh(n))
            {
                return Some(r);
            }
            if st.steal(n) {
                continue;
            }
            if !st.gpu_live {
                return None;
            }
            // The GPU may still hand work back (a stop, an overflow, a failure); look again soon either way, so a
            // cancel is seen.
            st = self
                .moved
                .wait_timeout(st, Duration::from_millis(1))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn finish_cpu(&self, range: Range, hits: &[Hit]) {
        let mut st = self.lock();
        st.done.push(range);
        st.found(hits, self.first_hit);
    }

    /// The next claim for the GPU, `dispatch` its dispatch size.
    fn claim_gpu(&self, dispatch: u64, control: &Control) -> Option<Range> {
        let mut st = self.lock();
        if st.halt || control.is_cancelled() {
            return None;
        }
        let n = dispatch.saturating_mul(CLAIM_DISPATCHES);
        let bound = st.bound();
        let r = State::take(&mut st.free, bound, n).or_else(|| st.fresh(n))?;
        st.gpu = Some(Claim {
            end: r.1,
            cursor: r.0,
            inflight: 0,
            expect: dispatch,
        });
        Some(r)
    }

    /// What one GPU call gave; `false` when the GPU is out for the rest of the scan.
    fn finish_gpu(&self, from: u64, pass: &Pass, asked: bool, control: &Control) -> bool {
        let mut st = self.lock();
        let end = st.gpu.take().map_or(pass.next, |g| g.end);
        st.done.push((from, pass.next));
        st.found(&pass.hits, self.first_hit);
        let mut live = true;
        // The rest of the claim, from here to `end`, goes back to the pool (unless everyone halts).
        let mut rest = pass.next;
        match pass.status {
            ffi::STATUS_DONE | ffi::STATUS_STOPPED if asked || control.is_cancelled() => {}
            ffi::STATUS_DONE if pass.next >= end => {}
            ffi::STATUS_STOPPED => st.halt = true,
            ffi::STATUS_OVERFLOW if pass.cpu_to > pass.next => {
                st.cpu_only.push((pass.next, pass.cpu_to));
                rest = pass.cpu_to;
            }
            // Unavailable, or an answer that does not add up (an overflow with no range for the CPU among them): the
            // rest of this claim, and of the scan, to the CPU.
            _ => live = false,
        }
        if !st.halt && rest < end {
            st.free.push((rest, end));
        }
        self.moved.notify_all();
        live
    }

    /// Everyone stops, as on a pause (a critical thermal state on the CPU side).
    fn halt(&self) {
        let mut st = self.lock();
        st.halt = true;
        self.moved.notify_all();
    }

    fn gpu_out(&self) {
        let mut st = self.lock();
        st.gpu = None;
        st.gpu_live = false;
        self.moved.notify_all();
    }
}

/// Marks the GPU out when its thread ends, even by a panic, so no CPU worker waits for it forever.
struct GpuOut<'a>(&'a Pool);

impl Drop for GpuOut<'_> {
    fn drop(&mut self) {
        self.0.gpu_out();
    }
}

/// The GPU's rate, from one completed dispatch to the next.
#[derive(Debug, Default)]
struct Pace {
    /// The last dispatch's end, or the claim's start.
    since: Option<Instant>,
    warm: Duration,
    tries: u64,
    took: Duration,
    /// Slower than one CPU worker.
    slow: bool,
}

/// The backend's `stop` and `progress` during one claim.
struct Watch<'a> {
    pool: &'a Pool,
    /// The original end supplied to the backend, before work stealing or a CPU hit.
    to: u64,
    control: &'a Control,
    /// This side asked the backend to stop (the claim's end or a hit reached), as opposed to its own pause.
    asked: AtomicBool,
    /// A completed dispatch produced at least one candidate while in first-hit mode: stop submitting and return the
    /// completed prefix for CPU verification.
    hit: AtomicBool,
    /// The largest dispatch seen.
    dispatch: AtomicU64,
    thermal: &'static AtomicU8,
    pace: &'a Mutex<Pace>,
}

impl Pace {
    fn of(pace: &Mutex<Self>) -> MutexGuard<'_, Self> {
        pace.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Watch<'_> {
    /// Count a dispatch of `tries` towards the GPU's rate.
    fn clock(&self, tries: u64) {
        let mut p = Pace::of(self.pace);
        let now = Instant::now();
        let took = p.since.replace(now).map_or(Duration::ZERO, |t| now - t);
        // Heat cuts the GPU's budget, so its rate says nothing about the phone then.
        if self.thermal.load(Ordering::Relaxed) >= SERIOUS {
            return;
        }
        if p.warm < WARM_UP {
            p.warm += took;
            return;
        }
        p.tries += tries;
        p.took += took;
        if p.took >= MEASURED {
            p.slow = self.pool.outpaces(p.tries, p.took);
            (p.tries, p.took) = (0, Duration::ZERO);
        }
    }
}

impl ffi::Watch for Watch<'_> {
    fn stop(&self) -> bool {
        if self.control.is_cancelled() {
            return true;
        }
        if self.hit.load(Ordering::Relaxed) || Pace::of(self.pace).slow {
            self.asked.store(true, Ordering::Relaxed);
            return true;
        }
        let st = self.pool.lock();
        if st.halt {
            return true;
        }
        let Some(g) = st.gpu else {
            return true;
        };
        // The backend already stops at the end of its request. Only anticipate a queued
        // dispatch when the pool shortens the claim. Otherwise a single-flight backend
        // like Vulkan would return its last dispatch and have to claim it again.
        let end = g.end.min(st.limit);
        if end < self.to && g.cursor.saturating_add(g.inflight) >= end {
            self.asked.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    fn progress(&self, tries: u64, hits: u64) {
        self.control.add_done(tries);
        self.dispatch.fetch_max(tries, Ordering::Relaxed);
        self.clock(tries);
        if self.pool.first_hit && hits > 0 {
            self.hit.store(true, Ordering::Relaxed);
        }
        if let Some(g) = self.pool.lock().gpu.as_mut() {
            g.cursor = g.cursor.saturating_add(tries);
            g.inflight = tries;
        }
    }
}

impl Combined {
    /// Run the GPU's side of a scan. `false` when the GPU is out while work may remain (the backend gave up, or is
    /// too slow to be worth the core its thread takes).
    fn drive_gpu(
        &self,
        job: &Job,
        bytes: &[u8],
        table: &[u8],
        pool: &Pool,
        control: &Control,
    ) -> bool {
        let _out = GpuOut(pool);
        let slot = Self::slot(job);
        let [nonce, subset] = &self.pace;
        let pace = if slot == 0 { nonce } else { subset };
        if Pace::of(pace).slow {
            return false;
        }
        let first = FIRST_DISPATCH.get(slot).copied().unwrap_or(1 << 16);
        let mut dispatch = match self.dispatch.get(slot).map(|d| d.load(Ordering::Relaxed)) {
            Some(d) if d > 0 => d,
            _ => first,
        };
        let mut buf = Zeroizing::new(vec![0u8; HIT_LEN * self.gpu.hits_cap]);
        while let Some((a, b)) = pool.claim_gpu(dispatch, control) {
            Pace::of(pace).since = Some(Instant::now());
            let watch = Watch {
                pool,
                to: b,
                control,
                asked: AtomicBool::new(false),
                hit: AtomicBool::new(false),
                thermal: self.thermal,
                pace,
                dispatch: AtomicU64::new(0),
            };
            let pass = self.gpu.pass(job, bytes, table, a, b, &mut buf, &watch);
            self.gpu.refused.fetch_add(pass.refused, Ordering::Relaxed);
            self.gpu_tries
                .fetch_add(pass.next.saturating_sub(a), Ordering::Relaxed);
            let seen = watch.dispatch.load(Ordering::Relaxed);
            if seen > 0 {
                dispatch = seen;
                if let Some(d) = self.dispatch.get(slot) {
                    d.store(seen, Ordering::Relaxed);
                }
            }
            if !pool.finish_gpu(a, &pass, watch.asked.load(Ordering::Relaxed), control) {
                return false;
            }
            if Pace::of(pace).slow {
                return false;
            }
        }
        true
    }
}

/// Thermal states (`NSProcessInfoThermalState`).
const SERIOUS: u8 = 2;
const CRITICAL: u8 = 3;

impl Combined {
    fn cpu_worker(
        &self,
        job: &Job,
        plan: &crate::fast::Plan,
        pool: &Pool,
        control: &Control,
        chunk: u64,
    ) -> u64 {
        let mut tries = 0u64;
        let mut out = Vec::new();
        set_worker_qos();
        loop {
            if self.thermal.load(Ordering::Relaxed) >= CRITICAL {
                pool.halt();
                break;
            }
            let Some((a, b)) = pool.claim_cpu(chunk, control) else {
                break;
            };
            let started = Instant::now();
            out.clear();
            plan.run(job, a, b, &mut out);
            control.add_done(b - a);
            tries += b - a;
            let took = started.elapsed();
            pool.cpu_tries.fetch_add(b - a, Ordering::Relaxed);
            pool.cpu_ns.fetch_add(
                u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            pool.finish_cpu((a, b), &out);
            if self.thermal.load(Ordering::Relaxed) == SERIOUS {
                // Half duty: rest as long as the chunk took (a few milliseconds).
                std::thread::sleep(took);
                let ns = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
                self.rested.fetch_add(ns, Ordering::Relaxed);
            }
        }
        tries
    }
}

impl Engine for Combined {
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError> {
        let to = to.min(job.space()).max(from);
        if from == to {
            return Ok(Scanned {
                hits: Vec::new(),
                next: to,
                stopped: false,
            });
        }
        let cpu = Cpu(self.cpu);
        let (Ok(table), Some(_)) = (table(job), kernel_of(job)) else {
            return cpu.scan(job, from, to, control);
        };
        let bytes = job.to_bytes();
        let plan = crate::fast::Plan::new(job);
        let chunk: u64 = match job.body {
            Body::LegacySubset(_) => 1 << 11,
            _ => 1 << 12,
        };
        let pool = Pool {
            state: Mutex::new(State {
                next: from,
                to,
                limit: to,
                gpu_live: true,
                ..State::default()
            }),
            moved: Condvar::new(),
            first_hit: self.first_hit,
            cpu_tries: AtomicU64::new(0),
            cpu_ns: AtomicU64::new(0),
        };
        let joined: Vec<std::thread::Result<u64>> = std::thread::scope(|s| {
            let gpu = s.spawn(|| {
                if self.drive_gpu(job, &bytes, &table, &pool, control) {
                    0
                } else {
                    self.cpu_worker(job, &plan, &pool, control, chunk)
                }
            });
            let mut handles = vec![gpu];
            for _ in 0..self.cpu.threads {
                handles.push(s.spawn(|| self.cpu_worker(job, &plan, &pool, control, chunk)));
            }
            handles
                .into_iter()
                .map(std::thread::ScopedJoinHandle::join)
                .collect()
        });
        for r in joined {
            let tries = r.map_err(|_| {
                QsbError::Search("a search thread panicked; its range was not searched".into())
            })?;
            self.cpu_tries.fetch_add(tries, Ordering::Relaxed);
        }
        let mut st = pool.lock();
        let prefix = st.prefix(from).min(to);
        let halted = st.halt || control.is_cancelled();
        // Without a stop, everything below the limit was scanned; anything else is treated as a stop, so the search
        // checkpoints rather than skips.
        let next = if halted {
            prefix
        } else {
            prefix.min(st.bound())
        };
        let stopped = next < to && (halted || next != st.limit);
        let mut hits: Vec<Hit> = st.hits.drain(..).filter(|h| h.index < next).collect();
        hits.sort_unstable();
        hits.dedup();
        Ok(Scanned {
            hits,
            next,
            stopped,
        })
    }

    fn batches(&self) -> (u64, u64) {
        (self.nonce_batch, self.subset_batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(claim: Claim) -> Pool {
        Pool {
            state: Mutex::new(State {
                next: claim.end,
                to: 1000,
                limit: 1000,
                gpu: Some(claim),
                gpu_live: true,
                ..State::default()
            }),
            moved: Condvar::new(),
            first_hit: true,
            cpu_tries: AtomicU64::new(0),
            cpu_ns: AtomicU64::new(0),
        }
    }

    /// Whatever the GPU did not scan of its claim goes back to the pool, also when its answer was an overflow with no
    /// range for the CPU (`cpu_to <= next`): no index is dropped.
    #[test]
    fn every_answer_hands_back_what_it_did_not_scan() {
        let claim = Claim {
            end: 400,
            cursor: 100,
            inflight: 0,
            expect: 50,
        };
        let c = Control::new();
        for (status, next, cpu_to, want_live, want_free, want_cpu) in [
            (
                ffi::STATUS_OVERFLOW,
                150,
                150,
                false,
                vec![(150, 400)],
                vec![],
            ),
            (
                ffi::STATUS_OVERFLOW,
                150,
                120,
                false,
                vec![(150, 400)],
                vec![],
            ),
            (
                ffi::STATUS_OVERFLOW,
                150,
                200,
                true,
                vec![(200, 400)],
                vec![(150, 200)],
            ),
            (
                ffi::STATUS_OVERFLOW,
                150,
                400,
                true,
                vec![],
                vec![(150, 400)],
            ),
            (
                ffi::STATUS_UNAVAILABLE,
                150,
                0,
                false,
                vec![(150, 400)],
                vec![],
            ),
            (ffi::STATUS_DONE, 400, 0, true, vec![], vec![]),
            (7, 100, 0, false, vec![(100, 400)], vec![]),
        ] {
            let p = pool(claim);
            let pass = Pass {
                status,
                next,
                cpu_to,
                ..Pass::default()
            };
            let live = p.finish_gpu(100, &pass, false, &c);
            let st = p.lock();
            assert_eq!(
                live, want_live,
                "status {status} next {next} cpu_to {cpu_to}"
            );
            assert_eq!(
                st.free, want_free,
                "status {status} next {next} cpu_to {cpu_to}"
            );
            assert_eq!(
                st.cpu_only, want_cpu,
                "status {status} next {next} cpu_to {cpu_to}"
            );
            assert_eq!(st.done, vec![(100, next)]);
        }
    }
}
