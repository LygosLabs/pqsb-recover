//! [`Combined`] (the CPU and a GPU at once) against the CPU engine and the reference search, over fake backends
//! through the real C ABI: slow ones the CPU steals from, ones that overflow, give up or pause, and cancels.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use super::*;
use crate::reference;
use crate::spend::SpendMode;

/// A fake GPU for the combined engine: dispatches of `dispatch` tries, each taking `delay_us`, with the definition
/// of a try. It pauses on its own (STOPPED without being asked) each time `pause_every` more tries are done across
/// calls, and gives up (UNAVAILABLE) once `give_up_at` tries are done across calls.
struct Slow {
    dispatch: u64,
    dispatch_cap: usize,
    delay_us: u64,
    pause_every: Option<u64>,
    give_up_at: Option<u64>,
    done: AtomicU64,
    pauses: AtomicU64,
    submissions: AtomicU64,
    hits_reported: AtomicU64,
}

impl Slow {
    const fn new(dispatch: u64, delay_us: u64) -> Self {
        Self {
            dispatch,
            dispatch_cap: 1 << 20,
            delay_us,
            pause_every: None,
            give_up_at: None,
            done: AtomicU64::new(0),
            pauses: AtomicU64::new(0),
            submissions: AtomicU64::new(0),
            hits_reported: AtomicU64::new(0),
        }
    }
}

unsafe extern "C" fn slow_scan(
    ctx: *mut c_void,
    req: *const LqsbScanRequest,
    out: *mut LqsbScanResult,
) -> u32 {
    let (fake, req, out) = unsafe { (&*ctx.cast::<Slow>(), &*req, &mut *out) };
    let bytes = unsafe { std::slice::from_raw_parts(req.job, req.job_len) };
    let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, req.hits_cap * HIT_LEN) };
    let job = Job::from_bytes(bytes).unwrap();
    let codec = job.hits(req.from..req.to).unwrap();
    let mut n = 0usize;
    let mut at = req.from;
    let mut answer = |status: u32, next: u64, cpu_to: u64, n: usize| {
        *out = LqsbScanResult {
            status,
            n_hits: n as u64,
            next,
            cpu_to,
            ..LqsbScanResult::default()
        };
        status
    };
    while at < req.to {
        if unsafe { (req.stop.unwrap())(req.control) } != 0 {
            return answer(STATUS_STOPPED, at, 0, n);
        }
        let total = fake.done.load(Ordering::Relaxed);
        if fake.give_up_at.is_some_and(|g| total >= g) {
            return answer(STATUS_UNAVAILABLE, at, 0, n);
        }
        let end = (at + fake.dispatch).min(req.to);
        if let Some(p) = fake.pause_every {
            let before = fake.done.fetch_add(end - at, Ordering::Relaxed);
            if before / p != (before + (end - at)) / p {
                // Paused before this dispatch ran: its tries are not done.
                fake.done.fetch_sub(end - at, Ordering::Relaxed);
                fake.done.fetch_add(p - before % p, Ordering::Relaxed);
                fake.pauses.fetch_add(1, Ordering::Relaxed);
                return answer(STATUS_STOPPED, at, 0, n);
            }
        } else {
            fake.done.fetch_add(end - at, Ordering::Relaxed);
        }
        fake.submissions.fetch_add(1, Ordering::Relaxed);
        if fake.delay_us > 0 {
            std::thread::sleep(Duration::from_micros(fake.delay_us));
        }
        let found: Vec<Hit> = (at..end).filter_map(|k| job.try_index(k)).collect();
        let found_len = found.len() as u64;
        if found.len() > fake.dispatch_cap || n + found.len() > req.hits_cap {
            return answer(STATUS_OVERFLOW, at, end, n);
        }
        for h in found {
            hits[n * HIT_LEN..(n + 1) * HIT_LEN].copy_from_slice(&codec.encode(h));
            n += 1;
        }
        fake.hits_reported.fetch_add(found_len, Ordering::Relaxed);
        unsafe { (req.progress.unwrap())(req.control, end - at, found_len) };
        at = end;
    }
    answer(STATUS_DONE, req.to, 0, n)
}

fn slow(f: &'static Slow) -> Backend {
    let c = LqsbGpuBackend {
        ctx: std::ptr::from_ref(f).cast_mut().cast(),
        table_version: TABLE_VERSION,
        abi_version: HOST_ABI_VERSION,
        scan: Some(slow_scan),
        release: None,
    };
    unsafe { Backend::from_c(&c).unwrap() }
}

/// Four CPU workers beside the GPU.
fn combined(f: &'static Slow) -> Combined {
    Combined::over(
        slow(f),
        Options {
            threads: 5,
            ..opts()
        },
    )
}

/// A GPU slower than one CPU worker is dropped once warm, for this scan and the engine's later ones.
#[test]
fn a_gpu_slower_than_a_cpu_worker_is_dropped() {
    static CRAWL: Slow = Slow::new(16, 20_000);
    let e = combined(&CRAWL).with_first_hit(false);
    let (_, j) = jobs().remove(4);
    let control = Control::new();
    let submitted = || CRAWL.submissions.load(Ordering::Relaxed);
    std::thread::scope(|s| {
        s.spawn(|| e.scan(&j, 0, u64::MAX, &control).unwrap());
        std::thread::sleep(Duration::from_millis(500));
        assert!(submitted() > 0);
        std::thread::sleep(Duration::from_secs(3));
        let before = submitted();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(submitted(), before);
        control.cancel();
    });
    let before = submitted();
    let got = e.scan(&j, 0, 20_000, &Control::new()).unwrap();
    assert_eq!(got.hits, cpu_hits(&j, 0, 20_000));
    assert_eq!(submitted(), before);
}

/// Jobs with candidates everywhere (every window open), often (test lengths) and rarely (real lengths).
fn jobs() -> Vec<(&'static str, Job)> {
    let seed = SearchSeed::saved([0x3c; 32]);
    let pins = job::pins_nonce_job(&pins_lock(false), &template(Family::Pins), &seed).unwrap();
    let legacy =
        job::legacy_nonce_job(&legacy_lock(false), &template(Family::Legacy), &seed).unwrap();
    let real = job::legacy_nonce_job(&legacy_lock(true), &template(Family::Legacy), &seed).unwrap();
    let tx = template(Family::Legacy).tx(&[5; 32]);
    let (subset, _) = job::legacy_subset_job(&legacy_lock(false), &tx, 2, &[3, 9]).unwrap();
    // The dev spend modes' jobs (modes 4 and 5), last so the fixed indices above stay.
    let aligned = job::pins_nonce_job(
        &pins_lock(false),
        &mode_template(SpendMode::FreshAligned),
        &seed,
    )
    .unwrap();
    let epoch = job::pins_epoch_job(
        &pins_lock(false),
        &mode_template(SpendMode::TwoLevel),
        &seed,
        1,
    )
    .unwrap();
    vec![
        ("pins, open", wide(&pins)),
        ("pins", pins),
        ("legacy nonce, open", wide(&legacy)),
        ("legacy nonce", legacy),
        ("legacy nonce, real", real),
        ("subset, open", wide(&subset)),
        ("subset", subset),
        ("pins aligned, open", wide(&aligned)),
        ("pins aligned", aligned),
        ("pins epoch, open", wide(&epoch)),
        ("pins epoch", epoch),
    ]
}

fn cpu_hits(job: &Job, from: u64, to: u64) -> Vec<Hit> {
    Cpu(opts())
        .scan(job, from, to, &Control::new())
        .unwrap()
        .hits
}

#[test]
fn whole_ranges_give_every_candidate() {
    static FAST: Slow = Slow::new(256, 0);
    static SLOW: Slow = Slow::new(128, 300);
    for (f, cap) in [(&FAST, 1 << 16), (&SLOW, 1 << 16), (&FAST, 40)] {
        let e = combined(f).with_first_hit(false).with_hits_cap(cap);
        for (name, j) in jobs() {
            let end = j.space().min(20_000);
            for (from, to) in [(0, end), (777, end.min(5_000)), (end - 3, end)] {
                if from >= to {
                    continue;
                }
                let got = e.scan(&j, from, to, &Control::new()).unwrap();
                assert_eq!(got.next, to, "{name} [{from}, {to})");
                assert!(!got.stopped);
                assert_eq!(got.hits, cpu_hits(&j, from, to), "{name} [{from}, {to})");
            }
        }
        assert_eq!(e.refused(), 0);
    }
    // The slow GPU's claims were stolen from, and both sides scanned.
    let e = combined(&SLOW).with_first_hit(false);
    let (_, j) = jobs().remove(4);
    let got = e.scan(&j, 0, 200_000, &Control::new()).unwrap();
    assert_eq!(got.hits, cpu_hits(&j, 0, 200_000));
    let (gpu, cpu) = e.split();
    assert!(gpu > 0 && cpu > 0, "gpu {gpu}, cpu {cpu}");
}

#[test]
fn a_scan_ends_at_its_first_candidate_with_everything_below_it_scanned() {
    static FAST: Slow = Slow::new(256, 0);
    static SLOW: Slow = Slow::new(64, 200);
    for f in [&FAST, &SLOW] {
        let e = combined(f);
        for (name, j) in jobs() {
            let end = j.space().min(30_000);
            for from in [0, 1_234, end - 50] {
                if from >= end {
                    continue;
                }
                let all = cpu_hits(&j, from, end);
                let got = e.scan(&j, from, end, &Control::new()).unwrap();
                assert!(!got.stopped, "{name} from {from}");
                match all.first() {
                    None => {
                        assert_eq!(got.next, end);
                        assert!(got.hits.is_empty());
                    }
                    Some(h) => {
                        assert_eq!(got.next, h.index + 1, "{name} from {from}");
                        assert_eq!(got.hits, vec![*h], "{name} from {from}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_hit_the_gpu_finds_late_still_wins_over_the_cpus_later_one() {
    // The GPU is slow and takes the first claim; the CPU races ahead above it. The lowest candidate lies inside the
    // GPU's claim, so the CPU's earlier finds above it must wait and lose.
    static SLOW: Slow = Slow::new(512, 2_000);
    let e = combined(&SLOW);
    let (_, j) = jobs().remove(3);
    let all = cpu_hits(&j, 0, 1 << 20);
    assert!(all.len() > 20);
    for w in all.windows(2).take(20) {
        let got = e
            .scan(&j, w[0].index + 1, 1 << 20, &Control::new())
            .unwrap();
        assert_eq!((got.next, got.hits), (w[1].index + 1, vec![w[1]]));
    }
}

#[test]
fn searches_find_the_reference_spend() {
    static FAST: Slow = Slow::new(256, 0);
    static SLOW: Slow = Slow::new(64, 100);
    let cap = search::MAX_NONCES;
    for (f, batches) in [(&FAST, (1 << 28, 1 << 26)), (&SLOW, (1 << 10, 1 << 9))] {
        let e = combined(f).with_batches(batches.0, batches.1);
        for fill in 0..6u8 {
            let seed = SearchSeed::saved([fill.wrapping_mul(37); 32]);
            let lock = pins_lock(false);
            let tpl = template(Family::Pins);
            let want = reference::pins(&lock, &tpl, &seed, 0, 1 << 20)
                .unwrap()
                .unwrap();
            let Outcome::Found(got) =
                search::pins_on(&e, &lock, &tpl, &seed, None, &Control::new(), cap).unwrap()
            else {
                unreachable!()
            };
            assert_eq!((got.k, got.tx), (want.k, want.tx), "pins {fill}");
            let lock = legacy_lock(false);
            let tpl = template(Family::Legacy);
            let want = reference::legacy(&lock, &tpl, &seed, 0, 1 << 20)
                .unwrap()
                .unwrap();
            let Outcome::Found(got) =
                search::legacy_on(&e, &lock, &tpl, &seed, None, &Control::new(), cap).unwrap()
            else {
                unreachable!()
            };
            assert_eq!(
                (got.k, got.tx, got.choice),
                (want.k, want.tx, want.choice),
                "legacy {fill}"
            );
        }
        assert_eq!(e.refused(), 0);
    }
}

/// The dev spend modes through the combined engine with its first-hit stop, as the wallet runs them: a
/// `fresh-aligned` search from the start, and a `two-level` one resumed in epoch 0's last tries, which rolls into
/// epoch 1's salt and mask. Each finds the reference search's spend.
#[test]
fn dev_mode_searches_find_the_reference_spend_across_an_epoch() {
    static FAST: Slow = Slow::new(256, 0);
    static SLOW: Slow = Slow::new(64, 100);
    let cap = search::MAX_NONCES;
    let lock = pins_lock(false);
    let mut crossed = 0;
    for (f, batches) in [(&FAST, (1 << 28, 1 << 26)), (&SLOW, (1 << 10, 1 << 9))] {
        let e = combined(f).with_batches(batches.0, batches.1);
        for fill in 0..4u8 {
            let seed = SearchSeed::saved([fill.wrapping_mul(29).wrapping_add(1); 32]);
            let tpl = mode_template(SpendMode::FreshAligned);
            let want = reference::pins(&lock, &tpl, &seed, 0, 1 << 20)
                .unwrap()
                .unwrap();
            let Outcome::Found(got) =
                search::pins_on(&e, &lock, &tpl, &seed, None, &Control::new(), cap).unwrap()
            else {
                unreachable!()
            };
            assert_eq!((got.k, got.tx), (want.k, want.tx), "aligned {fill}");
            let tpl = mode_template(SpendMode::TwoLevel);
            let start = tpl.width().tries() - 3;
            let want = reference::pins(&lock, &tpl, &seed, start, 1 << 20)
                .unwrap()
                .unwrap();
            if want.k >= tpl.width().tries() {
                crossed += 1;
            }
            let resume = search::Checkpoint {
                job: job::pins_epoch_job(&lock, &tpl, &seed, 0).unwrap().id(),
                mode: SpendMode::TwoLevel,
                width: Some(tpl.width()),
                next_k: start,
                stage: None,
                done: 0,
            };
            let Outcome::Found(got) =
                search::pins_on(&e, &lock, &tpl, &seed, Some(&resume), &Control::new(), cap)
                    .unwrap()
            else {
                unreachable!()
            };
            assert_eq!((got.k, got.tx), (want.k, want.tx), "two-level {fill}");
        }
        assert_eq!(e.refused(), 0);
    }
    assert!(crossed > 0, "no fixture crossed the epoch's end");
}

#[test]
fn a_pausing_gpu_checkpoints_both_sides_and_resumes_to_the_same_spend() {
    static PAUSING: Slow = Slow {
        pause_every: Some(100),
        ..Slow::new(32, 50)
    };
    let e = combined(&PAUSING).with_batches(1 << 12, 1 << 11);
    let cap = search::MAX_NONCES;
    for fill in 0..3u8 {
        let seed = SearchSeed::saved([fill.wrapping_add(90); 32]);
        let lock = pins_lock(false);
        let tpl = template(Family::Pins);
        let want = reference::pins(&lock, &tpl, &seed, 0, 1 << 20)
            .unwrap()
            .unwrap();
        let mut ckp = None;
        let got = loop {
            match search::pins_on(&e, &lock, &tpl, &seed, ckp.as_ref(), &Control::new(), cap)
                .unwrap()
            {
                Outcome::Found(f) => break f,
                Outcome::Cancelled(c) => ckp = Some(c),
                Outcome::Exhausted(_) => unreachable!(),
            }
        };
        assert_eq!((got.k, got.tx), (want.k, want.tx));
        let lock = legacy_lock(false);
        let tpl = template(Family::Legacy);
        let want = reference::legacy(&lock, &tpl, &seed, 0, 1 << 20)
            .unwrap()
            .unwrap();
        let mut ckp = None;
        let got = loop {
            match search::legacy_on(&e, &lock, &tpl, &seed, ckp.as_ref(), &Control::new(), cap)
                .unwrap()
            {
                Outcome::Found(f) => break f,
                Outcome::Cancelled(c) => ckp = Some(c),
                Outcome::Exhausted(_) => unreachable!(),
            }
        };
        assert_eq!((got.k, got.tx, got.choice), (want.k, want.tx, want.choice));
    }
    assert!(PAUSING.pauses.load(Ordering::Relaxed) > 0);
}

#[test]
fn a_pause_stops_the_cpu_too_and_keeps_only_the_scanned_prefix() {
    static PAUSING: Slow = Slow {
        // Soon enough that a loaded machine does not drop the GPU as too slow first.
        pause_every: Some(1_000),
        ..Slow::new(256, 200)
    };
    let e = combined(&PAUSING).with_first_hit(false);
    let (_, j) = jobs().remove(0);
    let got = e.scan(&j, 0, 1 << 22, &Control::new()).unwrap();
    assert!(got.stopped && got.next < 1 << 22);
    assert_eq!(got.hits, cpu_hits(&j, 0, got.next));
}

#[test]
fn a_cancel_stops_both_sides_at_a_scanned_prefix() {
    static SLOW: Slow = Slow::new(256, 500);
    let e = combined(&SLOW).with_first_hit(false);
    let (_, j) = jobs().remove(2);
    let c = Control::new();
    let got = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(30));
            c.cancel();
        });
        e.scan(&j, 0, 1 << 30, &c).unwrap()
    });
    assert!(got.stopped && got.next < 1 << 30);
    assert_eq!(got.hits, cpu_hits(&j, 0, got.next));
}

#[test]
fn overflow_and_a_gpu_that_gives_up_go_to_the_cpu() {
    static GIVES_UP: Slow = Slow {
        give_up_at: Some(3_000),
        ..Slow::new(128, 50)
    };
    static OVERFLOWS: Slow = Slow {
        dispatch_cap: 10,
        ..Slow::new(100, 0)
    };
    for f in [&GIVES_UP, &OVERFLOWS] {
        let e = combined(f).with_first_hit(false);
        for (name, j) in jobs() {
            let to = j.space().min(20_000);
            let got = e.scan(&j, 0, to, &Control::new()).unwrap();
            assert_eq!(got.next, to, "{name}");
            assert_eq!(got.hits, cpu_hits(&j, 0, to), "{name}");
        }
    }
}

#[test]
fn a_job_the_gpu_cannot_run_runs_on_the_cpu() {
    static FAST: Slow = Slow::new(256, 0);
    let e = combined(&FAST);
    // Two picks: no subset kernel is built for it.
    let lock = legacy_lock(false);
    let tx = template(Family::Legacy).tx(&[5; 32]);
    let (mut j, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    if let Body::LegacySubset(s) = &mut j.body {
        s.picks = 2;
    }
    assert!(kernel_of(&j).is_none());
    let to = j.space().min(5_000);
    let got = e
        .with_first_hit(false)
        .scan(&j, 0, to, &Control::new())
        .unwrap();
    assert_eq!(got.hits, cpu_hits(&j, 0, to));
    assert_eq!(FAST.done.load(Ordering::Relaxed), 0);
}

/// The combined engine over backends whose answers do not add up: the GPU is out, its claim and the rest of the scan
/// go to the CPU, and nothing is dropped.
#[test]
fn an_answer_that_does_not_add_up_hands_the_claim_to_the_cpu() {
    static BADS: [Bad; 8] = BAD;
    for b in &BADS {
        let e = Combined::over(
            bad(b),
            Options {
                threads: 3,
                ..opts()
            },
        )
        .with_first_hit(false)
        .with_hits_cap(300);
        for (name, j) in jobs() {
            let to = j.space().min(20_000);
            let got = e.scan(&j, 0, to, &Control::new()).unwrap();
            assert_eq!(got.next, to, "{b:?} {name}");
            assert!(!got.stopped, "{b:?} {name}");
            assert_eq!(got.hits, cpu_hits(&j, 0, to), "{b:?} {name}");
        }
    }
}

/// At a serious thermal state the CPU workers rest as long as they work, and still scan everything; at critical they
/// stop, as on a pause, with the scanned prefix kept.
#[test]
fn the_cpu_side_follows_the_thermal_state() {
    static OUT: Slow = Slow {
        give_up_at: Some(0),
        ..Slow::new(256, 0)
    };
    static SERIOUS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2);
    static CRITICAL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);
    let (_, j) = jobs().remove(3);
    let e = combined(&OUT).with_first_hit(false).with_thermal(&SERIOUS);
    let got = e.scan(&j, 0, 100_000, &Control::new()).unwrap();
    assert_eq!(got.next, 100_000);
    assert_eq!(got.hits, cpu_hits(&j, 0, 100_000));
    assert!(e.rested() > Duration::ZERO);
    let e = combined(&OUT).with_first_hit(false).with_thermal(&CRITICAL);
    let got = e.scan(&j, 0, 100_000, &Control::new()).unwrap();
    assert!(got.stopped && got.next < 100_000);
    assert_eq!(got.hits, cpu_hits(&j, 0, got.next));
    assert_eq!(e.rested(), Duration::ZERO);
}

/// In first-hit mode, once a completed GPU dispatch produces a candidate, the backend must stop submitting rather
/// than burning through the rest of a 16-dispatch claim.
#[test]
fn first_hit_stops_submitting_after_early_gpu_candidate() {
    // 16_384 tries per GPU dispatch, with the first real candidate placed 12_000 tries past `from` (past 2+ CPU
    // chunks of 4096 misses), so the GPU's first dispatch deterministically contains and reports the candidate.
    static EARLY: Slow = Slow::new(16_384, 0);
    let j = narrow(&jobs().remove(3).1, 232);
    let all = cpu_hits(&j, 0, 1 << 19);
    let first = all
        .windows(2)
        .find(|w| w[1].index - w[0].index >= 20_000)
        .expect("a 20k-try gap before a candidate")[1];
    let from = first.index - 12_000;
    let to = from + 16_384 * 32;
    let e = Combined::over(
        slow(&EARLY),
        Options {
            threads: 2,
            ..opts()
        },
    )
    .with_hits_cap(64);
    let before_sub = EARLY.submissions.load(Ordering::Relaxed);
    let before_hits = EARLY.hits_reported.load(Ordering::Relaxed);
    let got = e.scan(&j, from, to, &Control::new()).unwrap();
    let submitted = EARLY.submissions.load(Ordering::Relaxed) - before_sub;
    let reported = EARLY.hits_reported.load(Ordering::Relaxed) - before_hits;
    assert!(!got.stopped);
    assert_eq!(got.hits, vec![first]);
    assert_eq!(got.next, first.index + 1);
    assert_eq!(e.refused(), 0);
    // The GPU itself must have reported the candidate, and submitted zero further dispatches after it.
    assert!(
        reported >= 1,
        "GPU must report the candidate (reported={reported}, submitted={submitted})"
    );
    assert_eq!(
        submitted, 1,
        "expected exactly 1 submission (stop after early GPU hit), got {submitted}"
    );
}

/// If a GPU dispatch stops early because it reported candidates, and Rust refuses every one of them, the scan must
/// resume from the end of that completed prefix with no range skipped or credited twice.
#[test]
fn refused_early_gpu_candidate_resumes_from_completed_prefix() {
    use std::sync::Mutex;

    struct LyingEarly {
        dispatch: u64,
        injected: AtomicBool,
        ranges: Mutex<Vec<(u64, u64)>>,
        calls: AtomicU64,
        first_call_dispatches: AtomicU64,
    }

    unsafe extern "C" fn lying_scan(
        ctx: *mut c_void,
        req: *const LqsbScanRequest,
        out: *mut LqsbScanResult,
    ) -> u32 {
        let (st, req, out) = unsafe { (&*ctx.cast::<LyingEarly>(), &*req, &mut *out) };
        let call = st.calls.fetch_add(1, Ordering::Relaxed);
        let bytes = unsafe { std::slice::from_raw_parts(req.job, req.job_len) };
        let hits = unsafe { std::slice::from_raw_parts_mut(req.hits, req.hits_cap * HIT_LEN) };
        let job = Job::from_bytes(bytes).unwrap();
        let codec = job.hits(req.from..req.to).unwrap();
        let mut n = 0usize;
        let mut at = req.from;
        let mut dispatches = 0u64;
        while at < req.to {
            if unsafe { (req.stop.unwrap())(req.control) } != 0 {
                if call == 0 {
                    st.first_call_dispatches
                        .store(dispatches, Ordering::Relaxed);
                }
                *out = LqsbScanResult {
                    status: STATUS_STOPPED,
                    n_hits: n as u64,
                    next: at,
                    ..LqsbScanResult::default()
                };
                return STATUS_STOPPED;
            }
            let end = (at + st.dispatch).min(req.to);
            dispatches += 1;
            st.ranges.lock().unwrap().push((at, end));
            let mut found: Vec<Hit> = (at..end).filter_map(|k| job.try_index(k)).collect();
            if found.is_empty() && !st.injected.swap(true, Ordering::Relaxed) {
                found.push(Hit {
                    index: at,
                    kid: job.kid[0],
                });
            }
            let found_len = found.len() as u64;
            for h in found {
                hits[n * HIT_LEN..(n + 1) * HIT_LEN].copy_from_slice(&codec.encode(h));
                n += 1;
            }
            unsafe { (req.progress.unwrap())(req.control, end - at, found_len) };
            at = end;
        }
        if call == 0 {
            st.first_call_dispatches
                .store(dispatches, Ordering::Relaxed);
        }
        *out = LqsbScanResult {
            status: STATUS_DONE,
            n_hits: n as u64,
            next: req.to,
            ..LqsbScanResult::default()
        };
        STATUS_DONE
    }

    static LYING: LyingEarly = LyingEarly {
        dispatch: 256,
        injected: AtomicBool::new(false),
        ranges: Mutex::new(Vec::new()),
        calls: AtomicU64::new(0),
        first_call_dispatches: AtomicU64::new(0),
    };

    // Use a sparse enough window (gap >= 16_384 tries) so the GPU always claims a range well before the real
    // candidate, injects a bogus candidate in its first dispatch, stops early, has it refused, and resumes.
    let j = narrow(&jobs().remove(3).1, 232);
    let all = cpu_hits(&j, 0, 1 << 19);
    let target = all
        .windows(2)
        .find(|w| w[1].index - w[0].index >= 256 * 64)
        .expect("a gap of 64 dispatches")[1];
    let from = target.index - (256 * 60 + 17);
    let to = target.index + 256 * 16;
    LYING.injected.store(false, Ordering::Relaxed);
    LYING.ranges.lock().unwrap().clear();
    LYING.calls.store(0, Ordering::Relaxed);
    LYING.first_call_dispatches.store(0, Ordering::Relaxed);

    let backend = unsafe {
        Backend::from_c(&LqsbGpuBackend {
            ctx: std::ptr::from_ref(&LYING).cast_mut().cast(),
            table_version: TABLE_VERSION,
            abi_version: HOST_ABI_VERSION,
            scan: Some(lying_scan),
            release: None,
        })
        .unwrap()
    };
    let e = Combined::over(
        backend,
        Options {
            threads: 2,
            ..opts()
        },
    )
    .with_hits_cap(64);
    let got = e.scan(&j, from, to, &Control::new()).unwrap();
    assert!(!got.stopped);
    assert_eq!(got.hits, vec![target]);
    assert_eq!(got.next, target.index + 1);
    assert_eq!(e.refused(), 1, "bogus candidate must be refused");
    // Call 0 stopped after dispatch 0 (bogus hit), returned for verification, and resumed in a later call.
    assert_eq!(
        LYING.first_call_dispatches.load(Ordering::Relaxed),
        1,
        "call 0 must stop after the single dispatch that reported the bogus candidate"
    );
    assert!(
        LYING.calls.load(Ordering::Relaxed) >= 2,
        "GPU should return early after dispatch 0 and resume in a second call"
    );
    let mut ranges = LYING.ranges.lock().unwrap().clone();
    ranges.sort_unstable();
    // No GPU range dispatched or credited twice, and call 1 resumed from the end of call 0's prefix (not from its start).
    for w in ranges.windows(2) {
        assert!(
            w[0].1 <= w[1].0,
            "overlapping GPU dispatches: {:?} and {:?}",
            w[0],
            w[1]
        );
    }
    assert!(ranges.len() >= 2 && ranges[1].0 >= ranges[0].1);
}

/// The combined engine finds the plain search's multi-pins and tags spends (`mpins-80-dev` and `tags-80` at test
/// lengths), as it does a pins-80 one.
#[test]
fn searches_find_the_reference_mpins_spend() {
    static FAST: Slow = Slow::new(256, 0);
    let e = combined(&FAST).with_batches(1 << 28, 1 << 26);
    for (fill, kind) in (0..4u8).flat_map(|f| EIGHT.map(|(k, _)| (f, k))) {
        let seed = SearchSeed::saved([fill.wrapping_mul(41); 32]);
        let lock = eight_lock(kind, false);
        let tpl = template(Family::Pins);
        let want = reference::pins(&lock, &tpl, &seed, 0, 1 << 20)
            .unwrap()
            .unwrap();
        let Outcome::Found(got) = search::pins_on(
            &e,
            &lock,
            &tpl,
            &seed,
            None,
            &Control::new(),
            search::MAX_NONCES,
        )
        .unwrap() else {
            unreachable!()
        };
        assert_eq!(
            (got.k, got.tx, got.sol),
            (want.k, want.tx, want.sol),
            "{kind} {fill}"
        );
    }
    assert_eq!(e.refused(), 0);
}

/// The combined engine on a multi-pins or tags vault in each dev spend mode, as the wallet runs it: `fresh-aligned` from the
/// start, `two-level` resumed in epoch 0's last tries (rolling into epoch 1 where the spend lies past it). Each finds
/// the plain search's spend.
#[test]
fn dev_mode_searches_find_the_reference_mpins_spend() {
    static FAST: Slow = Slow::new(256, 0);
    let e = combined(&FAST).with_batches(1 << 28, 1 << 26);
    let cap = search::MAX_NONCES;
    for (fill, kind) in (0..4u8).flat_map(|f| EIGHT.map(|(k, _)| (f, k))) {
        let lock = eight_lock(kind, false);
        let seed = SearchSeed::saved([fill.wrapping_mul(53).wrapping_add(7); 32]);
        let tpl = mode_template(SpendMode::FreshAligned);
        let want = reference::pins(&lock, &tpl, &seed, 0, 1 << 20)
            .unwrap()
            .unwrap();
        let Outcome::Found(got) =
            search::pins_on(&e, &lock, &tpl, &seed, None, &Control::new(), cap).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(
            (got.k, got.tx, got.sol),
            (want.k, want.tx, want.sol),
            "{kind} aligned {fill}"
        );
        let tpl = mode_template(SpendMode::TwoLevel);
        let start = tpl.width().tries() - 3;
        let want = reference::pins(&lock, &tpl, &seed, start, 1 << 20)
            .unwrap()
            .unwrap();
        let resume = search::Checkpoint {
            job: job::pins_epoch_job(&lock, &tpl, &seed, 0).unwrap().id(),
            mode: SpendMode::TwoLevel,
            width: Some(tpl.width()),
            next_k: start,
            stage: None,
            done: 0,
        };
        let Outcome::Found(got) =
            search::pins_on(&e, &lock, &tpl, &seed, Some(&resume), &Control::new(), cap).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(
            (got.k, got.tx, got.sol),
            (want.k, want.tx, want.sol),
            "{kind} two-level {fill}"
        );
    }
    assert_eq!(e.refused(), 0);
}
