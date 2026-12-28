//! The job bytes and the CPU search against the plain search: the same candidates try by try, the same spend whatever
//! the thread count or batch size, the same spend after any number of cancels and resumes.
#![cfg(all(feature = "search", not(target_arch = "wasm32")))]
#![allow(clippy::cast_possible_truncation, reason = "test ranges cut to size")]

mod common;

use std::sync::Arc;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::job::{self, rank, unrank, Body, Hit, Job, Window};
use lygos_qsb::kind::{test_lengths, Family};
use lygos_qsb::legacy::{LegacyChoice, LegacyLock};
use lygos_qsb::pins::PinsLock;
use lygos_qsb::reference;
use lygos_qsb::search::{self, Checkpoint, Control, Cpu, Engine, Options, Outcome, Scanned};
use lygos_qsb::spend::{nonce_at, SearchSeed, SpendTemplate};
use lygos_qsb::u256::U256;

use common::{chain, Pause};

const SEED: [u8; 32] = [0x5a; 32];

fn seed() -> SearchSeed {
    SearchSeed::saved(SEED)
}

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

fn pins_lock(fill: u8) -> PinsLock {
    let layout = test_lengths::pins();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

fn legacy_lock(fill: u8) -> LegacyLock {
    let layout = test_lengths::legacy();
    LegacyLock::new(
        layout.clone(),
        derive::fixtures::legacy(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

fn opts(threads: usize, nonce_batch: u64, subset_batch: u64) -> Options {
    Options {
        threads,
        nonce_batch,
        subset_batch,
        ..Options::default()
    }
}

/// The job with every window opened wide: every try is a candidate, so equal hit lists mean equal digests.
/// The job with every window `0 < u <= bound`: below a quarter of the group, so the fast rounds' filter is on and
/// turns tries away, while many tries still hit.
fn open_to(job: &Job, bound: U256) -> Job {
    let mut j = job.clone();
    j.windows.fill(Window {
        bound,
        floor: U256::ZERO,
    });
    j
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

fn by_definition(job: &Job, from: u64, to: u64) -> Vec<Hit> {
    (from..to).filter_map(|i| job.try_index(i)).collect()
}

fn scan(job: &Job, from: u64, to: u64, threads: usize) -> Vec<Hit> {
    search::scan(job, from, to, &Control::new(), &opts(threads, 1, 1))
        .unwrap()
        .unwrap()
}

#[test]
fn job_bytes_round_trip_and_refuse_damage() {
    let lock = legacy_lock(3);
    let tpl = template(Family::Legacy);
    let tx = tpl.tx(&nonce_at(&SEED, 0));
    let jobs = [
        job::pins_nonce_job(&pins_lock(2), &template(Family::Pins), &seed()).unwrap(),
        job::legacy_nonce_job(&lock, &tpl, &seed()).unwrap(),
        job::legacy_subset_job(&lock, &tx, 2, &[1, 5, 9, 200])
            .unwrap()
            .0,
    ];
    for j in &jobs {
        let b = j.to_bytes();
        let back = Job::from_bytes(&b).unwrap();
        assert_eq!(&back, j);
        assert_eq!(back.id(), j.id());
        assert!(Job::from_bytes(&b[..b.len() - 1]).is_err());
        let mut longer = b.clone();
        longer.push(0);
        assert!(Job::from_bytes(&longer).is_err());
        let mut magic = b.clone();
        magic[0] ^= 1;
        assert!(Job::from_bytes(&magic).is_err());
    }
    for j in &jobs {
        let b = j.to_bytes();
        // Layout v2: the tag at 16, windows at 32, keys on an 8-byte boundary.
        assert_eq!(b[16..24], j.tag().to_le_bytes());
        let n_win = j.windows.len();
        assert_eq!(b[24..28], u32::try_from(n_win).unwrap().to_le_bytes());
        let keys_at = 32 + 64 * n_win + 8;
        assert_eq!(keys_at % 8, 0);
        assert_eq!(b[keys_at..keys_at + 8], j.keys[0].0[0].to_le_bytes());
        let mut tag = b.clone();
        tag[16] ^= 1;
        assert!(Job::from_bytes(&tag).is_err(), "a wrong tag");
        let mut body = b.clone();
        let last = body.len() - 1;
        body[last] ^= 1;
        assert!(
            Job::from_bytes(&body).is_err(),
            "bytes that are not the tag's"
        );
    }
    // Hits carry the job's mode and tag: one from another dispatch is refused.
    let (pins, legacy) = (&jobs[0], &jobs[1]);
    let h = Hit {
        index: 0x0102_0304_0506_0708,
        kid: pins.kid[3],
    };
    let at = h.index..h.index + 1;
    let rec = pins.hits(at.clone()).unwrap().encode(h);
    assert_eq!(pins.hits(at.clone()).unwrap().decode(&rec), Ok(h));
    assert!(
        legacy.hits(at.clone()).unwrap().decode(&rec).is_err(),
        "another job's mode and tag"
    );
    let other = job::pins_nonce_job(&pins_lock(3), &template(Family::Pins), &seed()).unwrap();
    assert!(
        other.hits(at.clone()).unwrap().decode(&rec).is_err(),
        "another job's tag, same mode"
    );
    let mut kid = rec;
    kid[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        pins.hits(at).unwrap().decode(&kid).is_err(),
        "a kid the job does not have"
    );
    let subset = &jobs[2];
    let beyond = Hit {
        index: subset.space(),
        kid: subset.kid[0],
    };
    let rec = subset.hits(0..1).unwrap().encode(beyond);
    assert!(
        subset
            .hits(0..subset.space())
            .unwrap()
            .decode(&rec)
            .is_err(),
        "a rank past the space"
    );
    assert!(
        subset.hits(0..subset.space() + 1).is_err(),
        "a range past the space"
    );
    assert!(subset.hits(3..3).is_err(), "an empty range");
}

#[test]
fn a_genuine_hit_of_another_batch_is_refused() {
    // A real candidate of the job, at index i: read back only by a dispatch whose range holds i.
    let job = job::pins_nonce_job(&pins_lock(1), &template(Family::Pins), &seed()).unwrap();
    let h = (0..100_000).find_map(|i| job.try_index(i)).unwrap();
    let i = h.index;
    let rec = job.hits(i..i + 1).unwrap().encode(h);
    assert_eq!(job.hits(i..i + 1).unwrap().decode(&rec), Ok(h));
    assert_eq!(job.hits(0..i + 64).unwrap().decode(&rec), Ok(h));
    assert!(
        job.hits(i + 1..i + 64).unwrap().decode(&rec).is_err(),
        "a later batch"
    );
    if i > 0 {
        assert!(
            job.hits(0..i).unwrap().decode(&rec).is_err(),
            "an earlier batch"
        );
    }
}

#[test]
fn ranks_are_the_order_of_combinations() {
    let (n, t) = (9, 4);
    let mut sub: Vec<usize> = (0..t).collect();
    let mut r = 0u64;
    loop {
        assert_eq!(unrank(r, n, t).unwrap(), sub);
        assert_eq!(rank(&sub, n), r);
        r += 1;
        if !reference::next_combination(&mut sub, n) {
            break;
        }
    }
    assert_eq!(r, job::binom(9, 4));
    assert!(unrank(r, n, t).is_none());
}

#[test]
fn the_subset_digest_is_the_first_digest_with_those_entries_deleted() {
    let lock = legacy_lock(4);
    let tx = template(Family::Legacy).tx(&nonce_at(&SEED, 7));
    let taken = [3, 10, 11, 150];
    for i in 1..4 {
        let (j, free) = job::legacy_subset_job(&lock, &tx, i, &taken).unwrap();
        let Body::LegacySubset(s) = &j.body else {
            panic!("mode 3")
        };
        let t = lock.public().layout.t[i - 1];
        let space = j.space();
        for r in [0, 1, 2, 500, 9_999, space / 2, space - 1] {
            let idx = unrank(r, free.len(), t).unwrap();
            let mut choice = LegacyChoice::default();
            choice.subs[i - 1] = idx.iter().map(|c| free[*c]).collect();
            let (z1, z0) = lock.public().digests(&tx, i, &choice).unwrap();
            assert_eq!(s.digest(&idx), z1, "rep {i} rank {r}");
            assert_eq!(s.z0, z0);
        }
    }
}

#[test]
fn the_fast_rounds_agree_with_the_definition_try_by_try() {
    let lock = legacy_lock(5);
    let tpl = template(Family::Legacy);
    let tx = tpl.tx(&nonce_at(&SEED, 1));
    let (subset, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    let jobs = [
        (
            job::pins_nonce_job(&pins_lock(6), &template(Family::Pins), &seed()).unwrap(),
            0,
            3_000,
        ),
        (
            job::legacy_nonce_job(&lock, &tpl, &seed()).unwrap(),
            1_000,
            9_000,
        ),
        // The top of the nonce range: the workers' cursor stops at 2^64 - 1 and never wraps.
        (
            job::legacy_nonce_job(&lock, &tpl, &seed()).unwrap(),
            u64::MAX - 3_000,
            u64::MAX,
        ),
        // Ranks that move every index, not only the last.
        (subset.clone(), 0, 30_000),
        (subset.clone(), subset.space() - 20_000, subset.space()),
    ];
    for (j, from, to) in &jobs {
        for threads in [1, 7] {
            assert_eq!(scan(j, *from, *to, threads), by_definition(j, *from, *to));
            let w = wide(j);
            let all = scan(&w, *from, *to, threads);
            assert_eq!(all.len() as u64, to - from);
            assert_eq!(all, by_definition(&w, *from, *to));
            for bits in [244, 248, 251] {
                let o = open_to(j, U256::pow2(bits));
                let some = scan(&o, *from, *to, threads);
                assert_eq!(some, by_definition(&o, *from, *to), "windows of 2^{bits}");
                if bits == 251 {
                    assert!(!some.is_empty(), "the half-open windows hit");
                }
            }
        }
    }
}

#[test]
fn the_search_finds_the_plain_searchs_pins_spend() {
    for fill in [1u8, 8] {
        let lock = pins_lock(fill);
        let tpl = template(Family::Pins);
        let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
            .unwrap()
            .unwrap();
        for o in [opts(1, 1 << 12, 1), opts(16, 333, 1)] {
            let Outcome::Found(got) =
                search::pins(&lock, &tpl, &seed(), None, &Control::new(), &o).unwrap()
            else {
                panic!("not cancelled")
            };
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
    }
}

#[test]
fn the_search_finds_the_plain_searchs_legacy_spend() {
    for fill in [1u8, 9] {
        let lock = legacy_lock(fill);
        let tpl = template(Family::Legacy);
        let want = reference::legacy(&lock, &tpl, &seed(), 0, 10_000)
            .unwrap()
            .unwrap();
        for o in [opts(1, 64, 1 << 16), opts(16, 5, 777)] {
            let Outcome::Found(got) =
                search::legacy(&lock, &tpl, &seed(), None, &Control::new(), &o).unwrap()
            else {
                panic!("not cancelled")
            };
            assert_eq!(
                (got.k, &got.tx, &got.choice),
                (want.k, &want.tx, &want.choice)
            );
            assert!(got.subset_tries.iter().all(|t| *t > 0));
        }
    }
}

/// An engine that ends every scan at its first candidate, as the combined engine does: `[from, h + 1)` scanned, not
/// stopped.
struct FirstHit(Cpu);

impl Engine for FirstHit {
    fn scan(
        &self,
        job: &Job,
        from: u64,
        to: u64,
        control: &Control,
    ) -> Result<Scanned, lygos_qsb::QsbError> {
        let mut s = self.0.scan(job, from, to, control)?;
        if let Some(h) = s.hits.first().copied() {
            s.hits.truncate(1);
            s.next = h.index + 1;
        }
        Ok(s)
    }

    fn batches(&self) -> (u64, u64) {
        self.0.batches()
    }
}

#[test]
fn a_scan_that_ends_at_a_candidate_is_scanned_on_from() {
    let cap = search::MAX_NONCES;
    let e = FirstHit(Cpu(opts(4, 1 << 12, 1 << 12)));
    for fill in [1u8, 8, 9] {
        let lock = pins_lock(fill);
        let tpl = template(Family::Pins);
        let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
            .unwrap()
            .unwrap();
        let Outcome::Found(got) =
            search::pins_on(&e, &lock, &tpl, &seed(), None, &Control::new(), cap).unwrap()
        else {
            panic!("not cancelled")
        };
        assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        let lock = legacy_lock(fill);
        let tpl = template(Family::Legacy);
        let want = reference::legacy(&lock, &tpl, &seed(), 0, 10_000)
            .unwrap()
            .unwrap();
        let Outcome::Found(got) =
            search::legacy_on(&e, &lock, &tpl, &seed(), None, &Control::new(), cap).unwrap()
        else {
            panic!("not cancelled")
        };
        assert_eq!(
            (got.k, &got.tx, &got.choice, got.subset_tries),
            (want.k, &want.tx, &want.choice, want.subset_tries)
        );
    }
}

/// An engine that claims to end at a candidate but scanned nothing.
struct Stuck;

impl Engine for Stuck {
    fn scan(
        &self,
        _: &Job,
        from: u64,
        _: u64,
        _: &Control,
    ) -> Result<Scanned, lygos_qsb::QsbError> {
        Ok(Scanned {
            hits: Vec::new(),
            next: from,
            stopped: false,
        })
    }

    fn batches(&self) -> (u64, u64) {
        (1 << 10, 1 << 10)
    }
}

#[test]
fn a_scan_that_makes_no_progress_checkpoints_rather_than_repeats() {
    let got = search::pins_on(
        &Stuck,
        &pins_lock(1),
        &template(Family::Pins),
        &seed(),
        None,
        &Control::new(),
        search::MAX_NONCES,
    )
    .unwrap();
    assert!(matches!(got, Outcome::Cancelled(c) if c.next_k == 0));
}

#[test]
fn a_resumed_search_finds_the_same_spend() {
    let lock = legacy_lock(1);
    let tpl = template(Family::Legacy);
    let want = reference::legacy(&lock, &tpl, &seed(), 0, 10_000)
        .unwrap()
        .unwrap();
    let o = opts(4, 3, 4_000);
    let got = chain(6_000, o, |e, c, control| {
        search::legacy_on(e, &lock, &tpl, &seed(), c, control, o.max_nonces).unwrap()
    });
    assert_eq!(
        (got.k, &got.tx, &got.choice),
        (want.k, &want.tx, &want.choice)
    );

    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    let o = opts(4, 64, 1);
    let got = chain(50, o, |e, c, control| {
        search::pins_on(e, &lock, &tpl, &seed(), c, control, o.max_nonces).unwrap()
    });
    assert_eq!((got.k, &got.sol), (want.k, &want.sol));
}

#[test]
fn a_checkpoint_resumes_only_its_own_search() {
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let control = Control::new();
    control.cancel();
    let o = opts(2, 64, 1);
    let Outcome::Cancelled(c) = search::pins(&lock, &tpl, &seed(), None, &control, &o).unwrap()
    else {
        panic!("cancelled before it began")
    };
    assert_eq!(c.next_k, 0);
    let other = [0x5b; 32];
    assert!(search::pins(
        &lock,
        &tpl,
        &SearchSeed::saved(other),
        Some(&c),
        &Control::new(),
        &o
    )
    .is_err());
    assert!(search::pins(&pins_lock(2), &tpl, &seed(), Some(&c), &Control::new(), &o).is_err());
    let mut b = c.to_bytes();
    b.push(0);
    assert!(Checkpoint::from_bytes(&b).is_err());
    assert!(Checkpoint::from_bytes(&b[..10]).is_err());
}

#[test]
fn seeds_come_fresh_and_no_secret_prints() {
    let (a, b) = (SearchSeed::fresh().unwrap(), SearchSeed::fresh().unwrap());
    assert_ne!(a.expose(), b.expose());
    assert_eq!(format!("{a:?}"), "SearchSeed(<redacted>)");
    let lock = legacy_lock(3);
    let tpl = template(Family::Legacy);
    let pins = job::pins_nonce_job(&pins_lock(2), &template(Family::Pins), &seed()).unwrap();
    let legacy = job::legacy_nonce_job(&lock, &tpl, &seed()).unwrap();
    // The seed's bytes (0x5a = 90) appear in no Debug output: the job, its body, the lock.
    for printed in [
        format!("{pins:?}"),
        format!("{:?}", pins.body),
        format!("{:?}", legacy.body),
        format!("{lock:?}"),
    ] {
        assert!(!printed.contains("90, 90"), "{printed}");
    }
}

#[test]
fn zero_options_are_refused() {
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    for o in [
        opts(0, 64, 1),
        opts(2, 0, 1),
        opts(2, 64, 0),
        Options {
            max_nonces: 0,
            ..opts(2, 64, 1)
        },
    ] {
        assert!(search::pins(&lock, &tpl, &seed(), None, &Control::new(), &o).is_err());
        assert!(search::legacy(
            &legacy_lock(1),
            &template(Family::Legacy),
            &seed(),
            None,
            &Control::new(),
            &o
        )
        .is_err());
    }
}

#[test]
fn the_round_cap_ends_a_search_and_its_checkpoint_resumes() {
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    assert!(want.k > 0, "a spend past nonce 0, so a cap below it bites");
    let capped = Options {
        max_nonces: want.k,
        ..opts(4, 7, 1)
    };
    let Outcome::Exhausted(c) =
        search::pins(&lock, &tpl, &seed(), None, &Control::new(), &capped).unwrap()
    else {
        panic!("the cap is below the first spend")
    };
    assert_eq!(c.next_k, want.k);
    let Outcome::Found(got) = search::pins(
        &lock,
        &tpl,
        &seed(),
        Some(&c),
        &Control::new(),
        &opts(4, 7, 1),
    )
    .unwrap() else {
        panic!("found past the cap")
    };
    assert_eq!((got.k, &got.sol), (want.k, &want.sol));

    let lock = legacy_lock(1);
    let tpl = template(Family::Legacy);
    let capped = Options {
        max_nonces: 1,
        ..opts(2, 64, 64)
    };
    let want = reference::legacy(&lock, &tpl, &seed(), 0, 10_000)
        .unwrap()
        .unwrap();
    if want.k > 0 {
        assert!(matches!(
            search::legacy(&lock, &tpl, &seed(), None, &Control::new(), &capped).unwrap(),
            Outcome::Exhausted(_)
        ));
    }
}

#[test]
fn a_tampered_stage_is_refused() {
    let lock = legacy_lock(1);
    let tpl = template(Family::Legacy);
    let o = opts(4, 3, 4_000);
    // Run until a checkpoint lands inside a nonce's subsets.
    let mut ckp: Option<Checkpoint> = None;
    let pause = Pause {
        cpu: Cpu(o),
        at: 3_000,
    };
    let staged = loop {
        let c = search::legacy_on(
            &pause,
            &lock,
            &tpl,
            &seed(),
            ckp.as_ref(),
            &Control::new(),
            o.max_nonces,
        )
        .unwrap();
        let Outcome::Cancelled(c) = c else {
            panic!("the search ends before a stage was stored")
        };
        if c.stage.is_some() {
            break c;
        }
        ckp = Some(c);
    };
    let resume = |c: &Checkpoint| {
        let control = Control::new();
        control.cancel();
        search::legacy(&lock, &tpl, &seed(), Some(c), &control, &o)
    };
    assert!(resume(&staged).is_ok());
    let st = staged.stage.clone().unwrap();
    let mut wrong_pick = staged.clone();
    wrong_pick.stage.as_mut().unwrap().choice.pick[0] = (st.choice.pick[0] + 1) % 30;
    let mut wrong_k = staged.clone();
    wrong_k.next_k += 1;
    let mut filled_ahead = staged.clone();
    filled_ahead.stage.as_mut().unwrap().choice.subs[2] = vec![1];
    // A repetition that disagrees with what the stage holds: one past it when
    // earlier ones are unfinished, else an earlier one with later ones filled.
    // The search may stop at any repetition, so it must differ from `st.i`.
    let mut bad_rep = staged.clone();
    bad_rep.stage.as_mut().unwrap().i = if st.i == 3 { 1 } else { 3 };
    for c in [&wrong_pick, &wrong_k, &filled_ahead, &bad_rep] {
        assert!(resume(c).is_err(), "{c:?}");
    }
}

/// A stage at the first legacy spend's nonce, before repetition 1: one a search under a larger cap could store.
fn first_stage(lock: &LegacyLock, tpl: &SpendTemplate) -> (reference::LegacyFound, Checkpoint) {
    let want = reference::legacy(lock, tpl, &seed(), 0, 10_000)
        .unwrap()
        .unwrap();
    let mut choice = LegacyChoice::default();
    choice.pick[0] = want.choice.pick[0];
    let c = Checkpoint {
        job: job::legacy_nonce_job(lock, tpl, &seed()).unwrap().id(),
        mode: lygos_qsb::spend::SpendMode::Fresh,
        width: None,
        next_k: want.k + 1,
        stage: Some(search::Stage {
            k: want.k,
            i: 1,
            choice,
            next_rank: 0,
        }),
        done: 0,
    };
    (want, c)
}

#[test]
fn a_stage_past_a_lowered_cap_is_kept_not_searched() {
    let lock = legacy_lock(1);
    let tpl = template(Family::Legacy);
    let (want, staged) = first_stage(&lock, &tpl);
    assert!(
        want.k > 0,
        "a stage past nonce 0, so a cap at its nonce bites"
    );
    let o = opts(2, 64, 64);
    let Outcome::Found(got) =
        search::legacy(&lock, &tpl, &seed(), Some(&staged), &Control::new(), &o).unwrap()
    else {
        panic!("the stage leads to the first spend")
    };
    assert_eq!((got.k, &got.choice), (want.k, &want.choice));
    // Under a cap at or below the stage's nonce: exhausted, the stage kept as it was.
    for cap in [want.k, 1] {
        let capped = Options {
            max_nonces: cap,
            ..o
        };
        let Outcome::Exhausted(c) = search::legacy(
            &lock,
            &tpl,
            &seed(),
            Some(&staged),
            &Control::new(),
            &capped,
        )
        .unwrap() else {
            panic!("a spend at nonce {} under a cap of {cap}", want.k)
        };
        assert_eq!((c.next_k, &c.stage), (staged.next_k, &staged.stage));
        let Outcome::Found(again) =
            search::legacy(&lock, &tpl, &seed(), Some(&c), &Control::new(), &o).unwrap()
        else {
            panic!("the kept stage resumes")
        };
        assert_eq!((again.k, &again.choice), (want.k, &want.choice));
    }
}

#[test]
fn a_stage_rank_past_its_subsets_is_refused() {
    let lock = legacy_lock(1);
    let tpl = template(Family::Legacy);
    let (want, staged) = first_stage(&lock, &tpl);
    let tx = tpl.tx(&nonce_at(&SEED, want.k));
    let (sjob, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    let o = Options {
        max_nonces: want.k + 2,
        ..opts(2, 64, 64)
    };
    for rank in [sjob.space(), sjob.space() + 1, u64::MAX] {
        let mut c = staged.clone();
        c.stage.as_mut().unwrap().next_rank = rank;
        assert!(
            search::legacy(&lock, &tpl, &seed(), Some(&c), &Control::new(), &o).is_err(),
            "rank {rank} of {}",
            sjob.space()
        );
    }
    let mut c = staged.clone();
    c.stage.as_mut().unwrap().next_rank = sjob.space() - 1;
    assert!(search::legacy(&lock, &tpl, &seed(), Some(&c), &Control::new(), &o).is_ok());
}

#[test]
fn jobs_refuse_a_template_or_transaction_of_the_wrong_shape() {
    let legacy = legacy_lock(3);
    assert!(job::pins_nonce_job(&pins_lock(2), &template(Family::Legacy), &seed()).is_err());
    assert!(job::legacy_nonce_job(&legacy, &template(Family::Pins), &seed()).is_err());
    assert!(reference::pins(&pins_lock(2), &template(Family::Legacy), &seed(), 0, 1).is_err());
    let mut tx = template(Family::Legacy).tx(&nonce_at(&SEED, 0));
    tx.input.push(tx.input[0].clone());
    assert!(job::legacy_subset_job(&legacy, &tx, 1, &[]).is_err());
}

#[test]
fn job_bytes_refuse_zero_picks_and_misplaced_midstates() {
    let lock = legacy_lock(3);
    let tx = template(Family::Legacy).tx(&nonce_at(&SEED, 0));
    let (j, _) = job::legacy_subset_job(&lock, &tx, 1, &[]).unwrap();
    let Body::LegacySubset(s) = &j.body else {
        panic!()
    };
    let mut zero = j.clone();
    if let Body::LegacySubset(b) = &mut zero.body {
        b.picks = 0;
    }
    assert!(Job::from_bytes(&zero.to_bytes()).is_err());
    let mut off = j.clone();
    if let Body::LegacySubset(b) = &mut off.body {
        b.mid_at[1] += 64;
    }
    assert!(Job::from_bytes(&off.to_bytes()).is_err());
    let mut early = j.clone();
    if let Body::LegacySubset(b) = &mut early.body {
        let last = b.mid_at.len() - 1;
        b.mid_at[last] = b.mid_at[last].saturating_sub(64);
    }
    assert!(s.mid_at.len() > 2 && Job::from_bytes(&early.to_bytes()).is_err());

    let pins = job::pins_nonce_job(&pins_lock(2), &template(Family::Pins), &seed()).unwrap();
    let mut twice = pins.clone();
    if let Body::PinsNonce(b) = &mut twice.body {
        b.order[1] = b.order[0];
    }
    assert!(Job::from_bytes(&twice.to_bytes()).is_err());
}

#[test]
fn decoded_job_with_nonzero_slot_bytes_agrees_with_definition() {
    let poison_slot = |t: &mut job::Template| {
        let s = t.slot as usize;
        t.tail[s..s + 32].fill(0xff);
    };

    // Pins: outputs (slot 42) and at least one digest cross a 64-byte block boundary.
    let mut pins = job::pins_nonce_job(&pins_lock(6), &template(Family::Pins), &seed()).unwrap();
    let mut pins_crosses = false;
    if let Body::PinsNonce(b) = &mut pins.body {
        pins_crosses |= b.outputs.slot > 32 && b.outputs.slot < 64;
        poison_slot(&mut b.outputs);
        for d in &mut b.digests {
            pins_crosses |= d.slot > 32 && d.slot < 64;
            poison_slot(d);
        }
    }
    assert!(
        pins_crosses,
        "pins template slot must cross a 64-byte block boundary"
    );
    let pins_decoded = Job::from_bytes(&pins.to_bytes()).unwrap();

    // Legacy nonce: also force a block-crossing nonzero slot if needed.
    let mut legacy =
        job::legacy_nonce_job(&legacy_lock(5), &template(Family::Legacy), &seed()).unwrap();
    if let Body::LegacyNonce(b) = &mut legacy.body {
        poison_slot(&mut b.w);
        poison_slot(&mut b.v);
    }
    let legacy_decoded = Job::from_bytes(&legacy.to_bytes()).unwrap();

    for j in [&pins_decoded, &legacy_decoded] {
        for threads in [1, 4] {
            let w = wide(j);
            assert_eq!(scan(&w, 0, 512, threads), by_definition(&w, 0, 512));
            let o = open_to(j, U256::pow2(251));
            let got = scan(&o, 0, 2_000, threads);
            assert!(!got.is_empty());
            assert_eq!(got, by_definition(&o, 0, 2_000));
        }
    }
}

#[test]
fn cpu_cancel_mid_batch_preserves_completed_prefix_and_hits() {
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let j = open_to(
        &job::pins_nonce_job(&lock, &tpl, &seed()).unwrap(),
        U256::pow2(251),
    );
    let batch = 1u64 << 23;
    let cpu = Cpu(opts(4, batch, 1 << 20));
    let control = Arc::new(Control::new());
    let watcher = Arc::clone(&control);
    let h = std::thread::spawn(move || {
        while watcher.done() < 150_000 {
            std::thread::yield_now();
        }
        watcher.cancel();
    });
    let scanned = cpu.scan(&j, 0, batch, &control).unwrap();
    h.join().unwrap();
    assert!(scanned.stopped, "cancel mid-batch must mark scan stopped");
    assert!(
        scanned.next > 0 && scanned.next < batch,
        "completed contiguous prefix must advance past batch start (got {})",
        scanned.next
    );
    assert!(
        !scanned.hits.is_empty(),
        "candidates inside the completed prefix must not be discarded"
    );
    assert_eq!(
        scanned.hits,
        by_definition(&j, 0, scanned.next),
        "returned hits must match Job::try_index across [0, next)"
    );

    // End-to-end search::pins_on with a large batch checkpoints at the completed prefix and resumes
    // to the exact reference spend.
    let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    let control2 = Arc::new(Control::new());
    let watcher2 = Arc::clone(&control2);
    let h2 = std::thread::spawn(move || {
        while watcher2.done() == 0 {
            std::thread::yield_now();
        }
        watcher2.cancel();
    });
    let first = search::pins_on(
        &cpu,
        &lock,
        &tpl,
        &seed(),
        None,
        &control2,
        search::MAX_NONCES,
    )
    .unwrap();
    h2.join().unwrap();
    match first {
        Outcome::Found(got) => {
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
        Outcome::Cancelled(ckp) => {
            assert!(
                ckp.next_k > 0,
                "checkpoint must keep completed prefix, not rewind to 0"
            );
            let Outcome::Found(got) = search::pins_on(
                &cpu,
                &lock,
                &tpl,
                &seed(),
                Some(&ckp),
                &Control::new(),
                search::MAX_NONCES,
            )
            .unwrap() else {
                panic!("resumed search must find the spend");
            };
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
        Outcome::Exhausted(_) => panic!("unexpected exhaustion"),
    }
}
