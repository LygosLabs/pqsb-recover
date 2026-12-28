//! The dev spend modes (`fresh-aligned`, `two-level`) against `fresh`: their jobs as bytes, the fast rounds try by try
//! against the definition, the search against the plain search (whatever the threads, batches and stops, across a
//! `two-level` epoch's end), checkpoints that carry the mode, and whole spends that pass the gate, Core's own script
//! check and Core's relay rules. Each runs for every pins kind: `pins-80`, the experimental multi-pins v1
//! `mpins-80-dev` and tags over groups `tags-80`, whose acceptance is another predicate
//! over the same digests, so the mode (how each try's digests move) carries over.
//! docs/business-logic/quantum-vaults.md, Experimental spend modes.
#![cfg(all(feature = "search", not(target_arch = "wasm32")))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::panic,
    reason = "test code over fixed small inputs"
)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::interp::Flags;
use lygos_qsb::job::{self, Hit, Job, Window};
use lygos_qsb::kind::{test_lengths, Family, LockKind};
use lygos_qsb::pins::PinsLock;
use lygos_qsb::search::{self, Checkpoint, Control, Cpu, Engine, Options, Outcome, Scanned};
use lygos_qsb::spend::{
    self, aligned_pad, check_shape, check_shape_as, epoch_mask, epoch_salt, EpochWidth, Funding,
    SearchSeed, SpendMode, SpendTemplate, EPOCH_TRIES,
};
use lygos_qsb::u256::U256;
use lygos_qsb::{aes, gate, reference, QsbError};

use common::chain;

const SEED: [u8; 32] = [0x5a; 32];

/// Both `two-level` epoch widths: every new search's, and the one a search started before it keeps.
const WIDTHS: [EpochWidth; 2] = [EpochWidth::Bits28, EpochWidth::Bits32];

fn seed() -> SearchSeed {
    SearchSeed::saved(SEED)
}

fn funding() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([0x11; 32]),
        vout: 3,
    }
}

fn p2wpkh(fill: u8) -> ScriptBuf {
    let mut spk = vec![0x00, 0x14];
    spk.extend([fill; 20]);
    ScriptBuf::from_bytes(spk)
}

/// One P2WPKH payment, or a payment and change (two outputs move the nonce to another offset).
fn template(mode: SpendMode, outputs: usize) -> SpendTemplate {
    let outs = (0..outputs)
        .map(|i| TxOut {
            value: Amount::from_sat(30_000),
            script_pubkey: p2wpkh(0x22 + i as u8),
        })
        .collect();
    SpendTemplate::new(Family::Pins, funding(), 100_000, outs)
        .unwrap()
        .with_mode(mode)
        .unwrap()
}

fn pins_lock(fill: u8) -> PinsLock {
    let layout = test_lengths::pins();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// A multi-pins lock (`mpins-80-dev`) at test lengths.
fn mpins_lock(fill: u8) -> PinsLock {
    let layout = test_lengths::mpins();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// A tags-over-groups lock (`tags-80`) at test lengths.
fn tags_lock(fill: u8) -> PinsLock {
    let layout = test_lengths::tags();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// Each pins kind's lock at test lengths, by name: the modes are tested on each.
fn locks(fill: u8) -> [(&'static str, PinsLock); 3] {
    [
        ("pins", pins_lock(fill)),
        ("mpins", mpins_lock(fill)),
        ("tags", tags_lock(fill)),
    ]
}

fn opts(threads: usize, nonce_batch: u64) -> Options {
    Options {
        threads,
        nonce_batch,
        subset_batch: 1,
        ..Options::default()
    }
}

fn wide(job: &Job) -> Job {
    let mut j = job.clone();
    j.windows.fill(Window {
        bound: U256::ZERO.overflowing_sub(&U256::ONE).0,
        floor: U256::ZERO,
    });
    j
}

fn open_to(job: &Job, bound: U256) -> Job {
    let mut j = job.clone();
    j.windows.fill(Window {
        bound,
        floor: U256::ZERO,
    });
    j
}

fn by_definition(job: &Job, from: u64, to: u64) -> Vec<Hit> {
    (from..to).filter_map(|i| job.try_index(i)).collect()
}

fn scan(job: &Job, from: u64, to: u64, threads: usize) -> Vec<Hit> {
    search::scan(job, from, to, &Control::new(), &opts(threads, 1))
        .unwrap()
        .unwrap()
}

/// The job of each mode, at epoch `epoch` for `two-level`.
fn job_of(lock: &PinsLock, tpl: &SpendTemplate, epoch: u64) -> Job {
    match tpl.mode() {
        SpendMode::TwoLevel => job::pins_epoch_job(lock, tpl, &seed(), epoch).unwrap(),
        _ => job::pins_nonce_job(lock, tpl, &seed()).unwrap(),
    }
}

#[test]
fn ids_parse_and_legacy_takes_only_fresh() {
    for m in SpendMode::ALL {
        assert_eq!(SpendMode::from_id(m.id()).unwrap(), m);
        assert_eq!(SpendMode::from_byte(m.byte()), Some(m));
    }
    assert!(SpendMode::from_id("fast").is_err());
    let legacy = SpendTemplate::new(
        Family::Legacy,
        funding(),
        100_000,
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: p2wpkh(0x22),
        }],
    )
    .unwrap();
    assert!(legacy.clone().with_mode(SpendMode::TwoLevel).is_err());
    assert!(legacy.clone().with_mode(SpendMode::FreshAligned).is_err());
    assert!(legacy.with_mode(SpendMode::Fresh).is_ok());
}

/// A legacy search runs only in the fresh mode, whatever a caller did to a template after `with_mode`: a SegWit
/// template in a dev mode relabelled legacy is refused at the legacy job, and the legacy search with it.
#[test]
fn a_legacy_job_refuses_a_dev_mode_template() {
    let layout = test_lengths::legacy();
    let lock = lygos_qsb::legacy::LegacyLock::new(
        layout.clone(),
        derive::fixtures::legacy(&VaultKey([9; 32]), &layout).unwrap(),
    )
    .unwrap();
    for mode in [SpendMode::FreshAligned, SpendMode::TwoLevel] {
        let mut tpl = template(mode, 1);
        tpl.family = Family::Legacy;
        assert_eq!(tpl.mode(), mode);
        assert!(
            job::legacy_nonce_job(&lock, &tpl, &seed()).is_err(),
            "{mode}"
        );
        assert!(
            search::legacy(
                &lock,
                &tpl,
                &seed(),
                None,
                &Control::new(),
                &opts(1, 1 << 8)
            )
            .is_err(),
            "{mode}"
        );
    }
    let mut fresh = template(SpendMode::Fresh, 1);
    fresh.family = Family::Legacy;
    assert!(job::legacy_nonce_job(&lock, &fresh, &seed()).is_ok());
}

/// The aligned script is one direct push up to a 43-byte pad (75 bytes pushed), and refuses a longer one.
#[test]
fn the_aligned_script_is_one_direct_push() {
    let script = spend::aligned_nonce_script(spend::MAX_ALIGNED_PAD, &[7; 32]);
    assert_eq!(script.as_bytes()[1], 75);
    assert_eq!(script.len(), 2 + 75);
    let past = std::panic::catch_unwind(|| {
        spend::aligned_nonce_script(spend::MAX_ALIGNED_PAD + 1, &[7; 32])
    });
    assert!(past.is_err());
}

/// The aligned pad starts the nonce on a block boundary of the serialized outputs, or leaves it where it already
/// ends in the last block; the script stays a single push within Core's 83-byte data carrier limit.
#[test]
fn the_aligned_nonce_starts_a_block() {
    for len in 0..400 {
        let pad = aligned_pad(len);
        let at = len + 11 + pad;
        assert!(pad <= 40, "pad {pad} at {len}");
        assert!(at.is_multiple_of(64) || at % 64 + 32 + 9 <= 64, "len {len}");
        assert!(2 + pad + 32 <= 83);
    }
    for outputs in [1, 2, 3] {
        let tpl = template(SpendMode::FreshAligned, outputs);
        let tx = tpl.tx(&[7; 32]);
        let outs = lygos_qsb::tx::outputs_bytes(&tx.output);
        let at = outs.len() - 32;
        assert_eq!(&outs[at..], &[7; 32]);
        assert!(at.is_multiple_of(64) || at % 64 + 32 + 9 <= 64);
        assert_eq!(
            check_shape_as(&tx, Family::Pins, funding(), SpendMode::FreshAligned).unwrap(),
            [7; 32]
        );
        if tpl.aligned_pad() > 0 {
            assert!(
                check_shape(&tx, Family::Pins, funding()).is_err(),
                "fresh refuses the pad"
            );
            assert_eq!(SpendMode::of_tx(&tx, Family::Pins), SpendMode::FreshAligned);
        }
    }
}

/// Each mode's shape is strict about everything but what the mode moves.
#[test]
fn each_mode_relaxes_only_what_it_moves() {
    let fresh = template(SpendMode::Fresh, 1);
    let two = template(SpendMode::TwoLevel, 1);
    let aligned = template(SpendMode::FreshAligned, 1);
    assert!(aligned.aligned_pad() > 0, "one P2WPKH payment needs a pad");
    // A locktime: two-level only, and only with final sequences.
    let lt = two.tx_with(&[1; 32], 600_000_000);
    assert_eq!(
        check_shape_as(&lt, Family::Pins, funding(), SpendMode::TwoLevel).unwrap(),
        [1; 32]
    );
    assert!(check_shape(&lt, Family::Pins, funding()).is_err());
    assert!(check_shape_as(&lt, Family::Pins, funding(), SpendMode::FreshAligned).is_err());
    assert!(check_shape_as(&lt, Family::Legacy, funding(), SpendMode::TwoLevel).is_err());
    assert_eq!(SpendMode::of_tx(&lt, Family::Pins), SpendMode::TwoLevel);
    let mut seq = lt.clone();
    seq.input[0].sequence = bitcoin::Sequence(0xffff_fffe);
    assert!(check_shape_as(&seq, Family::Pins, funding(), SpendMode::TwoLevel).is_err());
    // The padded OP_RETURN: fresh-aligned only, the pad exact and zero.
    let pad = aligned.tx(&[2; 32]);
    assert!(check_shape_as(&pad, Family::Pins, funding(), SpendMode::TwoLevel).is_err());
    let mut dirty = pad.clone();
    let mut b = dirty.output[1].script_pubkey.to_bytes();
    b[3] = 1;
    dirty.output[1].script_pubkey = ScriptBuf::from_bytes(b);
    assert!(check_shape_as(&dirty, Family::Pins, funding(), SpendMode::FreshAligned).is_err());
    let mut longer = pad.clone();
    let mut b = longer.output[1].script_pubkey.to_bytes();
    b[1] += 1;
    b.insert(2, 0);
    longer.output[1].script_pubkey = ScriptBuf::from_bytes(b);
    assert!(check_shape_as(&longer, Family::Pins, funding(), SpendMode::FreshAligned).is_err());
    let mut locked = pad.clone();
    locked.lock_time = bitcoin::absolute::LockTime::from_consensus(5);
    assert!(check_shape_as(&locked, Family::Pins, funding(), SpendMode::FreshAligned).is_err());
    // The rest is as strict as fresh in every mode.
    for (tpl, mode) in [
        (&fresh, SpendMode::Fresh),
        (&two, SpendMode::TwoLevel),
        (&aligned, SpendMode::FreshAligned),
    ] {
        let tx = tpl.tx(&[3; 32]);
        assert!(check_shape_as(&tx, Family::Pins, funding(), mode).is_ok());
        let mut v = tx.clone();
        v.version = bitcoin::transaction::Version(1);
        assert!(check_shape_as(&v, Family::Pins, funding(), mode).is_err());
        let mut two_in = tx.clone();
        two_in.input.push(two_in.input[0].clone());
        assert!(check_shape_as(&two_in, Family::Pins, funding(), mode).is_err());
        let mut value = tx.clone();
        value.output.last_mut().unwrap().value = Amount::from_sat(1);
        assert!(check_shape_as(&value, Family::Pins, funding(), mode).is_err());
        let mut other = tx.clone();
        other.input[0].previous_output.vout = 4;
        assert!(check_shape_as(&other, Family::Pins, funding(), mode).is_err());
    }
}

/// `tx_at` is the definition of a search index in each mode.
#[test]
fn a_search_index_names_its_transaction() {
    let s = seed();
    let fresh = template(SpendMode::Fresh, 1).tx_at(&s, 9);
    assert_eq!(
        fresh.output[1].script_pubkey.as_bytes()[2..],
        spend::nonce_at(&SEED, 9)
    );
    let aligned = template(SpendMode::FreshAligned, 1).tx_at(&s, 9);
    let b = aligned.output[1].script_pubkey.to_bytes();
    assert_eq!(b[b.len() - 32..], aes::aligned_nonce(&SEED, 9));
    // A new search's template is 2^28 wide: index k is rank k mod 2^28 of epoch k >> 28.
    assert_eq!(template(SpendMode::TwoLevel, 1).width(), EpochWidth::Bits28);
    for width in WIDTHS {
        let tpl = template(SpendMode::TwoLevel, 1).with_width(width);
        let k = (3 << width.bits()) | 0x4d;
        assert_eq!(width.split(k), (3, 0x4d));
        let two = tpl.tx_at(&s, k);
        assert_eq!(
            two.output[1].script_pubkey.as_bytes()[2..],
            epoch_salt(&SEED, 3)
        );
        assert_eq!(
            two.lock_time.to_consensus_u32(),
            0x4d ^ epoch_mask(&SEED, 3)
        );
        // The last rank of an epoch, and the next epoch's first.
        let last = tpl.tx_at(&s, (4 << width.bits()) - 1);
        assert_eq!(
            last.lock_time.to_consensus_u32(),
            u32::try_from(width.tries() - 1).unwrap() ^ epoch_mask(&SEED, 3)
        );
        let next = tpl.tx_at(&s, 4 << width.bits());
        assert_eq!(
            next.output[1].script_pubkey.as_bytes()[2..],
            epoch_salt(&SEED, 4)
        );
        assert_eq!(next.lock_time.to_consensus_u32(), epoch_mask(&SEED, 4));
    }
    // The same index names another epoch at each width; the mask stays 32 bits at 2^28.
    let k = (3 << 32) | 0x4d;
    let narrow = template(SpendMode::TwoLevel, 1).tx_at(&s, k);
    assert_eq!(
        narrow.output[1].script_pubkey.as_bytes()[2..],
        epoch_salt(&SEED, 3 << 4)
    );
    assert_eq!(
        narrow.lock_time.to_consensus_u32(),
        0x4d ^ epoch_mask(&SEED, 3 << 4)
    );
    assert!((0..64).any(|e| epoch_mask(&SEED, e) >> 28 != 0));
    assert_ne!(epoch_salt(&SEED, 3), epoch_salt(&SEED, 4));
    assert_ne!(epoch_salt(&SEED, 0), spend::nonce_at(&SEED, 0));
}

#[test]
fn mode_job_bytes_round_trip() {
    let lock = pins_lock(2);
    for (mode, outs) in [
        (SpendMode::FreshAligned, 1),
        (SpendMode::FreshAligned, 2),
        (SpendMode::TwoLevel, 1),
    ] {
        let tpl = template(mode, outs);
        let j = job_of(&lock, &tpl, 5);
        let b = j.to_bytes();
        let back = Job::from_bytes(&b).unwrap();
        assert_eq!(back, j);
        assert_eq!(back.mode(), j.mode());
        assert!(Job::from_bytes(&b[..b.len() - 1]).is_err());
        let mut tag = b.clone();
        tag[16] ^= 1;
        assert!(Job::from_bytes(&tag).is_err());
    }
    let fresh = job_of(&lock, &template(SpendMode::Fresh, 1), 0);
    let aligned = job_of(&lock, &template(SpendMode::FreshAligned, 1), 0);
    assert_eq!(fresh.mode(), job::MODE_PINS_NONCE);
    assert_eq!(aligned.mode(), job::MODE_PINS_ALIGNED);
    assert_eq!(
        job_of(&lock, &template(SpendMode::TwoLevel, 1), 0).mode(),
        job::MODE_PINS_EPOCH
    );
    assert_ne!(fresh.id(), aligned.id());
    assert!(job::pins_nonce_job(&lock, &template(SpendMode::TwoLevel, 1), &seed()).is_err());
    assert!(job::pins_epoch_job(&lock, &template(SpendMode::Fresh, 1), &seed(), 0).is_err());
    // An epoch's tries end at 2^32.
    let e = job_of(&lock, &template(SpendMode::TwoLevel, 1), 0);
    assert_eq!(e.space(), EPOCH_TRIES);
    assert!(wide(&e).try_index(EPOCH_TRIES).is_none());
    assert!(wide(&e).try_index(EPOCH_TRIES - 1).is_some());
}

/// The job's try is the transaction's: a wide-open job hits at every index, and each hit's digests are those of the
/// transaction `tx_at` names.
#[test]
fn a_try_is_the_transactions_digests() {
    for (name, lock) in locks(4) {
        for (mode, outs) in [
            (SpendMode::FreshAligned, 1),
            (SpendMode::FreshAligned, 2),
            (SpendMode::TwoLevel, 1),
            (SpendMode::TwoLevel, 2),
        ] {
            let tpl = template(mode, outs);
            let epoch = 2;
            let j = job_of(&lock, &tpl, epoch);
            let start = if mode == SpendMode::TwoLevel {
                epoch << tpl.width().bits()
            } else {
                0
            };
            for i in [0u64, 1, 1000, 77_777] {
                let tx = tpl.tx_at(&seed(), start + i);
                let dig = lock.public().digests(&tx, tpl.amount).unwrap();
                let body_digests: Vec<[u8; 32]> = match &j.body {
                    job::Body::PinsNonce(p) => {
                        let n = p.prf.nonce(&p.seed, i);
                        let outs = p.outputs.digest(&n);
                        p.digests.iter().map(|t| t.digest(&outs)).collect()
                    }
                    job::Body::PinsEpoch(e) => {
                        let v = e.value_at(i as u32);
                        e.digests.iter().map(|t| t.digest(&v)).collect()
                    }
                    _ => unreachable!(),
                };
                assert_eq!(body_digests, dig, "{name} {mode} try {i}");
            }
        }
    }
}

#[test]
fn the_fast_rounds_agree_with_the_definition_for_each_mode() {
    for (name, lock) in locks(6) {
        let cases = [
            (template(SpendMode::FreshAligned, 1), 0u64, 0, 3_000),
            (
                template(SpendMode::FreshAligned, 2),
                0,
                u64::MAX - 2_000,
                u64::MAX,
            ),
            (template(SpendMode::TwoLevel, 1), 0, 0, 3_000),
            (template(SpendMode::TwoLevel, 2), 7, 1_000_000, 1_003_000),
            // The end of an epoch: the scan stops at 2^32.
            (
                template(SpendMode::TwoLevel, 1),
                1,
                EPOCH_TRIES - 2_001,
                EPOCH_TRIES,
            ),
        ];
        for (tpl, epoch, from, to) in &cases {
            let j = job_of(&lock, tpl, *epoch);
            for threads in [1, 7] {
                assert_eq!(scan(&j, *from, *to, threads), by_definition(&j, *from, *to));
                let w = wide(&j);
                let all = scan(&w, *from, *to, threads);
                assert_eq!(all.len() as u64, to - from, "{} every try", tpl.mode());
                assert_eq!(all, by_definition(&w, *from, *to));
                for bits in [244, 248, 251] {
                    let o = open_to(&j, U256::pow2(bits));
                    let some = scan(&o, *from, *to, threads);
                    assert_eq!(
                        some,
                        by_definition(&o, *from, *to),
                        "{} windows of 2^{bits}",
                        tpl.mode()
                    );
                    if bits == 251 {
                        assert!(!some.is_empty(), "{name}");
                    }
                }
            }
        }
    }
}

#[test]
fn the_search_finds_the_plain_searchs_spend_in_each_mode() {
    for mode in SpendMode::ALL {
        for ((name, lock), outs) in locks(1).into_iter().chain(locks(8)).zip([1, 1, 2, 2]) {
            let tpl = template(mode, outs);
            let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
                .unwrap()
                .unwrap();
            for o in [opts(1, 1 << 12), opts(16, 333)] {
                let Outcome::Found(got) =
                    search::pins(&lock, &tpl, &seed(), None, &Control::new(), &o).unwrap()
                else {
                    panic!("not cancelled")
                };
                assert_eq!(
                    (got.k, &got.tx, &got.sol),
                    (want.k, &want.tx, &want.sol),
                    "{name} {mode}"
                );
            }
        }
    }
}

/// The checkpoint id the search gives a mode.
fn checkpoint_at(lock: &PinsLock, tpl: &SpendTemplate, next_k: u64) -> Checkpoint {
    let id = match tpl.mode() {
        SpendMode::TwoLevel => job::pins_epoch_job(lock, tpl, &seed(), 0).unwrap().id(),
        _ => job::pins_nonce_job(lock, tpl, &seed()).unwrap().id(),
    };
    Checkpoint {
        job: id,
        mode: tpl.mode(),
        width: (tpl.mode() == SpendMode::TwoLevel).then(|| tpl.width()),
        next_k,
        stage: None,
        done: next_k,
    }
}

/// A `two-level` search resumed near an epoch's end scans to it, rolls to the next epoch's salt and mask, and finds
/// the plain search's spend there.
#[test]
fn a_two_level_search_rolls_into_the_next_epoch() {
    let lock = pins_lock(3);
    for width in WIDTHS {
        let tpl = template(SpendMode::TwoLevel, 1).with_width(width);
        let start = width.tries() - 3;
        let want = reference::pins(&lock, &tpl, &seed(), start, 1_000_000)
            .unwrap()
            .unwrap();
        // Searched from inside epoch 0's last tries; the spend this fixture finds lies in epoch 1.
        assert!(
            want.k >= width.tries(),
            "the fixture's spend is past the epoch's end"
        );
        assert_eq!(width.split(want.k).0, 1);
        assert_eq!(
            want.tx.output[1].script_pubkey.as_bytes()[2..],
            epoch_salt(&SEED, 1)
        );
        for o in [opts(1, 1 << 12), opts(8, 5)] {
            let c = checkpoint_at(&lock, &tpl, start);
            let Outcome::Found(got) =
                search::pins(&lock, &tpl, &seed(), Some(&c), &Control::new(), &o).unwrap()
            else {
                panic!("not cancelled")
            };
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
    }
}

#[test]
fn a_paused_search_resumes_in_its_mode() {
    for ((name, lock), mode) in locks(1).into_iter().chain(locks(1)).zip([
        SpendMode::FreshAligned,
        SpendMode::FreshAligned,
        SpendMode::TwoLevel,
        SpendMode::TwoLevel,
    ]) {
        let tpl = template(mode, 1);
        let want = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
            .unwrap()
            .unwrap();
        let o = opts(4, 16);
        let got = chain(10, o, |e, c, control| {
            if let Some(c) = c {
                assert_eq!(c.mode, mode);
            }
            search::pins_on(e, &lock, &tpl, &seed(), c, control, o.max_nonces).unwrap()
        });
        assert_eq!((got.k, &got.sol), (want.k, &want.sol), "{name} {mode}");
    }
}

#[test]
fn checkpoints_carry_the_mode_and_old_ones_load_as_fresh() {
    let lock = pins_lock(1);
    let fresh = template(SpendMode::Fresh, 1);
    let control = Control::new();
    control.cancel();
    let o = opts(2, 64);
    let Outcome::Cancelled(c) = search::pins(&lock, &fresh, &seed(), None, &control, &o).unwrap()
    else {
        panic!("cancelled before it began")
    };
    // A fresh checkpoint is today's bytes: version 1, no mode byte; and those bytes load as fresh.
    let b = c.to_bytes();
    assert_eq!(&b[..8], b"LQSBCKP1");
    assert_eq!(b.len(), 8 + 32 + 8 + 8 + 1);
    assert_eq!(Checkpoint::from_bytes(&b).unwrap().mode, SpendMode::Fresh);
    // Another mode's checkpoint never resumes this one, nor this one another.
    for mode in [SpendMode::FreshAligned, SpendMode::TwoLevel] {
        let tpl = template(mode, 1).with_width(EpochWidth::Bits32);
        let mut c2 = checkpoint_at(&lock, &tpl, (5 << 32) | 9);
        let b2 = c2.to_bytes();
        assert_eq!(&b2[..8], b"LQSBCKP2");
        let back = Checkpoint::from_bytes(&b2).unwrap();
        assert_eq!(back, c2);
        assert_eq!(back.epoch(), (5, 9));
        assert!(search::pins(&lock, &fresh, &seed(), Some(&back), &Control::new(), &o).is_err());
        assert!(search::pins(&lock, &tpl, &seed(), Some(&c), &Control::new(), &o).is_err());
        c2.mode = SpendMode::Fresh;
        assert!(search::pins(&lock, &tpl, &seed(), Some(&c2), &Control::new(), &o).is_err());
        // A version 2 checkpoint that names fresh, or an unknown mode, is refused.
        let mut bad = b2.clone();
        *bad.last_mut().unwrap() = 0;
        assert!(Checkpoint::from_bytes(&bad).is_err());
        *bad.last_mut().unwrap() = 9;
        assert!(Checkpoint::from_bytes(&bad).is_err());
    }
}

/// A new `two-level` search runs at `2^28`: the spend it finds past epoch 0 carries epoch `k >> 28`'s salt and the
/// locktime `(k mod 2^28) ^ mask`, the mask a full 32-bit value; and its checkpoints carry the width.
#[test]
fn a_new_two_level_search_runs_at_2_28() {
    let lock = pins_lock(5);
    let tpl = template(SpendMode::TwoLevel, 1);
    assert_eq!(tpl.width(), EpochWidth::Bits28);
    // From two epochs in, near the end of epoch 2, so the spend lies in epoch 2 or 3.
    let start = (3 << 28) - 5;
    let c = checkpoint_at(&lock, &tpl, start);
    let Outcome::Found(got) = search::pins(
        &lock,
        &tpl,
        &seed(),
        Some(&c),
        &Control::new(),
        &opts(4, 64),
    )
    .unwrap() else {
        panic!("not found")
    };
    let want = reference::pins(&lock, &tpl, &seed(), start, 1_000_000)
        .unwrap()
        .unwrap();
    assert_eq!((got.k, &got.tx), (want.k, &want.tx));
    let (epoch, rank) = (got.k >> 28, got.k & ((1 << 28) - 1));
    assert!(epoch >= 2, "the spend lies past epoch 1");
    assert_eq!(
        got.tx.output[1].script_pubkey.as_bytes()[2..],
        epoch_salt(&SEED, epoch)
    );
    assert_eq!(
        u64::from(got.tx.lock_time.to_consensus_u32()),
        rank ^ u64::from(epoch_mask(&SEED, epoch))
    );
    // A stopped new search's checkpoint names its width, under version 3.
    let control = Control::new();
    control.cancel();
    let Outcome::Cancelled(c) =
        search::pins(&lock, &tpl, &seed(), Some(&c), &control, &opts(2, 64)).unwrap()
    else {
        panic!("cancelled before it began")
    };
    assert_eq!(c.width, Some(EpochWidth::Bits28));
    let b = c.to_bytes();
    assert_eq!(&b[..8], b"LQSBCKP3");
    assert_eq!(*b.last().unwrap(), 28);
    assert_eq!(Checkpoint::from_bytes(&b).unwrap(), c);
    assert_eq!(c.epoch(), (2, (1 << 28) - 5));
}

/// The bytes a build before the narrower width wrote for a stopped `two-level` search: version 2, mode byte 2, no
/// width.
fn old_two_level_checkpoint(job: [u8; 32], next_k: u64, done: u64) -> Vec<u8> {
    let mut b = b"LQSBCKP2".to_vec();
    b.extend_from_slice(&job);
    b.extend_from_slice(&next_k.to_le_bytes());
    b.extend_from_slice(&done.to_le_bytes());
    b.push(0);
    b.push(2);
    b
}

/// A `two-level` checkpoint stored before the width reads as `2^32`, resumes only at `2^32`, and releases the spend the
/// uninterrupted `2^32` search releases (across epoch 0's end at `2^32`, which at `2^28` would be epoch 15); a
/// `2^28` checkpoint never resumes a `2^32` search; and version 3 holds only a `two-level` width other than `2^32`.
#[test]
fn an_old_two_level_checkpoint_resumes_at_2_32() {
    let lock = pins_lock(3);
    let old = template(SpendMode::TwoLevel, 1).with_width(EpochWidth::Bits32);
    let new = template(SpendMode::TwoLevel, 1);
    let start = EPOCH_TRIES - 3;
    let id = job::pins_epoch_job(&lock, &old, &seed(), 0).unwrap().id();
    // Epoch 0's job is the same at either width: the width is the checkpoint's, not the id's.
    assert_eq!(
        id,
        job::pins_epoch_job(&lock, &new, &seed(), 0).unwrap().id()
    );
    let b = old_two_level_checkpoint(id, start, 7);
    let c = Checkpoint::from_bytes(&b).unwrap();
    assert_eq!(c.mode, SpendMode::TwoLevel);
    assert_eq!(c.width, Some(EpochWidth::Bits32));
    assert_eq!(c.epoch(), (0, EPOCH_TRIES - 3));
    // Written back, it is the same bytes.
    assert_eq!(c.to_bytes(), b);
    let want = reference::pins(&lock, &old, &seed(), start, 1_000_000)
        .unwrap()
        .unwrap();
    assert!(want.k >= EPOCH_TRIES);
    for o in [opts(1, 1 << 12), opts(8, 5)] {
        let Outcome::Found(got) =
            search::pins(&lock, &old, &seed(), Some(&c), &Control::new(), &o).unwrap()
        else {
            panic!("not found")
        };
        assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        // Its spend is epoch 1's at 2^32, and rebuilt from k at 2^32.
        assert_eq!(
            got.tx.output[1].script_pubkey.as_bytes()[2..],
            epoch_salt(&SEED, 1)
        );
        assert_eq!(old.tx_at(&seed(), got.k), got.tx);
        assert_ne!(new.tx_at(&seed(), got.k), got.tx);
    }
    // Never resumed at the other width, either way.
    let o = opts(2, 64);
    assert!(search::pins(&lock, &new, &seed(), Some(&c), &Control::new(), &o).is_err());
    let c28 = checkpoint_at(&lock, &new, 9);
    assert!(search::pins(&lock, &old, &seed(), Some(&c28), &Control::new(), &o).is_err());
    let mut none = c.clone();
    none.width = None;
    assert!(search::pins(&lock, &old, &seed(), Some(&none), &Control::new(), &o).is_err());
    // Version 3 with the 2^32 width, an unknown width, or another mode is refused.
    let b3 = c28.to_bytes();
    for (at, byte) in [(b3.len() - 1, 32u8), (b3.len() - 1, 30), (b3.len() - 2, 1)] {
        let mut bad = b3.clone();
        bad[at] = byte;
        assert!(Checkpoint::from_bytes(&bad).is_err(), "{at} {byte}");
    }
    assert!(Checkpoint::from_bytes(&b3[..b3.len() - 1]).is_err());
}

/// Core's relay rules a pins spend meets besides its scripts (`IsStandardTx`, `IsFinalTx` for the next block, Core
/// 26 to 28): a standard version, the weight, one input with no scriptSig, standard outputs with one `OP_RETURN` of at
/// most 83 bytes all pushes, no dust, and final.
fn relays(tx: &Transaction, tip_height: u32, mtp: u32) -> Result<(), String> {
    if !(1..=3).contains(&tx.version.0) {
        return Err("version".into());
    }
    if tx.weight().to_wu() > 400_000 {
        return Err("tx-size".into());
    }
    if tx.input.iter().any(|i| !i.script_sig.is_empty()) {
        return Err("scriptsig".into());
    }
    let mut nulldata = 0;
    for o in &tx.output {
        let s = &o.script_pubkey;
        if s.is_op_return() {
            nulldata += 1;
            if s.len() > 83
                || !s
                    .instructions()
                    .skip(1)
                    .all(|i| matches!(i, Ok(bitcoin::script::Instruction::PushBytes(_))))
            {
                return Err("scriptpubkey".into());
            }
        } else if !(s.is_p2wpkh() || s.is_p2wsh() || s.is_p2tr() || s.is_p2pkh() || s.is_p2sh()) {
            return Err("scriptpubkey".into());
        } else if o.value < s.minimal_non_dust() {
            return Err("dust".into());
        }
    }
    if nulldata > 1 {
        return Err("multi-op-return".into());
    }
    let lt = tx.lock_time.to_consensus_u32();
    let final_ = lt == 0
        || (if lt < 500_000_000 {
            lt < tip_height + 1
        } else {
            lt < mtp
        })
        || tx.input.iter().all(|i| i.sequence.0 == 0xffff_ffff);
    if !final_ {
        return Err("non-final".into());
    }
    Ok(())
}

fn core(tx: &Transaction, spk: &[u8], amount: u64) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    }
    .consensus_bits();
    bitcoinconsensus::verify_with_flags(spk, amount, &serialize(tx), None, 0, flags).is_ok()
}

/// Whole spends in each mode: search, sign, the gate in the mode, Core's script check, Core's relay rules. A
/// two-level spend relays whatever its locktime (a height far past the tip, a time far past the median), because its
/// sequence is final.
#[test]
fn a_spend_in_each_mode_passes_the_gate_core_and_relay() {
    for mode in SpendMode::ALL {
        for ((name, lock), outs) in locks(1).into_iter().chain(locks(5)).zip([1, 1, 2, 2]) {
            let tpl = template(mode, outs);
            let Outcome::Found(found) = search::pins(
                &lock,
                &tpl,
                &seed(),
                None,
                &Control::new(),
                &opts(4, 1 << 10),
            )
            .unwrap() else {
                panic!("found")
            };
            let spk = lock.public().script_pubkey();
            let f = Funding::unverified(
                funding(),
                TxOut {
                    value: Amount::from_sat(tpl.amount),
                    script_pubkey: ScriptBuf::from_bytes(spk.clone()),
                },
            );
            let signed = lock.assemble_as(&found.tx, &f, &found.sol, mode).unwrap();
            if mode != SpendMode::Fresh
                && SpendMode::of_tx(&signed, Family::Pins) != SpendMode::Fresh
            {
                assert!(
                    lock.assemble(&found.tx, &f, &found.sol).is_err(),
                    "fresh refuses a {mode} spend"
                );
            }
            let nonce = gate::verify_pins_as(lock.public(), &f, &signed, mode).unwrap();
            assert!(
                SpendMode::of_tx(&signed, Family::Pins) == mode
                    || signed.lock_time.to_consensus_u32() == 0
            );
            match mode {
                SpendMode::Fresh => {
                    assert_eq!(nonce, spend::nonce_at(&SEED, found.k));
                    assert!(gate::verify_pins(lock.public(), &f, &signed).is_ok());
                }
                SpendMode::FreshAligned => {
                    assert_eq!(nonce, aes::aligned_nonce(&SEED, found.k));
                    assert_eq!(
                        gate::verify_pins(lock.public(), &f, &signed).is_ok(),
                        tpl.aligned_pad() == 0
                    );
                }
                SpendMode::TwoLevel => {
                    assert_eq!(nonce, epoch_salt(&SEED, found.k >> 32));
                }
            }
            assert!(
                core(&signed, &spk, tpl.amount),
                "{name} {mode}: Core's script check"
            );
            relays(&signed, 900_000, 1_780_000_000).unwrap();
            if mode == SpendMode::TwoLevel {
                // Any locktime relays: heights and times past the tip, both extremes.
                for lt in [1u32, 499_999_999, 500_000_000, u32::MAX] {
                    let mut t = tpl.tx_with(&nonce, lt);
                    t.input[0].witness = signed.input[0].witness.clone();
                    relays(&t, 900_000, 1_780_000_000).unwrap();
                    assert!(check_shape_as(&t, Family::Pins, funding(), mode).is_ok());
                }
                // The locktime is signed: the witness does not carry to another one.
                let mut t = tpl.tx_with(&nonce, signed.lock_time.to_consensus_u32() ^ 1);
                t.input[0].witness = signed.input[0].witness.clone();
                assert!(gate::verify_pins_as(lock.public(), &f, &t, mode).is_err());
                assert!(!core(&t, &spk, tpl.amount));
            }
        }
    }
}

/// The fee bound covers the padded `OP_RETURN`: a fresh-aligned spend at pins-80 is never larger than the bound the
/// server holds it to, and the fresh bound is unchanged.
#[test]
fn the_fee_bound_covers_the_aligned_pad() {
    for kind in [LockKind::Pins80, LockKind::Mpins80Dev, LockKind::Tags80] {
        for outs in [1usize, 2, 3] {
            let scripts: Vec<ScriptBuf> = (0..outs).map(|i| p2wpkh(i as u8)).collect();
            let refs: Vec<&[u8]> = scripts.iter().map(|s| s.as_bytes()).collect();
            let fresh = kind.spend_vsize_bound(&refs).unwrap();
            let aligned = kind
                .spend_vsize_bound_as(&refs, SpendMode::FreshAligned)
                .unwrap();
            let two = kind
                .spend_vsize_bound_as(&refs, SpendMode::TwoLevel)
                .unwrap();
            assert_eq!(two, fresh);
            assert_eq!(
                kind.spend_vsize_bound_as(&refs, SpendMode::Fresh).unwrap(),
                fresh
            );
            let pad = spend::aligned_script_len(&refs) as u64 - 34;
            assert_eq!(aligned, fresh + pad, "{kind}");
        }
    }
}

/// The CPU engine behind a probe, for the order and resume tests of a `two-level` search: it can list its candidates
/// highest first (an engine's order is not trusted), stop at a chosen index of the search as an engine that pauses
/// part way through a batch does, and records each range of the search it scanned.
struct Probe {
    cpu: Cpu,
    /// The search's epoch width.
    width: EpochWidth,
    /// The epoch jobs' ids, by epoch: a job's epoch, so its range is read as the search's indices.
    epochs: Vec<[u8; 32]>,
    reverse: bool,
    stop_at: Option<u64>,
    scanned: Mutex<Vec<(u64, u64)>>,
}

impl Probe {
    fn new(lock: &PinsLock, tpl: &SpendTemplate, o: Options) -> Self {
        Self {
            cpu: Cpu(o),
            width: tpl.width(),
            epochs: (0..2).map(|e| job_of(lock, tpl, e).id()).collect(),
            reverse: false,
            stop_at: None,
            scanned: Mutex::new(Vec::new()),
        }
    }

    fn ranges(&self) -> Vec<(u64, u64)> {
        self.scanned.lock().unwrap().clone()
    }
}

impl Engine for Probe {
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError> {
        let id = job.id();
        let epoch = self.epochs.iter().position(|e| *e == id).unwrap() as u64;
        let base = epoch << self.width.bits();
        let to = to.min(self.width.tries()).max(from);
        let cut = match self.stop_at {
            Some(s) if s >= base + from && s < base + to => s - base,
            _ => to,
        };
        let mut got = self.cpu.scan(job, from, cut, control)?;
        self.scanned
            .lock()
            .unwrap()
            .push((base + from, base + got.next));
        if cut < to {
            got.stopped = true;
        }
        if self.reverse {
            got.hits.reverse();
        }
        Ok(got)
    }

    fn batches(&self) -> (u64, u64) {
        self.cpu.batches()
    }
}

/// Whether `ranges` cover `[from, to)` exactly: each index once, none outside.
fn tiles(ranges: &[(u64, u64)], from: u64, to: u64) -> bool {
    let mut r: Vec<(u64, u64)> = ranges.iter().copied().filter(|(a, b)| a < b).collect();
    r.sort_unstable();
    let mut at = from;
    for (a, b) in r {
        if a != at {
            return false;
        }
        at = b;
    }
    at == to
}

/// A small deterministic generator for the stop points.
fn xorshift(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

/// A `two-level` search releases the lowest index that passes, the first passing try in epoch order as the model
/// has it: the brute-force first passing index on a toy lock, whatever the threads and batches, and when one batch
/// holds two passing tries and the engine lists its candidates highest first.
#[test]
fn a_two_level_search_releases_the_lowest_passing_index() {
    for width in WIDTHS {
        let tpl = template(SpendMode::TwoLevel, 1).with_width(width);
        for (name, lock) in locks(1) {
            let first = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
                .unwrap()
                .unwrap();
            let second = reference::pins(&lock, &tpl, &seed(), first.k + 1, 1_000_000)
                .unwrap()
                .unwrap();
            for i in 0..first.k {
                assert!(
                    lock.try_tx(&tpl.tx_at(&seed(), i), tpl.amount)
                        .unwrap()
                        .is_none(),
                    "{name}: try {i} passes below the brute-force first"
                );
            }
            // One batch over both passing tries, its candidates listed highest first.
            for o in [opts(1, second.k + 1), opts(8, second.k + 1), opts(8, 97)] {
                let mut probe = Probe::new(&lock, &tpl, o);
                probe.reverse = true;
                let Outcome::Found(got) = search::pins_on(
                    &probe,
                    &lock,
                    &tpl,
                    &seed(),
                    None,
                    &Control::new(),
                    o.max_nonces,
                )
                .unwrap() else {
                    panic!("{name}: not found")
                };
                assert_eq!(
                    (got.k, &got.tx, &got.sol),
                    (first.k, &first.tx, &first.sol),
                    "{name}"
                );
                // Every index below it was scanned, once.
                assert!(tiles(&probe.ranges(), 0, probe.ranges().last().unwrap().1));
                assert!(probe.ranges().last().unwrap().1 > first.k);
            }
        }
    }
}

/// A `two-level` search stopped at random points, at batch boundaries and part way through a batch, by the engine
/// or by a cancel, and killed at random before it stored a checkpoint, resumes from its last stored checkpoint with
/// no gap and no repeat: the stored checkpoints' scans cover `[start, next_k)` exactly, each `next_k` lies at or below
/// the spend, and the spend released is the uninterrupted search's. Also from inside epoch 0's last tries, across
/// the epoch's end.
#[test]
fn a_killed_and_resumed_two_level_search_covers_each_index_once() {
    for width in WIDTHS {
        let tpl = template(SpendMode::TwoLevel, 1).with_width(width);
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for (name, lock) in locks(1) {
            for start in [0, width.tries() - 3] {
                let want = reference::pins(&lock, &tpl, &seed(), start, 1_000_000)
                    .unwrap()
                    .unwrap();
                for _ in 0..4 {
                    let mut stored = (start > 0).then(|| checkpoint_at(&lock, &tpl, start));
                    let mut covered: Vec<(u64, u64)> = Vec::new();
                    let mut slices = 0;
                    let got = loop {
                        slices += 1;
                        assert!(slices < 10_000, "{name}: the search never ends");
                        let at = stored.as_ref().map_or(0, |c| c.next_k);
                        let o = opts(
                            1 + (xorshift(&mut rng) % 4) as usize,
                            1 + xorshift(&mut rng) % 300,
                        );
                        let mut probe = Probe::new(&lock, &tpl, o);
                        let reach = 2 * (want.k + 1 - at) + 2;
                        probe.stop_at = Some(at + xorshift(&mut rng) % reach);
                        // Half the slices are also cancelled after some tries, wherever the scan stands then.
                        let step = xorshift(&mut rng)
                            .is_multiple_of(2)
                            .then(|| xorshift(&mut rng) % reach);
                        let control = Arc::new(Control::new());
                        let quit = Arc::new(AtomicBool::new(false));
                        let watcher = step.map(|step| {
                            let (control, quit) = (Arc::clone(&control), Arc::clone(&quit));
                            std::thread::spawn(move || {
                                while !quit.load(Ordering::Relaxed) {
                                    if control.done() >= step {
                                        control.cancel();
                                        return;
                                    }
                                    std::thread::yield_now();
                                }
                            })
                        });
                        let out = search::pins_on(
                            &probe,
                            &lock,
                            &tpl,
                            &seed(),
                            stored.as_ref(),
                            &control,
                            o.max_nonces,
                        )
                        .unwrap();
                        quit.store(true, Ordering::Relaxed);
                        if let Some(w) = watcher {
                            w.join().unwrap();
                        }
                        // Killed before it stored anything: its work is lost and done again.
                        if xorshift(&mut rng).is_multiple_of(3) {
                            continue;
                        }
                        covered.extend(probe.ranges());
                        match out {
                            Outcome::Found(found) => {
                                let end = covered.iter().map(|r| r.1).max().unwrap();
                                assert!(tiles(&covered, start, end), "{name}: {covered:?}");
                                assert!(found.k >= at && found.k < end);
                                break found;
                            }
                            Outcome::Cancelled(c) => {
                                let c = Checkpoint::from_bytes(&c.to_bytes()).unwrap();
                                assert!(c.next_k >= at, "{name}: a checkpoint went back");
                                assert!(
                                    c.next_k <= want.k,
                                    "{name}: a checkpoint passed the spend"
                                );
                                assert!(
                                    tiles(&covered, start, c.next_k),
                                    "{name}: [{start}, {}) not covered once by {covered:?}",
                                    c.next_k
                                );
                                stored = Some(c);
                            }
                            Outcome::Exhausted(_) => panic!("{name}: no cap was set"),
                        }
                    };
                    assert_eq!(
                        (got.k, &got.tx, &got.sol),
                        (want.k, &want.tx, &want.sol),
                        "{name} at 2^{} from {start}",
                        width.bits()
                    );
                }
            }
        }
    }
}
