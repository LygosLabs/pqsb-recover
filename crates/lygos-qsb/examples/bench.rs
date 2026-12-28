//! Full spends at real lengths, again and again: search, sign, then the gate (this crate's interpreter, consensus and
//! standard rules). Prints each run, then p50 and p95 of the time to a checked spend and the tries a second.
//!
//! ```text
//! cargo run --release --example bench -- [legacy-124|pins-80|both] [runs] [threads] [first run]
//! cargo run --release --example bench -- rates [threads]
//! cargo run --release --example bench -- accept [pins-80|mpins-80-dev|tags-80] [log2 tries] [threads] [seed]
//! ```
//!
//! `rates` times each job mode alone over a fixed range: the CPU's rate for each kind of try, the dev spend modes of
//! every pins kind included (docs/business-logic/quantum-vaults.md, Experimental spend modes). `accept` scans one
//! job over `2^log2 tries` nonces at real lengths and counts the candidates (every position passes) and the spends the
//! signer would release (pins or tags met, the cutoff kept): the measured acceptance per try.
//!
//! The vaults come from public test keys and the job seeds from the run number: nothing here is a secret.

#![allow(clippy::float_arithmetic, reason = "timings and rates to print")]

use std::time::Instant;

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::search::{self, Control, Options, Outcome};
use lygos_qsb::sha256::{self, sha256};
use lygos_qsb::spend::{Funding, SearchSeed, SpendMode, SpendTemplate};
use lygos_qsb::{gate, job, Network, QsbError};

/// The vault's funding: an output of 100,000 sats to `spk` in a transaction of its own, read back through its txid
/// as the wallet reads a real one.
fn fund(spk: &[u8]) -> Result<Funding, QsbError> {
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
        }],
    };
    Funding::from_tx(&tx, 0)
}

/// One P2WPKH payment of 90,000 sats from the funding.
fn template(family: Family, funding: &Funding) -> Result<SpendTemplate, QsbError> {
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    SpendTemplate::for_funding(family, funding, vec![out])
}

struct Run {
    secs: f64,
    tries: u64,
    k: u64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let Some(last) = sorted.len().checked_sub(1) else {
        return f64::NAN;
    };
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "an index into a short list"
    )]
    let i = ((last as f64) * p).round() as usize;
    sorted.get(i.min(last)).copied().unwrap_or(f64::NAN)
}

/// Vault 0 of `kind` on regtest under a public test SLIP-21 key.
fn vault(kind: LockKind) -> Result<VaultLock, QsbError> {
    VaultLock::derive(
        &sha256(b"lygos-qsb bench slip21"),
        Network::Regtest,
        kind,
        0,
    )
}

fn one(kind: LockKind, run: u64, opts: &Options) -> Result<Run, QsbError> {
    let seed = SearchSeed::saved(sha256(
        &[b"lygos-qsb bench".as_slice(), &run.to_le_bytes()].concat(),
    ));
    let control = Control::new();
    let start = Instant::now();
    let k = match vault(kind)? {
        VaultLock::Legacy(lock) => {
            let funding = fund(&lock.public().script)?;
            let tpl = template(Family::Legacy, &funding)?;
            let Outcome::Found(f) = search::legacy(&lock, &tpl, &seed, None, &control, opts)?
            else {
                return Err(QsbError::Job("cancelled".into()));
            };
            let signed = lock.assemble(&f.tx, &funding, &f.choice)?;
            gate::verify_legacy(lock.public(), &funding, &signed)?;
            f.k
        }
        VaultLock::Pins(lock) => {
            let funding = fund(&lock.public().script_pubkey())?;
            let tpl = template(Family::Pins, &funding)?;
            let Outcome::Found(f) = search::pins(&lock, &tpl, &seed, None, &control, opts)? else {
                return Err(QsbError::Job("cancelled".into()));
            };
            let signed = lock.assemble(&f.tx, &funding, &f.sol)?;
            gate::verify_pins(lock.public(), &funding, &signed)?;
            f.k
        }
    };
    Ok(Run {
        secs: start.elapsed().as_secs_f64(),
        tries: control.done(),
        k,
    })
}

fn rates(opts: &Options) -> Result<(), QsbError> {
    let seed = SearchSeed::saved(sha256(b"lygos-qsb bench rates"));
    let VaultLock::Legacy(legacy) = vault(LockKind::Legacy124)? else {
        return Err(QsbError::Job("legacy-124".into()));
    };
    let VaultLock::Pins(pins) = vault(LockKind::Pins80)? else {
        return Err(QsbError::Job("pins-80".into()));
    };
    let tpl = template(Family::Legacy, &fund(&legacy.public().script)?)?;
    let pins_tpl = template(Family::Pins, &fund(&pins.public().script_pubkey())?)?;
    let tx = tpl.tx(&[7; 32]);
    let VaultLock::Pins(mpins) = vault(LockKind::Mpins80Dev)? else {
        return Err(QsbError::Job("mpins-80-dev".into()));
    };
    let mpins_tpl = template(Family::Pins, &fund(&mpins.public().script_pubkey())?)?;
    let aligned_tpl = pins_tpl.clone().with_mode(SpendMode::FreshAligned)?;
    let epoch_tpl = pins_tpl.clone().with_mode(SpendMode::TwoLevel)?;
    let mpins_aligned_tpl = mpins_tpl.clone().with_mode(SpendMode::FreshAligned)?;
    let mpins_epoch_tpl = mpins_tpl.clone().with_mode(SpendMode::TwoLevel)?;
    let VaultLock::Pins(tags) = vault(LockKind::Tags80)? else {
        return Err(QsbError::Job("tags-80".into()));
    };
    let tags_tpl = template(Family::Pins, &fund(&tags.public().script_pubkey())?)?;
    let tags_aligned_tpl = tags_tpl.clone().with_mode(SpendMode::FreshAligned)?;
    let tags_epoch_tpl = tags_tpl.clone().with_mode(SpendMode::TwoLevel)?;
    let jobs = [
        (
            "pins-80 nonce (fresh)",
            job::pins_nonce_job(&pins, &pins_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "mpins-80-dev nonce (fresh)",
            job::pins_nonce_job(&mpins, &mpins_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "pins-80 aligned (fresh-aligned)",
            job::pins_nonce_job(&pins, &aligned_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "pins-80 epoch (two-level)",
            job::pins_epoch_job(&pins, &epoch_tpl, &seed, 0)?,
            0,
            200_000_000,
        ),
        (
            "mpins-80-dev aligned (fresh-aligned)",
            job::pins_nonce_job(&mpins, &mpins_aligned_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "mpins-80-dev epoch (two-level)",
            job::pins_epoch_job(&mpins, &mpins_epoch_tpl, &seed, 0)?,
            0,
            200_000_000,
        ),
        (
            "tags-80 nonce (fresh)",
            job::pins_nonce_job(&tags, &tags_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "tags-80 aligned (fresh-aligned)",
            job::pins_nonce_job(&tags, &tags_aligned_tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "tags-80 epoch (two-level)",
            job::pins_epoch_job(&tags, &tags_epoch_tpl, &seed, 0)?,
            0,
            200_000_000,
        ),
        (
            "legacy-124 nonce",
            job::legacy_nonce_job(&legacy, &tpl, &seed)?,
            0,
            200_000_000,
        ),
        (
            "legacy-124 subset (rep 1)",
            job::legacy_subset_job(&legacy, &tx, 1, &[])?.0,
            0,
            50_000_000,
        ),
    ];
    for (name, j, from, to) in jobs {
        let control = Control::new();
        let start = Instant::now();
        let hits = search::scan(&j, from, to, &control, opts)?.unwrap_or_default();
        let secs = start.elapsed().as_secs_f64();
        #[allow(clippy::cast_precision_loss, reason = "a rate to print")]
        let rate = (to - from) as f64 / secs / 1e6;
        println!(
            "{name}: {} tries in {secs:.2} s, {rate:.1} M tries/s, {} candidates",
            to - from,
            hits.len()
        );
    }
    Ok(())
}

/// The acceptance per try of a pins kind at real lengths: one job over `2^bits` nonces, its candidates through the
/// signer's own test.
fn accept(kind: LockKind, bits: u32, seed: u64, opts: &Options) -> Result<(), QsbError> {
    let VaultLock::Pins(lock) = vault(kind)? else {
        return Err(QsbError::Job("a pins kind".into()));
    };
    let tpl = template(Family::Pins, &fund(&lock.public().script_pubkey())?)?;
    let job_seed = SearchSeed::saved(sha256(
        &[b"lygos-qsb bench accept".as_slice(), &seed.to_le_bytes()].concat(),
    ));
    let j = job::pins_nonce_job(&lock, &tpl, &job_seed)?;
    let total = 1u64 << bits;
    let step = 1u64 << 30;
    let (mut candidates, mut accepted) = (0u64, 0u64);
    let start = Instant::now();
    let mut from = 0;
    while from < total {
        let to = (from + step).min(total);
        let hits = search::scan(&j, from, to, &Control::new(), opts)?.unwrap_or_default();
        for h in &hits {
            candidates += 1;
            let tx = tpl.tx(&job_seed.nonce(h.index));
            if lock.try_tx(&tx, tpl.amount)?.is_some() {
                accepted += 1;
            }
        }
        from = to;
        #[allow(clippy::cast_precision_loss, reason = "a rate to print")]
        let rate = from as f64 / start.elapsed().as_secs_f64() / 1e6;
        println!("{kind} seed {seed}: {from} tries, {candidates} candidates, {accepted} accepted, {rate:.1} M tries/s");
    }
    #[allow(clippy::cast_precision_loss, reason = "a rate to print")]
    let log2 = (accepted as f64 / total as f64).log2();
    println!(
        "{kind}: 2^{bits} tries, {candidates} candidates, {accepted} accepted: 2^{log2:.2} a try, {:.1} s",
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn main() -> Result<(), QsbError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("accept") {
        let kind = LockKind::from_id(args.get(1).map_or("mpins-80-dev", String::as_str))?;
        let bits: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(32);
        let mut opts = Options::default();
        if let Some(t) = args.get(3).and_then(|s| s.parse().ok()) {
            opts.threads = t;
        }
        let seed: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
        return accept(kind, bits, seed, &opts);
    }
    if args.first().map(String::as_str) == Some("rates") {
        let mut opts = Options::default();
        if let Some(t) = args.get(1).and_then(|s| s.parse().ok()) {
            opts.threads = t;
        }
        println!(
            "sha256 backend {:?}, {} threads",
            sha256::backend(),
            opts.threads
        );
        return rates(&opts);
    }
    let which = args.first().map_or("both", String::as_str);
    let runs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let mut opts = Options::default();
    if let Some(t) = args.get(2).and_then(|s| s.parse().ok()) {
        opts.threads = t;
    }
    let first: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
    let kinds: Vec<LockKind> = match which {
        "both" => vec![
            LockKind::from_id("legacy-124")?,
            LockKind::from_id("pins-80")?,
        ],
        id => vec![LockKind::from_id(id)?],
    };
    println!(
        "sha256 backend {:?}, {} threads",
        sha256::backend(),
        opts.threads
    );
    for kind in kinds {
        let mut secs = Vec::new();
        let (mut tries, mut total) = (0u64, 0f64);
        for run in first..first + runs {
            let r = one(kind, run, &opts)?;
            #[allow(clippy::cast_precision_loss, reason = "a rate to print")]
            let rate = r.tries as f64 / r.secs;
            println!(
                "{} run {run}: {:.2} s, nonce {}, {} tries, {:.1} M tries/s",
                kind.id(),
                r.secs,
                r.k,
                r.tries,
                rate / 1e6
            );
            secs.push(r.secs);
            tries += r.tries;
            total += r.secs;
        }
        secs.sort_by(f64::total_cmp);
        #[allow(clippy::cast_precision_loss, reason = "a rate to print")]
        let rate = tries as f64 / total;
        println!(
            "{}: {runs} spends, p50 {:.2} s, p95 {:.2} s, {:.1} M tries/s",
            kind.id(),
            percentile(&secs, 0.5),
            percentile(&secs, 0.95),
            rate / 1e6
        );
    }
    Ok(())
}
