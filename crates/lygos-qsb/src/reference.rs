//! The plain search: one thread, whole digests, no midstates. It defines what the fast search must find (the same
//! nonce index and the same choice, byte for byte) and runs the tests' spends at test lengths. Far too slow for real
//! lengths.
//!
//! The digests, lookups and signer checks are Espresso's (`qsb2/legacy_four.py`, `qsb2/p2wsh_pins.py`, upstream
//! 944bc93); the order over nonces and subsets is this crate's, and the vectors' Python keeps the same.
//!
//! The order both searches keep:
//! - pins: nonce indices `k = start, start + 1, ...`; the first whose transaction passes [`PinsLock::try_tx`].
//! - legacy: nonce indices in order; at each, repetition 0 must pass at its two digests (W and V), then repetitions
//!   1, 2 and 3 in turn each take the first subset, in lexicographic order of the free dummy signatures' script
//!   positions, whose first digest passes. A repetition with no passing subset sends the search to the next nonce.

#![allow(
    clippy::indexing_slicing,
    reason = "repetition indices run over 1..4 on the layout's fixed arrays, combination indices stay below the free list's length"
)]

use bitcoin::Transaction;

use crate::legacy::{LegacyChoice, LegacyLock};
use crate::pins::{Pick, PinsLock};
use crate::predicate::{self, bounds, id_parts};
use crate::spend::{SearchSeed, SpendTemplate};
use crate::QsbError;

/// A pins spend found: the nonce index, the transaction, the solution.
#[derive(Debug, Clone)]
pub struct PinsFound {
    /// The nonce index.
    pub k: u64,
    /// The unsigned spend.
    pub tx: Transaction,
    /// The solution.
    pub sol: Vec<Pick>,
}

/// The first nonce index in `start .. start + limit` whose spend passes.
pub fn pins(
    lock: &PinsLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    start: u64,
    limit: u64,
) -> Result<Option<PinsFound>, QsbError> {
    tpl.expect_family(crate::kind::Family::Pins)?;
    for k in start..start.saturating_add(limit) {
        let tx = tpl.tx_at(seed, k);
        if let Some(sol) = lock.try_tx(&tx, tpl.amount)? {
            return Ok(Some(PinsFound { k, tx, sol }));
        }
    }
    Ok(None)
}

/// A legacy spend found.
#[derive(Debug, Clone)]
pub struct LegacyFound {
    /// The nonce index.
    pub k: u64,
    /// The unsigned spend.
    pub tx: Transaction,
    /// The choice.
    pub choice: LegacyChoice,
    /// Subsets tried, repetitions 1 to 3, over every nonce.
    pub subset_tries: [u64; 3],
}

/// Repetition 0 at this transaction: its scalar, or `None`.
pub fn legacy_nonce_hit(lock: &LegacyLock, tx: &Transaction) -> Result<Option<usize>, QsbError> {
    let p = lock.public();
    let (z1, z0) = p.digests(tx, 0, &LegacyChoice::default())?;
    let (a, l) = bounds(p.layout.d[0])?;
    let Some(id) = predicate::lookup(&lock.table(0), &predicate::distance(&z0, &z1), &a, &l) else {
        return Ok(None);
    };
    let (j, e) = id_parts(id);
    Ok(lock.items_at(0, j, e, &z0, &z1)?.then_some(j))
}

/// The free entries of repetition i in script order (entry K first), given those earlier repetitions took.
pub fn free_entries(k: usize, taken: &[usize]) -> Vec<usize> {
    (1..=k).rev().filter(|e| !taken.contains(e)).collect()
}

/// A subset found (sorted) with its scalar, or none; and the subsets tried.
pub type SubsetHit = (Option<(Vec<usize>, usize)>, u64);

/// The first subset of repetition i at this transaction, lexicographic in script order, with its scalar; and the
/// subsets tried.
pub fn legacy_subset(
    lock: &LegacyLock,
    tx: &Transaction,
    i: usize,
    taken: &[usize],
) -> Result<SubsetHit, QsbError> {
    let p = lock.public();
    let t = p.layout.t[i - 1];
    let free = free_entries(p.layout.k, taken);
    let (a, l) = bounds(p.layout.d[i])?;
    let table = lock.table(i);
    let z0 = crate::tx::legacy_digest(tx, 0, &p.second_code(i), u32::from(crate::tx::SIGHASH_ALL))?;
    let mut idx: Vec<usize> = (0..t).collect();
    let mut tries = 0u64;
    if free.len() < t {
        return Ok((None, 0));
    }
    loop {
        tries += 1;
        let sub: Vec<usize> = idx.iter().map(|x| free[*x]).collect();
        let mut choice = LegacyChoice::default();
        choice.subs[i - 1].clone_from(&sub);
        let z1 = crate::tx::legacy_digest(
            tx,
            0,
            &p.first_code(i, &choice),
            u32::from(crate::tx::SIGHASH_ALL),
        )?;
        if let Some(id) = predicate::lookup(&table, &predicate::distance(&z0, &z1), &a, &l) {
            let (j, e) = id_parts(id);
            if lock.items_at(i, j, e, &z0, &z1)? {
                let mut sorted = sub;
                sorted.sort_unstable();
                return Ok((Some((sorted, j)), tries));
            }
        }
        if !next_combination(&mut idx, free.len()) {
            return Ok((None, tries));
        }
    }
}

/// The next combination of `idx.len()` of `0 .. n` in lexicographic order; false after the last.
pub fn next_combination(idx: &mut [usize], n: usize) -> bool {
    let t = idx.len();
    let mut i = t;
    while i > 0 {
        i -= 1;
        if idx[i] < n - t + i {
            idx[i] += 1;
            for j in i + 1..t {
                idx[j] = idx[j - 1] + 1;
            }
            return true;
        }
    }
    false
}

/// The first legacy spend from nonce index `start`, trying at most `limit` nonces.
pub fn legacy(
    lock: &LegacyLock,
    tpl: &SpendTemplate,
    seed: &SearchSeed,
    start: u64,
    limit: u64,
) -> Result<Option<LegacyFound>, QsbError> {
    tpl.expect_family(crate::kind::Family::Legacy)?;
    let mut subset_tries = [0u64; 3];
    'nonce: for k in start..start.saturating_add(limit) {
        let tx = tpl.tx(&seed.nonce(k));
        let Some(j0) = legacy_nonce_hit(lock, &tx)? else {
            continue;
        };
        let mut choice = LegacyChoice::default();
        choice.pick[0] = j0;
        let mut taken: Vec<usize> = Vec::new();
        for i in 1..4 {
            let (got, tries) = legacy_subset(lock, &tx, i, &taken)?;
            subset_tries[i - 1] += tries;
            let Some((sub, j)) = got else {
                continue 'nonce;
            };
            taken.extend(&sub);
            choice.pick[i] = j;
            choice.subs[i - 1] = sub;
        }
        return Ok(Some(LegacyFound {
            k,
            tx,
            choice,
            subset_tries,
        }));
    }
    Ok(None)
}
