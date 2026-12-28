//! The exact number of arrangements a `tags-80` disclosure leaves, transcribed from the Lean definition with none of
//! [`crate::tags`]'s code (no `Plan::level_80`, no join table, no search or pruning). The release counts with the
//! capped search in [`crate::tags::arrangements`]; this second counter certifies the actual released indices and tags
//! against the definition the proof counts, the way [`crate::proven`] certifies script bytes against the definition the
//! proof is about.
//!
//! Source: `pqsb-lean/PQSB/MultiPins113.lean` (pqsb-proof branch `tags80-proof`, f3e65de):
//!
//! - `takeEntry` (`PQSB/MultiPins.lean:57`): `if e ∈ pool then some (pool.idxOf e, pool.erase e) else none`.
//! - `tagAbove` (line 67): `![2, 1, 2, 3, 2, 1, 0, 0]`.
//! - `tagJoin1` (line 73): `((w 6) - w 1 + w 0) - 3`; `tagJoin2` (line 76): `|w 5 - w 2| - 3`; `tagJoin3` (line 79):
//!   `|w 4 - w 3| - 4`; all over the integers.
//! - `tagNumbers` (line 82): `w ℓ = j ℓ + tagAbove ℓ`.
//! - `tagPoolRun` (line 89): from the pool take pin 0's tag, positions 0 and 1, pin 1's tag, position 2, pin 2's tag,
//!   positions 3 to 7, in that order, then accept when each pin's depth equals its join.
//! - `TagAccepts` (line 411): `tagPoolRun (List.finRange N) es ts` is `some`.
//! - `IsTagArrangement` (line 497): `f` injective with image `G`, `g` injective into `Tg`, and `TagAccepts N f g`.
//! - `tagArrangementCount` (line 507): the number of pairs `(f, g)` with `IsTagArrangement N G Tg f g`.
//!
//! The kernel's own evaluation (`tagSearch`, line 660, and `tagArrangementCount_eq_of_search`, line 746) prunes by
//! sets of removals; this file does not, so it shares neither that search nor the production one. It walks every
//! pair: all orders of `G` (8! = 40,320) times all injective aims into `Tg` (3! = 6 for three tags).

/// Positions (`Fin 8`).
const H: usize = 8;
/// Pins (`Fin 3`).
const PINS: usize = 3;
/// `tagAbove`.
const TAG_ABOVE: [i64; H] = [2, 1, 2, 3, 2, 1, 0, 0];

/// `takeEntry pool e`: the depth of `e` in `pool` (`idxOf`) and `pool` with it erased, `None` when it is absent.
fn take_entry(pool: &mut Vec<usize>, e: usize) -> Option<i64> {
    let at = pool.iter().position(|x| *x == e)?;
    pool.remove(at);
    i64::try_from(at).ok()
}

/// `TagAccepts n es ts`: `tagPoolRun (List.finRange n) es ts` is `some`.
fn tag_accepts(n: usize, es: &[usize; H], ts: &[usize; PINS]) -> bool {
    let mut pool: Vec<usize> = (0..n).collect();
    let mut take = |e: usize| take_entry(&mut pool, e);
    let (Some(rt1), Some(r0), Some(r1), Some(rt2), Some(r2), Some(rt3)) = (
        take(ts[0]),
        take(es[0]),
        take(es[1]),
        take(ts[1]),
        take(es[2]),
        take(ts[2]),
    ) else {
        return false;
    };
    let (Some(r3), Some(r4), Some(r5), Some(r6), Some(r7)) = (
        take(es[3]),
        take(es[4]),
        take(es[5]),
        take(es[6]),
        take(es[7]),
    ) else {
        return false;
    };
    // `tagNumbers`.
    let mut w = [r0, r1, r2, r3, r4, r5, r6, r7];
    for (x, u) in w.iter_mut().zip(TAG_ABOVE) {
        *x += u;
    }
    let join1 = (w[6] - w[1] + w[0]) - 3;
    let join2 = (w[5] - w[2]).abs() - 3;
    let join3 = (w[4] - w[3]).abs() - 4;
    rt1 == join1 && rt2 == join2 && rt3 == join3
}

/// Every ordering of `k` distinct elements drawn from `set` (an injective map from `Fin k` into it).
fn injections(set: &[usize], k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for (i, x) in set.iter().enumerate() {
        let mut rest = set.to_vec();
        rest.remove(i);
        for mut tail in injections(&rest, k - 1) {
            tail.insert(0, *x);
            out.push(tail);
        }
    }
    out
}

/// `tagArrangementCount n G Tg` with `G` the set of `opens` and `Tg` the set of `tags`: the number of pairs of an
/// injective `f : Fin 8 → Fin n` with image `G` and an injective `g : Fin 3 → Fin n` into `Tg` that `TagAccepts`.
/// An entry at or past `n` is not in `Fin n`, so such a disclosure is not one the definition takes, and counts 0.
pub fn tag_arrangement_count(n: usize, opens: &[usize], tags: &[usize]) -> u64 {
    if opens.iter().chain(tags).any(|e| *e >= n) {
        return 0;
    }
    let mut g_set: Vec<usize> = opens.to_vec();
    g_set.sort_unstable();
    g_set.dedup();
    let mut t_set: Vec<usize> = tags.to_vec();
    t_set.sort_unstable();
    t_set.dedup();
    // An injective f : Fin 8 → Fin n has an image of 8; no image equals a G of another size.
    if g_set.len() != H {
        return 0;
    }
    let orders = injections(&g_set, H);
    let aims = injections(&t_set, PINS);
    let mut count = 0u64;
    for f in &orders {
        for g in &aims {
            let (Ok(f), Ok(g)) = (
                <[usize; H]>::try_from(f.as_slice()),
                <[usize; PINS]>::try_from(g.as_slice()),
            ) else {
                continue;
            };
            if tag_accepts(n, &f, &g) {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tagExample` (MultiPins113.lean:890): `tagArrangementCount_example` proves 1.
    #[test]
    fn the_lean_example_has_one() {
        let es = [58, 18, 112, 82, 90, 91, 73, 39];
        let ts = [107, 22, 2];
        assert!(tag_accepts(113, &es, &ts));
        assert_eq!(tag_arrangement_count(113, &es, &ts), 1);
    }

    /// `tagVec03` (MultiPins113.lean:971): `tagVec03_count` proves 2, the two pairs listed there.
    #[test]
    fn the_lean_vector_3_has_two() {
        let es = [38, 16, 76, 63, 36, 55, 43, 50];
        let ts = [58, 21, 24];
        assert!(tag_accepts(113, &es, &ts));
        assert!(tag_accepts(
            113,
            &[50, 38, 63, 43, 16, 36, 55, 76],
            &[58, 24, 21]
        ));
        assert_eq!(tag_arrangement_count(113, &es, &ts), 2);
    }

    /// `tagVec01_run` (MultiPins113.lean:954): rejected.
    #[test]
    fn the_lean_vector_1_is_rejected() {
        assert!(!tag_accepts(
            113,
            &[3, 83, 111, 103, 92, 35, 2, 61],
            &[0, 1, 4]
        ));
    }

    /// `tagVec21` (MultiPins113.lean:1326): three arrangements.
    #[test]
    fn the_lean_vector_21_has_three() {
        let es = [55, 53, 8, 30, 11, 70, 54, 7];
        let ts = [47, 51, 16];
        assert_eq!(tag_arrangement_count(113, &es, &ts), 3);
    }

    #[test]
    fn a_short_or_out_of_range_disclosure_counts_zero() {
        let ts = [58, 21, 24];
        assert_eq!(
            tag_arrangement_count(113, &[38, 16, 76, 63, 36, 55, 43, 38], &ts),
            0
        );
        assert_eq!(
            tag_arrangement_count(113, &[38, 16, 76, 63, 36, 55, 43, 113], &ts),
            0
        );
    }
}
