//! SegWit PQSB with multi-position pins (`mpins-80-dev`): the P2WSH lock Benedikt Bünz describes in "Practical
//! Quantum-Safe Bitcoin" (Delving Bitcoin #3228, 2026-12-05, "Construction 2"), rebuilt here before Espresso
//! published its code (EspressoSystems/PQSB issue #13). Unaudited, and retired: no new vaults use it. What the post fixes and what is
//! our choice is listed in `notes/mpins-spec.md` (kept beside the build notes) and in
//! docs/business-logic/quantum-vaults.md.
//!
//! From the post: N = 105 `HASH160` commitments in a pool, h = 8 positions picked by pool depth `j_1 .. j_8`
//! (0-based, in the pool as it stands), and three pins that take a commitment out of the pool and check only its
//! tag `SHA256(Sigma)` with `OP_RIPEMD160`:
//!
//! - pin 1, after position 2: depth `j_2 - j_1 + 51`;
//! - pin 2, after position 4: depth `|j_4 - j_3|`;
//! - pin 3, after position 7: depth `j_5 + j_6 - j_7`.
//!
//! The remaining 94 entries go with 47 `OP_2DROP`s, then the eight distance blocks and the ordinary key exactly as
//! in [`crate::pins`]. A spend is released only when its openings and tags admit one arrangement and no other
//! (`mu = 1`, [`arrangements`]).
//!
//! The script below matches the post's resource table byte for byte in size and count (2,526 bytes, 201 operations,
//! 44 witness items), but its exact bytes are ours: the witness order, which positions keep their number with
//! `OP_PICK`, and the operand order of each pin's arithmetic. Its soundness rests on the pool-isolation margins
//! [`script_of`] checks: no fixed-depth pick or roll can reach a commitment even if every variable roll before it
//! took a witness item instead, so a variable roll that misses the pool leaves at least 95 commitments for the 47
//! `OP_2DROP`s, and a 20-byte commitment then sits where the first distance block needs key B.

use crate::script::{
    num, push, OP_2DROP, OP_ABS, OP_ADD, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DROP,
    OP_EQUALVERIFY, OP_HASH160, OP_OVER, OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SIZE, OP_SUB,
};
use crate::QsbError;

/// Commitments in the pool.
pub const N: usize = 105;
/// Positions.
pub const H: usize = 8;
/// Pins.
pub const PINS: usize = 3;
/// The offset of pin 1's depth, `j_2 - j_1 + 51`: it keeps the depth at or above zero while the two positions sit
/// within 51 places of each other.
pub const PIN1_OFFSET: i64 = 51;

/// The pin that fires after position `i` (0-based), if any: pins 0, 1 and 2 after positions 1, 3 and 6.
pub fn pin_after(i: usize) -> Option<usize> {
    match i {
        1 => Some(0),
        3 => Some(1),
        6 => Some(2),
        _ => None,
    }
}

/// Pin `c`'s depth from the positions' depths `j` (0-based positions, so the post's `j_1` is `j[0]`), before the
/// pool's range is checked. `None` when `j` is too short for the pin.
pub fn pin_depth(c: usize, j: &[usize]) -> Option<i64> {
    let at = |i: usize| j.get(i).and_then(|v| i64::try_from(*v).ok());
    match c {
        0 => Some(at(1)? - at(0)? + PIN1_OFFSET),
        1 => Some((at(3)? - at(2)?).abs()),
        2 => Some(at(4)? + at(5)? - at(6)?),
        _ => None,
    }
}

/// Whether position `i`'s number is used again by a later pin (it stays on the stack after its pick).
fn kept(i: usize) -> bool {
    i < 7
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lab {
    Tag(usize),
    T(usize),
    A(usize),
    H(usize),
    B(usize),
    Idx(usize),
}

/// The fixed-depth operations of a script, as its builder placed them: depth, and the margin between that depth and
/// the deepest commitment, counting one extra commitment for each variable roll before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedDepth {
    /// The depth pushed.
    pub depth: i64,
    /// `depth - (items above the pool + commitments still in it + variable rolls so far)`: at least 0.
    pub margin: i64,
}

struct Builder {
    /// The witness items still on the stack, bottom first.
    below: Vec<Lab>,
    /// Commitments still in the pool on an honest run.
    pool: usize,
    /// Items above the pool.
    top: usize,
    /// Variable rolls so far.
    rolls: usize,
    s: Vec<u8>,
    fixed: Vec<FixedDepth>,
}

impl Builder {
    fn fixed(&mut self, label: Lab, op: u8) -> Result<(), QsbError> {
        let at = self
            .below
            .iter()
            .position(|x| *x == label)
            .ok_or_else(|| QsbError::Setup(format!("{label:?} is not on the stack")))?;
        let depth = i64::try_from(self.top + self.pool + self.below.len() - 1 - at)
            .map_err(|_| QsbError::Setup("depth".into()))?;
        let reach = i64::try_from(self.top + self.pool + self.rolls)
            .map_err(|_| QsbError::Setup("depth".into()))?;
        self.fixed.push(FixedDepth {
            depth,
            margin: depth - reach,
        });
        self.s.extend(num(depth));
        self.s.push(op);
        if op == OP_ROLL {
            self.below.remove(at);
        }
        self.top += 1;
        Ok(())
    }

    /// A roll by the number on top, into the pool.
    fn variable(&mut self) {
        self.s.push(OP_ROLL);
        self.pool -= 1;
        self.rolls += 1;
    }

    /// An opcode that takes `pops` items and leaves `pushes`.
    fn op(&mut self, op: u8, pops: usize, pushes: usize) {
        self.s.push(op);
        self.top = self.top + pushes - pops;
    }
}

/// The script and its fixed depths, from its public parts. Refuses a pool or length list of the wrong size, and a
/// layout where a fixed depth could reach the pool.
pub fn script_of(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
) -> Result<(Vec<u8>, Vec<FixedDepth>), QsbError> {
    script_with(coms, pubkey, limits, &GROUP, true)
}

/// The selection alone: the pool, the eight picks and three pins, the pool's rest dropped, then the 32 items the
/// distance blocks would take dropped too and `OP_1`. A witness is the groups of [`GROUP`] with any bytes for T, A
/// and B. For tests of the pool rule against Script. Test builds only.
#[cfg(any(test, feature = "test-lengths"))]
pub fn selection_script(coms: &[[u8; 20]]) -> Result<Vec<u8>, QsbError> {
    script_with(coms, &[2; 33], &[59; H], &GROUP, false).map(|(s, _)| s)
}

/// A witness group's items; a position with no pin after it has no tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    /// The tag `SHA256(Sigma)` of the pin that fires after the position.
    Tag,
    /// T, the short signature.
    T,
    /// The key A.
    A,
    /// The opening `Sigma`.
    H,
    /// The key B.
    B,
    /// The position's depth `j`.
    Idx,
}

/// The group order, bottom first: the tag (when a pin fires after the position), the position's number, then T, A,
/// the opening and B as [`crate::pins`] leaves them for the distance blocks. Our choice among the orders whose fixed
/// depths all keep their margin (the number deeper than the four items the blocks use, so a pin's roll of an earlier
/// number cannot reach the pool): with it every fixed depth lies in 106 to 127, the post's range.
pub const GROUP: [Item; 6] = [Item::Tag, Item::Idx, Item::T, Item::A, Item::H, Item::B];

fn script_with(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
    group: &[Item],
    gates: bool,
) -> Result<(Vec<u8>, Vec<FixedDepth>), QsbError> {
    if coms.len() != N || limits.len() != H {
        return Err(QsbError::Setup(
            "multi-pins takes 105 commitments and 8 positions".into(),
        ));
    }
    // Witness groups, bottom first: position h - 1's group lowest, position 0's nearest the pool.
    let mut below = Vec::new();
    for i in (0..H).rev() {
        for item in group {
            below.push(match item {
                Item::Tag => match pin_after(i) {
                    Some(c) => Lab::Tag(c),
                    None => continue,
                },
                Item::T => Lab::T(i),
                Item::A => Lab::A(i),
                Item::H => Lab::H(i),
                Item::B => Lab::B(i),
                Item::Idx => Lab::Idx(i),
            });
        }
    }
    let mut b = Builder {
        below,
        pool: N,
        top: 0,
        rolls: 0,
        s: Vec::with_capacity(2_600),
        fixed: Vec::new(),
    };
    for c in coms.iter().rev() {
        b.s.extend(push(c));
    }
    for i in 0..H {
        b.fixed(Lab::Idx(i), if kept(i) { OP_PICK } else { OP_ROLL })?;
        // The number on top is taken, the commitment comes up: `top` stays 1.
        b.variable();
        b.fixed(Lab::H(i), OP_PICK)?;
        b.op(OP_HASH160, 1, 1);
        b.op(OP_EQUALVERIFY, 2, 0);
        let Some(c) = pin_after(i) else { continue };
        match c {
            0 => {
                b.fixed(Lab::Idx(1), OP_ROLL)?;
                b.fixed(Lab::Idx(0), OP_ROLL)?;
                b.op(OP_SUB, 2, 1);
                b.s.extend(num(PIN1_OFFSET));
                b.top += 1;
                b.op(OP_ADD, 2, 1);
            }
            1 => {
                b.fixed(Lab::Idx(3), OP_ROLL)?;
                b.fixed(Lab::Idx(2), OP_ROLL)?;
                b.op(OP_SUB, 2, 1);
                b.op(OP_ABS, 1, 1);
            }
            _ => {
                b.fixed(Lab::Idx(4), OP_ROLL)?;
                b.fixed(Lab::Idx(5), OP_ROLL)?;
                b.op(OP_ADD, 2, 1);
                b.fixed(Lab::Idx(6), OP_ROLL)?;
                b.op(OP_SUB, 2, 1);
            }
        }
        b.variable();
        b.fixed(Lab::Tag(c), OP_ROLL)?;
        b.op(OP_RIPEMD160, 1, 1);
        b.op(OP_EQUALVERIFY, 2, 0);
    }
    if b.top != 0 || b.below.len() != 4 * H || b.fixed.iter().any(|f| f.margin < 0) {
        return Err(QsbError::Setup("a fixed depth could reach the pool".into()));
    }
    let mut s = b.s;
    s.extend(std::iter::repeat_n(OP_2DROP, b.pool / 2));
    s.extend(std::iter::repeat_n(OP_DROP, b.pool % 2));
    if !gates {
        s.extend(std::iter::repeat_n(OP_2DROP, 2 * H));
        s.extend(num(1));
        return Ok((s, b.fixed));
    }
    for d in limits {
        s.push(OP_OVER);
        s.extend(num(3));
        s.extend([OP_PICK, OP_CHECKSIGVERIFY]);
        s.extend(num(3));
        s.extend([OP_PICK, OP_SIZE]);
        s.extend(num(i64::from(*d)));
        s.extend([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY]);
        s.extend([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]);
    }
    s.extend(push(pubkey));
    s.push(OP_CHECKSIG);
    Ok((s, b.fixed))
}

/// Pin `c`'s place in `pool` for the depths so far, or `None` when the depth is negative or past the pool.
fn pin_place(pool: &[usize], c: usize, j: &[usize]) -> Option<usize> {
    let p = usize::try_from(pin_depth(c, j)?).ok()?;
    (p < pool.len()).then_some(p)
}

/// `(depth of each position, the pins' entries)` as the script takes them for `entries`, the pool places by
/// position (place 0 is `C_1`, nearest the top). `None` when a pin's depth is negative or past the pool, or the pin
/// would take an entry a later position needs.
pub fn picks(n: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    if entries.len() != H {
        return None;
    }
    let mut pool: Vec<usize> = (0..n).collect();
    let (mut idx, mut tags) = (Vec::new(), Vec::new());
    for (i, e) in entries.iter().enumerate() {
        let d = pool.iter().position(|x| x == e)?;
        pool.remove(d);
        idx.push(d);
        if let Some(c) = pin_after(i) {
            let at = pin_place(&pool, c, &idx)?;
            let pinned = pool.remove(at);
            if entries.get(i + 1..).unwrap_or_default().contains(&pinned) {
                return None;
            }
            tags.push(pinned);
        }
    }
    Some((idx, tags))
}

/// The entries and pins' entries a witness's position numbers select, as the script takes them: the gate's replay.
/// `None` where a number or a pin's depth falls outside the pool.
pub fn entries_of(n: usize, idx: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    if idx.len() != H {
        return None;
    }
    let mut pool: Vec<usize> = (0..n).collect();
    let (mut entries, mut tags) = (Vec::new(), Vec::new());
    for (i, d) in idx.iter().enumerate() {
        if *d >= pool.len() {
            return None;
        }
        entries.push(pool.remove(*d));
        if let Some(c) = pin_after(i) {
            let at = pin_place(&pool, c, idx.get(..=i)?)?;
            tags.push(pool.remove(at));
        }
    }
    Some((entries, tags))
}

/// How many orders of a spend's 8 openings (`gates`) the script accepts when the pins may take only the spend's 3
/// tagged entries (`tags`), each once, in any order: the post's `mu`, counted exactly over all 8! orders. A forger
/// holding the released openings can hash any of them to its tag, but every opening is needed at a position, and a
/// pin that takes an entry a later position needs leaves that position nothing to select. n up to 128; a gate or tag
/// outside the pool (`>= n`) admits no order, so a caller's index never reaches a shift unchecked.
pub fn arrangements(n: usize, gates: &[usize], tags: &[usize]) -> u64 {
    if gates.len() != H || n > 128 || gates.iter().chain(tags).any(|&e| e >= n) {
        return 0;
    }
    let full: u128 = if n == 128 {
        u128::MAX
    } else {
        (1u128 << n) - 1
    };
    let tag_m = tags.iter().fold(0u128, |m, t| m | (1u128 << t));
    let mut j = [0usize; H];
    walk(full, gates, tag_m, 0, 0, &mut j)
}

/// Depth of place `e` in the pool `live`: the live places above it.
fn depth_of(live: u128, e: usize) -> usize {
    (live & ((1u128 << e) - 1)).count_ones() as usize
}

/// The live place at depth `p`.
fn place_at(live: u128, p: usize) -> Option<usize> {
    let mut m = live;
    for _ in 0..p {
        if m == 0 {
            return None;
        }
        m &= m - 1;
    }
    (m != 0).then(|| m.trailing_zeros() as usize)
}

fn walk(live: u128, gates: &[usize], tags: u128, used: u8, i: usize, j: &mut [usize; H]) -> u64 {
    if i == H {
        return 1;
    }
    let mut total = 0;
    for (g, e) in gates.iter().enumerate() {
        if used & (1 << g) != 0 || live & (1u128 << e) == 0 {
            continue;
        }
        let Some(slot) = j.get_mut(i) else { return 0 };
        *slot = depth_of(live, *e);
        let mut next = live & !(1u128 << e);
        if let Some(c) = pin_after(i) {
            let Some(p) =
                pin_depth(c, j.get(..=i).unwrap_or_default()).and_then(|p| usize::try_from(p).ok())
            else {
                continue;
            };
            match place_at(next, p) {
                Some(at) if tags & (1u128 << at) != 0 => next &= !(1u128 << at),
                _ => continue,
            }
        }
        total += walk(next, gates, tags, used | (1 << g), i + 1, j);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::{
        arrangements, entries_of, picks, pin_after, script_of, script_with, Item, GROUP, N,
    };
    use crate::script::count_ops;

    #[test]
    fn the_posts_sizes_and_margins() {
        let coms: Vec<[u8; 20]> = (0..N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = u8::try_from(i).unwrap();
                c
            })
            .collect();
        let d = [56, 59, 59, 59, 59, 59, 59, 59];
        let (s, fixed) = script_of(&coms, &[2; 33], &d).unwrap();
        assert_eq!(s.len(), 2_526);
        assert_eq!(count_ops(&s).unwrap(), 201);
        // 16 position depths and 10 pin depths, every one a two-byte push in the post's 106 to 127, none able to
        // reach the pool.
        assert_eq!(fixed.len(), 26);
        assert_eq!(fixed.iter().map(|f| f.depth).min(), Some(106));
        assert_eq!(fixed.iter().map(|f| f.depth).max(), Some(127));
        assert!(fixed.iter().all(|f| f.margin >= 0));
        assert_eq!((0..8).filter_map(pin_after).collect::<Vec<_>>(), [0, 1, 2]);
        // The order a pins-80 group uses would leave pin 1's roll of j_1 two places short of the pool.
        let pins_order = [Item::Tag, Item::T, Item::A, Item::H, Item::B, Item::Idx];
        assert!(script_with(&coms, &[2; 33], &d, &pins_order, true).is_err());
        assert_ne!(GROUP, pins_order);
    }

    #[test]
    fn picks_entries_and_arrangements_agree_with_a_python_model() {
        // (entries, depths, pinned entries, mu) from an independent Python model of the post's pool rule
        // (random.seed(1) samples whose pins are met; mu counted over all 8! orders).
        type Case = (&'static [usize], &'static [usize], &'static [usize], u64);
        let cases: [Case; 8] = [
            (
                &[89, 57, 34, 92, 102, 29, 75, 13],
                &[89, 57, 33, 88, 96, 28, 70, 13],
                &[19, 58, 59],
                2,
            ),
            (
                &[40, 3, 2, 83, 69, 1, 48, 87],
                &[40, 3, 2, 79, 65, 1, 43, 77],
                &[15, 81, 27],
                1,
            ),
            (
                &[27, 54, 92, 3, 67, 28, 97, 56],
                &[27, 53, 89, 3, 64, 26, 89, 51],
                &[79, 90, 1],
                1,
            ),
            (
                &[63, 70, 29, 44, 86, 28, 97, 58],
                &[63, 69, 29, 43, 80, 27, 89, 52],
                &[57, 14, 19],
                1,
            ),
            (
                &[39, 90, 78, 75, 74, 50, 82, 21],
                &[39, 89, 77, 74, 72, 48, 76, 20],
                &[103, 3, 46],
                2,
            ),
            (
                &[29, 81, 22, 70, 74, 23, 11, 102],
                &[29, 80, 22, 68, 70, 22, 11, 93],
                &[104, 48, 89],
                3,
            ),
            (
                &[70, 102, 104, 32, 4, 86, 9, 10],
                &[70, 101, 101, 32, 4, 81, 8, 8],
                &[83, 71, 82],
                2,
            ),
            (
                &[102, 79, 23, 44, 37, 8, 21, 20],
                &[102, 79, 23, 42, 34, 8, 19, 18],
                &[28, 19, 27],
                2,
            ),
        ];
        for (entries, idx, tags, mu) in cases {
            let (i, t) = picks(N, entries).unwrap();
            assert_eq!((i.as_slice(), t.as_slice()), (idx, tags), "{entries:?}");
            assert_eq!(
                entries_of(N, idx).unwrap(),
                (entries.to_vec(), tags.to_vec())
            );
            assert_eq!(arrangements(N, entries, tags), mu, "{entries:?}");
        }
        // Pin 1 out of reach: j_2 - j_1 < -51 makes its depth negative; > 51 runs past the 103 left.
        assert!(picks(N, &[100, 0, 1, 2, 3, 4, 5, 6]).is_none());
        assert!(picks(N, &[0, 100, 1, 2, 3, 4, 5, 6]).is_none());
        assert!(entries_of(N, &[0, 100, 1, 2, 3, 4, 5, 6]).is_none());
        // A pin that would take a later position's entry.
        let (_, tags) = picks(N, &[40, 3, 2, 83, 69, 1, 48, 87]).unwrap();
        let mut clash = [40, 3, 2, 83, 69, 1, 48, 87];
        clash[7] = tags[0];
        assert!(picks(N, &clash).is_none());
        // Short or long selections.
        assert!(picks(N, &[1, 2, 3]).is_none());
        assert!(entries_of(N, &[1, 2, 3, 4, 5, 6, 7, 8, 9]).is_none());
        assert_eq!(arrangements(N, &[1, 2, 3], &[4, 5, 6]), 0);
        // An index outside the pool is refused, never shifted: 128 and up would overflow a u128 mask.
        let gates = [0, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(arrangements(N, &gates, &[8, 9, 128]), 0);
        assert_eq!(arrangements(N, &gates, &[8, 9, N]), 0);
        assert_eq!(arrangements(N, &[0, 1, 2, 3, 4, 5, 6, 200], &[8, 9, 10]), 0);
        assert_eq!(
            arrangements(128, &[0, 1, 2, 3, 4, 5, 6, 127], &[8, 9, usize::MAX]),
            0
        );
    }

    /// The pool's last place is inside it: a selection at n = 128 with a gate at 127 admits exactly its own order. The
    /// mask walk's count against every order of its gates put through [`picks`] (its pool a list, no mask or shift):
    /// a walk that refused 127 would count 0.
    #[test]
    fn the_last_place_of_a_full_pool_counts() {
        let order = [127, 85, 11, 64, 117, 43, 96, 22];
        let (_, tags) = picks(128, &order).unwrap();
        assert_eq!(tags, [9, 54, 68]);
        let mut gates = order;
        let mut orders = 0u64;
        permute(&mut gates, 0, &mut |perm| {
            if picks(128, perm).is_some_and(|(_, hit)| hit.iter().all(|t| tags.contains(t))) {
                orders += 1;
            }
        });
        assert_eq!(orders, 1, "the order picked, and no other");
        assert_eq!(arrangements(128, &order, &tags), orders);
    }

    /// Every order of `items[at..]`, each handed to `visit`.
    fn permute(items: &mut [usize; 8], at: usize, visit: &mut impl FnMut(&[usize])) {
        if at == items.len() {
            visit(items);
            return;
        }
        for i in at..items.len() {
            items.swap(at, i);
            permute(items, at + 1, visit);
            items.swap(at, i);
        }
    }
}
