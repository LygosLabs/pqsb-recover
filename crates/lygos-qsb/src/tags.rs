//! SegWit PQSB with tags over groups (`tags-80`): Espresso's lock of `qsb2/p2wsh_tags.py` and `docs/tags.md`
//! (EspressoSystems/PQSB PR #36, head 7f04250), at its level 80, the lock new SegWit vaults use. Ported from their Python
//! (MIT); the script is theirs byte for byte (`tests/vectors/tags113`).
//!
//! The pool holds N = 113 `HASH160` commitments. Eight positions take a commitment each by a witness number and test
//! its opening, as in [`crate::pins`]. The numbers of a group's positions are joined into one number, which takes a
//! further commitment out of the pool, opened by its tag `SHA256(Sigma)` and tested with `OP_RIPEMD160`. The tags are
//! checked first: a group's tag before the group's lookups. Their schedule `AllBlCllllf` with joins `422`:
//!
//! - `A`: group 0's three copies (positions 6, 1, 0) are fetched and joined `w6 - w1 + w0`; the tag sits at that
//!   number less the three copies above the pool;
//! - `l l`: positions 0 and 1 look up their commitments from the copies on top;
//! - `B`: group 1 (positions 5, 2), `|w5 - w2|`, less three; then position 2;
//! - `C`: group 2 (positions 4, 3), `|w4 - w3|`, less four; then positions 3, 4, 5 and 6 from the copies left;
//! - `f`: position 7 takes its own number, in no group.
//!
//! A witness number is a raw stack depth `w = j + u`, the pool depth `j` plus the copies `u` still above the pool. The
//! witness, bottom first: the ordinary signature, the three tags by group, then for each position, the last first,
//! `T A Sigma B w`. A spend is released only when its openings and tags leave one arrangement (`mu = 1`, the cap of
//! the level): [`arrangements`].
//!
//! Proved upstream (`pqsb-lean/PQSB/MultiPins113.lean`): this layout's picks with entries as indices, the arrangements
//! as pairs of an order and an aim, the bound. Not proved: the script from an arbitrary witness, and a variable
//! `OP_ROLL` that points outside the pool (argued in the paper's appendix D, not proved). [`script_of`] reports the
//! margin of each fixed depth for the second ([`FixedDepth`]): every fixed roll keeps a margin of 0 or more, so a roll
//! out of the pool leaves an extra commitment on top after the `OP_2DROP`s, where the first distance block refuses it.
//! One fixed pick, position 0's opening, has a margin of -1 (tests/tags.rs has the case, and tests it).

use crate::script::{
    num, push, OP_2DROP, OP_2DUP, OP_ABS, OP_ADD, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR,
    OP_DROP, OP_EQUALVERIFY, OP_HASH160, OP_OVER, OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SIZE, OP_SUB,
};
use crate::QsbError;

/// `OP_3DUP`.
const OP_3DUP: u8 = 0x6f;

/// Commitments in the pool.
pub const N: usize = 113;
/// Positions.
pub const H: usize = 8;
/// Groups, each with one tag.
pub const GROUPS: usize = 3;
/// The order the script runs its events in (`p2wsh_tags.LEVELS[80]`).
pub const SCHEDULE: &str = "AllBlCllllf";
/// Each group's join: `2` is `|w0 - w1|`, `3` is `w0 + w1 - w2`, `4` is `w0 - w1 + w2`, over its copies' numbers.
pub const JOINS: &str = "422";
/// The most arrangements a released spend may leave a forger.
pub const CAP: u64 = 1;

/// A group's join over its copies' witness numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Join {
    /// `|w0 - w1|`: `OP_2DUP OP_SUB OP_ABS`.
    Two,
    /// `w0 + w1 - w2`: `OP_3DUP OP_SUB OP_ADD`.
    Three,
    /// `w0 - w1 + w2`: `OP_3DUP OP_SUB OP_SUB`.
    Four,
}

impl Join {
    fn of(c: char) -> Option<Self> {
        match c {
            '2' => Some(Self::Two),
            '3' => Some(Self::Three),
            '4' => Some(Self::Four),
            _ => None,
        }
    }

    fn copies(self) -> usize {
        match self {
            Self::Two => 2,
            Self::Three | Self::Four => 3,
        }
    }

    fn ops(self) -> [u8; 3] {
        match self {
            Self::Two => [OP_2DUP, OP_SUB, OP_ABS],
            Self::Three => [OP_3DUP, OP_SUB, OP_ADD],
            Self::Four => [OP_3DUP, OP_SUB, OP_SUB],
        }
    }

    /// The joined number, `None` past `i64` or for a wrong count of numbers.
    fn apply(self, w: &[i64]) -> Option<i64> {
        match (self, w) {
            (Self::Two, [a, b]) => a.checked_sub(*b).map(i64::abs),
            (Self::Three, [a, b, c]) => a.checked_add(*b)?.checked_sub(*c),
            (Self::Four, [a, b, c]) => a.checked_sub(*b)?.checked_add(*c),
            _ => None,
        }
    }
}

/// One step of the schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// A group's tag check, with the copies above the pool once its own are fetched.
    Tag { group: usize, above: usize },
    /// A lookup from the copy on top: the group, the copy, the copies left above the pool, the position.
    Lookup {
        group: usize,
        copy: usize,
        above: usize,
        pos: usize,
    },
    /// A lookup with a number of its own, in no group.
    Free { above: usize, pos: usize },
}

/// A schedule read: its events, each group's join, and the positions of each group's copies by copy.
#[derive(Debug, Clone)]
struct Plan {
    events: Vec<Event>,
    joins: Vec<Join>,
    copies: Vec<Vec<usize>>,
    h: usize,
    /// Each group's last lookup's event (its copy 0, popped last), where its join is checked.
    last: Vec<usize>,
    /// Each group's tag event.
    tag_at: Vec<usize>,
}

impl Plan {
    /// `p2wsh_tags.events` and `check_schedule`: groups `A`, `B`, .. in order, each once, a join for each, every
    /// lookup of a group after its tag, none left over.
    fn new(sched: &str, joins: &str) -> Result<Self, QsbError> {
        let bad = |why: &str| QsbError::Setup(format!("schedule {sched} {joins}: {why}"));
        let joins: Vec<Join> = joins
            .chars()
            .map(Join::of)
            .collect::<Option<_>>()
            .ok_or_else(|| bad("a join is 2, 3 or 4"))?;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut events = Vec::new();
        let mut copies: Vec<Vec<Option<usize>>> =
            joins.iter().map(|j| vec![None; j.copies()]).collect();
        let (mut pos, mut groups) = (0usize, 0usize);
        for c in sched.chars() {
            match c {
                'A'..='D' => {
                    let g = usize::from(u8::try_from(c).map_err(|_| bad("a group"))? - b'A');
                    if g != groups {
                        return Err(bad("the groups are A, B, .. in order, each once"));
                    }
                    let join = joins.get(g).ok_or_else(|| bad("one join for each group"))?;
                    stack.extend((0..join.copies()).map(|j| (g, j)));
                    events.push(Event::Tag {
                        group: g,
                        above: stack.len(),
                    });
                    groups += 1;
                }
                'l' => {
                    let (group, copy) = stack.pop().ok_or_else(|| bad("a lookup has no group"))?;
                    events.push(Event::Lookup {
                        group,
                        copy,
                        above: stack.len(),
                        pos,
                    });
                    if let Some(slot) = copies.get_mut(group).and_then(|c| c.get_mut(copy)) {
                        *slot = Some(pos);
                    }
                    pos += 1;
                }
                'f' => {
                    events.push(Event::Free {
                        above: stack.len(),
                        pos,
                    });
                    pos += 1;
                }
                _ => return Err(bad("a schedule holds A to D, l and f")),
            }
        }
        if !stack.is_empty() || groups != joins.len() || groups == 0 {
            return Err(bad("a group of the schedule has lookups left, or no tag"));
        }
        let copies: Vec<Vec<usize>> = copies
            .into_iter()
            .map(|c| c.into_iter().collect::<Option<Vec<_>>>())
            .collect::<Option<_>>()
            .ok_or_else(|| bad("a copy never looked up"))?;
        let last_of = |g: usize| {
            events
                .iter()
                .rposition(|e| matches!(e, Event::Lookup { group, .. } if *group == g))
        };
        let tag_of = |g: usize| {
            events
                .iter()
                .position(|e| matches!(e, Event::Tag { group, .. } if *group == g))
        };
        let last = (0..groups)
            .map(last_of)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("lookups"))?;
        let tag_at = (0..groups)
            .map(tag_of)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("tags"))?;
        Ok(Self {
            events,
            joins,
            copies,
            h: pos,
            last,
            tag_at,
        })
    }

    /// The level-80 layout.
    fn level_80() -> Result<Self, QsbError> {
        let plan = Self::new(SCHEDULE, JOINS)?;
        if plan.h != H || plan.joins.len() != GROUPS {
            return Err(QsbError::Setup(
                "tags-80 has 8 positions and 3 groups".into(),
            ));
        }
        Ok(plan)
    }

    /// Group `g`'s joined number over the witness numbers `w` by position.
    fn joined(&self, g: usize, w: &[Option<i64>]) -> Option<i64> {
        let nums: Vec<i64> = self
            .copies
            .get(g)?
            .iter()
            .map(|p| w.get(*p).copied().flatten())
            .collect::<Option<_>>()?;
        self.joins.get(g)?.apply(&nums)
    }

    /// Whether no other tag is checked between group `g`'s tag and its last lookup (`_prep`'s `inner`).
    fn inner(&self, g: usize) -> bool {
        let (Some(from), Some(to)) = (self.tag_at.get(g), self.last.get(g)) else {
            return false;
        };
        !self
            .events
            .get(from + 1..*to)
            .unwrap_or_default()
            .iter()
            .any(|e| matches!(e, Event::Tag { .. }))
    }
}

fn int(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// The place of `e` in `pool`, the pool's order kept.
fn rank(pool: &[usize], e: usize) -> Option<usize> {
    pool.iter().position(|x| *x == e)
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

/// A fixed-depth pick or roll of the script, and its margin over the pool: `depth - (items above the pool +
/// commitments still in it + variable rolls so far)`. A margin of 0 or more means the op reaches a witness item even
/// when every variable roll before it took a witness item instead of a commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedDepth {
    /// The depth pushed.
    pub depth: i64,
    /// Its margin.
    pub margin: i64,
}

struct Builder {
    below: Vec<Lab>,
    pool: usize,
    top: usize,
    rolls: usize,
    s: Vec<u8>,
    fixed: Vec<FixedDepth>,
}

impl Builder {
    fn depth(&self, label: Lab) -> Result<i64, QsbError> {
        let at = self
            .below
            .iter()
            .position(|x| *x == label)
            .ok_or_else(|| QsbError::Setup(format!("{label:?} is not on the stack")))?;
        Ok(int(self.top + self.pool + self.below.len() - 1 - at))
    }

    /// `num(depth) op`, the label removed on a roll.
    fn fixed(&mut self, label: Lab, op: u8) -> Result<(), QsbError> {
        let depth = self.depth(label)?;
        self.fixed.push(FixedDepth {
            depth,
            margin: depth - int(self.top + self.pool + self.rolls),
        });
        self.s.extend(num(depth));
        self.s.push(op);
        if op == OP_ROLL {
            self.below.retain(|x| *x != label);
        }
        Ok(())
    }

    /// A roll by the number on top, into the pool.
    fn variable(&mut self) {
        self.s.push(OP_ROLL);
        self.pool -= 1;
        self.rolls += 1;
    }
}

/// The script of the level-80 layout and its fixed depths. Refuses a pool or length list of the wrong size.
pub fn script_of(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
) -> Result<(Vec<u8>, Vec<FixedDepth>), QsbError> {
    if coms.len() != N || limits.len() != H {
        return Err(QsbError::Setup(
            "tags-80 takes 113 commitments and 8 positions".into(),
        ));
    }
    script_with(&Plan::level_80()?, coms, pubkey, limits, true)
}

/// The tag checks and lookups alone (`script_of(.., gates=False)`): a witness of the tags and one opening and number
/// a position, then `OP_1`. For tests of the picks against Script. Test builds only.
#[cfg(any(test, feature = "test-lengths"))]
pub fn selection_script(coms: &[[u8; 20]]) -> Result<Vec<u8>, QsbError> {
    script_with(&Plan::level_80()?, coms, &[2; 33], &[59; H], false).map(|(s, _)| s)
}

/// `p2wsh_tags.script_of`.
fn script_with(
    plan: &Plan,
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
    gates: bool,
) -> Result<(Vec<u8>, Vec<FixedDepth>), QsbError> {
    let h = plan.h;
    if limits.len() != h {
        return Err(QsbError::Setup("a length for each position".into()));
    }
    let mut below: Vec<Lab> = (0..plan.joins.len()).map(Lab::Tag).collect();
    for i in (0..h).rev() {
        if gates {
            below.extend([Lab::T(i), Lab::A(i)]);
        }
        below.push(Lab::H(i));
        if gates {
            below.push(Lab::B(i));
        }
        below.push(Lab::Idx(i));
    }
    let mut b = Builder {
        below,
        pool: coms.len(),
        top: 0,
        rolls: 0,
        s: Vec::with_capacity(2_700),
        fixed: Vec::new(),
    };
    for c in coms.iter().rev() {
        b.s.extend(push(c));
    }
    for ev in &plan.events {
        match *ev {
            Event::Tag { group, .. } => {
                for q in plan.copies.get(group).into_iter().flatten() {
                    b.fixed(Lab::Idx(*q), OP_ROLL)?;
                    b.top += 1;
                }
                let join = plan
                    .joins
                    .get(group)
                    .ok_or_else(|| QsbError::Setup("join".into()))?;
                b.s.extend(join.ops());
                b.top += 1;
                // The joined number is taken, the tag's commitment comes up.
                b.variable();
                b.fixed(Lab::Tag(group), OP_ROLL)?;
                b.s.extend([OP_RIPEMD160, OP_EQUALVERIFY]);
                b.top -= 1;
            }
            Event::Lookup { pos, .. } | Event::Free { pos, .. } => {
                if matches!(ev, Event::Free { .. }) {
                    b.fixed(Lab::Idx(pos), OP_ROLL)?;
                    b.top += 1;
                }
                // The number on top is taken, the position's commitment comes up.
                b.variable();
                b.fixed(Lab::H(pos), OP_PICK)?;
                b.s.extend([OP_HASH160, OP_EQUALVERIFY]);
                b.top -= 1;
            }
        }
    }
    if b.top != 0 {
        return Err(QsbError::Setup("items left above the pool".into()));
    }
    let mut s = b.s;
    s.extend(std::iter::repeat_n(OP_2DROP, b.pool / 2));
    s.extend(std::iter::repeat_n(OP_DROP, b.pool % 2));
    if !gates {
        s.extend(std::iter::repeat_n(OP_2DROP, h / 2));
        s.extend(std::iter::repeat_n(OP_DROP, h % 2));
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

/// The model of the picks (`p2wsh_tags.run`) for openings by position (pool places; place 0 is `C_1`, nearest the
/// top) and a tag's entry for each group: the witness numbers by position, and whether every join points at its
/// group's tag. `None` where an entry is not in the pool when it is wanted.
pub fn run(n: usize, by_pos: &[usize], tags: &[usize]) -> Option<(Vec<usize>, bool)> {
    let plan = Plan::level_80().ok()?;
    if by_pos.len() != plan.h || tags.len() != plan.joins.len() {
        return None;
    }
    let mut pool: Vec<usize> = (0..n).collect();
    let mut w: Vec<Option<i64>> = vec![None; plan.h];
    let mut trank: Vec<(i64, i64)> = vec![(0, 0); plan.joins.len()];
    let mut ok = true;
    for ev in &plan.events {
        match *ev {
            Event::Tag { group, above } => {
                let t = *tags.get(group)?;
                let r = rank(&pool, t)?;
                *trank.get_mut(group)? = (int(r), int(above));
                pool.remove(r);
            }
            Event::Lookup { above, pos, .. } | Event::Free { above, pos } => {
                let e = *by_pos.get(pos)?;
                let r = rank(&pool, e)?;
                *w.get_mut(pos)? = Some(int(r + above));
                pool.remove(r);
                if let Event::Lookup { group, copy: 0, .. } = *ev {
                    let (r, ab) = *trank.get(group)?;
                    ok &= plan.joined(group, &w).map(|j| j - ab) == Some(r);
                }
            }
        }
    }
    let w = w
        .into_iter()
        .map(|x| x.and_then(|v| usize::try_from(v).ok()))
        .collect::<Option<Vec<_>>>()?;
    Some((w, ok))
}

/// The signer's tags (`p2wsh_tags.solve_tags`): for openings by position, the tag's entry for each group and the
/// witness numbers by position, the first found in Espresso's order, or `None` when no entries outside the openings
/// fit. The tag of a group is the entry its joined number points at, and taking it out of the pool moves the numbers
/// of the lookups after it: for a group with no other tag check before its last lookup each case of which lookups it
/// moves is tried; for the others every entry left.
pub fn solve_tags(n: usize, by_pos: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let plan = Plan::level_80().ok()?;
    if by_pos.len() != plan.h {
        return None;
    }
    let mut st = Solve {
        plan: &plan,
        by_pos,
        trank: vec![(0, 0); plan.joins.len()],
        w: vec![None; plan.h],
        tags: vec![None; plan.joins.len()],
    };
    if !st.go(0, (0..n).collect()) {
        return None;
    }
    let tags = st.tags.into_iter().collect::<Option<Vec<_>>>()?;
    let w =
        st.w.into_iter()
            .map(|x| x.and_then(|v| usize::try_from(v).ok()))
            .collect::<Option<Vec<_>>>()?;
    Some((tags, w))
}

struct Solve<'a> {
    plan: &'a Plan,
    by_pos: &'a [usize],
    trank: Vec<(i64, i64)>,
    w: Vec<Option<i64>>,
    tags: Vec<Option<usize>>,
}

impl Solve<'_> {
    /// The candidates for group `g`'s tag at event `i`, in Espresso's order. `None` where an opening of the group's
    /// lookups has already left the pool (the whole search fails there, as `solve_tags` returns).
    fn candidates(&self, i: usize, g: usize, above: usize, pool: &[usize]) -> Option<Vec<usize>> {
        let opens = |t: usize| self.by_pos.contains(&t);
        if !self.plan.inner(g) {
            return Some(pool.iter().copied().filter(|t| !opens(*t)).collect());
        }
        let m = self.plan.joins.get(g)?.copies();
        let (mut r0, mut oo, mut ab) = (vec![0i64; m], vec![0usize; m], vec![0i64; m]);
        let mut pp = pool.to_vec();
        let last = *self.plan.last.get(g)?;
        for ev in self.plan.events.get(i + 1..=last)? {
            let (Event::Lookup { pos, .. } | Event::Free { pos, .. }) = *ev else {
                continue;
            };
            let o = *self.by_pos.get(pos)?;
            let r = rank(&pp, o)?;
            if let Event::Lookup { copy, above, .. } = *ev {
                *r0.get_mut(copy)? = int(r);
                *oo.get_mut(copy)? = o;
                *ab.get_mut(copy)? = int(above);
            }
            pp.remove(r);
        }
        let join = self.plan.joins.get(g)?;
        let mut cands = Vec::new();
        for mask in 0..(1usize << m) {
            let bit = |q: usize| (mask >> q) & 1 == 1;
            let nums: Vec<i64> = (0..m)
                .map(|q| {
                    r0.get(q)
                        .zip(ab.get(q))
                        .map(|(r, a)| r - i64::from(bit(q)) + a)
                })
                .collect::<Option<_>>()?;
            let Some(r) = join.apply(&nums).map(|j| j - int(above)) else {
                continue;
            };
            let Some(&t) = usize::try_from(r).ok().and_then(|r| pool.get(r)) else {
                continue;
            };
            if !opens(t) && (0..m).all(|q| oo.get(q).is_some_and(|o| (t < *o) == bit(q))) {
                cands.push(t);
            }
        }
        Some(cands)
    }

    fn go(&mut self, i: usize, mut pool: Vec<usize>) -> bool {
        let Some(ev) = self.plan.events.get(i).copied() else {
            return true;
        };
        match ev {
            Event::Tag { group, above } => {
                let Some(cands) = self.candidates(i, group, above, &pool) else {
                    return false;
                };
                for t in cands {
                    let Some(r) = rank(&pool, t) else { continue };
                    let mut p2 = pool.clone();
                    p2.remove(r);
                    let (old_r, old_t) = (
                        self.trank.get(group).copied(),
                        self.tags.get(group).copied(),
                    );
                    if let Some(slot) = self.trank.get_mut(group) {
                        *slot = (int(r), int(above));
                    }
                    if let Some(slot) = self.tags.get_mut(group) {
                        *slot = Some(t);
                    }
                    if self.go(i + 1, p2) {
                        return true;
                    }
                    if let (Some(slot), Some(v)) = (self.trank.get_mut(group), old_r) {
                        *slot = v;
                    }
                    if let (Some(slot), Some(v)) = (self.tags.get_mut(group), old_t) {
                        *slot = v;
                    }
                }
                false
            }
            Event::Lookup { above, pos, .. } | Event::Free { above, pos } => {
                let Some(&o) = self.by_pos.get(pos) else {
                    return false;
                };
                let Some(r) = rank(&pool, o) else {
                    return false;
                };
                let old = self.w.get(pos).copied().flatten();
                if let Some(slot) = self.w.get_mut(pos) {
                    *slot = Some(int(r + above));
                }
                pool.remove(r);
                if let Event::Lookup { group, .. } = ev {
                    if self.plan.last.get(group) == Some(&i) {
                        let Some((tr, ab)) = self.trank.get(group).copied() else {
                            return false;
                        };
                        if self.plan.joined(group, &self.w).map(|j| j - ab) != Some(tr) {
                            if let Some(slot) = self.w.get_mut(pos) {
                                *slot = old;
                            }
                            return false;
                        }
                    }
                }
                if self.go(i + 1, pool) {
                    return true;
                }
                if let Some(slot) = self.w.get_mut(pos) {
                    *slot = old;
                }
                false
            }
        }
    }
}

/// `(witness numbers by position, the tags' entries by group)` the signer publishes for `entries`, the pool places by
/// position: [`solve_tags`] in the shape of `crate::pins::picks`. `None` when no tags fit.
pub fn picks(n: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    solve_tags(n, entries).map(|(tags, w)| (w, tags))
}

/// The entries and tags a witness's numbers select, as the script takes them: the gate's replay. `None` where a
/// number or a joined number falls outside the pool or under the copies above it.
pub fn entries_of(n: usize, w: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let plan = Plan::level_80().ok()?;
    if w.len() != plan.h {
        return None;
    }
    let wi: Vec<Option<i64>> = w.iter().map(|v| Some(int(*v))).collect();
    let mut pool: Vec<usize> = (0..n).collect();
    let mut entries = vec![0usize; plan.h];
    let mut tags = vec![0usize; plan.joins.len()];
    for ev in &plan.events {
        match *ev {
            Event::Tag { group, above } => {
                let r = plan.joined(group, &wi)? - int(above);
                let r = usize::try_from(r).ok().filter(|r| *r < pool.len())?;
                *tags.get_mut(group)? = pool.remove(r);
            }
            Event::Lookup { above, pos, .. } | Event::Free { above, pos } => {
                let d = w.get(pos)?.checked_sub(above).filter(|d| *d < pool.len())?;
                *entries.get_mut(pos)? = pool.remove(d);
            }
        }
    }
    Some((entries, tags))
}

/// How many pairs of an order of the openings and an aim of the tags the script accepts when only these openings
/// (`opens`, by position of the spend) and these tags can be shown (`p2wsh_tags.arrangements`), counted up to
/// `cap + 1`, exact below that. Every opening is needed at a gate, so no opening's own tag is free for a group. The
/// spend itself is one of them. An entry outside the pool (`>= n`), or a wrong count, admits none.
pub fn arrangements(n: usize, opens: &[usize], tags: &[usize], cap: u64) -> u64 {
    let Ok(plan) = Plan::level_80() else {
        return 0;
    };
    if opens.len() != plan.h
        || tags.len() != plan.joins.len()
        || opens.iter().chain(tags).any(|e| *e >= n)
    {
        return 0;
    }
    let mut c = Count {
        plan: &plan,
        opens,
        tags,
        cap,
        found: 0,
        trank: vec![(0, 0); plan.joins.len()],
        w: vec![None; plan.h],
    };
    c.go(0, &(0..n).collect::<Vec<_>>(), 0, 0);
    c.found
}

struct Count<'a> {
    plan: &'a Plan,
    opens: &'a [usize],
    tags: &'a [usize],
    cap: u64,
    found: u64,
    trank: Vec<(i64, i64)>,
    w: Vec<Option<i64>>,
}

impl Count<'_> {
    /// `opens_used` and `tags_used`: the openings and tags used so far, by their index in `opens` and `tags`.
    fn go(&mut self, i: usize, pool: &[usize], opens_used: u32, tags_used: u32) {
        if self.found > self.cap {
            return;
        }
        let Some(ev) = self.plan.events.get(i).copied() else {
            self.found += 1;
            return;
        };
        match ev {
            Event::Tag { group, above } => {
                for (k, t) in self.tags.iter().enumerate() {
                    if tags_used & (1 << k) != 0 {
                        continue;
                    }
                    let Some(r) = rank(pool, *t) else { continue };
                    let mut p2 = pool.to_vec();
                    p2.remove(r);
                    if let Some(slot) = self.trank.get_mut(group) {
                        *slot = (int(r), int(above));
                    }
                    self.go(i + 1, &p2, opens_used, tags_used | (1 << k));
                }
            }
            Event::Lookup { above, pos, .. } | Event::Free { above, pos } => {
                for (k, o) in self.opens.iter().enumerate() {
                    if opens_used & (1 << k) != 0 {
                        continue;
                    }
                    let Some(r) = rank(pool, *o) else { continue };
                    if let Some(slot) = self.w.get_mut(pos) {
                        *slot = Some(int(r + above));
                    }
                    if let Event::Lookup { group, .. } = ev {
                        if self.plan.last.get(group) == Some(&i) {
                            let Some((tr, ab)) = self.trank.get(group).copied() else {
                                continue;
                            };
                            if self.plan.joined(group, &self.w).map(|j| j - ab) != Some(tr) {
                                continue;
                            }
                        }
                    }
                    let mut p2 = pool.to_vec();
                    p2.remove(r);
                    self.go(i + 1, &p2, opens_used | (1 << k), tags_used);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{arrangements, entries_of, picks, run, script_of, Plan, H, N};
    use crate::script::count_ops;

    #[test]
    fn the_layout_reads_as_docs_tags_says() {
        let plan = Plan::level_80().unwrap();
        // Group A binds positions 6, 1, 0; B 5, 2; C 4, 3; position 7 is free.
        assert_eq!(plan.copies, [vec![6, 1, 0], vec![5, 2], vec![4, 3]]);
        assert_eq!(plan.h, H);
        // Only C's lookups follow its tag with no other tag between; A and B have C's (and B's) tags inside.
        assert_eq!(
            (0..3).map(|g| plan.inner(g)).collect::<Vec<_>>(),
            [false, false, true]
        );
    }

    #[test]
    fn sizes_and_margins() {
        let coms: Vec<[u8; 20]> = (0..N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = u8::try_from(i).unwrap();
                c
            })
            .collect();
        let d = [56, 59, 59, 59, 59, 59, 59, 59];
        let (s, fixed) = script_of(&coms, &[2; 33], &d).unwrap();
        assert_eq!(s.len(), 2_686);
        assert_eq!(count_ops(&s).unwrap(), 201);
        // 7 numbers fetched for the joins, 3 tags, 8 openings, position 7's own number.
        assert_eq!(fixed.len(), 19);
        assert!(script_of(&coms[..112], &[2; 33], &d).is_err());
        assert!(script_of(&coms, &[2; 33], &d[..7]).is_err());
    }

    #[test]
    fn picks_round_trip() {
        let entries = [45, 22, 79, 97, 28, 77, 34, 82];
        let (w, tags) = picks(N, &entries).unwrap();
        assert_eq!(tags, [52, 2, 66]);
        assert_eq!(w, [47, 23, 77, 94, 28, 72, 31, 73]);
        assert_eq!(run(N, &entries, &tags), Some((w.clone(), true)));
        assert_eq!(entries_of(N, &w), Some((entries.to_vec(), tags.clone())));
        assert_eq!(arrangements(N, &entries, &tags, 10), 1);
        assert_eq!(arrangements(N, &entries, &[52, 2, N], 10), 0);
        assert_eq!(arrangements(N, &entries[..7], &tags, 10), 0);
    }
}
