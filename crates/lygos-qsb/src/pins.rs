//! SegWit PQSB: the P2WSH lock with pins (`pins-80`). Ported from Espresso's `qsb2/p2wsh_pins.py` and the parts of
//! `qsb2/p2wsh.py` it builds on (944bc93).
//!
//! The script pushes N commitments `C_j = HASH160(Sigma_j)`. The witness picks h of them by index; a pinned
//! position (the first k) uses its index once more, and the commitment that is then `i` places below is taken out
//! too and opened by its tag, `SHA256(Sigma)`, tested with `OP_RIPEMD160`. Then each position runs the predicate's
//! four checks with an `OP_CODESEPARATOR` between its two digests, so neighbouring positions share a digest: h + 1
//! BIP 143 digests `D_0 .. D_h`, position i taking `z1 = D_i` and `z0 = D_(i+1)`. An ordinary key closes the script.
//!
//! A spend is published only when it leaves a forger the fewest arrangements there can be, `(h - k)! = 120` for
//! pins-80; the signer drops the others (plan, section 6.3).

use std::collections::HashMap;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::Transaction;

use crate::derive::{opening, pins_commitment, PinsSecrets};
use crate::kind::{Layout, LockKind, PinRule, PinsLayout};
use crate::predicate::{self, bounds, check_windows, id_parts, lookup, signed_table};
use crate::script::{
    count_ops, encode_num, num, push, separators_after, MAX_OPS, OP_1, OP_2DROP, OP_ADD,
    OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DROP, OP_EQUALVERIFY, OP_HASH160, OP_OVER,
    OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SIZE,
};
use crate::spend::Funding;
use crate::tx::{bip143_digest, p2wsh_script_pubkey, SIGHASH_ALL};
use crate::u256::U256;
use crate::{derive, ec, Network, QsbError};

use zeroize::Zeroizing;

/// The P2WSH relay limits a standard spend keeps (Core's policy): witness script, items, item size.
pub const MAX_STANDARD_P2WSH_SCRIPT: usize = 3_600;
pub const MAX_STANDARD_P2WSH_ITEMS: usize = 100;
pub const MAX_STANDARD_P2WSH_ITEM: usize = 80;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lab {
    Tag(usize),
    T(usize),
    A(usize),
    H(usize),
    B(usize),
    Idx(usize),
}

/// The script from its public parts (`script_of`). `gates = false`: the picks and pins alone, on a witness of one
/// opening (and one tag) a position, then `OP_1`; for tests of the picks.
pub fn script_of(
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
    limits: &[u8],
    k: usize,
    gates: bool,
) -> Vec<u8> {
    let (n, h) = (coms.len(), limits.len());
    let mut below: Vec<Lab> = Vec::new();
    for i in (0..h).rev() {
        if i < k {
            below.push(Lab::Tag(i));
        }
        if gates {
            below.extend([Lab::T(i), Lab::A(i)]);
        }
        below.push(Lab::H(i));
        if gates {
            below.push(Lab::B(i));
        }
        below.push(Lab::Idx(i));
    }
    let (mut pool, mut top) = (n, 0usize);
    let depth = |below: &[Lab], pool: usize, top: usize, label: Lab| -> i64 {
        let at = below.iter().position(|x| *x == label).unwrap_or(0);
        i64::try_from(top + pool + below.len() - 1 - at).unwrap_or(0)
    };
    let mut s: Vec<u8> = Vec::new();
    for c in coms.iter().rev() {
        s.extend(push(c));
    }
    for i in 0..h {
        s.extend(num(depth(&below, pool, top, Lab::Idx(i))));
        if i < k {
            s.push(OP_PICK);
        } else {
            s.push(OP_ROLL);
            below.retain(|x| *x != Lab::Idx(i));
        }
        s.push(OP_ROLL);
        pool -= 1;
        top = 1;
        s.extend(num(depth(&below, pool, top, Lab::H(i))));
        s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
        top = 0;
        if i < k {
            s.extend(num(depth(&below, pool, top, Lab::Idx(i))));
            s.push(OP_ROLL);
            below.retain(|x| *x != Lab::Idx(i));
            if i > 0 {
                s.extend(num(i64::try_from(i).unwrap_or(0)));
                s.push(OP_ADD);
            }
            s.push(OP_ROLL);
            pool -= 1;
            top = 1;
            s.extend(num(depth(&below, pool, top, Lab::Tag(i))));
            s.extend([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]);
            below.retain(|x| *x != Lab::Tag(i));
            top = 0;
        }
    }
    s.extend(std::iter::repeat_n(OP_2DROP, pool / 2));
    s.extend(std::iter::repeat_n(OP_DROP, pool % 2));
    if !gates {
        s.extend(std::iter::repeat_n(OP_2DROP, h / 2));
        s.extend(std::iter::repeat_n(OP_DROP, h % 2));
        s.push(OP_1);
        return s;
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
    s
}

/// `(index of each position, the pins' entries)` as the script takes them for `entries`, the pool places by
/// position (place 0 is C_1, nearest the top). `None` where a pin finds nothing below, or would take a later
/// position's entry.
pub fn picks(n: usize, k: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut pool: Vec<usize> = (0..n).collect();
    let (mut idx, mut tags) = (Vec::new(), Vec::new());
    for (i, e) in entries.iter().enumerate() {
        let d = pool.iter().position(|x| x == e)?;
        pool.remove(d);
        idx.push(d);
        if i < k {
            let at = d + i;
            let pinned = *pool.get(at)?;
            if entries.get(i + 1..).unwrap_or_default().contains(&pinned) {
                return None;
            }
            tags.push(pool.remove(at));
        }
    }
    Some((idx, tags))
}

/// The model of the picks: whether the script takes `order` (pool places by position) with the tags `shown` at the
/// pinned positions; `tag_of[place]` is that entry's tag (`accepts`).
pub fn accepts<T: PartialEq>(
    n: usize,
    k: usize,
    order: &[usize],
    shown: &[T],
    tag_of: &[T],
) -> bool {
    let mut pool: Vec<usize> = (0..n).collect();
    for (i, e) in order.iter().enumerate() {
        let Some(d) = pool.iter().position(|x| x == e) else {
            return false;
        };
        pool.remove(d);
        if i < k {
            let Some(&place) = pool.get(d + i) else {
                return false;
            };
            if tag_of.get(place) != shown.get(i) {
                return false;
            }
            pool.remove(d + i);
        }
    }
    true
}

/// How many orders of a spend's h openings the script accepts when only that spend's k tags can be shown, exactly
/// (`arrangements`). Every opening is needed at a gate, so no opening's own tag is free for a pin. n up to 128; a gate
/// or tag outside the pool (`>= n`), a gate count other than h, or more pins than gates admits no order (0), which the
/// gate already refuses, so a caller's index never reaches a shift unchecked (as `mpins::arrangements`).
pub fn arrangements(n: usize, h: usize, k: usize, gates: &[usize], tags: &[usize]) -> u64 {
    if gates.len() != h || k > h || n > 128 || gates.iter().chain(tags).any(|&e| e >= n) {
        return 0;
    }
    let bit = |x: usize| 1u128 << x;
    let gates_m = gates.iter().fold(0u128, |m, g| m | bit(*g));
    let tags_m = tags.iter().fold(0u128, |m, t| m | bit(*t));
    let fact = (1..=u64::try_from(h - k).unwrap_or(0)).product::<u64>();
    let mut memo: HashMap<(u128, u128), u64> = HashMap::new();
    go(n, k, fact, gates_m, tags_m, 0, 0, &mut memo)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the recursion's state, as the reference's closure holds it"
)]
fn go(
    n: usize,
    k: usize,
    fact: u64,
    gates: u128,
    tags: u128,
    used: u128,
    shown: u128,
    memo: &mut HashMap<(u128, u128), u64>,
) -> u64 {
    let i = used.count_ones() as usize;
    if i == k {
        return fact;
    }
    if let Some(v) = memo.get(&(used, shown)) {
        return *v;
    }
    let gone = used | shown;
    let mut total = 0u64;
    for g in 0..n {
        if gates & !used & (1u128 << g) == 0 {
            continue;
        }
        let (mut at, mut skip) = (g + 1, i);
        while at < n && (gone & (1u128 << at) != 0 || skip > 0) {
            if gone & (1u128 << at) == 0 {
                skip -= 1;
            }
            at += 1;
        }
        if at < n && (tags & !shown) & (1u128 << at) != 0 {
            total += go(
                n,
                k,
                fact,
                gates,
                tags,
                used | (1u128 << g),
                shown | (1u128 << at),
                memo,
            );
        }
    }
    memo.insert((used, shown), total);
    total
}

/// [`picks`] under the layout's pin rule.
pub fn layout_picks(layout: &PinsLayout, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    match layout.rule {
        PinRule::First => picks(layout.n, layout.pins, entries),
        PinRule::Multi => crate::mpins::picks(layout.n, entries),
        // The witness numbers (raw stack depths) and the tags by group, as the signer solves them.
        PinRule::Tags => crate::tags::picks(layout.n, entries),
    }
}

/// [`arrangements`] under the layout's pin rule.
pub fn layout_arrangements(layout: &PinsLayout, gates: &[usize], tags: &[usize]) -> u64 {
    match layout.rule {
        PinRule::First => arrangements(layout.n, layout.d.len(), layout.pins, gates, tags),
        PinRule::Multi => crate::mpins::arrangements(layout.n, gates, tags),
        PinRule::Tags => crate::tags::arrangements(layout.n, gates, tags, layout.cutoff()),
    }
}

/// Whether a released spend may leave a forger `left` arrangements under `layout`: at most the cutoff, and under
/// [`PinRule::Tags`] exactly one, the spend's own (`Tags80SignerReleased` in the Lean proof assumes multiplicity one).
/// [`layout_arrangements`] counts tags-80 up to `CAP + 1` and exactly below that, so 0 and 1 are exact and anything it
/// reports as 2 is 2 or more: `left == 1` holds exactly when the count is one. A count of 0 means the model takes not
/// even the spend itself, and is refused too.
pub fn arrangements_allowed(layout: &PinsLayout, left: u64) -> bool {
    match layout.rule {
        PinRule::Tags => left == 1,
        PinRule::First | PinRule::Multi => left <= layout.cutoff(),
    }
}

/// The picks a selection's `entries` (pool places by position) disclose and the arrangements they leave: `(the numbers
/// by position, the tags' entries)` when the pins can be met and [`arrangements_allowed`] passes, refused otherwise.
/// Every release of a pins kind goes through this: the signer's [`PinsLock::check`] and the witness it assembles, and
/// the server's release gate for tags-80. The tags returned are the ones the witness discloses.
pub fn check_disclosure(
    layout: &PinsLayout,
    entries: &[usize],
) -> Result<(Vec<usize>, Vec<usize>), QsbError> {
    let mut seen = std::collections::HashSet::new();
    if entries.len() != layout.d.len() || !entries.iter().all(|j| *j < layout.n && seen.insert(*j))
    {
        return Err(QsbError::Solution(
            "an entry twice, or past the pool".into(),
        ));
    }
    let (idx, tags) = layout_picks(layout, entries)
        .ok_or_else(|| QsbError::Solution("the pins cannot be met".into()))?;
    let left = layout_arrangements(layout, entries, &tags);
    if !arrangements_allowed(layout, left) {
        return Err(QsbError::Solution(match layout.rule {
            PinRule::Tags => format!(
                "leaves a forger {} arrangements, not exactly one",
                if left > 1 {
                    "2 or more".to_owned()
                } else {
                    left.to_string()
                }
            ),
            PinRule::First | PinRule::Multi => format!(
                "leaves a forger {left} arrangements, more than {}",
                layout.cutoff()
            ),
        }));
    }
    Ok((idx, tags))
}

/// The script of a layout's public parts.
fn layout_script(
    layout: &PinsLayout,
    coms: &[[u8; 20]],
    pubkey: &[u8; 33],
) -> Result<Vec<u8>, QsbError> {
    match layout.rule {
        PinRule::First => Ok(script_of(coms, pubkey, &layout.d, layout.pins, true)),
        PinRule::Multi => {
            if layout.pins != crate::mpins::PINS {
                return Err(QsbError::Setup("multi-pins has three pins".into()));
            }
            crate::mpins::script_of(coms, pubkey, &layout.d).map(|(s, _)| s)
        }
        PinRule::Tags => {
            if layout.pins != crate::tags::GROUPS {
                return Err(QsbError::Setup("tags-80 has three groups".into()));
            }
            crate::tags::script_of(coms, pubkey, &layout.d).map(|(s, _)| s)
        }
    }
}

/// An opening's longest DER: r of 21 bytes, s of at most 32 (low S), the hash type.
pub const OPENING_MAX: usize = 60;

/// A pins lock's public parts: what the funding output commits to, and what a verifier needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinsPublic {
    /// The layout.
    pub layout: PinsLayout,
    /// `C_1 .. C_N`.
    pub coms: Vec<[u8; 20]>,
    /// The ordinary key.
    pub pubkey: [u8; 33],
    /// The witness script.
    pub script: Vec<u8>,
    /// Where `D_0 .. D_h` begin in the script: 0, then after each separator.
    pub codes: Vec<usize>,
}

impl PinsPublic {
    /// From the public parts of a vault of `kind`, checked against its layout's limits.
    pub fn for_kind(
        kind: LockKind,
        coms: Vec<[u8; 20]>,
        pubkey: [u8; 33],
    ) -> Result<Self, QsbError> {
        let Layout::Pins(layout) = kind.layout() else {
            return Err(QsbError::Setup(format!("{kind} is not a pins kind")));
        };
        Self::build(layout, coms, pubkey)
    }

    /// From the public parts under any layout. Test builds only: production takes the kind's layout.
    #[cfg(any(test, feature = "test-lengths"))]
    pub fn new(
        layout: PinsLayout,
        coms: Vec<[u8; 20]>,
        pubkey: [u8; 33],
    ) -> Result<Self, QsbError> {
        Self::build(layout, coms, pubkey)
    }

    fn build(layout: PinsLayout, coms: Vec<[u8; 20]>, pubkey: [u8; 33]) -> Result<Self, QsbError> {
        if coms.len() != layout.n || coms.len() > 128 || layout.pins > layout.d.len() {
            return Err(QsbError::Setup(
                "commitments, positions and pins do not fit the layout".into(),
            ));
        }
        let script = layout_script(&layout, &coms, &pubkey)?;
        let mut codes = vec![0];
        codes.extend(separators_after(&script)?);
        if codes.len() != layout.d.len() + 1 {
            return Err(QsbError::Setup("a separator per position".into()));
        }
        if count_ops(&script)? > MAX_OPS {
            return Err(QsbError::Setup("more than 201 operations".into()));
        }
        Ok(Self {
            layout,
            coms,
            pubkey,
            script,
            codes,
        })
    }

    /// The funding output's scriptPubKey: `0020 <sha256(script)>`.
    pub fn script_pubkey(&self) -> Vec<u8> {
        p2wsh_script_pubkey(&self.script)
    }

    /// The registry's script hash: SHA-256 of the scriptPubKey, lowercase hex.
    pub fn script_hash(&self) -> String {
        hex::encode(sha256::Hash::hash(&self.script_pubkey()).to_byte_array())
    }

    /// `D_0 .. D_h` of input 0 of `tx`, for a funding worth `amount`.
    pub fn digests(&self, tx: &Transaction, amount: u64) -> Result<Vec<[u8; 32]>, QsbError> {
        self.codes
            .iter()
            .map(|at| {
                let code = self.script.get(*at..).unwrap_or_default();
                bip143_digest(tx, 0, code, amount, u32::from(SIGHASH_ALL))
            })
            .collect()
    }

    /// The most arrangements a published spend may leave: `(h - k)!`.
    pub fn cutoff(&self) -> u64 {
        self.layout.cutoff()
    }

    /// The positions, strictest first (the search's order).
    pub fn order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.layout.d.len()).collect();
        order.sort_by_key(|i| self.layout.d.get(*i).copied().unwrap_or(0));
        order
    }

    /// The most virtual bytes a spend paying these outputs can take, every witness item at its longest (only the
    /// ordinary signature and a position's number can be shorter): `spend_vsize`, plus the nonce output.
    pub fn spend_vsize(&self, output_scripts: &[&[u8]]) -> u64 {
        self.spend_vsize_with(output_scripts, 34)
    }

    /// [`PinsPublic::spend_vsize`] with a nonce output script of `nonce_script_len` bytes (a `fresh-aligned` spend's
    /// is padded: [`crate::spend::aligned_script_len`]).
    pub fn spend_vsize_with(&self, output_scripts: &[&[u8]], nonce_script_len: usize) -> u64 {
        let size = |n: usize| bitcoin::VarInt::from(n).size();
        let mut items = vec![73usize];
        items.extend(std::iter::repeat_n(32, self.layout.tags_below()));
        for (i, d) in self.layout.d.iter().enumerate() {
            if self.layout.pin_of(i).is_some() {
                items.push(32);
            }
            items.extend([usize::from(*d), 33, OPENING_MAX, 33, 1]);
        }
        items.push(self.script.len());
        let witness = 2 + size(items.len()) + items.iter().map(|n| size(*n) + n).sum::<usize>();
        let outs: usize = output_scripts
            .iter()
            .map(|s| 8 + size(s.len()) + s.len())
            .sum::<usize>()
            + 8
            + size(nonce_script_len)
            + nonce_script_len;
        let base = 4 + 1 + 41 + size(output_scripts.len() + 1) + outs + 4;
        ((4 * base + witness) as u64).div_ceil(4)
    }
}

/// A pins lock with its secrets: the signer's half.
pub struct PinsLock {
    public: PinsPublic,
    secrets: PinsSecrets,
    /// The DER openings `Sigma_j`, wiped on drop.
    openings: Zeroizing<Vec<Vec<u8>>>,
    /// Their tags `SHA256(Sigma_j)`, wiped on drop.
    tags: Zeroizing<Vec<[u8; 32]>>,
}

impl std::fmt::Debug for PinsLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinsLock")
            .field("script_hash", &self.public.script_hash())
            .finish_non_exhaustive()
    }
}

/// One position's solution: the entry (pool place, 0-based) and the sign.
pub type Pick = (usize, i8);

impl PinsLock {
    /// Vault `index` of `kind` from the wallet's SLIP-21 key ([`derive::slip21_key`]): the kind's label, its layout,
    /// its secrets, its lock. The kind fixes every size, so a restore from (seed, network, kind, index) rebuilds the
    /// script that was funded. Refuses a kind of another family.
    pub fn derive(
        slip21: &[u8; 32],
        network: Network,
        kind: LockKind,
        index: u32,
    ) -> Result<Self, QsbError> {
        let Layout::Pins(layout) = kind.layout() else {
            return Err(QsbError::Setup(format!("{kind} is not a pins kind")));
        };
        let key = derive::vault_key(slip21, network, kind, index)?;
        let secrets = derive::pins(&key, &layout)?;
        Self::build(layout, secrets)
    }

    /// The lock of these secrets under any layout. Test builds only: production derives with [`Self::derive`].
    #[cfg(any(test, feature = "test-lengths"))]
    pub fn new(layout: PinsLayout, secrets: PinsSecrets) -> Result<Self, QsbError> {
        Self::build(layout, secrets)
    }

    /// The public parts: what the funding output commits to.
    pub fn public(&self) -> &PinsPublic {
        &self.public
    }

    /// The lock of these secrets, checked against key generation's rules.
    fn build(layout: PinsLayout, secrets: PinsSecrets) -> Result<Self, QsbError> {
        let coms: Vec<[u8; 20]> = secrets.scalars.iter().map(pins_commitment).collect();
        let pubkey = ec::mul_g(&secrets.key)?;
        let public = PinsPublic::build(layout, coms, pubkey)?;
        let openings: Zeroizing<Vec<Vec<u8>>> =
            Zeroizing::new(secrets.scalars.iter().map(opening).collect());
        let tags = Zeroizing::new(
            openings
                .iter()
                .map(|o| sha256::Hash::hash(o).to_byte_array())
                .collect(),
        );
        let lock = Self {
            public,
            secrets,
            openings,
            tags,
        };
        lock.check_setup()?;
        Ok(lock)
    }

    /// Low-S openings inside `L < s <= (n - 1) / 2`, distinct commitments, every two of the 2N signed scalars more
    /// than 2L apart around the circle (`check_setup`).
    fn check_setup(&self) -> Result<(), QsbError> {
        let d_max = self.public.layout.d.iter().copied().max().unwrap_or(59);
        check_windows(&self.secrets.scalars, d_max)?;
        let mut seen = std::collections::HashSet::new();
        if !self.public.coms.iter().all(|c| seen.insert(*c)) {
            return Err(QsbError::Setup("two commitments are the same".into()));
        }
        Ok(())
    }

    /// The funding output this vault may be paid at, checked against the proof's bytes: the script rebuilt from the
    /// commitments of this lock's own scalars (in pool order) and its own key by [`crate::proven`], with none of the
    /// builder's code, must be the witness script, and `OP_0 PUSH32 SHA256` of it the scriptPubKey. Refused on any
    /// difference, and for a kind with no proven script (`mpins-80-dev`). Pay only what this returns.
    pub fn proven_script_pubkey(&self) -> Result<[u8; 34], QsbError> {
        let coms: Vec<[u8; 20]> = self.secrets.scalars.iter().map(pins_commitment).collect();
        let pubkey = ec::mul_g(&self.secrets.key)?;
        let script = crate::proven::script(&self.public.layout, &coms, &pubkey)?;
        if script != self.public.script {
            return Err(QsbError::Setup(
                "the vault's witness script is not the proven script of its commitments and key"
                    .into(),
            ));
        }
        let spk = crate::proven::p2wsh(&script);
        if spk.as_slice() != self.public.script_pubkey().as_slice() {
            return Err(QsbError::Setup(
                "the vault's output is not OP_0 PUSH32 SHA256 of its proven script".into(),
            ));
        }
        Ok(spk)
    }

    /// The signed scalars, sorted, with their ids: secret, wiped when the caller drops it.
    pub fn table(&self) -> Zeroizing<Vec<(U256, u32)>> {
        Zeroizing::new(signed_table(&self.secrets.scalars))
    }

    /// The signer's test of one transaction: an entry for each position, all distinct, every pin met, no more than
    /// the cutoff's arrangements left and no key at infinity. `None` when it does not pass.
    pub fn try_tx(&self, tx: &Transaction, amount: u64) -> Result<Option<Vec<Pick>>, QsbError> {
        let dig = self.public.digests(tx, amount)?;
        let table = self.table();
        let h = self.public.layout.d.len();
        let mut sol: Vec<Option<Pick>> = vec![None; h];
        for i in self.public.order() {
            let (z1, z0) = (dig.get(i), dig.get(i + 1));
            let (Some(z1), Some(z0), Some(d)) = (z1, z0, self.public.layout.d.get(i)) else {
                return Err(QsbError::Range("position".into()));
            };
            let (a, l) = bounds(*d)?;
            let Some(id) = lookup(&table, &predicate::distance(z0, z1), &a, &l) else {
                return Ok(None);
            };
            if let Some(slot) = sol.get_mut(i) {
                *slot = Some(id_parts(id));
            }
        }
        let sol: Vec<Pick> = sol.into_iter().flatten().collect();
        match self.check_solution(&dig, &sol) {
            Ok(_) => Ok(Some(sol)),
            Err(QsbError::Solution(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether `sol` passes at these digests and may be published: the picks it discloses ([`check_disclosure`]).
    fn check_solution(
        &self,
        dig: &[[u8; 32]],
        sol: &[Pick],
    ) -> Result<(Vec<usize>, Vec<usize>), QsbError> {
        let p = &self.public;
        let h = p.layout.d.len();
        if sol.len() != h {
            return Err(QsbError::Solution("one entry a position".into()));
        }
        if let Some(i) = sol.iter().position(|(_, e)| !predicate::is_sign(*e)) {
            // Zero is `sign_of`'s "no match": compared as it stands it would let a missed position pass.
            return Err(QsbError::Solution(format!(
                "position {i}: a sign is 1 or -1"
            )));
        }
        let entries: Vec<usize> = sol.iter().map(|(j, _)| *j).collect();
        let picks = check_disclosure(&p.layout, &entries)?;
        for (i, (j, e)) in sol.iter().enumerate() {
            let (Some(z1), Some(z0), Some(s), Some(d)) = (
                dig.get(i),
                dig.get(i + 1),
                self.secrets.scalars.get(*j),
                p.layout.d.get(i),
            ) else {
                return Err(QsbError::Solution("position".into()));
            };
            if predicate::sign_of(z0, z1, s, *d)? != *e {
                return Err(QsbError::Solution(format!(
                    "position {i}: the opening misses its window"
                )));
            }
            if predicate::items(z0, z1, s, *e)?.is_none() {
                return Err(QsbError::Solution(format!(
                    "position {i}: a key at infinity"
                )));
            }
        }
        Ok(picks)
    }

    /// A search hit checked without signing it: the spend's shape and money against `funding`, which must pay this
    /// vault, then `sol` against the spend's digests as [`Self::assemble`] checks it (an entry per position, all
    /// distinct, every pin met, no more than the cutoff's arrangements left, every opening in its window and no key
    /// at infinity). No witness is built and nothing is signed, so a hit can be committed before any signature over
    /// it exists. The interpreter runs only on the signed spend ([`Self::assemble`]).
    pub fn check(&self, tx: &Transaction, funding: &Funding, sol: &[Pick]) -> Result<(), QsbError> {
        self.check_as(tx, funding, sol, crate::spend::SpendMode::Fresh)
    }

    /// [`Self::check`] for a spend searched in `mode` (its shape: [`crate::spend::check_shape_as`]).
    pub fn check_as(
        &self,
        tx: &Transaction,
        funding: &Funding,
        sol: &[Pick],
        mode: crate::spend::SpendMode,
    ) -> Result<(), QsbError> {
        crate::spend::check_shape_as(tx, crate::kind::Family::Pins, funding.outpoint(), mode)?;
        if funding.script_pubkey() != self.public.script_pubkey().as_slice() {
            return Err(QsbError::Gate(
                "the funding output does not pay this vault".into(),
            ));
        }
        crate::spend::check_value(tx, funding)?;
        if tx
            .input
            .iter()
            .any(|i| !i.witness.is_empty() || !i.script_sig.is_empty())
        {
            return Err(QsbError::Shape("the spend is not unsigned".into()));
        }
        let dig = self.public.digests(tx, funding.amount())?;
        self.check_solution(&dig, sol).map(|_| ())
    }

    /// The witness of a spend: refuses a solution that does not pass, whose pins cannot be met, or that leaves a
    /// forger more arrangements than the cutoff. Crate-private: the openings leave only through [`Self::assemble`],
    /// after the gate.
    pub(crate) fn witness(
        &self,
        tx: &Transaction,
        amount: u64,
        sol: &[Pick],
    ) -> Result<Zeroizing<Vec<Vec<u8>>>, QsbError> {
        let dig = self.public.digests(tx, amount)?;
        // The numbers and tags laid out below are the ones the check counted.
        let (idx, tags) = self.check_solution(&dig, sol)?;
        let p = &self.public;
        let mut groups: Zeroizing<Vec<Vec<Vec<u8>>>> = Zeroizing::new(Vec::new());
        for (i, (j, e)) in sol.iter().enumerate() {
            let (Some(z1), Some(z0), Some(s), Some(op), Some(ix)) = (
                dig.get(i),
                dig.get(i + 1),
                self.secrets.scalars.get(*j),
                self.openings.get(*j),
                idx.get(i),
            ) else {
                return Err(QsbError::Solution("position".into()));
            };
            let (t, a, b) = predicate::items(z0, z1, s, *e)?
                .ok_or_else(|| QsbError::Solution("a key at infinity".into()))?;
            let mut g = Vec::new();
            if let Some(c) = p.layout.pin_of(i) {
                let tag = tags
                    .get(c)
                    .and_then(|t| self.tags.get(*t))
                    .ok_or_else(|| QsbError::Solution("tag".into()))?;
                g.push(tag.to_vec());
            }
            let number = encode_num(i64::try_from(*ix).unwrap_or(0));
            match p.layout.rule {
                PinRule::First | PinRule::Tags => {
                    g.extend([t, a.to_vec(), op.clone(), b.to_vec(), number]);
                }
                // The number sits under T (`crate::mpins::GROUP`), out of reach of the pool.
                PinRule::Multi => g.extend([number, t, a.to_vec(), op.clone(), b.to_vec()]),
            }
            groups.push(g);
        }
        let last_digest = dig
            .last()
            .ok_or_else(|| QsbError::Range("digests".into()))?;
        let mut w = Zeroizing::new(vec![ec::sign(&self.secrets.key, last_digest)?]);
        // Tags over groups: the groups' tags, in group order, under the positions' groups (`p2wsh_tags.witness`).
        for t in tags.iter().take(p.layout.tags_below()) {
            let tag = self
                .tags
                .get(*t)
                .ok_or_else(|| QsbError::Solution("tag".into()))?;
            w.push(tag.to_vec());
        }
        for g in groups.iter().rev() {
            w.extend(g.iter().cloned());
        }
        w.push(p.script.clone());
        Ok(w)
    }

    /// The signed spend of `funding`: `tx` with this solution's witness on its input, returned only once the gate
    /// ([`crate::gate::verify_pins`]) passes it. Nothing it refuses carries an opening out.
    pub fn assemble(
        &self,
        tx: &Transaction,
        funding: &Funding,
        sol: &[Pick],
    ) -> Result<Transaction, QsbError> {
        self.assemble_as(tx, funding, sol, crate::spend::SpendMode::Fresh)
    }

    /// [`Self::assemble`] for a spend searched in `mode`, through the gate in that mode
    /// ([`crate::gate::verify_pins_as`]).
    pub fn assemble_as(
        &self,
        tx: &Transaction,
        funding: &Funding,
        sol: &[Pick],
        mode: crate::spend::SpendMode,
    ) -> Result<Transaction, QsbError> {
        let w = self.witness(tx, funding.amount(), sol)?;
        let mut out = tx.clone();
        if let Some(input) = out.input.first_mut() {
            input.witness = bitcoin::Witness::from_slice(&w[..]);
        }
        // On a refusal this function's own copies of the openings are wiped; the transaction's copy is only dropped,
        // since bitcoin's Witness keeps its buffer private.
        crate::gate::verify_pins_as(&self.public, funding, &out, mode)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{arrangements, picks, PinsLock};
    use crate::derive::{self, VaultKey};
    use crate::kind::{Layout, LockKind};

    #[test]
    fn pins_80_has_the_papers_sizes() {
        let Layout::Pins(layout) = LockKind::Pins80.layout() else {
            panic!()
        };
        let key = VaultKey([7; 32]);
        let lock = PinsLock::new(
            layout.clone(),
            derive::fixtures::pins(&key, &layout).unwrap(),
        )
        .unwrap();
        assert_eq!(lock.public.script.len(), 1_985);
        assert_eq!(crate::script::count_ops(&lock.public.script).unwrap(), 201);
        assert_eq!(lock.public.cutoff(), 120);
        let p2wpkh = [0u8; 22];
        // Espresso's spend_vsize gives 1,061 vB with one P2WPKH output; the nonce output adds 43.
        assert_eq!(lock.public.spend_vsize(&[&p2wpkh]), 1_104);
        // A long output script takes its real CompactSize length: 1 byte to 252, 3 to 65,535, then 5.
        let base = lock.public.spend_vsize(&[&p2wpkh]);
        for (len, compact) in [
            (252usize, 1u64),
            (253, 3),
            (65_535, 3),
            (65_536, 5),
            (70_000, 5),
        ] {
            let script = vec![0u8; len];
            assert_eq!(
                lock.public.spend_vsize(&[&script]),
                base + len as u64 - 22 + compact - 1,
                "{len}"
            );
        }
    }

    #[test]
    fn picks_and_arrangements() {
        // Entries 0..9 in order: each pin's entry sits i places below.
        // Cases from Espresso's p2wsh_pins.picks and arrangements (random.seed(1) samples).
        let entries = [17, 72, 8, 32, 15, 63, 57, 60, 48];
        let (idx, tags) = picks(79, 4, &entries).unwrap();
        assert_eq!(idx, [17, 70, 8, 28, 13, 56, 50, 52, 41]);
        assert_eq!(tags, [18, 74, 11, 36]);
        assert_eq!(arrangements(79, 9, 4, &entries, &tags), 120);
        assert!(picks(79, 4, &[0, 1, 2, 3, 4, 5, 6, 7, 8]).is_none());
    }

    /// A caller's bad index is refused, never shifted: 128 and up would overflow a u128 mask, and more pins than gates
    /// would underflow the count of free orders.
    #[test]
    fn arrangements_refuse_indices_outside_the_pool() {
        let entries = [17, 72, 8, 32, 15, 63, 57, 60, 48];
        let tags = [18, 74, 11, 36];
        assert_eq!(arrangements(79, 9, 4, &entries, &[18, 74, 11, 128]), 0);
        assert_eq!(arrangements(79, 9, 4, &entries, &[18, 74, 11, 79]), 0);
        assert_eq!(
            arrangements(79, 9, 4, &entries, &[18, 74, 11, usize::MAX]),
            0
        );
        let mut far = entries;
        far[8] = 200;
        assert_eq!(arrangements(79, 9, 4, &far, &tags), 0);
        assert_eq!(arrangements(129, 9, 4, &entries, &tags), 0);
        assert_eq!(arrangements(79, 9, 4, &entries[..8], &tags), 0);
        assert_eq!(arrangements(79, 9, 10, &entries, &tags), 0);
        // The pool's last place is still inside it: the same count as any place the pins never reach (120, checked by
        // enumerating the four pinned positions and ordering the other five).
        let mut last = entries;
        last[8] = 127;
        assert_eq!(arrangements(128, 9, 4, &last, &tags), 120);
    }
}
