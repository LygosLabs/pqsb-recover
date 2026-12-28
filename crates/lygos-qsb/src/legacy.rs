//! Legacy PQSB with four components (`legacy-124`). Ported from Espresso's `qsb2/legacy_four.py` and the parts of
//! `qsb2/legacy.py` it builds on (944bc93).
//!
//! Four repetitions with one position each. Repetition 0 opens one of its own N_0 scalars and is searched over the
//! spend's nonce; repetitions 1, 2 and 3 each open one of their own scalars and t_i entries of one shared list of K
//! secrets, whose choice changes their first digest through FindAndDelete.
//!
//! - the scalars: four vectors committed as `SHA1(Sigma)`; each repetition opens one scalar of its own vector.
//! - the list: K entries, a nine-byte dummy signature `J_e` pushed directly before `C_e = HASH160(SHA256(x_e))`.
//!   Repetition 1 opens `x_e` (`OP_SHA256 OP_HASH160`), 2 `SHA256(x_e)` (`OP_HASH160`), 3 `SHA256(SHA256(x_e))`
//!   (`OP_RIPEMD160`). Selecting an entry consumes its dummy signature, so no later repetition selects it again.
//! - the selectors: `<i> OP_ROLL OP_DUP OP_PICK <o> OP_ROLL <hash> OP_EQUALVERIFY OP_ROLL`, no clamp on a list index;
//!   the script opens with `OP_DEPTH <items> OP_EQUALVERIFY`, and what each repetition leaves on the stack bounds what
//!   an index can reach. A scalar index is clamped: `<mi> OP_ROLL <c> OP_MIN OP_ROLL <S> OP_PICK OP_SHA1
//!   OP_EQUALVERIFY`.
//! - the digests: the co-signature and repetition 0's first two checks at W (the whole script); repetition 0's last
//!   two at V, after the first separator; repetition i's `OP_CHECKMULTISIG` at V with its t_i dummy signatures
//!   deleted; its last two checks after a separator of its own, `Y_i`.
//!
//! Every depth the script names is read from a model of the stack (`_Stack`), and the script's bytes do not depend
//! on the spend's choice: [`LegacyPublic::new`] builds it for two choices and refuses a difference.

#![allow(
    clippy::indexing_slicing,
    reason = "repetition indices run over 0..4 on the layout's fixed arrays; a choice is range-checked (check_choice) before anything indexes with it"
)]

use std::collections::{HashMap, HashSet};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::Transaction;

use crate::derive::{legacy_scalar_commitment, list_commitment, opening, LegacySecrets};
use crate::kind::{Layout, LegacyLayout, LockKind};
use crate::predicate::{self, check_windows};
use crate::script::{
    count_ops, find_and_delete, int, num, push, strip_separators, MAX_OPS, MAX_SCRIPT_SIZE, OP_0,
    OP_2DUP, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DEPTH,
    OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_MIN, OP_OVER, OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SHA1,
    OP_SHA256, OP_SIZE,
};
use crate::spend::Funding;
use crate::tx::{legacy_digest, SIGHASH_ALL};
use crate::u256::U256;
use crate::{derive, ec, Network, QsbError};

use zeroize::{Zeroize, Zeroizing};

/// The floor pushed between the scalar vectors and the list.
pub const FLOOR: [u8; 1] = [0x42];

/// The co-signature's longest encoding under low S: DER with an r of 33 bytes and an s of 32, and the hash type.
pub const COSIG_MAX: usize = 72;

/// A dummy signature's push: `0x09` and its nine bytes.
pub const PUSH: usize = 10;

/// The 58 numbers below 128 that are x-coordinates of curve points (`legacy.DUMMY_X`).
pub const DUMMY_X: [u8; 58] = [
    1, 2, 3, 4, 6, 8, 12, 13, 14, 16, 20, 22, 25, 27, 32, 33, 38, 39, 43, 44, 45, 47, 48, 52, 56,
    57, 59, 61, 63, 64, 66, 69, 73, 74, 76, 77, 81, 82, 83, 85, 88, 89, 90, 91, 95, 97, 102, 104,
    106, 107, 110, 111, 112, 115, 118, 119, 123, 126,
];

/// Distinct nine-byte signatures `(x, y)`, x a curve x-coordinate below 128, type ALL (`dummy_signatures`). Public.
pub fn dummy_signatures(count: usize) -> Vec<[u8; 9]> {
    (0..count)
        .map(|i| {
            let x = DUMMY_X.get(i % DUMMY_X.len()).copied().unwrap_or(1);
            let y = u8::try_from(i / DUMMY_X.len() + 1).unwrap_or(0x7f);
            [0x30, 0x06, 0x02, 0x01, x, 0x02, 0x01, y, 0x01]
        })
        .collect()
}

/// The key under which a dummy signature verifies at digest `z` (`_dummy_key`).
pub fn dummy_key(sig: &[u8; 9], z: &[u8; 32]) -> Result<[u8; 33], QsbError> {
    ec::dummy_key(sig[4], sig[7], z)
}

/// What each repetition's opened list entry is hashed with before `OP_EQUALVERIFY` (`OPEN_OPS`).
fn open_ops(i: usize) -> &'static [u8] {
    match i {
        1 => &[OP_SHA256, OP_HASH160],
        2 => &[OP_HASH160],
        _ => &[OP_RIPEMD160],
    }
}

/// A stack label (`witness_labels` and the copies `_layout` names).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Lab {
    /// A repetition's scalar index.
    Mi(usize),
    /// A repetition's opening Sigma.
    S(usize),
    /// A repetition's T.
    T(usize),
    /// A repetition's key A.
    A(usize),
    /// A repetition's key B.
    B(usize),
    /// A list entry's dummy key.
    Pub(usize, usize),
    /// A list entry's opening.
    Open(usize, usize),
    /// A list entry's index.
    Idx(usize, usize),
    /// The co-signature.
    Cosig,
    /// A copy that the next operation consumes.
    X,
    /// Repetition 0's T copy.
    Tc0,
    /// A scalar commitment.
    P(usize, usize),
    /// The floor.
    Floor,
    /// A list entry's dummy signature.
    J(usize),
    /// A list entry's commitment.
    C(usize),
    /// `OP_CHECKMULTISIG`'s extra item.
    Dummy(usize),
    /// Copies for `OP_CHECKMULTISIG`.
    Sc(usize),
    /// A commitment's copy.
    Cc(usize, usize),
    /// A selected dummy signature.
    Jsel(usize, usize),
    /// Copies for `OP_CHECKMULTISIG`.
    Tc(usize),
    /// Copies for `OP_CHECKMULTISIG`.
    M(usize),
    /// Copies for `OP_CHECKMULTISIG`.
    Ac(usize),
    /// Copies for `OP_CHECKMULTISIG`.
    Bc(usize),
    /// Copies for `OP_CHECKMULTISIG`.
    Nk(usize),
    /// The opening's copy a selection hashes.
    Sx(usize),
}

/// A model of the stack as labels, bottom first (`_Stack`).
struct Stack(Vec<Lab>);

impl Stack {
    fn depth(&self, x: Lab) -> Result<usize, QsbError> {
        let at = self
            .0
            .iter()
            .position(|y| *y == x)
            .ok_or_else(|| QsbError::Setup(format!("{x:?} is not on the stack")))?;
        Ok(self.0.len() - 1 - at)
    }

    fn push(&mut self, x: Lab) {
        self.0.push(x);
    }

    fn roll(&mut self, x: Lab) -> Result<i64, QsbError> {
        let d = self.depth(x)?;
        let item = self.0.remove(self.0.len() - 1 - d);
        self.0.push(item);
        Ok(int(d))
    }

    fn pick(&mut self, x: Lab, copy: Lab) -> Result<i64, QsbError> {
        let d = self.depth(x)?;
        self.0.push(copy);
        Ok(int(d))
    }

    fn pop(&mut self, n: usize) -> Vec<Lab> {
        let at = self.0.len().saturating_sub(n);
        self.0.split_off(at)
    }

    fn top(&self, n: usize) -> &[Lab] {
        self.0
            .get(self.0.len().saturating_sub(n)..)
            .unwrap_or_default()
    }
}

/// A spend's choice: the scalar of each repetition (0-based) and the list entries of repetitions 1 to 3 (1 to K, in
/// selection order).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LegacyChoice {
    /// `j_0 .. j_3`.
    pub pick: [usize; 4],
    /// `X_1 .. X_3`.
    pub subs: [Vec<usize>; 3],
}

/// The script, the digest starts of each repetition's two checks, and the honest witness numbers of one choice.
struct Built {
    script: Vec<u8>,
    seps: [(usize, usize); 4],
    honest: HashMap<Lab, i64>,
    limits: HashMap<Lab, i64>,
}

/// A legacy lock's public parts: what the funding output commits to, and what a verifier needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPublic {
    /// The layout.
    pub layout: LegacyLayout,
    /// The four vectors' scalar commitments `SHA1(Sigma)`.
    pub scoms: [Vec<[u8; 20]>; 4],
    /// The list's commitments `C_1 .. C_K`.
    pub coms: Vec<[u8; 20]>,
    /// The co-signature key.
    pub pubkey: [u8; 33],
    /// The dummy signatures `J_1 .. J_K`.
    pub dummies: Vec<[u8; 9]>,
    /// The lock script (the funding output's scriptPubKey, bare).
    pub script: Vec<u8>,
    /// Each repetition's digest starts: `(first, second)`, `(0, v0)` for repetition 0 and `(v0, b_i)` after.
    pub seps: [(usize, usize); 4],
    /// The largest value each number of the scriptSig (`Mi`, `Idx`) takes in an honest spend, whatever the choice: a
    /// scalar index's is its clamp (`OP_MIN`'s bound, the depth of the vector's deepest scalar), a list index's the
    /// depth of entry K's commitment, the deepest the list has. The gate refuses anything above, so a number past the
    /// clamp (which selects the same scalar, a different txid) is never released.
    pub limits: HashMap<Lab, i64>,
}

impl LegacyPublic {
    /// From the public parts of a vault of `kind`, checked against its layout and the consensus limits.
    pub fn for_kind(
        kind: LockKind,
        scoms: [Vec<[u8; 20]>; 4],
        coms: Vec<[u8; 20]>,
        pubkey: [u8; 33],
    ) -> Result<Self, QsbError> {
        let Layout::Legacy(layout) = kind.layout() else {
            return Err(QsbError::Setup(format!("{kind} is not a legacy kind")));
        };
        Self::from_parts(layout, scoms, coms, pubkey)
    }

    /// From the public parts under any layout. Test builds only: production takes the kind's layout.
    #[cfg(any(test, feature = "test-lengths"))]
    pub fn new(
        layout: LegacyLayout,
        scoms: [Vec<[u8; 20]>; 4],
        coms: Vec<[u8; 20]>,
        pubkey: [u8; 33],
    ) -> Result<Self, QsbError> {
        Self::from_parts(layout, scoms, coms, pubkey)
    }

    fn from_parts(
        layout: LegacyLayout,
        scoms: [Vec<[u8; 20]>; 4],
        coms: Vec<[u8; 20]>,
        pubkey: [u8; 33],
    ) -> Result<Self, QsbError> {
        if scoms.iter().zip(layout.n).any(|(v, n)| v.len() != n) || coms.len() != layout.k {
            return Err(QsbError::Setup("commitments do not fit the layout".into()));
        }
        if layout.t.iter().sum::<usize>() > layout.k
            || layout.n.contains(&0)
            || layout.k > DUMMY_X.len() * 127
        {
            return Err(QsbError::Setup("the layout's sizes do not fit".into()));
        }
        let dummies = dummy_signatures(layout.k);
        let mut public = Self {
            layout,
            scoms,
            coms,
            pubkey,
            dummies,
            script: Vec::new(),
            seps: [(0, 0); 4],
            limits: HashMap::new(),
        };
        let [t1, t2, t3] = public.layout.t;
        let k = public.layout.k;
        let first = LegacyChoice {
            pick: [0; 4],
            subs: [
                (1..=t1).collect(),
                (t1 + 1..=t1 + t2).collect(),
                (t1 + t2 + 1..=t1 + t2 + t3).collect(),
            ],
        };
        let built = public.build(&first)?;
        let other = LegacyChoice {
            pick: public.layout.n.map(|n| n - 1),
            subs: [
                (k - t1 + 1..=k).rev().collect(),
                (k - t1 - t2 + 1..=k - t1).rev().collect(),
                (k - t1 - t2 - t3 + 1..=k - t1 - t2).rev().collect(),
            ],
        };
        let other = public.build(&other)?;
        if other.script != built.script || other.limits != built.limits {
            return Err(QsbError::Setup("a depth depends on the choice".into()));
        }
        public.script = built.script;
        public.seps = built.seps;
        public.limits = built.limits;
        if public.script.len() > MAX_SCRIPT_SIZE {
            return Err(QsbError::Setup(format!(
                "{} bytes, over 10,000",
                public.script.len()
            )));
        }
        if count_ops(&public.script)? > MAX_OPS {
            return Err(QsbError::Setup("more than 201 operations".into()));
        }
        let all: Vec<&[u8; 20]> = public
            .scoms
            .iter()
            .flatten()
            .chain(public.coms.iter())
            .collect();
        let mut seen = HashSet::new();
        if !all.iter().all(|c| seen.insert(**c)) {
            return Err(QsbError::Setup("two commitments are the same".into()));
        }
        if all.iter().any(|c| crate::script::is_strict_der(*c)) {
            return Err(QsbError::Setup(
                "a commitment reads as a strict DER signature".into(),
            ));
        }
        Ok(public)
    }

    /// The registry's script hash: SHA-256 of the bare scriptPubKey, lowercase hex.
    pub fn script_hash(&self) -> String {
        hex::encode(sha256::Hash::hash(&self.script).to_byte_array())
    }

    /// The scriptSig items, bottom first: repetitions 3, 2, 1, then repetition 0, then the co-signature.
    pub fn witness_labels(&self) -> Vec<Lab> {
        let mut out = Vec::new();
        for i in [3usize, 2, 1] {
            let t = self.layout.t[i - 1];
            out.extend([Lab::Mi(i), Lab::S(i), Lab::T(i), Lab::A(i), Lab::B(i)]);
            out.extend((0..t).map(|k| Lab::Pub(i, k)));
            out.extend((0..t).map(|k| Lab::Open(i, k)));
            out.extend((0..t).map(|k| Lab::Idx(i, k)));
        }
        out.extend([
            Lab::Mi(0),
            Lab::S(0),
            Lab::B(0),
            Lab::T(0),
            Lab::A(0),
            Lab::Cosig,
        ]);
        out
    }

    /// Whether `choice` is one a spend may carry: each scalar index inside its vector, each subset `t_i` entries of
    /// 1 to K, no entry twice in one subset or across subsets.
    pub fn check_choice(&self, choice: &LegacyChoice) -> Result<(), QsbError> {
        if choice.pick.iter().zip(self.layout.n).any(|(j, n)| *j >= n) {
            return Err(QsbError::Solution("a scalar index past its vector".into()));
        }
        let mut seen = HashSet::new();
        for (sub, t) in choice.subs.iter().zip(self.layout.t) {
            if sub.len() != t {
                return Err(QsbError::Solution("a subset of the wrong size".into()));
            }
            if !sub
                .iter()
                .all(|e| (1..=self.layout.k).contains(e) && seen.insert(*e))
            {
                return Err(QsbError::Solution(
                    "a list entry out of range or selected twice".into(),
                ));
            }
        }
        Ok(())
    }

    /// Whether `tx`'s scriptSig carries exactly the numbers an honest spend of `choice` carries: each scalar index
    /// (`Mi`) and list index (`Idx`) as [`Self::build`] lays them out for that choice. Those numbers are what select
    /// the scalars and list entries the spend opens, so equal numbers are the same disclosure and other numbers are
    /// another. Every item must be one push of the layout's ([`Self::witness_labels`]). `false` where the choice is
    /// refused or the scriptSig is not the layout's. Nothing here checks that the spend is valid; the gate does that.
    pub fn discloses(&self, tx: &Transaction, choice: &LegacyChoice) -> bool {
        let (Ok(built), Some(input)) = (self.build(choice), tx.input.first()) else {
            return false;
        };
        let Ok(tokens) = crate::script::tokenize(input.script_sig.as_bytes()) else {
            return false;
        };
        let labels = self.witness_labels();
        tokens.len() == labels.len()
            && tokens.iter().zip(&labels).all(|(t, lab)| match lab {
                Lab::Mi(_) | Lab::Idx(..) => {
                    let number = match (t.op, t.data) {
                        (0x00, _) => Some(0),
                        (0x51..=0x60, _) => Some(i64::from(t.op) - 0x50),
                        (_, Some(d)) if d.len() <= 4 => Some(crate::script::decode_num(d)),
                        _ => None,
                    };
                    number.is_some() && number == built.honest.get(lab).copied()
                }
                _ => true,
            })
    }

    /// The script for `choice` (`_layout`).
    #[allow(
        clippy::too_many_lines,
        reason = "one script, read top to bottom as the reference builds it"
    )]
    fn build(&self, choice: &LegacyChoice) -> Result<Built, QsbError> {
        self.check_choice(choice)?;
        let labels = self.witness_labels();
        let items = int(labels.len());
        let mut st = Stack(labels);
        let mut s: Vec<u8> = Vec::with_capacity(10_000);
        let mut honest: HashMap<Lab, i64> = HashMap::new();
        let mut limits: HashMap<Lab, i64> = HashMap::new();
        s.push(OP_DEPTH);
        s.extend(num(items));
        s.push(OP_EQUALVERIFY);
        s.extend(push(&self.pubkey));
        s.push(OP_CHECKSIGVERIFY);
        st.pop(1);
        if st.top(5) != [Lab::Mi(0), Lab::S(0), Lab::B(0), Lab::T(0), Lab::A(0)] {
            return Err(QsbError::Setup("repetition 0's items".into()));
        }
        s.extend(num(st.pick(Lab::S(0), Lab::X)?));
        s.push(OP_PICK);
        s.push(OP_OVER);
        st.push(Lab::X);
        s.push(OP_CHECKSIGVERIFY);
        st.pop(2);
        s.extend([OP_OVER, OP_SIZE]);
        s.extend(num(i64::from(self.layout.d[0])));
        s.push(OP_EQUALVERIFY);
        st.push(Lab::Tc0);
        s.extend(num(st.pick(Lab::B(0), Lab::X)?));
        s.extend([OP_PICK, OP_CHECKSIGVERIFY]);
        st.pop(2);
        s.push(OP_CODESEPARATOR);
        let v0 = s.len();
        s.push(OP_CHECKSIGVERIFY);
        st.pop(2);
        s.extend([OP_2DUP, OP_CHECKSIGVERIFY]);
        for j in (0..self.layout.n[0]).rev() {
            s.extend(push(&self.scoms[0][j]));
            st.push(Lab::P(0, j));
        }
        select_scalar(0, choice.pick[0], &mut s, &mut st, &mut honest, &mut limits)?;
        for i in [3usize, 2, 1] {
            for j in (0..self.layout.n[i]).rev() {
                s.extend(push(&self.scoms[i][j]));
                st.push(Lab::P(i, j));
            }
        }
        s.extend(push(&FLOOR));
        st.push(Lab::Floor);
        for e in (1..=self.layout.k).rev() {
            s.extend(push(&self.dummies[e - 1]));
            st.push(Lab::J(e));
            s.extend(push(&self.coms[e - 1]));
            st.push(Lab::C(e));
        }
        for i in [1usize, 2, 3] {
            let t = self.layout.t[i - 1];
            select_scalar(i, choice.pick[i], &mut s, &mut st, &mut honest, &mut limits)?;
            s.push(OP_0);
            st.push(Lab::Dummy(i));
            s.extend(num(st.pick(Lab::S(i), Lab::Sc(i))?));
            s.push(OP_PICK);
            for (k, &e) in choice.subs[i - 1].iter().enumerate().take(t) {
                s.extend(num(st.roll(Lab::Idx(i, k))?));
                s.push(OP_ROLL);
                let at = int(st.depth(Lab::C(e))?);
                honest.insert(Lab::Idx(i, k), at);
                // Entry K's commitment sits two above the floor (its dummy signature between) and is the deepest
                // of the list; nothing under the floor moves but one scalar a vector, so this does not depend on
                // the choice.
                limits.insert(Lab::Idx(i, k), int(st.depth(Lab::Floor)?) - 2);
                s.extend([OP_DUP, OP_PICK]);
                st.push(Lab::Cc(i, k));
                s.extend(num(st.roll(Lab::Open(i, k))?));
                s.push(OP_ROLL);
                s.extend(open_ops(i));
                s.push(OP_EQUALVERIFY);
                st.pop(2);
                s.push(OP_ROLL);
                st.pop(1);
                if int(st.depth(Lab::J(e))?) != at {
                    return Err(QsbError::Setup(
                        "the dummy signature is not under its commitment".into(),
                    ));
                }
                st.roll(Lab::J(e))?;
                if let Some(top) = st.0.last_mut() {
                    *top = Lab::Jsel(i, e);
                }
            }
            s.extend(num(st.pick(Lab::T(i), Lab::Tc(i))?));
            s.extend([OP_PICK, OP_SIZE]);
            s.extend(num(i64::from(self.layout.d[i])));
            s.push(OP_EQUALVERIFY);
            let m = int(t) + 2;
            s.extend(num(m));
            st.push(Lab::M(i));
            s.extend(num(st.pick(Lab::A(i), Lab::Ac(i))?));
            s.push(OP_PICK);
            for k in 0..t {
                s.extend(num(st.roll(Lab::Pub(i, k))?));
                s.push(OP_ROLL);
            }
            s.extend(num(st.pick(Lab::B(i), Lab::Bc(i))?));
            s.push(OP_PICK);
            s.extend(num(m));
            s.push(OP_CHECKMULTISIGVERIFY);
            st.push(Lab::Nk(i));
            let mut want = vec![Lab::Nk(i), Lab::Bc(i)];
            want.extend((0..t).rev().map(|k| Lab::Pub(i, k)));
            want.extend([Lab::Ac(i), Lab::M(i), Lab::Tc(i)]);
            want.extend((0..t).rev().map(|k| Lab::Jsel(i, choice.subs[i - 1][k])));
            want.extend([Lab::Sc(i), Lab::Dummy(i)]);
            let got: Vec<Lab> = st.top(want.len()).iter().rev().copied().collect();
            if got != want {
                return Err(QsbError::Setup(
                    "OP_CHECKMULTISIG does not see what it should".into(),
                ));
            }
            st.pop(want.len());
        }
        let mut seps = [(0, v0); 4];
        for (i, sep) in seps.iter_mut().enumerate().skip(1) {
            s.push(OP_CODESEPARATOR);
            let b = s.len();
            for x in [Lab::T(i), Lab::A(i), Lab::S(i), Lab::B(i)] {
                s.extend(num(st.roll(x)?));
                s.push(OP_ROLL);
            }
            s.push(OP_CHECKSIGVERIFY);
            s.push(if i == 3 {
                OP_CHECKSIG
            } else {
                OP_CHECKSIGVERIFY
            });
            st.pop(4);
            *sep = (v0, b);
        }
        let left = st.0.iter().any(|x| {
            matches!(
                x,
                Lab::T(_)
                    | Lab::A(_)
                    | Lab::Pub(..)
                    | Lab::Open(..)
                    | Lab::Idx(..)
                    | Lab::Mi(_)
                    | Lab::Cosig
            )
        });
        if left {
            return Err(QsbError::Setup("a scriptSig item is left".into()));
        }
        Ok(Built {
            script: s,
            seps,
            honest,
            limits,
        })
    }

    /// The script code a repetition's first digest signs: from its start, with this choice's dummy signatures
    /// deleted, separators stripped.
    pub fn first_code(&self, i: usize, choice: &LegacyChoice) -> Vec<u8> {
        let (a, _) = self.seps[i];
        let mut code = self.script.get(a..).unwrap_or_default().to_vec();
        if i > 0 {
            for e in &choice.subs[i - 1] {
                if let Some(j) = self.dummies.get(e - 1) {
                    code = find_and_delete(&code, j);
                }
            }
        }
        strip_separators(&code)
    }

    /// The script code a repetition's second digest signs.
    pub fn second_code(&self, i: usize) -> Vec<u8> {
        strip_separators(self.script.get(self.seps[i].1..).unwrap_or_default())
    }

    /// `(z1, z0)` of a repetition for this choice.
    pub fn digests(
        &self,
        tx: &Transaction,
        i: usize,
        choice: &LegacyChoice,
    ) -> Result<([u8; 32], [u8; 32]), QsbError> {
        let ht = u32::from(SIGHASH_ALL);
        Ok((
            legacy_digest(tx, 0, &self.first_code(i, choice), ht)?,
            legacy_digest(tx, 0, &self.second_code(i), ht)?,
        ))
    }

    /// The most bytes a spend paying these outputs can take (no witness: its virtual bytes too), every scriptSig item
    /// at its longest, plus the nonce output (`spend_size`, with the numbers sized from their real maximum depths).
    ///
    /// - a number (`Mi`, `Idx`): the push of the largest value it honestly takes ([`Self::limits`]). Repetitions 1
    ///   to 3 reach under the floor and the whole list, so their scalar indices and every list index are three-byte
    ///   pushes whatever the choice.
    /// - T: exactly D bytes; a key: 33; an opening Sigma: at most 60 (r of 21 bytes, a low s of at most 32, the type);
    ///   a list opening: 32; the co-signature: at most 72 (DER with r of 33 bytes and a low s, the gate's rule, and
    ///   the type). Each with its one-byte push.
    pub fn spend_size(&self, output_scripts: &[&[u8]]) -> u64 {
        let mut n = 0usize;
        for lab in self.witness_labels() {
            n += match lab {
                Lab::T(i) => 1 + usize::from(self.layout.d[i]),
                Lab::A(_) | Lab::B(_) | Lab::Pub(..) => 34,
                Lab::S(_) => 1 + crate::pins::OPENING_MAX,
                Lab::Open(..) => 33,
                Lab::Mi(_) | Lab::Idx(..) => {
                    num(self.limits.get(&lab).copied().unwrap_or(i64::MAX)).len()
                }
                _ => 1 + COSIG_MAX,
            };
        }
        let size = |k: usize| bitcoin::VarInt::from(k).size();
        let outs: usize = output_scripts
            .iter()
            .map(|s| 8 + size(s.len()) + s.len())
            .sum::<usize>()
            + 8
            + 1
            + 34;
        (4 + 1 + 36 + size(n) + n + 4 + size(output_scripts.len() + 1) + outs + 4) as u64
    }
}

/// `<mi> OP_ROLL <c> OP_MIN OP_ROLL <S> OP_PICK OP_SHA1 OP_EQUALVERIFY` (`_select_scalar`): the bound c lets the index
/// reach the list, the floor and the vectors pushed after vector i's, and vector i, nothing under it.
fn select_scalar(
    i: usize,
    j: usize,
    s: &mut Vec<u8>,
    st: &mut Stack,
    honest: &mut HashMap<Lab, i64>,
    limits: &mut HashMap<Lab, i64>,
) -> Result<(), QsbError> {
    s.extend(num(st.roll(Lab::Mi(i))?));
    s.push(OP_ROLL);
    let below = st.0.get(..st.0.len() - 1).unwrap_or_default();
    let first = below
        .iter()
        .position(|x| matches!(x, Lab::P(v, _) if *v == i))
        .ok_or_else(|| QsbError::Setup("no vector".into()))?;
    let c = below.len() - 1 - first;
    limits.insert(Lab::Mi(i), int(c));
    s.extend(num(int(c)));
    s.push(OP_MIN);
    st.pop(1);
    let reach = st.top(c + 1);
    let fits = reach.iter().all(|x| {
        matches!(x, Lab::J(_) | Lab::C(_) | Lab::Floor)
            || matches!(x, Lab::P(v, _) if *v == i || (*v <= i && *v != 0))
    });
    if !fits {
        return Err(QsbError::Setup("the bound reaches past the scalars".into()));
    }
    honest.insert(Lab::Mi(i), int(st.depth(Lab::P(i, j))?));
    s.push(OP_ROLL);
    st.roll(Lab::P(i, j))?;
    s.extend(num(st.pick(Lab::S(i), Lab::Sx(i))?));
    s.push(OP_PICK);
    s.extend([OP_SHA1, OP_EQUALVERIFY]);
    st.pop(2);
    Ok(())
}

/// The scriptSig's pushes while it is laid out, openings among them: wiped on drop.
#[derive(Default)]
struct Pushes(HashMap<Lab, Vec<u8>>);

impl Drop for Pushes {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

/// A legacy lock with its secrets: the signer's half.
pub struct LegacyLock {
    public: LegacyPublic,
    secrets: LegacySecrets,
    /// The DER openings of the four vectors, wiped on drop.
    sigmas: Zeroizing<[Vec<Vec<u8>>; 4]>,
}

impl std::fmt::Debug for LegacyLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyLock")
            .field("script_hash", &self.public.script_hash())
            .finish_non_exhaustive()
    }
}

impl LegacyLock {
    /// Vault `index` of `kind` from the wallet's SLIP-21 key ([`derive::slip21_key`]): the kind's label, its layout,
    /// its secrets, its lock. The kind fixes every size, so a restore from (seed, network, kind, index) rebuilds the
    /// script that was funded. Refuses a kind of another family.
    pub fn derive(
        slip21: &[u8; 32],
        network: Network,
        kind: LockKind,
        index: u32,
    ) -> Result<Self, QsbError> {
        let Layout::Legacy(layout) = kind.layout() else {
            return Err(QsbError::Setup(format!("{kind} is not a legacy kind")));
        };
        let key = derive::vault_key(slip21, network, kind, index)?;
        let secrets = derive::legacy(&key, &layout)?;
        Self::build(layout, secrets)
    }

    /// The lock of these secrets under any layout. Test builds only: production derives with [`Self::derive`].
    #[cfg(any(test, feature = "test-lengths"))]
    pub fn new(layout: LegacyLayout, secrets: LegacySecrets) -> Result<Self, QsbError> {
        Self::build(layout, secrets)
    }

    /// The public parts: what the funding output commits to.
    pub fn public(&self) -> &LegacyPublic {
        &self.public
    }

    /// The lock of these secrets, checked against key generation's rules.
    fn build(layout: LegacyLayout, secrets: LegacySecrets) -> Result<Self, QsbError> {
        if secrets
            .scalars
            .iter()
            .zip(layout.n)
            .any(|(v, n)| v.len() != n)
            || secrets.list.len() != layout.k
        {
            return Err(QsbError::Setup("secrets do not fit the layout".into()));
        }
        let d_max = layout.d.iter().copied().max().unwrap_or(59);
        for v in &secrets.scalars {
            check_windows(v, d_max)?;
        }
        let scoms = secrets
            .scalars
            .each_ref()
            .map(|v| v.iter().map(legacy_scalar_commitment).collect());
        let coms = secrets.list.iter().map(list_commitment).collect();
        let pubkey = ec::mul_g(&secrets.key)?;
        let public = LegacyPublic::from_parts(layout, scoms, coms, pubkey)?;
        let sigmas = Zeroizing::new(
            secrets
                .scalars
                .each_ref()
                .map(|v| v.iter().map(opening).collect()),
        );
        Ok(Self {
            public,
            secrets,
            sigmas,
        })
    }

    /// Repetition i's signed scalars, sorted, with their ids: secret, wiped when the caller drops it.
    pub fn table(&self, i: usize) -> Zeroizing<Vec<(U256, u32)>> {
        Zeroizing::new(predicate::signed_table(&self.secrets.scalars[i]))
    }

    /// The opening of list entry `e` at repetition i: `x_e`, `SHA256(x_e)`, `SHA256(SHA256(x_e))`.
    fn list_opening(&self, i: usize, e: usize) -> Result<Zeroizing<[u8; 32]>, QsbError> {
        let x = self
            .secrets
            .list
            .get(e.wrapping_sub(1))
            .ok_or_else(|| QsbError::Solution("a list entry out of range".into()))?;
        let mut v = Zeroizing::new(*x);
        for _ in 1..i {
            *v = sha256::Hash::hash(&*v).to_byte_array();
        }
        Ok(v)
    }

    /// Whether scalar j of repetition i passes with sign e at these digests and gives keys off infinity.
    pub fn items_at(
        &self,
        i: usize,
        j: usize,
        e: i8,
        z0: &[u8; 32],
        z1: &[u8; 32],
    ) -> Result<bool, QsbError> {
        let Some(s) = self.secrets.scalars[i].get(j) else {
            return Ok(false);
        };
        if !predicate::is_sign(e) {
            return Ok(false);
        }
        Ok(predicate::sign_of(z0, z1, s, self.public.layout.d[i])? == e
            && predicate::items(z0, z1, s, e)?.is_some())
    }

    /// Whether repetition i passes at this choice, and with which sign.
    pub fn sign_at(
        &self,
        tx: &Transaction,
        i: usize,
        choice: &LegacyChoice,
    ) -> Result<i8, QsbError> {
        let (z1, z0) = self.public.digests(tx, i, choice)?;
        let s = self.secrets.scalars[i]
            .get(choice.pick[i])
            .ok_or_else(|| QsbError::Solution("a scalar index past its vector".into()))?;
        predicate::sign_of(&z0, &z1, s, self.public.layout.d[i])
    }

    /// A search hit checked without signing it: the spend's shape and money against `funding`, which must pay this
    /// vault, the choice in range with no entry twice, and each repetition's opening passing at the spend's digests
    /// with keys off infinity, with every dummy key the subsets name defined ([`Self::sign_at`], what
    /// [`Self::assemble`] requires). No scriptSig is built and nothing is signed, so a hit can be committed before
    /// any signature over it exists. The interpreter runs only on the signed spend ([`Self::assemble`]).
    pub fn check(
        &self,
        tx: &Transaction,
        funding: &Funding,
        choice: &LegacyChoice,
    ) -> Result<(), QsbError> {
        self.check_paying(tx, funding, choice, None)
    }

    /// [`Self::check`] for a spend whose payment `vault` pays its new legacy vault's bare script
    /// ([`crate::spend::check_shape_paying`]). `None` is [`Self::check`].
    pub fn check_paying(
        &self,
        tx: &Transaction,
        funding: &Funding,
        choice: &LegacyChoice,
        vault: Option<usize>,
    ) -> Result<(), QsbError> {
        let p = &self.public;
        crate::spend::check_shape_paying(
            tx,
            crate::kind::Family::Legacy,
            funding.outpoint(),
            crate::spend::SpendMode::Fresh,
            vault,
        )?;
        if funding.script_pubkey() != p.script.as_slice() {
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
        p.check_choice(choice)?;
        for i in 0..4 {
            let (z1, z0) = p.digests(tx, i, choice)?;
            let e = self.sign_at(tx, i, choice)?;
            if !self.items_at(i, choice.pick[i], e, &z0, &z1)? {
                return Err(QsbError::Solution(format!(
                    "repetition {i}: the opening does not pass"
                )));
            }
            if i > 0 {
                for ent in &choice.subs[i - 1] {
                    let j_e = p
                        .dummies
                        .get(ent - 1)
                        .ok_or_else(|| QsbError::Solution("entry".into()))?;
                    dummy_key(j_e, &z1)?;
                }
            }
        }
        Ok(())
    }

    /// The scriptSig of a spend (`script_sig`): refuses a choice that is out of range or reuses an entry, and one
    /// whose openings do not pass at this transaction. Crate-private: the openings leave only through
    /// [`Self::assemble`], after the gate.
    pub(crate) fn script_sig(
        &self,
        tx: &Transaction,
        choice: &LegacyChoice,
    ) -> Result<Zeroizing<Vec<u8>>, QsbError> {
        let p = &self.public;
        let built = p.build(choice)?;
        let mut v = Pushes::default();
        let honest = |lab: Lab| {
            built
                .honest
                .get(&lab)
                .copied()
                .ok_or_else(|| QsbError::Setup(format!("{lab:?}")))
        };
        for i in 0..4 {
            let (z1, z0) = p.digests(tx, i, choice)?;
            let j = choice.pick[i];
            let s = self.secrets.scalars[i]
                .get(j)
                .ok_or_else(|| QsbError::Solution("scalar".into()))?;
            let e = predicate::sign_of(&z0, &z1, s, p.layout.d[i])?;
            let got = if e == 0 {
                None
            } else {
                predicate::items(&z0, &z1, s, e)?
            };
            let Some((t, a, b)) = got else {
                return Err(QsbError::Solution(format!(
                    "repetition {i}: the opening does not pass"
                )));
            };
            v.0.insert(Lab::T(i), push(&t));
            v.0.insert(Lab::A(i), push(&a));
            v.0.insert(Lab::B(i), push(&b));
            let sigma = self.sigmas[i]
                .get(j)
                .ok_or_else(|| QsbError::Solution("scalar".into()))?;
            v.0.insert(Lab::S(i), push(sigma));
            v.0.insert(Lab::Mi(i), num(honest(Lab::Mi(i))?));
            if i > 0 {
                for (k, ent) in choice.subs[i - 1].iter().enumerate() {
                    let j_e = p
                        .dummies
                        .get(ent - 1)
                        .ok_or_else(|| QsbError::Solution("entry".into()))?;
                    v.0.insert(Lab::Pub(i, k), push(&dummy_key(j_e, &z1)?));
                    v.0.insert(Lab::Open(i, k), push(&self.list_opening(i, *ent)?[..]));
                    v.0.insert(Lab::Idx(i, k), num(honest(Lab::Idx(i, k))?));
                }
            }
        }
        let w = legacy_digest(tx, 0, &strip_separators(&p.script), u32::from(SIGHASH_ALL))?;
        v.0.insert(Lab::Cosig, push(&ec::sign(&self.secrets.key, &w)?));
        let mut out = Zeroizing::new(Vec::new());
        for lab in p.witness_labels() {
            out.extend(
                v.0.get(&lab)
                    .ok_or_else(|| QsbError::Setup(format!("{lab:?} has no value")))?,
            );
        }
        Ok(out)
    }

    /// The signed spend of `funding`: `tx` with this choice's scriptSig on its input, returned only once the gate
    /// ([`crate::gate::verify_legacy`]) passes it. Nothing it refuses carries an opening out.
    pub fn assemble(
        &self,
        tx: &Transaction,
        funding: &Funding,
        choice: &LegacyChoice,
    ) -> Result<Transaction, QsbError> {
        self.assemble_paying(tx, funding, choice, None)
    }

    /// [`Self::assemble`] for a spend whose payment `vault` pays its new legacy vault's bare script, checked by
    /// [`crate::gate::verify_legacy_paying`]. `None` is [`Self::assemble`].
    pub fn assemble_paying(
        &self,
        tx: &Transaction,
        funding: &Funding,
        choice: &LegacyChoice,
        vault: Option<usize>,
    ) -> Result<Transaction, QsbError> {
        let ss = self.script_sig(tx, choice)?;
        let mut out = tx.clone();
        if let Some(input) = out.input.first_mut() {
            input.script_sig = bitcoin::ScriptBuf::from_bytes(ss.to_vec());
        }
        if let Err(e) = crate::gate::verify_legacy_paying(&self.public, funding, &out, vault) {
            // Refused: the scriptSig's openings are wiped, not dropped.
            for input in &mut out.input {
                std::mem::take(&mut input.script_sig).into_bytes().zeroize();
            }
            return Err(e);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::LegacyLock;
    use crate::derive::{self, VaultKey};
    use crate::kind::{Layout, LockKind};

    #[test]
    fn legacy_124_has_the_papers_sizes() {
        let Layout::Legacy(layout) = LockKind::Legacy124.layout() else {
            panic!()
        };
        let lock = LegacyLock::new(
            layout.clone(),
            derive::fixtures::legacy(&VaultKey([9; 32]), &layout).unwrap(),
        )
        .unwrap();
        assert_eq!(lock.public.script.len(), 9_987);
        assert_eq!(crate::script::count_ops(&lock.public.script).unwrap(), 199);
        assert_eq!(lock.public.witness_labels().len(), 57);
        let p2wpkh = [0u8; 22];
        // The paper's bound (appendix "legacy composition"): a scriptSig of at most 1,668 bytes and a spend of at most
        // 1,668 + 84 + 43 = 1,795 vB with one P2WPKH payment and the nonce. (Espresso's spend_size gave 1,750 before
        // the nonce: it sized repetitions 1 to 3's scalar indices and the list indices as two-byte pushes, and the
        // co-signature at 73 bytes.)
        assert_eq!(lock.public.spend_size(&[&p2wpkh]), 1_795);
        // A long output script takes its real CompactSize length: 1 byte to 252, 3 to 65,535, then 5.
        let base = lock.public.spend_size(&[&p2wpkh]);
        for (len, compact) in [
            (252usize, 1u64),
            (253, 3),
            (65_535, 3),
            (65_536, 5),
            (70_000, 5),
        ] {
            let script = vec![0u8; len];
            assert_eq!(
                lock.public.spend_size(&[&script]),
                base + len as u64 - 22 + compact - 1,
                "{len}"
            );
        }
        for i in 1..4 {
            assert_eq!(
                crate::script::num(lock.public.limits[&super::Lab::Mi(i)]).len(),
                3
            );
        }
        assert!(lock.public.limits[&super::Lab::Idx(3, 3)] > 400);
    }

    /// A legacy-124 vault's bare script as a legacy spend's new vault (a partial spend's rest): a spendable script
    /// size, its sigops within what a relay takes, and the dust floor its value must clear.
    #[test]
    fn a_legacy_124_script_is_a_new_vault_output_a_spend_can_carry() {
        use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut};

        use crate::kind::Family;
        use crate::spend::{check_value, Funding, SpendTemplate, MAX_STANDARD_TX_SIGOPS_COST};

        let Layout::Legacy(layout) = LockKind::Legacy124.layout() else {
            panic!()
        };
        let lock = |fill: u8| {
            LegacyLock::new(
                layout.clone(),
                derive::fixtures::legacy(&VaultKey([fill; 32]), &layout).unwrap(),
            )
            .unwrap()
        };
        let (spent, rest) = (lock(9), lock(10));
        let vault = ScriptBuf::from_bytes(rest.public.script.clone());
        assert!(crate::spend::is_vault_output(&vault));
        // Bitcoin Core's dust floor for a 9,987-byte bare output at 3 sat/vB: (8 + 3 + 9,987 + 148) x 3.
        assert_eq!(vault.minimal_non_dust().to_sat(), 30_438);
        let pay = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x22; 20]].concat()),
        };
        let out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: vault.clone(),
        };
        let funding = Funding::unverified(
            OutPoint::null(),
            TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: ScriptBuf::from_bytes(spent.public.script.clone()),
            },
        );
        let tpl = SpendTemplate::for_funding_paying(
            Family::Legacy,
            &funding,
            vec![pay.clone(), out.clone()],
            Some(1),
        )
        .unwrap();
        let tx = tpl.tx(&[7; 32]);
        let sigops = tx.total_sigop_cost(|_| None);
        assert!(sigops <= MAX_STANDARD_TX_SIGOPS_COST, "{sigops}");
        check_value(&tx, &funding).unwrap();
        // The spend's size bound counts the bare script with its three-byte length.
        let bound = spent
            .public
            .spend_size(&[pay.script_pubkey.as_bytes(), vault.as_bytes()]);
        assert_eq!(
            bound,
            spent.public.spend_size(&[pay.script_pubkey.as_bytes()]) + 8 + 3 + 9_987
        );
    }
}
