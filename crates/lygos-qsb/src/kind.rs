//! The lock kinds and their layouts: the seam a later kind slots into.
//!
//! A kind is a family (legacy bare script, or SegWit v0 P2WSH) and a level, with a fixed layout. Its id
//! (`legacy-124`, `pins-80`) and its derivation label are frozen once a vault of it is funded
//! (docs/business-logic/quantum-vault-derivation.md). A new SegWit kind is a new variant here, a new [`Layout`] and
//! [`PinRule`], and, if its script differs, a new module beside `pins.rs` (`mpins.rs`, `tags.rs`). The layouts are
//! Espresso's `LEVELS` tables (`qsb2/legacy_four.py`, `qsb2/p2wsh_pins.py` at upstream 944bc93, `qsb2/p2wsh_tags.py`
//! at 7f04250).

use serde::{Deserialize, Serialize};

use crate::legacy::LegacyLock;
use crate::pins::PinsLock;
use crate::{Network, QsbError};

/// The script family a kind's lock belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// Legacy PQSB: a bare legacy output, nonstandard, sent to a miner directly.
    Legacy,
    /// SegWit PQSB with pins: a P2WSH output, standard. Both pin rules ([`PinRule`]) are this family: the same
    /// spend shape, job and gate, only the pins differ.
    Pins,
}

/// A lock kind. Ids are frozen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LockKind {
    /// `legacy-124`: legacy PQSB, four components, list K = 206, 2^124 classical forgery work.
    #[serde(rename = "legacy-124")]
    Legacy124,
    /// `pins-80`: SegWit P2WSH PQSB with pins at level 80.
    #[serde(rename = "pins-80")]
    Pins80,
    /// `mpins-80-dev`: SegWit P2WSH PQSB with multi-position pins at level 80, rebuilt by Lygos from Bünz's
    /// Delving Bitcoin post (#3228, 2026-12-05) before Espresso published its code. Unaudited and retired: no new
    /// vault is made of it. See `crate::mpins` and docs/business-logic/quantum-vaults.md.
    #[serde(rename = "mpins-80-dev")]
    Mpins80Dev,
    /// `tags-80`: SegWit P2WSH PQSB with tags over groups at level 80, Espresso's `qsb2/p2wsh_tags.py` (PR #36,
    /// 7f04250), layout `AllBlCllllf 422` over 113 commitments: the lock new SegWit vaults use. See `crate::tags`.
    #[serde(rename = "tags-80")]
    Tags80,
}

impl LockKind {
    /// Every kind.
    pub const ALL: [Self; 4] = [
        Self::Legacy124,
        Self::Pins80,
        Self::Mpins80Dev,
        Self::Tags80,
    ];

    /// The id: `<family>-<level>`.
    pub fn id(self) -> &'static str {
        match self {
            Self::Legacy124 => "legacy-124",
            Self::Pins80 => "pins-80",
            Self::Mpins80Dev => "mpins-80-dev",
            Self::Tags80 => "tags-80",
        }
    }

    /// The id back to the kind, exactly.
    pub fn from_id(id: &str) -> Result<Self, QsbError> {
        Self::ALL
            .into_iter()
            .find(|k| k.id() == id)
            .ok_or_else(|| QsbError::Unknown {
                what: "lock kind",
                value: id.to_owned(),
            })
    }

    /// The family.
    pub fn family(self) -> Family {
        match self {
            Self::Legacy124 => Family::Legacy,
            Self::Pins80 | Self::Mpins80Dev | Self::Tags80 => Family::Pins,
        }
    }

    /// The layout.
    pub fn layout(self) -> Layout {
        match self {
            Self::Legacy124 => Layout::Legacy(LegacyLayout {
                kind_label: "legacy",
                level: "124",
                d: [56, 56, 56, 56],
                t: [4, 4, 4],
                k: 206,
                n: [30, 37, 40, 43],
            }),
            Self::Pins80 => Layout::Pins(PinsLayout {
                kind_label: "pins",
                level: "80",
                d: vec![56, 59, 59, 59, 59, 59, 59, 59, 59],
                n: 79,
                pins: 4,
                rule: PinRule::First,
            }),
            // T at 56 bytes (31 bits) at the first position and 59 (7 bits) at the other seven: 80 bits with one
            // arrangement left, as pins-80 spends its 87 against 120. Our choice: the post fixes the level, not the
            // lengths (notes/mpins-spec.md).
            Self::Mpins80Dev => Layout::Pins(PinsLayout {
                kind_label: "mpins-dev",
                level: "80",
                d: vec![56, 59, 59, 59, 59, 59, 59, 59],
                n: crate::mpins::N,
                pins: crate::mpins::PINS,
                rule: PinRule::Multi,
            }),
            // Espresso's level 80 (`p2wsh_tags.LEVELS[80]`): T at 56 bytes, then seven at 59; three groups, cap 1.
            Self::Tags80 => Layout::Pins(PinsLayout {
                kind_label: "tags",
                level: "80",
                d: vec![56, 59, 59, 59, 59, 59, 59, 59],
                n: crate::tags::N,
                pins: crate::tags::GROUPS,
                rule: PinRule::Tags,
            }),
        }
    }
}

impl LockKind {
    /// The most virtual bytes a spend of any vault of this kind can take, paying `output_scripts` and its nonce
    /// output, every witness item at its longest ([`crate::legacy::LegacyPublic::spend_size`],
    /// [`crate::pins::PinsPublic::spend_vsize`]). The size depends on the layout alone (every commitment, key and
    /// signature has a fixed or bounded length), so it is read off public parts at the kind's layout with zeroed
    /// commitments: what the server, which holds only a vault's script hash, bounds a spend's fee rate by.
    pub fn spend_vsize_bound(self, output_scripts: &[&[u8]]) -> Result<u64, QsbError> {
        self.spend_vsize_bound_as(output_scripts, crate::spend::SpendMode::Fresh)
    }

    /// [`LockKind::spend_vsize_bound`] for a spend searched in `mode`: a `fresh-aligned` spend's nonce output carries
    /// its pad ([`crate::spend::aligned_script_len`]); a `two-level` spend is the size of a `fresh` one. Refused for a
    /// legacy kind in any mode but `fresh`.
    pub fn spend_vsize_bound_as(
        self,
        output_scripts: &[&[u8]],
        mode: crate::spend::SpendMode,
    ) -> Result<u64, QsbError> {
        if !mode.allowed_for(self.family()) {
            return Err(QsbError::Shape(format!(
                "a legacy vault's spend is never {mode}"
            )));
        }
        let nonce_script_len = match mode {
            crate::spend::SpendMode::FreshAligned => {
                crate::spend::aligned_script_len(output_scripts)
            }
            crate::spend::SpendMode::Fresh | crate::spend::SpendMode::TwoLevel => 34,
        };
        // Distinct stand-ins: every commitment is 20 bytes whatever its value.
        let mut next = 0u32;
        let mut stand_ins = |count: usize| -> Vec<[u8; 20]> {
            (0..count)
                .map(|_| {
                    next += 1;
                    let mut com = [0; 20];
                    com[..4].copy_from_slice(&next.to_be_bytes());
                    com
                })
                .collect()
        };
        Ok(match self.layout() {
            Layout::Legacy(layout) => {
                let scoms = layout.n.map(&mut stand_ins);
                let coms = stand_ins(layout.k);
                crate::legacy::LegacyPublic::for_kind(self, scoms, coms, [2; 33])?
                    .spend_size(output_scripts)
            }
            Layout::Pins(layout) => {
                crate::pins::PinsPublic::for_kind(self, stand_ins(layout.n), [2; 33])?
                    .spend_vsize_with(output_scripts, nonce_script_len)
            }
        })
    }
}

impl std::fmt::Display for LockKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// A vault's lock, whatever its kind: the production way in. Built only from (SLIP-21 key, network, kind, index),
/// so the layout is always the kind's own and a restore rebuilds the funded script. Layouts of other sizes reach a
/// lock only through the test-build constructors.
#[derive(Debug)]
pub enum VaultLock {
    /// A legacy kind.
    Legacy(Box<LegacyLock>),
    /// A pins kind.
    Pins(Box<PinsLock>),
}

impl VaultLock {
    /// Vault `index` of `kind` from the wallet's SLIP-21 key.
    pub fn derive(
        slip21: &[u8; 32],
        network: Network,
        kind: LockKind,
        index: u32,
    ) -> Result<Self, QsbError> {
        Ok(match kind.family() {
            Family::Legacy => {
                Self::Legacy(Box::new(LegacyLock::derive(slip21, network, kind, index)?))
            }
            Family::Pins => Self::Pins(Box::new(PinsLock::derive(slip21, network, kind, index)?)),
        })
    }

    /// The funding output's scriptPubKey: the bare script for legacy, `0020 <sha256(script)>` for pins.
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            Self::Legacy(l) => l.public().script.clone(),
            Self::Pins(p) => p.public().script_pubkey(),
        }
    }

    /// The registry's script hash: SHA-256 of the scriptPubKey, lowercase hex.
    pub fn script_hash(&self) -> String {
        match self {
            Self::Legacy(l) => l.public().script_hash(),
            Self::Pins(p) => p.public().script_hash(),
        }
    }

    /// The scriptPubKey a funding may pay, checked before anything is built or signed: for a SegWit vault the proven
    /// script rebuilt from the lock's own commitments and key, compared byte for byte with the witness script and its
    /// P2WSH output ([`PinsLock::proven_script_pubkey`]); a kind with no proven script (`mpins-80-dev`) is refused.
    /// Legacy has no Lean script here and pays its bare script as before.
    pub fn funding_script_pubkey(&self) -> Result<Vec<u8>, QsbError> {
        match self {
            Self::Legacy(l) => Ok(l.public().script.clone()),
            Self::Pins(p) => p.proven_script_pubkey().map(|spk| spk.to_vec()),
        }
    }
}

/// Legacy PQSB's sizes (`legacy_four.LEVELS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyLayout {
    /// The family's word in the derivation label.
    pub kind_label: &'static str,
    /// The level's word in the derivation label.
    pub level: &'static str,
    /// T's exact length in components 0 to 3.
    pub d: [u8; 4],
    /// The list entries components 1 to 3 open.
    pub t: [usize; 3],
    /// The list's length K.
    pub k: usize,
    /// The scalar vectors' lengths N_0 to N_3.
    pub n: [usize; 4],
}

/// Where a pins layout's pins sit and what they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRule {
    /// Espresso's pins (`p2wsh_pins.py`, 944bc93): each of the first `pins` positions pins the entry `i` places
    /// below its own.
    First,
    /// Multi-position pins (`crate::mpins`): three pins after positions 2, 4 and 7, each at a depth worked out from
    /// several positions' numbers. Exactly [`crate::mpins::H`] positions over [`crate::mpins::N`] commitments.
    Multi,
    /// Tags over groups (`crate::tags`, Espresso's `p2wsh_tags.py`): three tags, one for each group of positions,
    /// checked before the group's lookups and carried at the bottom of the witness. Exactly [`crate::tags::H`]
    /// positions over [`crate::tags::N`] commitments; `pins` counts the groups.
    Tags,
}

/// SegWit PQSB with pins (`p2wsh_pins.LEVELS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinsLayout {
    /// The family's word in the derivation label.
    pub kind_label: &'static str,
    /// The level's word in the derivation label.
    pub level: &'static str,
    /// T's exact length at each position.
    pub d: Vec<u8>,
    /// Commitments in the pool.
    pub n: usize,
    /// How many pins: the first positions under [`PinRule::First`], three under [`PinRule::Multi`], the three groups'
    /// tags under [`PinRule::Tags`].
    pub pins: usize,
    /// The pin rule.
    pub rule: PinRule,
}

impl PinsLayout {
    /// The most arrangements a published spend may leave a forger: `(h - k)!`, over the positions past the pins,
    /// under [`PinRule::First`]; exactly one (`mu = 1`) under [`PinRule::Multi`]; the level's cap
    /// ([`crate::tags::CAP`], 1) under [`PinRule::Tags`].
    pub fn cutoff(&self) -> u64 {
        match self.rule {
            PinRule::First => (1..=self.d.len().saturating_sub(self.pins) as u64).product(),
            PinRule::Multi => 1,
            PinRule::Tags => crate::tags::CAP,
        }
    }

    /// The pin whose tag position `i`'s witness group carries: under [`PinRule::First`] position i's own, under
    /// [`PinRule::Multi`] the pin that fires after position i; never under [`PinRule::Tags`], whose tags sit at the
    /// bottom of the witness ([`PinsLayout::tags_below`]).
    pub fn pin_of(&self, i: usize) -> Option<usize> {
        match self.rule {
            PinRule::First => (i < self.pins).then_some(i),
            PinRule::Multi => crate::mpins::pin_after(i),
            PinRule::Tags => None,
        }
    }

    /// The tags the witness carries between the ordinary signature and the positions' groups: the groups' under
    /// [`PinRule::Tags`], none otherwise.
    pub fn tags_below(&self) -> usize {
        match self.rule {
            PinRule::Tags => self.pins,
            PinRule::First | PinRule::Multi => 0,
        }
    }
}

/// A kind's layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Legacy PQSB.
    Legacy(LegacyLayout),
    /// SegWit PQSB with pins.
    Pins(PinsLayout),
}

impl Layout {
    /// The derivation label's `<kind>/<level>` words.
    pub fn label_words(&self) -> (&'static str, &'static str) {
        match self {
            Self::Legacy(l) => (l.kind_label, l.level),
            Self::Pins(p) => (p.kind_label, p.level),
        }
    }
}

/// Layouts at test lengths: every T at 59 bytes, so a spend takes tens of tries. Their derivation label's level is
/// `test`, so no real vault's secrets can come out of them. Only with the `test-lengths` feature, which no
/// production build enables.
#[cfg(any(test, feature = "test-lengths"))]
pub mod test_lengths {
    use super::{LegacyLayout, PinRule, PinsLayout};

    /// Legacy 124's sizes, every T at 59 bytes.
    pub fn legacy() -> LegacyLayout {
        LegacyLayout {
            kind_label: "legacy",
            level: "test",
            d: [59, 59, 59, 59],
            t: [4, 4, 4],
            k: 206,
            n: [30, 37, 40, 43],
        }
    }

    /// Legacy with T at the given lengths (the solver tests of Espresso run 58 and 59).
    pub fn legacy_with(d: [u8; 4]) -> LegacyLayout {
        LegacyLayout { d, ..legacy() }
    }

    /// Pins 80's sizes, every T at 59 bytes.
    pub fn pins() -> PinsLayout {
        PinsLayout {
            kind_label: "pins",
            level: "test",
            d: vec![59; 9],
            n: 79,
            pins: 4,
            rule: PinRule::First,
        }
    }

    /// Pins with T at the given lengths.
    pub fn pins_with(d: Vec<u8>) -> PinsLayout {
        PinsLayout { d, ..pins() }
    }

    /// Multi-pins 80's sizes, every T at 59 bytes.
    pub fn mpins() -> PinsLayout {
        PinsLayout {
            kind_label: "mpins-dev",
            level: "test",
            d: vec![59; crate::mpins::H],
            n: crate::mpins::N,
            pins: crate::mpins::PINS,
            rule: PinRule::Multi,
        }
    }

    /// Multi-pins with T at the given lengths.
    pub fn mpins_with(d: Vec<u8>) -> PinsLayout {
        PinsLayout { d, ..mpins() }
    }

    /// Tags 80's sizes, every T at 59 bytes.
    pub fn tags() -> PinsLayout {
        PinsLayout {
            kind_label: "tags",
            level: "test",
            d: vec![59; crate::tags::H],
            n: crate::tags::N,
            pins: crate::tags::GROUPS,
            rule: PinRule::Tags,
        }
    }

    /// Tags with T at the given lengths.
    pub fn tags_with(d: Vec<u8>) -> PinsLayout {
        PinsLayout { d, ..tags() }
    }
}

#[cfg(test)]
mod tests {
    use super::{LockKind, VaultLock};
    use crate::legacy::LegacyLock;
    use crate::pins::PinsLock;
    use crate::Network;

    #[test]
    fn a_lock_of_one_family_refuses_a_kind_of_the_other() {
        let s21 = [3; 32];
        assert!(LegacyLock::derive(&s21, Network::Regtest, LockKind::Pins80, 0).is_err());
        assert!(PinsLock::derive(&s21, Network::Regtest, LockKind::Legacy124, 0).is_err());
        assert!(VaultLock::derive(&s21, Network::Regtest, LockKind::Pins80, 1 << 31).is_err());
    }

    /// The keyless bound is every derived vault's own bound, at each kind's real layout.
    #[test]
    fn the_keyless_spend_bound_is_a_derived_vaults() {
        let p2wpkh = [0x00, 0x14]
            .iter()
            .copied()
            .chain([7; 20])
            .collect::<Vec<u8>>();
        let p2tr = [0x51, 0x20]
            .iter()
            .copied()
            .chain([9; 32])
            .collect::<Vec<u8>>();
        for kind in LockKind::ALL {
            for (index, root) in [(0, 1_u8), (5, 6)] {
                let lock = VaultLock::derive(&[root; 32], Network::Mainnet, kind, index).unwrap();
                for outputs in [vec![&p2wpkh[..]], vec![&p2tr[..], &p2wpkh[..]]] {
                    let derived = match &lock {
                        VaultLock::Legacy(l) => l.public().spend_size(&outputs),
                        VaultLock::Pins(p) => p.public().spend_vsize(&outputs),
                    };
                    assert_eq!(
                        kind.spend_vsize_bound(&outputs).unwrap(),
                        derived,
                        "{kind} {index}"
                    );
                }
            }
        }
    }
}
