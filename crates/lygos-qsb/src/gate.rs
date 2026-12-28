//! Every spend is checked here before it leaves the crate: its shape (one input, the fixed sequence and locktime,
//! the nonce output last), its money against the funding read from the funding transaction (outputs in the money
//! range and no more than the funding holds) and its weight, the PQSB rules the lock's own check carries (the pins'
//! arrangement cutoff, canonical numbers for legacy), relay policy for the SegWit kind, and the script itself through
//! the interpreter under consensus rules and the standard rules that apply to it.
//!
//! The gate makes the spend the crate hands out canonical. It cannot stop anyone from re-encoding a released legacy
//! scriptSig under consensus (a padded number still passes there), which changes the txid and not the outpoint
//! spent: track a legacy spend by the vault's funding outpoint, never by txid alone.

use bitcoin::Transaction;

use crate::interp::{verify_input, Flags};
use crate::kind::Family;
use crate::kind::{PinRule, PinsLayout};
use crate::legacy::{Lab, LegacyPublic};
use crate::pins::{
    arrangements_allowed, check_disclosure, layout_arrangements, PinsPublic,
    MAX_STANDARD_P2WSH_ITEM, MAX_STANDARD_P2WSH_ITEMS, MAX_STANDARD_P2WSH_SCRIPT,
};
use crate::script::{decode_num, is_minimal_push, num, tokenize};
use crate::spend::{check_shape_as, check_shape_paying, check_value, Funding, SpendMode};
use crate::QsbError;

/// The interpreter's verdict as the crate's error.
fn run(
    tx: &Transaction,
    spk: &[u8],
    amount: u64,
    flags: Flags,
    what: &str,
) -> Result<(), QsbError> {
    verify_input(tx, 0, spk, amount, flags).map_err(|e| QsbError::Gate(format!("{what}: {e:?}")))
}

/// The entries a pins witness selects, read back from its position numbers as the script takes them; and the tags.
fn pins_entries(layout: &PinsLayout, idx: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    match layout.rule {
        PinRule::Multi => return crate::mpins::entries_of(layout.n, idx),
        PinRule::Tags => return crate::tags::entries_of(layout.n, idx),
        PinRule::First => {}
    }
    let mut pool: Vec<usize> = (0..layout.n).collect();
    let (mut entries, mut tags) = (Vec::new(), Vec::new());
    for (i, d) in idx.iter().enumerate() {
        if *d >= pool.len() {
            return None;
        }
        entries.push(pool.remove(*d));
        if i < layout.pins {
            let at = d + i;
            if at >= pool.len() {
                return None;
            }
            tags.push(pool.remove(at));
        }
    }
    Some((entries, tags))
}

/// What a pins spend discloses, read back from its witness as the script takes it: the position numbers it carries,
/// and the pool entries opened (by position) and the tags shown (by group) that those numbers select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disclosure {
    /// The witness's position numbers, by position.
    pub numbers: Vec<usize>,
    /// The pool entries opened, by position.
    pub entries: Vec<usize>,
    /// The tags shown, by group (by pin under the first pin rule).
    pub tags: Vec<usize>,
}

/// The disclosure of a pins witness's items (the witness script taken off): its position numbers, then the entries
/// and tags they select ([`pins_entries`]). Refused where the items are not the layout's count, a number is
/// negative, or the numbers do not select.
fn disclosure_of(layout: &PinsLayout, items: &[&[u8]]) -> Result<Disclosure, QsbError> {
    // Groups from the top: position 0's group is last before the script, the ordinary signature first.
    let h = layout.d.len();
    let group = |i: usize| 5 + usize::from(layout.pin_of(i).is_some());
    let want = 1 + layout.tags_below() + (0..h).map(group).sum::<usize>();
    if items.len() != want {
        return Err(QsbError::Gate(
            "the witness has the wrong number of items".into(),
        ));
    }
    let mut numbers = vec![0usize; h];
    let mut end = items.len();
    for (i, slot) in numbers.iter_mut().enumerate() {
        // The number is a group's last item under the first pin rule and tags over groups, and just above the tag
        // under multi-pins.
        let at = match layout.rule {
            PinRule::First | PinRule::Tags => end - 1,
            PinRule::Multi => end - group(i) + usize::from(layout.pin_of(i).is_some()),
        };
        let n = items.get(at).map_or(-1, |x| decode_num(x));
        *slot =
            usize::try_from(n).map_err(|_| QsbError::Gate("a negative position number".into()))?;
        end -= group(i);
    }
    let (entries, tags) = pins_entries(layout, &numbers)
        .ok_or_else(|| QsbError::Gate("the position numbers do not select".into()))?;
    Ok(Disclosure {
        numbers,
        entries,
        tags,
    })
}

/// What `tx`'s witness discloses under `layout` ([`Disclosure`]), read back as the gate reads it: input 0's witness,
/// its script last. Nothing here checks that the witness is valid; [`verify_pins`] does that.
pub fn pins_disclosure(layout: &PinsLayout, tx: &Transaction) -> Result<Disclosure, QsbError> {
    let w: Vec<&[u8]> = tx
        .input
        .first()
        .map(|i| i.witness.iter().collect())
        .unwrap_or_default();
    let Some((_, items)) = w.split_last() else {
        return Err(QsbError::Gate("no witness".into()));
    };
    disclosure_of(layout, items)
}

/// What a release recipe naming `entries` (pool places by position) discloses under assembly version 1: the numbers
/// and tags the signer lays out for them ([`check_disclosure`]: under [`PinRule::Tags`] the first tags the solver
/// finds, `crate::tags::solve_tags`). Refused where the recipe could never be released.
pub fn recipe_disclosure(layout: &PinsLayout, entries: &[usize]) -> Result<Disclosure, QsbError> {
    let (numbers, tags) = check_disclosure(layout, entries)?;
    Ok(Disclosure {
        numbers,
        entries: entries.to_vec(),
        tags,
    })
}

/// Whether `tx`'s witness discloses exactly what the recipe naming `entries` does under assembly version 1: the same
/// position numbers, the same entries opened at each position, and the same tags ([`pins_disclosure`],
/// [`recipe_disclosure`]). Two spends with one unsigned body but another selection disclose different openings: the
/// body alone never shows them to be the same release. The picks' signs are not compared here: a recipe's identity
/// takes them too ([`pins_discloses_picks`]). `false` where either side cannot be read.
pub fn pins_discloses(layout: &PinsLayout, tx: &Transaction, entries: &[usize]) -> bool {
    match (
        pins_disclosure(layout, tx),
        recipe_disclosure(layout, entries),
    ) {
        (Ok(seen), Ok(recipe)) => seen == recipe,
        _ => false,
    }
}

/// The sign each position of `tx`'s pins witness takes, read from the public spend alone: with the scalar of the
/// position's opening (the `s` of its DER) and the digests of the witness script's code from each position's
/// separator, for a funding worth `amount`, the one sign whose items ([`predicate::items`]: `T`, `A` and `B`) are the
/// witness's own. A witness the script accepts has that sign at each position, so a recipe naming another sign can
/// never be assembled over this body (the signer's own check refuses it: `PinsLock::check`). Refused where the
/// witness doesn't read: the wrong number of items, an opening that isn't DER, a script without a separator per
/// position, or a position whose items neither sign gives.
pub fn pins_signs(layout: &PinsLayout, tx: &Transaction, amount: u64) -> Result<Vec<i8>, QsbError> {
    let w: Vec<&[u8]> = tx
        .input
        .first()
        .map(|i| i.witness.iter().collect())
        .unwrap_or_default();
    let Some((script, items)) = w.split_last() else {
        return Err(QsbError::Gate("no witness".into()));
    };
    // The shape and the groups as the disclosure reads them.
    disclosure_of(layout, items)?;
    let h = layout.d.len();
    let mut codes = vec![0usize];
    codes.extend(crate::script::separators_after(script)?);
    if codes.len() != h + 1 {
        return Err(QsbError::Gate("a separator per position".into()));
    }
    let dig = codes
        .iter()
        .map(|at| {
            let code = script.get(*at..).unwrap_or_default();
            crate::tx::bip143_digest(tx, 0, code, amount, u32::from(crate::tx::SIGHASH_ALL))
        })
        .collect::<Result<Vec<[u8; 32]>, QsbError>>()?;
    let group = |i: usize| 5 + usize::from(layout.pin_of(i).is_some());
    let mut end = items.len();
    let mut signs = Vec::with_capacity(h);
    for i in 0..h {
        // `T A Sigma B` at the top of the position's group, the number above them under the first pin rule and tags,
        // below them under multi-pins.
        let top = match layout.rule {
            PinRule::First | PinRule::Tags => end.checked_sub(1),
            PinRule::Multi => Some(end),
        };
        let item = |k: usize| {
            top.and_then(|top| top.checked_sub(k))
                .and_then(|at| items.get(at))
                .copied()
                .ok_or_else(|| QsbError::Gate(format!("position {i}: an item is missing")))
        };
        let (t, a, opening, b) = (item(4)?, item(3)?, item(2)?, item(1)?);
        let s = opening_scalar(opening)
            .ok_or_else(|| QsbError::Gate(format!("position {i}: the opening isn't DER")))?;
        let (Some(z1), Some(z0)) = (dig.get(i), dig.get(i + 1)) else {
            return Err(QsbError::Gate("position".into()));
        };
        let mut taken = Vec::new();
        for e in [1i8, -1] {
            if let Some((te, ae, be)) = crate::predicate::items(z0, z1, &s, e)? {
                if te.as_slice() == t && ae.as_slice() == a && be.as_slice() == b {
                    taken.push(e);
                }
            }
        }
        let [e] = taken.as_slice() else {
            return Err(QsbError::Gate(format!(
                "position {i}: the items are neither sign's"
            )));
        };
        signs.push(*e);
        end = end.saturating_sub(group(i));
    }
    Ok(signs)
}

/// The `s` of an opening: `30 L 02 Lr r 02 Ls s` with its hash-type byte, each length exact. `None` where it isn't
/// that shape or `s` is wider than 32 bytes once a sign byte is taken off.
fn opening_scalar(opening: &[u8]) -> Option<crate::u256::U256> {
    let (_, der) = opening.split_last()?;
    let [0x30, total, 0x02, lr, rest @ ..] = der else {
        return None;
    };
    if usize::from(*total) != der.len().checked_sub(2)? {
        return None;
    }
    let rest = rest.get(usize::from(*lr)..)?;
    let [0x02, ls, s @ ..] = rest else {
        return None;
    };
    if s.len() != usize::from(*ls) || s.is_empty() {
        return None;
    }
    let s = match s {
        [0, tail @ ..] if !tail.is_empty() => tail,
        _ => s,
    };
    crate::u256::U256::from_be_slice(s)
}

/// Whether `tx`'s witness discloses exactly the recipe's picks under assembly version 1: [`pins_discloses`] over
/// their entries, and each position's sign as the witness takes it ([`pins_signs`], for a funding worth `amount`)
/// is the pick's. A recipe with the right entries and a wrong sign is not this spend: it can never be assembled.
/// `false` where anything can't be read.
pub fn pins_discloses_picks(
    layout: &PinsLayout,
    tx: &Transaction,
    amount: u64,
    picks: &[(usize, i8)],
) -> bool {
    let entries: Vec<usize> = picks.iter().map(|(j, _)| *j).collect();
    let signs: Vec<i8> = picks.iter().map(|(_, e)| *e).collect();
    pins_discloses(layout, tx, &entries)
        && pins_signs(layout, tx, amount).is_ok_and(|seen| seen == signs)
}

/// The flags a legacy spend meets: every standard rule that applies to a bare legacy output. Off: `cleanstack`
/// (the lock leaves items) and `const_scriptcode` (the lock is built on `OP_CODESEPARATOR` and FindAndDelete).
/// On, among the rest: `low_s`, `strictenc`, `minimaldata`, `sigpushonly`, `nullfail`.
pub const LEGACY_FLAGS: Flags = Flags {
    cleanstack: false,
    const_scriptcode: false,
    ..Flags::STANDARD
};

/// The funding pays this vault's scriptPubKey, and the spend's money fits in it.
fn check_funding(spk: &[u8], funding: &Funding, tx: &Transaction) -> Result<(), QsbError> {
    if funding.script_pubkey() != spk {
        return Err(QsbError::Gate(
            "the funding output does not pay this vault".into(),
        ));
    }
    check_value(tx, funding)
}

/// A pins spend of the vault's `funding`: shape, money, standardness, the arrangement cutoff, consensus and policy.
/// Returns the nonce it carries. A `fresh` spend only: [`verify_pins_as`] takes the dev modes.
pub fn verify_pins(
    p: &PinsPublic,
    funding: &Funding,
    tx: &Transaction,
) -> Result<[u8; 32], QsbError> {
    verify_pins_as(p, funding, tx, SpendMode::Fresh)
}

/// [`verify_pins`] for a spend searched in `mode`: the mode's shape ([`check_shape_as`]), every other check the same.
/// Returns the nonce (a `two-level` spend's salt).
pub fn verify_pins_as(
    p: &PinsPublic,
    funding: &Funding,
    tx: &Transaction,
    mode: SpendMode,
) -> Result<[u8; 32], QsbError> {
    let nonce = check_shape_as(tx, Family::Pins, funding.outpoint(), mode)?;
    let spk = p.script_pubkey();
    check_funding(&spk, funding, tx)?;
    let w: Vec<&[u8]> = tx
        .input
        .first()
        .map(|i| i.witness.iter().collect())
        .unwrap_or_default();
    let Some((script, items)) = w.split_last() else {
        return Err(QsbError::Gate("no witness".into()));
    };
    if *script != p.script.as_slice() {
        return Err(QsbError::Gate(
            "the witness script is not the vault's".into(),
        ));
    }
    if script.len() > MAX_STANDARD_P2WSH_SCRIPT
        || items.len() > MAX_STANDARD_P2WSH_ITEMS
        || items.iter().any(|x| x.len() > MAX_STANDARD_P2WSH_ITEM)
    {
        return Err(QsbError::Gate("the witness is not standard".into()));
    }
    let Disclosure { entries, tags, .. } = disclosure_of(&p.layout, items)?;
    // Counted over the entries and tags the witness's own numbers select: the openings and tags it discloses.
    let left = layout_arrangements(&p.layout, &entries, &tags);
    if !arrangements_allowed(&p.layout, left) {
        return Err(QsbError::Gate(if p.layout.rule == PinRule::Tags {
            format!("leaves {left} arrangements (2 means 2 or more), not exactly one")
        } else {
            format!("leaves {left} arrangements, more than {}", p.cutoff())
        }));
    }
    // tags-80: the same entries and tags counted a second time, exactly, by the transcription of Lean's
    // `tagArrangementCount` (crate::lean_count), which shares no code with the capped count above. Every opening leaves
    // the crate through this gate, so no tags-80 disclosure leaves it unless the definition the proof counts gives one.
    if p.layout.rule == PinRule::Tags {
        let exact = crate::lean_count::tag_arrangement_count(p.layout.n, &entries, &tags);
        if exact != 1 {
            return Err(QsbError::Gate(format!(
                "Lean's count of the disclosure is {exact}, not exactly one"
            )));
        }
    }
    run(tx, &spk, funding.amount(), Flags::CONSENSUS, "consensus")?;
    run(tx, &spk, funding.amount(), Flags::STANDARD, "policy")?;
    Ok(nonce)
}

/// A legacy spend of the vault's `funding`: shape, money, canonical items, consensus and the standard rules that
/// apply to it ([`LEGACY_FLAGS`]; the output itself is not standard, so a legacy spend goes to a miner directly).
/// Returns the nonce.
pub fn verify_legacy(
    p: &LegacyPublic,
    funding: &Funding,
    tx: &Transaction,
) -> Result<[u8; 32], QsbError> {
    verify_legacy_paying(p, funding, tx, None)
}

/// [`verify_legacy`] for a spend whose payment `vault` pays its new legacy vault (the rest of a partial spend): that
/// output a bare vault script ([`crate::spend::check_shape_paying`]), every other check the same. `None` is
/// [`verify_legacy`].
pub fn verify_legacy_paying(
    p: &LegacyPublic,
    funding: &Funding,
    tx: &Transaction,
    vault: Option<usize>,
) -> Result<[u8; 32], QsbError> {
    let nonce = check_shape_paying(
        tx,
        Family::Legacy,
        funding.outpoint(),
        SpendMode::Fresh,
        vault,
    )?;
    check_funding(&p.script, funding, tx)?;
    let Some(input) = tx.input.first() else {
        return Err(QsbError::Gate("no input".into()));
    };
    if !input.witness.is_empty() {
        return Err(QsbError::Gate("a legacy spend carries no witness".into()));
    }
    // Consensus takes a number pushed with padding, or a scalar index past its clamp (`OP_MIN` folds it back to the
    // same scalar), either of which changes the spend's txid: the gate takes only the shortest push of every item
    // and no number above what an honest spend can carry.
    let tokens = tokenize(input.script_sig.as_bytes())
        .map_err(|e| QsbError::Gate(format!("scriptSig: {e}")))?;
    let labels = p.witness_labels();
    let ss = input.script_sig.as_bytes();
    let canonical = tokens.len() == labels.len()
        && tokens.iter().zip(&labels).all(|(t, lab)| {
            let bytes = ss.get(t.pos..t.pos + t.len).unwrap_or_default();
            let number = match (t.op, t.data) {
                (0x00, _) => Some(0),
                (0x51..=0x60, _) => Some(i64::from(t.op) - 0x50),
                (_, Some(d)) if d.len() <= 4 => Some(decode_num(d)),
                _ => None,
            };
            let limit = p.limits.get(lab);
            let in_range = |v: i64| limit.is_some_and(|max| (0..=*max).contains(&v));
            t.op <= 0x60
                && is_minimal_push(t)
                && match lab {
                    Lab::Mi(_) | Lab::Idx(..) => {
                        number.is_some_and(|v| num(v).as_slice() == bytes && in_range(v))
                    }
                    _ => true,
                }
        });
    if !canonical {
        return Err(QsbError::Gate(
            "the scriptSig is not the shortest pushes of its items, each number in range".into(),
        ));
    }
    run(
        tx,
        &p.script,
        funding.amount(),
        Flags::CONSENSUS,
        "consensus",
    )?;
    run(tx, &p.script, funding.amount(), LEGACY_FLAGS, "policy")?;
    Ok(nonce)
}
