//! The spend transaction both kinds share: one input (the vault's funding outpoint), the wallet's outputs, and last
//! a zero-value `OP_RETURN` output carrying the 256-bit nonce. The paper's bound (Corollary "retry", section
//! "What changes for the nonce") covers a fresh uniform nonce there, signed with SIGHASH_ALL; Espresso's measured
//! spends searched locktime and sequence instead, outside the proof. Here the sequence and locktime are fixed and
//! only the nonce moves (docs/lygos-v2/quantum-vault-plan-pqsb.md, section 6.3).
//!
//! Every round of the search takes a fresh nonce, `SHA-256(seed || LE64(k))` for a 32-byte job seed drawn from the
//! operating system when the job is made: uniform and unpredictable to anyone without the seed, so failed rounds
//! stay hidden, and reproducible from a checkpoint.
//!
//! Two more ways to search a SegWit spend are for development only ([`SpendMode`],
//! docs/business-logic/quantum-vaults.md, Experimental spend modes): `fresh-aligned` pads the `OP_RETURN` so the nonce starts
//! a SHA-256 block and draws it from AES ([`crate::aes`]), and `two-level` fixes a salt per epoch of `2^28` tries
//! (`2^32` for a search started before [`EpochWidth::Bits28`]) and moves the locktime instead. Production spends are
//! `fresh`.

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kind::Family;
use crate::sha256::sha256;
use crate::QsbError;

/// A search's 32-byte job seed: every round's nonce is `SHA-256(seed || LE64(k))`. Secret (whoever holds it can tell
/// which rounds failed): wiped on drop, never printed. A new search takes [`SearchSeed::fresh`], from the operating
/// system; [`SearchSeed::saved`] is only for resuming one, with the bytes stored beside its checkpoint.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SearchSeed([u8; 32]);

impl SearchSeed {
    /// A seed for a new search, from the operating system's randomness.
    pub fn fresh() -> Result<Self, QsbError> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| QsbError::Random(e.to_string()))?;
        Ok(Self(b))
    }

    /// The seed of a search being resumed: the bytes [`SearchSeed::expose`] gave when it was stored with the
    /// checkpoint. Reusing a seed for another spend template is safe (the job id differs), but a new search takes
    /// [`SearchSeed::fresh`].
    pub fn saved(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes, to store with a checkpoint (encrypted, as the wallet stores any secret).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Round `k`'s nonce.
    pub fn nonce(&self, k: u64) -> [u8; NONCE_LEN] {
        nonce_at(&self.0, k)
    }
}

impl std::fmt::Debug for SearchSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SearchSeed(<redacted>)")
    }
}

/// The nonce's length.
pub const NONCE_LEN: usize = 32;

/// Every spend's input sequence: final, no relative time lock, nothing searched.
pub const SPEND_SEQUENCE: u32 = 0xFFFF_FFFF;

/// Every spend's locktime, but a `two-level` one's.
pub const SPEND_LOCKTIME: u32 = 0;

/// How a spend's tries differ: what the search moves each try, and so the spend's shape. `Fresh` is the default; the
/// other two are experimental and SegWit only (docs/business-logic/quantum-vaults.md, Experimental spend modes).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SpendMode {
    /// A fresh 256-bit nonce `SHA-256(seed || LE64(k))` in a 34-byte `OP_RETURN` every try, locktime 0.
    #[default]
    Fresh,
    /// A fresh 256-bit nonce every try from AES ([`crate::aes`]), the `OP_RETURN` padded with zero bytes so the
    /// nonce starts a SHA-256 block of the serialized outputs ([`aligned_pad`]). Locktime 0. Inside the paper's proof.
    FreshAligned,
    /// A uniform 256-bit salt in a 34-byte `OP_RETURN`, fixed for an epoch of [`EpochWidth::tries`] tries, and the
    /// locktime moving every try (`j ^ mask`, the mask a secret 32-bit value per epoch). Final sequences. Our own
    /// argument, not the paper's proof.
    TwoLevel,
}

impl SpendMode {
    /// Every mode.
    pub const ALL: [Self; 3] = [Self::Fresh, Self::FreshAligned, Self::TwoLevel];

    /// The mode's id: `fresh`, `fresh-aligned`, `two-level`.
    pub fn id(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::FreshAligned => "fresh-aligned",
            Self::TwoLevel => "two-level",
        }
    }

    /// A mode from its id.
    pub fn from_id(id: &str) -> Result<Self, QsbError> {
        Self::ALL
            .into_iter()
            .find(|m| m.id() == id)
            .ok_or_else(|| QsbError::Shape(format!("no spend mode {id}")))
    }

    /// The mode's byte in a checkpoint (0 for `fresh`).
    pub fn byte(self) -> u8 {
        match self {
            Self::Fresh => 0,
            Self::FreshAligned => 1,
            Self::TwoLevel => 2,
        }
    }

    /// A mode from its checkpoint byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.byte() == b)
    }

    /// Whether a family's spends may use this mode: every mode for SegWit, `fresh` alone for legacy.
    pub fn allowed_for(self, family: Family) -> bool {
        self == Self::Fresh || family == Family::Pins
    }

    /// The mode a spend's shape says it was searched in: `two-level` for a SegWit spend with a locktime, then
    /// `fresh-aligned` for a longer `OP_RETURN`, else `fresh`. A two-level spend whose locktime came out 0 reads as
    /// `fresh`, which has the same shape. Only names a mode; [`check_shape_as`] checks it.
    pub fn of_tx(tx: &Transaction, family: Family) -> Self {
        let nonce_len = tx.output.last().map_or(0, |o| o.script_pubkey.len());
        if family == Family::Pins && tx.lock_time.to_consensus_u32() != 0 {
            Self::TwoLevel
        } else if family == Family::Pins && nonce_len != 34 {
            Self::FreshAligned
        } else {
            Self::Fresh
        }
    }
}

impl std::fmt::Display for SpendMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The most tries a `two-level` epoch job holds: the locktime's 32 bits. A search uses the first
/// [`EpochWidth::tries`] of each epoch.
pub const EPOCH_TRIES: u64 = 1 << 32;

/// A `two-level` search's epoch width: how many tries share one salt and mask. Try `k` of the search is rank
/// `k mod 2^bits` of epoch `k >> bits`, and its locktime is `rank ^ mask` with the epoch's full 32-bit mask. The width
/// is fixed when a search starts and stored with it: every new search takes [`EpochWidth::Bits28`]; a search started
/// at `2^32` keeps that width until it ends, and anything stored without a width reads as [`EpochWidth::Bits32`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
pub enum EpochWidth {
    /// `2^32` tries an epoch: every `two-level` search started before the narrower width.
    Bits32,
    /// `2^28` tries an epoch: every new search. The proof's extra loss is smaller at this width
    /// (docs/business-logic/quantum-vaults.md, Experimental spend modes).
    #[default]
    Bits28,
}

impl EpochWidth {
    /// The width a search stored without one ran at.
    pub const LEGACY: Self = Self::Bits32;

    /// The width's bits: 32 or 28.
    pub fn bits(self) -> u8 {
        match self {
            Self::Bits32 => 32,
            Self::Bits28 => 28,
        }
    }

    /// A width from its bits.
    pub fn from_bits(bits: u8) -> Option<Self> {
        [Self::Bits32, Self::Bits28]
            .into_iter()
            .find(|w| w.bits() == bits)
    }

    /// The tries an epoch holds, `2^bits`.
    pub fn tries(self) -> u64 {
        1 << self.bits()
    }

    /// Search index `k`'s epoch and its rank in it: `(k >> bits, k mod 2^bits)`.
    pub fn split(self, k: u64) -> (u64, u32) {
        (
            k >> self.bits(),
            u32::try_from(k & (self.tries() - 1)).unwrap_or(u32::MAX),
        )
    }

    /// The first search index of the epoch that holds `k`.
    pub fn start_of(self, k: u64) -> u64 {
        k & !(self.tries() - 1)
    }
}

impl From<EpochWidth> for u8 {
    fn from(w: EpochWidth) -> Self {
        w.bits()
    }
}

impl TryFrom<u8> for EpochWidth {
    type Error = String;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        Self::from_bits(bits).ok_or_else(|| format!("no two-level epoch width of {bits} bits"))
    }
}

/// The domain tag of a `two-level` epoch's salt.
pub const SALT_TAG: &[u8] = b"lqsb/two-level/salt";
/// The domain tag of a `two-level` epoch's locktime mask.
pub const MASK_TAG: &[u8] = b"lqsb/two-level/mask";

fn tagged(tag: &[u8], seed: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut h = crate::sha256::Sha256::new();
    h.update(tag);
    h.update(seed);
    h.update(&epoch.to_le_bytes());
    h.finalize()
}

/// A `two-level` epoch's salt, the `OP_RETURN`'s 32 bytes: `SHA-256(SALT_TAG || seed || LE64(epoch))`.
pub fn epoch_salt(seed: &[u8; 32], epoch: u64) -> [u8; NONCE_LEN] {
    tagged(SALT_TAG, seed, epoch)
}

/// A `two-level` epoch's locktime mask: the first 4 bytes, little-endian, of `SHA-256(MASK_TAG || seed ||
/// LE64(epoch))`. Try `j` of the epoch has locktime `j ^ mask`, so a spend's locktime does not tell how many tries
/// its epoch took.
pub fn epoch_mask(seed: &[u8; 32], epoch: u64) -> u32 {
    let mut d = tagged(MASK_TAG, seed, epoch);
    let m = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    zeroize::Zeroize::zeroize(&mut d);
    m
}

/// The zero bytes a `fresh-aligned` `OP_RETURN` carries before its nonce, for payments whose serialized outputs
/// take `payments_len` bytes: none when the nonce already ends in the last SHA-256 block of hashOutputs with room
/// for the padding, else enough to start it on the next block (at most 40, so the output stays under Core's 83-byte
/// data carrier limit).
pub fn aligned_pad(payments_len: usize) -> usize {
    // value (8), script length (1), OP_RETURN (1), the push's length (1).
    let rem = (payments_len + 11) % 64;
    if rem + NONCE_LEN + 9 <= 64 {
        0
    } else {
        64 - rem
    }
}

/// The script length of a `fresh-aligned` nonce output after these payment scripts (the fee bound's input).
pub fn aligned_script_len(payment_scripts: &[&[u8]]) -> usize {
    let len: usize = payment_scripts
        .iter()
        .map(|s| 8 + bitcoin::VarInt::from(s.len()).size() + s.len())
        .sum();
    2 + aligned_pad(len) + NONCE_LEN
}

/// The most zero bytes a `fresh-aligned` nonce output carries: [`aligned_pad`] never gives more than 40, and 43 is
/// where the push (pad and nonce) reaches 75 bytes, the longest a single direct push opcode takes.
pub const MAX_ALIGNED_PAD: usize = 43;

/// The `fresh-aligned` nonce output's script: `OP_RETURN <pad zero bytes || nonce>`, one direct push.
///
/// # Panics
///
/// When `pad` is over [`MAX_ALIGNED_PAD`]: the push would need another opcode, and the script would not be the
/// one the gate checks. Every caller passes [`aligned_pad`]'s result, at most 40.
pub fn aligned_nonce_script(pad: usize, nonce: &[u8; NONCE_LEN]) -> ScriptBuf {
    assert!(
        pad <= MAX_ALIGNED_PAD,
        "a fresh-aligned pad of {pad} bytes is past one direct push"
    );
    let mut b = Vec::with_capacity(2 + pad + NONCE_LEN);
    b.push(0x6a);
    b.push(u8::try_from(pad + NONCE_LEN).unwrap_or(0));
    b.extend(std::iter::repeat_n(0u8, pad));
    b.extend_from_slice(nonce);
    ScriptBuf::from_bytes(b)
}

/// The transaction version a family's spends use: 1 for legacy (Espresso's mined spends), 2 for SegWit (the
/// wallet's).
pub fn spend_version(family: Family) -> i32 {
    match family {
        Family::Legacy => 1,
        Family::Pins => 2,
    }
}

/// The nonce output's script: `OP_RETURN <32 bytes>`.
pub fn nonce_script(nonce: &[u8; NONCE_LEN]) -> ScriptBuf {
    let mut b = Vec::with_capacity(34);
    b.push(0x6a);
    b.push(0x20);
    b.extend_from_slice(nonce);
    ScriptBuf::from_bytes(b)
}

/// The nonce of round `k` of a job with this seed: `SHA-256(seed || LE64(k))`, one SHA-256 block.
pub fn nonce_at(seed: &[u8; 32], k: u64) -> [u8; NONCE_LEN] {
    let mut m = [0u8; 40];
    m[..32].copy_from_slice(seed);
    m[32..].copy_from_slice(&k.to_le_bytes());
    sha256(&m)
}

/// Bitcoin's money range (Core's `MAX_MONEY`), sats.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// The heaviest transaction Core relays (`MAX_STANDARD_TX_WEIGHT`). Spends of both kinds stay far below it.
pub const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

/// The most sigop cost Core relays in one transaction (`MAX_STANDARD_TX_SIGOPS_COST`, a fifth of a block's).
pub const MAX_STANDARD_TX_SIGOPS_COST: usize = 16_000;

/// The most sigop cost a whole block may carry (consensus `MAX_BLOCK_SIGOPS_COST`). A spend over it can never be
/// mined; the gate holds every spend to the relay limit, far below.
pub const MAX_BLOCK_SIGOPS_COST: usize = 80_000;

/// Whether a payment pays one of the standard destinations a spend may carry: P2WPKH, P2WSH, P2TR, P2PKH or P2SH.
/// Nothing else: a script of the payer's own could carry sigops past a block's budget, or keep a pins spend from
/// relaying, at any fee. Each of these scripts is at most 34 bytes and counts at most one legacy sigop.
pub fn is_payment_destination(spk: &Script) -> bool {
    spk.is_p2wpkh() || spk.is_p2wsh() || spk.is_p2tr() || spk.is_p2pkh() || spk.is_p2sh()
}

/// Whether the output a legacy spend names as its new vault (the rest of a partial spend, paid into a legacy vault of
/// the same seed in the same spend) may carry this script: a bare script, not empty, no `OP_RETURN`, and no longer
/// than a script can be and still be spent ([`crate::script::MAX_SCRIPT_SIZE`]). Only the one output the caller names
/// takes it, and only in a legacy spend, which goes to a miner directly; the caller checks the script is that vault's
/// lock. Its sigops count in the spend's cost like any output's ([`check_value`]).
pub fn is_vault_output(spk: &Script) -> bool {
    let b = spk.as_bytes();
    !b.is_empty() && b.len() <= crate::script::MAX_SCRIPT_SIZE && !spk.is_op_return()
}

/// The payments' rule for a spend of `family` whose payment `vault` (if any) is its new vault: every other payment to
/// a standard destination ([`is_payment_destination`]), and that one a legacy spend's bare vault script
/// ([`is_vault_output`]). A SegWit spend's new vault is P2WSH, a standard destination, so it names none.
fn check_payments(
    payments: &[TxOut],
    family: Family,
    vault: Option<usize>,
) -> Result<(), QsbError> {
    if let Some(at) = vault {
        let Some(out) = payments.get(at) else {
            return Err(QsbError::Shape(
                "the new vault's output is not one of the payments".into(),
            ));
        };
        if family != Family::Legacy || !is_vault_output(&out.script_pubkey) {
            return Err(QsbError::Shape(
                "only a legacy spend pays a bare vault script, and only to a spendable one".into(),
            ));
        }
    }
    if payments
        .iter()
        .enumerate()
        .any(|(i, o)| Some(i) != vault && !is_payment_destination(&o.script_pubkey))
    {
        return Err(QsbError::Shape(
            "a payment is not to a P2WPKH, P2WSH, P2TR, P2PKH or P2SH script".into(),
        ));
    }
    Ok(())
}

/// The output a vault spend consumes: its outpoint, value and scriptPubKey, read from the whole funding transaction.
/// The outpoint's txid is that transaction's own, so the value and script cannot be other than what the chain holds
/// under it. The gate reconciles every spend against this, never against an amount a caller states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Funding {
    outpoint: OutPoint,
    output: TxOut,
}

impl Funding {
    /// Output `vout` of the funding transaction `tx` (the claimed funding of plan section 5.2a, or the transaction
    /// fetched for the outpoint and checked against its txid).
    pub fn from_tx(tx: &Transaction, vout: u32) -> Result<Self, QsbError> {
        let output = usize::try_from(vout)
            .ok()
            .and_then(|v| tx.output.get(v))
            .ok_or_else(|| QsbError::Shape(format!("the funding has no output {vout}")))?
            .clone();
        if output.value.to_sat() > MAX_MONEY {
            return Err(QsbError::Shape(
                "the funding output is past the money range".into(),
            ));
        }
        Ok(Self {
            outpoint: OutPoint {
                txid: tx.compute_txid(),
                vout,
            },
            output,
        })
    }

    /// A funding taken on trust, without its transaction: test fixtures only, whose outpoints are made up.
    #[cfg(any(test, feature = "test-lengths"))]
    pub fn unverified(outpoint: OutPoint, output: TxOut) -> Self {
        Self { outpoint, output }
    }

    /// The outpoint the spend's input names.
    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// The value, sats.
    pub fn amount(&self) -> u64 {
        self.output.value.to_sat()
    }

    /// The scriptPubKey the vault's lock must equal.
    pub fn script_pubkey(&self) -> &[u8] {
        self.output.script_pubkey.as_bytes()
    }
}

/// What a spend pays, before the nonce: the funding outpoint and its value, and the outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendTemplate {
    /// The family, for the transaction version.
    pub family: Family,
    /// The vault's funding outpoint.
    pub funding: OutPoint,
    /// The funding output's value, sats.
    pub amount: u64,
    /// The wallet's outputs; the nonce output goes after them.
    pub outputs: Vec<TxOut>,
    /// How the search moves each try ([`SpendMode::Fresh`] unless [`SpendTemplate::with_mode`] says otherwise).
    /// Private, so it changes only through `with_mode`'s family check; read it with [`SpendTemplate::mode`].
    mode: SpendMode,
    /// A `two-level` search's epoch width ([`EpochWidth::Bits28`] unless [`SpendTemplate::with_width`] says
    /// otherwise); no other mode reads it.
    width: EpochWidth,
    /// The output that pays a legacy spend's new vault, its bare script ([`SpendTemplate::new_paying`]); none for
    /// any other spend.
    vault: Option<usize>,
}

impl SpendTemplate {
    /// Refuses a template of another family than the lock's: its version and digests would be the other kind's.
    pub fn expect_family(&self, family: Family) -> Result<(), QsbError> {
        if self.family != family {
            return Err(QsbError::Shape(format!(
                "a {:?} spend template for a {family:?} lock",
                self.family
            )));
        }
        Ok(())
    }

    /// A template, refused when it pays nothing, pays more than the vault holds, or pays any script but a standard
    /// destination ([`is_payment_destination`]; so no `OP_RETURN` of its own: the nonce output is the only one).
    pub fn new(
        family: Family,
        funding: OutPoint,
        amount: u64,
        outputs: Vec<TxOut>,
    ) -> Result<Self, QsbError> {
        Self::new_paying(family, funding, amount, outputs, None)
    }

    /// [`SpendTemplate::new`] for a legacy spend whose output `vault` pays its new vault's bare script (the rest of a
    /// partial spend, [`is_vault_output`]); every other output still a standard destination. `None` is
    /// [`SpendTemplate::new`].
    pub fn new_paying(
        family: Family,
        funding: OutPoint,
        amount: u64,
        outputs: Vec<TxOut>,
        vault: Option<usize>,
    ) -> Result<Self, QsbError> {
        if outputs.is_empty() {
            return Err(QsbError::Shape("a spend pays at least one output".into()));
        }
        check_payments(&outputs, family, vault)?;
        if let Some(o) = outputs.iter().find(|o| is_dust(o)) {
            return Err(QsbError::Shape(format!(
                "an output of {} sats is dust a relay drops",
                o.value.to_sat()
            )));
        }
        let total = outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))
            .ok_or_else(|| QsbError::Shape("outputs overflow".into()))?;
        if total > amount {
            return Err(QsbError::Shape(format!(
                "outputs pay {total} sats of a vault holding {amount}"
            )));
        }
        Ok(Self {
            family,
            funding,
            amount,
            outputs,
            mode: SpendMode::Fresh,
            width: EpochWidth::default(),
            vault,
        })
    }

    /// The output that pays a legacy spend's new vault, if the template names one.
    pub fn vault(&self) -> Option<usize> {
        self.vault
    }

    /// The template searched in `mode`; refused for a legacy template in any mode but `fresh`.
    pub fn with_mode(mut self, mode: SpendMode) -> Result<Self, QsbError> {
        if !mode.allowed_for(self.family) {
            return Err(QsbError::Shape(format!(
                "a {:?} spend is searched only in the fresh mode, not {mode}",
                self.family
            )));
        }
        self.mode = mode;
        Ok(self)
    }

    /// How the search moves each try.
    pub fn mode(&self) -> SpendMode {
        self.mode
    }

    /// The template with a `two-level` epoch width: the width its search was started at, when one is resumed or its
    /// found spend rebuilt.
    pub fn with_width(mut self, width: EpochWidth) -> Self {
        self.width = width;
        self
    }

    /// A `two-level` search's epoch width.
    pub fn width(&self) -> EpochWidth {
        self.width
    }

    /// The template for a spend of `funding`.
    pub fn for_funding(
        family: Family,
        funding: &Funding,
        outputs: Vec<TxOut>,
    ) -> Result<Self, QsbError> {
        Self::new(family, funding.outpoint(), funding.amount(), outputs)
    }

    /// [`SpendTemplate::for_funding`] with a new vault at output `vault` ([`SpendTemplate::new_paying`]).
    pub fn for_funding_paying(
        family: Family,
        funding: &Funding,
        outputs: Vec<TxOut>,
        vault: Option<usize>,
    ) -> Result<Self, QsbError> {
        Self::new_paying(family, funding.outpoint(), funding.amount(), outputs, vault)
    }

    /// The fee the spend pays.
    pub fn fee(&self) -> u64 {
        self.amount - self.outputs.iter().map(|o| o.value.to_sat()).sum::<u64>()
    }

    /// The zero bytes a `fresh-aligned` nonce output of this template carries before the nonce.
    pub fn aligned_pad(&self) -> usize {
        aligned_pad(crate::tx::outputs_bytes(&self.outputs).len())
    }

    /// The nonce output's script in this template's mode: padded for `fresh-aligned`, else `OP_RETURN <32 bytes>`.
    pub fn nonce_script(&self, nonce: &[u8; NONCE_LEN]) -> ScriptBuf {
        match self.mode {
            SpendMode::FreshAligned => aligned_nonce_script(self.aligned_pad(), nonce),
            SpendMode::Fresh | SpendMode::TwoLevel => nonce_script(nonce),
        }
    }

    /// The unsigned spend with this nonce (the salt, for `two-level`) and locktime 0.
    pub fn tx(&self, nonce: &[u8; NONCE_LEN]) -> Transaction {
        self.tx_with(nonce, SPEND_LOCKTIME)
    }

    /// The unsigned spend of the search's try `k` with this seed, in the template's mode: `fresh` the nonce
    /// `SHA-256(seed || LE64(k))`; `fresh-aligned` the AES nonce of round `k`; `two-level` epoch `k >> bits`'s salt
    /// and the locktime `(k mod 2^bits) ^ mask`, for the template's [`EpochWidth`].
    pub fn tx_at(&self, seed: &SearchSeed, k: u64) -> Transaction {
        match self.mode {
            SpendMode::Fresh => self.tx(&seed.nonce(k)),
            SpendMode::FreshAligned => self.tx(&crate::aes::aligned_nonce(seed.expose(), k)),
            SpendMode::TwoLevel => {
                let (epoch, j) = self.width.split(k);
                self.tx_with(
                    &epoch_salt(seed.expose(), epoch),
                    j ^ epoch_mask(seed.expose(), epoch),
                )
            }
        }
    }

    /// The unsigned spend with this nonce and locktime.
    pub fn tx_with(&self, nonce: &[u8; NONCE_LEN], lock_time: u32) -> Transaction {
        let mut output = self.outputs.clone();
        output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: self.nonce_script(nonce),
        });
        Transaction {
            version: Version(spend_version(self.family)),
            lock_time: LockTime::from_consensus(lock_time),
            input: vec![TxIn {
                previous_output: self.funding,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(SPEND_SEQUENCE),
                witness: Witness::new(),
            }],
            output,
        }
    }
}

/// The nonce a spend carries, when the transaction is a `fresh` spend's shape: one input with the fixed sequence,
/// locktime 0, the family's version, at least one payment, every payment to a standard destination
/// ([`is_payment_destination`]), and last a zero-value `OP_RETURN <32 bytes>` output, the only `OP_RETURN`.
pub fn check_shape(
    tx: &Transaction,
    family: Family,
    funding: OutPoint,
) -> Result<[u8; NONCE_LEN], QsbError> {
    check_shape_as(tx, family, funding, SpendMode::Fresh)
}

/// The nonce (a `two-level` spend's salt) a spend carries, when the transaction is the shape of a spend in `mode`:
/// [`check_shape`]'s rules, relaxed only as the mode needs. `two-level` (SegWit only) takes any locktime, its input
/// sequence still final, so the locktime never binds. `fresh-aligned` (SegWit only) takes the padded `OP_RETURN`, its
/// pad exactly [`aligned_pad`] zero bytes for the payments before it, nothing else.
pub fn check_shape_as(
    tx: &Transaction,
    family: Family,
    funding: OutPoint,
    mode: SpendMode,
) -> Result<[u8; NONCE_LEN], QsbError> {
    check_shape_paying(tx, family, funding, mode, None)
}

/// [`check_shape_as`] for a spend whose payment `vault` pays its new vault: a legacy spend's bare vault script there
/// ([`is_vault_output`]), every other payment a standard destination. `None` is [`check_shape_as`].
pub fn check_shape_paying(
    tx: &Transaction,
    family: Family,
    funding: OutPoint,
    mode: SpendMode,
    vault: Option<usize>,
) -> Result<[u8; NONCE_LEN], QsbError> {
    let bad = |why: &str| Err(QsbError::Shape(why.to_owned()));
    if !mode.allowed_for(family) {
        return bad("a legacy spend is searched only in the fresh mode");
    }
    if tx.version.0 != spend_version(family) {
        return bad("the transaction version is not the family's");
    }
    if mode != SpendMode::TwoLevel && tx.lock_time.to_consensus_u32() != SPEND_LOCKTIME {
        return bad("the locktime is not 0");
    }
    let [input] = tx.input.as_slice() else {
        return bad("a spend has exactly one input");
    };
    if input.previous_output != funding {
        return bad("the input is not the vault's funding outpoint");
    }
    if input.sequence.0 != SPEND_SEQUENCE {
        return bad("the input's sequence is not the fixed one");
    }
    let Some((last, rest)) = tx.output.split_last() else {
        return bad("no outputs");
    };
    if rest.is_empty() {
        return bad("the nonce output comes after at least one payment");
    }
    check_payments(rest, family, vault)?;
    let b = last.script_pubkey.as_bytes();
    let pad = match mode {
        SpendMode::FreshAligned => aligned_pad(crate::tx::outputs_bytes(rest).len()),
        SpendMode::Fresh | SpendMode::TwoLevel => 0,
    };
    let data = pad + NONCE_LEN;
    if last.value != Amount::ZERO
        || b.len() != 2 + data
        || b.first() != Some(&0x6a)
        || b.get(1).map(|l| usize::from(*l)) != Some(data)
        || b.get(2..2 + pad).is_none_or(|p| p.iter().any(|x| *x != 0))
    {
        return bad(if pad == 0 {
            "the last output is not a zero-value OP_RETURN of 32 bytes"
        } else {
            "the last output is not a zero-value OP_RETURN of the aligned pad and 32 bytes"
        });
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(b.get(2 + pad..).unwrap_or_default());
    Ok(nonce)
}

/// Below Bitcoin Core's dust threshold at the default relay fee, 3 sat/vB. The nonce OP_RETURN carries
/// zero and is never dust.
fn is_dust(o: &TxOut) -> bool {
    o.value < o.script_pubkey.minimal_non_dust()
}

/// What the gate checks of a spend's money and size before its scripts, for either kind: every output in the money
/// range, their checked sum in it and no more than the funding holds (consensus `bad-txns-in-belowout`, which no
/// script check sees: a legacy digest does not sign the amount), no dust, the weight a relay takes, and the whole
/// transaction's sigop cost as Core counts it (`GetTransactionSigOpCost`: legacy sigops in the scriptSig and the
/// outputs, and the witness script's) within the relay limit, so within a block's. The payment destinations already
/// bound it ([`check_shape`]); this holds even if they did not.
pub fn check_value(tx: &Transaction, funding: &Funding) -> Result<(), QsbError> {
    let mut total = 0u64;
    for o in &tx.output {
        let v = o.value.to_sat();
        total = total
            .checked_add(v)
            .filter(|t| v <= MAX_MONEY && *t <= MAX_MONEY)
            .ok_or_else(|| QsbError::Shape("the outputs leave the money range".into()))?;
    }
    if tx.output.iter().any(is_dust) {
        return Err(QsbError::Shape("an output is dust a relay drops".into()));
    }
    if total > funding.amount() {
        return Err(QsbError::Shape(format!(
            "the outputs pay {total} sats of a funding holding {}",
            funding.amount()
        )));
    }
    if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
        return Err(QsbError::Shape("heavier than a relay takes".into()));
    }
    let sigops =
        tx.total_sigop_cost(|op| (*op == funding.outpoint).then(|| funding.output.clone()));
    if sigops > MAX_STANDARD_TX_SIGOPS_COST {
        return Err(QsbError::Shape(format!(
            "a sigop cost of {sigops}, more than the {MAX_STANDARD_TX_SIGOPS_COST} a relay takes"
        )));
    }
    Ok(())
}
