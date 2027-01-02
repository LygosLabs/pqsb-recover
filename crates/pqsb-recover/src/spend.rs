//! Independent PQSB vault derivation, CPU/GPU spend grinding, consensus/policy verification,
//! atomic local burn tracking, and broadcast.

#![allow(
    clippy::module_name_repetitions,
    reason = "public spend engine types and functions intentionally carry the spend domain prefix"
)]

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use bitcoin::absolute::LockTime;
use bitcoin::{Address, Amount, Script, ScriptBuf, Transaction, TxOut, Txid};
use lygos_qsb::job::{Body, Job, NoncePrf, PinsEpoch, PinsNonce, Template, Topology, Window};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::predicate::signed_table;
use lygos_qsb::search::{self, Checkpoint, Control, Outcome};
use lygos_qsb::spend::{
    aligned_nonce_script, aligned_pad, aligned_script_len, epoch_mask, epoch_salt,
    is_payment_destination, EpochWidth, Funding, SearchSeed, SpendMode, SpendTemplate,
};
use lygos_qsb::tags_h256::TagsH256Lock;
use lygos_qsb::truc::{self, TrucPolicy, P2A_DUST_SATS, TRUC_PARENT_MAX_VSIZE, TRUC_VERSION};
use lygos_qsb::tx::{bip143_preimage, outputs_bytes, SIGHASH_ALL};
use lygos_qsb::{gate, Network};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chain::{ChainBackend, SlipstreamRelay};
use crate::error::{RecoverError, Result};
use crate::ledger::{
    LocalLedger, RedactedSecret, SearchCheckpointRecord, SpentVaultRecord, VaultLockGuard,
};
use crate::watch::{lock_public_fields, OfflineUtxoFile};

/// Maximum auto-estimated absolute fee (0.05 BTC) permitted without explicit user override.
const MAX_AUTO_FEE_SATS: u64 = 5_000_000;

struct SearchActiveGuard<'a>(Option<&'a AtomicBool>);

impl<'a> SearchActiveGuard<'a> {
    fn activate(flag: Option<&'a AtomicBool>) -> Self {
        if let Some(f) = flag {
            f.store(true, Ordering::SeqCst);
        }
        Self(flag)
    }
}

impl Drop for SearchActiveGuard<'_> {
    fn drop(&mut self) {
        if let Some(f) = self.0 {
            f.store(false, Ordering::SeqCst);
        }
    }
}

/// Parameters for grinding, verifying, and optionally broadcasting a vault spend.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "explicit safety override flags are kept separate to prevent accidental bypass"
)]
pub struct SpendRequest {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub destination: String,
    pub change_address: Option<String>,
    pub send_sats: Option<u64>,
    pub fee_rate_sat_vb: Option<u64>,
    pub fee_sats: Option<u64>,
    pub target_blocks: u32,
    pub mode: SpendMode,
    pub truc: bool,
    pub vout_filter: Option<(Txid, u32)>,
    pub threads: usize,
    pub no_gpu: bool,
    pub dry_run: bool,
    pub allow_burned_override: bool,
    pub allow_multi_utxo_override: bool,
    pub allow_unknown_history_override: bool,
    pub allow_high_fee_override: bool,
    pub offline_utxo: Option<OfflineUtxoFile>,
    pub save_offline_utxo_to: Option<PathBuf>,
}

/// Human-inspectable transaction review summary computed prior to CPU grinding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendReview {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub address: Option<String>,
    pub script_hash: String,
    pub funding_txid: Txid,
    pub funding_vout: u32,
    pub input_sats: u64,
    pub destination: String,
    pub output_sats: u64,
    pub change_address: Option<String>,
    pub change_sats: u64,
    #[serde(default)]
    pub p2a_anchor_sats: u64,
    pub fee_sats: u64,
    pub vsize_bound: u64,
    pub effective_sat_vb: u64,
    pub spend_mode: SpendMode,
    #[serde(default)]
    pub truc: bool,
    pub threads: usize,
    pub resuming_tries: Option<u64>,
    pub dry_run: bool,
    pub broadcast_target: String,
    pub warnings: Vec<String>,
}

struct PreparedSpendCore {
    req: SpendRequest,
    script_hash: String,
    funding: Funding,
    plan: SpendPlan,
    tpl: SpendTemplate,
    search_seed: SearchSeed,
    resume_cp: Option<Checkpoint>,
    review: SpendReview,
    vault_lock: Option<VaultLockGuard>,
}

/// Opaque prepared PQSB spend holding verified funding, fee/output plan, search state,
/// and the exclusive per-vault file lock across review and execution.
///
/// Dropping a `PreparedSpend` without calling [`execute_prepared_spend`] releases the
/// vault lock cleanly without recording a burn or checkpoint.
pub struct PreparedSpend {
    lock: VaultLock,
    core: PreparedSpendCore,
}

impl fmt::Debug for PreparedSpend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedSpend")
            .field("review", &self.core.review)
            .finish_non_exhaustive()
    }
}

impl PreparedSpend {
    /// Returns the transaction review details computed during preparation.
    pub fn review(&self) -> &SpendReview {
        &self.core.review
    }

    /// Returns the number of prior search tries loaded from a resumable checkpoint (`0` if fresh).
    pub fn resume_done(&self) -> u64 {
        self.core.resume_cp.as_ref().map_or_default(|cp| cp.done)
    }
}

/// Complete report of an assembled, gate-verified (and optionally broadcast) PQSB spend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendResult {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub funding_txid: Txid,
    pub funding_vout: u32,
    pub input_sats: u64,
    pub output_sats: u64,
    pub change_sats: u64,
    #[serde(default)]
    pub p2a_anchor_sats: u64,
    pub fee_sats: u64,
    pub vsize: u64,
    pub spend_mode: String,
    #[serde(default)]
    pub truc: bool,
    pub tries: u64,
    pub elapsed_ms: u64,
    pub txid: Txid,
    pub raw_tx_hex: String,
    pub broadcast: bool,
    pub broadcast_via: Option<String>,
    pub warnings: Vec<String>,
}

/// Independent verification summary for a signed PQSB spend transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedTxReport {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub txid: Txid,
    pub vsize: u64,
    pub fee_sats: u64,
    pub spend_mode: String,
    #[serde(default)]
    pub truc: bool,
    pub verified: bool,
}

/// Public derivation details for a single vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedVaultInfo {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub label: String,
    pub address: Option<String>,
    pub script_pubkey_hex: String,
    pub script_hash: String,
    pub script_bytes: usize,
    pub lean_cert_verified: bool,
}

struct SpendPlan {
    outputs: Vec<TxOut>,
    output_sats: u64,
    change_sats: u64,
    p2a_anchor_sats: u64,
    fee_sats: u64,
    vsize_bound: u64,
}

enum SearchOutcome {
    Signed(Transaction),
    Cancelled(Checkpoint),
    Exhausted(Checkpoint),
}

/// Derives public metadata for `(network, kind, index)` and verifies its Lean script certificate
/// where applicable (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`).
pub fn derive_vault_info(
    slip21_key: &[u8; 32],
    network: Network,
    kind: LockKind,
    index: u32,
) -> Result<DerivedVaultInfo> {
    let label = lygos_qsb::derive::vault_label(network, kind, index)?;
    let lock = VaultLock::derive(slip21_key, network, kind, index)?;
    let (address, spk, script_hash, script_bytes, lean_cert_verified) =
        lock_public_fields(&lock, network)?;
    Ok(DerivedVaultInfo {
        network,
        kind,
        index,
        label,
        address,
        script_pubkey_hex: hex::encode(spk),
        script_hash,
        script_bytes,
        lean_cert_verified,
    })
}

/// Validates inputs, acquires the exclusive per-vault file lock, resolves funding,
/// computes exact outputs and fees, and checks for a resumable search checkpoint
/// without starting CPU grinding or recording a spend.
pub fn prepare_spend(
    slip21_key: &[u8; 32],
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
) -> Result<PreparedSpend> {
    validate_spend_mode(req)?;
    let lock = VaultLock::derive(slip21_key, req.network, req.kind, req.index)?;
    prepare_spend_with_lock(lock, req, backend, relay, ledger)
}

/// Executes a previously prepared spend: runs PQSB CPU grinding, verifies through
/// the pure-Rust consensus/policy gate, atomically records the burn in `ledger`,
/// and optionally broadcasts, releasing the per-vault file lock on completion.
pub fn execute_prepared_spend(
    prepared: PreparedSpend,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
    search_active: Option<&AtomicBool>,
) -> Result<SpendResult> {
    let PreparedSpend { lock, core } = prepared;
    execute_prepared_core(&lock, core, backend, relay, ledger, control, search_active)
}

/// Grinds, assembles, verifies through the pure-Rust consensus/policy gate, atomically records
/// in `ledger`, and optionally broadcasts a PQSB vault spend.
pub fn spend_vault(
    slip21_key: &[u8; 32],
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
) -> Result<SpendResult> {
    spend_vault_inner(slip21_key, req, backend, relay, ledger, control, None)
}

/// Same as [`spend_vault`], while setting `search_active` to `true` strictly during
/// PQSB grinding and checkpoint persistence so signal handlers can distinguish
/// resumable search interruption from immediate exit.
pub fn spend_vault_tracked(
    slip21_key: &[u8; 32],
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<SpendResult> {
    spend_vault_inner(
        slip21_key,
        req,
        backend,
        relay,
        ledger,
        control,
        Some(search_active),
    )
}

fn spend_vault_inner(
    slip21_key: &[u8; 32],
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
    search_active: Option<&AtomicBool>,
) -> Result<SpendResult> {
    let prepared = prepare_spend(slip21_key, req, backend, relay, ledger)?;
    execute_prepared_spend(prepared, backend, relay, ledger, control, search_active)
}

/// Independently verifies a signed spend transaction against a derived vault and its funding tx.
pub fn verify_signed_tx(
    slip21_key: &[u8; 32],
    network: Network,
    kind: LockKind,
    index: u32,
    funding_tx: &Transaction,
    funding_vout: u32,
    spend_tx: &Transaction,
) -> Result<VerifiedTxReport> {
    let lock = VaultLock::derive(slip21_key, network, kind, index)?;
    verify_signed_tx_with_lock(
        &lock,
        network,
        kind,
        index,
        funding_tx,
        funding_vout,
        spend_tx,
    )
}

/// Derives a fast test-length lock (`d = 59` at every position) for integration tests only.
///
/// Test layouts use derivation level `"test"` so no production vault secrets can ever be derived.
#[cfg(feature = "test-lengths")]
pub fn derive_test_lock(
    slip21_key: &[u8; 32],
    network: Network,
    kind: LockKind,
    index: u32,
) -> Result<VaultLock> {
    use lygos_qsb::derive::fixtures;
    use lygos_qsb::kind::{test_lengths, Layout, TagsH256Layout};
    use lygos_qsb::legacy::LegacyLock;
    use lygos_qsb::legacy_h256::LegacyH256Lock;
    use lygos_qsb::pins::PinsLock;

    match kind {
        LockKind::Legacy124 => {
            let layout = test_lengths::legacy();
            let vk =
                fixtures::vault_key(slip21_key, network, &Layout::Legacy(layout.clone()), index)?;
            let secrets = fixtures::legacy(&vk, &layout)?;
            Ok(VaultLock::Legacy(Box::new(LegacyLock::new(
                layout, secrets,
            )?)))
        }
        LockKind::Legacy124H256 => {
            let layout = test_lengths::legacy_h256();
            let vk = fixtures::vault_key(
                slip21_key,
                network,
                &Layout::LegacyH256(layout.clone()),
                index,
            )?;
            let secrets = fixtures::legacy_h256(&vk, &layout)?;
            Ok(VaultLock::LegacyH256(Box::new(LegacyH256Lock::new(
                layout, secrets,
            )?)))
        }
        LockKind::Pins80 => {
            let layout = test_lengths::pins();
            let vk =
                fixtures::vault_key(slip21_key, network, &Layout::Pins(layout.clone()), index)?;
            let secrets = fixtures::pins(&vk, &layout)?;
            Ok(VaultLock::Pins(Box::new(PinsLock::new(layout, secrets)?)))
        }
        LockKind::Mpins80Dev => {
            let layout = test_lengths::mpins();
            let vk =
                fixtures::vault_key(slip21_key, network, &Layout::Pins(layout.clone()), index)?;
            let secrets = fixtures::pins(&vk, &layout)?;
            Ok(VaultLock::Pins(Box::new(PinsLock::new(layout, secrets)?)))
        }
        LockKind::Tags80 => {
            let layout = test_lengths::tags();
            let vk =
                fixtures::vault_key(slip21_key, network, &Layout::Pins(layout.clone()), index)?;
            let secrets = fixtures::pins(&vk, &layout)?;
            Ok(VaultLock::Pins(Box::new(PinsLock::new(layout, secrets)?)))
        }
        LockKind::Tags79H256Turbo => {
            let layout = TagsH256Layout {
                kind_label: "tags-79-h256-turbo",
                ..test_lengths::tags_h256()
            };
            let vk = fixtures::vault_key(
                slip21_key,
                network,
                &Layout::TagsH256(layout.clone()),
                index,
            )?;
            Ok(VaultLock::TagsH256(Box::new(TagsH256Lock::from_key(
                &vk, layout,
            )?)))
        }
        LockKind::Tags85H256 => {
            let layout = test_lengths::tags_85_h256();
            let vk = fixtures::vault_key(
                slip21_key,
                network,
                &Layout::TagsH256(layout.clone()),
                index,
            )?;
            Ok(VaultLock::TagsH256(Box::new(TagsH256Lock::from_key(
                &vk, layout,
            )?)))
        }
        LockKind::Tags87H256 => {
            let layout = test_lengths::tags_h256();
            let vk = fixtures::vault_key(
                slip21_key,
                network,
                &Layout::TagsH256(layout.clone()),
                index,
            )?;
            Ok(VaultLock::TagsH256(Box::new(TagsH256Lock::from_key(
                &vk, layout,
            )?)))
        }
        other => Err(RecoverError::InvalidInput(format!(
            "unsupported lock kind for test-lengths: {other}"
        ))),
    }
}

/// Prepares a spend using a pre-derived test-length lock without starting CPU grinding.
#[cfg(feature = "test-lengths")]
pub fn prepare_test_lock_spend(
    lock: VaultLock,
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
) -> Result<PreparedSpend> {
    validate_spend_mode(req)?;
    prepare_spend_with_lock(lock, req, backend, relay, ledger)
}

/// Runs the exact production spend pipeline against a pre-derived test-length lock.
#[cfg(feature = "test-lengths")]
pub fn spend_test_lock(
    lock: &VaultLock,
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
) -> Result<SpendResult> {
    let core = prepare_spend_core(lock, req, backend, relay, ledger)?;
    execute_prepared_core(lock, core, backend, relay, ledger, control, None)
}

/// Verifies a signed spend transaction against a pre-derived test-length lock.
#[cfg(feature = "test-lengths")]
pub fn verify_signed_test_lock_tx(
    lock: &VaultLock,
    network: Network,
    kind: LockKind,
    index: u32,
    funding_tx: &Transaction,
    funding_vout: u32,
    spend_tx: &Transaction,
) -> Result<VerifiedTxReport> {
    verify_signed_tx_with_lock(
        lock,
        network,
        kind,
        index,
        funding_tx,
        funding_vout,
        spend_tx,
    )
}

fn validate_transport_prerequisites(
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
) -> Result<()> {
    if req.dry_run {
        return Ok(());
    }
    match req.kind.family() {
        Family::Pins if backend.is_none() => Err(RecoverError::InvalidInput(
            "broadcasting a SegWit spend requires a chain backend (or pass --dry-run)".to_owned(),
        )),
        Family::Legacy => {
            let Some(relay_client) = relay else {
                return Err(RecoverError::InvalidInput(format!(
                    "broadcasting a {} spend requires a Slipstream relay (or pass --dry-run)",
                    req.kind.id()
                )));
            };
            relay_client.verify_chain()
        }
        Family::Pins => Ok(()),
    }
}

fn check_local_burn(
    req: &SpendRequest,
    script_hash: &str,
    ledger: &LocalLedger,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let Some(existing) = ledger.find_spent(req.network, req.kind, req.index, script_hash) else {
        return Ok(());
    };
    if !req.allow_burned_override {
        if !existing.broadcast {
            return Err(RecoverError::VaultBurned(format!(
                "Vault already has a saved unbroadcast signed spend in local ledger (txid {}); do NOT re-grind. Rebroadcast the exact saved transaction with:\n  pqsb-recover --network {} broadcast --kind {} --index {} --script-hash {}",
                existing.spend_txid,
                req.network.label(),
                req.kind.id(),
                req.index,
                existing.script_hash
            )));
        }
        return Err(RecoverError::VaultBurned(format!(
            "Vault already has a broadcast spend in local ledger (txid {}); PQSB vaults are strictly one-time. Pass --allow-burned ONLY if you understand the one-time key disclosure risk.",
            existing.spend_txid
        )));
    }
    warnings.push(format!(
        "OVERRIDE: vault already has local spent record (txid {}); re-spending a PQSB vault discloses additional openings.",
        existing.spend_txid
    ));
    Ok(())
}

fn augment_broadcast_failure(
    err: RecoverError,
    req: &SpendRequest,
    script_hash: &str,
    txid: Txid,
    raw_tx_hex: &str,
    ledger: &LocalLedger,
) -> RecoverError {
    let recovery_note = match ledger.path() {
        Some(path) => format!(
            "Signed spend txid {txid} was ALREADY recorded in local ledger '{}' (broadcast=false). Do NOT re-grind this vault. Rebroadcast the exact saved transaction with:\n  pqsb-recover --network {} broadcast --kind {} --index {} --script-hash {script_hash}\nRaw tx hex: {raw_tx_hex}",
            path.display(),
            req.network.label(),
            req.kind.id(),
            req.index,
        ),
        None => format!(
            "Signed spend txid {txid} was NOT persisted to disk (--no-state). Do NOT re-grind this vault. Rebroadcast the exact signed transaction below with:\n  pqsb-recover --network {} broadcast --kind {} --raw-tx <RAW_TX_HEX>\nRaw tx hex: {raw_tx_hex}",
            req.network.label(),
            req.kind.id(),
        ),
    };
    match err {
        RecoverError::Chain(msg) => RecoverError::Chain(format!("{msg}\n{recovery_note}")),
        RecoverError::Relay(msg) => RecoverError::Relay(format!("{msg}\n{recovery_note}")),
        RecoverError::SafetyCheck(msg) => {
            RecoverError::SafetyCheck(format!("{msg}\n{recovery_note}"))
        }
        RecoverError::InvalidInput(msg) => {
            RecoverError::InvalidInput(format!("{msg}\n{recovery_note}"))
        }
        RecoverError::NetworkMismatch(msg) => {
            RecoverError::NetworkMismatch(format!("{msg}\n{recovery_note}"))
        }
        RecoverError::Ledger(msg) => RecoverError::Ledger(format!("{msg}\n{recovery_note}")),
        other => RecoverError::Chain(format!("{other}\n{recovery_note}")),
    }
}

fn validate_spend_mode(req: &SpendRequest) -> Result<()> {
    if !req.mode.allowed_for(req.kind.family()) {
        return Err(RecoverError::InvalidInput(format!(
            "spend mode '{}' is not allowed for {} ({:?} family); use 'fresh'",
            req.mode,
            req.kind.id(),
            req.kind.family()
        )));
    }
    if req.truc
        && !matches!(
            req.kind,
            LockKind::Tags79H256Turbo | LockKind::Tags85H256 | LockKind::Tags87H256
        )
    {
        return Err(RecoverError::InvalidInput(format!(
            "--truc (TRUC v3 + 240-sat P2A CPFP anchor) is supported only for pure-SHA-256 SegWit locks (tags-79-h256-turbo, tags-85-h256, tags-87-h256), not {}",
            req.kind.id()
        )));
    }
    Ok(())
}

fn resolved_thread_count(requested: usize) -> usize {
    if requested > 0 {
        requested
    } else {
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
    }
}

fn describe_broadcast_target(
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
) -> String {
    if req.dry_run {
        return "DRY-RUN / OFFLINE (will not broadcast)".to_owned();
    }
    match req.kind.family() {
        Family::Legacy => match relay {
            Some(relay_client) => format!("MARA Slipstream ({})", relay_client.origin()),
            None => "MARA Slipstream".to_owned(),
        },
        Family::Pins => match backend.map(ChainBackend::name) {
            Some("esplora") => "Esplora".to_owned(),
            Some("bitcoin-rpc") => "Bitcoin Core RPC".to_owned(),
            Some(other) => other.to_owned(),
            None => "chain backend".to_owned(),
        },
    }
}

fn prepare_spend_with_lock(
    lock: VaultLock,
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
) -> Result<PreparedSpend> {
    let core = prepare_spend_core(&lock, req, backend, relay, ledger)?;
    Ok(PreparedSpend { lock, core })
}

fn prepare_spend_core(
    lock: &VaultLock,
    req: &SpendRequest,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
) -> Result<PreparedSpendCore> {
    validate_spend_mode(req)?;
    let (address, expected_spk, script_hash, _script_bytes, _lean_verified) =
        lock_public_fields(lock, req.network)?;
    validate_transport_prerequisites(req, backend, relay)?;

    // Hold an exclusive per-vault lock and reload on-disk ledger state so two
    // concurrent `pqsb-recover spend` processes cannot race past burn detection.
    let vault_lock = ledger.lock_vault(req.network, req.kind, req.index, &script_hash)?;
    ledger.reload()?;

    let mut warnings = Vec::new();
    check_local_burn(req, &script_hash, ledger, &mut warnings)?;

    let funding = resolve_funding(req, &expected_spk, &script_hash, backend, &mut warnings)?;
    let plan = compute_fee_and_outputs(
        lock,
        req,
        &expected_spk,
        &funding,
        backend,
        relay,
        &mut warnings,
    )?;

    let mut tpl =
        SpendTemplate::for_kind(req.kind, &funding, plan.outputs.clone())?.with_mode(req.mode)?;
    let (search_seed, resume_cp) =
        load_or_create_search_state(req, &script_hash, &funding, &plan, ledger)?;
    if let Some(cp) = resume_cp.as_ref() {
        if let Some(width) = cp.width {
            let expected = EpochWidth::for_kind(req.kind);
            if matches!(
                req.kind,
                LockKind::Tags79H256Turbo | LockKind::Tags85H256 | LockKind::Tags87H256
            ) && width != expected
            {
                return Err(RecoverError::Ledger(format!(
                    "saved checkpoint for {} uses incompatible epoch width {width:?} (expected {expected:?})",
                    req.kind.id()
                )));
            }
            tpl = tpl.with_width(width);
        }
    }

    let effective_sat_vb = plan.fee_sats.div_ceil(plan.vsize_bound.max(1));
    let review = SpendReview {
        network: req.network,
        kind: req.kind,
        index: req.index,
        address,
        script_hash: script_hash.clone(),
        funding_txid: funding.outpoint().txid,
        funding_vout: funding.outpoint().vout,
        input_sats: funding.amount(),
        destination: req.destination.clone(),
        output_sats: plan.output_sats,
        change_address: req.change_address.clone(),
        change_sats: plan.change_sats,
        p2a_anchor_sats: plan.p2a_anchor_sats,
        fee_sats: plan.fee_sats,
        vsize_bound: plan.vsize_bound,
        effective_sat_vb,
        spend_mode: req.mode,
        truc: req.truc,
        threads: resolved_thread_count(req.threads),
        resuming_tries: resume_cp.as_ref().map(|cp| cp.done),
        dry_run: req.dry_run,
        broadcast_target: describe_broadcast_target(req, backend, relay),
        warnings,
    };

    Ok(PreparedSpendCore {
        req: req.clone(),
        script_hash,
        funding,
        plan,
        tpl,
        search_seed,
        resume_cp,
        review,
        vault_lock,
    })
}

fn execute_prepared_core(
    lock: &VaultLock,
    core: PreparedSpendCore,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
    control: &Control,
    search_active: Option<&AtomicBool>,
) -> Result<SpendResult> {
    let PreparedSpendCore {
        req,
        script_hash,
        funding,
        plan,
        tpl,
        search_seed,
        resume_cp,
        review,
        vault_lock: _vault_lock,
    } = core;

    let started = Instant::now();
    let resumed_done = resume_cp.as_ref().map_or_default(|cp| cp.done);
    let done_before = control.done();

    let signed_tx = {
        let _search_guard = SearchActiveGuard::activate(search_active);
        match execute_search_and_assemble(
            lock,
            &req,
            &funding,
            &plan.outputs,
            &tpl,
            &search_seed,
            resume_cp.as_ref(),
            control,
        )? {
            SearchOutcome::Signed(tx) => tx,
            SearchOutcome::Cancelled(cp) => {
                let record =
                    build_checkpoint_record(&req, &script_hash, &funding, &plan, &search_seed, &cp);
                ledger.save_checkpoint(record)?;
                return Err(RecoverError::SearchCancelled { tries: cp.done });
            }
            SearchOutcome::Exhausted(cp) => {
                return Err(RecoverError::SearchExhausted { tries: cp.done });
            }
        }
    };

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let tries = resumed_done.saturating_add(control.done().saturating_sub(done_before));
    let txid = signed_tx.compute_txid();
    let vsize = u64::try_from(signed_tx.vsize()).unwrap_or(u64::MAX);
    let raw_tx_hex = hex::encode(bitcoin::consensus::serialize(&signed_tx));

    // Crash-safe atomic local burn record BEFORE any broadcast.
    ledger.record_spent(SpentVaultRecord {
        network: req.network.label().to_owned(),
        kind: req.kind.id().to_owned(),
        index: req.index,
        script_hash: script_hash.clone(),
        funding_txid: funding.outpoint().txid.to_string(),
        funding_vout: funding.outpoint().vout,
        spend_txid: txid.to_string(),
        spend_mode: req.mode.id().to_owned(),
        raw_tx_hex: raw_tx_hex.clone(),
        broadcast: false,
        recorded_at_unix: LocalLedger::unix_now(),
    })?;
    ledger.clear_checkpoint(req.network, req.kind, req.index, &script_hash)?;

    let (broadcast, broadcast_via) =
        broadcast_signed_tx(&req, &script_hash, &signed_tx, txid, backend, relay, ledger).map_err(
            |err| augment_broadcast_failure(err, &req, &script_hash, txid, &raw_tx_hex, ledger),
        )?;

    Ok(SpendResult {
        network: req.network,
        kind: req.kind,
        index: req.index,
        funding_txid: funding.outpoint().txid,
        funding_vout: funding.outpoint().vout,
        input_sats: funding.amount(),
        output_sats: plan.output_sats,
        change_sats: plan.change_sats,
        p2a_anchor_sats: plan.p2a_anchor_sats,
        fee_sats: plan.fee_sats,
        vsize,
        spend_mode: req.mode.id().to_owned(),
        truc: req.truc,
        tries,
        elapsed_ms,
        txid,
        raw_tx_hex,
        broadcast,
        broadcast_via,
        warnings: review.warnings,
    })
}

fn resolve_funding(
    req: &SpendRequest,
    expected_spk: &[u8],
    script_hash: &str,
    backend: Option<&dyn ChainBackend>,
    warnings: &mut Vec<String>,
) -> Result<Funding> {
    if let Some(off) = &req.offline_utxo {
        return resolve_offline_funding(req, off, expected_spk, warnings);
    }

    let backend = backend.ok_or_else(|| {
        RecoverError::InvalidInput(
            "online spend requires a chain backend (or pass --offline-utxo)".to_owned(),
        )
    })?;
    backend.verify_network(req.network)?;

    // Fail closed: never swallow backend errors. Single-pass `script_inspect`
    // ensures Bitcoin Core RPC runs only one `scantxoutset`.
    let expected_script = Script::from_bytes(expected_spk);
    let (stats, utxos) = backend.script_inspect(expected_script, script_hash)?;
    let spent_txo_count = stats.total_spent_count();
    if spent_txo_count > 0 {
        if !req.allow_burned_override {
            return Err(RecoverError::VaultBurned(format!(
                "vault {}/{}/{} already has {spent_txo_count} prior on-chain spend(s); PQSB vaults are strictly one-time",
                req.network.label(),
                req.kind.id(),
                req.index
            )));
        }
        warnings.push(format!(
            "OVERRIDE: vault has {spent_txo_count} prior on-chain spend(s); re-spending compromises one-time security."
        ));
    }

    if !stats.history_known {
        if !req.allow_unknown_history_override {
            return Err(RecoverError::SafetyCheck(
                "backend only reports current UTXOs and cannot verify prior spends; confirm this vault has never been spent and pass --allow-unknown-history".to_owned(),
            ));
        }
        warnings.push(
            "OVERRIDE: backend cannot verify prior spend history; proceeding at user risk."
                .to_owned(),
        );
    }

    if utxos.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "vault {}/{}/{} has no unspent UTXOs",
            req.network.label(),
            req.kind.id(),
            req.index
        )));
    }

    let utxo = select_utxo(&utxos, req, warnings)?;
    let funding_tx = backend.raw_tx_at_height(&utxo.txid, utxo.block_height)?;
    let funding = Funding::from_tx(&funding_tx, utxo.vout)?;

    if funding.outpoint().txid != utxo.txid {
        return Err(RecoverError::SafetyCheck(format!(
            "fetched funding transaction txid {} does not match UTXO txid {}",
            funding.outpoint().txid,
            utxo.txid
        )));
    }
    if funding.amount() != utxo.value {
        return Err(RecoverError::SafetyCheck(format!(
            "funding transaction output value {} sats disagrees with UTXO listing {} sats",
            funding.amount(),
            utxo.value
        )));
    }
    if funding.script_pubkey() != expected_spk {
        return Err(RecoverError::SafetyCheck(
            "funding transaction output scriptPubKey does not match derived vault".to_owned(),
        ));
    }

    if let Some(save_path) = &req.save_offline_utxo_to {
        let payload = OfflineUtxoFile {
            network: req.network.label().to_owned(),
            kind: req.kind.id().to_owned(),
            index: req.index,
            funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&funding_tx)),
            funding_vout: utxo.vout,
            spent_txo_count,
            history_known: stats.history_known,
            suggested_fee_rates: None,
            exported_at_unix: None,
        };
        payload.write_to(save_path)?;
    }

    Ok(funding)
}

fn resolve_offline_funding(
    req: &SpendRequest,
    off: &OfflineUtxoFile,
    expected_spk: &[u8],
    warnings: &mut Vec<String>,
) -> Result<Funding> {
    if off.network != req.network.label() {
        return Err(RecoverError::NetworkMismatch(format!(
            "offline UTXO network '{}' does not match requested '{}'",
            off.network,
            req.network.label()
        )));
    }
    if off.kind != req.kind.id() {
        return Err(RecoverError::InvalidInput(format!(
            "offline UTXO kind '{}' does not match requested '{}'",
            off.kind,
            req.kind.id()
        )));
    }
    if off.index != req.index {
        return Err(RecoverError::InvalidInput(format!(
            "offline UTXO index {} does not match requested {}",
            off.index, req.index
        )));
    }

    if off.spent_txo_count > 0 {
        if !req.allow_burned_override {
            return Err(RecoverError::VaultBurned(format!(
                "offline UTXO file reports {} prior spend(s) on {}/{}/{}; refusing to re-spend one-time PQSB vault",
                off.spent_txo_count,
                req.network.label(),
                req.kind.id(),
                req.index
            )));
        }
        warnings.push(format!(
            "OVERRIDE: offline UTXO file reports {} prior spend(s) on this one-time vault.",
            off.spent_txo_count
        ));
    }

    if !off.history_known {
        if !req.allow_unknown_history_override {
            return Err(RecoverError::SafetyCheck(
                "offline UTXO file does not confirm prior spend history (history_known=false); confirm this vault has never been spent and pass --allow-unknown-history".to_owned(),
            ));
        }
        warnings.push(
            "OVERRIDE: offline UTXO file has unknown spend history (history_known=false); proceeding at user risk."
                .to_owned(),
        );
    }

    let raw_tx = hex::decode(&off.funding_tx_hex)
        .map_err(|e| RecoverError::InvalidInput(format!("invalid offline funding_tx_hex: {e}")))?;
    let funding_tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).map_err(|e| {
        RecoverError::InvalidInput(format!("failed to decode offline funding transaction: {e}"))
    })?;

    let funding = Funding::from_tx(&funding_tx, off.funding_vout)?;
    if let Some((want_txid, want_vout)) = req
        .vout_filter
        .filter(|&(t, v)| funding.outpoint().txid != t || funding.outpoint().vout != v)
    {
        return Err(RecoverError::InvalidInput(format!(
            "offline UTXO {}:{} does not match requested filter {want_txid}:{want_vout}",
            funding.outpoint().txid,
            funding.outpoint().vout
        )));
    }
    if funding.script_pubkey() != expected_spk {
        return Err(RecoverError::SafetyCheck(
            "offline funding transaction output does not pay this derived vault's scriptPubKey"
                .to_owned(),
        ));
    }

    if let Some(save_path) = &req.save_offline_utxo_to {
        off.write_to(save_path)?;
    }

    Ok(funding)
}

fn select_utxo<'a>(
    utxos: &'a [crate::chain::ChainUtxo],
    req: &SpendRequest,
    warnings: &mut Vec<String>,
) -> Result<&'a crate::chain::ChainUtxo> {
    if utxos.len() > 1 {
        if !req.allow_multi_utxo_override {
            return Err(RecoverError::SafetyCheck(format!(
                "vault has {} UTXOs; spending one discloses one-time openings and leaves the remaining {} unsafe — pass --outpoint <TXID:VOUT> AND --allow-multi-utxo to select one explicitly",
                utxos.len(),
                utxos.len() - 1
            )));
        }
        let Some((want_txid, want_vout)) = req.vout_filter else {
            return Err(RecoverError::InvalidInput(format!(
                "vault has {} UTXOs; pass --outpoint <TXID:VOUT> to select which UTXO to spend",
                utxos.len()
            )));
        };
        let found = utxos
            .iter()
            .find(|u| u.txid == want_txid && u.vout == want_vout)
            .ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "requested UTXO {want_txid}:{want_vout} not found on vault {}/{}/{}",
                    req.network.label(),
                    req.kind.id(),
                    req.index
                ))
            })?;
        warnings.push(format!(
            "OVERRIDE: spending 1 of {} UTXOs ({want_txid}:{want_vout}); remaining UTXO(s) on this one-time vault will be unsafe to spend separately.",
            utxos.len()
        ));
        return Ok(found);
    }

    let utxo = utxos
        .first()
        .ok_or_else(|| RecoverError::SafetyCheck("unexpected empty UTXO list".to_owned()))?;
    if let Some((want_txid, want_vout)) = req
        .vout_filter
        .filter(|&(t, v)| utxo.txid != t || utxo.vout != v)
    {
        return Err(RecoverError::InvalidInput(format!(
            "requested UTXO {want_txid}:{want_vout} does not match sole vault UTXO {}:{}",
            utxo.txid, utxo.vout
        )));
    }
    Ok(utxo)
}

fn parse_payment_address(addr_str: &str, network: Network, role: &str) -> Result<ScriptBuf> {
    let parsed = Address::from_str(addr_str)
        .map_err(|e| {
            RecoverError::InvalidInput(format!("invalid {role} address '{addr_str}': {e}"))
        })?
        .require_network(network.address_network())
        .map_err(|e| {
            RecoverError::NetworkMismatch(format!(
                "{role} address '{addr_str}' does not match network {}: {e}",
                network.label()
            ))
        })?;
    let spk = parsed.script_pubkey();
    if !is_payment_destination(&spk) {
        return Err(RecoverError::InvalidInput(format!(
            "{role} script is not a standard payment destination (P2WPKH, P2WSH, P2TR, P2PKH, or P2SH)"
        )));
    }
    Ok(spk)
}

fn lock_vsize_bound(lock: &VaultLock, out_scripts: &[&[u8]], mode: SpendMode) -> u64 {
    let nonce_script_len = match mode {
        SpendMode::FreshAligned => aligned_script_len(out_scripts),
        SpendMode::Fresh | SpendMode::TwoLevel => 34,
    };
    match lock {
        VaultLock::Legacy(legacy_lock) => legacy_lock.public().spend_size(out_scripts),
        VaultLock::LegacyH256(legacy_lock) => legacy_lock.public().spend_size(out_scripts),
        VaultLock::Pins(pins_lock) => pins_lock
            .public()
            .spend_vsize_with(out_scripts, nonce_script_len),
        VaultLock::TagsH256(h256_lock) => h256_lock
            .public()
            .spend_vsize_with(out_scripts, nonce_script_len),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "checked output builder keeps fee, P2A anchor, and change bounds explicit"
)]
fn build_checked_outputs(
    dest_spk: ScriptBuf,
    change_spk: Option<ScriptBuf>,
    input_sats: u64,
    send_sats: Option<u64>,
    p2a_anchor_sats: u64,
    fee_sats: u64,
    vsize_bound: u64,
    warnings: &mut Vec<String>,
) -> Result<SpendPlan> {
    let overhead = fee_sats.checked_add(p2a_anchor_sats).ok_or_else(|| {
        RecoverError::InvalidInput("fee_sats + p2a_anchor_sats overflow".to_owned())
    })?;
    if overhead >= input_sats {
        return Err(RecoverError::InvalidInput(if p2a_anchor_sats > 0 {
            format!(
                "fee ({fee_sats} sats) + P2A anchor ({p2a_anchor_sats} sats) meets or exceeds input value ({input_sats} sats)"
            )
        } else {
            format!("fee ({fee_sats} sats) meets or exceeds input value ({input_sats} sats)")
        }));
    }

    let (output_sats, change_sats) = if let Some(send) = send_sats {
        let needed = send.checked_add(overhead).ok_or_else(|| {
            RecoverError::InvalidInput("send_sats + fee_sats + p2a_anchor_sats overflow".to_owned())
        })?;
        let change = input_sats.checked_sub(needed).ok_or_else(|| {
            RecoverError::InvalidInput(if p2a_anchor_sats > 0 {
                format!(
                    "input ({input_sats} sats) is less than send ({send} sats) + P2A anchor ({p2a_anchor_sats} sats) + fee ({fee_sats} sats)"
                )
            } else {
                format!(
                    "input ({input_sats} sats) is less than send ({send} sats) + fee ({fee_sats} sats)"
                )
            })
        })?;
        (send, change)
    } else {
        let sweep = input_sats.checked_sub(overhead).ok_or_else(|| {
            RecoverError::InvalidInput(format!(
                "fee + P2A anchor ({overhead} sats) exceeds input ({input_sats} sats)"
            ))
        })?;
        (sweep, 0)
    };

    let dest_dust = dest_spk.minimal_non_dust().to_sat();
    if output_sats < dest_dust {
        return Err(RecoverError::InvalidInput(format!(
            "destination output ({output_sats} sats) is below dust limit ({dest_dust} sats)"
        )));
    }

    let mut outputs = vec![TxOut {
        value: Amount::from_sat(output_sats),
        script_pubkey: dest_spk,
    }];

    if let Some(cspk) = change_spk {
        let change_dust = cspk.minimal_non_dust().to_sat();
        if change_sats < change_dust {
            return Err(RecoverError::InvalidInput(format!(
                "change output ({change_sats} sats) is below dust limit ({change_dust} sats)"
            )));
        }
        outputs.push(TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: cspk,
        });
    }

    if fee_sats > output_sats / 2 {
        warnings.push(format!(
            "High fee warning: fee ({fee_sats} sats) exceeds 50% of destination output ({output_sats} sats)."
        ));
    }

    Ok(SpendPlan {
        outputs,
        output_sats,
        change_sats,
        p2a_anchor_sats,
        fee_sats,
        vsize_bound,
    })
}

fn compute_fee_and_outputs(
    lock: &VaultLock,
    req: &SpendRequest,
    expected_spk: &[u8],
    funding: &Funding,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    warnings: &mut Vec<String>,
) -> Result<SpendPlan> {
    if req.fee_sats.is_some() && req.fee_rate_sat_vb.is_some() {
        return Err(RecoverError::InvalidInput(
            "specify either --fee-sats or --fee-rate, not both".to_owned(),
        ));
    }

    let dest_spk = parse_payment_address(&req.destination, req.network, "destination")?;
    let change_spk = match (req.send_sats, req.change_address.as_deref()) {
        (Some(0), _) => {
            return Err(RecoverError::InvalidInput(
                "--amount-sats must be greater than zero".to_owned(),
            ));
        }
        (Some(_), Some(change_str)) => {
            Some(parse_payment_address(change_str, req.network, "change")?)
        }
        (Some(_), None) => {
            return Err(RecoverError::InvalidInput(
                "partial spend (--amount-sats) requires --change-to".to_owned(),
            ));
        }
        (None, Some(_)) => {
            return Err(RecoverError::InvalidInput(
                "--change-to is only valid with --amount-sats".to_owned(),
            ));
        }
        (None, None) => None,
    };

    if dest_spk.as_bytes() == expected_spk
        || change_spk
            .as_ref()
            .is_some_and(|cspk| cspk.as_bytes() == expected_spk)
    {
        return Err(RecoverError::SafetyCheck(
            "destination/change address matches the one-time vault script being spent; send funds to a different address"
                .to_owned(),
        ));
    }

    if req.truc {
        if let VaultLock::TagsH256(h256_lock) = lock {
            truc::check_truc_sighash(h256_lock.public().layout.sighash_type)?;
        } else {
            return Err(RecoverError::InvalidInput(format!(
                "--truc is supported only for pure-SHA-256 SegWit locks, not {}",
                req.kind.id()
            )));
        }
    }

    let p2a_spk = lygos_qsb::p2a_script_pubkey();
    let p2a_anchor_sats = if req.truc { P2A_DUST_SATS } else { 0 };

    let mut out_scripts: Vec<&[u8]> = vec![dest_spk.as_bytes()];
    if let Some(ref cspk) = change_spk {
        out_scripts.push(cspk.as_bytes());
    }
    if req.truc {
        out_scripts.push(p2a_spk.as_bytes());
    }

    let kind_vsize = req.kind.spend_vsize_bound_as(&out_scripts, req.mode)?;
    let vsize_bound = kind_vsize.max(lock_vsize_bound(lock, &out_scripts, req.mode));
    if req.truc && vsize_bound > u64::try_from(TRUC_PARENT_MAX_VSIZE).unwrap_or(10_000) {
        return Err(RecoverError::SafetyCheck(format!(
            "TRUC parent vsize bound ({vsize_bound} vB) exceeds BIP-431 cap ({TRUC_PARENT_MAX_VSIZE} vB)"
        )));
    }
    let fee_sats = resolve_fee_sats(req, vsize_bound, backend, relay)?;

    let fee_auto_estimated = req.fee_sats.is_none() && req.fee_rate_sat_vb.is_none();
    let input_sats = funding.amount();
    if fee_auto_estimated && !req.allow_high_fee_override {
        let exceeds_abs = fee_sats > MAX_AUTO_FEE_SATS;
        let exceeds_pct = fee_sats.saturating_mul(10) > input_sats;
        if exceeds_abs || exceeds_pct {
            return Err(RecoverError::SafetyCheck(format!(
                "auto-estimated fee ({fee_sats} sats) exceeds safety ceiling (max {MAX_AUTO_FEE_SATS} sats / 10% of {input_sats} sat vault); confirm fee conditions and pass --fee-rate, --fee-sats, or --allow-high-fee"
            )));
        }
    }

    build_checked_outputs(
        dest_spk,
        change_spk,
        input_sats,
        req.send_sats,
        p2a_anchor_sats,
        fee_sats,
        vsize_bound,
        warnings,
    )
}

fn resolve_fee_sats(
    req: &SpendRequest,
    vsize_bound: u64,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
) -> Result<u64> {
    if let Some(fixed_fee) = req.fee_sats {
        if fixed_fee == 0 {
            return Err(RecoverError::InvalidInput(
                "--fee-sats must be at least 1".to_owned(),
            ));
        }
        return Ok(fixed_fee);
    }

    let rate = if let Some(explicit_rate) = req.fee_rate_sat_vb {
        if explicit_rate == 0 {
            return Err(RecoverError::InvalidInput(
                "--fee-rate must be at least 1".to_owned(),
            ));
        }
        explicit_rate
    } else {
        let target_blocks = req.target_blocks.max(1);
        match req.kind.family() {
            Family::Legacy => {
                let relay_floor = relay.map(SlipstreamRelay::fee_floor).transpose()?;
                let backend_rate = backend.map(|b| b.fee_rate(target_blocks)).transpose()?;
                match (relay_floor, backend_rate) {
                    (Some(rf), Some(br)) => rf.max(br).max(1),
                    (Some(rf), None) => rf.max(1),
                    (None, Some(br)) => br.max(1),
                    (None, None) => {
                        return Err(RecoverError::InvalidInput(
                            "offline spend requires --fee-rate or --fee-sats".to_owned(),
                        ));
                    }
                }
            }
            Family::Pins => {
                let backend = backend.ok_or_else(|| {
                    RecoverError::InvalidInput(
                        "offline spend requires --fee-rate or --fee-sats".to_owned(),
                    )
                })?;
                backend.fee_rate(target_blocks)?.max(1)
            }
        }
    };

    let fee = vsize_bound.checked_mul(rate).ok_or_else(|| {
        RecoverError::InvalidInput(format!(
            "fee calculation overflowed ({vsize_bound} vB * {rate} sat/vB)"
        ))
    })?;
    Ok(fee.max(1))
}

fn load_or_create_search_state(
    req: &SpendRequest,
    script_hash: &str,
    funding: &Funding,
    plan: &SpendPlan,
    ledger: &LocalLedger,
) -> Result<(SearchSeed, Option<Checkpoint>)> {
    let funding_txid = funding.outpoint().txid.to_string();
    let funding_vout = funding.outpoint().vout;

    if let Some(saved) = ledger.find_checkpoint(req.network, req.kind, req.index, script_hash) {
        let matches = saved.script_hash == script_hash
            && saved.funding_txid == funding_txid
            && saved.funding_vout == funding_vout
            && saved.destination == req.destination
            && saved.change_address == req.change_address
            && saved.amount_sats == plan.output_sats
            && saved.fee_sats == plan.fee_sats
            && saved.spend_mode == req.mode.id()
            && saved.truc == req.truc;

        if matches {
            let raw_seed = Zeroizing::new(hex::decode(&saved.search_seed_hex).map_err(|e| {
                RecoverError::Ledger(format!("corrupt search_seed_hex in checkpoint: {e}"))
            })?);
            if raw_seed.len() != 32 {
                return Err(RecoverError::Ledger(format!(
                    "corrupt search_seed_hex length {} in checkpoint (expected 32 bytes)",
                    raw_seed.len()
                )));
            }
            let mut seed_arr = Zeroizing::new([0u8; 32]);
            seed_arr.copy_from_slice(&raw_seed);
            let search_seed = SearchSeed::saved(*seed_arr);

            let cp_bytes = hex::decode(&saved.checkpoint_hex).map_err(|e| {
                RecoverError::Ledger(format!("corrupt checkpoint_hex in ledger: {e}"))
            })?;
            let checkpoint = Checkpoint::from_bytes(&cp_bytes)?;
            if checkpoint.mode != req.mode {
                return Err(RecoverError::Ledger(format!(
                    "saved checkpoint binary mode '{}' disagrees with requested spend mode '{}'",
                    checkpoint.mode, req.mode
                )));
            }
            return Ok((search_seed, Some(checkpoint)));
        }
    }

    Ok((SearchSeed::fresh()?, None))
}

fn build_checkpoint_record(
    req: &SpendRequest,
    script_hash: &str,
    funding: &Funding,
    plan: &SpendPlan,
    search_seed: &SearchSeed,
    cp: &Checkpoint,
) -> SearchCheckpointRecord {
    SearchCheckpointRecord {
        network: req.network.label().to_owned(),
        kind: req.kind.id().to_owned(),
        index: req.index,
        script_hash: script_hash.to_owned(),
        funding_txid: funding.outpoint().txid.to_string(),
        funding_vout: funding.outpoint().vout,
        destination: req.destination.clone(),
        change_address: req.change_address.clone(),
        amount_sats: plan.output_sats,
        fee_sats: plan.fee_sats,
        spend_mode: req.mode.id().to_owned(),
        truc: req.truc,
        search_seed_hex: RedactedSecret::new(hex::encode(search_seed.expose())),
        checkpoint_hex: hex::encode(cp.to_bytes()),
        tries: cp.done,
        updated_at_unix: LocalLedger::unix_now(),
    }
}

fn gate_rejected(label: &str, err: &lygos_qsb::QsbError) -> RecoverError {
    RecoverError::SafetyCheck(format!(
        "consensus/policy gate rejected assembled {label} spend: {err}"
    ))
}

fn finalize_search_outcome<T, F>(outcome: Outcome<T>, assemble_and_gate: F) -> Result<SearchOutcome>
where
    F: FnOnce(T) -> Result<Transaction>,
{
    match outcome {
        Outcome::Found(found) => Ok(SearchOutcome::Signed(assemble_and_gate(found)?)),
        Outcome::Cancelled(cp) => Ok(SearchOutcome::Cancelled(cp)),
        Outcome::Exhausted(cp) => Ok(SearchOutcome::Exhausted(cp)),
    }
}

fn truc_parent_tx_with(
    funding: &Funding,
    payments: &[TxOut],
    mode: SpendMode,
    nonce: &[u8; 32],
    lock_time: u32,
) -> Result<Transaction> {
    match mode {
        SpendMode::Fresh | SpendMode::TwoLevel => {
            let (mut tx, _) = truc::build_truc_parent_tx(
                funding,
                payments.to_vec(),
                P2A_DUST_SATS,
                Some(*nonce),
                SIGHASH_ALL,
            )?;
            tx.lock_time = LockTime::from_consensus(lock_time);
            Ok(tx)
        }
        SpendMode::FreshAligned => {
            let (mut tx, _) = truc::build_truc_parent_tx(
                funding,
                payments.to_vec(),
                P2A_DUST_SATS,
                None,
                SIGHASH_ALL,
            )?;
            let pad = aligned_pad(outputs_bytes(&tx.output).len());
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: aligned_nonce_script(pad, nonce),
            });
            tx.lock_time = LockTime::from_consensus(lock_time);
            Ok(tx)
        }
    }
}

fn truc_parent_tx_at(
    funding: &Funding,
    payments: &[TxOut],
    mode: SpendMode,
    width: EpochWidth,
    seed: &SearchSeed,
    k: u64,
) -> Result<Transaction> {
    match mode {
        SpendMode::Fresh => truc_parent_tx_with(funding, payments, mode, &seed.nonce(k), 0),
        SpendMode::FreshAligned => {
            let nonce = lygos_qsb::aes::aligned_nonce(seed.expose(), k);
            truc_parent_tx_with(funding, payments, mode, &nonce, 0)
        }
        SpendMode::TwoLevel => {
            let (epoch, j) = width.split(k);
            let salt = epoch_salt(seed.expose(), epoch);
            let lock_time = j ^ epoch_mask(seed.expose(), epoch);
            truc_parent_tx_with(funding, payments, mode, &salt, lock_time)
        }
    }
}

fn build_truc_tags_h256_job(
    lock: &TagsH256Lock,
    funding: &Funding,
    payments: &[TxOut],
    mode: SpendMode,
    seed: &SearchSeed,
    epoch: u64,
) -> Result<Job> {
    let pub_lock = lock.public();
    let sighash = u32::from(pub_lock.layout.sighash_type);
    let windows = pub_lock
        .layout
        .d
        .iter()
        .map(|d| Window::of(*d))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let rows = Zeroizing::new(signed_table(lock.scalars()));
    let (keys, kid): (Vec<_>, Vec<_>) = rows.iter().copied().unzip();
    let tight_g = u32::try_from(pub_lock.layout.tight_gate()).unwrap_or(u32::MAX);
    let mut order: Vec<u32> = (0..lygos_qsb::tags_h256::H_GATES)
        .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
        .collect();
    order.sort_by_key(|&i| {
        (
            pub_lock
                .layout
                .d
                .get(i as usize)
                .copied()
                .unwrap_or(u8::MAX),
            i != tight_g,
            std::cmp::Reverse(i),
        )
    });

    let build_digests = |tx: &Transaction, back: usize| -> Result<Vec<Template>> {
        let mut digests = Vec::with_capacity(pub_lock.code_offsets.len());
        for &off in &pub_lock.code_offsets {
            let code = pub_lock.script.get(off..).unwrap_or_default();
            let pre = bip143_preimage(tx, 0, code, funding.amount(), sighash)?;
            let slot_at = pre.len().checked_sub(back).ok_or_else(|| {
                RecoverError::SafetyCheck("BIP-143 preimage shorter than slot".to_owned())
            })?;
            digests.push(Template::new(&pre, slot_at)?);
        }
        Ok(digests)
    };

    let body = match mode {
        SpendMode::TwoLevel => {
            let salt = epoch_salt(seed.expose(), epoch);
            let tx = truc_parent_tx_with(funding, payments, mode, &salt, 0)?;
            let first_off = pub_lock.code_offsets.first().copied().unwrap_or(0);
            let pre0 = bip143_preimage(
                &tx,
                0,
                pub_lock.script.get(first_off..).unwrap_or_default(),
                funding.amount(),
                sighash,
            )?;
            let mut value = [0u8; 32];
            let tail = pre0
                .len()
                .checked_sub(32)
                .and_then(|s| pre0.get(s..))
                .ok_or_else(|| {
                    RecoverError::SafetyCheck("BIP-143 preimage shorter than 32 bytes".to_owned())
                })?;
            value.copy_from_slice(tail);
            let digests = build_digests(&tx, 32)?;
            Body::PinsEpoch(PinsEpoch {
                topology: Topology::Star,
                value,
                mask: epoch_mask(seed.expose(), epoch),
                digests,
                order,
            })
        }
        SpendMode::Fresh | SpendMode::FreshAligned => {
            let prf = match mode {
                SpendMode::Fresh => NoncePrf::Sha256,
                SpendMode::FreshAligned => NoncePrf::AesXor,
                SpendMode::TwoLevel => unreachable!(),
            };
            let tx = truc_parent_tx_with(funding, payments, mode, &[0u8; 32], 0)?;
            let outs = outputs_bytes(&tx.output);
            let out_slot = outs.len().checked_sub(32).ok_or_else(|| {
                RecoverError::SafetyCheck("serialized outputs shorter than nonce slot".to_owned())
            })?;
            let outputs = Template::new(&outs, out_slot)?;
            let digests = build_digests(&tx, 40)?;
            Body::PinsNonce(PinsNonce {
                prf,
                topology: Topology::Star,
                seed: *seed.expose(),
                outputs,
                digests,
                order,
            })
        }
    };

    Ok(Job {
        windows,
        keys,
        kid,
        body,
    })
}

fn check_truc_epoch_width(lock: &TagsH256Lock, mode: SpendMode, width: EpochWidth) -> Result<()> {
    if mode != SpendMode::TwoLevel || lock.public().layout.level == "test" {
        return Ok(());
    }
    if lock.public().layout.kind_label == "tags-79-h256-turbo"
        || lock.public().layout.d == lygos_qsb::tags_h256::LIMITS_79_TURBO
    {
        if width != EpochWidth::Bits20 {
            return Err(RecoverError::InvalidInput(format!(
                "tags-79-h256-turbo two-level search requires EpochWidth::Bits20, got {width:?}"
            )));
        }
    } else if !matches!(
        width,
        EpochWidth::Bits28 | EpochWidth::Bits24 | EpochWidth::Bits20
    ) {
        return Err(RecoverError::InvalidInput(format!(
            "{} two-level search requires EpochWidth::Bits28, Bits24, or Bits20; got {width:?}",
            lock.public().layout.kind_label
        )));
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "TRUC v3 + 240-sat P2A search mirrors lygos_qsb::search::tags_h256_on across CPU and GPU engines"
)]
fn search_tags_h256_truc_on(
    engine: &dyn search::Engine,
    lock: &TagsH256Lock,
    kind_id: &str,
    funding: &Funding,
    payments: &[TxOut],
    mode: SpendMode,
    width: EpochWidth,
    seed: &SearchSeed,
    resume: Option<&Checkpoint>,
    control: &Control,
    max_nonces: u64,
) -> Result<SearchOutcome> {
    truc::check_truc_sighash(lock.public().layout.sighash_type)?;
    check_truc_epoch_width(lock, mode, width)?;

    let (nonce_batch, _) = engine.batches();
    if max_nonces == 0 || nonce_batch == 0 {
        return Err(RecoverError::InvalidInput(
            "threads, batches, and round cap must each be at least 1".to_owned(),
        ));
    }

    let mut cur_job = build_truc_tags_h256_job(lock, funding, payments, mode, seed, 0)?;
    let mut cur_start = 0u64;
    let id = cur_job.id();
    let cp_width = (mode == SpendMode::TwoLevel).then_some(width);

    let mut k = 0u64;
    let mut done0 = 0u64;
    if let Some(c) = resume {
        if c.job != id || c.stage.is_some() || c.mode != mode || c.width != cp_width {
            return Err(RecoverError::Ledger(
                "saved checkpoint does not match this TRUC v3 spend".to_owned(),
            ));
        }
        k = c.next_k;
        done0 = c.done;
    }

    let base = control.done();
    loop {
        let make_cp = |next_k: u64| Checkpoint {
            job: id,
            mode,
            width: cp_width,
            next_k,
            stage: None,
            done: done0.saturating_add(control.done().saturating_sub(base)),
        };
        if control.is_cancelled() {
            return Ok(SearchOutcome::Cancelled(make_cp(k)));
        }
        if k >= max_nonces {
            return Ok(SearchOutcome::Exhausted(make_cp(k)));
        }

        let start = match mode {
            SpendMode::TwoLevel => width.start_of(k),
            SpendMode::Fresh | SpendMode::FreshAligned => 0,
        };
        if start != cur_start {
            let epoch = width.split(start).0;
            cur_job = build_truc_tags_h256_job(lock, funding, payments, mode, seed, epoch)?;
            cur_start = start;
        }
        let space = match mode {
            SpendMode::TwoLevel => cur_job.space().min(width.tries()),
            SpendMode::Fresh | SpendMode::FreshAligned => cur_job.space(),
        };
        let job_end = cur_start.saturating_add(space);
        let end = k.saturating_add(nonce_batch).min(max_nonces).min(job_end);

        let local_from = k - cur_start;
        let local_end = end - cur_start;
        let scanned = engine.scan(&cur_job, local_from, local_end, control)?;
        let reached_local = scanned.next.clamp(local_from, local_end);
        let stopped_early =
            reached_local < local_end && (scanned.stopped || reached_local == local_from);
        let reached = reached_local.saturating_add(cur_start);

        let mut indices: Vec<u64> = scanned
            .hits
            .iter()
            .map(|hit| hit.index.saturating_add(cur_start))
            .filter(|index| (k..reached).contains(index))
            .collect();
        indices.sort_unstable();
        indices.dedup();

        for index in indices {
            let tx = truc_parent_tx_at(funding, payments, mode, width, seed, index)?;
            if let Some(sol) = lock.match_tx(&tx, 0, funding.amount())? {
                let signed = truc::assemble_tags_h256_truc_as(lock, &tx, funding, &sol, mode, true)
                    .map_err(|e| gate_rejected(kind_id, &e))?;
                truc::check_truc_package(
                    TrucPolicy::Core28,
                    &signed,
                    funding.amount(),
                    lock.public().layout.sighash_type,
                    None,
                )
                .map_err(|e| gate_rejected(kind_id, &e))?;
                truc::check_truc_package(
                    TrucPolicy::Core29,
                    &signed,
                    funding.amount(),
                    lock.public().layout.sighash_type,
                    None,
                )
                .map_err(|e| gate_rejected(kind_id, &e))?;
                return Ok(SearchOutcome::Signed(signed));
            }
        }

        if stopped_early {
            return Ok(SearchOutcome::Cancelled(make_cp(reached)));
        }
        k = reached;
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "search dispatcher passes lock, funding, outputs, template, seed, checkpoint, and control"
)]
fn execute_search_and_assemble(
    lock: &VaultLock,
    req: &SpendRequest,
    funding: &Funding,
    payments: &[TxOut],
    tpl: &SpendTemplate,
    search_seed: &SearchSeed,
    resume_cp: Option<&Checkpoint>,
    control: &Control,
) -> Result<SearchOutcome> {
    let mut opts = search::Options::default();
    if req.threads > 0 {
        opts.threads = req.threads;
    }
    opts.check()?;
    let engine: Box<dyn search::Engine> = if req.no_gpu {
        Box::new(search::Cpu(opts))
    } else {
        lygos_qsb::gpu::engine(opts)
    };
    let eng = engine.as_ref();
    let cap = opts.max_nonces;
    let mode = req.mode;

    match lock {
        VaultLock::Pins(l) => finalize_search_outcome(
            search::pins_on(eng, l, tpl, search_seed, resume_cp, control, cap)?,
            |found| {
                let tx = l.assemble_as(&found.tx, funding, &found.sol, mode)?;
                gate::verify_pins_as(l.public(), funding, &tx, mode)
                    .map_err(|e| gate_rejected("pins", &e))?;
                Ok(tx)
            },
        ),
        VaultLock::TagsH256(l) if req.truc => search_tags_h256_truc_on(
            eng,
            l,
            req.kind.id(),
            funding,
            payments,
            mode,
            tpl.width(),
            search_seed,
            resume_cp,
            control,
            cap,
        ),
        VaultLock::TagsH256(l) => finalize_search_outcome(
            search::tags_h256_on(eng, l, tpl, search_seed, resume_cp, control, cap)?,
            |found| {
                let tx = l.assemble_as(&found.tx, funding, &found.sol, mode)?;
                gate::verify_tags_h256_as(l.public(), funding, &tx, mode)
                    .map_err(|e| gate_rejected(req.kind.id(), &e))?;
                Ok(tx)
            },
        ),
        VaultLock::Legacy(l) => finalize_search_outcome(
            search::legacy_on(eng, l, tpl, search_seed, resume_cp, control, cap)?,
            |found| {
                let tx = l.assemble(&found.tx, funding, &found.choice)?;
                gate::verify_legacy(l.public(), funding, &tx)
                    .map_err(|e| gate_rejected("legacy", &e))?;
                Ok(tx)
            },
        ),
        VaultLock::LegacyH256(l) => finalize_search_outcome(
            search::legacy_h256_on(eng, l, tpl, search_seed, resume_cp, control, cap)?,
            |found| {
                let tx = l.assemble(&found.tx, funding, &found.choice)?;
                gate::verify_legacy_h256(l.public(), funding, &tx)
                    .map_err(|e| gate_rejected("legacy-124-h256", &e))?;
                Ok(tx)
            },
        ),
    }
}

fn broadcast_signed_tx(
    req: &SpendRequest,
    script_hash: &str,
    signed_tx: &Transaction,
    txid: Txid,
    backend: Option<&dyn ChainBackend>,
    relay: Option<&SlipstreamRelay>,
    ledger: &mut LocalLedger,
) -> Result<(bool, Option<String>)> {
    if req.dry_run {
        return Ok((false, None));
    }

    let (broadcast_txid, via) = match req.kind.family() {
        Family::Pins => {
            let backend = backend.ok_or_else(|| {
                RecoverError::InvalidInput(
                    "broadcasting a SegWit spend requires a chain backend".to_owned(),
                )
            })?;
            let submitted = backend.broadcast_standard(signed_tx)?;
            (submitted, backend.name().to_owned())
        }
        Family::Legacy => {
            let relay = relay.ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "broadcasting a {} spend requires a Slipstream relay",
                    req.kind.id()
                ))
            })?;
            let submitted = relay.submit_tx(signed_tx)?;
            (submitted, format!("slipstream ({})", relay.origin()))
        }
    };

    if broadcast_txid != txid {
        return Err(RecoverError::SafetyCheck(format!(
            "broadcast transport returned txid {broadcast_txid}, expected {txid}"
        )));
    }

    ledger.mark_broadcast(
        req.network,
        req.kind,
        req.index,
        script_hash,
        &broadcast_txid.to_string(),
    )?;
    Ok((true, Some(via)))
}

fn verify_signed_tx_with_lock(
    lock: &VaultLock,
    network: Network,
    kind: LockKind,
    index: u32,
    funding_tx: &Transaction,
    funding_vout: u32,
    spend_tx: &Transaction,
) -> Result<VerifiedTxReport> {
    // Run Lean byte-certificate verification before verifying any spend.
    let _ = lock_public_fields(lock, network)?;
    let funding = Funding::from_tx(funding_tx, funding_vout)?;
    let mode = SpendMode::of_tx(spend_tx, kind.family());

    let mut is_truc = false;
    match lock {
        VaultLock::Pins(pins_lock) => {
            gate::verify_pins_as(pins_lock.public(), &funding, spend_tx, mode).map_err(|e| {
                RecoverError::SafetyCheck(format!("pins spend gate verification failed: {e}"))
            })?;
        }
        VaultLock::TagsH256(h256_lock) => {
            if spend_tx.version == TRUC_VERSION {
                truc::verify_tags_h256_truc_as(h256_lock.public(), &funding, spend_tx, mode, true)
                    .map_err(|e| {
                        RecoverError::SafetyCheck(format!(
                            "{} TRUC v3 spend gate verification failed: {e}",
                            kind.id()
                        ))
                    })?;
                truc::check_truc_package(
                    TrucPolicy::Core28,
                    spend_tx,
                    funding.amount(),
                    h256_lock.public().layout.sighash_type,
                    None,
                )
                .map_err(|e| {
                    RecoverError::SafetyCheck(format!(
                        "{} TRUC v3 Core 28 policy check failed: {e}",
                        kind.id()
                    ))
                })?;
                truc::check_truc_package(
                    TrucPolicy::Core29,
                    spend_tx,
                    funding.amount(),
                    h256_lock.public().layout.sighash_type,
                    None,
                )
                .map_err(|e| {
                    RecoverError::SafetyCheck(format!(
                        "{} TRUC v3 Core 29 policy check failed: {e}",
                        kind.id()
                    ))
                })?;
                is_truc = true;
            } else {
                gate::verify_tags_h256_as(h256_lock.public(), &funding, spend_tx, mode).map_err(
                    |e| {
                        RecoverError::SafetyCheck(format!(
                            "{} spend gate verification failed: {e}",
                            kind.id()
                        ))
                    },
                )?;
            }
        }
        VaultLock::Legacy(legacy_lock) => {
            gate::verify_legacy(legacy_lock.public(), &funding, spend_tx).map_err(|e| {
                RecoverError::SafetyCheck(format!("legacy spend gate verification failed: {e}"))
            })?;
        }
        VaultLock::LegacyH256(legacy_lock) => {
            gate::verify_legacy_h256(legacy_lock.public(), &funding, spend_tx).map_err(|e| {
                RecoverError::SafetyCheck(format!(
                    "legacy-124-h256 spend gate verification failed: {e}"
                ))
            })?;
        }
    }

    let total_out = spend_tx
        .output
        .iter()
        .try_fold(0u64, |acc, out| acc.checked_add(out.value.to_sat()))
        .ok_or_else(|| RecoverError::SafetyCheck("spend outputs overflow".to_owned()))?;
    let fee_sats = funding.amount().checked_sub(total_out).ok_or_else(|| {
        RecoverError::SafetyCheck("spend outputs exceed funding amount".to_owned())
    })?;
    let vsize = u64::try_from(spend_tx.vsize()).unwrap_or(u64::MAX);

    Ok(VerifiedTxReport {
        network,
        kind,
        index,
        txid: spend_tx.compute_txid(),
        vsize,
        fee_sats,
        spend_mode: mode.id().to_owned(),
        truc: is_truc,
        verified: true,
    })
}
