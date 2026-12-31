//! Watch-only export bundles, offline UTXO exchange payloads, and verified signed spend
//! bundles for air-gapped recovery.
//!
//! Nothing in this module ever serializes secret keys, seeds, scalars, or openings.

#![allow(
    clippy::module_name_repetitions,
    reason = "public watch-only API names intentionally carry the watch domain prefix"
)]

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Address, OutPoint, Script, Transaction};
use lygos_qsb::kind::{Family, LockKind, PinRule, VaultLock};
use lygos_qsb::spend::Funding;
use lygos_qsb::{proven, Network};
use serde::{Deserialize, Serialize};

use crate::error::{RecoverError, Result};

/// Schema version for [`WatchBundle`].
pub const WATCH_BUNDLE_VERSION: u32 = 1;

/// Schema version for [`OfflineUtxoBundle`].
pub const OFFLINE_UTXO_BUNDLE_VERSION: u32 = 1;

/// Schema version for [`SignedSpendFile`].
pub const SIGNED_SPEND_VERSION: u32 = 1;

/// Maximum permitted size (32 MiB) for air-gap JSON exchange files (`watch.json`, `utxos.json`, `signed.json`).
pub const MAX_EXCHANGE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Computes the 64-character lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256::Hash::hash(bytes).to_byte_array())
}

fn read_bounded_string(path: &Path, max_bytes: u64) -> Result<String> {
    let file = fs::File::open(path)?;
    if let Ok(meta) = file.metadata() {
        if meta.is_file() && meta.len() > max_bytes {
            return Err(RecoverError::InvalidInput(format!(
                "file '{}' exceeds maximum allowed size of {max_bytes} bytes ({} bytes)",
                path.display(),
                meta.len()
            )));
        }
    }

    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(RecoverError::InvalidInput(format!(
            "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        RecoverError::InvalidInput(format!("file '{}' is not valid UTF-8: {e}", path.display()))
    })
}

fn sync_parent_dir(path: &Path) {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// Writes `bytes` atomically to `path` via a unique sibling temporary file, `sync_all()`,
/// and rename, returning the 64-character lowercase SHA-256 hex digest of `bytes`.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_path_for(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let write_result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result?;
    sync_parent_dir(path);
    Ok(sha256_hex(bytes))
}

/// Validates a raw transaction hex string and writes `"{raw_tx_hex}\n"` atomically via
/// temp file + `sync_all()` + rename, returning the 64-character lowercase SHA-256 hex
/// digest of the written file bytes.
pub fn write_raw_tx_hex_atomic(path: &Path, raw_tx_hex: &str) -> Result<String> {
    let trimmed = raw_tx_hex.trim();
    if trimmed.is_empty() {
        return Err(RecoverError::InvalidInput(
            "raw transaction hex must not be empty".to_owned(),
        ));
    }
    hex::decode(trimmed)
        .map_err(|e| RecoverError::InvalidInput(format!("invalid raw transaction hex: {e}")))?;
    let payload = format!("{trimmed}\n");
    write_bytes_atomic(path, payload.as_bytes())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<String> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes)
}

fn temp_path_for(target: &Path) -> PathBuf {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pqsb-file");
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map_or_default(|d| d.as_nanos());
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}.{nanos}");
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Suggested fee rates (in sat/vB) captured on an online machine for air-gapped signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSnapshot {
    pub fast_1b: u64,
    pub medium_3b: u64,
    pub economy_6b: u64,
}

/// One public vault entry in a watch-only export bundle (contains zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchVaultEntry {
    pub kind: String,
    pub index: u32,
    pub address: Option<String>,
    pub script_pubkey_hex: String,
    pub script_hash: String,
}

/// Public-only vault bundle exported on an air-gapped machine and scanned on an online machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchBundle {
    pub version: u32,
    pub network: String,
    pub entries: Vec<WatchVaultEntry>,
}

impl WatchBundle {
    /// Reads a watch-only bundle JSON file from disk.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = read_bounded_string(path, MAX_EXCHANGE_FILE_BYTES)?;
        let bundle: Self = serde_json::from_str(&raw)?;
        if bundle.version != WATCH_BUNDLE_VERSION {
            return Err(RecoverError::InvalidInput(format!(
                "unsupported watch bundle version {} (expected {WATCH_BUNDLE_VERSION})",
                bundle.version
            )));
        }
        Ok(bundle)
    }

    /// Writes this watch-only bundle atomically as formatted JSON to disk.
    pub fn write_to(&self, path: &Path) -> Result<()> {
        let _sha256 = self.write_to_atomic(path)?;
        Ok(())
    }

    /// Writes this watch-only bundle atomically as formatted JSON to disk and returns the
    /// 64-character lowercase SHA-256 hex digest of the written file bytes.
    pub fn write_to_atomic(&self, path: &Path) -> Result<String> {
        write_json_atomic(path, self)
    }
}

/// Public funding UTXO payload carried from an online machine to an air-gapped signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineUtxoFile {
    pub network: String,
    pub kind: String,
    pub index: u32,
    pub funding_tx_hex: String,
    pub funding_vout: u32,
    pub spent_txo_count: u64,
    #[serde(default)]
    pub history_known: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fee_rates: Option<FeeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at_unix: Option<u64>,
}

impl OfflineUtxoFile {
    /// Reads an offline UTXO JSON file from disk.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = read_bounded_string(path, MAX_EXCHANGE_FILE_BYTES)?;
        let file: Self = serde_json::from_str(&raw)?;
        Ok(file)
    }

    /// Writes this offline UTXO file atomically as formatted JSON to disk.
    pub fn write_to(&self, path: &Path) -> Result<()> {
        let _sha256 = self.write_to_atomic(path)?;
        Ok(())
    }

    /// Writes this offline UTXO file atomically as formatted JSON to disk and returns the
    /// 64-character lowercase SHA-256 hex digest of the written file bytes.
    pub fn write_to_atomic(&self, path: &Path) -> Result<String> {
        write_json_atomic(path, self)
    }
}

/// Batch of public funding UTXO payloads carried from an online machine to an air-gapped signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineUtxoBundle {
    pub version: u32,
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fee_rates: Option<FeeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at_unix: Option<u64>,
    pub utxos: Vec<OfflineUtxoFile>,
}

impl OfflineUtxoBundle {
    /// Writes this offline UTXO bundle atomically as formatted JSON to disk and returns the
    /// 64-character lowercase SHA-256 hex digest of the written file bytes.
    pub fn write_to_atomic(&self, path: &Path) -> Result<String> {
        write_json_atomic(path, self)
    }

    /// Reads either an [`OfflineUtxoBundle`] or a single legacy [`OfflineUtxoFile`] JSON file
    /// from disk, returning a validated [`OfflineUtxoBundle`].
    ///
    /// Validates `version == OFFLINE_UTXO_BUNDLE_VERSION`, a known network label, a non-empty
    /// `utxos` list, consistent `network` across every entry, valid lock kind ids, unique
    /// `(kind, index)` slots, valid funding transactions (`Funding::from_tx`), and propagates
    /// bundle-level `suggested_fee_rates` and `exported_at_unix` down to entries that omit them.
    pub fn read_any(path: &Path) -> Result<Self> {
        let raw = read_bounded_string(path, MAX_EXCHANGE_FILE_BYTES)?;
        let value: serde_json::Value = serde_json::from_str(&raw)?;
        let is_bundle = value
            .as_object()
            .is_some_and(|obj| obj.contains_key("utxos") || obj.contains_key("version"));

        if is_bundle {
            let mut bundle: Self = serde_json::from_value(value)?;
            if bundle.version != OFFLINE_UTXO_BUNDLE_VERSION {
                return Err(RecoverError::InvalidInput(format!(
                    "unsupported offline UTXO bundle version {} (expected {OFFLINE_UTXO_BUNDLE_VERSION})",
                    bundle.version
                )));
            }
            let _ = Network::from_label(&bundle.network)?;
            if bundle.utxos.is_empty() {
                return Err(RecoverError::InvalidInput(
                    "offline UTXO bundle contains no UTXOs".to_owned(),
                ));
            }
            let mut seen_slots: HashSet<(LockKind, u32)> =
                HashSet::with_capacity(bundle.utxos.len());
            for entry in &mut bundle.utxos {
                if entry.network != bundle.network {
                    return Err(RecoverError::NetworkMismatch(format!(
                        "offline UTXO bundle entry {}/{} declares network '{}', expected '{}'",
                        entry.kind, entry.index, entry.network, bundle.network
                    )));
                }
                let kind = validate_offline_utxo_entry(entry)?;
                if !seen_slots.insert((kind, entry.index)) {
                    return Err(RecoverError::SafetyCheck(format!(
                        "offline UTXO bundle contains duplicate entry for {}/{}; PQSB vaults are strictly one-time",
                        entry.kind, entry.index
                    )));
                }
                if entry.suggested_fee_rates.is_none() {
                    entry.suggested_fee_rates = bundle.suggested_fee_rates;
                }
                if entry.exported_at_unix.is_none() {
                    entry.exported_at_unix = bundle.exported_at_unix;
                }
            }
            Ok(bundle)
        } else {
            let single: OfflineUtxoFile = serde_json::from_value(value)?;
            let _ = Network::from_label(&single.network)?;
            let _ = validate_offline_utxo_entry(&single)?;
            Ok(Self {
                version: OFFLINE_UTXO_BUNDLE_VERSION,
                network: single.network.clone(),
                suggested_fee_rates: single.suggested_fee_rates,
                exported_at_unix: single.exported_at_unix,
                utxos: vec![single],
            })
        }
    }
}

fn validate_offline_utxo_entry(entry: &OfflineUtxoFile) -> Result<LockKind> {
    let kind = LockKind::from_id(&entry.kind)?;
    let raw_tx = hex::decode(&entry.funding_tx_hex).map_err(|e| {
        RecoverError::InvalidInput(format!(
            "offline UTXO entry {}/{} has invalid funding_tx_hex: {e}",
            entry.kind, entry.index
        ))
    })?;
    let tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).map_err(|e| {
        RecoverError::InvalidInput(format!(
            "offline UTXO entry {}/{} failed Bitcoin consensus deserialization: {e}",
            entry.kind, entry.index
        ))
    })?;
    let _ = Funding::from_tx(&tx, entry.funding_vout)?;
    Ok(kind)
}

/// One integrity-checked signed spend transaction carried from an air-gapped signer back to
/// an online broadcaster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSpendEntry {
    pub network: String,
    pub kind: String,
    pub index: u32,
    pub script_hash: String,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub txid: String,
    pub vsize: u64,
    pub fee_sats: u64,
    pub spend_mode: String,
    pub raw_tx_hex: String,
    pub raw_tx_sha256: String,
}

/// Verified batch of signed spend transactions produced on an air-gapped machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSpendFile {
    pub version: u32,
    pub network: String,
    pub spends: Vec<SignedSpendEntry>,
}

impl SignedSpendFile {
    /// Decodes `raw_tx_hex` and computes the 64-character lowercase SHA-256 hex digest of the
    /// raw consensus transaction bytes (not the ASCII hex string).
    pub fn raw_tx_sha256_hex(raw_tx_hex: &str) -> Result<String> {
        let raw_bytes = hex::decode(raw_tx_hex)
            .map_err(|e| RecoverError::InvalidInput(format!("invalid raw_tx_hex: {e}")))?;
        if raw_bytes.is_empty() {
            return Err(RecoverError::InvalidInput(
                "raw_tx_hex must not be empty".to_owned(),
            ));
        }
        Ok(sha256_hex(&raw_bytes))
    }

    /// Writes this signed spend bundle atomically as formatted JSON to disk and returns the
    /// 64-character lowercase SHA-256 hex digest of the written file bytes.
    pub fn write_to_atomic(&self, path: &Path) -> Result<String> {
        write_json_atomic(path, self)
    }

    /// Reads a [`SignedSpendFile`] JSON from disk and verifies version, network, lock kinds,
    /// raw transaction SHA-256 digests, consensus deserialization, funding outpoint/vsize/fee
    /// metadata, family witness/scriptSig shape, txids, and one-time uniqueness across txids,
    /// vaults, and funding outpoints, failing closed on any corruption or tampering.
    pub fn read_and_verify(path: &Path) -> Result<Self> {
        let raw = read_bounded_string(path, MAX_EXCHANGE_FILE_BYTES)?;
        let file: Self = serde_json::from_str(&raw)?;
        if file.version != SIGNED_SPEND_VERSION {
            return Err(RecoverError::InvalidInput(format!(
                "unsupported signed spend file version {} (expected {SIGNED_SPEND_VERSION})",
                file.version
            )));
        }
        let _ = Network::from_label(&file.network)?;
        if file.spends.is_empty() {
            return Err(RecoverError::InvalidInput(
                "signed spend file contains no spends".to_owned(),
            ));
        }

        let mut seen_txids: HashSet<String> = HashSet::with_capacity(file.spends.len());
        let mut seen_vaults: HashSet<(LockKind, u32, String)> =
            HashSet::with_capacity(file.spends.len());
        let mut seen_outpoints: HashSet<OutPoint> = HashSet::with_capacity(file.spends.len());

        for (idx, entry) in file.spends.iter().enumerate() {
            let (kind, computed_txid, norm_script_hash, prev_out) =
                verify_signed_spend_entry(idx, &file.network, entry)?;

            if !seen_txids.insert(computed_txid) {
                return Err(RecoverError::SafetyCheck(format!(
                    "signed spend entry #{idx} duplicates txid {}",
                    entry.txid
                )));
            }
            if !seen_vaults.insert((kind, entry.index, norm_script_hash)) {
                return Err(RecoverError::SafetyCheck(format!(
                    "signed spend entry #{idx} duplicates one-time vault {}/{} ({})",
                    entry.kind, entry.index, entry.script_hash
                )));
            }
            if !seen_outpoints.insert(prev_out) {
                return Err(RecoverError::SafetyCheck(format!(
                    "signed spend entry #{idx} duplicates funding outpoint {prev_out}"
                )));
            }
        }

        Ok(file)
    }
}

fn is_64_hex_chars(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_signed_tx_shape(
    idx: usize,
    kind: LockKind,
    entry: &SignedSpendEntry,
    tx: &Transaction,
) -> Result<OutPoint> {
    if tx.input.len() != 1 {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} must have exactly 1 input (got {})",
            tx.input.len()
        )));
    }
    let input = tx.input.first().ok_or_else(|| {
        RecoverError::SafetyCheck(format!("signed spend entry #{idx} missing input 0"))
    })?;
    let prev_out = input.previous_output;
    if prev_out.txid.to_string() != entry.funding_txid || prev_out.vout != entry.funding_vout {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} funding outpoint mismatch (declared {}:{}, tx spends {prev_out})",
            entry.funding_txid, entry.funding_vout
        )));
    }

    if u64::try_from(tx.vsize()).ok() != Some(entry.vsize) {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} vsize mismatch (declared {}, computed {})",
            entry.vsize,
            tx.vsize()
        )));
    }

    match kind.family() {
        Family::Pins => {
            if input.witness.is_empty() {
                return Err(RecoverError::SafetyCheck(format!(
                    "signed spend entry #{idx} ({}) must have a non-empty SegWit witness",
                    entry.kind
                )));
            }
        }
        Family::Legacy => {
            if input.script_sig.is_empty() || !input.witness.is_empty() {
                return Err(RecoverError::SafetyCheck(format!(
                    "signed spend entry #{idx} ({}) must have a non-empty scriptSig and empty witness",
                    entry.kind
                )));
            }
        }
    }

    Ok(prev_out)
}

fn verify_signed_spend_entry(
    idx: usize,
    expected_network: &str,
    entry: &SignedSpendEntry,
) -> Result<(LockKind, String, String, OutPoint)> {
    if entry.network != expected_network {
        return Err(RecoverError::NetworkMismatch(format!(
            "signed spend entry #{idx} ({}/{}) declares network '{}', expected '{expected_network}'",
            entry.kind, entry.index, entry.network
        )));
    }
    let kind = LockKind::from_id(&entry.kind)?;

    if !is_64_hex_chars(&entry.script_hash) {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} has malformed script_hash (expected 64 hex chars)"
        )));
    }
    if !is_64_hex_chars(&entry.raw_tx_sha256) {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} has malformed raw_tx_sha256 (expected 64 hex chars)"
        )));
    }
    if entry.fee_sats == 0 {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} has invalid fee_sats == 0"
        )));
    }

    let raw_bytes = hex::decode(&entry.raw_tx_hex).map_err(|e| {
        RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} has invalid raw_tx_hex: {e}"
        ))
    })?;
    if raw_bytes.is_empty() {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} has empty raw_tx_hex"
        )));
    }

    let computed_sha256 = sha256_hex(&raw_bytes);
    if !computed_sha256.eq_ignore_ascii_case(&entry.raw_tx_sha256) {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} raw_tx_sha256 mismatch (declared {}, computed {computed_sha256}): transaction data may be corrupted or tampered",
            entry.raw_tx_sha256
        )));
    }

    let tx: Transaction = bitcoin::consensus::deserialize(&raw_bytes).map_err(|e| {
        RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} raw_tx_hex failed Bitcoin consensus deserialization: {e}"
        ))
    })?;
    let computed_txid = tx.compute_txid().to_string();
    if computed_txid != entry.txid {
        return Err(RecoverError::SafetyCheck(format!(
            "signed spend entry #{idx} txid mismatch (declared {}, computed {computed_txid})",
            entry.txid
        )));
    }

    let prev_out = verify_signed_tx_shape(idx, kind, entry, &tx)?;

    Ok((
        kind,
        computed_txid,
        entry.script_hash.to_ascii_lowercase(),
        prev_out,
    ))
}

/// Independently verifies a derived lock against the Lean-proven script bytes when available.
///
/// For all Lean-certified SegWit lock kinds (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`,
/// `tags-87`, `tags-80`, and `pins-80`), this rebuilds the witnessScript via [`lygos_qsb::proven`],
/// enforces zero-RIPEMD on `tags-*-h256`, checks exact byte-for-byte equality with the lock's
/// `script`, checks [`lygos_qsb::proven::p2wsh`] equality with `script_pubkey()`, and cross-checks
/// `proven_script_pubkey()`. Any mismatch fails closed with [`RecoverError::SafetyCheck`].
///
/// Returns `Ok(true)` if Lean-proven byte verification succeeded, or `Ok(false)` for kinds
/// without a Lean script certificate (`legacy-124`, `mpins-80-dev`).
pub fn verify_lean_cert(lock: &VaultLock) -> Result<bool> {
    match lock {
        VaultLock::Legacy(_) => Ok(false),
        VaultLock::Pins(pins_lock) => {
            let public = pins_lock.public();
            match public.layout.rule {
                PinRule::Tags | PinRule::First => {
                    let rebuilt = proven::script(&public.layout, &public.coms, &public.pubkey)
                        .map_err(|e| {
                            RecoverError::SafetyCheck(format!(
                                "Lean proven script rebuild failed: {e}"
                            ))
                        })?;
                    verify_rebuilt_p2wsh(&rebuilt, &public.script, &public.script_pubkey(), || {
                        pins_lock.proven_script_pubkey()
                    })
                }
                PinRule::Multi => Ok(false),
            }
        }
        VaultLock::TagsV2(v2_lock) => {
            let public = v2_lock.public();
            let rebuilt = proven::tags_v2_script(
                &public.shared_coms,
                &public.bank0_coms,
                &public.bank1_coms,
                &public.pubkey,
                &public.layout.d,
                public.layout.pad_bytes,
                &public.pad_seed,
            )
            .map_err(|e| {
                RecoverError::SafetyCheck(format!(
                    "tags-80-v2 Lean proven script rebuild failed: {e}"
                ))
            })?;
            verify_rebuilt_p2wsh(&rebuilt, &public.script, &public.script_pubkey(), || {
                v2_lock.proven_script_pubkey()
            })
        }
        VaultLock::Tags87(t87_lock) => {
            let public = t87_lock.public();
            let rebuilt = proven::tags_87_script(
                &public.coms,
                &public.pubkey,
                &public.layout.d,
                public.layout.pad_bytes,
                &public.pad_seed,
            )
            .map_err(|e| {
                RecoverError::SafetyCheck(format!("tags-87 Lean proven script rebuild failed: {e}"))
            })?;
            verify_rebuilt_p2wsh(&rebuilt, &public.script, &public.script_pubkey(), || {
                t87_lock.proven_script_pubkey()
            })
        }
        VaultLock::TagsH256(h256_lock) => {
            let public = h256_lock.public();
            lygos_qsb::tags_h256::assert_zero_ripemd(&public.script).map_err(|e| {
                RecoverError::SafetyCheck(format!("tags-h256 zero-RIPEMD check failed: {e}"))
            })?;
            let rebuilt = proven::tags_h256_script(
                &public.coms,
                &public.pubkey,
                &public.layout.d,
                public.layout.pad_bytes,
                &public.pad_seed,
            )
            .map_err(|e| {
                RecoverError::SafetyCheck(format!(
                    "tags-h256 Lean proven script rebuild failed: {e}"
                ))
            })?;
            lygos_qsb::tags_h256::assert_zero_ripemd(&rebuilt).map_err(|e| {
                RecoverError::SafetyCheck(format!(
                    "tags-h256 rebuilt script zero-RIPEMD check failed: {e}"
                ))
            })?;
            verify_rebuilt_p2wsh(&rebuilt, &public.script, &public.script_pubkey(), || {
                h256_lock.proven_script_pubkey()
            })
        }
    }
}

fn verify_rebuilt_p2wsh<F>(
    rebuilt: &[u8],
    derived_script: &[u8],
    derived_spk: &[u8],
    secret_proven_spk: F,
) -> Result<bool>
where
    F: FnOnce() -> std::result::Result<[u8; 34], lygos_qsb::QsbError>,
{
    if rebuilt != derived_script {
        return Err(RecoverError::SafetyCheck(
            "derived witnessScript does not match Lean-proven script bytes".to_owned(),
        ));
    }
    let proven_spk = proven::p2wsh(rebuilt);
    if proven_spk.as_slice() != derived_spk {
        return Err(RecoverError::SafetyCheck(
            "derived P2WSH scriptPubKey does not match Lean-proven scriptPubKey".to_owned(),
        ));
    }
    let secret_spk = secret_proven_spk().map_err(|e| {
        RecoverError::SafetyCheck(format!(
            "lock secret proven_script_pubkey check failed: {e}"
        ))
    })?;
    if secret_spk != proven_spk {
        return Err(RecoverError::SafetyCheck(
            "lock secrets proven_script_pubkey diverges from public proven_script_pubkey"
                .to_owned(),
        ));
    }
    Ok(true)
}

/// Public fields extracted from a derived [`VaultLock`] after verifying any Lean certificate.
pub type LockPublicFields = (Option<String>, Vec<u8>, String, usize, bool);

/// Extracts public-only fields of a derived vault after running [`verify_lean_cert`].
///
/// Returns `(address, script_pubkey_bytes, script_hash, script_bytes_len, lean_cert_verified)`.
pub fn lock_public_fields(lock: &VaultLock, network: Network) -> Result<LockPublicFields> {
    let lean_cert_verified = verify_lean_cert(lock)?;
    let script_pubkey_bytes = lock.script_pubkey();
    let script_hash = lock.script_hash();

    let (is_segwit, script_bytes_len) = match lock {
        VaultLock::Legacy(l) => (false, l.public().script.len()),
        VaultLock::Pins(l) => (true, l.public().script.len()),
        VaultLock::TagsV2(l) => (true, l.public().script.len()),
        VaultLock::Tags87(l) => (true, l.public().script.len()),
        VaultLock::TagsH256(l) => (true, l.public().script.len()),
    };
    let address = if is_segwit {
        let script = Script::from_bytes(&script_pubkey_bytes);
        let addr = Address::from_script(script, network.address_network()).map_err(|e| {
            RecoverError::SafetyCheck(format!(
                "failed to encode SegWit P2WSH address for {}: {e}",
                network.label()
            ))
        })?;
        Some(addr.to_string())
    } else {
        None
    };

    Ok((
        address,
        script_pubkey_bytes,
        script_hash,
        script_bytes_len,
        lean_cert_verified,
    ))
}

/// Derives public-only watch entries for each `(kind, index)` pair and runs Lean byte checks.
pub fn build_watch_bundle(
    slip21_key: &[u8; 32],
    network: Network,
    kinds: &[LockKind],
    start_index: u32,
    count_per_kind: u32,
) -> Result<WatchBundle> {
    let mut entries = Vec::with_capacity(
        kinds
            .len()
            .saturating_mul(usize::try_from(count_per_kind).unwrap_or_default()),
    );

    for &kind in kinds {
        for offset in 0..count_per_kind {
            let index = start_index
                .checked_add(offset)
                .ok_or_else(|| RecoverError::InvalidInput("vault index overflow".to_owned()))?;
            let lock = VaultLock::derive(slip21_key, network, kind, index)?;
            let (address, script_pubkey_bytes, script_hash, _, _) =
                lock_public_fields(&lock, network)?;
            entries.push(WatchVaultEntry {
                kind: kind.id().to_owned(),
                index,
                address,
                script_pubkey_hex: hex::encode(script_pubkey_bytes),
                script_hash,
            });
        }
    }

    Ok(WatchBundle {
        version: WATCH_BUNDLE_VERSION,
        network: network.label().to_owned(),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};

    fn unique_test_dir(tag: &str) -> PathBuf {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or_default(|d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "pqsb-recover-watch-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ))
    }

    fn sample_tx(lock_time_val: u32) -> (Transaction, String) {
        let mut prev_bytes = [0u8; 32];
        prev_bytes[..4].copy_from_slice(&lock_time_val.to_le_bytes());
        prev_bytes[4] = 0x5a;
        let mut witness = Witness::new();
        witness.push([0x42u8; 32]);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(lock_time_val),
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(prev_bytes),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(75_000),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };
        let raw_hex = hex::encode(bitcoin::consensus::serialize(&tx));
        (tx, raw_hex)
    }

    fn sample_legacy_tx(lock_time_val: u32) -> (Transaction, String) {
        let mut prev_bytes = [0u8; 32];
        prev_bytes[..4].copy_from_slice(&lock_time_val.to_le_bytes());
        prev_bytes[4] = 0xa5;
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(lock_time_val),
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(prev_bytes),
                    vout: 0,
                },
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x51]),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let raw_hex = hex::encode(bitcoin::consensus::serialize(&tx));
        (tx, raw_hex)
    }

    fn sample_offline_utxo(network: &str, index: u32) -> OfflineUtxoFile {
        let (_, tx_hex) = sample_tx(index);
        OfflineUtxoFile {
            network: network.to_owned(),
            kind: "tags-80".to_owned(),
            index,
            funding_tx_hex: tx_hex,
            funding_vout: 0,
            spent_txo_count: 0,
            history_known: true,
            suggested_fee_rates: None,
            exported_at_unix: None,
        }
    }

    fn sample_signed_entry(network: &str, index: u32) -> Result<SignedSpendEntry> {
        let (tx, raw_tx_hex) = sample_tx(index);
        let prev = tx.input[0].previous_output;
        let raw_tx_sha256 = SignedSpendFile::raw_tx_sha256_hex(&raw_tx_hex)?;
        Ok(SignedSpendEntry {
            network: network.to_owned(),
            kind: "tags-80".to_owned(),
            index,
            script_hash: format!("{index:064x}"),
            funding_txid: prev.txid.to_string(),
            funding_vout: prev.vout,
            txid: tx.compute_txid().to_string(),
            vsize: tx.vsize() as u64,
            fee_sats: 1_000,
            spend_mode: "fresh".to_owned(),
            raw_tx_hex,
            raw_tx_sha256,
        })
    }

    #[test]
    fn offline_utxo_bundle_read_any_accepts_legacy_single_and_batch() -> Result<()> {
        let dir = unique_test_dir("utxo-bundle");
        fs::create_dir_all(&dir)?;

        // 1. Legacy single OfflineUtxoFile JSON without optional fee/timestamp fields,
        //    carrying a valid minimal Bitcoin transaction with 1 input and 2 outputs.
        let legacy_path = dir.join("legacy-single.json");
        let (_, valid_two_out_hex) = sample_tx(3);
        let legacy_json = serde_json::json!({
            "network": "regtest",
            "kind": "tags-80",
            "index": 3,
            "funding_tx_hex": valid_two_out_hex,
            "funding_vout": 1,
            "spent_txo_count": 0,
            "history_known": true
        });
        fs::write(&legacy_path, serde_json::to_string_pretty(&legacy_json)?)?;

        let parsed_single = OfflineUtxoBundle::read_any(&legacy_path)?;
        assert_eq!(parsed_single.version, OFFLINE_UTXO_BUNDLE_VERSION);
        assert_eq!(parsed_single.network, "regtest");
        assert_eq!(parsed_single.suggested_fee_rates, None);
        assert_eq!(parsed_single.exported_at_unix, None);
        assert_eq!(parsed_single.utxos.len(), 1);
        let first = parsed_single
            .utxos
            .first()
            .ok_or_else(|| RecoverError::InvalidInput("missing first utxo".to_owned()))?;
        assert_eq!(first.index, 3);
        assert_eq!(first.funding_vout, 1);
        assert!(first.history_known);

        // 2. Batch OfflineUtxoBundle with fee snapshot propagation to entries.
        let fees = FeeSnapshot {
            fast_1b: 25,
            medium_3b: 12,
            economy_6b: 5,
        };
        let bundle = OfflineUtxoBundle {
            version: OFFLINE_UTXO_BUNDLE_VERSION,
            network: "testnet4".to_owned(),
            suggested_fee_rates: Some(fees),
            exported_at_unix: Some(1_750_000_000),
            utxos: vec![
                sample_offline_utxo("testnet4", 0),
                sample_offline_utxo("testnet4", 1),
            ],
        };
        let batch_path = dir.join("batch.json");
        let digest = bundle.write_to_atomic(&batch_path)?;
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, sha256_hex(&fs::read(&batch_path)?));

        let parsed_batch = OfflineUtxoBundle::read_any(&batch_path)?;
        assert_eq!(parsed_batch.utxos.len(), 2);
        for entry in &parsed_batch.utxos {
            assert_eq!(entry.suggested_fee_rates, Some(fees));
            assert_eq!(entry.exported_at_unix, Some(1_750_000_000));
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn offline_utxo_bundle_read_any_rejects_duplicates_and_invalid_funding_tx() -> Result<()> {
        let dir = unique_test_dir("utxo-dup-tx");
        fs::create_dir_all(&dir)?;

        // Duplicate (kind, index) in batch bundle fails closed.
        let dup_path = dir.join("dup.json");
        let mut second_dup = sample_offline_utxo("regtest", 7);
        second_dup.funding_vout = 1;
        let dup_bundle = OfflineUtxoBundle {
            version: OFFLINE_UTXO_BUNDLE_VERSION,
            network: "regtest".to_owned(),
            suggested_fee_rates: None,
            exported_at_unix: None,
            utxos: vec![sample_offline_utxo("regtest", 7), second_dup],
        };
        let _ = dup_bundle.write_to_atomic(&dup_path)?;
        assert!(matches!(
            OfflineUtxoBundle::read_any(&dup_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // Out-of-bounds funding_vout rejected.
        let bad_vout_path = dir.join("bad-vout.json");
        let mut bad_vout = sample_offline_utxo("regtest", 0);
        bad_vout.funding_vout = 99;
        let _ = bad_vout.write_to_atomic(&bad_vout_path)?;
        assert!(OfflineUtxoBundle::read_any(&bad_vout_path).is_err());

        // Malformed funding_tx_hex rejected.
        let bad_hex_path = dir.join("bad-hex.json");
        let mut bad_hex = sample_offline_utxo("regtest", 0);
        bad_hex.funding_tx_hex = "02000000000000000000".to_owned();
        let _ = bad_hex.write_to_atomic(&bad_hex_path)?;
        assert!(OfflineUtxoBundle::read_any(&bad_hex_path).is_err());

        // Bounded reader rejects oversized files.
        let small_path = dir.join("oversized.json");
        fs::write(&small_path, "x".repeat(64))?;
        assert!(matches!(
            read_bounded_string(&small_path, 32),
            Err(RecoverError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn offline_utxo_bundle_read_any_rejects_mismatched_network_empty_and_bad_version() -> Result<()>
    {
        let dir = unique_test_dir("utxo-reject");
        fs::create_dir_all(&dir)?;

        // Mismatched entry network
        let mismatch_path = dir.join("mismatch.json");
        let mismatch = OfflineUtxoBundle {
            version: OFFLINE_UTXO_BUNDLE_VERSION,
            network: "mainnet".to_owned(),
            suggested_fee_rates: None,
            exported_at_unix: None,
            utxos: vec![
                sample_offline_utxo("mainnet", 0),
                sample_offline_utxo("testnet4", 1),
            ],
        };
        let _ = mismatch.write_to_atomic(&mismatch_path)?;
        assert!(matches!(
            OfflineUtxoBundle::read_any(&mismatch_path),
            Err(RecoverError::NetworkMismatch(_))
        ));

        // Empty utxos list
        let empty_path = dir.join("empty.json");
        let empty = OfflineUtxoBundle {
            version: OFFLINE_UTXO_BUNDLE_VERSION,
            network: "mainnet".to_owned(),
            suggested_fee_rates: None,
            exported_at_unix: None,
            utxos: Vec::new(),
        };
        let _ = empty.write_to_atomic(&empty_path)?;
        assert!(matches!(
            OfflineUtxoBundle::read_any(&empty_path),
            Err(RecoverError::InvalidInput(_))
        ));

        // Unsupported version
        let bad_ver_path = dir.join("bad-ver.json");
        let bad_ver = OfflineUtxoBundle {
            version: 99,
            network: "mainnet".to_owned(),
            suggested_fee_rates: None,
            exported_at_unix: None,
            utxos: vec![sample_offline_utxo("mainnet", 0)],
        };
        let _ = bad_ver.write_to_atomic(&bad_ver_path)?;
        assert!(matches!(
            OfflineUtxoBundle::read_any(&bad_ver_path),
            Err(RecoverError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn signed_spend_file_read_and_verify_accepts_valid_and_rejects_tampering() -> Result<()> {
        let dir = unique_test_dir("signed-spend");
        fs::create_dir_all(&dir)?;

        let valid = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![
                sample_signed_entry("regtest", 10)?,
                sample_signed_entry("regtest", 11)?,
            ],
        };
        let valid_path = dir.join("signed.json");
        let file_sha = valid.write_to_atomic(&valid_path)?;
        assert_eq!(file_sha, sha256_hex(&fs::read(&valid_path)?));

        let verified = SignedSpendFile::read_and_verify(&valid_path)?;
        assert_eq!(verified, valid);

        // Tampered raw_tx_hex (SHA-256 mismatch)
        let mut tampered_hex = valid.clone();
        if let Some(first) = tampered_hex.spends.first_mut() {
            let (_, other_hex) = sample_tx(999);
            first.raw_tx_hex = other_hex;
        }
        let tampered_hex_path = dir.join("tampered-hex.json");
        let _ = tampered_hex.write_to_atomic(&tampered_hex_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&tampered_hex_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // Mismatched txid even when raw_tx_sha256 matches raw_tx_hex
        let mut bad_txid = valid.clone();
        if let Some(first) = bad_txid.spends.first_mut() {
            first.txid = "00".repeat(32);
        }
        let bad_txid_path = dir.join("bad-txid.json");
        let _ = bad_txid.write_to_atomic(&bad_txid_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_txid_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // Wrong version
        let mut bad_ver = valid.clone();
        bad_ver.version = 2;
        let bad_ver_path = dir.join("bad-ver.json");
        let _ = bad_ver.write_to_atomic(&bad_ver_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_ver_path),
            Err(RecoverError::InvalidInput(_))
        ));

        // Wrong entry network
        let mut wrong_net = valid.clone();
        if let Some(second) = wrong_net.spends.get_mut(1) {
            second.network = "mainnet".to_owned();
        }
        let wrong_net_path = dir.join("wrong-net.json");
        let _ = wrong_net.write_to_atomic(&wrong_net_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&wrong_net_path),
            Err(RecoverError::NetworkMismatch(_))
        ));

        // Unknown top-level network
        let mut unknown_net = valid;
        unknown_net.network = "bitcoin".to_owned();
        let unknown_net_path = dir.join("unknown-net.json");
        let _ = unknown_net.write_to_atomic(&unknown_net_path)?;
        assert!(SignedSpendFile::read_and_verify(&unknown_net_path).is_err());

        // Atomic raw tx hex helper
        let (_, raw_hex) = sample_tx(42);
        let raw_tx_path = dir.join("spend.hex");
        let raw_sha = write_raw_tx_hex_atomic(&raw_tx_path, &raw_hex)?;
        let on_disk = fs::read_to_string(&raw_tx_path)?;
        assert_eq!(on_disk, format!("{raw_hex}\n"));
        assert_eq!(raw_sha, sha256_hex(on_disk.as_bytes()));
        assert!(write_raw_tx_hex_atomic(&raw_tx_path, "not-valid-hex").is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn signed_spend_file_read_and_verify_enforces_uniqueness_metadata_and_family_shape(
    ) -> Result<()> {
        let dir = unique_test_dir("signed-spend-hardening");
        fs::create_dir_all(&dir)?;

        let e0 = sample_signed_entry("regtest", 10)?;
        let e1 = sample_signed_entry("regtest", 11)?;

        // Valid legacy-124 entry (non-empty scriptSig, empty witness) is accepted alongside SegWit.
        let (leg_tx, leg_hex) = sample_legacy_tx(12);
        let leg_prev = leg_tx.input[0].previous_output;
        let leg_entry = SignedSpendEntry {
            network: "regtest".to_owned(),
            kind: "legacy-124".to_owned(),
            index: 12,
            script_hash: format!("{:064x}", 12u32),
            funding_txid: leg_prev.txid.to_string(),
            funding_vout: leg_prev.vout,
            txid: leg_tx.compute_txid().to_string(),
            vsize: leg_tx.vsize() as u64,
            fee_sats: 2_000,
            spend_mode: "fresh".to_owned(),
            raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&leg_hex)?,
            raw_tx_hex: leg_hex,
        };
        let mixed = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![e0.clone(), leg_entry.clone()],
        };
        let mixed_path = dir.join("mixed.json");
        let _ = mixed.write_to_atomic(&mixed_path)?;
        assert_eq!(SignedSpendFile::read_and_verify(&mixed_path)?, mixed);

        // 1. Duplicate (kind, index, script_hash) (even with distinct txid & outpoint) rejected.
        let mut dup_vault = e1.clone();
        dup_vault.kind = e0.kind.clone();
        dup_vault.index = e0.index;
        dup_vault.script_hash = e0.script_hash.to_ascii_uppercase();
        let dup_vault_path = dir.join("dup-vault.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![e0.clone(), dup_vault],
        }
        .write_to_atomic(&dup_vault_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&dup_vault_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 2. Duplicate funding outpoint across different vaults rejected.
        let (mut same_out_tx, _) = sample_tx(20);
        let (e0_tx, _) = sample_tx(10);
        same_out_tx.input[0].previous_output = e0_tx.input[0].previous_output;
        let same_out_hex = hex::encode(bitcoin::consensus::serialize(&same_out_tx));
        let same_out_entry = SignedSpendEntry {
            network: "regtest".to_owned(),
            kind: "pins-80".to_owned(),
            index: 20,
            script_hash: format!("{:064x}", 20u32),
            funding_txid: same_out_tx.input[0].previous_output.txid.to_string(),
            funding_vout: same_out_tx.input[0].previous_output.vout,
            txid: same_out_tx.compute_txid().to_string(),
            vsize: same_out_tx.vsize() as u64,
            fee_sats: 1_500,
            spend_mode: "fresh".to_owned(),
            raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&same_out_hex)?,
            raw_tx_hex: same_out_hex,
        };
        let dup_out_path = dir.join("dup-outpoint.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![e0.clone(), same_out_entry],
        }
        .write_to_atomic(&dup_out_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&dup_out_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 3. Wrong vsize rejected.
        let mut bad_vsize = e0.clone();
        bad_vsize.vsize = bad_vsize.vsize.saturating_add(1);
        let bad_vsize_path = dir.join("bad-vsize.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![bad_vsize],
        }
        .write_to_atomic(&bad_vsize_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_vsize_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 4. Wrong funding_txid / funding_vout rejected.
        let mut bad_ftx = e0.clone();
        bad_ftx.funding_txid = "ff".repeat(32);
        let bad_ftx_path = dir.join("bad-ftx.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![bad_ftx],
        }
        .write_to_atomic(&bad_ftx_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_ftx_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        let mut bad_fvout = e0.clone();
        bad_fvout.funding_vout = 7;
        let bad_fvout_path = dir.join("bad-fvout.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![bad_fvout],
        }
        .write_to_atomic(&bad_fvout_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_fvout_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 5. fee_sats == 0 rejected.
        let mut zero_fee = e0.clone();
        zero_fee.fee_sats = 0;
        let zero_fee_path = dir.join("zero-fee.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![zero_fee],
        }
        .write_to_atomic(&zero_fee_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&zero_fee_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 6. Malformed script_hash rejected.
        let mut bad_sh = e0.clone();
        bad_sh.script_hash = "not-a-64-char-hex-hash".to_owned();
        let bad_sh_path = dir.join("bad-sh.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![bad_sh],
        }
        .write_to_atomic(&bad_sh_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&bad_sh_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        // 7. Family shape mismatch (Pins tx labeled legacy-124, or Legacy tx labeled tags-80) rejected.
        let mut pins_as_legacy = e0;
        pins_as_legacy.kind = "legacy-124".to_owned();
        let pins_as_legacy_path = dir.join("pins-as-legacy.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![pins_as_legacy],
        }
        .write_to_atomic(&pins_as_legacy_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&pins_as_legacy_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        let mut legacy_as_pins = leg_entry;
        legacy_as_pins.kind = "tags-80".to_owned();
        let legacy_as_pins_path = dir.join("legacy-as-pins.json");
        let _ = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: "regtest".to_owned(),
            spends: vec![legacy_as_pins],
        }
        .write_to_atomic(&legacy_as_pins_path)?;
        assert!(matches!(
            SignedSpendFile::read_and_verify(&legacy_as_pins_path),
            Err(RecoverError::SafetyCheck(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
