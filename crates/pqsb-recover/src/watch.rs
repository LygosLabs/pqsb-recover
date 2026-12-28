//! Watch-only export bundles and offline UTXO exchange payloads for air-gapped recovery.
//!
//! Nothing in this module ever serializes secret keys, seeds, scalars, or openings.

#![allow(
    clippy::module_name_repetitions,
    reason = "public watch-only API names intentionally carry the watch domain prefix"
)]

use std::fs;
use std::path::Path;

use bitcoin::{Address, Script};
use lygos_qsb::kind::{LockKind, PinRule, VaultLock};
use lygos_qsb::{proven, Network};
use serde::{Deserialize, Serialize};

use crate::error::{RecoverError, Result};

/// Schema version for [`WatchBundle`].
pub const WATCH_BUNDLE_VERSION: u32 = 1;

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
        let raw = fs::read_to_string(path)?;
        let bundle: Self = serde_json::from_str(&raw)?;
        if bundle.version != WATCH_BUNDLE_VERSION {
            return Err(RecoverError::InvalidInput(format!(
                "unsupported watch bundle version {} (expected {WATCH_BUNDLE_VERSION})",
                bundle.version
            )));
        }
        Ok(bundle)
    }

    /// Writes this watch-only bundle as formatted JSON to disk.
    pub fn write_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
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
}

impl OfflineUtxoFile {
    /// Reads an offline UTXO JSON file from disk.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let file: Self = serde_json::from_str(&raw)?;
        Ok(file)
    }

    /// Writes this offline UTXO file as formatted JSON to disk.
    pub fn write_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }
}

/// Independently verifies a derived lock against the Lean-proven script bytes when available.
///
/// For `tags-80` ([`PinRule::Tags`]) and `pins-80` ([`PinRule::First`]), this rebuilds the
/// witnessScript via [`lygos_qsb::proven::script`], checks exact byte-for-byte equality with
/// `lock.public().script`, checks [`lygos_qsb::proven::p2wsh`] equality with
/// `lock.public().script_pubkey()`, and cross-checks `PinsLock::proven_script_pubkey()`.
/// Any mismatch fails closed with [`RecoverError::SafetyCheck`].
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
                    if rebuilt != public.script {
                        return Err(RecoverError::SafetyCheck(
                            "derived witnessScript does not match Lean-proven script bytes"
                                .to_owned(),
                        ));
                    }
                    let proven_spk = proven::p2wsh(&rebuilt);
                    let derived_spk = public.script_pubkey();
                    if proven_spk.as_slice() != derived_spk.as_slice() {
                        return Err(RecoverError::SafetyCheck(
                            "derived P2WSH scriptPubKey does not match Lean-proven scriptPubKey"
                                .to_owned(),
                        ));
                    }
                    let secret_proven_spk = pins_lock.proven_script_pubkey().map_err(|e| {
                        RecoverError::SafetyCheck(format!(
                            "lock secret proven_script_pubkey check failed: {e}"
                        ))
                    })?;
                    if secret_proven_spk != proven_spk {
                        return Err(RecoverError::SafetyCheck(
                            "lock secrets proven_script_pubkey diverges from public proven_script_pubkey"
                                .to_owned(),
                        ));
                    }
                    Ok(true)
                }
                PinRule::Multi => Ok(false),
            }
        }
    }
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

    let (address, script_bytes_len) = match lock {
        VaultLock::Pins(pins_lock) => {
            let script = Script::from_bytes(&script_pubkey_bytes);
            let addr = Address::from_script(script, network.address_network()).map_err(|e| {
                RecoverError::SafetyCheck(format!(
                    "failed to encode SegWit P2WSH address for {}: {e}",
                    network.label()
                ))
            })?;
            (Some(addr.to_string()), pins_lock.public().script.len())
        }
        VaultLock::Legacy(legacy_lock) => (None, legacy_lock.public().script.len()),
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
            .saturating_mul(usize::try_from(count_per_kind).unwrap_or(0)),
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
