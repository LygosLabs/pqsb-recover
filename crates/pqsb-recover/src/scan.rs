//! Automatic multi-kind PQSB vault scanner with fail-closed one-time burn detection.

#![allow(
    clippy::module_name_repetitions,
    reason = "public scanner API names intentionally carry the scan domain prefix"
)]

use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, Script};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::search::Control;
use lygos_qsb::Network;
use serde::{Deserialize, Serialize};

use crate::chain::{ChainBackend, ChainUtxo};
use crate::error::{RecoverError, Result};
use crate::ledger::LocalLedger;
use crate::watch::{lock_public_fields, WatchBundle, WATCH_BUNDLE_VERSION};

/// Derivation spec v1 exclusive upper bound on vault indices (`0 <= index < 2^31`).
const MAX_VAULT_INDEX_EXCLUSIVE: u32 = 1 << 31;

/// Configuration for automatic seed-based multi-kind vault scanning.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub kinds: Vec<LockKind>,
    pub start_index: u32,
    pub gap_limit: u32,
    pub include_unused: bool,
}

/// Discovery and one-time spend-safety classification for a PQSB vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    Unused,
    Funded,
    FundedMultiUtxo,
    Burned,
    BurnedWithDust,
}

/// On-chain and local-ledger status for a single inspected vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredVault {
    pub kind: LockKind,
    pub index: u32,
    pub address: Option<String>,
    pub script_hash: String,
    pub status: VaultStatus,
    pub balance_sats: u64,
    pub utxos: Vec<ChainUtxo>,
    pub spent_txo_count: u64,
    pub locally_burned: bool,
    pub history_known: bool,
    pub warnings: Vec<String>,
}

/// Progress update emitted before inspecting each vault during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanProgress {
    pub kind: LockKind,
    pub index: u32,
    pub vaults_checked: usize,
    pub funded_found: usize,
    pub total_hint: Option<usize>,
}

/// Complete report from scanning vaults against a chain backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub network: Network,
    pub backend: String,
    pub vaults_checked: usize,
    pub vaults: Vec<DiscoveredVault>,
}

/// Inspects a single vault's scriptPubKey and script hash with fail-closed burn detection.
///
/// Returns `(discovered, is_used)` where `is_used` is `true` whenever the vault has on-chain
/// history, any unspent output, or a local ledger burn record (resetting the gap counter).
#[allow(
    clippy::too_many_arguments,
    reason = "internal helper carries the vault identity, script material, and query handles"
)]
fn inspect_vault(
    network: Network,
    kind: LockKind,
    index: u32,
    address: Option<String>,
    spk: &Script,
    script_hash: &str,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
) -> Result<(DiscoveredVault, bool)> {
    // Fail closed: never swallow backend errors. Uses single-pass `script_inspect`
    // so Bitcoin Core RPC only executes one `scantxoutset` per vault.
    let (stats, utxos) = backend.script_inspect(spk, script_hash)?;
    let locally_burned = ledger
        .find_spent(network, kind, index, script_hash)
        .is_some();
    let spent_txo_count = stats.total_spent_count();

    let mut warnings = Vec::new();
    let is_burned = spent_txo_count > 0 || locally_burned;

    let vault_status = if is_burned {
        warnings.push(
            "Vault has prior spend(s) — DO NOT SPEND AGAIN (PQSB vaults are strictly one-time)."
                .to_owned(),
        );
        if utxos.is_empty() {
            VaultStatus::Burned
        } else {
            warnings.push(
                "Unspent output(s) remain on this already-burned vault; spending again leaks additional openings and compromises security."
                    .to_owned(),
            );
            VaultStatus::BurnedWithDust
        }
    } else if !utxos.is_empty() {
        if !stats.history_known {
            warnings.push(
                "Backend only reports current UTXOs and cannot verify prior spends; confirm this vault has never been spent before spending."
                    .to_owned(),
            );
        }
        if utxos.len() > 1 {
            warnings.push(
                "Vault has multiple UTXOs; PQSB vaults are strictly one-time — spending one UTXO discloses openings and leaves remaining UTXOs unsafe to spend separately."
                    .to_owned(),
            );
            VaultStatus::FundedMultiUtxo
        } else {
            VaultStatus::Funded
        }
    } else {
        VaultStatus::Unused
    };

    let balance_sats = utxos
        .iter()
        .fold(0u64, |acc, utxo| acc.saturating_add(utxo.value));
    let is_used = stats.ever_used() || !utxos.is_empty() || locally_burned;

    let discovered = DiscoveredVault {
        kind,
        index,
        address,
        script_hash: script_hash.to_owned(),
        status: vault_status,
        balance_sats,
        utxos,
        spent_txo_count,
        locally_burned,
        history_known: stats.history_known,
        warnings,
    };

    Ok((discovered, is_used))
}

/// Scans all requested lock kinds starting at `opts.start_index` using BIP-44-style gap-limit discovery.
pub fn scan_vaults(
    slip21_key: &[u8; 32],
    network: Network,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    opts: &ScanOptions,
    control: &Control,
) -> Result<ScanReport> {
    scan_vaults_with_progress(slip21_key, network, backend, ledger, opts, control, |_| {})
}

/// Scans all requested lock kinds starting at `opts.start_index` using BIP-44-style gap-limit
/// discovery, invoking `on_progress` right before inspecting each vault.
pub fn scan_vaults_with_progress<F>(
    slip21_key: &[u8; 32],
    network: Network,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    opts: &ScanOptions,
    control: &Control,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanProgress),
{
    if opts.gap_limit < 1 {
        return Err(RecoverError::InvalidInput(
            "gap_limit must be at least 1".to_owned(),
        ));
    }
    if opts.start_index >= MAX_VAULT_INDEX_EXCLUSIVE {
        return Err(RecoverError::InvalidInput(format!(
            "start_index ({}) must be less than {MAX_VAULT_INDEX_EXCLUSIVE} (2^31)",
            opts.start_index
        )));
    }
    if control.is_cancelled() {
        return Err(RecoverError::Cancelled);
    }

    backend.verify_network(network)?;

    let mut vaults_checked = 0usize;
    let mut funded_found = 0usize;
    let mut vaults = Vec::new();

    for &kind in &opts.kinds {
        let mut consecutive_unused = 0u32;
        let mut index = opts.start_index;

        while consecutive_unused < opts.gap_limit && index < MAX_VAULT_INDEX_EXCLUSIVE {
            if control.is_cancelled() {
                return Err(RecoverError::Cancelled);
            }
            let lock = VaultLock::derive(slip21_key, network, kind, index)?;
            let (address, spk, script_hash, _, _) = lock_public_fields(&lock, network)?;
            on_progress(ScanProgress {
                kind,
                index,
                vaults_checked,
                funded_found,
                total_hint: None,
            });
            let (discovered, is_used) = inspect_vault(
                network,
                kind,
                index,
                address,
                Script::from_bytes(&spk),
                &script_hash,
                backend,
                ledger,
            )?;

            vaults_checked = vaults_checked.saturating_add(1);
            if matches!(
                discovered.status,
                VaultStatus::Funded | VaultStatus::FundedMultiUtxo
            ) {
                funded_found = funded_found.saturating_add(1);
            }
            if is_used {
                consecutive_unused = 0;
            } else {
                consecutive_unused = consecutive_unused.saturating_add(1);
            }

            if discovered.status != VaultStatus::Unused || opts.include_unused {
                vaults.push(discovered);
            }

            let Some(next) = index.checked_add(1) else {
                break;
            };
            index = next;
        }
    }

    Ok(ScanReport {
        network,
        backend: backend.name().to_owned(),
        vaults_checked,
        vaults,
    })
}

/// Scans every public entry in a [`WatchBundle`] without requiring any seed material.
pub fn scan_watch_bundle(
    bundle: &WatchBundle,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    control: &Control,
) -> Result<ScanReport> {
    scan_watch_bundle_with_progress(bundle, backend, ledger, control, |_| {})
}

/// Scans every public entry in a [`WatchBundle`] without requiring any seed material,
/// invoking `on_progress` right before inspecting each vault.
pub fn scan_watch_bundle_with_progress<F>(
    bundle: &WatchBundle,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    control: &Control,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanProgress),
{
    if bundle.version != WATCH_BUNDLE_VERSION {
        return Err(RecoverError::InvalidInput(format!(
            "unsupported watch bundle version {} (expected {WATCH_BUNDLE_VERSION})",
            bundle.version
        )));
    }
    if control.is_cancelled() {
        return Err(RecoverError::Cancelled);
    }

    let network = Network::from_label(&bundle.network)?;
    backend.verify_network(network)?;

    let total_hint = Some(bundle.entries.len());
    let mut vaults = Vec::new();
    let mut vaults_checked = 0usize;
    let mut funded_found = 0usize;

    for entry in &bundle.entries {
        if control.is_cancelled() {
            return Err(RecoverError::Cancelled);
        }
        let kind = LockKind::from_id(&entry.kind)?;
        let spk = hex::decode(&entry.script_pubkey_hex).map_err(|e| {
            RecoverError::InvalidInput(format!(
                "invalid script_pubkey_hex for {}/{}: {e}",
                entry.kind, entry.index
            ))
        })?;
        let computed_hash = hex::encode(sha256::Hash::hash(&spk).to_byte_array());
        if computed_hash != entry.script_hash {
            return Err(RecoverError::SafetyCheck(format!(
                "watch bundle script_hash mismatch for {}/{}: expected {computed_hash}, got {}",
                entry.kind, entry.index, entry.script_hash
            )));
        }

        if kind.family() == Family::Pins {
            let derived_addr =
                Address::from_script(Script::from_bytes(&spk), network.address_network())
                    .map_err(|e| {
                        RecoverError::SafetyCheck(format!(
                            "watch bundle P2WSH scriptPubKey is not a valid address for {}/{}: {e}",
                            entry.kind, entry.index
                        ))
                    })?
                    .to_string();
            if let Some(listed_addr) = entry.address.as_deref().filter(|a| *a != derived_addr) {
                return Err(RecoverError::SafetyCheck(format!(
                    "watch bundle address mismatch for {}/{}: expected {derived_addr}, got {listed_addr}",
                    entry.kind, entry.index
                )));
            }
        }

        on_progress(ScanProgress {
            kind,
            index: entry.index,
            vaults_checked,
            funded_found,
            total_hint,
        });
        let (discovered, _) = inspect_vault(
            network,
            kind,
            entry.index,
            entry.address.clone(),
            Script::from_bytes(&spk),
            &entry.script_hash,
            backend,
            ledger,
        )?;
        vaults_checked = vaults_checked.saturating_add(1);
        if matches!(
            discovered.status,
            VaultStatus::Funded | VaultStatus::FundedMultiUtxo
        ) {
            funded_found = funded_found.saturating_add(1);
        }
        if discovered.status != VaultStatus::Unused {
            vaults.push(discovered);
        }
    }

    Ok(ScanReport {
        network,
        backend: backend.name().to_owned(),
        vaults_checked,
        vaults,
    })
}
