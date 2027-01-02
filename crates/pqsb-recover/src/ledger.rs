//! Persistent local ledger for burned vaults and resumable search checkpoints.
//!
//! Every PQSB vault script is one-time: releasing a spend reveals cryptographic
//! openings, so re-spending the same vault script with different outputs is
//! unsafe. This ledger durably tracks spent vaults and Ctrl-C search checkpoints
//! on disk keyed by `(network, kind, index, script_hash)`, using exclusive
//! advisory lockfiles, reload-merge updates, atomic temp-file writes, and
//! restrictive Unix permissions (`0700` directory, `0600` files).

#![allow(
    clippy::module_name_repetitions,
    reason = "LocalLedger is the public contract name for this module"
)]

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lygos_qsb::kind::LockKind;
use lygos_qsb::Network;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::{RecoverError, Result};

const LEDGER_VERSION: u32 = 1;

/// Zeroizing secret string wrapper whose `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    /// Wrap a secret string in zeroizing, debug-redacted storage.
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Expose the inner secret string slice.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl Deref for RedactedSecret {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl AsRef<str> for RedactedSecret {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<[u8]> for RedactedSecret {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for RedactedSecret {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for RedactedSecret {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(raw)))
    }
}

/// Exclusive advisory file lock guard held while a vault spend is active.
///
/// Explicitly calls `File::unlock()` on drop so the OS lock is released
/// immediately even if another thread concurrently forks a child process
/// before `O_CLOEXEC` runs `execve`.
pub struct VaultLockGuard {
    file: File,
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

struct LedgerLockGuard {
    file: File,
}

impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl fmt::Debug for VaultLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultLockGuard").finish_non_exhaustive()
    }
}

/// Durable record of a vault for which a spend transaction was assembled (and
/// optionally broadcast).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpentVaultRecord {
    pub network: String,
    pub kind: String,
    pub index: u32,
    pub script_hash: String,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub spend_txid: String,
    pub spend_mode: String,
    pub raw_tx_hex: String,
    pub broadcast: bool,
    pub recorded_at_unix: u64,
}

/// Durable checkpoint for resuming an interrupted PQSB nonce/subset search.
#[derive(Clone, Serialize, Deserialize)]
pub struct SearchCheckpointRecord {
    pub network: String,
    pub kind: String,
    pub index: u32,
    pub script_hash: String,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub destination: String,
    pub change_address: Option<String>,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub spend_mode: String,
    #[serde(default)]
    pub truc: bool,
    pub search_seed_hex: RedactedSecret,
    pub checkpoint_hex: String,
    pub tries: u64,
    pub updated_at_unix: u64,
}

impl fmt::Debug for SearchCheckpointRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchCheckpointRecord")
            .field("network", &self.network)
            .field("kind", &self.kind)
            .field("index", &self.index)
            .field("script_hash", &self.script_hash)
            .field("funding_txid", &self.funding_txid)
            .field("funding_vout", &self.funding_vout)
            .field("destination", &self.destination)
            .field("change_address", &self.change_address)
            .field("amount_sats", &self.amount_sats)
            .field("fee_sats", &self.fee_sats)
            .field("spend_mode", &self.spend_mode)
            .field("truc", &self.truc)
            .field("search_seed_hex", &"<redacted>")
            .field("checkpoint_hex", &self.checkpoint_hex)
            .field("tries", &self.tries)
            .field("updated_at_unix", &self.updated_at_unix)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct LedgerState {
    version: u32,
    #[serde(default)]
    spent: Vec<SpentVaultRecord>,
    #[serde(default)]
    checkpoints: Vec<SearchCheckpointRecord>,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            version: LEDGER_VERSION,
            spent: Vec::new(),
            checkpoints: Vec::new(),
        }
    }
}

/// Persistent or in-memory local state ledger for burned vaults and search
/// checkpoints.
#[derive(Clone)]
pub struct LocalLedger {
    path: Option<PathBuf>,
    state: LedgerState,
}

impl fmt::Debug for LocalLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalLedger")
            .field("path", &self.path)
            .field("spent_count", &self.state.spent.len())
            .field("checkpoint_count", &self.state.checkpoints.len())
            .finish()
    }
}

impl LocalLedger {
    /// Default ledger path: `~/.pqsb-recover/state.json`.
    pub fn default_path() -> Result<PathBuf> {
        let home = dirs_next::home_dir().ok_or_else(|| {
            RecoverError::Ledger(
                "could not determine home directory; pass --state-file or --no-state".into(),
            )
        })?;
        Ok(home.join(".pqsb-recover").join("state.json"))
    }

    /// Open an existing ledger at `path`, or initialize an empty ledger bound
    /// to `path` if the file does not yet exist.
    pub fn open(path: PathBuf) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                state: LedgerState::default(),
            });
        }

        #[cfg(unix)]
        warn_if_permissive_mode(&path)?;

        let state = read_state_from_disk(&path)?;
        Ok(Self {
            path: Some(path),
            state,
        })
    }

    /// Create an in-memory ledger that never reads from or writes to disk.
    pub fn ephemeral() -> Self {
        Self {
            path: None,
            state: LedgerState::default(),
        }
    }

    /// Path of the backing state file, or `None` when ephemeral.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Acquire an exclusive non-blocking advisory lock for a specific vault
    /// `(network, kind, index, script_hash)` so two concurrent `spend`
    /// processes cannot race past burn detection on the same vault.
    ///
    /// Returns `Ok(None)` when the ledger is ephemeral (`--no-state`).
    pub fn lock_vault(
        &self,
        network: Network,
        kind: LockKind,
        index: u32,
        script_hash: &str,
    ) -> Result<Option<VaultLockGuard>> {
        let Some(path) = self.path.as_deref() else {
            return Ok(None);
        };
        let lock_path = vault_lock_path_for(path, network, kind, index, script_hash)?;
        let file = open_private_lockfile(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(VaultLockGuard { file })),
            Err(TryLockError::WouldBlock) => Err(RecoverError::SafetyCheck(format!(
                "another pqsb-recover spend process is already active for {}/{}/{index} ({script_hash}); wait for it to finish before retrying",
                network.label(),
                kind.id(),
            ))),
            Err(TryLockError::Error(err)) => Err(RecoverError::Ledger(format!(
                "failed to acquire vault lock '{}': {err}",
                lock_path.display()
            ))),
        }
    }

    /// Reload the on-disk ledger under `<state_path>.lock` and merge it into
    /// memory so stale handles always see burn records written by other processes.
    pub fn reload(&mut self) -> Result<()> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let _guard = acquire_ledger_lock(&path)?;
        self.state = read_and_merge_state(&path, &self.state)?;
        Ok(())
    }

    /// Look up the most recent recorded spend for `(network, kind, index, script_hash)`.
    pub fn find_spent(
        &self,
        network: Network,
        kind: LockKind,
        index: u32,
        script_hash: &str,
    ) -> Option<&SpentVaultRecord> {
        let net = network.label();
        let kind_id = kind.id();
        self.state.spent.iter().rev().find(|r| {
            r.network == net
                && r.kind == kind_id
                && r.index == index
                && r.script_hash == script_hash
        })
    }

    /// Return all recorded spend entries matching `(network, kind, index)` across
    /// all seeds/passphrases (all distinct `script_hash` values).
    pub fn find_spent_by_slot(
        &self,
        network: Network,
        kind: LockKind,
        index: u32,
    ) -> Vec<&SpentVaultRecord> {
        let net = network.label();
        let kind_id = kind.id();
        self.state
            .spent
            .iter()
            .filter(|r| r.network == net && r.kind == kind_id && r.index == index)
            .collect()
    }

    /// Record a spent vault entry under exclusive `<state_path>.lock` using
    /// reload-merge and atomic replacement.
    ///
    /// - Matching `(network, kind, index, script_hash, spend_txid)` updates in
    ///   place while preserving `broadcast |= existing.broadcast` (never
    ///   downgrading `true` to `false`).
    /// - A new `spend_txid` for the same `(network, kind, index, script_hash)`
    ///   (for example under `--allow-burned`) is appended so prior burn records
    ///   are never erased.
    pub fn record_spent(&mut self, record: SpentVaultRecord) -> Result<()> {
        self.mutate_locked(|state| {
            upsert_spent_record(&mut state.spent, record);
            Ok(true)
        })
    }

    /// Mark an existing spent vault record matching
    /// `(network, kind, index, script_hash, spend_txid)` as broadcast under
    /// exclusive `<state_path>.lock` using reload-merge.
    pub fn mark_broadcast(
        &mut self,
        network: Network,
        kind: LockKind,
        index: u32,
        script_hash: &str,
        spend_txid: &str,
    ) -> Result<()> {
        let net = network.label();
        let kind_id = kind.id();
        self.mutate_locked(|state| {
            let record = state
                .spent
                .iter_mut()
                .find(|r| {
                    r.network == net
                        && r.kind == kind_id
                        && r.index == index
                        && r.script_hash == script_hash
                        && r.spend_txid == spend_txid
                })
                .ok_or_else(|| {
                    RecoverError::Ledger(format!(
                        "no spent vault record found for {net}/{kind_id}/{index} ({script_hash}, txid {spend_txid}) to mark broadcast"
                    ))
                })?;
            record.broadcast = true;
            Ok(true)
        })
    }

    /// Look up a saved search checkpoint for `(network, kind, index, script_hash)`.
    pub fn find_checkpoint(
        &self,
        network: Network,
        kind: LockKind,
        index: u32,
        script_hash: &str,
    ) -> Option<&SearchCheckpointRecord> {
        let net = network.label();
        let kind_id = kind.id();
        self.state.checkpoints.iter().find(|r| {
            r.network == net
                && r.kind == kind_id
                && r.index == index
                && r.script_hash == script_hash
        })
    }

    /// Upsert a search checkpoint by `(network, kind, index, script_hash)`
    /// under exclusive `<state_path>.lock` using reload-merge.
    pub fn save_checkpoint(&mut self, record: SearchCheckpointRecord) -> Result<()> {
        self.mutate_locked(|state| {
            if let Some(existing) = state.checkpoints.iter_mut().find(|r| {
                r.network == record.network
                    && r.kind == record.kind
                    && r.index == record.index
                    && r.script_hash == record.script_hash
            }) {
                *existing = record;
            } else {
                state.checkpoints.push(record);
            }
            Ok(true)
        })
    }

    /// Remove any saved search checkpoint for `(network, kind, index, script_hash)`
    /// under exclusive `<state_path>.lock` using reload-merge, persisting if removed.
    pub fn clear_checkpoint(
        &mut self,
        network: Network,
        kind: LockKind,
        index: u32,
        script_hash: &str,
    ) -> Result<()> {
        let net = network.label();
        let kind_id = kind.id();
        self.mutate_locked(|state| {
            let before = state.checkpoints.len();
            state.checkpoints.retain(|r| {
                !(r.network == net
                    && r.kind == kind_id
                    && r.index == index
                    && r.script_hash == script_hash)
            });
            Ok(state.checkpoints.len() != before)
        })
    }

    /// All recorded spent vaults.
    pub fn all_spent(&self) -> &[SpentVaultRecord] {
        &self.state.spent
    }

    /// All saved resumable search checkpoints.
    pub fn all_checkpoints(&self) -> &[SearchCheckpointRecord] {
        &self.state.checkpoints
    }

    /// Whether the backing state file exists and has private permissions
    /// (`mode & 0o077 == 0` on Unix; always `Some(true)` on non-Unix when the
    /// file exists).
    ///
    /// Returns `None` if the ledger is ephemeral or the state file does not yet
    /// exist on disk.
    pub fn file_permissions_ok(&self) -> Option<bool> {
        let path = self.path.as_deref()?;
        let meta = fs::metadata(path).ok()?;
        #[cfg(unix)]
        #[allow(
            clippy::verbose_bit_mask,
            reason = "Unix permission mask 0o077 clearly expresses group/other permission bits"
        )]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o077 == 0)
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Some(true)
        }
    }

    /// Unix permission bits (`mode & 0o7777`) of the backing state file.
    ///
    /// Returns `None` if the ledger is ephemeral, the state file does not yet
    /// exist, or the platform is non-Unix.
    pub fn file_mode_octal(&self) -> Option<u32> {
        let path = self.path.as_deref()?;
        let meta = fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o7777)
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }

    /// Current Unix timestamp in seconds.
    pub fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn mutate_locked<F>(&mut self, mutate: F) -> Result<()>
    where
        F: FnOnce(&mut LedgerState) -> Result<bool>,
    {
        let Some(path) = self.path.clone() else {
            let _ = mutate(&mut self.state)?;
            return Ok(());
        };

        let _guard = acquire_ledger_lock(&path)?;
        let mut merged = read_and_merge_state(&path, &self.state)?;
        let should_save = mutate(&mut merged)?;
        self.state = merged;
        if should_save {
            save_state_atomic(&path, &self.state)?;
        }
        Ok(())
    }
}

fn upsert_spent_record(spent: &mut Vec<SpentVaultRecord>, mut record: SpentVaultRecord) {
    if let Some(existing) = spent.iter_mut().find(|r| {
        r.network == record.network
            && r.kind == record.kind
            && r.index == record.index
            && r.script_hash == record.script_hash
            && r.spend_txid == record.spend_txid
    }) {
        record.broadcast |= existing.broadcast;
        *existing = record;
    } else {
        spent.push(record);
    }
}

fn read_state_from_disk(path: &Path) -> Result<LedgerState> {
    let contents = Zeroizing::new(fs::read_to_string(path).map_err(|err| {
        RecoverError::Ledger(format!("failed to read ledger '{}': {err}", path.display()))
    })?);
    let state: LedgerState = serde_json::from_str(&contents).map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to parse ledger '{}': {err}",
            path.display()
        ))
    })?;
    if state.version != LEDGER_VERSION {
        return Err(RecoverError::Ledger(format!(
            "unsupported ledger version {} in '{}' (expected {LEDGER_VERSION})",
            state.version,
            path.display()
        )));
    }
    Ok(state)
}

fn read_and_merge_state(path: &Path, mem_state: &LedgerState) -> Result<LedgerState> {
    let mut disk_state = if path.exists() {
        read_state_from_disk(path)?
    } else {
        LedgerState::default()
    };

    for mem_rec in &mem_state.spent {
        if let Some(existing) = disk_state.spent.iter_mut().find(|r| {
            r.network == mem_rec.network
                && r.kind == mem_rec.kind
                && r.index == mem_rec.index
                && r.script_hash == mem_rec.script_hash
                && r.spend_txid == mem_rec.spend_txid
        }) {
            existing.broadcast |= mem_rec.broadcast;
        } else {
            disk_state.spent.push(mem_rec.clone());
        }
    }

    Ok(disk_state)
}

fn save_state_atomic(path: &Path, state: &LedgerState) -> Result<()> {
    ensure_parent_dir(path)?;

    let payload = Zeroizing::new(serde_json::to_vec_pretty(state)?);
    let tmp_path = temp_path_for(path);

    let write_result = write_private_file(&tmp_path, &payload).and_then(|()| {
        fs::rename(&tmp_path, path).map_err(|err| {
            RecoverError::Ledger(format!(
                "failed to atomically replace ledger '{}': {err}",
                path.display()
            ))
        })
    });

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && !parent.exists())
    {
        create_private_dir(parent)?;
    }
    Ok(())
}

fn ledger_lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn vault_lock_path_for(
    ledger_path: &Path,
    network: Network,
    kind: LockKind,
    index: u32,
    script_hash: &str,
) -> Result<PathBuf> {
    if script_hash.len() != 64 || !script_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoverError::InvalidInput(
            "vault script_hash must be 64 hexadecimal characters".to_owned(),
        ));
    }
    let file_name = format!(
        ".pqsb-vault-{}-{}-{index}-{}.lock",
        network.label(),
        kind.id(),
        script_hash.to_ascii_lowercase()
    );
    Ok(match ledger_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    })
}

fn open_private_lockfile(lock_path: &Path) -> Result<File> {
    ensure_parent_dir(lock_path)?;

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let file = options.open(lock_path).map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to open lockfile '{}': {err}",
            lock_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }

    Ok(file)
}

fn acquire_ledger_lock(path: &Path) -> Result<LedgerLockGuard> {
    let lock_path = ledger_lock_path_for(path);
    let file = open_private_lockfile(&lock_path)?;
    file.lock().map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to acquire ledger lock '{}': {err}",
            lock_path.display()
        ))
    })?;
    Ok(LedgerLockGuard { file })
}

fn temp_path_for(target: &Path) -> PathBuf {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}.{nanos}");
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn create_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|err| {
            RecoverError::Ledger(format!(
                "failed to create ledger directory '{}': {err}",
                dir.display()
            ))
        })?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            RecoverError::Ledger(format!(
                "failed to set permissions on ledger directory '{}': {err}",
                dir.display()
            ))
        })?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|err| {
            RecoverError::Ledger(format!(
                "failed to create ledger directory '{}': {err}",
                dir.display()
            ))
        })?;
    }

    Ok(())
}

fn write_private_file(path: &Path, payload: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(path).map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to create temporary ledger file '{}': {err}",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                RecoverError::Ledger(format!(
                    "failed to set permissions on ledger file '{}': {err}",
                    path.display()
                ))
            })?;
    }

    file.write_all(payload).map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to write temporary ledger file '{}': {err}",
            path.display()
        ))
    })?;
    file.write_all(b"\n").map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to write temporary ledger file '{}': {err}",
            path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        RecoverError::Ledger(format!(
            "failed to sync temporary ledger file '{}': {err}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(unix)]
fn warn_if_permissive_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let meta = fs::metadata(path).map_err(|err| {
        RecoverError::Ledger(format!("failed to stat ledger '{}': {err}", path.display()))
    })?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        eprintln!(
            "Warning: state ledger '{}' has permissive mode {:04o}; recommend restricting access (`chmod 0600`).",
            path.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_checkpoint(index: u32) -> SearchCheckpointRecord {
        SearchCheckpointRecord {
            network: "regtest".to_owned(),
            kind: "tags-80".to_owned(),
            index,
            script_hash: "00".repeat(32),
            funding_txid: "11".repeat(32),
            funding_vout: 0,
            destination: "bcrt1qexample".to_owned(),
            change_address: None,
            amount_sats: 100_000,
            fee_sats: 1_000,
            spend_mode: "fresh".to_owned(),
            truc: false,
            search_seed_hex: RedactedSecret::new("22".repeat(32)),
            checkpoint_hex: "aa".to_owned(),
            tries: 1_234,
            updated_at_unix: 1_700_000_000,
        }
    }

    #[test]
    fn ephemeral_ledger_checkpoints_and_permissions() -> Result<()> {
        let mut ledger = LocalLedger::ephemeral();
        assert!(ledger.all_checkpoints().is_empty());
        assert_eq!(ledger.file_permissions_ok(), None);
        assert_eq!(ledger.file_mode_octal(), None);

        ledger.save_checkpoint(sample_checkpoint(0))?;
        assert_eq!(ledger.all_checkpoints().len(), 1);
        assert_eq!(ledger.file_permissions_ok(), None);
        assert_eq!(ledger.file_mode_octal(), None);
        Ok(())
    }

    #[test]
    fn file_ledger_permissions_and_mode_helpers() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "pqsb-recover-ledger-test-{}-{}",
            std::process::id(),
            LocalLedger::unix_now()
        ));
        let path = dir.join("state.json");

        let mut ledger = LocalLedger::open(path.clone())?;
        assert_eq!(ledger.file_permissions_ok(), None);
        assert_eq!(ledger.file_mode_octal(), None);

        ledger.save_checkpoint(sample_checkpoint(7))?;
        assert_eq!(ledger.all_checkpoints().len(), 1);
        assert_eq!(ledger.file_permissions_ok(), Some(true));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(ledger.file_mode_octal(), Some(0o600));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            assert_eq!(ledger.file_permissions_ok(), Some(false));
            assert_eq!(ledger.file_mode_octal(), Some(0o644));
        }
        #[cfg(not(unix))]
        {
            assert_eq!(ledger.file_mode_octal(), None);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
