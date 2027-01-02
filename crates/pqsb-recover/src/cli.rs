//! Command-line interface for `pqsb-recover`.
//!
//! Wires subcommands for guided interactive recovery, multi-kind vault scanning,
//! watch-only air-gapped export and scanning, deterministic vault derivation,
//! local ledger inspection, environment self-diagnostics, offline/online PQSB
//! spend grinding and broadcast, and independent pure-Rust consensus verification.

#![allow(
    clippy::module_name_repetitions,
    reason = "public CLI types intentionally describe the CLI contract"
)]

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Address, Amount, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
use clap::{Args, CommandFactory as _, Parser, Subcommand, ValueEnum};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::search::{self, Control};
use lygos_qsb::spend::{Funding, SearchSeed, SpendMode, SpendTemplate};
use lygos_qsb::Network;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::chain::{
    default_esplora_url, BitcoinRpcBackend, ChainBackend, ChainUtxo, EsploraBackend, RpcAuth,
    SlipstreamRelay,
};
use crate::error::{RecoverError, Result};
use crate::gpu::{self, GpuStatus};
use crate::ledger::{LocalLedger, SearchCheckpointRecord, SpentVaultRecord};
use crate::qr;
use crate::scan::{
    scan_vaults_with_progress, scan_watch_bundle_with_progress, ScanOptions, ScanReport,
    VaultStatus,
};
use crate::seed::{SeedMaterial, SeedSource};
use crate::spend::{
    derive_vault_info, execute_prepared_spend, prepare_spend, verify_signed_tx, DerivedVaultInfo,
    SpendRequest, SpendResult, SpendReview, VerifiedTxReport,
};
use crate::ui::{self, ColorChoice, GrindProgressConfig, ReviewCardData, ScanSpinner, Style};
use crate::watch::{
    build_watch_bundle, lock_public_fields, write_raw_tx_hex_atomic, FeeSnapshot,
    OfflineUtxoBundle, OfflineUtxoFile, SignedSpendEntry, SignedSpendFile, WatchBundle,
    OFFLINE_UTXO_BUNDLE_VERSION, SIGNED_SPEND_VERSION,
};
use crate::wizard;

pub(crate) const DEFAULT_KINDS_CSV: &str =
    "tags-79-h256-turbo,tags-85-h256,tags-87-h256,tags-80,pins-80,mpins-80-dev,legacy-124-h256,legacy-124";

const CLI_AFTER_HELP: &str = "\
EXAMPLES:
  # Launch the guided interactive recovery wizard in a terminal:
  pqsb-recover

  # Run offline diagnostics on an air-gapped machine:
  pqsb-recover doctor --offline

  # Scan mainnet vaults across all lock kinds:
  pqsb-recover scan

  # Inspect local burn ledger, unbroadcast spends, and paused checkpoints:
  pqsb-recover status

  # Sweep a discovered SegWit vault to your destination address:
  pqsb-recover spend --kind tags-85-h256 --index 0 --to <YOUR_BITCOIN_ADDRESS>

  # Benchmark CPU + GPU search throughput (no seed required):
  pqsb-recover bench --kind tags-85-h256 --mode two-level";

const RECOVER_AFTER_HELP: &str = "\
EXAMPLES:
  # Guided recovery on mainnet (or choose network interactively):
  pqsb-recover recover

  # Guided recovery on testnet4 in dry-run mode:
  pqsb-recover --network testnet4 recover --dry-run

  # Guided recovery scanning deeper with custom gap limit:
  pqsb-recover recover --gap-limit 40 --threads 8

  # Air-gapped offline guided wizard (zero network calls):
  pqsb-recover --state-file /path/to/offline-usb/pqsb-state.json recover --offline-utxo utxos.json --out signed.json";

const SCAN_AFTER_HELP: &str = "\
EXAMPLES:
  # Scan default lock kinds on mainnet with gap-limit 20:
  pqsb-recover scan

  # Scan only tags-80 vaults on testnet4 and emit JSON:
  pqsb-recover --network testnet4 --json scan --kinds tags-80 --gap-limit 40

  # Scan using your own Bitcoin Core node via cookie auth:
  pqsb-recover --rpc-url http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie scan";

const SPEND_AFTER_HELP: &str = "\
EXAMPLES:
  # Sweep full vault balance (default paper-proven 'fresh' mode):
  pqsb-recover spend --kind tags-80 --index 0 --to <YOUR_BITCOIN_ADDRESS>

  # Faster SegWit grinding (~2x) with explicit fee rate and non-interactive confirm:
  pqsb-recover spend --kind tags-85-h256 --index 0 --to <YOUR_BITCOIN_ADDRESS> --mode two-level --fee-rate 10 --yes

  # Build a TRUC v3 + 240-sat P2A CPFP-bumpable spend (strict SIGHASH_ALL 0x01):
  pqsb-recover spend --kind tags-85-h256 --index 0 --to <YOUR_BITCOIN_ADDRESS> --mode two-level --truc --fee-rate 10

  # Dry-run without broadcasting (prints signed raw transaction hex):
  pqsb-recover spend --kind tags-80 --index 0 --to <YOUR_BITCOIN_ADDRESS> --dry-run

  # Air-gapped step 1 (online, seedless): export single UTXO using watch bundle:
  pqsb-recover spend --watch-file watch.json --kind tags-80 --index 0 --save-offline-utxo utxo.json

  # Air-gapped step 2 (offline): sign from single or batch UTXO file, save verified JSON + BBQr QR:
  pqsb-recover spend --offline-utxo utxos.json --kind tags-80 --index 0 --to <YOUR_BITCOIN_ADDRESS> --fee-rate 10 --out signed.json --qr";

const BROADCAST_AFTER_HELP: &str = "\
EXAMPLES:
  # Broadcast one or more SHA-256-verified signed spends from an air-gapped machine (seedless):
  pqsb-recover broadcast --file signed.json

  # Rebroadcast an unbroadcast spend recorded in the local ledger (seedless):
  pqsb-recover --network mainnet broadcast --kind tags-80 --index 0 --script-hash <64_HEX_CHARS>

  # Broadcast a raw signed transaction hex file from an air-gapped machine:
  pqsb-recover --network mainnet broadcast --kind tags-80 --raw-tx signed_tx.hex

  # Submit a legacy-124 spend via MARA Slipstream:
  pqsb-recover --network mainnet broadcast --kind legacy-124 --raw-tx legacy_tx.hex";

const EXPORT_WATCH_AFTER_HELP: &str = "\
EXAMPLES:
  # Export 20 public-only watch descriptors per kind on an air-gapped machine:
  pqsb-recover --network mainnet export-watch --count 20 --out watch.json

  # Export only tags-80 descriptors starting at index 0 to stdout:
  pqsb-recover --network mainnet export-watch --kinds tags-80 --count 50";

const SCAN_WATCH_AFTER_HELP: &str = "\
EXAMPLES:
  # Scan an exported watch bundle on an online machine without entering a seed:
  pqsb-recover --network mainnet scan-watch --watch-file watch.json

  # One-pass air-gap export: scan and export all spendable UTXOs + live fee snapshot:
  pqsb-recover --network mainnet scan-watch --watch-file watch.json --export-utxos utxos.json

  # Emit JSON output for scripting:
  pqsb-recover --network mainnet --json scan-watch --watch-file watch.json";

const DERIVE_AFTER_HELP: &str = "\
EXAMPLES:
  # Derive vault metadata and verify its Lean byte-certificate:
  pqsb-recover --network mainnet derive --kind tags-80 --index 0

  # Derive vault metadata and render a terminal QR code for the vault address:
  pqsb-recover --network mainnet derive --kind tags-80 --index 0 --qr";

const STATUS_AFTER_HELP: &str = "\
EXAMPLES:
  # Show all burned vaults, unbroadcast spends, and paused checkpoints across networks:
  pqsb-recover status

  # Filter local ledger status to mainnet only:
  pqsb-recover --network mainnet status

  # Emit machine-readable JSON (never includes checkpoint search seeds):
  pqsb-recover --json status";

const DOCTOR_AFTER_HELP: &str = "\
EXAMPLES:
  # Verify CPU acceleration, Lean script certificates, ledger perms, and chain backend:
  pqsb-recover doctor

  # Verify an air-gapped signing environment with zero network calls:
  pqsb-recover doctor --offline

  # Machine-readable health report on testnet4:
  pqsb-recover --network testnet4 --json doctor";

const BENCH_AFTER_HELP: &str = "\
EXAMPLES:
  # Benchmark combined CPU + GPU throughput on tags-85-h256 two-level (no seed required):
  pqsb-recover bench --kind tags-85-h256 --mode two-level

  # Measure GPU-only Vulkan/Metal throughput:
  pqsb-recover bench --kind tags-85-h256 --mode two-level --gpu-only

  # Measure CPU-only throughput with machine-readable JSON:
  pqsb-recover --no-gpu --json bench --kind tags-85-h256 --mode two-level";

/// Standalone open-source recovery CLI for Lygos PQSB Quantum Vaults.
#[derive(Debug, Parser)]
#[command(
    name = "pqsb-recover",
    version,
    about = "Independently discover, verify, and spend Lygos PQSB Quantum Vaults from a BIP-39 seed phrase",
    after_help = CLI_AFTER_HELP
)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap CLI argument struct exposes independent global boolean flags"
)]
pub struct Cli {
    /// Bitcoin network (mainnet, testnet4, signet, regtest) [default: mainnet].
    #[arg(long, global = true, value_enum)]
    pub network: Option<NetworkArg>,

    /// Custom Esplora HTTP API URL (overrides the default public endpoint).
    #[arg(long, global = true, value_name = "URL", conflicts_with = "rpc_url")]
    pub esplora: Option<String>,

    /// Bitcoin Core JSON-RPC endpoint URL (alternative to Esplora).
    #[arg(long, global = true, value_name = "URL", conflicts_with = "esplora")]
    pub rpc_url: Option<String>,

    /// Bitcoin Core JSON-RPC username (requires --rpc-url and --rpc-pass-env).
    #[arg(
        long,
        global = true,
        value_name = "USER",
        conflicts_with = "rpc_cookie"
    )]
    pub rpc_user: Option<String>,

    /// Environment variable holding the Bitcoin Core JSON-RPC password.
    #[arg(long, global = true, value_name = "VAR", conflicts_with = "rpc_cookie")]
    pub rpc_pass_env: Option<String>,

    /// Path to Bitcoin Core `.cookie` authentication file (requires --rpc-url).
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with_all = ["rpc_user", "rpc_pass_env"]
    )]
    pub rpc_cookie: Option<PathBuf>,

    /// Path to persistent local burn & checkpoint ledger [default: ~/.pqsb-recover/state.json].
    #[arg(long, global = true, value_name = "PATH", conflicts_with = "no_state")]
    pub state_file: Option<PathBuf>,

    /// Disable persistent local state ledger (ephemeral in-memory tracking only).
    #[arg(long, global = true, conflicts_with = "state_file")]
    pub no_state: bool,

    /// Read BIP-39 mnemonic (line 1) and optional passphrase (line 2) from stdin.
    #[arg(long, global = true, conflicts_with = "seed_file")]
    pub seed_stdin: bool,

    /// Read BIP-39 mnemonic (line 1) and optional passphrase (line 2) from a file.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with = "seed_stdin"
    )]
    pub seed_file: Option<PathBuf>,

    /// Skip the optional BIP-39 passphrase prompt and treat passphrase as empty.
    #[arg(long, global = true)]
    pub no_passphrase: bool,

    /// Emit machine-readable JSON on stdout for every command.
    #[arg(long, global = true)]
    pub json: bool,

    /// Control ANSI color output (`auto`, `always`, `never`).
    #[arg(long, global = true, value_enum, default_value_t = ColorArg::Auto)]
    pub color: ColorArg,

    /// Suppress non-essential stderr progress indicators and next-step hints.
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    /// Disable GPU acceleration and force CPU-only signing.
    #[arg(long, global = true)]
    pub no_gpu: bool,

    /// Network request timeout in seconds.
    #[arg(long, global = true, default_value_t = 30, value_name = "SECS")]
    pub timeout_secs: u64,

    /// Recovery operation to perform (omit in an interactive terminal to launch the guided wizard).
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// ANSI color preference CLI argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorArg {
    #[default]
    #[value(name = "auto")]
    Auto,
    #[value(name = "always")]
    Always,
    #[value(name = "never")]
    Never,
}

impl From<ColorArg> for ColorChoice {
    fn from(value: ColorArg) -> Self {
        match value {
            ColorArg::Auto => Self::Auto,
            ColorArg::Always => Self::Always,
            ColorArg::Never => Self::Never,
        }
    }
}

/// Supported Bitcoin networks.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NetworkArg {
    #[value(name = "mainnet")]
    Mainnet,
    #[value(name = "testnet4")]
    Testnet4,
    #[value(name = "signet")]
    Signet,
    #[value(name = "regtest")]
    Regtest,
}

impl From<NetworkArg> for Network {
    fn from(value: NetworkArg) -> Self {
        match value {
            NetworkArg::Mainnet => Self::Mainnet,
            NetworkArg::Testnet4 => Self::Testnet4,
            NetworkArg::Signet => Self::Signet,
            NetworkArg::Regtest => Self::Regtest,
        }
    }
}

/// Supported PQSB vault lock kinds.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LockKindArg {
    #[value(name = "tags-79-h256-turbo")]
    Tags79H256Turbo,
    #[value(name = "tags-85-h256")]
    Tags85H256,
    #[value(name = "tags-87-h256")]
    Tags87H256,
    #[value(name = "tags-80")]
    Tags80,
    #[value(name = "pins-80")]
    Pins80,
    #[value(name = "mpins-80-dev")]
    Mpins80Dev,
    #[value(name = "legacy-124-h256")]
    Legacy124H256,
    #[value(name = "legacy-124")]
    Legacy124,
}

impl From<LockKindArg> for LockKind {
    fn from(value: LockKindArg) -> Self {
        match value {
            LockKindArg::Tags79H256Turbo => Self::Tags79H256Turbo,
            LockKindArg::Tags85H256 => Self::Tags85H256,
            LockKindArg::Tags87H256 => Self::Tags87H256,
            LockKindArg::Tags80 => Self::Tags80,
            LockKindArg::Pins80 => Self::Pins80,
            LockKindArg::Mpins80Dev => Self::Mpins80Dev,
            LockKindArg::Legacy124H256 => Self::Legacy124H256,
            LockKindArg::Legacy124 => Self::Legacy124,
        }
    }
}

/// Supported PQSB spend search modes.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SpendModeArg {
    #[value(name = "fresh")]
    Fresh,
    #[value(name = "fresh-aligned")]
    FreshAligned,
    #[value(name = "two-level")]
    TwoLevel,
}

impl From<SpendModeArg> for SpendMode {
    fn from(value: SpendModeArg) -> Self {
        match value {
            SpendModeArg::Fresh => Self::Fresh,
            SpendModeArg::FreshAligned => Self::FreshAligned,
            SpendModeArg::TwoLevel => Self::TwoLevel,
        }
    }
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Guided interactive recovery wizard (default when run in a terminal with no subcommand).
    #[command(visible_alias = "wizard", after_help = RECOVER_AFTER_HELP)]
    Recover(RecoverArgs),

    /// Scan derived PQSB vaults across lock kinds using gap-limit discovery.
    #[command(after_help = SCAN_AFTER_HELP)]
    Scan(ScanArgs),

    /// Grind, verify, and (unless --dry-run) broadcast a PQSB vault spend.
    #[command(after_help = SPEND_AFTER_HELP)]
    Spend(SpendArgs),

    /// Rebroadcast a saved ledger spend or raw signed transaction without a seed phrase.
    #[command(after_help = BROADCAST_AFTER_HELP)]
    Broadcast(BroadcastArgs),

    /// Derive and export public-only watch descriptors (zero secrets) for air-gapped scanning.
    #[command(after_help = EXPORT_WATCH_AFTER_HELP)]
    ExportWatch(ExportWatchArgs),

    /// Scan an exported WatchBundle JSON on an online machine without any seed phrase.
    #[command(after_help = SCAN_WATCH_AFTER_HELP)]
    ScanWatch(ScanWatchArgs),

    /// Inspect local burn ledger, unbroadcast spends, and paused checkpoints without a seed phrase.
    #[command(visible_alias = "ledger", after_help = STATUS_AFTER_HELP)]
    Status(StatusArgs),

    /// Run self-diagnostics (CPU SHA-256 acceleration, Lean certificates, ledger, backend health).
    #[command(after_help = DOCTOR_AFTER_HELP)]
    Doctor(DoctorArgs),

    /// Derive a single vault's label, address/script size, script hash, and Lean certificate status.
    #[command(after_help = DERIVE_AFTER_HELP)]
    Derive(DeriveArgs),

    /// Independently verify a signed PQSB spend transaction through the pure-Rust consensus gate.
    VerifyTx(VerifyTxArgs),

    /// Benchmark CPU / GPU PQSB search throughput on a deterministic dummy vault (no seed required).
    #[command(after_help = BENCH_AFTER_HELP)]
    Bench(BenchArgs),
}

/// Arguments for `pqsb-recover recover` (guided interactive recovery wizard).
#[derive(Debug, Clone, Args)]
pub struct RecoverArgs {
    /// Comma-separated lock kinds to scan.
    #[arg(long, default_value = DEFAULT_KINDS_CSV, value_name = "CSV")]
    pub kinds: String,

    /// First vault index to inspect per lock kind.
    #[arg(long, default_value_t = 0)]
    pub start_index: u32,

    /// Stop scanning a kind after this many consecutive unused indices.
    #[arg(long, default_value_t = 20)]
    pub gap_limit: u32,

    /// CPU worker threads (`0` uses all available logical cores).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,

    /// Build, sign, consensus-verify, and print raw tx hex without broadcasting.
    #[arg(long)]
    pub dry_run: bool,

    /// Air-gapped offline wizard mode: load a single OfflineUtxoFile or batch OfflineUtxoBundle JSON and sign with zero network calls.
    #[arg(long, value_name = "PATH")]
    pub offline_utxo: Option<PathBuf>,

    /// Write signed transaction(s) to a Verified SignedSpendFile JSON (or .hex for a single spend).
    #[arg(long, value_name = "PATH", requires = "offline_utxo")]
    pub out: Option<PathBuf>,

    /// Display BBQr (B$2T) terminal QR code(s) for each signed transaction.
    #[arg(long, requires = "offline_utxo")]
    pub qr: bool,

    /// Custom Slipstream-compatible miner relay URL for nonstandard `legacy-124` spends.
    #[arg(long, value_name = "URL")]
    pub slipstream_url: Option<String>,

    /// Environment variable holding an optional Slipstream relay Bearer API key.
    #[arg(long, value_name = "VAR")]
    pub slipstream_api_key_env: Option<String>,
}

impl Default for RecoverArgs {
    fn default() -> Self {
        Self {
            kinds: DEFAULT_KINDS_CSV.to_owned(),
            start_index: 0,
            gap_limit: 20,
            threads: 0,
            dry_run: false,
            offline_utxo: None,
            out: None,
            qr: false,
            slipstream_url: None,
            slipstream_api_key_env: None,
        }
    }
}

/// Arguments for `pqsb-recover scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Comma-separated lock kinds to scan.
    #[arg(long, default_value = DEFAULT_KINDS_CSV, value_name = "CSV")]
    pub kinds: String,

    /// First vault index to inspect per lock kind.
    #[arg(long, default_value_t = 0)]
    pub start_index: u32,

    /// Stop scanning a kind after this many consecutive unused indices.
    #[arg(long, default_value_t = 20)]
    pub gap_limit: u32,

    /// Include unused vaults in the output table / JSON report.
    #[arg(long)]
    pub include_unused: bool,
}

/// Arguments for `pqsb-recover spend`.
#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap CLI argument struct exposes independent safety override and execution flags"
)]
pub struct SpendArgs {
    /// Lock kind of the vault to spend.
    #[arg(long, value_enum)]
    pub kind: LockKindArg,

    /// Derivation index of the vault to spend.
    #[arg(long)]
    pub index: u32,

    /// Destination Bitcoin address (required unless using --save-offline-utxo).
    #[arg(long, value_name = "ADDRESS")]
    pub to: Option<String>,

    /// Partial spend amount in satoshis (omit to sweep full vault balance).
    #[arg(long = "amount-sats", alias = "send-sats", value_name = "SATS")]
    pub amount_sats: Option<u64>,

    /// Change Bitcoin address (required when --amount-sats is set).
    #[arg(long = "change-to", alias = "change-address", value_name = "ADDRESS")]
    pub change_to: Option<String>,

    /// Fee rate in whole sat/vB (mutually exclusive with --fee-sats).
    #[arg(long, value_name = "SAT_VB", conflicts_with = "fee_sats")]
    pub fee_rate: Option<u64>,

    /// Exact transaction fee in satoshis (mutually exclusive with --fee-rate).
    #[arg(long, value_name = "SATS", conflicts_with = "fee_rate")]
    pub fee_sats: Option<u64>,

    /// Confirmation target in blocks when estimating fees automatically.
    #[arg(long, default_value_t = 3)]
    pub target_blocks: u32,

    /// Search mode [default: fresh]. Pass `--mode two-level` for ~2x faster SegWit grinding.
    #[arg(long, value_enum)]
    pub mode: Option<SpendModeArg>,

    /// Build a BIP-431 TRUC v3 (`nVersion = 3`) spend with a 240-sat BIP-433 P2A CPFP anchor
    /// (strict `SIGHASH_ALL 0x01`; pure-SHA-256 SegWit locks only).
    #[arg(long)]
    pub truc: bool,

    /// Specific funding UTXO outpoint (`TXID:VOUT`), required when spending from a multi-UTXO vault.
    #[arg(long = "outpoint", alias = "utxo", value_name = "TXID:VOUT")]
    pub outpoint: Option<String>,

    /// CPU worker threads (`0` uses all available logical cores).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,

    /// Build, sign, consensus-verify, and print raw tx hex without broadcasting.
    #[arg(long)]
    pub dry_run: bool,

    /// Skip the interactive pre-spend review confirmation prompt.
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Air-gapped spend from a single OfflineUtxoFile or batch OfflineUtxoBundle JSON (makes zero network calls).
    #[arg(long, value_name = "PATH", conflicts_with = "save_offline_utxo")]
    pub offline_utxo: Option<PathBuf>,

    /// Write signed transaction to a file (.hex/.txt for raw hex, or .json for a SHA-256-verified SignedSpendFile).
    #[arg(long, value_name = "PATH", conflicts_with = "save_offline_utxo")]
    pub out: Option<PathBuf>,

    /// Display the signed transaction as a BBQr (B$2T) terminal QR code scannable by Sparrow Wallet / Nunchuk.
    #[arg(long, conflicts_with = "save_offline_utxo")]
    pub qr: bool,

    /// Online mode: fetch UTXO + full funding tx and save JSON for air-gapped signing without spending.
    /// Pair with `--watch-file` to avoid entering a seed phrase on the online machine.
    #[arg(long, value_name = "PATH", conflicts_with = "offline_utxo")]
    pub save_offline_utxo: Option<PathBuf>,

    /// Public watch-only bundle (`export-watch`) used with `--save-offline-utxo` so the online
    /// machine never prompts for a seed phrase.
    #[arg(
        long,
        alias = "bundle",
        value_name = "PATH",
        requires = "save_offline_utxo"
    )]
    pub watch_file: Option<PathBuf>,

    /// Custom Slipstream-compatible miner relay URL for nonstandard `legacy-124` spends.
    #[arg(long, value_name = "URL")]
    pub slipstream_url: Option<String>,

    /// Environment variable holding an optional Slipstream relay Bearer API key.
    #[arg(long, value_name = "VAR")]
    pub slipstream_api_key_env: Option<String>,

    /// DANGEROUS: override one-time burn protection if the vault already has a prior spend.
    #[arg(long)]
    pub allow_burned: bool,

    /// Override multi-UTXO safety block (must be paired with --outpoint).
    #[arg(long)]
    pub allow_multi_utxo: bool,

    /// Override safety block when backend (e.g. Bitcoin Core scantxoutset) cannot verify prior spends.
    #[arg(long)]
    pub allow_unknown_history: bool,

    /// Override automatic high-fee safety ceiling (> 0.05 BTC or > 10% of vault balance).
    #[arg(long)]
    pub allow_high_fee: bool,
}

/// Arguments for `pqsb-recover broadcast`.
#[derive(Debug, Args)]
pub struct BroadcastArgs {
    /// Broadcast one or more signed spends from a SHA-256-verified SignedSpendFile JSON produced by --out.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["kind", "index", "script_hash", "raw_tx"]
    )]
    pub file: Option<PathBuf>,

    /// Lock kind of the spend transaction (selects standard Esplora/RPC vs Slipstream relay).
    #[arg(long, value_enum, required_unless_present = "file")]
    pub kind: Option<LockKindArg>,

    /// Vault derivation index in the local ledger (used when --raw-tx and --file are omitted).
    #[arg(
        long,
        conflicts_with_all = ["raw_tx", "file"],
        required_unless_present_any = ["raw_tx", "file"]
    )]
    pub index: Option<u32>,

    /// Vault script_hash (64 hex chars) to disambiguate multiple seeds sharing `(network, kind, index)`.
    #[arg(
        long,
        value_name = "HEX",
        conflicts_with_all = ["raw_tx", "file"],
        requires = "index"
    )]
    pub script_hash: Option<String>,

    /// Raw signed transaction as hex or path to a file containing raw hex.
    #[arg(
        long,
        value_name = "HEX_OR_FILE",
        conflicts_with_all = ["index", "script_hash", "file"]
    )]
    pub raw_tx: Option<String>,

    /// Custom Slipstream-compatible miner relay URL for nonstandard `legacy-124` spends.
    #[arg(long, value_name = "URL")]
    pub slipstream_url: Option<String>,

    /// Environment variable holding an optional Slipstream relay Bearer API key.
    #[arg(long, value_name = "VAR")]
    pub slipstream_api_key_env: Option<String>,

    /// Skip the interactive pre-broadcast confirmation prompt.
    #[arg(short = 'y', long)]
    pub yes: bool,
}

/// Arguments for `pqsb-recover export-watch`.
#[derive(Debug, Args)]
pub struct ExportWatchArgs {
    /// Output JSON file path (prints JSON to stdout when omitted).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Comma-separated lock kinds to include in the watch bundle.
    #[arg(long, default_value = DEFAULT_KINDS_CSV, value_name = "CSV")]
    pub kinds: String,

    /// First vault index to export per lock kind.
    #[arg(long, default_value_t = 0)]
    pub start_index: u32,

    /// Number of consecutive indices to export per lock kind.
    #[arg(long, default_value_t = 20)]
    pub count: u32,
}

/// Arguments for `pqsb-recover scan-watch`.
#[derive(Debug, Args)]
pub struct ScanWatchArgs {
    /// Path to a WatchBundle JSON file exported by `pqsb-recover export-watch`.
    #[arg(long, alias = "bundle", value_name = "PATH")]
    pub watch_file: PathBuf,

    /// One-pass air-gap export: fetch funding txs and live fee rates for all spendable single-UTXO vaults into a batch OfflineUtxoBundle JSON.
    #[arg(long, value_name = "PATH")]
    pub export_utxos: Option<PathBuf>,
}

/// Arguments for `pqsb-recover status`.
#[derive(Debug, Args)]
pub struct StatusArgs {}

/// Arguments for `pqsb-recover doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Skip all network / chain backend checks (for air-gapped machines).
    #[arg(long)]
    pub offline: bool,
}

/// Arguments for `pqsb-recover derive`.
#[derive(Debug, Args)]
pub struct DeriveArgs {
    /// Lock kind to derive.
    #[arg(long, value_enum)]
    pub kind: LockKindArg,

    /// Vault index to derive.
    #[arg(long)]
    pub index: u32,

    /// Display a terminal QR code for the derived vault address.
    #[arg(long)]
    pub qr: bool,
}

/// Arguments for `pqsb-recover verify-tx`.
#[derive(Debug, Args)]
pub struct VerifyTxArgs {
    /// Lock kind of the vault.
    #[arg(long, value_enum)]
    pub kind: LockKindArg,

    /// Vault derivation index.
    #[arg(long)]
    pub index: u32,

    /// Funding transaction as raw hex or path to a file containing raw hex.
    #[arg(long, value_name = "HEX_OR_FILE")]
    pub funding_tx: String,

    /// Funding output index (`vout`) paying the vault.
    #[arg(long)]
    pub vout: u32,

    /// Signed spend transaction as raw hex or path to a file containing raw hex.
    #[arg(long, value_name = "HEX_OR_FILE")]
    pub spend_tx: String,
}

/// Arguments for `pqsb-recover bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Lock kind to benchmark [default: tags-85-h256].
    #[arg(long, value_enum, default_value_t = LockKindArg::Tags85H256)]
    pub kind: LockKindArg,

    /// Search mode to benchmark [default: two-level; use `fresh` for legacy kinds].
    #[arg(long, value_enum, default_value_t = SpendModeArg::TwoLevel)]
    pub mode: SpendModeArg,

    /// Number of search tries to scan (defaults to an auto-sized run for the active engine).
    #[arg(long, value_name = "N")]
    pub tries: Option<u64>,

    /// CPU worker threads (`0` uses all available logical cores).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,

    /// Measure the registered GPU backend alone without CPU work-stealing workers.
    #[arg(long)]
    pub gpu_only: bool,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    kind: LockKind,
    mode: String,
    engine: String,
    threads: usize,
    gpu_only: bool,
    tries: u64,
    elapsed_ms: u64,
    tries_per_sec: u64,
    hits_found: usize,
}

#[derive(Serialize)]
struct ExportWatchFileOutput {
    out: String,
    network: String,
    entries: usize,
    sha256: String,
}

#[derive(Serialize)]
struct ScanWatchExportOutput<'a> {
    path: String,
    sha256: String,
    exported_count: usize,
    skipped_count: usize,
    suggested_fee_rates: Option<FeeSnapshot>,
    report: &'a ScanReport,
}

#[derive(Serialize)]
struct SavedOfflineUtxoOutput {
    path: String,
    sha256: String,
    network: String,
    kind: String,
    index: u32,
    funding_txid: String,
    funding_vout: u32,
    value_sats: u64,
    spent_txo_count: u64,
    history_known: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggested_fee_rates: Option<FeeSnapshot>,
}

#[derive(Clone, Serialize)]
struct BroadcastOutput {
    network: Network,
    kind: LockKind,
    index: Option<u32>,
    script_hash: Option<String>,
    txid: Txid,
    broadcast: bool,
    broadcast_via: String,
    ledger_updated: bool,
}

#[derive(Serialize)]
struct BroadcastFileOutput {
    network: Network,
    broadcast_count: usize,
    results: Vec<BroadcastOutput>,
}

/// Redacted summary of a spent vault for `status` output (omits raw tx hex).
#[derive(Debug, Serialize)]
struct StatusSpentSummary {
    network: String,
    kind: String,
    index: u32,
    script_hash: String,
    funding_txid: String,
    funding_vout: u32,
    spend_txid: String,
    spend_mode: String,
    broadcast: bool,
    has_raw_tx: bool,
    recorded_at_unix: u64,
}

impl From<&SpentVaultRecord> for StatusSpentSummary {
    fn from(rec: &SpentVaultRecord) -> Self {
        Self {
            network: rec.network.clone(),
            kind: rec.kind.clone(),
            index: rec.index,
            script_hash: rec.script_hash.clone(),
            funding_txid: rec.funding_txid.clone(),
            funding_vout: rec.funding_vout,
            spend_txid: rec.spend_txid.clone(),
            spend_mode: rec.spend_mode.clone(),
            broadcast: rec.broadcast,
            has_raw_tx: !rec.raw_tx_hex.trim().is_empty(),
            recorded_at_unix: rec.recorded_at_unix,
        }
    }
}

/// Redacted summary of a paused search checkpoint for `status` output.
///
/// SECURITY: Intentionally omits `search_seed_hex` and `checkpoint_hex` so secret
/// search entropy is never printed or serialized by `status`.
#[derive(Debug, Serialize)]
struct StatusCheckpointSummary {
    network: String,
    kind: String,
    index: u32,
    script_hash: String,
    funding_txid: String,
    funding_vout: u32,
    destination: String,
    change_address: Option<String>,
    amount_sats: u64,
    fee_sats: u64,
    spend_mode: String,
    tries: u64,
    updated_at_unix: u64,
}

impl From<&SearchCheckpointRecord> for StatusCheckpointSummary {
    fn from(cp: &SearchCheckpointRecord) -> Self {
        Self {
            network: cp.network.clone(),
            kind: cp.kind.clone(),
            index: cp.index,
            script_hash: cp.script_hash.clone(),
            funding_txid: cp.funding_txid.clone(),
            funding_vout: cp.funding_vout,
            destination: cp.destination.clone(),
            change_address: cp.change_address.clone(),
            amount_sats: cp.amount_sats,
            fee_sats: cp.fee_sats,
            spend_mode: cp.spend_mode.clone(),
            tries: cp.tries,
            updated_at_unix: cp.updated_at_unix,
        }
    }
}

#[derive(Debug, Serialize)]
struct StatusReport {
    ledger_path: String,
    ledger_exists: bool,
    permissions_ok: Option<bool>,
    permissions_octal: Option<String>,
    network_filter: Option<String>,
    spent_count: usize,
    unbroadcast_count: usize,
    checkpoint_count: usize,
    spent: Vec<StatusSpentSummary>,
    checkpoints: Vec<StatusCheckpointSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: CheckStatus,
    detail: String,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    network: Network,
    offline: bool,
    ok: bool,
    checks: Vec<DoctorCheck>,
}

impl Cli {
    /// Resolve ANSI color style for `stderr` honoring `--color`, `NO_COLOR`, and `CLICOLOR_FORCE`.
    pub fn stderr_style(&self) -> Style {
        Style::for_stderr(self.color.into())
    }

    pub(crate) fn stdout_style(&self) -> Style {
        Style::for_stdout(self.color.into())
    }

    pub(crate) fn effective_network(&self) -> Network {
        self.network.map_or(Network::Mainnet, Into::into)
    }

    pub(crate) fn seed_source(&self) -> SeedSource {
        if self.seed_stdin {
            SeedSource::Stdin
        } else if let Some(path) = &self.seed_file {
            SeedSource::File(path.clone())
        } else {
            SeedSource::Interactive
        }
    }

    pub(crate) fn timeout(&self) -> Result<Duration> {
        if self.timeout_secs == 0 {
            return Err(RecoverError::InvalidInput(
                "--timeout-secs must be at least 1".to_owned(),
            ));
        }
        Ok(Duration::from_secs(self.timeout_secs))
    }

    pub(crate) fn open_ledger(&self) -> Result<LocalLedger> {
        if self.no_state {
            return Ok(LocalLedger::ephemeral());
        }
        let path = match &self.state_file {
            Some(path) => path.clone(),
            None => LocalLedger::default_path()?,
        };
        LocalLedger::open(path)
    }

    pub(crate) fn build_backend(&self, network: Network) -> Result<Box<dyn ChainBackend>> {
        let timeout = self.timeout()?;

        if let Some(rpc_url) = &self.rpc_url {
            let auth = if let Some(cookie) = &self.rpc_cookie {
                RpcAuth::CookieFile(cookie.clone())
            } else {
                let user = self.rpc_user.as_deref().ok_or_else(|| {
                    RecoverError::InvalidInput(
                        "--rpc-url requires either --rpc-cookie or both --rpc-user and --rpc-pass-env"
                            .to_owned(),
                    )
                })?;
                let pass_var = self.rpc_pass_env.as_deref().ok_or_else(|| {
                    RecoverError::InvalidInput(
                        "--rpc-user requires --rpc-pass-env <VAR> (passwords are never read from raw CLI args)"
                            .to_owned(),
                    )
                })?;
                let pass = read_secret_env(pass_var, "--rpc-pass-env")?;
                RpcAuth::UserPass {
                    user: user.to_owned(),
                    pass,
                }
            };
            let backend = BitcoinRpcBackend::new(rpc_url, auth, timeout)?;
            return Ok(Box::new(backend));
        }

        if self.rpc_user.is_some() || self.rpc_pass_env.is_some() || self.rpc_cookie.is_some() {
            return Err(RecoverError::InvalidInput(
                "--rpc-user, --rpc-pass-env, and --rpc-cookie require --rpc-url".to_owned(),
            ));
        }

        let esplora_url = match &self.esplora {
            Some(url) => url.as_str(),
            None => default_esplora_url(network).ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "no default Esplora endpoint for {network}; pass --esplora <URL> or --rpc-url <URL>"
                ))
            })?,
        };
        let backend = EsploraBackend::new(esplora_url, timeout)?;
        Ok(Box::new(backend))
    }
}

/// Parse command-line arguments and execute the selected subcommand.
pub fn run(control: &Control, search_active: &AtomicBool) -> Result<()> {
    let cli = Cli::parse();
    dispatch(&cli, control, search_active)
}

/// Execute a pre-parsed [`Cli`] invocation with the supplied cancellation [`Control`]
/// and active-search indicator.
pub fn dispatch(cli: &Cli, control: &Control, search_active: &AtomicBool) -> Result<()> {
    match &cli.command {
        None => {
            if ui::is_interactive_tty() && !cli.json && !cli.seed_stdin {
                wizard::run_wizard(cli, &RecoverArgs::default(), control, search_active)
            } else {
                let mut cmd = Cli::command();
                let mut stderr = io::stderr().lock();
                let _ = cmd.write_help(&mut stderr);
                let _ = writeln!(stderr);
                Err(RecoverError::InvalidInput(
                    "no subcommand specified (run interactively in a terminal for the guided wizard, or pass --help for subcommands)"
                        .to_owned(),
                ))
            }
        }
        Some(Command::Recover(args)) => wizard::run_wizard(cli, args, control, search_active),
        Some(Command::Scan(args)) => cmd_scan(cli, args, control),
        Some(Command::Spend(args)) => cmd_spend(cli, args, control, search_active),
        Some(Command::Broadcast(args)) => cmd_broadcast(cli, args),
        Some(Command::ExportWatch(args)) => cmd_export_watch(cli, args),
        Some(Command::ScanWatch(args)) => cmd_scan_watch(cli, args, control),
        Some(Command::Status(args)) => cmd_status(cli, args),
        Some(Command::Doctor(args)) => cmd_doctor(cli, args),
        Some(Command::Derive(args)) => cmd_derive(cli, args),
        Some(Command::VerifyTx(args)) => cmd_verify_tx(cli, args),
        Some(Command::Bench(args)) => cmd_bench(cli, args, control),
    }
}

pub(crate) fn format_seed_loaded_line(seed: &SeedMaterial, style: Style) -> String {
    let words = if seed.word_count() > 0 {
        format!("{} words", seed.word_count())
    } else {
        "raw seed".to_owned()
    };
    let pass = if seed.has_passphrase() { "yes" } else { "none" };
    format!(
        "{} {words} | passphrase: {pass} | BIP-32 master fingerprint: {}",
        style.green_bold("Seed loaded:"),
        style.cyan_bold(&seed.master_fingerprint_hex()),
    )
}

pub(crate) fn render_review_card_for_spend(
    review: &SpendReview,
    gpu_engine: Option<&str>,
    style: Style,
) -> String {
    let funding_outpoint = format!("{}:{}", review.funding_txid, review.funding_vout);
    let vault_target = review
        .address
        .as_deref()
        .unwrap_or(review.script_hash.as_str());
    let broadcast_target = if review.dry_run {
        ""
    } else {
        review.broadcast_target.as_str()
    };
    let card = ReviewCardData {
        network: review.network,
        kind: review.kind,
        index: review.index,
        vault_target,
        funding_outpoint: &funding_outpoint,
        input_sats: review.input_sats,
        destination: &review.destination,
        output_sats: review.output_sats,
        change_address: review.change_address.as_deref(),
        change_sats: review.change_sats,
        p2a_anchor_sats: review.p2a_anchor_sats,
        fee_sats: review.fee_sats,
        vsize_bound: review.vsize_bound,
        effective_sat_vb: review.effective_sat_vb,
        spend_mode: review.spend_mode,
        truc: review.truc,
        threads: review.threads,
        gpu_engine,
        resuming_tries: review.resuming_tries,
        broadcast_target,
        dry_run: review.dry_run,
        warnings: &review.warnings,
    };
    ui::format_review_card(&card, style, true)
}

fn cmd_scan(cli: &Cli, args: &ScanArgs, control: &Control) -> Result<()> {
    let network = cli.effective_network();
    let kinds = parse_kinds_csv(&args.kinds)?;
    let backend = cli.build_backend(network)?;
    let ledger = cli.open_ledger()?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;

    let stderr_style = cli.stderr_style();
    if !cli.json && !cli.quiet {
        eprintln!("{}", format_seed_loaded_line(&seed, stderr_style));
    }

    let opts = ScanOptions {
        kinds,
        start_index: args.start_index,
        gap_limit: args.gap_limit,
        include_unused: args.include_unused,
    };

    let mut spinner = ScanSpinner::new(!cli.json && !cli.quiet, stderr_style);
    let report = scan_vaults_with_progress(
        seed.slip21_key(),
        network,
        backend.as_ref(),
        &ledger,
        &opts,
        control,
        |progress| {
            spinner.update(
                network,
                backend.name(),
                progress.kind,
                progress.index,
                progress.vaults_checked,
                progress.funded_found,
                progress.total_hint,
            );
        },
    )?;
    spinner.finish();

    render_scan_report_styled(&report, cli.json, cli.quiet, cli.stdout_style(), None, true)
}

fn snapshot_fee_rates(backend: &dyn ChainBackend) -> Option<FeeSnapshot> {
    match (
        backend.fee_rate(1),
        backend.fee_rate(3),
        backend.fee_rate(6),
    ) {
        (Ok(fast_1b), Ok(medium_3b), Ok(economy_6b)) => Some(FeeSnapshot {
            fast_1b,
            medium_3b,
            economy_6b,
        }),
        _ => None,
    }
}

pub(crate) fn format_fee_snapshot(snap: FeeSnapshot) -> String {
    format!(
        "1b={} / 3b={} / 6b={} sat/vB",
        snap.fast_1b, snap.medium_3b, snap.economy_6b
    )
}

pub(crate) fn is_raw_hex_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("hex") || ext.eq_ignore_ascii_case("txt"))
}

pub(crate) fn reject_online_flags_for_offline(
    cli: &Cli,
    slipstream_url: Option<&str>,
    slipstream_api_key_env: Option<&str>,
) -> Result<()> {
    let mut bad = Vec::new();
    if cli.esplora.is_some() {
        bad.push("--esplora");
    }
    if cli.rpc_url.is_some() {
        bad.push("--rpc-url");
    }
    if cli.rpc_user.is_some() {
        bad.push("--rpc-user");
    }
    if cli.rpc_pass_env.is_some() {
        bad.push("--rpc-pass-env");
    }
    if cli.rpc_cookie.is_some() {
        bad.push("--rpc-cookie");
    }
    if slipstream_url.is_some() {
        bad.push("--slipstream-url");
    }
    if slipstream_api_key_env.is_some() {
        bad.push("--slipstream-api-key-env");
    }
    if !bad.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "--offline-utxo makes zero network calls and cannot be combined with online flag(s): {}",
            bad.join(", ")
        )));
    }
    Ok(())
}

pub(crate) fn build_signed_spend_entry(
    result: &SpendResult,
    script_hash: String,
) -> Result<SignedSpendEntry> {
    let raw_tx_sha256 = SignedSpendFile::raw_tx_sha256_hex(&result.raw_tx_hex)?;
    Ok(SignedSpendEntry {
        network: result.network.label().to_owned(),
        kind: result.kind.id().to_owned(),
        index: result.index,
        script_hash,
        funding_txid: result.funding_txid.to_string(),
        funding_vout: result.funding_vout,
        txid: result.txid.to_string(),
        vsize: result.vsize,
        fee_sats: result.fee_sats,
        spend_mode: result.spend_mode.clone(),
        raw_tx_hex: result.raw_tx_hex.clone(),
        raw_tx_sha256,
    })
}

fn cmd_scan_watch(cli: &Cli, args: &ScanWatchArgs, control: &Control) -> Result<()> {
    let bundle = WatchBundle::read_from(&args.watch_file)?;
    let bundle_network = Network::from_label(&bundle.network)?;
    if let Some(req_net) = cli
        .network
        .map(Network::from)
        .filter(|&net| net != bundle_network)
    {
        return Err(RecoverError::NetworkMismatch(format!(
            "watch bundle is for {bundle_network}, but --network requested {req_net}"
        )));
    }

    let backend = cli.build_backend(bundle_network)?;
    let ledger = cli.open_ledger()?;
    let stderr_style = cli.stderr_style();
    let mut spinner = ScanSpinner::new(!cli.json && !cli.quiet, stderr_style);
    let report =
        scan_watch_bundle_with_progress(&bundle, backend.as_ref(), &ledger, control, |progress| {
            spinner.update(
                bundle_network,
                backend.name(),
                progress.kind,
                progress.index,
                progress.vaults_checked,
                progress.funded_found,
                progress.total_hint,
            );
        })?;
    spinner.finish();

    if let Some(out_path) = &args.export_utxos {
        return export_utxos_from_scan(
            cli,
            &args.watch_file,
            &bundle,
            &report,
            backend.as_ref(),
            out_path,
        );
    }

    render_scan_report_styled(
        &report,
        cli.json,
        cli.quiet,
        cli.stdout_style(),
        Some(&args.watch_file),
        true,
    )
}

fn fetch_verified_offline_utxo(
    bundle: &WatchBundle,
    vault: &crate::scan::DiscoveredVault,
    backend: &dyn ChainBackend,
    suggested_fee_rates: Option<FeeSnapshot>,
    exported_at_unix: Option<u64>,
) -> Result<OfflineUtxoFile> {
    let utxo = vault
        .utxos
        .first()
        .ok_or_else(|| RecoverError::SafetyCheck("unexpected empty UTXO list".to_owned()))?;
    let watch_entry = bundle
        .entries
        .iter()
        .find(|e| {
            e.kind == vault.kind.id()
                && e.index == vault.index
                && e.script_hash == vault.script_hash
        })
        .ok_or_else(|| {
            RecoverError::SafetyCheck(format!(
                "watch bundle is missing entry for {}/{}",
                vault.kind.id(),
                vault.index
            ))
        })?;
    let expected_spk = hex::decode(&watch_entry.script_pubkey_hex).map_err(|e| {
        RecoverError::InvalidInput(format!(
            "invalid script_pubkey_hex for {}/{}: {e}",
            vault.kind.id(),
            vault.index
        ))
    })?;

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
    if funding.script_pubkey() != expected_spk.as_slice() {
        return Err(RecoverError::SafetyCheck(format!(
            "funding transaction output scriptPubKey does not match watch entry {}/{}",
            vault.kind.id(),
            vault.index
        )));
    }

    Ok(OfflineUtxoFile {
        network: bundle.network.clone(),
        kind: vault.kind.id().to_owned(),
        index: vault.index,
        funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&funding_tx)),
        funding_vout: utxo.vout,
        spent_txo_count: vault.spent_txo_count,
        history_known: vault.history_known,
        suggested_fee_rates,
        exported_at_unix,
    })
}

fn ensure_watch_bundle_unique_slots(watch_file: &Path, bundle: &WatchBundle) -> Result<()> {
    let mut seen_watch_slots: HashSet<(LockKind, u32)> =
        HashSet::with_capacity(bundle.entries.len());
    for entry in &bundle.entries {
        let kind = LockKind::from_id(&entry.kind)?;
        if !seen_watch_slots.insert((kind, entry.index)) {
            return Err(RecoverError::SafetyCheck(format!(
                "watch bundle '{}' contains duplicate entry for {}/{}; refusing to export offline UTXOs",
                watch_file.display(),
                entry.kind,
                entry.index
            )));
        }
    }
    Ok(())
}

fn export_utxos_from_scan(
    cli: &Cli,
    watch_file: &Path,
    bundle: &WatchBundle,
    report: &ScanReport,
    backend: &dyn ChainBackend,
    out_path: &Path,
) -> Result<()> {
    ensure_watch_bundle_unique_slots(watch_file, bundle)?;

    let suggested_fee_rates = snapshot_fee_rates(backend);
    let exported_at_unix = Some(LocalLedger::unix_now());

    let mut utxos = Vec::new();
    let mut seen_exported: HashSet<(LockKind, u32)> = HashSet::new();
    let mut skipped_count = 0usize;

    for vault in &report.vaults {
        let is_spendable_single = vault.status == VaultStatus::Funded
            && vault.utxos.len() == 1
            && vault.spent_txo_count == 0
            && !vault.locally_burned;
        if !is_spendable_single {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        }
        if !seen_exported.insert((vault.kind, vault.index)) {
            return Err(RecoverError::SafetyCheck(format!(
                "duplicate spendable vault {}/{} encountered while exporting offline UTXOs",
                vault.kind.id(),
                vault.index
            )));
        }
        utxos.push(fetch_verified_offline_utxo(
            bundle,
            vault,
            backend,
            suggested_fee_rates,
            exported_at_unix,
        )?);
    }

    if utxos.is_empty() {
        if !cli.json {
            render_scan_report_styled(
                report,
                false,
                cli.quiet,
                cli.stdout_style(),
                Some(watch_file),
                false,
            )?;
        }
        return Err(RecoverError::InvalidInput(
            "no spendable single-UTXO vaults found to export (check warnings for burned or multi-UTXO vaults)"
                .to_owned(),
        ));
    }

    let exported_count = utxos.len();
    let utxo_bundle = OfflineUtxoBundle {
        version: OFFLINE_UTXO_BUNDLE_VERSION,
        network: bundle.network.clone(),
        suggested_fee_rates,
        exported_at_unix,
        utxos,
    };
    let sha256 = utxo_bundle.write_to_atomic(out_path)?;

    if cli.json {
        let out = ScanWatchExportOutput {
            path: out_path.display().to_string(),
            sha256,
            exported_count,
            skipped_count,
            suggested_fee_rates,
            report,
        };
        return print_json(&out);
    }

    let style = cli.stdout_style();
    render_scan_report_styled(report, false, cli.quiet, style, Some(watch_file), false)?;
    render_exported_utxo_bundle(
        out_path,
        &sha256,
        exported_count,
        skipped_count,
        suggested_fee_rates,
        style,
    );
    Ok(())
}

fn render_exported_utxo_bundle(
    out_path: &Path,
    sha256: &str,
    exported_count: usize,
    skipped_count: usize,
    suggested_fee_rates: Option<FeeSnapshot>,
    style: Style,
) {
    let skipped_note = if skipped_count > 0 {
        format!(" ({skipped_count} non-exportable skipped)")
    } else {
        String::new()
    };
    let fees_line = suggested_fee_rates.map_or_else(
        || "unavailable (enter custom sat/vB offline)".to_owned(),
        format_fee_snapshot,
    );

    println!();
    println!("{}", style.green_bold("Exported Offline UTXO Bundle"));
    println!("  {} {}", label_col(style, "Path:", 12), out_path.display());
    println!(
        "  {} {exported_count} spendable single-UTXO vault(s){skipped_note}",
        label_col(style, "Vaults:", 12),
    );
    println!("  {} {fees_line}", label_col(style, "Fee rates:", 12));
    println!("  {} {sha256}", label_col(style, "SHA-256:", 12));
    println!(
        "\n{}\n  pqsb-recover recover --offline-utxo {} --out signed.json",
        style.white_bold("Next step (on the air-gapped machine):"),
        ui::shell_quote_path(out_path),
    );
}

fn cmd_export_watch(cli: &Cli, args: &ExportWatchArgs) -> Result<()> {
    if args.count == 0 {
        return Err(RecoverError::InvalidInput(
            "--count must be at least 1".to_owned(),
        ));
    }
    let network = cli.effective_network();
    let kinds = parse_kinds_csv(&args.kinds)?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    if !cli.json && !cli.quiet && args.out.is_some() {
        eprintln!("{}", format_seed_loaded_line(&seed, cli.stderr_style()));
    }

    let bundle = build_watch_bundle(
        seed.slip21_key(),
        network,
        &kinds,
        args.start_index,
        args.count,
    )?;

    if let Some(out_path) = &args.out {
        let sha256 = bundle.write_to_atomic(out_path)?;
        if cli.json {
            let summary = ExportWatchFileOutput {
                out: out_path.display().to_string(),
                network: bundle.network,
                entries: bundle.entries.len(),
                sha256,
            };
            print_json(&summary)?;
        } else {
            let style = cli.stdout_style();
            println!(
                "{} {} public-only watch entries for {} to {} (contains zero secrets).",
                style.green_bold("Exported"),
                bundle.entries.len(),
                style.network_badge(network),
                out_path.display()
            );
            println!("{} {sha256}", label_col(style, "SHA-256:", 10));
        }
    } else {
        print_json(&bundle)?;
    }

    Ok(())
}

fn cmd_derive(cli: &Cli, args: &DeriveArgs) -> Result<()> {
    if args.qr && cli.json {
        return Err(RecoverError::InvalidInput(
            "--qr cannot be combined with --json".to_owned(),
        ));
    }

    let network = cli.effective_network();
    let kind: LockKind = args.kind.into();
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    let info = derive_vault_info(seed.slip21_key(), network, kind, args.index)?;

    if cli.json {
        print_json(&info)?;
    } else {
        let style = cli.stdout_style();
        print_derived_vault(&info, &seed.master_fingerprint_hex(), style);
        if args.qr {
            if let Some(addr) = &info.address {
                let rendered = qr::render_address_qr_styled(addr, style.is_enabled())?;
                println!("\n{rendered}");
            } else {
                println!(
                    "\n{}",
                    style.dim(&format!(
                        "Note: {} bare scripts have no standard Bitcoin address to encode as a QR code.",
                        kind.id()
                    ))
                );
            }
        }
    }
    Ok(())
}

fn cmd_verify_tx(cli: &Cli, args: &VerifyTxArgs) -> Result<()> {
    let network = cli.effective_network();
    let kind: LockKind = args.kind.into();
    let funding_tx = parse_tx_hex_or_file(&args.funding_tx, "funding-tx")?;
    let spend_tx = parse_tx_hex_or_file(&args.spend_tx, "spend-tx")?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;

    let report = verify_signed_tx(
        seed.slip21_key(),
        network,
        kind,
        args.index,
        &funding_tx,
        args.vout,
        &spend_tx,
    )?;

    if cli.json {
        print_json(&report)?;
    } else {
        print_verified_tx(&report, cli.stdout_style());
    }
    Ok(())
}

fn build_bench_job(kind: LockKind, mode: SpendMode) -> Result<lygos_qsb::job::Job> {
    let dummy_s21 = [0x42u8; 32];
    let lock = VaultLock::derive(&dummy_s21, Network::Regtest, kind, 0)?;
    let pay_spk = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x22; 20]].concat());
    let tpl = SpendTemplate::new(
        kind.family(),
        OutPoint::null(),
        100_000,
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: pay_spk,
        }],
    )?
    .with_width(lygos_qsb::spend::EpochWidth::for_kind(kind))
    .with_mode(mode)?;
    let seed = SearchSeed::saved([0x51u8; 32]);

    let job = match &lock {
        VaultLock::Pins(l) => match mode {
            SpendMode::TwoLevel => lygos_qsb::job::pins_epoch_job(l, &tpl, &seed, 0)?,
            SpendMode::Fresh | SpendMode::FreshAligned => {
                lygos_qsb::job::pins_nonce_job(l, &tpl, &seed)?
            }
        },
        VaultLock::TagsH256(l) => match mode {
            SpendMode::TwoLevel => lygos_qsb::job::tags_h256_epoch_job(l, &tpl, &seed, 0)?,
            SpendMode::Fresh | SpendMode::FreshAligned => {
                lygos_qsb::job::tags_h256_nonce_job(l, &tpl, &seed)?
            }
        },
        VaultLock::Legacy(l) => lygos_qsb::job::legacy_nonce_job(l, &tpl, &seed)?,
        VaultLock::LegacyH256(l) => lygos_qsb::job::legacy_h256_nonce_job(l, &tpl, &seed)?,
    };
    Ok(job)
}

fn format_tries_per_sec(tries_per_sec: u64) -> String {
    if tries_per_sec >= 1_000_000_000 {
        let whole = tries_per_sec / 1_000_000_000;
        let frac = (tries_per_sec % 1_000_000_000) / 10_000_000;
        format!("{whole}.{frac:02} G tries/s")
    } else if tries_per_sec >= 1_000_000 {
        let whole = tries_per_sec / 1_000_000;
        let frac = (tries_per_sec % 1_000_000) / 10_000;
        format!("{whole}.{frac:02} M tries/s")
    } else if tries_per_sec >= 1_000 {
        let whole = tries_per_sec / 1_000;
        let frac = (tries_per_sec % 1_000) / 10;
        format!("{whole}.{frac:02} K tries/s")
    } else {
        format!("{tries_per_sec} tries/s")
    }
}

fn run_bench_scan(
    engine: &dyn search::Engine,
    job: &lygos_qsb::job::Job,
    target_tries: u64,
    control: &Control,
) -> Result<(u64, usize, Duration)> {
    // Short warmup compiles/caches GPU pipelines before steady-state timing.
    let warmup_tries = 4_096u64.min(target_tries).min(job.space());
    if warmup_tries > 0 && !control.is_cancelled() {
        let warmup_ctrl = Control::new();
        let _ = engine.scan(job, 0, warmup_tries, &warmup_ctrl)?;
    }

    let started = Instant::now();
    let mut pos = 0u64;
    let mut hits_found = 0usize;
    while pos < target_tries && !control.is_cancelled() {
        let scanned = engine.scan(job, pos, target_tries, control)?;
        hits_found = hits_found.saturating_add(scanned.hits.len());
        let next = scanned.next.clamp(pos, target_tries);
        if scanned.stopped || next == pos {
            pos = next;
            break;
        }
        pos = next;
    }
    Ok((pos, hits_found, started.elapsed()))
}

fn cmd_bench(cli: &Cli, args: &BenchArgs, control: &Control) -> Result<()> {
    if args.gpu_only && cli.no_gpu {
        return Err(RecoverError::InvalidInput(
            "--gpu-only cannot be combined with --no-gpu".to_owned(),
        ));
    }

    let kind: LockKind = args.kind.into();
    let mode: SpendMode = args.mode.into();
    if !mode.allowed_for(kind.family()) {
        return Err(RecoverError::InvalidInput(format!(
            "benchmark mode '{mode}' is not allowed for {} ({:?} family); pass --mode fresh",
            kind.id(),
            kind.family()
        )));
    }
    if let Some(0) = args.tries {
        return Err(RecoverError::InvalidInput(
            "--tries must be at least 1".to_owned(),
        ));
    }

    let mut opts = search::Options::default();
    if args.threads > 0 {
        opts.threads = args.threads;
    }
    opts.check()?;

    let gpu_session = gpu::init_gpu(cli.no_gpu);
    let gpu_summary = gpu_session.active_summary();
    let gpu_active = gpu_session.is_active();

    let (engine, engine_label): (Box<dyn search::Engine>, String) = if args.gpu_only {
        let Some(gpu_eng) = lygos_qsb::gpu::Gpu::registered(opts) else {
            return Err(RecoverError::InvalidInput(format!(
                "--gpu-only requested, but no GPU backend is active ({})",
                gpu_session.status().label()
            )));
        };
        let name = gpu_summary.unwrap_or_else(|| "GPU".to_owned());
        (Box::new(gpu_eng), format!("{name} (GPU-only)"))
    } else if cli.no_gpu || !gpu_active {
        (
            Box::new(search::Cpu(opts)),
            format!("CPU ({} threads)", opts.threads),
        )
    } else {
        let name = gpu_summary.unwrap_or_else(|| "GPU".to_owned());
        (
            lygos_qsb::gpu::engine(opts),
            format!("CPU ({} threads) + {name}", opts.threads),
        )
    };

    let job = build_bench_job(kind, mode)?;
    let default_tries: u64 = if gpu_active && mode == SpendMode::TwoLevel {
        1 << 27
    } else if gpu_active {
        1 << 24
    } else if mode == SpendMode::TwoLevel {
        1 << 23
    } else {
        1 << 21
    };
    let target_tries = args.tries.unwrap_or(default_tries).min(job.space());
    let (tries, hits_found, elapsed) =
        run_bench_scan(engine.as_ref(), &job, target_tries, control)?;
    drop(gpu_session);

    let duration_micros = u64::try_from(elapsed.as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let tries_per_sec = u64::try_from(
        u128::from(tries)
            .saturating_mul(1_000_000)
            .checked_div(u128::from(duration_micros))
            .unwrap_or(0),
    )
    .unwrap_or(u64::MAX);

    let report = BenchReport {
        kind,
        mode: mode.id().to_owned(),
        engine: engine_label,
        threads: if args.gpu_only { 0 } else { opts.threads },
        gpu_only: args.gpu_only,
        tries,
        elapsed_ms,
        tries_per_sec,
        hits_found,
    };

    render_bench_report(&report, cli.json, cli.stdout_style())
}

fn render_bench_report(report: &BenchReport, as_json: bool, style: Style) -> Result<()> {
    if as_json {
        return print_json(report);
    }
    println!(
        "{}  {}",
        style.white_bold("pqsb-recover bench"),
        style.bold(report.kind.id()),
    );
    println!("{}{}", label_col(style, "Mode:", 14), report.mode);
    println!("{}{}", label_col(style, "Engine:", 14), report.engine);
    println!(
        "{}{}",
        label_col(style, "Tries:", 14),
        ui::format_sats_commas(report.tries)
    );
    println!(
        "{}{} ms",
        label_col(style, "Elapsed:", 14),
        ui::format_sats_commas(report.elapsed_ms)
    );
    println!(
        "{}{}",
        label_col(style, "Throughput:", 14),
        style.green_bold(&format_tries_per_sec(report.tries_per_sec))
    );
    Ok(())
}

fn cmd_status(cli: &Cli, _args: &StatusArgs) -> Result<()> {
    if cli.no_state {
        return Err(RecoverError::InvalidInput(
            "cannot inspect local ledger with --no-state; omit --no-state or pass --state-file <PATH>"
                .to_owned(),
        ));
    }

    let ledger = cli.open_ledger()?;
    let network_filter = cli.network.map(Network::from);
    let report = build_status_report(&ledger, network_filter);

    if cli.json {
        return print_json(&report);
    }

    render_status_report(&report, cli.state_file.as_deref(), cli.stdout_style());
    Ok(())
}

fn build_status_report(ledger: &LocalLedger, network_filter: Option<Network>) -> StatusReport {
    let ledger_path = ledger
        .path()
        .map_or_else(|| "<ephemeral>".to_owned(), |p| p.display().to_string());
    let ledger_exists = ledger.path().is_some_and(Path::exists);
    let permissions_ok = ledger.file_permissions_ok();
    let permissions_octal = ledger.file_mode_octal().map(|mode| format!("{mode:04o}"));

    let spent: Vec<StatusSpentSummary> = ledger
        .all_spent()
        .iter()
        .filter(|r| network_filter.is_none_or(|n| r.network == n.label()))
        .map(StatusSpentSummary::from)
        .collect();

    let checkpoints: Vec<StatusCheckpointSummary> = ledger
        .all_checkpoints()
        .iter()
        .filter(|cp| network_filter.is_none_or(|n| cp.network == n.label()))
        .map(StatusCheckpointSummary::from)
        .collect();

    let unbroadcast_count = spent.iter().filter(|r| !r.broadcast).count();

    StatusReport {
        ledger_path,
        ledger_exists,
        permissions_ok,
        permissions_octal,
        network_filter: network_filter.map(|n| n.label().to_owned()),
        spent_count: spent.len(),
        unbroadcast_count,
        checkpoint_count: checkpoints.len(),
        spent,
        checkpoints,
    }
}

fn render_status_report(report: &StatusReport, custom_state_file: Option<&Path>, style: Style) {
    let perm_display = match (report.ledger_exists, report.permissions_ok) {
        (false, _) | (_, None) => style.dim("not created yet"),
        (true, Some(true)) => {
            if let Some(octal) = &report.permissions_octal {
                style.green(&format!("{octal} (OK)"))
            } else {
                style.green("OK")
            }
        }
        (true, Some(false)) => {
            if let Some(octal) = &report.permissions_octal {
                style.yellow_bold(&format!("{octal} (WARNING: permissive — run chmod 0600)"))
            } else {
                style.yellow_bold("WARNING: permissive")
            }
        }
    };

    println!("{} {}", style.bold("Ledger file:"), report.ledger_path);
    println!("{} {perm_display}", style.bold("Permissions:"));
    if let Some(net) = &report.network_filter {
        println!("{} {net}", style.bold("Network filter:"));
    }

    if report.spent.is_empty() && report.checkpoints.is_empty() {
        println!(
            "\n{}",
            style.dim("No spent vaults or paused checkpoints recorded.")
        );
        return;
    }

    render_status_spent_section(report, custom_state_file, style);
    render_status_checkpoints_section(report, style);
}

fn render_status_spent_section(
    report: &StatusReport,
    custom_state_file: Option<&Path>,
    style: Style,
) {
    if report.spent.is_empty() {
        return;
    }

    println!(
        "\n{} ({} total, {} unbroadcast)",
        style.white_bold("Spent / Burned Vaults"),
        report.spent_count,
        report.unbroadcast_count,
    );
    println!(
        "{:<8}  {:<18}  {:>6}  {:<11}  {:<13}  {:<16}  Spend Txid",
        "Network", "Kind", "Index", "Status", "Mode", "ScriptHash",
    );
    println!("{}", style.dim(&"-".repeat(144)));

    for rec in &report.spent {
        let status_badge = if rec.broadcast {
            style.green_bold(&format!("{:<11}", "BROADCAST"))
        } else {
            style.red_bold(&format!("{:<11}", "UNBROADCAST"))
        };
        let hash_prefix: String = rec.script_hash.chars().take(16).collect();
        println!(
            "{:<8}  {:<18}  {:>6}  {}  {:<13}  {:<16}  {}",
            rec.network,
            rec.kind,
            rec.index,
            status_badge,
            rec.spend_mode,
            hash_prefix,
            rec.spend_txid,
        );
    }

    let unbroadcast: Vec<&StatusSpentSummary> =
        report.spent.iter().filter(|r| !r.broadcast).collect();
    if !unbroadcast.is_empty() {
        println!(
            "\n{}",
            style.red_bold("Action required — unbroadcast signed spends")
        );
        println!(
            "{}",
            style.yellow(
                "Do NOT re-grind these vaults. Rebroadcast the exact saved transaction with:"
            )
        );
        let state_flag = custom_state_file
            .map_or_default(|p| format!(" --state-file {}", ui::shell_quote_path(p)));
        for rec in unbroadcast {
            println!(
                "  pqsb-recover --network {}{state_flag} broadcast --kind {} --index {} --script-hash {}",
                rec.network, rec.kind, rec.index, rec.script_hash,
            );
        }
    }
}

fn render_status_checkpoints_section(report: &StatusReport, style: Style) {
    if report.checkpoints.is_empty() {
        return;
    }

    println!(
        "\n{} ({})",
        style.white_bold("Paused Search Checkpoints"),
        report.checkpoint_count,
    );
    println!(
        "{:<8}  {:<18}  {:>6}  {:<13}  {:>14}  {:>14}  {:>10}  Destination",
        "Network", "Kind", "Index", "Mode", "Tries", "Amount sats", "Fee sats",
    );
    println!("{}", style.dim(&"-".repeat(132)));

    for cp in &report.checkpoints {
        println!(
            "{:<8}  {:<18}  {:>6}  {:<13}  {:>14}  {:>14}  {:>10}  {}",
            cp.network,
            cp.kind,
            cp.index,
            cp.spend_mode,
            ui::format_sats_commas(cp.tries),
            ui::format_sats_commas(cp.amount_sats),
            ui::format_sats_commas(cp.fee_sats),
            cp.destination,
        );
    }
    println!(
        "{}",
        style.dim(
            "Re-run the exact same `pqsb-recover spend ...` command (same destination, amount, fee, and mode) to resume."
        )
    );
}

fn cmd_doctor(cli: &Cli, args: &DoctorArgs) -> Result<()> {
    let network = cli.effective_network();
    let checks = vec![
        check_runtime(),
        check_gpu(cli),
        check_lean_certificates(network),
        check_ledger(cli),
        check_chain_backend(cli, network, args.offline),
    ];

    let any_fail = checks.iter().any(|c| c.status == CheckStatus::Fail);
    let report = DoctorReport {
        network,
        offline: args.offline,
        ok: !any_fail,
        checks,
    };

    if cli.json {
        print_json(&report)?;
    } else {
        render_doctor_report(&report, cli.stdout_style());
    }

    if any_fail {
        return Err(RecoverError::DoctorFailed);
    }
    Ok(())
}

fn check_runtime() -> DoctorCheck {
    let version = env!("CARGO_PKG_VERSION");
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let sha_accel = ui::cpu_sha256_acceleration();
    DoctorCheck {
        name: "runtime",
        status: CheckStatus::Pass,
        detail: format!(
            "pqsb-recover v{version} | {os}/{arch} | CPU: {cores} logical core(s) | SHA-256: {sha_accel}"
        ),
    }
}

fn check_gpu(cli: &Cli) -> DoctorCheck {
    match gpu::probe_gpu(cli.no_gpu) {
        GpuStatus::Active { backend, device } => DoctorCheck {
            name: "gpu",
            status: CheckStatus::Pass,
            detail: format!(
                "{device} ({backend}, ABI v{} + parity verified)",
                lygos_qsb::gpu::TABLE_VERSION
            ),
        },
        GpuStatus::DisabledByFlag => DoctorCheck {
            name: "gpu",
            status: CheckStatus::Pass,
            detail: "disabled (--no-gpu, CPU-only mode)".to_owned(),
        },
        GpuStatus::Unavailable { reason } => DoctorCheck {
            name: "gpu",
            status: CheckStatus::Warn,
            detail: format!("GPU unavailable ({reason}); falling back to CPU"),
        },
        GpuStatus::UnsupportedPlatform => DoctorCheck {
            name: "gpu",
            status: CheckStatus::Pass,
            detail: format!(
                "CPU-only on {}/{} (macOS uses Metal; rebuild Linux/Windows with --features vulkan or use release binary for Vulkan GPU)",
                env::consts::OS,
                env::consts::ARCH
            ),
        },
    }
}

fn check_lean_certificates(network: Network) -> DoctorCheck {
    let test_key = [0u8; 32];
    let certified_kinds = [
        LockKind::Tags79H256Turbo,
        LockKind::Tags85H256,
        LockKind::Tags87H256,
        LockKind::Tags80,
        LockKind::Pins80,
    ];
    let mut verified = Vec::with_capacity(certified_kinds.len());
    for kind in certified_kinds {
        match derive_vault_info(&test_key, network, kind, 0) {
            Ok(info) if info.lean_cert_verified => {
                verified.push(format!(
                    "{} ({} B)",
                    kind.id(),
                    ui::format_sats_commas(u64::try_from(info.script_bytes).unwrap_or(u64::MAX)),
                ));
            }
            Ok(info) => {
                return DoctorCheck {
                    name: "lean_certificates",
                    status: CheckStatus::Fail,
                    detail: format!(
                        "unexpected Lean certificate status for {}: {}",
                        kind.id(),
                        info.lean_cert_verified
                    ),
                };
            }
            Err(err) => {
                return DoctorCheck {
                    name: "lean_certificates",
                    status: CheckStatus::Fail,
                    detail: format!("{} Lean certificate check failed: {err}", kind.id()),
                };
            }
        }
    }

    DoctorCheck {
        name: "lean_certificates",
        status: CheckStatus::Pass,
        detail: format!(
            "{} exact Lean byte-certificates verified on {network}",
            verified.join(", "),
        ),
    }
}

fn check_ledger(cli: &Cli) -> DoctorCheck {
    if cli.no_state {
        return DoctorCheck {
            name: "ledger",
            status: CheckStatus::Pass,
            detail: "disabled (--no-state, ephemeral in-memory mode)".to_owned(),
        };
    }

    let path = match &cli.state_file {
        Some(path) => path.clone(),
        None => match LocalLedger::default_path() {
            Ok(p) => p,
            Err(err) => {
                return DoctorCheck {
                    name: "ledger",
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                };
            }
        },
    };

    let ledger = match LocalLedger::open(path.clone()) {
        Ok(l) => l,
        Err(err) => {
            return DoctorCheck {
                name: "ledger",
                status: CheckStatus::Fail,
                detail: err.to_string(),
            };
        }
    };

    let spent = ledger.all_spent().len();
    let unbroadcast = ledger.all_spent().iter().filter(|r| !r.broadcast).count();
    let checkpoints = ledger.all_checkpoints().len();
    let perms_ok = ledger.file_permissions_ok();
    let mode_octal = ledger.file_mode_octal();

    let perm_str = match (perms_ok, mode_octal) {
        (None, _) => "not created yet".to_owned(),
        (Some(true), Some(m)) => format!("{m:04o} (OK)"),
        (Some(true), None) => "OK".to_owned(),
        (Some(false), Some(m)) => format!("{m:04o} (permissive — run chmod 0600)"),
        (Some(false), None) => "permissive".to_owned(),
    };

    let status = if perms_ok == Some(false) || unbroadcast > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };

    let unbcast_note = if unbroadcast > 0 {
        format!(", {unbroadcast} unbroadcast — run `pqsb-recover status`")
    } else {
        String::new()
    };

    DoctorCheck {
        name: "ledger",
        status,
        detail: format!(
            "{} | perms: {perm_str} | spent: {spent}{unbcast_note}, checkpoints: {checkpoints}",
            path.display()
        ),
    }
}

fn check_chain_backend(cli: &Cli, network: Network, offline: bool) -> DoctorCheck {
    if offline {
        return DoctorCheck {
            name: "chain_backend",
            status: CheckStatus::Pass,
            detail: "skipped (--offline)".to_owned(),
        };
    }

    let backend = match cli.build_backend(network) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: "chain_backend",
                status: CheckStatus::Fail,
                detail: err.to_string(),
            };
        }
    };

    if let Err(err) = backend.verify_network(network) {
        return DoctorCheck {
            name: "chain_backend",
            status: CheckStatus::Fail,
            detail: format!("{} ({network}): {err}", backend.name()),
        };
    }

    let f1 = backend.fee_rate(1);
    let f3 = backend.fee_rate(3);
    let f6 = backend.fee_rate(6);

    match (f1, f3, f6) {
        (Ok(r1), Ok(r3), Ok(r6)) => DoctorCheck {
            name: "chain_backend",
            status: CheckStatus::Pass,
            detail: format!(
                "{} ({network}, genesis verified) | fees: 1b={r1}, 3b={r3}, 6b={r6} sat/vB",
                backend.name(),
            ),
        },
        (r1, r3, r6) => {
            let fmt = |res: Result<u64>| -> String {
                res.map_or_else(|_| "n/a".to_owned(), |r| format!("{r}"))
            };
            DoctorCheck {
                name: "chain_backend",
                status: CheckStatus::Warn,
                detail: format!(
                    "{} ({network}, genesis verified) | fee estimates partial: 1b={}, 3b={}, 6b={} sat/vB",
                    backend.name(),
                    fmt(r1),
                    fmt(r3),
                    fmt(r6),
                ),
            }
        }
    }
}

fn render_doctor_report(report: &DoctorReport, style: Style) {
    let mode_tag = if report.offline {
        format!(" {}", style.yellow_bold("[OFFLINE]"))
    } else {
        String::new()
    };
    println!(
        "{}  {}{mode_tag}\n",
        style.white_bold("pqsb-recover doctor"),
        style.network_badge(report.network),
    );

    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => style.green_bold("[PASS]"),
            CheckStatus::Warn => style.yellow_bold("[WARN]"),
            CheckStatus::Fail => style.red_bold("[FAIL]"),
        };
        println!(
            "  {badge} {} {}",
            label_col(style, check.name, 18),
            check.detail
        );
    }

    println!();
    if report.ok {
        let has_warn = report.checks.iter().any(|c| c.status == CheckStatus::Warn);
        if has_warn {
            println!(
                "{}",
                style.yellow_bold("Doctor completed with warnings (review items above).")
            );
        } else {
            println!("{}", style.green_bold("All checks passed."));
        }
    } else {
        println!(
            "{}",
            style.red_bold("Doctor failed: resolve failed checks above before recovery.")
        );
    }
}

fn build_spend_request(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    destination: String,
    mode: SpendMode,
    vout_filter: Option<(Txid, u32)>,
    offline_utxo: Option<OfflineUtxoFile>,
) -> SpendRequest {
    let kind: LockKind = args.kind.into();
    let dry_run = args.dry_run || offline_utxo.is_some();
    SpendRequest {
        network,
        kind,
        index: args.index,
        destination,
        change_address: args.change_to.clone(),
        send_sats: args.amount_sats,
        fee_rate_sat_vb: args.fee_rate,
        fee_sats: args.fee_sats,
        target_blocks: args.target_blocks,
        mode,
        truc: args.truc,
        vout_filter,
        threads: args.threads,
        no_gpu: cli.no_gpu,
        dry_run,
        allow_burned_override: args.allow_burned,
        allow_multi_utxo_override: args.allow_multi_utxo,
        allow_unknown_history_override: args.allow_unknown_history,
        allow_high_fee_override: args.allow_high_fee,
        offline_utxo,
        save_offline_utxo_to: None,
    }
}

fn confirm_spend_if_interactive(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    review: &SpendReview,
    gpu_engine: Option<&str>,
    stderr_style: Style,
) -> Result<bool> {
    if !ui::is_interactive_tty() || args.yes || cli.json || cli.seed_stdin {
        return Ok(true);
    }
    let card = render_review_card_for_spend(review, gpu_engine, stderr_style);
    eprintln!("\n{card}\n");
    let confirm_prompt = if review.dry_run {
        "Grind and sign PQSB spend (offline/dry-run, no broadcast)?"
    } else if network == Network::Mainnet {
        "Broadcast ONE-TIME PQSB spend on MAINNET? [y/N]: "
    } else {
        "Grind and broadcast ONE-TIME PQSB spend? [y/N]: "
    };
    ui::confirm_default_no(confirm_prompt, stderr_style)
}

struct SpendTransports {
    backend: Option<Box<dyn ChainBackend>>,
    relay: Option<SlipstreamRelay>,
}

fn build_spend_transports(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    kind: LockKind,
    is_offline: bool,
    dry_run: bool,
) -> Result<SpendTransports> {
    if is_offline {
        return Ok(SpendTransports {
            backend: None,
            relay: None,
        });
    }
    Ok(SpendTransports {
        backend: Some(cli.build_backend(network)?),
        relay: build_relay_if_needed(
            cli,
            args.slipstream_url.as_deref(),
            args.slipstream_api_key_env.as_deref(),
            network,
            kind,
            dry_run,
        )?,
    })
}

fn init_spend_gpu_session(cli: &Cli, stderr_style: Style) -> gpu::GpuSession {
    let session = gpu::init_gpu(cli.no_gpu);
    if !cli.json && !cli.quiet {
        if let GpuStatus::Unavailable { reason } = session.status() {
            eprintln!(
                "{} GPU unavailable ({reason}); falling back to CPU-only signing.",
                stderr_style.yellow("Note:")
            );
        }
    }
    session
}

fn load_offline_utxo_entry(
    cli: &Cli,
    args: &SpendArgs,
    kind: LockKind,
    offline_path: &Path,
) -> Result<(Network, OfflineUtxoFile)> {
    let bundle = OfflineUtxoBundle::read_any(offline_path)?;
    let bundle_net = Network::from_label(&bundle.network)?;
    if let Some(req_net) = cli
        .network
        .map(Network::from)
        .filter(|&net| net != bundle_net)
    {
        return Err(RecoverError::NetworkMismatch(format!(
            "offline UTXO file '{}' is for {bundle_net}, but --network requested {req_net}",
            offline_path.display()
        )));
    }

    let mut matching: Vec<OfflineUtxoFile> = bundle
        .utxos
        .into_iter()
        .filter(|entry| {
            entry.network == bundle_net.label()
                && entry.kind == kind.id()
                && entry.index == args.index
        })
        .collect();

    if matching.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "offline UTXO file '{}' does not contain an entry for {}/{}/{}",
            offline_path.display(),
            bundle_net.label(),
            kind.id(),
            args.index
        )));
    }

    if matching.len() > 1 {
        return Err(RecoverError::SafetyCheck(format!(
            "offline UTXO file '{}' contains {} duplicate entries for {}/{}/{}",
            offline_path.display(),
            matching.len(),
            bundle_net.label(),
            kind.id(),
            args.index
        )));
    }

    let sole = matching.pop().ok_or_else(|| {
        RecoverError::SafetyCheck("unexpected empty offline UTXO match".to_owned())
    })?;
    Ok((bundle_net, sole))
}

fn persist_single_spend_output(
    out_path: &Path,
    result: &SpendResult,
    script_hash: String,
) -> Result<(String, bool)> {
    if is_raw_hex_path(out_path) {
        let sha256 = write_raw_tx_hex_atomic(out_path, &result.raw_tx_hex)?;
        Ok((sha256, true))
    } else {
        let entry = build_signed_spend_entry(result, script_hash)?;
        let file = SignedSpendFile {
            version: SIGNED_SPEND_VERSION,
            network: result.network.label().to_owned(),
            spends: vec![entry],
        };
        let sha256 = file.write_to_atomic(out_path)?;
        Ok((sha256, false))
    }
}

fn print_saved_spend_summary(
    out_path: &Path,
    sha256: &str,
    is_raw_hex: bool,
    result: &SpendResult,
    style: Style,
) {
    let quoted = ui::shell_quote_path(out_path);
    println!();
    println!(
        "{} {}",
        label_col(style, "Saved to:", 15),
        out_path.display()
    );
    println!("{}{sha256}", label_col(style, "SHA-256:", 15));
    let cmd = if is_raw_hex {
        format!(
            "pqsb-recover --network {} broadcast --kind {} --raw-tx {quoted}",
            result.network.label(),
            result.kind.id(),
        )
    } else {
        format!("pqsb-recover broadcast --file {quoted}")
    };
    println!(
        "{}\n  {cmd}",
        style.white_bold("Broadcast on the online machine:"),
    );
    if result.kind.family() == Family::Legacy {
        println!(
            "  {}",
            style.dim(&format!(
                "Note: {} is a nonstandard bare script (add --slipstream-url / --slipstream-api-key-env for MARA Slipstream).",
                result.kind.id()
            ))
        );
    }
}

fn emit_spend_outputs(
    cli: &Cli,
    args: &SpendArgs,
    result: &SpendResult,
    prepared_script_hash: String,
) -> Result<()> {
    let saved = args
        .out
        .as_deref()
        .map(|out_path| {
            persist_single_spend_output(out_path, result, prepared_script_hash)
                .map(|(sha256, is_raw_hex)| (out_path, sha256, is_raw_hex))
        })
        .transpose()?;

    if cli.json {
        print_json(result)?;
        if let Some((out_path, sha256, _)) = saved {
            if !cli.quiet {
                eprintln!(
                    "Saved signed transaction to {} (SHA-256: {sha256})",
                    out_path.display()
                );
            }
        }
        return Ok(());
    }

    let style = cli.stdout_style();
    print_spend_result_styled(result, style);
    if let Some((out_path, sha256, is_raw_hex)) = saved {
        print_saved_spend_summary(out_path, &sha256, is_raw_hex, result, style);
    }
    if args.qr {
        let stderr_style = cli.stderr_style();
        if result.kind.family() == Family::Legacy && !cli.quiet {
            eprintln!(
                "\n{} {} spends are nonstandard (~10 KB bare script) and cannot be broadcast via Sparrow/Nunchuk P2P; submit to a miner via signed.json / MARA Slipstream.",
                stderr_style.yellow_bold("WARNING:"),
                result.kind.id(),
            );
        }
        let raw_bytes = hex::decode(&result.raw_tx_hex).map_err(|e| {
            RecoverError::SafetyCheck(format!("internal raw_tx_hex decode failed: {e}"))
        })?;
        let label = format!("{} #{}", result.kind.id(), result.index);
        qr::display_bbqr_tx_styled(
            &raw_bytes,
            &label,
            ui::is_interactive_tty(),
            stderr_style.is_enabled(),
        )?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "helper encapsulates spend execution with prepared state, transports, ledger, and progress controls"
)]
fn run_prepared_cli_spend(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    kind: LockKind,
    mode: SpendMode,
    is_offline: bool,
    prepared: crate::spend::PreparedSpend,
    transports: &SpendTransports,
    ledger: &mut LocalLedger,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<SpendResult> {
    let stderr_style = cli.stderr_style();
    let gpu_session = init_spend_gpu_session(cli, stderr_style);
    let gpu_summary = gpu_session.active_summary();

    if !confirm_spend_if_interactive(
        cli,
        args,
        network,
        prepared.review(),
        gpu_summary.as_deref(),
        stderr_style,
    )? {
        drop(prepared);
        drop(gpu_session);
        return Err(RecoverError::Cancelled);
    }

    announce_spend_start(
        cli,
        is_offline,
        args.dry_run,
        network,
        kind,
        args.index,
        mode,
        gpu_summary.as_deref(),
    );

    let progress_cfg = GrindProgressConfig {
        enabled: !cli.json && !cli.quiet,
        style: stderr_style,
        kind,
        index: args.index,
        mode,
        threads: prepared.review().threads,
        gpu_active: gpu_session.is_active(),
        resumed_tries: prepared.resume_done(),
        done_before: control.done(),
        search_active: Some(search_active),
    };

    let result = ui::with_grind_progress(progress_cfg, control, || {
        execute_prepared_spend(
            prepared,
            transports.backend.as_deref(),
            transports.relay.as_ref(),
            ledger,
            control,
            Some(search_active),
        )
    })?;
    drop(gpu_session);
    Ok(result)
}

fn cmd_spend(
    cli: &Cli,
    args: &SpendArgs,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<()> {
    if args.qr && cli.json {
        return Err(RecoverError::InvalidInput(
            "--qr cannot be combined with --json".to_owned(),
        ));
    }
    if args.offline_utxo.is_some() {
        reject_online_flags_for_offline(
            cli,
            args.slipstream_url.as_deref(),
            args.slipstream_api_key_env.as_deref(),
        )?;
    }

    let kind: LockKind = args.kind.into();
    let vout_filter = args.outpoint.as_deref().map(parse_outpoint).transpose()?;

    if let Some(save_path) = &args.save_offline_utxo {
        let network = cli.effective_network();
        return cmd_save_offline_utxo(cli, args, network, kind, vout_filter, save_path);
    }

    let destination = args.to.clone().ok_or_else(|| {
        RecoverError::InvalidInput(
            "--to <ADDRESS> is required for spending (omit only when using --save-offline-utxo)"
                .to_owned(),
        )
    })?;

    let mode = default_spend_mode(args.mode);
    let (network, offline_utxo) = if let Some(offline_path) = &args.offline_utxo {
        let (net, entry) = load_offline_utxo_entry(cli, args, kind, offline_path)?;
        (net, Some(entry))
    } else {
        (cli.effective_network(), None)
    };

    let is_offline = offline_utxo.is_some();
    let dry_run = args.dry_run || is_offline;
    let transports = build_spend_transports(cli, args, network, kind, is_offline, dry_run)?;

    let mut ledger = cli.open_ledger()?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    if !cli.json && !cli.quiet {
        eprintln!("{}", format_seed_loaded_line(&seed, cli.stderr_style()));
    }

    let req = build_spend_request(
        cli,
        args,
        network,
        destination,
        mode,
        vout_filter,
        offline_utxo,
    );
    let prepared = prepare_spend(
        seed.slip21_key(),
        &req,
        transports.backend.as_deref(),
        transports.relay.as_ref(),
        &mut ledger,
    )?;
    let prepared_script_hash = prepared.review().script_hash.clone();

    let result = run_prepared_cli_spend(
        cli,
        args,
        network,
        kind,
        mode,
        is_offline,
        prepared,
        &transports,
        &mut ledger,
        control,
        search_active,
    )?;

    emit_spend_outputs(cli, args, &result, prepared_script_hash)
}

fn default_spend_mode(explicit: Option<SpendModeArg>) -> SpendMode {
    explicit.map_or(SpendMode::Fresh, Into::into)
}

enum BroadcastTransport {
    Standard(Box<dyn ChainBackend>),
    Slipstream(SlipstreamRelay),
}

impl BroadcastTransport {
    fn description(&self) -> String {
        match self {
            Self::Standard(backend) => match backend.name() {
                "esplora" => "Esplora".to_owned(),
                "bitcoin-rpc" => "Bitcoin Core RPC".to_owned(),
                other => other.to_owned(),
            },
            Self::Slipstream(relay) => format!("MARA Slipstream ({})", relay.origin()),
        }
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(Txid, String)> {
        let expected_txid = tx.compute_txid();
        let (submitted, via) = match self {
            Self::Standard(backend) => {
                let txid = backend.broadcast_standard(tx)?;
                (txid, backend.name().to_owned())
            }
            Self::Slipstream(relay) => {
                let txid = relay.submit_tx(tx)?;
                (txid, format!("slipstream ({})", relay.origin()))
            }
        };
        if submitted != expected_txid {
            return Err(RecoverError::SafetyCheck(format!(
                "broadcast transport returned txid {submitted}, expected {expected_txid}"
            )));
        }
        Ok((submitted, via))
    }
}

fn build_broadcast_transport(
    cli: &Cli,
    args: &BroadcastArgs,
    network: Network,
    kind: LockKind,
) -> Result<BroadcastTransport> {
    match kind.family() {
        Family::Pins => {
            let backend = cli.build_backend(network)?;
            backend.verify_network(network)?;
            Ok(BroadcastTransport::Standard(backend))
        }
        Family::Legacy => {
            let relay = build_relay_if_needed(
                cli,
                args.slipstream_url.as_deref(),
                args.slipstream_api_key_env.as_deref(),
                network,
                kind,
                false,
            )?
            .ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "broadcasting a {} spend requires a Slipstream relay",
                    kind.id()
                ))
            })?;
            relay.verify_chain()?;
            Ok(BroadcastTransport::Slipstream(relay))
        }
    }
}

fn load_ledger_tx_for_broadcast(
    cli: &Cli,
    args: &BroadcastArgs,
    network: Network,
    kind: LockKind,
) -> Result<(LocalLedger, u32, String, Transaction)> {
    let index = args.index.ok_or_else(|| {
        RecoverError::InvalidInput(
            "pass either --raw-tx <HEX_OR_FILE> or --index <N> to broadcast from the local ledger"
                .to_owned(),
        )
    })?;
    if cli.no_state {
        return Err(RecoverError::InvalidInput(
            "cannot look up a saved spend with --no-state; pass --raw-tx <HEX_OR_FILE> instead"
                .to_owned(),
        ));
    }

    let ledger = cli.open_ledger()?;
    let record = select_ledger_record_for_broadcast(
        &ledger,
        network,
        kind,
        index,
        args.script_hash.as_deref(),
    )?
    .clone();

    let raw_bytes = hex::decode(record.raw_tx_hex.trim()).map_err(|e| {
        RecoverError::Ledger(format!(
            "corrupt raw_tx_hex in ledger for {}/{}/{index}: {e}",
            network.label(),
            kind.id()
        ))
    })?;
    let tx: Transaction = bitcoin::consensus::deserialize(&raw_bytes).map_err(|e| {
        RecoverError::Ledger(format!(
            "failed to deserialize saved transaction for {}/{}/{index}: {e}",
            network.label(),
            kind.id()
        ))
    })?;
    let expected_txid = tx.compute_txid();
    if expected_txid.to_string() != record.spend_txid {
        return Err(RecoverError::SafetyCheck(format!(
            "saved ledger raw_tx_hex computes txid {expected_txid}, but ledger recorded {}",
            record.spend_txid
        )));
    }

    Ok((ledger, index, record.script_hash, tx))
}

fn cmd_broadcast(cli: &Cli, args: &BroadcastArgs) -> Result<()> {
    if let Some(file_path) = &args.file {
        return cmd_broadcast_file(cli, args, file_path);
    }

    let network = cli.effective_network();
    let kind: LockKind = args
        .kind
        .ok_or_else(|| {
            RecoverError::InvalidInput("--kind is required unless --file is specified".to_owned())
        })?
        .into();
    if kind.family() != Family::Legacy
        && (args.slipstream_url.is_some() || args.slipstream_api_key_env.is_some())
    {
        return Err(RecoverError::InvalidInput(format!(
            "--slipstream-url and --slipstream-api-key-env apply only to legacy-124 / legacy-124-h256 spends, not {}",
            kind.id()
        )));
    }

    if let Some(raw_tx_arg) = &args.raw_tx {
        let tx = parse_tx_hex_or_file(raw_tx_arg, "raw-tx")?;
        let transport = build_broadcast_transport(cli, args, network, kind)?;
        confirm_broadcast_if_interactive(cli, args, network, kind, &tx, &transport)?;
        let (txid, broadcast_via) = transport.broadcast(&tx)?;
        let out = BroadcastOutput {
            network,
            kind,
            index: None,
            script_hash: None,
            txid,
            broadcast: true,
            broadcast_via,
            ledger_updated: false,
        };
        return render_broadcast_output(&out, cli.json, cli.stdout_style());
    }

    let (mut ledger, index, script_hash, tx) =
        load_ledger_tx_for_broadcast(cli, args, network, kind)?;
    let transport = build_broadcast_transport(cli, args, network, kind)?;
    confirm_broadcast_if_interactive(cli, args, network, kind, &tx, &transport)?;
    let (txid, broadcast_via) = transport.broadcast(&tx)?;
    ledger.mark_broadcast(network, kind, index, &script_hash, &txid.to_string())?;

    let out = BroadcastOutput {
        network,
        kind,
        index: Some(index),
        script_hash: Some(script_hash),
        txid,
        broadcast: true,
        broadcast_via,
        ledger_updated: true,
    };
    render_broadcast_output(&out, cli.json, cli.stdout_style())
}

fn confirm_broadcast_file_if_interactive(
    cli: &Cli,
    args: &BroadcastArgs,
    file_network: Network,
    decoded: &[(SignedSpendEntry, LockKind, Transaction)],
    std_transport: Option<&BroadcastTransport>,
    legacy_transport: Option<&BroadcastTransport>,
) -> Result<()> {
    if !ui::is_interactive_tty() || args.yes || cli.json {
        return Ok(());
    }
    let style = cli.stderr_style();
    let total = decoded.len();
    for (idx, (entry, kind, tx)) in decoded.iter().enumerate() {
        let transport_desc = match kind.family() {
            Family::Pins => std_transport.map_or_default(BroadcastTransport::description),
            Family::Legacy => legacy_transport.map_or_default(BroadcastTransport::description),
        };
        if total > 1 {
            eprintln!(
                "\n{}",
                style.white_bold(&format!(
                    "--- Signed Spend {}/{total} ({} #{}) ---",
                    idx.saturating_add(1),
                    entry.kind,
                    entry.index,
                ))
            );
        } else {
            eprintln!();
        }
        let review = format_broadcast_review(file_network, *kind, tx, &transport_desc, style);
        eprintln!("{review}");
    }
    eprintln!();
    if !ui::confirm_default_no(
        &format!("Broadcast {total} signed transaction(s) now?"),
        style,
    )? {
        return Err(RecoverError::Cancelled);
    }
    Ok(())
}

type DecodedSignedSpend = (SignedSpendEntry, LockKind, Transaction);

fn decode_signed_spend_file(
    cli: &Cli,
    file_path: &Path,
) -> Result<(Network, Vec<DecodedSignedSpend>)> {
    let signed_file = SignedSpendFile::read_and_verify(file_path)?;
    let file_network = Network::from_label(&signed_file.network)?;
    if let Some(req_net) = cli
        .network
        .map(Network::from)
        .filter(|&net| net != file_network)
    {
        return Err(RecoverError::NetworkMismatch(format!(
            "signed spend file '{}' is for {file_network}, but --network requested {req_net}",
            file_path.display()
        )));
    }

    let mut decoded = Vec::with_capacity(signed_file.spends.len());
    for entry in signed_file.spends {
        let kind = LockKind::from_id(&entry.kind)?;
        let raw_bytes = hex::decode(&entry.raw_tx_hex).map_err(|e| {
            RecoverError::SafetyCheck(format!("invalid raw_tx_hex in signed spend file: {e}"))
        })?;
        let tx: Transaction = bitcoin::consensus::deserialize(&raw_bytes).map_err(|e| {
            RecoverError::SafetyCheck(format!("failed to deserialize signed spend tx: {e}"))
        })?;
        decoded.push((entry, kind, tx));
    }

    Ok((file_network, decoded))
}

fn build_file_broadcast_transports(
    cli: &Cli,
    args: &BroadcastArgs,
    file_network: Network,
    decoded: &[DecodedSignedSpend],
) -> Result<(Option<BroadcastTransport>, Option<BroadcastTransport>)> {
    let has_pins = decoded
        .iter()
        .any(|(_, kind, _)| kind.family() == Family::Pins);
    let has_legacy = decoded
        .iter()
        .any(|(_, kind, _)| kind.family() == Family::Legacy);

    if !has_legacy && (args.slipstream_url.is_some() || args.slipstream_api_key_env.is_some()) {
        return Err(RecoverError::InvalidInput(
            "--slipstream-url and --slipstream-api-key-env apply only to legacy-124 / legacy-124-h256 spends, but the signed spend file contains no legacy entries"
                .to_owned(),
        ));
    }

    let std_transport = if has_pins {
        Some(build_broadcast_transport(
            cli,
            args,
            file_network,
            LockKind::Tags80,
        )?)
    } else {
        None
    };
    let legacy_transport = if has_legacy {
        Some(build_broadcast_transport(
            cli,
            args,
            file_network,
            LockKind::Legacy124,
        )?)
    } else {
        None
    };
    Ok((std_transport, legacy_transport))
}

fn print_partial_broadcast_summary_stderr(
    total: usize,
    results: &[BroadcastOutput],
    failed: &SignedSpendEntry,
    remaining: &[DecodedSignedSpend],
    style: Style,
) {
    eprintln!(
        "\n{} {} of {total} transaction(s) were ALREADY broadcast before failure:",
        style.red_bold("PARTIAL BROADCAST:"),
        results.len(),
    );
    for item in results {
        let idx_str = item.index.map_or_default(|i| format!(" #{i}"));
        eprintln!(
            "  {} {}{idx_str}: {} (via {})",
            style.green_bold("[BROADCAST]"),
            item.kind.id(),
            item.txid,
            item.broadcast_via,
        );
    }
    eprintln!(
        "  {} {} #{}: {}",
        style.red_bold("[FAILED]   "),
        failed.kind,
        failed.index,
        failed.txid,
    );
    for (entry, _, _) in remaining {
        eprintln!(
            "  {} {} #{}: {}",
            style.yellow_bold("[PENDING]  "),
            entry.kind,
            entry.index,
            entry.txid,
        );
    }
    eprintln!(
        "{}",
        style.yellow("Do NOT re-grind already-broadcast vaults; only retry the failed/pending transaction(s).")
    );
}

fn enrich_partial_broadcast_error(
    err: &RecoverError,
    results: &[BroadcastOutput],
    failed: &SignedSpendEntry,
    remaining: &[DecodedSignedSpend],
) -> RecoverError {
    let succeeded_list = results
        .iter()
        .map(|r| {
            let idx_str = r.index.map_or_default(|i| format!(" #{i}"));
            format!(
                "{}{idx_str} txid {} (via {})",
                r.kind.id(),
                r.txid,
                r.broadcast_via
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    let pending_suffix = if remaining.is_empty() {
        String::new()
    } else {
        let rem_list = remaining
            .iter()
            .map(|(e, _, _)| format!("{} #{} txid {}", e.kind, e.index, e.txid))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" Not attempted ({}): {rem_list}.", remaining.len())
    };

    let detail = format!(
        "partial broadcast failure on {} #{} (txid {}): {err}. Already broadcast ({}): {succeeded_list}.{pending_suffix} Do NOT re-grind already-broadcast vaults.",
        failed.kind,
        failed.index,
        failed.txid,
        results.len(),
    );

    match err {
        RecoverError::Relay(_) => RecoverError::Relay(detail),
        RecoverError::SafetyCheck(_) => RecoverError::SafetyCheck(detail),
        _ => RecoverError::Chain(detail),
    }
}

fn broadcast_single_decoded_entry(
    file_network: Network,
    entry: &SignedSpendEntry,
    kind: LockKind,
    tx: &Transaction,
    std_transport: Option<&BroadcastTransport>,
    legacy_transport: Option<&BroadcastTransport>,
) -> Result<BroadcastOutput> {
    let transport = match kind.family() {
        Family::Pins => std_transport,
        Family::Legacy => legacy_transport,
    }
    .ok_or_else(|| {
        RecoverError::SafetyCheck(format!("missing broadcast transport for {}", kind.id()))
    })?;
    let (txid, broadcast_via) = transport.broadcast(tx)?;
    if txid.to_string() != entry.txid {
        return Err(RecoverError::SafetyCheck(format!(
            "broadcast transport returned txid {txid}, expected signed spend file txid {}",
            entry.txid
        )));
    }
    Ok(BroadcastOutput {
        network: file_network,
        kind,
        index: Some(entry.index),
        script_hash: Some(entry.script_hash.clone()),
        txid,
        broadcast: true,
        broadcast_via,
        ledger_updated: false,
    })
}

fn cmd_broadcast_file(cli: &Cli, args: &BroadcastArgs, file_path: &Path) -> Result<()> {
    let (file_network, decoded) = decode_signed_spend_file(cli, file_path)?;
    let (std_transport, legacy_transport) =
        build_file_broadcast_transports(cli, args, file_network, &decoded)?;

    confirm_broadcast_file_if_interactive(
        cli,
        args,
        file_network,
        &decoded,
        std_transport.as_ref(),
        legacy_transport.as_ref(),
    )?;

    let mut results = Vec::with_capacity(decoded.len());
    for (idx, (entry, kind, tx)) in decoded.iter().enumerate() {
        match broadcast_single_decoded_entry(
            file_network,
            entry,
            *kind,
            tx,
            std_transport.as_ref(),
            legacy_transport.as_ref(),
        ) {
            Ok(out) => results.push(out),
            Err(err) if !results.is_empty() => {
                let remaining = decoded.get(idx.saturating_add(1)..).unwrap_or_default();
                if !cli.json {
                    print_partial_broadcast_summary_stderr(
                        decoded.len(),
                        &results,
                        entry,
                        remaining,
                        cli.stderr_style(),
                    );
                }
                return Err(enrich_partial_broadcast_error(
                    &err, &results, entry, remaining,
                ));
            }
            Err(err) => return Err(err),
        }
    }

    render_broadcast_file_output(
        file_path,
        file_network,
        &results,
        cli.json,
        cli.stdout_style(),
    )
}

fn render_broadcast_file_output(
    file_path: &Path,
    network: Network,
    results: &[BroadcastOutput],
    as_json: bool,
    style: Style,
) -> Result<()> {
    if as_json {
        let out = BroadcastFileOutput {
            network,
            broadcast_count: results.len(),
            results: results.to_vec(),
        };
        return print_json(&out);
    }

    println!(
        "{} {} verified signed transaction(s) from {} ({})",
        style.green_bold("Broadcast"),
        results.len(),
        file_path.display(),
        style.network_badge(network),
    );
    for (idx, item) in results.iter().enumerate() {
        let num = idx.saturating_add(1);
        let idx_str = item.index.map_or_default(|i| format!(" #{i}"));
        println!("\n  [{num}] {}{idx_str}", style.bold(item.kind.id()));
        println!(
            "      {}{}",
            label_col(style, "Broadcast txid:", 16),
            style.green_bold(&item.txid.to_string()),
        );
        println!(
            "      {}{}",
            label_col(style, "Broadcast via:", 16),
            item.broadcast_via,
        );
        if let Some(url) = ui::explorer_tx_url(item.network, &item.txid) {
            println!(
                "      {}{}",
                label_col(style, "Explorer:", 16),
                style.cyan(&url),
            );
        }
    }
    Ok(())
}

fn format_broadcast_review(
    network: Network,
    kind: LockKind,
    tx: &Transaction,
    transport_desc: &str,
    style: Style,
) -> String {
    let txid = tx.compute_txid();
    let vsize = u64::try_from(tx.vsize()).unwrap_or(u64::MAX);

    let mut payment_outputs: Vec<(String, u64)> = Vec::new();
    let mut op_return_count = 0usize;
    let mut total_payment_sats = 0u64;

    for out in &tx.output {
        let sats = out.value.to_sat();
        if sats == 0 && out.script_pubkey.is_op_return() {
            op_return_count = op_return_count.saturating_add(1);
        } else if lygos_qsb::truc::is_p2a(&out.script_pubkey) {
            total_payment_sats = total_payment_sats.saturating_add(sats);
            payment_outputs.push(("P2A CPFP anchor (OP_1 <0x4e73>)".to_owned(), sats));
        } else {
            let dest = Address::from_script(&out.script_pubkey, network.address_network())
                .map_or_else(
                    |_| format!("non-address script ({} bytes)", out.script_pubkey.len()),
                    |addr| addr.to_string(),
                );
            total_payment_sats = total_payment_sats.saturating_add(sats);
            payment_outputs.push((dest, sats));
        }
    }

    let payment_word = if payment_outputs.len() == 1 {
        "payment"
    } else {
        "payments"
    };
    let op_return_suffix = match op_return_count {
        0 => String::new(),
        1 => " (+ 1 OP_RETURN nonce output)".to_owned(),
        n => format!(" (+ {n} OP_RETURN outputs)"),
    };

    let mut lines = vec![
        style.white_bold("Broadcast Transaction Review"),
        format!("  Network:   {}", style.network_badge(network)),
        format!("  Kind:      {}", style.bold(kind.id())),
        format!("  Txid:      {txid}"),
        format!("  Vsize:     {} vB", ui::format_sats_commas(vsize)),
        format!(
            "  Outputs:   {} {payment_word} ({}){op_return_suffix}",
            payment_outputs.len(),
            ui::format_sats_btc(total_payment_sats),
        ),
    ];
    for (idx, (dest, sats)) in payment_outputs.iter().enumerate() {
        let num = idx.saturating_add(1);
        lines.push(format!(
            "    [{num}] {}  {}",
            style.cyan_bold(dest),
            style.green_bold(&ui::format_sats_btc(*sats)),
        ));
    }
    lines.push(format!("  Transport: {transport_desc}"));
    lines.join("\n")
}

fn confirm_broadcast_if_interactive(
    cli: &Cli,
    args: &BroadcastArgs,
    network: Network,
    kind: LockKind,
    tx: &Transaction,
    transport: &BroadcastTransport,
) -> Result<()> {
    if !ui::is_interactive_tty() || args.yes || cli.json {
        return Ok(());
    }
    let style = cli.stderr_style();
    let review = format_broadcast_review(network, kind, tx, &transport.description(), style);
    eprintln!("\n{review}\n");

    if !ui::confirm_default_no("Broadcast this signed transaction now?", style)? {
        return Err(RecoverError::Cancelled);
    }
    Ok(())
}

fn select_ledger_record_for_broadcast<'a>(
    ledger: &'a LocalLedger,
    network: Network,
    kind: LockKind,
    index: u32,
    script_hash_filter: Option<&str>,
) -> Result<&'a SpentVaultRecord> {
    let matches = ledger.find_spent_by_slot(network, kind, index);
    if matches.is_empty() {
        return Err(RecoverError::Ledger(format!(
            "no saved spend found in local ledger for {}/{}/{index}",
            network.label(),
            kind.id()
        )));
    }

    let filtered: Vec<&SpentVaultRecord> = if let Some(raw_hash) = script_hash_filter {
        let trimmed = raw_hash.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RecoverError::InvalidInput(
                "--script-hash must be 64 hexadecimal characters".to_owned(),
            ));
        }
        let target = trimmed.to_ascii_lowercase();
        let by_hash: Vec<_> = matches
            .into_iter()
            .filter(|r| r.script_hash.eq_ignore_ascii_case(&target))
            .collect();
        if by_hash.is_empty() {
            return Err(RecoverError::Ledger(format!(
                "no saved spend found in local ledger for {}/{}/{index} with script_hash {target}",
                network.label(),
                kind.id()
            )));
        }
        by_hash
    } else {
        let mut distinct_hashes: Vec<&str> = Vec::new();
        for rec in &matches {
            if !distinct_hashes.contains(&rec.script_hash.as_str()) {
                distinct_hashes.push(rec.script_hash.as_str());
            }
        }
        if distinct_hashes.len() > 1 {
            return Err(RecoverError::InvalidInput(format!(
                "multiple saved vaults share {}/{}/{index} (different seeds/passphrases); pass --script-hash <HEX> to choose one of: {}",
                network.label(),
                kind.id(),
                distinct_hashes.join(", ")
            )));
        }
        matches
    };

    filtered
        .iter()
        .rev()
        .find(|r| !r.broadcast)
        .or_else(|| filtered.last())
        .copied()
        .ok_or_else(|| {
            RecoverError::Ledger(format!(
                "no saved spend found in local ledger for {}/{}/{index}",
                network.label(),
                kind.id()
            ))
        })
}

fn label_col(style: Style, label: &str, width: usize) -> String {
    style.bold(&format!("{label:<width$}"))
}

fn render_broadcast_output(out: &BroadcastOutput, as_json: bool, style: Style) -> Result<()> {
    if as_json {
        return print_json(out);
    }
    println!(
        "{}{}",
        label_col(style, "Network:", 16),
        style.network_badge(out.network)
    );
    println!("{}{}", label_col(style, "Kind:", 16), out.kind);
    if let Some(index) = out.index {
        println!("{}{index}", label_col(style, "Index:", 16));
    }
    if let Some(script_hash) = &out.script_hash {
        println!("{}{script_hash}", label_col(style, "Script hash:", 16));
    }
    println!(
        "{}{}",
        label_col(style, "Broadcast txid:", 16),
        style.green_bold(&out.txid.to_string())
    );
    println!(
        "{}{}",
        label_col(style, "Broadcast via:", 16),
        out.broadcast_via
    );
    if let Some(url) = ui::explorer_tx_url(out.network, &out.txid) {
        println!("{}{}", label_col(style, "Explorer:", 16), style.cyan(&url));
    }
    if out.ledger_updated {
        println!(
            "{}{}",
            label_col(style, "Ledger updated:", 16),
            style.green("YES (broadcast=true)")
        );
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "status announcement formats the spend target, mode, and optional GPU engine"
)]
fn announce_spend_start(
    cli: &Cli,
    is_offline: bool,
    explicit_dry_run: bool,
    network: Network,
    kind: LockKind,
    index: u32,
    mode: SpendMode,
    gpu_engine: Option<&str>,
) {
    if cli.json || cli.quiet {
        return;
    }
    if is_offline && !explicit_dry_run {
        eprintln!(
            "Offline mode (--offline-utxo): building and signing with zero network calls (broadcast skipped)."
        );
    }
    if !io::stderr().is_terminal() {
        let engine_suffix = gpu_engine.map_or_default(|gpu| format!(", engine=CPU + {gpu}"));
        eprintln!(
            "Searching for valid PQSB spend ({}/{}/{index}, mode={mode}{engine_suffix})... Press Ctrl-C to stop and save a resumable checkpoint.",
            network.label(),
            kind.id(),
        );
    }
}

fn resolve_export_script(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    kind: LockKind,
) -> Result<(Vec<u8>, String)> {
    if let Some(watch_path) = &args.watch_file {
        let bundle = WatchBundle::read_from(watch_path)?;
        let bundle_net = Network::from_label(&bundle.network)?;
        if bundle_net != network {
            return Err(RecoverError::NetworkMismatch(format!(
                "watch bundle is for {bundle_net}, but --network requested {network}"
            )));
        }
        let entry = bundle
            .entries
            .iter()
            .find(|e| e.kind == kind.id() && e.index == args.index)
            .ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "watch bundle {} does not contain {}/{}",
                    watch_path.display(),
                    kind.id(),
                    args.index
                ))
            })?;
        let spk = hex::decode(&entry.script_pubkey_hex).map_err(|e| {
            RecoverError::InvalidInput(format!("invalid script_pubkey_hex in watch bundle: {e}"))
        })?;
        let computed_hash = hex::encode(sha256::Hash::hash(&spk).to_byte_array());
        if computed_hash != entry.script_hash {
            return Err(RecoverError::SafetyCheck(
                "watch bundle script_hash does not match SHA-256(script_pubkey_hex)".to_owned(),
            ));
        }
        return Ok((spk, entry.script_hash.clone()));
    }

    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    let lock = VaultLock::derive(seed.slip21_key(), network, kind, args.index)?;
    let (_address, expected_spk, script_hash, _script_bytes, _lean_ok) =
        lock_public_fields(&lock, network)?;
    Ok((expected_spk, script_hash))
}

fn cmd_save_offline_utxo(
    cli: &Cli,
    args: &SpendArgs,
    network: Network,
    kind: LockKind,
    vout_filter: Option<(Txid, u32)>,
    save_path: &Path,
) -> Result<()> {
    let backend = cli.build_backend(network)?;
    let ledger = cli.open_ledger()?;
    let (expected_spk, script_hash) = resolve_export_script(cli, args, network, kind)?;

    if let Some(existing) = ledger
        .find_spent(network, kind, args.index, &script_hash)
        .filter(|_| !args.allow_burned)
    {
        return Err(RecoverError::VaultBurned(format!(
            "vault already has a signed spend in local ledger (txid {}); refusing to export offline UTXO without --allow-burned",
            existing.spend_txid
        )));
    }

    backend.verify_network(network)?;
    let spk_script = Script::from_bytes(&expected_spk);
    let (stats, utxos) = backend.script_inspect(spk_script, &script_hash)?;
    let spent_txo_count = stats.total_spent_count();

    if spent_txo_count > 0 && !args.allow_burned {
        return Err(RecoverError::VaultBurned(format!(
            "vault {}/{}/{} already has {spent_txo_count} prior on-chain spend(s); refusing to export without --allow-burned",
            network.label(),
            kind.id(),
            args.index
        )));
    }
    if !stats.history_known && !args.allow_unknown_history {
        return Err(RecoverError::SafetyCheck(
            "backend cannot verify prior spends; confirm this vault has never been spent and pass --allow-unknown-history"
                .to_owned(),
        ));
    }

    let chosen = select_utxo_for_export(&utxos, args, network, kind, vout_filter)?;

    let funding_tx = backend.raw_tx_at_height(&chosen.txid, chosen.block_height)?;
    let funding = Funding::from_tx(&funding_tx, chosen.vout)?;
    if funding.amount() != chosen.value {
        return Err(RecoverError::SafetyCheck(format!(
            "funding transaction output value {} sats disagrees with UTXO listing {} sats",
            funding.amount(),
            chosen.value
        )));
    }
    if funding.script_pubkey() != expected_spk.as_slice() {
        return Err(RecoverError::SafetyCheck(
            "funding transaction output scriptPubKey does not match derived vault".to_owned(),
        ));
    }

    let suggested_fee_rates = snapshot_fee_rates(backend.as_ref());
    let offline = OfflineUtxoFile {
        network: network.label().to_owned(),
        kind: kind.id().to_owned(),
        index: args.index,
        funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&funding_tx)),
        funding_vout: chosen.vout,
        spent_txo_count,
        history_known: stats.history_known,
        suggested_fee_rates,
        exported_at_unix: Some(LocalLedger::unix_now()),
    };
    let sha256 = offline.write_to_atomic(save_path)?;
    render_saved_offline_utxo(
        cli.json,
        save_path,
        &sha256,
        &offline,
        chosen,
        cli.stdout_style(),
    )
}

fn select_utxo_for_export<'a>(
    utxos: &'a [ChainUtxo],
    args: &SpendArgs,
    network: Network,
    kind: LockKind,
    vout_filter: Option<(Txid, u32)>,
) -> Result<&'a ChainUtxo> {
    if utxos.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "vault {}/{}/{} has no unspent UTXOs",
            network.label(),
            kind.id(),
            args.index
        )));
    }

    if utxos.len() > 1 {
        if !args.allow_multi_utxo {
            return Err(RecoverError::SafetyCheck(format!(
                "vault has {} UTXOs; pass --outpoint <TXID:VOUT> AND --allow-multi-utxo to export one explicitly",
                utxos.len()
            )));
        }
        let Some((want_txid, want_vout)) = vout_filter else {
            return Err(RecoverError::InvalidInput(format!(
                "vault has {} UTXOs; pass --outpoint <TXID:VOUT> to select which UTXO to export",
                utxos.len()
            )));
        };
        return utxos
            .iter()
            .find(|u| u.txid == want_txid && u.vout == want_vout)
            .ok_or_else(|| {
                RecoverError::InvalidInput(format!(
                    "requested outpoint {want_txid}:{want_vout} not found on vault {}/{}/{}",
                    network.label(),
                    kind.id(),
                    args.index
                ))
            });
    }

    let sole = utxos
        .first()
        .ok_or_else(|| RecoverError::SafetyCheck("unexpected empty UTXO list".to_owned()))?;
    if let Some((want_txid, want_vout)) =
        vout_filter.filter(|&(txid, vout)| sole.txid != txid || sole.vout != vout)
    {
        return Err(RecoverError::InvalidInput(format!(
            "requested outpoint {want_txid}:{want_vout} does not match sole UTXO {}:{}",
            sole.txid, sole.vout
        )));
    }
    Ok(sole)
}

fn render_saved_offline_utxo(
    as_json: bool,
    save_path: &Path,
    sha256: &str,
    offline: &OfflineUtxoFile,
    chosen: &ChainUtxo,
    style: Style,
) -> Result<()> {
    if as_json {
        let summary = SavedOfflineUtxoOutput {
            path: save_path.display().to_string(),
            sha256: sha256.to_owned(),
            network: offline.network.clone(),
            kind: offline.kind.clone(),
            index: offline.index,
            funding_txid: chosen.txid.to_string(),
            funding_vout: chosen.vout,
            value_sats: chosen.value,
            spent_txo_count: offline.spent_txo_count,
            history_known: offline.history_known,
            suggested_fee_rates: offline.suggested_fee_rates,
        };
        return print_json(&summary);
    }
    println!(
        "Saved offline UTXO payload for {}/{}/{} ({}:{}, {}) to {} (no spend was created).",
        offline.network,
        offline.kind,
        offline.index,
        chosen.txid,
        chosen.vout,
        ui::format_sats_btc(chosen.value),
        save_path.display()
    );
    println!("{} {sha256}", label_col(style, "SHA-256:", 12));
    if let Some(fees) = offline.suggested_fee_rates {
        println!(
            "{} {}",
            label_col(style, "Fee rates:", 12),
            format_fee_snapshot(fees)
        );
    }
    Ok(())
}

pub(crate) fn build_relay_if_needed(
    cli: &Cli,
    slipstream_url: Option<&str>,
    slipstream_api_key_env: Option<&str>,
    network: Network,
    kind: LockKind,
    dry_run: bool,
) -> Result<Option<SlipstreamRelay>> {
    if kind.family() != Family::Legacy {
        return Ok(None);
    }

    if dry_run && slipstream_url.is_none() {
        return Ok(None);
    }

    let api_key = match slipstream_api_key_env {
        Some(var) => Some(read_secret_env(var, "--slipstream-api-key-env")?),
        None => None,
    };

    let relay = SlipstreamRelay::for_network(network, slipstream_url, api_key, cli.timeout()?)?;
    Ok(Some(relay))
}

fn read_secret_env(var_name: &str, flag_name: &str) -> Result<Zeroizing<String>> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "{flag_name} requires a non-empty environment variable name"
        )));
    }
    let val = env::var(trimmed).map_err(|_| {
        RecoverError::InvalidInput(format!(
            "environment variable '{trimmed}' referenced by {flag_name} is not set"
        ))
    })?;
    let secret = Zeroizing::new(val);
    if secret.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "environment variable '{trimmed}' referenced by {flag_name} is empty"
        )));
    }
    Ok(secret)
}

pub(crate) fn parse_kinds_csv(csv: &str) -> Result<Vec<LockKind>> {
    let mut kinds = Vec::new();
    for raw in csv.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let kind = LockKind::from_id(token)?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    if kinds.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "no lock kinds specified (valid: {DEFAULT_KINDS_CSV})"
        )));
    }
    Ok(kinds)
}

fn parse_outpoint(raw: &str) -> Result<(Txid, u32)> {
    let Some((txid_part, vout_part)) = raw.trim().split_once(':') else {
        return Err(RecoverError::InvalidInput(format!(
            "invalid outpoint '{raw}' (expected TXID:VOUT)"
        )));
    };
    let txid = Txid::from_str(txid_part.trim()).map_err(|err| {
        RecoverError::InvalidInput(format!("invalid outpoint txid '{txid_part}': {err}"))
    })?;
    let vout = vout_part.trim().parse::<u32>().map_err(|err| {
        RecoverError::InvalidInput(format!("invalid outpoint vout '{vout_part}': {err}"))
    })?;
    Ok((txid, vout))
}

fn parse_tx_hex_or_file(raw: &str, label: &str) -> Result<Transaction> {
    let trimmed = raw.trim();
    let hex_str = if Path::new(trimmed).is_file() {
        fs::read_to_string(trimmed).map_err(|err| {
            RecoverError::InvalidInput(format!("failed to read {label} file '{trimmed}': {err}"))
        })?
    } else {
        trimmed.to_owned()
    };

    let bytes = hex::decode(hex_str.trim()).map_err(|err| {
        RecoverError::InvalidInput(format!(
            "failed to decode {label} as hex (or unreadable file path): {err}"
        ))
    })?;
    bitcoin::consensus::deserialize(&bytes).map_err(|err| {
        RecoverError::InvalidInput(format!("failed to deserialize {label} transaction: {err}"))
    })
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    println!("{json}");
    Ok(())
}

pub(crate) fn render_scan_report_styled(
    report: &ScanReport,
    as_json: bool,
    quiet: bool,
    style: Style,
    watch_file: Option<&Path>,
    show_next_steps: bool,
) -> Result<()> {
    if as_json {
        return print_json(report);
    }

    let total_sats = report
        .vaults
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.balance_sats));

    println!(
        "Network: {}  |  Backend: {}  |  Vaults checked: {}  |  Total balance: {}",
        style.network_badge(report.network),
        report.backend,
        ui::format_sats_commas(u64::try_from(report.vaults_checked).unwrap_or(u64::MAX)),
        style.bold(&ui::format_sats_btc(total_sats)),
    );

    if report.vaults.is_empty() {
        println!("{}", style.dim("No active or burned vaults found."));
        return Ok(());
    }

    println!();
    println!(
        "{:<18}  {:>6}  {:<11}  {:>15}  {:>5}  {:>5}  {:<64}  Warnings",
        "Kind", "Index", "Status", "Balance sats", "UTXOs", "Spent", "Address / ScriptHash",
    );
    println!("{}", style.dim(&"-".repeat(144)));

    for vault in &report.vaults {
        let target = vault
            .address
            .as_deref()
            .unwrap_or(vault.script_hash.as_str());
        let warn_col = if vault.warnings.is_empty() {
            style.dim("-")
        } else {
            style.yellow(&format!("{} warning(s)", vault.warnings.len()))
        };
        println!(
            "{:<18}  {:>6}  {}  {:>15}  {:>5}  {:>5}  {:<64}  {}",
            vault.kind.id(),
            vault.index,
            style.status_badge_padded(vault.status, 11),
            ui::format_sats_commas(vault.balance_sats),
            vault.utxos.len(),
            vault.spent_txo_count,
            target,
            warn_col,
        );
    }

    let any_warnings = report.vaults.iter().any(|v| !v.warnings.is_empty());
    if any_warnings {
        println!();
        println!("{}", style.yellow_bold("Warnings:"));
        for vault in &report.vaults {
            for warning in &vault.warnings {
                println!(
                    "  - {} #{}: {}",
                    style.bold(vault.kind.id()),
                    vault.index,
                    style.yellow(warning),
                );
            }
        }
    }

    if show_next_steps && !quiet {
        print_scan_next_steps(report, watch_file, style);
    }

    Ok(())
}

fn print_scan_next_steps(report: &ScanReport, watch_file: Option<&Path>, style: Style) {
    let funded: Vec<_> = report
        .vaults
        .iter()
        .filter(|v| v.status == VaultStatus::Funded)
        .collect();
    if funded.is_empty() {
        return;
    }

    println!();
    println!("{}", style.white_bold("Next steps:"));
    let net = report.network.label();
    if let Some(watch_path) = watch_file {
        let quoted_watch = ui::shell_quote_path(watch_path);
        for vault in funded {
            println!(
                "  pqsb-recover --network {net} spend --watch-file {quoted_watch} --kind {} --index {} --save-offline-utxo utxo.json",
                vault.kind.id(),
                vault.index,
            );
        }
        println!(
            "  {}",
            style.dim(
                "Transfer utxo.json to the air-gapped machine, then sign with `pqsb-recover spend --offline-utxo utxo.json ...`."
            )
        );
    } else {
        let mut saw_legacy = false;
        for vault in funded {
            if vault.kind.family() == Family::Legacy {
                saw_legacy = true;
            }
            println!(
                "  pqsb-recover --network {net} spend --kind {} --index {} --to <YOUR_ADDRESS>",
                vault.kind.id(),
                vault.index,
            );
        }
        if saw_legacy {
            println!(
                "  {}",
                style.dim(
                    "Tip: legacy-124 / legacy-124-h256 are nonstandard bare scripts (use MARA Slipstream relay; pass --dry-run to export raw tx hex without broadcasting)."
                )
            );
        }
    }
}

fn print_derived_vault(info: &DerivedVaultInfo, master_fingerprint: &str, style: Style) {
    println!(
        "{}{}",
        label_col(style, "Seed fingerprint:", 18),
        style.cyan_bold(master_fingerprint)
    );
    println!(
        "{}{}",
        label_col(style, "Network:", 18),
        style.network_badge(info.network)
    );
    println!("{}{}", label_col(style, "Kind:", 18), info.kind);
    println!("{}{}", label_col(style, "Index:", 18), info.index);
    println!("{}{}", label_col(style, "Label:", 18), info.label);
    if let Some(addr) = &info.address {
        println!("{}{}", label_col(style, "Address:", 18), style.cyan(addr));
    } else {
        println!(
            "{}{}",
            label_col(style, "Address:", 18),
            style.dim("(bare legacy script; no standard Bitcoin address)")
        );
    }
    println!(
        "{}{} bytes",
        label_col(style, "Script bytes:", 18),
        ui::format_sats_commas(u64::try_from(info.script_bytes).unwrap_or(u64::MAX)),
    );
    println!(
        "{}{}",
        label_col(style, "Script hash:", 18),
        info.script_hash
    );
    let cert_status = if info.lean_cert_verified {
        format!(
            "{} (exact Lean byte-certificate match)",
            style.green_bold("VERIFIED")
        )
    } else {
        style.dim("n/a (kind has no Lean script certificate)")
    };
    println!("{}{cert_status}", label_col(style, "Lean cert:", 18));
}

fn print_verified_tx(report: &VerifiedTxReport, style: Style) {
    let verified = if report.verified {
        style.green_bold("YES")
    } else {
        style.red_bold("NO")
    };
    println!("{}{verified}", label_col(style, "Verified:", 12));
    println!(
        "{}{}",
        label_col(style, "Network:", 12),
        style.network_badge(report.network)
    );
    println!("{}{}", label_col(style, "Kind:", 12), report.kind);
    println!("{}{}", label_col(style, "Index:", 12), report.index);
    println!("{}{}", label_col(style, "Txid:", 12), report.txid);
    println!(
        "{}{} vB",
        label_col(style, "Vsize:", 12),
        ui::format_sats_commas(report.vsize)
    );
    println!(
        "{}{}",
        label_col(style, "Fee:", 12),
        ui::format_sats_btc(report.fee_sats)
    );
    println!(
        "{}{}",
        label_col(style, "Spend mode:", 12),
        if report.truc {
            format!(
                "{} (TRUC v3 + 240-sat P2A, SIGHASH_ALL 0x01)",
                report.spend_mode
            )
        } else {
            report.spend_mode.clone()
        }
    );
}

pub(crate) fn print_spend_result_styled(result: &SpendResult, style: Style) {
    println!(
        "{}{} / {} #{}",
        label_col(style, "Vault:", 15),
        style.network_badge(result.network),
        style.bold(result.kind.id()),
        result.index,
    );
    println!(
        "{}{}:{}",
        label_col(style, "Funding UTXO:", 15),
        result.funding_txid,
        result.funding_vout,
    );
    println!(
        "{}{}",
        label_col(style, "Input:", 15),
        ui::format_sats_btc(result.input_sats)
    );
    println!(
        "{}{}",
        label_col(style, "Output:", 15),
        style.green_bold(&ui::format_sats_btc(result.output_sats))
    );
    if result.change_sats > 0 {
        println!(
            "{}{}",
            label_col(style, "Change:", 15),
            ui::format_sats_btc(result.change_sats)
        );
    }
    if result.p2a_anchor_sats > 0 {
        println!(
            "{}{} (TRUC v3 CPFP anchor)",
            label_col(style, "P2A anchor:", 15),
            ui::format_sats_btc(result.p2a_anchor_sats)
        );
    }
    println!(
        "{}{}",
        label_col(style, "Fee:", 15),
        style.yellow(&ui::format_sats_btc(result.fee_sats))
    );
    println!(
        "{}{} vB",
        label_col(style, "Vsize:", 15),
        ui::format_sats_commas(result.vsize)
    );
    println!(
        "{}{}",
        label_col(style, "Spend mode:", 15),
        if result.truc {
            format!("{} (TRUC v3 + 240-sat P2A)", result.spend_mode)
        } else {
            result.spend_mode.clone()
        }
    );

    let dur = ui::format_duration(result.elapsed_ms / 1_000);
    let timing = if result.elapsed_ms < 1_000 {
        format!("{dur} ({} ms)", result.elapsed_ms)
    } else {
        dur
    };
    println!(
        "{}{} tries in {timing}",
        label_col(style, "Search:", 15),
        ui::format_sats_commas(result.tries),
    );
    println!(
        "{}{}",
        label_col(style, "Spend txid:", 15),
        style.white_bold(&result.txid.to_string()),
    );

    if result.broadcast {
        let via = result.broadcast_via.as_deref().unwrap_or("unknown");
        println!(
            "{}{}",
            label_col(style, "Broadcast:", 15),
            style.green_bold(&format!("YES (via {via})"))
        );
        if let Some(url) = ui::explorer_tx_url(result.network, &result.txid) {
            println!("{}{}", label_col(style, "Explorer:", 15), style.cyan(&url));
        }
    } else {
        println!(
            "{}{}",
            label_col(style, "Broadcast:", 15),
            style.yellow_bold("NO (dry-run / offline — raw transaction printed below)")
        );
    }

    if !result.warnings.is_empty() {
        println!("{}", style.yellow_bold("Warnings:"));
        for warning in &result.warnings {
            println!("  - {}", style.yellow(warning));
        }
    }
    println!();
    println!("{}", style.bold("Raw tx hex:"));
    println!("{}", result.raw_tx_hex);
}

#[cfg(test)]
mod tests {
    use crate::ledger::RedactedSecret;

    use super::*;

    #[test]
    fn default_spend_mode_is_fresh_for_all_kinds() {
        assert_eq!(default_spend_mode(None), SpendMode::Fresh);
        assert_eq!(
            default_spend_mode(Some(SpendModeArg::Fresh)),
            SpendMode::Fresh
        );
        assert_eq!(
            default_spend_mode(Some(SpendModeArg::FreshAligned)),
            SpendMode::FreshAligned
        );
        assert_eq!(
            default_spend_mode(Some(SpendModeArg::TwoLevel)),
            SpendMode::TwoLevel
        );
    }

    #[test]
    fn status_report_never_serializes_secret_search_seed_or_raw_tx() -> Result<()> {
        let mut ledger = LocalLedger::ephemeral();
        let secret_seed = "deadbeefcafebabedeadbeefcafebabedeadbeefcafebabedeadbeefcafebabe";
        let cp_hex = "aabbccddeeff00112233445566778899";
        let raw_tx_sentinel = "02000000deadbeef00000000";

        ledger.record_spent(SpentVaultRecord {
            network: "regtest".to_owned(),
            kind: "tags-80".to_owned(),
            index: 0,
            script_hash: "11".repeat(32),
            funding_txid: "22".repeat(32),
            funding_vout: 0,
            spend_txid: "33".repeat(32),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: raw_tx_sentinel.to_owned(),
            broadcast: false,
            recorded_at_unix: 1_700_000_000,
        })?;

        ledger.save_checkpoint(SearchCheckpointRecord {
            network: "regtest".to_owned(),
            kind: "pins-80".to_owned(),
            index: 2,
            script_hash: "44".repeat(32),
            funding_txid: "55".repeat(32),
            funding_vout: 1,
            destination: "bcrt1qexample0000000000000000000000000000000".to_owned(),
            change_address: None,
            amount_sats: 100_000,
            fee_sats: 2_500,
            spend_mode: "fresh".to_owned(),
            truc: false,
            search_seed_hex: RedactedSecret::new(secret_seed.to_owned()),
            checkpoint_hex: cp_hex.to_owned(),
            tries: 42_000,
            updated_at_unix: 1_700_000_123,
        })?;

        let report = build_status_report(&ledger, None);
        assert_eq!(report.spent_count, 1);
        assert_eq!(report.unbroadcast_count, 1);
        assert_eq!(report.checkpoint_count, 1);

        let json = serde_json::to_string_pretty(&report)?;
        assert!(!json.contains(secret_seed));
        assert!(!json.contains("search_seed_hex"));
        assert!(!json.contains(cp_hex));
        assert!(!json.contains("checkpoint_hex"));
        assert!(!json.contains(raw_tx_sentinel));
        assert!(!json.contains("raw_tx_hex"));
        assert!(json.contains("\"has_raw_tx\": true"));

        let filtered = build_status_report(&ledger, Some(Network::Mainnet));
        assert_eq!(filtered.spent_count, 0);
        assert_eq!(filtered.checkpoint_count, 0);
        Ok(())
    }

    #[test]
    fn cli_parses_new_subcommands_aliases_and_global_flags() {
        let none_cmd = Cli::try_parse_from(["pqsb-recover", "--color", "never", "-q"]);
        assert!(none_cmd.is_ok());
        if let Ok(parsed) = none_cmd {
            assert!(parsed.command.is_none());
            assert_eq!(parsed.color, ColorArg::Never);
            assert!(parsed.quiet);
        }

        let wizard_alias = Cli::try_parse_from(["pqsb-recover", "wizard", "--dry-run"]);
        assert!(
            matches!(wizard_alias, Ok(Cli { command: Some(Command::Recover(a)), .. }) if a.dry_run)
        );

        let ledger_alias = Cli::try_parse_from(["pqsb-recover", "ledger"]);
        assert!(matches!(
            ledger_alias,
            Ok(Cli {
                command: Some(Command::Status(_)),
                ..
            })
        ));

        let doctor_offline =
            Cli::try_parse_from(["pqsb-recover", "doctor", "--offline", "--no-gpu"]);
        assert!(matches!(
            doctor_offline,
            Ok(Cli {
                no_gpu: true,
                command: Some(Command::Doctor(a)),
                ..
            }) if a.offline
        ));

        let spend_yes = Cli::try_parse_from([
            "pqsb-recover",
            "spend",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            "bc1qexample",
            "-y",
        ]);
        assert!(matches!(spend_yes, Ok(Cli { command: Some(Command::Spend(a)), .. }) if a.yes));

        let bcast_yes = Cli::try_parse_from([
            "pqsb-recover",
            "broadcast",
            "--kind",
            "tags-80",
            "--raw-tx",
            "00",
            "-y",
        ]);
        assert!(matches!(bcast_yes, Ok(Cli { command: Some(Command::Broadcast(a)), .. }) if a.yes));

        let bcast_file =
            Cli::try_parse_from(["pqsb-recover", "broadcast", "--file", "signed.json"]);
        assert!(matches!(
            bcast_file,
            Ok(Cli { command: Some(Command::Broadcast(a)), .. })
                if a.file.as_deref() == Some(Path::new("signed.json")) && a.kind.is_none()
        ));
        assert!(Cli::try_parse_from([
            "pqsb-recover",
            "broadcast",
            "--file",
            "signed.json",
            "--kind",
            "tags-80",
        ])
        .is_err());

        let scan_export = Cli::try_parse_from([
            "pqsb-recover",
            "scan-watch",
            "--watch-file",
            "watch.json",
            "--export-utxos",
            "utxos.json",
        ]);
        assert!(matches!(
            scan_export,
            Ok(Cli { command: Some(Command::ScanWatch(a)), .. })
                if a.export_utxos.as_deref() == Some(Path::new("utxos.json"))
        ));

        let spend_out_qr = Cli::try_parse_from([
            "pqsb-recover",
            "spend",
            "--offline-utxo",
            "utxos.json",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            "bc1qexample",
            "--out",
            "signed.json",
            "--qr",
        ]);
        assert!(matches!(
            spend_out_qr,
            Ok(Cli { command: Some(Command::Spend(a)), .. })
                if a.out.as_deref() == Some(Path::new("signed.json")) && a.qr
        ));

        let derive_qr = Cli::try_parse_from([
            "pqsb-recover",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--qr",
        ]);
        assert!(matches!(derive_qr, Ok(Cli { command: Some(Command::Derive(a)), .. }) if a.qr));

        let spend_truc = Cli::try_parse_from([
            "pqsb-recover",
            "spend",
            "--kind",
            "tags-85-h256",
            "--index",
            "0",
            "--to",
            "bc1qexample",
            "--mode",
            "two-level",
            "--truc",
        ]);
        assert!(matches!(
            spend_truc,
            Ok(Cli { command: Some(Command::Spend(a)), .. }) if a.truc
        ));

        let bench_gpu = Cli::try_parse_from([
            "pqsb-recover",
            "bench",
            "--kind",
            "tags-85-h256",
            "--mode",
            "two-level",
            "--gpu-only",
            "--tries",
            "1024",
        ]);
        assert!(matches!(
            bench_gpu,
            Ok(Cli { command: Some(Command::Bench(a)), .. }) if a.gpu_only && a.tries == Some(1024)
        ));

        let derive_legacy_h256 = Cli::try_parse_from([
            "pqsb-recover",
            "derive",
            "--kind",
            "legacy-124-h256",
            "--index",
            "0",
        ]);
        assert!(derive_legacy_h256.is_ok());

        let recover_offline = Cli::try_parse_from([
            "pqsb-recover",
            "recover",
            "--offline-utxo",
            "utxos.json",
            "--out",
            "signed.json",
            "--qr",
        ]);
        assert!(matches!(
            recover_offline,
            Ok(Cli { command: Some(Command::Recover(a)), .. })
                if a.offline_utxo.as_deref() == Some(Path::new("utxos.json"))
                    && a.out.as_deref() == Some(Path::new("signed.json"))
                    && a.qr
        ));
        assert!(Cli::try_parse_from(["pqsb-recover", "recover", "--out", "signed.json"]).is_err());
        assert!(Cli::try_parse_from(["pqsb-recover", "recover", "--qr"]).is_err());
    }

    #[test]
    fn doctor_lean_certificates_pass() {
        let check = check_lean_certificates(Network::Mainnet);
        assert_eq!(check.status, CheckStatus::Pass);
        for id in [
            "tags-79-h256-turbo",
            "tags-85-h256",
            "tags-87-h256",
            "tags-80",
            "pins-80",
        ] {
            assert!(
                check.detail.contains(id),
                "expected {id} in doctor lean_certificates detail: {}",
                check.detail
            );
        }
    }

    #[test]
    fn build_relay_if_needed_skips_slipstream_on_legacy_dry_run_without_url() -> Result<()> {
        let cli = Cli::try_parse_from(["pqsb-recover", "doctor", "--offline"])
            .map_err(|e| RecoverError::InvalidInput(e.to_string()))?;

        assert!(build_relay_if_needed(
            &cli,
            None,
            None,
            Network::Mainnet,
            LockKind::Legacy124,
            true
        )?
        .is_none());
        assert!(build_relay_if_needed(
            &cli,
            None,
            None,
            Network::Testnet4,
            LockKind::Legacy124,
            true
        )?
        .is_none());
        assert!(build_relay_if_needed(
            &cli,
            None,
            None,
            Network::Signet,
            LockKind::Legacy124,
            true
        )?
        .is_none());
        assert!(build_relay_if_needed(
            &cli,
            None,
            None,
            Network::Regtest,
            LockKind::Legacy124,
            true
        )?
        .is_none());

        assert!(build_relay_if_needed(
            &cli,
            Some("http://127.0.0.1:9999"),
            None,
            Network::Regtest,
            LockKind::Legacy124,
            true,
        )?
        .is_some());
        assert!(build_relay_if_needed(
            &cli,
            None,
            None,
            Network::Mainnet,
            LockKind::Legacy124,
            false
        )?
        .is_some());
        Ok(())
    }

    #[test]
    fn format_broadcast_review_decodes_outputs_and_separates_op_return() -> Result<()> {
        use bitcoin::absolute::LockTime;
        use bitcoin::script::PushBytesBuf;
        use bitcoin::transaction::Version;
        use bitcoin::{Amount, CompressedPublicKey, PublicKey, ScriptBuf, TxOut};

        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[0x33u8; 32])
            .map_err(|e| RecoverError::InvalidInput(e.to_string()))?;
        let cpk = CompressedPublicKey::try_from(PublicKey::new(sk.public_key(&secp)))
            .map_err(|e| RecoverError::InvalidInput(e.to_string()))?;
        let dest_addr = Address::p2wpkh(&cpk, bitcoin::Network::Regtest);

        let mut push = PushBytesBuf::new();
        push.extend_from_slice(&[0xaa; 32])
            .map_err(|e| RecoverError::InvalidInput(e.to_string()))?;
        let op_return = ScriptBuf::new_op_return(&push);

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(250_000),
                    script_pubkey: dest_addr.script_pubkey(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: op_return,
                },
            ],
        };

        let plain = Style::for_stderr(ColorChoice::Never);
        let rendered =
            format_broadcast_review(Network::Regtest, LockKind::Tags80, &tx, "Esplora", plain);
        assert!(rendered
            .contains("1 payment (0.00250000 BTC (250,000 sats)) (+ 1 OP_RETURN nonce output)"));
        assert!(rendered.contains(&dest_addr.to_string()));
        assert!(rendered.contains("Transport: Esplora"));
        Ok(())
    }
}
