//! Command-line interface for `pqsb-recover`.
//!
//! Wires subcommands for multi-kind vault scanning, watch-only air-gapped export
//! and scanning, deterministic vault derivation, offline/online PQSB spend
//! grinding and broadcast, and independent pure-Rust consensus verification.

#![allow(
    clippy::module_name_repetitions,
    reason = "public CLI types intentionally describe the CLI contract"
)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Script, Transaction, Txid};
use clap::{Args, Parser, Subcommand, ValueEnum};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::search::Control;
use lygos_qsb::spend::{Funding, SpendMode};
use lygos_qsb::Network;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::chain::{
    default_esplora_url, BitcoinRpcBackend, ChainBackend, ChainUtxo, EsploraBackend, RpcAuth,
    SlipstreamRelay,
};
use crate::error::{RecoverError, Result};
use crate::ledger::{LocalLedger, SpentVaultRecord};
use crate::scan::{scan_vaults, scan_watch_bundle, ScanOptions, ScanReport, VaultStatus};
use crate::seed::{SeedMaterial, SeedSource};
use crate::spend::{
    derive_vault_info, spend_vault_tracked, verify_signed_tx, DerivedVaultInfo, SpendRequest,
    SpendResult, VerifiedTxReport,
};
use crate::watch::{build_watch_bundle, lock_public_fields, OfflineUtxoFile, WatchBundle};

const DEFAULT_KINDS_CSV: &str = "tags-80,pins-80,mpins-80-dev,legacy-124";

/// Standalone open-source recovery CLI for Lygos PQSB Quantum Vaults.
#[derive(Debug, Parser)]
#[command(
    name = "pqsb-recover",
    version,
    about = "Independently discover, verify, and spend Lygos PQSB Quantum Vaults from a BIP-39 seed phrase"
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

    /// Network request timeout in seconds.
    #[arg(long, global = true, default_value_t = 30, value_name = "SECS")]
    pub timeout_secs: u64,

    /// Recovery operation to perform.
    #[command(subcommand)]
    pub command: Command,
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
    #[value(name = "tags-80")]
    Tags80,
    #[value(name = "pins-80")]
    Pins80,
    #[value(name = "mpins-80-dev")]
    Mpins80Dev,
    #[value(name = "legacy-124")]
    Legacy124,
}

impl From<LockKindArg> for LockKind {
    fn from(value: LockKindArg) -> Self {
        match value {
            LockKindArg::Tags80 => Self::Tags80,
            LockKindArg::Pins80 => Self::Pins80,
            LockKindArg::Mpins80Dev => Self::Mpins80Dev,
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
    /// Scan derived PQSB vaults across lock kinds using gap-limit discovery.
    Scan(ScanArgs),

    /// Grind, verify, and (unless --dry-run) broadcast a PQSB vault spend.
    Spend(SpendArgs),

    /// Rebroadcast a saved ledger spend or raw signed transaction without a seed phrase.
    Broadcast(BroadcastArgs),

    /// Derive and export public-only watch descriptors (zero secrets) for air-gapped scanning.
    ExportWatch(ExportWatchArgs),

    /// Scan an exported WatchBundle JSON on an online machine without any seed phrase.
    ScanWatch(ScanWatchArgs),

    /// Derive a single vault's label, address/script size, script hash, and Lean certificate status.
    Derive(DeriveArgs),

    /// Independently verify a signed PQSB spend transaction through the pure-Rust consensus gate.
    VerifyTx(VerifyTxArgs),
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

    /// Specific funding UTXO outpoint (`TXID:VOUT`), required when spending from a multi-UTXO vault.
    #[arg(long = "outpoint", alias = "utxo", value_name = "TXID:VOUT")]
    pub outpoint: Option<String>,

    /// CPU worker threads (`0` uses all available logical cores).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,

    /// Build, sign, consensus-verify, and print raw tx hex without broadcasting.
    #[arg(long)]
    pub dry_run: bool,

    /// Air-gapped spend from an OfflineUtxoFile JSON (makes zero network calls).
    #[arg(long, value_name = "PATH", conflicts_with = "save_offline_utxo")]
    pub offline_utxo: Option<PathBuf>,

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
    /// Lock kind of the spend transaction (selects standard Esplora/RPC vs Slipstream relay).
    #[arg(long, value_enum)]
    pub kind: LockKindArg,

    /// Vault derivation index in the local ledger (used when --raw-tx is omitted).
    #[arg(long, conflicts_with = "raw_tx", required_unless_present = "raw_tx")]
    pub index: Option<u32>,

    /// Vault script_hash (64 hex chars) to disambiguate multiple seeds sharing `(network, kind, index)`.
    #[arg(
        long,
        value_name = "HEX",
        conflicts_with = "raw_tx",
        requires = "index"
    )]
    pub script_hash: Option<String>,

    /// Raw signed transaction as hex or path to a file containing raw hex.
    #[arg(
        long,
        value_name = "HEX_OR_FILE",
        conflicts_with_all = ["index", "script_hash"]
    )]
    pub raw_tx: Option<String>,

    /// Custom Slipstream-compatible miner relay URL for nonstandard `legacy-124` spends.
    #[arg(long, value_name = "URL")]
    pub slipstream_url: Option<String>,

    /// Environment variable holding an optional Slipstream relay Bearer API key.
    #[arg(long, value_name = "VAR")]
    pub slipstream_api_key_env: Option<String>,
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

#[derive(Serialize)]
struct ExportWatchFileOutput {
    out: String,
    network: String,
    entries: usize,
}

#[derive(Serialize)]
struct SavedOfflineUtxoOutput {
    path: String,
    network: String,
    kind: String,
    index: u32,
    funding_txid: String,
    funding_vout: u32,
    value_sats: u64,
    spent_txo_count: u64,
    history_known: bool,
}

#[derive(Serialize)]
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

impl Cli {
    fn effective_network(&self) -> Network {
        self.network.map_or(Network::Mainnet, Into::into)
    }

    fn seed_source(&self) -> SeedSource {
        if self.seed_stdin {
            SeedSource::Stdin
        } else if let Some(path) = &self.seed_file {
            SeedSource::File(path.clone())
        } else {
            SeedSource::Interactive
        }
    }

    fn timeout(&self) -> Result<Duration> {
        if self.timeout_secs == 0 {
            return Err(RecoverError::InvalidInput(
                "--timeout-secs must be at least 1".to_owned(),
            ));
        }
        Ok(Duration::from_secs(self.timeout_secs))
    }

    fn open_ledger(&self) -> Result<LocalLedger> {
        if self.no_state {
            return Ok(LocalLedger::ephemeral());
        }
        let path = match &self.state_file {
            Some(path) => path.clone(),
            None => LocalLedger::default_path()?,
        };
        LocalLedger::open(path)
    }

    fn build_backend(&self, network: Network) -> Result<Box<dyn ChainBackend>> {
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
        Command::Scan(args) => cmd_scan(cli, args, control),
        Command::Spend(args) => cmd_spend(cli, args, control, search_active),
        Command::Broadcast(args) => cmd_broadcast(cli, args),
        Command::ExportWatch(args) => cmd_export_watch(cli, args),
        Command::ScanWatch(args) => cmd_scan_watch(cli, args, control),
        Command::Derive(args) => cmd_derive(cli, args),
        Command::VerifyTx(args) => cmd_verify_tx(cli, args),
    }
}

fn cmd_scan(cli: &Cli, args: &ScanArgs, control: &Control) -> Result<()> {
    let network = cli.effective_network();
    let kinds = parse_kinds_csv(&args.kinds)?;
    let backend = cli.build_backend(network)?;
    let ledger = cli.open_ledger()?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;

    let opts = ScanOptions {
        kinds,
        start_index: args.start_index,
        gap_limit: args.gap_limit,
        include_unused: args.include_unused,
    };
    let report = scan_vaults(
        seed.slip21_key(),
        network,
        backend.as_ref(),
        &ledger,
        &opts,
        control,
    )?;
    render_scan_report(&report, cli.json)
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
    let report = scan_watch_bundle(&bundle, backend.as_ref(), &ledger, control)?;
    render_scan_report(&report, cli.json)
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

    let bundle = build_watch_bundle(
        seed.slip21_key(),
        network,
        &kinds,
        args.start_index,
        args.count,
    )?;

    if let Some(out_path) = &args.out {
        bundle.write_to(out_path)?;
        if cli.json {
            let summary = ExportWatchFileOutput {
                out: out_path.display().to_string(),
                network: bundle.network,
                entries: bundle.entries.len(),
            };
            print_json(&summary)?;
        } else {
            println!(
                "Exported {} public-only watch entries for {} to {} (contains zero secrets).",
                bundle.entries.len(),
                bundle.network,
                out_path.display()
            );
        }
    } else {
        print_json(&bundle)?;
    }

    Ok(())
}

fn cmd_derive(cli: &Cli, args: &DeriveArgs) -> Result<()> {
    let network = cli.effective_network();
    let kind: LockKind = args.kind.into();
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    let info = derive_vault_info(seed.slip21_key(), network, kind, args.index)?;

    if cli.json {
        print_json(&info)?;
    } else {
        print_derived_vault(&info);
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
        print_verified_tx(&report);
    }
    Ok(())
}

fn cmd_spend(
    cli: &Cli,
    args: &SpendArgs,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<()> {
    let network = cli.effective_network();
    let kind: LockKind = args.kind.into();
    let vout_filter = args.outpoint.as_deref().map(parse_outpoint).transpose()?;

    if let Some(save_path) = &args.save_offline_utxo {
        return cmd_save_offline_utxo(cli, args, network, kind, vout_filter, save_path);
    }

    let destination = args.to.clone().ok_or_else(|| {
        RecoverError::InvalidInput(
            "--to <ADDRESS> is required for spending (omit only when using --save-offline-utxo)"
                .to_owned(),
        )
    })?;

    let mode = default_spend_mode(args.mode);
    let offline_utxo = args
        .offline_utxo
        .as_deref()
        .map(OfflineUtxoFile::read_from)
        .transpose()?;

    let is_offline = offline_utxo.is_some();
    let dry_run = args.dry_run || is_offline;

    let (backend, relay) = if is_offline {
        (None, None)
    } else {
        (
            Some(cli.build_backend(network)?),
            build_relay_if_needed(
                cli,
                args.slipstream_url.as_deref(),
                args.slipstream_api_key_env.as_deref(),
                network,
                kind,
                dry_run,
            )?,
        )
    };

    let mut ledger = cli.open_ledger()?;
    let seed = SeedMaterial::load(&cli.seed_source(), true, cli.no_passphrase)?;
    announce_spend_start(
        cli.json,
        is_offline,
        args.dry_run,
        network,
        kind,
        args.index,
        mode,
    );

    let req = SpendRequest {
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
        vout_filter,
        threads: args.threads,
        dry_run,
        allow_burned_override: args.allow_burned,
        allow_multi_utxo_override: args.allow_multi_utxo,
        allow_unknown_history_override: args.allow_unknown_history,
        allow_high_fee_override: args.allow_high_fee,
        offline_utxo,
        save_offline_utxo_to: None,
    };

    let result = spend_vault_tracked(
        seed.slip21_key(),
        &req,
        backend.as_deref(),
        relay.as_ref(),
        &mut ledger,
        control,
        search_active,
    )?;

    if cli.json {
        print_json(&result)?;
    } else {
        print_spend_result(&result);
    }
    Ok(())
}

fn default_spend_mode(explicit: Option<SpendModeArg>) -> SpendMode {
    explicit.map_or(SpendMode::Fresh, Into::into)
}

fn cmd_broadcast(cli: &Cli, args: &BroadcastArgs) -> Result<()> {
    let network = cli.effective_network();
    let kind: LockKind = args.kind.into();
    if kind.family() != Family::Legacy
        && (args.slipstream_url.is_some() || args.slipstream_api_key_env.is_some())
    {
        return Err(RecoverError::InvalidInput(format!(
            "--slipstream-url and --slipstream-api-key-env apply only to legacy-124 spends, not {}",
            kind.id()
        )));
    }

    if let Some(raw_tx_arg) = &args.raw_tx {
        let tx = parse_tx_hex_or_file(raw_tx_arg, "raw-tx")?;
        let (txid, broadcast_via) = broadcast_tx_via_transport(
            cli,
            args.slipstream_url.as_deref(),
            args.slipstream_api_key_env.as_deref(),
            network,
            kind,
            &tx,
        )?;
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
        return render_broadcast_output(&out, cli.json);
    }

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

    let mut ledger = cli.open_ledger()?;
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

    let (txid, broadcast_via) = broadcast_tx_via_transport(
        cli,
        args.slipstream_url.as_deref(),
        args.slipstream_api_key_env.as_deref(),
        network,
        kind,
        &tx,
    )?;
    ledger.mark_broadcast(network, kind, index, &record.script_hash, &txid.to_string())?;

    let out = BroadcastOutput {
        network,
        kind,
        index: Some(index),
        script_hash: Some(record.script_hash),
        txid,
        broadcast: true,
        broadcast_via,
        ledger_updated: true,
    };
    render_broadcast_output(&out, cli.json)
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

fn broadcast_tx_via_transport(
    cli: &Cli,
    slipstream_url: Option<&str>,
    slipstream_api_key_env: Option<&str>,
    network: Network,
    kind: LockKind,
    tx: &Transaction,
) -> Result<(Txid, String)> {
    let expected_txid = tx.compute_txid();
    let (submitted, via) = match kind.family() {
        Family::Pins => {
            let backend = cli.build_backend(network)?;
            backend.verify_network(network)?;
            let txid = backend.broadcast_standard(tx)?;
            (txid, backend.name().to_owned())
        }
        Family::Legacy => {
            let relay = build_relay_if_needed(
                cli,
                slipstream_url,
                slipstream_api_key_env,
                network,
                kind,
                false,
            )?
            .ok_or_else(|| {
                RecoverError::InvalidInput(
                    "broadcasting a legacy-124 spend requires a Slipstream relay".to_owned(),
                )
            })?;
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

fn render_broadcast_output(out: &BroadcastOutput, as_json: bool) -> Result<()> {
    if as_json {
        return print_json(out);
    }
    println!("Network:        {}", out.network);
    println!("Kind:           {}", out.kind);
    if let Some(index) = out.index {
        println!("Index:          {index}");
    }
    if let Some(script_hash) = &out.script_hash {
        println!("Script hash:    {script_hash}");
    }
    println!("Broadcast txid: {}", out.txid);
    println!("Broadcast via:  {}", out.broadcast_via);
    if out.ledger_updated {
        println!("Ledger updated: YES (broadcast=true)");
    }
    Ok(())
}

fn announce_spend_start(
    as_json: bool,
    is_offline: bool,
    explicit_dry_run: bool,
    network: Network,
    kind: LockKind,
    index: u32,
    mode: SpendMode,
) {
    if as_json {
        return;
    }
    if is_offline && !explicit_dry_run {
        eprintln!(
            "Offline mode (--offline-utxo): building and signing with zero network calls (broadcast skipped)."
        );
    }
    eprintln!(
        "Searching for valid PQSB spend ({}/{}/{index}, mode={mode})... Press Ctrl-C to stop and save a resumable checkpoint.",
        network.label(),
        kind.id(),
    );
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

    let offline = OfflineUtxoFile {
        network: network.label().to_owned(),
        kind: kind.id().to_owned(),
        index: args.index,
        funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&funding_tx)),
        funding_vout: chosen.vout,
        spent_txo_count,
        history_known: stats.history_known,
    };
    offline.write_to(save_path)?;
    render_saved_offline_utxo(cli.json, save_path, &offline, chosen)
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
    offline: &OfflineUtxoFile,
    chosen: &ChainUtxo,
) -> Result<()> {
    if as_json {
        let summary = SavedOfflineUtxoOutput {
            path: save_path.display().to_string(),
            network: offline.network.clone(),
            kind: offline.kind.clone(),
            index: offline.index,
            funding_txid: chosen.txid.to_string(),
            funding_vout: chosen.vout,
            value_sats: chosen.value,
            spent_txo_count: offline.spent_txo_count,
            history_known: offline.history_known,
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
        format_sats_btc(chosen.value),
        save_path.display()
    );
    Ok(())
}

fn build_relay_if_needed(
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

    let api_key = match slipstream_api_key_env {
        Some(var) => Some(read_secret_env(var, "--slipstream-api-key-env")?),
        None => None,
    };

    let has_default_relay = matches!(network, Network::Mainnet | Network::Testnet4);
    if dry_run && slipstream_url.is_none() && !has_default_relay {
        return Ok(None);
    }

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

fn parse_kinds_csv(csv: &str) -> Result<Vec<LockKind>> {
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

fn format_sats_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{sats} sats ({whole}.{frac:08} BTC)")
}

fn status_label(status: VaultStatus) -> &'static str {
    match status {
        VaultStatus::Unused => "unused",
        VaultStatus::Funded => "funded",
        VaultStatus::FundedMultiUtxo => "funded_multi_utxo",
        VaultStatus::Burned => "burned",
        VaultStatus::BurnedWithDust => "burned_with_dust",
    }
}

fn render_scan_report(report: &ScanReport, as_json: bool) -> Result<()> {
    if as_json {
        return print_json(report);
    }

    let total_sats = report
        .vaults
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.balance_sats));

    println!(
        "Network: {}  |  Backend: {}  |  Vaults checked: {}  |  Total balance: {}",
        report.network,
        report.backend,
        report.vaults_checked,
        format_sats_btc(total_sats)
    );

    if report.vaults.is_empty() {
        println!("No active or burned vaults found.");
        return Ok(());
    }

    println!();
    println!(
        "{:<12}  {:>6}  {:<17}  {:>14}  {:>5}  {:>5}  {:<64}  Warnings",
        "Kind", "Index", "Status", "Balance sats", "UTXOs", "Spent", "Address / ScriptHash",
    );
    println!("{}", "-".repeat(140));

    for vault in &report.vaults {
        let target = vault
            .address
            .as_deref()
            .unwrap_or(vault.script_hash.as_str());
        let warn_col = if vault.warnings.is_empty() {
            "-".to_owned()
        } else {
            format!("{} warning(s)", vault.warnings.len())
        };
        println!(
            "{:<12}  {:>6}  {:<17}  {:>14}  {:>5}  {:>5}  {:<64}  {}",
            vault.kind.id(),
            vault.index,
            status_label(vault.status),
            vault.balance_sats,
            vault.utxos.len(),
            vault.spent_txo_count,
            target,
            warn_col
        );
    }

    let any_warnings = report.vaults.iter().any(|v| !v.warnings.is_empty());
    if any_warnings {
        println!();
        println!("Warnings:");
        for vault in &report.vaults {
            for warning in &vault.warnings {
                println!("  - {} #{}: {warning}", vault.kind.id(), vault.index);
            }
        }
    }

    Ok(())
}

fn print_derived_vault(info: &DerivedVaultInfo) {
    println!("Network:      {}", info.network);
    println!("Kind:         {}", info.kind);
    println!("Index:        {}", info.index);
    println!("Label:        {}", info.label);
    if let Some(addr) = &info.address {
        println!("Address:      {addr}");
    } else {
        println!("Address:      (bare legacy script; no standard Bitcoin address)");
    }
    println!("Script bytes: {}", info.script_bytes);
    println!("Script hash:  {}", info.script_hash);
    let cert_status = if info.lean_cert_verified {
        "verified (exact Lean byte-certificate match)"
    } else {
        "n/a (kind has no Lean script certificate)"
    };
    println!("Lean cert:    {cert_status}");
}

fn print_verified_tx(report: &VerifiedTxReport) {
    println!("Verified:   {}", if report.verified { "YES" } else { "NO" });
    println!("Network:    {}", report.network);
    println!("Kind:       {}", report.kind);
    println!("Index:      {}", report.index);
    println!("Txid:       {}", report.txid);
    println!("Vsize:      {} vB", report.vsize);
    println!("Fee:        {}", format_sats_btc(report.fee_sats));
    println!("Spend mode: {}", report.spend_mode);
}

fn print_spend_result(result: &SpendResult) {
    println!(
        "Vault:         {}/{}/{}",
        result.network, result.kind, result.index
    );
    println!(
        "Funding UTXO:  {}:{}",
        result.funding_txid, result.funding_vout
    );
    println!("Input:         {}", format_sats_btc(result.input_sats));
    println!("Output:        {}", format_sats_btc(result.output_sats));
    if result.change_sats > 0 {
        println!("Change:        {}", format_sats_btc(result.change_sats));
    }
    println!("Fee:           {}", format_sats_btc(result.fee_sats));
    println!("Vsize:         {} vB", result.vsize);
    println!("Spend mode:    {}", result.spend_mode);
    println!(
        "Search:        {} tries in {} ms",
        result.tries, result.elapsed_ms
    );
    println!("Spend txid:    {}", result.txid);
    if result.broadcast {
        let via = result.broadcast_via.as_deref().unwrap_or("unknown");
        println!("Broadcast:     YES (via {via})");
    } else {
        println!("Broadcast:     NO (dry-run / offline — raw transaction printed below)");
    }
    if !result.warnings.is_empty() {
        println!("Warnings:");
        for warning in &result.warnings {
            println!("  - {warning}");
        }
    }
    println!();
    println!("Raw tx hex:");
    println!("{}", result.raw_tx_hex);
}

#[cfg(test)]
mod tests {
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
}
