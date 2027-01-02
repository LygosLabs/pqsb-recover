//! Guided interactive recovery wizard for `pqsb-recover`.
//!
//! Walks an interactive terminal user end-to-end through network verification,
//! local ledger safety checks, one-time BIP-39 seed loading (kept in zeroizing
//! memory for the session), multi-kind vault discovery, human-verifiable
//! transaction review, CPU spend grinding, and broadcast.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::AtomicBool;

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Address, Script, ScriptBuf, Transaction};
use lygos_qsb::kind::{Family, LockKind, VaultLock};
use lygos_qsb::search::Control;
use lygos_qsb::spend::{is_payment_destination, Funding, SpendMode};
use lygos_qsb::Network;

use crate::chain::{ChainBackend, ChainUtxo, SlipstreamRelay};
use crate::cli::{
    build_relay_if_needed, build_signed_spend_entry, format_fee_snapshot, format_seed_loaded_line,
    is_raw_hex_path, parse_kinds_csv, print_spend_result_styled, reject_online_flags_for_offline,
    render_review_card_for_spend, render_scan_report_styled, Cli, RecoverArgs,
};
use crate::error::{RecoverError, Result};
use crate::gpu::{self, GpuSession, GpuStatus};
use crate::ledger::LocalLedger;
use crate::qr;
use crate::scan::{
    scan_vaults_with_progress, DiscoveredVault, ScanOptions, ScanReport, VaultStatus,
};
use crate::seed::{SeedMaterial, SeedSource};
use crate::spend::{execute_prepared_spend, prepare_spend, PreparedSpend, SpendRequest};
use crate::ui::{self, GrindProgressConfig, ScanSpinner, Style};
use crate::watch::{
    lock_public_fields, write_raw_tx_hex_atomic, FeeSnapshot, OfflineUtxoBundle, OfflineUtxoFile,
    SignedSpendEntry, SignedSpendFile, SIGNED_SPEND_VERSION,
};

/// Exclusive upper bound on derivation spec v1 vault indices (`2^31`).
const MAX_VAULT_INDEX_EXCLUSIVE: u32 = 1 << 31;

/// Additional indices scanned when the user opts to scan deeper.
const DEEPER_SCAN_STEP: u32 = 40;

/// Upper sanity cap on manually entered or snapshotted fee rates (sat/vB).
const MAX_CUSTOM_FEE_RATE: u64 = 10_000;

/// Maximum absolute fee (0.05 BTC) permitted for auto-selected / snapshotted fees without explicit custom override.
const MAX_AUTO_FEE_SATS: u64 = 5_000_000;

/// Minimum dust limit for the smallest standard change output type (P2WPKH = 294 sats).
const MIN_STANDARD_CHANGE_DUST_SATS: u64 = 294;

struct WizardSession<'a> {
    cli: &'a Cli,
    args: &'a RecoverArgs,
    network: Network,
    backend: &'a dyn ChainBackend,
    ledger: &'a mut LocalLedger,
    seed: &'a SeedMaterial,
    gpu_session: &'a GpuSession,
    stderr_style: Style,
    stdout_style: Style,
    control: &'a Control,
    search_active: &'a AtomicBool,
}

enum PromptStep<T> {
    Value(T),
    Back,
}

struct FeeChoice {
    fee_rate_sat_vb: Option<u64>,
    target_blocks: u32,
}

/// Run the interactive guided recovery wizard.
pub fn run_wizard(
    cli: &Cli,
    args: &RecoverArgs,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<()> {
    if let Some(offline_path) = &args.offline_utxo {
        return run_offline_wizard(cli, args, offline_path, control, search_active);
    }

    if cli.json || cli.seed_stdin || !ui::is_interactive_tty() {
        return Err(RecoverError::InvalidInput(
            "guided recovery wizard requires an interactive terminal and cannot be used with --json or --seed-stdin; use scriptable subcommands instead (`pqsb-recover scan`, `pqsb-recover spend`, `pqsb-recover broadcast`)"
                .to_owned(),
        ));
    }

    let kinds = parse_kinds_csv(&args.kinds)?;
    if args.gap_limit < 1 {
        return Err(RecoverError::InvalidInput(
            "--gap-limit must be at least 1".to_owned(),
        ));
    }

    let stderr_style = cli.stderr_style();
    let stdout_style = cli.stdout_style();
    let gpu_session = gpu::init_gpu(cli.no_gpu);

    print_wizard_banner(stderr_style, gpu_session.status());

    let network = match cli.network {
        Some(explicit) => Network::from(explicit),
        None => select_network(stderr_style)?,
    };

    let backend = cli.build_backend(network)?;
    backend.verify_network(network)?;
    eprintln!(
        "{} {} ({}, genesis verified)\n",
        stderr_style.green_bold("Connected:"),
        backend.name(),
        stderr_style.network_badge(network),
    );

    let mut ledger = cli.open_ledger()?;
    warn_existing_ledger_state(&ledger, network, stderr_style);

    let seed = load_wizard_seed(cli)?;
    eprintln!("{}\n", format_seed_loaded_line(&seed, stderr_style));

    let mut remaining = scan_for_spendable_vaults(
        &seed,
        network,
        backend.as_ref(),
        &ledger,
        &kinds,
        args.start_index,
        args.gap_limit,
        cli.quiet,
        stderr_style,
        stdout_style,
        control,
    )?;

    if remaining.is_empty() {
        return Ok(());
    }

    let mut session = WizardSession {
        cli,
        args,
        network,
        backend: backend.as_ref(),
        ledger: &mut ledger,
        seed: &seed,
        gpu_session: &gpu_session,
        stderr_style,
        stdout_style,
        control,
        search_active,
    };

    run_recovery_loop(&mut session, &mut remaining)
}

#[derive(Clone)]
struct VerifiedOfflineVault {
    entry: OfflineUtxoFile,
    vault: DiscoveredVault,
}

struct OfflineWizardSession<'a> {
    cli: &'a Cli,
    args: &'a RecoverArgs,
    network: Network,
    bundle_fee_rates: Option<FeeSnapshot>,
    ledger: &'a mut LocalLedger,
    seed: &'a SeedMaterial,
    gpu_session: &'a GpuSession,
    stderr_style: Style,
    stdout_style: Style,
    control: &'a Control,
    search_active: &'a AtomicBool,
}

struct SavedOfflineOutput {
    path: PathBuf,
    sha256: String,
    is_raw_hex: bool,
}

struct OfflineOutputTracker {
    path: Option<PathBuf>,
    prompted: bool,
    last_saved: Option<SavedOfflineOutput>,
}

fn run_offline_wizard(
    cli: &Cli,
    args: &RecoverArgs,
    offline_path: &Path,
    control: &Control,
    search_active: &AtomicBool,
) -> Result<()> {
    reject_online_flags_for_offline(
        cli,
        args.slipstream_url.as_deref(),
        args.slipstream_api_key_env.as_deref(),
    )?;

    if cli.json || cli.seed_stdin || !ui::is_interactive_tty() {
        return Err(RecoverError::InvalidInput(
            "offline guided recovery wizard requires an interactive terminal and cannot be used with --json or --seed-stdin; use `pqsb-recover spend --offline-utxo <PATH> ...` instead"
                .to_owned(),
        ));
    }

    let bundle = OfflineUtxoBundle::read_any(offline_path)?;
    let network = Network::from_label(&bundle.network)?;
    if let Some(explicit) = cli.network.map(Network::from).filter(|&net| net != network) {
        return Err(RecoverError::NetworkMismatch(format!(
            "offline UTXO file '{}' is for {network}, but --network requested {explicit}",
            offline_path.display()
        )));
    }

    let stderr_style = cli.stderr_style();
    let stdout_style = cli.stdout_style();
    let gpu_session = gpu::init_gpu(cli.no_gpu);

    print_offline_wizard_banner(
        cli,
        network,
        offline_path,
        &bundle,
        gpu_session.status(),
        stderr_style,
    );

    let seed = load_wizard_seed(cli)?;
    eprintln!("{}\n", format_seed_loaded_line(&seed, stderr_style));

    let mut ledger = cli.open_ledger()?;
    warn_existing_ledger_state(&ledger, network, stderr_style);

    let mut spendable = load_verified_offline_spendable(
        &bundle,
        network,
        &seed,
        &ledger,
        cli.quiet,
        stderr_style,
        stdout_style,
    )?;
    if spendable.is_empty() {
        return Ok(());
    }

    let mut session = OfflineWizardSession {
        cli,
        args,
        network,
        bundle_fee_rates: bundle.suggested_fee_rates,
        ledger: &mut ledger,
        seed: &seed,
        gpu_session: &gpu_session,
        stderr_style,
        stdout_style,
        control,
        search_active,
    };

    run_offline_signing_loop(&mut session, &mut spendable)
}

fn load_verified_offline_spendable(
    bundle: &OfflineUtxoBundle,
    network: Network,
    seed: &SeedMaterial,
    ledger: &LocalLedger,
    quiet: bool,
    stderr_style: Style,
    stdout_style: Style,
) -> Result<Vec<VerifiedOfflineVault>> {
    let (verified, mismatched) =
        verify_offline_bundle_entries(bundle, network, seed.slip21_key(), ledger)?;

    for mismatch in &mismatched {
        eprintln!(
            "{} {mismatch}",
            stderr_style.yellow_bold("WARNING (seed mismatch, skipped):")
        );
    }

    if verified.is_empty() {
        return Err(RecoverError::SafetyCheck(
            "none of the UTXOs in the offline bundle match the loaded seed/passphrase (check your BIP-32 master fingerprint and passphrase)"
                .to_owned(),
        ));
    }

    let report = ScanReport {
        network,
        backend: "offline-utxo".to_owned(),
        vaults_checked: verified.len(),
        vaults: verified.iter().map(|v| v.vault.clone()).collect(),
    };
    render_scan_report_styled(&report, false, quiet, stdout_style, None, false)?;

    let spendable: Vec<VerifiedOfflineVault> = verified
        .into_iter()
        .filter(|v| v.vault.status == VaultStatus::Funded)
        .collect();

    if spendable.is_empty() {
        eprintln!(
            "\n{}",
            stderr_style.yellow(
                "No spendable (unburned) offline vaults remain in this bundle. Exiting offline wizard."
            )
        );
    }

    Ok(spendable)
}

fn print_offline_wizard_banner(
    cli: &Cli,
    network: Network,
    offline_path: &Path,
    bundle: &OfflineUtxoBundle,
    gpu_status: &GpuStatus,
    style: Style,
) {
    let version = env!("CARGO_PKG_VERSION");
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let sha_accel = ui::cpu_sha256_acceleration();
    let gpu_suffix = match gpu_status {
        GpuStatus::Active { .. } | GpuStatus::DisabledByFlag | GpuStatus::Unavailable { .. } => {
            format!(" | GPU: {}", gpu_status.label())
        }
        GpuStatus::UnsupportedPlatform => String::new(),
    };

    eprintln!(
        "{}",
        style.white_bold(&format!(
            "pqsb-recover v{version} — OFFLINE AIR-GAPPED RECOVERY (ZERO NETWORK CALLS)"
        ))
    );
    eprintln!(
        "{}",
        style.dim(&format!(
            "CPU: {cores} core(s) | SHA-256: {sha_accel}{gpu_suffix}"
        ))
    );
    eprintln!(
        "{} {} | Loaded: {} ({} vault entry/entries)",
        style.bold("Network:"),
        style.network_badge(network),
        offline_path.display(),
        bundle.utxos.len(),
    );
    if let Some(fees) = bundle.suggested_fee_rates {
        if let Some(valid) = validate_fee_snapshot(fees) {
            eprintln!(
                "{} {}",
                style.bold("Snapshotted fees:"),
                format_fee_snapshot(valid),
            );
        } else {
            eprintln!(
                "{} {}",
                style.yellow_bold("Snapshotted fees:"),
                style
                    .yellow("ignored (out of valid 1..=10,000 sat/vB range; custom rate required)"),
            );
        }
    }
    eprintln!(
        "{} {}",
        style.red_bold("SAFETY:"),
        style.yellow(
            "Every PQSB vault is strictly ONE-TIME. Never re-spend or re-fund a spent vault."
        )
    );
    if cli.no_state || cli.state_file.is_none() {
        eprintln!(
            "\n{} {}",
            style.yellow_bold("LIVE-USB / TAILS NOTICE:"),
            style.yellow(
                "Default state lives in RAM on Tails/Live USBs and is wiped on reboot. Pass `--state-file /path/to/offline-usb/pqsb-state.json` on a dedicated offline USB so one-time burn records survive reboot."
            )
        );
    }
    eprintln!();
}

fn verify_offline_bundle_entries(
    bundle: &OfflineUtxoBundle,
    network: Network,
    slip21_key: &[u8; 32],
    ledger: &LocalLedger,
) -> Result<(Vec<VerifiedOfflineVault>, Vec<String>)> {
    let mut verified = Vec::new();
    let mut mismatched = Vec::new();

    for entry in &bundle.utxos {
        let kind = LockKind::from_id(&entry.kind)?;
        let lock = VaultLock::derive(slip21_key, network, kind, entry.index)?;
        let (address, expected_spk, script_hash, _, _) = lock_public_fields(&lock, network)?;

        let raw_tx = hex::decode(&entry.funding_tx_hex).map_err(|e| {
            RecoverError::InvalidInput(format!(
                "invalid funding_tx_hex for {}/{}: {e}",
                entry.kind, entry.index
            ))
        })?;
        let funding_tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).map_err(|e| {
            RecoverError::InvalidInput(format!(
                "failed to deserialize funding tx for {}/{}: {e}",
                entry.kind, entry.index
            ))
        })?;
        let funding = Funding::from_tx(&funding_tx, entry.funding_vout)?;

        if funding.script_pubkey() != expected_spk.as_slice() {
            mismatched.push(format!(
                "{} #{} ({}:{}) does not match the loaded seed/passphrase (scriptPubKey mismatch)",
                entry.kind,
                entry.index,
                funding.outpoint().txid,
                funding.outpoint().vout,
            ));
            continue;
        }

        let locally_burned = ledger
            .find_spent(network, kind, entry.index, &script_hash)
            .is_some();
        let is_burned = entry.spent_txo_count > 0 || locally_burned;

        let mut warnings = Vec::new();
        let status = if is_burned {
            warnings.push(
                "Vault has prior spend(s) — DO NOT SPEND AGAIN (PQSB vaults are strictly one-time)."
                    .to_owned(),
            );
            VaultStatus::BurnedWithDust
        } else {
            if !entry.history_known {
                warnings.push(
                    "Offline UTXO has unknown spend history (history_known=false, e.g. Bitcoin Core scantxoutset); independently confirm this vault was never spent."
                        .to_owned(),
                );
            }
            VaultStatus::Funded
        };

        let vault = DiscoveredVault {
            kind,
            index: entry.index,
            address,
            script_hash,
            status,
            balance_sats: funding.amount(),
            utxos: vec![ChainUtxo {
                txid: funding.outpoint().txid,
                vout: funding.outpoint().vout,
                value: funding.amount(),
                confirmed: true,
                block_height: None,
            }],
            spent_txo_count: entry.spent_txo_count,
            locally_burned,
            history_known: entry.history_known,
            warnings,
        };

        verified.push(VerifiedOfflineVault {
            entry: entry.clone(),
            vault,
        });
    }

    Ok((verified, mismatched))
}

fn run_offline_signing_loop(
    session: &mut OfflineWizardSession<'_>,
    spendable: &mut Vec<VerifiedOfflineVault>,
) -> Result<()> {
    let mut signed_spends: Vec<SignedSpendEntry> = Vec::new();
    let mut tracker = OfflineOutputTracker {
        path: session.args.out.clone(),
        prompted: session.args.out.is_some(),
        last_saved: None,
    };

    if spendable.len() > 1 {
        if let Some(out_path) = session.args.out.as_deref().filter(|p| is_raw_hex_path(p)) {
            eprintln!(
                "\n{} {} is a single-transaction raw hex path; signing more than one vault will upgrade output to a verified .json SignedSpendFile.",
                session.stderr_style.yellow_bold("Note:"),
                out_path.display(),
            );
        }
    }

    while !spendable.is_empty() {
        let vault_list: Vec<DiscoveredVault> = spendable.iter().map(|v| v.vault.clone()).collect();
        let Some(picked_idx) = select_vault_index_from_list(&vault_list, session.stderr_style)?
        else {
            break;
        };
        let Some(selected) = spendable.get(picked_idx).cloned() else {
            continue;
        };

        if let Some(entry) = sign_single_offline_vault(session, &selected)? {
            let signed_tx_hex = entry.raw_tx_hex.clone();
            let entry_kind = entry.kind.clone();
            let qr_label = format!("{} #{}", entry.kind, entry.index);
            signed_spends.push(entry);

            if picked_idx < spendable.len() {
                spendable.remove(picked_idx);
            }

            persist_offline_wizard_spends(
                session.network,
                &signed_spends,
                &signed_tx_hex,
                &mut tracker,
                session.stderr_style,
            )?;

            maybe_display_offline_bbqr(
                session.args.qr,
                &entry_kind,
                &signed_tx_hex,
                &qr_label,
                session.stderr_style,
            )?;

            if session.control.is_cancelled() {
                return Err(RecoverError::Cancelled);
            }

            if !spendable.is_empty() {
                eprintln!();
                match ui::confirm_default_no(
                    "Sign another offline vault in this session?",
                    session.stderr_style,
                ) {
                    Ok(true) => {}
                    Ok(false) | Err(RecoverError::Cancelled) => break,
                    Err(err) => return Err(err),
                }
            }
        } else if session.control.is_cancelled() {
            return Err(RecoverError::Cancelled);
        }
    }

    print_offline_wizard_summary(
        session.cli,
        session.network,
        &signed_spends,
        tracker.last_saved.as_ref(),
        session.stdout_style,
    );
    Ok(())
}

fn validate_fee_snapshot(snapshot: FeeSnapshot) -> Option<FeeSnapshot> {
    let valid_rate = |r: u64| (1..=MAX_CUSTOM_FEE_RATE).contains(&r);
    if valid_rate(snapshot.fast_1b)
        && valid_rate(snapshot.medium_3b)
        && valid_rate(snapshot.economy_6b)
    {
        Some(snapshot)
    } else {
        None
    }
}

fn check_offline_fee_ceiling(
    rate_sat_vb: u64,
    fee_sats: u64,
    input_sats: u64,
    is_from_snapshot: bool,
) -> Result<()> {
    if !is_from_snapshot {
        return Ok(());
    }
    if rate_sat_vb > MAX_CUSTOM_FEE_RATE
        || fee_sats > MAX_AUTO_FEE_SATS
        || fee_sats.saturating_mul(10) > input_sats
    {
        return Err(RecoverError::SafetyCheck(format!(
            "Snapshotted fee rate ({rate_sat_vb} sat/vB => {} sats) exceeds the auto-fee safety ceiling (max {} sat/vB, 0.05 BTC, or 10% of vault balance). Re-select this vault and choose [4] Custom sat/vB to override explicitly.",
            ui::format_sats_commas(fee_sats),
            ui::format_sats_commas(MAX_CUSTOM_FEE_RATE),
        )));
    }
    Ok(())
}

fn collect_offline_spend_request(
    session: &OfflineWizardSession<'_>,
    selected: &VerifiedOfflineVault,
    allow_unknown_history: bool,
) -> Result<Option<(SpendRequest, u64, bool)>> {
    let style = session.stderr_style;
    let vault = &selected.vault;

    let PromptStep::Value((destination, dest_spk)) = prompt_validated_address(
        "Destination Bitcoin address (or 'q' to go back): ",
        "destination",
        session.network,
        vault,
        style,
    )?
    else {
        return Ok(None);
    };

    let PromptStep::Value((send_sats, change_address)) =
        prompt_sweep_or_partial(session.network, vault, &dest_spk, style)?
    else {
        return Ok(None);
    };

    let fee_snapshot = selected
        .entry
        .suggested_fee_rates
        .or(session.bundle_fee_rates);
    let PromptStep::Value((fee_rate_sat_vb, is_from_snapshot)) =
        prompt_offline_fee_selection(fee_snapshot, style)?
    else {
        return Ok(None);
    };

    let PromptStep::Value(spend_mode) = prompt_spend_mode(vault.kind.family(), style)? else {
        return Ok(None);
    };

    Ok(Some((
        SpendRequest {
            network: session.network,
            kind: vault.kind,
            index: vault.index,
            destination,
            change_address,
            send_sats,
            fee_rate_sat_vb: Some(fee_rate_sat_vb),
            fee_sats: None,
            target_blocks: 3,
            mode: spend_mode,
            truc: false,
            vout_filter: vault.utxos.first().map(|u| (u.txid, u.vout)),
            threads: session.args.threads,
            no_gpu: session.cli.no_gpu,
            dry_run: true,
            allow_burned_override: false,
            allow_multi_utxo_override: false,
            allow_unknown_history_override: allow_unknown_history,
            allow_high_fee_override: false,
            offline_utxo: Some(selected.entry.clone()),
            save_offline_utxo_to: None,
        },
        fee_rate_sat_vb,
        is_from_snapshot,
    )))
}

fn sign_single_offline_vault(
    session: &mut OfflineWizardSession<'_>,
    selected: &VerifiedOfflineVault,
) -> Result<Option<SignedSpendEntry>> {
    let style = session.stderr_style;
    let vault = &selected.vault;

    eprintln!(
        "\n{} {} #{} ({})",
        style.white_bold("Preparing OFFLINE spend for"),
        style.bold(vault.kind.id()),
        vault.index,
        ui::format_sats_btc(vault.balance_sats),
    );

    let Some(allow_unknown_history) = confirm_unknown_history(vault, style)? else {
        return Ok(None);
    };

    let Some((req, fee_rate_sat_vb, is_from_snapshot)) =
        collect_offline_spend_request(session, selected, allow_unknown_history)?
    else {
        return Ok(None);
    };

    let prepared = match prepare_spend(session.seed.slip21_key(), &req, None, None, session.ledger)
    {
        Ok(prepared) => prepared,
        Err(
            err @ (RecoverError::SafetyCheck(_)
            | RecoverError::InvalidInput(_)
            | RecoverError::NetworkMismatch(_)
            | RecoverError::VaultBurned(_)),
        ) => {
            eprintln!(
                "\n{} {err}",
                style.red_bold("Cannot prepare offline spend:")
            );
            eprintln!(
                "{}",
                style.dim("Returning to vault selection (seed remains loaded).")
            );
            return Ok(None);
        }
        Err(err) => return Err(err),
    };

    if let Err(err) = check_offline_fee_ceiling(
        fee_rate_sat_vb,
        prepared.review().fee_sats,
        prepared.review().input_sats,
        is_from_snapshot,
    ) {
        drop(prepared);
        eprintln!(
            "\n{} {err}",
            style.red_bold("Cannot prepare offline spend:")
        );
        eprintln!(
            "{}",
            style.dim("Returning to vault selection (seed remains loaded).")
        );
        return Ok(None);
    }

    confirm_and_execute_offline_spend(session, vault, prepared)
}

fn confirm_and_execute_offline_spend(
    session: &mut OfflineWizardSession<'_>,
    vault: &DiscoveredVault,
    prepared: PreparedSpend,
) -> Result<Option<SignedSpendEntry>> {
    let style = session.stderr_style;
    let prepared_script_hash = prepared.review().script_hash.clone();
    let gpu_summary = session.gpu_session.active_summary();
    let card = render_review_card_for_spend(prepared.review(), gpu_summary.as_deref(), style);
    eprintln!("\n{card}\n");

    if !ui::confirm_default_no(
        "Grind and sign ONE-TIME PQSB spend (offline, no broadcast)? [y/N]: ",
        style,
    )? {
        drop(prepared);
        eprintln!("{}", style.yellow("Spend cancelled (vault untouched)."));
        return Ok(None);
    }

    let progress_cfg = GrindProgressConfig {
        enabled: !session.cli.quiet,
        style,
        kind: vault.kind,
        index: vault.index,
        mode: prepared.review().spend_mode,
        threads: prepared.review().threads,
        gpu_active: session.gpu_session.is_active(),
        resumed_tries: prepared.resume_done(),
        done_before: session.control.done(),
        search_active: Some(session.search_active),
    };

    let result = ui::with_grind_progress(progress_cfg, session.control, || {
        execute_prepared_spend(
            prepared,
            None,
            None,
            session.ledger,
            session.control,
            Some(session.search_active),
        )
    })?;

    eprintln!();
    print_spend_result_styled(&result, session.stdout_style);

    let entry = build_signed_spend_entry(&result, prepared_script_hash)?;
    Ok(Some(entry))
}

fn prompt_custom_offline_fee(style: Style) -> Result<PromptStep<(u64, bool)>> {
    match prompt_custom_fee_rate(style)? {
        PromptStep::Back => Ok(PromptStep::Back),
        PromptStep::Value(choice) => Ok(PromptStep::Value((
            choice.fee_rate_sat_vb.unwrap_or(1),
            false,
        ))),
    }
}

fn prompt_offline_fee_selection(
    snapshot: Option<FeeSnapshot>,
    style: Style,
) -> Result<PromptStep<(u64, bool)>> {
    let Some(raw) = snapshot else {
        eprintln!(
            "\n{}",
            style.yellow("No snapshotted fee rates in offline UTXO file; enter a custom fee rate.")
        );
        return prompt_custom_offline_fee(style);
    };
    let Some(snap) = validate_fee_snapshot(raw) else {
        eprintln!(
            "\n{}",
            style.yellow(
                "Invalid snapshotted fee rates in offline UTXO file (must be 1..=10,000 sat/vB); enter a custom fee rate."
            )
        );
        return prompt_custom_offline_fee(style);
    };

    eprintln!(
        "\n{}",
        style.bold("Select fee priority (snapshotted online):")
    );
    eprintln!(
        "  [1] Fast (~1 block: {} sat/vB)  [2] Medium (~3 blocks: {} sat/vB, default)  [3] Economy (~6 blocks: {} sat/vB)  [4] Custom sat/vB",
        snap.fast_1b, snap.medium_3b, snap.economy_6b,
    );

    loop {
        let answer = ui::prompt_line("Fee priority [2] (or 'q' to go back): ")?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        if trimmed == "1" {
            return Ok(PromptStep::Value((snap.fast_1b, true)));
        }
        if trimmed.is_empty() || trimmed == "2" {
            return Ok(PromptStep::Value((snap.medium_3b, true)));
        }
        if trimmed == "3" {
            return Ok(PromptStep::Value((snap.economy_6b, true)));
        }
        if trimmed == "4" {
            return prompt_custom_offline_fee(style);
        }
        eprintln!("  {}", style.yellow("Enter 1, 2, 3, 4, or 'q'."));
    }
}

fn resolve_promoted_json_path(hex_path: &Path) -> Result<PathBuf> {
    let primary = hex_path.with_extension("json");
    if !primary.exists() {
        return Ok(primary);
    }

    let stem = hex_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("signed");
    let parent = hex_path.parent().unwrap_or_else(|| Path::new(""));
    for suffix in 1u32..=1_000 {
        let file_name = if suffix == 1 {
            format!("{stem}-bundle.json")
        } else {
            format!("{stem}-bundle-{suffix}.json")
        };
        let candidate = if parent.as_os_str().is_empty() {
            PathBuf::from(file_name)
        } else {
            parent.join(file_name)
        };
        if !candidate.exists() {
            return Ok(candidate);
        }
    }

    Err(RecoverError::SafetyCheck(format!(
        "cannot promote '{}' to .json: '{}' and fallback bundle paths already exist on disk",
        hex_path.display(),
        primary.display()
    )))
}

fn persist_offline_wizard_spends(
    network: Network,
    signed_spends: &[SignedSpendEntry],
    latest_raw_tx_hex: &str,
    tracker: &mut OfflineOutputTracker,
    style: Style,
) -> Result<()> {
    if !tracker.prompted {
        tracker.prompted = true;
        let answer = ui::prompt_line(
            "Save signed transaction bundle to path (e.g. signed.json, Enter to skip file): ",
        )?;
        let trimmed = answer.trim();
        if !trimmed.is_empty() {
            tracker.path = Some(PathBuf::from(trimmed));
        }
    }

    let Some(target_path) = tracker.path.clone() else {
        return Ok(());
    };

    if is_raw_hex_path(&target_path) && signed_spends.len() == 1 {
        let sha256 = write_raw_tx_hex_atomic(&target_path, latest_raw_tx_hex)?;
        eprintln!(
            "\n{} {} (SHA-256: {sha256})",
            style.green_bold("Saved raw signed transaction:"),
            target_path.display(),
        );
        tracker.last_saved = Some(SavedOfflineOutput {
            path: target_path,
            sha256,
            is_raw_hex: true,
        });
        return Ok(());
    }

    let promoted_from_hex = is_raw_hex_path(&target_path);
    let primary_json = target_path.with_extension("json");
    let bundle_path = if promoted_from_hex {
        resolve_promoted_json_path(&target_path)?
    } else {
        target_path.clone()
    };

    let signed_file = SignedSpendFile {
        version: SIGNED_SPEND_VERSION,
        network: network.label().to_owned(),
        spends: signed_spends.to_vec(),
    };
    let sha256 = signed_file.write_to_atomic(&bundle_path)?;

    if promoted_from_hex {
        if bundle_path != primary_json {
            eprintln!(
                "\n{} Existing {} was preserved; writing multi-spend SignedSpendFile to {}.",
                style.yellow_bold("Note:"),
                primary_json.display(),
                bundle_path.display(),
            );
        }
        let old_session_hex = tracker
            .last_saved
            .as_ref()
            .filter(|prev| prev.is_raw_hex && prev.path == target_path && prev.path != bundle_path)
            .map(|prev| prev.path.clone());
        if let Some(old_hex_path) = old_session_hex {
            let _ = fs::remove_file(&old_hex_path);
            eprintln!(
                "{} Replaced single-spend {} with multi-spend verified SignedSpendFile {}.",
                style.yellow_bold("Upgraded output:"),
                old_hex_path.display(),
                bundle_path.display(),
            );
        }
        tracker.path = Some(bundle_path.clone());
    }

    eprintln!(
        "\n{} {} ({} spend(s) | SHA-256: {sha256})",
        style.green_bold("Saved verified SignedSpendFile:"),
        bundle_path.display(),
        signed_spends.len(),
    );
    tracker.last_saved = Some(SavedOfflineOutput {
        path: bundle_path,
        sha256,
        is_raw_hex: false,
    });
    Ok(())
}

fn maybe_display_offline_bbqr(
    force_qr: bool,
    kind: &str,
    raw_tx_hex: &str,
    label: &str,
    style: Style,
) -> Result<()> {
    let is_legacy = LockKind::from_id(kind).is_ok_and(|k| k.family() == Family::Legacy);
    if is_legacy && !force_qr {
        eprintln!(
            "\n{} {kind} spends are nonstandard and must be submitted to a miner via signed.json / MARA Slipstream rather than Sparrow/Nunchuk QR.",
            style.dim("Note:"),
        );
        return Ok(());
    }
    let show = force_qr
        || ui::confirm_default_no(
            "Display BBQr (B$2T) terminal QR for this transaction?",
            style,
        )?;
    if !show {
        return Ok(());
    }
    if is_legacy {
        eprintln!(
            "\n{} {kind} spends are nonstandard (~10 KB bare script) and cannot be broadcast via Sparrow/Nunchuk P2P; submit to a miner via signed.json / MARA Slipstream.",
            style.yellow_bold("WARNING:"),
        );
    }
    let raw_bytes = hex::decode(raw_tx_hex).map_err(|e| {
        RecoverError::SafetyCheck(format!("internal raw_tx_hex decode failed: {e}"))
    })?;
    qr::display_bbqr_tx_styled(
        &raw_bytes,
        label,
        ui::is_interactive_tty(),
        style.is_enabled(),
    )
}

fn print_offline_wizard_summary(
    cli: &Cli,
    network: Network,
    signed_spends: &[SignedSpendEntry],
    last_saved: Option<&SavedOfflineOutput>,
    style: Style,
) {
    if signed_spends.is_empty() {
        eprintln!("{}", style.dim("No offline spends signed. Exiting wizard."));
        return;
    }

    println!();
    println!(
        "{}",
        style.green_bold(&format!(
            "Offline Signing Session Complete ({} transaction(s) signed)",
            signed_spends.len()
        ))
    );

    if let Some(saved) = last_saved {
        let quoted = ui::shell_quote_path(&saved.path);
        println!("  {} {}", style.bold("Saved file:"), saved.path.display());
        println!("  {} {}", style.bold("SHA-256:   "), saved.sha256);

        let online_cmd = if saved.is_raw_hex {
            let kind = signed_spends.first().map_or("tags-80", |s| s.kind.as_str());
            format!(
                "pqsb-recover --network {} broadcast --kind {kind} --raw-tx {quoted}",
                network.label()
            )
        } else {
            format!("pqsb-recover broadcast --file {quoted}")
        };
        println!(
            "\n{}\n  {online_cmd}",
            style.white_bold("Broadcast on the online machine (seedless):")
        );
        if signed_spends
            .iter()
            .any(|s| LockKind::from_id(&s.kind).is_ok_and(|k| k.family() == Family::Legacy))
        {
            println!(
                "  {}",
                style.dim(
                    "Note: includes nonstandard legacy bare-script spend(s) — add --slipstream-url / --slipstream-api-key-env for MARA Slipstream."
                )
            );
        }
    }

    let ledger_reminder = match (&cli.state_file, cli.no_state) {
        (_, true) => "Burn ledger was disabled (--no-state); record burned vault indices offline and NEVER re-spend them.".to_owned(),
        (Some(path), false) => format!(
            "Run `sync` and keep {} archived offline (never delete, roll back, or connect to an online machine).",
            path.display()
        ),
        (None, false) => "Keep your local burn ledger (~/.pqsb-recover/state.json) backed up offline — on Tails/Live USBs, copy it to an offline-only USB before shutting down.".to_owned(),
    };
    println!(
        "\n{} {ledger_reminder}",
        style.yellow_bold("Burn ledger reminder:")
    );
}

fn print_wizard_banner(style: Style, gpu_status: &GpuStatus) {
    let version = env!("CARGO_PKG_VERSION");
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let sha_accel = ui::cpu_sha256_acceleration();
    let gpu_suffix = match gpu_status {
        GpuStatus::Active { .. } | GpuStatus::DisabledByFlag | GpuStatus::Unavailable { .. } => {
            format!(" | GPU: {}", gpu_status.label())
        }
        GpuStatus::UnsupportedPlatform => String::new(),
    };

    eprintln!(
        "{}",
        style.white_bold(&format!(
            "pqsb-recover v{version} — Lygos Quantum Vault Independent Recovery"
        ))
    );
    eprintln!(
        "{}",
        style.dim(&format!(
            "CPU: {cores} core(s) | SHA-256: {sha_accel}{gpu_suffix}"
        ))
    );
    eprintln!(
        "{} {}\n",
        style.red_bold("SAFETY:"),
        style.yellow(
            "Every PQSB vault is strictly ONE-TIME. Never re-spend or re-fund a spent vault."
        )
    );
}

fn select_network(style: Style) -> Result<Network> {
    eprintln!("{}", style.bold("Select Bitcoin network:"));
    eprintln!(
        "  [1] {} (default)  [2] testnet4  [3] signet  [4] regtest",
        style.red_bold("mainnet")
    );
    loop {
        let answer = ui::prompt_line("Network [1] (or 'q' to quit): ")?;
        let trimmed = answer.trim();
        if trimmed.is_empty() || trimmed == "1" || trimmed.eq_ignore_ascii_case("mainnet") {
            return Ok(Network::Mainnet);
        }
        if trimmed == "2" || trimmed.eq_ignore_ascii_case("testnet4") {
            return Ok(Network::Testnet4);
        }
        if trimmed == "3" || trimmed.eq_ignore_ascii_case("signet") {
            return Ok(Network::Signet);
        }
        if trimmed == "4" || trimmed.eq_ignore_ascii_case("regtest") {
            return Ok(Network::Regtest);
        }
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Err(RecoverError::Cancelled);
        }
        eprintln!(
            "  {}",
            style.yellow("Enter 1 (mainnet), 2 (testnet4), 3 (signet), 4 (regtest), or 'q'.")
        );
    }
}

fn warn_existing_ledger_state(ledger: &LocalLedger, network: Network, style: Style) {
    let net_label = network.label();
    let unbroadcast = ledger
        .all_spent()
        .iter()
        .filter(|r| r.network == net_label && !r.broadcast)
        .count();
    let checkpoints = ledger
        .all_checkpoints()
        .iter()
        .filter(|r| r.network == net_label)
        .count();

    if unbroadcast == 0 && checkpoints == 0 {
        return;
    }

    eprintln!(
        "{}",
        style.yellow_bold(&format!(
            "WARNING: Local ledger has existing activity on {net_label}:"
        ))
    );
    if unbroadcast > 0 {
        eprintln!(
            "  {}",
            style.yellow(&format!(
                "- {unbroadcast} unbroadcast signed spend(s) — do NOT re-grind; broadcast the saved tx instead."
            ))
        );
    }
    if checkpoints > 0 {
        eprintln!(
            "  {}",
            style.yellow(&format!(
                "- {checkpoints} paused search checkpoint(s) that can be resumed."
            ))
        );
    }
    eprintln!(
        "  {}\n",
        style.yellow("Run `pqsb-recover status` to inspect saved transactions and exact commands.")
    );
}

fn load_wizard_seed(cli: &Cli) -> Result<SeedMaterial> {
    if let Some(path) = &cli.seed_file {
        SeedMaterial::load(&SeedSource::File(path.clone()), true, cli.no_passphrase)
    } else {
        SeedMaterial::load_interactive_with_retries(true, cli.no_passphrase, 3)
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "scan loop coordinates seed, backend, ledger, scan parameters, styling, and cancellation"
)]
fn scan_for_spendable_vaults(
    seed: &SeedMaterial,
    network: Network,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    kinds: &[LockKind],
    initial_start: u32,
    initial_gap_limit: u32,
    quiet: bool,
    stderr_style: Style,
    stdout_style: Style,
    control: &Control,
) -> Result<Vec<DiscoveredVault>> {
    let mut kind_starts: Vec<(LockKind, u32)> =
        kinds.iter().copied().map(|k| (k, initial_start)).collect();
    let mut current_gap_limit = initial_gap_limit;

    loop {
        let mut spinner = ScanSpinner::new(!quiet, stderr_style);
        let (report, next_starts) = scan_wave_per_kind(
            seed.slip21_key(),
            network,
            backend,
            ledger,
            &kind_starts,
            current_gap_limit,
            &mut spinner,
            control,
        )?;
        spinner.finish();

        render_scan_report_styled(&report, false, quiet, stdout_style, None, false)?;
        report_non_spendable_vaults(&report.vaults, network, stderr_style);

        let spendable: Vec<DiscoveredVault> = report
            .vaults
            .into_iter()
            .filter(|v| v.status == VaultStatus::Funded)
            .collect();

        if !spendable.is_empty() {
            return Ok(spendable);
        }

        let has_more = next_starts
            .iter()
            .any(|&(_, next)| next < MAX_VAULT_INDEX_EXCLUSIVE);
        if !has_more {
            eprintln!(
                "\n{}",
                stderr_style
                    .yellow("Reached maximum derivation index without finding spendable vaults.")
            );
            return Ok(Vec::new());
        }

        eprintln!();
        let prompt = format_deeper_scan_prompt(&kind_starts, &next_starts);
        if ui::confirm_default_no(&prompt, stderr_style)? {
            kind_starts = next_starts;
            current_gap_limit = DEEPER_SCAN_STEP;
            continue;
        }

        eprintln!(
            "{}",
            stderr_style.dim("No vaults recovered. Exiting wizard.")
        );
        return Ok(Vec::new());
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "per-kind scan wave coordinates key material, chain backend, ledger, starts, spinner, and cancellation"
)]
fn scan_wave_per_kind(
    slip21_key: &[u8; 32],
    network: Network,
    backend: &dyn ChainBackend,
    ledger: &LocalLedger,
    kind_starts: &[(LockKind, u32)],
    gap_limit: u32,
    spinner: &mut ScanSpinner,
    control: &Control,
) -> Result<(ScanReport, Vec<(LockKind, u32)>)> {
    let mut total_checked = 0usize;
    let mut total_funded = 0usize;
    let mut vaults = Vec::new();
    let mut next_starts = Vec::with_capacity(kind_starts.len());

    for &(kind, start_index) in kind_starts {
        if start_index >= MAX_VAULT_INDEX_EXCLUSIVE {
            next_starts.push((kind, start_index));
            continue;
        }
        let opts = ScanOptions {
            kinds: vec![kind],
            start_index,
            gap_limit,
            include_unused: false,
        };
        let mut max_index_for_kind: Option<u32> = None;
        let checked_before = total_checked;
        let funded_before = total_funded;

        let kind_report = scan_vaults_with_progress(
            slip21_key,
            network,
            backend,
            ledger,
            &opts,
            control,
            |progress| {
                max_index_for_kind = Some(
                    max_index_for_kind.map_or(progress.index, |prev| prev.max(progress.index)),
                );
                spinner.update(
                    network,
                    backend.name(),
                    progress.kind,
                    progress.index,
                    checked_before.saturating_add(progress.vaults_checked),
                    funded_before.saturating_add(progress.funded_found),
                    progress.total_hint,
                );
            },
        )?;

        total_checked = total_checked.saturating_add(kind_report.vaults_checked);
        let kind_funded = kind_report
            .vaults
            .iter()
            .filter(|v| matches!(v.status, VaultStatus::Funded | VaultStatus::FundedMultiUtxo))
            .count();
        total_funded = total_funded.saturating_add(kind_funded);
        vaults.extend(kind_report.vaults);

        let next_start = max_index_for_kind.map_or(start_index, |idx| {
            idx.saturating_add(1).min(MAX_VAULT_INDEX_EXCLUSIVE)
        });
        next_starts.push((kind, next_start));
    }

    let report = ScanReport {
        network,
        backend: backend.name().to_owned(),
        vaults_checked: total_checked,
        vaults,
    };
    Ok((report, next_starts))
}

fn format_deeper_scan_prompt(
    kind_starts: &[(LockKind, u32)],
    next_starts: &[(LockKind, u32)],
) -> String {
    if let (Some(&(_, first_start)), Some(&(_, first_next))) =
        (kind_starts.first(), next_starts.first())
    {
        let all_uniform = kind_starts
            .iter()
            .zip(next_starts.iter())
            .all(|(&(_, s), &(_, n))| s == first_start && n == first_next);
        if all_uniform {
            return format!(
                "No spendable single-UTXO vaults found in indices {first_start}..{first_next}. Scan {DEEPER_SCAN_STEP} more indices?"
            );
        }
    }

    let summary = next_starts
        .iter()
        .map(|&(k, next)| format!("{} #{next}", k.id()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "No spendable single-UTXO vaults found in scanned indices (next: {summary}). Scan {DEEPER_SCAN_STEP} more indices per kind?"
    )
}

fn report_non_spendable_vaults(vaults: &[DiscoveredVault], network: Network, style: Style) {
    let multi_utxo: Vec<&DiscoveredVault> = vaults
        .iter()
        .filter(|v| v.status == VaultStatus::FundedMultiUtxo)
        .collect();
    let burned_count = vaults
        .iter()
        .filter(|v| matches!(v.status, VaultStatus::Burned | VaultStatus::BurnedWithDust))
        .count();
    let burned_with_dust = vaults
        .iter()
        .filter(|v| v.status == VaultStatus::BurnedWithDust)
        .count();

    if !multi_utxo.is_empty() {
        eprintln!(
            "\n{}",
            style.yellow_bold(
                "Note: Multi-UTXO vault(s) require explicit manual outpoint selection:"
            )
        );
        for vault in multi_utxo {
            eprintln!(
                "  {} #{} has {} UTXOs ({}). Spending one UTXO burns the vault permanently.",
                style.bold(vault.kind.id()),
                vault.index,
                vault.utxos.len(),
                ui::format_sats_btc(vault.balance_sats),
            );
            for utxo in &vault.utxos {
                eprintln!(
                    "    pqsb-recover --network {} spend --kind {} --index {} --outpoint {}:{} --allow-multi-utxo --to <YOUR_ADDRESS>",
                    network.label(),
                    vault.kind.id(),
                    vault.index,
                    utxo.txid,
                    utxo.vout,
                );
            }
        }
    }

    if burned_count > 0 {
        let dust_note = if burned_with_dust > 0 {
            format!(" ({burned_with_dust} still hold dust — do NOT re-spend)")
        } else {
            String::new()
        };
        eprintln!(
            "\n{}",
            style.dim(&format!(
                "Note: {burned_count} already-burned vault(s) skipped{dust_note}."
            ))
        );
    }
}

fn run_recovery_loop(
    session: &mut WizardSession<'_>,
    remaining: &mut Vec<DiscoveredVault>,
) -> Result<()> {
    while !remaining.is_empty() {
        let Some(picked_idx) = select_vault_index_from_list(remaining, session.stderr_style)?
        else {
            eprintln!("{}", session.stderr_style.dim("Exiting wizard."));
            return Ok(());
        };
        let Some(selected) = remaining.get(picked_idx).cloned() else {
            continue;
        };

        let spent_vault = recover_single_vault(session, &selected)?;
        if session.control.is_cancelled() {
            return Err(RecoverError::Cancelled);
        }
        if spent_vault {
            if picked_idx < remaining.len() {
                remaining.remove(picked_idx);
            }

            if !remaining.is_empty() {
                eprintln!();
                if !ui::confirm_default_no(
                    "Recover another vault in this session?",
                    session.stderr_style,
                )? {
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

fn select_vault_index_from_list(
    remaining: &[DiscoveredVault],
    style: Style,
) -> Result<Option<usize>> {
    eprintln!("\n{}", style.white_bold("Spendable PQSB vaults:"));
    for (idx, vault) in remaining.iter().enumerate() {
        let num = idx.saturating_add(1);
        let target = vault.address.as_deref().map_or_else(
            || {
                let prefix: String = vault.script_hash.chars().take(16).collect();
                format!("bare script ({prefix}...)")
            },
            str::to_owned,
        );
        eprintln!(
            "  [{num}] {} #{:<4} | {} | {}",
            style.bold(&format!("{:<18}", vault.kind.id())),
            vault.index,
            style.green_bold(&ui::format_sats_btc(vault.balance_sats)),
            target,
        );
    }

    let prompt = if remaining.len() == 1 {
        "Select vault to recover [1] (or 'q' to quit): ".to_owned()
    } else {
        format!(
            "Select vault to recover [1-{}] (or 'q' to quit): ",
            remaining.len()
        )
    };

    loop {
        let answer = ui::prompt_line(&prompt)?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(None);
        }
        if trimmed.is_empty() && remaining.len() == 1 {
            return Ok(Some(0));
        }
        if let Ok(choice) = trimmed.parse::<usize>() {
            if choice >= 1 && choice <= remaining.len() {
                return Ok(Some(choice.saturating_sub(1)));
            }
        }
        eprintln!(
            "  {}",
            style.yellow(&format!(
                "Enter a number between 1 and {}, or 'q' to quit.",
                remaining.len()
            ))
        );
    }
}

fn recover_single_vault(session: &mut WizardSession<'_>, vault: &DiscoveredVault) -> Result<bool> {
    let style = session.stderr_style;
    eprintln!(
        "\n{} {} #{} ({})",
        style.white_bold("Preparing recovery for"),
        style.bold(vault.kind.id()),
        vault.index,
        ui::format_sats_btc(vault.balance_sats),
    );

    let Some(allow_unknown_history) = confirm_unknown_history(vault, style)? else {
        return Ok(false);
    };

    let Some((req, relay)) = collect_wizard_spend_request(session, vault, allow_unknown_history)?
    else {
        return Ok(false);
    };

    let prepared = match prepare_spend(
        session.seed.slip21_key(),
        &req,
        Some(session.backend),
        relay.as_ref(),
        session.ledger,
    ) {
        Ok(prepared) => prepared,
        Err(
            err @ (RecoverError::SafetyCheck(_)
            | RecoverError::InvalidInput(_)
            | RecoverError::NetworkMismatch(_)
            | RecoverError::Relay(_)
            | RecoverError::VaultBurned(_)),
        ) => {
            eprintln!("\n{} {err}", style.red_bold("Cannot prepare spend:"));
            if matches!(
                &err,
                RecoverError::SafetyCheck(msg)
                    if msg.contains("auto-estimated fee") || msg.contains("--allow-high-fee")
            ) {
                eprintln!(
                    "{}",
                    style.yellow(
                        "Tip: Pick `[4] Custom sat/vB` at the fee prompt to set an explicit fee rate."
                    )
                );
            }
            eprintln!(
                "{}",
                style.dim("Returning to vault selection (seed remains loaded).")
            );
            return Ok(false);
        }
        Err(err) => return Err(err),
    };

    confirm_and_execute_wizard_spend(session, vault, prepared, relay.as_ref())
}

fn confirm_unknown_history(vault: &DiscoveredVault, style: Style) -> Result<Option<bool>> {
    if vault.history_known {
        return Ok(Some(false));
    }
    eprintln!(
        "\n{}",
        style.red_bold("WARNING: Backend cannot verify prior spend history!")
    );
    eprintln!(
        "{}",
        style.yellow(
            "Bitcoin Core `scantxoutset` only inspects current UTXOs and cannot detect whether this one-time PQSB vault was previously spent."
        )
    );
    if !ui::confirm_default_no(
        "Have you independently confirmed this vault was NEVER spent before?",
        style,
    )? {
        eprintln!("{}", style.yellow("Skipping vault safely."));
        return Ok(None);
    }
    Ok(Some(true))
}

fn maybe_confirm_legacy_dry_run(
    session: &WizardSession<'_>,
    vault: &DiscoveredVault,
) -> Result<Option<bool>> {
    let style = session.stderr_style;
    let legacy_missing_relay = vault.kind.family() == Family::Legacy
        && !matches!(session.network, Network::Mainnet | Network::Testnet4)
        && session.args.slipstream_url.is_none();

    if legacy_missing_relay && !session.args.dry_run {
        eprintln!(
            "\n{}",
            style.yellow_bold(&format!(
                "Note: {} on {} has no default miner relay (live broadcast requires `--slipstream-url <URL>`).",
                vault.kind.id(),
                session.network.label(),
            ))
        );
        if !ui::confirm_default_yes(
            "Continue in dry-run mode (sign, verify, and print raw tx hex without broadcasting)?",
            style,
        )? {
            eprintln!(
                "{}",
                style.dim(&format!(
                    "Re-run with `--slipstream-url <URL>` to broadcast {} directly on this network.",
                    vault.kind.id()
                ))
            );
            return Ok(None);
        }
    }
    Ok(Some(legacy_missing_relay))
}

fn collect_wizard_spend_request(
    session: &WizardSession<'_>,
    vault: &DiscoveredVault,
    allow_unknown_history: bool,
) -> Result<Option<(SpendRequest, Option<SlipstreamRelay>)>> {
    let style = session.stderr_style;

    let Some(legacy_missing_relay) = maybe_confirm_legacy_dry_run(session, vault)? else {
        return Ok(None);
    };

    let PromptStep::Value((destination, dest_spk)) = prompt_validated_address(
        "Destination Bitcoin address (or 'q' to go back): ",
        "destination",
        session.network,
        vault,
        style,
    )?
    else {
        return Ok(None);
    };

    let PromptStep::Value((send_sats, change_address)) =
        prompt_sweep_or_partial(session.network, vault, &dest_spk, style)?
    else {
        return Ok(None);
    };

    let PromptStep::Value(fee_choice) = prompt_fee_selection(session.backend, style)? else {
        return Ok(None);
    };

    let PromptStep::Value(spend_mode) = prompt_spend_mode(vault.kind.family(), style)? else {
        return Ok(None);
    };

    let dry_run = if session.args.dry_run || legacy_missing_relay {
        true
    } else {
        match prompt_dry_run(style)? {
            PromptStep::Value(v) => v,
            PromptStep::Back => return Ok(None),
        }
    };

    let relay = match build_relay_if_needed(
        session.cli,
        session.args.slipstream_url.as_deref(),
        session.args.slipstream_api_key_env.as_deref(),
        session.network,
        vault.kind,
        dry_run,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{} {err}", style.red_bold("Relay configuration error:"));
            return Ok(None);
        }
    };

    let req = SpendRequest {
        network: session.network,
        kind: vault.kind,
        index: vault.index,
        destination,
        change_address,
        send_sats,
        fee_rate_sat_vb: fee_choice.fee_rate_sat_vb,
        fee_sats: None,
        target_blocks: fee_choice.target_blocks,
        mode: spend_mode,
        truc: false,
        vout_filter: vault.utxos.first().map(|u| (u.txid, u.vout)),
        threads: session.args.threads,
        no_gpu: session.cli.no_gpu,
        dry_run,
        allow_burned_override: false,
        allow_multi_utxo_override: false,
        allow_unknown_history_override: allow_unknown_history,
        allow_high_fee_override: false,
        offline_utxo: None,
        save_offline_utxo_to: None,
    };

    Ok(Some((req, relay)))
}

fn confirm_and_execute_wizard_spend(
    session: &mut WizardSession<'_>,
    vault: &DiscoveredVault,
    prepared: PreparedSpend,
    relay: Option<&SlipstreamRelay>,
) -> Result<bool> {
    let style = session.stderr_style;
    let dry_run = prepared.review().dry_run;
    let spend_mode = prepared.review().spend_mode;
    let threads = prepared.review().threads;
    let resumed_tries = prepared.resume_done();

    let gpu_summary = session.gpu_session.active_summary();
    let card = render_review_card_for_spend(prepared.review(), gpu_summary.as_deref(), style);
    eprintln!("\n{card}\n");

    let confirm_prompt = if dry_run {
        "Grind and sign PQSB spend (dry-run, no broadcast)? [y/N]: "
    } else if session.network == Network::Mainnet {
        "Broadcast ONE-TIME PQSB spend on MAINNET? [y/N]: "
    } else {
        "Grind and broadcast ONE-TIME PQSB spend? [y/N]: "
    };

    if !ui::confirm_default_no(confirm_prompt, style)? {
        drop(prepared);
        eprintln!("{}", style.yellow("Spend cancelled (vault untouched)."));
        return Ok(false);
    }

    let progress_cfg = GrindProgressConfig {
        enabled: !session.cli.quiet,
        style,
        kind: vault.kind,
        index: vault.index,
        mode: spend_mode,
        threads,
        gpu_active: session.gpu_session.is_active(),
        resumed_tries,
        done_before: session.control.done(),
        search_active: Some(session.search_active),
    };

    let result = ui::with_grind_progress(progress_cfg, session.control, || {
        execute_prepared_spend(
            prepared,
            Some(session.backend),
            relay,
            session.ledger,
            session.control,
            Some(session.search_active),
        )
    })?;

    eprintln!();
    print_spend_result_styled(&result, session.stdout_style);

    if !result.broadcast {
        let rebroadcast_cmd = if session.cli.no_state {
            format!(
                "pqsb-recover --network {} broadcast --kind {} --raw-tx <RAW_TX_HEX>",
                session.network.label(),
                vault.kind.id(),
            )
        } else {
            let state_flag = session
                .cli
                .state_file
                .as_deref()
                .map_or_default(|p| format!(" --state-file {}", ui::shell_quote_path(p)));
            format!(
                "pqsb-recover --network {}{state_flag} broadcast --kind {} --index {} --script-hash {}",
                session.network.label(),
                vault.kind.id(),
                vault.index,
                vault.script_hash,
            )
        };
        eprintln!(
            "\n{}",
            style.dim(&format!(
                "To broadcast this signed transaction later without re-entering your seed:\n  {rebroadcast_cmd}"
            ))
        );
    }

    Ok(true)
}

fn validate_wizard_address(
    raw: &str,
    network: Network,
    vault_address: Option<&str>,
    vault_script_hash: &str,
    role: &str,
) -> Result<(String, ScriptBuf)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RecoverError::InvalidInput(format!(
            "{role} address cannot be empty"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(RecoverError::InvalidInput(format!(
            "{role} address must be a single Bitcoin address with no spaces"
        )));
    }
    let parsed = Address::from_str(trimmed)
        .map_err(|e| RecoverError::InvalidInput(format!("invalid {role} address: {e}")))?
        .require_network(network.address_network())
        .map_err(|e| {
            RecoverError::NetworkMismatch(format!(
                "{role} address does not match {}: {e}",
                network.label()
            ))
        })?;
    let spk = parsed.script_pubkey();
    if !is_payment_destination(&spk) {
        return Err(RecoverError::InvalidInput(format!(
            "{role} script is not a standard payment destination (P2WPKH, P2WSH, P2TR, P2PKH, or P2SH)"
        )));
    }

    let spk_hash = hex::encode(sha256::Hash::hash(spk.as_bytes()).to_byte_array());
    if vault_address.is_some_and(|va| va == trimmed)
        || spk_hash.eq_ignore_ascii_case(vault_script_hash)
    {
        return Err(RecoverError::SafetyCheck(
            "cannot send back to the same one-time PQSB vault being spent; choose a different address"
                .to_owned(),
        ));
    }

    Ok((trimmed.to_owned(), spk))
}

fn prompt_validated_address(
    prompt: &str,
    role: &str,
    network: Network,
    vault: &DiscoveredVault,
    style: Style,
) -> Result<PromptStep<(String, ScriptBuf)>> {
    loop {
        let input = ui::prompt_line(prompt)?;
        let trimmed = input.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        match validate_wizard_address(
            trimmed,
            network,
            vault.address.as_deref(),
            &vault.script_hash,
            role,
        ) {
            Ok(valid) => return Ok(PromptStep::Value(valid)),
            Err(err) => {
                eprintln!("  {} {err}", style.red_bold("Invalid:"));
            }
        }
    }
}

fn prompt_sweep_or_partial(
    network: Network,
    vault: &DiscoveredVault,
    dest_spk: &Script,
    style: Style,
) -> Result<PromptStep<(Option<u64>, Option<String>)>> {
    let dust = dest_spk.minimal_non_dust().to_sat();
    if vault.balance_sats <= 546
        || vault.balance_sats <= dust.saturating_add(MIN_STANDARD_CHANGE_DUST_SATS)
    {
        eprintln!(
            "{}",
            style.dim(
                "Vault balance is too small for a non-dust partial spend + change; sweeping full vault balance."
            )
        );
        return Ok(PromptStep::Value((None, None)));
    }

    if ui::confirm_default_yes("Sweep full vault balance (recommended)?", style)? {
        return Ok(PromptStep::Value((None, None)));
    }

    let send_sats = loop {
        let prompt = format!(
            "Send amount in satoshis (must be >= {dust} and < {}, or 'q' to go back): ",
            ui::format_sats_commas(vault.balance_sats),
        );
        let answer = ui::prompt_line(&prompt)?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        let cleaned: String = trimmed.chars().filter(|&c| c != ',' && c != '_').collect();
        match cleaned.parse::<u64>() {
            Ok(amount) if amount >= dust && amount < vault.balance_sats => break amount,
            Ok(amount) if amount == 0 || amount < dust => {
                eprintln!(
                    "  {}",
                    style.red(&format!(
                        "Amount must be at least the dust limit ({dust} sats)."
                    ))
                );
            }
            Ok(_) => {
                eprintln!(
                    "  {}",
                    style.red(&format!(
                        "Partial send amount must be less than vault balance ({} sats) to leave room for fee and change.",
                        ui::format_sats_commas(vault.balance_sats),
                    ))
                );
            }
            Err(_) => {
                eprintln!(
                    "  {}",
                    style.yellow("Enter a whole number of satoshis (e.g. 100000), or 'q'.")
                );
            }
        }
    };

    let PromptStep::Value((change_addr, _)) = prompt_validated_address(
        "Change Bitcoin address (or 'q' to go back): ",
        "change",
        network,
        vault,
        style,
    )?
    else {
        return Ok(PromptStep::Back);
    };

    Ok(PromptStep::Value((Some(send_sats), Some(change_addr))))
}

fn prompt_fee_selection(backend: &dyn ChainBackend, style: Style) -> Result<PromptStep<FeeChoice>> {
    let f1 = backend.fee_rate(1).ok();
    let f3 = backend.fee_rate(3).ok();
    let f6 = backend.fee_rate(6).ok();

    if f1.is_none() && f3.is_none() && f6.is_none() {
        eprintln!(
            "\n{}",
            style.yellow("Automatic fee estimation unavailable; enter a custom fee rate.")
        );
        return prompt_custom_fee_rate(style);
    }

    let fmt_opt = |rate: Option<u64>| -> String {
        rate.map_or_else(|| "auto".to_owned(), |r| format!("{r} sat/vB"))
    };

    eprintln!("\n{}", style.bold("Select fee priority:"));
    eprintln!(
        "  [1] Fast (~1 block: {})  [2] Medium (~3 blocks: {}, default)  [3] Economy (~6 blocks: {})  [4] Custom sat/vB",
        fmt_opt(f1),
        fmt_opt(f3),
        fmt_opt(f6),
    );

    loop {
        let answer = ui::prompt_line("Fee priority [2] (or 'q' to go back): ")?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        if trimmed == "1" {
            return Ok(PromptStep::Value(FeeChoice {
                fee_rate_sat_vb: None,
                target_blocks: 1,
            }));
        }
        if trimmed.is_empty() || trimmed == "2" {
            return Ok(PromptStep::Value(FeeChoice {
                fee_rate_sat_vb: None,
                target_blocks: 3,
            }));
        }
        if trimmed == "3" {
            return Ok(PromptStep::Value(FeeChoice {
                fee_rate_sat_vb: None,
                target_blocks: 6,
            }));
        }
        if trimmed == "4" {
            return prompt_custom_fee_rate(style);
        }
        eprintln!("  {}", style.yellow("Enter 1, 2, 3, 4, or 'q'."));
    }
}

fn prompt_custom_fee_rate(style: Style) -> Result<PromptStep<FeeChoice>> {
    loop {
        let answer = ui::prompt_line("Custom fee rate in whole sat/vB (or 'q' to go back): ")?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        match trimmed.parse::<u64>() {
            Ok(rate) if (1..=MAX_CUSTOM_FEE_RATE).contains(&rate) => {
                return Ok(PromptStep::Value(FeeChoice {
                    fee_rate_sat_vb: Some(rate),
                    target_blocks: 3,
                }));
            }
            Ok(0) => {
                eprintln!("  {}", style.red("Fee rate must be at least 1 sat/vB."));
            }
            Ok(_) => {
                eprintln!(
                    "  {}",
                    style.red(&format!(
                        "Fee rate exceeds safety cap ({MAX_CUSTOM_FEE_RATE} sat/vB)."
                    ))
                );
            }
            Err(_) => {
                eprintln!(
                    "  {}",
                    style.yellow("Enter a positive whole integer (e.g. 10), or 'q'.")
                );
            }
        }
    }
}

fn prompt_spend_mode(family: Family, style: Style) -> Result<PromptStep<SpendMode>> {
    match family {
        Family::Legacy => {
            eprintln!(
                "\n{}",
                style.yellow(
                    "Note: legacy vaults (legacy-124 / legacy-124-h256) use 'fresh' mode and are nonstandard bare scripts requiring direct-to-miner relay (MARA Slipstream) or dry-run raw tx export."
                )
            );
            Ok(PromptStep::Value(SpendMode::Fresh))
        }
        Family::Pins => {
            eprintln!("\n{}", style.bold("Select PQSB spend mode:"));
            eprintln!(
                "  [1] {} (default, paper-proven fresh nonce)  [2] {} (~2x faster SegWit grinding)",
                style.bold("fresh"),
                style.bold("two-level"),
            );
            loop {
                let answer = ui::prompt_line("Spend mode [1] (or 'q' to go back): ")?;
                let trimmed = answer.trim();
                if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
                    return Ok(PromptStep::Back);
                }
                if trimmed.is_empty() || trimmed == "1" || trimmed.eq_ignore_ascii_case("fresh") {
                    return Ok(PromptStep::Value(SpendMode::Fresh));
                }
                if trimmed == "2" || trimmed.eq_ignore_ascii_case("two-level") {
                    return Ok(PromptStep::Value(SpendMode::TwoLevel));
                }
                eprintln!(
                    "  {}",
                    style.yellow("Enter 1 (fresh), 2 (two-level), or 'q'.")
                );
            }
        }
    }
}

fn prompt_dry_run(style: Style) -> Result<PromptStep<bool>> {
    eprintln!("\n{}", style.bold("Select execution mode:"));
    eprintln!(
        "  [1] Grind & broadcast (default)  [2] Dry-run only (sign, verify, print raw tx hex without broadcasting)"
    );
    loop {
        let answer = ui::prompt_line("Execution mode [1] (or 'q' to go back): ")?;
        let trimmed = answer.trim();
        if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
            return Ok(PromptStep::Back);
        }
        if trimmed.is_empty() || trimmed == "1" {
            return Ok(PromptStep::Value(false));
        }
        if trimmed == "2" {
            return Ok(PromptStep::Value(true));
        }
        eprintln!(
            "  {}",
            style.yellow("Enter 1 (grind & broadcast), 2 (dry-run), or 'q'.")
        );
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{CompressedPublicKey, PublicKey};

    use super::*;

    fn sample_regtest_p2wpkh(byte: u8) -> (String, String) {
        let secret = [byte; 32];
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&secret);
        assert!(sk.is_ok());
        if let Ok(sk) = sk {
            let pk = PublicKey::new(sk.public_key(&secp));
            let cpk = CompressedPublicKey::try_from(pk);
            assert!(cpk.is_ok());
            if let Ok(cpk) = cpk {
                let addr = Address::p2wpkh(&cpk, bitcoin::Network::Regtest);
                let hash = hex::encode(
                    sha256::Hash::hash(addr.script_pubkey().as_bytes()).to_byte_array(),
                );
                return (addr.to_string(), hash);
            }
        }
        (String::new(), String::new())
    }

    #[test]
    fn validate_wizard_address_rejects_wrong_network_and_self_spend() -> Result<()> {
        let (vault_addr, vault_hash) = sample_regtest_p2wpkh(0x11);
        let (dest_addr, _) = sample_regtest_p2wpkh(0x22);

        let (accepted, _) = validate_wizard_address(
            &dest_addr,
            Network::Regtest,
            Some(&vault_addr),
            &vault_hash,
            "destination",
        )?;
        assert_eq!(accepted, dest_addr);

        let wrong_net = validate_wizard_address(
            &dest_addr,
            Network::Mainnet,
            Some(&vault_addr),
            &vault_hash,
            "destination",
        );
        assert!(matches!(wrong_net, Err(RecoverError::NetworkMismatch(_))));

        let self_by_addr = validate_wizard_address(
            &vault_addr,
            Network::Regtest,
            Some(&vault_addr),
            &vault_hash,
            "destination",
        );
        assert!(matches!(self_by_addr, Err(RecoverError::SafetyCheck(_))));

        let self_by_hash = validate_wizard_address(
            &vault_addr,
            Network::Regtest,
            None,
            &vault_hash,
            "destination",
        );
        assert!(matches!(self_by_hash, Err(RecoverError::SafetyCheck(_))));

        Ok(())
    }

    #[test]
    fn validate_wizard_address_rejects_whitespace_without_echoing_input() {
        let secret_paste = "mysecret1 phraseword2 anotherword3";
        let err = validate_wizard_address(
            secret_paste,
            Network::Mainnet,
            None,
            &"00".repeat(32),
            "destination",
        );
        let Err(RecoverError::InvalidInput(msg)) = err else {
            assert!(err.is_err(), "expected InvalidInput for whitespace paste");
            return;
        };
        assert!(!msg.contains("mysecret1"));
        assert!(!msg.contains("phraseword2"));
        assert!(!msg.contains("anotherword3"));
    }

    #[test]
    fn scan_wave_per_kind_never_skips_or_rescans_indices_across_waves() -> Result<()> {
        use std::collections::{HashMap, HashSet};
        use std::sync::Mutex;

        use bitcoin::{Transaction, Txid};
        use lygos_qsb::kind::VaultLock;

        use crate::chain::{ChainUtxo, ScriptStats};
        use crate::watch::lock_public_fields;

        struct RecordingBackend {
            burned_hashes: HashSet<String>,
            funded_hashes: HashSet<String>,
            queried: Mutex<Vec<String>>,
        }

        impl ChainBackend for RecordingBackend {
            fn name(&self) -> &'static str {
                "mock"
            }
            fn verify_network(&self, _expected: Network) -> Result<()> {
                Ok(())
            }
            fn script_stats(&self, _spk: &Script, script_hash: &str) -> Result<ScriptStats> {
                if let Ok(mut guard) = self.queried.lock() {
                    guard.push(script_hash.to_owned());
                }
                if self.burned_hashes.contains(script_hash) {
                    return Ok(ScriptStats {
                        funded_txo_count: 1,
                        spent_txo_count: 1,
                        history_known: true,
                        ..ScriptStats::default()
                    });
                }
                if self.funded_hashes.contains(script_hash) {
                    return Ok(ScriptStats {
                        funded_txo_count: 1,
                        funded_txo_sum: 100_000,
                        history_known: true,
                        ..ScriptStats::default()
                    });
                }
                Ok(ScriptStats {
                    history_known: true,
                    ..ScriptStats::default()
                })
            }
            fn script_utxos(&self, _spk: &Script, script_hash: &str) -> Result<Vec<ChainUtxo>> {
                if self.funded_hashes.contains(script_hash) {
                    let txid = Txid::from_str(
                        "0000000000000000000000000000000000000000000000000000000000000001",
                    )
                    .map_err(|e| RecoverError::InvalidInput(e.to_string()))?;
                    return Ok(vec![ChainUtxo {
                        txid,
                        vout: 0,
                        value: 100_000,
                        confirmed: true,
                        block_height: Some(100),
                    }]);
                }
                Ok(Vec::new())
            }
            fn raw_tx(&self, _txid: &Txid) -> Result<Transaction> {
                Err(RecoverError::Chain("unused".to_owned()))
            }
            fn fee_rate(&self, _target_blocks: u32) -> Result<u64> {
                Ok(5)
            }
            fn broadcast_standard(&self, _tx: &Transaction) -> Result<Txid> {
                Err(RecoverError::Chain("unused".to_owned()))
            }
        }

        let slip21 = [0x42u8; 32];
        let network = Network::Regtest;
        let mut hash_to_slot: HashMap<String, (LockKind, u32)> = HashMap::new();
        for kind in [LockKind::Tags80, LockKind::Pins80] {
            for idx in 0..20u32 {
                let lock = VaultLock::derive(&slip21, network, kind, idx)?;
                let (_, _, hash, _, _) = lock_public_fields(&lock, network)?;
                hash_to_slot.insert(hash, (kind, idx));
            }
        }

        let burned_lock = VaultLock::derive(&slip21, network, LockKind::Tags80, 2)?;
        let (_, _, burned_hash, _, _) = lock_public_fields(&burned_lock, network)?;
        let funded_lock = VaultLock::derive(&slip21, network, LockKind::Pins80, 4)?;
        let (_, _, funded_hash, _, _) = lock_public_fields(&funded_lock, network)?;

        let backend = RecordingBackend {
            burned_hashes: HashSet::from([burned_hash]),
            funded_hashes: HashSet::from([funded_hash]),
            queried: Mutex::new(Vec::new()),
        };
        let ledger = LocalLedger::ephemeral();
        let control = Control::new();
        let mut spinner = ScanSpinner::new(false, Style::for_stderr(ui::ColorChoice::Never));

        // Wave 1 (gap_limit = 3):
        // - tags-80 hits burned vault at #2, so scans 0..=5 -> next_start = 6
        // - pins-80 has nothing in 0..=2, so scans 0..=2 -> next_start = 3
        let starts_wave1 = vec![(LockKind::Tags80, 0), (LockKind::Pins80, 0)];
        let (report1, starts_wave2) = scan_wave_per_kind(
            &slip21,
            network,
            &backend,
            &ledger,
            &starts_wave1,
            3,
            &mut spinner,
            &control,
        )?;
        assert_eq!(
            starts_wave2,
            vec![(LockKind::Tags80, 6), (LockKind::Pins80, 3)]
        );
        assert!(report1
            .vaults
            .iter()
            .all(|v| v.status != VaultStatus::Funded));

        // Wave 2 (gap_limit = 3):
        // - tags-80 continues at #6 (scans 6..=8)
        // - pins-80 continues at #3 (MUST NOT skip #3..#5!) and discovers funded vault #4!
        let (report2, starts_wave3) = scan_wave_per_kind(
            &slip21,
            network,
            &backend,
            &ledger,
            &starts_wave2,
            3,
            &mut spinner,
            &control,
        )?;
        assert_eq!(
            starts_wave3,
            vec![(LockKind::Tags80, 9), (LockKind::Pins80, 8)]
        );
        assert!(report2.vaults.iter().any(|v| v.kind == LockKind::Pins80
            && v.index == 4
            && v.status == VaultStatus::Funded));

        // Verify zero duplicate queries across both waves.
        let queried = backend
            .queried
            .lock()
            .map_err(|_| RecoverError::Chain("lock poisoned".to_owned()))?;
        let unique: HashSet<&String> = queried.iter().collect();
        assert_eq!(unique.len(), queried.len(), "no index should be re-scanned");

        // Verify every pins-80 index 0..=7 was scanned without gaps.
        let pins_indices: HashSet<u32> = queried
            .iter()
            .filter_map(|h| hash_to_slot.get(h))
            .filter(|&&(k, _)| k == LockKind::Pins80)
            .map(|&(_, idx)| idx)
            .collect();
        for expected in 0..=7u32 {
            assert!(
                pins_indices.contains(&expected),
                "pins-80 index {expected} was skipped"
            );
        }

        Ok(())
    }

    #[test]
    fn verify_offline_bundle_entries_validates_seed_burn_and_history() -> Result<()> {
        use bitcoin::absolute::LockTime;
        use bitcoin::transaction::Version;
        use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Txid, Witness};

        use crate::ledger::SpentVaultRecord;
        use crate::watch::OFFLINE_UTXO_BUNDLE_VERSION;

        let slip21 = [0x55u8; 32];
        let other_slip21 = [0x99u8; 32];
        let network = Network::Regtest;

        let make_tx_hex = |spk: &[u8], sats: u64, lock_time: u32| -> String {
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(lock_time),
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: Txid::all_zeros(),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
                }],
            };
            hex::encode(bitcoin::consensus::serialize(&tx))
        };

        let lock_ok = VaultLock::derive(&slip21, network, LockKind::Tags80, 0)?;
        let (_, spk_ok, _, _, _) = lock_public_fields(&lock_ok, network)?;

        let lock_burned = VaultLock::derive(&slip21, network, LockKind::Pins80, 1)?;
        let (_, spk_burned, hash_burned, _, _) = lock_public_fields(&lock_burned, network)?;

        let lock_other = VaultLock::derive(&other_slip21, network, LockKind::Tags80, 2)?;
        let (_, spk_other, _, _, _) = lock_public_fields(&lock_other, network)?;

        let mut ledger = LocalLedger::ephemeral();
        ledger.record_spent(SpentVaultRecord {
            network: "regtest".to_owned(),
            kind: "pins-80".to_owned(),
            index: 1,
            script_hash: hash_burned,
            funding_txid: "aa".repeat(32),
            funding_vout: 0,
            spend_txid: "bb".repeat(32),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: "02000000000000000000".to_owned(),
            broadcast: true,
            recorded_at_unix: 1_700_000_000,
        })?;

        let bundle = OfflineUtxoBundle {
            version: OFFLINE_UTXO_BUNDLE_VERSION,
            network: "regtest".to_owned(),
            suggested_fee_rates: Some(FeeSnapshot {
                fast_1b: 20,
                medium_3b: 10,
                economy_6b: 4,
            }),
            exported_at_unix: Some(1_750_000_000),
            utxos: vec![
                OfflineUtxoFile {
                    network: "regtest".to_owned(),
                    kind: "tags-80".to_owned(),
                    index: 0,
                    funding_tx_hex: make_tx_hex(&spk_ok, 150_000, 1),
                    funding_vout: 0,
                    spent_txo_count: 0,
                    history_known: false,
                    suggested_fee_rates: None,
                    exported_at_unix: None,
                },
                OfflineUtxoFile {
                    network: "regtest".to_owned(),
                    kind: "pins-80".to_owned(),
                    index: 1,
                    funding_tx_hex: make_tx_hex(&spk_burned, 90_000, 2),
                    funding_vout: 0,
                    spent_txo_count: 0,
                    history_known: true,
                    suggested_fee_rates: None,
                    exported_at_unix: None,
                },
                OfflineUtxoFile {
                    network: "regtest".to_owned(),
                    kind: "tags-80".to_owned(),
                    index: 2,
                    funding_tx_hex: make_tx_hex(&spk_other, 50_000, 3),
                    funding_vout: 0,
                    spent_txo_count: 0,
                    history_known: true,
                    suggested_fee_rates: None,
                    exported_at_unix: None,
                },
            ],
        };

        let (verified, mismatched) =
            verify_offline_bundle_entries(&bundle, network, &slip21, &ledger)?;
        assert_eq!(mismatched.len(), 1);
        assert_eq!(verified.len(), 2);

        let first = verified
            .first()
            .ok_or_else(|| RecoverError::InvalidInput("missing first".to_owned()))?;
        assert_eq!(first.vault.kind, LockKind::Tags80);
        assert_eq!(first.vault.status, VaultStatus::Funded);
        assert_eq!(first.vault.balance_sats, 150_000);
        assert!(!first.vault.history_known);
        assert!(!first.vault.warnings.is_empty());

        let second = verified
            .get(1)
            .ok_or_else(|| RecoverError::InvalidInput("missing second".to_owned()))?;
        assert_eq!(second.vault.kind, LockKind::Pins80);
        assert_eq!(second.vault.status, VaultStatus::BurnedWithDust);
        assert!(second.vault.locally_burned);

        Ok(())
    }

    #[test]
    fn offline_fee_snapshot_and_ceiling_validation() -> Result<()> {
        // Snapshot validator rejects 0 or > 10_000 on any tier.
        assert!(validate_fee_snapshot(FeeSnapshot {
            fast_1b: 25,
            medium_3b: 12,
            economy_6b: 1,
        })
        .is_some());
        assert!(validate_fee_snapshot(FeeSnapshot {
            fast_1b: 10_000,
            medium_3b: 10_000,
            economy_6b: 10_000,
        })
        .is_some());
        assert!(validate_fee_snapshot(FeeSnapshot {
            fast_1b: 0,
            medium_3b: 10,
            economy_6b: 5,
        })
        .is_none());
        assert!(validate_fee_snapshot(FeeSnapshot {
            fast_1b: 20,
            medium_3b: 0,
            economy_6b: 5,
        })
        .is_none());
        assert!(validate_fee_snapshot(FeeSnapshot {
            fast_1b: 20,
            medium_3b: 10,
            economy_6b: 10_001,
        })
        .is_none());

        // Snapshotted fees within ceiling pass.
        check_offline_fee_ceiling(10, 10_000, 100_000, true)?;
        check_offline_fee_ceiling(100, 5_000_000, 100_000_000, true)?;

        // Snapshotted rate > 10,000 sat/vB rejected.
        assert!(matches!(
            check_offline_fee_ceiling(10_001, 10_001, 10_000_000, true),
            Err(RecoverError::SafetyCheck(_))
        ));
        // Snapshotted absolute fee > 5,000,000 sats (0.05 BTC) rejected.
        assert!(matches!(
            check_offline_fee_ceiling(5_000, 5_000_001, 500_000_000, true),
            Err(RecoverError::SafetyCheck(_))
        ));
        // Snapshotted fee > 10% of vault balance rejected.
        assert!(matches!(
            check_offline_fee_ceiling(20, 10_001, 100_000, true),
            Err(RecoverError::SafetyCheck(_))
        ));

        // Explicit [4] Custom sat/vB (is_from_snapshot = false) overrides all three ceilings.
        check_offline_fee_ceiling(10_001, 10_001, 10_000_000, false)?;
        check_offline_fee_ceiling(5_000, 5_000_001, 500_000_000, false)?;
        check_offline_fee_ceiling(20, 50_000, 100_000, false)?;
        Ok(())
    }

    #[test]
    fn persist_offline_wizard_spends_promotes_hex_cleanly_without_clobber() -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        use bitcoin::absolute::LockTime;
        use bitcoin::transaction::Version;
        use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Txid, Witness};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or_default(|d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pqsb-recover-wiz-promote-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        let make_entry = |idx: u32| -> Result<SignedSpendEntry> {
            let mut prev_bytes = [0u8; 32];
            prev_bytes[..4].copy_from_slice(&idx.to_le_bytes());
            prev_bytes[4] = 0x33;
            let mut witness = Witness::new();
            witness.push([0x77u8; 32]);
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(idx),
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array(prev_bytes),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness,
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(90_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            };
            let raw_hex = hex::encode(bitcoin::consensus::serialize(&tx));
            Ok(SignedSpendEntry {
                network: "regtest".to_owned(),
                kind: "tags-80".to_owned(),
                index: idx,
                script_hash: format!("{idx:064x}"),
                funding_txid: tx.input[0].previous_output.txid.to_string(),
                funding_vout: 0,
                txid: tx.compute_txid().to_string(),
                vsize: u64::try_from(tx.vsize()).unwrap_or_default(),
                fee_sats: 1_000,
                spend_mode: "fresh".to_owned(),
                raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&raw_hex)?,
                raw_tx_hex: raw_hex,
            })
        };

        let style = Style::for_stderr(ui::ColorChoice::Never);
        let e1 = make_entry(1)?;
        let e2 = make_entry(2)?;
        let e3 = make_entry(3)?;

        // Case A: clean promotion spend.hex -> spend.json removes stale spend.hex.
        let hex_a = dir.join("clean.hex");
        let json_a = dir.join("clean.json");
        let mut tracker_a = OfflineOutputTracker {
            path: Some(hex_a.clone()),
            prompted: true,
            last_saved: None,
        };
        persist_offline_wizard_spends(
            Network::Regtest,
            std::slice::from_ref(&e1),
            &e1.raw_tx_hex,
            &mut tracker_a,
            style,
        )?;
        assert!(hex_a.exists());
        assert!(!json_a.exists());

        persist_offline_wizard_spends(
            Network::Regtest,
            &[e1.clone(), e2.clone()],
            &e2.raw_tx_hex,
            &mut tracker_a,
            style,
        )?;
        assert!(!hex_a.exists(), "superseded 1-spend .hex must be removed");
        assert!(json_a.exists());
        let verified_a = SignedSpendFile::read_and_verify(&json_a)?;
        assert_eq!(verified_a.spends.len(), 2);

        // Case B: pre-existing spend.json must NOT be clobbered during promotion!
        let hex_b = dir.join("existing.hex");
        let preexisting_json = dir.join("existing.json");
        let sentinel = "{\"sentinel\":\"do-not-overwrite\"}\n";
        fs::write(&preexisting_json, sentinel)?;

        let mut tracker_b = OfflineOutputTracker {
            path: Some(hex_b.clone()),
            prompted: true,
            last_saved: None,
        };
        persist_offline_wizard_spends(
            Network::Regtest,
            std::slice::from_ref(&e1),
            &e1.raw_tx_hex,
            &mut tracker_b,
            style,
        )?;
        assert!(hex_b.exists());

        persist_offline_wizard_spends(
            Network::Regtest,
            &[e1.clone(), e2.clone()],
            &e2.raw_tx_hex,
            &mut tracker_b,
            style,
        )?;
        assert!(!hex_b.exists(), "superseded .hex must be removed");
        assert_eq!(
            fs::read_to_string(&preexisting_json)?,
            sentinel,
            "pre-existing .json must not be clobbered"
        );
        let promoted_path = tracker_b
            .path
            .clone()
            .ok_or_else(|| RecoverError::InvalidInput("missing promoted path".to_owned()))?;
        assert_ne!(promoted_path, preexisting_json);
        assert_eq!(
            SignedSpendFile::read_and_verify(&promoted_path)?
                .spends
                .len(),
            2
        );

        // 3rd spend updates the session's promoted bundle cleanly.
        persist_offline_wizard_spends(
            Network::Regtest,
            &[e1, e2, e3.clone()],
            &e3.raw_tx_hex,
            &mut tracker_b,
            style,
        )?;
        assert_eq!(
            SignedSpendFile::read_and_verify(&promoted_path)?
                .spends
                .len(),
            3
        );
        assert_eq!(fs::read_to_string(&preexisting_json)?, sentinel);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
