//! Guided interactive recovery wizard for `pqsb-recover`.
//!
//! Walks an interactive terminal user end-to-end through network verification,
//! local ledger safety checks, one-time BIP-39 seed loading (kept in zeroizing
//! memory for the session), multi-kind vault discovery, human-verifiable
//! transaction review, CPU spend grinding, and broadcast.

use std::str::FromStr;
use std::sync::atomic::AtomicBool;

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Address, Script, ScriptBuf};
use lygos_qsb::kind::{Family, LockKind};
use lygos_qsb::search::Control;
use lygos_qsb::spend::{is_payment_destination, SpendMode};
use lygos_qsb::Network;

use crate::chain::{ChainBackend, SlipstreamRelay};
use crate::cli::{
    build_relay_if_needed, format_seed_loaded_line, parse_kinds_csv, print_spend_result_styled,
    render_review_card_for_spend, render_scan_report_styled, Cli, RecoverArgs,
};
use crate::error::{RecoverError, Result};
use crate::gpu::{self, GpuSession, GpuStatus};
use crate::ledger::LocalLedger;
use crate::scan::{
    scan_vaults_with_progress, DiscoveredVault, ScanOptions, ScanReport, VaultStatus,
};
use crate::seed::{SeedMaterial, SeedSource};
use crate::spend::{execute_prepared_spend, prepare_spend, PreparedSpend, SpendRequest};
use crate::ui::{self, GrindProgressConfig, ScanSpinner, Style};

/// Exclusive upper bound on derivation spec v1 vault indices (`2^31`).
const MAX_VAULT_INDEX_EXCLUSIVE: u32 = 1 << 31;

/// Additional indices scanned when the user opts to scan deeper.
const DEEPER_SCAN_STEP: u32 = 40;

/// Upper sanity cap on manually entered custom fee rates (sat/vB).
const MAX_CUSTOM_FEE_RATE: u64 = 10_000;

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
        let Some(selected) = select_vault_from_list(remaining, session.stderr_style)? else {
            eprintln!("{}", session.stderr_style.dim("Exiting wizard."));
            return Ok(());
        };

        let spent_vault = recover_single_vault(session, &selected)?;
        if session.control.is_cancelled() {
            return Err(RecoverError::Cancelled);
        }
        if spent_vault {
            remaining.retain(|v| {
                !(v.kind == selected.kind
                    && v.index == selected.index
                    && v.script_hash == selected.script_hash)
            });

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

fn select_vault_from_list(
    remaining: &[DiscoveredVault],
    style: Style,
) -> Result<Option<DiscoveredVault>> {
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
            style.bold(&format!("{:<12}", vault.kind.id())),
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
            return Ok(remaining.first().cloned());
        }
        if let Ok(choice) = trimmed.parse::<usize>() {
            if choice >= 1 {
                if let Some(vault) = remaining.get(choice.saturating_sub(1)) {
                    return Ok(Some(vault.clone()));
                }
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

fn collect_wizard_spend_request(
    session: &WizardSession<'_>,
    vault: &DiscoveredVault,
    allow_unknown_history: bool,
) -> Result<Option<(SpendRequest, Option<SlipstreamRelay>)>> {
    let style = session.stderr_style;

    let legacy_missing_relay = vault.kind.family() == Family::Legacy
        && !matches!(session.network, Network::Mainnet | Network::Testnet4)
        && session.args.slipstream_url.is_none();

    if legacy_missing_relay && !session.args.dry_run {
        eprintln!(
            "\n{}",
            style.yellow_bold(&format!(
                "Note: legacy-124 on {} has no default miner relay (live broadcast requires `--slipstream-url <URL>`).",
                session.network.label(),
            ))
        );
        if !ui::confirm_default_yes(
            "Continue in dry-run mode (sign, verify, and print raw tx hex without broadcasting)?",
            style,
        )? {
            eprintln!(
                "{}",
                style.dim(
                    "Re-run with `--slipstream-url <URL>` to broadcast legacy-124 directly on this network."
                )
            );
            return Ok(None);
        }
    }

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
                    "Note: legacy-124 uses 'fresh' mode and is a nonstandard bare script requiring direct-to-miner relay (MARA Slipstream) or dry-run raw tx export."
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
}
