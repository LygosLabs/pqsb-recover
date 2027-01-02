//! Terminal UI toolkit for `pqsb-recover`.
//!
//! Zero-dependency styling, pure-integer Bitcoin amount and duration formatting,
//! framed transaction review cards, TTY-safe prompts, and throttled live stderr
//! progress indicators honoring `NO_COLOR` and `CLICOLOR_FORCE`.

use std::env;
use std::ffi::OsStr;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use bitcoin::Txid;
use lygos_qsb::kind::LockKind;
use lygos_qsb::search::Control;
use lygos_qsb::spend::SpendMode;
use lygos_qsb::Network;

use crate::error::{RecoverError, Result};
use crate::scan::VaultStatus;

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// User preference for ANSI color output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorChoice {
    /// Emit ANSI color when connected to a terminal and `NO_COLOR` is not set
    /// (or when `CLICOLOR_FORCE` is non-empty and not `"0"`).
    #[default]
    Auto,
    /// Always emit ANSI color codes.
    Always,
    /// Never emit ANSI color codes.
    Never,
}

/// ANSI styling helper bound to a specific output stream's color capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    enabled: bool,
}

impl Style {
    /// Resolve color output for `stdout`.
    pub fn for_stdout(choice: ColorChoice) -> Self {
        Self::resolve_for_stream(choice, io::stdout().is_terminal())
    }

    /// Resolve color output for `stderr`.
    pub fn for_stderr(choice: ColorChoice) -> Self {
        Self::resolve_for_stream(choice, io::stderr().is_terminal())
    }

    fn resolve_for_stream(choice: ColorChoice, is_terminal: bool) -> Self {
        let no_color = env::var_os("NO_COLOR");
        let clicolor_force = env::var_os("CLICOLOR_FORCE");
        Self {
            enabled: resolve_color(
                choice,
                is_terminal,
                no_color.as_deref(),
                clicolor_force.as_deref(),
            ),
        }
    }

    /// Whether ANSI color sequences are active for this style.
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn green_bold(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    pub fn yellow(self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn yellow_bold(self, text: &str) -> String {
        self.paint("1;33", text)
    }

    pub fn red(self, text: &str) -> String {
        self.paint("31", text)
    }

    pub fn red_bold(self, text: &str) -> String {
        self.paint("1;31", text)
    }

    pub fn cyan(self, text: &str) -> String {
        self.paint("36", text)
    }

    pub fn cyan_bold(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    pub fn white_bold(self, text: &str) -> String {
        self.paint("1;37", text)
    }

    /// Styled network badge: red bold for Mainnet, cyan bold for Testnet4/Signet,
    /// yellow bold for Regtest.
    pub fn network_badge(self, network: Network) -> String {
        match network {
            Network::Mainnet => self.red_bold("MAINNET"),
            Network::Testnet4 => self.cyan_bold("TESTNET4"),
            Network::Signet => self.cyan_bold("SIGNET"),
            Network::Regtest => self.yellow_bold("REGTEST"),
        }
    }

    /// Human-friendly vault status badge padded to `width` visible characters
    /// BEFORE wrapping ANSI codes so columnar tables align exactly.
    pub fn status_badge_padded(self, status: VaultStatus, width: usize) -> String {
        let label = match status {
            VaultStatus::Funded => "FUNDED",
            VaultStatus::FundedMultiUtxo => "MULTI-UTXO",
            VaultStatus::Burned => "BURNED",
            VaultStatus::BurnedWithDust => "BURNED+DUST",
            VaultStatus::Unused => "UNUSED",
        };
        let padded = format!("{label:<width$}");
        match status {
            VaultStatus::Funded => self.green_bold(&padded),
            VaultStatus::FundedMultiUtxo => self.yellow_bold(&padded),
            VaultStatus::Burned | VaultStatus::Unused => self.dim(&padded),
            VaultStatus::BurnedWithDust => self.red_bold(&padded),
        }
    }
}

fn resolve_color(
    choice: ColorChoice,
    is_terminal: bool,
    no_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if no_color.is_some_and(|v| !v.is_empty()) {
                return false;
            }
            if clicolor_force.is_some_and(|v| !v.is_empty() && v != "0") {
                return true;
            }
            is_terminal
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-integer formatting helpers (zero floating-point arithmetic)
// ---------------------------------------------------------------------------

/// Format a satoshi count with thousands separators (e.g. `25,000,000`).
pub fn format_sats_commas(sats: u64) -> String {
    let digits = sats.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len.saturating_add(len / 3));
    for (idx, ch) in digits.chars().enumerate() {
        let remaining = len.saturating_sub(idx);
        if idx > 0 && remaining.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format satoshis as an 8-decimal BTC string (e.g. `0.25000000 BTC`).
pub fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08} BTC")
}

/// Format satoshis with both BTC and comma-separated satoshis
/// (e.g. `0.25000000 BTC (25,000,000 sats)`).
pub fn format_sats_btc(sats: u64) -> String {
    format!("{} ({} sats)", format_btc(sats), format_sats_commas(sats))
}

/// Format large integer counts compactly without floating-point arithmetic
/// (`999`, `1.5k`, `124.6M`, `2.1B`).
pub fn format_compact_count(n: u64) -> String {
    if n < 1_000 {
        format_sats_commas(n)
    } else if n < 1_000_000 {
        let whole = n / 1_000;
        let tenth = (n % 1_000) / 100;
        format!("{whole}.{tenth}k")
    } else if n < 1_000_000_000 {
        let whole = n / 1_000_000;
        let tenth = (n % 1_000_000) / 100_000;
        format!("{whole}.{tenth}M")
    } else {
        let whole = n / 1_000_000_000;
        let tenth = (n % 1_000_000_000) / 100_000_000;
        format!("{whole}.{tenth}B")
    }
}

/// Format elapsed seconds as `MM:SS` under one hour, or `Xh YYm ZZs` at or above one hour.
pub fn format_duration(secs: u64) -> String {
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_secs = secs % 60;
    if hours == 0 {
        format!("{mins:02}:{rem_secs:02}")
    } else {
        format!("{hours}h {mins:02}m {rem_secs:02}s")
    }
}

fn format_compact_duration(secs: u64) -> String {
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_secs = secs % 60;
    if hours == 0 {
        format!("{mins:02}:{rem_secs:02}")
    } else {
        format!("{hours}h{mins:02}m")
    }
}

/// Shell-quote a filesystem path only when it is empty or contains whitespace /
/// shell metacharacters, leaving ordinary paths clean and unquoted.
pub fn shell_quote_path(path: &Path) -> String {
    let raw = path.display().to_string();
    let is_safe = !raw.is_empty()
        && raw.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '/' | '.' | '_' | '-' | '+' | '@' | ':' | '=' | ',')
        });
    if is_safe {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

/// Public block-explorer URL for a broadcast transaction, or `None` on regtest.
pub fn explorer_tx_url(network: Network, txid: &Txid) -> Option<String> {
    match network {
        Network::Mainnet => Some(format!("https://mempool.space/tx/{txid}")),
        Network::Testnet4 => Some(format!("https://mempool.space/testnet4/tx/{txid}")),
        Network::Signet => Some(format!("https://mutinynet.com/tx/{txid}")),
        Network::Regtest => None,
    }
}

/// Safe runtime check for CPU SHA-256 hardware acceleration instructions.
pub fn cpu_sha256_acceleration() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("sha") {
            return "x86-64 SHA-NI";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return "ARMv8 SHA-2";
        }
    }
    "portable software"
}

/// Approximate expected mean search tries for human progress context only.
pub fn expected_mean_tries(kind: LockKind, mode: SpendMode) -> u64 {
    match (kind, mode) {
        (LockKind::Tags79H256Turbo, _) => 8_600_000,
        (LockKind::Tags85H256, _) => 929_000_000,
        (LockKind::Tags87H256, _) => 2_210_000_000,
        (LockKind::Legacy124 | LockKind::Legacy124H256, _) => 1u64 << 28,
        (LockKind::Tags80 | LockKind::Pins80 | LockKind::Mpins80Dev, SpendMode::TwoLevel) => {
            1u64 << 30
        }
        _ => 1u64 << 31,
    }
}

fn format_fee_pct_bps(fee_sats: u64, input_sats: u64) -> String {
    if input_sats == 0 {
        return "0.00%".to_owned();
    }
    let num = u128::from(fee_sats).saturating_mul(10_000);
    let den = u128::from(input_sats);
    let bps = num.saturating_add(den / 2) / den;
    let whole_pct = bps / 100;
    let frac_pct = bps % 100;
    format!("{whole_pct}.{frac_pct:02}%")
}

// ---------------------------------------------------------------------------
// Framed Transaction Review Card
// ---------------------------------------------------------------------------

/// Pre-spend transaction details rendered in [`format_review_card`].
#[derive(Debug, Clone)]
pub struct ReviewCardData<'a> {
    pub network: Network,
    pub kind: LockKind,
    pub index: u32,
    pub vault_target: &'a str,
    pub funding_outpoint: &'a str,
    pub input_sats: u64,
    pub destination: &'a str,
    pub output_sats: u64,
    pub change_address: Option<&'a str>,
    pub change_sats: u64,
    pub p2a_anchor_sats: u64,
    pub fee_sats: u64,
    pub vsize_bound: u64,
    pub effective_sat_vb: u64,
    pub spend_mode: SpendMode,
    pub truc: bool,
    pub threads: usize,
    pub gpu_engine: Option<&'a str>,
    pub resuming_tries: Option<u64>,
    pub broadcast_target: &'a str,
    pub dry_run: bool,
    pub warnings: &'a [String],
}

enum CardRow {
    Line(String),
    Separator,
}

/// Render a framed, human-verifiable Bitcoin transaction review card.
pub fn format_review_card(data: &ReviewCardData<'_>, style: Style, unicode: bool) -> String {
    let mut rows = Vec::new();
    push_review_header(&mut rows, data, style);
    rows.push(CardRow::Separator);
    push_review_vault_and_outputs(&mut rows, data, style);
    rows.push(CardRow::Separator);
    push_review_execution(&mut rows, data, style);
    rows.push(CardRow::Separator);
    push_review_warnings(&mut rows, data, style);
    render_card_box(&rows, style, unicode)
}

fn push_review_header(rows: &mut Vec<CardRow>, data: &ReviewCardData<'_>, style: Style) {
    let title = if data.dry_run {
        format!(
            "{}  {}  {}",
            style.white_bold("PQSB VAULT SPEND REVIEW"),
            style.yellow_bold("[DRY-RUN]"),
            style.network_badge(data.network),
        )
    } else {
        format!(
            "{}  {}",
            style.white_bold("PQSB VAULT SPEND REVIEW"),
            style.network_badge(data.network),
        )
    };
    rows.push(CardRow::Line(title));
}

fn push_review_vault_and_outputs(rows: &mut Vec<CardRow>, data: &ReviewCardData<'_>, style: Style) {
    rows.push(CardRow::Line(format!(
        "{:<14}{}",
        "Vault:",
        style.bold(&format!("{} #{}", data.kind.id(), data.index))
    )));
    rows.push(CardRow::Line(format!(
        "{:<14}{}",
        "Vault target:", data.vault_target
    )));
    rows.push(CardRow::Line(format!(
        "{:<14}{}",
        "Funding UTXO:", data.funding_outpoint
    )));
    rows.push(CardRow::Line(format!(
        "{:<14}{}",
        "Input:",
        style.bold(&format_sats_btc(data.input_sats))
    )));

    rows.push(CardRow::Separator);

    let is_partial = data.change_address.is_some() || data.change_sats > 0;
    let dest_label = if is_partial { "Send to:" } else { "Sweep to:" };
    let amt_label = if is_partial {
        "Send amount:"
    } else {
        "Receive:"
    };

    rows.push(CardRow::Line(format!(
        "{dest_label:<14}{}",
        style.cyan_bold(data.destination)
    )));
    rows.push(CardRow::Line(format!(
        "{amt_label:<14}{}",
        style.green_bold(&format_sats_btc(data.output_sats))
    )));

    if let Some(change_addr) = data.change_address {
        rows.push(CardRow::Line(format!("{:<14}{change_addr}", "Change to:")));
    }
    if data.change_sats > 0 || data.change_address.is_some() {
        rows.push(CardRow::Line(format!(
            "{:<14}{}",
            "Change:",
            format_sats_btc(data.change_sats)
        )));
    }
    if data.truc || data.p2a_anchor_sats > 0 {
        rows.push(CardRow::Line(format!(
            "{:<14}{} (TRUC v3 CPFP, SIGHASH_ALL 0x01)",
            "P2A anchor:",
            style.cyan(&format!(
                "{} sats",
                format_sats_commas(data.p2a_anchor_sats)
            ))
        )));
    }

    let fee_pct = format_fee_pct_bps(data.fee_sats, data.input_sats);
    rows.push(CardRow::Line(format!(
        "{:<14}{}",
        "Fee:",
        style.yellow_bold(&format_sats_btc(data.fee_sats))
    )));
    rows.push(CardRow::Line(format!(
        "{:<14}~{} sat/vB | max {} vB | {} of input",
        "Fee rate:",
        format_sats_commas(data.effective_sat_vb),
        format_sats_commas(data.vsize_bound),
        fee_pct,
    )));
}

fn push_review_execution(rows: &mut Vec<CardRow>, data: &ReviewCardData<'_>, style: Style) {
    let cpu_desc = match data.threads {
        0 => "CPU (auto cores)".to_owned(),
        1 => "CPU (1 thread)".to_owned(),
        n => format!("CPU ({n} threads)"),
    };
    let engine_desc = match data.gpu_engine {
        Some(gpu) => format!("{cpu_desc} + {}", style.cyan_bold(gpu)),
        None => cpu_desc,
    };
    rows.push(CardRow::Line(format!(
        "{:<14}{}{}",
        "Spend mode:",
        style.bold(data.spend_mode.id()),
        if data.truc { " + TRUC v3 (P2A)" } else { "" }
    )));
    rows.push(CardRow::Line(format!("{:<14}{engine_desc}", "Engine:")));

    if let Some(tries) = data.resuming_tries {
        rows.push(CardRow::Line(format!(
            "{:<14}{}",
            "Checkpoint:",
            style.cyan(&format!(
                "resuming from {} tries ({})",
                format_compact_count(tries),
                format_sats_commas(tries)
            ))
        )));
    }

    let broadcast_line = if data.dry_run {
        if data.broadcast_target.is_empty() {
            style.yellow_bold("DRY-RUN (will NOT broadcast)")
        } else {
            style.yellow_bold(&format!(
                "DRY-RUN (will NOT broadcast; target: {})",
                data.broadcast_target
            ))
        }
    } else {
        data.broadcast_target.to_owned()
    };
    rows.push(CardRow::Line(format!(
        "{:<14}{broadcast_line}",
        "Broadcast:"
    )));
}

fn push_review_warnings(rows: &mut Vec<CardRow>, data: &ReviewCardData<'_>, style: Style) {
    const WRAP_WIDTH: usize = 74;
    let one_time = "ONE-TIME PQSB VAULT: Signing and releasing this spend permanently burns this vault. Never send new funds to this vault or re-grind a different spend.";
    for (idx, line) in wrap_text(one_time, WRAP_WIDTH).into_iter().enumerate() {
        let styled = if idx == 0 {
            style.red_bold(&line)
        } else {
            style.red(&line)
        };
        rows.push(CardRow::Line(styled));
    }

    for warning in data.warnings {
        let prefixed = format!("WARNING: {warning}");
        for line in wrap_text(&prefixed, WRAP_WIDTH) {
            rows.push(CardRow::Line(style.yellow_bold(&line)));
        }
    }
}

fn render_card_box(rows: &[CardRow], style: Style, unicode: bool) -> String {
    let (tl, tr, bl, br, h, v, ml, mr) = if unicode {
        ("┌", "┐", "└", "┘", "─", "│", "├", "┤")
    } else {
        ("+", "+", "+", "+", "-", "|", "+", "+")
    };

    let mut content_width = 74usize;
    for row in rows {
        if let CardRow::Line(text) = row {
            content_width = content_width.max(visible_char_count(text));
        }
    }
    let rule = h.repeat(content_width.saturating_add(2));

    let mut out = String::new();
    out.push_str(&style.dim(&format!("{tl}{rule}{tr}")));
    out.push('\n');

    for row in rows {
        match row {
            CardRow::Separator => {
                out.push_str(&style.dim(&format!("{ml}{rule}{mr}")));
                out.push('\n');
            }
            CardRow::Line(text) => {
                let pad = content_width.saturating_sub(visible_char_count(text));
                out.push_str(&style.dim(v));
                out.push(' ');
                out.push_str(text);
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push(' ');
                out.push_str(&style.dim(v));
                out.push('\n');
            }
        }
    }

    out.push_str(&style.dim(&format!("{bl}{rule}{br}")));
    out
}

fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    let width = max_width.max(20);
    let mut lines = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            current.push_str(word);
        } else if current
            .chars()
            .count()
            .saturating_add(1)
            .saturating_add(word_len)
            <= width
        {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::replace(&mut current, word.to_owned()));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn visible_char_count(s: &str) -> usize {
    let mut count = 0usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if let Some('[') = chars.next() {
                for esc in chars.by_ref() {
                    if esc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            count = count.saturating_add(1);
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Interactive confirmation & prompt helpers
// ---------------------------------------------------------------------------

/// Returns `true` when both `stdin` and `stderr` are attached to interactive terminals.
pub fn is_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Write `prompt` to `stderr` and read a single trimmed line from `stdin`.
///
/// Returns [`RecoverError::Cancelled`] cleanly on EOF or signal interruption.
pub fn prompt_line(prompt: &str) -> Result<String> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    drop(stderr);

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    read_trimmed_line(&mut reader)
}

/// Ask a yes/no question defaulting to `false` (`[y/N]`).
///
/// Accepts only `"y"` or `"yes"` (case-insensitive) as `true`, and empty or
/// `"n"`/`"no"` as `false`. Re-prompts once on unrecognized input before
/// returning `false`.
pub fn confirm_default_no(prompt: &str, style: Style) -> Result<bool> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr().lock();
    confirm_inner(&mut reader, &mut stderr, prompt, style, false)
}

/// Ask a yes/no question defaulting to `true` (`[Y/n]`).
///
/// Accepts empty or `"y"`/`"yes"` (case-insensitive) as `true`, and `"n"`/`"no"`
/// as `false`. Re-prompts once on unrecognized input before returning `false`.
pub fn confirm_default_yes(prompt: &str, style: Style) -> Result<bool> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr().lock();
    confirm_inner(&mut reader, &mut stderr, prompt, style, true)
}

fn confirm_inner<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    style: Style,
    default_yes: bool,
) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let formatted_prompt =
        if prompt.contains("[y/N]") || prompt.contains("[Y/n]") || prompt.contains("[y/n]") {
            if prompt.ends_with(' ') {
                prompt.to_owned()
            } else {
                format!("{prompt} ")
            }
        } else {
            format!("{} {}: ", prompt.trim_end(), style.dim(hint))
        };

    for attempt in 0..2 {
        write!(writer, "{formatted_prompt}")?;
        writer.flush()?;
        let answer = read_trimmed_line(reader)?;
        if answer.is_empty() {
            return Ok(default_yes);
        }
        if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
            return Ok(true);
        }
        if answer.eq_ignore_ascii_case("n") || answer.eq_ignore_ascii_case("no") {
            return Ok(false);
        }
        if attempt == 0 {
            writeln!(writer, "  {}", style.yellow("Please answer 'y' or 'n'."))?;
            writer.flush()?;
        }
    }

    Ok(false)
}

fn read_trimmed_line<R: BufRead>(reader: &mut R) -> Result<String> {
    let mut buf = String::new();
    match reader.read_line(&mut buf) {
        Ok(0) => Err(RecoverError::Cancelled),
        Ok(_) => Ok(buf.trim().to_owned()),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => Err(RecoverError::Cancelled),
        Err(err) => Err(RecoverError::Io(err)),
    }
}

// ---------------------------------------------------------------------------
// Live stderr progress helpers
// ---------------------------------------------------------------------------

/// Throttled single-line stderr spinner for multi-kind vault scanning.
pub struct ScanSpinner {
    enabled: bool,
    tty: bool,
    style: Style,
    frame: usize,
    started: Instant,
    last_draw: Option<Instant>,
}

impl ScanSpinner {
    /// Create a new scan spinner bound to `stderr`. Silent when `!enabled` or
    /// when `stderr` is not a TTY.
    pub fn new(enabled: bool, style: Style) -> Self {
        Self {
            enabled,
            tty: io::stderr().is_terminal(),
            style,
            frame: 0,
            started: Instant::now(),
            last_draw: None,
        }
    }

    /// Update the live scan status line, throttled to roughly 10 Hz (~100 ms).
    #[allow(
        clippy::too_many_arguments,
        reason = "scan progress update carries display state fields for a single compact status line"
    )]
    pub fn update(
        &mut self,
        network: Network,
        backend: &str,
        kind: LockKind,
        index: u32,
        checked: usize,
        funded: usize,
        total_hint: Option<usize>,
    ) {
        if !self.enabled || !self.tty {
            return;
        }
        if self
            .last_draw
            .is_some_and(|last| last.elapsed() < Duration::from_millis(100))
        {
            return;
        }

        let glyph = SPINNER_FRAMES
            .get(self.frame % SPINNER_FRAMES.len())
            .copied()
            .unwrap_or("-");
        self.frame = self.frame.wrapping_add(1);
        self.last_draw = Some(Instant::now());

        let line = format_scan_progress_line(
            self.style,
            glyph,
            network,
            backend,
            kind,
            index,
            checked,
            funded,
            total_hint,
            self.started.elapsed().as_secs(),
        );

        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K{line}");
        let _ = stderr.flush();
    }

    /// Clear the spinner line from `stderr` and flush.
    pub fn finish(&mut self) {
        if self.enabled && self.tty && self.last_draw.is_some() {
            let mut stderr = io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
            self.last_draw = None;
        }
    }
}

impl Drop for ScanSpinner {
    fn drop(&mut self) {
        self.finish();
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal formatter keeps all scan status fields explicit and unit-testable"
)]
fn format_scan_progress_line(
    style: Style,
    glyph: &str,
    network: Network,
    backend: &str,
    kind: LockKind,
    index: u32,
    checked: usize,
    funded: usize,
    total_hint: Option<usize>,
    elapsed_secs: u64,
) -> String {
    let elapsed = format_compact_duration(elapsed_secs);
    let progress_str = match total_hint {
        Some(total) => format!("{checked}/{total}"),
        None => format!("{checked} chk"),
    };
    let funded_str = if funded > 0 {
        style.green_bold(&format!("{funded} funded"))
    } else {
        style.dim("0 funded")
    };
    format!(
        "{} Scan {} ({backend}) {} #{index} {progress_str} {funded_str} {elapsed}",
        style.cyan_bold(glyph),
        style.network_badge(network),
        style.bold(kind.id()),
    )
}

/// Configuration for [`with_grind_progress`].
#[derive(Debug, Clone, Copy)]
pub struct GrindProgressConfig<'a> {
    pub enabled: bool,
    pub style: Style,
    pub kind: LockKind,
    pub index: u32,
    pub mode: SpendMode,
    pub threads: usize,
    pub gpu_active: bool,
    pub resumed_tries: u64,
    pub done_before: u64,
    pub search_active: Option<&'a AtomicBool>,
}

struct StopOnDrop<'a>(&'a (Mutex<bool>, Condvar));

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = self.0;
        let mut stopped = match lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *stopped = true;
        cvar.notify_all();
    }
}

/// Execute `f` while rendering a live, throttled single-line PQSB grinding
/// progress display on `stderr` when `cfg.enabled` is true and `stderr` is a TTY.
///
/// Uses [`std::thread::scope`] so any `&Control` reference works without `'static`
/// lifetimes and the background UI thread is guaranteed to wake, clear its
/// line, and join before returning (even on error or panic unwind).
pub fn with_grind_progress<R, F>(cfg: GrindProgressConfig<'_>, control: &Control, f: F) -> R
where
    F: FnOnce() -> R,
{
    if !cfg.enabled || !io::stderr().is_terminal() {
        return f();
    }

    let effective_threads = if cfg.threads == 0 {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    } else {
        cfg.threads
    };
    let stop_signal = (Mutex::new(false), Condvar::new());

    std::thread::scope(|scope| {
        let stop_ref = &stop_signal;
        let handle = scope.spawn(move || {
            run_grind_progress_loop(cfg, effective_threads, control, stop_ref);
        });

        let stop_guard = StopOnDrop(&stop_signal);
        let result = f();
        drop(stop_guard);
        let _ = handle.join();
        result
    })
}

fn run_grind_progress_loop(
    cfg: GrindProgressConfig<'_>,
    effective_threads: usize,
    control: &Control,
    stop_signal: &(Mutex<bool>, Condvar),
) {
    let started = Instant::now();
    let mean_tries = expected_mean_tries(cfg.kind, cfg.mode);
    let mut frame = 0usize;
    let mut drew_any = false;
    let mut saw_search_active = false;
    let (lock, cvar) = stop_signal;

    loop {
        if control.is_cancelled() {
            break;
        }
        let stopped_guard = match lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *stopped_guard {
            break;
        }
        let (guard, _) = match cvar.wait_timeout(stopped_guard, Duration::from_millis(200)) {
            Ok(res) => res,
            Err(poisoned) => poisoned.into_inner(),
        };
        let done = *guard;
        drop(guard);
        if done || control.is_cancelled() {
            break;
        }

        if let Some(flag) = cfg.search_active {
            if flag.load(Ordering::SeqCst) {
                saw_search_active = true;
            } else if saw_search_active {
                break;
            }
        }

        let session_tries = control.done().saturating_sub(cfg.done_before);
        let total_tries = cfg.resumed_tries.saturating_add(session_tries);
        let line = format_grind_progress_line(
            cfg,
            effective_threads,
            frame,
            started.elapsed(),
            session_tries,
            total_tries,
            mean_tries,
        );
        frame = frame.wrapping_add(1);

        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K{line}");
        let _ = stderr.flush();
        drew_any = true;
    }

    if drew_any {
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K");
        let _ = stderr.flush();
    }
}

fn format_grind_progress_line(
    cfg: GrindProgressConfig<'_>,
    effective_threads: usize,
    frame: usize,
    elapsed: Duration,
    session_tries: u64,
    total_tries: u64,
    mean_tries: u64,
) -> String {
    let glyph = SPINNER_FRAMES
        .get(frame % SPINNER_FRAMES.len())
        .copied()
        .unwrap_or("-");
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let tries_per_sec = if elapsed_ms == 0 {
        0
    } else {
        let rate = u128::from(session_tries).saturating_mul(1_000) / u128::from(elapsed_ms);
        u64::try_from(rate).unwrap_or(u64::MAX)
    };
    let pct_str = if mean_tries == 0 {
        "~0%".to_owned()
    } else {
        let pct = u128::from(total_tries).saturating_mul(100) / u128::from(mean_tries);
        if pct > 100 {
            ">100%".to_owned()
        } else {
            format!("~{pct}%")
        }
    };

    let mode_tag = match cfg.mode {
        SpendMode::FreshAligned if cfg.gpu_active || cfg.kind.id().len() > 12 => "aligned",
        SpendMode::TwoLevel if cfg.kind.id().len() > 12 => "2L",
        _ => cfg.mode.id(),
    };
    let engine_tag = if cfg.gpu_active {
        format!("{effective_threads}T+G")
    } else {
        format!("{effective_threads}T")
    };

    format!(
        "{} {} #{} ({mode_tag},{engine_tag}) {} {} {}/s {} {}",
        cfg.style.cyan_bold(glyph),
        cfg.style.bold(cfg.kind.id()),
        cfg.index,
        format_compact_duration(elapsed.as_secs()),
        cfg.style.white_bold(&format_compact_count(total_tries)),
        format_compact_count(tries_per_sec),
        pct_str,
        cfg.style.dim("^C:save"),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::str::FromStr;

    use super::*;

    #[test]
    fn format_sats_commas_handles_boundaries() {
        assert_eq!(format_sats_commas(0), "0");
        assert_eq!(format_sats_commas(9), "9");
        assert_eq!(format_sats_commas(999), "999");
        assert_eq!(format_sats_commas(1_000), "1,000");
        assert_eq!(format_sats_commas(25_000_000), "25,000,000");
        assert_eq!(
            format_sats_commas(2_100_000_000_000_000),
            "2,100,000,000,000,000"
        );
    }

    #[test]
    fn format_btc_and_sats_btc_are_exact_integer() {
        assert_eq!(format_btc(0), "0.00000000 BTC");
        assert_eq!(format_btc(1), "0.00000001 BTC");
        assert_eq!(format_btc(25_000_000), "0.25000000 BTC");
        assert_eq!(format_btc(100_000_000), "1.00000000 BTC");
        assert_eq!(
            format_sats_btc(25_000_000),
            "0.25000000 BTC (25,000,000 sats)"
        );
    }

    #[test]
    fn format_compact_count_scales_cleanly() {
        assert_eq!(format_compact_count(0), "0");
        assert_eq!(format_compact_count(999), "999");
        assert_eq!(format_compact_count(1_000), "1.0k");
        assert_eq!(format_compact_count(15_600), "15.6k");
        assert_eq!(format_compact_count(999_999), "999.9k");
        assert_eq!(format_compact_count(1_000_000), "1.0M");
        assert_eq!(format_compact_count(124_600_000), "124.6M");
        assert_eq!(format_compact_count(1_000_000_000), "1.0B");
        assert_eq!(format_compact_count(2_147_483_648), "2.1B");
    }

    #[test]
    fn format_duration_switches_at_one_hour() {
        assert_eq!(format_duration(0), "00:00");
        assert_eq!(format_duration(8), "00:08");
        assert_eq!(format_duration(65), "01:05");
        assert_eq!(format_duration(3_599), "59:59");
        assert_eq!(format_duration(3_600), "1h 00m 00s");
        assert_eq!(format_duration(7_325), "2h 02m 05s");
    }

    #[test]
    fn explorer_tx_url_matches_networks() -> Result<()> {
        let txid =
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001")
                .map_err(|err| RecoverError::InvalidInput(err.to_string()))?;
        assert_eq!(
            explorer_tx_url(Network::Mainnet, &txid).as_deref(),
            Some("https://mempool.space/tx/0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(
            explorer_tx_url(Network::Testnet4, &txid).as_deref(),
            Some("https://mempool.space/testnet4/tx/0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(
            explorer_tx_url(Network::Signet, &txid).as_deref(),
            Some("https://mutinynet.com/tx/0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(explorer_tx_url(Network::Regtest, &txid), None);
        Ok(())
    }

    #[test]
    fn style_color_resolution_and_badges() {
        assert!(resolve_color(
            ColorChoice::Always,
            false,
            Some(OsStr::new("1")),
            None
        ));
        assert!(!resolve_color(
            ColorChoice::Never,
            true,
            None,
            Some(OsStr::new("1"))
        ));
        assert!(resolve_color(ColorChoice::Auto, true, None, None));
        assert!(!resolve_color(ColorChoice::Auto, false, None, None));
        assert!(!resolve_color(
            ColorChoice::Auto,
            true,
            Some(OsStr::new("1")),
            None
        ));
        assert!(resolve_color(
            ColorChoice::Auto,
            true,
            Some(OsStr::new("")),
            None
        ));
        assert!(resolve_color(
            ColorChoice::Auto,
            false,
            None,
            Some(OsStr::new("1"))
        ));
        assert!(!resolve_color(
            ColorChoice::Auto,
            false,
            None,
            Some(OsStr::new("0"))
        ));
        assert!(!resolve_color(
            ColorChoice::Auto,
            false,
            Some(OsStr::new("1")),
            Some(OsStr::new("1"))
        ));

        let plain = Style { enabled: false };
        assert!(!plain.is_enabled());
        assert_eq!(plain.bold("abc"), "abc");
        assert_eq!(plain.network_badge(Network::Mainnet), "MAINNET");
        assert_eq!(
            plain.status_badge_padded(VaultStatus::Funded, 12),
            "FUNDED      "
        );
        assert_eq!(
            plain.status_badge_padded(VaultStatus::BurnedWithDust, 12),
            "BURNED+DUST "
        );

        let colored = Style { enabled: true };
        assert!(colored.is_enabled());
        let badge = colored.status_badge_padded(VaultStatus::Funded, 12);
        assert!(badge.starts_with("\x1b[1;32mFUNDED      \x1b[0m"));
        assert_eq!(visible_char_count(&badge), 12);
    }

    #[test]
    fn format_review_card_renders_ascii_and_unicode_with_exact_fee_bps() {
        let warnings = vec!["High fee override active.".to_owned()];
        let data = ReviewCardData {
            network: Network::Mainnet,
            kind: LockKind::Tags80,
            index: 0,
            vault_target: "bc1qexamplevaultaddress000000000000000000000000000000000000",
            funding_outpoint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:0",
            input_sats: 25_000_000,
            destination: "bc1qdestinationaddress0000000000000000000000",
            output_sats: 24_985_000,
            change_address: None,
            change_sats: 0,
            p2a_anchor_sats: 0,
            fee_sats: 15_000,
            vsize_bound: 1_500,
            effective_sat_vb: 10,
            spend_mode: SpendMode::Fresh,
            truc: false,
            threads: 16,
            gpu_engine: None,
            resuming_tries: Some(12_500_000),
            broadcast_target: "esplora (https://mempool.space/api)",
            dry_run: false,
            warnings: &warnings,
        };

        let plain = Style { enabled: false };
        let unicode_card = format_review_card(&data, plain, true);
        assert!(unicode_card.starts_with('┌'));
        assert!(unicode_card.ends_with('┘'));
        assert!(unicode_card.contains("PQSB VAULT SPEND REVIEW"));
        assert!(unicode_card.contains("MAINNET"));
        assert!(unicode_card.contains("0.25000000 BTC (25,000,000 sats)"));
        assert!(unicode_card.contains("0.24985000 BTC (24,985,000 sats)"));
        assert!(unicode_card.contains("0.00015000 BTC (15,000 sats)"));
        assert!(unicode_card.contains("0.06% of input"));
        assert!(unicode_card.contains("Engine:       CPU (16 threads)"));
        assert!(unicode_card.contains("12.5M tries"));
        assert!(unicode_card.contains("ONE-TIME PQSB VAULT"));
        assert!(unicode_card.contains("WARNING: High fee override active."));

        let expected_width = unicode_card
            .lines()
            .next()
            .map_or_default(visible_char_count);
        for line in unicode_card.lines() {
            assert_eq!(visible_char_count(line), expected_width);
        }

        let gpu_data = ReviewCardData {
            gpu_engine: Some("Metal (Apple M4 Pro)"),
            ..data
        };
        let gpu_card = format_review_card(&gpu_data, plain, true);
        assert!(gpu_card.contains("Engine:       CPU (16 threads) + Metal (Apple M4 Pro)"));
        let gpu_width = gpu_card.lines().next().map_or_default(visible_char_count);
        for line in gpu_card.lines() {
            assert_eq!(visible_char_count(line), gpu_width);
        }

        let ascii_card = format_review_card(&data, Style { enabled: true }, false);
        assert!(ascii_card.contains("+-"));
        for line in ascii_card.lines() {
            assert_eq!(visible_char_count(line), expected_width);
        }
    }

    #[test]
    fn confirm_helpers_handle_defaults_retries_and_eof() -> Result<()> {
        let plain = Style { enabled: false };

        let mut out = Vec::new();
        let mut r = Cursor::new(b"\n");
        assert!(!confirm_inner(&mut r, &mut out, "Proceed?", plain, false)?);

        let mut r = Cursor::new(b"\n");
        assert!(confirm_inner(&mut r, &mut out, "Proceed?", plain, true)?);

        let mut r = Cursor::new(b"garbage\nyes\n");
        assert!(confirm_inner(&mut r, &mut out, "Proceed?", plain, false)?);

        let mut r = Cursor::new(b"garbage\nstill-bad\n");
        assert!(!confirm_inner(&mut r, &mut out, "Proceed?", plain, true)?);

        let mut r = Cursor::new(b"");
        let res = confirm_inner(&mut r, &mut out, "Proceed?", plain, true);
        assert!(matches!(res, Err(RecoverError::Cancelled)));
        Ok(())
    }

    #[test]
    fn grind_progress_line_matches_expected_format() {
        let cfg = GrindProgressConfig {
            enabled: true,
            style: Style { enabled: false },
            kind: LockKind::Tags80,
            index: 0,
            mode: SpendMode::Fresh,
            threads: 16,
            gpu_active: false,
            resumed_tries: 0,
            done_before: 0,
            search_active: None,
        };
        let line = format_grind_progress_line(
            cfg,
            16,
            0,
            Duration::from_secs(8),
            124_600_000,
            124_600_000,
            expected_mean_tries(LockKind::Tags80, SpendMode::Fresh),
        );
        assert_eq!(
            line,
            "⠋ tags-80 #0 (fresh,16T) 00:08 124.6M 15.5M/s ~5% ^C:save"
        );
        assert!(visible_char_count(&line) <= 78);

        let gpu_cfg = GrindProgressConfig {
            gpu_active: true,
            ..cfg
        };
        let gpu_line = format_grind_progress_line(
            gpu_cfg,
            16,
            0,
            Duration::from_secs(8),
            124_600_000,
            124_600_000,
            expected_mean_tries(LockKind::Tags80, SpendMode::Fresh),
        );
        assert_eq!(
            gpu_line,
            "⠋ tags-80 #0 (fresh,16T+G) 00:08 124.6M 15.5M/s ~5% ^C:save"
        );
        assert!(visible_char_count(&gpu_line) <= 78);

        let over_avg = format_grind_progress_line(
            cfg,
            16,
            0,
            Duration::from_secs(60),
            3_000_000_000,
            3_000_000_000,
            expected_mean_tries(LockKind::Tags80, SpendMode::Fresh),
        );
        assert!(over_avg.contains(">100%"));
        assert!(visible_char_count(&over_avg) <= 78);
    }

    #[test]
    fn grind_and_scan_progress_lines_stay_within_78_columns() {
        for kind in [LockKind::Mpins80Dev, LockKind::Tags79H256Turbo] {
            for mode in [SpendMode::TwoLevel, SpendMode::FreshAligned] {
                for styled in [false, true] {
                    for gpu_active in [false, true] {
                        let cfg = GrindProgressConfig {
                            enabled: true,
                            style: Style { enabled: styled },
                            kind,
                            index: 99,
                            mode,
                            threads: 128,
                            gpu_active,
                            resumed_tries: 0,
                            done_before: 0,
                            search_active: None,
                        };
                        for (secs, tries, rate_tries) in [
                            (59 * 60 + 59, 3_000_000_000, 999_900_000),
                            (10 * 3600, 999_900_000, 999_900_000),
                            (5, 999_900_000, 999_500_000),
                        ] {
                            let line = format_grind_progress_line(
                                cfg,
                                128,
                                0,
                                Duration::from_secs(secs),
                                rate_tries,
                                tries,
                                expected_mean_tries(kind, mode),
                            );
                            let width = visible_char_count(&line);
                            assert!(
                                width <= 78,
                                "grind line exceeded 78 visible cols ({width}): {line}"
                            );
                        }
                    }
                }
            }
        }

        for kind in [LockKind::Mpins80Dev, LockKind::Tags79H256Turbo] {
            let scan_watch = format_scan_progress_line(
                Style { enabled: true },
                "⠋",
                Network::Testnet4,
                "bitcoin-rpc",
                kind,
                99,
                12,
                10,
                Some(160),
                59 * 60 + 59,
            );
            assert!(scan_watch.contains("12/160"));
            assert!(
                visible_char_count(&scan_watch) <= 78,
                "scan line exceeded 78 visible cols ({}): {scan_watch}",
                visible_char_count(&scan_watch)
            );
        }
    }

    #[test]
    fn shell_quote_path_handles_plain_and_special_paths() {
        assert_eq!(
            shell_quote_path(Path::new("/var/lib/pqsb-recover/state.json")),
            "/var/lib/pqsb-recover/state.json"
        );
        assert_eq!(
            shell_quote_path(Path::new("/var/lib/my recovery/state.json")),
            "'/var/lib/my recovery/state.json'"
        );
        assert_eq!(
            shell_quote_path(Path::new("/var/lib/o'brien/state.json")),
            "'/var/lib/o'\\''brien/state.json'"
        );
        assert_eq!(shell_quote_path(Path::new("")), "''");
    }
}
