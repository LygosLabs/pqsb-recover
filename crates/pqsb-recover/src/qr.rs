//! Pure-Rust BBQr v1 (`B$2T`) encoder/decoder and Unicode half-block terminal QR renderer.
//!
//! Produces animated or static terminal QR codes compatible with Sparrow Wallet, Nunchuk,
//! and Coldcard Q for air-gapped Bitcoin transaction transfer without any external binaries
//! or image dependencies.

#![allow(
    clippy::module_name_repetitions,
    reason = "public QR and BBQr helper names intentionally carry qr/bbqr domain prefixes"
)]

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use qrcode::{Color, EcLevel, QrCode};

use crate::error::{RecoverError, Result};
use crate::ui::{ColorChoice, Style};

/// Default maximum ASCII character length per BBQr frame (including the 8-char header).
///
/// Kept at 400 chars so every `B$2T` frame encodes at QR Version 10–12 (61–69 columns wide),
/// fitting cleanly inside standard 80x24 terminals without line wrapping.
pub const DEFAULT_BBQR_MAX_CHARS: usize = 400;

/// Maximum visible column width for BBQr terminal status headers (safely fits 80-col terminals).
const MAX_BBQR_HEADER_COLS: usize = 68;

/// Maximum number of BBQr frames representable by a 2-character base-36 counter (`ZZ` = 1295).
const MAX_BBQR_PARTS: usize = 36 * 36 - 1;

/// Length of a BBQr v1 frame header (`B$2T<NN><II>`).
const BBQR_HEADER_LEN: usize = 8;

/// Maps a 5-bit value (`0..=31`) to its RFC 4648 Base32 uppercase character (`A-Z2-7`).
fn base32_char(val: u8) -> char {
    match val {
        0..=25 => char::from(b'A' + val),
        26..=31 => char::from(b'2' + (val - 26)),
        _ => 'A',
    }
}

/// Decodes a single RFC 4648 uppercase Base32 byte (`A-Z2-7`) to its 5-bit value (`0..=31`).
fn decode_base32_byte(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'2'..=b'7' => Ok(b - b'2' + 26),
        _ => Err(RecoverError::InvalidInput(format!(
            "invalid Base32 character '{}'",
            char::from(b)
        ))),
    }
}

/// Encodes `bytes` as RFC 4648 uppercase Base32 (`A-Z2-7`) without `=` padding.
pub fn encode_base32_nopad(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    let out_len = (bytes.len().saturating_mul(8)).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let val = u8::try_from((buffer >> bits) & 0x1f).unwrap_or_default();
            out.push(base32_char(val));
        }
    }

    if bits > 0 {
        let val = u8::try_from((buffer << (5 - bits)) & 0x1f).unwrap_or_default();
        out.push(base32_char(val));
    }

    out
}

/// Decodes an RFC 4648 uppercase Base32 (`A-Z2-7`) string without `=` padding.
///
/// Rejects invalid characters, impossible unpadded lengths (`len % 8` in `{1, 3, 6}`),
/// and non-zero trailing padding bits.
pub fn decode_base32_nopad(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        return Ok(Vec::new());
    }

    if matches!(s.len() % 8, 1 | 3 | 6) {
        return Err(RecoverError::InvalidInput(format!(
            "invalid unpadded Base32 length {}",
            s.len()
        )));
    }

    let mut out = Vec::with_capacity((s.len().saturating_mul(5)) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &byte in s.as_bytes() {
        let val = decode_base32_byte(byte)?;
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let decoded = u8::try_from((buffer >> bits) & 0xff).unwrap_or_default();
            out.push(decoded);
        }
    }

    if bits > 0 {
        let trailing_mask = (1u32 << bits) - 1;
        if (buffer & trailing_mask) != 0 {
            return Err(RecoverError::InvalidInput(
                "non-canonical Base32 trailing bits".to_owned(),
            ));
        }
    }

    Ok(out)
}

fn base36_digit(val: usize) -> Result<char> {
    match val {
        0..=9 => Ok(char::from(b'0' + u8::try_from(val).unwrap_or_default())),
        10..=35 => Ok(char::from(
            b'A' + u8::try_from(val - 10).unwrap_or_default(),
        )),
        _ => Err(RecoverError::InvalidInput(format!(
            "base36 digit out of range: {val}"
        ))),
    }
}

fn encode_base36_2(val: usize) -> Result<[char; 2]> {
    if val > MAX_BBQR_PARTS {
        return Err(RecoverError::InvalidInput(format!(
            "BBQr base36 value {val} exceeds maximum {MAX_BBQR_PARTS} (ZZ)"
        )));
    }
    Ok([base36_digit(val / 36)?, base36_digit(val % 36)?])
}

fn decode_base36_digit(b: u8) -> Result<usize> {
    match b {
        b'0'..=b'9' => Ok(usize::from(b - b'0')),
        b'A'..=b'Z' => Ok(usize::from(b - b'A') + 10),
        _ => Err(RecoverError::InvalidInput(format!(
            "invalid uppercase base36 character '{}'",
            char::from(b)
        ))),
    }
}

fn decode_base36_2(bytes: &[u8]) -> Result<usize> {
    let [hi, lo] = bytes else {
        return Err(RecoverError::InvalidInput(
            "BBQr base36 header field must be 2 ASCII bytes".to_owned(),
        ));
    };
    Ok(decode_base36_digit(*hi)? * 36 + decode_base36_digit(*lo)?)
}

/// Encodes raw consensus Bitcoin transaction bytes into BBQr v1 (`B$2T`) frames.
///
/// Uses Base32 encoding (`2`) with file type Bitcoin Transaction (`T`). Every frame except
/// the last carries a payload whose length is an exact multiple of 8 Base32 characters
/// (5 raw bytes), distributed evenly across all parts per the BBQr v1 specification.
pub fn encode_bbqr_tx(raw_tx_bytes: &[u8], max_chars_per_frame: usize) -> Result<Vec<String>> {
    if raw_tx_bytes.is_empty() {
        return Err(RecoverError::InvalidInput(
            "raw transaction bytes must not be empty".to_owned(),
        ));
    }
    if max_chars_per_frame < BBQR_HEADER_LEN + 8 {
        return Err(RecoverError::InvalidInput(format!(
            "max_chars_per_frame must be at least {} (got {max_chars_per_frame})",
            BBQR_HEADER_LEN + 8
        )));
    }

    let encoded = encode_base32_nopad(raw_tx_bytes);
    let max_payload_raw = max_chars_per_frame - BBQR_HEADER_LEN;

    if encoded.len() <= max_payload_raw {
        return Ok(vec![format!("B$2T0100{encoded}")]);
    }

    let max_payload = (max_payload_raw / 8) * 8;
    let total_parts = encoded.len().div_ceil(max_payload);
    if total_parts > MAX_BBQR_PARTS {
        return Err(RecoverError::InvalidInput(format!(
            "transaction requires {total_parts} BBQr frames, exceeding maximum {MAX_BBQR_PARTS}"
        )));
    }

    let total_blocks = encoded.len() / 8;
    let rem_chars = encoded.len() % 8;
    let base_blocks = total_blocks / total_parts;
    let extra_blocks = total_blocks % total_parts;
    let [t_hi, t_lo] = encode_base36_2(total_parts)?;

    let mut frames = Vec::with_capacity(total_parts);
    let mut rest = encoded.as_str();

    for idx in 0..total_parts {
        let is_last = idx + 1 == total_parts;
        let blocks = base_blocks + usize::from(idx < extra_blocks);
        let chunk_len = if is_last {
            blocks * 8 + rem_chars
        } else {
            blocks * 8
        };
        let (chunk, remaining) = rest.split_at_checked(chunk_len).ok_or_else(|| {
            RecoverError::InvalidInput("internal BBQr chunk split boundary error".to_owned())
        })?;
        rest = remaining;

        let [i_hi, i_lo] = encode_base36_2(idx)?;
        let mut frame = String::with_capacity(BBQR_HEADER_LEN + chunk.len());
        frame.push_str("B$2T");
        frame.push(t_hi);
        frame.push(t_lo);
        frame.push(i_hi);
        frame.push(i_lo);
        frame.push_str(chunk);
        frames.push(frame);
    }

    Ok(frames)
}

/// Decodes a complete set of BBQr v1 (`B$2T`) frames back into exact raw transaction bytes.
///
/// Accepts frames in any order, verifies matching `total_parts`, enforces the Base32
/// multiple-of-8 rule on all non-last parts, rejects missing parts or conflicting
/// duplicates, and decodes the concatenated Base32 payload.
pub fn decode_bbqr_tx(frames: &[String]) -> Result<Vec<u8>> {
    if frames.is_empty() {
        return Err(RecoverError::InvalidInput(
            "no BBQr frames provided".to_owned(),
        ));
    }

    let mut expected_total: Option<usize> = None;
    let mut parts: Vec<Option<&str>> = Vec::new();

    for frame in frames {
        if !frame.is_ascii() || frame.len() < BBQR_HEADER_LEN {
            return Err(RecoverError::InvalidInput(
                "BBQr frame must be ASCII and at least 8 bytes long".to_owned(),
            ));
        }
        let raw = frame.as_bytes();
        if raw.get(0..4) != Some(b"B$2T") {
            return Err(RecoverError::InvalidInput(
                "unsupported or invalid BBQr header (expected B$2T)".to_owned(),
            ));
        }

        let total = decode_base36_2(raw.get(4..6).unwrap_or_default())?;
        let idx = decode_base36_2(raw.get(6..8).unwrap_or_default())?;
        if total == 0 {
            return Err(RecoverError::InvalidInput(
                "BBQr total_parts must be at least 1".to_owned(),
            ));
        }
        if idx >= total {
            return Err(RecoverError::InvalidInput(format!(
                "BBQr frame index {idx} out of range for total {total}"
            )));
        }

        let payload = frame.get(BBQR_HEADER_LEN..).unwrap_or_default();
        if payload.is_empty() {
            return Err(RecoverError::InvalidInput(format!(
                "BBQr frame {idx}/{total} has an empty payload"
            )));
        }
        if idx + 1 < total && !payload.len().is_multiple_of(8) {
            return Err(RecoverError::InvalidInput(format!(
                "BBQr Base32 frame {idx}/{total} payload length {} is not divisible by 8",
                payload.len()
            )));
        }

        match expected_total {
            None => {
                expected_total = Some(total);
                parts = vec![None; total];
            }
            Some(prev) if prev != total => {
                return Err(RecoverError::InvalidInput(format!(
                    "BBQr total_parts mismatch: saw both {prev} and {total}"
                )));
            }
            Some(_) => {}
        }

        let slot = parts.get_mut(idx).ok_or_else(|| {
            RecoverError::InvalidInput(format!(
                "BBQr frame index {idx} out of bounds for total {total}"
            ))
        })?;
        if let Some(existing) = *slot {
            if existing != payload {
                return Err(RecoverError::InvalidInput(format!(
                    "conflicting duplicate BBQr frame for index {idx}"
                )));
            }
        } else {
            *slot = Some(payload);
        }
    }

    let total_len: usize = parts.iter().map(|slot| slot.map_or_default(str::len)).sum();
    let mut combined = String::with_capacity(total_len);
    for (idx, slot) in parts.iter().enumerate() {
        let Some(chunk) = slot else {
            return Err(RecoverError::InvalidInput(format!(
                "missing BBQr frame index {idx} of {}",
                parts.len()
            )));
        };
        combined.push_str(chunk);
    }

    let decoded = decode_base32_nopad(&combined)?;
    if decoded.is_empty() {
        return Err(RecoverError::InvalidInput(
            "decoded BBQr transaction payload is empty".to_owned(),
        ));
    }
    Ok(decoded)
}

/// Renders `payload` as a compact Unicode half-block terminal QR code (`EcLevel::L`)
/// with a 2-module quiet zone on all four sides, using plain Unicode half-blocks without
/// ANSI escape codes.
pub fn render_qr_unicode(payload: &str) -> Result<String> {
    render_qr_unicode_styled(payload, false)
}

/// Renders `payload` as a compact Unicode half-block terminal QR code (`EcLevel::L`)
/// with a 2-module quiet zone on all four sides.
///
/// - When `use_ansi_bw` is `true`, wraps each row in `\x1b[30;47m` (black foreground on white
///   background) and `\x1b[0m`, drawing dark modules with `█`/`▀`/`▄` and light modules /
///   quiet zone with spaces so contrast is identical on both dark-theme and light-theme
///   terminals.
/// - When `use_ansi_bw` is `false`, emits pure Unicode half-blocks with zero ANSI escapes
///   (inverted for standard dark terminals: lit foreground = light/quiet zone).
pub fn render_qr_unicode_styled(payload: &str, use_ansi_bw: bool) -> Result<String> {
    const QUIET_ZONE: usize = 2;

    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::L)
        .map_err(|e| RecoverError::InvalidInput(format!("failed to encode QR code: {e}")))?;
    let width = code.width();
    let colors = code.into_colors();
    let total = width + QUIET_ZONE * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < QUIET_ZONE || y < QUIET_ZONE {
            return false;
        }
        let qx = x - QUIET_ZONE;
        let qy = y - QUIET_ZONE;
        if qx >= width || qy >= width {
            return false;
        }
        let idx = qy * width + qx;
        colors.get(idx).copied() == Some(Color::Dark)
    };

    let row_pairs = total.div_ceil(2);
    let extra_per_row = if use_ansi_bw { 16 } else { 1 };
    let mut out = String::with_capacity(row_pairs * (total * 3 + extra_per_row));

    for pair_idx in 0..row_pairs {
        if pair_idx > 0 {
            out.push('\n');
        }
        if use_ansi_bw {
            out.push_str("\x1b[30;47m");
        }
        let y_top = pair_idx * 2;
        let y_bot = y_top + 1;
        for x in 0..total {
            let top_dark = is_dark(x, y_top);
            // Keep the bottom half of the final odd row light as quiet zone.
            let bot_dark = y_bot < total && is_dark(x, y_bot);
            let (top_fg, bot_fg) = if use_ansi_bw {
                (top_dark, bot_dark)
            } else {
                (!top_dark, !bot_dark)
            };
            let ch = match (top_fg, bot_fg) {
                (true, true) => '\u{2588}',  // █
                (true, false) => '\u{2580}', // ▀
                (false, true) => '\u{2584}', // ▄
                (false, false) => ' ',
            };
            out.push(ch);
        }
        if use_ansi_bw {
            out.push_str("\x1b[0m");
        }
    }

    Ok(out)
}

/// Renders a Bitcoin address as a plain Unicode half-block terminal QR code.
///
/// Uppercases Bech32/Bech32m addresses (`bc1...`, `tb1...`, `bcrt1...`) to trigger compact
/// QR Alphanumeric mode per BIP-173/BIP-350, while preserving exact case for case-sensitive
/// Base58 addresses (P2PKH/P2SH).
pub fn render_address_qr(address: &str) -> Result<String> {
    render_address_qr_styled(address, false)
}

/// Renders a Bitcoin address as a terminal QR code, optionally using ANSI black-on-white
/// escape sequences (`\x1b[30;47m`) for reliable contrast across both light and dark themes.
pub fn render_address_qr_styled(address: &str, use_ansi_bw: bool) -> Result<String> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(RecoverError::InvalidInput(
            "Bitcoin address must not be empty".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    let is_bech32 =
        lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1");
    if is_bech32 {
        render_qr_unicode_styled(&trimmed.to_ascii_uppercase(), use_ansi_bw)
    } else {
        render_qr_unicode_styled(trimmed, use_ansi_bw)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn format_bbqr_header(label: &str, idx: usize, total: usize, animated: bool) -> String {
    let prefix = format!("[BBQr B$2T {idx}/{total} (");
    let suffix = if animated {
        ") — scan TX, Enter to stop]"
    } else {
        ") — scan with Sparrow/Nunchuk]"
    };
    let fixed_cols = prefix.chars().count() + suffix.chars().count();
    let budget = MAX_BBQR_HEADER_COLS.saturating_sub(fixed_cols);
    let short_label = truncate_chars(label, budget);
    format!("{prefix}{short_label}{suffix}")
}

fn render_bbqr_frame_lines(
    frames: &[String],
    use_ansi_bw: bool,
) -> Result<(Vec<Vec<String>>, usize)> {
    let mut rendered_frames: Vec<Vec<String>> = Vec::with_capacity(frames.len());
    let mut max_rows: usize = 0;
    for frame in frames {
        let rendered = render_qr_unicode_styled(frame, use_ansi_bw)?;
        let lines: Vec<String> = rendered.lines().map(ToOwned::to_owned).collect();
        max_rows = max_rows.max(lines.len());
        rendered_frames.push(lines);
    }
    for lines in &mut rendered_frames {
        while lines.len() < max_rows {
            lines.push(String::new());
        }
    }
    Ok((rendered_frames, max_rows))
}

/// Displays a raw Bitcoin transaction as BBQr v1 (`B$2T`) on stderr.
///
/// Uses ANSI black-on-white QR styling automatically when `interactive_tty` is `true` and
/// stderr color is enabled.
pub fn display_bbqr_tx(raw_tx_bytes: &[u8], label: &str, interactive_tty: bool) -> Result<()> {
    let use_ansi_bw = interactive_tty && Style::for_stderr(ColorChoice::Auto).is_enabled();
    display_bbqr_tx_styled(raw_tx_bytes, label, interactive_tty, use_ansi_bw)
}

/// Displays a raw Bitcoin transaction as BBQr v1 (`B$2T`) on stderr with explicit ANSI
/// black-on-white styling control.
///
/// - When `interactive_tty` is `false`, prints each raw BBQr frame string (`BBQr B$2T frame i/n: ...`)
///   so non-interactive scripts and automated tests never block.
/// - When `interactive_tty` is `true` and the transaction fits in one frame, renders a static
///   Unicode QR code.
/// - When `interactive_tty` is `true` and multiple frames are required, cycles through
///   pre-rendered Unicode QR frames at 450 ms/frame in place using ANSI cursor positioning
///   until the user presses Enter (or stdin reaches EOF).
pub fn display_bbqr_tx_styled(
    raw_tx_bytes: &[u8],
    label: &str,
    interactive_tty: bool,
    use_ansi_bw: bool,
) -> Result<()> {
    const FRAME_DURATION_MS: u64 = 450;
    const POLL_SLICE_MS: u64 = 50;

    let frames = encode_bbqr_tx(raw_tx_bytes, DEFAULT_BBQR_MAX_CHARS)?;
    let mut stderr = io::stderr().lock();

    if !interactive_tty {
        let total = frames.len();
        for (idx, frame) in frames.iter().enumerate() {
            writeln!(stderr, "BBQr B$2T frame {}/{total}: {frame}", idx + 1)?;
        }
        stderr.flush()?;
        return Ok(());
    }

    if let [single] = frames.as_slice() {
        let rendered = render_qr_unicode_styled(single, use_ansi_bw)?;
        let header = format_bbqr_header(label, 1, 1, false);
        writeln!(stderr, "{header}")?;
        writeln!(stderr, "{rendered}")?;
        stderr.flush()?;
        return Ok(());
    }

    let total = frames.len();
    let (rendered_frames, max_rows) = render_bbqr_frame_lines(&frames, use_ansi_bw)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let reader = thread::spawn(move || {
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        stop_reader.store(true, Ordering::Release);
    });

    let slices = FRAME_DURATION_MS / POLL_SLICE_MS;
    let total_lines = max_rows + 1;
    let mut frame_idx: usize = 0;
    let mut first = true;
    let mut write_err: Option<io::Error> = None;

    while !stop.load(Ordering::Acquire) {
        if let Some(lines) = rendered_frames.get(frame_idx) {
            let header = format_bbqr_header(label, frame_idx + 1, total, true);
            let step_res = (|| -> io::Result<()> {
                if !first {
                    write!(stderr, "\x1b[{total_lines}A\r")?;
                }
                writeln!(stderr, "\x1b[2K{header}")?;
                for line in lines {
                    writeln!(stderr, "\x1b[2K{line}")?;
                }
                stderr.flush()
            })();
            first = false;
            if let Err(err) = step_res {
                write_err = Some(err);
                stop.store(true, Ordering::Release);
                break;
            }
        }

        for _ in 0..slices {
            if stop.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(POLL_SLICE_MS));
        }

        frame_idx = (frame_idx + 1) % total;
    }

    if let Some(err) = write_err {
        drop(stderr);
        return Err(err.into());
    }

    let clear_res = write!(stderr, "\r\x1b[2K").and_then(|()| stderr.flush());
    drop(stderr);
    let _ = reader.join();
    clear_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(17)) & 0xff).unwrap_or_default())
            .collect()
    }

    #[test]
    fn base32_rfc4648_official_vectors() -> Result<()> {
        let vectors = [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ];

        for (plain, expected_b32) in vectors {
            let encoded = encode_base32_nopad(plain.as_bytes());
            assert_eq!(encoded, expected_b32);
            let decoded = decode_base32_nopad(&encoded)?;
            assert_eq!(decoded, plain.as_bytes());
        }

        // Invalid lengths, padding characters, lowercase, and non-canonical trailing bits.
        assert!(decode_base32_nopad("A").is_err());
        assert!(decode_base32_nopad("AAA").is_err());
        assert!(decode_base32_nopad("AAAAAA").is_err());
        assert!(decode_base32_nopad("MY======").is_err());
        assert!(decode_base32_nopad("my").is_err());
        assert!(decode_base32_nopad("MZ").is_err());
        Ok(())
    }

    #[test]
    fn bbqr_roundtrip_single_tags80_and_legacy124_sizes() -> Result<()> {
        // 1. 100 B -> 1 frame
        let small = deterministic_bytes(100);
        let small_frames = encode_bbqr_tx(&small, DEFAULT_BBQR_MAX_CHARS)?;
        assert_eq!(small_frames.len(), 1);
        let first_small = small_frames
            .first()
            .ok_or_else(|| RecoverError::InvalidInput("missing single frame".to_owned()))?;
        assert!(first_small.starts_with("B$2T0100"));
        assert!(first_small.len() <= DEFAULT_BBQR_MAX_CHARS);
        assert_eq!(decode_bbqr_tx(&small_frames)?, small);

        // 2. 3,500 B (tags-80 size) -> ~15 frames at 400 chars/frame
        let tags_tx = deterministic_bytes(3_500);
        let tags_frames = encode_bbqr_tx(&tags_tx, DEFAULT_BBQR_MAX_CHARS)?;
        assert!((14..=16).contains(&tags_frames.len()));
        verify_bbqr_frame_invariants(&tags_frames, DEFAULT_BBQR_MAX_CHARS)?;
        assert_eq!(decode_bbqr_tx(&tags_frames)?, tags_tx);

        // 3. 10,500 B (legacy-124 size) -> ~43 frames at 400 chars/frame
        let legacy_tx = deterministic_bytes(10_500);
        let legacy_frames = encode_bbqr_tx(&legacy_tx, DEFAULT_BBQR_MAX_CHARS)?;
        assert!((42..=44).contains(&legacy_frames.len()));
        verify_bbqr_frame_invariants(&legacy_frames, DEFAULT_BBQR_MAX_CHARS)?;
        assert_eq!(decode_bbqr_tx(&legacy_frames)?, legacy_tx);

        // Out-of-order decoding succeeds cleanly.
        let mut reversed = legacy_frames;
        reversed.reverse();
        assert_eq!(decode_bbqr_tx(&reversed)?, legacy_tx);

        Ok(())
    }

    fn verify_bbqr_frame_invariants(frames: &[String], max_chars: usize) -> Result<()> {
        let total = frames.len();
        let [t_hi, t_lo] = encode_base36_2(total)?;
        let expected_prefix = format!("B$2T{t_hi}{t_lo}");
        for (idx, frame) in frames.iter().enumerate() {
            let [i_hi, i_lo] = encode_base36_2(idx)?;
            let expected_hdr = format!("{expected_prefix}{i_hi}{i_lo}");
            assert!(
                frame.starts_with(&expected_hdr),
                "frame {idx} header mismatch: {frame}"
            );
            assert!(
                frame.len() <= max_chars,
                "frame {idx} exceeded max_chars ({} > {max_chars})",
                frame.len()
            );
            let payload = frame.get(BBQR_HEADER_LEN..).unwrap_or_default();
            assert!(!payload.is_empty());
            if idx + 1 < total {
                assert!(
                    payload.len().is_multiple_of(8),
                    "non-last BBQr Base32 frame {idx} must be a multiple of 8 chars"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn bbqr_boundary_sizes_and_error_cases() -> Result<()> {
        // Exhaustively verify tight frame sizes across byte-alignment boundaries.
        for max_chars in [16usize, 20, 24, 32] {
            for len in 1usize..=64 {
                let raw = deterministic_bytes(len);
                let frames = encode_bbqr_tx(&raw, max_chars)?;
                verify_bbqr_frame_invariants(&frames, max_chars)?;
                assert_eq!(decode_bbqr_tx(&frames)?, raw);
            }
        }

        // Reject empty input and too-small frame cap.
        assert!(encode_bbqr_tx(&[], DEFAULT_BBQR_MAX_CHARS).is_err());
        assert!(encode_bbqr_tx(b"abc", 15).is_err());

        // Reject missing frame, bad header, and mismatched total.
        let mut frames = encode_bbqr_tx(&deterministic_bytes(100), 32)?;
        assert!(frames.len() > 2);
        let _ = frames.pop();
        assert!(decode_bbqr_tx(&frames).is_err());
        assert!(decode_bbqr_tx(&["B$HT0100AABB".to_owned()]).is_err());
        assert!(decode_bbqr_tx(&["B$2T0200AAAAAAAA".to_owned()]).is_err());
        assert!(decode_bbqr_tx(&[
            "B$2T0200AAAA".to_owned(), // non-last length 4 (not divisible by 8)
            "B$2T0201AAAA".to_owned(),
        ])
        .is_err());

        Ok(())
    }

    #[test]
    fn render_qr_unicode_and_address_qr_produce_half_block_output() -> Result<()> {
        let rendered = render_qr_unicode("B$2T0100MZXW6YTBOI")?;
        assert!(!rendered.is_empty());
        assert!(rendered.contains('\u{2588}'));
        assert!(rendered.contains('\u{2580}') || rendered.contains('\u{2584}'));

        let lines: Vec<&str> = rendered.lines().collect();
        let first_line = lines
            .first()
            .ok_or_else(|| RecoverError::InvalidInput("empty qr output".to_owned()))?;
        let last_line = lines
            .last()
            .ok_or_else(|| RecoverError::InvalidInput("empty qr output".to_owned()))?;
        assert!(first_line.chars().all(|c| c == '\u{2588}'));
        assert!(last_line.chars().all(|c| c == '\u{2588}'));

        // Bech32 lowercase and uppercase render identically (Alphanumeric mode optimization).
        let bech32_lower = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let bech32_upper = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
        assert_eq!(
            render_address_qr(bech32_lower)?,
            render_address_qr(bech32_upper)?
        );

        // Base58 preserves exact case (different casing yields different QR bitstreams).
        let base58_exact = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let base58_upper = base58_exact.to_ascii_uppercase();
        assert_ne!(
            render_address_qr(base58_exact)?,
            render_address_qr(&base58_upper)?
        );
        assert!(render_address_qr("   ").is_err());

        // Non-TTY display returns cleanly without blocking.
        display_bbqr_tx(&deterministic_bytes(100), "test-small", false)?;
        display_bbqr_tx(&deterministic_bytes(2_000), "test-multi", false)?;

        Ok(())
    }

    fn strip_ansi_sgr(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc in chars.by_ref() {
                    if esc == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn bbqr_tags80_frames_and_headers_fit_80_col_terminal_with_ansi_bw_contrast() -> Result<()> {
        let tags_tx = deterministic_bytes(3_500);
        let frames = encode_bbqr_tx(&tags_tx, DEFAULT_BBQR_MAX_CHARS)?;
        let first_frame = frames
            .first()
            .ok_or_else(|| RecoverError::InvalidInput("missing tags-80 frame".to_owned()))?;

        // Plain Unicode half-block rendering fits inside 80-col terminal (<= 78 cols).
        let plain = render_qr_unicode(first_frame)?;
        let max_plain_cols = plain
            .lines()
            .map(|l| l.chars().count())
            .max()
            .unwrap_or_default();
        assert!(
            max_plain_cols <= 78,
            "plain BBQr QR width {max_plain_cols} exceeds 78 cols"
        );

        // ANSI black-on-white rendering wraps every row in black-on-white SGR with white
        // space quiet zones and identical visible column width <= 78.
        let styled = render_qr_unicode_styled(first_frame, true)?;
        let styled_lines: Vec<&str> = styled.lines().collect();
        for line in &styled_lines {
            assert!(line.starts_with("\x1b[30;47m"));
            assert!(line.ends_with("\x1b[0m"));
            let visible = strip_ansi_sgr(line);
            assert!(
                visible.chars().count() <= 78,
                "styled BBQr QR visible width {} exceeds 78 cols",
                visible.chars().count()
            );
        }
        let top_visible = strip_ansi_sgr(
            styled_lines
                .first()
                .ok_or_else(|| RecoverError::InvalidInput("missing top row".to_owned()))?,
        );
        assert!(
            top_visible.chars().all(|c| c == ' '),
            "top quiet zone under ANSI black-on-white must be pure white spaces"
        );

        // Animated and static status headers always fit <= 76 cols even with long labels.
        let normal_hdr = format_bbqr_header("tags-80 #0", 1, frames.len(), true);
        assert!(normal_hdr.chars().count() <= 68);
        let long_hdr = format_bbqr_header(
            "mpins-80-dev #1234567890-very-long-label-for-truncation-test",
            15,
            15,
            true,
        );
        assert!(
            long_hdr.chars().count() <= 76,
            "header width {} exceeded 76: {long_hdr}",
            long_hdr.chars().count()
        );
        let static_hdr = format_bbqr_header("tags-80 #0", 1, 1, false);
        assert!(static_hdr.chars().count() <= 76);

        Ok(())
    }
}
