//! Secure BIP-39 mnemonic loading and SLIP-21 root derivation.
//!
//! Mnemonics and optional BIP-39 passphrases are never accepted as command-line
//! arguments (which leak via process listings and shell history). All secret
//! buffers are wrapped in [`Zeroizing`] and never printed in `Debug` output or
//! error messages.

#![allow(
    clippy::module_name_repetitions,
    reason = "public seed API types intentionally carry the Seed domain prefix"
)]

use std::borrow::Cow;
use std::io::{self, BufRead};
use std::path::PathBuf;

use bip39::{Language, Mnemonic};
use bitcoin::hashes::{hash160, hmac, sha512, Hash as _, HashEngine as _};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use zeroize::Zeroizing;

use crate::error::{RecoverError, Result};

/// Where the BIP-39 mnemonic (and optional passphrase) is read from.
#[derive(Debug, Clone)]
pub enum SeedSource {
    /// Prompt interactively from the terminal without echoing input.
    Interactive,
    /// Read line 1 (mnemonic) and optional line 2 (passphrase) from stdin.
    Stdin,
    /// Read line 1 (mnemonic) and optional line 2 (passphrase) from a file.
    File(PathBuf),
}

/// Derived SLIP-21 vault key material held in zeroizing memory.
pub struct SeedMaterial {
    slip21_key: Zeroizing<[u8; 32]>,
    master_fingerprint: [u8; 4],
    word_count: usize,
    has_passphrase: bool,
}

impl std::fmt::Debug for SeedMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedMaterial")
            .field("slip21_key", &"<redacted>")
            .field("master_fingerprint", &self.master_fingerprint_hex())
            .field("word_count", &self.word_count)
            .field("has_passphrase", &self.has_passphrase)
            .finish()
    }
}

impl SeedMaterial {
    /// Derive SLIP-21 vault key material from a BIP-39 English mnemonic phrase
    /// and optional passphrase.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self> {
        let mnemonic = parse_mnemonic_zero_leak(phrase)?;
        Self::from_parsed_mnemonic(&mnemonic, passphrase)
    }

    fn from_parsed_mnemonic(mnemonic: &Mnemonic, passphrase: &str) -> Result<Self> {
        let seed = if passphrase.is_ascii() {
            Zeroizing::new(mnemonic.to_seed_normalized(passphrase))
        } else {
            let mut cow = Cow::Borrowed(passphrase);
            Mnemonic::normalize_utf8_cow(&mut cow);
            match cow {
                Cow::Borrowed(norm) => Zeroizing::new(mnemonic.to_seed_normalized(norm)),
                Cow::Owned(owned) => {
                    let norm = Zeroizing::new(owned);
                    Zeroizing::new(mnemonic.to_seed_normalized(&norm))
                }
            }
        };

        let master_fingerprint = compute_master_fingerprint(&seed)?;
        let slip21_key = lygos_qsb::derive::slip21_key(seed.as_slice());
        Ok(Self {
            slip21_key,
            master_fingerprint,
            word_count: mnemonic.word_count(),
            has_passphrase: !passphrase.is_empty(),
        })
    }

    /// Derive SLIP-21 vault key material directly from a 64-byte BIP-39 seed.
    pub fn from_raw_seed(seed: &[u8; 64]) -> Self {
        Self {
            slip21_key: lygos_qsb::derive::slip21_key(seed),
            master_fingerprint: compute_master_fingerprint(seed).unwrap_or([0u8; 4]),
            word_count: 0,
            has_passphrase: false,
        }
    }

    /// Prompt interactively for a BIP-39 mnemonic (and optional passphrase),
    /// retrying on seed validation errors up to `max_attempts` total attempts.
    ///
    /// Stops immediately on an empty line during a retry (returning
    /// [`RecoverError::Cancelled`]) or on terminal I/O errors / EOF.
    pub fn load_interactive_with_retries(
        ask_passphrase: bool,
        empty_passphrase: bool,
        max_attempts: usize,
    ) -> Result<Self> {
        let attempts = max_attempts.max(1);
        for attempt in 0..attempts {
            let remaining = attempts.saturating_sub(attempt.saturating_add(1));
            let phrase = match rpassword::prompt_password("BIP-39 mnemonic phrase (hidden): ") {
                Ok(raw) => Zeroizing::new(raw),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Err(RecoverError::Cancelled);
                }
                Err(err) => return Err(RecoverError::Io(err)),
            };

            if attempt > 0 && phrase.trim().is_empty() {
                return Err(RecoverError::Cancelled);
            }

            let mnemonic = match parse_mnemonic_zero_leak(&phrase) {
                Ok(mnemonic) => mnemonic,
                Err(RecoverError::Seed(msg)) if remaining > 0 => {
                    eprintln!("  {msg}");
                    eprintln!(
                        "  Please try again — {remaining} attempt(s) left (or press Enter to cancel).\n"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };

            let passphrase = if ask_passphrase && !empty_passphrase {
                match rpassword::prompt_password("Optional BIP-39 passphrase (Enter for none): ") {
                    Ok(raw) => Zeroizing::new(raw),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::Interrupted
                        ) =>
                    {
                        return Err(RecoverError::Cancelled);
                    }
                    Err(err) => return Err(RecoverError::Io(err)),
                }
            } else {
                Zeroizing::new(String::new())
            };

            match Self::from_parsed_mnemonic(&mnemonic, &passphrase) {
                Ok(material) => return Ok(material),
                Err(RecoverError::Seed(msg)) if remaining > 0 => {
                    eprintln!("  {msg}");
                    eprintln!(
                        "  Please try again — {remaining} attempt(s) left (or press Enter to cancel).\n"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        Err(RecoverError::Cancelled)
    }

    /// Load a BIP-39 mnemonic and optional passphrase from the requested source.
    pub fn load(source: &SeedSource, ask_passphrase: bool, empty_passphrase: bool) -> Result<Self> {
        match source {
            SeedSource::Interactive => {
                let phrase = prompt_hidden_secret("BIP-39 mnemonic phrase (hidden): ", "mnemonic")?;
                let passphrase = if ask_passphrase && !empty_passphrase {
                    prompt_hidden_secret(
                        "Optional BIP-39 passphrase (Enter for none): ",
                        "passphrase",
                    )?
                } else {
                    Zeroizing::new(String::new())
                };
                Self::from_mnemonic(&phrase, &passphrase)
            }
            SeedSource::Stdin => {
                let stdin = io::stdin();
                let mut reader = stdin.lock();

                let mut phrase = Zeroizing::new(String::with_capacity(256));
                let n = reader.read_line(&mut phrase)?;
                if n == 0 {
                    return Err(RecoverError::Seed(
                        "no mnemonic phrase provided on stdin".into(),
                    ));
                }
                strip_line_ending(&mut phrase);

                let mut passphrase = Zeroizing::new(String::with_capacity(256));
                if ask_passphrase && !empty_passphrase {
                    let _ = reader.read_line(&mut passphrase)?;
                    strip_line_ending(&mut passphrase);
                }

                Self::from_mnemonic(&phrase, &passphrase)
            }
            SeedSource::File(path) => {
                #[cfg(unix)]
                warn_if_permissive_mode(path)?;

                let content = Zeroizing::new(std::fs::read_to_string(path)?);
                let mut lines = content.split('\n');
                let raw_phrase = lines
                    .next()
                    .map_or_default(|line| line.strip_suffix('\r').unwrap_or(line));
                let raw_passphrase = if !ask_passphrase || empty_passphrase {
                    ""
                } else {
                    lines
                        .next()
                        .map_or_default(|line| line.strip_suffix('\r').unwrap_or(line))
                };

                Self::from_mnemonic(raw_phrase, raw_passphrase)
            }
        }
    }

    /// The derived SLIP-21 root key (`Key(m / "Lygos PQSB")`).
    pub fn slip21_key(&self) -> &[u8; 32] {
        &self.slip21_key
    }

    /// Standard 4-byte BIP-32 master key fingerprint (non-secret wallet identifier).
    pub fn master_fingerprint(&self) -> [u8; 4] {
        self.master_fingerprint
    }

    /// Standard 8-character lowercase hex BIP-32 master key fingerprint.
    pub fn master_fingerprint_hex(&self) -> String {
        hex::encode(self.master_fingerprint)
    }

    /// Number of BIP-39 words parsed (`0` when constructed from a raw seed).
    pub fn word_count(&self) -> usize {
        self.word_count
    }

    /// Whether a non-empty BIP-39 passphrase was applied.
    pub fn has_passphrase(&self) -> bool {
        self.has_passphrase
    }
}

fn prompt_hidden_secret(prompt: &str, label: &str) -> Result<Zeroizing<String>> {
    match rpassword::prompt_password(prompt) {
        Ok(raw) => Ok(Zeroizing::new(raw)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::Interrupted
            ) =>
        {
            Err(RecoverError::Cancelled)
        }
        Err(err) => Err(RecoverError::Seed(format!(
            "failed to read {label} interactively: {err}"
        ))),
    }
}

fn compute_master_fingerprint(seed: &[u8; 64]) -> Result<[u8; 4]> {
    let mut engine = hmac::HmacEngine::<sha512::Hash>::new(b"Bitcoin seed");
    engine.input(seed.as_slice());
    let hmac_bytes =
        Zeroizing::new(hmac::Hmac::<sha512::Hash>::from_engine(engine).to_byte_array());
    let key_slice = hmac_bytes.get(..32).ok_or_else(|| {
        RecoverError::Seed("BIP-32 master key derivation produced short HMAC".into())
    })?;
    let mut sk = SecretKey::from_slice(key_slice)
        .map_err(|err| RecoverError::Seed(format!("failed to derive BIP-32 master key: {err}")))?;
    let secp = Secp256k1::signing_only();
    let pk = sk.public_key(&secp);
    sk.non_secure_erase();

    let digest = hash160::Hash::hash(&pk.serialize()).to_byte_array();
    let fp_slice = digest.get(..4).ok_or_else(|| {
        RecoverError::Seed("BIP-32 master fingerprint hash produced short digest".into())
    })?;
    let mut fp = [0u8; 4];
    fp.copy_from_slice(fp_slice);
    Ok(fp)
}

fn normalize_phrase(phrase: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(phrase.len()));
    for (idx, word) in phrase.split_whitespace().enumerate() {
        if idx > 0 {
            normalized.push(' ');
        }
        for ch in word.chars() {
            normalized.push(ch.to_ascii_lowercase());
        }
    }
    normalized
}

fn parse_mnemonic_zero_leak(phrase: &str) -> Result<Mnemonic> {
    let normalized = normalize_phrase(phrase);
    if normalized.is_empty() {
        return Err(RecoverError::Seed("mnemonic phrase is empty".into()));
    }

    let word_count = normalized.split(' ').count();
    if !matches!(word_count, 12 | 15 | 18 | 21 | 24) {
        return Err(RecoverError::Seed(format!(
            "expected 12, 15, 18, 21, or 24 BIP-39 words (got {word_count})"
        )));
    }

    let wordlist = Language::English.word_list();
    let mut invalid_positions = Vec::new();
    let mut total_invalid = 0usize;
    for (idx, word) in normalized.split(' ').enumerate() {
        if wordlist.binary_search(&word).is_err() {
            total_invalid = total_invalid.saturating_add(1);
            if invalid_positions.len() < 3 {
                invalid_positions.push(idx.saturating_add(1));
            }
        }
    }

    if let Some(&first_pos) = invalid_positions.first() {
        let msg = if invalid_positions.len() == 1 {
            format!(
                "word #{first_pos} is not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)"
            )
        } else {
            let listed = invalid_positions
                .iter()
                .map(|pos| format!("#{pos}"))
                .collect::<Vec<_>>()
                .join(", ");
            if total_invalid > invalid_positions.len() {
                format!(
                    "words {listed} (and {} more) are not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)",
                    total_invalid.saturating_sub(invalid_positions.len())
                )
            } else {
                format!(
                    "words {listed} are not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)"
                )
            }
        };
        return Err(RecoverError::Seed(msg));
    }

    Mnemonic::parse_in_normalized(Language::English, &normalized).map_err(|_| {
        RecoverError::Seed(format!(
            "all {word_count} words are valid BIP-39 words, but the mnemonic checksum failed (check for a mistyped or swapped word)"
        ))
    })
}

fn strip_line_ending(line: &mut String) {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
}

#[cfg(unix)]
fn warn_if_permissive_mode(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        eprintln!(
            "Warning: seed file '{}' has permissive mode {:04o}; recommend restricting access (`chmod 0600`).",
            path.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn abandon_vector_master_fingerprint_matches_standard() -> Result<()> {
        let seed = SeedMaterial::from_mnemonic(ABANDON_PHRASE, "")?;
        assert_eq!(seed.master_fingerprint(), [0x73, 0xc5, 0xda, 0x0a]);
        assert_eq!(seed.master_fingerprint_hex(), "73c5da0a");
        assert_eq!(seed.word_count(), 12);
        assert!(!seed.has_passphrase());

        let debug = format!("{seed:?}");
        assert!(debug.contains("73c5da0a"));
        assert!(debug.contains("<redacted>"));

        let mnemonic = Mnemonic::parse_in_normalized(Language::English, ABANDON_PHRASE)
            .map_err(|err| RecoverError::Seed(err.to_string()))?;
        let raw_seed = mnemonic.to_seed_normalized("");
        let from_raw = SeedMaterial::from_raw_seed(&raw_seed);
        assert_eq!(from_raw.master_fingerprint_hex(), "73c5da0a");
        assert_eq!(from_raw.slip21_key(), seed.slip21_key());
        Ok(())
    }

    #[test]
    fn passphrase_changes_master_fingerprint() -> Result<()> {
        let no_pass = SeedMaterial::from_mnemonic(ABANDON_PHRASE, "")?;
        let with_pass = SeedMaterial::from_mnemonic(ABANDON_PHRASE, "TREZOR")?;
        assert_eq!(no_pass.master_fingerprint_hex(), "73c5da0a");
        assert_eq!(with_pass.master_fingerprint_hex().len(), 8);
        assert_ne!(no_pass.master_fingerprint(), with_pass.master_fingerprint());
        assert!(with_pass.has_passphrase());
        Ok(())
    }

    #[test]
    fn invalid_word_count_reports_count_without_leaking_words() {
        let err = SeedMaterial::from_mnemonic("secretalpha secretbeta secretgamma", "");
        let Err(RecoverError::Seed(msg)) = err else {
            assert!(err.is_err(), "expected Seed error for invalid word count");
            return;
        };
        assert_eq!(msg, "expected 12, 15, 18, 21, or 24 BIP-39 words (got 3)");
        assert!(!msg.contains("secretalpha"));
        assert!(!msg.contains("secretbeta"));
        assert!(!msg.contains("secretgamma"));
    }

    #[test]
    fn invalid_word_position_reports_index_without_leaking_word() {
        let single_bad = "abandon abandon abandon zzzsecretbadword abandon abandon abandon abandon abandon abandon abandon about";
        let err = SeedMaterial::from_mnemonic(single_bad, "");
        let Err(RecoverError::Seed(msg)) = err else {
            assert!(err.is_err(), "expected Seed error for invalid word");
            return;
        };
        assert_eq!(
            msg,
            "word #4 is not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)"
        );
        assert!(!msg.contains("zzzsecretbadword"));

        let multi_bad = "abandon abandon abandon badfourword abandon abandon abandon abandon badnineword abandon abandon about";
        let err_multi = SeedMaterial::from_mnemonic(multi_bad, "");
        let Err(RecoverError::Seed(msg_multi)) = err_multi else {
            assert!(err_multi.is_err(), "expected Seed error for invalid words");
            return;
        };
        assert_eq!(
            msg_multi,
            "words #4, #9 are not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)"
        );
        assert!(!msg_multi.contains("badfourword"));
        assert!(!msg_multi.contains("badnineword"));

        let many_bad = "badone abandon badthree abandon badfive abandon badseven abandon badnine abandon abandon about";
        let err_many = SeedMaterial::from_mnemonic(many_bad, "");
        let Err(RecoverError::Seed(msg_many)) = err_many else {
            assert!(err_many.is_err(), "expected Seed error for many bad words");
            return;
        };
        assert_eq!(
            msg_many,
            "words #1, #3, #5 (and 2 more) are not in the English BIP-39 wordlist (check spelling — input was hidden and is not echoed)"
        );
        assert!(!msg_many.contains("badone"));
        assert!(!msg_many.contains("badnine"));
    }

    #[test]
    fn checksum_failure_reports_clear_zero_leak_message() {
        let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let err = SeedMaterial::from_mnemonic(bad_checksum, "");
        let Err(RecoverError::Seed(msg)) = err else {
            assert!(err.is_err(), "expected Seed error for checksum mismatch");
            return;
        };
        assert_eq!(
            msg,
            "all 12 words are valid BIP-39 words, but the mnemonic checksum failed (check for a mistyped or swapped word)"
        );
        assert!(!msg.contains("abandon"));
    }
}
