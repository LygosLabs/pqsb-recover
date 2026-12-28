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
    word_count: usize,
    has_passphrase: bool,
}

impl std::fmt::Debug for SeedMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedMaterial")
            .field("slip21_key", &"<redacted>")
            .field("word_count", &self.word_count)
            .field("has_passphrase", &self.has_passphrase)
            .finish()
    }
}

impl SeedMaterial {
    /// Derive SLIP-21 vault key material from a BIP-39 English mnemonic phrase
    /// and optional passphrase.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self> {
        let mut normalized = Zeroizing::new(String::with_capacity(phrase.len()));
        for (idx, word) in phrase.split_whitespace().enumerate() {
            if idx > 0 {
                normalized.push(' ');
            }
            for ch in word.chars() {
                normalized.push(ch.to_ascii_lowercase());
            }
        }

        if normalized.is_empty() {
            return Err(RecoverError::Seed("mnemonic phrase is empty".into()));
        }

        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|err| RecoverError::Seed(err.to_string()))?;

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

        let slip21_key = lygos_qsb::derive::slip21_key(seed.as_slice());
        Ok(Self {
            slip21_key,
            word_count: mnemonic.word_count(),
            has_passphrase: !passphrase.is_empty(),
        })
    }

    /// Derive SLIP-21 vault key material directly from a 64-byte BIP-39 seed.
    pub fn from_raw_seed(seed: &[u8; 64]) -> Self {
        Self {
            slip21_key: lygos_qsb::derive::slip21_key(seed),
            word_count: 0,
            has_passphrase: false,
        }
    }

    /// Load a BIP-39 mnemonic and optional passphrase from the requested source.
    pub fn load(source: &SeedSource, ask_passphrase: bool, empty_passphrase: bool) -> Result<Self> {
        match source {
            SeedSource::Interactive => {
                let phrase = Zeroizing::new(
                    rpassword::prompt_password("BIP-39 mnemonic phrase (hidden): ").map_err(
                        |err| {
                            RecoverError::Seed(format!(
                                "failed to read mnemonic interactively: {err}"
                            ))
                        },
                    )?,
                );
                let passphrase = if ask_passphrase && !empty_passphrase {
                    Zeroizing::new(
                        rpassword::prompt_password("Optional BIP-39 passphrase (Enter for none): ")
                            .map_err(|err| {
                                RecoverError::Seed(format!(
                                    "failed to read passphrase interactively: {err}"
                                ))
                            })?,
                    )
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
                    .map_or("", |line| line.strip_suffix('\r').unwrap_or(line));
                let raw_passphrase = if !ask_passphrase || empty_passphrase {
                    ""
                } else {
                    lines
                        .next()
                        .map_or("", |line| line.strip_suffix('\r').unwrap_or(line))
                };

                Self::from_mnemonic(raw_phrase, raw_passphrase)
            }
        }
    }

    /// The derived SLIP-21 root key (`Key(m / "Lygos PQSB")`).
    pub fn slip21_key(&self) -> &[u8; 32] {
        &self.slip21_key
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
