//! Quantum Vault on PQSB: the signing core. The lock kinds Espresso published: legacy-124, a bare legacy script, and
//! pins-80, a SegWit v0 P2WSH script, ported from their reference at upstream revision 944bc93, and tags-80, their lock
//! with tags over groups (PR #36: [`tags`]), which new SegWit vaults use. An experimental fourth (mpins-80-dev,
//! multi-position pins, rebuilt from Bünz's post before Espresso published it, now retired: [`mpins`]). The derivation from
//! the wallet's seed (spec v1, `docs/business-logic/quantum-vault-derivation.md`); search jobs as bytes and the CPU
//! search (`docs/business-logic/quantum-vault-search.md`); and the interpreter gate every spend passes before release.
//!
//! Everything but [`search`] builds for wasm32. `search` needs the `search` feature (on by default) and a native
//! target.
//!
//! # For the wallet (P3): the calls in order
//!
//! A sketch of how `lygos-wallet` drives a vault. The wallet itself is not in this crate.
//!
//! ```ignore
//! use lygos_qsb::{derive, gate, job, kind::{Family, LockKind, VaultLock}};
//! use lygos_qsb::search::{self, Control, Options, Outcome};
//! use lygos_qsb::spend::{Funding, SearchSeed, SpendTemplate};
//!
//! // 1. Build the lock from (seed, network, kind, index): the kind fixes the label and every size, so the same four
//! //    values restore it. Layouts of other sizes are test builds only.
//! let s21 = derive::slip21_key(&bip39_seed);
//! let VaultLock::Pins(lock) = VaultLock::derive(&s21, network, LockKind::from_id("pins-80")?, index)? else {
//!     unreachable!()
//! };
//! let funding_spk = lock.public().script_pubkey();    // pay here; register lock.public().script_hash()
//!
//! // 2. Build the spend job from the funding transaction itself (its txid vouches for the amount), the outputs,
//! //    and a fresh seed from the OS.
//! let funding = Funding::from_tx(&funding_tx, vout)?;
//! let tpl = SpendTemplate::for_funding(Family::Pins, &funding, outputs)?;
//! let job_seed = SearchSeed::fresh()?;                  // on resume: SearchSeed::saved(stored_bytes)
//! let bytes = job::pins_nonce_job(&lock, &tpl, &job_seed)?.to_bytes(); // what a Metal kernel runs (wiped on drop)
//!
//! // 3. Run the search; cancel from another thread; on cancel, store the checkpoint with the seed and resume later.
//! let control = Control::new();
//! let found = match search::pins(&lock, &tpl, &job_seed, checkpoint.as_ref(), &control, &Options::default())? {
//!     Outcome::Found(f) => f,
//!     Outcome::Cancelled(c) => return Ok(save(c.to_bytes(), job_seed.expose())),
//!     Outcome::Exhausted(c) => return Err(gave_up(c)), // 2^48 rounds with no spend: something is broken
//! };
//!
//! // 4. Assemble: sign the cosignature, lay out the witness (legacy: the scriptSig), and pass the gate (shape, money
//! //    against the funding, standardness, the pins rule, this crate's interpreter under consensus and standard
//! //    flags) before anything leaves: nothing the gate refuses carries an opening out.
//! let signed = lock.assemble(&found.tx, &funding, &found.sol)?;
//! let nonce = gate::verify_pins(lock.public(), &funding, &signed)?; // the same check, for a verifier holding no secret
//! ```
//!
//! Legacy is the same with `VaultLock::Legacy`, `job::legacy_nonce_job`, `search::legacy`,
//! `lock.assemble(&found.tx, &funding, &found.choice)` and `gate::verify_legacy`. A Metal engine replaces step 3's scan
//! only: it runs the job bytes over index ranges and hands back hit records, and every hit is checked again in Rust.
#![allow(
    clippy::module_name_repetitions,
    reason = "the crate's names read as the plan names them"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the arithmetic keeps the paper's and Espresso's letters (r, s, t, u, d, e, z, a, b, L)"
)]

pub mod aes;
pub mod derive;
pub mod ec;
mod error;
#[cfg(all(feature = "search", not(target_arch = "wasm32")))]
mod fast;
#[cfg(all(feature = "search", target_arch = "aarch64", target_endian = "little"))]
mod fast_arm;
#[cfg(test)]
mod freed;
pub mod gate;
#[cfg(all(feature = "search", not(target_arch = "wasm32")))]
pub mod gpu;
pub mod interp;
pub mod job;
pub mod kind;
pub mod lean_count;
pub mod legacy;
pub mod mpins;
pub mod network;
pub mod pins;
pub mod predicate;
pub mod proven;
pub mod reference;
pub mod script;
#[cfg(all(feature = "search", not(target_arch = "wasm32")))]
pub mod search;
pub mod sha256;
pub mod spend;
pub mod tags;
pub mod tx;
pub mod u256;

pub use error::QsbError;
pub use network::Network;
