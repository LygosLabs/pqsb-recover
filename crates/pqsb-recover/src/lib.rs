//! Standalone open-source recovery library for Lygos PQSB Quantum Vaults.
//!
//! Derives vault scripts directly from a BIP-39 mnemonic via SLIP-21 (`"Lygos PQSB"`),
//! verifies Lean-certified script bytes (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`,
//! `tags-80`, `pins-80`) and zero-RIPEMD/SHA-1 invariants (`legacy-124-h256`, `tags-*-h256`),
//! scans chain backends with fail-closed one-time burn detection, and executes independent CPU
//! (plus Apple Metal GPU on macOS and Vulkan 1.1 GPU on Linux/Windows) spend grinding (including
//! optional BIP-431 TRUC v3 + 240-sat BIP-433 P2A CPFP anchors), pure-Rust consensus/policy
//! verification, and broadcast.

pub mod chain;
pub mod cli;
pub mod error;
pub mod gpu;
pub mod ledger;
pub mod qr;
pub mod scan;
pub mod seed;
pub mod spend;
pub mod ui;
pub mod watch;
pub mod wizard;
