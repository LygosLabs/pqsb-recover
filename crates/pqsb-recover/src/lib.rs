//! Standalone open-source recovery library for Lygos PQSB Quantum Vaults.
//!
//! Derives vault scripts directly from a BIP-39 mnemonic via SLIP-21 (`"Lygos PQSB"`),
//! verifies Lean-certified script bytes (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`,
//! `tags-87`, `tags-80`, `pins-80`), scans chain backends with fail-closed one-time burn
//! detection, and executes independent CPU (plus Apple Metal GPU on macOS and Vulkan GPU on
//! Linux/Windows) spend grinding, pure-Rust consensus/policy verification, and broadcast.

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
