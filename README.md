# `pqsb-recover`

Independent, zero-Lygos-server self-custody recovery CLI for **Lygos Quantum Vaults (PQSB — Practical Quantum Safe Bitcoin)**.

`pqsb-recover` lets any vault holder discover, inspect, verify, and sweep their Quantum Vaults directly from a BIP-39 mnemonic phrase (and optional BIP-39 passphrase) using only public Bitcoin chain data (Esplora or your own Bitcoin Core node) and local CPU signing (plus automatic Apple Metal GPU acceleration on macOS and Vulkan 1.1 GPU acceleration on Linux and Windows for NVIDIA, AMD, and Intel GPUs). It does not contact any Lygos server, registry, or API.

> [!CAUTION]
> **Every PQSB vault is strictly one-time.** Broadcasting a spend discloses cryptographic openings from the vault's commitment pool. **Never spend a vault twice**, never attempt RBF/double-spends with different outputs from the same vault, and never re-deposit funds to a previously funded or spent vault script. See [One-Time Spend Safety Rules](#one-time-spend-safety-rules).

---

## Table of Contents

- [Quickstart](#quickstart)
- [Supported Vault Kinds & Automatic Multi-Kind Discovery](#supported-vault-kinds--automatic-multi-kind-discovery)
- [Standard vs Enhanced Broadcast](#standard-vs-enhanced-broadcast)
- [CLI Commands & Backends](#cli-commands--backends)
- [Air-Gapped Recovery](#air-gapped-recovery)
- [One-Time Spend Safety Rules](#one-time-spend-safety-rules)
- [Troubleshooting & Diagnostics](#troubleshooting--diagnostics)
- [Verifying Derivation & Formal Proofs Independently](#verifying-derivation--formal-proofs-independently)
- [Security](#security)
- [License](#license)
- [Acknowledgments](#acknowledgments)

---

## Quickstart

### Build from source

Requires a stable Rust toolchain (`rustc` / `cargo`):

```bash
git clone https://github.com/LygosLabs/pqsb-recover.git
cd pqsb-recover

# Default build (macOS includes Apple Metal automatically; Linux/Windows build zero-unsafe CPU-only)
cargo build --release

# Linux / Windows build with Vulkan 1.1 GPU acceleration (requires glslc and Vulkan headers at build time)
cargo build --release --features vulkan
```

The release binary is written to `./target/release/pqsb-recover`. Run `./target/release/pqsb-recover --help` or `./target/release/pqsb-recover <subcommand> --help` for the full flag reference.

> [!TIP]
> Pre-built release binaries, `SHA256SUMS.txt` checksums, and cryptographic GitHub Build Provenance Attestations are published on the [GitHub Releases](https://github.com/LygosLabs/pqsb-recover/releases) page for Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` with Vulkan GPU support, plus a fully static zero-dependency `x86_64-unknown-linux-musl` binary for **Tails 6.x** and Linux Live USBs), macOS (`aarch64`, `x86_64`, with Metal GPU support), and Windows (`x86_64`, with Vulkan GPU support). Linux (`gnu`) and Windows release binaries load `libvulkan.so.1` / `vulkan-1.dll` dynamically at runtime and fall back automatically to CPU-only signing on machines without a Vulkan driver. Always verify both SHA-256 checksums (`sha256sum -c --ignore-missing SHA256SUMS.txt`) and build provenance (`gh attestation verify <archive> --repo LygosLabs/pqsb-recover`) before running downloaded binaries, or build from source.

### Option 1: Guided Interactive Recovery Wizard (recommended)

Run `pqsb-recover` directly in an interactive terminal (or invoke `pqsb-recover recover` / `pqsb-recover wizard`) to walk through the entire recovery flow step-by-step:

```bash
# Launch the guided interactive recovery wizard (prompts for network)
pqsb-recover

# Or launch explicitly on a specific network / dry-run / custom scan settings
pqsb-recover recover
pqsb-recover --network testnet4 recover --dry-run
pqsb-recover recover --gap-limit 40 --threads 8
```

The wizard guides you safely end-to-end:

1. **One-time seed entry & fingerprint check:** Prompts once (hidden TTY input, with up to 3 retry attempts that never echo mistyped words) for your 12/15/18/21/24-word BIP-39 mnemonic and optional BIP-39 passphrase, then prints your standard 8-hex-character **BIP-32 master fingerprint** (matching Coldcard, Sparrow, SeedSigner, Ledger, and Bitcoin Core) so you can catch seed or passphrase typos immediately.
2. **Automatic multi-kind discovery:** Scans all eight vault kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124-h256`, `legacy-124`) with live progress on `stderr`, and offers to scan deeper if no spendable vaults appear in the initial gap window.
3. **Vault, fee, and mode selection:** Lets you pick which funded vault(s) to recover, choose full sweep or partial send with change, pick live fee tiers (Fast ~1 block, Medium ~3 blocks, Economy ~6 blocks, or Custom sat/vB), and choose spend mode (`fresh` or `two-level`) or `--dry-run`.
4. **Framed Transaction Review Card:** Displays a framed summary of network, vault, funding outpoint, exact BTC/sat amounts, fee rate, spend mode, broadcast target, and one-time burn warnings, requiring explicit default-no **`[y/N]`** confirmation before CPU grinding starts.
5. **Live grinding progress & explorer links:** Displays real-time tries/sec progress (`Ctrl-C` stops gracefully and saves a resumable checkpoint to `~/.pqsb-recover/state.json`), verifies the spend through the local consensus/policy gate, records the burn atomically, broadcasts, and prints a public block explorer link (`mempool.space` for mainnet/testnet4, `mutinynet.com` for signet).

### Option 2: Direct Scriptable Subcommands

For automation, CI, custom pipelines, or air-gapped workflows, invoke subcommands directly (`scan`, `spend`, `broadcast`, `status`, `doctor`, `bench`). Global formatting and automation flags work across commands:

- `--yes` / `-y` (on `spend` and `broadcast`): skip the interactive `[y/N]` confirmation prompt.
- `--dry-run` (on `spend` and `recover`): grind, consensus-verify, and print raw transaction hex without broadcasting.
- `--json`: emit machine-readable JSON on `stdout` for every command.
- `--color <auto|always|never>` and `NO_COLOR` / `CLICOLOR_FORCE`: control ANSI color output.
- `--quiet` / `-q`: suppress non-essential `stderr` progress spinners and next-step hints.
- `--no-gpu`: disable GPU acceleration and force CPU-only signing (on macOS, CPU + Apple Metal GPU work-stealing is enabled automatically; on Linux and Windows release binaries or `--features vulkan` builds, CPU + Vulkan 1.1 GPU work-stealing is enabled automatically when a hardware Vulkan GPU is present).

#### 1. Discover funded vaults (`scan`)

`scan` prompts interactively for your BIP-39 mnemonic (hidden TTY input — mnemonics are never accepted as CLI arguments), displays your **BIP-32 master fingerprint**, and automatically searches all eight vault kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124-h256`, and `legacy-124`) using BIP-44-style gap-limit scanning:

```bash
# Scan mainnet via default Esplora (mempool.space)
pqsb-recover scan --network mainnet

# Scan against your own Esplora instance (machine-readable JSON)
pqsb-recover --network mainnet --json scan --esplora https://your-esplora.example/api

# Scan against your own Bitcoin Core node (cookie auth)
pqsb-recover scan --network mainnet \
  --rpc-url http://127.0.0.1:8332 \
  --rpc-cookie ~/.bitcoin/.cookie
```

#### 2. Sweep a Standard SegWit vault (`tags-79-h256-turbo` / `tags-85-h256` / `tags-87-h256` / `tags-80` / `pins-80`)

Standard vaults use standard SegWit v0 P2WSH scripts and relay over the public Bitcoin network:

```bash
# Interactive review card + [y/N] confirmation, local consensus/policy gate, and broadcast
pqsb-recover spend \
  --network mainnet \
  --kind tags-85-h256 \
  --index 0 \
  --to bc1q<destination-address>

# Non-interactive / scripted spend with TRUC v3 + 240-sat P2A CPFP anchor (pure-SHA-256 locks)
pqsb-recover spend \
  --network mainnet \
  --kind tags-85-h256 \
  --index 0 \
  --to bc1q<destination-address> \
  --mode two-level \
  --truc \
  --fee-rate 10 \
  --yes
```

Pass `--truc` on pure-SHA-256 SegWit locks (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`) to emit a BIP-431 `TRUC v3` (`nVersion = 3`) parent transaction carrying a solo-relayable `240`-sat BIP-433 `P2A` (`OP_1 <0x4e73>`) CPFP anchor output under strictly `SIGHASH_ALL (0x01)` so a watchtower or fee wallet can CPFP-bump the spend without ever attempting RBF (which would disclose a second opening set).

Pass `--dry-run` to inspect and verify the signed transaction without broadcasting. Pressing `Ctrl-C` during grinding saves a resumable checkpoint to `~/.pqsb-recover/state.json`; re-run the exact same `spend` command (or inspect `pqsb-recover status`) to resume. If a broadcast fails after signing, rebroadcast the saved raw transaction seedlessly via `pqsb-recover broadcast --kind <kind> --index <index> --script-hash <script_hash>` without ever re-grinding.

`spend` defaults to `--mode fresh` across all lock kinds (staying inside the PQSB paper's fresh-nonce security proof); pass `--mode two-level` explicitly for faster SegWit spends (see [`SECURITY.md`](SECURITY.md#5-spend-mode-tradeoffs-fresh-vs-fresh-aligned-vs-two-level)). When estimating fees automatically, `spend` enforces a hard safety ceiling (`10,000 sat/vB`, `<= 0.05 BTC`, and `<= 10%` of vault value) before grinding unless explicitly overridden with `--fee-rate`, `--fee-sats`, or `--allow-high-fee`.

#### 3. Sweep an Enhanced vault (`legacy-124-h256` / `legacy-124`)

Enhanced (`legacy-124-h256` and `legacy-124`) vaults are 100% self-custodial and signed locally from your seed, but require direct-to-miner submission (see [Standard vs Enhanced Broadcast](#standard-vs-enhanced-broadcast)):

```bash
# Option A: Sign locally and submit directly to a miner via MARA Slipstream
export SLIPSTREAM_API_KEY="your-api-key"
pqsb-recover spend \
  --network mainnet \
  --kind legacy-124 \
  --index 0 \
  --to bc1q<destination-address> \
  --slipstream-url https://slipstream.mara.com \
  --slipstream-api-key-env SLIPSTREAM_API_KEY

# Option B: Sign locally with --dry-run and upload the raw transaction hex manually
pqsb-recover spend \
  --network mainnet \
  --kind legacy-124 \
  --index 0 \
  --to bc1q<destination-address> \
  --dry-run
```

---

## Supported Vault Kinds & Automatic Multi-Kind Discovery

Every vault is deterministically derived from your BIP-39 seed via SLIP-21 (`"Lygos PQSB"`) and the vault label `pqsb/<network>/<kind>/<level>/v1/vault/<index>` (see [`docs/derivation-v1.md`](docs/derivation-v1.md)).

| Kind ID | Tier | Script Type | Security & Layout | Broadcast Path |
| --- | --- | --- | --- | --- |
| `tags-79-h256-turbo` | **Zero-RIPEMD Turbo** | SegWit v0 P2WSH (`3,345 B`) | Pure-SHA-256 `W1a` (`N = 91`, `H = 9`, `g = 4`, `mu_cap = 1`, `OP_HASH256` openings + `OP_SHA256` tags, zero RIPEMD-160, ~8.6M tries, `~124.8 b` Grover at rest, `78.854 b` unconditional all-18-key); Lean-certified | Any Bitcoin node / Esplora (supports `--truc`) |
| `tags-85-h256` | **Zero-RIPEMD Fast Standard+** | SegWit v0 P2WSH (`3,345 B`) | Pure-SHA-256 `W2-Opt9` (`N = 91`, `H = 9`, `g = 4`, `mu_cap = 4`, `OP_HASH256` openings + `OP_SHA256` tags, zero RIPEMD-160, ~929M tries, `~124.8 b` Grover at rest, `~85.0 b` all-18-key); Lean-certified | Any Bitcoin node / Esplora (supports `--truc`) |
| `tags-87-h256` | **Zero-RIPEMD Standard+** | SegWit v0 P2WSH (`3,345 B`) | Pure-SHA-256 `W1a` (`N = 91`, `H = 9`, `g = 4`, `mu_cap = 1`, `OP_HASH256` openings + `OP_SHA256` tags, zero RIPEMD-160, ~2.21B tries, `~124.8 b` Grover at rest, `86.844 b` unconditional all-18-key); Lean-certified | Any Bitcoin node / Esplora (supports `--truc`) |
| `tags-80` | **Standard (v1)** | SegWit v0 P2WSH (`2,686 B`) | Tags over 3 groups, 113 commitments, 8 positions (~80-bit bound); Lean-certified | Any Bitcoin node / Esplora |
| `pins-80` | **Standard (earlier)** | SegWit v0 P2WSH (`1,985 B`) | 4 pins, 79 commitments, 9 positions (~80-bit bound); Lean-certified | Any Bitcoin node / Esplora |
| `mpins-80-dev` | **Retired experimental** | SegWit v0 P2WSH (`2,526 B`) | Multi-position pins, 105 commitments, 8 positions (unaudited, retired; recovery only) | Any Bitcoin node / Esplora |
| `legacy-124-h256` | **Zero-RIPEMD Enhanced** | Bare legacy script (`9,997 B`) | Pure-SHA-256 (`0` RIPEMD-160 / `0` SHA-1), 4 components (73 commitments) + 166-entry hash list (`~124.1 b` at-rest Grover) | Direct-to-miner (e.g. MARA Slipstream) |
| `legacy-124` | **Enhanced (v1)** | Bare legacy script (`9,987 B`) | 4 components (150 commitments) + 206-entry hash list (~124-bit classical forgery bound) | Direct-to-miner (e.g. MARA Slipstream) |

### You do not need to remember which kind you used

By default, `pqsb-recover scan` automatically derives and checks **all eight vault kinds** (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124-h256`, and `legacy-124`) from your seed alone across consecutive indices until the gap limit is reached. Each discovered vault is reported with its exact `kind`, `index`, `address` (for P2WSH kinds), `script_hash`, balance, UTXOs, and one-time spend status (`funded`, `funded_multi_utxo`, `burned`, `burned_with_dust`, or `unused`).

For all five Lean-certified SegWit kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, and `pins-80`), `pqsb-recover` rebuilds the witnessScript through [`LygosLabs/lygos-qsb`](https://github.com/LygosLabs/lygos-qsb)'s Lean-certified script builder (`lygos_qsb::proven`), enforces zero-RIPEMD on `tags-*-h256` (and zero-RIPEMD/SHA-1 on `legacy-124-h256`), and verifies byte-for-byte equality with the derived script and P2WSH `scriptPubKey`, failing closed on any discrepancy.

---

## Standard vs Enhanced Broadcast

Both Standard and Enhanced vaults are fully self-custodial — your BIP-39 seed alone derives the locking script and produces a consensus-valid Bitcoin spend transaction with zero Lygos server involvement. However, their Bitcoin mempool relay characteristics differ:

- **Standard SegWit (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`)**: Standard SegWit v0 P2WSH outputs and witnesses that satisfy Bitcoin Core's standardness policy. Signed spends relay across the public P2P network and can be broadcast through any Bitcoin Core node (`sendrawtransaction`) or Esplora API (`mempool.space`, your own Esplora server, etc.).
- **Enhanced (`legacy-124-h256`, `legacy-124`)**: Locks funds in a ~10 KB bare legacy Bitcoin Script for a higher (~124-bit) forgery bound. Although every valid `legacy-124` / `legacy-124-h256` spend is 100% valid under Bitcoin consensus rules, **Bitcoin Core's default mempool policy rejects bare scripts of this size as nonstandard**, so public P2P nodes will not relay it. To confirm a legacy spend, submit the signed raw transaction directly to a participating miner — either automatically with `--slipstream-url` and `--slipstream-api-key-env` (MARA Slipstream), or manually by generating the raw transaction hex with `spend --dry-run` and submitting it through a miner's direct submission portal.
- **Legacy txid malleability note**: Once a `legacy-124` / `legacy-124-h256` spend is broadcast, anyone can re-encode script numbers in its `scriptSig` without invalidating consensus, producing a different txid that spends the exact same funding outpoint. Always track legacy spends by the vault's funding outpoint (`txid:vout`), never by spend txid alone.

---

## CLI Commands & Backends

### Subcommands

| Command | Purpose |
| --- | --- |
| `recover` (alias: `wizard`) | Guided interactive recovery wizard (default when running `pqsb-recover` in an interactive terminal with no subcommand): one-time seed entry with BIP-32 fingerprint check, multi-kind scan, fee/vault picker, framed Transaction Review Card, live grinding progress, and broadcast. Pass `--offline-utxo <PATH> [--out signed.json] [--qr]` to run in guided air-gapped offline mode with zero network calls |
| `scan` | Automatically discover vaults across all eight kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124-h256`, `legacy-124`) from your seed and check burn status |
| `spend` | Grind (defaults to `--mode fresh` across all kinds; pass `--mode two-level` for faster SegWit spends, and `--truc` on pure-SHA-256 locks for BIP-431 TRUC v3 + 240-sat P2A CPFP insurance), confirm via Transaction Review Card on TTYs (or pass `--yes`), verify (consensus + policy gate), record in local burn ledger, and broadcast (or `--dry-run` / `--offline-utxo`). Pass `--out <PATH>` to save a SHA-256-verified `SignedSpendFile` JSON (or `.hex`/`.txt` raw hex) and `--qr` to render an animated BBQr (`B$2T`) terminal QR code scannable by Sparrow Wallet or Nunchuk |
| `broadcast` | Seedless transaction broadcast: send one or more SHA-256-verified signed spends from `--file <PATH>` (`SignedSpendFile` JSON, routing SegWit via Esplora/RPC and `legacy-124` / `legacy-124-h256` via Slipstream automatically), send raw hex (`--kind <kind> --raw-tx <HEX_OR_FILE>`), or rebroadcast a previously signed vault spend stored in `~/.pqsb-recover/state.json` (`--kind`, `--index`, `--script-hash`) without ever re-grinding (pass `--yes` to skip TTY confirmation) |
| `status` (alias: `ledger`) | Inspect local burn ledger (`~/.pqsb-recover/state.json`), unbroadcast signed spends (with exact rebroadcast commands), paused `Ctrl-C` checkpoints, and file permissions without entering a seed phrase (redacts checkpoint search seeds and raw tx hex in both human and `--json` output) |
| `doctor` | Run self-diagnostics verifying CPU SHA-256 hardware acceleration, TV7 GPU probe & 9-job parity check, Lean byte-certificates (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`), local ledger permissions, and chain backend genesis/fees. Pass `--offline` on air-gapped machines to skip all network checks |
| `bench` | Measure live CPU, GPU-only (`--gpu-only`), or combined CPU + GPU throughput on a deterministic dummy vault (`--kind`, `--mode`, `--tries`, `--threads`, `--no-gpu`, `--json`) with zero seed required |
| `export-watch` | Export a public-only watch bundle (`WatchBundle` JSON, zero secrets, written atomically with SHA-256 checksum) on an air-gapped machine |
| `scan-watch` | Scan a watch-only bundle on an online machine with no seed present; pass `--export-utxos <PATH>` for one-pass batch export of all spendable single-UTXO funding transactions + live fee snapshot (`1b`/`3b`/`6b`) into an `OfflineUtxoBundle` JSON |
| `derive` | Derive and display public details (`Seed fingerprint`, `address`, `scriptPubKey`, `script_hash`, Lean verification status) for a specific `(network, kind, index)`; pass `--qr` to render a Unicode terminal QR code for the derived vault address |
| `verify-tx` | Independently verify a raw PQSB spend transaction (including TRUC v3 + 240-sat P2A spends) against its funding transaction and seed-derived lock script using the pure-Rust consensus/policy gate (**offline-only** in air-gapped recovery — requires your mnemonic) |

Global flags such as `--network`, `--esplora`, `--rpc-url`, `--state-file`, `--no-state`, `--seed-stdin`, `--seed-file`, `--no-passphrase`, `--no-gpu`, `--json`, `--color <auto|always|never>`, `--quiet` (`-q`), and `--timeout-secs` can be passed before or after any subcommand. `NO_COLOR` (non-empty) disables ANSI colors in `--color auto` mode.

### Hardware Acceleration (CPU + Metal / Vulkan GPU)

- **CPU SHA-256 extensions (all platforms):** Automatically detects and uses `x86-64 SHA-NI` or `ARMv8 SHA-2` instructions at runtime, falling back to portable SHA-256 where unavailable.
- **macOS Apple Metal GPU (`Combined` CPU + Metal work-stealing):** On macOS (`aarch64-apple-darwin` and `x86_64-apple-darwin`), `pqsb-recover` automatically compiles the embedded TV7 Metal compute kernel (`lygos-qsb`), probes ABI v7 compatibility (including 2-pass indirect-dispatch Dual-52 `simd_ballot` kernels `lqsb_pins_epoch_dual52_pass1` → `lqsb_dual52_prep_indirect` → `lqsb_pins_epoch_dual52_pass2`, star-topology specialization, and `lqsb_gpu_check` 9-job GPU-vs-CPU parity verification across all lock kinds), and runs `lygos-qsb`'s combined CPU + Metal work-stealing engine.
- **Linux & Windows Vulkan 1.1 GPU (`Combined` CPU + Vulkan work-stealing):** Pre-built Linux and Windows release binaries — and source builds compiled with `cargo build --release --features vulkan` (requiring `glslc` and Vulkan headers such as `libvulkan-dev` / `vulkan-headers` on Linux or the LunarG Vulkan SDK on Windows) — compile `lygos_qsb::gpu::VULKAN_SOURCE` directly at build time with `--target-env=vulkan1.1` and accelerate spend grinding on **NVIDIA, AMD, and Intel** Vulkan 1.1+ GPUs (including Vulkan 1.1 `subgroupBallot` (`FC_SUBGROUP_BALLOT`, dynamically probed via `VkPhysicalDeviceSubgroupProperties` with safe fallback to `0`), `FC_ROLL_PASS` Pass-1, Dual-52 workgroup Stage-1 stream compaction, 256-byte shared templates, single-command-buffer 2-pass cold-verify split with VRAM candidate zeroization, and NVIDIA `IMAD` dual-issue for two-level Star spends):
  - **Zero link-time Vulkan dependency:** `libvulkan.so.1` (Linux) and `vulkan-1.dll` (Windows) are loaded dynamically at runtime via `dlopen` / `LoadLibraryExA`. On headless servers or driverless systems, `pqsb-recover` never fails to start and falls back cleanly to CPU-only signing.
  - **Discrete GPU priority & software-driver skip:** Automatically prefers discrete GPUs (NVIDIA / AMD) over integrated GPUs and skips CPU software renderers (`llvmpipe` / SwiftShader) so they never compete with native CPU search threads.
  - **Built-in startup parity gate:** Before registering a Vulkan GPU, `pqsb-recover` runs both the mode 0 TV7 ABI probe and `lygos-qsb`'s `lqsb_gpu_check` 9-job GPU-vs-CPU parity verification (covering chain and star topologies across all lock kinds), rejecting any misbehaving driver automatically.
- **Fallback, override & safety (all GPU backends):**
  - If no compatible hardware GPU or driver is available (such as in a headless VM), `pqsb-recover` falls back seamlessly to CPU-only signing.
  - Pass `--no-gpu` on any command (`spend`, `recover`, `doctor`, `bench`) to disable GPU acceleration and run strictly on the CPU.
  - GPU shared and VRAM candidate buffers are wiped after every scan (`memset_s` on macOS Metal, `SecureZeroMemory` on Windows Vulkan, and a volatile zero loop + memory fence + `vkCmdFillBuffer` VRAM zeroize on Linux Vulkan), and every candidate returned by a GPU is independently re-verified in Rust and passed through the pure-Rust consensus/policy gate before any spend is released.

### Supported networks

- `mainnet` (default Esplora: `mempool.space`)
- `testnet4` (default Esplora: `mempool.space`)
- `signet` (default Esplora: `mutinynet.com`)
- `regtest` (requires `--esplora` or `--rpc-url`)

Every online command verifies that the connected backend matches `--network` before scanning or spending.

### Chain & relay backends

- **Esplora**: `--esplora <URL>` (provides full scripthash history including `spent_txo_count`, UTXOs, raw funding transactions, and Standard broadcast).
- **Bitcoin Core JSON-RPC**: `--rpc-url <URL>` with `--rpc-cookie <PATH>` or `--rpc-user <USER>` + `--rpc-pass-env <ENV_VAR>` (uses `scantxoutset`, `getrawtransaction`, and `sendrawtransaction`; see the [`scantxoutset` caveat](#bitcoin-core-scantxoutset-history-caveat)).
- **MARA Slipstream** (for nonstandard `legacy-124` spends): `--slipstream-url <URL>` with `--slipstream-api-key-env <ENV_VAR>`.

### Seed input methods

Mnemonics and optional BIP-39 passphrases are **never** accepted as CLI flags or positional arguments (to avoid leaks in shell history and process tables):

- **Interactive prompt (default)**: hidden TTY prompt via `rpassword`.
- **Standard input (`--seed-stdin`)**: reads line 1 as the BIP-39 mnemonic and optional line 2 as the BIP-39 passphrase.
- **File (`--seed-file <PATH>`)**: reads line 1 as the BIP-39 mnemonic and optional line 2 as the BIP-39 passphrase. On Unix, warns if file permissions grant group/other access (recommend `chmod 0600`).

---

## Air-Gapped Recovery

> [!IMPORTANT]
> **Full Tails & Live-USB Runbook:** See [`docs/airgap-tails.md`](docs/airgap-tails.md) for the complete step-by-step operational guide covering Tails 6.x setup, static `x86_64-unknown-linux-musl` binary verification, dedicated offline burn-ledger USB setup, and post-recovery hygiene.

To recover funds without ever putting your BIP-39 mnemonic on an internet-connected machine, use the static `x86_64-unknown-linux-musl` release binary (zero shared-library / `glibc` dependencies — runs directly on Tails 6.x, Debian, Ubuntu, and Alpine Live USBs) and verify its checksum and GitHub Build Provenance Attestation on your online machine before transferring it:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
  --repo LygosLabs/pqsb-recover
```

> [!CAUTION]
> **Stateless Live USBs (Tails):** RAM-only environments wipe `~/.pqsb-recover/state.json` on reboot. Always pass `--state-file /path/to/offline-usb/pqsb-state.json` pointing to a **dedicated offline-only encrypted USB** on every offline command so one-time PQSB burn records survive reboots.

### The Streamlined 3-Pass Air-Gapped Flow

#### Pass 1 (Offline): Run offline diagnostics & export a public-only watch bundle

```bash
# On the air-gapped machine — zero network calls
pqsb-recover doctor --offline --state-file /path/to/offline-usb/pqsb-state.json

# Export public-only watch descriptors (prompts for your mnemonic, hidden; prints SHA-256)
pqsb-recover --network mainnet export-watch \
  --count 20 \
  --out watch.json
```

`watch.json` contains **only public data** (`kind`, `index`, `address`, `script_pubkey_hex`, `script_hash`) — zero seeds, private keys, or scalars. Copy `watch.json` to the online machine.

#### Pass 2 (Online, Seedless): One-pass scan, UTXO & fee snapshot export

```bash
# On the online machine — no seed required
pqsb-recover --network mainnet scan-watch \
  --watch-file watch.json \
  --export-utxos utxos.json
```

`--export-utxos` scans every descriptor, verifies and fetches the full funding transaction for every spendable single-UTXO vault (`spent_txo_count == 0`), snapshots live `1b` / `3b` / `6b` sat/vB fee tiers, writes `utxos.json` (`OfflineUtxoBundle`) atomically, and prints its SHA-256 checksum. *(Single-vault `spend --watch-file watch.json --kind <kind> --index <n> --save-offline-utxo utxo.json` remains supported as well.)* Copy `utxos.json` to the air-gapped machine and confirm its SHA-256 checksum matches before signing.

#### Pass 3 (Offline): Verify, sign, and output verified JSON and/or BBQr (`B$2T`) QR

**Option A — Guided Offline Recovery Wizard (recommended for one or multiple vaults):**

```bash
# On the air-gapped machine — enters seed once, verifies every funding tx & Lean cert, zero network calls
pqsb-recover --state-file /path/to/offline-usb/pqsb-state.json \
  recover \
  --offline-utxo utxos.json \
  --out signed.json
```

**Option B — Scriptable `spend` with `--out` and optional zero-USB `--qr`:**

```bash
# Accepts either a single OfflineUtxoFile or a batch OfflineUtxoBundle JSON
pqsb-recover --state-file /path/to/offline-usb/pqsb-state.json \
  spend \
  --offline-utxo utxos.json \
  --kind tags-80 \
  --index 0 \
  --to bc1q<destination-address> \
  --fee-rate 10 \
  --out signed.json \
  --qr
```

Offline signing (`recover --offline-utxo` and `spend --offline-utxo`) verifies:
1. `spent_txo_count == 0` and verified history (`history_known == true`; exports from Bitcoin Core `--rpc-url` / `scantxoutset` fail closed unless explicitly overridden with `--allow-unknown-history` or confirmed interactively in the wizard), plus no existing burn record for `(network, kind, index, script_hash)` in the offline burn ledger.
2. Every funding transaction's computed txid and output `scriptPubKey` match the lock derived from your seed (and Lean byte-certificates pass for all five certified SegWit kinds).
3. Every assembled spend passes the full pure-Rust consensus and policy gate before anything is emitted or saved.
4. Every signed vault is durably recorded as burned in the offline ledger, and `signed.json` (`SignedSpendFile`, carrying per-transaction `raw_tx_sha256` and `txid`) is written atomically (`fsync` + rename) with its file SHA-256 checksum printed.
5. Passing `--qr` renders an animated **BBQr v1 (`B$2T`)** terminal QR code directly in pure Rust (scannable by **Sparrow Wallet** and **Nunchuk** with zero USB transfer back). You can also render a terminal QR code for any derived deposit address via `pqsb-recover derive --kind tags-80 --index 0 --qr`.

Optionally double-check any raw transaction **exclusively on the offline machine** with `pqsb-recover verify-tx`:

```bash
# On the air-gapped machine ONLY — prompts for your mnemonic (hidden)
pqsb-recover --network mainnet verify-tx \
  --kind tags-80 \
  --index 0 \
  --funding-tx funding.hex \
  --vout 0 \
  --spend-tx spend.hex
```

> [!CAUTION]
> **`pqsb-recover verify-tx` derives the vault lock from your BIP-39 mnemonic and MUST only be run on the offline machine.** Never run `verify-tx` on an internet-connected machine during air-gapped recovery.

#### Broadcast (Online, Seedless)

- **Via `signed.json` (Transfer USB, supports Standard SegWit & Enhanced `legacy-124`):**
  ```bash
  # Verifies raw_tx_sha256 & txid, shows decoded payment review with [y/N], and routes automatically
  pqsb-recover broadcast --file signed.json

  # For files containing Enhanced (legacy-124) spends via MARA Slipstream:
  export SLIPSTREAM_API_KEY="your-api-key"
  pqsb-recover broadcast \
    --file signed.json \
    --slipstream-url https://slipstream.mara.com \
    --slipstream-api-key-env SLIPSTREAM_API_KEY
  ```
- **Via animated BBQr (`B$2T`) QR (zero USB back, Standard SegWit):** Scan the terminal QR from `--qr` directly into **Sparrow Wallet** (*File → Open Transaction → Scan QR*) or **Nunchuk**, verify the destination and amount, and broadcast.
- **Via raw `.hex` file:** `pqsb-recover --network mainnet broadcast --kind tags-80 --raw-tx spend.hex` (or submit via `bitcoin-cli sendrawtransaction`, Esplora `POST /tx`, or a miner portal).

---

## One-Time Spend Safety Rules

PQSB vaults are hash-based one-time locks. Every valid spend reveals cryptographic openings from the vault's commitment pool; producing a second, different spend from the same vault leaks additional openings and compromises forgery resistance.

1. **Never spend a vault twice.** Once a spend transaction is assembled or broadcast for a vault, treat that vault script as permanently burned. Never sign a replacement transaction with different outputs or fee from the same vault, and never send additional BTC to a previously funded or spent vault script.
2. **Avoid multi-UTXO vaults.** Each PQSB spend consumes exactly one input. If multiple UTXOs exist on the same vault script (`funded_multi_utxo`), spending one UTXO reveals openings and leaves remaining UTXOs unsafe to spend separately.
3. **Fail-closed `spent_txo_count` check.** On Esplora backends, `pqsb-recover` queries full scripthash history and refuses to sign if `spent_txo_count > 0` or if script statistics cannot be retrieved.
4. **Local burn ledger (`~/.pqsb-recover/state.json`).** By default, `pqsb-recover` maintains a durable ledger at `~/.pqsb-recover/state.json` (`0700` directory, `0600` file, atomic write-fsync-rename; configurable via `--state-file` or disabled with `--no-state`). Burn records and checkpoints are keyed by `(network, kind, index, script_hash)` with exclusive lockfile coordination so multiple seeds/passphrases or concurrent runs cannot clobber burn records. Every vault for which a spend is assembled is recorded before release, and future spend attempts for the same `(network, kind, index, script_hash)` fail closed. If broadcast fails after signing, safely rebroadcast the saved raw transaction via `pqsb-recover broadcast --kind <kind> --index <index> --script-hash <script_hash>` without ever re-grinding a second witness. **Never delete or roll back `state.json` after spending a vault.**
5. **Automatic fee estimation safety ceiling.** Before grinding, automatic fee estimation enforces a hard safety ceiling (`10,000 sat/vB`, `<= 0.05 BTC`, and `<= 10%` of vault value) and fails closed unless explicitly overridden with `--fee-rate`, `--fee-sats`, or `--allow-high-fee`.
6. **Bitcoin Core `scantxoutset` history caveat.**

<a id="bitcoin-core-scantxoutset-history-caveat"></a>
> [!WARNING]
> **Bitcoin Core `scantxoutset` only inspects the current unspent UTXO set.** Unlike Esplora's full scripthash index, `scantxoutset` cannot tell whether a script was spent in the past and later re-funded (`history_known = false`). When using `--rpc-url`, `scan` emits an unknown-history warning AND `spend` (including offline `--offline-utxo` exported from RPC) **fails closed** unless you explicitly pass `--allow-unknown-history` after confirming independently (or via an Esplora indexer) that the vault script was never spent. Always keep your local `~/.pqsb-recover/state.json` intact.

---

## Troubleshooting & Diagnostics

### Environment & backend health (`doctor`)

Run `pqsb-recover doctor` before a recovery (or whenever a scan/spend fails) to verify CPU SHA-256 acceleration (`x86-64 SHA-NI` / `ARMv8 SHA-2`), GPU acceleration (macOS Apple Metal TV7 probe + `lqsb_gpu_check` 9-job parity check, Linux/Windows Vulkan 1.1 TV7 + `lqsb_gpu_check` 9-job parity check, or `--no-gpu` / CPU-only status), Lean byte-certificates (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`), local ledger permissions, chain backend reachability, genesis block match against `--network`, and live fee estimates:

```bash
# Full online diagnostics on mainnet (or pass --network / --esplora / --rpc-url)
pqsb-recover doctor

# Air-gapped diagnostics (zero network calls)
pqsb-recover doctor --offline

# Machine-readable JSON report (exits non-zero if any check fails)
pqsb-recover --network mainnet --json doctor
```

### Inspecting burned vaults, unbroadcast spends, and paused checkpoints (`status`)

Run `pqsb-recover status` (alias `pqsb-recover ledger`) at any time without entering a seed phrase:

```bash
# Show all burned vaults, unbroadcast signed spends, and paused checkpoints
pqsb-recover status

# Filter to mainnet or emit redacted JSON
pqsb-recover --network mainnet status
pqsb-recover --json status
```

- **Unbroadcast spend after a network error?** `status` flags it as `UNBROADCAST` and prints the exact copy-paste `pqsb-recover --network <net> broadcast --kind <kind> --index <index> --script-hash <hash>` command. **Never re-grind a vault that already has a signed transaction.**
- **Paused a long grind with `Ctrl-C`?** `status` shows saved checkpoint progress (`tries`, `destination`, `amount_sats`, `fee_sats`, `spend_mode`). Re-run the exact same `pqsb-recover spend ...` command to resume from the saved checkpoint.
- **No vaults found during `scan` or `recover`?** Check the **BIP-32 master fingerprint** printed when your seed loads against your hardware or software wallet (Coldcard, Sparrow, SeedSigner, Ledger, Bitcoin Core) to confirm there is no typo in your mnemonic or BIP-39 passphrase, and try raising `--gap-limit` (e.g. `--gap-limit 40`).

---

## Verifying Derivation & Formal Proofs Independently

You do not have to trust `pqsb-recover` on faith. All PQSB cryptographic locks, TV7 GPU kernels, Lean 4 formal proofs, and independent Python reference vectors live in the public MIT-licensed [`LygosLabs/lygos-qsb`](https://github.com/LygosLabs/lygos-qsb) repository, which `pqsb-recover` imports directly by pinned release tag (`v0.5.0`):

- **Normative specification**: [`docs/derivation-v1.md`](docs/derivation-v1.md) — defines SLIP-21 (`"Lygos PQSB"`), vault labels, keyed HMAC-SHA256 streams, scalar window drawing, and the BIP-66 signature-encoding predicate.
- **Core library, Lean 4.36 proofs & reference vectors**: [`LygosLabs/lygos-qsb`](https://github.com/LygosLabs/lygos-qsb) — houses the complete Rust PQSB library, 3-way differential conformance suite, self-contained Lean 4.36 proof suite (`proofs/pqsb-lean`), independent pure-Python vector generators (`tests/vectors/pqsb-v1`, `tests/vectors/tags113`), and mined mainnet fixtures (`tests/vectors/espresso-mainnet`).

Run the `pqsb-recover` verification suite locally (including pinned frozen vectors across all 8 lock kinds, Lean script certificate verification, and real Bitcoin Core 26.0 `libbitcoinconsensus` checks):

```bash
# Run all workspace unit & integration tests (includes real production tags-79-h256-turbo spend + consensus check)
cargo test --workspace

# Run fast end-to-end pqsb-recover integration tests across all 8 lock kinds at test lengths
cargo test -p pqsb-recover --features test-lengths
```

Any discrepancy in pinned derivation vectors fails CI immediately — version 1 derivation rules never change for funded vaults.

---

## Security

See [`SECURITY.md`](SECURITY.md) for the complete security model, seed handling guarantees, local consensus gate details, spend mode tradeoffs (`fresh` vs `two-level`), and vulnerability reporting instructions.

---

## License

Licensed under the **MIT License** ([`LICENSE`](LICENSE)).

Portions of `lygos-qsb` (imported from [`LygosLabs/lygos-qsb`](https://github.com/LygosLabs/lygos-qsb)) are ported from Espresso Systems' Practical Quantum Safe Bitcoin reference implementation (MIT License).

---

## Acknowledgments

`pqsb-recover` and `lygos-qsb` build on public post-quantum Bitcoin research and engineering by:

- **Espresso Systems** — Practical Quantum Safe Bitcoin (PQSB) protocol, Lean formalization, and reference implementation (`legacy-124`, `pins-80`, `tags-80`).
- **StarkWare** — Quantum-Safe Bitcoin (QSB) research and hash-based Bitcoin Script constructions.
- **Fireblocks** — Post-Quantum Bitcoin (PQB) research and vault architecture ideas.
- **Robin Linus** — Binohash and Bitcoin Script cryptographic techniques that informed modern quantum-safe script designs.
