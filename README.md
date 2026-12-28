# `pqsb-recover`

Independent, zero-Lygos-server self-custody recovery CLI for **Lygos Quantum Vaults (PQSB — Practical Quantum Safe Bitcoin)**.

`pqsb-recover` lets any vault holder discover, inspect, verify, and sweep their Quantum Vaults directly from a BIP-39 mnemonic phrase (and optional BIP-39 passphrase) using only public Bitcoin chain data (Esplora or your own Bitcoin Core node) and local CPU signing. It does not contact any Lygos server, registry, or API.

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
- [Verifying Derivation Independently](#verifying-derivation-independently)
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
cargo build --release
```

The release binary is written to `./target/release/pqsb-recover`. Run `./target/release/pqsb-recover --help` or `./target/release/pqsb-recover <subcommand> --help` for the full flag reference.

> [!TIP]
> Pre-built release binaries and `SHA256SUMS.txt` checksums are published on the [GitHub Releases](https://github.com/LygosLabs/pqsb-recover/releases) page for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`). Always verify SHA-256 checksums before running downloaded binaries, or build from source.

### 1. Discover funded vaults (`scan`)

`scan` prompts interactively for your BIP-39 mnemonic (hidden TTY input — mnemonics are never accepted as CLI arguments) and automatically searches all four vault kinds (`tags-80`, `pins-80`, `mpins-80-dev`, and `legacy-124`) using BIP-44-style gap-limit scanning:

```bash
# Scan mainnet via default Esplora (mempool.space)
pqsb-recover scan --network mainnet

# Scan against your own Esplora instance
pqsb-recover scan --network mainnet --esplora https://your-esplora.example/api

# Scan against your own Bitcoin Core node (cookie auth)
pqsb-recover scan --network mainnet \
  --rpc-url http://127.0.0.1:8332 \
  --rpc-cookie ~/.bitcoin/.cookie
```

### 2. Sweep a Standard vault (`tags-80` / `pins-80`)

Standard vaults use standard SegWit v0 P2WSH scripts and relay over the public Bitcoin network:

```bash
# Build, locally verify (consensus + policy gate), and broadcast a Standard vault spend
pqsb-recover spend \
  --network mainnet \
  --kind tags-80 \
  --index 0 \
  --to bc1q<destination-address>
```

You can inspect and verify the signed transaction before broadcasting by passing `--dry-run`, or resume an interrupted CPU search later (`Ctrl-C` saves a checkpoint to `~/.pqsb-recover/state.json`).

`spend` defaults to `--mode fresh` across all lock kinds (staying inside the PQSB paper's fresh-nonce security proof); pass `--mode two-level` explicitly for ~2× faster SegWit spends (see [`SECURITY.md`](SECURITY.md#5-spend-mode-tradeoffs-fresh-vs-fresh-aligned-vs-two-level)). When estimating fees automatically, `spend` enforces a hard safety ceiling (`10,000 sat/vB`, `<= 0.05 BTC`, and `<= 10%` of vault value) before grinding unless explicitly overridden with `--fee-rate`, `--fee-sats`, or `--allow-high-fee`.

### 3. Sweep an Enhanced vault (`legacy-124`)

Enhanced (`legacy-124`) vaults are 100% self-custodial and signed locally from your seed, but require direct-to-miner submission (see [Standard vs Enhanced Broadcast](#standard-vs-enhanced-broadcast)):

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
| `tags-80` | **Standard (current)** | SegWit v0 P2WSH | Tags over 3 groups, 113 commitments, 8 positions (~80-bit bound); Lean-certified script bytes | Any Bitcoin node / Esplora |
| `pins-80` | **Standard (earlier)** | SegWit v0 P2WSH | 4 pins, 79 commitments, 9 positions (~80-bit bound); Lean-certified script bytes | Any Bitcoin node / Esplora |
| `mpins-80-dev` | **Retired experimental** | SegWit v0 P2WSH | Multi-position pins, 105 commitments, 8 positions (unaudited, retired; recovery only) | Any Bitcoin node / Esplora |
| `legacy-124` | **Enhanced** | Bare legacy script (~10 KB) | 4 components (150 commitments) + 206-entry hash list (~124-bit classical forgery bound) | Direct-to-miner (e.g. MARA Slipstream) |

### You do not need to remember which kind you used

By default, `pqsb-recover scan` automatically derives and checks **all four vault kinds** (`tags-80`, `pins-80`, `mpins-80-dev`, and `legacy-124`) from your seed alone across consecutive indices until the gap limit is reached. Each discovered vault is reported with its exact `kind`, `index`, `address` (for P2WSH kinds), `script_hash`, balance, UTXOs, and one-time spend status (`funded`, `funded_multi_utxo`, `burned`, `burned_with_dust`, or `unused`).

For `tags-80` and `pins-80`, `pqsb-recover` also rebuilds the witnessScript through `lygos-qsb`'s Lean-certified script builder (`lygos_qsb::proven`) and verifies byte-for-byte equality with the derived script and P2WSH `scriptPubKey`, failing closed on any discrepancy.

---

## Standard vs Enhanced Broadcast

Both Standard and Enhanced vaults are fully self-custodial — your BIP-39 seed alone derives the locking script and produces a consensus-valid Bitcoin spend transaction with zero Lygos server involvement. However, their Bitcoin mempool relay characteristics differ:

- **Standard (`tags-80`, `pins-80`, `mpins-80-dev`)**: Standard SegWit v0 P2WSH outputs and witnesses that satisfy Bitcoin Core's standardness policy. Signed spends relay across the public P2P network and can be broadcast through any Bitcoin Core node (`sendrawtransaction`) or Esplora API (`mempool.space`, your own Esplora server, etc.).
- **Enhanced (`legacy-124`)**: Locks funds in a ~10 KB bare legacy Bitcoin Script for a higher (~124-bit) classical forgery bound. Although every valid `legacy-124` spend is 100% valid under Bitcoin consensus rules, **Bitcoin Core's default mempool policy rejects bare scripts of this size as nonstandard**, so public P2P nodes will not relay it. To confirm a `legacy-124` spend, submit the signed raw transaction directly to a participating miner — either automatically with `--slipstream-url` and `--slipstream-api-key-env` (MARA Slipstream), or manually by generating the raw transaction hex with `spend --dry-run` and submitting it through a miner's direct submission portal.
- **Legacy txid malleability note**: Once a `legacy-124` spend is broadcast, anyone can re-encode script numbers in its `scriptSig` without invalidating consensus, producing a different txid that spends the exact same funding outpoint. Always track `legacy-124` spends by the vault's funding outpoint (`txid:vout`), never by spend txid alone.

---

## CLI Commands & Backends

### Subcommands

| Command | Purpose |
| --- | --- |
| `scan` | Automatically discover vaults across all four kinds (`tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124`) from your seed and check burn status |
| `spend` | Grind (defaults to `--mode fresh` across all kinds; pass `--mode two-level` for ~2× faster SegWit spends), verify (consensus + policy gate), record in local burn ledger, and broadcast (or `--dry-run` export) a vault spend |
| `broadcast` | Broadcast an already-signed raw transaction (`--kind <kind> --raw-tx <HEX_OR_FILE>`, seedless) or rebroadcast a previously signed vault spend stored in `~/.pqsb-recover/state.json` (`--kind`, `--index`, `--script-hash`) without ever re-grinding a second witness |
| `export-watch` | Export a public-only watch bundle (`WatchBundle` JSON, zero secrets) on an air-gapped machine |
| `scan-watch` | Scan a watch-only bundle on an online machine with no seed present |
| `derive` | Derive and display public details (`address`, `scriptPubKey`, `script_hash`, Lean verification status) for a specific `(network, kind, index)` |
| `verify-tx` | Independently verify a raw PQSB spend transaction against its funding transaction and seed-derived lock script using the pure-Rust consensus/policy gate (**offline-only** in air-gapped recovery — requires your mnemonic) |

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

To recover funds without ever putting your BIP-39 mnemonic on an internet-connected machine, split the workflow between an **offline** machine (holding your seed) and an **online** machine (talking to Bitcoin):

### Step 1 (Offline): Export a public-only watch bundle

```bash
# On the air-gapped machine — prompts for your mnemonic (hidden)
pqsb-recover export-watch \
  --network mainnet \
  --out watch-bundle.json
```

`watch-bundle.json` contains **only public data** (`kind`, `index`, `address`, `script_pubkey_hex`, `script_hash`) — zero seeds, private keys, or scalars. Copy it to the online machine.

### Step 2 (Online): Scan for funded vaults

```bash
# On the online machine — no seed required
pqsb-recover scan-watch \
  --watch-file watch-bundle.json
```

Note the `kind` and `index` of any `funded` vault (and confirm `spent_txo_count == 0`).

### Step 3 (Online): Export the funding UTXO payload

```bash
# On the online machine — no seed required when passing --watch-file
pqsb-recover spend \
  --network mainnet \
  --watch-file watch-bundle.json \
  --kind tags-80 \
  --index 0 \
  --save-offline-utxo utxo.json
```

`utxo.json` contains only public chain data (`network`, `kind`, `index`, `funding_tx_hex`, `funding_vout`, `spent_txo_count`, and whether prior spend history was verified). Copy `utxo.json` to the air-gapped machine.

### Step 4 (Offline): Sign and locally verify the spend

```bash
# On the air-gapped machine — prompts for your mnemonic (hidden); pass --fee-rate or --fee-sats
pqsb-recover spend \
  --network mainnet \
  --kind tags-80 \
  --index 0 \
  --offline-utxo utxo.json \
  --to bc1q<destination-address> \
  --fee-rate 5 \
  --dry-run
```

Offline `spend` verifies:
1. `spent_txo_count == 0` and verified history from `utxo.json` (if `utxo.json` was exported via Bitcoin Core `--rpc-url` / `scantxoutset`, offline `spend` fails closed unless you explicitly pass `--allow-unknown-history` after confirming the vault was never spent), plus no existing burn record for `(network, kind, index, script_hash)` in the offline machine's `~/.pqsb-recover/state.json`.
2. The funding transaction's computed txid and output `scriptPubKey` match the lock derived from your seed.
3. The assembled spend passes the full pure-Rust consensus and policy gate before anything is emitted.
4. The vault is durably recorded as burned in local `~/.pqsb-recover/state.json`.

Optionally double-check the signed transaction **on the offline machine** with `pqsb-recover verify-tx`:

```bash
# On the air-gapped machine ONLY — prompts for your mnemonic (hidden)
pqsb-recover verify-tx \
  --network mainnet \
  --kind tags-80 \
  --index 0 \
  --funding-tx funding.hex \
  --vout 0 \
  --spend-tx spend.hex
```

> [!CAUTION]
> **`pqsb-recover verify-tx` derives the vault lock from your BIP-39 mnemonic and MUST only be run on the offline machine.** Never run `verify-tx` on an internet-connected machine during air-gapped recovery.

Copy only the signed raw transaction hex (for example, `spend.hex`) back to the online machine.

### Step 5 (Online): Broadcast the signed transaction

Broadcast the signed raw transaction hex on the online machine using `pqsb-recover broadcast --kind <kind> --raw-tx <hex-or-file>` — which takes **zero seed phrase** and supports Esplora / Bitcoin Core RPC for Standard vaults and MARA Slipstream for Legacy vaults — or any external broadcast tool:

- **Standard (`tags-80`, `pins-80`, `mpins-80-dev`)**:
  ```bash
  # Seedless broadcast via default Esplora (or pass --esplora / --rpc-url)
  pqsb-recover broadcast --network mainnet --kind tags-80 --raw-tx spend.hex
  ```
  Or broadcast manually via `bitcoin-cli sendrawtransaction <hex>`, Esplora (`POST /tx`), or `mempool.space/tx/push`.
- **Enhanced (`legacy-124`)**:
  ```bash
  # Seedless direct-to-miner submission via MARA Slipstream
  export SLIPSTREAM_API_KEY="your-api-key"
  pqsb-recover broadcast \
    --network mainnet \
    --kind legacy-124 \
    --raw-tx spend.hex \
    --slipstream-url https://slipstream.mara.com \
    --slipstream-api-key-env SLIPSTREAM_API_KEY
  ```
  Or submit the raw transaction hex manually through a participating miner's direct submission portal (such as MARA Slipstream).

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

## Verifying Derivation Independently

You do not have to trust `pqsb-recover`'s Rust code on faith. The vault derivation specification is completely open, frozen, and pinned by independent Python reference vectors:

- **Normative specification**: [`docs/derivation-v1.md`](docs/derivation-v1.md) — defines SLIP-21 (`"Lygos PQSB"`), vault labels, keyed HMAC-SHA256 streams, scalar window drawing, and the BIP-66 signature-encoding predicate.
- **PQSB v1 vectors & independent Python implementation**:
  - [`crates/lygos-qsb/tests/vectors/pqsb-v1/vectors.json`](crates/lygos-qsb/tests/vectors/pqsb-v1/vectors.json) — 8 derivation cases across all 4 networks, `legacy-124`, `pins-80`, and test layouts, plus 4 byte-exact test-length spends and 6 spec edge-case suites.
  - [`crates/lygos-qsb/tests/vectors/pqsb-v1/gen/gen_vectors.py`](crates/lygos-qsb/tests/vectors/pqsb-v1/gen/gen_vectors.py) — standalone pure-Python implementation of `derivation-v1.md` sharing zero code with Rust.
- **Tags-80 (`tags113`) vectors**: [`crates/lygos-qsb/tests/vectors/tags113/vectors.json`](crates/lygos-qsb/tests/vectors/tags113/vectors.json) — derivation vectors, Lean kernel cross-checks, and script fixtures.
- **Mainnet fixtures**: [`crates/lygos-qsb/tests/vectors/espresso-mainnet/`](crates/lygos-qsb/tests/vectors/espresso-mainnet/) — mined Bitcoin mainnet PQSB funding and spend transactions.

Run the full verification suite locally:

```bash
# Verify Rust derivation & spend outputs against frozen independent vectors
cargo test -p lygos-qsb --test vectors
cargo test -p lygos-qsb --test tags

# Run all workspace tests (includes differential script checks against libbitcoinconsensus)
cargo test --workspace

# Run fast end-to-end pqsb-recover integration tests at test lengths
cargo test -p pqsb-recover --features test-lengths
```

To regenerate `pqsb-v1/vectors.json` from scratch against Espresso Systems' reference implementation (at revision `944bc93`), run in isolated Python mode and compare byte-for-byte:

```bash
python3 -I -B crates/lygos-qsb/tests/vectors/pqsb-v1/gen/gen_vectors.py \
  /path/to/pqsb/pqai-btc-everything/implementation-app \
  | diff -u crates/lygos-qsb/tests/vectors/pqsb-v1/vectors.json -
```

Any difference in the `derivation` or `spends` sections indicates a bug — version 1 derivation rules never change for funded vaults.

---

## Security

See [`SECURITY.md`](SECURITY.md) for the complete security model, seed handling guarantees, local consensus gate details, spend mode tradeoffs (`fresh` vs `two-level`), and vulnerability reporting instructions.

---

## License

Dual-licensed under either:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option.

Portions of `crates/lygos-qsb` are ported from Espresso Systems' Practical Quantum Safe Bitcoin reference implementation (MIT License).

---

## Acknowledgments

`pqsb-recover` and `lygos-qsb` build on public post-quantum Bitcoin research and engineering by:

- **Espresso Systems** — Practical Quantum Safe Bitcoin (PQSB) protocol, Lean formalization, and reference implementation (`legacy-124`, `pins-80`, `tags-80`).
- **StarkWare** — Quantum-Safe Bitcoin (QSB) research and hash-based Bitcoin Script constructions.
- **Fireblocks** — Post-Quantum Bitcoin (PQB) research and vault architecture ideas.
- **Robin Linus** — Binohash and Bitcoin Script cryptographic techniques that informed modern quantum-safe script designs.
