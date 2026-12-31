# Security Model & Policy

`pqsb-recover` is a standalone, self-custodial recovery tool for Lygos PQSB Quantum Vaults. This document describes its threat model, secret-handling invariants, fail-closed safety gates, spend-mode tradeoffs, and vulnerability disclosure process.

---

## 1. Seed Hygiene & Memory Handling

- **No CLI-argument secrets.** BIP-39 mnemonics and optional BIP-39 passphrases are **never** accepted via command-line flags or positional arguments, preventing exposure through `/proc/<pid>/cmdline`, `ps`, shell history, or terminal audit logs.
- **Supported seed inputs:**
  - Interactive hidden TTY prompt (default, via `rpassword`; the guided `recover` wizard permits up to 3 attempts on input mistakes).
  - `--seed-stdin` (line 1: mnemonic; optional line 2: BIP-39 passphrase).
  - `--seed-file <PATH>` (line 1: mnemonic; optional line 2: BIP-39 passphrase). On Unix, `pqsb-recover` checks file permissions and warns if group or other bits are set (`mode & 0o077 != 0`); always restrict seed files with `chmod 0600` and shred/delete them after recovery.
- **BIP-32 master fingerprint verification.** Whenever a seed is loaded (`recover`, `scan`, `spend`, `export-watch --out`, `derive`), `pqsb-recover` derives and displays the standard non-secret 4-byte (8 lowercase hex character) BIP-32 master key fingerprint matching Coldcard, Sparrow, SeedSigner, Ledger, and Bitcoin Core. Users can verify immediately that they entered the intended mnemonic and BIP-39 passphrase before scanning or signing.
- **Zero-leak BIP-39 validation errors.** Mnemonic parsing validates word count (12/15/18/21/24), English BIP-39 wordlist membership, and checksum while reporting only word counts or 1-based word positions (for example, `word #3 is not in the English BIP-39 wordlist`) — mistyped or secret input words are **never** echoed back to `stderr`, logs, or terminal scrollback.
- **Zeroization in user space.** Every secret buffer — mnemonic strings, normalized passphrases, 64-byte BIP-39 seeds, 32-byte SLIP-21 root keys, per-vault keys (`VaultKey`), derived scalar vectors, legacy list secrets, co-signature private keys, and 32-byte search seeds (`SearchSeed`) — is wrapped in `zeroize::Zeroizing` or derives `ZeroizeOnDrop` so memory is overwritten when dropped. `Debug` implementations redact all secret fields (`<redacted>`).
- **GPU buffer wiping & isolation (Apple Metal & Vulkan 1.1).** `pqsb-recover` can combine CPU workers with GPU compute dispatches (`lygos_qsb::gpu::Combined`; disableable via `--no-gpu`):
  - **macOS Apple Metal (`LQSBMetal.m`):** Allocates shared buffers only for the duration of a scan, wipes every job, table, counter, and candidate buffer with `memset_s` once its command buffers complete, and drains in-flight work (`lqsb_metal_drain`) on exit.
  - **Linux & Windows Vulkan 1.1 (`Vulkan.cpp`, enabled in release binaries and `--features vulkan` source builds):** Loads `libvulkan.so.1` / `vulkan-1.dll` dynamically at runtime (zero link-time dependency; automatic CPU fallback when absent), prefers hardware discrete GPUs over integrated GPUs while skipping software renderers, allocates host-coherent buffers only for the duration of a scan, wipes mapped memory on completion via `SecureZeroMemory` (Windows) or a volatile zero loop + `std::atomic_signal_fence` (Linux), and hands off any timed-out dispatch to a detached waiter instead of freeing memory a hung driver could still access.
  - **Strict `unsafe` isolation:** Default Linux and Windows builds (without `--features vulkan`) compile with zero `unsafe` code; when Metal (macOS) or Vulkan (Linux/Windows with `--features vulkan`) is enabled, all `unsafe` FFI code is strictly isolated inside backend-specific submodules in `crates/pqsb-recover/src/gpu.rs`.
- **Host OS boundary.** Process-level zeroization cannot defend against OS swap files, hibernation images, core dumps, malicious root processes, or hardware keyloggers. For high-value mainnet recoveries, run `pqsb-recover` on an air-gapped machine (see [Air-Gapped Recovery](README.md#air-gapped-recovery) and [`docs/airgap-tails.md`](docs/airgap-tails.md)) with swap disabled or on a live RAM-only OS such as Tails 6.x using the static `x86_64-unknown-linux-musl` release binary (zero shared-library dependencies, zero `unsafe` code). Treat `verify-tx` as a seed-handling command (it derives the vault lock from your BIP-39 mnemonic and must **only** run on the offline machine); use seedless `broadcast --file signed.json` or `broadcast --kind <kind> --raw-tx <hex-or-file>` on the online machine.
- **Release binary provenance & supply-chain verification.** Official GitHub Releases publish `SHA256SUMS.txt` alongside Sigstore-backed SLSA **GitHub Artifact Build Provenance Attestations** (`actions/attest-build-provenance`) covering every release archive and `SHA256SUMS.txt`. Verify downloaded binaries before staging them onto an air-gapped machine with `sha256sum -c --ignore-missing SHA256SUMS.txt` and `gh attestation verify <archive> --repo LygosLabs/pqsb-recover`.

---

## 2. Local State Ledger (`~/.pqsb-recover/state.json`)

`pqsb-recover` persists one-time vault burn records and resumable `Ctrl-C` search checkpoints in `~/.pqsb-recover/state.json` (overridable via `--state-file <PATH>`, or disabled with `--no-state`).

- **Restrictive permissions, exclusive locking & atomic persistence.** On Unix, the parent directory is created with mode `0700` and the state file is written to a newly created temporary file with mode `0600`, flushed with `fsync`, and atomically renamed into place. Ledger writes are coordinated via `<state_path>.lock` with reload-merge, and active vault spends hold an exclusive non-blocking per-vault lockfile (`VaultLockGuard`) keyed by **`(network, kind, index, script_hash)`** across both transaction review/confirmation and execution so multiple seeds/passphrases (which derive distinct `script_hash` values at the same index) or concurrent `spend` processes cannot clobber burn records or race past burn detection. Dropping a prepared spend (for example, cancelling at the `[y/N]` review prompt) explicitly unlocks and releases `VaultLockGuard` immediately without writing any burn record or checkpoint. When opening an existing ledger (or running `status` / `doctor`), `pqsb-recover` checks Unix file permissions and warns if group or other bits are set (`mode & 0o077 != 0`).
- **What `state.json` stores (and does not store):**
  - Never stores BIP-39 mnemonics, BIP-39 passphrases, SLIP-21 root keys, vault keys, or vault secret scalars.
  - Stores burned vault metadata keyed by `(network, kind, index, script_hash)` (network, kind, index, script hash, funding outpoint, spend txid, spend mode, raw signed transaction hex, broadcast flag). If a network broadcast fails after signing, you can safely rebroadcast the stored transaction via `pqsb-recover broadcast --kind <kind> --index <index> --script-hash <script_hash>` without ever re-grinding a second witness.
  - While a search is paused (`Ctrl-C`), stores the active 32-byte `search_seed_hex` and checkpoint bytes so the search can resume deterministically. Treat `state.json` as sensitive: exposing a search seed lets an observer reconstruct which search rounds failed, even though it does not reveal vault secrets.
- **Strict redaction in `status` / `status --json`.** `pqsb-recover status` (alias `ledger`) inspects burned vaults, unbroadcast spends, paused checkpoints, and ledger permissions without requiring a seed phrase. Both human output and `--json` output **strictly omit `search_seed_hex`, `checkpoint_hex`, and `raw_tx_hex`** (reporting only non-secret summary fields such as `has_raw_tx`, `spend_txid`, `tries`, and copy-paste rebroadcast commands) so secret search entropy and raw signed transactions are never inadvertently leaked into terminal scrollback or logs.
- **Stateless Live-USB burn ledger persistence (Tails & RAM-only environments).** On Tails or other stateless Live USBs, `~/.pqsb-recover/state.json` lives in RAM and is wiped on every reboot. Always pass `--state-file /path/to/offline-usb/pqsb-state.json` pointing to a dedicated, encrypted offline-only USB that is never connected to an internet-connected computer; the offline guided wizard (`recover --offline-utxo`) warns prominently whenever `--state-file` is omitted or `--no-state` is active.
- **Never delete or roll back `state.json`.** Deleting or restoring an older copy of `state.json` removes local protection against accidentally re-spending a burned vault.

---

## 3. Local Consensus & Policy Gate Before Release

No signed spend transaction leaves `pqsb-recover` — whether for broadcast or `--dry-run` output — until it passes `lygos-qsb`'s local verification gate (`lygos_qsb::gate`). When GPU acceleration (Apple Metal on macOS or Vulkan 1.1 on Linux/Windows) is active, the GPU kernel is strictly untrusted for correctness: both Metal and Vulkan run `lygos-qsb`'s TV7 ABI probe and 8-job `lqsb_gpu_check` GPU-vs-CPU parity verification before registration, every candidate index returned by any GPU is independently re-verified try-by-try in Rust (`Job::try_index` and lock predicate checks) before transaction assembly, and the assembled transaction must still pass every gate check below:

1. **Funding transaction commitment (`Funding::from_tx`).** The funding outpoint's value and `scriptPubKey` are read directly from the full raw funding transaction (whose computed `txid` is verified against the outpoint), never trusted from unauthenticated balance fields.
2. **Transaction shape & money checks.** Verifies single input matching the funding outpoint, fixed final sequence (`0xffffffff`), transaction version (`1` for legacy, `2` for SegWit), locktime constraints, non-dust standard payment destinations, checked output sum `<= funding_amount`, standard weight (`<= 400,000` WU), sigop cost (`<= 16,000`), and the single trailing zero-value `OP_RETURN` nonce output.
3. **PQSB protocol rules.** Enforces canonical script encodings for `legacy-124` and disclosure / arrangement-cutoff checks for `tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`, `tags-87`, `tags-80`, `pins-80`, and `mpins-80-dev`.
4. **Pure-Rust Bitcoin Script interpreter.** Executes the full locking script and witness/`scriptSig` under Bitcoin consensus and applicable standardness flags. The interpreter is differentially tested against Bitcoin Core's `libbitcoinconsensus` (26.0) in the test suite.
5. **Lean-certified script check (`lygos_qsb::proven`).** For all six Lean-certified SegWit kinds (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`, `tags-87`, `tags-80`, and `pins-80`), `pqsb-recover` independently rebuilds the witnessScript from the Lean-verified script structure, verifies zero-RIPEMD (`assert_zero_ripemd`) on `tags-*-h256`, and compares it byte-for-byte against the derived witnessScript and P2WSH `scriptPubKey`, failing closed on any mismatch.

Nothing rejected by the gate ever prints, saves, or broadcasts witness openings.

---

## 4. Fail-Closed Burn Detection & Chain Backends

PQSB vault scripts are strictly one-time: releasing a spend discloses openings from the commitment pool, so signing a second, distinct spend from the same vault script weakens forgery resistance.

- **Pre-grinding Transaction Review Card & default-no `[y/N]` confirmation.** On interactive TTYs, both the guided `recover` wizard and `spend` compute exact funding, outputs, change, fee (using pure-integer BTC/sat formatting, never floats), vsize bound, effective sat/vB, spend mode, broadcast target, and warnings into a framed **Transaction Review Card** and require an explicit **default-no `[y/N]` confirmation** before CPU grinding starts (pressing Enter or declining cancels cleanly and releases `VaultLockGuard` with zero burn recorded). Interactive confirmation applies to both live spends and offline / `--dry-run` spends (since signing still computes a valid witness and records the vault spend locally). `broadcast` similarly displays a pre-broadcast review (including decoded payment output addresses and amounts) with default-no `[y/N]` confirmation on interactive TTYs. Non-interactive automation can opt out explicitly with `--yes` / `-y` (and `spend` skips the TTY prompt under `--json` or `--seed-stdin`; `broadcast` under `--yes` or `--json`). Destination and change addresses are also checked against the vault's own scriptPubKey to block accidental self-spends back to a one-time vault.
- **Offline self-diagnostics (`doctor --offline`).** `pqsb-recover doctor --offline` runs with **zero network calls** (safe on air-gapped signing machines), independently verifying the exact Lean byte-certificates for all six certified SegWit kinds (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`, `tags-87`, `tags-80`, and `pins-80`), probing GPU acceleration (macOS Apple Metal TV7 probe + `lqsb_gpu_check` parity gate, Linux/Windows Vulkan TV7 + `lqsb_gpu_check` parity gate, or `--no-gpu` / CPU-only status with graceful fallback), checking local ledger `0600` permissions (`mode & 0o077 == 0`) and pending unbroadcast spends, and reporting CPU SHA-256 hardware acceleration. Online `pqsb-recover doctor` additionally verifies backend reachability, network genesis hash match, and live fee rates, failing with a non-zero exit code if any check fails.
- **Network cross-check.** Every online backend verifies that its chain matches `--network` before scanning or spending (`NetworkMismatch` fails closed).
- **Local ledger check.** Before grinding or assembling a spend, `prepare_spend` acquires the exclusive per-vault `VaultLockGuard` on `~/.pqsb-recover/state.json`, reloads on-disk ledger state, and refuses to proceed if `(network, kind, index, script_hash)` is already recorded as spent. Keying by `script_hash` in addition to `(network, kind, index)` prevents burn records from different seeds or BIP-39 passphrases from colliding or overwriting one another, and holding `VaultLockGuard` across review and execution closes concurrent spend TOCTOU races.
- **Fail-closed Esplora history check.** On Esplora backends, `pqsb-recover` fetches full scripthash statistics and fails closed if the request fails or if `spent_txo_count > 0` (catching re-funded burned scripts as well as spent scripts).
- **Air-gap exchange integrity (`WatchBundle`, `OfflineUtxoBundle`, `SignedSpendFile`, atomic writes & BBQr QR).**
  - **Atomic file writes & SHA-256 verification:** Every air-gap exchange artifact (`export-watch --out`, `scan-watch --export-utxos`, `spend --save-offline-utxo`, `spend --out`, and `recover --offline-utxo --out`) is written via a unique sibling temporary file + `fsync` + atomic rename (never leaving truncated files on sudden USB removal or power loss) and prints its 64-character lowercase SHA-256 file digest for manual verification across the air gap.
  - **Watch-bundle integrity:** `scan-watch` validates `SHA-256(script_pubkey_hex) == script_hash` and checks P2WSH address derivation for every entry in a watch bundle before querying chain data; `scan-watch --export-utxos` additionally verifies every fetched funding transaction's txid, output value, and `scriptPubKey` via `Funding::from_tx` and skips burned or multi-UTXO vaults.
  - **Air-gapped offline UTXO check:** Offline signing (`recover --offline-utxo` and `spend --offline-utxo`) accepts both single `OfflineUtxoFile` and batch `OfflineUtxoBundle` files, refuses to sign if `spent_txo_count > 0`, if the payload was exported from an unknown-history backend (`history_known = false`, e.g., Bitcoin Core `scantxoutset`) without explicit override/confirmation, if the funding transaction does not pay the seed-derived vault `scriptPubKey`, or if the offline burn ledger already records `(network, kind, index, script_hash)` as spent.
  - **Fail-closed `SignedSpendFile` verification (`broadcast --file`):** Before constructing any interactive review or transmitting over the network, `SignedSpendFile::read_and_verify` enforces schema version `1`, valid network and lock kinds, network match against any explicit `--network` flag, exact SHA-256 equality (`raw_tx_sha256 == SHA-256(raw_tx_bytes)`), full Bitcoin consensus deserialization, and exact `txid` equality (`tx.compute_txid() == entry.txid`), failing closed on any corruption or tampering.
  - **Pure-Rust BBQr v1 (`B$2T`) QR transport:** `--qr` encodes raw consensus transaction bytes directly into RFC 4648 unpadded Base32 BBQr v1 (`B$2T`) frames and renders Unicode half-block terminal QR codes with zero external image libraries or binaries. Because BBQr carries only the final signed transaction bytes (and `derive --qr` carries only the public deposit address), no secret key material ever leaves the offline terminal; always confirm destination addresses, amounts, and fees on the receiving wallet (Sparrow Wallet / Nunchuk) before broadcasting.
- **Bitcoin Core RPC (`scantxoutset`) fail-closed unknown history.** Bitcoin Core's `scantxoutset` inspects only the current unspent UTXO set and cannot prove historical `spent_txo_count == 0` if someone re-deposited funds to an already-spent vault script. When using `--rpc-url`, `scan` emits an unknown-history warning (`history_known = false`), AND `spend` (including offline `--offline-utxo` exported from RPC) **fails closed** unless `--allow-unknown-history` is explicitly passed after the user confirms the vault was never spent. Never reuse a vault script, preserve `~/.pqsb-recover/state.json`, and verify prior history via an indexer whenever any doubt exists.
- **Automatic fee estimation safety ceiling.** Before grinding begins, automatic fee estimation enforces a hard safety ceiling of **`10,000 sat/vB`**, **`<= 0.05 BTC`**, and **`<= 10%` of vault value** to protect against faulty or malicious fee-estimation endpoints. Any estimated fee exceeding these bounds fails closed unless explicitly overridden with `--fee-rate`, `--fee-sats`, or `--allow-high-fee`.
- **Multi-UTXO caveat.** Each PQSB spend consumes one input. If multiple UTXOs sit on one vault script (`funded_multi_utxo`), spending one UTXO discloses openings and leaves remaining UTXOs unsafe to spend separately.

---

## 5. Spend Mode Tradeoffs (`fresh` vs `fresh-aligned` vs `two-level`)

`pqsb-recover spend` defaults to **`fresh` across all lock kinds** (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`, `tags-87`, `tags-80`, `pins-80`, `mpins-80-dev`, and `legacy-124`) so every default recovery stays strictly inside the original PQSB paper's fresh-nonce security proof. For SegWit vaults, you may explicitly opt into `--mode two-level` for faster grinding if you accept its additional proof-loss tradeoff (`legacy-124` permits `fresh` only):

| Mode | Scope | How Nonces Move | Security Proof Tradeoff |
| --- | --- | --- | --- |
| `fresh` **(default for all kinds)** | Standard & Enhanced | Fresh 256-bit `SHA-256(seed \|\| LE64(k))` in a 34-byte `OP_RETURN` every try; `nLockTime = 0`, `nSequence = 0xffffffff` | **Inside the PQSB paper's proof** (fresh uniform nonce per try, `SIGHASH_ALL`). Default and recommended for all production recoveries. |
| `fresh-aligned` | SegWit only (experimental) | Zero-padded `OP_RETURN` aligning the 32-byte AES nonce on a SHA-256 block boundary; `nLockTime = 0` | Remains inside the fresh-nonce proof model while skipping unchanged output prefix blocks during hashing. |
| `two-level` | SegWit only (opt-in `--mode two-level`) | Fixed 256-bit `OP_RETURN` salt per epoch (`2^20` for `tags-79-h256-turbo`, `2^24` for `tags-80-v2`, `2^28` for `tags-87` / `tags-87-h256` / `tags-80` / `pins-80` / `mpins-80-dev`) and moving `nLockTime = rank ^ mask` per try (`nSequence = 0xffffffff`, so locktime never binds consensus) | **Outside the original paper's fresh-nonce corollary.** Faster grinding for SegWit vaults using Lean-verified per-kind epoch bounds (`EpochWidth::for_kind`). Pass `--mode two-level` only if you explicitly accept this tradeoff. |

---

## 6. Standard vs Enhanced Threat Notes

### Standard SegWit (`tags-79-h256-turbo`, `tags-87-h256`, `tags-80-v2`, `tags-87`, `tags-80`, `pins-80`, retired `mpins-80-dev`)

- **Hidden lock script before spend.** Funds sit behind a 34-byte SegWit v0 P2WSH `scriptPubKey` (`OP_0 <SHA-256(witnessScript)>`). Neither the commitment pool nor the co-signature public key is revealed on-chain until spend time. `tags-79-h256-turbo` and `tags-87-h256` additionally eliminate `OP_HASH160`/`OP_RIPEMD160` entirely (using 32-byte `OP_HASH256` openings and `OP_SHA256` tags for ~124.8-bit multi-target Grover preimage resistance).
- **Relay & censorship surface.** Standard P2WSH spends satisfy Bitcoin Core's default mempool policy and propagate over the public P2P network, requiring no special miner relationship.
- **Forgery bound & mempool window.** Once a spend enters the mempool, its openings become visible; the ~80-bit security level bounds the work required to forge a conflicting transaction using the disclosed openings before confirmation. Use an adequate fee rate so the transaction confirms promptly rather than lingering unconfirmed.
- **Note on `mpins-80-dev`.** `mpins-80-dev` is an experimental, unaudited, retired vault kind supported solely for discovery and recovery. No new vaults are created with it.

### Enhanced (`legacy-124`)

- **Higher classical forgery bound (~124-bit).** Uses 4 scalar components (150 commitments) plus a 206-entry hash list in a ~10 KB bare legacy script.
- **Public locking script at funding.** Because the output is a bare legacy script rather than P2WSH, the lock commitments and co-signature public key are visible on-chain as soon as the funding transaction is published (commitments themselves do not reveal secret scalars).
- **Direct-to-miner submission requirement.** Bitcoin Core's default mempool policy rejects bare scripts of this size as nonstandard. Spending a `legacy-124` vault requires submitting the signed raw transaction directly to a participating miner (for example via MARA Slipstream or a manual miner submission endpoint). This is a Bitcoin relay policy constraint, not a Lygos server dependency — signing happens 100% locally from your seed.
- **Legacy `scriptSig` malleability.** Consensus allows non-minimal encodings in a legacy `scriptSig`, so an observer or miner who sees a broadcast `legacy-124` spend can produce a valid transaction with a different txid spending the same funding outpoint. Track `legacy-124` spends by funding outpoint (`txid:vout`), never by spend txid alone.

---

## 7. Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues or pull requests.**

To report a security issue privately, open a **GitHub Security Advisory** on this repository:

- <https://github.com/LygosLabs/pqsb-recover/security/advisories/new>

Include:

- A clear description of the vulnerability and affected files or commands.
- Reproduction steps or a minimal proof of concept (using test seeds or `regtest` / `test-lengths` — never include real mainnet mnemonics or private keys).
- Your assessment of the impact (e.g. seed leakage, burn-gate bypass, derivation divergence, consensus/policy gate bypass).

We will acknowledge receipt promptly, coordinate a fix and regression test, and credit reporters who wish to be acknowledged upon disclosure.
