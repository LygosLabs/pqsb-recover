# Security Model & Policy

`pqsb-recover` is a standalone, self-custodial recovery tool for Lygos PQSB Quantum Vaults. This document describes its threat model, secret-handling invariants, fail-closed safety gates, spend-mode tradeoffs, and vulnerability disclosure process.

---

## 1. Seed Hygiene & Memory Handling

- **No CLI-argument secrets.** BIP-39 mnemonics and optional BIP-39 passphrases are **never** accepted via command-line flags or positional arguments, preventing exposure through `/proc/<pid>/cmdline`, `ps`, shell history, or terminal audit logs.
- **Supported seed inputs:**
  - Interactive hidden TTY prompt (default, via `rpassword`).
  - `--seed-stdin` (line 1: mnemonic; optional line 2: BIP-39 passphrase).
  - `--seed-file <PATH>` (line 1: mnemonic; optional line 2: BIP-39 passphrase). On Unix, `pqsb-recover` checks file permissions and warns if group or other bits are set (`mode & 0o077 != 0`); always restrict seed files with `chmod 0600` and shred/delete them after recovery.
- **Zeroization in user space.** Every secret buffer — mnemonic strings, normalized passphrases, 64-byte BIP-39 seeds, 32-byte SLIP-21 root keys, per-vault keys (`VaultKey`), derived scalar vectors, legacy list secrets, co-signature private keys, and 32-byte search seeds (`SearchSeed`) — is wrapped in `zeroize::Zeroizing` or derives `ZeroizeOnDrop` so memory is overwritten when dropped. `Debug` implementations redact all secret fields (`<redacted>`).
- **Host OS boundary.** Process-level zeroization cannot defend against OS swap files, hibernation images, core dumps, malicious root processes, or hardware keyloggers. For high-value mainnet recoveries, run `pqsb-recover` on an air-gapped machine (see [Air-Gapped Recovery](README.md#air-gapped-recovery)) with swap disabled or on a live RAM-only OS. Treat `verify-tx` as a seed-handling command (it derives the vault lock from your BIP-39 mnemonic and must **only** run on the offline machine); use seedless `broadcast --kind <kind> --raw-tx <hex-or-file>` on the online machine.

---

## 2. Local State Ledger (`~/.pqsb-recover/state.json`)

`pqsb-recover` persists one-time vault burn records and resumable `Ctrl-C` search checkpoints in `~/.pqsb-recover/state.json` (overridable via `--state-file <PATH>`, or disabled with `--no-state`).

- **Restrictive permissions, exclusive locking & atomic persistence.** On Unix, the parent directory is created with mode `0700` and the state file is written to a newly created temporary file with mode `0600`, flushed with `fsync`, and atomically renamed into place. Ledger access is coordinated via an exclusive lockfile, and burn records / checkpoints are keyed by **`(network, kind, index, script_hash)`** so multiple seeds/passphrases (which derive distinct `script_hash` values at the same index) or concurrent runs cannot clobber or corrupt burn records. When opening an existing ledger, `pqsb-recover` warns if its mode grants group or other permissions (`mode & 0o077 != 0`).
- **What `state.json` stores (and does not store):**
  - Never stores BIP-39 mnemonics, BIP-39 passphrases, SLIP-21 root keys, vault keys, or vault secret scalars.
  - Stores burned vault metadata keyed by `(network, kind, index, script_hash)` (network, kind, index, script hash, funding outpoint, spend txid, spend mode, raw signed transaction hex, broadcast flag). If a network broadcast fails after signing, you can safely rebroadcast the stored transaction via `pqsb-recover broadcast --kind <kind> --index <index> --script-hash <script_hash>` without ever re-grinding a second witness.
  - While a search is paused (`Ctrl-C`), stores the active 32-byte `search_seed_hex` and checkpoint bytes so the search can resume deterministically. Treat `state.json` as sensitive: exposing a search seed lets an observer reconstruct which search rounds failed, even though it does not reveal vault secrets.
- **Never delete or roll back `state.json`.** Deleting or restoring an older copy of `state.json` removes local protection against accidentally re-spending a burned vault.

---

## 3. Local Consensus & Policy Gate Before Release

No signed spend transaction leaves `pqsb-recover` — whether for broadcast or `--dry-run` output — until it passes `lygos-qsb`'s local verification gate (`lygos_qsb::gate`):

1. **Funding transaction commitment (`Funding::from_tx`).** The funding outpoint's value and `scriptPubKey` are read directly from the full raw funding transaction (whose computed `txid` is verified against the outpoint), never trusted from unauthenticated balance fields.
2. **Transaction shape & money checks.** Verifies single input matching the funding outpoint, fixed final sequence (`0xffffffff`), transaction version (`1` for legacy, `2` for SegWit), locktime constraints, non-dust standard payment destinations, checked output sum `<= funding_amount`, standard weight (`<= 400,000` WU), sigop cost (`<= 16,000`), and the single trailing zero-value `OP_RETURN` nonce output.
3. **PQSB protocol rules.** Enforces canonical script encodings for `legacy-124` and disclosure / arrangement-cutoff checks for `pins-80`, `mpins-80-dev`, and `tags-80`.
4. **Pure-Rust Bitcoin Script interpreter.** Executes the full locking script and witness/`scriptSig` under Bitcoin consensus and applicable standardness flags. The interpreter is differentially tested against Bitcoin Core's `libbitcoinconsensus` (26.0) in the test suite.
5. **Lean-certified script check (`lygos_qsb::proven`).** For `tags-80` and `pins-80`, `pqsb-recover` independently rebuilds the witnessScript from the Lean-verified script structure and compares it byte-for-byte against the derived witnessScript and P2WSH `scriptPubKey`, failing closed on any mismatch.

Nothing rejected by the gate ever prints, saves, or broadcasts witness openings.

---

## 4. Fail-Closed Burn Detection & Chain Backends

PQSB vault scripts are strictly one-time: releasing a spend discloses openings from the commitment pool, so signing a second, distinct spend from the same vault script weakens forgery resistance.

- **Network cross-check.** Every online backend verifies that its chain matches `--network` before scanning or spending (`NetworkMismatch` fails closed).
- **Local ledger check.** Before grinding or assembling a spend, `pqsb-recover` acquires the exclusive ledger lockfile on `~/.pqsb-recover/state.json` and refuses to sign if `(network, kind, index, script_hash)` is already recorded as spent. Keying by `script_hash` in addition to `(network, kind, index)` prevents burn records from different seeds or BIP-39 passphrases from colliding or overwriting one another.
- **Fail-closed Esplora history check.** On Esplora backends, `pqsb-recover` fetches full scripthash statistics and fails closed if the request fails or if `spent_txo_count > 0` (catching re-funded burned scripts as well as spent scripts).
- **Watch-bundle integrity.** `scan-watch` validates `SHA-256(script_pubkey_hex) == script_hash` and checks P2WSH address derivation for every entry in a watch bundle before querying chain data.
- **Air-gapped offline UTXO check.** Offline `spend --offline-utxo` refuses to sign if `spent_txo_count > 0` in the UTXO payload, if the payload was exported from an unknown-history backend (`history_known = false`, e.g., Bitcoin Core `scantxoutset`) without `--allow-unknown-history`, or if the offline burn ledger already records `(network, kind, index, script_hash)` as spent.
- **Bitcoin Core RPC (`scantxoutset`) fail-closed unknown history.** Bitcoin Core's `scantxoutset` inspects only the current unspent UTXO set and cannot prove historical `spent_txo_count == 0` if someone re-deposited funds to an already-spent vault script. When using `--rpc-url`, `scan` emits an unknown-history warning (`history_known = false`), AND `spend` (including offline `--offline-utxo` exported from RPC) **fails closed** unless `--allow-unknown-history` is explicitly passed after the user confirms the vault was never spent. Never reuse a vault script, preserve `~/.pqsb-recover/state.json`, and verify prior history via an indexer whenever any doubt exists.
- **Automatic fee estimation safety ceiling.** Before grinding begins, automatic fee estimation enforces a hard safety ceiling of **`10,000 sat/vB`**, **`<= 0.05 BTC`**, and **`<= 10%` of vault value** to protect against faulty or malicious fee-estimation endpoints. Any estimated fee exceeding these bounds fails closed unless explicitly overridden with `--fee-rate`, `--fee-sats`, or `--allow-high-fee`.
- **Multi-UTXO caveat.** Each PQSB spend consumes one input. If multiple UTXOs sit on one vault script (`funded_multi_utxo`), spending one UTXO discloses openings and leaves remaining UTXOs unsafe to spend separately.

---

## 5. Spend Mode Tradeoffs (`fresh` vs `fresh-aligned` vs `two-level`)

`pqsb-recover spend` defaults to **`fresh` across all lock kinds** (`tags-80`, `pins-80`, `mpins-80-dev`, and `legacy-124`) so every default recovery stays strictly inside the original PQSB paper's fresh-nonce security proof. For SegWit vaults (`tags-80`, `pins-80`, `mpins-80-dev`), you may explicitly opt into `--mode two-level` for ~2× faster grinding if you accept its additional proof-loss tradeoff (`legacy-124` permits `fresh` only):

| Mode | Scope | How Nonces Move | Security Proof Tradeoff |
| --- | --- | --- | --- |
| `fresh` **(default for all kinds)** | Standard & Enhanced | Fresh 256-bit `SHA-256(seed \|\| LE64(k))` in a 34-byte `OP_RETURN` every try; `nLockTime = 0`, `nSequence = 0xffffffff` | **Inside the PQSB paper's proof** (fresh uniform nonce per try, `SIGHASH_ALL`). Default and recommended for all production recoveries. |
| `fresh-aligned` | SegWit only (experimental) | Zero-padded `OP_RETURN` aligning the 32-byte AES nonce on a SHA-256 block boundary; `nLockTime = 0` | Remains inside the fresh-nonce proof model while skipping unchanged output prefix blocks during hashing. |
| `two-level` | SegWit only (opt-in `--mode two-level`) | Fixed 256-bit `OP_RETURN` salt per epoch (`2^28` tries for new searches; `2^32` legacy) and moving `nLockTime = rank ^ mask` per try (`nSequence = 0xffffffff`, so locktime never binds consensus) | **Outside the original paper's fresh-nonce corollary.** ~2× faster grinding for SegWit vaults, but relies on a separate two-level security argument with an additional proof loss. Pass `--mode two-level` only if you explicitly accept this tradeoff. |

---

## 6. Standard vs Enhanced Threat Notes

### Standard (`tags-80`, `pins-80`, retired `mpins-80-dev`)

- **Hidden lock script before spend.** Funds sit behind a 34-byte SegWit v0 P2WSH `scriptPubKey` (`OP_0 <SHA-256(witnessScript)>`). Neither the commitment pool nor the co-signature public key is revealed on-chain until spend time.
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
