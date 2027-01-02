# Air-Gapped Recovery on Tails & Live USBs

This runbook describes the complete, seed-isolated recovery procedure for Lygos PQSB Quantum Vaults using a stateless Linux Live USB (**Tails 6.x** or comparable offline Linux environment) and the static `x86_64-unknown-linux-musl` build of `pqsb-recover` (`v0.7.0`).

Your BIP-39 mnemonic and optional BIP-39 passphrase **never touch an internet-connected machine**. Only public descriptors, public chain UTXO payloads, and final signed transactions cross the air gap.

---

## Equipment Checklist

- **Air-gapped machine:** An `x86_64` laptop/desktop booted into Tails 6.x (or Debian 12 / Ubuntu 22.04+ / Alpine Live USB) with Wi-Fi, Bluetooth, and Ethernet physically disabled or disconnected.
- **Online machine:** Any internet-connected computer (never receives your seed phrase) to download/verify the binary, scan public watch descriptors, and broadcast signed transactions.
- **USB 1 — Transfer USB (`TRANSFER`):** Clean flash drive formatted FAT32/exFAT used to carry public files (`pqsb-recover`, `watch.json`, `utxos.json`, and optionally `signed.json`) between the online and offline machines.
- **USB 2 — Dedicated Offline Burn Ledger USB (`OFFLINE_STATE`):** Encrypted flash drive (LUKS-encrypted via GNOME Disks / Tails) that is **never connected to an online machine**, used solely to persist `pqsb-state.json` across Tails reboots.
- *(Optional)* **QR-capable Bitcoin wallet:** **Sparrow Wallet** or **Nunchuk** on your online machine or phone if you want to broadcast Standard SegWit spends via animated BBQr (`B$2T`) QR codes with **zero USB transfer back**.

---

## 1. Why Use the Static `musl` Binary on Tails / Live USBs

Standard Linux binaries (`x86_64-unknown-linux-gnu`) link dynamically against the build host's `glibc` (`libc.so.6`). Running a binary compiled on a newer Ubuntu runner inside Tails 6.x (Debian 12 Bookworm) or older Live USBs often fails immediately with `GLIBC_2.38 not found`.

The `pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz` release archive contains a **fully statically linked `musl` executable**:

- **Zero shared library dependencies:** Verified in CI and release builds (`statically linked` / `static-pie linked`), with no `libc.so.6`, `libgcc_s`, or `libvulkan` dynamic dependency.
- **Drop-in compatibility:** Runs identically on **Tails 6.x**, **Debian 12**, **Ubuntu 22.04+**, **Alpine Linux**, and minimal recovery initramfs environments.
- **Zero-unsafe CPU signing with hardware SHA-NI:** Automatically detects and uses `x86-64 SHA-NI` instructions at runtime while compiling with zero GPU/C++ surface area.

---

## 2. Pre-Flight on the Online Machine (Verify Before Transfer)

Perform all downloads and cryptographic checks on the **online machine** before copying the binary to your Transfer USB.

### 2.1 Download release archive and checksums

Download `pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/LygosLabs/pqsb-recover/releases/tag/v0.7.0):

```bash
VERSION=v0.7.0
BASE="https://github.com/LygosLabs/pqsb-recover/releases/download/${VERSION}"

curl -fsSLO "${BASE}/pqsb-recover-${VERSION}-x86_64-unknown-linux-musl.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
```

### 2.2 Verify SHA-256 checksum

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

Confirm the output reads:

```text
pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz: OK
```

### 2.3 Verify cryptographic GitHub Build Provenance Attestation

Every official `pqsb-recover` release publishes Sigstore-backed SLSA build provenance attestations bound to the `LygosLabs/pqsb-recover` release workflow. Verify the archive with the GitHub CLI (`gh`):

```bash
gh attestation verify pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
  --repo LygosLabs/pqsb-recover
```

Confirm `Verification succeeded!` and check that the reported repository (`LygosLabs/pqsb-recover`) and release workflow match. You can optionally verify `SHA256SUMS.txt` with the same command.

### 2.4 Extract and stage onto the Transfer USB

```bash
tar -xzf pqsb-recover-v0.7.0-x86_64-unknown-linux-musl.tar.gz
sha256sum pqsb-recover-v0.7.0-x86_64-unknown-linux-musl/pqsb-recover
```

Record the binary's SHA-256 digest (you will re-check it on Tails), copy `pqsb-recover` onto the clean **Transfer USB (`TRANSFER`)**, keep a copy on the online machine for Pass 2 and Broadcast, and safely eject `TRANSFER`.

---

## 3. Critical PQSB Rule for Stateless Live USBs (Burn Ledger Persistence)

> [!CAUTION]
> **Tails runs entirely in RAM and wipes `~/.pqsb-recover/state.json` on every reboot or shutdown.**
>
> Every PQSB Quantum Vault is **strictly one-time**. Signing a second, distinct spend from the same vault leaks additional cryptographic openings from its commitment pool and weakens forgery resistance. If you sign on a stateless Live USB without persisting the burn ledger, rebooting erases your local record of burned vaults — removing local protection against accidental double-spends (especially when recovering across multiple sessions, before a spend confirms, or when scanning via Bitcoin Core `scantxoutset`).
>
> **Store your burn ledger on a dedicated, offline-only encrypted USB (`OFFLINE_STATE`) that is NEVER plugged into an online computer**, and pass `--state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json` on every offline command (`doctor`, `recover`, `spend`, `status`).

- Create an encrypted ext4 partition (LUKS) on `OFFLINE_STATE` from Tails (*Applications → Utilities → Disks*), labeled `OFFLINE_STATE`.
- `pqsb-recover` writes `pqsb-state.json` atomically (`0600` file permissions, fsync + rename) and never stores your BIP-39 mnemonic, passphrase, or vault secret keys in it — only burn records and resumable `Ctrl-C` checkpoints.
- Never delete, overwrite, or roll back `pqsb-state.json`, and never connect `OFFLINE_STATE` to any networked machine.

---

## 4. The 3-Pass Air-Gapped Recovery Flow

| Pass | Machine | Inputs | Outputs | Secrets Present? |
| --- | --- | --- | --- | --- |
| **Pass 1** | Offline (Tails) | BIP-39 mnemonic (+ passphrase), `OFFLINE_STATE` | `watch.json` (public descriptors only) | Yes (RAM only) |
| **Pass 2** | Online (Seedless) | `watch.json`, Esplora or Bitcoin Core RPC | `utxos.json` (funding txs, history flags, fee snapshot) | **No** |
| **Pass 3** | Offline (Tails) | `utxos.json`, BIP-39 mnemonic, `OFFLINE_STATE` | `signed.json` and/or animated BBQr `B$2T` QR | Yes (RAM only) |
| **Broadcast** | Online (Seedless) | `signed.json` or BBQr `B$2T` QR scan | Broadcast to Bitcoin network / MARA Slipstream | **No** |

---

### Pass 1 — Offline (Air-Gapped Machine): Diagnostics & Export Watch Descriptors

1. **Confirm air-gap isolation.** Boot Tails without enabling networking (leave Wi-Fi/Bluetooth off, Ethernet unplugged).
2. **Stage the binary into RAM.** Tails mounts removable FAT/exFAT drives with `noexec`, so copy `pqsb-recover` from `TRANSFER` into a RAM directory and re-verify its SHA-256 against the digest recorded in Section 2.4:

   ```bash
   mkdir -p ~/pqsb && cd ~/pqsb
   cp /media/amnesia/TRANSFER/pqsb-recover ./pqsb-recover
   chmod +x ./pqsb-recover
   sha256sum ./pqsb-recover
   ```

3. **Unlock and mount `OFFLINE_STATE`** (your dedicated offline-only encrypted USB at `/media/amnesia/OFFLINE_STATE`).
4. **Run offline self-diagnostics** (zero network calls):

   ```bash
   ./pqsb-recover doctor --offline \
     --state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json
   ```

   Verify that:
   - Lean byte-certificates pass for all five certified SegWit kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, and `pins-80`).
   - CPU SHA-256 acceleration (`x86-64 SHA-NI` or portable fallback) is reported.
   - Ledger permissions check passes (`0600` on existing `pqsb-state.json`, or clean path if first run).

5. **Export public-only watch descriptors** (zero secrets written to disk):

   ```bash
   ./pqsb-recover --network mainnet export-watch \
     --count 20 \
     --out /media/amnesia/TRANSFER/watch.json
   ```

   - Enter your BIP-39 mnemonic and optional BIP-39 passphrase at the hidden prompt.
   - **Check the printed 8-hex-character BIP-32 master fingerprint** against your wallet backup (Coldcard, Sparrow, SeedSigner, Ledger, or Bitcoin Core) to catch seed or passphrase typos immediately.
   - Increase `--count` (for example `--count 50`) if you created more than 20 vaults of a given kind.
   - `watch.json` contains **only public data** (`kind`, `index`, `address`, `script_pubkey_hex`, `script_hash`) across all eight vault kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`, `tags-80`, `pins-80`, `mpins-80-dev`, `legacy-124-h256`, `legacy-124`).

6. Flush writes and unmount `TRANSFER` (`sync`, then safely eject `TRANSFER` in Files/Disks). **Leave `OFFLINE_STATE` offline.** Move `TRANSFER` to the online machine.

---

### Pass 2 — Online (Seedless Machine): One-Pass Scan, UTXO & Fee Snapshot Export

On the **online machine** (never enter a seed phrase here), scan `watch.json` and export all discovered funding transactions, spend-history flags, and live fee-rate tiers (`1b` / `3b` / `6b`) in a single command:

```bash
# Default public Esplora (mempool.space for mainnet)
./pqsb-recover --network mainnet scan-watch \
  --watch-file watch.json \
  --export-utxos utxos.json
```

**Using your own node (recommended for privacy):**

```bash
# Self-hosted Esplora instance (full scripthash history: history_known=true)
./pqsb-recover --network mainnet \
  --esplora https://your-esplora.example/api \
  scan-watch --watch-file watch.json --export-utxos utxos.json

# Self-hosted Bitcoin Core JSON-RPC (cookie auth)
./pqsb-recover --network mainnet \
  --rpc-url http://127.0.0.1:8332 \
  --rpc-cookie ~/.bitcoin/.cookie \
  scan-watch --watch-file watch.json --export-utxos utxos.json
```

> [!WARNING]
> **Bitcoin Core `scantxoutset` caveat (`history_known=false`):** Bitcoin Core's `scantxoutset` inspects only the current unspent UTXO set and cannot prove whether a vault script was previously spent and later re-funded. Exports created via `--rpc-url` are tagged `history_known=false`, and offline signing in Pass 3 **fails closed** unless you independently verify (or check via an Esplora indexer) that the vault was never spent: the interactive wizard (`recover --offline-utxo`) prompts for explicit default-no `[y/N]` confirmation, whereas scriptable `spend --offline-utxo` requires passing `--allow-unknown-history`.

Before leaving the online machine:

1. Review the scan output: verify each funded vault shows `spent_txo_count == 0` and note whether any vault is flagged `funded_multi_utxo` (never spend separate UTXOs from the same vault script).
2. **Record the SHA-256 checksum of `utxos.json`** printed by `scan-watch` (or run `sha256sum utxos.json`).
3. Copy `utxos.json` onto `TRANSFER`, safely eject `TRANSFER`, and move it back to the air-gapped machine.

---

### Pass 3 — Offline (Air-Gapped Machine): Verify, Sign & Optional BBQr QR

1. **Verify `utxos.json` integrity** on the air-gapped machine before signing:

   ```bash
   sha256sum /media/amnesia/TRANSFER/utxos.json
   ```

   Confirm the SHA-256 digest matches **character-for-character** what the online machine printed. Abort immediately on any mismatch.

2. **Sign via Option A (Guided Offline Wizard — recommended) or Option B (Scriptable `spend` + Optional BBQr QR):**

#### Option A: Guided Offline Recovery Wizard (`recover`)

Enters your seed **once**, confirms your BIP-32 master fingerprint, verifies every funding transaction (`txid`, `vout`, `scriptPubKey`, amount) and Lean byte-certificate directly against your seed, lets you choose from the snapshotted `1b` / `3b` / `6b` fee tiers (or a custom sat/vB rate), displays a framed **Transaction Review Card** with default-no `[y/N]` confirmation for each vault, grinds on CPU, passes the pure-Rust consensus & policy gate, atomically records the burn in `pqsb-state.json`, and writes `signed.json`:

```bash
./pqsb-recover \
  --state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json \
  recover \
  --offline-utxo /media/amnesia/TRANSFER/utxos.json \
  --out /media/amnesia/TRANSFER/signed.json
```

#### Option B: Scriptable Single-Vault Spend (`spend`) & Zero-USB BBQr QR (`--qr`)

For single-vault scripted signing:

```bash
./pqsb-recover \
  --state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json \
  spend \
  --offline-utxo /media/amnesia/TRANSFER/utxos.json \
  --kind tags-80 \
  --index 0 \
  --to bc1q<destination-address> \
  --fee-rate 10 \
  --out /media/amnesia/TRANSFER/signed.json
```

To transfer a signed **Standard SegWit** spend back to the online machine **with zero USB plug-in**, add `--qr` to render an animated **BBQr (`B$2T`)** QR code directly in the terminal (scannable by **Sparrow Wallet** and **Nunchuk**):

```bash
./pqsb-recover \
  --state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json \
  spend \
  --offline-utxo /media/amnesia/TRANSFER/utxos.json \
  --kind tags-80 \
  --index 0 \
  --to bc1q<destination-address> \
  --fee-rate 10 \
  --out /media/amnesia/TRANSFER/signed.json \
  --qr
```

- `spend` defaults to `--mode fresh` (inside the PQSB paper's fresh-nonce proof). For SegWit vaults, you may explicitly pass `--mode two-level` for ~2× faster grinding if you accept its tradeoff documented in [`SECURITY.md`](../SECURITY.md#5-spend-mode-tradeoffs-fresh-vs-fresh-aligned-vs-two-level).
- Pressing `Ctrl-C` during a long grind saves a resumable checkpoint to `/media/amnesia/OFFLINE_STATE/pqsb-state.json`; re-run the exact same command to resume.
- For Enhanced `legacy-124` vaults, always save `--out signed.json` for Option A broadcast (nonstandard bare legacy spends require direct-to-miner submission rather than P2P wallet broadcast).

3. **Record the SHA-256 checksum of `signed.json`** (printed on exit, or run `sha256sum /media/amnesia/TRANSFER/signed.json`) and run `sync` so both `OFFLINE_STATE/pqsb-state.json` and `TRANSFER/signed.json` are flushed to disk.

4. *(Optional)* **Independent offline verification (`verify-tx`):**

   If you want a second pass through the pure-Rust consensus/policy interpreter on raw hex extracted from `utxos.json` and `signed.json`, run `verify-tx` **exclusively on the offline machine** (it derives the vault lock from your BIP-39 mnemonic — never run `verify-tx` online):

   ```bash
   ./pqsb-recover --network mainnet verify-tx \
     --kind tags-80 \
     --index 0 \
     --funding-tx funding.hex \
     --vout 0 \
     --spend-tx spend.hex
   ```

If using Option A (USB file), safely eject `TRANSFER` and move it to the online machine.

---

### Broadcast — Online (Seedless Machine)

#### Option A: Broadcast from `signed.json` (Transfer USB)

Verify that `sha256sum signed.json` on the online machine matches the checksum recorded on Tails, then run seedless `broadcast --file`:

```bash
# Standard SegWit vaults (tags-79-h256-turbo, tags-85-h256, tags-87-h256, tags-80, pins-80, mpins-80-dev) via default Esplora
./pqsb-recover broadcast --file signed.json

# Or via your own Esplora / Bitcoin Core node
./pqsb-recover --esplora https://your-esplora.example/api broadcast --file signed.json
./pqsb-recover --rpc-url http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie broadcast --file signed.json
```

For **Enhanced (`legacy-124-h256` / `legacy-124`)** vaults (nonstandard ~10 KB bare legacy script requiring direct-to-miner submission):

```bash
export SLIPSTREAM_API_KEY="your-api-key"
./pqsb-recover broadcast \
  --file signed.json \
  --slipstream-url https://slipstream.mara.com \
  --slipstream-api-key-env SLIPSTREAM_API_KEY
```

`broadcast --file signed.json` automatically verifies `raw_tx_sha256` and `txid` before transmitting, displays decoded payment outputs with `[y/N]` confirmation, and routes Standard SegWit transactions via Esplora/RPC or `legacy-124` via MARA Slipstream — with zero seed phrase required.

#### Option B: Zero-USB Broadcast via Animated BBQr (`B$2T`) QR

For Standard SegWit vaults displayed with `--qr` in Pass 3:

1. Open **Sparrow Wallet** (*File → Open Transaction → Scan QR*) or **Nunchuk** on your online computer or phone.
2. Scan the animated BBQr (`B$2T`) frames displayed on the Tails screen until assembly reaches 100%.
3. Visually confirm the destination address(es), output amount(s), and fee match the Transaction Review Card shown on Tails.
4. Click **Broadcast Transaction**.

---

## 5. Post-Recovery Hygiene

1. **Confirm on-chain settlement.** Verify the destination transaction confirms on Bitcoin. For `legacy-124` vaults, always track confirmation by the **funding outpoint (`txid:vout`)**, not spend `txid` alone (legacy `scriptSig` encodings are malleable before confirmation).
2. **Verify and preserve the offline burn ledger.** On Tails, inspect your persisted burn records without re-entering your seed:

   ```bash
   ./pqsb-recover --state-file /media/amnesia/OFFLINE_STATE/pqsb-state.json status
   ```

   Run `sync` and cleanly unmount `OFFLINE_STATE`. **Archive `OFFLINE_STATE` offline** for as long as any other PQSB vaults remain under that BIP-39 seed. Never connect `OFFLINE_STATE` to an online machine and never delete or roll back `pqsb-state.json`.
3. **Power off Tails cleanly.** Shutting down Tails wipes RAM automatically, leaving no mnemonic, passphrase, scalar, or `~/pqsb` residue on the machine.
4. **Never re-fund spent vaults.** Delete any saved vault deposit addresses for burned vaults from address books or exchange allowlists.
5. **Clean up `TRANSFER`.** Although `TRANSFER` only ever held public files (`pqsb-recover`, `watch.json`, `utxos.json`, `signed.json`) and zero secrets, erase or reformat it after recovery to avoid leaking public watch descriptors or transaction metadata.

---

## See Also

- [`README.md`](../README.md) — CLI reference, hardware acceleration, and quickstart
- [`SECURITY.md`](../SECURITY.md) — Threat model, burn-gate invariants, and spend-mode tradeoffs (`fresh` vs `two-level`)
- [`docs/derivation-v1.md`](derivation-v1.md) — Normative PQSB v1 derivation specification and independent Python verification vectors
