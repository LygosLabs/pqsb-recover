# Quantum Vault derivation, version 1

This is the normative spec for turning the wallet's seed into every secret of a Quantum Vault on PQSB. The
implementation is `crates/lygos-qsb/src/derive.rs`. The vectors in `crates/lygos-qsb/tests/vectors/pqsb-v1/vectors.json`
fix it. They come from a separate Python implementation of this text, `tests/vectors/pqsb-v1/gen/gen_vectors.py`, which
shares no code with the Rust. Restore depends on every rule here staying the same. A change of any kind is a new
derivation version with a new label, never an edit to version 1.

The same derivation for the `legacy-124` and `tags-80` profiles is written up as an unnumbered BIP working draft,
[bip-pqsb-derivation](https://github.com/LygosLabs/bips/blob/bip-pqsb-derivation/bip-pqsb-derivation.md), for wallets
that want to recover these vaults without this code. Its worked examples are cases in the vectors here. The BIP does
not cover `pins-80`, `mpins-80-dev` or the registry credential (section 9). Where the two texts seem to disagree, the
frozen vectors decide, and the disagreement is a bug in one of the texts.

Spec revision 2 (2026-12-06). Revision 1 had a seed fingerprint (section 6a) that the server used to group a seed's
vaults. Revision 2 retires it and adds the registry credential (section 9): each vault gets its own key pair from
the seed, and the server finds a vault by a hash of its key, never by the seed or the account. Sections 1 to 7 are
unchanged, so derivation version 1 gives the same scripts as before.

The key-generation rules (cells, low S, distinct and non-DER commitments) are Espresso's, from `Lock.generate` in
`qsb2/legacy_four.py` and `qsb2/p2wsh_pins.py` at upstream revision 944bc93. Espresso draws from the operating
system. Here every draw comes from a keyed stream, so the seed alone restores the vault.

## Notation

- `n` is the secp256k1 group order, `G` its generator. Integers are big-endian unless a field says otherwise: a
  32-byte block read "as an integer" is `int(block)`, its first byte most significant.
- `HMAC-SHA256(key, msg)` and `HMAC-SHA512(key, msg)` are RFC 2104. `SHA1` and `SHA256` are FIPS 180-4,
  `RIPEMD160` is the 1996 RIPEMD-160, and `HASH160(x) = RIPEMD160(SHA256(x))`.
- `BE32(j)` is j as 4 bytes big-endian. `||` is concatenation. Strings are ASCII without a terminator.
- `bounds(D)` for a length D in bytes: `b = D - 28`, `a = 2^(8b - 9)`, `L = 2^(8b - 1) - 1`.
- `r` is the fixed r of every opening: the x-coordinate of `((n + 1) / 2) * G`, below n, 21 bytes:
  `r = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63`.
- `INT(v)` for an integer `v >= 1` is v's big-endian bytes with no leading zero byte, then one `0x00` byte put in
  front when the first byte is `0x80` or more. `INT(r)` is the 21 bytes above (its first byte is `0x3b`).
- `DER(r, s) = 0x30 || len || 0x02 || len(INT(r)) || INT(r) || 0x02 || len(INT(s)) || INT(s)`, every length one
  byte, with `len = 4 + len(INT(r)) + len(INT(s))`.

### The signature-encoding predicate

`reads_as_signature(c)` decides whether a byte string `c` would pass as a signature's encoding. It is Bitcoin Core's
`IsValidSignatureEncoding` (BIP 66) applied to all of `c`, **the last byte taken as the hash type** and not checked.
It is not "c parses as DER": for the 20-byte commitments here it wants `c[1] = 17` (the length leaves out the type
byte), where a plain DER parser of 20 bytes would want 18. With `N = len(c)` and `c[i]` the byte at index i (from 0),
it is true exactly when every step below passes, taken in this order (an earlier step makes the indices of later
steps valid):

1. `9 <= N <= 73`.
2. `c[0] = 0x30` and `c[1] = N - 3`.
3. `lenR = c[3]`, and `5 + lenR < N`.
4. `lenS = c[5 + lenR]`, and `lenR + lenS + 7 = N`.
5. `c[2] = 0x02`, `lenR >= 1` and `c[4] < 0x80`.
6. Not (`lenR > 1` and `c[4] = 0x00` and `c[5] < 0x80`).
7. `c[4 + lenR] = 0x02`, `lenS >= 1` and `c[6 + lenR] < 0x80`.
8. Not (`lenS > 1` and `c[6 + lenR] = 0x00` and `c[7 + lenR] < 0x80`).

The vectors' `edges.predicate` cases cover each step.

## 1. The SLIP-21 key

From the BIP-39 seed (64 bytes), SLIP-21 with one label:

```
m     = HMAC-SHA512("Symmetric key seed", seed)
child = HMAC-SHA512(m[0..32], 0x00 || "Lygos PQSB")
slip21_key = child[32..64]
```

## 2. The vault label and the vault key

```
label     = "pqsb/" network "/" kind "/" level "/v1/vault/" index
vault_key = HMAC-SHA256(slip21_key, label)
```

- `network` is `mainnet`, `testnet4`, `signet` or `regtest`. Mainnet is never `bitcoin`.
- `kind` and `level` are the lock kind's words: `legacy` and `124` for legacy-124, `pins` and `80` for pins-80,
  `mpins-dev` and `80` for the experimental kind mpins-80-dev (section 6b), and `tags` and `80` for tags-80, Standard
  (section 6c). The test layouts use the level `test`.
- `index` is decimal without leading zeros, `0 <= index < 2^31`. Anything else is refused.

Examples: `pqsb/mainnet/legacy/124/v1/vault/0`, `pqsb/signet/pins/80/v1/vault/17`.

A kind's words and its sizes (the lengths D, the counts N and K, the pins) come together from the kind and nothing
else. The production entry points take a `LockKind`, never a layout: `derive::vault_label` and `derive::vault_key`,
`LegacyLock::derive`, `PinsLock::derive` and `VaultLock::derive(slip21_key, network, kind, index)`. So a vault is
always funded at its kind's own sizes, and (seed, network, kind, index) restores the same script. The constructors that
take a layout (`LegacyLock::new`, `PinsLock::new`, `*Public::new`, `derive::fixtures`) exist only in test builds (the
`test-lengths` feature), for the test lengths and the mainnet fixtures.

The vault key is the only secret the wallet hands to `lygos-qsb`. Everything below is a function of it.

## 3. Streams

A stream is named by a purpose string. Block j is:

```
block(j) = HMAC-SHA256(vault_key, "pqsb-v1/" || purpose || 0x00 || BE32(j))
```

A stream starts at j = 0, gives blocks in order and never reuses one. Its last block is `j = 2^32 - 1`. Asking for
another block after that fails the derivation of the vault: an error, the same on every implementation, never a
wrap to block 0 and never a crash. No real vault comes near it (every draw below is refused with probability under
1/2), but the rule is part of the spec.

Two operations draw from a stream.

- `below(m)` for `m >= 1`: let `bits` be the bit length of `m - 1`. If `bits` is 0 (m = 1), the result is 0 and no
  block is used. Otherwise take the next block, read it as an integer, shift right by `256 - bits` (keeping its top
  `bits` bits), and return it if it is below `m`. If not, take the next block and try again. A refused block is
  used up.
- `shuffle(count)`: start from `cells = [0, 1, ..., count - 1]`. For `i` from `count - 1` down to 1 inclusive, set
  `j = below(i + 1)` and swap `cells[i]` and `cells[j]` (Durstenfeld). `shuffle(0)` and `shuffle(1)` use no block.
  The result is `cells` in its final order.

## 4. A scalar vector

A vector of `count >= 1` scalars (zero is refused) is drawn for a layout with longest length `D_max` (the largest D
of the layout: 56 for legacy-124, 59 for pins-80), with `L` from `bounds(D_max)`, a purpose prefix, and an acceptance
rule.

```
lo     = L + 1
hi     = (n - 1) / 2 - L
width  = floor((hi - lo + 1) / count)
spread = width - (2L + 1)          # refused unless spread >= 2^200
order  = shuffle(count) on stream prefix "/cells"
draws  = stream prefix "/scalars"
for cell in order:
    repeat:
        s = lo + cell * width + draws.below(spread)
    until accept(s)
    append s
```

The vector holds the scalars in the order drawn: entry j (1-based) is the scalar drawn for cell `order[j - 1]`. The
vector is never sorted by cell or by value, and the scripts commit to its entries in this order. The secret cell
order keeps each scalar's window apart from every other's, and every scalar is at most `(n - 1) / 2`, so low S
holds. The checks at lock time (`predicate::check_windows`) confirm both.

One stream `/scalars` serves the whole vector: a draw the rule refuses uses its blocks up, and the next draw (for the
same cell) continues from the following block.

The opening of a scalar is its signature `Sigma = DER(r, s) || 0x01`, with the fixed `r` above. Its commitment is
`SHA1(Sigma)` for legacy and `HASH160(Sigma)` for pins.

## 5. Legacy (legacy-124)

The layout is four vectors of 30, 37, 40 and 43 scalars, a list of K = 206 entries, D = 56 bytes for all four, and
subsets of 4 for repetitions 1 to 3.

One set `seen` of 20-byte commitments is shared by everything in this section.

1. Vector i (i = 0, 1, 2, 3) uses prefix `legacy/v<i>`. Its acceptance rule computes `c = SHA1(Sigma)`. It refuses
   `s` when `reads_as_signature(c)` (Notation), or when `c` is already in `seen`. Otherwise it adds `c` to `seen`
   and accepts. The vectors are drawn in order 0, 1, 2, 3.
2. The list uses the stream `legacy/list`. Each block `x` (its 32 bytes as they are) is a candidate secret, with
   `c = HASH160(SHA256(x))`. It is refused when `reads_as_signature(c)` or `c` is in `seen`. Otherwise `c` joins
   `seen` and `x` becomes the next entry. This repeats until there are K entries. Entry e (1-based) is the e-th
   accepted block.
3. The co-signature key is `1 + below(n - 1)` on the stream `legacy/cosig`.

So the 150 scalar commitments and the 206 list commitments are all distinct, and none would pass as a signature's
encoding (which would let `OP_CHECKMULTISIG`'s FindAndDelete or a signature check mistake one for a signature).

## 6. Pins (pins-80)

The layout is one vector of N = 79 scalars, 9 positions with D = (56, 59, 59, 59, 59, 59, 59, 59, 59), and 4 pins.

1. The vector uses prefix `pins`. Its acceptance rule computes `c = HASH160(Sigma)`. It refuses `s` when `c` is
   already in `seen`, and otherwise adds it and accepts. Pins commitments are never checked for DER.
2. The ordinary key is `1 + below(n - 1)` on the stream `pins/cosig`.

## 6b. Multi-pins v1 (mpins-80-dev, experimental)

Not part of the frozen version 1 kinds: an experimental, unaudited lock, now Multi-pins v1, which makes no new vault.
The id and the label words keep `dev` from when it was dev only: they
are stored and derived from. Its
label words keep its vaults apart from every other kind's. The layout is one vector of N = 105 scalars, 8 positions
with D = (56, 59, 59, 59, 59, 59, 59, 59), and 3 pins. The vector and the ordinary key are drawn exactly as section 6
draws them (prefix `pins`, the HASH160 acceptance rule, `pins/cosig`), under its own label, with `D_max` 59.

## 6c. Tags (tags-80)

Not part of the frozen version 1 kinds either: Espresso's lock with tags over groups, the lock every new Standard
vault uses. It took the place of mpins-80-dev and then of pins-80 for new
vaults. The layout is one vector of N = 113 scalars, 8 positions with D = (56, 59, 59, 59, 59, 59, 59, 59), and 3 groups. The vector and the ordinary key
are drawn exactly as section 6 draws them (prefix `pins`, the HASH160 acceptance rule, `pins/cosig`), under its own
label (`pqsb/mainnet/tags/80/v1/vault/0`), with `D_max` 59. The tags are not derived: a spend finds them among the
pool's openings. `crates/lygos-qsb/tests/vectors/tags113` has its derivation cases, from Espresso's code.

## 6a. The seed fingerprint (retired)

Revision 1 defined `seed_fingerprint = hex(HMAC-SHA256(slip21_key, "pqsb/seed-fingerprint")[0..16])` and sent it to the
server, which kept a seed's indices under it. Revision 2 sends nothing that is the same for two vaults of one seed.
The value is no longer computed or sent anywhere. The wallet still checks the SLIP-21 key of the `abandon` × 11
`about` seed, `7b5373d9a7da1dc6326013588a8e0dff278cf923523e3f5b982a5c9b22b3df2c`.

## 7. What is derived and what is not

Derived: the scalars, the list secrets and the co-signature or ordinary key. With the layout, these give the lock
script, its funding scriptPubKey (bare for legacy, P2WSH for pins) and the script hash,
`SHA-256(scriptPubKey)` as lowercase hex.

Not derived: the search seed of a spend. Each spend job takes a fresh uniform 32-byte seed from the operating system.
The spend's nonce for try k is `SHA-256(seed || LE64(k))`, and the seed travels in the job and its checkpoint only.

## 8. Vectors

`tests/vectors/pqsb-v1/vectors.json` has eight derivation cases. They cover all four networks, both real kinds, both
test layouts, three seeds and the indices 0, 1, 3, 5, 7, 9 and 2^31 - 1. Each case records the SLIP-21 key, the
label, the vault key, every scalar and list secret, the key, the script, the scriptPubKey and the script hash. The
four test-length spends record the search order's result byte for byte, with the signed transaction.

The `edges` section pins the parts no ordinary vault reaches: the signature-encoding predicate at each of its steps
(including a string that passes with length byte 17 and the same string with 18, which does not), openings at the
ends of the scalar range and with a padded s, `below` with refused blocks, `shuffle` of 0 to 79 cells, the stream's
last block `j = 2^32 - 1` with nothing after it, and a commitment refused because it was already seen (one prefix
drawn twice under the pins rule). A commitment that reads as a signature never occurs in a real derivation (about one
draw in 2^46); the predicate cases and the shared refusal path stand for it.

The generator implements this text itself (the fixed r, DER, the predicate, RIPEMD-160 and the streams) and only
compares against Espresso's code. To regenerate, see the README beside the vectors. Regenerating must give the
`derivation` and `spends` sections byte for byte: different output there means the change is a bug.

## 9. The registry credential

The server keeps a registry of vaults: which scripts exist, their funding and their one release. A vault belongs to
the seed, not to a Lygos account, so the phone proves a vault is its own with keys only the seed gives. Each vault
has its own credential, and nothing in the registry links two vaults of one seed. The derivation primitives in this
repository are `lygos_qsb::derive::{registry_root, credential_key, credential_secret}`.

### 9.1 Keys

```
registry_root  = SLIP-21(seed, "Lygos PQSB registry v1")                  # section 1, another label
credential_key = HMAC-SHA256(registry_root, label)                        # label from section 2
a              = HMAC-SHA256(credential_key, "authorization")             # authorization secret
b              = HMAC-SHA256(credential_key, "access")                    # access secret
A              = x(a·G), B = x(b·G)                                       # 32-byte x-only keys (BIP-340)
locator        = SHA256("Lygos PQSB registry locator v1" || A)
```

- SLIP-21 here is section 1 with the label `Lygos PQSB registry v1`: `child = HMAC-SHA512(m[0..32], 0x00 ||
  "Lygos PQSB registry v1")`, `registry_root = child[32..64]`. It is a sibling of the vault key's SLIP-21 node, so
  nothing in the credential reveals anything about the scripts' secrets, and the reverse.
- `label` is the vault's exact label from section 2 (network, kind, level, `v1`, index), so the credential names one
  vault of one derivation version.
- `a` and `b` are BIP-340 secret keys as they are (the signer negates internally for an odd y). A value of 0 or at
  least n is refused, the same on every implementation (probability about 2^-128; no vector reaches it).
- The keys are BIP-340 Schnorr over secp256k1, chosen over Ed25519 because the wallet already links libsecp256k1
  through `bitcoin` on iOS, Android and wasm, so the credential adds no cryptography to the app. They are never used
  on-chain.
- The locator is self-certifying: a phone that knows A can prove it, and nobody else can make a key with that hash.

### 9.2 Messages

`TaggedHash(tag, data) = SHA256(SHA256(tag) || SHA256(tag) || data)` (BIP-340). `op` and `network` are ASCII, each
followed by one `0x00`; `locator`, `challenge` and `digest` are 32 bytes each.

```
proof         = BIP340-sign(key, TaggedHash("LygosPQSB/proof/v1",
                                            op || 0x00 || network || 0x00 || locator || challenge || digest))
authorization = BIP340-sign(a,   TaggedHash("LygosPQSB/authorization/v1",
                                            op || 0x00 || network || 0x00 || locator || digest))
```

- `op` is one of `reserve`, `lookup`, `funding.claim`, `funding.read`, `funding.settle`, `funding.cancelled`,
  `release.commit`, `release.read`, `release.settle`, `spend.report`, `relay`.
- `network` is `mainnet`, `testnet4`, `signet` or `regtest`, as in section 2.
- `challenge` is a fresh 32-byte value from the server, single use, good for 120 seconds.
- `digest = SHA256(canonical JSON of the request body)`: the body as the API serializes it (camelCase keys), with the
  top-level keys `proof` and `authorization` removed, every object's keys sorted by their bytes, and no whitespace. A
  read has the body `{}`. `attemptId` stays in, so an authorization names its attempt and a stored payload can't be
  replayed under another one. (An earlier draft left `attemptId` out; it changed, with the vectors, before any vault
  was made with it.)
- A proof's `key` is the access secret `b` when the proof names the access key, and the authorization secret `a`
  otherwise. A reservation's proof is always by `a`.
- An authorization has no challenge on purpose: it names one exact payload, so the phone can make it while it holds
  the seed, store it, and send the same request again later with a fresh proof by `b`.
- Signing uses no auxiliary randomness (BIP-340 with `aux_rand` of 32 zero bytes, which is what libsecp256k1 does for
  a NULL `aux_rand`), so the vectors are fixed. A verifier accepts any valid BIP-340 signature.

### 9.3 What the phone keeps

The access secret `b` and the public half (A, B, locator) may be stored in the wallet's file, so the app can look its
vaults up and retry a stored request without reading the seed (no Face ID prompt). A stolen `b` can read a vault's
records and resend requests the phone already made. It cannot reserve, claim a funding or commit a release, which all
need `a`. The authorization secret `a`, the registry root and the credential key are never stored and never leave the
phone. Nothing in this section is ever logged.

The phone keeps the public half and `b` for every index in use and 16 past the last one (the lookahead), per network
and kind. A lookup walk from index 0 ends after 8 indices in a row the server has never seen (the gap limit; an
abandoned vault is a tombstone and counts as seen), so the lookahead covers a full walk past the last vault without
the seed.

### 9.4 Vectors

The Lygos wallet's `registry-v1` vector suite has seven cases, generated by an independent Python implementation of
BIP-39, SLIP-21, secp256k1 and BIP-340 that shares no code with the Rust. They cover all four networks, both kinds,
the indices 0, 1, 7 and 2^31 - 1, two mnemonics and a passphrase. Each case records `registryRoot`, the label,
`credentialKey`, both secrets and keys, the locator, one proof (op `funding.read`, body `{}`, a fixed challenge,
signed by `b`) and one authorization (op `funding.claim` over a fixed body that carries an `attemptId`, which the
digest covers).

The first case, `abandon` × 11 `about` with no passphrase, regtest legacy-124 index 0:

```
registry_root  = 8048eb3e7fd11b53a6411fa8ade1d07c45284d464e2b6fa40aa3e00c82467ed4
label          = pqsb/regtest/legacy/124/v1/vault/0
credential_key = 5e828ee438f208a23d83c45a8d862d95409b5e990537e33ba7fe0f03afa06bd4
A              = 80b2634f0340c3e4d63970f2c5ce94c66794852dfa1020567d8b7135bafd37bc
B              = 7cc24d362dc5a41ced1c3d1b4651f25edb3dac0fe0626cfad46f53fa5059b3b0
locator        = fdf3d82f52536b2d22d7175ec4b9f1bd0392e8fd20f12c4262e9d25391868d1e
```

Regenerate the `registry-v1` suite with `python3 gen_vectors.py > vectors.json` from its directory. The output must be
byte for byte the same; a difference means the change is a bug, and a real change is a new label, never an edit to
this one.

## Operating note (not part of the spec)

This note is about operating a vault spend coordinator, not about derivation, and changing it changes nothing above.
Each vault's script is one-time: its spend publishes openings, so any coordinator or recovery tool must approve at most
one spend per vault, ever. That burn record must never be rolled back; if persisted state is ever lost or restored
from an older copy, no vault may be spent again without independently verifying on-chain and in the mempool that its
funding script has never been spent.
