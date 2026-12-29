`vectors.json` is the output of `gen/gen_vectors.py` run against Espresso's reference at 944bc93. Use a git checkout
at that revision, not an extract: the script records `git rev-parse --short HEAD` of the path as `espresso_revision`.

    git -C <clone> worktree add --detach <dir> 944bc93
    python3 -I -B gen/gen_vectors.py <dir>/pqai-btc-everything/implementation-app > vectors.json

On OpenSSL 3 without the legacy provider, hashlib has no RIPEMD-160, which Espresso's `qsb2` needs. The script then
uses its own RIPEMD-160 and says so on stderr. The output is the same either way, but the HASH160 cross-check against
Espresso only compares two implementations when the legacy provider is loaded (`OPENSSL_CONF`).

Derivation spec v1 is implemented again in that script from the spec's text (the fixed r, DER, the
signature-encoding predicate, RIPEMD-160 and the streams included); the scripts, scriptSigs and witnesses come from
Espresso's own `qsb2` code. `tests/vectors.rs` holds the crate to every byte, `edges` included. The seeds are public
test seeds. A funded vault depends on the `derivation` and `spends` sections never moving: regenerating must
reproduce them byte for byte (the `edges` section was added after the first freeze, with those two unchanged).
