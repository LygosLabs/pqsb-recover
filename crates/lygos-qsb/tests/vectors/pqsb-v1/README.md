`vectors.json` is the output of `gen/gen_vectors.py` run against Espresso's reference at 944bc93:

    python3 -I gen/gen_vectors.py /path/to/pqsb/pqai-btc-everything/implementation-app > vectors.json

Derivation spec v1 is implemented again in that script from the spec's text (the fixed r, DER, the
signature-encoding predicate, RIPEMD-160 and the streams included); the scripts, scriptSigs and witnesses come from
Espresso's own `qsb2` code. `tests/vectors.rs` holds the crate to every byte, `edges` included. The seeds are public
test seeds. A funded vault depends on the `derivation` and `spends` sections never moving: regenerating must
reproduce them byte for byte (the `edges` section was added after the first freeze, with those two unchanged).
