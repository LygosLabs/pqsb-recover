`vectors.json` is the output of `gen/gen_tags.py` run against Espresso's lock with tags over groups,
EspressoSystems/PQSB PR #36 at 7f04250 (`pqai-btc-everything/implementation-app/qsb2/p2wsh_tags.py` and
`pqsb-lean/scripts/tag113_vectors.py`), extracted from the clone and run with no network:

    git -C <clone> archive 7f04250 pqai-btc-everything/implementation-app pqsb-lean/scripts | tar -x -C <dir>
    unshare -rn python3 -I -B gen/gen_tags.py <dir> > vectors.json

It takes about three minutes. `unshare` is Linux-only: drop `unshare -rn` on macOS, or where unprivileged user
namespaces are disabled. The script loads
`../pqsb-v1/gen/gen_vectors.py`, so the RIPEMD-160 fallback described in `../pqsb-v1/README.md` applies here too.

What it holds, and what `tests/tags.rs` checks against it:

- `scripts`: `script_of` of 113 fixed commitments and a fixed key at level 80, at test lengths, and the selection alone
  (`gates=False`). The crate's script must be these bytes.
- `derivation`: two `tags-80` vaults (mainnet 0, testnet4 3) and two at test lengths, derived by
  `../pqsb-v1/gen/gen_vectors.py`'s spec v1 under the label words `tags` / `80` (or `test`), their scripts from
  Espresso's `TagLock`.
- `spends`: a spend of each test-length vault, searched in reference.rs's order with `TagLock.try_tx`, its witness
  from `TagLock.witness`: the transaction byte for byte.
- `lean`: the 21 draws `pqsb-lean/PQSB/MultiPins113.lean` checks in its kernel (section CrossCheck): tags, witness
  numbers, the only tag triple the check accepts, the arrangements and their pairs.
- `draws`: 400 more draws (`random.Random(2026)`): `solve_tags`, the exact `arrangements`, and `run` with the first
  three entries outside the openings as tags.

The seeds are public test seeds. A funded `tags-80` vault depends on `derivation` and `scripts` never moving.
