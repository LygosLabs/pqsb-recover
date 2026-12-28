"""The tags-80 vectors for lygos-qsb: Espresso's lock with tags over groups (`qsb2/p2wsh_tags.py`, PR #36 at 7f04250),
layout `AllBlCllllf 422`, 113 commitments, cap 1.

- Derivation spec v1 from `../../pqsb-v1/gen/gen_vectors.py` (Lygos's own Python, sharing no code with the Rust), under
  the label words `tags` / `80` (and `tags` / `test` at test lengths).
- Scripts, tags, witness numbers, arrangement counts and witnesses from Espresso's own `p2wsh_tags.TagLock`,
  `script_of`, `solve_tags`, `run` and `arrangements`.
- The 21 draws of `pqsb-lean/scripts/tag113_vectors.py`, which `pqsb-lean/PQSB/MultiPins113.lean` checks in its kernel.
- Spends at test lengths (every T at 59 bytes) in the order reference.rs defines, as `../../pqsb-v1` does for pins.

Run it with no network, from anywhere, in isolated mode, on an extracted copy of the PR (never in the clone):

    git -C <clone> archive 7f04250 pqai-btc-everything/implementation-app pqsb-lean/scripts | tar -x -C <dir>
    unshare -rn python3 -I gen_tags.py <dir> > ../vectors.json

It writes nothing but stdout. The seeds are public test seeds; no vault ever holds funds under them.
"""
import hashlib
import importlib.util
import json
import os
import random
import sys

ROOT = sys.argv[1]
APP = os.path.join(ROOT, 'pqai-btc-everything', 'implementation-app')
HERE = os.path.dirname(os.path.abspath(__file__))

# gen_vectors reads the reference's path from argv[1] when it loads.
sys.argv = [sys.argv[0], APP]
spec = importlib.util.spec_from_file_location('gen_vectors', os.path.join(HERE, '..', '..', 'pqsb-v1', 'gen',
                                                                          'gen_vectors.py'))
gv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gv)
spec = importlib.util.spec_from_file_location('tag113_vectors', os.path.join(ROOT, 'pqsb-lean', 'scripts',
                                                                             'tag113_vectors.py'))
lean = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lean)

from qsb2 import p2wsh_tags as T, predicate as pr  # noqa: E402
from qsb2.script import hash160  # noqa: E402

SCHED, JOINS, N, CAP = 'AllBlCllllf', '422', 113, 1
assert T.LEVELS[80] == ((56,) + (59,) * 7, N, SCHED, JOINS, CAP)
LIMITS = {'80': T.LEVELS[80][0], 'test': (59,) * 8}

CASES = [
    (0, 'mainnet', '80', 0),
    (1, 'testnet4', '80', 3),
    (2, 'regtest', 'test', 0),
    (0, 'signet', 'test', 4),
]


def build(seed_i, network, level, index):
    seed = gv.SEEDS[seed_i]
    s21 = gv.slip21(seed, ['Lygos PQSB'])
    label = gv.vault_label(network, 'tags', level, index)
    vk = gv.hmac.new(s21, label.encode(), hashlib.sha256).digest()
    scalars, key = gv.pins_secrets(vk, LIMITS[level], N)
    lock = T.TagLock(scalars, key, LIMITS[level], SCHED, JOINS, CAP)
    spk = b'\x00\x20' + hashlib.sha256(lock.script).digest()
    case = dict(seed=seed.hex(), network=network, layout='tags-80' if level == '80' else 'tags-test', index=index,
                slip21_key=s21.hex(), label=label, vault_key=vk.hex(), scalars=['%064x' % s for s in scalars],
                key='%064x' % key, script=lock.script.hex(), script_pubkey=spk.hex(),
                script_hash=hashlib.sha256(spk).hexdigest())
    return case, lock


def search(lock):
    """reference.rs's order: nonce k = 0, 1, ..; the first k whose spend TagLock takes, every key finite."""
    k = 0
    while True:
        tx = gv.spend_tx('pins', k)
        sol = lock.try_tx(tx, gv.AMOUNT)
        if sol is not None:
            dig = lock.digests(tx, gv.AMOUNT)
            if all(pr.items(dig[i + 1], dig[i], lock.s[j], e) for i, (j, e) in enumerate(sol)):
                tx.inputs[0].witness = lock.witness(tx, gv.AMOUNT, sol)
                tags, w, left = lock.plan(tuple(j for j, _ in sol))
                return k, [[j, e] for j, e in sol], [tags[g] for g in sorted(tags)], w, left, tx
        k += 1


def fixed_scripts():
    """Scripts of fixed public parts: commitments HASH160 of a counter, a fixed key; at level 80, test lengths, and the
    selection alone (gates=False)."""
    coms = [hash160(b'lygos tags-80 commitment %d' % j) for j in range(N)]
    pub = b'\x02' + hashlib.sha256(b'lygos tags-80 key').digest()
    out = dict(coms=[c.hex() for c in coms], pubkey=pub.hex())
    for name, limits, gates in (('level_80', LIMITS['80'], True), ('test', LIMITS['test'], True),
                                ('selection', LIMITS['80'], False)):
        out[name] = T.script_of(coms, pub, limits, SCHED, JOINS, gates=gates).hex()
    return out


def draws(count, seed):
    """Random orders of 8 openings: what solve_tags finds (tags by group, witness numbers), and the exact
    arrangements those tags leave; and the model's run with the first three entries outside the openings."""
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        e = tuple(rng.sample(range(N), 8))
        got = T.solve_tags(N, SCHED, JOINS, e)
        probe = [x for x in range(N) if x not in e][:3]
        ran = T.run(N, SCHED, JOINS, e, dict(enumerate(probe)))
        d = dict(entries=list(e), probe=probe, probe_run=None if ran is None else [ran[0], ran[1]])
        if got:
            tags, w = got
            ts = [tags[0], tags[1], tags[2]]
            d.update(tags=ts, w=w, arrangements=T.arrangements(N, SCHED, JOINS, list(e), ts))
        else:
            d.update(tags=None, w=None, arrangements=0)
        out.append(d)
    return out


def lean_vectors():
    rng = random.Random(113)
    vecs = [lean.record(tuple(rng.sample(range(N), 8))) for _ in range(20)]
    rng = random.Random(7)
    while True:
        v = lean.record(tuple(rng.sample(range(N), 8)))
        if v['arrangements'] >= 3:
            vecs.append(v)
            return [dict(entries=v['entries'], tags=v['tags'], w=v['w'], arrangements=v['arrangements'],
                         all_tags=[list(t) for t in v['all_tags']], pairs=v['pairs'], probe=v.get('probe'))
                    for v in vecs]


def main():
    derivation, spends = [], []
    for seed_i, network, level, index in CASES:
        case, lock = build(seed_i, network, level, index)
        derivation.append(case)
        if level != 'test':
            continue
        k, sol, tags, w, left, tx = search(lock)
        spends.append(dict(case=len(derivation) - 1, funding_txid=gv.FUNDING_TXID, funding_vout=gv.FUNDING_VOUT,
                           amount=gv.AMOUNT, outputs=[[v, s.hex()] for v, s in gv.OUTPUTS],
                           job_seed=gv.JOB_SEED.hex(), k=k, sol=sol, tags=tags, w=w, arrangements=left,
                           tx=tx.serialize().hex(), txid=tx.txid()))
    json.dump(dict(espresso_revision='7f04250', schedule=SCHED, joins=JOINS, commitments=N, cap=CAP,
                   derivation=derivation, spends=spends, scripts=fixed_scripts(), lean=lean_vectors(),
                   draws=draws(400, 2026)), sys.stdout, indent=1)
    sys.stdout.write('\n')


if __name__ == '__main__':
    main()
