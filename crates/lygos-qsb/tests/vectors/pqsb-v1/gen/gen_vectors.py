"""The PQSB v1 vectors for lygos-qsb, from code that is not the crate's.

- Derivation spec v1 (docs/business-logic/quantum-vault-derivation.md) implemented again here in plain Python, from
  the spec's text, sharing no code with the Rust and none with Espresso: the fixed r, DER, the signature-encoding
  predicate, HASH160 (RIPEMD-160 written out below) and the streams are this file's. Espresso's versions are only
  compared against (asserts), never used to compute a vector.
- The locks, scriptSigs and witnesses from Espresso's own reference (qsb2/, pqai-btc-everything/implementation-app
  at 944bc93): legacy_four.Lock and p2wsh_pins.PinLock built from the derived secrets.
- Spends at test lengths (every T at 59 bytes): the spend shape of the plan (one input, sequence 0xffffffff,
  locktime 0, the outputs, then a zero-value OP_RETURN carrying the nonce SHA-256(seed || LE64(k))), searched in the
  order reference.rs defines, with Espresso's digests, lookups and signers.

Run from anywhere, in isolated mode, with the path in a git checkout of Espresso at 944bc93 (the revision is read
from it with git rev-parse):

    python3 -I gen_vectors.py /path/to/pqsb/pqai-btc-everything/implementation-app > ../vectors.json

It writes nothing but stdout. The seeds below are public test seeds; no vault ever holds funds under them.
"""
import hashlib
import hmac
import itertools
import json
import struct
import subprocess
import sys

ESPRESSO = sys.argv[1]
sys.path.insert(0, ESPRESSO)

from qsb2 import ecc, legacy as ls, legacy_four as lf, p2wsh_pins as pp, predicate as pr  # noqa: E402
from qsb2.script import hash160 as espresso_hash160, is_strict_der as espresso_is_strict_der  # noqa: E402
from qsb2.script import strip_separators  # noqa: E402
from qsb2.tx import Input, Tx  # noqa: E402

N = ecc.N
REVISION = subprocess.run(['git', '-C', ESPRESSO, 'rev-parse', '--short', 'HEAD'], capture_output=True,
                          text=True).stdout.strip()

# ---------------------------------------------------------------- derivation spec v1, from its text

# Notation: r = X(((n + 1) / 2) G), 21 bytes.
R = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63
assert R == pr.r, 'the spec\'s r is the predicate\'s'


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


_RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
       3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
       4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
       15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
       12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
       11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
       9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
       9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
       8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]
_KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000]


def _f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(msg):
    """RIPEMD-160 (Dobbertin, Bosselaers, Preneel), written out so the vectors need no OpenSSL legacy provider."""
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    m = msg + b'\x80' + b'\x00' * ((55 - len(msg)) % 64) + struct.pack('<Q', 8 * len(msg))
    for at in range(0, len(m), 64):
        x = struct.unpack('<16I', m[at:at + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (_rol((al + (_f(j, bl, cl, dl) & 0xffffffff) + x[_RL[j]] + _KL[j // 16]) & 0xffffffff, _SL[j]) + el)
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t & 0xffffffff
            t = (_rol((ar + (_f(79 - j, br, cr, dr) & 0xffffffff) + x[_RR[j]] + _KR[j // 16]) & 0xffffffff, _SR[j])
                 + er)
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t & 0xffffffff
        h = [(h[1] + cl + dr) & 0xffffffff, (h[2] + dl + er) & 0xffffffff, (h[3] + el + ar) & 0xffffffff,
             (h[4] + al + br) & 0xffffffff, (h[0] + bl + cr) & 0xffffffff]
    return struct.pack('<5I', *h)


assert ripemd160(b'').hex() == '9c1185a5c5e9fc54612808977ee8f548b2258d31'
assert ripemd160(b'abc').hex() == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'
assert ripemd160(b'a' * 1000).hex() == 'aa69deee9a8922e92f8105e007f76110f381e9cf'


class _Ripemd160:
    """A hashlib-style object over `ripemd160`, for Espresso's `hashlib.new('ripemd160', ...)` calls."""
    name, digest_size, block_size = 'ripemd160', 20, 64

    def __init__(self, data=b''):
        self._data = bytes(data)

    def update(self, data):
        self._data += bytes(data)

    def digest(self):
        return ripemd160(self._data)

    def hexdigest(self):
        return self.digest().hex()

    def copy(self):
        return _Ripemd160(self._data)


# OpenSSL 3 drops RIPEMD-160 unless its legacy provider is loaded, and Espresso's qsb2 (script.hash160 and the script
# model at both pins, the scanner at 7f04250) asks hashlib for it, so without a fallback those calls raise
# "unsupported hash type ripemd160".
# Only the missing algorithm is replaced, and only when hashlib cannot provide it. Espresso's HASH160 then runs this
# file's RIPEMD-160, so the hash160 assert below no longer compares two implementations: load the legacy provider
# (OPENSSL_CONF) to keep that cross-check.
try:
    hashlib.new('ripemd160')
except ValueError:
    _hashlib_new = hashlib.new

    def _new_with_ripemd160(name, data=b'', **kwargs):
        if name.lower() == 'ripemd160':
            return _Ripemd160(data)
        return _hashlib_new(name, data, **kwargs)

    hashlib.new = _new_with_ripemd160
    print('gen_vectors: hashlib has no RIPEMD-160 (OpenSSL 3 without the legacy provider); using the one in this file',
          file=sys.stderr)


def hash160(b):
    return ripemd160(hashlib.sha256(b).digest())


def der_int(v):
    """INT(v): v's minimal big-endian bytes, with 0x00 in front when the first byte is 0x80 or more."""
    assert v >= 1
    b = v.to_bytes((v.bit_length() + 7) // 8, 'big')
    return b'\x00' + b if b[0] >= 0x80 else b


def opening(s):
    """Sigma = DER(r, s) || 0x01."""
    a, b = der_int(R), der_int(s)
    body = b'\x02' + bytes([len(a)]) + a + b'\x02' + bytes([len(b)]) + b
    return b'\x30' + bytes([len(body)]) + body + b'\x01'


def reads_as_signature(c):
    """The spec's signature-encoding predicate, step by step: Bitcoin Core's IsValidSignatureEncoding on all of c, the
    last byte the hash type."""
    n = len(c)
    if not 9 <= n <= 73:
        return False
    if c[0] != 0x30 or c[1] != n - 3:
        return False
    len_r = c[3]
    if 5 + len_r >= n:
        return False
    len_s = c[5 + len_r]
    if len_r + len_s + 7 != n:
        return False
    if c[2] != 0x02 or len_r == 0 or c[4] >= 0x80:
        return False
    if len_r > 1 and c[4] == 0x00 and c[5] < 0x80:
        return False
    if c[4 + len_r] != 0x02 or len_s == 0 or c[6 + len_r] >= 0x80:
        return False
    if len_s > 1 and c[6 + len_r] == 0x00 and c[7 + len_r] < 0x80:
        return False
    return True


class StreamEnd(Exception):
    """A stream asked for block 2^32: the derivation fails."""


def slip21(seed, labels):
    node = hmac.new(b'Symmetric key seed', seed, hashlib.sha512).digest()
    for label in labels:
        node = hmac.new(node[:32], b'\x00' + label.encode(), hashlib.sha512).digest()
    return node[32:]


def vault_label(network, kind, level, index):
    assert 0 <= index < 1 << 31
    return f'pqsb/{network}/{kind}/{level}/v1/vault/{index}'


class Stream:
    def __init__(self, vault_key, purpose):
        self.key, self.purpose, self.j = vault_key, b'pqsb-v1/' + purpose.encode(), 0

    def block(self):
        if self.j > 0xffffffff:
            raise StreamEnd(self.purpose)
        out = hmac.new(self.key, self.purpose + b'\x00' + self.j.to_bytes(4, 'big'), hashlib.sha256).digest()
        self.j += 1
        return out

    def below(self, m):
        bits = (m - 1).bit_length()
        if bits == 0:
            return 0
        while True:
            x = int.from_bytes(self.block(), 'big') >> (256 - bits)
            if x < m:
                return x

    def shuffle(self, n):
        cells = list(range(n))
        for i in range(n - 1, 0, -1):
            j = self.below(i + 1)
            cells[i], cells[j] = cells[j], cells[i]
        return cells


def vector(vk, prefix, L, count, accept):
    lo, hi = L + 1, (N - 1) // 2 - L
    width = (hi - lo + 1) // count
    spread = width - 2 * L - 1
    assert spread >= 1 << 200
    order = Stream(vk, prefix + '/cells').shuffle(count)
    draws = Stream(vk, prefix + '/scalars')
    out = []
    for c in order:
        while True:
            s = lo + c * width + draws.below(spread)
            if accept(s):
                out.append(s)
                break
    return out


def cosig(vk, family):
    return 1 + Stream(vk, family + '/cosig').below(N - 1)


def legacy_secrets(vk, D, K, Ns):
    L = pr.bounds(max(D))[1]
    seen = set()

    def accept_scalar(s):
        c = hashlib.sha1(opening(s)).digest()
        if reads_as_signature(c) or c in seen:
            return False
        seen.add(c)
        return True
    vectors = [vector(vk, f'legacy/v{i}', L, n, accept_scalar) for i, n in enumerate(Ns)]
    st, xs = Stream(vk, 'legacy/list'), []
    while len(xs) < K:
        x = st.block()
        c = hash160(hashlib.sha256(x).digest())
        if not reads_as_signature(c) and c not in seen:
            seen.add(c)
            xs.append(x)
    return vectors, xs, cosig(vk, 'legacy')


def pins_secrets(vk, D, n):
    L = pr.bounds(max(D))[1]
    seen = set()

    def accept(s):
        c = hash160(opening(s))
        if c in seen:
            return False
        seen.add(c)
        return True
    return vector(vk, 'pins', L, n, accept), cosig(vk, 'pins')


# ---------------------------------------------------------------- layouts

LEGACY_T, LEGACY_K, LEGACY_N = (4, 4, 4), 206, (30, 37, 40, 43)
LAYOUTS = {
    'legacy-124': ('legacy', '124', dict(D=(56, 56, 56, 56))),
    'pins-80': ('pins', '80', dict(D=tuple(pp.LEVELS[80][0]), n=79, k=4)),
    'legacy-test': ('legacy', 'test', dict(D=(59, 59, 59, 59))),
    'pins-test': ('pins', 'test', dict(D=(59,) * 9, n=79, k=4)),
}
assert lf.LEVELS[124] == ((56, 56, 56, 56), LEGACY_T, LEGACY_K, LEGACY_N)
assert pp.LEVELS[80] == ((56, 59, 59, 59, 59, 59, 59, 59, 59), 79, 4)

SEEDS = [
    bytes(range(64)),
    hashlib.sha512(b'lygos-qsb test seed 1').digest(),
    hashlib.sha512(b'lygos-qsb test seed 2').digest()[:32],
]
CASES = [
    (0, 'mainnet', 'legacy-124', 0),
    (0, 'testnet4', 'pins-80', 1),
    (1, 'signet', 'pins-80', 7),
    (2, 'regtest', 'legacy-124', (1 << 31) - 1),
    (1, 'mainnet', 'legacy-test', 3),
    (2, 'testnet4', 'pins-test', 0),
    (0, 'regtest', 'pins-test', 5),
    (1, 'signet', 'legacy-test', 9),
]


def build(seed_i, network, layout_id, index):
    family, level, p = LAYOUTS[layout_id]
    seed = SEEDS[seed_i]
    s21 = slip21(seed, ['Lygos PQSB'])
    label = vault_label(network, family, level, index)
    vk = hmac.new(s21, label.encode(), hashlib.sha256).digest()
    if family == 'legacy':
        vectors, xs, key = legacy_secrets(vk, p['D'], LEGACY_K, LEGACY_N)
        lock = lf.Lock(p['D'], LEGACY_T, vectors, xs, key)
        spk = lock.script
        secrets_ = dict(scalars=[['%064x' % s for s in v] for v in vectors], list=[x.hex() for x in xs],
                        key='%064x' % key)
    else:
        scalars, key = pins_secrets(vk, p['D'], p['n'])
        lock = pp.PinLock(scalars, key, p['D'], p['k'])
        spk = b'\x00\x20' + hashlib.sha256(lock.script).digest()
        secrets_ = dict(scalars=[['%064x' % s for s in scalars]], list=[], key='%064x' % key)
    case = dict(seed=seed.hex(), network=network, layout=layout_id, index=index, slip21_key=s21.hex(), label=label,
                vault_key=vk.hex(), **secrets_, script=lock.script.hex(), script_pubkey=spk.hex(),
                script_hash=hashlib.sha256(spk).hexdigest())
    return case, lock, family


# ---------------------------------------------------------------- spends at test lengths

FUNDING_TXID = 'f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff'
FUNDING_VOUT = 2
AMOUNT = 100_000
OUTPUTS = [(90_000, bytes.fromhex('0014') + bytes(range(20)))]
JOB_SEED = hashlib.sha256(b'lygos-qsb job seed').digest()


def nonce(k):
    return hashlib.sha256(JOB_SEED + struct.pack('<Q', k)).digest()


def spend_tx(family, k):
    tx = Tx(1 if family == 'legacy' else 2, 0)
    tx.inputs.append(Input(FUNDING_TXID, FUNDING_VOUT, 0xffffffff))
    tx.outputs = list(OUTPUTS) + [(0, b'\x6a\x20' + nonce(k))]
    return tx


def passes(z0, z1, s, D, e):
    return pr.sign_of(z0, z1, s, D) == e and pr.items(z0, z1, s, e) is not None


def legacy_search(lock):
    for k in itertools.count():
        tx = spend_tx('legacy', k)
        z1 = tx.legacy_digest(0, strip_separators(lock.script))
        z0 = tx.legacy_digest(0, strip_separators(lock.script[lock.seps[0][1]:]))
        a, L = pr.bounds(lock.D[0])
        keys, meta = lock.table(0)
        hit = ls._lookup(keys, meta, 2 * (z0 - z1) % N, a, L)
        if not hit or not passes(z0, z1, lock.s[0][hit[0]], lock.D[0], hit[1]):
            continue
        picks, subs, taken = [hit[0]], [], set()
        for i in (1, 2, 3):
            free = [e for e in range(lock.K, 0, -1) if e not in taken]
            a, L = pr.bounds(lock.D[i])
            keys, meta = lock.table(i)
            z0 = tx.legacy_digest(0, strip_separators(lock.script[lock.seps[i][1]:]))
            found = None
            for comb in itertools.combinations(range(len(free)), lock.t[i - 1]):
                sub = [free[c] for c in comb]
                code = strip_separators(ls._delete(lock.script[lock.seps[i][0]:], [lock.J[e - 1] for e in sub]))
                z1 = tx.legacy_digest(0, code)
                hit = ls._lookup(keys, meta, 2 * (z0 - z1) % N, a, L)
                if hit and passes(z0, z1, lock.s[i][hit[0]], lock.D[i], hit[1]):
                    found = (sorted(sub), hit[0])
                    break
            if found is None:
                break
            subs.append(found[0])
            picks.append(found[1])
            taken |= set(found[0])
        if len(subs) == 3:
            sol = dict(pick=picks, subs=subs)
            tx.inputs[0].script_sig = lock.script_sig(tx, sol)
            return k, sol, tx


def pins_search(lock):
    for k in itertools.count():
        tx = spend_tx('pins', k)
        sol = lock.try_tx(tx, AMOUNT)
        if sol is None:
            continue
        dig = lock.digests(tx, AMOUNT)
        if not all(pr.items(dig[i + 1], dig[i], lock.s[j], e) for i, (j, e) in enumerate(sol)):
            continue
        tx.inputs[0].witness = lock.witness(tx, AMOUNT, sol)
        return k, [[j, e] for j, e in sol], tx


# ---------------------------------------------------------------- edge cases of the spec's parts

EDGE_KEY = hashlib.sha256(b'lygos-qsb edge key').digest()


def predicate_cases():
    """20-byte strings around every condition of the signature-encoding predicate."""
    def sig(len_r, r0, len_s, s0, c1=17, head=0x30, tr=0x02, ts=0x02, last=0x01, r1=0x11, s1=0x22):
        r = bytes([r0, r1] + [0x33] * (len_r - 2))[:len_r] if len_r else b''
        s_ = bytes([s0, s1] + [0x44] * (len_s - 2))[:len_s] if len_s else b''
        c = bytes([head, c1, tr, len_r]) + r + bytes([ts, len_s]) + s_ + bytes([last])
        return c
    cases = [
        ('a signature: r 6 bytes, s 7, the type', sig(6, 0x12, 7, 0x34)),
        ('the type byte is not checked', sig(6, 0x12, 7, 0x34, last=0xff)),
        ('length byte 18, as plain DER of 20 bytes would have it', sig(6, 0x12, 7, 0x34, c1=18)),
        ('not a sequence', sig(6, 0x12, 7, 0x34, head=0x31)),
        ('r not an integer', sig(6, 0x12, 7, 0x34, tr=0x03)),
        ('s not an integer', sig(6, 0x12, 7, 0x34, ts=0x03)),
        ('r negative', sig(6, 0x92, 7, 0x34)),
        ('s negative', sig(6, 0x12, 7, 0xb4)),
        ('r padded', sig(6, 0x00, 7, 0x34, r1=0x7f)),
        ('r padded where it must be', sig(6, 0x00, 7, 0x34, r1=0x80)),
        ('s padded', sig(6, 0x12, 7, 0x00, s1=0x7f)),
        ('s padded where it must be', sig(6, 0x12, 7, 0x00, s1=0x80)),
        ('r of one byte', sig(1, 0x05, 12, 0x34)),
        ('s of one byte', sig(12, 0x12, 1, 0x05)),
        ('r empty', bytes([0x30, 17, 0x02, 0, 0x02, 13]) + bytes([0x34] + [0x44] * 12) + b'\x01'),
        ('r runs past the end', bytes([0x30, 17, 0x02, 15]) + bytes(range(1, 17))),
        ('lengths that do not add up', bytes([0x30, 17, 0x02, 6]) + bytes([0x12] * 6) + bytes([0x02, 8])
         + bytes([0x34] * 7) + b'\x01'),
        ('s empty', bytes([0x30, 17, 0x02, 13]) + bytes([0x12] * 13) + bytes([0x02, 0, 0x01])),
    ]
    out = []
    for why, c in cases:
        assert len(c) == 20, why
        got = reads_as_signature(c)
        assert got == espresso_is_strict_der(c), why
        out.append(dict(c=c.hex(), reads_as_signature=got, why=why))
    assert [o['reads_as_signature'] for o in out][:3] == [True, True, False]
    return out


def opening_cases():
    out = []
    for d in (56, 59):
        L = pr.bounds(d)[1]
        for s in (L + 1, (N - 1) // 2 - L, (N - 1) // 2):
            out.append(dict(s='%064x' % s, sigma=opening(s).hex()))
    for s in ((1 << 247) + 5, 0x80, 1):
        out.append(dict(s='%064x' % s, sigma=opening(s).hex()))
    for o in out:
        assert bytes.fromhex(o['sigma']) == ecc.der(pr.r, int(o['s'], 16))
        assert hash160(bytes.fromhex(o['sigma'])) == espresso_hash160(bytes.fromhex(o['sigma']))
    return out


def below_cases():
    out = []
    for i, m in enumerate((1, 2, 3, 7, 256, (1 << 255) + 1, (1 << 255) + 1, N - 1, (1 << 200) + 12345)):
        st = Stream(EDGE_KEY, f'edge/below/{i}')
        v = st.below(m)
        out.append(dict(purpose=f'edge/below/{i}', m='%064x' % m, value='%064x' % v, blocks=st.j))
    assert any(o['blocks'] > 1 for o in out), 'a rejection among the cases'
    return out


def shuffle_cases():
    return [dict(purpose=f'edge/shuffle/{n}', count=n, cells=Stream(EDGE_KEY, f'edge/shuffle/{n}').shuffle(n))
            for n in (0, 1, 2, 3, 79)]


def stream_end():
    st = Stream(EDGE_KEY, 'pins/scalars')
    st.j = 0xffffffff
    last = st.block()
    try:
        st.block()
        raise AssertionError('a block past 2^32 - 1')
    except StreamEnd:
        pass
    return dict(purpose='pins/scalars', j=0xffffffff, block=last.hex())


def seen_case():
    """The pins rule, one prefix drawn twice with one set of commitments: the second refuses the first's."""
    L = pr.bounds(59)[1]
    seen = set()

    def accept(s):
        c = hash160(opening(s))
        if c in seen:
            return False
        seen.add(c)
        return True
    first = vector(EDGE_KEY, 'edge/seen', L, 6, accept)
    second = vector(EDGE_KEY, 'edge/seen', L, 6, accept)
    assert not set(first) & set(second)
    return dict(prefix='edge/seen', d_max=59, count=6, first=['%064x' % s for s in first],
                second=['%064x' % s for s in second])


def edges():
    return dict(key=EDGE_KEY.hex(), predicate=predicate_cases(), openings=opening_cases(), below=below_cases(),
                shuffle=shuffle_cases(), stream_end=stream_end(), seen=seen_case())


def main():
    derivation, spends = [], []
    for seed_i, network, layout_id, index in CASES:
        case, lock, family = build(seed_i, network, layout_id, index)
        derivation.append(case)
        if not layout_id.endswith('-test'):
            continue
        if family == 'legacy':
            k, sol, tx = legacy_search(lock)
            choice = dict(pick=sol['pick'], subs=sol['subs'])
        else:
            k, sol, tx = pins_search(lock)
            choice = dict(sol=sol)
        spends.append(dict(case=len(derivation) - 1, funding_txid=FUNDING_TXID, funding_vout=FUNDING_VOUT,
                           amount=AMOUNT, outputs=[[v, s.hex()] for v, s in OUTPUTS], job_seed=JOB_SEED.hex(), k=k,
                           **choice, tx=tx.serialize().hex(), txid=tx.txid()))
    json.dump(dict(espresso_revision=REVISION, derivation_version=1, derivation=derivation, spends=spends,
                   edges=edges()), sys.stdout, indent=1)
    sys.stdout.write('\n')


if __name__ == '__main__':
    main()
