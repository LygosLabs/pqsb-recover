//! Derivation spec v1: from the wallet's seed to every secret of a vault. The normative text is
//! docs/business-logic/quantum-vault-derivation.md; this module implements it, and the vectors in
//! `tests/vectors/pqsb-v1/vectors.json` (from an independent Python implementation,
//! `tests/vectors/pqsb-v1/gen/gen_vectors.py`) hold it fixed. Restore depends on none of it ever changing.
//!
//! Key generation's rules are Espresso's (`Lock.generate` in `qsb2/p2wsh.py` and `qsb2/legacy_four.py`, 944bc93):
//! each scalar in a cell of its own, the cells in a secret order, so the windows of a vector stay apart; low S;
//! commitments distinct, and for legacy none reading as a strict DER signature. Espresso draws from the operating
//! system; here every draw comes from a keyed stream so a seed restores the vault.

use bitcoin::hashes::{hash160, hmac, sha1, sha256, sha512, Hash, HashEngine};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::kind::{LegacyLayout, LockKind, PinsLayout};
use crate::predicate::{bounds, R};
use crate::script::is_strict_der;
use crate::u256::{N, U256};
use crate::{ec, Network, QsbError};

/// The derivation version, part of every vault's label.
pub const VERSION: u32 = 1;

/// The SLIP-21 label under the master node.
pub const SLIP21_LABEL: &str = "Lygos PQSB";

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut e = hmac::HmacEngine::<sha512::Hash>::new(key);
    for p in parts {
        e.input(p);
    }
    Zeroizing::new(hmac::Hmac::<sha512::Hash>::from_engine(e).to_byte_array())
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut e = hmac::HmacEngine::<sha256::Hash>::new(key);
    for p in parts {
        e.input(p);
    }
    Zeroizing::new(hmac::Hmac::<sha256::Hash>::from_engine(e).to_byte_array())
}

/// SLIP-21 `Key(m / labels...)`: `m = HMAC-SHA512("Symmetric key seed", seed)`, a child is
/// `HMAC-SHA512(node[0..32], 0x00 || label)`, the key is `node[32..64]`.
pub fn slip21(seed: &[u8], labels: &[&str]) -> Zeroizing<[u8; 32]> {
    let mut node = hmac_sha512(b"Symmetric key seed", &[seed]);
    for label in labels {
        let (chain, _) = node.split_at(32);
        node = hmac_sha512(chain, &[&[0u8], label.as_bytes()]);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(node.split_at(32).1);
    key
}

/// The vaults' SLIP-21 key of a BIP-39 seed: `Key(m / "Lygos PQSB")`.
pub fn slip21_key(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    slip21(seed, &[SLIP21_LABEL])
}

/// The vault label: `pqsb/<network>/<kind>/<level>/v1/vault/<index>`, ASCII, index in decimal without leading
/// zeros. The kind fixes the words, so a label always names the kind's own layout.
pub fn vault_label(network: Network, kind: LockKind, index: u32) -> Result<String, QsbError> {
    label(network, kind.layout().label_words(), index)
}

fn label(network: Network, (kind, level): (&str, &str), index: u32) -> Result<String, QsbError> {
    if index >= 1 << 31 {
        return Err(QsbError::IndexRange(index));
    }
    Ok(format!(
        "pqsb/{}/{kind}/{level}/v{VERSION}/vault/{index}",
        network.label()
    ))
}

/// The SLIP-21 label of the registry credential's node, a sibling of [`SLIP21_LABEL`] under the master node
/// (docs/business-logic/quantum-vault-derivation.md, section 9). Nothing derived under it means anything to Bitcoin.
pub const REGISTRY_LABEL: &str = "Lygos PQSB registry v1";

/// The registry credential's SLIP-21 key of a BIP-39 seed: `Key(m / "Lygos PQSB registry v1")`.
pub fn registry_root(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    slip21(seed, &[REGISTRY_LABEL])
}

/// A vault's credential key: `HMAC-SHA256(registry root, vault label)`, the vault's own label (section 2), so each
/// vault has its own credential and nothing groups a seed's vaults.
pub fn credential_key(
    registry_root: &[u8; 32],
    network: Network,
    kind: LockKind,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>, QsbError> {
    Ok(hmac_sha256(
        registry_root,
        &[vault_label(network, kind, index)?.as_bytes()],
    ))
}

/// One of a credential key's two secrets: `HMAC-SHA256(credential key, purpose)` for the purposes
/// `"authorization"` and `"access"`, each a BIP-340 secret key.
pub fn credential_secret(credential_key: &[u8; 32], purpose: &str) -> Zeroizing<[u8; 32]> {
    hmac_sha256(credential_key, &[purpose.as_bytes()])
}

/// The per-vault key the wallet hands over: `HMAC-SHA256(SLIP-21 key, vault label)`.
pub fn vault_key(
    slip21: &[u8; 32],
    network: Network,
    kind: LockKind,
    index: u32,
) -> Result<VaultKey, QsbError> {
    Ok(key_of(slip21, &vault_label(network, kind, index)?))
}

fn key_of(slip21: &[u8; 32], label: &str) -> VaultKey {
    VaultKey(*hmac_sha256(slip21, &[label.as_bytes()]))
}

/// A vault's 32-byte key. Secret: zeroed on drop, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey(pub [u8; 32]);

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

/// The last block index a stream has: blocks run `j = 0 ..= 2^32 - 1`, and asking for one more fails the
/// derivation (spec v1, section 3). Never reached by a real vault: every draw is refused with probability below 1/2.
pub const STREAM_LAST: u32 = u32::MAX;

/// One expansion stream: blocks `HMAC-SHA256(vault key, "pqsb-v1/" || purpose || 0x00 || BE32(j))`, j = 0, 1, ...
/// up to [`STREAM_LAST`].
struct Stream<'a> {
    key: &'a [u8; 32],
    purpose: String,
    /// The next block's index; `None` once block 2^32 - 1 is used.
    next: Option<u32>,
}

impl<'a> Stream<'a> {
    fn new(key: &'a VaultKey, purpose: &str) -> Self {
        Self::at(key, purpose, 0)
    }

    fn at(key: &'a VaultKey, purpose: &str, j: u32) -> Self {
        Self {
            key: &key.0,
            purpose: format!("pqsb-v1/{purpose}"),
            next: Some(j),
        }
    }

    /// The next block; past block 2^32 - 1 a deterministic error, never a wrap to block 0.
    fn block(&mut self) -> Result<Zeroizing<[u8; 32]>, QsbError> {
        let j = self
            .next
            .ok_or_else(|| QsbError::Setup("a derivation stream ran out of blocks".into()))?;
        self.next = j.checked_add(1);
        Ok(hmac_sha256(
            self.key,
            &[self.purpose.as_bytes(), &[0u8], &j.to_be_bytes()],
        ))
    }

    /// Uniform below `m` (1 <= m), by rejection: the top `bits(m - 1)` bits of a block, again while not below m.
    fn below(&mut self, m: &U256) -> Result<U256, QsbError> {
        let top = m.overflowing_sub(&U256::ONE).0;
        let bits = top.bits();
        if bits == 0 {
            return Ok(U256::ZERO);
        }
        loop {
            let x = U256::from_be_bytes(&*self.block()?).shr(256 - bits);
            if x < *m {
                return Ok(x);
            }
        }
    }

    /// Fisher-Yates (Durstenfeld) of `0..n`: for i from n - 1 down to 1, swap i with `below(i + 1)`.
    fn shuffle(&mut self, n: usize) -> Result<Vec<usize>, QsbError> {
        let mut cells: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let bound = u64::try_from(i + 1).map_err(|_| QsbError::Range("a shuffle".into()))?;
            let j = usize::try_from(self.below(&U256::from_u64(bound))?.0[0])
                .map_err(|_| QsbError::Range("a shuffle".into()))?;
            cells.swap(i, j);
        }
        Ok(cells)
    }
}

/// The cells of a vector of `count` scalars for windows of half-width L: `(lo, width, spread)`.
fn cells(l: &U256, count: usize) -> Result<(U256, U256, U256), QsbError> {
    let count = u64::try_from(count)
        .ok()
        .filter(|c| *c > 0)
        .ok_or_else(|| QsbError::Setup("a vector of no scalars".into()))?;
    let lo = l.overflowing_add(&U256::ONE).0;
    let half = N.shr(1); // (n - 1) / 2
    let hi = half.overflowing_sub(l).0;
    let span = hi.overflowing_sub(&lo).0.overflowing_add(&U256::ONE).0;
    let width = div_small(&span, count);
    let two_l1 = l.shl(1).overflowing_add(&U256::ONE).0;
    let (spread, borrow) = width.overflowing_sub(&two_l1);
    if borrow || spread < U256::pow2(200) {
        return Err(QsbError::Setup(
            "the cells are too narrow for this number of entries and length".into(),
        ));
    }
    Ok((lo, width, spread))
}

fn div_small(a: &U256, d: u64) -> U256 {
    let mut out = [0u64; 4];
    let mut rem = 0u128;
    for (o, limb) in out.iter_mut().zip(a.0.iter()).rev() {
        let cur = (rem << 64) | u128::from(*limb);
        *o = u64::try_from(cur / u128::from(d)).unwrap_or(0);
        rem = cur % u128::from(d);
    }
    U256(out)
}

fn mul_small(a: &U256, m: u64) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for (o, limb) in out.iter_mut().zip(a.0.iter()) {
        let cur = u128::from(*limb) * u128::from(m) + carry;
        *o = u64::try_from(cur & u128::from(u64::MAX)).unwrap_or(0);
        carry = cur >> 64;
    }
    U256(out)
}

/// The opening of a scalar: `Sigma = DER(r, s) || 0x01`, r the predicate's fixed [`crate::predicate::R`] (spec v1, section 4).
/// Secret: the one heap copy is the returned buffer, allocated at its length (nothing reallocates and leaves a copy
/// behind), which the caller keeps in a wiping owner.
pub fn opening(s: &U256) -> Vec<u8> {
    with_opening(s, <[u8]>::to_vec)
}

/// `f` of a scalar's opening, built on the stack and wiped after: a commitment hashes it with no heap copy.
fn with_opening<T>(s: &U256, f: impl FnOnce(&[u8]) -> T) -> T {
    let mut buf = Zeroizing::new([0u8; ec::DER_MAX]);
    let n = ec::der_into(&R, s, 1, &mut buf);
    f(buf.get(..n).unwrap_or_default())
}

/// One vector of scalars: cells shuffled by stream `<prefix>/cells`, offsets from `<prefix>/scalars`, each drawn
/// again while `accept` refuses its commitment.
fn vector(
    key: &VaultKey,
    prefix: &str,
    l: &U256,
    count: usize,
    mut accept: impl FnMut(&U256) -> bool,
) -> Result<Vec<U256>, QsbError> {
    let (lo, width, spread) = cells(l, count)?;
    let order = Stream::new(key, &format!("{prefix}/cells")).shuffle(count)?;
    let mut draws = Stream::new(key, &format!("{prefix}/scalars"));
    let mut out = Vec::with_capacity(count);
    for cell in order {
        let cell = u64::try_from(cell).map_err(|_| QsbError::Range("a cell".into()))?;
        loop {
            let off = draws.below(&spread)?;
            let s = lo
                .overflowing_add(&mul_small(&width, cell))
                .0
                .overflowing_add(&off)
                .0;
            if accept(&s) {
                out.push(s);
                break;
            }
        }
    }
    Ok(out)
}

fn cosig_key(key: &VaultKey, family: &str) -> Result<U256, QsbError> {
    let m = N.overflowing_sub(&U256::ONE).0;
    Ok(Stream::new(key, &format!("{family}/cosig"))
        .below(&m)?
        .overflowing_add(&U256::ONE)
        .0)
}

/// A legacy vault's secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LegacySecrets {
    /// The four scalar vectors.
    pub scalars: [Vec<U256>; 4],
    /// The K list secrets `x_e`, entry e at index e - 1.
    pub list: Vec<[u8; 32]>,
    /// The co-signature's private key.
    pub key: U256,
}

/// A pins vault's secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PinsSecrets {
    /// The N scalars, entry j at index j - 1.
    pub scalars: Vec<U256>,
    /// The ordinary key's private key.
    pub key: U256,
}

impl std::fmt::Debug for LegacySecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LegacySecrets(<redacted>)")
    }
}

impl std::fmt::Debug for PinsSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinsSecrets(<redacted>)")
    }
}

/// A legacy scalar's commitment, `SHA1(Sigma)`.
pub fn legacy_scalar_commitment(s: &U256) -> [u8; 20] {
    with_opening(s, |o| sha1::Hash::hash(o).to_byte_array())
}

/// A list entry's commitment, `HASH160(SHA256(x))`, `HASH160 = RIPEMD-160(SHA-256(.))`.
pub fn list_commitment(x: &[u8; 32]) -> [u8; 20] {
    hash160::Hash::hash(&sha256::Hash::hash(x).to_byte_array()).to_byte_array()
}

/// A pins scalar's commitment, `HASH160(Sigma)`.
pub fn pins_commitment(s: &U256) -> [u8; 20] {
    with_opening(s, |o| hash160::Hash::hash(o).to_byte_array())
}

/// Legacy secrets from a vault key, for a layout the caller vouches for: [`crate::legacy::LegacyLock::derive`] takes
/// the kind's own.
pub(crate) fn legacy(key: &VaultKey, layout: &LegacyLayout) -> Result<LegacySecrets, QsbError> {
    let d_max = layout.d.iter().copied().max().unwrap_or(59);
    let (_, l) = bounds(d_max)?;
    let mut seen = std::collections::HashSet::<[u8; 20]>::new();
    let mut vectors: [Vec<U256>; 4] = Default::default();
    for (i, (slot, count)) in vectors.iter_mut().zip(layout.n).enumerate() {
        *slot = vector(key, &format!("legacy/v{i}"), &l, count, |s| {
            let c = legacy_scalar_commitment(s);
            !is_strict_der(&c) && seen.insert(c)
        })?;
    }
    let mut stream = Stream::new(key, "legacy/list");
    let mut list = Vec::with_capacity(layout.k);
    while list.len() < layout.k {
        let x = *stream.block()?;
        let c = list_commitment(&x);
        if !is_strict_der(&c) && seen.insert(c) {
            list.push(x);
        }
    }
    Ok(LegacySecrets {
        scalars: vectors,
        list,
        key: cosig_key(key, "legacy")?,
    })
}

/// Pins secrets from a vault key, for a layout the caller vouches for: [`crate::pins::PinsLock::derive`] takes the
/// kind's own.
pub(crate) fn pins(key: &VaultKey, layout: &PinsLayout) -> Result<PinsSecrets, QsbError> {
    let d_max = layout.d.iter().copied().max().unwrap_or(59);
    let (_, l) = bounds(d_max)?;
    let mut seen = std::collections::HashSet::<[u8; 20]>::new();
    let scalars = vector(key, "pins", &l, layout.n, |s| {
        seen.insert(pins_commitment(s))
    })?;
    Ok(PinsSecrets {
        scalars,
        key: cosig_key(key, "pins")?,
    })
}

/// The derivation's parts on their own, for the edge-case vectors: each is spec v1's text, nothing more. Test builds
/// only.
#[cfg(any(test, feature = "test-lengths"))]
pub mod fixtures {
    use std::collections::HashSet;
    use std::hash::BuildHasher;

    use super::{
        bounds, key_of, label, pins_commitment, vector, LegacySecrets, PinsSecrets, Stream,
        VaultKey,
    };
    use crate::kind::{Layout, LegacyLayout, PinsLayout};
    use crate::u256::U256;
    use crate::{Network, QsbError};

    /// The label of any layout, test lengths included (their level is `test`).
    pub fn vault_label(network: Network, layout: &Layout, index: u32) -> Result<String, QsbError> {
        label(network, layout.label_words(), index)
    }

    /// The vault key under any layout's label.
    pub fn vault_key(
        slip21: &[u8; 32],
        network: Network,
        layout: &Layout,
        index: u32,
    ) -> Result<VaultKey, QsbError> {
        Ok(key_of(slip21, &vault_label(network, layout, index)?))
    }

    /// Legacy secrets for any layout.
    pub fn legacy(key: &VaultKey, layout: &LegacyLayout) -> Result<LegacySecrets, QsbError> {
        super::legacy(key, layout)
    }

    /// Pins secrets for any layout.
    pub fn pins(key: &VaultKey, layout: &PinsLayout) -> Result<PinsSecrets, QsbError> {
        super::pins(key, layout)
    }

    /// Block j of the stream `purpose`, and whether the stream gives another after it.
    pub fn block_at(key: &VaultKey, purpose: &str, j: u32) -> Result<([u8; 32], bool), QsbError> {
        let mut st = Stream::at(key, purpose, j);
        let b = *st.block()?;
        Ok((b, st.block().is_ok()))
    }

    /// `below(m)` from the start of the stream `purpose`: the value and the blocks it used.
    pub fn below(key: &VaultKey, purpose: &str, m: &U256) -> Result<(U256, u32), QsbError> {
        let mut st = Stream::new(key, purpose);
        let v = st.below(m)?;
        Ok((v, st.next.unwrap_or(u32::MAX)))
    }

    /// `shuffle(count)` from the start of the stream `purpose`.
    pub fn shuffle(key: &VaultKey, purpose: &str, count: usize) -> Result<Vec<usize>, QsbError> {
        Stream::new(key, purpose).shuffle(count)
    }

    /// A vector under the pins rule (HASH160 commitments, refused when already in `seen`), with `seen` the caller's:
    /// drawn twice on one prefix, the second refuses the commitments of the first.
    pub fn pins_vector<S: BuildHasher>(
        key: &VaultKey,
        prefix: &str,
        d_max: u8,
        count: usize,
        seen: &mut HashSet<[u8; 20], S>,
    ) -> Result<Vec<U256>, QsbError> {
        let (_, l) = bounds(d_max)?;
        vector(key, prefix, &l, count, |s| seen.insert(pins_commitment(s)))
    }
}

#[cfg(test)]
mod tests {
    use super::{cells, div_small, mul_small, slip21, vault_label, Stream, VaultKey};
    use crate::kind::LockKind;
    use crate::u256::U256;
    use crate::Network;

    #[test]
    fn labels_and_small_arithmetic() {
        assert_eq!(
            vault_label(Network::Mainnet, LockKind::Legacy124, 0).unwrap(),
            "pqsb/mainnet/legacy/124/v1/vault/0"
        );
        assert_eq!(
            vault_label(Network::Signet, LockKind::Pins80, 17).unwrap(),
            "pqsb/signet/pins/80/v1/vault/17"
        );
        assert!(vault_label(Network::Regtest, LockKind::Pins80, 1 << 31).is_err());
        let x = U256::pow2(255);
        assert_eq!(mul_small(&div_small(&x, 4), 4), x);
        // SLIP-0021's own test vectors, for the seed of "all all all all all all all all all all all all".
        let seed = hex::decode(
            "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8",
        )
        .unwrap();
        assert_eq!(
            hex::encode(*slip21(&seed, &[])),
            "dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756"
        );
        assert_eq!(
            hex::encode(*slip21(&seed, &["SLIP-0021"])),
            "1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d"
        );
        assert_eq!(
            hex::encode(*slip21(&seed, &["SLIP-0021", "Master encryption key"])),
            "ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde"
        );
    }

    #[test]
    fn a_stream_ends_at_block_2_32_minus_1_and_never_wraps() {
        let key = VaultKey([3; 32]);
        let mut st = Stream::at(&key, "pins/scalars", u32::MAX - 1);
        assert!(st.block().is_ok());
        let last = st.block().unwrap();
        assert!(st.block().is_err());
        assert!(st.block().is_err());
        assert_ne!(*last, *Stream::new(&key, "pins/scalars").block().unwrap());
        // A below() that needs a block past the end fails the same way.
        let mut st = Stream::at(&key, "x", u32::MAX);
        st.block().unwrap();
        assert!(st
            .below(&U256::pow2(255).overflowing_add(&U256::ONE).0)
            .is_err());
        assert!(cells(&U256::ONE, 0).is_err());
    }
}
