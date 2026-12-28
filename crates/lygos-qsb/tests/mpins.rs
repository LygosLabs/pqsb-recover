//! Multi-position pins (`mpins-80-dev`, dev only): the real layout's sizes, whole spends at test lengths (every T at
//! 59 bytes) through the gate and Core's own check, and the red tests: what a forger or a careless signer might try,
//! each refused. Then the pool rule against Script: every order of a spend's openings a forger could try, run
//! through both interpreters, accepted exactly when the model counts it.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    reason = "test data cut to size: pool depths and script numbers under 256"
)]

use bitcoin::consensus::serialize;
use bitcoin::hashes::{hash160, ripemd160, sha256, Hash};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::interp::{verify_input, Flags};
use lygos_qsb::kind::{test_lengths, Family, Layout, LockKind, PinRule, VaultLock};
use lygos_qsb::mpins::{self, H, N};
use lygos_qsb::pins::{PinsLock, MAX_STANDARD_P2WSH_ITEM, MAX_STANDARD_P2WSH_ITEMS};
use lygos_qsb::script::{count_ops, encode_num};
use lygos_qsb::spend::{nonce_at, Funding, SearchSeed, SpendTemplate};
use lygos_qsb::tx::p2wsh_script_pubkey;
use lygos_qsb::{gate, predicate, reference, Network};

const SEED: [u8; 32] = [0x6b; 32];

fn funding() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([0x12; 32]),
        vout: 1,
    }
}

fn fund(spk: &[u8]) -> Funding {
    Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
        },
    )
}

fn template() -> SpendTemplate {
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    SpendTemplate::new(Family::Pins, funding(), 100_000, vec![out]).unwrap()
}

fn core(tx: &Transaction, spk: &[u8], amount: u64) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    }
    .consensus_bits();
    bitcoinconsensus::verify_with_flags(spk, amount, &serialize(tx), None, 0, flags).is_ok()
}

fn lock(fill: u8) -> PinsLock {
    let layout = test_lengths::mpins();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

/// Where position i's group starts in the witness (the ordinary signature first, position 7's group next,
/// position 0's last before the script), and its length.
fn group(i: usize) -> (usize, usize) {
    let len = |i: usize| 5 + usize::from(mpins::pin_after(i).is_some());
    (1 + (i + 1..H).map(len).sum::<usize>(), len(i))
}

/// The witness slot of position i's number: just above the tag, if the group has one.
fn number_at(i: usize) -> usize {
    group(i).0 + usize::from(mpins::pin_after(i).is_some())
}

/// The witness slot of position i's opening: tag?, number, T, A, opening, B.
fn opening_at(i: usize) -> usize {
    number_at(i) + 3
}

fn with_witness(tx: &Transaction, w: &[Vec<u8>]) -> Transaction {
    let mut t = tx.clone();
    t.input[0].witness = Witness::from_slice(w);
    t
}

fn items(tx: &Transaction) -> Vec<Vec<u8>> {
    tx.input[0].witness.iter().map(<[u8]>::to_vec).collect()
}

#[test]
fn mpins_80_dev_has_the_posts_sizes() {
    let VaultLock::Pins(lock) =
        VaultLock::derive(&[1; 32], Network::Mainnet, LockKind::Mpins80Dev, 0).unwrap()
    else {
        panic!("a pins family lock")
    };
    let p = lock.public();
    assert_eq!(p.layout.rule, PinRule::Multi);
    assert_eq!((p.layout.n, p.layout.d.len(), p.layout.pins), (105, 8, 3));
    assert_eq!(p.script.len(), 2_526);
    assert!(p.script.len() <= lygos_qsb::pins::MAX_STANDARD_P2WSH_SCRIPT);
    assert_eq!(count_ops(&p.script).unwrap(), 201);
    assert_eq!(p.cutoff(), 1);
    assert_eq!(p.codes.len(), 9);
    // A standard P2WSH output: 43 bytes with its value and length.
    assert_eq!(p.script_pubkey().len(), 34);
    // 44 items under the script: the ordinary signature, 5 a position, 3 tags.
    let want: usize = 1 + (0..H).map(|i| group(i).1).sum::<usize>();
    assert_eq!(want, 44);
    assert!(want <= MAX_STANDARD_P2WSH_ITEMS);
    // The post's 1,183 vB at 80 bits, one P2WPKH payment and the OP_RETURN nonce, every item at its longest.
    let p2wpkh = [0u8; 22];
    assert_eq!(p.spend_vsize(&[&p2wpkh]), 1_183);
    assert_eq!(
        LockKind::Mpins80Dev.spend_vsize_bound(&[&p2wpkh]).unwrap(),
        1_183
    );
    // Its own label, so no vault of another kind shares a secret with it.
    assert_eq!(
        derive::vault_label(Network::Mainnet, LockKind::Mpins80Dev, 0).unwrap(),
        "pqsb/mainnet/mpins-dev/80/v1/vault/0"
    );
    assert_eq!(
        LockKind::from_id("mpins-80-dev").unwrap(),
        LockKind::Mpins80Dev
    );
    let Layout::Pins(pins80) = LockKind::Pins80.layout() else {
        panic!()
    };
    assert_eq!(pins80.rule, PinRule::First);
}

#[test]
fn an_mpins_spend_passes_both_interpreters_and_its_mutations_fail() {
    let lock = lock(1);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .expect("a spend at test lengths");
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    assert_eq!(
        gate::verify_pins(lock.public(), &f, &signed).unwrap(),
        nonce_at(&SEED, found.k)
    );
    assert!(core(&signed, &spk, tpl.amount));
    assert_eq!(signed.input[0].witness.len(), 45);
    // Standard as it is: every policy rule Core relays by, and every item but the script within 80 bytes.
    assert!(verify_input(&signed, 0, &spk, tpl.amount, Flags::STANDARD).is_ok());
    let all = items(&signed);
    assert!(all[..all.len() - 1]
        .iter()
        .all(|item| item.len() <= MAX_STANDARD_P2WSH_ITEM));
    assert!(
        signed.vsize() as u64
            <= lock
                .public()
                .spend_vsize(&[tpl.tx(&[0; 32]).output[0].script_pubkey.as_bytes()])
    );
    // Every byte of every witness item but the script matters to one interpreter or the other.
    let w = items(&signed);
    for (i, item) in w.iter().enumerate().take(w.len() - 1) {
        let mut m = w.clone();
        if item.is_empty() {
            m[i] = vec![1];
        } else {
            m[i][item.len() / 2] ^= 0x01;
        }
        let t = with_witness(&signed, &m);
        assert!(
            gate::verify_pins(lock.public(), &f, &t).is_err(),
            "item {i}: gate"
        );
        assert!(!core(&t, &spk, tpl.amount), "item {i}: Core");
    }
    // Every other value of every position's number, from -1 past the pool and the witness: refused by both.
    for i in 0..H {
        let at = number_at(i);
        let honest = lygos_qsb::script::decode_num(&w[at]);
        for v in -1..=160i64 {
            if v == honest {
                continue;
            }
            let mut m = w.clone();
            m[at] = encode_num(v);
            let t = with_witness(&signed, &m);
            assert!(!core(&t, &spk, tpl.amount), "position {i} at {v}: Core");
            assert!(
                verify_input(&t, 0, &spk, tpl.amount, Flags::CONSENSUS).is_err(),
                "position {i} at {v}: interpreter"
            );
        }
    }
    // The openings do not carry to another nonce.
    let moved = with_witness(&tpl.tx(&nonce_at(&SEED, found.k + 1)), &w);
    assert!(gate::verify_pins(lock.public(), &f, &moved).is_err());
    assert!(!core(&moved, &spk, tpl.amount));
}

/// A solution of distinct entries passing every position, the pins and the cutoff not looked at.
fn raw_solution(lock: &PinsLock, tx: &Transaction, amount: u64) -> Option<Vec<(usize, i8)>> {
    let dig = lock.public().digests(tx, amount).ok()?;
    let table = lock.table();
    let mut sol = Vec::new();
    for (i, d) in lock.public().layout.d.iter().enumerate() {
        let (a, l) = predicate::bounds(*d).ok()?;
        let id = predicate::lookup(&table, &predicate::distance(&dig[i + 1], &dig[i]), &a, &l)?;
        sol.push(predicate::id_parts(id));
    }
    let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
    let mut e = entries.clone();
    e.sort_unstable();
    e.dedup();
    (e.len() == H && mpins::picks(N, &entries).is_some()).then_some(sol)
}

/// A witness for `sol` from the secrets with no signer's check: what a forger holding the openings could lay out.
fn raw_witness(fill: u8, lock: &PinsLock, tx: &Transaction, sol: &[(usize, i8)]) -> Vec<Vec<u8>> {
    let layout = &lock.public().layout;
    let secrets = derive::fixtures::pins(&VaultKey([fill; 32]), layout).unwrap();
    let dig = lock.public().digests(tx, 100_000).unwrap();
    let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
    let (idx, tags) = mpins::picks(N, &entries).unwrap();
    let mut groups = Vec::new();
    for (i, (j, e)) in sol.iter().enumerate() {
        let scalar = &secrets.scalars[*j];
        let (t, a, b) = predicate::items(&dig[i + 1], &dig[i], scalar, *e)
            .unwrap()
            .unwrap();
        let mut group = Vec::new();
        if let Some(c) = mpins::pin_after(i) {
            let tag = derive::opening(&secrets.scalars[tags[c]]);
            group.push(sha256::Hash::hash(&tag).to_byte_array().to_vec());
        }
        group.extend([
            encode_num(i64::try_from(idx[i]).unwrap()),
            t,
            a.to_vec(),
            derive::opening(scalar),
            b.to_vec(),
        ]);
        groups.push(group);
    }
    let mut w = vec![lygos_qsb::ec::sign(&secrets.key, dig.last().unwrap()).unwrap()];
    for g in groups.into_iter().rev() {
        w.extend(g);
    }
    w.push(lock.public().script.clone());
    w
}

#[test]
fn the_signer_refuses_what_it_must_not_publish() {
    let fill = 2;
    let lock = lock(fill);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let f = fund(&lock.public().script_pubkey());
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let mut twice = found.sol.clone();
    twice[1] = twice[0];
    assert!(lock.assemble(&found.tx, &f, &twice).is_err());
    let mut past = found.sol.clone();
    past[2].0 = N;
    assert!(lock.assemble(&found.tx, &f, &past).is_err());
    let tx2 = tpl.tx(&nonce_at(&SEED, found.k + 1));
    assert!(lock.assemble(&tx2, &f, &found.sol).is_err());
    for bad in [0i8, 2, -2] {
        let mut one = found.sol.clone();
        one[4].1 = bad;
        assert!(lock.assemble(&found.tx, &f, &one).is_err(), "sign {bad}");
    }
    let mut short = found.sol.clone();
    short.pop();
    assert!(lock.assemble(&found.tx, &f, &short).is_err());
    // A solution whose openings leave a forger a second arrangement: consensus takes its witness, the signer and the
    // gate refuse it.
    let mut found_one = false;
    for k in 0..200_000u64 {
        let tx = tpl.tx(&nonce_at(&SEED, k));
        let Some(sol) = raw_solution(&lock, &tx, tpl.amount) else {
            continue;
        };
        if lock.try_tx(&tx, tpl.amount).unwrap().is_some() {
            continue;
        }
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        let (_, tags) = mpins::picks(N, &entries).unwrap();
        assert!(mpins::arrangements(N, &entries, &tags) > 1);
        assert!(lock.assemble(&tx, &f, &sol).is_err());
        let spk = lock.public().script_pubkey();
        let t = with_witness(&tx, &raw_witness(fill, &lock, &tx, &sol));
        assert!(core(&t, &spk, tpl.amount), "consensus takes the witness");
        let err = gate::verify_pins(lock.public(), &f, &t).unwrap_err();
        assert!(err.to_string().contains("arrangements"), "{err}");
        found_one = true;
        break;
    }
    assert!(
        found_one,
        "no solution with a second arrangement in the range"
    );
}

/// A roll that reaches past the pool into the witness, with the very commitment the opening needs planted at every
/// witness slot it could reach: the pool-isolation margins mean every such witness fails.
#[test]
fn a_roll_past_the_pool_fails_whatever_it_finds() {
    let lock = lock(3);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let w = items(&signed);
    let coms = &lock.public().coms;
    let mut tried = 0;
    for i in 0..H {
        let before_pins = (0..i).filter(|x| mpins::pin_after(*x).is_some()).count();
        let pool = N - i - before_pins;
        let want = coms[found.sol[i].0].to_vec();
        for extra in 0..44i64 {
            for slot in 0..w.len() - 1 {
                if slot == number_at(i) {
                    continue;
                }
                let mut m = w.clone();
                m[number_at(i)] = encode_num(pool as i64 + extra);
                m[slot].clone_from(&want);
                let t = with_witness(&signed, &m);
                assert!(
                    !core(&t, &spk, tpl.amount),
                    "position {i}, {extra} past the pool, slot {slot}"
                );
                tried += 1;
            }
        }
    }
    assert!(tried > 10_000);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Random witnesses near an honest one: numbers moved, items swapped, commitments and their hashes planted. Only the
/// honest witness passes.
#[test]
fn adversarial_witnesses_fail() {
    let lock = lock(4);
    let tpl = template();
    let seed = SearchSeed::saved(SEED);
    let found = reference::pins(&lock, &tpl, &seed, 0, 100_000)
        .unwrap()
        .unwrap();
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let w = items(&signed);
    let coms = &lock.public().coms;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let runs = 4_000;
    for run in 0..runs {
        let mut m = w.clone();
        for _ in 0..=rng.below(3) {
            let slot = rng.below(w.len() - 1);
            match rng.below(5) {
                0 => m[number_at(rng.below(H))] = encode_num(rng.below(140) as i64),
                1 => {
                    let other = rng.below(w.len() - 1);
                    m.swap(slot, other);
                }
                2 => m[slot] = coms[rng.below(N)].to_vec(),
                3 => {
                    let c = rng.below(H);
                    m[slot] = ripemd160::Hash::hash(&w[opening_at(c)])
                        .to_byte_array()
                        .to_vec();
                }
                _ => m[slot] = hash160::Hash::hash(&w[slot]).to_byte_array().to_vec(),
            }
        }
        if m == w {
            continue;
        }
        let t = with_witness(&signed, &m);
        assert!(!core(&t, &spk, tpl.amount), "run {run}: Core");
        assert!(
            verify_input(&t, 0, &spk, tpl.amount, Flags::CONSENSUS).is_err(),
            "run {run}: interpreter"
        );
    }
}

/// The order a forger tries, through the model: the depths it must show, and the pins' entries, `None` when a pin
/// misses the pool or lands on an entry with no tag shown. Written apart from `mpins::picks`.
fn forger_run(order: &[usize], tags: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut pool: Vec<usize> = (0..N).collect();
    let (mut j, mut hit) = (Vec::new(), Vec::new());
    for (i, e) in order.iter().enumerate() {
        let d = pool.iter().position(|x| x == e)?;
        pool.remove(d);
        j.push(d as i64);
        let p = match i {
            1 => j[1] - j[0] + 51,
            3 => (j[3] - j[2]).abs(),
            6 => j[4] + j[5] - j[6],
            _ => continue,
        };
        let at = usize::try_from(p).ok().filter(|p| *p < pool.len())?;
        if !tags.contains(&pool[at]) {
            return None;
        }
        hit.push(pool.remove(at));
    }
    Some((j.iter().map(|x| *x as usize).collect(), hit))
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for at in 0..=p.len() {
            let mut q = p.clone();
            q.insert(at, n - 1);
            out.push(q);
        }
    }
    out
}

/// The pool rule against Script: for a spend's 8 openings and 3 tags, every order, through the selection script under
/// both interpreters. Script takes an order exactly when the model does, and the number it takes is `arrangements`.
#[test]
fn script_accepts_exactly_the_models_orders() {
    let openings: Vec<Vec<u8>> = (0..N)
        .map(|e| {
            let mut o = vec![0x30, 0x44];
            o.extend(sha256::Hash::hash(&[e as u8, 0xa5]).to_byte_array());
            o
        })
        .collect();
    let coms: Vec<[u8; 20]> = openings
        .iter()
        .map(|o| hash160::Hash::hash(o).to_byte_array())
        .collect();
    let tag_of = |e: usize| sha256::Hash::hash(&openings[e]).to_byte_array().to_vec();
    let script = mpins::selection_script(&coms).unwrap();
    let spk = p2wsh_script_pubkey(&script);
    let base = template().tx(&[0; 32]);
    let perms = permutations(H);
    // mu = 1, 2 and 3 cases of the Python model.
    for entries in [
        [40usize, 3, 2, 83, 69, 1, 48, 87],
        [89, 57, 34, 92, 102, 29, 75, 13],
        [29, 81, 22, 70, 74, 23, 11, 102],
    ] {
        let (_, tags) = mpins::picks(N, &entries).unwrap();
        let mut accepted = 0u64;
        for (n, perm) in perms.iter().enumerate() {
            let order: Vec<usize> = perm.iter().map(|k| entries[*k]).collect();
            let model = forger_run(&order, &tags);
            // The depths the order shows; where a pin misses, the honest pins' tags in their order.
            let (j, shown) = model.clone().unwrap_or_else(|| {
                let mut pool: Vec<usize> = (0..N).collect();
                let j = order
                    .iter()
                    .map(|e| {
                        let d = pool.iter().position(|x| x == e).unwrap();
                        pool.remove(d);
                        d
                    })
                    .collect();
                (j, tags.clone())
            });
            let mut w = Vec::new();
            for i in (0..H).rev() {
                if let Some(c) = mpins::pin_after(i) {
                    w.push(tag_of(shown[c]));
                }
                w.extend([
                    encode_num(j[i] as i64),
                    vec![1],
                    vec![2],
                    openings[order[i]].clone(),
                    vec![3],
                ]);
            }
            w.push(script.clone());
            let t = with_witness(&base, &w);
            let ours = verify_input(&t, 0, &spk, 1_000, Flags::CONSENSUS).is_ok();
            assert_eq!(ours, model.is_some(), "{order:?}: interpreter");
            // Core on every accepted order and a sample of the rest.
            if model.is_some() || n % 64 == 0 {
                assert_eq!(core(&t, &spk, 1_000), ours, "{order:?}: Core");
            }
            accepted += u64::from(ours);
        }
        assert_eq!(
            accepted,
            mpins::arrangements(N, &entries, &tags),
            "{entries:?}"
        );
    }
}

/// The CPU search (the fast rounds, any thread count) finds the plain search's multi-pins spend, and its scan gives
/// the definition's candidates try by try.
#[test]
fn the_fast_search_finds_the_plain_searchs_mpins_spend() {
    use lygos_qsb::job;
    use lygos_qsb::search::{self, Control, Options, Outcome};
    let seed = SearchSeed::saved(SEED);
    for fill in [5u8, 6] {
        let lock = lock(fill);
        let tpl = template();
        let want = reference::pins(&lock, &tpl, &seed, 0, 100_000)
            .unwrap()
            .unwrap();
        for (threads, batch) in [(1, 1 << 12), (7, 333)] {
            let o = Options {
                threads,
                nonce_batch: batch,
                ..Options::default()
            };
            let Outcome::Found(got) =
                search::pins(&lock, &tpl, &seed, None, &Control::new(), &o).unwrap()
            else {
                panic!("not cancelled")
            };
            assert_eq!((got.k, &got.tx, &got.sol), (want.k, &want.tx, &want.sol));
        }
        let j = job::pins_nonce_job(&lock, &tpl, &seed).unwrap();
        let o = Options {
            threads: 3,
            nonce_batch: 1,
            ..Options::default()
        };
        let fast = search::scan(&j, 0, 3_000, &Control::new(), &o)
            .unwrap()
            .unwrap();
        let def: Vec<_> = (0..3_000).filter_map(|i| j.try_index(i)).collect();
        assert_eq!(fast, def);
        assert!(!def.is_empty());
    }
}
