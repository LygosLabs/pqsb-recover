//! The two checks the final audit of the tags-80 proof asks of the app (docs/business-logic/quantum-vaults.md,
//! "tags-80"):
//!
//! - the script check before funding: the proven bytes ([`lygos_qsb::proven`], rebuilt from Lean's layout with none
//!   of the builders' code) against Lean's own certificate, Espresso's vectors, a lock mined on mainnet and every
//!   derived lock, and refused on any difference;
//! - the count at release: the release's rule ([`lygos_qsb::pins::check_disclosure`], what the signer, the witness, and
//!   the server's release gate all call) refuses every selection that leaves a forger 2 or more arrangements, wherever
//!   the second sits in the count's order, and passes exactly one; and the count itself agrees with a brute force that
//!   runs the model on every pair of an order and an aim.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test data cut to size"
)]

use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::Transaction;
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::kind::{test_lengths, Layout, LockKind, PinsLayout, VaultLock};
use lygos_qsb::pins::{arrangements_allowed, check_disclosure, PinsLock};
use lygos_qsb::script::tokenize;
use lygos_qsb::tags::{self, H, N};
use lygos_qsb::{lean_count, proven, Network};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!(
        "{}/tests/vectors/{name}/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn layout_of(kind: LockKind) -> PinsLayout {
    match kind.layout() {
        Layout::Pins(l) => l,
        Layout::Legacy(_) => panic!("a pins kind"),
    }
}

/// A lock of a derivation vector, through the production derivation for a real kind, the fixtures' for a test one.
fn derived(c: &Value) -> PinsLock {
    let seed = hex::decode(c["seed"].as_str().unwrap()).unwrap();
    let network = Network::from_label(c["network"].as_str().unwrap()).unwrap();
    let index = u32::try_from(c["index"].as_u64().unwrap()).unwrap();
    let s21 = derive::slip21_key(&seed);
    let id = c["layout"].as_str().unwrap();
    if let Ok(kind) = LockKind::from_id(id) {
        let VaultLock::Pins(lock) = VaultLock::derive(&s21, network, kind, index).unwrap() else {
            panic!("a pins lock")
        };
        return *lock;
    }
    let layout = match id {
        "tags-test" => test_lengths::tags(),
        "pins-test" => test_lengths::pins(),
        _ => panic!("{id}"),
    };
    let pins_layout = Layout::Pins(layout.clone());
    let vk = derive::fixtures::vault_key(&s21, network, &pins_layout, index).unwrap();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&vk, &layout).unwrap(),
    )
    .unwrap()
}

/// `vec_deriv_0` of `Tag113Certificates.lean` is `derivation[0]` of the tags113 vectors: Lean's kernel checks its
/// 2,686 bytes whole (sha256 `5b27fcdf…`, in the certificate's docstring). The proven script rebuilt from the lock's
/// own commitments and key pays exactly that, and its body is [`proven::TAGS80_BODY`].
#[test]
fn the_body_is_leans_certificate() {
    let v = vectors("tags113");
    let c = &v["derivation"][0];
    assert_eq!(c["layout"], "tags-80");
    let lock = derived(c);
    let spk = lock.proven_script_pubkey().unwrap();
    assert_eq!(
        hex::encode(spk),
        "00205b27fcdf0ede44d7cdfd1070199265e11b874a0272781a44f88713e1aa6d9257"
    );
    let script = &lock.public().script;
    assert_eq!(script.len(), 2_686);
    assert_eq!(&script[113 * 21..113 * 21 + 278], &proven::TAGS80_BODY[..]);
    assert_eq!(&script[script.len() - 35..script.len() - 34], &[0x21]);
    assert_eq!(script.last(), Some(&0xac));
    // Espresso's level-80 script over the vectors' fixed commitments: the same body.
    let s = hex::decode(v["scripts"]["level_80"].as_str().unwrap()).unwrap();
    assert_eq!(&s[113 * 21..113 * 21 + 278], &proven::TAGS80_BODY[..]);
}

/// The body against the Lean file itself (`tag113BodyD80Expected` in `PQSB/Script/Tag113Certificates.lean`), for a
/// checkout named by `PQSB_LEAN_DIR`: `PQSB_LEAN_DIR=../pqsb-lean cargo test --test proven -- --ignored`.
#[test]
#[ignore = "needs PQSB_LEAN_DIR, a checkout of pqsb-lean"]
fn the_body_matches_the_lean_file() {
    let dir = std::env::var("PQSB_LEAN_DIR").expect("PQSB_LEAN_DIR");
    let src =
        std::fs::read_to_string(format!("{dir}/PQSB/Script/Tag113Certificates.lean")).unwrap();
    let start = src
        .find("def tag113BodyD80Expected : ByteArray := ByteArray.mk #[")
        .unwrap();
    let body = &src[start..];
    let body = &body[body.find('[').unwrap() + 1..body.find(']').unwrap()];
    let bytes: Vec<u8> = body
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| u8::from_str_radix(t.trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(bytes, proven::TAGS80_BODY);
}

/// Every derived vector, of both kinds Lean writes a script for: the proven output is the one Espresso derived.
#[test]
fn every_derived_vault_rebuilds() {
    let mut seen = 0;
    for (set, layouts) in [
        ("tags113", &["tags-80", "tags-test"][..]),
        ("pqsb-v1", &["pins-80", "pins-test"][..]),
    ] {
        let v = vectors(set);
        for c in v["derivation"].as_array().unwrap() {
            if !layouts.contains(&c["layout"].as_str().unwrap()) {
                continue;
            }
            let lock = derived(c);
            let spk = lock.proven_script_pubkey().unwrap();
            assert_eq!(
                hex::encode(spk),
                c["script_pubkey"].as_str().unwrap(),
                "{}",
                c["label"]
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 8);
    // The production derivation of both kinds, on every network, several indices.
    for kind in [LockKind::Tags80, LockKind::Pins80] {
        for network in [Network::Mainnet, Network::Testnet4, Network::Regtest] {
            for index in [0, 1, 77] {
                let lock = VaultLock::derive(&[9; 32], network, kind, index).unwrap();
                let spk = lock.funding_script_pubkey().unwrap();
                assert_eq!(spk, lock.script_pubkey(), "{kind} {network:?} {index}");
            }
        }
    }
}

/// Espresso's pins-88 lock mined on mainnet (block 978,542): `segwitPinScript` over its pushed commitments and key
/// rebuilds the witness script its spend carries, and pays the output it spent.
#[test]
fn the_pins_layout_rebuilds_a_lock_mined_on_mainnet() {
    let read = |name: &str| -> Transaction {
        let path = format!(
            "{}/tests/vectors/espresso-mainnet/{name}.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        deserialize(&hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()).unwrap()
    };
    let (funding, spend) = (read("pins-88-1-funding"), read("pins-88-1-spend"));
    let ws = spend.input[0].witness.last().unwrap().to_vec();
    let pushes = |len: usize| -> Vec<Vec<u8>> {
        tokenize(&ws)
            .unwrap()
            .iter()
            .filter_map(|t| t.data.filter(|d| d.len() == len).map(<[u8]>::to_vec))
            .collect()
    };
    let mut coms: Vec<[u8; 20]> = pushes(20)
        .into_iter()
        .map(|p| p.try_into().unwrap())
        .collect();
    coms.reverse();
    let pubkey: [u8; 33] = pushes(33).last().unwrap().clone().try_into().unwrap();
    let mut d = vec![59u8; 9];
    d[0] = 55;
    let script = proven::pins_script(&coms, &pubkey, &d, 4).unwrap();
    assert_eq!(script, ws);
    let vout = spend.input[0].previous_output.vout as usize;
    assert_eq!(
        proven::p2wsh(&script).as_slice(),
        funding.output[vout].script_pubkey.as_bytes()
    );
}

/// What differs from the proof is refused: the commitments in another order, another key, a length no proof is about,
/// a pool of the wrong size, and the kind with no Lean script at all.
#[test]
fn anything_but_the_proven_bytes_is_refused() {
    let VaultLock::Pins(lock) =
        VaultLock::derive(&[3; 32], Network::Regtest, LockKind::Tags80, 4).unwrap()
    else {
        panic!()
    };
    let p = lock.public();
    let good = proven::tags_script(&p.coms, &p.pubkey, &p.layout.d).unwrap();
    assert_eq!(good, p.script);
    let mut swapped = p.coms.clone();
    swapped.swap(0, 1);
    assert_ne!(
        proven::tags_script(&swapped, &p.pubkey, &p.layout.d).unwrap(),
        p.script
    );
    let mut reversed = p.coms.clone();
    reversed.reverse();
    assert_ne!(
        proven::tags_script(&reversed, &p.pubkey, &p.layout.d).unwrap(),
        p.script
    );
    let mut key = p.pubkey;
    key[32] ^= 1;
    assert_ne!(
        proven::tags_script(&p.coms, &key, &p.layout.d).unwrap(),
        p.script
    );
    assert!(proven::tags_script(&p.coms[..112], &p.pubkey, &p.layout.d).is_err());
    assert!(proven::tags_script(&p.coms, &p.pubkey, &[59, 56, 59, 59, 59, 59, 59, 59]).is_err());
    // A lock at lengths no proof is about: built, but never funded.
    let odd = test_lengths::tags_with(vec![58; H]);
    let lock = PinsLock::new(
        odd.clone(),
        derive::fixtures::pins(&VaultKey([5; 32]), &odd).unwrap(),
    )
    .unwrap();
    let err = lock.proven_script_pubkey().unwrap_err();
    assert!(err.to_string().contains("no proven script"), "{err}");
    // Multi-pins has no Lean script, and no new vault of it is made.
    let mpins = VaultLock::derive(&[3; 32], Network::Regtest, LockKind::Mpins80Dev, 0).unwrap();
    assert!(mpins.funding_script_pubkey().is_err());
    // The output is SHA-256 of the script, under OP_0 PUSH32.
    let spk = proven::p2wsh(&good);
    assert_eq!(&spk[..2], &[0x00, 0x20]);
    assert_eq!(&spk[2..], &sha256::Hash::hash(&good).to_byte_array());
}

// ---- The count at release ------------------------------------------------

/// A small deterministic generator (splitmix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn distinct(&mut self, n: usize, k: usize) -> Vec<usize> {
        let mut out = Vec::new();
        while out.len() < k {
            let e = self.below(n);
            if !out.contains(&e) {
                out.push(e);
            }
        }
        out
    }
}

fn permute(k: usize, p: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    if k == p.len() {
        out.push(p.clone());
        return;
    }
    for i in k..p.len() {
        p.swap(k, i);
        permute(k + 1, p, out);
        p.swap(k, i);
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    permute(0, &mut (0..n).collect(), &mut out);
    out
}

/// Every pair of an order of `opens` over the positions and an aim of `tags` over the groups that the model takes
/// ([`tags::run`] on the whole pair, no pruning, none of the counter's code), each with its place in the order the
/// counter walks them: the events of `AllBlCllllf` in turn (A's tag, positions 0 and 1, B's tag, position 2, C's tag,
/// positions 3 to 7), each choosing among what is left by its index in `opens` or `tags`. The spend itself, every
/// choice its own, comes first.
fn brute_force(n: usize, opens: &[usize], tg: &[usize]) -> Vec<(usize, Vec<usize>, Vec<usize>)> {
    let orders = permutations(H);
    let aims = permutations(tags::GROUPS);
    let mut keys = Vec::new();
    for o in &orders {
        for a in &aims {
            let key = [
                a[0], o[0], o[1], a[1], o[2], a[2], o[3], o[4], o[5], o[6], o[7],
            ];
            keys.push((key, o, a));
        }
    }
    // Lexicographic on the chosen indices is the counter's order: skipping the ones used keeps it.
    keys.sort_unstable_by_key(|(k, _, _)| *k);
    let mut out = Vec::new();
    for (rank, (_, o, a)) in keys.iter().enumerate() {
        let order: Vec<usize> = o.iter().map(|k| opens[*k]).collect();
        let aim: Vec<usize> = a.iter().map(|k| tg[*k]).collect();
        if tags::run(n, &order, &aim).is_some_and(|(_, ok)| ok) {
            out.push((rank, order, aim));
        }
    }
    out
}

/// The count with a cap past every pair (8! x 3! = 241,920) is exact, and agrees with the brute force on random pools
/// small and of production size, with the signer's tags and with tags drawn at random. Capped at 1, as the release
/// counts tags-80, it is that count below 2 and 2 at or above it.
#[test]
fn the_count_agrees_with_a_brute_force() {
    let mut rng = Rng(0x007a_9580);
    let mut hist = std::collections::BTreeMap::<u64, u32>::new();
    let mut solved = 0;
    for case in 0..48 {
        let n = if case % 2 == 0 { N } else { 11 + rng.below(14) };
        let mut opens = rng.distinct(n, H);
        // Two cases in three take the signer's tags: drawn again until it finds some.
        let mut found = tags::solve_tags(n, &opens);
        for _ in 0..1_000 {
            if case % 3 == 2 || found.is_some() {
                break;
            }
            opens = rng.distinct(n, H);
            found = tags::solve_tags(n, &opens);
        }
        let tg = if let (0 | 1, Some((tg, _))) = (case % 3, found) {
            solved += 1;
            tg
        } else {
            let rest: Vec<usize> = (0..n).filter(|e| !opens.contains(e)).collect();
            rng.distinct(rest.len(), tags::GROUPS)
                .into_iter()
                .map(|i| rest[i])
                .collect()
        };
        let brute = brute_force(n, &opens, &tg).len() as u64;
        let count = tags::arrangements(n, &opens, &tg, 1_000_000);
        assert_eq!(count, brute, "n {n}, {opens:?}, {tg:?}");
        assert_eq!(tags::arrangements(n, &opens, &tg, 1), count.min(2));
        *hist.entry(count).or_default() += 1;
    }
    assert_eq!(solved, 32);
    // The cases reach 0, 1 and several arrangements.
    assert!(hist.contains_key(&0) && hist.contains_key(&1), "{hist:?}");
    assert!(hist.keys().any(|c| *c >= 3), "{hist:?}");
}

/// The release's rule on selections the signer could meet at production size: exactly one arrangement passes, with
/// the tags the signer solves; two or more is refused, the second found early in the count, late (its tag for group A
/// another than the spend's, the last third of the walk), and three or more. The capped count the release reads is
/// checked against the brute force on each.
#[test]
fn the_release_takes_exactly_one_arrangement() {
    let layout = layout_of(LockKind::Tags80);
    let mut rng = Rng(0x007a_9581);
    let total = 40_320 * 6;
    let (mut one, mut early, mut late, mut many) = (0, 0, 0, 0);
    for _ in 0..20_000 {
        if one >= 2 && early >= 1 && late >= 1 && many >= 1 {
            break;
        }
        let entries = rng.distinct(N, H);
        let Some((tg, w)) = tags::solve_tags(N, &entries) else {
            assert!(check_disclosure(&layout, &entries).is_err());
            continue;
        };
        let count = tags::arrangements(N, &entries, &tg, 1_000_000);
        let wanted = match count {
            1 => one < 2,
            2 => early < 1 || late < 1,
            _ => many < 1,
        };
        if !wanted {
            continue;
        }
        let pairs = brute_force(N, &entries, &tg);
        assert_eq!(pairs.len() as u64, count, "{entries:?}");
        // The spend itself is the first pair walked.
        assert_eq!(pairs[0].0, 0);
        assert_eq!(
            (pairs[0].1.clone(), pairs[0].2.clone()),
            (entries.clone(), tg.clone())
        );
        let got = check_disclosure(&layout, &entries);
        if count == 1 {
            assert!(arrangements_allowed(&layout, 1));
            assert_eq!(got.unwrap(), (w, tg));
            one += 1;
            continue;
        }
        let err = got.unwrap_err();
        assert!(err.to_string().contains("not exactly one"), "{err}");
        assert!(!arrangements_allowed(
            &layout,
            tags::arrangements(N, &entries, &tg, 1)
        ));
        if count >= 3 {
            many += 1;
        } else if pairs[1].0 >= 2 * total / 3 {
            assert_ne!(pairs[1].2[0], tg[0], "late: another tag for group A");
            late += 1;
        } else {
            early += 1;
        }
    }
    assert!(
        one >= 2 && early >= 1 && late >= 1 && many >= 1,
        "one {one}, early {early}, late {late}, many {many}"
    );
    // No count but one passes; 0 (the model takes not even the spend) is refused too.
    assert!(!arrangements_allowed(&layout, 0));
    assert!(!arrangements_allowed(&layout, 2));
    assert!(arrangements_allowed(&layout, 1));
}

/// The second, independent counter ([`lean_count::tag_arrangement_count`], Lean's `tagArrangementCount` transcribed
/// with none of `tags`'s code) against the production count uncapped and capped at 1, and the brute force: on Lean's
/// own vectors (`tagArrangementCount_example` 1, `tagVec03_count` 2, `tagVec21_count` 3) and on random cases of
/// production size and small pools, with the signer's tags and with tags drawn at random.
#[test]
fn the_lean_counter_agrees_with_the_production_count() {
    for (es, ts, want) in [
        (
            vec![58, 18, 112, 82, 90, 91, 73, 39],
            vec![107, 22, 2],
            1u64,
        ),
        (vec![38, 16, 76, 63, 36, 55, 43, 50], vec![58, 21, 24], 2),
        (vec![55, 53, 8, 30, 11, 70, 54, 7], vec![47, 51, 16], 3),
    ] {
        assert_eq!(lean_count::tag_arrangement_count(N, &es, &ts), want);
        assert_eq!(tags::arrangements(N, &es, &ts, 1_000_000), want);
        assert_eq!(tags::arrangements(N, &es, &ts, 1), want.min(2));
        assert_eq!(brute_force(N, &es, &ts).len() as u64, want);
    }
    // The Lean vector with two: the release refuses it under either count.
    let layout = layout_of(LockKind::Tags80);
    assert!(check_disclosure(&layout, &[38, 16, 76, 63, 36, 55, 43, 50]).is_err());

    let mut rng = Rng(0x007a_9582);
    let mut hist = std::collections::BTreeMap::<u64, u32>::new();
    for case in 0..40 {
        let n = if case % 2 == 0 { N } else { 11 + rng.below(14) };
        let mut opens = rng.distinct(n, H);
        let mut found = tags::solve_tags(n, &opens);
        for _ in 0..1_000 {
            if case % 4 == 3 || found.is_some() {
                break;
            }
            opens = rng.distinct(n, H);
            found = tags::solve_tags(n, &opens);
        }
        let tg = if let (0..=2, Some((tg, _))) = (case % 4, found) {
            tg
        } else {
            let rest: Vec<usize> = (0..n).filter(|e| !opens.contains(e)).collect();
            rng.distinct(rest.len(), tags::GROUPS)
                .into_iter()
                .map(|i| rest[i])
                .collect()
        };
        let exact = lean_count::tag_arrangement_count(n, &opens, &tg);
        assert_eq!(
            exact,
            tags::arrangements(n, &opens, &tg, 1_000_000),
            "n {n}, {opens:?}, {tg:?}"
        );
        assert_eq!(tags::arrangements(n, &opens, &tg, 1), exact.min(2));
        *hist.entry(exact).or_default() += 1;
    }
    assert!(hist.contains_key(&0) && hist.contains_key(&1), "{hist:?}");
    assert!(hist.keys().any(|c| *c >= 2), "{hist:?}");
}

/// The second counter's cost per release, for the docs: `cargo test --release -p lygos-qsb --test proven -- --ignored
/// lean_counter_cost --nocapture`.
#[test]
#[ignore = "timing, run by hand in release"]
fn lean_counter_cost() {
    let (es, ts) = ([58, 18, 112, 82, 90, 91, 73, 39], [107, 22, 2]);
    let runs = 20;
    let start = std::time::Instant::now();
    for _ in 0..runs {
        assert_eq!(lean_count::tag_arrangement_count(N, &es, &ts), 1);
    }
    let per = start.elapsed() / runs;
    println!("lean_count::tag_arrangement_count: {per:?} per release");
}

/// Version 1 tag selection, pinned (docs/business-logic/quantum-vaults.md, "tags-80"). A stored release
/// records the openings' entries but not the tags; a phone that signs the recipe again (after a crash, a restore, or
/// on another phone) solves the tags again with [`tags::picks`]. Under assembly version 1 that must give the same
/// tags and witness numbers, so the same witness, on every build. This holds the solver's answers fixed: Lean's
/// cross-checked vectors by value (`tagExample_tags`, `tagVec03_tags`, `tagVec21_tags`: the tags `solve_tags`
/// returns), and the answers for 4,000 random orders by a digest. Any change to which tags the solver returns, or
/// in what order it finds them, fails here and needs a new assembly version.
#[test]
fn version_1_tag_selection_is_pinned() {
    for (es, tg, w) in [
        (
            [58, 18, 112, 82, 90, 91, 73, 39],
            [107, 22, 2],
            [60, 19, 110, 81, 87, 86, 69, 36],
        ),
        (
            [38, 16, 76, 63, 36, 55, 43, 50],
            [58, 21, 24],
            [40, 17, 74, 61, 35, 51, 38, 44],
        ),
    ] {
        assert_eq!(tags::picks(N, &es), Some((w.to_vec(), tg.to_vec())));
    }
    assert_eq!(
        tags::picks(N, &[55, 53, 8, 30, 11, 70, 54, 7]).map(|(_, tg)| tg),
        Some(vec![47, 51, 16])
    );
    let mut rng = Rng(0x007a_9583);
    let mut all = Vec::new();
    let mut solved = 0;
    for _ in 0..4_000 {
        let entries = rng.distinct(N, H);
        all.extend(entries.iter().map(|e| *e as u8));
        match tags::picks(N, &entries) {
            Some((w, tg)) => {
                solved += 1;
                all.push(1);
                all.extend(w.iter().chain(&tg).map(|x| *x as u8));
            }
            None => all.push(0),
        }
    }
    let digest = sha256::Hash::hash(&all).to_string();
    assert_eq!(
        (solved, digest.as_str()),
        (
            2_052,
            "d0eb554e6801eef985371631eb2198afae49f21cd5990ebffa9d013323b4e4cc"
        )
    );
}
