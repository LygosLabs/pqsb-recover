//! Whole spends of both kinds at test lengths (every T at 59 bytes): derive, lock, search (the plain search), sign,
//! and check with the gate and with Core's own script check. Then the red tests: what a forger or a careless signer
//! might try against a spend, each refused.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "test data cut to size; the predicate's letters"
)]

use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::interp::Flags;
use lygos_qsb::kind::{test_lengths, Family};
use lygos_qsb::legacy::{Lab, LegacyChoice, LegacyLock};
use lygos_qsb::pins::PinsLock;
use lygos_qsb::script::{num, push, tokenize};
use lygos_qsb::spend::{nonce_at, Funding, SearchSeed, SpendTemplate};
use lygos_qsb::{gate, reference};

const SEED: [u8; 32] = [0x5a; 32];

fn seed() -> SearchSeed {
    SearchSeed::saved(SEED)
}

fn funding() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([0x11; 32]),
        vout: 3,
    }
}

/// The vault's funding output at the made-up outpoint: 100,000 sats to `spk`.
fn fund(spk: &[u8]) -> Funding {
    Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
        },
    )
}

fn template(family: Family) -> SpendTemplate {
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    SpendTemplate::new(family, funding(), 100_000, vec![out]).unwrap()
}

fn core(tx: &Transaction, spk: &[u8], amount: u64) -> bool {
    let flags = Flags {
        taproot: false,
        ..Flags::CONSENSUS
    }
    .consensus_bits();
    bitcoinconsensus::verify_with_flags(spk, amount, &serialize(tx), None, 0, flags).is_ok()
}

fn pins_lock(fill: u8) -> PinsLock {
    let layout = test_lengths::pins();
    PinsLock::new(
        layout.clone(),
        derive::fixtures::pins(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

fn legacy_lock(fill: u8) -> LegacyLock {
    let layout = test_lengths::legacy();
    LegacyLock::new(
        layout.clone(),
        derive::fixtures::legacy(&VaultKey([fill; 32]), &layout).unwrap(),
    )
    .unwrap()
}

#[test]
fn a_pins_spend_passes_both_interpreters_and_its_mutations_fail() {
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let found = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .expect("a spend at test lengths");
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let nonce = gate::verify_pins(lock.public(), &f, &signed).unwrap();
    assert_eq!(nonce, nonce_at(&SEED, found.k));
    assert!(core(&signed, &spk, tpl.amount));
    // Every byte of every witness item but the script matters to one interpreter or the other.
    let items: Vec<Vec<u8>> = signed.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    for (i, item) in items.iter().enumerate().take(items.len() - 1) {
        let mut w = items.clone();
        if item.is_empty() {
            w[i] = vec![1];
        } else {
            w[i][item.len() / 2] ^= 0x01;
        }
        let mut t = signed.clone();
        t.input[0].witness = bitcoin::Witness::from_slice(&w);
        let gate_ok = gate::verify_pins(lock.public(), &f, &t).is_ok();
        assert!(!gate_ok, "item {i} changed and the gate still takes it");
        assert!(
            !core(&t, &spk, tpl.amount),
            "item {i} changed and Core still takes it"
        );
    }
    // The openings of this spend do not carry to another nonce: the round's digests move.
    let other = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let mut moved = tpl.tx(&nonce_at(&SEED, found.k + 1));
    moved.input[0].witness = other.input[0].witness.clone();
    assert!(gate::verify_pins(lock.public(), &f, &moved).is_err());
    assert!(!core(&moved, &spk, tpl.amount));
}

#[test]
fn the_pins_signer_refuses_what_it_must_not_publish() {
    let lock = pins_lock(2);
    let tpl = template(Family::Pins);
    let f = fund(&lock.public().script_pubkey());
    let found = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    // An entry twice.
    let mut twice = found.sol.clone();
    twice[1] = twice[0];
    assert!(lock.assemble(&found.tx, &f, &twice).is_err());
    // An entry past the pool.
    let mut past = found.sol.clone();
    past[2].0 = 79;
    assert!(lock.assemble(&found.tx, &f, &past).is_err());
    // The right entries at another nonce's transaction.
    let tx2 = tpl.tx(&nonce_at(&SEED, found.k + 1));
    assert!(lock.assemble(&tx2, &f, &found.sol).is_err());
    // A zero sign is `sign_of`'s "no match", never a sign. Stale selections (this spend's entries, so the pins and
    // the cutoff still pass) at later nonces, every sign zero: where a position misses, a zero would have matched.
    let zeros: Vec<(usize, i8)> = found.sol.iter().map(|(j, _)| (*j, 0)).collect();
    for k in found.k + 1..found.k + 9 {
        let stale = tpl.tx(&nonce_at(&SEED, k));
        assert!(
            lock.assemble(&stale, &f, &zeros).is_err(),
            "zero signs at nonce {k}"
        );
    }
    // One sign zeroed, or any other value, at the spend's own transaction.
    for bad in [0i8, 2, -2, i8::MIN, i8::MAX] {
        let mut one = found.sol.clone();
        one[3].1 = bad;
        assert!(lock.assemble(&found.tx, &f, &one).is_err(), "sign {bad}");
    }
    // A transaction whose solution would leave a forger more than 120 arrangements is passed over: search on until
    // one is seen, and check the signer refuses it.
    let mut seen_cutoff = false;
    for k in 0..400_000u64 {
        let tx = tpl.tx(&nonce_at(&SEED, k));
        if let Some(sol) = raw_solution(&lock, &tx, tpl.amount) {
            if lock.try_tx(&tx, tpl.amount).unwrap().is_none() {
                assert!(lock.assemble(&tx, &f, &sol).is_err());
                seen_cutoff = true;
                break;
            }
        }
    }
    assert!(seen_cutoff, "no solution over the cutoff in the range");
}

/// A solution of distinct entries passing every position, the pins and the cutoff not looked at.
fn raw_solution(lock: &PinsLock, tx: &Transaction, amount: u64) -> Option<Vec<(usize, i8)>> {
    let dig = lock.public().digests(tx, amount).ok()?;
    let table = lock.table();
    let mut sol = Vec::new();
    for (i, d) in lock.public().layout.d.iter().enumerate() {
        let (a, l) = lygos_qsb::predicate::bounds(*d).ok()?;
        let id = lygos_qsb::predicate::lookup(
            &table,
            &lygos_qsb::predicate::distance(&dig[i + 1], &dig[i]),
            &a,
            &l,
        )?;
        sol.push(lygos_qsb::predicate::id_parts(id));
    }
    let mut e: Vec<usize> = sol.iter().map(|x| x.0).collect();
    e.sort_unstable();
    e.dedup();
    let picks = lygos_qsb::pins::picks(79, 4, &sol.iter().map(|x| x.0).collect::<Vec<_>>());
    (e.len() == sol.len() && picks.is_some()).then_some(sol)
}

struct LegacySpend {
    lock: LegacyLock,
    tpl: SpendTemplate,
    found: reference::LegacyFound,
    signed: Transaction,
}

fn legacy_spend(fill: u8) -> LegacySpend {
    let lock = legacy_lock(fill);
    let tpl = template(Family::Legacy);
    let found = reference::legacy(&lock, &tpl, &seed(), 0, 100_000)
        .unwrap()
        .expect("a spend at test lengths");
    let signed = lock
        .assemble(&found.tx, &fund(&lock.public().script), &found.choice)
        .unwrap();
    LegacySpend {
        lock,
        tpl,
        found,
        signed,
    }
}

/// The scriptSig's items, as pushes.
fn items(ss: &[u8]) -> Vec<Vec<u8>> {
    tokenize(ss)
        .unwrap()
        .iter()
        .map(|t| ss[t.pos..t.pos + t.len].to_vec())
        .collect()
}

fn with_items(base: &Transaction, items: &[Vec<u8>]) -> Transaction {
    let mut t = base.clone();
    t.input[0].script_sig = ScriptBuf::from_bytes(items.concat());
    t
}

#[test]
fn a_legacy_spend_passes_both_interpreters_and_its_mutations_fail() {
    let s = legacy_spend(3);
    let amount = s.tpl.amount;
    let f = fund(&s.lock.public().script);
    let nonce = gate::verify_legacy(s.lock.public(), &f, &s.signed).unwrap();
    assert_eq!(nonce, nonce_at(&SEED, s.found.k));
    assert!(core(&s.signed, &s.lock.public().script, amount));
    let it = items(s.signed.input[0].script_sig.as_bytes());
    assert_eq!(it.len(), 57);
    // The spend discloses its own choice, and no other.
    assert!(s.lock.public().discloses(&s.signed, &s.found.choice));
    let mut other = s.found.choice.clone();
    other.subs[0].swap(0, 1);
    assert!(!s.lock.public().discloses(&s.signed, &other));
    let mut other = s.found.choice.clone();
    other.pick[1] = (other.pick[1] + 1) % 3;
    assert!(!s.lock.public().discloses(&s.signed, &other));
    let labels = s.lock.public().witness_labels();
    for i in 0..it.len() {
        let mut w = it.clone();
        let last = w[i].len() - 1;
        if w[i].len() == 1 {
            w[i] = num(i64::from(w[i][0]) - 0x50 + 1); // a small number, one more
        } else {
            w[i][last] ^= 0x01;
        }
        let t = with_items(&s.signed, &w);
        let (gate_ok, core_ok) = (
            gate::verify_legacy(s.lock.public(), &f, &t).is_ok(),
            core(&t, &s.lock.public().script, amount),
        );
        assert!(!gate_ok, "item {i} changed, gate takes it");
        if core_ok && matches!(labels[i], Lab::Mi(_)) && number(&w[i]) > number(&it[i]) {
            // A scalar index above the deepest scalar of its vector is clamped to it (OP_MIN): the same selection,
            // which consensus takes and the gate does not.
            assert!(number(&w[i]) > s.lock.public().limits[&labels[i]]);
            continue;
        }
        assert!(!core_ok, "item {i} changed, Core takes it");
    }
}

#[test]
fn legacy_selection_attacks_are_refused() {
    let s = legacy_spend(4);
    let amount = s.tpl.amount;
    let p = s.lock.public();
    let f = fund(&p.script);
    let labels = p.witness_labels();
    let it = items(s.signed.input[0].script_sig.as_bytes());
    let at = |lab: Lab| labels.iter().position(|x| *x == lab).unwrap();

    // The signer: an entry twice in a subset, across subsets, out of range; a scalar past its vector.
    let c = &s.found.choice;
    let mut twice = c.clone();
    twice.subs[0][1] = twice.subs[0][0];
    assert!(s.lock.assemble(&s.found.tx, &f, &twice).is_err());
    let mut across = c.clone();
    across.subs[1][0] = across.subs[0][0];
    assert!(s.lock.assemble(&s.found.tx, &f, &across).is_err());
    for bad in [0, p.layout.k + 1] {
        let mut out = c.clone();
        out.subs[2][0] = bad;
        assert!(s.lock.assemble(&s.found.tx, &f, &out).is_err());
    }
    let mut far = c.clone();
    far.pick[1] = p.layout.n[1];
    assert!(s.lock.assemble(&s.found.tx, &f, &far).is_err());

    // The script: repetition 2 reuses an entry repetition 1 opened (its opening hashed forward, which anyone can do
    // once the spend is out), pointing its index at that entry's commitment, still on the stack.
    let e = c.subs[0][0];
    let honest_open = &it[at(Lab::Open(2, 0))];
    let forward = bitcoin::hashes::sha256::Hash::hash(&tokenize_data(&it[at(Lab::Open(1, 0))]));
    // Every depth an index can name, past the deepest entry: real depths run past 400.
    for depth in -1..=p.limits[&Lab::Idx(2, 0)] + 10 {
        let mut w = it.clone();
        w[at(Lab::Open(2, 0))] = push(forward.as_byte_array());
        w[at(Lab::Idx(2, 0))] = num(depth);
        let t = with_items(&s.signed, &w);
        assert!(
            !core(&t, &p.script, amount),
            "reusing entry {e} at depth {depth} passes Core"
        );
        assert!(gate::verify_legacy(p, &f, &t).is_err());
    }
    assert_ne!(honest_open, &push(forward.as_byte_array()));

    // An index into another repetition's scalars, and a scalar index past the clamp.
    let honest = number(&it[at(Lab::Mi(1))]);
    for v in [0i64, 1, honest - 1, honest + 1, 120, 300, -1] {
        let mut w = it.clone();
        if v == honest {
            continue;
        }
        w[at(Lab::Mi(1))] = num(v);
        let t = with_items(&s.signed, &w);
        // Above the vector's deepest scalar the index is clamped to it; only then may it pass consensus. The gate
        // takes none of them.
        assert!(
            !core(&t, &p.script, amount) || v > honest,
            "scalar index {v} passes Core"
        );
        assert!(gate::verify_legacy(p, &f, &t).is_err(), "scalar index {v}");
    }
    // A list index past every entry.
    for v in [0i64, 500, 999, -5] {
        let mut w = it.clone();
        w[at(Lab::Idx(3, 1))] = num(v);
        let t = with_items(&s.signed, &w);
        assert!(!core(&t, &p.script, amount), "list index {v} passes Core");
    }

    // Non-canonical encodings. A number with padding: consensus takes it (legacy scripts do not ask for minimal
    // numbers), the gate does not, so a spend it hands out cannot have its txid changed that way.
    let mut w = it.clone();
    let mi = &w[at(Lab::Mi(2))];
    let v = lygos_qsb::script::decode_num(&tokenize_data(mi));
    let mut padded = lygos_qsb::script::encode_num(v);
    padded.push(0x00);
    w[at(Lab::Mi(2))] = push(&padded);
    let t = with_items(&s.signed, &w);
    assert!(
        core(&t, &p.script, amount),
        "consensus takes a padded number in a legacy scriptSig"
    );
    assert!(gate::verify_legacy(p, &f, &t).is_err());
    // T with a padded integer, T with the high s of the same point, and the opening re-encoded: refused by both.
    let t_item = tokenize_data(&it[at(Lab::T(1))]);
    let mut padded_t = t_item.clone();
    padded_t.insert(4, 0x00);
    padded_t[1] += 1;
    padded_t[3] += 1;
    let high_t = high_s(&t_item);
    let sigma = tokenize_data(&it[at(Lab::S(1))]);
    let mut padded_sigma = sigma.clone();
    padded_sigma.insert(4, 0x00);
    padded_sigma[1] += 1;
    padded_sigma[3] += 1;
    for (lab, bytes) in [
        (Lab::T(1), padded_t),
        (Lab::T(1), high_t),
        (Lab::S(1), padded_sigma),
    ] {
        let mut w = it.clone();
        w[at(lab)] = push(&bytes);
        let t = with_items(&s.signed, &w);
        assert!(
            !core(&t, &p.script, amount),
            "{lab:?} re-encoded passes Core"
        );
        assert!(gate::verify_legacy(p, &f, &t).is_err());
    }
    // A pushdata where a direct push belongs.
    let mut w = it.clone();
    let a = tokenize_data(&w[at(Lab::A(0))]);
    let mut pd = vec![0x4c, a.len() as u8];
    pd.extend(&a);
    w[at(Lab::A(0))] = pd;
    let t = with_items(&s.signed, &w);
    assert!(gate::verify_legacy(p, &f, &t).is_err());

    // The openings of the spend at another nonce.
    let moved = with_items(&s.tpl.tx(&nonce_at(&SEED, s.found.k + 1)), &it);
    assert!(!core(&moved, &p.script, amount));
    let _ = LegacyChoice::default();
}

/// The number a pushed item holds.
fn number(pushed: &[u8]) -> i64 {
    let t = tokenize(pushed).unwrap()[0];
    match t.op {
        0x00 => 0,
        0x51..=0x60 => i64::from(t.op) - 0x50,
        0x4f => -1,
        _ => lygos_qsb::script::decode_num(t.data.unwrap()),
    }
}

fn tokenize_data(pushed: &[u8]) -> Vec<u8> {
    tokenize(pushed).unwrap()[0]
        .data
        .unwrap_or_default()
        .to_vec()
}

/// The DER signature `(r, n - s)` with the same hash type.
fn high_s(sig: &[u8]) -> Vec<u8> {
    let int =
        |b: &[u8]| lygos_qsb::u256::U256::from_be_slice(b.strip_prefix(&[0]).unwrap_or(b)).unwrap();
    let len_r = sig[3] as usize;
    let r = int(&sig[4..4 + len_r]);
    let len_s = sig[5 + len_r] as usize;
    let s = int(&sig[6 + len_r..6 + len_r + len_s]).neg_mod();
    lygos_qsb::ec::der(&r, &s, *sig.last().unwrap())
}

#[test]
fn the_gate_reconciles_the_money_with_the_funding() {
    // Legacy: a digest that does not sign the amount, so consensus scripts take a spend of more than the funding
    // holds. The gate reconciles the outputs with the funding and refuses, and so does assemble.
    let s = legacy_spend(5);
    let p = s.lock.public();
    let short = Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(89_999),
            script_pubkey: ScriptBuf::from_bytes(p.script.clone()),
        },
    );
    assert!(core(&s.signed, &p.script, 89_999));
    assert!(gate::verify_legacy(p, &short, &s.signed).is_err());
    assert!(s
        .lock
        .assemble(&s.found.tx, &short, &s.found.choice)
        .is_err());
    // A funding of another script, or at another outpoint.
    let elsewhere = Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        },
    );
    assert!(gate::verify_legacy(p, &elsewhere, &s.signed).is_err());
    let moved = Funding::unverified(
        OutPoint {
            vout: 4,
            ..funding()
        },
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(p.script.clone()),
        },
    );
    assert!(gate::verify_legacy(p, &moved, &s.signed).is_err());
    // An output past the money range.
    let mut rich = s.signed.clone();
    rich.output[0].value = Amount::from_sat(lygos_qsb::spend::MAX_MONEY + 1);
    assert!(gate::verify_legacy(p, &fund(&p.script), &rich).is_err());
    // A dust output: consensus takes it, a relay does not, and neither does the gate's money check. (Changing the
    // output also breaks the signature, so the money check is called on its own here.)
    let mut dusty = s.signed.clone();
    assert!(lygos_qsb::spend::check_value(&dusty, &fund(&p.script)).is_ok());
    dusty.output[0].value = Amount::from_sat(293);
    assert!(lygos_qsb::spend::check_value(&dusty, &fund(&p.script)).is_err());

    // Pins: the same short funding.
    let lock = pins_lock(1);
    let tpl = template(Family::Pins);
    let spk = lock.public().script_pubkey();
    let found = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    let signed = lock.assemble(&found.tx, &fund(&spk), &found.sol).unwrap();
    let short = Funding::unverified(
        funding(),
        TxOut {
            value: Amount::from_sat(89_999),
            script_pubkey: ScriptBuf::from_bytes(spk.clone()),
        },
    );
    assert!(gate::verify_pins(lock.public(), &short, &signed).is_err());

    // A funding read from its transaction names that transaction's txid; a missing output is refused.
    let ftx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(spk),
        }],
    };
    let f = Funding::from_tx(&ftx, 0).unwrap();
    // A template paying dust is refused before any search.
    let mut p2wpkh = vec![0x00, 0x14];
    p2wpkh.extend([0x22; 20]);
    let dust = TxOut {
        value: Amount::from_sat(293),
        script_pubkey: ScriptBuf::from_bytes(p2wpkh),
    };
    assert!(SpendTemplate::new(Family::Pins, funding(), 100_000, vec![dust.clone()]).is_err());
    let floor = TxOut {
        value: Amount::from_sat(294),
        ..dust
    };
    assert!(SpendTemplate::new(Family::Pins, funding(), 100_000, vec![floor]).is_ok());
    assert_eq!(f.outpoint().txid, ftx.compute_txid());
    assert_eq!(f.amount(), 100_000);
    assert!(Funding::from_tx(&ftx, 1).is_err());
}

#[test]
fn a_high_s_legacy_cosignature_passes_consensus_not_the_gate() {
    let s = legacy_spend(3);
    let p = s.lock.public();
    let labels = p.witness_labels();
    let mut w = items(s.signed.input[0].script_sig.as_bytes());
    let at = labels.iter().position(|x| *x == Lab::Cosig).unwrap();
    w[at] = push(&high_s(&tokenize_data(&w[at])));
    let t = with_items(&s.signed, &w);
    assert!(
        core(&t, &p.script, s.tpl.amount),
        "consensus takes a high S"
    );
    assert!(gate::verify_legacy(p, &fund(&p.script), &t).is_err());
}

/// Where position i's group starts in a pins witness (the ordinary signature first, position h - 1's group next,
/// position 0's last before the script), and its length.
fn group(layout: &lygos_qsb::kind::PinsLayout, i: usize) -> (usize, usize) {
    let len = |i: usize| 5 + usize::from(i < layout.pins);
    let h = layout.d.len();
    (1 + (i + 1..h).map(len).sum::<usize>(), len(i))
}

/// A pins witness for `sol` built from the secrets, with no signer's check: what a forger holding the openings could
/// lay out, cutoff or not.
fn raw_witness(fill: u8, lock: &PinsLock, tx: &Transaction, sol: &[(usize, i8)]) -> Vec<Vec<u8>> {
    let layout = &lock.public().layout;
    let secrets = derive::fixtures::pins(&VaultKey([fill; 32]), layout).unwrap();
    let dig = lock.public().digests(tx, 100_000).unwrap();
    let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
    let (idx, tags) = lygos_qsb::pins::picks(layout.n, layout.pins, &entries).unwrap();
    let mut groups = Vec::new();
    for (i, (j, e)) in sol.iter().enumerate() {
        let s = &secrets.scalars[*j];
        let (t, a, b) = lygos_qsb::predicate::items(&dig[i + 1], &dig[i], s, *e)
            .unwrap()
            .unwrap();
        let mut g = Vec::new();
        if i < layout.pins {
            let tag = derive::opening(&secrets.scalars[tags[i]]);
            g.push(
                bitcoin::hashes::sha256::Hash::hash(&tag)
                    .to_byte_array()
                    .to_vec(),
            );
        }
        g.extend([
            t,
            a.to_vec(),
            derive::opening(s),
            b.to_vec(),
            lygos_qsb::script::encode_num(i64::try_from(idx[i]).unwrap()),
        ]);
        groups.push(g);
    }
    let mut w = vec![lygos_qsb::ec::sign(&secrets.key, dig.last().unwrap()).unwrap()];
    for g in groups.into_iter().rev() {
        w.extend(g);
    }
    w.push(lock.public().script.clone());
    w
}

#[test]
fn a_pins_witness_over_the_cutoff_passes_consensus_not_the_gate() {
    let fill = 2;
    let lock = pins_lock(fill);
    let tpl = template(Family::Pins);
    let spk = lock.public().script_pubkey();
    for k in 0..400_000u64 {
        let tx = tpl.tx(&nonce_at(&SEED, k));
        let Some(sol) = raw_solution(&lock, &tx, tpl.amount) else {
            continue;
        };
        if lock.try_tx(&tx, tpl.amount).unwrap().is_some() {
            continue;
        }
        let mut t = tx.clone();
        t.input[0].witness = bitcoin::Witness::from_slice(&raw_witness(fill, &lock, &tx, &sol));
        assert!(
            core(&t, &spk, tpl.amount),
            "consensus takes the over-cutoff witness"
        );
        let err = gate::verify_pins(lock.public(), &fund(&spk), &t).unwrap_err();
        assert!(err.to_string().contains("arrangements"), "{err}");
        return;
    }
    panic!("no solution over the cutoff in the range");
}

#[test]
fn reused_and_mixed_openings_are_refused_on_script() {
    // Pins. C2: position 1 shows position 0's opening (its commitment already taken from the pool), at every index.
    let fill = 1;
    let lock = pins_lock(fill);
    let tpl = template(Family::Pins);
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let a = reference::pins(&lock, &tpl, &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    let signed = lock.assemble(&a.tx, &f, &a.sol).unwrap();
    let w: Vec<Vec<u8>> = signed.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    let layout = &lock.public().layout;
    let (g0, _) = group(layout, 0);
    let (g1, n1) = group(layout, 1);
    let op = |g: usize| g + 3; // pinned positions: tag, T, A, opening, B, index
    for ix in 0..=79i64 {
        let mut m = w.clone();
        m[op(g1)] = w[op(g0)].clone();
        m[g1 + n1 - 1] = lygos_qsb::script::encode_num(ix);
        let mut t = signed.clone();
        t.input[0].witness = bitcoin::Witness::from_slice(&m);
        assert!(!core(&t, &spk, tpl.amount), "C2 at index {ix} passes Core");
        assert!(gate::verify_pins(lock.public(), &f, &t).is_err());
    }
    // C1: each position's group from an independently solved round at a later nonce.
    let b = reference::pins(&lock, &tpl, &seed(), a.k + 1, 1_000_000)
        .unwrap()
        .unwrap();
    let other = lock.assemble(&b.tx, &f, &b.sol).unwrap();
    let wb: Vec<Vec<u8>> = other.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    for i in 0..layout.d.len() {
        let (g, n) = group(layout, i);
        let mut m = w.clone();
        m[g..g + n].clone_from_slice(&wb[g..g + n]);
        let mut t = signed.clone();
        t.input[0].witness = bitcoin::Witness::from_slice(&m);
        assert!(
            !core(&t, &spk, tpl.amount),
            "position {i} mixed passes Core"
        );
        assert!(gate::verify_pins(lock.public(), &f, &t).is_err());
    }

    // Legacy. C2: repetition 1 opens its first entry twice, the second index at every depth.
    let s = legacy_spend(6);
    let p = s.lock.public();
    let f = fund(&p.script);
    let labels = p.witness_labels();
    let at = |lab: Lab| labels.iter().position(|x| *x == lab).unwrap();
    let it = items(s.signed.input[0].script_sig.as_bytes());
    for depth in -1..=p.limits[&Lab::Idx(1, 1)] + 10 {
        for with_key in [false, true] {
            let mut w = it.clone();
            w[at(Lab::Open(1, 1))] = it[at(Lab::Open(1, 0))].clone();
            if with_key {
                w[at(Lab::Pub(1, 1))] = it[at(Lab::Pub(1, 0))].clone();
            }
            w[at(Lab::Idx(1, 1))] = num(depth);
            let t = with_items(&s.signed, &w);
            assert!(
                !core(&t, &p.script, s.tpl.amount),
                "C2 at depth {depth} passes Core"
            );
            assert!(gate::verify_legacy(p, &f, &t).is_err());
        }
    }
    // C1: a repetition's items from an independently solved spend at a later nonce.
    let later = reference::legacy(&s.lock, &s.tpl, &seed(), s.found.k + 1, 100_000)
        .unwrap()
        .unwrap();
    let other = s.lock.assemble(&later.tx, &f, &later.choice).unwrap();
    let ib = items(other.input[0].script_sig.as_bytes());
    for rep in 0..4usize {
        let mut w = it.clone();
        for (n, lab) in labels.iter().enumerate() {
            let mine = match lab {
                Lab::Mi(i)
                | Lab::S(i)
                | Lab::T(i)
                | Lab::A(i)
                | Lab::B(i)
                | Lab::Pub(i, _)
                | Lab::Open(i, _)
                | Lab::Idx(i, _) => *i == rep,
                _ => false,
            };
            if mine {
                w[n] = ib[n].clone();
            }
        }
        let t = with_items(&s.signed, &w);
        assert!(
            !core(&t, &p.script, s.tpl.amount),
            "repetition {rep} mixed passes Core"
        );
        assert!(gate::verify_legacy(p, &f, &t).is_err());
    }
}

/// One script of each standard destination a spend may pay.
fn destinations() -> Vec<(&'static str, ScriptBuf)> {
    let (h20, h32) = ([0x33u8; 20], [0x44u8; 32]);
    let with =
        |head: &[u8], body: &[u8], tail: &[u8]| ScriptBuf::from_bytes([head, body, tail].concat());
    vec![
        ("p2wpkh", with(&[0x00, 0x14], &h20, &[])),
        ("p2wsh", with(&[0x00, 0x20], &h32, &[])),
        ("p2tr", with(&[0x51, 0x20], &h32, &[])),
        ("p2pkh", with(&[0x76, 0xa9, 0x14], &h20, &[0x88, 0xac])),
        ("p2sh", with(&[0xa9, 0x14], &h20, &[0x87])),
    ]
}

#[test]
fn each_standard_destination_passes_template_and_gate() {
    let pins = pins_lock(1);
    let legacy = legacy_lock(1);
    for (name, spk) in destinations() {
        let out = TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: spk,
        };
        let tpl = SpendTemplate::new(Family::Pins, funding(), 100_000, vec![out.clone()])
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let f = fund(&pins.public().script_pubkey());
        let found = reference::pins(&pins, &tpl, &seed(), 0, 1_000_000)
            .unwrap()
            .unwrap();
        let signed = pins.assemble(&found.tx, &f, &found.sol).unwrap();
        gate::verify_pins(pins.public(), &f, &signed).unwrap_or_else(|e| panic!("{name}: {e}"));

        let tpl = SpendTemplate::new(Family::Legacy, funding(), 100_000, vec![out]).unwrap();
        let f = fund(&legacy.public().script);
        let found = reference::legacy(&legacy, &tpl, &seed(), 0, 100_000)
            .unwrap()
            .unwrap();
        let signed = legacy.assemble(&found.tx, &f, &found.choice).unwrap();
        gate::verify_legacy(legacy.public(), &f, &signed).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a_sigop_heavy_payment_is_refused_by_template_and_gate() {
    use lygos_qsb::spend::{check_shape, check_value, MAX_BLOCK_SIGOPS_COST};
    // 1,000 OP_CHECKMULTISIGs: above dust and light, yet a sigop cost of 80,000 (each counts 20, times 4), a whole
    // block's budget. Consensus scripts never run an output's script, so only these checks see it.
    let heavy = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0xae; 1_000]),
    };
    assert!(heavy.value >= heavy.script_pubkey.minimal_non_dust());
    for family in [Family::Pins, Family::Legacy] {
        assert!(SpendTemplate::new(family, funding(), 100_000, vec![heavy.clone()]).is_err());
    }
    // Other nonstandard payments: bare multisig, a witness program of another version, a bare OP_TRUE.
    for spk in [
        [&[0x51, 0x21][..], &[0x02; 33], &[0x51, 0xae]].concat(),
        [&[0x52, 0x20][..], &[0x44; 32]].concat(),
        vec![0x51],
    ] {
        let out = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(spk),
        };
        assert!(SpendTemplate::new(Family::Pins, funding(), 100_000, vec![out]).is_err());
    }

    // The gates, on a signed spend with the payment swapped (the signature breaks too, but the gate refuses on the
    // payment first), and each check on its own: the destination rule and, past it, the sigop count.
    let s = legacy_spend(5);
    let p = s.lock.public();
    let f = fund(&p.script);
    let mut tx = s.signed.clone();
    tx.output[0] = heavy.clone();
    assert_eq!(tx.total_sigop_cost(|_| None), MAX_BLOCK_SIGOPS_COST);
    assert!(matches!(
        gate::verify_legacy(p, &f, &tx),
        Err(lygos_qsb::QsbError::Shape(_))
    ));
    assert!(check_shape(&tx, Family::Legacy, funding()).is_err());
    let err = check_value(&tx, &f).unwrap_err().to_string();
    assert!(err.contains("sigop"), "{err}");

    let lock = pins_lock(1);
    let spk = lock.public().script_pubkey();
    let f = fund(&spk);
    let found = reference::pins(&lock, &template(Family::Pins), &seed(), 0, 1_000_000)
        .unwrap()
        .unwrap();
    let signed = lock.assemble(&found.tx, &f, &found.sol).unwrap();
    let mut tx = signed.clone();
    tx.output[0] = heavy;
    assert!(matches!(
        gate::verify_pins(lock.public(), &f, &tx),
        Err(lygos_qsb::QsbError::Shape(_))
    ));
    let err = check_value(&tx, &f).unwrap_err().to_string();
    assert!(err.contains("sigop"), "{err}");
    // The honest spends sit far below the relay limit.
    assert!(check_value(&signed, &f).is_ok());
    assert!(check_value(&s.signed, &fund(&p.script)).is_ok());
}

/// A legacy partial spend: the rest goes into a new legacy vault of the same seed, its bare script an output of the
/// spend. The template, the search, the signer and the gate take it only at the output named as the new vault; a
/// SegWit spend, an unnamed bare output, or a named output that can't be a vault's are refused.
#[test]
fn a_legacy_spend_pays_a_new_legacy_vault_only_where_named() {
    let lock = legacy_lock(7);
    let rest = legacy_lock(8);
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let pay = TxOut {
        value: Amount::from_sat(20_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    let vault = TxOut {
        value: Amount::from_sat(70_000),
        script_pubkey: ScriptBuf::from_bytes(rest.public().script.clone()),
    };
    let outputs = vec![pay.clone(), vault.clone()];
    assert!(lygos_qsb::spend::is_vault_output(&vault.script_pubkey));
    assert!(SpendTemplate::new(Family::Legacy, funding(), 100_000, outputs.clone()).is_err());
    assert!(
        SpendTemplate::new_paying(Family::Pins, funding(), 100_000, outputs.clone(), Some(1))
            .is_err()
    );
    assert!(SpendTemplate::new_paying(
        Family::Legacy,
        funding(),
        100_000,
        outputs.clone(),
        Some(0)
    )
    .is_err());
    assert!(SpendTemplate::new_paying(
        Family::Legacy,
        funding(),
        100_000,
        outputs.clone(),
        Some(2)
    )
    .is_err());
    let tpl =
        SpendTemplate::new_paying(Family::Legacy, funding(), 100_000, outputs, Some(1)).unwrap();
    assert_eq!(tpl.vault(), Some(1));
    let f = fund(&lock.public().script);
    let found = reference::legacy(&lock, &tpl, &seed(), 0, 100_000)
        .unwrap()
        .expect("a spend at test lengths");
    assert_eq!(found.tx.output[1], vault);
    assert!(lock.check(&found.tx, &f, &found.choice).is_err());
    lock.check_paying(&found.tx, &f, &found.choice, Some(1))
        .unwrap();
    assert!(lock.assemble(&found.tx, &f, &found.choice).is_err());
    let signed = lock
        .assemble_paying(&found.tx, &f, &found.choice, Some(1))
        .unwrap();
    assert!(core(&signed, &lock.public().script, 100_000));
    gate::verify_legacy_paying(lock.public(), &f, &signed, Some(1)).unwrap();
    assert!(gate::verify_legacy(lock.public(), &f, &signed).is_err());
    assert!(gate::verify_legacy_paying(lock.public(), &f, &signed, Some(0)).is_err());

    // An OP_RETURN, an empty script and one past the script size limit are never a vault.
    for bad in [
        ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]),
        ScriptBuf::new(),
        ScriptBuf::from_bytes(vec![0x51; 10_001]),
    ] {
        assert!(!lygos_qsb::spend::is_vault_output(&bad));
        let out = TxOut {
            value: Amount::from_sat(70_000),
            script_pubkey: bad,
        };
        assert!(SpendTemplate::new_paying(
            Family::Legacy,
            funding(),
            100_000,
            vec![pay.clone(), out],
            Some(1)
        )
        .is_err());
    }
}
