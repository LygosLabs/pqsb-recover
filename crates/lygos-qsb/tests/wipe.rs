//! Secret temporaries leave no copy on the heap. This test binary's allocator reads every block as it is freed and
//! counts the blocks still holding a scalar's bytes: a commitment hashes the scalar's opening, and the window check
//! and the signed table sort the signed scalars, and none of them may free such a block unwiped.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    unsafe_code,
    reason = "a test allocator that reads each block before it frees it"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use lygos_qsb::derive::{self, VaultKey};
use lygos_qsb::kind::test_lengths;
use lygos_qsb::predicate;
use lygos_qsb::u256::U256;
use zeroize::Zeroizing;

const NEEDLE: usize = 16;
const NEEDLES: usize = 4;

static ARMED: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);
static WATCH: [[AtomicU8; NEEDLE]; NEEDLES] =
    [const { [const { AtomicU8::new(0) }; NEEDLE] }; NEEDLES];

struct Watch;

// SAFETY: every call goes straight to `System`; `dealloc` only reads the block it is handed, which is live and
// `layout.size()` bytes long until `System.dealloc` returns.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: the block is live and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            for watch in &WATCH {
                let mut needle = [0u8; NEEDLE];
                for (n, w) in needle.iter_mut().zip(watch) {
                    *n = w.load(Ordering::SeqCst);
                }
                if block.windows(NEEDLE).any(|w| w == needle) {
                    FOUND.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Watch = Watch;

/// The watch is process-wide: one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Watch for `s` and `-s`: half of each one's big-endian bytes (as a DER opening holds them) and half of its limbs
/// as they sit in memory (as a `Vec<U256>` holds them).
fn watch(s: &U256) {
    let neg = s.neg_mod();
    let mem = |v: &U256| -> [u8; NEEDLE] {
        let mut b = [0u8; NEEDLE];
        b[..8].copy_from_slice(&v.0[1].to_ne_bytes());
        b[8..].copy_from_slice(&v.0[2].to_ne_bytes());
        b
    };
    let be = |v: &U256| -> [u8; NEEDLE] { v.to_be_bytes()[16..].try_into().unwrap() };
    for (w, needle) in WATCH.iter().zip([be(s), be(&neg), mem(s), mem(&neg)]) {
        for (a, n) in w.iter().zip(needle) {
            a.store(n, Ordering::SeqCst);
        }
    }
}

/// The unwiped blocks holding a watched scalar that `f` frees.
fn freed_with_secrets(f: impl FnOnce()) -> usize {
    FOUND.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    f();
    ARMED.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::SeqCst)
}

#[test]
fn secret_temporaries_are_wiped_before_they_are_freed() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let layout = test_lengths::pins();
    let secrets = derive::fixtures::pins(&VaultKey([7; 32]), &layout).unwrap();
    let scalars = &secrets.scalars;
    let s = scalars[0];
    watch(&s);
    let d_max = layout.d.iter().copied().max().unwrap();
    // The commitments hash the opening `DER(r, s)`.
    assert_eq!(
        freed_with_secrets(|| {
            std::hint::black_box(derive::legacy_scalar_commitment(&s));
            std::hint::black_box(derive::pins_commitment(&s));
        }),
        0,
        "a commitment freed a copy of its scalar's opening"
    );
    // The window check sorts all 2N signed scalars.
    assert_eq!(
        freed_with_secrets(|| predicate::check_windows(scalars, d_max).unwrap()),
        0,
        "the window check freed the signed scalars"
    );
    // The signed table (kept by its caller in a wiping owner) is sorted with no scratch.
    assert_eq!(
        freed_with_secrets(|| drop(Zeroizing::new(predicate::signed_table(scalars)))),
        0,
        "sorting the signed table freed a scratch copy"
    );
    // The opening the lock keeps: its one buffer, wiped by its owner.
    assert_eq!(
        freed_with_secrets(|| drop(Zeroizing::new(derive::opening(&s)))),
        0,
        "an opening left a copy behind"
    );
    // The watch itself sees an unwiped copy.
    assert!(freed_with_secrets(|| drop(std::hint::black_box(derive::opening(&s)))) > 0);
}

/// A job's bytes carry its signed scalars. A legacy-124 subset job runs past the writer's first buffer, and growing it
/// must not leave a copy of the scalars in the buffer it leaves; nor may the job's id, which encodes it again.
#[test]
fn job_bytes_leave_no_copy_of_the_scalars_behind() {
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};
    use lygos_qsb::job;
    use lygos_qsb::kind::{Family, Layout, LockKind};
    use lygos_qsb::legacy::LegacyLock;
    use lygos_qsb::spend::SpendTemplate;

    let Layout::Legacy(layout) = LockKind::Legacy124.layout() else {
        unreachable!()
    };
    let lock = LegacyLock::new(
        layout.clone(),
        derive::fixtures::legacy(&VaultKey([9; 32]), &layout).unwrap(),
    )
    .unwrap();
    let mut spk = vec![0x00, 0x14];
    spk.extend([0x22; 20]);
    let out = TxOut {
        value: Amount::from_sat(90_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    let funding = OutPoint {
        txid: Txid::from_byte_array([0x11; 32]),
        vout: 3,
    };
    let tpl = SpendTemplate::new(Family::Legacy, funding, 100_000, vec![out]).unwrap();
    let (j, _) = job::legacy_subset_job(&lock, &tpl.tx(&[5; 32]), 1, &[]).unwrap();
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let len = j.to_bytes().len();
    assert!(len > 16_384, "a job of {len} bytes fits the first buffer");
    // The first and the last key: the first is written before any growth, the last may be.
    for k in [j.keys[0], j.keys[j.keys.len() - 1]] {
        watch(&k);
        assert_eq!(
            freed_with_secrets(|| {
                drop(std::hint::black_box(j.to_bytes()));
                std::hint::black_box(j.id());
            }),
            0,
            "serializing the job freed a copy of its scalars"
        );
    }
}
