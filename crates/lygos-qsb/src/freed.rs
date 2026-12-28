//! The unit tests' allocator: on the thread that arms it, it reads every block as it is freed and counts those that
//! still hold a watched byte pattern, so a test can show that a secret-derived buffer is wiped before it is freed.
//! (`tests/wipe.rs` does the same for the public API from outside the crate.)

#![allow(
    unsafe_code,
    reason = "a test allocator that reads each block before it frees it"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};

thread_local! {
    static NEEDLE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

struct Watch;

// SAFETY: every call goes straight to `System`; `dealloc` only reads the block it is handed, which is live and
// `layout.size()` bytes long until `System.dealloc` returns.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            // Disarmed while it looks, so nothing here counts itself.
            ARMED.set(false);
            // SAFETY: the block is live and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let hit = NEEDLE.with_borrow(|n| {
                !n.is_empty() && block.windows(n.len()).any(|w| w == n.as_slice())
            });
            if hit {
                FOUND.set(FOUND.get() + 1);
            }
            ARMED.set(true);
        }
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Watch = Watch;

/// The blocks `f` frees on this thread that still hold `needle`.
pub(crate) fn holding(needle: &[u8], f: impl FnOnce()) -> usize {
    NEEDLE.with_borrow_mut(|n| {
        n.clear();
        n.extend_from_slice(needle);
    });
    FOUND.set(0);
    ARMED.set(true);
    f();
    ARMED.set(false);
    FOUND.get()
}
