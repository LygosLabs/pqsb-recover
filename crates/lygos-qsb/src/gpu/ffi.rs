//! The C ABI between this crate (inside the app's Rust static library) and a GPU backend the app links beside it.
//! The header the backend compiles against is `apps/mobile/modules/pqsb-metal/ios/lqsb_gpu.h`; the two must agree
//! field for field (docs/business-logic/quantum-vault-gpu.md).
//!
//! The app registers its backend once (`lqsb_gpu_register`), from native code, at start. The search then calls the
//! backend's `scan` on the search thread with the job bytes, the table and a buffer for hit records, all owned by
//! Rust and valid for that call only. The backend calls `stop` between its dispatches (Rust's cancel) and
//! `progress` with the tries each dispatch made. Nothing in this ABI passes through JavaScript.

#![allow(
    unsafe_code,
    reason = "the C ABI: raw pointers and function pointers from the app's native backend"
)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use super::{RwLock, TABLE_VERSION};
use crate::job::HIT_LEN;
use crate::search::Control;
use crate::QsbError;

/// The range was scanned to its end: `next == to`.
pub const STATUS_DONE: u32 = 0;
/// The backend stopped early (Rust's cancel, or its own pause): `[from, next)` was scanned.
pub const STATUS_STOPPED: u32 = 1;
/// A dispatch found more candidates than it could hold: `[from, next)` was scanned and its hits returned;
/// `[next, cpu_to)` must be scanned on the CPU; the backend may be called again from `cpu_to`.
pub const STATUS_OVERFLOW: u32 = 2;
/// The backend cannot run (no device, a kernel that did not build, a lost device): `[from, next)` was scanned and
/// the rest of the range goes to the CPU.
pub const STATUS_UNAVAILABLE: u32 = 3;
/// Non-zero host C ABI tag required in [`LqsbGpuBackend::abi_version`]. Covers the 3-argument `progress` callback;
/// pre-v4 hosts zeroed this field (`reserved = 0`) and are refused even if they echo [`TABLE_VERSION`].
pub const HOST_ABI_VERSION: u32 = 4;

/// One call's arguments. Pointers are Rust's and valid for the call only.
#[repr(C)]
#[derive(Debug)]
pub struct LqsbScanRequest {
    /// The job bytes (docs/business-logic/quantum-vault-search.md).
    pub job: *const u8,
    /// Their length.
    pub job_len: usize,
    /// The GPU table ([`super::table`]).
    pub table: *const u8,
    /// Its length.
    pub table_len: usize,
    /// The job's mode, 1 to 5.
    pub mode: u32,
    /// Tries one GPU thread makes in a row (1, or the subset run).
    pub per_thread: u32,
    /// The first index.
    pub from: u64,
    /// One past the last index.
    pub to: u64,
    /// Room for `hits_cap` hit records of [`HIT_LEN`] (24) bytes.
    pub hits: *mut u8,
    /// Records `hits` holds.
    pub hits_cap: usize,
    /// Passed back to `stop` and `progress`.
    pub control: *const c_void,
    /// Non-zero when Rust asks the backend to stop.
    pub stop: Option<unsafe extern "C" fn(*const c_void) -> u8>,
    /// Count tries done and candidates produced by one completed dispatch.
    pub progress: Option<unsafe extern "C" fn(*const c_void, u64, u64)>,
}

/// One call's answer.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct LqsbScanResult {
    /// One of the `STATUS_` values (the backend also returns it).
    pub status: u32,
    /// Zero.
    pub reserved: u32,
    /// Records written to `hits`.
    pub n_hits: u64,
    /// The first index not scanned.
    pub next: u64,
    /// With [`STATUS_OVERFLOW`]: the end of the range the CPU must scan.
    pub cpu_to: u64,
}

/// The backend's scan function.
pub type ScanFn =
    unsafe extern "C" fn(*mut c_void, *const LqsbScanRequest, *mut LqsbScanResult) -> u32;

/// A backend, as the app registers it.
#[repr(C)]
#[derive(Debug)]
pub struct LqsbGpuBackend {
    /// The backend's own state, passed back to `scan` and `release`.
    pub ctx: *mut c_void,
    /// The table layout and dispatch ABI its kernel implements; must be [`TABLE_VERSION`].
    pub table_version: u32,
    /// Host C ABI tag; must be [`HOST_ABI_VERSION`] (non-zero, so pre-v4 hosts that zeroed `reserved` are refused).
    pub abi_version: u32,
    /// Scan a range.
    pub scan: Option<ScanFn>,
    /// Called once when Rust lets go of the backend (unregistered or replaced, and no scan running).
    pub release: Option<unsafe extern "C" fn(*mut c_void)>,
}

struct Inner {
    ctx: *mut c_void,
    scan: ScanFn,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
}

// SAFETY: the backend's contract (lqsb_gpu.h) is that `scan` may be called from any thread, and that `ctx` stays
// valid until `release`.
unsafe impl Send for Inner {}
// SAFETY: as above; Rust never touches `ctx` itself.
unsafe impl Sync for Inner {}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            // SAFETY: the last reference is gone, so no scan is running; the backend gave us `ctx` for this.
            unsafe { release(self.ctx) };
        }
    }
}

/// A registered backend; clones share it.
#[derive(Clone)]
pub struct Backend(Arc<Inner>);

static REGISTERED: RwLock<Option<Backend>> = RwLock::new(None);

/// What a backend's `stop` and `progress` callbacks reach: the search's [`Control`], or an engine that drives the
/// backend beside other work ([`super::Combined`]) and stops it on its own terms.
pub(super) trait Watch: Sync {
    /// Whether the backend should stop submitting (polled between dispatches).
    fn stop(&self) -> bool;
    /// One completed dispatch's tries and candidate count.
    fn progress(&self, tries: u64, hits: u64);
}

impl Watch for Control {
    fn stop(&self) -> bool {
        self.is_cancelled()
    }

    fn progress(&self, tries: u64, _hits: u64) {
        self.add_done(tries);
    }
}

unsafe extern "C" fn stop_of(watch: *const c_void) -> u8 {
    // A backend that passes anything but the control it was given is told to stop.
    if watch.is_null() {
        return 1;
    }
    // SAFETY: `watch` is the `&&dyn Watch` `Backend::scan` passed, alive for the call.
    let w = unsafe { *watch.cast::<&dyn Watch>() };
    u8::from(w.stop())
}

unsafe extern "C" fn progress_of(watch: *const c_void, tries: u64, hits: u64) {
    if watch.is_null() {
        return;
    }
    // SAFETY: as in `stop_of`.
    let w = unsafe { *watch.cast::<&dyn Watch>() };
    w.progress(tries, hits);
}

impl Backend {
    /// A backend from its C description.
    ///
    /// # Safety
    /// `b.ctx` and `b.scan` must follow lqsb_gpu.h's contract until `b.release` is called.
    pub unsafe fn from_c(b: &LqsbGpuBackend) -> Result<Self, QsbError> {
        if b.abi_version != HOST_ABI_VERSION {
            return Err(QsbError::Job(format!(
                "a GPU host for C ABI version {}, not {HOST_ABI_VERSION}",
                b.abi_version
            )));
        }
        if b.table_version != TABLE_VERSION {
            return Err(QsbError::Job(format!(
                "a GPU kernel for table version {}, not {TABLE_VERSION}",
                b.table_version
            )));
        }
        let scan = b
            .scan
            .ok_or_else(|| QsbError::Job("a GPU backend without scan".into()))?;
        Ok(Self(Arc::new(Inner {
            ctx: b.ctx,
            scan,
            release: b.release,
        })))
    }

    /// One call: scan `[from, to)` of the job, hit records into `hits`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one call's buffers and range, as the C ABI has them"
    )]
    pub(super) fn scan(
        &self,
        job: &[u8],
        table: &[u8],
        mode: u32,
        from: u64,
        to: u64,
        hits: &mut [u8],
        watch: &dyn Watch,
    ) -> LqsbScanResult {
        let per_thread = if mode == crate::job::MODE_LEGACY_SUBSET {
            super::SUBSET_RUN
        } else {
            1
        };
        let req = LqsbScanRequest {
            job: job.as_ptr(),
            job_len: job.len(),
            table: table.as_ptr(),
            table_len: table.len(),
            mode,
            per_thread,
            from,
            to,
            hits: hits.as_mut_ptr(),
            hits_cap: hits.len() / HIT_LEN,
            // A thin pointer to the (fat) `&dyn Watch` on this stack frame, alive for the call.
            control: std::ptr::from_ref(&watch).cast(),
            stop: Some(stop_of),
            progress: Some(progress_of),
        };
        let mut out = LqsbScanResult {
            status: STATUS_UNAVAILABLE,
            next: from,
            ..LqsbScanResult::default()
        };
        // SAFETY: every pointer in `req` is valid for the call (borrowed above); the contract of `from_c` covers
        // the backend.
        let status = unsafe { (self.0.scan)(self.0.ctx, &raw const req, &raw mut out) };
        out.status = status;
        out
    }
}

/// Register a backend from Rust (the macOS harness does; the app goes through `lqsb_gpu_register`).
///
/// # Safety
/// As [`Backend::from_c`].
pub unsafe fn register(b: &LqsbGpuBackend) -> Result<(), QsbError> {
    // SAFETY: passed on to the caller.
    let backend = unsafe { Backend::from_c(b)? };
    let old = REGISTERED
        .write()
        .map_err(|_| QsbError::Job("the GPU registry is poisoned".into()))?
        .replace(backend);
    // Out of the lock: the old backend's `release` may call back into the registry.
    drop(old);
    Ok(())
}

/// Forget the registered backend; it is released once no scan holds it.
pub fn unregister() {
    let old = REGISTERED.write().ok().and_then(|mut slot| slot.take());
    // Out of the lock, as in `register`.
    drop(old);
}

/// The device's thermal state as the app last reported it (`NSProcessInfoThermalState`: 0 nominal, 1 fair,
/// 2 serious, 3 critical). [`super::Combined`]'s CPU workers read it: serious halves their duty, critical stops them.
pub(super) static THERMAL: AtomicU8 = AtomicU8::new(0);

/// The thermal state the app reported last.
pub fn thermal() -> u8 {
    THERMAL.load(Ordering::Relaxed)
}

/// The backend registered now.
pub fn registered() -> Option<Backend> {
    REGISTERED.read().ok().and_then(|s| s.clone())
}

/// Register the app's GPU backend. 0 on success; -1 for a null pointer; -2 for a backend Rust refuses (another table
/// version, no scan). Replaces any backend registered before.
///
/// # Safety
/// `backend` points to a valid `LqsbGpuBackend` that follows lqsb_gpu.h's contract.
#[no_mangle]
pub unsafe extern "C" fn lqsb_gpu_register(backend: *const LqsbGpuBackend) -> i32 {
    // SAFETY: checked for null; the caller vouches for the rest.
    let Some(b) = (unsafe { backend.as_ref() }) else {
        return -1;
    };
    // SAFETY: as above.
    match unsafe { register(b) } {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Run a backend on a fixed job of modes 1, 2, 3 and 5 before it is registered, and compare its candidates with the
/// CPU's. Mode 4 is retired, and a backend may leave it to the CPU. 0 when every one agrees; -1 for a null pointer; -2 for a backend Rust refuses; -3 for a wrong or missing
/// answer. Blocks for the dispatches. Never calls `release`.
///
/// # Safety
/// As [`lqsb_gpu_register`], for the length of the call.
#[no_mangle]
pub unsafe extern "C" fn lqsb_gpu_check(backend: *const LqsbGpuBackend) -> i32 {
    // SAFETY: checked for null; the caller vouches for the rest.
    let Some(b) = (unsafe { backend.as_ref() }) else {
        return -1;
    };
    let borrowed = LqsbGpuBackend {
        release: None,
        ..*b
    };
    // SAFETY: as above; the backend is dropped before this returns.
    match unsafe { Backend::from_c(&borrowed) } {
        Ok(backend) => match super::answers(backend) {
            Ok(true) => 0,
            _ => -3,
        },
        Err(_) => -2,
    }
}

/// Forget the registered backend.
#[no_mangle]
pub extern "C" fn lqsb_gpu_unregister() {
    unregister();
}

/// The device's thermal state (`NSProcessInfoThermalState`, 0 to 3; larger values count as 3), for the CPU side of
/// the search. The app calls it at start and on every change, beside the GPU backend's own setter.
#[no_mangle]
pub extern "C" fn lqsb_gpu_set_thermal(state: u32) {
    THERMAL.store(u8::try_from(state.min(3)).unwrap_or(3), Ordering::Relaxed);
}

/// The table layout version this library writes.
#[no_mangle]
pub extern "C" fn lqsb_gpu_table_version() -> u32 {
    TABLE_VERSION
}

/// The Metal kernel's source (UTF-8, not NUL-terminated); its length in `*len`. Static.
///
/// # Safety
/// `len` is null or points to writable memory.
#[no_mangle]
pub unsafe extern "C" fn lqsb_metal_source(len: *mut usize) -> *const u8 {
    // SAFETY: checked for null; the caller vouches for the rest.
    if let Some(l) = unsafe { len.as_mut() } {
        *l = super::METAL_SOURCE.len();
    }
    super::METAL_SOURCE.as_ptr()
}
