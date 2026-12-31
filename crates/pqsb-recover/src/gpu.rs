//! Cross-platform GPU acceleration management for PQSB spend grinding.
//!
//! - On macOS, initializes, ABI-probes (TV7 + `lqsb_gpu_check` GPU-vs-CPU parity), and
//!   registers the vendored Apple Metal compute backend (`LQSBMetal.m`) with `lygos_qsb::gpu`,
//!   enabling combined CPU + Metal work-stealing searches.
//! - On Linux and Windows when built with `--features vulkan`, dynamically loads
//!   `libvulkan.so.1` / `vulkan-1.dll`, runs the mode 0 TV7 ABI probe and `lqsb_gpu_check`
//!   GPU-vs-CPU parity verification via `Vulkan.cpp`, and registers the backend for combined
//!   CPU + Vulkan searches.
//! - On default Linux/Windows builds (without `--features vulkan`) or other
//!   platforms, reports [`GpuStatus::UnsupportedPlatform`] with zero `unsafe` code.

use serde::{Deserialize, Serialize};

/// Status of GPU acceleration for the current process or diagnostic probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GpuStatus {
    /// A GPU backend was initialized, ABI-probed, and registered with `lygos-qsb`.
    Active { backend: String, device: String },
    /// GPU acceleration was explicitly disabled by `--no-gpu`.
    DisabledByFlag,
    /// GPU acceleration is supported on this OS, but initialization or ABI probing
    /// failed; signing automatically falls back to CPU-only execution.
    Unavailable { reason: String },
    /// No GPU backend is supported on this platform (CPU-only execution).
    UnsupportedPlatform,
}

impl GpuStatus {
    /// Human-readable one-line summary of the GPU status.
    pub fn label(&self) -> String {
        match self {
            Self::Active { backend, device } => format!("{backend} ({device})"),
            Self::DisabledByFlag => "disabled (--no-gpu)".to_owned(),
            Self::Unavailable { reason } => format!("unavailable ({reason})"),
            Self::UnsupportedPlatform => "not supported on this platform (CPU only)".to_owned(),
        }
    }
}

/// Active GPU runtime guard.
///
/// Hold this value alive across PQSB spend execution so `lygos_qsb::gpu::engine`
/// can dispatch work to the registered GPU backend. Dropping `GpuSession`
/// unregisters the backend, drains any in-flight GPU work (wiping device buffers),
/// and releases native handles.
#[derive(Debug)]
pub struct GpuSession {
    status: GpuStatus,
    #[cfg(target_os = "macos")]
    _inner: Option<std::sync::Arc<metal_impl::MetalInner>>,
    #[cfg(pqsb_vulkan)]
    _vulkan: Option<std::sync::Arc<vulkan_impl::VulkanInner>>,
}

impl GpuSession {
    /// Returns the detected or configured GPU status for this session.
    pub fn status(&self) -> &GpuStatus {
        &self.status
    }

    /// Returns `true` when a GPU backend is active and registered with `lygos-qsb`.
    pub fn is_active(&self) -> bool {
        matches!(self.status, GpuStatus::Active { .. })
    }

    /// Returns a compact summary such as `"Metal (Apple M4 Pro)"` when active,
    /// or `None` when running CPU-only.
    pub fn active_summary(&self) -> Option<String> {
        match &self.status {
            GpuStatus::Active { backend, device } => Some(format!("{backend} ({device})")),
            GpuStatus::DisabledByFlag
            | GpuStatus::Unavailable { .. }
            | GpuStatus::UnsupportedPlatform => None,
        }
    }
}

/// Initialize GPU acceleration for spend grinding (or skip when `disable_gpu` is true).
///
/// Never fails or panics when no compatible GPU is present: falls back gracefully
/// to CPU-only execution with [`GpuStatus::Unavailable`] or [`GpuStatus::UnsupportedPlatform`].
pub fn init_gpu(disable_gpu: bool) -> GpuSession {
    if disable_gpu {
        return GpuSession {
            status: GpuStatus::DisabledByFlag,
            #[cfg(target_os = "macos")]
            _inner: None,
            #[cfg(pqsb_vulkan)]
            _vulkan: None,
        };
    }

    #[cfg(target_os = "macos")]
    {
        match metal_impl::acquire() {
            Ok(inner) => GpuSession {
                status: GpuStatus::Active {
                    backend: "Metal".to_owned(),
                    device: inner.device().to_owned(),
                },
                _inner: Some(inner),
            },
            Err(reason) => GpuSession {
                status: GpuStatus::Unavailable { reason },
                _inner: None,
            },
        }
    }

    #[cfg(pqsb_vulkan)]
    {
        match vulkan_impl::acquire() {
            Ok(inner) => GpuSession {
                status: GpuStatus::Active {
                    backend: "Vulkan".to_owned(),
                    device: inner.device().to_owned(),
                },
                _vulkan: Some(inner),
            },
            Err(reason) => GpuSession {
                status: GpuStatus::Unavailable { reason },
                _vulkan: None,
            },
        }
    }

    #[cfg(not(any(target_os = "macos", pqsb_vulkan)))]
    {
        GpuSession {
            status: GpuStatus::UnsupportedPlatform,
        }
    }
}

/// Probe GPU availability and ABI compatibility, then immediately drain and release.
pub fn probe_gpu(disable_gpu: bool) -> GpuStatus {
    let session = init_gpu(disable_gpu);
    session.status().clone()
}

#[cfg(target_os = "macos")]
mod metal_impl {
    #![allow(
        unsafe_code,
        reason = "macOS C FFI boundary to the vendored LQSBMetal.m Objective-C Metal backend"
    )]

    use std::ffi::{c_char, CStr};
    use std::fmt;
    use std::ptr;
    use std::sync::{Arc, Mutex, PoisonError, Weak};

    /// Process-wide Metal engine singleton guard so concurrent or nested
    /// `init_gpu`/`probe_gpu` calls share one registered backend instead of
    /// clobbering `lygos_qsb::gpu::ffi::REGISTERED`.
    static ACTIVE_METAL: Mutex<Weak<MetalInner>> = Mutex::new(Weak::new());

    /// Target GPU dispatch time in milliseconds (benchmark optimum on Apple Silicon).
    const METAL_DISPATCH_BUDGET_MS: f64 = 50.0;

    /// Maximum seconds to wait for in-flight Metal dispatches to finish and wipe buffers on exit.
    const METAL_DRAIN_TIMEOUT_SECS: f64 = 5.0;

    #[repr(C)]
    struct LqsbMetal {
        _opaque: [u8; 0],
    }

    extern "C" {
        fn lqsb_metal_create(
            metallib: *const c_char,
            err: *mut c_char,
            err_len: usize,
        ) -> *mut LqsbMetal;
        fn lqsb_metal_set_budget_ms(e: *mut LqsbMetal, ms: f64);
        fn lqsb_metal_probe(e: *mut LqsbMetal, err: *mut c_char, err_len: usize) -> i32;
        fn lqsb_metal_register(e: *mut LqsbMetal) -> i32;
        fn lqsb_metal_drain(e: *mut LqsbMetal, timeout: f64) -> i32;
        fn lqsb_metal_device_name(e: *mut LqsbMetal) -> *const c_char;
        fn lqsb_metal_release(e: *mut LqsbMetal);
    }

    struct MetalHandle {
        raw: *mut LqsbMetal,
        registered: bool,
    }

    impl fmt::Debug for MetalHandle {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MetalHandle")
                .field("registered", &self.registered)
                .finish_non_exhaustive()
        }
    }

    // SAFETY: `LQSBMetal.h` documents that every `lqsb_metal_*` function is thread-safe
    // while the engine handle lives and scans may overlap across threads.
    unsafe impl Send for MetalHandle {}
    // SAFETY: As above; `LqsbMetal` synchronizes all internal state behind locks/atomics.
    unsafe impl Sync for MetalHandle {}

    impl Drop for MetalHandle {
        fn drop(&mut self) {
            if self.registered {
                lygos_qsb::gpu::ffi::unregister();
                // SAFETY: `self.raw` is a live `LqsbMetal` handle created by `lqsb_metal_create`.
                let _ = unsafe { lqsb_metal_drain(self.raw, METAL_DRAIN_TIMEOUT_SECS) };
            }
            // SAFETY: `self.raw` is owned exclusively by this handle and released exactly once here.
            unsafe { lqsb_metal_release(self.raw) };
        }
    }

    #[derive(Debug)]
    pub(super) struct MetalInner {
        handle: Option<MetalHandle>,
        device: String,
    }

    impl MetalInner {
        pub(super) fn device(&self) -> &str {
            &self.device
        }
    }

    impl Drop for MetalInner {
        fn drop(&mut self) {
            // Serialize teardown with `acquire()` so a concurrent caller cannot
            // register a fresh engine while the outgoing one is unregistering/draining.
            let _guard = ACTIVE_METAL.lock().unwrap_or_else(PoisonError::into_inner);
            drop(self.handle.take());
        }
    }

    fn read_c_error(err: &mut [c_char; 256]) -> String {
        if let Some(last) = err.last_mut() {
            *last = 0;
        }
        // SAFETY: `err` is an initialized 256-byte buffer whose final byte is NUL.
        let msg = unsafe { CStr::from_ptr(err.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_owned();
        if msg.is_empty() {
            "unknown Metal error".to_owned()
        } else {
            msg
        }
    }

    fn anchor_ffi_exports() {
        // Keep `lygos_qsb::gpu::ffi`'s C-ABI callbacks live under thin LTO and `-dead_strip`
        // so `liblqsb_metal.a` always resolves `lqsb_metal_source`, `lqsb_gpu_table_version`,
        // `lqsb_gpu_check`, and `lqsb_gpu_register`.
        let register_fn: unsafe extern "C" fn(*const lygos_qsb::gpu::ffi::LqsbGpuBackend) -> i32 =
            lygos_qsb::gpu::ffi::lqsb_gpu_register;
        let check_fn: unsafe extern "C" fn(*const lygos_qsb::gpu::ffi::LqsbGpuBackend) -> i32 =
            lygos_qsb::gpu::ffi::lqsb_gpu_check;
        let source_fn: unsafe extern "C" fn(*mut usize) -> *const u8 =
            lygos_qsb::gpu::ffi::lqsb_metal_source;
        let version_fn: extern "C" fn() -> u32 = lygos_qsb::gpu::ffi::lqsb_gpu_table_version;
        let _ = std::hint::black_box((register_fn, check_fn, source_fn, version_fn));
    }

    pub(super) fn acquire() -> Result<Arc<MetalInner>, String> {
        let mut active = ACTIVE_METAL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = active.upgrade() {
            return Ok(existing);
        }

        let (handle, device) = init_fresh()?;
        let inner = Arc::new(MetalInner {
            handle: Some(handle),
            device,
        });
        *active = Arc::downgrade(&inner);
        Ok(inner)
    }

    fn init_fresh() -> Result<(MetalHandle, String), String> {
        anchor_ffi_exports();

        let mut err: [c_char; 256] = [0; 256];
        // SAFETY: NULL `metallib` compiles `lygos_qsb::gpu::METAL_SOURCE` via `lqsb_metal_source`;
        // `err` is a valid writable buffer of length `err.len()`.
        let raw = unsafe { lqsb_metal_create(ptr::null(), err.as_mut_ptr(), err.len()) };
        if raw.is_null() {
            return Err(read_c_error(&mut err));
        }

        let mut handle = MetalHandle {
            raw,
            registered: false,
        };

        // SAFETY: `handle.raw` is a live `LqsbMetal` handle.
        unsafe { lqsb_metal_set_budget_ms(handle.raw, METAL_DISPATCH_BUDGET_MS) };

        err.fill(0);
        // SAFETY: `handle.raw` is a live `LqsbMetal` handle and `err` is a valid writable buffer.
        let probed = unsafe { lqsb_metal_probe(handle.raw, err.as_mut_ptr(), err.len()) };
        if probed == 1 {
            return Err(
                "Metal GPU command submission refused (headless or background session)".to_owned(),
            );
        }
        if probed != 0 {
            return Err(read_c_error(&mut err));
        }

        // SAFETY: `handle.raw` is a live, successfully probed `LqsbMetal` handle.
        let reg = unsafe { lqsb_metal_register(handle.raw) };
        if reg != 0 {
            return Err(format!(
                "failed to register Metal GPU backend with lygos-qsb (code {reg})"
            ));
        }
        handle.registered = true;

        // SAFETY: `handle.raw` is a live `LqsbMetal` handle; `lqsb_metal_device_name` returns a
        // NUL-terminated static string owned by the engine (or NULL if unavailable).
        let name_ptr = unsafe { lqsb_metal_device_name(handle.raw) };
        let device = if name_ptr.is_null() {
            "Apple GPU".to_owned()
        } else {
            // SAFETY: `name_ptr` is non-null and NUL-terminated for the lifetime of `handle.raw`.
            let parsed = unsafe { CStr::from_ptr(name_ptr) }
                .to_string_lossy()
                .trim()
                .to_owned();
            if parsed.is_empty() {
                "Apple GPU".to_owned()
            } else {
                parsed
            }
        };

        Ok((handle, device))
    }
}

#[cfg(pqsb_vulkan)]
mod vulkan_impl {
    #![allow(
        unsafe_code,
        reason = "Linux/Windows C FFI boundary to the vendored Vulkan.cpp Vulkan 1.1 compute backend"
    )]

    use std::ffi::{c_char, CStr};
    use std::fmt;
    use std::ptr;
    use std::sync::{Arc, Mutex, PoisonError, Weak};

    /// Process-wide Vulkan engine singleton guard so concurrent or nested
    /// `init_gpu`/`probe_gpu` calls share one registered backend instead of
    /// clobbering `lygos_qsb::gpu::ffi::REGISTERED`.
    static ACTIVE_VULKAN: Mutex<Weak<VulkanInner>> = Mutex::new(Weak::new());

    #[repr(C)]
    struct Vulkan {
        _opaque: [u8; 0],
    }

    extern "C" {
        fn prepareVulkanWithError(
            state: *const c_char,
            err: *mut c_char,
            err_len: usize,
        ) -> *mut Vulkan;
        fn deviceName(handle: *mut Vulkan) -> *const c_char;
        fn registerVulkan(handle: *mut Vulkan) -> bool;
        fn setActive(handle: *mut Vulkan, active: bool);
        fn setSigning(handle: *mut Vulkan, signing: bool);
        fn destroyVulkan(handle: *mut Vulkan);
    }

    struct VulkanHandle {
        raw: *mut Vulkan,
    }

    impl fmt::Debug for VulkanHandle {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("VulkanHandle").finish_non_exhaustive()
        }
    }

    // SAFETY: `Vulkan.cpp` synchronizes registration, activity flags, and per-scan
    // execution behind internal mutexes and atomics; `destroyVulkan` is thread-safe.
    unsafe impl Send for VulkanHandle {}
    // SAFETY: As above; concurrent scan and lifecycle calls are synchronized internally.
    unsafe impl Sync for VulkanHandle {}

    impl Drop for VulkanHandle {
        fn drop(&mut self) {
            // SAFETY: `self.raw` is owned exclusively by this handle and destroyed exactly once.
            // `destroyVulkan` stops and detaches the backend before deleting the handle while
            // any in-flight scan keeps its own `shared_ptr<Engine>`.
            unsafe { destroyVulkan(self.raw) };
        }
    }

    #[derive(Debug)]
    pub(super) struct VulkanInner {
        handle: Option<VulkanHandle>,
        device: String,
    }

    impl VulkanInner {
        pub(super) fn device(&self) -> &str {
            &self.device
        }
    }

    impl Drop for VulkanInner {
        fn drop(&mut self) {
            // Serialize teardown with `acquire()` so a concurrent caller cannot
            // register a fresh engine while the outgoing one is unregistering.
            let _guard = ACTIVE_VULKAN.lock().unwrap_or_else(PoisonError::into_inner);
            drop(self.handle.take());
        }
    }

    fn read_c_error(err: &mut [c_char; 256]) -> String {
        if let Some(last) = err.last_mut() {
            *last = 0;
        }
        // SAFETY: `err` is an initialized 256-byte buffer whose final byte is NUL.
        let msg = unsafe { CStr::from_ptr(err.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_owned();
        if msg.is_empty() {
            "unknown Vulkan error".to_owned()
        } else {
            msg
        }
    }

    fn anchor_ffi_exports() {
        // Keep all five `lygos_qsb::gpu::ffi` C-ABI callbacks live under thin LTO and
        // linker GC so `liblqsb_vulkan.a` always resolves them cleanly.
        let register_fn: unsafe extern "C" fn(*const lygos_qsb::gpu::ffi::LqsbGpuBackend) -> i32 =
            lygos_qsb::gpu::ffi::lqsb_gpu_register;
        let check_fn: unsafe extern "C" fn(*const lygos_qsb::gpu::ffi::LqsbGpuBackend) -> i32 =
            lygos_qsb::gpu::ffi::lqsb_gpu_check;
        let unregister_fn: extern "C" fn() = lygos_qsb::gpu::ffi::lqsb_gpu_unregister;
        let thermal_fn: extern "C" fn(u32) = lygos_qsb::gpu::ffi::lqsb_gpu_set_thermal;
        let version_fn: extern "C" fn() -> u32 = lygos_qsb::gpu::ffi::lqsb_gpu_table_version;
        let _ =
            std::hint::black_box((register_fn, check_fn, unregister_fn, thermal_fn, version_fn));
    }

    pub(super) fn acquire() -> Result<Arc<VulkanInner>, String> {
        let mut active = ACTIVE_VULKAN.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = active.upgrade() {
            return Ok(existing);
        }

        let (handle, device) = init_fresh()?;
        let inner = Arc::new(VulkanInner {
            handle: Some(handle),
            device,
        });
        *active = Arc::downgrade(&inner);
        Ok(inner)
    }

    fn init_fresh() -> Result<(VulkanHandle, String), String> {
        anchor_ffi_exports();

        let mut err: [c_char; 256] = [0; 256];
        // SAFETY: NULL `state` disables crash-marker files on desktop CLI; `err` is a valid
        // writable buffer of length `err.len()`. Runs mode 0 TV7 ABI probe and `lqsb_gpu_check`.
        let raw = unsafe { prepareVulkanWithError(ptr::null(), err.as_mut_ptr(), err.len()) };
        if raw.is_null() {
            return Err(read_c_error(&mut err));
        }

        let handle = VulkanHandle { raw };

        // SAFETY: `handle.raw` is a live `Vulkan` handle created by `prepareVulkanWithError`.
        unsafe {
            setSigning(handle.raw, true);
            setActive(handle.raw, true);
        }

        // SAFETY: `handle.raw` is a live, parity-verified `Vulkan` handle.
        if !unsafe { registerVulkan(handle.raw) } {
            return Err("failed to register Vulkan GPU backend with lygos-qsb".to_owned());
        }

        // SAFETY: `handle.raw` is a live `Vulkan` handle; `deviceName` returns a
        // NUL-terminated string owned by the engine (or NULL if the device was lost).
        let name_ptr = unsafe { deviceName(handle.raw) };
        let device = if name_ptr.is_null() {
            "Vulkan GPU".to_owned()
        } else {
            // SAFETY: `name_ptr` is non-null and NUL-terminated for the lifetime of `handle.raw`.
            let parsed = unsafe { CStr::from_ptr(name_ptr) }
                .to_string_lossy()
                .trim()
                .to_owned();
            if parsed.is_empty() {
                "Vulkan GPU".to_owned()
            } else {
                parsed
            }
        };

        Ok((handle, device))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_status_labels_format_all_variants() {
        assert_eq!(
            GpuStatus::Active {
                backend: "Metal".to_owned(),
                device: "Apple M4 Pro".to_owned(),
            }
            .label(),
            "Metal (Apple M4 Pro)"
        );
        assert_eq!(
            GpuStatus::Active {
                backend: "Vulkan".to_owned(),
                device: "NVIDIA GeForce RTX 3080".to_owned(),
            }
            .label(),
            "Vulkan (NVIDIA GeForce RTX 3080)"
        );
        assert_eq!(GpuStatus::DisabledByFlag.label(), "disabled (--no-gpu)");
        assert_eq!(
            GpuStatus::Unavailable {
                reason: "no GPU device".to_owned(),
            }
            .label(),
            "unavailable (no GPU device)"
        );
        assert_eq!(
            GpuStatus::UnsupportedPlatform.label(),
            "not supported on this platform (CPU only)"
        );
    }

    static GPU_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn disable_gpu_flag_skips_initialization_and_reports_inactive() {
        let _guard = GPU_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = init_gpu(true);
        assert_eq!(session.status(), &GpuStatus::DisabledByFlag);
        assert!(!session.is_active());
        assert!(session.active_summary().is_none());
        assert_eq!(probe_gpu(true), GpuStatus::DisabledByFlag);
    }

    #[test]
    fn probe_gpu_never_panics_and_cleans_up_registration() {
        let _guard = GPU_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let status = probe_gpu(false);
        #[cfg(any(target_os = "macos", pqsb_vulkan))]
        assert!(matches!(
            status,
            GpuStatus::Active { .. } | GpuStatus::Unavailable { .. }
        ));
        #[cfg(not(any(target_os = "macos", pqsb_vulkan)))]
        assert_eq!(status, GpuStatus::UnsupportedPlatform);

        // `probe_gpu` must leave no lingering GPU backend registered.
        assert!(lygos_qsb::gpu::ffi::registered().is_none());
    }

    #[test]
    fn nested_probe_preserves_live_session_registration() {
        let _guard = GPU_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = init_gpu(false);
        let nested = probe_gpu(false);
        assert_eq!(&nested, session.status());
        if session.is_active() {
            assert!(lygos_qsb::gpu::ffi::registered().is_some());
        }
        drop(session);
        assert!(lygos_qsb::gpu::ffi::registered().is_none());
    }
}
