//! Compiles native GPU compute backends for supported targets:
//! - macOS: vendored Apple Metal backend (`LQSBMetal.m`), linking `Metal` and `Foundation`.
//! - Linux & Windows (when `--features vulkan` is enabled): compiles `lygos-qsb`'s GLSL 450
//!   Vulkan 1.1 compute shader via `glslc` and builds `native/vulkan/Vulkan.cpp` with
//!   `VK_NO_PROTOTYPES` so `libvulkan.so.1` / `vulkan-1.dll` is loaded dynamically at runtime.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(pqsb_vulkan)");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        build_metal();
        return;
    }

    if env::var_os("CARGO_FEATURE_VULKAN").is_some()
        && (target_os == "linux" || target_os == "windows")
    {
        build_vulkan(&target_os);
    }
}

fn assert_file_contains(path: &str, needle: &str, label: &str) {
    let contents = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => fail(&format!("failed to read {path} for {label} check: {err}")),
    };
    if !contents.contains(needle) {
        fail(&format!(
            "{path} does not match lygos-qsb {label} (expected `{needle}`)"
        ));
    }
}

fn build_metal() {
    println!("cargo:rerun-if-changed=native/metal/LQSBMetal.m");
    println!("cargo:rerun-if-changed=native/metal/LQSBMetal.h");
    println!("cargo:rerun-if-changed=native/metal/lqsb_gpu.h");

    assert_file_contains(
        "native/metal/lqsb_gpu.h",
        &format!(
            "#define LQSB_HOST_ABI_VERSION {}u",
            lygos_qsb::gpu::ffi::HOST_ABI_VERSION
        ),
        "HOST_ABI_VERSION",
    );
    assert_file_contains(
        "native/metal/LQSBMetal.m",
        &format!(
            "#define LQSB_KERNEL_ABI_VERSION {}u",
            lygos_qsb::gpu::TABLE_VERSION
        ),
        "TABLE_VERSION",
    );

    cc::Build::new()
        .file("native/metal/LQSBMetal.m")
        .include("native/metal")
        .flag("-fobjc-arc")
        .flag("-fmodules")
        .compile("lqsb_metal");

    println!("cargo:rustc-link-lib=framework=Metal");
    println!("cargo:rustc-link-lib=framework=Foundation");
}

fn build_vulkan(target_os: &str) {
    println!("cargo:rustc-cfg=pqsb_vulkan");
    println!("cargo:rerun-if-changed=native/vulkan/Vulkan.cpp");
    println!("cargo:rerun-if-changed=native/vulkan/Vulkan.h");
    println!("cargo:rerun-if-changed=native/metal/lqsb_gpu.h");
    println!("cargo:rerun-if-env-changed=GLSLC");
    println!("cargo:rerun-if-env-changed=VULKAN_SDK");
    println!("cargo:rerun-if-env-changed=VULKAN_INCLUDE_DIR");

    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => fail("OUT_DIR environment variable is not set"),
    };

    assert_file_contains(
        "native/metal/lqsb_gpu.h",
        &format!(
            "#define LQSB_HOST_ABI_VERSION {}u",
            lygos_qsb::gpu::ffi::HOST_ABI_VERSION
        ),
        "HOST_ABI_VERSION",
    );
    assert_file_contains(
        "native/vulkan/Vulkan.cpp",
        &format!(
            "constexpr uint32_t version = {};",
            lygos_qsb::gpu::TABLE_VERSION
        ),
        "TABLE_VERSION",
    );

    let expected_ver = format!(
        "const uint TABLE_VERSION = {}u;",
        lygos_qsb::gpu::TABLE_VERSION
    );
    if !lygos_qsb::gpu::VULKAN_SOURCE.contains(&expected_ver) {
        fail(&format!(
            "lygos_qsb::gpu::VULKAN_SOURCE does not declare `{expected_ver}`"
        ));
    }

    let shader_src = out_dir.join("search.comp");
    if let Err(err) = fs::write(&shader_src, lygos_qsb::gpu::VULKAN_SOURCE) {
        fail(&format!(
            "failed to write Vulkan compute shader to {}: {err}",
            shader_src.display()
        ));
    }

    let glslc = locate_glslc();
    let search_inc = out_dir.join("search.inc");
    compile_shader(&glslc, &shader_src, &search_inc);

    let header_root = locate_vulkan_include_dir();
    let staged_vk_include = stage_vulkan_headers(&header_root, &out_dir);

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .file("native/vulkan/Vulkan.cpp")
        .define("VK_NO_PROTOTYPES", None)
        .include("native/metal")
        .include("native/vulkan")
        .include(&out_dir)
        .include(&staged_vk_include);

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        build.flag("/EHsc");
    } else {
        build.flag_if_supported("-Wno-missing-field-initializers");
    }

    build.compile("lqsb_vulkan");

    if target_os == "linux" {
        println!("cargo:rustc-link-lib=dl");
    }
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn locate_glslc() -> PathBuf {
    if let Some(explicit) = non_empty_env_path("GLSLC") {
        return explicit;
    }

    if let Some(sdk) = non_empty_env_path("VULKAN_SDK") {
        for (dir, bin) in [
            ("Bin", "glslc.exe"),
            ("Bin", "glslc"),
            ("bin", "glslc.exe"),
            ("bin", "glslc"),
        ] {
            let candidate = sdk.join(dir).join(bin);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    PathBuf::from("glslc")
}

fn compile_shader(glslc: &Path, shader_src: &Path, out_inc: &Path) {
    let output = match Command::new(glslc)
        .args(["--target-env=vulkan1.1", "-O", "-mfmt=c"])
        .arg(shader_src)
        .arg("-o")
        .arg(out_inc)
        .output()
    {
        Ok(out) => out,
        Err(err) => fail(&format!(
            "failed to run glslc ({}): {err}. Install glslc (Linux: `apt install glslc` or \
             `pacman -S shaderc`; Windows: LunarG Vulkan SDK), set `GLSLC=/path/to/glslc`, \
             or build without `--features vulkan`.",
            glslc.display()
        )),
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        fail(&format!(
            "glslc failed with {} while compiling {}:\n{stderr}{stdout}",
            output.status,
            shader_src.display()
        ));
    }
}

fn locate_vulkan_include_dir() -> PathBuf {
    if let Some(explicit) = non_empty_env_path("VULKAN_INCLUDE_DIR") {
        if explicit.join("vulkan").join("vulkan.h").is_file() {
            return explicit;
        }
        fail(&format!(
            "VULKAN_INCLUDE_DIR={} does not contain vulkan/vulkan.h",
            explicit.display()
        ));
    }

    let mut candidates = Vec::new();
    if let Some(sdk) = non_empty_env_path("VULKAN_SDK") {
        candidates.push(sdk.join("Include"));
        candidates.push(sdk.join("include"));
    }
    candidates.push(PathBuf::from("/usr/include"));
    candidates.push(PathBuf::from("/usr/local/include"));

    for dir in candidates {
        if dir.join("vulkan").join("vulkan.h").is_file() {
            return dir;
        }
    }

    fail(
        "could not locate Vulkan headers (`vulkan/vulkan.h`). Install `libvulkan-dev` / \
         `vulkan-headers` (Linux) or the LunarG Vulkan SDK (Windows), set `VULKAN_INCLUDE_DIR` \
         or `VULKAN_SDK`, or build without `--features vulkan`.",
    )
}

/// Copies only the architecture-independent `vulkan/` (and optional `vk_video/`) header
/// directories into `$OUT_DIR/vk_include/` so cross-compilers (e.g. `aarch64-linux-gnu-g++`)
/// never pull host-arch system headers from `/usr/include`.
fn stage_vulkan_headers(src_root: &Path, out_dir: &Path) -> PathBuf {
    let staged = out_dir.join("vk_include");
    if staged.exists() {
        if let Err(err) = fs::remove_dir_all(&staged) {
            fail(&format!(
                "failed to clean staged Vulkan headers dir {}: {err}",
                staged.display()
            ));
        }
    }
    if let Err(err) = fs::create_dir_all(&staged) {
        fail(&format!(
            "failed to create staged Vulkan headers dir {}: {err}",
            staged.display()
        ));
    }

    copy_dir_recursive(&src_root.join("vulkan"), &staged.join("vulkan"));

    let vk_video = src_root.join("vk_video");
    if vk_video.is_dir() {
        copy_dir_recursive(&vk_video, &staged.join("vk_video"));
    }

    if !staged.join("vulkan").join("vulkan.h").is_file() {
        fail(&format!(
            "staged Vulkan header missing at {}",
            staged.join("vulkan").join("vulkan.h").display()
        ));
    }

    staged
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    if let Err(err) = fs::create_dir_all(dst) {
        fail(&format!(
            "failed to create directory {}: {err}",
            dst.display()
        ));
    }
    let entries = match fs::read_dir(src) {
        Ok(it) => it,
        Err(err) => fail(&format!(
            "failed to read directory {}: {err}",
            src.display()
        )),
    };
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => fail(&format!("failed to read entry in {}: {err}", src.display())),
        };
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => fail(&format!("failed to inspect {}: {err}", src_path.display())),
        };
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else if file_type.is_file() || file_type.is_symlink() {
            if src_path.is_dir() {
                copy_dir_recursive(&src_path, &dst_path);
            } else if let Err(err) = fs::copy(&src_path, &dst_path) {
                fail(&format!(
                    "failed to copy {} to {}: {err}",
                    src_path.display(),
                    dst_path.display()
                ));
            }
        }
    }
}
