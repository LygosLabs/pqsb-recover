//! Compiles the vendored Apple Metal GPU backend (`LQSBMetal.m`) on macOS targets
//! and links Apple's `Metal` and `Foundation` frameworks.

fn main() {
    println!("cargo:rerun-if-changed=native/metal/LQSBMetal.m");
    println!("cargo:rerun-if-changed=native/metal/LQSBMetal.h");
    println!("cargo:rerun-if-changed=native/metal/lqsb_gpu.h");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    cc::Build::new()
        .file("native/metal/LQSBMetal.m")
        .include("native/metal")
        .flag("-fobjc-arc")
        .flag("-fmodules")
        .compile("lqsb_metal");

    println!("cargo:rustc-link-lib=framework=Metal");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
