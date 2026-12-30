fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/macos/bridge.m");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        println!("cargo:rustc-link-lib=dl");
    }
    if target_os != "macos" {
        // Reference `cc::Build` on non-macOS hosts so Cargo's unused-dependency lint stays clean.
        let _ = cc::Build::new();
        return;
    }

    println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libstarstream_core.dylib");

    let mut build = cc::Build::new();
    build
        .file("src/macos/bridge.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .flag("-mmacosx-version-min=14.0")
        .flag("-Wall")
        .flag("-Wextra");
    build.compile("starstream_macos_bridge");

    println!("cargo:rustc-link-lib=objc");
    for framework in [
        "AppKit",
        "Foundation",
        "CoreGraphics",
        "ImageIO",
        "WebKit",
        "Security",
        "LocalAuthentication",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
