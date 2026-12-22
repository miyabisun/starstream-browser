fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/macos/bridge.m");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        // Reference `cc::Build` on non-macOS hosts so Cargo's unused-dependency lint stays clean.
        let _ = cc::Build::new();
        return;
    }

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
