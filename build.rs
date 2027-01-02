fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/macos/bridge.m");
    println!("cargo:rerun-if-changed=src/linux/bridge.c");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        compile_linux_bridge();
        println!("cargo:rustc-link-lib=dl");
        return;
    }
    if target_os == "windows" {
        // Windows uses pure-Rust Win32 + Direct2D + WebView2 bindings; no C/ObjC bridge needed.
        let _ = cc::Build::new();
        return;
    }
    if target_os != "macos" {
        // Reference `cc::Build` on non-macOS/Linux hosts so Cargo's unused-dependency lint stays clean.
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

fn compile_linux_bridge() {
    use std::process::Command;

    let cflags_out = Command::new("pkg-config")
        .args(["--cflags", "webkit2gtk-4.1", "gtk+-3.0"])
        .output()
        .expect("failed to invoke pkg-config --cflags for webkit2gtk-4.1 and gtk+-3.0");
    assert!(
        cflags_out.status.success(),
        "pkg-config --cflags webkit2gtk-4.1 gtk+-3.0 failed: {}",
        String::from_utf8_lossy(&cflags_out.stderr)
    );
    let cflags_str = String::from_utf8_lossy(&cflags_out.stdout);

    let mut build = cc::Build::new();
    build
        .file("src/linux/bridge.c")
        .flag("-Wall")
        .flag("-Wextra");
    for token in cflags_str.split_whitespace() {
        build.flag(token);
    }
    build.compile("starstream_linux_bridge");

    let libs_out = Command::new("pkg-config")
        .args(["--libs", "webkit2gtk-4.1", "gtk+-3.0"])
        .output()
        .expect("failed to invoke pkg-config --libs for webkit2gtk-4.1 and gtk+-3.0");
    assert!(
        libs_out.status.success(),
        "pkg-config --libs webkit2gtk-4.1 gtk+-3.0 failed: {}",
        String::from_utf8_lossy(&libs_out.stderr)
    );
    let libs_str = String::from_utf8_lossy(&libs_out.stdout);
    for token in libs_str.split_whitespace() {
        if let Some(dir) = token.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={dir}");
        } else if let Some(lib) = token.strip_prefix("-l") {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
}
