//! Shared browser core for Starstream across macOS, Windows, and Linux headless MCP.

use std::{
    ffi::{CStr, c_char, c_int},
    path::PathBuf,
};

pub mod autofill;
pub mod controller;
pub mod download;
pub mod favicon;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod mcp;
pub mod password_gen;
pub mod runtime_loader;
pub mod storage;
pub mod tabs;
pub mod theme;
pub mod totp;
pub mod ui_state;
pub mod updater;
pub mod url_clean;
pub mod url_clean_sync;
pub mod url_input;
pub mod url_share;
pub mod vaultwarden;
pub mod workspace;

use crate::ui_state::{
    CliAction, cli_usage_text, default_state_path, macos_info_plist_xml, parse_cli_args,
};

const VERSION_CSTR: &CStr =
    match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
        Ok(s) => s,
        Err(_) => unreachable!(),
    };

/// Returns the current package version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Executes the Starstream CLI or native application from an argument iterator and returns the
/// process exit code.
pub fn run_from_args<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let env_state = std::env::var_os("STARSTREAM_STATE_PATH").map(PathBuf::from);
    let action = match parse_cli_args(args, env_state, default_state_path()) {
        Ok(act) => act,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", cli_usage_text());
            return 2;
        }
    };

    match action {
        CliAction::Version => {
            println!("starstream-browser {}", version());
            0
        }
        CliAction::Help => {
            println!("{}", cli_usage_text());
            0
        }
        CliAction::PrintInfoPlist => {
            print!("{}", macos_info_plist_xml(version()));
            0
        }
        CliAction::McpStdio { url } => mcp::run_stdio_bridge(&url),
        CliAction::SmokeVerify {
            out_dir,
            state_path,
        } => {
            #[cfg(target_os = "macos")]
            {
                if let Err(err) = macos::smoke::run_smoke_verify(&out_dir, state_path) {
                    eprintln!("smoke-verify failed: {err}");
                    return 1;
                }
                println!("smoke-verify succeeded: {}", out_dir.display());
                0
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (out_dir, state_path);
                eprintln!("smoke-verify requires macOS AppKit and WKWebView");
                1
            }
        }
        CliAction::RunApp {
            state_path,
            background,
            smoke_capture_png,
            mcp_listen,
        } => {
            #[cfg(target_os = "macos")]
            {
                if let Err(err) = macos::run_native_app(
                    state_path,
                    smoke_capture_png.as_deref(),
                    background
                        || std::env::var("STARSTREAM_SMOKE_BACKGROUND").as_deref() == Ok("1"),
                    mcp_listen.as_deref(),
                ) {
                    eprintln!("starstream-browser error: {err}");
                    return 1;
                }
                0
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (state_path, smoke_capture_png, background, mcp_listen);
                println!(
                    "starstream-browser {} (native GUI shell requires macOS 14+)",
                    version()
                );
                0
            }
        }
    }
}

/// Returns the core dynamic library ABI version checked by `starstream-launcher`.
#[unsafe(no_mangle)]
pub extern "C" fn starstream_core_abi_version() -> u32 {
    runtime_loader::CORE_ABI_VERSION
}

/// Returns a static NUL-terminated UTF-8 string containing the loaded core version.
#[unsafe(no_mangle)]
pub extern "C" fn starstream_core_version_cstr() -> *const c_char {
    VERSION_CSTR.as_ptr()
}

/// Dynamic library entry point invoked by `starstream-launcher` with process `argc`/`argv`.
///
/// # Safety
///
/// If `arg_count > 0` and `arg_values` is non-null, `arg_values` must point to an array of at
/// least `arg_count` pointers where each non-null pointer references a valid NUL-terminated C
/// string for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn starstream_core_entry(
    arg_count: c_int,
    arg_values: *const *const c_char,
) -> c_int {
    let mut cli_args = Vec::new();
    if let Ok(count) = usize::try_from(arg_count)
        && count > 0
        && !arg_values.is_null()
    {
        for idx in 0..count {
            // SAFETY: Caller guarantees `arg_values` has at least `count` readable entries.
            let ptr = unsafe { *arg_values.add(idx) };
            if !ptr.is_null() {
                // SAFETY: Caller guarantees each non-null `arg_values[idx]` is a valid C string.
                let arg = unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned();
                cli_args.push(arg);
            }
        }
    }
    if cli_args.is_empty() {
        cli_args.push("starstream-browser".to_owned());
    }
    if let Ok(code) = std::panic::catch_unwind(|| run_from_args(cli_args)) {
        code
    } else {
        eprintln!("starstream-browser panicked in core entry");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_package_version_and_core_abi() {
        assert!(!version().is_empty(), "package version should not be empty");
        assert_eq!(
            starstream_core_abi_version(),
            runtime_loader::CORE_ABI_VERSION,
            "core ABI version matches launcher constant"
        );
        // SAFETY: `starstream_core_version_cstr` returns a static NUL-terminated string.
        let cstr = unsafe { CStr::from_ptr(starstream_core_version_cstr()) };
        assert_eq!(
            cstr.to_str().expect("utf8 version"),
            version(),
            "C ABI version string matches package version"
        );
        assert_eq!(
            run_from_args(["starstream-browser", "--version"]),
            0,
            "run_from_args handles --version"
        );
    }
}
