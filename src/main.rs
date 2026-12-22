use std::path::PathBuf;

use starstream_browser::ui_state::{
    CliAction, cli_usage_text, default_state_path, macos_info_plist_xml, parse_cli_args,
};

fn main() {
    let env_state = std::env::var_os("STARSTREAM_STATE_PATH").map(PathBuf::from);
    let action = match parse_cli_args(std::env::args(), env_state, default_state_path()) {
        Ok(act) => act,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", cli_usage_text());
            std::process::exit(2);
        }
    };

    match action {
        CliAction::Version => {
            println!("starstream-browser {}", starstream_browser::version());
        }
        CliAction::Help => {
            println!("{}", cli_usage_text());
        }
        CliAction::PrintInfoPlist => {
            print!("{}", macos_info_plist_xml(starstream_browser::version()));
        }
        CliAction::SmokeVerify {
            out_dir,
            state_path,
        } => {
            #[cfg(target_os = "macos")]
            {
                if let Err(err) =
                    starstream_browser::macos::smoke::run_smoke_verify(&out_dir, state_path)
                {
                    eprintln!("smoke-verify failed: {err}");
                    std::process::exit(1);
                }
                println!("smoke-verify succeeded: {}", out_dir.display());
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (out_dir, state_path);
                eprintln!("smoke-verify requires macOS AppKit and WKWebView");
                std::process::exit(1);
            }
        }
        CliAction::RunApp {
            state_path,
            background,
            smoke_capture_png,
        } => {
            #[cfg(target_os = "macos")]
            {
                if let Err(err) = starstream_browser::macos::run_native_app(
                    state_path,
                    smoke_capture_png.as_deref(),
                    background
                        || std::env::var("STARSTREAM_SMOKE_BACKGROUND").as_deref() == Ok("1"),
                ) {
                    eprintln!("starstream-browser error: {err}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (state_path, smoke_capture_png, background);
                println!(
                    "starstream-browser {} (native GUI shell requires macOS 14+)",
                    starstream_browser::version()
                );
            }
        }
    }
}
