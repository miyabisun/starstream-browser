//! Shared browser core for Starstream across macOS, Windows, and Linux headless MCP.

pub mod autofill;
pub mod controller;
pub mod download;
pub mod favicon;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod password_gen;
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

/// Returns the current package version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn reports_package_version() {
        assert!(!version().is_empty(), "package version should not be empty");
    }
}
