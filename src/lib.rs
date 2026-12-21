//! Shared browser core for Starstream across macOS, Windows, and Linux headless MCP.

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
