//! Atomic JSON persistence (`temp write + fsync + rename`) and corruption-safe recovery.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use uuid::Uuid;

use crate::{
    theme::ThemeMode,
    vaultwarden::{DEFAULT_VAULTWARDEN_URL, VaultwardenClient},
    workspace::WorkspaceRegistry,
};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Non-secret local browser state persisted across restarts.
///
/// Vaultwarden master passwords, derived keys, access tokens, and decrypted items are
/// intentionally excluded from this type and never written to disk.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersistedBrowserState {
    pub schema_version: u32,
    pub theme_mode: ThemeMode,
    pub vaultwarden_server_url: String,
    pub vaultwarden_email: Option<String>,
    pub registry: WorkspaceRegistry,
}

impl Default for PersistedBrowserState {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            theme_mode: ThemeMode::default(),
            vaultwarden_server_url: DEFAULT_VAULTWARDEN_URL.to_owned(),
            vaultwarden_email: None,
            registry: WorkspaceRegistry::new(),
        }
    }
}

/// Errors encountered while reading or writing persisted browser state.
#[derive(Debug)]
pub enum StorageError {
    NotFound,
    Io(std::io::Error),
    Corrupted(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("state file does not exist"),
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
            Self::Corrupted(reason) => write!(f, "corrupted browser state: {reason}"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Outcome of loading state with automatic fallback to a clean default state on corruption.
#[derive(Debug)]
pub struct RecoveredState {
    pub state: PersistedBrowserState,
    pub recovery_error: Option<StorageError>,
}

pub fn save_state_atomic(path: &Path, state: &PersistedBrowserState) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(StorageError::Io)?;

    let serialized = serde_json::to_vec_pretty(state)
        .map_err(|e| StorageError::Corrupted(format!("serialization failed: {e}")))?;

    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(".{base_name}.tmp.{}", Uuid::new_v4()));

    let write_result = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&serialized)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }

    Ok(())
}

pub fn load_state(path: &Path) -> Result<PersistedBrowserState, StorageError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StorageError::NotFound);
        }
        Err(err) => return Err(StorageError::Io(err)),
    };

    let mut state: PersistedBrowserState = serde_json::from_slice(&bytes)
        .map_err(|e| StorageError::Corrupted(format!("invalid JSON: {e}")))?;

    if state.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(StorageError::Corrupted(format!(
            "unsupported schema_version: {}",
            state.schema_version
        )));
    }

    let clean_server = VaultwardenClient::validate_server_url(&state.vaultwarden_server_url)
        .map_err(|e| StorageError::Corrupted(format!("invalid vaultwarden_server_url: {e}")))?;
    state.vaultwarden_server_url = clean_server;
    state.vaultwarden_email = state
        .vaultwarden_email
        .take()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    state
        .registry
        .validate_invariants()
        .map_err(StorageError::Corrupted)?;

    Ok(state)
}

pub fn load_state_or_recover(path: &Path) -> RecoveredState {
    match load_state(path) {
        Ok(state) => RecoveredState {
            state,
            recovery_error: None,
        },
        Err(StorageError::NotFound) => RecoveredState {
            state: PersistedBrowserState::default(),
            recovery_error: None,
        },
        Err(err) => RecoveredState {
            state: PersistedBrowserState::default(),
            recovery_error: Some(err),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tabs::ScrollPosition, workspace::WindowRect};

    #[test]
    fn saves_atomically_and_round_trips_workspaces_and_virtual_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("browser-state.json");

        let mut state = PersistedBrowserState {
            theme_mode: ThemeMode::Auto,
            vaultwarden_server_url: "https://vault.sis.jp".into(),
            vaultwarden_email: Some("user@example.com".into()),
            ..PersistedBrowserState::default()
        };

        let ws2 = state
            .registry
            .create_workspace("Homelab", Some("Infra".into()))
            .unwrap();
        state
            .registry
            .set_window_rect(ws2, WindowRect::new(200.0, 140.0, 1440.0, 900.0))
            .unwrap();

        {
            let ws = state.registry.workspace_mut(ws2).unwrap();
            let first_tab = ws.active_tab_id();
            ws.tabs_mut()
                .update_url(first_tab, "https://vault.sis.jp/")
                .unwrap();
            ws.tabs_mut().update_title(first_tab, "Vault").unwrap();
            ws.tabs_mut()
                .update_scroll(first_tab, ScrollPosition::new(0.0, 320.0))
                .unwrap();
            ws.tabs_mut().open_tab("https://docs.example.com/").unwrap();
            ws.tabs_mut().open_tab("https://git.example.com/").unwrap();
        }

        save_state_atomic(&path, &state).unwrap();

        // Overwrite existing file atomically with updated state.
        state.theme_mode = ThemeMode::Yuki;
        save_state_atomic(&path, &state).unwrap();
        state.theme_mode = ThemeMode::Auto;
        save_state_atomic(&path, &state).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "state file must be owner-only (0600) on Unix");
        }

        let entries: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            entries,
            vec!["browser-state.json"],
            "atomic save must leave no temporary sibling files"
        );

        let loaded = load_state(&path).unwrap();
        assert_eq!(loaded.theme_mode, ThemeMode::Auto, "theme mode persisted");
        assert_eq!(
            loaded.vaultwarden_email.as_deref(),
            Some("user@example.com"),
            "non-secret email hint persisted"
        );
        assert_eq!(
            loaded.registry.workspaces().len(),
            2,
            "both Workspaces restored"
        );
        let restored_ws = loaded.registry.workspace(ws2).unwrap();
        assert_eq!(restored_ws.name(), "Homelab", "Workspace name restored");
        assert_eq!(
            restored_ws.preferred_vault_folder(),
            Some("Infra"),
            "preferred Vaultwarden folder restored"
        );
        assert_eq!(
            restored_ws.virtual_tabs().len(),
            3,
            "all 3 virtual tabs restored"
        );
        assert_eq!(
            restored_ws.virtual_tabs()[0].scroll,
            ScrollPosition::new(0.0, 320.0),
            "suspended tab scroll position restored"
        );
    }

    #[test]
    fn reports_error_and_recovers_to_default_on_corrupted_or_tampered_state() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");

        let fresh = load_state_or_recover(&missing);
        assert!(
            fresh.recovery_error.is_none(),
            "missing state file initializes cleanly without error"
        );
        assert_eq!(
            fresh.state.registry.workspaces().len(),
            1,
            "fresh state has 1 default Workspace"
        );

        let broken_path = dir.path().join("corrupted.json");
        std::fs::write(&broken_path, b"{\"schema_version\": 1, \"broken").unwrap();
        assert!(
            matches!(load_state(&broken_path), Err(StorageError::Corrupted(_))),
            "load_state returns Corrupted on truncated JSON"
        );
        let recovered = load_state_or_recover(&broken_path);
        assert!(
            matches!(recovered.recovery_error, Some(StorageError::Corrupted(_))),
            "load_state_or_recover surfaces the corruption error"
        );
        assert_eq!(
            recovered.state.registry.workspaces().len(),
            1,
            "load_state_or_recover falls back to safe initial Workspace"
        );

        let valid = PersistedBrowserState::default();
        let raw_json = serde_json::to_string(&valid).unwrap();
        let tampered_json = raw_json.replace("about:blank", "javascript:alert(1)");
        let tampered_path = dir.path().join("tampered.json");
        std::fs::write(&tampered_path, tampered_json).unwrap();
        assert!(
            matches!(load_state(&tampered_path), Err(StorageError::Corrupted(_))),
            "tampered state containing javascript: URL must be rejected as corrupted"
        );
    }
}
