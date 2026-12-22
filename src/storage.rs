//! Atomic JSON persistence (`temp write + fsync + rename`), v1->v2 migration, and corruption recovery.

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
    url_input::{SearchEnginePreset, effective_search_template, validate_custom_search_template},
    vaultwarden::{
        BITWARDEN_EU_VAULT_URL, BITWARDEN_US_VAULT_URL, BitwardenRegion, VaultwardenClient,
    },
    workspace::WorkspaceRegistry,
};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Non-secret local browser state persisted across restarts.
///
/// Bitwarden master passwords, derived keys, access tokens, and decrypted items are
/// intentionally excluded from this type and never written to disk.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersistedBrowserState {
    pub schema_version: u32,
    pub theme_mode: ThemeMode,
    #[serde(default)]
    pub search_engine_preset: SearchEnginePreset,
    #[serde(default)]
    pub custom_search_template: Option<String>,
    #[serde(default)]
    pub bitwarden_region: BitwardenRegion,
    #[serde(default)]
    pub use_custom_server: bool,
    #[serde(default)]
    pub custom_server_url: Option<String>,
    #[serde(default)]
    pub bitwarden_email: Option<String>,
    #[serde(default = "Uuid::new_v4")]
    pub vault_device_id: Uuid,
    #[serde(default = "default_persist_vault_session")]
    pub persist_vault_session: bool,
    pub registry: WorkspaceRegistry,
}

const fn default_persist_vault_session() -> bool {
    true
}

impl Default for PersistedBrowserState {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            theme_mode: ThemeMode::default(),
            search_engine_preset: SearchEnginePreset::default(),
            custom_search_template: None,
            bitwarden_region: BitwardenRegion::Us,
            use_custom_server: false,
            custom_server_url: None,
            bitwarden_email: None,
            vault_device_id: Uuid::new_v4(),
            persist_vault_session: default_persist_vault_session(),
            registry: WorkspaceRegistry::new(),
        }
    }
}

impl PersistedBrowserState {
    pub fn effective_search_template(&self) -> String {
        effective_search_template(
            self.search_engine_preset,
            self.custom_search_template.as_deref(),
        )
    }

    pub fn effective_server_url(&self) -> &str {
        if self.use_custom_server {
            self.custom_server_url
                .as_deref()
                .unwrap_or(BITWARDEN_US_VAULT_URL)
        } else {
            self.bitwarden_region.vault_url()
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

#[derive(Deserialize)]
struct RawPersistedBrowserState {
    schema_version: u32,
    theme_mode: ThemeMode,
    #[serde(default)]
    search_engine_preset: serde_json::Value,
    #[serde(default)]
    custom_search_template: serde_json::Value,
    #[serde(default)]
    bitwarden_region: Option<BitwardenRegion>,
    #[serde(default)]
    use_custom_server: Option<bool>,
    #[serde(default)]
    custom_server_url: Option<String>,
    #[serde(default)]
    bitwarden_email: Option<String>,
    #[serde(default)]
    vault_device_id: Option<Uuid>,
    #[serde(default = "default_persist_vault_session")]
    persist_vault_session: bool,
    #[serde(default)]
    vaultwarden_server_url: Option<String>,
    #[serde(default)]
    vaultwarden_email: Option<String>,
    registry: WorkspaceRegistry,
}

pub fn load_state(path: &Path) -> Result<PersistedBrowserState, StorageError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StorageError::NotFound);
        }
        Err(err) => return Err(StorageError::Io(err)),
    };

    let raw: RawPersistedBrowserState = serde_json::from_slice(&bytes)
        .map_err(|e| StorageError::Corrupted(format!("invalid JSON: {e}")))?;

    if raw.schema_version != 1 && raw.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(StorageError::Corrupted(format!(
            "unsupported schema_version: {}",
            raw.schema_version
        )));
    }

    let clean_email = raw
        .bitwarden_email
        .or(raw.vaultwarden_email)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let vault_device_id = raw
        .vault_device_id
        .filter(|id| !id.is_nil())
        .unwrap_or_else(Uuid::new_v4);

    let is_legacy_v1 = raw.schema_version == 1
        && raw.bitwarden_region.is_none()
        && raw.use_custom_server.is_none();

    let (bitwarden_region, use_custom_server, custom_server_url) = if is_legacy_v1 {
        if clean_email.is_none() {
            (BitwardenRegion::Us, false, None)
        } else {
            let legacy_raw = raw
                .vaultwarden_server_url
                .as_deref()
                .unwrap_or(BITWARDEN_US_VAULT_URL);
            let clean_srv = VaultwardenClient::validate_server_url(legacy_raw).map_err(|e| {
                StorageError::Corrupted(format!("invalid legacy vaultwarden_server_url: {e}"))
            })?;
            if clean_srv == BITWARDEN_US_VAULT_URL {
                (BitwardenRegion::Us, false, None)
            } else if clean_srv == BITWARDEN_EU_VAULT_URL {
                (BitwardenRegion::Eu, false, None)
            } else {
                (BitwardenRegion::Us, true, Some(clean_srv))
            }
        }
    } else {
        let region = raw.bitwarden_region.unwrap_or_default();
        let clean_custom = match raw.custom_server_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => {
                Some(VaultwardenClient::validate_server_url(u).map_err(|e| {
                    StorageError::Corrupted(format!("invalid custom_server_url: {e}"))
                })?)
            }
            _ => None,
        };
        let use_custom = raw.use_custom_server.unwrap_or(false) && clean_custom.is_some();
        (region, use_custom, clean_custom)
    };

    let mut registry = raw.registry;
    registry
        .validate_invariants()
        .map_err(StorageError::Corrupted)?;

    let custom_search_template = raw
        .custom_search_template
        .as_str()
        .and_then(|raw| validate_custom_search_template(raw).ok());
    let mut search_engine_preset =
        serde_json::from_value(raw.search_engine_preset).unwrap_or_default();
    if search_engine_preset == SearchEnginePreset::Custom && custom_search_template.is_none() {
        search_engine_preset = SearchEnginePreset::Google;
    }

    Ok(PersistedBrowserState {
        search_engine_preset,
        custom_search_template,
        schema_version: CURRENT_SCHEMA_VERSION,
        theme_mode: raw.theme_mode,
        bitwarden_region,
        use_custom_server,
        custom_server_url,
        bitwarden_email: clean_email,
        vault_device_id,
        persist_vault_session: raw.persist_vault_session,
        registry,
    })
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
    fn defaults_to_official_bitwarden_us_cloud_without_custom_server() {
        let fresh = PersistedBrowserState::default();
        assert_eq!(fresh.bitwarden_region, BitwardenRegion::Us);
        assert!(!fresh.use_custom_server);
        assert_eq!(fresh.custom_server_url, None);
        assert_eq!(fresh.effective_server_url(), "https://vault.bitwarden.com");
    }

    #[test]
    fn loading_and_resaving_browser_state_discards_injected_session_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = serde_json::to_value(PersistedBrowserState::default()).unwrap();
        let fields = [
            "master_password",
            "access_token",
            "refresh_token",
            "user_key",
            "derived_key",
            "decrypted_items",
        ];
        for field in fields {
            state[field] = "sensitive-value".into();
        }
        fs::write(&path, state.to_string()).unwrap();
        let loaded = load_state(&path).unwrap();
        assert!(loaded.persist_vault_session);
        save_state_atomic(&path, &loaded).unwrap();
        let clean = fs::read_to_string(&path).unwrap();
        assert!(!clean.contains("sensitive-value"));
        for field in fields {
            assert!(!clean.contains(field), "unexpected {field}");
        }
    }

    #[test]
    fn search_settings_load_legacy_and_tampered_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut json = serde_json::json!({"schema_version":2,"theme_mode":"auto","registry":WorkspaceRegistry::new()});
        let load = |value: &serde_json::Value| {
            fs::write(&path, value.to_string()).unwrap();
            load_state(&path).unwrap()
        };
        let legacy = load(&json);
        assert_eq!(legacy.search_engine_preset, SearchEnginePreset::Google);
        assert_eq!(legacy.custom_search_template, None);
        json["search_engine_preset"] = "custom".into();
        json["custom_search_template"] = "file:///{query}".into();
        let invalid = load(&json);
        assert_eq!(invalid.search_engine_preset, SearchEnginePreset::Google);
        assert_eq!(invalid.custom_search_template, None);
        json["custom_search_template"] = " https://example.com/{query} ".into();
        assert_eq!(
            load(&json).effective_search_template(),
            "https://example.com/{query}"
        );
    }

    #[test]
    fn migrates_legacy_schema_v1_state_normalizing_unlogged_server_to_bitwarden_us() {
        let dir = tempfile::tempdir().unwrap();
        let registry_json = serde_json::to_value(WorkspaceRegistry::new()).unwrap();

        // Case 1: Legacy v1 state that never logged in (`vaultwarden_email: null` or `""`) ->
        // MUST discard legacy default server URL and normalize to Bitwarden US default.
        let unlogged_v1 = serde_json::json!({
            "schema_version": 1,
            "theme_mode": "sumi",
            "vaultwarden_server_url": "https://legacy-default.example.com",
            "vaultwarden_email": null,
            "registry": registry_json,
        });
        let unlogged_path = dir.path().join("legacy-unlogged.json");
        std::fs::write(
            &unlogged_path,
            serde_json::to_vec_pretty(&unlogged_v1).unwrap(),
        )
        .unwrap();

        let migrated_unlogged = load_state(&unlogged_path).unwrap();
        assert_eq!(migrated_unlogged.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(migrated_unlogged.bitwarden_region, BitwardenRegion::Us);
        assert!(!migrated_unlogged.use_custom_server);
        assert_eq!(migrated_unlogged.custom_server_url, None);
        assert_eq!(migrated_unlogged.bitwarden_email, None);
        assert!(migrated_unlogged.persist_vault_session);
        assert_ne!(migrated_unlogged.vault_device_id, Uuid::nil());

        // Case 2: Legacy v1 state where user had logged into a self-hosted server ->
        // preserves custom server URL and email.
        let logged_custom_v1 = serde_json::json!({
            "schema_version": 1,
            "theme_mode": "yuki",
            "vaultwarden_server_url": "https://vault.example.com/",
            "vaultwarden_email": "alice@example.com",
            "registry": registry_json,
        });
        let custom_path = dir.path().join("legacy-custom.json");
        std::fs::write(
            &custom_path,
            serde_json::to_vec_pretty(&logged_custom_v1).unwrap(),
        )
        .unwrap();

        let migrated_custom = load_state(&custom_path).unwrap();
        assert!(migrated_custom.use_custom_server);
        assert_eq!(
            migrated_custom.custom_server_url.as_deref(),
            Some("https://vault.example.com")
        );
        assert_eq!(
            migrated_custom.bitwarden_email.as_deref(),
            Some("alice@example.com")
        );

        // Case 3: Legacy v1 state logged into official EU cloud -> maps to BitwardenRegion::Eu.
        let logged_eu_v1 = serde_json::json!({
            "schema_version": 1,
            "theme_mode": "auto",
            "vaultwarden_server_url": "https://vault.bitwarden.eu/",
            "vaultwarden_email": "eu@example.com",
            "registry": registry_json,
        });
        let eu_path = dir.path().join("legacy-eu.json");
        std::fs::write(&eu_path, serde_json::to_vec_pretty(&logged_eu_v1).unwrap()).unwrap();

        let migrated_eu = load_state(&eu_path).unwrap();
        assert_eq!(migrated_eu.bitwarden_region, BitwardenRegion::Eu);
        assert!(!migrated_eu.use_custom_server);
        assert_eq!(migrated_eu.custom_server_url, None);
    }

    #[test]
    fn saves_atomically_and_round_trips_device_id_workspaces_and_virtual_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("browser-state.json");
        let fixed_device_id = Uuid::new_v4();

        let mut state = PersistedBrowserState {
            theme_mode: ThemeMode::Auto,
            bitwarden_region: BitwardenRegion::Eu,
            use_custom_server: true,
            custom_server_url: Some("https://vault.example.com".into()),
            bitwarden_email: Some("user@example.com".into()),
            vault_device_id: fixed_device_id,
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
                .update_url(first_tab, "https://vault.example.com/")
                .unwrap();
            ws.tabs_mut().update_title(first_tab, "Vault").unwrap();
            ws.tabs_mut()
                .update_scroll(first_tab, ScrollPosition::new(0.0, 320.0))
                .unwrap();
            ws.tabs_mut().open_tab("https://docs.example.com/").unwrap();
            ws.tabs_mut().open_tab("https://git.example.com/").unwrap();
        }

        save_state_atomic(&path, &state).unwrap();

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
            loaded.vault_device_id, fixed_device_id,
            "persistent vault_device_id preserved across restarts"
        );
        assert!(loaded.use_custom_server);
        assert_eq!(
            loaded.custom_server_url.as_deref(),
            Some("https://vault.example.com")
        );
        assert_eq!(
            loaded.bitwarden_email.as_deref(),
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
            "preferred Bitwarden folder restored"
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
        std::fs::write(&broken_path, b"{\"schema_version\": 2, \"broken").unwrap();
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

    #[test]
    fn persists_pinned_tabs_and_stacks_and_loads_legacy_json_without_pin_or_stack_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pinned-stacks.json");
        let mut state = PersistedBrowserState::default();
        let ws_id = state.registry.workspaces()[0].id();

        let (pinned_id, stack_id, stacked_b) = {
            let ws = state.registry.workspace_mut(ws_id).unwrap();
            let t0 = ws.active_tab_id();
            ws.tabs_mut()
                .update_url(t0, "https://mail.example.com/")
                .unwrap();
            ws.tabs_mut().pin_tab(t0).unwrap();

            let t1 = ws
                .tabs_mut()
                .open_tab("https://docs.example.com/a")
                .unwrap()
                .active_tab_id;
            let tr = ws
                .tabs_mut()
                .open_link_in_tab_stack(t1, "https://docs.example.com/b")
                .unwrap();
            let sid = ws.tabs().tab(t1).unwrap().stack_id.unwrap();
            ws.tabs_mut().set_stack_collapsed(sid, true).unwrap();
            (t0, sid, tr.active_tab_id)
        };

        save_state_atomic(&path, &state).unwrap();
        let restored = load_state(&path).unwrap();
        let ws = restored.registry.workspace(ws_id).unwrap();
        assert!(ws.tabs().tab(pinned_id).unwrap().pinned, "pinned restored");
        assert_eq!(
            ws.tabs().tab(stacked_b).unwrap().stack_id,
            Some(stack_id),
            "stack membership restored"
        );
        assert!(
            ws.tabs().stack(stack_id).unwrap().collapsed,
            "collapsed flag restored"
        );

        // Strip `pinned`, `stack_id`, and `stacks` from serialized JSON to simulate pre-05 state.json.
        let mut raw_val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let ws_obj = &mut raw_val["registry"]["workspaces"][0]["tabs"];
        ws_obj.as_object_mut().unwrap().remove("stacks");
        for tab_val in ws_obj["tabs"].as_array_mut().unwrap() {
            let obj = tab_val.as_object_mut().unwrap();
            obj.remove("pinned");
            obj.remove("stack_id");
            obj.remove("favicon_key");
        }
        let legacy_tabs_path = dir.path().join("legacy-no-pin-no-stack.json");
        std::fs::write(
            &legacy_tabs_path,
            serde_json::to_vec_pretty(&raw_val).unwrap(),
        )
        .unwrap();

        let loaded_legacy = load_state(&legacy_tabs_path).unwrap();
        let lws = loaded_legacy.registry.workspace(ws_id).unwrap();
        assert_eq!(lws.virtual_tabs().len(), 3, "all 3 tabs loaded cleanly");
        assert!(
            lws.virtual_tabs()
                .iter()
                .all(|t| !t.pinned && t.stack_id.is_none()),
            "missing pinned/stack_id fields default to false/None"
        );
        assert!(
            lws.tabs().stacks().is_empty(),
            "missing stacks defaults to empty"
        );
    }
}
