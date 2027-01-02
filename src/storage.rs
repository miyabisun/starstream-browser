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
    tabs::TabId,
    theme::ThemeMode,
    url_input::{SearchEnginePreset, effective_search_template, validate_custom_search_template},
    vaultwarden::{
        BITWARDEN_EU_VAULT_URL, BITWARDEN_US_VAULT_URL, BitwardenRegion, VaultwardenClient,
    },
    workspace::{WindowDisplayMeta, WindowRect, WorkspaceRegistry},
};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_MCP_LISTEN_ADDR: &str = "127.0.0.1:45921";

fn default_mcp_listen_addr() -> String {
    DEFAULT_MCP_LISTEN_ADDR.to_owned()
}

pub fn default_mcp_allowed_vault_folders() -> Vec<String> {
    vec!["AI".to_owned()]
}

pub fn normalize_mcp_listen_addr(raw: &str) -> String {
    raw.trim()
        .parse::<std::net::SocketAddr>()
        .map_or_else(|_| default_mcp_listen_addr(), |addr| addr.to_string())
}

pub fn normalize_mcp_allowed_vault_folders<I, S>(folders: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for entry in folders {
        let trimmed = entry.as_ref().trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

pub fn parse_comma_separated_folders(raw: &str) -> Vec<String> {
    normalize_mcp_allowed_vault_folders(raw.split([',', '\n']))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersistedWindowState {
    pub workspace_id: Uuid,
    pub window_rect: WindowRect,
    #[serde(flatten)]
    pub placement: WindowDisplayMeta,
    pub active_tab_id: Option<TabId>,
    #[serde(default)]
    pub focused: bool,
}

fn parse_uuid(value: &serde_json::Value) -> Option<Uuid> {
    Uuid::parse_str(value.as_str()?).ok()
}

fn normalize_windows(
    raw: &serde_json::Value,
    registry: &WorkspaceRegistry,
) -> Vec<PersistedWindowState> {
    let Some(entries) = raw.as_array() else {
        return Vec::new();
    };
    let mut windows: Vec<_> = entries
        .iter()
        .filter_map(|entry| {
            let workspace_id = parse_uuid(&entry["workspace_id"])?;
            let ws = registry.workspace(workspace_id)?;
            let fallback = ws.window_rect();
            let rect = &entry["window_rect"];
            let field = |key: &str, default| {
                rect[key]
                    .as_f64()
                    .filter(|n| n.is_finite())
                    .unwrap_or(default)
            };
            Some(PersistedWindowState {
                workspace_id,
                window_rect: WindowRect::new(
                    field("x", fallback.x),
                    field("y", fallback.y),
                    field("width", fallback.width),
                    field("height", fallback.height),
                ),
                placement: WindowDisplayMeta::from_json_value(entry),
                active_tab_id: parse_uuid(&entry["active_tab_id"])
                    .map(TabId)
                    .filter(|id| ws.tabs().tab(*id).is_some()),
                focused: entry["focused"].as_bool().unwrap_or(false),
            })
        })
        .collect();
    if !windows.is_empty() {
        let focus = windows
            .iter()
            .rposition(|w| w.focused)
            .unwrap_or(windows.len() - 1);
        for (index, window) in windows.iter_mut().enumerate() {
            window.focused = index == focus;
        }
    }
    windows
}

/// Non-secret local browser state persisted across restarts.
///
/// Bitwarden master passwords, derived keys, access tokens, and decrypted items are
/// intentionally excluded from this type and never written to disk.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersistedBrowserState {
    #[serde(default = "crate::url_clean::default_url_clean_rules")]
    pub url_clean_rules: Vec<crate::url_clean::UrlCleanRule>,
    #[serde(default)]
    pub url_clean_sync_url: Option<String>,
    #[serde(default)]
    pub url_clean_sync_revision: u64,
    #[serde(default)]
    pub workspace_sync_revision: u64,
    #[serde(default)]
    pub workspace_sync_known_ids: Vec<Uuid>,
    #[serde(default)]
    pub workspace_sync_deleted_ids: Vec<Uuid>,
    #[serde(default)]
    pub url_share_endpoint: Option<String>,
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
    #[serde(default)]
    pub open_windows: Vec<PersistedWindowState>,
    #[serde(default)]
    pub last_workspace_id: Option<Uuid>,
    #[serde(default = "default_mcp_listen_addr")]
    pub mcp_listen_addr: String,
    #[serde(default = "default_mcp_allowed_vault_folders")]
    pub mcp_allowed_vault_folders: Vec<String>,
    pub registry: WorkspaceRegistry,
}

const fn default_persist_vault_session() -> bool {
    true
}

impl Default for PersistedBrowserState {
    fn default() -> Self {
        Self {
            url_clean_rules: crate::url_clean::default_url_clean_rules(),
            url_clean_sync_url: None,
            url_clean_sync_revision: 0,
            workspace_sync_revision: 0,
            workspace_sync_known_ids: Vec::new(),
            workspace_sync_deleted_ids: Vec::new(),
            url_share_endpoint: None,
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
            open_windows: Vec::new(),
            last_workspace_id: None,
            mcp_listen_addr: default_mcp_listen_addr(),
            mcp_allowed_vault_folders: default_mcp_allowed_vault_folders(),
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

    pub fn reset_workspace_sync_state(&mut self) {
        self.workspace_sync_revision = 0;
        self.workspace_sync_known_ids.clear();
        self.workspace_sync_deleted_ids.clear();
    }

    pub fn record_deleted_workspace_for_sync(&mut self, id: Uuid) {
        if self.url_clean_sync_url.is_some()
            && !id.is_nil()
            && !self.workspace_sync_deleted_ids.contains(&id)
        {
            self.workspace_sync_deleted_ids.push(id);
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
    #[serde(default = "crate::url_clean::default_url_clean_rules")]
    url_clean_rules: Vec<crate::url_clean::UrlCleanRule>,
    #[serde(default)]
    url_clean_sync_url: Option<String>,
    #[serde(default)]
    url_clean_sync_revision: u64,
    #[serde(default)]
    workspace_sync_revision: u64,
    #[serde(default)]
    workspace_sync_known_ids: Vec<Uuid>,
    #[serde(default)]
    workspace_sync_deleted_ids: Vec<Uuid>,
    #[serde(default)]
    url_share_endpoint: Option<String>,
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
    #[serde(default)]
    open_windows: serde_json::Value,
    #[serde(default)]
    last_workspace_id: serde_json::Value,
    #[serde(default = "default_mcp_listen_addr")]
    mcp_listen_addr: String,
    #[serde(default = "default_mcp_allowed_vault_folders")]
    mcp_allowed_vault_folders: Vec<String>,
    registry: WorkspaceRegistry,
}

fn resolve_bitwarden_connection(
    raw: &RawPersistedBrowserState,
    has_email: bool,
) -> Result<(BitwardenRegion, bool, Option<String>), StorageError> {
    let is_legacy_v1 = raw.schema_version == 1
        && raw.bitwarden_region.is_none()
        && raw.use_custom_server.is_none();
    if is_legacy_v1 {
        if !has_email {
            return Ok((BitwardenRegion::Us, false, None));
        }
        let legacy_raw = raw
            .vaultwarden_server_url
            .as_deref()
            .unwrap_or(BITWARDEN_US_VAULT_URL);
        let clean_srv = VaultwardenClient::validate_server_url(legacy_raw).map_err(|e| {
            StorageError::Corrupted(format!("invalid legacy vaultwarden_server_url: {e}"))
        })?;
        return Ok(if clean_srv == BITWARDEN_US_VAULT_URL {
            (BitwardenRegion::Us, false, None)
        } else if clean_srv == BITWARDEN_EU_VAULT_URL {
            (BitwardenRegion::Eu, false, None)
        } else {
            (BitwardenRegion::Us, true, Some(clean_srv))
        });
    }
    let region = raw.bitwarden_region.unwrap_or_default();
    let clean_custom = match raw.custom_server_url.as_deref().map(str::trim) {
        Some(u) if !u.is_empty() => Some(
            VaultwardenClient::validate_server_url(u)
                .map_err(|e| StorageError::Corrupted(format!("invalid custom_server_url: {e}")))?,
        ),
        _ => None,
    };
    let use_custom = raw.use_custom_server.unwrap_or(false) && clean_custom.is_some();
    Ok((region, use_custom, clean_custom))
}

fn normalize_sync_uuid_list(ids: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for id in ids {
        if !id.is_nil() && seen.insert(id) {
            out.push(id);
        }
    }
    out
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
        .clone()
        .or_else(|| raw.vaultwarden_email.clone())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let vault_device_id = raw
        .vault_device_id
        .filter(|id| !id.is_nil())
        .unwrap_or_else(Uuid::new_v4);

    let (bitwarden_region, use_custom_server, custom_server_url) =
        resolve_bitwarden_connection(&raw, clean_email.is_some())?;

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
        url_clean_rules: crate::url_clean::normalize(raw.url_clean_rules)
            .unwrap_or_else(|_| crate::url_clean::default_url_clean_rules()),
        url_clean_sync_url: raw
            .url_clean_sync_url
            .and_then(|u| crate::url_clean_sync::normalize_url(&u).ok().flatten()),
        url_clean_sync_revision: raw.url_clean_sync_revision,
        workspace_sync_revision: raw.workspace_sync_revision,
        workspace_sync_known_ids: normalize_sync_uuid_list(raw.workspace_sync_known_ids),
        workspace_sync_deleted_ids: normalize_sync_uuid_list(raw.workspace_sync_deleted_ids),
        url_share_endpoint: raw
            .url_share_endpoint
            .and_then(|u| crate::url_share::normalize_endpoint_url(&u).ok().flatten()),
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
        open_windows: normalize_windows(&raw.open_windows, &registry),
        last_workspace_id: parse_uuid(&raw.last_workspace_id)
            .filter(|id| registry.workspace(*id).is_some()),
        mcp_listen_addr: normalize_mcp_listen_addr(&raw.mcp_listen_addr),
        mcp_allowed_vault_folders: normalize_mcp_allowed_vault_folders(
            raw.mcp_allowed_vault_folders,
        ),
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
    fn clean_migration() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("state.json");
        let mut v = serde_json::to_value(PersistedBrowserState::default()).unwrap();
        for k in [
            "url_clean_rules",
            "url_clean_sync_url",
            "url_clean_sync_revision",
            "workspace_sync_revision",
            "workspace_sync_known_ids",
            "workspace_sync_deleted_ids",
        ] {
            v.as_object_mut().unwrap().remove(k);
        }
        std::fs::write(&path, v.to_string()).unwrap();
        let mut state = load_state(&path).unwrap();
        assert_eq!(
            state.url_clean_rules,
            crate::url_clean::default_url_clean_rules()
        );
        assert_eq!(
            (&state.url_clean_sync_url, state.url_clean_sync_revision),
            (&None, 0)
        );
        assert_eq!(
            (
                state.workspace_sync_revision,
                &state.workspace_sync_known_ids,
                &state.workspace_sync_deleted_ids,
            ),
            (0, &vec![], &vec![]),
            "missing workspace sync fields must default cleanly"
        );
        let known_a = Uuid::new_v4();
        let deleted_b = Uuid::new_v4();
        state.workspace_sync_revision = 7;
        state.workspace_sync_known_ids = vec![known_a, Uuid::nil(), known_a];
        state.workspace_sync_deleted_ids = vec![deleted_b, deleted_b];
        state.url_clean_rules.clear();
        save_state_atomic(&path, &state).unwrap();
        let reloaded = load_state(&path).unwrap();
        assert_eq!(reloaded.url_clean_rules, vec![]);
        assert_eq!(
            reloaded.workspace_sync_revision, 7,
            "workspace_sync_revision round-trips"
        );
        assert_eq!(
            reloaded.workspace_sync_known_ids,
            vec![known_a],
            "workspace_sync_known_ids deduplicates and drops nil UUIDs"
        );
        assert_eq!(
            reloaded.workspace_sync_deleted_ids,
            vec![deleted_b],
            "workspace_sync_deleted_ids deduplicates"
        );
    }

    #[test]
    fn share_endpoint_persists_path_and_sanitizes_invalid_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = PersistedBrowserState::default();
        assert_eq!(
            state.url_share_endpoint, None,
            "url_share_endpoint must default to None"
        );
        state.url_share_endpoint = Some("https://example.com/api/inbox?source=browser".to_owned());
        save_state_atomic(&path, &state).unwrap();
        let loaded = load_state(&path).unwrap();
        assert_eq!(
            loaded.url_share_endpoint.as_deref(),
            Some("https://example.com/api/inbox?source=browser"),
            "saved share endpoint path and query must round-trip intact"
        );

        let mut raw = serde_json::to_value(&state).unwrap();
        raw["url_share_endpoint"] = serde_json::json!("  https://example.com/api/inbox  ");
        fs::write(&path, raw.to_string()).unwrap();
        assert_eq!(
            load_state(&path).unwrap().url_share_endpoint.as_deref(),
            Some("https://example.com/api/inbox"),
            "share endpoint whitespace must be trimmed on load"
        );

        for invalid in [
            "file:///tmp/inbox",
            "https://user@example.com/api/inbox",
            "https://example.com/api/inbox#frag",
            "   ",
        ] {
            raw["url_share_endpoint"] = serde_json::json!(invalid);
            fs::write(&path, raw.to_string()).unwrap();
            assert_eq!(
                load_state(&path).unwrap().url_share_endpoint,
                None,
                "invalid or blank share endpoint must sanitize to None: {invalid}"
            );
        }
    }

    #[test]
    fn reordered_tabs_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("order.json");
        let mut state = PersistedBrowserState::default();
        let id = state.registry.workspaces()[0].id();
        let manager = state.registry.workspace_mut(id).unwrap().tabs_mut();
        let tab_a = manager.active_tab_id();
        let [tab_b, tab_c, tab_d, tab_e, tab_f] =
            std::array::from_fn(|_| manager.open_blank_tab().active_tab_id);
        manager.pin_tab(tab_a).unwrap();
        manager.pin_tab(tab_b).unwrap();
        let stack = manager.create_stack_from_tab(tab_c, None).unwrap();
        manager.reorder_tab(tab_d, 2, Some(stack)).unwrap();
        manager.reorder_tab(tab_b, 0, None).unwrap();
        manager.reorder_stack(stack, 6).unwrap();
        manager.reorder_tab(tab_f, 2, None).unwrap();
        save_state_atomic(&path, &state).unwrap();
        let state = load_state(&path).unwrap();
        let tabs = state.registry.workspace(id).unwrap().tabs().tabs();
        assert_eq!(
            tabs.iter()
                .map(|other| (other.id, other.pinned, other.stack_id))
                .collect::<Vec<_>>(),
            [
                (tab_b, true, None),
                (tab_a, true, None),
                (tab_f, false, None),
                (tab_e, false, None),
                (tab_d, false, Some(stack)),
                (tab_c, false, Some(stack))
            ]
        );
    }

    #[test]
    fn layout_restart_repairs_individual_windows_without_losing_tabs() {
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = PersistedBrowserState::default();
        let first = state.registry.workspaces()[0].id();
        let first_tab = state.registry.workspaces()[0].active_tab_id();
        let second = state.registry.create_workspace("Docs", None).unwrap();
        let fallback = WindowRect::new(200., 140., 1440., 900.);
        state.registry.set_window_rect(second, fallback).unwrap();
        let ws = state.registry.workspace_mut(second).unwrap();
        let second_tab = ws.active_tab_id();
        ws.tabs_mut().open_tab("https://docs.example.com/").unwrap();

        save_state_atomic(&path, &state).unwrap();
        let clean_registry = load_state(&path).unwrap().registry;

        let sibling = PersistedWindowState {
            workspace_id: first,
            window_rect: WindowRect::new(-40., 50., 1200., 800.),
            placement: WindowDisplayMeta::default(),
            active_tab_id: Some(first_tab),
            focused: true,
        };
        let mut raw = serde_json::to_value(&state).unwrap();
        raw["last_workspace_id"] = json!(second);
        raw["open_windows"] = json!([
            null, {}, {"workspace_id": "invalid", "focused": true},
            {"workspace_id": second, "active_tab_id": "oops", "focused": "yes",
             "window_rect": {"x": -10, "y": 20, "width": null, "height": 750}},
            sibling,
            {"workspace_id": second, "active_tab_id": first_tab, "focused": 1,
             "window_rect": {"width": 1, "height": "bad"}},
            {"workspace_id": second, "active_tab_id": second_tab, "window_rect": false},
            {"workspace_id": second, "window_rect": null},
            {"workspace_id": second, "window_rect": {"x": 15, "y": 25, "width": 1000}},
            {"workspace_id": second},
            {"workspace_id": 42, "focused": true}
        ]);
        fs::write(&path, raw.to_string()).unwrap();
        let loaded = load_state(&path).unwrap();
        assert_eq!(loaded.registry, clean_registry);
        assert_eq!(loaded.last_workspace_id, Some(second));
        let repaired = PersistedWindowState {
            workspace_id: second,
            window_rect: fallback,
            placement: WindowDisplayMeta::default(),
            active_tab_id: None,
            focused: false,
        };
        assert_eq!(
            loaded.open_windows,
            [
                PersistedWindowState {
                    window_rect: WindowRect::new(-10., 20., 1440., 750.),
                    ..repaired.clone()
                },
                sibling,
                PersistedWindowState {
                    window_rect: WindowRect::new(200., 140., 1., 900.),
                    ..repaired.clone()
                },
                PersistedWindowState {
                    active_tab_id: Some(second_tab),
                    ..repaired.clone()
                },
                repaired.clone(),
                PersistedWindowState {
                    window_rect: WindowRect::new(15., 25., 1000., 900.),
                    ..repaired.clone()
                },
                repaired,
            ]
        );
    }

    #[test]
    fn window_display_meta_round_trips_and_sanitizes_legacy_or_malformed_json() {
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = PersistedBrowserState::default();
        let ws_id = state.registry.workspaces()[0].id();
        let tab_id = state.registry.workspaces()[0].active_tab_id();
        let virtual_screen = WindowRect {
            x: 0.0,
            y: -1200.0,
            width: 1920.0,
            height: 1200.0,
        };
        let meta_with_space_uuid = WindowDisplayMeta {
            display_uuid: Some("DISP-VIRTUAL-A".into()),
            screen_rect: Some(virtual_screen),
            space_id: Some(9),
            space_uuid: Some("SPACE-UUID-9".into()),
        };
        let meta_primary_space = WindowDisplayMeta {
            display_uuid: Some("DISP-PRIMARY".into()),
            screen_rect: Some(WindowRect {
                x: 0.0,
                y: 0.0,
                width: 1440.0,
                height: 900.0,
            }),
            space_id: Some(1),
            space_uuid: None,
        };
        state
            .registry
            .set_window_placement(
                ws_id,
                WindowRect::new(0.0, -1200.0, 1920.0, 1142.0),
                meta_with_space_uuid.clone(),
            )
            .unwrap();
        state.open_windows = vec![
            PersistedWindowState {
                workspace_id: ws_id,
                window_rect: WindowRect::new(0.0, -1200.0, 1920.0, 1142.0),
                placement: meta_with_space_uuid.clone(),
                active_tab_id: Some(tab_id),
                focused: false,
            },
            PersistedWindowState {
                workspace_id: ws_id,
                window_rect: WindowRect::new(100.0, 100.0, 1280.0, 800.0),
                placement: meta_primary_space.clone(),
                active_tab_id: Some(tab_id),
                focused: true,
            },
        ];
        save_state_atomic(&path, &state).unwrap();
        let loaded = load_state(&path).unwrap();
        assert_eq!(
            loaded.registry.workspace(ws_id).unwrap().display_meta(),
            &meta_with_space_uuid
        );
        assert_eq!(loaded.open_windows[0].placement, meta_with_space_uuid);
        assert_eq!(loaded.open_windows[1].placement, meta_primary_space);

        // Legacy state without placement metadata omits empty fields on save.
        let mut raw = serde_json::to_value(&state).unwrap();
        for key in ["display_uuid", "screen_rect", "space_id", "space_uuid"] {
            raw["registry"]["workspaces"][0]
                .as_object_mut()
                .unwrap()
                .remove(key);
            raw["open_windows"][0].as_object_mut().unwrap().remove(key);
        }
        fs::write(&path, raw.to_string()).unwrap();
        let legacy = load_state(&path).unwrap();
        assert!(
            legacy
                .registry
                .workspace(ws_id)
                .unwrap()
                .display_meta()
                .is_empty()
        );
        assert!(legacy.open_windows[0].placement.is_empty());

        // Malformed types and invalid bounds in both open_windows and registry.workspaces are sanitized.
        raw["registry"]["workspaces"][0]["display_uuid"] = json!(123);
        raw["registry"]["workspaces"][0]["screen_rect"] =
            json!({"x": 0, "y": 0, "width": 0, "height": 100});
        raw["registry"]["workspaces"][0]["space_id"] = json!("bad");
        raw["registry"]["workspaces"][0]["space_uuid"] = json!("   ");
        raw["open_windows"][0]["display_uuid"] = json!("   ");
        raw["open_windows"][0]["screen_rect"] = json!(false);
        raw["open_windows"][0]["space_id"] = json!(0);
        raw["open_windows"][0]["space_uuid"] = json!(true);
        fs::write(&path, raw.to_string()).unwrap();
        let sanitized = load_state(&path).unwrap();
        assert!(
            sanitized
                .registry
                .workspace(ws_id)
                .unwrap()
                .display_meta()
                .is_empty()
        );
        assert!(sanitized.open_windows[0].placement.is_empty());
    }

    #[test]
    fn layout_restart_ignores_malformed_top_level_layout_fields() {
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let state = PersistedBrowserState::default();
        let id = state.registry.workspaces()[0].id();
        let mut raw = serde_json::to_value(&state).unwrap();
        for invalid in [json!("bad"), json!({}), json!(42), json!(null)] {
            raw["last_workspace_id"] = invalid.clone();
            raw["open_windows"] = json!([{"workspace_id": id}]);
            fs::write(&path, raw.to_string()).unwrap();
            let loaded = load_state(&path).unwrap();
            assert_eq!(loaded.registry, state.registry);
            assert_eq!(loaded.last_workspace_id, None);
            assert_eq!(loaded.open_windows.len(), 1);
            assert!(loaded.open_windows[0].focused);

            raw["last_workspace_id"] = json!(id);
            raw["open_windows"] = invalid;
            fs::write(&path, raw.to_string()).unwrap();
            let loaded = load_state(&path).unwrap();
            assert_eq!(loaded.registry, state.registry);
            assert_eq!(loaded.last_workspace_id, Some(id));
            assert_eq!(loaded.open_windows, []);
        }
    }

    #[test]
    fn layout_restart_sanitizes_stale_windows_and_focus() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let state = PersistedBrowserState::default();
        let id = state.registry.workspaces()[0].id();
        let unknown_id = Uuid::new_v4();
        let mut json = serde_json::to_value(state).unwrap();
        let window = serde_json::json!({
            "workspace_id": id, "active_tab_id": unknown_id, "focused": true,
            "window_rect": {"x": -20., "y": 30., "width": -1., "height": 2.}
        });
        json["last_workspace_id"] = serde_json::json!(unknown_id);
        json["open_windows"] = serde_json::json!([window, window, window]);
        json["open_windows"][2]["workspace_id"] = serde_json::json!(unknown_id);
        for focused in [true, false] {
            for i in 0..2 {
                json["open_windows"][i]["focused"] = focused.into();
            }
            fs::write(&path, json.to_string()).unwrap();
            let loaded = load_state(&path).unwrap();
            let windows = loaded.open_windows;
            assert_eq!(windows.len(), 2);
            assert!(
                !windows[0].focused && windows[1].focused,
                "last valid window should be focused"
            );
            assert_eq!(windows[0].active_tab_id, None);
            assert_eq!(
                windows[0].window_rect,
                WindowRect::new(-20., 30., 800., 560.)
            );
            assert_eq!(loaded.last_workspace_id, None);
        }
    }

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

        let (pinned_id, stack_id, parent, stacked_b) = {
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
            (t0, sid, t1, tr.spawn_or_restore.unwrap().tab_id)
        };

        save_state_atomic(&path, &state).unwrap();
        let restored = load_state(&path).unwrap();
        let ws = restored.registry.workspace(ws_id).unwrap();
        assert_eq!(ws.active_tab_id(), parent);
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

    #[test]
    fn mcp_settings_migrate_normalize_and_preserve_explicit_empty_folder_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");

        let mut raw = serde_json::to_value(PersistedBrowserState::default())
            .expect("serialize default state");
        raw.as_object_mut()
            .expect("state object")
            .remove("mcp_listen_addr");
        raw.as_object_mut()
            .expect("state object")
            .remove("mcp_allowed_vault_folders");
        fs::write(&path, raw.to_string()).expect("write legacy json");

        let loaded = load_state(&path).expect("load legacy state");
        assert_eq!(
            loaded.mcp_listen_addr, DEFAULT_MCP_LISTEN_ADDR,
            "missing mcp_listen_addr defaults to 127.0.0.1:45921"
        );
        assert_eq!(
            loaded.mcp_allowed_vault_folders,
            vec!["AI".to_owned()],
            "missing mcp_allowed_vault_folders defaults to [\"AI\"]"
        );

        let mut explicit_empty = loaded;
        explicit_empty.mcp_allowed_vault_folders.clear();
        explicit_empty.mcp_listen_addr = "127.0.0.1:46000".to_owned();
        save_state_atomic(&path, &explicit_empty).expect("save explicit empty folders");
        let reloaded = load_state(&path).expect("reload explicit empty folders");
        assert!(
            reloaded.mcp_allowed_vault_folders.is_empty(),
            "explicit empty mcp_allowed_vault_folders must remain empty on reload"
        );
        assert_eq!(
            reloaded.mcp_listen_addr, "127.0.0.1:46000",
            "valid mcp_listen_addr round-trips intact"
        );

        let mut dirty = serde_json::to_value(&reloaded).expect("serialize state");
        dirty["mcp_listen_addr"] = serde_json::json!("not-a-socket-addr");
        dirty["mcp_allowed_vault_folders"] =
            serde_json::json!([" AI ", "", "Work", "AI", "  ", "Work"]);
        fs::write(&path, dirty.to_string()).expect("write dirty json");
        let sanitized = load_state(&path).expect("load dirty state");
        assert_eq!(
            sanitized.mcp_listen_addr, DEFAULT_MCP_LISTEN_ADDR,
            "invalid mcp_listen_addr falls back to default"
        );
        assert_eq!(
            sanitized.mcp_allowed_vault_folders,
            vec!["AI".to_owned(), "Work".to_owned()],
            "folder list trims, strips blanks, and deduplicates preserving order"
        );
        assert_eq!(
            parse_comma_separated_folders(" AI, Ops \n AI , , Staging "),
            vec!["AI".to_owned(), "Ops".to_owned(), "Staging".to_owned()],
            "comma/newline parser trims and deduplicates folder names"
        );
    }
}
