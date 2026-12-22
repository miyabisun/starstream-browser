//! Platform-independent multi-window browser controller, view-model builder, and effect planner.

use std::{collections::BTreeMap, fmt, path::PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    autofill::{
        AutofillError, AutofillExecutionReport, AutofillPayload, format_autofill_status_badge,
        prepare_autofill_for_webview,
    },
    storage::{PersistedBrowserState, load_state_or_recover, save_state_atomic},
    tabs::{
        BLANK_TAB_URL, RestorePlan, ScrollPosition, TabId, TabResidency, TabStackId, TabTransition,
    },
    theme::{Rgba, SystemAppearance, ThemeMode, ThemePalette, ThemeVariant},
    ui_state::{
        ActiveOverlay, ButtonTier, ChromeLayout, RectF, ReloadStopSlot, ShortcutCommand,
        SidebarEntrySpec, resolve_tab_index_for_shortcut, resolve_vault_toolbar_control,
    },
    url_input::normalize_user_input,
    vaultwarden::{
        BITWARDEN_EU_VAULT_URL, BITWARDEN_US_VAULT_URL, BitwardenRegion, MatchedVaultItem,
        VaultError, VaultwardenClient, VaultwardenVault,
    },
    workspace::{WindowId, WindowRect, WorkspaceWindowAction},
};

/// Connection target mode selected in the Bitwarden unlock sheet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultConnectionMode {
    #[default]
    Us,
    Eu,
    Custom,
}

impl VaultConnectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Eu => "eu",
            Self::Custom => "custom",
        }
    }

    pub const fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Eu,
            2 => Self::Custom,
            _ => Self::Us,
        }
    }

    pub const fn from_persisted(state: &PersistedBrowserState) -> Self {
        if state.use_custom_server {
            Self::Custom
        } else {
            match state.bitwarden_region {
                BitwardenRegion::Us => Self::Us,
                BitwardenRegion::Eu => Self::Eu,
            }
        }
    }
}

/// Imperative side effects executed by the native OS shell (`AppKit` + `WKWebView` on macOS).
#[derive(Clone, Debug, PartialEq)]
pub enum PlatformEffect {
    CreateWindow {
        window_id: WindowId,
        workspace_id: Uuid,
        rect: WindowRect,
        initial_tab: Option<RestorePlan>,
    },
    FocusWindow {
        window_id: WindowId,
    },
    CloseWindow {
        window_id: WindowId,
    },
    SpawnOrRestoreWebView {
        window_id: WindowId,
        workspace_id: Uuid,
        plan: RestorePlan,
    },
    ShowActiveWebView {
        window_id: WindowId,
        tab_id: TabId,
    },
    DestroyWebViews {
        window_id: WindowId,
        tab_ids: Vec<TabId>,
    },
    WebViewNavigate {
        window_id: WindowId,
        tab_id: TabId,
        url: String,
    },
    WebViewGoBack {
        window_id: WindowId,
        tab_id: TabId,
    },
    WebViewGoForward {
        window_id: WindowId,
        tab_id: TabId,
    },
    WebViewReload {
        window_id: WindowId,
        tab_id: TabId,
    },
    WebViewStop {
        window_id: WindowId,
        tab_id: TabId,
    },
    FocusAddressBar {
        window_id: WindowId,
    },
    RemoveWebsiteDataStore {
        workspace_id: Uuid,
    },
    RequestLiveUrlForAutofill {
        window_id: WindowId,
        tab_id: TabId,
        cipher_id: String,
    },
    SyncWindowUi {
        window_id: WindowId,
    },
}

/// Snapshot reported by a live native `WebView` upon navigation, title, or history change.
#[derive(Clone, Copy, Debug)]
pub struct WebViewStateUpdate<'a> {
    pub url: Option<&'a str>,
    pub title: Option<&'a str>,
    pub is_loading: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Semantic tone for transient feedback banners/pills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusTone {
    Success,
    Warning,
    Danger,
}

/// Transient feedback banner displayed without adding permanent chrome rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusNotice {
    pub tone: StatusTone,
    pub message: String,
}

struct ActiveUnlockJob {
    job_id: u64,
    window_id: WindowId,
    mode: VaultConnectionMode,
    server_url: String,
    email_lower: String,
    master_password: Zeroizing<String>,
    client: VaultwardenClient,
}

impl Drop for ActiveUnlockJob {
    fn drop(&mut self) {
        self.server_url.zeroize();
        self.email_lower.zeroize();
        self.master_password.zeroize();
    }
}

#[derive(Default)]
struct WindowUiSession {
    settings_open: bool,
    overlay: ActiveOverlay,
    workspace_sheet_focus_create: bool,
    pending_delete_workspace_id: Option<Uuid>,
    overlay_error: Option<String>,
    vault_connection_mode: Option<VaultConnectionMode>,
    vault_needs_two_factor: bool,
    pending_two_factor_password: Option<Zeroizing<String>>,
    pending_two_factor_email: Option<String>,
    pending_two_factor_mode: Option<VaultConnectionMode>,
    pending_two_factor_server_url: Option<String>,
    pending_two_factor_provider: Option<String>,
    status_notice: Option<StatusNotice>,
}

impl WindowUiSession {
    fn clear_pending_two_factor(&mut self) {
        if let Some(mut pw) = self.pending_two_factor_password.take() {
            pw.zeroize();
        }
        if let Some(mut em) = self.pending_two_factor_email.take() {
            em.zeroize();
        }
        self.pending_two_factor_mode = None;
        if let Some(mut srv) = self.pending_two_factor_server_url.take() {
            srv.zeroize();
        }
        if let Some(mut prov) = self.pending_two_factor_provider.take() {
            prov.zeroize();
        }
    }
}

impl Drop for WindowUiSession {
    fn drop(&mut self) {
        self.clear_pending_two_factor();
    }
}

impl fmt::Debug for WindowUiSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowUiSession")
            .field("overlay", &self.overlay)
            .field(
                "pending_delete_workspace_id",
                &self.pending_delete_workspace_id,
            )
            .field("overlay_error", &self.overlay_error)
            .field("vault_connection_mode", &self.vault_connection_mode)
            .field("vault_needs_two_factor", &self.vault_needs_two_factor)
            .field(
                "pending_two_factor_password",
                &self
                    .pending_two_factor_password
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("status_notice", &self.status_notice)
            .finish_non_exhaustive()
    }
}

/// Outcome returned when starting an asynchronous or synchronous Bitwarden unlock job.
pub type BeginVaultUnlockOutcome = Result<
    (
        u64,
        VaultwardenClient,
        Zeroizing<String>,
        Vec<PlatformEffect>,
    ),
    Vec<PlatformEffect>,
>;

/// Serializable RGBA color array `[r, g, b, a]` in `0.0..=1.0` sRGB floats for native drawing.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColorF(pub [f64; 4]);

impl From<Rgba> for ColorF {
    fn from(c: Rgba) -> Self {
        Self(c.to_f64_array())
    }
}

/// Serializable 6-layer theme palette sent to native drawing views.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SerializedPalette {
    pub is_dark: bool,
    pub surface: ColorF,
    pub surface_subtle: ColorF,
    pub surface_raised: ColorF,
    pub surface_sunken: ColorF,
    pub scrim: ColorF,
    pub on_surface: ColorF,
    pub muted: ColorF,
    pub border_subtle: ColorF,
    pub border_control: ColorF,
    pub hover: ColorF,
    pub active: ColorF,
    pub primary: ColorF,
    pub on_primary: ColorF,
    pub primary_hover: ColorF,
    pub primary_subtle: ColorF,
    pub success: ColorF,
    pub success_subtle: ColorF,
    pub warning: ColorF,
    pub warning_subtle: ColorF,
    pub danger: ColorF,
    pub danger_subtle: ColorF,
    pub on_danger: ColorF,
}

impl SerializedPalette {
    pub fn from_variant(variant: ThemeVariant) -> Self {
        let p: &ThemePalette = variant.palette();
        Self {
            is_dark: variant == ThemeVariant::Sumi,
            surface: p.surface.into(),
            surface_subtle: p.surface_subtle.into(),
            surface_raised: p.surface_raised.into(),
            surface_sunken: p.surface_sunken.into(),
            scrim: p.scrim.into(),
            on_surface: p.on_surface.into(),
            muted: p.muted.into(),
            border_subtle: p.border_subtle.into(),
            border_control: p.border_control.into(),
            hover: p.hover.into(),
            active: p.active.into(),
            primary: p.primary.into(),
            on_primary: p.on_primary.into(),
            primary_hover: p.primary_hover.into(),
            primary_subtle: p.primary_subtle.into(),
            success: p.success.into(),
            success_subtle: p.success_subtle.into(),
            warning: p.warning.into(),
            warning_subtle: p.warning_subtle.into(),
            danger: p.danger.into(),
            danger_subtle: p.danger_subtle.into(),
            on_danger: p.on_danger.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SerializedRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl From<RectF> for SerializedRect {
    fn from(r: RectF) -> Self {
        Self {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavStateViewModel {
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub reload_shows_stop: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatusViewModel {
    pub label: String,
    pub tier: String,
    pub is_unlocked: bool,
    pub is_unlocking: bool,
    pub connection_mode: String,
    pub custom_server_url: String,
    pub server_url: String,
    pub email: String,
    pub item_count: usize,
    pub needs_two_factor: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TabViewModel {
    pub id: String,
    pub title: String,
    pub url: String,
    pub is_active: bool,
    pub is_suspended: bool,
    pub is_pinned: bool,
    pub stack_id: Option<String>,
    pub rect: Option<SerializedRect>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabStackViewModel {
    pub id: String,
    pub title: String,
    pub tab_count: usize,
    pub collapsed: bool,
    pub contains_active_tab: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct StackRailViewModel {
    pub rect: SerializedRect,
    pub contains_active_tab: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SidebarRowViewModel {
    Tab {
        tab_id: String,
        stack_id: Option<String>,
        title: String,
        is_active: bool,
        is_suspended: bool,
        is_pinned: bool,
        rect: SerializedRect,
    },
    StackHeader {
        stack_id: String,
        title: String,
        tab_count: usize,
        collapsed: bool,
        contains_active_tab: bool,
        rect: SerializedRect,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceItemViewModel {
    pub id: String,
    pub name: String,
    pub preferred_folder: Option<String>,
    pub tab_count: usize,
    pub is_current_window: bool,
    pub is_open_elsewhere: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCandidateViewModel {
    pub cipher_id: String,
    pub name: String,
    pub username_hint: String,
    pub folder_name: Option<String>,
    pub preferred_folder_matched: bool,
    pub has_totp: bool,
    pub is_recommended_primary: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsPaneViewModel {
    pub version: String,
    pub preferred_folder: String,
    pub release: Option<crate::updater::Release>,
    pub update_primary: bool,
    pub busy: bool,
    pub status: String,
    pub error: String,
}

/// Complete per-window UI snapshot consumed by the native `AppKit` presenter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowViewModel {
    pub window_id: u64,
    pub workspace_id: String,
    pub workspace_name: String,
    pub window_title: String,
    pub theme_mode: String,
    pub palette: SerializedPalette,
    pub toolbar_rect: SerializedRect,
    pub sidebar_rect: SerializedRect,
    pub sidebar_header_rect: SerializedRect,
    pub sidebar_footer_rect: SerializedRect,
    pub webview_rect: SerializedRect,
    pub back_rect: SerializedRect,
    pub forward_rect: SerializedRect,
    pub reload_stop_rect: SerializedRect,
    pub address_rect: SerializedRect,
    pub vault_rect: SerializedRect,
    pub vault_manage_rect: Option<SerializedRect>,
    pub settings_open: bool,
    pub hamburger_update_highlight: bool,
    pub settings: SettingsPaneViewModel,
    pub hamburger_rect: SerializedRect,
    pub workspace_select_rect: SerializedRect,
    pub workspace_add_rect: SerializedRect,
    pub tabs_viewport_rect: SerializedRect,
    pub tabs_content_height: f64,
    pub pinned_divider_rect: Option<SerializedRect>,
    pub stack_rails: Vec<StackRailViewModel>,
    pub new_tab_rect: SerializedRect,
    pub active_tab_id: String,
    pub navigation: NavStateViewModel,
    pub address_text: String,
    pub vault: VaultStatusViewModel,
    pub active_overlay: String,
    pub workspace_sheet_focus_create: bool,
    pub pending_delete_workspace_id: Option<String>,
    pub pending_delete_workspace_name: Option<String>,
    pub overlay_error: Option<String>,
    pub status_notice: Option<StatusNotice>,
    pub sidebar_rows: Vec<SidebarRowViewModel>,
    pub stacks: Vec<TabStackViewModel>,
    pub tabs: Vec<TabViewModel>,
    pub workspaces: Vec<WorkspaceItemViewModel>,
    pub candidates: Vec<VaultCandidateViewModel>,
}

/// Multi-window browser controller coordinating Workspaces, virtual tab LRU, and Bitwarden.
pub struct AppController {
    update: SettingsPaneViewModel,
    state_path: PathBuf,
    persisted: PersistedBrowserState,
    state_dirty: bool,
    system_appearance: SystemAppearance,
    vault: VaultwardenVault,
    vault_unlock_seq: u64,
    active_vault_unlock_job: Option<ActiveUnlockJob>,
    next_window_seq: u64,
    sessions: BTreeMap<WindowId, WindowUiSession>,
}

impl AppController {
    pub fn load_from_disk(state_path: PathBuf, system_appearance: SystemAppearance) -> Self {
        let state_path = std::path::absolute(&state_path).unwrap_or(state_path);
        let recovered = load_state_or_recover(&state_path);
        let mut sessions = BTreeMap::new();
        if let Some(err) = recovered.recovery_error {
            let mut initial_session = WindowUiSession::default();
            initial_session.status_notice = Some(StatusNotice {
                tone: StatusTone::Danger,
                message: format!("保存状態の復元に失敗したため初期化しました ({err})"),
            });
            sessions.insert(WindowId(1), initial_session);
        }
        Self {
            state_path,
            persisted: recovered.state,
            update: SettingsPaneViewModel::default(),
            state_dirty: false,
            system_appearance,
            vault: VaultwardenVault::new(),
            vault_unlock_seq: 0,
            active_vault_unlock_job: None,
            next_window_seq: 0,
            sessions,
        }
    }

    pub fn new_in_memory(state_path: PathBuf, system_appearance: SystemAppearance) -> Self {
        let state_path = std::path::absolute(&state_path).unwrap_or(state_path);
        Self {
            state_path,
            persisted: PersistedBrowserState::default(),
            update: SettingsPaneViewModel::default(),
            state_dirty: false,
            system_appearance,
            vault: VaultwardenVault::new(),
            vault_unlock_seq: 0,
            active_vault_unlock_job: None,
            next_window_seq: 0,
            sessions: BTreeMap::new(),
        }
    }

    pub fn restart_cli_args(&self) -> Result<[String; 2], String> {
        let abs = if self.state_path.is_absolute() {
            self.state_path.clone()
        } else {
            std::path::absolute(&self.state_path)
                .map_err(|_| "状態ファイルのパスを解決できませんでした。".to_owned())?
        };
        let path_str = abs
            .to_str()
            .ok_or_else(|| "状態ファイルのパスに無効な文字が含まれています。".to_owned())?;
        Ok(["--state".to_owned(), path_str.to_owned()])
    }

    pub const fn persisted(&self) -> &PersistedBrowserState {
        &self.persisted
    }

    pub fn configure_workspace(
        &mut self,
        workspace_id: Uuid,
        name: &str,
        preferred_folder: Option<String>,
    ) -> Result<Vec<PlatformEffect>, crate::workspace::WorkspaceError> {
        self.persisted
            .registry
            .rename_workspace(workspace_id, name)?;
        self.persisted
            .registry
            .set_preferred_vault_folder(workspace_id, preferred_folder)?;
        self.persist();
        Ok(self.sync_all_windows_effects())
    }

    pub const fn vault(&self) -> &VaultwardenVault {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut VaultwardenVault {
        &mut self.vault
    }

    pub fn resolved_theme(&self) -> ThemeVariant {
        self.persisted.theme_mode.resolve(self.system_appearance)
    }

    pub const fn has_dirty_state(&self) -> bool {
        self.state_dirty
    }

    pub const fn is_vault_unlock_in_progress(&self) -> bool {
        self.active_vault_unlock_job.is_some()
    }

    pub fn persist(&mut self) {
        let _ = self.flush_pending_save();
    }

    pub fn flush_pending_save(&mut self) -> Result<(), String> {
        save_state_atomic(&self.state_path, &self.persisted)
            .map_err(|_| "設定を保存できませんでした。".to_owned())?;
        self.state_dirty = false;
        Ok(())
    }

    pub fn begin_update(&mut self, install: bool) -> Option<Vec<PlatformEffect>> {
        if self.update.busy || install != self.update.release.as_ref().is_some_and(|r| r.available)
        {
            return None;
        }
        self.update.busy = true;
        self.update.error.clear();
        self.update.status = if install {
            "更新ファイルを取得・検証中…"
        } else {
            "確認中…"
        }
        .into();
        Some(self.sync_all_windows_effects())
    }

    pub fn available_tag(&self) -> Option<String> {
        self.update
            .release
            .as_ref()
            .filter(|r| r.available)
            .map(|r| r.tag.clone())
    }

    pub fn finish_check(
        &mut self,
        result: Result<Option<crate::updater::Release>, String>,
    ) -> Vec<PlatformEffect> {
        self.update.busy = false;
        match result {
            Ok(release) => {
                self.update.error.clear();
                self.update.release = release;
            }
            Err(e) => self.update.error = e,
        }
        self.update.status = match self.available_tag() {
            Some(tag) => format!("新しいバージョン {tag} が利用可能です"),
            None if self.update.error.is_empty() => "最新のバージョンです".into(),
            None => String::new(),
        };
        self.sync_all_windows_effects()
    }

    pub fn toggle_settings_pane(&mut self, w: WindowId) -> Vec<PlatformEffect> {
        if self.sessions.get(&w).is_some_and(|s| s.settings_open) {
            return self.close_settings_pane(w);
        }
        self.sessions
            .entry(w)
            .or_default()
            .pending_delete_workspace_id = None;
        let effects = self.dismiss_overlay(w);
        self.sessions.entry(w).or_default().settings_open = true;
        effects
    }

    pub fn close_settings_pane(&mut self, w: WindowId) -> Vec<PlatformEffect> {
        self.sessions.entry(w).or_default().settings_open = false;
        vec![PlatformEffect::SyncWindowUi { window_id: w }]
    }

    pub fn flush_dirty_state(&mut self) -> bool {
        if self.state_dirty {
            self.persist();
            true
        } else {
            false
        }
    }

    fn alloc_window_id(&mut self) -> WindowId {
        self.next_window_seq = self.next_window_seq.saturating_add(1);
        WindowId(self.next_window_seq)
    }

    pub fn open_window_ids(&self) -> Vec<WindowId> {
        self.persisted
            .registry
            .workspaces()
            .iter()
            .filter_map(|ws| self.persisted.registry.window_for_workspace(ws.id()))
            .collect()
    }

    fn sync_all_windows_effects(&self) -> Vec<PlatformEffect> {
        self.open_window_ids()
            .into_iter()
            .map(|window_id| PlatformEffect::SyncWindowUi { window_id })
            .collect()
    }

    /// Launches the initial Workspace window on application startup.
    pub fn bootstrap_initial_window(&mut self) -> Vec<PlatformEffect> {
        let first_ws_id = self.persisted.registry.workspaces()[0].id();
        self.open_or_focus_workspace(first_ws_id)
    }

    /// Opens a new window for `workspace_id` or focuses its existing window (`1 Window = 1 Workspace`).
    pub fn open_or_focus_workspace(&mut self, workspace_id: Uuid) -> Vec<PlatformEffect> {
        let Ok(plan) = self
            .persisted
            .registry
            .plan_window_for_workspace(workspace_id)
        else {
            return Vec::new();
        };

        match plan {
            WorkspaceWindowAction::FocusExisting { window_id, .. } => {
                vec![
                    PlatformEffect::FocusWindow { window_id },
                    PlatformEffect::SyncWindowUi { window_id },
                ]
            }
            WorkspaceWindowAction::OpenNewWindow { workspace_id } => {
                let win_id = self.alloc_window_id();
                if self
                    .persisted
                    .registry
                    .bind_window(win_id, workspace_id)
                    .is_err()
                {
                    return Vec::new();
                }
                self.sessions.entry(win_id).or_default();

                let (rect, cold_transition) = {
                    let Some(ws) = self.persisted.registry.workspace_mut(workspace_id) else {
                        return Vec::new();
                    };
                    (ws.window_rect(), ws.tabs_mut().prepare_cold_restore())
                };

                let mut effects = vec![PlatformEffect::CreateWindow {
                    window_id: win_id,
                    workspace_id,
                    rect,
                    initial_tab: cold_transition.spawn_or_restore,
                }];
                effects.extend(self.sync_all_windows_effects());
                effects
            }
        }
    }

    pub fn handle_window_closed(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if self
            .active_vault_unlock_job
            .as_ref()
            .is_some_and(|job| job.window_id == window_id)
        {
            self.active_vault_unlock_job = None;
        }
        if let Some(mut removed) = self.sessions.remove(&window_id) {
            removed.clear_pending_two_factor();
        }
        let _ = self.persisted.registry.unbind_window(window_id);
        self.persist();
        self.sync_all_windows_effects()
    }

    pub fn handle_window_resized(
        &mut self,
        window_id: WindowId,
        rect: WindowRect,
    ) -> Vec<PlatformEffect> {
        if let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) {
            let normalized = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
            let changed = self
                .persisted
                .registry
                .workspace(ws_id)
                .is_some_and(|ws| ws.window_rect() != normalized);
            if changed
                && self
                    .persisted
                    .registry
                    .set_window_rect(ws_id, normalized)
                    .is_ok()
            {
                self.state_dirty = true;
            }
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn set_theme_mode(&mut self, mode: ThemeMode) -> Vec<PlatformEffect> {
        self.persisted.theme_mode = mode;
        self.persist();
        self.sync_all_windows_effects()
    }

    pub fn cycle_theme_mode(&mut self) -> Vec<PlatformEffect> {
        let next = match self.persisted.theme_mode {
            ThemeMode::Sumi => ThemeMode::Yuki,
            ThemeMode::Yuki => ThemeMode::Auto,
            ThemeMode::Auto => ThemeMode::Sumi,
        };
        self.set_theme_mode(next)
    }

    pub fn update_system_appearance(
        &mut self,
        appearance: SystemAppearance,
    ) -> Vec<PlatformEffect> {
        self.system_appearance = appearance;
        self.sync_all_windows_effects()
    }

    fn apply_tab_transition(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
        transition: TabTransition,
    ) -> Vec<PlatformEffect> {
        let mut effects = Vec::new();
        self.sessions.entry(window_id).or_default().settings_open = false;
        if !transition.destroy_webviews.is_empty() {
            effects.push(PlatformEffect::DestroyWebViews {
                window_id,
                tab_ids: transition.destroy_webviews,
            });
        }
        if let Some(plan) = transition.spawn_or_restore {
            effects.push(PlatformEffect::SpawnOrRestoreWebView {
                window_id,
                workspace_id,
                plan,
            });
        }
        effects.push(PlatformEffect::ShowActiveWebView {
            window_id,
            tab_id: transition.active_tab_id,
        });
        effects.push(PlatformEffect::SyncWindowUi { window_id });
        effects
    }

    fn clear_tab_notices(&mut self, window_id: WindowId) {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
    }

    fn window_tabs_mut(&mut self, window_id: WindowId) -> Option<&mut crate::tabs::TabManager> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        Some(self.persisted.registry.workspace_mut(ws_id)?.tabs_mut())
    }

    pub fn retain_popup_opener(&mut self, window_id: WindowId, tab_id: TabId) {
        if let Some(tabs) = self.window_tabs_mut(window_id) {
            tabs.retain_popup_opener(tab_id);
        }
    }

    pub fn release_popup_opener(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
    ) -> Vec<PlatformEffect> {
        let Some(tabs) = self.window_tabs_mut(window_id) else {
            return Vec::new();
        };
        let tab_ids = tabs.release_popup_opener(tab_id);
        if tab_ids.is_empty() {
            return Vec::new();
        }
        vec![PlatformEffect::DestroyWebViews { window_id, tab_ids }]
    }

    pub fn open_adopted_popup_tab(
        &mut self,
        window_id: WindowId,
        url: Option<&str>,
    ) -> Option<(TabId, Vec<PlatformEffect>)> {
        self.adopt_popup_from(window_id, None, url)
    }

    pub fn adopt_popup_from(
        &mut self,
        window_id: WindowId,
        opener: Option<TabId>,
        url: Option<&str>,
    ) -> Option<(TabId, Vec<PlatformEffect>)> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        let tabs = self.persisted.registry.workspace_mut(ws_id)?.tabs_mut();
        let transition = tabs
            .open_adopted_popup_tab(opener.unwrap_or_else(|| tabs.active_tab_id()), url)
            .ok()?;
        let id = transition.active_tab_id;
        self.clear_tab_notices(window_id);
        self.persist();
        Some((id, self.apply_tab_transition(window_id, ws_id, transition)))
    }

    pub fn open_new_tab(&mut self, window_id: WindowId, url: Option<&str>) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let transition_res = {
            let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
                return Vec::new();
            };
            match url {
                Some(u) => ws.tabs_mut().open_tab(u),
                None => Ok(ws.tabs_mut().open_blank_tab()),
            }
        };

        match transition_res {
            Ok(transition) => {
                self.persist();
                let mut effects = self.apply_tab_transition(window_id, ws_id, transition);
                if url.is_none() {
                    effects.push(PlatformEffect::FocusAddressBar { window_id });
                }
                effects
            }
            Err(err) => {
                self.set_window_notice(
                    window_id,
                    StatusTone::Danger,
                    format!("タブを開けませんでした: {err}"),
                );
                vec![PlatformEffect::SyncWindowUi { window_id }]
            }
        }
    }

    pub fn select_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let Ok(transition) = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .ok_or(())
            .and_then(|ws| ws.tabs_mut().select_tab(tab_id).map_err(|_| ()))
        else {
            return Vec::new();
        };
        self.persist();
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn close_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let Ok(transition) = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .ok_or(())
            .and_then(|ws| ws.tabs_mut().close_tab(tab_id).map_err(|_| ()))
        else {
            return Vec::new();
        };
        self.persist();
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn close_active_tab(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let Some((active_id, is_pinned)) = self.persisted.registry.workspace(ws_id).map(|ws| {
            let active = ws.tabs().active_tab();
            (active.id, active.pinned)
        }) else {
            return Vec::new();
        };
        if is_pinned {
            self.set_window_notice(
                window_id,
                StatusTone::Warning,
                "固定タブは右クリックメニューから閉じるか固定を解除してください".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        self.close_tab(window_id, active_id)
    }

    pub fn reload_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let Some(residency) = self
            .persisted
            .registry
            .workspace(ws_id)
            .and_then(|ws| ws.tabs().tab(tab_id))
            .map(|t| t.residency)
        else {
            return Vec::new();
        };
        match residency {
            TabResidency::Live => vec![PlatformEffect::WebViewReload { window_id, tab_id }],
            TabResidency::Suspended => self.select_tab(window_id, tab_id),
        }
    }

    pub fn pin_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().pin_tab(tab_id).is_ok());
        if !ok {
            return Vec::new();
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn unpin_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().unpin_tab(tab_id).is_ok());
        if !ok {
            return Vec::new();
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn toggle_pin_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().toggle_pin_tab(tab_id).is_ok());
        if !ok {
            return Vec::new();
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn create_stack_from_tab(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().create_stack_from_tab(tab_id, None).is_ok());
        if !ok {
            return Vec::new();
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn move_tab_to_stack(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().move_tab_to_stack(tab_id, stack_id).is_ok());
        if !ok {
            return Vec::new();
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn remove_tab_from_stack(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().remove_tab_from_stack(tab_id).is_ok());
        if !ok {
            return Vec::new();
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn ungroup_stack(
        &mut self,
        window_id: WindowId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().ungroup_stack(stack_id).is_ok());
        if !ok {
            return Vec::new();
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn toggle_stack_collapsed(
        &mut self,
        window_id: WindowId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let ok = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .is_some_and(|ws| ws.tabs_mut().toggle_stack_collapsed(stack_id).is_ok());
        if !ok {
            return Vec::new();
        }
        self.persist();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn open_new_tab_in_stack(
        &mut self,
        window_id: WindowId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
        let Ok(transition) = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .ok_or(())
            .and_then(|ws| {
                ws.tabs_mut()
                    .open_blank_tab_in_stack(stack_id)
                    .map_err(|_| ())
            })
        else {
            return Vec::new();
        };
        self.persist();
        let mut effects = self.apply_tab_transition(window_id, ws_id, transition);
        effects.push(PlatformEffect::FocusAddressBar { window_id });
        effects
    }

    pub fn close_stack_tabs(
        &mut self,
        window_id: WindowId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
        let Ok(transition) = self
            .persisted
            .registry
            .workspace_mut(ws_id)
            .ok_or(())
            .and_then(|ws| ws.tabs_mut().close_stack_tabs(stack_id).map_err(|_| ()))
        else {
            return Vec::new();
        };
        self.persist();
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn open_link_in_tab_stack(
        &mut self,
        window_id: WindowId,
        source_tab_id: TabId,
        raw_url: &str,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
        let transition_res = {
            let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
                return Vec::new();
            };
            ws.tabs_mut().open_link_in_tab_stack(source_tab_id, raw_url)
        };
        match transition_res {
            Ok(transition) => {
                self.persist();
                self.apply_tab_transition(window_id, ws_id, transition)
            }
            Err(err) => {
                self.set_window_notice(
                    window_id,
                    StatusTone::Danger,
                    format!("タブスタックで開けませんでした: {err}"),
                );
                vec![PlatformEffect::SyncWindowUi { window_id }]
            }
        }
    }

    pub fn submit_address_bar(
        &mut self,
        window_id: WindowId,
        raw_input: &str,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let target_url = match normalize_user_input(raw_input) {
            Ok(target) => target.into_url(),
            Err(err) => {
                self.set_window_notice(
                    window_id,
                    StatusTone::Danger,
                    format!("移動できない URL です: {err}"),
                );
                return vec![PlatformEffect::SyncWindowUi { window_id }];
            }
        };

        let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
            return Vec::new();
        };
        let active_id = ws.active_tab_id();
        if let Err(err) = ws.tabs_mut().update_url(active_id, &target_url) {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                format!("移動できない URL です: {err}"),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
            session.settings_open = false;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
        self.persist();
        vec![
            PlatformEffect::WebViewNavigate {
                window_id,
                tab_id: active_id,
                url: target_url,
            },
            PlatformEffect::SyncWindowUi { window_id },
        ]
    }

    pub fn navigate_back(&self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some((active_id, can_back, _, _)) = self.active_tab_full_flags(window_id) else {
            return Vec::new();
        };
        if !can_back {
            return Vec::new();
        }
        vec![PlatformEffect::WebViewGoBack {
            window_id,
            tab_id: active_id,
        }]
    }

    pub fn navigate_forward(&self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some((active_id, _, can_fwd, _)) = self.active_tab_full_flags(window_id) else {
            return Vec::new();
        };
        if !can_fwd {
            return Vec::new();
        }
        vec![PlatformEffect::WebViewGoForward {
            window_id,
            tab_id: active_id,
        }]
    }

    pub fn toggle_reload_or_stop(&self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some((active_id, _, _, is_loading)) = self.active_tab_full_flags(window_id) else {
            return Vec::new();
        };
        match ReloadStopSlot::from_loading(is_loading) {
            ReloadStopSlot::Reload => vec![PlatformEffect::WebViewReload {
                window_id,
                tab_id: active_id,
            }],
            ReloadStopSlot::Stop => vec![PlatformEffect::WebViewStop {
                window_id,
                tab_id: active_id,
            }],
        }
    }

    fn active_tab_full_flags(&self, window_id: WindowId) -> Option<(TabId, bool, bool, bool)> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        let ws = self.persisted.registry.workspace(ws_id)?;
        let tab = ws.tabs().active_tab();
        Some((
            tab.id,
            tab.history.can_go_back,
            tab.history.can_go_forward,
            tab.is_loading,
        ))
    }

    pub fn on_webview_state_changed(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        update: WebViewStateUpdate<'_>,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let mut persist_needed = false;
        if let Some(ws) = self.persisted.registry.workspace_mut(ws_id) {
            if let Some(raw_url) = update.url.filter(|u| !u.is_empty())
                && ws.tabs_mut().update_url(tab_id, raw_url).is_ok()
            {
                persist_needed = true;
            }
            if let Some(raw_title) = update.title
                && ws.tabs_mut().update_title(tab_id, raw_title).is_ok()
            {
                persist_needed = true;
            }
            let _ = ws.tabs_mut().update_loading(tab_id, update.is_loading);
            let _ = ws.tabs_mut().update_history_state(
                tab_id,
                update.can_go_back,
                update.can_go_forward,
            );
        }
        if persist_needed {
            self.persist();
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn on_webview_scroll_updated(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        scroll: ScrollPosition,
    ) {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return;
        };
        let normalized = ScrollPosition::new(scroll.x, scroll.y);
        if let Some(ws) = self.persisted.registry.workspace_mut(ws_id) {
            let changed = ws
                .tabs()
                .tab(tab_id)
                .is_some_and(|t| t.scroll != normalized);
            if changed && ws.tabs_mut().update_scroll(tab_id, normalized).is_ok() {
                self.state_dirty = true;
            }
        }
    }

    pub fn open_overlay(
        &mut self,
        window_id: WindowId,
        overlay: ActiveOverlay,
    ) -> Vec<PlatformEffect> {
        let default_mode = VaultConnectionMode::from_persisted(&self.persisted);
        let session = self.sessions.entry(window_id).or_default();
        if overlay == ActiveOverlay::VaultUnlockSheet
            && (session.overlay != ActiveOverlay::VaultUnlockSheet
                || session.vault_connection_mode.is_none())
        {
            session.vault_connection_mode = Some(default_mode);
        }
        if overlay == ActiveOverlay::WorkspaceSheet {
            session.workspace_sheet_focus_create = true;
        }
        session.overlay = overlay;
        session.pending_delete_workspace_id = None;
        session.overlay_error = None;
        if overlay == ActiveOverlay::VaultUnlockSheet {
            vec![PlatformEffect::SyncWindowUi { window_id }]
        } else {
            self.cancel_unlock_and_sync(window_id)
        }
    }

    fn cancel_unlock_and_sync(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.clear_pending_two_factor();
            session.vault_needs_two_factor = false;
        }
        if self
            .active_vault_unlock_job
            .as_ref()
            .is_some_and(|job| job.window_id == window_id)
        {
            self.active_vault_unlock_job = None;
            self.sync_all_windows_effects()
        } else {
            vec![PlatformEffect::SyncWindowUi { window_id }]
        }
    }

    pub fn open_workspace_sheet(
        &mut self,
        window_id: WindowId,
        focus_create: bool,
    ) -> Vec<PlatformEffect> {
        let fx = self.open_overlay(window_id, ActiveOverlay::WorkspaceSheet);
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.workspace_sheet_focus_create = focus_create;
        }
        fx
    }

    pub fn dismiss_overlay(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            if session.overlay == ActiveOverlay::None && session.settings_open {
                return self.close_settings_pane(window_id);
            }
            if session.pending_delete_workspace_id.is_some() {
                session.pending_delete_workspace_id = None;
            } else {
                let was_unlock_sheet = session.overlay == ActiveOverlay::VaultUnlockSheet;
                session.overlay = ActiveOverlay::None;
                session.overlay_error = None;
                if was_unlock_sheet {
                    return self.cancel_unlock_and_sync(window_id);
                }
            }
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn create_and_open_workspace(
        &mut self,
        caller_window_id: WindowId,
        name: &str,
        preferred_folder: Option<String>,
    ) -> Vec<PlatformEffect> {
        let new_ws_id = match self.persisted.registry.create_workspace_near(
            name,
            preferred_folder,
            Some(caller_window_id),
        ) {
            Ok(id) => id,
            Err(err) => {
                let session = self.sessions.entry(caller_window_id).or_default();
                session.overlay_error = Some(format!("Workspace 名を入力してください ({err})"));
                return vec![PlatformEffect::SyncWindowUi {
                    window_id: caller_window_id,
                }];
            }
        };

        if let Some(session) = self.sessions.get_mut(&caller_window_id) {
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
            session.pending_delete_workspace_id = None;
        }
        self.persist();
        self.open_or_focus_workspace(new_ws_id)
    }

    pub fn select_workspace_from_sheet(
        &mut self,
        caller_window_id: WindowId,
        target_workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&caller_window_id) {
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
            session.pending_delete_workspace_id = None;
        }
        let mut effects = vec![PlatformEffect::SyncWindowUi {
            window_id: caller_window_id,
        }];
        effects.extend(self.open_or_focus_workspace(target_workspace_id));
        effects
    }

    /// Enters cancel-default confirmation before deleting a Workspace and its `WKWebsiteDataStore`.
    pub fn request_delete_workspace(
        &mut self,
        caller_window_id: WindowId,
        workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        if self.persisted.registry.workspace(workspace_id).is_none() {
            return Vec::new();
        }
        let session = self.sessions.entry(caller_window_id).or_default();
        session.pending_delete_workspace_id = Some(workspace_id);
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi {
            window_id: caller_window_id,
        }]
    }

    pub fn cancel_delete_workspace(&mut self, caller_window_id: WindowId) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&caller_window_id) {
            session.pending_delete_workspace_id = None;
        }
        vec![PlatformEffect::SyncWindowUi {
            window_id: caller_window_id,
        }]
    }

    pub fn confirm_delete_workspace(
        &mut self,
        caller_window_id: WindowId,
        workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        let Ok(outcome) = self.persisted.registry.delete_workspace(workspace_id) else {
            return Vec::new();
        };

        if let Some(session) = self.sessions.get_mut(&caller_window_id) {
            session.pending_delete_workspace_id = None;
            session.overlay_error = None;
        }

        let mut effects = vec![PlatformEffect::RemoveWebsiteDataStore {
            workspace_id: outcome.deleted_workspace_id,
        }];

        if let Some(closed_win) = outcome.closed_window_id {
            if self
                .active_vault_unlock_job
                .as_ref()
                .is_some_and(|job| job.window_id == closed_win)
            {
                self.active_vault_unlock_job = None;
            }
            if let Some(mut removed) = self.sessions.remove(&closed_win) {
                removed.clear_pending_two_factor();
            }
            effects.push(PlatformEffect::CloseWindow {
                window_id: closed_win,
            });
        }

        self.persist();

        if let Some(replacement_ws_id) = outcome.replacement_workspace_id {
            effects.extend(self.open_or_focus_workspace(replacement_ws_id));
        } else if self.open_window_ids().is_empty() {
            let fallback_ws_id = self.persisted.registry.workspaces()[0].id();
            effects.extend(self.open_or_focus_workspace(fallback_ws_id));
        } else {
            effects.extend(self.sync_all_windows_effects());
        }
        effects
    }

    pub fn trigger_vault_primary_action(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if !self.vault.is_unlocked() {
            return self.open_overlay(window_id, ActiveOverlay::VaultUnlockSheet);
        }

        let candidates = self.matching_cipher_ids_for_window(window_id);
        match candidates.as_slice() {
            [] => self.open_overlay(window_id, ActiveOverlay::VaultManageSheet),
            [only_cipher_id] => {
                let Some((active_tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
                    return Vec::new();
                };
                vec![PlatformEffect::RequestLiveUrlForAutofill {
                    window_id,
                    tab_id: active_tab_id,
                    cipher_id: only_cipher_id.clone(),
                }]
            }
            _ => {
                let current_overlay = self
                    .sessions
                    .get(&window_id)
                    .map_or(ActiveOverlay::None, |s| s.overlay);
                if current_overlay == ActiveOverlay::VaultCandidatePopover {
                    self.dismiss_overlay(window_id)
                } else {
                    self.open_overlay(window_id, ActiveOverlay::VaultCandidatePopover)
                }
            }
        }
    }

    pub fn open_vault_manage_or_unlock_sheet(
        &mut self,
        window_id: WindowId,
    ) -> Vec<PlatformEffect> {
        let target = if self.vault.is_unlocked() {
            ActiveOverlay::VaultManageSheet
        } else {
            ActiveOverlay::VaultUnlockSheet
        };
        self.open_overlay(window_id, target)
    }

    pub fn select_vault_connection_mode(
        &mut self,
        window_id: WindowId,
        mode: VaultConnectionMode,
    ) -> Vec<PlatformEffect> {
        if self.active_vault_unlock_job.is_some() {
            return Vec::new();
        }
        let session = self.sessions.entry(window_id).or_default();
        session.clear_pending_two_factor();
        session.vault_connection_mode = Some(mode);
        session.overlay_error = None;
        session.vault_needs_two_factor = false;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    fn resolve_unlock_credentials(
        &mut self,
        window_id: WindowId,
        mode: VaultConnectionMode,
        server_url: &str,
        email_lower: &str,
        submitted_password: Zeroizing<String>,
    ) -> (Zeroizing<String>, Option<String>) {
        let session = self.sessions.entry(window_id).or_default();
        let matches_pending_target = !email_lower.is_empty()
            && session.vault_needs_two_factor
            && session.pending_two_factor_mode == Some(mode)
            && session.pending_two_factor_server_url.as_deref() == Some(server_url)
            && session.pending_two_factor_email.as_deref() == Some(email_lower);

        if matches_pending_target {
            let prov = session.pending_two_factor_provider.clone();
            let pw = if !submitted_password.is_empty() {
                session.clear_pending_two_factor();
                submitted_password
            } else if let Some(cached_pw) = session.pending_two_factor_password.take() {
                session.clear_pending_two_factor();
                cached_pw
            } else {
                Zeroizing::new(String::new())
            };
            (pw, prov)
        } else {
            session.clear_pending_two_factor();
            session.vault_needs_two_factor = false;
            (submitted_password, None)
        }
    }

    pub fn begin_vault_unlock_with_mode(
        &mut self,
        window_id: WindowId,
        mode: VaultConnectionMode,
        custom_server_url: &str,
        email: &str,
        master_password: impl Into<Zeroizing<String>>,
    ) -> BeginVaultUnlockOutcome {
        let submitted_password = master_password.into();
        if self.active_vault_unlock_job.is_some() {
            return Err(Vec::new());
        }
        let target_url = match mode {
            VaultConnectionMode::Us => BITWARDEN_US_VAULT_URL,
            VaultConnectionMode::Eu => BITWARDEN_EU_VAULT_URL,
            VaultConnectionMode::Custom => {
                let trimmed = custom_server_url.trim();
                if trimmed.is_empty() {
                    let session = self.sessions.entry(window_id).or_default();
                    session.clear_pending_two_factor();
                    session.vault_needs_two_factor = false;
                    session.overlay = ActiveOverlay::VaultUnlockSheet;
                    session.vault_connection_mode = Some(mode);
                    session.overlay_error = Some(
                        "独自サーバーの URL を入力してください（例: https://vault.example.com）"
                            .into(),
                    );
                    return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
                }
                trimmed
            }
        };

        let client =
            match VaultwardenClient::new_with_device_id(target_url, self.persisted.vault_device_id)
            {
                Ok(c) => c,
                Err(err) => {
                    let session = self.sessions.entry(window_id).or_default();
                    session.clear_pending_two_factor();
                    session.vault_needs_two_factor = false;
                    session.overlay = ActiveOverlay::VaultUnlockSheet;
                    session.vault_connection_mode = Some(mode);
                    session.overlay_error = Some(err.user_facing_message());
                    return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
                }
            };

        let email_lower = email.trim().to_lowercase();
        let (effective_password, inherited_provider) = self.resolve_unlock_credentials(
            window_id,
            mode,
            client.server_url(),
            &email_lower,
            submitted_password,
        );

        if email_lower.is_empty() || effective_password.is_empty() {
            let session = self.sessions.entry(window_id).or_default();
            session.overlay = ActiveOverlay::VaultUnlockSheet;
            session.vault_connection_mode = Some(mode);
            session.overlay_error =
                Some("メールアドレスとマスターパスワードを入力してください".into());
            return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
        }

        if let Some(prov) = inherited_provider {
            client.set_two_factor_provider(&email_lower, prov);
        }

        // Persist `vault_device_id` before any network request so fresh or v1-migrated states
        // keep a stable `deviceIdentifier` across failed unlock attempts and app restarts.
        self.persist();

        self.vault_unlock_seq = self.vault_unlock_seq.saturating_add(1);
        let job_id = self.vault_unlock_seq;
        self.active_vault_unlock_job = Some(ActiveUnlockJob {
            job_id,
            window_id,
            mode,
            server_url: client.server_url().to_owned(),
            email_lower,
            master_password: Zeroizing::new((*effective_password).clone()),
            client: client.clone(),
        });

        let session = self.sessions.entry(window_id).or_default();
        session.overlay = ActiveOverlay::VaultUnlockSheet;
        session.vault_connection_mode = Some(mode);
        session.overlay_error = None;
        Ok((
            job_id,
            client,
            effective_password,
            self.sync_all_windows_effects(),
        ))
    }

    pub fn begin_vault_unlock(
        &mut self,
        window_id: WindowId,
        server_url: &str,
        email: &str,
        master_password: impl Into<Zeroizing<String>>,
    ) -> BeginVaultUnlockOutcome {
        let normalized = server_url.trim().trim_end_matches('/');
        let mode = if normalized.eq_ignore_ascii_case(BITWARDEN_US_VAULT_URL) {
            VaultConnectionMode::Us
        } else if normalized.eq_ignore_ascii_case(BITWARDEN_EU_VAULT_URL) {
            VaultConnectionMode::Eu
        } else {
            VaultConnectionMode::Custom
        };
        self.begin_vault_unlock_with_mode(window_id, mode, server_url, email, master_password)
    }

    pub fn execute_vault_unlock_work(
        client: &VaultwardenClient,
        email: &str,
        master_password: Zeroizing<String>,
        two_factor_code: Option<&str>,
    ) -> Result<(VaultwardenVault, String, usize), VaultError> {
        let mut vault = VaultwardenVault::new();
        let count = vault.unlock(client, email, master_password, two_factor_code)?;
        Ok((vault, client.server_url().to_owned(), count))
    }

    fn finish_successful_vault_unlock(
        &mut self,
        window_id: WindowId,
        mode: VaultConnectionMode,
        email: &str,
        unlocked_vault: VaultwardenVault,
        clean_server_url: String,
        count: usize,
    ) {
        self.vault.lock();
        self.vault = unlocked_vault;
        match mode {
            VaultConnectionMode::Us => {
                self.persisted.bitwarden_region = BitwardenRegion::Us;
                self.persisted.use_custom_server = false;
            }
            VaultConnectionMode::Eu => {
                self.persisted.bitwarden_region = BitwardenRegion::Eu;
                self.persisted.use_custom_server = false;
            }
            VaultConnectionMode::Custom => {
                self.persisted.use_custom_server = true;
                self.persisted.custom_server_url = Some(clean_server_url);
            }
        }
        self.persisted.bitwarden_email = Some(email.trim().to_owned());
        self.persist();

        for (&other_win, other_session) in &mut self.sessions {
            other_session.clear_pending_two_factor();
            other_session.vault_needs_two_factor = false;
            other_session.vault_connection_mode = Some(mode);
            if other_win != window_id && other_session.overlay == ActiveOverlay::VaultUnlockSheet {
                other_session.overlay = ActiveOverlay::None;
                other_session.overlay_error = None;
            }
        }
        if self
            .persisted
            .registry
            .workspace_for_window(window_id)
            .is_some()
        {
            let session = self.sessions.entry(window_id).or_default();
            session.clear_pending_two_factor();
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
            session.vault_connection_mode = Some(mode);
            session.vault_needs_two_factor = false;
            session.status_notice = Some(StatusNotice {
                tone: StatusTone::Success,
                message: format!("Bitwarden を解錠しました ({count} 件のログイン項目)"),
            });
        }
    }

    pub fn complete_vault_unlock(
        &mut self,
        job_id: u64,
        email: &str,
        result: Result<(VaultwardenVault, String, usize), VaultError>,
    ) -> Vec<PlatformEffect> {
        if self
            .active_vault_unlock_job
            .as_ref()
            .is_none_or(|job| job.job_id != job_id)
        {
            return Vec::new();
        }
        let Some(mut job) = self.active_vault_unlock_job.take() else {
            return Vec::new();
        };
        let window_id = job.window_id;
        let mode = job.mode;

        match result {
            Ok((unlocked_vault, clean_server_url, count)) => {
                drop(job);
                self.finish_successful_vault_unlock(
                    window_id,
                    mode,
                    email,
                    unlocked_vault,
                    clean_server_url,
                    count,
                );
                self.sync_all_windows_effects()
            }
            Err(VaultError::TwoFactorRequired) => {
                if self
                    .persisted
                    .registry
                    .workspace_for_window(window_id)
                    .is_some()
                {
                    let provider = job
                        .client
                        .two_factor_provider_for(&job.email_lower)
                        .or_else(|| Some("0".to_owned()));
                    let retained_pw = std::mem::take(&mut job.master_password);
                    let session = self.sessions.entry(window_id).or_default();
                    session.clear_pending_two_factor();
                    session.overlay = ActiveOverlay::VaultUnlockSheet;
                    session.vault_needs_two_factor = true;
                    session.pending_two_factor_password = Some(retained_pw);
                    session.pending_two_factor_email = Some(job.email_lower.clone());
                    session.pending_two_factor_mode = Some(mode);
                    session.pending_two_factor_server_url = Some(job.server_url.clone());
                    session.pending_two_factor_provider = provider;
                    session.overlay_error =
                        Some(VaultError::TwoFactorRequired.user_facing_message());
                }
                self.sync_all_windows_effects()
            }
            Err(err) => {
                let is_two_factor_token_err = matches!(&err, VaultError::Unauthorized(detail) if {
                    let lower = detail.to_ascii_lowercase();
                    lower.contains("two-factor") || lower.contains("invalid token")
                });
                drop(job);
                if let Some(existing) = self.sessions.get_mut(&window_id) {
                    existing.clear_pending_two_factor();
                    if !is_two_factor_token_err {
                        existing.vault_needs_two_factor = false;
                    }
                }
                if self
                    .persisted
                    .registry
                    .workspace_for_window(window_id)
                    .is_some()
                {
                    let session = self.sessions.entry(window_id).or_default();
                    session.clear_pending_two_factor();
                    if !is_two_factor_token_err {
                        session.vault_needs_two_factor = false;
                    }
                    session.overlay = ActiveOverlay::VaultUnlockSheet;
                    session.overlay_error = Some(format!(
                        "解錠できませんでした: {}",
                        err.user_facing_message()
                    ));
                }
                self.sync_all_windows_effects()
            }
        }
    }

    pub fn submit_vault_unlock_with_mode(
        &mut self,
        window_id: WindowId,
        mode: VaultConnectionMode,
        custom_server_url: &str,
        email: &str,
        master_password: Zeroizing<String>,
        two_factor_code: Option<&str>,
    ) -> Vec<PlatformEffect> {
        let (job_id, client, effective_password, _) = match self.begin_vault_unlock_with_mode(
            window_id,
            mode,
            custom_server_url,
            email,
            master_password,
        ) {
            Ok(started) => started,
            Err(fx) => return fx,
        };
        let work_res =
            Self::execute_vault_unlock_work(&client, email, effective_password, two_factor_code);
        self.complete_vault_unlock(job_id, email, work_res)
    }

    pub fn submit_vault_unlock(
        &mut self,
        window_id: WindowId,
        server_url: &str,
        email: &str,
        master_password: Zeroizing<String>,
        two_factor_code: Option<&str>,
    ) -> Vec<PlatformEffect> {
        let (job_id, client, effective_password, _) =
            match self.begin_vault_unlock(window_id, server_url, email, master_password) {
                Ok(started) => started,
                Err(fx) => return fx,
            };
        let work_res =
            Self::execute_vault_unlock_work(&client, email, effective_password, two_factor_code);
        self.complete_vault_unlock(job_id, email, work_res)
    }

    pub fn lock_vault(&mut self, caller_window_id: Option<WindowId>) -> Vec<PlatformEffect> {
        self.active_vault_unlock_job = None;
        self.vault.lock();
        for session in self.sessions.values_mut() {
            session.clear_pending_two_factor();
            session.vault_needs_two_factor = false;
            if matches!(
                session.overlay,
                ActiveOverlay::VaultManageSheet | ActiveOverlay::VaultCandidatePopover
            ) {
                session.overlay = ActiveOverlay::None;
                session.overlay_error = None;
            }
        }
        if let Some(win_id) = caller_window_id {
            self.set_window_notice(
                win_id,
                StatusTone::Success,
                "Bitwarden を施錠しました".into(),
            );
        }
        self.sync_all_windows_effects()
    }

    pub fn select_autofill_candidate(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
        }
        let Some((active_tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        };
        vec![
            PlatformEffect::SyncWindowUi { window_id },
            PlatformEffect::RequestLiveUrlForAutofill {
                window_id,
                tab_id: active_tab_id,
                cipher_id: cipher_id.to_owned(),
            },
        ]
    }

    pub fn verify_autofill_against_live_url(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
        live_webview_url: &str,
        unix_timestamp_secs: Option<u64>,
    ) -> Result<AutofillPayload, AutofillError> {
        match prepare_autofill_for_webview(
            &self.vault,
            cipher_id,
            live_webview_url,
            unix_timestamp_secs,
        ) {
            Ok(payload) => Ok(payload),
            Err(err) => {
                self.set_window_notice(
                    window_id,
                    StatusTone::Danger,
                    format!("自動入力を拒否しました: {err}"),
                );
                Err(err)
            }
        }
    }

    pub fn record_autofill_report(
        &mut self,
        window_id: WindowId,
        report: &AutofillExecutionReport,
    ) -> Vec<PlatformEffect> {
        let tone = if report.rejection_reason.is_some() || (!report.applied && !report.copied_totp)
        {
            StatusTone::Danger
        } else {
            StatusTone::Success
        };
        let badge = format_autofill_status_badge(report);
        self.set_window_notice(window_id, tone, badge);
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn set_window_notice(&mut self, window_id: WindowId, tone: StatusTone, message: String) {
        let session = self.sessions.entry(window_id).or_default();
        session.status_notice = Some(StatusNotice { tone, message });
    }

    pub fn clear_window_notice(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.status_notice = None;
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn dispatch_shortcut(
        &mut self,
        window_id: WindowId,
        cmd: ShortcutCommand,
    ) -> Vec<PlatformEffect> {
        let active_overlay = self
            .sessions
            .get(&window_id)
            .map_or(ActiveOverlay::None, |s| s.overlay);
        if active_overlay.is_modal_sheet() {
            return Vec::new();
        }

        match cmd {
            ShortcutCommand::NewTab => self.open_new_tab(window_id, None),
            ShortcutCommand::CloseTab => self.close_active_tab(window_id),
            ShortcutCommand::CloseWindow => {
                if self
                    .persisted
                    .registry
                    .workspace_for_window(window_id)
                    .is_none()
                {
                    return Vec::new();
                }
                let mut effects = vec![PlatformEffect::CloseWindow { window_id }];
                effects.extend(self.handle_window_closed(window_id));
                effects
            }
            ShortcutCommand::FocusAddressBar => vec![PlatformEffect::FocusAddressBar { window_id }],
            ShortcutCommand::ReloadTab => {
                let Some((tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
                    return Vec::new();
                };
                vec![PlatformEffect::WebViewReload { window_id, tab_id }]
            }
            ShortcutCommand::StopLoading => {
                let Some((tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
                    return Vec::new();
                };
                vec![PlatformEffect::WebViewStop { window_id, tab_id }]
            }
            ShortcutCommand::NavigateBack => self.navigate_back(window_id),
            ShortcutCommand::NavigateForward => self.navigate_forward(window_id),
            ShortcutCommand::SelectTabSlot(_) | ShortcutCommand::SelectLastTab => {
                let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
                    return Vec::new();
                };
                let Some(target_tab_id) = self.persisted.registry.workspace(ws_id).and_then(|ws| {
                    let idx = resolve_tab_index_for_shortcut(cmd, ws.virtual_tabs().len())?;
                    ws.virtual_tabs().get(idx).map(|t| t.id)
                }) else {
                    return Vec::new();
                };
                self.select_tab(window_id, target_tab_id)
            }
            ShortcutCommand::OpenWorkspaceSheet => {
                self.open_overlay(window_id, ActiveOverlay::WorkspaceSheet)
            }
            ShortcutCommand::VaultPrimaryAction => self.trigger_vault_primary_action(window_id),
            ShortcutCommand::OpenVaultSheet => self.open_vault_manage_or_unlock_sheet(window_id),
        }
    }

    fn matching_cipher_ids_for_window(&self, window_id: WindowId) -> Vec<String> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let Some(ws) = self.persisted.registry.workspace(ws_id) else {
            return Vec::new();
        };
        let active_url = &ws.tabs().active_tab().url;
        self.vault
            .candidates_for_url(active_url, ws.preferred_vault_folder())
            .map_or_default(|list| list.into_iter().map(|m| m.item.cipher_id.clone()).collect())
    }

    fn settings_model(
        &self,
        session: &WindowUiSession,
        folder: Option<&str>,
    ) -> SettingsPaneViewModel {
        SettingsPaneViewModel {
            version: format!("v{}", crate::version()),
            preferred_folder: folder.unwrap_or_default().into(),
            update_primary: session.settings_open
                && self.available_tag().is_some()
                && session.overlay == ActiveOverlay::None,
            ..self.update.clone()
        }
    }

    pub fn build_window_view_model(
        &self,
        window_id: WindowId,
        content_width: f64,
        content_height: f64,
    ) -> Option<WindowViewModel> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        let ws = self.persisted.registry.workspace(ws_id)?;
        let default_session = WindowUiSession::default();
        let session = self.sessions.get(&window_id).unwrap_or(&default_session);

        let active_tab = ws.tabs().active_tab();
        let matched = self
            .vault
            .candidates_for_url(&active_tab.url, ws.preferred_vault_folder())
            .unwrap_or_default();

        let hamburger_update_highlight = self.available_tag().is_some();
        let settings = self.settings_model(session, ws.preferred_vault_folder());
        let vault_ctrl = resolve_vault_toolbar_control(
            self.vault.is_unlocked(),
            matched.len(),
            session.overlay,
            settings.update_primary,
        );
        let (layout, stacks, stack_rails, sidebar_rows, tabs) = Self::build_sidebar_projection(
            ws,
            content_width,
            content_height,
            vault_ctrl.show_manage_quiet_button,
        );

        let vault_vm = self.build_vault_status_vm(
            vault_ctrl.label,
            vault_ctrl.tier,
            session.vault_connection_mode,
            session.vault_needs_two_factor,
        );
        let candidates = Self::build_candidate_view_models(&matched);
        let workspaces = self.build_workspace_item_view_models(ws_id);

        let active_title = if !active_tab.title.trim().is_empty() {
            active_tab.title.trim()
        } else if active_tab.url == BLANK_TAB_URL {
            "新規タブ"
        } else {
            active_tab.url.as_str()
        };
        let address_text = if active_tab.url == BLANK_TAB_URL {
            String::new()
        } else {
            active_tab.url.clone()
        };
        let pending_delete_workspace_name = session
            .pending_delete_workspace_id
            .and_then(|id| self.persisted.registry.workspace(id))
            .map(|w| w.name().to_owned());

        Some(WindowViewModel {
            window_id: window_id.0,
            workspace_id: ws.id().to_string(),
            workspace_name: ws.name().to_owned(),
            window_title: format!("{} — {}", ws.name(), active_title),
            theme_mode: Self::theme_mode_name(self.persisted.theme_mode).into(),
            palette: SerializedPalette::from_variant(self.resolved_theme()),
            toolbar_rect: layout.toolbar_rect.into(),
            sidebar_rect: layout.sidebar_rect.into(),
            sidebar_header_rect: layout.sidebar_header_rect.into(),
            sidebar_footer_rect: layout.sidebar_footer_rect.into(),
            webview_rect: layout.webview_rect.into(),
            back_rect: layout.back_button.into(),
            forward_rect: layout.forward_button.into(),
            reload_stop_rect: layout.reload_stop_button.into(),
            address_rect: layout.address_bar.into(),
            vault_rect: layout.vault_button.into(),
            vault_manage_rect: layout.vault_manage_button.map(Into::into),
            settings_open: session.settings_open,
            settings,
            hamburger_update_highlight,
            hamburger_rect: layout.hamburger_button.into(),
            workspace_select_rect: layout.workspace_select_button.into(),
            workspace_add_rect: layout.workspace_add_button.into(),
            tabs_viewport_rect: layout.tabs_viewport_rect.into(),
            tabs_content_height: layout.tabs_content_height,
            pinned_divider_rect: layout.pinned_divider_rect.map(Into::into),
            stack_rails,
            new_tab_rect: layout.new_tab_button.into(),
            active_tab_id: active_tab.id.to_string(),
            navigation: NavStateViewModel {
                can_go_back: active_tab.history.can_go_back,
                can_go_forward: active_tab.history.can_go_forward,
                reload_shows_stop: ReloadStopSlot::from_loading(active_tab.is_loading)
                    == ReloadStopSlot::Stop,
            },
            address_text,
            vault: vault_vm,
            active_overlay: Self::overlay_name(session.overlay).into(),
            workspace_sheet_focus_create: session.workspace_sheet_focus_create,
            pending_delete_workspace_id: session
                .pending_delete_workspace_id
                .map(|id| id.to_string()),
            pending_delete_workspace_name,
            overlay_error: session.overlay_error.clone(),
            status_notice: session.status_notice.clone(),
            sidebar_rows,
            stacks,
            tabs,
            workspaces,
            candidates,
        })
    }

    const fn theme_mode_name(mode: ThemeMode) -> &'static str {
        match mode {
            ThemeMode::Sumi => "sumi",
            ThemeMode::Yuki => "yuki",
            ThemeMode::Auto => "auto",
        }
    }

    const fn overlay_name(overlay: ActiveOverlay) -> &'static str {
        match overlay {
            ActiveOverlay::None => "none",
            ActiveOverlay::WorkspaceSheet => "workspace_sheet",
            ActiveOverlay::VaultUnlockSheet => "vault_unlock_sheet",
            ActiveOverlay::VaultManageSheet => "vault_manage_sheet",
            ActiveOverlay::VaultCandidatePopover => "vault_candidate_popover",
        }
    }

    fn build_vault_status_vm(
        &self,
        label: String,
        tier: ButtonTier,
        session_mode: Option<VaultConnectionMode>,
        needs_two_factor: bool,
    ) -> VaultStatusViewModel {
        let tier_str = match tier {
            ButtonTier::Primary => "primary",
            ButtonTier::Secondary => "secondary",
            ButtonTier::Quiet => "quiet",
            ButtonTier::Destructive => "destructive",
        };
        let mode =
            session_mode.unwrap_or_else(|| VaultConnectionMode::from_persisted(&self.persisted));
        let target_server = match mode {
            VaultConnectionMode::Us => BITWARDEN_US_VAULT_URL,
            VaultConnectionMode::Eu => BITWARDEN_EU_VAULT_URL,
            VaultConnectionMode::Custom => {
                self.persisted.custom_server_url.as_deref().unwrap_or("")
            }
        };
        VaultStatusViewModel {
            label,
            tier: tier_str.into(),
            is_unlocked: self.vault.is_unlocked(),
            is_unlocking: self.active_vault_unlock_job.is_some(),
            connection_mode: mode.as_str().into(),
            custom_server_url: self.persisted.custom_server_url.clone().unwrap_or_default(),
            server_url: self
                .vault
                .unlocked_server_url()
                .unwrap_or(target_server)
                .to_owned(),
            email: self
                .vault
                .unlocked_email()
                .or(self.persisted.bitwarden_email.as_deref())
                .unwrap_or("")
                .to_owned(),
            item_count: self.vault.item_count(),
            needs_two_factor,
        }
    }

    fn build_candidate_view_models(
        matched: &[MatchedVaultItem<'_>],
    ) -> Vec<VaultCandidateViewModel> {
        matched
            .iter()
            .enumerate()
            .map(|(idx, m)| VaultCandidateViewModel {
                cipher_id: m.item.cipher_id.clone(),
                name: m.item.name.clone(),
                username_hint: m
                    .item
                    .username
                    .as_ref()
                    .map_or_default(|u| u.expose_secret().to_owned()),
                folder_name: m.item.folder_name.clone(),
                preferred_folder_matched: m.preferred_folder_matched,
                has_totp: m.item.totp_seed.is_some(),
                is_recommended_primary: idx == 0,
            })
            .collect()
    }

    fn format_tab_display_title(tab: &crate::tabs::VirtualTab) -> String {
        if !tab.title.trim().is_empty() {
            tab.title.trim().to_owned()
        } else if tab.url == BLANK_TAB_URL {
            "新規タブ".to_owned()
        } else {
            tab.url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned()
        }
    }

    fn build_stack_view_models(mgr: &crate::tabs::TabManager) -> Vec<TabStackViewModel> {
        mgr.stacks()
            .iter()
            .map(|s| TabStackViewModel {
                id: s.id.to_string(),
                title: mgr
                    .stack_display_title(s.id)
                    .unwrap_or_else(|| "タブスタック".to_owned()),
                tab_count: mgr.stack_member_count(s.id),
                collapsed: s.collapsed,
                contains_active_tab: mgr.stack_contains_active_tab(s.id),
            })
            .collect()
    }

    fn build_sidebar_projection(
        ws: &crate::workspace::Workspace,
        content_width: f64,
        content_height: f64,
        show_manage_quiet_button: bool,
    ) -> (
        ChromeLayout,
        Vec<TabStackViewModel>,
        Vec<StackRailViewModel>,
        Vec<SidebarRowViewModel>,
        Vec<TabViewModel>,
    ) {
        enum RowProto<'a> {
            Tab(&'a crate::tabs::VirtualTab),
            StackHeader(TabStackId),
        }

        let mgr = ws.tabs();
        let active_id = ws.active_tab_id();
        let stacks = Self::build_stack_view_models(mgr);

        let mut entry_specs = Vec::new();
        let mut protos = Vec::new();
        let mut emitted_stacks = std::collections::BTreeSet::new();

        for tab in mgr.tabs() {
            if tab.pinned {
                entry_specs.push(SidebarEntrySpec::PinnedTab);
                protos.push(RowProto::Tab(tab));
            } else if let Some(sid) = tab.stack_id {
                let collapsed = mgr.stack(sid).is_some_and(|s| s.collapsed);
                if emitted_stacks.insert(sid) {
                    entry_specs.push(SidebarEntrySpec::StackHeader { collapsed });
                    protos.push(RowProto::StackHeader(sid));
                }
                if !collapsed {
                    entry_specs.push(SidebarEntrySpec::StackedTab);
                    protos.push(RowProto::Tab(tab));
                }
            } else {
                entry_specs.push(SidebarEntrySpec::UnpinnedTab);
                protos.push(RowProto::Tab(tab));
            }
        }

        let layout = ChromeLayout::compute_with_sidebar(
            content_width,
            content_height,
            &entry_specs,
            show_manage_quiet_button,
        );

        let mut visible_tab_rects = BTreeMap::new();
        let mut sidebar_rows = Vec::with_capacity(protos.len());
        for (proto, rect) in protos.iter().zip(layout.entry_rects.iter().copied()) {
            let srect = SerializedRect::from(rect);
            match *proto {
                RowProto::Tab(tab) => {
                    visible_tab_rects.insert(tab.id, srect);
                    sidebar_rows.push(SidebarRowViewModel::Tab {
                        tab_id: tab.id.to_string(),
                        stack_id: tab.stack_id.map(|s| s.to_string()),
                        title: Self::format_tab_display_title(tab),
                        is_active: tab.id == active_id,
                        is_suspended: tab.residency == TabResidency::Suspended,
                        is_pinned: tab.pinned,
                        rect: srect,
                    });
                }
                RowProto::StackHeader(sid) => {
                    sidebar_rows.push(SidebarRowViewModel::StackHeader {
                        stack_id: sid.to_string(),
                        title: mgr
                            .stack_display_title(sid)
                            .unwrap_or_else(|| "タブスタック".to_owned()),
                        tab_count: mgr.stack_member_count(sid),
                        collapsed: mgr.stack(sid).is_some_and(|s| s.collapsed),
                        contains_active_tab: mgr.stack_contains_active_tab(sid),
                        rect: srect,
                    });
                }
            }
        }

        let stack_rails: Vec<StackRailViewModel> = layout
            .stack_rail_rects
            .iter()
            .map(|&(header_idx, rail_rect)| StackRailViewModel {
                rect: rail_rect.into(),
                contains_active_tab: matches!(
                    protos.get(header_idx),
                    Some(RowProto::StackHeader(sid)) if mgr.stack_contains_active_tab(*sid)
                ),
            })
            .collect();

        let tabs: Vec<TabViewModel> = mgr
            .tabs()
            .iter()
            .map(|tab| TabViewModel {
                id: tab.id.to_string(),
                title: Self::format_tab_display_title(tab),
                url: tab.url.clone(),
                is_active: tab.id == active_id,
                is_suspended: tab.residency == TabResidency::Suspended,
                is_pinned: tab.pinned,
                stack_id: tab.stack_id.map(|s| s.to_string()),
                rect: visible_tab_rects.get(&tab.id).copied(),
            })
            .collect();

        (layout, stacks, stack_rails, sidebar_rows, tabs)
    }

    fn build_workspace_item_view_models(
        &self,
        current_workspace_id: Uuid,
    ) -> Vec<WorkspaceItemViewModel> {
        self.persisted
            .registry
            .workspaces()
            .iter()
            .map(|w| {
                let open_win = self.persisted.registry.window_for_workspace(w.id());
                WorkspaceItemViewModel {
                    id: w.id().to_string(),
                    name: w.name().to_owned(),
                    preferred_folder: w.preferred_vault_folder().map(str::to_owned),
                    tab_count: w.virtual_tabs().len(),
                    is_current_window: w.id() == current_workspace_id,
                    is_open_elsewhere: open_win.is_some() && w.id() != current_workspace_id,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adopts_one_blank_tab_without_reload_or_focus_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        let first = c.persisted().registry.workspaces()[0].active_tab_id();
        c.open_new_tab(w, None);
        let (id, fx) = c.open_adopted_popup_tab(w, None).unwrap();
        let tabs = c.persisted().registry.workspaces()[0].tabs();
        assert_eq!(tabs.tabs().len(), 3);
        assert_eq!(tabs.active_tab_id(), id);
        assert_eq!(tabs.active_tab().url, "about:blank");
        assert!(
            matches!(
                fx.as_slice(),
                [
                    PlatformEffect::DestroyWebViews { tab_ids, .. },
                    PlatformEffect::ShowActiveWebView { tab_id, .. },
                    PlatformEffect::SyncWindowUi { .. }
                ] if tab_ids == &[first] && *tab_id == id
            ),
            "unexpected effects {fx:?}"
        );
        assert!(
            c.open_adopted_popup_tab(w, Some("javascript:void(0)"))
                .is_none(),
            "reject invalid URL"
        );
        assert!(
            c.open_adopted_popup_tab(WindowId(999), None).is_none(),
            "reject stale window"
        );
    }

    #[test]
    fn coordinates_workspace_windows_cancel_default_deletion_and_datastore_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_file, SystemAppearance::Dark);

        let boot = ctrl.bootstrap_initial_window();
        assert!(
            matches!(
                boot.first(),
                Some(PlatformEffect::CreateWindow {
                    window_id: WindowId(1),
                    ..
                })
            ),
            "bootstrap spawns WindowId(1)"
        );
        let ws_default = ctrl.persisted().registry.workspaces()[0].id();

        let focus_fx = ctrl.open_or_focus_workspace(ws_default);
        assert_eq!(
            focus_fx[0],
            PlatformEffect::FocusWindow {
                window_id: WindowId(1)
            },
            "existing Workspace window is focused"
        );

        let create_fx = ctrl.create_and_open_workspace(WindowId(1), "Work", Some("Work".into()));
        assert!(
            create_fx.iter().any(|e| matches!(
                e,
                PlatformEffect::CreateWindow {
                    window_id: WindowId(2),
                    ..
                }
            )),
            "creating new Workspace spawns a second window"
        );
        let ws_work = ctrl.persisted().registry.workspaces()[1].id();

        let req_del = ctrl.request_delete_workspace(WindowId(1), ws_work);
        assert!(
            !req_del
                .iter()
                .any(|e| matches!(e, PlatformEffect::RemoveWebsiteDataStore { .. })),
            "requesting delete must wait for explicit confirmation"
        );
        let vm = ctrl
            .build_window_view_model(WindowId(1), 1280.0, 800.0)
            .unwrap();
        assert_eq!(
            vm.pending_delete_workspace_id.as_deref(),
            Some(ws_work.to_string().as_str()),
            "view model exposes pending delete confirmation"
        );

        ctrl.cancel_delete_workspace(WindowId(1));
        assert_eq!(
            ctrl.persisted().registry.workspaces().len(),
            2,
            "cancel keeps Workspace intact"
        );

        ctrl.request_delete_workspace(WindowId(1), ws_work);
        let confirm_fx = ctrl.confirm_delete_workspace(WindowId(1), ws_work);
        assert!(
            confirm_fx.contains(&PlatformEffect::RemoveWebsiteDataStore {
                workspace_id: ws_work
            }),
            "confirmed delete emits RemoveWebsiteDataStore for deleted UUID"
        );
        assert!(
            confirm_fx.contains(&PlatformEffect::CloseWindow {
                window_id: WindowId(2)
            }),
            "confirmed delete closes bound window"
        );
    }

    #[test]
    fn popup_opener_release_destroys_only_unprotected_excess_views() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let a = ctrl.persisted().registry.workspaces()[0].active_tab_id();
        ctrl.retain_popup_opener(win, a);
        ctrl.retain_popup_opener(win, a);
        ctrl.open_new_tab(win, None);
        let b = ctrl.persisted().registry.workspaces()[0].active_tab_id();
        ctrl.retain_popup_opener(win, b);
        ctrl.open_new_tab(win, None);
        assert_eq!(
            ctrl.persisted().registry.workspaces()[0]
                .tabs()
                .live_tab_ids()
                .len(),
            3
        );
        assert_eq!(ctrl.release_popup_opener(win, a), vec![]);
        assert_eq!(
            ctrl.release_popup_opener(win, a),
            vec![PlatformEffect::DestroyWebViews {
                window_id: win,
                tab_ids: vec![a]
            }]
        );
        assert_eq!(
            ctrl.persisted().registry.workspaces()[0]
                .tabs()
                .live_tab_ids()
                .len(),
            2
        );
        ctrl.close_tab(win, b);
        assert_eq!(ctrl.release_popup_opener(win, b), vec![]);
    }

    #[test]
    fn enforces_two_live_webview_evictions_and_restores_scroll_across_five_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let ws_id = ctrl.persisted().registry.workspaces()[0].id();
        let tab1 = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .unwrap()
            .active_tab_id();

        ctrl.submit_address_bar(win, "https://one.example.com/article");
        ctrl.on_webview_scroll_updated(win, tab1, ScrollPosition::new(0.0, 640.0));

        for idx in 2..=5 {
            let fx = ctrl.open_new_tab(win, Some(&format!("https://tab{idx}.example.com/")));
            let live_count = ctrl
                .persisted()
                .registry
                .workspace(ws_id)
                .unwrap()
                .tabs()
                .live_webview_count();
            assert!(live_count <= 2, "live WebView count never exceeds 2");
            if idx >= 3 {
                assert!(
                    fx.iter().any(|e| matches!(
                        e,
                        PlatformEffect::DestroyWebViews { tab_ids, .. } if !tab_ids.is_empty()
                    )),
                    "opening tab {idx} emits DestroyWebViews for evicted LRU tab"
                );
            }
        }

        let restore_fx = ctrl.select_tab(win, tab1);
        assert!(
            restore_fx.contains(&PlatformEffect::SpawnOrRestoreWebView {
                window_id: win,
                workspace_id: ws_id,
                plan: RestorePlan {
                    tab_id: tab1,
                    url: "https://one.example.com/article".into(),
                    scroll: ScrollPosition::new(0.0, 640.0),
                },
            }),
            "reselecting evicted tab1 restores URL and saved scroll position (0, 640)"
        );
    }

    #[test]
    fn close_window_shortcut_unbinds_workspace_and_cascades_new_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let boot_fx = ctrl.bootstrap_initial_window();
        let first_rect = match &boot_fx[0] {
            PlatformEffect::CreateWindow { rect, .. } => *rect,
            other => panic!("expected CreateWindow, got {other:?}"),
        };

        let create_fx = ctrl.create_and_open_workspace(WindowId(1), "Work", Some("Work".into()));
        let second_rect = create_fx
            .iter()
            .find_map(|e| match e {
                PlatformEffect::CreateWindow {
                    window_id: WindowId(2),
                    rect,
                    ..
                } => Some(*rect),
                _ => None,
            })
            .expect("expected CreateWindow for WindowId(2)");
        assert!(
            (second_rect.x - first_rect.x).abs() >= 16.0
                && (second_rect.y - first_rect.y).abs() >= 16.0,
            "new Workspace window must cascade away from open window: first={first_rect:?}, second={second_rect:?}"
        );

        let ws_work = ctrl.persisted().registry.workspaces()[1].id();
        let close_fx = ctrl.dispatch_shortcut(WindowId(2), ShortcutCommand::CloseWindow);
        assert!(
            close_fx.contains(&PlatformEffect::CloseWindow {
                window_id: WindowId(2)
            }),
            "CloseWindow shortcut must emit CloseWindow effect"
        );
        assert!(
            close_fx.contains(&PlatformEffect::SyncWindowUi {
                window_id: WindowId(1)
            }),
            "CloseWindow shortcut must sync remaining open windows"
        );
        assert_eq!(
            ctrl.persisted().registry.window_for_workspace(ws_work),
            None,
            "closed Workspace must be unbound from open_windows"
        );

        let reopen_fx = ctrl.open_or_focus_workspace(ws_work);
        assert!(
            reopen_fx.iter().any(|e| matches!(
                e,
                PlatformEffect::CreateWindow {
                    window_id: WindowId(3),
                    workspace_id,
                    ..
                } if *workspace_id == ws_work
            )),
            "reopening closed Workspace must spawn a fresh window instead of focusing zombie WindowId(2)"
        );
    }

    #[test]
    fn modal_sheets_block_background_browser_shortcuts() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let ws_id = ctrl.persisted().registry.workspaces()[0].id();

        for sheet in [
            ActiveOverlay::WorkspaceSheet,
            ActiveOverlay::VaultUnlockSheet,
            ActiveOverlay::VaultManageSheet,
        ] {
            ctrl.open_overlay(win, sheet);
            for cmd in [
                ShortcutCommand::NewTab,
                ShortcutCommand::CloseTab,
                ShortcutCommand::FocusAddressBar,
                ShortcutCommand::ReloadTab,
                ShortcutCommand::StopLoading,
                ShortcutCommand::NavigateBack,
                ShortcutCommand::NavigateForward,
                ShortcutCommand::SelectTabSlot(0),
                ShortcutCommand::SelectLastTab,
                ShortcutCommand::OpenWorkspaceSheet,
                ShortcutCommand::VaultPrimaryAction,
                ShortcutCommand::OpenVaultSheet,
            ] {
                let fx = ctrl.dispatch_shortcut(win, cmd);
                assert!(
                    fx.is_empty(),
                    "shortcut {cmd:?} must be blocked while modal sheet {sheet:?} is active"
                );
            }
            assert_eq!(
                ctrl.persisted()
                    .registry
                    .workspace(ws_id)
                    .unwrap()
                    .virtual_tabs()
                    .len(),
                1,
                "background tab list must stay untouched while {sheet:?} is open"
            );
        }
    }

    #[test]
    fn debounces_scroll_and_resize_saves_until_flush_or_lifecycle_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        ctrl.persist();
        assert!(
            !ctrl.has_dirty_state(),
            "clean immediately after explicit persist"
        );

        let win = WindowId(1);
        let ws_id = ctrl.persisted().registry.workspaces()[0].id();
        let tab1 = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .unwrap()
            .active_tab_id();

        ctrl.on_webview_scroll_updated(win, tab1, ScrollPosition::new(12.0, 512.0));
        ctrl.handle_window_resized(win, WindowRect::new(220.0, 160.0, 1100.0, 720.0));
        assert!(
            ctrl.has_dirty_state(),
            "scroll and resize mark controller state dirty without blocking on F_FULLFSYNC"
        );
        let on_disk_before_flush = crate::storage::load_state(&state_path).unwrap();
        assert_eq!(
            on_disk_before_flush
                .registry
                .workspace(ws_id)
                .unwrap()
                .virtual_tabs()[0]
                .scroll,
            ScrollPosition::default(),
            "disk state must not be rewritten synchronously on scroll/resize"
        );

        assert!(
            ctrl.flush_dirty_state(),
            "flush_dirty_state writes dirty state"
        );
        assert!(!ctrl.has_dirty_state(), "dirty flag cleared after flush");
        let on_disk_after_flush = crate::storage::load_state(&state_path).unwrap();
        assert_eq!(
            on_disk_after_flush
                .registry
                .workspace(ws_id)
                .unwrap()
                .virtual_tabs()[0]
                .scroll,
            ScrollPosition::new(12.0, 512.0),
            "flushed state contains updated scroll offset"
        );
        assert_eq!(
            on_disk_after_flush
                .registry
                .workspace(ws_id)
                .unwrap()
                .window_rect(),
            WindowRect::new(220.0, 160.0, 1100.0, 720.0),
            "flushed state contains updated window rect"
        );

        ctrl.on_webview_scroll_updated(win, tab1, ScrollPosition::new(0.0, 840.0));
        assert!(ctrl.has_dirty_state(), "dirty after second scroll");
        ctrl.handle_window_closed(win);
        assert!(
            !ctrl.has_dirty_state(),
            "closing window flushes dirty state immediately"
        );
        let on_disk_after_close = crate::storage::load_state(&state_path).unwrap();
        assert_eq!(
            on_disk_after_close
                .registry
                .workspace(ws_id)
                .unwrap()
                .virtual_tabs()[0]
                .scroll,
            ScrollPosition::new(0.0, 840.0),
            "window close flushed latest scroll offset immediately"
        );
    }

    fn assert_unlock_cancel_syncs_both_windows(next: ActiveOverlay) {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let owner = WindowId(1);
        let other = WindowId(2);
        ctrl.create_and_open_workspace(owner, "Personal", None);
        for win in [owner, other] {
            ctrl.open_overlay(win, ActiveOverlay::VaultUnlockSheet);
        }
        let (_, _, _, started) = ctrl
            .begin_vault_unlock(
                owner,
                "http://127.0.0.1:9123",
                "alice@example.com",
                "master-pw".to_owned(),
            )
            .unwrap();
        for win in [owner, other] {
            assert!(started.contains(&PlatformEffect::SyncWindowUi { window_id: win }));
            let vm = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
            assert_eq!(vm.active_overlay, "vault_unlock_sheet");
            assert!(vm.vault.is_unlocking);
        }

        let effects = if next == ActiveOverlay::None {
            ctrl.dismiss_overlay(owner)
        } else {
            ctrl.open_overlay(owner, next)
        };
        for win in [owner, other] {
            assert!(effects.contains(&PlatformEffect::SyncWindowUi { window_id: win }));
        }
        let vm = ctrl.build_window_view_model(other, 1280.0, 800.0).unwrap();
        assert_eq!(vm.active_overlay, "vault_unlock_sheet");
        assert!(!vm.vault.is_unlocking);
    }

    #[test]
    fn dismiss_unlock_syncs_both_windows() {
        assert_unlock_cancel_syncs_both_windows(ActiveOverlay::None);
    }

    #[test]
    fn replace_unlock_syncs_both_windows() {
        assert_unlock_cancel_syncs_both_windows(ActiveOverlay::WorkspaceSheet);
    }

    #[test]
    fn async_vault_unlock_prevents_double_submit_and_ignores_cancelled_job() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        ctrl.open_overlay(win, ActiveOverlay::VaultUnlockSheet);

        let (job1, _client, _pw, _fx) = ctrl
            .begin_vault_unlock(
                win,
                "http://127.0.0.1:9123",
                "alice@example.com",
                "master-pw".to_owned(),
            )
            .expect("first unlock job starts");
        let vm = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert!(
            vm.vault.is_unlocking,
            "view model marks vault unlock as in progress"
        );
        assert!(
            ctrl.begin_vault_unlock(
                win,
                "http://127.0.0.1:9123",
                "alice@example.com",
                "master-pw".to_owned(),
            )
            .is_err(),
            "duplicate unlock submission while job1 is running must be rejected"
        );

        ctrl.dismiss_overlay(win);
        let vm_after_cancel = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert!(
            !vm_after_cancel.vault.is_unlocking,
            "dismissing unlock sheet clears in-progress state"
        );

        let late_fx = ctrl.complete_vault_unlock(
            job1,
            "alice@example.com",
            Ok((VaultwardenVault::new(), "http://127.0.0.1:9123".into(), 0)),
        );
        assert!(
            late_fx.is_empty(),
            "cancelled unlock job result must be discarded cleanly"
        );
    }

    fn assert_custom_server_url_validation(ctrl: &mut AppController, win: WindowId) {
        ctrl.select_vault_connection_mode(win, VaultConnectionMode::Custom);
        let vm_custom = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(vm_custom.vault.connection_mode, "custom");
        assert!(
            vm_custom.overlay_error.is_none(),
            "switching connection mode clears previous error"
        );

        for (bad_url, expected_keyword) in [
            ("   ", "独自サーバー"),
            ("http://vault.example.com", "HTTPS"),
            ("https://user:secret@vault.example.com", "入力内容を確認"),
        ] {
            assert!(
                ctrl.begin_vault_unlock_with_mode(
                    win,
                    VaultConnectionMode::Custom,
                    bad_url,
                    "selfhost@example.com",
                    "master-pw".to_owned(),
                )
                .is_err(),
                "invalid custom server URL {bad_url:?} must be rejected"
            );
            let vm_err = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
            assert!(
                vm_err
                    .overlay_error
                    .as_deref()
                    .unwrap_or("")
                    .contains(expected_keyword),
                "expected {expected_keyword} in {:?}",
                vm_err.overlay_error
            );
        }
    }

    #[test]
    fn switches_bitwarden_us_eu_and_custom_server_modes_with_validation_and_stable_device_id() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let initial_device_id = ctrl.persisted().vault_device_id;

        ctrl.open_overlay(win, ActiveOverlay::VaultUnlockSheet);
        let vm_us = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(vm_us.vault.connection_mode, "us");
        assert_eq!(vm_us.vault.custom_server_url, "");
        assert_eq!(vm_us.vault.server_url, "https://vault.bitwarden.com");

        ctrl.select_vault_connection_mode(win, VaultConnectionMode::Eu);
        let vm_eu = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(vm_eu.vault.connection_mode, "eu");
        assert_eq!(vm_eu.vault.server_url, "https://vault.bitwarden.eu");

        let (eu_job, eu_client, _, _) = ctrl
            .begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Eu,
                "",
                "eu@example.com",
                "master-pw".to_owned(),
            )
            .expect("EU cloud mode must not require custom server URL");
        assert_eq!(eu_client.server_url(), "https://vault.bitwarden.eu");
        assert_eq!(eu_client.device_id(), initial_device_id.to_string());
        ctrl.complete_vault_unlock(
            eu_job,
            "eu@example.com",
            Err(VaultError::ClientVersionRejected(
                "version_header_missing".into(),
            )),
        );
        let vm_ver_err = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert!(
            vm_ver_err
                .overlay_error
                .as_deref()
                .unwrap_or("")
                .contains("クライアントバージョン"),
            "version error surfaces clear Japanese message instead of wrong password"
        );

        assert_custom_server_url_validation(&mut ctrl, win);

        let (cust_job, cust_client, _, _) = ctrl
            .begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Custom,
                "https://vault.example.com/",
                "selfhost@example.com",
                "master-pw".to_owned(),
            )
            .expect("HTTPS custom server starts unlock");
        assert_eq!(cust_client.server_url(), "https://vault.example.com");
        assert_eq!(cust_client.device_id(), initial_device_id.to_string());
        ctrl.complete_vault_unlock(
            cust_job,
            "selfhost@example.com",
            Ok((
                VaultwardenVault::new(),
                "https://vault.example.com".into(),
                4,
            )),
        );

        let reloaded = AppController::load_from_disk(state_path, SystemAppearance::Dark);
        assert!(
            reloaded.persisted().use_custom_server,
            "custom server mode persisted"
        );
        assert_eq!(
            reloaded.persisted().custom_server_url.as_deref(),
            Some("https://vault.example.com"),
            "custom server URL persisted"
        );
        assert_eq!(
            reloaded.persisted().vault_device_id,
            initial_device_id,
            "vault_device_id persisted"
        );
    }

    #[test]
    fn persists_vault_device_id_on_unlock_start_for_fresh_and_v1_migrated_states_even_on_auth_failure()
     {
        let dir = tempfile::tempdir().unwrap();

        // 1. Fresh first launch (`state.json` does not exist on disk yet).
        let fresh_path = dir.path().join("fresh-state.json");
        let first_device_id = {
            let mut ctrl =
                AppController::load_from_disk(fresh_path.clone(), SystemAppearance::Dark);
            ctrl.bootstrap_initial_window();
            let win = WindowId(1);
            let dev_id = ctrl.persisted().vault_device_id;
            let (job_id, client, _, _) = ctrl
                .begin_vault_unlock_with_mode(
                    win,
                    VaultConnectionMode::Us,
                    "",
                    "alice@example.com",
                    "master-pw".to_owned(),
                )
                .expect("unlock starts");
            assert_eq!(
                client.device_id(),
                dev_id.to_string(),
                "client uses generated vault_device_id"
            );
            ctrl.complete_vault_unlock(
                job_id,
                "alice@example.com",
                Err(VaultError::DeviceVerificationRequired(
                    "New device verification required".into(),
                )),
            );
            dev_id
        };
        let reloaded_fresh = AppController::load_from_disk(fresh_path, SystemAppearance::Dark);
        assert_eq!(
            reloaded_fresh.persisted().vault_device_id,
            first_device_id,
            "fresh vault_device_id must survive failed unlock and app restart"
        );

        // 2. Legacy v1 state without `vault_device_id` on disk.
        let v1_path = dir.path().join("legacy-v1-state.json");
        let registry_json =
            serde_json::to_value(crate::workspace::WorkspaceRegistry::new()).unwrap();
        let legacy_v1 = serde_json::json!({
            "schema_version": 1,
            "theme_mode": "sumi",
            "vaultwarden_server_url": "https://vault.example.com",
            "vaultwarden_email": "alice@example.com",
            "registry": registry_json,
        });
        std::fs::write(&v1_path, serde_json::to_vec_pretty(&legacy_v1).unwrap()).unwrap();

        let migrated_device_id = {
            let mut ctrl = AppController::load_from_disk(v1_path.clone(), SystemAppearance::Dark);
            ctrl.bootstrap_initial_window();
            let win = WindowId(1);
            let dev_id = ctrl.persisted().vault_device_id;
            let (job_id, _client, _, _) = ctrl
                .begin_vault_unlock_with_mode(
                    win,
                    VaultConnectionMode::Custom,
                    "https://vault.example.com",
                    "alice@example.com",
                    "master-pw".to_owned(),
                )
                .expect("v1 migrated unlock starts");
            ctrl.complete_vault_unlock(
                job_id,
                "alice@example.com",
                Err(VaultError::Unauthorized(
                    "invalid email or master password".into(),
                )),
            );
            dev_id
        };
        let reloaded_v1 = AppController::load_from_disk(v1_path, SystemAppearance::Dark);
        assert_eq!(
            reloaded_v1.persisted().vault_device_id,
            migrated_device_id,
            "v1-migrated vault_device_id must survive failed unlock and app restart"
        );
    }

    fn seed_pending_two_factor_in_window(ctrl: &mut AppController, win: WindowId, pw: &str) {
        ctrl.open_overlay(win, ActiveOverlay::VaultUnlockSheet);
        let (job, client, _, _) = ctrl
            .begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Us,
                "",
                "Alice@Example.com",
                pw.to_owned(),
            )
            .expect("initial unlock begins");
        client.set_two_factor_provider("alice@example.com", "3");
        ctrl.complete_vault_unlock(job, "Alice@Example.com", Err(VaultError::TwoFactorRequired));
        assert_eq!(
            ctrl.sessions[&win]
                .pending_two_factor_password
                .as_deref()
                .map(String::as_str),
            Some(pw),
            "pending_two_factor_password retained while awaiting 2FA"
        );
    }

    #[test]
    fn retains_two_factor_password_across_empty_resubmit_and_allows_password_override() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path, SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);

        // 1. 1st submit (password filled, 2FA empty) -> TwoFactorRequired -> 2nd submit (password empty) -> Unlock succeeds.
        seed_pending_two_factor_in_window(&mut ctrl, win, "retained-master-secret!");
        let session_dbg = format!("{:?}", ctrl.sessions[&win]);
        assert!(
            !session_dbg.contains("retained-master-secret!"),
            "WindowUiSession Debug must redact pending_two_factor_password"
        );

        let (job2, client2, effective_pw, _) = ctrl
            .begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Us,
                "",
                "  alice@example.com ",
                String::new(),
            )
            .expect("2FA continuation with empty password field reuses retained password");
        assert_eq!(
            effective_pw.as_str(),
            "retained-master-secret!",
            "retained master password supplied to 2FA worker"
        );
        assert_eq!(
            client2
                .two_factor_provider_for("alice@example.com")
                .as_deref(),
            Some("3"),
            "extracted 2FA provider preserved across continuation"
        );
        ctrl.complete_vault_unlock(
            job2,
            "alice@example.com",
            Ok((
                VaultwardenVault::new(),
                "https://vault.bitwarden.com".into(),
                1,
            )),
        );
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "pending_two_factor_password cleared immediately on unlock success"
        );

        // 2. Typing a new password during 2FA wait overrides the cached password.
        seed_pending_two_factor_in_window(&mut ctrl, win, "old-master-pw");
        let (job_override, _, override_pw, _) = ctrl
            .begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Us,
                "",
                "alice@example.com",
                "new-override-pw".to_owned(),
            )
            .expect("override password accepted");
        assert_eq!(
            override_pw.as_str(),
            "new-override-pw",
            "newly typed password overrides cached 2FA password"
        );
        ctrl.complete_vault_unlock(
            job_override,
            "alice@example.com",
            Err(VaultError::Network("connection reset".into())),
        );
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "non-2FA failure clears pending_two_factor_password immediately"
        );
    }

    #[test]
    fn clears_pending_two_factor_password_on_mismatch_dismiss_mode_switch_lock_and_close() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path, SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);

        // Changing email while awaiting 2FA invalidates cached password and rejects empty password.
        seed_pending_two_factor_in_window(&mut ctrl, win, "alice-only-pw");
        assert!(
            ctrl.begin_vault_unlock_with_mode(
                win,
                VaultConnectionMode::Us,
                "",
                "other-user@example.com",
                String::new(),
            )
            .is_err(),
            "cached 2FA password must never be reused for a different email"
        );
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "mismatched email clears pending_two_factor_password immediately"
        );

        seed_pending_two_factor_in_window(&mut ctrl, win, "pw-dismiss");
        ctrl.dismiss_overlay(win);
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "dismiss_overlay clears pending_two_factor_password"
        );

        seed_pending_two_factor_in_window(&mut ctrl, win, "pw-mode");
        ctrl.select_vault_connection_mode(win, VaultConnectionMode::Eu);
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "select_vault_connection_mode clears pending_two_factor_password"
        );

        seed_pending_two_factor_in_window(&mut ctrl, win, "pw-lock");
        ctrl.lock_vault(Some(win));
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "lock_vault clears pending_two_factor_password"
        );

        seed_pending_two_factor_in_window(&mut ctrl, win, "pw-other-overlay");
        ctrl.open_overlay(win, ActiveOverlay::WorkspaceSheet);
        assert!(
            ctrl.sessions[&win].pending_two_factor_password.is_none(),
            "switching overlay clears pending_two_factor_password"
        );

        seed_pending_two_factor_in_window(&mut ctrl, win, "pw-close-win");
        ctrl.handle_window_closed(win);
        assert!(
            !ctrl.sessions.contains_key(&win),
            "handle_window_closed drops session and zeroizes pending_two_factor_password"
        );
    }

    fn build_shared_two_folder_test_vault(email: &str, pw: &str) -> VaultwardenVault {
        use crate::vaultwarden::{
            KdfConfig, SymmetricKey, SyncCipher, SyncFolder, SyncLogin, SyncPayload, SyncProfile,
            SyncUri, derive_master_key, stretch_master_key,
        };

        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
        let master_key = derive_master_key(pw, email, kdf).unwrap();
        let stretched = stretch_master_key(&master_key);
        let user_key = SymmetricKey::xaes256_gcm([0x11; 16], [0x22; 32]);
        let enc_user_key = crate::vaultwarden::encrypt_type2(
            &user_key.to_encoded_bytes(),
            &[0x01; 16],
            &stretched,
        )
        .unwrap();
        let enc = |s: &str, iv: u8| {
            crate::vaultwarden::encrypt_cose_type7_utf8(s, &[iv; 24], &user_key).unwrap()
        };
        let make_cipher =
            |id: &str, folder_id: &str, title: &str, user: &str, base_iv: u8| SyncCipher {
                id: id.into(),
                cipher_type: 1,
                folder_id: Some(folder_id.into()),
                name: Some(enc(title, base_iv)),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(enc(user, base_iv + 1)),
                    password: Some(enc("pw-shared", base_iv + 2)),
                    totp: None,
                    uris: Some(vec![SyncUri {
                        uri: Some(enc("https://portal.example.com/login", base_iv + 3)),
                        match_mode: None,
                    }]),
                }),
            };
        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u-1".into()),
                email: email.into(),
                key: Some(enc_user_key),
                private_key: None,
                account_keys: None,
                organizations: Vec::new(),
                kdf: Some(0),
                kdf_iterations: Some(2_000),
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders: vec![
                SyncFolder {
                    id: "f-work".into(),
                    name: Some(enc("Work", 0x02)),
                },
                SyncFolder {
                    id: "f-personal".into(),
                    name: Some(enc("Personal", 0x03)),
                },
            ],
            ciphers: vec![
                make_cipher("c-work", "f-work", "Work Account", "work@example.com", 0x10),
                make_cipher(
                    "c-personal",
                    "f-personal",
                    "Personal Account",
                    "personal@example.com",
                    0x20,
                ),
            ],
        };
        let mut vault = VaultwardenVault::new();
        vault
            .unlock_from_sync_payload(
                "https://vault.bitwarden.com",
                &payload,
                None,
                pw.to_owned(),
                kdf,
            )
            .unwrap();
        vault
    }

    #[test]
    fn shares_bitwarden_unlock_and_lock_state_immediately_across_multiple_workspace_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win_work = WindowId(1);
        let ws_work = ctrl.persisted().registry.workspaces()[0].id();
        ctrl.configure_workspace(ws_work, "Work", Some("Work".into()))
            .unwrap();

        ctrl.create_and_open_workspace(win_work, "Personal", Some("Personal".into()));
        let win_personal = WindowId(2);

        ctrl.submit_address_bar(win_work, "https://portal.example.com/login");
        ctrl.submit_address_bar(win_personal, "https://portal.example.com/login");
        ctrl.open_overlay(win_personal, ActiveOverlay::VaultUnlockSheet);

        let email = "shared@example.com";
        let pw = "shared-master-secret";
        let unlocked_vault = build_shared_two_folder_test_vault(email, pw);

        let (job_id, _, _, _) = ctrl
            .begin_vault_unlock_with_mode(
                win_work,
                VaultConnectionMode::Us,
                "",
                email,
                pw.to_owned(),
            )
            .unwrap();
        let unlock_fx = ctrl.complete_vault_unlock(
            job_id,
            email,
            Ok((unlocked_vault, "https://vault.bitwarden.com".into(), 2)),
        );
        assert!(
            unlock_fx.contains(&PlatformEffect::SyncWindowUi {
                window_id: win_work
            }) && unlock_fx.contains(&PlatformEffect::SyncWindowUi {
                window_id: win_personal
            }),
            "unlocking in Work window immediately syncs both Work and Personal windows"
        );

        let work_vm = ctrl
            .build_window_view_model(win_work, 1280.0, 800.0)
            .unwrap();
        let personal_vm = ctrl
            .build_window_view_model(win_personal, 1280.0, 800.0)
            .unwrap();
        assert!(work_vm.vault.is_unlocked && personal_vm.vault.is_unlocked);
        assert_eq!(
            personal_vm.active_overlay, "none",
            "Personal window unlock sheet dismissed"
        );
        assert_eq!(work_vm.vault.label, "自動入力 (2)");
        assert_eq!(personal_vm.vault.label, "自動入力 (2)");
        assert_eq!(work_vm.candidates[0].cipher_id, "c-work");
        assert_eq!(personal_vm.candidates[0].cipher_id, "c-personal");

        let lock_fx = ctrl.lock_vault(Some(win_personal));
        assert!(
            lock_fx.contains(&PlatformEffect::SyncWindowUi {
                window_id: win_work
            }) && lock_fx.contains(&PlatformEffect::SyncWindowUi {
                window_id: win_personal
            }),
            "locking in Personal window immediately syncs both windows"
        );
        let work_after_lock = ctrl
            .build_window_view_model(win_work, 1280.0, 800.0)
            .unwrap();
        let personal_after_lock = ctrl
            .build_window_view_model(win_personal, 1280.0, 800.0)
            .unwrap();
        assert!(!work_after_lock.vault.is_unlocked && !personal_after_lock.vault.is_unlocked);
        assert_eq!(work_after_lock.vault.label, "Bitwarden 解錠");
        assert!(work_after_lock.candidates.is_empty() && personal_after_lock.candidates.is_empty());
    }

    #[test]
    fn protects_pinned_tab_from_cmd_w_allows_explicit_close_and_projects_stack_sidebar_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let ws_id = ctrl.persisted().registry.workspaces()[0].id();
        let t_pin = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .unwrap()
            .active_tab_id();
        ctrl.submit_address_bar(win, "https://mail.example.com/");
        ctrl.toggle_pin_tab(win, t_pin);

        // Cmd+W (`CloseTab` -> `close_active_tab`) on pinned tab must refuse and show protective toast.
        let cmd_w_fx = ctrl.dispatch_shortcut(win, ShortcutCommand::CloseTab);
        assert_eq!(
            cmd_w_fx,
            vec![PlatformEffect::SyncWindowUi { window_id: win }]
        );
        let vm_after_cmd_w = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(
            vm_after_cmd_w.tabs.len(),
            1,
            "pinned tab not closed by Cmd+W"
        );
        assert_eq!(
            vm_after_cmd_w
                .status_notice
                .as_ref()
                .map(|n| n.message.as_str()),
            Some("固定タブは右クリックメニューから閉じるか固定を解除してください")
        );

        // Open an unpinned tab and open a link in a tab stack from it.
        ctrl.open_new_tab(win, Some("https://docs.example.com/start"));
        let t_doc1 = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .unwrap()
            .active_tab_id();
        ctrl.open_link_in_tab_stack(win, t_doc1, "https://docs.example.com/next");

        let vm_expanded = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert!(vm_expanded.pinned_divider_rect.is_some());
        assert_eq!(vm_expanded.stacks.len(), 1);
        assert_eq!(
            vm_expanded.sidebar_rows.len(),
            4,
            "1 pinned tab + 1 stack header + 2 expanded stack tabs"
        );

        let stack_id = crate::tabs::TabStackId(
            Uuid::parse_str(&vm_expanded.stacks[0].id).expect("valid stack uuid"),
        );
        ctrl.toggle_stack_collapsed(win, stack_id);
        let vm_collapsed = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(
            vm_collapsed.sidebar_rows.len(),
            2,
            "collapsed stack hides its 2 member tab rows, leaving 1 pinned tab + 1 stack header"
        );
        assert!(
            vm_collapsed.stacks[0].collapsed && vm_collapsed.stacks[0].contains_active_tab,
            "collapsed stack header marks active tab containment"
        );

        // Explicit context-menu `close_tab` on pinned tab DOES close it.
        ctrl.close_tab(win, t_pin);
        let vm_after_explicit_close = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(vm_after_explicit_close.tabs.len(), 2);
        assert!(vm_after_explicit_close.pinned_divider_rect.is_none());
    }

    #[test]
    fn settings_navigation_and_update() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        c.create_and_open_workspace(w, "Work", None);
        let vm =
            |ctrl: &AppController, id| ctrl.build_window_view_model(id, 800., 560.).expect("vm");
        let first = TabId(Uuid::parse_str(&vm(&c, w).active_tab_id).expect("id"));
        c.toggle_settings_pane(w);
        let effects = c.finish_check(Ok(Some(crate::updater::Release {
            tag: "v9.9.0".into(),
            available: true,
            notes: crate::updater::ReleaseNotesEntry {
                text: "notes".into(),
                updated: String::new(),
            },
        })));
        for id in [w, WindowId(2)] {
            assert!(
                effects.contains(&PlatformEffect::SyncWindowUi { window_id: id })
                    && vm(&c, id).hamburger_update_highlight,
                "sync all"
            );
        }
        assert!(
            vm(&c, w).settings.update_primary && vm(&c, w).vault.tier == "secondary",
            "only update primary"
        );
        c.open_overlay(w, ActiveOverlay::WorkspaceSheet);
        assert!(
            !vm(&c, w).settings.update_primary && vm(&c, w).vault.tier == "secondary",
            "only sheet primary"
        );
        c.dismiss_overlay(w);
        assert!(vm(&c, w).settings_open, "sheet dismissed first");
        c.dismiss_overlay(w);
        assert!(!vm(&c, w).settings_open, "escape");
        c.toggle_settings_pane(w);
        c.close_settings_pane(w);
        assert!(!vm(&c, w).settings_open, "close");
        c.toggle_settings_pane(w);
        c.select_tab(w, first);
        assert!(!vm(&c, w).settings_open, "same tab");
        c.toggle_settings_pane(w);
        c.open_new_tab(w, None);
        assert!(!vm(&c, w).settings_open, "new tab");
        c.toggle_settings_pane(w);
        c.select_tab(w, first);
        assert!(
            !vm(&c, w).settings_open && vm(&c, w).active_tab_id == first.to_string(),
            "other tab"
        );

        c.create_stack_from_tab(w, first);
        let stack = TabStackId(Uuid::parse_str(&vm(&c, w).stacks[0].id).expect("stack"));
        c.toggle_settings_pane(w);
        c.open_new_tab_in_stack(w, stack);
        assert!(
            !vm(&c, w).settings_open && vm(&c, w).active_tab_id != first.to_string(),
            "stack tab"
        );
        assert!(
            c.begin_update(true).is_some() && c.begin_update(true).is_none(),
            "no double install"
        );
        c.finish_check(Err("error".into()));
        c.toggle_settings_pane(w);
        let model = vm(&c, w);
        assert!(
            model.settings.update_primary
                && !model.settings.busy
                && model.settings.status.contains("v9.9.0"),
            "retry with release details"
        );

        let relative_ctrl = AppController::new_in_memory(
            PathBuf::from("profiles/custom-state.json"),
            SystemAppearance::Dark,
        );
        let args = relative_ctrl.restart_cli_args().expect("restart args");
        assert_eq!(args[0], "--state", "forwards --state flag");
        assert!(
            std::path::Path::new(&args[1]).is_absolute()
                && args[1].ends_with("profiles/custom-state.json"),
            "absolutizes relative custom state path for self-update relaunch"
        );
    }
}
