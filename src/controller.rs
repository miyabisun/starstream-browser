//! Platform-independent multi-window browser controller, view-model builder, and effect planner.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    autofill::{
        AutofillError, AutofillExecutionReport, AutofillPayload, GeneratedPasswordFillReport,
        PageLoginContext, default_item_name_from_page, format_autofill_status_badge,
        format_generated_password_fill_notice, prepare_autofill_for_webview,
    },
    password_gen::{PasswordGeneratorOptions, generate_password},
    remote_login::{RemoteDomState, RemoteInputAction, RemoteTabSummary, SessionStatus},
    remote_login_viewer::{
        RemoteLoginSessionSummary, ViewerActionKind, ViewerClient, ViewerWorkerEvent,
        filter_pending_remote_sessions,
    },
    storage::{
        PersistedBrowserState, PersistedWindowState, load_state_or_recover, save_state_atomic,
    },
    tabs::{
        BLANK_TAB_URL, RestorePlan, ScrollPosition, TabError, TabId, TabManager, TabStackId,
        TabTransition, WindowLiveState,
    },
    theme::{Rgba, SystemAppearance, ThemeMode, ThemePalette, ThemeVariant},
    ui_state::{
        ActiveOverlay, ButtonTier, ChromeLayout, RectF, ReloadStopSlot, ShortcutCommand,
        SidebarEntrySpec, VaultCopyField, VaultManageMode, resolve_remote_login_toolbar_control,
        resolve_tab_index_for_shortcut, resolve_vault_toolbar_control,
    },
    url_input::{
        SearchEnginePreset, WebOrigin, normalize_user_input_with_search,
        sanitize_external_http_url, sanitize_vault_login_uri, validate_custom_search_template,
    },
    vaultwarden::{
        BITWARDEN_EU_VAULT_URL, BITWARDEN_US_VAULT_URL, BitwardenRegion, LoginCipherInput,
        MatchedVaultItem, SecretString, VaultApiOutcome, VaultCipherMutation, VaultError,
        VaultRestoreOutcome, VaultSessionContext, VaultSessionResumeMaterial, VaultSyncSnapshot,
        VaultwardenClient, VaultwardenVault,
    },
    workspace::{WindowDisplayMeta, WindowId, WindowRect, WorkspaceRegistry},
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
    ActivateWindow {
        window_id: WindowId,
    },
    RequestSetDefaultBrowser,
    CreateWindow {
        window_id: WindowId,
        workspace_id: Uuid,
        rect: WindowRect,
        placement: WindowDisplayMeta,
        make_key: bool,
        initial_tab: Option<RestorePlan>,
    },
    SwitchWindowWorkspace {
        workspace_id: Uuid,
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
    FillGeneratedPassword {
        window_id: WindowId,
        tab_id: TabId,
        password: SecretString,
        use_context_target: bool,
        copy_to_clipboard: bool,
    },
    CopySecretToClipboard {
        window_id: WindowId,
        secret: SecretString,
        notice: String,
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
    Info,
    Success,
    Warning,
    Danger,
}

impl StatusTone {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Danger => "danger",
        }
    }
}

pub fn format_autofill_report_notice(report: &AutofillExecutionReport) -> (StatusTone, String) {
    let tone = if report.rejection_reason.is_some() || (!report.applied && !report.copied_totp) {
        StatusTone::Danger
    } else {
        StatusTone::Success
    };
    (tone, format_autofill_status_badge(report))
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

#[derive(Debug)]
enum SessionNotice {
    General(StatusNotice),
    Download(StatusNotice),
    NavigationError(TabId, String),
}

#[derive(Default, PartialEq, Eq)]
enum SearchEdit {
    #[default]
    Inactive,
    Editing,
    Invalid,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct VaultEditorDraft {
    cipher_id: Option<String>,
    name: String,
    username: String,
    password: SecretString,
    totp: SecretString,
    uris_text: String,
    folder_id: Option<String>,
    organization_id: Option<String>,
    show_password: bool,
}

/// Form values submitted from the native UI when editing or saving a Bitwarden Login item.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct VaultEditorFormValues {
    pub cipher_id: Option<String>,
    pub name: String,
    pub username: String,
    pub password: String,
    pub totp: String,
    pub uris_text: String,
    pub folder_id: Option<String>,
}

/// Work unit dispatched to a background thread for Bitwarden cipher CRUD or resync.
pub enum VaultCrudWork {
    Create(LoginCipherInput),
    Update {
        cipher_id: String,
        input: LoginCipherInput,
        fallback_raw: Option<serde_json::Value>,
    },
    Delete(String),
    Resync,
}

/// Background-thread result for a Bitwarden cipher CRUD or resync operation.
pub enum VaultCrudWorkOutcome {
    Upserted(VaultApiOutcome<VaultCipherMutation>),
    Deleted(VaultApiOutcome<String>),
    Resynced(VaultApiOutcome<VaultSyncSnapshot>),
}

/// Outcome returned when starting an asynchronous Bitwarden CRUD or resync job.
pub type BeginVaultCrudOutcome = Result<
    (
        u64,
        VaultwardenClient,
        VaultSessionContext,
        VaultCrudWork,
        Vec<PlatformEffect>,
    ),
    Vec<PlatformEffect>,
>;

struct ActiveVaultCrudJob {
    job_id: u64,
    window_id: WindowId,
}

#[derive(Default)]
struct VaultManageSession {
    mode: VaultManageMode,
    search_query: String,
    generator_options: PasswordGeneratorOptions,
    generated_password: Option<SecretString>,
    generator_use_context_target: bool,
    editor_draft: Option<VaultEditorDraft>,
    editor_revision: u64,
}

impl VaultManageSession {
    fn clear_drafts(&mut self, clear_generated: bool) {
        self.editor_draft = None;
        self.search_query.zeroize();
        self.generator_use_context_target = false;
        if clear_generated {
            self.generated_password = None;
        }
    }
}

impl Drop for VaultManageSession {
    fn drop(&mut self) {
        self.clear_drafts(true);
    }
}

struct RemoteLoginPaneSession {
    summary: RemoteLoginSessionSummary,
    latest_frame_png: Option<Vec<u8>>,
    selected_cipher_id: Option<String>,
    busy: bool,
    error: Option<String>,
}

#[derive(Default)]
struct WindowSession {
    live: Option<WindowLiveState>,
    window_rect: WindowRect,
    placement: WindowDisplayMeta,
    settings_open: bool,
    remote_login_pane: Option<RemoteLoginPaneSession>,
    search_edit: SearchEdit,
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
    vault_manage: VaultManageSession,
    status_notice: Option<SessionNotice>,
}

impl SessionNotice {
    fn to_notice(&self) -> StatusNotice {
        match self {
            Self::General(n) | Self::Download(n) => n.clone(),
            Self::NavigationError(_, message) => StatusNotice {
                tone: StatusTone::Danger,
                message: message.clone(),
            },
        }
    }
}

impl WindowSession {
    fn clear_general_notice(&mut self) {
        if matches!(self.status_notice, Some(SessionNotice::General(_))) {
            self.status_notice = None;
        }
    }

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

    fn clear_vault_manage_drafts(&mut self, clear_generated: bool) {
        self.vault_manage.clear_drafts(clear_generated);
    }
}

impl Drop for WindowSession {
    fn drop(&mut self) {
        self.clear_pending_two_factor();
        self.clear_vault_manage_drafts(true);
    }
}

impl fmt::Debug for WindowSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowSession")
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
    pub tooltip: String,
    pub accessibility_label: String,
    pub badge: Option<String>,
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
    pub favicon_path: Option<String>,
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
        favicon_path: Option<String>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemCapabilities {
    pub has_password: bool,
    pub has_totp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCandidateViewModel {
    pub cipher_id: String,
    pub name: String,
    pub username_hint: String,
    pub folder_name: Option<String>,
    pub preferred_folder_matched: bool,
    #[serde(flatten)]
    pub capabilities: VaultItemCapabilities,
    pub is_recommended_primary: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PopupVaultViewModel {
    pub is_unlocked: bool,
    pub tier: &'static str,
    pub badge: Option<String>,
    pub tooltip: String,
    pub candidates: Vec<VaultCandidateViewModel>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolderViewModel {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListItemViewModel {
    pub cipher_id: String,
    pub name: String,
    pub username_hint: String,
    pub folder_name: Option<String>,
    #[serde(flatten)]
    pub capabilities: VaultItemCapabilities,
    pub matches_current_page: bool,
    pub preferred_folder_matched: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultGeneratorViewModel {
    #[serde(flatten)]
    pub options: PasswordGeneratorOptions,
    pub generated_password: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEditorViewModel {
    pub revision: u64,
    pub cipher_id: Option<String>,
    pub is_edit: bool,
    pub name: String,
    pub username: String,
    pub password: String,
    pub totp: String,
    pub uris_text: String,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub show_password: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManageViewModel {
    pub mode: String,
    pub busy: bool,
    pub search_query: String,
    pub can_fill_page_password: bool,
    pub folders: Vec<VaultFolderViewModel>,
    pub items: Vec<VaultListItemViewModel>,
    pub generator: VaultGeneratorViewModel,
    pub editor: Option<VaultEditorViewModel>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefaultBrowserState {
    Default,
    NotDefault,
    #[default]
    Unavailable,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultBrowserViewModel {
    #[serde(rename = "default_browser_state")]
    pub state: DefaultBrowserState,
    #[serde(rename = "default_browser_busy")]
    pub busy: bool,
    #[serde(rename = "default_browser_error")]
    pub error: String,
}

#[derive(Clone, Debug, PartialEq, Default, Eq, Serialize, Deserialize)]
pub struct CleanSettings {
    pub clean_rules: Vec<crate::url_clean::UrlCleanRule>,
    pub sync_url: String,
    pub sync_status: String,
    pub sync_failed: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddressActions {
    pub address_go_rect: SerializedRect,
    pub address_copy_rect: SerializedRect,
    pub address_share_rect: Option<SerializedRect>,
    pub can_copy_url: bool,
    pub can_share_url: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSettingsViewModel {
    #[serde(default)]
    pub mcp_allowed_vault_folders: Vec<String>,
    #[serde(default)]
    pub mcp_allowed_vault_folders_text: String,
    #[serde(default)]
    pub workspace_mcp_allowed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsPaneViewModel {
    #[serde(flatten)]
    pub clean: CleanSettings,
    pub share_endpoint: String,
    #[serde(flatten)]
    pub default_browser: DefaultBrowserViewModel,
    pub persist_vault_session: bool,
    pub search_engine_preset: SearchEnginePreset,
    pub custom_search_template: Option<String>,
    pub search_error: String,
    pub version: String,
    pub preferred_folder: String,
    #[serde(flatten)]
    pub mcp: McpSettingsViewModel,
    pub release: Option<crate::updater::Release>,
    pub update_primary: bool,
    pub busy: bool,
    pub status: String,
    pub error: String,
}

/// Remote login handoff session summary displayed in the toolbar bell popover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginSessionItemViewModel {
    pub session_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub tab_id: String,
    pub url: String,
    pub title: String,
    pub reason: String,
    pub expires_at: String,
}

/// Toolbar bell button status and pending remote login request list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginStatusViewModel {
    pub sync_configured: bool,
    pub pending_count: usize,
    pub tier: String,
    pub badge: Option<String>,
    pub tooltip: String,
    pub accessibility_label: String,
    pub checking: bool,
    pub error: Option<String>,
    pub sessions: Vec<RemoteLoginSessionItemViewModel>,
}

/// Active in-app remote login handoff pane state rendered in place of the `WebView`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteLoginPaneViewModel {
    pub session_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub tab_id: String,
    pub url: String,
    pub title: String,
    pub reason: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub frame_seq: u64,
    pub has_frame: bool,
    pub tabs: Vec<RemoteTabSummary>,
    #[serde(default)]
    pub dom_state: Option<RemoteDomState>,
    pub busy: bool,
    pub error: Option<String>,
    pub vault_unlocked: bool,
    pub vault_candidates: Vec<VaultCandidateViewModel>,
    pub selected_cipher_id: Option<String>,
    pub complete_primary: bool,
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
    #[serde(flatten)]
    pub address_actions: AddressActions,
    pub vault_rect: SerializedRect,
    pub remote_login_rect: SerializedRect,
    pub settings_open: bool,
    pub hamburger_update_highlight: bool,
    pub settings: SettingsPaneViewModel,
    pub downloads_rect: SerializedRect,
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
    pub vault_manage: VaultManageViewModel,
    pub remote_login: RemoteLoginStatusViewModel,
    pub remote_login_pane: Option<RemoteLoginPaneViewModel>,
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

pub trait VaultSessionStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    fn save(&self, data: &[u8]) -> Result<(), String>;
    fn delete(&self) -> Result<(), String>;
}

#[derive(Clone, Default)]
pub struct InMemoryVaultSessionStore(std::rc::Rc<std::cell::RefCell<Option<Zeroizing<Vec<u8>>>>>);
impl VaultSessionStore for InMemoryVaultSessionStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(self.0.borrow().clone())
    }
    fn save(&self, data: &[u8]) -> Result<(), String> {
        self.0.replace(Some(Zeroizing::new(data.to_vec())));
        Ok(())
    }
    fn delete(&self) -> Result<(), String> {
        self.0.replace(None);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum WindowStart {
    Blank,
    Restore(Option<TabId>),
}

/// Multi-window browser controller coordinating Workspaces, virtual tab LRU, and Bitwarden.
pub struct AppController {
    clean_sync: crate::url_clean_sync::Session,
    workspace_sync: crate::workspace_sync::Session,
    url_share: crate::url_share::Dispatcher,
    remote_login_viewer: ViewerClient,
    hosted_remote_login_sessions: HashMap<String, Uuid>,
    remote_login_pending_sessions: Vec<RemoteLoginSessionSummary>,
    remote_login_known_session_ids: HashSet<String>,
    remote_login_checking: bool,
    remote_login_error: Option<String>,
    remote_login_active_window: Option<WindowId>,
    update: SettingsPaneViewModel,
    state_path: PathBuf,
    persisted: PersistedBrowserState,
    state_dirty: bool,
    system_appearance: SystemAppearance,
    vault: VaultwardenVault,
    session_store: Box<dyn VaultSessionStore>,
    session_device_binding: Option<[u8; 16]>,
    resume_material: Option<VaultSessionResumeMaterial>,
    restore_job: Option<u64>,
    vault_unlock_seq: u64,
    active_vault_unlock_job: Option<ActiveUnlockJob>,
    vault_crud_seq: u64,
    active_vault_crud_job: Option<ActiveVaultCrudJob>,
    next_window_seq: u64,
    focused_window: Option<WindowId>,
    last_workspace: Option<Uuid>,
    sessions: BTreeMap<WindowId, WindowSession>,
}

#[derive(Debug, Serialize)]
pub struct SidebarDropPreview {
    pub target_index: usize,
    pub target_stack_id: Option<TabStackId>,
    pub indicator_rect: SerializedRect,
}

#[derive(Clone, Copy)]
enum SidebarDrag {
    Tab(TabId),
    Stack(TabStackId),
}

enum RowProto<'a> {
    Tab(usize, &'a crate::tabs::VirtualTab),
    StackHeader(TabStackId, usize, usize),
}

fn sidebar_layout(
    mgr: &TabManager,
    w: f64,
    h: f64,
    show_address_share: bool,
) -> (ChromeLayout, Vec<RowProto<'_>>) {
    let mut entries = Vec::new();
    let mut rows = Vec::new();
    let mut i = 0;
    for group in mgr
        .tabs()
        .chunk_by(|a, b| a.stack_id.is_some() && a.stack_id == b.stack_id)
    {
        let tab = &group[0];
        if let Some(id) = tab.stack_id {
            let collapsed = mgr.stack(id).is_some_and(|s| s.collapsed);
            entries.push(SidebarEntrySpec::StackHeader { collapsed });
            rows.push(RowProto::StackHeader(id, i, i + group.len()));
            if !collapsed {
                for (offset, child) in group.iter().enumerate() {
                    entries.push(SidebarEntrySpec::StackedTab);
                    rows.push(RowProto::Tab(i + offset, child));
                }
            }
        } else {
            entries.push(if tab.pinned {
                SidebarEntrySpec::PinnedTab
            } else {
                SidebarEntrySpec::UnpinnedTab
            });
            rows.push(RowProto::Tab(i, tab));
        }
        i += group.len();
    }
    (
        ChromeLayout::compute_with_options(w, h, &entries, show_address_share),
        rows,
    )
}

fn resolve_sidebar_drop(
    mgr: &TabManager,
    item: SidebarDrag,
    w: f64,
    h: f64,
    y: f64,
) -> Option<SidebarDropPreview> {
    let pinned = match item {
        SidebarDrag::Tab(id) => mgr.tab(id)?.pinned,
        SidebarDrag::Stack(id) => {
            mgr.stack(id)?;
            false
        }
    };
    let (layout, rows) = sidebar_layout(mgr, w, h, false);
    let rects = &layout.entry_rects;
    let full = *rects.first()?;
    let slot = |target_index, target_stack_id: Option<TabStackId>, rect: RectF, line| {
        let width_source = if target_stack_id.is_some() {
            rect
        } else {
            full
        };
        SidebarDropPreview {
            target_index,
            target_stack_id,
            indicator_rect: SerializedRect {
                x: width_source.x,
                width: width_source.width,
                y: line,
                height: 2.,
            },
        }
    };
    let mut after = None;
    for (r, row) in rows.iter().enumerate() {
        let rect = rects[r];
        let mid = rect.y + rect.height * 0.5;
        match *row {
            RowProto::Tab(i, tab) => {
                if tab.pinned != pinned
                    || (tab.stack_id.is_some() && matches!(item, SidebarDrag::Stack(_)))
                {
                    continue;
                }
                if y < mid {
                    return Some(slot(i, tab.stack_id, rect, rect.y - 3.));
                }
                let margin = if r + 1 == rows.len() { 12. } else { 2. };
                if tab.stack_id.is_some() && y < rect.bottom() + margin {
                    return Some(slot(i + 1, tab.stack_id, rect, rect.bottom() + 1.));
                }
                after = Some(slot(i + 1, None, rect, rect.bottom() + 1.));
            }
            RowProto::StackHeader(_, start, end) if !pinned => {
                let expanded = matches!(rows.get(r + 1), Some(RowProto::Tab(_, tab)) if tab.stack_id.is_some());
                let last = if expanded {
                    rects[r + end - start]
                } else {
                    rect
                };
                let threshold = if matches!(item, SidebarDrag::Stack(_)) {
                    f64::midpoint(rect.y, last.bottom())
                } else {
                    mid
                };
                if y < threshold {
                    return Some(slot(start, None, rect, rect.y - 3.));
                }
                after = Some(slot(end, None, rect, last.bottom() + 1.));
            }
            RowProto::StackHeader(..) => {}
        }
    }
    after
}

impl AppController {
    pub fn load_from_disk(state_path: PathBuf, system_appearance: SystemAppearance) -> Self {
        let state_path = std::path::absolute(&state_path).unwrap_or(state_path);
        let recovered = load_state_or_recover(&state_path);
        let mut sessions = BTreeMap::new();
        if let Some(err) = recovered.recovery_error {
            let mut initial_session = WindowSession::default();
            initial_session.status_notice = Some(SessionNotice::General(StatusNotice {
                tone: StatusTone::Danger,
                message: format!("保存状態の復元に失敗したため初期化しました ({err})"),
            }));
            sessions.insert(WindowId(1), initial_session);
        }
        let mut clean_sync = crate::url_clean_sync::Session::default();
        clean_sync.start(&recovered.state, false);
        Self {
            clean_sync,
            workspace_sync: crate::workspace_sync::Session::default(),
            url_share: crate::url_share::Dispatcher::default(),
            remote_login_viewer: ViewerClient::new(),
            hosted_remote_login_sessions: HashMap::new(),
            remote_login_pending_sessions: Vec::new(),
            remote_login_known_session_ids: HashSet::new(),
            remote_login_checking: false,
            remote_login_error: None,
            remote_login_active_window: None,
            state_path,
            persisted: recovered.state,
            update: SettingsPaneViewModel::default(),
            state_dirty: false,
            system_appearance,
            vault: VaultwardenVault::new(),
            session_store: Box::<InMemoryVaultSessionStore>::default(),
            session_device_binding: None,
            resume_material: None,
            restore_job: None,
            vault_unlock_seq: 0,
            active_vault_unlock_job: None,
            vault_crud_seq: 0,
            active_vault_crud_job: None,
            next_window_seq: 0,
            focused_window: None,
            last_workspace: None,
            sessions,
        }
    }

    pub fn new_in_memory(state_path: PathBuf, system_appearance: SystemAppearance) -> Self {
        let state_path = std::path::absolute(&state_path).unwrap_or(state_path);
        Self {
            state_path,
            clean_sync: crate::url_clean_sync::Session::default(),
            workspace_sync: crate::workspace_sync::Session::default(),
            url_share: crate::url_share::Dispatcher::default(),
            remote_login_viewer: ViewerClient::new(),
            hosted_remote_login_sessions: HashMap::new(),
            remote_login_pending_sessions: Vec::new(),
            remote_login_known_session_ids: HashSet::new(),
            remote_login_checking: false,
            remote_login_error: None,
            remote_login_active_window: None,
            persisted: PersistedBrowserState::default(),
            update: SettingsPaneViewModel::default(),
            state_dirty: false,
            system_appearance,
            vault: VaultwardenVault::new(),
            session_store: Box::<InMemoryVaultSessionStore>::default(),
            session_device_binding: None,
            resume_material: None,
            restore_job: None,
            vault_unlock_seq: 0,
            active_vault_unlock_job: None,
            vault_crud_seq: 0,
            active_vault_crud_job: None,
            next_window_seq: 0,
            focused_window: None,
            last_workspace: None,
            sessions: BTreeMap::new(),
        }
    }

    pub fn set_session_store(&mut self, store: Box<dyn VaultSessionStore>) {
        self.session_store = store;
    }

    pub fn set_session_device_binding(&mut self, binding: Option<[u8; 16]>) {
        if self.session_device_binding != binding {
            self.restore_job = None;
            self.session_device_binding = binding;
        }
    }

    fn clear_saved_session(&self) {
        if let Err(err) = self.session_store.delete() {
            eprintln!("Bitwarden session deletion failed: {err}");
        }
    }

    fn sync_saved_session(&self) {
        if self.persisted.persist_vault_session
            && let Some(resume) = &self.resume_material
        {
            self.save_session(resume);
        } else {
            self.clear_saved_session();
        }
    }

    fn save_session(&self, resume: &VaultSessionResumeMaterial) {
        let Some(device) = &self.session_device_binding else {
            return;
        };
        if let Err(err) = resume
            .seal_for_device(device)
            .map_err(|e| e.to_string())
            .and_then(|bytes| self.session_store.save(&bytes))
        {
            eprintln!("Bitwarden session save failed: {err}");
            self.clear_saved_session();
        }
    }

    fn install_unlocked(
        &mut self,
        vault: VaultwardenVault,
        resume: Option<VaultSessionResumeMaterial>,
    ) {
        self.vault = vault;
        self.resume_material = resume;
        self.sync_saved_session();
    }

    pub fn set_persist_vault_session(&mut self, enabled: bool) -> Vec<PlatformEffect> {
        self.persisted.persist_vault_session = enabled;
        if enabled {
            self.sync_saved_session();
        } else {
            self.lock_vault(None);
        }
        self.persist();
        self.sync_all_windows_effects()
    }

    pub fn start_async_vault_restore(
        &mut self,
    ) -> Option<(u64, VaultwardenClient, VaultSessionResumeMaterial)> {
        if !self.persisted.persist_vault_session {
            self.clear_saved_session();
            return None;
        }
        if self.is_vault_unlock_in_progress() || self.vault.is_unlocked() {
            return None;
        }
        let device = self.session_device_binding.as_ref()?;
        let bytes = match self.session_store.load() {
            Ok(value) => value?,
            Err(err) => {
                eprintln!("Bitwarden session load failed: {err}");
                return None;
            }
        };
        let server = self.persisted.effective_server_url();
        let Ok(resume) = VaultSessionResumeMaterial::open_for_device(&bytes, device) else {
            self.clear_saved_session();
            return None;
        };
        if resume.server_url != server
            || self
                .persisted
                .bitwarden_email
                .as_ref()
                .is_none_or(|email| email.trim().to_lowercase() != resume.email_lower)
            || resume.device_id != self.persisted.vault_device_id.to_string()
        {
            self.clear_saved_session();
            return None;
        }
        let client =
            VaultwardenClient::new_with_device_id(server, self.persisted.vault_device_id).ok()?;
        self.vault_unlock_seq += 1;
        self.restore_job = Some(self.vault_unlock_seq);
        Some((self.vault_unlock_seq, client, resume))
    }

    pub fn finish_async_vault_restore(
        &mut self,
        id: u64,
        outcome: VaultRestoreOutcome,
    ) -> Vec<PlatformEffect> {
        if self.restore_job != Some(id) {
            return vec![];
        }
        self.restore_job = None;
        match outcome.result {
            Ok(vault) => self.install_unlocked(vault, outcome.updated_resume),
            Err(VaultError::SessionExpired | VaultError::Crypto(_)) => self.clear_saved_session(),
            Err(_) => {
                if self.persisted.persist_vault_session
                    && let Some(resume) = outcome.updated_resume
                {
                    self.save_session(&resume);
                }
            }
        }
        self.sync_all_windows_effects()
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
        let current_mcp_allowed = self
            .persisted
            .registry
            .workspace(workspace_id)
            .ok_or(crate::workspace::WorkspaceError::NotFound(workspace_id))?
            .is_mcp_allowed();
        self.configure_workspace_with_mcp(workspace_id, name, preferred_folder, current_mcp_allowed)
    }

    pub fn configure_workspace_with_mcp(
        &mut self,
        workspace_id: Uuid,
        name: &str,
        preferred_folder: Option<String>,
        mcp_allowed: bool,
    ) -> Result<Vec<PlatformEffect>, crate::workspace::WorkspaceError> {
        self.persisted
            .registry
            .rename_workspace(workspace_id, name)?;
        self.persisted
            .registry
            .set_preferred_vault_folder(workspace_id, preferred_folder)?;
        self.persisted
            .registry
            .set_workspace_mcp_allowed(workspace_id, mcp_allowed)?;
        self.persist();
        self.schedule_workspace_sync_push();
        Ok(self.sync_all_windows_effects())
    }

    pub fn set_workspace_mcp_allowed(
        &mut self,
        workspace_id: Uuid,
        mcp_allowed: bool,
    ) -> Result<Vec<PlatformEffect>, crate::workspace::WorkspaceError> {
        self.persisted
            .registry
            .set_workspace_mcp_allowed(workspace_id, mcp_allowed)?;
        self.persist();
        self.schedule_workspace_sync_push();
        Ok(self.sync_all_windows_effects())
    }

    pub fn set_mcp_allowed_vault_folders(&mut self, folders: Vec<String>) -> Vec<PlatformEffect> {
        self.persisted.mcp_allowed_vault_folders =
            crate::storage::normalize_mcp_allowed_vault_folders(folders);
        self.persist();
        self.sync_all_windows_effects()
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
        self.active_vault_unlock_job.is_some() || self.restore_job.is_some()
    }

    fn sync_persisted_window_layout(&mut self) {
        // Configuration can be saved before startup has bound any windows.
        if self.next_window_seq == 0 {
            return;
        }
        let registry = &self.persisted.registry;
        self.last_workspace = self
            .focused_window
            .and_then(|w| registry.workspace_for_window(w))
            .or(self.last_workspace);
        let windows: Vec<_> = self
            .open_window_ids()
            .into_iter()
            .filter_map(|w| {
                let session = self.sessions.get(&w)?;
                Some(PersistedWindowState {
                    workspace_id: registry.workspace_for_window(w)?,
                    window_rect: session.window_rect,
                    placement: session.placement.clone().sanitized(),
                    active_tab_id: self.active_tab_id(w),
                    focused: self.focused_window == Some(w),
                })
            })
            .collect();
        if self.persisted.open_windows != windows
            || self.persisted.last_workspace_id != self.last_workspace
        {
            self.persisted.open_windows = windows;
            self.persisted.last_workspace_id = self.last_workspace;
            self.state_dirty = true;
        }
    }

    pub fn persist(&mut self) {
        let _ = self.flush_pending_save();
    }

    pub fn flush_pending_save(&mut self) -> Result<(), String> {
        self.sync_persisted_window_layout();
        self.write_state()
    }

    fn write_state(&mut self) -> Result<(), String> {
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

    pub fn set_default_browser_state(&mut self, state: DefaultBrowserState) -> Vec<PlatformEffect> {
        if self.update.default_browser.state == state
            && (state != DefaultBrowserState::Default
                || self.update.default_browser.error.is_empty())
        {
            return Vec::new();
        }
        self.update.default_browser.state = state;
        if state == DefaultBrowserState::Default {
            self.update.default_browser.error.clear();
        }
        self.sync_all_windows_effects()
    }

    pub fn request_set_default_browser(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if !self.sessions.contains_key(&window_id)
            || self.update.default_browser.state != DefaultBrowserState::NotDefault
            || self.update.default_browser.busy
        {
            return Vec::new();
        }
        self.update.default_browser.busy = true;
        self.update.default_browser.error.clear();
        let mut effects = self.sync_all_windows_effects();
        effects.push(PlatformEffect::RequestSetDefaultBrowser);
        effects
    }

    pub fn finish_set_default_browser(
        &mut self,
        state: DefaultBrowserState,
        error: Option<String>,
    ) -> Vec<PlatformEffect> {
        self.update.default_browser.busy = false;
        self.update.default_browser.state = state;
        self.update.default_browser.error = error.unwrap_or_default();
        self.sync_all_windows_effects()
    }

    pub fn toggle_settings_pane(&mut self, w: WindowId) -> Vec<PlatformEffect> {
        if self.sessions.get(&w).is_some_and(|s| s.settings_open) {
            return self.close_settings_pane(w);
        }
        self.clear_window_remote_login_pane(w);
        self.sessions
            .entry(w)
            .or_default()
            .pending_delete_workspace_id = None;
        let effects = self.dismiss_overlay(w);
        let session = self.sessions.entry(w).or_default();
        session.settings_open = true;
        session.search_edit = SearchEdit::Inactive;
        effects
    }

    pub fn close_settings_pane(&mut self, w: WindowId) -> Vec<PlatformEffect> {
        self.sessions.entry(w).or_default().settings_open = false;
        vec![PlatformEffect::SyncWindowUi { window_id: w }]
    }

    pub fn flush_dirty_state(&mut self) -> bool {
        self.sync_persisted_window_layout();
        if self.state_dirty {
            let _ = self.write_state();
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
        self.persisted.registry.open_window_ids()
    }

    pub fn effective_live_webview_limit(&self, w: WindowId) -> Option<usize> {
        let ws_id = self.persisted.registry.workspace_for_window(w)?;
        let tabs = self.persisted.registry.workspace(ws_id)?.tabs();
        Some(
            self.sessions
                .get(&w)?
                .live
                .as_ref()?
                .effective_live_webview_limit(tabs),
        )
    }

    pub fn live_webview_count(&self, w: WindowId) -> Option<usize> {
        Some(self.sessions.get(&w)?.live.as_ref()?.views.len())
    }

    pub fn active_tab_id(&self, w: WindowId) -> Option<TabId> {
        Some(self.sessions.get(&w)?.live.as_ref()?.active)
    }

    fn sync_workspace(&self, id: Uuid) -> Vec<PlatformEffect> {
        self.persisted
            .registry
            .windows_for_workspace(id)
            .into_iter()
            .map(|window_id| PlatformEffect::SyncWindowUi { window_id })
            .collect()
    }

    fn sync_all_windows_effects(&self) -> Vec<PlatformEffect> {
        self.open_window_ids()
            .into_iter()
            .map(|window_id| PlatformEffect::SyncWindowUi { window_id })
            .collect()
    }

    /// Present the focused window last so `AppKit` can make it key on normal launches.
    pub fn bootstrap_initial_window(&mut self) -> Vec<PlatformEffect> {
        let mut windows = self.persisted.open_windows.clone();
        if windows.is_empty() {
            let registry = &self.persisted.registry;
            let ws = self
                .persisted
                .last_workspace_id
                .and_then(|id| registry.workspace(id))
                .unwrap_or(&registry.workspaces()[0]);
            let id = ws.id();
            let rect = ws.window_rect();
            let placement = ws.display_meta().clone();
            return self.create_window(id, rect, placement, true, WindowStart::Restore(None));
        }
        let focus_idx = windows
            .iter()
            .rposition(|w| w.focused)
            .unwrap_or(windows.len() - 1);
        let focused_window = windows.remove(focus_idx);
        windows.push(focused_window);
        let total = windows.len();
        windows
            .into_iter()
            .enumerate()
            .flat_map(|(index, w)| {
                let make_key = index + 1 == total;
                self.create_window(
                    w.workspace_id,
                    w.window_rect,
                    w.placement,
                    make_key,
                    WindowStart::Restore(w.active_tab_id),
                )
            })
            .collect()
    }

    pub fn open_external_url(&mut self, raw_url: &str) -> Vec<PlatformEffect> {
        let Ok(url) = crate::url_input::sanitize_external_http_url(raw_url) else {
            return Vec::new();
        };
        let windows = self.open_window_ids();
        let (window_id, mut effects) = if let Some(id) = self
            .focused_window
            .filter(|id| windows.contains(id))
            .or_else(|| windows.first().copied())
        {
            self.handle_window_focused(id);
            (id, self.open_new_tab(id, Some(&url)))
        } else {
            let registry = &mut self.persisted.registry;
            let target = [self.last_workspace, self.persisted.last_workspace_id]
                .into_iter()
                .flatten()
                .find(|id| registry.workspace(*id).is_some())
                .unwrap_or_else(|| registry.workspaces()[0].id());
            let Some(ws) = registry.workspace_mut(target) else {
                return Vec::new();
            };
            if ws.tabs_mut().open_tab(&url).is_err() {
                return Vec::new();
            }
            ws.tabs_mut().reset_residency();
            let rect = ws.window_rect();
            let placement = ws.display_meta().clone();
            let effects =
                self.create_window(target, rect, placement, true, WindowStart::Restore(None));
            let Some(id) = self.focused_window else {
                return Vec::new();
            };
            self.persist();
            self.schedule_workspace_sync_push();
            (id, effects)
        };
        effects.push(PlatformEffect::ActivateWindow { window_id });
        effects
    }

    pub fn open_new_window(&mut self, anchor_window: Option<WindowId>) -> Vec<PlatformEffect> {
        let registry = &self.persisted.registry;
        let target = anchor_window
            .and_then(|w| registry.workspace_for_window(w))
            .or(self.last_workspace)
            .unwrap_or_else(|| registry.workspaces()[0].id());
        let rects: Vec<_> = registry
            .open_window_ids()
            .iter()
            .map(|w| self.sessions[w].window_rect)
            .collect();
        let anchor_session = anchor_window.and_then(|w| self.sessions.get(&w));
        let anchor = anchor_session.map(|s| s.window_rect);
        let placement = anchor_session
            .map(|s| s.placement.clone())
            .or_else(|| {
                registry
                    .workspace(target)
                    .map(|ws| ws.display_meta().clone())
            })
            .unwrap_or_default()
            .sanitized();
        let next_rect = WorkspaceRegistry::cascaded_rect_for_new_window_in_screen(
            anchor,
            placement.screen_rect,
            &rects,
        );
        self.create_window(target, next_rect, placement, true, WindowStart::Blank)
    }

    fn create_window(
        &mut self,
        workspace_id: Uuid,
        rect: WindowRect,
        placement: WindowDisplayMeta,
        make_key: bool,
        start: WindowStart,
    ) -> Vec<PlatformEffect> {
        let window_id = self.alloc_window_id();
        if self
            .persisted
            .registry
            .bind_window(window_id, workspace_id)
            .is_err()
        {
            return Vec::new();
        }
        if make_key || self.focused_window.is_none() {
            self.focused_window = Some(window_id);
            self.last_workspace = Some(workspace_id);
        }
        let Some(ws) = self.persisted.registry.workspace_mut(workspace_id) else {
            return Vec::new();
        };
        let blank = matches!(start, WindowStart::Blank);
        let active = match start {
            WindowStart::Blank => {
                ws.tabs_mut().open_blank_tab();
                ws.tabs_mut().reset_residency();
                ws.tabs().active_tab()
            }
            WindowStart::Restore(id) => id
                .and_then(|id| ws.tabs().tab(id))
                .unwrap_or_else(|| ws.tabs().active_tab()),
        };
        let clean_placement = placement.sanitized();
        let session = self.sessions.entry(window_id).or_default();
        session.window_rect = rect;
        session.placement = clean_placement.clone();
        session.live = Some(WindowLiveState::new(active));
        let mut effects = vec![PlatformEffect::CreateWindow {
            window_id,
            workspace_id,
            rect,
            placement: clean_placement,
            make_key,
            initial_tab: (!blank).then(|| active.restore_plan()),
        }];
        if blank {
            effects.push(PlatformEffect::SpawnOrRestoreWebView {
                window_id,
                workspace_id,
                plan: active.restore_plan(),
            });
            effects.push(PlatformEffect::ShowActiveWebView {
                window_id,
                tab_id: active.id,
            });
            self.persist();
        }
        effects.extend(self.sync_workspace(workspace_id));
        if blank {
            effects.push(PlatformEffect::FocusAddressBar { window_id });
        }
        effects
    }

    pub fn handle_window_focused(&mut self, window_id: WindowId) {
        if let Some(id) = self.persisted.registry.workspace_for_window(window_id) {
            self.state_dirty |= self.focused_window != Some(window_id);
            self.focused_window = Some(window_id);
            self.last_workspace = Some(id);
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
        self.clear_window_remote_login_pane(window_id);
        self.sessions.remove(&window_id);
        if let Some(closed) = self.persisted.registry.unbind_window(window_id)
            && self.focused_window == Some(window_id)
        {
            self.focused_window = self.open_window_ids().pop();
            self.last_workspace = Some(closed);
        }
        self.persist();
        self.sync_all_windows_effects()
    }

    pub fn handle_window_resized(
        &mut self,
        window_id: WindowId,
        rect: WindowRect,
    ) -> Vec<PlatformEffect> {
        let existing_placement = self
            .sessions
            .get(&window_id)
            .map_or_default(|session| session.placement.clone());
        self.sync_window_placement(window_id, rect, existing_placement);
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn sync_window_placement(
        &mut self,
        window_id: WindowId,
        rect: WindowRect,
        placement: WindowDisplayMeta,
    ) {
        if let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) {
            let normalized = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
            let clean_placement = placement.sanitized();
            if let Some(session) = self.sessions.get_mut(&window_id) {
                self.state_dirty |=
                    session.window_rect != normalized || session.placement != clean_placement;
                session.window_rect = normalized;
                session.placement = clean_placement.clone();
            }
            let changed = self.persisted.registry.workspace(ws_id).is_some_and(|ws| {
                ws.window_rect() != normalized || ws.display_meta() != &clean_placement
            });
            if changed
                && self
                    .persisted
                    .registry
                    .set_window_placement(ws_id, normalized, clean_placement)
                    .is_ok()
            {
                self.state_dirty = true;
            }
        }
    }

    pub fn handle_window_placement_changed(
        &mut self,
        window_id: WindowId,
        rect: WindowRect,
        placement: WindowDisplayMeta,
        sync_ui: bool,
    ) -> Vec<PlatformEffect> {
        let normalized = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
        let size_changed = self.sessions.get(&window_id).is_some_and(|s| {
            (s.window_rect.width - normalized.width).abs() > 1e-6
                || (s.window_rect.height - normalized.height).abs() > 1e-6
        });
        self.sync_window_placement(window_id, normalized, placement);
        if sync_ui || size_changed {
            vec![PlatformEffect::SyncWindowUi { window_id }]
        } else {
            Vec::new()
        }
    }

    pub fn set_search_engine_preset(
        &mut self,
        window_id: WindowId,
        preset: SearchEnginePreset,
    ) -> Vec<PlatformEffect> {
        let Some(session) = self.sessions.get_mut(&window_id) else {
            return Vec::new();
        };
        if preset == SearchEnginePreset::Custom && self.persisted.custom_search_template.is_none() {
            session.search_edit = SearchEdit::Editing;
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        self.persisted.search_engine_preset = preset;
        for session in self.sessions.values_mut() {
            session.search_edit = SearchEdit::Inactive;
        }
        self.persist();
        self.sync_all_windows_effects()
    }

    pub fn save_custom_search_template(
        &mut self,
        window_id: WindowId,
        raw_template: &str,
    ) -> Vec<PlatformEffect> {
        let Some(session) = self.sessions.get_mut(&window_id) else {
            return Vec::new();
        };
        let Ok(template) = validate_custom_search_template(raw_template) else {
            session.search_edit = SearchEdit::Invalid;
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        };
        self.persisted.custom_search_template = Some(template);
        self.set_search_engine_preset(window_id, SearchEnginePreset::Custom)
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
        let limit = self.workspace_live_webview_limit(workspace_id);
        let windows = self.persisted.registry.windows_for_workspace(workspace_id);
        let Some(ws) = self.persisted.registry.workspace_mut(workspace_id) else {
            return Vec::new();
        };
        let tabs = ws.tabs_mut();
        let mut effects = Vec::new();
        if let Some(session) = self.sessions.get_mut(&window_id) {
            if matches!(session.status_notice, Some(SessionNotice::NavigationError(id, _)) if id != transition.active_tab_id)
            {
                session.status_notice = None;
            }
            session.settings_open = false;
            session.remote_login_pane = None;
        }
        Self::emit_transition(&mut effects, window_id, workspace_id, transition, true);
        for peer in windows {
            if peer == window_id {
                continue;
            }
            if let Some(session) = self.sessions.get_mut(&peer)
                && let Some(live) = session.live.as_mut()
            {
                let old = live.active;
                let change = live.reconcile_with_limit(tabs, limit);
                let changed = old != live.active;
                if changed {
                    session.status_notice = None;
                    if session.overlay == ActiveOverlay::VaultCandidatePopover {
                        session.overlay = ActiveOverlay::None;
                    }
                }
                Self::emit_transition(&mut effects, peer, workspace_id, change, changed);
            }
        }
        // Closing tabs can change the active selection in any sibling window.
        if self.remote_login_active_window == Some(window_id) {
            self.remote_login_viewer.stop_session_stream();
            self.remote_login_active_window = None;
        }
        self.persist();
        self.schedule_workspace_sync_push();
        effects.extend(self.sync_workspace(workspace_id));
        effects
    }

    fn emit_transition(
        effects: &mut Vec<PlatformEffect>,
        window_id: WindowId,
        workspace_id: Uuid,
        transition: TabTransition,
        show: bool,
    ) {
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
        if show {
            effects.push(PlatformEffect::ShowActiveWebView {
                window_id,
                tab_id: transition.active_tab_id,
            });
        }
    }

    fn clear_tab_notices(&mut self, window_id: WindowId) {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.clear_general_notice();
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
    }

    fn transition_tabs(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
        action: impl FnOnce(&mut TabManager) -> Result<TabTransition, TabError>,
    ) -> Option<Result<TabTransition, TabError>> {
        let limit = self.workspace_live_webview_limit(workspace_id);
        let tabs = self
            .persisted
            .registry
            .workspace_mut(workspace_id)?
            .tabs_mut();
        let live = self.sessions.get_mut(&window_id)?.live.as_mut()?;
        Some(live.transition_with_limit(tabs, limit, action))
    }

    pub fn retain_popup_opener(&mut self, window_id: WindowId, tab_id: TabId) {
        if let Some(live) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
        {
            live.retain_popup_opener(tab_id);
        }
    }

    pub fn release_popup_opener(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let limit = self.workspace_live_webview_limit(ws_id);
        let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
            return Vec::new();
        };
        let tabs = ws.tabs_mut();
        let Some(live) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
        else {
            return Vec::new();
        };
        let tab_ids = live.release_popup_opener_with_limit(tabs, tab_id, limit);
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
        let transition = self
            .transition_tabs(window_id, ws_id, |tabs| {
                tabs.open_adopted_popup_tab(opener.unwrap_or_else(|| tabs.active_tab_id()), url)
            })?
            .ok()?;
        let id = transition.active_tab_id;
        if let Some(blob) = url.filter(|s| crate::url_input::is_blob_http_url(s)) {
            // Protect the adopted view even before WebKit reports its first page update.
            let live = self.sessions.get_mut(&window_id)?.live.as_mut()?;
            blob.clone_into(&mut live.views.get_mut(&id)?.url);
        }
        self.clear_tab_notices(window_id);
        Some((id, self.apply_tab_transition(window_id, ws_id, transition)))
    }

    pub fn open_new_tab(&mut self, window_id: WindowId, url: Option<&str>) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let Some(transition_res) = self.transition_tabs(window_id, ws_id, |tabs| match url {
            Some(u) => tabs.open_tab(u),
            None => Ok(tabs.open_blank_tab()),
        }) else {
            return Vec::new();
        };
        match transition_res {
            Ok(transition) => {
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
        let Some(Ok(transition)) =
            self.transition_tabs(window_id, ws_id, |tabs| tabs.select_tab(tab_id))
        else {
            return Vec::new();
        };
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn close_tab(&mut self, window_id: WindowId, tab_id: TabId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let Some(Ok(transition)) =
            self.transition_tabs(window_id, ws_id, |tabs| tabs.close_tab(tab_id))
        else {
            return Vec::new();
        };
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn move_tab_to_workspace(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        target_workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        let registry = &self.persisted.registry;
        let Some(source) = registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        if source == target_workspace_id || registry.workspace(target_workspace_id).is_none() {
            return Vec::new();
        }
        let Some(tab) = registry
            .workspace(source)
            .and_then(|ws| ws.tabs().tab(tab_id))
        else {
            return Vec::new();
        };
        let view = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.views.get(&tab_id));
        let copy = tab.workspace_copy(view);
        // A background move may close the active tab in a peer. Run the
        // opener/adjacent selection there, preserving the caller's selection.
        let closing_window = std::iter::once(window_id)
            .chain(registry.windows_for_workspace(source))
            .find(|&w| self.active_tab_id(w) == Some(tab_id))
            .unwrap_or(window_id);
        let Some(Ok(transition)) =
            self.transition_tabs(closing_window, source, |tabs| tabs.close_tab(tab_id))
        else {
            return Vec::new();
        };
        let target = self
            .persisted
            .registry
            .workspace_mut(target_workspace_id)
            .expect("closing a tab preserves the workspace registry");
        target.tabs_mut().append_workspace_copy(copy);
        let message = format!("「{}」へ送りました", target.name());
        self.clear_tab_notices(closing_window);
        let mut effects = self.apply_tab_transition(closing_window, source, transition);
        self.set_window_notice(window_id, StatusTone::Success, message);
        effects.extend(self.sync_workspace(target_workspace_id));
        effects
    }

    pub fn close_active_tab(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let Some(active_id) = self.active_tab_id(window_id) else {
            return Vec::new();
        };
        let is_pinned = self
            .persisted
            .registry
            .workspace(ws_id)
            .and_then(|ws| ws.tabs().tab(active_id))
            .is_some_and(|t| t.pinned);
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
        if self
            .persisted
            .registry
            .workspace(ws_id)
            .and_then(|ws| ws.tabs().tab(tab_id))
            .is_none()
        {
            return Vec::new();
        }
        if self.sessions[&window_id]
            .live
            .as_ref()
            .is_some_and(|l| l.contains(tab_id))
        {
            vec![PlatformEffect::WebViewReload { window_id, tab_id }]
        } else {
            self.select_tab(window_id, tab_id)
        }
    }

    fn workspace_live_webview_limit(&self, ws_id: Uuid) -> usize {
        if self.is_workspace_protected_by_remote_login(ws_id) {
            crate::tabs::REMOTE_LOGIN_MAX_LIVE_WEBVIEWS
        } else {
            crate::tabs::MAX_LIVE_WEBVIEWS_PER_WINDOW
        }
    }

    fn evict_excess_in_workspace(&mut self, ws_id: Uuid) -> Vec<PlatformEffect> {
        let limit = self.workspace_live_webview_limit(ws_id);
        let windows = self.persisted.registry.windows_for_workspace(ws_id);
        let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        for window_id in windows {
            if let Some(live) = self
                .sessions
                .get_mut(&window_id)
                .and_then(|s| s.live.as_mut())
            {
                let tab_ids = live.evict_excess_live_tabs_with_limit(ws.tabs_mut(), limit);
                if !tab_ids.is_empty() {
                    effects.push(PlatformEffect::DestroyWebViews { window_id, tab_ids });
                }
            }
        }
        effects
    }

    fn finish_tab_topology_change(&mut self, ws_id: Uuid) -> Vec<PlatformEffect> {
        self.persist();
        self.schedule_workspace_sync_push();
        let mut effects = self.evict_excess_in_workspace(ws_id);
        effects.extend(self.sync_workspace(ws_id));
        effects
    }

    fn preview_drop(
        &self,
        window_id: WindowId,
        item: SidebarDrag,
        w: f64,
        h: f64,
        y: f64,
    ) -> Option<SidebarDropPreview> {
        let id = self.persisted.registry.workspace_for_window(window_id)?;
        resolve_sidebar_drop(self.persisted.registry.workspace(id)?.tabs(), item, w, h, y)
    }

    pub fn preview_tab_drop(
        &self,
        window_id: WindowId,
        id: TabId,
        w: f64,
        h: f64,
        y: f64,
    ) -> Option<SidebarDropPreview> {
        self.preview_drop(window_id, SidebarDrag::Tab(id), w, h, y)
    }

    pub fn preview_stack_drop(
        &self,
        window_id: WindowId,
        id: TabStackId,
        w: f64,
        h: f64,
        y: f64,
    ) -> Option<SidebarDropPreview> {
        self.preview_drop(window_id, SidebarDrag::Stack(id), w, h, y)
    }

    fn reorder(
        &mut self,
        window_id: WindowId,
        action: impl FnOnce(&mut TabManager) -> Result<bool, TabError>,
    ) -> Vec<PlatformEffect> {
        let Some(id) = self.persisted.registry.workspace_for_window(window_id) else {
            return vec![];
        };
        if self
            .persisted
            .registry
            .workspace_mut(id)
            .is_some_and(|ws| action(ws.tabs_mut()) == Ok(true))
        {
            return self.finish_tab_topology_change(id);
        }
        vec![]
    }

    pub fn reorder_tab(
        &mut self,
        window_id: WindowId,
        id: TabId,
        index: usize,
        stack: Option<TabStackId>,
    ) -> Vec<PlatformEffect> {
        self.reorder(window_id, |m| m.reorder_tab(id, index, stack))
    }

    pub fn reorder_stack(
        &mut self,
        window_id: WindowId,
        id: TabStackId,
        index: usize,
    ) -> Vec<PlatformEffect> {
        self.reorder(window_id, |m| m.reorder_stack(id, index))
    }

    pub fn move_tab_by_step(
        &mut self,
        window_id: WindowId,
        id: TabId,
        delta: isize,
    ) -> Vec<PlatformEffect> {
        self.reorder(window_id, |m| m.move_tab_by_step(id, delta))
    }

    pub fn move_stack_by_step(
        &mut self,
        window_id: WindowId,
        id: TabStackId,
        delta: isize,
    ) -> Vec<PlatformEffect> {
        self.reorder(window_id, |m| m.move_stack_by_step(id, delta))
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
            session.clear_general_notice();
        }
        self.finish_tab_topology_change(ws_id)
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
            session.clear_general_notice();
        }
        self.finish_tab_topology_change(ws_id)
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
            session.clear_general_notice();
        }
        self.finish_tab_topology_change(ws_id)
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
        self.finish_tab_topology_change(ws_id)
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
        self.finish_tab_topology_change(ws_id)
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
        self.finish_tab_topology_change(ws_id)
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
        self.finish_tab_topology_change(ws_id)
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
        self.finish_tab_topology_change(ws_id)
    }

    pub fn open_new_tab_in_stack(
        &mut self,
        window_id: WindowId,
        stack_id: TabStackId,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        self.clear_tab_notices(window_id);
        let Some(Ok(transition)) = self.transition_tabs(window_id, ws_id, |tabs| {
            tabs.open_blank_tab_in_stack(stack_id)
        }) else {
            return Vec::new();
        };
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
        self.clear_tab_notices(window_id);
        let Some(Ok(transition)) =
            self.transition_tabs(window_id, ws_id, |tabs| tabs.close_stack_tabs(stack_id))
        else {
            return Vec::new();
        };
        self.apply_tab_transition(window_id, ws_id, transition)
    }

    pub fn notify_image_url_copied(
        &mut self,
        window_id: WindowId,
        raw_url: &str,
    ) -> Vec<PlatformEffect> {
        if self
            .persisted
            .registry
            .workspace_for_window(window_id)
            .is_none()
        {
            return Vec::new();
        }
        let Ok(clean) = crate::url_input::sanitize_navigable_url(raw_url) else {
            return Vec::new();
        };
        if clean == crate::url_input::BLANK_URL {
            return Vec::new();
        }
        self.set_window_notice(
            window_id,
            StatusTone::Success,
            format!("画像のURLをコピーしました: {clean}"),
        );
        vec![PlatformEffect::SyncWindowUi { window_id }]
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
        self.clear_tab_notices(window_id);
        let Some(transition_res) = self.transition_tabs(window_id, ws_id, |tabs| {
            tabs.open_link_in_tab_stack(source_tab_id, raw_url)
        }) else {
            return Vec::new();
        };
        match transition_res {
            Ok(transition) => self.apply_tab_transition(window_id, ws_id, transition),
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

    pub fn preview_url(&self, raw: &str) -> String {
        crate::url_clean::clean_url(raw, &self.persisted.url_clean_rules)
    }
    pub fn copy_url(&self, window: WindowId) -> Option<String> {
        let live = self.sessions.get(&window)?.live.as_ref()?;
        let raw = &live.views.get(&live.active)?.url;
        crate::url_clean::can_copy(raw).then(|| self.preview_url(raw))
    }
    pub fn clean_action(
        &mut self,
        action: &str,
        value: &str,
    ) -> Result<Vec<PlatformEffect>, String> {
        use crate::{
            url_clean::{self, UrlCleanRule},
            url_clean_sync,
        };
        let push = !matches!(action, "connect" | "pull");
        let mut rules = self.persisted.url_clean_rules.clone();
        let old_url = self.persisted.url_clean_sync_url.clone();
        let old_revision = self.persisted.url_clean_sync_revision;
        let old_ws_revision = self.persisted.workspace_sync_revision;
        let old_ws_known = self.persisted.workspace_sync_known_ids.clone();
        let old_ws_deleted = self.persisted.workspace_sync_deleted_ids.clone();
        let missing = "対象のルールがありません。";
        match action {
            "connect" => {
                let url = url_clean_sync::normalize_url(value)?;
                if url != old_url {
                    self.persisted.url_clean_sync_revision = 0;
                    self.persisted.reset_workspace_sync_state();
                }
                self.persisted.url_clean_sync_url = url;
            }
            "pull" => {
                if old_url.is_none() {
                    return Err("同期サーバーを設定してください。".into());
                }
            }
            "reset" => rules = url_clean::default_url_clean_rules(),
            "add" | "edit" => {
                let rule: UrlCleanRule =
                    serde_json::from_str(value).map_err(|_| "入力内容を確認してください。")?;
                if action == "add" {
                    rules.push(rule);
                } else {
                    let target = rules.iter_mut().find(|r| r.id == rule.id).ok_or(missing)?;
                    *target = UrlCleanRule {
                        enabled: target.enabled,
                        ..rule
                    };
                }
            }
            "toggle" | "delete" => {
                let index = rules.iter().position(|r| r.id == value).ok_or(missing)?;
                if action == "toggle" {
                    rules[index].enabled = !rules[index].enabled;
                } else {
                    rules.remove(index);
                }
            }
            _ => return Err("操作を確認してください。".into()),
        }
        let previous = std::mem::replace(
            &mut self.persisted.url_clean_rules,
            url_clean::normalize(rules)?,
        );
        if let Err(error) = self.write_state() {
            self.persisted.url_clean_rules = previous;
            self.persisted.url_clean_sync_url = old_url;
            self.persisted.url_clean_sync_revision = old_revision;
            self.persisted.workspace_sync_revision = old_ws_revision;
            self.persisted.workspace_sync_known_ids = old_ws_known;
            self.persisted.workspace_sync_deleted_ids = old_ws_deleted;
            return Err(error);
        }
        if self.persisted.url_clean_sync_url != old_url {
            self.clean_sync = url_clean_sync::Session::default();
            self.workspace_sync = crate::workspace_sync::Session::default();
        }
        self.clean_sync.start(&self.persisted, push);
        Ok(self.sync_all_windows_effects())
    }

    pub fn start_workspace_sync(&mut self, push: bool) {
        if self.persisted.url_clean_sync_url.is_some() {
            self.workspace_sync.start(&self.persisted, push);
        }
    }

    fn schedule_workspace_sync_push(&mut self) {
        self.start_workspace_sync(true);
    }

    pub(crate) fn apply_workspace_sync_outcome(
        &mut self,
        outcome: crate::workspace_sync::SyncOutcome,
    ) -> Vec<PlatformEffect> {
        if outcome.unsupported {
            return Vec::new();
        }
        self.persisted.workspace_sync_revision = outcome.revision;
        self.persisted.workspace_sync_known_ids = outcome.known_ids;
        self.persisted.workspace_sync_deleted_ids.clear();

        let protected_workspaces: HashSet<Uuid> = self
            .hosted_remote_login_sessions
            .values()
            .copied()
            .collect();
        let mut merged_workspaces = outcome.workspaces;
        if !protected_workspaces.is_empty() {
            for &ws_id in &protected_workspaces {
                if let Some(local_ws) = self.persisted.registry.workspace(ws_id).cloned() {
                    if let Some(slot) = merged_workspaces.iter_mut().find(|w| w.id() == ws_id) {
                        *slot = local_ws;
                    } else {
                        merged_workspaces.push(local_ws);
                    }
                }
            }
        }

        let (removed_ids, rebound_windows, fallback_ws_id) = self
            .persisted
            .registry
            .replace_workspaces(merged_workspaces);
        let mut effects = Vec::new();
        if self
            .last_workspace
            .is_some_and(|id| removed_ids.contains(&id))
        {
            self.last_workspace = Some(fallback_ws_id);
        }
        for &win_id in &rebound_windows {
            effects.extend(self.restore_workspace(win_id, fallback_ws_id));
        }
        for &removed_id in &removed_ids {
            effects.push(PlatformEffect::RemoveWebsiteDataStore {
                workspace_id: removed_id,
            });
        }
        let open_windows = self.open_window_ids();
        for win_id in open_windows {
            if rebound_windows.contains(&win_id) {
                continue;
            }
            let Some(ws_id) = self.persisted.registry.workspace_for_window(win_id) else {
                continue;
            };
            if protected_workspaces.contains(&ws_id) {
                continue;
            }
            let limit = self.workspace_live_webview_limit(ws_id);
            let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
                continue;
            };
            let Some(session) = self.sessions.get_mut(&win_id) else {
                continue;
            };
            let Some(live) = session.live.as_mut() else {
                continue;
            };
            let old_active = live.active;
            let (transition, navigations) = live.reconcile_synced_with_limit(ws.tabs_mut(), limit);
            let active_changed = old_active != transition.active_tab_id;
            if active_changed {
                session.status_notice = None;
                if session.overlay == ActiveOverlay::VaultCandidatePopover {
                    session.overlay = ActiveOverlay::None;
                }
            }
            Self::emit_transition(&mut effects, win_id, ws_id, transition, active_changed);
            for (tab_id, url) in navigations {
                effects.push(PlatformEffect::WebViewNavigate {
                    window_id: win_id,
                    tab_id,
                    url,
                });
            }
        }
        if !removed_ids.is_empty() {
            crate::favicon::prune_unreferenced_favicons(&self.state_path, &self.favicon_keys());
        }
        effects
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    pub(crate) fn set_sync_url_for_admin(&mut self, url: Option<String>) -> Result<(), String> {
        let old_url = self.persisted.url_clean_sync_url.clone();
        let old_rev = self.persisted.url_clean_sync_revision;
        let old_ws_rev = self.persisted.workspace_sync_revision;
        let old_ws_known = self.persisted.workspace_sync_known_ids.clone();
        let old_ws_deleted = self.persisted.workspace_sync_deleted_ids.clone();
        if url != old_url {
            self.persisted.url_clean_sync_revision = 0;
            self.persisted.reset_workspace_sync_state();
        }
        self.persisted.url_clean_sync_url = url;
        if let Err(err) = self.write_state() {
            self.persisted.url_clean_sync_url = old_url;
            self.persisted.url_clean_sync_revision = old_rev;
            self.persisted.workspace_sync_revision = old_ws_rev;
            self.persisted.workspace_sync_known_ids = old_ws_known;
            self.persisted.workspace_sync_deleted_ids = old_ws_deleted;
            return Err(err);
        }
        if self.persisted.url_clean_sync_url != old_url {
            self.clean_sync = crate::url_clean_sync::Session::default();
            self.workspace_sync = crate::workspace_sync::Session::default();
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn apply_admin_sync_results(
        &mut self,
        rules_result: Result<crate::url_clean_sync::Outcome, String>,
        workspace_result: Result<crate::workspace_sync::SyncOutcome, String>,
    ) -> Result<Vec<PlatformEffect>, String> {
        let rules_out = rules_result?;
        let ws_out = workspace_result?;
        self.persisted.url_clean_rules = rules_out.state.rules;
        self.persisted.url_clean_sync_revision = rules_out.state.revision;
        self.clean_sync.failed = rules_out.conflict;
        self.clean_sync.status = if rules_out.conflict {
            "競合のためサーバーの最新ルールを反映しました。".into()
        } else {
            format!("同期済み（リビジョン {}）", rules_out.state.revision)
        };
        let mut effects = self.apply_workspace_sync_outcome(ws_out);
        self.workspace_sync.failed = false;
        self.workspace_sync.status = format!(
            "同期済み（リビジョン {}）",
            self.persisted.workspace_sync_revision
        );
        self.write_state()?;
        effects.extend(self.sync_all_windows_effects());
        Ok(effects)
    }

    pub fn finish_clean_sync(&mut self) -> Vec<PlatformEffect> {
        if !self.clean_sync.finish(&mut self.persisted) {
            return vec![];
        }
        if let Err(error) = self.write_state() {
            self.clean_sync.status = error;
            self.clean_sync.failed = true;
            self.state_dirty = true;
        }
        self.sync_all_windows_effects()
    }

    pub fn finish_workspace_sync(&mut self) -> Vec<PlatformEffect> {
        let (ws_done, ws_outcome) = self.workspace_sync.finish(&mut self.persisted);
        if !ws_done {
            return vec![];
        }
        let mut effects = if let Some(out) = ws_outcome {
            self.apply_workspace_sync_outcome(out)
        } else {
            Vec::new()
        };
        if let Err(error) = self.write_state() {
            self.workspace_sync.status = error;
            self.workspace_sync.failed = true;
            self.state_dirty = true;
        }
        effects.extend(self.sync_all_windows_effects());
        effects
    }

    pub fn register_hosted_remote_login_session(&mut self, session_id: &str, workspace_id: Uuid) {
        self.hosted_remote_login_sessions
            .insert(session_id.to_owned(), workspace_id);
        self.remote_login_pending_sessions
            .retain(|s| s.session_id != session_id);
    }

    pub fn unregister_hosted_remote_login_session(
        &mut self,
        session_id: &str,
        completed: bool,
    ) -> Vec<PlatformEffect> {
        let removed = self.hosted_remote_login_sessions.remove(session_id);
        let mut effects = Vec::new();
        if let Some(ws_id) = removed {
            if completed {
                self.persist();
                self.schedule_workspace_sync_push();
            }
            effects.extend(self.evict_excess_in_workspace(ws_id));
        }
        effects.extend(self.sync_all_windows_effects());
        effects
    }

    pub fn is_workspace_protected_by_remote_login(&self, workspace_id: Uuid) -> bool {
        self.hosted_remote_login_sessions
            .values()
            .any(|&ws_id| ws_id == workspace_id)
    }

    pub fn hosted_remote_login_session_ids(&self) -> HashSet<String> {
        self.hosted_remote_login_sessions.keys().cloned().collect()
    }

    fn clear_window_remote_login_pane(&mut self, window_id: WindowId) {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.remote_login_pane = None;
        }
        if self.remote_login_active_window == Some(window_id) {
            self.remote_login_viewer.stop_session_stream();
            self.remote_login_active_window = None;
        }
    }

    pub fn poll_remote_login_sessions(&mut self) -> bool {
        let Some(base) = self.persisted.url_clean_sync_url.clone() else {
            self.remote_login_checking = false;
            self.remote_login_pending_sessions.clear();
            self.remote_login_error = None;
            return false;
        };
        let started = self.remote_login_viewer.start_list_poll(base);
        if started {
            self.remote_login_checking = true;
        }
        started
    }

    pub fn finish_remote_login_viewer_events(&mut self) -> Vec<PlatformEffect> {
        let events = self.remote_login_viewer.drain_events();
        if events.is_empty() {
            return Vec::new();
        }
        for ev in events {
            self.apply_remote_login_viewer_event(ev);
        }
        self.sync_all_windows_effects()
    }

    fn apply_remote_login_viewer_event(&mut self, event: ViewerWorkerEvent) {
        match event {
            ViewerWorkerEvent::SessionsListed { result } => {
                self.handle_remote_sessions_listed(result);
            }
            ViewerWorkerEvent::SessionSnapshot {
                session_id,
                summary,
                frame_png,
            } => self.handle_remote_session_snapshot(&session_id, summary, frame_png),
            ViewerWorkerEvent::SessionClosed {
                session_id, status, ..
            } => self.handle_remote_session_closed(&session_id, status),
            ViewerWorkerEvent::SessionError { session_id, error } => {
                if let Some(win_id) = self.remote_login_active_window
                    && let Some(pane) = self
                        .sessions
                        .get_mut(&win_id)
                        .and_then(|s| s.remote_login_pane.as_mut())
                    && pane.summary.session_id == session_id
                {
                    pane.error = Some(error);
                }
            }
            ViewerWorkerEvent::ActionCompleted {
                session_id,
                kind,
                result,
            } => self.handle_remote_action_completed(&session_id, kind, result),
        }
    }

    fn handle_remote_sessions_listed(
        &mut self,
        result: Result<Vec<RemoteLoginSessionSummary>, String>,
    ) {
        self.remote_login_checking = false;
        match result {
            Ok(raw) => {
                let hosted = self.hosted_remote_login_session_ids();
                let filtered = filter_pending_remote_sessions(raw, &hosted);
                let active_open_id = self
                    .remote_login_active_window
                    .and_then(|w| self.sessions.get(&w))
                    .and_then(|s| s.remote_login_pane.as_ref())
                    .map(|p| p.summary.session_id.clone());
                let newly_arrived: Vec<&RemoteLoginSessionSummary> = filtered
                    .iter()
                    .filter(|s| {
                        !self.remote_login_known_session_ids.contains(&s.session_id)
                            && active_open_id.as_deref() != Some(s.session_id.as_str())
                    })
                    .collect();
                if let Some(first_new) = newly_arrived.first() {
                    let msg = if newly_arrived.len() == 1 {
                        format!(
                            "遠隔ログイン依頼が届きました（{}）",
                            first_new.workspace_name
                        )
                    } else {
                        format!("遠隔ログイン依頼が {} 件届きました", newly_arrived.len())
                    };
                    for win_id in self.open_window_ids() {
                        self.set_window_notice(win_id, StatusTone::Info, msg.clone());
                    }
                }
                self.remote_login_known_session_ids =
                    filtered.iter().map(|s| s.session_id.clone()).collect();
                self.remote_login_pending_sessions = filtered;
                self.remote_login_error = None;
            }
            Err(err) => {
                self.remote_login_error = Some(err);
            }
        }
    }

    fn handle_remote_session_snapshot(
        &mut self,
        session_id: &str,
        summary: RemoteLoginSessionSummary,
        frame_png: Option<Vec<u8>>,
    ) {
        let Some(win_id) = self.remote_login_active_window else {
            return;
        };
        let candidate_ids: Vec<String> = self
            .vault
            .candidates_for_url(&summary.url, None)
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.item.cipher_id.clone())
            .collect();
        if let Some(pane) = self
            .sessions
            .get_mut(&win_id)
            .and_then(|s| s.remote_login_pane.as_mut())
            && pane.summary.session_id == session_id
        {
            pane.summary = summary;
            if let Some(png) = frame_png {
                pane.latest_frame_png = Some(png);
            }
            pane.error = None;
            if pane
                .selected_cipher_id
                .as_ref()
                .is_none_or(|id| !candidate_ids.contains(id))
            {
                pane.selected_cipher_id = candidate_ids.into_iter().next();
            }
        }
    }

    fn handle_remote_session_closed(&mut self, session_id: &str, status: SessionStatus) {
        self.remote_login_pending_sessions
            .retain(|s| s.session_id != session_id);
        self.remote_login_known_session_ids.remove(session_id);
        if let Some(win_id) = self.remote_login_active_window
            && self
                .sessions
                .get(&win_id)
                .and_then(|s| s.remote_login_pane.as_ref())
                .is_some_and(|p| p.summary.session_id == session_id)
        {
            self.clear_window_remote_login_pane(win_id);
            let (tone, msg) = match status {
                SessionStatus::Completed => (StatusTone::Success, "遠隔ログインを完了しました。"),
                SessionStatus::Cancelled => (StatusTone::Info, "遠隔ログインが中止されました。"),
                SessionStatus::Expired | SessionStatus::Active => {
                    (StatusTone::Warning, "遠隔ログインの有効期限が切れました。")
                }
            };
            self.set_window_notice(win_id, tone, msg.into());
        }
    }

    fn handle_remote_action_completed(
        &mut self,
        session_id: &str,
        kind: ViewerActionKind,
        result: Result<Option<RemoteLoginSessionSummary>, String>,
    ) {
        let Some(win_id) = self.remote_login_active_window else {
            return;
        };
        let matches_active = self
            .sessions
            .get(&win_id)
            .and_then(|s| s.remote_login_pane.as_ref())
            .is_some_and(|p| p.summary.session_id == session_id);
        if !matches_active {
            return;
        }
        if let Some(pane) = self
            .sessions
            .get_mut(&win_id)
            .and_then(|s| s.remote_login_pane.as_mut())
        {
            pane.busy = false;
        }
        match (kind, result) {
            (ViewerActionKind::Complete, Ok(_)) => {
                self.remote_login_pending_sessions
                    .retain(|s| s.session_id != session_id);
                self.remote_login_known_session_ids.remove(session_id);
                self.clear_window_remote_login_pane(win_id);
                self.set_window_notice(
                    win_id,
                    StatusTone::Success,
                    "遠隔ログインを完了しました。".into(),
                );
            }
            (ViewerActionKind::Cancel, Ok(_)) => {
                self.remote_login_pending_sessions
                    .retain(|s| s.session_id != session_id);
                self.remote_login_known_session_ids.remove(session_id);
                self.clear_window_remote_login_pane(win_id);
                self.set_window_notice(
                    win_id,
                    StatusTone::Info,
                    "遠隔ログインを中止しました。".into(),
                );
            }
            (ViewerActionKind::Input, Ok(_)) => {}
            (_, Err(err)) => {
                if let Some(pane) = self
                    .sessions
                    .get_mut(&win_id)
                    .and_then(|s| s.remote_login_pane.as_mut())
                {
                    pane.error = Some(err);
                }
            }
        }
    }

    pub fn trigger_remote_login_bell(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let pane_open = self
            .sessions
            .get(&window_id)
            .is_some_and(|s| s.remote_login_pane.is_some());
        let overlay = self
            .sessions
            .get(&window_id)
            .map_or(ActiveOverlay::None, |s| s.overlay);
        if overlay == ActiveOverlay::RemoteLoginPopover {
            return self.dismiss_overlay(window_id);
        }
        if pane_open && self.remote_login_pending_sessions.len() <= 1 {
            return self.close_remote_login_pane(window_id);
        }
        if !pane_open
            && self.persisted.url_clean_sync_url.is_some()
            && self.remote_login_pending_sessions.len() == 1
        {
            let sid = self.remote_login_pending_sessions[0].session_id.clone();
            return self.open_remote_login_session(window_id, &sid);
        }
        let _ = self.poll_remote_login_sessions();
        self.open_overlay(window_id, ActiveOverlay::RemoteLoginPopover)
    }

    pub fn open_remote_login_session(
        &mut self,
        window_id: WindowId,
        session_id: &str,
    ) -> Vec<PlatformEffect> {
        let Some(base_url) = self.persisted.url_clean_sync_url.clone() else {
            return self.open_overlay(window_id, ActiveOverlay::RemoteLoginPopover);
        };
        let Some(summary) = self
            .remote_login_pending_sessions
            .iter()
            .find(|s| s.session_id == session_id)
            .cloned()
        else {
            self.set_window_notice(
                window_id,
                StatusTone::Warning,
                "指定された遠隔ログイン依頼は見つかりません。".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        };
        if let Some(prev_win) = self.remote_login_active_window
            && prev_win != window_id
        {
            self.clear_window_remote_login_pane(prev_win);
        }
        let selected_cipher_id = self
            .vault
            .candidates_for_url(&summary.url, None)
            .ok()
            .and_then(|list| list.first().map(|m| m.item.cipher_id.clone()));
        let session = self.sessions.entry(window_id).or_default();
        session.clear_general_notice();
        session.settings_open = false;
        session.overlay = ActiveOverlay::None;
        session.overlay_error = None;
        session.remote_login_pane = Some(RemoteLoginPaneSession {
            summary,
            latest_frame_png: None,
            selected_cipher_id,
            busy: false,
            error: None,
        });
        self.remote_login_active_window = Some(window_id);
        self.remote_login_viewer
            .start_session_stream(base_url, session_id.to_owned());
        self.sync_all_windows_effects()
    }

    pub fn close_remote_login_pane(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        self.clear_window_remote_login_pane(window_id);
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn send_remote_login_input(
        &mut self,
        window_id: WindowId,
        action: RemoteInputAction,
    ) -> Vec<PlatformEffect> {
        if self.remote_login_active_window != Some(window_id)
            || self
                .sessions
                .get(&window_id)
                .and_then(|s| s.remote_login_pane.as_ref())
                .is_none()
        {
            return Vec::new();
        }
        let _ = self.remote_login_viewer.send_input(action);
        Vec::new()
    }

    pub fn select_remote_login_vault_candidate(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> Vec<PlatformEffect> {
        if let Some(pane) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.remote_login_pane.as_mut())
        {
            pane.selected_cipher_id = Some(cipher_id.to_owned());
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn build_remote_login_vault_insert_action(
        &self,
        window_id: WindowId,
        cipher_id: &str,
        field: VaultCopyField,
    ) -> Result<RemoteInputAction, String> {
        let pane = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.remote_login_pane.as_ref())
            .ok_or_else(|| "遠隔ログイン代行ペインが開いていません。".to_owned())?;
        let item = self
            .vault
            .verify_autofill_target(cipher_id, &pane.summary.url)
            .map_err(|_| "現在の遠隔ページに一致する候補ではありません。".to_owned())?;
        let text = match field {
            VaultCopyField::Username => item
                .username
                .as_ref()
                .map(|u| u.expose_secret().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "この項目にはユーザー名が登録されていません。".to_owned())?,
            VaultCopyField::Password => item
                .password
                .as_ref()
                .map(|p| p.expose_secret().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "この項目にはパスワードが登録されていません。".to_owned())?,
            VaultCopyField::Totp => match item.generate_totp_now() {
                Ok(Some(code)) => code.code.clone(),
                Ok(None) => {
                    return Err("この項目には TOTP が登録されていません。".to_owned());
                }
                Err(_) => return Err("TOTP の生成に失敗しました。".to_owned()),
            },
        };
        Ok(RemoteInputAction::InsertText {
            text,
            submit: false,
        })
    }

    pub fn send_remote_login_vault_field(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
        field: VaultCopyField,
    ) -> Vec<PlatformEffect> {
        let action = match self.build_remote_login_vault_insert_action(window_id, cipher_id, field)
        {
            Ok(act) => act,
            Err(msg) => {
                self.set_window_notice(window_id, StatusTone::Warning, msg);
                return vec![PlatformEffect::SyncWindowUi { window_id }];
            }
        };
        if self.remote_login_active_window == Some(window_id) {
            let _ = self.remote_login_viewer.send_input(action);
            let notice = match field {
                VaultCopyField::Username => "ID を遠隔画面へ送信しました。",
                VaultCopyField::Password => "パスワードを遠隔画面へ送信しました。",
                VaultCopyField::Totp => "TOTP コードを遠隔画面へ送信しました。",
            };
            self.set_window_notice(window_id, StatusTone::Info, notice.into());
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn complete_remote_login_pane(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if self.remote_login_active_window != Some(window_id) {
            return Vec::new();
        }
        if let Some(pane) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.remote_login_pane.as_mut())
        {
            if pane.busy {
                return Vec::new();
            }
            pane.busy = true;
            pane.error = None;
        }
        let _ = self.remote_login_viewer.send_complete();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn cancel_remote_login_pane(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if self.remote_login_active_window != Some(window_id) {
            return Vec::new();
        }
        if let Some(pane) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.remote_login_pane.as_mut())
        {
            if pane.busy {
                return Vec::new();
            }
            pane.busy = true;
            pane.error = None;
        }
        let _ = self.remote_login_viewer.send_cancel();
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn remote_login_frame_png(&self, window_id: WindowId) -> Option<&[u8]> {
        self.sessions
            .get(&window_id)
            .and_then(|s| s.remote_login_pane.as_ref())
            .and_then(|p| p.latest_frame_png.as_deref())
    }

    /// Returns the active remote login pane viewport dimensions and DOM state for O(1) cursor
    /// and input-overlay lookup.
    pub fn remote_login_pane_dom_state(
        &self,
        window_id: WindowId,
    ) -> Option<(u32, u32, Option<&RemoteDomState>)> {
        let pane = self.sessions.get(&window_id)?.remote_login_pane.as_ref()?;
        Some((
            pane.summary.viewport_width,
            pane.summary.viewport_height,
            pane.summary.dom_state.as_ref(),
        ))
    }

    /// Sends an origin-verified Bitwarden `Autofill` action to the active remote login pane.
    pub fn send_remote_login_vault_autofill(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> Vec<PlatformEffect> {
        let Some(remote_url) = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.remote_login_pane.as_ref())
            .map(|p| p.summary.url.clone())
        else {
            return Vec::new();
        };
        let payload = match prepare_autofill_for_webview(&self.vault, cipher_id, &remote_url, None)
        {
            Ok(p) => p,
            Err(err) => {
                self.set_window_notice(
                    window_id,
                    StatusTone::Danger,
                    format!("自動入力を拒否しました: {err}"),
                );
                return vec![PlatformEffect::SyncWindowUi { window_id }];
            }
        };
        let action = RemoteInputAction::Autofill {
            expected_origin: payload.expected_origin.to_string(),
            username: payload
                .username
                .as_ref()
                .map(|u| u.expose_secret().to_owned()),
            password: payload
                .password
                .as_ref()
                .map(|p| p.expose_secret().to_owned()),
            totp: payload.totp.as_ref().map(|t| t.code.clone()),
        };
        if self.remote_login_active_window == Some(window_id) {
            let _ = self.remote_login_viewer.send_input(action);
            self.set_window_notice(
                window_id,
                StatusTone::Success,
                "Bitwarden から遠隔画面へ自動入力しました。".into(),
            );
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn has_share_endpoint(&self) -> bool {
        self.persisted.url_share_endpoint.is_some()
    }

    pub fn set_share_endpoint(&mut self, value: &str) -> Result<Vec<PlatformEffect>, String> {
        let normalized = crate::url_share::normalize_endpoint_url(value)?;
        let previous = std::mem::replace(&mut self.persisted.url_share_endpoint, normalized);
        if let Err(error) = self.write_state() {
            self.persisted.url_share_endpoint = previous;
            return Err(error);
        }
        Ok(self.sync_all_windows_effects())
    }

    pub fn share_current_page(
        &mut self,
        window_id: WindowId,
        title: Option<&str>,
        selection: Option<&str>,
        excerpt: Option<&str>,
    ) -> Vec<PlatformEffect> {
        let Some(endpoint) = self.persisted.url_share_endpoint.clone() else {
            return Vec::new();
        };
        let Some((raw_url, fallback_title)) = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.live.as_ref())
            .and_then(|live| live.views.get(&live.active))
            .map(|view| (view.url.clone(), view.title.clone()))
        else {
            return Vec::new();
        };
        let effective_title = title.or(Some(fallback_title.as_str()));
        let Ok(payload) = crate::url_share::build_payload(
            &raw_url,
            &self.persisted.url_clean_rules,
            crate::url_share::ShareSource::Page,
            effective_title,
            selection,
            excerpt,
        ) else {
            return Vec::new();
        };
        self.url_share.start(window_id, endpoint, payload);
        Vec::new()
    }

    pub fn share_link(
        &mut self,
        window_id: WindowId,
        raw_url: &str,
        link_text: Option<&str>,
        selection: Option<&str>,
    ) -> Vec<PlatformEffect> {
        let Some(endpoint) = self.persisted.url_share_endpoint.clone() else {
            return Vec::new();
        };
        if !self.sessions.contains_key(&window_id) {
            return Vec::new();
        }
        let Ok(payload) = crate::url_share::build_payload(
            raw_url,
            &self.persisted.url_clean_rules,
            crate::url_share::ShareSource::Link,
            link_text,
            selection,
            None,
        ) else {
            return Vec::new();
        };
        self.url_share.start(window_id, endpoint, payload);
        Vec::new()
    }

    pub fn finish_url_shares(&mut self) -> Vec<PlatformEffect> {
        let completed = self.url_share.drain();
        if completed.is_empty() {
            return Vec::new();
        }
        let mut synced = Vec::new();
        for item in completed {
            if !self.sessions.contains_key(&item.window_id) {
                continue;
            }
            let (tone, message) = match item.result {
                Ok(()) => (
                    StatusTone::Success,
                    format!("URLを送信しました: {}", item.url),
                ),
                Err(error) => (StatusTone::Danger, error),
            };
            self.set_window_notice(item.window_id, tone, message);
            if !synced.contains(&item.window_id) {
                synced.push(item.window_id);
            }
        }
        synced
            .into_iter()
            .map(|window_id| PlatformEffect::SyncWindowUi { window_id })
            .collect()
    }
    pub fn submit_address_bar(
        &mut self,
        window_id: WindowId,
        raw_input: &str,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let target_url = match normalize_user_input_with_search(
            raw_input,
            &self.persisted.effective_search_template(),
        ) {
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

        let Some(active_id) = self.active_tab_id(window_id) else {
            return Vec::new();
        };
        let Some(ws) = self.persisted.registry.workspace_mut(ws_id) else {
            return Vec::new();
        };
        let Some(view) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
            .and_then(|l| l.views.get_mut(&active_id))
        else {
            return Vec::new();
        };
        if let Err(err) = view.update_page(ws.tabs_mut(), active_id, Some(&target_url), None, true)
        {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                format!("移動できない URL です: {err}"),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.clear_general_notice();
            session.settings_open = false;
            if session.overlay == ActiveOverlay::VaultCandidatePopover {
                session.overlay = ActiveOverlay::None;
            }
        }
        self.clear_window_remote_login_pane(window_id);
        self.persist();
        self.schedule_workspace_sync_push();
        let mut effects = vec![PlatformEffect::WebViewNavigate {
            window_id,
            tab_id: active_id,
            url: target_url,
        }];
        effects.extend(self.sync_workspace(ws_id));
        effects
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
        let live = self.sessions.get(&window_id)?.live.as_ref()?;
        let tab = live.views.get(&live.active)?;
        Some((
            live.active,
            tab.history.can_go_back,
            tab.history.can_go_forward,
            tab.is_loading,
        ))
    }

    pub fn on_webview_navigation_failed(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        domain: &str,
        code: i64,
        failed_url: Option<&str>,
        description: &str,
    ) -> Vec<PlatformEffect> {
        if self.active_tab_id(window_id) != Some(tab_id) {
            return Vec::new();
        }
        let Some(message) = crate::url_input::format_navigation_error_message(
            domain,
            code,
            failed_url,
            description,
        ) else {
            return Vec::new();
        };
        self.sessions.entry(window_id).or_default().status_notice =
            Some(SessionNotice::NavigationError(tab_id, message));
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn on_webview_navigation_committed(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
    ) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id)
            && matches!(session.status_notice, Some(SessionNotice::NavigationError(id, _)) if id == tab_id)
        {
            session.status_notice = None;
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        Vec::new()
    }

    fn favicon_keys(&self) -> std::collections::BTreeSet<String> {
        let shared = self
            .persisted
            .registry
            .workspaces()
            .iter()
            .flat_map(|w| w.tabs().tabs())
            .filter_map(|t| t.favicon_key.clone());
        let live = self
            .sessions
            .values()
            .filter_map(|s| s.live.as_ref())
            .flat_map(|l| l.views.values())
            .filter_map(|v| v.favicon_key.clone());
        shared.chain(live).collect()
    }

    pub fn on_tab_favicon_png(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        page_url: &str,
        png_bytes: &[u8],
    ) -> Vec<PlatformEffect> {
        self.update_tab_favicon(window_id, tab_id, page_url, Some(png_bytes))
    }

    pub fn on_tab_favicon_cleared(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        page_url: &str,
    ) -> Vec<PlatformEffect> {
        self.update_tab_favicon(window_id, tab_id, page_url, None)
    }

    fn update_tab_favicon(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        page_url: &str,
        png_bytes: Option<&[u8]>,
    ) -> Vec<PlatformEffect> {
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let png = png_bytes.map(|bytes| (bytes, self.favicon_keys()));
        let Some(view) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
            .and_then(|l| l.views.get_mut(&tab_id))
        else {
            return Vec::new();
        };
        if !crate::tabs::same_http_origin(&view.url, page_url) {
            return Vec::new();
        }
        let key = match png {
            Some((bytes, refs)) => {
                let Ok(key) = crate::favicon::save_favicon_png_with_references(
                    &self.state_path,
                    bytes,
                    &refs,
                ) else {
                    return Vec::new();
                };
                Some(key)
            }
            None => None,
        };
        let live_changed = view.favicon_key != key;
        view.favicon_key.clone_from(&key);
        if let Some(ws) = self.persisted.registry.workspace_mut(ws_id)
            && ws.tabs().tab(tab_id).is_some_and(|t| t.url == view.url)
            && ws.tabs_mut().update_favicon(tab_id, key)
        {
            self.persist();
        } else if !live_changed && png_bytes.is_none() {
            return Vec::new();
        }
        self.sync_workspace(ws_id)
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
        let Some(view) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
            .and_then(|l| l.views.get_mut(&tab_id))
        else {
            return Vec::new();
        };
        view.is_loading = update.is_loading;
        view.history = crate::tabs::TabHistoryState {
            can_go_back: update.can_go_back,
            can_go_forward: update.can_go_forward,
        };
        let url = update.url.filter(|u| !u.is_empty());
        if (url.is_some() || update.title.is_some())
            && let Some(ws) = self.persisted.registry.workspace_mut(ws_id)
            && view
                .update_page(ws.tabs_mut(), tab_id, url, update.title, update.is_loading)
                .is_ok()
        {
            self.persist();
            self.schedule_workspace_sync_push();
            return self.sync_workspace(ws_id);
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
        let Some(view) = self
            .sessions
            .get_mut(&window_id)
            .and_then(|s| s.live.as_mut())
            .and_then(|l| l.views.get_mut(&tab_id))
        else {
            return;
        };
        let normalized = ScrollPosition::new(scroll.x, scroll.y);
        view.scroll = Some(normalized);
        if let Some(ws) = self.persisted.registry.workspace_mut(ws_id) {
            let changed = ws
                .tabs()
                .tab(tab_id)
                .is_some_and(|t| t.url == view.url && t.scroll != normalized);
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
        if overlay == ActiveOverlay::VaultManageSheet
            && session.overlay != ActiveOverlay::VaultManageSheet
        {
            session.vault_manage.mode = if self.vault.is_unlocked() {
                VaultManageMode::List
            } else {
                VaultManageMode::Generator
            };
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
        let should_close_remote_pane = self.sessions.get(&window_id).is_some_and(|s| {
            s.overlay == ActiveOverlay::None && !s.settings_open && s.remote_login_pane.is_some()
        });
        if should_close_remote_pane {
            return self.close_remote_login_pane(window_id);
        }
        if let Some(session) = self.sessions.get_mut(&window_id) {
            if session.overlay == ActiveOverlay::None && session.settings_open {
                return self.close_settings_pane(window_id);
            }
            if session.pending_delete_workspace_id.is_some() {
                session.pending_delete_workspace_id = None;
            } else {
                let was_unlock_sheet = session.overlay == ActiveOverlay::VaultUnlockSheet;
                let was_manage_sheet = session.overlay == ActiveOverlay::VaultManageSheet;
                session.overlay = ActiveOverlay::None;
                session.overlay_error = None;
                if was_manage_sheet {
                    session.clear_vault_manage_drafts(false);
                }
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
        if self
            .persisted
            .registry
            .workspace_for_window(caller_window_id)
            .is_none()
        {
            return Vec::new();
        }
        let new_ws_id = match self
            .persisted
            .registry
            .create_workspace(name, preferred_folder)
        {
            Ok(id) => id,
            Err(err) => {
                let session = self.sessions.entry(caller_window_id).or_default();
                session.overlay_error = Some(format!("Workspace 名を入力してください ({err})"));
                return vec![PlatformEffect::SyncWindowUi {
                    window_id: caller_window_id,
                }];
            }
        };

        let effects = self.select_workspace_from_sheet(caller_window_id, new_ws_id);
        self.schedule_workspace_sync_push();
        effects
    }

    pub fn select_workspace_from_sheet(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        let Some(old) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        if old == workspace_id {
            if let Some(s) = self.sessions.get_mut(&window_id) {
                s.overlay = ActiveOverlay::None;
                s.overlay_error = None;
                s.pending_delete_workspace_id = None;
            }
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        if self
            .persisted
            .registry
            .bind_window(window_id, workspace_id)
            .is_err()
        {
            return Vec::new();
        }
        let mut effects = self.restore_workspace(window_id, workspace_id);
        self.persist();
        effects.extend(self.sync_all_windows_effects());
        effects
    }

    fn restore_workspace(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
    ) -> Vec<PlatformEffect> {
        let Some(ws) = self.persisted.registry.workspace(workspace_id) else {
            return Vec::new();
        };
        let active = ws.tabs().active_tab();
        let session = self.sessions.entry(window_id).or_default();
        let rect = session.window_rect;
        let placement = session.placement.clone();
        *session = WindowSession::default();
        session.window_rect = rect;
        session.placement = placement.clone();
        session.live = Some(WindowLiveState::new(active));
        if self
            .active_vault_unlock_job
            .as_ref()
            .is_some_and(|job| job.window_id == window_id)
        {
            self.active_vault_unlock_job = None;
        }
        let tab_id = active.id;
        let plan = active.restore_plan();
        let _ = self
            .persisted
            .registry
            .set_window_placement(workspace_id, rect, placement);
        vec![
            PlatformEffect::SwitchWindowWorkspace {
                window_id,
                workspace_id,
            },
            PlatformEffect::SpawnOrRestoreWebView {
                window_id,
                workspace_id,
                plan,
            },
            PlatformEffect::ShowActiveWebView { window_id, tab_id },
        ]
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

        let mut effects = Vec::new();
        if self.last_workspace == Some(workspace_id) {
            self.last_workspace = Some(outcome.fallback_workspace_id);
        }
        for w in outcome.affected_window_ids {
            effects.extend(self.restore_workspace(w, outcome.fallback_workspace_id));
        }
        crate::favicon::prune_unreferenced_favicons(&self.state_path, &self.favicon_keys());
        effects.push(PlatformEffect::RemoveWebsiteDataStore { workspace_id });
        self.persisted
            .record_deleted_workspace_for_sync(workspace_id);
        self.persist();
        self.schedule_workspace_sync_push();
        effects.extend(self.sync_all_windows_effects());
        effects
    }

    pub fn trigger_vault_primary_action(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if !self.vault.is_unlocked() {
            return self.open_overlay(window_id, ActiveOverlay::VaultUnlockSheet);
        }

        let candidates = self.matching_cipher_ids_for_window(window_id);
        let remote_pane_open = self
            .sessions
            .get(&window_id)
            .is_some_and(|s| s.remote_login_pane.is_some());
        match candidates.as_slice() {
            [] => self.open_overlay(window_id, ActiveOverlay::VaultManageSheet),
            [only_cipher_id] => {
                if remote_pane_open {
                    return self.send_remote_login_vault_autofill(window_id, only_cipher_id);
                }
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
        if mode != VaultConnectionMode::from_persisted(&self.persisted) {
            self.lock_vault(None);
        }
        let session = self.sessions.entry(window_id).or_default();
        session.clear_pending_two_factor();
        session.vault_connection_mode = Some(mode);
        session.overlay_error = None;
        session.vault_needs_two_factor = false;
        self.sync_all_windows_effects()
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

        self.restore_job = None;
        if client.server_url() != self.persisted.effective_server_url()
            || self
                .persisted
                .bitwarden_email
                .as_ref()
                .is_some_and(|v| v.trim().to_lowercase() != email_lower)
        {
            self.lock_vault(None);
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
        mut unlocked_vault: VaultwardenVault,
        clean_server_url: String,
        count: usize,
    ) {
        let resume = unlocked_vault.take_resume_material();
        self.install_unlocked(unlocked_vault, resume);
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
            session.status_notice = Some(SessionNotice::General(StatusNotice {
                tone: StatusTone::Success,
                message: format!("Bitwarden を解錠しました ({count} 件のログイン項目)"),
            }));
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
        self.active_vault_crud_job = None;
        self.restore_job = None;
        self.resume_material = None;
        self.vault.lock();
        self.clear_saved_session();
        for session in self.sessions.values_mut() {
            session.clear_pending_two_factor();
            session.clear_vault_manage_drafts(true);
            session.vault_needs_two_factor = false;
            session.vault_manage.mode = VaultManageMode::List;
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
        let remote_pane_open = if let Some(session) = self.sessions.get_mut(&window_id) {
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
            session.remote_login_pane.is_some()
        } else {
            false
        };
        if remote_pane_open {
            return self.send_remote_login_vault_autofill(window_id, cipher_id);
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

    pub fn verify_autofill_against_live_url_quiet(
        &self,
        cipher_id: &str,
        live_webview_url: &str,
        unix_timestamp_secs: Option<u64>,
    ) -> Result<AutofillPayload, AutofillError> {
        prepare_autofill_for_webview(
            &self.vault,
            cipher_id,
            live_webview_url,
            unix_timestamp_secs,
        )
    }

    pub fn verify_autofill_against_live_url(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
        live_webview_url: &str,
        unix_timestamp_secs: Option<u64>,
    ) -> Result<AutofillPayload, AutofillError> {
        match self.verify_autofill_against_live_url_quiet(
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
        let (tone, badge) = format_autofill_report_notice(report);
        self.set_window_notice(window_id, tone, badge);
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn build_popup_vault_view_model(
        &self,
        window_id: WindowId,
        committed_url: Option<&str>,
    ) -> PopupVaultViewModel {
        let is_unlocked = self.vault.is_unlocked();
        let preferred_folder = self
            .persisted
            .registry
            .workspace_for_window(window_id)
            .and_then(|ws_id| self.persisted.registry.workspace(ws_id))
            .and_then(|ws| ws.preferred_vault_folder());
        let candidates = match committed_url {
            Some(url) if is_unlocked && WebOrigin::from_url_str(url).is_some() => self
                .vault
                .candidates_for_url(url, preferred_folder)
                .map_or_else(
                    |_| Vec::new(),
                    |matched| Self::build_candidate_view_models(&matched),
                ),
            _ => Vec::new(),
        };
        let control = resolve_vault_toolbar_control(is_unlocked, candidates.len());
        let tier = match control.tier {
            ButtonTier::Primary => "primary",
            ButtonTier::Secondary => "secondary",
            ButtonTier::Quiet => "quiet",
            ButtonTier::Destructive => "destructive",
        };
        PopupVaultViewModel {
            is_unlocked,
            tier,
            badge: control.badge,
            tooltip: control.tooltip,
            candidates,
        }
    }

    pub const fn is_vault_crud_in_progress(&self) -> bool {
        self.active_vault_crud_job.is_some()
    }

    pub fn first_matching_cipher_id(&self, window_id: WindowId) -> Option<String> {
        self.matching_cipher_ids_for_window(window_id)
            .into_iter()
            .next()
    }

    fn active_tab_url_and_title(&self, window_id: WindowId) -> Option<(String, String)> {
        let live = self.sessions.get(&window_id)?.live.as_ref()?;
        let view = live.views.get(&live.active)?;
        Some((view.url.clone(), view.title.clone()))
    }

    fn preferred_folder_id_for_window(&self, window_id: WindowId) -> Option<String> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        let pref_name = self
            .persisted
            .registry
            .workspace(ws_id)?
            .preferred_vault_folder()?;
        self.vault
            .folders()
            .iter()
            .find(|f| f.name == pref_name)
            .map(|f| f.id.clone())
    }

    pub fn open_vault_list_sheet(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        if !self.vault.is_unlocked() {
            return self.open_overlay(window_id, ActiveOverlay::VaultUnlockSheet);
        }
        let session = self.sessions.entry(window_id).or_default();
        session.vault_manage.mode = VaultManageMode::List;
        session.vault_manage.editor_draft = None;
        session.overlay = ActiveOverlay::VaultManageSheet;
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn open_vault_generator_sheet(
        &mut self,
        window_id: WindowId,
        use_context_target: bool,
    ) -> Vec<PlatformEffect> {
        let session = self.sessions.entry(window_id).or_default();
        if session.vault_manage.generated_password.is_none() {
            if let Ok(secret) = generate_password(&session.vault_manage.generator_options) {
                session.vault_manage.generated_password = Some(secret);
            } else {
                session.vault_manage.generator_options = PasswordGeneratorOptions::default();
                session.vault_manage.generated_password =
                    generate_password(&session.vault_manage.generator_options).ok();
            }
        }
        session.vault_manage.mode = VaultManageMode::Generator;
        session.vault_manage.generator_use_context_target = use_context_target;
        session.overlay = ActiveOverlay::VaultManageSheet;
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn update_password_generator_options(
        &mut self,
        window_id: WindowId,
        options: PasswordGeneratorOptions,
    ) -> Vec<PlatformEffect> {
        let session = self.sessions.entry(window_id).or_default();
        session.vault_manage.generator_options = options;
        match generate_password(&options) {
            Ok(secret) => {
                session.vault_manage.generated_password = Some(secret);
                session.overlay_error = None;
            }
            Err(err) => {
                session.overlay_error = Some(err.user_facing_message());
            }
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn regenerate_password(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let options = self
            .sessions
            .entry(window_id)
            .or_default()
            .vault_manage
            .generator_options;
        self.update_password_generator_options(window_id, options)
    }

    pub fn copy_generated_password(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let Some(secret) = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.vault_manage.generated_password.clone())
        else {
            return Vec::new();
        };
        vec![PlatformEffect::CopySecretToClipboard {
            window_id,
            secret,
            notice: "生成パスワードをコピーしました".into(),
        }]
    }

    pub fn fill_generated_password_into_page(
        &mut self,
        window_id: WindowId,
        copy_to_clipboard: bool,
    ) -> Vec<PlatformEffect> {
        let Some((tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
            return Vec::new();
        };
        let has_http = self
            .active_tab_url_and_title(window_id)
            .is_some_and(|(u, _)| sanitize_external_http_url(&u).is_ok());
        if !has_http {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                "HTTP / HTTPS のページでのみパスワード欄へ入力できます".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        let (password, use_context_target) = {
            let Some(session) = self.sessions.get_mut(&window_id) else {
                return Vec::new();
            };
            let Some(pw) = session.vault_manage.generated_password.clone() else {
                return Vec::new();
            };
            let use_ctx = session.vault_manage.generator_use_context_target;
            session.overlay = ActiveOverlay::None;
            session.overlay_error = None;
            session.vault_manage.generator_use_context_target = false;
            (pw, use_ctx)
        };
        vec![
            PlatformEffect::SyncWindowUi { window_id },
            PlatformEffect::FillGeneratedPassword {
                window_id,
                tab_id,
                password,
                use_context_target,
                copy_to_clipboard,
            },
        ]
    }

    pub fn generate_and_fill_context_password(
        &mut self,
        window_id: WindowId,
    ) -> Vec<PlatformEffect> {
        let Some((tab_id, _, _, _)) = self.active_tab_full_flags(window_id) else {
            return Vec::new();
        };
        let has_http = self
            .active_tab_url_and_title(window_id)
            .is_some_and(|(u, _)| sanitize_external_http_url(&u).is_ok());
        if !has_http {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                "HTTP / HTTPS のページでのみパスワード欄へ入力できます".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        }
        let session = self.sessions.entry(window_id).or_default();
        let password =
            generate_password(&session.vault_manage.generator_options).unwrap_or_else(|_| {
                let defaults = PasswordGeneratorOptions::default();
                session.vault_manage.generator_options = defaults;
                generate_password(&defaults)
                    .expect("default password generator options are always valid")
            });
        session.vault_manage.generated_password = Some(password.clone());
        vec![PlatformEffect::FillGeneratedPassword {
            window_id,
            tab_id,
            password,
            use_context_target: true,
            copy_to_clipboard: true,
        }]
    }

    pub fn record_generated_password_fill_report(
        &mut self,
        window_id: WindowId,
        report: &GeneratedPasswordFillReport,
        copied_to_clipboard: bool,
    ) -> Vec<PlatformEffect> {
        let (ok, msg) = format_generated_password_fill_notice(report, copied_to_clipboard);
        let tone = if ok {
            StatusTone::Success
        } else {
            StatusTone::Danger
        };
        self.set_window_notice(window_id, tone, msg);
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn set_vault_search_query(
        &mut self,
        window_id: WindowId,
        query: &str,
    ) -> Vec<PlatformEffect> {
        if let Some(session) = self.sessions.get_mut(&window_id) {
            query.clone_into(&mut session.vault_manage.search_query);
        }
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn open_vault_create_editor(
        &mut self,
        window_id: WindowId,
        page_context: Option<&PageLoginContext>,
        initial_password: Option<SecretString>,
    ) -> Vec<PlatformEffect> {
        if !self.vault.is_unlocked() {
            return self.open_overlay(window_id, ActiveOverlay::VaultUnlockSheet);
        }
        let tab_info = self.active_tab_url_and_title(window_id);
        let fallback_url = tab_info
            .as_ref()
            .and_then(|(u, _)| sanitize_external_http_url(u).ok());
        let fallback_title = tab_info.as_ref().map_or("", |(_, t)| t.as_str()).to_owned();
        let page_url = page_context.and_then(|c| c.url.clone()).or(fallback_url);
        let page_title = page_context
            .map(|c| c.title.as_str())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(&fallback_title);
        let default_name = default_item_name_from_page(page_url.as_deref(), page_title);
        let default_username = page_context
            .and_then(|c| c.username.clone())
            .unwrap_or_default();
        let default_folder_id = self.preferred_folder_id_for_window(window_id);

        let session = self.sessions.entry(window_id).or_default();
        let initial_pw = initial_password
            .or_else(|| session.vault_manage.generated_password.clone())
            .unwrap_or_else(|| SecretString::new(String::new()));
        let show_pw = !initial_pw.expose_secret().is_empty();
        session.vault_manage.editor_revision =
            session.vault_manage.editor_revision.saturating_add(1);
        session.vault_manage.editor_draft = Some(VaultEditorDraft {
            cipher_id: None,
            name: default_name,
            username: default_username,
            password: initial_pw,
            totp: SecretString::new(String::new()),
            uris_text: page_url.unwrap_or_default(),
            folder_id: default_folder_id,
            organization_id: None,
            show_password: show_pw,
        });
        session.vault_manage.mode = VaultManageMode::Editor;
        session.overlay = ActiveOverlay::VaultManageSheet;
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn open_vault_create_from_generator(
        &mut self,
        window_id: WindowId,
        page_context: Option<&PageLoginContext>,
    ) -> Vec<PlatformEffect> {
        let generated = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.vault_manage.generated_password.clone());
        self.open_vault_create_editor(window_id, page_context, generated)
    }

    pub fn open_vault_edit_editor(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> Vec<PlatformEffect> {
        if !self.vault.is_unlocked() {
            return self.open_overlay(window_id, ActiveOverlay::VaultUnlockSheet);
        }
        let Some(item) = self.vault.item_by_id(cipher_id).cloned() else {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                "対象のログイン項目が見つかりません".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        };
        let uris_text = item
            .uris
            .iter()
            .map(|u| u.raw_url.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let session = self.sessions.entry(window_id).or_default();
        session.vault_manage.editor_revision =
            session.vault_manage.editor_revision.saturating_add(1);
        session.vault_manage.editor_draft = Some(VaultEditorDraft {
            cipher_id: Some(item.cipher_id.clone()),
            name: item.name.clone(),
            username: item
                .username
                .as_ref()
                .map_or_default(|u| u.expose_secret().to_owned()),
            password: item
                .password
                .clone()
                .unwrap_or_else(|| SecretString::new(String::new())),
            totp: item
                .totp_seed
                .clone()
                .unwrap_or_else(|| SecretString::new(String::new())),
            uris_text,
            folder_id: item.folder_id.clone(),
            organization_id: item.organization_id.clone(),
            show_password: false,
        });
        session.vault_manage.mode = VaultManageMode::Editor;
        session.overlay = ActiveOverlay::VaultManageSheet;
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn generate_password_for_editor(
        &mut self,
        window_id: WindowId,
        form: &VaultEditorFormValues,
    ) -> Vec<PlatformEffect> {
        let session = self.sessions.entry(window_id).or_default();
        let generated =
            generate_password(&session.vault_manage.generator_options).unwrap_or_else(|_| {
                let defaults = PasswordGeneratorOptions::default();
                session.vault_manage.generator_options = defaults;
                generate_password(&defaults)
                    .expect("default password generator options are always valid")
            });
        session.vault_manage.generated_password = Some(generated.clone());
        let org_id = session
            .vault_manage
            .editor_draft
            .as_ref()
            .and_then(|d| d.organization_id.clone());
        session.vault_manage.editor_revision =
            session.vault_manage.editor_revision.saturating_add(1);
        session.vault_manage.editor_draft = Some(VaultEditorDraft {
            cipher_id: form.cipher_id.clone(),
            name: form.name.clone(),
            username: form.username.clone(),
            password: generated,
            totp: SecretString::new(form.totp.clone()),
            uris_text: form.uris_text.clone(),
            folder_id: form.folder_id.clone(),
            organization_id: org_id,
            show_password: true,
        });
        session.overlay_error = None;
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn toggle_editor_password_visibility(
        &mut self,
        window_id: WindowId,
        form: &VaultEditorFormValues,
    ) -> Vec<PlatformEffect> {
        let session = self.sessions.entry(window_id).or_default();
        let (prev_show, org_id) = session
            .vault_manage
            .editor_draft
            .as_ref()
            .map_or((false, None), |d| {
                (d.show_password, d.organization_id.clone())
            });
        session.vault_manage.editor_revision =
            session.vault_manage.editor_revision.saturating_add(1);
        session.vault_manage.editor_draft = Some(VaultEditorDraft {
            cipher_id: form.cipher_id.clone(),
            name: form.name.clone(),
            username: form.username.clone(),
            password: SecretString::new(form.password.clone()),
            totp: SecretString::new(form.totp.clone()),
            uris_text: form.uris_text.clone(),
            folder_id: form.folder_id.clone(),
            organization_id: org_id,
            show_password: !prev_show,
        });
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn copy_vault_item_field(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
        field: VaultCopyField,
    ) -> Vec<PlatformEffect> {
        let Some(item) = self.vault.item_by_id(cipher_id) else {
            self.set_window_notice(
                window_id,
                StatusTone::Danger,
                "対象のログイン項目が見つかりません".into(),
            );
            return vec![PlatformEffect::SyncWindowUi { window_id }];
        };
        match field {
            VaultCopyField::Username => {
                let Some(secret) = item
                    .username
                    .as_ref()
                    .filter(|u| !u.expose_secret().is_empty())
                    .cloned()
                else {
                    self.set_window_notice(
                        window_id,
                        StatusTone::Warning,
                        "この項目にはユーザー名が登録されていません".into(),
                    );
                    return vec![PlatformEffect::SyncWindowUi { window_id }];
                };
                vec![PlatformEffect::CopySecretToClipboard {
                    window_id,
                    secret,
                    notice: "ユーザー名をコピーしました".into(),
                }]
            }
            VaultCopyField::Password => {
                let Some(secret) = item
                    .password
                    .as_ref()
                    .filter(|p| !p.expose_secret().is_empty())
                    .cloned()
                else {
                    self.set_window_notice(
                        window_id,
                        StatusTone::Warning,
                        "この項目にはパスワードが登録されていません".into(),
                    );
                    return vec![PlatformEffect::SyncWindowUi { window_id }];
                };
                vec![PlatformEffect::CopySecretToClipboard {
                    window_id,
                    secret,
                    notice: "パスワードをコピーしました".into(),
                }]
            }
            VaultCopyField::Totp => match item.generate_totp_now() {
                Ok(Some(code)) => vec![PlatformEffect::CopySecretToClipboard {
                    window_id,
                    secret: SecretString::new(code.code.clone()),
                    notice: format!("TOTP をコピーしました (残り {}s)", code.remaining_seconds),
                }],
                Ok(None) => {
                    self.set_window_notice(
                        window_id,
                        StatusTone::Warning,
                        "この項目には TOTP が登録されていません".into(),
                    );
                    vec![PlatformEffect::SyncWindowUi { window_id }]
                }
                Err(err) => {
                    self.set_window_notice(
                        window_id,
                        StatusTone::Danger,
                        format!("TOTP の生成に失敗しました ({err})"),
                    );
                    vec![PlatformEffect::SyncWindowUi { window_id }]
                }
            },
        }
    }

    fn parse_editor_uris(raw_text: &str) -> Result<Vec<String>, String> {
        let mut uris = Vec::new();
        for token in raw_text.split(['\n', '\r', ',']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let sanitized = sanitize_vault_login_uri(trimmed)
                .map_err(|_| format!("URI「{trimmed}」は有効な HTTP(S) URL ではありません"))?;
            uris.push(sanitized);
        }
        Ok(uris)
    }

    pub fn begin_vault_save_cipher(
        &mut self,
        window_id: WindowId,
        form: &VaultEditorFormValues,
    ) -> BeginVaultCrudOutcome {
        if self.active_vault_crud_job.is_some() {
            return Err(Vec::new());
        }
        let existing_show_pw = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.vault_manage.editor_draft.as_ref())
            .is_some_and(|d| d.show_password);
        let existing_org = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.vault_manage.editor_draft.as_ref())
            .and_then(|d| d.organization_id.clone());

        let name = form.name.trim().to_owned();
        if name.is_empty() {
            let session = self.sessions.entry(window_id).or_default();
            session.overlay_error = Some("項目名を入力してください".into());
            return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
        }
        let uris = match Self::parse_editor_uris(&form.uris_text) {
            Ok(list) => list,
            Err(msg) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(msg);
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };

        let ctx = match self.vault.session_context(self.resume_material.as_ref()) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };
        let client = match VaultwardenClient::new_with_device_id(
            &ctx.server_url,
            self.persisted.vault_device_id,
        ) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };

        let folder_id = form
            .folder_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let input = LoginCipherInput {
            name: name.clone(),
            folder_id: folder_id.clone(),
            username: (!form.username.trim().is_empty())
                .then(|| SecretString::new(form.username.trim())),
            password: (!form.password.is_empty()).then(|| SecretString::new(form.password.clone())),
            totp: (!form.totp.trim().is_empty()).then(|| SecretString::new(form.totp.trim())),
            uris,
        };

        let work = match form
            .cipher_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cid) => VaultCrudWork::Update {
                cipher_id: cid.to_owned(),
                input,
                fallback_raw: self.vault.raw_cipher_clone(cid),
            },
            None => VaultCrudWork::Create(input),
        };

        self.vault_crud_seq = self.vault_crud_seq.saturating_add(1);
        let job_id = self.vault_crud_seq;
        self.active_vault_crud_job = Some(ActiveVaultCrudJob { job_id, window_id });

        let session = self.sessions.entry(window_id).or_default();
        session.vault_manage.editor_draft = Some(VaultEditorDraft {
            cipher_id: form.cipher_id.clone(),
            name,
            username: form.username.clone(),
            password: SecretString::new(form.password.clone()),
            totp: SecretString::new(form.totp.clone()),
            uris_text: form.uris_text.clone(),
            folder_id,
            organization_id: existing_org,
            show_password: existing_show_pw,
        });
        session.overlay_error = None;
        Ok((job_id, client, ctx, work, self.sync_all_windows_effects()))
    }

    pub fn begin_vault_delete_cipher(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> BeginVaultCrudOutcome {
        if self.active_vault_crud_job.is_some() {
            return Err(Vec::new());
        }
        let cid = cipher_id.trim();
        if cid.is_empty() {
            return Err(Vec::new());
        }
        let ctx = match self.vault.session_context(self.resume_material.as_ref()) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };
        let client = match VaultwardenClient::new_with_device_id(
            &ctx.server_url,
            self.persisted.vault_device_id,
        ) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };
        self.vault_crud_seq = self.vault_crud_seq.saturating_add(1);
        let job_id = self.vault_crud_seq;
        self.active_vault_crud_job = Some(ActiveVaultCrudJob { job_id, window_id });
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.overlay_error = None;
        }
        Ok((
            job_id,
            client,
            ctx,
            VaultCrudWork::Delete(cid.to_owned()),
            self.sync_all_windows_effects(),
        ))
    }

    pub fn begin_vault_resync(&mut self, window_id: WindowId) -> BeginVaultCrudOutcome {
        if self.active_vault_crud_job.is_some() {
            return Err(Vec::new());
        }
        let ctx = match self.vault.session_context(self.resume_material.as_ref()) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };
        let client = match VaultwardenClient::new_with_device_id(
            &ctx.server_url,
            self.persisted.vault_device_id,
        ) {
            Ok(c) => c,
            Err(err) => {
                let session = self.sessions.entry(window_id).or_default();
                session.overlay_error = Some(err.user_facing_message());
                return Err(vec![PlatformEffect::SyncWindowUi { window_id }]);
            }
        };
        self.vault_crud_seq = self.vault_crud_seq.saturating_add(1);
        let job_id = self.vault_crud_seq;
        self.active_vault_crud_job = Some(ActiveVaultCrudJob { job_id, window_id });
        if let Some(session) = self.sessions.get_mut(&window_id) {
            session.overlay_error = None;
        }
        Ok((
            job_id,
            client,
            ctx,
            VaultCrudWork::Resync,
            self.sync_all_windows_effects(),
        ))
    }

    pub fn execute_vault_crud_work(
        client: &VaultwardenClient,
        ctx: &VaultSessionContext,
        work: VaultCrudWork,
    ) -> VaultCrudWorkOutcome {
        match work {
            VaultCrudWork::Create(input) => {
                VaultCrudWorkOutcome::Upserted(client.create_login_cipher(ctx, &input))
            }
            VaultCrudWork::Update {
                cipher_id,
                input,
                fallback_raw,
            } => VaultCrudWorkOutcome::Upserted(client.update_login_cipher(
                ctx,
                &cipher_id,
                &input,
                fallback_raw.as_ref(),
            )),
            VaultCrudWork::Delete(cipher_id) => {
                VaultCrudWorkOutcome::Deleted(client.delete_cipher_to_trash(ctx, &cipher_id))
            }
            VaultCrudWork::Resync => VaultCrudWorkOutcome::Resynced(client.resync_vault(ctx)),
        }
    }

    fn apply_crud_session_updates(
        &mut self,
        updated_access_token: Option<SecretString>,
        updated_resume: Option<VaultSessionResumeMaterial>,
    ) {
        self.vault.apply_token_update(updated_access_token);
        if let Some(resume) = updated_resume {
            self.resume_material = Some(resume);
            self.sync_saved_session();
        }
    }

    pub fn complete_vault_crud_job(
        &mut self,
        job_id: u64,
        outcome: VaultCrudWorkOutcome,
    ) -> Vec<PlatformEffect> {
        if self
            .active_vault_crud_job
            .as_ref()
            .is_none_or(|job| job.job_id != job_id)
        {
            return Vec::new();
        }
        let Some(job) = self.active_vault_crud_job.take() else {
            return Vec::new();
        };
        let window_id = job.window_id;

        match outcome {
            VaultCrudWorkOutcome::Upserted(out) => {
                self.apply_crud_session_updates(out.updated_access_token, out.updated_resume);
                match out.result {
                    Ok(mutation) => {
                        let item_name = mutation.item.name.clone();
                        self.vault.apply_upserted_cipher(mutation, None);
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.vault_manage.editor_draft = None;
                            session.vault_manage.mode = VaultManageMode::List;
                            session.overlay_error = None;
                        }
                        self.set_window_notice(
                            window_id,
                            StatusTone::Success,
                            format!("「{item_name}」を保存しました"),
                        );
                        self.sync_all_windows_effects()
                    }
                    Err(VaultError::SessionExpired) => self.handle_crud_session_expired(window_id),
                    Err(err) => {
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.overlay_error = Some(err.user_facing_message());
                        }
                        self.sync_all_windows_effects()
                    }
                }
            }
            VaultCrudWorkOutcome::Deleted(out) => {
                self.apply_crud_session_updates(out.updated_access_token, out.updated_resume);
                match out.result {
                    Ok(deleted_id) => {
                        self.vault.apply_deleted_cipher(&deleted_id, None);
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.vault_manage.editor_draft = None;
                            session.vault_manage.mode = VaultManageMode::List;
                            session.overlay_error = None;
                        }
                        self.set_window_notice(
                            window_id,
                            StatusTone::Success,
                            "ログイン項目をごみ箱へ移動しました".into(),
                        );
                        self.sync_all_windows_effects()
                    }
                    Err(VaultError::SessionExpired) => self.handle_crud_session_expired(window_id),
                    Err(err) => {
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.overlay_error = Some(err.user_facing_message());
                        }
                        self.sync_all_windows_effects()
                    }
                }
            }
            VaultCrudWorkOutcome::Resynced(out) => {
                self.apply_crud_session_updates(out.updated_access_token, out.updated_resume);
                match out.result {
                    Ok(snapshot) => {
                        let count = self
                            .vault
                            .apply_resync_snapshot(snapshot, None)
                            .unwrap_or(0);
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.overlay_error = None;
                        }
                        self.set_window_notice(
                            window_id,
                            StatusTone::Success,
                            format!("Bitwarden 保管庫を再同期しました ({count} 件)"),
                        );
                        self.sync_all_windows_effects()
                    }
                    Err(VaultError::SessionExpired) => self.handle_crud_session_expired(window_id),
                    Err(err) => {
                        if let Some(session) = self.sessions.get_mut(&window_id) {
                            session.overlay_error = Some(err.user_facing_message());
                        }
                        self.sync_all_windows_effects()
                    }
                }
            }
        }
    }

    fn handle_crud_session_expired(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let mut effects = self.lock_vault(None);
        self.set_window_notice(
            window_id,
            StatusTone::Danger,
            VaultError::SessionExpired.user_facing_message(),
        );
        effects.push(PlatformEffect::SyncWindowUi { window_id });
        effects
    }

    pub fn submit_vault_save_cipher(
        &mut self,
        window_id: WindowId,
        form: &VaultEditorFormValues,
    ) -> Vec<PlatformEffect> {
        let (job_id, client, ctx, work, _) = match self.begin_vault_save_cipher(window_id, form) {
            Ok(started) => started,
            Err(fx) => return fx,
        };
        let outcome = Self::execute_vault_crud_work(&client, &ctx, work);
        self.complete_vault_crud_job(job_id, outcome)
    }

    pub fn submit_vault_delete_cipher(
        &mut self,
        window_id: WindowId,
        cipher_id: &str,
    ) -> Vec<PlatformEffect> {
        let (job_id, client, ctx, work, _) =
            match self.begin_vault_delete_cipher(window_id, cipher_id) {
                Ok(started) => started,
                Err(fx) => return fx,
            };
        let outcome = Self::execute_vault_crud_work(&client, &ctx, work);
        self.complete_vault_crud_job(job_id, outcome)
    }

    pub fn submit_vault_resync(&mut self, window_id: WindowId) -> Vec<PlatformEffect> {
        let (job_id, client, ctx, work, _) = match self.begin_vault_resync(window_id) {
            Ok(started) => started,
            Err(fx) => return fx,
        };
        let outcome = Self::execute_vault_crud_work(&client, &ctx, work);
        self.complete_vault_crud_job(job_id, outcome)
    }

    fn download_notice(
        &mut self,
        source: WindowId,
        tone: StatusTone,
        message: String,
    ) -> Vec<PlatformEffect> {
        let windows = self.open_window_ids();
        let Some(window_id) = Some(source)
            .filter(|w| windows.contains(w))
            .or_else(|| self.focused_window.filter(|w| windows.contains(w)))
            .or_else(|| windows.first().copied())
        else {
            return Vec::new();
        };
        self.set_session_notice(
            window_id,
            SessionNotice::Download(StatusNotice { tone, message }),
        );
        vec![PlatformEffect::SyncWindowUi { window_id }]
    }

    pub fn notify_download_started(&mut self, source: WindowId, name: &str) -> Vec<PlatformEffect> {
        self.download_notice(source, StatusTone::Info, crate::download::started(name))
    }

    pub fn notify_download_finished(
        &mut self,
        source: WindowId,
        name: &str,
    ) -> Vec<PlatformEffect> {
        self.download_notice(source, StatusTone::Success, crate::download::finished(name))
    }

    pub fn notify_download_failed(
        &mut self,
        source: WindowId,
        name: &str,
        reason: &str,
    ) -> Vec<PlatformEffect> {
        self.download_notice(
            source,
            StatusTone::Danger,
            crate::download::failed(name, reason),
        )
    }

    pub fn set_window_notice(&mut self, window_id: WindowId, tone: StatusTone, message: String) {
        self.set_session_notice(
            window_id,
            SessionNotice::General(StatusNotice { tone, message }),
        );
    }

    fn set_session_notice(&mut self, window_id: WindowId, notice: SessionNotice) {
        self.sessions.entry(window_id).or_default().status_notice = Some(notice);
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
        if active_overlay.is_modal_sheet() && cmd != ShortcutCommand::LockVault {
            return Vec::new();
        }

        match cmd {
            ShortcutCommand::NewWindow => self.open_new_window(Some(window_id)),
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
            ShortcutCommand::LockVault => self.lock_vault(Some(window_id)),
        }
    }

    fn matching_cipher_ids_for_window(&self, window_id: WindowId) -> Vec<String> {
        if let Some(pane) = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.remote_login_pane.as_ref())
        {
            return self
                .vault
                .candidates_for_url(&pane.summary.url, None)
                .map_or_default(|list| {
                    list.into_iter().map(|m| m.item.cipher_id.clone()).collect()
                });
        }
        let Some(ws_id) = self.persisted.registry.workspace_for_window(window_id) else {
            return Vec::new();
        };
        let Some(ws) = self.persisted.registry.workspace(ws_id) else {
            return Vec::new();
        };
        let Some(view) = self
            .sessions
            .get(&window_id)
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.views.get(&l.active))
        else {
            return Vec::new();
        };
        self.vault
            .candidates_for_url(&view.url, ws.preferred_vault_folder())
            .map_or_default(|list| list.into_iter().map(|m| m.item.cipher_id.clone()).collect())
    }

    fn settings_model(
        &self,
        session: &WindowSession,
        folder: Option<&str>,
        workspace_mcp_allowed: bool,
    ) -> SettingsPaneViewModel {
        SettingsPaneViewModel {
            clean: CleanSettings {
                clean_rules: if session.settings_open {
                    self.persisted.url_clean_rules.clone()
                } else {
                    vec![]
                },
                sync_url: self
                    .persisted
                    .url_clean_sync_url
                    .clone()
                    .unwrap_or_default(),
                sync_status: if self.persisted.url_clean_sync_url.is_none() {
                    "ローカル保存のみ".into()
                } else if self.clean_sync.failed {
                    self.clean_sync.status.clone()
                } else if self.workspace_sync.failed {
                    self.workspace_sync.status.clone()
                } else if !self.clean_sync.status.is_empty() {
                    self.clean_sync.status.clone()
                } else if !self.workspace_sync.status.is_empty() {
                    self.workspace_sync.status.clone()
                } else {
                    "ローカル保存のみ".into()
                },
                sync_failed: self.clean_sync.failed || self.workspace_sync.failed,
            },
            share_endpoint: self
                .persisted
                .url_share_endpoint
                .clone()
                .unwrap_or_default(),
            persist_vault_session: self.persisted.persist_vault_session,
            search_engine_preset: if session.search_edit == SearchEdit::Inactive {
                self.persisted.search_engine_preset
            } else {
                SearchEnginePreset::Custom
            },
            custom_search_template: self.persisted.custom_search_template.clone(),
            search_error: if session.search_edit == SearchEdit::Invalid {
                "{query} を含む有効な HTTP または HTTPS の URL を入力してください。".into()
            } else {
                String::new()
            },
            version: format!("v{}", crate::version()),
            preferred_folder: folder.unwrap_or_default().into(),
            mcp: McpSettingsViewModel {
                mcp_allowed_vault_folders: self.persisted.mcp_allowed_vault_folders.clone(),
                mcp_allowed_vault_folders_text: self.persisted.mcp_allowed_vault_folders.join(", "),
                workspace_mcp_allowed,
            },
            update_primary: session.settings_open
                && session.remote_login_pane.is_none()
                && self.available_tag().is_some()
                && session.overlay == ActiveOverlay::None,
            ..self.update.clone()
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn build_window_view_model(
        &self,
        window_id: WindowId,
        content_width: f64,
        content_height: f64,
    ) -> Option<WindowViewModel> {
        let ws_id = self.persisted.registry.workspace_for_window(window_id)?;
        let ws = self.persisted.registry.workspace(ws_id)?;
        let session = self.sessions.get(&window_id)?;

        let live = session.live.as_ref()?;
        let active_tab = ws.tabs().tab(live.active)?;
        let view = live.views.get(&live.active)?;
        let (vault_target_url, vault_preferred_folder) = match session.remote_login_pane.as_ref() {
            Some(pane) => (pane.summary.url.as_str(), None),
            None => (view.url.as_str(), ws.preferred_vault_folder()),
        };
        let matched = self
            .vault
            .candidates_for_url(vault_target_url, vault_preferred_folder)
            .unwrap_or_default();

        let hamburger_update_highlight = self.available_tag().is_some();
        let settings =
            self.settings_model(session, ws.preferred_vault_folder(), ws.is_mcp_allowed());
        let vault_ctrl = resolve_vault_toolbar_control(self.vault.is_unlocked(), matched.len());
        let (layout, stacks, stack_rails, sidebar_rows, tabs) =
            self.build_sidebar_projection(ws, live, content_width, content_height);

        let vault_vm = self.build_vault_status_vm(
            vault_ctrl,
            session.vault_connection_mode,
            session.vault_needs_two_factor,
        );
        let remote_login = self.build_remote_login_status_vm();
        let remote_login_pane = self.build_remote_login_pane_vm(session);
        let vault_manage =
            self.build_vault_manage_vm(session, &view.url, ws.preferred_vault_folder(), &matched);
        let candidates = Self::build_candidate_view_models(&matched);
        let workspaces = self.build_workspace_item_view_models(ws_id);

        let active_title = if !view.title.trim().is_empty() {
            view.title.trim()
        } else if view.url == BLANK_TAB_URL {
            "新規タブ"
        } else {
            view.url.as_str()
        };
        let address_text = Self::address_text(&view.url);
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
            address_actions: AddressActions {
                address_go_rect: layout.address_go_button.into(),
                address_copy_rect: layout.address_copy_button.into(),
                address_share_rect: layout.address_share_button.map(Into::into),
                can_copy_url: crate::url_clean::can_copy(&view.url),
                can_share_url: self.persisted.url_share_endpoint.is_some()
                    && crate::url_clean::can_copy(&view.url),
            },
            vault_rect: layout.vault_button.into(),
            remote_login_rect: layout.remote_login_button.into(),
            settings_open: session.settings_open,
            settings,
            hamburger_update_highlight,
            downloads_rect: layout.downloads_button.into(),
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
                can_go_back: view.history.can_go_back,
                can_go_forward: view.history.can_go_forward,
                reload_shows_stop: ReloadStopSlot::from_loading(view.is_loading)
                    == ReloadStopSlot::Stop,
            },
            address_text,
            vault: vault_vm,
            vault_manage,
            remote_login,
            remote_login_pane,
            active_overlay: Self::overlay_name(session.overlay).into(),
            workspace_sheet_focus_create: session.workspace_sheet_focus_create,
            pending_delete_workspace_id: session
                .pending_delete_workspace_id
                .map(|id| id.to_string()),
            pending_delete_workspace_name,
            overlay_error: session.overlay_error.clone(),
            status_notice: session.status_notice.as_ref().map(SessionNotice::to_notice),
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
            ActiveOverlay::RemoteLoginPopover => "remote_login_popover",
        }
    }

    fn build_remote_login_status_vm(&self) -> RemoteLoginStatusViewModel {
        let sync_configured = self.persisted.url_clean_sync_url.is_some();
        let ctrl = resolve_remote_login_toolbar_control(
            sync_configured,
            self.remote_login_pending_sessions.len(),
        );
        let tier_str = match ctrl.tier {
            ButtonTier::Primary => "primary",
            ButtonTier::Secondary => "secondary",
            ButtonTier::Quiet => "quiet",
            ButtonTier::Destructive => "destructive",
        };
        let sessions = self
            .remote_login_pending_sessions
            .iter()
            .map(|s| RemoteLoginSessionItemViewModel {
                session_id: s.session_id.clone(),
                workspace_id: s.workspace_id.clone(),
                workspace_name: s.workspace_name.clone(),
                tab_id: s.tab_id.clone(),
                url: s.url.clone(),
                title: s.title.clone(),
                reason: s.reason.clone(),
                expires_at: s.expires_at.clone(),
            })
            .collect();
        RemoteLoginStatusViewModel {
            sync_configured,
            pending_count: ctrl.pending_count,
            tier: tier_str.into(),
            badge: ctrl.badge,
            tooltip: ctrl.tooltip,
            accessibility_label: ctrl.accessibility_label,
            checking: self.remote_login_checking,
            error: self.remote_login_error.clone(),
            sessions,
        }
    }

    fn build_remote_login_pane_vm(
        &self,
        session: &WindowSession,
    ) -> Option<RemoteLoginPaneViewModel> {
        let pane = session.remote_login_pane.as_ref()?;
        let matched = self
            .vault
            .candidates_for_url(&pane.summary.url, None)
            .unwrap_or_default();
        let vault_candidates = Self::build_candidate_view_models(&matched);
        let selected_cipher_id = pane
            .selected_cipher_id
            .as_ref()
            .filter(|id| vault_candidates.iter().any(|c| c.cipher_id == **id))
            .cloned()
            .or_else(|| vault_candidates.first().map(|c| c.cipher_id.clone()));
        Some(RemoteLoginPaneViewModel {
            session_id: pane.summary.session_id.clone(),
            workspace_id: pane.summary.workspace_id.clone(),
            workspace_name: pane.summary.workspace_name.clone(),
            tab_id: pane.summary.tab_id.clone(),
            url: pane.summary.url.clone(),
            title: pane.summary.title.clone(),
            reason: pane.summary.reason.clone(),
            viewport_width: pane.summary.viewport_width,
            viewport_height: pane.summary.viewport_height,
            frame_seq: pane.summary.frame_seq,
            has_frame: pane.latest_frame_png.is_some(),
            tabs: pane.summary.tabs.clone(),
            dom_state: pane.summary.dom_state.clone(),
            busy: pane.busy,
            error: pane.error.clone(),
            vault_unlocked: self.vault.is_unlocked(),
            vault_candidates,
            selected_cipher_id,
            complete_primary: session.overlay == ActiveOverlay::None,
        })
    }

    fn build_vault_status_vm(
        &self,
        control: crate::ui_state::VaultToolbarControl,
        session_mode: Option<VaultConnectionMode>,
        needs_two_factor: bool,
    ) -> VaultStatusViewModel {
        let tier_str = match control.tier {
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
            tooltip: control.tooltip,
            accessibility_label: control.accessibility_label,
            badge: control.badge,
            tier: tier_str.into(),
            is_unlocked: control.icon != crate::ui_state::VaultIcon::Locked,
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

    fn vault_item_matches_query(
        item: &crate::vaultwarden::VaultLoginItem,
        query_lower: &str,
    ) -> bool {
        if query_lower.is_empty() {
            return true;
        }
        item.name.to_lowercase().contains(query_lower)
            || item
                .username
                .as_ref()
                .is_some_and(|u| u.expose_secret().to_lowercase().contains(query_lower))
            || item
                .folder_name
                .as_deref()
                .is_some_and(|f| f.to_lowercase().contains(query_lower))
            || item
                .uris
                .iter()
                .any(|u| u.raw_url.to_lowercase().contains(query_lower))
    }

    fn build_vault_list_items(
        &self,
        query: &str,
        preferred_folder: Option<&str>,
        matched: &[MatchedVaultItem<'_>],
    ) -> Vec<VaultListItemViewModel> {
        let query_lower = query.trim().to_lowercase();
        let matched_ids: std::collections::HashSet<&str> =
            matched.iter().map(|m| m.item.cipher_id.as_str()).collect();
        let pref_clean = preferred_folder.map(str::trim).filter(|s| !s.is_empty());

        let to_row = |item: &crate::vaultwarden::VaultLoginItem,
                      matches_current_page: bool,
                      preferred_folder_matched: bool| VaultListItemViewModel {
            cipher_id: item.cipher_id.clone(),
            name: item.name.clone(),
            username_hint: item
                .username
                .as_ref()
                .map_or_default(|u| u.expose_secret().to_owned()),
            folder_name: item.folder_name.clone(),
            capabilities: VaultItemCapabilities {
                has_password: item
                    .password
                    .as_ref()
                    .is_some_and(|p| !p.expose_secret().is_empty()),
                has_totp: item.totp_seed.is_some(),
            },
            matches_current_page,
            preferred_folder_matched,
        };

        let mut list_items = Vec::new();
        for m in matched {
            if Self::vault_item_matches_query(m.item, &query_lower) {
                list_items.push(to_row(m.item, true, m.preferred_folder_matched));
            }
        }
        let mut others: Vec<&crate::vaultwarden::VaultLoginItem> = self
            .vault
            .items()
            .iter()
            .filter(|item| {
                !matched_ids.contains(item.cipher_id.as_str())
                    && Self::vault_item_matches_query(item, &query_lower)
            })
            .collect();
        others.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.cipher_id.cmp(&b.cipher_id))
        });
        for item in others {
            let pref =
                pref_clean.is_some_and(|pf| item.folder_name.as_deref().is_some_and(|f| f == pf));
            list_items.push(to_row(item, false, pref));
        }
        list_items
    }

    fn build_vault_manage_vm(
        &self,
        session: &WindowSession,
        active_tab_url: &str,
        preferred_folder: Option<&str>,
        matched: &[MatchedVaultItem<'_>],
    ) -> VaultManageViewModel {
        let can_fill_page_password = sanitize_external_http_url(active_tab_url).is_ok();
        let folders: Vec<VaultFolderViewModel> = self
            .vault
            .folders()
            .iter()
            .map(|f| VaultFolderViewModel {
                id: f.id.clone(),
                name: f.name.clone(),
            })
            .collect();

        let is_manage = session.overlay == ActiveOverlay::VaultManageSheet;
        let items = if is_manage
            && session.vault_manage.mode == VaultManageMode::List
            && self.vault.is_unlocked()
        {
            self.build_vault_list_items(
                &session.vault_manage.search_query,
                preferred_folder,
                matched,
            )
        } else {
            Vec::new()
        };

        let generated_password =
            if is_manage && session.vault_manage.mode == VaultManageMode::Generator {
                session
                    .vault_manage
                    .generated_password
                    .as_ref()
                    .map_or_default(|s| s.expose_secret().to_owned())
            } else {
                String::new()
            };

        let editor = if is_manage && session.vault_manage.mode == VaultManageMode::Editor {
            session
                .vault_manage
                .editor_draft
                .as_ref()
                .map(|d| VaultEditorViewModel {
                    revision: session.vault_manage.editor_revision,
                    cipher_id: d.cipher_id.clone(),
                    is_edit: d.cipher_id.is_some(),
                    name: d.name.clone(),
                    username: d.username.clone(),
                    password: d.password.expose_secret().to_owned(),
                    totp: d.totp.expose_secret().to_owned(),
                    uris_text: d.uris_text.clone(),
                    folder_id: d.folder_id.clone(),
                    organization_id: d.organization_id.clone(),
                    show_password: d.show_password,
                })
        } else {
            None
        };

        VaultManageViewModel {
            mode: session.vault_manage.mode.as_str().into(),
            busy: self.active_vault_crud_job.is_some(),
            search_query: session.vault_manage.search_query.clone(),
            can_fill_page_password,
            folders,
            items,
            generator: VaultGeneratorViewModel {
                options: session.vault_manage.generator_options,
                generated_password,
            },
            editor,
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
                capabilities: VaultItemCapabilities {
                    has_password: m
                        .item
                        .password
                        .as_ref()
                        .is_some_and(|p| !p.expose_secret().is_empty()),
                    has_totp: m.item.totp_seed.is_some(),
                },
                is_recommended_primary: idx == 0,
            })
            .collect()
    }

    fn address_text(url: &str) -> String {
        if url == BLANK_TAB_URL {
            String::new()
        } else {
            url.to_owned()
        }
    }

    fn format_tab_display_title(tab: &crate::tabs::VirtualTab, live: &WindowLiveState) -> String {
        let (url, title) = tab.page_in(Some(live));
        if !title.trim().is_empty() {
            title.trim().to_owned()
        } else if url == BLANK_TAB_URL {
            "新規タブ".to_owned()
        } else {
            url.trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned()
        }
    }

    fn build_stack_view_models(
        live: &WindowLiveState,
        mgr: &crate::tabs::TabManager,
        active_stack: Option<TabStackId>,
    ) -> Vec<TabStackViewModel> {
        mgr.stacks()
            .iter()
            .map(|s| TabStackViewModel {
                id: s.id.to_string(),
                title: mgr
                    .stack_display_title_in(s.id, Some(live))
                    .unwrap_or_else(|| "タブスタック".to_owned()),
                tab_count: mgr.stack_member_count(s.id),
                collapsed: s.collapsed,
                contains_active_tab: active_stack == Some(s.id),
            })
            .collect()
    }

    fn favicon_path(
        &self,
        live: &WindowLiveState,
        tab: &crate::tabs::VirtualTab,
    ) -> Option<String> {
        let key = live
            .views
            .get(&tab.id)
            .map_or(&tab.favicon_key, |view| &view.favicon_key);
        crate::favicon::resolve_favicon_path(&self.state_path, key.as_deref()?)?
            .into_os_string()
            .into_string()
            .ok()
    }

    fn build_sidebar_projection(
        &self,
        ws: &crate::workspace::Workspace,
        live: &WindowLiveState,
        content_width: f64,
        content_height: f64,
    ) -> (
        ChromeLayout,
        Vec<TabStackViewModel>,
        Vec<StackRailViewModel>,
        Vec<SidebarRowViewModel>,
        Vec<TabViewModel>,
    ) {
        let mgr = ws.tabs();
        let active_id = live.active;
        let active_stack = mgr.tab(active_id).and_then(|t| t.stack_id);
        let stacks = Self::build_stack_view_models(live, mgr, active_stack);

        let (layout, protos) = sidebar_layout(
            mgr,
            content_width,
            content_height,
            self.persisted.url_share_endpoint.is_some(),
        );
        let mut visible_tab_rects = BTreeMap::new();
        let mut sidebar_rows = Vec::with_capacity(protos.len());
        for (proto, rect) in protos.iter().zip(layout.entry_rects.iter().copied()) {
            let srect = SerializedRect::from(rect);
            match *proto {
                RowProto::Tab(_, tab) => {
                    visible_tab_rects.insert(tab.id, srect);
                    sidebar_rows.push(SidebarRowViewModel::Tab {
                        favicon_path: self.favicon_path(live, tab),
                        tab_id: tab.id.to_string(),
                        stack_id: tab.stack_id.map(|s| s.to_string()),
                        title: Self::format_tab_display_title(tab, live),
                        is_active: tab.id == active_id,
                        is_suspended: !live.contains(tab.id),
                        is_pinned: tab.pinned,
                        rect: srect,
                    });
                }
                RowProto::StackHeader(sid, ..) => {
                    sidebar_rows.push(SidebarRowViewModel::StackHeader {
                        stack_id: sid.to_string(),
                        title: mgr
                            .stack_display_title_in(sid, Some(live))
                            .unwrap_or_else(|| "タブスタック".to_owned()),
                        tab_count: mgr.stack_member_count(sid),
                        collapsed: mgr.stack(sid).is_some_and(|s| s.collapsed),
                        contains_active_tab: active_stack == Some(sid),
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
                    Some(RowProto::StackHeader(sid,..)) if active_stack==Some(*sid)
                ),
            })
            .collect();

        let tabs: Vec<TabViewModel> = mgr
            .tabs()
            .iter()
            .map(|tab| TabViewModel {
                favicon_path: self.favicon_path(live, tab),
                id: tab.id.to_string(),
                title: Self::format_tab_display_title(tab, live),
                url: tab.page_in(Some(live)).0.to_owned(),
                is_active: tab.id == active_id,
                is_suspended: !live.contains(tab.id),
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

    fn layout(ctrl: &AppController) -> Vec<(Uuid, WindowRect, TabId)> {
        ctrl.open_window_ids()
            .into_iter()
            .map(|w| {
                (
                    ctrl.persisted.registry.workspace_for_window(w).unwrap(),
                    ctrl.sessions[&w].window_rect,
                    ctrl.active_tab_id(w).unwrap(),
                )
            })
            .collect()
    }

    fn restart(path: PathBuf) -> AppController {
        let mut ctrl = AppController::load_from_disk(path, SystemAppearance::Dark);
        let effects = ctrl.bootstrap_initial_window();
        let created = effects
            .into_iter()
            .filter_map(|effect| match effect {
                PlatformEffect::CreateWindow {
                    workspace_id,
                    rect,
                    initial_tab,
                    ..
                } => Some((workspace_id, rect, initial_tab.unwrap().tab_id)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(created, layout(&ctrl));
        ctrl
    }

    #[test]
    fn layout_restart_last_workspace_after_manual_close_and_legacy_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = restart(path.clone());
        let first = layout(&ctrl)[0];
        ctrl.create_and_open_workspace(WindowId(1), "Work", None);
        let work = layout(&ctrl);
        assert_ne!(work[0].0, first.0);
        let mut ctrl = restart(path.clone());
        assert_eq!(layout(&ctrl), work);
        ctrl.handle_window_closed(WindowId(1));
        let mut json = serde_json::to_value(crate::storage::load_state(&path).unwrap()).unwrap();
        assert_eq!(json["open_windows"], serde_json::json!([]));
        assert_eq!(json["last_workspace_id"], serde_json::json!(work[0].0));
        assert_eq!(layout(&restart(path.clone())), work);
        json.as_object_mut().unwrap().remove("open_windows");
        json.as_object_mut().unwrap().remove("last_workspace_id");
        std::fs::write(&path, json.to_string()).unwrap();
        assert_eq!(layout(&restart(path)), [first]);
    }

    #[test]
    fn layout_restart_repairs_missing_tab_on_quit_without_user_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = restart(path.clone());
        ctrl.open_new_window(Some(WindowId(1)));
        let fallback = ctrl.persisted.registry.workspaces()[0]
            .tabs()
            .active_tab_id();
        ctrl.persisted.open_windows[0].active_tab_id = Some(TabId(Uuid::new_v4()));
        save_state_atomic(&path, &ctrl.persisted).unwrap();
        let mut restored = restart(path.clone());
        assert_eq!(restored.active_tab_id(WindowId(1)), Some(fallback));
        assert!(
            restored.flush_dirty_state(),
            "live layout must replace stale tab on quit"
        );
        assert_eq!(
            crate::storage::load_state(&path).unwrap().open_windows[0].active_tab_id,
            Some(fallback)
        );
        assert!(
            !restored.flush_dirty_state(),
            "unchanged layout should skip redundant writes"
        );
    }

    #[test]
    fn layout_restart_update_focus_and_workspace_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = restart(path.clone());
        for (id, name) in [(2, "Work"), (3, "Personal")] {
            ctrl.open_new_window(Some(WindowId(1)));
            ctrl.create_and_open_workspace(WindowId(id), name, None);
        }
        for (w, x) in ctrl.open_window_ids().into_iter().zip([10., 20., 30.]) {
            ctrl.handle_window_resized(w, WindowRect::new(x, 60., 960., 650.));
        }
        ctrl.persist();
        ctrl.handle_window_focused(WindowId(2));
        assert!(ctrl.has_dirty_state(), "focus alone must schedule a save");
        let mut expected = layout(&ctrl);
        expected.swap(1, 2);
        ctrl.flush_pending_save().unwrap();
        let mut ctrl = restart(ctrl.restart_cli_args().unwrap()[1].clone().into());
        assert_eq!(layout(&ctrl), expected);
        assert_eq!(ctrl.last_workspace, Some(expected[2].0));
        let removed = expected[2].0;
        ctrl.confirm_delete_workspace(WindowId(3), removed);
        let restored = restart(path);
        assert_eq!(layout(&restored), layout(&ctrl));
        assert_ne!(restored.last_workspace, Some(removed));
        assert_eq!(layout(&restored).len(), 3);
    }

    #[test]
    fn layout_restart_shared_workspace_preserves_independent_tabs_and_rects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = restart(path.clone());
        ctrl.open_new_window(Some(WindowId(1)));
        let active = ctrl.persisted.registry.workspaces()[0]
            .tabs()
            .active_tab_id();
        ctrl.handle_window_resized(WindowId(1), WindowRect::new(90., 80., 1000., 700.));
        ctrl.handle_window_focused(WindowId(1));
        let mut expected = layout(&ctrl);
        assert_ne!(expected[0].1, expected[1].1);
        assert_ne!(expected[0].2, expected[1].2);
        expected.reverse();
        assert!(ctrl.flush_dirty_state(), "quit should flush pending layout");
        let restored = restart(path);
        assert_eq!(layout(&restored), expected);
        assert_eq!(
            restored.persisted.registry.workspaces()[0]
                .tabs()
                .active_tab_id(),
            active
        );
    }

    fn page_update(url: &str, is_loading: bool) -> WebViewStateUpdate<'_> {
        WebViewStateUpdate {
            url: Some(url),
            title: None,
            is_loading,
            can_go_back: false,
            can_go_forward: false,
        }
    }

    #[test]
    fn move_tab_to_workspace_keeps_empty_caller_metadata_after_peer_navigation() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let (caller, peer) = (WindowId(1), WindowId(2));
        let tab = c.active_tab_id(caller).unwrap();
        let a = "https://caller.example/";
        let b = "https://peer.example/";
        c.on_webview_state_changed(caller, tab, page_update(a, false));
        c.open_new_window(Some(caller));
        c.select_tab(peer, tab);
        c.on_webview_state_changed(
            peer,
            tab,
            WebViewStateUpdate {
                title: Some("Peer"),
                ..page_update(b, false)
            },
        );
        c.on_tab_favicon_png(peer, tab, b, &crate::favicon::sample_png([1, 2, 3]));
        c.on_webview_scroll_updated(peer, tab, ScrollPosition::new(0., 99.));
        let shared = c.persisted.registry.workspaces()[0]
            .tabs()
            .tab(tab)
            .unwrap();
        assert_eq!(shared.url, b);
        assert_eq!(shared.title, "Peer");
        assert!(shared.favicon_key.is_some());
        let target = c
            .persisted
            .registry
            .create_workspace("Personal", None)
            .unwrap();
        c.move_tab_to_workspace(caller, tab, target);
        let moved = c
            .persisted
            .registry
            .workspace(target)
            .unwrap()
            .virtual_tabs()
            .last()
            .unwrap();
        assert_eq!(moved.url, a);
        assert_eq!(moved.title, "");
        assert_eq!(moved.favicon_key, None);
        assert_eq!(moved.scroll, ScrollPosition::default());
    }

    #[test]
    fn move_tab_to_workspace_preserves_scroll_only_for_same_document_url_changes() {
        let scrolled = ScrollPosition::new(0., 420.);
        for (url, loading, expected) in [
            (
                "https://caller.example/full",
                true,
                ScrollPosition::default(),
            ),
            ("https://other.example/", false, ScrollPosition::default()),
            ("https://caller.example/spa", false, scrolled),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut c =
                AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
            c.bootstrap_initial_window();
            let caller = WindowId(1);
            let tab = c.active_tab_id(caller).unwrap();
            let target = c
                .persisted
                .registry
                .create_workspace("Personal", None)
                .unwrap();
            c.on_webview_state_changed(caller, tab, page_update("https://caller.example/", false));
            c.on_webview_scroll_updated(caller, tab, scrolled);
            c.on_webview_state_changed(caller, tab, page_update(url, loading));
            let saved = c.persisted.registry.workspaces()[0]
                .tabs()
                .tab(tab)
                .unwrap()
                .scroll;
            c.move_tab_to_workspace(caller, tab, target);
            let moved = c
                .persisted
                .registry
                .workspace(target)
                .unwrap()
                .virtual_tabs()
                .last()
                .unwrap();
            assert_eq!(moved.url, url);
            assert_eq!(moved.scroll, expected, "{url}");
            assert_eq!(saved, expected, "{url}");
        }
    }

    fn create_restored_window(ctrl: &mut AppController, workspace_id: Uuid) {
        ctrl.create_window(
            workspace_id,
            WindowRect::default(),
            WindowDisplayMeta::default(),
            true,
            WindowStart::Restore(None),
        );
    }

    #[test]
    fn move_tab_to_workspace_uses_callers_page_and_syncs_all_windows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let (caller, peer, dest) = (WindowId(1), WindowId(2), WindowId(3));
        let tab = c.active_tab_id(caller).unwrap();
        c.open_new_window(Some(caller));
        let adjacent = c.active_tab_id(peer).unwrap();
        c.select_tab(peer, tab);
        let target = c
            .persisted
            .registry
            .create_workspace("Personal", None)
            .unwrap();
        create_restored_window(&mut c, target);
        c.open_new_window(Some(dest));
        let other = WindowId(4);
        let before = [dest, other].map(|w| c.active_tab_id(w));
        for (w, url, title, y, color) in [
            (caller, "https://caller.example/", "Caller", 123., [1, 2, 3]),
            (peer, "https://peer.example/", "Peer", 456., [4, 5, 6]),
        ] {
            c.on_webview_state_changed(
                w,
                tab,
                WebViewStateUpdate {
                    url: Some(url),
                    title: Some(title),
                    is_loading: false,
                    can_go_back: true,
                    can_go_forward: false,
                },
            );
            c.on_webview_scroll_updated(w, tab, ScrollPosition::new(0., y));
            c.on_tab_favicon_png(w, tab, url, &crate::favicon::sample_png(color));
            c.retain_popup_opener(w, tab);
        }
        let icon = c.sessions[&caller].live.as_ref().unwrap().views[&tab]
            .favicon_key
            .clone()
            .unwrap();
        c.on_webview_navigation_failed(peer, tab, "NSURLErrorDomain", -1004, None, "");
        let fx = c.move_tab_to_workspace(caller, tab, target);
        for window_id in [caller, peer, dest, other] {
            assert!(fx.contains(&PlatformEffect::SyncWindowUi { window_id }));
            assert!(c.live_webview_count(window_id).unwrap() <= 2);
        }
        for window_id in [caller, peer] {
            assert!(fx.contains(&PlatformEffect::DestroyWebViews {
                window_id,
                tab_ids: vec![tab]
            }));
            assert!(fx.contains(&PlatformEffect::ShowActiveWebView {
                window_id,
                tab_id: adjacent
            }));
            assert_eq!(c.active_tab_id(window_id), Some(adjacent));
        }
        let notice = |w| {
            c.build_window_view_model(w, 1280., 800.)
                .unwrap()
                .status_notice
        };
        assert_eq!(notice(peer), None);
        assert_eq!(
            notice(caller),
            Some(StatusNotice {
                tone: StatusTone::Success,
                message: "「Personal」へ送りました".into()
            })
        );
        assert_eq!([dest, other].map(|w| c.active_tab_id(w)), before);
        assert!(!fx.iter().any(|effect| matches!(
            effect,
            PlatformEffect::SpawnOrRestoreWebView { workspace_id, .. } if *workspace_id == target
        )));
        let loaded = AppController::load_from_disk(path, SystemAppearance::Dark);
        let registry = &loaded.persisted.registry;
        assert!(registry.workspaces()[0].tabs().tab(tab).is_none());
        let moved = registry
            .workspace(target)
            .unwrap()
            .virtual_tabs()
            .last()
            .unwrap();
        assert_ne!(moved.id, tab);
        assert_eq!(moved.url, "https://caller.example/");
        assert_eq!(moved.title, "Caller");
        assert_eq!(moved.scroll, ScrollPosition::new(0., 123.));
        assert_eq!(moved.favicon_key.as_ref(), Some(&icon));
        assert_eq!(moved.residency, crate::tabs::TabResidency::Suspended);
        assert!(
            c.select_tab(dest, moved.id)
                .contains(&PlatformEffect::SpawnOrRestoreWebView {
                    window_id: dest,
                    workspace_id: target,
                    plan: moved.restore_plan()
                })
        );
    }

    #[test]
    fn moving_background_tab_restores_adjacent_tab_only_in_affected_peer() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let (caller, peer) = (WindowId(1), WindowId(2));
        let moved = c.active_tab_id(caller).unwrap();
        c.open_new_tab(caller, None);
        let adjacent = c.active_tab_id(caller).unwrap();
        c.open_new_window(Some(caller));
        let unrelated = c.active_tab_id(peer).unwrap();
        c.select_tab(caller, unrelated);
        c.select_tab(peer, moved);
        let target = c
            .persisted
            .registry
            .create_workspace("Personal", None)
            .unwrap();
        let fx = c.move_tab_to_workspace(caller, moved, target);
        assert_eq!(c.active_tab_id(caller), Some(unrelated));
        assert_eq!(c.active_tab_id(peer), Some(adjacent));
        assert!(fx.iter().any(|e| matches!(e,
            PlatformEffect::SpawnOrRestoreWebView {window_id,plan,..}
            if *window_id == peer && plan.tab_id == adjacent)));
        assert_eq!(c.live_webview_count(peer), Some(2));
    }

    #[test]
    fn move_tab_to_workspace_handles_suspended_pinned_stacked_and_last_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        let target = c
            .persisted
            .registry
            .create_workspace("Personal", None)
            .unwrap();
        let pinned = c.active_tab_id(w).unwrap();
        c.submit_address_bar(w, "https://example.org/");
        c.pin_tab(w, pinned);
        c.open_new_tab(w, None);
        let stacked = c.active_tab_id(w).unwrap();
        c.create_stack_from_tab(w, stacked);
        c.open_new_tab(w, None);
        let last = c.active_tab_id(w).unwrap();
        assert!(!c.sessions[&w].live.as_ref().unwrap().contains(pinned));
        for id in [pinned, stacked, last] {
            c.move_tab_to_workspace(w, id, target);
        }
        let src = c.persisted.registry.workspaces()[0].tabs();
        assert_eq!(src.stacks(), []);
        assert_eq!(src.tabs().len(), 1);
        assert_ne!(src.active_tab_id(), last);
        assert_eq!(src.active_tab().url, BLANK_TAB_URL);
        assert_eq!(c.live_webview_count(w), Some(1));
        let tabs = c
            .persisted
            .registry
            .workspace(target)
            .unwrap()
            .virtual_tabs();
        assert_eq!(tabs.len(), 4);
        assert_eq!(tabs[1].url, "https://example.org/");
        assert!(tabs[1..].iter().all(|t| !t.pinned
            && t.stack_id.is_none()
            && t.residency == crate::tabs::TabResidency::Suspended));
    }

    #[test]
    fn move_tab_to_workspace_rejects_stale_requests_without_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        let tab = c.active_tab_id(w).unwrap();
        let source = c.persisted.registry.workspaces()[0].id();
        let target = c
            .persisted
            .registry
            .create_workspace("Personal", None)
            .unwrap();
        c.set_window_notice(w, StatusTone::Success, "keep".into());
        let before = serde_json::to_value(c.persisted()).unwrap();
        let disk = std::fs::read(&path).ok();
        for (win, id, ws) in [
            (w, tab, source),
            (w, tab, Uuid::new_v4()),
            (w, TabId::new(), target),
            (WindowId(999), tab, target),
        ] {
            assert_eq!(c.move_tab_to_workspace(win, id, ws), []);
            assert_eq!(serde_json::to_value(c.persisted()).unwrap(), before);
            assert_eq!(std::fs::read(&path).ok(), disk);
            assert_eq!(c.active_tab_id(w), Some(tab));
            assert_eq!(
                c.build_window_view_model(w, 1280., 800.)
                    .unwrap()
                    .status_notice
                    .unwrap()
                    .message,
                "keep"
            );
        }
    }

    fn destroys_tab(effects: &[PlatformEffect], id: TabId) -> bool {
        effects.iter().any(|effect| {
            matches!(effect,
                PlatformEffect::DestroyWebViews { tab_ids, .. } if tab_ids.contains(&id)
            )
        })
    }

    #[test]
    fn blob_receipt_survives_lru_until_explicit_close() {
        for initial_url in [Some("blob:https://example.com/id"), None] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.json");
            let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
            c.bootstrap_initial_window();
            let w = WindowId(1);
            let opener = c.active_tab_id(w).unwrap();
            c.submit_address_bar(w, "https://example.com/");
            let blob = initial_url.unwrap_or("blob:http://example.com/id");
            let (child, mut effects) = c.adopt_popup_from(w, Some(opener), initial_url).unwrap();
            if initial_url.is_none() {
                effects.extend(c.on_webview_state_changed(w, child, page_update(blob, false)));
            }
            effects.extend(c.select_tab(w, opener));
            effects.extend(c.open_new_tab(w, Some("https://example.com/one")));
            effects.extend(c.open_new_tab(w, Some("https://example.com/two")));
            effects.extend(c.select_tab(w, child));
            assert!(!destroys_tab(&effects, child));
            assert!(!effects.iter().any(|effect| matches!(effect,
                PlatformEffect::SpawnOrRestoreWebView { plan, .. } if plan.tab_id == child
            )));
            assert_eq!(c.active_tab_id(w), Some(child));
            assert_eq!(
                c.sessions[&w].live.as_ref().unwrap().views[&child].url,
                blob
            );
            c.flush_pending_save().unwrap();
            assert!(!std::fs::read_to_string(path).unwrap().contains("blob:"));
            assert!(destroys_tab(&c.close_tab(w, child), child));
            assert!(!c.sessions[&w].live.as_ref().unwrap().contains(child));
        }
    }

    #[test]
    fn navigating_away_from_blob_restores_lru_eligibility() {
        for address_bar in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut c =
                AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
            c.bootstrap_initial_window();
            let w = WindowId(1);
            let opener = c.active_tab_id(w).unwrap();
            c.retain_popup_opener(w, opener);
            let (child, _) = c
                .adopt_popup_from(w, Some(opener), Some("blob:https://example.com/id"))
                .unwrap();
            let effects = c.open_new_tab(w, Some("https://example.com/other"));
            assert!(!destroys_tab(&effects, child));
            assert_eq!(c.live_webview_count(w), Some(3));
            let url = "https://example.com/next";
            if address_bar {
                c.select_tab(w, child);
                c.submit_address_bar(w, url);
            } else {
                c.on_webview_state_changed(w, child, page_update(url, false));
            }
            assert!(destroys_tab(
                &c.open_new_tab(w, Some("https://example.com/final")),
                child
            ));
            assert_eq!(c.live_webview_count(w), Some(2));
        }
    }

    #[test]
    fn clean_copy_and_rules() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("state.json");
        let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        assert!(c.copy_url(w).is_none());
        let raw = "https://example.com/?a=1&si=x";
        c.submit_address_bar(w, raw);
        assert_eq!(c.copy_url(w).unwrap(), "https://example.com/?a=1");
        assert_eq!(
            c.build_window_view_model(w, 800., 560.)
                .unwrap()
                .address_text,
            raw
        );
        let mut r = c.persisted.url_clean_rules.last().unwrap().clone();
        r.id = "new".into();
        r.params = vec!["a".into()];
        c.clean_action("add", &serde_json::to_string(&r).unwrap())
            .unwrap();
        assert_eq!(c.preview_url(raw), "https://example.com/");
        r.name = "edited".into();
        c.clean_action("edit", &serde_json::to_string(&r).unwrap())
            .unwrap();
        assert_eq!(
            crate::storage::load_state(&path)
                .unwrap()
                .url_clean_rules
                .last()
                .unwrap()
                .name,
            "edited"
        );
        c.clean_action("toggle", "new").unwrap();
        assert_eq!(c.preview_url(raw), "https://example.com/?a=1");
        c.clean_action("delete", "new").unwrap();
        assert_eq!(c.persisted.url_clean_rules.len(), 6);
        c.clean_action("delete", "preset-common-tracking").unwrap();
        assert_eq!(c.preview_url(raw), raw);
        c.clean_action("reset", "").unwrap();
        assert_ne!(c.preview_url(raw), raw);
    }
    #[test]
    fn blob_receipt_uses_live_url_without_persisting_an_object_url() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        let blob = "blob:https://example.com/id";
        let opener = c.active_tab_id(w).unwrap();
        c.on_webview_state_changed(w, opener, page_update("https://example.com/", false));
        let (child, _) = c.adopt_popup_from(w, Some(opener), Some(blob)).unwrap();
        for tab in [child, opener] {
            c.on_webview_state_changed(w, tab, page_update(blob, false));
            assert_eq!(
                c.build_window_view_model(w, 1280., 800.)
                    .unwrap()
                    .address_text,
                blob
            );
            assert_ne!(
                c.persisted.registry.workspaces()[0]
                    .tabs()
                    .tab(tab)
                    .unwrap()
                    .url,
                blob
            );
            c.close_tab(w, tab);
        }
    }

    #[test]
    fn image_url_copied_only_notifies_the_active_workspace_for_http_images() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let window_id = WindowId(1);
        for url in [
            "http://127.0.0.1:8080/img.png",
            "https://example.com/img.png?q=1",
        ] {
            assert_eq!(
                c.notify_image_url_copied(window_id, &format!(" {url}\n")),
                vec![PlatformEffect::SyncWindowUi { window_id }]
            );
            assert_eq!(
                c.build_window_view_model(window_id, 1280., 800.)
                    .unwrap()
                    .status_notice,
                Some(StatusNotice {
                    tone: StatusTone::Success,
                    message: format!("画像のURLをコピーしました: {url}"),
                })
            );
        }
        c.clear_window_notice(window_id);
        for url in [
            "data:image/png;base64,AA==",
            "file:///tmp/a.png",
            "javascript:alert(1)",
            "about:blank",
            "https://example.com/a\nb",
        ] {
            assert!(
                c.notify_image_url_copied(window_id, url).is_empty(),
                "{url}"
            );
        }
        assert!(
            c.build_window_view_model(window_id, 1280., 800.)
                .unwrap()
                .status_notice
                .is_none()
        );
        assert_eq!(
            c.notify_image_url_copied(WindowId(999), "https://example.com/a"),
            Vec::new()
        );
        assert!(!c.sessions.contains_key(&WindowId(999)));
    }

    #[test]
    fn download_notices_follow_the_source_then_surviving_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        let notice = |c: &AppController, w| {
            c.build_window_view_model(w, 1280., 800.)
                .unwrap()
                .status_notice
                .unwrap()
        };
        assert_eq!(
            c.notify_download_started(w, "a"),
            vec![PlatformEffect::SyncWindowUi { window_id: w }]
        );
        assert_eq!(
            notice(&c, w),
            StatusNotice {
                tone: StatusTone::Info,
                message: "「a」のダウンロードを開始しました".into()
            }
        );
        c.open_new_window(Some(w));
        let other = c.focused_window.unwrap();
        assert_ne!(other, w);
        let (child, _) = c.open_adopted_popup_tab(w, None).unwrap();
        c.notify_download_finished(w, "a");
        c.close_tab(w, child);
        assert_eq!(
            notice(&c, w),
            StatusNotice {
                tone: StatusTone::Success,
                message: "「a」をダウンロードしました".into()
            }
        );
        c.handle_window_closed(w);
        assert_eq!(
            c.notify_download_failed(w, "b", ""),
            vec![PlatformEffect::SyncWindowUi { window_id: other }]
        );
        assert_eq!(notice(&c, other).tone, StatusTone::Danger);
        c.focused_window = None;
        c.notify_download_finished(w, "b");
        assert_eq!(notice(&c, other).tone, StatusTone::Success);
        c.handle_window_closed(other);
        assert!(
            c.notify_download_started(w, "a").is_empty(),
            "no windows remain"
        );
    }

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

        let w = WindowId(1);
        ctrl.open_workspace_sheet(w, false);
        assert_eq!(
            ctrl.select_workspace_from_sheet(w, ws_default),
            [PlatformEffect::SyncWindowUi { window_id: w }]
        );
        ctrl.pin_tab(w, ctrl.active_tab_id(w).unwrap());
        ctrl.open_new_tab(w, Some("https://example.org/"));
        let article = ctrl.active_tab_id(w).unwrap();
        ctrl.create_stack_from_tab(w, article);
        ctrl.on_webview_scroll_updated(w, article, ScrollPosition::new(0., 420.));
        let old = ctrl.persisted.registry.workspaces()[0].tabs().clone();
        let fx = ctrl.create_and_open_workspace(w, "Work", Some("Work".into()));
        let ws_work = ctrl.persisted.registry.workspaces()[1].id();
        assert_eq!(ctrl.open_window_ids(), [w]);
        assert_eq!(
            fx[0],
            PlatformEffect::SwitchWindowWorkspace {
                window_id: w,
                workspace_id: ws_work
            }
        );
        assert_eq!(ctrl.persisted.registry.workspaces()[0].tabs(), &old);
        let back = ctrl.select_workspace_from_sheet(w, ws_default);
        assert!(matches!(&back[..], [
                PlatformEffect::SwitchWindowWorkspace { .. },
                PlatformEffect::SpawnOrRestoreWebView { plan, .. },
                PlatformEffect::ShowActiveWebView { tab_id, .. },
                PlatformEffect::SyncWindowUi { .. },
            ] if *tab_id == old.active_tab_id() && plan.url == "https://example.org/" && plan.scroll == ScrollPosition::new(0.,420.)));
        ctrl.select_workspace_from_sheet(w, ws_work);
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
        assert!(confirm_fx.contains(&PlatformEffect::SwitchWindowWorkspace {
            window_id: w,
            workspace_id: ws_default
        }));
        assert_eq!(ctrl.open_window_ids(), [w]);
    }

    #[test]
    fn navigation_errors_follow_active_tab_and_clear_only_on_its_commit() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let w = WindowId(1);
        let background = ctrl.active_tab_id(w).unwrap();
        ctrl.open_new_tab(w, None);
        let tab = ctrl.active_tab_id(w).unwrap();
        let notice = |c: &AppController| {
            c.build_window_view_model(w, 1280., 800.)
                .unwrap()
                .status_notice
        };
        assert_eq!(
            ctrl.on_webview_navigation_failed(w, background, "NSURLErrorDomain", -1004, None, ""),
            Vec::new()
        );
        assert_eq!(
            ctrl.on_webview_navigation_failed(w, tab, "NSURLErrorDomain", -999, None, ""),
            Vec::new()
        );
        assert_eq!(notice(&ctrl), None);
        let sync = vec![PlatformEffect::SyncWindowUi { window_id: w }];
        assert_eq!(
            ctrl.on_webview_navigation_failed(
                w,
                tab,
                "NSURLErrorDomain",
                -1004,
                Some("http://intranet:5028/?secret"),
                ""
            ),
            sync
        );
        assert_eq!(
            ctrl.on_webview_navigation_committed(w, background),
            Vec::new()
        );
        assert_eq!(
            notice(&ctrl),
            Some(StatusNotice {
                tone: StatusTone::Danger,
                message: "http://intranet:5028：サーバーへ接続できません".into()
            })
        );
        ctrl.submit_address_bar(w, "http://intranet:5028/retry");
        assert_eq!(notice(&ctrl).unwrap().tone, StatusTone::Danger);
        assert_eq!(ctrl.on_webview_navigation_committed(w, tab), sync);
        assert_eq!(notice(&ctrl), None);
        ctrl.on_webview_navigation_failed(w, tab, "NSURLErrorDomain", -1004, None, "");
        ctrl.set_window_notice(w, StatusTone::Danger, "other".into());
        assert_eq!(ctrl.on_webview_navigation_committed(w, tab), Vec::new());
        assert_eq!(notice(&ctrl).unwrap().message, "other");
    }

    #[test]
    fn navigation_error_survives_tab_actions_until_switch_or_commit() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let w = WindowId(1);
        let other = ctrl.active_tab_id(w).unwrap();
        ctrl.open_new_tab(w, None);
        let background = ctrl.active_tab_id(w).unwrap();
        ctrl.open_new_tab(w, None);
        let tab = ctrl.active_tab_id(w).unwrap();
        let notice = |c: &AppController| {
            c.build_window_view_model(w, 1280., 800.)
                .unwrap()
                .status_notice
        };

        ctrl.on_webview_navigation_failed(w, tab, "NSURLErrorDomain", -1004, None, "");
        let error = notice(&ctrl).unwrap();
        ctrl.select_tab(w, tab);
        assert_eq!(notice(&ctrl).as_ref(), Some(&error));
        ctrl.pin_tab(w, tab);
        assert_eq!(notice(&ctrl).as_ref(), Some(&error));
        ctrl.unpin_tab(w, tab);
        assert_eq!(notice(&ctrl).as_ref(), Some(&error));
        ctrl.toggle_pin_tab(w, tab);
        assert_eq!(notice(&ctrl).as_ref(), Some(&error));
        ctrl.toggle_pin_tab(w, tab);
        assert_eq!(notice(&ctrl).as_ref(), Some(&error));
        ctrl.close_tab(w, background);
        assert_eq!(notice(&ctrl), Some(error));
        ctrl.on_webview_navigation_committed(w, tab);
        assert_eq!(notice(&ctrl), None);

        ctrl.on_webview_navigation_failed(w, tab, "NSURLErrorDomain", -1004, None, "");
        ctrl.select_tab(w, other);
        assert_eq!(notice(&ctrl), None);
        ctrl.select_tab(w, tab);
        assert_eq!(notice(&ctrl), None);
    }

    #[test]
    fn shared_windows_keep_independent_views_and_follow_shared_closures() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let original = ctrl.active_tab_id(first).unwrap();
        let fx = ctrl.dispatch_shortcut(first, ShortcutCommand::NewWindow);
        let blank = ctrl.active_tab_id(second).unwrap();
        assert_ne!(original, blank);
        assert_eq!(ctrl.active_tab_id(first), Some(original));
        assert!(fx.contains(&PlatformEffect::FocusAddressBar { window_id: second }));
        assert!(fx.contains(&PlatformEffect::SyncWindowUi { window_id: first }));
        assert!(fx.iter().any(|effect| matches!(
            effect,
            PlatformEffect::SpawnOrRestoreWebView { window_id, plan, .. }
                if *window_id == second && plan.tab_id == blank && plan.url == BLANK_TAB_URL
        )));
        assert!(
            !fx.iter()
                .any(|e| matches!(e, PlatformEffect::DestroyWebViews { .. }))
        );
        ctrl.select_tab(second, original);
        let update = ctrl.on_webview_state_changed(
            first,
            original,
            WebViewStateUpdate {
                title: Some("A"),
                url: None,
                is_loading: true,
                can_go_back: true,
                can_go_forward: false,
            },
        );
        assert!(update.contains(&PlatformEffect::SyncWindowUi { window_id: second }));
        assert_eq!(
            ctrl.active_tab_full_flags(first),
            Some((original, true, false, true))
        );
        assert_eq!(
            ctrl.active_tab_full_flags(second),
            Some((original, false, false, false))
        );
        ctrl.retain_popup_opener(first, original);
        ctrl.select_tab(first, blank);
        let fx = ctrl.open_new_tab(first, None);
        assert!(fx.contains(&PlatformEffect::DestroyWebViews {
            window_id: first,
            tab_ids: vec![blank]
        }));
        assert!(fx.contains(&PlatformEffect::SyncWindowUi { window_id: second }));
        assert_eq!(ctrl.active_tab_id(second), Some(original));
        let fx = ctrl.close_tab(first, original);
        assert!(fx.contains(&PlatformEffect::DestroyWebViews {
            window_id: second,
            tab_ids: vec![original]
        }));
        assert!(fx.contains(&PlatformEffect::ShowActiveWebView {
            window_id: second,
            tab_id: ctrl.active_tab_id(second).unwrap()
        }));
        let before = ctrl.active_tab_id(second);
        ctrl.handle_window_closed(first);
        assert_eq!(ctrl.active_tab_id(second), before);
        ctrl.open_new_window(Some(second));
        let ws = ctrl.persisted.registry.workspaces()[0].id();
        let fx = ctrl.confirm_delete_workspace(second, ws);
        let fallback = &ctrl.persisted.registry.workspaces()[0];
        assert_eq!(fallback.name(), "Default");
        assert_ne!(fallback.id(), ws);
        assert!(fx.contains(&PlatformEffect::RemoveWebsiteDataStore { workspace_id: ws }));
        for w in [second, WindowId(3)] {
            assert_eq!(ctrl.active_tab_id(w), Some(fallback.active_tab_id()));
            assert!(fx.contains(&PlatformEffect::SwitchWindowWorkspace {
                window_id: w,
                workspace_id: fallback.id()
            }));
        }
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
        assert_eq!(ctrl.live_webview_count(win).unwrap(), 3);
        assert_eq!(ctrl.release_popup_opener(win, a), vec![]);
        assert_eq!(
            ctrl.release_popup_opener(win, a),
            vec![PlatformEffect::DestroyWebViews {
                window_id: win,
                tab_ids: vec![a]
            }]
        );
        assert_eq!(ctrl.live_webview_count(win).unwrap(), 2);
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
            let live_count = ctrl.live_webview_count(win).unwrap();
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

        let create_fx = ctrl.open_new_window(Some(WindowId(1)));
        ctrl.create_and_open_workspace(WindowId(2), "Work", None);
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

        ctrl.select_workspace_from_sheet(WindowId(1), ws_work);
        ctrl.handle_window_closed(WindowId(1));
        let reopen_fx = ctrl.open_new_window(None);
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
            seed_session(&mut ctrl);
            ctrl.open_overlay(win, sheet);
            for cmd in [
                ShortcutCommand::NewWindow,
                ShortcutCommand::NewTab,
                ShortcutCommand::CloseTab,
                ShortcutCommand::CloseWindow,
                ShortcutCommand::FocusAddressBar,
                ShortcutCommand::ReloadTab,
                ShortcutCommand::StopLoading,
                ShortcutCommand::NavigateBack,
                ShortcutCommand::NavigateForward,
                ShortcutCommand::SelectTabSlot(0),
                ShortcutCommand::SelectLastTab,
                ShortcutCommand::OpenWorkspaceSheet,
                ShortcutCommand::VaultPrimaryAction,
            ] {
                let fx = ctrl.dispatch_shortcut(win, cmd);
                assert!(
                    fx.is_empty(),
                    "shortcut {cmd:?} must be blocked while modal sheet {sheet:?} is active"
                );
            }
            assert!(ctrl.vault.is_unlocked() && ctrl.session_store.load().unwrap().is_some());
            assert_eq!(ctrl.sessions[&win].overlay, sheet);
            ctrl.dispatch_shortcut(win, ShortcutCommand::LockVault);
            assert!(!ctrl.vault.is_unlocked(), "{sheet:?}");
            assert!(ctrl.session_store.load().unwrap().is_none(), "{sheet:?}");
            if sheet == ActiveOverlay::VaultManageSheet {
                assert_eq!(ctrl.sessions[&win].overlay, ActiveOverlay::None);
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
        ctrl.open_new_window(Some(owner));
        ctrl.create_and_open_workspace(other, "Personal", None);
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
            "WindowSession Debug must redact pending_two_factor_password"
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

    const TEST_DEVICE: [u8; 16] = [0x11; 16];

    fn seed_session(ctrl: &mut AppController) {
        ctrl.set_session_device_binding(Some(TEST_DEVICE));
        unlock_session(ctrl);
    }

    fn unlock_session(ctrl: &mut AppController) {
        let resume = VaultSessionResumeMaterial::test_resume(ctrl.persisted.vault_device_id);
        let vault = build_shared_two_folder_test_vault(
            &resume.email_lower,
            "master-secret",
            ["https://portal.example.com"; 2],
        );
        ctrl.persisted.bitwarden_email = Some(resume.email_lower.clone());
        ctrl.persist();
        ctrl.install_unlocked(vault, Some(resume));
    }

    #[test]
    fn corrupted_in_memory_user_key_fails_before_refresh_and_deletes_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        c.set_session_device_binding(Some(TEST_DEVICE));
        let mut original = VaultSessionResumeMaterial::test_resume(c.persisted.vault_device_id);
        original.server_url = "http://127.0.0.1:1".into();
        c.persisted.use_custom_server = true;
        c.persisted.custom_server_url = Some(original.server_url.clone());
        c.persisted.bitwarden_email = Some(original.email_lower.clone());
        c.save_session(&original);

        let (id, client, mut resume) = c.start_async_vault_restore().unwrap();
        resume.flip_user_key_bit();
        let outcome = client.refresh_and_sync(&resume);
        assert_eq!(
            outcome.result.as_ref().unwrap_err(),
            &VaultError::Crypto("resume user key integrity check failed".into())
        );
        assert!(outcome.updated_resume.is_none());
        c.finish_async_vault_restore(id, outcome);
        assert!(!c.vault.is_unlocked() && c.session_store.load().unwrap().is_none());
        assert_eq!(c.sessions[&WindowId(1)].overlay, ActiveOverlay::None);

        // Even an authenticated record must agree with the original key commitment.
        let sealed = resume.seal_for_device(&TEST_DEVICE).unwrap();
        assert!(matches!(
            VaultSessionResumeMaterial::open_for_device(&sealed, &TEST_DEVICE),
            Err(VaultError::Crypto(_))
        ));
        c.session_store.save(&sealed).unwrap();
        assert!(c.start_async_vault_restore().is_none());
        assert!(!c.vault.is_unlocked() && c.session_store.load().unwrap().is_none());
        assert_eq!(c.sessions[&WindowId(1)].overlay, ActiveOverlay::None);
    }

    #[test]
    fn session_lifetime_and_disk_separation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        seed_session(&mut c);
        let stored = c.session_store.load().unwrap().unwrap();
        for secret in ["refresh_token", "refresh-secret", "user_key", "AQEBAQ"] {
            assert!(!stored.windows(secret.len()).any(|b| b == secret.as_bytes()));
        }
        let disk = std::fs::read_to_string(&path).unwrap();
        for secret in [
            "master-secret",
            "refresh-secret",
            "AQEBAQ",
            "pw-shared",
            "access_token",
            "refresh_token",
            "master_password",
            "user_key",
        ] {
            assert!(!disk.contains(secret), "leaked {secret}");
        }
        c.set_persist_vault_session(false);
        assert!(
            c.session_store.load().unwrap().is_none()
                && !c.vault.is_unlocked()
                && c.resume_material.is_none()
        );
        assert!(
            !crate::storage::load_state(&path)
                .unwrap()
                .persist_vault_session
        );
        seed_session(&mut c);
        assert!(c.session_store.load().unwrap().is_none() && c.vault.is_unlocked());
        c.set_persist_vault_session(true);
        assert!(c.session_store.load().unwrap().is_some());
        c.open_overlay(WindowId(1), ActiveOverlay::VaultManageSheet);
        c.dispatch_shortcut(WindowId(1), ShortcutCommand::LockVault);
        assert!(
            !c.vault.is_unlocked()
                && c.resume_material.is_none()
                && c.session_store.load().unwrap().is_none()
        );
        seed_session(&mut c);
        c.select_vault_connection_mode(WindowId(1), VaultConnectionMode::Eu);
        assert!(c.session_store.load().unwrap().is_none() && !c.vault.is_unlocked());
        seed_session(&mut c);
        c.begin_vault_unlock(
            WindowId(1),
            BITWARDEN_US_VAULT_URL,
            "other@example.com",
            "new".to_owned(),
        )
        .unwrap();
        assert!(c.session_store.load().unwrap().is_none() && !c.vault.is_unlocked());
    }

    #[test]
    fn missing_device_binding_disables_session_io_and_migration_is_silent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut first = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        first.set_session_device_binding(None);
        unlock_session(&mut first);
        assert!(first.vault.is_unlocked() && first.session_store.load().unwrap().is_none());
        first.set_session_device_binding(Some([1; 16]));
        first.sync_saved_session();
        let blob = first.session_store.load().unwrap().unwrap();
        let mut c = AppController::load_from_disk(path, SystemAppearance::Dark);
        c.bootstrap_initial_window();
        c.session_store = first.session_store;
        c.set_session_device_binding(None);
        assert!(c.start_async_vault_restore().is_none());
        assert_eq!(c.session_store.load().unwrap().unwrap(), blob);
        c.set_session_device_binding(Some([2; 16]));
        assert!(c.start_async_vault_restore().is_none());
        assert!(!c.vault.is_unlocked() && c.session_store.load().unwrap().is_none());
        assert_eq!(c.sessions[&WindowId(1)].overlay, ActiveOverlay::None);
        assert!(!c.is_vault_unlock_in_progress());
    }

    #[test]
    fn restore_rejects_mismatched_account_server_and_device_before_network_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut first = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        seed_session(&mut first);
        let bytes = first.session_store.load().unwrap().unwrap();
        for mismatch in ["email", "server", "device"] {
            let mut c = AppController::load_from_disk(path.clone(), SystemAppearance::Dark);
            c.set_session_device_binding(Some(TEST_DEVICE));
            c.session_store.save(&bytes).unwrap();
            match mismatch {
                "email" => c.persisted.bitwarden_email = Some("bob@example.com".into()),
                "server" => c.persisted.bitwarden_region = BitwardenRegion::Eu,
                _ => c.persisted.vault_device_id = Uuid::new_v4(),
            }
            assert!(
                c.start_async_vault_restore().is_none()
                    && c.session_store.load().unwrap().is_none(),
                "rejected {mismatch}"
            );
        }
    }

    #[test]
    fn silent_restore_handles_offline_revocation_corruption_success_and_late_completion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut first = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        seed_session(&mut first);
        let mut c = AppController::load_from_disk(path, SystemAppearance::Dark);
        c.session_store = first.session_store;
        c.set_session_device_binding(Some(TEST_DEVICE));
        c.bootstrap_initial_window();
        let (id, _, resume) = c.start_async_vault_restore().unwrap();
        c.finish_async_vault_restore(
            id,
            VaultRestoreOutcome {
                result: Err(VaultError::Network("offline".into())),
                updated_resume: None,
            },
        );
        assert!(!c.vault.is_unlocked() && c.sessions[&WindowId(1)].overlay == ActiveOverlay::None);
        let (id, _, _) = c.start_async_vault_restore().unwrap();
        c.finish_async_vault_restore(
            id,
            VaultRestoreOutcome {
                result: Err(VaultError::SessionExpired),
                updated_resume: None,
            },
        );
        assert!(
            c.session_store.load().unwrap().is_none()
                && c.sessions[&WindowId(1)].overlay == ActiveOverlay::None
        );
        c.session_store.save(b"broken").unwrap();
        assert!(
            c.start_async_vault_restore().is_none() && c.session_store.load().unwrap().is_none()
        );
        c.save_session(&resume);
        let result = || VaultRestoreOutcome {
            result: Ok(build_shared_two_folder_test_vault(
                "alice@example.com",
                "master-secret",
                ["https://portal.example.com"; 2],
            )),
            updated_resume: Some(resume.clone()),
        };
        let (id, _, _) = c.start_async_vault_restore().unwrap();
        let effects = c.finish_async_vault_restore(id, result());
        assert!(c.vault.is_unlocked() && c.sessions[&WindowId(1)].overlay == ActiveOverlay::None);
        assert_eq!(
            effects,
            vec![PlatformEffect::SyncWindowUi {
                window_id: WindowId(1)
            }]
        );
        c.vault.lock();
        let (id, _, _) = c.start_async_vault_restore().unwrap();
        c.lock_vault(None);
        c.finish_async_vault_restore(id, result());
        assert!(!c.vault.is_unlocked() && c.session_store.load().unwrap().is_none());
    }

    fn build_shared_two_folder_test_vault(
        email: &str,
        pw: &str,
        urls: [&str; 2],
    ) -> VaultwardenVault {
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
            |id: &str, folder_id: &str, title: &str, user: &str, base_iv: u8, url: &str| {
                SyncCipher {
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
                            uri: Some(enc(url, base_iv + 3)),
                            match_mode: Some(1),
                        }]),
                    }),
                }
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
                make_cipher(
                    "c-work",
                    "f-work",
                    "Work Account",
                    "work@example.com",
                    0x10,
                    urls[0],
                ),
                make_cipher(
                    "c-personal",
                    "f-personal",
                    "Personal Account",
                    "personal@example.com",
                    0x20,
                    urls[1],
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
    fn shared_stack_uses_local_page_until_suspended() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let tab = ctrl.active_tab_id(first).unwrap();
        ctrl.submit_address_bar(first, "https://a.example.com/");
        ctrl.create_stack_from_tab(first, tab);
        ctrl.open_new_window(Some(first));
        ctrl.select_tab(second, tab);
        ctrl.on_webview_state_changed(
            first,
            tab,
            WebViewStateUpdate {
                url: Some("https://b.example.com/"),
                title: Some("New page"),
                is_loading: false,
                can_go_back: true,
                can_go_forward: false,
            },
        );
        let vm = ctrl.build_window_view_model(second, 1280., 800.).unwrap();
        assert_eq!(vm.stacks[0].title, "a.example.com");
        assert!(vm.sidebar_rows.iter().any(|row| matches!(row, SidebarRowViewModel::StackHeader {title, ..} if title == "a.example.com")), "Stack header uses the live host");
        for _ in 0..crate::tabs::MAX_LIVE_WEBVIEWS_PER_WINDOW {
            ctrl.open_new_tab(second, None);
        }
        let vm = ctrl.build_window_view_model(second, 1280., 800.).unwrap();
        assert_eq!(vm.stacks[0].title, "b.example.com");
        let row = vm.tabs.iter().find(|t| t.id == tab.to_string()).unwrap();
        assert!(row.is_suspended, "The old page has been evicted");
        assert_eq!(row.url, "https://b.example.com/");
        assert_eq!(row.title, "New page");
    }

    #[test]
    fn suspended_favicon_survives_restart_and_ignores_late_results() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let w = WindowId(1);
        let tab = ctrl.active_tab_id(w).unwrap();
        let url = "https://example.org/";
        ctrl.submit_address_bar(w, url);
        ctrl.on_tab_favicon_png(w, tab, url, &crate::favicon::sample_png([10, 20, 30]));
        let icon = ctrl.build_window_view_model(w, 800., 560.).unwrap().tabs[0]
            .favicon_path
            .clone()
            .unwrap();
        for _ in 0..2 {
            ctrl.open_new_tab(w, None);
        }
        assert!(
            ctrl.on_tab_favicon_png(w, tab, url, &crate::favicon::sample_png([15, 25, 35]))
                .is_empty(),
            "drop late results"
        );
        let mut restarted = AppController::load_from_disk(state, SystemAppearance::Dark);
        restarted.bootstrap_initial_window();
        let vm = restarted.build_window_view_model(w, 800., 560.).unwrap();
        assert!(vm.sidebar_rows.iter().any(|row|matches!(row,SidebarRowViewModel::Tab{tab_id,favicon_path:Some(path),is_suspended:true,..} if tab_id==&tab.to_string() && path==&icon)),"suspended sidebar row shows the saved icon");
        restarted.select_tab(w, tab);
        restarted.on_webview_state_changed(
            w,
            tab,
            WebViewStateUpdate {
                url: Some(BLANK_TAB_URL),
                title: None,
                is_loading: false,
                can_go_back: false,
                can_go_forward: false,
            },
        );
        let vm = restarted.build_window_view_model(w, 800., 560.).unwrap();
        assert_eq!(
            vm.tabs.iter().find(|t| t.is_active).unwrap().favicon_path,
            None
        );
    }

    #[test]
    fn favicon_clear_tracks_live_and_shared_pages() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let tab = ctrl.active_tab_id(first).unwrap();
        let login = "https://example.org/login";
        let missing = "https://example.org/missing-icon";
        let saved_key = || {
            crate::storage::load_state(&state)
                .unwrap()
                .registry
                .workspaces()[0]
                .tabs()
                .tab(tab)
                .unwrap()
                .favicon_key
                .clone()
        };
        let live_key = |ctrl: &AppController, window| {
            ctrl.sessions[&window].live.as_ref().unwrap().views[&tab]
                .favicon_key
                .clone()
        };
        ctrl.submit_address_bar(first, login);
        ctrl.on_tab_favicon_png(first, tab, login, &crate::favicon::sample_png([10, 20, 30]));
        ctrl.open_new_window(Some(first));
        ctrl.select_tab(second, tab);
        ctrl.submit_address_bar(first, missing);
        let key = saved_key().unwrap();
        assert_eq!(
            ctrl.on_tab_favicon_cleared(first, tab, "http://example.org/login"),
            []
        );
        assert_eq!(live_key(&ctrl, first).as_ref(), Some(&key));
        assert!(
            ctrl.on_tab_favicon_cleared(second, tab, login)
                .contains(&PlatformEffect::SyncWindowUi { window_id: second })
        );
        assert_eq!(live_key(&ctrl, second), None);
        assert_eq!(saved_key(), Some(key));
        let effects = ctrl.on_tab_favicon_cleared(first, tab, missing);
        for window in [first, second] {
            assert!(effects.contains(&PlatformEffect::SyncWindowUi { window_id: window }));
        }
        assert_eq!(live_key(&ctrl, first), None);
        assert_eq!(saved_key(), None);
        assert_eq!(ctrl.on_tab_favicon_cleared(first, tab, missing), []);
    }

    #[test]
    fn favicon_follows_live_origin_and_restores_shared_page() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let tab = ctrl.active_tab_id(first).unwrap();
        let a = "http://intranet:5028/";
        let b = "https://example.org/";
        let png = crate::favicon::sample_png([11, 22, 33]);
        let path = |c: &AppController, w| {
            c.build_window_view_model(w, 1280., 800.)
                .unwrap()
                .tabs
                .into_iter()
                .find(|t| t.id == tab.to_string())
                .unwrap()
                .favicon_path
        };
        ctrl.submit_address_bar(first, a);
        ctrl.on_tab_favicon_png(first, tab, "http://intranet:5028/page", &png);
        let first_path = path(&ctrl, first).unwrap();
        ctrl.open_new_window(Some(first));
        ctrl.select_tab(second, tab);
        assert_eq!(path(&ctrl, second).as_ref(), Some(&first_path));
        ctrl.submit_address_bar(first, b);
        assert_eq!(path(&ctrl, first), None);
        assert!(
            ctrl.on_tab_favicon_png(first, tab, a, &png).is_empty(),
            "ignore stale response"
        );
        assert_eq!(path(&ctrl, first), None);
        ctrl.on_tab_favicon_png(first, tab, b, &crate::favicon::sample_png([33, 22, 11]));
        let second_path = path(&ctrl, first).unwrap();
        assert_ne!(second_path, first_path);
        ctrl.on_tab_favicon_png(second, tab, a, &png);
        assert_eq!(path(&ctrl, second), Some(first_path.clone()));
        let restored = crate::storage::load_state(&state).unwrap();
        let ws = &restored.registry.workspaces()[0];
        let key = ws.tabs().tab(tab).unwrap().favicon_key.as_deref().unwrap();
        assert_eq!(
            crate::favicon::resolve_favicon_path(&state, key).unwrap(),
            std::path::PathBuf::from(&second_path)
        );
        ctrl.confirm_delete_workspace(first, ws.id());
        assert!(
            !std::path::Path::new(&first_path).exists()
                && !std::path::Path::new(&second_path).exists(),
            "remove deleted workspace icons"
        );
    }

    #[test]
    fn shared_tab_keeps_window_page_identity_and_url_paired_scroll() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let tab = ctrl.active_tab_id(first).unwrap();
        let urls = ["https://a.example.com/", "https://b.example.com/"];
        ctrl.vault = build_shared_two_folder_test_vault("shared@example.com", "pw", urls);
        let page = |url, title| WebViewStateUpdate {
            url: Some(url),
            title: Some(title),
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        };
        ctrl.on_webview_state_changed(first, tab, page(urls[0], "A"));
        ctrl.open_new_window(Some(first));
        ctrl.select_tab(second, tab);
        ctrl.on_webview_scroll_updated(second, tab, ScrollPosition::new(0., 80.));
        ctrl.submit_address_bar(first, urls[1]);
        let tabs = ctrl.persisted().registry.workspaces()[0].tabs();
        assert_eq!(tabs.tab(tab).unwrap().scroll, ScrollPosition::default());
        assert_eq!(
            ctrl.build_window_view_model(second, 1280., 800.)
                .unwrap()
                .address_text,
            urls[0]
        );
        ctrl.on_webview_state_changed(first, tab, page(urls[1], "B"));
        ctrl.on_webview_scroll_updated(first, tab, ScrollPosition::new(0., 240.));
        ctrl.on_webview_scroll_updated(second, tab, ScrollPosition::new(0., 999.));
        ctrl.flush_pending_save().unwrap();
        let disk = crate::storage::load_state(&ctrl.state_path).unwrap();
        let saved = disk.registry.workspaces()[0].tabs().tab(tab).unwrap();
        assert_eq!(saved.url, urls[1]);
        assert_eq!(saved.title, "B");
        assert_eq!(saved.scroll, ScrollPosition::new(0., 240.));
        ctrl.open_new_tab(second, None);
        let background = ctrl.build_window_view_model(second, 1280., 800.).unwrap();
        assert!(background.sidebar_rows.iter().any(|row| matches!(row,
            SidebarRowViewModel::Tab { tab_id, title, is_active: false, is_suspended: false, .. }
            if tab_id == &tab.to_string() && title == "A"
        )), "Background tab still displays its own live title");
        ctrl.select_tab(second, tab);
        for (win, url, title, cipher) in [
            (first, urls[1], "B", "c-personal"),
            (second, urls[0], "A", "c-work"),
        ] {
            let vm = ctrl.build_window_view_model(win, 1280., 800.).unwrap();
            assert_eq!(vm.address_text, url);
            assert_eq!(vm.window_title, format!("{} — {title}", vm.workspace_name));
            let row = vm.tabs.iter().find(|t| t.is_active).unwrap();
            assert_eq!(row.title, title);
            assert_eq!(row.url, url);
            assert_eq!(vm.candidates.len(), 1);
            assert_eq!(vm.candidates[0].cipher_id, cipher);
            assert_eq!(
                ctrl.trigger_vault_primary_action(win),
                vec![PlatformEffect::RequestLiveUrlForAutofill {
                    window_id: win,
                    tab_id: tab,
                    cipher_id: cipher.into(),
                }]
            );
        }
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

        ctrl.open_new_window(Some(win_work));
        ctrl.create_and_open_workspace(WindowId(2), "Personal", Some("Personal".into()));
        let win_personal = WindowId(2);

        ctrl.submit_address_bar(win_work, "https://portal.example.com/login");
        ctrl.submit_address_bar(win_personal, "https://portal.example.com/login");
        ctrl.open_overlay(win_personal, ActiveOverlay::VaultUnlockSheet);

        let email = "shared@example.com";
        let pw = "shared-master-secret";
        let unlocked_vault =
            build_shared_two_folder_test_vault(email, pw, ["https://portal.example.com/login"; 2]);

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
        assert_eq!(work_vm.vault.badge.as_deref(), Some("2"));
        assert_eq!(personal_vm.vault.badge.as_deref(), Some("2"));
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
        assert_eq!(work_after_lock.vault.badge, None);
        assert!(work_after_lock.candidates.is_empty() && personal_after_lock.candidates.is_empty());
    }

    #[test]
    fn background_stack_navigation_keeps_parent_page_and_controls() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let parent = ctrl.active_tab_id(win).unwrap();
        let url = "https://example.com/hub";
        ctrl.on_webview_state_changed(
            win,
            parent,
            WebViewStateUpdate {
                title: Some("Hub"),
                ..page_update(url, false)
            },
        );
        let scroll = ScrollPosition::new(0., 450.);
        ctrl.on_webview_scroll_updated(win, parent, scroll);
        let before = ctrl.build_window_view_model(win, 1280., 800.).unwrap();
        let effects = ctrl.open_link_in_tab_stack(win, parent, "https://example.com/link");
        let child = effects
            .iter()
            .find_map(|effect| match effect {
                PlatformEffect::SpawnOrRestoreWebView { plan, .. } => Some(plan.tab_id),
                _ => None,
            })
            .unwrap();
        for loading in [true, false] {
            ctrl.on_webview_state_changed(
                win,
                child,
                WebViewStateUpdate {
                    title: Some("Article"),
                    can_go_back: true,
                    ..page_update("https://example.com/article", loading)
                },
            );
            ctrl.on_webview_scroll_updated(win, child, ScrollPosition::new(0., 10.));
            let vm = ctrl.build_window_view_model(win, 1280., 800.).unwrap();
            assert_eq!(vm.tabs[1].title, "Article");
            assert_eq!(vm.tabs[1].url, "https://example.com/article");
            assert_eq!(vm.tabs[0].title, "Hub");
            assert_eq!(vm.tabs[0].url, url);
            assert_eq!(vm.address_text, before.address_text);
            assert_eq!(vm.navigation, before.navigation);
            assert_eq!(
                ctrl.persisted().registry.workspaces()[0]
                    .tabs()
                    .tab(parent)
                    .unwrap()
                    .scroll,
                scroll
            );
        }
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
        assert_eq!(ctrl.on_webview_navigation_committed(win, t_pin), Vec::new());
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
        let effects = ctrl.open_link_in_tab_stack(win, t_doc1, "https://docs.example.com/next");

        let vm_expanded = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(vm_expanded.active_tab_id, t_doc1.to_string());
        assert_eq!(vm_expanded.address_text, "https://docs.example.com/start");
        assert!(effects.iter().any(|effect| matches!(effect,
            PlatformEffect::ShowActiveWebView { tab_id, .. } if *tab_id == t_doc1)));
        assert!(effects.iter().any(|effect| matches!(effect,
            PlatformEffect::SpawnOrRestoreWebView { plan, .. }
                if plan.tab_id.to_string() == vm_expanded.tabs[2].id && !vm_expanded.tabs[2].is_active)));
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
    fn search_settings_sync_only_after_valid_save() {
        use SearchEnginePreset::{Custom, DuckDuckGo, Google};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let (a, b) = (WindowId(1), WindowId(2));
        c.open_new_window(Some(a));
        let settings =
            |c: &AppController, w| c.build_window_view_model(w, 800., 560.).unwrap().settings;
        let check_sync = |effects: Vec<PlatformEffect>| {
            for w in [a, b] {
                assert!(
                    effects.iter().any(
                        |e| matches!(e,PlatformEffect::SyncWindowUi{window_id} if *window_id==w)
                    ),
                    "missing window {w:?}"
                );
            }
        };
        check_sync(c.set_search_engine_preset(a, DuckDuckGo));
        c.set_search_engine_preset(a, Custom);
        assert_eq!(settings(&c, a).search_engine_preset, Custom);
        assert_eq!(settings(&c, b).search_engine_preset, DuckDuckGo);
        c.save_custom_search_template(a, "file:///{query}");
        assert!(
            !settings(&c, a).search_error.is_empty(),
            "invalid template needs feedback"
        );
        assert_eq!(
            crate::storage::load_state(&path)
                .unwrap()
                .search_engine_preset,
            DuckDuckGo
        );
        assert!(
            matches!(&c.submit_address_bar(b,"two words")[0],PlatformEffect::WebViewNavigate{url,..} if url=="https://duckduckgo.com/?q=two+words"),
            "unsaved edit must not switch engines"
        );
        check_sync(c.save_custom_search_template(a, " http://localhost/search?q={query} "));
        assert_eq!(settings(&c, b).search_engine_preset, Custom);
        c.save_custom_search_template(a, "invalid");
        assert_eq!(
            crate::storage::load_state(&path)
                .unwrap()
                .effective_search_template(),
            "http://localhost/search?q={query}"
        );
        assert!(
            matches!(&c.submit_address_bar(b,"a & b")[0],PlatformEffect::WebViewNavigate{url,..} if url=="http://localhost/search?q=a+%26+b"),
            "custom query must be encoded"
        );
        check_sync(c.set_search_engine_preset(b, Google));
        assert!(
            settings(&c, a).search_error.is_empty(),
            "switch clears errors"
        );
        assert_eq!(settings(&c, a).search_engine_preset, Google);
        check_sync(c.set_search_engine_preset(a, Custom));
        assert_eq!(
            crate::storage::load_state(&path)
                .unwrap()
                .search_engine_preset,
            Custom
        );
    }

    #[test]
    fn external_links_use_focused_window_and_reopen_last_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = restart(path.clone());
        let w = WindowId(1);
        c.open_new_window(Some(w));
        c.create_and_open_workspace(WindowId(2), "Work", None);
        let work = layout(&c)[1].0;
        c.handle_window_focused(w);
        c.toggle_settings_pane(w);
        let second = layout(&c)[1];
        let fx = c.open_external_url("https://example.com/a");
        assert!(
            fx.contains(&PlatformEffect::ActivateWindow { window_id: w }),
            "activate focused"
        );
        assert!(!c.sessions[&w].settings_open, "close settings");
        assert_eq!(layout(&c)[1], second);
        assert_eq!(
            c.build_window_view_model(w, 800., 560.)
                .unwrap()
                .address_text,
            "https://example.com/a"
        );
        c.handle_window_closed(w);
        c.handle_window_closed(WindowId(2));
        let urls = ["http://example.com/b", "https://example.com/c"];
        for url in urls {
            let fx = c.open_external_url(url);
            assert_eq!(c.open_window_ids(), [WindowId(3)]);
            assert_eq!(c.focused_window, Some(WindowId(3)));
            assert!(
                fx.contains(&PlatformEffect::ActivateWindow {
                    window_id: WindowId(3)
                }),
                "activate reopened"
            );
        }
        let restored = restart(path);
        assert_eq!(layout(&restored)[0].0, work);
        let tabs = restored.persisted.registry.workspace(work).unwrap().tabs();
        assert_eq!(tabs.active_tab().url, urls[1]);
        assert!(
            tabs.tabs()
                .iter()
                .map(|t| t.url.as_str())
                .collect::<Vec<_>>()
                .ends_with(&urls),
            "ordered batch"
        );
    }

    #[test]
    fn external_links_recover_from_stale_window_and_workspace_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut c = restart(path.clone());
        let first = WindowId(1);
        let home = layout(&c)[0].0;
        c.open_new_window(Some(first));
        let second = WindowId(2);
        c.create_and_open_workspace(second, "Work", None);
        let work = layout(&c)[1].0;
        c.focused_window = Some(WindowId(99));
        let url = "https://example.com/path";
        assert!(
            c.open_external_url(url)
                .contains(&PlatformEffect::ActivateWindow { window_id: first }),
            "activate first remaining window"
        );
        assert!(
            crate::storage::load_state(&path).unwrap().open_windows[0].focused,
            "persist fallback focus"
        );
        c.handle_window_closed(first);
        c.handle_window_closed(second);
        c.last_workspace = Some(Uuid::nil());
        c.open_external_url(url);
        assert_eq!(layout(&c)[0].0, work);
        c.handle_window_closed(WindowId(3));
        c.last_workspace = None;
        c.persisted.last_workspace_id = Some(Uuid::nil());
        c.open_external_url(url);
        assert_eq!(layout(&c)[0].0, home);
    }

    #[test]
    fn invalid_external_links_leave_settings_and_storage_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = restart(dir.path().join("state.json"));
        let w = WindowId(1);
        c.toggle_settings_pane(w);
        let before = serde_json::to_value(&c.persisted).unwrap();
        for url in [
            "javascript:void(0)",
            "file:///tmp/a",
            "data:,x",
            "blob:https://example.com/a",
            "about:blank",
            "",
            "https://",
            "example.com",
        ] {
            assert!(c.open_external_url(url).is_empty(), "{url}");
            assert!(c.sessions[&w].settings_open, "keep settings");
            assert_eq!(serde_json::to_value(&c.persisted).unwrap(), before);
        }
    }

    #[test]
    fn default_browser_request_lifecycle() {
        use DefaultBrowserState::{Default, NotDefault, Unavailable};
        let dir = tempfile::tempdir().unwrap();
        let mut c = restart(dir.path().join("state.json"));
        let w = WindowId(1);
        c.open_new_window(Some(w));
        for state in [Unavailable, Default] {
            c.set_default_browser_state(state);
            assert!(
                c.request_set_default_browser(w).is_empty(),
                "no request for {state:?}"
            );
        }
        assert_eq!(
            c.set_default_browser_state(NotDefault),
            c.sync_all_windows_effects()
        );
        assert!(
            c.set_default_browser_state(NotDefault).is_empty(),
            "unchanged"
        );
        for (state, error) in [
            (NotDefault, Some("失敗".to_owned())),
            (NotDefault, None),
            (Default, None),
        ] {
            let fx = c.request_set_default_browser(w);
            assert!(
                fx.contains(&PlatformEffect::RequestSetDefaultBrowser),
                "request"
            );
            assert!(c.request_set_default_browser(w).is_empty(), "busy");
            let model = c
                .build_window_view_model(WindowId(2), 800., 560.)
                .unwrap()
                .settings;
            assert!(
                model.default_browser.busy && model.default_browser.error.is_empty(),
                "pending"
            );
            assert_eq!(
                c.finish_set_default_browser(state, error.clone()),
                c.sync_all_windows_effects()
            );
            assert!(!c.update.default_browser.busy, "finished");
            assert_eq!(c.update.default_browser.state, state);
            assert_eq!(c.update.default_browser.error, error.unwrap_or_default());
        }
        c.finish_set_default_browser(NotDefault, Some("失敗".into()));
        c.set_default_browser_state(Default);
        assert!(
            c.update.default_browser.error.is_empty(),
            "discard stale error"
        );
    }

    #[test]
    fn settings_navigation_and_update() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        c.bootstrap_initial_window();
        let w = WindowId(1);
        c.open_new_window(Some(w));
        c.create_and_open_workspace(WindowId(2), "Work", None);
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
            vm(&c, w).settings.update_primary && vm(&c, w).vault.tier == "quiet",
            "only update primary"
        );
        c.open_overlay(w, ActiveOverlay::WorkspaceSheet);
        assert!(
            !vm(&c, w).settings.update_primary && vm(&c, w).vault.tier == "quiet",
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
        let resolved_arg = std::path::Path::new(&args[1]);
        assert!(
            resolved_arg.is_absolute() && resolved_arg.ends_with("profiles/custom-state.json"),
            "absolutizes relative custom state path for self-update relaunch"
        );
    }

    #[test]
    fn rejected_peer_operations_preserve_the_last_selection() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        ctrl.open_new_window(Some(first));
        let blank = ctrl.active_tab_id(second).unwrap();
        assert!(ctrl.adopt_popup_from(first, Some(blank), None).is_none());
        assert_eq!(
            ctrl.persisted.registry.workspaces()[0].active_tab_id(),
            blank
        );
        ctrl.on_webview_scroll_updated(first, blank, ScrollPosition::new(10., 10.));
        assert_eq!(
            ctrl.persisted.registry.workspaces()[0]
                .tabs()
                .active_tab()
                .scroll,
            ScrollPosition::default()
        );
    }

    #[test]
    fn closing_peer_active_tab_saves_reconciled_selection_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = restart(path.clone());
        let first = WindowId(1);
        let peer = WindowId(2);
        ctrl.open_new_window(Some(first));
        let removed = ctrl.active_tab_id(peer).unwrap();
        ctrl.close_tab(first, removed);
        let saved = crate::storage::load_state(&path).unwrap();
        assert_ne!(ctrl.active_tab_id(peer), Some(removed));
        assert_eq!(
            saved.open_windows[1].active_tab_id,
            ctrl.active_tab_id(peer)
        );
    }

    #[test]
    fn reorder_drop_slots_follow_visible_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let window = WindowId(1);
        let id = ctrl
            .persisted
            .registry
            .workspace_for_window(window)
            .unwrap();
        let manager = ctrl
            .persisted
            .registry
            .workspace_mut(id)
            .unwrap()
            .tabs_mut();
        let pin1 = manager.active_tab_id();
        manager.pin_tab(pin1).unwrap();
        let [tab_a, tab_b, tab_d] = std::array::from_fn(|_| manager.open_blank_tab().active_tab_id);
        let stack = manager.create_stack_from_tab(tab_b, None).unwrap();
        manager.move_tab_to_stack(tab_d, stack).unwrap();
        let check = |ctrl: &AppController, tab, y, index, stack, x, line| {
            let drop = ctrl.preview_tab_drop(window, tab, 1100., 700., y).unwrap();
            assert_eq!(
                (drop.target_index, drop.target_stack_id, drop.indicator_rect),
                (
                    index,
                    stack,
                    SerializedRect {
                        x,
                        y: line,
                        width: 217. - x,
                        height: 2.
                    }
                ),
                "cursor {y}"
            );
        };
        check(&ctrl, pin1, -1., 0, None, 6., 5.);
        check(&ctrl, pin1, 200., 1, None, 6., 41.);
        check(&ctrl, tab_a, 20., 1, None, 6., 50.);
        check(&ctrl, tab_a, 103., 2, None, 6., 86.);
        check(&ctrl, tab_a, 104., 2, Some(stack), 18., 120.);
        check(&ctrl, tab_a, 139., 3, Some(stack), 18., 156.);
        check(&ctrl, tab_a, 190., 4, Some(stack), 18., 192.);
        check(&ctrl, tab_b, 204., 4, None, 6., 192.);
        let drop = ctrl
            .preview_stack_drop(window, stack, 1100., 700., 10.)
            .unwrap();
        assert_eq!(
            (drop.target_index, drop.indicator_rect),
            (
                1,
                SerializedRect {
                    x: 6.,
                    y: 50.,
                    width: 211.,
                    height: 2.
                }
            )
        );
        assert_eq!(ctrl.reorder_tab(window, tab_b, 3, Some(stack)), vec![]);
        ctrl.toggle_stack_collapsed(window, stack);
        check(&ctrl, tab_a, 103., 2, None, 6., 86.);
        check(&ctrl, tab_a, 104., 4, None, 6., 120.);
        ctrl.toggle_stack_collapsed(window, stack);
        ctrl.move_stack_by_step(window, stack, -1);
        check(&ctrl, tab_a, 156., 3, Some(stack), 18., 156.);
        check(&ctrl, tab_a, 158., 3, None, 6., 156.);
        ctrl.reorder_stack(window, stack, 4);
        ctrl.move_tab_by_step(window, tab_a, 1);
        assert_eq!(
            ctrl.persisted
                .registry
                .workspace(id)
                .unwrap()
                .tabs()
                .tab(tab_a)
                .unwrap()
                .stack_id,
            Some(stack)
        );
    }

    #[test]
    fn stack_cleanup_is_window_local_even_when_triggered_by_a_peer() {
        for action in 0..6 {
            let dir = tempfile::tempdir().unwrap();
            let mut c =
                AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
            c.bootstrap_initial_window();
            let (first, peer) = (WindowId(1), WindowId(2));
            let parent = c.active_tab_id(first).unwrap();
            c.open_new_window(Some(first));
            let outside = c.active_tab_id(peer).unwrap();
            for _ in 0..3 {
                c.open_link_in_tab_stack(first, parent, "https://example.com/");
            }
            let tabs = c.persisted.registry.workspaces()[0].tabs();
            let stack = tabs.stacks()[0].id;
            let child = tabs.tabs()[1].id;
            let siblings = [tabs.tabs()[2].id, tabs.tabs()[3].id];
            c.select_tab(first, child);
            assert_eq!(c.effective_live_webview_limit(first), Some(16));
            assert_eq!(c.effective_live_webview_limit(peer), Some(2));
            assert_eq!(c.live_webview_count(first), Some(4));
            let before = c.live_webview_count(peer).unwrap();
            assert!(before <= 2);
            let effects = match action {
                0 => c.toggle_stack_collapsed(first, stack),
                1 => c.ungroup_stack(first, stack),
                2 => c.remove_tab_from_stack(peer, child),
                3 => c.pin_tab(peer, child),
                4 => c.close_tab(peer, child),
                _ => c.reorder_tab(peer, child, 4, None),
            };
            for window_id in [first, peer] {
                assert!(
                    effects.contains(&PlatformEffect::SyncWindowUi { window_id }),
                    "sync both windows"
                );
            }
            assert_eq!(c.live_webview_count(first), Some(2));
            assert_eq!(c.live_webview_count(peer), Some(before));
            assert_eq!(c.active_tab_id(peer), Some(outside));
            assert_eq!(c.effective_live_webview_limit(first), Some(2));
            let mut expected = siblings.to_vec();
            if action == 4 {
                expected.insert(0, child);
                assert_eq!(c.active_tab_id(first), Some(outside));
            }
            assert!(effects.contains(&PlatformEffect::DestroyWebViews {
                window_id: first,
                tab_ids: expected,
            }));
            assert!(!effects.iter().any(|effect| matches!(
                effect, PlatformEffect::DestroyWebViews { window_id, .. } if *window_id == peer
            )));
        }
    }

    #[test]
    fn closing_shared_stack_restores_both_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let (first, second) = (WindowId(1), WindowId(2));
        let original = ctrl.active_tab_id(first).unwrap();
        ctrl.open_new_window(Some(first));
        let blank = ctrl.active_tab_id(second).unwrap();
        let synced = PlatformEffect::SyncWindowUi { window_id: second };
        assert!(
            ctrl.create_stack_from_tab(first, original)
                .contains(&synced)
        );
        let stack = ctrl.persisted.registry.workspaces()[0].tabs().stacks()[0].id;
        assert!(
            ctrl.move_tab_to_stack(first, blank, stack)
                .contains(&synced)
        );
        assert!(ctrl.toggle_stack_collapsed(first, stack).contains(&synced));
        let effects = ctrl.close_stack_tabs(first, stack);
        let replacement = ctrl.active_tab_id(first).unwrap();
        assert_ne!(replacement, original);
        assert_ne!(replacement, blank);
        let saved = crate::storage::load_state(&ctrl.state_path).unwrap();
        assert_eq!(
            saved
                .open_windows
                .iter()
                .map(|w| w.active_tab_id)
                .collect::<Vec<_>>(),
            [Some(replacement); 2]
        );
        for (window_id, removed) in [(first, original), (second, blank)] {
            assert_eq!(ctrl.active_tab_id(window_id), Some(replacement));
            assert!(effects.contains(&PlatformEffect::DestroyWebViews {
                window_id,
                tab_ids: vec![removed]
            }));
            assert!(effects.iter().any(|effect| matches!(
                effect,
                PlatformEffect::SpawnOrRestoreWebView { window_id: id, plan, .. }
                    if *id == window_id && plan.tab_id == replacement
            )));
            assert!(effects.contains(&PlatformEffect::ShowActiveWebView {
                window_id,
                tab_id: replacement
            }));
        }
    }

    #[test]
    fn cascade_uses_the_anchor_even_after_a_peer_moves() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let first = WindowId(1);
        ctrl.handle_window_resized(first, WindowRect::new(100., 100., 900., 700.));
        ctrl.open_new_window(Some(first));
        ctrl.handle_window_resized(WindowId(2), WindowRect::new(300., 300., 900., 700.));
        ctrl.open_new_window(Some(first));
        let rect = ctrl.sessions[&WindowId(3)].window_rect;
        assert_eq!((rect.x, rect.y), (128., 128.));
    }

    fn sample_meta(
        display_uuid: &str,
        screen: WindowRect,
        space_id: u64,
        space_uuid: Option<&str>,
    ) -> WindowDisplayMeta {
        WindowDisplayMeta {
            display_uuid: Some(display_uuid.into()),
            screen_rect: Some(screen),
            space_id: Some(space_id),
            space_uuid: space_uuid.map(str::to_owned),
        }
    }

    #[test]
    fn bootstrap_orders_focused_window_last_and_sets_make_key_only_on_last() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        ctrl.open_new_window(Some(WindowId(1)));
        ctrl.open_new_window(Some(WindowId(1)));

        let primary_screen = WindowRect {
            x: 0.0,
            y: 0.0,
            width: 1440.0,
            height: 900.0,
        };
        let virtual_screen = WindowRect {
            x: 0.0,
            y: -1200.0,
            width: 1920.0,
            height: 1200.0,
        };
        let meta_primary = sample_meta("DISP-PRIMARY", primary_screen, 1, None);
        let meta_virtual_s2 = sample_meta("DISP-VIRTUAL", virtual_screen, 14, Some("SPACE-14"));
        let meta_virtual_s1 = sample_meta("DISP-VIRTUAL", virtual_screen, 13, None);

        ctrl.handle_window_placement_changed(
            WindowId(1),
            WindowRect::new(40.0, 80.0, 1000.0, 700.0),
            meta_primary.clone(),
            false,
        );
        ctrl.handle_window_placement_changed(
            WindowId(2),
            WindowRect::new(0.0, -1200.0, 960.0, 1142.0),
            meta_virtual_s2.clone(),
            false,
        );
        ctrl.handle_window_placement_changed(
            WindowId(3),
            WindowRect::new(960.0, -1200.0, 960.0, 1142.0),
            meta_virtual_s1.clone(),
            false,
        );
        ctrl.handle_window_focused(WindowId(2));
        assert!(ctrl.flush_dirty_state());

        let mut restored = AppController::load_from_disk(path.clone(), SystemAppearance::Dark);
        let created: Vec<_> = restored
            .bootstrap_initial_window()
            .into_iter()
            .filter_map(|e| match e {
                PlatformEffect::CreateWindow {
                    rect,
                    placement,
                    make_key,
                    ..
                } => Some((rect, placement, make_key)),
                _ => None,
            })
            .collect();
        assert_eq!(created.len(), 3);
        assert!(!created[0].2 && !created[1].2 && created[2].2);
        assert_eq!(created[0].1, meta_primary);
        assert_eq!(created[1].1, meta_virtual_s1);
        assert_eq!(created[2].1, meta_virtual_s2);
        assert_eq!(created[2].0, WindowRect::new(0.0, -1200.0, 960.0, 1142.0));

        // Defensive check: even if all persisted windows have focused=true, only the last gets make_key=true.
        for w in &mut restored.persisted.open_windows {
            w.focused = true;
        }
        save_state_atomic(&path, &restored.persisted).unwrap();
        let mut defensive = AppController::load_from_disk(path, SystemAppearance::Dark);
        let make_keys: Vec<_> = defensive
            .bootstrap_initial_window()
            .into_iter()
            .filter_map(|e| match e {
                PlatformEffect::CreateWindow { make_key, .. } => Some(make_key),
                _ => None,
            })
            .collect();
        assert_eq!(make_keys, [false, false, true]);

        defensive.handle_window_placement_changed(
            WindowId(3),
            WindowRect::new(0.0, -1200.0, 960.0, 1142.0),
            meta_virtual_s1,
            false,
        );
        assert_eq!(defensive.sessions[&WindowId(3)].placement.space_uuid, None);
        assert_eq!(
            defensive.sessions[&WindowId(3)].placement.space_id,
            Some(13)
        );
    }

    #[test]
    fn open_new_window_inherits_anchor_placement_and_cascades_in_anchor_screen() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let virtual_screen = WindowRect {
            x: 0.0,
            y: -1200.0,
            width: 1920.0,
            height: 1200.0,
        };
        let meta = WindowDisplayMeta {
            display_uuid: Some("DISP-VIRTUAL".into()),
            screen_rect: Some(virtual_screen),
            space_id: Some(15),
            space_uuid: Some("SPACE-15".into()),
        };
        ctrl.handle_window_placement_changed(
            WindowId(1),
            WindowRect::new(100.0, -1100.0, 1000.0, 700.0),
            meta.clone(),
            false,
        );

        let effects = ctrl.open_new_window(Some(WindowId(1)));
        let (rect, placement, make_key) = effects
            .into_iter()
            .find_map(|e| match e {
                PlatformEffect::CreateWindow {
                    rect,
                    placement,
                    make_key,
                    ..
                } => Some((rect, placement, make_key)),
                _ => None,
            })
            .expect("expected CreateWindow");
        assert!(make_key);
        assert_eq!(placement, meta);
        assert!(
            rect.y < 0.0 && rect.y >= virtual_screen.y,
            "new window must cascade inside virtual display: {rect:?}"
        );
        assert_eq!((rect.x, rect.y), (128.0, -1072.0));

        // Closing all windows and bootstrapping again uses Workspace fallback display_meta.
        ctrl.handle_window_closed(WindowId(2));
        ctrl.handle_window_closed(WindowId(1));
        let mut reopened =
            AppController::load_from_disk(ctrl.state_path.clone(), SystemAppearance::Dark);
        let fallback_fx = reopened.bootstrap_initial_window();
        let fallback_meta = fallback_fx
            .into_iter()
            .find_map(|e| match e {
                PlatformEffect::CreateWindow {
                    placement,
                    make_key,
                    ..
                } => Some((placement, make_key)),
                _ => None,
            })
            .expect("expected fallback CreateWindow");
        assert_eq!(fallback_meta, (meta, true));
    }

    #[test]
    fn switching_workspace_preserves_window_placement_and_updates_target_workspace_display_meta() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let virtual_screen = WindowRect {
            x: 0.0,
            y: -1200.0,
            width: 1920.0,
            height: 1200.0,
        };
        let meta = sample_meta("DISP-VIRTUAL", virtual_screen, 10, Some("SPACE-10"));
        let rect = WindowRect::new(64.0, -1156.0, 960.0, 720.0);
        ctrl.handle_window_placement_changed(win, rect, meta.clone(), false);

        ctrl.create_and_open_workspace(win, "Work", None);
        let work_id = ctrl.persisted.registry.workspace_for_window(win).unwrap();
        assert_eq!(ctrl.sessions[&win].window_rect, rect);
        assert_eq!(ctrl.sessions[&win].placement, meta);
        assert_eq!(
            ctrl.persisted
                .registry
                .workspace(work_id)
                .unwrap()
                .display_meta(),
            &meta
        );

        let default_id = ctrl.persisted.registry.workspaces()[0].id();
        ctrl.select_workspace_from_sheet(win, default_id);
        assert_eq!(ctrl.sessions[&win].window_rect, rect);
        assert_eq!(ctrl.sessions[&win].placement, meta);
        assert_eq!(
            ctrl.persisted
                .registry
                .workspace(default_id)
                .unwrap()
                .display_meta(),
            &meta
        );

        let saved = crate::storage::load_state(&path).unwrap();
        assert_eq!(saved.open_windows.len(), 1);
        assert_eq!(saved.open_windows[0].window_rect, rect);
        assert_eq!(saved.open_windows[0].placement, meta);
    }

    #[test]
    fn unanchored_new_window_uses_last_key_window_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let first = WindowId(1);
        let original = ctrl.persisted.registry.workspaces()[0].id();
        ctrl.open_new_window(Some(first));
        ctrl.create_and_open_workspace(WindowId(2), "Work", None);
        ctrl.handle_window_focused(first);
        ctrl.open_new_window(None);
        assert_eq!(
            ctrl.persisted.registry.workspace_for_window(WindowId(3)),
            Some(original),
            "unanchored new window inherits last key window workspace"
        );
    }

    #[test]
    fn generator_works_while_locked_and_never_persists_secrets_to_state_json() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path.clone(), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let tab = ctrl.active_tab_id(win).unwrap();
        ctrl.on_webview_state_changed(win, tab, page_update("https://signup.example.com/", false));

        ctrl.open_vault_generator_sheet(win, false);
        let vm = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(
            vm.active_overlay, "vault_manage_sheet",
            "generator opens inside VaultManageSheet even when locked"
        );
        assert_eq!(
            vm.vault_manage.mode, "generator",
            "VaultManageSheet opens in generator mode"
        );
        assert!(
            vm.vault_manage.can_fill_page_password,
            "HTTP(S) tab allows filling generated password into page"
        );
        let gen_pw = vm.vault_manage.generator.generated_password.clone();
        assert_eq!(gen_pw.len(), 20, "default generated password length is 20");

        let fill_fx = ctrl.generate_and_fill_context_password(win);
        assert!(
            fill_fx.iter().any(|fx| matches!(
                fx,
                PlatformEffect::FillGeneratedPassword {
                    use_context_target: true,
                    copy_to_clipboard: true,
                    ..
                }
            )),
            "context menu generate-and-fill emits FillGeneratedPassword effect"
        );

        ctrl.persist();
        let disk = std::fs::read_to_string(&state_path).unwrap();
        assert!(
            !disk.contains(&gen_pw),
            "generated password must never be written to state.json"
        );

        ctrl.lock_vault(Some(win));
        assert!(
            ctrl.sessions[&win]
                .vault_manage
                .generated_password
                .is_none(),
            "lock_vault clears in-memory generated password"
        );
    }

    #[test]
    fn local_mcp_settings_update_persist_and_surface_in_settings_view_model() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::load_from_disk(state_path.clone(), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        let ws_id = ctrl
            .persisted()
            .registry
            .workspace_for_window(win)
            .expect("workspace for window");

        let vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("initial view model");
        assert!(
            vm.settings.mcp.workspace_mcp_allowed,
            "workspace_mcp_allowed defaults to true in settings view model"
        );
        assert_eq!(
            vm.settings.mcp.mcp_allowed_vault_folders,
            vec!["AI".to_owned()],
            "mcp_allowed_vault_folders defaults to [\"AI\"]"
        );
        assert_eq!(
            vm.settings.mcp.mcp_allowed_vault_folders_text, "AI",
            "mcp_allowed_vault_folders_text joins folder list"
        );

        let _ = ctrl
            .set_workspace_mcp_allowed(ws_id, false)
            .expect("disable workspace mcp");
        let _ = ctrl
            .configure_workspace(ws_id, "Renamed", Some("Work".into()))
            .expect("configure workspace preserves mcp_allowed");
        assert!(
            !ctrl
                .persisted()
                .registry
                .workspace(ws_id)
                .expect("workspace exists")
                .is_mcp_allowed(),
            "configure_workspace preserves existing mcp_allowed flag"
        );

        let _ = ctrl
            .configure_workspace_with_mcp(ws_id, "Agent", Some("AI".into()), true)
            .expect("re-enable workspace mcp");
        let _ = ctrl.set_mcp_allowed_vault_folders(vec![
            " AI ".to_owned(),
            "Automation".to_owned(),
            "AI".to_owned(),
            String::new(),
        ]);

        let updated_vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("updated view model");
        assert!(
            updated_vm.settings.mcp.workspace_mcp_allowed,
            "updated workspace_mcp_allowed reflected in settings"
        );
        assert_eq!(
            updated_vm.settings.mcp.mcp_allowed_vault_folders,
            vec!["AI".to_owned(), "Automation".to_owned()],
            "updated mcp_allowed_vault_folders normalized and reflected"
        );
        assert_eq!(
            updated_vm.settings.mcp.mcp_allowed_vault_folders_text, "AI, Automation",
            "updated mcp_allowed_vault_folders_text joined with comma-space"
        );
        let settings_json = serde_json::to_value(&updated_vm.settings).expect("settings json");
        assert_eq!(
            settings_json["workspace_mcp_allowed"], true,
            "workspace_mcp_allowed serializes as top-level settings key"
        );
        assert_eq!(
            settings_json["mcp_allowed_vault_folders_text"], "AI, Automation",
            "mcp_allowed_vault_folders_text serializes as top-level settings key"
        );

        let reloaded = crate::storage::load_state(&state_path).expect("reload persisted state");
        assert_eq!(
            reloaded.mcp_allowed_vault_folders,
            vec!["AI".to_owned(), "Automation".to_owned()],
            "mcp_allowed_vault_folders persisted to disk"
        );
    }

    fn synced_workspace_fixture(
        ws_id: Uuid,
        tabs: Vec<(TabId, &str, &str)>,
        active: TabId,
    ) -> crate::workspace::Workspace {
        let virtual_tabs = tabs
            .into_iter()
            .enumerate()
            .map(|(idx, (id, url, title))| {
                crate::tabs::VirtualTab::from_synced(
                    id,
                    url.to_owned(),
                    title.to_owned(),
                    false,
                    None,
                    u64::try_from(idx + 1).unwrap_or(1),
                )
            })
            .collect();
        let mgr = crate::tabs::TabManager::from_synced(virtual_tabs, vec![], active)
            .expect("synced tab manager");
        crate::workspace::Workspace::from_synced(ws_id, "Synced", Some("Work".into()), mgr)
            .expect("synced workspace")
    }

    #[test]
    fn workspace_sync_outcome_reconciles_deleted_workspaces_and_live_tab_urls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("state.json");
        let mut ctrl = AppController::new_in_memory(state_path, SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        let old_ws_id = ctrl
            .persisted()
            .registry
            .workspace_for_window(win)
            .expect("initial workspace");

        let new_ws_id = Uuid::new_v4();
        let tab_a = TabId::new();
        let tab_b = TabId::new();
        let ws = synced_workspace_fixture(
            new_ws_id,
            vec![
                (tab_a, "https://example.com/one", "One"),
                (tab_b, "https://example.com/two", "Two"),
            ],
            tab_a,
        );

        let fx1 = ctrl.apply_workspace_sync_outcome(crate::workspace_sync::SyncOutcome {
            revision: 2,
            updated_at: None,
            workspaces: vec![ws],
            known_ids: vec![new_ws_id],
            pushed: false,
            conflict_resolved: false,
            unsupported: false,
        });
        assert_eq!(
            ctrl.persisted().registry.workspace_for_window(win),
            Some(new_ws_id),
            "open window rebounds to surviving workspace"
        );
        assert!(
            fx1.iter().any(|e| matches!(
                e,
                PlatformEffect::RemoveWebsiteDataStore { workspace_id } if *workspace_id == old_ws_id
            )),
            "removed workspace emits RemoveWebsiteDataStore"
        );
        assert!(
            fx1.iter().any(|e| matches!(
                e,
                PlatformEffect::SwitchWindowWorkspace { window_id, workspace_id }
                    if *window_id == win && *workspace_id == new_ws_id
            )),
            "rebound window emits SwitchWindowWorkspace"
        );

        let updated_ws = synced_workspace_fixture(
            new_ws_id,
            vec![(tab_a, "https://example.com/updated", "Updated")],
            tab_a,
        );
        let fx2 = ctrl.apply_workspace_sync_outcome(crate::workspace_sync::SyncOutcome {
            revision: 3,
            updated_at: None,
            workspaces: vec![updated_ws],
            known_ids: vec![new_ws_id],
            pushed: false,
            conflict_resolved: false,
            unsupported: false,
        });
        assert!(
            fx2.iter().any(|e| matches!(
                e,
                PlatformEffect::WebViewNavigate { window_id, tab_id, url }
                    if *window_id == win && *tab_id == tab_a && url == "https://example.com/updated"
            )),
            "live tab URL change emits WebViewNavigate"
        );
    }

    fn remote_login_summary_fixture(id: &str, url: &str) -> RemoteLoginSessionSummary {
        RemoteLoginSessionSummary {
            session_id: id.to_owned(),
            status: SessionStatus::Active,
            workspace_id: Uuid::new_v4().to_string(),
            workspace_name: "Dev Remote".to_owned(),
            tab_id: TabId::new().to_string(),
            url: url.to_owned(),
            title: "Sign in".to_owned(),
            reason: "Passkey / 2FA needed".to_owned(),
            viewport_width: 1280,
            viewport_height: 800,
            tabs: vec![RemoteTabSummary {
                id: TabId::new().to_string(),
                url: url.to_owned(),
                title: "Sign in".to_owned(),
                is_active: true,
            }],
            frame_seq: 1,
            has_frame: false,
            viewer_connected: false,
            created_at: "2027-01-01T00:00:00Z".to_owned(),
            expires_at: "2027-01-01T00:15:00Z".to_owned(),
            dom_state: None,
        }
    }

    #[test]
    fn remote_login_bell_excludes_self_hosted_and_opens_single_pending_directly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        let ws_id = ctrl
            .persisted()
            .registry
            .workspace_for_window(win)
            .expect("workspace");
        ctrl.set_sync_url_for_admin(Some("http://127.0.0.1:9999".to_owned()))
            .expect("set sync url");
        ctrl.register_hosted_remote_login_session("self-hosted", ws_id);

        ctrl.apply_remote_login_viewer_event(ViewerWorkerEvent::SessionsListed {
            result: Ok(vec![
                remote_login_summary_fixture("self-hosted", "https://example.com/a"),
                remote_login_summary_fixture("other-1", "https://example.com/login"),
            ]),
        });
        let vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("view model");
        assert_eq!(
            vm.remote_login.pending_count, 1,
            "self-hosted session must be excluded from pending count"
        );
        assert_eq!(
            vm.remote_login.badge.as_deref(),
            Some("1"),
            "bell badge should show 1"
        );
        assert_eq!(
            vm.remote_login.tier, "secondary",
            "bell button should elevate to secondary when pending >= 1"
        );

        let _ = ctrl.trigger_remote_login_bell(win);
        let vm_open = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("view model");
        let pane = vm_open
            .remote_login_pane
            .expect("clicking bell with 1 pending opens in-app pane directly");
        assert_eq!(
            pane.session_id, "other-1",
            "opened pane targets the pending session"
        );
        assert!(
            pane.complete_primary,
            "complete button is primary when no modal overlay is active"
        );

        // Escape / dismiss_overlay closes the remote login pane without adding tabs.
        let _ = ctrl.dismiss_overlay(win);
        let vm_closed = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("view model");
        assert!(
            vm_closed.remote_login_pane.is_none(),
            "dismiss_overlay should close the remote login pane"
        );
    }

    #[test]
    fn remote_login_vault_insert_action_allows_non_ai_folders_and_checks_origin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        ctrl.set_sync_url_for_admin(Some("http://127.0.0.1:9999".to_owned()))
            .expect("set sync url");
        ctrl.vault = build_shared_two_folder_test_vault(
            "owner@example.com",
            "master-pass",
            [
                "https://work.example.com/login",
                "https://example.com/login",
            ],
        );

        ctrl.apply_remote_login_viewer_event(ViewerWorkerEvent::SessionsListed {
            result: Ok(vec![remote_login_summary_fixture(
                "rl-vault",
                "https://example.com/login",
            )]),
        });
        let _ = ctrl.open_remote_login_session(win, "rl-vault");

        let vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("view model");
        let pane = vm.remote_login_pane.expect("pane open");
        assert_eq!(
            pane.vault_candidates.len(),
            1,
            "human operator pane includes matching candidates outside AI folder"
        );

        let user_act = ctrl
            .build_remote_login_vault_insert_action(win, "c-personal", VaultCopyField::Username)
            .expect("username insert action");
        assert_eq!(
            user_act,
            RemoteInputAction::InsertText {
                text: "personal@example.com".to_owned(),
                submit: false,
            },
            "username action uses InsertText"
        );
        let pass_act = ctrl
            .build_remote_login_vault_insert_action(win, "c-personal", VaultCopyField::Password)
            .expect("password insert action");
        assert_eq!(
            pass_act,
            RemoteInputAction::InsertText {
                text: "pw-shared".to_owned(),
                submit: false,
            },
            "password action uses InsertText"
        );
        assert!(
            ctrl.build_remote_login_vault_insert_action(win, "c-work", VaultCopyField::Username)
                .is_err(),
            "mismatched origin cipher must be rejected"
        );
        let _ = ctrl.close_remote_login_pane(win);
    }

    #[test]
    fn active_hosted_remote_login_protects_workspace_tabs_from_sync_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        let ws_id = ctrl
            .persisted()
            .registry
            .workspace_for_window(win)
            .expect("workspace");
        let tab_id = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .expect("ws")
            .tabs()
            .active_tab_id();
        let _ = ctrl.submit_address_bar(win, "https://example.com/live-login-step2");
        ctrl.register_hosted_remote_login_session("host-sess-1", ws_id);

        let stale_ws = synced_workspace_fixture(
            ws_id,
            vec![(tab_id, "https://example.com/stale-old-page", "Stale")],
            tab_id,
        );
        let fx_protected = ctrl.apply_workspace_sync_outcome(crate::workspace_sync::SyncOutcome {
            revision: 10,
            updated_at: None,
            workspaces: vec![stale_ws.clone()],
            known_ids: vec![ws_id],
            pushed: false,
            conflict_resolved: false,
            unsupported: false,
        });
        assert!(
            !fx_protected
                .iter()
                .any(|e| matches!(e, PlatformEffect::WebViewNavigate { .. })),
            "protected workspace must not emit WebViewNavigate from stale sync"
        );
        let current_url = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .expect("ws")
            .tabs()
            .tab(tab_id)
            .expect("tab")
            .url
            .clone();
        assert_eq!(
            current_url, "https://example.com/live-login-step2",
            "protected workspace tab URL must remain untouched during active relay"
        );

        let _ = ctrl.unregister_hosted_remote_login_session("host-sess-1", false);
        assert!(
            !ctrl.is_workspace_protected_by_remote_login(ws_id),
            "workspace protection is lifted after relay finishes"
        );
        let fx_after = ctrl.apply_workspace_sync_outcome(crate::workspace_sync::SyncOutcome {
            revision: 11,
            updated_at: None,
            workspaces: vec![stale_ws],
            known_ids: vec![ws_id],
            pushed: false,
            conflict_resolved: false,
            unsupported: false,
        });
        assert!(
            fx_after.iter().any(|e| matches!(
                e,
                PlatformEffect::WebViewNavigate { url, .. } if url == "https://example.com/stale-old-page"
            )),
            "once unprotected, normal workspace sync applies again"
        );
    }

    fn build_oauth_popup_test_vault(
        email: &str,
        pw: &str,
        oauth_candidate_count: usize,
    ) -> VaultwardenVault {
        use crate::vaultwarden::{
            KdfConfig, SymmetricKey, SyncCipher, SyncFolder, SyncLogin, SyncPayload, SyncProfile,
            SyncUri, derive_master_key, stretch_master_key,
        };

        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
        let master_key = derive_master_key(pw, email, kdf).unwrap();
        let user_key = SymmetricKey::xaes256_gcm([0x31; 16], [0x42; 32]);
        let enc_user_key = crate::vaultwarden::encrypt_type2(
            &user_key.to_encoded_bytes(),
            &[0x05; 16],
            &stretch_master_key(&master_key),
        )
        .unwrap();
        let enc = |s: &str, iv: u8| {
            crate::vaultwarden::encrypt_cose_type7_utf8(s, &[iv; 24], &user_key).unwrap()
        };
        let make =
            |id: String, folder: &str, name: &str, user: &str, url: &str, totp: bool, iv: u8| {
                SyncCipher {
                id,
                cipher_type: 1,
                folder_id: Some(folder.into()),
                name: Some(enc(name, iv)),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(enc(user, iv.wrapping_add(1))),
                    password: Some(enc("oauth-secret", iv.wrapping_add(2))),
                    totp: totp.then(|| {
                        enc(
                            "otpauth://totp/OAuth:work?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
                            iv.wrapping_add(3),
                        )
                    }),
                    uris: Some(vec![SyncUri {
                        uri: Some(enc(url, iv.wrapping_add(4))),
                        match_mode: Some(1),
                    }]),
                }),
            }
            };
        let mut ciphers = vec![make(
            "cipher-parent-app".into(),
            "f-work",
            "Parent App Account",
            "parent@app.example.net",
            "https://app.example.net/login",
            false,
            0x10,
        )];
        for idx in 0..oauth_candidate_count {
            let is_work = idx == 1;
            let iv = u8::try_from(0x20 + idx * 5).unwrap_or(0x70);
            ciphers.push(make(
                format!("cipher-oauth-{idx}"),
                if is_work { "f-work" } else { "f-personal" },
                &format!("OAuth Account {idx}"),
                &format!("oauth-{idx}@accounts.example.com"),
                "https://accounts.example.com/o/oauth2/auth",
                is_work,
                iv,
            ));
        }
        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u-oauth".into()),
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
            ciphers,
        };
        let mut vault = VaultwardenVault::new();
        vault
            .unlock_from_sync_payload(
                "https://vault.example.com",
                &payload,
                None,
                pw.to_owned(),
                kdf,
            )
            .unwrap();
        vault
    }

    #[test]
    fn popup_vault_view_model_returns_quiet_without_candidates_when_locked() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();

        let vm = ctrl.build_popup_vault_view_model(
            WindowId(1),
            Some("https://accounts.example.com/o/oauth2/auth?client_id=demo"),
        );
        assert!(
            !vm.is_unlocked,
            "locked vault must report is_unlocked=false"
        );
        assert_eq!(vm.tier, "quiet", "locked vault popup control must be quiet");
        assert_eq!(
            vm.badge, None,
            "locked vault popup control must have no badge"
        );
        assert_eq!(
            vm.candidates.len(),
            0,
            "locked vault must not expose candidates"
        );
        assert_eq!(
            vm.tooltip, "Bitwarden 施錠中・解錠（候補 0 件） Cmd+Shift+L",
            "locked popup tooltip matches toolbar resolution"
        );
    }

    #[test]
    fn popup_vault_view_model_handles_uncommitted_blank_and_non_http_urls_when_unlocked() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let resume = VaultSessionResumeMaterial::test_resume(ctrl.persisted.vault_device_id);
        let vault = build_oauth_popup_test_vault(&resume.email_lower, "master-secret", 2);
        ctrl.install_unlocked(vault, Some(resume));

        for non_http in [
            None,
            Some(""),
            Some("   "),
            Some("about:blank"),
            Some("javascript:alert(1)"),
            Some("data:text/html,<h1>hi</h1>"),
            Some("file:///etc/passwd"),
        ] {
            let vm = ctrl.build_popup_vault_view_model(WindowId(1), non_http);
            assert!(vm.is_unlocked, "expected unlocked for {non_http:?}");
            assert_eq!(vm.tier, "secondary", "expected secondary for {non_http:?}");
            assert_eq!(vm.badge, None, "expected no badge for {non_http:?}");
            assert_eq!(
                vm.candidates.len(),
                0,
                "expected zero candidates for {non_http:?}"
            );
            assert_eq!(
                vm.tooltip, "Bitwarden 解錠済み・管理（候補 0 件） Cmd+Shift+L",
                "unexpected tooltip for {non_http:?}"
            );
        }
    }

    #[test]
    fn popup_vault_view_model_isolates_cross_origin_oauth_candidates_and_respects_preferred_folder()
    {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let ws_id = ctrl.persisted.registry.workspace_for_window(win).unwrap();
        ctrl.configure_workspace(ws_id, "Work", Some("Work".into()))
            .unwrap();
        let parent_tab = ctrl.active_tab_id(win).unwrap();
        ctrl.on_webview_state_changed(
            win,
            parent_tab,
            WebViewStateUpdate {
                url: Some("https://app.example.net/login"),
                title: Some("Parent App Login"),
                is_loading: false,
                can_go_back: false,
                can_go_forward: false,
            },
        );

        let resume = VaultSessionResumeMaterial::test_resume(ctrl.persisted.vault_device_id);
        let vault = build_oauth_popup_test_vault(&resume.email_lower, "master-secret", 2);
        ctrl.install_unlocked(vault, Some(resume));

        let parent_vm = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
        assert_eq!(parent_vm.candidates.len(), 1, "parent tab has 1 candidate");
        assert_eq!(
            parent_vm.candidates[0].cipher_id, "cipher-parent-app",
            "parent tab matches app.example.net"
        );

        let popup_vm = ctrl.build_popup_vault_view_model(
            win,
            Some("https://accounts.example.com/o/oauth2/auth?client_id=demo&redirect_uri=https%3A%2F%2Fapp.example.net%2Fcb"),
        );
        assert!(popup_vm.is_unlocked, "popup vm reports unlocked");
        assert_eq!(popup_vm.tier, "secondary", "popup vm tier is secondary");
        assert_eq!(popup_vm.badge.as_deref(), Some("2"), "popup badge is 2");
        assert_eq!(popup_vm.candidates.len(), 2, "popup resolves 2 candidates");
        assert!(
            popup_vm
                .candidates
                .iter()
                .all(|c| c.cipher_id != "cipher-parent-app"),
            "parent tab origin candidates must never leak into cross-origin OAuth popup"
        );
        assert_eq!(
            popup_vm.candidates[0].cipher_id, "cipher-oauth-1",
            "preferred Work folder candidate ranked first"
        );
        assert!(
            popup_vm.candidates[0].preferred_folder_matched
                && popup_vm.candidates[0].is_recommended_primary
                && popup_vm.candidates[0].capabilities.has_totp,
            "first candidate carries preferred, primary, and TOTP flags"
        );
        assert_eq!(
            popup_vm.candidates[1].cipher_id, "cipher-oauth-0",
            "non-preferred candidate ranked second"
        );
        assert!(
            !popup_vm.candidates[1].preferred_folder_matched
                && !popup_vm.candidates[1].is_recommended_primary,
            "second candidate is neither preferred nor primary"
        );
    }

    #[test]
    fn popup_vault_view_model_handles_unmatched_origin_and_unknown_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let ws_id = ctrl.persisted.registry.workspace_for_window(win).unwrap();
        ctrl.configure_workspace(ws_id, "Work", Some("Work".into()))
            .unwrap();
        let resume = VaultSessionResumeMaterial::test_resume(ctrl.persisted.vault_device_id);
        let vault = build_oauth_popup_test_vault(&resume.email_lower, "master-secret", 2);
        ctrl.install_unlocked(vault, Some(resume));

        let unmatched_vm = ctrl
            .build_popup_vault_view_model(win, Some("https://unmatched.example.org/oauth/login"));
        assert!(unmatched_vm.is_unlocked, "unmatched popup stays unlocked");
        assert_eq!(unmatched_vm.tier, "secondary", "0-match tier is secondary");
        assert_eq!(unmatched_vm.badge, None, "0-match popup omits badge");
        assert_eq!(unmatched_vm.candidates.len(), 0, "unmatched yields 0");

        let unknown_win_vm = ctrl.build_popup_vault_view_model(
            WindowId(999),
            Some("https://accounts.example.com/o/oauth2/auth"),
        );
        assert_eq!(unknown_win_vm.candidates.len(), 2, "unknown window safe");
        assert!(
            unknown_win_vm
                .candidates
                .iter()
                .all(|c| !c.preferred_folder_matched),
            "unknown window has no preferred folder match"
        );
    }

    #[test]
    fn popup_vault_view_model_caps_badge_at_nine_plus_and_quiet_verify_preserves_window_notice() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let resume = VaultSessionResumeMaterial::test_resume(ctrl.persisted.vault_device_id);
        let vault = build_oauth_popup_test_vault(&resume.email_lower, "master-secret", 11);
        ctrl.install_unlocked(vault, Some(resume));

        let vm = ctrl.build_popup_vault_view_model(
            win,
            Some("https://accounts.example.com/o/oauth2/auth?client_id=1"),
        );
        assert_eq!(vm.candidates.len(), 11, "all 11 candidates returned");
        assert_eq!(vm.badge.as_deref(), Some("9+"), "badge capped at 9+");
        assert!(
            vm.tooltip.contains("候補 11 件"),
            "tooltip reports uncapped candidate count"
        );

        ctrl.set_window_notice(win, StatusTone::Info, "keep parent notice".into());
        let mismatch = ctrl.verify_autofill_against_live_url_quiet(
            "cipher-oauth-1",
            "https://phishing.example.org/login",
            None,
        );
        assert!(mismatch.is_err(), "cross-origin live URL must be rejected");
        let after_notice = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .unwrap()
            .status_notice
            .unwrap();
        assert_eq!(
            after_notice.tone,
            StatusTone::Info,
            "quiet verify leaves parent window notice tone intact"
        );
        assert_eq!(
            after_notice.message, "keep parent notice",
            "quiet verify leaves parent window notice message intact"
        );

        let ok_report = AutofillExecutionReport {
            applied: true,
            fields: crate::autofill::FilledFields {
                username: true,
                password: true,
                totp: true,
            },
            copied_totp: true,
            totp_remaining_seconds: Some(21),
            rejection_reason: None,
        };
        assert_eq!(
            format_autofill_report_notice(&ok_report),
            (
                StatusTone::Success,
                "自動入力完了・TOTP コピー済み (残り 21s)".to_owned()
            ),
            "applied report with TOTP formats success notice"
        );
        let empty_report = AutofillExecutionReport {
            applied: false,
            fields: crate::autofill::FilledFields {
                username: false,
                password: false,
                totp: false,
            },
            copied_totp: false,
            totp_remaining_seconds: None,
            rejection_reason: None,
        };
        assert_eq!(
            format_autofill_report_notice(&empty_report),
            (
                StatusTone::Danger,
                "一致する入力欄が見つかりません".to_owned()
            ),
            "unapplied report formats danger notice"
        );
    }

    struct CapturedInputServer {
        base_url: String,
        received: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: std::thread::JoinHandle<()>,
    }

    fn start_remote_login_input_capture_server() -> CapturedInputServer {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                Arc, Mutex,
                atomic::{AtomicBool, Ordering},
            },
            thread,
            time::Duration,
        };

        let received = Arc::new(Mutex::new(Vec::new()));
        let recv_bg = Arc::clone(&received);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sync");
        let addr = listener.local_addr().expect("addr");
        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&req[..pos]).lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = hdr_end
                        && req.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = hdr_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&req[..end]);
                let mut first = head.lines().next().unwrap_or_default().split_whitespace();
                let method = first.next().unwrap_or_default();
                let path = first.next().unwrap_or_default();
                let body = &req[end..req.len().min(end + content_len)];
                let (status, resp_body) = if method == "POST" && path.ends_with("/input") {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
                        recv_bg.lock().expect("lock").push(val);
                    }
                    ("200 OK", r#"{"seq":1,"status":"active"}"#.to_owned())
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        CapturedInputServer {
            base_url: format!("http://{addr}"),
            received,
            stop,
            handle: srv,
        }
    }

    fn build_twitter_test_vault() -> VaultwardenVault {
        use crate::vaultwarden::{
            KdfConfig, SymmetricKey, SyncCipher, SyncLogin, SyncPayload, SyncProfile, SyncUri,
            derive_master_key, encrypt_type2, stretch_master_key,
        };

        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 1_000 };
        let email = "alice@example.com";
        let master_pw = "master-secret";
        let master_key = derive_master_key(master_pw, email, kdf).expect("master key");
        let stretched = stretch_master_key(&master_key);
        let user_key = SymmetricKey::aes256_cbc_hmac([0x31; 32], [0x32; 32]);
        let enc_key =
            encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched).expect("enc key");
        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u-x".into()),
                email: email.into(),
                key: Some(enc_key),
                private_key: None,
                account_keys: None,
                organizations: Vec::new(),
                kdf: Some(0),
                kdf_iterations: Some(1_000),
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders: Vec::new(),
            ciphers: vec![SyncCipher {
                id: "cipher-twitter".into(),
                cipher_type: 1,
                folder_id: None,
                name: Some(encrypt_type2(b"Twitter Account", &[0x10; 16], &user_key).expect("enc")),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(encrypt_type2(b"alice_x", &[0x11; 16], &user_key).expect("enc")),
                    password: Some(
                        encrypt_type2(b"X-Pass-999!", &[0x12; 16], &user_key).expect("enc"),
                    ),
                    totp: None,
                    uris: Some(vec![SyncUri {
                        uri: Some(
                            encrypt_type2(b"https://twitter.com/login", &[0x13; 16], &user_key)
                                .expect("enc"),
                        ),
                        match_mode: None,
                    }]),
                }),
            }],
        };
        let mut vault = VaultwardenVault::new();
        vault
            .unlock_from_sync_payload(
                "https://vault.bitwarden.com",
                &payload,
                None,
                Zeroizing::new(master_pw.into()),
                kdf,
            )
            .expect("unlock vault");
        vault
    }

    #[test]
    fn remote_login_pane_toolbar_key_sends_autofill_and_matches_x_twitter() {
        use std::{
            sync::atomic::Ordering,
            thread,
            time::{Duration, Instant},
        };

        let srv = start_remote_login_input_capture_server();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        ctrl.set_sync_url_for_admin(Some(srv.base_url))
            .expect("set sync url");
        ctrl.install_unlocked(build_twitter_test_vault(), None);

        ctrl.handle_remote_sessions_listed(Ok(vec![remote_login_summary_fixture(
            "sess-x-1",
            "https://x.com/i/flow/login",
        )]));
        let _ = ctrl.open_remote_login_session(win, "sess-x-1");

        let vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("window vm");
        assert_eq!(
            vm.vault.badge.as_deref(),
            Some("1"),
            "toolbar Bitwarden key badge must match remote pane x.com URL via twitter.com equivalence"
        );
        assert_eq!(
            vm.candidates.len(),
            1,
            "toolbar candidate list must come from remote pane URL"
        );

        let fx = ctrl.trigger_vault_primary_action(win);
        assert!(
            !fx.iter()
                .any(|e| matches!(e, PlatformEffect::RequestLiveUrlForAutofill { .. })),
            "toolbar key action during remote login pane must not target local WKWebView"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !srv.received.lock().expect("lock").is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let sent = srv.received.lock().expect("lock");
        assert!(
            sent.iter().any(|v| {
                v["type"] == "autofill"
                    && v["expected_origin"] == "https://x.com"
                    && v["username"] == "alice_x"
                    && v["password"] == "X-Pass-999!"
            }),
            "toolbar key action must send RemoteInputAction::Autofill with verified x.com origin: {sent:?}"
        );
        drop(sent);

        let _ = ctrl.close_remote_login_pane(win);
        srv.stop.store(true, Ordering::Release);
        let _ = srv.handle.join();
    }

    #[test]
    fn hosted_remote_login_workspace_preserves_up_to_eight_live_webviews() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = ctrl.open_window_ids()[0];
        let ws_id = ctrl
            .persisted()
            .registry
            .workspace_for_window(win)
            .expect("workspace");

        ctrl.register_hosted_remote_login_session("hosted-lru-1", ws_id);

        // Initial window has 1 tab; opening 7 more reaches 8 live tabs with zero evictions.
        for i in 1..=7 {
            let url = format!("https://oauth-{i}.example.com/step");
            let fx = ctrl.open_new_tab(win, Some(&url));
            assert!(
                !fx.iter()
                    .any(|e| matches!(e, PlatformEffect::DestroyWebViews { .. })),
                "hosted remote login workspace must not evict live views up to 8 tabs (tab {i})"
            );
        }
        let live_at_eight = ctrl
            .sessions
            .get(&win)
            .and_then(|s| s.live.as_ref())
            .map_or(0, |l| l.views.len());
        assert_eq!(
            live_at_eight, 8,
            "all 8 live webviews remain resident during hosted remote login"
        );

        // 9th tab enforces safety cap of 8.
        let fx9 = ctrl.open_new_tab(win, Some("https://oauth-9.example.com/step"));
        assert!(
            fx9.iter()
                .any(|e| matches!(e, PlatformEffect::DestroyWebViews { tab_ids, .. } if tab_ids.len() == 1)),
            "9th tab must evict exactly 1 LRU webview to stay within safety cap 8"
        );

        // Unregistering hosted remote login session restores the normal 2-tab LRU budget.
        let finish_fx = ctrl.unregister_hosted_remote_login_session("hosted-lru-1", true);
        assert!(
            finish_fx
                .iter()
                .any(|e| matches!(e, PlatformEffect::DestroyWebViews { tab_ids, .. } if tab_ids.len() == 6)),
            "ending hosted remote login session must evict back down to 2 live webviews"
        );
    }
}
