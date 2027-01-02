//! Platform-independent UI chrome layout, 4-tier button hierarchy, shortcuts, CLI, and `.app` Info.plist.

use std::path::{Path, PathBuf};

use crate::theme::{
    MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, SIDEBAR_FOOTER_HEIGHT_PX, SIDEBAR_HEADER_HEIGHT_PX,
    SIDEBAR_STACK_HEADER_HEIGHT_PX, SIDEBAR_TAB_ROW_HEIGHT_PX, TOOLBAR_HEIGHT_PX,
    sidebar_width_for_window,
};

pub fn clamp_popup_window_size(width: Option<f64>, height: Option<f64>) -> (f64, f64) {
    (
        width
            .filter(|v| v.is_finite())
            .unwrap_or(520.)
            .clamp(420., 1000.),
        height
            .filter(|v| v.is_finite())
            .unwrap_or(680.)
            .clamp(520., 860.),
    )
}

/// 4-tier action button hierarchy defined in `DESIGN.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonTier {
    Primary,
    Secondary,
    Quiet,
    Destructive,
}

/// Single-slot reload / stop toggle derived from active tab loading state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadStopSlot {
    Reload,
    Stop,
}

impl ReloadStopSlot {
    pub const fn from_loading(is_loading: bool) -> Self {
        if is_loading { Self::Stop } else { Self::Reload }
    }
}

/// Active modal sheet or floating popover currently displayed above the browser chrome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ActiveOverlay {
    #[default]
    None,
    WorkspaceSheet,
    VaultUnlockSheet,
    VaultManageSheet,
    VaultCandidatePopover,
    RemoteLoginPopover,
}

/// Active view mode inside `VaultManageSheet` (single-slot switching).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultManageMode {
    #[default]
    List,
    Generator,
    Editor,
}

impl VaultManageMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Generator => "generator",
            Self::Editor => "editor",
        }
    }
}

/// Individual field copied from a Bitwarden login item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultCopyField {
    Username,
    Password,
    Totp,
}

impl VaultCopyField {
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Username),
            1 => Some(Self::Password),
            2 => Some(Self::Totp),
            _ => None,
        }
    }
}

impl ActiveOverlay {
    pub const fn is_modal_sheet(self) -> bool {
        matches!(
            self,
            Self::WorkspaceSheet | Self::VaultUnlockSheet | Self::VaultManageSheet
        )
    }
}

pub const ICON_BUTTON_SIZE: f64 = 30.0;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultIcon {
    Locked,
    UnlockedIdle,
    UnlockedCandidates(usize),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultToolbarControl {
    pub icon: VaultIcon,
    pub tier: ButtonTier,
    pub badge: Option<String>,
    pub tooltip: String,
    pub accessibility_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteLoginToolbarControl {
    pub tier: ButtonTier,
    pub pending_count: usize,
    pub badge: Option<String>,
    pub tooltip: String,
    pub accessibility_label: String,
}

/// Axis-aligned rectangle in top-left logical window coordinates (`isFlipped = true`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RectF {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl RectF {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn right(self) -> f64 {
        self.x + self.width
    }

    pub fn bottom(self) -> f64 {
        self.y + self.height
    }
}

/// Descriptor of a visible row inside the vertical tab sidebar used to compute layout geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidebarEntrySpec {
    PinnedTab,
    UnpinnedTab,
    StackHeader { collapsed: bool },
    StackedTab,
}

/// Full-height sidebar and right-hand page toolbar above the `WebView`.
/// Frames use top-left window content coordinates except for rows, rails and
/// the pinned divider, which are local to the scrolling tab document.
#[derive(Clone, Debug, PartialEq)]
pub struct ChromeLayout {
    pub toolbar_rect: RectF,
    pub sidebar_rect: RectF,
    pub sidebar_header_rect: RectF,
    pub sidebar_footer_rect: RectF,
    pub webview_rect: RectF,
    pub back_button: RectF,
    pub forward_button: RectF,
    pub reload_stop_button: RectF,
    pub address_bar: RectF,
    pub address_go_button: RectF,
    pub address_copy_button: RectF,
    pub address_share_button: Option<RectF>,
    pub vault_button: RectF,
    pub remote_login_button: RectF,
    pub downloads_button: RectF,
    pub hamburger_button: RectF,
    pub workspace_select_button: RectF,
    pub workspace_add_button: RectF,
    /// Vertical scrollable viewport inside the left sidebar between Workspace header and footer.
    pub tabs_viewport_rect: RectF,
    /// Total scrollable document height of all visible entries placed inside `tabs_viewport_rect`.
    pub tabs_content_height: f64,
    /// Optional `1px` divider between pinned tabs and unpinned/stack entries (`tabs_viewport_rect`-local).
    pub pinned_divider_rect: Option<RectF>,
    /// Vertical guide rails connecting expanded stack children (`(stack_header_entry_idx, rail_rect)`).
    pub stack_rail_rects: Vec<(usize, RectF)>,
    /// Visible sidebar entry rectangles in `tabs_viewport_rect`-local document coordinates.
    pub entry_rects: Vec<RectF>,
    pub new_tab_button: RectF,
}

/// Bitmask of normalized keyboard modifier flags (`CMD` = Command on macOS).
#[must_use]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyModifiers(u8);

impl KeyModifiers {
    pub const NONE: Self = Self(0);
    pub const CMD: Self = Self(1 << 0);
    pub const SHIFT: Self = Self(1 << 1);
    pub const ALT: Self = Self(1 << 2);
    pub const CTRL: Self = Self(1 << 3);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x0f)
    }

    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self::from_bits(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

/// High-level browser command resolved from keyboard shortcuts or menu items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortcutCommand {
    NewWindow,
    NewTab,
    CloseTab,
    CloseWindow,
    FocusAddressBar,
    ReloadTab,
    StopLoading,
    NavigateBack,
    NavigateForward,
    SelectTabSlot(usize),
    SelectLastTab,
    OpenWorkspaceSheet,
    VaultPrimaryAction,
    LockVault,
}

/// Bitwarden connection target selected via the local admin CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultCliTarget {
    Default,
    RegionUs,
    RegionEu,
    CustomServer(String),
}

/// Subcommands under `starstream-browser vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultCliCommand {
    Status,
    Unlock {
        email: String,
        target: VaultCliTarget,
        two_factor_code: Option<String>,
        password_stdin: bool,
    },
    Lock,
    Sync,
    AllowFolder(String),
    DisallowFolder(String),
}

/// Subcommands under `starstream-browser workspace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceCliCommand {
    List,
    Create {
        name: String,
        preferred_folder: Option<String>,
    },
    Delete {
        target: String,
    },
    SetMcpAccess {
        target: String,
        allow: bool,
    },
}

/// Subcommands under `starstream-browser sync`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncCliCommand {
    Status,
    SetUrl(String),
    ClearUrl,
    Now,
}

/// Local operator administration CLI commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCliCommand {
    Status,
    Vault(VaultCliCommand),
    Workspace(WorkspaceCliCommand),
    Sync(SyncCliCommand),
}

/// Parsed command-line action for `starstream-browser`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliAction {
    Version,
    Help,
    PrintInfoPlist,
    McpStdio {
        url: String,
    },
    Admin {
        state_path: PathBuf,
        command: AdminCliCommand,
    },
    SmokeVerify {
        out_dir: PathBuf,
        state_path: Option<PathBuf>,
    },
    RunApp {
        state_path: PathBuf,
        background: bool,
        smoke_capture_png: Option<PathBuf>,
        mcp_listen: Option<String>,
    },
}

pub fn resolve_vault_toolbar_control(
    is_unlocked: bool,
    candidate_count: usize,
) -> VaultToolbarControl {
    let count = if is_unlocked { candidate_count } else { 0 };
    let (icon, tier, state) = match (is_unlocked, count) {
        (false, _) => (VaultIcon::Locked, ButtonTier::Quiet, "施錠中・解錠"),
        (true, 0) => (
            VaultIcon::UnlockedIdle,
            ButtonTier::Secondary,
            "解錠済み・管理",
        ),
        (true, n) => (
            VaultIcon::UnlockedCandidates(n),
            ButtonTier::Secondary,
            "解錠済み・自動入力",
        ),
    };
    let tooltip = format!("Bitwarden {state}（候補 {count} 件） Cmd+Shift+L");
    VaultToolbarControl {
        icon,
        tier,
        badge: (count > 0).then(|| {
            if count > 9 {
                "9+".into()
            } else {
                count.to_string()
            }
        }),
        accessibility_label: tooltip.clone(),
        tooltip,
    }
}

pub fn resolve_remote_login_toolbar_control(
    sync_configured: bool,
    pending_count: usize,
) -> RemoteLoginToolbarControl {
    let count = if sync_configured { pending_count } else { 0 };
    let (tier, tooltip) = if !sync_configured {
        (
            ButtonTier::Quiet,
            "遠隔ログイン依頼（同期サーバー未設定）".to_owned(),
        )
    } else if count == 0 {
        (
            ButtonTier::Quiet,
            "遠隔ログイン依頼（待機 0 件）".to_owned(),
        )
    } else {
        (
            ButtonTier::Secondary,
            format!("遠隔ログイン依頼（待機 {count} 件）"),
        )
    };
    RemoteLoginToolbarControl {
        tier,
        pending_count: count,
        badge: (count > 0).then(|| {
            if count > 9 {
                "9+".into()
            } else {
                count.to_string()
            }
        }),
        accessibility_label: tooltip.clone(),
        tooltip,
    }
}

struct SidebarEntriesGeometry {
    content_height: f64,
    pinned_divider_rect: Option<RectF>,
    stack_rail_rects: Vec<(usize, RectF)>,
    entry_rects: Vec<RectF>,
}

impl ChromeLayout {
    pub fn compute(window_width: f64, window_height: f64, tab_count: usize) -> Self {
        let entries = vec![SidebarEntrySpec::UnpinnedTab; tab_count];
        Self::compute_with_sidebar(window_width, window_height, &entries)
    }

    pub fn compute_with_sidebar(
        window_width: f64,
        window_height: f64,
        entries: &[SidebarEntrySpec],
    ) -> Self {
        Self::compute_with_options(window_width, window_height, entries, false)
    }

    #[allow(clippy::too_many_lines)]
    pub fn compute_with_options(
        window_width: f64,
        window_height: f64,
        entries: &[SidebarEntrySpec],
        show_address_share: bool,
    ) -> Self {
        let w = window_width.max(MIN_WINDOW_WIDTH);
        let h = window_height.max(MIN_WINDOW_HEIGHT);
        let toolbar_h = f64::from(TOOLBAR_HEIGHT_PX);
        let sidebar_w = sidebar_width_for_window(w);
        let header_h = f64::from(SIDEBAR_HEADER_HEIGHT_PX);
        let footer_h = f64::from(SIDEBAR_FOOTER_HEIGHT_PX);

        let sidebar_rect = RectF::new(0.0, 0.0, sidebar_w, h);
        let sidebar_header_rect = RectF::new(0.0, 0.0, sidebar_w, header_h);
        let sidebar_footer_rect = RectF::new(0.0, h - footer_h, sidebar_w, footer_h);
        let toolbar_rect = RectF::new(sidebar_w, 0.0, w - sidebar_w, toolbar_h);
        let webview_rect = RectF::new(sidebar_w, toolbar_h, toolbar_rect.width, h - toolbar_h);

        let pad_x = 8.0;
        let nav_size = ICON_BUTTON_SIZE;
        let nav_gap = 4.0;
        let group_gap = 8.0;
        let ctrl_y = (toolbar_h - nav_size) * 0.5;

        let back_button = RectF::new(toolbar_rect.x + pad_x, ctrl_y, nav_size, nav_size);
        let forward_button = RectF::new(back_button.right() + nav_gap, ctrl_y, nav_size, nav_size);
        let reload_stop_button =
            RectF::new(forward_button.right() + nav_gap, ctrl_y, nav_size, nav_size);

        let hamburger_button = RectF::new(w - pad_x - nav_size, ctrl_y, nav_size, nav_size);
        let downloads_button = RectF::new(
            hamburger_button.x - nav_gap - nav_size,
            ctrl_y,
            nav_size,
            nav_size,
        );
        let remote_login_button = RectF::new(
            downloads_button.x - nav_gap - nav_size,
            ctrl_y,
            nav_size,
            nav_size,
        );
        let vault_button = RectF::new(
            remote_login_button.x - nav_gap - nav_size,
            ctrl_y,
            nav_size,
            nav_size,
        );
        let addr_x = reload_stop_button.right() + group_gap;
        let (address_bar, address_go_button, address_copy_button, address_share_button) =
            Self::compute_address_group(
                addr_x,
                vault_button.x - group_gap,
                ctrl_y,
                nav_size,
                nav_gap,
                show_address_share,
            );

        let inner_sidebar_w = (sidebar_w - 1.0).max(60.0);
        let hdr_ctrl_h = 30.0;
        let hdr_ctrl_y = sidebar_header_rect.y + (header_h - hdr_ctrl_h) * 0.5;
        let ws_plus_size = 30.0;
        let ws_gap = 6.0;
        let workspace_add_button = RectF::new(
            inner_sidebar_w - pad_x - ws_plus_size,
            hdr_ctrl_y,
            ws_plus_size,
            hdr_ctrl_h,
        );
        let workspace_select_button = RectF::new(
            pad_x,
            hdr_ctrl_y,
            (workspace_add_button.x - ws_gap - pad_x).max(64.0),
            hdr_ctrl_h,
        );

        let viewport_y = sidebar_header_rect.bottom();
        let viewport_h = (sidebar_footer_rect.y - viewport_y).max(0.0);
        let tabs_viewport_rect = RectF::new(0.0, viewport_y, inner_sidebar_w, viewport_h);

        let sidebar_geo = Self::compute_sidebar_entries(inner_sidebar_w, entries);

        let new_tab_h = 28.0;
        let new_tab_button = RectF::new(
            6.0,
            sidebar_footer_rect.y + (footer_h - new_tab_h) * 0.5,
            (inner_sidebar_w - 12.0).max(64.0),
            new_tab_h,
        );

        Self {
            toolbar_rect,
            sidebar_rect,
            sidebar_header_rect,
            sidebar_footer_rect,
            webview_rect,
            back_button,
            forward_button,
            reload_stop_button,
            address_bar,
            address_go_button,
            address_copy_button,
            address_share_button,
            vault_button,
            remote_login_button,
            downloads_button,
            hamburger_button,
            workspace_select_button,
            workspace_add_button,
            tabs_viewport_rect,
            tabs_content_height: sidebar_geo.content_height,
            pinned_divider_rect: sidebar_geo.pinned_divider_rect,
            stack_rail_rects: sidebar_geo.stack_rail_rects,
            entry_rects: sidebar_geo.entry_rects,
            new_tab_button,
        }
    }

    fn compute_address_group(
        addr_x: f64,
        right_edge: f64,
        ctrl_y: f64,
        nav_size: f64,
        nav_gap: f64,
        show_address_share: bool,
    ) -> (RectF, RectF, RectF, Option<RectF>) {
        let (share, copy) = if show_address_share {
            let share = RectF::new(right_edge - nav_size, ctrl_y, nav_size, nav_size);
            let copy = RectF::new(share.x - nav_gap - nav_size, ctrl_y, nav_size, nav_size);
            (Some(share), copy)
        } else {
            let copy = RectF::new(right_edge - nav_size, ctrl_y, nav_size, nav_size);
            (None, copy)
        };
        let go = RectF::new(copy.x - nav_gap - nav_size, ctrl_y, nav_size, nav_size);
        let addr_w = (go.x - nav_gap - addr_x).max(160.);
        (
            RectF::new(addr_x, ctrl_y, addr_w, nav_size),
            go,
            copy,
            share,
        )
    }

    fn compute_sidebar_entries(
        viewport_w: f64,
        entries: &[SidebarEntrySpec],
    ) -> SidebarEntriesGeometry {
        let pad_x = 6.0;
        let pad_y = 8.0;
        let row_gap = 4.0;
        let stack_indent = 12.0;
        let tab_h = f64::from(SIDEBAR_TAB_ROW_HEIGHT_PX);
        let hdr_h = f64::from(SIDEBAR_STACK_HEADER_HEIGHT_PX);

        if entries.is_empty() {
            return SidebarEntriesGeometry {
                content_height: 0.0,
                pinned_divider_rect: None,
                stack_rail_rects: Vec::new(),
                entry_rects: Vec::new(),
            };
        }

        let has_pinned = entries
            .iter()
            .any(|e| matches!(e, SidebarEntrySpec::PinnedTab));
        let has_unpinned = entries
            .iter()
            .any(|e| !matches!(e, SidebarEntrySpec::PinnedTab));

        let mut cursor_y = pad_y;
        let mut pinned_divider_rect = None;
        let mut entry_rects = Vec::with_capacity(entries.len());

        for (idx, entry) in entries.iter().copied().enumerate() {
            if idx > 0 {
                if has_pinned
                    && has_unpinned
                    && matches!(entries[idx - 1], SidebarEntrySpec::PinnedTab)
                    && !matches!(entry, SidebarEntrySpec::PinnedTab)
                {
                    let div_y = cursor_y + 6.0;
                    pinned_divider_rect =
                        Some(RectF::new(10.0, div_y, (viewport_w - 20.0).max(0.0), 1.0));
                    cursor_y = div_y + 1.0 + 6.0;
                } else {
                    cursor_y += row_gap;
                }
            }

            let rect = match entry {
                SidebarEntrySpec::PinnedTab | SidebarEntrySpec::UnpinnedTab => {
                    RectF::new(pad_x, cursor_y, (viewport_w - pad_x * 2.0).max(0.0), tab_h)
                }
                SidebarEntrySpec::StackHeader { .. } => {
                    RectF::new(pad_x, cursor_y, (viewport_w - pad_x * 2.0).max(0.0), hdr_h)
                }
                SidebarEntrySpec::StackedTab => RectF::new(
                    pad_x + stack_indent,
                    cursor_y,
                    (viewport_w - pad_x * 2.0 - stack_indent).max(0.0),
                    tab_h,
                ),
            };
            cursor_y = rect.bottom();
            entry_rects.push(rect);
        }

        let mut stack_rail_rects = Vec::new();
        let mut idx = 0;
        while idx < entries.len() {
            if matches!(
                entries[idx],
                SidebarEntrySpec::StackHeader { collapsed: false }
            ) {
                let first_child = idx + 1;
                let mut last_child = idx;
                while last_child + 1 < entries.len()
                    && matches!(entries[last_child + 1], SidebarEntrySpec::StackedTab)
                {
                    last_child += 1;
                }
                if last_child >= first_child {
                    let top = entry_rects[first_child].y + 4.0;
                    let bottom = entry_rects[last_child].bottom() - 4.0;
                    if bottom > top {
                        stack_rail_rects.push((idx, RectF::new(11.0, top, 2.0, bottom - top)));
                    }
                }
                idx = last_child + 1;
            } else {
                idx += 1;
            }
        }

        SidebarEntriesGeometry {
            content_height: cursor_y + pad_y,
            pinned_divider_rect,
            stack_rail_rects,
            entry_rects,
        }
    }
}

fn primary_and_other(is_macos: bool) -> (KeyModifiers, KeyModifiers) {
    if is_macos {
        (KeyModifiers::CMD, KeyModifiers::CTRL)
    } else {
        (KeyModifiers::CTRL, KeyModifiers::CMD)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClickAction {
    Normal,
    OpenInNewTab,
    OpenInTabStack,
}

pub fn resolve_link_click_action(mods: KeyModifiers, is_macos: bool) -> LinkClickAction {
    let (primary, other) = primary_and_other(is_macos);
    if mods.contains(other) || mods.contains(KeyModifiers::ALT) {
        LinkClickAction::Normal
    } else if mods.contains(primary) {
        LinkClickAction::OpenInNewTab
    } else if mods == KeyModifiers::SHIFT {
        LinkClickAction::OpenInTabStack
    } else {
        LinkClickAction::Normal
    }
}

pub fn resolve_shortcut(key: &str, mods: KeyModifiers) -> Option<ShortcutCommand> {
    resolve_shortcut_for_platform(key, mods, true)
}

pub fn resolve_shortcut_for_platform(
    key: &str,
    mods: KeyModifiers,
    is_macos: bool,
) -> Option<ShortcutCommand> {
    let (primary, other) = primary_and_other(is_macos);
    if !mods.contains(primary) || mods.contains(other) {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let has_shift = mods.contains(KeyModifiers::SHIFT);
    let has_alt = mods.contains(KeyModifiers::ALT);

    if has_shift && !has_alt {
        return match lower.as_str() {
            "n" => Some(ShortcutCommand::OpenWorkspaceSheet),
            "l" => Some(ShortcutCommand::VaultPrimaryAction),
            "w" => Some(ShortcutCommand::CloseWindow),
            _ => None,
        };
    }

    if has_alt && !has_shift {
        return match lower.as_str() {
            "l" => Some(ShortcutCommand::LockVault),
            _ => None,
        };
    }

    if has_shift || has_alt {
        return None;
    }

    match lower.as_str() {
        "n" => Some(ShortcutCommand::NewWindow),
        "t" => Some(ShortcutCommand::NewTab),
        "w" => Some(ShortcutCommand::CloseTab),
        "l" => Some(ShortcutCommand::FocusAddressBar),
        "r" => Some(ShortcutCommand::ReloadTab),
        "." => Some(ShortcutCommand::StopLoading),
        "[" => Some(ShortcutCommand::NavigateBack),
        "]" => Some(ShortcutCommand::NavigateForward),
        "1" => Some(ShortcutCommand::SelectTabSlot(0)),
        "2" => Some(ShortcutCommand::SelectTabSlot(1)),
        "3" => Some(ShortcutCommand::SelectTabSlot(2)),
        "4" => Some(ShortcutCommand::SelectTabSlot(3)),
        "5" => Some(ShortcutCommand::SelectTabSlot(4)),
        "6" => Some(ShortcutCommand::SelectTabSlot(5)),
        "7" => Some(ShortcutCommand::SelectTabSlot(6)),
        "8" => Some(ShortcutCommand::SelectTabSlot(7)),
        "9" => Some(ShortcutCommand::SelectLastTab),
        _ => None,
    }
}

pub const fn resolve_tab_index_for_shortcut(
    cmd: ShortcutCommand,
    tab_count: usize,
) -> Option<usize> {
    if tab_count == 0 {
        return None;
    }
    match cmd {
        ShortcutCommand::SelectTabSlot(idx) if idx < tab_count => Some(idx),
        ShortcutCommand::SelectLastTab => Some(tab_count - 1),
        _ => None,
    }
}

pub fn default_state_path_from_env(
    target_os: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
) -> PathBuf {
    match target_os {
        "macos" => {
            let base = home.unwrap_or_else(|| Path::new("."));
            base.join("Library")
                .join("Application Support")
                .join("starstream-browser")
                .join("state.json")
        }
        "windows" => {
            if let Some(roaming) = appdata {
                roaming.join("starstream-browser").join("state.json")
            } else {
                let base = home.unwrap_or_else(|| Path::new("."));
                base.join("AppData")
                    .join("Roaming")
                    .join("starstream-browser")
                    .join("state.json")
            }
        }
        _ => {
            let base = home.unwrap_or_else(|| Path::new("."));
            base.join(".local")
                .join("share")
                .join("starstream-browser")
                .join("state.json")
        }
    }
}

pub fn default_state_path() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    default_state_path_from_env(std::env::consts::OS, home.as_deref(), appdata.as_deref())
}

pub fn cli_usage_text() -> &'static str {
    "Usage: starstream-browser [OPTIONS]\n       \
     starstream-browser mcp [--url <HTTP_MCP_URL>]\n       \
     starstream-browser status [--state <PATH>]\n       \
     starstream-browser vault <status|unlock|lock|sync|allow-folder|disallow-folder> [ARGS]\n       \
     starstream-browser workspace <list|create|delete|set-mcp-access> [ARGS]\n       \
     starstream-browser sync <status|set-url|clear-url|now> [ARGS]\n\n\
     Commands:\n  \
       mcp [--url <HTTP_MCP_URL>]          Run MCP stdio bridge to a local Starstream HTTP MCP server\n  \
       status [--state <PATH>]             Show headless daemon, vault, and workspace status\n  \
       vault status [--state <PATH>]       Show Bitwarden lock state and MCP-allowed folders\n  \
       vault unlock --email <EMAIL> [--region <us|eu> | --server <URL>] [--two-factor-code <CODE>] [--password-stdin]\n  \
       vault lock [--state <PATH>]         Lock Bitwarden and delete sealed session\n  \
       vault sync [--state <PATH>]         Resync unlocked Bitwarden vault\n  \
       vault allow-folder <FOLDER>         Allow a Bitwarden folder for MCP autofill\n  \
       vault disallow-folder <FOLDER>      Remove a Bitwarden folder from MCP autofill\n  \
       workspace list [--state <PATH>]     List workspaces and MCP access flags\n  \
       workspace create <NAME> [--preferred-folder <FOLDER>]\n  \
       workspace delete <UUID_OR_NAME>     Delete a workspace and purge its site data\n  \
       workspace set-mcp-access <UUID_OR_NAME> <allow|deny>\n  \
       sync status [--state <PATH>]        Show Starstream Sync URL and revision state\n  \
       sync set-url <URL> [--state <PATH>] Set Starstream Sync server URL and sync immediately\n  \
       sync clear-url [--state <PATH>]     Clear Starstream Sync server URL and reset sync state\n  \
       sync now [--state <PATH>]           Run immediate rules and Workspace synchronization\n\n\
     Options:\n  \
       --state <PATH>                      Path to persisted browser state JSON (env: STARSTREAM_STATE_PATH)\n  \
       --mcp-listen <HOST:PORT|off>        Override local MCP HTTP listen address (default: 127.0.0.1:45921)\n  \
       --smoke-background                  Keep smoke windows transparent and inactive\n  \
       --smoke-verify <DIR>                Run automated macOS/Windows UI & isolation verification into <DIR>\n  \
       --smoke-capture-window-png <PATH>   Capture initial macOS/Windows window screenshot to <PATH> (.png)\n  \
       --print-info-plist                  Print macOS Starstream.app Info.plist XML to stdout\n  \
       -V, --version                       Print version and exit\n  \
       -h, --help                          Print this help message and exit"
}

fn validate_mcp_listen_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("off") {
        return Ok("off".to_owned());
    }
    trimmed
        .parse::<std::net::SocketAddr>()
        .map(|addr| addr.to_string())
        .map_err(|_| {
            format!("--mcp-listen must be a valid <HOST:PORT> socket address or 'off': {raw}")
        })
}

fn validate_mcp_url_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|_| format!("invalid MCP server URL: {raw}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        return Err(format!(
            "MCP server URL must use http:// or https:// with a host: {raw}"
        ));
    }
    Ok(trimmed.to_owned())
}

fn default_mcp_stdio_url() -> String {
    std::env::var("STARSTREAM_MCP_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("http://{}/mcp", crate::storage::DEFAULT_MCP_LISTEN_ADDR))
}

fn validate_smoke_capture_png_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--smoke-capture-window-png path cannot be empty".into());
    }
    if trimmed.contains('\0') {
        return Err("--smoke-capture-window-png path cannot contain NUL bytes".into());
    }
    if trimmed.ends_with('/') || trimmed.ends_with('\\') {
        return Err("--smoke-capture-window-png path must be a .png file, not a directory".into());
    }
    let path = PathBuf::from(trimmed);
    if path.extension().and_then(|ext| ext.to_str()) != Some("png") {
        return Err("--smoke-capture-window-png path must end with .png".into());
    }
    Ok(path)
}

fn resolve_admin_state_path(
    explicit_state: Option<PathBuf>,
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> PathBuf {
    explicit_state
        .or_else(|| env_state_path.filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or(default_state_path)
}

fn parse_state_option(iter: &mut std::slice::Iter<'_, String>) -> Result<PathBuf, String> {
    let Some(val) = iter.next() else {
        return Err("--state requires a file path argument".into());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err("--state path cannot be empty".into());
    }
    Ok(PathBuf::from(trimmed))
}

fn parse_vault_unlock_args(
    args: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let mut email: Option<String> = None;
    let mut region: Option<VaultCliTarget> = None;
    let mut server: Option<String> = None;
    let mut two_factor_code: Option<String> = None;
    let mut password_stdin = false;
    let mut explicit_state: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--password" || arg.starts_with("--password=") {
            return Err(
                "passing --password on the command line is prohibited; use --password-stdin or interactive prompt"
                    .into(),
            );
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--email" => {
                let Some(val) = iter.next() else {
                    return Err("--email requires an address".into());
                };
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--email cannot be empty".into());
                }
                email = Some(trimmed.to_owned());
            }
            "--region" => {
                let Some(val) = iter.next() else {
                    return Err("--region requires 'us' or 'eu'".into());
                };
                region = Some(match val.trim().to_ascii_lowercase().as_str() {
                    "us" => VaultCliTarget::RegionUs,
                    "eu" => VaultCliTarget::RegionEu,
                    other => return Err(format!("--region must be 'us' or 'eu', got: {other}")),
                });
            }
            "--server" => {
                let Some(val) = iter.next() else {
                    return Err("--server requires a URL".into());
                };
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--server URL cannot be empty".into());
                }
                server = Some(trimmed.to_owned());
            }
            "--two-factor-code" => {
                let Some(val) = iter.next() else {
                    return Err("--two-factor-code requires a code".into());
                };
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--two-factor-code cannot be empty".into());
                }
                two_factor_code = Some(trimmed.to_owned());
            }
            "--password-stdin" => password_stdin = true,
            "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
            other => return Err(format!("unrecognized vault unlock option: {other}")),
        }
    }

    if region.is_some() && server.is_some() {
        return Err("--region and --server cannot be used together".into());
    }
    let Some(email) = email else {
        return Err("vault unlock requires --email <EMAIL>".into());
    };
    let target = if let Some(url) = server {
        VaultCliTarget::CustomServer(url)
    } else {
        region.unwrap_or(VaultCliTarget::Default)
    };
    Ok(CliAction::Admin {
        state_path: resolve_admin_state_path(explicit_state, env_state_path, default_state_path),
        command: AdminCliCommand::Vault(VaultCliCommand::Unlock {
            email,
            target,
            two_factor_code,
            password_stdin,
        }),
    })
}

fn parse_vault_cli_args(
    args: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(
            "vault requires a subcommand: status, unlock, lock, sync, allow-folder, disallow-folder"
                .into(),
        );
    };
    match sub.as_str() {
        "-h" | "--help" => Ok(CliAction::Help),
        "-V" | "--version" => Ok(CliAction::Version),
        "unlock" => parse_vault_unlock_args(rest, env_state_path, default_state_path),
        "status" | "lock" | "sync" => {
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other => return Err(format!("unrecognized vault {sub} option: {other}")),
                }
            }
            let cmd = match sub.as_str() {
                "status" => VaultCliCommand::Status,
                "lock" => VaultCliCommand::Lock,
                _ => VaultCliCommand::Sync,
            };
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Vault(cmd),
            })
        }
        "allow-folder" | "disallow-folder" => {
            let mut folder: Option<String> = None;
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other if other.starts_with('-') => {
                        return Err(format!("unrecognized vault {sub} option: {other}"));
                    }
                    other => {
                        if folder.is_some() {
                            return Err(format!(
                                "unexpected extra argument for vault {sub}: {other}"
                            ));
                        }
                        let trimmed = other.trim();
                        if trimmed.is_empty() {
                            return Err(format!("vault {sub} requires a non-empty folder name"));
                        }
                        folder = Some(trimmed.to_owned());
                    }
                }
            }
            let Some(folder) = folder else {
                return Err(format!("vault {sub} requires <FOLDER>"));
            };
            let cmd = if sub == "allow-folder" {
                VaultCliCommand::AllowFolder(folder)
            } else {
                VaultCliCommand::DisallowFolder(folder)
            };
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Vault(cmd),
            })
        }
        other => Err(format!("unrecognized vault subcommand: {other}")),
    }
}

fn parse_workspace_create_args(
    rest: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let mut name: Option<String> = None;
    let mut preferred_folder: Option<String> = None;
    let mut explicit_state = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--preferred-folder" => {
                let Some(val) = iter.next() else {
                    return Err("--preferred-folder requires a folder name".into());
                };
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    preferred_folder = Some(trimmed.to_owned());
                }
            }
            "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
            other if other.starts_with('-') => {
                return Err(format!("unrecognized workspace create option: {other}"));
            }
            other => {
                if name.is_some() {
                    return Err(format!(
                        "unexpected extra argument for workspace create: {other}"
                    ));
                }
                let trimmed = other.trim();
                if trimmed.is_empty() {
                    return Err("workspace name cannot be empty".into());
                }
                name = Some(trimmed.to_owned());
            }
        }
    }
    let Some(name) = name else {
        return Err("workspace create requires <NAME>".into());
    };
    Ok(CliAction::Admin {
        state_path: resolve_admin_state_path(explicit_state, env_state_path, default_state_path),
        command: AdminCliCommand::Workspace(WorkspaceCliCommand::Create {
            name,
            preferred_folder,
        }),
    })
}

fn parse_workspace_set_mcp_args(
    rest: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let mut positional: Vec<String> = Vec::new();
    let mut explicit_state = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
            other if other.starts_with('-') => {
                return Err(format!(
                    "unrecognized workspace set-mcp-access option: {other}"
                ));
            }
            other => positional.push(other.trim().to_owned()),
        }
    }
    if positional.len() != 2 || positional[0].is_empty() {
        return Err("workspace set-mcp-access requires <UUID_OR_NAME> <allow|deny>".into());
    }
    let allow = match positional[1].to_ascii_lowercase().as_str() {
        "allow" => true,
        "deny" => false,
        other => {
            return Err(format!(
                "workspace set-mcp-access requires 'allow' or 'deny', got: {other}"
            ));
        }
    };
    Ok(CliAction::Admin {
        state_path: resolve_admin_state_path(explicit_state, env_state_path, default_state_path),
        command: AdminCliCommand::Workspace(WorkspaceCliCommand::SetMcpAccess {
            target: positional.remove(0),
            allow,
        }),
    })
}

fn parse_workspace_cli_args(
    args: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("workspace requires a subcommand: list, create, delete, set-mcp-access".into());
    };
    match sub.as_str() {
        "-h" | "--help" => Ok(CliAction::Help),
        "-V" | "--version" => Ok(CliAction::Version),
        "list" => {
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other => return Err(format!("unrecognized workspace list option: {other}")),
                }
            }
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Workspace(WorkspaceCliCommand::List),
            })
        }
        "create" => parse_workspace_create_args(rest, env_state_path, default_state_path),
        "delete" => {
            let mut target: Option<String> = None;
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other if other.starts_with('-') => {
                        return Err(format!("unrecognized workspace delete option: {other}"));
                    }
                    other => {
                        if target.is_some() {
                            return Err(format!(
                                "unexpected extra argument for workspace delete: {other}"
                            ));
                        }
                        let trimmed = other.trim();
                        if trimmed.is_empty() {
                            return Err("workspace target cannot be empty".into());
                        }
                        target = Some(trimmed.to_owned());
                    }
                }
            }
            let Some(target) = target else {
                return Err("workspace delete requires <UUID_OR_NAME>".into());
            };
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Workspace(WorkspaceCliCommand::Delete { target }),
            })
        }
        "set-mcp-access" => parse_workspace_set_mcp_args(rest, env_state_path, default_state_path),
        other => Err(format!("unrecognized workspace subcommand: {other}")),
    }
}

fn parse_sync_cli_args(
    args: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("sync requires a subcommand: status, set-url, clear-url, now".into());
    };
    match sub.as_str() {
        "-h" | "--help" => Ok(CliAction::Help),
        "-V" | "--version" => Ok(CliAction::Version),
        "status" | "clear-url" | "now" => {
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other => return Err(format!("unrecognized sync {sub} option: {other}")),
                }
            }
            let cmd = match sub.as_str() {
                "status" => SyncCliCommand::Status,
                "clear-url" => SyncCliCommand::ClearUrl,
                _ => SyncCliCommand::Now,
            };
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Sync(cmd),
            })
        }
        "set-url" => {
            let mut raw_url: Option<String> = None;
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other if other.starts_with('-') => {
                        return Err(format!("unrecognized sync set-url option: {other}"));
                    }
                    other => {
                        if raw_url.is_some() {
                            return Err(format!(
                                "unexpected extra argument for sync set-url: {other}"
                            ));
                        }
                        raw_url = Some(other.to_owned());
                    }
                }
            }
            let Some(raw_url) = raw_url else {
                return Err("sync set-url requires <URL>".into());
            };
            let normalized = crate::url_clean_sync::normalize_url(&raw_url)?
                .ok_or_else(|| "sync set-url requires a non-empty http(s) URL".to_owned())?;
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Sync(SyncCliCommand::SetUrl(normalized)),
            })
        }
        other => Err(format!("unrecognized sync subcommand: {other}")),
    }
}

fn parse_admin_cli_args(
    subcommand: &str,
    rest: &[String],
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String> {
    match subcommand {
        "status" => {
            let mut explicit_state = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-V" | "--version" => return Ok(CliAction::Version),
                    "--state" => explicit_state = Some(parse_state_option(&mut iter)?),
                    other => return Err(format!("unrecognized status option: {other}")),
                }
            }
            Ok(CliAction::Admin {
                state_path: resolve_admin_state_path(
                    explicit_state,
                    env_state_path,
                    default_state_path,
                ),
                command: AdminCliCommand::Status,
            })
        }
        "vault" => parse_vault_cli_args(rest, env_state_path, default_state_path),
        "workspace" => parse_workspace_cli_args(rest, env_state_path, default_state_path),
        "sync" => parse_sync_cli_args(rest, env_state_path, default_state_path),
        other => Err(format!("unrecognized subcommand: {other}")),
    }
}

fn parse_mcp_subcommand_args<I, S>(iter: &mut I) -> Result<CliAction, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut explicit_url: Option<String> = None;
    while let Some(raw_arg) = iter.next() {
        match raw_arg.as_ref() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--url" => {
                let Some(val) = iter.next() else {
                    return Err("--url requires an HTTP(S) MCP endpoint URL".into());
                };
                explicit_url = Some(validate_mcp_url_arg(val.as_ref())?);
            }
            other => return Err(format!("unrecognized mcp option: {other}")),
        }
    }
    let url = match explicit_url {
        Some(u) => u,
        None => validate_mcp_url_arg(&default_mcp_stdio_url())?,
    };
    Ok(CliAction::McpStdio { url })
}

pub fn parse_cli_args<I, S>(
    args: I,
    env_state_path: Option<PathBuf>,
    default_state_path: PathBuf,
) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().peekable();
    let _program = iter.next();

    if iter.peek().is_some_and(|arg| arg.as_ref() == "mcp") {
        let _ = iter.next();
        return parse_mcp_subcommand_args(&mut iter);
    }

    if let Some(sub) = iter
        .peek()
        .map(AsRef::as_ref)
        .filter(|s| matches!(*s, "status" | "vault" | "workspace" | "sync"))
        .map(str::to_owned)
    {
        let _ = iter.next();
        let rest: Vec<String> = iter.map(|s| s.as_ref().to_owned()).collect();
        return parse_admin_cli_args(&sub, &rest, env_state_path, default_state_path);
    }

    let mut explicit_state: Option<PathBuf> = None;
    let mut background = false;
    let mut smoke_out_dir: Option<PathBuf> = None;
    let mut smoke_capture_png: Option<PathBuf> = None;
    let mut mcp_listen: Option<String> = None;

    while let Some(raw_arg) = iter.next() {
        let arg = raw_arg.as_ref();
        match arg {
            "-V" | "--version" => return Ok(CliAction::Version),
            "-h" | "--help" => return Ok(CliAction::Help),
            "--print-info-plist" => return Ok(CliAction::PrintInfoPlist),
            "--state" => {
                let Some(val) = iter.next() else {
                    return Err("--state requires a file path argument".into());
                };
                let trimmed = val.as_ref().trim();
                if trimmed.is_empty() {
                    return Err("--state path cannot be empty".into());
                }
                explicit_state = Some(PathBuf::from(trimmed));
            }
            "--mcp-listen" => {
                let Some(val) = iter.next() else {
                    return Err("--mcp-listen requires a <HOST:PORT> or 'off' argument".into());
                };
                mcp_listen = Some(validate_mcp_listen_arg(val.as_ref())?);
            }
            "--smoke-background" => background = true,
            "--smoke-verify" => {
                let Some(val) = iter.next() else {
                    return Err("--smoke-verify requires an output directory argument".into());
                };
                let trimmed = val.as_ref().trim();
                if trimmed.is_empty() {
                    return Err("--smoke-verify directory cannot be empty".into());
                }
                smoke_out_dir = Some(PathBuf::from(trimmed));
            }
            "--smoke-capture-window-png" => {
                let Some(val) = iter.next() else {
                    return Err(
                        "--smoke-capture-window-png requires a .png file path argument".into(),
                    );
                };
                smoke_capture_png = Some(validate_smoke_capture_png_path(val.as_ref())?);
            }
            // macOS LaunchServices may pass `-psn_<id>` when launching a `.app` bundle.
            other if other.starts_with("-psn_") => {}
            other => {
                return Err(format!("unrecognized option: {other}"));
            }
        }
    }

    if let Some(out_dir) = smoke_out_dir {
        if smoke_capture_png.is_some() {
            return Err("--smoke-verify and --smoke-capture-window-png cannot be combined".into());
        }
        return Ok(CliAction::SmokeVerify {
            out_dir,
            state_path: explicit_state,
        });
    }

    let state_path = explicit_state
        .or_else(|| env_state_path.filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or(default_state_path);
    Ok(CliAction::RunApp {
        state_path,
        background: background || smoke_capture_png.is_some(),
        smoke_capture_png,
        mcp_listen,
    })
}

fn escape_plist_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Parses and validates PNG pixel dimensions (`width`, `height`) from complete RFC 2083 PNG bytes.
///
/// Rejects truncated files lacking the trailing `IEND` chunk as well as zero-sized headers.
pub fn parse_png_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    const PNG_IEND_CHUNK: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82];
    const MIN_PNG_LEN: usize = 8 + 25 + 12;

    if bytes.len() < MIN_PNG_LEN {
        return Err(format!("PNG truncated ({} bytes)", bytes.len()));
    }
    if bytes[..8] != PNG_SIGNATURE {
        return Err("missing PNG magic signature".into());
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err("missing valid 13-byte IHDR chunk".into());
    }
    if bytes[bytes.len() - PNG_IEND_CHUNK.len()..] != PNG_IEND_CHUNK {
        return Err("missing trailing PNG IEND chunk".into());
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 {
        return Err(format!("invalid zero PNG dimension ({width}x{height})"));
    }
    Ok((width, height))
}

const fn is_jpeg_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
    )
}

/// Parses and validates JPEG pixel dimensions (`width`, `height`) from SOI/SOF markers.
pub fn parse_jpeg_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("missing JPEG SOI signature".into());
    }
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err("invalid JPEG marker alignment".into());
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        if marker == 0x00 || marker == 0xD8 {
            return Err(format!("unexpected JPEG marker 0x{marker:02X}"));
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if pos + 2 > bytes.len() {
            return Err("truncated JPEG segment length".into());
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 || pos.checked_add(seg_len).is_none_or(|end| end > bytes.len()) {
            return Err("truncated JPEG segment payload".into());
        }
        if is_jpeg_sof_marker(marker) {
            if seg_len < 7 {
                return Err("truncated JPEG SOF segment".into());
            }
            let height = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            if width == 0 || height == 0 {
                return Err(format!("invalid zero JPEG dimension ({width}x{height})"));
            }
            return Ok((width, height));
        }
        pos += seg_len;
    }
    Err("JPEG missing valid SOF segment".into())
}

/// Parses and validates PNG or JPEG pixel dimensions (`width`, `height`).
pub fn parse_image_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    if bytes.len() >= PNG_SIGNATURE.len() && bytes[..PNG_SIGNATURE.len()] == PNG_SIGNATURE {
        return parse_png_dimensions(bytes);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        return parse_jpeg_dimensions(bytes);
    }
    Err("unsupported image format (expected PNG or JPEG)".into())
}

pub fn macos_info_plist_xml(version: &str) -> String {
    let clean_ver = escape_plist_xml(version.trim());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>ja</string>
    <key>CFBundleDisplayName</key>
    <string>Starstream</string>
    <key>CFBundleExecutable</key>
    <string>starstream-browser</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.miyabisun.starstream-browser</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Starstream</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>{clean_ver}</string>
    <key>CFBundleVersion</key>
    <string>{clean_ver}</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
            <key>CFBundleURLName</key>
            <string>Web site URL</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>http</string>
                <string>https</string>
            </array>
            <key>LSHandlerRank</key>
            <string>Default</string>
        </dict>
    </array>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeName</key>
            <string>HTML Document</string>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
            <key>LSHandlerRank</key>
            <string>Alternate</string>
            <key>LSItemContentTypes</key>
            <array>
                <string>public.html</string>
                <string>public.xhtml</string>
            </array>
        </dict>
    </array>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoadsInWebContent</key>
        <true/>
        <key>NSAllowsLocalNetworking</key>
        <true/>
    </dict>
    <key>NSLocalNetworkUsageDescription</key>
    <string>ローカルネットワーク上でユーザーが開いた Web サービスや管理画面に接続するために使用します。</string>
    <key>NSDownloadsFolderUsageDescription</key>
    <string>Web ページからダウンロードしたファイルや画像をダウンロードフォルダへ保存するために使用します。</string>
    <key>NSDesktopFolderUsageDescription</key>
    <string>Web ページのフォームへデスクトップ上のファイルを添付・アップロードするために使用します。</string>
    <key>NSDocumentsFolderUsageDescription</key>
    <string>Web ページのフォームへ書類フォルダ内のファイルを添付・アップロードするために使用します。</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH};

    #[test]
    fn link_clicks_cover_every_modifier_combination_on_both_platforms() {
        use LinkClickAction::{Normal, OpenInNewTab, OpenInTabStack};
        for is_macos in [true, false] {
            for bits in 0..=15 {
                let expected = match (is_macos, bits) {
                    (_, 2) => OpenInTabStack,
                    (true, 1 | 3) | (false, 8 | 10) => OpenInNewTab,
                    _ => Normal,
                };
                assert_eq!(
                    resolve_link_click_action(KeyModifiers::from_bits_truncate(bits), is_macos),
                    expected,
                    "is_macos={is_macos}, bits={bits:#06b}"
                );
            }
        }
    }

    #[test]
    fn popup_dimensions_default_and_clamp_independently() {
        assert_eq!(clamp_popup_window_size(None, None), (520., 680.));
        assert_eq!(
            clamp_popup_window_size(Some(-1.), Some(5000.)),
            (420., 860.)
        );
        assert_eq!(
            clamp_popup_window_size(Some(2000.), Some(0.)),
            (1000., 520.)
        );
        assert_eq!(clamp_popup_window_size(Some(500.), None), (500., 680.));
        assert_eq!(
            clamp_popup_window_size(Some(f64::NAN), Some(640.)),
            (520., 640.)
        );
    }

    #[test]
    fn compact_icon_reports_state_and_uncapped_accessible_count() {
        for (unlocked, count, icon, badge) in [
            (false, 3, VaultIcon::Locked, None),
            (true, 0, VaultIcon::UnlockedIdle, None),
            (true, 1, VaultIcon::UnlockedCandidates(1), Some("1")),
            (true, 2, VaultIcon::UnlockedCandidates(2), Some("2")),
            (true, 10, VaultIcon::UnlockedCandidates(10), Some("9+")),
        ] {
            let control = resolve_vault_toolbar_control(unlocked, count);
            assert_eq!(control.icon, icon);
            assert_eq!(control.badge.as_deref(), badge);
            assert_eq!(
                control.tier,
                if unlocked {
                    ButtonTier::Secondary
                } else {
                    ButtonTier::Quiet
                }
            );
            for label in [control.tooltip, control.accessibility_label] {
                assert!(
                    label.contains("Cmd+Shift+L")
                        && label.contains(if unlocked {
                            "解錠済み"
                        } else {
                            "施錠中"
                        })
                );
                assert!(label.contains(&format!("{} 件", if unlocked { count } else { 0 })));
            }
        }
    }

    fn assert_toolbar_and_sidebar_invariants(
        layout: &ChromeLayout,
        w: f64,
        h: f64,
        expected_sidebar_w: f64,
    ) {
        assert_eq!(
            layout.toolbar_rect,
            RectF::new(expected_sidebar_w, 0.0, w - expected_sidebar_w, 44.0)
        );
        assert_eq!(
            layout.sidebar_rect,
            RectF::new(0.0, 0.0, expected_sidebar_w, h)
        );
        assert_eq!(
            layout.sidebar_header_rect,
            RectF::new(0.0, 0.0, expected_sidebar_w, 44.0)
        );
        for button in [layout.workspace_select_button, layout.workspace_add_button] {
            assert!((30.0..=32.0).contains(&button.height));
            assert_eq!(button.y + button.height / 2.0, 22.0);
        }
        for control in [
            layout.back_button,
            layout.forward_button,
            layout.reload_stop_button,
            layout.address_bar,
            layout.address_go_button,
            layout.address_copy_button,
            layout.vault_button,
            layout.remote_login_button,
            layout.downloads_button,
            layout.hamburger_button,
        ] {
            assert!(control.x >= expected_sidebar_w && control.right() <= w);
            assert!(control.y >= 0.0 && control.bottom() <= 44.0);
        }
        assert_eq!(
            layout.sidebar_footer_rect,
            RectF::new(0.0, h - 36.0, expected_sidebar_w, 36.0),
            "left sidebar bottom footer is 36px tall"
        );
        assert_eq!(
            layout.webview_rect,
            RectF::new(
                expected_sidebar_w,
                f64::from(TOOLBAR_HEIGHT_PX),
                w - expected_sidebar_w,
                h - f64::from(TOOLBAR_HEIGHT_PX)
            ),
            "WebView occupies right pane x=sidebar_w..w, y=44..h"
        );
        assert!(layout.vault_button.right() < layout.remote_login_button.x);
        assert!(layout.remote_login_button.right() < layout.downloads_button.x);
        assert!(layout.downloads_button.right() < layout.hamburger_button.x);
        for (offset, left, right) in [
            (8.0, layout.back_button, layout.hamburger_button),
            (42.0, layout.forward_button, layout.downloads_button),
            (76.0, layout.reload_stop_button, layout.remote_login_button),
        ] {
            assert_eq!(
                left,
                RectF::new(expected_sidebar_w + offset, 7.0, 30.0, 30.0)
            );
            assert_eq!(right, RectF::new(w - offset - 30.0, 7.0, 30.0, 30.0));
        }
        assert_eq!(
            layout.vault_button,
            RectF::new(w - 110.0 - 30.0, 7.0, 30.0, 30.0)
        );
        assert_eq!(
            layout.address_bar.x,
            layout.reload_stop_button.right() + 8.0
        );
        assert_eq!(layout.address_bar.right() + 4., layout.address_go_button.x);
        assert_eq!(
            layout.address_go_button.right() + 4.,
            layout.address_copy_button.x
        );
        assert_eq!(
            layout.address_copy_button.right() + 8.,
            layout.vault_button.x
        );
        assert!(layout.address_bar.width >= 282.0);
    }

    #[test]
    fn computes_single_row_toolbar_and_vertical_sidebar_layout_at_default_and_min_sizes() {
        for (w, h, expected_sidebar_w, tabs) in [
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT, 224.0, 5),
            (960.0, 700.0, 224.0, 3),
            (959.0, 700.0, 188.0, 3),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, 188.0, 1),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, 188.0, 8),
        ] {
            let layout = ChromeLayout::compute(w, h, tabs);
            assert_eq!(
                layout.address_share_button, None,
                "share button must be absent when disabled"
            );
            if (w - MIN_WINDOW_WIDTH).abs() < f64::EPSILON {
                assert_eq!(layout.address_bar.width, 282.0);
            }
            assert_toolbar_and_sidebar_invariants(&layout, w, h, expected_sidebar_w);
            assert!(
                layout.workspace_select_button.x >= 6.0
                    && layout.workspace_select_button.right() < layout.workspace_add_button.x
                    && layout.workspace_add_button.right() <= expected_sidebar_w - 1.0,
                "Workspace select box and right-neighbor + button fit cleanly inside sidebar header"
            );
            assert!(
                layout.tabs_viewport_rect.y >= layout.sidebar_header_rect.bottom() - 0.01
                    && layout.tabs_viewport_rect.bottom() <= layout.sidebar_footer_rect.y + 0.01
                    && layout.tabs_viewport_rect.bottom() <= layout.new_tab_button.y + 0.01,
                "vertical tabs viewport never overlaps header or bottom + new tab button"
            );
            assert_eq!(layout.entry_rects.len(), tabs);
            for pair in layout.entry_rects.windows(2) {
                assert!(
                    pair[0].bottom() < pair[1].y,
                    "adjacent vertical tab rows must not overlap"
                );
            }
        }
    }

    #[test]
    fn toolbar_absorbs_optional_share_button_into_address_bar_width() {
        let entries = [SidebarEntrySpec::UnpinnedTab];
        for (w, h, expected_addr_w_without, expected_addr_w_with) in [
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, 282.0, 248.0),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT, 726.0, 692.0),
        ] {
            let without = ChromeLayout::compute_with_options(w, h, &entries, false);
            let with = ChromeLayout::compute_with_options(w, h, &entries, true);

            assert_eq!(
                without.address_share_button, None,
                "share button hidden when endpoint unset at {w}x{h}"
            );
            assert_eq!(
                without.address_bar.width, expected_addr_w_without,
                "address bar width unchanged when share hidden at {w}x{h}"
            );
            let share = with
                .address_share_button
                .expect("share button present when endpoint configured");
            assert_eq!(
                share,
                RectF::new(w - 178.0, 7.0, 30.0, 30.0),
                "share button occupies 30x30 slot 8px left of vault at {w}x{h}"
            );
            assert_eq!(
                share.right() + 8.0,
                with.vault_button.x,
                "group gap between share and vault must stay 8px at {w}x{h}"
            );
            assert_eq!(
                with.address_copy_button.right() + 4.0,
                share.x,
                "nav gap between copy and share must be 4px at {w}x{h}"
            );
            assert_eq!(
                with.address_go_button.right() + 4.0,
                with.address_copy_button.x,
                "nav gap between go and copy must be 4px at {w}x{h}"
            );
            assert_eq!(
                with.address_bar.right() + 4.0,
                with.address_go_button.x,
                "nav gap between address bar and go must be 4px at {w}x{h}"
            );
            assert_eq!(
                with.address_bar.width, expected_addr_w_with,
                "address bar shrinks by exactly 34px when share visible at {w}x{h}"
            );
            assert_eq!(
                with.toolbar_rect, without.toolbar_rect,
                "toolbar bounds remain identical at {w}x{h}"
            );
            assert_eq!(
                with.vault_button, without.vault_button,
                "vault button does not shift at {w}x{h}"
            );
        }
    }

    #[test]
    fn vertical_tabs_pinned_divider_and_stacks_compute_scrollable_geometry_without_overlap() {
        for (w, h) in [
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT),
        ] {
            let many = ChromeLayout::compute(w, h, 22);
            assert_eq!(many.entry_rects.len(), 22);
            assert!(
                many.tabs_content_height > many.tabs_viewport_rect.height,
                "22 vertical tabs exceed viewport height and activate vertical scrolling at {w}x{h}"
            );
            assert!(
                many.pinned_divider_rect.is_none(),
                "no pinned divider when all tabs are unpinned"
            );

            let only_pinned = ChromeLayout::compute_with_sidebar(
                w,
                h,
                &[SidebarEntrySpec::PinnedTab, SidebarEntrySpec::PinnedTab],
            );
            assert!(
                only_pinned.pinned_divider_rect.is_none(),
                "no pinned divider when only pinned tabs exist"
            );

            let mixed = ChromeLayout::compute_with_sidebar(
                w,
                h,
                &[
                    SidebarEntrySpec::PinnedTab,
                    SidebarEntrySpec::StackHeader { collapsed: false },
                    SidebarEntrySpec::StackedTab,
                    SidebarEntrySpec::StackedTab,
                    SidebarEntrySpec::StackHeader { collapsed: true },
                    SidebarEntrySpec::UnpinnedTab,
                ],
            );
            let div = mixed
                .pinned_divider_rect
                .expect("divider drawn between pinned and unpinned sections");
            assert!(
                mixed.entry_rects[0].bottom() < div.y && div.bottom() < mixed.entry_rects[1].y,
                "divider sits strictly between last pinned row and first unpinned/stack row"
            );
            assert_eq!(
                mixed.entry_rects[1].height, 30.0,
                "stack header row is 30px"
            );
            assert!(
                mixed.entry_rects[2].x > mixed.entry_rects[1].x,
                "expanded stack member rows are indented relative to stack header"
            );
            assert_eq!(
                mixed.stack_rail_rects.len(),
                1,
                "only expanded stack with visible children produces a vertical guide rail"
            );
            assert_eq!(mixed.stack_rail_rects[0].0, 1);
        }
    }

    #[test]
    fn resolves_macos_keyboard_shortcuts_and_tab_indices() {
        let cmd = KeyModifiers::CMD;
        let cmd_shift = KeyModifiers::CMD.union(KeyModifiers::SHIFT);
        let cmd_alt = KeyModifiers::CMD.union(KeyModifiers::ALT);

        let expected = [
            ("n", cmd, ShortcutCommand::NewWindow),
            ("t", cmd, ShortcutCommand::NewTab),
            ("w", cmd, ShortcutCommand::CloseTab),
            ("W", cmd_shift, ShortcutCommand::CloseWindow),
            ("l", cmd, ShortcutCommand::FocusAddressBar),
            ("r", cmd, ShortcutCommand::ReloadTab),
            (".", cmd, ShortcutCommand::StopLoading),
            ("[", cmd, ShortcutCommand::NavigateBack),
            ("]", cmd, ShortcutCommand::NavigateForward),
            ("N", cmd_shift, ShortcutCommand::OpenWorkspaceSheet),
            ("L", cmd_shift, ShortcutCommand::VaultPrimaryAction),
            ("l", cmd_alt, ShortcutCommand::LockVault),
            ("1", cmd, ShortcutCommand::SelectTabSlot(0)),
            ("8", cmd, ShortcutCommand::SelectTabSlot(7)),
            ("9", cmd, ShortcutCommand::SelectLastTab),
        ];
        for (key, mods, exp) in expected {
            assert_eq!(
                resolve_shortcut(key, mods),
                Some(exp),
                "shortcut mismatch for key={key} mods={mods:?}"
            );
        }
        assert_eq!(
            resolve_shortcut("t", KeyModifiers::NONE),
            None,
            "unmodified key must not trigger shortcut"
        );

        assert_eq!(
            resolve_tab_index_for_shortcut(ShortcutCommand::SelectTabSlot(2), 5),
            Some(2),
            "Cmd+3 selects index 2 when 5 tabs open"
        );
        assert_eq!(
            resolve_tab_index_for_shortcut(ShortcutCommand::SelectTabSlot(7), 5),
            None,
            "Cmd+8 is out-of-range no-op when only 5 tabs open"
        );
        assert_eq!(
            resolve_tab_index_for_shortcut(ShortcutCommand::SelectLastTab, 5),
            Some(4),
            "Cmd+9 selects last tab (index 4)"
        );
    }

    fn assert_network_plist(plist: &str) {
        fn value<'a>(dict: roxmltree::Node<'a, 'a>, key: &str) -> roxmltree::Node<'a, 'a> {
            assert!(dict.has_tag_name("dict"), "expected dictionary for {key}");
            dict.children()
                .find(|n| n.has_tag_name("key") && n.text() == Some(key))
                .and_then(|n| n.next_sibling_element())
                .unwrap_or_else(|| panic!("missing {key}"))
        }
        let doc = roxmltree::Document::parse_with_options(
            plist,
            roxmltree::ParsingOptions {
                allow_dtd: true,
                ..Default::default()
            },
        )
        .unwrap();
        let root = doc.root_element().first_element_child().unwrap();
        for (key, name_key, name, rank, items, expected) in [
            (
                "CFBundleURLTypes",
                "CFBundleURLName",
                "Web site URL",
                "Default",
                "CFBundleURLSchemes",
                ["http", "https"],
            ),
            (
                "CFBundleDocumentTypes",
                "CFBundleTypeName",
                "HTML Document",
                "Alternate",
                "LSItemContentTypes",
                ["public.html", "public.xhtml"],
            ),
        ] {
            let types = value(root, key);
            assert!(types.has_tag_name("array"), "{key}");
            let dict = types.first_element_child().unwrap();
            assert!(dict.next_sibling_element().is_none(), "single {key}");
            for (field, text) in [
                (name_key, name),
                ("CFBundleTypeRole", "Viewer"),
                ("LSHandlerRank", rank),
            ] {
                let node = value(dict, field);
                assert!(node.has_tag_name("string"), "{field}");
                assert_eq!(node.text(), Some(text));
            }
            let array = value(dict, items);
            assert!(array.has_tag_name("array"), "{items}");
            assert_eq!(
                array
                    .children()
                    .filter(roxmltree::Node::is_element)
                    .map(|n| {
                        assert!(n.has_tag_name("string"), "{items}");
                        n.text().unwrap()
                    })
                    .collect::<Vec<_>>(),
                expected
            );
        }
        let ats = value(root, "NSAppTransportSecurity");
        for key in [
            "NSAllowsArbitraryLoadsInWebContent",
            "NSAllowsLocalNetworking",
        ] {
            assert!(
                value(ats, key).has_tag_name("true"),
                "{key} must be enabled"
            );
        }
        let usage = value(root, "NSLocalNetworkUsageDescription");
        assert!(
            usage.has_tag_name("string") && usage.text().unwrap().contains("ローカルネットワーク"),
            "explain LAN access"
        );
        let downloads_usage = value(root, "NSDownloadsFolderUsageDescription");
        assert!(
            downloads_usage.has_tag_name("string")
                && downloads_usage
                    .text()
                    .unwrap()
                    .contains("ダウンロードフォルダ"),
            "explain Downloads folder access"
        );
        let desktop_usage = value(root, "NSDesktopFolderUsageDescription");
        assert!(
            desktop_usage.has_tag_name("string")
                && desktop_usage.text().unwrap().contains("デスクトップ"),
            "explain Desktop folder access"
        );
        let documents_usage = value(root, "NSDocumentsFolderUsageDescription");
        assert!(
            documents_usage.has_tag_name("string")
                && documents_usage.text().unwrap().contains("書類フォルダ"),
            "explain Documents folder access"
        );
    }

    #[test]
    fn parses_cli_flags_state_paths_and_generates_macos_14_info_plist() {
        let mac_path = default_state_path_from_env("macos", Some(Path::new("/Users/alice")), None);
        assert_eq!(
            mac_path,
            PathBuf::from("/Users/alice/Library/Application Support/starstream-browser/state.json"),
            "macOS default state path uses Application Support"
        );

        let linux_path = default_state_path_from_env("linux", Some(Path::new("/home/alice")), None);
        assert_eq!(
            linux_path,
            PathBuf::from("/home/alice/.local/share/starstream-browser/state.json"),
            "Linux default state path uses .local/share"
        );

        assert_eq!(
            parse_cli_args(["starstream-browser", "--version"], None, mac_path.clone()).unwrap(),
            CliAction::Version,
            "--version parsed"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "--print-info-plist"],
                None,
                mac_path.clone()
            )
            .unwrap(),
            CliAction::PrintInfoPlist,
            "--print-info-plist parsed"
        );
        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "--smoke-verify",
                    "/tmp/out",
                    "--state",
                    "/tmp/custom.json"
                ],
                None,
                mac_path.clone()
            )
            .unwrap(),
            CliAction::SmokeVerify {
                out_dir: PathBuf::from("/tmp/out"),
                state_path: Some(PathBuf::from("/tmp/custom.json")),
            },
            "--smoke-verify with --state parsed"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "-psn_0_12345"],
                None,
                mac_path.clone()
            )
            .unwrap(),
            CliAction::RunApp {
                state_path: mac_path.clone(),
                background: false,
                smoke_capture_png: None,
                mcp_listen: None,
            },
            "macOS LaunchServices -psn_ argument ignored cleanly"
        );
        assert!(
            parse_cli_args(["starstream-browser", "--unknown-flag"], None, mac_path).is_err(),
            "unknown CLI flag must return Err"
        );

        let plist = macos_info_plist_xml("0.1.0");
        assert_network_plist(&plist);
        assert!(
            plist.contains("<key>CFBundleExecutable</key>")
                && plist.contains("<string>starstream-browser</string>")
                && plist.contains("<key>CFBundleIdentifier</key>")
                && plist.contains("<string>io.github.miyabisun.starstream-browser</string>")
                && plist.contains("<key>LSMinimumSystemVersion</key>")
                && plist.contains("<string>14.0</string>")
                && plist.contains("<string>0.1.0</string>"),
            "generated Info.plist must target macOS 14.0+, use public bundle ID, and match package version: {plist}"
        );
    }

    #[test]
    fn validates_smoke_capture_window_png_cli_option() {
        let mac_path = default_state_path_from_env("macos", Some(Path::new("/Users/alice")), None);
        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "-psn_0_98765",
                    "--state",
                    "/tmp/app-state.json",
                    "--smoke-capture-window-png",
                    "/tmp/launch-window.png"
                ],
                None,
                mac_path.clone()
            )
            .unwrap(),
            CliAction::RunApp {
                state_path: PathBuf::from("/tmp/app-state.json"),
                background: true,
                smoke_capture_png: Some(PathBuf::from("/tmp/launch-window.png")),
                mcp_listen: None,
            },
            "--smoke-capture-window-png with valid .png path parsed into RunApp"
        );

        for invalid_args in [
            vec!["starstream-browser", "--smoke-capture-window-png"],
            vec!["starstream-browser", "--smoke-capture-window-png", ""],
            vec!["starstream-browser", "--smoke-capture-window-png", "   "],
            vec![
                "starstream-browser",
                "--smoke-capture-window-png",
                "/tmp/no-extension",
            ],
            vec![
                "starstream-browser",
                "--smoke-capture-window-png",
                "/tmp/wrong-ext.jpg",
            ],
            vec![
                "starstream-browser",
                "--smoke-capture-window-png",
                "/tmp/upper.PNG",
            ],
            vec![
                "starstream-browser",
                "--smoke-capture-window-png",
                "/tmp/.png",
            ],
            vec![
                "starstream-browser",
                "--smoke-capture-window-png",
                "/tmp/dir.png/",
            ],
            vec![
                "starstream-browser",
                "--smoke-verify",
                "/tmp/out",
                "--smoke-capture-window-png",
                "/tmp/shot.png",
            ],
        ] {
            assert!(
                parse_cli_args(&invalid_args, None, mac_path.clone()).is_err(),
                "invalid --smoke-capture-window-png args must return Err: {invalid_args:?}"
            );
        }
    }

    fn build_minimal_png(width: u32, height: u32, include_iend: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        buf.extend_from_slice(&13_u32.to_be_bytes());
        buf.extend_from_slice(b"IHDR");
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(&[8, 6, 0, 0, 0]);
        buf.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // synthetic CRC
        if include_iend {
            buf.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
        }
        buf
    }

    #[test]
    fn validates_complete_png_dimensions_and_rejects_corrupt_or_truncated_images() {
        let valid_retina = build_minimal_png(2560, 1600, true);
        assert_eq!(
            parse_png_dimensions(&valid_retina).unwrap(),
            (2560, 1600),
            "valid complete PNG returns exact (width, height)"
        );

        assert!(
            parse_png_dimensions(&[]).is_err(),
            "empty byte slice must be rejected"
        );

        let mut bad_sig = build_minimal_png(1280, 800, true);
        bad_sig[0] = b'J';
        assert!(
            parse_png_dimensions(&bad_sig).is_err(),
            "non-PNG magic signature must be rejected"
        );

        let zero_w = build_minimal_png(0, 800, true);
        assert!(
            parse_png_dimensions(&zero_w).is_err(),
            "zero-width PNG header must be rejected"
        );

        let zero_h = build_minimal_png(1280, 0, true);
        assert!(
            parse_png_dimensions(&zero_h).is_err(),
            "zero-height PNG header must be rejected"
        );

        let truncated = build_minimal_png(1280, 800, false);
        assert!(
            parse_png_dimensions(&truncated).is_err(),
            "truncated PNG missing trailing IEND chunk must be rejected"
        );
    }

    #[test]
    fn background_and_primary() {
        assert!(
            matches!(
                parse_cli_args(["app", "--smoke-background"], None, PathBuf::new()),
                Ok(CliAction::RunApp {
                    background: true,
                    ..
                })
            ),
            "explicit background"
        );
        for unlocked in [true, false] {
            assert_eq!(
                resolve_vault_toolbar_control(unlocked, 1).tier,
                if unlocked {
                    ButtonTier::Secondary
                } else {
                    ButtonTier::Quiet
                },
                "update owns primary"
            );
        }
    }

    #[test]
    fn platform_primary_shortcuts() {
        use KeyModifiers as M;
        for (mac, primary, wrong) in [(true, M::CMD, M::CTRL), (false, M::CTRL, M::CMD)] {
            for (key, mods, expected) in [
                ("n", primary, ShortcutCommand::NewWindow),
                (
                    "N",
                    primary.union(M::SHIFT),
                    ShortcutCommand::OpenWorkspaceSheet,
                ),
                ("t", primary, ShortcutCommand::NewTab),
                ("9", primary, ShortcutCommand::SelectLastTab),
            ] {
                assert_eq!(
                    resolve_shortcut_for_platform(key, mods, mac),
                    Some(expected)
                );
            }
            for mods in [
                wrong,
                wrong.union(primary),
                primary.union(M::ALT),
                primary.union(M::ALT).union(M::SHIFT),
            ] {
                assert_eq!(resolve_shortcut_for_platform("n", mods, mac), None);
            }
        }
    }

    #[test]
    fn parses_mcp_listen_flag_and_mcp_stdio_subcommand() {
        let default_path = PathBuf::from("/tmp/state.json");
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "--mcp-listen", "127.0.0.1:0"],
                None,
                default_path.clone(),
            )
            .expect("valid ephemeral mcp listen addr"),
            CliAction::RunApp {
                state_path: default_path.clone(),
                background: false,
                smoke_capture_png: None,
                mcp_listen: Some("127.0.0.1:0".to_owned()),
            },
            "--mcp-listen 127.0.0.1:0 parses cleanly"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "--mcp-listen", "OFF"],
                None,
                default_path.clone(),
            )
            .expect("valid mcp listen off"),
            CliAction::RunApp {
                state_path: default_path.clone(),
                background: false,
                smoke_capture_png: None,
                mcp_listen: Some("off".to_owned()),
            },
            "--mcp-listen off disables MCP server explicitly"
        );
        for bad in ["", "localhost:45921", "not-an-addr", "127.0.0.1"] {
            assert!(
                parse_cli_args(
                    ["starstream-browser", "--mcp-listen", bad],
                    None,
                    default_path.clone(),
                )
                .is_err(),
                "invalid --mcp-listen value must return Err: {bad}"
            );
        }
        assert!(
            parse_cli_args(
                ["starstream-browser", "--mcp-listen"],
                None,
                default_path.clone()
            )
            .is_err(),
            "missing --mcp-listen value must return Err"
        );

        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "mcp",
                    "--url",
                    "http://127.0.0.1:45921/mcp"
                ],
                None,
                default_path.clone(),
            )
            .expect("mcp stdio with explicit url"),
            CliAction::McpStdio {
                url: "http://127.0.0.1:45921/mcp".to_owned(),
            },
            "mcp --url parses into CliAction::McpStdio"
        );
        assert!(
            matches!(
                parse_cli_args(["starstream-browser", "mcp"], None, default_path.clone())
                    .expect("mcp stdio default url"),
                CliAction::McpStdio { ref url } if url.starts_with("http://") || url.starts_with("https://")
            ),
            "mcp without --url resolves to default HTTP MCP URL"
        );
        for bad_url in ["file:///tmp/mcp", "not-a-url", "ftp://127.0.0.1/mcp"] {
            assert!(
                parse_cli_args(
                    ["starstream-browser", "mcp", "--url", bad_url],
                    None,
                    default_path.clone(),
                )
                .is_err(),
                "invalid mcp --url must return Err: {bad_url}"
            );
        }
        assert!(
            parse_cli_args(
                ["starstream-browser", "mcp", "--unknown"],
                None,
                default_path,
            )
            .is_err(),
            "unknown option under mcp subcommand must return Err"
        );
    }

    #[test]
    fn parses_admin_cli_subcommands_and_rejects_password_argument() {
        let default_path = PathBuf::from("/tmp/default-state.json");
        let env_path = Some(PathBuf::from("/tmp/env-state.json"));

        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "status"],
                env_path.clone(),
                default_path.clone()
            )
            .expect("status parses"),
            CliAction::Admin {
                state_path: PathBuf::from("/tmp/env-state.json"),
                command: AdminCliCommand::Status,
            },
            "status uses STARSTREAM_STATE_PATH when --state is omitted"
        );

        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "vault",
                    "unlock",
                    "--email",
                    "alice@example.com",
                    "--server",
                    "http://127.0.0.1:8080",
                    "--two-factor-code",
                    "123456",
                    "--password-stdin",
                    "--state",
                    "/tmp/custom.json",
                ],
                None,
                default_path.clone(),
            )
            .expect("vault unlock parses"),
            CliAction::Admin {
                state_path: PathBuf::from("/tmp/custom.json"),
                command: AdminCliCommand::Vault(VaultCliCommand::Unlock {
                    email: "alice@example.com".into(),
                    target: VaultCliTarget::CustomServer("http://127.0.0.1:8080".into()),
                    two_factor_code: Some("123456".into()),
                    password_stdin: true,
                }),
            },
            "vault unlock parses all supported flags"
        );

        // Passing --password on CLI arguments must always be rejected for security.
        assert!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "vault",
                    "unlock",
                    "--email",
                    "alice@example.com",
                    "--password",
                    "secret",
                ],
                None,
                default_path.clone(),
            )
            .is_err(),
            "--password flag must be rejected"
        );
        assert!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "vault",
                    "unlock",
                    "--email",
                    "alice@example.com",
                    "--password=secret",
                ],
                None,
                default_path.clone(),
            )
            .is_err(),
            "--password=VALUE flag must be rejected"
        );

        // Mutually exclusive --region and --server must be rejected.
        assert!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "vault",
                    "unlock",
                    "--email",
                    "alice@example.com",
                    "--region",
                    "us",
                    "--server",
                    "https://vault.example.com",
                ],
                None,
                default_path,
            )
            .is_err(),
            "--region and --server cannot be combined"
        );
    }

    #[test]
    fn parses_admin_folder_and_workspace_subcommands() {
        let default_path = PathBuf::from("/tmp/default-state.json");

        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "vault", "allow-folder", "AI"],
                None,
                default_path.clone(),
            )
            .expect("vault allow-folder parses"),
            CliAction::Admin {
                state_path: default_path.clone(),
                command: AdminCliCommand::Vault(VaultCliCommand::AllowFolder("AI".into())),
            },
            "vault allow-folder parses"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "vault", "disallow-folder", "Personal"],
                None,
                default_path.clone(),
            )
            .expect("vault disallow-folder parses"),
            CliAction::Admin {
                state_path: default_path.clone(),
                command: AdminCliCommand::Vault(VaultCliCommand::DisallowFolder("Personal".into())),
            },
            "vault disallow-folder parses"
        );
        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "workspace",
                    "create",
                    "Agent",
                    "--preferred-folder",
                    "AI",
                ],
                None,
                default_path.clone(),
            )
            .expect("workspace create parses"),
            CliAction::Admin {
                state_path: default_path.clone(),
                command: AdminCliCommand::Workspace(WorkspaceCliCommand::Create {
                    name: "Agent".into(),
                    preferred_folder: Some("AI".into()),
                }),
            },
            "workspace create parses"
        );
        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "workspace",
                    "set-mcp-access",
                    "Agent",
                    "deny",
                ],
                None,
                default_path,
            )
            .expect("workspace set-mcp-access parses"),
            CliAction::Admin {
                state_path: PathBuf::from("/tmp/default-state.json"),
                command: AdminCliCommand::Workspace(WorkspaceCliCommand::SetMcpAccess {
                    target: "Agent".into(),
                    allow: false,
                }),
            },
            "workspace set-mcp-access parses deny"
        );
    }

    #[test]
    fn parses_admin_sync_subcommands() {
        let default_path = PathBuf::from("/tmp/default-state.json");
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "sync", "status"],
                None,
                default_path.clone(),
            )
            .expect("sync status parses"),
            CliAction::Admin {
                state_path: default_path.clone(),
                command: AdminCliCommand::Sync(SyncCliCommand::Status),
            },
            "sync status parses"
        );
        assert_eq!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "sync",
                    "set-url",
                    "https://sync.example.com/",
                    "--state",
                    "/tmp/custom-state.json",
                ],
                None,
                default_path.clone(),
            )
            .expect("sync set-url parses"),
            CliAction::Admin {
                state_path: PathBuf::from("/tmp/custom-state.json"),
                command: AdminCliCommand::Sync(SyncCliCommand::SetUrl(
                    "https://sync.example.com".into()
                )),
            },
            "sync set-url normalizes trailing slash and parses --state"
        );
        assert!(
            parse_cli_args(
                [
                    "starstream-browser",
                    "sync",
                    "set-url",
                    "ftp://sync.example.com"
                ],
                None,
                default_path.clone(),
            )
            .is_err(),
            "sync set-url rejects non-http(s) URLs"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "sync", "clear-url"],
                None,
                default_path.clone(),
            )
            .expect("sync clear-url parses"),
            CliAction::Admin {
                state_path: default_path.clone(),
                command: AdminCliCommand::Sync(SyncCliCommand::ClearUrl),
            },
            "sync clear-url parses"
        );
        assert_eq!(
            parse_cli_args(
                ["starstream-browser", "sync", "now"],
                None,
                default_path.clone(),
            )
            .expect("sync now parses"),
            CliAction::Admin {
                state_path: default_path,
                command: AdminCliCommand::Sync(SyncCliCommand::Now),
            },
            "sync now parses"
        );
        assert!(
            cli_usage_text().contains("sync <status|set-url|clear-url|now>"),
            "usage text documents sync subcommands"
        );
    }

    #[test]
    fn resolves_remote_login_bell_toolbar_control_tiers_and_badges() {
        let unset = resolve_remote_login_toolbar_control(false, 3);
        assert_eq!(
            unset.tier,
            ButtonTier::Quiet,
            "unconfigured sync stays quiet"
        );
        assert_eq!(unset.badge, None, "unconfigured sync has no badge");
        assert_eq!(unset.pending_count, 0, "unconfigured pending count is 0");

        let zero = resolve_remote_login_toolbar_control(true, 0);
        assert_eq!(zero.tier, ButtonTier::Quiet, "zero pending stays quiet");
        assert_eq!(zero.badge, None, "zero pending has no badge");

        let one = resolve_remote_login_toolbar_control(true, 1);
        assert_eq!(one.tier, ButtonTier::Secondary, "pending >= 1 is secondary");
        assert_eq!(one.badge.as_deref(), Some("1"), "badge shows exact count");

        let many = resolve_remote_login_toolbar_control(true, 12);
        assert_eq!(
            many.tier,
            ButtonTier::Secondary,
            "pending >= 10 is secondary"
        );
        assert_eq!(
            many.badge.as_deref(),
            Some("9+"),
            "badge caps at 9+ when >= 10"
        );
        assert!(
            many.tooltip.contains("12"),
            "tooltip keeps exact count for accessibility"
        );
    }

    #[test]
    fn parses_png_and_jpeg_image_dimensions_and_rejects_malformed_inputs() {
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, 320, 200);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut writer = enc.write_header().expect("png header");
            writer
                .write_image_data(&vec![0u8; 320 * 200 * 4])
                .expect("png pixels");
        }
        assert_eq!(
            parse_image_dimensions(&png_bytes),
            Ok((320, 200)),
            "parse_image_dimensions accepts valid PNG"
        );

        // Minimal valid JPEG with APP0 + SOF0 (1280x800) + EOI.
        let jpeg_sof0 = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, // APP0
            0xFF, 0xC0, 0x00, 0x0B, 0x08, // SOF0, len=11, precision=8
            0x03, 0x20, // height = 800
            0x05, 0x00, // width = 1280
            0x01, 0x01, 0x11, 0x00, // 1 component
            0xFF, 0xD9, // EOI
        ];
        assert_eq!(
            parse_image_dimensions(&jpeg_sof0),
            Ok((1280, 800)),
            "parse_image_dimensions accepts valid SOF0 JPEG"
        );

        // Progressive SOF2 JPEG (640x480) with padding FF bytes and RST0 standalone marker.
        let jpeg_sof2 = vec![
            0xFF, 0xD8, 0xFF, 0xD0, 0xFF, 0xFF, 0xC2, 0x00, 0x0B, 0x08, 0x01, 0xE0, 0x02, 0x80,
            0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
        ];
        assert_eq!(
            parse_image_dimensions(&jpeg_sof2),
            Ok((640, 480)),
            "parse_image_dimensions accepts valid SOF2 JPEG"
        );

        let zero_dim_jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x00, 0x05, 0x00, 0x01, 0x01, 0x11,
            0x00, 0xFF, 0xD9,
        ];
        assert!(
            parse_image_dimensions(&zero_dim_jpeg).is_err(),
            "zero-dimension JPEG must be rejected"
        );
        assert!(
            parse_image_dimensions(b"not an image").is_err(),
            "non-image bytes must be rejected"
        );
    }
}
