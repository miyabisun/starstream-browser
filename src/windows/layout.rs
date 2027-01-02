//! Platform-independent Windows shell layout, hit-testing, DPI scaling, shortcut mapping,
//! `WebView2` profile naming, and DIB/PNG compositing utilities.

use std::io::Cursor;

use uuid::Uuid;

use crate::{
    controller::{SerializedRect, SidebarRowViewModel, WindowViewModel},
    theme::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, SystemAppearance},
    ui_state::{
        KeyModifiers, ShortcutCommand, clamp_popup_window_size, resolve_shortcut_for_platform,
    },
    url_input::WebOrigin,
};

pub const STANDARD_DPI: u32 = 96;
pub const POPUP_ORIGIN_BAR_HEIGHT_PX: f64 = 34.0;
pub const POPUP_VAULT_BUTTON_SIZE_PX: f64 = 28.0;
pub const TAB_CLOSE_BUTTON_SIZE_PX: f64 = 20.0;
pub const WORKSPACE_SHEET_MAX_WIDTH_PX: f64 = 480.0;
pub const WORKSPACE_SHEET_MIN_MARGIN_PX: f64 = 24.0;

/// Integer pixel rectangle (`left`, `top`, `right`, `bottom`) matching Win32 `RECT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PixelRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl PixelRect {
    pub const fn width(self) -> i32 {
        self.right.saturating_sub(self.left)
    }

    pub const fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }
}

/// Converts a floating-point logical coordinate to a clamped `i32` pixel coordinate.
#[expect(
    clippy::cast_possible_truncation,
    reason = "value is explicitly clamped to i32::MIN..=i32::MAX after rounding"
)]
pub fn f64_to_i32_clamped(value: f64) -> i32 {
    if !value.is_finite() {
        return 0;
    }
    value
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
}

/// Converts a `f64` logical coordinate to `f32` for `Direct2D` geometry.
#[expect(
    clippy::cast_possible_truncation,
    reason = "UI coordinates in screen pixels fit cleanly in f32 precision"
)]
pub fn f64_to_f32(value: f64) -> f32 {
    if value.is_finite() { value as f32 } else { 0.0 }
}

/// Converts a non-negative `usize` index/count to `f64` for UI layout math.
#[expect(
    clippy::cast_precision_loss,
    reason = "UI row indices and tab counts are small integers well below 2^53"
)]
pub const fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

/// Normalizes a Win32 DPI value, falling back to `96` when invalid.
pub const fn effective_dpi(dpi: u32) -> u32 {
    if dpi == 0 { STANDARD_DPI } else { dpi }
}

/// Returns the DPI scale factor (`dpi / 96.0`) as `f64`.
pub fn dpi_scale_f64(dpi: u32) -> f64 {
    f64::from(effective_dpi(dpi)) / f64::from(STANDARD_DPI)
}

/// Scales a logical DIP coordinate to physical pixels for a given DPI.
pub fn logical_to_physical_px(logical: f64, dpi: u32) -> i32 {
    f64_to_i32_clamped(logical * dpi_scale_f64(dpi))
}

/// Converts a physical pixel coordinate back to logical DIPs for a given DPI.
pub fn physical_to_logical_px(physical: i32, dpi: u32) -> f64 {
    f64::from(physical) / dpi_scale_f64(dpi)
}

/// Converts a logical `SerializedRect` into a physical pixel `PixelRect`.
pub fn rect_logical_to_physical(rect: SerializedRect, dpi: u32) -> PixelRect {
    let left = logical_to_physical_px(rect.x, dpi);
    let top = logical_to_physical_px(rect.y, dpi);
    let right = logical_to_physical_px(rect.x + rect.width, dpi).max(left);
    let bottom = logical_to_physical_px(rect.y + rect.height, dpi).max(top);
    PixelRect {
        left,
        top,
        right,
        bottom,
    }
}

/// Returns the minimum client size in physical pixels for `WM_GETMINMAXINFO`.
pub fn min_client_size_physical(dpi: u32) -> (i32, i32) {
    (
        logical_to_physical_px(MIN_WINDOW_WIDTH, dpi),
        logical_to_physical_px(MIN_WINDOW_HEIGHT, dpi),
    )
}

/// Derives a deterministic, `WebView2`-compliant `ProfileName` for a Workspace UUID.
///
/// `WebView2` restricts `ICoreWebView2ControllerOptions::SetProfileName` to at most 64
/// characters drawn from ASCII alphanumerics and `_ . -`, case-insensitive.
pub fn webview2_profile_name_for_workspace(workspace_id: Uuid) -> String {
    format!("ws_{}", workspace_id.simple())
}

/// Resolves Windows `AppsUseLightTheme` registry `DWORD` (`0` = Dark, `1` = Light) to
/// `SystemAppearance`, defaulting to Dark when unreadable.
pub const fn appearance_from_apps_use_light_theme(dword: Option<u32>) -> SystemAppearance {
    match dword {
        Some(1) => SystemAppearance::Light,
        _ => SystemAppearance::Dark,
    }
}

/// Determines whether a `NewWindowRequested` event with given `WindowFeatures` should open
/// as an OAuth popup child window (`Some((width, height))`) or as a normal tab (`None`).
pub fn should_open_as_oauth_popup(has_size: bool, width: u32, height: u32) -> Option<(f64, f64)> {
    if !has_size {
        return None;
    }
    let w = (width > 0).then(|| f64::from(width));
    let h = (height > 0).then(|| f64::from(height));
    Some(clamp_popup_window_size(w, h))
}

/// Extracts a clean origin string for the 34px OAuth popup header, middle-truncating long hosts.
pub fn format_popup_origin(raw_url: &str, max_chars: usize) -> String {
    let origin = WebOrigin::from_url_str(raw_url).map_or_else(
        || {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                "about:blank".to_owned()
            } else {
                trimmed.to_owned()
            }
        },
        |o| o.to_string(),
    );
    middle_truncate(&origin, max_chars)
}

/// Middle-truncates a string to at most `max_chars` Unicode scalar values using `…`.
pub fn middle_truncate(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return text.to_owned();
    }
    let head_len = (max_chars - 1) / 2;
    let tail_len = max_chars - 1 - head_len;
    let mut out = String::with_capacity(text.len());
    for &ch in &chars[..head_len] {
        out.push(ch);
    }
    out.push('…');
    for &ch in &chars[chars.len() - tail_len..] {
        out.push(ch);
    }
    out
}

/// Clamps the vertical tab sidebar scroll offset within `[0.0, max_scroll]`.
pub fn clamp_sidebar_scroll(scroll_y: f64, content_height: f64, viewport_height: f64) -> f64 {
    if !scroll_y.is_finite() {
        return 0.0;
    }
    let max_scroll = (content_height - viewport_height).max(0.0);
    scroll_y.clamp(0.0, max_scroll)
}

/// Tests whether logical point `(x, y)` lies inside `rect`.
pub fn rect_contains(rect: SerializedRect, x: f64, y: f64) -> bool {
    x >= rect.x && x < rect.x + rect.width && y >= rect.y && y < rect.y + rect.height
}

/// Computes the right-aligned close-button rectangle for an unpinned tab row in document coords.
pub fn tab_close_button_rect(row_rect: SerializedRect) -> SerializedRect {
    let size = TAB_CLOSE_BUTTON_SIZE_PX;
    SerializedRect {
        x: (row_rect.x + row_rect.width - size - 6.0).max(row_rect.x),
        y: row_rect.y + (row_rect.height - size) * 0.5,
        width: size,
        height: size,
    }
}

/// Geometry of the 34px read-only OAuth popup header and child `WebView2` bounds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PopupChromeLayout {
    pub origin_bar_rect: SerializedRect,
    pub origin_text_rect: SerializedRect,
    pub vault_button_rect: SerializedRect,
    pub webview_rect: SerializedRect,
}

/// Computes the OAuth popup chrome layout in logical window coordinates.
pub fn compute_popup_chrome_layout(window_width: f64, window_height: f64) -> PopupChromeLayout {
    let w = window_width.max(320.0);
    let h = window_height.max(POPUP_ORIGIN_BAR_HEIGHT_PX + 100.0);
    let bar_h = POPUP_ORIGIN_BAR_HEIGHT_PX;
    let btn_s = POPUP_VAULT_BUTTON_SIZE_PX;
    let pad_x = 8.0;
    let vault_button_rect = SerializedRect {
        x: (w - pad_x - btn_s).max(pad_x),
        y: (bar_h - btn_s) * 0.5,
        width: btn_s,
        height: btn_s,
    };
    let origin_text_rect = SerializedRect {
        x: 12.0,
        y: 0.0,
        width: (vault_button_rect.x - 12.0 - 8.0).max(60.0),
        height: bar_h - 1.0,
    };
    PopupChromeLayout {
        origin_bar_rect: SerializedRect {
            x: 0.0,
            y: 0.0,
            width: w,
            height: bar_h,
        },
        origin_text_rect,
        vault_button_rect,
        webview_rect: SerializedRect {
            x: 0.0,
            y: bar_h,
            width: w,
            height: (h - bar_h).max(0.0),
        },
    }
}

/// Interactive row geometry inside the Workspace management modal sheet.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceSheetRowRects {
    pub workspace_id: String,
    pub row_rect: SerializedRect,
    pub switch_rect: SerializedRect,
    pub delete_rect: SerializedRect,
}

/// Complete layout geometry for the `WorkspaceSheet` modal dialog.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceSheetLayout {
    pub card_rect: SerializedRect,
    pub close_button_rect: SerializedRect,
    pub workspace_rows: Vec<WorkspaceSheetRowRects>,
    pub name_input_rect: SerializedRect,
    pub folder_input_rect: SerializedRect,
    pub create_button_rect: SerializedRect,
    pub delete_cancel_rect: Option<SerializedRect>,
    pub delete_confirm_rect: Option<SerializedRect>,
}

fn build_delete_confirm_sheet_layout(
    card_rect: SerializedRect,
    close_button_rect: SerializedRect,
    pad: f64,
) -> WorkspaceSheetLayout {
    let btn_h = 32.0;
    let btn_y = card_rect.y + card_rect.height - pad - btn_h;
    let confirm_w = 136.0;
    let cancel_w = 104.0;
    let delete_confirm_rect = SerializedRect {
        x: card_rect.x + card_rect.width - pad - confirm_w,
        y: btn_y,
        width: confirm_w,
        height: btn_h,
    };
    let delete_cancel_rect = SerializedRect {
        x: delete_confirm_rect.x - 8.0 - cancel_w,
        y: btn_y,
        width: cancel_w,
        height: btn_h,
    };
    let empty = SerializedRect {
        x: 0.0,
        y: 0.0,
        width: 0.0,
        height: 0.0,
    };
    WorkspaceSheetLayout {
        card_rect,
        close_button_rect,
        workspace_rows: Vec::new(),
        name_input_rect: empty,
        folder_input_rect: empty,
        create_button_rect: empty,
        delete_cancel_rect: Some(delete_cancel_rect),
        delete_confirm_rect: Some(delete_confirm_rect),
    }
}

fn build_workspace_sheet_rows(
    vm: &WindowViewModel,
    max_visible_rows: usize,
    inner_x: f64,
    inner_w: f64,
    start_y: f64,
    item_height: f64,
    row_gap: f64,
) -> Vec<WorkspaceSheetRowRects> {
    let mut cursor_y = start_y;
    let mut workspace_rows = Vec::with_capacity(vm.workspaces.len().min(max_visible_rows));
    for ws in vm.workspaces.iter().take(max_visible_rows) {
        let row_rect = SerializedRect {
            x: inner_x,
            y: cursor_y,
            width: inner_w,
            height: item_height,
        };
        let del_w = 56.0;
        let del_rect = SerializedRect {
            x: row_rect.x + row_rect.width - del_w - 6.0,
            y: cursor_y + 5.0,
            width: del_w,
            height: 28.0,
        };
        let switch_rect = SerializedRect {
            x: row_rect.x,
            y: cursor_y,
            width: (del_rect.x - row_rect.x - 6.0).max(60.0),
            height: item_height,
        };
        workspace_rows.push(WorkspaceSheetRowRects {
            workspace_id: ws.id.clone(),
            row_rect,
            switch_rect,
            delete_rect: del_rect,
        });
        cursor_y += item_height + row_gap;
    }
    workspace_rows
}

/// Computes the `WorkspaceSheet` card and control rectangles within `(win_w, win_h)`.
pub fn compute_workspace_sheet_layout(
    win_w: f64,
    win_h: f64,
    vm: &WindowViewModel,
) -> WorkspaceSheetLayout {
    let card_w =
        (win_w - WORKSPACE_SHEET_MIN_MARGIN_PX * 2.0).clamp(360.0, WORKSPACE_SHEET_MAX_WIDTH_PX);
    let max_visible_rows = 5usize;
    let visible_count = vm.workspaces.len().min(max_visible_rows);
    let item_height = 38.0;
    let row_gap = 6.0;
    let list_total_height = if visible_count == 0 {
        0.0
    } else {
        usize_to_f64(visible_count) * item_height
            + usize_to_f64(visible_count.saturating_sub(1)) * row_gap
    };
    let is_confirming_delete = vm.pending_delete_workspace_id.is_some();
    let card_h = if is_confirming_delete {
        212.0
    } else {
        let error_extra = if vm.overlay_error.is_some() {
            34.0
        } else {
            0.0
        };
        (232.0 + list_total_height + error_extra).min(win_h - WORKSPACE_SHEET_MIN_MARGIN_PX * 2.0)
    };
    let card_x = ((win_w - card_w) * 0.5).max(WORKSPACE_SHEET_MIN_MARGIN_PX);
    let card_y = ((win_h - card_h) * 0.5).max(WORKSPACE_SHEET_MIN_MARGIN_PX);
    let card_rect = SerializedRect {
        x: card_x,
        y: card_y,
        width: card_w,
        height: card_h,
    };

    let pad = 16.0;
    let close_button_rect = SerializedRect {
        x: card_x + card_w - pad - 28.0,
        y: card_y + 12.0,
        width: 28.0,
        height: 28.0,
    };

    if is_confirming_delete {
        return build_delete_confirm_sheet_layout(card_rect, close_button_rect, pad);
    }

    let inner_x = card_x + pad;
    let inner_w = card_w - pad * 2.0;
    let workspace_rows = build_workspace_sheet_rows(
        vm,
        max_visible_rows,
        inner_x,
        inner_w,
        card_y + 52.0,
        item_height,
        row_gap,
    );

    let form_top = card_y + card_h - pad - 146.0;
    let input_h = 30.0;
    let name_input_rect = SerializedRect {
        x: inner_x,
        y: form_top + 20.0,
        width: inner_w,
        height: input_h,
    };
    let folder_input_rect = SerializedRect {
        x: inner_x,
        y: name_input_rect.y + input_h + 24.0,
        width: inner_w,
        height: input_h,
    };
    let create_w = 132.0;
    let create_button_rect = SerializedRect {
        x: inner_x + inner_w - create_w,
        y: card_y + card_h - pad - 32.0,
        width: create_w,
        height: 32.0,
    };

    WorkspaceSheetLayout {
        card_rect,
        close_button_rect,
        workspace_rows,
        name_input_rect,
        folder_input_rect,
        create_button_rect,
        delete_cancel_rect: None,
        delete_confirm_rect: None,
    }
}

/// Interactive UI element hit by a pointer position in logical window coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HitTarget {
    BackButton,
    ForwardButton,
    ReloadStopButton,
    AddressBar,
    AddressGoButton,
    AddressCopyButton,
    AddressShareButton,
    VaultButton,
    RemoteLoginButton,
    DownloadsButton,
    HamburgerButton,
    WorkspaceSelectButton,
    WorkspaceAddButton,
    NewTabButton,
    TabRow(String),
    TabCloseButton(String),
    StackHeader(String),
    OverlayScrim,
    WorkspaceSheetClose,
    WorkspaceSheetSwitch(String),
    WorkspaceSheetDelete(String),
    WorkspaceSheetNameInput,
    WorkspaceSheetFolderInput,
    WorkspaceSheetCreate,
    WorkspaceSheetDeleteCancel,
    WorkspaceSheetDeleteConfirm,
    SettingsCloseButton,
    SettingsThemeMode(String),
}

fn hit_test_workspace_sheet(
    vm: &WindowViewModel,
    win_w: f64,
    win_h: f64,
    x: f64,
    y: f64,
) -> Option<HitTarget> {
    let sheet = compute_workspace_sheet_layout(win_w, win_h, vm);
    if rect_contains(sheet.close_button_rect, x, y) {
        return Some(HitTarget::WorkspaceSheetClose);
    }
    if let Some(cancel_r) = sheet.delete_cancel_rect
        && rect_contains(cancel_r, x, y)
    {
        return Some(HitTarget::WorkspaceSheetDeleteCancel);
    }
    if let Some(confirm_r) = sheet.delete_confirm_rect
        && rect_contains(confirm_r, x, y)
    {
        return Some(HitTarget::WorkspaceSheetDeleteConfirm);
    }
    for row in &sheet.workspace_rows {
        if rect_contains(row.delete_rect, x, y) {
            return Some(HitTarget::WorkspaceSheetDelete(row.workspace_id.clone()));
        }
        if rect_contains(row.switch_rect, x, y) {
            return Some(HitTarget::WorkspaceSheetSwitch(row.workspace_id.clone()));
        }
    }
    if rect_contains(sheet.name_input_rect, x, y) {
        return Some(HitTarget::WorkspaceSheetNameInput);
    }
    if rect_contains(sheet.folder_input_rect, x, y) {
        return Some(HitTarget::WorkspaceSheetFolderInput);
    }
    if rect_contains(sheet.create_button_rect, x, y) {
        return Some(HitTarget::WorkspaceSheetCreate);
    }
    (!rect_contains(sheet.card_rect, x, y)).then_some(HitTarget::OverlayScrim)
}

fn hit_test_toolbar(vm: &WindowViewModel, x: f64, y: f64) -> Option<HitTarget> {
    let buttons = [
        (vm.back_rect, HitTarget::BackButton),
        (vm.forward_rect, HitTarget::ForwardButton),
        (vm.reload_stop_rect, HitTarget::ReloadStopButton),
        (vm.address_rect, HitTarget::AddressBar),
        (
            vm.address_actions.address_go_rect,
            HitTarget::AddressGoButton,
        ),
        (
            vm.address_actions.address_copy_rect,
            HitTarget::AddressCopyButton,
        ),
        (vm.vault_rect, HitTarget::VaultButton),
        (vm.remote_login_rect, HitTarget::RemoteLoginButton),
        (vm.downloads_rect, HitTarget::DownloadsButton),
        (vm.hamburger_rect, HitTarget::HamburgerButton),
    ];
    for (rect, target) in buttons {
        if rect_contains(rect, x, y) {
            return Some(target);
        }
    }
    if let Some(share_rect) = vm.address_actions.address_share_rect
        && rect_contains(share_rect, x, y)
    {
        return Some(HitTarget::AddressShareButton);
    }
    None
}

/// Performs deterministic hit-testing against `WindowViewModel` in logical coordinates.
pub fn hit_test_window(
    vm: &WindowViewModel,
    win_w: f64,
    win_h: f64,
    sidebar_scroll_y: f64,
    x: f64,
    y: f64,
) -> Option<HitTarget> {
    if vm.active_overlay == "workspace_sheet" {
        return hit_test_workspace_sheet(vm, win_w, win_h, x, y);
    }
    if vm.active_overlay != "none" {
        return Some(HitTarget::OverlayScrim);
    }
    if let Some(target) = hit_test_toolbar(vm, x, y) {
        return Some(target);
    }
    if rect_contains(vm.workspace_select_rect, x, y) {
        return Some(HitTarget::WorkspaceSelectButton);
    }
    if rect_contains(vm.workspace_add_rect, x, y) {
        return Some(HitTarget::WorkspaceAddButton);
    }
    if rect_contains(vm.new_tab_rect, x, y) {
        return Some(HitTarget::NewTabButton);
    }
    if rect_contains(vm.tabs_viewport_rect, x, y) {
        let doc_x = x - vm.tabs_viewport_rect.x;
        let doc_y = y - vm.tabs_viewport_rect.y + sidebar_scroll_y;
        for row in &vm.sidebar_rows {
            match row {
                SidebarRowViewModel::Tab {
                    tab_id,
                    is_pinned,
                    rect,
                    ..
                } => {
                    if rect_contains(*rect, doc_x, doc_y) {
                        if !is_pinned && rect_contains(tab_close_button_rect(*rect), doc_x, doc_y) {
                            return Some(HitTarget::TabCloseButton(tab_id.clone()));
                        }
                        return Some(HitTarget::TabRow(tab_id.clone()));
                    }
                }
                SidebarRowViewModel::StackHeader { stack_id, rect, .. } => {
                    if rect_contains(*rect, doc_x, doc_y) {
                        return Some(HitTarget::StackHeader(stack_id.clone()));
                    }
                }
            }
        }
    }
    if vm.settings_open && rect_contains(vm.webview_rect, x, y) {
        let close_rect = SerializedRect {
            x: vm.webview_rect.x + vm.webview_rect.width - 24.0 - 32.0,
            y: vm.webview_rect.y + 16.0,
            width: 32.0,
            height: 32.0,
        };
        if rect_contains(close_rect, x, y) {
            return Some(HitTarget::SettingsCloseButton);
        }
        let card_x = vm.webview_rect.x + 24.0;
        let btn_y = vm.webview_rect.y + 116.0;
        for (idx, mode) in ["sumi", "yuki", "auto"].iter().enumerate() {
            let r = SerializedRect {
                x: card_x + 16.0 + usize_to_f64(idx) * 108.0,
                y: btn_y,
                width: 96.0,
                height: 32.0,
            };
            if rect_contains(r, x, y) {
                return Some(HitTarget::SettingsThemeMode((*mode).to_owned()));
            }
        }
    }
    None
}

/// High-level Windows keyboard action resolved from a virtual-key code and modifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsKeyAction {
    Shortcut(ShortcutCommand),
    StepActiveSidebarRow(isize),
    Escape,
}

/// Maps Windows virtual-key codes (`WM_KEYDOWN` / `WM_SYSKEYDOWN`) and modifier state to
/// Starstream keyboard actions.
pub fn resolve_windows_key_action(
    vk: u32,
    ctrl: bool,
    shift: bool,
    alt: bool,
) -> Option<WindowsKeyAction> {
    const VK_ESC: u32 = 0x1B;
    const VK_LEFT: u32 = 0x25;
    const VK_UP: u32 = 0x26;
    const VK_RIGHT: u32 = 0x27;
    const VK_DOWN: u32 = 0x28;
    const VK_F5: u32 = 0x74;
    const VK_OEM_4: u32 = 0xDB; // '['
    const VK_OEM_6: u32 = 0xDD; // ']'

    if vk == VK_ESC && !ctrl && !shift && !alt {
        return Some(WindowsKeyAction::Escape);
    }
    if vk == VK_F5 && !alt {
        return Some(WindowsKeyAction::Shortcut(ShortcutCommand::ReloadTab));
    }
    if alt && !ctrl && !shift {
        return match vk {
            VK_LEFT => Some(WindowsKeyAction::Shortcut(ShortcutCommand::NavigateBack)),
            VK_RIGHT => Some(WindowsKeyAction::Shortcut(ShortcutCommand::NavigateForward)),
            VK_UP => Some(WindowsKeyAction::StepActiveSidebarRow(-1)),
            VK_DOWN => Some(WindowsKeyAction::StepActiveSidebarRow(1)),
            _ => None,
        };
    }

    let mut mods = KeyModifiers::NONE;
    if ctrl {
        mods = mods.union(KeyModifiers::CTRL);
    }
    if shift {
        mods = mods.union(KeyModifiers::SHIFT);
    }
    if alt {
        mods = mods.union(KeyModifiers::ALT);
    }

    let key_str = match vk {
        0x31..=0x39 => {
            let digit = char::from(u8::try_from(vk).ok()?);
            match digit {
                '1' => "1",
                '2' => "2",
                '3' => "3",
                '4' => "4",
                '5' => "5",
                '6' => "6",
                '7' => "7",
                '8' => "8",
                '9' => "9",
                _ => return None,
            }
        }
        0x4C => "l",
        0x4E => "n",
        0x52 => "r",
        0x54 => "t",
        0x57 => "w",
        VK_OEM_4 => "[",
        VK_OEM_6 => "]",
        _ => return None,
    };

    resolve_shortcut_for_platform(key_str, mods, false).map(WindowsKeyAction::Shortcut)
}

/// Converts a 32-bit top-down BGRA DIB pixel buffer into an opaque RGBA buffer.
pub fn bgra_dib_to_rgba(bgra: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let expected = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "DIB dimensions overflow".to_owned())?;
    if bgra.len() != expected {
        return Err(format!(
            "DIB buffer length mismatch: got {}, expected {expected}",
            bgra.len()
        ));
    }
    let mut rgba = Vec::with_capacity(expected);
    for chunk in bgra.as_chunks::<4>().0 {
        rgba.push(chunk[2]); // R
        rgba.push(chunk[1]); // G
        rgba.push(chunk[0]); // B
        rgba.push(255); // Opaque chrome surface
    }
    Ok(rgba)
}

/// Decodes a PNG image (e.g. from `ICoreWebView2::CapturePreview`) into `(width, height, rgba)`.
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("PNG decode header failed: {e}"))?;
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| "PNG output buffer size overflow".to_owned())?;
    let mut buf = vec![0u8; buf_size];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("PNG decode frame failed: {e}"))?;
    let src = &buf[..info.buffer_size()];
    let w = info.width;
    let h = info.height;
    let px_count = usize::try_from(w)
        .ok()
        .and_then(|ww| usize::try_from(h).ok().and_then(|hh| ww.checked_mul(hh)))
        .ok_or_else(|| "decoded PNG dimensions overflow".to_owned())?;

    let mut rgba = Vec::with_capacity(px_count.saturating_mul(4));
    match info.color_type {
        png::ColorType::Rgba => {
            rgba.extend_from_slice(src);
        }
        png::ColorType::Rgb => {
            for px in src.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in src.as_chunks::<2>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in src {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        other @ png::ColorType::Indexed => {
            return Err(format!("unsupported decoded PNG color type: {other:?}"));
        }
    }
    Ok((w, h, rgba))
}

/// Alpha-composites a decoded RGBA image into `canvas_rgba` inside `dest_rect` with nearest scaling.
pub fn composite_rgba_into_canvas(
    canvas_rgba: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    src_rgba: &[u8],
    src_w: u32,
    src_h: u32,
    dest_rect: PixelRect,
) -> Result<(), String> {
    if src_w == 0 || src_h == 0 {
        return Ok(());
    }
    let dst_w = dest_rect.width();
    let dst_h = dest_rect.height();
    if dst_w <= 0 || dst_h <= 0 {
        return Ok(());
    }
    let max_x = i32::try_from(canvas_w).map_err(|_| "canvas width out of i32 range")?;
    let max_y = i32::try_from(canvas_h).map_err(|_| "canvas height out of i32 range")?;

    let start_x = dest_rect.left.max(0);
    let end_x = dest_rect.right.min(max_x);
    let start_y = dest_rect.top.max(0);
    let end_y = dest_rect.bottom.min(max_y);

    let span_x = u64::try_from(dst_w).unwrap_or(1);
    let span_y = u64::try_from(dst_h).unwrap_or(1);

    for row in start_y..end_y {
        let rel_y = u64::try_from(row - dest_rect.top).unwrap_or(0);
        let sy = usize::try_from((rel_y * u64::from(src_h)) / span_y)
            .unwrap_or(0)
            .min(usize::try_from(src_h - 1).unwrap_or(0));
        let dst_row = usize::try_from(row).unwrap_or(0);
        for col in start_x..end_x {
            let rel_x = u64::try_from(col - dest_rect.left).unwrap_or(0);
            let sx = usize::try_from((rel_x * u64::from(src_w)) / span_x)
                .unwrap_or(0)
                .min(usize::try_from(src_w - 1).unwrap_or(0));
            let dst_col = usize::try_from(col).unwrap_or(0);

            let src_idx = (sy * usize::try_from(src_w).unwrap_or(0) + sx) * 4;
            let dst_idx = (dst_row * usize::try_from(canvas_w).unwrap_or(0) + dst_col) * 4;
            if src_idx + 4 > src_rgba.len() || dst_idx + 4 > canvas_rgba.len() {
                continue;
            }
            let sa = u32::from(src_rgba[src_idx + 3]);
            if sa == 255 {
                canvas_rgba[dst_idx..dst_idx + 4].copy_from_slice(&src_rgba[src_idx..src_idx + 4]);
            } else if sa > 0 {
                let inv = 255 - sa;
                for c in 0..3 {
                    let mixed = (u32::from(src_rgba[src_idx + c]) * sa
                        + u32::from(canvas_rgba[dst_idx + c]) * inv
                        + 127)
                        / 255;
                    canvas_rgba[dst_idx + c] = u8::try_from(mixed).unwrap_or(255);
                }
                canvas_rgba[dst_idx + 3] = 255;
            }
        }
    }
    Ok(())
}

/// Decodes a `WebView2` PNG preview and composites it onto the chrome RGBA canvas at `dest_rect`.
pub fn composite_png_onto_rgba(
    canvas_rgba: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    overlay_png: &[u8],
    dest_rect: PixelRect,
) -> Result<(), String> {
    let (sw, sh, src_rgba) = decode_png_to_rgba(overlay_png)?;
    composite_rgba_into_canvas(
        canvas_rgba,
        canvas_w,
        canvas_h,
        &src_rgba,
        sw,
        sh,
        dest_rect,
    )
}

/// Encodes an RGBA pixel buffer into a complete RFC 2083 PNG byte vector.
pub fn encode_rgba_to_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 {
        return Err("cannot encode zero-sized PNG".to_owned());
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG write_header failed: {e}"))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| format!("PNG write_image_data failed: {e}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        controller::AppController,
        ui_state::parse_png_dimensions,
        workspace::{WindowId, WindowRect},
    };

    #[test]
    fn webview2_profile_name_is_valid_unique_and_within_limits() {
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let name_a = webview2_profile_name_for_workspace(id_a);
        let name_b = webview2_profile_name_for_workspace(id_b);

        assert_ne!(
            name_a, name_b,
            "distinct workspace UUIDs must produce distinct WebView2 profile names"
        );
        assert!(
            name_a.starts_with("ws_"),
            "profile name should carry deterministic ws_ prefix"
        );
        assert!(
            name_a.len() <= 64,
            "WebView2 profile name must not exceed 64 characters"
        );
        assert!(
            name_a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
            "WebView2 profile name must only contain allowed characters"
        );
    }

    #[test]
    fn dpi_scaling_and_min_size_helpers_round_cleanly() {
        assert_eq!(
            effective_dpi(0),
            96,
            "zero DPI falls back to standard 96 DPI"
        );
        assert_eq!(
            logical_to_physical_px(44.0, 96),
            44,
            "100% DPI preserves 44px toolbar height"
        );
        assert_eq!(
            logical_to_physical_px(44.0, 144),
            66,
            "150% DPI scales 44px to 66px"
        );
        assert!(
            (physical_to_logical_px(66, 144) - 44.0).abs() < 1e-6,
            "inverse physical-to-logical conversion restores 44.0"
        );
        assert_eq!(
            min_client_size_physical(96),
            (800, 560),
            "minimum client size at 96 DPI is 800x560"
        );
        assert_eq!(
            min_client_size_physical(192),
            (1600, 1120),
            "minimum client size at 200% DPI is 1600x1120"
        );
    }

    #[test]
    fn registry_appearance_and_popup_features_map_correctly() {
        assert_eq!(
            appearance_from_apps_use_light_theme(Some(0)),
            SystemAppearance::Dark,
            "AppsUseLightTheme=0 selects Dark"
        );
        assert_eq!(
            appearance_from_apps_use_light_theme(Some(1)),
            SystemAppearance::Light,
            "AppsUseLightTheme=1 selects Light"
        );
        assert_eq!(
            appearance_from_apps_use_light_theme(None),
            SystemAppearance::Dark,
            "missing registry value defaults to Dark"
        );
        assert_eq!(
            should_open_as_oauth_popup(false, 480, 600),
            None,
            "has_size=false opens as regular tab instead of OAuth popup"
        );
        assert_eq!(
            should_open_as_oauth_popup(true, 480, 600),
            Some((480.0, 600.0)),
            "has_size=true opens OAuth popup with requested size inside clamp bounds"
        );
        assert_eq!(
            should_open_as_oauth_popup(true, 100, 100),
            Some((420.0, 520.0)),
            "too-small popup dimensions clamp to minimum popup size"
        );
    }

    #[test]
    fn popup_chrome_layout_matches_design_spec() {
        let layout = compute_popup_chrome_layout(480.0, 600.0);
        assert!(
            (layout.origin_bar_rect.height - 34.0).abs() < 1e-6,
            "OAuth popup origin bar height must be 34px"
        );
        assert!(
            (layout.vault_button_rect.width - 28.0).abs() < 1e-6
                && (layout.vault_button_rect.height - 28.0).abs() < 1e-6,
            "OAuth popup Bitwarden button must be 28x28px"
        );
        assert!(
            (layout.webview_rect.y - 34.0).abs() < 1e-6
                && (layout.webview_rect.height - 566.0).abs() < 1e-6,
            "OAuth popup WebView begins immediately below 34px origin bar"
        );
        assert_eq!(
            format_popup_origin("https://auth.example.com/oauth/authorize?client=1", 40),
            "https://auth.example.com",
            "popup origin strips path and query"
        );
        let trunc = format_popup_origin(
            "https://very-long-identity-provider.sub.example.com:8443/path",
            24,
        );
        assert!(
            trunc.contains('…') && trunc.chars().count() == 24,
            "long popup origin is middle-truncated to requested char budget"
        );
    }

    #[test]
    fn windows_keyboard_shortcuts_cover_ctrl_alt_f5_and_escape() {
        assert_eq!(
            resolve_windows_key_action(0x54, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::NewTab)),
            "Ctrl+T maps to NewTab"
        );
        assert_eq!(
            resolve_windows_key_action(0x57, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::CloseTab)),
            "Ctrl+W maps to CloseTab"
        );
        assert_eq!(
            resolve_windows_key_action(0x4E, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::NewWindow)),
            "Ctrl+N maps to NewWindow"
        );
        assert_eq!(
            resolve_windows_key_action(0x4E, true, true, false),
            Some(WindowsKeyAction::Shortcut(
                ShortcutCommand::OpenWorkspaceSheet
            )),
            "Ctrl+Shift+N maps to OpenWorkspaceSheet"
        );
        assert_eq!(
            resolve_windows_key_action(0x4C, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::FocusAddressBar)),
            "Ctrl+L maps to FocusAddressBar"
        );
        assert_eq!(
            resolve_windows_key_action(0x52, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::ReloadTab)),
            "Ctrl+R maps to ReloadTab"
        );
        assert_eq!(
            resolve_windows_key_action(0x74, false, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::ReloadTab)),
            "F5 maps to ReloadTab"
        );
        assert_eq!(
            resolve_windows_key_action(0x25, false, false, true),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::NavigateBack)),
            "Alt+Left maps to NavigateBack"
        );
        assert_eq!(
            resolve_windows_key_action(0x27, false, false, true),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::NavigateForward)),
            "Alt+Right maps to NavigateForward"
        );
        assert_eq!(
            resolve_windows_key_action(0x26, false, false, true),
            Some(WindowsKeyAction::StepActiveSidebarRow(-1)),
            "Alt+Up steps sidebar row upward"
        );
        assert_eq!(
            resolve_windows_key_action(0x28, false, false, true),
            Some(WindowsKeyAction::StepActiveSidebarRow(1)),
            "Alt+Down steps sidebar row downward"
        );
        assert_eq!(
            resolve_windows_key_action(0x1B, false, false, false),
            Some(WindowsKeyAction::Escape),
            "Esc maps to Escape action"
        );
        assert_eq!(
            resolve_windows_key_action(0x31, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::SelectTabSlot(
                0
            ))),
            "Ctrl+1 selects tab slot 0"
        );
        assert_eq!(
            resolve_windows_key_action(0x39, true, false, false),
            Some(WindowsKeyAction::Shortcut(ShortcutCommand::SelectLastTab)),
            "Ctrl+9 selects last tab"
        );
    }

    #[test]
    fn hit_test_resolves_toolbar_sidebar_tabs_and_workspace_sheet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctrl =
            AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
        let _ = ctrl.bootstrap_initial_window();
        let win = WindowId(1);
        let _ = ctrl.handle_window_resized(win, WindowRect::new(0.0, 0.0, 1280.0, 800.0));
        let vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("window view model");

        assert_eq!(
            hit_test_window(
                &vm,
                1280.0,
                800.0,
                0.0,
                vm.back_rect.x + 5.0,
                vm.back_rect.y + 5.0
            ),
            Some(HitTarget::BackButton),
            "back button hit-test"
        );
        assert_eq!(
            hit_test_window(
                &vm,
                1280.0,
                800.0,
                0.0,
                vm.workspace_select_rect.x + 10.0,
                vm.workspace_select_rect.y + 10.0
            ),
            Some(HitTarget::WorkspaceSelectButton),
            "workspace selector hit-test"
        );
        assert_eq!(
            hit_test_window(
                &vm,
                1280.0,
                800.0,
                0.0,
                vm.new_tab_rect.x + 10.0,
                vm.new_tab_rect.y + 10.0
            ),
            Some(HitTarget::NewTabButton),
            "new tab footer hit-test"
        );

        let first_tab_hit = hit_test_window(
            &vm,
            1280.0,
            800.0,
            0.0,
            vm.tabs_viewport_rect.x + 20.0,
            vm.tabs_viewport_rect.y + 16.0,
        );
        assert_eq!(
            first_tab_hit,
            Some(HitTarget::TabRow(vm.active_tab_id.clone())),
            "tab row hit-test resolves active tab"
        );

        let _ = ctrl.open_workspace_sheet(win, true);
        let sheet_vm = ctrl
            .build_window_view_model(win, 1280.0, 800.0)
            .expect("sheet view model");
        let sheet_layout = compute_workspace_sheet_layout(1280.0, 800.0, &sheet_vm);
        assert_eq!(
            hit_test_window(
                &sheet_vm,
                1280.0,
                800.0,
                0.0,
                sheet_layout.create_button_rect.x + 10.0,
                sheet_layout.create_button_rect.y + 10.0
            ),
            Some(HitTarget::WorkspaceSheetCreate),
            "workspace sheet create button hit-test"
        );
        assert_eq!(
            hit_test_window(&sheet_vm, 1280.0, 800.0, 0.0, 4.0, 4.0),
            Some(HitTarget::OverlayScrim),
            "click outside workspace sheet hits scrim"
        );
    }

    #[test]
    fn bgra_dib_to_rgba_and_png_composite_roundtrip_correctly() {
        // 4x4 dark BGRA DIB buffer (B=0x17, G=0x15, R=0x13, A=0x00)
        let mut dib = Vec::with_capacity(4 * 4 * 4);
        for _ in 0..16 {
            dib.extend_from_slice(&[0x17, 0x15, 0x13, 0x00]);
        }
        let mut canvas = bgra_dib_to_rgba(&dib, 4, 4).expect("BGRA to RGBA");
        assert_eq!(
            &canvas[0..4],
            &[0x13, 0x15, 0x17, 0xFF],
            "BGRA converts to opaque RGBA"
        );

        // Create a 2x2 solid red PNG overlay to composite at (2, 2)-(4, 4)
        let overlay_rgba = vec![
            0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00,
            0x00, 0xFF,
        ];
        let overlay_png = encode_rgba_to_png(&overlay_rgba, 2, 2).expect("encode overlay png");
        composite_png_onto_rgba(
            &mut canvas,
            4,
            4,
            &overlay_png,
            PixelRect {
                left: 2,
                top: 2,
                right: 4,
                bottom: 4,
            },
        )
        .expect("composite overlay onto canvas");

        // Top-left pixel remains chrome color; bottom-right pixel becomes red.
        assert_eq!(
            &canvas[0..4],
            &[0x13, 0x15, 0x17, 0xFF],
            "pixel outside dest_rect stays untouched"
        );
        let br_idx = (3 * 4 + 3) * 4;
        assert_eq!(
            &canvas[br_idx..br_idx + 4],
            &[0xFF, 0x00, 0x00, 0xFF],
            "pixel inside dest_rect receives composited PNG"
        );

        let final_png = encode_rgba_to_png(&canvas, 4, 4).expect("encode final png");
        assert_eq!(
            parse_png_dimensions(&final_png).expect("valid PNG"),
            (4, 4),
            "encoded PNG has exact dimensions and valid IEND"
        );
    }

    #[test]
    fn clamps_sidebar_scroll_within_bounds() {
        assert!(
            (clamp_sidebar_scroll(-10.0, 500.0, 300.0) - 0.0).abs() < 1e-6,
            "negative scroll clamps to 0"
        );
        assert!(
            (clamp_sidebar_scroll(400.0, 500.0, 300.0) - 200.0).abs() < 1e-6,
            "excess scroll clamps to content - viewport"
        );
        assert!(
            (clamp_sidebar_scroll(50.0, 100.0, 300.0) - 0.0).abs() < 1e-6,
            "short content clamps scroll to 0"
        );
        assert!(
            (clamp_sidebar_scroll(f64::NAN, 500.0, 300.0) - 0.0).abs() < 1e-6,
            "NaN scroll clamps safely to 0"
        );
    }
}
