//! Isolated Workspaces and runtime window bindings.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use uuid::Uuid;

use crate::{
    tabs::{TabId, TabManager, VirtualTab},
    theme::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH},
};

pub const DEFAULT_WORKSPACE_NAME: &str = "Default";

/// Opaque runtime window handle assigned by the native window shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WindowId(pub u64);

impl fmt::Display for WindowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "win-{}", self.0)
    }
}

/// Persisted window frame in screen points.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Default for WindowRect {
    fn default() -> Self {
        Self {
            x: 120.0,
            y: 80.0,
            width: DEFAULT_WINDOW_WIDTH,
            height: DEFAULT_WINDOW_HEIGHT,
        }
    }
}

impl WindowRect {
    pub fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x: if x.is_finite() { x } else { 120.0 },
            y: if y.is_finite() { y } else { 80.0 },
            width: if width.is_finite() {
                width.max(MIN_WINDOW_WIDTH)
            } else {
                DEFAULT_WINDOW_WIDTH
            },
            height: if height.is_finite() {
                height.max(MIN_WINDOW_HEIGHT)
            } else {
                DEFAULT_WINDOW_HEIGHT
            },
        }
    }

    /// Validates a display rectangle without enforcing window minimum dimensions.
    pub fn validated_screen_rect(self) -> Option<Self> {
        (self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0)
            .then_some(self)
    }
}

fn sanitize_opt_string(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn parse_screen_rect_value(value: &serde_json::Value) -> Option<WindowRect> {
    let obj = value.as_object()?;
    let rect = WindowRect {
        x: obj.get("x")?.as_f64()?,
        y: obj.get("y")?.as_f64()?,
        width: obj.get("width")?.as_f64()?,
        height: obj.get("height")?.as_f64()?,
    };
    rect.validated_screen_rect()
}

fn deserialize_opt_string_lenient<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value
        .as_str()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

fn deserialize_opt_screen_rect_lenient<'de, D>(
    deserializer: D,
) -> Result<Option<WindowRect>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(parse_screen_rect_value(&value))
}

fn deserialize_opt_u64_lenient<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value.as_u64().filter(|&id| id > 0))
}

/// Persisted display and virtual-desktop (Spaces) placement metadata for a window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WindowDisplayMeta {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_lenient"
    )]
    pub display_uuid: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_screen_rect_lenient"
    )]
    pub screen_rect: Option<WindowRect>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_u64_lenient"
    )]
    pub space_id: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_lenient"
    )]
    pub space_uuid: Option<String>,
}

impl WindowDisplayMeta {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            display_uuid: sanitize_opt_string(self.display_uuid),
            screen_rect: self.screen_rect.and_then(WindowRect::validated_screen_rect),
            space_id: self.space_id.filter(|&id| id > 0),
            space_uuid: sanitize_opt_string(self.space_uuid),
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.display_uuid.is_none()
            && self.screen_rect.is_none()
            && self.space_id.is_none()
            && self.space_uuid.is_none()
    }

    /// Extracts and sanitizes placement metadata fields from an arbitrary JSON object.
    pub fn from_json_value(value: &serde_json::Value) -> Self {
        Self {
            display_uuid: value["display_uuid"].as_str().map(str::to_owned),
            screen_rect: parse_screen_rect_value(&value["screen_rect"]),
            space_id: value["space_id"].as_u64(),
            space_uuid: value["space_uuid"].as_str().map(str::to_owned),
        }
        .sanitized()
    }
}

/// Geometry of a currently connected display in global screen coordinates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectedScreen {
    #[serde(default)]
    pub display_uuid: Option<String>,
    pub frame: WindowRect,
    pub visible_frame: WindowRect,
}

fn rect_intersection_area(a: WindowRect, b: WindowRect) -> f64 {
    let left = a.x.max(b.x);
    let right = (a.x + a.width).min(b.x + b.width);
    let bottom = a.y.max(b.y);
    let top = (a.y + a.height).min(b.y + b.height);
    if right > left && top > bottom {
        (right - left) * (top - bottom)
    } else {
        0.0
    }
}

fn is_usable_on_screen(rect: WindowRect, bounds: WindowRect) -> bool {
    const MIN_VISIBLE_HORIZONTAL_PT: f64 = 120.0;
    const MIN_VISIBLE_TOP_MARGIN_PT: f64 = 40.0;
    if rect.width > bounds.width || rect.height > bounds.height {
        return false;
    }
    let horiz_overlap = (rect.x + rect.width).min(bounds.x + bounds.width) - rect.x.max(bounds.x);
    let top_y = rect.y + rect.height;
    horiz_overlap >= MIN_VISIBLE_HORIZONTAL_PT.min(bounds.width)
        && top_y >= bounds.y + MIN_VISIBLE_TOP_MARGIN_PT
        && top_y <= bounds.y + bounds.height
}

fn clamp_window_to_screen(rect: WindowRect, screen: &ConnectedScreen) -> WindowRect {
    let Some(bounds) = screen
        .visible_frame
        .validated_screen_rect()
        .or_else(|| screen.frame.validated_screen_rect())
    else {
        return rect;
    };
    let width = rect.width.min(bounds.width).max(MIN_WINDOW_WIDTH);
    let height = rect.height.min(bounds.height).max(MIN_WINDOW_HEIGHT);
    let max_x = (bounds.x + bounds.width - width).max(bounds.x);
    let max_y = (bounds.y + bounds.height - height).max(bounds.y);
    let x = rect.x.clamp(bounds.x, max_x);
    let y = rect.y.clamp(bounds.y, max_y);
    WindowRect::new(x, y, width, height)
}

fn preserve_or_clamp_to_screen(rect: WindowRect, screen: &ConnectedScreen) -> WindowRect {
    let Some(bounds) = screen
        .visible_frame
        .validated_screen_rect()
        .or_else(|| screen.frame.validated_screen_rect())
    else {
        return rect;
    };
    if is_usable_on_screen(rect, bounds) {
        rect
    } else {
        clamp_window_to_screen(rect, screen)
    }
}

/// Resolves a persisted window content rectangle against the currently connected displays.
pub fn resolve_restored_window_rect(
    saved_rect: WindowRect,
    meta: &WindowDisplayMeta,
    screens: &[ConnectedScreen],
) -> WindowRect {
    let saved = WindowRect::new(
        saved_rect.x,
        saved_rect.y,
        saved_rect.width,
        saved_rect.height,
    );
    if screens.is_empty() {
        return saved;
    }

    let clean_meta = meta.clone().sanitized();
    if let Some(target_uuid) = clean_meta.display_uuid.as_deref()
        && let Some(target_screen) = screens.iter().find(|screen| {
            screen
                .display_uuid
                .as_deref()
                .map(str::trim)
                .is_some_and(|uuid| uuid.eq_ignore_ascii_case(target_uuid))
        })
    {
        let candidate = if let (Some(old_screen), Some(new_frame)) = (
            clean_meta.screen_rect,
            target_screen.frame.validated_screen_rect(),
        ) {
            let dx = new_frame.x - old_screen.x;
            let dy = new_frame.y - old_screen.y;
            if dx.abs() > 1e-6 || dy.abs() > 1e-6 {
                WindowRect::new(saved.x + dx, saved.y + dy, saved.width, saved.height)
            } else {
                saved
            }
        } else {
            saved
        };
        return preserve_or_clamp_to_screen(candidate, target_screen);
    }

    let best_intersecting = screens
        .iter()
        .filter_map(|screen| {
            let frame = screen
                .frame
                .validated_screen_rect()
                .or_else(|| screen.visible_frame.validated_screen_rect())?;
            let area = rect_intersection_area(saved, frame);
            (area > 0.0).then_some((area, screen))
        })
        .max_by(|(a, _), (b, _)| a.total_cmp(b))
        .map(|(_, screen)| screen);

    if let Some(screen) = best_intersecting {
        preserve_or_clamp_to_screen(saved, screen)
    } else {
        clamp_window_to_screen(saved, &screens[0])
    }
}

/// Result of deleting a Workspace, including any freshly generated default Workspace when deleting the last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteWorkspaceOutcome {
    pub deleted_workspace_id: Uuid,
    pub affected_window_ids: Vec<WindowId>,
    pub fallback_workspace_id: Uuid,
}

/// Errors produced by Workspace operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceError {
    NotFound(Uuid),
    EmptyName,
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "workspace not found: {id}"),
            Self::EmptyName => f.write_str("workspace name cannot be empty"),
        }
    }
}

impl std::error::Error for WorkspaceError {}

fn normalize_name(raw: impl Into<String>) -> Result<String, WorkspaceError> {
    let trimmed = raw.into().trim().to_owned();
    if trimmed.is_empty() {
        return Err(WorkspaceError::EmptyName);
    }
    Ok(trimmed)
}

fn normalize_folder(folder: Option<String>) -> Option<String> {
    folder
        .map(|f| f.trim().to_owned())
        .filter(|f| !f.is_empty())
}

const fn default_mcp_allowed() -> bool {
    true
}

/// Single isolated Workspace owning an immutable `Uuid` (`WKWebsiteDataStore` identifier) and virtual tabs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Workspace {
    id: Uuid,
    name: String,
    preferred_vault_folder: Option<String>,
    #[serde(default = "default_mcp_allowed")]
    mcp_allowed: bool,
    window_rect: WindowRect,
    #[serde(flatten)]
    display_meta: WindowDisplayMeta,
    tabs: TabManager,
}

impl Workspace {
    pub fn new(
        name: impl Into<String>,
        preferred_vault_folder: Option<String>,
    ) -> Result<Self, WorkspaceError> {
        let clean_name = normalize_name(name)?;
        Ok(Self {
            id: Uuid::new_v4(),
            name: clean_name,
            preferred_vault_folder: normalize_folder(preferred_vault_folder),
            mcp_allowed: default_mcp_allowed(),
            window_rect: WindowRect::default(),
            display_meta: WindowDisplayMeta::default(),
            tabs: TabManager::new(),
        })
    }

    fn new_default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: DEFAULT_WORKSPACE_NAME.to_owned(),
            preferred_vault_folder: None,
            mcp_allowed: default_mcp_allowed(),
            window_rect: WindowRect::default(),
            display_meta: WindowDisplayMeta::default(),
            tabs: TabManager::new(),
        }
    }

    /// Returns the immutable Workspace UUID used directly for `WKWebsiteDataStore` isolation.
    pub const fn id(&self) -> Uuid {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn preferred_vault_folder(&self) -> Option<&str> {
        self.preferred_vault_folder.as_deref()
    }

    pub const fn is_mcp_allowed(&self) -> bool {
        self.mcp_allowed
    }

    pub const fn window_rect(&self) -> WindowRect {
        self.window_rect
    }

    pub const fn display_meta(&self) -> &WindowDisplayMeta {
        &self.display_meta
    }

    pub const fn tabs(&self) -> &TabManager {
        &self.tabs
    }

    pub fn tabs_mut(&mut self) -> &mut TabManager {
        &mut self.tabs
    }

    pub fn virtual_tabs(&self) -> &[VirtualTab] {
        self.tabs.tabs()
    }

    pub const fn active_tab_id(&self) -> TabId {
        self.tabs.active_tab_id()
    }

    pub(crate) fn from_synced(
        id: Uuid,
        name: impl Into<String>,
        preferred_vault_folder: Option<String>,
        tabs: TabManager,
    ) -> Result<Self, WorkspaceError> {
        let clean_name = normalize_name(name)?;
        Ok(Self {
            id,
            name: clean_name,
            preferred_vault_folder: normalize_folder(preferred_vault_folder),
            mcp_allowed: default_mcp_allowed(),
            window_rect: WindowRect::default(),
            display_meta: WindowDisplayMeta::default(),
            tabs,
        })
    }

    pub(crate) fn apply_synced(
        &mut self,
        name: impl Into<String>,
        preferred_vault_folder: Option<String>,
        tabs: TabManager,
    ) -> Result<(), WorkspaceError> {
        let clean_name = normalize_name(name)?;
        self.name = clean_name;
        self.preferred_vault_folder = normalize_folder(preferred_vault_folder);
        self.tabs = tabs;
        Ok(())
    }

    pub(crate) fn is_initial_unedited_default(&self) -> bool {
        self.name == DEFAULT_WORKSPACE_NAME
            && self.preferred_vault_folder.is_none()
            && self.tabs.stacks().is_empty()
            && self.tabs.tabs().len() == 1
            && self.tabs.tabs()[0].url == crate::tabs::BLANK_TAB_URL
            && !self.tabs.tabs()[0].pinned
    }
}

/// Collection of Workspaces and active `WindowId -> Workspace Uuid` bindings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceRegistry {
    workspaces: Vec<Workspace>,
    #[serde(skip)]
    open_windows: BTreeMap<WindowId, Uuid>,
}

impl Default for WorkspaceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceRegistry {
    pub fn new() -> Self {
        Self {
            workspaces: vec![Workspace::new_default()],
            open_windows: BTreeMap::new(),
        }
    }

    pub fn workspaces(&self) -> &[Workspace] {
        &self.workspaces
    }

    pub fn workspace(&self, id: Uuid) -> Option<&Workspace> {
        self.workspaces.iter().find(|w| w.id == id)
    }

    pub fn workspace_mut(&mut self, id: Uuid) -> Option<&mut Workspace> {
        self.workspaces.iter_mut().find(|w| w.id == id)
    }

    pub fn create_workspace(
        &mut self,
        name: impl Into<String>,
        preferred_vault_folder: Option<String>,
    ) -> Result<Uuid, WorkspaceError> {
        let ws = Workspace::new(name, preferred_vault_folder)?;
        let id = ws.id();
        self.workspaces.push(ws);
        Ok(id)
    }

    pub fn cascaded_rect_for_new_window(
        anchor: Option<WindowRect>,
        open_rects: &[WindowRect],
    ) -> WindowRect {
        Self::cascaded_rect_for_new_window_in_screen(anchor, None, open_rects)
    }

    pub fn cascaded_rect_for_new_window_in_screen(
        anchor: Option<WindowRect>,
        screen_rect: Option<WindowRect>,
        open_rects: &[WindowRect],
    ) -> WindowRect {
        const CASCADE_STEP: f64 = 28.0;
        const WRAP_SLOTS: u32 = 10;
        let Some(base) = anchor.or_else(|| open_rects.last().copied()) else {
            return WindowRect::default();
        };

        if let Some(screen) = screen_rect.and_then(WindowRect::validated_screen_rect) {
            let width = DEFAULT_WINDOW_WIDTH.min(screen.width).max(MIN_WINDOW_WIDTH);
            let height = DEFAULT_WINDOW_HEIGHT
                .min(screen.height)
                .max(MIN_WINDOW_HEIGHT);
            let min_x = screen.x;
            let max_x = (screen.x + screen.width - width).max(min_x);
            let min_y = screen.y;
            let max_y = (screen.y + screen.height - height).max(min_y);
            let wrap_base_x = (screen.x + 40.0).clamp(min_x, max_x);
            let wrap_base_y = (screen.y + 40.0).clamp(min_y, max_y);

            for step in 1..=(WRAP_SLOTS * 2) {
                let slot = f64::from(((step - 1) % WRAP_SLOTS) + 1);
                let raw_x = base.x + slot * CASCADE_STEP;
                let raw_y = base.y + slot * CASCADE_STEP;
                let cand_x = if raw_x > max_x {
                    (wrap_base_x + slot * 18.0).clamp(min_x, max_x)
                } else {
                    raw_x.clamp(min_x, max_x)
                };
                let cand_y = if raw_y > max_y {
                    (wrap_base_y + slot * 18.0).clamp(min_y, max_y)
                } else {
                    raw_y.clamp(min_y, max_y)
                };
                let collides = open_rects
                    .iter()
                    .any(|r| (r.x - cand_x).abs() < 12.0 && (r.y - cand_y).abs() < 12.0);
                if !collides {
                    return WindowRect::new(cand_x, cand_y, width, height);
                }
            }
            return WindowRect::new(
                (base.x + CASCADE_STEP).clamp(min_x, max_x),
                (base.y + CASCADE_STEP).clamp(min_y, max_y),
                width,
                height,
            );
        }

        let in_primary_band = base.x >= 0.0 && base.x <= 520.0 && base.y >= 0.0 && base.y <= 400.0;
        let default_rect = WindowRect::default();
        let (limit_x, limit_y, wrap_origin_x, wrap_origin_y) = if in_primary_band {
            (520.0, 400.0, default_rect.x, default_rect.y)
        } else {
            (base.x + 400.0, base.y + 320.0, base.x, base.y)
        };

        for step in 1..=(WRAP_SLOTS * 2) {
            let slot = f64::from(((step - 1) % WRAP_SLOTS) + 1);
            let raw_x = base.x + slot * CASCADE_STEP;
            let raw_y = base.y + slot * CASCADE_STEP;
            let cand_x = if raw_x > limit_x {
                wrap_origin_x + slot * 18.0
            } else {
                raw_x
            };
            let cand_y = if raw_y > limit_y {
                wrap_origin_y + slot * 18.0
            } else {
                raw_y
            };
            let collides = open_rects
                .iter()
                .any(|r| (r.x - cand_x).abs() < 12.0 && (r.y - cand_y).abs() < 12.0);
            if !collides {
                return WindowRect::new(
                    cand_x,
                    cand_y,
                    DEFAULT_WINDOW_WIDTH,
                    DEFAULT_WINDOW_HEIGHT,
                );
            }
        }
        WindowRect::new(
            base.x + CASCADE_STEP,
            base.y + CASCADE_STEP,
            DEFAULT_WINDOW_WIDTH,
            DEFAULT_WINDOW_HEIGHT,
        )
    }

    pub fn rename_workspace(
        &mut self,
        id: Uuid,
        new_name: impl Into<String>,
    ) -> Result<(), WorkspaceError> {
        let clean_name = normalize_name(new_name)?;
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.name = clean_name;
        Ok(())
    }

    pub fn set_preferred_vault_folder(
        &mut self,
        id: Uuid,
        folder: Option<String>,
    ) -> Result<(), WorkspaceError> {
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.preferred_vault_folder = normalize_folder(folder);
        Ok(())
    }

    pub fn set_workspace_mcp_allowed(
        &mut self,
        id: Uuid,
        allowed: bool,
    ) -> Result<(), WorkspaceError> {
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.mcp_allowed = allowed;
        Ok(())
    }

    pub fn set_window_rect(&mut self, id: Uuid, rect: WindowRect) -> Result<(), WorkspaceError> {
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.window_rect = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
        Ok(())
    }

    pub fn set_window_placement(
        &mut self,
        id: Uuid,
        rect: WindowRect,
        display_meta: WindowDisplayMeta,
    ) -> Result<(), WorkspaceError> {
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.window_rect = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
        ws.display_meta = display_meta.sanitized();
        Ok(())
    }

    pub fn delete_workspace(&mut self, id: Uuid) -> Result<DeleteWorkspaceOutcome, WorkspaceError> {
        let idx = self
            .workspaces
            .iter()
            .position(|w| w.id == id)
            .ok_or(WorkspaceError::NotFound(id))?;

        self.workspaces.remove(idx);
        let affected_window_ids = self.windows_for_workspace(id);
        if self.workspaces.is_empty() {
            self.workspaces.push(Workspace::new_default());
        }
        let fallback_workspace_id = self.workspaces[0].id();
        for &window_id in &affected_window_ids {
            self.open_windows.insert(window_id, fallback_workspace_id);
        }
        Ok(DeleteWorkspaceOutcome {
            deleted_workspace_id: id,
            affected_window_ids,
            fallback_workspace_id,
        })
    }

    pub fn bind_window(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
    ) -> Result<(), WorkspaceError> {
        if self.workspace(workspace_id).is_none() {
            return Err(WorkspaceError::NotFound(workspace_id));
        }
        self.open_windows.insert(window_id, workspace_id);
        Ok(())
    }

    pub fn unbind_window(&mut self, window_id: WindowId) -> Option<Uuid> {
        self.open_windows.remove(&window_id)
    }

    pub fn open_window_ids(&self) -> Vec<WindowId> {
        self.open_windows.keys().copied().collect()
    }

    pub fn windows_for_workspace(&self, workspace_id: Uuid) -> Vec<WindowId> {
        self.open_windows
            .iter()
            .filter_map(|(&w, &ws)| (ws == workspace_id).then_some(w))
            .collect()
    }

    pub fn window_for_workspace(&self, workspace_id: Uuid) -> Option<WindowId> {
        self.open_windows
            .iter()
            .find_map(|(&win, &ws)| (ws == workspace_id).then_some(win))
    }

    pub fn workspace_for_window(&self, window_id: WindowId) -> Option<Uuid> {
        self.open_windows.get(&window_id).copied()
    }

    pub fn is_initial_unedited_default(&self) -> bool {
        self.workspaces.len() == 1 && self.workspaces[0].is_initial_unedited_default()
    }

    /// Replaces the workspace list while preserving open window bindings where possible.
    ///
    /// Returns the removed workspace IDs and the windows rebound to the fallback workspace.
    pub(crate) fn replace_workspaces(
        &mut self,
        mut workspaces: Vec<Workspace>,
    ) -> (Vec<Uuid>, Vec<WindowId>, Uuid) {
        if workspaces.is_empty() {
            workspaces.push(Workspace::new_default());
        }
        let next_ids: BTreeSet<Uuid> = workspaces.iter().map(Workspace::id).collect();
        let removed_ids: Vec<Uuid> = self
            .workspaces
            .iter()
            .map(Workspace::id)
            .filter(|id| !next_ids.contains(id))
            .collect();
        let fallback_workspace_id = workspaces[0].id();
        let mut rebound_windows = Vec::new();
        for (&win_id, ws_id) in &mut self.open_windows {
            if !next_ids.contains(ws_id) {
                *ws_id = fallback_workspace_id;
                rebound_windows.push(win_id);
            }
        }
        self.workspaces = workspaces;
        (removed_ids, rebound_windows, fallback_workspace_id)
    }

    pub(crate) fn validate_invariants(&mut self) -> Result<(), String> {
        if self.workspaces.is_empty() {
            return Err("workspace registry cannot be empty".into());
        }
        let mut seen_ids = BTreeSet::new();
        for ws in &mut self.workspaces {
            if ws.id.is_nil() || !seen_ids.insert(ws.id) {
                return Err(format!("invalid or duplicate workspace UUID: {}", ws.id));
            }
            let trimmed_name = ws.name.trim().to_owned();
            if trimmed_name.is_empty() {
                return Err("persisted workspace name cannot be empty".into());
            }
            ws.name = trimmed_name;
            ws.preferred_vault_folder = normalize_folder(ws.preferred_vault_folder.take());
            ws.window_rect = WindowRect::new(
                ws.window_rect.x,
                ws.window_rect.y,
                ws.window_rect.width,
                ws.window_rect.height,
            );
            ws.display_meta = ws.display_meta.clone().sanitized();
            ws.tabs.validate_invariants()?;
        }
        self.open_windows.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_renames_and_deletes_workspaces_regenerating_default_on_last_delete() {
        let mut reg = WorkspaceRegistry::new();
        assert_eq!(reg.workspaces().len(), 1, "starts with 1 default Workspace");
        let default_id = reg.workspaces()[0].id();
        assert_ne!(default_id, Uuid::nil(), "Workspace UUID is non-nil v4");

        let work_id = reg
            .create_workspace("  Work  ", Some("  Corp  ".into()))
            .unwrap();
        assert_ne!(work_id, default_id, "new Workspace gets distinct UUID");
        let work = reg.workspace(work_id).unwrap();
        assert_eq!(work.name(), "Work", "Workspace name is trimmed");
        assert_eq!(
            work.preferred_vault_folder(),
            Some("Corp"),
            "preferred folder is trimmed"
        );

        assert_eq!(
            reg.rename_workspace(work_id, "   ").unwrap_err(),
            WorkspaceError::EmptyName,
            "blank rename is rejected"
        );
        reg.rename_workspace(work_id, "Engineering").unwrap();
        assert_eq!(
            reg.workspace(work_id).unwrap().name(),
            "Engineering",
            "Workspace renamed while keeping immutable UUID"
        );
        assert_eq!(
            reg.workspace(work_id).unwrap().id(),
            work_id,
            "Workspace UUID remains immutable across rename"
        );

        let first_del = reg.delete_workspace(default_id).unwrap();
        assert_eq!(
            first_del.deleted_workspace_id, default_id,
            "deleted ID reported"
        );
        assert_eq!(
            first_del.fallback_workspace_id, work_id,
            "no replacement needed when another Workspace remains"
        );
        assert_eq!(reg.workspaces().len(), 1, "1 Workspace remains");

        reg.bind_window(WindowId(7), work_id).unwrap();
        let last_del = reg.delete_workspace(work_id).unwrap();
        assert_eq!(
            last_del.deleted_workspace_id, work_id,
            "deleted final Workspace ID reported for WKWebsiteDataStore cleanup"
        );
        assert_eq!(
            last_del.affected_window_ids,
            vec![WindowId(7)],
            "bound window ID reported on delete"
        );
        let replacement_id = last_del.fallback_workspace_id;
        assert_ne!(
            replacement_id, work_id,
            "regenerated default Workspace gets a fresh UUID"
        );
        assert_eq!(
            reg.workspaces().len(),
            1,
            "registry never ends up with 0 Workspaces"
        );
    }

    #[test]
    fn binds_multiple_windows_and_switches_only_the_selected_one() {
        let mut reg = WorkspaceRegistry::new();
        let a = reg.workspaces()[0].id();
        let b = reg.create_workspace("Shopping", None).unwrap();
        let (x, y) = (WindowId(1), WindowId(2));
        for id in [x, y, x] {
            reg.bind_window(id, a).unwrap();
        }
        assert_eq!(reg.windows_for_workspace(a), [x, y]);
        assert!(reg.bind_window(x, Uuid::nil()).is_err());
        assert_eq!(reg.workspace_for_window(x), Some(a));
        reg.bind_window(x, b).unwrap();
        assert_eq!(reg.windows_for_workspace(a), [y]);
        assert_eq!(reg.windows_for_workspace(b), [x]);
        assert_eq!(reg.open_window_ids(), [x, y]);
        reg.bind_window(y, b).unwrap();
        let deleted = reg.delete_workspace(b).unwrap();
        assert_eq!(deleted.affected_window_ids, [x, y]);
        assert_eq!(deleted.fallback_workspace_id, a);
        assert_eq!(reg.windows_for_workspace(a), [x, y]);
    }

    #[test]
    fn unbind_preserves_shared_tabs() {
        let mut reg = WorkspaceRegistry::new();
        let ws_a = reg.workspaces()[0].id();
        {
            let ws = reg.workspace_mut(ws_a).unwrap();
            let t0 = ws.active_tab_id();
            ws.tabs_mut()
                .update_url(t0, "https://first.example.com/")
                .unwrap();
            let t1 = ws
                .tabs_mut()
                .open_tab("https://second.example.com/")
                .unwrap()
                .active_tab_id;
            ws.tabs_mut().update_loading(t1, true).unwrap();
            ws.tabs_mut().update_history_state(t1, true, true).unwrap();
            assert_eq!(
                ws.tabs().live_webview_count(),
                2,
                "two tabs are Live while Workspace window is open"
            );
        }

        reg.bind_window(WindowId(10), ws_a).unwrap();
        reg.bind_window(WindowId(11), ws_a).unwrap();
        let before = reg.workspace(ws_a).unwrap().tabs().clone();
        assert_eq!(
            reg.unbind_window(WindowId(10)),
            Some(ws_a),
            "unbind returns unbound Workspace ID"
        );
        assert_eq!(reg.workspace(ws_a).unwrap().tabs(), &before);
        assert_eq!(reg.windows_for_workspace(ws_a), [WindowId(11)]);
    }

    #[test]
    fn window_display_meta_sanitizes_blank_uuids_zero_space_id_and_invalid_screen_rect() {
        let valid_screen = WindowRect {
            x: 0.0,
            y: -1200.0,
            width: 640.0,
            height: 480.0,
        };
        let meta = WindowDisplayMeta {
            display_uuid: Some("  DISP-UUID-1  ".into()),
            screen_rect: Some(valid_screen),
            space_id: Some(7),
            space_uuid: Some("   ".into()),
        }
        .sanitized();
        assert_eq!(meta.display_uuid.as_deref(), Some("DISP-UUID-1"));
        assert_eq!(meta.screen_rect, Some(valid_screen));
        assert_eq!(meta.space_id, Some(7));
        assert_eq!(meta.space_uuid, None);

        let invalid = WindowDisplayMeta {
            display_uuid: Some("   ".into()),
            screen_rect: Some(WindowRect {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 1080.0,
            }),
            space_id: Some(0),
            space_uuid: Some("\t\n".into()),
        }
        .sanitized();
        assert!(invalid.is_empty());

        let nan_screen = WindowDisplayMeta {
            screen_rect: Some(WindowRect {
                x: f64::NAN,
                y: 0.0,
                width: 1920.0,
                height: 1080.0,
            }),
            ..WindowDisplayMeta::default()
        }
        .sanitized();
        assert_eq!(nan_screen.screen_rect, None);
    }

    fn sample_screens() -> (ConnectedScreen, ConnectedScreen) {
        (
            ConnectedScreen {
                display_uuid: Some("PRIMARY-UUID".into()),
                frame: WindowRect {
                    x: 0.0,
                    y: 0.0,
                    width: 1440.0,
                    height: 900.0,
                },
                visible_frame: WindowRect {
                    x: 0.0,
                    y: 60.0,
                    width: 1440.0,
                    height: 815.0,
                },
            },
            ConnectedScreen {
                display_uuid: Some("VIRTUAL-UUID".into()),
                frame: WindowRect {
                    x: 0.0,
                    y: -1200.0,
                    width: 1920.0,
                    height: 1200.0,
                },
                visible_frame: WindowRect {
                    x: 0.0,
                    y: -1200.0,
                    width: 1920.0,
                    height: 1175.0,
                },
            },
        )
    }

    #[test]
    fn resolve_restored_window_rect_preserves_virtual_display_and_tracks_relocation() {
        let (primary, virtual_below) = sample_screens();
        let screens = [primary.clone(), virtual_below.clone()];
        let saved_virtual = WindowRect::new(0.0, -1200.0, 1920.0, 1142.0);
        let meta_virtual = WindowDisplayMeta {
            display_uuid: Some("VIRTUAL-UUID".into()),
            screen_rect: Some(virtual_below.frame),
            space_id: Some(12),
            space_uuid: Some("SPACE-UUID".into()),
        };

        assert_eq!(
            resolve_restored_window_rect(saved_virtual, &meta_virtual, &[]),
            saved_virtual
        );
        assert_eq!(
            resolve_restored_window_rect(saved_virtual, &meta_virtual, &screens),
            saved_virtual
        );
        let side_by_side_right = WindowRect::new(960.0, -1200.0, 960.0, 1142.0);
        assert_eq!(
            resolve_restored_window_rect(side_by_side_right, &meta_virtual, &screens),
            side_by_side_right
        );

        let virtual_moved_right = ConnectedScreen {
            display_uuid: Some("VIRTUAL-UUID".into()),
            frame: WindowRect {
                x: 1920.0,
                y: 0.0,
                width: 1920.0,
                height: 1200.0,
            },
            visible_frame: WindowRect {
                x: 1920.0,
                y: 0.0,
                width: 1920.0,
                height: 1175.0,
            },
        };
        let saved_offset = WindowRect::new(100.0, -1100.0, 1000.0, 700.0);
        assert_eq!(
            resolve_restored_window_rect(
                saved_offset,
                &meta_virtual,
                &[primary, virtual_moved_right],
            ),
            WindowRect::new(2020.0, 100.0, 1000.0, 700.0)
        );
    }

    #[test]
    fn resolve_restored_window_rect_handles_shrink_legacy_match_and_disconnect_rescue() {
        let (primary, virtual_below) = sample_screens();
        let screens = [primary.clone(), virtual_below.clone()];
        let meta_virtual = WindowDisplayMeta {
            display_uuid: Some("VIRTUAL-UUID".into()),
            screen_rect: Some(virtual_below.frame),
            space_id: Some(12),
            space_uuid: Some("SPACE-UUID".into()),
        };

        let virtual_shrunk = ConnectedScreen {
            display_uuid: Some("VIRTUAL-UUID".into()),
            frame: WindowRect {
                x: 0.0,
                y: -720.0,
                width: 1280.0,
                height: 720.0,
            },
            visible_frame: WindowRect {
                x: 0.0,
                y: -720.0,
                width: 1280.0,
                height: 695.0,
            },
        };
        let saved_large = WindowRect::new(1000.0, -1100.0, 900.0, 700.0);
        assert_eq!(
            resolve_restored_window_rect(
                saved_large,
                &meta_virtual,
                &[primary.clone(), virtual_shrunk],
            ),
            WindowRect::new(380.0, -720.0, 900.0, 695.0)
        );

        let saved_offset = WindowRect::new(100.0, -1100.0, 1000.0, 700.0);
        assert_eq!(
            resolve_restored_window_rect(saved_offset, &WindowDisplayMeta::default(), &screens),
            saved_offset
        );

        let rescued = resolve_restored_window_rect(
            saved_offset,
            &meta_virtual,
            std::slice::from_ref(&primary),
        );
        assert!(rescued.x >= primary.visible_frame.x);
        assert!(rescued.x + rescued.width <= primary.visible_frame.x + primary.visible_frame.width);
        assert!(rescued.y >= primary.visible_frame.y);
        assert!(
            rescued.y + rescued.height <= primary.visible_frame.y + primary.visible_frame.height
        );
    }

    #[test]
    fn resolve_restored_window_rect_preserves_intentional_edge_overhang_but_clamps_unusable_rects()
    {
        let (primary, virtual_below) = sample_screens();
        let screens = [primary, virtual_below.clone()];
        let meta = WindowDisplayMeta {
            display_uuid: Some("VIRTUAL-UUID".into()),
            screen_rect: Some(virtual_below.frame),
            space_id: Some(12),
            space_uuid: None,
        };

        // Intentional overhangs on left, right, and bottom edges with reachable titlebar are preserved.
        let left_overhang = WindowRect::new(-120.0, -1100.0, 1000.0, 700.0);
        let right_overhang = WindowRect::new(1300.0, -1100.0, 1000.0, 700.0);
        let bottom_overhang = WindowRect::new(100.0, -1350.0, 1000.0, 700.0);
        assert_eq!(
            resolve_restored_window_rect(left_overhang, &meta, &screens),
            left_overhang
        );
        assert_eq!(
            resolve_restored_window_rect(right_overhang, &meta, &screens),
            right_overhang
        );
        assert_eq!(
            resolve_restored_window_rect(bottom_overhang, &meta, &screens),
            bottom_overhang
        );
        // Legacy metadata without display_uuid also preserves usable edge overhang.
        assert_eq!(
            resolve_restored_window_rect(right_overhang, &WindowDisplayMeta::default(), &screens),
            right_overhang
        );

        // Titlebar tucked behind top menu bar is clamped down into visible_frame.
        let above_menu_bar = WindowRect::new(100.0, -700.0, 1000.0, 700.0);
        let clamped_top = resolve_restored_window_rect(above_menu_bar, &meta, &screens);
        assert!(
            clamped_top.y + clamped_top.height
                <= virtual_below.visible_frame.y + virtual_below.visible_frame.height
        );

        // Window pushed almost completely off the right edge (< 120pt horizontal overlap) is clamped back.
        let off_right = WindowRect::new(1850.0, -1100.0, 1000.0, 700.0);
        let clamped_right = resolve_restored_window_rect(off_right, &meta, &screens);
        assert_eq!(
            clamped_right,
            WindowRect::new(920.0, -1100.0, 1000.0, 700.0)
        );
    }

    #[test]
    fn cascaded_rect_for_new_window_stays_within_secondary_or_negative_display() {
        // Legacy primary-area behavior remains unchanged.
        let primary_next = WorkspaceRegistry::cascaded_rect_for_new_window(
            Some(WindowRect::new(100.0, 100.0, 900.0, 700.0)),
            &[WindowRect::new(100.0, 100.0, 900.0, 700.0)],
        );
        assert_eq!((primary_next.x, primary_next.y), (128.0, 128.0));

        // Negative virtual display without screen_rect stays on negative display.
        let neg_anchor = WindowRect::new(100.0, -1000.0, 1000.0, 700.0);
        let neg_next =
            WorkspaceRegistry::cascaded_rect_for_new_window(Some(neg_anchor), &[neg_anchor]);
        assert!(
            neg_next.y < 0.0,
            "must stay on negative display: {neg_next:?}"
        );
        assert_eq!((neg_next.x, neg_next.y), (128.0, -972.0));

        // Right-side display with screen_rect wraps inside that display, never primary (120, 80).
        let right_screen = WindowRect {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let edge_anchor = WindowRect::new(2550.0, 270.0, 1280.0, 800.0);
        let right_next = WorkspaceRegistry::cascaded_rect_for_new_window_in_screen(
            Some(edge_anchor),
            Some(right_screen),
            &[edge_anchor],
        );
        assert!(
            right_next.x >= right_screen.x && right_next.x < right_screen.x + right_screen.width,
            "wrapped cascade must stay on right display: {right_next:?}"
        );
    }

    #[test]
    fn mcp_allowed_defaults_to_true_and_supports_toggling_and_legacy_deserialization() {
        let mut reg = WorkspaceRegistry::new();
        let default_id = reg.workspaces()[0].id();
        assert!(
            reg.workspace(default_id)
                .expect("default workspace exists")
                .is_mcp_allowed(),
            "default workspace must allow MCP by default"
        );

        let created_id = reg
            .create_workspace("Agent", Some("AI".into()))
            .expect("create workspace");
        assert!(
            reg.workspace(created_id)
                .expect("created workspace exists")
                .is_mcp_allowed(),
            "newly created workspace must allow MCP by default"
        );

        reg.set_workspace_mcp_allowed(created_id, false)
            .expect("disable mcp on workspace");
        assert!(
            !reg.workspace(created_id)
                .expect("created workspace exists")
                .is_mcp_allowed(),
            "workspace mcp_allowed updates to false"
        );
        assert_eq!(
            reg.set_workspace_mcp_allowed(Uuid::nil(), false),
            Err(WorkspaceError::NotFound(Uuid::nil())),
            "updating unknown workspace returns NotFound"
        );

        let mut raw = serde_json::to_value(reg.workspace(default_id).expect("default workspace"))
            .expect("serialize workspace");
        raw.as_object_mut()
            .expect("workspace json object")
            .remove("mcp_allowed");
        let restored: Workspace =
            serde_json::from_value(raw).expect("deserialize legacy workspace without mcp_allowed");
        assert!(
            restored.is_mcp_allowed(),
            "legacy workspace JSON without mcp_allowed must default to true"
        );
    }
}
