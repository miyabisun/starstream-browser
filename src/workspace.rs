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

/// Single isolated Workspace owning an immutable `Uuid` (`WKWebsiteDataStore` identifier) and virtual tabs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Workspace {
    id: Uuid,
    name: String,
    preferred_vault_folder: Option<String>,
    window_rect: WindowRect,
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
            window_rect: WindowRect::default(),
            tabs: TabManager::new(),
        })
    }

    fn new_default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: DEFAULT_WORKSPACE_NAME.to_owned(),
            preferred_vault_folder: None,
            window_rect: WindowRect::default(),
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

    pub const fn window_rect(&self) -> WindowRect {
        self.window_rect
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
        const CASCADE_STEP: f64 = 28.0;
        const WRAP_SLOTS: u32 = 10;
        let Some(base) = anchor.or_else(|| open_rects.last().copied()) else {
            return WindowRect::default();
        };
        let default_rect = WindowRect::default();

        for step in 1..=(WRAP_SLOTS * 2) {
            let slot = f64::from(((step - 1) % WRAP_SLOTS) + 1);
            let raw_x = base.x + slot * CASCADE_STEP;
            let raw_y = base.y + slot * CASCADE_STEP;
            let cand_x = if raw_x > 520.0 {
                default_rect.x + slot * 18.0
            } else {
                raw_x
            };
            let cand_y = if raw_y > 400.0 {
                default_rect.y + slot * 18.0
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

    pub fn set_window_rect(&mut self, id: Uuid, rect: WindowRect) -> Result<(), WorkspaceError> {
        let ws = self.workspace_mut(id).ok_or(WorkspaceError::NotFound(id))?;
        ws.window_rect = WindowRect::new(rect.x, rect.y, rect.width, rect.height);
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
}
