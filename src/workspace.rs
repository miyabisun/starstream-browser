//! Isolated Workspace model and multi-window focus-or-spawn coordination (`1 Window = 1 Workspace`).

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

/// Pure decision indicating whether selecting a Workspace should focus an existing window or open a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceWindowAction<W = WindowId> {
    FocusExisting { window_id: W, workspace_id: Uuid },
    OpenNewWindow { workspace_id: Uuid },
}

/// Pure helper deciding whether `workspace_id` is already open in `open_windows`.
pub fn resolve_workspace_window_action<W: Clone>(
    workspace_id: Uuid,
    open_windows: &[(W, Uuid)],
) -> WorkspaceWindowAction<W> {
    for (win_id, bound_ws) in open_windows {
        if *bound_ws == workspace_id {
            return WorkspaceWindowAction::FocusExisting {
                window_id: win_id.clone(),
                workspace_id,
            };
        }
    }
    WorkspaceWindowAction::OpenNewWindow { workspace_id }
}

/// Result of deleting a Workspace, including any freshly generated default Workspace when deleting the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeleteWorkspaceOutcome {
    pub deleted_workspace_id: Uuid,
    pub closed_window_id: Option<WindowId>,
    pub replacement_workspace_id: Option<Uuid>,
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
        self.create_workspace_near(name, preferred_vault_folder, None)
    }

    pub fn create_workspace_near(
        &mut self,
        name: impl Into<String>,
        preferred_vault_folder: Option<String>,
        anchor_window: Option<WindowId>,
    ) -> Result<Uuid, WorkspaceError> {
        let mut ws = Workspace::new(name, preferred_vault_folder)?;
        ws.window_rect = self.cascaded_rect_for_new_workspace(anchor_window);
        let id = ws.id();
        self.workspaces.push(ws);
        Ok(id)
    }

    pub fn cascaded_rect_for_new_workspace(&self, anchor_window: Option<WindowId>) -> WindowRect {
        const CASCADE_STEP: f64 = 28.0;
        const WRAP_SLOTS: u32 = 10;

        if self.open_windows.is_empty() {
            return WindowRect::default();
        }
        let open_rects: Vec<WindowRect> = self
            .open_windows
            .values()
            .filter_map(|ws_id| self.workspace(*ws_id).map(Workspace::window_rect))
            .collect();
        let base = anchor_window
            .and_then(|wid| self.workspace_for_window(wid))
            .and_then(|ws_id| self.workspace(ws_id))
            .map_or_else(
                || open_rects.last().copied().unwrap_or_default(),
                Workspace::window_rect,
            );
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
        let closed_window_id = self.window_for_workspace(id);
        if let Some(win) = closed_window_id {
            self.open_windows.remove(&win);
        }

        let replacement_workspace_id = if self.workspaces.is_empty() {
            let fresh = Workspace::new_default();
            let fresh_id = fresh.id();
            self.workspaces.push(fresh);
            Some(fresh_id)
        } else {
            None
        };

        Ok(DeleteWorkspaceOutcome {
            deleted_workspace_id: id,
            closed_window_id,
            replacement_workspace_id,
        })
    }

    pub fn plan_window_for_workspace(
        &self,
        workspace_id: Uuid,
    ) -> Result<WorkspaceWindowAction<WindowId>, WorkspaceError> {
        if self.workspace(workspace_id).is_none() {
            return Err(WorkspaceError::NotFound(workspace_id));
        }
        let open_pairs: Vec<(WindowId, Uuid)> =
            self.open_windows.iter().map(|(&w, &ws)| (w, ws)).collect();
        Ok(resolve_workspace_window_action(workspace_id, &open_pairs))
    }

    pub fn bind_window(
        &mut self,
        window_id: WindowId,
        workspace_id: Uuid,
    ) -> Result<WorkspaceWindowAction<WindowId>, WorkspaceError> {
        if self.workspace(workspace_id).is_none() {
            return Err(WorkspaceError::NotFound(workspace_id));
        }
        if let Some(existing_win) = self.window_for_workspace(workspace_id) {
            return Ok(WorkspaceWindowAction::FocusExisting {
                window_id: existing_win,
                workspace_id,
            });
        }
        if let Some(previous_ws_id) = self.open_windows.insert(window_id, workspace_id)
            && previous_ws_id != workspace_id
            && let Some(prev_ws) = self.workspace_mut(previous_ws_id)
        {
            let _ = prev_ws.tabs_mut().prepare_cold_restore();
        }
        Ok(WorkspaceWindowAction::OpenNewWindow { workspace_id })
    }

    pub fn unbind_window(&mut self, window_id: WindowId) -> Option<Uuid> {
        let removed_ws_id = self.open_windows.remove(&window_id)?;
        if let Some(ws) = self.workspace_mut(removed_ws_id) {
            let _ = ws.tabs_mut().prepare_cold_restore();
        }
        Some(removed_ws_id)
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
            first_del.replacement_workspace_id, None,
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
            last_del.closed_window_id,
            Some(WindowId(7)),
            "bound window ID reported on delete"
        );
        let replacement_id = last_del
            .replacement_workspace_id
            .expect("deleting last Workspace must regenerate a default Workspace");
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
    fn resolves_focus_existing_window_vs_open_new_window() {
        let mut reg = WorkspaceRegistry::new();
        let ws_a = reg.workspaces()[0].id();
        let ws_b = reg.create_workspace("Shopping", None).unwrap();

        assert_eq!(
            reg.plan_window_for_workspace(ws_a).unwrap(),
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_a },
            "unopened Workspace plans a new window"
        );

        let bound = reg.bind_window(WindowId(1), ws_a).unwrap();
        assert_eq!(
            bound,
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_a },
            "initial window bind succeeds as new window"
        );

        assert_eq!(
            reg.plan_window_for_workspace(ws_a).unwrap(),
            WorkspaceWindowAction::FocusExisting {
                window_id: WindowId(1),
                workspace_id: ws_a,
            },
            "already-open Workspace must focus existing window"
        );
        assert_eq!(
            reg.bind_window(WindowId(2), ws_a).unwrap(),
            WorkspaceWindowAction::FocusExisting {
                window_id: WindowId(1),
                workspace_id: ws_a,
            },
            "attempting to bind a second window to an open Workspace redirects to existing window"
        );

        assert_eq!(
            reg.plan_window_for_workspace(ws_b).unwrap(),
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_b },
            "distinct unopened Workspace opens a new window"
        );

        let snapshot = vec![(WindowId(1), ws_a)];
        assert_eq!(
            resolve_workspace_window_action(ws_a, &snapshot),
            WorkspaceWindowAction::FocusExisting {
                window_id: WindowId(1),
                workspace_id: ws_a,
            },
            "pure resolver focuses existing window"
        );
        assert_eq!(
            resolve_workspace_window_action(ws_b, &snapshot),
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_b },
            "pure resolver opens new window for unbound Workspace"
        );

        reg.unbind_window(WindowId(1));
        assert_eq!(
            reg.plan_window_for_workspace(ws_a).unwrap(),
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_a },
            "closed window releases Workspace for future open"
        );
    }

    #[test]
    fn idempotent_bind_window_returns_focus_existing_and_unbind_suspends_inactive_tabs() {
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

        assert_eq!(
            reg.bind_window(WindowId(10), ws_a).unwrap(),
            WorkspaceWindowAction::OpenNewWindow { workspace_id: ws_a },
            "first bind opens new window"
        );
        assert_eq!(
            reg.bind_window(WindowId(10), ws_a).unwrap(),
            WorkspaceWindowAction::FocusExisting {
                window_id: WindowId(10),
                workspace_id: ws_a,
            },
            "re-binding the same (window_id, workspace_id) returns FocusExisting idempotently"
        );

        assert_eq!(
            reg.unbind_window(WindowId(10)),
            Some(ws_a),
            "unbind returns unbound Workspace ID"
        );
        let ws = reg.workspace(ws_a).unwrap();
        assert_eq!(
            ws.tabs().live_webview_count(),
            1,
            "unbinding window suspends non-active tabs so only active tab remains Live for cold restore"
        );
        assert!(
            !ws.tabs().active_tab().is_loading && !ws.tabs().active_tab().history.can_go_back,
            "unbinding window clears transient WebView loading/history flags"
        );
    }
}
