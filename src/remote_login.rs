//! Outbound remote login relay client, session manager, and cross-platform DOM input dispatcher.
//!
//! Connects `starstream-browser` to `starstream-sync`'s `/api/v1/remote-login/sessions*` API so a
//! human operator can complete interactive login / 2FA / CAPTCHA flows from another device while
//! preserving the authenticated browser session inside the target isolated Workspace.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{mcp::McpBackendError, tabs::TabId, ui_state::parse_png_dimensions};

const MIN_VIEWPORT_DIM: u32 = 160;
const MAX_VIEWPORT_DIM: u32 = 4096;
const MAX_WORKSPACE_NAME_CHARS: usize = 120;
const MAX_TITLE_CHARS: usize = 512;
const MAX_REASON_CHARS: usize = 280;
const MAX_URL_CHARS: usize = 4096;
const MAX_TABS: usize = 256;
const IDLE_POLL_WAIT_MS: u64 = 2_000;
const ACTIVE_VIEWER_POLL_WAIT_MS: u64 = 450;
const ACTIVE_VIEWER_REFRESH_INTERVAL: Duration = Duration::from_millis(450);
const POST_EVENT_RECAPTURE_DELAY: Duration = Duration::from_millis(150);
const POST_NAV_RECAPTURE_DELAY: Duration = Duration::from_millis(300);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default wait timeout for `browser_wait_remote_login` (120 seconds).
pub const DEFAULT_REMOTE_LOGIN_WAIT_TIMEOUT_MS: u64 = 120_000;
/// Minimum allowed wait timeout for `browser_wait_remote_login`.
pub const MIN_REMOTE_LOGIN_WAIT_TIMEOUT_MS: u64 = 100;
/// Maximum allowed wait timeout for `browser_wait_remote_login` (10 minutes).
pub const MAX_REMOTE_LOGIN_WAIT_TIMEOUT_MS: u64 = 600_000;

/// Lifecycle state of a remote login session on `starstream-sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Completed,
    Cancelled,
    Expired,
}

/// Mouse button forwarded by a remote login viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    #[default]
    Left,
    Middle,
    Right,
}

/// Browser history/reload action forwarded by a remote login viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigateAction {
    Back,
    Forward,
    Reload,
}

/// Remote viewer input action matching `starstream-sync`'s wire schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteInputAction {
    Click {
        x: f64,
        y: f64,
        #[serde(default)]
        button: MouseButton,
    },
    PointerDown {
        x: f64,
        y: f64,
        #[serde(default)]
        button: MouseButton,
    },
    PointerMove {
        x: f64,
        y: f64,
    },
    PointerUp {
        x: f64,
        y: f64,
        #[serde(default)]
        button: MouseButton,
    },
    Wheel {
        x: f64,
        y: f64,
        delta_x: f64,
        delta_y: f64,
    },
    Key {
        key: String,
        #[serde(default)]
        shift: bool,
        #[serde(default)]
        ctrl: bool,
        #[serde(default)]
        alt: bool,
        #[serde(default)]
        meta: bool,
    },
    InsertText {
        text: String,
        #[serde(default)]
        submit: bool,
    },
    NavigateAction {
        action: NavigateAction,
    },
    SwitchTab {
        tab_id: String,
    },
}

/// Sequenced input event returned by `GET /api/v1/remote-login/sessions/{id}/events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteInputEvent {
    pub seq: u64,
    pub action: RemoteInputAction,
}

/// Tab metadata shared in session creation and `X-Starstream-Meta` frame updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTabSummary {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub is_active: bool,
}

#[derive(Debug, Serialize)]
struct CreateSessionRequest {
    workspace_id: String,
    workspace_name: String,
    tab_id: String,
    url: String,
    title: String,
    reason: String,
    viewport_width: u32,
    viewport_height: u32,
    tabs: Vec<RemoteTabSummary>,
}

#[derive(Debug, Deserialize)]
struct CreateSessionResponse {
    session_id: String,
    host_token: String,
    viewer_path: String,
    status: SessionStatus,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct FrameMetaUpdate {
    tab_id: Option<String>,
    url: Option<String>,
    title: Option<String>,
    viewport_width: Option<u32>,
    viewport_height: Option<u32>,
    tabs: Option<Vec<RemoteTabSummary>>,
}

#[derive(Debug, Deserialize)]
struct FrameUploadResponse {
    status: SessionStatus,
    viewer_connected: bool,
}

#[derive(Debug, Deserialize)]
struct EventsResponse {
    status: SessionStatus,
    viewer_connected: bool,
    last_seq: u64,
    events: Vec<RemoteInputEvent>,
}

/// Structured MCP response for `browser_request_remote_login` (never exposes `host_token`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRemoteLoginRequestResult {
    pub session_id: String,
    pub viewer_url: String,
    pub status: SessionStatus,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub tab_id: TabId,
    pub url: String,
    pub title: String,
    pub expires_at: String,
}

/// Structured MCP response for `browser_remote_login_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRemoteLoginStatusResult {
    pub session_id: String,
    pub status: SessionStatus,
    pub viewer_connected: bool,
    pub viewer_url: String,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub tab_id: TabId,
    pub url: String,
    pub title: String,
    pub expires_at: String,
}

/// Structured MCP response for `browser_wait_remote_login`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRemoteLoginWaitResult {
    pub session_id: String,
    pub status: SessionStatus,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub tab_id: TabId,
    pub url: String,
    pub title: String,
}

/// Structured MCP response for `browser_cancel_remote_login`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRemoteLoginCancelResult {
    pub session_id: String,
    pub status: SessionStatus,
    pub workspace_id: Uuid,
}

/// Snapshot of the target Workspace's active tab and open tab list used by `RemoteLoginManager`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteLoginPageSnapshot {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub tab_id: TabId,
    pub url: String,
    pub title: String,
    pub tabs: Vec<RemoteTabSummary>,
}

/// Platform adapter implemented by Linux (`WebKit2GTK`), macOS (`WKWebView`), and tests.
pub trait RemoteLoginHost: Send + Sync + 'static {
    fn sync_server_url(&self) -> Result<Option<String>, McpBackendError>;

    fn resolve_workspace_id(&self, workspace_id: Option<Uuid>) -> Result<Uuid, McpBackendError>;

    fn capture_page_snapshot(
        &self,
        workspace_id: Uuid,
    ) -> Result<(RemoteLoginPageSnapshot, Vec<u8>), McpBackendError>;

    fn read_page_snapshot(
        &self,
        workspace_id: Uuid,
    ) -> Result<RemoteLoginPageSnapshot, McpBackendError>;

    fn eval_page_js(&self, workspace_id: Uuid, script: &str) -> Result<String, McpBackendError>;

    fn go_back(&self, workspace_id: Uuid) -> Result<(), McpBackendError>;

    fn go_forward(&self, workspace_id: Uuid) -> Result<(), McpBackendError>;

    fn reload(&self, workspace_id: Uuid) -> Result<(), McpBackendError>;

    fn switch_tab(&self, workspace_id: Uuid, tab_id: TabId) -> Result<(), McpBackendError>;

    fn on_session_started(&self, _session_id: &str, _workspace_id: Uuid) {}

    fn on_session_finished(&self, _session_id: &str, _workspace_id: Uuid, _status: SessionStatus) {}
}

struct SessionEntry {
    session_id: String,
    viewer_url: String,
    base_url: String,
    status: SessionStatus,
    viewer_connected: bool,
    workspace_id: Uuid,
    workspace_name: String,
    tab_id: TabId,
    url: String,
    title: String,
    expires_at: String,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct ManagerState {
    sessions: HashMap<String, SessionEntry>,
    latest_by_workspace: HashMap<Uuid, String>,
}

/// OS-independent manager for active and recently finished remote login relay sessions.
pub struct RemoteLoginManager {
    host: Arc<dyn RemoteLoginHost>,
    sync: Arc<(Mutex<ManagerState>, Condvar)>,
}

impl RemoteLoginManager {
    pub fn new(host: Arc<dyn RemoteLoginHost>) -> Self {
        Self {
            host,
            sync: Arc::new((Mutex::new(ManagerState::default()), Condvar::new())),
        }
    }

    pub fn active_hosted_session_ids(&self) -> HashSet<String> {
        let (lock, _) = &*self.sync;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .sessions
            .values()
            .filter(|e| e.status == SessionStatus::Active)
            .map(|e| e.session_id.clone())
            .collect()
    }

    pub fn active_hosted_workspace_ids(&self) -> HashSet<Uuid> {
        let (lock, _) = &*self.sync;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .sessions
            .values()
            .filter(|e| e.status == SessionStatus::Active)
            .map(|e| e.workspace_id)
            .collect()
    }

    pub fn request_remote_login(
        &self,
        workspace_id: Option<Uuid>,
        reason: Option<&str>,
    ) -> Result<McpRemoteLoginRequestResult, McpBackendError> {
        let ws_id = self.host.resolve_workspace_id(workspace_id)?;
        let raw_sync_url = self.host.sync_server_url()?;
        let base_url = normalize_sync_base_url(raw_sync_url.as_deref())?;

        self.cancel_active_for_workspace(ws_id);

        let (snapshot, png_bytes) = self.host.capture_page_snapshot(ws_id)?;
        let (viewport_width, viewport_height) = clamped_viewport_from_png(&png_bytes)?;

        let normalized_url = normalize_relay_url(&snapshot.url);
        let normalized_title = truncate_chars(snapshot.title.trim(), MAX_TITLE_CHARS);
        let normalized_ws_name = normalize_workspace_name(&snapshot.workspace_name);
        let normalized_reason = truncate_chars(reason.unwrap_or("").trim(), MAX_REASON_CHARS);
        let normalized_tabs = normalize_tabs(&snapshot);

        let create_req = CreateSessionRequest {
            workspace_id: ws_id.to_string(),
            workspace_name: normalized_ws_name.clone(),
            tab_id: snapshot.tab_id.to_string(),
            url: normalized_url.clone(),
            title: normalized_title.clone(),
            reason: normalized_reason,
            viewport_width,
            viewport_height,
            tabs: normalized_tabs.clone(),
        };

        let agent = build_http_agent();
        let created = post_create_session(&agent, &base_url, &create_req)?;
        let host_token = Zeroizing::new(created.host_token);
        let viewer_url = build_viewer_url(&base_url, &created.viewer_path, &created.session_id);

        let initial_meta = FrameMetaUpdate {
            tab_id: Some(snapshot.tab_id.to_string()),
            url: Some(normalized_url.clone()),
            title: Some(normalized_title.clone()),
            viewport_width: Some(viewport_width),
            viewport_height: Some(viewport_height),
            tabs: Some(normalized_tabs),
        };
        let initial_upload = put_frame(
            &agent,
            &base_url,
            &created.session_id,
            &host_token,
            &png_bytes,
            &initial_meta,
        )?;
        let initial_hash = compute_frame_fingerprint(&snapshot, &png_bytes);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker_ctx = RelayWorkerContext {
            host: Arc::clone(&self.host),
            sync: Arc::clone(&self.sync),
            base_url: base_url.clone(),
            session_id: created.session_id.clone(),
            host_token,
            workspace_id: ws_id,
            stop_flag: Arc::clone(&stop_flag),
            initial_hash,
            initial_viewer_connected: initial_upload.viewer_connected,
        };
        let worker = thread::spawn(move || run_relay_worker(&worker_ctx));

        let result = McpRemoteLoginRequestResult {
            session_id: created.session_id.clone(),
            viewer_url: viewer_url.clone(),
            status: created.status,
            workspace_id: ws_id,
            workspace_name: normalized_ws_name.clone(),
            tab_id: snapshot.tab_id,
            url: normalized_url.clone(),
            title: normalized_title.clone(),
            expires_at: created.expires_at.clone(),
        };

        let (lock, cvar) = &*self.sync;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .latest_by_workspace
            .insert(ws_id, created.session_id.clone());
        guard.sessions.insert(
            created.session_id.clone(),
            SessionEntry {
                session_id: created.session_id,
                viewer_url,
                base_url,
                status: initial_upload.status,
                viewer_connected: initial_upload.viewer_connected,
                workspace_id: ws_id,
                workspace_name: normalized_ws_name,
                tab_id: snapshot.tab_id,
                url: normalized_url,
                title: normalized_title,
                expires_at: created.expires_at,
                stop_flag,
                worker: Some(worker),
            },
        );
        cvar.notify_all();
        drop(guard);

        if initial_upload.status == SessionStatus::Active {
            self.host.on_session_started(&result.session_id, ws_id);
        }

        Ok(result)
    }

    pub fn remote_login_status(
        &self,
        session_id: Option<&str>,
        workspace_id: Option<Uuid>,
    ) -> Result<McpRemoteLoginStatusResult, McpBackendError> {
        let (sid, ws_id) = if let Some(raw_sid) = session_id {
            let sid = raw_sid.trim();
            if sid.is_empty() {
                return Err(McpBackendError::InvalidArgument(
                    "'session_id' must not be empty".into(),
                ));
            }
            let (lock, _) = &*self.sync;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.sessions.get(sid).ok_or_else(|| {
                McpBackendError::InvalidArgument(format!("remote login session not found: {sid}"))
            })?;
            (entry.session_id.clone(), entry.workspace_id)
        } else {
            let resolved_ws = self.host.resolve_workspace_id(workspace_id)?;
            let (lock, _) = &*self.sync;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let sid = guard
                .latest_by_workspace
                .get(&resolved_ws)
                .cloned()
                .ok_or_else(|| {
                    McpBackendError::InvalidArgument(format!(
                        "no remote login session found for workspace {resolved_ws}"
                    ))
                })?;
            (sid, resolved_ws)
        };

        // Ensure target workspace is still MCP-allowed.
        let _ = self.host.resolve_workspace_id(Some(ws_id))?;
        let live_snapshot = self.host.read_page_snapshot(ws_id).ok();

        let (lock, _) = &*self.sync;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.sessions.get(&sid).ok_or_else(|| {
            McpBackendError::InvalidArgument(format!("remote login session not found: {sid}"))
        })?;
        let (workspace_name, tab_id, url, title) = match live_snapshot {
            Some(snap) => (snap.workspace_name, snap.tab_id, snap.url, snap.title),
            None => (
                entry.workspace_name.clone(),
                entry.tab_id,
                entry.url.clone(),
                entry.title.clone(),
            ),
        };
        Ok(McpRemoteLoginStatusResult {
            session_id: entry.session_id.clone(),
            status: entry.status,
            viewer_connected: entry.viewer_connected,
            viewer_url: entry.viewer_url.clone(),
            workspace_id: entry.workspace_id,
            workspace_name,
            tab_id,
            url,
            title,
            expires_at: entry.expires_at.clone(),
        })
    }

    pub fn wait_remote_login(
        &self,
        session_id: &str,
        timeout_ms: u64,
    ) -> Result<McpRemoteLoginWaitResult, McpBackendError> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return Err(McpBackendError::InvalidArgument(
                "'session_id' is required".into(),
            ));
        }
        let clamped_ms = timeout_ms.clamp(
            MIN_REMOTE_LOGIN_WAIT_TIMEOUT_MS,
            MAX_REMOTE_LOGIN_WAIT_TIMEOUT_MS,
        );
        let ws_id = {
            let (lock, _) = &*self.sync;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .sessions
                .get(sid)
                .map(|e| e.workspace_id)
                .ok_or_else(|| {
                    McpBackendError::InvalidArgument(format!(
                        "remote login session not found: {sid}"
                    ))
                })?
        };
        let _ = self.host.resolve_workspace_id(Some(ws_id))?;

        let deadline = Instant::now() + Duration::from_millis(clamped_ms);
        let (lock, cvar) = &*self.sync;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let final_status = loop {
            let entry = guard.sessions.get(sid).ok_or_else(|| {
                McpBackendError::InvalidArgument(format!("remote login session not found: {sid}"))
            })?;
            if entry.status != SessionStatus::Active {
                break entry.status;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(McpBackendError::Timeout(format!(
                    "remote login session '{sid}' remained active after {clamped_ms}ms"
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, _) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        };
        let fallback = guard.sessions.get(sid).map(|e| {
            (
                e.workspace_name.clone(),
                e.tab_id,
                e.url.clone(),
                e.title.clone(),
            )
        });
        drop(guard);

        let (workspace_name, tab_id, url, title) = match self.host.read_page_snapshot(ws_id) {
            Ok(snap) => (snap.workspace_name, snap.tab_id, snap.url, snap.title),
            Err(_) => fallback.unwrap_or_else(|| {
                (
                    String::new(),
                    TabId(Uuid::nil()),
                    String::new(),
                    String::new(),
                )
            }),
        };

        Ok(McpRemoteLoginWaitResult {
            session_id: sid.to_owned(),
            status: final_status,
            workspace_id: ws_id,
            workspace_name,
            tab_id,
            url,
            title,
        })
    }

    pub fn cancel_remote_login(
        &self,
        session_id: &str,
    ) -> Result<McpRemoteLoginCancelResult, McpBackendError> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return Err(McpBackendError::InvalidArgument(
                "'session_id' is required".into(),
            ));
        }

        let (ws_id, base_url, stop_flag, worker) = {
            let (lock, _) = &*self.sync;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.sessions.get_mut(sid).ok_or_else(|| {
                McpBackendError::InvalidArgument(format!("remote login session not found: {sid}"))
            })?;
            (
                entry.workspace_id,
                entry.base_url.clone(),
                Arc::clone(&entry.stop_flag),
                entry.worker.take(),
            )
        };
        let _ = self.host.resolve_workspace_id(Some(ws_id))?;

        stop_flag.store(true, Ordering::Release);
        let agent = build_http_agent();
        let _ = post_cancel_session(&agent, &base_url, sid);

        {
            let (lock, cvar) = &*self.sync;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.sessions.get_mut(sid) {
                entry.status = SessionStatus::Cancelled;
                entry.viewer_connected = false;
            }
            cvar.notify_all();
        }

        if let Some(handle) = worker {
            let _ = handle.join();
        }
        self.host
            .on_session_finished(sid, ws_id, SessionStatus::Cancelled);

        Ok(McpRemoteLoginCancelResult {
            session_id: sid.to_owned(),
            status: SessionStatus::Cancelled,
            workspace_id: ws_id,
        })
    }

    fn cancel_active_for_workspace(&self, workspace_id: Uuid) {
        let existing = {
            let (lock, cvar) = &*self.sync;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let sid = guard.latest_by_workspace.get(&workspace_id).cloned();
            let taken = sid.and_then(|id| {
                guard.sessions.get_mut(&id).and_then(|entry| {
                    if entry.status == SessionStatus::Active {
                        entry.stop_flag.store(true, Ordering::Release);
                        entry.status = SessionStatus::Cancelled;
                        entry.viewer_connected = false;
                        Some((
                            entry.session_id.clone(),
                            entry.base_url.clone(),
                            entry.worker.take(),
                        ))
                    } else {
                        None
                    }
                })
            });
            if taken.is_some() {
                cvar.notify_all();
            }
            taken
        };

        if let Some((sid, base_url, worker)) = existing {
            let agent = build_http_agent();
            let _ = post_cancel_session(&agent, &base_url, &sid);
            if let Some(handle) = worker {
                let _ = handle.join();
            }
            self.host
                .on_session_finished(&sid, workspace_id, SessionStatus::Cancelled);
        }
    }
}

impl Drop for RemoteLoginManager {
    fn drop(&mut self) {
        let to_stop: Vec<(String, String, Option<JoinHandle<()>>)> = {
            let (lock, cvar) = &*self.sync;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut list = Vec::new();
            for entry in guard.sessions.values_mut() {
                entry.stop_flag.store(true, Ordering::Release);
                if entry.status == SessionStatus::Active {
                    entry.status = SessionStatus::Cancelled;
                    entry.viewer_connected = false;
                    list.push((
                        entry.session_id.clone(),
                        entry.base_url.clone(),
                        entry.worker.take(),
                    ));
                } else if let Some(handle) = entry.worker.take() {
                    list.push((
                        entry.session_id.clone(),
                        entry.base_url.clone(),
                        Some(handle),
                    ));
                }
            }
            cvar.notify_all();
            list
        };

        let agent = build_http_agent();
        for (sid, base_url, handle) in to_stop {
            let _ = post_cancel_session(&agent, &base_url, &sid);
            if let Some(join) = handle {
                let _ = join.join();
            }
        }
    }
}

struct RelayWorkerContext {
    host: Arc<dyn RemoteLoginHost>,
    sync: Arc<(Mutex<ManagerState>, Condvar)>,
    base_url: String,
    session_id: String,
    host_token: Zeroizing<String>,
    workspace_id: Uuid,
    stop_flag: Arc<AtomicBool>,
    initial_hash: [u8; 32],
    initial_viewer_connected: bool,
}

enum PollResult {
    Ok(EventsResponse),
    Closed(SessionStatus),
    TransientError,
}

#[allow(clippy::too_many_lines)]
fn run_relay_worker(ctx: &RelayWorkerContext) {
    let agent = build_http_agent();
    let mut last_seq = 0u64;
    let mut last_hash = ctx.initial_hash;
    let mut last_frame_sent = Instant::now();
    let mut viewer_connected = ctx.initial_viewer_connected;

    while !ctx.stop_flag.load(Ordering::Acquire) {
        if viewer_connected && last_frame_sent.elapsed() >= ACTIVE_VIEWER_REFRESH_INTERVAL {
            match push_frame_update(&agent, ctx, &mut last_hash, false) {
                FramePushOutcome::Uploaded {
                    status,
                    viewer_connected: vc,
                } => {
                    last_frame_sent = Instant::now();
                    viewer_connected = vc;
                    update_session_live_state(&ctx.sync, &ctx.session_id, status, vc);
                    if status != SessionStatus::Active {
                        ctx.host
                            .on_session_finished(&ctx.session_id, ctx.workspace_id, status);
                        return;
                    }
                }
                FramePushOutcome::Closed(status) => {
                    finish_session_status(&ctx.sync, &ctx.session_id, status);
                    ctx.host
                        .on_session_finished(&ctx.session_id, ctx.workspace_id, status);
                    return;
                }
                FramePushOutcome::Unchanged | FramePushOutcome::TransientError => {
                    last_frame_sent = Instant::now();
                }
            }
        }

        let wait_ms = if viewer_connected {
            ACTIVE_VIEWER_POLL_WAIT_MS
        } else {
            IDLE_POLL_WAIT_MS
        };

        match poll_events(
            &agent,
            &ctx.base_url,
            &ctx.session_id,
            &ctx.host_token,
            last_seq,
            wait_ms,
        ) {
            PollResult::Ok(resp) => {
                viewer_connected = resp.viewer_connected;
                update_session_live_state(
                    &ctx.sync,
                    &ctx.session_id,
                    resp.status,
                    resp.viewer_connected,
                );
                if resp.status != SessionStatus::Active {
                    ctx.host
                        .on_session_finished(&ctx.session_id, ctx.workspace_id, resp.status);
                    return;
                }
                if !resp.events.is_empty()
                    && !process_polled_events(
                        &agent,
                        ctx,
                        &resp,
                        &mut last_seq,
                        &mut last_hash,
                        &mut viewer_connected,
                        &mut last_frame_sent,
                    )
                {
                    let final_status = {
                        let (lock, _) = &*ctx.sync;
                        let g = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        g.sessions
                            .get(&ctx.session_id)
                            .map_or(SessionStatus::Cancelled, |e| e.status)
                    };
                    if final_status != SessionStatus::Active {
                        ctx.host.on_session_finished(
                            &ctx.session_id,
                            ctx.workspace_id,
                            final_status,
                        );
                    }
                    return;
                }
            }
            PollResult::Closed(status) => {
                finish_session_status(&ctx.sync, &ctx.session_id, status);
                ctx.host
                    .on_session_finished(&ctx.session_id, ctx.workspace_id, status);
                return;
            }
            PollResult::TransientError => {
                if sleep_interruptible(Duration::from_millis(400), &ctx.stop_flag) {
                    return;
                }
            }
        }
    }
}

fn process_polled_events(
    agent: &ureq::Agent,
    ctx: &RelayWorkerContext,
    resp: &EventsResponse,
    last_seq: &mut u64,
    last_hash: &mut [u8; 32],
    viewer_connected: &mut bool,
    last_frame_sent: &mut Instant,
) -> bool {
    let mut may_trigger_nav = false;
    for ev in &resp.events {
        *last_seq = (*last_seq).max(ev.seq);
        if action_may_trigger_navigation(&ev.action) {
            may_trigger_nav = true;
        }
        apply_remote_action(ctx.host.as_ref(), ctx.workspace_id, &ev.action);
    }
    *last_seq = (*last_seq).max(resp.last_seq);

    if !upload_post_event_frames(agent, ctx, last_hash, viewer_connected) {
        return false;
    }
    if sleep_interruptible(POST_EVENT_RECAPTURE_DELAY, &ctx.stop_flag) {
        return false;
    }
    if !upload_post_event_frames(agent, ctx, last_hash, viewer_connected) {
        return false;
    }
    *last_frame_sent = Instant::now();

    if may_trigger_nav {
        if sleep_interruptible(POST_NAV_RECAPTURE_DELAY, &ctx.stop_flag) {
            return false;
        }
        match push_frame_update(agent, ctx, last_hash, false) {
            FramePushOutcome::Uploaded {
                status,
                viewer_connected: vc,
            } => {
                *viewer_connected = vc;
                *last_frame_sent = Instant::now();
                update_session_live_state(&ctx.sync, &ctx.session_id, status, vc);
                if status != SessionStatus::Active {
                    return false;
                }
            }
            FramePushOutcome::Closed(status) => {
                finish_session_status(&ctx.sync, &ctx.session_id, status);
                return false;
            }
            FramePushOutcome::Unchanged | FramePushOutcome::TransientError => {}
        }
    }
    true
}

fn upload_post_event_frames(
    agent: &ureq::Agent,
    ctx: &RelayWorkerContext,
    last_hash: &mut [u8; 32],
    viewer_connected: &mut bool,
) -> bool {
    match push_frame_update(agent, ctx, last_hash, true) {
        FramePushOutcome::Uploaded {
            status,
            viewer_connected: vc,
        } => {
            *viewer_connected = vc;
            update_session_live_state(&ctx.sync, &ctx.session_id, status, vc);
            status == SessionStatus::Active
        }
        FramePushOutcome::Closed(status) => {
            finish_session_status(&ctx.sync, &ctx.session_id, status);
            false
        }
        FramePushOutcome::Unchanged | FramePushOutcome::TransientError => true,
    }
}

enum FramePushOutcome {
    Uploaded {
        status: SessionStatus,
        viewer_connected: bool,
    },
    Unchanged,
    Closed(SessionStatus),
    TransientError,
}

fn push_frame_update(
    agent: &ureq::Agent,
    ctx: &RelayWorkerContext,
    last_hash: &mut [u8; 32],
    force: bool,
) -> FramePushOutcome {
    let Ok((snapshot, png_bytes)) = ctx.host.capture_page_snapshot(ctx.workspace_id) else {
        return FramePushOutcome::TransientError;
    };
    let hash = compute_frame_fingerprint(&snapshot, &png_bytes);
    if !force && hash == *last_hash {
        return FramePushOutcome::Unchanged;
    }
    let Ok((viewport_width, viewport_height)) = clamped_viewport_from_png(&png_bytes) else {
        return FramePushOutcome::TransientError;
    };
    let normalized_url = normalize_relay_url(&snapshot.url);
    let normalized_title = truncate_chars(snapshot.title.trim(), MAX_TITLE_CHARS);
    let meta = FrameMetaUpdate {
        tab_id: Some(snapshot.tab_id.to_string()),
        url: Some(normalized_url.clone()),
        title: Some(normalized_title.clone()),
        viewport_width: Some(viewport_width),
        viewport_height: Some(viewport_height),
        tabs: Some(normalize_tabs(&snapshot)),
    };

    match put_frame_status(
        agent,
        &ctx.base_url,
        &ctx.session_id,
        &ctx.host_token,
        &png_bytes,
        &meta,
    ) {
        FrameHttpOutcome::Ok(resp) => {
            *last_hash = hash;
            update_session_snapshot_meta(
                &ctx.sync,
                &ctx.session_id,
                &snapshot.workspace_name,
                snapshot.tab_id,
                &normalized_url,
                &normalized_title,
            );
            FramePushOutcome::Uploaded {
                status: resp.status,
                viewer_connected: resp.viewer_connected,
            }
        }
        FrameHttpOutcome::Closed(status) => FramePushOutcome::Closed(status),
        FrameHttpOutcome::TransientError => FramePushOutcome::TransientError,
    }
}

fn action_may_trigger_navigation(action: &RemoteInputAction) -> bool {
    match action {
        RemoteInputAction::Click { .. }
        | RemoteInputAction::NavigateAction { .. }
        | RemoteInputAction::SwitchTab { .. }
        | RemoteInputAction::InsertText { submit: true, .. } => true,
        RemoteInputAction::Key { key, .. } => key == "Enter",
        _ => false,
    }
}

fn apply_remote_action(host: &dyn RemoteLoginHost, workspace_id: Uuid, action: &RemoteInputAction) {
    match action {
        RemoteInputAction::NavigateAction {
            action: NavigateAction::Back,
        } => {
            let _ = host.go_back(workspace_id);
        }
        RemoteInputAction::NavigateAction {
            action: NavigateAction::Forward,
        } => {
            let _ = host.go_forward(workspace_id);
        }
        RemoteInputAction::NavigateAction {
            action: NavigateAction::Reload,
        } => {
            let _ = host.reload(workspace_id);
        }
        RemoteInputAction::SwitchTab { tab_id } => {
            if let Ok(uuid) = Uuid::parse_str(tab_id.trim()) {
                let _ = host.switch_tab(workspace_id, TabId(uuid));
            }
        }
        _ => {
            let script = Zeroizing::new(js::dispatch_input_script(action));
            let _ = host.eval_page_js(workspace_id, &script);
        }
    }
}

fn sleep_interruptible(duration: Duration, stop_flag: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop_flag.load(Ordering::Acquire) {
            return true;
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(25));
        thread::sleep(step);
    }
    stop_flag.load(Ordering::Acquire)
}

fn update_session_live_state(
    sync: &Arc<(Mutex<ManagerState>, Condvar)>,
    session_id: &str,
    status: SessionStatus,
    viewer_connected: bool,
) {
    let (lock, cvar) = &**sync;
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = guard.sessions.get_mut(session_id) {
        let changed = entry.status != status;
        entry.status = status;
        entry.viewer_connected = viewer_connected && status == SessionStatus::Active;
        if changed && status != SessionStatus::Active {
            cvar.notify_all();
        }
    }
}

fn update_session_snapshot_meta(
    sync: &Arc<(Mutex<ManagerState>, Condvar)>,
    session_id: &str,
    workspace_name: &str,
    tab_id: TabId,
    url: &str,
    title: &str,
) {
    let (lock, _) = &**sync;
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = guard.sessions.get_mut(session_id) {
        workspace_name.clone_into(&mut entry.workspace_name);
        entry.tab_id = tab_id;
        url.clone_into(&mut entry.url);
        title.clone_into(&mut entry.title);
    }
}

fn finish_session_status(
    sync: &Arc<(Mutex<ManagerState>, Condvar)>,
    session_id: &str,
    status: SessionStatus,
) {
    let (lock, cvar) = &**sync;
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = guard.sessions.get_mut(session_id) {
        if entry.status == SessionStatus::Active {
            entry.status = status;
        }
        entry.viewer_connected = false;
    }
    cvar.notify_all();
}

fn build_http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .new_agent()
}

fn normalize_sync_base_url(raw: Option<&str>) -> Result<String, McpBackendError> {
    let trimmed = raw.map_or("", str::trim);
    if trimmed.is_empty() {
        return Err(McpBackendError::InvalidArgument(
            "sync server URL is not configured; configure it with `starstream-browser sync set-url <URL>` or in Settings".into(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn build_viewer_url(base_url: &str, viewer_path: &str, session_id: &str) -> String {
    let path = if viewer_path.starts_with('/') {
        viewer_path.to_owned()
    } else {
        format!("/login/{session_id}")
    };
    format!("{base_url}{path}")
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn normalize_workspace_name(raw: &str) -> String {
    let trimmed = truncate_chars(raw.trim(), MAX_WORKSPACE_NAME_CHARS);
    if trimmed.is_empty() {
        "Default".to_owned()
    } else {
        trimmed
    }
}

fn normalize_relay_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_URL_CHARS
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return "about:blank".to_owned();
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return "about:blank".to_owned();
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("http") {
            return format!("http://{rest}");
        }
        if scheme.eq_ignore_ascii_case("https") {
            return format!("https://{rest}");
        }
    }
    "about:blank".to_owned()
}

fn normalize_tabs(snapshot: &RemoteLoginPageSnapshot) -> Vec<RemoteTabSummary> {
    let mut out = Vec::new();
    for tab in snapshot.tabs.iter().take(MAX_TABS) {
        if Uuid::parse_str(tab.id.trim()).is_ok() {
            out.push(RemoteTabSummary {
                id: tab.id.trim().to_owned(),
                url: normalize_relay_url(&tab.url),
                title: truncate_chars(tab.title.trim(), MAX_TITLE_CHARS),
                is_active: tab.is_active,
            });
        }
    }
    if out.is_empty() {
        out.push(RemoteTabSummary {
            id: snapshot.tab_id.to_string(),
            url: normalize_relay_url(&snapshot.url),
            title: truncate_chars(snapshot.title.trim(), MAX_TITLE_CHARS),
            is_active: true,
        });
    }
    out
}

fn clamped_viewport_from_png(png_bytes: &[u8]) -> Result<(u32, u32), McpBackendError> {
    let (w, h) = parse_png_dimensions(png_bytes).map_err(McpBackendError::Screenshot)?;
    Ok((
        w.clamp(MIN_VIEWPORT_DIM, MAX_VIEWPORT_DIM),
        h.clamp(MIN_VIEWPORT_DIM, MAX_VIEWPORT_DIM),
    ))
}

fn compute_frame_fingerprint(snapshot: &RemoteLoginPageSnapshot, png_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(snapshot.tab_id.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(snapshot.url.as_bytes());
    hasher.update(b"\0");
    hasher.update(snapshot.title.as_bytes());
    hasher.update(b"\0");
    for tab in &snapshot.tabs {
        hasher.update(tab.id.as_bytes());
        hasher.update(b"\0");
        hasher.update(tab.url.as_bytes());
        hasher.update(b"\0");
        hasher.update(tab.title.as_bytes());
        hasher.update([u8::from(tab.is_active)]);
    }
    hasher.update(b"\0");
    hasher.update(png_bytes);
    hasher.finalize().into()
}

fn encode_meta_header(meta: &FrameMetaUpdate) -> Result<String, McpBackendError> {
    let json_bytes = serde_json::to_vec(meta)
        .map_err(|e| McpBackendError::Internal(format!("failed to serialize frame meta: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(json_bytes))
}

fn post_create_session(
    agent: &ureq::Agent,
    base_url: &str,
    req: &CreateSessionRequest,
) -> Result<CreateSessionResponse, McpBackendError> {
    let url = format!("{base_url}/api/v1/remote-login/sessions");
    let mut resp = agent
        .post(&url)
        .header("Content-Type", "application/json")
        .send_json(req)
        .map_err(|e| {
            McpBackendError::Internal(format!("failed to create remote login session: {e}"))
        })?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if status != 200 && status != 201 {
        return Err(McpBackendError::Internal(format!(
            "sync server rejected remote login session creation (HTTP {status}): {}",
            body.trim()
        )));
    }
    serde_json::from_str::<CreateSessionResponse>(&body).map_err(|e| {
        McpBackendError::Internal(format!(
            "invalid JSON from remote login session creation: {e}"
        ))
    })
}

enum FrameHttpOutcome {
    Ok(FrameUploadResponse),
    Closed(SessionStatus),
    TransientError,
}

fn put_frame(
    agent: &ureq::Agent,
    base_url: &str,
    session_id: &str,
    host_token: &str,
    png_bytes: &[u8],
    meta: &FrameMetaUpdate,
) -> Result<FrameUploadResponse, McpBackendError> {
    match put_frame_status(agent, base_url, session_id, host_token, png_bytes, meta) {
        FrameHttpOutcome::Ok(resp) => Ok(resp),
        FrameHttpOutcome::Closed(st) => Err(McpBackendError::Internal(format!(
            "remote login session closed during initial frame upload: {st:?}"
        ))),
        FrameHttpOutcome::TransientError => Err(McpBackendError::Internal(
            "failed to upload initial remote login frame".into(),
        )),
    }
}

fn put_frame_status(
    agent: &ureq::Agent,
    base_url: &str,
    session_id: &str,
    host_token: &str,
    png_bytes: &[u8],
    meta: &FrameMetaUpdate,
) -> FrameHttpOutcome {
    let Ok(meta_b64) = encode_meta_header(meta) else {
        return FrameHttpOutcome::TransientError;
    };
    let url = format!("{base_url}/api/v1/remote-login/sessions/{session_id}/frame");
    let auth = Zeroizing::new(format!("Bearer {host_token}"));
    let Ok(mut resp) = agent
        .put(&url)
        .header("Authorization", auth.as_str())
        .header("Content-Type", "image/png")
        .header("X-Starstream-Meta", &meta_b64)
        .send(png_bytes)
    else {
        return FrameHttpOutcome::TransientError;
    };
    let status = resp.status().as_u16();
    if status == 404 {
        return FrameHttpOutcome::Closed(SessionStatus::Expired);
    }
    if status == 409 {
        return FrameHttpOutcome::Closed(SessionStatus::Cancelled);
    }
    if status != 200 {
        return FrameHttpOutcome::TransientError;
    }
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    match serde_json::from_str::<FrameUploadResponse>(&body) {
        Ok(parsed) => FrameHttpOutcome::Ok(parsed),
        Err(_) => FrameHttpOutcome::TransientError,
    }
}

fn poll_events(
    agent: &ureq::Agent,
    base_url: &str,
    session_id: &str,
    host_token: &str,
    after: u64,
    wait_ms: u64,
) -> PollResult {
    let url = format!(
        "{base_url}/api/v1/remote-login/sessions/{session_id}/events?after={after}&wait_ms={wait_ms}"
    );
    let auth = Zeroizing::new(format!("Bearer {host_token}"));
    let Ok(mut resp) = agent
        .get(&url)
        .header("Authorization", auth.as_str())
        .call()
    else {
        return PollResult::TransientError;
    };
    let status = resp.status().as_u16();
    if status == 404 {
        return PollResult::Closed(SessionStatus::Expired);
    }
    if status == 409 {
        return PollResult::Closed(SessionStatus::Cancelled);
    }
    if status != 200 {
        return PollResult::TransientError;
    }
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    match serde_json::from_str::<EventsResponse>(&body) {
        Ok(parsed) => PollResult::Ok(parsed),
        Err(_) => PollResult::TransientError,
    }
}

fn post_cancel_session(agent: &ureq::Agent, base_url: &str, session_id: &str) -> Result<(), ()> {
    let url = format!("{base_url}/api/v1/remote-login/sessions/{session_id}/cancel");
    agent.post(&url).send_empty().map(|_| ()).map_err(|_| ())
}

/// Cross-platform JavaScript input dispatcher for remote login pointer, wheel, keyboard, and text
/// events.
pub mod js {
    use serde_json::json;

    use super::{MouseButton, RemoteInputAction};

    const fn mouse_button_code(button: MouseButton) -> u8 {
        match button {
            MouseButton::Left => 0,
            MouseButton::Middle => 1,
            MouseButton::Right => 2,
        }
    }

    /// Builds a self-contained IIFE script that dispatches a single `RemoteInputAction` in the
    /// active page, drilling into open `ShadowRoot`s and same-origin `<iframe>`s and using native
    /// `HTMLInputElement`/`HTMLTextAreaElement` value setters for controlled frameworks.
    pub fn dispatch_input_script(action: &RemoteInputAction) -> String {
        let payload = match action {
            RemoteInputAction::Click { x, y, button } => json!({
                "type": "click",
                "x": x,
                "y": y,
                "button": mouse_button_code(*button),
            }),
            RemoteInputAction::PointerDown { x, y, button } => json!({
                "type": "pointer_down",
                "x": x,
                "y": y,
                "button": mouse_button_code(*button),
            }),
            RemoteInputAction::PointerMove { x, y } => json!({
                "type": "pointer_move",
                "x": x,
                "y": y,
            }),
            RemoteInputAction::PointerUp { x, y, button } => json!({
                "type": "pointer_up",
                "x": x,
                "y": y,
                "button": mouse_button_code(*button),
            }),
            RemoteInputAction::Wheel {
                x,
                y,
                delta_x,
                delta_y,
            } => json!({
                "type": "wheel",
                "x": x,
                "y": y,
                "deltaX": delta_x,
                "deltaY": delta_y,
            }),
            RemoteInputAction::Key {
                key,
                shift,
                ctrl,
                alt,
                meta,
            } => json!({
                "type": "key",
                "key": key,
                "shift": shift,
                "ctrl": ctrl,
                "alt": alt,
                "meta": meta,
            }),
            RemoteInputAction::InsertText { text, submit } => json!({
                "type": "insert_text",
                "text": text,
                "submit": submit,
            }),
            RemoteInputAction::NavigateAction { .. } | RemoteInputAction::SwitchTab { .. } => {
                return "JSON.stringify({ ok: true, noop: true })".to_owned();
            }
        };
        let payload_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
        format!("(function(act) {{\n{DISPATCH_INPUT_JS_BODY}\n}})({payload_json})")
    }

    const DISPATCH_INPUT_JS_BODY: &str = r#"  function deepElementFromPoint(x, y) {
    let doc = document;
    let win = window;
    let lx = x;
    let ly = y;
    let el = doc.elementFromPoint(lx, ly);
    for (let depth = 0; depth < 16 && el; depth++) {
      if (el.shadowRoot && typeof el.shadowRoot.elementFromPoint === 'function') {
        const inner = el.shadowRoot.elementFromPoint(lx, ly);
        if (inner && inner !== el) {
          el = inner;
          continue;
        }
      }
      if (el.tagName === 'IFRAME') {
        try {
          const childDoc = el.contentDocument;
          const childWin = el.contentWindow;
          if (childDoc && childWin) {
            const rect = el.getBoundingClientRect();
            lx -= rect.left;
            ly -= rect.top;
            doc = childDoc;
            win = childWin;
            el = doc.elementFromPoint(lx, ly);
            continue;
          }
        } catch (_) {}
      }
      break;
    }
    return { el, doc, win, x: lx, y: ly };
  }

  function deepActiveElement() {
    let doc = document;
    let win = window;
    let el = doc.activeElement;
    for (let depth = 0; depth < 16 && el; depth++) {
      if (el.shadowRoot && el.shadowRoot.activeElement) {
        el = el.shadowRoot.activeElement;
        continue;
      }
      if (el.tagName === 'IFRAME') {
        try {
          if (el.contentDocument && el.contentWindow) {
            doc = el.contentDocument;
            win = el.contentWindow;
            el = doc.activeElement;
            continue;
          }
        } catch (_) {}
      }
      break;
    }
    return { el: el || doc.body || doc.documentElement, doc, win };
  }

  function setNativeValue(el, win, nextVal) {
    const proto = el instanceof win.HTMLTextAreaElement
      ? win.HTMLTextAreaElement.prototype
      : win.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && typeof desc.set === 'function') desc.set.call(el, nextVal);
    else el.value = nextVal;
  }

  function emitInputChange(el, win, inputType, data) {
    const evt = typeof win.InputEvent === 'function'
      ? new win.InputEvent('input', { bubbles: true, composed: true, inputType, data })
      : new win.Event('input', { bubbles: true, composed: true });
    el.dispatchEvent(evt);
    el.dispatchEvent(new win.Event('change', { bubbles: true, composed: true }));
  }

  function isTextControl(el, win) {
    if (!el) return false;
    if (el instanceof win.HTMLTextAreaElement) return !el.readOnly && !el.disabled;
    if (el instanceof win.HTMLInputElement) {
      if (el.readOnly || el.disabled) return false;
      const t = (el.type || 'text').toLowerCase();
      return !['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'image', 'hidden', 'range', 'color'].includes(t);
    }
    return false;
  }

  function insertIntoElement(el, doc, win, text) {
    if (!el) return false;
    if (isTextControl(el, win)) {
      const cur = String(el.value || '');
      let start = cur.length;
      let end = cur.length;
      let hasSelection = false;
      try {
        if (typeof el.selectionStart === 'number' && typeof el.selectionEnd === 'number') {
          start = el.selectionStart;
          end = el.selectionEnd;
          hasSelection = true;
        }
      } catch (_) {}
      const next = cur.slice(0, start) + text + cur.slice(end);
      setNativeValue(el, win, next);
      if (hasSelection) {
        try {
          const caret = start + text.length;
          el.setSelectionRange(caret, caret);
        } catch (_) {}
      }
      emitInputChange(el, win, 'insertText', text);
      return true;
    }
    if (el.isContentEditable) {
      if (typeof doc.execCommand === 'function') {
        try { doc.execCommand('insertText', false, text); } catch (_) {
          el.textContent = (el.textContent || '') + text;
        }
      } else {
        el.textContent = (el.textContent || '') + text;
      }
      emitInputChange(el, win, 'insertText', text);
      return true;
    }
    return false;
  }

  function deleteInElement(el, win, forward) {
    if (!isTextControl(el, win)) return false;
    const cur = String(el.value || '');
    let start = cur.length;
    let end = cur.length;
    let hasSelection = false;
    try {
      if (typeof el.selectionStart === 'number' && typeof el.selectionEnd === 'number') {
        start = el.selectionStart;
        end = el.selectionEnd;
        hasSelection = true;
      }
    } catch (_) {}
    let next = cur;
    let caret = start;
    if (start !== end) {
      next = cur.slice(0, start) + cur.slice(end);
      caret = start;
    } else if (forward) {
      if (start < cur.length) {
        next = cur.slice(0, start) + cur.slice(start + 1);
      }
      caret = start;
    } else if (start > 0) {
      next = cur.slice(0, start - 1) + cur.slice(start);
      caret = start - 1;
    }
    setNativeValue(el, win, next);
    if (hasSelection) {
      try { el.setSelectionRange(caret, caret); } catch (_) {}
    }
    emitInputChange(el, win, forward ? 'deleteContentForward' : 'deleteContentBackward', null);
    return true;
  }

  function triggerEnterOrSubmit(el, win) {
    if (!el) return;
    const tag = (el.tagName || '').toLowerCase();
    const inputType = tag === 'input' ? (el.type || 'text').toLowerCase() : '';
    if (tag === 'button' || tag === 'a' || ['submit', 'button', 'reset', 'checkbox', 'radio'].includes(inputType)) {
      if (typeof el.click === 'function') el.click();
      return;
    }
    if (tag === 'textarea') {
      insertIntoElement(el, el.ownerDocument || document, win, '\n');
      return;
    }
    if (el.form) {
      if (typeof el.form.requestSubmit === 'function') el.form.requestSubmit();
      else if (typeof el.form.submit === 'function') el.form.submit();
    }
  }

  function moveFocusTab(doc, win, backwards) {
    const selector = [
      'a[href]',
      'button:not([disabled])',
      'input:not([disabled]):not([type="hidden"])',
      'textarea:not([disabled])',
      'select:not([disabled])',
      '[tabindex]:not([tabindex="-1"])',
      '[contenteditable="true"]'
    ].join(',');
    const list = Array.from(doc.querySelectorAll(selector)).filter((node) => {
      const style = win.getComputedStyle(node);
      if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
      const r = node.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    if (list.length === 0) return false;
    const cur = doc.activeElement;
    const idx = list.indexOf(cur);
    const nextIdx = idx === -1
      ? (backwards ? list.length - 1 : 0)
      : (idx + (backwards ? -1 : 1) + list.length) % list.length;
    list[nextIdx].focus();
    return true;
  }

  function focusTarget(el) {
    if (!el) return;
    const focusable = typeof el.closest === 'function'
      ? el.closest('a[href],button,input,textarea,select,[tabindex],[contenteditable="true"]')
      : null;
    const target = focusable || el;
    if (typeof target.focus === 'function') {
      try { target.focus({ preventScroll: true }); } catch (_) { target.focus(); }
    }
  }

  function dispatchPointerAndMouse(el, win, pointerType, mouseType, x, y, button) {
    const buttons = mouseType === 'mouseup' ? 0 : (button === 0 ? 1 : (button === 2 ? 2 : 4));
    const init = { bubbles: true, cancelable: true, composed: true, clientX: x, clientY: y, button, buttons };
    if (typeof win.PointerEvent === 'function') {
      el.dispatchEvent(new win.PointerEvent(pointerType, Object.assign({ pointerId: 1, pointerType: 'mouse', isPrimary: true }, init)));
    }
    el.dispatchEvent(new win.MouseEvent(mouseType, init));
  }

  if (act.type === 'click') {
    const hit = deepElementFromPoint(act.x, act.y);
    if (!hit.el) return JSON.stringify({ ok: false, reason: 'no_element' });
    const btn = Number(act.button || 0);
    if (btn === 0) focusTarget(hit.el);
    dispatchPointerAndMouse(hit.el, hit.win, 'pointerdown', 'mousedown', hit.x, hit.y, btn);
    dispatchPointerAndMouse(hit.el, hit.win, 'pointerup', 'mouseup', hit.x, hit.y, btn);
    if (btn === 0) {
      if (typeof hit.el.click === 'function') hit.el.click();
      else hit.el.dispatchEvent(new hit.win.MouseEvent('click', { bubbles: true, cancelable: true, composed: true, clientX: hit.x, clientY: hit.y, button: 0 }));
    } else if (btn === 2) {
      hit.el.dispatchEvent(new hit.win.MouseEvent('contextmenu', { bubbles: true, cancelable: true, composed: true, clientX: hit.x, clientY: hit.y, button: 2 }));
    } else {
      hit.el.dispatchEvent(new hit.win.MouseEvent('auxclick', { bubbles: true, cancelable: true, composed: true, clientX: hit.x, clientY: hit.y, button: btn }));
    }
    return JSON.stringify({ ok: true, type: 'click', tag: (hit.el.tagName || '').toLowerCase() });
  }

  if (act.type === 'pointer_down') {
    const hit = deepElementFromPoint(act.x, act.y);
    if (!hit.el) return JSON.stringify({ ok: false, reason: 'no_element' });
    const btn = Number(act.button || 0);
    if (btn === 0) focusTarget(hit.el);
    dispatchPointerAndMouse(hit.el, hit.win, 'pointerdown', 'mousedown', hit.x, hit.y, btn);
    return JSON.stringify({ ok: true, type: 'pointer_down' });
  }

  if (act.type === 'pointer_move') {
    const hit = deepElementFromPoint(act.x, act.y);
    if (!hit.el) return JSON.stringify({ ok: false, reason: 'no_element' });
    dispatchPointerAndMouse(hit.el, hit.win, 'pointermove', 'mousemove', hit.x, hit.y, 0);
    return JSON.stringify({ ok: true, type: 'pointer_move' });
  }

  if (act.type === 'pointer_up') {
    const hit = deepElementFromPoint(act.x, act.y);
    if (!hit.el) return JSON.stringify({ ok: false, reason: 'no_element' });
    dispatchPointerAndMouse(hit.el, hit.win, 'pointerup', 'mouseup', hit.x, hit.y, Number(act.button || 0));
    return JSON.stringify({ ok: true, type: 'pointer_up' });
  }

  if (act.type === 'wheel') {
    const hit = deepElementFromPoint(act.x, act.y);
    const dx = Number(act.deltaX || 0);
    const dy = Number(act.deltaY || 0);
    if (hit.el && typeof hit.win.WheelEvent === 'function') {
      hit.el.dispatchEvent(new hit.win.WheelEvent('wheel', {
        bubbles: true, cancelable: true, composed: true,
        clientX: hit.x, clientY: hit.y, deltaX: dx, deltaY: dy
      }));
    }
    let cur = hit.el;
    let scrolled = false;
    while (cur && cur !== hit.doc.body && cur !== hit.doc.documentElement) {
      const st = hit.win.getComputedStyle(cur);
      const canY = (st.overflowY === 'auto' || st.overflowY === 'scroll') && cur.scrollHeight > cur.clientHeight;
      const canX = (st.overflowX === 'auto' || st.overflowX === 'scroll') && cur.scrollWidth > cur.clientWidth;
      if ((dy !== 0 && canY) || (dx !== 0 && canX)) {
        if (typeof cur.scrollBy === 'function') cur.scrollBy(dx, dy);
        else { cur.scrollLeft += dx; cur.scrollTop += dy; }
        scrolled = true;
        break;
      }
      cur = cur.parentElement;
    }
    if (!scrolled) hit.win.scrollBy(dx, dy);
    return JSON.stringify({ ok: true, type: 'wheel' });
  }

  if (act.type === 'insert_text') {
    const active = deepActiveElement();
    const ok = insertIntoElement(active.el, active.doc, active.win, String(act.text || ''));
    if (act.submit) {
      const kd = new active.win.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true, composed: true });
      active.el.dispatchEvent(kd);
      if (!kd.defaultPrevented) triggerEnterOrSubmit(active.el, active.win);
      active.el.dispatchEvent(new active.win.KeyboardEvent('keyup', { key: 'Enter', bubbles: true, cancelable: true, composed: true }));
    }
    return JSON.stringify({ ok, type: 'insert_text', submitted: Boolean(act.submit) });
  }

  if (act.type === 'key') {
    const active = deepActiveElement();
    const key = String(act.key || '');
    const init = {
      key,
      shiftKey: Boolean(act.shift),
      ctrlKey: Boolean(act.ctrl),
      altKey: Boolean(act.alt),
      metaKey: Boolean(act.meta),
      bubbles: true,
      cancelable: true,
      composed: true
    };
    const kd = new active.win.KeyboardEvent('keydown', init);
    active.el.dispatchEvent(kd);
    if (!kd.defaultPrevented) {
      if (key === 'Tab') {
        moveFocusTab(active.doc, active.win, Boolean(act.shift));
      } else if (key === 'Backspace') {
        deleteInElement(active.el, active.win, false);
      } else if (key === 'Delete') {
        deleteInElement(active.el, active.win, true);
      } else if (key === 'Enter') {
        triggerEnterOrSubmit(active.el, active.win);
      } else if (key.length === 1 && !act.ctrl && !act.alt && !act.meta) {
        insertIntoElement(active.el, active.doc, active.win, key);
      }
    }
    active.el.dispatchEvent(new active.win.KeyboardEvent('keyup', init));
    return JSON.stringify({ ok: true, type: 'key', key });
  }

  return JSON.stringify({ ok: false, reason: 'unknown_action' });"#;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{
        collections::VecDeque,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };

    fn build_png(width: u32, height: u32, fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().expect("png header");
            let pixels = vec![fill; (width * height * 4) as usize];
            writer.write_image_data(&pixels).expect("png pixels");
        }
        out
    }

    struct MockRelayState {
        host_token: String,
        status: SessionStatus,
        viewer_connected: bool,
        frames: Vec<(Vec<u8>, Value)>,
        events: VecDeque<RemoteInputEvent>,
        next_seq: u64,
        cancelled_calls: u32,
    }

    struct MockSyncRelayServer {
        base_url: String,
        state: Arc<Mutex<MockRelayState>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockSyncRelayServer {
        fn start() -> Self {
            let state = Arc::new(Mutex::new(MockRelayState {
                host_token: "super-secret-host-token-9999".to_owned(),
                status: SessionStatus::Active,
                viewer_connected: false,
                frames: Vec::new(),
                events: VecDeque::new(),
                next_seq: 0,
                cancelled_calls: 0,
            }));
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sync server");
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let addr = listener.local_addr().expect("local addr");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let state_bg = Arc::clone(&state);

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let state_conn = Arc::clone(&state_bg);
                    thread::spawn(move || handle_mock_sync_conn(&mut stream, &state_conn));
                }
            });

            Self {
                base_url: format!("http://{addr}"),
                state,
                stop,
                handle: Some(handle),
            }
        }

        fn push_event(&self, action: RemoteInputAction) {
            let mut g = self.state.lock().expect("lock mock relay");
            g.next_seq += 1;
            let seq = g.next_seq;
            g.events.push_back(RemoteInputEvent { seq, action });
        }

        fn set_status(&self, status: SessionStatus) {
            let mut g = self.state.lock().expect("lock mock relay");
            g.status = status;
        }
    }

    impl Drop for MockSyncRelayServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    struct ParsedMockHttpReq {
        method: String,
        target: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn read_http_req(stream: &mut TcpStream) -> Option<ParsedMockHttpReq> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]);
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_len
            {
                break;
            }
        }
        let end = header_end?;
        let head = String::from_utf8_lossy(&buf[..end]);
        let mut lines = head.lines();
        let mut first = lines.next()?.split_whitespace();
        let method = first.next()?.to_owned();
        let target = first.next()?.to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = buf[end..buf.len().min(end + content_len)].to_vec();
        Some(ParsedMockHttpReq {
            method,
            target,
            headers,
            body,
        })
    }

    fn handle_mock_sync_conn(stream: &mut TcpStream, state: &Arc<Mutex<MockRelayState>>) {
        let Some(ParsedMockHttpReq {
            method,
            target,
            headers,
            body,
        }) = read_http_req(stream)
        else {
            return;
        };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let (status, resp_body) = if method == "POST" && path == "/api/v1/remote-login/sessions" {
            let token = state.lock().expect("lock").host_token.clone();
            (
                "201 Created",
                json!({
                    "session_id": "sess-test-1",
                    "host_token": token,
                    "viewer_path": "/login/sess-test-1",
                    "status": "active",
                    "created_at": "2027-01-01T00:00:00Z",
                    "expires_at": "2027-01-01T00:15:00Z",
                    "ttl_seconds": 900
                })
                .to_string(),
            )
        } else if method == "PUT" && path.ends_with("/frame") {
            let mut g = state.lock().expect("lock");
            let expected_auth = format!("Bearer {}", g.host_token);
            if headers.get("authorization").map(String::as_str) == Some(expected_auth.as_str()) {
                let meta_val = headers
                    .get("x-starstream-meta")
                    .and_then(|raw| base64::engine::general_purpose::STANDARD.decode(raw).ok())
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .unwrap_or_else(|| json!({}));
                g.frames.push((body, meta_val));
                (
                    "200 OK",
                    json!({
                        "frame_seq": g.frames.len(),
                        "status": g.status,
                        "viewer_connected": g.viewer_connected
                    })
                    .to_string(),
                )
            } else {
                (
                    "403 Forbidden",
                    r#"{"error":"invalid_host_token"}"#.to_owned(),
                )
            }
        } else if method == "GET" && path.ends_with("/events") {
            handle_mock_poll_events(&headers, query, state)
        } else if method == "POST" && path.ends_with("/cancel") {
            let mut g = state.lock().expect("lock");
            g.cancelled_calls += 1;
            g.status = SessionStatus::Cancelled;
            (
                "200 OK",
                json!({ "session_id": "sess-test-1", "status": "cancelled" }).to_string(),
            )
        } else {
            ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    fn handle_mock_poll_events(
        headers: &HashMap<String, String>,
        query: &str,
        state: &Arc<Mutex<MockRelayState>>,
    ) -> (&'static str, String) {
        let after: u64 = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("after="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let deadline = Instant::now() + Duration::from_millis(80);
        loop {
            let g = state.lock().expect("lock");
            let expected_auth = format!("Bearer {}", g.host_token);
            if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
                return (
                    "403 Forbidden",
                    r#"{"error":"invalid_host_token"}"#.to_owned(),
                );
            }
            let events: Vec<RemoteInputEvent> =
                g.events.iter().filter(|e| e.seq > after).cloned().collect();
            if !events.is_empty() || g.status != SessionStatus::Active || Instant::now() >= deadline
            {
                return (
                    "200 OK",
                    json!({
                        "status": g.status,
                        "viewer_connected": g.viewer_connected,
                        "last_seq": g.next_seq,
                        "events": events
                    })
                    .to_string(),
                );
            }
            drop(g);
            thread::sleep(Duration::from_millis(10));
        }
    }

    struct MockHostState {
        sync_url: Option<String>,
        allowed_ws: Uuid,
        disallowed_ws: Uuid,
        tab_id: TabId,
        url: String,
        title: String,
        eval_scripts: Vec<String>,
        nav_ops: Vec<String>,
    }

    struct MockRemoteHost {
        state: Mutex<MockHostState>,
    }

    impl MockRemoteHost {
        fn new(sync_url: Option<String>) -> Self {
            Self {
                state: Mutex::new(MockHostState {
                    sync_url,
                    allowed_ws: Uuid::new_v4(),
                    disallowed_ws: Uuid::new_v4(),
                    tab_id: TabId(Uuid::new_v4()),
                    url: "https://app.example.com/login".to_owned(),
                    title: "Sign In".to_owned(),
                    eval_scripts: Vec::new(),
                    nav_ops: Vec::new(),
                }),
            }
        }
    }

    impl RemoteLoginHost for MockRemoteHost {
        fn sync_server_url(&self) -> Result<Option<String>, McpBackendError> {
            Ok(self.state.lock().expect("lock").sync_url.clone())
        }

        fn resolve_workspace_id(
            &self,
            workspace_id: Option<Uuid>,
        ) -> Result<Uuid, McpBackendError> {
            let g = self.state.lock().expect("lock");
            match workspace_id {
                None => Ok(g.allowed_ws),
                Some(id) if id == g.allowed_ws => Ok(id),
                Some(id) if id == g.disallowed_ws => {
                    Err(McpBackendError::WorkspaceNotAllowed("Private".into()))
                }
                Some(id) => Err(McpBackendError::WorkspaceNotFound(id.to_string())),
            }
        }

        fn capture_page_snapshot(
            &self,
            workspace_id: Uuid,
        ) -> Result<(RemoteLoginPageSnapshot, Vec<u8>), McpBackendError> {
            let snap = self.read_page_snapshot(workspace_id)?;
            Ok((snap, build_png(160, 160, 0x33)))
        }

        fn read_page_snapshot(
            &self,
            workspace_id: Uuid,
        ) -> Result<RemoteLoginPageSnapshot, McpBackendError> {
            let g = self.state.lock().expect("lock");
            Ok(RemoteLoginPageSnapshot {
                workspace_id,
                workspace_name: "Work".to_owned(),
                tab_id: g.tab_id,
                url: g.url.clone(),
                title: g.title.clone(),
                tabs: vec![RemoteTabSummary {
                    id: g.tab_id.to_string(),
                    url: g.url.clone(),
                    title: g.title.clone(),
                    is_active: true,
                }],
            })
        }

        fn eval_page_js(
            &self,
            _workspace_id: Uuid,
            script: &str,
        ) -> Result<String, McpBackendError> {
            let mut g = self.state.lock().expect("lock");
            g.eval_scripts.push(script.to_owned());
            if script.contains("\"submit\":true") {
                g.url = "https://app.example.com/dashboard".to_owned();
                g.title = "Dashboard".to_owned();
            }
            Ok(r#"{"ok":true}"#.to_owned())
        }

        fn go_back(&self, _workspace_id: Uuid) -> Result<(), McpBackendError> {
            self.state.lock().expect("lock").nav_ops.push("back".into());
            Ok(())
        }

        fn go_forward(&self, _workspace_id: Uuid) -> Result<(), McpBackendError> {
            self.state
                .lock()
                .expect("lock")
                .nav_ops
                .push("forward".into());
            Ok(())
        }

        fn reload(&self, _workspace_id: Uuid) -> Result<(), McpBackendError> {
            self.state
                .lock()
                .expect("lock")
                .nav_ops
                .push("reload".into());
            Ok(())
        }

        fn switch_tab(&self, _workspace_id: Uuid, tab_id: TabId) -> Result<(), McpBackendError> {
            let mut g = self.state.lock().expect("lock");
            g.tab_id = tab_id;
            g.nav_ops.push(format!("switch:{tab_id}"));
            Ok(())
        }
    }

    #[test]
    fn rejects_disallowed_workspace_and_missing_sync_url() {
        let host = Arc::new(MockRemoteHost::new(None));
        let disallowed = host.state.lock().expect("lock").disallowed_ws;
        let mgr = RemoteLoginManager::new(Arc::clone(&host) as Arc<dyn RemoteLoginHost>);

        let err_ws = mgr
            .request_remote_login(Some(disallowed), Some("need login"))
            .expect_err("disallowed workspace must be rejected");
        assert!(
            matches!(err_ws, McpBackendError::WorkspaceNotAllowed(_)),
            "expected WorkspaceNotAllowed, got {err_ws:?}"
        );

        let err_url = mgr
            .request_remote_login(None, Some("need login"))
            .expect_err("missing sync URL must be rejected");
        assert!(
            err_url.to_string().contains("sync set-url"),
            "error must guide user to configure sync URL: {err_url}"
        );
    }

    #[test]
    fn js_input_dispatcher_generates_escaped_scripts_for_all_actions() {
        let click_js = js::dispatch_input_script(&RemoteInputAction::Click {
            x: 120.5,
            y: 44.0,
            button: MouseButton::Left,
        });
        assert!(
            click_js.contains("deepElementFromPoint") && click_js.contains("\"type\":\"click\""),
            "click script must use deep hit testing"
        );

        let text_js = js::dispatch_input_script(&RemoteInputAction::InsertText {
            text: "p@ss\"'\\<script>".to_owned(),
            submit: true,
        });
        assert!(
            text_js.contains("HTMLInputElement.prototype") && text_js.contains("\"submit\":true"),
            "insert_text script must use native setter and submit flag"
        );

        let key_js = js::dispatch_input_script(&RemoteInputAction::Key {
            key: "Tab".to_owned(),
            shift: true,
            ctrl: false,
            alt: false,
            meta: false,
        });
        assert!(
            key_js.contains("moveFocusTab") && key_js.contains("\"shift\":true"),
            "key script must handle Shift+Tab focus movement"
        );
    }

    #[test]
    fn relay_lifecycle_request_events_wait_timeout_complete_and_cancel_without_leaking_token() {
        let srv = MockSyncRelayServer::start();
        let host = Arc::new(MockRemoteHost::new(Some(srv.base_url.clone())));
        let mgr = RemoteLoginManager::new(Arc::clone(&host) as Arc<dyn RemoteLoginHost>);

        let created = mgr
            .request_remote_login(None, Some("Please complete 2FA"))
            .expect("request remote login");
        let serialized = serde_json::to_string(&created).expect("serialize result");
        assert!(
            !serialized.contains("super-secret-host-token"),
            "MCP response must never expose host_token: {serialized}"
        );
        assert_eq!(
            created.viewer_url,
            format!("{}/login/sess-test-1", srv.base_url),
            "viewer_url must point to sync server login page"
        );
        assert_eq!(
            srv.state.lock().expect("lock").frames.len(),
            1,
            "initial PNG frame must be uploaded before returning"
        );

        // Wait timeout must NOT cancel the active session.
        let timeout_err = mgr
            .wait_remote_login(&created.session_id, 120)
            .expect_err("active session should time out");
        assert!(
            matches!(timeout_err, McpBackendError::Timeout(_)),
            "expected Timeout error, got {timeout_err:?}"
        );
        assert_eq!(
            mgr.remote_login_status(Some(&created.session_id), None)
                .expect("status after timeout")
                .status,
            SessionStatus::Active,
            "session must remain active after wait timeout"
        );

        // Deliver viewer events and mark session completed.
        srv.push_event(RemoteInputAction::Click {
            x: 100.0,
            y: 120.0,
            button: MouseButton::Left,
        });
        srv.push_event(RemoteInputAction::InsertText {
            text: "alice@example.com".to_owned(),
            submit: true,
        });
        srv.push_event(RemoteInputAction::NavigateAction {
            action: NavigateAction::Reload,
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if host.state.lock().expect("lock").url.ends_with("/dashboard") {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            host.state.lock().expect("lock").url,
            "https://app.example.com/dashboard",
            "relay worker must apply viewer events to host"
        );
        assert!(
            host.state
                .lock()
                .expect("lock")
                .nav_ops
                .iter()
                .any(|op| op == "reload"),
            "relay worker must dispatch navigate_action reload"
        );

        srv.set_status(SessionStatus::Completed);
        let waited = mgr
            .wait_remote_login(&created.session_id, 3_000)
            .expect("wait completes when server marks session completed");
        assert_eq!(
            waited.status,
            SessionStatus::Completed,
            "wait returns completed status"
        );
        assert_eq!(
            waited.url, "https://app.example.com/dashboard",
            "wait returns updated post-login URL"
        );

        // Request a new session and cancel it explicitly.
        srv.set_status(SessionStatus::Active);
        let created2 = mgr
            .request_remote_login(None, None)
            .expect("second remote login request");
        let cancelled = mgr
            .cancel_remote_login(&created2.session_id)
            .expect("cancel remote login");
        assert_eq!(
            cancelled.status,
            SessionStatus::Cancelled,
            "cancel returns cancelled status"
        );
        assert!(
            srv.state.lock().expect("lock").cancelled_calls >= 1,
            "cancel must call sync server /cancel endpoint"
        );
    }
}
