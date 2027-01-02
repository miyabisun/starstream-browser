//! Pure Rust viewer client and coordinate transforms for `starstream-sync`'s
//! `/api/v1/remote-login/sessions*` API.
//!
//! Enables Starstream Browser itself to catch incoming remote login handoff requests
//! (excluding sessions hosted by the current process) and operate them in-app without
//! syncing raw session cookies across devices.

use std::{
    collections::HashSet,
    io::Read as _,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tungstenite::Message;

use crate::{
    remote_login::{
        RemoteCursorKind, RemoteDomState, RemoteInputAction, RemoteRect, RemoteTabSummary,
        SessionStatus, connect_websocket, http_to_ws_url, is_ws_timeout_error,
    },
    ui_state::{RectF, parse_image_dimensions},
    url_clean_sync,
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const VIEWER_IDLE_POLL_INTERVAL: Duration = Duration::from_millis(400);
const MAX_SESSION_ID_CHARS: usize = 128;
const MIN_OVERLAY_INPUT_WIDTH: f64 = 40.0;
const MIN_OVERLAY_INPUT_HEIGHT: f64 = 24.0;

/// Summary of an active or recently closed remote login session returned by `starstream-sync`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteLoginSessionSummary {
    pub session_id: String,
    pub status: SessionStatus,
    pub workspace_id: String,
    pub workspace_name: String,
    pub tab_id: String,
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub reason: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    #[serde(default)]
    pub tabs: Vec<RemoteTabSummary>,
    #[serde(default)]
    pub frame_seq: u64,
    #[serde(default)]
    pub has_frame: bool,
    #[serde(default)]
    pub viewer_connected: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub dom_state: Option<RemoteDomState>,
}

/// Response from `POST /api/v1/remote-login/sessions/{id}/input`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputAcceptedResponse {
    pub seq: u64,
    pub status: SessionStatus,
}

#[derive(Debug, Deserialize)]
struct SessionsListResponse {
    #[serde(default)]
    sessions: Vec<RemoteLoginSessionSummary>,
}

/// Filters remote login sessions to active requests not hosted by this process.
pub fn filter_pending_remote_sessions<S: std::hash::BuildHasher>(
    sessions: Vec<RemoteLoginSessionSummary>,
    hosted_session_ids: &HashSet<String, S>,
) -> Vec<RemoteLoginSessionSummary> {
    sessions
        .into_iter()
        .filter(|s| {
            s.status == SessionStatus::Active && !hosted_session_ids.contains(&s.session_id)
        })
        .collect()
}

/// Computes the centered aspect-ratio-preserving image rectangle inside a container view.
pub fn compute_aspect_fit_rect(
    container_width: f64,
    container_height: f64,
    viewport_width: u32,
    viewport_height: u32,
) -> Option<RectF> {
    if !container_width.is_finite()
        || !container_height.is_finite()
        || container_width <= 0.0
        || container_height <= 0.0
        || viewport_width == 0
        || viewport_height == 0
    {
        return None;
    }
    let vw = f64::from(viewport_width);
    let vh = f64::from(viewport_height);
    let scale = (container_width / vw).min(container_height / vh);
    if !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let draw_w = vw * scale;
    let draw_h = vh * scale;
    let x = (container_width - draw_w) * 0.5;
    let y = (container_height - draw_h) * 0.5;
    Some(RectF::new(x, y, draw_w, draw_h))
}

/// Maps a point in top-left container coordinates into remote viewport coordinates.
///
/// Returns `None` if the point lies outside the letterboxed remote screen or if dimensions
/// are invalid.
pub fn map_view_point_to_remote(
    local_x: f64,
    local_y: f64,
    container_width: f64,
    container_height: f64,
    viewport_width: u32,
    viewport_height: u32,
) -> Option<(f64, f64)> {
    if !local_x.is_finite() || !local_y.is_finite() {
        return None;
    }
    let fit = compute_aspect_fit_rect(
        container_width,
        container_height,
        viewport_width,
        viewport_height,
    )?;
    if local_x < fit.x
        || local_x > fit.right()
        || local_y < fit.y
        || local_y > fit.bottom()
        || fit.width <= 0.0
        || fit.height <= 0.0
    {
        return None;
    }
    let vw = f64::from(viewport_width);
    let vh = f64::from(viewport_height);
    let rx = ((local_x - fit.x) / fit.width * vw).clamp(0.0, vw);
    let ry = ((local_y - fit.y) / fit.height * vh).clamp(0.0, vh);
    Some((rx, ry))
}

/// Maps a remote DOM viewport rectangle into local container coordinates aligned with the
/// aspect-fit frame, clamped inside the visible frame and enforcing a minimum operable size.
pub fn map_remote_rect_to_view(
    rect: RemoteRect,
    container_width: f64,
    container_height: f64,
    viewport_width: u32,
    viewport_height: u32,
) -> Option<RectF> {
    if !rect.x.is_finite()
        || !rect.y.is_finite()
        || !rect.width.is_finite()
        || !rect.height.is_finite()
        || rect.width <= 0.0
        || rect.height <= 0.0
    {
        return None;
    }
    let fit = compute_aspect_fit_rect(
        container_width,
        container_height,
        viewport_width,
        viewport_height,
    )?;
    let vw = f64::from(viewport_width);
    let vh = f64::from(viewport_height);
    if rect.x + rect.width <= 0.0 || rect.y + rect.height <= 0.0 || rect.x >= vw || rect.y >= vh {
        return None;
    }

    let scale_x = fit.width / vw;
    let scale_y = fit.height / vh;
    let raw_w = (rect.width * scale_x).max(MIN_OVERLAY_INPUT_WIDTH);
    let raw_h = (rect.height * scale_y).max(MIN_OVERLAY_INPUT_HEIGHT);
    let width = raw_w.min(fit.width).max(1.0);
    let height = raw_h.min(fit.height).max(1.0);

    let raw_x = fit.x + rect.x * scale_x;
    let raw_y = fit.y + rect.y * scale_y;
    let max_x = (fit.right() - width).max(fit.x);
    let max_y = (fit.bottom() - height).max(fit.y);
    let x = raw_x.clamp(fit.x, max_x);
    let y = raw_y.clamp(fit.y, max_y);

    Some(RectF::new(x, y, width, height))
}

fn rect_contains_point(rect: RemoteRect, x: f64, y: f64) -> bool {
    rect.x.is_finite()
        && rect.y.is_finite()
        && rect.width.is_finite()
        && rect.height.is_finite()
        && rect.width > 0.0
        && rect.height > 0.0
        && x >= rect.x
        && x <= rect.x + rect.width
        && y >= rect.y
        && y <= rect.y + rect.height
}

/// Resolves the local cursor kind at a container point from the latest `RemoteDomState` without
/// waiting for a host roundtrip.
pub fn resolve_cursor_at_view_point(
    local_x: f64,
    local_y: f64,
    container_width: f64,
    container_height: f64,
    viewport_width: u32,
    viewport_height: u32,
    dom_state: Option<&RemoteDomState>,
) -> RemoteCursorKind {
    let Some(dom) = dom_state else {
        return RemoteCursorKind::Default;
    };
    let Some((rx, ry)) = map_view_point_to_remote(
        local_x,
        local_y,
        container_width,
        container_height,
        viewport_width,
        viewport_height,
    ) else {
        return RemoteCursorKind::Default;
    };
    if let Some(focused) = &dom.focused_input
        && !focused.read_only
        && rect_contains_point(focused.rect, rx, ry)
    {
        return RemoteCursorKind::Text;
    }
    for region in dom.hit_regions.iter().rev() {
        if rect_contains_point(region.rect, rx, ry) {
            return region.cursor;
        }
    }
    RemoteCursorKind::Default
}

/// Coalesces consecutive high-frequency viewer input actions queued during a drain tick.
pub fn coalesce_viewer_commands(actions: Vec<RemoteInputAction>) -> Vec<RemoteInputAction> {
    let mut out: Vec<RemoteInputAction> = Vec::with_capacity(actions.len());
    for action in actions {
        match (out.last_mut(), action) {
            (
                Some(RemoteInputAction::PointerMove { x, y }),
                RemoteInputAction::PointerMove { x: nx, y: ny },
            ) => {
                *x = nx;
                *y = ny;
            }
            (
                Some(RemoteInputAction::Wheel {
                    x,
                    y,
                    delta_x,
                    delta_y,
                }),
                RemoteInputAction::Wheel {
                    x: nx,
                    y: ny,
                    delta_x: ndx,
                    delta_y: ndy,
                },
            ) if (*delta_x * ndx >= 0.0) && (*delta_y * ndy >= 0.0) => {
                *x = nx;
                *y = ny;
                *delta_x += ndx;
                *delta_y += ndy;
            }
            (
                Some(RemoteInputAction::SetFocusedValue {
                    element_id: prev_id,
                    value: prev_val,
                    submit: prev_submit,
                }),
                RemoteInputAction::SetFocusedValue {
                    element_id: next_id,
                    value: next_val,
                    submit: next_submit,
                },
            ) if !*prev_submit && *prev_id == next_id => {
                *prev_val = next_val;
                *prev_submit = next_submit;
            }
            (_, next) => out.push(next),
        }
    }
    out
}

fn build_http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .new_agent()
}

fn normalize_base_url(raw: &str) -> Result<String, String> {
    url_clean_sync::normalize_url(raw)?.ok_or_else(|| "同期サーバー URL が未設定です。".to_owned())
}

fn validate_session_id(session_id: &str) -> Result<&str, String> {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SESSION_ID_CHARS
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("遠隔ログインセッション ID が不正です。".to_owned());
    }
    Ok(trimmed)
}

/// Fetches all currently active remote login sessions from `starstream-sync`.
pub fn list_active_sessions(base_url: &str) -> Result<Vec<RemoteLoginSessionSummary>, String> {
    let base = normalize_base_url(base_url)?;
    let url = format!("{base}/api/v1/remote-login/sessions");
    let agent = build_http_agent();
    let mut resp = agent
        .get(&url)
        .call()
        .map_err(|_| "同期サーバーに接続できません。".to_owned())?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(Vec::new());
    }
    if status != 200 {
        return Err(format!(
            "遠隔ログイン一覧の取得に失敗しました（HTTP {status}）。"
        ));
    }
    let parsed: SessionsListResponse = resp
        .body_mut()
        .read_json()
        .map_err(|_| "遠隔ログイン一覧の応答が不正です。".to_owned())?;
    Ok(parsed.sessions)
}

/// Fetches the latest metadata summary for a specific remote login session.
pub fn fetch_session(
    base_url: &str,
    session_id: &str,
) -> Result<RemoteLoginSessionSummary, String> {
    let base = normalize_base_url(base_url)?;
    let sid = validate_session_id(session_id)?;
    let url = format!("{base}/api/v1/remote-login/sessions/{sid}");
    let agent = build_http_agent();
    fetch_session_with_agent(&agent, &url)
}

fn fetch_session_with_agent(
    agent: &ureq::Agent,
    url: &str,
) -> Result<RemoteLoginSessionSummary, String> {
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|_| "同期サーバーに接続できません。".to_owned())?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!(
            "遠隔ログインセッションの取得に失敗しました（HTTP {status}）。"
        ));
    }
    resp.body_mut()
        .read_json()
        .map_err(|_| "遠隔ログインセッションの応答が不正です。".to_owned())
}

/// Fetches the latest PNG frame for a remote login session (`Ok(None)` on HTTP 204).
pub fn fetch_frame_png(base_url: &str, session_id: &str) -> Result<Option<Vec<u8>>, String> {
    let base = normalize_base_url(base_url)?;
    let sid = validate_session_id(session_id)?;
    let url = format!("{base}/api/v1/remote-login/sessions/{sid}/frame");
    let agent = build_http_agent();
    fetch_frame_png_with_agent(&agent, &url)
}

fn fetch_frame_png_with_agent(agent: &ureq::Agent, url: &str) -> Result<Option<Vec<u8>>, String> {
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|_| "同期サーバーから画面を取得できません。".to_owned())?;
    let status = resp.status().as_u16();
    if status == 204 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("遠隔画面の取得に失敗しました（HTTP {status}）。"));
    }
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "遠隔画面データの読み込みに失敗しました。".to_owned())?;
    if buf.len() > MAX_FRAME_BYTES {
        return Err("遠隔画面データが大きすぎます。".to_owned());
    }
    parse_image_dimensions(&buf).map_err(|_| "遠隔画面が有効な画像ではありません。".to_owned())?;
    Ok(Some(buf))
}

/// Posts a single input action (`Click`, `Wheel`, `Key`, `InsertText`, `NavigateAction`, `SwitchTab`).
pub fn send_input_action(
    base_url: &str,
    session_id: &str,
    action: &RemoteInputAction,
) -> Result<InputAcceptedResponse, String> {
    let base = normalize_base_url(base_url)?;
    let sid = validate_session_id(session_id)?;
    let url = format!("{base}/api/v1/remote-login/sessions/{sid}/input");
    let agent = build_http_agent();
    send_input_action_with_agent(&agent, &url, action)
}

fn send_input_action_with_agent(
    agent: &ureq::Agent,
    url: &str,
    action: &RemoteInputAction,
) -> Result<InputAcceptedResponse, String> {
    let mut resp = agent
        .post(url)
        .send_json(action)
        .map_err(|_| "遠隔操作の送信に失敗しました。".to_owned())?;
    let status = resp.status().as_u16();
    if status == 409 {
        return Err("この遠隔ログインセッションはすでに終了しています。".to_owned());
    }
    if status != 200 {
        return Err(format!("遠隔操作の送信に失敗しました（HTTP {status}）。"));
    }
    resp.body_mut()
        .read_json()
        .map_err(|_| "遠隔操作の応答が不正です。".to_owned())
}

/// Marks a remote login session as completed (`POST .../complete`).
pub fn complete_session(
    base_url: &str,
    session_id: &str,
) -> Result<RemoteLoginSessionSummary, String> {
    let base = normalize_base_url(base_url)?;
    let sid = validate_session_id(session_id)?;
    let url = format!("{base}/api/v1/remote-login/sessions/{sid}/complete");
    let agent = build_http_agent();
    post_terminal_with_agent(&agent, &url, "完了")
}

/// Cancels a remote login session (`POST .../cancel`).
pub fn cancel_session(
    base_url: &str,
    session_id: &str,
) -> Result<RemoteLoginSessionSummary, String> {
    let base = normalize_base_url(base_url)?;
    let sid = validate_session_id(session_id)?;
    let url = format!("{base}/api/v1/remote-login/sessions/{sid}/cancel");
    let agent = build_http_agent();
    post_terminal_with_agent(&agent, &url, "中止")
}

fn post_terminal_with_agent(
    agent: &ureq::Agent,
    url: &str,
    label: &str,
) -> Result<RemoteLoginSessionSummary, String> {
    let mut resp = agent
        .post(url)
        .send_empty()
        .map_err(|_| format!("遠隔ログインの{label}送信に失敗しました。"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!(
            "遠隔ログインの{label}に失敗しました（HTTP {status}）。"
        ));
    }
    resp.body_mut()
        .read_json()
        .map_err(|_| format!("遠隔ログインの{label}応答が不正です。"))
}

/// Kind of terminal or interactive action dispatched by the in-app viewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewerActionKind {
    Input,
    Complete,
    Cancel,
}

/// Asynchronous events emitted by background viewer workers back to `AppController`.
#[derive(Clone, Debug)]
pub enum ViewerWorkerEvent {
    SessionsListed {
        result: Result<Vec<RemoteLoginSessionSummary>, String>,
    },
    SessionSnapshot {
        session_id: String,
        summary: RemoteLoginSessionSummary,
        frame_png: Option<Vec<u8>>,
    },
    SessionClosed {
        session_id: String,
        status: SessionStatus,
        summary: Option<RemoteLoginSessionSummary>,
    },
    SessionError {
        session_id: String,
        error: String,
    },
    ActionCompleted {
        session_id: String,
        kind: ViewerActionKind,
        result: Result<Option<RemoteLoginSessionSummary>, String>,
    },
}

enum ActiveCommand {
    Input(RemoteInputAction),
    Complete,
    Cancel,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ViewerWsIncoming {
    Session {
        session: Box<RemoteLoginSessionSummary>,
    },
    Error {
        #[serde(default)]
        message: String,
    },
}

struct ActiveStreamHandle {
    session_id: String,
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<u64>, Condvar)>,
    cmd_tx: mpsc::Sender<ActiveCommand>,
    stream_thread: Option<JoinHandle<()>>,
}

impl ActiveStreamHandle {
    fn stop_now(mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let (lock, cvar) = &*self.wake;
            if let Ok(mut g) = lock.lock() {
                *g = g.wrapping_add(1);
                cvar.notify_all();
            }
        }
        drop(self.cmd_tx);
        let _ = self.stream_thread.take();
    }
}

fn wake_ui() {
    #[cfg(target_os = "macos")]
    crate::macos::wake_clean_sync();
    #[cfg(target_os = "linux")]
    crate::linux::wake_sync();
}

/// Coordinates background polling of pending remote login sessions and an active in-app viewer.
pub struct ViewerClient {
    event_tx: mpsc::Sender<ViewerWorkerEvent>,
    event_rx: mpsc::Receiver<ViewerWorkerEvent>,
    list_in_flight: Arc<AtomicBool>,
    active_stream: Option<ActiveStreamHandle>,
}

impl Default for ViewerClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewerClient {
    pub fn new() -> Self {
        let (event_tx, event_rx) = mpsc::channel();
        Self {
            event_tx,
            event_rx,
            list_in_flight: Arc::new(AtomicBool::new(false)),
            active_stream: None,
        }
    }

    pub fn active_session_id(&self) -> Option<&str> {
        self.active_stream.as_ref().map(|h| h.session_id.as_str())
    }

    /// Triggers a non-overlapping background `GET /api/v1/remote-login/sessions` poll.
    pub fn start_list_poll(&self, base_url: String) -> bool {
        if self
            .list_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let tx = self.event_tx.clone();
        let flag = Arc::clone(&self.list_in_flight);
        thread::spawn(move || {
            let result = list_active_sessions(&base_url);
            flag.store(false, Ordering::Release);
            let _ = tx.send(ViewerWorkerEvent::SessionsListed { result });
            wake_ui();
        });
        true
    }

    /// Starts streaming metadata and image frames for a specific remote login session,
    /// preferring bidirectional WebSocket and falling back automatically to HTTP.
    pub fn start_session_stream(&mut self, base_url: String, session_id: String) {
        self.stop_session_stream();
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(0u64), Condvar::new()));
        let (cmd_tx, cmd_rx) = mpsc::channel::<ActiveCommand>();

        let stream_stop = Arc::clone(&stop);
        let stream_wake = Arc::clone(&wake);
        let stream_tx = self.event_tx.clone();
        let stream_base = base_url;
        let stream_sid = session_id.clone();
        let stream_thread = thread::spawn(move || {
            run_session_stream_entry(
                &stream_base,
                &stream_sid,
                cmd_rx,
                &stream_stop,
                &stream_wake,
                &stream_tx,
            );
        });

        self.active_stream = Some(ActiveStreamHandle {
            session_id,
            stop,
            wake,
            cmd_tx,
            stream_thread: Some(stream_thread),
        });
    }

    pub fn stop_session_stream(&mut self) {
        if let Some(handle) = self.active_stream.take() {
            handle.stop_now();
        }
    }

    pub fn send_input(&self, action: RemoteInputAction) -> bool {
        self.active_stream
            .as_ref()
            .is_some_and(|h| h.cmd_tx.send(ActiveCommand::Input(action)).is_ok())
    }

    pub fn send_complete(&self) -> bool {
        self.active_stream
            .as_ref()
            .is_some_and(|h| h.cmd_tx.send(ActiveCommand::Complete).is_ok())
    }

    pub fn send_cancel(&self) -> bool {
        self.active_stream
            .as_ref()
            .is_some_and(|h| h.cmd_tx.send(ActiveCommand::Cancel).is_ok())
    }

    /// Drains all currently queued background worker events without blocking.
    pub fn drain_events(&self) -> Vec<ViewerWorkerEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.event_rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for ViewerClient {
    fn drop(&mut self) {
        self.stop_session_stream();
    }
}

fn notify_poll_wake(wake: &(Mutex<u64>, Condvar)) {
    let (lock, cvar) = wake;
    if let Ok(mut g) = lock.lock() {
        *g = g.wrapping_add(1);
        cvar.notify_all();
    }
}

fn wait_interruptible(
    wake: &(Mutex<u64>, Condvar),
    stop: &AtomicBool,
    duration: Duration,
    last_ticket: &mut u64,
) -> bool {
    let (lock, cvar) = wake;
    let deadline = Instant::now() + duration;
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        if stop.load(Ordering::Acquire) {
            return true;
        }
        if *guard != *last_ticket {
            *last_ticket = *guard;
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (next, _) = cvar
            .wait_timeout(guard, deadline.saturating_duration_since(now))
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard = next;
    }
}

fn drain_coalesced_commands(
    rx: &mpsc::Receiver<ActiveCommand>,
) -> (Vec<RemoteInputAction>, Option<ActiveCommand>, bool) {
    let mut raw_inputs = Vec::new();
    let mut terminal = None;
    let mut disconnected = false;
    loop {
        match rx.try_recv() {
            Ok(ActiveCommand::Input(act)) => raw_inputs.push(act),
            Ok(cmd @ (ActiveCommand::Complete | ActiveCommand::Cancel)) => {
                terminal = Some(cmd);
                break;
            }
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => {
                disconnected = true;
                break;
            }
        }
    }
    (coalesce_viewer_commands(raw_inputs), terminal, disconnected)
}

fn run_session_stream_entry(
    base_url: &str,
    session_id: &str,
    cmd_rx: mpsc::Receiver<ActiveCommand>,
    stop: &Arc<AtomicBool>,
    wake: &Arc<(Mutex<u64>, Condvar)>,
    tx: &mpsc::Sender<ViewerWorkerEvent>,
) {
    let Ok(base) = normalize_base_url(base_url) else {
        let _ = tx.send(ViewerWorkerEvent::SessionError {
            session_id: session_id.to_owned(),
            error: "同期サーバー URL が不正です。".to_owned(),
        });
        wake_ui();
        return;
    };
    let Ok(sid) = validate_session_id(session_id) else {
        let _ = tx.send(ViewerWorkerEvent::SessionError {
            session_id: session_id.to_owned(),
            error: "遠隔ログインセッション ID が不正です。".to_owned(),
        });
        wake_ui();
        return;
    };

    if let Some(ws_url) = http_to_ws_url(&base, &format!("/api/v1/remote-login/sessions/{sid}/ws"))
        && let Ok(ws) = connect_websocket(&ws_url, None)
        && run_session_ws_loop(ws, sid, &cmd_rx, stop, tx)
    {
        return;
    }

    if stop.load(Ordering::Acquire) {
        return;
    }

    // Fallback to HTTP polling + immediate command delivery when WS is unavailable.
    let cmd_stop = Arc::clone(stop);
    let cmd_wake = Arc::clone(wake);
    let cmd_tx_ev = tx.clone();
    let cmd_base = base.clone();
    let cmd_sid = sid.to_owned();
    let cmd_handle = thread::spawn(move || {
        run_command_loop_http(
            &cmd_base, &cmd_sid, &cmd_rx, &cmd_stop, &cmd_wake, &cmd_tx_ev,
        );
    });
    run_session_poll_loop_http(&base, sid, stop, wake, tx);
    let _ = cmd_handle.join();
}

enum WsCommandStep {
    Continue,
    Finished,
    Disconnected,
}

fn flush_ws_viewer_commands(
    ws: &mut tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>,
    sid: &str,
    cmd_rx: &mpsc::Receiver<ActiveCommand>,
    stop: &AtomicBool,
    tx: &mpsc::Sender<ViewerWorkerEvent>,
) -> WsCommandStep {
    let (inputs, terminal, disconnected) = drain_coalesced_commands(cmd_rx);
    for action in inputs {
        let payload = serde_json::json!({
            "type": "input",
            "action": action,
        });
        let res = ws
            .send(Message::Text(payload.to_string().into()))
            .map(|()| None)
            .map_err(|_| "遠隔操作の送信に失敗しました。".to_owned());
        let failed = res.is_err();
        let _ = tx.send(ViewerWorkerEvent::ActionCompleted {
            session_id: sid.to_owned(),
            kind: ViewerActionKind::Input,
            result: res,
        });
        wake_ui();
        if failed {
            return WsCommandStep::Disconnected;
        }
    }
    if let Some(term) = terminal {
        let (kind, msg_type) = match term {
            ActiveCommand::Complete => (ViewerActionKind::Complete, "complete"),
            ActiveCommand::Cancel => (ViewerActionKind::Cancel, "cancel"),
            ActiveCommand::Input(_) => unreachable!(),
        };
        let payload = serde_json::json!({ "type": msg_type });
        let res = ws
            .send(Message::Text(payload.to_string().into()))
            .map(|()| None)
            .map_err(|_| "遠隔ログインの終了送信に失敗しました。".to_owned());
        let ok = res.is_ok();
        let _ = tx.send(ViewerWorkerEvent::ActionCompleted {
            session_id: sid.to_owned(),
            kind,
            result: res,
        });
        wake_ui();
        if ok {
            stop.store(true, Ordering::Release);
            let _ = ws.close(None);
            return WsCommandStep::Finished;
        }
        return WsCommandStep::Disconnected;
    }
    if disconnected {
        let _ = ws.close(None);
        return WsCommandStep::Finished;
    }
    WsCommandStep::Continue
}

/// Returns `true` when the session ended cleanly or was stopped; `false` on unexpected disconnect.
fn run_session_ws_loop(
    mut ws: tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>,
    sid: &str,
    cmd_rx: &mpsc::Receiver<ActiveCommand>,
    stop: &AtomicBool,
    tx: &mpsc::Sender<ViewerWorkerEvent>,
) -> bool {
    let mut last_summary: Option<RemoteLoginSessionSummary> = None;

    while !stop.load(Ordering::Acquire) {
        match flush_ws_viewer_commands(&mut ws, sid, cmd_rx, stop, tx) {
            WsCommandStep::Continue => {}
            WsCommandStep::Finished => return true,
            WsCommandStep::Disconnected => return false,
        }

        loop {
            match ws.read() {
                Ok(Message::Text(text)) => {
                    match serde_json::from_str::<ViewerWsIncoming>(text.as_str()) {
                        Ok(ViewerWsIncoming::Session { session }) => {
                            let summary = *session;
                            if summary.status != SessionStatus::Active {
                                let _ = tx.send(ViewerWorkerEvent::SessionClosed {
                                    session_id: sid.to_owned(),
                                    status: summary.status,
                                    summary: Some(summary),
                                });
                                wake_ui();
                                let _ = ws.close(None);
                                return true;
                            }
                            last_summary = Some(summary.clone());
                            let _ = tx.send(ViewerWorkerEvent::SessionSnapshot {
                                session_id: sid.to_owned(),
                                summary,
                                frame_png: None,
                            });
                            wake_ui();
                        }
                        Ok(ViewerWsIncoming::Error { message }) => {
                            let err = if message.trim().is_empty() {
                                "遠隔ログインサーバーエラーが発生しました。".to_owned()
                            } else {
                                message
                            };
                            let _ = tx.send(ViewerWorkerEvent::SessionError {
                                session_id: sid.to_owned(),
                                error: err,
                            });
                            wake_ui();
                        }
                        Err(_) => {}
                    }
                }
                Ok(Message::Binary(bytes)) => {
                    if bytes.len() <= MAX_FRAME_BYTES
                        && parse_image_dimensions(&bytes).is_ok()
                        && let Some(summary) = last_summary.clone()
                    {
                        let _ = tx.send(ViewerWorkerEvent::SessionSnapshot {
                            session_id: sid.to_owned(),
                            summary,
                            frame_png: Some(bytes.to_vec()),
                        });
                        wake_ui();
                    }
                }
                Ok(Message::Ping(payload)) => {
                    if ws.send(Message::Pong(payload)).is_err() {
                        return false;
                    }
                }
                Ok(Message::Pong(_) | Message::Frame(_)) => {}
                Err(ref err) if is_ws_timeout_error(err) => break,
                Ok(Message::Close(_)) | Err(_) => return false,
            }
        }
    }

    let _ = ws.close(None);
    true
}

fn run_session_poll_loop_http(
    base: &str,
    sid: &str,
    stop: &AtomicBool,
    wake: &(Mutex<u64>, Condvar),
    tx: &mpsc::Sender<ViewerWorkerEvent>,
) {
    let agent = build_http_agent();
    let summary_url = format!("{base}/api/v1/remote-login/sessions/{sid}");
    let frame_url = format!("{base}/api/v1/remote-login/sessions/{sid}/frame");
    let mut last_frame_seq: Option<u64> = None;
    let mut last_ticket = wake.0.lock().map_or(0, |g| *g);

    while !stop.load(Ordering::Acquire) {
        match fetch_session_with_agent(&agent, &summary_url) {
            Ok(summary) => {
                if summary.status != SessionStatus::Active {
                    let _ = tx.send(ViewerWorkerEvent::SessionClosed {
                        session_id: sid.to_owned(),
                        status: summary.status,
                        summary: Some(summary),
                    });
                    wake_ui();
                    return;
                }
                let need_frame = summary.has_frame
                    && last_frame_seq.is_none_or(|prev| prev != summary.frame_seq);
                let frame_png = if need_frame {
                    match fetch_frame_png_with_agent(&agent, &frame_url) {
                        Ok(Some(bytes)) => {
                            last_frame_seq = Some(summary.frame_seq);
                            Some(bytes)
                        }
                        Ok(None) | Err(_) => None,
                    }
                } else {
                    None
                };
                let _ = tx.send(ViewerWorkerEvent::SessionSnapshot {
                    session_id: sid.to_owned(),
                    summary,
                    frame_png,
                });
                wake_ui();
            }
            Err(error) => {
                let _ = tx.send(ViewerWorkerEvent::SessionError {
                    session_id: sid.to_owned(),
                    error,
                });
                wake_ui();
            }
        }

        if wait_interruptible(wake, stop, VIEWER_IDLE_POLL_INTERVAL, &mut last_ticket) {
            return;
        }
    }
}

fn run_command_loop_http(
    base: &str,
    sid: &str,
    rx: &mpsc::Receiver<ActiveCommand>,
    stop: &AtomicBool,
    wake: &(Mutex<u64>, Condvar),
    tx: &mpsc::Sender<ViewerWorkerEvent>,
) {
    let agent = build_http_agent();
    let input_url = format!("{base}/api/v1/remote-login/sessions/{sid}/input");
    let complete_url = format!("{base}/api/v1/remote-login/sessions/{sid}/complete");
    let cancel_url = format!("{base}/api/v1/remote-login/sessions/{sid}/cancel");

    while let Ok(first) = rx.recv() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let mut raw_inputs = Vec::new();
        let mut terminal = None;
        match first {
            ActiveCommand::Input(act) => raw_inputs.push(act),
            cmd @ (ActiveCommand::Complete | ActiveCommand::Cancel) => terminal = Some(cmd),
        }
        if terminal.is_none() {
            let (more_inputs, more_term, _) = drain_coalesced_commands(rx);
            raw_inputs.extend(more_inputs);
            terminal = more_term;
        }

        for action in coalesce_viewer_commands(raw_inputs) {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let res = send_input_action_with_agent(&agent, &input_url, &action).map(|_| None);
            let _ = tx.send(ViewerWorkerEvent::ActionCompleted {
                session_id: sid.to_owned(),
                kind: ViewerActionKind::Input,
                result: res,
            });
            wake_ui();
            notify_poll_wake(wake);
        }

        if let Some(term) = terminal {
            let (kind, url, label) = match term {
                ActiveCommand::Complete => (ViewerActionKind::Complete, &complete_url, "完了"),
                ActiveCommand::Cancel => (ViewerActionKind::Cancel, &cancel_url, "中止"),
                ActiveCommand::Input(_) => unreachable!(),
            };
            let res = post_terminal_with_agent(&agent, url, label).map(Some);
            let ok = res.is_ok();
            let _ = tx.send(ViewerWorkerEvent::ActionCompleted {
                session_id: sid.to_owned(),
                kind,
                result: res,
            });
            wake_ui();
            if ok {
                stop.store(true, Ordering::Release);
                notify_poll_wake(wake);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    fn sample_summary(id: &str, status: SessionStatus) -> RemoteLoginSessionSummary {
        RemoteLoginSessionSummary {
            session_id: id.to_owned(),
            status,
            workspace_id: "00000000-0000-0000-0000-000000000001".to_owned(),
            workspace_name: "Work".to_owned(),
            tab_id: "00000000-0000-0000-0000-000000000002".to_owned(),
            url: "https://example.com/login".to_owned(),
            title: "Sign in".to_owned(),
            reason: "2FA required".to_owned(),
            viewport_width: 1280,
            viewport_height: 800,
            tabs: vec![RemoteTabSummary {
                id: "00000000-0000-0000-0000-000000000002".to_owned(),
                url: "https://example.com/login".to_owned(),
                title: "Sign in".to_owned(),
                is_active: true,
            }],
            frame_seq: 1,
            has_frame: true,
            viewer_connected: false,
            created_at: "2027-01-01T00:00:00Z".to_owned(),
            expires_at: "2027-01-01T00:15:00Z".to_owned(),
            dom_state: None,
        }
    }

    fn minimal_1x1_png() -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, 2, 2);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut writer = enc.write_header().expect("valid png header");
            writer
                .write_image_data(&[255u8; 16])
                .expect("valid png data");
        }
        out
    }

    #[test]
    fn filter_excludes_hosted_and_non_active_sessions() {
        let sessions = vec![
            sample_summary("self-hosted", SessionStatus::Active),
            sample_summary("remote-1", SessionStatus::Active),
            sample_summary("done-1", SessionStatus::Completed),
            sample_summary("remote-2", SessionStatus::Active),
        ];
        let hosted = HashSet::from(["self-hosted".to_owned()]);
        let filtered = filter_pending_remote_sessions(sessions, &hosted);
        let ids: Vec<&str> = filtered.iter().map(|s| s.session_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["remote-1", "remote-2"],
            "only active non-hosted sessions should remain"
        );
    }

    #[test]
    fn aspect_fit_and_coordinate_mapping_handle_letterboxing() {
        let fit = compute_aspect_fit_rect(1000.0, 500.0, 1280, 800)
            .expect("valid container and viewport dimensions");
        assert!(
            (fit.x - 100.0).abs() < 1e-6 && (fit.width - 800.0).abs() < 1e-6,
            "expected centered 800x500 fit rect, got {fit:?}"
        );
        assert!(
            map_view_point_to_remote(50.0, 250.0, 1000.0, 500.0, 1280, 800).is_none(),
            "click in left letterbox pillar must return None"
        );
        let (rx, ry) = map_view_point_to_remote(500.0, 250.0, 1000.0, 500.0, 1280, 800)
            .expect("center click must map");
        assert!(
            (rx - 640.0).abs() < 1e-6 && (ry - 400.0).abs() < 1e-6,
            "center should map to (640, 400), got ({rx}, {ry})"
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn loopback_viewer_http_roundtrip() {
        let png_bytes = minimal_1x1_png();
        let state = Arc::new(Mutex::new((
            sample_summary("sess-loop-1", SessionStatus::Active),
            Vec::<RemoteInputAction>::new(),
        )));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);
        let png_bg = png_bytes.clone();
        let _ = listener.set_nonblocking(true);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&req[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && req.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&req[..end]);
                let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let body = &req[end..req.len().min(end + content_len)];

                if method == "GET" && path == "/api/v1/remote-login/sessions/sess-loop-1/frame" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png_bg.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&png_bg);
                    continue;
                }

                let (status, json_body) = match (method, path) {
                    ("GET", "/api/v1/remote-login/sessions") => {
                        let g = state_bg.lock().expect("lock");
                        (
                            "200 OK",
                            serde_json::json!({ "sessions": [g.0] }).to_string(),
                        )
                    }
                    ("GET", "/api/v1/remote-login/sessions/sess-loop-1") => {
                        let g = state_bg.lock().expect("lock");
                        ("200 OK", serde_json::to_string(&g.0).expect("json"))
                    }
                    ("POST", "/api/v1/remote-login/sessions/sess-loop-1/input") => {
                        let act: RemoteInputAction =
                            serde_json::from_slice(body).expect("valid action");
                        let mut g = state_bg.lock().expect("lock");
                        g.1.push(act);
                        let seq = g.1.len() as u64;
                        (
                            "200 OK",
                            serde_json::json!({ "seq": seq, "status": "active" }).to_string(),
                        )
                    }
                    ("POST", "/api/v1/remote-login/sessions/sess-loop-1/complete") => {
                        let mut g = state_bg.lock().expect("lock");
                        g.0.status = SessionStatus::Completed;
                        ("200 OK", serde_json::to_string(&g.0).expect("json"))
                    }
                    _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                    json_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let base = format!("http://{addr}");
        let listed = list_active_sessions(&base).expect("list sessions");
        assert_eq!(listed.len(), 1, "should list 1 active session");
        assert_eq!(
            listed[0].session_id, "sess-loop-1",
            "session id should match"
        );

        let fetched = fetch_session(&base, "sess-loop-1").expect("fetch session");
        assert_eq!(fetched.url, "https://example.com/login", "url should match");

        let frame = fetch_frame_png(&base, "sess-loop-1")
            .expect("fetch frame")
            .expect("frame present");
        assert_eq!(frame, png_bytes, "png bytes should roundtrip");

        let accepted = send_input_action(
            &base,
            "sess-loop-1",
            &RemoteInputAction::InsertText {
                text: "user@example.com".to_owned(),
                submit: false,
            },
        )
        .expect("send input");
        assert_eq!(accepted.seq, 1, "first input should get seq 1");

        let completed = complete_session(&base, "sess-loop-1").expect("complete session");
        assert_eq!(
            completed.status,
            SessionStatus::Completed,
            "session should transition to completed"
        );

        stop.store(true, Ordering::Release);
        let _ = handle.join();
    }

    #[test]
    fn map_remote_rect_handles_letterboxing_clamping_and_min_size() {
        // Container 1000x500 with 1280x800 viewport -> fit rect is x=100, y=0, w=800, h=500 (scale 0.625).
        let mapped = map_remote_rect_to_view(
            RemoteRect {
                x: 160.0,
                y: 80.0,
                width: 320.0,
                height: 48.0,
            },
            1000.0,
            500.0,
            1280,
            800,
        )
        .expect("visible rect maps into fit box");
        assert!(
            (mapped.x - 200.0).abs() < 1e-6
                && (mapped.y - 50.0).abs() < 1e-6
                && (mapped.width - 200.0).abs() < 1e-6
                && (mapped.height - 30.0).abs() < 1e-6,
            "expected scaled rect (200, 50, 200, 30), got {mapped:?}"
        );

        let tiny = map_remote_rect_to_view(
            RemoteRect {
                x: 1270.0,
                y: 790.0,
                width: 8.0,
                height: 8.0,
            },
            1000.0,
            500.0,
            1280,
            800,
        )
        .expect("edge rect maps and clamps");
        assert!(
            tiny.width >= 40.0 && tiny.height >= 24.0,
            "minimum operable overlay dimensions must be enforced: {tiny:?}"
        );
        assert!(
            tiny.right() <= 900.0 + 1e-6 && tiny.bottom() <= 500.0 + 1e-6,
            "clamped overlay must stay inside fit rect: {tiny:?}"
        );
        assert!(
            map_remote_rect_to_view(
                RemoteRect {
                    x: 1400.0,
                    y: 100.0,
                    width: 100.0,
                    height: 30.0,
                },
                1000.0,
                500.0,
                1280,
                800,
            )
            .is_none(),
            "off-viewport rect must return None"
        );
    }

    #[test]
    fn cursor_resolution_prefers_focused_input_and_innermost_hit_region() {
        use crate::remote_login::{RemoteFocusedInput, RemoteHitRegion};

        let dom = RemoteDomState {
            focused_input: Some(RemoteFocusedInput {
                element_id: "ss-el-1".into(),
                rect: RemoteRect {
                    x: 160.0,
                    y: 80.0,
                    width: 320.0,
                    height: 48.0,
                },
                input_kind: "email".into(),
                value: Some("a@example.com".into()),
                value_len: 13,
                placeholder: String::new(),
                read_only: false,
            }),
            hit_regions: vec![
                RemoteHitRegion {
                    rect: RemoteRect {
                        x: 100.0,
                        y: 200.0,
                        width: 400.0,
                        height: 100.0,
                    },
                    cursor: RemoteCursorKind::Pointer,
                },
                RemoteHitRegion {
                    rect: RemoteRect {
                        x: 150.0,
                        y: 220.0,
                        width: 120.0,
                        height: 32.0,
                    },
                    cursor: RemoteCursorKind::Text,
                },
            ],
        };

        assert_eq!(
            resolve_cursor_at_view_point(50.0, 250.0, 1000.0, 500.0, 1280, 800, Some(&dom)),
            RemoteCursorKind::Default,
            "pillarbox margin resolves to Default cursor"
        );
        assert_eq!(
            resolve_cursor_at_view_point(250.0, 65.0, 1000.0, 500.0, 1280, 800, Some(&dom)),
            RemoteCursorKind::Text,
            "focused editable input resolves to Text cursor"
        );
        assert_eq!(
            resolve_cursor_at_view_point(210.0, 145.0, 1000.0, 500.0, 1280, 800, Some(&dom)),
            RemoteCursorKind::Text,
            "inner text hit region overrides outer pointer region"
        );
        assert_eq!(
            resolve_cursor_at_view_point(350.0, 145.0, 1000.0, 500.0, 1280, 800, Some(&dom)),
            RemoteCursorKind::Pointer,
            "outer button/link hit region resolves to Pointer cursor"
        );
    }

    #[test]
    fn coalesce_viewer_commands_merges_pointer_wheel_and_unsubmitted_values() {
        let coalesced = coalesce_viewer_commands(vec![
            RemoteInputAction::PointerMove { x: 10.0, y: 10.0 },
            RemoteInputAction::PointerMove { x: 25.0, y: 30.0 },
            RemoteInputAction::Wheel {
                x: 25.0,
                y: 30.0,
                delta_x: 0.0,
                delta_y: 40.0,
            },
            RemoteInputAction::Wheel {
                x: 25.0,
                y: 32.0,
                delta_x: 0.0,
                delta_y: 60.0,
            },
            RemoteInputAction::Wheel {
                x: 25.0,
                y: 32.0,
                delta_x: 0.0,
                delta_y: -20.0,
            },
            RemoteInputAction::SetFocusedValue {
                element_id: "e1".into(),
                value: "a".into(),
                submit: false,
            },
            RemoteInputAction::SetFocusedValue {
                element_id: "e1".into(),
                value: "abc".into(),
                submit: true,
            },
            RemoteInputAction::SetFocusedValue {
                element_id: "e1".into(),
                value: "after-submit".into(),
                submit: false,
            },
        ]);
        assert_eq!(
            coalesced,
            vec![
                RemoteInputAction::PointerMove { x: 25.0, y: 30.0 },
                RemoteInputAction::Wheel {
                    x: 25.0,
                    y: 32.0,
                    delta_x: 0.0,
                    delta_y: 100.0,
                },
                RemoteInputAction::Wheel {
                    x: 25.0,
                    y: 32.0,
                    delta_x: 0.0,
                    delta_y: -20.0,
                },
                RemoteInputAction::SetFocusedValue {
                    element_id: "e1".into(),
                    value: "abc".into(),
                    submit: true,
                },
                RemoteInputAction::SetFocusedValue {
                    element_id: "e1".into(),
                    value: "after-submit".into(),
                    submit: false,
                },
            ],
            "coalescer merges consecutive pointer moves, same-direction wheels, and unsubmitted edits"
        );
    }

    fn start_viewer_ws_mock(
        jpeg_frame: Vec<u8>,
    ) -> (String, Arc<Mutex<Vec<serde_json::Value>>>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind viewer ws mock");
        let addr = listener.local_addr().expect("addr");
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let recv_bg = Arc::clone(&received);

        let srv = thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut ws) = tungstenite::accept(stream) else {
                return;
            };
            let mut summary = sample_summary("sess-ws-1", SessionStatus::Active);
            summary.dom_state = Some(RemoteDomState {
                focused_input: Some(crate::remote_login::RemoteFocusedInput {
                    element_id: "email-box".into(),
                    rect: RemoteRect {
                        x: 100.0,
                        y: 120.0,
                        width: 240.0,
                        height: 36.0,
                    },
                    input_kind: "email".into(),
                    value: Some("u@example.com".into()),
                    value_len: 13,
                    placeholder: "Email".into(),
                    read_only: false,
                }),
                hit_regions: Vec::new(),
            });
            let _ = ws.send(Message::Text(
                serde_json::json!({
                    "type": "session",
                    "session": summary,
                    "frame_media_type": "image/jpeg"
                })
                .to_string()
                .into(),
            ));
            let _ = ws.send(Message::Binary(jpeg_frame.into()));

            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match ws.read() {
                    Ok(Message::Text(txt)) => {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt.as_str()) {
                            let is_complete = val["type"] == "complete";
                            recv_bg.lock().expect("lock").push(val);
                            if is_complete {
                                break;
                            }
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        (format!("http://{addr}"), received, srv)
    }

    #[test]
    fn viewer_ws_bidirectional_stream_receives_jpeg_and_sends_inputs_without_delay() {
        let jpeg_frame = vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x01, 0x90, 0x02, 0x80, 0x01, 0x01, 0x11,
            0x00, 0xFF, 0xD9,
        ];
        let (base_url, received, srv) = start_viewer_ws_mock(jpeg_frame.clone());

        let mut client = ViewerClient::new();
        client.start_session_stream(base_url, "sess-ws-1".to_owned());

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got_jpeg = false;
        let mut got_dom = false;
        while Instant::now() < deadline && (!got_jpeg || !got_dom) {
            for ev in client.drain_events() {
                if let ViewerWorkerEvent::SessionSnapshot {
                    summary, frame_png, ..
                } = ev
                {
                    if summary
                        .dom_state
                        .as_ref()
                        .and_then(|d| d.focused_input.as_ref())
                        .is_some_and(|f| f.element_id == "email-box")
                    {
                        got_dom = true;
                    }
                    if frame_png.as_deref() == Some(jpeg_frame.as_slice()) {
                        got_jpeg = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_dom, "viewer WS must deliver dom_state summary");
        assert!(got_jpeg, "viewer WS must deliver binary JPEG frame");

        assert!(
            client.send_input(RemoteInputAction::SetFocusedValue {
                element_id: "email-box".into(),
                value: "done@example.com".into(),
                submit: true,
            }),
            "send SetFocusedValue over WS"
        );
        assert!(client.send_complete(), "send complete over WS");

        let _ = srv.join();
        let msgs = received.lock().expect("lock");
        assert!(
            msgs.iter().any(|m| {
                m["type"] == "input"
                    && m["action"]["type"] == "set_focused_value"
                    && m["action"]["value"] == "done@example.com"
            }),
            "server must receive SetFocusedValue over viewer WS: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m["type"] == "complete"),
            "server must receive complete over viewer WS: {msgs:?}"
        );
    }
}
