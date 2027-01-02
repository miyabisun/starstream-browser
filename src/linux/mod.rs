//! Linux headless `WebKit2GTK` runtime, automatic `broadwayd` lifecycle, MCP backend, and admin CLI.

pub mod session_store;

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    ffi::{CStr, CString, c_char, c_int, c_ulong},
    fs::{self, DirBuilder},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    autofill::{autofill_function_body, parse_autofill_report_json, prepare_autofill_for_webview},
    controller::{
        AppController, PlatformEffect, VaultConnectionMode, VaultCrudWorkOutcome,
        VaultSessionStore, WebViewStateUpdate,
    },
    linux::session_store::{LinuxSealedFileSessionStore, linux_hardware_uuid},
    mcp::{
        McpAutofillLoginResult, McpBackendError, McpBrowserBackend, McpCleanUrlResult,
        McpHttpServer, McpPageSummary, McpTabCloseResult, McpTabInfo, McpTabList, McpVaultStatus,
        McpWorkspaceInfo, McpWorkspaceList,
    },
    remote_login::{
        McpRemoteLoginCancelResult, McpRemoteLoginRequestResult, McpRemoteLoginStatusResult,
        McpRemoteLoginWaitResult, MouseButton, RemoteInputAction, RemoteLoginHost,
        RemoteLoginManager, RemoteLoginPageSnapshot, RemoteTabSummary,
    },
    storage::{
        DEFAULT_MCP_LISTEN_ADDR, load_state_or_recover, normalize_mcp_allowed_vault_folders,
        save_state_atomic,
    },
    tabs::TabId,
    theme::SystemAppearance,
    ui_state::{
        AdminCliCommand, SyncCliCommand, VaultCliCommand, VaultCliTarget, WorkspaceCliCommand,
    },
    vaultwarden::{
        McpLoginCandidateSummary, SecretString, VaultError, VaultRestoreOutcome, VaultwardenVault,
    },
    workspace::{WindowId, Workspace},
};

const DEFAULT_VIEWPORT_WIDTH: i32 = 1280;
const DEFAULT_VIEWPORT_HEIGHT: i32 = 800;
const MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_NAV_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const MCP_NAV_POLL_MS: u32 = 100;
const ADMIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const ADMIN_SOCK_FILENAME: &str = "admin.sock";
const PR_SET_PDEATHSIG: c_int = 1;
const SIGTERM_NUM: c_ulong = 15;

#[repr(C)]
struct SSLinuxSpawnTabParams {
    window_id: u64,
    workspace_uuid: *const c_char,
    tab_uuid: *const c_char,
    url: *const c_char,
    data_dir: *const c_char,
    cache_dir: *const c_char,
    cookie_sqlite_path: *const c_char,
    viewport_width: i32,
    viewport_height: i32,
    scroll_x: f64,
    scroll_y: f64,
}

unsafe extern "C" {
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
    fn isatty(fd: c_int) -> c_int;

    fn ss_linux_gtk_init() -> c_int;
    fn ss_linux_main_loop_run();
    fn ss_linux_main_loop_quit();
    fn ss_linux_schedule_idle_tick();
    fn ss_linux_schedule_timer(timer_id: u64, delay_ms: u32);
    fn ss_linux_cleanup_all();

    fn ss_linux_spawn_or_restore_tab(params: *const SSLinuxSpawnTabParams) -> c_int;
    fn ss_linux_destroy_tab(window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_navigate(window_id: u64, tab_uuid: *const c_char, url: *const c_char);
    fn ss_linux_webview_go_back(window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_go_forward(window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_reload(window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_stop(window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_live_url_copy(window_id: u64, tab_uuid: *const c_char) -> *mut c_char;
    fn ss_linux_webview_is_loading(window_id: u64, tab_uuid: *const c_char) -> c_int;
    fn ss_linux_free_cstr(ptr: *mut c_char);

    fn ss_linux_webview_eval_js_async(
        req_id: u64,
        window_id: u64,
        tab_uuid: *const c_char,
        script: *const c_char,
    );
    fn ss_linux_webview_snapshot_png_async(req_id: u64, window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_snapshot_jpeg_async(req_id: u64, window_id: u64, tab_uuid: *const c_char);
    fn ss_linux_webview_mouse_event(
        window_id: u64,
        tab_uuid: *const c_char,
        kind: c_int,
        x: f64,
        y: f64,
        button: c_int,
    ) -> c_int;
    fn ss_linux_webview_wheel_event(
        window_id: u64,
        tab_uuid: *const c_char,
        x: f64,
        y: f64,
        delta_x: f64,
        delta_y: f64,
    ) -> c_int;
    fn ss_linux_webview_key_event(
        window_id: u64,
        tab_uuid: *const c_char,
        key_name: *const c_char,
        shift: c_int,
        ctrl: c_int,
        alt: c_int,
        meta: c_int,
    ) -> c_int;
    fn ss_linux_clear_workspace_data(workspace_uuid: *const c_char);
}

struct BroadwayGuard {
    child: Option<Child>,
    temp_dir: Option<PathBuf>,
}

impl BroadwayGuard {
    fn ensure_display() -> Result<Self, String> {
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_external_broadway = std::env::var("GDK_BACKEND")
            .is_ok_and(|v| v.eq_ignore_ascii_case("broadway"))
            && std::env::var_os("BROADWAY_DISPLAY").is_some_and(|v| !v.is_empty());

        if has_x11 || has_wayland || has_external_broadway {
            return Ok(Self {
                child: None,
                temp_dir: None,
            });
        }

        let temp_dir = std::env::temp_dir().join(format!(
            "starstream-broadway-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&temp_dir)
            .map_err(|e| format!("failed to create broadway temp dir: {e}"))?;
        let sock_path = temp_dir.join("broadway.sock");

        let base_slot = 100 + (std::process::id() % 700);
        let mut last_err = String::new();
        for offset in 0..20 {
            let slot = base_slot + offset;
            let display_arg = format!(":{slot}");
            let mut cmd = Command::new("broadwayd");
            cmd.arg(format!("--unixsocket={}", sock_path.display()))
                .arg(&display_arg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: `pre_exec` runs async-signal-safe `prctl(PR_SET_PDEATHSIG, SIGTERM)` in child.
            unsafe {
                cmd.pre_exec(|| {
                    let _ = prctl(PR_SET_PDEATHSIG, SIGTERM_NUM, 0, 0, 0);
                    Ok(())
                });
            }
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) => {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(format!(
                        "failed to launch broadwayd (install gtk3 / libgtk-3-bin): {err}"
                    ));
                }
            };

            let deadline = Instant::now() + Duration::from_secs(3);
            let mut ready = false;
            while Instant::now() < deadline {
                if sock_path.exists() {
                    ready = true;
                    break;
                }
                if let Ok(Some(status)) = child.try_wait() {
                    last_err = format!("broadwayd {display_arg} exited early with {status}");
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if ready {
                // SAFETY: Called on the main thread before any worker threads are spawned.
                unsafe {
                    std::env::set_var("GDK_BACKEND", "broadway");
                    std::env::set_var("BROADWAY_DISPLAY", &display_arg);
                }
                return Ok(Self {
                    child: Some(child),
                    temp_dir: Some(temp_dir),
                });
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&sock_path);
        }

        let _ = fs::remove_dir_all(&temp_dir);
        Err(format!(
            "broadwayd did not create unix socket in time: {last_err}"
        ))
    }
}

impl Drop for BroadwayGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AdminRequest {
    Status,
    VaultStatus,
    VaultUnlock {
        email: String,
        mode: String,
        server_url: Option<String>,
        password: String,
        two_factor_code: Option<String>,
    },
    VaultLock,
    VaultSync,
    VaultAllowFolder {
        folder: String,
    },
    VaultDisallowFolder {
        folder: String,
    },
    WorkspaceList,
    WorkspaceCreate {
        name: String,
        preferred_folder: Option<String>,
    },
    WorkspaceDelete {
        target: String,
    },
    WorkspaceSetMcpAccess {
        target: String,
        allow: bool,
    },
    SyncStatus,
    SyncSetUrl {
        url: String,
    },
    SyncClearUrl,
    SyncNow,
}

#[derive(Serialize, Deserialize)]
struct AdminResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl AdminResponse {
    const fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }
}

struct AdminSocketServer {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl AdminSocketServer {
    fn start(state_dir: &Path) -> Result<Self, String> {
        ensure_safe_dir(state_dir)?;
        let sock_path = state_dir.join(ADMIN_SOCK_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(format!(
                    "refusing to replace symlink or directory at {}",
                    sock_path.display()
                ));
            }
            fs::remove_file(&sock_path)
                .map_err(|e| format!("failed to remove stale admin socket: {e}"))?;
        }

        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("failed to bind admin socket {}: {e}", sock_path.display()))?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod admin socket to 0600: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(stream) = stream {
                    thread::spawn(move || handle_admin_connection(stream));
                }
            }
        });

        Ok(Self {
            sock_path,
            stop,
            handle: Some(handle),
        })
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.sock_path);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

impl Drop for AdminSocketServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_admin_connection(mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut line = Zeroizing::new(String::new());
    let read_ok = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line).is_ok()
    };
    let response = if !read_ok || line.trim().is_empty() {
        AdminResponse::err("empty admin request")
    } else {
        match serde_json::from_str::<AdminRequest>(line.trim()) {
            Ok(req) => dispatch_admin_request(req),
            Err(err) => AdminResponse::err(format!("invalid admin JSON request: {err}")),
        }
    };
    if let Ok(payload) = serde_json::to_string(&response) {
        let _ = stream.write_all(payload.as_bytes());
        let _ = stream.write_all(b"\n");
        let _ = stream.flush();
    }
}

fn dispatch_admin_request(request: AdminRequest) -> AdminResponse {
    let (tx, rx) = mpsc::sync_channel(1);
    push_main_task(MainTask::Admin { request, tx });
    match rx.recv_timeout(ADMIN_REQUEST_TIMEOUT) {
        Ok(resp) => resp,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            AdminResponse::err("daemon timed out processing admin request")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            AdminResponse::err("daemon shut down while processing admin request")
        }
    }
}

enum McpRequest {
    WorkspaceList(SyncSender<Result<McpWorkspaceList, McpBackendError>>),
    WorkspaceSelect {
        workspace: String,
        tx: SyncSender<Result<McpWorkspaceInfo, McpBackendError>>,
    },
    WorkspaceCreate {
        name: String,
        preferred_vault_folder: Option<String>,
        tx: SyncSender<Result<McpWorkspaceInfo, McpBackendError>>,
    },
    TabList {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<McpTabList, McpBackendError>>,
    },
    TabNew {
        workspace_id: Option<Uuid>,
        url: Option<String>,
        tx: SyncSender<Result<McpTabInfo, McpBackendError>>,
    },
    TabSwitch {
        workspace_id: Option<Uuid>,
        tab_id: TabId,
        tx: SyncSender<Result<McpTabInfo, McpBackendError>>,
    },
    TabClose {
        workspace_id: Option<Uuid>,
        tab_id: TabId,
        tx: SyncSender<Result<McpTabCloseResult, McpBackendError>>,
    },
    Navigate {
        workspace_id: Option<Uuid>,
        url: String,
        wait_until: Option<String>,
        tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
    },
    GoBack {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
    },
    GoForward {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
    },
    Reload {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
    },
    CleanUrl {
        workspace_id: Option<Uuid>,
        url: Option<String>,
        tx: SyncSender<Result<McpCleanUrlResult, McpBackendError>>,
    },
    EvalPageJs {
        workspace_id: Option<Uuid>,
        script_body: String,
        tx: SyncSender<Result<String, McpBackendError>>,
    },
    CaptureScreenshotPng {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<Vec<u8>, McpBackendError>>,
    },
    CaptureScreenshotJpeg {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<Vec<u8>, McpBackendError>>,
    },
    DispatchNativeInput {
        workspace_id: Option<Uuid>,
        action: RemoteInputAction,
        tx: SyncSender<Result<bool, McpBackendError>>,
    },
    VaultStatus(SyncSender<Result<McpVaultStatus, McpBackendError>>),
    ListLoginCandidates {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<Vec<McpLoginCandidateSummary>, McpBackendError>>,
    },
    AutofillLogin {
        workspace_id: Option<Uuid>,
        cipher_id: Option<String>,
        tx: SyncSender<Result<McpAutofillLoginResult, McpBackendError>>,
    },
    SyncServerUrl(SyncSender<Result<Option<String>, McpBackendError>>),
    RemoteLoginPageSnapshot {
        workspace_id: Option<Uuid>,
        tx: SyncSender<Result<RemoteLoginPageSnapshot, McpBackendError>>,
    },
}

enum MainTask {
    Mcp(McpRequest),
    Admin {
        request: AdminRequest,
        tx: SyncSender<AdminResponse>,
    },
    VaultRestoreDone {
        job_id: u64,
        outcome: VaultRestoreOutcome,
    },
    VaultUnlockDone {
        job_id: u64,
        email: String,
        result: Result<(VaultwardenVault, String, usize), VaultError>,
        tx: SyncSender<AdminResponse>,
    },
    VaultResyncDone {
        job_id: u64,
        outcome: VaultCrudWorkOutcome,
        tx: SyncSender<AdminResponse>,
    },
    SyncReady,
    RemoteLoginHostedStarted {
        session_id: String,
        workspace_id: Uuid,
    },
    RemoteLoginHostedFinished {
        session_id: String,
        completed: bool,
    },
    AdminSyncDone {
        rules_result: Result<crate::url_clean_sync::Outcome, String>,
        workspace_result: Result<crate::workspace_sync::SyncOutcome, String>,
        tx: SyncSender<AdminResponse>,
    },
}

struct PendingMcpNav {
    win_id: WindowId,
    ws_id: Uuid,
    tab_id: TabId,
    deadline: Instant,
    started_loading: bool,
    ticks: u32,
    tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
}

struct PendingMcpAutofill {
    cipher_id: String,
    item_name: String,
    tx: SyncSender<Result<McpAutofillLoginResult, McpBackendError>>,
}

struct LinuxRuntime {
    controller: AppController,
    state_dir: PathBuf,
    mcp_listen_label: String,
    mcp_server: Option<McpHttpServer>,
    admin_server: Option<AdminSocketServer>,
    pending_nav: HashMap<u64, PendingMcpNav>,
    pending_js: HashMap<u64, SyncSender<Result<String, McpBackendError>>>,
    pending_png: HashMap<u64, SyncSender<Result<Vec<u8>, McpBackendError>>>,
    pending_jpeg: HashMap<u64, SyncSender<Result<Vec<u8>, McpBackendError>>>,
    pending_autofill: HashMap<u64, PendingMcpAutofill>,
}

static MAIN_QUEUE: Mutex<VecDeque<MainTask>> = Mutex::new(VecDeque::new());
static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);
static DAEMON_ACTIVE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static RUNTIME: RefCell<Option<LinuxRuntime>> = const { RefCell::new(None) };
}

fn next_req_id() -> u64 {
    NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed)
}

fn push_main_task(task: MainTask) {
    if let Ok(mut q) = MAIN_QUEUE.lock() {
        q.push_back(task);
    }
    // SAFETY: `g_idle_add` is thread-safe and wakes the default GLib main context.
    unsafe {
        ss_linux_schedule_idle_tick();
    }
}

pub(crate) fn wake_sync() {
    if RUNTIME.with(|cell| cell.borrow().is_some()) || MAIN_QUEUE.lock().is_ok() {
        // Avoid invoking GLib idle callbacks when running pure unit tests without a daemon.
        if DAEMON_ACTIVE.load(Ordering::Relaxed) {
            push_main_task(MainTask::SyncReady);
        }
    }
}

fn with_runtime<R>(f: impl FnOnce(&LinuxRuntime) -> R) -> Option<R> {
    RUNTIME.with(|cell| cell.borrow().as_ref().map(f))
}

fn with_runtime_mut<R>(f: impl FnOnce(&mut LinuxRuntime) -> R) -> Option<R> {
    RUNTIME.with(|cell| cell.borrow_mut().as_mut().map(f))
}

fn to_cstring_lossy(raw: &str) -> CString {
    if let Ok(c) = CString::new(raw) {
        return c;
    }
    let sanitized: String = raw.chars().filter(|&ch| ch != '\0').collect();
    CString::new(sanitized).unwrap_or_default()
}

fn take_owned_cstring(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` was allocated by GLib (`g_strdup`) and is freed via `ss_linux_free_cstr`.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: `ptr` is non-null and owned by this call.
    unsafe { ss_linux_free_cstr(ptr) };
    Some(text)
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ensure_safe_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to use symlink directory: {}",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!("path is not a directory: {}", dir.display()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
        }
        Err(err) => {
            return Err(format!(
                "failed to inspect directory {}: {err}",
                dir.display()
            ));
        }
    }
    Ok(())
}

fn state_dir_for_path(state_path: &Path) -> PathBuf {
    let abs = std::path::absolute(state_path).unwrap_or_else(|_| state_path.to_path_buf());
    abs.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn workspace_storage_dir(state_dir: &Path, workspace_id: Uuid) -> PathBuf {
    state_dir.join("workspaces").join(workspace_id.to_string())
}

fn resolve_mcp_listen_addr(cli_override: Option<&str>, persisted: &str) -> Option<SocketAddr> {
    let raw = cli_override.unwrap_or(persisted).trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("off") {
        return None;
    }
    raw.parse::<SocketAddr>()
        .ok()
        .or_else(|| DEFAULT_MCP_LISTEN_ADDR.parse::<SocketAddr>().ok())
}

/// Runs the Linux headless `WebKit2GTK` daemon with MCP HTTP server and local admin socket.
pub fn run_headless_daemon(state_path: &Path, mcp_listen: Option<&str>) -> Result<(), String> {
    let _broadway = BroadwayGuard::ensure_display()?;

    // SAFETY: Main-thread GTK/GLib initialization after display environment is configured.
    if unsafe { ss_linux_gtk_init() } == 0 {
        return Err("failed to initialize GTK3 / WebKit2GTK display backend".into());
    }

    let state_dir = state_dir_for_path(state_path);
    ensure_safe_dir(&state_dir)?;

    let mut controller =
        AppController::load_from_disk(state_path.to_path_buf(), SystemAppearance::Dark);
    controller.start_workspace_sync(false);
    controller.set_session_device_binding(linux_hardware_uuid());
    controller.set_session_store(Box::new(LinuxSealedFileSessionStore::for_state_path(
        state_path,
    )));

    let mcp_addr = resolve_mcp_listen_addr(mcp_listen, &controller.persisted().mcp_listen_addr);
    let mcp_listen_label = mcp_addr.map_or_else(|| "off".to_owned(), |a| a.to_string());

    let admin_server = AdminSocketServer::start(&state_dir)?;
    let mcp_server = match mcp_addr {
        Some(addr) => Some(
            McpHttpServer::start(addr, Arc::new(LinuxMcpBackend::new()))
                .map_err(|err| format!("failed to start MCP HTTP server on {addr}: {err}"))?,
        ),
        None => None,
    };
    let actual_mcp_label = mcp_server
        .as_ref()
        .map_or(mcp_listen_label, |srv| srv.local_addr().to_string());

    let boot_effects = controller.bootstrap_initial_window();

    RUNTIME.with(|cell| {
        *cell.borrow_mut() = Some(LinuxRuntime {
            controller,
            state_dir: state_dir.clone(),
            mcp_listen_label: actual_mcp_label,
            mcp_server,
            admin_server: Some(admin_server),
            pending_nav: HashMap::new(),
            pending_js: HashMap::new(),
            pending_png: HashMap::new(),
            pending_jpeg: HashMap::new(),
            pending_autofill: HashMap::new(),
        });
    });
    DAEMON_ACTIVE.store(true, Ordering::Relaxed);

    execute_effects(boot_effects);
    start_async_vault_restore();
    // Drain any startup sync result that completed before entering the GLib loop.
    push_main_task(MainTask::SyncReady);

    // SAFETY: Enters the GLib main loop on the main thread; exits on SIGINT/SIGTERM.
    unsafe {
        ss_linux_main_loop_run();
    }

    shutdown_runtime_now();
    Ok(())
}

fn shutdown_runtime_now() {
    DAEMON_ACTIVE.store(false, Ordering::Relaxed);
    if let Ok(mut q) = MAIN_QUEUE.lock() {
        q.clear();
    }
    let taken = RUNTIME.with(|cell| cell.borrow_mut().take());
    if let Some(mut rt) = taken {
        let _ = rt.controller.flush_dirty_state();
        if let Some(mut mcp) = rt.mcp_server.take() {
            mcp.shutdown();
        }
        if let Some(mut admin) = rt.admin_server.take() {
            admin.shutdown();
        }
        rt.pending_nav.clear();
        rt.pending_js.clear();
        rt.pending_png.clear();
        rt.pending_jpeg.clear();
        rt.pending_autofill.clear();
    }
    // SAFETY: Tears down all offscreen tabs, workspace contexts, and main loop on main thread.
    unsafe {
        ss_linux_cleanup_all();
    }
}

fn start_async_vault_restore() {
    let Some((job_id, client, resume)) =
        with_runtime_mut(|rt| rt.controller.start_async_vault_restore()).flatten()
    else {
        return;
    };
    thread::spawn(move || {
        let outcome = client.refresh_and_sync(&resume);
        push_main_task(MainTask::VaultRestoreDone { job_id, outcome });
    });
}

fn execute_effects(effects: Vec<PlatformEffect>) {
    let state_dir = with_runtime(|rt| rt.state_dir.clone()).unwrap_or_else(|| PathBuf::from("."));
    for effect in effects {
        execute_single_effect(&state_dir, effect);
    }
}

fn spawn_tab_webview(
    state_dir: &Path,
    window_id: WindowId,
    workspace_id: Uuid,
    plan: &crate::tabs::RestorePlan,
) {
    let ws_dir = workspace_storage_dir(state_dir, workspace_id);
    let data_dir = ws_dir.join("data");
    let cache_dir = ws_dir.join("cache");
    let cookie_path = ws_dir.join("cookies.sqlite");
    let _ = ensure_safe_dir(&data_dir);
    let _ = ensure_safe_dir(&cache_dir);

    let ws_c = to_cstring_lossy(&workspace_id.to_string());
    let tab_c = to_cstring_lossy(&plan.tab_id.to_string());
    let url_c = to_cstring_lossy(&plan.url);
    let data_c = to_cstring_lossy(&data_dir.to_string_lossy());
    let cache_c = to_cstring_lossy(&cache_dir.to_string_lossy());
    let cookie_c = to_cstring_lossy(&cookie_path.to_string_lossy());

    let params = SSLinuxSpawnTabParams {
        window_id: window_id.0,
        workspace_uuid: ws_c.as_ptr(),
        tab_uuid: tab_c.as_ptr(),
        url: url_c.as_ptr(),
        data_dir: data_c.as_ptr(),
        cache_dir: cache_c.as_ptr(),
        cookie_sqlite_path: cookie_c.as_ptr(),
        viewport_width: DEFAULT_VIEWPORT_WIDTH,
        viewport_height: DEFAULT_VIEWPORT_HEIGHT,
        scroll_x: plan.scroll.x,
        scroll_y: plan.scroll.y,
    };
    // SAFETY: Main-thread creation of offscreen GTK window and WebKitWebView; all C strings live across the call.
    unsafe {
        let _ = ss_linux_spawn_or_restore_tab(&raw const params);
    }
}

fn remove_workspace_storage_dir(state_dir: &Path, workspace_id: Uuid) {
    let ws_dir = workspace_storage_dir(state_dir, workspace_id);
    if let Ok(meta) = fs::symlink_metadata(&ws_dir)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        let _ = fs::remove_dir_all(&ws_dir);
    }
}

fn execute_single_effect(state_dir: &Path, effect: PlatformEffect) {
    match effect {
        PlatformEffect::CreateWindow {
            window_id,
            workspace_id,
            initial_tab,
            ..
        } => {
            if let Some(plan) = initial_tab {
                spawn_tab_webview(state_dir, window_id, workspace_id, &plan);
            }
        }
        PlatformEffect::SpawnOrRestoreWebView {
            window_id,
            workspace_id,
            plan,
        } => {
            spawn_tab_webview(state_dir, window_id, workspace_id, &plan);
        }
        PlatformEffect::DestroyWebViews { window_id, tab_ids } => {
            for tab_id in tab_ids {
                let tab_c = to_cstring_lossy(&tab_id.to_string());
                // SAFETY: Main-thread teardown of offscreen tab widget.
                unsafe { ss_linux_destroy_tab(window_id.0, tab_c.as_ptr()) };
            }
        }
        PlatformEffect::WebViewNavigate {
            window_id,
            tab_id,
            url,
        } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            let url_c = to_cstring_lossy(&url);
            // SAFETY: Main-thread navigation on live WebKitWebView.
            unsafe { ss_linux_webview_navigate(window_id.0, tab_c.as_ptr(), url_c.as_ptr()) };
        }
        PlatformEffect::WebViewGoBack { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread history back.
            unsafe { ss_linux_webview_go_back(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewGoForward { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread history forward.
            unsafe { ss_linux_webview_go_forward(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewReload { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread reload.
            unsafe { ss_linux_webview_reload(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewStop { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread stop loading.
            unsafe { ss_linux_webview_stop(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::RemoveWebsiteDataStore { workspace_id } => {
            let ws_c = to_cstring_lossy(&workspace_id.to_string());
            // SAFETY: Main-thread WebKitWebsiteDataManager clear and context removal.
            unsafe { ss_linux_clear_workspace_data(ws_c.as_ptr()) };
            remove_workspace_storage_dir(state_dir, workspace_id);
        }
        PlatformEffect::ActivateWindow { .. }
        | PlatformEffect::RequestSetDefaultBrowser
        | PlatformEffect::SwitchWindowWorkspace { .. }
        | PlatformEffect::CloseWindow { .. }
        | PlatformEffect::ShowActiveWebView { .. }
        | PlatformEffect::FocusAddressBar { .. }
        | PlatformEffect::RequestLiveUrlForAutofill { .. }
        | PlatformEffect::FillGeneratedPassword { .. }
        | PlatformEffect::CopySecretToClipboard { .. }
        | PlatformEffect::SyncWindowUi { .. } => {}
    }
}

// --- C -> Rust callbacks (GLib main thread) ---

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_webview_state(
    window_id: u64,
    tab_uuid: *const c_char,
    url: *const c_char,
    title: *const c_char,
    is_loading: c_int,
    can_go_back: c_int,
    can_go_forward: c_int,
) {
    if tab_uuid.is_null() {
        return;
    }
    // SAFETY: `tab_uuid` is a valid NUL-terminated C string from `bridge.c`.
    let tab_str = unsafe { CStr::from_ptr(tab_uuid) }.to_string_lossy();
    let Ok(uuid) = Uuid::parse_str(&tab_str) else {
        return;
    };
    let url_opt = if url.is_null() {
        None
    } else {
        // SAFETY: `url` is a valid NUL-terminated C string from WebKit.
        Some(
            unsafe { CStr::from_ptr(url) }
                .to_string_lossy()
                .into_owned(),
        )
    };
    let title_opt = if title.is_null() {
        None
    } else {
        // SAFETY: `title` is a valid NUL-terminated C string from WebKit.
        Some(
            unsafe { CStr::from_ptr(title) }
                .to_string_lossy()
                .into_owned(),
        )
    };
    let fx = with_runtime_mut(|rt| {
        rt.controller.on_webview_state_changed(
            WindowId(window_id),
            TabId(uuid),
            WebViewStateUpdate {
                url: url_opt.as_deref(),
                title: title_opt.as_deref(),
                is_loading: is_loading != 0,
                can_go_back: can_go_back != 0,
                can_go_forward: can_go_forward != 0,
            },
        )
    })
    .unwrap_or_default();
    if !fx.is_empty() {
        execute_effects(fx);
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_create_related_tab(
    window_id: u64,
    opener_tab_uuid: *const c_char,
    initial_uri: *const c_char,
) -> *mut c_char {
    let opener_id = if opener_tab_uuid.is_null() {
        None
    } else {
        // SAFETY: `opener_tab_uuid` is a valid NUL-terminated C string from `bridge.c`.
        let s = unsafe { CStr::from_ptr(opener_tab_uuid) }.to_string_lossy();
        Uuid::parse_str(s.trim()).ok().map(TabId)
    };
    let uri_opt = if initial_uri.is_null() {
        None
    } else {
        // SAFETY: `initial_uri` is a valid NUL-terminated C string from `bridge.c`.
        let s = unsafe { CStr::from_ptr(initial_uri) }
            .to_string_lossy()
            .into_owned();
        (!s.trim().is_empty()).then_some(s)
    };
    let wid = WindowId(window_id);
    let created = with_runtime_mut(|rt| {
        if let Some(op) = opener_id {
            rt.controller.retain_popup_opener(wid, op);
        }
        rt.controller
            .adopt_popup_from(wid, opener_id, uri_opt.as_deref())
    })
    .flatten();
    let Some((child_id, fx)) = created else {
        if let Some(op) = opener_id {
            let release_fx = with_runtime_mut(|rt| rt.controller.release_popup_opener(wid, op))
                .unwrap_or_default();
            if !release_fx.is_empty() {
                execute_effects(release_fx);
            }
        }
        return std::ptr::null_mut();
    };
    if !fx.is_empty() {
        execute_effects(fx);
    }
    to_cstring_lossy(&child_id.to_string()).into_raw()
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_close_related_tab(
    window_id: u64,
    tab_uuid: *const c_char,
    opener_tab_uuid: *const c_char,
) {
    if tab_uuid.is_null() {
        return;
    }
    // SAFETY: `tab_uuid` is a valid NUL-terminated C string from `bridge.c`.
    let tab_str = unsafe { CStr::from_ptr(tab_uuid) }.to_string_lossy();
    let Ok(tab_uuid_parsed) = Uuid::parse_str(tab_str.trim()) else {
        return;
    };
    let opener_id = if opener_tab_uuid.is_null() {
        None
    } else {
        // SAFETY: `opener_tab_uuid` is a valid NUL-terminated C string from `bridge.c`.
        let op_str = unsafe { CStr::from_ptr(opener_tab_uuid) }.to_string_lossy();
        Uuid::parse_str(op_str.trim()).ok().map(TabId)
    };
    let wid = WindowId(window_id);
    let child_id = TabId(tab_uuid_parsed);
    let fx = with_runtime_mut(|rt| {
        let mut effects = rt.controller.close_tab(wid, child_id);
        if let Some(op) = opener_id {
            effects.extend(rt.controller.release_popup_opener(wid, op));
            if rt.controller.active_tab_id(wid) != Some(op) {
                effects.extend(rt.controller.select_tab(wid, op));
            }
        }
        effects
    })
    .unwrap_or_default();
    if !fx.is_empty() {
        execute_effects(fx);
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_free_cstr(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` was allocated by `CString::into_raw` in `ss_linux_rust_on_create_related_tab`.
    unsafe {
        drop(CString::from_raw(ptr));
    }
}

enum PendingEvalKind {
    Js(SyncSender<Result<String, McpBackendError>>),
    Autofill(PendingMcpAutofill),
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_eval_js_done(
    req_id: u64,
    ok: c_int,
    result_or_error: *const c_char,
) {
    let text = if result_or_error.is_null() {
        String::new()
    } else {
        // SAFETY: `result_or_error` is a valid NUL-terminated C string from `bridge.c`.
        unsafe { CStr::from_ptr(result_or_error) }
            .to_string_lossy()
            .into_owned()
    };

    let pending = with_runtime_mut(|rt| {
        if let Some(tx) = rt.pending_js.remove(&req_id) {
            Some(PendingEvalKind::Js(tx))
        } else {
            rt.pending_autofill
                .remove(&req_id)
                .map(PendingEvalKind::Autofill)
        }
    })
    .flatten();

    match pending {
        Some(PendingEvalKind::Js(tx)) => {
            let res = if ok != 0 {
                Ok(text)
            } else {
                Err(McpBackendError::JsEval(text))
            };
            let _ = tx.send(res);
        }
        Some(PendingEvalKind::Autofill(entry)) => {
            let res = if ok == 0 {
                Err(McpBackendError::JsEval(text))
            } else {
                parse_autofill_report_json(&text, false, None)
                    .map(|report| McpAutofillLoginResult {
                        applied: report.applied,
                        fields: report.fields,
                        cipher_id: entry.cipher_id,
                        item_name: entry.item_name,
                        rejection_reason: report.rejection_reason,
                    })
                    .map_err(McpBackendError::from)
            };
            let _ = entry.tx.send(res);
        }
        None => {}
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_snapshot_png_done(
    req_id: u64,
    ok: c_int,
    bytes: *const u8,
    len: usize,
    error_or_null: *const c_char,
) {
    let tx = with_runtime_mut(|rt| rt.pending_png.remove(&req_id)).flatten();
    let Some(tx) = tx else {
        return;
    };
    if ok != 0 && !bytes.is_null() && len > 0 {
        // SAFETY: `bytes` points to `len` valid PNG bytes owned by `bridge.c` during this callback.
        let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
        let _ = tx.send(Ok(slice.to_vec()));
    } else {
        let msg = if error_or_null.is_null() {
            "empty PNG snapshot".to_owned()
        } else {
            // SAFETY: `error_or_null` is a valid NUL-terminated C string from `bridge.c`.
            unsafe { CStr::from_ptr(error_or_null) }
                .to_string_lossy()
                .into_owned()
        };
        let _ = tx.send(Err(McpBackendError::Screenshot(msg)));
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_snapshot_jpeg_done(
    req_id: u64,
    ok: c_int,
    bytes: *const u8,
    len: usize,
    error_or_null: *const c_char,
) {
    let tx = with_runtime_mut(|rt| rt.pending_jpeg.remove(&req_id)).flatten();
    let Some(tx) = tx else {
        return;
    };
    if ok != 0 && !bytes.is_null() && len > 0 {
        // SAFETY: `bytes` points to `len` valid JPEG bytes owned by `bridge.c` during this callback.
        let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
        let _ = tx.send(Ok(slice.to_vec()));
    } else {
        let msg = if error_or_null.is_null() {
            "empty JPEG snapshot".to_owned()
        } else {
            // SAFETY: `error_or_null` is a valid NUL-terminated C string from `bridge.c`.
            unsafe { CStr::from_ptr(error_or_null) }
                .to_string_lossy()
                .into_owned()
        };
        let _ = tx.send(Err(McpBackendError::Screenshot(msg)));
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_unix_signal(_signum: c_int) {
    // SAFETY: Main-thread exit of GLib main loop.
    unsafe {
        ss_linux_main_loop_quit();
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_workspace_data_cleared(workspace_uuid: *const c_char) {
    if workspace_uuid.is_null() {
        return;
    }
    // SAFETY: `workspace_uuid` is a valid NUL-terminated C string from `bridge.c`.
    let ws_str = unsafe { CStr::from_ptr(workspace_uuid) }.to_string_lossy();
    let Ok(ws_id) = Uuid::parse_str(&ws_str) else {
        return;
    };
    if let Some(state_dir) = with_runtime(|rt| rt.state_dir.clone()) {
        remove_workspace_storage_dir(&state_dir, ws_id);
    }
}

#[unsafe(no_mangle)]
extern "C" fn ss_linux_rust_on_timer_tick(timer_id: u64) {
    let mut completed: Option<PendingMcpNav> = None;
    let mut reschedule = false;

    with_runtime_mut(|rt| {
        let Some(entry) = rt.pending_nav.get_mut(&timer_id) else {
            return;
        };
        entry.ticks = entry.ticks.saturating_add(1);
        let tab_c = to_cstring_lossy(&entry.tab_id.to_string());
        // SAFETY: Main-thread read of WebKitWebView loading state.
        let is_loading =
            unsafe { ss_linux_webview_is_loading(entry.win_id.0, tab_c.as_ptr()) } != 0;
        if is_loading {
            entry.started_loading = true;
        }
        let timed_out = Instant::now() >= entry.deadline;
        let done = (!is_loading && (entry.started_loading || entry.ticks >= 3)) || timed_out;
        if done {
            completed = rt.pending_nav.remove(&timer_id);
        } else {
            reschedule = true;
        }
    });

    if reschedule {
        // SAFETY: Schedules next main-loop navigation poll timer.
        unsafe { ss_linux_schedule_timer(timer_id, MCP_NAV_POLL_MS) };
        return;
    }

    if let Some(entry) = completed {
        let summary = with_runtime(|rt| {
            read_mcp_page_summary(&rt.controller, entry.win_id, entry.ws_id, entry.tab_id)
        })
        .ok_or_else(|| McpBackendError::Internal("Linux runtime unavailable".into()));
        let _ = entry.tx.send(summary);
    }
}

fn finish_admin_sync_on_main(
    rules_result: Result<crate::url_clean_sync::Outcome, String>,
    workspace_result: Result<crate::workspace_sync::SyncOutcome, String>,
    tx: &SyncSender<AdminResponse>,
) {
    let mut effects = Vec::new();
    let resp = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        match ctrl.apply_admin_sync_results(rules_result, workspace_result) {
            Ok(fx) => {
                effects = fx;
                AdminResponse::ok(sync_status_json(ctrl.persisted(), true, true))
            }
            Err(err) => AdminResponse::err(err),
        }
    })
    .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(resp);
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_lines)]
extern "C" fn ss_linux_rust_on_idle_tick() {
    loop {
        let next = MAIN_QUEUE.lock().ok().and_then(|mut q| q.pop_front());
        let Some(task) = next else {
            break;
        };
        match task {
            MainTask::Mcp(req) => handle_mcp_request(req),
            MainTask::Admin { request, tx } => handle_admin_request_on_main(request, tx),
            MainTask::VaultRestoreDone { job_id, outcome } => {
                let fx = with_runtime_mut(|rt| {
                    rt.controller.finish_async_vault_restore(job_id, outcome)
                })
                .unwrap_or_default();
                if !fx.is_empty() {
                    execute_effects(fx);
                }
            }
            MainTask::VaultUnlockDone {
                job_id,
                email,
                result,
                tx,
            } => {
                let count_or_err = match &result {
                    Ok((_, _, count)) => Ok(*count),
                    Err(err) => Err(err.user_facing_message()),
                };
                let fx = with_runtime_mut(|rt| {
                    rt.controller.complete_vault_unlock(job_id, &email, result)
                })
                .unwrap_or_default();
                if !fx.is_empty() {
                    execute_effects(fx);
                }
                let resp = match count_or_err {
                    Ok(count) => AdminResponse::ok(json!({
                        "unlocked": true,
                        "item_count": count,
                    })),
                    Err(msg) => AdminResponse::err(msg),
                };
                let _ = tx.send(resp);
            }
            MainTask::VaultResyncDone {
                job_id,
                outcome,
                tx,
            } => {
                let ok_or_err = match &outcome {
                    VaultCrudWorkOutcome::Resynced(res) => match &res.result {
                        Ok(snap) => Ok(snap.items.len()),
                        Err(err) => Err(err.user_facing_message()),
                    },
                    _ => Err("unexpected vault CRUD outcome".to_owned()),
                };
                let fx =
                    with_runtime_mut(|rt| rt.controller.complete_vault_crud_job(job_id, outcome))
                        .unwrap_or_default();
                if !fx.is_empty() {
                    execute_effects(fx);
                }
                let resp = match ok_or_err {
                    Ok(count) => AdminResponse::ok(json!({ "synced": true, "item_count": count })),
                    Err(msg) => AdminResponse::err(msg),
                };
                let _ = tx.send(resp);
            }
            MainTask::SyncReady => {
                let fx = with_runtime_mut(|rt| {
                    let mut effects = rt.controller.finish_clean_sync();
                    effects.extend(rt.controller.finish_workspace_sync());
                    effects.extend(rt.controller.finish_remote_login_viewer_events());
                    effects
                })
                .unwrap_or_default();
                if !fx.is_empty() {
                    execute_effects(fx);
                }
            }
            MainTask::RemoteLoginHostedStarted {
                session_id,
                workspace_id,
            } => {
                with_runtime_mut(|rt| {
                    rt.controller
                        .register_hosted_remote_login_session(&session_id, workspace_id);
                });
            }
            MainTask::RemoteLoginHostedFinished {
                session_id,
                completed,
            } => {
                let fx = with_runtime_mut(|rt| {
                    rt.controller
                        .unregister_hosted_remote_login_session(&session_id, completed)
                })
                .unwrap_or_default();
                if !fx.is_empty() {
                    execute_effects(fx);
                }
            }
            MainTask::AdminSyncDone {
                rules_result,
                workspace_result,
                tx,
            } => finish_admin_sync_on_main(rules_result, workspace_result, &tx),
        }
    }
}

// --- LinuxMcpBackend ---

struct LinuxRemoteLoginHost;

impl RemoteLoginHost for LinuxRemoteLoginHost {
    fn sync_server_url(&self) -> Result<Option<String>, McpBackendError> {
        dispatch_mcp_request(McpRequest::SyncServerUrl)
    }

    fn resolve_workspace_id(&self, workspace_id: Option<Uuid>) -> Result<Uuid, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::RemoteLoginPageSnapshot { workspace_id, tx })
            .map(|snap| snap.workspace_id)
    }

    fn capture_page_snapshot(
        &self,
        workspace_id: Uuid,
    ) -> Result<(RemoteLoginPageSnapshot, Vec<u8>), McpBackendError> {
        let png = dispatch_mcp_request(|tx| McpRequest::CaptureScreenshotPng {
            workspace_id: Some(workspace_id),
            tx,
        })?;
        let snap = self.read_page_snapshot(workspace_id)?;
        Ok((snap, png))
    }

    fn capture_page_frame(
        &self,
        workspace_id: Uuid,
    ) -> Result<(RemoteLoginPageSnapshot, Vec<u8>, &'static str), McpBackendError> {
        let jpeg_res = dispatch_mcp_request(|tx| McpRequest::CaptureScreenshotJpeg {
            workspace_id: Some(workspace_id),
            tx,
        });
        let (bytes, media_type) = if let Ok(jpeg) = jpeg_res {
            (jpeg, "image/jpeg")
        } else {
            let png = dispatch_mcp_request(|tx| McpRequest::CaptureScreenshotPng {
                workspace_id: Some(workspace_id),
                tx,
            })?;
            (png, "image/png")
        };
        let snap = self.read_page_snapshot(workspace_id)?;
        Ok((snap, bytes, media_type))
    }

    fn dispatch_native_input(
        &self,
        workspace_id: Uuid,
        action: &RemoteInputAction,
    ) -> Result<bool, McpBackendError> {
        let cloned = action.clone();
        dispatch_mcp_request(|tx| McpRequest::DispatchNativeInput {
            workspace_id: Some(workspace_id),
            action: cloned,
            tx,
        })
    }

    fn read_page_snapshot(
        &self,
        workspace_id: Uuid,
    ) -> Result<RemoteLoginPageSnapshot, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::RemoteLoginPageSnapshot {
            workspace_id: Some(workspace_id),
            tx,
        })
    }

    fn eval_page_js(&self, workspace_id: Uuid, script: &str) -> Result<String, McpBackendError> {
        let script_body = script.to_owned();
        dispatch_mcp_request(|tx| McpRequest::EvalPageJs {
            workspace_id: Some(workspace_id),
            script_body,
            tx,
        })
    }

    fn go_back(&self, workspace_id: Uuid) -> Result<(), McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::GoBack {
            workspace_id: Some(workspace_id),
            tx,
        })
        .map(|_| ())
    }

    fn go_forward(&self, workspace_id: Uuid) -> Result<(), McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::GoForward {
            workspace_id: Some(workspace_id),
            tx,
        })
        .map(|_| ())
    }

    fn reload(&self, workspace_id: Uuid) -> Result<(), McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::Reload {
            workspace_id: Some(workspace_id),
            tx,
        })
        .map(|_| ())
    }

    fn switch_tab(&self, workspace_id: Uuid, tab_id: TabId) -> Result<(), McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::TabSwitch {
            workspace_id: Some(workspace_id),
            tab_id,
            tx,
        })
        .map(|_| ())
    }

    fn on_session_started(&self, session_id: &str, workspace_id: Uuid) {
        if DAEMON_ACTIVE.load(Ordering::Relaxed) {
            push_main_task(MainTask::RemoteLoginHostedStarted {
                session_id: session_id.to_owned(),
                workspace_id,
            });
        }
    }

    fn on_session_finished(
        &self,
        session_id: &str,
        _workspace_id: Uuid,
        status: crate::remote_login::SessionStatus,
    ) {
        if DAEMON_ACTIVE.load(Ordering::Relaxed) {
            push_main_task(MainTask::RemoteLoginHostedFinished {
                session_id: session_id.to_owned(),
                completed: status == crate::remote_login::SessionStatus::Completed,
            });
        }
    }
}

struct LinuxMcpBackend {
    remote_login: RemoteLoginManager,
}

impl LinuxMcpBackend {
    fn new() -> Self {
        Self {
            remote_login: RemoteLoginManager::new(Arc::new(LinuxRemoteLoginHost)),
        }
    }
}

fn dispatch_mcp_request<T>(
    build: impl FnOnce(SyncSender<Result<T, McpBackendError>>) -> McpRequest,
) -> Result<T, McpBackendError> {
    let (tx, rx) = mpsc::sync_channel(1);
    push_main_task(MainTask::Mcp(build(tx)));
    rx.recv_timeout(MCP_REQUEST_TIMEOUT)
        .map_err(|err| match err {
            mpsc::RecvTimeoutError::Timeout => {
                McpBackendError::Timeout("main-thread MCP request timed out".into())
            }
            mpsc::RecvTimeoutError::Disconnected => {
                McpBackendError::Internal("Linux runtime shut down during MCP request".into())
            }
        })?
}

impl McpBrowserBackend for LinuxMcpBackend {
    fn workspace_list(&self) -> Result<McpWorkspaceList, McpBackendError> {
        dispatch_mcp_request(McpRequest::WorkspaceList)
    }

    fn workspace_select(
        &self,
        workspace_id_or_name: &str,
    ) -> Result<McpWorkspaceInfo, McpBackendError> {
        let workspace = workspace_id_or_name.to_owned();
        dispatch_mcp_request(|tx| McpRequest::WorkspaceSelect { workspace, tx })
    }

    fn workspace_create(
        &self,
        name: &str,
        preferred_vault_folder: Option<String>,
    ) -> Result<McpWorkspaceInfo, McpBackendError> {
        let name = name.to_owned();
        dispatch_mcp_request(|tx| McpRequest::WorkspaceCreate {
            name,
            preferred_vault_folder,
            tx,
        })
    }

    fn tab_list(&self, workspace_id: Option<Uuid>) -> Result<McpTabList, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::TabList { workspace_id, tx })
    }

    fn tab_new(
        &self,
        workspace_id: Option<Uuid>,
        url: Option<&str>,
    ) -> Result<McpTabInfo, McpBackendError> {
        let url = url.map(str::to_owned);
        dispatch_mcp_request(|tx| McpRequest::TabNew {
            workspace_id,
            url,
            tx,
        })
    }

    fn tab_switch(
        &self,
        workspace_id: Option<Uuid>,
        tab_id: TabId,
    ) -> Result<McpTabInfo, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::TabSwitch {
            workspace_id,
            tab_id,
            tx,
        })
    }

    fn tab_close(
        &self,
        workspace_id: Option<Uuid>,
        tab_id: TabId,
    ) -> Result<McpTabCloseResult, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::TabClose {
            workspace_id,
            tab_id,
            tx,
        })
    }

    fn navigate(
        &self,
        workspace_id: Option<Uuid>,
        url: &str,
        wait_until: Option<&str>,
    ) -> Result<McpPageSummary, McpBackendError> {
        let url = url.to_owned();
        let wait_until = wait_until.map(str::to_owned);
        dispatch_mcp_request(|tx| McpRequest::Navigate {
            workspace_id,
            url,
            wait_until,
            tx,
        })
    }

    fn go_back(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::GoBack { workspace_id, tx })
    }

    fn go_forward(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::GoForward { workspace_id, tx })
    }

    fn reload(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::Reload { workspace_id, tx })
    }

    fn clean_url(
        &self,
        workspace_id: Option<Uuid>,
        url: Option<&str>,
    ) -> Result<McpCleanUrlResult, McpBackendError> {
        let url = url.map(str::to_owned);
        dispatch_mcp_request(|tx| McpRequest::CleanUrl {
            workspace_id,
            url,
            tx,
        })
    }

    fn eval_page_js(
        &self,
        workspace_id: Option<Uuid>,
        script_body: &str,
    ) -> Result<String, McpBackendError> {
        let script_body = script_body.to_owned();
        dispatch_mcp_request(|tx| McpRequest::EvalPageJs {
            workspace_id,
            script_body,
            tx,
        })
    }

    fn capture_screenshot_png(
        &self,
        workspace_id: Option<Uuid>,
    ) -> Result<Vec<u8>, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::CaptureScreenshotPng { workspace_id, tx })
    }

    fn vault_status(&self) -> Result<McpVaultStatus, McpBackendError> {
        dispatch_mcp_request(McpRequest::VaultStatus)
    }

    fn list_login_candidates(
        &self,
        workspace_id: Option<Uuid>,
    ) -> Result<Vec<McpLoginCandidateSummary>, McpBackendError> {
        dispatch_mcp_request(|tx| McpRequest::ListLoginCandidates { workspace_id, tx })
    }

    fn autofill_login(
        &self,
        workspace_id: Option<Uuid>,
        cipher_id: Option<&str>,
    ) -> Result<McpAutofillLoginResult, McpBackendError> {
        let cipher_id = cipher_id.map(str::to_owned);
        dispatch_mcp_request(|tx| McpRequest::AutofillLogin {
            workspace_id,
            cipher_id,
            tx,
        })
    }

    fn request_remote_login(
        &self,
        workspace_id: Option<Uuid>,
        reason: Option<&str>,
    ) -> Result<McpRemoteLoginRequestResult, McpBackendError> {
        self.remote_login.request_remote_login(workspace_id, reason)
    }

    fn remote_login_status(
        &self,
        session_id: Option<&str>,
        workspace_id: Option<Uuid>,
    ) -> Result<McpRemoteLoginStatusResult, McpBackendError> {
        self.remote_login
            .remote_login_status(session_id, workspace_id)
    }

    fn wait_remote_login(
        &self,
        session_id: &str,
        timeout_ms: u64,
    ) -> Result<McpRemoteLoginWaitResult, McpBackendError> {
        self.remote_login.wait_remote_login(session_id, timeout_ms)
    }

    fn cancel_remote_login(
        &self,
        session_id: &str,
    ) -> Result<McpRemoteLoginCancelResult, McpBackendError> {
        self.remote_login.cancel_remote_login(session_id)
    }
}

fn mcp_runtime_unavailable<T>() -> Result<T, McpBackendError> {
    Err(McpBackendError::Internal(
        "Linux runtime unavailable".into(),
    ))
}

fn mcp_workspace_info(
    ctrl: &AppController,
    ws_id: Uuid,
    active_ws_id: Option<Uuid>,
) -> Option<McpWorkspaceInfo> {
    let ws = ctrl.persisted().registry.workspace(ws_id)?;
    let bound_win = ctrl
        .open_window_ids()
        .into_iter()
        .find(|&w| ctrl.persisted().registry.workspace_for_window(w) == Some(ws_id));
    let active_tab_id = bound_win
        .and_then(|w| ctrl.active_tab_id(w))
        .unwrap_or_else(|| ws.tabs().active_tab_id());
    Some(McpWorkspaceInfo {
        id: ws.id(),
        name: ws.name().to_owned(),
        preferred_vault_folder: ws.preferred_vault_folder().map(str::to_owned),
        tab_count: ws.tabs().tabs().len(),
        active_tab_id,
        is_active: Some(ws.id()) == active_ws_id,
    })
}

fn mcp_active_workspace_id(ctrl: &AppController) -> Option<Uuid> {
    let first_win_ws = ctrl
        .open_window_ids()
        .into_iter()
        .find_map(|w| ctrl.persisted().registry.workspace_for_window(w))
        .filter(|&ws_id| {
            ctrl.persisted()
                .registry
                .workspace(ws_id)
                .is_some_and(Workspace::is_mcp_allowed)
        });
    first_win_ws.or_else(|| {
        ctrl.persisted()
            .registry
            .workspaces()
            .iter()
            .find(|ws| ws.is_mcp_allowed())
            .map(Workspace::id)
    })
}

fn resolve_mcp_window_and_workspace(
    ctrl: &mut AppController,
    workspace_id: Option<Uuid>,
) -> Result<(WindowId, Uuid, Vec<PlatformEffect>), McpBackendError> {
    let ws_id = match workspace_id {
        Some(id) => {
            let ws = ctrl
                .persisted()
                .registry
                .workspace(id)
                .ok_or_else(|| McpBackendError::WorkspaceNotFound(id.to_string()))?;
            if !ws.is_mcp_allowed() {
                return Err(McpBackendError::WorkspaceNotAllowed(ws.name().to_owned()));
            }
            id
        }
        None => mcp_active_workspace_id(ctrl).ok_or_else(|| {
            McpBackendError::WorkspaceNotAllowed("no MCP-allowed workspace is available".into())
        })?,
    };

    let open_wins = ctrl.open_window_ids();
    if let Some(win) = open_wins
        .iter()
        .copied()
        .find(|&w| ctrl.persisted().registry.workspace_for_window(w) == Some(ws_id))
    {
        return Ok((win, ws_id, Vec::new()));
    }
    let Some(&first_win) = open_wins.first() else {
        return Err(McpBackendError::Internal(
            "no open virtual window available".into(),
        ));
    };
    let effects = ctrl.select_workspace_from_sheet(first_win, ws_id);
    Ok((first_win, ws_id, effects))
}

fn read_mcp_page_summary(
    ctrl: &AppController,
    win_id: WindowId,
    ws_id: Uuid,
    tab_id: TabId,
) -> McpPageSummary {
    let tab_c = to_cstring_lossy(&tab_id.to_string());
    // SAFETY: Main-thread read of committed live URL from `SSTabEntry`.
    let live_url =
        take_owned_cstring(unsafe { ss_linux_webview_live_url_copy(win_id.0, tab_c.as_ptr()) });
    let (stored_url, title) = ctrl
        .persisted()
        .registry
        .workspace(ws_id)
        .and_then(|ws| ws.tabs().tabs().iter().find(|t| t.id == tab_id))
        .map_or_else(
            || (String::new(), String::new()),
            |t| (t.url.clone(), t.title.clone()),
        );
    McpPageSummary {
        workspace_id: ws_id,
        tab_id,
        url: live_url.unwrap_or(stored_url),
        title,
    }
}

fn mcp_tab_info_from_controller(
    ctrl: &AppController,
    ws_id: Uuid,
    active_tab_id: TabId,
    tab_id: TabId,
) -> Result<McpTabInfo, McpBackendError> {
    let ws = ctrl
        .persisted()
        .registry
        .workspace(ws_id)
        .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))?;
    let tab = ws
        .tabs()
        .tabs()
        .iter()
        .find(|t| t.id == tab_id)
        .ok_or_else(|| McpBackendError::TabNotFound(tab_id.to_string()))?;
    Ok(McpTabInfo {
        id: tab.id,
        workspace_id: ws_id,
        url: tab.url.clone(),
        title: tab.title.clone(),
        is_active: tab.id == active_tab_id,
        pinned: tab.pinned,
    })
}

fn schedule_mcp_nav_wait(
    win_id: WindowId,
    ws_id: Uuid,
    tab_id: TabId,
    tx: SyncSender<Result<McpPageSummary, McpBackendError>>,
) {
    let req_id = next_req_id();
    let _ = with_runtime_mut(|rt| {
        rt.pending_nav.insert(
            req_id,
            PendingMcpNav {
                win_id,
                ws_id,
                tab_id,
                deadline: Instant::now() + MCP_NAV_WAIT_TIMEOUT,
                started_loading: false,
                ticks: 0,
                tx,
            },
        );
    });
    // SAFETY: Main-thread GLib timer scheduling.
    unsafe { ss_linux_schedule_timer(req_id, MCP_NAV_POLL_MS) };
}

fn handle_mcp_request(req: McpRequest) {
    match req {
        McpRequest::WorkspaceList(_)
        | McpRequest::WorkspaceSelect { .. }
        | McpRequest::WorkspaceCreate { .. } => handle_mcp_workspace_request(req),
        McpRequest::TabList { .. }
        | McpRequest::TabNew { .. }
        | McpRequest::TabSwitch { .. }
        | McpRequest::TabClose { .. } => handle_mcp_tab_request(req),
        McpRequest::Navigate { .. }
        | McpRequest::GoBack { .. }
        | McpRequest::GoForward { .. }
        | McpRequest::Reload { .. } => handle_mcp_nav_request(req),
        McpRequest::CleanUrl { .. }
        | McpRequest::EvalPageJs { .. }
        | McpRequest::CaptureScreenshotPng { .. }
        | McpRequest::CaptureScreenshotJpeg { .. }
        | McpRequest::DispatchNativeInput { .. }
        | McpRequest::VaultStatus(_)
        | McpRequest::ListLoginCandidates { .. }
        | McpRequest::AutofillLogin { .. }
        | McpRequest::SyncServerUrl(_)
        | McpRequest::RemoteLoginPageSnapshot { .. } => handle_mcp_page_and_vault_request(req),
    }
}

fn handle_mcp_workspace_request(req: McpRequest) {
    match req {
        McpRequest::WorkspaceList(tx) => {
            let res = with_runtime(|rt| {
                let ctrl = &rt.controller;
                let active_ws_id = mcp_active_workspace_id(ctrl);
                let workspaces = ctrl
                    .persisted()
                    .registry
                    .workspaces()
                    .iter()
                    .filter(|ws| ws.is_mcp_allowed())
                    .filter_map(|ws| mcp_workspace_info(ctrl, ws.id(), active_ws_id))
                    .collect();
                McpWorkspaceList {
                    active_workspace_id: active_ws_id,
                    workspaces,
                }
            })
            .ok_or_else(|| McpBackendError::Internal("Linux runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::WorkspaceSelect { workspace, tx } => {
            let mut effects = Vec::new();
            let res = with_runtime_mut(|rt| {
                let ctrl = &mut rt.controller;
                let target_ws_id = resolve_workspace_id_by_target(ctrl, &workspace)
                    .ok_or_else(|| McpBackendError::WorkspaceNotFound(workspace.clone()))?;
                let (_, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, Some(target_ws_id))?;
                effects = fx;
                mcp_workspace_info(ctrl, ws_id, Some(ws_id))
                    .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))
            })
            .unwrap_or_else(mcp_runtime_unavailable);
            if !effects.is_empty() {
                execute_effects(effects);
            }
            let _ = tx.send(res);
        }
        McpRequest::WorkspaceCreate {
            name,
            preferred_vault_folder,
            tx,
        } => {
            let mut effects = Vec::new();
            let res = with_runtime_mut(|rt| {
                let ctrl = &mut rt.controller;
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Err(McpBackendError::InvalidArgument(
                        "workspace name must not be empty".into(),
                    ));
                }
                let Some(win) = ctrl.open_window_ids().into_iter().next() else {
                    return Err(McpBackendError::Internal(
                        "no open virtual window available".into(),
                    ));
                };
                let before_count = ctrl.persisted().registry.workspaces().len();
                let fx = ctrl.create_and_open_workspace(win, trimmed, preferred_vault_folder);
                if ctrl.persisted().registry.workspaces().len() <= before_count {
                    return Err(McpBackendError::InvalidArgument(format!(
                        "failed to create workspace '{trimmed}'"
                    )));
                }
                effects = fx;
                let ws_id = ctrl
                    .persisted()
                    .registry
                    .workspace_for_window(win)
                    .ok_or_else(|| McpBackendError::Internal("created workspace missing".into()))?;
                mcp_workspace_info(ctrl, ws_id, Some(ws_id))
                    .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))
            })
            .unwrap_or_else(mcp_runtime_unavailable);
            if !effects.is_empty() {
                execute_effects(effects);
            }
            let _ = tx.send(res);
        }
        _ => {}
    }
}

fn handle_mcp_tab_list(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<McpTabList, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let ws = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))?;
        let active_tab_id = ctrl
            .active_tab_id(win)
            .unwrap_or_else(|| ws.tabs().active_tab_id());
        let tabs = ws
            .tabs()
            .tabs()
            .iter()
            .map(|t| McpTabInfo {
                id: t.id,
                workspace_id: ws_id,
                url: t.url.clone(),
                title: t.title.clone(),
                is_active: t.id == active_tab_id,
                pinned: t.pinned,
            })
            .collect();
        Ok(McpTabList {
            workspace_id: ws_id,
            active_tab_id,
            tabs,
        })
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn handle_mcp_tab_new(
    workspace_id: Option<Uuid>,
    url: Option<&str>,
    tx: &SyncSender<Result<McpTabInfo, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        if let Some(raw) = url
            && !raw.trim().is_empty()
        {
            crate::url_input::normalize_user_input_with_search(
                raw,
                &ctrl.persisted().effective_search_template(),
            )
            .map_err(|err| McpBackendError::InvalidArgument(err.to_string()))?;
        }
        let (win, ws_id, mut fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        fx.extend(ctrl.open_new_tab(win, url));
        effects = fx;
        let active_tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::Internal("new tab missing".into()))?;
        mcp_tab_info_from_controller(ctrl, ws_id, active_tab_id, active_tab_id)
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn handle_mcp_tab_switch(
    workspace_id: Option<Uuid>,
    tab_id: TabId,
    tx: &SyncSender<Result<McpTabInfo, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, mut fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        let exists = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .is_some_and(|ws| ws.tabs().tabs().iter().any(|t| t.id == tab_id));
        if !exists {
            return Err(McpBackendError::TabNotFound(tab_id.to_string()));
        }
        fx.extend(ctrl.select_tab(win, tab_id));
        effects = fx;
        mcp_tab_info_from_controller(ctrl, ws_id, tab_id, tab_id)
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn handle_mcp_tab_close(
    workspace_id: Option<Uuid>,
    tab_id: TabId,
    tx: &SyncSender<Result<McpTabCloseResult, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, mut fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        let exists = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .is_some_and(|ws| ws.tabs().tabs().iter().any(|t| t.id == tab_id));
        if !exists {
            return Err(McpBackendError::TabNotFound(tab_id.to_string()));
        }
        fx.extend(ctrl.close_tab(win, tab_id));
        effects = fx;
        let ws = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))?;
        let active_tab_id = ctrl
            .active_tab_id(win)
            .unwrap_or_else(|| ws.tabs().active_tab_id());
        Ok(McpTabCloseResult {
            workspace_id: ws_id,
            closed_tab_id: tab_id,
            active_tab_id,
            remaining_tabs: ws.tabs().tabs().len(),
        })
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn handle_mcp_tab_request(req: McpRequest) {
    match req {
        McpRequest::TabList { workspace_id, tx } => handle_mcp_tab_list(workspace_id, &tx),
        McpRequest::TabNew {
            workspace_id,
            url,
            tx,
        } => handle_mcp_tab_new(workspace_id, url.as_deref(), &tx),
        McpRequest::TabSwitch {
            workspace_id,
            tab_id,
            tx,
        } => handle_mcp_tab_switch(workspace_id, tab_id, &tx),
        McpRequest::TabClose {
            workspace_id,
            tab_id,
            tx,
        } => handle_mcp_tab_close(workspace_id, tab_id, &tx),
        _ => {}
    }
}

fn handle_mcp_nav_request(req: McpRequest) {
    enum NavKind {
        Url(String, Option<String>),
        Back,
        Forward,
        Reload,
    }
    let (workspace_id, kind, tx) = match req {
        McpRequest::Navigate {
            workspace_id,
            url,
            wait_until,
            tx,
        } => (workspace_id, NavKind::Url(url, wait_until), tx),
        McpRequest::GoBack { workspace_id, tx } => (workspace_id, NavKind::Back, tx),
        McpRequest::GoForward { workspace_id, tx } => (workspace_id, NavKind::Forward, tx),
        McpRequest::Reload { workspace_id, tx } => (workspace_id, NavKind::Reload, tx),
        _ => return,
    };

    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, mut fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        let tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        let (nav_fx, should_wait) = match &kind {
            NavKind::Url(raw_url, wait_until) => {
                if raw_url.trim().is_empty() {
                    return Err(McpBackendError::InvalidArgument(
                        "url must not be empty".into(),
                    ));
                }
                crate::url_input::normalize_user_input_with_search(
                    raw_url,
                    &ctrl.persisted().effective_search_template(),
                )
                .map_err(|err| McpBackendError::InvalidArgument(err.to_string()))?;
                let wait = !matches!(wait_until.as_deref(), Some("none"));
                (ctrl.submit_address_bar(win, raw_url), wait)
            }
            NavKind::Back => {
                let n = ctrl.navigate_back(win);
                let w = !n.is_empty();
                (n, w)
            }
            NavKind::Forward => {
                let n = ctrl.navigate_forward(win);
                let w = !n.is_empty();
                (n, w)
            }
            NavKind::Reload => {
                let n = ctrl.reload_tab(win, tab_id);
                let w = !n.is_empty();
                (n, w)
            }
        };
        fx.extend(nav_fx);
        effects = fx;
        Ok((win, ws_id, tab_id, should_wait))
    })
    .unwrap_or_else(mcp_runtime_unavailable);

    if !effects.is_empty() {
        execute_effects(effects);
    }

    match prep {
        Ok((win, ws_id, tab_id, true)) => schedule_mcp_nav_wait(win, ws_id, tab_id, tx),
        Ok((win, ws_id, tab_id, false)) => {
            let summary =
                with_runtime(|rt| read_mcp_page_summary(&rt.controller, win, ws_id, tab_id))
                    .ok_or_else(|| McpBackendError::Internal("Linux runtime unavailable".into()));
            let _ = tx.send(summary);
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

fn handle_mcp_page_and_vault_request(req: McpRequest) {
    match req {
        McpRequest::CleanUrl {
            workspace_id,
            url,
            tx,
        } => {
            let mut effects = Vec::new();
            let res = with_runtime_mut(|rt| {
                let ctrl = &mut rt.controller;
                let original_url = if let Some(raw) = url {
                    raw
                } else {
                    let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
                    effects = fx;
                    let tab_id = ctrl
                        .active_tab_id(win)
                        .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
                    read_mcp_page_summary(ctrl, win, ws_id, tab_id).url
                };
                let cleaned_url = ctrl.preview_url(&original_url);
                let changed = cleaned_url != original_url;
                Ok(McpCleanUrlResult {
                    original_url,
                    cleaned_url,
                    changed,
                })
            })
            .unwrap_or_else(mcp_runtime_unavailable);
            if !effects.is_empty() {
                execute_effects(effects);
            }
            let _ = tx.send(res);
        }
        McpRequest::EvalPageJs {
            workspace_id,
            script_body,
            tx,
        } => handle_mcp_eval_js(workspace_id, &script_body, tx),
        McpRequest::CaptureScreenshotPng { workspace_id, tx } => {
            handle_mcp_capture_png(workspace_id, tx);
        }
        McpRequest::CaptureScreenshotJpeg { workspace_id, tx } => {
            handle_mcp_capture_jpeg(workspace_id, tx);
        }
        McpRequest::DispatchNativeInput {
            workspace_id,
            action,
            tx,
        } => {
            handle_mcp_dispatch_native_input(workspace_id, &action, &tx);
        }
        McpRequest::VaultStatus(tx) => {
            let res = with_runtime(|rt| McpVaultStatus {
                unlocked: rt.controller.vault().is_unlocked(),
                allowed_folders: rt.controller.persisted().mcp_allowed_vault_folders.clone(),
            })
            .ok_or_else(|| McpBackendError::Internal("Linux runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::ListLoginCandidates { workspace_id, tx } => {
            handle_mcp_list_login_candidates(workspace_id, &tx);
        }
        McpRequest::AutofillLogin {
            workspace_id,
            cipher_id,
            tx,
        } => handle_mcp_autofill_login(workspace_id, cipher_id.as_deref(), tx),
        McpRequest::SyncServerUrl(tx) => {
            let res = with_runtime(|rt| rt.controller.persisted().url_clean_sync_url.clone())
                .ok_or_else(|| McpBackendError::Internal("Linux runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::RemoteLoginPageSnapshot { workspace_id, tx } => {
            handle_mcp_remote_login_snapshot(workspace_id, &tx);
        }
        _ => {}
    }
}

fn handle_mcp_remote_login_snapshot(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<RemoteLoginPageSnapshot, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        let summary = read_mcp_page_summary(ctrl, win, ws_id, tab_id);
        let ws = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))?;
        let tabs = ws
            .tabs()
            .tabs()
            .iter()
            .map(|t| RemoteTabSummary {
                id: t.id.to_string(),
                url: if t.id == tab_id {
                    summary.url.clone()
                } else {
                    t.url.clone()
                },
                title: if t.id == tab_id {
                    summary.title.clone()
                } else {
                    t.title.clone()
                },
                is_active: t.id == tab_id,
            })
            .collect();
        Ok(RemoteLoginPageSnapshot {
            workspace_id: ws_id,
            workspace_name: ws.name().to_owned(),
            tab_id,
            url: summary.url,
            title: summary.title,
            tabs,
        })
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn handle_mcp_eval_js(
    workspace_id: Option<Uuid>,
    script_body: &str,
    tx: SyncSender<Result<String, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(&mut rt.controller, workspace_id)?;
        effects = fx;
        let tab_id = rt
            .controller
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        Ok((win, tab_id))
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    match prep {
        Ok((win, tab_id)) => {
            let req_id = next_req_id();
            let _ = with_runtime_mut(|rt| rt.pending_js.insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            let js_c = to_cstring_lossy(script_body);
            // SAFETY: Main-thread async JS evaluation; completion invokes `ss_linux_rust_on_eval_js_done`.
            unsafe {
                ss_linux_webview_eval_js_async(req_id, win.0, tab_c.as_ptr(), js_c.as_ptr());
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

fn handle_mcp_capture_png(
    workspace_id: Option<Uuid>,
    tx: SyncSender<Result<Vec<u8>, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(&mut rt.controller, workspace_id)?;
        effects = fx;
        let tab_id = rt
            .controller
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        Ok((win, tab_id))
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    match prep {
        Ok((win, tab_id)) => {
            let req_id = next_req_id();
            let _ = with_runtime_mut(|rt| rt.pending_png.insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread async WebKit snapshot; completion invokes `ss_linux_rust_on_snapshot_png_done`.
            unsafe {
                ss_linux_webview_snapshot_png_async(req_id, win.0, tab_c.as_ptr());
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

fn handle_mcp_capture_jpeg(
    workspace_id: Option<Uuid>,
    tx: SyncSender<Result<Vec<u8>, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(&mut rt.controller, workspace_id)?;
        effects = fx;
        let tab_id = rt
            .controller
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        Ok((win, tab_id))
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    match prep {
        Ok((win, tab_id)) => {
            let req_id = next_req_id();
            let _ = with_runtime_mut(|rt| rt.pending_jpeg.insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread async WebKit snapshot; completion invokes `ss_linux_rust_on_snapshot_jpeg_done`.
            unsafe {
                ss_linux_webview_snapshot_jpeg_async(req_id, win.0, tab_c.as_ptr());
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

const fn linux_mouse_button_code(button: MouseButton) -> c_int {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
    }
}

fn dispatch_gdk_input_for_tab(win: WindowId, tab_id: TabId, action: &RemoteInputAction) -> bool {
    let tab_c = to_cstring_lossy(&tab_id.to_string());
    match action {
        RemoteInputAction::PointerMove { x, y } => {
            // SAFETY: Main-thread native GDK motion event dispatch.
            unsafe { ss_linux_webview_mouse_event(win.0, tab_c.as_ptr(), 0, *x, *y, 0) != 0 }
        }
        RemoteInputAction::PointerDown { x, y, button } => {
            // SAFETY: Main-thread native GDK button-press event dispatch.
            unsafe {
                ss_linux_webview_mouse_event(
                    win.0,
                    tab_c.as_ptr(),
                    1,
                    *x,
                    *y,
                    linux_mouse_button_code(*button),
                ) != 0
            }
        }
        RemoteInputAction::PointerUp { x, y, button } => {
            // SAFETY: Main-thread native GDK button-release event dispatch.
            unsafe {
                ss_linux_webview_mouse_event(
                    win.0,
                    tab_c.as_ptr(),
                    2,
                    *x,
                    *y,
                    linux_mouse_button_code(*button),
                ) != 0
            }
        }
        RemoteInputAction::Click { x, y, button } => {
            // SAFETY: Main-thread native GDK click (motion+press+release) dispatch.
            unsafe {
                ss_linux_webview_mouse_event(
                    win.0,
                    tab_c.as_ptr(),
                    3,
                    *x,
                    *y,
                    linux_mouse_button_code(*button),
                ) != 0
            }
        }
        RemoteInputAction::Wheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            // SAFETY: Main-thread native GDK smooth scroll event dispatch.
            unsafe {
                ss_linux_webview_wheel_event(win.0, tab_c.as_ptr(), *x, *y, *delta_x, *delta_y) != 0
            }
        }
        RemoteInputAction::Key {
            key,
            shift,
            ctrl,
            alt,
            meta,
        } => {
            let key_c = to_cstring_lossy(key);
            // SAFETY: Main-thread native GDK key press/release event dispatch.
            unsafe {
                ss_linux_webview_key_event(
                    win.0,
                    tab_c.as_ptr(),
                    key_c.as_ptr(),
                    c_int::from(*shift),
                    c_int::from(*ctrl),
                    c_int::from(*alt),
                    c_int::from(*meta),
                ) != 0
            }
        }
        _ => false,
    }
}

fn handle_mcp_dispatch_native_input(
    workspace_id: Option<Uuid>,
    action: &RemoteInputAction,
    tx: &SyncSender<Result<bool, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(&mut rt.controller, workspace_id)?;
        effects = fx;
        let tab_id = rt
            .controller
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        Ok((win, tab_id))
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let res = prep.map(|(win, tab_id)| dispatch_gdk_input_for_tab(win, tab_id, action));
    let _ = tx.send(res);
}

fn handle_mcp_list_login_candidates(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<Vec<McpLoginCandidateSummary>, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        let live_url = read_mcp_page_summary(ctrl, win, ws_id, tab_id).url;
        if !live_url.starts_with("http://") && !live_url.starts_with("https://") {
            return Err(McpBackendError::NonHttpPage(live_url));
        }
        let preferred = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .and_then(|ws| ws.preferred_vault_folder())
            .map(str::to_owned);
        let allowed = ctrl.persisted().mcp_allowed_vault_folders.clone();
        ctrl.vault()
            .mcp_candidates_for_url(&live_url, preferred.as_deref(), &allowed)
            .map_err(McpBackendError::from)
    })
    .unwrap_or_else(mcp_runtime_unavailable);
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(res);
}

fn build_zeroizing_autofill_script(
    expected_origin: &str,
    username: Option<&str>,
    password: Option<&str>,
    totp: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, McpBackendError> {
    let origin_json = serde_json::to_string(expected_origin)
        .map_err(|e| McpBackendError::Internal(format!("origin JSON encode failed: {e}")))?;
    let user_json = Zeroizing::new(match username {
        Some(u) => serde_json::to_string(u)
            .map_err(|e| McpBackendError::Internal(format!("username JSON encode failed: {e}")))?,
        None => "null".to_owned(),
    });
    let pass_json = Zeroizing::new(match password {
        Some(p) => serde_json::to_string(p)
            .map_err(|e| McpBackendError::Internal(format!("password JSON encode failed: {e}")))?,
        None => "null".to_owned(),
    });
    let totp_json = Zeroizing::new(match totp {
        Some(t) => serde_json::to_string(t)
            .map_err(|e| McpBackendError::Internal(format!("totp JSON encode failed: {e}")))?,
        None => "null".to_owned(),
    });
    let mut script = Zeroizing::new(format!(
        "(function(expectedOrigin, username, password, totp) {{\n{}\n}})({}, {}, {}, {})",
        autofill_function_body(),
        origin_json,
        *user_json,
        *pass_json,
        *totp_json
    ));
    let mut bytes = Zeroizing::new(script.as_bytes().to_vec());
    bytes.retain(|&b| b != 0);
    bytes.push(0);
    script.clear();
    Ok(bytes)
}

fn handle_mcp_autofill_login(
    workspace_id: Option<Uuid>,
    cipher_id: Option<&str>,
    tx: SyncSender<Result<McpAutofillLoginResult, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        let tab_c = to_cstring_lossy(&tab_id.to_string());
        // SAFETY: Main-thread read of committed live URL from `SSTabEntry`.
        let live_url =
            take_owned_cstring(unsafe { ss_linux_webview_live_url_copy(win.0, tab_c.as_ptr()) })
                .unwrap_or_default();
        if !live_url.starts_with("http://") && !live_url.starts_with("https://") {
            return Err(McpBackendError::NonHttpPage(live_url));
        }
        let preferred = ctrl
            .persisted()
            .registry
            .workspace(ws_id)
            .and_then(|ws| ws.preferred_vault_folder())
            .map(str::to_owned);
        let allowed = ctrl.persisted().mcp_allowed_vault_folders.clone();
        let target = ctrl.vault().verify_mcp_autofill_target(
            cipher_id,
            &live_url,
            preferred.as_deref(),
            &allowed,
        )?;
        let target_cipher_id = target.cipher_id.clone();
        let target_item_name = target.name.clone();
        let payload = prepare_autofill_for_webview(
            ctrl.vault(),
            &target_cipher_id,
            &live_url,
            Some(unix_now_secs()),
        )?;
        Ok((win, tab_id, target_cipher_id, target_item_name, payload))
    })
    .unwrap_or_else(mcp_runtime_unavailable);

    if !effects.is_empty() {
        execute_effects(effects);
    }

    match prep {
        Ok((win, tab_id, target_cipher_id, target_item_name, payload)) => {
            let script_bytes = match build_zeroizing_autofill_script(
                &payload.expected_origin.to_string(),
                payload.username.as_ref().map(SecretString::expose_secret),
                payload.password.as_ref().map(SecretString::expose_secret),
                payload.totp.as_ref().map(|t| t.code.as_str()),
            ) {
                Ok(b) => b,
                Err(err) => {
                    let _ = tx.send(Err(err));
                    return;
                }
            };
            let req_id = next_req_id();
            let _ = with_runtime_mut(|rt| {
                rt.pending_autofill.insert(
                    req_id,
                    PendingMcpAutofill {
                        cipher_id: target_cipher_id,
                        item_name: target_item_name,
                        tx,
                    },
                );
            });
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: `script_bytes` is NUL-terminated and remains valid for the synchronous WebKit setup call;
            // `Zeroizing` wipes the buffer immediately upon drop.
            unsafe {
                ss_linux_webview_eval_js_async(
                    req_id,
                    win.0,
                    tab_c.as_ptr(),
                    script_bytes.as_ptr().cast::<c_char>(),
                );
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

// --- Admin socket handlers (GLib main thread) ---

fn resolve_workspace_id_by_target(ctrl: &AppController, target: &str) -> Option<Uuid> {
    let trimmed = target.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return ctrl.persisted().registry.workspace(uuid).map(Workspace::id);
    }
    ctrl.persisted()
        .registry
        .workspaces()
        .iter()
        .find(|ws| ws.name() == trimmed)
        .map(Workspace::id)
}

fn workspaces_json_list(ctrl: &AppController) -> Vec<Value> {
    ctrl.persisted()
        .registry
        .workspaces()
        .iter()
        .map(|ws| {
            json!({
                "id": ws.id(),
                "name": ws.name(),
                "preferred_vault_folder": ws.preferred_vault_folder(),
                "mcp_allowed": ws.is_mcp_allowed(),
                "tab_count": ws.tabs().tabs().len(),
            })
        })
        .collect()
}

fn handle_admin_vault_unlock(
    email: String,
    mode: &str,
    server_url: Option<String>,
    password: String,
    two_factor_code: Option<String>,
    tx: SyncSender<AdminResponse>,
) {
    let password = Zeroizing::new(password);
    let mut effects = Vec::new();
    let started = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let Some(win) = ctrl.open_window_ids().into_iter().next() else {
            return Err("no open virtual window available".to_owned());
        };
        let conn_mode = match mode {
            "us" => VaultConnectionMode::Us,
            "eu" => VaultConnectionMode::Eu,
            "custom" => VaultConnectionMode::Custom,
            _ => VaultConnectionMode::from_persisted(ctrl.persisted()),
        };
        let effective_server =
            server_url.unwrap_or_else(|| ctrl.persisted().effective_server_url().to_owned());
        match ctrl.begin_vault_unlock_with_mode(win, conn_mode, &effective_server, &email, password)
        {
            Ok((job_id, client, effective_pw, fx)) => {
                effects = fx;
                Ok((job_id, client, effective_pw))
            }
            Err(fx) => {
                effects = fx;
                Err(
                    "failed to start Bitwarden unlock (check email, server URL, or existing unlock job)"
                        .to_owned(),
                )
            }
        }
    })
    .unwrap_or_else(|| Err("Linux runtime unavailable".to_owned()));
    if !effects.is_empty() {
        execute_effects(effects);
    }
    match started {
        Ok((job_id, client, effective_pw)) => {
            thread::spawn(move || {
                let result = AppController::execute_vault_unlock_work(
                    &client,
                    &email,
                    effective_pw,
                    two_factor_code.as_deref(),
                );
                push_main_task(MainTask::VaultUnlockDone {
                    job_id,
                    email,
                    result,
                    tx,
                });
            });
        }
        Err(msg) => {
            let _ = tx.send(AdminResponse::err(msg));
        }
    }
}

fn handle_admin_vault_sync(tx: SyncSender<AdminResponse>) {
    let mut effects = Vec::new();
    let started = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let Some(win) = ctrl.open_window_ids().into_iter().next() else {
            return Err("no open virtual window available".to_owned());
        };
        match ctrl.begin_vault_resync(win) {
            Ok((job_id, client, ctx, work, fx)) => {
                effects = fx;
                Ok((job_id, client, ctx, work))
            }
            Err(fx) => {
                effects = fx;
                Err("vault must be unlocked before syncing".to_owned())
            }
        }
    })
    .unwrap_or_else(|| Err("Linux runtime unavailable".to_owned()));
    if !effects.is_empty() {
        execute_effects(effects);
    }
    match started {
        Ok((job_id, client, ctx, work)) => {
            thread::spawn(move || {
                let outcome = AppController::execute_vault_crud_work(&client, &ctx, work);
                push_main_task(MainTask::VaultResyncDone {
                    job_id,
                    outcome,
                    tx,
                });
            });
        }
        Err(msg) => {
            let _ = tx.send(AdminResponse::err(msg));
        }
    }
}

fn handle_admin_workspace_mutation(request: AdminRequest, tx: &SyncSender<AdminResponse>) {
    let mut effects = Vec::new();
    let resp = match request {
        AdminRequest::WorkspaceCreate {
            name,
            preferred_folder,
        } => with_runtime_mut(|rt| {
            let ctrl = &mut rt.controller;
            let Some(win) = ctrl.open_window_ids().into_iter().next() else {
                return AdminResponse::err("no open virtual window available");
            };
            let before = ctrl.persisted().registry.workspaces().len();
            effects = ctrl.create_and_open_workspace(win, &name, preferred_folder);
            if ctrl.persisted().registry.workspaces().len() <= before {
                return AdminResponse::err(format!("failed to create workspace '{name}'"));
            }
            let ws_id = ctrl.persisted().registry.workspace_for_window(win);
            AdminResponse::ok(json!({
                "workspace_id": ws_id,
                "workspaces": workspaces_json_list(ctrl),
            }))
        }),
        AdminRequest::WorkspaceDelete { target } => with_runtime_mut(|rt| {
            let ctrl = &mut rt.controller;
            let Some(win) = ctrl.open_window_ids().into_iter().next() else {
                return AdminResponse::err("no open virtual window available");
            };
            let Some(ws_id) = resolve_workspace_id_by_target(ctrl, &target) else {
                return AdminResponse::err(format!("workspace not found: {target}"));
            };
            let before = ctrl.persisted().registry.workspaces().len();
            effects = ctrl.confirm_delete_workspace(win, ws_id);
            if ctrl.persisted().registry.workspaces().len() >= before {
                return AdminResponse::err(format!(
                    "cannot delete workspace '{target}' (at least one workspace must remain)"
                ));
            }
            AdminResponse::ok(json!({
                "deleted_workspace_id": ws_id,
                "workspaces": workspaces_json_list(ctrl),
            }))
        }),
        AdminRequest::WorkspaceSetMcpAccess { target, allow } => with_runtime_mut(|rt| {
            let ctrl = &mut rt.controller;
            let Some(ws_id) = resolve_workspace_id_by_target(ctrl, &target) else {
                return AdminResponse::err(format!("workspace not found: {target}"));
            };
            match ctrl.set_workspace_mcp_allowed(ws_id, allow) {
                Ok(fx) => {
                    effects = fx;
                    AdminResponse::ok(json!({
                        "workspace_id": ws_id,
                        "mcp_allowed": allow,
                    }))
                }
                Err(err) => AdminResponse::err(err.to_string()),
            }
        }),
        _ => Some(AdminResponse::err("unexpected workspace admin request")),
    }
    .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(resp);
}

fn sync_status_json(
    state: &crate::storage::PersistedBrowserState,
    running: bool,
    synced: bool,
) -> Value {
    json!({
        "running": running,
        "synced": synced,
        "sync_url": state.url_clean_sync_url,
        "url_clean_revision": state.url_clean_sync_revision,
        "url_clean_rule_count": state.url_clean_rules.len(),
        "workspace_sync_revision": state.workspace_sync_revision,
        "workspace_count": state.registry.workspaces().len(),
        "workspace_sync_known_ids": state.workspace_sync_known_ids,
        "workspace_sync_deleted_ids": state.workspace_sync_deleted_ids,
    })
}

fn spawn_admin_sync_worker(
    base_url: String,
    rules: Vec<crate::url_clean::UrlCleanRule>,
    registry: crate::workspace::WorkspaceRegistry,
    ws_rev: u64,
    known_ids: Vec<Uuid>,
    deleted_ids: Vec<Uuid>,
    tx: SyncSender<AdminResponse>,
) {
    thread::spawn(move || {
        let rules_result = crate::url_clean_sync::sync(&base_url, None, &rules);
        let workspace_result = crate::workspace_sync::sync(
            &base_url,
            &registry,
            ws_rev,
            &known_ids,
            &deleted_ids,
            false,
        );
        push_main_task(MainTask::AdminSyncDone {
            rules_result,
            workspace_result,
            tx,
        });
    });
}

fn handle_admin_sync_request(request: AdminRequest, tx: SyncSender<AdminResponse>) {
    match request {
        AdminRequest::SyncStatus => {
            let resp = with_runtime(|rt| {
                AdminResponse::ok(sync_status_json(rt.controller.persisted(), true, false))
            })
            .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
            let _ = tx.send(resp);
        }
        AdminRequest::SyncClearUrl => {
            let resp = with_runtime_mut(|rt| {
                let ctrl = &mut rt.controller;
                match ctrl.set_sync_url_for_admin(None) {
                    Ok(()) => AdminResponse::ok(sync_status_json(ctrl.persisted(), true, false)),
                    Err(err) => AdminResponse::err(err),
                }
            })
            .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
            let _ = tx.send(resp);
        }
        AdminRequest::SyncSetUrl { url } => {
            let normalized = match crate::url_clean_sync::normalize_url(&url) {
                Ok(Some(u)) => u,
                Ok(None) => {
                    let _ = tx.send(AdminResponse::err("sync URL cannot be empty"));
                    return;
                }
                Err(err) => {
                    let _ = tx.send(AdminResponse::err(err));
                    return;
                }
            };
            let prep = with_runtime_mut(|rt| {
                let ctrl = &mut rt.controller;
                ctrl.set_sync_url_for_admin(Some(normalized.clone()))?;
                let p = ctrl.persisted();
                Ok::<_, String>((
                    p.url_clean_rules.clone(),
                    p.registry.clone(),
                    p.workspace_sync_revision,
                    p.workspace_sync_known_ids.clone(),
                    p.workspace_sync_deleted_ids.clone(),
                ))
            })
            .unwrap_or_else(|| Err("Linux runtime unavailable".to_owned()));
            match prep {
                Ok((rules, registry, ws_rev, known_ids, deleted_ids)) => {
                    spawn_admin_sync_worker(
                        normalized,
                        rules,
                        registry,
                        ws_rev,
                        known_ids,
                        deleted_ids,
                        tx,
                    );
                }
                Err(err) => {
                    let _ = tx.send(AdminResponse::err(err));
                }
            }
        }
        AdminRequest::SyncNow => {
            let prep = with_runtime(|rt| {
                let p = rt.controller.persisted();
                let Some(base_url) = p.url_clean_sync_url.clone() else {
                    return Err("sync server URL is not configured".to_owned());
                };
                Ok((
                    base_url,
                    p.url_clean_rules.clone(),
                    p.registry.clone(),
                    p.workspace_sync_revision,
                    p.workspace_sync_known_ids.clone(),
                    p.workspace_sync_deleted_ids.clone(),
                ))
            })
            .unwrap_or_else(|| Err("Linux runtime unavailable".to_owned()));
            match prep {
                Ok((base_url, rules, registry, ws_rev, known_ids, deleted_ids)) => {
                    spawn_admin_sync_worker(
                        base_url,
                        rules,
                        registry,
                        ws_rev,
                        known_ids,
                        deleted_ids,
                        tx,
                    );
                }
                Err(err) => {
                    let _ = tx.send(AdminResponse::err(err));
                }
            }
        }
        _ => {
            let _ = tx.send(AdminResponse::err("unexpected sync admin request"));
        }
    }
}

fn handle_admin_request_on_main(request: AdminRequest, tx: SyncSender<AdminResponse>) {
    match request {
        AdminRequest::Status => {
            let resp = with_runtime(|rt| {
                let ctrl = &rt.controller;
                AdminResponse::ok(json!({
                    "running": true,
                    "version": crate::version(),
                    "mcp_listen": rt.mcp_listen_label,
                    "vault_unlocked": ctrl.vault().is_unlocked(),
                    "allowed_folders": ctrl.persisted().mcp_allowed_vault_folders,
                    "workspaces": workspaces_json_list(ctrl),
                }))
            })
            .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
            let _ = tx.send(resp);
        }
        AdminRequest::VaultStatus => {
            let resp = with_runtime(|rt| {
                let ctrl = &rt.controller;
                AdminResponse::ok(json!({
                    "running": true,
                    "unlocked": ctrl.vault().is_unlocked(),
                    "server_url": ctrl.persisted().effective_server_url(),
                    "email": ctrl.persisted().bitwarden_email,
                    "persist_session": ctrl.persisted().persist_vault_session,
                    "allowed_folders": ctrl.persisted().mcp_allowed_vault_folders,
                }))
            })
            .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
            let _ = tx.send(resp);
        }
        AdminRequest::VaultUnlock {
            email,
            mode,
            server_url,
            password,
            two_factor_code,
        } => handle_admin_vault_unlock(email, &mode, server_url, password, two_factor_code, tx),
        AdminRequest::VaultLock => {
            let mut effects = Vec::new();
            let ok = with_runtime_mut(|rt| {
                effects = rt.controller.lock_vault(None);
                true
            })
            .unwrap_or(false);
            if !effects.is_empty() {
                execute_effects(effects);
            }
            let _ = tx.send(if ok {
                AdminResponse::ok(json!({ "unlocked": false }))
            } else {
                AdminResponse::err("Linux runtime unavailable")
            });
        }
        AdminRequest::VaultSync => handle_admin_vault_sync(tx),
        AdminRequest::VaultAllowFolder { folder } => {
            handle_admin_folder_mutation(&folder, true, &tx);
        }
        AdminRequest::VaultDisallowFolder { folder } => {
            handle_admin_folder_mutation(&folder, false, &tx);
        }
        AdminRequest::WorkspaceList => {
            let resp = with_runtime(|rt| {
                AdminResponse::ok(json!({
                    "workspaces": workspaces_json_list(&rt.controller),
                }))
            })
            .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
            let _ = tx.send(resp);
        }
        req @ (AdminRequest::WorkspaceCreate { .. }
        | AdminRequest::WorkspaceDelete { .. }
        | AdminRequest::WorkspaceSetMcpAccess { .. }) => handle_admin_workspace_mutation(req, &tx),
        req @ (AdminRequest::SyncStatus
        | AdminRequest::SyncSetUrl { .. }
        | AdminRequest::SyncClearUrl
        | AdminRequest::SyncNow) => handle_admin_sync_request(req, tx),
    }
}

fn handle_admin_folder_mutation(folder: &str, allow: bool, tx: &SyncSender<AdminResponse>) {
    let mut effects = Vec::new();
    let resp = with_runtime_mut(|rt| {
        let ctrl = &mut rt.controller;
        let mut folders = ctrl.persisted().mcp_allowed_vault_folders.clone();
        if allow {
            folders.push(folder.trim().to_owned());
        } else {
            folders.retain(|f| !f.eq_ignore_ascii_case(folder.trim()));
        }
        effects = ctrl.set_mcp_allowed_vault_folders(folders);
        AdminResponse::ok(json!({
            "allowed_folders": ctrl.persisted().mcp_allowed_vault_folders,
        }))
    })
    .unwrap_or_else(|| AdminResponse::err("Linux runtime unavailable"));
    if !effects.is_empty() {
        execute_effects(effects);
    }
    let _ = tx.send(resp);
}

// --- Local operator CLI client ---

fn send_admin_socket_request(
    state_path: &Path,
    request: &AdminRequest,
) -> Result<Option<AdminResponse>, String> {
    let state_dir = state_dir_for_path(state_path);
    let sock_path = state_dir.join(ADMIN_SOCK_FILENAME);
    let meta = match fs::symlink_metadata(&sock_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to inspect admin socket: {err}")),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to connect to symlink admin socket: {}",
            sock_path.display()
        ));
    }
    let mut stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(format!("failed to connect to daemon admin socket: {err}")),
    };
    let _ = stream.set_read_timeout(Some(ADMIN_REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let payload = Zeroizing::new(
        serde_json::to_string(request)
            .map_err(|e| format!("failed to serialize admin request: {e}"))?,
    );
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send admin request: {e}"))?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read admin response: {e}"))?;
    let resp: AdminResponse = serde_json::from_str(line.trim())
        .map_err(|e| format!("failed to parse admin response: {e}"))?;
    Ok(Some(resp))
}

fn read_master_password(password_stdin: bool) -> Result<Zeroizing<String>, String> {
    if password_stdin {
        let mut line = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read master password from stdin: {e}"))?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        if trimmed.is_empty() {
            return Err("master password read from stdin is empty".into());
        }
        return Ok(Zeroizing::new(trimmed));
    }

    // SAFETY: `isatty(0)` checks whether stdin is an interactive terminal.
    let is_tty = unsafe { isatty(0) } != 0;
    if !is_tty {
        return Err(
            "stdin is not a terminal; pass --password-stdin to provide master password via pipe"
                .into(),
        );
    }

    eprint!("Bitwarden master password: ");
    let _ = io::stderr().flush();
    let _ = Command::new("stty")
        .arg("-echo")
        .stdin(Stdio::inherit())
        .status();
    let mut line = Zeroizing::new(String::new());
    let read_res = io::stdin().lock().read_line(&mut line);
    let _ = Command::new("stty")
        .arg("echo")
        .stdin(Stdio::inherit())
        .status();
    eprintln!();
    read_res.map_err(|e| format!("failed to read master password: {e}"))?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err("master password cannot be empty".into());
    }
    Ok(Zeroizing::new(trimmed))
}

fn print_admin_response(resp: AdminResponse) -> Result<(), String> {
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "admin command failed".to_owned()));
    }
    if let Some(data) = resp.data {
        let text = serde_json::to_string_pretty(&data)
            .map_err(|e| format!("failed to format JSON output: {e}"))?;
        println!("{text}");
    }
    Ok(())
}

/// Executes a local operator administration CLI command, talking to the live daemon when running
/// or falling back to safe direct state/session updates for offline-capable operations.
pub fn run_admin_cli(state_path: &Path, command: AdminCliCommand) -> Result<(), String> {
    let request = match &command {
        AdminCliCommand::Status => AdminRequest::Status,
        AdminCliCommand::Vault(VaultCliCommand::Status) => AdminRequest::VaultStatus,
        AdminCliCommand::Vault(VaultCliCommand::Unlock {
            email,
            target,
            two_factor_code,
            password_stdin,
        }) => {
            let password = read_master_password(*password_stdin)?;
            let (mode, server_url) = match target {
                VaultCliTarget::Default => ("default".to_owned(), None),
                VaultCliTarget::RegionUs => ("us".to_owned(), None),
                VaultCliTarget::RegionEu => ("eu".to_owned(), None),
                VaultCliTarget::CustomServer(url) => ("custom".to_owned(), Some(url.clone())),
            };
            AdminRequest::VaultUnlock {
                email: email.clone(),
                mode,
                server_url,
                password: (*password).clone(),
                two_factor_code: two_factor_code.clone(),
            }
        }
        AdminCliCommand::Vault(VaultCliCommand::Lock) => AdminRequest::VaultLock,
        AdminCliCommand::Vault(VaultCliCommand::Sync) => AdminRequest::VaultSync,
        AdminCliCommand::Vault(VaultCliCommand::AllowFolder(folder)) => {
            AdminRequest::VaultAllowFolder {
                folder: folder.clone(),
            }
        }
        AdminCliCommand::Vault(VaultCliCommand::DisallowFolder(folder)) => {
            AdminRequest::VaultDisallowFolder {
                folder: folder.clone(),
            }
        }
        AdminCliCommand::Workspace(WorkspaceCliCommand::List) => AdminRequest::WorkspaceList,
        AdminCliCommand::Workspace(WorkspaceCliCommand::Create {
            name,
            preferred_folder,
        }) => AdminRequest::WorkspaceCreate {
            name: name.clone(),
            preferred_folder: preferred_folder.clone(),
        },
        AdminCliCommand::Workspace(WorkspaceCliCommand::Delete { target }) => {
            AdminRequest::WorkspaceDelete {
                target: target.clone(),
            }
        }
        AdminCliCommand::Workspace(WorkspaceCliCommand::SetMcpAccess { target, allow }) => {
            AdminRequest::WorkspaceSetMcpAccess {
                target: target.clone(),
                allow: *allow,
            }
        }
        AdminCliCommand::Sync(SyncCliCommand::Status) => AdminRequest::SyncStatus,
        AdminCliCommand::Sync(SyncCliCommand::SetUrl(url)) => {
            AdminRequest::SyncSetUrl { url: url.clone() }
        }
        AdminCliCommand::Sync(SyncCliCommand::ClearUrl) => AdminRequest::SyncClearUrl,
        AdminCliCommand::Sync(SyncCliCommand::Now) => AdminRequest::SyncNow,
    };

    if let Some(resp) = send_admin_socket_request(state_path, &request)? {
        return print_admin_response(resp);
    }

    run_offline_admin_command(state_path, command)
}

fn offline_workspaces_json(registry: &crate::workspace::WorkspaceRegistry) -> Vec<Value> {
    registry
        .workspaces()
        .iter()
        .map(|ws| {
            json!({
                "id": ws.id(),
                "name": ws.name(),
                "preferred_vault_folder": ws.preferred_vault_folder(),
                "mcp_allowed": ws.is_mcp_allowed(),
                "tab_count": ws.tabs().tabs().len(),
            })
        })
        .collect()
}

fn run_offline_workspace_command(
    state_path: &Path,
    state: &mut crate::storage::PersistedBrowserState,
    cmd: WorkspaceCliCommand,
) -> Result<(), String> {
    match cmd {
        WorkspaceCliCommand::List => print_admin_response(AdminResponse::ok(json!({
            "workspaces": offline_workspaces_json(&state.registry),
        }))),
        WorkspaceCliCommand::Create {
            name,
            preferred_folder,
        } => {
            let ws_id = state
                .registry
                .create_workspace(name, preferred_folder)
                .map_err(|e| e.to_string())?;
            save_state_atomic(state_path, state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            print_admin_response(AdminResponse::ok(json!({ "workspace_id": ws_id })))
        }
        WorkspaceCliCommand::Delete { target } => {
            let ws_id = find_workspace_in_registry(&state.registry, &target)
                .ok_or_else(|| format!("workspace not found: {target}"))?;
            let _ = state
                .registry
                .delete_workspace(ws_id)
                .map_err(|e| e.to_string())?;
            state.record_deleted_workspace_for_sync(ws_id);
            save_state_atomic(state_path, state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            remove_workspace_storage_dir(&state_dir_for_path(state_path), ws_id);
            print_admin_response(AdminResponse::ok(json!({ "deleted_workspace_id": ws_id })))
        }
        WorkspaceCliCommand::SetMcpAccess { target, allow } => {
            let ws_id = find_workspace_in_registry(&state.registry, &target)
                .ok_or_else(|| format!("workspace not found: {target}"))?;
            state
                .registry
                .set_workspace_mcp_allowed(ws_id, allow)
                .map_err(|e| e.to_string())?;
            save_state_atomic(state_path, state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            print_admin_response(AdminResponse::ok(json!({
                "workspace_id": ws_id,
                "mcp_allowed": allow,
            })))
        }
    }
}

fn run_offline_admin_command(state_path: &Path, command: AdminCliCommand) -> Result<(), String> {
    let mut state = load_state_or_recover(state_path).state;
    match command {
        AdminCliCommand::Status => print_admin_response(AdminResponse::ok(json!({
            "running": false,
            "version": crate::version(),
            "mcp_listen": state.mcp_listen_addr,
            "vault_unlocked": false,
            "allowed_folders": state.mcp_allowed_vault_folders,
            "workspaces": offline_workspaces_json(&state.registry),
        }))),
        AdminCliCommand::Vault(VaultCliCommand::Status) => {
            let sealed_exists = LinuxSealedFileSessionStore::for_state_path(state_path)
                .path()
                .is_file();
            print_admin_response(AdminResponse::ok(json!({
                "running": false,
                "unlocked": false,
                "sealed_session_present": sealed_exists,
                "server_url": state.effective_server_url(),
                "email": state.bitwarden_email,
                "persist_session": state.persist_vault_session,
                "allowed_folders": state.mcp_allowed_vault_folders,
            })))
        }
        AdminCliCommand::Vault(VaultCliCommand::Lock) => {
            LinuxSealedFileSessionStore::for_state_path(state_path).delete()?;
            print_admin_response(AdminResponse::ok(json!({ "unlocked": false })))
        }
        AdminCliCommand::Vault(VaultCliCommand::Unlock { .. }) => Err(
            "starstream-browser daemon is not running; start the daemon before running `vault unlock`"
                .into(),
        ),
        AdminCliCommand::Vault(VaultCliCommand::Sync) => Err(
            "starstream-browser daemon is not running; start the daemon before running `vault sync`"
                .into(),
        ),
        AdminCliCommand::Vault(VaultCliCommand::AllowFolder(folder)) => {
            let mut folders = state.mcp_allowed_vault_folders.clone();
            folders.push(folder);
            state.mcp_allowed_vault_folders = normalize_mcp_allowed_vault_folders(folders);
            save_state_atomic(state_path, &state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            print_admin_response(AdminResponse::ok(json!({
                "allowed_folders": state.mcp_allowed_vault_folders,
            })))
        }
        AdminCliCommand::Vault(VaultCliCommand::DisallowFolder(folder)) => {
            state
                .mcp_allowed_vault_folders
                .retain(|f| !f.eq_ignore_ascii_case(folder.trim()));
            save_state_atomic(state_path, &state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            print_admin_response(AdminResponse::ok(json!({
                "allowed_folders": state.mcp_allowed_vault_folders,
            })))
        }
        AdminCliCommand::Workspace(ws_cmd) => {
            run_offline_workspace_command(state_path, &mut state, ws_cmd)
        }
        AdminCliCommand::Sync(sync_cmd) => {
            run_offline_sync_command(state_path, &mut state, sync_cmd)
        }
    }
}

fn apply_offline_sync_once(
    state_path: &Path,
    state: &mut crate::storage::PersistedBrowserState,
    base_url: &str,
) -> Result<(), String> {
    let rules_out = crate::url_clean_sync::sync(base_url, None, &state.url_clean_rules)?;
    let ws_out = crate::workspace_sync::sync(
        base_url,
        &state.registry,
        state.workspace_sync_revision,
        &state.workspace_sync_known_ids,
        &state.workspace_sync_deleted_ids,
        false,
    )?;
    state.url_clean_rules = rules_out.state.rules;
    state.url_clean_sync_revision = rules_out.state.revision;
    if !ws_out.unsupported {
        state.workspace_sync_revision = ws_out.revision;
        state.workspace_sync_known_ids = ws_out.known_ids;
        state.workspace_sync_deleted_ids.clear();
        let (removed_ids, _, _) = state.registry.replace_workspaces(ws_out.workspaces);
        let state_dir = state_dir_for_path(state_path);
        for removed_id in removed_ids {
            remove_workspace_storage_dir(&state_dir, removed_id);
        }
    }
    save_state_atomic(state_path, state).map_err(|e| format!("failed to save state: {e}"))
}

fn run_offline_sync_command(
    state_path: &Path,
    state: &mut crate::storage::PersistedBrowserState,
    cmd: SyncCliCommand,
) -> Result<(), String> {
    match cmd {
        SyncCliCommand::Status => {
            print_admin_response(AdminResponse::ok(sync_status_json(state, false, false)))
        }
        SyncCliCommand::ClearUrl => {
            state.url_clean_sync_url = None;
            state.url_clean_sync_revision = 0;
            state.reset_workspace_sync_state();
            save_state_atomic(state_path, state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            print_admin_response(AdminResponse::ok(sync_status_json(state, false, false)))
        }
        SyncCliCommand::SetUrl(raw_url) => {
            let normalized = crate::url_clean_sync::normalize_url(&raw_url)?
                .ok_or_else(|| "sync URL cannot be empty".to_owned())?;
            if state.url_clean_sync_url.as_deref() != Some(normalized.as_str()) {
                state.url_clean_sync_revision = 0;
                state.reset_workspace_sync_state();
                state.url_clean_sync_url = Some(normalized.clone());
            }
            save_state_atomic(state_path, state)
                .map_err(|e| format!("failed to save state: {e}"))?;
            match apply_offline_sync_once(state_path, state, &normalized) {
                Ok(()) => {
                    print_admin_response(AdminResponse::ok(sync_status_json(state, false, true)))
                }
                Err(sync_err) => {
                    let mut payload = sync_status_json(state, false, false);
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("sync_error".to_owned(), json!(sync_err));
                    }
                    print_admin_response(AdminResponse::ok(payload))
                }
            }
        }
        SyncCliCommand::Now => {
            let Some(base_url) = state.url_clean_sync_url.clone() else {
                return Err("sync server URL is not configured".into());
            };
            apply_offline_sync_once(state_path, state, &base_url)?;
            print_admin_response(AdminResponse::ok(sync_status_json(state, false, true)))
        }
    }
}

fn find_workspace_in_registry(
    registry: &crate::workspace::WorkspaceRegistry,
    target: &str,
) -> Option<Uuid> {
    let trimmed = target.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return registry.workspace(uuid).map(Workspace::id);
    }
    registry
        .workspaces()
        .iter()
        .find(|ws| ws.name() == trimmed)
        .map(Workspace::id)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use base64::Engine;
    use serde_json::{Value, json};

    use crate::{
        ui_state::parse_png_dimensions,
        vaultwarden::{
            KdfConfig, SymmetricKey, SyncCipher, SyncFolder, SyncLogin, SyncPayload, SyncProfile,
            SyncUri, derive_master_key, derive_master_password_hash, encrypt_type2,
            stretch_master_key,
        },
    };

    const TEST_EMAIL: &str = "alice@example.com";
    const TEST_MASTER_PW: &str = "Master-Passphrase-2027!";
    const AI_PASS: &str = "SuperSecret-AI-Pass!99";
    const AI_TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const PERSONAL_PASS: &str = "HumanOnly-Secret!88";
    const NOFOLDER_PASS: &str = "NoFolder-Secret!77";

    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    struct HttpServerGuard {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for HttpServerGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    struct ChildGuard(Option<Child>);

    impl ChildGuard {
        fn terminate_gracefully(&mut self) {
            if let Some(mut child) = self.0.take() {
                if let Ok(pid) = i32::try_from(child.id()) {
                    // SAFETY: Sends SIGTERM to our own child daemon process.
                    unsafe {
                        let _ = kill(pid, 15);
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if let Ok(Some(_)) = child.try_wait() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.terminate_gracefully();
        }
    }

    fn starstream_bin_path() -> PathBuf {
        let exe = std::env::current_exe().expect("current_exe");
        for dir in exe.ancestors().skip(1) {
            let candidate = dir.join("starstream-browser");
            if candidate.is_file() {
                return candidate;
            }
        }
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let status = Command::new(env!("CARGO"))
            .args(["build", "--locked", "--bin", "starstream-browser"])
            .current_dir(&manifest_dir)
            .status()
            .expect("build starstream-browser binary for E2E test");
        assert!(
            status.success(),
            "cargo build --locked --bin starstream-browser failed"
        );
        for dir in exe.ancestors().skip(1) {
            let candidate = dir.join("starstream-browser");
            if candidate.is_file() {
                return candidate;
            }
        }
        manifest_dir.join("target/debug/starstream-browser")
    }

    fn pick_ephemeral_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr").port()
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String, String)> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let hdr_text = String::from_utf8_lossy(&buf[..pos]);
                for line in hdr_text.lines().skip(1) {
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
        let hdr_text = String::from_utf8_lossy(&buf[..end]).into_owned();
        let body = String::from_utf8_lossy(&buf[end..]).into_owned();
        let first = hdr_text.lines().next()?;
        let mut parts = first.split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let cookie = hdr_text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("cookie")
                    .then(|| v.trim().to_owned())
            })
            .unwrap_or_default();
        Some((method, path, cookie, body))
    }

    fn write_http_response(
        stream: &mut TcpStream,
        status: &str,
        content_type: &str,
        extra_header: Option<&str>,
        body: &str,
    ) {
        let mut resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(hdr) = extra_header {
            resp.push_str(hdr);
            resp.push_str("\r\n");
        }
        resp.push_str("\r\n");
        resp.push_str(body);
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    fn start_test_site_server() -> (HttpServerGuard, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind site server");
        let addr = listener.local_addr().expect("site addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let received_cookies = Arc::new(Mutex::new(Vec::new()));
        let cookies_bg = Arc::clone(&received_cookies);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let mut stream = stream;
                let Some((_, path, cookie, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.starts_with("/set-session") {
                    let html = "<!doctype html><html><head><title>SetSession</title></head><body>\
                        <script>localStorage.setItem('ws_key', 'alpha'); document.cookie = 'js_c=alpha; path=/';</script>\
                        <p>session set</p></body></html>";
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        Some("Set-Cookie: http_sid=alpha; Path=/"),
                        html,
                    );
                } else if path.starts_with("/check-session") {
                    if let Ok(mut list) = cookies_bg.lock() {
                        list.push(cookie.clone());
                    }
                    let html = format!(
                        "<!doctype html><html><head><title>CheckSession</title></head>\
                        <body><div id='srv-cookie'>{cookie}</div></body></html>"
                    );
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        None,
                        &html,
                    );
                } else if path.starts_with("/login") {
                    let html = "<!doctype html><html><head><title>Login Portal</title></head>\
                        <body style='margin:0;padding:24px;font-family:sans-serif;'>\
                        <h1>Portal Login</h1>\
                        <form id='login-form' onsubmit='event.preventDefault(); document.getElementById(\"status\").textContent = \"submitted:\" + document.getElementById(\"u\").value + \":\" + document.getElementById(\"p\").value.length + \":\" + document.getElementById(\"t\").value.length;'>\
                        <input id='u' name='username' type='text' autocomplete='username' style='width:240px;height:32px;display:block;margin-bottom:8px;' />\
                        <input id='p' name='password' type='password' autocomplete='current-password' style='width:240px;height:32px;display:block;margin-bottom:8px;' />\
                        <input id='t' name='totp' type='text' autocomplete='one-time-code' style='width:240px;height:32px;display:block;margin-bottom:8px;' />\
                        <button id='submit-btn' type='submit' style='width:140px;height:36px;'>Sign In</button>\
                        </form><div id='status'>ready</div></body></html>";
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        None,
                        html,
                    );
                } else {
                    write_http_response(&mut stream, "404 Not Found", "text/plain", None, "404");
                }
            }
        });
        (
            HttpServerGuard {
                addr,
                stop,
                handle: Some(handle),
            },
            received_cookies,
        )
    }

    struct MockCipherSpec<'a> {
        id: &'a str,
        folder_id: Option<&'a str>,
        name: &'a str,
        user: &'a str,
        pass: &'a str,
        totp: Option<&'a str>,
        login_url: &'a str,
    }

    fn build_mock_vault_cipher(spec: &MockCipherSpec<'_>, user_key: &SymmetricKey) -> SyncCipher {
        SyncCipher {
            id: spec.id.into(),
            cipher_type: 1,
            folder_id: spec.folder_id.map(str::to_owned),
            name: Some(
                encrypt_type2(spec.name.as_bytes(), &[0x10; 16], user_key).expect("enc name"),
            ),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(
                    encrypt_type2(spec.user.as_bytes(), &[0x11; 16], user_key).expect("enc user"),
                ),
                password: Some(
                    encrypt_type2(spec.pass.as_bytes(), &[0x12; 16], user_key).expect("enc pass"),
                ),
                totp: spec
                    .totp
                    .map(|t| encrypt_type2(t.as_bytes(), &[0x13; 16], user_key).expect("enc totp")),
                uris: Some(vec![SyncUri {
                    uri: Some(
                        encrypt_type2(spec.login_url.as_bytes(), &[0x14; 16], user_key)
                            .expect("enc uri"),
                    ),
                    match_mode: None,
                }]),
            }),
        }
    }

    fn build_mock_vault_payloads(login_url: &str) -> (String, String, String, String) {
        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 1_000 };
        let master_key = derive_master_key(TEST_MASTER_PW, TEST_EMAIL, kdf).expect("master key");
        let expected_hash = derive_master_password_hash(&master_key, TEST_MASTER_PW).to_string();
        let stretched = stretch_master_key(&master_key);
        let user_key = SymmetricKey::aes256_cbc_hmac([0x21; 32], [0x42; 32]);
        let enc_user_key = encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched)
            .expect("enc user key");

        let folders = vec![
            SyncFolder {
                id: "folder-ai".into(),
                name: Some(encrypt_type2(b"AI", &[0x04; 16], &user_key).expect("enc AI")),
            },
            SyncFolder {
                id: "folder-personal".into(),
                name: Some(
                    encrypt_type2(b"Personal", &[0x05; 16], &user_key).expect("enc Personal"),
                ),
            },
        ];
        let totp_uri =
            format!("otpauth://totp/Portal:agent?secret={AI_TOTP_SECRET}&digits=6&period=30");
        let ciphers = vec![
            build_mock_vault_cipher(
                &MockCipherSpec {
                    id: "cipher-ai",
                    folder_id: Some("folder-ai"),
                    name: "AI Portal",
                    user: "agent@example.com",
                    pass: AI_PASS,
                    totp: Some(&totp_uri),
                    login_url,
                },
                &user_key,
            ),
            build_mock_vault_cipher(
                &MockCipherSpec {
                    id: "cipher-personal",
                    folder_id: Some("folder-personal"),
                    name: "Personal Portal",
                    user: "human@example.com",
                    pass: PERSONAL_PASS,
                    totp: None,
                    login_url,
                },
                &user_key,
            ),
            build_mock_vault_cipher(
                &MockCipherSpec {
                    id: "cipher-nofolder",
                    folder_id: None,
                    name: "Unassigned Portal",
                    user: "none@example.com",
                    pass: NOFOLDER_PASS,
                    totp: None,
                    login_url,
                },
                &user_key,
            ),
        ];
        let sync_payload = SyncPayload {
            profile: SyncProfile {
                id: Some("user-linux-e2e".into()),
                email: TEST_EMAIL.into(),
                key: Some(enc_user_key.clone()),
                private_key: None,
                account_keys: None,
                organizations: Vec::new(),
                kdf: Some(0),
                kdf_iterations: Some(1_000),
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders,
            ciphers,
        };
        let prelogin_json = json!({ "kdf": 0, "kdfIterations": 1_000 }).to_string();
        let token_json = json!({
            "access_token": "mock-access-token",
            "refresh_token": "mock-refresh-token-secret",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": 1_000
        })
        .to_string();
        let sync_json = serde_json::to_string(&sync_payload).expect("sync json");
        (expected_hash, prelogin_json, token_json, sync_json)
    }

    fn start_mock_vaultwarden_server(login_url: &str) -> HttpServerGuard {
        let (expected_hash, prelogin_json, token_json, sync_json) =
            build_mock_vault_payloads(login_url);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vaultwarden");
        let addr = listener.local_addr().expect("mock vw addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let mut stream = stream;
                let Some((_, path, _, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.ends_with("/accounts/prelogin") {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        None,
                        &prelogin_json,
                    );
                } else if path.ends_with("/connect/token") {
                    let is_refresh = body.contains("grant_type=refresh_token");
                    let encoded_hash =
                        url::form_urlencoded::byte_serialize(expected_hash.as_bytes())
                            .collect::<String>();
                    if is_refresh
                        || body.contains(&encoded_hash)
                        || body.contains(expected_hash.as_str())
                    {
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            None,
                            &token_json,
                        );
                    } else {
                        write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            None,
                            r#"{"error":"invalid_grant"}"#,
                        );
                    }
                } else if path.starts_with("/api/sync") {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        None,
                        &sync_json,
                    );
                } else {
                    write_http_response(&mut stream, "404 Not Found", "text/plain", None, "404");
                }
            }
        });
        HttpServerGuard {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn spawn_headless_daemon(bin: &Path, state_path: &Path, mcp_port: u16) -> ChildGuard {
        let child = Command::new(bin)
            .arg("--state")
            .arg(state_path)
            .arg("--mcp-listen")
            .arg(format!("127.0.0.1:{mcp_port}"))
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("GDK_BACKEND")
            .env_remove("BROADWAY_DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn headless daemon");
        let guard = ChildGuard(Some(child));

        let mcp_url = format!("http://127.0.0.1:{mcp_port}/mcp");
        let admin_sock = state_path.parent().expect("state dir").join("admin.sock");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if admin_sock.exists() && mcp_post(&mcp_url, &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}})).is_ok() {
                return guard;
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("headless daemon did not become ready on {mcp_url} within 15s");
    }

    fn mcp_post(mcp_url: &str, body: &Value) -> Result<Value, String> {
        let agent = ureq::Agent::new_with_defaults();
        let mut resp = agent
            .post(mcp_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send_json(body)
            .map_err(|e| e.to_string())?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| format!("{e}: {text}"))
    }

    fn mcp_tool_call(mcp_url: &str, id: u64, name: &str, arguments: &Value) -> Value {
        let resp = mcp_post(
            mcp_url,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
        .expect("mcp tools/call HTTP request");
        assert!(
            resp.get("error").is_none(),
            "JSON-RPC error calling {name}: {resp}"
        );
        resp["result"].clone()
    }

    fn parse_tool_json(result: &Value) -> Value {
        assert_ne!(
            result["isError"],
            json!(true),
            "expected tool success, got error: {result}"
        );
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool content[0].text");
        serde_json::from_str(text).expect("tool JSON payload")
    }

    fn run_cli_json(bin: &Path, args: &[&str], stdin_data: Option<&str>) -> Value {
        let mut cmd = Command::new(bin);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("spawn admin CLI");
        if let Some(input) = stdin_data
            && let Some(mut stdin) = child.stdin.take()
        {
            stdin.write_all(input.as_bytes()).expect("write stdin");
        }
        let out = child.wait_with_output().expect("wait admin CLI");
        assert!(
            out.status.success(),
            "CLI {:?} failed: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse CLI JSON stdout")
    }

    fn eval_session_state(mcp_url: &str, req_id: u64, ws_id: &str) -> Value {
        let eval = parse_tool_json(&mcp_tool_call(
            mcp_url,
            req_id,
            "browser_evaluate",
            &json!({
                "workspace_id": ws_id,
                "expression": "JSON.stringify({ cookie: document.cookie, ls: localStorage.getItem('ws_key') })"
            }),
        ));
        serde_json::from_str(eval["value"].as_str().expect("eval value")).expect("session json")
    }

    fn verify_workspace_isolation_and_deletion(
        bin: &Path,
        state_path: &Path,
        mcp_url: &str,
        site_origin: &str,
        received_cookies: &Arc<Mutex<Vec<String>>>,
    ) {
        let alpha_ws = parse_tool_json(&mcp_tool_call(
            mcp_url,
            10,
            "workspace_create",
            &json!({ "name": "WS-A" }),
        ));
        let alpha_ws_id = alpha_ws["id"].as_str().expect("alpha ws id").to_owned();
        let beta_ws = parse_tool_json(&mcp_tool_call(
            mcp_url,
            11,
            "workspace_create",
            &json!({ "name": "WS-B" }),
        ));
        let beta_ws_id = beta_ws["id"].as_str().expect("beta ws id").to_owned();

        let _ = parse_tool_json(&mcp_tool_call(
            mcp_url,
            12,
            "browser_navigate",
            &json!({ "workspace_id": alpha_ws_id, "url": format!("{site_origin}/set-session") }),
        ));
        let alpha_data = eval_session_state(mcp_url, 13, &alpha_ws_id);
        assert_eq!(
            alpha_data["ls"], "alpha",
            "WS-A localStorage should hold alpha"
        );
        assert!(
            alpha_data["cookie"]
                .as_str()
                .is_some_and(|c| c.contains("js_c=alpha")),
            "WS-A document.cookie should contain js_c=alpha"
        );

        let _ = parse_tool_json(&mcp_tool_call(
            mcp_url,
            14,
            "browser_navigate",
            &json!({ "workspace_id": beta_ws_id, "url": format!("{site_origin}/check-session") }),
        ));
        let beta_data = eval_session_state(mcp_url, 15, &beta_ws_id);
        assert_eq!(
            beta_data["cookie"], "",
            "WS-B document.cookie must be empty"
        );
        assert!(
            beta_data["ls"].is_null(),
            "WS-B localStorage must be isolated"
        );
        let srv_cookies = received_cookies.lock().expect("cookies lock");
        assert!(
            srv_cookies.iter().all(String::is_empty),
            "WS-B HTTP Cookie header must be empty, got: {srv_cookies:?}"
        );
        drop(srv_cookies);

        let alpha_ws_dir = state_path
            .parent()
            .expect("state dir")
            .join("workspaces")
            .join(&alpha_ws_id);
        assert!(
            alpha_ws_dir.is_dir(),
            "WS-A storage dir should exist before delete"
        );
        let _ = run_cli_json(
            bin,
            &[
                "workspace",
                "delete",
                &alpha_ws_id,
                "--state",
                &state_path.to_string_lossy(),
            ],
            None,
        );
        let clear_deadline = Instant::now() + Duration::from_secs(3);
        while alpha_ws_dir.exists() && Instant::now() < clear_deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !alpha_ws_dir.exists(),
            "WS-A storage directory must be removed after deletion"
        );
    }

    fn verify_viewport_snapshot_and_screenshot(mcp_url: &str, login_url: &str) {
        let _ = parse_tool_json(&mcp_tool_call(
            mcp_url,
            20,
            "browser_navigate",
            &json!({ "url": login_url }),
        ));
        let geom = parse_tool_json(&mcp_tool_call(
            mcp_url,
            21,
            "browser_evaluate",
            &json!({
                "expression": "JSON.stringify({ w: window.innerWidth, h: window.innerHeight, dpr: window.devicePixelRatio, bw: document.getElementById('submit-btn').getBoundingClientRect().width })"
            }),
        ));
        let g: Value =
            serde_json::from_str(geom["value"].as_str().expect("geom value")).expect("geom json");
        assert_eq!(g["w"], 1280, "window.innerWidth must be 1280");
        assert_eq!(g["h"], 800, "window.innerHeight must be 800");
        assert!(
            g["bw"].as_f64().is_some_and(|w| w > 0.0),
            "button getBoundingClientRect().width must be positive: {g}"
        );

        let snap = parse_tool_json(&mcp_tool_call(mcp_url, 22, "browser_snapshot", &json!({})));
        let elements = snap["elements"].as_array().expect("snapshot elements");
        assert!(
            elements
                .iter()
                .any(|el| el["tag"] == "button" && el["rect"]["width"].as_i64().unwrap_or(0) > 0),
            "browser_snapshot must find visible button with positive width"
        );

        let shot_res = mcp_tool_call(mcp_url, 23, "browser_screenshot", &json!({}));
        assert_ne!(
            shot_res["isError"],
            json!(true),
            "browser_screenshot must succeed: {shot_res}"
        );
        let b64 = shot_res["content"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["type"] == "image"))
            .and_then(|c| c["data"].as_str())
            .expect("screenshot base64 image content");
        let png_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("decode PNG base64");
        assert_eq!(
            parse_png_dimensions(&png_bytes),
            Ok((1280, 800)),
            "screenshot PNG dimensions must be 1280x800"
        );
    }

    fn verify_autofill_folder_boundary_and_redaction(mcp_url: &str, login_url: &str) {
        let _ = parse_tool_json(&mcp_tool_call(
            mcp_url,
            40,
            "browser_navigate",
            &json!({ "url": login_url }),
        ));
        let candidates = parse_tool_json(&mcp_tool_call(
            mcp_url,
            41,
            "browser_list_login_candidates",
            &json!({}),
        ));
        let list = candidates["candidates"]
            .as_array()
            .expect("candidates array");
        assert_eq!(
            list.len(),
            1,
            "only AI folder login candidate should be exposed: {list:?}"
        );
        assert_eq!(
            list[0]["cipher_id"], "cipher-ai",
            "exposed candidate must be cipher-ai"
        );

        let denied_personal = mcp_tool_call(
            mcp_url,
            42,
            "browser_autofill_login",
            &json!({ "cipher_id": "cipher-personal" }),
        );
        assert_eq!(
            denied_personal["isError"],
            json!(true),
            "Personal folder item must be rejected by MCP autofill"
        );

        let denied_nofolder = mcp_tool_call(
            mcp_url,
            43,
            "browser_autofill_login",
            &json!({ "cipher_id": "cipher-nofolder" }),
        );
        assert_eq!(
            denied_nofolder["isError"],
            json!(true),
            "folderless item must be rejected by MCP autofill"
        );

        let fill_raw = mcp_tool_call(
            mcp_url,
            44,
            "browser_autofill_login",
            &json!({ "cipher_id": "cipher-ai" }),
        );
        let fill_raw_str = fill_raw.to_string();
        assert!(
            !fill_raw_str.contains(AI_PASS) && !fill_raw_str.contains(AI_TOTP_SECRET),
            "autofill response must never contain raw password or TOTP secret"
        );
        let fill = parse_tool_json(&fill_raw);
        assert_eq!(
            fill["applied"],
            json!(true),
            "autofill must succeed: {fill}"
        );
        assert_eq!(fill["fields"]["username"], json!(true), "username filled");
        assert_eq!(fill["fields"]["password"], json!(true), "password filled");
        assert_eq!(fill["fields"]["totp"], json!(true), "totp filled");

        let pw_read = parse_tool_json(&mcp_tool_call(
            mcp_url,
            45,
            "browser_evaluate",
            &json!({ "expression": "document.getElementById('p').value" }),
        ));
        assert_eq!(
            pw_read["value"], "[REDACTED_PASSWORD]",
            "browser_evaluate must redact input[type=password].value"
        );
        assert!(
            !pw_read.to_string().contains(AI_PASS),
            "evaluated response must never leak raw password"
        );

        let _ = parse_tool_json(&mcp_tool_call(
            mcp_url,
            46,
            "browser_click",
            &json!({ "selector": "#submit-btn" }),
        ));
        let status_eval = parse_tool_json(&mcp_tool_call(
            mcp_url,
            47,
            "browser_evaluate",
            &json!({ "expression": "document.getElementById('status').textContent" }),
        ));
        assert_eq!(
            status_eval["value"],
            format!("submitted:agent@example.com:{}:6", AI_PASS.len()),
            "real WebKitWebView form must have received username, full password length, and 6-digit TOTP"
        );
    }

    fn verify_clean_url_and_stdio_bridge(bin: &Path, mcp_url: &str) {
        let cleaned = parse_tool_json(&mcp_tool_call(
            mcp_url,
            50,
            "browser_clean_url",
            &json!({ "url": "https://example.com/article?id=42&utm_source=newsletter&fbclid=abc" }),
        ));
        assert_eq!(
            cleaned["cleaned_url"], "https://example.com/article?id=42",
            "tracking query parameters must be stripped"
        );
        assert_eq!(
            cleaned["changed"],
            json!(true),
            "cleaned URL should report changed=true"
        );

        let mut bridge = Command::new(bin)
            .args(["mcp", "--url", mcp_url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn starstream-browser mcp stdio bridge");
        {
            let stdin = bridge.stdin.as_mut().expect("bridge stdin");
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}})
            )
            .expect("write init");
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
            )
            .expect("write tools/list");
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_snapshot","arguments":{}}})
            )
            .expect("write snapshot");
        }
        let out = bridge.wait_with_output().expect("wait bridge");
        assert!(
            out.status.success(),
            "stdio bridge exited non-zero: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<Value> = stdout_text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
            .collect();
        assert_eq!(
            lines.len(),
            3,
            "stdio bridge must return 3 JSON-RPC responses"
        );
        assert!(
            lines[0]["result"]["serverInfo"]["name"].is_string(),
            "initialize response should contain serverInfo"
        );
        assert!(
            lines[1]["result"]["tools"]
                .as_array()
                .is_some_and(|t| !t.is_empty()),
            "tools/list should return registered tools"
        );
        assert_ne!(
            lines[2]["result"]["isError"],
            json!(true),
            "browser_snapshot over stdio bridge must succeed"
        );
    }

    #[test]
    fn linux_headless_webkit2gtk_end_to_end() {
        let bin = starstream_bin_path();
        let temp = tempfile::tempdir().expect("temp dir");
        let state_path = temp.path().join("state.json");
        let state_str = state_path.to_string_lossy().into_owned();

        let (site_srv, received_cookies) = start_test_site_server();
        let site_origin = format!("http://{}", site_srv.addr);
        let login_url = format!("{site_origin}/login");
        let vw_srv = start_mock_vaultwarden_server(&login_url);
        let vw_url = format!("http://{}", vw_srv.addr);

        let mcp_port = pick_ephemeral_port();
        let mcp_url = format!("http://127.0.0.1:{mcp_port}/mcp");
        let mut daemon = spawn_headless_daemon(&bin, &state_path, mcp_port);

        verify_workspace_isolation_and_deletion(
            &bin,
            &state_path,
            &mcp_url,
            &site_origin,
            &received_cookies,
        );
        verify_viewport_snapshot_and_screenshot(&mcp_url, &login_url);

        // Unlock Bitwarden via local admin CLI with --password-stdin and verify sealed session + restart auto-restore.
        let unlock_out = run_cli_json(
            &bin,
            &[
                "vault",
                "unlock",
                "--email",
                TEST_EMAIL,
                "--server",
                &vw_url,
                "--password-stdin",
                "--state",
                &state_str,
            ],
            Some(&format!("{TEST_MASTER_PW}\n")),
        );
        assert_eq!(
            unlock_out["unlocked"],
            json!(true),
            "vault unlock must succeed"
        );

        let sealed_path = temp.path().join("vault-session.sealed");
        assert!(
            sealed_path.is_file(),
            "vault-session.sealed must be created"
        );
        let sealed_mode = std::fs::metadata(&sealed_path)
            .expect("sealed metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            sealed_mode, 0o600,
            "vault-session.sealed must have mode 0600"
        );

        let state_text = std::fs::read_to_string(&state_path).expect("read state.json");
        assert!(
            !state_text.contains(TEST_MASTER_PW)
                && !state_text.contains(AI_PASS)
                && !state_text.contains("mock-refresh-token-secret")
                && !state_text.contains(AI_TOTP_SECRET),
            "state.json must never contain vault secrets"
        );

        // Restart daemon and verify automatic Bitwarden session restore without re-entering master password.
        daemon.terminate_gracefully();
        let mut daemon2 = spawn_headless_daemon(&bin, &state_path, mcp_port);
        let restore_deadline = Instant::now() + Duration::from_secs(10);
        let mut restored = false;
        while Instant::now() < restore_deadline {
            let status = run_cli_json(&bin, &["status", "--state", &state_str], None);
            if status["vault_unlocked"] == json!(true) {
                restored = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            restored,
            "restarted daemon must auto-restore unlocked vault state from vault-session.sealed"
        );

        verify_autofill_folder_boundary_and_redaction(&mcp_url, &login_url);
        verify_clean_url_and_stdio_bridge(&bin, &mcp_url);

        daemon2.terminate_gracefully();
    }

    struct MockDualSync {
        rules_rev: u64,
        rules: Vec<crate::url_clean::UrlCleanRule>,
        ws_rev: u64,
        workspaces: Vec<crate::workspace_sync::SyncedWorkspace>,
    }

    fn read_dual_sync_http(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut content_len = 0usize;
        let mut header_end = None;
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines() {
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
        let req_head = String::from_utf8_lossy(&buf[..end]);
        let mut parts = req_head
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let body = buf[end..buf.len().min(end + content_len)].to_vec();
        Some((method, path, body))
    }

    fn spawn_mock_dual_sync_server() -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let state = Arc::new(Mutex::new(MockDualSync {
            rules_rev: 0,
            rules: Vec::new(),
            ws_rev: 0,
            workspaces: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback sync server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let srv = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let Some((method, path, body_bytes)) = read_dual_sync_http(&mut stream) else {
                    continue;
                };
                let mut guard = state.lock().expect("lock dual sync state");
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/url-clean-rules") => (
                        "200 OK",
                        json!({
                            "revision": guard.rules_rev,
                            "updated_at": "2027-01-01T00:00:00Z",
                            "rules": guard.rules,
                        })
                        .to_string(),
                    ),
                    ("PUT", "/api/v1/url-clean-rules") => {
                        let payload: Value =
                            serde_json::from_slice(&body_bytes).expect("valid rules PUT JSON");
                        guard.rules_rev += 1;
                        guard.rules = serde_json::from_value(payload["rules"].clone())
                            .expect("valid rules array");
                        (
                            "200 OK",
                            json!({
                                "revision": guard.rules_rev,
                                "updated_at": "2027-01-01T00:00:00Z",
                                "rules": guard.rules,
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/api/v1/workspaces") => (
                        "200 OK",
                        json!({
                            "revision": guard.ws_rev,
                            "updated_at": "2027-01-01T00:00:00Z",
                            "workspaces": guard.workspaces,
                        })
                        .to_string(),
                    ),
                    ("PUT", "/api/v1/workspaces") => {
                        let payload: Value =
                            serde_json::from_slice(&body_bytes).expect("valid workspaces PUT JSON");
                        guard.ws_rev += 1;
                        guard.workspaces = serde_json::from_value(payload["workspaces"].clone())
                            .expect("valid workspaces array");
                        (
                            "200 OK",
                            json!({
                                "revision": guard.ws_rev,
                                "updated_at": "2027-01-01T00:00:00Z",
                                "workspaces": guard.workspaces,
                            })
                            .to_string(),
                        )
                    }
                    _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), stop, srv)
    }

    #[test]
    fn offline_sync_cli_round_trips_rules_and_workspaces_with_loopback_server() {
        let (base_url, stop, srv) = spawn_mock_dual_sync_server();
        let temp = tempfile::tempdir().expect("tempdir");
        let state_a = temp.path().join("dev-a.json");
        let state_b = temp.path().join("dev-b.json");

        assert!(
            super::run_admin_cli(
                &state_a,
                crate::ui_state::AdminCliCommand::Sync(crate::ui_state::SyncCliCommand::Now),
            )
            .is_err(),
            "sync now without configured URL must return an error"
        );

        super::run_admin_cli(
            &state_a,
            crate::ui_state::AdminCliCommand::Workspace(
                crate::ui_state::WorkspaceCliCommand::Create {
                    name: "SyncedWork".into(),
                    preferred_folder: Some("Corp".into()),
                },
            ),
        )
        .expect("create workspace on dev A");
        super::run_admin_cli(
            &state_a,
            crate::ui_state::AdminCliCommand::Sync(crate::ui_state::SyncCliCommand::SetUrl(
                base_url.clone(),
            )),
        )
        .expect("set-url on dev A");
        let loaded_a = crate::storage::load_state(&state_a).expect("load dev A state");
        assert_eq!(
            loaded_a.url_clean_sync_url.as_deref(),
            Some(base_url.as_str()),
            "dev A persists normalized sync URL"
        );
        assert_eq!(
            loaded_a.workspace_sync_revision, 1,
            "dev A pushes workspaces to revision 1"
        );
        assert_eq!(
            loaded_a.url_clean_sync_revision, 1,
            "dev A pushes url clean rules to revision 1"
        );

        super::run_admin_cli(
            &state_b,
            crate::ui_state::AdminCliCommand::Sync(crate::ui_state::SyncCliCommand::SetUrl(
                base_url,
            )),
        )
        .expect("set-url on dev B");
        let loaded_b = crate::storage::load_state(&state_b).expect("load dev B state");
        assert_eq!(
            loaded_b.registry.workspaces().len(),
            2,
            "dev B pulls both Default and SyncedWork from server"
        );
        assert!(
            loaded_b
                .registry
                .workspaces()
                .iter()
                .any(|w| w.name() == "SyncedWork" && w.preferred_vault_folder() == Some("Corp")),
            "dev B receives SyncedWork with preferred_vault_folder"
        );

        super::run_admin_cli(
            &state_b,
            crate::ui_state::AdminCliCommand::Sync(crate::ui_state::SyncCliCommand::ClearUrl),
        )
        .expect("clear-url on dev B");
        let cleared_b = crate::storage::load_state(&state_b).expect("load cleared dev B");
        assert_eq!(
            cleared_b.url_clean_sync_url, None,
            "clear-url resets sync URL to None"
        );
        assert_eq!(
            cleared_b.workspace_sync_revision, 0,
            "clear-url resets workspace_sync_revision to 0"
        );
        assert!(
            cleared_b.workspace_sync_known_ids.is_empty(),
            "clear-url clears workspace_sync_known_ids"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }

    struct E2eRemoteRelayState {
        host_token: String,
        status: String,
        frames: Vec<(Vec<u8>, Value)>,
        events: Vec<Value>,
        next_seq: u64,
    }

    struct ParsedE2eHttpReq {
        method: String,
        target: String,
        headers: std::collections::HashMap<String, String>,
        body: Vec<u8>,
    }

    fn read_e2e_http_req(stream: &mut TcpStream) -> Option<ParsedE2eHttpReq> {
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
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = buf[end..buf.len().min(end + content_len)].to_vec();
        Some(ParsedE2eHttpReq {
            method,
            target,
            headers,
            body,
        })
    }

    fn write_e2e_http(
        stream: &mut TcpStream,
        status: &str,
        content_type: &str,
        extra_headers: &str,
        body: &[u8],
    ) {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    fn handle_e2e_site_route(stream: &mut TcpStream, req: &ParsedE2eHttpReq, path: &str) -> bool {
        if req.method == "GET" && path == "/login" {
            let html = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Remote Login Wall</title></head>
<body style="margin:0;padding:0;background:#111;color:#fff;font-family:sans-serif;">
  <form id="login-form" method="POST" action="/do-login">
    <input id="rl-user" name="user" type="text" style="position:fixed;left:40px;top:40px;width:240px;height:32px;" />
    <input id="rl-pass" name="pass" type="password" style="position:fixed;left:40px;top:92px;width:240px;height:32px;" />
    <button id="rl-submit" type="submit" style="position:fixed;left:40px;top:144px;width:120px;height:36px;">Sign In</button>
  </form>
</body>
</html>"#;
            write_e2e_http(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            );
            return true;
        }
        if req.method == "POST" && path == "/do-login" {
            let form = String::from_utf8_lossy(&req.body);
            if form.contains("user=operator%40example.com") && form.contains("pass=2fa-pass-9876") {
                write_e2e_http(
                    stream,
                    "302 Found",
                    "text/plain",
                    "Location: /dashboard\r\nSet-Cookie: rl_session=verified-token-42; HttpOnly; Path=/\r\n",
                    b"",
                );
            } else {
                write_e2e_http(
                    stream,
                    "401 Unauthorized",
                    "text/plain",
                    "",
                    b"invalid credentials",
                );
            }
            return true;
        }
        if req.method == "GET" && path == "/dashboard" {
            let authed = req
                .headers
                .get("cookie")
                .is_some_and(|c| c.contains("rl_session=verified-token-42"));
            if authed {
                let html = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Authenticated Dashboard</title></head>
<body style="margin:0;padding:24px;background:#0a2a1a;color:#eafff2;font-family:sans-serif;">
  <h1>Welcome Authenticated Operator</h1>
  <p id="secret-banner">Remote login session active</p>
</body>
</html>"#;
                write_e2e_http(
                    stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    "",
                    html.as_bytes(),
                );
            } else {
                write_e2e_http(
                    stream,
                    "401 Unauthorized",
                    "text/html; charset=utf-8",
                    "",
                    b"<h1>Login Required</h1>",
                );
            }
            return true;
        }
        if path == "/api/v1/url-clean-rules" {
            let payload =
                json!({ "revision": 1, "updated_at": "2027-01-01T00:00:00Z", "rules": [] })
                    .to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return true;
        }
        if path == "/api/v1/workspaces" {
            let payload =
                json!({ "revision": 1, "updated_at": "2027-01-01T00:00:00Z", "workspaces": [] })
                    .to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return true;
        }
        false
    }

    fn handle_e2e_remote_login_conn(
        stream: &mut TcpStream,
        state: &Arc<Mutex<E2eRemoteRelayState>>,
    ) {
        let Some(req) = read_e2e_http_req(stream) else {
            return;
        };
        let (path, query) = req
            .target
            .split_once('?')
            .unwrap_or((req.target.as_str(), ""));
        if handle_e2e_site_route(stream, &req, path) {
            return;
        }

        if req.method == "POST" && path == "/api/v1/remote-login/sessions" {
            let token = state.lock().expect("lock").host_token.clone();
            let payload = json!({
                "session_id": "e2e-rl-session-1",
                "host_token": token,
                "viewer_path": "/login/e2e-rl-session-1",
                "status": "active",
                "created_at": "2027-01-01T00:00:00Z",
                "expires_at": "2027-01-01T00:15:00Z",
                "ttl_seconds": 900
            })
            .to_string();
            write_e2e_http(
                stream,
                "201 Created",
                "application/json",
                "",
                payload.as_bytes(),
            );
            return;
        }
        if req.method == "PUT" && path.ends_with("/frame") {
            handle_e2e_put_frame(stream, &req, state);
            return;
        }
        if req.method == "GET" && path.ends_with("/events") {
            handle_e2e_get_events(stream, &req, query, state);
            return;
        }
        if req.method == "POST" && path.ends_with("/input") {
            let action: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let mut g = state.lock().expect("lock");
            g.next_seq += 1;
            let seq = g.next_seq;
            g.events.push(json!({ "seq": seq, "action": action }));
            let payload = json!({ "seq": seq, "status": g.status }).to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return;
        }
        if req.method == "POST" && (path.ends_with("/complete") || path.ends_with("/cancel")) {
            let next = if path.ends_with("/complete") {
                "completed"
            } else {
                "cancelled"
            };
            state.lock().expect("lock").status = next.to_owned();
            let payload = json!({ "session_id": "e2e-rl-session-1", "status": next }).to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return;
        }

        write_e2e_http(stream, "404 Not Found", "text/plain", "", b"not found");
    }

    fn handle_e2e_put_frame(
        stream: &mut TcpStream,
        req: &ParsedE2eHttpReq,
        state: &Arc<Mutex<E2eRemoteRelayState>>,
    ) {
        let mut g = state.lock().expect("lock");
        let expected = format!("Bearer {}", g.host_token);
        if req.headers.get("authorization").map(String::as_str) != Some(expected.as_str()) {
            write_e2e_http(
                stream,
                "403 Forbidden",
                "application/json",
                "",
                br#"{"error":"invalid_host_token"}"#,
            );
            return;
        }
        let meta = req
            .headers
            .get("x-starstream-meta")
            .and_then(|raw| base64::engine::general_purpose::STANDARD.decode(raw).ok())
            .and_then(|bytes: Vec<u8>| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or_else(|| json!({}));
        g.frames.push((req.body.clone(), meta));
        let payload = json!({
            "frame_seq": g.frames.len(),
            "status": g.status,
            "viewer_connected": true
        })
        .to_string();
        write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
    }

    fn handle_e2e_get_events(
        stream: &mut TcpStream,
        req: &ParsedE2eHttpReq,
        query: &str,
        state: &Arc<Mutex<E2eRemoteRelayState>>,
    ) {
        let after: u64 = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("after="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let deadline = Instant::now() + Duration::from_millis(80);
        loop {
            let g = state.lock().expect("lock");
            let expected = format!("Bearer {}", g.host_token);
            if req.headers.get("authorization").map(String::as_str) != Some(expected.as_str()) {
                write_e2e_http(
                    stream,
                    "403 Forbidden",
                    "application/json",
                    "",
                    br#"{"error":"invalid_host_token"}"#,
                );
                return;
            }
            let pending: Vec<Value> = g
                .events
                .iter()
                .filter(|e| e["seq"].as_u64().unwrap_or(0) > after)
                .cloned()
                .collect();
            if !pending.is_empty() || g.status != "active" || Instant::now() >= deadline {
                let payload = json!({
                    "status": g.status,
                    "viewer_connected": true,
                    "last_seq": g.next_seq,
                    "events": pending
                })
                .to_string();
                write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
                return;
            }
            drop(g);
            thread::sleep(Duration::from_millis(10));
        }
    }

    struct CombinedRemoteLoginServer {
        origin: String,
        relay_state: Arc<Mutex<E2eRemoteRelayState>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl CombinedRemoteLoginServer {
        fn start() -> Self {
            let relay_state = Arc::new(Mutex::new(E2eRemoteRelayState {
                host_token: "e2e-secret-host-token-xyz".to_owned(),
                status: "active".to_owned(),
                frames: Vec::new(),
                events: Vec::new(),
                next_seq: 0,
            }));
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind combined e2e server");
            listener
                .set_nonblocking(true)
                .expect("nonblocking combined listener");
            let srv_addr = listener.local_addr().expect("combined local addr");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let state_bg = Arc::clone(&relay_state);
            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let st = Arc::clone(&state_bg);
                    thread::spawn(move || handle_e2e_remote_login_conn(&mut stream, &st));
                }
            });
            Self {
                origin: format!("http://{srv_addr}"),
                relay_state,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for CombinedRemoteLoginServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn verify_remote_login_viewer_flow(
        origin: &str,
        rl_session_id: &str,
        relay_state: &Arc<Mutex<E2eRemoteRelayState>>,
    ) {
        let agent = ureq::Agent::new_with_defaults();
        let input_endpoint = format!("{origin}/api/v1/remote-login/sessions/{rl_session_id}/input");
        for action in [
            json!({ "type": "click", "x": 160.0, "y": 56.0, "button": "left" }),
            json!({ "type": "insert_text", "text": "operator@example.com", "submit": false }),
            json!({ "type": "key", "key": "Tab" }),
            json!({ "type": "insert_text", "text": "2fa-pass-9876", "submit": true }),
        ] {
            let resp = agent
                .post(&input_endpoint)
                .send_json(&action)
                .expect("POST viewer input");
            assert_eq!(
                resp.status().as_u16(),
                200,
                "viewer input accepted: {action}"
            );
        }

        let nav_deadline = Instant::now() + Duration::from_secs(10);
        let mut reached_dashboard = false;
        while Instant::now() < nav_deadline {
            let g = relay_state.lock().expect("lock relay state");
            if let Some((img, _)) = g.frames.iter().rev().find(|(_, m)| {
                m["url"].as_str().is_some_and(|u| u.ends_with("/dashboard"))
                    && m["title"] == "Authenticated Dashboard"
            }) {
                assert_eq!(
                    crate::ui_state::parse_image_dimensions(img),
                    Ok((1280, 800)),
                    "post-login dashboard frame must be 1280x800 JPEG or PNG"
                );
                assert!(
                    img.len() >= 2 && img[0] == 0xFF && img[1] == 0xD8,
                    "Linux remote login frames should be encoded as JPEG"
                );
                reached_dashboard = true;
                break;
            }
            drop(g);
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            reached_dashboard,
            "WebKit2GTK must submit login form via relayed input and upload /dashboard frame"
        );

        let complete_resp = agent
            .post(&format!(
                "{origin}/api/v1/remote-login/sessions/{rl_session_id}/complete"
            ))
            .send_empty()
            .expect("POST complete");
        assert_eq!(
            complete_resp.status().as_u16(),
            200,
            "complete endpoint returns 200"
        );
    }

    #[test]
    fn linux_headless_webkit2gtk_remote_login_relay_e2e() {
        let bin = starstream_bin_path();
        let temp = tempfile::tempdir().expect("temp dir");
        let state_path = temp.path().join("state.json");
        let state_str = state_path.to_string_lossy().into_owned();

        let srv = CombinedRemoteLoginServer::start();
        let mcp_port = pick_ephemeral_port();
        let mcp_url = format!("http://127.0.0.1:{mcp_port}/mcp");
        let mut daemon = spawn_headless_daemon(&bin, &state_path, mcp_port);

        let _ = run_cli_json(
            &bin,
            &["sync", "set-url", &srv.origin, "--state", &state_str],
            None,
        );
        let _ = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            100,
            "browser_navigate",
            &json!({ "url": format!("{}/login", srv.origin) }),
        ));

        let req_raw = mcp_tool_call(
            &mcp_url,
            101,
            "browser_request_remote_login",
            &json!({ "reason": "Complete interactive login and 2FA" }),
        );
        assert!(
            !req_raw.to_string().contains("e2e-secret-host-token-xyz"),
            "MCP response must never expose host_token: {req_raw}"
        );
        let req_data = parse_tool_json(&req_raw);
        let rl_session_id = req_data["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();
        assert_eq!(
            req_data["viewer_url"],
            format!("{}/login/{rl_session_id}", srv.origin),
            "viewer_url matches sync base + /login/<session_id>"
        );

        {
            let g = srv.relay_state.lock().expect("lock relay state");
            assert!(
                !g.frames.is_empty(),
                "sync server must have received initial frame"
            );
            assert_eq!(
                crate::ui_state::parse_image_dimensions(&g.frames[0].0),
                Ok((1280, 800)),
                "initial remote login frame must be a valid 1280x800 JPEG or PNG"
            );
            assert!(
                g.frames[0].0.len() >= 2 && g.frames[0].0[0] == 0xFF && g.frames[0].0[1] == 0xD8,
                "initial Linux remote login frame must be JPEG"
            );
            assert!(
                g.frames[0].1["url"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/login")),
                "initial frame metadata URL must be /login: {}",
                g.frames[0].1
            );
        }

        verify_remote_login_viewer_flow(&srv.origin, &rl_session_id, &srv.relay_state);

        let waited = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            102,
            "browser_wait_remote_login",
            &json!({ "session_id": rl_session_id, "timeout_ms": 5000 }),
        ));
        assert_eq!(
            waited["status"], "completed",
            "browser_wait_remote_login returns completed"
        );
        assert!(
            waited["url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/dashboard")),
            "browser_wait_remote_login returns /dashboard URL: {waited}"
        );

        let snap = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            103,
            "browser_snapshot",
            &json!({}),
        ));
        assert!(
            snap["url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/dashboard")),
            "browser_snapshot stays on authenticated /dashboard: {snap}"
        );
        assert!(
            snap["text"]
                .as_str()
                .is_some_and(|t| t.contains("Welcome Authenticated Operator")
                    && t.contains("Remote login session active")),
            "authenticated dashboard content must be readable by AI after remote login: {snap}"
        );

        daemon.terminate_gracefully();
    }

    struct PlanCWsRelayState {
        host_token: String,
        host_ws_connected: bool,
        status: String,
        pending_events: Vec<Value>,
        next_seq: u64,
        meta_updates: Vec<Value>,
        binary_frames: Vec<Vec<u8>>,
    }

    struct PlanCMockServers {
        main_origin: String,
        oauth_origin: String,
        relay_state: Arc<Mutex<PlanCWsRelayState>>,
        stop: Arc<AtomicBool>,
        handles: Vec<thread::JoinHandle<()>>,
    }

    fn handle_plan_c_oauth_http(stream: &mut TcpStream, oauth_origin: &str) {
        let Some(req) = read_e2e_http_req(stream) else {
            return;
        };
        let path = req
            .target
            .split_once('?')
            .map_or(req.target.as_str(), |(p, _)| p);
        if path == "/oauth-btn" {
            let html = format!(
                r#"<!doctype html><html><body style="margin:0;padding:0;">
                <button id="oauth-launch" style="width:100vw;height:100vh;border:0;background:#4285f4;color:#fff;font-size:16px;cursor:pointer;"
                  onclick="window.open('{oauth_origin}/oauth-popup','oauth_pop','width=500,height=600')">Sign in with OAuth</button>
                <script>
                  window.addEventListener('message', function(ev) {{
                    if (ev.data && ev.data.oauth_token && window.parent) {{
                      window.parent.postMessage(ev.data, '*');
                    }}
                  }});
                </script>
                </body></html>"#
            );
            write_e2e_http(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            );
        } else if path == "/oauth-popup" {
            let html = r#"<!doctype html><html><head><title>OAuth Provider</title></head><body>
                <p id="pop-status">Completing OAuth...</p>
                <script>
                  if (window.opener) {
                    window.opener.postMessage({ oauth_token: 'tok-ok-777' }, '*');
                    setTimeout(function() { window.close(); }, 120);
                  }
                </script>
                </body></html>"#;
            write_e2e_http(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            );
        } else {
            write_e2e_http(stream, "404 Not Found", "text/plain", "", b"404");
        }
    }

    impl PlanCMockServers {
        fn start() -> Self {
            let oauth_listener = TcpListener::bind("127.0.0.1:0").expect("bind oauth server");
            let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
            let oauth_origin = format!("http://{oauth_addr}");
            let _ = oauth_listener.set_nonblocking(true);

            let main_listener = TcpListener::bind("127.0.0.1:0").expect("bind main/sync server");
            let main_addr = main_listener.local_addr().expect("main addr");
            let main_origin = format!("http://{main_addr}");
            let _ = main_listener.set_nonblocking(true);

            let relay_state = Arc::new(Mutex::new(PlanCWsRelayState {
                host_token: "plan-c-ws-host-token".to_owned(),
                host_ws_connected: false,
                status: "active".to_owned(),
                pending_events: Vec::new(),
                next_seq: 0,
                meta_updates: Vec::new(),
                binary_frames: Vec::new(),
            }));

            let stop = Arc::new(AtomicBool::new(false));
            let stop_oauth = Arc::clone(&stop);
            let oauth_origin_bg = oauth_origin.clone();
            let oauth_handle = thread::spawn(move || {
                while !stop_oauth.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = oauth_listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let origin_copy = oauth_origin_bg.clone();
                    thread::spawn(move || handle_plan_c_oauth_http(&mut stream, &origin_copy));
                }
            });

            let stop_main = Arc::clone(&stop);
            let state_bg = Arc::clone(&relay_state);
            let oauth_for_main = oauth_origin.clone();
            let main_handle = thread::spawn(move || {
                while !stop_main.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = main_listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut peek = [0u8; 256];
                    let n = stream.peek(&mut peek).unwrap_or(0);
                    if String::from_utf8_lossy(&peek[..n]).contains("/host-ws") {
                        let st = Arc::clone(&state_bg);
                        let stop_ws = Arc::clone(&stop_main);
                        thread::spawn(move || handle_plan_c_host_ws(stream, &st, &stop_ws));
                        continue;
                    }
                    let st = Arc::clone(&state_bg);
                    let oauth_url = oauth_for_main.clone();
                    thread::spawn(move || handle_plan_c_main_http(&mut stream, &oauth_url, &st));
                }
            });

            Self {
                main_origin,
                oauth_origin,
                relay_state,
                stop,
                handles: vec![oauth_handle, main_handle],
            }
        }

        fn push_action(&self, action: &Value) {
            let mut g = self.relay_state.lock().expect("lock plan c state");
            g.next_seq += 1;
            let seq = g.next_seq;
            g.pending_events
                .push(json!({ "seq": seq, "action": action }));
        }
    }

    impl Drop for PlanCMockServers {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for h in self.handles.drain(..) {
                let _ = h.join();
            }
        }
    }

    fn handle_plan_c_host_ws(
        stream: TcpStream,
        state: &Arc<Mutex<PlanCWsRelayState>>,
        stop: &AtomicBool,
    ) {
        let Ok(mut ws) = tungstenite::accept(stream) else {
            return;
        };
        let _ = ws
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(20)));
        {
            let mut g = state.lock().expect("lock plan c state");
            g.host_ws_connected = true;
        }
        let _ = ws.send(tungstenite::Message::Text(
            json!({
                "type": "state",
                "status": "active",
                "viewer_connected": true,
                "last_seq": 0
            })
            .to_string()
            .into(),
        ));
        let mut sent_seq = 0u64;
        while !stop.load(Ordering::Acquire) {
            let (status, batch, last_seq) = {
                let g = state.lock().expect("lock plan c state");
                let batch: Vec<Value> = g
                    .pending_events
                    .iter()
                    .filter(|ev| ev["seq"].as_u64().unwrap_or(0) > sent_seq)
                    .cloned()
                    .collect();
                (g.status.clone(), batch, g.next_seq)
            };
            if status != "active" {
                let _ = ws.send(tungstenite::Message::Text(
                    json!({
                        "type": "state",
                        "status": status,
                        "viewer_connected": false,
                        "last_seq": last_seq
                    })
                    .to_string()
                    .into(),
                ));
                break;
            }
            if !batch.is_empty() {
                sent_seq = last_seq;
                if ws
                    .send(tungstenite::Message::Text(
                        json!({
                            "type": "events",
                            "status": "active",
                            "viewer_connected": true,
                            "last_seq": last_seq,
                            "events": batch
                        })
                        .to_string()
                        .into(),
                    ))
                    .is_err()
                {
                    break;
                }
            }
            match ws.read() {
                Ok(tungstenite::Message::Text(txt)) => {
                    if let Ok(val) = serde_json::from_str::<Value>(txt.as_str())
                        && val["type"] == "meta"
                    {
                        state
                            .lock()
                            .expect("lock plan c state")
                            .meta_updates
                            .push(val["meta"].clone());
                    }
                }
                Ok(tungstenite::Message::Binary(bytes)) => {
                    state
                        .lock()
                        .expect("lock plan c state")
                        .binary_frames
                        .push(bytes.to_vec());
                }
                Ok(tungstenite::Message::Ping(p)) => {
                    let _ = ws.send(tungstenite::Message::Pong(p));
                }
                Ok(tungstenite::Message::Close(_)) => break,
                Ok(_) => {}
                Err(ref err) if crate::remote_login::is_ws_timeout_error(err) => {}
                Err(_) => break,
            }
        }
    }

    fn plan_c_login_page_html(oauth_origin: &str) -> String {
        format!(
            r#"<!doctype html><html><head><title>Plan C Login</title></head>
            <body style="margin:0;padding:0;font-family:sans-serif;">
              <iframe id="oauth-frame" src="{oauth_origin}/oauth-btn"
                style="position:fixed;left:20px;top:20px;width:240px;height:60px;border:0;"></iframe>
              <div id="oauth-result" style="position:fixed;left:300px;top:20px;">waiting</div>
              <form id="login-form" style="position:fixed;left:20px;top:120px;">
                <input id="user-email" name="username" type="email" autocomplete="username"
                  placeholder="メールアドレス"
                  style="display:block;width:280px;height:36px;margin-bottom:16px;" />
                <input id="user-pass" name="password" type="password" autocomplete="current-password"
                  placeholder="パスワード"
                  style="display:block;width:280px;height:36px;" />
              </form>
              <script>
                window.__inputEvents = 0;
                window.__passMatchesAuto = false;
                window.__passLen = 0;
                document.getElementById('user-email').addEventListener('input', function() {{ window.__inputEvents += 1; }});
                document.getElementById('user-pass').addEventListener('input', function() {{
                  window.__passMatchesAuto = (this.value === 'AutoPass!42');
                  window.__passLen = this.value.length;
                }});
                window.addEventListener('message', function(ev) {{
                  if (ev.data && ev.data.oauth_token) {{
                    document.getElementById('oauth-result').textContent = 'OAUTH:' + ev.data.oauth_token;
                  }}
                }});
              </script>
            </body></html>"#
        )
    }

    fn handle_plan_c_main_http(
        stream: &mut TcpStream,
        oauth_origin: &str,
        state: &Arc<Mutex<PlanCWsRelayState>>,
    ) {
        let Some(req) = read_e2e_http_req(stream) else {
            return;
        };
        let path = req
            .target
            .split_once('?')
            .map_or(req.target.as_str(), |(p, _)| p);
        if req.method == "GET" && path == "/page" {
            let html = plan_c_login_page_html(oauth_origin);
            write_e2e_http(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            );
            return;
        }
        if req.method == "POST" && path == "/api/v1/remote-login/sessions" {
            let token = state.lock().expect("lock").host_token.clone();
            let payload = json!({
                "session_id": "plan-c-ws-1",
                "host_token": token,
                "viewer_path": "/login/plan-c-ws-1",
                "status": "active",
                "created_at": "2027-01-01T00:00:00Z",
                "expires_at": "2027-01-01T00:15:00Z",
                "ttl_seconds": 900
            })
            .to_string();
            write_e2e_http(
                stream,
                "201 Created",
                "application/json",
                "",
                payload.as_bytes(),
            );
            return;
        }
        if req.method == "PUT" && path.ends_with("/frame") {
            let meta = req
                .headers
                .get("x-starstream-meta")
                .and_then(|raw| base64::engine::general_purpose::STANDARD.decode(raw).ok())
                .and_then(|bytes: Vec<u8>| serde_json::from_slice::<Value>(&bytes).ok())
                .unwrap_or_else(|| json!({}));
            let mut g = state.lock().expect("lock");
            g.binary_frames.push(req.body.clone());
            g.meta_updates.push(meta);
            let payload = json!({
                "frame_seq": g.binary_frames.len(),
                "status": g.status,
                "viewer_connected": true
            })
            .to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return;
        }
        if req.method == "POST" && (path.ends_with("/complete") || path.ends_with("/cancel")) {
            let next = if path.ends_with("/complete") {
                "completed"
            } else {
                "cancelled"
            };
            state.lock().expect("lock").status = next.to_owned();
            let payload = json!({ "session_id": "plan-c-ws-1", "status": next }).to_string();
            write_e2e_http(stream, "200 OK", "application/json", "", payload.as_bytes());
            return;
        }
        if path == "/api/v1/url-clean-rules" {
            write_e2e_http(
                stream,
                "200 OK",
                "application/json",
                "",
                br#"{"revision":1,"updated_at":"2027-01-01T00:00:00Z","rules":[]}"#,
            );
            return;
        }
        if path == "/api/v1/workspaces" {
            write_e2e_http(
                stream,
                "200 OK",
                "application/json",
                "",
                br#"{"revision":1,"updated_at":"2027-01-01T00:00:00Z","workspaces":[]}"#,
            );
            return;
        }
        write_e2e_http(stream, "404 Not Found", "text/plain", "", b"not found");
    }

    fn wait_focused_dom_element(
        srv: &PlanCMockServers,
        kind: &str,
        require_hit_regions: bool,
        expected_placeholder: Option<&str>,
    ) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let g = srv.relay_state.lock().expect("lock");
            if let Some(meta) = g.meta_updates.iter().rev().find(|m| {
                m["dom_state"]["focused_input"]["input_kind"]
                    .as_str()
                    .is_some_and(|k| k == kind)
            }) {
                let dom = &meta["dom_state"];
                if require_hit_regions {
                    assert!(
                        dom["hit_regions"]
                            .as_array()
                            .is_some_and(|arr| !arr.is_empty()),
                        "dom_state must include interactive hit_regions: {dom}"
                    );
                }
                if let Some(ph) = expected_placeholder {
                    assert_eq!(
                        dom["focused_input"]["placeholder"], ph,
                        "focused_input placeholder must be extracted"
                    );
                }
                if kind == "password" {
                    assert!(
                        dom["focused_input"]["value"].is_null(),
                        "password focused_input.value must always be null"
                    );
                }
                if let Some(eid) = dom["focused_input"]["element_id"].as_str() {
                    return eid.to_owned();
                }
            }
            drop(g);
            thread::sleep(Duration::from_millis(40));
        }
        panic!("focused {kind} input must be reported via dom_state");
    }

    fn verify_plan_c_dom_input_and_autofill(srv: &PlanCMockServers, mcp_url: &str) {
        // 2. Click email input via native GDK -> verify dom_state.focused_input & hit_regions,
        //    then sync text via SetFocusedValue.
        srv.push_action(&json!({ "type": "click", "x": 120.0, "y": 138.0, "button": "left" }));
        let email_eid = wait_focused_dom_element(srv, "email", true, Some("メールアドレス"));
        srv.push_action(&json!({
            "type": "set_focused_value",
            "element_id": email_eid,
            "value": "neon@example.com",
            "submit": false
        }));
        let val_deadline = Instant::now() + Duration::from_secs(5);
        let mut email_synced = false;
        while Instant::now() < val_deadline {
            let ev = parse_tool_json(&mcp_tool_call(
                mcp_url,
                203,
                "browser_evaluate",
                &json!({ "expression": "JSON.stringify({ v: document.getElementById('user-email').value, n: window.__inputEvents })" }),
            ));
            if let Some(s) = ev["value"].as_str()
                && s.contains("neon@example.com")
                && !s.contains("\"n\":0")
            {
                email_synced = true;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            email_synced,
            "SetFocusedValue must update remote input value and emit input events"
        );

        // 3. Click password input and set value -> verify dom_state masks password value as null.
        srv.push_action(&json!({ "type": "click", "x": 120.0, "y": 190.0, "button": "left" }));
        let pw_eid = wait_focused_dom_element(srv, "password", false, None);
        srv.push_action(&json!({
            "type": "set_focused_value",
            "element_id": pw_eid,
            "value": "secret-pw-999",
            "submit": false
        }));
        let pw_mask_deadline = Instant::now() + Duration::from_secs(5);
        let mut pw_masked_verified = false;
        while Instant::now() < pw_mask_deadline {
            let g = srv.relay_state.lock().expect("lock");
            if let Some(meta) = g.meta_updates.iter().rev().find(|m| {
                m["dom_state"]["focused_input"]["input_kind"] == "password"
                    && m["dom_state"]["focused_input"]["value_len"].as_u64() == Some(13)
            }) {
                assert!(
                    meta["dom_state"]["focused_input"]["value"].is_null(),
                    "filled password must NEVER leak plaintext in dom_state.focused_input.value"
                );
                pw_masked_verified = true;
                break;
            }
            drop(g);
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            pw_masked_verified,
            "password input must report value_len=13 with value=null"
        );

        // 4. Remote Autofill one-click injection fills both email and password in one shot.
        srv.push_action(&json!({
            "type": "autofill",
            "expected_origin": srv.main_origin,
            "username": "auto@example.com",
            "password": "AutoPass!42"
        }));
        let fill_deadline = Instant::now() + Duration::from_secs(5);
        let mut autofill_ok = false;
        while Instant::now() < fill_deadline {
            let ev = parse_tool_json(&mcp_tool_call(
                mcp_url,
                204,
                "browser_evaluate",
                &json!({ "expression": "JSON.stringify({ u: document.getElementById('user-email').value, p_ok: window.__passMatchesAuto, p_len: window.__passLen })" }),
            ));
            if let Some(s) = ev["value"].as_str()
                && s.contains("auto@example.com")
                && s.contains("\"p_ok\":true")
                && s.contains("\"p_len\":11")
            {
                autofill_ok = true;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            autofill_ok,
            "RemoteInputAction::Autofill must populate both email and password fields"
        );
    }

    #[test]
    fn linux_headless_webkit2gtk_native_gdk_iframe_oauth_dom_and_autofill_e2e() {
        let bin = starstream_bin_path();
        let temp = tempfile::tempdir().expect("temp dir");
        let state_path = temp.path().join("state.json");
        let state_str = state_path.to_string_lossy().into_owned();

        let srv = PlanCMockServers::start();
        assert_ne!(
            srv.main_origin, srv.oauth_origin,
            "iframe/popup server must be cross-origin on a distinct port"
        );
        let mcp_port = pick_ephemeral_port();
        let mcp_url = format!("http://127.0.0.1:{mcp_port}/mcp");
        let mut daemon = spawn_headless_daemon(&bin, &state_path, mcp_port);

        let _ = run_cli_json(
            &bin,
            &["sync", "set-url", &srv.main_origin, "--state", &state_str],
            None,
        );
        let _ = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            200,
            "browser_navigate",
            &json!({ "url": format!("{}/page", srv.main_origin) }),
        ));
        let req_data = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            201,
            "browser_request_remote_login",
            &json!({ "reason": "Verify native GDK iframe OAuth + DOM input + Autofill" }),
        ));
        let rl_session_id = req_data["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();

        // Wait for host WebSocket upgrade.
        let ws_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < ws_deadline {
            if srv.relay_state.lock().expect("lock").host_ws_connected {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            srv.relay_state.lock().expect("lock").host_ws_connected,
            "Linux host relay must connect over /host-ws WebSocket"
        );

        // 1. Native GDK click on the cross-origin iframe OAuth button -> window.open popup ->
        //    window.opener.postMessage -> window.close() auto-returns to parent tab!
        srv.push_action(&json!({ "type": "click", "x": 120.0, "y": 50.0, "button": "left" }));
        let oauth_deadline = Instant::now() + Duration::from_secs(10);
        let mut oauth_completed = false;
        while Instant::now() < oauth_deadline {
            let snap = parse_tool_json(&mcp_tool_call(
                &mcp_url,
                202,
                "browser_snapshot",
                &json!({}),
            ));
            if snap["url"].as_str().is_some_and(|u| u.ends_with("/page"))
                && snap["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("OAUTH:tok-ok-777"))
            {
                oauth_completed = true;
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(
            oauth_completed,
            "native GDK click in cross-origin iframe must open related-view OAuth popup, deliver window.opener.postMessage, and close back to parent tab"
        );

        verify_plan_c_dom_input_and_autofill(&srv, &mcp_url);

        srv.relay_state.lock().expect("lock").status = "completed".to_owned();
        let waited = parse_tool_json(&mcp_tool_call(
            &mcp_url,
            205,
            "browser_wait_remote_login",
            &json!({ "session_id": rl_session_id, "timeout_ms": 5000 }),
        ));
        assert_eq!(
            waited["status"], "completed",
            "WS relay completes cleanly after server signals completed"
        );

        daemon.terminate_gracefully();
    }
}
