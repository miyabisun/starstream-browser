//! Automated macOS real-window (`NSWindow` + `WKWebView`) UI, isolation, LRU, and autofill harness.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fmt::Write as _,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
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

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    controller::{
        AppController, PlatformEffect, StatusTone, VaultConnectionMode, VaultSessionStore,
        WindowViewModel,
    },
    macos::{
        AutofillTarget, connected_screens, execute_effects, install_runtime,
        perform_live_verified_autofill, shutdown_runtime_now, ss_macos_app_init,
        ss_macos_app_teardown, ss_macos_capture_window_png,
        ss_macos_find_running_app_by_executable, ss_macos_finish_launching_count,
        ss_macos_has_active_state_flush_timer, ss_macos_is_observing_appearance,
        ss_macos_managed_display_spaces_json_copy, ss_macos_nsapp_browser_window_count,
        ss_macos_open_window_count, ss_macos_pid_is_alive, ss_macos_pump_runloop_ms,
        ss_macos_query_onscreen_window_for_pid, ss_macos_query_running_app_by_pid,
        ss_macos_read_pasteboard_string, ss_macos_release_custom_pasteboard,
        ss_macos_remove_datastore_sync, ss_macos_request_terminate_running_app,
        ss_macos_schedule_state_flush, ss_macos_sync_all_window_placements,
        ss_macos_terminate_and_wait_pid, ss_macos_webview_eval_js_sync,
        ss_macos_webview_live_url_copy, ss_macos_webview_show_active,
        ss_macos_webview_spawn_or_restore, ss_macos_webview_test_context_menu_json,
        ss_macos_window_active_webview_is_loading, ss_macos_window_close, ss_macos_window_create,
        ss_macos_window_fill_and_submit_vault_unlock, ss_macos_window_focus,
        ss_macos_window_focused_overlay_field_copy,
        ss_macos_window_invoke_stack_context_menu_title,
        ss_macos_window_invoke_tab_context_menu_title,
        ss_macos_window_invoke_workspace_plus_menu_item,
        ss_macos_window_invoke_workspace_select_menu_item, ss_macos_window_live_webview_count,
        ss_macos_window_perform_close, ss_macos_window_placement_json_copy,
        ss_macos_window_set_content_size, ss_macos_window_set_placement,
        ss_macos_window_sidebar_scroll_offset_y, ss_macos_window_stack_context_menu_titles_json,
        ss_macos_window_tab_context_menu_titles_json,
        ss_macos_window_workspace_select_menu_titles_json, sync_window_ui_now, take_owned_cstring,
        with_controller, with_controller_mut,
    },
    storage::{PersistedBrowserState, load_state, save_state_atomic},
    tabs::{TabId, TabStackId},
    theme::{
        DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MAX_CHROME_HEIGHT_PX, MIN_WINDOW_HEIGHT,
        MIN_WINDOW_WIDTH, SystemAppearance, ThemeMode,
    },
    ui_state::{ActiveOverlay, ShortcutCommand, parse_image_dimensions, parse_png_dimensions},
    vaultwarden::{
        BITWARDEN_CLIENT_NAME, BITWARDEN_CLIENT_VERSION, KdfConfig, SecretString, SymmetricKey,
        SyncCipher, SyncFolder, SyncLogin, SyncPayload, SyncProfile, SyncUri, VaultError,
        VaultSessionResumeMaterial, derive_master_key, derive_master_password_hash,
        encrypt_cose_type7_utf8, encrypt_type2, stretch_master_key,
    },
    workspace::{ConnectedScreen, WindowId, WindowRect},
};

const SMOKE_PASTEBOARD_NAME: &str = "io.github.miyabisun.starstream-browser.smoke-verify";

#[derive(Debug, Serialize)]
pub struct TabLruStepMetric {
    pub step_label: String,
    pub virtual_tab_count: usize,
    pub rust_live_webview_count: usize,
    pub native_live_webview_count: u32,
}

#[derive(Debug, Serialize)]
pub struct IsolationMetrics {
    pub workspace_a_cookie: String,
    pub workspace_b_cookie_before_set: String,
    pub workspace_b_cookie_after_set: String,
    pub workspace_a_cookie_recheck: String,
    pub deleted_workspace_datastore_removed: bool,
}

#[derive(Debug, Serialize)]
pub struct TabRestoreMetrics {
    pub restored_url: String,
    pub target_scroll_y: f64,
    pub restored_scroll_y: f64,
    pub scroll_restored_accurately: bool,
}

#[derive(Debug, Serialize)]
pub struct ControlledAutofillMetrics {
    pub preferred_folder_ranked_first: bool,
    pub single_candidate_autofill_applied: bool,
    pub clipboard_totp_matched: bool,
    pub totp_digits: usize,
    pub input_events_count: u64,
    pub change_events_count: u64,
}

#[derive(Debug, Serialize)]
pub struct SecurityGuardMetrics {
    pub controlled_credentials_matched: bool,
    pub cross_origin_dom_untouched: bool,
    pub vault_locked_cleanly: bool,
}

#[derive(Debug, Serialize)]
pub struct ProvisionalWorldGuardMetrics {
    pub isolated_client_world_survived_prototype_pollution: bool,
    pub provisional_navigation_autofill_blocked: bool,
    pub provisional_navigation_url_not_spoofed: bool,
}

#[derive(Debug, Serialize)]
pub struct LifecycleNavigationMetrics {
    pub spa_push_state_tracked: bool,
    pub window_close_released_workspace_and_gwindows: bool,
    pub async_vault_unlock_succeeded: bool,
    pub scrollable_tab_strip_verified_tabs: usize,
}

#[derive(Debug, Serialize)]
pub struct ReinitSafetyMetrics {
    pub consecutive_reinit_succeeded: bool,
    pub finish_launching_count: u32,
    pub pre_reinit_nsapp_windows: u32,
    pub post_reinit_nsapp_windows: u32,
    pub timer_cleared_on_reinit: bool,
    pub appearance_kvo_active_after_reinit: bool,
}

#[derive(Debug, Serialize)]
pub struct LaunchTargetMetric {
    pub mode: String,
    pub pid: i32,
    pub activation_policy: i64,
    pub window_number: u32,
    pub window_width: f64,
    pub window_height: f64,
    pub png_width: u32,
    pub png_height: u32,
    pub screenshot: String,
    pub stayed_resident_and_terminated_cleanly: bool,
    pub webview_loaded_loopback_page: bool,
}

#[derive(Debug, Serialize)]
pub struct HeadlessGuardMetrics {
    pub bundled_rejected_without_windowserver: bool,
    pub bare_rejected_without_windowserver: bool,
    pub bundled_exit_code: Option<i32>,
    pub bare_exit_code: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct AppLaunchVerificationMetrics {
    pub app_bundle_open_a: LaunchTargetMetric,
    pub bare_binary_direct: LaunchTargetMetric,
    pub headless_guard: HeadlessGuardMetrics,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceHeaderSmokeMetrics {
    pub shared_bitwarden_across_workspaces: bool,
    pub workspace_select_menu_switched_window: bool,
    pub workspace_plus_menu_create_and_manage_modes: bool,
}

#[derive(Debug, Serialize)]
pub struct PinnedTabSmokeMetrics {
    pub vertical_scroll_offset_at_16_min_window: f64,
    pub vertical_scroll_offset_at_22_default_window: f64,
    pub pinned_tab_blocked_cmd_w_close: bool,
    pub pinned_state_persisted_to_disk: bool,
}

#[derive(Debug, Serialize)]
pub struct LinkStackContextMenuMetrics {
    pub webview_link_opened_in_stack: bool,
    pub shadow_dom_link_opened_in_stack: bool,
    pub non_link_and_javascript_link_omitted_stack_menu: bool,
}

#[derive(Debug, Serialize)]
pub struct VerticalTabsStacksMetrics {
    pub workspace_header: WorkspaceHeaderSmokeMetrics,
    pub pinned_and_scroll: PinnedTabSmokeMetrics,
    pub tab_stack_lifecycle_verified: bool,
    pub link_context_menu: LinkStackContextMenuMetrics,
}

#[derive(Debug, Serialize)]
pub struct VaultGeneratorSmokeMetrics {
    pub locked_generator_verified: bool,
    pub right_click_generated_and_filled: bool,
    pub toolbar_fill_avoided_current_password: bool,
}

#[derive(Debug, Serialize)]
pub struct VaultCrudSmokeMetrics {
    pub created_cipher_verified: bool,
    pub edited_cipher_verified: bool,
    pub deleted_cipher_verified: bool,
    pub manual_resync_item_count: usize,
}

#[derive(Debug, Serialize)]
pub struct VaultGeneratorCrudMetrics {
    pub generator: VaultGeneratorSmokeMetrics,
    pub crud: VaultCrudSmokeMetrics,
}

#[derive(Debug, Serialize)]
pub struct OpenPanelCoreMetrics {
    pub single_file_matched: bool,
    pub multiple_files_matched: bool,
    pub directory_webkit_relative_path_matched: bool,
}

#[derive(Debug, Serialize)]
pub struct OpenPanelEdgeMetrics {
    pub cancel_handled_cleanly: bool,
    pub popup_window_matched: bool,
}

#[derive(Debug, Serialize)]
pub struct FileDropFormMetrics {
    pub single_file_and_multipart_post_matched: bool,
    pub hidden_label_input_matched: bool,
    pub multi_files_onto_single_input_took_first: bool,
}

#[derive(Debug, Serialize)]
pub struct FileDropAdvancedMetrics {
    pub directory_recursive_matched: bool,
    pub custom_html5_dropzone_matched: bool,
    pub file_promise_materialized_and_loaded: bool,
}

#[derive(Debug, Serialize)]
pub struct FileDropBoundaryMetrics {
    pub dismissed_non_modal_popover: bool,
    pub background_blocked_file_navigation: bool,
}

#[derive(Debug, Serialize)]
pub struct FormFileUploadDropMetrics {
    pub open_panel_core: OpenPanelCoreMetrics,
    pub open_panel_edge: OpenPanelEdgeMetrics,
    pub file_drop_form: FileDropFormMetrics,
    pub file_drop_advanced: FileDropAdvancedMetrics,
    pub file_drop_boundary: FileDropBoundaryMetrics,
}

#[derive(Debug, Serialize)]
pub struct WindowRestoreMetrics {
    pub connected_screen_count: usize,
    pub distinct_displays_tested: usize,
    pub negative_coord_display_tested: bool,
    pub distinct_spaces_tested: usize,
    pub inactive_space_tested: bool,
    pub max_position_error_pt: f64,
    pub max_size_error_pt: f64,
    pub restored_windows_verified: usize,
    pub active_spaces_unchanged: bool,
}

#[derive(Debug, Serialize)]
pub struct SmokeMetrics {
    frontmost_app_pid: i32,
    final_frontmost_app_pid: i32,
    frontmost_changes: u32,
    oauth: OAuthMetrics,
    downloads: DownloadMetrics,
    pub form_file_upload_and_drop: FormFileUploadDropMetrics,
    pub window_restore: WindowRestoreMetrics,
    forbidden_update_requests: usize,
    pub chrome_height_px: u32,
    pub default_window_chrome_ratio: f64,
    pub min_window_chrome_ratio: f64,
    pub cookie_isolated: bool,
    pub live_webview_count: u32,
    pub max_live_webviews_observed: u32,
    pub autofill_applied: bool,
    pub origin_mismatch_blocked: bool,
    pub vault_unlocked_item_count: usize,
    pub vault_generator_and_crud: VaultGeneratorCrudMetrics,
    pub reinit_safety: ReinitSafetyMetrics,
    pub app_launch: AppLaunchVerificationMetrics,
    pub isolation: IsolationMetrics,
    pub vertical_tabs_and_stacks: VerticalTabsStacksMetrics,
    pub tab_lru_steps: Vec<TabLruStepMetric>,
    pub tab_restore: TabRestoreMetrics,
    pub autofill: ControlledAutofillMetrics,
    pub security: SecurityGuardMetrics,
    pub provisional_and_world_guard: ProvisionalWorldGuardMetrics,
    pub lifecycle_and_navigation: LifecycleNavigationMetrics,
    pub screenshots: Vec<String>,
}

type LastFormUploadSlot = Arc<Mutex<Option<(String, Vec<u8>)>>>;
type RecordedSharesSlot = Arc<Mutex<Vec<serde_json::Value>>>;

struct LoopbackServerHandle {
    base_url: String,
    stop_flag: Arc<AtomicBool>,
    observed_paths: Arc<Mutex<BTreeSet<String>>>,
    last_form_upload: LastFormUploadSlot,
    recorded_shares: RecordedSharesSlot,
}

impl Drop for LoopbackServerHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(addr) = self.base_url.strip_prefix("http://") {
            let _ = std::net::TcpStream::connect(addr);
        }
    }
}

struct SmokeKeychain {
    store: super::MacosKeychainSessionStore,
    path: String,
}

impl SmokeKeychain {
    fn create(path: &Path) -> Result<Self, String> {
        let service = CString::new(format!(
            "dev.starstream.browser.smoke.{}",
            std::process::id()
        ))
        .map_err(|e| e.to_string())?;
        let store = super::MacosKeychainSessionStore::new(service, Some(path))?;
        let path = path
            .to_str()
            .ok_or("non-UTF-8 smoke keychain path")?
            .to_owned();
        run_checked_cmd(
            "/usr/bin/security",
            &["create-keychain", "-p", "starstream-smoke", &path],
        )?;
        // Install the cleanup guard before unlocking so failures also remove the file.
        let guard = Self { store, path };
        run_checked_cmd(
            "/usr/bin/security",
            &["unlock-keychain", "-p", "starstream-smoke", &guard.path],
        )?;
        Ok(guard)
    }
}

impl Drop for SmokeKeychain {
    fn drop(&mut self) {
        if let Err(error) = self.store.delete() {
            eprintln!("Smoke Keychain cleanup failed: {error}");
        }
        if let Err(error) = run_checked_cmd("/usr/bin/security", &["delete-keychain", &self.path])
            && Path::new(&self.path).exists()
        {
            eprintln!("Smoke Keychain removal failed: {error}");
        }
    }
}

struct SmokeEnv {
    keychain: SmokeKeychain,
    frontmost: i32,
    temp_dir: PathBuf,
    state_path: PathBuf,
    out_dir: PathBuf,
    origin_a: String,
    origin_a_hits: Arc<Mutex<BTreeSet<String>>>,
    origin_a_last_upload: LastFormUploadSlot,
    origin_a_shares: RecordedSharesSlot,
    origin_b: String,
    origin_b_hits: Arc<Mutex<BTreeSet<String>>>,
    vault_url: String,
    vault_email: String,
    vault_pw: String,
    pb_cstr: CString,
    created_workspaces: Vec<Uuid>,
    screenshots: Vec<String>,
}

impl SmokeEnv {
    fn has_origin_a_hit(&self, expected_path: &str) -> bool {
        self.origin_a_hits
            .lock()
            .is_ok_and(|set| set.contains(expected_path))
    }
}

const LOGIN_PAGE_CSS: &str = r"
  :root { color-scheme: light dark; --bg: #131517; --card: #22262a; --side: #1a1d20; --border: #2d3238; --ctrl: #6d757f; --sunken: #0e1012; --fg: #eceff2; --muted: #97a0aa; --ok-bg: #152d20; --ok-fg: #4ac47c; }
  @media (prefers-color-scheme: light) {
    :root { --bg: #f6f7f8; --card: #ffffff; --side: #edeff2; --border: #dcdfe4; --ctrl: #818891; --sunken: #f0f2f4; --fg: #1c2024; --muted: #586069; --ok-bg: #e7f5ec; --ok-fg: #176d3b; }
  }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: var(--bg); color: var(--fg); padding: 28px 32px; }
  .layout { display: flex; gap: 24px; align-items: flex-start; max-width: 920px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 24px; width: 390px; }
  .side { background: var(--side); border: 1px solid var(--border); border-radius: 12px; padding: 20px; width: 300px; }
  h1 { margin: 0 0 6px 0; font-size: 20px; font-weight: 600; }
  p.sub { margin: 0 0 18px 0; font-size: 13px; color: var(--muted); }
  label { display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin: 0 0 6px 0; }
  input { box-sizing: border-box; width: 100%; padding: 9px 10px; margin: 0 0 14px 0; border-radius: 6px; border: 1px solid var(--ctrl); background: var(--sunken); color: var(--fg); font-size: 13px; font-variant-numeric: tabular-nums; }
  .state-row { font-size: 13px; margin: 8px 0; color: var(--fg); font-variant-numeric: tabular-nums; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 9999px; font-size: 12px; background: var(--ok-bg); color: var(--ok-fg); border: 1px solid var(--ok-fg); }
";

const LOGIN_PAGE_SCRIPT: &str = r#"
  window.__controlled = { username: "", password: "", totp: "", inputEvents: 0, changeEvents: 0 };
  function bindControlled(id, key) {
    const el = document.getElementById(id);
    el.addEventListener("input", function(e) {
      window.__controlled[key] = e.target.value;
      window.__controlled.inputEvents += 1;
      renderState();
    });
    el.addEventListener("change", function(e) {
      window.__controlled[key] = e.target.value;
      window.__controlled.changeEvents += 1;
      renderState();
    });
  }
  function renderState() {
    const s = window.__controlled;
    document.getElementById("state-user").textContent = "User: " + (s.username || "(未入力)");
    document.getElementById("state-pass").textContent = "Password: " + s.password.length + " 文字";
    document.getElementById("state-totp").textContent = "TOTP: " + (s.totp || "(未入力)");
    document.getElementById("state-events").textContent = "Events: input=" + s.inputEvents + " / change=" + s.changeEvents;
    if (s.username && s.password && s.totp) {
      document.getElementById("sync-status").textContent = "Controlled State 同期完了";
    }
  }
  bindControlled("login-user", "username");
  bindControlled("login-pass", "password");
  bindControlled("login-totp", "totp");
"#;

fn login_page_html(portal_label: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>{portal_label}</title><style>{LOGIN_PAGE_CSS}</style></head>
<body>
  <div class="layout">
    <form class="card" id="portal-form" onsubmit="return false;">
      <h1>{portal_label}</h1>
      <p class="sub">Workspace 分離セッション認証フォーム</p>
      <label for="login-user">メールアドレス</label>
      <input id="login-user" name="username" type="email" autocomplete="username" placeholder="name@work.example">
      <label for="login-pass">パスワード</label>
      <input id="login-pass" name="password" type="password" autocomplete="current-password" placeholder="パスワード">
      <label for="login-totp">ワンタイムコード (TOTP)</label>
      <input id="login-totp" name="totp" type="text" autocomplete="one-time-code" placeholder="6 桁コード">
    </form>
    <div class="side">
      <div id="sync-status" class="badge">Controlled Input 待機中</div>
      <div class="state-row" id="state-user">User: (未入力)</div>
      <div class="state-row" id="state-pass">Password: 0 文字</div>
      <div class="state-row" id="state-totp">TOTP: (未入力)</div>
      <div class="state-row" id="state-events">Events: input=0 / change=0</div>
    </div>
  </div>
  <script>{LOGIN_PAGE_SCRIPT}</script>
</body>
</html>"#
    )
}

fn signup_page_html() -> String {
    format!(
        r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Starstream Account Registration</title><style>{LOGIN_PAGE_CSS}</style></head>
<body>
  <div class="layout">
    <form class="card" id="signup-form" onsubmit="return false;">
      <h1>アカウント新規登録</h1>
      <p class="sub">パスワード生成・右クリック注入・新規登録検証フォーム</p>
      <label for="signup-user">メールアドレス</label>
      <input id="signup-user" name="email" type="email" autocomplete="username" value="new-user@work.example">
      <label for="signup-old-pw">現在のパスワード</label>
      <input id="signup-old-pw" name="current_password" type="password" autocomplete="current-password" value="Old-Untouched-1!">
      <label for="signup-new-pw">新しいパスワード</label>
      <input id="signup-new-pw" name="new_password" type="password" autocomplete="new-password">
      <label for="signup-confirm-pw">確認用パスワード</label>
      <input id="signup-confirm-pw" name="confirm_password" type="password" autocomplete="new-password">
    </form>
  </div>
  <script>
    window.__signupControlled = {{
      username: "new-user@work.example",
      oldPassword: "Old-Untouched-1!",
      newPassword: "",
      confirmPassword: "",
      inputEvents: 0,
      changeEvents: 0
    }};
    function bindSignup(id, key) {{
      const el = document.getElementById(id);
      el.addEventListener("input", function(e) {{
        window.__signupControlled[key] = e.target.value;
        window.__signupControlled.inputEvents += 1;
      }});
      el.addEventListener("change", function(e) {{
        window.__signupControlled[key] = e.target.value;
        window.__signupControlled.changeEvents += 1;
      }});
    }}
    bindSignup("signup-user", "username");
    bindSignup("signup-old-pw", "oldPassword");
    bindSignup("signup-new-pw", "newPassword");
    bindSignup("signup-confirm-pw", "confirmPassword");
  </script>
</body>
</html>"#
    )
}

fn links_hub_page_html() -> String {
    r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Starstream Links Hub</title></head>
<body style="margin:0;padding:28px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;">
  <div style="max-width:560px;padding:22px;border-radius:12px;background:#22262a;border:1px solid #2d3238;">
    <h1 style="margin:0 0 12px 0;font-size:18px;">ドキュメント参照リンク一覧</h1>
    <p id="plain-paragraph" style="margin:0 0 14px 0;color:#97a0aa;font-size:13px;">右クリックのタブスタック起動検証ページです。</p>
    <p style="margin:0 0 10px 0;"><a id="normal-link" href="/article/2" style="color:#7fb0e5;">Spec Note #2 を開く</a></p>
    <p><a id="blank-link" href="/article/3" target="_blank">Spec Note #3 を開く</a></p>
    <div id="shadow-host" style="margin:0 0 10px 0;"></div>
    <p style="margin:0 0 10px 0;"><a id="download-link" href="/media/linked-file.png" style="color:#7fb0e5;">Download Linked Image</a></p>
    <p style="margin:0 0 10px 0;"><a id="missing-download-link" href="/media/missing-img.png" style="color:#97a0aa;">Missing Image Link</a></p>
    <p style="margin:0;"><a id="js-link" href="javascript:void(0)" style="color:#97a0aa;">JavaScript アクション</a></p>
    <div style="display:flex;gap:12px;margin-top:16px">
      <img id="plain-img" src="/media/sample.png" width="48" height="48">
      <div id="overlay-wrap" style="position:relative;width:80px;height:48px">
        <img src="/media/overlay.png" style="opacity:0;position:absolute;inset:0;width:100%;height:100%">
        <div id="overlay-cover" style="position:relative">overlay</div>
      </div>
      <a id="img-link" href="/article/2"><img id="linked-img" src="/media/linked.png" width="48" height="48"></a>
      <img id="data-img" width="48" height="48" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=">
      <img id="query-img" src="/media/photo?format=png&name=large" width="48" height="48">
      <img id="blob-img" width="48" height="48">
    </div>
  </div>
  <script>
    const host = document.getElementById("shadow-host");
    const root = host.attachShadow({ mode: "open" });
    root.innerHTML = '<a id="shadow-link" href="/article/3" style="color:#7fb0e5;"><span id="shadow-inner">Shadow Spec Note #3 を開く</span></a>';
    const raw = atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=");
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    document.getElementById("blob-img").src = URL.createObjectURL(new Blob([bytes], { type: "image/png" }));
  </script>
</body>
</html>"#
        .to_owned()
}

const SPA_HUB: &str = r#"<!doctype html>
<head><meta charset="utf-8"><title>Starstream Links Hub</title></head>
<article id="spa-article">
  <a id="spa-link" href="/article/2"><span>SPA link</span></a>
  <a id="spa-blank-link" href="/article/3" target="_blank">External link</a>
</article>
<button id="win-open-btn" onclick="window.open('/article/4', '_blank')">Open</button>
<form id="spa-post-form" method="post" action="/spa-post-echo" target="_blank">
  <input type="hidden" name="token" value="kept">
  <button id="spa-post-btn" type="submit">Submit</button>
</form>
<script>
  window.spaHijacked = '';
  document.getElementById('spa-article').addEventListener('click', () => {
    window.spaHijacked = 'article';
    history.pushState({}, '', '/hijacked-article');
  });
  document.getElementById('spa-link').addEventListener('click', e => {
    e.preventDefault();
    // Keep the article router from overwriting the link router's result.
    e.stopPropagation();
    window.spaHijacked = 'link';
    history.pushState({}, '', '/hijacked-link');
  });
</script>"#;

fn article_page_html(index: usize) -> String {
    let mut sections = String::new();
    for sec in 1..=14 {
        let top_px = (sec - 1) * 240;
        let _ = write!(
            sections,
            r#"<section style="height:220px;margin-bottom:20px;padding:18px;border-radius:8px;background:#22262a;border:1px solid #2d3238;">
                <h2 style="margin:0 0 8px 0;font-size:16px;">Document {index} — Section {sec} (offset {top_px}px)</h2>
                <p style="margin:0;color:#97a0aa;font-size:14px;">Virtual Tab LRU とスクロール位置復元の実機検証セクションです。</p>
               </section>"#
        );
    }
    format!(
        r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Spec Note #{index}</title></head>
<body style="margin:0;padding:24px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;">
  <h1 style="margin:0 0 16px 0;font-size:20px;">Starstream Spec Note #{index}</h1>
  {sections}
</body>
</html>"#
    )
}

const DOWNLOAD_PAGE: &str = r#"<!doctype html><meta charset="utf-8"><title>Downloads</title>
<style>
:root {color-scheme:light dark;font:16px system-ui}
body {margin:48px auto;max-width:640px;padding:24px}
button,a {font:inherit;margin:6px;padding:8px}
</style>
<h1>Downloads</h1>
<form method="post" action="/downloads/order">
<input type="hidden" name="id" value="1"><button id="order">Download purchase</button>
<button id="post" formaction="/downloads/post" formtarget="_blank">Open purchase</button></form>
<a id="redirect" href="/downloads/redirect">Redirect</a>
<a id="binary" href="/downloads/payload.bin">Binary</a>
<a id="client" download="client-export.txt" href="/downloads/plain">Export</a>
<button id="blob" onclick="saveBlob()">Save text</button>
<a id="data" download="data.txt" href="data:text/plain,data%20bytes">Save data</a>
<a id="blank" target="_blank" href="/downloads/blank">New tab</a>
<button id="open" onclick="window.open('/downloads/open','_blank')">Open</button>
<button id="popup" onclick="window.open('/downloads/popup','_blank','width=500,height=640')">Popup</button>
<iframe hidden id="frame"></iframe>
<button id="hidden" onclick="document.querySelector('iframe').src='/downloads/hidden'">Frame</button>
<button id="receipt" onclick="window.open(receiptURL,'_blank')">View receipt</button>
<button id="gate" onclick="if (window.accepted=confirm('Download?')) location.href='/downloads/gate'">Confirm download</button>
<script>
const receiptURL=URL.createObjectURL(new Blob(['<p>Receipt</p>'],{type:'text/html'}));
function saveBlob(){
    const link=document.createElement('a');
    link.download='blob.txt';
    link.href=URL.createObjectURL(new Blob(['blob bytes'],{type:'text/plain'}));
    document.body.append(link);
    link.click();
    link.remove();
}
</script>"#;

fn serve_download(
    mut stream: &std::net::TcpStream,
    path: &str,
    post_body: &[u8],
) -> std::io::Result<()> {
    if path == "/downloads/redirect" {
        return stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /downloads/escaped\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    let (mime, filename, body) = match path {
        "/downloads/page" => ("text/html", "", DOWNLOAD_PAGE.as_bytes()),
        "/downloads/order" if post_body == b"id=1" => (
            "application/octet-stream",
            "purchased-pack.bin",
            &b"pack\0\xff"[..],
        ),
        "/downloads/order" if post_body == b"id=2" => (
            "application/octet-stream",
            "purchased-pack.bin",
            &b"second pack"[..],
        ),
        "/downloads/post" if post_body == b"id=2" => ("text/plain", "post.txt", &b"posted"[..]),
        "/downloads/escaped" => ("text/plain", "../../evil/escaped.txt", &b"contained"[..]),
        "/downloads/payload.bin" => ("application/octet-stream", "", &b"\x00\x01\xff"[..]),
        "/downloads/plain" => ("text/plain", "", &b"client bytes"[..]),
        "/downloads/blank" => ("text/plain", "blank.txt", &b"blank"[..]),
        "/downloads/open" => ("text/plain", "open.txt", &b"opened"[..]),
        "/downloads/popup" => ("text/plain", "popup.txt", &b"popup"[..]),
        "/downloads/hidden" => ("text/plain", "hidden.txt", &b"frame"[..]),
        "/downloads/gate" => ("text/plain", "confirmed.txt", &b"confirmed"[..]),
        _ => {
            return stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nCache-Control: no-store\r\n"
    )?;
    if !filename.is_empty() {
        write!(
            stream,
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        )?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.flush()?;
    if matches!(
        path,
        "/downloads/open" | "/downloads/popup" | "/downloads/post" | "/downloads/blank"
    ) {
        // Finish after the empty child has been detached.
        thread::sleep(Duration::from_millis(250));
    }
    stream.write_all(body)
}

fn serve_oauth(mut stream: &std::net::TcpStream, path: &str, body: &[u8]) {
    let (status, headers, page) = match path {
        "/oauth/start" => ("302 Found", "Location: /oauth/consent\r\n", ""),
        "/oauth/consent" => ("302 Found", "Location: /oauth/callback\r\n", ""),
        "/oauth/post" if body != b"code=ok" => ("400 Bad Request", "", ""),
        "/oauth/callback" | "/oauth/post" | "/oauth/tab" => ("200 OK", "", OAUTH_CHILD),
        "/oauth/opener" => ("200 OK", "", OAUTH_OPENER),
        _ => ("404 Not Found", "", ""),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{headers}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
}

const OAUTH_OPENER: &str = r#"
<!doctype html><title>OAuth opener</title>
<a id="blank-link" href="/oauth/tab" target="_blank">Open tab</a>
<form id="post" method="POST" action="/oauth/post" target="oauth_post">
<input name="code" value="ok"></form>
<script>
window.readyPath = '';
window.done = '';
window.addEventListener('message', event => {
    if (event.origin !== location.origin || event.source !== window.child) return;
    if (event.data.type === 'ready') window.readyPath = event.data.path;
    if (event.data.type === 'oauth_done') window.done = event.data.token;
});
</script>"#;

const OAUTH_CHILD: &str = r#"
<!doctype html><title>OAuth confirmation</title>
<style>
:root { color-scheme: light dark; font: 15px system-ui; }
body { margin: 32px; }
h1 { font-size: 20px; }
</style>
<h1>OAuth confirmation</h1><p>Waiting for authorization.</p>
<script>
if (window.opener !== null) {
    window.addEventListener('message', event => {
        if (event.source !== window.opener || event.data !== 'finish') return;
        window.opener.postMessage({ type: "oauth_done", token: "ok" }, "*");
        window.close();
    });
    window.opener.postMessage({ type: "ready", path: location.pathname }, "*");
}
</script>"#;

fn with_mock_icon(raw_target: &str, body: &str) -> String {
    let icon = match raw_target {
        "/missing-icon" => "/missing-icon.png",
        "/http-redirect-icon" => "/icon-to-origin-b",
        _ => "/favicon.png",
    };
    body.replacen(
        "<head>",
        &format!(r#"<head><link rel="icon" href="{icon}">"#),
        1,
    )
}

fn serve_mock_icon(
    mut stream: &std::net::TcpStream,
    raw_target: &str,
    redirect: Option<&str>,
) -> bool {
    if raw_target == "/icon-to-origin-b"
        && let Some(location) = redirect
    {
        let _ = write!(
            stream,
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return true;
    }

    if matches!(
        raw_target,
        "/favicon.png"
            | "/media/sample.png"
            | "/media/overlay.png"
            | "/media/linked.png"
            | "/media/linked-file.png"
            | "/media/photo?format=png&name=large"
    ) {
        let png = crate::favicon::sample_png([35, 112, 210]);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            png.len()
        );
        let _ = stream.write_all(&png);
        return true;
    }
    if raw_target == "/media/missing-img.png" {
        let html = b"<html>Not Found</html>";
        let _ = write!(
            stream,
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            html.len()
        );
        let _ = stream.write_all(html);
        return true;
    }
    if matches!(raw_target, "/missing-icon.png" | "/favicon.ico") {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return true;
    }

    false
}

fn serve_clean_rules(
    mut stream: &std::net::TcpStream,
    store: &Mutex<serde_json::Value>,
    body: &[u8],
) {
    let Ok(mut state) = store.lock() else { return };
    if !body.is_empty() {
        let Ok(request) = serde_json::from_slice::<serde_json::Value>(body) else {
            return;
        };
        if request["base_revision"] != state["revision"] {
            return;
        }
        state["rules"] = request["rules"].clone();
        state["revision"] = serde_json::json!(state["revision"].as_u64().unwrap_or_default() + 1);
    } else if state["revision"] == 6 {
        // Simulate a newer remote snapshot for the manual pull.
        state["revision"] = serde_json::json!(7);
    }
    let response = state.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    );
}

fn mock_request_headers(reader: &mut impl BufRead) -> (Option<usize>, String, String) {
    let mut content_length = None;
    let mut cookie_hdr = String::new();
    let mut content_type = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("cookie") {
                v.trim().clone_into(&mut cookie_hdr);
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("content-type") {
                v.trim().clone_into(&mut content_type);
            }
        }
    }

    (content_length, cookie_hdr, content_type)
}

const FORM_UPLOAD_PAGE_HTML: &str = r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Starstream Form Upload</title>
<style>
  :root { color-scheme: dark; font: 13px -apple-system, sans-serif; }
  body { margin: 0; padding: 16px; background: #131517; color: #eceff2; }
  .col { width: 380px; }
  input[type=file] { display: block; width: 320px; height: 30px; margin: 6px 0; }
  #hidden-file-label { display: inline-block; width: 320px; height: 34px; line-height: 34px; padding: 0 10px; border: 1px dashed #6d757f; margin: 6px 0; }
  #custom-dropzone { width: 320px; height: 42px; line-height: 42px; padding: 0 10px; border: 1px solid #6d757f; margin: 6px 0; }
  #plain-bg { width: 320px; height: 38px; line-height: 38px; padding: 0 10px; margin: 6px 0; background: #1a1d20; }
  button { height: 28px; margin: 4px 0; }
</style></head>
<body>
  <div class="col">
    <form id="upload-form" method="POST" action="/form-upload-submit" enctype="multipart/form-data" target="upload-frame">
      <input id="single-file" name="upload_file" type="file">
      <button id="submit-btn" type="submit">Upload</button>
    </form>
    <iframe id="upload-frame" name="upload-frame" style="width:20px;height:10px;border:0;"></iframe>
    <input id="multi-file" type="file" multiple>
    <input id="dir-file" type="file" webkitdirectory>
    <input id="hidden-file" type="file" hidden>
    <label id="hidden-file-label" for="hidden-file">Drop onto hidden file label</label>
    <div id="custom-dropzone">Custom HTML5 Dropzone</div>
    <div id="plain-bg">Plain Background Area</div>
    <button id="open-popup-btn" type="button" onclick="window.open('/form-upload-popup','_blank','width=500,height=560')">Open Popup Form</button>
  </div>
  <script>
    window.__uploadLog = {};
    for (const id of ['single-file', 'multi-file', 'dir-file', 'hidden-file']) {
      const el = document.getElementById(id);
      const state = { inputCount: 0, changeCount: 0, files: [], ready: false };
      window.__uploadLog[id] = state;
      el.addEventListener('input', () => { state.inputCount += 1; });
      el.addEventListener('change', () => {
        state.changeCount += 1;
        state.ready = false;
        const list = Array.from(el.files || []);
        Promise.all(list.map(async (f) => ({
          name: f.name,
          rel: f.webkitRelativePath || '',
          text: await f.text()
        }))).then((items) => {
          state.files = items;
          state.ready = true;
        });
      });
    }
    window.__dropzone = { enterCount: 0, overCount: 0, dropCount: 0, files: [], ready: false };
    const dz = document.getElementById('custom-dropzone');
    dz.addEventListener('dragenter', (ev) => {
      ev.preventDefault();
      window.__dropzone.enterCount += 1;
    });
    dz.addEventListener('dragover', (ev) => {
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = 'copy';
      window.__dropzone.overCount += 1;
    });
    dz.addEventListener('drop', (ev) => {
      ev.preventDefault();
      window.__dropzone.dropCount += 1;
      window.__dropzone.ready = false;
      const list = Array.from((ev.dataTransfer && ev.dataTransfer.files) || []);
      Promise.all(list.map(async (f) => ({ name: f.name, text: await f.text() }))).then((items) => {
        window.__dropzone.files = items;
        window.__dropzone.ready = true;
      });
    });
    window.__elPoint = function(id) {
      const el = document.getElementById(id);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      const x = el.tagName === 'INPUT' && el.type === 'file' ? r.left + 32 : r.left + r.width / 2;
      return { x: x, y: r.top + r.height / 2 };
    };
  </script>
</body>
</html>"#;

const FORM_UPLOAD_POPUP_HTML: &str = r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Popup Upload Form</title></head>
<body style="margin:0;padding:24px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;">
  <input id="popup-file" type="file" style="display:block;width:300px;height:32px;">
  <script>
    window.__popupFileResult = { ready: false, files: [] };
    const inp = document.getElementById('popup-file');
    inp.addEventListener('change', () => {
      window.__popupFileResult.ready = false;
      const list = Array.from(inp.files || []);
      Promise.all(list.map(async (f) => ({ name: f.name, text: await f.text() }))).then((items) => {
        window.__popupFileResult.files = items;
        window.__popupFileResult.ready = true;
      });
    });
    window.__popupElPoint = function() {
      const r = inp.getBoundingClientRect();
      return { x: r.left + 32, y: r.top + r.height / 2 };
    };
  </script>
</body>
</html>"#;

fn serve_form_upload_submit(
    mut stream: &std::net::TcpStream,
    reader: &mut impl Read,
    content_length: Option<usize>,
    content_type: String,
    upload_conn: &LastFormUploadSlot,
) {
    let mut data = vec![0; content_length.unwrap_or_default().min(65536)];
    if reader.read_exact(&mut data).is_ok()
        && let Ok(mut slot) = upload_conn.lock()
    {
        *slot = Some((content_type, data));
    }
    let ack = "<!doctype html><pre id=\"upload-ack\">ok</pre>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ack}",
        ack.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

const SHARE_TEST_PAGE_HTML: &str = r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>Starstream Share Article</title></head>
<body style="margin:0;padding:24px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;">
  <h1 style="margin:0 0 12px 0;font-size:20px;">Starstream Share Article</h1>
  <p id="body-copy" style="margin:0 0 12px 0;font-size:15px;">First paragraph   with extra   spaces and useful notes.</p>
  <a id="share-link" href="https://youtube.com/watch?v=share123&amp;si=junk&amp;t=42" style="color:#7fb0e5;">Watch Demo Video</a>
</body>
</html>"#;

fn serve_url_share_inbox(
    mut stream: &std::net::TcpStream,
    reader: &mut impl Read,
    raw_target: &str,
    content_length: Option<usize>,
    content_type: &str,
    shares_conn: &RecordedSharesSlot,
) {
    let mut data = vec![0; content_length.unwrap_or_default().min(65536)];
    if reader.read_exact(&mut data).is_ok()
        && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&data)
        && let Ok(mut list) = shares_conn.lock()
    {
        list.push(serde_json::json!({
            "target": raw_target,
            "content_type": content_type,
            "body": parsed,
        }));
    }
    let ack = r#"{"ok":true}"#;
    let resp = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ack}",
        ack.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_mock_web_connection(
    mut stream: std::net::TcpStream,
    hits_conn: &Mutex<BTreeSet<String>>,
    upload_conn: &LastFormUploadSlot,
    shares_conn: &RecordedSharesSlot,
    store: &Mutex<serde_json::Value>,
    redirect: Option<&str>,
    server_title: &'static str,
) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let raw_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    if let Ok(mut set) = hits_conn.lock() {
        set.insert(raw_target.to_owned());
    }
    let (content_length, cookie_hdr, content_type) = mock_request_headers(&mut reader);
    if serve_mock_icon(&stream, raw_target, redirect) {
        return;
    }

    if raw_target == "/api/v1/url-clean-rules" {
        let mut data = vec![0; content_length.unwrap_or_default().min(65536)];
        if reader.read_exact(&mut data).is_ok() {
            serve_clean_rules(&stream, store, &data);
        }
        return;
    }
    if raw_target == "/api/v1/workspaces" || raw_target.starts_with("/api/v1/remote-login/") {
        let _ = write!(
            &stream,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return;
    }
    if req_line.starts_with("POST ")
        && (raw_target == "/api/inbox" || raw_target.starts_with("/api/inbox?"))
    {
        serve_url_share_inbox(
            &stream,
            &mut reader,
            raw_target,
            content_length,
            &content_type,
            shares_conn,
        );
        return;
    }
    if raw_target == "/form-upload-submit" {
        serve_form_upload_submit(
            &stream,
            &mut reader,
            content_length,
            content_type,
            upload_conn,
        );
        return;
    }
    let mut post = [0; 1024];
    let body = if req_line.starts_with("POST ")
        && let Some(len) = content_length.filter(|&n| n <= post.len())
        && reader.read_exact(&mut post[..len]).is_ok()
    {
        &post[..len]
    } else {
        &[]
    };
    if raw_target.starts_with("/downloads/") {
        let _ = serve_download(&stream, raw_target, body);
        return;
    }
    if raw_target.starts_with("/oauth/") {
        serve_oauth(&stream, raw_target, body);
        return;
    }
    if raw_target.starts_with("/stall-provisional") {
        thread::sleep(Duration::from_millis(750));
    }

    let (extra_headers, body) = if raw_target == "/spa-post-echo" {
        let method = req_line.split_whitespace().next().unwrap_or_default();
        let echo = format!("{method} {}", String::from_utf8_lossy(body))
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        (String::new(), format!("<!doctype html><pre>{echo}</pre>"))
    } else {
        build_mock_web_response(raw_target, &cookie_hdr, server_title)
    };
    let body = with_mock_icon(raw_target, &body);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn spawn_mock_web_server(
    server_title: &'static str,
    redirect_origin: Option<&str>,
) -> Result<LoopbackServerHandle, String> {
    let redirect = redirect_origin.map(|origin| format!("{origin}/favicon.png"));
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind mock web failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag_bg = Arc::clone(&stop_flag);
    let observed_paths = Arc::new(Mutex::new(BTreeSet::new()));
    let hits_bg = Arc::clone(&observed_paths);
    let last_form_upload = Arc::new(Mutex::new(None));
    let upload_bg = Arc::clone(&last_form_upload);
    let recorded_shares = Arc::new(Mutex::new(Vec::new()));
    let shares_bg = Arc::clone(&recorded_shares);
    let clean_store = Arc::new(Mutex::new(
        serde_json::json!({"revision":0,"updated_at":null,"rules":[]}),
    ));

    thread::spawn(move || {
        while !flag_bg.load(Ordering::SeqCst) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if flag_bg.load(Ordering::SeqCst) {
                break;
            }
            let hits_conn = Arc::clone(&hits_bg);
            let upload_conn = Arc::clone(&upload_bg);
            let shares_conn = Arc::clone(&shares_bg);
            let store = Arc::clone(&clean_store);
            let redirect = redirect.clone();
            thread::spawn(move || {
                handle_mock_web_connection(
                    stream,
                    &hits_conn,
                    &upload_conn,
                    &shares_conn,
                    &store,
                    redirect.as_deref(),
                    server_title,
                );
            });
        }
    });

    Ok(LoopbackServerHandle {
        base_url: format!("http://{addr}"),
        stop_flag,
        observed_paths,
        last_form_upload,
        recorded_shares,
    })
}

fn build_mock_web_response(
    raw_target: &str,
    cookie_hdr: &str,
    server_title: &str,
) -> (String, String) {
    if let Some(val) = raw_target.strip_prefix("/cookie-set?value=") {
        let hdr =
            format!("Set-Cookie: starstream_ws={val}; Max-Age=3600; Path=/; SameSite=Lax\r\n");
        let body = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Session Cookie</title></head>\
             <body style=\"margin:0;padding:28px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;\">\
             <div style=\"padding:20px;border-radius:12px;background:#22262a;border:1px solid #2d3238;max-width:460px;\">\
             <h2 style=\"margin:0 0 8px 0;font-size:16px;\">Workspace Cookie 設定完了</h2>\
             <code id=\"cookie-val\" style=\"color:#7aa5d8;\">{val}</code></div></body></html>"
        );
        (hdr, body)
    } else if raw_target.starts_with("/cookie-read") {
        let body = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Session Inspector</title></head>\
             <body style=\"margin:0;padding:28px;background:#131517;color:#eceff2;font-family:-apple-system,sans-serif;\">\
             <div style=\"padding:20px;border-radius:12px;background:#22262a;border:1px solid #2d3238;max-width:460px;\">\
             <h2 style=\"margin:0 0 8px 0;font-size:16px;\">Workspace 分離 Cookie 確認</h2>\
             <code id=\"http-cookie\" style=\"color:#7aa5d8;\">{cookie_hdr}</code></div></body></html>"
        );
        (String::new(), body)
    } else if raw_target == "/spa-hub" {
        (String::new(), SPA_HUB.to_owned())
    } else if raw_target.starts_with("/links-hub") {
        (String::new(), links_hub_page_html())
    } else if let Some(num_str) = raw_target.strip_prefix("/article/") {
        let idx = num_str.parse::<usize>().unwrap_or(1);
        (String::new(), article_page_html(idx))
    } else if raw_target == "/oauth" || raw_target.starts_with("/oauth?") {
        (String::new(), oauth_popup_login_page_html())
    } else if raw_target.starts_with("/single-login") {
        (String::new(), login_page_html("Single Account Console"))
    } else if raw_target.starts_with("/form-upload-popup") {
        (String::new(), FORM_UPLOAD_POPUP_HTML.to_owned())
    } else if raw_target.starts_with("/form-upload") {
        (String::new(), FORM_UPLOAD_PAGE_HTML.to_owned())
    } else if raw_target.starts_with("/share-test") {
        (String::new(), SHARE_TEST_PAGE_HTML.to_owned())
    } else if raw_target.starts_with("/signup") {
        (String::new(), signup_page_html())
    } else if let Some(mode) = raw_target.strip_prefix("/launch-verify?mode=") {
        let label = if mode.starts_with("app-bundle") {
            "Starstream.app Launch Verified"
        } else {
            "Starstream Bare Binary Verified"
        };
        (String::new(), login_page_html(label))
    } else {
        (String::new(), login_page_html(server_title))
    }
}

struct MockVaultResponses {
    expected_email: String,
    expected_hash: String,
    prelogin_json: String,
    token_json: String,
    profile_value: serde_json::Value,
    folders_value: serde_json::Value,
    ciphers: Mutex<Vec<serde_json::Value>>,
    next_cipher_id: Mutex<u64>,
}

fn build_mock_vault_responses(
    portal_origin: &str,
    email: &str,
    master_password: &str,
) -> Result<MockVaultResponses, String> {
    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let master_key =
        derive_master_key(master_password, email, kdf).map_err(|e| format!("kdf: {e}"))?;
    let expected_hash = (*derive_master_password_hash(&master_key, master_password)).clone();
    let stretched = stretch_master_key(&master_key);

    let user_key = SymmetricKey::xaes256_gcm([0x31; 16], [0x42; 32]);
    let enc_user_key = encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched)
        .map_err(|e| e.to_string())?;

    let folders = vec![
        SyncFolder {
            id: "f-work".into(),
            name: Some(
                encrypt_cose_type7_utf8("Work", &[0x02; 24], &user_key)
                    .map_err(|e| e.to_string())?,
            ),
        },
        SyncFolder {
            id: "f-personal".into(),
            name: Some(
                encrypt_cose_type7_utf8("Personal", &[0x03; 24], &user_key)
                    .map_err(|e| e.to_string())?,
            ),
        },
    ];

    let login_uri = format!("{portal_origin}/login");
    let single_uri = format!("{portal_origin}/single-login");
    let ciphers = build_smoke_ciphers(&user_key, &login_uri, &single_uri)?;

    let prelogin_json = serde_json::json!({ "kdf": 0, "kdfIterations": 2000 }).to_string();
    let token_json = serde_json::json!({
        "access_token": "smoke-vault-token","refresh_token":"smoke-initial-refresh",
        "token_type": "Bearer",
        "expires_in": 3600,
        "Key": enc_user_key,
        "Kdf": 0,
        "KdfIterations": 2000
    })
    .to_string();
    let payload_value = serde_json::to_value(SyncPayload {
        profile: SyncProfile {
            id: Some("u-smoke".into()),
            email: email.to_owned(),
            key: Some(enc_user_key),
            private_key: None,
            account_keys: None,
            organizations: Vec::new(),
            kdf: Some(0),
            kdf_iterations: Some(2_000),
            kdf_memory: None,
            kdf_parallelism: None,
        },
        folders,
        ciphers,
    })
    .map_err(|e| e.to_string())?;
    let cipher_values = payload_value["ciphers"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    Ok(MockVaultResponses {
        expected_email: email.to_lowercase(),
        expected_hash,
        prelogin_json,
        token_json,
        profile_value: payload_value["profile"].clone(),
        folders_value: payload_value["folders"].clone(),
        ciphers: Mutex::new(cipher_values),
        next_cipher_id: Mutex::new(1),
    })
}

fn spawn_smoke_vaultwarden_server(
    portal_origin: &str,
    email: &str,
    master_password: &str,
) -> Result<LoopbackServerHandle, String> {
    let data = Arc::new(build_mock_vault_responses(
        portal_origin,
        email,
        master_password,
    )?);
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind mock vault failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag_bg = Arc::clone(&stop_flag);

    thread::spawn(move || {
        while !flag_bg.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if flag_bg.load(Ordering::SeqCst) {
                break;
            }
            handle_single_vault_http_conn(&mut stream, &data);
        }
    });

    Ok(LoopbackServerHandle {
        base_url: format!("http://{addr}"),
        stop_flag,
        observed_paths: Arc::new(Mutex::new(BTreeSet::new())),
        last_form_upload: Arc::new(Mutex::new(None)),
        recorded_shares: Arc::new(Mutex::new(Vec::new())),
    })
}

fn smoke_token_response(body_str: &str, data: &MockVaultResponses) -> (&'static str, String) {
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(body_str.as_bytes())
            .into_owned()
            .collect();
    if form.get("grant_type").map(String::as_str) == Some("refresh_token")
        && form.get("refresh_token").map(String::as_str) == Some("smoke-initial-refresh")
    {
        (
            "200 OK",
            r#"{"access_token":"smoke-new-access","refresh_token":"smoke-rotated-refresh"}"#.into(),
        )
    } else if form.get("username").map(String::as_str) == Some(data.expected_email.as_str())
        && form.get("password").map(String::as_str) == Some(data.expected_hash.as_str())
    {
        let tfa_tok = form.get("twoFactorToken").map(String::as_str);
        let tfa_prov = form.get("twoFactorProvider").map(String::as_str);
        if tfa_tok.is_none() {
            (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["7","1"],"TwoFactorProviders2":{"1":{"Email":"m***@example.com"},"7":{}}}"#.to_owned(),
                        )
        } else if tfa_tok == Some("654321") && tfa_prov == Some("1") {
            ("200 OK", data.token_json.clone())
        } else {
            (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","ErrorModel":{"Message":"Invalid token.","Object":"error"}}"#.to_owned(),
                        )
        }
    } else {
        (
            "400 Bad Request",
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#
                .to_owned(),
        )
    }
}

fn smoke_cipher_api_response(
    method: &str,
    path: &str,
    body_str: &str,
    data: &MockVaultResponses,
) -> (&'static str, String) {
    let Ok(mut store) = data.ciphers.lock() else {
        return (
            "500 Internal Server Error",
            r#"{"error":"lock"}"#.to_owned(),
        );
    };
    if method == "GET" && path == "/api/sync" {
        let sync = serde_json::json!({
            "profile": data.profile_value,
            "folders": data.folders_value,
            "ciphers": *store,
        });
        return ("200 OK", sync.to_string());
    }
    if method == "POST" && path == "/api/ciphers" {
        let Ok(mut created) = serde_json::from_str::<serde_json::Value>(body_str) else {
            return ("400 Bad Request", r#"{"error":"bad_json"}"#.to_owned());
        };
        let next_num = data.next_cipher_id.lock().map_or(1, |mut n| {
            let id = *n;
            *n += 1;
            id
        });
        let assigned_id = format!("cipher-smoke-created-{next_num}");
        if let Some(obj) = created.as_object_mut() {
            obj.insert("id".into(), serde_json::Value::String(assigned_id));
        }
        store.push(created.clone());
        return ("200 OK", created.to_string());
    }
    if let Some(rest) = path.strip_prefix("/api/ciphers/") {
        if let Some(id) = rest.strip_suffix("/delete")
            && method == "PUT"
        {
            let before = store.len();
            store.retain(|c| c.get("id").and_then(serde_json::Value::as_str) != Some(id));
            return if store.len() < before {
                ("200 OK", "{}".to_owned())
            } else {
                ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
            };
        }
        if !rest.contains('/') {
            if method == "GET" {
                return store
                    .iter()
                    .find(|c| c.get("id").and_then(serde_json::Value::as_str) == Some(rest))
                    .map_or_else(
                        || ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
                        |c| ("200 OK", c.to_string()),
                    );
            }
            if method == "PUT" {
                let Ok(mut updated) = serde_json::from_str::<serde_json::Value>(body_str) else {
                    return ("400 Bad Request", r#"{"error":"bad_json"}"#.to_owned());
                };
                if let Some(obj) = updated.as_object_mut() {
                    obj.insert("id".into(), serde_json::Value::String(rest.to_owned()));
                }
                if let Some(slot) = store
                    .iter_mut()
                    .find(|c| c.get("id").and_then(serde_json::Value::as_str) == Some(rest))
                {
                    *slot = updated.clone();
                    return ("200 OK", updated.to_string());
                }
                return ("404 Not Found", r#"{"error":"not_found"}"#.to_owned());
            }
        }
    }
    ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
}

fn handle_single_vault_http_conn(stream: &mut std::net::TcpStream, data: &MockVaultResponses) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();
    let mut content_len = 0_usize;
    let mut client_name = String::new();
    let mut client_ver = String::new();
    let mut device_type = String::new();
    let mut bearer = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let trimmed = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = trimmed.parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("bitwarden-client-name") {
                trimmed.clone_into(&mut client_name);
            } else if k.eq_ignore_ascii_case("bitwarden-client-version") {
                trimmed.clone_into(&mut client_ver);
            } else if k.eq_ignore_ascii_case("authorization") {
                trimmed.clone_into(&mut bearer);
            } else if k.eq_ignore_ascii_case("device-type") {
                trimmed.clone_into(&mut device_type);
            }
        }
    }
    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }
    let body_str = String::from_utf8_lossy(&body);

    let has_required_client_headers = client_name == BITWARDEN_CLIENT_NAME
        && client_ver == BITWARDEN_CLIENT_VERSION
        && device_type == "7";
    let is_authorized = matches!(
        bearer.as_str(),
        "Bearer smoke-vault-token" | "Bearer smoke-new-access"
    );

    let (status, payload) = if has_required_client_headers {
        match (method.as_str(), path.as_str()) {
            ("POST", "/identity/accounts/prelogin") => ("200 OK", data.prelogin_json.clone()),
            ("POST", "/identity/connect/token") => smoke_token_response(&body_str, data),
            (m, p) if is_authorized && (p == "/api/sync" || p.starts_with("/api/ciphers")) => {
                smoke_cipher_api_response(m, p, &body_str, data)
            }
            _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
        }
    } else {
        (
            "400 Bad Request",
            r#"{"error":"version_header_missing","error_description":"No client version header found"}"#.to_owned(),
        )
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn build_smoke_ciphers(
    user_key: &SymmetricKey,
    login_uri: &str,
    single_uri: &str,
) -> Result<Vec<SyncCipher>, String> {
    let enc = |plain: &str, iv_byte: u8| -> Result<String, String> {
        encrypt_cose_type7_utf8(plain, &[iv_byte; 24], user_key).map_err(|e| e.to_string())
    };

    Ok(vec![
        SyncCipher {
            id: "cipher-personal".into(),
            cipher_type: 1,
            folder_id: Some("f-personal".into()),
            name: Some(enc("Portal Personal", 0x10)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("miyabi@personal.example", 0x11)?),
                password: Some(enc("Personal-Pass-88!", 0x12)?),
                totp: Some(enc(
                    "otpauth://totp/Portal:personal?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
                    0x13,
                )?),
                uris: Some(vec![SyncUri {
                    uri: Some(enc(login_uri, 0x14)?),
                    match_mode: Some(3),
                }]),
            }),
        },
        SyncCipher {
            id: "cipher-work".into(),
            cipher_type: 1,
            folder_id: Some("f-work".into()),
            name: Some(enc("Portal Work Admin", 0x20)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("miyabi-admin@work.example", 0x21)?),
                password: Some(enc("Work-S3cret-2026!", 0x22)?),
                totp: Some(enc(
                    "otpauth://totp/Portal:work?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30",
                    0x23,
                )?),
                uris: Some(vec![SyncUri {
                    uri: Some(enc(login_uri, 0x24)?),
                    match_mode: Some(3),
                }]),
            }),
        },
        SyncCipher {
            id: "cipher-single".into(),
            cipher_type: 1,
            folder_id: Some("f-work".into()),
            name: Some(enc("Single Console Account", 0x30)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("ops@work.example", 0x31)?),
                password: Some(enc("Single-Ops-Pass-42!", 0x32)?),
                totp: None,
                uris: Some(vec![SyncUri {
                    uri: Some(enc(single_uri, 0x34)?),
                    match_mode: Some(3),
                }]),
            }),
        },
    ])
}

fn pump_ms(ms: u32) {
    // SAFETY: Main thread RunLoop pump slice.
    unsafe {
        ss_macos_pump_runloop_ms(ms);
    }
}

fn wait_until_loaded(win_id: WindowId, timeout_ms: u64) {
    pump_ms(80);
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        // SAFETY: Main thread query of active `WKWebView.isLoading`.
        let loading = unsafe { ss_macos_window_active_webview_is_loading(win_id.0) };
        if !loading {
            pump_ms(90);
            return;
        }
        pump_ms(30);
    }
}

fn eval_js(win_id: WindowId, tab_id: impl Into<Option<TabId>>, expr: &str) -> String {
    let tab_c = tab_id
        .into()
        .map(|id| CString::new(id.to_string()).unwrap_or_default());
    let expr_c = CString::new(expr).unwrap_or_default();
    // SAFETY: Main thread synchronous JS evaluation. NULL selects the sized popup.
    take_owned_cstring(unsafe {
        ss_macos_webview_eval_js_sync(
            win_id.0,
            tab_c.as_ref().map_or(std::ptr::null(), |id| id.as_ptr()),
            expr_c.as_ptr(),
        )
    })
    .unwrap_or_default()
}

fn active_tab_of(win_id: WindowId) -> Result<TabId, String> {
    with_controller(|ctrl| ctrl.active_tab_id(win_id))
        .flatten()
        .ok_or_else(|| format!("missing active tab for {win_id}"))
}

fn capture_png(win_id: WindowId, env: &mut SmokeEnv, filename: &str) -> Result<(), String> {
    capture_content_png(win_id, env, filename, None)
}

fn popup_png_matches(actual: (u32, u32), (width, height): (u32, u32)) -> bool {
    actual == (width, height) || actual == (width * 2, height * 2)
}

fn capture_content_png(
    win_id: WindowId,
    env: &mut SmokeEnv,
    filename: &str,
    popup_size: Option<(u32, u32)>,
) -> Result<(), String> {
    sync_window_ui_now(win_id);
    pump_ms(80);
    let full_path = env.out_dir.join(filename);
    let c_path = CString::new(full_path.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid screenshot path: {e}"))?;
    // SAFETY: Main thread composite AppKit + WKWebView screenshot capture.
    let ok = unsafe {
        if popup_size.is_some() {
            super::ss_macos_capture_popup_png(win_id.0, c_path.as_ptr())
        } else {
            ss_macos_capture_window_png(win_id.0, c_path.as_ptr())
        }
    };
    if !ok || !full_path.is_file() {
        return Err(format!(
            "failed to capture screenshot {}",
            full_path.display()
        ));
    }
    let bytes =
        fs::read(&full_path).map_err(|e| format!("read screenshot {filename} failed: {e}"))?;
    let (png_w, png_h) = parse_png_dimensions(&bytes)
        .map_err(|e| format!("invalid PNG screenshot {filename}: {e}"))?;
    if let Some(size) = popup_size {
        if !popup_png_matches((png_w, png_h), size) {
            return Err(format!(
                "wrong popup size for {filename}: {png_w}x{png_h}, expected {size:?} at 1x or 2x"
            ));
        }
    } else if png_w < 800 || png_h < 560 {
        return Err(format!(
            "screenshot {filename} below minimum window size: {png_w}x{png_h}"
        ));
    }
    env.screenshots.push(filename.to_owned());
    Ok(())
}

struct TempSmokeDir(PathBuf);

impl TempSmokeDir {
    fn create() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("starstream-smoke-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).map_err(|e| format!("create temp dir failed: {e}"))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempSmokeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run_smoke_verify(out_dir: &Path, custom_state_path: Option<PathBuf>) -> Result<(), String> {
    // SAFETY: Capture the foreground application and register notifications before AppKit startup.
    let frontmost = unsafe {
        super::ss_macos_set_background_smoke_mode(true);
        super::ss_macos_frontmost_app_pid()
    };
    fs::create_dir_all(out_dir).map_err(|e| format!("failed to create out_dir: {e}"))?;

    // SAFETY: Initializes `NSApplication` and menus on the main thread.
    if !unsafe { ss_macos_app_init() } {
        return Err("failed to initialize NSApplication (WindowServer required)".into());
    }

    let (reinit_safety, reinit_ws_id) = phase_verify_reinit_safety()?;

    let temp_dir = TempSmokeDir::create()?;
    let state_path = custom_state_path.unwrap_or_else(|| temp_dir.path().join("smoke-state.json"));

    let web_b = spawn_mock_web_server("Untrusted External Site", None)?;
    let web_a = spawn_mock_web_server("Starstream Cloud Portal", Some(&web_b.base_url))?;
    let vault_email = "miyabi@work.example";
    let vault_pw = "smoke-master-horse-2026";
    let mock_vw = spawn_smoke_vaultwarden_server(&web_a.base_url, vault_email, vault_pw)?;

    let pb_cstr = CString::new(SMOKE_PASTEBOARD_NAME).map_err(|e| e.to_string())?;
    let mut ctrl = AppController::new_in_memory(state_path.clone(), SystemAppearance::Dark);
    let work_ws_id = ctrl.persisted().registry.workspaces()[0].id();
    ctrl.configure_workspace(work_ws_id, "Work", Some("Work".into()))
        .map_err(|e| e.to_string())?;

    let keychain = SmokeKeychain::create(&temp_dir.path().join("smoke.keychain-db"))?;
    ctrl.set_session_device_binding(Some(
        super::hardware_uuid().ok_or("hardware UUID unavailable")?,
    ));
    ctrl.set_session_store(Box::new(keychain.store.clone()));
    install_runtime(ctrl, Some(pb_cstr.clone()), true);
    let mut env = SmokeEnv {
        keychain,
        frontmost,
        temp_dir: temp_dir.path().to_path_buf(),
        state_path,
        out_dir: out_dir.to_path_buf(),
        origin_a: web_a.base_url.clone(),
        origin_a_hits: Arc::clone(&web_a.observed_paths),
        origin_a_last_upload: Arc::clone(&web_a.last_form_upload),
        origin_a_shares: Arc::clone(&web_a.recorded_shares),
        origin_b: web_b.base_url.clone(),
        origin_b_hits: Arc::clone(&web_b.observed_paths),
        vault_url: mock_vw.base_url.clone(),
        vault_email: vault_email.to_owned(),
        vault_pw: vault_pw.to_owned(),
        pb_cstr: pb_cstr.clone(),
        created_workspaces: vec![reinit_ws_id, work_ws_id],
        screenshots: Vec::new(),
    };

    let result = execute_smoke_phases(&mut env, reinit_safety);

    let open_wins = with_controller(AppController::open_window_ids).unwrap_or_default();
    for wid in open_wins {
        // SAFETY: Main thread window close.
        unsafe {
            ss_macos_window_close(wid.0);
        }
    }
    pump_ms(80);
    for ws_id in &env.created_workspaces {
        if let Ok(ws_c) = CString::new(ws_id.to_string()) {
            // SAFETY: Removes test Workspace `WKWebsiteDataStore` so zero test data remains on host.
            let _ = unsafe { ss_macos_remove_datastore_sync(ws_c.as_ptr()) };
        }
    }
    // SAFETY: Releases dedicated smoke-test `NSPasteboard` and detaches AppKit observers.
    unsafe {
        ss_macos_release_custom_pasteboard(pb_cstr.as_ptr());
        ss_macos_app_teardown();
    }
    shutdown_runtime_now();

    pump_ms(100);
    // SAFETY: Main-thread workspace queries after the last child exits.
    let (final_frontmost_app_pid, frontmost_changes) = unsafe {
        (
            super::ss_macos_frontmost_app_pid(),
            super::ss_macos_focus_changes(),
        )
    };
    env.keychain.store.delete()?;
    let mut metrics = result?;
    metrics.final_frontmost_app_pid = final_frontmost_app_pid;
    metrics.frontmost_changes = frontmost_changes;
    let metrics_json =
        serde_json::to_vec_pretty(&metrics).map_err(|e| format!("metrics serialize: {e}"))?;
    fs::write(env.out_dir.join("smoke-metrics.json"), metrics_json)
        .map_err(|e| format!("write smoke-metrics.json failed: {e}"))?;
    if frontmost_changes != 0
        || env.frontmost <= 0
        || final_frontmost_app_pid != env.frontmost
        || metrics.forbidden_update_requests != 0
    {
        return Err("foreground change or forbidden update request".into());
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct OAuthMetrics {
    redirect_popup_count: usize,
    post_popup_count: usize,
    unsized_tab_delta: usize,
    blocked_scheme_contexts: usize,
}

fn context_counts(win: WindowId) -> Result<(usize, usize), String> {
    let tabs = with_controller(|ctrl| {
        let registry = &ctrl.persisted().registry;
        Some(
            registry
                .workspace(registry.workspace_for_window(win)?)?
                .tabs()
                .tabs()
                .len(),
        )
    })
    .flatten()
    .ok_or("OAuth workspace missing")?;
    // SAFETY: This smoke phase runs synchronously on the AppKit main thread.
    Ok((tabs, unsafe { super::ss_macos_popup_count(win.0) }))
}

fn wait_for_opener(win: WindowId, opener: TabId, expr: &str, expected: &str) -> Result<(), String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(6) {
        pump_ms(30);
        if eval_js(win, opener, expr) == expected {
            return Ok(());
        }
    }
    Err(format!(
        "WebKit timeout waiting for {expr} = {expected}, contexts {:?}",
        context_counts(win)?
    ))
}

fn capture_oauth_themes(win: WindowId, env: &mut SmokeEnv, minimum: bool) -> Result<(), String> {
    let (size, dark, light) = if minimum {
        (
            (420, 520),
            "sumi-oauth-popup-min-420x520.png",
            "yuki-oauth-popup-min-420x520.png",
        )
    } else {
        (
            (500, 640),
            "sumi-oauth-popup-default.png",
            "yuki-oauth-popup-live-theme-switch.png",
        )
    };
    for (mode, name) in [(ThemeMode::Sumi, dark), (ThemeMode::Yuki, light)] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(mode)).unwrap_or_default());
        capture_content_png(win, env, name, Some(size))?;
    }
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    Ok(())
}

fn verify_popup_stall(
    win: WindowId,
    opener: TabId,
    env: &SmokeEnv,
    origin: &CString,
) -> Result<(), String> {
    // SAFETY: All probes run on the main thread with the same live popup.
    let before = unsafe { super::ss_macos_popup_origin_change_count(win.0) };
    let check = || {
        // SAFETY: The origin buffer remains valid for both synchronous probes.
        let unchanged = unsafe {
            super::ss_macos_popup_shows_origin(win.0, origin.as_ptr())
                && super::ss_macos_popup_origin_change_count(win.0) == before
        };
        if !unchanged {
            return Err("popup displayed an uncommitted origin");
        }
        // SAFETY: Read-only main-thread navigation state.
        Ok(unsafe { super::ss_macos_popup_is_provisional(win.0) })
    };
    let script = format!(
        "window.child.location.href = '{}/stall-provisional'; 'started'",
        env.origin_b
    );
    if eval_js(win, opener, &script) != "started" {
        return Err("failed to navigate popup".into());
    }
    let start = Instant::now();
    while !check()?
        || !env
            .origin_b_hits
            .lock()
            .is_ok_and(|hits| hits.contains("/stall-provisional"))
    {
        if start.elapsed() > Duration::from_secs(4) {
            return Err("missing cross-origin provisional request".into());
        }
        pump_ms(10);
    }
    for _ in 0..15 {
        pump_ms(10);
        if !check()? {
            return Err("popup navigation ended before cancellation".into());
        }
    }
    // SAFETY: Stop only the popup on the AppKit thread.
    unsafe { super::ss_macos_stop_popup_loading(win.0) };
    while check()? {
        if start.elapsed() > Duration::from_secs(6) {
            return Err("popup navigation did not cancel".into());
        }
        pump_ms(10);
    }
    wait_for_opener(
        win,
        opener,
        "window.child.location.pathname",
        "/oauth/callback",
    )?;
    check()?;
    Ok(())
}

fn verify_blank_link(win: WindowId, opener: TabId, baseline: (usize, usize)) -> Result<(), String> {
    // A target=_blank link can have implicit noopener, so inspect the new tab directly.
    eval_js(win, opener, "document.getElementById('blank-link').click()");
    let start = Instant::now();
    while context_counts(win)? == baseline && start.elapsed() < Duration::from_secs(4) {
        pump_ms(20);
    }
    let child = active_tab_of(win)?;
    let expected = (baseline.0 + 1, 0);
    if child == opener || context_counts(win)? != expected {
        return Err("blank link did not open exactly one tab".into());
    }
    wait_for_opener(win, child, "location.pathname", "/oauth/tab")?;
    if context_counts(win)? != expected {
        return Err("blank link opened duplicate contexts".into());
    }
    eval_js(win, child, "window.close()");
    let start = Instant::now();
    while context_counts(win)? != baseline && start.elapsed() < Duration::from_secs(4) {
        pump_ms(20);
    }
    if context_counts(win)? != baseline || active_tab_of(win)? != opener {
        return Err("blank link tab did not close cleanly".into());
    }
    Ok(())
}

fn open_additional_oauth_tabs(win: WindowId, opener: TabId) -> Result<[TabId; 2], String> {
    let open = || {
        execute_effects(with_controller_mut(|c| c.open_new_tab(win, None)).unwrap_or_default());
        active_tab_of(win)
    };
    let tabs = [open()?, open()?];
    if tabs.contains(&opener)
        || tabs[0] == tabs[1]
        || eval_js(
            win,
            opener,
            "String(!!window.child && !window.child.closed)",
        ) != "true"
    {
        return Err("OAuth opener lost its live popup after opening two tabs".into());
    }
    Ok(tabs)
}

fn verify_blocked_oauth_schemes(
    win: WindowId,
    opener: TabId,
    baseline: (usize, usize),
) -> Result<(), String> {
    for script in [
        r#"window.open("javascript:alert(1)","bad","width=480,height=600");"#,
        r#"window.open("file:///etc/passwd");"#,
    ] {
        let probe = format!(
            "try {{ {script} }} catch (e) {{ if (e.name !== 'SecurityError') throw e; }} 'attempted'"
        );
        if eval_js(win, opener, &probe) != "attempted" {
            return Err("failed to execute blocked scheme probe".into());
        }
        pump_ms(200);
        if context_counts(win)? != baseline || active_tab_of(win)? != opener {
            return Err("blocked scheme opened a context".into());
        }
    }
    Ok(())
}

fn verify_http_policy(win: WindowId, tab: Option<TabId>, path: &str) -> Result<(), String> {
    let id = tab
        .map(|id| CString::new(id.to_string()))
        .transpose()
        .map_err(|e| e.to_string())?;
    let target = id.as_ref().map_or(std::ptr::null(), |id| id.as_ptr());
    // SAFETY: The tab ID stays live for this synchronous main-thread probe. Null selects the popup.
    match unsafe { super::ss_macos_webview_upgrades_known_hosts(win.0, target) } {
        0 => Ok(()),
        1 => Err(format!("WebView upgrades known hosts to HTTPS for {path}")),
        _ => Err(format!("missing WebView for {path}")),
    }
}

fn verify_oauth(win: WindowId, env: &mut SmokeEnv) -> Result<OAuthMetrics, String> {
    let url = format!("{}/oauth/opener", env.origin_a);
    execute_effects(with_controller_mut(|c| c.submit_address_bar(win, &url)).unwrap_or_default());
    wait_until_loaded(win, 4000);
    let opener = active_tab_of(win)?;
    wait_for_opener(win, opener, "location.pathname", "/oauth/opener")?;
    verify_http_policy(win, Some(opener), "/oauth/opener")?;
    let baseline = context_counts(win)?;
    if baseline.1 != 0 {
        return Err("unexpected popup before OAuth".into());
    }
    let origin = CString::new(env.origin_a.as_str()).map_err(|e| e.to_string())?;
    let mut counts = Vec::new();
    for (path, script, extra_tabs) in [
        (
            "/oauth/callback",
            r#"window.child = window.open("/oauth/start","google_oauth","width=500,height=640");"#,
            0,
        ),
        (
            "/oauth/post",
            r#"window.child = window.open("","oauth_post","width=300,height=400"); document.getElementById("post").submit();"#,
            0,
        ),
        (
            "/oauth/tab",
            r#"window.child = window.open("/oauth/tab");"#,
            1,
        ),
    ] {
        let open =
            format!("window.done = ''; window.readyPath = ''; {script} String(!!window.child)");
        if eval_js(win, opener, &open) != "true" {
            return Err(format!("window.open failed for {path}"));
        }
        wait_for_opener(win, opener, "window.readyPath", path)?;
        let during = context_counts(win)?;
        let active = active_tab_of(win)?;
        if during != (baseline.0 + extra_tabs, 1 - extra_tabs)
            || (active == opener) != (extra_tabs == 0)
        {
            return Err(format!(
                "unexpected contexts for {path}: {during:?}, baseline {baseline:?}"
            ));
        }
        verify_http_policy(win, (extra_tabs != 0).then_some(active), path)?;
        // SAFETY: The origin string lives across this synchronous main-thread label check.
        if extra_tabs == 0 && !unsafe { super::ss_macos_popup_shows_origin(win.0, origin.as_ptr()) }
        {
            return Err(format!("wrong popup origin label for {path}"));
        }
        let extra = match path {
            "/oauth/callback" => {
                capture_oauth_themes(win, env, false)?;
                verify_popup_stall(win, opener, env, &origin)?;
                Some(open_additional_oauth_tabs(win, opener)?)
            }
            "/oauth/post" => {
                capture_oauth_themes(win, env, true)?;
                None
            }
            _ => None,
        };
        counts.push(during);
        eval_js(win, opener, "window.child.postMessage('finish','*')");
        wait_for_opener(win, opener, "window.done", "ok")?;
        wait_for_opener(win, opener, "String(window.child.closed)", "true")?;
        if let Some(tabs) = extra {
            // SAFETY: Inspect native residency before closing either extra tab.
            let live = unsafe { ss_macos_window_live_webview_count(win.0) };
            if context_counts(win)? != (baseline.0 + 2, 0) || live > 2 {
                return Err(format!(
                    "OAuth popup leaked contexts or WebViews ({live} live)"
                ));
            }
            for tab in tabs {
                execute_effects(with_controller_mut(|c| c.close_tab(win, tab)).unwrap_or_default());
            }
        }
        if context_counts(win)? != baseline || active_tab_of(win)? != opener {
            return Err(format!("OAuth child did not close cleanly: {path}"));
        }
    }
    verify_blank_link(win, opener, baseline)?;
    for path in [
        "/oauth/start",
        "/oauth/consent",
        "/oauth/callback",
        "/oauth/post",
        "/oauth/tab",
    ] {
        if !env.has_origin_a_hit(path) {
            return Err(format!("missing OAuth request {path}"));
        }
    }
    verify_blocked_oauth_schemes(win, opener, baseline)?;
    let after = context_counts(win)?;
    Ok(OAuthMetrics {
        redirect_popup_count: counts[0].1,
        post_popup_count: counts[1].1,
        unsized_tab_delta: counts[2].0 - baseline.0,
        blocked_scheme_contexts: after.0 - baseline.0 + after.1,
    })
}

fn verify_navigation_errors(window_id: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let tab_id = active_tab_of(window_id)?;
    let tab = CString::new(tab_id.to_string()).map_err(|e| e.to_string())?;
    let live_url = || {
        // SAFETY: The active tab and its identifier remain live on the AppKit thread.
        take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(window_id.0, tab.as_ptr()) })
    };
    let view = || {
        with_controller(|c| c.build_window_view_model(window_id, 1280., 800.))
            .flatten()
            .ok_or("missing navigation test window")
    };
    // Bypass address submission so only a commit can clear the failure.
    let navigate = |url: String| {
        execute_effects(vec![PlatformEffect::WebViewNavigate {
            window_id,
            tab_id,
            url,
        }]);
    };
    let previous = live_url().ok_or("missing committed page before navigation failure")?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let refused = format!(
        "http://{}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    drop(listener);
    navigate(format!("{refused}/private?token=secret"));
    let start = Instant::now();
    loop {
        pump_ms(20);
        let vm = view()?;
        if let Some(notice) = vm.status_notice
            && notice.tone == StatusTone::Danger
            && notice.message.contains(&refused)
        {
            if notice.message.contains("secret")
                || vm.address_text != previous
                || live_url().as_ref() != Some(&previous)
            {
                return Err(
                    "provisional failure exposed request data or changed the committed URL".into(),
                );
            }
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            return Err("missing connection refusal notice".into());
        }
    }
    capture_png(window_id, env, "navigation-error.png")?;
    let recovery = format!("{}/login", env.origin_a);
    navigate(recovery.clone());
    wait_until_loaded(window_id, 4000);
    if live_url().as_ref() != Some(&recovery) || view()?.status_notice.is_some() {
        return Err("successful commit did not recover from navigation failure".into());
    }

    let path = "/stall-provisional-stop";
    navigate(format!("{}{path}", env.origin_a));
    let start = Instant::now();
    while !env.has_origin_a_hit(path) {
        if start.elapsed() > Duration::from_secs(4) {
            return Err("missing stalled navigation request".into());
        }
        pump_ms(10);
    }
    if live_url().is_some() {
        return Err("navigation committed before stopLoading".into());
    }
    execute_effects(vec![PlatformEffect::WebViewStop { window_id, tab_id }]);
    wait_until_loaded(window_id, 4000);
    if live_url().as_ref() != Some(&recovery) || view()?.status_notice.is_some() {
        return Err("stopLoading changed the committed URL or raised a notice".into());
    }
    Ok(())
}

fn shutdown_smoke_windows() {
    // SAFETY: Sync live native placements then tear down windows on the main thread, matching quit.
    unsafe {
        ss_macos_sync_all_window_placements();
        super::ss_macos_teardown_windows();
    };
    shutdown_runtime_now();
    pump_ms(80);
}

#[derive(Clone, Debug, Deserialize)]
struct ManagedSpaceEntry {
    id64: u64,
    #[serde(rename = "type")]
    space_type: i32,
}

#[derive(Clone, Debug, Deserialize)]
struct ManagedDisplaySpacesEntry {
    display_identifier: String,
    current_space_id: u64,
    #[serde(default)]
    spaces: Vec<ManagedSpaceEntry>,
}

#[derive(Clone, Debug, Deserialize)]
struct LiveWindowPlacement {
    content_rect: WindowRect,
    #[serde(default)]
    display_uuid: Option<String>,
    #[serde(default)]
    screen_rect: Option<WindowRect>,
    #[serde(default)]
    space_id: Option<u64>,
    #[serde(default)]
    space_uuid: Option<String>,
}

#[derive(Clone, Debug)]
struct TargetWindowPlacement {
    rect: WindowRect,
    space_id: u64,
    uses_negative_coord: bool,
    uses_inactive_space: bool,
}

fn managed_display_spaces() -> Vec<ManagedDisplaySpacesEntry> {
    // SAFETY: Main-thread read of `SLSCopyManagedDisplaySpaces` returning an owned JSON string.
    let Some(raw) = take_owned_cstring(unsafe { ss_macos_managed_display_spaces_json_copy() })
    else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn live_window_placement(win: WindowId) -> Result<LiveWindowPlacement, String> {
    // SAFETY: Main-thread query of live window content rect, display UUID, and Space ID.
    let raw = take_owned_cstring(unsafe { ss_macos_window_placement_json_copy(win.0) })
        .ok_or_else(|| format!("missing live native placement for {win}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid placement json for {win}: {e}"))
}

fn snapshot_active_spaces(displays: &[ManagedDisplaySpacesEntry]) -> BTreeMap<String, u64> {
    displays
        .iter()
        .map(|d| (d.display_identifier.clone(), d.current_space_id))
        .collect()
}

fn pick_space_for_display(
    display_uuid: Option<&str>,
    displays: &[ManagedDisplaySpacesEntry],
    prefer_inactive: bool,
) -> (u64, bool) {
    let Some(matching) = display_uuid
        .and_then(|uuid| {
            displays
                .iter()
                .find(|d| d.display_identifier.eq_ignore_ascii_case(uuid))
        })
        .or_else(|| (displays.len() == 1).then(|| &displays[0]))
    else {
        return (0, false);
    };
    if prefer_inactive
        && let Some(sp) = matching
            .spaces
            .iter()
            .find(|sp| sp.space_type == 0 && sp.id64 > 0 && sp.id64 != matching.current_space_id)
    {
        return (sp.id64, true);
    }
    let active = matching
        .spaces
        .iter()
        .find(|sp| sp.space_type == 0 && sp.id64 == matching.current_space_id)
        .map_or(0, |sp| sp.id64);
    (active, false)
}

fn rect_on_screen(
    screen: &ConnectedScreen,
    offset_x: f64,
    offset_y: f64,
    width: f64,
    height: f64,
) -> WindowRect {
    let vf = screen.visible_frame;
    let max_h = (vf.height - 40.0).max(MIN_WINDOW_HEIGHT);
    let w = width.min(vf.width).max(MIN_WINDOW_WIDTH);
    let h = height.min(max_h).max(MIN_WINDOW_HEIGHT);
    let max_x = (vf.x + vf.width - w).max(vf.x);
    let max_y = (vf.y + max_h - h).max(vf.y);
    let x = (vf.x + offset_x).clamp(vf.x, max_x).round();
    let y = (vf.y + offset_y).clamp(vf.y, max_y).round();
    WindowRect::new(x, y, w.round(), h.round())
}

fn plan_multi_display_space_targets(
    screens: &[ConnectedScreen],
    displays: &[ManagedDisplaySpacesEntry],
) -> [TargetWindowPlacement; 3] {
    let primary = screens.first().cloned().unwrap_or(ConnectedScreen {
        display_uuid: None,
        frame: WindowRect::new(0.0, 0.0, 1440.0, 900.0),
        visible_frame: WindowRect::new(0.0, 60.0, 1440.0, 815.0),
    });
    let secondary = screens
        .iter()
        .skip(1)
        .find(|s| s.frame.x < 0.0 || s.frame.y < 0.0)
        .or_else(|| screens.get(1))
        .cloned()
        .unwrap_or_else(|| primary.clone());
    let tertiary = screens
        .iter()
        .skip(1)
        .find(|s| s.display_uuid != secondary.display_uuid)
        .cloned()
        .unwrap_or_else(|| secondary.clone());

    let screen_specs = [
        (&primary, 48.0, 36.0, 880.0, 600.0),
        (&secondary, 64.0, 44.0, 900.0, 610.0),
        (&tertiary, 168.0, 84.0, 920.0, 620.0),
    ];

    let mut assigned_inactive = false;
    std::array::from_fn(|idx| {
        let (scr, ox, oy, w, h) = screen_specs[idx];
        let rect = rect_on_screen(scr, ox, oy, w, h);
        let (space_id, is_inactive) =
            pick_space_for_display(scr.display_uuid.as_deref(), displays, !assigned_inactive);
        if is_inactive {
            assigned_inactive = true;
        }
        TargetWindowPlacement {
            rect,
            space_id,
            uses_negative_coord: rect.x < 0.0 || rect.y < 0.0,
            uses_inactive_space: is_inactive,
        }
    })
}

fn verify_restored_window_placements(
    expected: &[(WindowId, Uuid, TabId, LiveWindowPlacement)],
    screens_count: usize,
    targets: &[TargetWindowPlacement; 3],
    initial_active_spaces: &BTreeMap<String, u64>,
) -> Result<WindowRestoreMetrics, String> {
    let mut max_pos_err = 0.0_f64;
    let mut max_size_err = 0.0_f64;
    let mut distinct_displays = BTreeSet::new();
    let mut distinct_spaces = BTreeSet::new();

    for (w, workspace, tab, want) in expected {
        check_binding(*w, *workspace, 3)?;
        let uuid = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
        // SAFETY: Valid CString on main thread.
        let shown = unsafe { super::ss_macos_window_shows_tab(w.0, uuid.as_ptr()) };
        if !shown || active_tab_of(*w)? != *tab {
            return Err(format!("restored native window {w} has the wrong tab"));
        }
        let got = live_window_placement(*w)?;
        let dx = (got.content_rect.x - want.content_rect.x).abs();
        let dy = (got.content_rect.y - want.content_rect.y).abs();
        let dw = (got.content_rect.width - want.content_rect.width).abs();
        let dh = (got.content_rect.height - want.content_rect.height).abs();
        max_pos_err = max_pos_err.max(dx).max(dy);
        max_size_err = max_size_err.max(dw).max(dh);
        if dx > 0.5 || dy > 0.5 || dw > 0.5 || dh > 0.5 {
            return Err(format!(
                "restored window {w} rect mismatch: want {:?}, got {:?}",
                want.content_rect, got.content_rect
            ));
        }
        if want.display_uuid.is_some() && got.display_uuid != want.display_uuid {
            return Err(format!(
                "restored window {w} display mismatch: want {:?}, got {:?}",
                want.display_uuid, got.display_uuid
            ));
        }
        if want.screen_rect.is_some() && got.screen_rect != want.screen_rect {
            return Err(format!(
                "restored window {w} screen_rect mismatch: want {:?}, got {:?}",
                want.screen_rect, got.screen_rect
            ));
        }
        if want.space_id.is_some() && got.space_id != want.space_id {
            return Err(format!(
                "restored window {w} space mismatch: want {:?}, got {:?}",
                want.space_id, got.space_id
            ));
        }
        if want.space_uuid.is_some() && got.space_uuid != want.space_uuid {
            return Err(format!(
                "restored window {w} space_uuid mismatch: want {:?}, got {:?}",
                want.space_uuid, got.space_uuid
            ));
        }
        if let Some(d) = &got.display_uuid {
            distinct_displays.insert(d.clone());
        }
        if let Some(s) = got.space_id {
            distinct_spaces.insert(s);
        }
    }

    let final_active_spaces = snapshot_active_spaces(&managed_display_spaces());
    if &final_active_spaces != initial_active_spaces {
        return Err(format!(
            "active spaces changed during restore test: before={initial_active_spaces:?}, after={final_active_spaces:?}"
        ));
    }

    Ok(WindowRestoreMetrics {
        connected_screen_count: screens_count,
        distinct_displays_tested: distinct_displays.len(),
        negative_coord_display_tested: targets.iter().any(|t| t.uses_negative_coord),
        distinct_spaces_tested: distinct_spaces.len(),
        inactive_space_tested: targets.iter().any(|t| t.uses_inactive_space),
        max_position_error_pt: max_pos_err,
        max_size_error_pt: max_size_err,
        restored_windows_verified: expected.len(),
        active_spaces_unchanged: true,
    })
}

fn apply_and_verify_setup_placements(
    windows: [WindowId; 3],
    targets: &[TargetWindowPlacement; 3],
) -> Result<[LiveWindowPlacement; 3], String> {
    for (w, target) in windows.iter().zip(targets.iter()) {
        // SAFETY: Move and optionally assign Space on a background smoke window on main thread.
        let ok = unsafe {
            ss_macos_window_set_placement(
                w.0,
                target.rect.x,
                target.rect.y,
                target.rect.width,
                target.rect.height,
                target.space_id,
            )
        };
        if !ok {
            return Err(format!("failed to set placement for {w}"));
        }
    }
    pump_ms(120);
    // SAFETY: Batch-sync live native placements before flushing.
    unsafe { ss_macos_sync_all_window_placements() };
    let placed = [
        live_window_placement(windows[0])?,
        live_window_placement(windows[1])?,
        live_window_placement(windows[2])?,
    ];
    for (idx, (actual, target)) in placed.iter().zip(targets.iter()).enumerate() {
        if (actual.content_rect.x - target.rect.x).abs() > 0.5
            || (actual.content_rect.y - target.rect.y).abs() > 0.5
            || (actual.content_rect.width - target.rect.width).abs() > 0.5
            || (actual.content_rect.height - target.rect.height).abs() > 0.5
        {
            return Err(format!(
                "setup window {} did not settle at target rect: want {:?}, got {:?}",
                idx + 1,
                target.rect,
                actual.content_rect
            ));
        }
        if target.space_id > 0 && actual.space_id != Some(target.space_id) {
            return Err(format!(
                "setup window {} did not move to target space {}: got {:?}",
                idx + 1,
                target.space_id,
                actual.space_id
            ));
        }
    }
    Ok(placed)
}

fn verify_window_restart(env: &mut SmokeEnv) -> Result<WindowRestoreMetrics, String> {
    let initial_screens = connected_screens();
    let initial_displays = managed_display_spaces();
    let initial_active_spaces = snapshot_active_spaces(&initial_displays);
    let targets = plan_multi_display_space_targets(&initial_screens, &initial_displays);

    let path = env.temp_dir.join("window-restart.json");
    let ctrl = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
    install_runtime(ctrl, Some(env.pb_cstr.clone()), true);
    execute_effects(
        with_controller_mut(AppController::bootstrap_initial_window).unwrap_or_default(),
    );
    let first = WindowId(1);
    let shared = workspace_of(first)?;
    env.created_workspaces.push(shared);
    let second = open_second_window(first)?;
    super::ss_rust_on_new_window(first.0);
    let third = WindowId(3);
    execute_effects(
        with_controller_mut(|c| c.create_and_open_workspace(third, "Travel", None))
            .unwrap_or_default(),
    );
    let other = workspace_of(third)?;
    env.created_workspaces.push(other);
    let tabs = [
        active_tab_of(first)?,
        active_tab_of(second)?,
        active_tab_of(third)?,
    ];
    if shared == other || tabs[0] == tabs[1] {
        return Err("invalid multi-window restart fixture".into());
    }

    let pre_restart = apply_and_verify_setup_placements([first, second, third], &targets)?;
    with_controller_mut(AppController::flush_pending_save).ok_or("missing runtime")??;
    // Simulate key-window notifications without activating the application.
    super::ss_rust_on_window_focused(second.0);
    // SAFETY: Inspect the main-thread debounce timer.
    if !unsafe { ss_macos_has_active_state_flush_timer() } {
        return Err("focus did not schedule layout persistence".into());
    }
    pump_ms(super::STATE_FLUSH_DEBOUNCE_MS + 150);
    let saved = load_state(&path).map_err(|e| e.to_string())?;
    if saved.open_windows.len() != 3 || !saved.open_windows[1].focused {
        return Err("debounced focus was not persisted".into());
    }
    super::ss_rust_on_window_focused(first.0);
    shutdown_smoke_windows();

    let cold = [
        format!("{}/login?cold=1", env.origin_a),
        format!("{}/login?cold=2", env.origin_a),
    ];
    send_external_urls(&cold)?;
    let ctrl = AppController::load_from_disk(path, SystemAppearance::Dark);
    install_runtime(ctrl, Some(env.pb_cstr.clone()), true);
    execute_effects(
        with_controller_mut(AppController::bootstrap_initial_window).unwrap_or_default(),
    );
    pump_ms(120);

    let expected = [
        (first, shared, tabs[1], pre_restart[1].clone()),
        (second, other, tabs[2], pre_restart[2].clone()),
        (third, shared, tabs[0], pre_restart[0].clone()),
    ];
    let restore_metrics = verify_restored_window_placements(
        &expected,
        initial_screens.len(),
        &targets,
        &initial_active_spaces,
    )?;

    // SAFETY: The restored windows are ready for queued main-thread delegate callbacks.
    unsafe { super::ss_macos_runtime_ready() };
    verify_external_batch(third, &cold)?;
    verify_live_links(env, second, other)?;
    Ok(restore_metrics)
}

unsafe extern "C" {
    fn ss_macos_smoke_open_urls(json: *const std::ffi::c_char) -> bool;
}

fn send_external_urls(urls: &[impl AsRef<str>]) -> Result<(), String> {
    let strings = urls.iter().map(AsRef::as_ref).collect::<Vec<_>>();
    let json = CString::new(serde_json::to_vec(&strings).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    // SAFETY: The delegate consumes the JSON synchronously on the main thread.
    if !unsafe { ss_macos_smoke_open_urls(json.as_ptr()) } {
        return Err("delegate rejected smoke URLs".into());
    }
    Ok(())
}

fn verify_external_batch(w: WindowId, urls: &[String; 2]) -> Result<(), String> {
    wait_until_loaded(w, 4000);
    let vm = update_view(w)?;
    let active = CString::new(vm.active_tab_id).map_err(|e| e.to_string())?;
    // SAFETY: Main-thread synchronous lookup with a valid tab identifier.
    let live = take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(w.0, active.as_ptr()) });
    if vm.settings_open
        || live.as_deref() != Some(urls[1].as_str())
        || !vm
            .tabs
            .into_iter()
            .map(|t| t.url)
            .collect::<Vec<_>>()
            .ends_with(urls)
    {
        return Err(format!("external URL order or active view mismatch in {w}"));
    }
    Ok(())
}

fn verify_live_links(env: &SmokeEnv, w: WindowId, workspace: Uuid) -> Result<(), String> {
    super::ss_rust_on_window_focused(w.0);
    settings_probe(w, 1)?;
    let before = update_view(w)?;
    send_external_urls(&["javascript:void(0)", "file:///tmp/a", "data:,x"])?;
    let after = update_view(w)?;
    check_binding(w, workspace, 3)?;
    if !before.settings_open || !after.settings_open || before.tabs != after.tabs {
        return Err("unsafe delegate URL changed tabs or settings".into());
    }
    let batch = |phase: &str| {
        [
            format!("{}/login?{phase}=1", env.origin_a),
            format!("{}/login?{phase}=2", env.origin_a),
        ]
    };
    let live = batch("live");
    send_external_urls(&live)?;
    verify_external_batch(w, &live)?;
    for id in [WindowId(1), WindowId(3), w] {
        // SAFETY: Exercise the normal AppKit close callback on a background window.
        unsafe { ss_macos_window_perform_close(id.0) };
        pump_ms(100);
    }
    // SAFETY: Main-thread native registry query.
    if unsafe { ss_macos_open_window_count() } != 0 {
        return Err("external reopen fixture still has windows".into());
    }
    let reopened = batch("reopened");
    send_external_urls(&reopened)?;
    check_binding(WindowId(4), workspace, 1)?;
    verify_external_batch(WindowId(4), &reopened)
}

unsafe extern "C" {
    fn ss_macos_download_stats(
        active: *mut u64,
        completed: *mut u64,
        failed: *mut u64,
    ) -> *mut std::ffi::c_char;
    fn ss_macos_set_downloads_dir_override(path: *const std::ffi::c_char);
    fn ss_macos_open_downloads_for_smoke(
        win_id: u64,
        via_menu: bool,
        count: *mut u64,
    ) -> *mut std::ffi::c_char;
    fn ss_macos_set_dialog_responses(confirm: bool, prompt: *const std::ffi::c_char);
}

#[derive(Debug, Serialize, PartialEq)]
struct DownloadMetrics {
    active: u64,
    completed: u64,
    failed: u64,
    last_filename: Option<String>,
    verified_files: Vec<String>,
}

fn download_stats() -> (DownloadMetrics, Option<PathBuf>) {
    let (mut active, mut completed, mut failed) = (0, 0, 0);
    // SAFETY: All counters are writable and the main-thread bridge returns an owned copy.
    let path = take_owned_cstring(unsafe {
        ss_macos_download_stats(&raw mut active, &raw mut completed, &raw mut failed)
    })
    .map(PathBuf::from);
    let last_filename = path
        .as_deref()
        .and_then(Path::file_name)
        .map(|s| s.to_string_lossy().into_owned());
    (
        DownloadMetrics {
            active,
            completed,
            failed,
            last_filename,
            verified_files: Vec::new(),
        },
        path,
    )
}

struct DownloadSmoke {
    win: WindowId,
    opener: TabId,
    baseline: (usize, usize),
    dir: PathBuf,
    files: Vec<String>,
}

impl Drop for DownloadSmoke {
    fn drop(&mut self) {
        // SAFETY: Restore defaults on the main thread even on an early return.
        unsafe {
            ss_macos_set_dialog_responses(true, std::ptr::null());
            ss_macos_set_downloads_dir_override(std::ptr::null());
        }
    }
}

impl DownloadSmoke {
    fn click(&self, id: &str) -> Result<(), String> {
        let script = format!("document.getElementById('{id}').click(); 'clicked'");
        if eval_js(self.win, self.opener, &script) != "clicked" {
            return Err(format!("button failed: {id}"));
        }
        Ok(())
    }

    fn save(&mut self, id: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.save_matching(id, bytes, |actual| actual == name)
    }

    fn save_matching(
        &mut self,
        id: &str,
        bytes: &[u8],
        matches_name: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        self.click(id)?;
        let start = Instant::now();
        loop {
            pump_ms(25);
            let (stats, path) = download_stats();
            let counts = context_counts(self.win)?;
            if stats.failed != 0 || start.elapsed() > Duration::from_secs(8) {
                return Err(format!(
                    "download {id} failed: {stats:?}, contexts {counts:?}"
                ));
            }
            if stats.completed == self.files.len() as u64 + 1
                && stats.active == 0
                && counts == self.baseline
            {
                let Some(path) = path else {
                    return Err(format!("missing destination for {id}: {stats:?}"));
                };
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| format!("invalid filename for {id}: {}", path.display()))?;
                if path.parent() != Some(self.dir.as_path())
                    || !matches_name(name)
                    || fs::read(&path).as_deref().ok() != Some(bytes)
                    || active_tab_of(self.win)? != self.opener
                {
                    return Err(format!(
                        "wrong destination, bytes or opener for {id}: {}, {stats:?}",
                        path.display()
                    ));
                }
                self.files.push(name.to_owned());
                return Ok(());
            }
        }
    }

    fn verify_receipt(&self) -> Result<(), String> {
        self.click("receipt")?;
        let start = Instant::now();
        while context_counts(self.win)? == self.baseline && start.elapsed() < Duration::from_secs(5)
        {
            pump_ms(25);
        }
        let child = active_tab_of(self.win)?;
        if child == self.opener || context_counts(self.win)? != (self.baseline.0 + 1, 0) {
            return Err("blob button did not create one tab".into());
        }
        let receipt =
            "String(location.protocol === 'blob:' && document.body.innerText.trim() === 'Receipt')";
        wait_for_opener(self.win, child, receipt, "true")?;
        execute_effects(
            with_controller_mut(|c| c.select_tab(self.win, self.opener)).unwrap_or_default(),
        );
        if active_tab_of(self.win)? != self.opener {
            return Err("could not switch to receipt opener".into());
        }
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(self.win, None)).unwrap_or_default(),
        );
        let extra = active_tab_of(self.win)?;
        if extra == self.opener
            || extra == child
            || context_counts(self.win)? != (self.baseline.0 + 2, 0)
        {
            return Err("could not open third tab alongside receipt".into());
        }
        execute_effects(with_controller_mut(|c| c.select_tab(self.win, child)).unwrap_or_default());
        if active_tab_of(self.win)? != child || eval_js(self.win, child, receipt) != "true" {
            return Err("blob receipt lost after switching through a third tab".into());
        }
        execute_effects(with_controller_mut(|c| c.close_tab(self.win, extra)).unwrap_or_default());
        eval_js(self.win, child, "window.close()");
        let start = Instant::now();
        while context_counts(self.win)? != self.baseline && start.elapsed() < Duration::from_secs(5)
        {
            pump_ms(25);
        }
        if context_counts(self.win)? != self.baseline || active_tab_of(self.win)? != self.opener {
            return Err("receipt did not return to opener".into());
        }
        // The opener may have been restored after the receipt displaced it.
        wait_for_opener(
            self.win,
            self.opener,
            "String(!!document.getElementById('gate'))",
            "true",
        )
    }

    fn verify_dialogs(&mut self, env: &SmokeEnv) -> Result<(), String> {
        let before = download_stats();
        // SAFETY: Configure only the background AppKit process on its main thread.
        unsafe {
            ss_macos_set_dialog_responses(false, std::ptr::null());
        }
        self.click("gate")?;
        pump_ms(300);
        if eval_js(self.win, self.opener, "String(window.accepted)") != "false"
            || env.has_origin_a_hit("/downloads/gate")
            || download_stats() != before
        {
            return Err("Cancel did not prevent the download".into());
        }
        // SAFETY: The bridge copies this static C string on the main thread.
        unsafe {
            ss_macos_set_dialog_responses(true, c"reply".as_ptr());
        }
        if eval_js(
            self.win,
            self.opener,
            "alert('Ready'); prompt('Name','default')",
        ) != "reply"
        {
            return Err("script dialog response missing".into());
        }
        self.save("gate", "confirmed.txt", b"confirmed")
    }
}

fn verify_downloads_and_button_navigation(
    win: WindowId,
    env: &mut SmokeEnv,
) -> Result<DownloadMetrics, String> {
    let dir = env
        .temp_dir
        .canonicalize()
        .map_err(|e| e.to_string())?
        .join("downloads");
    let mut smoke = DownloadSmoke {
        win,
        opener: active_tab_of(win)?,
        baseline: context_counts(win)?,
        dir,
        files: Vec::new(),
    };
    let path = CString::new(smoke.dir.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: Set an isolated directory before navigating. The bridge copies the string.
    unsafe {
        ss_macos_set_downloads_dir_override(path.as_ptr());
        ss_macos_window_set_content_size(win.0, 1280., 800.);
    }
    for (via_menu, expected_count) in [(false, 1), (true, 2)] {
        let mut count = 0;
        // SAFETY: Main-thread action with an isolated override and an owned path result.
        let opened = take_owned_cstring(unsafe {
            ss_macos_open_downloads_for_smoke(win.0, via_menu, &raw mut count)
        })
        .map(PathBuf::from);
        if count != expected_count || opened.as_ref() != Some(&smoke.dir) || !smoke.dir.is_dir() {
            return Err(format!(
                "Downloads action failed (via_menu={via_menu}, count={count}), expected {}",
                smoke.dir.display()
            ));
        }
    }
    let url = format!("{}/downloads/page", env.origin_a);
    execute_effects(with_controller_mut(|c| c.submit_address_bar(win, &url)).unwrap_or_default());
    wait_for_opener(win, smoke.opener, "location.pathname", "/downloads/page")?;
    wait_until_loaded(win, 4000);
    smoke.save("order", "purchased-pack.bin", b"pack\0\xff")?;
    // WebKit may replace path separators with underscores before suggesting a filename.
    smoke.save_matching("redirect", b"contained", |name| {
        name.ends_with("escaped.txt") && !name.contains(['/', '\\'])
    })?;
    for root in [&smoke.dir, &env.temp_dir] {
        let evil = root.join("evil");
        if evil.try_exists().map_err(|e| e.to_string())? {
            return Err(format!(
                "redirect created an unexpected path: {}",
                evil.display()
            ));
        }
    }
    smoke.save("binary", "payload.bin", b"\x00\x01\xff")?;
    smoke.save("client", "client-export.txt", b"client bytes")?;
    smoke.save("blob", "blob.txt", b"blob bytes")?;
    smoke.save("data", "data.txt", b"data bytes")?;
    eval_js(
        win,
        smoke.opener,
        "document.querySelector('input').value='2'",
    );
    smoke.save("order", "purchased-pack (1).bin", b"second pack")?;
    if fs::read(smoke.dir.join("purchased-pack.bin")).map_err(|e| e.to_string())? != b"pack\0\xff" {
        return Err("original purchase was overwritten".into());
    }
    smoke.save("blank", "blank.txt", b"blank")?;
    smoke.save("open", "open.txt", b"opened")?;
    smoke.save("post", "post.txt", b"posted")?;
    smoke.save("popup", "popup.txt", b"popup")?;
    smoke.save("hidden", "hidden.txt", b"frame")?;
    smoke.verify_receipt()?;
    smoke.verify_dialogs(env)?;
    for (mode, theme) in [(ThemeMode::Sumi, "sumi"), (ThemeMode::Yuki, "yuki")] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(mode)).unwrap_or_default());
        let notice =
            with_controller(|c| c.build_window_view_model(win, 1280., 800.)?.status_notice)
                .flatten();
        if !notice
            .is_some_and(|n| n.tone == StatusTone::Success && n.message.contains("confirmed.txt"))
        {
            return Err(format!("missing {theme} completion toast"));
        }
        capture_png(win, env, &format!("{theme}-download-toast-1280x800.png"))?;
    }
    execute_effects(with_controller_mut(|c| c.clear_window_notice(win)).unwrap_or_default());
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    let (mut metrics, _) = download_stats();
    metrics.verified_files = std::mem::take(&mut smoke.files);
    Ok(metrics)
}

fn execute_smoke_phases(
    env: &mut SmokeEnv,
    reinit_safety: ReinitSafetyMetrics,
) -> Result<SmokeMetrics, String> {
    let boot_fx = with_controller_mut(AppController::bootstrap_initial_window).unwrap_or_default();
    execute_effects(boot_fx);
    let win_work = WindowId(1);
    // SAFETY: Set exact 1280x800 logical content dimensions.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }

    let (unlocked_count, async_unlock_ok, locked_gen_ok) = phase_unlock_vault(win_work, env)?;
    verify_session_restart(win_work, env)?;
    let ws_outcome = phase_verify_workspace_isolation(win_work, env)?;
    let downloads = verify_downloads_and_button_navigation(win_work, env)?;
    let oauth = verify_oauth(win_work, env)?;
    verify_favicon_fallback(win_work, env)?;
    let lru_outcome = phase_verify_tab_lru_and_scroll(win_work, env)?;
    phase_verify_modifier_clicks(win_work, env)?;
    verify_spa_clicks(win_work, env)?;
    verify_image_context_menu(win_work, env)?;
    let vertical_tabs_and_stacks =
        phase_verify_pin_stacks_and_capture_matrix(win_work, &ws_outcome, &lru_outcome, env)?;
    let vault_generator_and_crud =
        phase_verify_vault_generator_and_crud(win_work, env, locked_gen_ok)?;
    let form_file_upload_and_drop = verify_form_file_upload_and_drop(win_work, env)?;
    let (autofill_applied, origin_blocked, spa_ok, autofill, security, prov_world_guard) =
        phase_verify_autofill_and_origin_guard(win_work, env)?;
    verify_macos_oauth_popup_autofill(win_work, env)?;
    verify_macos_mcp_live_session(win_work, env)?;

    verify_navigation_errors(win_work, env)?;

    // SAFETY: Read final live WebView count on Work window before closing in-process windows.
    let final_live = unsafe { ss_macos_window_live_webview_count(win_work.0) };
    let forbidden_update_requests = phase_update(win_work, env)?;

    shutdown_smoke_windows();
    let window_restore = verify_window_restart(env)?;
    shutdown_smoke_windows();
    let app_launch = phase_verify_packaged_and_bare_launch(env)?;

    let metrics = SmokeMetrics {
        frontmost_app_pid: env.frontmost,
        final_frontmost_app_pid: 0,
        frontmost_changes: 0,
        oauth,
        downloads,
        form_file_upload_and_drop,
        window_restore,
        forbidden_update_requests,
        chrome_height_px: MAX_CHROME_HEIGHT_PX,
        default_window_chrome_ratio: f64::from(MAX_CHROME_HEIGHT_PX) / DEFAULT_WINDOW_HEIGHT,
        min_window_chrome_ratio: f64::from(MAX_CHROME_HEIGHT_PX) / MIN_WINDOW_HEIGHT,
        cookie_isolated: ws_outcome.cookie_isolated,
        live_webview_count: final_live,
        max_live_webviews_observed: lru_outcome.max_live,
        autofill_applied,
        origin_mismatch_blocked: origin_blocked,
        vault_unlocked_item_count: unlocked_count,
        vault_generator_and_crud,
        reinit_safety,
        app_launch,
        isolation: ws_outcome.isolation,
        vertical_tabs_and_stacks,
        tab_lru_steps: lru_outcome.lru_steps,
        tab_restore: lru_outcome.tab_restore,
        autofill,
        security,
        provisional_and_world_guard: prov_world_guard,
        lifecycle_and_navigation: LifecycleNavigationMetrics {
            spa_push_state_tracked: spa_ok,
            window_close_released_workspace_and_gwindows: ws_outcome.close_ok,
            async_vault_unlock_succeeded: async_unlock_ok,
            scrollable_tab_strip_verified_tabs: lru_outcome.many_tabs_count,
        },
        screenshots: env.screenshots.clone(),
    };

    Ok(metrics)
}

fn focused_overlay_field(win_id: WindowId) -> Option<String> {
    // SAFETY: Main thread query of active AppKit overlay firstResponder key.
    take_owned_cstring(unsafe { ss_macos_window_focused_overlay_field_copy(win_id.0) })
}

fn wait_for_vault_job_idle() {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if with_controller(AppController::is_vault_unlock_in_progress) != Some(true) {
            pump_ms(30);
            return;
        }
        pump_ms(20);
    }
}

fn verify_native_two_factor_unlock_and_focus(
    win_work: WindowId,
    env: &SmokeEnv,
) -> Result<bool, String> {
    let srv_c = CString::new(env.vault_url.as_str()).map_err(|e| e.to_string())?;
    let email_c = CString::new(env.vault_email.as_str()).map_err(|e| e.to_string())?;
    let other_email_c = CString::new("other@example.com").map_err(|e| e.to_string())?;
    let pw_c = CString::new(env.vault_pw.as_str()).map_err(|e| e.to_string())?;
    let tfa_c = CString::new("654321").map_err(|e| e.to_string())?;

    // 1. Real Objective-C `submitUnlock` clears `vaultPasswordInput` and triggers 2FA challenge.
    // SAFETY: Main thread AppKit unlock sheet field population and submission.
    unsafe {
        ss_macos_window_fill_and_submit_vault_unlock(
            win_work.0,
            srv_c.as_ptr(),
            email_c.as_ptr(),
            pw_c.as_ptr(),
            std::ptr::null(),
        );
    }
    let saw_in_progress = with_controller(AppController::is_vault_unlock_in_progress) == Some(true);
    wait_for_vault_job_idle();
    if focused_overlay_field(win_work).as_deref() != Some("vault_2fa") {
        return Err(format!(
            "expected focus on vault_2fa after TwoFactorRequired, got {:?}",
            focused_overlay_field(win_work)
        ));
    }

    // 2. Changing email while `vaultPasswordInput` is empty must reject and move focus to `vault_pw`.
    // SAFETY: Main thread AppKit unlock sheet submission with changed email and untouched empty password.
    unsafe {
        ss_macos_window_fill_and_submit_vault_unlock(
            win_work.0,
            std::ptr::null(),
            other_email_c.as_ptr(),
            std::ptr::null(),
            tfa_c.as_ptr(),
        );
    }
    if focused_overlay_field(win_work).as_deref() != Some("vault_pw") {
        return Err(format!(
            "expected focus to move to vault_pw on missing-password error, got {:?}",
            focused_overlay_field(win_work)
        ));
    }

    // 3. Full 2FA continuation: 1st submit (password filled, 2FA empty) -> `bridge.m` clears password
    // -> 2nd submit (password untouched/empty, 6-digit 2FA entered) -> unlock succeeds.
    // SAFETY: Main thread AppKit unlock sheet 1st step submission.
    unsafe {
        ss_macos_window_fill_and_submit_vault_unlock(
            win_work.0,
            srv_c.as_ptr(),
            email_c.as_ptr(),
            pw_c.as_ptr(),
            std::ptr::null(),
        );
    }
    wait_for_vault_job_idle();
    if focused_overlay_field(win_work).as_deref() != Some("vault_2fa") {
        return Err("expected focus on vault_2fa on second 2FA challenge".into());
    }

    // SAFETY: Main thread AppKit unlock sheet 2nd step submission with untouched empty password field.
    unsafe {
        ss_macos_window_fill_and_submit_vault_unlock(
            win_work.0,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            tfa_c.as_ptr(),
        );
    }
    wait_for_vault_job_idle();
    Ok(saw_in_progress)
}

fn vault_manage_probe(
    win: WindowId,
    action: u32,
    arg1: Option<&str>,
    arg2: Option<&str>,
) -> Result<(), String> {
    let c1 = arg1
        .map(CString::new)
        .transpose()
        .map_err(|e| e.to_string())?;
    let c2 = arg2
        .map(CString::new)
        .transpose()
        .map_err(|e| e.to_string())?;
    sync_window_ui_now(win);
    pump_ms(40);
    // SAFETY: Main thread synchronous probe of the live `VaultManageSheet`.
    let ok = unsafe {
        super::ss_macos_vault_manage_probe(
            win.0,
            action,
            c1.as_deref()
                .map_or(std::ptr::null(), std::ffi::CStr::as_ptr),
            c2.as_deref()
                .map_or(std::ptr::null(), std::ffi::CStr::as_ptr),
        )
    };
    if !ok {
        return Err(format!("vault_manage_probe action={action} failed"));
    }
    Ok(())
}

fn wait_for_vault_crud_idle() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if with_controller(AppController::is_vault_crud_in_progress) != Some(true) {
            pump_ms(40);
            return Ok(());
        }
        pump_ms(25);
    }
    Err("timed out waiting for vault CRUD operation".into())
}

fn capture_vault_manage_matrix(win: WindowId, env: &mut SmokeEnv, tag: &str) -> Result<(), String> {
    for (theme, theme_name) in [(ThemeMode::Sumi, "sumi"), (ThemeMode::Yuki, "yuki")] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(theme)).unwrap_or_default());
        for (w, h) in [(800, 560), (1280, 800)] {
            // SAFETY: Resizes the live background window on the main thread.
            unsafe {
                ss_macos_window_set_content_size(win.0, f64::from(w), f64::from(h));
            }
            vault_manage_probe(win, 1, None, None)?;
            capture_png(win, env, &format!("{theme_name}-{tag}-{w}x{h}.png"))?;
        }
    }
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    // SAFETY: Restore default logical window dimensions after matrix capture.
    unsafe {
        ss_macos_window_set_content_size(win.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    Ok(())
}

fn verify_locked_password_generator(win: WindowId, env: &mut SmokeEnv) -> Result<bool, String> {
    execute_effects(
        with_controller_mut(|c| c.open_vault_generator_sheet(win, false)).unwrap_or_default(),
    );
    let gen_pw = with_controller(|c| {
        let vm = c.build_window_view_model(win, 1280.0, 800.0)?;
        let manage = vm.vault_manage;
        if vm.vault.is_unlocked || manage.mode != "generator" {
            return None;
        }
        Some(manage.generator.generated_password)
    })
    .flatten()
    .ok_or("locked password generator did not open in generator mode")?;
    if gen_pw.len() != 20 {
        return Err(format!(
            "expected 20-char generated password, got {}",
            gen_pw.len()
        ));
    }
    capture_vault_manage_matrix(win, env, "vault-generator-locked")?;
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win)).unwrap_or_default());
    check_saved_session(env, None)?;
    let state = fs::read_to_string(&env.state_path).unwrap_or_default();
    if state.contains(&gen_pw) {
        return Err("generated password leaked into state.json".into());
    }
    Ok(true)
}

fn phase_unlock_vault(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<(usize, bool, bool), String> {
    let login_url = format!("{}/login", env.origin_a);
    let fx =
        with_controller_mut(|c| c.submit_address_bar(win_work, &login_url)).unwrap_or_default();
    execute_effects(fx);
    wait_until_loaded(win_work, 4_000);
    capture_vault_matrix(win_work, env, "locked")?;
    let locked_gen_ok = verify_locked_password_generator(win_work, env)?;

    let fx = with_controller_mut(|c| c.open_overlay(win_work, ActiveOverlay::VaultUnlockSheet))
        .unwrap_or_default();
    execute_effects(fx);
    capture_png(win_work, env, "sumi-bitwarden-unlock-default.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default());
    capture_png(win_work, env, "yuki-bitwarden-unlock-default.png")?;

    execute_effects(
        with_controller_mut(|c| {
            c.select_vault_connection_mode(win_work, VaultConnectionMode::Custom)
        })
        .unwrap_or_default(),
    );
    capture_png(win_work, env, "yuki-bitwarden-unlock-custom.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    capture_png(win_work, env, "sumi-bitwarden-unlock-custom.png")?;

    // Exercise real asynchronous background-thread 2FA unlock + focus transitions in `bridge.m`.
    let saw_in_progress = verify_native_two_factor_unlock_and_focus(win_work, env)?;

    let unlocked_count = with_controller(|c| c.vault().item_count()).unwrap_or(0);
    if unlocked_count != 3 {
        return Err(format!(
            "expected 3 unlocked vault items from async unlock, got {unlocked_count}"
        ));
    }
    let clear_fx = with_controller_mut(|c| c.clear_window_notice(win_work)).unwrap_or_default();
    execute_effects(clear_fx);
    execute_effects(
        with_controller_mut(|c| c.open_overlay(win_work, ActiveOverlay::VaultManageSheet))
            .unwrap_or_default(),
    );
    vault_manage_probe(win_work, 1, None, None)?;
    capture_png(win_work, env, "sumi-bitwarden-manage-sheet.png")?;
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());
    Ok((
        unlocked_count,
        saw_in_progress && unlocked_count == 3,
        locked_gen_ok,
    ))
}

fn verify_chrome(
    win: WindowId,
    width: f64,
    height: f64,
    expect_candidates: bool,
) -> Result<(), String> {
    use crate::ui_state::RectF;

    let vm = with_controller(|c| c.build_window_view_model(win, width, height))
        .flatten()
        .ok_or("missing chrome view model")?;
    let sidebar = vm.sidebar_rect;
    let toolbar = vm.toolbar_rect;
    let page = vm.webview_rect;
    let left = crate::theme::sidebar_width_for_window(width);
    let right_width = width - left;
    let (min_addr_w, expected_go, expected_copy, share_ok) =
        if let Some(share_rect) = vm.address_actions.address_share_rect {
            (
                248.0,
                RectF::new(width - 246., 7., 30., 30.),
                RectF::new(width - 212., 7., 30., 30.),
                share_rect == RectF::new(width - 178., 7., 30., 30.).into(),
            )
        } else {
            (
                282.0,
                RectF::new(width - 212., 7., 30., 30.),
                RectF::new(width - 178., 7., 30., 30.),
                true,
            )
        };
    if sidebar != RectF::new(0.0, 0.0, left, height).into()
        || vm.sidebar_header_rect != RectF::new(0.0, 0.0, left, 44.0).into()
        || toolbar != RectF::new(left, 0.0, right_width, 44.0).into()
        || page != RectF::new(left, 44.0, right_width, height - 44.0).into()
        || (vm.active_overlay == "vault_candidate_popover") != expect_candidates
        || !share_ok
        || vm.address_rect.width < min_addr_w
        || vm.address_actions.address_go_rect != expected_go.into()
        || vm.address_actions.address_copy_rect != expected_copy.into()
        || (vm.address_rect.x + vm.address_rect.width + 4. - vm.address_actions.address_go_rect.x)
            .abs()
            > f64::EPSILON
        || vm.vault_rect.x + vm.vault_rect.width >= vm.remote_login_rect.x
        || vm.remote_login_rect.x + vm.remote_login_rect.width >= vm.downloads_rect.x
        || vm.downloads_rect.x + vm.downloads_rect.width >= vm.hamburger_rect.x
        || vm.downloads_rect != RectF::new(width - 72.0, 7.0, 30.0, 30.0).into()
    {
        return Err(format!(
            "invalid chrome at {width}x{height}: {sidebar:?} {toolbar:?} {page:?}"
        ));
    }
    let json = serde_json::to_vec(&vm).map_err(|e| e.to_string())?;
    let model = CString::new(json).map_err(|e| e.to_string())?;
    // SAFETY: Synchronous main-thread probe with a live NUL-terminated view model.
    if !unsafe { super::ss_macos_window_check_chrome(win.0, model.as_ptr()) } {
        return Err(format!(
            "native chrome frames, hit targets or key loop failed at {width}x{height}"
        ));
    }
    Ok(())
}

fn capture_vault_matrix(win: WindowId, env: &mut SmokeEnv, state: &str) -> Result<(), String> {
    for (theme, name) in [(ThemeMode::Yuki, "yuki"), (ThemeMode::Sumi, "sumi")] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(theme)).unwrap_or_default());
        for (w, h) in [(800, 560), (1280, 800)] {
            // SAFETY: Resizes the live background window on the main thread.
            unsafe {
                ss_macos_window_set_content_size(win.0, f64::from(w), f64::from(h));
            }
            sync_window_ui_now(win);
            let candidates = state == "candidates";
            verify_chrome(win, f64::from(w), f64::from(h), candidates)?;
            let filename = if candidates && name == "sumi" && w == 1280 {
                "sumi-vault-candidates.png".to_owned()
            } else {
                format!("{name}-{state}-toolbar-{w}x{h}.png")
            };
            capture_png(win, env, &filename)?;
        }
    }
    Ok(())
}

fn check_saved_session(env: &SmokeEnv, expected: Option<&str>) -> Result<(), String> {
    let data = env.keychain.store.load()?;
    match (data, expected) {
        (None, None) => {}
        (Some(bytes), Some(value)) => {
            #[derive(serde::Deserialize)]
            struct Secrets<'a> {
                refresh_token: &'a str,
                user_key: &'a str,
            }
            let device = super::hardware_uuid().ok_or("hardware UUID unavailable")?;
            let resume = VaultSessionResumeMaterial::open_for_device(&bytes, &device)
                .map_err(|_| "could not open session on this Mac")?;
            let json = resume
                .to_bytes()
                .map_err(|_| "could not serialize session")?;
            let secrets: Secrets = serde_json::from_slice(&json).map_err(|_| "invalid session")?;
            if secrets.refresh_token != value || secrets.user_key.is_empty() {
                return Err("unexpected Keychain credentials".into());
            }
            for secret in ["refresh_token", "user_key", value, secrets.user_key] {
                if bytes.windows(secret.len()).any(|w| w == secret.as_bytes()) {
                    return Err("plaintext credentials in Keychain".into());
                }
            }
        }
        _ => return Err("unexpected Keychain session".into()),
    }
    let state = fs::read_to_string(&env.state_path).map_err(|e| e.to_string())?;
    for secret in [
        env.vault_pw.as_str(),
        "smoke-vault-token",
        "smoke-initial-refresh",
        "smoke-new-access",
        "smoke-rotated-refresh",
        "Personal-Pass-88!",
        "Work-S3cret-2026!",
        "Single-Ops-Pass-42!",
        "refresh_token",
        "access_token",
        "user_key",
        "master_password",
    ] {
        if state.contains(secret) {
            return Err("secret found in browser state".into());
        }
    }
    Ok(())
}

fn toggle_persistence(win: WindowId, env: &SmokeEnv, enabled: bool) -> Result<(), String> {
    settings_probe(win, 1)?;
    settings_probe(win, 18)?;
    settings_probe(win, 19)?;
    settings_probe(win, 2)?;
    if load_state(&env.state_path)
        .map_err(|e| e.to_string())?
        .persist_vault_session
        != enabled
    {
        return Err("persistence checkbox was not saved".into());
    }
    Ok(())
}

fn verify_device_migration(
    env: &SmokeEnv,
    ctrl: &mut AppController,
    win: WindowId,
) -> Result<(), String> {
    let device = super::hardware_uuid().ok_or("hardware UUID unavailable")?;
    let blob = env
        .keychain
        .store
        .load()?
        .ok_or("missing migration fixture")?;
    let mut other = device;
    other[0] ^= 1;
    if !matches!(
        VaultSessionResumeMaterial::open_for_device(&blob, &other),
        Err(VaultError::SessionExpired)
    ) {
        return Err("migrated session passed device check".into());
    }
    ctrl.set_session_device_binding(Some(other));
    if ctrl.start_async_vault_restore().is_some() || env.keychain.store.load()?.is_some() {
        return Err("migrated session was not discarded".into());
    }
    let vm = ctrl
        .build_window_view_model(win, 1280.0, 800.0)
        .ok_or("missing migration window")?;
    if vm.vault.is_unlocked || vm.active_overlay != "none" || ctrl.is_vault_unlock_in_progress() {
        return Err("migration did not leave the vault silently locked".into());
    }
    // Restore the original sealed fixture for the same-device restart.
    ctrl.set_session_device_binding(Some(device));
    env.keychain.store.save(&blob)
}

fn verify_session_restart(win: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    check_saved_session(env, Some("smoke-initial-refresh"))?;
    let tab = active_tab_of(win)?;
    shutdown_runtime_now();
    let mut ctrl = AppController::load_from_disk(env.state_path.clone(), SystemAppearance::Dark);
    ctrl.set_session_store(Box::new(env.keychain.store.clone()));
    // Rebind the existing native window and WebView to their persisted IDs.
    ctrl.bootstrap_initial_window();
    verify_device_migration(env, &mut ctrl, win)?;
    install_runtime(ctrl, Some(env.pb_cstr.clone()), true);
    if active_tab_of(win)? != tab {
        return Err("restart lost login tab".into());
    }
    sync_window_ui_now(win);
    super::start_async_vault_restore();
    wait_for_vault_job_idle();
    let vm = update_view(win)?;
    if !vm.vault.is_unlocked
        || vm.active_overlay != "none"
        || vm.vault.badge.as_deref() != Some("2")
    {
        return Err("silent restore or login badge failed".into());
    }
    check_saved_session(env, Some("smoke-rotated-refresh"))?;
    capture_vault_matrix(win, env, "unlocked")?;
    verify_single_candidate_autofill(win, &env.origin_a)?;
    execute_effects(with_controller_mut(|c| c.lock_vault(Some(win))).unwrap_or_default());
    check_saved_session(env, None)?;
    super::start_async_vault_restore();
    wait_for_vault_job_idle();
    let vm = update_view(win)?;
    if vm.vault.is_unlocked || vm.active_overlay != "none" {
        return Err("explicit lock did not survive restore".into());
    }
    toggle_persistence(win, env, false)?;
    unlock_fixture(win, env);
    if !update_view(win)?.vault.is_unlocked {
        return Err("unlock while disabled failed".into());
    }
    check_saved_session(env, None)?;
    toggle_persistence(win, env, true)?;
    check_saved_session(env, Some("smoke-initial-refresh"))?;
    toggle_persistence(win, env, false)?;
    check_saved_session(env, None)?;
    toggle_persistence(win, env, true)?;
    unlock_fixture(win, env);
    check_saved_session(env, Some("smoke-initial-refresh"))?;
    execute_effects(
        with_controller_mut(|c| c.select_vault_connection_mode(win, VaultConnectionMode::Eu))
            .unwrap_or_default(),
    );
    check_saved_session(env, None)?;
    unlock_fixture(win, env);
    check_saved_session(env, Some("smoke-initial-refresh"))
}

fn unlock_fixture(win_personal: WindowId, env: &SmokeEnv) {
    execute_effects(
        with_controller_mut(|c| {
            c.submit_vault_unlock(
                win_personal,
                &env.vault_url,
                &env.vault_email,
                zeroize::Zeroizing::new(env.vault_pw.clone()),
                None,
            )
        })
        .unwrap_or_default(),
    );
    execute_effects(
        with_controller_mut(|c| {
            c.submit_vault_unlock(
                win_personal,
                &env.vault_url,
                &env.vault_email,
                zeroize::Zeroizing::new(String::new()),
                Some("654321"),
            )
        })
        .unwrap_or_default(),
    );
}

fn verify_cross_workspace_bitwarden_sharing(
    win_work: WindowId,
    win_personal: WindowId,
    env: &SmokeEnv,
) -> Result<bool, String> {
    let login_url = format!("{}/login", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &login_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_personal, &login_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_personal, 4_000);

    let initially_shared = with_controller(|c| {
        let vm_w = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        let vm_p = c.build_window_view_model(win_personal, 1280.0, 800.0)?;
        Some(
            vm_w.vault.is_unlocked
                && vm_p.vault.is_unlocked
                && vm_w.candidates.first().map(|x| x.cipher_id.as_str()) == Some("cipher-work")
                && vm_p.candidates.first().map(|x| x.cipher_id.as_str()) == Some("cipher-personal"),
        )
    })
    .flatten()
    .unwrap_or(false);
    if !initially_shared {
        return Err("Personal Workspace did not immediately share unlocked Bitwarden state".into());
    }

    // Lock from Window 2 (Personal) -> Window 1 (Work) must immediately become locked too.
    execute_effects(with_controller_mut(|c| c.lock_vault(Some(win_personal))).unwrap_or_default());
    let both_locked = with_controller(|c| {
        let vm_w = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        let vm_p = c.build_window_view_model(win_personal, 1280.0, 800.0)?;
        Some(
            !vm_w.vault.is_unlocked
                && !vm_p.vault.is_unlocked
                && vm_w.candidates.is_empty()
                && vm_p.candidates.is_empty(),
        )
    })
    .flatten()
    .unwrap_or(false);
    if !both_locked {
        return Err("locking Bitwarden in Window 2 did not immediately lock Window 1".into());
    }

    // Re-unlock from Window 2 (Personal) -> Window 1 (Work) must immediately become unlocked too.
    unlock_fixture(win_personal, env);
    execute_effects(
        with_controller_mut(|c| c.clear_window_notice(win_personal)).unwrap_or_default(),
    );

    let reunlocked_shared = with_controller(|c| {
        let vm_w = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        let vm_p = c.build_window_view_model(win_personal, 1280.0, 800.0)?;
        Some(vm_w.vault.is_unlocked && vm_p.vault.is_unlocked && vm_w.candidates.len() == 2)
    })
    .flatten()
    .unwrap_or(false);
    if !reunlocked_shared {
        return Err("unlocking Bitwarden in Window 2 did not immediately unlock Window 1".into());
    }
    Ok(true)
}

fn verify_sidebar_workspace_menus(
    win_work: WindowId,
    personal_ws_id: Uuid,
) -> Result<(bool, bool), String> {
    sync_window_ui_now(win_work);
    // SAFETY: Main thread query of Workspace select NSMenu JSON.
    let menu_json = take_owned_cstring(unsafe {
        ss_macos_window_workspace_select_menu_titles_json(win_work.0)
    })
    .ok_or("missing workspace select menu json")?;
    let items: serde_json::Value =
        serde_json::from_str(&menu_json).map_err(|e| format!("bad ws menu json: {e}"))?;
    let arr = items.as_array().ok_or("ws menu json not array")?;
    let has_checked_work = arr
        .iter()
        .any(|it| it["title"].as_str() == Some("Work") && it["checked"].as_bool() == Some(true));
    let has_personal = arr
        .iter()
        .any(|it| it["title"].as_str() == Some("Personal"));
    if !has_checked_work || !has_personal {
        return Err(format!(
            "unexpected workspace select menu items: {menu_json}"
        ));
    }

    let work = workspace_of(win_work)?;
    switch_from_menu(win_work, personal_ws_id, 2)?;
    switch_from_menu(win_work, work, 2)?;

    // SAFETY: Bring Work window front and test `+` button menu items 0 (create) and 1 (manage).
    unsafe {
        ss_macos_window_focus(win_work.0);
    }
    // SAFETY: Main thread invocation of `+` menu item 0 (`新規 Workspace を作成…`).
    let invoked_create = unsafe { ss_macos_window_invoke_workspace_plus_menu_item(win_work.0, 0) };
    let create_focused = focused_overlay_field(win_work).as_deref() == Some("ws_name");
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());

    // SAFETY: Main thread invocation of `+` menu item 1 (`Workspace を管理・削除…`).
    let invoked_manage = unsafe { ss_macos_window_invoke_workspace_plus_menu_item(win_work.0, 1) };
    let manage_not_in_input = focused_overlay_field(win_work).is_none()
        && with_controller(|c| {
            let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
            Some(vm.active_overlay == "workspace_sheet" && !vm.workspace_sheet_focus_create)
        })
        .flatten()
        .unwrap_or(false);
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());

    if !invoked_create || !create_focused || !invoked_manage || !manage_not_in_input {
        return Err(format!(
            "Workspace + menu failed: inv_create={invoked_create}, focus_create={create_focused}, inv_mgr={invoked_manage}, mgr_mode={manage_not_in_input}"
        ));
    }
    Ok((true, true))
}

struct WorkspaceIsolationPhaseOutcome {
    cookie_isolated: bool,
    close_ok: bool,
    header_metrics: WorkspaceHeaderSmokeMetrics,
    isolation: IsolationMetrics,
}

fn workspace_of(window: WindowId) -> Result<Uuid, String> {
    with_controller(|c| c.persisted().registry.workspace_for_window(window))
        .flatten()
        .ok_or_else(|| format!("unbound window {window}"))
}

fn check_binding(window: WindowId, workspace: Uuid, count: u32) -> Result<(), String> {
    // SAFETY: Main-thread queries of the native window registries.
    let counts = unsafe {
        (
            ss_macos_open_window_count(),
            ss_macos_nsapp_browser_window_count(),
        )
    };
    let uuid = CString::new(workspace.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: The UUID is valid throughout this main-thread native window lookup.
    let native_matches = unsafe { super::ss_macos_window_has_workspace(window.0, uuid.as_ptr()) };
    if counts != (count, count) || !native_matches || workspace_of(window)? != workspace {
        return Err(format!(
            "unexpected window binding for {window}, expected {workspace} with {count} windows, found {counts:?}"
        ));
    }
    Ok(())
}

fn switch_from_menu(window: WindowId, workspace: Uuid, count: u32) -> Result<(), String> {
    let uuid = CString::new(workspace.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: The UUID is valid for the synchronous AppKit menu action.
    if !unsafe { ss_macos_window_invoke_workspace_select_menu_item(window.0, uuid.as_ptr()) } {
        return Err("Workspace selector failed".into());
    }
    check_binding(window, workspace, count)?;
    wait_until_loaded(window, 4000);
    Ok(())
}

fn navigate_for_cookie(window: WindowId, url: &str) -> Result<String, String> {
    execute_effects(with_controller_mut(|c| c.submit_address_bar(window, url)).unwrap_or_default());
    wait_until_loaded(window, 4000);
    let tab = active_tab_of(window)?;
    if eval_js(window, tab, "location.href") != url {
        return Err(format!("cookie navigation failed: {url}"));
    }
    Ok(eval_js(window, tab, "document.cookie"))
}

fn open_second_window(work: WindowId) -> Result<WindowId, String> {
    super::ss_rust_on_new_window(work.0);
    with_controller(AppController::open_window_ids)
        .unwrap_or_default()
        .into_iter()
        .find(|w| *w != work)
        .ok_or_else(|| "missing second window".to_owned())
}

fn verify_new_window(
    work: WindowId,
    personal_id: Uuid,
    personal_tab: TabId,
    read_url: &str,
) -> Result<WindowId, String> {
    let work_id = workspace_of(work)?;
    let original = active_tab_of(work)?;
    let second = open_second_window(work)?;
    check_binding(second, work_id, 2)?;
    let fresh = active_tab_of(second)?;
    // SAFETY: The two browser windows are registered on the main thread.
    let cascaded = unsafe { super::ss_macos_windows_cascaded(work.0, second.0) };
    if !cascaded
        || original == fresh
        || active_tab_of(work)? != original
        || !with_controller(|c| c.build_window_view_model(second, 1280., 800.))
            .flatten()
            .is_some_and(|vm| vm.address_text.is_empty())
    {
        return Err("New Window failed to cascade or preserve the original tab".into());
    }
    let shared = navigate_for_cookie(second, read_url)?;
    if !shared.contains("starstream_ws=work-alpha") || shared.contains("personal-beta") {
        return Err("new Work window did not share Work cookies".into());
    }
    switch_from_menu(second, personal_id, 2)?;
    check_binding(work, work_id, 2)?;
    let personal_cookie = eval_js(second, personal_tab, "document.cookie");
    if active_tab_of(second)? != personal_tab
        || active_tab_of(work)? != original
        || !personal_cookie.contains("starstream_ws=personal-beta")
        || personal_cookie.contains("work-alpha")
        || !eval_js(work, original, "document.cookie").contains("starstream_ws=work-alpha")
    {
        return Err("cross-window Workspace restoration or cookie isolation failed".into());
    }
    // Leave the original one-tab Work fixture for OAuth and LRU verification.
    execute_effects(with_controller_mut(|c| c.close_tab(work, fresh)).unwrap_or_default());
    Ok(second)
}

const MOVE_WORKSPACE_MENU: &str = "別のワークスペースに送る";

fn native_tab_menu(window: WindowId, tab: TabId) -> Result<Vec<String>, String> {
    let id = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: Read the existing sidebar row on the main thread without forcing a UI sync.
    let json = take_owned_cstring(unsafe {
        ss_macos_window_tab_context_menu_titles_json(window.0, id.as_ptr())
    })
    .ok_or_else(|| format!("missing sidebar row for {tab} in {window}"))?;
    serde_json::from_str(&json).map_err(|e| e.to_string())
}

fn move_work_tab(work: WindowId, personal: WindowId, state_path: &Path) -> Result<TabId, String> {
    let tab = active_tab_of(work)?;
    let previous = active_tab_of(personal)?;
    let (work_count, _, _) = checked_tab_counts(work, "before sending")?;
    let (personal_count, live, _) = checked_tab_counts(personal, "before receiving")?;
    let menu = native_tab_menu(work, tab)?;
    if !menu.contains(&format!("{MOVE_WORKSPACE_MENU} > Personal"))
        || menu.contains(&format!("{MOVE_WORKSPACE_MENU} > Work"))
    {
        return Err(format!("unexpected workspace destinations: {menu:?}"));
    }
    let id = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
    let parent = CString::new(MOVE_WORKSPACE_MENU).map_err(|e| e.to_string())?;
    // SAFETY: Invoke the actual submenu on the main thread with valid C strings.
    if !unsafe {
        super::ss_macos_window_invoke_tab_submenu_item(
            work.0,
            id.as_ptr(),
            parent.as_ptr(),
            c"Personal".as_ptr(),
        )
    } {
        return Err("could not send tab to Personal".into());
    }
    let (remaining, _, _) = checked_tab_counts(work, "after sending")?;
    let (received, after_live, _) = checked_tab_counts(personal, "after receiving")?;
    let notice =
        with_controller(|c| c.build_window_view_model(work, 1280., 800.)?.status_notice).flatten();
    if remaining != (work_count - 1).max(1)
        || received != personal_count + 1
        || live != after_live
        || active_tab_of(personal)? != previous
        || !notice.is_some_and(|n| n.tone == StatusTone::Success && n.message.contains("Personal"))
    {
        return Err("unexpected tab counts, focus or notice after sending to Personal".into());
    }
    let disk = load_state(state_path).map_err(|e| e.to_string())?;
    let source = disk
        .registry
        .workspace(workspace_of(work)?)
        .ok_or("missing Work")?
        .tabs();
    let target = disk
        .registry
        .workspace(workspace_of(personal)?)
        .ok_or("missing Personal")?;
    let moved = target.virtual_tabs().last().ok_or("missing moved tab")?;
    if source.tab(tab).is_some()
        || !source.stacks().is_empty()
        || source.tabs().len() != remaining
        || (work_count == 1 && source.active_tab().url != crate::tabs::BLANK_TAB_URL)
        || source.active_tab_id() != active_tab_of(work)?
        || target.virtual_tabs().len() != received
        || moved.id == tab
        || moved.pinned
        || moved.stack_id.is_some()
        || moved.residency != crate::tabs::TabResidency::Suspended
    {
        return Err("unexpected persisted source or destination after moving tab".into());
    }
    native_tab_menu(personal, moved.id)?;
    native_tab_menu(work, source.active_tab_id())?;
    Ok(moved.id)
}

fn phase_verify_workspace_tab_moves(
    work: WindowId,
    personal: WindowId,
    read_url: &str,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    for setup in [None, Some("新しいタブスタックを作成"), Some("タブを固定")] {
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(work, Some(read_url))).unwrap_or_default(),
        );
        wait_until_loaded(work, 4000);
        let tab = active_tab_of(work)?;
        if eval_js(work, tab, "document.cookie") != "starstream_ws=work-alpha" {
            return Err("Work tab did not load with the Work cookie".into());
        }
        if let Some(action) = setup {
            invoke_tab_menu_item(work, tab, action)?;
            let state = load_state(&env.state_path).map_err(|e| e.to_string())?;
            let source = state
                .registry
                .workspace(workspace_of(work)?)
                .and_then(|ws| ws.tabs().tab(tab))
                .ok_or("missing prepared Work tab")?;
            let expect_pin = action == "タブを固定";
            if source.pinned != expect_pin || source.stack_id.is_some() == expect_pin {
                return Err(format!("tab preparation failed: {action}"));
            }
        }
        let moved = move_work_tab(work, personal, &env.state_path)?;
        if setup.is_none() {
            capture_png(work, env, "sumi-workspace-tab-sent.png")?;
            let id = CString::new(moved.to_string()).map_err(|e| e.to_string())?;
            super::ss_rust_on_tab_selected(personal.0, id.as_ptr());
            wait_until_loaded(personal, 4000);
            checked_tab_counts(personal, "selected moved tab")?;
            if active_tab_of(personal)? != moved
                || eval_js(personal, moved, "location.href") != read_url
                || eval_js(personal, moved, "document.cookie") != "starstream_ws=personal-beta"
                || eval_js(
                    personal,
                    moved,
                    "document.getElementById('http-cookie').textContent",
                ) != "starstream_ws=personal-beta"
            {
                return Err("moved tab did not use Personal cookies exclusively".into());
            }
            capture_png(personal, env, "sumi-workspace-tab-received.png")?;
        }
        invoke_tab_menu_item(personal, moved, "タブを閉じる")?;
    }
    if checked_tab_counts(work, "before last tab")?.0 != 1 {
        return Err("expected the last Work tab".into());
    }
    let last = move_work_tab(work, personal, &env.state_path)?;
    invoke_tab_menu_item(personal, last, "タブを閉じる")?;
    Ok(())
}

fn phase_verify_workspace_isolation(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<WorkspaceIsolationPhaseOutcome, String> {
    let work_ws_id = workspace_of(win_work)?;
    let work_tab = active_tab_of(win_work)?;
    if native_tab_menu(win_work, work_tab)?
        .iter()
        .any(|title| title == MOVE_WORKSPACE_MENU)
    {
        return Err("single Workspace offered a tab destination".into());
    }
    let read_url = format!("{}/cookie-read", env.origin_a);
    let ws_a_cookie = navigate_for_cookie(
        win_work,
        &format!("{}/cookie-set?value=work-alpha", env.origin_a),
    )?;
    navigate_for_cookie(win_work, &read_url)?;
    execute_effects(
        with_controller_mut(|c| {
            c.create_and_open_workspace(win_work, "Personal", Some("Personal".into()))
        })
        .unwrap_or_default(),
    );
    let personal_ws_id = workspace_of(win_work)?;
    env.created_workspaces.push(personal_ws_id);
    check_binding(win_work, personal_ws_id, 1)?;
    let personal_tab = active_tab_of(win_work)?;
    if personal_ws_id == work_ws_id || personal_tab == work_tab {
        return Err("Personal did not replace Work in place".into());
    }
    let ws_b_before = navigate_for_cookie(win_work, &read_url)?;
    let ws_b_after = navigate_for_cookie(
        win_work,
        &format!("{}/cookie-set?value=personal-beta", env.origin_a),
    )?;
    navigate_for_cookie(win_work, &read_url)?;
    switch_from_menu(win_work, work_ws_id, 1)?;
    let ws_a_recheck = eval_js(win_work, work_tab, "document.cookie");
    switch_from_menu(win_work, personal_ws_id, 1)?;
    if active_tab_of(win_work)? != personal_tab
        || !eval_js(win_work, personal_tab, "document.cookie")
            .contains("starstream_ws=personal-beta")
    {
        return Err("Personal tab not restored in place".into());
    }
    switch_from_menu(win_work, work_ws_id, 1)?;
    if active_tab_of(win_work)? != work_tab {
        return Err("Work tab not restored in place".into());
    }

    let cookie_isolated = ws_a_cookie.contains("starstream_ws=work-alpha")
        && ws_b_before.trim().is_empty()
        && ws_b_after.contains("starstream_ws=personal-beta")
        && ws_a_recheck.contains("starstream_ws=work-alpha")
        && !ws_a_recheck.contains("personal-beta");
    if !cookie_isolated {
        return Err(format!(
            "Workspace cookie isolation failed: A={ws_a_cookie:?}, B_before={ws_b_before:?}, B_after={ws_b_after:?}, A_recheck={ws_a_recheck:?}"
        ));
    }

    let win_personal = verify_new_window(win_work, personal_ws_id, personal_tab, &read_url)?;
    phase_verify_workspace_tab_moves(win_work, win_personal, &read_url, env)?;
    let shared_vault_ok = verify_cross_workspace_bitwarden_sharing(win_work, win_personal, env)?;
    let datastore_removed = verify_sandbox_datastore_deletion(win_work, win_personal, env)?;
    let close_ok = verify_window_close_and_reopen(win_work, win_personal, personal_ws_id)?;
    let (ws_select_ok, ws_plus_ok) = verify_sidebar_workspace_menus(win_work, personal_ws_id)?;

    check_binding(win_work, work_ws_id, 2)?;
    // SAFETY: Prepare the Work window before Workspace sheet screenshots.
    unsafe {
        ss_macos_window_focus(win_work.0);
    }

    execute_effects(
        with_controller_mut(|c| c.open_overlay(win_work, ActiveOverlay::WorkspaceSheet))
            .unwrap_or_default(),
    );
    capture_png(win_work, env, "sumi-workspace-sheet.png")?;
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());

    verify_min_window_crowded_workspace_sheet(win_work, env)?;

    Ok(WorkspaceIsolationPhaseOutcome {
        cookie_isolated,
        close_ok,
        header_metrics: WorkspaceHeaderSmokeMetrics {
            shared_bitwarden_across_workspaces: shared_vault_ok,
            workspace_select_menu_switched_window: ws_select_ok,
            workspace_plus_menu_create_and_manage_modes: ws_plus_ok,
        },
        isolation: IsolationMetrics {
            workspace_a_cookie: ws_a_cookie,
            workspace_b_cookie_before_set: ws_b_before,
            workspace_b_cookie_after_set: ws_b_after,
            workspace_a_cookie_recheck: ws_a_recheck,
            deleted_workspace_datastore_removed: datastore_removed,
        },
    })
}

fn reopen_personal(work: WindowId, personal: Uuid) -> Result<WindowId, String> {
    let second = open_second_window(work)?;
    let blank = active_tab_of(second)?;
    switch_from_menu(second, personal, 2)?;
    execute_effects(with_controller_mut(|c| c.close_tab(work, blank)).unwrap_or_default());
    Ok(second)
}

fn verify_window_close_and_reopen(
    win_work: WindowId,
    initial_personal_win: WindowId,
    personal_ws_id: Uuid,
) -> Result<bool, String> {
    // 1. Simulate red `x` (`performClose:`) and verify `gWindows` + `open_windows` cleanup.
    // SAFETY: Main thread `performClose:` on Personal window.
    unsafe {
        ss_macos_window_perform_close(initial_personal_win.0);
    }
    pump_ms(100);
    // SAFETY: Main thread query of `gWindows.count`.
    let count_after_perform_close = unsafe { ss_macos_open_window_count() };
    let unbound_1 =
        with_controller(|c| c.persisted().registry.window_for_workspace(personal_ws_id))
            .flatten()
            .is_none();
    if count_after_perform_close != 1 || !unbound_1 {
        return Err(format!(
            "performClose leaked window: gWindows={count_after_perform_close}, unbound={unbound_1}"
        ));
    }

    // 2. Reopen Personal, then close via `ShortcutCommand::CloseWindow` (`Cmd+Shift+W`).
    let reopened_win = reopen_personal(win_work, personal_ws_id)?;
    execute_effects(
        with_controller_mut(|c| c.dispatch_shortcut(reopened_win, ShortcutCommand::CloseWindow))
            .unwrap_or_default(),
    );
    pump_ms(80);
    // SAFETY: Main thread query of `gWindows.count`.
    let count_after_shortcut_close = unsafe { ss_macos_open_window_count() };
    let unbound_2 =
        with_controller(|c| c.persisted().registry.window_for_workspace(personal_ws_id))
            .flatten()
            .is_none();
    if count_after_shortcut_close != 1 || !unbound_2 {
        return Err(format!(
            "Cmd+Shift+W CloseWindow leaked: gWindows={count_after_shortcut_close}, unbound={unbound_2}"
        ));
    }

    // 3. Reopen Personal again so multi-window state remains active for Workspace sheet verification.
    reopen_personal(win_work, personal_ws_id)?;
    Ok(true)
}

fn verify_sandbox_datastore_deletion(
    win_work: WindowId,
    win_personal: WindowId,
    env: &mut SmokeEnv,
) -> Result<bool, String> {
    let work = workspace_of(win_work)?;
    let personal = workspace_of(win_personal)?;
    execute_effects(
        with_controller_mut(|c| c.create_and_open_workspace(win_work, "Sandbox", None))
            .unwrap_or_default(),
    );
    let sandbox = workspace_of(win_work)?;
    if sandbox == work || sandbox == personal {
        return Err("Sandbox creation failed".into());
    }
    env.created_workspaces.push(sandbox);
    let uuid = CString::new(sandbox.to_string()).map_err(|e| e.to_string())?;
    switch_from_menu(win_personal, sandbox, 2)?;
    check_binding(win_work, sandbox, 2)?;
    let written = navigate_for_cookie(
        win_work,
        &format!("{}/cookie-set?value=sandbox-secret", env.origin_a),
    )?;
    let observed = navigate_for_cookie(win_personal, &format!("{}/cookie-read", env.origin_a))?;
    for cookie in [written, observed] {
        if !cookie
            .split(';')
            .any(|part| part.trim() == "starstream_ws=sandbox-secret")
        {
            return Err("Sandbox cookie was not shared by both windows".into());
        }
    }
    // SAFETY: Main-thread identifier enumeration with a valid UUID string.
    if !unsafe { super::ss_macos_datastore_identifier_exists(uuid.as_ptr()) } {
        return Err("Sandbox datastore missing before deletion".into());
    }

    execute_effects(
        with_controller_mut(|c| c.request_delete_workspace(win_work, sandbox))
            .ok_or("missing controller")?,
    );
    super::execute_checked_effects(
        with_controller_mut(|c| c.confirm_delete_workspace(win_work, sandbox))
            .ok_or("missing controller")?,
    )?;
    check_binding(win_work, work, 2)?;
    check_binding(win_personal, work, 2)?;
    // SAFETY: Enumerate before opening a fresh store, which may recreate the identifier.
    if !unsafe { super::ss_macos_datastore_identifier_absent(uuid.as_ptr()) } {
        return Err("Could not confirm Sandbox datastore deletion".into());
    }
    // SAFETY: Main-thread cookie query and cleanup use the same live UUID string.
    let (cookies, cleaned) = unsafe {
        let count = super::ss_macos_datastore_cookie_count(uuid.as_ptr());
        let removed = ss_macos_remove_datastore_sync(uuid.as_ptr());
        (
            count,
            removed && super::ss_macos_datastore_identifier_absent(uuid.as_ptr()),
        )
    };
    if !cleaned {
        return Err("Failed to clean up reopened Sandbox datastore".into());
    }
    env.created_workspaces.retain(|id| *id != sandbox);
    if cookies != 0 {
        return Err(format!(
            "Expected an empty Sandbox cookie store, got {cookies}"
        ));
    }
    switch_from_menu(win_personal, personal, 2)?;
    check_binding(win_work, work, 2)?;
    Ok(true)
}

fn verify_min_window_crowded_workspace_sheet(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    let work = workspace_of(win_work)?;
    let mut temp_ws_ids = Vec::new();
    for idx in 1..=6 {
        let name = format!("Project-{idx}");
        execute_effects(
            with_controller_mut(|c| c.create_and_open_workspace(win_work, &name, None))
                .unwrap_or_default(),
        );
        let ws_id = workspace_of(win_work)?;
        if ws_id == work {
            return Err("temporary Workspace missing".into());
        }
        env.created_workspaces.push(ws_id);
        temp_ws_ids.push(ws_id);
    }
    switch_from_menu(win_work, work, 2)?;
    // SAFETY: Resize Work window to minimum 800x560 and display Workspace sheet with 8 items +
    // delete confirmation + validation error banner simultaneously.
    unsafe {
        ss_macos_window_focus(win_work.0);
        ss_macos_window_set_content_size(win_work.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    execute_effects(
        with_controller_mut(|c| c.open_overlay(win_work, ActiveOverlay::WorkspaceSheet))
            .unwrap_or_default(),
    );
    if let Some(&target_del) = temp_ws_ids.first() {
        execute_effects(
            with_controller_mut(|c| {
                let _ = c.create_and_open_workspace(win_work, "   ", None);
                c.request_delete_workspace(win_work, target_del)
            })
            .unwrap_or_default(),
        );
        // Keep the pending deletion visible alongside the validation error.
        execute_effects(
            with_controller_mut(|c| c.create_and_open_workspace(win_work, "", None))
                .unwrap_or_default(),
        );
    }
    capture_png(win_work, env, "sumi-min-workspace-sheet-800x560.png")?;
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());

    for ws_id in temp_ws_ids {
        execute_effects(
            with_controller_mut(|c| c.confirm_delete_workspace(win_work, ws_id))
                .unwrap_or_default(),
        );
    }
    // SAFETY: Restore 1280x800 content size on Work window.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
        ss_macos_window_focus(win_work.0);
    }
    Ok(())
}

fn checked_tab_counts(win_id: WindowId, label: &str) -> Result<(usize, usize, u32), String> {
    let (v_count, r_live, limit) = with_controller(|c| {
        let ws_id = c.persisted().registry.workspace_for_window(win_id)?;
        let ws = c.persisted().registry.workspace(ws_id)?;
        Some((
            ws.virtual_tabs().len(),
            c.live_webview_count(win_id)?,
            c.effective_live_webview_limit(win_id)?,
        ))
    })
    .flatten()
    .ok_or("missing workspace for tab counts")?;
    // SAFETY: Reads live Objective-C `liveWebViews.count` on main thread.
    let n_live = unsafe { ss_macos_window_live_webview_count(win_id.0) };
    if r_live > limit || usize::try_from(n_live) != Ok(r_live) {
        return Err(format!(
            "unexpected live WebView count at {label}: rust={r_live}, native={n_live}, limit={limit}"
        ));
    }
    Ok((v_count, r_live, n_live))
}

fn record_lru_step(
    win_id: WindowId,
    label: &str,
    steps: &mut Vec<TabLruStepMetric>,
    max_obs: &mut u32,
) -> Result<(), String> {
    let (v_count, r_live, n_live) = checked_tab_counts(win_id, label)?;
    *max_obs = (*max_obs).max(n_live);
    steps.push(TabLruStepMetric {
        step_label: label.to_owned(),
        virtual_tab_count: v_count,
        rust_live_webview_count: r_live,
        native_live_webview_count: n_live,
    });
    Ok(())
}

fn verify_vertical_sidebar_scrolling_16_and_22(
    win_work: WindowId,
    extra_tabs: &mut Vec<TabId>,
    lru_steps: &mut Vec<TabLruStepMetric>,
    max_live: &mut u32,
    env: &mut SmokeEnv,
) -> Result<(f64, f64), String> {
    for idx in 6..=16 {
        let u = format!("{}/article/{idx}", env.origin_a);
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(win_work, Some(&u))).unwrap_or_default(),
        );
        wait_until_loaded(win_work, 4_000);
        extra_tabs.push(active_tab_of(win_work)?);
        if idx == 16 {
            record_lru_step(win_work, "tab_16_opened", lru_steps, max_live)?;
        }
    }

    // SAFETY: Main thread window resize to 800x560 and active tab scroll check for 16 tabs.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    if let Some(&tab15_id) = extra_tabs.get(9) {
        execute_effects(
            with_controller_mut(|c| c.select_tab(win_work, tab15_id)).unwrap_or_default(),
        );
    }
    if let Some(&tab16_id) = extra_tabs.last() {
        execute_effects(
            with_controller_mut(|c| c.select_tab(win_work, tab16_id)).unwrap_or_default(),
        );
    }
    // SAFETY: Query vertical NSScrollView offset at 800x560 with 16 tabs.
    let scroll_16_min = unsafe { ss_macos_window_sidebar_scroll_offset_y(win_work.0) };
    let sixteen_min_ok = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)?;
        Some(
            vm.tabs.len() == 16
                && vm.tabs_content_height > vm.tabs_viewport_rect.height
                && vm.tabs_viewport_rect.y + vm.tabs_viewport_rect.height
                    <= vm.sidebar_footer_rect.y + 0.01
                && scroll_16_min > 40.0,
        )
    })
    .flatten()
    .unwrap_or(false);
    if !sixteen_min_ok {
        return Err(format!(
            "16 vertical tabs did not scroll cleanly at 800x560 (offset={scroll_16_min})"
        ));
    }

    // SAFETY: Main thread window resize back to 1280x800.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    for idx in 17..=22 {
        let u = format!("{}/article/{idx}", env.origin_a);
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(win_work, Some(&u))).unwrap_or_default(),
        );
        wait_until_loaded(win_work, 4_000);
        extra_tabs.push(active_tab_of(win_work)?);
        if idx == 22 {
            record_lru_step(win_work, "tab_22_opened", lru_steps, max_live)?;
        }
    }
    // SAFETY: Query vertical NSScrollView offset at 1280x800 with 22 tabs.
    let scroll_22_def = unsafe { ss_macos_window_sidebar_scroll_offset_y(win_work.0) };
    let many_tabs_ok = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        Some(
            vm.tabs.len() == 22
                && vm.tabs_content_height > vm.tabs_viewport_rect.height
                && vm.tabs_viewport_rect.y + vm.tabs_viewport_rect.height
                    <= vm.sidebar_footer_rect.y + 0.01
                && scroll_22_def > 40.0,
        )
    })
    .flatten()
    .unwrap_or(false);
    if !many_tabs_ok {
        return Err(format!(
            "22 vertical tabs failed viewport overflow check at 1280x800 (offset={scroll_22_def})"
        ));
    }
    capture_png(win_work, env, "sumi-many-tabs-1280x800.png")?;
    Ok((scroll_16_min, scroll_22_def))
}

struct TabLruPhaseOutcome {
    max_live: u32,
    many_tabs_count: usize,
    scroll_16_min: f64,
    scroll_22_def: f64,
    tab1_id: TabId,
    tab5_id: TabId,
    lru_steps: Vec<TabLruStepMetric>,
    tab_restore: TabRestoreMetrics,
}

fn verify_favicon_fallback(win: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let login = format!("{}/login", env.origin_a);
    execute_effects(with_controller_mut(|c| c.open_new_tab(win, Some(&login))).unwrap_or_default());
    let tab = active_tab_of(win)?;
    for (page, candidate) in [
        ("/missing-icon", "/missing-icon.png"),
        ("/http-redirect-icon", "/icon-to-origin-b"),
    ] {
        if page == "/http-redirect-icon" {
            execute_effects(
                with_controller_mut(|c| c.submit_address_bar(win, &login)).unwrap_or_default(),
            );
        }
        wait_until_loaded(win, 4000);
        wait_for_favicon(win, tab, false)?;
        env.origin_b_hits
            .lock()
            .map_err(|e| e.to_string())?
            .remove("/favicon.png");
        let url = format!("{}{page}", env.origin_a);
        execute_effects(
            with_controller_mut(|c| c.submit_address_bar(win, &url)).unwrap_or_default(),
        );
        wait_until_loaded(win, 4000);
        let start = Instant::now();
        loop {
            let cleared = with_controller(|c| {
                c.build_window_view_model(win, 1280., 800.)
                    .is_some_and(|vm| {
                        vm.tabs.iter().any(|t| {
                            t.id == tab.to_string()
                                && t.is_active
                                && !t.is_suspended
                                && t.url == url
                                && t.favicon_path.is_none()
                        })
                    })
            });
            if cleared == Some(true)
                && env.has_origin_a_hit(candidate)
                && env.has_origin_a_hit("/favicon.ico")
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(4) {
                return Err(format!("favicon fallback failed for {page}"));
            }
            pump_ms(30);
        }
        let restored = load_state(&env.state_path).map_err(|e| e.to_string())?;
        let saved = restored
            .registry
            .workspaces()
            .iter()
            .find_map(|ws| ws.tabs().tab(tab))
            .ok_or("missing persisted favicon test tab")?;
        if saved.url != url || saved.favicon_key.is_some() {
            return Err(format!("stale persisted favicon for {page}"));
        }
        if env
            .origin_b_hits
            .lock()
            .map_err(|e| e.to_string())?
            .contains("/favicon.png")
        {
            return Err(format!(
                "unexpected cross-origin HTTP favicon request for {page}"
            ));
        }
    }
    capture_png(win, env, "favicon-fallback.png")?;
    execute_effects(with_controller_mut(|c| c.close_tab(win, tab)).unwrap_or_default());
    Ok(())
}

fn wait_for_favicon(win: WindowId, tab: TabId, suspended: bool) -> Result<PathBuf, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        if let Some(path) = with_controller(|c| {
            let vm = c.build_window_view_model(win, 1280., 800.)?;
            vm.tabs
                .into_iter()
                .find(|t| t.id == tab.to_string() && t.is_suspended == suspended)?
                .favicon_path
        })
        .flatten()
        {
            return Ok(PathBuf::from(path));
        }
        pump_ms(30);
    }
    Err(format!("missing favicon for {tab}, suspended={suspended}"))
}

fn verify_suspended_favicon(
    win: WindowId,
    tab: TabId,
    path: &Path,
    env: &SmokeEnv,
) -> Result<(), String> {
    let restored = load_state(&env.state_path).map_err(|e| e.to_string())?;
    let restored_path = restored.registry.workspaces().iter().find_map(|ws| {
        let key = ws.tabs().tab(tab)?.favicon_key.as_deref()?;
        crate::favicon::resolve_favicon_path(&env.state_path, key)
    });
    if !env.has_origin_a_hit("/favicon.png")
        || wait_for_favicon(win, tab, true)? != path
        || restored_path.as_deref() != Some(path)
        || !path.starts_with(env.state_path.with_file_name("favicons"))
        || parse_png_dimensions(&fs::read(path).map_err(|e| e.to_string())?)? != (32, 32)
    {
        return Err("favicon rasterization, eviction or state restore failed".into());
    }
    Ok(())
}

fn phase_verify_tab_lru_and_scroll(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<TabLruPhaseOutcome, String> {
    let tab1_id = active_tab_of(win_work)?;
    let tab1_url = format!("{}/article/1", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &tab1_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);

    let icon = wait_for_favicon(win_work, tab1_id, false)?;
    let target_scroll_y = 640.0_f64;
    let _ = eval_js(
        win_work,
        tab1_id,
        "window.scrollTo(0, 640); String(window.scrollY);",
    );
    pump_ms(180);
    let spa_url = format!("{tab1_url}#spa");
    if eval_js(
        win_work,
        tab1_id,
        "history.pushState({}, '', '#spa'); location.href",
    ) != spa_url
    {
        return Err("article pushState failed".into());
    }
    pump_ms(180);

    let mut lru_steps = Vec::new();
    let mut max_live = 0_u32;
    record_lru_step(win_work, "tab_1_loaded", &mut lru_steps, &mut max_live)?;

    for idx in 2..=4 {
        let u = format!("{}/article/{idx}", env.origin_a);
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(win_work, Some(&u))).unwrap_or_default(),
        );
        wait_until_loaded(win_work, 4_000);
        record_lru_step(
            win_work,
            &format!("tab_{idx}_opened"),
            &mut lru_steps,
            &mut max_live,
        )?;
    }

    let login_url = format!("{}/login", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win_work, Some(&login_url))).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let tab5_id = active_tab_of(win_work)?;
    record_lru_step(win_work, "tab_5_opened", &mut lru_steps, &mut max_live)?;

    verify_suspended_favicon(win_work, tab1_id, &icon, env)?;
    let mut extra_tabs = Vec::new();
    let (scroll_16_min, scroll_22_def) = verify_vertical_sidebar_scrolling_16_and_22(
        win_work,
        &mut extra_tabs,
        &mut lru_steps,
        &mut max_live,
        env,
    )?;

    if max_live != 2 {
        return Err(format!("unexpected unstacked WebView peak: {max_live}"));
    }
    verify_drag_during_scroll_and_close(win_work, env, &mut extra_tabs)?;
    for extra_id in extra_tabs {
        execute_effects(
            with_controller_mut(|c| c.close_tab(win_work, extra_id)).unwrap_or_default(),
        );
    }

    execute_effects(with_controller_mut(|c| c.select_tab(win_work, tab1_id)).unwrap_or_default());
    wait_until_loaded(win_work, 4_000);
    pump_ms(160);
    record_lru_step(win_work, "tab_1_restored", &mut lru_steps, &mut max_live)?;

    let restored_url = eval_js(win_work, tab1_id, "window.location.href");
    let restored_scroll_y = eval_js(win_work, tab1_id, "String(window.scrollY)")
        .trim()
        .parse::<f64>()
        .unwrap_or(0.0);
    let scroll_ok = restored_url == spa_url && (restored_scroll_y - target_scroll_y).abs() <= 4.0;
    if !scroll_ok {
        return Err(format!(
            "evicted tab restore mismatch: url={restored_url:?}, scrollY={restored_scroll_y}"
        ));
    }

    Ok(TabLruPhaseOutcome {
        max_live,
        many_tabs_count: 22,
        scroll_16_min,
        scroll_22_def,
        tab1_id,
        tab5_id,
        lru_steps,
        tab_restore: TabRestoreMetrics {
            restored_url,
            target_scroll_y,
            restored_scroll_y,
            scroll_restored_accurately: scroll_ok,
        },
    })
}

fn invoke_tab_menu_item(win_id: WindowId, tab_id: TabId, title: &str) -> Result<(), String> {
    sync_window_ui_now(win_id);
    let tab_c = CString::new(tab_id.to_string()).map_err(|e| e.to_string())?;
    let title_c = CString::new(title).map_err(|e| e.to_string())?;
    // SAFETY: Main thread invocation of real SSTabRowView context menu item.
    let ok = unsafe {
        ss_macos_window_invoke_tab_context_menu_title(win_id.0, tab_c.as_ptr(), title_c.as_ptr())
    };
    if !ok {
        // SAFETY: Main thread query of SSTabRowView context menu titles for diagnostic reporting.
        let diag = take_owned_cstring(unsafe {
            ss_macos_window_tab_context_menu_titles_json(win_id.0, tab_c.as_ptr())
        })
        .unwrap_or_default();
        return Err(format!(
            "tab context menu item {title:?} not found on {tab_id}; menu={diag}"
        ));
    }
    Ok(())
}

fn invoke_stack_menu_item(win_id: WindowId, stack_uuid: &str, title: &str) -> Result<(), String> {
    sync_window_ui_now(win_id);
    let sid_c = CString::new(stack_uuid).map_err(|e| e.to_string())?;
    let title_c = CString::new(title).map_err(|e| e.to_string())?;
    // SAFETY: Main thread invocation of real SSStackHeaderView context menu item.
    let ok = unsafe {
        ss_macos_window_invoke_stack_context_menu_title(win_id.0, sid_c.as_ptr(), title_c.as_ptr())
    };
    if !ok {
        // SAFETY: Main thread query of SSStackHeaderView context menu titles for diagnostic reporting.
        let diag = take_owned_cstring(unsafe {
            ss_macos_window_stack_context_menu_titles_json(win_id.0, sid_c.as_ptr())
        })
        .unwrap_or_default();
        return Err(format!(
            "stack context menu item {title:?} not found on {stack_uuid}; menu={diag}"
        ));
    }
    Ok(())
}

unsafe extern "C" {
    fn ss_macos_background_link_ready(
        win: u64,
        parent: *const std::ffi::c_char,
        child: *const std::ffi::c_char,
    ) -> bool;
}

fn mark_hub(win: WindowId, hub: TabId) -> Result<(), String> {
    let result = eval_js(
        win,
        hub,
        r"(() => {
        window.hubSnapshot = [document.body, document.body.innerHTML, scrollX, scrollY, location.href];
        return 'marked';
    })()",
    );
    if result != "marked" {
        return Err("could not snapshot hub".into());
    }
    Ok(())
}

fn loaded_image_url(win: WindowId, tab: TabId) -> String {
    eval_js(
        win,
        tab,
        "document.images[0]?.naturalWidth > 0 ? location.href : ''",
    )
}

fn verify_background_link(
    win: WindowId,
    hub: TabId,
    before: &WindowViewModel,
    url: &str,
) -> Result<WindowViewModel, String> {
    let start = Instant::now();
    let after = loop {
        let vm = update_view(win)?;
        if vm.tabs.len() > before.tabs.len() {
            break vm;
        }
        if start.elapsed() > Duration::from_secs(4) {
            return Err(format!("no background tab for {url}"));
        }
    };
    let child = after
        .tabs
        .iter()
        .find(|t| !before.tabs.iter().any(|old| old.id == t.id))
        .ok_or("no new background tab")?;
    let parent_c = CString::new(hub.to_string()).map_err(|e| e.to_string())?;
    let child_c = CString::new(child.id.as_str()).map_err(|e| e.to_string())?;
    let article = url.rsplit('/').next().ok_or("missing article number")?;
    let title = format!("Spec Note #{article}");
    let start = Instant::now();
    loop {
        let vm = update_view(win)?;
        let parent = vm
            .tabs
            .iter()
            .find(|t| t.is_active)
            .ok_or("missing parent")?;
        let opened = vm
            .tabs
            .iter()
            .find(|t| t.id == child.id)
            .ok_or("lost child")?;
        if active_tab_of(win)? != hub
            || parent.id != hub.to_string()
            || parent.url != before.address_text
            || parent.title != "Starstream Links Hub"
            || vm.address_text != before.address_text
            || vm.navigation != before.navigation
            || vm.tabs.len() != before.tabs.len() + 1
            || opened.is_active
            || opened.is_pinned
            || opened.is_suspended
            || opened.stack_id.is_none()
            || opened.url != url
        {
            return Err(format!(
                "unexpected background link state: {parent:?}, {opened:?}"
            ));
        }
        checked_tab_counts(win, "background link")?;
        // SAFETY: Both UUID strings remain live during this main-thread query.
        let ready =
            unsafe { ss_macos_background_link_ready(win.0, parent_c.as_ptr(), child_c.as_ptr()) };
        let loaded = if url.contains("/media/") {
            let id = TabId(Uuid::parse_str(&opened.id).map_err(|e| e.to_string())?);
            ready && loaded_image_url(win, id) == url
        } else {
            ready && opened.title == title && opened.favicon_path.is_some()
        };
        if loaded {
            let unchanged = eval_js(
                win,
                hub,
                r"(() => {
                const [body, html, x, y, url] = window.hubSnapshot;
                return String(body === document.body && html === body.innerHTML
                    && scrollX === x && scrollY === y && location.href === url);
            })()",
            );
            if unchanged != "true" {
                return Err("background link changed hub DOM, scroll or URL".into());
            }
            return Ok(vm);
        }
        if start.elapsed() > Duration::from_secs(4) {
            return Err(format!(
                "background child not ready: native={ready}, {opened:?}"
            ));
        }
    }
}

fn check_hub_stack(vm: &WindowViewModel, pinned: bool, urls: &[&str]) -> Result<String, String> {
    let hub = vm
        .tabs
        .iter()
        .find(|t| t.is_active)
        .ok_or("missing active hub")?;
    let stack = vm
        .stacks
        .iter()
        .find(|s| {
            s.tab_count == urls.len()
                && s.contains_active_tab != pinned
                && !s.collapsed
                && vm
                    .tabs
                    .iter()
                    .filter(|t| t.stack_id.as_ref() == Some(&s.id))
                    .map(|t| t.url.as_str())
                    .eq(urls.iter().copied())
        })
        .ok_or_else(|| format!("missing ordered stack {urls:?}"))?;
    if hub.is_pinned != pinned || hub.stack_id.is_none() != pinned {
        return Err("unexpected hub pin or stack membership".into());
    }
    Ok(stack.id.clone())
}

fn hub_click_point(win: WindowId, hub: TabId, link: &str) -> Result<[f64; 2], String> {
    let script = format!(
        r"(() => {{
        const el = document.getElementById('{link}');
        document.body.style.padding = '100vh 28px';
        el.scrollIntoView({{block:'center'}});
        window.captureLink = el.matches('a[href]');
        window.linkClick = '';
        el.addEventListener('click', e => {{
            if (e.isTrusted) window.linkClick = e.shiftKey ? 'shift' : e.metaKey ? 'cmd' : 'plain';
        }}, {{once:true, capture:true}});
        const r = el.getBoundingClientRect();
        return JSON.stringify([r.left + r.width/2, r.top + r.height/2]);
    }})()"
    );
    serde_json::from_str(&eval_js(win, hub, &script))
        .map_err(|e| format!("missing link coordinates for {link}: {e}"))
}

fn click_hub_link(
    win: WindowId,
    hub: TabId,
    link: &str,
    shift: bool,
    destination: Option<&str>,
) -> Result<WindowViewModel, String> {
    if active_tab_of(win)? != hub {
        execute_effects(with_controller_mut(|c| c.select_tab(win, hub)).unwrap_or_default());
    }
    wait_until_loaded(win, 4_000);
    let before = update_view(win)?;
    let [x, y] = hub_click_point(win, hub, link)?;
    mark_hub(win, hub)?;
    // SAFETY: Dispatch directly to the active WebView on the main thread.
    if !unsafe { super::ss_macos_webview_modifier_click(win.0, x, y, shift, !shift) } {
        return Err(format!("could not dispatch click on {link}"));
    }
    if let (true, Some(url)) = (shift, destination) {
        let after = verify_background_link(win, hub, &before, url)?;
        if eval_js(
            win,
            hub,
            "String(window.linkClick === (window.captureLink ? '' : 'shift'))",
        ) != "true"
        {
            return Err(format!("unexpected page click dispatch for {link}"));
        }
        return Ok(after);
    }
    let key = if shift { "shift" } else { "cmd" };
    let start = Instant::now();
    while eval_js(win, hub, "window.linkClick") != key {
        if start.elapsed() > Duration::from_secs(4) {
            return Err(format!("{key} click did not reach {link}"));
        }
        pump_ms(30);
    }
    // Let WebKit finish navigation and any pending new-window request before counting.
    wait_until_loaded(win, 4_000);
    checked_tab_counts(win, "modifier click")?;
    let after = update_view(win)?;
    let expected = before.tabs.len() + usize::from(destination.is_some());
    if after.tabs.len() != expected {
        return Err(format!(
            "{key} click on {link}: expected {expected} tabs, got {}",
            after.tabs.len()
        ));
    }
    if let Some(url) = destination {
        check_foreground_tab(&before, &after, url)?;
    } else if active_tab_of(win)? != hub
        || after.address_text != before.address_text
        || after.stacks != before.stacks
    {
        return Err(format!("{key} click on {link} changed tabs"));
    }
    Ok(after)
}

fn verify_stack_residency(
    win: WindowId,
    hub: TabId,
    vm: &WindowViewModel,
    stack: &str,
    pinned: bool,
) -> Result<(), String> {
    let hub_id = hub.to_string();
    let children = vm
        .tabs
        .iter()
        .filter(|t| t.stack_id.as_deref() == Some(stack) && t.id != hub_id)
        .map(|t| Uuid::parse_str(&t.id).map(TabId).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let [normal, blank] = children[..] else {
        return Err("expected two stack children".into());
    };
    let ids = [hub, normal, blank];
    let check = |active| -> Result<(), String> {
        let current = update_view(win)?;
        let (_, rust, native) = checked_tab_counts(win, "expanded stack")?;
        if active_tab_of(win)? != active
            || rust != 3
            || native != 3
            || ids.iter().any(|id| {
                !current
                    .tabs
                    .iter()
                    .any(|t| t.id == id.to_string() && !t.is_suspended)
            })
        {
            return Err(format!(
                "stack lost a live tab with {active} selected: rust={rust}, native={native}"
            ));
        }
        Ok(())
    };
    check(hub)?;
    for id in ids {
        if eval_js(win, id, "window.stackBody = document.body; 'marked'") != "marked" {
            return Err(format!("could not mark stack tab {id}"));
        }
    }
    let route = if pinned {
        vec![normal, hub]
    } else {
        vec![normal, blank, hub]
    };
    for active in route {
        execute_effects(with_controller_mut(|c| c.select_tab(win, active)).unwrap_or_default());
        check(active)?;
        for id in ids {
            if eval_js(win, id, "String(window.stackBody === document.body)") != "true" {
                return Err(format!("stack tab {id} reloaded while selecting {active}"));
            }
        }
    }
    let sid = TabStackId(Uuid::parse_str(stack).map_err(|e| e.to_string())?);
    execute_effects(
        with_controller_mut(|c| c.toggle_stack_collapsed(win, sid)).unwrap_or_default(),
    );
    let (_, live, _) = checked_tab_counts(win, "collapsed stack")?;
    if live > 2
        || !update_view(win)?
            .stacks
            .iter()
            .any(|s| s.id == stack && s.collapsed)
    {
        return Err(format!("failed to release collapsed stack {stack}"));
    }
    execute_effects(
        with_controller_mut(|c| c.toggle_stack_collapsed(win, sid)).unwrap_or_default(),
    );
    Ok(())
}

fn check_foreground_tab(
    before: &WindowViewModel,
    after: &WindowViewModel,
    url: &str,
) -> Result<(), String> {
    let opened = after
        .tabs
        .iter()
        .find(|t| t.is_active)
        .ok_or("no active tab")?;
    if after.tabs.len() != before.tabs.len() + 1
        || before.tabs.iter().any(|t| t.id == opened.id)
        || opened.url != url
        || opened.stack_id.is_some()
        || opened.is_pinned
    {
        return Err(format!("unexpected foreground tab for {url}: {opened:?}"));
    }
    Ok(())
}

fn verify_spa_children(win: WindowId, hub: TabId, origin: &str) -> Result<(), String> {
    let before = update_view(win)?;
    let [x, y] = hub_click_point(win, hub, "win-open-btn")?;
    let start = Instant::now();
    // SAFETY: Dispatch a Shift click to the active WebView on the main thread.
    if !unsafe { super::ss_macos_webview_modifier_click(win.0, x, y, true, false) } {
        return Err("could not Shift-click window.open".into());
    }
    // Do not wait for loading or send another mouse event that would replace the click.
    let shifted = loop {
        let vm = update_view(win)?;
        if vm.tabs.len() > before.tabs.len() {
            break vm;
        }
        if start.elapsed() >= Duration::from_secs(1) {
            return Err("Shift-click did not open a tab within the modifier timeout".into());
        }
    };
    if active_tab_of(win)? != hub
        || !shifted.tabs.iter().any(|tab| {
            !before.tabs.iter().any(|old| old.id == tab.id)
                && tab.url == format!("{origin}/article/4")
                && tab.stack_id.is_some()
        })
    {
        return Err("Shift-click did not open a background stack tab".into());
    }
    eval_js(win, hub, "window.open('/article/5', '_blank'); 'done'");
    if start.elapsed() >= Duration::from_secs(1) {
        return Err("plain window.open missed the modifier timeout".into());
    }
    wait_until_loaded(win, 4_000);
    check_foreground_tab(&shifted, &update_view(win)?, &format!("{origin}/article/5"))?;

    execute_effects(with_controller_mut(|c| c.select_tab(win, hub)).unwrap_or_default());
    wait_until_loaded(win, 4_000);
    let before = update_view(win)?;
    let [x, y] = hub_click_point(win, hub, "spa-post-btn")?;
    // SAFETY: Dispatch a Shift click to the active WebView on the main thread.
    if !unsafe { super::ss_macos_webview_modifier_click(win.0, x, y, true, false) } {
        return Err("could not Shift-click POST submit".into());
    }
    wait_until_loaded(win, 4_000);
    check_foreground_tab(
        &before,
        &update_view(win)?,
        &format!("{origin}/spa-post-echo"),
    )?;
    let echo = eval_js(
        win,
        active_tab_of(win)?,
        "document.querySelector('pre')?.textContent",
    );
    if echo != "POST token=kept" {
        return Err(format!("unexpected Shift-click POST echo: {echo:?}"));
    }
    Ok(())
}

fn verify_spa_clicks(win: WindowId, env: &SmokeEnv) -> Result<(), String> {
    let url = format!("{}/spa-hub", env.origin_a);
    execute_effects(with_controller_mut(|c| c.open_new_tab(win, Some(&url))).unwrap_or_default());
    let hub = active_tab_of(win)?;
    let mut urls = vec![url];
    let mut stack = None;
    for (link, article) in [("spa-link", 2), ("spa-blank-link", 3), ("win-open-btn", 4)] {
        let target = format!("{}/article/{article}", env.origin_a);
        let after = click_hub_link(win, hub, link, true, Some(&target))?;
        if eval_js(
            win,
            hub,
            "String(window.spaHijacked === '' && location.pathname === '/spa-hub')",
        ) != "true"
        {
            return Err(format!("SPA router ran on Shift click of {link}"));
        }
        urls.push(target);
        let expected = urls.iter().map(String::as_str).collect::<Vec<_>>();
        let id = check_hub_stack(&after, false, &expected)?;
        if stack.replace(id.clone()).is_some_and(|old| old != id) {
            return Err(format!("Shift click of {link} replaced the SPA stack"));
        }
    }

    let before = update_view(win)?;
    let [x, y] = hub_click_point(win, hub, "spa-link")?;
    // SAFETY: Send an unmodified left click to the active WebView on the main thread.
    if !unsafe { super::ss_macos_webview_modifier_click(win.0, x, y, false, false) } {
        return Err("could not click SPA link".into());
    }
    wait_until_loaded(win, 4_000);
    let routed = "String(window.spaHijacked === 'link' && location.pathname === '/hijacked-link')";
    if eval_js(win, hub, routed) != "true" || eval_js(win, hub, "window.linkClick") != "plain" {
        return Err("plain click did not reach the SPA router".into());
    }
    let isolated = eval_js(
        win,
        hub,
        r"(() => {
        window.spaHijacked = '';
        document.getElementById('spa-link').dispatchEvent(new MouseEvent('click',
            {shiftKey: true, bubbles: true, cancelable: true}));
        return String(window.webkit?.messageHandlers?.ssLinkClick === undefined);
    })()",
    );
    wait_until_loaded(win, 4_000);
    let after = update_view(win)?;
    if isolated != "true"
        || eval_js(win, hub, routed) != "true"
        || active_tab_of(win)? != hub
        || after.tabs.len() != before.tabs.len()
        || after.stacks != before.stacks
    {
        return Err("SPA script could access the bridge or synthetic click changed tabs".into());
    }
    verify_spa_children(win, hub, &env.origin_a)
}

fn phase_verify_modifier_clicks(win: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let url = format!("{}/links-hub", env.origin_a);
    let normal = format!("{}/article/2", env.origin_a);
    let blank = format!("{}/article/3", env.origin_a);
    execute_effects(with_controller_mut(|c| c.open_new_tab(win, Some(&url))).unwrap_or_default());
    let hub = active_tab_of(win)?;
    let hub_id = hub.to_string();
    let before = update_view(win)?;
    if !before
        .tabs
        .iter()
        .any(|t| t.id == hub_id && !t.is_pinned && t.stack_id.is_none())
    {
        return Err("expected unstacked links hub".into());
    }

    let first = click_hub_link(win, hub, "normal-link", true, Some(&normal))?;
    let stack = check_hub_stack(&first, false, &[&url, &normal])?;
    let second = click_hub_link(win, hub, "blank-link", true, Some(&blank))?;
    if check_hub_stack(&second, false, &[&url, &normal, &blank])? != stack {
        return Err("Shift click replaced the original stack".into());
    }

    capture_png(win, env, "shift-click-background-stack.png")?;
    verify_stack_residency(win, hub, &second, &stack, false)?;
    click_hub_link(win, hub, "normal-link", false, Some(&normal))?;
    click_hub_link(win, hub, "blank-link", false, Some(&blank))?;
    for shift in [true, false] {
        click_hub_link(win, hub, "js-link", shift, None)?;
    }

    // Remove prior stack membership so the pinned hub starts without a child stack.
    invoke_stack_menu_item(win, &stack, "タブスタックを解除")?;
    invoke_tab_menu_item(win, hub, "タブを固定")?;
    let pinned = click_hub_link(win, hub, "normal-link", true, Some(&normal))?;
    let children = check_hub_stack(&pinned, true, &[&normal])?;
    let extended = click_hub_link(win, hub, "blank-link", true, Some(&blank))?;
    if check_hub_stack(&extended, true, &[&normal, &blank])? != children {
        return Err("pinned hub did not reuse its child stack".into());
    }
    capture_png(win, env, "shift-click-pinned-background-stack.png")?;
    verify_stack_residency(win, hub, &extended, &children, true)?;
    // The next phase closes all temporary tabs before capturing the sidebar.
    invoke_tab_menu_item(win, hub, "タブの固定を解除")
}

#[derive(Clone, Copy, Default)]
struct WkContextMenuFixture {
    open_link: bool,
    download_image: bool,
    download_link: bool,
}

fn dispatch_webview_right_click_and_inspect_menu(
    win_id: WindowId,
    tab_id: impl Into<Option<TabId>>,
    target_js_expr: &str,
    include_wk_open_link: bool,
    invoke_title: Option<&str>,
) -> Result<serde_json::Value, String> {
    dispatch_webview_context_menu_with_downloads(
        win_id,
        tab_id,
        target_js_expr,
        WkContextMenuFixture {
            open_link: include_wk_open_link,
            ..WkContextMenuFixture::default()
        },
        invoke_title,
    )
}

fn dispatch_webview_context_menu_with_downloads(
    win_id: WindowId,
    tab_id: impl Into<Option<TabId>>,
    target_js_expr: &str,
    fixture: WkContextMenuFixture,
    invoke_title: Option<&str>,
) -> Result<serde_json::Value, String> {
    let tab_id = tab_id.into();
    let fire_js = format!(
        "(function(){{ const el = {target_js_expr}; \
         if (!el) return 'missing'; \
         const r = el.getBoundingClientRect(); \
         const ev = new MouseEvent('contextmenu', {{ bubbles: true, cancelable: true, composed: true, button: 2, \
           clientX: r.left + r.width / 2, clientY: r.top + r.height / 2 }}); \
         el.dispatchEvent(ev); return 'fired'; }})()"
    );
    let fired = eval_js(win_id, tab_id, &fire_js);
    if fired != "fired" {
        return Err(format!(
            "failed to fire contextmenu on {target_js_expr}: {fired}"
        ));
    }
    pump_ms(60);

    let tab_c = tab_id
        .map(|id| CString::new(id.to_string()))
        .transpose()
        .map_err(|e| e.to_string())?;
    let invoke_c = match invoke_title {
        Some(t) => Some(CString::new(t).map_err(|e| e.to_string())?),
        None => None,
    };
    // SAFETY: Main thread SSWebView `willOpenMenu:withEvent:` inspection & optional item invocation.
    let raw_json = take_owned_cstring(unsafe {
        ss_macos_webview_test_context_menu_json(
            win_id.0,
            tab_c.as_ref().map_or(std::ptr::null(), |id| id.as_ptr()),
            fixture.open_link,
            fixture.download_image,
            fixture.download_link,
            invoke_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        )
    })
    .ok_or("ss_macos_webview_test_context_menu_json returned NULL")?;
    let menu: serde_json::Value =
        serde_json::from_str(&raw_json).map_err(|e| format!("bad webview menu json: {e}"))?;
    let titles = menu["titles"].as_array().ok_or("missing menu titles")?;
    let ids = menu["identifiers"]
        .as_array()
        .ok_or("missing menu identifiers")?;
    if titles.first().is_some_and(|t| t == "---")
        || titles.last().is_some_and(|t| t == "---")
        || titles
            .windows(2)
            .any(|pair| pair[0] == "---" && pair[1] == "---")
        || titles
            .iter()
            .any(|t| t == "被写体をコピー" || t == "Copy Subject")
        || ids
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|id| id.contains("CopySubject") || id.ends_with("InNewWindow"))
        || (invoke_title.is_some() && menu["invoked"] != true)
    {
        return Err(format!("invalid context menu for {target_js_expr}: {menu}"));
    }
    Ok(menu)
}

struct CtxDownloadsGuard;

impl Drop for CtxDownloadsGuard {
    fn drop(&mut self) {
        // SAFETY: Restore default downloads directory on the main thread.
        unsafe {
            ss_macos_set_downloads_dir_override(std::ptr::null());
        }
    }
}

fn wait_for_context_menu_download(
    win: WindowId,
    dir: &Path,
    expected_completed: u64,
    expected_failed: u64,
    expected_bytes: &[u8],
    matches_name: impl Fn(&str) -> bool,
) -> Result<String, String> {
    let start = Instant::now();
    loop {
        pump_ms(25);
        let (stats, path) = download_stats();
        if stats.failed != expected_failed || start.elapsed() > Duration::from_secs(8) {
            return Err(format!("context-menu download failed: {stats:?}"));
        }
        if stats.completed == expected_completed && stats.active == 0 {
            let Some(path) = path else {
                return Err(format!("missing context-menu download path: {stats:?}"));
            };
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("invalid downloaded filename: {}", path.display()))?;
            let notice =
                with_controller(|c| c.build_window_view_model(win, 1280., 800.)?.status_notice)
                    .flatten();
            if path.parent() != Some(dir)
                || !matches_name(name)
                || fs::read(&path).as_deref().ok() != Some(expected_bytes)
                || !notice
                    .is_some_and(|n| n.tone == StatusTone::Success && n.message.contains(name))
            {
                return Err(format!(
                    "context-menu download mismatch: path={}, stats={stats:?}",
                    path.display()
                ));
            }
            return Ok(name.to_owned());
        }
    }
}

fn wait_for_context_menu_download_failure(
    win: WindowId,
    dir: &Path,
    expected_completed: u64,
    expected_failed: u64,
    expected_reason: &str,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        pump_ms(25);
        let (stats, _) = download_stats();
        if stats.completed != expected_completed || start.elapsed() > Duration::from_secs(8) {
            return Err(format!(
                "expected failed context-menu download ({expected_reason}): {stats:?}"
            ));
        }
        if stats.failed == expected_failed && stats.active == 0 {
            let notice =
                with_controller(|c| c.build_window_view_model(win, 1280., 800.)?.status_notice)
                    .flatten();
            if !notice.is_some_and(|n| {
                n.tone == StatusTone::Danger && n.message.contains(expected_reason)
            }) || dir.join("missing-img.png").exists()
            {
                return Err(format!(
                    "HTTP error download was not rejected cleanly: {stats:?}"
                ));
            }
            return Ok(());
        }
    }
}

fn verify_context_menu_download_strips_invalid(win: WindowId, hub: TabId) -> Result<(), String> {
    for (id, open_link) in [("plain-paragraph", false), ("js-link", true)] {
        let stripped = dispatch_webview_context_menu_with_downloads(
            win,
            hub,
            &format!("document.getElementById('{id}')"),
            WkContextMenuFixture {
                open_link,
                download_image: true,
                download_link: true,
            },
            None,
        )?;
        let has_download = stripped["identifiers"].as_array().is_some_and(|ids| {
            ids.iter()
                .filter_map(serde_json::Value::as_str)
                .any(|s| s.contains("DownloadImage") || s.contains("DownloadLinkedFile"))
        });
        if has_download {
            return Err(format!(
                "unallowed target {id} retained WebKit download menu items: {stripped}"
            ));
        }
    }
    Ok(())
}

fn verify_context_menu_link_downloads(
    win: WindowId,
    env: &SmokeEnv,
    hub: TabId,
    dir: &Path,
    sample_png: &[u8],
    counts: &mut (u64, u64),
) -> Result<(), String> {
    const DL_LINK: &str = "リンク先のファイルをダウンロード";
    let link_fixture = WkContextMenuFixture {
        open_link: true,
        download_image: false,
        download_link: true,
    };
    let link_menu = dispatch_webview_context_menu_with_downloads(
        win,
        hub,
        "document.getElementById('download-link')",
        link_fixture,
        Some(DL_LINK),
    )?;
    if link_menu["urls"]["WKMenuItemIdentifierDownloadLinkedFile"]
        != format!("{}/media/linked-file.png", env.origin_a)
    {
        return Err(format!("wrong download link menu URL: {link_menu}"));
    }
    counts.0 += 1;
    wait_for_context_menu_download(win, dir, counts.0, counts.1, sample_png, |n| {
        n == "linked-file.png"
    })?;

    dispatch_webview_context_menu_with_downloads(
        win,
        hub,
        "document.getElementById('missing-download-link')",
        link_fixture,
        Some(DL_LINK),
    )?;
    counts.1 += 1;
    wait_for_context_menu_download_failure(win, dir, counts.0, counts.1, "HTTP 404")
}

fn verify_context_menu_downloads(win: WindowId, env: &SmokeEnv, hub: TabId) -> Result<(), String> {
    const DL_IMG: &str = "イメージをダウンロード";
    const TINY_PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let img_fixture = WkContextMenuFixture {
        open_link: false,
        download_image: true,
        download_link: false,
    };
    let dir = env
        .temp_dir
        .canonicalize()
        .map_err(|e| e.to_string())?
        .join("ctx-downloads");
    let dir_c = CString::new(dir.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    let _guard = CtxDownloadsGuard;
    // SAFETY: Set an isolated directory on the main thread; the bridge copies the string.
    unsafe {
        ss_macos_set_downloads_dir_override(dir_c.as_ptr());
    }

    let sample_png = crate::favicon::sample_png([35, 112, 210]);
    let tiny_png = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, TINY_PNG_B64)
        .map_err(|e| e.to_string())?;
    let (base, _) = download_stats();
    let mut counts = (base.completed, base.failed);

    for (id, expected_url, expected_name) in [
        (
            "plain-img",
            format!("{}/media/sample.png", env.origin_a),
            "sample.png",
        ),
        (
            "query-img",
            format!("{}/media/photo?format=png&name=large", env.origin_a),
            "photo.png",
        ),
    ] {
        let menu = dispatch_webview_context_menu_with_downloads(
            win,
            hub,
            &format!("document.getElementById('{id}')"),
            img_fixture,
            Some(DL_IMG),
        )?;
        if menu["urls"]["WKMenuItemIdentifierDownloadImage"] != expected_url {
            return Err(format!("wrong download image menu URL for {id}: {menu}"));
        }
        counts.0 += 1;
        wait_for_context_menu_download(win, &dir, counts.0, counts.1, &sample_png, |n| {
            n == expected_name
        })?;
    }

    for (id, scheme_prefix) in [
        ("data-img", "data:image/png;base64,"),
        ("blob-img", "blob:"),
    ] {
        let menu = dispatch_webview_context_menu_with_downloads(
            win,
            hub,
            &format!("document.getElementById('{id}')"),
            img_fixture,
            Some(DL_IMG),
        )?;
        let url = menu["urls"]["WKMenuItemIdentifierDownloadImage"]
            .as_str()
            .unwrap_or_default();
        if menu["titles"] != serde_json::json!(["再読み込み", DL_IMG])
            || !url.starts_with(scheme_prefix)
        {
            return Err(format!(
                "unexpected non-HTTP image download menu for {id}: {menu}"
            ));
        }
        counts.0 += 1;
        wait_for_context_menu_download(win, &dir, counts.0, counts.1, &tiny_png, |n| {
            Path::new(n)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        })?;
    }

    verify_context_menu_link_downloads(win, env, hub, &dir, &sample_png, &mut counts)?;
    verify_context_menu_download_strips_invalid(win, hub)?;
    execute_effects(with_controller_mut(|c| c.clear_window_notice(win)).unwrap_or_default());
    Ok(())
}

fn verify_image_context_menu(win: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let hub_url = format!("{}/links-hub", env.origin_a);
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win, Some(&hub_url))).unwrap_or_default(),
    );
    wait_until_loaded(win, 4_000);
    let hub = active_tab_of(win)?;
    if eval_js(
        win,
        hub,
        "String(document.images.length === 6 && Array.from(document.images).every(i => i.naturalWidth > 0))",
    ) != "true"
    {
        return Err("image fixtures did not load".into());
    }
    verify_context_menu_downloads(win, env, hub)?;
    verify_image_actions(win, env, hub, Some(hub))?;
    execute_effects(with_controller_mut(|c| c.select_tab(win, hub)).unwrap_or_default());
    let baseline = context_counts(win)?;
    eval_js(
        win,
        hub,
        "window.imgpop = window.open('/links-hub', 'imgpop', 'width=520,height=480'); 'opened'",
    );
    let result = (|| {
        wait_for_opener(
            win,
            hub,
            "String(window.imgpop?.document.images.length === 6 && Array.from(window.imgpop.document.images).every(i => i.naturalWidth > 0))",
            "true",
        )?;
        if baseline.1 != 0 || context_counts(win)? != (baseline.0, 1) {
            return Err("expected one sized image popup".into());
        }
        // Keep a different hub active to distinguish opener routing from active-tab fallback.
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(win, Some(&hub_url))).unwrap_or_default(),
        );
        wait_until_loaded(win, 4_000);
        verify_image_actions(win, env, hub, None)
    })();
    eval_js(win, hub, "window.imgpop?.close()");
    wait_for_opener(win, hub, "String(window.imgpop?.closed)", "true")?;
    if context_counts(win)?.1 != 0 {
        return Err("image popup did not close".into());
    }
    result
}

fn verify_image_actions(
    win: WindowId,
    env: &mut SmokeEnv,
    opener: TabId,
    target: Option<TabId>,
) -> Result<(), String> {
    const STACK: &str = "画像をタブスタックで開く";
    const TAB: &str = "画像を別タブで開く";
    const COPY: &str = "画像のURLをコピー";
    let hub = active_tab_of(win)?;
    let hub_url = format!("{}/links-hub", env.origin_a);
    let inspect = |id: &str, action| {
        dispatch_webview_right_click_and_inspect_menu(
            win,
            target,
            &format!("document.getElementById('{id}')"),
            id == "linked-img",
            action,
        )
    };
    let sample = format!("{}/media/sample.png", env.origin_a);
    let article = format!("{}/article/2", env.origin_a);
    for (id, file) in [
        ("plain-img", "sample"),
        ("overlay-cover", "overlay"),
        ("linked-img", "linked"),
    ] {
        let menu = inspect(id, None)?;
        let expected = if id == "linked-img" {
            if menu["urls"]["SSMenuItemOpenLinkInNewTab"] != article
                || menu["urls"]["SSMenuItemOpenLinkInTabStack"] != article
            {
                return Err(format!("wrong linked image destination: {menu}"));
            }
            serde_json::json!([
                "新しいタブで開く",
                "タブスタックで開く",
                "---",
                STACK,
                TAB,
                COPY,
                "---",
                "リンクを開く",
                "リンクをコピー"
            ])
        } else {
            serde_json::json!([STACK, TAB, COPY, "---", "再読み込み"])
        };
        let image = format!("{}/media/{file}.png", env.origin_a);
        if menu["titles"] != expected
            || [
                "SSMenuItemOpenImageInTabStack",
                "SSMenuItemOpenImageInNewTab",
                "SSMenuItemCopyImageURL",
            ]
            .iter()
            .any(|&key| menu["urls"][key] != image)
        {
            return Err(format!("wrong image menu for {id}: {menu}"));
        }
    }
    let data = inspect("data-img", None)?;
    if data["titles"] != serde_json::json!(["再読み込み"]) {
        return Err(format!("unexpected data image menu: {data}"));
    }

    let copied = inspect("plain-img", Some(COPY))?;
    // SAFETY: NULL selects the general pasteboard on the AppKit thread.
    let clipboard =
        take_owned_cstring(unsafe { ss_macos_read_pasteboard_string(std::ptr::null()) });
    if copied["pasteboardChanged"] != true
        || clipboard.as_deref() != Some(sample.as_str())
        || copied["toast"] != format!("画像のURLをコピーしました: {sample}")
    {
        return Err(format!("image clipboard or toast mismatch: {copied}"));
    }
    let screenshot = if target.is_some() {
        "sumi-image-url-copied-toast.png"
    } else {
        "sumi-popup-image-url-copied-toast.png"
    };
    capture_png(win, env, screenshot)?;
    execute_effects(with_controller_mut(|c| c.clear_window_notice(win)).unwrap_or_default());

    let before = update_view(win)?;
    mark_hub(win, hub)?;
    inspect("plain-img", Some(STACK))?;
    let stacked = if target.is_some() {
        let stacked = verify_background_link(win, hub, &before, &sample)?;
        check_hub_stack(&stacked, false, &[&hub_url, &sample])?;
        stacked
    } else {
        verify_popup_stacked_image(win, opener, hub, &hub_url, &before, &sample)?
    };

    inspect("plain-img", Some(TAB))?;
    verify_new_image_tab(win, &stacked, &sample)
}

fn verify_popup_stacked_image(
    win: WindowId,
    opener: TabId,
    hub: TabId,
    hub_url: &str,
    before: &WindowViewModel,
    sample: &str,
) -> Result<WindowViewModel, String> {
    let after = update_view(win)?;
    let stack = before
        .tabs
        .iter()
        .find(|t| t.id == opener.to_string())
        .and_then(|t| t.stack_id.as_ref())
        .ok_or("missing popup opener stack")?;
    let child = after
        .tabs
        .iter()
        .find(|t| !before.tabs.iter().any(|old| old.id == t.id))
        .ok_or("missing popup image tab")?;
    if hub == opener
        || active_tab_of(win)? != hub
        || !after
            .tabs
            .iter()
            .any(|t| t.is_active && t.id == hub.to_string() && t.url == hub_url)
        || after.address_text != before.address_text
        || after.navigation != before.navigation
    {
        return Err("popup image changed the active hub".into());
    }
    let unchanged = eval_js(
        win,
        hub,
        r"(() => {
            const [body, html, x, y, url] = window.hubSnapshot;
            return String(body === document.body && html === body.innerHTML
                && scrollX === x && scrollY === y && location.href === url);
        })()",
    );
    if unchanged != "true" {
        return Err("popup image changed hub DOM, scroll or URL".into());
    }
    checked_tab_counts(win, "popup image stack")?;
    // The active hub and popup opener occupy both live WebView slots.
    if after.tabs.len() != before.tabs.len() + 1
        || child.stack_id.as_ref() != Some(stack)
        || child.is_active
        || child.is_pinned
        || child.url != sample
        || !child.is_suspended
    {
        return Err(format!("unexpected popup image stack tab: {child:?}"));
    }
    let child_id = TabId(Uuid::parse_str(&child.id).map_err(|e| e.to_string())?);
    execute_effects(with_controller_mut(|c| c.select_tab(win, child_id)).unwrap_or_default());
    wait_until_loaded(win, 4_000);
    if active_tab_of(win)? != child_id || loaded_image_url(win, child_id) != sample {
        return Err("popup stack image did not load after selection".into());
    }
    update_view(win)
}

fn verify_new_image_tab(
    win: WindowId,
    stacked: &WindowViewModel,
    sample: &str,
) -> Result<(), String> {
    wait_until_loaded(win, 4_000);
    let active = active_tab_of(win)?;
    let after = update_view(win)?;
    if after.tabs.len() != stacked.tabs.len() + 1
        || stacked.tabs.iter().any(|t| t.id == active.to_string())
        || !after
            .tabs
            .iter()
            .any(|t| t.is_active && t.stack_id.is_none() && t.url == sample)
        || loaded_image_url(win, active) != sample
    {
        return Err("expected a new active unstacked image tab".into());
    }
    Ok(())
}

fn verify_pinned_tab_guard_and_persistence(
    win_work: WindowId,
    tab1_id: TabId,
    env: &mut SmokeEnv,
) -> Result<(bool, bool), String> {
    invoke_tab_menu_item(win_work, tab1_id, "タブを固定")?;
    execute_effects(with_controller_mut(|c| c.select_tab(win_work, tab1_id)).unwrap_or_default());

    let before_count = with_controller(|c| {
        c.build_window_view_model(win_work, 1280.0, 800.0)
            .map(|vm| vm.tabs.len())
    })
    .flatten()
    .unwrap_or(0);

    execute_effects(
        with_controller_mut(|c| c.dispatch_shortcut(win_work, ShortcutCommand::CloseTab))
            .unwrap_or_default(),
    );
    let guarded = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        Some(
            vm.tabs.len() == before_count
                && vm.tabs.first().is_some_and(|t| t.is_pinned)
                && vm.status_notice.as_ref().is_some_and(|n| {
                    n.message == "固定タブは右クリックメニューから閉じるか固定を解除してください"
                }),
        )
    })
    .flatten()
    .unwrap_or(false);
    if !guarded {
        return Err("Cmd+W failed to protect active pinned tab with warning notice".into());
    }
    capture_png(win_work, env, "sumi-pinned-cmd-w-guard-1280x800.png")?;
    execute_effects(with_controller_mut(|c| c.clear_window_notice(win_work)).unwrap_or_default());

    let disk_state =
        load_state(&env.state_path).map_err(|e| format!("reload state.json failed: {e}"))?;
    let persisted_pinned = disk_state
        .registry
        .workspaces()
        .iter()
        .find(|w| w.name() == "Work")
        .and_then(|w| w.tabs().tab(tab1_id))
        .is_some_and(|t| t.pinned);
    if !persisted_pinned {
        return Err("pinned tab state was not persisted to state.json".into());
    }
    Ok((guarded, persisted_pinned))
}

fn verify_webview_link_context_menu_and_build_stack(
    win_work: WindowId,
    env: &SmokeEnv,
) -> Result<(TabId, String, bool, bool, bool), String> {
    let hub_url = format!("{}/links-hub", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win_work, Some(&hub_url))).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    wait_for_favicon(win_work, active_tab_of(win_work)?, false)?;
    let hub_tab = active_tab_of(win_work)?;

    // 1. Non-link paragraph right-click must NOT expose link items and must strip *InNewWindow.
    let non_link_menu = dispatch_webview_right_click_and_inspect_menu(
        win_work,
        hub_tab,
        "document.getElementById('plain-paragraph')",
        false,
        None,
    )?;
    let non_link_clean = !non_link_menu["titles"].as_array().is_some_and(|a| {
        a.iter()
            .any(|v| v == "タブスタックで開く" || v == "新しいタブで開く")
    }) && !non_link_menu["identifiers"].as_array().is_some_and(|a| {
        a.iter()
            .any(|v| v.as_str().unwrap_or("").ends_with("InNewWindow"))
    });

    // 2. `javascript:` anchor right-click must NOT expose link items even if WKOpenLink is present.
    let js_link_menu = dispatch_webview_right_click_and_inspect_menu(
        win_work,
        hub_tab,
        "document.getElementById('js-link')",
        true,
        None,
    )?;
    let js_link_clean = !js_link_menu["titles"].as_array().is_some_and(|a| {
        a.iter()
            .any(|v| v == "タブスタックで開く" || v == "新しいタブで開く")
    });
    if !non_link_clean || !js_link_clean {
        return Err(format!(
            "non-link/javascript menu guard failed: non_link={non_link_menu}, js_link={js_link_menu}"
        ));
    }

    // 3. Normal `<a href="/article/2">` right-click -> "タブスタックで開く".
    let before = update_view(win_work)?;
    mark_hub(win_work, hub_tab)?;
    let normal_menu = dispatch_webview_right_click_and_inspect_menu(
        win_work,
        hub_tab,
        "document.getElementById('normal-link')",
        true,
        Some("タブスタックで開く"),
    )?;
    let normal = format!("{}/article/2", env.origin_a);
    let first = verify_background_link(win_work, hub_tab, &before, &normal)?;
    let stack_uuid = check_hub_stack(&first, false, &[&hub_url, &normal])?;
    let normal_ok = normal_menu["invoked"].as_bool() == Some(true)
        && normal_menu["titles"].as_array().is_some_and(|a| {
            a.first().and_then(|v| v.as_str()) == Some("新しいタブで開く")
                && a.get(1).and_then(|v| v.as_str()) == Some("タブスタックで開く")
        });
    if !normal_ok {
        return Err(format!("normal link stack menu failed: {normal_menu}"));
    }

    // 4. Shadow DOM `<a href="/article/3"><span id="shadow-inner">` right-click -> "タブスタックで開く".
    mark_hub(win_work, hub_tab)?;
    let shadow_menu = dispatch_webview_right_click_and_inspect_menu(
        win_work,
        hub_tab,
        "document.getElementById('shadow-host').shadowRoot.getElementById('shadow-inner')",
        true,
        Some("タブスタックで開く"),
    )?;
    let shadow = format!("{}/article/3", env.origin_a);
    let second = verify_background_link(win_work, hub_tab, &first, &shadow)?;
    let shadow_ok = shadow_menu["invoked"].as_bool() == Some(true);
    if !shadow_ok || check_hub_stack(&second, false, &[&hub_url, &normal, &shadow])? != stack_uuid {
        return Err(format!("Shadow DOM link stack menu failed: {shadow_menu}"));
    }

    if checked_tab_counts(win_work, "context menu stack")?.1 != 3 {
        return Err("context menu stack did not retain all three tabs".into());
    }
    Ok((hub_tab, stack_uuid, normal_ok, shadow_ok, true))
}

fn capture_expanded_and_collapsed_matrix(
    win_work: WindowId,
    hub_tab: TabId,
    tab5_id: TabId,
    stack_uuid: &str,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    // 1. Expanded stack matrix (`tab5_id` /login active so unlocked Bitwarden button is also visible).
    execute_effects(with_controller_mut(|c| c.select_tab(win_work, tab5_id)).unwrap_or_default());
    wait_until_loaded(win_work, 4_000);
    wait_for_favicon(win_work, active_tab_of(win_work)?, false)?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    // SAFETY: Set 1280x800 content size.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    if !with_controller(|c| {
        c.build_window_view_model(win_work, 1280., 800.)
            .is_some_and(|vm| vm.tabs.iter().all(|t| t.favicon_path.is_some()))
    })
    .unwrap_or(false)
    {
        return Err("missing sidebar favicon in expanded matrix".into());
    }
    capture_png(win_work, env, "sumi-default-1280x800.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default());
    capture_png(win_work, env, "yuki-default-1280x800.png")?;

    // SAFETY: Resize to minimum 800x560 content size (narrow 188px sidebar).
    unsafe {
        ss_macos_window_set_content_size(win_work.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    capture_png(win_work, env, "yuki-min-800x560.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    capture_png(win_work, env, "sumi-min-800x560.png")?;

    // 2. Activate a tab inside the stack and collapse the stack via SSStackHeaderView context menu
    // so collapsed active-containment highlight is rendered in both themes and both window sizes!
    // SAFETY: Restore 1280x800 content size before collapsing stack.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    execute_effects(with_controller_mut(|c| c.select_tab(win_work, hub_tab)).unwrap_or_default());
    wait_until_loaded(win_work, 4_000);
    invoke_stack_menu_item(win_work, stack_uuid, "タブスタックを折りたたむ")?;

    let collapsed_active_ok = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        let st = vm.stacks.first()?;
        Some(st.collapsed && st.contains_active_tab)
    })
    .flatten()
    .unwrap_or(false);
    if !collapsed_active_ok {
        return Err("collapsed stack did not report collapsed && contains_active_tab".into());
    }
    capture_png(win_work, env, "sumi-stack-collapsed-1280x800.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default());
    capture_png(win_work, env, "yuki-stack-collapsed-1280x800.png")?;

    // SAFETY: Resize to minimum 800x560 content size for collapsed stack matrix.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    capture_png(win_work, env, "yuki-min-stack-collapsed-800x560.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    capture_png(win_work, env, "sumi-min-stack-collapsed-800x560.png")?;

    // SAFETY: Restore 1280x800 content size.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    Ok(())
}

fn check_sidebar_order(
    win: WindowId,
    env: &SmokeEnv,
    expected: &[TabId],
) -> Result<WindowViewModel, String> {
    let vm = update_view(win)?;
    let state = load_state(&env.state_path).map_err(|e| e.to_string())?;
    let saved = state
        .registry
        .workspace(workspace_of(win)?)
        .ok_or("missing saved workspace")?;
    if vm
        .tabs
        .iter()
        .map(|tab| tab.id.as_str())
        .ne(expected.iter().map(ToString::to_string))
        || saved
            .virtual_tabs()
            .iter()
            .map(|t| t.id)
            .ne(expected.iter().copied())
    {
        return Err(format!(
            "unexpected sidebar or saved order, expected {expected:?}"
        ));
    }
    Ok(vm)
}

#[derive(Clone, Copy)]
enum SidebarGesture<'a> {
    Drop,
    Escape,
    ClickClose,
    Scroll,
    ClosePrevious,
    Capture(&'a Path),
    Step(bool),
}

fn sidebar_gesture(
    win: WindowId,
    id: &str,
    header: bool,
    y: f64,
    gesture: SidebarGesture<'_>,
) -> Result<(), String> {
    extern "C" fn close_previous(window: u64, index: usize) {
        let win = WindowId(window);
        let effects = with_controller_mut(|c| {
            let registry = &c.persisted().registry;
            let ws = registry.workspace(registry.workspace_for_window(win)?)?;
            let tab = ws.virtual_tabs().get(index)?.id;
            Some(c.close_tab(win, tab))
        });
        execute_effects(effects.flatten().unwrap_or_default());
    }
    extern "C" fn refresh_while_dragging(window: u64) {
        sync_window_ui_now(WindowId(window));
    }
    let uuid = CString::new(id).map_err(|e| e.to_string())?;
    let path = if let SidebarGesture::Capture(path) = gesture {
        Some(CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?)
    } else {
        None
    };
    // SAFETY: The synchronous main-thread gesture keeps both C strings alive.
    let ok = unsafe {
        if let SidebarGesture::Step(down) = gesture {
            super::ss_macos_sidebar_step_row(win.0, uuid.as_ptr(), header, down)
        } else {
            super::ss_macos_sidebar_drag_row(
                win.0,
                uuid.as_ptr(),
                header,
                y,
                matches!(gesture, SidebarGesture::Escape),
                matches!(gesture, SidebarGesture::ClickClose),
                matches!(gesture, SidebarGesture::Scroll),
                if matches!(gesture, SidebarGesture::ClosePrevious) {
                    Some(close_previous)
                } else {
                    None
                },
                refresh_while_dragging,
                path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            )
        }
    };
    if !ok {
        return Err(format!("sidebar gesture failed for {id} at {y}"));
    }
    Ok(())
}

fn verify_drag_during_scroll_and_close(
    win: WindowId,
    env: &SmokeEnv,
    extra_tabs: &mut Vec<TabId>,
) -> Result<(), String> {
    let mut order: Vec<_> = with_controller(|c| {
        let registry = &c.persisted().registry;
        let ws = registry.workspace(registry.workspace_for_window(win)?)?;
        Some(ws.virtual_tabs().iter().map(|tab| tab.id).collect())
    })
    .flatten()
    .ok_or("missing scroll workspace")?;
    if order.get(5..) != Some(extra_tabs.as_slice()) || order.len() != 22 {
        return Err("unexpected scroll fixture order".into());
    }
    // With the clip at the top, y=180 targets slot 5. One row of scroll targets slot 6.
    let source = order[8].to_string();
    sidebar_gesture(win, &source, false, 180., SidebarGesture::Scroll)?;
    order[6..=8].rotate_right(1);
    check_sidebar_order(win, env, &order)?;

    sidebar_gesture(win, &source, false, 110., SidebarGesture::ClosePrevious)?;
    order.remove(5);
    extra_tabs.remove(0);
    check_sidebar_order(win, env, &order)?;
    Ok(())
}

fn verify_sidebar_reorder(
    win: WindowId,
    env: &mut SmokeEnv,
    first: TabId,
    second: TabId,
) -> Result<(), String> {
    use SidebarGesture::{Capture, ClickClose, Drop, Escape, Step};
    let drag = |tab: TabId, y, action| sidebar_gesture(win, &tab.to_string(), false, y, action);
    let url = format!("{}/article/4", env.origin_a);
    execute_effects(with_controller_mut(|c| c.open_new_tab(win, Some(&url))).unwrap_or_default());
    let extra = active_tab_of(win)?;
    wait_until_loaded(win, 4000);
    check_sidebar_order(win, env, &[first, second, extra])?;
    drag(second, 10., Escape)?;
    check_sidebar_order(win, env, &[first, second, extra])?;
    drag(second, 10., Drop)?;
    check_sidebar_order(win, env, &[second, first, extra])?;
    drag(second, 70., Drop)?;
    check_sidebar_order(win, env, &[first, second, extra])?;
    drag(first, 0., Step(true))?;
    check_sidebar_order(win, env, &[second, first, extra])?;
    drag(first, 0., Step(false))?;
    for tab in [first, second] {
        invoke_tab_menu_item(win, tab, "タブを固定")?;
    }
    drag(second, 10., Drop)?;
    check_sidebar_order(win, env, &[second, first, extra])?;
    drag(second, 115., Drop)?;
    let vm = check_sidebar_order(win, env, &[first, second, extra])?;
    if !vm.tabs[0].is_pinned || !vm.tabs[1].is_pinned || vm.tabs[2].is_pinned {
        return Err("drag crossed pinned divider".into());
    }
    for tab in [second, first] {
        invoke_tab_menu_item(win, tab, "タブの固定を解除")?;
    }
    check_sidebar_order(win, env, &[first, second, extra])?;
    drag(second, 62., Drop)?;
    if active_tab_of(win)? != second {
        return Err("short drag failed to select".into());
    }
    let child_url = format!("{}/article/3", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_link_in_tab_stack(win, second, &child_url))
            .unwrap_or_default(),
    );
    let vm = update_view(win)?;
    let stack = vm.tabs[1].stack_id.as_deref().ok_or("missing drag stack")?;
    let child = TabId(Uuid::parse_str(&vm.tabs[2].id).map_err(|e| e.to_string())?);
    let header = |y, action| sidebar_gesture(win, stack, true, y, action);
    header(61., Drop)?;
    if update_view(win)?.tabs[1].rect.is_some() {
        return Err("short header drag failed to collapse".into());
    }
    header(61., Drop)?;
    header(10., Drop)?;
    check_sidebar_order(win, env, &[second, child, first, extra])?;
    header(144., Drop)?;
    check_sidebar_order(win, env, &[first, second, child, extra])?;
    header(0., Step(false))?;
    check_sidebar_order(win, env, &[second, child, first, extra])?;
    header(0., Step(true))?;
    drag(child, 80., Drop)?;
    check_sidebar_order(win, env, &[first, child, second, extra])?;
    for (theme, name) in [
        (ThemeMode::Sumi, "sumi-tab-drag-reorder.png"),
        (ThemeMode::Yuki, "yuki-tab-drag-reorder.png"),
    ] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(theme)).unwrap_or_default());
        pump_ms(80);
        let path = env.out_dir.join(name);
        sidebar_gesture(win, &extra.to_string(), false, 94., Capture(&path))?;
        if read_validated_window_png(&path).is_none() {
            return Err(format!("invalid drag capture {name}"));
        }
        env.screenshots.push(name.into());
        let vm = check_sidebar_order(win, env, &[first, child, extra, second])?;
        if vm.tabs[2].stack_id.as_deref() != Some(stack) {
            return Err("drag failed to join stack".into());
        }
        for tab in [child, extra, second] {
            execute_effects(with_controller_mut(|c| c.select_tab(win, tab)).unwrap_or_default());
        }
        if checked_tab_counts(win, "drag into stack")?.1 < 3 {
            return Err("stack protection missing".into());
        }
        drag(extra, 210., Drop)?;
        let vm = check_sidebar_order(win, env, &[first, child, second, extra])?;
        if vm.tabs[3].stack_id.is_some() || checked_tab_counts(win, "drag out")?.1 != 2 {
            return Err("drag out failed to evict".into());
        }
    }
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    invoke_stack_menu_item(win, stack, "タブスタックを解除")?;
    drag(extra, 134., ClickClose)?;
    drag(child, 62., ClickClose)?;
    check_sidebar_order(win, env, &[first, second])?;
    Ok(())
}

fn phase_verify_pin_stacks_and_capture_matrix(
    win_work: WindowId,
    ws_outcome: &WorkspaceIsolationPhaseOutcome,
    lru_outcome: &TabLruPhaseOutcome,
    env: &mut SmokeEnv,
) -> Result<VerticalTabsStacksMetrics, String> {
    let tab1_id = lru_outcome.tab1_id;
    let tab5_id = lru_outcome.tab5_id;
    // Close temporary tabs 2, 3, 4 so the sidebar displays a clean, representative set of tabs.
    let stale_ids: Vec<TabId> = with_controller(|c| {
        let ws_id = c.persisted().registry.workspace_for_window(win_work)?;
        let ws = c.persisted().registry.workspace(ws_id)?;
        Some(
            ws.virtual_tabs()
                .iter()
                .map(|t| t.id)
                .filter(|&id| id != tab1_id && id != tab5_id)
                .collect(),
        )
    })
    .flatten()
    .unwrap_or_default();
    for id in stale_ids {
        execute_effects(with_controller_mut(|c| c.close_tab(win_work, id)).unwrap_or_default());
    }

    verify_sidebar_reorder(win_work, env, tab1_id, tab5_id)?;
    let (pinned_guard_ok, pinned_persisted_ok) =
        verify_pinned_tab_guard_and_persistence(win_work, tab1_id, env)?;
    let (hub_tab, stack_uuid, normal_link_ok, shadow_link_ok, non_link_ok) =
        verify_webview_link_context_menu_and_build_stack(win_work, env)?;

    capture_expanded_and_collapsed_matrix(win_work, hub_tab, tab5_id, &stack_uuid, env)?;

    // Expand stack via context menu, create a second stack, move a tab into it, ungroup, and close stack.
    invoke_stack_menu_item(win_work, &stack_uuid, "タブスタックを展開")?;
    let extra_url = format!("{}/article/4", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win_work, Some(&extra_url))).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let extra_tab = active_tab_of(win_work)?;
    invoke_tab_menu_item(win_work, extra_tab, "新しいタブスタックを作成")?;
    let second_stack_uuid = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        vm.stacks
            .iter()
            .find(|s| s.id != stack_uuid)
            .map(|s| s.id.clone())
    })
    .flatten()
    .ok_or("failed to create second tab stack from tab context menu")?;
    invoke_tab_menu_item(win_work, hub_tab, &second_stack_uuid)?;
    invoke_stack_menu_item(
        win_work,
        &second_stack_uuid,
        "スタック内のタブをすべて閉じる",
    )?;
    invoke_stack_menu_item(win_work, &stack_uuid, "タブスタックを解除")?;

    let stacks_empty = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        Some(vm.stacks.is_empty())
    })
    .flatten()
    .unwrap_or(false);
    if !stacks_empty {
        return Err("expected all test stacks to be closed/ungrouped cleanly".into());
    }

    // Reselect `tab5_id` (`/login`) for the subsequent autofill & origin-guard phase.
    execute_effects(with_controller_mut(|c| c.select_tab(win_work, tab5_id)).unwrap_or_default());
    wait_until_loaded(win_work, 4_000);

    Ok(VerticalTabsStacksMetrics {
        workspace_header: WorkspaceHeaderSmokeMetrics {
            shared_bitwarden_across_workspaces: ws_outcome
                .header_metrics
                .shared_bitwarden_across_workspaces,
            workspace_select_menu_switched_window: ws_outcome
                .header_metrics
                .workspace_select_menu_switched_window,
            workspace_plus_menu_create_and_manage_modes: ws_outcome
                .header_metrics
                .workspace_plus_menu_create_and_manage_modes,
        },
        pinned_and_scroll: PinnedTabSmokeMetrics {
            vertical_scroll_offset_at_16_min_window: lru_outcome.scroll_16_min,
            vertical_scroll_offset_at_22_default_window: lru_outcome.scroll_22_def,
            pinned_tab_blocked_cmd_w_close: pinned_guard_ok,
            pinned_state_persisted_to_disk: pinned_persisted_ok,
        },
        tab_stack_lifecycle_verified: stacks_empty,
        link_context_menu: LinkStackContextMenuMetrics {
            webview_link_opened_in_stack: normal_link_ok,
            shadow_dom_link_opened_in_stack: shadow_link_ok,
            non_link_and_javascript_link_omitted_stack_menu: non_link_ok,
        },
    })
}

fn verify_password_context_menu_and_toolbar_fill(
    win: WindowId,
    signup_tab: TabId,
    env: &SmokeEnv,
) -> Result<(bool, bool), String> {
    let menu = dispatch_webview_right_click_and_inspect_menu(
        win,
        signup_tab,
        "document.getElementById('signup-new-pw')",
        false,
        Some("パスワードを生成して入力"),
    )?;
    let titles: Vec<&str> = menu["titles"]
        .as_array()
        .map_or_default(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect());
    for required in [
        "パスワードを生成して入力",
        "Bitwarden パスワード生成…",
        "Bitwarden に新規ログインを登録…",
    ] {
        if !titles.contains(&required) {
            return Err(format!(
                "missing password context menu item {required:?} in {titles:?}"
            ));
        }
    }
    pump_ms(180);
    let state: serde_json::Value = serde_json::from_str(&eval_js(
        win,
        signup_tab,
        "JSON.stringify(window.__signupControlled)",
    ))
    .map_err(|e| format!("bad signup json: {e}"))?;
    let new_pw = state["newPassword"].as_str().unwrap_or("");
    let confirm_pw = state["confirmPassword"].as_str().unwrap_or("");
    let old_pw = state["oldPassword"].as_str().unwrap_or("");
    let input_events = state["inputEvents"].as_u64().unwrap_or(0);
    let change_events = state["changeEvents"].as_u64().unwrap_or(0);
    // SAFETY: Read generated password copied to isolated smoke `NSPasteboard`.
    let pasted =
        take_owned_cstring(unsafe { ss_macos_read_pasteboard_string(env.pb_cstr.as_ptr()) })
            .unwrap_or_default();
    let right_click_ok = new_pw.len() == 20
        && confirm_pw == new_pw
        && old_pw == "Old-Untouched-1!"
        && pasted == new_pw
        && input_events >= 2
        && change_events >= 2;
    if !right_click_ok {
        return Err(format!(
            "right-click password generation fill failed: len={}, confirm_eq={}, old_ok={}, pasted_eq={}, events={input_events}/{change_events}",
            new_pw.len(),
            confirm_pw == new_pw,
            old_pw == "Old-Untouched-1!",
            pasted == new_pw
        ));
    }

    // Open generator sheet from toolbar action, regenerate, and inject into page (must avoid current-password).
    execute_effects(
        with_controller_mut(|c| c.open_vault_generator_sheet(win, false)).unwrap_or_default(),
    );
    vault_manage_probe(win, 1, None, None)?;
    execute_effects(with_controller_mut(|c| c.regenerate_password(win)).unwrap_or_default());
    vault_manage_probe(win, 2, None, None)?;
    pump_ms(180);
    let state_after: serde_json::Value = serde_json::from_str(&eval_js(
        win,
        signup_tab,
        "JSON.stringify(window.__signupControlled)",
    ))
    .map_err(|e| format!("bad signup json after toolbar fill: {e}"))?;
    let toolbar_pw = state_after["newPassword"].as_str().unwrap_or("");
    let toolbar_confirm = state_after["confirmPassword"].as_str().unwrap_or("");
    let toolbar_old = state_after["oldPassword"].as_str().unwrap_or("");
    let toolbar_ok = toolbar_pw.len() == 20
        && toolbar_pw != new_pw
        && toolbar_confirm == toolbar_pw
        && toolbar_old == "Old-Untouched-1!";
    if !toolbar_ok {
        return Err("toolbar generator fill failed or modified current-password".into());
    }
    Ok((right_click_ok, toolbar_ok))
}

fn verify_vault_crud_sheet_lifecycle(
    win: WindowId,
    env: &mut SmokeEnv,
) -> Result<VaultCrudSmokeMetrics, String> {
    // 1. Capture list mode across Sumi/Yuki x 800x560/1280x800.
    execute_effects(
        with_controller_mut(|c| c.open_overlay(win, ActiveOverlay::VaultManageSheet))
            .unwrap_or_default(),
    );
    capture_vault_manage_matrix(win, env, "vault-manage-list")?;

    // 2. Create a new login item via the editor sheet.
    execute_effects(
        with_controller_mut(|c| c.open_vault_create_editor(win, None, None)).unwrap_or_default(),
    );
    capture_vault_manage_matrix(win, env, "vault-manage-editor")?;
    vault_manage_probe(
        win,
        3,
        Some("Smoke Signup Account"),
        Some("new-user@work.example"),
    )?;
    vault_manage_probe(win, 4, None, None)?;
    wait_for_vault_crud_idle()?;
    let created_id = with_controller(|c| {
        c.vault()
            .items()
            .iter()
            .find(|it| it.name == "Smoke Signup Account")
            .map(|it| it.cipher_id.clone())
    })
    .flatten()
    .ok_or("created login cipher was not reflected in unlocked vault")?;

    // 3. Edit the created login item via the editor sheet.
    execute_effects(
        with_controller_mut(|c| c.open_vault_edit_editor(win, &created_id)).unwrap_or_default(),
    );
    vault_manage_probe(win, 1, None, None)?;
    vault_manage_probe(
        win,
        5,
        Some("Smoke Signup Account Edited"),
        Some("Edited-Smoke-Pass-99!"),
    )?;
    wait_for_vault_crud_idle()?;
    let edited_ok = with_controller(|c| {
        c.vault().item_by_id(&created_id).is_some_and(|it| {
            it.name == "Smoke Signup Account Edited"
                && it.password.as_ref().map(SecretString::expose_secret)
                    == Some("Edited-Smoke-Pass-99!")
        })
    })
    .unwrap_or(false);
    if !edited_ok {
        return Err("edited login cipher was not updated in unlocked vault".into());
    }

    // 4. Manual resync must preserve the edited item from the mock server.
    super::ss_rust_on_vault_resync(win.0);
    wait_for_vault_crud_idle()?;
    let (resync_count, resync_ok) = with_controller(|c| {
        let count = c.vault().item_count();
        let ok = count == 4
            && c.vault()
                .item_by_id(&created_id)
                .is_some_and(|it| it.name == "Smoke Signup Account Edited");
        (count, ok)
    })
    .unwrap_or((0, false));
    if !resync_ok {
        return Err("manual vault resync did not match expected server state".into());
    }

    // 5. Move created item to trash so original 3-item fixture is restored cleanly.
    execute_effects(
        with_controller_mut(|c| c.open_vault_edit_editor(win, &created_id)).unwrap_or_default(),
    );
    vault_manage_probe(win, 6, None, None)?;
    wait_for_vault_crud_idle()?;
    let deleted_ok = with_controller(|c| {
        c.vault().item_count() == 3 && c.vault().item_by_id(&created_id).is_none()
    })
    .unwrap_or(false);
    if !deleted_ok {
        return Err("deleted login cipher remained in unlocked vault".into());
    }
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win)).unwrap_or_default());
    Ok(VaultCrudSmokeMetrics {
        created_cipher_verified: true,
        edited_cipher_verified: edited_ok,
        deleted_cipher_verified: deleted_ok,
        manual_resync_item_count: resync_count,
    })
}

fn phase_verify_vault_generator_and_crud(
    win_work: WindowId,
    env: &mut SmokeEnv,
    locked_generator_verified: bool,
) -> Result<VaultGeneratorCrudMetrics, String> {
    let previous_tab = active_tab_of(win_work)?;
    let signup_url = format!("{}/signup", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win_work, Some(&signup_url))).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let signup_tab = active_tab_of(win_work)?;

    let (right_click_ok, toolbar_ok) =
        verify_password_context_menu_and_toolbar_fill(win_work, signup_tab, env)?;
    let crud = verify_vault_crud_sheet_lifecycle(win_work, env)?;

    execute_effects(with_controller_mut(|c| c.close_tab(win_work, signup_tab)).unwrap_or_default());
    execute_effects(
        with_controller_mut(|c| c.select_tab(win_work, previous_tab)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    check_saved_session(env, Some("smoke-initial-refresh"))?;
    let state = fs::read_to_string(&env.state_path).unwrap_or_default();
    if state.contains("Edited-Smoke-Pass-99!") {
        return Err("edited password leaked into state.json".into());
    }

    Ok(VaultGeneratorCrudMetrics {
        generator: VaultGeneratorSmokeMetrics {
            locked_generator_verified,
            right_click_generated_and_filled: right_click_ok,
            toolbar_fill_avoided_current_password: toolbar_ok,
        },
        crud,
    })
}

fn phase_verify_autofill_and_origin_guard(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<
    (
        bool,
        bool,
        bool,
        ControlledAutofillMetrics,
        SecurityGuardMetrics,
        ProvisionalWorldGuardMetrics,
    ),
    String,
> {
    let login_tab = active_tab_of(win_work)?;
    // Poison `String.prototype.toLowerCase` in `pageWorld` before autofill: `defaultClientWorld`
    // must remain completely isolated and still deliver `InputEvent` / `Event("change")` to `pageWorld`.
    let _ = eval_js(
        win_work,
        login_tab,
        "String.prototype.toLowerCase = function(){ return 'POISONED_PAGE_WORLD'; }; 'ok';",
    );

    execute_effects(
        with_controller_mut(|c| c.trigger_vault_primary_action(win_work)).unwrap_or_default(),
    );
    let preferred_ranked_first = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        vm.candidates
            .first()
            .map(|first| first.cipher_id == "cipher-work" && first.preferred_folder_matched)
    })
    .flatten()
    .unwrap_or(false);
    if !preferred_ranked_first {
        return Err("preferred Workspace folder candidate was not ranked first".into());
    }
    capture_vault_matrix(win_work, env, "candidates")?;

    execute_effects(
        with_controller_mut(|c| c.select_autofill_candidate(win_work, "cipher-work"))
            .unwrap_or_default(),
    );
    pump_ms(220);

    let dom_val: serde_json::Value = serde_json::from_str(&eval_js(
        win_work,
        login_tab,
        "JSON.stringify(window.__controlled)",
    ))
    .map_err(|e| format!("bad controlled json: {e}"))?;

    let creds_matched = dom_val["username"].as_str() == Some("miyabi-admin@work.example")
        && dom_val["password"].as_str() == Some("Work-S3cret-2026!");
    let filled_totp = dom_val["totp"].as_str().unwrap_or("");
    let totp_digits = filled_totp.chars().filter(char::is_ascii_digit).count();
    let input_events = dom_val["inputEvents"].as_u64().unwrap_or(0);
    let change_events = dom_val["changeEvents"].as_u64().unwrap_or(0);

    // SAFETY: Read TOTP copied to isolated smoke `NSPasteboard`.
    let pasted_totp =
        take_owned_cstring(unsafe { ss_macos_read_pasteboard_string(env.pb_cstr.as_ptr()) })
            .unwrap_or_default();
    let clipboard_matched = !filled_totp.is_empty() && pasted_totp == filled_totp;

    let autofill_applied = creds_matched
        && totp_digits == 6
        && input_events >= 3
        && change_events >= 3
        && clipboard_matched;
    if !autofill_applied {
        return Err("controlled multi-candidate autofill in defaultClientWorld failed".into());
    }
    capture_png(win_work, env, "sumi-vault-candidates-autofill.png")?;

    let spa_ok = verify_spa_push_state_tracking(win_work, &env.origin_a)?;
    let single_ok = verify_single_candidate_autofill(win_work, &env.origin_a)?;
    let (origin_blocked, cross_untouched, prov_blocked, prov_url_safe, locked_ok) =
        verify_origin_provisional_and_lock(win_work, &env.origin_a, &env.origin_b)?;

    Ok((
        autofill_applied,
        origin_blocked && prov_blocked,
        spa_ok,
        ControlledAutofillMetrics {
            preferred_folder_ranked_first: preferred_ranked_first,
            single_candidate_autofill_applied: single_ok,
            clipboard_totp_matched: clipboard_matched,
            totp_digits,
            input_events_count: input_events,
            change_events_count: change_events,
        },
        SecurityGuardMetrics {
            controlled_credentials_matched: creds_matched,
            cross_origin_dom_untouched: cross_untouched,
            vault_locked_cleanly: locked_ok,
        },
        ProvisionalWorldGuardMetrics {
            isolated_client_world_survived_prototype_pollution: autofill_applied,
            provisional_navigation_autofill_blocked: prov_blocked,
            provisional_navigation_url_not_spoofed: prov_url_safe,
        },
    ))
}

fn verify_spa_push_state_tracking(win_work: WindowId, origin_a: &str) -> Result<bool, String> {
    let tab = active_tab_of(win_work)?;
    let _ = eval_js(
        win_work,
        tab,
        "history.pushState({spa:1}, '', '/single-login'); document.title = 'SPA Single Console'; 'ok';",
    );
    pump_ms(160);
    let expected_url = format!("{origin_a}/single-login");
    let tracked = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        let active_title = vm
            .tabs
            .iter()
            .find(|t| t.is_active)
            .map_or("", |t| t.title.as_str());
        Some(
            vm.address_text == expected_url
                && active_title == "SPA Single Console"
                && vm.navigation.can_go_back
                && vm.candidates.len() == 1
                && vm.candidates[0].cipher_id == "cipher-single",
        )
    })
    .flatten()
    .unwrap_or(false);
    if !tracked {
        return Err(
            "SPA history.pushState URL/title/history/Vault-candidate KVO tracking failed".into(),
        );
    }
    Ok(true)
}

fn verify_single_candidate_autofill(win_work: WindowId, origin_a: &str) -> Result<bool, String> {
    let single_url = format!("{origin_a}/single-login");
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &single_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    execute_effects(
        with_controller_mut(|c| c.trigger_vault_primary_action(win_work)).unwrap_or_default(),
    );
    pump_ms(180);
    let single_tab = active_tab_of(win_work)?;
    let single_val: serde_json::Value = serde_json::from_str(&eval_js(
        win_work,
        single_tab,
        "JSON.stringify(window.__controlled)",
    ))
    .map_err(|e| format!("bad single json: {e}"))?;
    let ok = single_val["username"].as_str() == Some("ops@work.example")
        && single_val["password"].as_str() == Some("Single-Ops-Pass-42!");
    if !ok {
        return Err("single-candidate direct autofill failed".into());
    }
    Ok(ok)
}

fn verify_origin_provisional_and_lock(
    win_work: WindowId,
    origin_a: &str,
    origin_b: &str,
) -> Result<(bool, bool, bool, bool, bool), String> {
    let untrusted_url = format!("{origin_b}/login");
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &untrusted_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let untrusted_tab = active_tab_of(win_work)?;

    // Poison prototype on untrusted page too, attempting to spoof expected origin.
    let spoof_js =
        format!("String.prototype.toLowerCase = function(){{ return '{origin_a}'; }}; 'ok';");
    let _ = eval_js(win_work, untrusted_tab, &spoof_js);

    let allowed_cross =
        perform_live_verified_autofill(win_work, AutofillTarget::Tab(untrusted_tab), "cipher-work");
    pump_ms(100);

    // Initiate stalled cross-origin provisional navigation from `origin_b` -> `origin_a/stall-provisional`
    // (`750ms` response delay). While uncommitted provisional navigation is in flight (`200ms` mark):
    // 1) `address_text` & Vault candidates must NOT flip to `origin_a`!
    // 2) `ss_macos_webview_live_url_copy` must return NULL and `perform_live_verified_autofill` must fail!
    let stall_nav_js = format!("window.location.href = '{origin_a}/stall-provisional'; 'nav';");
    let _ = eval_js(win_work, untrusted_tab, &stall_nav_js);
    pump_ms(180);

    let tab_c = CString::new(untrusted_tab.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: Main thread live URL check during uncommitted provisional navigation.
    let live_url_during_provisional =
        take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(win_work.0, tab_c.as_ptr()) });
    let prov_url_safe = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        Some(vm.address_text == untrusted_url && vm.candidates.is_empty())
    })
    .flatten()
    .unwrap_or(false);
    let allowed_provisional =
        perform_live_verified_autofill(win_work, AutofillTarget::Tab(untrusted_tab), "cipher-work");

    let untrusted_val: serde_json::Value = serde_json::from_str(&eval_js(
        win_work,
        untrusted_tab,
        "JSON.stringify(window.__controlled)",
    ))
    .map_err(|e| format!("bad untrusted json: {e}"))?;
    let untouched = untrusted_val["username"].as_str() == Some("")
        && untrusted_val["password"].as_str() == Some("")
        && untrusted_val["totp"].as_str() == Some("")
        && untrusted_val["inputEvents"].as_u64() == Some(0);

    // Cancel provisional navigation cleanly after verifying the provisional guard.
    execute_effects(with_controller_mut(|c| c.toggle_reload_or_stop(win_work)).unwrap_or_default());
    pump_ms(80);

    let prov_blocked = live_url_during_provisional.is_none() && !allowed_provisional;
    if allowed_cross || !untouched || !prov_blocked || !prov_url_safe {
        return Err(format!(
            "origin/provisional guard failed: cross={allowed_cross}, untouched={untouched}, prov_blocked={prov_blocked}, prov_url_safe={prov_url_safe}"
        ));
    }

    execute_effects(with_controller_mut(|c| c.lock_vault(Some(win_work))).unwrap_or_default());
    let locked_ok = with_controller(|c| !c.vault().is_unlocked() && c.vault().item_count() == 0)
        .unwrap_or(false);
    if !locked_ok {
        return Err("vault lock did not clear unlocked state".into());
    }
    Ok((
        !allowed_cross,
        untouched,
        prov_blocked,
        prov_url_safe,
        locked_ok,
    ))
}

fn phase_verify_reinit_safety() -> Result<(ReinitSafetyMetrics, Uuid), String> {
    const REINIT_PROBE_WIN_ID: u64 = 9_001;
    let probe_ws_id = Uuid::new_v4();
    let ws_c = CString::new(probe_ws_id.to_string()).map_err(|e| e.to_string())?;
    let tab_c = CString::new(Uuid::new_v4().to_string()).map_err(|e| e.to_string())?;
    let url_c = CString::new("about:blank").map_err(|e| e.to_string())?;

    // SAFETY: Main thread creation of probe window, live WKWebView (with KVO), and flush timer.
    let (pre_open, pre_nsapp, pre_wv, pre_timer) = unsafe {
        ss_macos_window_create(
            REINIT_PROBE_WIN_ID,
            ws_c.as_ptr(),
            120.0,
            80.0,
            DEFAULT_WINDOW_WIDTH,
            DEFAULT_WINDOW_HEIGHT,
            std::ptr::null(),
            0,
            std::ptr::null(),
            false,
        );
        ss_macos_webview_spawn_or_restore(
            REINIT_PROBE_WIN_ID,
            ws_c.as_ptr(),
            tab_c.as_ptr(),
            url_c.as_ptr(),
            0.0,
            0.0,
        );
        ss_macos_webview_show_active(REINIT_PROBE_WIN_ID, tab_c.as_ptr());
        ss_macos_schedule_state_flush(5_000);
        pump_ms(60);
        (
            ss_macos_open_window_count(),
            ss_macos_nsapp_browser_window_count(),
            ss_macos_window_live_webview_count(REINIT_PROBE_WIN_ID),
            ss_macos_has_active_state_flush_timer(),
        )
    };
    if pre_open != 1 || pre_nsapp != 1 || pre_wv != 1 || !pre_timer {
        return Err(format!(
            "pre-reinit probe state unexpected: open={pre_open}, nsapp={pre_nsapp}, wv={pre_wv}, timer={pre_timer}"
        ));
    }

    // SAFETY: Consecutive `ss_macos_app_init()` while `activationPolicy` is already `Accessory`
    // and live window/WebView/timer/KVO are active.
    let reinit_ok = unsafe { ss_macos_app_init() };
    pump_ms(40);
    if !reinit_ok {
        return Err(
            "consecutive ss_macos_app_init() failed when activationPolicy was already Accessory"
                .into(),
        );
    }

    // SAFETY: Main thread inspection of post-reinit AppKit window, timer, KVO, and launch counts.
    let (post_open, post_nsapp, post_wv, timer_cleared, kvo_active, finish_count) = unsafe {
        (
            ss_macos_open_window_count(),
            ss_macos_nsapp_browser_window_count(),
            ss_macos_window_live_webview_count(REINIT_PROBE_WIN_ID),
            !ss_macos_has_active_state_flush_timer(),
            ss_macos_is_observing_appearance(),
            ss_macos_finish_launching_count(),
        )
    };
    if post_open != 0
        || post_nsapp != 0
        || post_wv != 0
        || !timer_cleared
        || !kvo_active
        || finish_count != 1
    {
        return Err(format!(
            "reinit leaked resources or double-launched: open={post_open}, nsapp={post_nsapp}, wv={post_wv}, timer_cleared={timer_cleared}, kvo={kvo_active}, finish_count={finish_count}"
        ));
    }

    Ok((
        ReinitSafetyMetrics {
            consecutive_reinit_succeeded: reinit_ok,
            finish_launching_count: finish_count,
            pre_reinit_nsapp_windows: pre_nsapp,
            post_reinit_nsapp_windows: post_nsapp,
            timer_cleared_on_reinit: timer_cleared,
            appearance_kvo_active_after_reinit: kvo_active,
        },
        probe_ws_id,
    ))
}

struct OpenAppCleanupGuard {
    canon_exe: CString,
    known_pid: i32,
}

impl Drop for OpenAppCleanupGuard {
    fn drop(&mut self) {
        if self.known_pid > 0 {
            // SAFETY: Main thread termination of launched test `.app` PID if still alive.
            unsafe {
                let _ = ss_macos_terminate_and_wait_pid(self.known_pid, 1_500);
            }
            pump_ms(25);
        }
        for _ in 0..8 {
            let mut pid = 0_i32;
            // SAFETY: Lookup by canonical executable path inside temporary smoke directory.
            let found = unsafe {
                ss_macos_find_running_app_by_executable(
                    self.canon_exe.as_ptr(),
                    &raw mut pid,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if !found || pid <= 0 {
                break;
            }
            // SAFETY: Terminate leftover test `.app` instance.
            unsafe {
                let _ = ss_macos_terminate_and_wait_pid(pid, 1_500);
            }
            pump_ms(25);
        }
    }
}

struct BareChildCleanupGuard(Option<Child>);

impl Drop for BareChildCleanupGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if let Ok(pid) = i32::try_from(child.id()) {
                // SAFETY: Requests clean Cocoa quit before force-killing and reaping child.
                unsafe {
                    let _ = ss_macos_request_terminate_running_app(pid);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_checked_cmd(program: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn sign_and_verify_two_stage_bundle(
    temp_dir: &Path,
    app_bundle: &Path,
    app_exe: &Path,
    bundled_core: &Path,
) -> Result<(), String> {
    let bundled_core_str = bundled_core.to_str().ok_or("non-UTF-8 bundled_core path")?;
    let bundle_str = app_bundle.to_str().ok_or("non-UTF-8 app_bundle path")?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--force", "--sign", "-", bundled_core_str],
    )?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--verify", "--strict", bundled_core_str],
    )?;
    let _ = run_checked_cmd("/usr/bin/codesign", &["--force", "--sign", "-", bundle_str])?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", bundle_str],
    )?;

    let empty_runtime = temp_dir.join("bundled-check-runtime");
    crate::runtime_loader::ensure_secure_dir(&empty_runtime)
        .map_err(|e| format!("create empty runtime dir failed: {e}"))?;
    let ver_out = Command::new(app_exe)
        .arg("--version")
        .env(crate::runtime_loader::RUNTIME_DIR_ENV, &empty_runtime)
        .output()
        .map_err(|e| format!("run bundled launcher --version failed: {e}"))?;
    let expected_ver = format!("starstream-browser {}\n", crate::version());
    if !ver_out.status.success() || ver_out.stdout != expected_ver.as_bytes() {
        return Err(format!(
            "bundled two-stage launcher --version failed: status={} stdout={:?} stderr={:?}",
            ver_out.status,
            String::from_utf8_lossy(&ver_out.stdout),
            String::from_utf8_lossy(&ver_out.stderr),
        ));
    }
    Ok(())
}

fn prepare_packaged_bundle_and_bare_binary(
    temp_dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("resolve current_exe failed: {e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or("current_exe has no parent directory")?;
    let launcher_src = exe_dir.join("starstream-launcher");
    let core_dylib_src = exe_dir.join("libstarstream_browser.dylib");
    if !launcher_src.is_file() || !core_dylib_src.is_file() {
        return Err(format!(
            "missing two-stage build artifacts in {} (expected starstream-launcher and libstarstream_browser.dylib; run `cargo build --locked`)",
            exe_dir.display()
        ));
    }

    let bare_dir = temp_dir.join("bare-launch");
    fs::create_dir_all(&bare_dir).map_err(|e| format!("create bare_dir failed: {e}"))?;
    let bare_bin = bare_dir.join("starstream-browser");
    fs::copy(&current_exe, &bare_bin).map_err(|e| format!("copy bare_bin failed: {e}"))?;
    fs::set_permissions(&bare_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod bare_bin failed: {e}"))?;

    let bare_str = bare_bin.to_str().ok_or("non-UTF-8 bare_bin path")?;
    let _ = run_checked_cmd("/usr/bin/codesign", &["--force", "--sign", "-", bare_str])?;
    let _ = run_checked_cmd("/usr/bin/codesign", &["--verify", bare_str])?;

    let app_bundle = temp_dir.join("Starstream.app");
    let macos_dir = app_bundle.join("Contents").join("MacOS");
    let frameworks_dir = app_bundle.join("Contents").join("Frameworks");
    fs::create_dir_all(&macos_dir).map_err(|e| format!("create Contents/MacOS failed: {e}"))?;
    fs::create_dir_all(&frameworks_dir)
        .map_err(|e| format!("create Contents/Frameworks failed: {e}"))?;
    let app_exe = macos_dir.join("starstream-browser");
    fs::copy(&launcher_src, &app_exe).map_err(|e| format!("copy app_exe failed: {e}"))?;
    fs::set_permissions(&app_exe, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod app_exe failed: {e}"))?;
    let bundled_core = frameworks_dir.join(crate::runtime_loader::CORE_DYLIB_NAME);
    fs::copy(&core_dylib_src, &bundled_core)
        .map_err(|e| format!("copy bundled core dylib failed: {e}"))?;
    fs::set_permissions(&bundled_core, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod bundled core dylib failed: {e}"))?;

    let plist_bytes = run_checked_cmd(bare_str, &["--print-info-plist"])?;
    let plist_path = app_bundle.join("Contents").join("Info.plist");
    fs::write(&plist_path, plist_bytes).map_err(|e| format!("write Info.plist failed: {e}"))?;
    let plist_str = plist_path.to_str().ok_or("non-UTF-8 plist_path")?;
    let _ = run_checked_cmd("/usr/bin/plutil", &["-lint", plist_str])?;
    for key in [
        "NSAppTransportSecurity.NSAllowsArbitraryLoadsInWebContent",
        "NSAppTransportSecurity.NSAllowsLocalNetworking",
        "NSLocalNetworkUsageDescription",
    ] {
        let value = run_checked_cmd("/usr/bin/plutil", &["-extract", key, "raw", plist_str])?;
        let value = String::from_utf8_lossy(&value);
        if value.trim().is_empty()
            || (key.starts_with("NSAppTransportSecurity.") && value.trim() != "true")
        {
            return Err(format!("invalid Info.plist value for {key}"));
        }
    }

    for (key, expected) in [
        ("CFBundleURLTypes.0.CFBundleURLSchemes", ["http", "https"]),
        (
            "CFBundleDocumentTypes.0.LSItemContentTypes",
            ["public.html", "public.xhtml"],
        ),
    ] {
        let json = run_checked_cmd(
            "/usr/bin/plutil",
            &["-extract", key, "json", "-o", "-", plist_str],
        )?;
        if serde_json::from_slice::<Vec<String>>(&json).map_err(|e| e.to_string())? != expected {
            return Err(format!("invalid Info.plist array for {key}"));
        }
    }
    sign_and_verify_two_stage_bundle(temp_dir, &app_bundle, &app_exe, &bundled_core)?;

    Ok((app_bundle, app_exe, bare_bin))
}

fn write_launch_probe_state(state_path: &Path, target_url: &str) -> Result<Uuid, String> {
    let mut state = PersistedBrowserState::default();
    let ws_id = state.registry.workspaces()[0].id();
    state
        .registry
        .rename_workspace(ws_id, "Work")
        .map_err(|e| e.to_string())?;
    if let Some(ws) = state.registry.workspace_mut(ws_id) {
        let first_tab = ws.active_tab_id();
        ws.tabs_mut()
            .update_url(first_tab, target_url)
            .map_err(|e| e.to_string())?;
    }
    save_state_atomic(state_path, &state).map_err(|e| format!("save probe state failed: {e}"))?;
    Ok(ws_id)
}

fn read_validated_window_png(path: &Path) -> Option<(u32, u32)> {
    let bytes = fs::read(path).ok()?;
    let (w, h) = parse_png_dimensions(&bytes).ok()?;
    (w >= 800 && h >= 560).then_some((w, h))
}

struct ReadyLaunchedWindow {
    pid: i32,
    policy: i64,
    window_number: u32,
    window_width: f64,
    window_height: f64,
    png_width: u32,
    png_height: u32,
}

fn verify_open_a_app_bundle_launch(
    app_bundle: &Path,
    app_exe: &Path,
    env: &mut SmokeEnv,
) -> Result<LaunchTargetMetric, String> {
    let hit_path = "/launch-verify?mode=app-bundle";
    let target_url = format!("{}{hit_path}", env.origin_a);
    let state_path = env.temp_dir.join("launch-app-bundle-state.json");
    let ws_id = write_launch_probe_state(&state_path, &target_url)?;
    env.created_workspaces.push(ws_id);

    let png_name = "launch-app-bundle-1280x800.png";
    let png_path = env.out_dir.join(png_name);
    let _ = fs::remove_file(&png_path);

    let canon_exe = fs::canonicalize(app_exe).map_err(|e| format!("canonicalize app_exe: {e}"))?;
    let canon_cstr = CString::new(canon_exe.to_string_lossy().as_bytes())
        .map_err(|e| format!("app_exe CString: {e}"))?;
    let mut guard = OpenAppCleanupGuard {
        canon_exe: canon_cstr.clone(),
        known_pid: 0,
    };

    let bundle_str = app_bundle.to_str().ok_or("non-UTF-8 app_bundle")?;
    let state_str = state_path.to_str().ok_or("non-UTF-8 state_path")?;
    let png_str = png_path.to_str().ok_or("non-UTF-8 png_path")?;
    let isolated_runtime = env.temp_dir.join("launch-app-bundle-runtime");
    crate::runtime_loader::ensure_secure_dir(&isolated_runtime)
        .map_err(|e| format!("create launch runtime dir: {e}"))?;
    let _ = run_checked_cmd(
        "/usr/bin/open",
        &[
            "-g",
            "-j",
            "-n",
            "-a",
            bundle_str,
            "--env",
            &format!("STARSTREAM_KEYCHAIN_FILE={}", env.keychain.path),
            "--env",
            &format!(
                "{}={}",
                crate::runtime_loader::RUNTIME_DIR_ENV,
                isolated_runtime.display()
            ),
            "--args",
            "--smoke-background",
            "--state",
            state_str,
            "--smoke-capture-window-png",
            png_str,
        ],
    )?;

    let ready = poll_open_app_ready(&canon_cstr, &mut guard.known_pid, hit_path, &png_path, env)?;

    for _ in 0..12 {
        pump_ms(50);
    }
    verify_pid_still_resident_with_window(ready.pid, "Starstream.app (open -a)")?;

    // SAFETY: Cleanly terminates `Starstream.app` and waits for process exit.
    let terminated_cleanly = unsafe { ss_macos_terminate_and_wait_pid(ready.pid, 2_500) };
    if !terminated_cleanly {
        return Err(format!(
            "Starstream.app pid {} did not terminate cleanly",
            ready.pid
        ));
    }
    guard.known_pid = 0;
    env.screenshots.push(png_name.to_owned());

    Ok(LaunchTargetMetric {
        mode: "app_bundle_open_a".into(),
        pid: ready.pid,
        activation_policy: ready.policy,
        window_number: ready.window_number,
        window_width: ready.window_width,
        window_height: ready.window_height,
        png_width: ready.png_width,
        png_height: ready.png_height,
        screenshot: png_name.into(),
        stayed_resident_and_terminated_cleanly: terminated_cleanly,
        webview_loaded_loopback_page: true,
    })
}

fn poll_open_app_ready(
    canon_cstr: &CString,
    out_known_pid: &mut i32,
    hit_path: &str,
    png_path: &Path,
    env: &SmokeEnv,
) -> Result<ReadyLaunchedWindow, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_diag = String::from("not found in NSWorkspace.runningApplications");
    while Instant::now() < deadline {
        pump_ms(40);
        let mut pid = 0_i32;
        let mut policy = -1_i64;
        let mut finished = false;
        let mut terminated = false;
        // SAFETY: Queries `NSWorkspace.sharedWorkspace.runningApplications` on main thread.
        let found = unsafe {
            ss_macos_find_running_app_by_executable(
                canon_cstr.as_ptr(),
                &raw mut pid,
                &raw mut policy,
                &raw mut finished,
                &raw mut terminated,
            )
        };
        if !found || pid <= 0 {
            continue;
        }
        *out_known_pid = pid;
        let mut win_num = 0_u32;
        let mut win_w = 0.0_f64;
        let mut win_h = 0.0_f64;
        // SAFETY: Queries WindowServer `CGWindowListCopyWindowInfo` for `pid`.
        let has_win = unsafe {
            ss_macos_query_onscreen_window_for_pid(
                pid,
                &raw mut win_num,
                &raw mut win_w,
                &raw mut win_h,
            )
        };
        let web_hit = env.has_origin_a_hit(hit_path);
        let png_dims = read_validated_window_png(png_path);
        last_diag = format!(
            "pid={pid} policy={policy} finished={finished} term={terminated} win={has_win}({win_w}x{win_h}) hit={web_hit} png={png_dims:?}"
        );
        if !terminated
            && finished
            && matches!(policy, 0 | 1)
            && has_win
            && win_w >= MIN_WINDOW_WIDTH
            && win_h >= MIN_WINDOW_HEIGHT
            && web_hit
            && let Some((pw, ph)) = png_dims
        {
            return Ok(ReadyLaunchedWindow {
                pid,
                policy,
                window_number: win_num,
                window_width: win_w,
                window_height: win_h,
                png_width: pw,
                png_height: ph,
            });
        }
    }
    Err(format!(
        "Starstream.app via `open -a` did not reach resident window state: {last_diag}"
    ))
}

fn verify_pid_still_resident_with_window(pid: i32, label: &str) -> Result<(), String> {
    let mut policy = -1_i64;
    let mut finished = false;
    let mut terminated = true;
    let mut win_num = 0_u32;
    let mut win_w = 0.0_f64;
    let mut win_h = 0.0_f64;
    // SAFETY: Main thread residency & WindowServer re-check after hold interval.
    let (alive, app_ok, has_win) = unsafe {
        (
            ss_macos_pid_is_alive(pid),
            ss_macos_query_running_app_by_pid(
                pid,
                &raw mut policy,
                &raw mut finished,
                &raw mut terminated,
            ),
            ss_macos_query_onscreen_window_for_pid(
                pid,
                &raw mut win_num,
                &raw mut win_w,
                &raw mut win_h,
            ),
        )
    };
    if !alive || !app_ok || terminated || !finished || !matches!(policy, 0 | 1) || !has_win {
        return Err(format!(
            "{label} exited or lost window during residency check: alive={alive}, app_ok={app_ok}, terminated={terminated}, policy={policy}, has_win={has_win}"
        ));
    }
    Ok(())
}

fn verify_bare_binary_direct_launch(
    bare_bin: &Path,
    env: &mut SmokeEnv,
) -> Result<LaunchTargetMetric, String> {
    let hit_path = "/launch-verify?mode=bare-binary";
    let target_url = format!("{}{hit_path}", env.origin_a);
    let state_path = env.temp_dir.join("launch-bare-binary-state.json");
    let ws_id = write_launch_probe_state(&state_path, &target_url)?;
    env.created_workspaces.push(ws_id);

    let png_name = "launch-bare-binary-1280x800.png";
    let png_path = env.out_dir.join(png_name);
    let _ = fs::remove_file(&png_path);

    let child = Command::new(bare_bin)
        .env("STARSTREAM_KEYCHAIN_FILE", &env.keychain.path)
        .env("STARSTREAM_SMOKE_BACKGROUND", "1")
        .arg("--smoke-background")
        .arg("--state")
        .arg(&state_path)
        .arg("--smoke-capture-window-png")
        .arg(&png_path)
        .env_remove("STARSTREAM_STATE_PATH")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn bare binary failed: {e}"))?;
    let pid = i32::try_from(child.id()).map_err(|e| format!("invalid child pid: {e}"))?;
    let mut guard = BareChildCleanupGuard(Some(child));

    let ready = poll_bare_child_ready(guard.0.as_mut(), pid, hit_path, &png_path, env)?;

    for _ in 0..12 {
        pump_ms(50);
    }
    if let Some(ch) = guard.0.as_mut()
        && let Some(status) = ch.try_wait().map_err(|e| e.to_string())?
    {
        return Err(format!(
            "bare binary exited prematurely during residency hold: {status}"
        ));
    }
    verify_pid_still_resident_with_window(pid, "bare starstream-browser")?;

    let terminated_cleanly = terminate_and_reap_bare_child(guard.0.take(), pid)?;
    env.screenshots.push(png_name.to_owned());

    Ok(LaunchTargetMetric {
        mode: "bare_binary_direct".into(),
        pid: ready.pid,
        activation_policy: ready.policy,
        window_number: ready.window_number,
        window_width: ready.window_width,
        window_height: ready.window_height,
        png_width: ready.png_width,
        png_height: ready.png_height,
        screenshot: png_name.into(),
        stayed_resident_and_terminated_cleanly: terminated_cleanly,
        webview_loaded_loopback_page: true,
    })
}

fn poll_bare_child_ready(
    mut child_opt: Option<&mut Child>,
    pid: i32,
    hit_path: &str,
    png_path: &Path,
    env: &SmokeEnv,
) -> Result<ReadyLaunchedWindow, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_diag = String::from("waiting for NSRunningApplication");
    while Instant::now() < deadline {
        pump_ms(40);
        if let Some(ch) = child_opt.as_deref_mut()
            && let Some(status) = ch.try_wait().map_err(|e| e.to_string())?
        {
            let mut err_text = String::new();
            if let Some(mut stderr) = ch.stderr.take() {
                let _ = stderr.read_to_string(&mut err_text);
            }
            return Err(format!(
                "bare binary exited prematurely ({status}): {}",
                err_text.trim()
            ));
        }
        let mut policy = -1_i64;
        let mut finished = false;
        let mut terminated = false;
        let mut win_num = 0_u32;
        let mut win_w = 0.0_f64;
        let mut win_h = 0.0_f64;
        // SAFETY: Queries `NSRunningApplication` and `CGWindowListCopyWindowInfo` for `pid`.
        let (app_ok, has_win) = unsafe {
            (
                ss_macos_query_running_app_by_pid(
                    pid,
                    &raw mut policy,
                    &raw mut finished,
                    &raw mut terminated,
                ),
                ss_macos_query_onscreen_window_for_pid(
                    pid,
                    &raw mut win_num,
                    &raw mut win_w,
                    &raw mut win_h,
                ),
            )
        };
        let web_hit = env.has_origin_a_hit(hit_path);
        let png_dims = read_validated_window_png(png_path);
        last_diag = format!(
            "pid={pid} app_ok={app_ok} policy={policy} finished={finished} win={has_win}({win_w}x{win_h}) hit={web_hit} png={png_dims:?}"
        );
        if app_ok
            && !terminated
            && finished
            && matches!(policy, 0 | 1)
            && has_win
            && win_w >= MIN_WINDOW_WIDTH
            && win_h >= MIN_WINDOW_HEIGHT
            && web_hit
            && let Some((pw, ph)) = png_dims
        {
            return Ok(ReadyLaunchedWindow {
                pid,
                policy,
                window_number: win_num,
                window_width: win_w,
                window_height: win_h,
                png_width: pw,
                png_height: ph,
            });
        }
    }
    Err(format!(
        "bare binary did not reach resident window state: {last_diag}"
    ))
}

fn terminate_and_reap_bare_child(child_opt: Option<Child>, pid: i32) -> Result<bool, String> {
    let Some(mut child) = child_opt else {
        return Err("missing bare binary child process handle".into());
    };
    // SAFETY: Requests clean Cocoa quit via `NSRunningApplication.terminate`.
    let requested = unsafe { ss_macos_request_terminate_running_app(pid) };
    if !requested {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "failed to request graceful termination for bare binary pid {pid}"
        ));
    }
    let deadline = Instant::now() + Duration::from_millis(2_500);
    let mut exit_status = None;
    while Instant::now() < deadline {
        pump_ms(25);
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            exit_status = Some(status);
            break;
        }
    }
    let Some(status) = exit_status else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "bare binary pid {pid} timed out waiting for graceful termination"
        ));
    };
    if !status.success() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "bare binary pid {pid} exited with non-zero status on graceful quit: {status}"
        ));
    }
    // SAFETY: Verifies reaped child PID is no longer present in OS process table.
    let gone = unsafe { !ss_macos_pid_is_alive(pid) };
    if !gone {
        return Err(format!("bare binary pid {pid} still alive after reap"));
    }
    Ok(true)
}

fn run_headless_probe_with_timeout(
    policy: &str,
    exe: &Path,
    state_path: &Path,
    runtime_dir: &Path,
    timeout: Duration,
    label: &str,
) -> Result<(Option<i32>, String), String> {
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", policy])
        .arg(exe)
        .env_remove("STARSTREAM_KEYCHAIN_SERVICE")
        .env_remove("STARSTREAM_KEYCHAIN_FILE")
        .env(crate::runtime_loader::RUNTIME_DIR_ENV, runtime_dir)
        .env("STARSTREAM_SMOKE_BACKGROUND", "1")
        .arg("--smoke-background")
        .arg("--state")
        .arg(state_path)
        .env_remove("STARSTREAM_STATE_PATH")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{label} failed to spawn: {e}"))?;

    let stderr_reader = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = String::new();
            let _ = pipe.read_to_string(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let mut exit_status = None;
    while Instant::now() < deadline {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("{label} try_wait failed: {e}"))?
        {
            exit_status = Some(status);
            break;
        }
        pump_ms(20);
    }

    let Some(status) = exit_status else {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(reader) = stderr_reader {
            let _ = reader.join();
        }
        return Err(format!(
            "{label} timed out after {}ms and required SIGKILL",
            timeout.as_millis()
        ));
    };

    let stderr_text = stderr_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    Ok((status.code(), stderr_text))
}

fn verify_headless_rejection_guard(
    temp_dir: &Path,
    app_exe: &Path,
    bare_bin: &Path,
) -> Result<HeadlessGuardMetrics, String> {
    const HEADLESS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
    let bundled_policy = r#"(version 1)(allow default)(deny mach-lookup (global-name "com.apple.windowserver.active"))"#;
    let bare_policy = r#"(version 1)(allow default)(deny mach-lookup (global-name "com.apple.windowserver.active") (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.lsd.mapdb"))"#;

    let isolated_runtime = temp_dir.join("headless-empty-runtime");
    crate::runtime_loader::ensure_secure_dir(&isolated_runtime)
        .map_err(|e| format!("create headless runtime dir: {e}"))?;

    let bundled_state = temp_dir.join("headless-bundled-state.json");
    let (bundled_code, bundled_stderr) = run_headless_probe_with_timeout(
        bundled_policy,
        app_exe,
        &bundled_state,
        &isolated_runtime,
        HEADLESS_PROBE_TIMEOUT,
        "headless bundled check",
    )?;
    let bundled_ok = bundled_code == Some(1) && bundled_stderr.contains("WindowServer unavailable");
    if !bundled_ok {
        return Err(format!(
            "headless bundled check unexpected result (code={bundled_code:?}): {}",
            bundled_stderr.trim()
        ));
    }

    let bare_state = temp_dir.join("headless-bare-state.json");
    let (bare_code, bare_stderr) = run_headless_probe_with_timeout(
        bare_policy,
        bare_bin,
        &bare_state,
        &isolated_runtime,
        HEADLESS_PROBE_TIMEOUT,
        "headless bare check",
    )?;
    let bare_ok = bare_code == Some(1) && bare_stderr.contains("WindowServer unavailable");
    if !bare_ok {
        return Err(format!(
            "headless bare check unexpected result (code={bare_code:?}): {}",
            bare_stderr.trim()
        ));
    }

    Ok(HeadlessGuardMetrics {
        bundled_rejected_without_windowserver: bundled_ok,
        bare_rejected_without_windowserver: bare_ok,
        bundled_exit_code: bundled_code,
        bare_exit_code: bare_code,
    })
}

fn phase_verify_packaged_and_bare_launch(
    env: &mut SmokeEnv,
) -> Result<AppLaunchVerificationMetrics, String> {
    let temp_dir = env.temp_dir.clone();
    let (app_bundle, app_exe, bare_bin) = prepare_packaged_bundle_and_bare_binary(&temp_dir)?;
    let app_bundle_open_a = verify_open_a_app_bundle_launch(&app_bundle, &app_exe, env)?;
    let bare_binary_direct = verify_bare_binary_direct_launch(&bare_bin, env)?;
    let headless_guard = verify_headless_rejection_guard(&temp_dir, &app_exe, &bare_bin)?;

    Ok(AppLaunchVerificationMetrics {
        app_bundle_open_a,
        bare_binary_direct,
        headless_guard,
    })
}

fn update_server(dylib: Vec<u8>, corrupt: Arc<AtomicBool>) -> Result<LoopbackServerHandle, String> {
    use sha2::{Digest, Sha256};
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let handle = LoopbackServerHandle {
        base_url: format!(
            "http://{}",
            listener.local_addr().map_err(|e| e.to_string())?
        ),
        stop_flag: Arc::default(),
        observed_paths: Arc::default(),
        last_form_upload: Arc::default(),
        recorded_shares: Arc::default(),
    };
    let stop = Arc::clone(&handle.stop_flag);
    let paths = Arc::clone(&handle.observed_paths);
    thread::spawn(move || {
        let digest = crate::updater::hex_digest(&Sha256::digest(&dylib));
        let asset = crate::updater::CORE_ASSET;
        let download = format!("/download/v9.9.0/{asset}");
        for conn in listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("");
            if let Ok(mut seen) = paths.lock() {
                seen.insert(path.to_owned());
            }
            let mut header = String::new();
            while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                header.clear();
            }
            let checksum = format!(
                "{}  {asset}\n",
                if corrupt.load(Ordering::SeqCst) {
                    "0".repeat(64)
                } else {
                    digest.clone()
                }
            );
            let atom = r#"<feed><entry><id>repo/v9.9.0</id><updated>2026-01-01</updated>
                <content type="html">&lt;h2&gt;変更点&lt;/h2&gt;&lt;li&gt;タブの復元を改善しました&lt;/li&gt;</content>
                </entry></feed>"#;
            let (status, body): (&str, &[u8]) =
                match path.strip_prefix("/miyabisun/starstream-browser/releases") {
                    Some("/latest") => (
                        "302 Found\r\nLocation: /miyabisun/starstream-browser/releases/tag/v9.9.0",
                        b"",
                    ),
                    Some(".atom") => ("200 OK", atom.as_bytes()),
                    Some(p) if p == download => ("200 OK", &dylib),
                    Some(p) if p == format!("{download}.sha256") => ("200 OK", checksum.as_bytes()),
                    _ => ("404 Not Found", b""),
                };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    Ok(handle)
}

fn signed_core_fixture(root: &Path) -> Result<Vec<u8>, String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let source = root.join("core_probe.c");
    let dylib = root.join(crate::runtime_loader::CORE_DYLIB_NAME);
    fs::write(
        &source,
        r#"#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

uint32_t starstream_core_abi_version(void) {
    return 1;
}

const char *starstream_core_version_cstr(void) {
    return "9.9.0";
}

int starstream_core_entry(int argc, const char *const *argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        return puts("starstream-browser 9.9.0") < 0 ? 1 : 0;
    }
    if (argc != 5 || strcmp(argv[1], "--smoke-background") != 0
        || strcmp(argv[3], "--state") != 0 || argv[4][0] != '/') {
        return 1;
    }
    FILE *out = fopen(argv[2], "wx");
    if (!out) return 2;
    fprintf(out, "%d", getpid());
    return fclose(out);
}
"#,
    )
    .map_err(|e| e.to_string())?;
    let path = |p: &Path| p.to_string_lossy().into_owned();
    run_checked_cmd(
        "/usr/bin/clang",
        &[
            "-dynamiclib",
            "-Wl,-install_name,@rpath/libstarstream_core.dylib",
            &path(&source),
            "-o",
            &path(&dylib),
        ],
    )?;
    run_checked_cmd(
        "/usr/bin/codesign",
        &["--force", "--sign", "-", &path(&dylib)],
    )?;
    run_checked_cmd(
        "/usr/bin/codesign",
        &["--verify", "--strict", &path(&dylib)],
    )?;
    fs::read(dylib).map_err(|e| e.to_string())
}

fn extract_cdhash(app_bundle: &Path) -> Result<String, String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-dvvv"])
        .arg(app_bundle)
        .output()
        .map_err(|e| format!("codesign -dvvv failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "codesign -dvvv exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    combined
        .lines()
        .find_map(|line| line.strip_prefix("CDHash="))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("CDHash missing from codesign -dvvv output: {combined}"))
}

fn settings_probe(w: WindowId, action: u32) -> Result<(), String> {
    settings_probe_value(w, action, c"")
}

fn settings_probe_value(w: WindowId, action: u32, value: &std::ffi::CStr) -> Result<(), String> {
    // SAFETY: The main-thread probe reads the live C string synchronously.
    if unsafe { super::ss_macos_settings_probe(w.0, action, value.as_ptr()) } {
        Ok(())
    } else {
        Err(format!("settings action {action} failed"))
    }
}
fn update_view(w: WindowId) -> Result<WindowViewModel, String> {
    for _ in 0..400 {
        pump_ms(50);
        let vm = with_controller(|c| c.build_window_view_model(w, 800., 560.))
            .flatten()
            .ok_or("missing settings window")?;
        if !vm.settings.busy {
            return Ok(vm);
        }
    }
    Err("update timed out".into())
}
fn verify_search_settings(w: WindowId, env: &SmokeEnv) -> Result<(), String> {
    use crate::url_input::SearchEnginePreset::{Custom, DuckDuckGo, Google};
    let active = || with_controller(|c| c.persisted().search_engine_preset);
    if active() != Some(Google) {
        return Err("wrong initial search engine".into());
    }
    settings_probe(w, 13)?;
    if update_view(w)?.settings.search_engine_preset != DuckDuckGo {
        return Err("DuckDuckGo selection failed".into());
    }
    settings_probe(w, 14)?;
    settings_probe_value(w, 15, c"file:///{query}")?;
    settings_probe(w, 16)?;
    if active() != Some(DuckDuckGo) || update_view(w)?.settings.search_error.is_empty() {
        return Err("invalid search template changed the engine or lacked feedback".into());
    }
    let template =
        CString::new(format!("{}/search?q={{query}}", env.origin_a)).map_err(|e| e.to_string())?;
    settings_probe_value(w, 15, &template)?;
    if active() != Some(Custom) || !update_view(w)?.settings.search_error.is_empty() {
        return Err("loopback search template save failed".into());
    }
    super::ss_rust_on_address_submitted(w.0, c"starstream search".as_ptr());
    wait_until_loaded(w, 4000);
    let target = "/search?q=starstream+search";
    if !env.has_origin_a_hit(target)
        || eval_js(w, active_tab_of(w)?, "location.href") != format!("{}{target}", env.origin_a)
    {
        return Err("custom search navigation failed".into());
    }
    settings_probe(w, 1)?;
    settings_probe(w, 12)?;
    if active() != Some(Google) {
        return Err("Google reset failed".into());
    }
    settings_probe(w, 17)
}

fn verify_default_browser(w: WindowId) -> Result<(), String> {
    for action in 23..=25 {
        settings_probe(w, action)?;
        let start = Instant::now();
        let settings = loop {
            let model = update_view(w)?.settings;
            if !model.default_browser.busy {
                break model;
            }
            if start.elapsed() > Duration::from_secs(3) {
                return Err("browser request timed out".into());
            }
        };
        match action {
            23 => settings_probe(w, 28)?,
            24 => {
                settings_probe(w, 22)?;
                if !settings.default_browser.error.is_empty() {
                    return Err("cancel reported as failure".into());
                }
            }
            _ => settings_probe(w, 26)?,
        }
    }
    settings_probe(w, 21)?;
    settings_probe(w, 27)?;
    settings_probe(w, 29)
}

fn verify_address_actions(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    super::ss_rust_on_menu_theme(0);
    settings_probe(w, 30)?;
    let cleaned = format!("{}/cookie-read?v=abc&t=42", env.origin_a);
    let raw = format!("{}/cookie-read?v=abc&si=junk&t=42", env.origin_a);
    let input = super::to_cstring_lossy(&raw);
    let original = format!("{}/cookie-read?before=go", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(w, Some(&original))).unwrap_or_default(),
    );
    wait_until_loaded(w, 4000);
    let tab = active_tab_of(w)?;
    if eval_js(w, tab, "location.href") != original {
        return Err(format!("initial address navigation failed: {original}"));
    }
    settings_probe_value(w, 42, &input)?;
    if eval_js(w, tab, "location.href") != original {
        return Err("Leaving Go submitted the pending address".into());
    }
    for (probe, target) in [
        (43, format!("{}/cookie-read?key=space", env.origin_a)),
        (44, format!("{}/cookie-read?key=return", env.origin_a)),
        (31, raw.clone()),
    ] {
        settings_probe_value(w, probe, &super::to_cstring_lossy(&target))?;
        wait_until_loaded(w, 5000);
        if active_tab_of(w)? != tab || eval_js(w, tab, "location.href") != target {
            return Err(format!("Go probe {probe} failed to navigate to {target}"));
        }
    }
    settings_probe_value(w, 32, &input)?;
    // SAFETY: Read the isolated smoke pasteboard on the main thread.
    let copied =
        take_owned_cstring(unsafe { ss_macos_read_pasteboard_string(env.pb_cstr.as_ptr()) });
    let vm = update_view(w)?;
    if copied.as_deref() != Some(cleaned.as_str())
        || vm.address_text != raw
        || eval_js(w, tab, "location.href") != raw
        || vm.status_notice.is_none_or(|n| {
            n.tone != StatusTone::Success || n.message != format!("URLをコピーしました: {cleaned}")
        })
    {
        return Err("Copy failed or changed the active page".into());
    }
    capture_png(w, env, "sumi-url-copy.png")?;
    execute_effects(with_controller_mut(|c| c.clear_window_notice(w)).unwrap_or_default());
    Ok(())
}

fn wait_for_share_record(
    w: WindowId,
    env: &SmokeEnv,
    expected_count: usize,
    expected_toast: &str,
) -> Result<serde_json::Value, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(6) {
        pump_ms(30);
        let vm = update_view(w)?;
        let record = env
            .origin_a_shares
            .lock()
            .ok()
            .and_then(|list| list.get(expected_count - 1).cloned());
        if let Some(rec) = record
            && vm
                .status_notice
                .is_some_and(|n| n.tone == StatusTone::Success && n.message == expected_toast)
        {
            return Ok(rec);
        }
    }
    Err(format!(
        "URL share timeout waiting for record #{expected_count} and toast '{expected_toast}'"
    ))
}

fn capture_url_share_matrix(
    w: WindowId,
    env: &mut SmokeEnv,
    prefix: &str,
    scroll_share_card: bool,
) -> Result<(), String> {
    for (theme_code, name) in [(0, "sumi"), (1, "yuki")] {
        super::ss_rust_on_menu_theme(theme_code);
        for (width, height, suffix) in [
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT, "1280x800"),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, "800x560"),
        ] {
            // SAFETY: Main-thread resize of background smoke window.
            unsafe {
                ss_macos_window_set_content_size(w.0, width, height);
            }
            sync_window_ui_now(w);
            verify_chrome(w, width, height, false)?;
            if scroll_share_card {
                settings_probe(w, 53)?;
            }
            capture_png(w, env, &format!("{name}-{prefix}-{suffix}.png"))?;
        }
    }
    Ok(())
}

fn verify_url_share_deliveries(
    w: WindowId,
    env: &mut SmokeEnv,
    share_tab: TabId,
    cleaned_page: &str,
) -> Result<(), String> {
    const SHARE_MENU_TITLE: &str = "リンクを共有先へ送信";
    super::ss_rust_on_menu_theme(0);
    // SAFETY: Main-thread resize back to default smoke dimensions.
    unsafe {
        ss_macos_window_set_content_size(w.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    sync_window_ui_now(w);
    let _ = eval_js(
        w,
        share_tab,
        "window.getSelection().selectAllChildren(document.getElementById('body-copy')); 'ok'",
    );
    settings_probe(w, 52)?;
    let page_rec = wait_for_share_record(w, env, 1, &format!("URLを送信しました: {cleaned_page}"))?;
    let page_body = &page_rec["body"];
    if page_rec["target"] != "/api/inbox?from=smoke"
        || page_body["source"] != "page"
        || page_body["url"] != cleaned_page
        || page_body["title"] != "Starstream Share Article"
        || !page_body["selection"]
            .as_str()
            .is_some_and(|s| s.contains("First paragraph"))
        || !page_body["excerpt"]
            .as_str()
            .is_some_and(|s| s.contains("First paragraph with extra spaces and useful notes."))
    {
        return Err(format!("unexpected page share payload: {page_rec}"));
    }
    capture_png(w, env, "sumi-url-share-toast-1280x800.png")?;
    execute_effects(with_controller_mut(|c| c.clear_window_notice(w)).unwrap_or_default());

    let link_menu = dispatch_webview_right_click_and_inspect_menu(
        w,
        share_tab,
        "document.getElementById('share-link')",
        true,
        Some(SHARE_MENU_TITLE),
    )?;
    let titles = link_menu["titles"].as_array().ok_or("missing titles")?;
    let stack_pos = titles
        .iter()
        .position(|t| t == "タブスタックで開く")
        .ok_or("missing tab stack menu item")?;
    if titles
        .get(stack_pos + 1)
        .and_then(serde_json::Value::as_str)
        != Some(SHARE_MENU_TITLE)
    {
        return Err(format!(
            "share menu item not directly below tab stack item: {link_menu}"
        ));
    }
    let cleaned_link = "https://youtube.com/watch?v=share123&t=42";
    let link_rec = wait_for_share_record(w, env, 2, &format!("URLを送信しました: {cleaned_link}"))?;
    let link_body = &link_rec["body"];
    if link_rec["target"] != "/api/inbox?from=smoke"
        || link_body["source"] != "link"
        || link_body["url"] != cleaned_link
        || link_body["title"] != "Watch Demo Video"
        || !link_body["excerpt"].is_null()
    {
        return Err(format!("unexpected link share payload: {link_rec}"));
    }
    execute_effects(with_controller_mut(|c| c.clear_window_notice(w)).unwrap_or_default());
    Ok(())
}

fn verify_url_share(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    const SHARE_MENU_TITLE: &str = "リンクを共有先へ送信";
    if let Ok(mut list) = env.origin_a_shares.lock() {
        list.clear();
    }
    super::ss_rust_on_menu_theme(0);
    // Unset by default: toolbar share button hidden and link menu omits share item.
    settings_probe(w, 50)?;
    let raw_page = format!("{}/share-test?utm_source=smoke&keep=1", env.origin_a);
    let cleaned_page = format!("{}/share-test?keep=1", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.open_new_tab(w, Some(&raw_page))).unwrap_or_default(),
    );
    wait_until_loaded(w, 4000);
    let share_tab = active_tab_of(w)?;
    let unset_menu = dispatch_webview_right_click_and_inspect_menu(
        w,
        share_tab,
        "document.getElementById('share-link')",
        true,
        None,
    )?;
    if unset_menu["titles"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|t| t == SHARE_MENU_TITLE))
    {
        return Err(format!(
            "share menu item must be hidden when endpoint unset: {unset_menu}"
        ));
    }

    // Open settings, verify invalid endpoint rejection, then save valid endpoint with path+query.
    settings_probe(w, 1)?;
    settings_probe(w, 53)?;
    settings_probe_value(w, 55, c"https://user@example.com/api/inbox")?;
    let endpoint = format!("{}/api/inbox?from=smoke", env.origin_a);
    settings_probe_value(w, 54, &super::to_cstring_lossy(&endpoint))?;
    capture_url_share_matrix(w, env, "settings-url-share", true)?;
    settings_probe(w, 2)?;

    // Blank tab: share button visible but disabled, key view loop stays valid.
    execute_effects(with_controller_mut(|c| c.open_new_tab(w, None)).unwrap_or_default());
    let blank_tab = active_tab_of(w)?;
    settings_probe(w, 51)?;
    verify_chrome(w, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, false)?;
    execute_effects(with_controller_mut(|c| c.close_tab(w, blank_tab)).unwrap_or_default());
    execute_effects(with_controller_mut(|c| c.select_tab(w, share_tab)).unwrap_or_default());

    capture_url_share_matrix(w, env, "url-share-toolbar", false)?;
    verify_url_share_deliveries(w, env, share_tab, &cleaned_page)?;

    // Clear endpoint and confirm toolbar button and link menu hide again.
    settings_probe(w, 1)?;
    settings_probe(w, 53)?;
    settings_probe(w, 56)?;
    settings_probe(w, 2)?;
    settings_probe(w, 50)?;
    // SAFETY: Main-thread resize to minimum window to verify 316px width restoration.
    unsafe {
        ss_macos_window_set_content_size(w.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    sync_window_ui_now(w);
    verify_chrome(w, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, false)?;
    let cleared_menu = dispatch_webview_right_click_and_inspect_menu(
        w,
        share_tab,
        "document.getElementById('share-link')",
        true,
        None,
    )?;
    if cleared_menu["titles"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|t| t == SHARE_MENU_TITLE))
    {
        return Err(format!(
            "share menu item remained visible after clearing endpoint: {cleared_menu}"
        ));
    }
    execute_effects(with_controller_mut(|c| c.close_tab(w, share_tab)).unwrap_or_default());
    // SAFETY: Restore default dimensions for subsequent smoke phases.
    unsafe {
        ss_macos_window_set_content_size(w.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    sync_window_ui_now(w);
    Ok(())
}

fn wait_clean(w: WindowId, revision: u64, count: usize) -> Result<(), String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(7) {
        let clean = update_view(w)?.settings.clean;
        if clean.sync_failed {
            return Err(clean.sync_status);
        }
        if clean.sync_status == format!("同期済み（リビジョン {revision}）")
            && clean.clean_rules.len() == count
        {
            return Ok(());
        }
    }
    Err(format!("URL sync timeout at revision {revision}"))
}

fn verify_clean_settings(w: WindowId, env: &SmokeEnv) -> Result<(), String> {
    settings_probe_value(w, 35, &super::to_cstring_lossy(&env.origin_a))?;
    wait_clean(w, 1, 6)?;
    settings_probe(w, 37)?;
    wait_clean(w, 2, 7)?;
    settings_probe(w, 38)?;
    wait_clean(w, 3, 7)?;
    settings_probe_value(w, 41, c"https://example.com/?keep=2")?;
    settings_probe(w, 39)?;
    wait_clean(w, 4, 7)?;
    settings_probe_value(w, 41, c"https://example.com/?secret=1&keep=2")?;
    settings_probe(w, 39)?;
    wait_clean(w, 5, 7)?;
    settings_probe(w, 40)?;
    wait_clean(w, 6, 6)?;
    settings_probe(w, 36)?;
    wait_clean(w, 7, 6)?;
    settings_probe(w, 35)?;
    if !update_view(w)?.settings.clean.sync_url.is_empty() {
        return Err("URL sync still connected".into());
    }
    Ok(())
}

fn capture_settings_cards(
    w: WindowId,
    env: &mut SmokeEnv,
    name: &str,
    suffix: &str,
) -> Result<(), String> {
    settings_probe(w, 17)?;
    capture_png(w, env, &format!("{name}-settings-{suffix}.png"))?;
    settings_probe(w, 22)?;
    capture_png(
        w,
        env,
        &format!("{name}-settings-default-browser-{suffix}.png"),
    )?;
    settings_probe(w, 18)?;
    capture_png(w, env, &format!("{name}-settings-bitwarden-{suffix}.png"))?;
    for (probe, section) in [(33, "rules"), (34, "form")] {
        settings_probe(w, probe)?;
        capture_png(
            w,
            env,
            &format!("{name}-settings-url-{section}-{suffix}.png"),
        )?;
    }
    Ok(())
}

fn settings_matrix(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let windows = with_controller(AppController::open_window_ids).unwrap_or_default();
    if windows.len() < 2 {
        return Err("missing second update window".into());
    }
    for id in windows {
        settings_probe(id, 0)?;
    }
    settings_probe(w, 20)?;
    for (i, name) in ["sumi", "yuki"].into_iter().enumerate() {
        if i == 0 {
            super::ss_rust_on_menu_theme(0);
            settings_probe(w, 1)?;
        } else {
            settings_probe(w, 5)?;
        }
        let vm = update_view(w)?;
        if vm.theme_mode != name
            || !vm.settings.status.contains("v9.9.0")
            || vm
                .settings
                .release
                .is_none_or(|r| r.notes.text != "変更点\n• タブの復元を改善しました")
        {
            return Err("settings release projection failed".into());
        }
        settings_probe(w, 9)?;
        for (width, height, suffix) in [
            (1280., 800., "update-ready-1280x800"),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, "min-800x560"),
        ] {
            // SAFETY: Main-thread resizing of the existing smoke window.
            unsafe {
                ss_macos_window_set_content_size(w.0, width, height);
            }
            sync_window_ui_now(w);
            verify_chrome(w, width, height, false)?;
            capture_settings_cards(w, env, name, suffix)?;
        }
    }
    verify_clean_settings(w, env)?;
    verify_default_browser(w)?;
    // The matrix ends at the minimum window size with Settings open.
    execute_effects(
        with_controller_mut(|c| c.open_overlay(w, ActiveOverlay::WorkspaceSheet))
            .unwrap_or_default(),
    );
    if update_view(w)?.active_overlay != "workspace_sheet" {
        return Err("workspace sheet did not open over settings".into());
    }
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(w)).unwrap_or_default());
    let vm = update_view(w)?;
    if !vm.settings_open || vm.active_overlay != "none" {
        return Err("workspace sheet did not return to settings".into());
    }
    verify_chrome(w, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, false)?;
    verify_search_settings(w, env)?;
    settings_probe(w, 6)?;
    if update_view(w)?.workspace_name != "Settings Probe" {
        return Err("settings rename failed".into());
    }
    let active = update_view(w)?.active_tab_id;
    for action in [2, 10, 3, 4] {
        settings_probe(w, action)?;
        settings_probe(w, 8)?;
        let vm = update_view(w)?;
        if vm.settings_open || (vm.active_tab_id != active) != (action == 4) {
            return Err("settings tab transition failed".into());
        }
        verify_chrome(w, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, false)?;
        settings_probe(w, 1)?;
    }
    settings_probe(w, 11)?;
    settings_probe(w, 8)?;
    let tab = active_tab_of(w)?;
    invoke_tab_menu_item(w, tab, "新しいタブスタックを作成")?;
    let stack = update_view(w)?
        .stacks
        .into_iter()
        .find(|s| s.contains_active_tab)
        .ok_or("missing stack")?;
    settings_probe(w, 1)?;
    invoke_stack_menu_item(w, &stack.id, "スタック内に新規タブを開く")?;
    settings_probe(w, 8)?;
    if active_tab_of(w)? == tab || update_view(w)?.settings_open {
        return Err("new stack tab failed".into());
    }
    settings_probe(w, 1)
}

fn verify_updated_two_stage_bundle(
    app_bundle: &Path,
    exe: &Path,
    runtime_dir: &Path,
    old_ver_dir: &Path,
    original_launcher: &[u8],
    cdhash_before: &str,
    marker: &Path,
) -> Result<(), String> {
    for _ in 0..100 {
        pump_ms(50);
        if let Some(pid) = fs::read_to_string(marker)
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
        {
            // SAFETY: Only checks whether the PID recorded by the temporary fixture has exited.
            if !unsafe { ss_macos_pid_is_alive(pid) } {
                break;
            }
        }
    }
    let pid = fs::read_to_string(marker)
        .map_err(|e| e.to_string())?
        .parse::<i32>()
        .map_err(|e| e.to_string())?;
    let ver_out = Command::new(exe)
        .arg("--version")
        .env(crate::runtime_loader::RUNTIME_DIR_ENV, runtime_dir)
        .output()
        .map_err(|e| format!("run updated --version failed: {e}"))?;
    // SAFETY: Read-only liveness query for the signed fixture.
    if unsafe { ss_macos_pid_is_alive(pid) }
        || !ver_out.status.success()
        || ver_out.stdout != b"starstream-browser 9.9.0\n"
    {
        return Err(format!(
            "updated core launch failed: status={} stdout={:?} stderr={:?}",
            ver_out.status,
            String::from_utf8_lossy(&ver_out.stdout),
            String::from_utf8_lossy(&ver_out.stderr),
        ));
    }

    let cdhash_after = extract_cdhash(app_bundle)?;
    let launcher_after = fs::read(exe).map_err(|e| e.to_string())?;
    if cdhash_after != cdhash_before || launcher_after != original_launcher {
        return Err(format!(
            "Starstream.app was modified during update: cdhash {cdhash_before} -> {cdhash_after}"
        ));
    }
    let bundle_str = app_bundle.to_str().ok_or("non-UTF-8 app_bundle")?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", bundle_str],
    )?;
    if old_ver_dir.exists() {
        return Err("obsolete external runtime version was not cleaned up".into());
    }
    Ok(())
}

fn phase_update(w: WindowId, env: &mut SmokeEnv) -> Result<usize, String> {
    let root = env.temp_dir.join("update");
    let runtime_dir = root.join("runtime");
    let old_ver_dir = runtime_dir
        .join(crate::runtime_loader::VERSIONS_DIR_NAME)
        .join("0.1.0");
    crate::runtime_loader::ensure_secure_dir(&runtime_dir).map_err(|e| e.to_string())?;
    crate::runtime_loader::ensure_secure_dir(
        &runtime_dir.join(crate::runtime_loader::VERSIONS_DIR_NAME),
    )
    .map_err(|e| e.to_string())?;
    crate::runtime_loader::ensure_secure_dir(&old_ver_dir).map_err(|e| e.to_string())?;
    fs::write(
        old_ver_dir.join(crate::runtime_loader::CORE_DYLIB_NAME),
        b"obsolete-core",
    )
    .map_err(|e| e.to_string())?;

    let (app_bundle, exe, _) = prepare_packaged_bundle_and_bare_binary(&root)?;
    let original_launcher = fs::read(&exe).map_err(|e| e.to_string())?;
    let cdhash_before = extract_cdhash(&app_bundle)?;
    let marker = root.join("restarted");
    let corrupt = Arc::new(AtomicBool::new(true));
    let server = update_server(
        signed_core_fixture(&root.join("fixture"))?,
        Arc::clone(&corrupt),
    )?;
    super::PROBE_UPDATE.set(Some(super::ProbeUpdate {
        base: format!("{}/miyabisun/starstream-browser", server.base_url),
        exe: exe.clone(),
        marker: marker.clone(),
        runtime_dir: runtime_dir.clone(),
    }));
    execute_effects(
        with_controller_mut(|c| c.create_and_open_workspace(w, "Update", None)).unwrap_or_default(),
    );
    if let Some(id) = with_controller(|c| {
        c.persisted()
            .registry
            .workspaces()
            .iter()
            .find(|ws| ws.name() == "Update")
            .map(crate::workspace::Workspace::id)
    })
    .flatten()
    {
        env.created_workspaces.push(id);
    }
    execute_effects(with_controller_mut(|c| c.open_new_tab(w, None)).unwrap_or_default());
    execute_effects(with_controller_mut(|c| c.open_new_tab(w, None)).unwrap_or_default());
    super::start_update(false);
    update_view(w)?;
    verify_address_actions(w, env)?;
    verify_url_share(w, env)?;
    settings_matrix(w, env)?;
    settings_probe(w, 7)?;
    if update_view(w)?.settings.error != crate::updater::UpdaterError::ChecksumMismatch.message()
        || fs::read(&exe).map_err(|e| e.to_string())? != original_launcher
        || runtime_dir
            .join(crate::runtime_loader::MANIFEST_FILENAME)
            .exists()
    {
        return Err("corrupted release not rejected".into());
    }
    corrupt.store(false, Ordering::SeqCst);
    settings_probe(w, 7)?;
    let vm = update_view(w)?;
    super::PROBE_UPDATE.set(None);
    let mut child = super::PROBE_CHILD
        .take()
        .ok_or_else(|| format!("update failed: {}", vm.settings.error))?;
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("helper failed".into());
    }
    verify_updated_two_stage_bundle(
        &app_bundle,
        &exe,
        &runtime_dir,
        &old_ver_dir,
        &original_launcher,
        &cdhash_before,
        &marker,
    )?;
    let hits = server.observed_paths.lock().map_err(|e| e.to_string())?;
    Ok(hits
        .iter()
        .filter(|p| p.contains("/api/") || p.contains("api.github.com"))
        .count())
}

struct FormUploadFixtures {
    alpha: PathBuf,
    beta: PathBuf,
    gamma: PathBuf,
    nested_dir: PathBuf,
}

impl FormUploadFixtures {
    fn create(root: &Path) -> Result<Self, String> {
        let dir = root.join("form-upload-fixtures");
        let nested_dir = dir.join("nested-dir");
        let sub_dir = nested_dir.join("sub");
        fs::create_dir_all(&sub_dir).map_err(|e| format!("create fixture dirs failed: {e}"))?;
        let alpha = dir.join("alpha.txt");
        let beta = dir.join("beta.txt");
        let gamma = dir.join("gamma.txt");
        fs::write(&alpha, "alpha-payload-28").map_err(|e| e.to_string())?;
        fs::write(&beta, "beta-payload-28").map_err(|e| e.to_string())?;
        fs::write(&gamma, "gamma-payload-28").map_err(|e| e.to_string())?;
        fs::write(nested_dir.join("root.txt"), "dir-root-28").map_err(|e| e.to_string())?;
        fs::write(sub_dir.join("leaf.txt"), "dir-leaf-28").map_err(|e| e.to_string())?;
        Ok(Self {
            alpha,
            beta,
            gamma,
            nested_dir,
        })
    }
}

fn form_element_point(win: WindowId, tab: Option<TabId>, expr: &str) -> Result<(f64, f64), String> {
    let raw = eval_js(win, tab, expr);
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid element point json ({raw}): {e}"))?;
    let x = val["x"].as_f64().ok_or("missing x in element point")?;
    let y = val["y"].as_f64().ok_or("missing y in element point")?;
    Ok((x, y))
}

fn set_smoke_open_panel_paths(paths: Option<&[&Path]>) -> Result<(), String> {
    let json_c = match paths {
        Some(list) => {
            let strs: Vec<String> = list
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let json = serde_json::to_string(&strs).map_err(|e| e.to_string())?;
            Some(CString::new(json).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    // SAFETY: Main thread smoke configuration for NSOpenPanel mock responses.
    unsafe {
        super::ss_macos_set_open_panel_paths_json(
            json_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        );
    }
    Ok(())
}

fn click_form_point(win: WindowId, tab: Option<TabId>, x: f64, y: f64) -> Result<(), String> {
    let tab_c = tab
        .map(|id| CString::new(id.to_string()))
        .transpose()
        .map_err(|e| e.to_string())?;
    // SAFETY: Main thread synthetic click inside background smoke WebView.
    let ok = unsafe {
        super::ss_macos_webview_click_point(
            win.0,
            tab_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            x,
            y,
        )
    };
    if !ok {
        return Err(format!("click at ({x}, {y}) failed"));
    }
    Ok(())
}

fn drop_paths_at_point(
    win: WindowId,
    tab: TabId,
    x: f64,
    y: f64,
    paths: &[&Path],
) -> Result<bool, String> {
    let tab_c = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
    let strs: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let json = serde_json::to_string(&strs).map_err(|e| e.to_string())?;
    let json_c = CString::new(json).map_err(|e| e.to_string())?;
    // SAFETY: Main thread synthetic Finder-style file URL drag-and-drop onto WebView.
    Ok(unsafe {
        super::ss_macos_smoke_drop_file_urls(win.0, tab_c.as_ptr(), x, y, json_c.as_ptr(), true)
    })
}

fn wait_for_upload_ready(
    win: WindowId,
    tab: Option<TabId>,
    expr: &str,
) -> Result<serde_json::Value, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        pump_ms(40);
        let raw = eval_js(win, tab, expr);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && val["ready"].as_bool() == Some(true)
        {
            return Ok(val);
        }
    }
    let last = eval_js(win, tab, expr);
    Err(format!("timeout waiting for ready upload state: {last}"))
}

fn verify_open_panel_cases(
    win: WindowId,
    tab: TabId,
    fixtures: &FormUploadFixtures,
) -> Result<(bool, bool, bool, bool, bool), String> {
    let tab_c = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: Main thread query of registeredDraggedTypes and open-panel smoke state reset.
    let has_drag_types = unsafe {
        super::ss_macos_reset_open_panel_smoke_state();
        super::ss_macos_webview_has_file_drag_types(win.0, tab_c.as_ptr())
    };
    if !has_drag_types {
        return Err("SSWebView missing file URL or file promise dragged types".into());
    }

    set_smoke_open_panel_paths(Some(&[&fixtures.alpha]))?;
    let (sx, sy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('single-file'))",
    )?;
    click_form_point(win, Some(tab), sx, sy)?;
    let single = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['single-file'])",
    )?;
    // SAFETY: Main thread read of open-panel smoke counters.
    let single_ok = single["files"].as_array().is_some_and(|arr| {
        arr.len() == 1
            && arr[0]["name"].as_str() == Some("alpha.txt")
            && arr[0]["text"].as_str() == Some("alpha-payload-28")
    }) && unsafe {
        super::ss_macos_open_panel_call_count() == 1
            && !super::ss_macos_open_panel_last_allows_multiple()
            && !super::ss_macos_open_panel_last_allows_directories()
    };

    set_smoke_open_panel_paths(Some(&[&fixtures.alpha, &fixtures.beta]))?;
    let (mx, my) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('multi-file'))",
    )?;
    click_form_point(win, Some(tab), mx, my)?;
    let multi = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['multi-file'])",
    )?;
    // SAFETY: Main thread read of open-panel smoke counters.
    let multi_ok = multi["files"].as_array().is_some_and(|arr| {
        arr.len() == 2
            && arr.iter().any(|f| {
                f["name"].as_str() == Some("alpha.txt")
                    && f["text"].as_str() == Some("alpha-payload-28")
            })
            && arr.iter().any(|f| {
                f["name"].as_str() == Some("beta.txt")
                    && f["text"].as_str() == Some("beta-payload-28")
            })
    }) && unsafe {
        super::ss_macos_open_panel_call_count() == 2
            && super::ss_macos_open_panel_last_allows_multiple()
    };

    set_smoke_open_panel_paths(Some(&[&fixtures.nested_dir]))?;
    let (dx, dy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('dir-file'))",
    )?;
    click_form_point(win, Some(tab), dx, dy)?;
    let dir = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['dir-file'])",
    )?;
    // SAFETY: Main thread read of open-panel smoke counters.
    let dir_ok = dir["files"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["rel"].as_str() == Some("nested-dir/root.txt")
                && f["text"].as_str() == Some("dir-root-28")
        }) && arr.iter().any(|f| {
            f["rel"].as_str() == Some("nested-dir/sub/leaf.txt")
                && f["text"].as_str() == Some("dir-leaf-28")
        })
    }) && unsafe {
        super::ss_macos_open_panel_call_count() == 3
            && super::ss_macos_open_panel_last_allows_directories()
    };

    set_smoke_open_panel_paths(None)?;
    click_form_point(win, Some(tab), sx, sy)?;
    let cancel_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < cancel_deadline {
        pump_ms(30);
        // SAFETY: Main thread read of open-panel smoke counter.
        if unsafe { super::ss_macos_open_panel_call_count() } >= 4 {
            break;
        }
    }
    pump_ms(80);
    // SAFETY: Main thread read of open-panel smoke counter.
    let cancel_ok = unsafe { super::ss_macos_open_panel_call_count() == 4 }
        && eval_js(win, Some(tab), "document.title") == "Starstream Form Upload";

    let popup_ok = verify_open_panel_in_popup(win, tab, fixtures)?;
    Ok((single_ok, multi_ok, dir_ok, cancel_ok, popup_ok))
}

fn verify_open_panel_in_popup(
    win: WindowId,
    tab: TabId,
    fixtures: &FormUploadFixtures,
) -> Result<bool, String> {
    set_smoke_open_panel_paths(Some(&[&fixtures.gamma]))?;
    let (bx, by) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('open-popup-btn'))",
    )?;
    click_form_point(win, Some(tab), bx, by)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        pump_ms(40);
        // SAFETY: Main thread read of open popup window count.
        if unsafe { super::ss_macos_popup_count(win.0) } >= 1
            && eval_js(win, None, "Boolean(document.getElementById('popup-file'))") == "true"
        {
            break;
        }
    }
    let (px, py) = form_element_point(win, None, "JSON.stringify(window.__popupElPoint())")?;
    click_form_point(win, None, px, py)?;
    let popup_res = wait_for_upload_ready(win, None, "JSON.stringify(window.__popupFileResult)")?;
    // SAFETY: Main thread read of open-panel smoke counter and popup teardown.
    let ok = popup_res["files"].as_array().is_some_and(|arr| {
        arr.len() == 1
            && arr[0]["name"].as_str() == Some("gamma.txt")
            && arr[0]["text"].as_str() == Some("gamma-payload-28")
    }) && unsafe { super::ss_macos_open_panel_call_count() == 5 };
    // SAFETY: Close temporary popup window on the main thread.
    unsafe {
        super::ss_macos_close_first_popup(win.0);
    }
    pump_ms(100);
    // SAFETY: Verify popup window closed cleanly.
    if unsafe { super::ss_macos_popup_count(win.0) } != 0 {
        return Err("form upload popup failed to close cleanly".into());
    }
    Ok(ok)
}

fn verify_drop_single_and_post(
    win: WindowId,
    tab: TabId,
    fixtures: &FormUploadFixtures,
    env: &SmokeEnv,
) -> Result<bool, String> {
    let (sx, sy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('single-file'))",
    )?;
    if !drop_paths_at_point(win, tab, sx, sy, &[&fixtures.alpha])? {
        return Ok(false);
    }
    let single = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['single-file'])",
    )?;
    let input_ok = single["changeCount"].as_u64() == Some(1)
        && single["files"].as_array().is_some_and(|arr| {
            arr.len() == 1
                && arr[0]["name"].as_str() == Some("alpha.txt")
                && arr[0]["text"].as_str() == Some("alpha-payload-28")
        });
    if !input_ok {
        return Ok(false);
    }
    if let Ok(mut slot) = env.origin_a_last_upload.lock() {
        *slot = None;
    }
    let _ = eval_js(
        win,
        Some(tab),
        "document.getElementById('upload-form').submit(); 'ok'",
    );
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut post_ok = false;
    while Instant::now() < deadline {
        pump_ms(40);
        if let Ok(slot) = env.origin_a_last_upload.lock()
            && let Some((ctype, bytes)) = slot.as_ref()
        {
            post_ok = ctype
                .to_ascii_lowercase()
                .starts_with("multipart/form-data")
                && bytes.windows(b"alpha.txt".len()).any(|w| w == b"alpha.txt")
                && bytes
                    .windows(b"alpha-payload-28".len())
                    .any(|w| w == b"alpha-payload-28");
            break;
        }
    }
    Ok(post_ok)
}

fn verify_drop_label_multi_dir_zone(
    win: WindowId,
    tab: TabId,
    fixtures: &FormUploadFixtures,
) -> Result<(bool, bool, bool, bool), String> {
    let (lx, ly) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('hidden-file-label'))",
    )?;
    let _ = drop_paths_at_point(win, tab, lx, ly, &[&fixtures.beta])?;
    let hidden = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['hidden-file'])",
    )?;
    let label_ok = hidden["inputCount"].as_u64().unwrap_or(0) >= 1
        && hidden["changeCount"].as_u64().unwrap_or(0) >= 1
        && hidden["files"].as_array().is_some_and(|arr| {
            arr.len() == 1
                && arr[0]["name"].as_str() == Some("beta.txt")
                && arr[0]["text"].as_str() == Some("beta-payload-28")
        });

    let (sx, sy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('single-file'))",
    )?;
    let _ = eval_js(
        win,
        Some(tab),
        "window.__uploadLog['single-file'].ready = false; 'ok'",
    );
    let _ = drop_paths_at_point(win, tab, sx, sy, &[&fixtures.gamma, &fixtures.beta])?;
    let multi_to_single = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['single-file'])",
    )?;
    let multi_first_ok = multi_to_single["files"].as_array().is_some_and(|arr| {
        arr.len() == 1
            && arr[0]["name"].as_str() == Some("gamma.txt")
            && arr[0]["text"].as_str() == Some("gamma-payload-28")
    });

    let (dx, dy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('dir-file'))",
    )?;
    let _ = drop_paths_at_point(win, tab, dx, dy, &[&fixtures.nested_dir])?;
    let dir = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['dir-file'])",
    )?;
    let dir_ok = dir["files"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["rel"].as_str() == Some("nested-dir/root.txt")
                && f["text"].as_str() == Some("dir-root-28")
        }) && arr.iter().any(|f| {
            f["rel"].as_str() == Some("nested-dir/sub/leaf.txt")
                && f["text"].as_str() == Some("dir-leaf-28")
        })
    });

    let (zx, zy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('custom-dropzone'))",
    )?;
    let _ = drop_paths_at_point(win, tab, zx, zy, &[&fixtures.alpha, &fixtures.beta])?;
    let dz = wait_for_upload_ready(win, Some(tab), "JSON.stringify(window.__dropzone)")?;
    let dz_ok = dz["dropCount"].as_u64() == Some(1)
        && dz["files"].as_array().is_some_and(|arr| {
            arr.len() == 2
                && arr.iter().any(|f| {
                    f["name"].as_str() == Some("alpha.txt")
                        && f["text"].as_str() == Some("alpha-payload-28")
                })
                && arr.iter().any(|f| {
                    f["name"].as_str() == Some("beta.txt")
                        && f["text"].as_str() == Some("beta-payload-28")
                })
        });
    Ok((label_ok, multi_first_ok, dir_ok, dz_ok))
}

fn verify_drop_promise_popover_and_bg(
    win: WindowId,
    tab: TabId,
    fixtures: &FormUploadFixtures,
    expected_url: &str,
) -> Result<(bool, bool, bool), String> {
    let tab_c = CString::new(tab.to_string()).map_err(|e| e.to_string())?;
    let (sx, sy) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('single-file'))",
    )?;
    let _ = eval_js(
        win,
        Some(tab),
        "window.__uploadLog['single-file'].ready = false; 'ok'",
    );
    let name_c = CString::new("promised-note.txt").map_err(|e| e.to_string())?;
    let body_c = CString::new("promised-payload-28").map_err(|e| e.to_string())?;
    // SAFETY: Main thread synthetic NSFilePromiseProvider drop onto WebView.
    let promise_dispatched = unsafe {
        super::ss_macos_smoke_drop_file_promise(
            win.0,
            tab_c.as_ptr(),
            sx,
            sy,
            name_c.as_ptr(),
            body_c.as_ptr(),
        )
    };
    let promise_res = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['single-file'])",
    )?;
    let promise_ok = promise_dispatched
        && promise_res["files"].as_array().is_some_and(|arr| {
            arr.len() == 1
                && arr[0]["name"].as_str() == Some("promised-note.txt")
                && arr[0]["text"].as_str() == Some("promised-payload-28")
        });

    execute_effects(
        with_controller_mut(|c| c.open_overlay(win, ActiveOverlay::WorkspaceSheet))
            .unwrap_or_default(),
    );
    pump_ms(60);
    // SAFETY: Main thread query of overlay backdrop visibility.
    let modal_blocked = !unsafe { super::ss_macos_smoke_overlay_backdrop_is_hidden(win.0) }
        && !drop_paths_at_point(win, tab, sx, sy, &[&fixtures.beta])?
        && !unsafe { super::ss_macos_smoke_overlay_backdrop_is_hidden(win.0) };
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win)).unwrap_or_default());
    pump_ms(60);

    execute_effects(
        with_controller_mut(|c| c.open_overlay(win, ActiveOverlay::VaultCandidatePopover))
            .unwrap_or_default(),
    );
    pump_ms(60);
    // SAFETY: Main thread query of overlay backdrop visibility.
    let popover_visible_before =
        !unsafe { super::ss_macos_smoke_overlay_backdrop_is_hidden(win.0) };
    let _ = eval_js(
        win,
        Some(tab),
        "window.__uploadLog['single-file'].ready = false; 'ok'",
    );
    let dropped_after_popover = drop_paths_at_point(win, tab, sx, sy, &[&fixtures.beta])?;
    let after_popover = wait_for_upload_ready(
        win,
        Some(tab),
        "JSON.stringify(window.__uploadLog['single-file'])",
    )?;
    // SAFETY: Main thread query of overlay backdrop visibility.
    let popover_hidden_after = unsafe { super::ss_macos_smoke_overlay_backdrop_is_hidden(win.0) };
    let popover_ok = modal_blocked
        && popover_visible_before
        && popover_hidden_after
        && dropped_after_popover
        && after_popover["files"].as_array().is_some_and(|arr| {
            arr.len() == 1
                && arr[0]["name"].as_str() == Some("beta.txt")
                && arr[0]["text"].as_str() == Some("beta-payload-28")
        });

    let (bx, by) = form_element_point(
        win,
        Some(tab),
        "JSON.stringify(window.__elPoint('plain-bg'))",
    )?;
    let _ = drop_paths_at_point(win, tab, bx, by, &[&fixtures.alpha])?;
    pump_ms(220);
    // SAFETY: Main thread read of live WKWebView URL.
    let live_url =
        take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(win.0, tab_c.as_ptr()) })
            .unwrap_or_default();
    let js_href = eval_js(win, Some(tab), "location.href");
    let bg_safe = live_url == expected_url
        && js_href == expected_url
        && !live_url.starts_with("file:")
        && !js_href.starts_with("file:");

    Ok((promise_ok, popover_ok, bg_safe))
}

fn verify_form_file_upload_and_drop(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<FormFileUploadDropMetrics, String> {
    let previous_tab = active_tab_of(win_work)?;
    let fixtures = FormUploadFixtures::create(&env.temp_dir)?;
    let form_url = format!("{}/form-upload", env.origin_a);

    execute_effects(
        with_controller_mut(|c| c.open_new_tab(win_work, Some(&form_url))).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let form_tab = active_tab_of(win_work)?;

    let (
        open_panel_single_file_matched,
        open_panel_multiple_files_matched,
        open_panel_directory_webkit_relative_path_matched,
        open_panel_cancel_handled_cleanly,
        open_panel_popup_window_matched,
    ) = verify_open_panel_cases(win_work, form_tab, &fixtures)?;

    // Reload clean form state before drag-and-drop verification.
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &form_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);

    let drop_single_file_and_multipart_post_matched =
        verify_drop_single_and_post(win_work, form_tab, &fixtures, env)?;
    let (
        drop_hidden_label_input_matched,
        drop_multi_files_onto_single_input_took_first,
        drop_directory_recursive_matched,
        drop_custom_html5_dropzone_matched,
    ) = verify_drop_label_multi_dir_zone(win_work, form_tab, &fixtures)?;
    let (
        drop_file_promise_materialized_and_loaded,
        drop_dismissed_non_modal_popover,
        drop_background_blocked_file_navigation,
    ) = verify_drop_promise_popover_and_bg(win_work, form_tab, &fixtures, &form_url)?;

    capture_png(win_work, env, "sumi-form-file-upload-and-drop.png")?;

    execute_effects(with_controller_mut(|c| c.close_tab(win_work, form_tab)).unwrap_or_default());
    execute_effects(
        with_controller_mut(|c| c.select_tab(win_work, previous_tab)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);

    let metrics = FormFileUploadDropMetrics {
        open_panel_core: OpenPanelCoreMetrics {
            single_file_matched: open_panel_single_file_matched,
            multiple_files_matched: open_panel_multiple_files_matched,
            directory_webkit_relative_path_matched:
                open_panel_directory_webkit_relative_path_matched,
        },
        open_panel_edge: OpenPanelEdgeMetrics {
            cancel_handled_cleanly: open_panel_cancel_handled_cleanly,
            popup_window_matched: open_panel_popup_window_matched,
        },
        file_drop_form: FileDropFormMetrics {
            single_file_and_multipart_post_matched: drop_single_file_and_multipart_post_matched,
            hidden_label_input_matched: drop_hidden_label_input_matched,
            multi_files_onto_single_input_took_first: drop_multi_files_onto_single_input_took_first,
        },
        file_drop_advanced: FileDropAdvancedMetrics {
            directory_recursive_matched: drop_directory_recursive_matched,
            custom_html5_dropzone_matched: drop_custom_html5_dropzone_matched,
            file_promise_materialized_and_loaded: drop_file_promise_materialized_and_loaded,
        },
        file_drop_boundary: FileDropBoundaryMetrics {
            dismissed_non_modal_popover: drop_dismissed_non_modal_popover,
            background_blocked_file_navigation: drop_background_blocked_file_navigation,
        },
    };
    if !(open_panel_single_file_matched
        && open_panel_multiple_files_matched
        && open_panel_directory_webkit_relative_path_matched
        && open_panel_cancel_handled_cleanly
        && open_panel_popup_window_matched
        && drop_single_file_and_multipart_post_matched
        && drop_hidden_label_input_matched
        && drop_multi_files_onto_single_input_took_first
        && drop_directory_recursive_matched
        && drop_custom_html5_dropzone_matched
        && drop_file_promise_materialized_and_loaded
        && drop_dismissed_non_modal_popover
        && drop_background_blocked_file_navigation)
    {
        return Err(format!(
            "form file upload/drop verification failed: {metrics:?}"
        ));
    }
    Ok(metrics)
}

fn run_on_bg_while_pumping<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let handle = thread::spawn(move || {
        let res = f();
        done_bg.store(true, Ordering::SeqCst);
        res
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done.load(Ordering::SeqCst) {
        if Instant::now() >= deadline {
            return Err("background MCP HTTP call timed out while pumping main loop".into());
        }
        pump_ms(15);
    }
    handle
        .join()
        .map_err(|_| "background MCP HTTP thread panicked".to_owned())?
}

fn build_mcp_smoke_vault_payload(
    portal_origin: &str,
    email: &str,
    master_password: &str,
) -> Result<SyncPayload, String> {
    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let master_key =
        derive_master_key(master_password, email, kdf).map_err(|e| format!("kdf: {e}"))?;
    let stretched = stretch_master_key(&master_key);
    let user_key = SymmetricKey::xaes256_gcm([0x51; 16], [0x62; 32]);
    let enc_user_key = encrypt_type2(&user_key.to_encoded_bytes(), &[0x04; 16], &stretched)
        .map_err(|e| e.to_string())?;
    let enc = |plain: &str, iv_byte: u8| -> Result<String, String> {
        encrypt_cose_type7_utf8(plain, &[iv_byte; 24], &user_key).map_err(|e| e.to_string())
    };
    let login_uri = format!("{portal_origin}/login");
    let folders = vec![
        SyncFolder {
            id: "f-ai".into(),
            name: Some(enc("AI", 0x41)?),
        },
        SyncFolder {
            id: "f-work".into(),
            name: Some(enc("Work", 0x42)?),
        },
    ];
    let ciphers = vec![
        SyncCipher {
            id: "cipher-ai".into(),
            cipher_type: 1,
            folder_id: Some("f-ai".into()),
            name: Some(enc("Portal AI Agent", 0x50)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("ai-agent@work.example", 0x51)?),
                password: Some(enc("Ai-Agent-Pass-99!", 0x52)?),
                totp: Some(enc(
                    "otpauth://totp/Portal:ai?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
                    0x53,
                )?),
                uris: Some(vec![SyncUri {
                    uri: Some(enc(&login_uri, 0x54)?),
                    match_mode: Some(3),
                }]),
            }),
        },
        SyncCipher {
            id: "cipher-work-mcp".into(),
            cipher_type: 1,
            folder_id: Some("f-work".into()),
            name: Some(enc("Portal Work Secret", 0x60)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("work-secret@work.example", 0x61)?),
                password: Some(enc("Work-Denied-Pass-77!", 0x62)?),
                totp: None,
                uris: Some(vec![SyncUri {
                    uri: Some(enc(&login_uri, 0x64)?),
                    match_mode: Some(3),
                }]),
            }),
        },
        SyncCipher {
            id: "cipher-uncat-mcp".into(),
            cipher_type: 1,
            folder_id: None,
            name: Some(enc("Portal Uncategorized", 0x70)?),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc("uncat@work.example", 0x71)?),
                password: Some(enc("Uncat-Denied-Pass-55!", 0x72)?),
                totp: None,
                uris: Some(vec![SyncUri {
                    uri: Some(enc(&login_uri, 0x74)?),
                    match_mode: Some(3),
                }]),
            }),
        },
    ];
    Ok(SyncPayload {
        profile: SyncProfile {
            id: Some("u-mcp-smoke".into()),
            email: email.to_owned(),
            key: Some(enc_user_key),
            private_key: None,
            account_keys: None,
            organizations: Vec::new(),
            kdf: Some(0),
            kdf_iterations: Some(2_000),
            kdf_memory: None,
            kdf_parallelism: None,
        },
        folders,
        ciphers,
    })
}

fn smoke_mcp_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .new_agent()
}

fn smoke_mcp_post(
    agent: &ureq::Agent,
    mcp_url: &str,
    session_id: Option<&str>,
    body: &serde_json::Value,
) -> Result<(u16, Option<String>, String), String> {
    let mut req = agent
        .post(mcp_url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json");
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }
    let mut resp = req
        .send_json(body)
        .map_err(|e| format!("MCP POST failed: {e}"))?;
    let status = resp.status().as_u16();
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("MCP POST body read failed: {e}"))?;
    Ok((status, sid, text))
}

fn smoke_mcp_tool(
    agent: &ureq::Agent,
    mcp_url: &str,
    session_id: &str,
    id: u64,
    name: &str,
    args: &serde_json::Value,
) -> Result<(serde_json::Value, String), String> {
    let (status, _, raw) = smoke_mcp_post(
        agent,
        mcp_url,
        Some(session_id),
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }),
    )?;
    if status != 200 {
        return Err(format!("tools/call {name} returned HTTP {status}: {raw}"));
    }
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid tool JSON for {name}: {e}"))?;
    Ok((val["result"].clone(), raw))
}

fn mcp_smoke_handshake_and_workspace(
    agent: &ureq::Agent,
    base_url: &str,
) -> Result<(String, Uuid), String> {
    let health_url = format!("{base_url}/healthz");
    let mut health_resp = agent
        .get(&health_url)
        .call()
        .map_err(|e| format!("GET /healthz failed: {e}"))?;
    if health_resp.status().as_u16() != 200 {
        return Err(format!(
            "GET /healthz returned HTTP {}",
            health_resp.status().as_u16()
        ));
    }
    let health_text = health_resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("read /healthz failed: {e}"))?;
    let health_json: serde_json::Value =
        serde_json::from_str(&health_text).map_err(|e| format!("bad /healthz json: {e}"))?;
    if health_json["ok"] != true || health_json["platform"] != "macos" {
        return Err(format!("unexpected /healthz payload: {health_json}"));
    }

    let mcp_url = format!("{base_url}/mcp");
    let (init_status, sid, init_raw) = smoke_mcp_post(
        agent,
        &mcp_url,
        None,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }),
    )?;
    if init_status != 200 {
        return Err(format!("initialize returned {init_status}: {init_raw}"));
    }
    let session_id = sid.ok_or("initialize missing mcp-session-id")?;
    let (notif_status, _, _) = smoke_mcp_post(
        agent,
        &mcp_url,
        Some(&session_id),
        &serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )?;
    if notif_status != 202 {
        return Err(format!("notifications/initialized returned {notif_status}"));
    }

    let (tools_status, _, tools_raw) = smoke_mcp_post(
        agent,
        &mcp_url,
        Some(&session_id),
        &serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )?;
    if tools_status != 200 || !tools_raw.contains("browser_autofill_login") {
        return Err(format!("tools/list failed: {tools_status} {tools_raw}"));
    }

    let (ws_list, _) = smoke_mcp_tool(
        agent,
        &mcp_url,
        &session_id,
        3,
        "workspace_list",
        &serde_json::json!({}),
    )?;
    if ws_list["isError"] == true {
        return Err(format!("workspace_list failed: {ws_list}"));
    }

    let (created, _) = smoke_mcp_tool(
        agent,
        &mcp_url,
        &session_id,
        4,
        "workspace_create",
        &serde_json::json!({ "name": "MCP Agent", "preferred_vault_folder": "AI" }),
    )?;
    if created["isError"] == true {
        return Err(format!("workspace_create failed: {created}"));
    }
    let mcp_ws_id_str = created["structuredContent"]["id"]
        .as_str()
        .ok_or("workspace_create missing id")?;
    let mcp_ws_id = Uuid::parse_str(mcp_ws_id_str).map_err(|e| format!("bad uuid: {e}"))?;

    let (selected, _) = smoke_mcp_tool(
        agent,
        &mcp_url,
        &session_id,
        5,
        "workspace_select",
        &serde_json::json!({ "workspace": "MCP Agent" }),
    )?;
    if selected["isError"] == true {
        return Err(format!("workspace_select failed: {selected}"));
    }
    Ok((session_id, mcp_ws_id))
}

fn mcp_smoke_dom_interaction(
    agent: &ureq::Agent,
    mcp_url: &str,
    session_id: &str,
    mcp_ws_id_str: &str,
    login_url: &str,
) -> Result<(), String> {
    let (nav, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        6,
        "browser_navigate",
        &serde_json::json!({ "workspace_id": mcp_ws_id_str, "url": login_url }),
    )?;
    if nav["isError"] == true
        || !nav["structuredContent"]["url"]
            .as_str()
            .is_some_and(|u| u.contains("/login"))
    {
        return Err(format!("browser_navigate failed: {nav}"));
    }

    let (snap, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        7,
        "browser_snapshot",
        &serde_json::json!({ "workspace_id": mcp_ws_id_str }),
    )?;
    let elements = snap["structuredContent"]["elements"]
        .as_array()
        .ok_or("browser_snapshot missing elements")?;
    if elements.is_empty()
        || !snap["structuredContent"]["text"]
            .as_str()
            .is_some_and(|t| t.contains("Workspace 分離セッション認証フォーム"))
    {
        return Err(format!("browser_snapshot unexpected content: {snap}"));
    }

    let (filled, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        8,
        "browser_fill",
        &serde_json::json!({
            "workspace_id": mcp_ws_id_str,
            "selector": "#login-user",
            "value": "mcp-filled@example.com"
        }),
    )?;
    if filled["isError"] == true || filled["structuredContent"]["filled"] != true {
        return Err(format!("browser_fill failed: {filled}"));
    }

    let (clicked, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        9,
        "browser_click",
        &serde_json::json!({
            "workspace_id": mcp_ws_id_str,
            "selector": "#login-user"
        }),
    )?;
    if clicked["isError"] == true || clicked["structuredContent"]["clicked"] != true {
        return Err(format!("browser_click failed: {clicked}"));
    }

    let (eval_user, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        10,
        "browser_evaluate",
        &serde_json::json!({
            "workspace_id": mcp_ws_id_str,
            "expression": "document.getElementById('login-user').value"
        }),
    )?;
    if eval_user["structuredContent"]["value"] != "mcp-filled@example.com" {
        return Err(format!("browser_evaluate user mismatch: {eval_user}"));
    }
    Ok(())
}

fn mcp_smoke_vault_and_screenshot(
    agent: &ureq::Agent,
    mcp_url: &str,
    session_id: &str,
    mcp_ws_id_str: &str,
) -> Result<(), String> {
    use base64::Engine;

    let (cands, cands_raw) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        11,
        "browser_list_login_candidates",
        &serde_json::json!({ "workspace_id": mcp_ws_id_str }),
    )?;
    let cand_arr = cands["structuredContent"]["candidates"]
        .as_array()
        .ok_or("missing candidates array")?;
    if cand_arr.len() != 1
        || cand_arr[0]["cipher_id"] != "cipher-ai"
        || cands_raw.contains("Ai-Agent-Pass-99!")
    {
        return Err(format!("unexpected MCP login candidates: {cands}"));
    }

    for (id, denied_cipher) in [(12, "cipher-work-mcp"), (13, "cipher-uncat-mcp")] {
        let (denied, _) = smoke_mcp_tool(
            agent,
            mcp_url,
            session_id,
            id,
            "browser_autofill_login",
            &serde_json::json!({
                "workspace_id": mcp_ws_id_str,
                "cipher_id": denied_cipher
            }),
        )?;
        if denied["isError"] != true {
            return Err(format!(
                "disallowed cipher {denied_cipher} must be rejected: {denied}"
            ));
        }
    }

    let (auto_res, auto_raw) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        14,
        "browser_autofill_login",
        &serde_json::json!({ "workspace_id": mcp_ws_id_str }),
    )?;
    if auto_res["isError"] == true
        || auto_res["structuredContent"]["applied"] != true
        || auto_res["structuredContent"]["cipher_id"] != "cipher-ai"
        || auto_res["structuredContent"]["fields"]["username"] != true
        || auto_res["structuredContent"]["fields"]["password"] != true
        || auto_res["structuredContent"]["fields"]["totp"] != true
        || auto_raw.contains("Ai-Agent-Pass-99!")
        || auto_raw.contains("JBSWY3DPEHPK3PXP")
    {
        return Err(format!("MCP autofill failed or leaked secret: {auto_res}"));
    }

    let (eval_pw, eval_pw_raw) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        15,
        "browser_evaluate",
        &serde_json::json!({
            "workspace_id": mcp_ws_id_str,
            "expression": "document.getElementById('login-pass').value"
        }),
    )?;
    if eval_pw["structuredContent"]["value"] != "[REDACTED_PASSWORD]"
        || eval_pw_raw.contains("Ai-Agent-Pass-99!")
    {
        return Err(format!("password redaction failed: {eval_pw}"));
    }

    let (shot, _) = smoke_mcp_tool(
        agent,
        mcp_url,
        session_id,
        16,
        "browser_screenshot",
        &serde_json::json!({ "workspace_id": mcp_ws_id_str }),
    )?;
    let b64 = shot["content"][1]["data"]
        .as_str()
        .ok_or("browser_screenshot missing image base64")?;
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("bad screenshot base64: {e}"))?;
    let (pw, ph) =
        parse_png_dimensions(&png_bytes).map_err(|e| format!("invalid screenshot PNG: {e}"))?;
    if pw == 0 || ph == 0 {
        return Err(format!("empty screenshot PNG dimensions: {pw}x{ph}"));
    }
    Ok(())
}

fn run_mcp_live_protocol_sequence(
    base_url: &str,
    login_url: &str,
) -> Result<(String, Uuid), String> {
    let agent = smoke_mcp_agent();
    let (session_id, mcp_ws_id) = mcp_smoke_handshake_and_workspace(&agent, base_url)?;
    let mcp_url = format!("{base_url}/mcp");
    let mcp_ws_id_str = mcp_ws_id.to_string();
    mcp_smoke_dom_interaction(&agent, &mcp_url, &session_id, &mcp_ws_id_str, login_url)?;
    mcp_smoke_vault_and_screenshot(&agent, &mcp_url, &session_id, &mcp_ws_id_str)?;
    Ok((session_id, mcp_ws_id))
}

struct SmokeRemoteRelayState {
    status: String,
    frame_count: usize,
    events: Vec<serde_json::Value>,
}

struct SmokeRemoteSyncServer {
    base_url: String,
    state: Arc<Mutex<SmokeRemoteRelayState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for SmokeRemoteSyncServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_smoke_remote_login_sync_server() -> Result<SmokeRemoteSyncServer, String> {
    let state = Arc::new(Mutex::new(SmokeRemoteRelayState {
        status: "active".to_owned(),
        frame_count: 0,
        events: Vec::new(),
    }));
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind smoke remote-login sync server: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking smoke sync listener: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("smoke sync local_addr: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let state_bg = Arc::clone(&state);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let st = Arc::clone(&state_bg);
            thread::spawn(move || handle_smoke_remote_sync_conn(&mut stream, &st));
        }
    });
    Ok(SmokeRemoteSyncServer {
        base_url: format!("http://{addr}"),
        state,
        stop,
        handle: Some(handle),
    })
}

struct SmokeHttpParts {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn read_smoke_http_parts(stream: &mut std::net::TcpStream) -> Option<SmokeHttpParts> {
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
    let mut first = head.lines().next().unwrap_or_default().split_whitespace();
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let body = buf[end..buf.len().min(end + content_len)].to_vec();
    Some(SmokeHttpParts {
        method,
        target,
        body,
    })
}

fn handle_smoke_remote_sync_conn(
    stream: &mut std::net::TcpStream,
    state: &Arc<Mutex<SmokeRemoteRelayState>>,
) {
    let Some(parts) = read_smoke_http_parts(stream) else {
        return;
    };
    let (path, query) = parts
        .target
        .split_once('?')
        .unwrap_or((parts.target.as_str(), ""));
    let method = parts.method.as_str();
    let body = parts.body.as_slice();

    let (status_line, resp_body) = if method == "POST" && path == "/api/v1/remote-login/sessions" {
        (
            "201 Created",
            serde_json::json!({
                "session_id": "smoke-rl-1",
                "host_token": "smoke-host-token",
                "viewer_path": "/login/smoke-rl-1",
                "status": "active",
                "created_at": "2027-01-01T00:00:00Z",
                "expires_at": "2027-01-01T00:15:00Z",
                "ttl_seconds": 900
            })
            .to_string(),
        )
    } else if method == "PUT" && path.ends_with("/frame") {
        if parse_image_dimensions(body).is_err() {
            ("400 Bad Request", r#"{"error":"invalid_frame"}"#.to_owned())
        } else {
            let mut g = state.lock().expect("smoke relay lock");
            g.frame_count += 1;
            (
                "200 OK",
                serde_json::json!({
                    "frame_seq": g.frame_count,
                    "status": g.status,
                    "viewer_connected": true
                })
                .to_string(),
            )
        }
    } else if method == "GET" && path.ends_with("/events") {
        let after: u64 = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("after="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let g = state.lock().expect("smoke relay lock");
        let pending: Vec<serde_json::Value> = g
            .events
            .iter()
            .filter(|e| e["seq"].as_u64().unwrap_or(0) > after)
            .cloned()
            .collect();
        let last_seq = g.events.len() as u64;
        (
            "200 OK",
            serde_json::json!({
                "status": g.status,
                "viewer_connected": true,
                "last_seq": last_seq,
                "events": pending
            })
            .to_string(),
        )
    } else if method == "POST" && path.ends_with("/cancel") {
        let mut g = state.lock().expect("smoke relay lock");
        "cancelled".clone_into(&mut g.status);
        (
            "200 OK",
            serde_json::json!({ "session_id": "smoke-rl-1", "status": "cancelled" }).to_string(),
        )
    } else {
        ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
    };
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn verify_macos_remote_login_relay(
    mcp_base_url: &str,
    session_id: &str,
    mcp_ws_id: Uuid,
) -> Result<(), String> {
    let sync_srv = spawn_smoke_remote_login_sync_server()?;
    let sync_url = sync_srv.base_url.clone();
    let prev_sync_url = with_controller_mut(|c| {
        let prev = c.persisted().url_clean_sync_url.clone();
        c.set_sync_url_for_admin(Some(sync_url)).map(|()| prev)
    })
    .ok_or("controller missing for remote login sync url")??;

    let mcp_url = format!("{mcp_base_url}/mcp");
    let sid = session_id.to_owned();
    let ws_id_str = mcp_ws_id.to_string();
    let relay_state_bg = Arc::clone(&sync_srv.state);
    let run_res = run_on_bg_while_pumping(move || {
        let agent = smoke_mcp_agent();
        let (req_res, req_raw) = smoke_mcp_tool(
            &agent,
            &mcp_url,
            &sid,
            160,
            "browser_request_remote_login",
            &serde_json::json!({
                "workspace_id": ws_id_str,
                "reason": "macOS smoke remote login verification"
            }),
        )?;
        if req_res["isError"] == true || req_raw.contains("smoke-host-token") {
            return Err(format!("browser_request_remote_login failed: {req_res}"));
        }
        let rl_sid = req_res["structuredContent"]["session_id"]
            .as_str()
            .ok_or("missing remote login session_id")?
            .to_owned();
        if relay_state_bg.lock().expect("smoke relay lock").frame_count < 1 {
            return Err("mock sync server did not receive initial PNG frame".into());
        }
        {
            let mut g = relay_state_bg.lock().expect("smoke relay lock");
            g.events.push(serde_json::json!({
                "seq": 1,
                "action": { "type": "click", "x": 40.0, "y": 40.0, "button": "left" }
            }));
            g.events.push(serde_json::json!({
                "seq": 2,
                "action": { "type": "insert_text", "text": "remote-smoke", "submit": false }
            }));
        }
        thread::sleep(Duration::from_millis(350));
        "completed".clone_into(&mut relay_state_bg.lock().expect("smoke relay lock").status);

        let (wait_res, _) = smoke_mcp_tool(
            &agent,
            &mcp_url,
            &sid,
            161,
            "browser_wait_remote_login",
            &serde_json::json!({ "session_id": rl_sid, "timeout_ms": 5000 }),
        )?;
        if wait_res["isError"] == true || wait_res["structuredContent"]["status"] != "completed" {
            return Err(format!("browser_wait_remote_login failed: {wait_res}"));
        }
        Ok(())
    });

    let _ = with_controller_mut(|c| {
        let _ = c.set_sync_url_for_admin(prev_sync_url);
    });
    drop(sync_srv);
    run_res
}

fn build_smoke_remote_login_mock_png() -> Vec<u8> {
    let width = 640u32;
    let height = 400u32;
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    for py in 0..height {
        for px in 0..width {
            let idx = ((py * width + px) * 4) as usize;
            let in_card = (160..480).contains(&px) && (70..330).contains(&py);
            let in_btn = (200..440).contains(&px) && (250..290).contains(&py);
            let in_input =
                (200..440).contains(&px) && ((135..170).contains(&py) || (188..223).contains(&py));
            let (red, green, blue) = if in_btn {
                (122, 165, 216)
            } else if in_input {
                (14, 16, 18)
            } else if in_card {
                (34, 38, 42)
            } else {
                (22, 25, 29)
            };
            pixels[idx] = red;
            pixels[idx + 1] = green;
            pixels[idx + 2] = blue;
            pixels[idx + 3] = 255;
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().expect("smoke remote png header");
        writer
            .write_image_data(&pixels)
            .expect("smoke remote png data");
    }
    out
}

fn capture_remote_login_matrix(w: WindowId, env: &mut SmokeEnv, tag: &str) -> Result<(), String> {
    for (theme_code, name) in [(0, "sumi"), (1, "yuki")] {
        super::ss_rust_on_menu_theme(theme_code);
        for (width, height, suffix) in [
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT, "1280x800"),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, "800x560"),
        ] {
            // SAFETY: Main-thread resize of background smoke window.
            unsafe {
                ss_macos_window_set_content_size(w.0, width, height);
            }
            sync_window_ui_now(w);
            pump_ms(80);
            capture_png(w, env, &format!("{name}-{tag}-{suffix}.png"))?;
        }
    }
    super::ss_rust_on_menu_theme(0);
    // SAFETY: Restore default dimensions after matrix capture.
    unsafe {
        ss_macos_window_set_content_size(w.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    sync_window_ui_now(w);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn verify_macos_remote_login_bell_and_inapp_pane(
    w: WindowId,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    let login_url = format!("{}/login", env.origin_a);
    let mock_png = build_smoke_remote_login_mock_png();
    let inputs: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let status_cell: Arc<Mutex<String>> = Arc::new(Mutex::new("active".to_owned()));
    let dom_state_cell: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind bell smoke sync server: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("bell smoke local addr: {e}"))?;
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let inputs_bg = Arc::clone(&inputs);
    let status_bg = Arc::clone(&status_cell);
    let dom_state_bg = Arc::clone(&dom_state_cell);
    let url_bg = login_url.clone();
    let png_bg = mock_png;

    let server_handle = thread::spawn(move || {
        let tab1 = Uuid::new_v4().to_string();
        let tab2 = Uuid::new_v4().to_string();
        let ws_id = Uuid::new_v4().to_string();
        while !stop_bg.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let Some(parts) = read_smoke_http_parts(&mut stream) else {
                continue;
            };
            let path = parts
                .target
                .split_once('?')
                .map_or(parts.target.as_str(), |(p, _)| p);
            let method = parts.method.as_str();
            if method == "GET" && path == "/api/v1/remote-login/sessions/smoke-bell-1/frame" {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    png_bg.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&png_bg);
                continue;
            }
            let summary = || {
                let st = status_bg.lock().expect("bell status lock").clone();
                let dom_state = dom_state_bg.lock().expect("bell dom_state lock").clone();
                serde_json::json!({
                    "session_id": "smoke-bell-1",
                    "status": st,
                    "workspace_id": ws_id,
                    "workspace_name": "Linux Dev",
                    "tab_id": tab1,
                    "url": url_bg,
                    "title": "Sign in",
                    "reason": "Passkey / 2FA verification",
                    "viewport_width": 640,
                    "viewport_height": 400,
                    "tabs": [
                        { "id": tab1, "url": url_bg, "title": "Sign in", "is_active": true },
                        { "id": tab2, "url": "https://oauth.example.test/authorize", "title": "OAuth Popup", "is_active": false }
                    ],
                    "frame_seq": 1,
                    "has_frame": true,
                    "viewer_connected": true,
                    "created_at": "2027-01-01T00:00:00Z",
                    "expires_at": "2027-01-01T00:15:00Z",
                    "dom_state": dom_state
                })
            };
            let (status_line, resp_body) = match (method, path) {
                ("GET", "/api/v1/remote-login/sessions") => {
                    let s = summary();
                    let list = if s["status"] == "active" {
                        vec![s]
                    } else {
                        Vec::new()
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "sessions": list }).to_string(),
                    )
                }
                ("GET", "/api/v1/remote-login/sessions/smoke-bell-1") => {
                    ("200 OK", summary().to_string())
                }
                ("POST", "/api/v1/remote-login/sessions/smoke-bell-1/input") => {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&parts.body) {
                        inputs_bg.lock().expect("bell inputs lock").push(val);
                    }
                    let seq = inputs_bg.lock().expect("bell inputs lock").len() as u64;
                    (
                        "200 OK",
                        serde_json::json!({ "seq": seq, "status": "active" }).to_string(),
                    )
                }
                ("POST", "/api/v1/remote-login/sessions/smoke-bell-1/complete") => {
                    "completed".clone_into(&mut status_bg.lock().expect("bell status lock"));
                    ("200 OK", summary().to_string())
                }
                _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
            };
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let prev_sync_url = with_controller_mut(|c| {
        let prev = c.persisted().url_clean_sync_url.clone();
        c.set_sync_url_for_admin(Some(format!("http://{addr}")))
            .map(|()| prev)
    })
    .ok_or("controller missing for bell smoke")??;

    let verify_res = (|| -> Result<(), String> {
        super::ss_rust_poll_remote_login_sessions();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            pump_ms(40);
            let pending = with_controller(|c| {
                c.build_window_view_model(w, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
                    .map(|vm| (vm.remote_login.pending_count, vm.remote_login.badge))
            })
            .flatten();
            if matches!(pending, Some((1, Some(ref b))) if b == "1") {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!("bell badge did not appear in time: {pending:?}"));
            }
        }
        capture_remote_login_matrix(w, env, "bell-badge")?;

        // Click bell -> opens in-app remote login pane directly because pending == 1.
        super::ss_rust_on_toolbar_action(w.0, 17);
        let frame_deadline = Instant::now() + Duration::from_secs(5);
        let selected_cipher = loop {
            pump_ms(40);
            let pane_info = with_controller(|c| {
                c.build_window_view_model(w, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
                    .and_then(|vm| vm.remote_login_pane)
                    .map(|p| (p.has_frame, p.complete_primary, p.selected_cipher_id))
            })
            .flatten();
            if let Some((true, true, Some(cid))) = pane_info {
                break cid;
            }
            if Instant::now() >= frame_deadline {
                return Err(format!(
                    "in-app remote login pane frame/vault did not become ready: {pane_info:?}"
                ));
            }
        };
        capture_remote_login_matrix(w, env, "remote-login-pane")?;

        // Publish focused DOM input state + hit regions and verify native SSInputBoxView overlay.
        *dom_state_cell.lock().expect("bell dom_state lock") = Some(serde_json::json!({
            "focused_input": {
                "element_id": "email-input",
                "rect": { "x": 200.0, "y": 135.0, "width": 240.0, "height": 35.0 },
                "input_kind": "email",
                "value": "alice@example.com",
                "value_len": 17,
                "placeholder": "メールアドレス",
                "read_only": false
            },
            "hit_regions": [
                { "rect": { "x": 200.0, "y": 135.0, "width": 240.0, "height": 35.0 }, "cursor": "text" },
                { "rect": { "x": 200.0, "y": 188.0, "width": 240.0, "height": 35.0 }, "cursor": "text" },
                { "rect": { "x": 200.0, "y": 250.0, "width": 240.0, "height": 40.0 }, "cursor": "pointer" }
            ]
        }));
        let dom_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            pump_ms(40);
            let dom_ready = with_controller(|c| {
                c.remote_login_pane_dom_state(w)
                    .and_then(|(_, _, dom)| dom.and_then(|d| d.focused_input.as_ref()))
                    .is_some()
            })
            .unwrap_or(false);
            // SAFETY: Main-thread read of native overlay visibility on the smoke window.
            let overlay_visible = unsafe { super::ss_macos_remote_login_dom_overlay_visible(w.0) };
            if dom_ready && overlay_visible {
                break;
            }
            if Instant::now() >= dom_deadline {
                return Err(format!(
                    "native DOM input overlay did not become visible: dom_ready={dom_ready} overlay_visible={overlay_visible}"
                ));
            }
        }
        capture_remote_login_matrix(w, env, "remote-login-dom-input")?;

        // Trigger top-right toolbar Bitwarden key button -> sends RemoteInputAction::Autofill
        // (or opens candidate popover when multiple matches exist, then selects the candidate).
        let cand_count = with_controller(|c| {
            c.build_window_view_model(w, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
                .map_or(0, |vm| vm.candidates.len())
        })
        .unwrap_or(0);
        super::ss_rust_on_toolbar_action(w.0, 5);
        if cand_count > 1 {
            let cid_cstr = CString::new(selected_cipher.as_str()).expect("cstr");
            super::ss_rust_on_candidate_selected(w.0, cid_cstr.as_ptr());
        }

        // Send native focused input sync (SetFocusedValue), direct click, direct text, and
        // Bitwarden one-click field InsertText.
        let elem_id_cstr = CString::new("email-input").expect("cstr");
        let focused_val_cstr = CString::new("alice@example.com").expect("cstr");
        super::ss_rust_remote_login_set_focused_value(
            w.0,
            elem_id_cstr.as_ptr(),
            focused_val_cstr.as_ptr(),
            true,
        );
        super::ss_rust_remote_login_click(w.0, 320.0, 200.0, 640.0, 400.0, 0);
        let direct_text = CString::new("hello-direct").expect("cstr");
        super::ss_rust_remote_login_insert_text(w.0, direct_text.as_ptr(), false);
        let cid_cstr = CString::new(selected_cipher).expect("cstr");
        super::ss_rust_remote_login_send_vault_field(w.0, cid_cstr.as_ptr(), 0);

        let input_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            pump_ms(40);
            let sent = inputs.lock().expect("bell inputs lock");
            let has_autofill = sent.iter().any(|v| v["type"] == "autofill");
            let has_set_focused = sent.iter().any(|v| {
                v["type"] == "set_focused_value"
                    && v["element_id"] == "email-input"
                    && v["submit"] == true
            });
            if sent.len() >= 5 && has_autofill && has_set_focused {
                break;
            }
            drop(sent);
            if Instant::now() >= input_deadline {
                return Err(format!(
                    "expected Autofill + SetFocusedValue + 3 legacy inputs, got {:?}",
                    *inputs.lock().expect("bell inputs lock")
                ));
            }
        }

        // Complete -> pane closes automatically and returns to normal tab view.
        super::ss_rust_remote_login_complete(w.0);
        let close_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            pump_ms(40);
            let state = with_controller(|c| {
                c.build_window_view_model(w, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
                    .map(|vm| {
                        (
                            vm.remote_login_pane.is_none(),
                            vm.remote_login.pending_count,
                        )
                    })
            })
            .flatten();
            if state == Some((true, 0)) {
                break;
            }
            if Instant::now() >= close_deadline {
                return Err(format!(
                    "remote login pane did not auto-close after complete: {state:?}"
                ));
            }
        }
        Ok(())
    })();

    let _ = with_controller_mut(|c| {
        let _ = c.close_remote_login_pane(w);
        let _ = c.set_sync_url_for_admin(prev_sync_url);
    });
    stop.store(true, Ordering::Release);
    let _ = server_handle.join();
    verify_res
}

fn capture_mcp_settings_matrix(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    for (theme_code, name) in [(0, "sumi"), (1, "yuki")] {
        super::ss_rust_on_menu_theme(theme_code);
        for (width, height, suffix) in [
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT, "1280x800"),
            (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, "800x560"),
        ] {
            // SAFETY: Main-thread resize of background smoke window.
            unsafe {
                ss_macos_window_set_content_size(w.0, width, height);
            }
            sync_window_ui_now(w);
            settings_probe(w, 60)?;
            capture_png(w, env, &format!("{name}-mcp-settings-{suffix}.png"))?;
        }
    }
    super::ss_rust_on_menu_theme(0);
    // SAFETY: Restore default dimensions after settings matrix capture.
    unsafe {
        ss_macos_window_set_content_size(w.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    sync_window_ui_now(w);
    Ok(())
}

fn oauth_popup_login_page_html() -> String {
    format!(
        r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>OAuth Sign-In</title><style>
{LOGIN_PAGE_CSS}
body {{ padding: 20px; }}
.oauth-stack {{ display: flex; flex-direction: column; gap: 14px; max-width: 420px; margin: 0 auto; }}
.card, .side {{ width: auto; padding: 18px; }}
</style></head>
<body>
  <div class="oauth-stack">
    <form class="card" id="oauth-form" onsubmit="return false;">
      <h1>外部アカウント認証</h1>
      <p class="sub">OAuth ポップアップログイン</p>
      <label for="login-user">メールアドレス</label>
      <input id="login-user" name="username" type="email" autocomplete="username" placeholder="name@work.example">
      <label for="login-pass">パスワード</label>
      <input id="login-pass" name="password" type="password" autocomplete="current-password" placeholder="パスワード">
      <label for="login-totp">ワンタイムコード (TOTP)</label>
      <input id="login-totp" name="totp" type="text" autocomplete="one-time-code" placeholder="6 桁コード">
    </form>
    <div class="side">
      <div id="sync-status" class="badge">Controlled Input 待機中</div>
      <div class="state-row" id="state-user">User: (未入力)</div>
      <div class="state-row" id="state-pass">Password: 0 文字</div>
      <div class="state-row" id="state-totp">TOTP: (未入力)</div>
      <div class="state-row" id="state-events">Events: input=0 / change=0</div>
    </div>
  </div>
  <script>{LOGIN_PAGE_SCRIPT}</script>
</body>
</html>"#
    )
}

fn build_oauth_popup_smoke_cipher(
    user_key: &SymmetricKey,
    spec: (&str, &str, &str, &str, &str, &str),
    with_totp: bool,
    iv: u8,
) -> Result<SyncCipher, String> {
    let (id, folder, name, user, pw, url) = spec;
    let enc = |plain: &str, iv_byte: u8| -> Result<String, String> {
        encrypt_cose_type7_utf8(plain, &[iv_byte; 24], user_key).map_err(|e| e.to_string())
    };
    let totp = if with_totp {
        Some(enc(
            "otpauth://totp/OAuth:work?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
            iv + 3,
        )?)
    } else {
        None
    };
    Ok(SyncCipher {
        id: id.into(),
        cipher_type: 1,
        folder_id: Some(folder.into()),
        name: Some(enc(name, iv)?),
        key: None,
        organization_id: None,
        deleted_date: None,
        login: Some(SyncLogin {
            username: Some(enc(user, iv + 1)?),
            password: Some(enc(pw, iv + 2)?),
            totp,
            uris: Some(vec![SyncUri {
                uri: Some(enc(url, iv + 4)?),
                match_mode: Some(3),
            }]),
        }),
    })
}

fn build_oauth_popup_smoke_vault_payload(
    origin_a: &str,
    origin_b: &str,
    email: &str,
    master_password: &str,
) -> Result<SyncPayload, String> {
    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let master_key =
        derive_master_key(master_password, email, kdf).map_err(|e| format!("kdf: {e}"))?;
    let user_key = SymmetricKey::xaes256_gcm([0x61; 16], [0x72; 32]);
    let enc_user_key = encrypt_type2(
        &user_key.to_encoded_bytes(),
        &[0x06; 16],
        &stretch_master_key(&master_key),
    )
    .map_err(|e| e.to_string())?;
    let enc = |plain: &str, iv_byte: u8| -> Result<String, String> {
        encrypt_cose_type7_utf8(plain, &[iv_byte; 24], &user_key).map_err(|e| e.to_string())
    };
    let parent_uri = format!("{origin_a}/parent");
    let oauth_uri = format!("{origin_b}/oauth");
    Ok(SyncPayload {
        profile: SyncProfile {
            id: Some("u-oauth-smoke".into()),
            email: email.to_owned(),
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
                name: Some(enc("Work", 0x11)?),
            },
            SyncFolder {
                id: "f-personal".into(),
                name: Some(enc("Personal", 0x12)?),
            },
        ],
        ciphers: vec![
            build_oauth_popup_smoke_cipher(
                &user_key,
                (
                    "cipher-parent-origin-a",
                    "f-work",
                    "Parent Portal Account",
                    "parent@work.example",
                    "Parent-Only-Pass-11!",
                    &parent_uri,
                ),
                false,
                0x20,
            )?,
            build_oauth_popup_smoke_cipher(
                &user_key,
                (
                    "cipher-oauth-personal",
                    "f-personal",
                    "OAuth Personal Account",
                    "personal-oauth@work.example",
                    "OAuth-Personal-Pass-22!",
                    &oauth_uri,
                ),
                false,
                0x30,
            )?,
            build_oauth_popup_smoke_cipher(
                &user_key,
                (
                    "cipher-oauth-work",
                    "f-work",
                    "OAuth Work SSO",
                    "work-oauth@work.example",
                    "OAuth-Work-Pass-2026!",
                    &oauth_uri,
                ),
                true,
                0x40,
            )?,
        ],
    })
}

fn cleanup_oauth_popup_smoke(w: WindowId) {
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    // SAFETY: Stop any provisional load and close any open popup window cleanly on the main thread.
    unsafe {
        if super::ss_macos_popup_count(w.0) > 0 {
            super::ss_macos_stop_popup_loading(w.0);
            super::ss_macos_close_first_popup(w.0);
        }
    }
    pump_ms(100);
    execute_effects(with_controller_mut(|c| c.lock_vault(Some(w))).unwrap_or_default());
    execute_effects(with_controller_mut(|c| c.clear_window_notice(w)).unwrap_or_default());
    sync_window_ui_now(w);
}

fn open_oauth_popup_for_smoke(w: WindowId, env: &SmokeEnv) -> Result<(TabId, u64), String> {
    let parent_url = format!("{}/parent", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(w, &parent_url)).unwrap_or_default(),
    );
    wait_until_loaded(w, 4_000);
    let parent_tab = active_tab_of(w)?;

    let open_script = format!(
        "window.__oauthChild = window.open('{}/oauth', 'oauth', 'width=460,height=540'); String(!!window.__oauthChild)",
        env.origin_b
    );
    if eval_js(w, parent_tab, &open_script) != "true" {
        return Err("window.open failed for cross-origin OAuth popup".into());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        pump_ms(30);
        // SAFETY: Main-thread query of popup count and provisional state.
        let ready = unsafe {
            super::ss_macos_popup_count(w.0) == 1 && !super::ss_macos_popup_is_provisional(w.0)
        } && eval_js(
            w,
            None,
            "String(Boolean(document.getElementById('login-user')))",
        ) == "true";
        if ready {
            break;
        }
        if Instant::now() >= deadline {
            cleanup_oauth_popup_smoke(w);
            return Err("timed out waiting for cross-origin OAuth popup document".into());
        }
    }
    // SAFETY: Main-thread query of first popup unique ID.
    let popup_id = unsafe { super::ss_macos_first_popup_id(w.0) };
    if popup_id == 0 {
        cleanup_oauth_popup_smoke(w);
        return Err("missing popupId on open OAuth popup".into());
    }
    Ok((parent_tab, popup_id))
}

fn verify_oauth_popup_autofill_dom_and_provisional(
    w: WindowId,
    parent_tab: TabId,
    popup_id: u64,
    env: &SmokeEnv,
) -> Result<(), String> {
    // SAFETY: Main-thread selection of first candidate row in open popup popover.
    if !unsafe { super::ss_macos_popup_click_candidate_index(w.0, popup_id, 0) } {
        return Err("failed to click OAuth popup candidate index 0".into());
    }
    // SAFETY: Main-thread query verifying popup candidate popover auto-dismissed on selection.
    if unsafe { super::ss_macos_popup_popover_candidate_count(w.0, popup_id) } != -1 {
        return Err("OAuth popup candidate popover did not dismiss after selection".into());
    }
    pump_ms(220);

    let popup_dom: serde_json::Value =
        serde_json::from_str(&eval_js(w, None, "JSON.stringify(window.__controlled)"))
            .map_err(|e| format!("bad popup controlled json: {e}"))?;
    let filled_totp = popup_dom["totp"].as_str().unwrap_or("");
    // SAFETY: Read TOTP copied to isolated smoke pasteboard.
    let pasted_totp =
        take_owned_cstring(unsafe { ss_macos_read_pasteboard_string(env.pb_cstr.as_ptr()) })
            .unwrap_or_default();
    let popup_filled = popup_dom["username"].as_str() == Some("work-oauth@work.example")
        && popup_dom["password"].as_str() == Some("OAuth-Work-Pass-2026!")
        && filled_totp.chars().filter(char::is_ascii_digit).count() == 6
        && pasted_totp == filled_totp
        && popup_dom["inputEvents"].as_u64().unwrap_or(0) >= 3
        && popup_dom["changeEvents"].as_u64().unwrap_or(0) >= 3;
    if !popup_filled {
        return Err(format!("OAuth popup autofill failed: {popup_dom}"));
    }

    let parent_dom: serde_json::Value = serde_json::from_str(&eval_js(
        w,
        parent_tab,
        "JSON.stringify(window.__controlled)",
    ))
    .map_err(|e| format!("bad parent controlled json: {e}"))?;
    let parent_untouched = parent_dom["username"].as_str() == Some("")
        && parent_dom["password"].as_str() == Some("")
        && parent_dom["totp"].as_str() == Some("")
        && parent_dom["inputEvents"].as_u64() == Some(0);
    if !parent_untouched {
        return Err("parent tab inputs were modified by OAuth popup autofill".into());
    }

    let stall_js = format!(
        "window.location.href = '{}/stall-provisional'; 'nav'",
        env.origin_a
    );
    let _ = eval_js(w, None, &stall_js);
    let deadline = Instant::now() + Duration::from_secs(4);
    // SAFETY: Main-thread read of popup provisional navigation flag.
    while !unsafe { super::ss_macos_popup_is_provisional(w.0) } {
        if Instant::now() >= deadline {
            return Err("OAuth popup did not enter provisional navigation".into());
        }
        pump_ms(15);
    }
    if perform_live_verified_autofill(w, AutofillTarget::Popup(popup_id), "cipher-oauth-work") {
        return Err("provisional OAuth popup must refuse perform_live_verified_autofill".into());
    }
    Ok(())
}

fn run_oauth_popup_autofill_checks(
    w: WindowId,
    parent_tab: TabId,
    popup_id: u64,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    let payload = build_oauth_popup_smoke_vault_payload(
        &env.origin_a,
        &env.origin_b,
        &env.vault_email,
        &env.vault_pw,
    )?;
    let unlocked_count = with_controller_mut(|c| {
        c.vault_mut().unlock_from_sync_payload(
            &env.vault_url,
            &payload,
            None,
            env.vault_pw.clone(),
            KdfConfig::Pbkdf2Sha256 { iterations: 2_000 },
        )
    })
    .ok_or("controller missing for OAuth popup vault unlock")?
    .map_err(|e| format!("OAuth popup vault unlock failed: {e}"))?;
    if unlocked_count != 3 {
        return Err(format!(
            "expected 3 OAuth test vault items, got {unlocked_count}"
        ));
    }
    sync_window_ui_now(w);

    let origin_b_c = CString::new(env.origin_b.as_str()).map_err(|e| e.to_string())?;
    // SAFETY: Main-thread checks on popup origin label and Vault toolbar badge.
    let (origin_ok, badge) = unsafe {
        (
            super::ss_macos_popup_shows_origin(w.0, origin_b_c.as_ptr()),
            take_owned_cstring(super::ss_macos_popup_vault_badge_copy(w.0, popup_id)),
        )
    };
    if !origin_ok || badge.as_deref() != Some("2") {
        return Err(format!(
            "OAuth popup origin/badge mismatch: origin_ok={origin_ok}, badge={badge:?}"
        ));
    }

    // SAFETY: Main-thread click on popup origin-bar vaultButton and open-popover row count query.
    let popover_opened = unsafe {
        super::ss_macos_popup_press_vault_button(w.0, popup_id)
            && super::ss_macos_popup_popover_candidate_count(w.0, popup_id) == 2
    };
    if !popover_opened {
        return Err("OAuth popup candidate popover did not open with 2 candidates".into());
    }

    for (mode, png_name) in [
        (ThemeMode::Sumi, "sumi-oauth-popup-vault.png"),
        (ThemeMode::Yuki, "yuki-oauth-popup-vault.png"),
    ] {
        execute_effects(with_controller_mut(|c| c.set_theme_mode(mode)).unwrap_or_default());
        capture_content_png(w, env, png_name, Some((460, 540)))?;
    }
    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());

    verify_oauth_popup_autofill_dom_and_provisional(w, parent_tab, popup_id, env)
}

fn verify_macos_oauth_popup_autofill(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let (parent_tab, popup_id) = open_oauth_popup_for_smoke(w, env)?;
    let outcome = run_oauth_popup_autofill_checks(w, parent_tab, popup_id, env);
    cleanup_oauth_popup_smoke(w);
    outcome?;
    // SAFETY: Verify OAuth popup window closed cleanly.
    if unsafe { super::ss_macos_popup_count(w.0) } != 0 {
        return Err("OAuth popup failed to close cleanly".into());
    }
    Ok(())
}

fn verify_macos_mcp_live_session(w: WindowId, env: &mut SmokeEnv) -> Result<(), String> {
    let original_ws = with_controller(|c| c.persisted().registry.workspace_for_window(w))
        .flatten()
        .ok_or("original workspace missing before MCP smoke")?;

    let payload = build_mcp_smoke_vault_payload(&env.origin_a, &env.vault_email, &env.vault_pw)?;
    let unlocked_count = with_controller_mut(|c| {
        c.vault_mut().unlock_from_sync_payload(
            &env.vault_url,
            &payload,
            None,
            env.vault_pw.clone(),
            KdfConfig::Pbkdf2Sha256 { iterations: 2_000 },
        )
    })
    .ok_or("controller missing for MCP vault unlock")?
    .map_err(|e| format!("MCP smoke vault unlock failed: {e}"))?;
    if unlocked_count != 3 {
        return Err(format!("expected 3 MCP vault items, got {unlocked_count}"));
    }
    sync_window_ui_now(w);

    let mut server = crate::mcp::McpHttpServer::start(
        "127.0.0.1:0".parse().expect("loopback socket addr"),
        Arc::new(super::MacosMcpBackend::new()),
    )
    .map_err(|e| format!("failed to start macOS MCP HTTP server: {e}"))?;
    let base_url = format!("http://{}", server.local_addr());
    let login_url = format!("{}/login", env.origin_a);

    let bg_base = base_url.clone();
    let (session_id, mcp_ws_id) =
        run_on_bg_while_pumping(move || run_mcp_live_protocol_sequence(&bg_base, &login_url))?;
    env.created_workspaces.push(mcp_ws_id);

    verify_macos_remote_login_relay(&base_url, &session_id, mcp_ws_id)?;
    verify_macos_remote_login_bell_and_inapp_pane(w, env)?;

    // Verify settings UI for Bitwarden MCP folders & Workspace MCP allow toggle, and capture 4 PNGs.
    settings_probe(w, 1)?;
    settings_probe(w, 60)?;
    capture_mcp_settings_matrix(w, env)?;

    settings_probe_value(w, 61, c"AI, Automation")?;
    settings_probe_value(w, 64, c"AI, Automation")?;
    settings_probe_value(w, 61, c"AI")?;
    settings_probe_value(w, 64, c"AI")?;

    // Toggle Workspace MCP allow OFF and verify MCP rejects selecting this workspace.
    settings_probe_value(w, 62, c"0")?;
    settings_probe_value(w, 63, c"0")?;
    let mcp_url_off = format!("{base_url}/mcp");
    let sid_off = session_id.clone();
    let rejected_is_err = run_on_bg_while_pumping(move || {
        let agent = smoke_mcp_agent();
        let (res, _) = smoke_mcp_tool(
            &agent,
            &mcp_url_off,
            &sid_off,
            17,
            "workspace_select",
            &serde_json::json!({ "workspace": "MCP Agent" }),
        )?;
        Ok(res["isError"] == true)
    })?;
    if !rejected_is_err {
        return Err("disabling workspace MCP toggle must reject workspace_select".into());
    }

    // Re-enable Workspace MCP allow ON and verify MCP accepts selecting this workspace again.
    settings_probe_value(w, 62, c"1")?;
    settings_probe_value(w, 63, c"1")?;
    let mcp_url_on = format!("{base_url}/mcp");
    let sid_on = session_id;
    let allowed_ok = run_on_bg_while_pumping(move || {
        let agent = smoke_mcp_agent();
        let (res, _) = smoke_mcp_tool(
            &agent,
            &mcp_url_on,
            &sid_on,
            18,
            "workspace_select",
            &serde_json::json!({ "workspace": "MCP Agent" }),
        )?;
        Ok(res["isError"] != true)
    })?;
    if !allowed_ok {
        return Err("re-enabling workspace MCP toggle must allow workspace_select".into());
    }

    settings_probe(w, 2)?;
    server.shutdown();

    // Restore original workspace, delete temporary MCP workspace, and lock vault cleanly.
    execute_effects(
        with_controller_mut(|c| c.select_workspace_from_sheet(w, original_ws)).unwrap_or_default(),
    );
    execute_effects(
        with_controller_mut(|c| c.confirm_delete_workspace(w, mcp_ws_id)).unwrap_or_default(),
    );
    execute_effects(with_controller_mut(|c| c.lock_vault(Some(w))).unwrap_or_default());
    sync_window_ui_now(w);
    wait_until_loaded(w, 4000);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_png_requires_exact_logical_size_at_standard_or_retina_scale() {
        let min = (420, 520);
        assert!(popup_png_matches((420, 520), min));
        assert!(popup_png_matches((840, 1040), min));
        assert!(!popup_png_matches((300, 400), min));
        assert!(!popup_png_matches((840, 520), min));
        assert!(!popup_png_matches((500, 640), min));
    }

    #[test]
    fn favicon_loopback_serves_raster_and_missing_icons() {
        let other = spawn_mock_web_server("other", None).unwrap();
        let server = spawn_mock_web_server("favicon", Some(&other.base_url)).unwrap();
        let get = |path: &str| ureq::get(format!("{}{path}", server.base_url)).call();
        let page = get("/http-redirect-icon")
            .unwrap()
            .body_mut()
            .read_to_string()
            .unwrap();
        assert!(page.contains(r#"<link rel="icon" href="/icon-to-origin-b">"#));
        let redirected = get("/icon-to-origin-b").unwrap();
        assert_eq!(redirected.status(), 200);
        assert!(
            other
                .observed_paths
                .lock()
                .unwrap()
                .contains("/favicon.png")
        );
        let mut response = get("/favicon.png").unwrap();
        assert_eq!(response.headers()["content-type"], "image/png");
        let bytes = response.body_mut().read_to_vec().unwrap();
        assert_eq!(parse_png_dimensions(&bytes).unwrap(), (8, 8));
        for path in ["/missing-icon.png", "/favicon.ico"] {
            assert!(
                matches!(get(path), Err(ureq::Error::StatusCode(404))),
                "expected a missing icon at {path}"
            );
        }
    }

    fn request(server: &LoopbackServerHandle, method: &str, path: &str, body: &str) -> String {
        let mut socket =
            std::net::TcpStream::connect(server.base_url.trim_start_matches("http://")).unwrap();
        write!(
            socket,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn spa_echo_reports_the_received_method_and_body() {
        let server = spawn_mock_web_server("test", None).unwrap();
        for (method, body) in [("GET", ""), ("POST", "token=kept"), ("POST", "other=123")] {
            let response = request(&server, method, "/spa-post-echo", body);
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert!(response.contains(&format!("<pre>{method} {body}</pre>")));
        }
    }

    #[test]
    fn oauth_loopback_requires_redirects_and_exact_post_body() {
        let server = spawn_mock_web_server("test", None).unwrap();
        for (start, end) in [("start", "consent"), ("consent", "callback")] {
            let response = request(&server, "GET", &format!("/oauth/{start}"), "");
            assert!(
                response.starts_with("HTTP/1.1 302")
                    && response.contains(&format!("Location: /oauth/{end}\r\n")),
                "redirect from {start} failed"
            );
        }
        for (method, body, status) in [
            ("GET", "", "400"),
            ("POST", "code=no", "400"),
            ("POST", "code=ok", "200"),
        ] {
            assert!(
                request(&server, method, "/oauth/post", body)
                    .starts_with(&format!("HTTP/1.1 {status} ")),
                "incorrect {method} response for {body}"
            );
        }
    }

    #[test]
    fn form_upload_submit_records_multipart_content_type_and_payload() {
        let server = spawn_mock_web_server("test", None).unwrap();
        let mut socket =
            std::net::TcpStream::connect(server.base_url.trim_start_matches("http://")).unwrap();
        let payload = "--b\r\nContent-Disposition: form-data; name=\"upload_file\"; filename=\"alpha.txt\"\r\n\r\nalpha-payload-28\r\n--b--\r\n";
        write!(
            socket,
            "POST /form-upload-submit HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "upload endpoint must return 200 OK"
        );
        let stored = server
            .last_form_upload
            .lock()
            .unwrap()
            .clone()
            .expect("upload payload must be captured");
        assert!(
            stored.0.starts_with("multipart/form-data"),
            "multipart content-type must be recorded"
        );
        assert_eq!(
            stored.1,
            payload.as_bytes(),
            "multipart body bytes must match"
        );
    }
}
