//! Automated macOS real-window (`NSWindow` + `WKWebView`) UI, isolation, LRU, and autofill harness.

use std::{
    collections::BTreeSet,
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

use serde::Serialize;
use uuid::Uuid;

use crate::{
    controller::{AppController, VaultConnectionMode},
    macos::{
        execute_effects, install_runtime, perform_live_verified_autofill, shutdown_runtime_now,
        ss_macos_app_init, ss_macos_app_teardown, ss_macos_capture_window_png,
        ss_macos_find_running_app_by_executable, ss_macos_finish_launching_count,
        ss_macos_has_active_state_flush_timer, ss_macos_is_observing_appearance,
        ss_macos_nsapp_browser_window_count, ss_macos_open_window_count, ss_macos_pid_is_alive,
        ss_macos_pump_runloop_ms, ss_macos_query_onscreen_window_for_pid,
        ss_macos_query_running_app_by_pid, ss_macos_read_pasteboard_string,
        ss_macos_release_custom_pasteboard, ss_macos_remove_datastore_sync,
        ss_macos_request_terminate_running_app, ss_macos_schedule_state_flush,
        ss_macos_terminate_and_wait_pid, ss_macos_webview_eval_js_sync,
        ss_macos_webview_live_url_copy, ss_macos_webview_show_active,
        ss_macos_webview_spawn_or_restore, ss_macos_window_active_webview_is_loading,
        ss_macos_window_close, ss_macos_window_create,
        ss_macos_window_fill_and_submit_vault_unlock, ss_macos_window_focus,
        ss_macos_window_focused_overlay_field_copy, ss_macos_window_live_webview_count,
        ss_macos_window_perform_close, ss_macos_window_set_content_size, sync_window_ui_now,
        take_owned_cstring, with_controller, with_controller_mut,
    },
    storage::{PersistedBrowserState, save_state_atomic},
    tabs::TabId,
    theme::{
        DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MAX_CHROME_HEIGHT_PX, MIN_WINDOW_HEIGHT,
        MIN_WINDOW_WIDTH, SystemAppearance, ThemeMode,
    },
    ui_state::{ActiveOverlay, ShortcutCommand, parse_png_dimensions},
    vaultwarden::{
        BITWARDEN_CLIENT_NAME, BITWARDEN_CLIENT_VERSION, KdfConfig, SymmetricKey, SyncCipher,
        SyncFolder, SyncLogin, SyncPayload, SyncProfile, SyncUri, derive_master_key,
        derive_master_password_hash, encrypt_cose_type7_utf8, encrypt_type2, stretch_master_key,
    },
    workspace::WindowId,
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
pub struct SmokeMetrics {
    pub chrome_height_px: u32,
    pub default_window_chrome_ratio: f64,
    pub min_window_chrome_ratio: f64,
    pub cookie_isolated: bool,
    pub live_webview_count: u32,
    pub max_live_webviews_observed: u32,
    pub autofill_applied: bool,
    pub origin_mismatch_blocked: bool,
    pub vault_unlocked_item_count: usize,
    pub reinit_safety: ReinitSafetyMetrics,
    pub app_launch: AppLaunchVerificationMetrics,
    pub isolation: IsolationMetrics,
    pub tab_lru_steps: Vec<TabLruStepMetric>,
    pub tab_restore: TabRestoreMetrics,
    pub autofill: ControlledAutofillMetrics,
    pub security: SecurityGuardMetrics,
    pub provisional_and_world_guard: ProvisionalWorldGuardMetrics,
    pub lifecycle_and_navigation: LifecycleNavigationMetrics,
    pub screenshots: Vec<String>,
}

struct LoopbackServerHandle {
    base_url: String,
    stop_flag: Arc<AtomicBool>,
    observed_paths: Arc<Mutex<BTreeSet<String>>>,
}

impl Drop for LoopbackServerHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(addr) = self.base_url.strip_prefix("http://") {
            let _ = std::net::TcpStream::connect(addr);
        }
    }
}

struct SmokeEnv {
    temp_dir: PathBuf,
    out_dir: PathBuf,
    origin_a: String,
    origin_a_hits: Arc<Mutex<BTreeSet<String>>>,
    origin_b: String,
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

fn spawn_mock_web_server(server_title: &'static str) -> Result<LoopbackServerHandle, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind mock web failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag_bg = Arc::clone(&stop_flag);
    let observed_paths = Arc::new(Mutex::new(BTreeSet::new()));
    let hits_bg = Arc::clone(&observed_paths);

    thread::spawn(move || {
        while !flag_bg.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if flag_bg.load(Ordering::SeqCst) {
                break;
            }
            let hits_conn = Arc::clone(&hits_bg);
            thread::spawn(move || {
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
                let mut cookie_hdr = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("cookie")
                    {
                        v.trim().clone_into(&mut cookie_hdr);
                    }
                }

                if raw_target.starts_with("/stall-provisional") {
                    thread::sleep(Duration::from_millis(750));
                }

                let (extra_headers, body) =
                    build_mock_web_response(raw_target, &cookie_hdr, server_title);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    Ok(LoopbackServerHandle {
        base_url: format!("http://{addr}"),
        stop_flag,
        observed_paths,
    })
}

fn build_mock_web_response(
    raw_target: &str,
    cookie_hdr: &str,
    server_title: &str,
) -> (String, String) {
    if let Some(val) = raw_target.strip_prefix("/cookie-set?value=") {
        let hdr = format!("Set-Cookie: starstream_ws={val}; Path=/; SameSite=Lax\r\n");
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
    } else if let Some(num_str) = raw_target.strip_prefix("/article/") {
        let idx = num_str.parse::<usize>().unwrap_or(1);
        (String::new(), article_page_html(idx))
    } else if raw_target.starts_with("/single-login") {
        (String::new(), login_page_html("Single Account Console"))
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
    sync_json: String,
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
        "access_token": "smoke-vault-token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "Key": enc_user_key,
        "Kdf": 0,
        "KdfIterations": 2000
    })
    .to_string();
    let sync_json = serde_json::to_string(&SyncPayload {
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

    Ok(MockVaultResponses {
        expected_email: email.to_lowercase(),
        expected_hash,
        prelogin_json,
        token_json,
        sync_json,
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
    })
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

    let (status, payload) = if has_required_client_headers {
        match (method.as_str(), path.as_str()) {
            ("POST", "/identity/accounts/prelogin") => ("200 OK", data.prelogin_json.clone()),
            ("POST", "/identity/connect/token") => {
                let form: std::collections::HashMap<String, String> =
                    url::form_urlencoded::parse(body_str.as_bytes())
                        .into_owned()
                        .collect();
                if form.get("username").map(String::as_str) == Some(data.expected_email.as_str())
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
                    ("400 Bad Request", r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#.to_owned())
                }
            }
            ("GET", "/api/sync") => ("200 OK", data.sync_json.clone()),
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

fn eval_js(win_id: WindowId, tab_id: TabId, expr: &str) -> String {
    let tab_c = CString::new(tab_id.to_string()).unwrap_or_default();
    let expr_c = CString::new(expr).unwrap_or_default();
    // SAFETY: Main thread synchronous JS evaluation on `tab_id` inside `win_id`.
    take_owned_cstring(unsafe {
        ss_macos_webview_eval_js_sync(win_id.0, tab_c.as_ptr(), expr_c.as_ptr())
    })
    .unwrap_or_default()
}

fn active_tab_of(win_id: WindowId) -> Result<TabId, String> {
    with_controller(|ctrl| {
        let ws_id = ctrl.persisted().registry.workspace_for_window(win_id)?;
        ctrl.persisted()
            .registry
            .workspace(ws_id)
            .map(crate::workspace::Workspace::active_tab_id)
    })
    .flatten()
    .ok_or_else(|| format!("missing active tab for {win_id}"))
}

fn capture_png(win_id: WindowId, env: &mut SmokeEnv, filename: &str) -> Result<(), String> {
    sync_window_ui_now(win_id);
    pump_ms(80);
    let full_path = env.out_dir.join(filename);
    let c_path = CString::new(full_path.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid screenshot path: {e}"))?;
    // SAFETY: Main thread composite AppKit + WKWebView screenshot capture.
    let ok = unsafe { ss_macos_capture_window_png(win_id.0, c_path.as_ptr()) };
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
    if png_w < 800 || png_h < 560 {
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
    fs::create_dir_all(out_dir).map_err(|e| format!("failed to create out_dir: {e}"))?;

    // SAFETY: Initializes `NSApplication` and menus on the main thread.
    if !unsafe { ss_macos_app_init() } {
        return Err("failed to initialize NSApplication (WindowServer required)".into());
    }

    let (reinit_safety, reinit_ws_id) = phase_verify_reinit_safety()?;

    let temp_dir = TempSmokeDir::create()?;
    let state_path = custom_state_path.unwrap_or_else(|| temp_dir.path().join("smoke-state.json"));

    let web_a = spawn_mock_web_server("Starstream Cloud Portal")?;
    let web_b = spawn_mock_web_server("Untrusted External Site")?;
    let vault_email = "miyabi@work.example";
    let vault_pw = "smoke-master-horse-2026";
    let mock_vw = spawn_smoke_vaultwarden_server(&web_a.base_url, vault_email, vault_pw)?;

    let pb_cstr = CString::new(SMOKE_PASTEBOARD_NAME).map_err(|e| e.to_string())?;
    let mut ctrl = AppController::new_in_memory(state_path, SystemAppearance::Dark);
    let work_ws_id = ctrl.persisted().registry.workspaces()[0].id();
    ctrl.configure_workspace(work_ws_id, "Work", Some("Work".into()))
        .map_err(|e| e.to_string())?;

    install_runtime(ctrl, Some(pb_cstr.clone()), true);
    let mut env = SmokeEnv {
        temp_dir: temp_dir.path().to_path_buf(),
        out_dir: out_dir.to_path_buf(),
        origin_a: web_a.base_url.clone(),
        origin_a_hits: Arc::clone(&web_a.observed_paths),
        origin_b: web_b.base_url.clone(),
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

    result
}

fn execute_smoke_phases(
    env: &mut SmokeEnv,
    reinit_safety: ReinitSafetyMetrics,
) -> Result<(), String> {
    let boot_fx = with_controller_mut(AppController::bootstrap_initial_window).unwrap_or_default();
    execute_effects(boot_fx);
    let win_work = WindowId(1);
    // SAFETY: Set exact 1280x800 logical content dimensions.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }

    let (unlocked_count, async_unlock_ok) = phase_unlock_vault(win_work, env)?;
    let (cookie_isolated, close_ok, isolation) = phase_verify_workspace_isolation(win_work, env)?;
    let (max_live, many_tabs_count, tab5_id, lru_steps, tab_restore) =
        phase_verify_tab_lru_and_scroll(win_work, env)?;
    phase_capture_theme_and_size_matrix(win_work, tab5_id, env)?;
    let (autofill_applied, origin_blocked, spa_ok, autofill, security, prov_world_guard) =
        phase_verify_autofill_and_origin_guard(win_work, env)?;

    // SAFETY: Read final live WebView count on Work window before closing in-process windows.
    let final_live = unsafe { ss_macos_window_live_webview_count(win_work.0) };

    for wid in with_controller(AppController::open_window_ids).unwrap_or_default() {
        // SAFETY: Close in-process smoke windows before launching packaged `.app` & bare binary.
        unsafe {
            ss_macos_window_close(wid.0);
        }
    }
    pump_ms(80);

    let app_launch = phase_verify_packaged_and_bare_launch(env)?;

    let metrics = SmokeMetrics {
        chrome_height_px: MAX_CHROME_HEIGHT_PX,
        default_window_chrome_ratio: f64::from(MAX_CHROME_HEIGHT_PX) / DEFAULT_WINDOW_HEIGHT,
        min_window_chrome_ratio: f64::from(MAX_CHROME_HEIGHT_PX) / MIN_WINDOW_HEIGHT,
        cookie_isolated,
        live_webview_count: final_live,
        max_live_webviews_observed: max_live,
        autofill_applied,
        origin_mismatch_blocked: origin_blocked,
        vault_unlocked_item_count: unlocked_count,
        reinit_safety,
        app_launch,
        isolation,
        tab_lru_steps: lru_steps,
        tab_restore,
        autofill,
        security,
        provisional_and_world_guard: prov_world_guard,
        lifecycle_and_navigation: LifecycleNavigationMetrics {
            spa_push_state_tracked: spa_ok,
            window_close_released_workspace_and_gwindows: close_ok,
            async_vault_unlock_succeeded: async_unlock_ok,
            scrollable_tab_strip_verified_tabs: many_tabs_count,
        },
        screenshots: env.screenshots.clone(),
    };

    let metrics_json =
        serde_json::to_vec_pretty(&metrics).map_err(|e| format!("metrics serialize: {e}"))?;
    fs::write(env.out_dir.join("smoke-metrics.json"), metrics_json)
        .map_err(|e| format!("write smoke-metrics.json failed: {e}"))?;
    Ok(())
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

fn phase_unlock_vault(win_work: WindowId, env: &mut SmokeEnv) -> Result<(usize, bool), String> {
    let login_url = format!("{}/login", env.origin_a);
    let fx =
        with_controller_mut(|c| c.submit_address_bar(win_work, &login_url)).unwrap_or_default();
    execute_effects(fx);
    wait_until_loaded(win_work, 4_000);
    capture_png(win_work, env, "sumi-locked-toolbar-1280x800.png")?;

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
    capture_png(win_work, env, "sumi-bitwarden-manage-sheet.png")?;
    execute_effects(with_controller_mut(|c| c.dismiss_overlay(win_work)).unwrap_or_default());
    Ok((unlocked_count, saw_in_progress && unlocked_count == 3))
}

fn phase_verify_workspace_isolation(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<(bool, bool, IsolationMetrics), String> {
    let fx = with_controller_mut(|c| {
        c.create_and_open_workspace(win_work, "Personal", Some("Personal".into()))
    })
    .unwrap_or_default();
    execute_effects(fx);
    let win_personal = WindowId(2);
    let personal_ws_id =
        with_controller(|c| c.persisted().registry.workspace_for_window(win_personal))
            .flatten()
            .ok_or("missing Personal workspace UUID")?;
    env.created_workspaces.push(personal_ws_id);

    let set_a = format!("{}/cookie-set?value=work-alpha", env.origin_a);
    let read_url = format!("{}/cookie-read", env.origin_a);
    let set_b = format!("{}/cookie-set?value=personal-beta", env.origin_a);

    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &set_a)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let work_tab = active_tab_of(win_work)?;
    let ws_a_cookie = eval_js(win_work, work_tab, "document.cookie");

    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_personal, &read_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_personal, 4_000);
    let personal_tab = active_tab_of(win_personal)?;
    let ws_b_before = eval_js(win_personal, personal_tab, "document.cookie");

    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_personal, &set_b)).unwrap_or_default(),
    );
    wait_until_loaded(win_personal, 4_000);
    let ws_b_after = eval_js(win_personal, personal_tab, "document.cookie");

    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &read_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);
    let ws_a_recheck = eval_js(win_work, work_tab, "document.cookie");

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

    let close_ok = verify_window_close_and_reopen(win_personal, personal_ws_id)?;
    let datastore_removed = verify_sandbox_datastore_deletion(win_work, env)?;

    let work_ws_id = with_controller(|c| c.persisted().registry.workspace_for_window(win_work))
        .flatten()
        .ok_or("missing Work workspace UUID")?;
    execute_effects(
        with_controller_mut(|c| c.open_or_focus_workspace(work_ws_id)).unwrap_or_default(),
    );
    // SAFETY: Ensure Work window is key & front before Workspace sheet screenshots.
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

    Ok((
        cookie_isolated,
        close_ok,
        IsolationMetrics {
            workspace_a_cookie: ws_a_cookie,
            workspace_b_cookie_before_set: ws_b_before,
            workspace_b_cookie_after_set: ws_b_after,
            workspace_a_cookie_recheck: ws_a_recheck,
            deleted_workspace_datastore_removed: datastore_removed,
        },
    ))
}

fn verify_window_close_and_reopen(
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
    execute_effects(
        with_controller_mut(|c| c.open_or_focus_workspace(personal_ws_id)).unwrap_or_default(),
    );
    let reopened_win =
        with_controller(|c| c.persisted().registry.window_for_workspace(personal_ws_id))
            .flatten()
            .ok_or("Personal workspace failed to reopen after performClose")?;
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
    execute_effects(
        with_controller_mut(|c| c.open_or_focus_workspace(personal_ws_id)).unwrap_or_default(),
    );
    wait_until_loaded(
        with_controller(|c| c.persisted().registry.window_for_workspace(personal_ws_id))
            .flatten()
            .ok_or("Personal workspace failed to reopen after CloseWindow shortcut")?,
        4_000,
    );
    Ok(true)
}

fn verify_sandbox_datastore_deletion(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<bool, String> {
    execute_effects(
        with_controller_mut(|c| c.create_and_open_workspace(win_work, "Sandbox", None))
            .unwrap_or_default(),
    );
    let sandbox_id = with_controller(|c| {
        c.persisted()
            .registry
            .workspaces()
            .iter()
            .find(|w| w.name() == "Sandbox")
            .map(crate::workspace::Workspace::id)
    })
    .flatten()
    .ok_or("missing Sandbox workspace")?;
    env.created_workspaces.push(sandbox_id);
    execute_effects(
        with_controller_mut(|c| c.confirm_delete_workspace(win_work, sandbox_id))
            .unwrap_or_default(),
    );
    let sandbox_c = CString::new(sandbox_id.to_string()).map_err(|e| e.to_string())?;
    // SAFETY: Verifies `removeDataStoreForIdentifier:` succeeds on main thread.
    Ok(unsafe { ss_macos_remove_datastore_sync(sandbox_c.as_ptr()) })
}

fn verify_min_window_crowded_workspace_sheet(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    let mut temp_ws_ids = Vec::new();
    for idx in 1..=6 {
        let name = format!("Project-{idx}");
        execute_effects(
            with_controller_mut(|c| c.create_and_open_workspace(win_work, &name, None))
                .unwrap_or_default(),
        );
        if let Some((ws_id, maybe_win)) = with_controller(|c| {
            let ws = c
                .persisted()
                .registry
                .workspaces()
                .iter()
                .find(|w| w.name() == name)?;
            Some((
                ws.id(),
                c.persisted().registry.window_for_workspace(ws.id()),
            ))
        })
        .flatten()
        {
            env.created_workspaces.push(ws_id);
            temp_ws_ids.push(ws_id);
            if let Some(w) = maybe_win {
                execute_effects(
                    with_controller_mut(|c| c.dispatch_shortcut(w, ShortcutCommand::CloseWindow))
                        .unwrap_or_default(),
                );
            }
        }
    }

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
        // Trigger validation error while keeping pending_delete_workspace_id active? Wait:
        // create_and_open_workspace("") sets overlay_error without clearing pending_delete_workspace_id!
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

fn record_lru_step(
    win_id: WindowId,
    label: &str,
    steps: &mut Vec<TabLruStepMetric>,
    max_obs: &mut u32,
) -> Result<(), String> {
    let (v_count, r_live) = with_controller(|c| {
        let ws_id = c.persisted().registry.workspace_for_window(win_id)?;
        let ws = c.persisted().registry.workspace(ws_id)?;
        Some((ws.virtual_tabs().len(), ws.tabs().live_webview_count()))
    })
    .flatten()
    .ok_or("missing Work workspace for LRU metric")?;
    // SAFETY: Reads live Objective-C `liveWebViews.count` on main thread.
    let n_live = unsafe { ss_macos_window_live_webview_count(win_id.0) };
    *max_obs = (*max_obs).max(n_live);
    if r_live > 2 || n_live > 2 {
        return Err(format!(
            "live WebView budget exceeded at {label}: rust={r_live}, native={n_live}"
        ));
    }
    steps.push(TabLruStepMetric {
        step_label: label.to_owned(),
        virtual_tab_count: v_count,
        rust_live_webview_count: r_live,
        native_live_webview_count: n_live,
    });
    Ok(())
}

fn phase_verify_tab_lru_and_scroll(
    win_work: WindowId,
    env: &mut SmokeEnv,
) -> Result<(u32, usize, TabId, Vec<TabLruStepMetric>, TabRestoreMetrics), String> {
    let tab1_id = active_tab_of(win_work)?;
    let tab1_url = format!("{}/article/1", env.origin_a);
    execute_effects(
        with_controller_mut(|c| c.submit_address_bar(win_work, &tab1_url)).unwrap_or_default(),
    );
    wait_until_loaded(win_work, 4_000);

    let target_scroll_y = 640.0_f64;
    let _ = eval_js(
        win_work,
        tab1_id,
        "window.scrollTo(0, 640); String(window.scrollY);",
    );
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

    let mut extra_tabs = Vec::new();
    for idx in 6..=16 {
        let u = format!("{}/article/{idx}", env.origin_a);
        execute_effects(
            with_controller_mut(|c| c.open_new_tab(win_work, Some(&u))).unwrap_or_default(),
        );
        wait_until_loaded(win_work, 4_000);
        extra_tabs.push(active_tab_of(win_work)?);
        if idx == 16 {
            record_lru_step(win_work, "tab_16_opened", &mut lru_steps, &mut max_live)?;
        }
    }

    let many_tabs_ok = with_controller(|c| {
        let vm = c.build_window_view_model(win_work, 1280.0, 800.0)?;
        Some(
            vm.tabs.len() == 16
                && vm.tabs_content_width > vm.tabs_viewport_rect.width
                && vm.tabs_viewport_rect.x + vm.tabs_viewport_rect.width + 4.0
                    <= vm.new_tab_rect.x + 0.01,
        )
    })
    .flatten()
    .unwrap_or(false);
    if !many_tabs_ok {
        return Err("16-tab strip viewport overflowed or overlapped + button".into());
    }
    capture_png(win_work, env, "sumi-many-tabs-1280x800.png")?;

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
    let scroll_ok = restored_url == tab1_url && (restored_scroll_y - target_scroll_y).abs() <= 4.0;
    if !scroll_ok {
        return Err(format!(
            "evicted tab restore mismatch: url={restored_url:?}, scrollY={restored_scroll_y}"
        ));
    }

    Ok((
        max_live,
        16,
        tab5_id,
        lru_steps,
        TabRestoreMetrics {
            restored_url,
            target_scroll_y,
            restored_scroll_y,
            scroll_restored_accurately: scroll_ok,
        },
    ))
}

fn phase_capture_theme_and_size_matrix(
    win_work: WindowId,
    tab5_id: TabId,
    env: &mut SmokeEnv,
) -> Result<(), String> {
    execute_effects(with_controller_mut(|c| c.select_tab(win_work, tab5_id)).unwrap_or_default());
    wait_until_loaded(win_work, 4_000);

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    // SAFETY: Set 1280x800 content size.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    capture_png(win_work, env, "sumi-default-1280x800.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default());
    capture_png(win_work, env, "yuki-default-1280x800.png")?;

    // SAFETY: Resize to minimum 800x560 content size.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    }
    capture_png(win_work, env, "yuki-min-800x560.png")?;

    execute_effects(with_controller_mut(|c| c.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default());
    capture_png(win_work, env, "sumi-min-800x560.png")?;

    // SAFETY: Restore 1280x800 content size.
    unsafe {
        ss_macos_window_set_content_size(win_work.0, DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT);
    }
    Ok(())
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
    capture_png(win_work, env, "sumi-vault-candidates.png")?;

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

    let allowed_cross = perform_live_verified_autofill(win_work, untrusted_tab, "cipher-work");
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
        perform_live_verified_autofill(win_work, untrusted_tab, "cipher-work");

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

    // SAFETY: Consecutive `ss_macos_app_init()` while `activationPolicy` is already `Regular`
    // and live window/WebView/timer/KVO are active.
    let reinit_ok = unsafe { ss_macos_app_init() };
    pump_ms(40);
    if !reinit_ok {
        return Err(
            "consecutive ss_macos_app_init() failed when activationPolicy was already Regular"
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

fn prepare_packaged_bundle_and_bare_binary(
    temp_dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("resolve current_exe failed: {e}"))?;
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
    fs::create_dir_all(&macos_dir).map_err(|e| format!("create Contents/MacOS failed: {e}"))?;
    let app_exe = macos_dir.join("starstream-browser");
    fs::copy(&bare_bin, &app_exe).map_err(|e| format!("copy app_exe failed: {e}"))?;
    fs::set_permissions(&app_exe, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod app_exe failed: {e}"))?;

    let plist_bytes = run_checked_cmd(bare_str, &["--print-info-plist"])?;
    let plist_path = app_bundle.join("Contents").join("Info.plist");
    fs::write(&plist_path, plist_bytes).map_err(|e| format!("write Info.plist failed: {e}"))?;
    let plist_str = plist_path.to_str().ok_or("non-UTF-8 plist_path")?;
    let _ = run_checked_cmd("/usr/bin/plutil", &["-lint", plist_str])?;

    let bundle_str = app_bundle.to_str().ok_or("non-UTF-8 app_bundle path")?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--force", "--deep", "--sign", "-", bundle_str],
    )?;
    let _ = run_checked_cmd(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", bundle_str],
    )?;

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
    let _ = run_checked_cmd(
        "/usr/bin/open",
        &[
            "-n",
            "-a",
            bundle_str,
            "--args",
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
            && policy == 0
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
    if !alive || !app_ok || terminated || !finished || policy != 0 || !has_win {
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
            && policy == 0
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
    timeout: Duration,
    label: &str,
) -> Result<(Option<i32>, String), String> {
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", policy])
        .arg(exe)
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

    let bundled_state = temp_dir.join("headless-bundled-state.json");
    let (bundled_code, bundled_stderr) = run_headless_probe_with_timeout(
        bundled_policy,
        app_exe,
        &bundled_state,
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
