//! Non-intrusive background Windows real-window (`Win32` + `Direct2D` + `WebView2`) smoke
//! verification harness: Workspace Cookie isolation & deletion purge, 2-tab LRU limit & scroll
//! restore, expanded tab stack budget, OAuth popup window, and Sumi/Yuki PNG matrix capture.

use std::{
    fmt::Write as _,
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use uuid::Uuid;
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
};

use crate::{
    controller::AppController,
    tabs::TabId,
    theme::{SystemAppearance, ThemeMode},
    ui_state::parse_png_dimensions,
    windows::{
        ComGuard, capture_popup_composite_png, capture_window_composite_png, close_oauth_popup,
        drain_webview_events, execute_effects, init_runtime_with_controller,
        resize_window_client_logical, shutdown_runtime, sync_window_ui,
        webview::{pump_messages_for, pump_messages_until},
        with_runtime,
    },
    workspace::WindowId,
};

#[derive(Debug, Serialize)]
struct WindowsSmokeMetrics {
    foreground_never_stolen: bool,
    workspace_a_cookie: String,
    workspace_b_cookie_initial: String,
    workspace_b_cookie_after_set: String,
    workspace_a_cookie_after_b_delete: String,
    workspace_c_cookie_after_b_delete: String,
    max_live_webviews_normal: usize,
    restored_tab_url: String,
    restored_scroll_y: f64,
    live_webviews_stack_expanded: usize,
    live_webviews_stack_collapsed: usize,
    oauth_popup_opened_with_opener: bool,
    oauth_popup_closed_cleanly: bool,
    screenshots: Vec<String>,
}

struct SmokeHttpServer {
    base_url: String,
    stop: Arc<AtomicBool>,
}

impl SmokeHttpServer {
    fn start() -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        handle_http_client(stream);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            base_url: format!("http://127.0.0.1:{}", addr.port()),
            stop,
        })
    }
}

impl Drop for SmokeHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(addr) = self.base_url.strip_prefix("http://") {
            let _ = TcpStream::connect(addr);
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "loopback test server routes all smoke HTML fixtures in one match"
)]
fn handle_http_client(mut stream: TcpStream) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let target = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();

    let mut cookie_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("cookie")
        {
            v.trim().clone_into(&mut cookie_header);
        }
    }

    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let query_param = |key: &str| -> String {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == key)
            .map_or_else(String::new, |(_, v)| v.to_owned())
    };

    match path {
        "/set-cookie" => {
            let val = query_param("v");
            let body = format!(
                "<!doctype html><meta charset=\"utf-8\"><title>Set Cookie</title>\
                 <body style=\"margin:0;padding:24px;font-family:'Segoe UI',sans-serif;background:#131517;color:#eceff2\">\
                 <h1>Cookie Set: {val}</h1></body>"
            );
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Set-Cookie: ss_session={val}; Max-Age=3600; Path=/\r\nCache-Control: no-store\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        "/echo-cookie" => {
            let ss_val = cookie_header
                .split(';')
                .filter_map(|part| part.trim().split_once('='))
                .find(|(k, _)| k.trim() == "ss_session")
                .map_or_else(String::new, |(_, v)| v.trim().to_owned());
            let body = format!(
                "<!doctype html><meta charset=\"utf-8\"><title>Echo Cookie</title>\
                 <body style=\"margin:0;padding:24px;font-family:'Segoe UI',sans-serif;background:#131517;color:#eceff2\">\
                 <div id=\"cookie\">{ss_val}</div>\
                 <script>window.__cookie = {ss_json};</script></body>",
                ss_json = serde_json::to_string(&ss_val).unwrap_or_else(|_| "\"\"".to_owned())
            );
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        "/tall-scroll" => {
            let n = query_param("n");
            let mut sections = String::new();
            for i in 1..=14 {
                let _ = write!(
                    sections,
                    "<section style=\"height:220px;margin-bottom:16px;padding:18px;border-radius:8px;\
                     background:var(--card);border:1px solid var(--border);\">\
                     <h2 style=\"margin:0 0 8px 0;font-size:16px;\">Document #{n} — Section {i}</h2>\
                     <p style=\"margin:0;color:var(--muted);font-size:13px;\">Starstream Windows native shell + WebView2 Workspace isolation verification.</p>\
                     </section>"
                );
            }
            let body = format!(
                "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">\
                 <title>Spec Note #{n}</title><style>\
                 :root {{ color-scheme: light dark; --bg:#131517; --card:#22262a; --border:#2d3238; --fg:#eceff2; --muted:#97a0aa; }}\
                 @media (prefers-color-scheme: light) {{ :root {{ --bg:#f6f7f8; --card:#ffffff; --border:#dcdfe4; --fg:#1c2024; --muted:#586069; }} }}\
                 body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:'Segoe UI',sans-serif; }}\
                 </style></head><body><h1 style=\"margin:0 0 16px 0;font-size:20px;\">Starstream Spec Note #{n}</h1>{sections}</body></html>"
            );
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        "/popup-opener" => {
            let body = r#"<!doctype html><meta charset="utf-8"><title>OAuth Opener</title>
<body style="margin:0;padding:24px;font-family:'Segoe UI',sans-serif;background:#131517;color:#eceff2">
<h1>OAuth Opener</h1>
<script>
window.__popupAck = "";
window.addEventListener("message", function(ev) {
  if (ev.data && ev.data.type === "oauth_ready") {
    window.__popupAck = ev.data.status;
  }
});
window.openOAuth = function() {
  window.__child = window.open("/popup-child", "oauth", "width=480,height=600");
  return !!window.__child;
};
</script></body>"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        "/popup-child" => {
            let body = r#"<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>OAuth Consent</title>
<style>
:root { color-scheme: light dark; --bg:#131517; --card:#22262a; --border:#2d3238; --fg:#eceff2; --muted:#97a0aa; }
@media (prefers-color-scheme: light) { :root { --bg:#f6f7f8; --card:#ffffff; --border:#dcdfe4; --fg:#1c2024; --muted:#586069; } }
body { margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:'Segoe UI',sans-serif; }
.card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }
</style></head>
<body><div class="card"><h1 style="margin:0 0 8px 0;font-size:18px;">OAuth サインイン確認</h1>
<p style="margin:0;color:var(--muted);font-size:13px;">window.opener セッション連携を確認しています。</p></div>
<script>
window.__hasOpener = (window.opener !== null);
if (window.opener !== null) {
  window.opener.postMessage({ type: "oauth_ready", status: "connected" }, "*");
}
</script></body></html>"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        _ => {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }
}

fn check_foreground_not_ours(ours_pid: u32, stage: &str) -> Result<(), String> {
    // SAFETY: Reading current foreground HWND to confirm background smoke never stole focus.
    let fg: HWND = unsafe { GetForegroundWindow() };
    if !fg.is_invalid() {
        let mut fg_pid = 0u32;
        // SAFETY: Querying process ID owning foreground HWND.
        unsafe {
            let _ = GetWindowThreadProcessId(fg, Some(&raw mut fg_pid));
        }
        if fg_pid == ours_pid {
            return Err(format!(
                "smoke-verify violated non-intrusive guarantee: our process (pid {ours_pid}) stole foreground at {stage}"
            ));
        }
    }
    Ok(())
}

fn wait_active_tab_loaded(
    window_id: WindowId,
    expected_substr: &str,
    timeout: Duration,
) -> Result<(), String> {
    let ok = pump_messages_until(timeout, || {
        drain_webview_events();
        with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            let tid = win.active_tab?;
            let wv = win.webviews.get(&tid)?;
            let loading = *wv.is_loading.borrow();
            let cur_url = wv.current_url();
            Some(!loading && cur_url.contains(expected_substr))
        }) == Some(Some(true))
    });
    drain_webview_events();
    if ok {
        pump_messages_for(Duration::from_millis(120));
        drain_webview_events();
        Ok(())
    } else {
        let current = with_runtime(|rt| {
            rt.windows
                .get(&window_id)
                .and_then(|w| w.active_tab.and_then(|t| w.webviews.get(&t)))
                .map(crate::windows::webview::LiveWebView2::current_url)
        })
        .flatten()
        .unwrap_or_default();
        Err(format!(
            "timed out waiting for active tab to load '{expected_substr}' (current: '{current}')"
        ))
    }
}

fn eval_active_tab_js(window_id: WindowId, script: &str) -> Result<String, String> {
    let wv = with_runtime(|rt| {
        let win = rt.windows.get(&window_id)?;
        let tid = win.active_tab?;
        win.webviews.get(&tid).map(|l| l.webview.clone())
    })
    .flatten()
    .ok_or_else(|| "no active WebView2 for JS eval".to_owned())?;
    crate::windows::webview::eval_webview_js_sync(&wv, script, Duration::from_secs(6))
}

fn eval_active_tab_json_string(window_id: WindowId, script: &str) -> Result<String, String> {
    let raw = eval_active_tab_js(window_id, script)?;
    serde_json::from_str::<String>(&raw)
        .map_err(|e| format!("expected JSON string from JS '{script}', got '{raw}': {e}"))
}

fn live_webview_count(window_id: WindowId) -> usize {
    with_runtime(|rt| rt.windows.get(&window_id).map_or(0, |w| w.webviews.len())).unwrap_or(0)
}

fn navigate_and_wait(window_id: WindowId, url: &str, expect_substr: &str) -> Result<(), String> {
    let fx =
        with_runtime(|rt| rt.controller.submit_address_bar(window_id, url)).unwrap_or_default();
    execute_effects(fx);
    wait_active_tab_loaded(window_id, expect_substr, Duration::from_secs(15))
}

/// Runs the non-intrusive automated Windows native shell & `WebView2` smoke verification suite.
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification sequence coordinates cookie isolation, LRU/stack residency, OAuth popups, and PNG captures"
)]
pub fn run_smoke_verify(out_dir: &Path, state_path: Option<PathBuf>) -> Result<(), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create smoke out_dir {}: {e}", out_dir.display()))?;
    let ours_pid = std::process::id();
    let _com = ComGuard::init();
    check_foreground_not_ours(ours_pid, "startup")?;

    let server = SmokeHttpServer::start()?;
    let base = server.base_url.clone();

    let temp_root = std::env::temp_dir().join(format!("starstream-win-smoke-{}", Uuid::new_v4()));
    let effective_state = state_path.unwrap_or_else(|| temp_root.join("state.json"));
    if let Some(parent) = effective_state.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let controller = AppController::new_in_memory(effective_state.clone(), SystemAppearance::Dark);
    init_runtime_with_controller(controller, &effective_state, true, false)?;

    let run_res = (|| -> Result<WindowsSmokeMetrics, String> {
        let boot_fx =
            with_runtime(|rt| rt.controller.bootstrap_initial_window()).unwrap_or_default();
        execute_effects(boot_fx);
        drain_webview_events();

        let win_id = with_runtime(|rt| rt.controller.open_window_ids().into_iter().next())
            .flatten()
            .ok_or_else(|| "no initial browser window created".to_owned())?;
        resize_window_client_logical(win_id, 1280.0, 800.0)?;
        check_foreground_not_ours(ours_pid, "after initial window")?;

        // ------------------------------------------------------------------
        // 1. Workspace Cookie isolation & deletion purge
        // ------------------------------------------------------------------
        let primary_ws_id =
            with_runtime(|rt| rt.controller.persisted().registry.workspaces()[0].id())
                .ok_or_else(|| "missing default workspace A".to_owned())?;

        navigate_and_wait(win_id, &format!("{base}/set-cookie?v=alice"), "/set-cookie")?;
        navigate_and_wait(win_id, &format!("{base}/echo-cookie"), "/echo-cookie")?;
        let primary_cookie = eval_active_tab_json_string(win_id, "window.__cookie || ''")?;
        if primary_cookie != "alice" {
            return Err(format!(
                "Workspace A cookie expected 'alice', got '{primary_cookie}'"
            ));
        }

        // Create Workspace B and switch current window to it.
        let fx_b = with_runtime(|rt| {
            rt.controller
                .create_and_open_workspace(win_id, "Work B", None)
        })
        .unwrap_or_default();
        execute_effects(fx_b);
        drain_webview_events();
        let secondary_ws_id = with_runtime(|rt| {
            rt.controller
                .persisted()
                .registry
                .workspace_for_window(win_id)
        })
        .flatten()
        .ok_or_else(|| "missing workspace B".to_owned())?;
        if secondary_ws_id == primary_ws_id {
            return Err("Workspace B did not become distinct from Workspace A".to_owned());
        }

        navigate_and_wait(win_id, &format!("{base}/echo-cookie"), "/echo-cookie")?;
        let ws_b_initial = eval_active_tab_json_string(win_id, "window.__cookie || ''")?;
        if !ws_b_initial.is_empty() {
            return Err(format!(
                "Workspace B leaked cookie from Workspace A: '{ws_b_initial}'"
            ));
        }

        navigate_and_wait(win_id, &format!("{base}/set-cookie?v=bob"), "/set-cookie")?;
        navigate_and_wait(win_id, &format!("{base}/echo-cookie"), "/echo-cookie")?;
        let ws_b_after_set = eval_active_tab_json_string(win_id, "window.__cookie || ''")?;
        if ws_b_after_set != "bob" {
            return Err(format!(
                "Workspace B cookie expected 'bob', got '{ws_b_after_set}'"
            ));
        }

        // Delete Workspace B -> triggers ClearBrowsingDataAll + Profile Delete, returns to Workspace A.
        let fx_del = with_runtime(|rt| {
            rt.controller
                .confirm_delete_workspace(win_id, secondary_ws_id)
        })
        .unwrap_or_default();
        execute_effects(fx_del);
        drain_webview_events();
        check_foreground_not_ours(ours_pid, "after workspace B deletion")?;

        navigate_and_wait(win_id, &format!("{base}/echo-cookie"), "/echo-cookie")?;
        let ws_a_recheck = eval_active_tab_json_string(win_id, "window.__cookie || ''")?;
        if ws_a_recheck != "alice" {
            return Err(format!(
                "Workspace A cookie damaged after Workspace B deletion: got '{ws_a_recheck}'"
            ));
        }

        // Create fresh Workspace C and confirm no residual 'bob' or 'alice' cookie exists.
        let fx_c = with_runtime(|rt| {
            rt.controller
                .create_and_open_workspace(win_id, "Clean C", None)
        })
        .unwrap_or_default();
        execute_effects(fx_c);
        drain_webview_events();
        navigate_and_wait(win_id, &format!("{base}/echo-cookie"), "/echo-cookie")?;
        let fresh_cookie = eval_active_tab_json_string(win_id, "window.__cookie || ''")?;
        if !fresh_cookie.is_empty() {
            return Err(format!(
                "Workspace C unexpectedly saw residual cookie: '{fresh_cookie}'"
            ));
        }

        // Switch back to Workspace A for LRU, stack, OAuth, and visual PNG checks.
        let fx_back_a = with_runtime(|rt| {
            rt.controller
                .select_workspace_from_sheet(win_id, primary_ws_id)
        })
        .unwrap_or_default();
        execute_effects(fx_back_a);
        drain_webview_events();

        // ------------------------------------------------------------------
        // 2. Memory-saving 2-tab live limit, scroll restore, and tab stack budget
        // ------------------------------------------------------------------
        let tab1_url = format!("{base}/tall-scroll?n=1");
        navigate_and_wait(win_id, &tab1_url, "n=1")?;
        let tab1_id: TabId = with_runtime(|rt| rt.controller.active_tab_id(win_id))
            .flatten()
            .ok_or_else(|| "missing tab 1 id".to_owned())?;

        // Scroll tab 1 to y=420 and wait for JS scroll event message to reach AppController.
        let _ = eval_active_tab_js(win_id, "window.scrollTo(0, 420); window.scrollY;")?;
        pump_messages_for(Duration::from_millis(320));
        drain_webview_events();

        let mut max_live_normal = live_webview_count(win_id);
        let mut extra_tabs = Vec::new();
        for n in 2..=4 {
            let url = format!("{base}/tall-scroll?n={n}");
            let fx = with_runtime(|rt| rt.controller.open_new_tab(win_id, Some(&url)))
                .unwrap_or_default();
            execute_effects(fx);
            wait_active_tab_loaded(win_id, &format!("n={n}"), Duration::from_secs(15))?;
            let count = live_webview_count(win_id);
            max_live_normal = max_live_normal.max(count);
            if count > 2 {
                return Err(format!(
                    "normal Workspace exceeded 2 live WebView2 limit at tab {n}: {count}"
                ));
            }
            if let Some(tid) = with_runtime(|rt| rt.controller.active_tab_id(win_id)).flatten() {
                extra_tabs.push(tid);
            }
        }

        // Reselect evicted tab 1 and verify URL + scrollY >= 400 restored!
        let fx_sel1 =
            with_runtime(|rt| rt.controller.select_tab(win_id, tab1_id)).unwrap_or_default();
        execute_effects(fx_sel1);
        wait_active_tab_loaded(win_id, "n=1", Duration::from_secs(15))?;
        let scroll_deadline = Instant::now() + Duration::from_secs(5);
        let mut restored_scroll_y = 0.0;
        while Instant::now() < scroll_deadline {
            let raw = eval_active_tab_js(win_id, "Math.round(window.scrollY || 0)")?;
            restored_scroll_y = raw.trim().parse::<f64>().unwrap_or(0.0);
            if restored_scroll_y >= 400.0 {
                break;
            }
            pump_messages_for(Duration::from_millis(80));
        }
        let restored_tab_url = eval_active_tab_json_string(win_id, "window.location.href")?;
        if !restored_tab_url.contains("n=1") || restored_scroll_y < 400.0 {
            return Err(format!(
                "tab 1 restore failed: url='{restored_tab_url}', scrollY={restored_scroll_y}"
            ));
        }

        // Capture default 1280x800 and min 800x560 in Sumi and Yuki BEFORE stack creation.
        let mut screenshots = Vec::new();
        let capture = |name: &str, shots: &mut Vec<String>| -> Result<(), String> {
            let path = out_dir.join(name);
            let (pw, ph) = capture_window_composite_png(win_id, &path)?;
            let bytes = fs::read(&path).map_err(|e| format!("read captured PNG failed: {e}"))?;
            let (vw, vh) = parse_png_dimensions(&bytes)?;
            if (pw, ph) != (vw, vh) || vw == 0 || vh == 0 {
                return Err(format!("invalid PNG dimensions for {name}: {vw}x{vh}"));
            }
            shots.push(name.to_owned());
            Ok(())
        };

        // Sumi default 1280x800 & min 800x560
        let fx_sumi =
            with_runtime(|rt| rt.controller.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default();
        execute_effects(fx_sumi);
        resize_window_client_logical(win_id, 1280.0, 800.0)?;
        capture("sumi-default-1280x800.png", &mut screenshots)?;

        resize_window_client_logical(win_id, 800.0, 560.0)?;
        capture("sumi-min-800x560.png", &mut screenshots)?;

        // Yuki default 1280x800 & min 800x560
        let fx_yuki =
            with_runtime(|rt| rt.controller.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default();
        execute_effects(fx_yuki);
        resize_window_client_logical(win_id, 1280.0, 800.0)?;
        capture("yuki-default-1280x800.png", &mut screenshots)?;

        resize_window_client_logical(win_id, 800.0, 560.0)?;
        capture("yuki-min-800x560.png", &mut screenshots)?;

        // Back to Sumi 1280x800 for Workspace sheet capture.
        let fx_sumi2 =
            with_runtime(|rt| rt.controller.set_theme_mode(ThemeMode::Sumi)).unwrap_or_default();
        execute_effects(fx_sumi2);
        resize_window_client_logical(win_id, 1280.0, 800.0)?;

        let fx_sheet =
            with_runtime(|rt| rt.controller.open_workspace_sheet(win_id, true)).unwrap_or_default();
        execute_effects(fx_sheet);
        pump_messages_for(Duration::from_millis(80));
        capture("sumi-workspace-sheet-1280x800.png", &mut screenshots)?;

        let fx_dismiss =
            with_runtime(|rt| rt.controller.dismiss_overlay(win_id)).unwrap_or_default();
        execute_effects(fx_dismiss);
        pump_messages_for(Duration::from_millis(80));

        // Tab stack expanded (>= 3 live WebViews) -> collapsed (back to <= 2).
        let fx_stk = with_runtime(|rt| rt.controller.create_stack_from_tab(win_id, tab1_id))
            .unwrap_or_default();
        execute_effects(fx_stk);
        let stack_id = with_runtime(|rt| {
            let ws_id = rt
                .controller
                .persisted()
                .registry
                .workspace_for_window(win_id)?;
            rt.controller
                .persisted()
                .registry
                .workspace(ws_id)?
                .tabs()
                .stacks()
                .first()
                .map(|s| s.id)
        })
        .flatten()
        .ok_or_else(|| "failed to create tab stack".to_owned())?;

        for &tid in extra_tabs.iter().take(2) {
            let fx = with_runtime(|rt| rt.controller.move_tab_to_stack(win_id, tid, stack_id))
                .unwrap_or_default();
            execute_effects(fx);
        }
        // Visit all 3 tabs in the expanded stack so all 3 become live simultaneously.
        for &tid in extra_tabs.iter().take(2) {
            let fx = with_runtime(|rt| rt.controller.select_tab(win_id, tid)).unwrap_or_default();
            execute_effects(fx);
            pump_messages_for(Duration::from_millis(250));
            drain_webview_events();
        }
        let fx_re_t1 =
            with_runtime(|rt| rt.controller.select_tab(win_id, tab1_id)).unwrap_or_default();
        execute_effects(fx_re_t1);
        pump_messages_for(Duration::from_millis(250));
        drain_webview_events();

        let live_expanded = live_webview_count(win_id);
        if live_expanded < 3 {
            return Err(format!(
                "expanded tab stack should keep >= 3 live WebView2 instances, got {live_expanded}"
            ));
        }
        capture("sumi-stack-expanded-1280x800.png", &mut screenshots)?;

        // Collapse stack -> live count immediately returns to <= 2.
        let fx_col = with_runtime(|rt| rt.controller.toggle_stack_collapsed(win_id, stack_id))
            .unwrap_or_default();
        execute_effects(fx_col);
        drain_webview_events();
        let live_collapsed = live_webview_count(win_id);
        if live_collapsed > 2 {
            return Err(format!(
                "collapsing tab stack did not evict excess WebViews: got {live_collapsed}"
            ));
        }
        check_foreground_not_ours(ours_pid, "after stack collapse")?;

        // ------------------------------------------------------------------
        // 3. OAuth popup window (34px origin bar + window.opener + auto-close)
        // ------------------------------------------------------------------
        navigate_and_wait(win_id, &format!("{base}/popup-opener"), "/popup-opener")?;
        let open_ret = eval_active_tab_js(win_id, "window.openOAuth()")?;
        if open_ret.trim() != "true" {
            return Err(format!(
                "window.openOAuth() expected 'true' WindowProxy, got '{open_ret}'"
            ));
        }

        let popup_opened = pump_messages_until(Duration::from_secs(12), || {
            drain_webview_events();
            with_runtime(|rt| {
                rt.windows
                    .get(&win_id)
                    .is_some_and(|w| !w.popups.is_empty())
            }) == Some(true)
        });
        if !popup_opened {
            return Err("OAuth popup window did not open from window.open".to_owned());
        }
        let popup_id = with_runtime(|rt| {
            rt.windows
                .get(&win_id)
                .and_then(|w| w.popups.first())
                .map(|p| p.popup_id)
        })
        .flatten()
        .ok_or_else(|| "missing popup_id".to_owned())?;

        // Wait for popup-child to load and postMessage to opener.
        let handshake_ok = pump_messages_until(Duration::from_secs(12), || {
            drain_webview_events();
            eval_active_tab_json_string(win_id, "window.__popupAck || ''")
                .is_ok_and(|ack| ack == "connected")
        });
        if !handshake_ok {
            return Err("OAuth popup did not preserve window.opener postMessage".to_owned());
        }
        check_foreground_not_ours(ours_pid, "after OAuth popup opened")?;

        // Capture Sumi & Yuki OAuth popup PNGs.
        let _ = with_runtime(|rt| sync_window_ui(rt, win_id));
        let sumi_popup_path = out_dir.join("sumi-oauth-popup-default.png");
        let _ = capture_popup_composite_png(win_id, popup_id, &sumi_popup_path)?;
        screenshots.push("sumi-oauth-popup-default.png".to_owned());

        let fx_pop_yuki =
            with_runtime(|rt| rt.controller.set_theme_mode(ThemeMode::Yuki)).unwrap_or_default();
        execute_effects(fx_pop_yuki);
        pump_messages_for(Duration::from_millis(120));
        let yuki_popup_path = out_dir.join("yuki-oauth-popup-default.png");
        let _ = capture_popup_composite_png(win_id, popup_id, &yuki_popup_path)?;
        screenshots.push("yuki-oauth-popup-default.png".to_owned());

        // Trigger window.close() from inside the OAuth popup -> WindowCloseRequested closes it.
        let popup_wv = with_runtime(|rt| {
            rt.windows
                .get(&win_id)
                .and_then(|w| w.popups.iter().find(|p| p.popup_id == popup_id))
                .map(|p| p.webview.webview.clone())
        })
        .flatten();
        if let Some(pwv) = popup_wv {
            let _ = crate::windows::webview::eval_webview_js_sync(
                &pwv,
                "window.close()",
                Duration::from_secs(4),
            );
        }
        let closed = pump_messages_until(Duration::from_secs(6), || {
            drain_webview_events();
            with_runtime(|rt| rt.windows.get(&win_id).is_some_and(|w| w.popups.is_empty()))
                == Some(true)
        });
        if !closed {
            close_oauth_popup(win_id, popup_id);
        }
        check_foreground_not_ours(ours_pid, "final")?;

        Ok(WindowsSmokeMetrics {
            foreground_never_stolen: true,
            workspace_a_cookie: primary_cookie,
            workspace_b_cookie_initial: ws_b_initial,
            workspace_b_cookie_after_set: ws_b_after_set,
            workspace_a_cookie_after_b_delete: ws_a_recheck,
            workspace_c_cookie_after_b_delete: fresh_cookie,
            max_live_webviews_normal: max_live_normal,
            restored_tab_url,
            restored_scroll_y,
            live_webviews_stack_expanded: live_expanded,
            live_webviews_stack_collapsed: live_collapsed,
            oauth_popup_opened_with_opener: handshake_ok,
            oauth_popup_closed_cleanly: closed,
            screenshots,
        })
    })();

    shutdown_runtime();
    let _ = fs::remove_dir_all(&temp_root);

    let metrics = run_res?;
    let metrics_json = serde_json::to_string_pretty(&metrics)
        .map_err(|e| format!("serialize smoke metrics failed: {e}"))?;
    fs::write(out_dir.join("smoke-metrics.json"), metrics_json)
        .map_err(|e| format!("write smoke-metrics.json failed: {e}"))?;
    Ok(())
}
