//! `WebView2` environment, per-Workspace profile isolation, controller lifecycle,
//! scroll persistence, OAuth popup delegation, downloads, and PNG capture.

use std::{
    cell::RefCell,
    ffi::c_void,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use uuid::Uuid;
use webview2_com::{
    CapturePreviewCompletedHandler, ClearBrowsingDataCompletedHandler,
    ContextMenuRequestedEventHandler, CoreWebView2EnvironmentOptions,
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    CustomItemSelectedEventHandler, DocumentTitleChangedEventHandler, DownloadStartingEventHandler,
    ExecuteScriptCompletedHandler, FaviconChangedEventHandler, GetFaviconCompletedHandler,
    HistoryChangedEventHandler,
    Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG, COREWEBVIEW2_COLOR,
        COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND, COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED,
        COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED, COREWEBVIEW2_FAVICON_IMAGE_FORMAT_PNG,
        COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
        CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2, ICoreWebView2_4, ICoreWebView2_11,
        ICoreWebView2_13, ICoreWebView2_15, ICoreWebView2Controller, ICoreWebView2Controller2,
        ICoreWebView2Deferral, ICoreWebView2Environment, ICoreWebView2Environment9,
        ICoreWebView2Environment10, ICoreWebView2NewWindowRequestedEventArgs,
        ICoreWebView2Profile2, ICoreWebView2Profile8,
    },
    NavigationCompletedEventHandler, NavigationStartingEventHandler,
    NewWindowRequestedEventHandler, SourceChangedEventHandler, StateChangedEventHandler,
    WebMessageReceivedEventHandler, WindowCloseRequestedEventHandler, take_pwstr,
};
use windows::{
    Win32::{
        Foundation::{HGLOBAL, HWND, RECT},
        System::Com::{
            IStream, STATFLAG_NONAME, STATSTG, STREAM_SEEK_SET,
            StructuredStorage::CreateStreamOnHGlobal,
        },
        UI::{
            Shell::{FOLDERID_Downloads, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
            WindowsAndMessaging::{
                DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage,
            },
        },
    },
    core::{BOOL, Interface, PCWSTR, PWSTR},
};

use crate::{
    download::{DownloadPathRegistry, resolve_download_filename},
    tabs::{ScrollPosition, TabId},
    theme::{SUMI_PALETTE, YUKI_PALETTE},
    url_input::is_navigation_url_allowed,
    windows::layout::{should_open_as_oauth_popup, webview2_profile_name_for_workspace},
    workspace::WindowId,
};

const SCROLL_AND_CLICK_INIT_SCRIPT: &str = r#"(function() {
  if (window.__starstreamInitInstalled) return;
  window.__starstreamInitInstalled = true;
  let scrollTimer = null;
  function emitScroll() {
    scrollTimer = null;
    try {
      if (window.chrome && window.chrome.webview) {
        window.chrome.webview.postMessage(JSON.stringify({
          type: "scroll",
          x: Math.max(0, Math.round(window.scrollX || 0)),
          y: Math.max(0, Math.round(window.scrollY || 0))
        }));
      }
    } catch (_) {}
  }
  window.addEventListener("scroll", function() {
    if (scrollTimer !== null) return;
    scrollTimer = window.setTimeout(emitScroll, 120);
  }, { passive: true });
  function findLinkHref(target) {
    let node = target;
    while (node && node !== document) {
      if (node.tagName === "A" && node.href) return node.href;
      node = node.parentNode || (node.getRootNode && node.getRootNode().host);
    }
    return null;
  }
  document.addEventListener("click", function(ev) {
    const href = findLinkHref(ev.target);
    if (!href) return;
    if (ev.ctrlKey && !ev.altKey) {
      ev.preventDefault();
      ev.stopPropagation();
      window.chrome.webview.postMessage(JSON.stringify({ type: "link_click", action: "new_tab", url: href }));
    } else if (ev.shiftKey && !ev.ctrlKey && !ev.altKey) {
      ev.preventDefault();
      ev.stopPropagation();
      window.chrome.webview.postMessage(JSON.stringify({ type: "link_click", action: "tab_stack", url: href }));
    }
  }, true);
  document.addEventListener("auxclick", function(ev) {
    if (ev.button !== 1) return;
    const href = findLinkHref(ev.target);
    if (!href) return;
    ev.preventDefault();
    ev.stopPropagation();
    window.chrome.webview.postMessage(JSON.stringify({ type: "link_click", action: "new_tab", url: href }));
  }, true);
})();"#;

/// Encodes a Rust `&str` as a NUL-terminated UTF-16 buffer for Win32/COM APIs.
pub fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Pumps Win32 UI messages until `predicate()` returns `true` or `timeout` elapses.
pub fn pump_messages_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    let mut msg = MSG::default();
    while !predicate() {
        let mut drained = false;
        // SAFETY: Standard Win32 non-blocking message pump on the current UI thread.
        while unsafe { PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            drained = true;
            // SAFETY: Translating and dispatching valid dequeued Win32 message.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
            if predicate() {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return predicate();
        }
        if !drained {
            std::thread::sleep(Duration::from_millis(8));
        }
    }
    true
}

/// Pumps pending Win32 messages for `duration`.
pub fn pump_messages_for(duration: Duration) {
    let _ = pump_messages_until(duration, || false);
}

/// Resolves the user's Windows Downloads folder path via `SHGetKnownFolderPath`.
pub fn windows_downloads_dir() -> PathBuf {
    // SAFETY: `FOLDERID_Downloads` is a valid constant GUID; returned PWSTR freed by `take_pwstr`.
    if let Ok(pwstr) = unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, KF_FLAG_DEFAULT, None) } {
        let path_str = take_pwstr(pwstr);
        if !path_str.trim().is_empty() {
            return PathBuf::from(path_str);
        }
    }
    std::env::var_os("USERPROFILE")
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join("Downloads")
}

/// Events emitted by a live `WebView2` instance back to the Win32 shell runtime.
pub enum WebViewEvent {
    StateChanged {
        window_id: WindowId,
        tab_id: TabId,
        url: Option<String>,
        title: Option<String>,
        is_loading: bool,
        can_go_back: bool,
        can_go_forward: bool,
    },
    ScrollUpdated {
        window_id: WindowId,
        tab_id: TabId,
        scroll: ScrollPosition,
    },
    OpenLinkNewTab {
        window_id: WindowId,
        url: String,
    },
    OpenLinkInTabStack {
        window_id: WindowId,
        source_tab_id: TabId,
        url: String,
    },
    CopyText {
        window_id: WindowId,
        text: String,
        is_image_url: bool,
    },
    FaviconPng {
        window_id: WindowId,
        tab_id: TabId,
        page_url: String,
        png_bytes: Vec<u8>,
    },
    DownloadStarted {
        window_id: WindowId,
        filename: String,
    },
    DownloadFinished {
        window_id: WindowId,
        filename: String,
    },
    DownloadFailed {
        window_id: WindowId,
        filename: String,
        reason: String,
    },
    OpenOAuthPopup {
        window_id: WindowId,
        workspace_id: Uuid,
        opener_tab_id: TabId,
        url: String,
        width: f64,
        height: f64,
        deferral: ICoreWebView2Deferral,
        args: ICoreWebView2NewWindowRequestedEventArgs,
    },
    PopupOriginChanged {
        window_id: WindowId,
        popup_id: u64,
        url: String,
    },
    PopupCloseRequested {
        window_id: WindowId,
        popup_id: u64,
    },
}

/// Shared callback sink invoked synchronously from `WebView2` COM handlers on the UI thread.
pub type EventSink = Rc<dyn Fn(WebViewEvent)>;

/// Live `ICoreWebView2Controller` + `ICoreWebView2` wrapper owned by a browser tab or popup.
pub struct LiveWebView2 {
    pub controller: ICoreWebView2Controller,
    pub webview: ICoreWebView2,
    pub workspace_id: Uuid,
    pub is_loading: Rc<RefCell<bool>>,
}

impl LiveWebView2 {
    pub fn set_bounds(&self, rect: RECT) {
        // SAFETY: Valid RECT applied to a live ICoreWebView2Controller on the UI thread.
        unsafe {
            let _ = self.controller.SetBounds(rect);
        }
    }

    pub fn set_visible(&self, visible: bool) {
        // SAFETY: Setting visibility on a live ICoreWebView2Controller on the UI thread.
        unsafe {
            let _ = self.controller.SetIsVisible(visible);
        }
    }

    pub fn navigate(&self, url: &str) {
        let wide = to_wide_nul(url);
        // SAFETY: NUL-terminated UTF-16 URL passed to live ICoreWebView2::Navigate.
        if unsafe { self.webview.Navigate(PCWSTR(wide.as_ptr())) }.is_ok() {
            *self.is_loading.borrow_mut() = true;
        }
    }

    pub fn go_back(&self) {
        // SAFETY: Live ICoreWebView2::GoBack on the UI thread.
        if unsafe { self.webview.GoBack() }.is_ok() {
            *self.is_loading.borrow_mut() = true;
        }
    }

    pub fn go_forward(&self) {
        // SAFETY: Live ICoreWebView2::GoForward on the UI thread.
        if unsafe { self.webview.GoForward() }.is_ok() {
            *self.is_loading.borrow_mut() = true;
        }
    }

    pub fn reload(&self) {
        // SAFETY: Live ICoreWebView2::Reload on the UI thread.
        if unsafe { self.webview.Reload() }.is_ok() {
            *self.is_loading.borrow_mut() = true;
        }
    }

    pub fn stop(&self) {
        // SAFETY: Live ICoreWebView2::Stop on the UI thread.
        unsafe {
            let _ = self.webview.Stop();
        }
    }

    pub fn set_color_scheme(&self, is_dark: bool) {
        apply_theme_to_controller(&self.controller, &self.webview, is_dark);
    }

    pub fn current_url(&self) -> String {
        read_webview_url(&self.webview)
    }

    pub fn capture_preview_png(&self, timeout: Duration) -> Result<Vec<u8>, String> {
        capture_webview_png(&self.webview, timeout)
    }

    pub fn close(self) {
        // SAFETY: Closing a live ICoreWebView2Controller releases its Chromium renderer slot.
        unsafe {
            let _ = self.controller.Close();
        }
    }
}

fn read_webview_url(webview: &ICoreWebView2) -> String {
    let mut pwstr = PWSTR::null();
    // SAFETY: `Source` allocates a CoTaskMem PWSTR freed by `take_pwstr`.
    if unsafe { webview.Source(&raw mut pwstr) }.is_ok() {
        take_pwstr(pwstr)
    } else {
        String::new()
    }
}

fn read_webview_title(webview: &ICoreWebView2) -> String {
    let mut pwstr = PWSTR::null();
    // SAFETY: `DocumentTitle` allocates a CoTaskMem PWSTR freed by `take_pwstr`.
    if unsafe { webview.DocumentTitle(&raw mut pwstr) }.is_ok() {
        take_pwstr(pwstr)
    } else {
        String::new()
    }
}

fn read_nav_flags(webview: &ICoreWebView2) -> (bool, bool) {
    let mut back = BOOL(0);
    let mut fwd = BOOL(0);
    // SAFETY: Valid BOOL out-pointers passed to live ICoreWebView2.
    unsafe {
        let _ = webview.CanGoBack(&raw mut back);
        let _ = webview.CanGoForward(&raw mut fwd);
    }
    (back.as_bool(), fwd.as_bool())
}

fn apply_theme_to_controller(
    controller: &ICoreWebView2Controller,
    webview: &ICoreWebView2,
    is_dark: bool,
) {
    let bg = if is_dark {
        SUMI_PALETTE.surface
    } else {
        YUKI_PALETTE.surface
    };
    if let Ok(ctrl2) = controller.cast::<ICoreWebView2Controller2>() {
        let color = COREWEBVIEW2_COLOR {
            A: 255,
            R: bg.r,
            G: bg.g,
            B: bg.b,
        };
        // SAFETY: Valid COREWEBVIEW2_COLOR passed to live ICoreWebView2Controller2.
        unsafe {
            let _ = ctrl2.SetDefaultBackgroundColor(color);
        }
    }
    if let Ok(wv13) = webview.cast::<ICoreWebView2_13>() {
        // SAFETY: Valid live ICoreWebView2_13::Profile call.
        if let Ok(profile) = unsafe { wv13.Profile() } {
            let scheme = if is_dark {
                COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK
            } else {
                COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT
            };
            // SAFETY: Valid color scheme constant on live ICoreWebView2Profile.
            unsafe {
                let _ = profile.SetPreferredColorScheme(scheme);
            }
        }
    }
}

fn read_all_istream_bytes(stream: &IStream) -> Result<Vec<u8>, String> {
    // SAFETY: Seeking IStream back to byte offset 0 before reading.
    unsafe {
        stream
            .Seek(0, STREAM_SEEK_SET, None)
            .map_err(|e| format!("IStream::Seek failed: {e}"))?;
    }
    let mut stat = STATSTG::default();
    // SAFETY: Querying stream byte length with STATFLAG_NONAME (no allocated name to free).
    unsafe {
        stream
            .Stat(&raw mut stat, STATFLAG_NONAME)
            .map_err(|e| format!("IStream::Stat failed: {e}"))?;
    }
    let total = usize::try_from(stat.cbSize).map_err(|_| "IStream size exceeds usize")?;
    let mut buf = vec![0u8; total];
    let mut offset = 0usize;
    while offset < total {
        let remaining = u32::try_from(total - offset).unwrap_or(u32::MAX);
        let mut read_now = 0u32;
        // SAFETY: Writing at most `remaining` bytes into valid mutable slice `&mut buf[offset..]`.
        let hr = unsafe {
            stream.Read(
                buf[offset..].as_mut_ptr().cast::<c_void>(),
                remaining,
                Some(&raw mut read_now),
            )
        };
        if hr.is_err() {
            return Err(format!("IStream::Read failed: {hr:?}"));
        }
        if read_now == 0 {
            break;
        }
        offset += usize::try_from(read_now).unwrap_or(0);
    }
    buf.truncate(offset);
    Ok(buf)
}

/// Captures a PNG screenshot of a live `ICoreWebView2` via `CapturePreview`.
pub fn capture_webview_png(webview: &ICoreWebView2, timeout: Duration) -> Result<Vec<u8>, String> {
    // SAFETY: Creating an auto-freed HGLOBAL-backed COM IStream.
    let stream = unsafe { CreateStreamOnHGlobal(HGLOBAL::default(), true) }
        .map_err(|e| format!("CreateStreamOnHGlobal failed: {e}"))?;
    let done: Rc<RefCell<Option<Result<(), String>>>> = Rc::new(RefCell::new(None));
    let done_cb = Rc::clone(&done);
    let handler = CapturePreviewCompletedHandler::create(Box::new(move |hr_res| {
        *done_cb.borrow_mut() = Some(hr_res.map_err(|e| format!("CapturePreview failed: {e}")));
        Ok(())
    }));
    // SAFETY: Calling CapturePreview with valid IStream and COM completion handler.
    unsafe {
        webview
            .CapturePreview(
                COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
                &stream,
                &handler,
            )
            .map_err(|e| format!("CapturePreview call failed: {e}"))?;
    }
    if !pump_messages_until(timeout, || done.borrow().is_some()) {
        return Err("CapturePreview timed out".to_owned());
    }
    let res = done
        .borrow_mut()
        .take()
        .ok_or_else(|| "CapturePreview result missing".to_owned())?;
    res?;
    read_all_istream_bytes(&stream)
}

/// Executes JavaScript synchronously by pumping Win32 messages until `ExecuteScript` completes.
pub fn eval_webview_js_sync(
    webview: &ICoreWebView2,
    script: &str,
    timeout: Duration,
) -> Result<String, String> {
    let wide = to_wide_nul(script);
    let done: Rc<RefCell<Option<Result<String, String>>>> = Rc::new(RefCell::new(None));
    let done_cb = Rc::clone(&done);
    let handler = ExecuteScriptCompletedHandler::create(Box::new(move |hr_res, json| {
        *done_cb.borrow_mut() = Some(
            hr_res
                .map(|()| json)
                .map_err(|e| format!("ExecuteScript failed: {e}")),
        );
        Ok(())
    }));
    // SAFETY: Passing valid NUL-terminated UTF-16 script and COM handler to ExecuteScript.
    unsafe {
        webview
            .ExecuteScript(PCWSTR(wide.as_ptr()), &handler)
            .map_err(|e| format!("ExecuteScript call failed: {e}"))?;
    }
    if !pump_messages_until(timeout, || done.borrow().is_some()) {
        return Err("ExecuteScript timed out".to_owned());
    }
    done.borrow_mut()
        .take()
        .ok_or_else(|| "ExecuteScript result missing".to_owned())?
}

/// Shared `WebView2` environment hosting isolated Workspace profiles under `<state_dir>\webview2-data`.
#[derive(Clone)]
pub struct WebView2EnvironmentManager {
    env: ICoreWebView2Environment,
    downloads_registry: Rc<DownloadPathRegistry>,
}

impl WebView2EnvironmentManager {
    pub fn initialize(user_data_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(user_data_dir)
            .map_err(|e| format!("failed to create WebView2 data directory: {e}"))?;
        let data_dir_str = user_data_dir.to_string_lossy().into_owned();
        let data_dir_wide = to_wide_nul(&data_dir_str);

        let options = CoreWebView2EnvironmentOptions::default();
        let env_opts: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2EnvironmentOptions =
            options.into();

        let slot: Rc<RefCell<Option<Result<ICoreWebView2Environment, String>>>> =
            Rc::new(RefCell::new(None));
        let slot_cb = Rc::clone(&slot);
        let handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
            move |hr_res, env_opt| {
                let outcome = hr_res
                    .map_err(|e| format!("CreateCoreWebView2EnvironmentWithOptions failed: {e}"))
                    .and_then(|()| {
                        env_opt.ok_or_else(|| "WebView2 environment returned None".to_owned())
                    });
                *slot_cb.borrow_mut() = Some(outcome);
                Ok(())
            },
        ));

        // SAFETY: Valid user data folder, environment options, and completion handler.
        unsafe {
            CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                PCWSTR(data_dir_wide.as_ptr()),
                &env_opts,
                &handler,
            )
            .map_err(|e| format!("CreateCoreWebView2EnvironmentWithOptions call failed: {e}"))?;
        }

        if !pump_messages_until(Duration::from_secs(20), || slot.borrow().is_some()) {
            return Err("WebView2 environment initialization timed out".to_owned());
        }
        let env = slot
            .borrow_mut()
            .take()
            .ok_or_else(|| "WebView2 environment slot empty".to_owned())??;

        Ok(Self {
            env,
            downloads_registry: Rc::new(DownloadPathRegistry::default()),
        })
    }

    fn create_raw_controller(
        &self,
        parent_hwnd: HWND,
        workspace_id: Uuid,
    ) -> Result<ICoreWebView2Controller, String> {
        let env10: ICoreWebView2Environment10 = self
            .env
            .cast()
            .map_err(|e| format!("ICoreWebView2Environment10 unavailable: {e}"))?;
        // SAFETY: Creating controller options on a live ICoreWebView2Environment10.
        let ctrl_opts = unsafe { env10.CreateCoreWebView2ControllerOptions() }
            .map_err(|e| format!("CreateCoreWebView2ControllerOptions failed: {e}"))?;

        let profile_name = webview2_profile_name_for_workspace(workspace_id);
        let profile_wide = to_wide_nul(&profile_name);
        // SAFETY: Valid NUL-terminated ASCII profile name matching WebView2 constraints.
        unsafe {
            ctrl_opts
                .SetProfileName(PCWSTR(profile_wide.as_ptr()))
                .map_err(|e| format!("SetProfileName({profile_name}) failed: {e}"))?;
            let _ = ctrl_opts.SetIsInPrivateModeEnabled(false);
        }

        let slot: Rc<RefCell<Option<Result<ICoreWebView2Controller, String>>>> =
            Rc::new(RefCell::new(None));
        let slot_cb = Rc::clone(&slot);
        let handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
            move |hr_res, ctrl_opt| {
                let outcome = hr_res
                    .map_err(|e| format!("CreateCoreWebView2ControllerWithOptions failed: {e}"))
                    .and_then(|()| {
                        ctrl_opt.ok_or_else(|| "WebView2 controller returned None".to_owned())
                    });
                *slot_cb.borrow_mut() = Some(outcome);
                Ok(())
            },
        ));

        // SAFETY: Creating controller attached to live parent HWND with profile options.
        unsafe {
            env10
                .CreateCoreWebView2ControllerWithOptions(parent_hwnd, &ctrl_opts, &handler)
                .map_err(|e| format!("CreateCoreWebView2ControllerWithOptions call failed: {e}"))?;
        }

        if !pump_messages_until(Duration::from_secs(20), || slot.borrow().is_some()) {
            return Err("WebView2 controller creation timed out".to_owned());
        }
        slot.borrow_mut()
            .take()
            .ok_or_else(|| "WebView2 controller slot empty".to_owned())?
    }

    /// Creates a browser tab `LiveWebView2` bound to `workspace_id`'s isolated `WebView2` profile.
    #[expect(
        clippy::too_many_arguments,
        reason = "tab WebView2 initialization requires parent window, IDs, geometry, URL, scroll, theme, and sink"
    )]
    pub fn spawn_tab_webview(
        &self,
        parent_hwnd: HWND,
        window_id: WindowId,
        workspace_id: Uuid,
        tab_id: TabId,
        bounds: RECT,
        initial_url: &str,
        initial_scroll: ScrollPosition,
        is_dark: bool,
        visible: bool,
        sink: &EventSink,
    ) -> Result<LiveWebView2, String> {
        let controller = self.create_raw_controller(parent_hwnd, workspace_id)?;
        // SAFETY: Retrieving core WebView2 interface from freshly created controller.
        let webview = unsafe { controller.CoreWebView2() }
            .map_err(|e| format!("CoreWebView2() failed: {e}"))?;

        apply_theme_to_controller(&controller, &webview, is_dark);
        // SAFETY: Applying initial bounds and visibility on live controller.
        unsafe {
            let _ = controller.SetBounds(bounds);
            let _ = controller.SetIsVisible(visible);
        }

        // Inject scroll observer and Ctrl/Shift/Middle link-click interceptor.
        let init_script_wide = to_wide_nul(SCROLL_AND_CLICK_INIT_SCRIPT);
        // SAFETY: Passing valid UTF-16 init script to live ICoreWebView2.
        unsafe {
            let _ = webview
                .AddScriptToExecuteOnDocumentCreated(PCWSTR(init_script_wide.as_ptr()), None);
        }

        let is_loading = Rc::new(RefCell::new(false));
        let pending_scroll = Rc::new(RefCell::new(
            (initial_scroll.x > 0.5 || initial_scroll.y > 0.5).then_some(initial_scroll),
        ));

        self.attach_tab_handlers(
            &webview,
            window_id,
            workspace_id,
            tab_id,
            &is_loading,
            &pending_scroll,
            sink,
        );

        let live = LiveWebView2 {
            controller,
            webview,
            workspace_id,
            is_loading,
        };
        if !initial_url.is_empty() {
            live.navigate(initial_url);
        }
        Ok(live)
    }

    /// Creates a child `LiveWebView2` for an OAuth popup window sharing `workspace_id`'s profile.
    #[expect(
        clippy::too_many_arguments,
        reason = "popup WebView2 creation links parent HWND, workspace profile, popup ID, bounds, theme, and event sink"
    )]
    pub fn spawn_popup_webview(
        &self,
        popup_hwnd: HWND,
        window_id: WindowId,
        workspace_id: Uuid,
        popup_id: u64,
        bounds: RECT,
        is_dark: bool,
        sink: &EventSink,
    ) -> Result<LiveWebView2, String> {
        let controller = self.create_raw_controller(popup_hwnd, workspace_id)?;
        // SAFETY: Retrieving core WebView2 interface from freshly created popup controller.
        let webview = unsafe { controller.CoreWebView2() }
            .map_err(|e| format!("popup CoreWebView2() failed: {e}"))?;

        apply_theme_to_controller(&controller, &webview, is_dark);
        // SAFETY: Applying initial popup WebView bounds and visibility.
        unsafe {
            let _ = controller.SetBounds(bounds);
            let _ = controller.SetIsVisible(true);
        }

        let is_loading = Rc::new(RefCell::new(false));

        // Track origin/URL changes for the 34px read-only popup header.
        {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = SourceChangedEventHandler::create(Box::new(move |wv_opt, _| {
                if let Some(wv) = wv_opt {
                    let url = read_webview_url(&wv);
                    sink_c(WebViewEvent::PopupOriginChanged {
                        window_id,
                        popup_id,
                        url,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching SourceChanged handler to live popup WebView2.
            unsafe {
                let _ = webview.add_SourceChanged(&handler, &raw mut token);
            }
        }
        {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = NavigationCompletedEventHandler::create(Box::new(move |wv_opt, _| {
                if let Some(wv) = wv_opt {
                    let url = read_webview_url(&wv);
                    sink_c(WebViewEvent::PopupOriginChanged {
                        window_id,
                        popup_id,
                        url,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching NavigationCompleted handler to live popup WebView2.
            unsafe {
                let _ = webview.add_NavigationCompleted(&handler, &raw mut token);
            }
        }
        {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = WindowCloseRequestedEventHandler::create(Box::new(move |_, _| {
                sink_c(WebViewEvent::PopupCloseRequested {
                    window_id,
                    popup_id,
                });
                Ok(())
            }));
            // SAFETY: Attaching WindowCloseRequested handler to auto-close OAuth popup.
            unsafe {
                let _ = webview.add_WindowCloseRequested(&handler, &raw mut token);
            }
        }

        Ok(LiveWebView2 {
            controller,
            webview,
            workspace_id,
            is_loading,
        })
    }

    /// Clears all browsing data (cookies, storage, cache) and deletes the `WebView2` profile
    /// associated with `workspace_id`. Caller must close all live controllers for `workspace_id` first.
    pub fn purge_workspace_profile(
        &self,
        hidden_host_hwnd: HWND,
        workspace_id: Uuid,
    ) -> Result<(), String> {
        let controller = self.create_raw_controller(hidden_host_hwnd, workspace_id)?;
        // SAFETY: Setting temporary controller invisible before purging its profile.
        unsafe {
            let _ = controller.SetIsVisible(false);
        }
        // SAFETY: Obtaining ICoreWebView2 from temporary controller.
        let webview = unsafe { controller.CoreWebView2() }
            .map_err(|e| format!("purge CoreWebView2 failed: {e}"))?;

        if let Ok(wv13) = webview.cast::<ICoreWebView2_13>() {
            // SAFETY: Reading profile from live ICoreWebView2_13.
            if let Ok(profile) = unsafe { wv13.Profile() } {
                if let Ok(profile2) = profile.cast::<ICoreWebView2Profile2>() {
                    let cleared: Rc<RefCell<Option<Result<(), String>>>> =
                        Rc::new(RefCell::new(None));
                    let cleared_cb = Rc::clone(&cleared);
                    let handler =
                        ClearBrowsingDataCompletedHandler::create(Box::new(move |hr_res| {
                            *cleared_cb.borrow_mut() = Some(
                                hr_res.map_err(|e| format!("ClearBrowsingDataAll failed: {e}")),
                            );
                            Ok(())
                        }));
                    // SAFETY: Invoking ClearBrowsingDataAll with valid COM completion handler.
                    if unsafe { profile2.ClearBrowsingDataAll(&handler) }.is_ok() {
                        let _ = pump_messages_until(Duration::from_secs(10), || {
                            cleared.borrow().is_some()
                        });
                    }
                }
                if let Ok(profile8) = profile.cast::<ICoreWebView2Profile8>() {
                    // SAFETY: Requesting deletion of the workspace profile on supported WebView2 runtimes.
                    unsafe {
                        let _ = profile8.Delete();
                    }
                }
            }
        }

        // SAFETY: Closing temporary purge controller cleanly.
        unsafe {
            let _ = controller.Close();
        }
        pump_messages_for(Duration::from_millis(80));
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "wires all WebView2 navigation, message, download, favicon, popup, and context-menu handlers cleanly"
    )]
    fn attach_tab_handlers(
        &self,
        webview: &ICoreWebView2,
        window_id: WindowId,
        workspace_id: Uuid,
        tab_id: TabId,
        is_loading: &Rc<RefCell<bool>>,
        pending_scroll: &Rc<RefCell<Option<ScrollPosition>>>,
        sink: &EventSink,
    ) {
        // NavigationStarting
        {
            let sink_c = Rc::clone(sink);
            let loading_c = Rc::clone(is_loading);
            let mut token = 0i64;
            let handler =
                NavigationStartingEventHandler::create(Box::new(move |wv_opt, args_opt| {
                    if let Some(args) = args_opt {
                        let mut uri_pw = PWSTR::null();
                        // SAFETY: `Uri` returns a CoTaskMem PWSTR freed by `take_pwstr`.
                        let uri = if unsafe { args.Uri(&raw mut uri_pw) }.is_ok() {
                            take_pwstr(uri_pw)
                        } else {
                            String::new()
                        };
                        if !uri.is_empty() && !is_navigation_url_allowed(&uri, true, false) {
                            // SAFETY: Cancelling disallowed navigation scheme.
                            unsafe {
                                let _ = args.SetCancel(true);
                            }
                            return Ok(());
                        }
                        *loading_c.borrow_mut() = true;
                        let (can_back, can_fwd) =
                            wv_opt.as_ref().map_or((false, false), read_nav_flags);
                        sink_c(WebViewEvent::StateChanged {
                            window_id,
                            tab_id,
                            url: (!uri.is_empty()).then_some(uri),
                            title: None,
                            is_loading: true,
                            can_go_back: can_back,
                            can_go_forward: can_fwd,
                        });
                    }
                    Ok(())
                }));
            // SAFETY: Attaching NavigationStarting handler to live WebView2.
            unsafe {
                let _ = webview.add_NavigationStarting(&handler, &raw mut token);
            }
        }

        // NavigationCompleted (+ scroll restoration)
        {
            let sink_c = Rc::clone(sink);
            let loading_c = Rc::clone(is_loading);
            let scroll_c = Rc::clone(pending_scroll);
            let mut token = 0i64;
            let handler = NavigationCompletedEventHandler::create(Box::new(move |wv_opt, _| {
                *loading_c.borrow_mut() = false;
                if let Some(wv) = wv_opt {
                    let url = read_webview_url(&wv);
                    let title = read_webview_title(&wv);
                    let (can_back, can_fwd) = read_nav_flags(&wv);
                    if let Some(target_scroll) = scroll_c.borrow_mut().take()
                        && (target_scroll.x > 0.5 || target_scroll.y > 0.5)
                    {
                        let js = format!(
                            "window.scrollTo({:.0}, {:.0}); requestAnimationFrame(function(){{ window.scrollTo({:.0}, {:.0}); }});",
                            target_scroll.x, target_scroll.y, target_scroll.x, target_scroll.y
                        );
                        let wide = to_wide_nul(&js);
                        // SAFETY: Executing scroll restoration JS on live WebView2 after navigation completes.
                        unsafe {
                            let _ = wv.ExecuteScript(PCWSTR(wide.as_ptr()), None);
                        }
                    }
                    sink_c(WebViewEvent::StateChanged {
                        window_id,
                        tab_id,
                        url: (!url.is_empty()).then_some(url),
                        title: (!title.is_empty()).then_some(title),
                        is_loading: false,
                        can_go_back: can_back,
                        can_go_forward: can_fwd,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching NavigationCompleted handler to live WebView2.
            unsafe {
                let _ = webview.add_NavigationCompleted(&handler, &raw mut token);
            }
        }

        // SourceChanged / HistoryChanged / DocumentTitleChanged
        {
            let sink_c = Rc::clone(sink);
            let loading_c = Rc::clone(is_loading);
            let mut token = 0i64;
            let handler = SourceChangedEventHandler::create(Box::new(move |wv_opt, _| {
                if let Some(wv) = wv_opt {
                    let url = read_webview_url(&wv);
                    let (can_back, can_fwd) = read_nav_flags(&wv);
                    sink_c(WebViewEvent::StateChanged {
                        window_id,
                        tab_id,
                        url: (!url.is_empty()).then_some(url),
                        title: None,
                        is_loading: *loading_c.borrow(),
                        can_go_back: can_back,
                        can_go_forward: can_fwd,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching SourceChanged handler to live WebView2.
            unsafe {
                let _ = webview.add_SourceChanged(&handler, &raw mut token);
            }
        }
        {
            let sink_c = Rc::clone(sink);
            let loading_c = Rc::clone(is_loading);
            let mut token = 0i64;
            let handler = HistoryChangedEventHandler::create(Box::new(move |wv_opt, _| {
                if let Some(wv) = wv_opt {
                    let (can_back, can_fwd) = read_nav_flags(&wv);
                    sink_c(WebViewEvent::StateChanged {
                        window_id,
                        tab_id,
                        url: None,
                        title: None,
                        is_loading: *loading_c.borrow(),
                        can_go_back: can_back,
                        can_go_forward: can_fwd,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching HistoryChanged handler to live WebView2.
            unsafe {
                let _ = webview.add_HistoryChanged(&handler, &raw mut token);
            }
        }
        {
            let sink_c = Rc::clone(sink);
            let loading_c = Rc::clone(is_loading);
            let mut token = 0i64;
            let handler = DocumentTitleChangedEventHandler::create(Box::new(move |wv_opt, _| {
                if let Some(wv) = wv_opt {
                    let title = read_webview_title(&wv);
                    let (can_back, can_fwd) = read_nav_flags(&wv);
                    sink_c(WebViewEvent::StateChanged {
                        window_id,
                        tab_id,
                        url: None,
                        title: Some(title),
                        is_loading: *loading_c.borrow(),
                        can_go_back: can_back,
                        can_go_forward: can_fwd,
                    });
                }
                Ok(())
            }));
            // SAFETY: Attaching DocumentTitleChanged handler to live WebView2.
            unsafe {
                let _ = webview.add_DocumentTitleChanged(&handler, &raw mut token);
            }
        }

        // WebMessageReceived (scroll tracking + Ctrl/Shift/Middle link click)
        {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = WebMessageReceivedEventHandler::create(Box::new(move |_, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                let mut pw = PWSTR::null();
                // SAFETY: Reading web message string allocated via CoTaskMem.
                let raw = if unsafe { args.TryGetWebMessageAsString(&raw mut pw) }.is_ok() {
                    take_pwstr(pw)
                } else {
                    return Ok(());
                };
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return Ok(());
                };
                match val.get("type").and_then(serde_json::Value::as_str) {
                    Some("scroll") => {
                        let x = val
                            .get("x")
                            .and_then(serde_json::Value::as_f64)
                            .unwrap_or(0.0);
                        let y = val
                            .get("y")
                            .and_then(serde_json::Value::as_f64)
                            .unwrap_or(0.0);
                        sink_c(WebViewEvent::ScrollUpdated {
                            window_id,
                            tab_id,
                            scroll: ScrollPosition::new(x, y),
                        });
                    }
                    Some("link_click") => {
                        let action = val
                            .get("action")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        let url = val
                            .get("url")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        if !url.is_empty() && is_navigation_url_allowed(url, true, true) {
                            match action {
                                "new_tab" => sink_c(WebViewEvent::OpenLinkNewTab {
                                    window_id,
                                    url: url.to_owned(),
                                }),
                                "tab_stack" => sink_c(WebViewEvent::OpenLinkInTabStack {
                                    window_id,
                                    source_tab_id: tab_id,
                                    url: url.to_owned(),
                                }),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                Ok(())
            }));
            // SAFETY: Attaching WebMessageReceived handler to live WebView2.
            unsafe {
                let _ = webview.add_WebMessageReceived(&handler, &raw mut token);
            }
        }

        // NewWindowRequested (OAuth sized popup vs target="_blank" new tab)
        {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = NewWindowRequestedEventHandler::create(Box::new(move |_, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                let mut uri_pw = PWSTR::null();
                // SAFETY: Reading requested URI string from NewWindowRequestedEventArgs.
                let uri = if unsafe { args.Uri(&raw mut uri_pw) }.is_ok() {
                    take_pwstr(uri_pw)
                } else {
                    String::new()
                };
                let mut has_size = BOOL(0);
                let mut width = 0u32;
                let mut height = 0u32;
                // SAFETY: Inspecting WindowFeatures on live NewWindowRequestedEventArgs.
                if let Ok(features) = unsafe { args.WindowFeatures() } {
                    // SAFETY: Reading HasSize, Width, Height out-parameters.
                    unsafe {
                        let _ = features.HasSize(&raw mut has_size);
                        let _ = features.Width(&raw mut width);
                        let _ = features.Height(&raw mut height);
                    }
                }
                if let Some((pw, ph)) =
                    should_open_as_oauth_popup(has_size.as_bool(), width, height)
                {
                    // SAFETY: Obtaining deferral so we can create popup WebView2 and call SetNewWindow.
                    if let Ok(deferral) = unsafe { args.GetDeferral() } {
                        sink_c(WebViewEvent::OpenOAuthPopup {
                            window_id,
                            workspace_id,
                            opener_tab_id: tab_id,
                            url: uri,
                            width: pw,
                            height: ph,
                            deferral,
                            args,
                        });
                    }
                } else {
                    // SAFETY: Handling target="_blank" in-app as a new tab in the same Workspace.
                    unsafe {
                        let _ = args.SetHandled(true);
                    }
                    if !uri.is_empty() && is_navigation_url_allowed(&uri, true, true) {
                        sink_c(WebViewEvent::OpenLinkNewTab {
                            window_id,
                            url: uri,
                        });
                    }
                }
                Ok(())
            }));
            // SAFETY: Attaching NewWindowRequested handler to live WebView2.
            unsafe {
                let _ = webview.add_NewWindowRequested(&handler, &raw mut token);
            }
        }

        // DownloadStarting (ICoreWebView2_4)
        if let Ok(wv4) = webview.cast::<ICoreWebView2_4>() {
            let sink_c = Rc::clone(sink);
            let dl_reg = Rc::clone(&self.downloads_registry);
            let mut token = 0i64;
            let handler = DownloadStartingEventHandler::create(Box::new(move |_, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                let mut raw_path_pw = PWSTR::null();
                // SAFETY: Reading suggested download path from DownloadStartingEventArgs.
                let suggested_path = if unsafe { args.ResultFilePath(&raw mut raw_path_pw) }.is_ok()
                {
                    take_pwstr(raw_path_pw)
                } else {
                    String::new()
                };
                let suggested_name = Path::new(&suggested_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("download");
                let clean_name = resolve_download_filename(suggested_name, None);
                let dl_dir = windows_downloads_dir();
                if let Ok((dest_path, final_name)) =
                    dl_reg.reserve_download_path(&dl_dir, &clean_name)
                {
                    let dest_str = dest_path.to_string_lossy().into_owned();
                    let dest_wide = to_wide_nul(&dest_str);
                    // SAFETY: Setting sanitized unique destination path and suppressing default dialog.
                    unsafe {
                        let _ = args.SetResultFilePath(PCWSTR(dest_wide.as_ptr()));
                        let _ = args.SetHandled(true);
                    }
                    sink_c(WebViewEvent::DownloadStarted {
                        window_id,
                        filename: final_name.clone(),
                    });
                    // SAFETY: Observing download operation completion/interruption.
                    if let Ok(op) = unsafe { args.DownloadOperation() } {
                        let sink_op = Rc::clone(&sink_c);
                        let reg_op = Rc::clone(&dl_reg);
                        let path_op = dest_path;
                        let name_op = final_name;
                        let mut st_token = 0i64;
                        let st_handler =
                            StateChangedEventHandler::create(Box::new(move |op_opt, _| {
                                if let Some(operation) = op_opt {
                                    let mut state = COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED;
                                    // SAFETY: Querying download operation state.
                                    if unsafe { operation.State(&raw mut state) }.is_ok() {
                                        if state == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED {
                                            reg_op.release_download_path(&path_op);
                                            sink_op(WebViewEvent::DownloadFinished {
                                                window_id,
                                                filename: name_op.clone(),
                                            });
                                        } else if state == COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED {
                                            reg_op.release_download_path(&path_op);
                                            sink_op(WebViewEvent::DownloadFailed {
                                                window_id,
                                                filename: name_op.clone(),
                                                reason: "中断されました".to_owned(),
                                            });
                                        }
                                    }
                                }
                                Ok(())
                            }));
                        // SAFETY: Attaching StateChanged handler to live download operation.
                        unsafe {
                            let _ = op.add_StateChanged(&st_handler, &raw mut st_token);
                        }
                    }
                }
                Ok(())
            }));
            // SAFETY: Attaching DownloadStarting handler to live ICoreWebView2_4.
            unsafe {
                let _ = wv4.add_DownloadStarting(&handler, &raw mut token);
            }
        }

        // ContextMenuRequested (ICoreWebView2_11 + ICoreWebView2Environment9)
        if let (Ok(wv11), Ok(env9)) = (
            webview.cast::<ICoreWebView2_11>(),
            self.env.cast::<ICoreWebView2Environment9>(),
        ) {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = ContextMenuRequestedEventHandler::create(Box::new(move |_, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                // SAFETY: Reading context menu target and item collection on UI thread.
                let (Ok(target), Ok(items)) = (unsafe { args.ContextMenuTarget() }, unsafe {
                    args.MenuItems()
                }) else {
                    return Ok(());
                };
                let mut has_link = BOOL(0);
                let mut has_src = BOOL(0);
                // SAFETY: Querying link/source flags on live ContextMenuTarget.
                unsafe {
                    let _ = target.HasLinkUri(&raw mut has_link);
                    let _ = target.HasSourceUri(&raw mut has_src);
                }
                let mut insert_idx = 0u32;
                if has_link.as_bool() {
                    let mut link_pw = PWSTR::null();
                    // SAFETY: Reading link URI string from ContextMenuTarget.
                    let link_url = if unsafe { target.LinkUri(&raw mut link_pw) }.is_ok() {
                        take_pwstr(link_pw)
                    } else {
                        String::new()
                    };
                    if !link_url.is_empty() && is_navigation_url_allowed(&link_url, true, true) {
                        add_custom_menu_item(
                            &env9,
                            &items,
                            &mut insert_idx,
                            "新しいタブで開く",
                            {
                                let s = Rc::clone(&sink_c);
                                let u = link_url.clone();
                                move || {
                                    s(WebViewEvent::OpenLinkNewTab {
                                        window_id,
                                        url: u.clone(),
                                    });
                                }
                            },
                        );
                        add_custom_menu_item(
                            &env9,
                            &items,
                            &mut insert_idx,
                            "タブスタックで開く",
                            {
                                let s = Rc::clone(&sink_c);
                                let u = link_url.clone();
                                move || {
                                    s(WebViewEvent::OpenLinkInTabStack {
                                        window_id,
                                        source_tab_id: tab_id,
                                        url: u.clone(),
                                    });
                                }
                            },
                        );
                        add_custom_menu_item(
                            &env9,
                            &items,
                            &mut insert_idx,
                            "リンクのURLをコピー",
                            {
                                let s = Rc::clone(&sink_c);
                                move || {
                                    s(WebViewEvent::CopyText {
                                        window_id,
                                        text: link_url.clone(),
                                        is_image_url: false,
                                    });
                                }
                            },
                        );
                    }
                }
                if has_src.as_bool() {
                    let mut src_pw = PWSTR::null();
                    // SAFETY: Reading image/media source URI from ContextMenuTarget.
                    let src_url = if unsafe { target.SourceUri(&raw mut src_pw) }.is_ok() {
                        take_pwstr(src_pw)
                    } else {
                        String::new()
                    };
                    if !src_url.is_empty() {
                        add_custom_menu_item(
                            &env9,
                            &items,
                            &mut insert_idx,
                            "画像のURLをコピー",
                            {
                                let s = Rc::clone(&sink_c);
                                move || {
                                    s(WebViewEvent::CopyText {
                                        window_id,
                                        text: src_url.clone(),
                                        is_image_url: true,
                                    });
                                }
                            },
                        );
                    }
                }
                Ok(())
            }));
            // SAFETY: Attaching ContextMenuRequested handler to live ICoreWebView2_11.
            unsafe {
                let _ = wv11.add_ContextMenuRequested(&handler, &raw mut token);
            }
        }

        // FaviconChanged (ICoreWebView2_15)
        if let Ok(wv15) = webview.cast::<ICoreWebView2_15>() {
            let sink_c = Rc::clone(sink);
            let mut token = 0i64;
            let handler = FaviconChangedEventHandler::create(Box::new(move |wv_opt, _| {
                let Some(wv) = wv_opt else {
                    return Ok(());
                };
                let page_url = read_webview_url(&wv);
                let Ok(wv15_inner) = wv.cast::<ICoreWebView2_15>() else {
                    return Ok(());
                };
                let sink_fav = Rc::clone(&sink_c);
                let fav_handler =
                    GetFaviconCompletedHandler::create(Box::new(move |hr_res, stream_opt| {
                        if hr_res.is_ok()
                            && let Some(stream) = stream_opt
                            && let Ok(bytes) = read_all_istream_bytes(&stream)
                            && !bytes.is_empty()
                        {
                            sink_fav(WebViewEvent::FaviconPng {
                                window_id,
                                tab_id,
                                page_url: page_url.clone(),
                                png_bytes: bytes,
                            });
                        }
                        Ok(())
                    }));
                // SAFETY: Requesting PNG favicon stream on live ICoreWebView2_15.
                unsafe {
                    let _ =
                        wv15_inner.GetFavicon(COREWEBVIEW2_FAVICON_IMAGE_FORMAT_PNG, &fav_handler);
                }
                Ok(())
            }));
            // SAFETY: Attaching FaviconChanged handler to live ICoreWebView2_15.
            unsafe {
                let _ = wv15.add_FaviconChanged(&handler, &raw mut token);
            }
        }
    }
}

fn add_custom_menu_item(
    env9: &ICoreWebView2Environment9,
    items: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2ContextMenuItemCollection,
    insert_idx: &mut u32,
    label: &str,
    on_selected: impl Fn() + 'static,
) {
    let label_wide = to_wide_nul(label);
    // SAFETY: Creating custom WebView2 context menu command item with UTF-16 label.
    let Ok(item) = (unsafe {
        env9.CreateContextMenuItem(
            PCWSTR(label_wide.as_ptr()),
            None,
            COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND,
        )
    }) else {
        return;
    };
    let mut token = 0i64;
    let handler = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
        on_selected();
        Ok(())
    }));
    // SAFETY: Registering selection handler and inserting item into live context menu collection.
    unsafe {
        if item
            .add_CustomItemSelected(&handler, &raw mut token)
            .is_ok()
            && items.InsertValueAtIndex(*insert_idx, &item).is_ok()
        {
            *insert_idx += 1;
        }
    }
}
