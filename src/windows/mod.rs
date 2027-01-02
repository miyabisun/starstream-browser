//! Windows native shell (`Win32` + `Direct2D` + `DirectWrite` + `WebView2`).

pub mod layout;

#[cfg(target_os = "windows")]
pub mod chrome;
#[cfg(target_os = "windows")]
pub mod icons;
#[cfg(target_os = "windows")]
pub mod smoke;
#[cfg(target_os = "windows")]
pub mod webview;

#[cfg(target_os = "windows")]
mod native {
    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, HashMap},
        ffi::c_void,
        path::{Path, PathBuf},
        rc::Rc,
        time::Duration,
    };

    use uuid::Uuid;
    use windows::{
        Win32::{
            Foundation::{COLORREF, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
            Graphics::{
                Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
                Gdi::{
                    BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, ClientToScreen,
                    CreateFontW, CreateSolidBrush, DEFAULT_CHARSET, DEFAULT_PITCH, DeleteObject,
                    EndPaint, EnumDisplayMonitors, FF_DONTCARE, FW_NORMAL, GetMonitorInfoW, HBRUSH,
                    HDC, HFONT, HGDIOBJ, HMONITOR, InvalidateRect, MONITOR_DEFAULTTONEAREST,
                    MONITORINFO, MONITORINFOEXW, MonitorFromWindow, OPAQUE, OUT_DEFAULT_PRECIS,
                    PAINTSTRUCT, SetBkColor, SetBkMode, SetTextColor, UpdateWindow,
                },
            },
            System::{
                Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
                DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
                LibraryLoader::GetModuleHandleW,
                Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
                Ole::{CF_UNICODETEXT, OleInitialize, OleUninitialize},
                Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
            },
            UI::{
                Controls::{EM_SETMARGINS, EM_SETSEL, WM_MOUSELEAVE},
                HiDpi::{
                    AdjustWindowRectExForDpi, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
                    GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
                },
                Input::KeyboardAndMouse::{
                    GetKeyState, ReleaseCapture, SetCapture, SetFocus, TME_LEAVE, TRACKMOUSEEVENT,
                    TrackMouseEvent, VK_BACK, VK_CONTROL, VK_ESCAPE, VK_MENU, VK_RETURN, VK_SHIFT,
                    VK_TAB,
                },
                Shell::{DefSubclassProc, SetWindowSubclass, ShellExecuteW},
                WindowsAndMessaging::{
                    AppendMenuW, CS_HREDRAW, CS_VREDRAW, CreatePopupMenu, CreateWindowExW,
                    DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, EC_LEFTMARGIN,
                    EC_RIGHTMARGIN, EN_CHANGE, EN_KILLFOCUS, EN_SETFOCUS, ES_AUTOHSCROLL, ES_LEFT,
                    GWLP_USERDATA, GetClientRect, GetMessageW, GetWindowRect, GetWindowTextLengthW,
                    GetWindowTextW, HICON, HMENU, IDC_ARROW, IDC_HAND, IDC_IBEAM, KillTimer,
                    LoadCursorW, MF_CHECKED, MF_POPUP, MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG,
                    MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SW_HIDE, SW_SHOW,
                    SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SendMessageW,
                    SetCursor, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW,
                    ShowWindow, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage,
                    WA_INACTIVE, WHEEL_DELTA, WINDOW_EX_STYLE, WINDOW_STYLE, WM_ACTIVATE, WM_APP,
                    WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_DESTROY, WM_DPICHANGED,
                    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP,
                    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_MOVE, WM_PAINT, WM_RBUTTONUP, WM_SETFONT,
                    WM_SETTINGCHANGE, WM_SIZE, WM_SYSKEYDOWN, WM_TIMER, WNDCLASSEXW, WS_CAPTION,
                    WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
                    WS_OVERLAPPEDWINDOW, WS_SYSMENU, WS_THICKFRAME,
                },
            },
        },
        core::{BOOL, PCWSTR, w},
    };

    use crate::{
        controller::{
            AppController, PlatformEffect, StatusTone, WebViewStateUpdate, WindowViewModel,
        },
        tabs::{RestorePlan, TabId, TabStackId},
        theme::{SystemAppearance, ThemeMode},
        ui_state::parse_png_dimensions,
        windows::{
            chrome::{
                ChromeRenderState, D2dContext, DibSurface, render_browser_chrome,
                render_popup_chrome,
            },
            layout::{
                HitTarget, PixelRect, STANDARD_DPI, WindowsKeyAction,
                appearance_from_apps_use_light_theme, bgra_dib_to_rgba, clamp_sidebar_scroll,
                composite_png_onto_rgba, compute_popup_chrome_layout, effective_dpi,
                encode_rgba_to_png, f64_to_i32_clamped, hit_test_window, logical_to_physical_px,
                min_client_size_physical, physical_to_logical_px, rect_contains,
                rect_logical_to_physical, resolve_windows_key_action,
            },
            webview::{
                EventSink, LiveWebView2, WebView2EnvironmentManager, WebViewEvent,
                capture_webview_png, pump_messages_for, to_wide_nul, windows_downloads_dir,
            },
        },
        workspace::{
            ConnectedScreen, WindowDisplayMeta, WindowId, WindowRect, resolve_restored_window_rect,
        },
    };

    const MAIN_WINDOW_CLASS: PCWSTR = w!("StarstreamBrowserWindowClass");
    const POPUP_WINDOW_CLASS: PCWSTR = w!("StarstreamPopupWindowClass");
    const HIDDEN_HOST_CLASS: PCWSTR = w!("StarstreamHiddenHostClass");
    const ADDRESS_EDIT_CONTROL_ID: usize = 1001;
    const ADDRESS_EDIT_SUBCLASS_ID: usize = 2001;
    const STATE_FLUSH_TIMER_ID: usize = 3001;
    const STATE_FLUSH_DEBOUNCE_MS: u32 = 450;
    const WM_APP_DRAIN_EVENTS: u32 = WM_APP + 1;
    const CMD_TAB_TOGGLE_PIN: usize = 1;
    const CMD_TAB_CREATE_STACK: usize = 2;
    const CMD_TAB_REMOVE_STACK: usize = 3;
    const CMD_TAB_CLOSE: usize = 4;
    const CMD_TAB_MOVE_STACK_BASE: usize = 100;
    const CMD_TAB_MOVE_WS_BASE: usize = 500;
    const CMD_STACK_TOGGLE: usize = 1;
    const CMD_STACK_NEW_TAB: usize = 2;
    const CMD_STACK_UNGROUP: usize = 3;
    const CMD_STACK_CLOSE_ALL: usize = 4;

    #[derive(Clone, Debug)]
    pub(crate) enum ActiveDrag {
        Tab {
            tab_id: TabId,
            start_y: f64,
            dragging: bool,
        },
        Stack {
            stack_id: TabStackId,
            start_y: f64,
            dragging: bool,
        },
    }

    pub(crate) struct NativePopupWindow {
        pub popup_id: u64,
        pub parent_window_id: WindowId,
        pub opener_tab_id: TabId,
        pub hwnd: HWND,
        pub dpi: u32,
        pub client_w: f64,
        pub client_h: f64,
        pub surface: DibSurface,
        pub webview: LiveWebView2,
        pub committed_url: String,
        pub vault_hovered: bool,
    }

    pub(crate) struct NativeBrowserWindow {
        pub hwnd: HWND,
        pub address_edit: HWND,
        pub edit_font: HFONT,
        pub edit_bg_brush: HBRUSH,
        pub edit_bg_color: COLORREF,
        pub edit_fg_color: COLORREF,
        pub suppress_edit_change: bool,
        pub dpi: u32,
        pub client_w: f64,
        pub client_h: f64,
        pub surface: DibSurface,
        pub webviews: BTreeMap<TabId, LiveWebView2>,
        pub active_tab: Option<TabId>,
        pub vm: Option<WindowViewModel>,
        pub render_state: ChromeRenderState,
        pub active_drag: Option<ActiveDrag>,
        pub tracking_mouse: bool,
        pub popups: Vec<NativePopupWindow>,
    }

    impl NativeBrowserWindow {
        fn destroy_gdi_resources(&mut self) {
            if !self.edit_font.is_invalid() {
                // SAFETY: Deleting our owned GDI HFONT once.
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.edit_font.0));
                }
                self.edit_font = HFONT::default();
            }
            if !self.edit_bg_brush.is_invalid() {
                // SAFETY: Deleting our owned GDI HBRUSH once.
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.edit_bg_brush.0));
                }
                self.edit_bg_brush = HBRUSH::default();
            }
        }
    }

    impl Drop for NativeBrowserWindow {
        fn drop(&mut self) {
            self.destroy_gdi_resources();
        }
    }

    pub(crate) struct WinRuntime {
        pub controller: AppController,
        pub d2d: D2dContext,
        pub wv2: WebView2EnvironmentManager,
        pub hidden_host_hwnd: HWND,
        pub windows: BTreeMap<WindowId, NativeBrowserWindow>,
        pub hwnd_to_window: HashMap<isize, WindowId>,
        pub popup_hwnd_to_owner: HashMap<isize, (WindowId, u64)>,
        pub next_popup_id: u64,
        pub background_smoke: bool,
        pub quit_on_last_window_close: bool,
        pub event_sink: EventSink,
    }

    thread_local! {
        static RUNTIME: RefCell<Option<WinRuntime>> = const { RefCell::new(None) };
        static QUEUED_EVENTS: RefCell<Vec<WebViewEvent>> = const { RefCell::new(Vec::new()) };
        static DRAINING_EVENTS: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) struct ComGuard {
        ole_ok: bool,
        com_ok: bool,
    }

    impl ComGuard {
        pub fn init() -> Self {
            // SAFETY: Enabling PerMonitorV2 DPI awareness before creating any HWND.
            unsafe {
                let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            }
            // SAFETY: Initializing STA OLE/COM on the UI thread for WebView2 and drag/clipboard.
            let ole_ok = unsafe { OleInitialize(None) }.is_ok();
            let com_ok = if ole_ok {
                false
            } else {
                // SAFETY: Fallback STA COM initialization when OleInitialize fails.
                unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok()
            };
            Self { ole_ok, com_ok }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.ole_ok {
                // SAFETY: Matches successful OleInitialize above.
                unsafe {
                    OleUninitialize();
                }
            } else if self.com_ok {
                // SAFETY: Matches successful CoInitializeEx above.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    pub(crate) fn read_windows_system_appearance() -> SystemAppearance {
        let mut value = 0u32;
        let mut size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
        // SAFETY: Querying HKCU Personalize\AppsUseLightTheme DWORD from Windows Registry.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
                w!("AppsUseLightTheme"),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut value).cast::<c_void>()),
                Some(&raw mut size),
            )
        };
        let dword = status.is_ok().then_some(value);
        appearance_from_apps_use_light_theme(dword)
    }

    fn apply_dwm_dark_mode(hwnd: HWND, is_dark: bool) {
        let flag: i32 = i32::from(is_dark);
        let size = u32::try_from(std::mem::size_of::<i32>()).unwrap_or(4);
        // SAFETY: Setting DWMWA_USE_IMMERSIVE_DARK_MODE on a live top-level HWND.
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const flag).cast::<c_void>(),
                size,
            );
        }
    }

    fn colorref_from_rgb(r: u8, g: u8, b: u8) -> COLORREF {
        COLORREF(u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16))
    }

    fn colorref_from_color_f(c: crate::controller::ColorF) -> COLORREF {
        let ch = |v: f64| -> u8 {
            let scaled = (v.clamp(0.0, 1.0) * 255.0).round();
            u8::try_from(f64_to_i32_clamped(scaled)).unwrap_or(0)
        };
        colorref_from_rgb(ch(c.0[0]), ch(c.0[1]), ch(c.0[2]))
    }

    fn make_ui_font(dpi: u32) -> HFONT {
        let height = -logical_to_physical_px(13.0, dpi).max(11);
        // SAFETY: Creating a Segoe UI ClearType HFONT for the native URL EDIT child window.
        unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                i32::try_from(FW_NORMAL.0).unwrap_or(400),
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                u32::from(DEFAULT_PITCH.0) | u32::from(FF_DONTCARE.0),
                w!("Segoe UI"),
            )
        }
    }

    pub(crate) fn connected_screens() -> Vec<ConnectedScreen> {
        unsafe extern "system" fn enum_proc(
            hmon: HMONITOR,
            _hdc: HDC,
            _rect: *mut RECT,
            lparam: LPARAM,
        ) -> BOOL {
            let out_ptr = lparam.0 as *mut Vec<ConnectedScreen>;
            if out_ptr.is_null() {
                return BOOL(0);
            }
            let mut info = MONITORINFOEXW {
                monitorInfo: MONITORINFO {
                    cbSize: u32::try_from(std::mem::size_of::<MONITORINFOEXW>()).unwrap_or(104),
                    ..Default::default()
                },
                szDevice: [0u16; 32],
            };
            // SAFETY: `info` is an initialized MONITORINFOEXW with cbSize set.
            if unsafe { GetMonitorInfoW(hmon, (&raw mut info.monitorInfo)) }.as_bool() {
                let end = info
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.szDevice.len());
                let name = String::from_utf16_lossy(&info.szDevice[..end]);
                let rc = info.monitorInfo.rcMonitor;
                let work = info.monitorInfo.rcWork;
                // SAFETY: `out_ptr` points to the live stack `Vec<ConnectedScreen>` in `connected_screens`.
                unsafe {
                    (*out_ptr).push(ConnectedScreen {
                        display_uuid: (!name.is_empty()).then_some(name),
                        frame: WindowRect::new(
                            f64::from(rc.left),
                            f64::from(rc.top),
                            f64::from(rc.right - rc.left),
                            f64::from(rc.bottom - rc.top),
                        ),
                        visible_frame: WindowRect::new(
                            f64::from(work.left),
                            f64::from(work.top),
                            f64::from(work.right - work.left),
                            f64::from(work.bottom - work.top),
                        ),
                    });
                }
            }
            BOOL(1)
        }
        let mut screens = Vec::new();
        // SAFETY: Passing stack pointer to `screens` for synchronous EnumDisplayMonitors callback.
        unsafe {
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(enum_proc),
                LPARAM((&raw mut screens) as isize),
            );
        }
        screens
    }

    fn current_window_placement(hwnd: HWND) -> (WindowRect, WindowDisplayMeta) {
        let mut rc = RECT::default();
        // SAFETY: Querying outer window rect of a live HWND.
        let _ = unsafe { GetWindowRect(hwnd, &raw mut rc) };
        let rect = WindowRect::new(
            f64::from(rc.left),
            f64::from(rc.top),
            f64::from(rc.right - rc.left),
            f64::from(rc.bottom - rc.top),
        );
        // SAFETY: Finding nearest monitor for live HWND.
        let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        let mut meta = WindowDisplayMeta::default();
        if !hmon.is_invalid() {
            let mut info = MONITORINFOEXW {
                monitorInfo: MONITORINFO {
                    cbSize: u32::try_from(std::mem::size_of::<MONITORINFOEXW>()).unwrap_or(104),
                    ..Default::default()
                },
                szDevice: [0u16; 32],
            };
            // SAFETY: Valid MONITORINFOEXW passed to GetMonitorInfoW.
            if unsafe { GetMonitorInfoW(hmon, &raw mut info.monitorInfo) }.as_bool() {
                let end = info
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.szDevice.len());
                let dev = String::from_utf16_lossy(&info.szDevice[..end]);
                if !dev.is_empty() {
                    meta.display_uuid = Some(dev);
                }
                let mrc = info.monitorInfo.rcMonitor;
                meta.screen_rect = Some(WindowRect::new(
                    f64::from(mrc.left),
                    f64::from(mrc.top),
                    f64::from(mrc.right - mrc.left),
                    f64::from(mrc.bottom - mrc.top),
                ));
            }
        }
        (rect, meta.sanitized())
    }

    pub(crate) fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> Result<(), String> {
        let wide = to_wide_nul(text);
        let byte_len = wide
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| "clipboard text length overflow".to_owned())?;
        // SAFETY: Opening Win32 clipboard with owning HWND.
        unsafe { OpenClipboard(Some(hwnd)) }.map_err(|e| format!("OpenClipboard failed: {e}"))?;
        // SAFETY: Emptying clipboard before placing CF_UNICODETEXT handle.
        let _ = unsafe { EmptyClipboard() };
        // SAFETY: Allocating movable global memory block for clipboard ownership transfer.
        let hmem_res = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        let Ok(hmem) = hmem_res else {
            // SAFETY: Closing clipboard on allocation failure.
            unsafe {
                let _ = CloseClipboard();
            }
            return Err("GlobalAlloc failed for clipboard".to_owned());
        };
        // SAFETY: Locking freshly allocated HGLOBAL to copy UTF-16 bytes.
        let ptr = unsafe { GlobalLock(hmem) };
        if !ptr.is_null() {
            // SAFETY: Copying `byte_len` bytes into valid locked global memory block.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    wide.as_ptr().cast::<u8>(),
                    ptr.cast::<u8>(),
                    byte_len,
                );
                let _ = GlobalUnlock(hmem);
                let _ = SetClipboardData(u32::from(CF_UNICODETEXT.0), Some(HANDLE(hmem.0)));
            }
        }
        // SAFETY: Closing clipboard after SetClipboardData.
        unsafe {
            let _ = CloseClipboard();
        }
        Ok(())
    }

    fn open_downloads_folder_in_explorer(hwnd: HWND) {
        let dir = windows_downloads_dir();
        let _ = std::fs::create_dir_all(&dir);
        let wide = to_wide_nul(&dir.to_string_lossy());
        // SAFETY: Launching Windows Explorer for the Downloads folder path.
        unsafe {
            let _ = ShellExecuteW(
                Some(hwnd),
                w!("open"),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOW,
            );
        }
    }

    fn register_window_classes(hinstance: HINSTANCE) {
        // SAFETY: Loading standard arrow cursor for window class registration.
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();

        let main_cls = WNDCLASSEXW {
            cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(main_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: HICON::default(),
            hCursor: cursor,
            hbrBackground: HBRUSH::default(),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: MAIN_WINDOW_CLASS,
            hIconSm: HICON::default(),
        };
        let popup_cls = WNDCLASSEXW {
            lpfnWndProc: Some(popup_wnd_proc),
            lpszClassName: POPUP_WINDOW_CLASS,
            ..main_cls
        };
        let host_cls = WNDCLASSEXW {
            lpfnWndProc: Some(hidden_host_wnd_proc),
            lpszClassName: HIDDEN_HOST_CLASS,
            ..main_cls
        };
        // SAFETY: Registering valid WNDCLASSEXW structures for this process instance.
        unsafe {
            let _ = RegisterClassExW(&raw const main_cls);
            let _ = RegisterClassExW(&raw const popup_cls);
            let _ = RegisterClassExW(&raw const host_cls);
        }
    }

    unsafe extern "system" fn hidden_host_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_APP_DRAIN_EVENTS {
            drain_webview_events();
            return LRESULT(0);
        }
        // SAFETY: Forwarding all messages of the hidden WebView2 host window to DefWindowProcW.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub(crate) fn init_runtime(
        state_path: PathBuf,
        background_smoke: bool,
        quit_on_last_window_close: bool,
    ) -> Result<(), String> {
        let sys_app = read_windows_system_appearance();
        let borrowed_path = state_path.clone();
        let controller = AppController::load_from_disk(state_path, sys_app);
        init_runtime_with_controller(
            controller,
            &borrowed_path,
            background_smoke,
            quit_on_last_window_close,
        )
    }

    pub(crate) fn init_runtime_with_controller(
        controller: AppController,
        state_path: &Path,
        background_smoke: bool,
        quit_on_last_window_close: bool,
    ) -> Result<(), String> {
        // SAFETY: Retrieving current executable HMODULE.
        let hmodule = unsafe { GetModuleHandleW(None) }
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        let hinstance = HINSTANCE(hmodule.0);
        register_window_classes(hinstance);

        // Create hidden off-screen host HWND used for WebView2 profile purge operations.
        // SAFETY: Creating a hidden offscreen top-level tool window with WS_EX_NOACTIVATE.
        let hidden_host_hwnd = unsafe {
            CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                HIDDEN_HOST_CLASS,
                w!("StarstreamHost"),
                WS_OVERLAPPEDWINDOW,
                -3200,
                -3200,
                64,
                64,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .map_err(|e| format!("CreateWindowExW(hidden host) failed: {e}"))?;

        let d2d = D2dContext::new()?;
        let data_dir = state_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("webview2-data");
        let wv2 = WebView2EnvironmentManager::initialize(&data_dir)?;

        let host_for_sink = hidden_host_hwnd;
        let event_sink: EventSink = Rc::new(move |event| {
            let should_post = QUEUED_EVENTS.with(|q| {
                q.try_borrow_mut().is_ok_and(|mut queue| {
                    let was_empty = queue.is_empty();
                    queue.push(event);
                    was_empty
                })
            });
            if should_post && !host_for_sink.is_invalid() {
                // SAFETY: Posting wake message to our owned UI-thread hidden host HWND.
                unsafe {
                    let _ = PostMessageW(
                        Some(host_for_sink),
                        WM_APP_DRAIN_EVENTS,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
        });

        RUNTIME.with(|cell| {
            *cell.borrow_mut() = Some(WinRuntime {
                controller,
                d2d,
                wv2,
                hidden_host_hwnd,
                windows: BTreeMap::new(),
                hwnd_to_window: HashMap::new(),
                popup_hwnd_to_owner: HashMap::new(),
                next_popup_id: 1,
                background_smoke,
                quit_on_last_window_close,
                event_sink,
            });
        });
        Ok(())
    }

    pub(crate) fn shutdown_runtime() {
        drain_webview_events();
        let taken = RUNTIME.with(|cell| cell.borrow_mut().take());
        if let Some(mut rt) = taken {
            let _ = rt.controller.flush_dirty_state();
            let win_ids: Vec<WindowId> = rt.windows.keys().copied().collect();
            for win_id in win_ids {
                if let Some(mut win) = rt.windows.remove(&win_id) {
                    for popup in win.popups.drain(..) {
                        popup.webview.close();
                        // SAFETY: Destroying owned popup HWND during shutdown.
                        unsafe {
                            let _ = DestroyWindow(popup.hwnd);
                        }
                    }
                    for (_, wv) in std::mem::take(&mut win.webviews) {
                        wv.close();
                    }
                    // SAFETY: Destroying owned browser HWND during shutdown.
                    unsafe {
                        let _ = DestroyWindow(win.hwnd);
                    }
                }
            }
            if !rt.hidden_host_hwnd.is_invalid() {
                // SAFETY: Destroying hidden host HWND during shutdown.
                unsafe {
                    let _ = DestroyWindow(rt.hidden_host_hwnd);
                }
            }
        }
        QUEUED_EVENTS.with(|q| q.borrow_mut().clear());
    }

    pub(crate) fn with_runtime<R>(f: impl FnOnce(&mut WinRuntime) -> R) -> Option<R> {
        RUNTIME.with(|cell| {
            let mut guard = cell.try_borrow_mut().ok()?;
            guard.as_mut().map(f)
        })
    }

    pub(crate) fn drain_webview_events() {
        let already_draining = DRAINING_EVENTS.with(|flag| {
            if flag.get() {
                true
            } else {
                flag.set(true);
                false
            }
        });
        if already_draining {
            return;
        }
        loop {
            let batch: Vec<WebViewEvent> = QUEUED_EVENTS.with(|q| {
                q.try_borrow_mut()
                    .map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue))
            });
            if batch.is_empty() {
                break;
            }
            for ev in batch {
                handle_webview_event(ev);
            }
        }
        DRAINING_EVENTS.with(|flag| flag.set(false));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches all WebView2 event variants into AppController and effect execution"
    )]
    fn handle_webview_event(event: WebViewEvent) {
        match event {
            WebViewEvent::StateChanged {
                window_id,
                tab_id,
                url,
                title,
                is_loading,
                can_go_back,
                can_go_forward,
            } => {
                let fx = with_runtime(|rt| {
                    rt.controller.on_webview_state_changed(
                        window_id,
                        tab_id,
                        WebViewStateUpdate {
                            url: url.as_deref(),
                            title: title.as_deref(),
                            is_loading,
                            can_go_back,
                            can_go_forward,
                        },
                    )
                })
                .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::ScrollUpdated {
                window_id,
                tab_id,
                scroll,
            } => {
                let _ = with_runtime(|rt| {
                    rt.controller
                        .on_webview_scroll_updated(window_id, tab_id, scroll);
                    schedule_state_flush_if_dirty(rt);
                });
            }
            WebViewEvent::OpenLinkNewTab { window_id, url } => {
                let fx = with_runtime(|rt| rt.controller.open_new_tab(window_id, Some(&url)))
                    .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::OpenLinkInTabStack {
                window_id,
                source_tab_id,
                url,
            } => {
                let fx = with_runtime(|rt| {
                    rt.controller
                        .open_link_in_tab_stack(window_id, source_tab_id, &url)
                })
                .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::CopyText {
                window_id,
                text,
                is_image_url,
            } => {
                let fx = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get(&window_id) {
                        let _ = copy_text_to_clipboard(win.hwnd, &text);
                    }
                    if is_image_url {
                        rt.controller.notify_image_url_copied(window_id, &text)
                    } else {
                        rt.controller.set_window_notice(
                            window_id,
                            StatusTone::Success,
                            format!("URLをコピーしました: {text}"),
                        );
                        vec![PlatformEffect::SyncWindowUi { window_id }]
                    }
                })
                .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::FaviconPng {
                window_id,
                tab_id,
                page_url,
                png_bytes,
            } => {
                let fx = with_runtime(|rt| {
                    rt.controller
                        .on_tab_favicon_png(window_id, tab_id, &page_url, &png_bytes)
                })
                .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::DownloadStarted {
                window_id,
                filename,
            } => {
                let fx =
                    with_runtime(|rt| rt.controller.notify_download_started(window_id, &filename))
                        .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::DownloadFinished {
                window_id,
                filename,
            } => {
                let fx =
                    with_runtime(|rt| rt.controller.notify_download_finished(window_id, &filename))
                        .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::DownloadFailed {
                window_id,
                filename,
                reason,
            } => {
                let fx = with_runtime(|rt| {
                    rt.controller
                        .notify_download_failed(window_id, &filename, &reason)
                })
                .unwrap_or_default();
                execute_effects(fx);
            }
            WebViewEvent::OpenOAuthPopup {
                window_id,
                workspace_id,
                opener_tab_id,
                url,
                width,
                height,
                deferral,
                args,
            } => {
                spawn_oauth_popup(
                    window_id,
                    workspace_id,
                    opener_tab_id,
                    &url,
                    width,
                    height,
                    &deferral,
                    &args,
                );
            }
            WebViewEvent::PopupOriginChanged {
                window_id,
                popup_id,
                url,
            } => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id)
                        && let Some(popup) = win.popups.iter_mut().find(|p| p.popup_id == popup_id)
                    {
                        popup.committed_url = url;
                        repaint_popup_window(&rt.d2d, &rt.controller, popup);
                    }
                });
            }
            WebViewEvent::PopupCloseRequested {
                window_id,
                popup_id,
            } => {
                close_oauth_popup(window_id, popup_id);
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "OAuth popup creation transfers deferral, event args, opener tab, and target geometry"
    )]
    fn spawn_oauth_popup(
        window_id: WindowId,
        workspace_id: Uuid,
        opener_tab_id: TabId,
        initial_url: &str,
        width: f64,
        height: f64,
        deferral: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral,
        args: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2NewWindowRequestedEventArgs,
    ) {
        let prep = with_runtime(|rt| {
            let dpi = rt
                .windows
                .get(&window_id)
                .map_or(STANDARD_DPI, |w| effective_dpi(w.dpi));
            let is_dark = rt.controller.resolved_theme() == crate::theme::ThemeVariant::Sumi;
            let popup_id = rt.next_popup_id;
            rt.next_popup_id = rt.next_popup_id.saturating_add(1);
            (
                rt.wv2.clone(),
                Rc::clone(&rt.event_sink),
                dpi,
                rt.background_smoke,
                is_dark,
                popup_id,
            )
        });

        let created = (|| -> Result<
            (
                HWND,
                bool,
                webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
            ),
            String,
        > {
            let (wv2, sink, dpi, background_smoke, is_dark, popup_id) =
                prep.ok_or_else(|| "Windows runtime unavailable".to_owned())?;
            // SAFETY: Retrieving executable HMODULE for CreateWindowExW.
            let hmodule = unsafe { GetModuleHandleW(None) }
                .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
            let hinstance = HINSTANCE(hmodule.0);

            let style = WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            let ex_style = if background_smoke {
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
            } else {
                WINDOW_EX_STYLE(0)
            };
            let mut outer = RECT {
                left: 0,
                top: 0,
                right: logical_to_physical_px(width, dpi),
                bottom: logical_to_physical_px(height, dpi),
            };
            // SAFETY: Adjusting popup client rect for window frame at target DPI.
            unsafe {
                let _ = AdjustWindowRectExForDpi(&raw mut outer, style, false, ex_style, dpi);
            }
            let pos_x = if background_smoke { -2400 } else { 180 };
            let pos_y = 120;
            let title_w = to_wide_nul("Starstream — 認証");
            // SAFETY: Creating native OAuth popup top-level HWND outside `with_runtime`.
            let popup_hwnd = unsafe {
                CreateWindowExW(
                    ex_style,
                    POPUP_WINDOW_CLASS,
                    PCWSTR(title_w.as_ptr()),
                    style,
                    pos_x,
                    pos_y,
                    outer.right - outer.left,
                    outer.bottom - outer.top,
                    None,
                    None,
                    Some(hinstance),
                    None,
                )
            }
            .map_err(|e| format!("CreateWindowExW(popup) failed: {e}"))?;

            apply_dwm_dark_mode(popup_hwnd, is_dark);

            let mut crc = RECT::default();
            // SAFETY: Reading actual popup client dimensions.
            unsafe {
                let _ = GetClientRect(popup_hwnd, &raw mut crc);
            }
            let width_px = (crc.right - crc.left).max(1);
            let height_px = (crc.bottom - crc.top).max(1);
            let client_w = physical_to_logical_px(width_px, dpi);
            let client_h = physical_to_logical_px(height_px, dpi);

            let layout = compute_popup_chrome_layout(client_w, client_h);
            let wv_phys = rect_logical_to_physical(layout.webview_rect, dpi);
            let wv_rect = RECT {
                left: wv_phys.left,
                top: wv_phys.top,
                right: wv_phys.right,
                bottom: wv_phys.bottom,
            };

            let live_wv = match wv2.spawn_popup_webview(
                popup_hwnd,
                window_id,
                workspace_id,
                popup_id,
                wv_rect,
                is_dark,
                &sink,
            ) {
                Ok(wv) => wv,
                Err(e) => {
                    // SAFETY: Cleaning up popup HWND on WebView2 spawn failure.
                    unsafe {
                        let _ = DestroyWindow(popup_hwnd);
                    }
                    return Err(e);
                }
            };
            let core_wv = live_wv.webview.clone();

            let registered = with_runtime(|rt| -> Result<(), String> {
                let mut surface = DibSurface::new(&rt.d2d)?;
                surface.ensure_size(width_px, height_px)?;
                rt.controller.retain_popup_opener(window_id, opener_tab_id);
                rt.popup_hwnd_to_owner
                    .insert(popup_hwnd.0 as isize, (window_id, popup_id));
                let mut popup = NativePopupWindow {
                    popup_id,
                    parent_window_id: window_id,
                    opener_tab_id,
                    hwnd: popup_hwnd,
                    dpi,
                    client_w,
                    client_h,
                    surface,
                    webview: live_wv,
                    committed_url: initial_url.to_owned(),
                    vault_hovered: false,
                };
                repaint_popup_window(&rt.d2d, &rt.controller, &mut popup);
                if let Some(parent_win) = rt.windows.get_mut(&window_id) {
                    parent_win.popups.push(popup);
                }
                Ok(())
            })
            .ok_or_else(|| "Windows runtime unavailable on popup registration".to_owned())?;
            if let Err(e) = registered {
                // SAFETY: Cleaning up popup HWND if DIB registration failed.
                unsafe {
                    let _ = DestroyWindow(popup_hwnd);
                }
                return Err(e);
            }

            Ok((popup_hwnd, background_smoke, core_wv))
        })();

        match created {
            Ok((popup_hwnd, background_smoke, popup_wv)) => {
                // SAFETY: Showing newly created popup HWND outside `with_runtime` and handing child WebView2 to deferral.
                unsafe {
                    let _ = ShowWindow(
                        popup_hwnd,
                        if background_smoke {
                            SW_SHOWNOACTIVATE
                        } else {
                            SW_SHOW
                        },
                    );
                    let _ = UpdateWindow(popup_hwnd);
                    let _ = args.SetNewWindow(&popup_wv);
                    let _ = args.SetHandled(true);
                    let _ = deferral.Complete();
                }
            }
            Err(_) => {
                // SAFETY: Completing deferral cleanly on failure so WebView2 does not stall.
                unsafe {
                    let _ = deferral.Complete();
                }
            }
        }
    }

    pub(crate) fn close_oauth_popup(window_id: WindowId, popup_id: u64) {
        let fx = with_runtime(|rt| {
            let mut released_opener = None;
            if let Some(win) = rt.windows.get_mut(&window_id)
                && let Some(pos) = win.popups.iter().position(|p| p.popup_id == popup_id)
            {
                let popup = win.popups.remove(pos);
                rt.popup_hwnd_to_owner.remove(&(popup.hwnd.0 as isize));
                released_opener = Some(popup.opener_tab_id);
                popup.webview.close();
                // SAFETY: Destroying closed OAuth popup HWND.
                unsafe {
                    let _ = DestroyWindow(popup.hwnd);
                }
            }
            if let Some(opener) = released_opener {
                rt.controller.release_popup_opener(window_id, opener)
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default();
        execute_effects(fx);
    }

    fn repaint_popup_window(
        d2d: &D2dContext,
        controller: &AppController,
        popup: &mut NativePopupWindow,
    ) {
        let palette =
            crate::controller::SerializedPalette::from_variant(controller.resolved_theme());
        let vault_vm = controller.build_popup_vault_view_model(
            popup.parent_window_id,
            (!popup.committed_url.is_empty()).then_some(popup.committed_url.as_str()),
        );
        let cw = popup.client_w;
        let ch = popup.client_h;
        let url = popup.committed_url.clone();
        let hovered = popup.vault_hovered;
        let _ = popup.surface.bind_and_draw(popup.dpi, |rt, _| {
            let _ = render_popup_chrome(d2d, rt, &palette, cw, ch, &url, &vault_vm, hovered);
        });
        // SAFETY: Invalidating popup client area so WM_PAINT blits the updated DIB.
        unsafe {
            let _ = InvalidateRect(Some(popup.hwnd), None, false);
        }
    }

    fn schedule_state_flush_if_dirty(rt: &WinRuntime) {
        if rt.controller.has_dirty_state()
            && let Some(win) = rt.windows.values().next()
        {
            // SAFETY: Scheduling debounced persistence timer on an open browser HWND.
            unsafe {
                let _ = SetTimer(
                    Some(win.hwnd),
                    STATE_FLUSH_TIMER_ID,
                    STATE_FLUSH_DEBOUNCE_MS,
                    None,
                );
            }
        }
    }

    pub(crate) fn execute_effects(effects: Vec<PlatformEffect>) {
        for effect in effects {
            execute_single_effect(effect);
        }
        let _ = with_runtime(|rt| schedule_state_flush_if_dirty(rt));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive match executing every PlatformEffect variant for Win32/WebView2"
    )]
    fn execute_single_effect(effect: PlatformEffect) {
        match effect {
            PlatformEffect::CreateWindow {
                window_id,
                workspace_id,
                rect,
                placement,
                make_key,
                initial_tab,
            } => {
                create_browser_window(
                    window_id,
                    workspace_id,
                    rect,
                    &placement,
                    make_key,
                    initial_tab,
                );
            }
            PlatformEffect::SwitchWindowWorkspace {
                window_id,
                workspace_id: _,
            } => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        for (_, wv) in std::mem::take(&mut win.webviews) {
                            wv.close();
                        }
                        win.active_tab = None;
                        win.render_state.sidebar_scroll_y = 0.0;
                    }
                });
            }
            PlatformEffect::CloseWindow { window_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(mut win) = rt.windows.remove(&window_id) {
                        rt.hwnd_to_window.remove(&(win.hwnd.0 as isize));
                        for popup in win.popups.drain(..) {
                            rt.popup_hwnd_to_owner.remove(&(popup.hwnd.0 as isize));
                            popup.webview.close();
                            // SAFETY: Destroying child OAuth popup HWND on parent close.
                            unsafe {
                                let _ = DestroyWindow(popup.hwnd);
                            }
                        }
                        for (_, wv) in std::mem::take(&mut win.webviews) {
                            wv.close();
                        }
                        // SAFETY: Destroying browser window HWND.
                        unsafe {
                            let _ = DestroyWindow(win.hwnd);
                        }
                    }
                });
            }
            PlatformEffect::ActivateWindow { window_id } => {
                let _ = with_runtime(|rt| {
                    if !rt.background_smoke
                        && let Some(win) = rt.windows.get(&window_id)
                    {
                        // SAFETY: Restoring/showing window on explicit activation outside smoke mode.
                        unsafe {
                            let _ = ShowWindow(win.hwnd, SW_SHOW);
                        }
                    }
                });
            }
            PlatformEffect::SpawnOrRestoreWebView {
                window_id,
                workspace_id,
                plan,
            } => {
                spawn_or_restore_tab_webview(window_id, workspace_id, &plan);
            }
            PlatformEffect::ShowActiveWebView { window_id, tab_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        win.active_tab = Some(tab_id);
                    }
                    sync_window_ui(rt, window_id);
                });
            }
            PlatformEffect::DestroyWebViews { window_id, tab_ids } => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        for tid in tab_ids {
                            if let Some(wv) = win.webviews.remove(&tid) {
                                wv.close();
                            }
                        }
                    }
                });
            }
            PlatformEffect::WebViewNavigate {
                window_id,
                tab_id,
                url,
            } => {
                let _ = with_runtime(|rt| {
                    if let Some(wv) = rt
                        .windows
                        .get(&window_id)
                        .and_then(|w| w.webviews.get(&tab_id))
                    {
                        wv.navigate(&url);
                    }
                });
            }
            PlatformEffect::WebViewGoBack { window_id, tab_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(wv) = rt
                        .windows
                        .get(&window_id)
                        .and_then(|w| w.webviews.get(&tab_id))
                    {
                        wv.go_back();
                    }
                });
            }
            PlatformEffect::WebViewGoForward { window_id, tab_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(wv) = rt
                        .windows
                        .get(&window_id)
                        .and_then(|w| w.webviews.get(&tab_id))
                    {
                        wv.go_forward();
                    }
                });
            }
            PlatformEffect::WebViewReload { window_id, tab_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(wv) = rt
                        .windows
                        .get(&window_id)
                        .and_then(|w| w.webviews.get(&tab_id))
                    {
                        wv.reload();
                    }
                });
            }
            PlatformEffect::WebViewStop { window_id, tab_id } => {
                let _ = with_runtime(|rt| {
                    if let Some(wv) = rt
                        .windows
                        .get(&window_id)
                        .and_then(|w| w.webviews.get(&tab_id))
                    {
                        wv.stop();
                    }
                });
            }
            PlatformEffect::FocusAddressBar { window_id } => {
                let _ = with_runtime(|rt| {
                    if !rt.background_smoke
                        && let Some(win) = rt.windows.get_mut(&window_id)
                    {
                        focus_address_bar(win);
                    }
                });
            }
            PlatformEffect::RemoveWebsiteDataStore { workspace_id } => {
                let purge_ctx = with_runtime(|rt| {
                    // Close any remaining controllers tied to the deleted workspace first.
                    for win in rt.windows.values_mut() {
                        let to_close: Vec<TabId> = win
                            .webviews
                            .iter()
                            .filter_map(|(&tid, wv)| {
                                (wv.workspace_id == workspace_id).then_some(tid)
                            })
                            .collect();
                        for tid in to_close {
                            if let Some(wv) = win.webviews.remove(&tid) {
                                wv.close();
                            }
                        }
                    }
                    (rt.wv2.clone(), rt.hidden_host_hwnd)
                });
                if let Some((wv2, hidden_host_hwnd)) = purge_ctx {
                    let _ = wv2.purge_workspace_profile(hidden_host_hwnd, workspace_id);
                }
            }
            PlatformEffect::CopySecretToClipboard {
                window_id,
                secret,
                notice,
            } => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get(&window_id) {
                        let _ = copy_text_to_clipboard(win.hwnd, secret.expose_secret());
                    }
                    rt.controller
                        .set_window_notice(window_id, StatusTone::Success, notice);
                    sync_window_ui(rt, window_id);
                });
            }
            PlatformEffect::SyncWindowUi { window_id } => {
                let _ = with_runtime(|rt| sync_window_ui(rt, window_id));
            }
            PlatformEffect::RequestSetDefaultBrowser
            | PlatformEffect::RequestLiveUrlForAutofill { .. }
            | PlatformEffect::FillGeneratedPassword { .. } => {}
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "initializes Win32 top-level window, native EDIT URL bar, DIB surface, and theme brushes"
    )]
    fn create_browser_window(
        window_id: WindowId,
        workspace_id: Uuid,
        saved_rect: WindowRect,
        placement: &WindowDisplayMeta,
        make_key: bool,
        initial_tab: Option<RestorePlan>,
    ) {
        let screens = connected_screens();
        let resolved = resolve_restored_window_rect(saved_rect, placement, &screens);

        let Some((background_smoke, is_dark)) = with_runtime(|rt| {
            (
                rt.background_smoke,
                rt.controller.resolved_theme() == crate::theme::ThemeVariant::Sumi,
            )
        }) else {
            return;
        };

        let created = (|| -> Result<HWND, String> {
            // SAFETY: Retrieving executable HMODULE for CreateWindowExW.
            let hmodule = unsafe { GetModuleHandleW(None) }
                .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
            let hinstance = HINSTANCE(hmodule.0);

            // SAFETY: Querying system DPI before creating initial window.
            let sys_dpi = effective_dpi(unsafe { GetDpiForSystem() });
            let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            let ex_style = if background_smoke {
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
            } else {
                WINDOW_EX_STYLE(0)
            };

            let mut outer = RECT {
                left: 0,
                top: 0,
                right: logical_to_physical_px(resolved.width, sys_dpi),
                bottom: logical_to_physical_px(resolved.height, sys_dpi),
            };
            // SAFETY: Computing outer window frame dimensions for desired logical client size.
            unsafe {
                let _ = AdjustWindowRectExForDpi(&raw mut outer, style, false, ex_style, sys_dpi);
            }
            let x = if background_smoke {
                -2600
            } else {
                f64_to_i32_clamped(resolved.x)
            };
            let y = if background_smoke {
                40
            } else {
                f64_to_i32_clamped(resolved.y)
            };

            // SAFETY: Creating main Starstream native Win32 browser window outside `with_runtime`.
            let hwnd = unsafe {
                CreateWindowExW(
                    ex_style,
                    MAIN_WINDOW_CLASS,
                    w!("Starstream Browser"),
                    style,
                    x,
                    y,
                    outer.right - outer.left,
                    outer.bottom - outer.top,
                    None,
                    None,
                    Some(hinstance),
                    None,
                )
            }
            .map_err(|e| format!("CreateWindowExW(main) failed: {e}"))?;

            // SAFETY: Querying per-monitor DPI for the newly created window.
            let dpi = effective_dpi(unsafe { GetDpiForWindow(hwnd) });
            apply_dwm_dark_mode(hwnd, is_dark);

            // Create native Win32 EDIT child control for the URL bar (IME, clipboard, Ctrl+A/C/V).
            let edit_style = WINDOW_STYLE(
                WS_CHILD.0
                    | WS_CLIPSIBLINGS.0
                    | u32::try_from(ES_LEFT).unwrap_or(0)
                    | u32::try_from(ES_AUTOHSCROLL).unwrap_or(0),
            );
            // SAFETY: Creating native EDIT child control owned by `hwnd`.
            let address_edit = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("EDIT"),
                    w!(""),
                    edit_style,
                    0,
                    0,
                    200,
                    24,
                    Some(hwnd),
                    Some(HMENU(ADDRESS_EDIT_CONTROL_ID as *mut c_void)),
                    Some(hinstance),
                    None,
                )
            }
            .map_err(|e| format!("CreateWindowExW(EDIT) failed: {e}"))?;

            let edit_font = make_ui_font(dpi);
            // SAFETY: Applying Segoe UI font and subclassing EDIT for Enter/Escape/Ctrl+A.
            unsafe {
                SendMessageW(
                    address_edit,
                    WM_SETFONT,
                    Some(WPARAM(edit_font.0 as usize)),
                    Some(LPARAM(1)),
                );
                let margins = ((6usize) << 16) | 6usize;
                SendMessageW(
                    address_edit,
                    EM_SETMARGINS,
                    Some(WPARAM(
                        usize::try_from(EC_LEFTMARGIN | EC_RIGHTMARGIN).unwrap_or(3),
                    )),
                    Some(LPARAM(isize::try_from(margins).unwrap_or(0))),
                );
                let _ = SetWindowSubclass(
                    address_edit,
                    Some(address_edit_subclass_proc),
                    ADDRESS_EDIT_SUBCLASS_ID,
                    usize::try_from(window_id.0).unwrap_or(0),
                );
                // Store window_id in GWLP_USERDATA for quick lookup in WndProc.
                let _ = SetWindowLongPtrW(
                    hwnd,
                    GWLP_USERDATA,
                    isize::try_from(window_id.0).unwrap_or(0),
                );
            }

            let mut crc = RECT::default();
            // SAFETY: Reading initial client dimensions.
            unsafe {
                let _ = GetClientRect(hwnd, &raw mut crc);
            }
            let width_px = (crc.right - crc.left).max(1);
            let height_px = (crc.bottom - crc.top).max(1);

            let registered = with_runtime(|rt| -> Result<(), String> {
                let mut surface = DibSurface::new(&rt.d2d)?;
                surface.ensure_size(width_px, height_px)?;

                let palette = crate::controller::SerializedPalette::from_variant(
                    rt.controller.resolved_theme(),
                );
                let bg_col = colorref_from_color_f(palette.surface_sunken);
                let fg_col = colorref_from_color_f(palette.on_surface);
                // SAFETY: Creating solid brush for EDIT WM_CTLCOLOREDIT theming.
                let edit_bg_brush = unsafe { CreateSolidBrush(bg_col) };

                let render_state = ChromeRenderState {
                    draw_address_text_in_dib: rt.background_smoke,
                    ..Default::default()
                };

                let win = NativeBrowserWindow {
                    hwnd,
                    address_edit,
                    edit_font,
                    edit_bg_brush,
                    edit_bg_color: bg_col,
                    edit_fg_color: fg_col,
                    suppress_edit_change: false,
                    dpi,
                    client_w: physical_to_logical_px(width_px, dpi),
                    client_h: physical_to_logical_px(height_px, dpi),
                    surface,
                    webviews: BTreeMap::new(),
                    active_tab: initial_tab.as_ref().map(|p| p.tab_id),
                    vm: None,
                    render_state,
                    active_drag: None,
                    tracking_mouse: false,
                    popups: Vec::new(),
                };

                rt.hwnd_to_window.insert(hwnd.0 as isize, window_id);
                rt.windows.insert(window_id, win);
                sync_window_ui(rt, window_id);
                Ok(())
            })
            .ok_or_else(|| "Windows runtime unavailable during window registration".to_owned())?;
            registered?;
            Ok(hwnd)
        })();

        if let Ok(hwnd) = created {
            // Show window outside `with_runtime` so WM_SIZE / WM_PAINT can access WinRuntime cleanly.
            // SAFETY: Showing main window with SW_SHOWNOACTIVATE in smoke mode or non-key restore.
            unsafe {
                let cmd = if background_smoke || !make_key {
                    SW_SHOWNOACTIVATE
                } else {
                    SW_SHOW
                };
                let _ = ShowWindow(hwnd, cmd);
                let _ = UpdateWindow(hwnd);
            }

            if let Some(plan) = initial_tab {
                spawn_or_restore_tab_webview(window_id, workspace_id, &plan);
            }
        }
    }

    fn spawn_or_restore_tab_webview(window_id: WindowId, workspace_id: Uuid, plan: &RestorePlan) {
        let prep = with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            if win.webviews.contains_key(&plan.tab_id) {
                return None;
            }
            let hwnd = win.hwnd;
            let dpi = win.dpi;
            let bounds = win.vm.as_ref().map_or(
                RECT {
                    left: 224,
                    top: 44,
                    right: 1280,
                    bottom: 800,
                },
                |vm| {
                    let p = rect_logical_to_physical(vm.webview_rect, dpi);
                    RECT {
                        left: p.left,
                        top: p.top,
                        right: p.right,
                        bottom: p.bottom,
                    }
                },
            );
            let is_active = win.active_tab == Some(plan.tab_id);
            let overlay_blocks = win
                .vm
                .as_ref()
                .is_some_and(|vm| vm.settings_open || vm.active_overlay != "none");
            let is_dark = rt.controller.resolved_theme() == crate::theme::ThemeVariant::Sumi;
            Some((
                rt.wv2.clone(),
                Rc::clone(&rt.event_sink),
                hwnd,
                bounds,
                is_dark,
                is_active && !overlay_blocks,
            ))
        })
        .flatten();

        let Some((wv2, sink, hwnd, bounds, is_dark, visible)) = prep else {
            return;
        };

        if let Ok(live) = wv2.spawn_tab_webview(
            hwnd,
            window_id,
            workspace_id,
            plan.tab_id,
            bounds,
            &plan.url,
            plan.scroll,
            is_dark,
            visible,
            &sink,
        ) {
            let _ = with_runtime(|rt| {
                if let Some(win_mut) = rt.windows.get_mut(&window_id) {
                    win_mut.webviews.insert(plan.tab_id, live);
                }
                sync_window_ui(rt, window_id);
            });
        }
    }

    pub(crate) fn sync_window_ui(rt: &mut WinRuntime, window_id: WindowId) {
        let Some(win) = rt.windows.get_mut(&window_id) else {
            return;
        };
        let Some(vm) = rt
            .controller
            .build_window_view_model(window_id, win.client_w, win.client_h)
        else {
            return;
        };

        let is_dark = vm.palette.is_dark;
        apply_dwm_dark_mode(win.hwnd, is_dark);

        let title_wide = to_wide_nul(&vm.window_title);
        // SAFETY: Updating native Win32 window title bar text.
        unsafe {
            let _ = SetWindowTextW(win.hwnd, PCWSTR(title_wide.as_ptr()));
        }

        // Clamp sidebar scroll within new content bounds.
        win.render_state.sidebar_scroll_y = clamp_sidebar_scroll(
            win.render_state.sidebar_scroll_y,
            vm.tabs_content_height,
            vm.tabs_viewport_rect.height,
        );

        // Update EDIT colors and geometry (hidden in smoke mode or while modal sheet covers window).
        let sunken_bg = colorref_from_color_f(vm.palette.surface_sunken);
        let text_fg = colorref_from_color_f(vm.palette.on_surface);
        if sunken_bg != win.edit_bg_color {
            if !win.edit_bg_brush.is_invalid() {
                // SAFETY: Replacing old edit background brush on theme change.
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(win.edit_bg_brush.0));
                }
            }
            // SAFETY: Creating updated theme brush for EDIT background.
            win.edit_bg_brush = unsafe { CreateSolidBrush(sunken_bg) };
            win.edit_bg_color = sunken_bg;
        }
        win.edit_fg_color = text_fg;

        let show_native_edit = !rt.background_smoke && vm.active_overlay == "none";
        if show_native_edit {
            let addr_phys = rect_logical_to_physical(vm.address_rect, win.dpi);
            let inset = logical_to_physical_px(3.0, win.dpi).max(2);
            let ex = addr_phys.left + inset;
            let ey = addr_phys.top + inset;
            let ew = (addr_phys.width() - inset * 2).max(20);
            let eh = (addr_phys.height() - inset * 2).max(16);
            // SAFETY: Positioning native EDIT control inside Direct2D address field frame.
            unsafe {
                let _ = MoveWindow(win.address_edit, ex, ey, ew, eh, true);
                let _ = ShowWindow(win.address_edit, SW_SHOWNOACTIVATE);
            }
            if !win.render_state.address_focused {
                set_edit_text_silently(win, &vm.address_text);
            }
        } else {
            // SAFETY: Hiding native EDIT during modal overlay or smoke DIB capture.
            unsafe {
                let _ = ShowWindow(win.address_edit, SW_HIDE);
            }
        }

        // Update WebView2 controller visibility, bounds, and color scheme.
        let wv_phys = rect_logical_to_physical(vm.webview_rect, win.dpi);
        let wv_rect = RECT {
            left: wv_phys.left,
            top: wv_phys.top,
            right: wv_phys.right,
            bottom: wv_phys.bottom,
        };
        let overlay_hides_wv = vm.settings_open || vm.active_overlay != "none";
        let active_id = win.active_tab;
        for (&tid, wv) in &win.webviews {
            wv.set_color_scheme(is_dark);
            let should_show = Some(tid) == active_id && !overlay_hides_wv;
            if should_show {
                wv.set_bounds(wv_rect);
            }
            wv.set_visible(should_show);
        }

        // Repaint any open OAuth popups to keep theme and vault badge in sync.
        for popup in &mut win.popups {
            apply_dwm_dark_mode(popup.hwnd, is_dark);
            popup.webview.set_color_scheme(is_dark);
            repaint_popup_window(&rt.d2d, &rt.controller, popup);
        }

        win.vm = Some(vm);
        repaint_browser_window(&rt.d2d, win);
    }

    fn repaint_browser_window(d2d: &D2dContext, win: &mut NativeBrowserWindow) {
        let Some(vm) = win.vm.as_ref() else {
            return;
        };
        let cw = win.client_w;
        let ch = win.client_h;
        let state = &win.render_state;
        let _ = win.surface.bind_and_draw(win.dpi, |rt, fav_cache| {
            render_browser_chrome(d2d, rt, fav_cache, vm, cw, ch, state);
        });
        // SAFETY: Invalidating main window client area to blit the updated DIB on WM_PAINT.
        unsafe {
            let _ = InvalidateRect(Some(win.hwnd), None, false);
        }
    }

    fn set_edit_text_silently(win: &mut NativeBrowserWindow, text: &str) {
        win.suppress_edit_change = true;
        let wide = to_wide_nul(text);
        // SAFETY: Updating native EDIT text buffer.
        unsafe {
            let _ = SetWindowTextW(win.address_edit, PCWSTR(wide.as_ptr()));
        }
        win.suppress_edit_change = false;
    }

    fn read_edit_text(edit: HWND) -> String {
        // SAFETY: Querying UTF-16 character length of native EDIT control.
        let len = unsafe { GetWindowTextLengthW(edit) };
        if len <= 0 {
            return String::new();
        }
        let buf_len = usize::try_from(len).unwrap_or(0).saturating_add(1);
        let mut buf = vec![0u16; buf_len];
        // SAFETY: Copying UTF-16 text from native EDIT control into owned buffer.
        let copied = unsafe { GetWindowTextW(edit, &mut buf) };
        let used = usize::try_from(copied.max(0)).unwrap_or(0).min(buf.len());
        String::from_utf16_lossy(&buf[..used])
    }

    fn focus_address_bar(win: &mut NativeBrowserWindow) {
        win.render_state.address_focused = true;
        // SAFETY: Focusing native EDIT control and selecting all text for immediate typing.
        unsafe {
            let _ = SetFocus(Some(win.address_edit));
            SendMessageW(
                win.address_edit,
                EM_SETSEL,
                Some(WPARAM(0)),
                Some(LPARAM(-1)),
            );
        }
    }

    /// Resizes a window's client area to exact logical `(width, height)` without stealing focus.
    pub(crate) fn resize_window_client_logical(
        window_id: WindowId,
        width: f64,
        height: f64,
    ) -> Result<(), String> {
        let hwnd_and_outer = with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            let ex_style = if rt.background_smoke {
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
            } else {
                WINDOW_EX_STYLE(0)
            };
            let mut r = RECT {
                left: 0,
                top: 0,
                right: logical_to_physical_px(width, win.dpi),
                bottom: logical_to_physical_px(height, win.dpi),
            };
            // SAFETY: Adjusting desired logical client size for frame borders at current DPI.
            unsafe {
                let _ = AdjustWindowRectExForDpi(&raw mut r, style, false, ex_style, win.dpi);
            }
            Some((win.hwnd, r.right - r.left, r.bottom - r.top))
        })
        .flatten()
        .ok_or_else(|| format!("window {window_id} not found"))?;

        let (hwnd, ow, oh) = hwnd_and_outer;
        // SAFETY: Resizing window with SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE.
        unsafe {
            SetWindowPos(
                hwnd,
                None,
                0,
                0,
                ow,
                oh,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            )
            .map_err(|e| format!("SetWindowPos failed: {e}"))?;
        }
        pump_messages_for(Duration::from_millis(60));
        let _ = with_runtime(|rt| sync_window_ui(rt, window_id));
        Ok(())
    }

    type PreparedComposite = (
        u32,
        u32,
        Vec<u8>,
        Option<(
            webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
            PixelRect,
        )>,
    );

    /// Renders chrome DIB + active `WebView2` `CapturePreview(PNG)` composite and writes PNG to `out_path`.
    pub(crate) fn capture_window_composite_png(
        window_id: WindowId,
        out_path: &Path,
    ) -> Result<(u32, u32), String> {
        let prepared = with_runtime(|rt| -> Result<PreparedComposite, String> {
            let win = rt
                .windows
                .get_mut(&window_id)
                .ok_or_else(|| format!("window {window_id} missing"))?;
            let prev_draw = win.render_state.draw_address_text_in_dib;
            win.render_state.draw_address_text_in_dib = true;
            repaint_browser_window(&rt.d2d, win);
            win.render_state.draw_address_text_in_dib = prev_draw;

            let (w, h, bgra) = win.surface.read_bgra_pixels()?;
            let mut webview_target = None;
            if let Some(vm) = win.vm.as_ref()
                && !vm.settings_open
                && vm.active_overlay == "none"
                && let Some(active_id) = win.active_tab
                && let Some(wv) = win.webviews.get(&active_id)
            {
                let dest = rect_logical_to_physical(vm.webview_rect, win.dpi);
                webview_target = Some((wv.webview.clone(), dest));
            }
            Ok((w, h, bgra, webview_target))
        })
        .ok_or_else(|| "Windows runtime not initialized".to_owned())??;

        let (w, h, bgra, webview_target) = prepared;
        let mut rgba = bgra_dib_to_rgba(&bgra, w, h)?;
        if let Some((core_wv, dest)) = webview_target
            && let Ok(png_bytes) = capture_webview_png(&core_wv, Duration::from_secs(6))
        {
            composite_png_onto_rgba(&mut rgba, w, h, &png_bytes, dest)?;
        }
        let encoded = encode_rgba_to_png(&rgba, w, h)?;
        let dims = parse_png_dimensions(&encoded)?;
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(out_path, &encoded)
            .map_err(|e| format!("failed to write PNG {}: {e}", out_path.display()))?;
        Ok(dims)
    }

    /// Renders an OAuth popup DIB header + child `WebView2` preview PNG composite to `out_path`.
    pub(crate) fn capture_popup_composite_png(
        window_id: WindowId,
        popup_id: u64,
        out_path: &Path,
    ) -> Result<(u32, u32), String> {
        let prepared = with_runtime(|rt| -> Result<PreparedComposite, String> {
            let win = rt
                .windows
                .get_mut(&window_id)
                .ok_or_else(|| format!("window {window_id} missing"))?;
            let popup = win
                .popups
                .iter_mut()
                .find(|p| p.popup_id == popup_id)
                .ok_or_else(|| format!("popup {popup_id} missing"))?;
            repaint_popup_window(&rt.d2d, &rt.controller, popup);
            let (w, h, bgra) = popup.surface.read_bgra_pixels()?;
            let layout = compute_popup_chrome_layout(popup.client_w, popup.client_h);
            let dest = rect_logical_to_physical(layout.webview_rect, popup.dpi);
            Ok((w, h, bgra, Some((popup.webview.webview.clone(), dest))))
        })
        .ok_or_else(|| "Windows runtime not initialized".to_owned())??;

        let (w, h, bgra, overlay_target) = prepared;
        let mut rgba = bgra_dib_to_rgba(&bgra, w, h)?;
        if let Some((core_wv, dest)) = overlay_target
            && let Ok(png_bytes) = capture_webview_png(&core_wv, Duration::from_secs(6))
        {
            composite_png_onto_rgba(&mut rgba, w, h, &png_bytes, dest)?;
        }
        let encoded = encode_rgba_to_png(&rgba, w, h)?;
        let dims = parse_png_dimensions(&encoded)?;
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(out_path, &encoded)
            .map_err(|e| format!("failed to write popup PNG {}: {e}", out_path.display()))?;
        Ok(dims)
    }

    fn key_is_down(vk: u16) -> bool {
        // SAFETY: Querying modifier key state on the UI thread; high bit sets sign bit (< 0).
        unsafe { GetKeyState(i32::from(vk)) < 0 }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "Win32 LPARAM packs signed 16-bit client X coordinate in low 16 bits"
    )]
    fn loword_i16(val: isize) -> i32 {
        i32::from((val & 0xFFFF) as i16)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "Win32 LPARAM packs signed 16-bit client Y coordinate in high 16 bits"
    )]
    fn hiword_i16(val: isize) -> i32 {
        i32::from(((val >> 16) & 0xFFFF) as i16)
    }

    fn loword_u16_i32(val: isize) -> i32 {
        i32::from(u16::try_from(val & 0xFFFF).unwrap_or(0))
    }

    fn hiword_u16_i32(val: isize) -> i32 {
        i32::from(u16::try_from((val >> 16) & 0xFFFF).unwrap_or(0))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches left-click interactions across all HitTarget chrome controls"
    )]
    fn handle_left_click(window_id: WindowId, target: HitTarget) {
        let fx = match target {
            HitTarget::BackButton => {
                with_runtime(|rt| rt.controller.navigate_back(window_id)).unwrap_or_default()
            }
            HitTarget::ForwardButton => {
                with_runtime(|rt| rt.controller.navigate_forward(window_id)).unwrap_or_default()
            }
            HitTarget::ReloadStopButton => {
                with_runtime(|rt| rt.controller.toggle_reload_or_stop(window_id))
                    .unwrap_or_default()
            }
            HitTarget::AddressBar => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        focus_address_bar(win);
                    }
                });
                Vec::new()
            }
            HitTarget::AddressGoButton => {
                let raw = with_runtime(|rt| {
                    rt.windows
                        .get(&window_id)
                        .map_or_else(String::new, |w| read_edit_text(w.address_edit))
                })
                .unwrap_or_default();
                with_runtime(|rt| rt.controller.submit_address_bar(window_id, &raw))
                    .unwrap_or_default()
            }
            HitTarget::AddressCopyButton => with_runtime(|rt| {
                if let Some(clean) = rt.controller.copy_url(window_id) {
                    if let Some(win) = rt.windows.get(&window_id) {
                        let _ = copy_text_to_clipboard(win.hwnd, &clean);
                    }
                    rt.controller.set_window_notice(
                        window_id,
                        StatusTone::Success,
                        format!("URLをコピーしました: {clean}"),
                    );
                    vec![PlatformEffect::SyncWindowUi { window_id }]
                } else {
                    Vec::new()
                }
            })
            .unwrap_or_default(),
            HitTarget::AddressShareButton => with_runtime(|rt| {
                rt.controller
                    .share_current_page(window_id, None, None, None)
            })
            .unwrap_or_default(),
            HitTarget::VaultButton => {
                with_runtime(|rt| rt.controller.trigger_vault_primary_action(window_id))
                    .unwrap_or_default()
            }
            HitTarget::RemoteLoginButton => {
                with_runtime(|rt| rt.controller.trigger_remote_login_bell(window_id))
                    .unwrap_or_default()
            }
            HitTarget::DownloadsButton => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get(&window_id) {
                        open_downloads_folder_in_explorer(win.hwnd);
                    }
                });
                Vec::new()
            }
            HitTarget::HamburgerButton => {
                with_runtime(|rt| rt.controller.toggle_settings_pane(window_id)).unwrap_or_default()
            }
            HitTarget::WorkspaceSelectButton => {
                show_workspace_select_popup_menu(window_id);
                Vec::new()
            }
            HitTarget::WorkspaceAddButton => with_runtime(|rt| {
                if let Some(win) = rt.windows.get_mut(&window_id) {
                    win.render_state.active_ws_input = Some(HitTarget::WorkspaceSheetNameInput);
                }
                rt.controller.open_workspace_sheet(window_id, true)
            })
            .unwrap_or_default(),
            HitTarget::NewTabButton => {
                with_runtime(|rt| rt.controller.open_new_tab(window_id, None)).unwrap_or_default()
            }
            HitTarget::TabRow(tab_str) => {
                if let Ok(uuid) = Uuid::parse_str(&tab_str) {
                    with_runtime(|rt| rt.controller.select_tab(window_id, TabId(uuid)))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::TabCloseButton(tab_str) => {
                if let Ok(uuid) = Uuid::parse_str(&tab_str) {
                    with_runtime(|rt| rt.controller.close_tab(window_id, TabId(uuid)))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::StackHeader(stack_str) => {
                if let Ok(uuid) = Uuid::parse_str(&stack_str) {
                    with_runtime(|rt| {
                        rt.controller
                            .toggle_stack_collapsed(window_id, TabStackId(uuid))
                    })
                    .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::OverlayScrim | HitTarget::WorkspaceSheetClose => {
                with_runtime(|rt| rt.controller.dismiss_overlay(window_id)).unwrap_or_default()
            }
            HitTarget::WorkspaceSheetSwitch(ws_str) => {
                if let Ok(uuid) = Uuid::parse_str(&ws_str) {
                    with_runtime(|rt| rt.controller.select_workspace_from_sheet(window_id, uuid))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::WorkspaceSheetDelete(ws_str) => {
                if let Ok(uuid) = Uuid::parse_str(&ws_str) {
                    with_runtime(|rt| rt.controller.request_delete_workspace(window_id, uuid))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::WorkspaceSheetDeleteCancel => {
                with_runtime(|rt| rt.controller.cancel_delete_workspace(window_id))
                    .unwrap_or_default()
            }
            HitTarget::WorkspaceSheetDeleteConfirm => {
                let target_ws = with_runtime(|rt| {
                    rt.windows
                        .get(&window_id)
                        .and_then(|w| w.vm.as_ref())
                        .and_then(|vm| vm.pending_delete_workspace_id.clone())
                        .and_then(|s| Uuid::parse_str(&s).ok())
                })
                .flatten();
                if let Some(ws_id) = target_ws {
                    with_runtime(|rt| rt.controller.confirm_delete_workspace(window_id, ws_id))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            HitTarget::WorkspaceSheetNameInput => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        win.render_state.active_ws_input = Some(HitTarget::WorkspaceSheetNameInput);
                        repaint_browser_window(&rt.d2d, win);
                    }
                });
                Vec::new()
            }
            HitTarget::WorkspaceSheetFolderInput => {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        win.render_state.active_ws_input =
                            Some(HitTarget::WorkspaceSheetFolderInput);
                        repaint_browser_window(&rt.d2d, win);
                    }
                });
                Vec::new()
            }
            HitTarget::WorkspaceSheetCreate => with_runtime(|rt| {
                let (name, folder) = rt.windows.get_mut(&window_id).map_or_default(|w| {
                    let n = std::mem::take(&mut w.render_state.ws_create_name);
                    let f = std::mem::take(&mut w.render_state.ws_create_folder);
                    (n, (!f.trim().is_empty()).then_some(f))
                });
                rt.controller
                    .create_and_open_workspace(window_id, &name, folder)
            })
            .unwrap_or_default(),
            HitTarget::SettingsCloseButton => {
                with_runtime(|rt| rt.controller.close_settings_pane(window_id)).unwrap_or_default()
            }
            HitTarget::SettingsThemeMode(mode) => {
                let next = match mode.as_str() {
                    "yuki" => ThemeMode::Yuki,
                    "auto" => ThemeMode::Auto,
                    _ => ThemeMode::Sumi,
                };
                with_runtime(|rt| rt.controller.set_theme_mode(next)).unwrap_or_default()
            }
        };
        execute_effects(fx);
    }

    fn show_workspace_select_popup_menu(window_id: WindowId) {
        let info = with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            let vm = win.vm.as_ref()?;
            let mut pt = POINT {
                x: logical_to_physical_px(vm.workspace_select_rect.x, win.dpi),
                y: logical_to_physical_px(
                    vm.workspace_select_rect.y + vm.workspace_select_rect.height + 2.0,
                    win.dpi,
                ),
            };
            // SAFETY: Converting client coordinates to screen coordinates for TrackPopupMenu.
            unsafe {
                let _ = ClientToScreen(win.hwnd, &raw mut pt);
            }
            let items: Vec<(String, String, bool)> = vm
                .workspaces
                .iter()
                .map(|w| (w.id.clone(), w.name.clone(), w.is_current_window))
                .collect();
            Some((win.hwnd, pt, items))
        })
        .flatten();

        let Some((hwnd, pt, items)) = info else {
            return;
        };
        // SAFETY: Creating transient Win32 popup menu for workspace switching.
        let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };
        for (idx, (_, name, is_current)) in items.iter().enumerate() {
            let label = to_wide_nul(name);
            let flags = if *is_current {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING
            };
            // SAFETY: Appending valid UTF-16 menu item to transient popup menu.
            unsafe {
                let _ = AppendMenuW(hmenu, flags, idx + 1, PCWSTR(label.as_ptr()));
            }
        }
        let manage_cmd = items.len() + 1;
        let manage_lbl = to_wide_nul("Workspace を管理…");
        // SAFETY: Appending separator and management item to popup menu.
        unsafe {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, manage_cmd, PCWSTR(manage_lbl.as_ptr()));
        }
        // SAFETY: Displaying blocking TrackPopupMenu and returning selected command ID.
        let chosen = unsafe {
            TrackPopupMenu(
                hmenu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            )
        };
        // SAFETY: Destroying transient popup menu after TrackPopupMenu returns.
        unsafe {
            let _ = DestroyMenu(hmenu);
        }
        let cmd = usize::try_from(chosen.0).unwrap_or(0);
        if cmd == manage_cmd {
            let fx = with_runtime(|rt| rt.controller.open_workspace_sheet(window_id, false))
                .unwrap_or_default();
            execute_effects(fx);
        } else if cmd >= 1
            && let Some((ws_id_str, _, _)) = items.get(cmd - 1)
            && let Ok(ws_id) = Uuid::parse_str(ws_id_str)
        {
            let fx = with_runtime(|rt| rt.controller.select_workspace_from_sheet(window_id, ws_id))
                .unwrap_or_default();
            execute_effects(fx);
        }
    }

    fn show_sidebar_context_menu(window_id: WindowId, x_phys: i32, y_phys: i32, target: HitTarget) {
        match target {
            HitTarget::TabRow(tab_str) | HitTarget::TabCloseButton(tab_str) => {
                let Ok(tab_uuid) = Uuid::parse_str(&tab_str) else {
                    return;
                };
                show_tab_context_menu(window_id, TabId(tab_uuid), x_phys, y_phys);
            }
            HitTarget::StackHeader(stack_str) => {
                let Ok(stack_uuid) = Uuid::parse_str(&stack_str) else {
                    return;
                };
                show_stack_context_menu(window_id, TabStackId(stack_uuid), x_phys, y_phys);
            }
            _ => {}
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "builds and dispatches native Win32 popup menu with stack and workspace submenus"
    )]
    fn show_tab_context_menu(window_id: WindowId, tab_id: TabId, x_phys: i32, y_phys: i32) {
        let info = with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            let vm = win.vm.as_ref()?;
            let tab = vm.tabs.iter().find(|t| t.id == tab_id.to_string())?;
            let mut pt = POINT {
                x: x_phys,
                y: y_phys,
            };
            // SAFETY: Converting client click point to screen coordinates.
            unsafe {
                let _ = ClientToScreen(win.hwnd, &raw mut pt);
            }
            let stacks: Vec<(String, String)> = vm
                .stacks
                .iter()
                .map(|s| (s.id.clone(), s.title.clone()))
                .collect();
            let other_ws: Vec<(String, String)> = vm
                .workspaces
                .iter()
                .filter(|w| !w.is_current_window)
                .map(|w| (w.id.clone(), w.name.clone()))
                .collect();
            Some((
                win.hwnd,
                pt,
                tab.is_pinned,
                tab.stack_id.clone(),
                stacks,
                other_ws,
            ))
        })
        .flatten();

        let Some((hwnd, pt, is_pinned, current_stack, stacks, other_ws)) = info else {
            return;
        };
        // SAFETY: Creating native Win32 popup menu for tab actions.
        let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };

        let pin_lbl = to_wide_nul(if is_pinned {
            "固定を解除"
        } else {
            "タブを固定"
        });
        let create_stack_lbl = to_wide_nul("新しいタブスタックを作成");
        let remove_stack_lbl = to_wide_nul("スタックから外す");
        let close_lbl = to_wide_nul("タブを閉じる");

        // SAFETY: Populating transient popup menu items.
        unsafe {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_TAB_TOGGLE_PIN,
                PCWSTR(pin_lbl.as_ptr()),
            );
            if !is_pinned {
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    CMD_TAB_CREATE_STACK,
                    PCWSTR(create_stack_lbl.as_ptr()),
                );
                if !stacks.is_empty()
                    && let Ok(sub) = CreatePopupMenu()
                {
                    for (i, (_, title)) in stacks.iter().enumerate() {
                        let lbl = to_wide_nul(title);
                        let _ = AppendMenuW(
                            sub,
                            MF_STRING,
                            CMD_TAB_MOVE_STACK_BASE + i,
                            PCWSTR(lbl.as_ptr()),
                        );
                    }
                    let sub_lbl = to_wide_nul("既存のスタックへ移動");
                    let _ = AppendMenuW(hmenu, MF_POPUP, sub.0 as usize, PCWSTR(sub_lbl.as_ptr()));
                }
                if current_stack.is_some() {
                    let _ = AppendMenuW(
                        hmenu,
                        MF_STRING,
                        CMD_TAB_REMOVE_STACK,
                        PCWSTR(remove_stack_lbl.as_ptr()),
                    );
                }
            }
            if !other_ws.is_empty()
                && let Ok(sub) = CreatePopupMenu()
            {
                for (i, (_, name)) in other_ws.iter().enumerate() {
                    let lbl = to_wide_nul(name);
                    let _ = AppendMenuW(
                        sub,
                        MF_STRING,
                        CMD_TAB_MOVE_WS_BASE + i,
                        PCWSTR(lbl.as_ptr()),
                    );
                }
                let sub_lbl = to_wide_nul("別のワークスペースに送る");
                let _ = AppendMenuW(hmenu, MF_POPUP, sub.0 as usize, PCWSTR(sub_lbl.as_ptr()));
            }
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_TAB_CLOSE, PCWSTR(close_lbl.as_ptr()));
        }

        // SAFETY: Showing popup menu and waiting for selected command.
        let chosen = unsafe {
            TrackPopupMenu(
                hmenu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            )
        };
        // SAFETY: Destroying popup menu (including attached submenus).
        unsafe {
            let _ = DestroyMenu(hmenu);
        }

        let cmd = usize::try_from(chosen.0).unwrap_or(0);
        let fx = match cmd {
            CMD_TAB_TOGGLE_PIN => {
                with_runtime(|rt| rt.controller.toggle_pin_tab(window_id, tab_id))
                    .unwrap_or_default()
            }
            CMD_TAB_CREATE_STACK => {
                with_runtime(|rt| rt.controller.create_stack_from_tab(window_id, tab_id))
                    .unwrap_or_default()
            }
            CMD_TAB_REMOVE_STACK => {
                with_runtime(|rt| rt.controller.remove_tab_from_stack(window_id, tab_id))
                    .unwrap_or_default()
            }
            CMD_TAB_CLOSE => {
                with_runtime(|rt| rt.controller.close_tab(window_id, tab_id)).unwrap_or_default()
            }
            c if (CMD_TAB_MOVE_STACK_BASE..CMD_TAB_MOVE_WS_BASE).contains(&c) => {
                if let Some((sid_str, _)) = stacks.get(c - CMD_TAB_MOVE_STACK_BASE)
                    && let Ok(sid) = Uuid::parse_str(sid_str)
                {
                    with_runtime(|rt| {
                        rt.controller
                            .move_tab_to_stack(window_id, tab_id, TabStackId(sid))
                    })
                    .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            c if c >= CMD_TAB_MOVE_WS_BASE => {
                if let Some((ws_str, _)) = other_ws.get(c - CMD_TAB_MOVE_WS_BASE)
                    && let Ok(ws_id) = Uuid::parse_str(ws_str)
                {
                    with_runtime(|rt| {
                        rt.controller
                            .move_tab_to_workspace(window_id, tab_id, ws_id)
                    })
                    .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        execute_effects(fx);
    }

    fn show_stack_context_menu(
        window_id: WindowId,
        stack_id: TabStackId,
        x_phys: i32,
        y_phys: i32,
    ) {
        let info = with_runtime(|rt| {
            let win = rt.windows.get(&window_id)?;
            let vm = win.vm.as_ref()?;
            let stack = vm.stacks.iter().find(|s| s.id == stack_id.to_string())?;
            let mut pt = POINT {
                x: x_phys,
                y: y_phys,
            };
            // SAFETY: Converting client click point to screen coordinates.
            unsafe {
                let _ = ClientToScreen(win.hwnd, &raw mut pt);
            }
            Some((win.hwnd, pt, stack.collapsed))
        })
        .flatten();

        let Some((hwnd, pt, collapsed)) = info else {
            return;
        };
        // SAFETY: Creating native popup menu for tab stack header.
        let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };

        let toggle_lbl = to_wide_nul(if collapsed {
            "スタックを展開"
        } else {
            "スタックを折りたたむ"
        });
        let new_lbl = to_wide_nul("スタック内に新しいタブ");
        let ungroup_lbl = to_wide_nul("スタックを解除");
        let close_lbl = to_wide_nul("スタック内のタブをすべて閉じる");

        // SAFETY: Appending valid UTF-16 items to stack context menu.
        unsafe {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_STACK_TOGGLE,
                PCWSTR(toggle_lbl.as_ptr()),
            );
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_STACK_NEW_TAB,
                PCWSTR(new_lbl.as_ptr()),
            );
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_STACK_UNGROUP,
                PCWSTR(ungroup_lbl.as_ptr()),
            );
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_STACK_CLOSE_ALL,
                PCWSTR(close_lbl.as_ptr()),
            );
        }

        // SAFETY: Showing stack context menu and waiting for selected command.
        let chosen = unsafe {
            TrackPopupMenu(
                hmenu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            )
        };
        // SAFETY: Destroying transient popup menu.
        unsafe {
            let _ = DestroyMenu(hmenu);
        }

        let cmd = usize::try_from(chosen.0).unwrap_or(0);
        let fx = match cmd {
            CMD_STACK_TOGGLE => {
                with_runtime(|rt| rt.controller.toggle_stack_collapsed(window_id, stack_id))
                    .unwrap_or_default()
            }
            CMD_STACK_NEW_TAB => {
                with_runtime(|rt| rt.controller.open_new_tab_in_stack(window_id, stack_id))
                    .unwrap_or_default()
            }
            CMD_STACK_UNGROUP => {
                with_runtime(|rt| rt.controller.ungroup_stack(window_id, stack_id))
                    .unwrap_or_default()
            }
            CMD_STACK_CLOSE_ALL => {
                with_runtime(|rt| rt.controller.close_stack_tabs(window_id, stack_id))
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        };
        execute_effects(fx);
    }

    fn handle_key_down(window_id: WindowId, vk: u32) -> bool {
        let ctrl = key_is_down(VK_CONTROL.0);
        let shift = key_is_down(VK_SHIFT.0);
        let alt = key_is_down(VK_MENU.0);

        // Handle WorkspaceSheet text input editing when sheet is open.
        let sheet_result = with_runtime(|rt| {
            let win = rt.windows.get_mut(&window_id)?;
            let is_sheet = win
                .vm
                .as_ref()
                .is_some_and(|v| v.active_overlay == "workspace_sheet");
            if !is_sheet {
                return None;
            }
            if vk == u32::from(VK_TAB.0) {
                win.render_state.active_ws_input = match win.render_state.active_ws_input {
                    Some(HitTarget::WorkspaceSheetNameInput) => {
                        Some(HitTarget::WorkspaceSheetFolderInput)
                    }
                    _ => Some(HitTarget::WorkspaceSheetNameInput),
                };
                repaint_browser_window(&rt.d2d, win);
                return Some(Vec::new());
            }
            if vk == u32::from(VK_BACK.0) {
                match win.render_state.active_ws_input {
                    Some(HitTarget::WorkspaceSheetFolderInput) => {
                        win.render_state.ws_create_folder.pop();
                    }
                    _ => {
                        win.render_state.ws_create_name.pop();
                    }
                }
                repaint_browser_window(&rt.d2d, win);
                return Some(Vec::new());
            }
            if vk == u32::from(VK_RETURN.0) {
                let name = std::mem::take(&mut win.render_state.ws_create_name);
                let folder = std::mem::take(&mut win.render_state.ws_create_folder);
                let fx = rt.controller.create_and_open_workspace(
                    window_id,
                    &name,
                    (!folder.trim().is_empty()).then_some(folder),
                );
                return Some(fx);
            }
            None
        })
        .flatten();
        if let Some(fx) = sheet_result {
            execute_effects(fx);
            return true;
        }

        let Some(action) = resolve_windows_key_action(vk, ctrl, shift, alt) else {
            return false;
        };

        match action {
            WindowsKeyAction::Escape => {
                let cancelled_drag = with_runtime(|rt| {
                    let win = rt.windows.get_mut(&window_id)?;
                    if win.active_drag.take().is_some() {
                        win.render_state.drag_preview = None;
                        // SAFETY: Releasing pointer capture on Escape cancel.
                        unsafe {
                            let _ = ReleaseCapture();
                        }
                        repaint_browser_window(&rt.d2d, win);
                        return Some(true);
                    }
                    Some(false)
                });
                if cancelled_drag.flatten() == Some(true) {
                    return true;
                }
                let fx =
                    with_runtime(|rt| rt.controller.dismiss_overlay(window_id)).unwrap_or_default();
                execute_effects(fx);
                true
            }
            WindowsKeyAction::StepActiveSidebarRow(delta) => {
                let fx = with_runtime(|rt| {
                    let active_tab = rt.controller.active_tab_id(window_id)?;
                    Some(rt.controller.move_tab_by_step(window_id, active_tab, delta))
                })
                .flatten()
                .unwrap_or_default();
                execute_effects(fx);
                true
            }
            WindowsKeyAction::Shortcut(cmd) => {
                let fx = with_runtime(|rt| rt.controller.dispatch_shortcut(window_id, cmd))
                    .unwrap_or_default();
                execute_effects(fx);
                true
            }
        }
    }

    unsafe extern "system" fn address_edit_subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _uid: usize,
        ref_data: usize,
    ) -> LRESULT {
        let window_id = WindowId(u64::try_from(ref_data).unwrap_or(0));
        if msg == WM_KEYDOWN {
            let vk = u32::try_from(wparam.0).unwrap_or(0);
            if vk == u32::from(VK_RETURN.0) {
                let raw = read_edit_text(hwnd);
                let fx = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        win.render_state.address_focused = false;
                        // SAFETY: Moving keyboard focus back to main browser window after submit.
                        unsafe {
                            let _ = SetFocus(Some(win.hwnd));
                        }
                    }
                    rt.controller.submit_address_bar(window_id, &raw)
                })
                .unwrap_or_default();
                execute_effects(fx);
                return LRESULT(0);
            }
            if vk == u32::from(VK_ESCAPE.0) {
                let _ = with_runtime(|rt| {
                    if let Some(win) = rt.windows.get_mut(&window_id) {
                        win.render_state.address_focused = false;
                        let orig = win
                            .vm
                            .as_ref()
                            .map_or_else(String::new, |v| v.address_text.clone());
                        set_edit_text_silently(win, &orig);
                        // SAFETY: Moving focus back to main browser window on Escape.
                        unsafe {
                            let _ = SetFocus(Some(win.hwnd));
                        }
                        repaint_browser_window(&rt.d2d, win);
                    }
                });
                return LRESULT(0);
            }
            if vk == 0x41 && key_is_down(VK_CONTROL.0) {
                // SAFETY: Selecting all text on Ctrl+A inside native EDIT control.
                unsafe {
                    SendMessageW(hwnd, EM_SETSEL, Some(WPARAM(0)), Some(LPARAM(-1)));
                }
                return LRESULT(0);
            }
        }
        // SAFETY: Forwarding unhandled messages to the standard Win32 subclass chain.
        unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Win32 main browser window procedure handling paint, sizing, DPI, input, drag, and lifecycle"
    )]
    unsafe extern "system" fn main_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let win_id =
            with_runtime(|rt| rt.hwnd_to_window.get(&(hwnd.0 as isize)).copied()).flatten();

        match msg {
            WM_ERASEBKGND => return LRESULT(1),
            WM_GETMINMAXINFO => {
                let mmi = lparam.0 as *mut MINMAXINFO;
                if !mmi.is_null() {
                    // SAFETY: Querying window DPI for accurate minimum client size clamping.
                    let dpi = effective_dpi(unsafe { GetDpiForWindow(hwnd) });
                    let (min_width_px, min_height_px) = min_client_size_physical(dpi);
                    let mut r = RECT {
                        left: 0,
                        top: 0,
                        right: min_width_px,
                        bottom: min_height_px,
                    };
                    // SAFETY: Adjusting minimum client rect for window frame borders at current DPI.
                    unsafe {
                        let _ = AdjustWindowRectExForDpi(
                            &raw mut r,
                            WS_OVERLAPPEDWINDOW,
                            false,
                            WINDOW_EX_STYLE(0),
                            dpi,
                        );
                        (*mmi).ptMinTrackSize.x = r.right - r.left;
                        (*mmi).ptMinTrackSize.y = r.bottom - r.top;
                    }
                }
                return LRESULT(0);
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                // SAFETY: Matching BeginPaint / EndPaint pair on live HWND.
                let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
                if let Some(wid) = win_id {
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get(&wid) {
                            win.surface.blit_to(hdc);
                        }
                    });
                }
                // SAFETY: Ending paint cycle for `hwnd`.
                unsafe {
                    let _ = EndPaint(hwnd, &raw const ps);
                }
                return LRESULT(0);
            }
            WM_SIZE => {
                if let Some(wid) = win_id {
                    let w_px = loword_u16_i32(lparam.0);
                    let h_px = hiword_u16_i32(lparam.0);
                    if w_px > 0 && h_px > 0 {
                        let (rect, meta) = current_window_placement(hwnd);
                        let fx = with_runtime(|rt| {
                            if let Some(win) = rt.windows.get_mut(&wid) {
                                // SAFETY: Refreshing window DPI on resize.
                                win.dpi = effective_dpi(unsafe { GetDpiForWindow(hwnd) });
                                win.client_w = physical_to_logical_px(w_px, win.dpi);
                                win.client_h = physical_to_logical_px(h_px, win.dpi);
                                let _ = win.surface.ensure_size(w_px, h_px);
                            }
                            rt.controller
                                .handle_window_placement_changed(wid, rect, meta, true)
                        })
                        .unwrap_or_default();
                        execute_effects(fx);
                    }
                }
                return LRESULT(0);
            }
            WM_MOVE => {
                if let Some(wid) = win_id {
                    let (rect, meta) = current_window_placement(hwnd);
                    let fx = with_runtime(|rt| {
                        if rt.background_smoke {
                            return Vec::new();
                        }
                        rt.controller
                            .handle_window_placement_changed(wid, rect, meta, false)
                    })
                    .unwrap_or_default();
                    execute_effects(fx);
                }
                return LRESULT(0);
            }
            WM_DPICHANGED => {
                if let Some(wid) = win_id {
                    let new_dpi =
                        effective_dpi(u32::try_from((wparam.0 >> 16) & 0xFFFF).unwrap_or(96));
                    let suggested = lparam.0 as *const RECT;
                    if !suggested.is_null() {
                        // SAFETY: Applying Windows-suggested DPI-scaled window rect.
                        unsafe {
                            let r = *suggested;
                            let _ = SetWindowPos(
                                hwnd,
                                None,
                                r.left,
                                r.top,
                                r.right - r.left,
                                r.bottom - r.top,
                                SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                        }
                    }
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid) {
                            win.dpi = new_dpi;
                            if !win.edit_font.is_invalid() {
                                // SAFETY: Replacing old DPI font on native EDIT control.
                                unsafe {
                                    let _ = DeleteObject(HGDIOBJ(win.edit_font.0));
                                }
                            }
                            win.edit_font = make_ui_font(new_dpi);
                            // SAFETY: Applying new DPI font to native EDIT control.
                            unsafe {
                                SendMessageW(
                                    win.address_edit,
                                    WM_SETFONT,
                                    Some(WPARAM(win.edit_font.0 as usize)),
                                    Some(LPARAM(1)),
                                );
                            }
                        }
                        sync_window_ui(rt, wid);
                    });
                }
                return LRESULT(0);
            }
            WM_SETTINGCHANGE => {
                let appearance = read_windows_system_appearance();
                let fx = with_runtime(|rt| rt.controller.update_system_appearance(appearance))
                    .unwrap_or_default();
                execute_effects(fx);
                return LRESULT(0);
            }
            WM_CTLCOLOREDIT => {
                if let Some(wid) = win_id {
                    let hdc = HDC(wparam.0 as *mut c_void);
                    let res = with_runtime(|rt| {
                        let win = rt.windows.get(&wid)?;
                        // SAFETY: Configuring EDIT text and background colors during WM_CTLCOLOREDIT.
                        unsafe {
                            SetTextColor(hdc, win.edit_fg_color);
                            SetBkColor(hdc, win.edit_bg_color);
                            let _ = SetBkMode(hdc, OPAQUE);
                        }
                        Some(LRESULT(win.edit_bg_brush.0 as isize))
                    })
                    .flatten();
                    if let Some(brush_lres) = res {
                        return brush_lres;
                    }
                }
            }
            WM_COMMAND => {
                if let Some(wid) = win_id {
                    let ctrl_id = wparam.0 & 0xFFFF;
                    let code = u32::try_from((wparam.0 >> 16) & 0xFFFF).unwrap_or(0);
                    if ctrl_id == ADDRESS_EDIT_CONTROL_ID {
                        let _ = with_runtime(|rt| {
                            if let Some(win) = rt.windows.get_mut(&wid) {
                                match code {
                                    c if c == EN_SETFOCUS => {
                                        win.render_state.address_focused = true;
                                        repaint_browser_window(&rt.d2d, win);
                                    }
                                    c if c == EN_KILLFOCUS => {
                                        win.render_state.address_focused = false;
                                        repaint_browser_window(&rt.d2d, win);
                                    }
                                    c if c == EN_CHANGE && !win.suppress_edit_change => {
                                        win.render_state.address_text_override =
                                            Some(read_edit_text(win.address_edit));
                                    }
                                    _ => {}
                                }
                            }
                        });
                        return LRESULT(0);
                    }
                }
            }
            WM_ACTIVATE => {
                if let Some(wid) = win_id
                    && (wparam.0 & 0xFFFF) != usize::try_from(WA_INACTIVE).unwrap_or(0)
                {
                    let _ = with_runtime(|rt| rt.controller.handle_window_focused(wid));
                }
            }
            WM_MOUSEMOVE => {
                if let Some(wid) = win_id {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let _ = with_runtime(|rt| {
                        let Some(win) = rt.windows.get_mut(&wid) else {
                            return;
                        };
                        if !win.tracking_mouse {
                            let mut tme = TRACKMOUSEEVENT {
                                cbSize: u32::try_from(std::mem::size_of::<TRACKMOUSEEVENT>())
                                    .unwrap_or(24),
                                dwFlags: TME_LEAVE,
                                hwndTrack: hwnd,
                                dwHoverTime: 0,
                            };
                            // SAFETY: Tracking WM_MOUSELEAVE on live browser HWND.
                            unsafe {
                                let _ = TrackMouseEvent(&raw mut tme);
                            }
                            win.tracking_mouse = true;
                        }
                        let lx = physical_to_logical_px(px, win.dpi);
                        let ly = physical_to_logical_px(py, win.dpi);

                        // Update active tab/stack drag preview if dragging.
                        let drag_state = win.active_drag.clone();
                        if let Some(mut drag) = drag_state {
                            let doc_y = win.vm.as_ref().map_or(0.0, |v| {
                                ly - v.tabs_viewport_rect.y + win.render_state.sidebar_scroll_y
                            });
                            let cw = win.client_w;
                            let ch = win.client_h;
                            match &mut drag {
                                ActiveDrag::Tab {
                                    tab_id,
                                    start_y,
                                    dragging,
                                } => {
                                    if !*dragging && (ly - *start_y).abs() >= 6.0 {
                                        *dragging = true;
                                    }
                                    if *dragging {
                                        let preview = rt
                                            .controller
                                            .preview_tab_drop(wid, *tab_id, cw, ch, doc_y);
                                        if let Some(w) = rt.windows.get_mut(&wid) {
                                            w.active_drag = Some(drag);
                                            w.render_state.drag_preview = preview;
                                            repaint_browser_window(&rt.d2d, w);
                                        }
                                        return;
                                    }
                                }
                                ActiveDrag::Stack {
                                    stack_id,
                                    start_y,
                                    dragging,
                                } => {
                                    if !*dragging && (ly - *start_y).abs() >= 6.0 {
                                        *dragging = true;
                                    }
                                    if *dragging {
                                        let preview = rt
                                            .controller
                                            .preview_stack_drop(wid, *stack_id, cw, ch, doc_y);
                                        if let Some(w) = rt.windows.get_mut(&wid) {
                                            w.active_drag = Some(drag);
                                            w.render_state.drag_preview = preview;
                                            repaint_browser_window(&rt.d2d, w);
                                        }
                                        return;
                                    }
                                }
                            }
                        }

                        let new_hover = win.vm.as_ref().and_then(|vm| {
                            hit_test_window(
                                vm,
                                win.client_w,
                                win.client_h,
                                win.render_state.sidebar_scroll_y,
                                lx,
                                ly,
                            )
                        });
                        let cursor_id = match new_hover {
                            Some(
                                HitTarget::AddressBar
                                | HitTarget::WorkspaceSheetNameInput
                                | HitTarget::WorkspaceSheetFolderInput,
                            ) => IDC_IBEAM,
                            Some(_) => IDC_HAND,
                            None => IDC_ARROW,
                        };
                        // SAFETY: Updating mouse cursor according to hovered chrome control.
                        unsafe {
                            if let Ok(cur) = LoadCursorW(None, cursor_id) {
                                let _ = SetCursor(Some(cur));
                            }
                        }
                        if win.render_state.hover_target != new_hover {
                            win.render_state.hover_target = new_hover;
                            repaint_browser_window(&rt.d2d, win);
                        }
                    });
                }
                return LRESULT(0);
            }
            WM_MOUSELEAVE => {
                if let Some(wid) = win_id {
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid) {
                            win.tracking_mouse = false;
                            win.render_state.hover_target = None;
                            repaint_browser_window(&rt.d2d, win);
                        }
                    });
                }
                return LRESULT(0);
            }
            WM_LBUTTONDOWN => {
                if let Some(wid) = win_id {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid) {
                            let lx = physical_to_logical_px(px, win.dpi);
                            let ly = physical_to_logical_px(py, win.dpi);
                            let hit = win.vm.as_ref().and_then(|vm| {
                                hit_test_window(
                                    vm,
                                    win.client_w,
                                    win.client_h,
                                    win.render_state.sidebar_scroll_y,
                                    lx,
                                    ly,
                                )
                            });
                            win.render_state.pressed_target.clone_from(&hit);
                            match &hit {
                                Some(HitTarget::TabRow(tab_str)) => {
                                    if let Ok(u) = Uuid::parse_str(tab_str) {
                                        win.active_drag = Some(ActiveDrag::Tab {
                                            tab_id: TabId(u),
                                            start_y: ly,
                                            dragging: false,
                                        });
                                        // SAFETY: Capturing mouse during potential tab drag.
                                        unsafe {
                                            let _ = SetCapture(hwnd);
                                        }
                                    }
                                }
                                Some(HitTarget::StackHeader(stack_str)) => {
                                    if let Ok(u) = Uuid::parse_str(stack_str) {
                                        win.active_drag = Some(ActiveDrag::Stack {
                                            stack_id: TabStackId(u),
                                            start_y: ly,
                                            dragging: false,
                                        });
                                        // SAFETY: Capturing mouse during potential stack drag.
                                        unsafe {
                                            let _ = SetCapture(hwnd);
                                        }
                                    }
                                }
                                _ => {}
                            }
                            repaint_browser_window(&rt.d2d, win);
                        }
                    });
                }
                return LRESULT(0);
            }
            WM_LBUTTONUP => {
                if let Some(wid) = win_id {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let drag_and_hit = with_runtime(|rt| {
                        let win = rt.windows.get_mut(&wid)?;
                        let drag = win.active_drag.take();
                        let preview = win.render_state.drag_preview.take();
                        win.render_state.pressed_target = None;
                        if drag.is_some() {
                            // SAFETY: Releasing mouse capture at end of drag/click.
                            unsafe {
                                let _ = ReleaseCapture();
                            }
                        }
                        let lx = physical_to_logical_px(px, win.dpi);
                        let ly = physical_to_logical_px(py, win.dpi);
                        let hit = win.vm.as_ref().and_then(|vm| {
                            hit_test_window(
                                vm,
                                win.client_w,
                                win.client_h,
                                win.render_state.sidebar_scroll_y,
                                lx,
                                ly,
                            )
                        });
                        repaint_browser_window(&rt.d2d, win);
                        Some((drag, preview, hit))
                    })
                    .flatten();

                    if let Some((drag, preview, hit)) = drag_and_hit {
                        let committed_drag = match (drag, preview) {
                            (
                                Some(ActiveDrag::Tab {
                                    tab_id,
                                    dragging: true,
                                    ..
                                }),
                                Some(p),
                            ) => {
                                let fx = with_runtime(|rt| {
                                    rt.controller.reorder_tab(
                                        wid,
                                        tab_id,
                                        p.target_index,
                                        p.target_stack_id,
                                    )
                                })
                                .unwrap_or_default();
                                execute_effects(fx);
                                true
                            }
                            (
                                Some(ActiveDrag::Stack {
                                    stack_id,
                                    dragging: true,
                                    ..
                                }),
                                Some(p),
                            ) => {
                                let fx = with_runtime(|rt| {
                                    rt.controller.reorder_stack(wid, stack_id, p.target_index)
                                })
                                .unwrap_or_default();
                                execute_effects(fx);
                                true
                            }
                            _ => false,
                        };
                        if !committed_drag && let Some(target) = hit {
                            handle_left_click(wid, target);
                        }
                    }
                }
                return LRESULT(0);
            }
            WM_RBUTTONUP => {
                if let Some(wid) = win_id {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let hit = with_runtime(|rt| {
                        let win = rt.windows.get(&wid)?;
                        let lx = physical_to_logical_px(px, win.dpi);
                        let ly = physical_to_logical_px(py, win.dpi);
                        win.vm.as_ref().and_then(|vm| {
                            hit_test_window(
                                vm,
                                win.client_w,
                                win.client_h,
                                win.render_state.sidebar_scroll_y,
                                lx,
                                ly,
                            )
                        })
                    })
                    .flatten();
                    if let Some(target) = hit {
                        show_sidebar_context_menu(wid, px, py, target);
                    }
                }
                return LRESULT(0);
            }
            WM_MOUSEWHEEL => {
                if let Some(wid) = win_id {
                    let delta = hiword_i16(isize::try_from(wparam.0).unwrap_or(0));
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid)
                            && let Some(vm) = win.vm.as_ref()
                        {
                            let step = -f64::from(delta) / f64::from(WHEEL_DELTA) * 48.0;
                            win.render_state.sidebar_scroll_y = clamp_sidebar_scroll(
                                win.render_state.sidebar_scroll_y + step,
                                vm.tabs_content_height,
                                vm.tabs_viewport_rect.height,
                            );
                            repaint_browser_window(&rt.d2d, win);
                        }
                    });
                }
                return LRESULT(0);
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                if let Some(wid) = win_id {
                    let vk = u32::try_from(wparam.0).unwrap_or(0);
                    if handle_key_down(wid, vk) {
                        return LRESULT(0);
                    }
                }
            }
            WM_CHAR => {
                if let Some(wid) = win_id
                    && let Some(ch) = u32::try_from(wparam.0).ok().and_then(char::from_u32)
                    && !ch.is_control()
                {
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid)
                            && win
                                .vm
                                .as_ref()
                                .is_some_and(|v| v.active_overlay == "workspace_sheet")
                        {
                            match win.render_state.active_ws_input {
                                Some(HitTarget::WorkspaceSheetFolderInput) => {
                                    win.render_state.ws_create_folder.push(ch);
                                }
                                _ => {
                                    win.render_state.ws_create_name.push(ch);
                                }
                            }
                            repaint_browser_window(&rt.d2d, win);
                        }
                    });
                }
            }
            WM_TIMER => {
                if wparam.0 == STATE_FLUSH_TIMER_ID {
                    // SAFETY: Stopping one-shot state flush timer on fire.
                    unsafe {
                        let _ = KillTimer(Some(hwnd), STATE_FLUSH_TIMER_ID);
                    }
                    let _ = with_runtime(|rt| {
                        let _ = rt.controller.flush_dirty_state();
                    });
                    return LRESULT(0);
                }
            }
            WM_CLOSE => {
                if let Some(wid) = win_id {
                    let fx = with_runtime(|rt| {
                        if let Some(mut win) = rt.windows.remove(&wid) {
                            rt.hwnd_to_window.remove(&(hwnd.0 as isize));
                            for popup in win.popups.drain(..) {
                                rt.popup_hwnd_to_owner.remove(&(popup.hwnd.0 as isize));
                                popup.webview.close();
                                // SAFETY: Destroying child popup window on parent WM_CLOSE.
                                unsafe {
                                    let _ = DestroyWindow(popup.hwnd);
                                }
                            }
                            for (_, wv) in std::mem::take(&mut win.webviews) {
                                wv.close();
                            }
                        }
                        rt.controller.handle_window_closed(wid)
                    })
                    .unwrap_or_default();
                    execute_effects(fx);
                }
                // SAFETY: Destroying closed browser window HWND.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return LRESULT(0);
            }
            WM_DESTROY => {
                let should_quit =
                    with_runtime(|rt| rt.quit_on_last_window_close && rt.windows.is_empty())
                        == Some(true);
                if should_quit {
                    // SAFETY: Exiting main message loop when last browser window closes.
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                return LRESULT(0);
            }
            _ => {}
        }

        // SAFETY: Forwarding unhandled messages to default Win32 window procedure.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Win32 OAuth popup window procedure handling paint, sizing, hover, and vault click"
    )]
    unsafe extern "system" fn popup_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let owner =
            with_runtime(|rt| rt.popup_hwnd_to_owner.get(&(hwnd.0 as isize)).copied()).flatten();

        match msg {
            WM_ERASEBKGND => return LRESULT(1),
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                // SAFETY: Matching BeginPaint / EndPaint on live popup HWND.
                let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
                if let Some((wid, pid)) = owner {
                    let _ = with_runtime(|rt| {
                        if let Some(popup) = rt
                            .windows
                            .get(&wid)
                            .and_then(|w| w.popups.iter().find(|p| p.popup_id == pid))
                        {
                            popup.surface.blit_to(hdc);
                        }
                    });
                }
                // SAFETY: Completing popup paint cycle.
                unsafe {
                    let _ = EndPaint(hwnd, &raw const ps);
                }
                return LRESULT(0);
            }
            WM_SIZE => {
                if let Some((wid, pid)) = owner {
                    let w_px = loword_u16_i32(lparam.0);
                    let h_px = hiword_u16_i32(lparam.0);
                    if w_px > 0 && h_px > 0 {
                        let _ = with_runtime(|rt| {
                            if let Some(win) = rt.windows.get_mut(&wid)
                                && let Some(popup) =
                                    win.popups.iter_mut().find(|p| p.popup_id == pid)
                            {
                                // SAFETY: Querying popup DPI on resize.
                                popup.dpi = effective_dpi(unsafe { GetDpiForWindow(hwnd) });
                                popup.client_w = physical_to_logical_px(w_px, popup.dpi);
                                popup.client_h = physical_to_logical_px(h_px, popup.dpi);
                                let _ = popup.surface.ensure_size(w_px, h_px);
                                let layout =
                                    compute_popup_chrome_layout(popup.client_w, popup.client_h);
                                let phys = rect_logical_to_physical(layout.webview_rect, popup.dpi);
                                popup.webview.set_bounds(RECT {
                                    left: phys.left,
                                    top: phys.top,
                                    right: phys.right,
                                    bottom: phys.bottom,
                                });
                                repaint_popup_window(&rt.d2d, &rt.controller, popup);
                            }
                        });
                    }
                }
                return LRESULT(0);
            }
            WM_MOUSEMOVE => {
                if let Some((wid, pid)) = owner {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let _ = with_runtime(|rt| {
                        if let Some(win) = rt.windows.get_mut(&wid)
                            && let Some(popup) = win.popups.iter_mut().find(|p| p.popup_id == pid)
                        {
                            let lx = physical_to_logical_px(px, popup.dpi);
                            let ly = physical_to_logical_px(py, popup.dpi);
                            let layout =
                                compute_popup_chrome_layout(popup.client_w, popup.client_h);
                            let hovered = rect_contains(layout.vault_button_rect, lx, ly);
                            if popup.vault_hovered != hovered {
                                popup.vault_hovered = hovered;
                                repaint_popup_window(&rt.d2d, &rt.controller, popup);
                            }
                        }
                    });
                }
                return LRESULT(0);
            }
            WM_LBUTTONUP => {
                if let Some((wid, pid)) = owner {
                    let px = loword_i16(lparam.0);
                    let py = hiword_i16(lparam.0);
                    let clicked_vault = with_runtime(|rt| {
                        let popup = rt
                            .windows
                            .get(&wid)?
                            .popups
                            .iter()
                            .find(|p| p.popup_id == pid)?;
                        let lx = physical_to_logical_px(px, popup.dpi);
                        let ly = physical_to_logical_px(py, popup.dpi);
                        let layout = compute_popup_chrome_layout(popup.client_w, popup.client_h);
                        Some(rect_contains(layout.vault_button_rect, lx, ly))
                    }) == Some(Some(true));
                    if clicked_vault {
                        let fx = with_runtime(|rt| rt.controller.trigger_vault_primary_action(wid))
                            .unwrap_or_default();
                        execute_effects(fx);
                    }
                }
                return LRESULT(0);
            }
            WM_CLOSE => {
                if let Some((wid, pid)) = owner {
                    close_oauth_popup(wid, pid);
                    return LRESULT(0);
                }
            }
            _ => {}
        }

        // SAFETY: Forwarding unhandled popup messages to default Win32 window procedure.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn run_native_app_impl(
        state_path: PathBuf,
        smoke_capture_png: Option<&Path>,
        background: bool,
        _mcp_listen: Option<&str>,
    ) -> Result<(), String> {
        let _com = ComGuard::init();
        let capture_active = smoke_capture_png.is_some_and(|p| !p.as_os_str().is_empty());
        init_runtime(state_path, background || capture_active, true)?;

        let boot_fx =
            with_runtime(|rt| rt.controller.bootstrap_initial_window()).unwrap_or_default();
        execute_effects(boot_fx);
        drain_webview_events();

        if let Some(capture_path) = smoke_capture_png.filter(|p| !p.as_os_str().is_empty()) {
            pump_messages_for(Duration::from_millis(900));
            drain_webview_events();
            if let Some(first_win) =
                with_runtime(|rt| rt.controller.open_window_ids().into_iter().next()).flatten()
            {
                let _ = capture_window_composite_png(first_win, capture_path);
            }
            shutdown_runtime();
            return Ok(());
        }

        let mut msg = MSG::default();
        loop {
            drain_webview_events();
            // SAFETY: Standard Win32 main UI thread message loop.
            let status = unsafe { GetMessageW(&raw mut msg, None, 0, 0) }.0;
            if status <= 0 {
                break;
            }
            // SAFETY: Translating and dispatching valid dequeued Win32 message.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
            drain_webview_events();
        }

        shutdown_runtime();
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub use native::run_native_app_impl as run_native_app;

#[cfg(target_os = "windows")]
pub(crate) use native::{
    ComGuard, capture_popup_composite_png, capture_window_composite_png, close_oauth_popup,
    drain_webview_events, execute_effects, init_runtime_with_controller,
    resize_window_client_logical, shutdown_runtime, sync_window_ui, with_runtime,
};
