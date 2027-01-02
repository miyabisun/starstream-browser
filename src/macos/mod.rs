//! macOS `AppKit` + `WKWebView` native shell and FFI bridge (`MACOSX_DEPLOYMENT_TARGET=14.0`).

pub mod smoke;

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, VecDeque},
    ffi::{CStr, CString, c_char},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    autofill::{
        autofill_function_body, generated_password_fill_function_body,
        page_login_context_function_body, parse_autofill_report_json,
        parse_generated_password_fill_report_json, parse_page_login_context_json,
        prepare_autofill_for_webview,
    },
    controller::{
        AppController, DefaultBrowserState, PlatformEffect, StatusTone, VaultConnectionMode,
        VaultCrudWorkOutcome, VaultEditorFormValues, VaultSessionStore, WebViewStateUpdate,
        format_autofill_report_notice,
    },
    mcp::{
        McpAutofillLoginResult, McpBackendError, McpBrowserBackend, McpCleanUrlResult,
        McpHttpServer, McpPageSummary, McpTabCloseResult, McpTabInfo, McpTabList, McpVaultStatus,
        McpWorkspaceInfo, McpWorkspaceList,
    },
    password_gen::{PasswordCharFlags, PasswordGeneratorOptions},
    remote_login::{
        McpRemoteLoginCancelResult, McpRemoteLoginRequestResult, McpRemoteLoginStatusResult,
        McpRemoteLoginWaitResult, RemoteLoginHost, RemoteLoginManager, RemoteLoginPageSnapshot,
        RemoteTabSummary,
    },
    tabs::{ScrollPosition, TabId, TabStackId},
    theme::{SystemAppearance, ThemeMode},
    ui_state::{
        ActiveOverlay, KeyModifiers, LinkClickAction, VaultCopyField, resolve_link_click_action,
        resolve_shortcut,
    },
    updater::{BASE, Release, Staged, Updater, UpdaterError},
    url_input::{SearchEnginePreset, WebOrigin, sanitize_navigable_url},
    vaultwarden::{
        McpLoginCandidateSummary, SecretString, VaultError, VaultRestoreOutcome, VaultwardenVault,
    },
    workspace::{
        ConnectedScreen, WindowDisplayMeta, WindowId, WindowRect, resolve_restored_window_rect,
    },
};

const STATE_FLUSH_DEBOUNCE_MS: u32 = 450;
const MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const MCP_NAV_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_NAV_POLL_MS: u32 = 25;

#[repr(C)]
struct McpAutofillFfiRequest {
    req_id: u64,
    win_id: u64,
    tab_uuid: *const c_char,
    js_body: *const c_char,
    expected_origin: *const c_char,
    username_or_null: *const c_char,
    password_or_null: *const c_char,
    totp_or_null: *const c_char,
}

// SAFETY: These C symbols are compiled into `libstarstream_macos_bridge.a` from `src/macos/bridge.m`
// by `build.rs` on `target_os = "macos"`, and UI calls occur on the main AppKit thread.
// `ss_macos_dispatch_vault_unlock_ready` is thread-safe (`dispatch_async(dispatch_get_main_queue(), ...)`).
unsafe extern "C" {
    pub(crate) fn ss_macos_sidebar_drag_row(
        win_id: u64,
        id: *const c_char,
        header: bool,
        doc_y: f64,
        cancel: bool,
        close: bool,
        scroll: bool,
        close_previous: Option<extern "C" fn(u64, usize)>,
        sync: extern "C" fn(u64),
        png: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_sidebar_step_row(
        win_id: u64,
        id: *const c_char,
        header: bool,
        down: bool,
    ) -> bool;
    fn ss_macos_query_default_browser() -> u32;
    fn ss_macos_request_set_default_browser();
    fn ss_macos_activate_window(id: u64);
    fn ss_macos_runtime_ready();
    fn ss_macos_hardware_uuid(out_uuid: *mut u8) -> bool;
    fn ss_macos_session_load(
        service: *const c_char,
        keychain_path: *const c_char,
        context: *mut std::ffi::c_void,
        copy: unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, usize),
    ) -> i32;
    fn ss_macos_session_save(
        service: *const c_char,
        keychain_path: *const c_char,
        bytes: *const u8,
        length: usize,
    ) -> i32;
    fn ss_macos_session_delete(service: *const c_char, keychain_path: *const c_char) -> i32;
    fn ss_macos_capture_popup_png(win_id: u64, output_png_path: *const c_char) -> bool;
    fn ss_macos_popup_origin_change_count(win_id: u64) -> u64;
    fn ss_macos_popup_is_provisional(win_id: u64) -> bool;
    fn ss_macos_stop_popup_loading(win_id: u64);
    fn ss_macos_popup_count(win_id: u64) -> usize;
    fn ss_macos_webview_upgrades_known_hosts(win_id: u64, tab_uuid: *const c_char) -> i32;
    fn ss_macos_popup_shows_origin(win_id: u64, origin: *const c_char) -> bool;
    pub(crate) fn ss_macos_first_popup_id(win_id: u64) -> u64;
    pub(crate) fn ss_macos_popup_live_url_copy(win_id: u64, popup_id: u64) -> *mut c_char;
    pub(crate) fn ss_macos_popup_show_notice(
        win_id: u64,
        popup_id: u64,
        tone: *const c_char,
        message: *const c_char,
    );
    pub(crate) fn ss_macos_popup_autofill_async(
        win_id: u64,
        popup_id: u64,
        js_body: *const c_char,
        expected_origin: *const c_char,
        username_or_null: *const c_char,
        password_or_null: *const c_char,
        totp_or_null: *const c_char,
        totp_remaining_secs: u32,
        copied_totp: bool,
    );
    pub(crate) fn ss_macos_popup_toggle_candidate_popover(
        win_id: u64,
        popup_id: u64,
        view_model_json: *const c_char,
    );
    pub(crate) fn ss_macos_popup_dismiss_candidate_popover(win_id: u64, popup_id: u64);
    pub(crate) fn ss_macos_sync_popups_vault_ui(win_id: u64);
    pub(crate) fn ss_macos_popup_vault_badge_copy(win_id: u64, popup_id: u64) -> *mut c_char;
    pub(crate) fn ss_macos_popup_popover_candidate_count(win_id: u64, popup_id: u64) -> i32;
    pub(crate) fn ss_macos_popup_press_vault_button(win_id: u64, popup_id: u64) -> bool;
    pub(crate) fn ss_macos_popup_click_candidate_index(
        win_id: u64,
        popup_id: u64,
        index: usize,
    ) -> bool;
    fn ss_macos_pending_opener(win_id: u64) -> *const c_char;
    fn ss_macos_attach_pending_tab(win_id: u64, tab_id: *const c_char);
    fn ss_macos_dispatch_update();
    fn ss_macos_dispatch_clean_sync();
    fn ss_macos_dispatch_url_share();
    fn ss_macos_dispatch_mcp_tick();
    fn ss_macos_schedule_mcp_nav_poll(req_id: u64, delay_ms: u32);
    fn ss_macos_webview_eval_js_async_for_mcp(
        req_id: u64,
        win_id: u64,
        tab_uuid: *const c_char,
        script_body: *const c_char,
    );
    fn ss_macos_webview_snapshot_png_async_for_mcp(
        req_id: u64,
        win_id: u64,
        tab_uuid: *const c_char,
    );
    fn ss_macos_webview_snapshot_jpeg_async_for_mcp(
        req_id: u64,
        win_id: u64,
        tab_uuid: *const c_char,
    );
    pub(crate) fn ss_macos_remote_login_dom_overlay_visible(win_id: u64) -> bool;
    fn ss_macos_webview_autofill_async_for_mcp(req: *const McpAutofillFfiRequest);
    fn ss_macos_copy_address(value: *const c_char, pasteboard: *const c_char) -> bool;
    fn ss_macos_quit_for_update();
    fn ss_macos_set_background_smoke_mode(enabled: bool);
    fn ss_macos_frontmost_app_pid() -> i32;
    fn ss_macos_focus_changes() -> u32;
    fn ss_macos_settings_probe(win: u64, action: u32, value: *const c_char) -> bool;
    pub(crate) fn ss_macos_app_init() -> bool;
    pub(crate) fn ss_macos_app_run();
    pub(crate) fn ss_macos_app_teardown();
    pub(crate) fn ss_macos_pump_runloop_ms(ms: u32);
    pub(crate) fn ss_macos_system_is_dark() -> bool;
    pub(crate) fn ss_macos_schedule_state_flush(delay_ms: u32);
    pub(crate) fn ss_macos_dispatch_vault_unlock_ready(job_id: u64);
    pub(crate) fn ss_macos_dispatch_vault_crud_ready(job_id: u64);
    pub(crate) fn ss_macos_webview_fill_generated_password_async(
        win_id: u64,
        tab_uuid: *const c_char,
        js_body: *const c_char,
        expected_origin: *const c_char,
        password_utf8: *const c_char,
        use_context_target: bool,
        copied_to_clipboard: bool,
    );
    pub(crate) fn ss_macos_webview_read_page_login_context_async(
        win_id: u64,
        tab_uuid: *const c_char,
        js_body: *const c_char,
        from_generator: bool,
    );
    pub(crate) fn ss_macos_vault_manage_probe(
        win_id: u64,
        action: u32,
        arg1_or_null: *const c_char,
        arg2_or_null: *const c_char,
    ) -> bool;
    fn ss_macos_window_switch_workspace(win_id: u64, workspace_uuid: *const c_char);
    fn ss_macos_windows_cascaded(first: u64, second: u64) -> bool;
    pub(crate) fn ss_macos_open_window_count() -> u32;
    pub(crate) fn ss_macos_finish_launching_count() -> u32;
    pub(crate) fn ss_macos_has_active_state_flush_timer() -> bool;
    pub(crate) fn ss_macos_is_observing_appearance() -> bool;
    pub(crate) fn ss_macos_nsapp_browser_window_count() -> u32;

    pub(crate) fn ss_macos_window_create(
        win_id: u64,
        workspace_uuid: *const c_char,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        display_uuid_or_null: *const c_char,
        space_id: u64,
        space_uuid_or_null: *const c_char,
        make_key: bool,
    );
    pub(crate) fn ss_macos_sync_all_window_placements();
    pub(crate) fn ss_macos_connected_screens_json_copy() -> *mut c_char;
    pub(crate) fn ss_macos_managed_display_spaces_json_copy() -> *mut c_char;
    pub(crate) fn ss_macos_window_placement_json_copy(win_id: u64) -> *mut c_char;
    pub(crate) fn ss_macos_window_set_placement(
        win_id: u64,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        space_id: u64,
    ) -> bool;
    pub(crate) fn ss_macos_window_focus(win_id: u64);
    pub(crate) fn ss_macos_window_close(win_id: u64);
    pub(crate) fn ss_macos_window_perform_close(win_id: u64);
    pub(crate) fn ss_macos_window_set_content_size(win_id: u64, w: f64, h: f64);
    pub(crate) fn ss_macos_window_get_content_size(win_id: u64, out_w: *mut f64, out_h: *mut f64);
    pub(crate) fn ss_macos_window_focus_address_bar(win_id: u64);
    pub(crate) fn ss_macos_window_focused_overlay_field_copy(win_id: u64) -> *mut c_char;
    pub(crate) fn ss_macos_window_fill_and_submit_vault_unlock(
        win_id: u64,
        server_or_null: *const c_char,
        email_or_null: *const c_char,
        password_or_null: *const c_char,
        two_factor_or_null: *const c_char,
    );
    pub(crate) fn ss_macos_window_sync_ui(win_id: u64, view_model_json: *const c_char);

    pub(crate) fn ss_macos_webview_spawn_or_restore(
        win_id: u64,
        workspace_uuid: *const c_char,
        tab_uuid: *const c_char,
        url: *const c_char,
        scroll_x: f64,
        scroll_y: f64,
    );
    pub(crate) fn ss_macos_webview_show_active(win_id: u64, tab_uuid: *const c_char);
    pub(crate) fn ss_macos_webview_destroy(win_id: u64, tab_uuid: *const c_char);
    pub(crate) fn ss_macos_window_live_webview_count(win_id: u64) -> u32;
    pub(crate) fn ss_macos_webview_navigate(
        win_id: u64,
        tab_uuid: *const c_char,
        url: *const c_char,
    );
    pub(crate) fn ss_macos_webview_go_back(win_id: u64, tab_uuid: *const c_char);
    pub(crate) fn ss_macos_webview_go_forward(win_id: u64, tab_uuid: *const c_char);
    pub(crate) fn ss_macos_webview_reload(win_id: u64, tab_uuid: *const c_char);
    pub(crate) fn ss_macos_webview_stop(win_id: u64, tab_uuid: *const c_char);

    pub(crate) fn ss_macos_remove_datastore_async(workspace_uuid: *const c_char);
    fn ss_macos_datastore_identifier_exists(workspace_uuid: *const c_char) -> bool;
    fn ss_macos_datastore_identifier_absent(workspace_uuid: *const c_char) -> bool;
    fn ss_macos_datastore_cookie_count(workspace_uuid: *const c_char) -> i64;
    fn ss_macos_teardown_windows();
    fn ss_macos_window_shows_tab(win_id: u64, tab_uuid: *const c_char) -> bool;
    fn ss_macos_window_has_workspace(win_id: u64, workspace_uuid: *const c_char) -> bool;
    pub(crate) fn ss_macos_remove_datastore_sync(workspace_uuid: *const c_char) -> bool;

    pub(crate) fn ss_macos_webview_live_url_copy(
        win_id: u64,
        tab_uuid: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_free_cstring(ptr: *mut c_char);

    pub(crate) fn ss_macos_copy_concealed_totp(
        totp_utf8: *const c_char,
        custom_pasteboard_name: *const c_char,
    );
    pub(crate) fn ss_macos_read_pasteboard_string(
        custom_pasteboard_name: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_release_custom_pasteboard(custom_pasteboard_name: *const c_char);

    pub(crate) fn ss_macos_webview_autofill_async(
        win_id: u64,
        tab_uuid: *const c_char,
        js_body: *const c_char,
        expected_origin: *const c_char,
        username_or_null: *const c_char,
        password_or_null: *const c_char,
        totp_or_null: *const c_char,
        totp_remaining_secs: u32,
        copied_totp: bool,
    );

    pub(crate) fn ss_macos_window_active_webview_is_loading(win_id: u64) -> bool;
    fn ss_macos_window_check_chrome(win_id: u64, view_model_json: *const c_char) -> bool;
    pub(crate) fn ss_macos_window_sidebar_scroll_offset_y(win_id: u64) -> f64;
    pub(crate) fn ss_macos_window_workspace_select_menu_titles_json(win_id: u64) -> *mut c_char;
    pub(crate) fn ss_macos_window_invoke_workspace_select_menu_item(
        win_id: u64,
        workspace_uuid: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_window_invoke_workspace_plus_menu_item(
        win_id: u64,
        item_index: u32,
    ) -> bool;
    pub(crate) fn ss_macos_window_tab_context_menu_titles_json(
        win_id: u64,
        tab_uuid: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_window_invoke_tab_submenu_item(
        win_id: u64,
        tab_uuid: *const c_char,
        parent_title: *const c_char,
        child_title: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_window_invoke_tab_context_menu_title(
        win_id: u64,
        tab_uuid: *const c_char,
        item_title_utf8: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_window_stack_context_menu_titles_json(
        win_id: u64,
        stack_uuid: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_window_invoke_stack_context_menu_title(
        win_id: u64,
        stack_uuid: *const c_char,
        item_title_utf8: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_webview_modifier_click(
        win_id: u64,
        x: f64,
        y: f64,
        shift: bool,
        command: bool,
    ) -> bool;
    pub(crate) fn ss_macos_reset_open_panel_smoke_state();
    pub(crate) fn ss_macos_set_open_panel_paths_json(paths_json_or_null: *const c_char);
    pub(crate) fn ss_macos_open_panel_call_count() -> u64;
    pub(crate) fn ss_macos_open_panel_last_allows_multiple() -> bool;
    pub(crate) fn ss_macos_open_panel_last_allows_directories() -> bool;
    pub(crate) fn ss_macos_webview_click_point(
        win_id: u64,
        tab_uuid: *const c_char,
        x: f64,
        y: f64,
    ) -> bool;
    pub(crate) fn ss_macos_webview_has_file_drag_types(
        win_id: u64,
        tab_uuid: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_smoke_overlay_backdrop_is_hidden(win_id: u64) -> bool;
    pub(crate) fn ss_macos_close_first_popup(win_id: u64);
    pub(crate) fn ss_macos_smoke_drop_file_urls(
        win_id: u64,
        tab_uuid: *const c_char,
        x: f64,
        y: f64,
        paths_json: *const c_char,
        use_file_reference_urls: bool,
    ) -> bool;
    pub(crate) fn ss_macos_smoke_drop_file_promise(
        win_id: u64,
        tab_uuid: *const c_char,
        x: f64,
        y: f64,
        filename: *const c_char,
        content_utf8: *const c_char,
    ) -> bool;
    pub(crate) fn ss_macos_webview_test_context_menu_json(
        win_id: u64,
        tab_uuid: *const c_char,
        include_wk_open_link_item: bool,
        include_wk_download_image_item: bool,
        include_wk_download_link_item: bool,
        invoke_title_or_null: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_webview_eval_js_sync(
        win_id: u64,
        tab_uuid: *const c_char,
        js_expr: *const c_char,
    ) -> *mut c_char;
    pub(crate) fn ss_macos_capture_window_png(win_id: u64, output_png_path: *const c_char) -> bool;
    pub(crate) fn ss_macos_schedule_smoke_window_capture(
        win_id: u64,
        output_png_path: *const c_char,
    );
    pub(crate) fn ss_macos_find_running_app_by_executable(
        canonical_exe_path: *const c_char,
        out_pid: *mut i32,
        out_activation_policy: *mut i64,
        out_finished_launching: *mut bool,
        out_terminated: *mut bool,
    ) -> bool;
    pub(crate) fn ss_macos_query_running_app_by_pid(
        pid: i32,
        out_activation_policy: *mut i64,
        out_finished_launching: *mut bool,
        out_terminated: *mut bool,
    ) -> bool;
    pub(crate) fn ss_macos_query_onscreen_window_for_pid(
        pid: i32,
        out_window_number: *mut u32,
        out_width: *mut f64,
        out_height: *mut f64,
    ) -> bool;
    pub(crate) fn ss_macos_pid_is_alive(pid: i32) -> bool;
    pub(crate) fn ss_macos_request_terminate_running_app(pid: i32) -> bool;
    pub(crate) fn ss_macos_terminate_and_wait_pid(pid: i32, timeout_ms: u32) -> bool;
}

fn hardware_uuid() -> Option<[u8; 16]> {
    let mut id = [0; 16];
    // SAFETY: The bridge writes exactly 16 bytes on success and retains no pointer.
    unsafe { ss_macos_hardware_uuid(id.as_mut_ptr()) }.then_some(id)
}

#[derive(Clone)]
pub struct MacosKeychainSessionStore {
    service: CString,
    keychain_path: Option<CString>,
}

impl MacosKeychainSessionStore {
    fn configured() -> Result<Self, String> {
        let service = std::env::var("STARSTREAM_KEYCHAIN_SERVICE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "dev.starstream.browser.bitwarden-session".into());
        let file = std::env::var_os("STARSTREAM_KEYCHAIN_FILE");
        Self::new(
            CString::new(service).map_err(|e| e.to_string())?,
            file.as_deref().map(Path::new),
        )
    }

    fn new(service: CString, path: Option<&Path>) -> Result<Self, String> {
        use std::os::unix::ffi::OsStrExt;

        let keychain_path = path
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| CString::new(p.as_os_str().as_bytes()))
            .transpose()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            service,
            keychain_path,
        })
    }

    fn keychain_ptr(&self) -> *const c_char {
        self.keychain_path
            .as_ref()
            .map_or(std::ptr::null(), |path| path.as_ptr())
    }

    fn check(status: i32) -> Result<(), String> {
        if status == 0 {
            Ok(())
        } else {
            Err(format!("Keychain OSStatus {status}"))
        }
    }
}

impl VaultSessionStore for MacosKeychainSessionStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        unsafe extern "C" fn copy(context: *mut std::ffi::c_void, bytes: *const u8, len: usize) {
            // SAFETY: The synchronous bridge supplies the original output pointer and a live NSData buffer.
            let out = unsafe { &mut *context.cast::<Option<Zeroizing<Vec<u8>>>>() };
            let data = if len == 0 {
                Vec::new()
            } else {
                // SAFETY: NSData owns exactly len readable bytes until this callback returns.
                unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec()
            };
            *out = Some(Zeroizing::new(data));
        }
        let mut out: Option<Zeroizing<Vec<u8>>> = None;
        // SAFETY: The strings and output pointer remain valid throughout this synchronous call.
        Self::check(unsafe {
            ss_macos_session_load(
                self.service.as_ptr(),
                self.keychain_ptr(),
                (&raw mut out).cast(),
                copy,
            )
        })?;
        Ok(out)
    }
    fn save(&self, data: &[u8]) -> Result<(), String> {
        // SAFETY: The strings and data remain valid until SecItemUpdate or SecItemAdd returns.
        Self::check(unsafe {
            ss_macos_session_save(
                self.service.as_ptr(),
                self.keychain_ptr(),
                data.as_ptr(),
                data.len(),
            )
        })
    }
    fn delete(&self) -> Result<(), String> {
        // SAFETY: The store owns both C strings for the duration of the call.
        Self::check(unsafe { ss_macos_session_delete(self.service.as_ptr(), self.keychain_ptr()) })
    }
}

enum CompletedVaultJob {
    Restore(VaultRestoreOutcome),
    Unlock(CompletedVaultUnlockJob),
}

struct CompletedVaultUnlockJob {
    email: String,
    result: Result<(VaultwardenVault, String, usize), VaultError>,
}

static COMPLETED_VAULT_JOBS: Mutex<BTreeMap<u64, CompletedVaultJob>> = Mutex::new(BTreeMap::new());
static COMPLETED_VAULT_CRUD_JOBS: Mutex<BTreeMap<u64, VaultCrudWorkOutcome>> =
    Mutex::new(BTreeMap::new());

struct MacosRuntime {
    controller: AppController,
    custom_pasteboard: Option<CString>,
    sync_datastore_removal: bool,
    mcp_server: Option<McpHttpServer>,
}

thread_local! {
    static RUNTIME: RefCell<Option<MacosRuntime>> = const { RefCell::new(None) };
}

pub(crate) fn install_runtime(
    controller: AppController,
    custom_pasteboard: Option<CString>,
    sync_datastore_removal: bool,
) {
    if let Ok(mut jobs) = COMPLETED_VAULT_JOBS.lock() {
        jobs.clear();
    }
    if let Ok(mut jobs) = COMPLETED_VAULT_CRUD_JOBS.lock() {
        jobs.clear();
    }
    clear_pending_mcp_state();
    RUNTIME.with(|cell| {
        *cell.borrow_mut() = Some(MacosRuntime {
            controller,
            custom_pasteboard,
            sync_datastore_removal,
            mcp_server: None,
        });
    });
}

pub(crate) fn clear_runtime() {
    if let Ok(mut jobs) = COMPLETED_VAULT_JOBS.lock() {
        jobs.clear();
    }
    if let Ok(mut jobs) = COMPLETED_VAULT_CRUD_JOBS.lock() {
        jobs.clear();
    }
    clear_pending_mcp_state();
    RUNTIME.with(|cell| {
        if let Some(mut rt) = cell.borrow_mut().take()
            && let Some(mut srv) = rt.mcp_server.take()
        {
            srv.shutdown();
        }
    });
}

pub(crate) fn connected_screens() -> Vec<ConnectedScreen> {
    // SAFETY: Main-thread read of `[NSScreen screens]` returning an owned JSON CString.
    let Some(raw) = take_owned_cstring(unsafe { ss_macos_connected_screens_json_copy() }) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub(crate) fn shutdown_runtime_now() {
    // SAFETY: Main-thread read of the live window registry count.
    if unsafe { ss_macos_open_window_count() } > 0 {
        // SAFETY: Sync live native window frames and spaces before flushing state on shutdown.
        unsafe { ss_macos_sync_all_window_placements() };
    }
    let _ = with_controller_mut(|ctrl| {
        let _ = ctrl.flush_dirty_state();
    });
    clear_runtime();
}

pub(crate) fn with_controller<R>(f: impl FnOnce(&AppController) -> R) -> Option<R> {
    RUNTIME.with(|cell| cell.borrow().as_ref().map(|rt| f(&rt.controller)))
}

pub(crate) fn with_controller_mut<R>(f: impl FnOnce(&mut AppController) -> R) -> Option<R> {
    RUNTIME.with(|cell| cell.borrow_mut().as_mut().map(|rt| f(&mut rt.controller)))
}

fn runtime_options() -> (Option<CString>, bool) {
    RUNTIME.with(|cell| {
        cell.borrow().as_ref().map_or((None, false), |rt| {
            (rt.custom_pasteboard.clone(), rt.sync_datastore_removal)
        })
    })
}

fn schedule_state_flush_if_dirty() {
    if with_controller(AppController::has_dirty_state) == Some(true) {
        // SAFETY: Main thread scheduling of coalesced state persistence timer in `bridge.m`.
        unsafe {
            ss_macos_schedule_state_flush(STATE_FLUSH_DEBOUNCE_MS);
        }
    }
}

fn to_cstring_lossy(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::new(s.replace('\0', "")).unwrap_or_default())
}

fn to_zeroizing_cbytes(s: &str) -> Zeroizing<Vec<u8>> {
    let mut buf = Vec::with_capacity(s.len() + 1);
    for &b in s.as_bytes() {
        if b != 0 {
            buf.push(b);
        }
    }
    buf.push(0);
    Zeroizing::new(buf)
}

fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null pointers passed from `bridge.m` point to valid NUL-terminated UTF-8 strings
    // whose lifetime spans the synchronous callback call.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

pub(crate) fn take_owned_cstring(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` was allocated with `strdup` in `bridge.m` and ownership transferred to Rust.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: Freeing `strdup`-allocated buffer exactly once via `free` in `bridge.m`.
    unsafe {
        ss_macos_free_cstring(ptr);
    }
    Some(text)
}

pub fn resolve_mcp_listen_addr(
    cli_override: Option<&str>,
    persisted_addr: &str,
    smoke_capture_active: bool,
) -> Option<SocketAddr> {
    if smoke_capture_active || cli_override.is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        return None;
    }
    let raw = cli_override.unwrap_or(persisted_addr).trim();
    raw.parse::<SocketAddr>().ok()
}

pub fn run_native_app(
    state_path: PathBuf,
    smoke_capture_png: Option<&Path>,
    background: bool,
    mcp_listen: Option<&str>,
) -> Result<(), String> {
    // SAFETY: Main thread initialization of `NSApplication` and menus before entering the run loop.
    let initialized = unsafe {
        ss_macos_set_background_smoke_mode(background);
        ss_macos_app_init()
    };
    if !initialized {
        return Err("failed to initialize macOS NSApplication (WindowServer unavailable)".into());
    }

    // SAFETY: `NSApp` is initialized above on the main thread.
    let sys_app = if unsafe { ss_macos_system_is_dark() } {
        SystemAppearance::Dark
    } else {
        SystemAppearance::Light
    };

    let mut controller = AppController::load_from_disk(state_path, sys_app);
    controller.start_workspace_sync(false);
    let _ = controller.poll_remote_login_sessions();
    if !background
        || std::env::var_os("STARSTREAM_KEYCHAIN_SERVICE").is_some()
        || std::env::var_os("STARSTREAM_KEYCHAIN_FILE").is_some_and(|file| !file.is_empty())
    {
        controller.set_session_device_binding(hardware_uuid());
        controller.set_session_store(Box::new(MacosKeychainSessionStore::configured()?));
    }
    let capture_active = smoke_capture_png.is_some_and(|p| !p.as_os_str().is_empty());
    let mcp_addr = resolve_mcp_listen_addr(
        mcp_listen,
        &controller.persisted().mcp_listen_addr,
        capture_active,
    );
    install_runtime(controller, None, false);

    ss_rust_refresh_default_browser();
    let boot_effects =
        with_controller_mut(AppController::bootstrap_initial_window).unwrap_or_default();
    execute_effects(boot_effects);
    // SAFETY: All restored windows are installed before delegate delivery resumes.
    unsafe { ss_macos_runtime_ready() };

    if let Some(addr) = mcp_addr {
        match McpHttpServer::start(addr, Arc::new(MacosMcpBackend::new())) {
            Ok(server) => {
                RUNTIME.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.mcp_server = Some(server);
                    }
                });
            }
            Err(err) => {
                eprintln!("starstream-browser: MCP HTTP server unavailable on {addr}: {err}");
            }
        }
    }

    start_async_vault_restore();
    if !background || std::env::var_os("STARSTREAM_UPDATE_BASE_URL").is_some() {
        start_update(false);
    }

    if let Some(capture_cstr) = smoke_capture_png
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| CString::new(p.to_string_lossy().as_bytes()).ok())
        && let Some(first_win) =
            with_controller(AppController::open_window_ids).and_then(|ids| ids.into_iter().next())
    {
        // SAFETY: Schedules non-terminating one-shot window PNG capture on the main RunLoop.
        unsafe {
            ss_macos_schedule_smoke_window_capture(first_win.0, capture_cstr.as_ptr());
        }
    }

    // SAFETY: Runs the main thread Cocoa event loop. `[NSApp terminate:]` invokes
    // `applicationWillTerminate:` -> `ss_rust_on_app_will_terminate()` (`shutdown_runtime_now()`).
    unsafe {
        ss_macos_app_run();
    }

    shutdown_runtime_now();
    Ok(())
}

pub(crate) fn execute_effects(effects: Vec<PlatformEffect>) {
    if let Err(error) = execute_checked_effects(effects) {
        eprintln!("{error}");
    }
}

fn execute_checked_effects(effects: Vec<PlatformEffect>) -> Result<(), String> {
    let mut result = Ok(());
    for effect in effects {
        if let Err(error) = execute_single_effect(effect) {
            result = Err(error);
        }
    }
    result
}

fn execute_single_effect(effect: PlatformEffect) -> Result<(), String> {
    match effect {
        PlatformEffect::ActivateWindow { window_id } => {
            // SAFETY: Main-thread lookup by window ID.
            unsafe { ss_macos_activate_window(window_id.0) };
        }
        PlatformEffect::RequestSetDefaultBrowser => {
            // SAFETY: AppKit handles the asynchronous request on the main thread.
            unsafe { ss_macos_request_set_default_browser() };
        }
        PlatformEffect::CreateWindow {
            window_id,
            workspace_id,
            rect,
            placement,
            make_key,
            initial_tab,
        } => execute_create_window(
            window_id,
            workspace_id,
            rect,
            &placement,
            make_key,
            initial_tab,
        ),
        PlatformEffect::SwitchWindowWorkspace {
            window_id,
            workspace_id,
        } => {
            let uuid = to_cstring_lossy(&workspace_id.to_string());
            // SAFETY: AppKit copies the UUID during this synchronous main-thread call.
            unsafe {
                ss_macos_window_switch_workspace(window_id.0, uuid.as_ptr());
            }
        }
        PlatformEffect::CloseWindow { window_id } => {
            // SAFETY: Main thread AppKit window teardown.
            unsafe { ss_macos_window_close(window_id.0) };
        }
        PlatformEffect::FocusAddressBar { window_id } => {
            // SAFETY: Main thread first-responder focus on URL input field.
            unsafe { ss_macos_window_focus_address_bar(window_id.0) };
        }
        PlatformEffect::RemoveWebsiteDataStore { workspace_id } => {
            return execute_remove_datastore(workspace_id);
        }
        PlatformEffect::RequestLiveUrlForAutofill {
            window_id,
            tab_id,
            cipher_id,
        } => {
            perform_live_verified_autofill(window_id, AutofillTarget::Tab(tab_id), &cipher_id);
        }
        PlatformEffect::FillGeneratedPassword {
            window_id,
            tab_id,
            password,
            use_context_target,
            copy_to_clipboard,
        } => {
            perform_generated_password_fill(
                window_id,
                tab_id,
                &password,
                use_context_target,
                copy_to_clipboard,
            );
        }
        PlatformEffect::CopySecretToClipboard {
            window_id,
            secret,
            notice,
        } => {
            let (custom_pb, _) = runtime_options();
            let pb_ptr = custom_pb.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
            let secret_c = to_zeroizing_cbytes(secret.expose_secret());
            // SAFETY: Main-thread pasteboard write of NUL-terminated concealed secret string.
            unsafe {
                ss_macos_copy_concealed_totp(secret_c.as_ptr().cast::<c_char>(), pb_ptr);
            }
            let _ = with_controller_mut(|ctrl| {
                ctrl.set_window_notice(window_id, StatusTone::Success, notice);
            });
            sync_window_ui_now(window_id);
        }
        PlatformEffect::SyncWindowUi { window_id } => sync_window_ui_now(window_id),
        other => execute_webview_effect(other),
    }
    Ok(())
}

fn execute_create_window(
    window_id: WindowId,
    workspace_id: Uuid,
    rect: WindowRect,
    placement: &WindowDisplayMeta,
    make_key: bool,
    initial_tab: Option<crate::tabs::RestorePlan>,
) {
    let screens = connected_screens();
    let resolved = resolve_restored_window_rect(rect, placement, &screens);
    let ws_c = to_cstring_lossy(&workspace_id.to_string());
    let display_c = placement.display_uuid.as_deref().map(to_cstring_lossy);
    let space_c = placement.space_uuid.as_deref().map(to_cstring_lossy);
    let space_id = placement.space_id.unwrap_or(0);
    // SAFETY: Main thread call creating an `SSBrowserWindowController` for `window_id`.
    unsafe {
        ss_macos_window_create(
            window_id.0,
            ws_c.as_ptr(),
            resolved.x,
            resolved.y,
            resolved.width,
            resolved.height,
            display_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            space_id,
            space_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            make_key,
        );
    }
    if let Some(plan) = initial_tab {
        let tab_c = to_cstring_lossy(&plan.tab_id.to_string());
        let url_c = to_cstring_lossy(&plan.url);
        // SAFETY: `window_id` was created immediately above on the main thread.
        unsafe {
            ss_macos_webview_spawn_or_restore(
                window_id.0,
                ws_c.as_ptr(),
                tab_c.as_ptr(),
                url_c.as_ptr(),
                plan.scroll.x,
                plan.scroll.y,
            );
            ss_macos_webview_show_active(window_id.0, tab_c.as_ptr());
        }
    }
    sync_window_ui_now(window_id);
}

fn execute_remove_datastore(workspace_id: Uuid) -> Result<(), String> {
    let ws_c = to_cstring_lossy(&workspace_id.to_string());
    let (_, sync_remove) = runtime_options();
    if sync_remove {
        // SAFETY: Main thread synchronous `WKWebsiteDataStore` removal during smoke test.
        if !unsafe { ss_macos_remove_datastore_sync(ws_c.as_ptr()) } {
            return Err(format!("WebKit failed to remove datastore {workspace_id}"));
        }
    } else {
        // SAFETY: Main thread asynchronous `WKWebsiteDataStore` removal.
        unsafe { ss_macos_remove_datastore_async(ws_c.as_ptr()) };
    }
    Ok(())
}

fn execute_webview_effect(effect: PlatformEffect) {
    match effect {
        PlatformEffect::SpawnOrRestoreWebView {
            window_id,
            workspace_id,
            plan,
        } => {
            let ws_c = to_cstring_lossy(&workspace_id.to_string());
            let tab_c = to_cstring_lossy(&plan.tab_id.to_string());
            let url_c = to_cstring_lossy(&plan.url);
            // SAFETY: Main thread `WKWebView` instantiation bound to `workspace_id` datastore.
            unsafe {
                ss_macos_webview_spawn_or_restore(
                    window_id.0,
                    ws_c.as_ptr(),
                    tab_c.as_ptr(),
                    url_c.as_ptr(),
                    plan.scroll.x,
                    plan.scroll.y,
                );
            }
        }
        PlatformEffect::ShowActiveWebView { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main thread `WKWebView` visibility toggle.
            unsafe { ss_macos_webview_show_active(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::DestroyWebViews { window_id, tab_ids } => {
            for tid in tab_ids {
                let tab_c = to_cstring_lossy(&tid.to_string());
                // SAFETY: Main thread teardown of evicted `WKWebView` to enforce `<= 2` live limit.
                unsafe { ss_macos_webview_destroy(window_id.0, tab_c.as_ptr()) };
            }
        }
        PlatformEffect::WebViewNavigate {
            window_id,
            tab_id,
            url,
        } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            let url_c = to_cstring_lossy(&url);
            // SAFETY: Main thread `WKWebView` navigation request.
            unsafe { ss_macos_webview_navigate(window_id.0, tab_c.as_ptr(), url_c.as_ptr()) };
        }
        PlatformEffect::WebViewGoBack { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main thread `WKWebView` history back navigation.
            unsafe { ss_macos_webview_go_back(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewGoForward { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main thread `WKWebView` history forward navigation.
            unsafe { ss_macos_webview_go_forward(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewReload { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main thread `WKWebView` reload.
            unsafe { ss_macos_webview_reload(window_id.0, tab_c.as_ptr()) };
        }
        PlatformEffect::WebViewStop { window_id, tab_id } => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main thread `WKWebView` stopLoading.
            unsafe { ss_macos_webview_stop(window_id.0, tab_c.as_ptr()) };
        }
        _ => {}
    }
}

pub(crate) fn sync_window_ui_now(window_id: WindowId) {
    let mut w = 1280.0_f64;
    let mut h = 800.0_f64;
    // SAFETY: Passing valid stack pointers to read window content dimensions on main thread.
    unsafe {
        ss_macos_window_get_content_size(window_id.0, &raw mut w, &raw mut h);
    }
    let json = with_controller(|ctrl| {
        ctrl.build_window_view_model(window_id, w, h)
            .and_then(|vm| serde_json::to_string(&vm).ok())
    })
    .flatten();

    if let Some(json_str) = json {
        let c_json = to_cstring_lossy(&json_str);
        // SAFETY: Valid NUL-terminated JSON string passed synchronously to `bridge.m`.
        unsafe {
            ss_macos_window_sync_ui(window_id.0, c_json.as_ptr());
            ss_macos_sync_popups_vault_ui(window_id.0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutofillTarget {
    Tab(TabId),
    Popup(u64),
}

fn show_popup_notice(win_id: u64, popup_id: u64, tone: StatusTone, message: &str) {
    let tone_c = to_cstring_lossy(tone.as_str());
    let msg_c = to_cstring_lossy(message);
    // SAFETY: Main-thread call passing NUL-terminated UTF-8 strings synchronously copied by AppKit.
    unsafe {
        ss_macos_popup_show_notice(win_id, popup_id, tone_c.as_ptr(), msg_c.as_ptr());
    }
}

fn resolve_live_verified_autofill_payload(
    window_id: WindowId,
    target: AutofillTarget,
    cipher_id: &str,
) -> Option<crate::autofill::AutofillPayload> {
    match target {
        AutofillTarget::Tab(tab_id) => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Reads committed live URL from main-thread `SSTabWebViewEntry`, returning NULL
            // while any uncommitted provisional navigation is in flight.
            let Some(live_url) = take_owned_cstring(unsafe {
                ss_macos_webview_live_url_copy(window_id.0, tab_c.as_ptr())
            }) else {
                let _ = with_controller_mut(|ctrl| {
                    ctrl.set_window_notice(
                        window_id,
                        StatusTone::Danger,
                        "自動入力を拒否しました: 遷移未確定のページには入力できません".into(),
                    );
                });
                sync_window_ui_now(window_id);
                return None;
            };
            let verified = with_controller_mut(|ctrl| {
                ctrl.verify_autofill_against_live_url(window_id, cipher_id, &live_url, None)
            });
            let Some(Ok(payload)) = verified else {
                sync_window_ui_now(window_id);
                return None;
            };
            Some(payload)
        }
        AutofillTarget::Popup(popup_id) => {
            // SAFETY: Reads committed live URL from main-thread `SSPopupWindowController`,
            // returning NULL while uncommitted, `about:blank`, or provisional navigation is active.
            let Some(live_url) =
                take_owned_cstring(unsafe { ss_macos_popup_live_url_copy(window_id.0, popup_id) })
            else {
                show_popup_notice(
                    window_id.0,
                    popup_id,
                    StatusTone::Danger,
                    "自動入力を拒否しました: 遷移未確定のページには入力できません",
                );
                return None;
            };
            let verified = with_controller(|ctrl| {
                ctrl.verify_autofill_against_live_url_quiet(cipher_id, &live_url, None)
            });
            match verified {
                Some(Ok(payload)) => Some(payload),
                Some(Err(err)) => {
                    show_popup_notice(
                        window_id.0,
                        popup_id,
                        StatusTone::Danger,
                        &format!("自動入力を拒否しました: {err}"),
                    );
                    None
                }
                None => None,
            }
        }
    }
}

pub(crate) fn perform_live_verified_autofill(
    window_id: WindowId,
    target: AutofillTarget,
    cipher_id: &str,
) -> bool {
    let Some(payload) = resolve_live_verified_autofill_payload(window_id, target, cipher_id) else {
        return false;
    };

    let (custom_pb, _) = runtime_options();
    let pasteboard_ptr = custom_pb.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());

    let mut copied_totp = false;
    let mut totp_rem = 0_u32;
    let totp_c = payload.totp.as_ref().map(|t| {
        copied_totp = true;
        totp_rem = t.remaining_seconds;
        to_zeroizing_cbytes(&t.code)
    });
    if let Some(code_c) = &totp_c {
        // SAFETY: Copies generated NUL-terminated TOTP code to `NSPasteboard` with concealed markers.
        unsafe {
            ss_macos_copy_concealed_totp(code_c.as_ptr().cast::<c_char>(), pasteboard_ptr);
        }
    }

    let js_c = to_cstring_lossy(autofill_function_body());
    let origin_c = to_cstring_lossy(&payload.expected_origin.to_string());
    let user_c = payload
        .username
        .as_ref()
        .map(SecretString::expose_secret)
        .map(to_zeroizing_cbytes);
    let pw_c = payload
        .password
        .as_ref()
        .map(SecretString::expose_secret)
        .map(to_zeroizing_cbytes);
    let user_ptr = user_c
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>());
    let password_ptr = pw_c
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>());
    let totp_ptr = totp_c
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>());

    match target {
        AutofillTarget::Tab(tab_id) => {
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: All NUL-terminated byte buffers remain alive for the synchronous
            // `callAsyncJavaScript` call, which copies them into `NSString` arguments.
            unsafe {
                ss_macos_webview_autofill_async(
                    window_id.0,
                    tab_c.as_ptr(),
                    js_c.as_ptr(),
                    origin_c.as_ptr(),
                    user_ptr,
                    password_ptr,
                    totp_ptr,
                    totp_rem,
                    copied_totp,
                );
            }
        }
        AutofillTarget::Popup(popup_id) => {
            // SAFETY: All NUL-terminated byte buffers remain alive for the synchronous
            // `callAsyncJavaScript` call on the popup `WKWebView`.
            unsafe {
                ss_macos_popup_autofill_async(
                    window_id.0,
                    popup_id,
                    js_c.as_ptr(),
                    origin_c.as_ptr(),
                    user_ptr,
                    password_ptr,
                    totp_ptr,
                    totp_rem,
                    copied_totp,
                );
            }
        }
    }
    true
}

fn perform_generated_password_fill(
    window_id: WindowId,
    tab_id: TabId,
    password: &SecretString,
    use_context_target: bool,
    copy_to_clipboard: bool,
) {
    let tab_c = to_cstring_lossy(&tab_id.to_string());
    // SAFETY: Reads committed live URL from main-thread `SSTabWebViewEntry`.
    let Some(live_url) =
        take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(window_id.0, tab_c.as_ptr()) })
    else {
        let _ = with_controller_mut(|ctrl| {
            ctrl.set_window_notice(
                window_id,
                StatusTone::Danger,
                "遷移未確定のページにはパスワードを入力できません".into(),
            );
        });
        sync_window_ui_now(window_id);
        return;
    };
    let Some(origin) = WebOrigin::from_url_str(&live_url) else {
        let _ = with_controller_mut(|ctrl| {
            ctrl.set_window_notice(
                window_id,
                StatusTone::Danger,
                "HTTP / HTTPS のページでのみパスワードを入力できます".into(),
            );
        });
        sync_window_ui_now(window_id);
        return;
    };

    let pw_c = to_zeroizing_cbytes(password.expose_secret());
    if copy_to_clipboard {
        let (custom_pb, _) = runtime_options();
        let pb_ptr = custom_pb.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
        // SAFETY: Main-thread concealed pasteboard write.
        unsafe {
            ss_macos_copy_concealed_totp(pw_c.as_ptr().cast::<c_char>(), pb_ptr);
        }
    }

    let js_c = to_cstring_lossy(generated_password_fill_function_body());
    let origin_c = to_cstring_lossy(&origin.to_string());
    // SAFETY: All NUL-terminated buffers stay alive across the synchronous `callAsyncJavaScript` call.
    unsafe {
        ss_macos_webview_fill_generated_password_async(
            window_id.0,
            tab_c.as_ptr(),
            js_c.as_ptr(),
            origin_c.as_ptr(),
            pw_c.as_ptr().cast::<c_char>(),
            use_context_target,
            copy_to_clipboard,
        );
    }
}

fn spawn_vault_crud_job(
    job_id: u64,
    client: crate::vaultwarden::VaultwardenClient,
    ctx: crate::vaultwarden::VaultSessionContext,
    work: crate::controller::VaultCrudWork,
) {
    thread::spawn(move || {
        let outcome = AppController::execute_vault_crud_work(&client, &ctx, work);
        if let Ok(mut jobs) = COMPLETED_VAULT_CRUD_JOBS.lock() {
            jobs.insert(job_id, outcome);
        }
        // SAFETY: Thread-safe `dispatch_async(dispatch_get_main_queue(), ...)` wakeup.
        unsafe {
            ss_macos_dispatch_vault_crud_ready(job_id);
        }
    });
}

fn parse_editor_form_json(form_json: *const c_char) -> Option<VaultEditorFormValues> {
    #[derive(serde::Deserialize)]
    struct RawForm {
        #[serde(default)]
        cipher_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        totp: String,
        #[serde(default)]
        uris_text: String,
        #[serde(default)]
        folder_id: Option<String>,
    }
    let raw = cstr_to_str(form_json)?;
    let parsed: RawForm = serde_json::from_str(raw).ok()?;
    Some(VaultEditorFormValues {
        cipher_id: parsed.cipher_id.filter(|s| !s.trim().is_empty()),
        name: parsed.name,
        username: parsed.username,
        password: parsed.password,
        totp: parsed.totp,
        uris_text: parsed.uris_text,
        folder_id: parsed.folder_id.filter(|s| !s.trim().is_empty()),
    })
}

fn parse_uuid_cstr(ptr: *const c_char) -> Option<Uuid> {
    cstr_to_str(ptr).and_then(|s| Uuid::parse_str(s).ok())
}

// --- FFI Callbacks invoked from `src/macos/bridge.m` ---

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_app_will_terminate() {
    shutdown_runtime_now();
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_flush_dirty_state() {
    let _ = with_controller_mut(AppController::flush_dirty_state);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_window_focused(win_id: u64) {
    with_controller_mut(|ctrl| ctrl.handle_window_focused(WindowId(win_id)));
    schedule_state_flush_if_dirty();
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_sync_window_focused(win_id: u64) {
    with_controller_mut(|ctrl| ctrl.handle_window_focused(WindowId(win_id)));
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_window_closed(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.handle_window_closed(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_window_resized(win_id: u64, x: f64, y: f64, w: f64, h: f64) {
    let effects = with_controller_mut(|ctrl| {
        ctrl.handle_window_resized(WindowId(win_id), WindowRect::new(x, y, w, h))
    })
    .unwrap_or_default();
    execute_effects(effects);
    schedule_state_flush_if_dirty();
}

#[repr(C)]
pub struct MacosWindowPlacementEvent {
    pub win_id: u64,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub display_uuid_or_null: *const c_char,
    pub has_screen_rect: bool,
    pub sx: f64,
    pub sy: f64,
    pub sw: f64,
    pub sh: f64,
    pub space_id: u64,
    pub space_uuid_or_null: *const c_char,
    pub sync_ui: bool,
    pub schedule_flush: bool,
}

/// Handles a native macOS window placement event reported by `bridge.m`.
///
/// # Safety
///
/// When non-null, `event` must point to a valid, initialized `MacosWindowPlacementEvent` whose
/// string pointers remain valid NUL-terminated C strings for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_on_window_placement_changed(
    event: *const MacosWindowPlacementEvent,
) {
    if event.is_null() {
        return;
    }
    // SAFETY: Caller passes a valid pointer to a live stack-allocated `SSMacosWindowPlacementEvent`
    // for the duration of this synchronous main-thread callback.
    let ev = unsafe { &*event };
    let placement = WindowDisplayMeta {
        display_uuid: cstr_to_str(ev.display_uuid_or_null).map(str::to_owned),
        screen_rect: ev.has_screen_rect.then_some(WindowRect {
            x: ev.sx,
            y: ev.sy,
            width: ev.sw,
            height: ev.sh,
        }),
        space_id: (ev.space_id > 0).then_some(ev.space_id),
        space_uuid: cstr_to_str(ev.space_uuid_or_null).map(str::to_owned),
    }
    .sanitized();
    let rect = WindowRect::new(ev.x, ev.y, ev.w, ev.h);
    let effects = with_controller_mut(|ctrl| {
        if ev.sync_ui {
            ctrl.handle_window_placement_changed(WindowId(ev.win_id), rect, placement, true)
        } else {
            ctrl.sync_window_placement(WindowId(ev.win_id), rect, placement);
            Vec::new()
        }
    })
    .unwrap_or_default();
    if !effects.is_empty() {
        execute_effects(effects);
    }
    if ev.schedule_flush {
        schedule_state_flush_if_dirty();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_system_appearance_changed(is_dark: bool) {
    let app = if is_dark {
        SystemAppearance::Dark
    } else {
        SystemAppearance::Light
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.update_system_appearance(app)).unwrap_or_default();
    execute_effects(effects);
}

fn default_browser_state() -> DefaultBrowserState {
    // SAFETY: Synchronous NSWorkspace lookup on the main thread.
    match unsafe { ss_macos_query_default_browser() } {
        1 => DefaultBrowserState::NotDefault,
        2 => DefaultBrowserState::Default,
        _ => DefaultBrowserState::Unavailable,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_refresh_default_browser() {
    let state = default_browser_state();
    execute_effects(
        with_controller_mut(|c| c.set_default_browser_state(state)).unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_default_browser_request_finished(error: *const c_char) {
    let state = default_browser_state();
    let message = cstr_to_str(error).map(str::to_owned);
    execute_effects(
        with_controller_mut(|c| c.finish_set_default_browser(state, message)).unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_open_external_url(url: *const c_char) {
    if let Some(url) = cstr_to_str(url) {
        execute_effects(with_controller_mut(|c| c.open_external_url(url)).unwrap_or_default());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_toolbar_action(win_id: u64, action_code: u32) {
    let wid = WindowId(win_id);
    if action_code == 7 {
        ss_rust_refresh_default_browser();
    }
    if matches!(action_code, 11 | 12) {
        start_update(action_code == 12);
        return;
    }
    let effects = with_controller_mut(|ctrl| match action_code {
        1 => ctrl.navigate_back(wid),
        2 => ctrl.navigate_forward(wid),
        3 => ctrl.toggle_reload_or_stop(wid),
        4 => ctrl.open_overlay(wid, ActiveOverlay::WorkspaceSheet),
        5 => ctrl.trigger_vault_primary_action(wid),
        6 => ctrl.open_vault_manage_or_unlock_sheet(wid),
        7 => ctrl.toggle_settings_pane(wid),
        10 => ctrl.close_settings_pane(wid),
        13 => ctrl.lock_vault(Some(wid)),
        14 => ctrl.request_set_default_browser(wid),
        17 => ctrl.trigger_remote_login_bell(wid),
        8 => ctrl.open_new_tab(wid, None),
        9 => ctrl.clear_window_notice(wid),
        _ => Vec::new(),
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_address_submitted(win_id: u64, raw_text: *const c_char) {
    let Some(text) = cstr_to_str(raw_text) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.submit_address_bar(WindowId(win_id), text))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_selected(win_id: u64, tab_uuid: *const c_char) {
    let Some(uuid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.select_tab(WindowId(win_id), TabId(uuid)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_closed(win_id: u64, tab_uuid: *const c_char) {
    let Some(uuid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.close_tab(WindowId(win_id), TabId(uuid)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_new_window(win_id: u64) {
    let effects = with_controller_mut(|ctrl| {
        if win_id == 0 {
            ctrl.open_new_window(None)
        } else {
            ctrl.dispatch_shortcut(
                WindowId(win_id),
                crate::ui_state::ShortcutCommand::NewWindow,
            )
        }
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_link_click_action(modifiers: u8) -> u8 {
    match resolve_link_click_action(KeyModifiers::from_bits_truncate(modifiers), true) {
        LinkClickAction::Normal => 0,
        LinkClickAction::OpenInNewTab => 1,
        LinkClickAction::OpenInTabStack => 2,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_shortcut_key(win_id: u64, key_utf8: *const c_char, modifiers: u8) {
    let Some(key) = cstr_to_str(key_utf8) else {
        return;
    };
    let Some(cmd) = resolve_shortcut(key, KeyModifiers::from_bits(modifiers)) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.dispatch_shortcut(WindowId(win_id), cmd))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_menu_theme(theme_code: u32) {
    let mode = match theme_code {
        1 => ThemeMode::Yuki,
        2 => ThemeMode::Auto,
        _ => ThemeMode::Sumi,
    };
    let effects = with_controller_mut(|ctrl| ctrl.set_theme_mode(mode)).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_menu_lock_vault() {
    let effects = with_controller_mut(|ctrl| ctrl.lock_vault(None)).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_overlay_dismiss(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.dismiss_overlay(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_workspace_create(
    win_id: u64,
    name_utf8: *const c_char,
    folder_utf8: *const c_char,
) {
    let name = cstr_to_str(name_utf8).unwrap_or("");
    let folder = cstr_to_str(folder_utf8)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let effects =
        with_controller_mut(|ctrl| ctrl.create_and_open_workspace(WindowId(win_id), name, folder))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_workspace_select(win_id: u64, workspace_uuid: *const c_char) {
    let Some(ws_id) = parse_uuid_cstr(workspace_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.select_workspace_from_sheet(WindowId(win_id), ws_id))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_workspace_request_delete(win_id: u64, workspace_uuid: *const c_char) {
    let Some(ws_id) = parse_uuid_cstr(workspace_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.request_delete_workspace(WindowId(win_id), ws_id))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_workspace_cancel_delete(win_id: u64) {
    let effects = with_controller_mut(|ctrl| ctrl.cancel_delete_workspace(WindowId(win_id)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_workspace_confirm_delete(win_id: u64, workspace_uuid: *const c_char) {
    let Some(ws_id) = parse_uuid_cstr(workspace_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.confirm_delete_workspace(WindowId(win_id), ws_id))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_target_select(win_id: u64, mode_code: u32) {
    let mode = VaultConnectionMode::from_code(mode_code);
    let effects =
        with_controller_mut(|ctrl| ctrl.select_vault_connection_mode(WindowId(win_id), mode))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_unlock_submit(
    win_id: u64,
    mode_code: u32,
    custom_server_url: *const c_char,
    email: *const c_char,
    master_password: *const c_char,
    two_factor_code: *const c_char,
) {
    let mode = VaultConnectionMode::from_code(mode_code);
    let srv = cstr_to_str(custom_server_url).unwrap_or("").to_owned();
    let em = cstr_to_str(email).unwrap_or("").to_owned();
    let pw = Zeroizing::new(cstr_to_str(master_password).unwrap_or("").to_owned());
    let tfa = cstr_to_str(two_factor_code)
        .filter(|s| !s.trim().is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));

    let Some(begin_res) = with_controller_mut(|ctrl| {
        ctrl.begin_vault_unlock_with_mode(WindowId(win_id), mode, &srv, &em, pw)
    }) else {
        return;
    };

    let (job_id, client, effective_pw, start_effects) = match begin_res {
        Ok(started) => started,
        Err(err_effects) => {
            execute_effects(err_effects);
            return;
        }
    };

    execute_effects(start_effects);

    thread::spawn(move || {
        let result = AppController::execute_vault_unlock_work(
            &client,
            &em,
            effective_pw,
            tfa.as_deref().map(String::as_str),
        );
        if let Ok(mut jobs) = COMPLETED_VAULT_JOBS.lock() {
            jobs.insert(
                job_id,
                CompletedVaultJob::Unlock(CompletedVaultUnlockJob { email: em, result }),
            );
        }
        // SAFETY: Thread-safe `dispatch_async(dispatch_get_main_queue(), ...)` wakeup.
        unsafe {
            ss_macos_dispatch_vault_unlock_ready(job_id);
        }
    });
}

fn start_async_vault_restore() {
    let Some((job_id, client, resume)) =
        with_controller_mut(AppController::start_async_vault_restore).flatten()
    else {
        return;
    };
    thread::spawn(move || {
        let result = client.refresh_and_sync(&resume);
        if let Ok(mut jobs) = COMPLETED_VAULT_JOBS.lock() {
            jobs.insert(job_id, CompletedVaultJob::Restore(result));
        }
        // SAFETY: The bridge enqueues the completion on the main dispatch queue.
        unsafe {
            ss_macos_dispatch_vault_unlock_ready(job_id);
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_set_persist_vault_session(enabled: bool) {
    execute_effects(
        with_controller_mut(|ctrl| ctrl.set_persist_vault_session(enabled)).unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_unlock_job_ready(job_id: u64) {
    let completed = COMPLETED_VAULT_JOBS
        .lock()
        .ok()
        .and_then(|mut jobs| jobs.remove(&job_id));
    let Some(job) = completed else {
        return;
    };
    let effects = with_controller_mut(|ctrl| match job {
        CompletedVaultJob::Unlock(job) => {
            ctrl.complete_vault_unlock(job_id, &job.email, job.result)
        }
        CompletedVaultJob::Restore(result) => ctrl.finish_async_vault_restore(job_id, result),
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_lock_clicked(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.lock_vault(Some(WindowId(win_id)))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_candidate_selected(win_id: u64, cipher_id: *const c_char) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.select_autofill_candidate(WindowId(win_id), cid))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_is_vault_unlocked() -> bool {
    with_controller(|ctrl| ctrl.vault().is_unlocked()).unwrap_or(false)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_first_matching_cipher_id_copy(win_id: u64) -> *mut c_char {
    with_controller(|ctrl| ctrl.first_matching_cipher_id(WindowId(win_id)))
        .flatten()
        .and_then(|id| CString::new(id).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_open_list(win_id: u64) {
    let effects = with_controller_mut(|ctrl| ctrl.open_vault_list_sheet(WindowId(win_id)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_open_generator(win_id: u64, use_context_target: bool) {
    let effects = with_controller_mut(|ctrl| {
        ctrl.open_vault_generator_sheet(WindowId(win_id), use_context_target)
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_open_create(win_id: u64, from_generator: bool) {
    let wid = WindowId(win_id);
    let unlocked = with_controller(|ctrl| ctrl.vault().is_unlocked()).unwrap_or(false);
    if !unlocked {
        let effects =
            with_controller_mut(|ctrl| ctrl.open_overlay(wid, ActiveOverlay::VaultUnlockSheet))
                .unwrap_or_default();
        execute_effects(effects);
        return;
    }
    let active_tab = with_controller(|ctrl| ctrl.active_tab_id(wid)).flatten();
    if let Some(tab_id) = active_tab {
        let tab_c = to_cstring_lossy(&tab_id.to_string());
        let js_c = to_cstring_lossy(page_login_context_function_body());
        // SAFETY: Reads main-frame login form context asynchronously on the main thread.
        unsafe {
            ss_macos_webview_read_page_login_context_async(
                win_id,
                tab_c.as_ptr(),
                js_c.as_ptr(),
                from_generator,
            );
        }
        return;
    }
    let effects = with_controller_mut(|ctrl| {
        if from_generator {
            ctrl.open_vault_create_from_generator(wid, None)
        } else {
            ctrl.open_vault_create_editor(wid, None, None)
        }
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_page_login_context_ready(
    win_id: u64,
    context_json: *const c_char,
    from_generator: bool,
) {
    let wid = WindowId(win_id);
    let ctx = cstr_to_str(context_json).and_then(|raw| parse_page_login_context_json(raw).ok());
    let effects = with_controller_mut(|ctrl| {
        if from_generator {
            ctrl.open_vault_create_from_generator(wid, ctx.as_ref())
        } else {
            ctrl.open_vault_create_editor(wid, ctx.as_ref(), None)
        }
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_open_edit(win_id: u64, cipher_id: *const c_char) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.open_vault_edit_editor(WindowId(win_id), cid))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_search_changed(win_id: u64, query: *const c_char) {
    let text = cstr_to_str(query).unwrap_or("");
    let effects = with_controller_mut(|ctrl| ctrl.set_vault_search_query(WindowId(win_id), text))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_gen_options_changed(win_id: u64, length: usize, flags_bits: u8) {
    let opts =
        PasswordGeneratorOptions::new(length, PasswordCharFlags::from_bits_truncate(flags_bits));
    let effects =
        with_controller_mut(|ctrl| ctrl.update_password_generator_options(WindowId(win_id), opts))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_gen_regenerate(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.regenerate_password(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_gen_copy(win_id: u64) {
    let effects = with_controller_mut(|ctrl| ctrl.copy_generated_password(WindowId(win_id)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_gen_fill_page(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.fill_generated_password_into_page(WindowId(win_id), true))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_context_generate_and_fill(win_id: u64) {
    let effects =
        with_controller_mut(|ctrl| ctrl.generate_and_fill_context_password(WindowId(win_id)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_generated_password_fill_finished(
    win_id: u64,
    report_json: *const c_char,
    copied_to_clipboard: bool,
) {
    let raw = cstr_to_str(report_json).unwrap_or("{}");
    let Ok(report) = parse_generated_password_fill_report_json(raw) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.record_generated_password_fill_report(WindowId(win_id), &report, copied_to_clipboard)
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_copy_field(
    win_id: u64,
    cipher_id: *const c_char,
    field_code: u32,
) {
    let (Some(cid), Some(field)) = (
        cstr_to_str(cipher_id),
        VaultCopyField::from_code(field_code),
    ) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.copy_vault_item_field(WindowId(win_id), cid, field))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_editor_generate_password(win_id: u64, form_json: *const c_char) {
    let Some(form) = parse_editor_form_json(form_json) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.generate_password_for_editor(WindowId(win_id), &form))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_editor_toggle_pw_visible(win_id: u64, form_json: *const c_char) {
    let Some(form) = parse_editor_form_json(form_json) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.toggle_editor_password_visibility(WindowId(win_id), &form))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_editor_save(win_id: u64, form_json: *const c_char) {
    let Some(form) = parse_editor_form_json(form_json) else {
        return;
    };
    let Some(res) =
        with_controller_mut(|ctrl| ctrl.begin_vault_save_cipher(WindowId(win_id), &form))
    else {
        return;
    };
    match res {
        Ok((job_id, client, ctx, work, fx)) => {
            execute_effects(fx);
            spawn_vault_crud_job(job_id, client, ctx, work);
        }
        Err(fx) => execute_effects(fx),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_editor_delete(win_id: u64, cipher_id: *const c_char) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    let Some(res) =
        with_controller_mut(|ctrl| ctrl.begin_vault_delete_cipher(WindowId(win_id), cid))
    else {
        return;
    };
    match res {
        Ok((job_id, client, ctx, work, fx)) => {
            execute_effects(fx);
            spawn_vault_crud_job(job_id, client, ctx, work);
        }
        Err(fx) => execute_effects(fx),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_resync(win_id: u64) {
    let Some(res) = with_controller_mut(|ctrl| ctrl.begin_vault_resync(WindowId(win_id))) else {
        return;
    };
    match res {
        Ok((job_id, client, ctx, work, fx)) => {
            execute_effects(fx);
            spawn_vault_crud_job(job_id, client, ctx, work);
        }
        Err(fx) => execute_effects(fx),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_vault_crud_job_ready(job_id: u64) {
    let completed = COMPLETED_VAULT_CRUD_JOBS
        .lock()
        .ok()
        .and_then(|mut jobs| jobs.remove(&job_id));
    let Some(outcome) = completed else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.complete_vault_crud_job(job_id, outcome))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_navigation_action_policy(
    url: *const c_char,
    main: bool,
    new_window: bool,
    download: bool,
) -> u8 {
    crate::download::decide_navigation_action_download(
        download,
        cstr_to_str(url).unwrap_or_default(),
        main,
        new_window,
    ) as u8
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_navigation_response_policy(
    disposition: *const c_char,
    show: bool,
    url: *const c_char,
) -> u8 {
    let attachment =
        cstr_to_str(disposition).is_some_and(crate::download::is_attachment_content_disposition);
    crate::download::decide_navigation_response_policy(
        attachment,
        show,
        cstr_to_str(url).unwrap_or_default(),
    ) as u8
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_is_download_redirect_allowed(url: *const c_char) -> bool {
    cstr_to_str(url).is_some_and(crate::download::is_download_redirect_url_allowed)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_is_download_url_allowed(url: *const c_char) -> bool {
    cstr_to_str(url).is_some_and(crate::download::is_download_url_allowed)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_download_referer_copy(
    page_url: *const c_char,
    target_url: *const c_char,
) -> *mut c_char {
    let Some(page) = cstr_to_str(page_url) else {
        return std::ptr::null_mut();
    };
    let Some(target) = cstr_to_str(target_url) else {
        return std::ptr::null_mut();
    };
    crate::download::download_referer_header(page, target).map_or(std::ptr::null_mut(), |referer| {
        to_cstring_lossy(&referer).into_raw()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_download_resolve_filename_copy(
    suggested: *const c_char,
    mime_type: *const c_char,
) -> *mut c_char {
    let name = crate::download::resolve_download_filename(
        cstr_to_str(suggested).unwrap_or_default(),
        cstr_to_str(mime_type),
    );
    to_cstring_lossy(&name).into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_download_http_error_copy(status_code: i64) -> *mut c_char {
    crate::download::http_download_error_reason(status_code)
        .map_or(std::ptr::null_mut(), |reason| {
            to_cstring_lossy(&reason).into_raw()
        })
}

static DOWNLOADS: std::sync::LazyLock<crate::download::DownloadPathRegistry> =
    std::sync::LazyLock::new(Default::default);

/// # Safety
/// Both output buffers must be disjoint and writable for their stated capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_download_reserve_path(
    dir: *const c_char,
    suggested: *const c_char,
    out_path: *mut c_char,
    path_cap: usize,
    out_name: *mut c_char,
    name_cap: usize,
) -> bool {
    let Some(dir) = cstr_to_str(dir).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok((path, name)) =
        DOWNLOADS.reserve_download_path(Path::new(dir), cstr_to_str(suggested).unwrap_or_default())
    else {
        return false;
    };
    let Some((dest, file)) = path
        .to_str()
        .and_then(|s| CString::new(s).ok())
        .zip(CString::new(name).ok())
        .filter(|(p, n)| {
            !out_path.is_null()
                && !out_name.is_null()
                && p.as_bytes_with_nul().len() <= path_cap
                && n.as_bytes_with_nul().len() <= name_cap
        })
    else {
        DOWNLOADS.release_download_path(&path);
        return false;
    };
    // SAFETY: Capacities include both terminators and the caller owns the writable buffers.
    unsafe {
        std::ptr::copy_nonoverlapping(dest.as_ptr(), out_path, dest.as_bytes_with_nul().len());
        std::ptr::copy_nonoverlapping(file.as_ptr(), out_name, file.as_bytes_with_nul().len());
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_download_release_path(path: *const c_char) {
    if let Some(path) = cstr_to_str(path) {
        DOWNLOADS.release_download_path(Path::new(path));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_download_started(win_id: u64, name: *const c_char) {
    execute_effects(
        with_controller_mut(|ctrl| {
            ctrl.notify_download_started(WindowId(win_id), cstr_to_str(name).unwrap_or("download"))
        })
        .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_download_finished(win_id: u64, name: *const c_char) {
    execute_effects(
        with_controller_mut(|ctrl| {
            ctrl.notify_download_finished(WindowId(win_id), cstr_to_str(name).unwrap_or("download"))
        })
        .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_download_failed(
    win_id: u64,
    name: *const c_char,
    reason: *const c_char,
) {
    execute_effects(
        with_controller_mut(|ctrl| {
            ctrl.notify_download_failed(
                WindowId(win_id),
                cstr_to_str(name).unwrap_or("download"),
                cstr_to_str(reason).unwrap_or_default(),
            )
        })
        .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_navigation_allowed(
    url: *const c_char,
    main: bool,
    new_window: bool,
) -> bool {
    cstr_to_str(url)
        .is_some_and(|raw| crate::url_input::is_navigation_url_allowed(raw, main, new_window))
}

#[repr(C)]
pub struct PopupSize {
    width: f64,
    height: f64,
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_popup_size(width: f64, height: f64) -> PopupSize {
    let (width, height) = crate::ui_state::clamp_popup_window_size(Some(width), Some(height));
    PopupSize { width, height }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_opened(win_id: u64, opener_tab_id: *const c_char) {
    if let Some(id) = parse_uuid_cstr(opener_tab_id) {
        with_controller_mut(|ctrl| ctrl.retain_popup_opener(WindowId(win_id), TabId(id)));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_closed(win_id: u64, opener_tab_id: *const c_char) {
    if let Some(id) = parse_uuid_cstr(opener_tab_id) {
        let effects =
            with_controller_mut(|ctrl| ctrl.release_popup_opener(WindowId(win_id), TabId(id)))
                .unwrap_or_default();
        execute_effects(effects);
    }
}

/// # Safety
/// The caller holds a pending native view and supplies a writable, non-overlapping buffer of `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_on_adopt_popup_tab(
    win_id: u64,
    initial_url: *const c_char,
    out: *mut c_char,
    cap: usize,
) -> bool {
    if out.is_null() || cap < 37 {
        return false;
    }
    // SAFETY: The native owner holds the opener string throughout this synchronous callback.
    let opener = parse_uuid_cstr(unsafe { ss_macos_pending_opener(win_id) }).map(TabId);
    let url = cstr_to_str(initial_url).filter(|s| !s.is_empty());
    let Some((id, mut effects)) = with_controller_mut(|ctrl| match opener {
        Some(id) => ctrl.adopt_popup_from(WindowId(win_id), Some(id), url),
        None => ctrl.open_adopted_popup_tab(WindowId(win_id), url),
    })
    .flatten() else {
        return false;
    };
    // Evict before registering the child, then show it only after native attachment.
    if matches!(
        effects.first(),
        Some(PlatformEffect::DestroyWebViews { .. })
    ) {
        execute_webview_effect(effects.remove(0));
    }
    let mut buf = [0u8; 37];
    id.0.hyphenated().encode_lower(&mut buf);
    // SAFETY: The UUID and terminator fit. The controller borrow has ended before calling AppKit.
    unsafe {
        std::ptr::copy_nonoverlapping(buf.as_ptr().cast(), out, buf.len());
        ss_macos_attach_pending_tab(win_id, out);
    }
    execute_effects(effects);
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_is_navigable_url_allowed(url_utf8: *const c_char) -> bool {
    cstr_to_str(url_utf8).is_some_and(|u| sanitize_navigable_url(u).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_open_new_tab_url(win_id: u64, url_utf8: *const c_char) {
    let Some(url) = cstr_to_str(url_utf8) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.open_new_tab(WindowId(win_id), Some(url)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_image_url_copied(win_id: u64, url_utf8: *const c_char) {
    let Some(url) = cstr_to_str(url_utf8) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.notify_image_url_copied(WindowId(win_id), url))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_open_link_in_tab_stack(
    win_id: u64,
    source_tab_uuid: *const c_char,
    url_utf8: *const c_char,
) {
    let (Some(tid), Some(url)) = (parse_uuid_cstr(source_tab_uuid), cstr_to_str(url_utf8)) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.open_link_in_tab_stack(WindowId(win_id), TabId(tid), url))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_open_workspace_sheet(win_id: u64, focus_create: bool) {
    let effects =
        with_controller_mut(|ctrl| ctrl.open_workspace_sheet(WindowId(win_id), focus_create))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_move_to_workspace(
    win_id: u64,
    tab_uuid: *const c_char,
    target_workspace_uuid: *const c_char,
) {
    let (Some(tab), Some(target)) = (
        parse_uuid_cstr(tab_uuid),
        parse_uuid_cstr(target_workspace_uuid),
    ) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.move_tab_to_workspace(WindowId(win_id), TabId(tab), target)
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_toggle_pin(win_id: u64, tab_uuid: *const c_char) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.toggle_pin_tab(WindowId(win_id), TabId(tid)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_reload(win_id: u64, tab_uuid: *const c_char) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.reload_tab(WindowId(win_id), TabId(tid)))
        .unwrap_or_default();
    execute_effects(effects);
}

fn preview_json(preview: Option<crate::controller::SidebarDropPreview>) -> *mut c_char {
    preview
        .and_then(|p| serde_json::to_string(&p).ok())
        .and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// # Safety
/// Pass only a null pointer or an outstanding Rust string returned by this bridge.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: AppKit returns each allocation from Rust exactly once.
        unsafe { drop(CString::from_raw(ptr)) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_preview_tab_drop_json(
    win_id: u64,
    tab_uuid: *const c_char,
    w: f64,
    h: f64,
    y: f64,
) -> *mut c_char {
    preview_json(
        with_controller(|c| {
            c.preview_tab_drop(WindowId(win_id), TabId(parse_uuid_cstr(tab_uuid)?), w, h, y)
        })
        .flatten(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_preview_stack_drop_json(
    win_id: u64,
    stack_uuid: *const c_char,
    w: f64,
    h: f64,
    y: f64,
) -> *mut c_char {
    preview_json(
        with_controller(|c| {
            c.preview_stack_drop(
                WindowId(win_id),
                TabStackId(parse_uuid_cstr(stack_uuid)?),
                w,
                h,
                y,
            )
        })
        .flatten(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_reorder_tab(
    win_id: u64,
    tab_uuid: *const c_char,
    index: usize,
    stack_uuid: *const c_char,
) {
    let Some(id) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let stack = parse_uuid_cstr(stack_uuid).map(TabStackId);
    if !stack_uuid.is_null() && stack.is_none() {
        return;
    }
    execute_effects(
        with_controller_mut(|c| c.reorder_tab(WindowId(win_id), TabId(id), index, stack))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_reorder_stack(win_id: u64, stack_uuid: *const c_char, index: usize) {
    let Some(id) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    execute_effects(
        with_controller_mut(|c| c.reorder_stack(WindowId(win_id), TabStackId(id), index))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_move_tab_by_step(win_id: u64, tab_uuid: *const c_char, delta: isize) {
    let Some(id) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    execute_effects(
        with_controller_mut(|c| c.move_tab_by_step(WindowId(win_id), TabId(id), delta))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_move_stack_by_step(
    win_id: u64,
    stack_uuid: *const c_char,
    delta: isize,
) {
    let Some(id) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    execute_effects(
        with_controller_mut(|c| c.move_stack_by_step(WindowId(win_id), TabStackId(id), delta))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_create_stack(win_id: u64, tab_uuid: *const c_char) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.create_stack_from_tab(WindowId(win_id), TabId(tid)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_move_to_stack(
    win_id: u64,
    tab_uuid: *const c_char,
    stack_uuid: *const c_char,
) {
    let (Some(tid), Some(sid)) = (parse_uuid_cstr(tab_uuid), parse_uuid_cstr(stack_uuid)) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.move_tab_to_stack(WindowId(win_id), TabId(tid), TabStackId(sid))
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_remove_from_stack(win_id: u64, tab_uuid: *const c_char) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.remove_tab_from_stack(WindowId(win_id), TabId(tid)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_stack_toggle_collapsed(win_id: u64, stack_uuid: *const c_char) {
    let Some(sid) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.toggle_stack_collapsed(WindowId(win_id), TabStackId(sid)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_stack_open_new_tab(win_id: u64, stack_uuid: *const c_char) {
    let Some(sid) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.open_new_tab_in_stack(WindowId(win_id), TabStackId(sid)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_stack_ungroup(win_id: u64, stack_uuid: *const c_char) {
    let Some(sid) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| ctrl.ungroup_stack(WindowId(win_id), TabStackId(sid)))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_stack_close_all_tabs(win_id: u64, stack_uuid: *const c_char) {
    let Some(sid) = parse_uuid_cstr(stack_uuid) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.close_stack_tabs(WindowId(win_id), TabStackId(sid)))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_webview_navigation_failed(
    win_id: u64,
    tab_uuid: *const c_char,
    domain: *const c_char,
    code: i64,
    failed_url: *const c_char,
    description: *const c_char,
) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.on_webview_navigation_failed(
            WindowId(win_id),
            TabId(tid),
            cstr_to_str(domain).unwrap_or_default(),
            code,
            cstr_to_str(failed_url),
            cstr_to_str(description).unwrap_or_default(),
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_tab_favicon_cleared(
    win_id: u64,
    tab_uuid: *const c_char,
    page_url: *const c_char,
) {
    let (Some(tid), Some(url)) = (parse_uuid_cstr(tab_uuid), cstr_to_str(page_url)) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.on_tab_favicon_cleared(WindowId(win_id), TabId(tid), url))
            .unwrap_or_default();
    execute_effects(effects);
}

/// # Safety
/// Strings must be NUL-terminated and the PNG buffer readable for its declared length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_on_tab_favicon_png(
    win_id: u64,
    tab_uuid: *const c_char,
    page_url: *const c_char,
    png_bytes: *const u8,
    png_len: usize,
) {
    let (Some(tid), Some(url)) = (parse_uuid_cstr(tab_uuid), cstr_to_str(page_url)) else {
        return;
    };
    if png_bytes.is_null() || !(1..=crate::favicon::MAX_PNG_BYTES).contains(&png_len) {
        return;
    }
    // SAFETY: The bridge retains the NSData for this synchronous callback.
    let bytes = unsafe { std::slice::from_raw_parts(png_bytes, png_len) };
    let effects = with_controller_mut(|ctrl| {
        ctrl.on_tab_favicon_png(WindowId(win_id), TabId(tid), url, bytes)
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_webview_navigation_committed(win_id: u64, tab_uuid: *const c_char) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.on_webview_navigation_committed(WindowId(win_id), TabId(tid))
    })
    .unwrap_or_default();
    execute_effects(effects);
}

/// # Safety
/// The caller supplies a writable buffer of at least `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_on_popup_navigation_failed(
    domain: *const c_char,
    code: i64,
    failed_url: *const c_char,
    description: *const c_char,
    out: *mut c_char,
    cap: usize,
) -> bool {
    let Some(message) = crate::url_input::format_navigation_error_message(
        cstr_to_str(domain).unwrap_or_default(),
        code,
        cstr_to_str(failed_url),
        cstr_to_str(description).unwrap_or_default(),
    ) else {
        return false;
    };
    let message = to_cstring_lossy(&message);
    let bytes = message.as_bytes_with_nul();
    if out.is_null() || bytes.len() > cap {
        return false;
    }
    // SAFETY: The caller owns the output buffer and the copy includes the terminator.
    unsafe {
        std::ptr::copy_nonoverlapping(message.as_ptr(), out, bytes.len());
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_webview_state(
    win_id: u64,
    tab_uuid: *const c_char,
    url_or_null: *const c_char,
    title_or_null: *const c_char,
    is_loading: bool,
    can_go_back: bool,
    can_go_forward: bool,
) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    let update = WebViewStateUpdate {
        url: cstr_to_str(url_or_null),
        title: cstr_to_str(title_or_null),
        is_loading,
        can_go_back,
        can_go_forward,
    };
    let effects = with_controller_mut(|ctrl| {
        ctrl.on_webview_state_changed(WindowId(win_id), TabId(tid), update)
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_webview_scroll(win_id: u64, tab_uuid: *const c_char, x: f64, y: f64) {
    let Some(tid) = parse_uuid_cstr(tab_uuid) else {
        return;
    };
    with_controller_mut(|ctrl| {
        ctrl.on_webview_scroll_updated(WindowId(win_id), TabId(tid), ScrollPosition::new(x, y));
    });
    schedule_state_flush_if_dirty();
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_autofill_finished(
    win_id: u64,
    report_json: *const c_char,
    copied_totp: bool,
    totp_remaining_secs: u32,
) {
    let raw = cstr_to_str(report_json).unwrap_or("{}");
    let rem = (totp_remaining_secs > 0).then_some(totp_remaining_secs);
    let Ok(report) = parse_autofill_report_json(raw, copied_totp, rem) else {
        return;
    };
    let effects =
        with_controller_mut(|ctrl| ctrl.record_autofill_report(WindowId(win_id), &report))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_autofill_finished(
    win_id: u64,
    popup_id: u64,
    report_json: *const c_char,
    copied_totp: bool,
    totp_remaining_secs: u32,
) {
    let raw = cstr_to_str(report_json).unwrap_or("{}");
    let rem = (totp_remaining_secs > 0).then_some(totp_remaining_secs);
    let Ok(report) = parse_autofill_report_json(raw, copied_totp, rem) else {
        return;
    };
    let (tone, message) = format_autofill_report_notice(&report);
    show_popup_notice(win_id, popup_id, tone, &message);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_popup_vault_json_copy(
    win_id: u64,
    committed_url_or_null: *const c_char,
) -> *mut c_char {
    let committed_url = cstr_to_str(committed_url_or_null);
    with_controller(|ctrl| {
        let vm = ctrl.build_popup_vault_view_model(WindowId(win_id), committed_url);
        serde_json::to_string(&vm).ok()
    })
    .flatten()
    .and_then(|json| CString::new(json).ok())
    .map_or(std::ptr::null_mut(), CString::into_raw)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_vault_button_pressed(
    win_id: u64,
    popup_id: u64,
    committed_url_or_null: *const c_char,
) {
    let wid = WindowId(win_id);
    let committed_url = cstr_to_str(committed_url_or_null);
    let Some(vm) = with_controller(|ctrl| ctrl.build_popup_vault_view_model(wid, committed_url))
    else {
        return;
    };
    if !vm.is_unlocked {
        // SAFETY: Main-thread dismissal of any popup candidate popover before opening unlock sheet.
        unsafe {
            ss_macos_popup_dismiss_candidate_popover(win_id, popup_id);
        }
        let effects =
            with_controller_mut(|ctrl| ctrl.open_overlay(wid, ActiveOverlay::VaultUnlockSheet))
                .unwrap_or_default();
        execute_effects(effects);
        // SAFETY: Main-thread activation of parent window (no-op in background smoke mode).
        unsafe {
            ss_macos_activate_window(win_id);
        }
        return;
    }
    if committed_url.is_none_or(|u| WebOrigin::from_url_str(u).is_none()) {
        // SAFETY: Main-thread dismissal of any open popup candidate popover.
        unsafe {
            ss_macos_popup_dismiss_candidate_popover(win_id, popup_id);
        }
        show_popup_notice(
            win_id,
            popup_id,
            StatusTone::Info,
            "ページの URL 確定後に自動入力できます",
        );
        return;
    }
    if let [only] = vm.candidates.as_slice() {
        // SAFETY: Main-thread dismissal of any open popup candidate popover before direct autofill.
        unsafe {
            ss_macos_popup_dismiss_candidate_popover(win_id, popup_id);
        }
        perform_live_verified_autofill(wid, AutofillTarget::Popup(popup_id), &only.cipher_id);
        return;
    }
    if let Ok(json) = serde_json::to_string(&vm) {
        let json_c = to_cstring_lossy(&json);
        // SAFETY: Main-thread toggle of popup floating candidate popover with valid JSON string.
        unsafe {
            ss_macos_popup_toggle_candidate_popover(win_id, popup_id, json_c.as_ptr());
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_select_autofill_candidate(
    win_id: u64,
    popup_id: u64,
    cipher_id: *const c_char,
) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    // SAFETY: Main-thread dismissal of popup candidate popover before autofill execution.
    unsafe {
        ss_macos_popup_dismiss_candidate_popover(win_id, popup_id);
    }
    perform_live_verified_autofill(WindowId(win_id), AutofillTarget::Popup(popup_id), cid);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_on_popup_open_vault_manage(win_id: u64) {
    let effects = with_controller_mut(|ctrl| ctrl.open_vault_list_sheet(WindowId(win_id)))
        .unwrap_or_default();
    execute_effects(effects);
    // SAFETY: Main-thread activation of parent window (no-op in background smoke mode).
    unsafe {
        ss_macos_activate_window(win_id);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_settings_set_search_engine(win: u64, index: u32) {
    let preset = match index {
        0 => SearchEnginePreset::Google,
        1 => SearchEnginePreset::DuckDuckGo,
        2 => SearchEnginePreset::Custom,
        _ => return,
    };
    execute_effects(
        with_controller_mut(|c| c.set_search_engine_preset(WindowId(win), preset))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_settings_save_custom_search(win: u64, value: *const c_char) {
    let raw = cstr_to_str(value).unwrap_or_default();
    execute_effects(
        with_controller_mut(|c| c.save_custom_search_template(WindowId(win), raw))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_settings_save_workspace(
    win: u64,
    name: *const c_char,
    folder: *const c_char,
    mcp_allowed: bool,
) {
    let w = WindowId(win);
    let name = cstr_to_str(name).unwrap_or("").trim();
    let folder = cstr_to_str(folder)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    execute_effects(
        with_controller_mut(|c| {
            let Some(id) = c.persisted().registry.workspace_for_window(w) else {
                return Vec::new();
            };
            c.configure_workspace_with_mcp(id, name, folder, mcp_allowed)
                .unwrap_or_else(|_| {
                    c.set_window_notice(
                        w,
                        StatusTone::Danger,
                        "Workspace 名を確認してください。".into(),
                    );
                    vec![PlatformEffect::SyncWindowUi { window_id: w }]
                })
        })
        .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_settings_save_mcp_folders(win: u64, folders_csv: *const c_char) {
    let w = WindowId(win);
    let raw = cstr_to_str(folders_csv).unwrap_or("");
    let folders = crate::storage::parse_comma_separated_folders(raw);
    execute_effects(
        with_controller_mut(|c| {
            let mut fx = c.set_mcp_allowed_vault_folders(folders);
            c.set_window_notice(
                w,
                StatusTone::Success,
                "MCP 許可フォルダを保存しました。".into(),
            );
            fx.push(PlatformEffect::SyncWindowUi { window_id: w });
            fx
        })
        .unwrap_or_default(),
    );
}

enum UpdateResult {
    Checked(Option<Release>),
    Prepared(Staged),
}
static UPDATE_RESULT: Mutex<Option<Result<UpdateResult, UpdaterError>>> = Mutex::new(None);
#[derive(Clone)]
struct ProbeUpdate {
    base: String,
    exe: PathBuf,
    marker: PathBuf,
    runtime_dir: PathBuf,
}
thread_local! {
    static PROBE_UPDATE: RefCell<Option<ProbeUpdate>> = const { RefCell::new(None) };
    static PROBE_CHILD: RefCell<Option<std::process::Child>> = const { RefCell::new(None) };
}
fn start_update(install: bool) {
    let Some(Some(effects)) = with_controller_mut(|c| c.begin_update(install)) else {
        return;
    };
    execute_effects(effects);
    let tag = with_controller(AppController::available_tag).flatten();
    let probe = PROBE_UPDATE.with_borrow(Clone::clone);
    thread::spawn(move || {
        let result = (|| {
            let base = probe.as_ref().map_or_else(
                || std::env::var("STARSTREAM_UPDATE_BASE_URL").unwrap_or_else(|_| BASE.into()),
                |p| p.base.clone(),
            );
            let updater = Updater::new(&base)?;
            if let Some(tag) = tag {
                if let Some(probe) = probe {
                    updater
                        .stage_with_runtime_dir(&probe.exe, &tag, &probe.runtime_dir)
                        .map(UpdateResult::Prepared)
                } else {
                    let exe = std::env::current_exe()?;
                    updater.stage(&exe, &tag).map(UpdateResult::Prepared)
                }
            } else {
                updater
                    .check_for_updates(crate::version())
                    .map(UpdateResult::Checked)
            }
        })();
        if let Ok(mut slot) = UPDATE_RESULT.lock() {
            *slot = Some(result);
        }
        // SAFETY: This bridge only schedules a callback on the main queue.
        unsafe {
            ss_macos_dispatch_update();
        }
    });
}

fn restart(prepared: Staged) -> Result<(), String> {
    // SAFETY: Capture the latest native window coordinates, displays, and Spaces before saving.
    unsafe { ss_macos_sync_all_window_placements() };
    let restart_args = with_controller_mut(|c| {
        c.flush_pending_save()?;
        c.restart_cli_args()
    })
    .ok_or("ウィンドウがありません。")??;
    if let Some(probe) = PROBE_UPDATE.with_borrow(Clone::clone) {
        let mut parent = std::process::Command::new("/usr/bin/true")
            .spawn()
            .map_err(|e| e.to_string())?;
        parent.wait().map_err(|e| e.to_string())?;
        let child = prepared
            .restart(
                parent.id(),
                true,
                &[
                    "--smoke-background",
                    probe.marker.to_str().ok_or("invalid path")?,
                    &restart_args[0],
                    &restart_args[1],
                ],
            )
            .map_err(|e| e.message().to_owned())?;
        PROBE_CHILD.set(Some(child));
    } else {
        let arg_refs = [restart_args[0].as_str(), restart_args[1].as_str()];
        let _helper = prepared
            .restart(std::process::id(), false, &arg_refs)
            .map_err(|e| e.message().to_owned())?;
        // SAFETY: Replacement is ready and state is durable. Callback runs on the main queue.
        unsafe {
            ss_macos_quit_for_update();
        }
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_update_ready() {
    let Some(result) = UPDATE_RESULT.lock().ok().and_then(|mut r| r.take()) else {
        return;
    };
    let outcome = match result {
        Ok(UpdateResult::Checked(release)) => Ok(release),
        Ok(UpdateResult::Prepared(staged)) => restart(staged).map(|()| None),
        Err(e) => Err(e.message().into()),
    };
    execute_effects(with_controller_mut(|c| c.finish_check(outcome)).unwrap_or_default());
}

pub(crate) fn wake_clean_sync() {
    // SAFETY: The bridge only posts a callback to the main queue.
    unsafe {
        ss_macos_dispatch_clean_sync();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_clean_ready() {
    execute_effects(
        with_controller_mut(|c| {
            let mut effects = c.finish_clean_sync();
            effects.extend(c.finish_workspace_sync());
            effects.extend(c.finish_remote_login_viewer_events());
            effects
        })
        .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_poll_remote_login_sessions() {
    let _ = with_controller_mut(AppController::poll_remote_login_sessions);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_open(win_id: u64, session_id: *const c_char) {
    let Some(sid) = cstr_to_str(session_id) else {
        return;
    };
    let effects = with_controller_mut(|c| c.open_remote_login_session(WindowId(win_id), sid))
        .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_close(win_id: u64) {
    let effects =
        with_controller_mut(|c| c.close_remote_login_pane(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_complete(win_id: u64) {
    let effects =
        with_controller_mut(|c| c.complete_remote_login_pane(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_cancel(win_id: u64) {
    let effects =
        with_controller_mut(|c| c.cancel_remote_login_pane(WindowId(win_id))).unwrap_or_default();
    execute_effects(effects);
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RemoteLoginRectF {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_click(
    win_id: u64,
    local_x: f64,
    local_y: f64,
    container_w: f64,
    container_h: f64,
    button_code: u32,
) {
    let wid = WindowId(win_id);
    let button = match button_code {
        1 => crate::remote_login::MouseButton::Middle,
        2 => crate::remote_login::MouseButton::Right,
        _ => crate::remote_login::MouseButton::Left,
    };
    let effects = with_controller_mut(|c| {
        let Some((vw, vh, _)) = c.remote_login_pane_dom_state(wid) else {
            return Vec::new();
        };
        let Some((x, y)) = crate::remote_login_viewer::map_view_point_to_remote(
            local_x,
            local_y,
            container_w,
            container_h,
            vw,
            vh,
        ) else {
            return Vec::new();
        };
        c.send_remote_login_input(
            wid,
            crate::remote_login::RemoteInputAction::Click { x, y, button },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_pointer_move(
    win_id: u64,
    local_x: f64,
    local_y: f64,
    container_w: f64,
    container_h: f64,
) {
    let wid = WindowId(win_id);
    let effects = with_controller_mut(|c| {
        let Some((vw, vh, _)) = c.remote_login_pane_dom_state(wid) else {
            return Vec::new();
        };
        let Some((x, y)) = crate::remote_login_viewer::map_view_point_to_remote(
            local_x,
            local_y,
            container_w,
            container_h,
            vw,
            vh,
        ) else {
            return Vec::new();
        };
        c.send_remote_login_input(
            wid,
            crate::remote_login::RemoteInputAction::PointerMove { x, y },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

/// Resolves the remote cursor kind at the given container point (`0` = default, `1` = pointer,
/// `2` = text).
#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_cursor_at(
    win_id: u64,
    local_x: f64,
    local_y: f64,
    container_w: f64,
    container_h: f64,
) -> u32 {
    let wid = WindowId(win_id);
    let kind = with_controller(|c| {
        let (vw, vh, dom) = c.remote_login_pane_dom_state(wid)?;
        Some(crate::remote_login_viewer::resolve_cursor_at_view_point(
            local_x,
            local_y,
            container_w,
            container_h,
            vw,
            vh,
            dom,
        ))
    })
    .flatten()
    .unwrap_or_default();
    match kind {
        crate::remote_login::RemoteCursorKind::Default => 0,
        crate::remote_login::RemoteCursorKind::Pointer => 1,
        crate::remote_login::RemoteCursorKind::Text => 2,
    }
}

/// Maps a remote DOM rectangle into local `SSRemoteScreenView` coordinates.
///
/// # Safety
/// `out` must be a valid, writable pointer to a `RemoteLoginRectF`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_remote_login_map_rect(
    win_id: u64,
    src: RemoteLoginRectF,
    container_w: f64,
    container_h: f64,
    out: *mut RemoteLoginRectF,
) -> bool {
    if out.is_null() {
        return false;
    }
    let wid = WindowId(win_id);
    let mapped = with_controller(|c| {
        let (vw, vh, _) = c.remote_login_pane_dom_state(wid)?;
        crate::remote_login_viewer::map_remote_rect_to_view(
            crate::remote_login::RemoteRect {
                x: src.x,
                y: src.y,
                width: src.width,
                height: src.height,
            },
            container_w,
            container_h,
            vw,
            vh,
        )
    })
    .flatten();
    let Some(rect) = mapped else {
        return false;
    };
    // SAFETY: `out` is non-null per check above and caller provides a valid writable struct pointer.
    unsafe {
        *out = RemoteLoginRectF {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
        };
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_set_focused_value(
    win_id: u64,
    element_id: *const c_char,
    value: *const c_char,
    submit: bool,
) {
    let Some(eid) = cstr_to_str(element_id) else {
        return;
    };
    if eid.trim().is_empty() {
        return;
    }
    let val = cstr_to_str(value).unwrap_or("");
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::SetFocusedValue {
                element_id: eid.to_owned(),
                value: val.to_owned(),
                submit,
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_blur_focused(win_id: u64, element_id: *const c_char) {
    let Some(eid) = cstr_to_str(element_id) else {
        return;
    };
    if eid.trim().is_empty() {
        return;
    }
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::BlurFocused {
                element_id: eid.to_owned(),
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_wheel(
    win_id: u64,
    local_x: f64,
    local_y: f64,
    container_w: f64,
    container_h: f64,
    delta_x: f64,
    delta_y: f64,
) {
    let wid = WindowId(win_id);
    let effects = with_controller_mut(|c| {
        let Some((vw, vh, _)) = c.remote_login_pane_dom_state(wid) else {
            return Vec::new();
        };
        let Some((x, y)) = crate::remote_login_viewer::map_view_point_to_remote(
            local_x,
            local_y,
            container_w,
            container_h,
            vw,
            vh,
        ) else {
            return Vec::new();
        };
        c.send_remote_login_input(
            wid,
            crate::remote_login::RemoteInputAction::Wheel {
                x,
                y,
                delta_x,
                delta_y,
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_key(
    win_id: u64,
    key: *const c_char,
    shift: bool,
    ctrl: bool,
    alt: bool,
    meta: bool,
) {
    let Some(key_str) = cstr_to_str(key) else {
        return;
    };
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::Key {
                key: key_str.to_owned(),
                shift,
                ctrl,
                alt,
                meta,
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_insert_text(win_id: u64, text: *const c_char, submit: bool) {
    let Some(raw) = cstr_to_str(text) else {
        return;
    };
    if raw.is_empty() {
        return;
    }
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::InsertText {
                text: raw.to_owned(),
                submit,
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_navigate(win_id: u64, nav_code: u32) {
    let action = match nav_code {
        0 => crate::remote_login::NavigateAction::Back,
        1 => crate::remote_login::NavigateAction::Forward,
        _ => crate::remote_login::NavigateAction::Reload,
    };
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::NavigateAction { action },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_switch_tab(win_id: u64, tab_id: *const c_char) {
    let Some(tid) = cstr_to_str(tab_id) else {
        return;
    };
    let effects = with_controller_mut(|c| {
        c.send_remote_login_input(
            WindowId(win_id),
            crate::remote_login::RemoteInputAction::SwitchTab {
                tab_id: tid.to_owned(),
            },
        )
    })
    .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_select_vault_candidate(
    win_id: u64,
    cipher_id: *const c_char,
) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    let effects =
        with_controller_mut(|c| c.select_remote_login_vault_candidate(WindowId(win_id), cid))
            .unwrap_or_default();
    execute_effects(effects);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_remote_login_send_vault_field(
    win_id: u64,
    cipher_id: *const c_char,
    field_code: u32,
) {
    let Some(cid) = cstr_to_str(cipher_id) else {
        return;
    };
    let Some(field) = VaultCopyField::from_code(field_code) else {
        return;
    };
    let effects =
        with_controller_mut(|c| c.send_remote_login_vault_field(WindowId(win_id), cid, field))
            .unwrap_or_default();
    execute_effects(effects);
}

/// Copies the latest remote login PNG frame for `win_id` into a heap buffer.
///
/// # Safety
/// `out_len` must be a valid, writable pointer to a `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_copy_remote_login_frame_png(
    win_id: u64,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let copied = with_controller(|c| {
        c.remote_login_frame_png(WindowId(win_id))
            .map(<[u8]>::to_vec)
    })
    .flatten();
    let Some(bytes) = copied else {
        // SAFETY: `out_len` is non-null per check above and caller provides a valid pointer.
        unsafe {
            *out_len = 0;
        }
        return std::ptr::null_mut();
    };
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed).cast::<u8>();
    // SAFETY: `out_len` is non-null per check above and caller provides a valid pointer.
    unsafe {
        *out_len = len;
    }
    ptr
}

/// Frees a buffer returned by `ss_rust_copy_remote_login_frame_png`.
///
/// # Safety
/// `ptr` and `len` must originate from `ss_rust_copy_remote_login_frame_png` and be freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: `ptr` and `len` were returned by `ss_rust_copy_remote_login_frame_png` via `Box::into_raw`.
    unsafe {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

pub(crate) fn wake_url_share() {
    // SAFETY: The bridge only posts a callback to the main queue.
    unsafe {
        ss_macos_dispatch_url_share();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_share_ready() {
    execute_effects(with_controller_mut(AppController::finish_url_shares).unwrap_or_default());
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_has_share_endpoint() -> bool {
    with_controller(AppController::has_share_endpoint).unwrap_or(false)
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_set_share_endpoint(value: *const c_char) -> *mut c_char {
    let value = cstr_to_str(value).unwrap_or_default();
    let error = match with_controller_mut(|c| c.set_share_endpoint(value)) {
        Some(Ok(effects)) => {
            execute_effects(effects);
            return std::ptr::null_mut();
        }
        Some(Err(err)) => err,
        None => "設定を変更できません。".into(),
    };
    to_cstring_lossy(&error).into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_share_page(
    win: u64,
    title: *const c_char,
    selection: *const c_char,
    excerpt: *const c_char,
) {
    let title = cstr_to_str(title);
    let selection = cstr_to_str(selection);
    let excerpt = cstr_to_str(excerpt);
    execute_effects(
        with_controller_mut(|c| c.share_current_page(WindowId(win), title, selection, excerpt))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_share_link(
    win: u64,
    url: *const c_char,
    link_text: *const c_char,
    selection: *const c_char,
) {
    let Some(url) = cstr_to_str(url) else {
        return;
    };
    let link_text = cstr_to_str(link_text);
    let selection = cstr_to_str(selection);
    execute_effects(
        with_controller_mut(|c| c.share_link(WindowId(win), url, link_text, selection))
            .unwrap_or_default(),
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_copy_address(win: u64) {
    let w = WindowId(win);
    let Some(url) = with_controller(|c| c.copy_url(w)).flatten() else {
        return;
    };
    let text = to_cstring_lossy(&url);
    let (board, _) = runtime_options();
    // SAFETY: The main-thread pasteboard call copies the string before returning.
    let (tone, message) = if unsafe {
        ss_macos_copy_address(
            text.as_ptr(),
            board.as_ref().map_or(std::ptr::null(), |b| b.as_ptr()),
        )
    } {
        (StatusTone::Success, format!("URLをコピーしました: {url}"))
    } else {
        (StatusTone::Danger, "URLをコピーできませんでした。".into())
    };
    with_controller_mut(|c| c.set_window_notice(w, tone, message));
    sync_window_ui_now(w);
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_clean_action(action: *const c_char, value: *const c_char) -> *mut c_char {
    let action = cstr_to_str(action).unwrap_or_default();
    let value = cstr_to_str(value).unwrap_or_default();
    let text = if action == "preview" {
        with_controller(|c| c.preview_url(value)).unwrap_or_default()
    } else {
        match with_controller_mut(|c| {
            let effects = c.clean_action(action, value)?;
            if matches!(action, "connect" | "pull") {
                c.start_workspace_sync(false);
            }
            Ok::<_, String>(effects)
        }) {
            Some(Ok(effects)) => {
                execute_effects(effects);
                return std::ptr::null_mut();
            }
            Some(Err(error)) => error,
            None => "設定を変更できません。".into(),
        }
    };
    to_cstring_lossy(&text).into_raw()
}

// --- macOS live WKWebView MCP backend (main-thread non-blocking dispatch) ---

struct MacosRemoteLoginHost;

impl RemoteLoginHost for MacosRemoteLoginHost {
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
        let (bytes, media_type) = if let Ok(bytes) = jpeg_res {
            let mt = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
                "image/jpeg"
            } else {
                "image/png"
            };
            (bytes, mt)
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
        if let Ok(mut queue) = MCP_REQUEST_QUEUE.lock() {
            queue.push_back(McpRequest::RemoteLoginHostedStarted {
                session_id: session_id.to_owned(),
                workspace_id,
            });
        }
        // SAFETY: `ss_macos_dispatch_mcp_tick` is thread-safe and posts to `dispatch_get_main_queue()`.
        unsafe {
            ss_macos_dispatch_mcp_tick();
        }
    }

    fn on_session_finished(
        &self,
        session_id: &str,
        _workspace_id: Uuid,
        status: crate::remote_login::SessionStatus,
    ) {
        if let Ok(mut queue) = MCP_REQUEST_QUEUE.lock() {
            queue.push_back(McpRequest::RemoteLoginHostedFinished {
                session_id: session_id.to_owned(),
                completed: status == crate::remote_login::SessionStatus::Completed,
            });
        }
        // SAFETY: `ss_macos_dispatch_mcp_tick` is thread-safe and posts to `dispatch_get_main_queue()`.
        unsafe {
            ss_macos_dispatch_mcp_tick();
        }
    }
}

/// Thread-safe `McpBrowserBackend` dispatching requests onto the macOS `AppKit` main queue.
pub(crate) struct MacosMcpBackend {
    remote_login: RemoteLoginManager,
}

impl MacosMcpBackend {
    pub(crate) fn new() -> Self {
        Self {
            remote_login: RemoteLoginManager::new(Arc::new(MacosRemoteLoginHost)),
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
    RemoteLoginHostedStarted {
        session_id: String,
        workspace_id: Uuid,
    },
    RemoteLoginHostedFinished {
        session_id: String,
        completed: bool,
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

static MCP_REQUEST_QUEUE: Mutex<VecDeque<McpRequest>> = Mutex::new(VecDeque::new());
static NEXT_MCP_REQ_ID: AtomicU64 = AtomicU64::new(1);

type PendingMcpJsMap = HashMap<u64, SyncSender<Result<String, McpBackendError>>>;
type PendingMcpPngMap = HashMap<u64, SyncSender<Result<Vec<u8>, McpBackendError>>>;

thread_local! {
    static PENDING_MCP_NAV: RefCell<HashMap<u64, PendingMcpNav>> = RefCell::new(HashMap::new());
    static PENDING_MCP_JS: RefCell<PendingMcpJsMap> = RefCell::new(HashMap::new());
    static PENDING_MCP_PNG: RefCell<PendingMcpPngMap> = RefCell::new(HashMap::new());
    static PENDING_MCP_JPEG: RefCell<PendingMcpPngMap> = RefCell::new(HashMap::new());
    static PENDING_MCP_AUTOFILL: RefCell<HashMap<u64, PendingMcpAutofill>> =
        RefCell::new(HashMap::new());
}

fn next_mcp_req_id() -> u64 {
    NEXT_MCP_REQ_ID.fetch_add(1, Ordering::Relaxed)
}

fn clear_pending_mcp_state() {
    if let Ok(mut queue) = MCP_REQUEST_QUEUE.lock() {
        queue.clear();
    }
    PENDING_MCP_NAV.with(|m| m.borrow_mut().clear());
    PENDING_MCP_JS.with(|m| m.borrow_mut().clear());
    PENDING_MCP_PNG.with(|m| m.borrow_mut().clear());
    PENDING_MCP_JPEG.with(|m| m.borrow_mut().clear());
    PENDING_MCP_AUTOFILL.with(|m| m.borrow_mut().clear());
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn dispatch_mcp_request<T>(
    build: impl FnOnce(SyncSender<Result<T, McpBackendError>>) -> McpRequest,
) -> Result<T, McpBackendError> {
    let (tx, rx) = mpsc::sync_channel(1);
    {
        let mut queue = MCP_REQUEST_QUEUE
            .lock()
            .map_err(|_| McpBackendError::Internal("MCP queue lock poisoned".into()))?;
        queue.push_back(build(tx));
    }
    // SAFETY: `ss_macos_dispatch_mcp_tick` is thread-safe and posts to `dispatch_get_main_queue()`.
    unsafe {
        ss_macos_dispatch_mcp_tick();
    }
    rx.recv_timeout(MCP_REQUEST_TIMEOUT)
        .map_err(|err| match err {
            mpsc::RecvTimeoutError::Timeout => {
                McpBackendError::Timeout("main-thread MCP request timed out".into())
            }
            mpsc::RecvTimeoutError::Disconnected => {
                McpBackendError::Internal("macOS runtime shut down during MCP request".into())
            }
        })?
}

impl McpBrowserBackend for MacosMcpBackend {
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
                .is_some_and(crate::workspace::Workspace::is_mcp_allowed)
        });
    first_win_ws.or_else(|| {
        ctrl.persisted()
            .registry
            .workspaces()
            .iter()
            .find(|ws| ws.is_mcp_allowed())
            .map(crate::workspace::Workspace::id)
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
            "no open browser window available".into(),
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
    // SAFETY: Main-thread read of the live committed URL from `SSTabWebViewEntry`.
    let live_url =
        take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(win_id.0, tab_c.as_ptr()) });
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
    let req_id = next_mcp_req_id();
    PENDING_MCP_NAV.with(|map| {
        map.borrow_mut().insert(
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
    // SAFETY: Schedules main-queue `dispatch_after` poll callback.
    unsafe {
        ss_macos_schedule_mcp_nav_poll(req_id, MCP_NAV_POLL_MS);
    }
}

fn handle_mcp_workspace_request(req: McpRequest) {
    match req {
        McpRequest::WorkspaceList(tx) => {
            let res = with_controller(|ctrl| {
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
            .ok_or_else(|| McpBackendError::Internal("macOS runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::WorkspaceSelect { workspace, tx } => {
            let mut effects = Vec::new();
            let res = with_controller_mut(|ctrl| {
                let target_ws_id = if let Ok(uuid) = Uuid::parse_str(workspace.trim()) {
                    ctrl.persisted()
                        .registry
                        .workspace(uuid)
                        .map(crate::workspace::Workspace::id)
                } else {
                    ctrl.persisted()
                        .registry
                        .workspaces()
                        .iter()
                        .find(|ws| ws.name() == workspace)
                        .map(crate::workspace::Workspace::id)
                }
                .ok_or_else(|| McpBackendError::WorkspaceNotFound(workspace.clone()))?;
                let (_, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, Some(target_ws_id))?;
                effects = fx;
                mcp_workspace_info(ctrl, ws_id, Some(ws_id))
                    .ok_or_else(|| McpBackendError::WorkspaceNotFound(ws_id.to_string()))
            })
            .unwrap_or_else(|| {
                Err(McpBackendError::Internal(
                    "macOS runtime unavailable".into(),
                ))
            });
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
            let res = with_controller_mut(|ctrl| {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Err(McpBackendError::InvalidArgument(
                        "workspace name must not be empty".into(),
                    ));
                }
                let Some(win) = ctrl.open_window_ids().into_iter().next() else {
                    return Err(McpBackendError::Internal(
                        "no open browser window available".into(),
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
            .unwrap_or_else(|| {
                Err(McpBackendError::Internal(
                    "macOS runtime unavailable".into(),
                ))
            });
            if !effects.is_empty() {
                execute_effects(effects);
            }
            let _ = tx.send(res);
        }
        _ => {}
    }
}

fn mcp_runtime_unavailable<T>() -> Result<T, McpBackendError> {
    Err(McpBackendError::Internal(
        "macOS runtime unavailable".into(),
    ))
}

fn handle_mcp_tab_list(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<McpTabList, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_controller_mut(|ctrl| {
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
    let res = with_controller_mut(|ctrl| {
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
    let res = with_controller_mut(|ctrl| {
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
    let res = with_controller_mut(|ctrl| {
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
    let prep = with_controller_mut(|ctrl| {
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
    .unwrap_or_else(|| {
        Err(McpBackendError::Internal(
            "macOS runtime unavailable".into(),
        ))
    });

    if !effects.is_empty() {
        execute_effects(effects);
    }

    match prep {
        Ok((win, ws_id, tab_id, true)) => {
            schedule_mcp_nav_wait(win, ws_id, tab_id, tx);
        }
        Ok((win, ws_id, tab_id, false)) => {
            let summary = with_controller(|ctrl| read_mcp_page_summary(ctrl, win, ws_id, tab_id))
                .ok_or_else(|| McpBackendError::Internal("macOS runtime unavailable".into()));
            let _ = tx.send(summary);
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

fn handle_mcp_clean_url(
    workspace_id: Option<Uuid>,
    url: Option<String>,
    tx: &SyncSender<Result<McpCleanUrlResult, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_controller_mut(|ctrl| {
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

fn handle_mcp_eval_js(
    workspace_id: Option<Uuid>,
    script_body: &str,
    tx: SyncSender<Result<String, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_controller_mut(|ctrl| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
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
            let req_id = next_mcp_req_id();
            PENDING_MCP_JS.with(|m| m.borrow_mut().insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            let js_c = to_cstring_lossy(script_body);
            // SAFETY: Main-thread async WKWebView evaluation; completion invokes `ss_rust_complete_mcp_js`.
            unsafe {
                ss_macos_webview_eval_js_async_for_mcp(
                    req_id,
                    win.0,
                    tab_c.as_ptr(),
                    js_c.as_ptr(),
                );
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
    let prep = with_controller_mut(|ctrl| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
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
            let req_id = next_mcp_req_id();
            PENDING_MCP_PNG.with(|m| m.borrow_mut().insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread async WKWebView snapshot; completion invokes `ss_rust_complete_mcp_png`.
            unsafe {
                ss_macos_webview_snapshot_png_async_for_mcp(req_id, win.0, tab_c.as_ptr());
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
    let prep = with_controller_mut(|ctrl| {
        let (win, _, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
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
            let req_id = next_mcp_req_id();
            PENDING_MCP_JPEG.with(|m| m.borrow_mut().insert(req_id, tx));
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            // SAFETY: Main-thread async WKWebView JPEG snapshot; completion invokes `ss_rust_complete_mcp_jpeg`.
            unsafe {
                ss_macos_webview_snapshot_jpeg_async_for_mcp(req_id, win.0, tab_c.as_ptr());
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

fn handle_mcp_list_login_candidates(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<Vec<McpLoginCandidateSummary>, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_controller_mut(|ctrl| {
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

fn handle_mcp_page_and_vault_request(req: McpRequest) {
    match req {
        McpRequest::CleanUrl {
            workspace_id,
            url,
            tx,
        } => handle_mcp_clean_url(workspace_id, url, &tx),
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
        McpRequest::VaultStatus(tx) => {
            let res = with_controller(|ctrl| McpVaultStatus {
                unlocked: ctrl.vault().is_unlocked(),
                allowed_folders: ctrl.persisted().mcp_allowed_vault_folders.clone(),
            })
            .ok_or_else(|| McpBackendError::Internal("macOS runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::ListLoginCandidates { workspace_id, tx } => {
            handle_mcp_list_login_candidates(workspace_id, &tx);
        }
        McpRequest::AutofillLogin {
            workspace_id,
            cipher_id,
            tx,
        } => {
            handle_mcp_autofill_login(workspace_id, cipher_id.as_deref(), tx);
        }
        McpRequest::SyncServerUrl(tx) => {
            let res = with_controller(|ctrl| ctrl.persisted().url_clean_sync_url.clone())
                .ok_or_else(|| McpBackendError::Internal("macOS runtime unavailable".into()));
            let _ = tx.send(res);
        }
        McpRequest::RemoteLoginPageSnapshot { workspace_id, tx } => {
            handle_mcp_remote_login_snapshot(workspace_id, &tx);
        }
        McpRequest::RemoteLoginHostedStarted {
            session_id,
            workspace_id,
        } => {
            with_controller_mut(|ctrl| {
                ctrl.register_hosted_remote_login_session(&session_id, workspace_id);
            });
        }
        McpRequest::RemoteLoginHostedFinished {
            session_id,
            completed,
        } => {
            let fx = with_controller_mut(|ctrl| {
                ctrl.unregister_hosted_remote_login_session(&session_id, completed)
            })
            .unwrap_or_default();
            execute_effects(fx);
        }
        _ => {}
    }
}

fn handle_mcp_remote_login_snapshot(
    workspace_id: Option<Uuid>,
    tx: &SyncSender<Result<RemoteLoginPageSnapshot, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let res = with_controller_mut(|ctrl| {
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

fn handle_mcp_autofill_login(
    workspace_id: Option<Uuid>,
    cipher_id: Option<&str>,
    tx: SyncSender<Result<McpAutofillLoginResult, McpBackendError>>,
) {
    let mut effects = Vec::new();
    let prep = with_controller_mut(|ctrl| {
        let (win, ws_id, fx) = resolve_mcp_window_and_workspace(ctrl, workspace_id)?;
        effects = fx;
        let tab_id = ctrl
            .active_tab_id(win)
            .ok_or_else(|| McpBackendError::TabNotFound("no active tab".into()))?;
        let tab_c = to_cstring_lossy(&tab_id.to_string());
        // SAFETY: Main-thread read of committed live URL from `SSTabWebViewEntry`.
        let live_url =
            take_owned_cstring(unsafe { ss_macos_webview_live_url_copy(win.0, tab_c.as_ptr()) })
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
    .unwrap_or_else(|| {
        Err(McpBackendError::Internal(
            "macOS runtime unavailable".into(),
        ))
    });

    if !effects.is_empty() {
        execute_effects(effects);
    }

    match prep {
        Ok((win, tab_id, target_cipher_id, target_item_name, payload)) => {
            let req_id = next_mcp_req_id();
            PENDING_MCP_AUTOFILL.with(|m| {
                m.borrow_mut().insert(
                    req_id,
                    PendingMcpAutofill {
                        cipher_id: target_cipher_id,
                        item_name: target_item_name,
                        tx,
                    },
                );
            });
            let tab_c = to_cstring_lossy(&tab_id.to_string());
            let js_c = to_cstring_lossy(autofill_function_body());
            let origin_c = to_cstring_lossy(&payload.expected_origin.to_string());
            let user_c = payload
                .username
                .as_ref()
                .map(SecretString::expose_secret)
                .map(to_zeroizing_cbytes);
            let pw_c = payload
                .password
                .as_ref()
                .map(SecretString::expose_secret)
                .map(to_zeroizing_cbytes);
            let totp_c = payload.totp.as_ref().map(|t| to_zeroizing_cbytes(&t.code));
            let ffi_req = McpAutofillFfiRequest {
                req_id,
                win_id: win.0,
                tab_uuid: tab_c.as_ptr(),
                js_body: js_c.as_ptr(),
                expected_origin: origin_c.as_ptr(),
                username_or_null: user_c
                    .as_ref()
                    .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>()),
                password_or_null: pw_c
                    .as_ref()
                    .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>()),
                totp_or_null: totp_c
                    .as_ref()
                    .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_char>()),
            };
            // SAFETY: All buffers live through the synchronous ObjC `callAsyncJavaScript` setup.
            unsafe {
                ss_macos_webview_autofill_async_for_mcp(&raw const ffi_req);
            }
        }
        Err(err) => {
            let _ = tx.send(Err(err));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_process_mcp_queue() {
    loop {
        let next = MCP_REQUEST_QUEUE
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        let Some(req) = next else {
            break;
        };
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
            | McpRequest::VaultStatus(_)
            | McpRequest::ListLoginCandidates { .. }
            | McpRequest::AutofillLogin { .. }
            | McpRequest::SyncServerUrl(_)
            | McpRequest::RemoteLoginPageSnapshot { .. }
            | McpRequest::RemoteLoginHostedStarted { .. }
            | McpRequest::RemoteLoginHostedFinished { .. } => {
                handle_mcp_page_and_vault_request(req);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_mcp_nav_poll_tick(req_id: u64) {
    let mut completed: Option<PendingMcpNav> = None;
    let mut reschedule = false;
    PENDING_MCP_NAV.with(|map| {
        let mut borrow = map.borrow_mut();
        let Some(entry) = borrow.get_mut(&req_id) else {
            return;
        };
        entry.ticks += 1;
        // SAFETY: Main-thread read of active `WKWebView.isLoading`.
        let is_loading = unsafe { ss_macos_window_active_webview_is_loading(entry.win_id.0) };
        if is_loading {
            entry.started_loading = true;
        }
        let timed_out = Instant::now() >= entry.deadline;
        if (!is_loading && (entry.started_loading || entry.ticks >= 2)) || timed_out {
            completed = borrow.remove(&req_id);
        } else {
            reschedule = true;
        }
    });
    if reschedule {
        // SAFETY: Re-schedules non-blocking main-queue poll.
        unsafe {
            ss_macos_schedule_mcp_nav_poll(req_id, MCP_NAV_POLL_MS);
        }
        return;
    }
    if let Some(done) = completed {
        let res = with_controller(|ctrl| {
            read_mcp_page_summary(ctrl, done.win_id, done.ws_id, done.tab_id)
        })
        .ok_or_else(|| McpBackendError::Internal("macOS runtime unavailable".into()));
        let _ = done.tx.send(res);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_complete_mcp_js(req_id: u64, ok: bool, utf8_or_err: *const c_char) {
    let Some(tx) = PENDING_MCP_JS.with(|m| m.borrow_mut().remove(&req_id)) else {
        return;
    };
    let text = cstr_to_str(utf8_or_err).unwrap_or("").to_owned();
    let res = if ok {
        Ok(text)
    } else {
        Err(McpBackendError::JsEval(text))
    };
    let _ = tx.send(res);
}

/// Completes a pending MCP screenshot capture from `bridge.m`.
///
/// # Safety
///
/// When `err_or_null` is null and `len > 0`, `bytes` must point to `len` readable bytes for the
/// duration of this call; when `err_or_null` is non-null, it must be a valid NUL-terminated UTF-8
/// C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_complete_mcp_png(
    req_id: u64,
    bytes: *const u8,
    len: usize,
    err_or_null: *const c_char,
) {
    let Some(tx) = PENDING_MCP_PNG.with(|m| m.borrow_mut().remove(&req_id)) else {
        return;
    };
    if !err_or_null.is_null() || bytes.is_null() || len == 0 {
        let msg = cstr_to_str(err_or_null)
            .unwrap_or("WKWebView snapshot returned empty PNG")
            .to_owned();
        let _ = tx.send(Err(McpBackendError::Screenshot(msg)));
        return;
    }
    // SAFETY: `bridge.m` provides a live `NSData` byte slice of length `len` for this synchronous call.
    let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
    let _ = tx.send(Ok(slice.to_vec()));
}

/// Completes a pending MCP JPEG snapshot capture from `bridge.m`.
///
/// # Safety
///
/// When `err_or_null` is null and `len > 0`, `bytes` must point to `len` readable bytes for the
/// duration of this call; when `err_or_null` is non-null, it must be a valid NUL-terminated UTF-8
/// C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ss_rust_complete_mcp_jpeg(
    req_id: u64,
    bytes: *const u8,
    len: usize,
    err_or_null: *const c_char,
) {
    let Some(tx) = PENDING_MCP_JPEG.with(|m| m.borrow_mut().remove(&req_id)) else {
        return;
    };
    if !err_or_null.is_null() || bytes.is_null() || len == 0 {
        let msg = cstr_to_str(err_or_null)
            .unwrap_or("WKWebView snapshot returned empty JPEG")
            .to_owned();
        let _ = tx.send(Err(McpBackendError::Screenshot(msg)));
        return;
    }
    // SAFETY: `bridge.m` provides a live `NSData` byte slice of length `len` for this synchronous call.
    let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
    let _ = tx.send(Ok(slice.to_vec()));
}

#[unsafe(no_mangle)]
pub extern "C" fn ss_rust_complete_mcp_autofill(req_id: u64, report_json: *const c_char) {
    let Some(pending) = PENDING_MCP_AUTOFILL.with(|m| m.borrow_mut().remove(&req_id)) else {
        return;
    };
    let raw = cstr_to_str(report_json).unwrap_or("{}");
    let res = match parse_autofill_report_json(raw, false, None) {
        Ok(report) => Ok(McpAutofillLoginResult {
            applied: report.applied,
            fields: report.fields,
            cipher_id: pending.cipher_id,
            item_name: pending.item_name,
            rejection_reason: report.rejection_reason,
        }),
        Err(err) => Err(McpBackendError::Autofill(err)),
    };
    let _ = pending.tx.send(res);
}

#[cfg(test)]
mod keychain_tests {
    use super::{MacosKeychainSessionStore, resolve_mcp_listen_addr};
    use std::{ffi::CString, net::SocketAddr, path::Path};

    #[test]
    fn keychain_selection_preserves_the_file_or_uses_the_default() {
        let store = |path| MacosKeychainSessionStore::new(CString::new("test").unwrap(), path);
        for path in [None, Some(Path::new(""))] {
            assert!(
                store(path).unwrap().keychain_ptr().is_null(),
                "expected default keychain"
            );
        }
        let file = store(Some(Path::new("/tmp/a b.keychain-db"))).unwrap();
        assert_eq!(
            file.keychain_path.unwrap().as_bytes(),
            b"/tmp/a b.keychain-db"
        );
        assert!(
            store(Some(Path::new("bad\0path"))).is_err(),
            "invalid paths must not fall back to login"
        );
    }

    #[test]
    fn resolve_mcp_listen_addr_respects_cli_override_off_and_capture_mode() {
        let default_addr: SocketAddr = "127.0.0.1:45921".parse().unwrap();
        let custom_addr: SocketAddr = "127.0.0.1:46000".parse().unwrap();
        assert_eq!(
            resolve_mcp_listen_addr(None, "127.0.0.1:45921", false),
            Some(default_addr),
            "default persisted address resolves when enabled"
        );
        assert_eq!(
            resolve_mcp_listen_addr(Some("127.0.0.1:46000"), "127.0.0.1:45921", false),
            Some(custom_addr),
            "CLI override takes precedence over persisted address"
        );
        assert_eq!(
            resolve_mcp_listen_addr(Some("off"), "127.0.0.1:45921", false),
            None,
            "explicit off disables MCP server"
        );
        assert_eq!(
            resolve_mcp_listen_addr(None, "127.0.0.1:45921", true),
            None,
            "single-shot capture mode disables MCP server"
        );
        assert_eq!(
            resolve_mcp_listen_addr(Some("invalid"), "127.0.0.1:45921", false),
            None,
            "invalid listen address returns None"
        );
    }
}
