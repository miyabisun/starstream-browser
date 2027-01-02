//! Cross-platform MCP (Model Context Protocol) server, backend trait, DOM JS helpers, and stdio bridge.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Component, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    autofill::{AutofillError, FilledFields},
    remote_login::{
        DEFAULT_REMOTE_LOGIN_WAIT_TIMEOUT_MS, MAX_REMOTE_LOGIN_WAIT_TIMEOUT_MS,
        MIN_REMOTE_LOGIN_WAIT_TIMEOUT_MS, McpRemoteLoginCancelResult, McpRemoteLoginRequestResult,
        McpRemoteLoginStatusResult, McpRemoteLoginWaitResult,
    },
    tabs::TabId,
    ui_state::parse_png_dimensions,
    vaultwarden::{McpLoginCandidateSummary, VaultError},
};

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_WAIT_TIMEOUT_MS: u64 = 5_000;
const MAX_WAIT_TIMEOUT_MS: u64 = 30_000;
const WAIT_POLL_INTERVAL_MS: u64 = 100;

/// Errors returned by an OS-specific `McpBrowserBackend` implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpBackendError {
    WorkspaceNotAllowed(String),
    WorkspaceNotFound(String),
    TabNotFound(String),
    InvalidArgument(String),
    NonHttpPage(String),
    Vault(VaultError),
    Autofill(AutofillError),
    JsEval(String),
    Screenshot(String),
    Timeout(String),
    Internal(String),
}

impl fmt::Display for McpBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WorkspaceNotAllowed(msg) => write!(f, "workspace is not allowed for MCP: {msg}"),
            Self::WorkspaceNotFound(msg) => write!(f, "workspace not found: {msg}"),
            Self::TabNotFound(msg) => write!(f, "tab not found: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NonHttpPage(msg) => write!(f, "active tab is not an HTTP(S) page: {msg}"),
            Self::Vault(err) => write!(f, "{err}"),
            Self::Autofill(err) => write!(f, "{err}"),
            Self::JsEval(msg) => write!(f, "JavaScript evaluation failed: {msg}"),
            Self::Screenshot(msg) => write!(f, "screenshot capture failed: {msg}"),
            Self::Timeout(msg) => write!(f, "wait timed out: {msg}"),
            Self::Internal(msg) => write!(f, "internal backend error: {msg}"),
        }
    }
}

impl std::error::Error for McpBackendError {}

impl From<VaultError> for McpBackendError {
    fn from(value: VaultError) -> Self {
        Self::Vault(value)
    }
}

impl From<AutofillError> for McpBackendError {
    fn from(value: AutofillError) -> Self {
        Self::Autofill(value)
    }
}

/// Errors produced when starting or running `McpHttpServer`.
#[derive(Debug)]
pub enum McpServerError {
    Bind(io::Error),
}

impl fmt::Display for McpServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(err) => write!(f, "failed to bind MCP HTTP listener: {err}"),
        }
    }
}

impl std::error::Error for McpServerError {}

/// Workspace metadata exposed to MCP clients (only for `mcp_allowed == true` workspaces).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpWorkspaceInfo {
    pub id: Uuid,
    pub name: String,
    pub preferred_vault_folder: Option<String>,
    pub tab_count: usize,
    pub active_tab_id: TabId,
    pub is_active: bool,
}

/// Response payload for `workspace_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpWorkspaceList {
    pub active_workspace_id: Option<Uuid>,
    pub workspaces: Vec<McpWorkspaceInfo>,
}

/// Tab metadata exposed to MCP clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTabInfo {
    pub id: TabId,
    pub workspace_id: Uuid,
    pub url: String,
    pub title: String,
    pub is_active: bool,
    pub pinned: bool,
}

/// Response payload for `browser_tab_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTabList {
    pub workspace_id: Uuid,
    pub active_tab_id: TabId,
    pub tabs: Vec<McpTabInfo>,
}

/// Response payload for `browser_tab_close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTabCloseResult {
    pub workspace_id: Uuid,
    pub closed_tab_id: TabId,
    pub active_tab_id: TabId,
    pub remaining_tabs: usize,
}

/// Page summary returned by navigation tools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPageSummary {
    pub workspace_id: Uuid,
    pub tab_id: TabId,
    pub url: String,
    pub title: String,
}

/// Response payload for `browser_clean_url`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCleanUrlResult {
    pub original_url: String,
    pub cleaned_url: String,
    pub changed: bool,
}

/// Non-secret Bitwarden status exposed via `browser_vault_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpVaultStatus {
    pub unlocked: bool,
    pub allowed_folders: Vec<String>,
}

/// Non-secret autofill execution summary returned by `browser_autofill_login`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAutofillLoginResult {
    pub applied: bool,
    pub fields: FilledFields,
    pub cipher_id: String,
    pub item_name: String,
    pub rejection_reason: Option<String>,
}

/// Platform-agnostic browser backend implemented by macOS `WKWebView`, Linux `WebKit2GTK`, and
/// future Windows `WebView2` hosts.
pub trait McpBrowserBackend: Send + Sync + 'static {
    fn workspace_list(&self) -> Result<McpWorkspaceList, McpBackendError>;

    fn workspace_select(
        &self,
        workspace_id_or_name: &str,
    ) -> Result<McpWorkspaceInfo, McpBackendError>;

    fn workspace_create(
        &self,
        name: &str,
        preferred_vault_folder: Option<String>,
    ) -> Result<McpWorkspaceInfo, McpBackendError>;

    fn tab_list(&self, workspace_id: Option<Uuid>) -> Result<McpTabList, McpBackendError>;

    fn tab_new(
        &self,
        workspace_id: Option<Uuid>,
        url: Option<&str>,
    ) -> Result<McpTabInfo, McpBackendError>;

    fn tab_switch(
        &self,
        workspace_id: Option<Uuid>,
        tab_id: TabId,
    ) -> Result<McpTabInfo, McpBackendError>;

    fn tab_close(
        &self,
        workspace_id: Option<Uuid>,
        tab_id: TabId,
    ) -> Result<McpTabCloseResult, McpBackendError>;

    fn navigate(
        &self,
        workspace_id: Option<Uuid>,
        url: &str,
        wait_until: Option<&str>,
    ) -> Result<McpPageSummary, McpBackendError>;

    fn go_back(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError>;

    fn go_forward(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError>;

    fn reload(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError>;

    fn clean_url(
        &self,
        workspace_id: Option<Uuid>,
        url: Option<&str>,
    ) -> Result<McpCleanUrlResult, McpBackendError>;

    fn eval_page_js(
        &self,
        workspace_id: Option<Uuid>,
        script_body: &str,
    ) -> Result<String, McpBackendError>;

    fn capture_screenshot_png(
        &self,
        workspace_id: Option<Uuid>,
    ) -> Result<Vec<u8>, McpBackendError>;

    fn vault_status(&self) -> Result<McpVaultStatus, McpBackendError>;

    fn list_login_candidates(
        &self,
        workspace_id: Option<Uuid>,
    ) -> Result<Vec<McpLoginCandidateSummary>, McpBackendError>;

    fn autofill_login(
        &self,
        workspace_id: Option<Uuid>,
        cipher_id: Option<&str>,
    ) -> Result<McpAutofillLoginResult, McpBackendError>;

    fn request_remote_login(
        &self,
        workspace_id: Option<Uuid>,
        reason: Option<&str>,
    ) -> Result<McpRemoteLoginRequestResult, McpBackendError>;

    fn remote_login_status(
        &self,
        session_id: Option<&str>,
        workspace_id: Option<Uuid>,
    ) -> Result<McpRemoteLoginStatusResult, McpBackendError>;

    fn wait_remote_login(
        &self,
        session_id: &str,
        timeout_ms: u64,
    ) -> Result<McpRemoteLoginWaitResult, McpBackendError>;

    fn cancel_remote_login(
        &self,
        session_id: &str,
    ) -> Result<McpRemoteLoginCancelResult, McpBackendError>;
}

/// Shared main-frame JavaScript generators used across OS webview backends.
pub mod js {
    use serde_json::json;

    fn js_str(value: &str) -> String {
        serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
    }

    fn js_opt_str(value: Option<&str>) -> String {
        value.map_or_else(|| "null".to_owned(), js_str)
    }

    fn js_opt_f64(value: Option<f64>) -> String {
        value
            .filter(|n| n.is_finite())
            .map_or_else(|| "null".to_owned(), |n| json!(n).to_string())
    }

    /// Generates main-frame JS for `browser_snapshot`.
    ///
    /// Assigns `data-ss-mcp-ref="eN"` to interactive elements and excludes `input[type="password"]`
    /// values from all collected fields.
    pub fn snapshot_script() -> String {
        r#"(function() {
  const interactiveSelector = [
    'a[href]',
    'button',
    'input',
    'textarea',
    'select',
    '[role="button"]',
    '[role="link"]',
    '[role="tab"]',
    '[contenteditable="true"]',
    '[onclick]'
  ].join(',');
  function isVisible(el) {
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }
  function cssPath(el) {
    if (el.id) return '#' + CSS.escape(el.id);
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 5) {
      let seg = cur.tagName.toLowerCase();
      if (cur.parentElement) {
        const siblings = Array.from(cur.parentElement.children).filter(c => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      parts.unshift(seg);
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  }
  const elements = [];
  let idx = 0;
  for (const el of document.querySelectorAll(interactiveSelector)) {
    if (!isVisible(el)) continue;
    idx += 1;
    const refId = 'e' + idx;
    el.setAttribute('data-ss-mcp-ref', refId);
    const tag = el.tagName.toLowerCase();
    const rawType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : null;
    const label = (
      el.getAttribute('aria-label') ||
      el.getAttribute('placeholder') ||
      (tag === 'input' && rawType === 'password' ? '' : (el.innerText || el.textContent || ''))
    ).trim().slice(0, 120);
    const rect = el.getBoundingClientRect();
    elements.push({
      ref: refId,
      tag,
      role: el.getAttribute('role') || null,
      type: rawType,
      label,
      selector: cssPath(el),
      rect: { x: Math.round(rect.x), y: Math.round(rect.y), width: Math.round(rect.width), height: Math.round(rect.height) }
    });
    if (elements.length >= 200) break;
  }
  const bodyText = (document.body ? (document.body.innerText || '') : '').trim().slice(0, 8000);
  return JSON.stringify({
    url: window.location.href || '',
    title: (document.title || '').trim(),
    text: bodyText,
    elements
  });
})()"#
            .to_owned()
    }

    /// Generates main-frame JS for `browser_markdown`.
    pub fn markdown_script() -> String {
        r"(function() {
  const lines = [];
  function walk(node) {
    if (!node) return;
    if (node.nodeType === 1) {
      const tag = node.tagName.toLowerCase();
      if (tag === 'script' || tag === 'style' || tag === 'noscript') return;
      if (/^h[1-6]$/.test(tag)) {
        const level = Number(tag.slice(1));
        const text = (node.innerText || '').trim();
        if (text) lines.push('#'.repeat(level) + ' ' + text);
        return;
      }
      if (tag === 'pre') {
        const code = (node.innerText || '').trimEnd();
        if (code) lines.push('```\n' + code + '\n```');
        return;
      }
      if (tag === 'a' && node.getAttribute('href')) {
        const text = (node.innerText || node.getAttribute('href')).trim();
        lines.push('[' + text + '](' + node.href + ')');
        return;
      }
      if (tag === 'li') {
        const text = (node.innerText || '').trim();
        if (text) lines.push('- ' + text);
        return;
      }
      if (tag === 'p') {
        const text = (node.innerText || '').trim();
        if (text) lines.push(text);
        return;
      }
      for (const child of node.children) walk(child);
    }
  }
  if (document.body) walk(document.body);
  return JSON.stringify({
    url: window.location.href || '',
    title: (document.title || '').trim(),
    markdown: lines.join('\n\n').slice(0, 16000)
  });
})()"
            .to_owned()
    }

    /// Generates main-frame JS for `browser_evaluate` that blocks reading `input[type="password"]`
    /// values and redacts any matching password text from the returned payload.
    pub fn evaluate_script(expression: &str) -> String {
        let expr_json = js_str(expression);
        format!(
            r#"(function() {{
  const REDACTED = "[REDACTED_PASSWORD]";
  const pwDesc = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
  const pwSecrets = [];
  function collectPasswords() {{
    if (!pwDesc || typeof pwDesc.get !== "function") return;
    for (const el of document.querySelectorAll('input[type="password"]')) {{
      const val = pwDesc.get.call(el);
      if (typeof val === "string" && val.length > 0 && !pwSecrets.includes(val)) {{
        pwSecrets.push(val);
      }}
    }}
  }}
  collectPasswords();
  if (pwDesc && typeof pwDesc.get === "function" && pwDesc.configurable) {{
    Object.defineProperty(window.HTMLInputElement.prototype, "value", {{
      configurable: true,
      enumerable: pwDesc.enumerable,
      get: function() {{
        if ((this.type || "").toLowerCase() === "password") return REDACTED;
        return pwDesc.get.call(this);
      }},
      set: pwDesc.set
    }});
  }}
  let ok = true;
  let value = null;
  let error = null;
  try {{
    const fn = new Function("return (" + {expr_json} + ");");
    value = fn();
  }} catch (err) {{
    ok = false;
    error = String(err && err.message ? err.message : err);
  }} finally {{
    if (pwDesc && pwDesc.configurable) {{
      Object.defineProperty(window.HTMLInputElement.prototype, "value", pwDesc);
    }}
    collectPasswords();
  }}
  let out = JSON.stringify({{ ok, value: value === undefined ? null : value, error }});
  for (const secret of pwSecrets) {{
    if (secret.length > 0) {{
      out = out.split(secret).join(REDACTED);
    }}
  }}
  return out;
}})()"#
        )
    }

    /// Generates main-frame JS for `browser_click`.
    pub fn click_script(
        target_ref: Option<&str>,
        selector: Option<&str>,
        x: Option<f64>,
        y: Option<f64>,
    ) -> String {
        let ref_js = js_opt_str(target_ref);
        let sel_js = js_opt_str(selector);
        let x_js = js_opt_f64(x);
        let y_js = js_opt_f64(y);
        format!(
            r#"(function() {{
  const refId = {ref_js};
  const selector = {sel_js};
  const x = {x_js};
  const y = {y_js};
  let el = null;
  if (refId) {{
    el = document.querySelector('[data-ss-mcp-ref="' + CSS.escape(refId) + '"]');
  }} else if (selector) {{
    el = document.querySelector(selector);
  }} else if (typeof x === 'number' && typeof y === 'number') {{
    el = document.elementFromPoint(x, y);
  }}
  if (!el) return JSON.stringify({{ clicked: false, error: 'target element not found' }});
  if (typeof el.scrollIntoView === 'function') el.scrollIntoView({{ block: 'center', inline: 'center' }});
  if (typeof el.focus === 'function') el.focus();
  if (typeof el.click === 'function') el.click();
  else el.dispatchEvent(new MouseEvent('click', {{ bubbles: true, cancelable: true }}));
  return JSON.stringify({{ clicked: true, tag: el.tagName.toLowerCase(), text: (el.innerText || el.textContent || '').trim().slice(0, 120) }});
}})()"#
        )
    }

    /// Generates main-frame JS for `browser_fill` using React/Svelte-compatible controlled setters.
    pub fn fill_script(target_ref: Option<&str>, selector: Option<&str>, value: &str) -> String {
        let ref_js = js_opt_str(target_ref);
        let sel_js = js_opt_str(selector);
        let val_js = js_str(value);
        format!(
            r#"(function() {{
  const refId = {ref_js};
  const selector = {sel_js};
  const value = {val_js};
  const el = refId
    ? document.querySelector('[data-ss-mcp-ref="' + CSS.escape(refId) + '"]')
    : (selector ? document.querySelector(selector) : null);
  if (!el) return JSON.stringify({{ filled: false, error: 'target element not found' }});
  el.focus();
  const proto = el instanceof window.HTMLTextAreaElement
    ? window.HTMLTextAreaElement.prototype
    : window.HTMLInputElement.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && typeof desc.set === 'function') desc.set.call(el, value);
  else el.value = value;
  const inputEvt = typeof window.InputEvent === 'function'
    ? new window.InputEvent('input', {{ bubbles: true, composed: true, inputType: 'insertReplacementText', data: value }})
    : new Event('input', {{ bubbles: true, composed: true }});
  el.dispatchEvent(inputEvt);
  el.dispatchEvent(new Event('change', {{ bubbles: true, composed: true }}));
  return JSON.stringify({{ filled: true, tag: el.tagName.toLowerCase() }});
}})()"#
        )
    }

    /// Generates main-frame JS for `browser_type`.
    pub fn type_script(
        target_ref: Option<&str>,
        selector: Option<&str>,
        text: &str,
        submit: bool,
    ) -> String {
        let ref_js = js_opt_str(target_ref);
        let sel_js = js_opt_str(selector);
        let text_js = js_str(text);
        format!(
            r#"(function() {{
  const refId = {ref_js};
  const selector = {sel_js};
  const text = {text_js};
  const submit = {submit};
  const el = refId
    ? document.querySelector('[data-ss-mcp-ref="' + CSS.escape(refId) + '"]')
    : (selector ? document.querySelector(selector) : document.activeElement);
  if (!el) return JSON.stringify({{ typed: false, error: 'no target or active element' }});
  if (typeof el.focus === 'function') el.focus();
  if ('value' in el) {{
    const next = String(el.value || '') + text;
    const proto = el instanceof window.HTMLTextAreaElement
      ? window.HTMLTextAreaElement.prototype
      : window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && typeof desc.set === 'function') desc.set.call(el, next);
    else el.value = next;
    el.dispatchEvent(new Event('input', {{ bubbles: true, composed: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true, composed: true }}));
  }}
  if (submit) {{
    el.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true, cancelable: true }}));
    el.dispatchEvent(new KeyboardEvent('keyup', {{ key: 'Enter', bubbles: true, cancelable: true }}));
    if (el.form && typeof el.form.requestSubmit === 'function') el.form.requestSubmit();
  }}
  return JSON.stringify({{ typed: true, submitted: submit }});
}})()"#
        )
    }

    /// Generates main-frame JS for `browser_press_key`.
    pub fn press_key_script(key: &str) -> String {
        let key_js = js_str(key);
        format!(
            r"(function() {{
  const key = {key_js};
  const target = document.activeElement || document.body || document.documentElement;
  if (!target) return JSON.stringify({{ pressed: false, error: 'no active target' }});
  target.dispatchEvent(new KeyboardEvent('keydown', {{ key, bubbles: true, cancelable: true }}));
  target.dispatchEvent(new KeyboardEvent('keyup', {{ key, bubbles: true, cancelable: true }}));
  return JSON.stringify({{ pressed: true, key }});
}})()"
        )
    }

    /// Generates main-frame JS for `browser_select_option`.
    pub fn select_option_script(
        target_ref: Option<&str>,
        selector: Option<&str>,
        value: Option<&str>,
        label: Option<&str>,
    ) -> String {
        let ref_js = js_opt_str(target_ref);
        let sel_js = js_opt_str(selector);
        let val_js = js_opt_str(value);
        let label_js = js_opt_str(label);
        format!(
            r#"(function() {{
  const refId = {ref_js};
  const selector = {sel_js};
  const targetValue = {val_js};
  const targetLabel = {label_js};
  const el = refId
    ? document.querySelector('[data-ss-mcp-ref="' + CSS.escape(refId) + '"]')
    : (selector ? document.querySelector(selector) : null);
  if (!el || el.tagName.toLowerCase() !== 'select') {{
    return JSON.stringify({{ selected: false, error: 'select element not found' }});
  }}
  const opt = Array.from(el.options).find(o =>
    (targetValue !== null && o.value === targetValue) ||
    (targetLabel !== null && (o.textContent || '').trim() === targetLabel)
  );
  if (!opt) return JSON.stringify({{ selected: false, error: 'matching option not found' }});
  el.value = opt.value;
  el.dispatchEvent(new Event('input', {{ bubbles: true, composed: true }}));
  el.dispatchEvent(new Event('change', {{ bubbles: true, composed: true }}));
  return JSON.stringify({{ selected: true, value: opt.value, label: (opt.textContent || '').trim() }});
}})()"#
        )
    }

    /// Generates main-frame JS for `browser_scroll`.
    pub fn scroll_script(
        direction: Option<&str>,
        dx: Option<f64>,
        dy: Option<f64>,
        selector: Option<&str>,
    ) -> String {
        let dir_js = js_opt_str(direction);
        let horiz_js = js_opt_f64(dx);
        let vert_js = js_opt_f64(dy);
        let sel_js = js_opt_str(selector);
        format!(
            r"(function() {{
  const direction = {dir_js};
  const dx = {horiz_js};
  const dy = {vert_js};
  const selector = {sel_js};
  const target = selector ? document.querySelector(selector) : window;
  if (!target) return JSON.stringify({{ scrolled: false, error: 'scroll target not found' }});
  if (direction === 'top') {{
    if (target === window) window.scrollTo(0, 0);
    else target.scrollTop = 0;
  }} else if (direction === 'bottom') {{
    if (target === window) window.scrollTo(0, document.documentElement.scrollHeight);
    else target.scrollTop = target.scrollHeight;
  }} else if (direction === 'down') {{
    target.scrollBy(0, 500);
  }} else if (direction === 'up') {{
    target.scrollBy(0, -500);
  }} else {{
    target.scrollBy(dx || 0, dy || 0);
  }}
  const x = target === window ? window.scrollX : target.scrollLeft;
  const y = target === window ? window.scrollY : target.scrollTop;
  return JSON.stringify({{ scrolled: true, x: Math.round(x), y: Math.round(y) }});
}})()"
        )
    }

    /// Generates main-frame JS for polling `browser_wait_for`.
    pub fn wait_check_script(selector: Option<&str>, text: Option<&str>) -> String {
        let sel_js = js_opt_str(selector);
        let text_js = js_opt_str(text);
        format!(
            r"(function() {{
  const selector = {sel_js};
  const text = {text_js};
  let matched = false;
  if (selector) {{
    matched = document.querySelector(selector) !== null;
  }} else if (text) {{
    const bodyText = document.body ? (document.body.innerText || '') : '';
    matched = bodyText.includes(text);
  }}
  return JSON.stringify({{ matched }});
}})()"
        )
    }
}

/// Validates that an HTTP `Host` header targets only loopback (`localhost`, `127.0.0.1`, `[::1]`).
pub fn is_allowed_host_header(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
    }
    let (name, port) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed.as_str(), None),
    };
    if !matches!(name, "localhost" | "127.0.0.1") {
        return false;
    }
    port.is_none_or(|p| p.parse::<u16>().is_ok())
}

fn screenshot_temp_root() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/tmp")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir()
    }
}

/// Validates that `raw` is a safe `.png` file path directly under `/tmp/` (or `%TEMP%` on Windows) without traversal or symlinks.
pub fn validate_screenshot_output_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("screenshot output_path must be a non-empty path without NUL bytes".into());
    }
    if trimmed.ends_with('/') || trimmed.ends_with('\\') {
        return Err("screenshot output_path must be a .png file, not a directory".into());
    }
    let tmp_root = screenshot_temp_root();
    let path = PathBuf::from(trimmed);
    if !path.starts_with(&tmp_root) {
        return Err("screenshot output_path must be under the system temp directory".into());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("screenshot output_path must not contain '..'".into());
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "screenshot output_path must include a filename".to_owned())?;
    if file_name == ".png" || path.extension().and_then(|e| e.to_str()) != Some("png") {
        return Err("screenshot output_path must end with .png".into());
    }

    let canonical_tmp =
        fs::canonicalize(&tmp_root).map_err(|err| format!("failed to resolve temp root: {err}"))?;
    let parent = path
        .parent()
        .ok_or_else(|| "screenshot output_path has no parent directory".to_owned())?;
    if parent != tmp_root {
        let mut cursor = tmp_root.clone();
        let rel = parent.strip_prefix(&tmp_root).map_err(|_| {
            "screenshot output_path must be under the system temp directory".to_owned()
        })?;
        for comp in rel.components() {
            cursor.push(comp);
            let meta = fs::symlink_metadata(&cursor)
                .map_err(|err| format!("screenshot parent directory not accessible: {err}"))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("screenshot parent directory must not be a symlink".into());
            }
        }
    }
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|err| format!("screenshot parent directory does not exist: {err}"))?;
    if !canonical_parent.starts_with(&canonical_tmp) {
        return Err("screenshot output_path escapes temp directory".into());
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err("screenshot output_path must not be a symlink or directory".into());
    }

    Ok(canonical_parent.join(file_name))
}

/// Selects the negotiated MCP protocol version for `initialize`.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|req| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&ver| ver == req)
        })
        .unwrap_or(DEFAULT_PROTOCOL_VERSION)
}

fn tool_schema(properties: &Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

fn ws_id_prop() -> Value {
    json!({
        "type": "string",
        "description": "Optional Workspace UUID (defaults to the active MCP-allowed workspace)"
    })
}

/// Returns the JSON Schema definitions for all supported Starstream MCP tools.
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "workspace_list",
            "description": "List all MCP-allowed browser workspaces and the active workspace.",
            "inputSchema": tool_schema(&json!({}), &[])
        }),
        json!({
            "name": "workspace_select",
            "description": "Select an MCP-allowed workspace by UUID or exact name.",
            "inputSchema": tool_schema(&json!({
                "workspace": { "type": "string", "description": "Workspace UUID or name" }
            }), &["workspace"])
        }),
        json!({
            "name": "workspace_create",
            "description": "Create and select a new isolated browser workspace (MCP-allowed).",
            "inputSchema": tool_schema(&json!({
                "name": { "type": "string", "description": "Workspace display name" },
                "preferred_vault_folder": { "type": "string", "description": "Optional preferred Bitwarden folder name" }
            }), &["name"])
        }),
        json!({
            "name": "browser_tab_list",
            "description": "List open tabs in the target MCP-allowed workspace.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_tab_new",
            "description": "Open a new tab in the target workspace, optionally navigating to a URL.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "url": { "type": "string", "description": "Optional initial URL" }
            }), &[])
        }),
        json!({
            "name": "browser_tab_switch",
            "description": "Switch the active tab in the target workspace.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "tab_id": { "type": "string", "description": "Target tab UUID" }
            }), &["tab_id"])
        }),
        json!({
            "name": "browser_tab_close",
            "description": "Close a tab in the target workspace.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "tab_id": { "type": "string", "description": "Target tab UUID" }
            }), &["tab_id"])
        }),
        json!({
            "name": "browser_navigate",
            "description": "Navigate the active tab to a URL.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "url": { "type": "string", "description": "Destination URL" },
                "wait_until": { "type": "string", "enum": ["load", "domcontentloaded", "commit"] }
            }), &["url"])
        }),
        json!({
            "name": "browser_back",
            "description": "Navigate back in the active tab history.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_forward",
            "description": "Navigate forward in the active tab history.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_reload",
            "description": "Reload the active tab.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_clean_url",
            "description": "Apply URL query cleaning rules to a URL or the active tab URL.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "url": { "type": "string", "description": "Optional URL (defaults to active tab URL)" }
            }), &[])
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture page title, URL, visible text excerpt, and interactive element refs.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_markdown",
            "description": "Extract the active page content as Markdown.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_screenshot",
            "description": "Capture a PNG screenshot of the active tab, optionally saving under /tmp/.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "output_path": { "type": "string", "description": "Optional /tmp/*.png file path" }
            }), &[])
        }),
        json!({
            "name": "browser_evaluate",
            "description": "Evaluate a JavaScript expression in the active main frame with password redaction.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "expression": { "type": "string", "description": "JavaScript expression to evaluate" }
            }), &["expression"])
        }),
        json!({
            "name": "browser_click",
            "description": "Click an element by snapshot ref, CSS selector, or viewport coordinates.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "ref": { "type": "string", "description": "Snapshot element ref (e.g. e1)" },
                "selector": { "type": "string", "description": "CSS selector" },
                "x": { "type": "number", "description": "Viewport X coordinate" },
                "y": { "type": "number", "description": "Viewport Y coordinate" }
            }), &[])
        }),
        json!({
            "name": "browser_fill",
            "description": "Fill an input or textarea element using controlled-input events.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "ref": { "type": "string", "description": "Snapshot element ref" },
                "selector": { "type": "string", "description": "CSS selector" },
                "value": { "type": "string", "description": "Value to set" }
            }), &["value"])
        }),
        json!({
            "name": "browser_type",
            "description": "Type text into a target or active element, optionally submitting.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "ref": { "type": "string", "description": "Snapshot element ref" },
                "selector": { "type": "string", "description": "CSS selector" },
                "text": { "type": "string", "description": "Text to type" },
                "submit": { "type": "boolean", "description": "Press Enter / submit form after typing" }
            }), &["text"])
        }),
        json!({
            "name": "browser_press_key",
            "description": "Send a keyboard key event to the active element.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "key": { "type": "string", "description": "DOM key name (e.g. Enter, Escape, Tab, ArrowDown)" }
            }), &["key"])
        }),
        json!({
            "name": "browser_select_option",
            "description": "Select an option in a <select> element by value or visible label.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "ref": { "type": "string", "description": "Snapshot element ref" },
                "selector": { "type": "string", "description": "CSS selector" },
                "value": { "type": "string", "description": "Option value attribute" },
                "label": { "type": "string", "description": "Option visible text" }
            }), &[])
        }),
        json!({
            "name": "browser_scroll",
            "description": "Scroll the page or a matching container element.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "direction": { "type": "string", "enum": ["down", "up", "top", "bottom"] },
                "dx": { "type": "number" },
                "dy": { "type": "number" },
                "selector": { "type": "string" }
            }), &[])
        }),
        json!({
            "name": "browser_wait_for",
            "description": "Wait until a CSS selector or visible text appears on the page.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "selector": { "type": "string" },
                "text": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000 }
            }), &[])
        }),
        json!({
            "name": "browser_vault_status",
            "description": "Check Bitwarden unlock status and MCP-allowed vault folder names.",
            "inputSchema": tool_schema(&json!({}), &[])
        }),
        json!({
            "name": "browser_list_login_candidates",
            "description": "List non-secret Bitwarden login candidates for the active HTTP(S) page within MCP-allowed folders.",
            "inputSchema": tool_schema(&json!({ "workspace_id": ws_id_prop() }), &[])
        }),
        json!({
            "name": "browser_autofill_login",
            "description": "Autofill verified Bitwarden credentials from an MCP-allowed folder without returning secret values.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "cipher_id": { "type": "string", "description": "Optional specific cipher_id from browser_list_login_candidates" }
            }), &[])
        }),
        json!({
            "name": "browser_request_remote_login",
            "description": "Start a remote login relay session via the configured sync server so a human can complete interactive login or 2FA in the target workspace.",
            "inputSchema": tool_schema(&json!({
                "workspace_id": ws_id_prop(),
                "reason": { "type": "string", "description": "Short reason shown to the human operator (e.g. 2FA or CAPTCHA required)" }
            }), &[])
        }),
        json!({
            "name": "browser_remote_login_status",
            "description": "Inspect the current state of a remote login relay session by session_id or latest session for a workspace.",
            "inputSchema": tool_schema(&json!({
                "session_id": { "type": "string", "description": "Optional remote login session ID" },
                "workspace_id": ws_id_prop()
            }), &[])
        }),
        json!({
            "name": "browser_wait_remote_login",
            "description": "Wait until a remote login relay session reaches completed, cancelled, or expired status (or timeout_ms elapses without cancelling).",
            "inputSchema": tool_schema(&json!({
                "session_id": { "type": "string", "description": "Remote login session ID" },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 600_000, "description": "Wait timeout in milliseconds (default 120000)" }
            }), &["session_id"])
        }),
        json!({
            "name": "browser_cancel_remote_login",
            "description": "Cancel an active remote login relay session and stop frame/input relaying.",
            "inputSchema": tool_schema(&json!({
                "session_id": { "type": "string", "description": "Remote login session ID" }
            }), &["session_id"])
        }),
    ]
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, McpBackendError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpBackendError::InvalidArgument(format!(
            "'{key}' must be a string"
        ))),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpBackendError> {
    let val = opt_str(args, key)?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpBackendError::InvalidArgument(format!("'{key}' is required")))?;
    Ok(val)
}

fn opt_f64(args: &Value, key: &str) -> Result<Option<f64>, McpBackendError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| {
                McpBackendError::InvalidArgument(format!("'{key}' must be a finite number"))
            }),
        Some(_) => Err(McpBackendError::InvalidArgument(format!(
            "'{key}' must be a number"
        ))),
    }
}

fn opt_bool(args: &Value, key: &str) -> Result<bool, McpBackendError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(McpBackendError::InvalidArgument(format!(
            "'{key}' must be a boolean"
        ))),
    }
}

fn opt_u64(args: &Value, key: &str) -> Result<Option<u64>, McpBackendError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            McpBackendError::InvalidArgument(format!("'{key}' must be a non-negative integer"))
        }),
        Some(_) => Err(McpBackendError::InvalidArgument(format!(
            "'{key}' must be an integer"
        ))),
    }
}

fn opt_workspace_id(args: &Value) -> Result<Option<Uuid>, McpBackendError> {
    let Some(raw) = opt_str(args, "workspace_id")? else {
        return Ok(None);
    };
    Uuid::parse_str(raw.trim())
        .map(Some)
        .map_err(|_| McpBackendError::InvalidArgument(format!("invalid workspace_id UUID: {raw}")))
}

fn req_tab_id(args: &Value) -> Result<TabId, McpBackendError> {
    let raw = req_str(args, "tab_id")?;
    Uuid::parse_str(raw)
        .map(TabId)
        .map_err(|_| McpBackendError::InvalidArgument(format!("invalid tab_id UUID: {raw}")))
}

fn ok_tool_result(structured: &Value) -> Value {
    let text = serde_json::to_string(structured).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": false
    })
}

fn err_tool_result(message: &str) -> Value {
    let structured = json!({ "error": message });
    json!({
        "content": [{ "type": "text", "text": message }],
        "structuredContent": structured,
        "isError": true
    })
}

fn eval_json_tool(
    backend: &dyn McpBrowserBackend,
    workspace_id: Option<Uuid>,
    script: &str,
) -> Result<Value, McpBackendError> {
    let raw = backend.eval_page_js(workspace_id, script)?;
    let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
    Ok(ok_tool_result(&parsed))
}

fn handle_screenshot_tool(
    backend: &dyn McpBrowserBackend,
    workspace_id: Option<Uuid>,
    args: &Value,
) -> Result<Value, McpBackendError> {
    let output_path = opt_str(args, "output_path")?
        .map(validate_screenshot_output_path)
        .transpose()
        .map_err(McpBackendError::InvalidArgument)?;

    let png_bytes = backend.capture_screenshot_png(workspace_id)?;
    let (width, height) = parse_png_dimensions(&png_bytes).map_err(McpBackendError::Screenshot)?;

    let saved_path = if let Some(path) = output_path {
        fs::write(&path, &png_bytes)
            .map_err(|err| McpBackendError::Screenshot(format!("failed to write PNG: {err}")))?;
        Some(path.display().to_string())
    } else {
        None
    };

    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    let structured = json!({
        "width": width,
        "height": height,
        "mime_type": "image/png",
        "byte_len": png_bytes.len(),
        "output_path": saved_path
    });
    let summary = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_owned());
    Ok(json!({
        "content": [
            { "type": "text", "text": summary },
            { "type": "image", "data": b64, "mimeType": "image/png" }
        ],
        "structuredContent": structured,
        "isError": false
    }))
}

fn handle_wait_for_tool(
    backend: &dyn McpBrowserBackend,
    workspace_id: Option<Uuid>,
    args: &Value,
) -> Result<Value, McpBackendError> {
    let selector = opt_str(args, "selector")?;
    let text = opt_str(args, "text")?;
    if selector.is_none() && text.is_none() {
        return Err(McpBackendError::InvalidArgument(
            "browser_wait_for requires 'selector' or 'text'".into(),
        ));
    }
    let timeout_ms = opt_u64(args, "timeout_ms")?
        .unwrap_or(DEFAULT_WAIT_TIMEOUT_MS)
        .clamp(1, MAX_WAIT_TIMEOUT_MS);
    let script = js::wait_check_script(selector, text);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    loop {
        let raw = backend.eval_page_js(workspace_id, &script)?;
        let matched = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v.get("matched").and_then(Value::as_bool))
            .unwrap_or(false);
        if matched {
            return Ok(ok_tool_result(&json!({
                "matched": true,
                "selector": selector,
                "text": text
            })));
        }
        if Instant::now() >= deadline {
            return Err(McpBackendError::Timeout(format!(
                "condition not met within {timeout_ms}ms"
            )));
        }
        thread::sleep(Duration::from_millis(WAIT_POLL_INTERVAL_MS));
    }
}

fn dispatch_tool_call(
    backend: &dyn McpBrowserBackend,
    name: &str,
    args: &Value,
) -> Result<Value, McpBackendError> {
    let ws_id = opt_workspace_id(args)?;
    match name {
        "workspace_list" => Ok(ok_tool_result(&json!(backend.workspace_list()?))),
        "workspace_select" => Ok(ok_tool_result(&json!(
            backend.workspace_select(req_str(args, "workspace")?)?
        ))),
        "workspace_create" => Ok(ok_tool_result(&json!(backend.workspace_create(
            req_str(args, "name")?,
            opt_str(args, "preferred_vault_folder")?.map(str::to_owned),
        )?))),
        "browser_tab_list" => Ok(ok_tool_result(&json!(backend.tab_list(ws_id)?))),
        "browser_tab_new" => Ok(ok_tool_result(&json!(
            backend.tab_new(ws_id, opt_str(args, "url")?)?
        ))),
        "browser_tab_switch" => Ok(ok_tool_result(&json!(
            backend.tab_switch(ws_id, req_tab_id(args)?)?
        ))),
        "browser_tab_close" => Ok(ok_tool_result(&json!(
            backend.tab_close(ws_id, req_tab_id(args)?)?
        ))),
        "browser_navigate" => Ok(ok_tool_result(&json!(backend.navigate(
            ws_id,
            req_str(args, "url")?,
            opt_str(args, "wait_until")?,
        )?))),
        "browser_back" => Ok(ok_tool_result(&json!(backend.go_back(ws_id)?))),
        "browser_forward" => Ok(ok_tool_result(&json!(backend.go_forward(ws_id)?))),
        "browser_reload" => Ok(ok_tool_result(&json!(backend.reload(ws_id)?))),
        "browser_clean_url" => Ok(ok_tool_result(&json!(
            backend.clean_url(ws_id, opt_str(args, "url")?)?
        ))),
        "browser_snapshot" => eval_json_tool(backend, ws_id, &js::snapshot_script()),
        "browser_markdown" => eval_json_tool(backend, ws_id, &js::markdown_script()),
        "browser_screenshot" => handle_screenshot_tool(backend, ws_id, args),
        "browser_evaluate" => {
            let expr = req_str(args, "expression")?;
            eval_json_tool(backend, ws_id, &js::evaluate_script(expr))
        }
        "browser_click"
        | "browser_fill"
        | "browser_type"
        | "browser_press_key"
        | "browser_select_option"
        | "browser_scroll" => dispatch_dom_input_tool(backend, name, ws_id, args),
        "browser_wait_for" => handle_wait_for_tool(backend, ws_id, args),
        "browser_vault_status" => Ok(ok_tool_result(&json!(backend.vault_status()?))),
        "browser_list_login_candidates" => {
            let candidates = backend.list_login_candidates(ws_id)?;
            Ok(ok_tool_result(&json!({ "candidates": candidates })))
        }
        "browser_autofill_login" => Ok(ok_tool_result(&json!(
            backend.autofill_login(ws_id, opt_str(args, "cipher_id")?)?
        ))),
        "browser_request_remote_login" => Ok(ok_tool_result(&json!(
            backend.request_remote_login(ws_id, opt_str(args, "reason")?)?
        ))),
        "browser_remote_login_status" => Ok(ok_tool_result(&json!(
            backend.remote_login_status(opt_str(args, "session_id")?, ws_id)?
        ))),
        "browser_wait_remote_login" => {
            let sid = req_str(args, "session_id")?;
            let timeout_ms = opt_u64(args, "timeout_ms")?
                .unwrap_or(DEFAULT_REMOTE_LOGIN_WAIT_TIMEOUT_MS)
                .clamp(
                    MIN_REMOTE_LOGIN_WAIT_TIMEOUT_MS,
                    MAX_REMOTE_LOGIN_WAIT_TIMEOUT_MS,
                );
            Ok(ok_tool_result(&json!(
                backend.wait_remote_login(sid, timeout_ms)?
            )))
        }
        "browser_cancel_remote_login" => {
            let sid = req_str(args, "session_id")?;
            Ok(ok_tool_result(&json!(backend.cancel_remote_login(sid)?)))
        }
        _ => Err(McpBackendError::InvalidArgument(format!(
            "unknown tool: {name}"
        ))),
    }
}

fn dispatch_dom_input_tool(
    backend: &dyn McpBrowserBackend,
    name: &str,
    ws_id: Option<Uuid>,
    args: &Value,
) -> Result<Value, McpBackendError> {
    let script = match name {
        "browser_click" => {
            let target_ref = opt_str(args, "ref")?;
            let selector = opt_str(args, "selector")?;
            let x = opt_f64(args, "x")?;
            let y = opt_f64(args, "y")?;
            if target_ref.is_none() && selector.is_none() && (x.is_none() || y.is_none()) {
                return Err(McpBackendError::InvalidArgument(
                    "browser_click requires 'ref', 'selector', or both 'x' and 'y'".into(),
                ));
            }
            js::click_script(target_ref, selector, x, y)
        }
        "browser_fill" => {
            let target_ref = opt_str(args, "ref")?;
            let selector = opt_str(args, "selector")?;
            if target_ref.is_none() && selector.is_none() {
                return Err(McpBackendError::InvalidArgument(
                    "browser_fill requires 'ref' or 'selector'".into(),
                ));
            }
            let value = opt_str(args, "value")?
                .ok_or_else(|| McpBackendError::InvalidArgument("'value' is required".into()))?;
            js::fill_script(target_ref, selector, value)
        }
        "browser_type" => {
            let text = opt_str(args, "text")?
                .ok_or_else(|| McpBackendError::InvalidArgument("'text' is required".into()))?;
            js::type_script(
                opt_str(args, "ref")?,
                opt_str(args, "selector")?,
                text,
                opt_bool(args, "submit")?,
            )
        }
        "browser_press_key" => js::press_key_script(req_str(args, "key")?),
        "browser_select_option" => {
            let target_ref = opt_str(args, "ref")?;
            let selector = opt_str(args, "selector")?;
            let value = opt_str(args, "value")?;
            let label = opt_str(args, "label")?;
            if target_ref.is_none() && selector.is_none() {
                return Err(McpBackendError::InvalidArgument(
                    "browser_select_option requires 'ref' or 'selector'".into(),
                ));
            }
            if value.is_none() && label.is_none() {
                return Err(McpBackendError::InvalidArgument(
                    "browser_select_option requires 'value' or 'label'".into(),
                ));
            }
            js::select_option_script(target_ref, selector, value, label)
        }
        "browser_scroll" => js::scroll_script(
            opt_str(args, "direction")?,
            opt_f64(args, "dx")?,
            opt_f64(args, "dy")?,
            opt_str(args, "selector")?,
        ),
        _ => {
            return Err(McpBackendError::InvalidArgument(format!(
                "unknown DOM tool: {name}"
            )));
        }
    };
    eval_json_tool(backend, ws_id, &script)
}

fn jsonrpc_ok(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

/// Processes a single JSON-RPC 2.0 message, returning `(response_value, optional_new_session_id)`.
///
/// Notifications (messages without `"id"`) return `(None, None)` so HTTP callers respond `202 Accepted`.
pub fn handle_jsonrpc_message(
    backend: &dyn McpBrowserBackend,
    msg: &Value,
) -> (Option<Value>, Option<String>) {
    let Some(obj) = msg.as_object() else {
        return (
            Some(jsonrpc_err(&Value::Null, -32600, "Invalid Request")),
            None,
        );
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return (
            Some(jsonrpc_err(
                id.as_ref().unwrap_or(&Value::Null),
                -32600,
                "Missing JSON-RPC method",
            )),
            None,
        );
    };
    let Some(req_id) = id else {
        // Notification without `id`: acknowledged with HTTP 202 Accepted.
        return (None, None);
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    match method {
        "initialize" => {
            let negotiated =
                negotiate_protocol_version(params.get("protocolVersion").and_then(Value::as_str));
            let session_id = Uuid::new_v4().to_string();
            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "starstream-browser",
                    "version": crate::version()
                }
            });
            (Some(jsonrpc_ok(&req_id, &result)), Some(session_id))
        }
        "ping" => (Some(jsonrpc_ok(&req_id, &json!({}))), None),
        "tools/list" => (
            Some(jsonrpc_ok(
                &req_id,
                &json!({ "tools": mcp_tool_definitions() }),
            )),
            None,
        ),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return (
                    Some(jsonrpc_err(&req_id, -32602, "tools/call requires 'name'")),
                    None,
                );
            };
            let tool_args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !tool_args.is_object() {
                return (
                    Some(jsonrpc_err(
                        &req_id,
                        -32602,
                        "tools/call 'arguments' must be an object",
                    )),
                    None,
                );
            }
            let result = match dispatch_tool_call(backend, tool_name, &tool_args) {
                Ok(val) => val,
                Err(err) => err_tool_result(&err.to_string()),
            };
            (Some(jsonrpc_ok(&req_id, &result)), None)
        }
        _ => (
            Some(jsonrpc_err(
                &req_id,
                -32601,
                &format!("Method not found: {method}"),
            )),
            None,
        ),
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<Option<ParsedHttpRequest>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next().map(str::to_owned) else {
        return Ok(None);
    };
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(p, _)| p)
        .to_owned();

    let mut headers = HashMap::new();
    let mut total_header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        total_header_bytes += n;
        if total_header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed limit",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body exceeds limit",
        ));
    }
    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Content-Type", "application/json"));
    headers.extend_from_slice(extra_headers);
    write_http_response(stream, status, reason, &headers, &bytes)
}

fn handle_http_connection(
    mut stream: TcpStream,
    backend: &Arc<dyn McpBrowserBackend>,
    closed_sessions: &Arc<Mutex<HashSet<String>>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(Some(req)) = read_http_request(&mut stream) else {
        return;
    };

    // CSRF & DNS rebinding protection: reject browser Origin headers and non-loopback Host headers.
    if req.headers.contains_key("origin") {
        let _ = write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            &json!({ "error": "Origin header is not allowed on local MCP server" }),
        );
        return;
    }
    match req.headers.get("host") {
        Some(host) if is_allowed_host_header(host) => {}
        _ => {
            let _ = write_json_response(
                &mut stream,
                403,
                "Forbidden",
                &[],
                &json!({ "error": "Host header must be loopback (localhost, 127.0.0.1, or [::1])" }),
            );
            return;
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") => {
            let vault_unlocked = backend.vault_status().is_ok_and(|s| s.unlocked);
            let active_workspace_id = backend
                .workspace_list()
                .ok()
                .and_then(|list| list.active_workspace_id);
            let _ = write_json_response(
                &mut stream,
                200,
                "OK",
                &[],
                &json!({
                    "ok": true,
                    "name": "starstream-browser",
                    "version": crate::version(),
                    "platform": std::env::consts::OS,
                    "vault_unlocked": vault_unlocked,
                    "active_workspace_id": active_workspace_id
                }),
            );
        }
        ("GET", "/mcp") => {
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "POST, DELETE")],
                b"",
            );
        }
        ("DELETE", "/mcp") => {
            if let Some(session_id) = req.headers.get("mcp-session-id")
                && let Ok(mut guard) = closed_sessions.lock()
            {
                guard.insert(session_id.clone());
            }
            let _ = write_json_response(&mut stream, 200, "OK", &[], &json!({ "ok": true }));
        }
        ("POST", "/mcp") => {
            handle_mcp_post(&mut stream, &req, backend.as_ref(), closed_sessions);
        }
        _ => {
            let _ = write_json_response(
                &mut stream,
                404,
                "Not Found",
                &[],
                &json!({ "error": "Not Found" }),
            );
        }
    }
}

fn handle_mcp_post(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    backend: &dyn McpBrowserBackend,
    closed_sessions: &Arc<Mutex<HashSet<String>>>,
) {
    if let Some(session_id) = req.headers.get("mcp-session-id")
        && closed_sessions
            .lock()
            .is_ok_and(|guard| guard.contains(session_id))
    {
        let _ = write_json_response(
            stream,
            404,
            "Not Found",
            &[],
            &json!({ "error": "MCP session has been closed" }),
        );
        return;
    }

    let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &[],
            &jsonrpc_err(&Value::Null, -32700, "Parse error"),
        );
        return;
    };

    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &[],
                &jsonrpc_err(&Value::Null, -32600, "Empty batch"),
            );
            return;
        }
        let mut responses = Vec::new();
        let mut new_session: Option<String> = None;
        for item in batch {
            let (resp, sid) = handle_jsonrpc_message(backend, item);
            if sid.is_some() {
                new_session = sid;
            }
            if let Some(val) = resp {
                responses.push(val);
            }
        }
        if responses.is_empty() {
            let _ = write_http_response(stream, 202, "Accepted", &[], b"");
        } else {
            let extra: Vec<(&str, &str)> = new_session
                .as_deref()
                .map_or_default(|s| vec![("mcp-session-id", s)]);
            let _ = write_json_response(stream, 200, "OK", &extra, &Value::Array(responses));
        }
        return;
    }

    let (response, new_session) = handle_jsonrpc_message(backend, &parsed);
    match response {
        None => {
            let _ = write_http_response(stream, 202, "Accepted", &[], b"");
        }
        Some(val) => {
            let extra: Vec<(&str, &str)> = new_session
                .as_deref()
                .map_or_default(|s| vec![("mcp-session-id", s)]);
            let _ = write_json_response(stream, 200, "OK", &extra, &val);
        }
    }
}

/// Embedded Streamable HTTP MCP server bound to a local loopback `SocketAddr`.
pub struct McpHttpServer {
    local_addr: SocketAddr,
    shutdown_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl McpHttpServer {
    pub fn start(
        addr: SocketAddr,
        backend: Arc<dyn McpBrowserBackend>,
    ) -> Result<Self, McpServerError> {
        let listener = TcpListener::bind(addr).map_err(McpServerError::Bind)?;
        let local_addr = listener.local_addr().map_err(McpServerError::Bind)?;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let closed_sessions = Arc::new(Mutex::new(HashSet::new()));

        let thread_shutdown = Arc::clone(&shutdown_flag);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else {
                    if thread_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                };
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let conn_backend = Arc::clone(&backend);
                let conn_sessions = Arc::clone(&closed_sessions);
                thread::spawn(move || {
                    handle_http_connection(stream, &conn_backend, &conn_sessions);
                });
            }
        });

        Ok(Self {
            local_addr,
            shutdown_flag,
            handle: Some(handle),
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for McpHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Runs the `starstream-browser mcp` JSON-RPC stdio bridge against `url`.
pub fn run_stdio_bridge(url: &str) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_stdio_bridge_with_io(url, stdin.lock(), stdout.lock())
}

/// Testable core loop for the stdio-to-Streamable-HTTP MCP bridge.
pub fn run_stdio_bridge_with_io<R: BufRead, W: Write>(
    url: &str,
    mut reader: R,
    mut writer: W,
) -> i32 {
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(620)))
        .build()
        .new_agent();
    let mut session_id: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let Ok(bytes_read) = reader.read_line(&mut line) else {
            return 1;
        };
        if bytes_read == 0 {
            return 0;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req_id = serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.get("id").cloned());

        let mut req = agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        if let Some(sid) = session_id.as_deref() {
            req = req.header("mcp-session-id", sid);
        }

        match req.send(trimmed.as_bytes()) {
            Ok(mut resp) => {
                if let Some(sid) = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                {
                    session_id = Some(sid);
                }
                let status = resp.status().as_u16();
                if status == 202 {
                    continue;
                }
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                let compact = if status == 200 {
                    serde_json::from_str::<Value>(&body)
                        .ok()
                        .and_then(|v| serde_json::to_string(&v).ok())
                        .unwrap_or_else(|| body.trim().to_owned())
                } else {
                    jsonrpc_err(
                        req_id.as_ref().unwrap_or(&Value::Null),
                        -32000,
                        &format!("MCP HTTP server returned status {status}: {}", body.trim()),
                    )
                    .to_string()
                };
                if !compact.is_empty()
                    && (writeln!(writer, "{compact}").is_err() || writer.flush().is_err())
                {
                    return 1;
                }
            }
            Err(err) => {
                if let Some(id) = req_id {
                    let err_payload = jsonrpc_err(
                        &id,
                        -32000,
                        &format!("failed to reach local Starstream MCP server at {url}: {err}"),
                    )
                    .to_string();
                    if writeln!(writer, "{err_payload}").is_err() || writer.flush().is_err() {
                        return 1;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zeroize::Zeroizing;

    use crate::{
        autofill::prepare_autofill_for_webview,
        url_clean::{clean_url, default_url_clean_rules},
        vaultwarden::{
            KdfConfig, SymmetricKey, SyncCipher, SyncFolder, SyncLogin, SyncPayload, SyncProfile,
            SyncUri, VaultwardenVault, derive_master_key, encrypt_type2, stretch_master_key,
        },
        workspace::WorkspaceRegistry,
    };

    const AI_PASSWORD: &str = "Ai-Vault-P@ssw0rd-9911!";
    const PERSONAL_PASSWORD: &str = "Personal-Bank-Secret-7722!";
    const UNCAT_PASSWORD: &str = "Uncategorized-Secret-8833!";
    const SHARED_TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const TOTP_TIMESTAMP_SECS: u64 = 59;
    const EXPECTED_TOTP_CODE: &str = "287082";

    fn build_valid_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().expect("png header");
            let data = vec![0x42_u8; (width * height * 4) as usize];
            writer.write_image_data(&data).expect("png pixels");
        }
        out
    }

    struct TestCipherSpec<'a> {
        id: &'a str,
        folder_id: Option<&'a str>,
        name: &'a str,
        username: &'a str,
        password: &'a str,
        iv_base: u8,
    }

    fn make_encrypted_cipher(
        spec: &TestCipherSpec<'_>,
        totp_uri: &str,
        user_key: &SymmetricKey,
    ) -> SyncCipher {
        let enc = |text: &str, iv: u8| {
            encrypt_type2(text.as_bytes(), &[iv; 16], user_key).expect("encrypt field")
        };
        SyncCipher {
            id: spec.id.into(),
            cipher_type: 1,
            folder_id: spec.folder_id.map(str::to_owned),
            name: Some(enc(spec.name, spec.iv_base)),
            key: None,
            organization_id: None,
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(enc(spec.username, spec.iv_base + 1)),
                password: Some(enc(spec.password, spec.iv_base + 2)),
                totp: Some(enc(totp_uri, spec.iv_base + 3)),
                uris: Some(vec![SyncUri {
                    uri: Some(enc("https://app.example.com/login", spec.iv_base + 4)),
                    match_mode: None,
                }]),
            }),
        }
    }

    fn build_unlocked_test_vault() -> VaultwardenVault {
        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 1_000 };
        let email = "tester@example.com";
        let master_pw = "vault-master-test-pw";
        let master_key = derive_master_key(master_pw, email, kdf).expect("derive master key");
        let stretched = stretch_master_key(&master_key);
        let user_key = SymmetricKey::aes256_cbc_hmac([0x11; 32], [0x22; 32]);
        let enc_user_key =
            encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched).expect("enc key");
        let totp_uri =
            format!("otpauth://totp/App:user?secret={SHARED_TOTP_SECRET}&digits=6&period=30");

        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("user-1".into()),
                email: email.into(),
                key: Some(enc_user_key),
                private_key: None,
                account_keys: None,
                organizations: Vec::new(),
                kdf: Some(0),
                kdf_iterations: Some(1_000),
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders: vec![
                SyncFolder {
                    id: "folder-ai".into(),
                    name: Some(encrypt_type2(b"AI", &[0x02; 16], &user_key).expect("enc AI")),
                },
                SyncFolder {
                    id: "folder-personal".into(),
                    name: Some(
                        encrypt_type2(b"Personal", &[0x03; 16], &user_key).expect("enc Personal"),
                    ),
                },
            ],
            ciphers: vec![
                make_encrypted_cipher(
                    &TestCipherSpec {
                        id: "cipher-ai",
                        folder_id: Some("folder-ai"),
                        name: "AI Service Login",
                        username: "ai-bot@example.com",
                        password: AI_PASSWORD,
                        iv_base: 0x10,
                    },
                    &totp_uri,
                    &user_key,
                ),
                make_encrypted_cipher(
                    &TestCipherSpec {
                        id: "cipher-personal",
                        folder_id: Some("folder-personal"),
                        name: "Personal Login",
                        username: "me@example.com",
                        password: PERSONAL_PASSWORD,
                        iv_base: 0x20,
                    },
                    &totp_uri,
                    &user_key,
                ),
                make_encrypted_cipher(
                    &TestCipherSpec {
                        id: "cipher-none",
                        folder_id: None,
                        name: "Uncategorized Login",
                        username: "anon@example.com",
                        password: UNCAT_PASSWORD,
                        iv_base: 0x30,
                    },
                    &totp_uri,
                    &user_key,
                ),
            ],
        };

        let mut vault = VaultwardenVault::new();
        vault
            .unlock_from_sync_payload(
                "https://vault.bitwarden.com",
                &payload,
                None,
                Zeroizing::new(master_pw.into()),
                kdf,
            )
            .expect("unlock test vault");
        vault
    }

    struct MockState {
        registry: WorkspaceRegistry,
        active_workspace_id: Uuid,
        private_workspace_id: Uuid,
        history: HashMap<TabId, (Vec<String>, usize)>,
        vault: VaultwardenVault,
        allowed_vault_folders: Vec<String>,
        wait_polls: u32,
        last_autofill_had_totp: bool,
    }

    struct MockMcpBackend {
        state: Mutex<MockState>,
    }

    impl MockMcpBackend {
        fn new() -> Self {
            let mut registry = WorkspaceRegistry::new();
            let active_workspace_id = registry.workspaces()[0].id();
            let active_tab_id = registry.workspaces()[0].active_tab_id();
            let ws_tabs = registry
                .workspace_mut(active_workspace_id)
                .expect("default workspace")
                .tabs_mut();
            ws_tabs
                .update_url(
                    active_tab_id,
                    "https://app.example.com/login?utm_source=test&id=42",
                )
                .expect("set initial url");
            ws_tabs
                .update_title(active_tab_id, "Login Page")
                .expect("set initial title");

            let private_workspace_id = registry
                .create_workspace("Private", Some("Personal".into()))
                .expect("create private workspace");
            registry
                .set_workspace_mcp_allowed(private_workspace_id, false)
                .expect("disable mcp on private workspace");

            let mut history = HashMap::new();
            history.insert(
                active_tab_id,
                (
                    vec!["https://app.example.com/login?utm_source=test&id=42".to_owned()],
                    0,
                ),
            );

            Self {
                state: Mutex::new(MockState {
                    registry,
                    active_workspace_id,
                    private_workspace_id,
                    history,
                    vault: build_unlocked_test_vault(),
                    allowed_vault_folders: vec!["AI".to_owned()],
                    wait_polls: 0,
                    last_autofill_had_totp: false,
                }),
            }
        }

        fn private_workspace_id(&self) -> Uuid {
            self.state.lock().expect("lock").private_workspace_id
        }

        fn resolve_allowed_workspace_id(
            state: &MockState,
            workspace_id: Option<Uuid>,
        ) -> Result<Uuid, McpBackendError> {
            let target = workspace_id.unwrap_or(state.active_workspace_id);
            let ws = state
                .registry
                .workspace(target)
                .ok_or_else(|| McpBackendError::WorkspaceNotFound(target.to_string()))?;
            if !ws.is_mcp_allowed() {
                return Err(McpBackendError::WorkspaceNotAllowed(ws.name().to_owned()));
            }
            Ok(target)
        }

        fn workspace_info(state: &MockState, id: Uuid) -> McpWorkspaceInfo {
            let ws = state.registry.workspace(id).expect("workspace exists");
            McpWorkspaceInfo {
                id: ws.id(),
                name: ws.name().to_owned(),
                preferred_vault_folder: ws.preferred_vault_folder().map(str::to_owned),
                tab_count: ws.virtual_tabs().len(),
                active_tab_id: ws.active_tab_id(),
                is_active: state.active_workspace_id == id,
            }
        }
    }

    impl McpBrowserBackend for MockMcpBackend {
        fn workspace_list(&self) -> Result<McpWorkspaceList, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let workspaces = state
                .registry
                .workspaces()
                .iter()
                .filter(|w| w.is_mcp_allowed())
                .map(|w| Self::workspace_info(&state, w.id()))
                .collect();
            Ok(McpWorkspaceList {
                active_workspace_id: Some(state.active_workspace_id),
                workspaces,
            })
        }

        fn workspace_select(
            &self,
            workspace_id_or_name: &str,
        ) -> Result<McpWorkspaceInfo, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let found = if let Ok(uuid) = Uuid::parse_str(workspace_id_or_name) {
                state
                    .registry
                    .workspace(uuid)
                    .map(crate::workspace::Workspace::id)
            } else {
                state
                    .registry
                    .workspaces()
                    .iter()
                    .find(|w| w.name() == workspace_id_or_name)
                    .map(crate::workspace::Workspace::id)
            };
            let id = found.ok_or_else(|| {
                McpBackendError::WorkspaceNotFound(workspace_id_or_name.to_owned())
            })?;
            let ws = state.registry.workspace(id).expect("workspace exists");
            if !ws.is_mcp_allowed() {
                return Err(McpBackendError::WorkspaceNotAllowed(ws.name().to_owned()));
            }
            state.active_workspace_id = id;
            Ok(Self::workspace_info(&state, id))
        }

        fn workspace_create(
            &self,
            name: &str,
            preferred_vault_folder: Option<String>,
        ) -> Result<McpWorkspaceInfo, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let id = state
                .registry
                .create_workspace(name, preferred_vault_folder)
                .map_err(|e| McpBackendError::InvalidArgument(e.to_string()))?;
            state.active_workspace_id = id;
            Ok(Self::workspace_info(&state, id))
        }

        fn tab_list(&self, workspace_id: Option<Uuid>) -> Result<McpTabList, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state.registry.workspace(ws_id).expect("workspace exists");
            let active = ws.active_tab_id();
            let tabs = ws
                .virtual_tabs()
                .iter()
                .map(|t| McpTabInfo {
                    id: t.id,
                    workspace_id: ws_id,
                    url: t.url.clone(),
                    title: t.title.clone(),
                    is_active: t.id == active,
                    pinned: t.pinned,
                })
                .collect();
            Ok(McpTabList {
                workspace_id: ws_id,
                active_tab_id: active,
                tabs,
            })
        }

        fn tab_new(
            &self,
            workspace_id: Option<Uuid>,
            url: Option<&str>,
        ) -> Result<McpTabInfo, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state
                .registry
                .workspace_mut(ws_id)
                .expect("workspace exists");
            let outcome = ws.tabs_mut().open_blank_tab();
            let target_url = url.unwrap_or("about:blank");
            if url.is_some() {
                ws.tabs_mut()
                    .update_url(outcome.active_tab_id, target_url)
                    .expect("set new tab url");
                ws.tabs_mut()
                    .update_title(outcome.active_tab_id, "New Page")
                    .expect("set new tab title");
            }
            let tab = ws
                .tabs()
                .tab(outcome.active_tab_id)
                .expect("new tab exists")
                .clone();
            state.history.insert(tab.id, (vec![tab.url.clone()], 0));
            Ok(McpTabInfo {
                id: tab.id,
                workspace_id: ws_id,
                url: tab.url,
                title: tab.title,
                is_active: true,
                pinned: tab.pinned,
            })
        }

        fn tab_switch(
            &self,
            workspace_id: Option<Uuid>,
            tab_id: TabId,
        ) -> Result<McpTabInfo, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state
                .registry
                .workspace_mut(ws_id)
                .expect("workspace exists");
            ws.tabs_mut()
                .select_tab(tab_id)
                .map_err(|_| McpBackendError::TabNotFound(tab_id.0.to_string()))?;
            let tab = ws.tabs().tab(tab_id).expect("tab exists");
            Ok(McpTabInfo {
                id: tab.id,
                workspace_id: ws_id,
                url: tab.url.clone(),
                title: tab.title.clone(),
                is_active: true,
                pinned: tab.pinned,
            })
        }

        fn tab_close(
            &self,
            workspace_id: Option<Uuid>,
            tab_id: TabId,
        ) -> Result<McpTabCloseResult, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state
                .registry
                .workspace_mut(ws_id)
                .expect("workspace exists");
            let outcome = ws
                .tabs_mut()
                .close_tab(tab_id)
                .map_err(|_| McpBackendError::TabNotFound(tab_id.0.to_string()))?;
            Ok(McpTabCloseResult {
                workspace_id: ws_id,
                closed_tab_id: tab_id,
                active_tab_id: outcome.active_tab_id,
                remaining_tabs: ws.virtual_tabs().len(),
            })
        }

        fn navigate(
            &self,
            workspace_id: Option<Uuid>,
            url: &str,
            _wait_until: Option<&str>,
        ) -> Result<McpPageSummary, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state
                .registry
                .workspace_mut(ws_id)
                .expect("workspace exists");
            let tab_id = ws.active_tab_id();
            ws.tabs_mut()
                .update_url(tab_id, url)
                .map_err(|e| McpBackendError::InvalidArgument(e.to_string()))?;
            ws.tabs_mut()
                .update_title(tab_id, "Navigated Page")
                .map_err(|e| McpBackendError::InvalidArgument(e.to_string()))?;
            let entry = state
                .history
                .entry(tab_id)
                .or_insert_with(|| (Vec::new(), 0));
            if !entry.0.is_empty() {
                entry.0.truncate(entry.1 + 1);
            }
            entry.0.push(url.to_owned());
            entry.1 = entry.0.len() - 1;
            Ok(McpPageSummary {
                workspace_id: ws_id,
                tab_id,
                url: url.to_owned(),
                title: "Navigated Page".to_owned(),
            })
        }

        fn go_back(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let tab_id = state.registry.workspace(ws_id).expect("ws").active_tab_id();
            let next_url = {
                let entry = state
                    .history
                    .entry(tab_id)
                    .or_insert_with(|| (vec!["about:blank".to_owned()], 0));
                if entry.1 > 0 {
                    entry.1 -= 1;
                }
                entry.0[entry.1].clone()
            };
            let tabs = state.registry.workspace_mut(ws_id).expect("ws").tabs_mut();
            tabs.update_url(tab_id, &next_url).expect("back url");
            tabs.update_title(tab_id, "Back Page").expect("back title");
            Ok(McpPageSummary {
                workspace_id: ws_id,
                tab_id,
                url: next_url,
                title: "Back Page".to_owned(),
            })
        }

        fn go_forward(
            &self,
            workspace_id: Option<Uuid>,
        ) -> Result<McpPageSummary, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let tab_id = state.registry.workspace(ws_id).expect("ws").active_tab_id();
            let next_url = {
                let entry = state
                    .history
                    .entry(tab_id)
                    .or_insert_with(|| (vec!["about:blank".to_owned()], 0));
                if entry.1 + 1 < entry.0.len() {
                    entry.1 += 1;
                }
                entry.0[entry.1].clone()
            };
            let tabs = state.registry.workspace_mut(ws_id).expect("ws").tabs_mut();
            tabs.update_url(tab_id, &next_url).expect("forward url");
            tabs.update_title(tab_id, "Forward Page")
                .expect("forward title");
            Ok(McpPageSummary {
                workspace_id: ws_id,
                tab_id,
                url: next_url,
                title: "Forward Page".to_owned(),
            })
        }

        fn reload(&self, workspace_id: Option<Uuid>) -> Result<McpPageSummary, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state.registry.workspace(ws_id).expect("ws");
            let tab = ws.tabs().active_tab();
            Ok(McpPageSummary {
                workspace_id: ws_id,
                tab_id: tab.id,
                url: tab.url.clone(),
                title: tab.title.clone(),
            })
        }

        fn clean_url(
            &self,
            workspace_id: Option<Uuid>,
            url: Option<&str>,
        ) -> Result<McpCleanUrlResult, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let raw = match url {
                Some(u) => u.to_owned(),
                None => state
                    .registry
                    .workspace(ws_id)
                    .expect("ws")
                    .tabs()
                    .active_tab()
                    .url
                    .clone(),
            };
            let cleaned = clean_url(&raw, &default_url_clean_rules());
            Ok(McpCleanUrlResult {
                changed: cleaned != raw,
                original_url: raw,
                cleaned_url: cleaned,
            })
        }

        fn eval_page_js(
            &self,
            workspace_id: Option<Uuid>,
            script_body: &str,
        ) -> Result<String, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let active_url = state
                .registry
                .workspace(ws_id)
                .expect("ws")
                .tabs()
                .active_tab()
                .url
                .clone();

            if script_body.contains("data-ss-mcp-ref")
                && script_body.contains("interactiveSelector")
            {
                return Ok(json!({
                    "url": active_url,
                    "title": "Login Page",
                    "text": "Sign in to Example",
                    "elements": [
                        { "ref": "e1", "tag": "input", "role": null, "type": "email", "label": "Email", "selector": "#email", "rect": { "x": 10, "y": 20, "width": 200, "height": 32 } },
                        { "ref": "e2", "tag": "input", "role": null, "type": "password", "label": "", "selector": "#password", "rect": { "x": 10, "y": 60, "width": 200, "height": 32 } },
                        { "ref": "e3", "tag": "button", "role": "button", "type": null, "label": "Sign in", "selector": "#submit", "rect": { "x": 10, "y": 100, "width": 120, "height": 36 } }
                    ]
                })
                .to_string());
            }
            if script_body.contains("lines.join") {
                return Ok(json!({
                    "url": active_url,
                    "title": "Login Page",
                    "markdown": "# Login Page\n\nSign in to Example"
                })
                .to_string());
            }
            if script_body.contains("[REDACTED_PASSWORD]") {
                return Ok(
                    json!({ "ok": true, "value": "[REDACTED_PASSWORD]", "error": null })
                        .to_string(),
                );
            }
            if script_body.contains("let matched = false;") {
                state.wait_polls += 1;
                return Ok(json!({ "matched": state.wait_polls >= 2 }).to_string());
            }
            Ok(json!({ "ok": true, "script_len": script_body.len() }).to_string())
        }

        fn capture_screenshot_png(
            &self,
            workspace_id: Option<Uuid>,
        ) -> Result<Vec<u8>, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let _ = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            Ok(build_valid_png(16, 12))
        }

        fn vault_status(&self) -> Result<McpVaultStatus, McpBackendError> {
            let state = self.state.lock().expect("lock");
            Ok(McpVaultStatus {
                unlocked: state.vault.is_unlocked(),
                allowed_folders: state.allowed_vault_folders.clone(),
            })
        }

        fn list_login_candidates(
            &self,
            workspace_id: Option<Uuid>,
        ) -> Result<Vec<McpLoginCandidateSummary>, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state.registry.workspace(ws_id).expect("ws");
            let url = ws.tabs().active_tab().url.as_str();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(McpBackendError::NonHttpPage(url.to_owned()));
            }
            Ok(state.vault.mcp_candidates_for_url(
                url,
                ws.preferred_vault_folder(),
                &state.allowed_vault_folders,
            )?)
        }

        fn autofill_login(
            &self,
            workspace_id: Option<Uuid>,
            cipher_id: Option<&str>,
        ) -> Result<McpAutofillLoginResult, McpBackendError> {
            let mut state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let (url, preferred_folder) = {
                let ws = state.registry.workspace(ws_id).expect("ws");
                (
                    ws.tabs().active_tab().url.clone(),
                    ws.preferred_vault_folder().map(str::to_owned),
                )
            };
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(McpBackendError::NonHttpPage(url));
            }
            let item = state.vault.verify_mcp_autofill_target(
                cipher_id,
                &url,
                preferred_folder.as_deref(),
                &state.allowed_vault_folders,
            )?;
            let target_id = item.cipher_id.clone();
            let payload = prepare_autofill_for_webview(
                &state.vault,
                &target_id,
                &url,
                Some(TOTP_TIMESTAMP_SECS),
            )?;
            state.last_autofill_had_totp = payload
                .totp
                .as_ref()
                .is_some_and(|code| code.code == EXPECTED_TOTP_CODE);

            Ok(McpAutofillLoginResult {
                applied: true,
                fields: FilledFields {
                    username: payload.username.is_some(),
                    password: payload.password.is_some(),
                    totp: payload.totp.is_some(),
                },
                cipher_id: payload.cipher_id.clone(),
                item_name: payload.item_name.clone(),
                rejection_reason: None,
            })
        }

        fn request_remote_login(
            &self,
            workspace_id: Option<Uuid>,
            _reason: Option<&str>,
        ) -> Result<McpRemoteLoginRequestResult, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state.registry.workspace(ws_id).expect("ws");
            let tab = ws.tabs().active_tab();
            Ok(McpRemoteLoginRequestResult {
                session_id: "mock-session-1".to_owned(),
                viewer_url: "https://sync.example.com/login/mock-session-1".to_owned(),
                status: crate::remote_login::SessionStatus::Active,
                workspace_id: ws_id,
                workspace_name: ws.name().to_owned(),
                tab_id: tab.id,
                url: tab.url.clone(),
                title: tab.title.clone(),
                expires_at: "2027-01-01T00:15:00Z".to_owned(),
            })
        }

        fn remote_login_status(
            &self,
            session_id: Option<&str>,
            workspace_id: Option<Uuid>,
        ) -> Result<McpRemoteLoginStatusResult, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = Self::resolve_allowed_workspace_id(&state, workspace_id)?;
            let ws = state.registry.workspace(ws_id).expect("ws");
            let tab = ws.tabs().active_tab();
            Ok(McpRemoteLoginStatusResult {
                session_id: session_id.unwrap_or("mock-session-1").to_owned(),
                status: crate::remote_login::SessionStatus::Active,
                viewer_connected: true,
                viewer_url: "https://sync.example.com/login/mock-session-1".to_owned(),
                workspace_id: ws_id,
                workspace_name: ws.name().to_owned(),
                tab_id: tab.id,
                url: tab.url.clone(),
                title: tab.title.clone(),
                expires_at: "2027-01-01T00:15:00Z".to_owned(),
            })
        }

        fn wait_remote_login(
            &self,
            session_id: &str,
            _timeout_ms: u64,
        ) -> Result<McpRemoteLoginWaitResult, McpBackendError> {
            let state = self.state.lock().expect("lock");
            let ws_id = state.active_workspace_id;
            let ws = state.registry.workspace(ws_id).expect("ws");
            let tab = ws.tabs().active_tab();
            Ok(McpRemoteLoginWaitResult {
                session_id: session_id.to_owned(),
                status: crate::remote_login::SessionStatus::Completed,
                workspace_id: ws_id,
                workspace_name: ws.name().to_owned(),
                tab_id: tab.id,
                url: tab.url.clone(),
                title: tab.title.clone(),
            })
        }

        fn cancel_remote_login(
            &self,
            session_id: &str,
        ) -> Result<McpRemoteLoginCancelResult, McpBackendError> {
            let state = self.state.lock().expect("lock");
            Ok(McpRemoteLoginCancelResult {
                session_id: session_id.to_owned(),
                status: crate::remote_login::SessionStatus::Cancelled,
                workspace_id: state.active_workspace_id,
            })
        }
    }

    fn send_raw_http(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        stream
            .write_all(request.as_bytes())
            .expect("write raw request");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read raw response");
        resp
    }

    fn post_mcp(
        agent: &ureq::Agent,
        url: &str,
        session_id: Option<&str>,
        payload: &Value,
    ) -> (u16, Option<String>, String) {
        let mut req = agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        if let Some(sid) = session_id {
            req = req.header("mcp-session-id", sid);
        }
        let mut resp = req
            .send(payload.to_string().as_bytes())
            .expect("HTTP POST /mcp");
        let status = resp.status().as_u16();
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = resp.body_mut().read_to_string().expect("read body");
        (status, sid, body)
    }

    fn assert_no_secrets_leaked(text: &str) {
        for secret in [
            AI_PASSWORD,
            PERSONAL_PASSWORD,
            UNCAT_PASSWORD,
            SHARED_TOTP_SECRET,
            EXPECTED_TOTP_CODE,
        ] {
            assert!(
                !text.contains(secret),
                "MCP response must never leak secret '{secret}': {text}"
            );
        }
    }

    #[test]
    fn host_header_protocol_negotiation_and_tool_surface_guards() {
        for ok_host in [
            "localhost",
            "localhost:45921",
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:45921",
        ] {
            assert!(
                is_allowed_host_header(ok_host),
                "loopback host should be allowed: {ok_host}"
            );
        }
        for bad_host in [
            "",
            "evil.example",
            "evil.example:45921",
            "127.0.0.1.evil.example",
            "localhost:99999",
            "192.0.2.10:45921",
        ] {
            assert!(
                !is_allowed_host_header(bad_host),
                "non-loopback or invalid host must be rejected: {bad_host}"
            );
        }

        assert_eq!(
            negotiate_protocol_version(Some("2024-11-05")),
            "2024-11-05",
            "supported 2024-11-05 negotiated"
        );
        assert_eq!(
            negotiate_protocol_version(Some("2025-06-18")),
            "2025-06-18",
            "supported 2025-06-18 negotiated"
        );
        assert_eq!(
            negotiate_protocol_version(Some("2099-01-01")),
            "2025-03-26",
            "unknown version falls back to 2025-03-26"
        );

        let tools = mcp_tool_definitions();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        for forbidden in [
            "vault_unlock",
            "allow_folder",
            "set_workspace_mcp_allowed",
            "set_mcp_allowed_vault_folders",
        ] {
            assert!(
                !names.contains(&forbidden),
                "privilege escalation tool must not exist in MCP tool list: {forbidden}"
            );
        }
        assert!(
            js::evaluate_script("document.querySelector('input[type=password]').value")
                .contains("[REDACTED_PASSWORD]"),
            "evaluate JS wrapper must include password redaction guard"
        );
    }

    #[test]
    fn screenshot_output_path_rejects_outside_tmp_traversal_and_symlinks() {
        let tmp_root = screenshot_temp_root();
        let dir = tempfile::Builder::new()
            .prefix("ss-mcp-shot-")
            .tempdir_in(&tmp_root)
            .expect("tempdir in temp root");
        let ok_path = dir.path().join("capture.png");
        assert!(
            validate_screenshot_output_path(ok_path.to_str().expect("utf8")).is_ok(),
            "regular .png under temp root must pass validation"
        );

        let traversal = tmp_root.join("..").join("outside.png");
        let dot_only = tmp_root.join(".png");
        let jpg_path = tmp_root.join("capture.jpg");
        let trailing_slash = format!("{}/", tmp_root.join("dir.png").display());
        for bad in [
            "/etc/passwd.png".to_owned(),
            traversal.to_string_lossy().into_owned(),
            dot_only.to_string_lossy().into_owned(),
            jpg_path.to_string_lossy().into_owned(),
            trailing_slash,
            String::new(),
        ] {
            assert!(
                validate_screenshot_output_path(&bad).is_err(),
                "unsafe screenshot path must be rejected: {bad}"
            );
        }

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.png");
            std::os::unix::fs::symlink("/etc/hosts", &link_path).expect("create symlink");
            assert!(
                validate_screenshot_output_path(link_path.to_str().expect("utf8")).is_err(),
                "symlink target file must be rejected"
            );

            let link_dir = dir.path().join("linkdir");
            std::os::unix::fs::symlink("/etc", &link_dir).expect("create dir symlink");
            let through_link = link_dir.join("out.png");
            assert!(
                validate_screenshot_output_path(through_link.to_str().expect("utf8")).is_err(),
                "symlink parent directory must be rejected"
            );
        }
    }

    fn start_test_server() -> (Arc<MockMcpBackend>, McpHttpServer, ureq::Agent, String) {
        let backend = Arc::new(MockMcpBackend::new());
        let server = McpHttpServer::start(
            "127.0.0.1:0".parse().expect("loopback addr"),
            Arc::clone(&backend) as Arc<dyn McpBrowserBackend>,
        )
        .expect("start MCP HTTP server");
        let mcp_url = format!("http://{}/mcp", server.local_addr());
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent();
        (backend, server, agent, mcp_url)
    }

    fn init_session(agent: &ureq::Agent, mcp_url: &str) -> String {
        let (status, sid, init_body) = post_mcp(
            agent,
            mcp_url,
            None,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }),
        );
        assert_eq!(status, 200, "initialize returns 200");
        let init_val: Value = serde_json::from_str(&init_body).expect("init json");
        assert_eq!(
            init_val["result"]["protocolVersion"], "2025-03-26",
            "protocol version echoed"
        );
        let session_id = sid.expect("initialize returns mcp-session-id");
        let (notif_status, _, _) = post_mcp(
            agent,
            mcp_url,
            Some(&session_id),
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        );
        assert_eq!(notif_status, 202, "notification returns 202 Accepted");
        session_id
    }

    fn call_mcp_tool(
        agent: &ureq::Agent,
        mcp_url: &str,
        session_id: &str,
        id: u64,
        name: &str,
        args: &Value,
    ) -> Value {
        let (st, _, body) = post_mcp(
            agent,
            mcp_url,
            Some(session_id),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        );
        assert_eq!(st, 200, "tools/call {name} returns HTTP 200");
        assert_no_secrets_leaked(&body);
        serde_json::from_str::<Value>(&body).expect("tool response json")["result"].clone()
    }

    #[test]
    fn http_server_enforces_csrf_host_and_session_lifecycle() {
        let (_backend, mut server, agent, mcp_url) = start_test_server();
        let addr = server.local_addr();
        let mut health_resp = agent
            .get(&format!("http://{addr}/healthz"))
            .call()
            .expect("GET /healthz");
        assert_eq!(health_resp.status().as_u16(), 200, "/healthz returns 200");
        let health: Value = serde_json::from_str(
            &health_resp
                .body_mut()
                .read_to_string()
                .expect("health body"),
        )
        .expect("health json");
        assert_eq!(health["ok"], true, "health ok");
        assert_eq!(
            health["vault_unlocked"], true,
            "health reports vault status"
        );

        let get_mcp = agent.get(&mcp_url).call().expect("GET /mcp");
        assert_eq!(get_mcp.status().as_u16(), 405, "GET /mcp returns 405");
        assert_eq!(
            get_mcp.headers().get("allow").and_then(|v| v.to_str().ok()),
            Some("POST, DELETE"),
            "GET /mcp includes Allow header"
        );

        let origin_resp = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            origin_resp.starts_with("HTTP/1.1 403"),
            "Origin header must be rejected with 403: {origin_resp}"
        );
        let bad_host_resp = send_raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(
            bad_host_resp.starts_with("HTTP/1.1 403"),
            "non-loopback Host header must be rejected with 403: {bad_host_resp}"
        );

        let session_id = init_session(&agent, &mcp_url);
        let (list_status, _, list_body) = post_mcp(
            &agent,
            &mcp_url,
            Some(&session_id),
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        );
        assert_eq!(list_status, 200, "tools/list returns 200");
        let list_val: Value = serde_json::from_str(&list_body).expect("tools/list json");
        assert_eq!(
            list_val["result"]["tools"]
                .as_array()
                .expect("tools array")
                .len(),
            30,
            "all 30 MCP tools registered"
        );

        let del_resp = agent
            .delete(&mcp_url)
            .header("mcp-session-id", &session_id)
            .call()
            .expect("DELETE /mcp");
        assert_eq!(del_resp.status().as_u16(), 200, "DELETE /mcp returns 200");
        let (after_del_status, _, _) = post_mcp(
            &agent,
            &mcp_url,
            Some(&session_id),
            &json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }),
        );
        assert_eq!(
            after_del_status, 404,
            "closed mcp-session-id must return 404 Not Found"
        );
        server.shutdown();
    }

    #[test]
    fn http_server_enforces_workspace_and_vault_folder_boundaries_with_zero_secret_leakage() {
        let (backend, mut server, agent, mcp_url) = start_test_server();
        let private_ws_id = backend.private_workspace_id();
        let session_id = init_session(&agent, &mcp_url);
        let call =
            |id, name, args: Value| call_mcp_tool(&agent, &mcp_url, &session_id, id, name, &args);

        let ws_list = call(10, "workspace_list", json!({}));
        assert_eq!(
            ws_list["structuredContent"]["workspaces"]
                .as_array()
                .expect("workspaces array")
                .len(),
            1,
            "disallowed private workspace must be hidden from workspace_list"
        );
        assert_eq!(
            call(11, "workspace_select", json!({ "workspace": "Private" }))["isError"],
            true,
            "selecting mcp_allowed=false workspace must fail"
        );
        assert_eq!(
            call(
                12,
                "browser_tab_list",
                json!({ "workspace_id": private_ws_id.to_string() })
            )["isError"],
            true,
            "targeting mcp_allowed=false workspace_id must fail"
        );

        let vault_st = call(20, "browser_vault_status", json!({}));
        assert_eq!(vault_st["structuredContent"]["unlocked"], true, "unlocked");
        assert_eq!(
            vault_st["structuredContent"]["allowed_folders"],
            json!(["AI"]),
            "allowed folders reported"
        );
        let cands = call(21, "browser_list_login_candidates", json!({}));
        let cand_list = cands["structuredContent"]["candidates"]
            .as_array()
            .expect("candidates array");
        assert_eq!(cand_list.len(), 1, "only AI candidate exposed");
        assert_eq!(cand_list[0]["cipher_id"], "cipher-ai", "AI cipher returned");

        for (id, cipher) in [(22, "cipher-personal"), (23, "cipher-none")] {
            assert_eq!(
                call(id, "browser_autofill_login", json!({ "cipher_id": cipher }))["isError"],
                true,
                "disallowed folder direct cipher_id must be rejected: {cipher}"
            );
        }

        let filled = call(24, "browser_autofill_login", json!({}));
        assert_eq!(filled["isError"], false, "AI folder autofill succeeds");
        assert_eq!(
            filled["structuredContent"]["fields"],
            json!({ "username": true, "password": true, "totp": true }),
            "fields reported filled without exposing secret values"
        );
        assert!(
            backend.state.lock().expect("lock").last_autofill_had_totp,
            "backend internally generated RFC 6238 TOTP without exposing it in JSON"
        );
        server.shutdown();
    }

    #[test]
    fn http_server_executes_navigation_dom_input_wait_and_screenshot_tools() {
        let (_backend, mut server, agent, mcp_url) = start_test_server();
        let session_id = init_session(&agent, &mcp_url);
        let call =
            |id, name, args: Value| call_mcp_tool(&agent, &mcp_url, &session_id, id, name, &args);

        let tab_new = call(
            30,
            "browser_tab_new",
            json!({ "url": "https://example.com/?utm_source=x&keep=1" }),
        );
        let new_tab_id = tab_new["structuredContent"]["id"]
            .as_str()
            .expect("new tab id")
            .to_owned();
        let cleaned = call(31, "browser_clean_url", json!({}));
        assert_eq!(
            cleaned["structuredContent"]["cleaned_url"], "https://example.com/?keep=1",
            "browser_clean_url strips tracking params from active tab"
        );

        for (id, name, args) in [
            (
                32,
                "browser_navigate",
                json!({ "url": "https://example.com/page2" }),
            ),
            (33, "browser_back", json!({})),
            (34, "browser_forward", json!({})),
            (35, "browser_reload", json!({})),
            (36, "browser_snapshot", json!({})),
            (37, "browser_markdown", json!({})),
            (
                38,
                "browser_evaluate",
                json!({ "expression": "document.title" }),
            ),
            (39, "browser_click", json!({ "ref": "e3" })),
            (40, "browser_fill", json!({ "ref": "e1", "value": "hello" })),
            (
                41,
                "browser_type",
                json!({ "ref": "e1", "text": " world", "submit": true }),
            ),
            (42, "browser_press_key", json!({ "key": "Enter" })),
            (
                43,
                "browser_select_option",
                json!({ "selector": "#role", "label": "Admin" }),
            ),
            (44, "browser_scroll", json!({ "direction": "down" })),
            (
                45,
                "browser_wait_for",
                json!({ "selector": "#done", "timeout_ms": 2000 }),
            ),
        ] {
            assert_eq!(
                call(id, name, args)["isError"],
                false,
                "tool {name} succeeds"
            );
        }

        assert_eq!(
            call(
                46,
                "browser_screenshot",
                json!({ "output_path": "/etc/passwd.png" })
            )["isError"],
            true,
            "screenshot outside /tmp rejected"
        );
        let shot_dir = tempfile::Builder::new()
            .prefix("ss-mcp-out-")
            .tempdir_in(screenshot_temp_root())
            .expect("tmp dir");
        let shot_file = shot_dir.path().join("page.png");
        let shot = call(
            47,
            "browser_screenshot",
            json!({ "output_path": shot_file.to_str().expect("utf8") }),
        );
        assert_eq!(shot["isError"], false, "screenshot under /tmp succeeds");
        assert_eq!(shot["structuredContent"]["width"], 16, "png width parsed");
        assert_eq!(shot["structuredContent"]["height"], 12, "png height parsed");
        assert_eq!(shot["content"][1]["type"], "image", "image block returned");
        assert_eq!(
            parse_png_dimensions(&fs::read(&shot_file).expect("read png")).expect("valid png"),
            (16, 12),
            "written PNG file is valid"
        );
        assert_eq!(
            call(48, "browser_tab_close", json!({ "tab_id": new_tab_id }))["isError"],
            false,
            "browser_tab_close succeeds"
        );
        server.shutdown();
    }

    #[test]
    fn http_server_executes_remote_login_tools() {
        let (_backend, mut server, agent, mcp_url) = start_test_server();
        let session_id = init_session(&agent, &mcp_url);
        let call =
            |id, name, args: Value| call_mcp_tool(&agent, &mcp_url, &session_id, id, name, &args);

        let rl_req = call(
            49,
            "browser_request_remote_login",
            json!({ "reason": "Complete 2FA" }),
        );
        assert_eq!(
            rl_req["isError"], false,
            "browser_request_remote_login succeeds"
        );
        let rl_sid = rl_req["structuredContent"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();
        assert_eq!(
            call(
                50,
                "browser_remote_login_status",
                json!({ "session_id": rl_sid })
            )["structuredContent"]["viewer_connected"],
            true,
            "browser_remote_login_status reports viewer_connected"
        );
        assert_eq!(
            call(
                51,
                "browser_wait_remote_login",
                json!({ "session_id": rl_sid, "timeout_ms": 500 })
            )["structuredContent"]["status"],
            "completed",
            "browser_wait_remote_login returns completed status"
        );
        assert_eq!(
            call(
                52,
                "browser_cancel_remote_login",
                json!({ "session_id": rl_sid })
            )["structuredContent"]["status"],
            "cancelled",
            "browser_cancel_remote_login returns cancelled status"
        );
        server.shutdown();
    }

    #[test]
    fn stdio_bridge_round_trips_with_live_http_server_and_handles_unreachable_endpoint() {
        let backend = Arc::new(MockMcpBackend::new());
        let mut server =
            McpHttpServer::start("127.0.0.1:0".parse().expect("loopback addr"), backend)
                .expect("start MCP HTTP server");
        let mcp_url = format!("http://{}/mcp", server.local_addr());

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
        );
        let mut output = Vec::new();
        let exit_code = run_stdio_bridge_with_io(&mcp_url, Cursor::new(input), &mut output);
        assert_eq!(exit_code, 0, "stdio bridge exits 0 on EOF");

        let text = String::from_utf8(output).expect("utf8 stdio output");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "notification produces no output line; 2 responses returned: {lines:?}"
        );
        let resp1: Value = serde_json::from_str(lines[0]).expect("init response json");
        let resp2: Value = serde_json::from_str(lines[1]).expect("ping response json");
        assert_eq!(resp1["id"], 1, "first response matches initialize id");
        assert_eq!(resp2["id"], 2, "second response matches ping id");

        server.shutdown();

        // Unreachable server returns JSON-RPC error without crashing.
        let mut err_out = Vec::new();
        let err_code = run_stdio_bridge_with_io(
            &mcp_url,
            Cursor::new("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n"),
            &mut err_out,
        );
        assert_eq!(err_code, 0, "bridge stays alive on unreachable server");
        let err_val: Value =
            serde_json::from_slice(&err_out).expect("unreachable server returns JSON-RPC error");
        assert_eq!(err_val["id"], 7, "error preserves request id");
        assert!(
            err_val.get("error").is_some(),
            "error payload includes JSON-RPC error object"
        );
    }
}
