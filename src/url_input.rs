//! Address-bar URL normalization, dangerous scheme filtering, and origin / `eTLD+1` extraction.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};
use url::Url;

pub const BLANK_URL: &str = "about:blank";
pub const GOOGLE_SEARCH_TEMPLATE: &str = "https://www.google.com/search?q={query}";
pub const DUCKDUCKGO_SEARCH_TEMPLATE: &str = "https://duckduckgo.com/?q={query}";
pub const DEFAULT_SEARCH_TEMPLATE: &str = GOOGLE_SEARCH_TEMPLATE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEnginePreset {
    #[default]
    Google,
    DuckDuckGo,
    Custom,
}

pub fn validate_custom_search_template(raw: &str) -> Result<String, UrlInputError> {
    let template = raw.trim();
    if template.is_empty() {
        return Err(UrlInputError::Empty);
    }
    if !template.contains("{query}") || raw.chars().any(char::is_control) {
        return Err(UrlInputError::InvalidUrl(
            "expected a search URL containing {query} without control characters".into(),
        ));
    }
    if template
        .split_once("://")
        .is_some_and(|(_, rest)| rest.starts_with(['/', '\\']))
    {
        return Err(UrlInputError::InvalidUrl("missing host".into()));
    }
    sanitize_external_http_url(&template.replace("{query}", "probe"))?;
    Ok(template.to_owned())
}

pub fn effective_search_template(preset: SearchEnginePreset, custom: Option<&str>) -> String {
    match preset {
        SearchEnginePreset::Google => GOOGLE_SEARCH_TEMPLATE.into(),
        SearchEnginePreset::DuckDuckGo => DUCKDUCKGO_SEARCH_TEMPLATE.into(),
        SearchEnginePreset::Custom => custom
            .and_then(|s| validate_custom_search_template(s).ok())
            .unwrap_or_else(|| DEFAULT_SEARCH_TEMPLATE.into()),
    }
}

const ALWAYS_BLOCKED_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "vbscript",
    "file",
    "blob",
    "filesystem",
    "jar",
    "view-source",
    "chrome",
    "chrome-extension",
    "moz-extension",
    "edge",
    "webkit",
    "safari",
    "safari-resource",
];

const NON_WEB_SCHEMES: &[&str] = &[
    "mailto",
    "tel",
    "sms",
    "ftp",
    "sftp",
    "ws",
    "wss",
    "ssh",
    "git",
    "magnet",
    "intent",
    "market",
    "androidapp",
    "iosapp",
];

/// Descriptions can contain full request URLs. Use only the code for unknown errors.
pub fn format_navigation_error_message(
    domain: &str,
    code: i64,
    failed_url: Option<&str>,
    _description: &str,
) -> Option<String> {
    let cause = match (domain, code) {
        ("NSURLErrorDomain", -999) | ("WebKitErrorDomain", 102) => return None,
        ("NSURLErrorDomain", -1022) => "ATS により平文 HTTP 接続が拒否されました",
        ("NSURLErrorDomain", -1003) => "ホストが見つかりません",
        ("NSURLErrorDomain", -1004) => "サーバーへ接続できません",
        ("NSURLErrorDomain", -1001) => "接続がタイムアウトしました",
        ("NSURLErrorDomain", -1005) => "ネットワーク接続が切れました",
        ("NSURLErrorDomain", -1009) => "オフラインです",
        ("NSURLErrorDomain", -1206..=-1200) => "安全な接続（TLS/証明書）を確立できません",
        _ => &format!("ページの読み込みに失敗しました ({code})"),
    };
    let origin = failed_url
        .and_then(|s| Url::parse(s).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .filter(|u| u.host_str().is_some_and(|host| host.len() <= 254))
        .map(|u| u.origin().ascii_serialization());
    Some(origin.map_or_else(|| cause.to_owned(), |o| format!("{o}：{cause}")))
}

/// HTTP scheme for navigable web origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HttpScheme {
    Http,
    Https,
}

impl HttpScheme {
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Normalized `(scheme, host, port)` web origin for strict Vaultwarden credential matching.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WebOrigin {
    pub scheme: HttpScheme,
    pub host: String,
    pub port: u16,
}

impl WebOrigin {
    pub fn from_url_str(raw: &str) -> Option<Self> {
        let clean = sanitize_external_http_url(raw).ok()?;
        let parsed = Url::parse(&clean).ok()?;
        let scheme = match parsed.scheme() {
            "https" => HttpScheme::Https,
            "http" => HttpScheme::Http,
            _ => return None,
        };
        let host = parsed.host_str()?.to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = parsed.port_or_known_default()?;
        Some(Self { scheme, host, port })
    }

    pub const fn is_default_port(&self) -> bool {
        self.port == self.scheme.default_port()
    }

    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }

    pub fn is_ip_address(&self) -> bool {
        if let Some(inner) = self
            .host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            return inner.parse::<Ipv6Addr>().is_ok();
        }
        parse_strict_ipv4(&self.host).is_some()
    }

    pub fn registrable_domain(&self) -> Option<String> {
        if self.is_ip_address() || self.is_loopback() {
            return None;
        }
        let clean = strip_single_trailing_dot_non_ip(&self.host)?;
        if !clean.contains('.')
            || !is_plausible_hostname(clean)
            || has_all_numeric_last_label(clean)
        {
            return None;
        }
        if clean
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("local"))
        {
            return None;
        }
        psl::domain_str(clean).map(str::to_owned)
    }
}

impl fmt::Display for WebOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_default_port() {
            write!(f, "{}://{}", self.scheme.as_str(), self.host)
        } else {
            write!(f, "{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        }
    }
}

/// Resolved destination from a user address-bar submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavigationTarget {
    Url(String),
    Search { query: String, url: String },
}

impl NavigationTarget {
    pub fn as_url(&self) -> &str {
        match self {
            Self::Url(u) | Self::Search { url: u, .. } => u,
        }
    }

    pub fn into_url(self) -> String {
        match self {
            Self::Url(u) | Self::Search { url: u, .. } => u,
        }
    }
}

/// Errors produced when validating or normalizing a URL input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlInputError {
    Empty,
    BlockedScheme(String),
    InvalidUrl(String),
}

impl fmt::Display for UrlInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("URL input cannot be empty"),
            Self::BlockedScheme(scheme) => write!(f, "blocked URL scheme: {scheme}"),
            Self::InvalidUrl(reason) => write!(f, "invalid URL: {reason}"),
        }
    }
}

impl std::error::Error for UrlInputError {}

fn is_valid_scheme_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Detects dangerous schemes even when obfuscated with ASCII whitespace or control bytes.
fn detect_blocked_scheme(raw: &str) -> Option<String> {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    let (prefix, rest) = compact.split_once(':')?;
    if !is_valid_scheme_name(prefix) {
        return None;
    }
    let lower = prefix.to_ascii_lowercase();
    if ALWAYS_BLOCKED_SCHEMES.contains(&lower.as_str()) {
        return Some(lower);
    }
    if lower == "about" && !rest.eq_ignore_ascii_case("blank") {
        return Some(lower);
    }
    None
}

fn parse_strict_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.split('.').count() != 4 {
        return None;
    }
    host.parse::<Ipv4Addr>().ok()
}

fn has_all_numeric_last_label(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
}

fn strip_single_trailing_dot_non_ip(host: &str) -> Option<&str> {
    if host.starts_with('[') {
        return Some(host);
    }
    if let Some(stripped) = host.strip_suffix('.') {
        if stripped.is_empty()
            || stripped.ends_with('.')
            || parse_strict_ipv4(stripped).is_some()
            || has_all_numeric_last_label(stripped)
        {
            return None;
        }
        Some(stripped)
    } else {
        (!host.is_empty()).then_some(host)
    }
}

fn is_loopback_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    if let Some(ip) = parse_strict_ipv4(host) {
        return ip.is_loopback();
    }
    let Some(clean) = strip_single_trailing_dot_non_ip(host) else {
        return false;
    };
    if !is_plausible_hostname(clean) {
        return false;
    }
    clean.eq_ignore_ascii_case("localhost")
        || clean
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("localhost"))
}

fn is_plausible_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || !c.is_ascii())
    })
}

fn has_valid_domain_tld(host: &str) -> bool {
    if !host.contains('.') || !is_plausible_hostname(host) {
        return false;
    }
    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };
    let char_count = tld.chars().count();
    if char_count < 2 {
        return false;
    }
    if tld.to_ascii_lowercase().starts_with("xn--") {
        return tld.len() > 4 && tld.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    }
    tld.chars()
        .all(|c| c.is_ascii_alphabetic() || !c.is_ascii())
}

fn resolve_search_template(search_template: &str) -> Result<&str, UrlInputError> {
    let trimmed = search_template.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_SEARCH_TEMPLATE);
    }
    if let Some(blocked) = detect_blocked_scheme(trimmed) {
        return Err(UrlInputError::BlockedScheme(blocked));
    }
    if trimmed.contains("{query}") {
        validate_custom_search_template(trimmed)?;
        Ok(trimmed)
    } else {
        let _ = sanitize_external_http_url(trimmed)?;
        Ok(DEFAULT_SEARCH_TEMPLATE)
    }
}

fn build_search_target(
    query: &str,
    active_template: &str,
) -> Result<NavigationTarget, UrlInputError> {
    let clean_query: String = query
        .chars()
        .filter(|c| !c.is_ascii_control())
        .collect::<String>();
    let encoded: String = url::form_urlencoded::byte_serialize(clean_query.as_bytes()).collect();
    let raw_url = active_template.replace("{query}", &encoded);
    let url = sanitize_external_http_url(&raw_url)?;
    Ok(NavigationTarget::Search {
        query: clean_query,
        url,
    })
}

pub fn sanitize_external_http_url(raw: &str) -> Result<String, UrlInputError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UrlInputError::Empty);
    }
    if let Some(blocked) = detect_blocked_scheme(trimmed) {
        return Err(UrlInputError::BlockedScheme(blocked));
    }
    if trimmed.chars().any(|c| c.is_ascii_control()) {
        return Err(UrlInputError::InvalidUrl(
            "control characters are not permitted in URLs".into(),
        ));
    }
    let lower_prefix = trimmed.get(..8).unwrap_or(trimmed).to_ascii_lowercase();
    let has_http_slashes =
        lower_prefix.starts_with("https://") || lower_prefix.starts_with("http://");
    if !has_http_slashes {
        if let Some((scheme, _)) = trimmed.split_once(':')
            && is_valid_scheme_name(scheme)
        {
            return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
        }
        return Err(UrlInputError::InvalidUrl(
            "expected explicit http:// or https:// URL".into(),
        ));
    }

    let mut parsed =
        Url::parse(trimmed).map_err(|e| UrlInputError::InvalidUrl(format!("parse error: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(UrlInputError::BlockedScheme(parsed.scheme().to_owned()));
    }
    match parsed.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {}
        Some(url::Host::Domain(domain)) => {
            let Some(clean_domain) = strip_single_trailing_dot_non_ip(domain) else {
                return Err(UrlInputError::InvalidUrl("invalid domain host".into()));
            };
            if !is_plausible_hostname(clean_domain) || has_all_numeric_last_label(clean_domain) {
                return Err(UrlInputError::InvalidUrl(
                    "malformed domain hostname".into(),
                ));
            }
            if clean_domain.len() != domain.len() {
                let normalized_host = clean_domain.to_owned();
                parsed.set_host(Some(&normalized_host)).map_err(|e| {
                    UrlInputError::InvalidUrl(format!("failed to normalize host: {e}"))
                })?;
            }
        }
        None => return Err(UrlInputError::InvalidUrl("missing host".into())),
    }
    Ok(parsed.into())
}

/// Sanitizes a Vaultwarden Login item URI, accepting explicit `http(s)://` URLs and schemeless
/// host/path URIs (`https://` for non-loopback hosts, `http://` for loopback hosts) while rejecting
/// dangerous/non-web schemes and bare search terms.
pub fn sanitize_vault_login_uri(raw: &str) -> Result<String, UrlInputError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UrlInputError::Empty);
    }
    if let Some(blocked) = detect_blocked_scheme(trimmed) {
        return Err(UrlInputError::BlockedScheme(blocked));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(UrlInputError::InvalidUrl(
            "whitespace or control characters are not allowed in login URIs".into(),
        ));
    }

    if let Some((scheme, _)) = trimmed.split_once("://")
        && is_valid_scheme_name(scheme)
    {
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            return sanitize_external_http_url(trimmed);
        }
        return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
    }

    if let Some((scheme, _)) = trimmed.split_once(':')
        && NON_WEB_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str())
    {
        return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
    }

    if let Some(completed) = complete_bare_host_input(trimmed, HttpScheme::Https)? {
        return Ok(completed);
    }

    if let Some((scheme, _)) = trimmed.split_once(':')
        && is_valid_scheme_name(scheme)
    {
        return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
    }

    Err(UrlInputError::InvalidUrl(
        "login URI is neither an HTTP(S) URL nor a valid host URI".into(),
    ))
}

pub fn sanitize_navigable_url(raw: &str) -> Result<String, UrlInputError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UrlInputError::Empty);
    }
    if let Some(blocked) = detect_blocked_scheme(trimmed) {
        return Err(UrlInputError::BlockedScheme(blocked));
    }
    if trimmed.eq_ignore_ascii_case(BLANK_URL) {
        return Ok(BLANK_URL.to_owned());
    }
    sanitize_external_http_url(trimmed)
}

pub(crate) fn strip_ascii_prefix_ignore_case<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = raw.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

pub fn is_blob_http_url(raw: &str) -> bool {
    strip_ascii_prefix_ignore_case(raw, "blob:")
        .is_some_and(|inner| inner == inner.trim() && sanitize_external_http_url(inner).is_ok())
}

pub fn is_navigation_url_allowed(raw: &str, is_main_frame: bool, is_new_window: bool) -> bool {
    (raw.is_empty() && is_new_window)
        || (!is_new_window && !is_main_frame && raw == "about:srcdoc")
        || is_blob_http_url(raw)
        || sanitize_navigable_url(raw).is_ok()
}

pub fn normalize_user_input(raw: &str) -> Result<NavigationTarget, UrlInputError> {
    normalize_user_input_with_search(raw, DEFAULT_SEARCH_TEMPLATE)
}

pub fn normalize_user_input_with_search(
    raw: &str,
    search_template: &str,
) -> Result<NavigationTarget, UrlInputError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UrlInputError::Empty);
    }
    if let Some(blocked) = detect_blocked_scheme(trimmed) {
        return Err(UrlInputError::BlockedScheme(blocked));
    }
    let active_template = resolve_search_template(search_template)?;

    if trimmed.eq_ignore_ascii_case(BLANK_URL) {
        return Ok(NavigationTarget::Url(BLANK_URL.to_owned()));
    }

    // Explicit `<scheme>://...` without whitespace.
    if !trimmed.chars().any(char::is_whitespace)
        && let Some((scheme, _)) = trimmed.split_once("://")
        && is_valid_scheme_name(scheme)
    {
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            let clean = sanitize_external_http_url(trimmed)?;
            return Ok(NavigationTarget::Url(clean));
        }
        return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
    }

    // Known non-web `<scheme>:...` without whitespace (e.g. `mailto:alice@example.com`).
    if !trimmed.chars().any(char::is_whitespace)
        && let Some((scheme, _)) = trimmed.split_once(':')
        && NON_WEB_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str())
    {
        return Err(UrlInputError::BlockedScheme(scheme.to_ascii_lowercase()));
    }

    // Any remaining input with whitespace or control characters is a search query.
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return build_search_target(trimmed, active_template);
    }

    if let Some(completed) = complete_bare_host_input(trimmed, HttpScheme::Http)? {
        return Ok(NavigationTarget::Url(completed));
    }

    build_search_target(trimmed, active_template)
}

fn complete_bare_host_input(
    trimmed: &str,
    non_loopback_port_scheme: HttpScheme,
) -> Result<Option<String>, UrlInputError> {
    let authority = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
    if authority.is_empty() || authority.contains('@') {
        return Ok(None);
    }

    // Bracketed IPv6 authority: `[::1]`, `[::1]:3000`, `[2606:4700:4700::1111]`.
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Ok(None);
        };
        let Ok(ipv6) = ip_str.parse::<Ipv6Addr>() else {
            return Ok(None);
        };
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let Ok(p) = port_str.parse::<u16>() else {
                return Ok(None);
            };
            if p == 0 {
                return Ok(None);
            }
            Some(p)
        } else {
            return Ok(None);
        };

        let scheme = if port == Some(443) {
            "https"
        } else if ipv6.is_loopback() {
            "http"
        } else if port.is_some() {
            non_loopback_port_scheme.as_str()
        } else {
            "https"
        };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    // Split optional `:port` on non-IPv6 authority.
    let (host_part, port) = if let Some((h, p_str)) = authority.split_once(':') {
        if h.eq_ignore_ascii_case("http") || h.eq_ignore_ascii_case("https") {
            return Err(UrlInputError::InvalidUrl(
                "http/https URL requires ://".into(),
            ));
        }
        let Ok(p) = p_str.parse::<u16>() else {
            return Ok(None);
        };
        if p == 0 {
            return Ok(None);
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if let Some(ipv4) = parse_strict_ipv4(host_part) {
        let scheme = if port == Some(443) {
            "https"
        } else if ipv4.is_loopback() {
            "http"
        } else if port.is_some() {
            non_loopback_port_scheme.as_str()
        } else {
            "https"
        };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    let Some(clean_host) = strip_single_trailing_dot_non_ip(host_part) else {
        return Ok(None);
    };

    if is_loopback_host(clean_host) {
        let scheme = if port == Some(443) { "https" } else { "http" };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    if let Some(p) = port
        && is_plausible_hostname(clean_host)
        && !has_all_numeric_last_label(clean_host)
    {
        let scheme = if p == 443 {
            "https"
        } else {
            non_loopback_port_scheme.as_str()
        };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    if has_valid_domain_tld(clean_host) {
        let candidate = format!("https://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_errors_expose_only_web_origins_and_domain_specific_causes() {
        let url = Some("http://user:password@studio:5028/private?token=secret#fragment");
        let message = |domain, code| {
            format_navigation_error_message(
                domain,
                code,
                url,
                "http://user:password@studio/?token=secret",
            )
        };
        assert_eq!(message("NSURLErrorDomain", -999), None);
        assert_eq!(message("WebKitErrorDomain", 102), None);
        for (code, cause) in [
            (-1022, "ATS により平文 HTTP 接続が拒否されました"),
            (-1003, "ホストが見つかりません"),
            (-1004, "サーバーへ接続できません"),
            (-1001, "接続がタイムアウトしました"),
            (-1005, "ネットワーク接続が切れました"),
            (-1009, "オフラインです"),
        ] {
            assert_eq!(
                message("NSURLErrorDomain", code).unwrap(),
                format!("http://studio:5028：{cause}")
            );
        }
        for code in -1206..=-1200 {
            assert_eq!(
                message("NSURLErrorDomain", code).unwrap(),
                "http://studio:5028：安全な接続（TLS/証明書）を確立できません"
            );
        }
        for code in [-999, 102, -1003, -1200] {
            assert_eq!(
                message("Other", code).unwrap(),
                format!("http://studio:5028：ページの読み込みに失敗しました ({code})")
            );
        }
        let oversized = format!("https://{}.example.com/", "x".repeat(1024));
        for url in [
            Some(oversized.as_str()),
            None,
            Some("bad?secret"),
            Some("file:///private"),
            Some("data:text/plain,secret"),
        ] {
            assert_eq!(
                format_navigation_error_message("NSURLErrorDomain", -1207, url, "").unwrap(),
                "ページの読み込みに失敗しました (-1207)"
            );
        }
        assert_eq!(
            format_navigation_error_message(
                "NSURLErrorDomain",
                -1003,
                Some("https://[::1]:443/?secret"),
                ""
            )
            .unwrap(),
            "https://[::1]：ホストが見つかりません"
        );
    }

    #[test]
    fn navigation_policy_distinguishes_windows_and_frames() {
        for (main, new) in [(true, false), (false, false), (false, true), (true, true)] {
            for url in [
                "about:blank",
                "http://localhost/",
                "https://accounts.example.com/",
                "blob:http://example.com/id",
                "blob:https://example.com/id",
                "BLOB:https://example.com/id",
            ] {
                assert!(is_navigation_url_allowed(url, main, new), "allowed {url}");
            }
            for url in [
                " ",
                "javascript:alert(1)",
                "data:text/html,x",
                "file:///etc/passwd",
                "about:srcdoc#x",
                "blob:null/id",
                "BLOB:null/id",
                "DATA:text/plain,x",
                "blob: https://example.com/id",
                "blob:file:///id",
                "blob:https://",
                "ftp://example.com/",
            ] {
                assert!(!is_navigation_url_allowed(url, main, new), "blocked {url}");
            }
            assert_eq!(is_navigation_url_allowed("", main, new), new);
            assert_eq!(
                is_navigation_url_allowed("about:srcdoc", main, new),
                !main && !new
            );
        }
        assert!(
            normalize_user_input("about:srcdoc").is_err(),
            "address bar rejects srcdoc"
        );
    }

    #[test]
    fn completes_https_for_hostnames_and_public_ips() {
        assert_eq!(
            normalize_user_input("vault.bitwarden.com").unwrap(),
            NavigationTarget::Url("https://vault.bitwarden.com/".into()),
            "bare domain completes to https"
        );
        assert_eq!(
            normalize_user_input("example.com/login?next=%2Fhome#form").unwrap(),
            NavigationTarget::Url("https://example.com/login?next=%2Fhome#form".into()),
            "domain with path/query/fragment preserves components under https"
        );
        assert_eq!(
            normalize_user_input("1.1.1.1").unwrap(),
            NavigationTarget::Url("https://1.1.1.1/".into()),
            "public IPv4 completes to https"
        );
        assert_eq!(
            normalize_user_input("[2606:4700:4700::1111]").unwrap(),
            NavigationTarget::Url("https://[2606:4700:4700::1111]/".into()),
            "public IPv6 completes to https"
        );
        assert_eq!(
            normalize_user_input("example.com:443/app").unwrap(),
            NavigationTarget::Url("https://example.com/app".into()),
            "explicit port 443 completes to https and folds default port"
        );
    }

    #[test]
    fn completes_http_for_localhost_loopback_and_dev_ports() {
        assert_eq!(
            normalize_user_input("localhost").unwrap(),
            NavigationTarget::Url("http://localhost/".into()),
            "bare localhost completes to http"
        );
        assert_eq!(
            normalize_user_input("localhost:5173/dashboard").unwrap(),
            NavigationTarget::Url("http://localhost:5173/dashboard".into()),
            "localhost with dev port completes to http"
        );
        assert_eq!(
            normalize_user_input("127.0.0.1:8080/health").unwrap(),
            NavigationTarget::Url("http://127.0.0.1:8080/health".into()),
            "IPv4 loopback with port completes to http"
        );
        assert_eq!(
            normalize_user_input("[::1]:3000").unwrap(),
            NavigationTarget::Url("http://[::1]:3000/".into()),
            "IPv6 loopback with port completes to http"
        );
        assert_eq!(
            normalize_user_input("intranet:5006").unwrap(),
            NavigationTarget::Url("http://intranet:5006/".into()),
            "single-label LAN host with explicit port completes to http"
        );
    }

    #[test]
    fn search_presets_validate_and_fall_back_safely() {
        use SearchEnginePreset::{Custom, DuckDuckGo, Google};
        assert_eq!(
            effective_search_template(Google, None),
            "https://www.google.com/search?q={query}"
        );
        assert_eq!(
            effective_search_template(DuckDuckGo, None),
            "https://duckduckgo.com/?q={query}"
        );
        assert_eq!(
            effective_search_template(Custom, None),
            GOOGLE_SEARCH_TEMPLATE
        );
        for raw in [
            "",
            "  ",
            "https://example.com/",
            "javascript:{query}",
            "file:///{query}",
            "data:,{query}",
            "https://?q={query}",
            "https:///search?q={query}",
            "https://host/\n{query}",
        ] {
            assert!(
                validate_custom_search_template(raw).is_err(),
                "accepted {raw:?}"
            );
            assert_eq!(
                effective_search_template(Custom, Some(raw)),
                GOOGLE_SEARCH_TEMPLATE
            );
        }
        for raw in [
            "https://example.com/search?q={query}",
            "http://localhost:3000/{query}",
        ] {
            assert_eq!(
                effective_search_template(Custom, Some(&format!(" {raw} "))),
                raw
            );
        }
    }

    #[test]
    fn falls_back_to_search_for_queries_and_keywords() {
        let res = normalize_user_input("rust wkwebview datastore").unwrap();
        assert_eq!(
            res,
            NavigationTarget::Search {
                query: "rust wkwebview datastore".into(),
                url: "https://www.google.com/search?q=rust+wkwebview+datastore".into(),
            },
            "multi-word query falls back to search URL"
        );

        let single = normalize_user_input("starstream").unwrap();
        assert!(
            matches!(single, NavigationTarget::Search { .. }),
            "single bare keyword without TLD or port falls back to search"
        );

        let colon_query = normalize_user_input("error: borrow of moved value").unwrap();
        assert!(
            matches!(colon_query, NavigationTarget::Search { .. }),
            "natural language query with colon falls back to search"
        );
    }

    #[test]
    fn rejects_dangerous_and_unsupported_schemes() {
        let blocked = [
            "javascript:alert(1)",
            "  JaVa\tScRiPt:alert(document.domain)",
            "javascript: alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "blob:https://example.com/uuid",
            "about:srcdoc",
            "ftp://ftp.example.com/pub",
        ];
        for sample in blocked {
            assert!(
                matches!(
                    normalize_user_input(sample),
                    Err(UrlInputError::BlockedScheme(_))
                ),
                "user input must block dangerous scheme: {sample}"
            );
            assert!(
                sanitize_navigable_url(sample).is_err(),
                "navigable sanitizer must reject: {sample}"
            );
            assert!(
                sanitize_external_http_url(sample).is_err(),
                "external sync sanitizer must reject: {sample}"
            );
        }

        assert_eq!(
            sanitize_navigable_url("about:blank").unwrap(),
            "about:blank",
            "about:blank is valid for internal empty tabs"
        );
        assert!(
            sanitize_external_http_url("about:blank").is_err(),
            "about:blank must not be accepted as an external HTTP origin"
        );
    }

    #[test]
    fn extracts_normalized_origin_and_registrable_etld_plus_one() {
        let origin = WebOrigin::from_url_str("HTTPS://Sub.Example.CO.JP:443/login?x=1").unwrap();
        assert_eq!(origin.scheme, HttpScheme::Https, "scheme normalized");
        assert_eq!(origin.host, "sub.example.co.jp", "host lowercased");
        assert_eq!(origin.port, 443, "default https port resolved");
        assert!(origin.is_default_port(), "443 is default for https");
        assert_eq!(
            origin.to_string(),
            "https://sub.example.co.jp",
            "default port omitted in canonical string"
        );
        assert_eq!(
            origin.registrable_domain().as_deref(),
            Some("example.co.jp"),
            "PSL resolves multi-label public suffix co.jp"
        );

        let gh_pages = WebOrigin::from_url_str("https://alice.github.io/project").unwrap();
        assert_eq!(
            gh_pages.registrable_domain().as_deref(),
            Some("alice.github.io"),
            "multi-tenant private suffix github.io isolates tenant subdomains"
        );

        let bare_suffix = WebOrigin::from_url_str("https://co.jp/").unwrap();
        assert_eq!(
            bare_suffix.registrable_domain(),
            None,
            "bare public suffix has no registrable domain"
        );

        let local = WebOrigin::from_url_str("http://localhost:3000/api").unwrap();
        assert!(local.is_loopback(), "localhost recognized as loopback");
        assert_eq!(
            local.registrable_domain(),
            None,
            "localhost has no eTLD+1 registrable domain"
        );

        let userinfo_phish =
            WebOrigin::from_url_str("https://vault.bitwarden.com@phishing.evil.example/login")
                .unwrap();
        assert_eq!(
            userinfo_phish.host, "phishing.evil.example",
            "userinfo prefix never spoofs WebOrigin host"
        );
    }

    #[test]
    fn normalizes_trailing_dot_fqdn_and_isolates_localhost_local_and_bare_dot() {
        for invalid in [
            "https://.",
            "https://./",
            "https://..",
            "https://example.com../",
            "https://.example.com/",
            "https://example..com/",
        ] {
            assert!(
                sanitize_external_http_url(invalid).is_err(),
                "invalid dot/trailing-dot host must be rejected: {invalid}"
            );
            assert!(
                WebOrigin::from_url_str(invalid).is_none(),
                "WebOrigin must reject invalid dot host: {invalid}"
            );
        }

        assert_eq!(
            sanitize_external_http_url("https://Example.COM./login?x=1").unwrap(),
            "https://example.com/login?x=1",
            "FQDN trailing dot must be stripped during canonicalization"
        );
        let fqdn_origin = WebOrigin::from_url_str("https://sub.example.co.jp./path").unwrap();
        assert_eq!(
            fqdn_origin.host, "sub.example.co.jp",
            "WebOrigin strips trailing dot from non-IP hostname"
        );
        assert_eq!(
            fqdn_origin.registrable_domain().as_deref(),
            Some("example.co.jp"),
            "PSL resolves normalized FQDN"
        );

        let local_a = WebOrigin::from_url_str("https://a.service.localhost./").unwrap();
        let local_b = WebOrigin::from_url_str("https://b.service.localhost./").unwrap();
        assert!(
            local_a.is_loopback() && local_b.is_loopback(),
            "trailing-dot .localhost. subdomains must be recognized as loopback"
        );
        assert_eq!(
            local_a.registrable_domain(),
            None,
            "a.service.localhost. must have no registrable domain"
        );
        assert_eq!(
            local_b.registrable_domain(),
            None,
            "b.service.localhost. must have no registrable domain"
        );
        assert_ne!(
            local_a.host, local_b.host,
            "distinct .localhost. services remain distinct hosts"
        );

        let root_localhost = WebOrigin::from_url_str("http://localhost.:3000/").unwrap();
        assert_eq!(
            root_localhost.host, "localhost",
            "localhost. normalizes to localhost"
        );
        assert!(
            root_localhost.is_loopback(),
            "localhost. is recognized as loopback"
        );
        assert_eq!(
            normalize_user_input("localhost.").unwrap(),
            NavigationTarget::Url("http://localhost/".into()),
            "bare localhost. completes to http://localhost/"
        );
        assert_eq!(
            normalize_user_input("example.com./path").unwrap(),
            NavigationTarget::Url("https://example.com/path".into()),
            "bare FQDN with trailing dot completes to canonical https URL"
        );

        let mdns_a = WebOrigin::from_url_str("https://a.nas.local./").unwrap();
        let mdns_b = WebOrigin::from_url_str("https://b.nas.local./").unwrap();
        assert_eq!(
            mdns_a.registrable_domain(),
            None,
            "trailing-dot .local. host must not produce PSL registrable domain"
        );
        assert_eq!(
            mdns_b.registrable_domain(),
            None,
            "trailing-dot .local. sibling must not produce PSL registrable domain"
        );
    }

    #[test]
    fn validates_custom_search_template_scheme_and_placeholder_fallback() {
        for bad_tpl in [
            "javascript:alert('{query}')",
            "  JaVaScRiPt:alert('{query}')",
            "javascript:alert(1)",
            "data:text/html,{query}",
            "file:///etc/{query}",
            "ftp://files.example.com/{query}",
        ] {
            assert!(
                matches!(
                    normalize_user_input_with_search("rust wkwebview", bad_tpl),
                    Err(UrlInputError::BlockedScheme(_))
                ),
                "non-HTTP(S) search_template must be rejected: {bad_tpl}"
            );
        }

        let fallback_no_placeholder =
            normalize_user_input_with_search("rust wkwebview", "https://search.example.com/search")
                .unwrap();
        assert_eq!(
            fallback_no_placeholder,
            NavigationTarget::Search {
                query: "rust wkwebview".into(),
                url: "https://www.google.com/search?q=rust+wkwebview".into(),
            },
            "template missing {{query}} placeholder must substitute DEFAULT_SEARCH_TEMPLATE cleanly"
        );

        let fallback_empty_tpl = normalize_user_input_with_search("rust wkwebview", "").unwrap();
        assert_eq!(
            fallback_empty_tpl,
            NavigationTarget::Search {
                query: "rust wkwebview".into(),
                url: "https://www.google.com/search?q=rust+wkwebview".into(),
            },
            "empty search_template must fall back to DEFAULT_SEARCH_TEMPLATE without leftover {{query}}"
        );

        let custom_valid =
            normalize_user_input_with_search("rust wkwebview", "https://kagi.com/search?q={query}")
                .unwrap();
        assert_eq!(
            custom_valid,
            NavigationTarget::Search {
                query: "rust wkwebview".into(),
                url: "https://kagi.com/search?q=rust+wkwebview".into(),
            },
            "valid HTTPS custom search_template substitutes encoded query"
        );
    }
}
