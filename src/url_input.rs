//! Address-bar URL normalization, dangerous scheme filtering, and origin / `eTLD+1` extraction.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};
use url::Url;

pub const BLANK_URL: &str = "about:blank";
pub const DEFAULT_SEARCH_TEMPLATE: &str = "https://duckduckgo.com/?q={query}";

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
        if self.is_ip_address() || self.is_loopback() || !self.host.contains('.') {
            return None;
        }
        if self
            .host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("local"))
        {
            return None;
        }
        psl::domain_str(&self.host).map(str::to_owned)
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

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost")
        || host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("localhost"))
    {
        return true;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    parse_strict_ipv4(host).is_some_and(|ip| ip.is_loopback())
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

fn build_search_target(query: &str, search_template: &str) -> NavigationTarget {
    let clean_query: String = query
        .chars()
        .filter(|c| !c.is_ascii_control())
        .collect::<String>();
    let encoded: String = url::form_urlencoded::byte_serialize(clean_query.as_bytes()).collect();
    let url = if search_template.contains("{query}") {
        search_template.replace("{query}", &encoded)
    } else {
        format!("{DEFAULT_SEARCH_TEMPLATE}{encoded}")
    };
    NavigationTarget::Search {
        query: clean_query,
        url,
    }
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

    let parsed =
        Url::parse(trimmed).map_err(|e| UrlInputError::InvalidUrl(format!("parse error: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(UrlInputError::BlockedScheme(parsed.scheme().to_owned()));
    }
    let Some(host) = parsed.host_str() else {
        return Err(UrlInputError::InvalidUrl("missing host".into()));
    };
    if host.is_empty() {
        return Err(UrlInputError::InvalidUrl("empty host".into()));
    }
    Ok(parsed.into())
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
        return Ok(build_search_target(trimmed, search_template));
    }

    if let Some(completed) = try_complete_bare_host_input(trimmed)? {
        return Ok(NavigationTarget::Url(completed));
    }

    Ok(build_search_target(trimmed, search_template))
}

fn try_complete_bare_host_input(trimmed: &str) -> Result<Option<String>, UrlInputError> {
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
        } else if ipv6.is_loopback() || port.is_some() {
            "http"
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
        } else if ipv4.is_loopback() || port.is_some() {
            "http"
        } else {
            "https"
        };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    if is_loopback_host(host_part) {
        let scheme = if port == Some(443) { "https" } else { "http" };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    if let Some(p) = port
        && is_plausible_hostname(host_part)
    {
        let scheme = if p == 443 { "https" } else { "http" };
        let candidate = format!("{scheme}://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    if has_valid_domain_tld(host_part) {
        let candidate = format!("https://{trimmed}");
        return sanitize_external_http_url(&candidate).map(Some);
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_https_for_hostnames_and_public_ips() {
        assert_eq!(
            normalize_user_input("vault.sis.jp").unwrap(),
            NavigationTarget::Url("https://vault.sis.jp/".into()),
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
            normalize_user_input("homeserver:5006").unwrap(),
            NavigationTarget::Url("http://homeserver:5006/".into()),
            "single-label LAN host with explicit port completes to http"
        );
    }

    #[test]
    fn falls_back_to_search_for_queries_and_keywords() {
        let res = normalize_user_input("rust wkwebview datastore").unwrap();
        assert_eq!(
            res,
            NavigationTarget::Search {
                query: "rust wkwebview datastore".into(),
                url: "https://duckduckgo.com/?q=rust+wkwebview+datastore".into(),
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
            WebOrigin::from_url_str("https://vault.sis.jp@phishing.evil.example/login").unwrap();
        assert_eq!(
            userinfo_phish.host, "phishing.evil.example",
            "userinfo prefix never spoofs WebOrigin host"
        );
    }
}
