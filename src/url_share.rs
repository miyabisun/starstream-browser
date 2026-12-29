//! Generic URL sharing webhook endpoint validation, payload construction, and async JSON POST.

use crate::{url_clean::UrlCleanRule, workspace::WindowId};
use serde::{Deserialize, Serialize};
use std::{sync::mpsc, time::Duration};

const INVALID_ENDPOINT: &str = "共有先のエンドポイント URL を確認してください。";
const MISSING_ENDPOINT: &str = "共有先のエンドポイント URL が設定されていません。";
const UNSUPPORTED_URL: &str = "共有できる HTTP または HTTPS の URL ではありません。";
const CONNECT_ERROR: &str = "共有先サーバーに接続できません。";

pub const MAX_TITLE_CHARS: usize = 500;
pub const MAX_SELECTION_CHARS: usize = 4000;
pub const MAX_EXCERPT_CHARS: usize = 4000;

/// Origin of a URL share action.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ShareSource {
    Page,
    Link,
}

/// JSON body posted to the configured sharing endpoint.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SharePayload {
    pub url: String,
    pub source: ShareSource,
    pub title: Option<String>,
    pub selection: Option<String>,
    pub excerpt: Option<String>,
}

/// Validates and normalizes a user-configured sharing endpoint URL.
///
/// Unlike `url_clean_sync::normalize_url`, this preserves the full user-specified
/// path (such as `/api/inbox`) and any optional query string verbatim.
pub fn normalize_endpoint_url(input: &str) -> Result<Option<String>, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.chars().any(|c| c.is_control() || c == '\\') || raw.contains('#') {
        return Err(INVALID_ENDPOINT.into());
    }
    let after_scheme = raw.split_once("://").ok_or(INVALID_ENDPOINT)?.1;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .ok_or(INVALID_ENDPOINT)?;
    if authority.is_empty() || authority.contains('@') {
        return Err(INVALID_ENDPOINT.into());
    }
    let parsed = url::Url::parse(raw).map_err(|_| INVALID_ENDPOINT)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(INVALID_ENDPOINT.into());
    }
    Ok(Some(parsed.as_str().to_owned()))
}

fn normalize_optional_text(raw: Option<&str>, max_chars: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_chars).collect())
}

fn normalize_excerpt(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let mut out = String::new();
    let mut count = 0usize;
    for word in raw.split_whitespace() {
        if count >= MAX_EXCERPT_CHARS {
            break;
        }
        if !out.is_empty() {
            if count + 1 >= MAX_EXCERPT_CHARS {
                break;
            }
            out.push(' ');
            count += 1;
        }
        let remaining = MAX_EXCERPT_CHARS - count;
        for ch in word.chars().take(remaining) {
            out.push(ch);
            count += 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Builds a normalized [`SharePayload`] after applying URL query-cleaning rules.
pub fn build_payload(
    raw_url: &str,
    rules: &[UrlCleanRule],
    source: ShareSource,
    title: Option<&str>,
    selection: Option<&str>,
    excerpt: Option<&str>,
) -> Result<SharePayload, String> {
    if !crate::url_clean::can_copy(raw_url) {
        return Err(UNSUPPORTED_URL.into());
    }
    let url = crate::url_clean::clean_url(raw_url, rules);
    Ok(SharePayload {
        url,
        source,
        title: normalize_optional_text(title, MAX_TITLE_CHARS),
        selection: normalize_optional_text(selection, MAX_SELECTION_CHARS),
        excerpt: match source {
            ShareSource::Page => normalize_excerpt(excerpt),
            ShareSource::Link => None,
        },
    })
}

/// Sends a JSON `POST` request to the configured sharing endpoint without following redirects.
pub fn post_share(endpoint: &str, payload: &SharePayload) -> Result<(), String> {
    let endpoint = normalize_endpoint_url(endpoint)?.ok_or(MISSING_ENDPOINT)?;
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .new_agent();
    let response = agent
        .post(&endpoint)
        .send_json(payload)
        .map_err(|_| CONNECT_ERROR.to_owned())?;
    let status = response.status().as_u16();
    if (200..=299).contains(&status) {
        Ok(())
    } else {
        Err(format!("URLの送信に失敗しました（HTTP {status}）。"))
    }
}

/// Completed background share delivery reported back to the controller.
#[derive(Debug)]
pub struct ShareCompletion {
    pub window_id: WindowId,
    pub url: String,
    pub result: Result<(), String>,
}

/// Non-blocking dispatcher that posts share payloads on background threads.
pub(crate) struct Dispatcher {
    tx: mpsc::Sender<ShareCompletion>,
    rx: mpsc::Receiver<ShareCompletion>,
}

impl Default for Dispatcher {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self { tx, rx }
    }
}

impl Dispatcher {
    pub fn start(&self, window_id: WindowId, endpoint: String, payload: SharePayload) {
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result = post_share(&endpoint, &payload);
            let _ = tx.send(ShareCompletion {
                window_id,
                url: payload.url,
                result,
            });
            #[cfg(target_os = "macos")]
            crate::macos::wake_url_share();
        });
    }

    pub fn drain(&self) -> Vec<ShareCompletion> {
        let mut completed = Vec::new();
        while let Ok(item) = self.rx.try_recv() {
            completed.push(item);
        }
        completed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::url_clean::default_url_clean_rules;

    #[test]
    fn normalizes_valid_endpoints_while_preserving_path_and_query() {
        assert_eq!(
            normalize_endpoint_url("   ").unwrap(),
            None,
            "whitespace-only input clears endpoint"
        );
        assert_eq!(
            normalize_endpoint_url(" https://example.com/api/inbox ").unwrap(),
            Some("https://example.com/api/inbox".into()),
            "explicit path is preserved without adding trailing slash"
        );
        assert_eq!(
            normalize_endpoint_url("https://example.com/api/inbox/").unwrap(),
            Some("https://example.com/api/inbox/".into()),
            "explicit trailing slash is preserved"
        );
        assert_eq!(
            normalize_endpoint_url("HTTP://Example.COM:8080/v1/share?token=abc&mode=fast").unwrap(),
            Some("http://example.com:8080/v1/share?token=abc&mode=fast".into()),
            "port, path, and query string are preserved"
        );
        assert_eq!(
            normalize_endpoint_url("https://example.com").unwrap(),
            Some("https://example.com/".into()),
            "root-only URL uses canonical root path"
        );
    }

    #[test]
    fn rejects_invalid_or_unsafe_endpoint_urls() {
        for bad in [
            "ftp://example.com/api/inbox",
            "file:///tmp/inbox",
            "javascript:alert(1)",
            "http:example.com/api/inbox",
            "https://",
            "https://user@example.com/api/inbox",
            "https://user:pass@example.com/api/inbox",
            "https://example.com/api/inbox#frag",
            "https://example.com/api/inbox#",
            "https://example.com/api\\inbox",
            "https://example.com/api\ninbox",
            "https://example.com/api\tinbox",
            "https://example.com/api/inbox\u{0000}",
            "https://example.com/api\u{0007}inbox",
            "not a url",
        ] {
            assert!(
                normalize_endpoint_url(bad).is_err(),
                "expected invalid endpoint to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn builds_page_and_link_payloads_with_cleaning_and_excerpt_limits() {
        let rules = default_url_clean_rules();
        let long_excerpt = format!("  hello\n\t world   {} ", "あ".repeat(4500));
        let page = build_payload(
            "https://example.com/post/123?utm_source=x&keep=1",
            &rules,
            ShareSource::Page,
            Some("  Example Title  "),
            Some("  Selected quote  "),
            Some(&long_excerpt),
        )
        .unwrap();
        assert_eq!(
            page.url, "https://example.com/post/123?keep=1",
            "tracking parameters must be cleaned before sharing"
        );
        assert_eq!(page.source, ShareSource::Page, "source must be page");
        assert_eq!(
            page.title.as_deref(),
            Some("Example Title"),
            "title must be trimmed"
        );
        assert_eq!(
            page.selection.as_deref(),
            Some("Selected quote"),
            "selection must be trimmed"
        );
        let excerpt = page.excerpt.as_deref().expect("page excerpt must exist");
        assert!(
            excerpt.starts_with("hello world あ"),
            "excerpt whitespace must be normalized"
        );
        assert_eq!(
            excerpt.chars().count(),
            MAX_EXCERPT_CHARS,
            "page excerpt must be truncated to 4000 characters"
        );

        let link = build_payload(
            "https://youtube.com/watch?v=abc&si=junk&t=42",
            &rules,
            ShareSource::Link,
            Some("   "),
            Some(""),
            Some("should never appear on link shares"),
        )
        .unwrap();
        assert_eq!(
            link.url, "https://youtube.com/watch?v=abc&t=42",
            "link URL must apply cleaning rules"
        );
        assert_eq!(link.source, ShareSource::Link, "source must be link");
        assert_eq!(link.title, None, "blank title must serialize as null");
        assert_eq!(
            link.selection, None,
            "empty selection must serialize as null"
        );
        assert_eq!(
            link.excerpt, None,
            "link share must always set excerpt null"
        );

        let json = serde_json::to_value(&link).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "url": "https://youtube.com/watch?v=abc&t=42",
                "source": "link",
                "title": null,
                "selection": null,
                "excerpt": null
            }),
            "serialized JSON keys and null values must match webhook contract"
        );
    }

    #[test]
    fn rejects_non_http_urls_when_building_payload() {
        let rules = default_url_clean_rules();
        for raw in ["about:blank", "file:///tmp/test.html", "javascript:void(0)"] {
            assert!(
                build_payload(raw, &rules, ShareSource::Page, None, None, None).is_err(),
                "non-HTTP URL must not be shareable: {raw}"
            );
        }
    }
}
