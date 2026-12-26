use crate::url_input::{
    is_blob_http_url, is_navigation_url_allowed, sanitize_external_http_url,
    strip_ascii_prefix_ignore_case,
};
use std::{
    collections::HashSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Mutex,
};
use url::Url;

pub fn is_attachment_content_disposition(header_value: &str) -> bool {
    header_value
        .trim_start()
        .split(|c: char| c == ';' || c.is_whitespace())
        .next()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("attachment"))
}

pub fn is_download_redirect_url_allowed(raw: &str) -> bool {
    sanitize_external_http_url(raw).is_ok()
}

pub fn is_download_url_allowed(raw: &str) -> bool {
    strip_ascii_prefix_ignore_case(raw, "data:").is_some()
        || strip_ascii_prefix_ignore_case(raw, "blob:null/").is_some()
        || is_blob_http_url(raw)
        || is_download_redirect_url_allowed(raw)
}

pub fn download_referer_header(page_url: &str, target_url: &str) -> Option<String> {
    let clean_page = sanitize_external_http_url(page_url).ok()?;
    let clean_target = sanitize_external_http_url(target_url).ok()?;
    let mut page = Url::parse(&clean_page).ok()?;
    let target = Url::parse(&clean_target).ok()?;

    let _ = page.set_username("");
    let _ = page.set_password(None);
    page.set_fragment(None);

    if page.origin() == target.origin() {
        return Some(page.into());
    }
    if page.scheme() == "https" && target.scheme() == "http" {
        return None;
    }
    Some(format!("{}/", page.origin().ascii_serialization()))
}

fn mime_extension_for_download(mime_type: &str) -> Option<&'static str> {
    let essence = mime_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match essence.as_str() {
        "image/jpeg" | "image/jpg" => Some(".jpg"),
        "image/png" => Some(".png"),
        "image/webp" => Some(".webp"),
        "image/gif" => Some(".gif"),
        "image/svg+xml" => Some(".svg"),
        "image/avif" => Some(".avif"),
        "image/bmp" | "image/x-ms-bmp" => Some(".bmp"),
        "image/x-icon" | "image/vnd.microsoft.icon" => Some(".ico"),
        "image/tiff" => Some(".tiff"),
        "image/heic" => Some(".heic"),
        "image/heif" => Some(".heif"),
        "image/apng" => Some(".apng"),
        "video/mp4" => Some(".mp4"),
        "video/webm" => Some(".webm"),
        "video/quicktime" => Some(".mov"),
        "audio/mpeg" => Some(".mp3"),
        "audio/mp4" | "audio/x-m4a" => Some(".m4a"),
        "audio/ogg" => Some(".ogg"),
        "audio/wav" | "audio/x-wav" => Some(".wav"),
        "audio/webm" => Some(".weba"),
        "audio/flac" => Some(".flac"),
        "application/pdf" => Some(".pdf"),
        _ => None,
    }
}

fn has_valid_extension(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    (1..=16).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn resolve_download_filename(suggested: &str, mime_type: Option<&str>) -> String {
    let base = sanitize_download_filename(suggested);
    let Some(ext) = mime_type.and_then(mime_extension_for_download) else {
        return base;
    };
    if has_valid_extension(&base) {
        return base;
    }
    let stem = base.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let stem = if stem.is_empty() { "download" } else { stem };
    sanitize_download_filename(&format!("{stem}{ext}"))
}

pub fn http_download_error_reason(status_code: i64) -> Option<String> {
    (status_code >= 400).then(|| format!("HTTP {status_code}"))
}

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum NavigationActionDecision {
    Cancel = 0,
    Allow = 1,
    Download = 2,
}

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum NavigationResponseDecision {
    Cancel = 0,
    Allow = 1,
    Download = 2,
}

pub fn decide_navigation_action_download(
    should_perform_download: bool,
    raw_url: &str,
    is_main_frame: bool,
    is_new_window: bool,
) -> NavigationActionDecision {
    use NavigationActionDecision::{Allow, Cancel, Download};
    if should_perform_download {
        if is_download_url_allowed(raw_url) {
            Download
        } else {
            Cancel
        }
    } else if is_navigation_url_allowed(raw_url, is_main_frame, is_new_window) {
        Allow
    } else {
        Cancel
    }
}

pub fn decide_navigation_response_policy(
    is_attachment: bool,
    can_show_mime_type: bool,
    response_url: &str,
) -> NavigationResponseDecision {
    use NavigationResponseDecision::{Allow, Cancel, Download};
    if !is_attachment && can_show_mime_type {
        Allow
    } else if is_download_url_allowed(response_url) {
        Download
    } else {
        Cancel
    }
}

fn visible(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

pub fn sanitize_download_filename(suggested: &str) -> String {
    const LIMIT: usize = 220;
    let cleaned: String = suggested
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .chars()
        .filter(|c| visible(*c))
        .collect();
    let name = cleaned
        .trim_end()
        .trim_start_matches(|c: char| c == '.' || c.is_whitespace());
    if name.is_empty() {
        return "download".into();
    }
    if name.len() <= LIMIT {
        return name.into();
    }
    let suffix = name
        .rfind('.')
        .map(|i| &name[i..])
        .filter(|s| (2..=33).contains(&s.len()))
        .unwrap_or_default();
    let prefix = &name[..name.floor_char_boundary(LIMIT - suffix.len())];
    format!("{}{suffix}", prefix.trim_end())
}

pub fn resolve_unique_download_path<S: std::hash::BuildHasher>(
    dir: &Path,
    suggested: &str,
    reserved: &HashSet<PathBuf, S>,
) -> Result<(PathBuf, String), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let base = sanitize_download_filename(suggested);
    let (stem, suffix) = base.split_at(base.rfind('.').unwrap_or(base.len()));
    for index in 0..=u32::MAX {
        let name = if index == 0 {
            base.clone()
        } else {
            format!("{stem} ({index}){suffix}")
        };
        let path = dir.join(&name);
        if path.parent() != Some(dir.as_path()) {
            return Err("Invalid destination".into());
        }
        if reserved.contains(&path) {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((path, name)),
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("No available filename".into())
}

#[derive(Default)]
pub struct DownloadPathRegistry(Mutex<HashSet<PathBuf>>);

impl DownloadPathRegistry {
    pub fn reserve_download_path(
        &self,
        dir: &Path,
        suggested: &str,
    ) -> Result<(PathBuf, String), String> {
        let mut reserved = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = resolve_unique_download_path(dir, suggested, &reserved)?;
        reserved.insert(result.0.clone());
        Ok(result)
    }

    pub fn release_download_path(&self, path: &Path) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(path);
    }
}

pub fn started(filename: &str) -> String {
    format!("「{filename}」のダウンロードを開始しました")
}

pub fn finished(filename: &str) -> String {
    format!("「{filename}」をダウンロードしました")
}

pub fn failed(filename: &str, reason: &str) -> String {
    let mut msg = format!("「{filename}」のダウンロードに失敗しました");
    let safe: String = reason.chars().filter(|c| visible(*c)).take(48).collect();
    if !safe.trim().is_empty() {
        msg.push('（');
        msg.push_str(safe.trim());
        msg.push('）');
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use NavigationActionDecision as Action;
    use NavigationResponseDecision as Response;

    #[test]
    fn disposition_matches_only_complete_type() {
        for header in [
            "attachment",
            "ATTACHMENT; filename=\"a.zip\"",
            " attachment ; filename*=UTF-8''foo.bin",
            "Attachment\tfoo",
        ] {
            assert!(is_attachment_content_disposition(header), "{header}");
        }
        for header in [
            "",
            "inline",
            "inline; filename=\"a.pdf\"",
            "attachment-extra",
            ";attachment",
        ] {
            assert!(!is_attachment_content_disposition(header), "{header}");
        }
    }

    #[test]
    fn downloads_and_redirects_have_distinct_boundaries() {
        for (url, allowed, redirect) in [
            ("http://example.com/", true, true),
            ("https://example.com/", true, true),
            ("blob:http://example.com/id", true, false),
            ("blob:https://example.com/id", true, false),
            ("blob:null/id", true, false),
            ("data:text/plain,x", true, false),
            ("DATA:text/plain,x", true, false),
            ("BLOB:null/id", true, false),
            ("bLoB:NULL/id", true, false),
            ("BLOB:https://example.com/id", true, false),
            ("blob:file:///foo", false, false),
            ("blob:https://", false, false),
            ("javascript:x", false, false),
            ("file:///x", false, false),
            ("ftp://example.com", false, false),
            ("mailto:a@example.com", false, false),
            ("about:blank", false, false),
            ("about:srcdoc", false, false),
            ("", false, false),
        ] {
            assert_eq!(is_download_url_allowed(url), allowed, "{url}");
            assert_eq!(is_download_redirect_url_allowed(url), redirect, "{url}");
            assert_eq!(
                decide_navigation_action_download(true, url, true, true),
                if allowed {
                    Action::Download
                } else {
                    Action::Cancel
                },
                "{url}"
            );
            for (attachment, show) in [(true, true), (true, false), (false, false)] {
                assert_eq!(
                    decide_navigation_response_policy(attachment, show, url),
                    if allowed {
                        Response::Download
                    } else {
                        Response::Cancel
                    },
                    "{url}"
                );
            }
            assert_eq!(
                decide_navigation_response_policy(false, true, url),
                Response::Allow
            );
        }
        assert_eq!(
            decide_navigation_action_download(false, "data:,x", true, false),
            Action::Cancel
        );
        assert_eq!(
            decide_navigation_action_download(false, "about:srcdoc", false, false),
            Action::Allow
        );
        assert_eq!(
            decide_navigation_action_download(false, "about:srcdoc", true, false),
            Action::Cancel
        );
    }

    #[test]
    fn untrusted_names_stay_visible_and_bounded() {
        for (raw, name) in [
            ("../../evil.sh", "evil.sh"),
            (r"C:\dir\evil.exe", "evil.exe"),
            ("a/b/", "b"),
            (" . .bashrc ", "bashrc"),
            (".bashrc", "bashrc"),
            (".", "download"),
            ("..", "download"),
            ("", "download"),
            ("\0x\n\u{85}\u{202e}\u{2066}\u{200e}y", "xy"),
        ] {
            assert_eq!(sanitize_download_filename(raw), name);
        }
        let long = sanitize_download_filename(&format!("{}.zip", "あ".repeat(100)));
        assert_eq!(long, format!("{}.zip", "あ".repeat(72)));
    }

    #[test]
    fn reservation_checks_disk_and_in_flight_paths() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("new");
        let tracker = DownloadPathRegistry::default();
        let (first, name) = tracker
            .reserve_download_path(&dir, "../../file.zip")
            .unwrap();
        assert_eq!(name, "file.zip");
        assert_eq!(first, dir.canonicalize().unwrap().join("file.zip"));
        assert!(!first.exists(), "WebKit requires a new path");
        fs::write(&first, b"original").unwrap();
        tracker.release_download_path(&first);
        let (second, name) = tracker.reserve_download_path(&dir, "file.zip").unwrap();
        assert_eq!(name, "file (1).zip");
        assert_eq!(
            tracker.reserve_download_path(&dir, "file.zip").unwrap().1,
            "file (2).zip"
        );
        tracker.release_download_path(&second);
        assert_eq!(
            tracker.reserve_download_path(&dir, "file.zip").unwrap().0,
            second
        );
        tracker.reserve_download_path(&dir, "README").unwrap();
        assert_eq!(
            tracker.reserve_download_path(&dir, "README").unwrap().1,
            "README (1)"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", dir.join("link")).unwrap();
            assert_eq!(
                tracker.reserve_download_path(&dir, "link").unwrap().1,
                "link (1)"
            );
        }
    }

    #[test]
    fn failure_reason_is_short_and_single_line() {
        assert_eq!(
            failed("a", "\n \u{202e}失敗\t"),
            "「a」のダウンロードに失敗しました（失敗）"
        );
        assert_eq!(failed("a", ""), "「a」のダウンロードに失敗しました");
        assert!(
            failed("a", &"x".repeat(200)).len() < 150,
            "reason should fit the toast"
        );
    }

    #[test]
    fn referer_follows_strict_origin_when_cross_origin() {
        for (page, target, expected) in [
            (
                "https://user:secret@example.com/gallery/1?page=2#section",
                "https://example.com/media/pic.jpg",
                Some("https://example.com/gallery/1?page=2"),
            ),
            (
                "https://example.com:443/a?x=1#frag",
                "https://example.com/b.png",
                Some("https://example.com/a?x=1"),
            ),
            (
                "http://127.0.0.1:8080/links-hub?tab=1#hash",
                "http://127.0.0.1:8080/media/photo?format=png",
                Some("http://127.0.0.1:8080/links-hub?tab=1"),
            ),
            (
                "https://user:pass@example.com/private/path?token=1#h",
                "https://cdn.example.com/media/photo.jpg",
                Some("https://example.com/"),
            ),
            (
                "https://example.com:8443/a/b",
                "https://cdn.example.com/img.png",
                Some("https://example.com:8443/"),
            ),
            (
                "https://example.com:8443/a/b",
                "https://example.com:8444/img.png",
                Some("https://example.com:8443/"),
            ),
            (
                "http://example.com/page?q=1",
                "http://cdn.example.com/img.png",
                Some("http://example.com/"),
            ),
            (
                "http://example.com/page?q=1",
                "https://cdn.example.com/img.png",
                Some("http://example.com/"),
            ),
            (
                "https://example.com/page",
                "http://example.com/img.png",
                None,
            ),
            (
                "https://example.com/page",
                "http://cdn.example.com/img.png",
                None,
            ),
            ("about:blank", "https://example.com/img.png", None),
            ("file:///tmp/page.html", "https://example.com/img.png", None),
            (
                "blob:https://example.com/id",
                "https://example.com/img.png",
                None,
            ),
            ("data:text/html,hello", "https://example.com/img.png", None),
            (
                "https://example.com/page",
                "data:image/png;base64,AA==",
                None,
            ),
            (
                "https://example.com/page",
                "blob:https://example.com/id",
                None,
            ),
            ("", "https://example.com/img.png", None),
        ] {
            assert_eq!(
                download_referer_header(page, target).as_deref(),
                expected,
                "page={page}, target={target}"
            );
        }
    }

    #[test]
    fn mime_completes_missing_or_trailing_dot_extensions_only() {
        for (suggested, mime, expected) in [
            ("Gxxxx", Some("image/jpeg"), "Gxxxx.jpg"),
            ("Gxxxx", Some("IMAGE/JPEG; charset=utf-8"), "Gxxxx.jpg"),
            ("Gxxxx", Some("image/png"), "Gxxxx.png"),
            ("Gxxxx", Some("image/webp"), "Gxxxx.webp"),
            ("Gxxxx", Some("image/gif"), "Gxxxx.gif"),
            ("Gxxxx", Some("image/svg+xml"), "Gxxxx.svg"),
            ("Gxxxx", Some("image/avif"), "Gxxxx.avif"),
            ("Gxxxx", Some("image/bmp"), "Gxxxx.bmp"),
            ("Gxxxx", Some("image/x-icon"), "Gxxxx.ico"),
            ("Gxxxx", Some("image/vnd.microsoft.icon"), "Gxxxx.ico"),
            ("Gxxxx.", Some("image/png"), "Gxxxx.png"),
            ("Gxxxx...", Some("image/webp"), "Gxxxx.webp"),
            ("../../evil/photo", Some("image/jpeg"), "photo.jpg"),
            ("", Some("image/png"), "download.png"),
            ("..", Some("image/gif"), "download.gif"),
            ("photo.jpg", Some("image/png"), "photo.jpg"),
            ("photo.PNG", Some("image/jpeg"), "photo.PNG"),
            ("archive.tar.gz", Some("image/png"), "archive.tar.gz"),
            ("README", Some("text/plain"), "README"),
            ("Gxxxx", Some("application/octet-stream"), "Gxxxx"),
            ("Gxxxx", None, "Gxxxx"),
        ] {
            assert_eq!(
                resolve_download_filename(suggested, mime),
                expected,
                "suggested={suggested}, mime={mime:?}"
            );
        }

        let long = resolve_download_filename(&"あ".repeat(100), Some("image/png"));
        assert!(long.len() <= 220, "bounded filename length: {}", long.len());
        assert!(
            Path::new(&long)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("png")),
            "long extensionless filename should keep completed extension: {long}"
        );

        let temp = tempfile::tempdir().unwrap();
        let tracker = DownloadPathRegistry::default();
        let name = resolve_download_filename("Gxxxx", Some("image/jpeg"));
        let (first, first_name) = tracker.reserve_download_path(temp.path(), &name).unwrap();
        assert_eq!(first_name, "Gxxxx.jpg");
        fs::write(&first, b"img").unwrap();
        tracker.release_download_path(&first);
        let (_, second_name) = tracker.reserve_download_path(temp.path(), &name).unwrap();
        assert_eq!(second_name, "Gxxxx (1).jpg");
    }

    #[test]
    fn http_status_error_rejects_client_and_server_errors() {
        for ok in [-1, 0, 100, 200, 206, 302, 304, 399] {
            assert_eq!(http_download_error_reason(ok), None, "status={ok}");
        }
        for (status, expected) in [
            (400, "HTTP 400"),
            (401, "HTTP 401"),
            (403, "HTTP 403"),
            (404, "HTTP 404"),
            (500, "HTTP 500"),
            (503, "HTTP 503"),
        ] {
            let reason = http_download_error_reason(status);
            assert_eq!(reason.as_deref(), Some(expected), "status={status}");
        }
    }
}
