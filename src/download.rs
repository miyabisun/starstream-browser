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
}
