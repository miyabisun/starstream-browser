use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UrlCleanRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub host_pattern: String,
    pub path_prefix: String,
    pub mode: UrlCleanMode,
    pub params: Vec<String>,
}

#[derive(Copy, Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UrlCleanMode {
    Allowlist,
    Denylist,
}

fn valid_host(host: &str) -> bool {
    host == "*"
        || (host.len() <= 253
            && host
                .strip_prefix("*.")
                .unwrap_or(host)
                .split('.')
                .all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
}

fn invalid(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, '?' | '#')
}

pub fn normalize(mut rules: Vec<UrlCleanRule>) -> Result<Vec<UrlCleanRule>, String> {
    if rules.len() > 256 {
        return Err("ルールは256件までです。".into());
    }
    let mut ids = HashSet::new();
    for (i, r) in rules.iter_mut().enumerate() {
        let error = |field: &str| format!("ルール{}の{field}を確認してください。", i + 1);
        r.id = r.id.trim().to_owned();
        if r.id.is_empty() || r.id.chars().count() > 128 || !ids.insert(r.id.clone()) {
            return Err(error("id"));
        }
        r.name = r.name.trim().to_owned();
        if r.name.is_empty() || r.name.chars().count() > 120 {
            return Err(error("ルール名"));
        }
        r.host_pattern = r.host_pattern.trim().to_ascii_lowercase();
        if !valid_host(&r.host_pattern) {
            return Err(error("対象ホスト"));
        }
        r.path_prefix = r.path_prefix.trim().to_owned();
        let path = &r.path_prefix;
        if (!path.is_empty() && !path.starts_with('/'))
            || path.chars().count() > 256
            || path.contains(invalid)
        {
            return Err(error("パス条件"));
        }
        if r.params.len() > 128 {
            return Err(error("パラメータ"));
        }
        let mut seen = HashSet::new();
        for p in &mut r.params {
            *p = p.trim().to_owned();
            if p.is_empty()
                || p.chars().count() > 128
                || p.contains(invalid)
                || p.contains(['=', '&'])
            {
                return Err(error("パラメータ"));
            }
        }
        r.params.retain(|p| seen.insert(p.clone()));
    }
    Ok(rules)
}

pub fn default_url_clean_rules() -> Vec<UrlCleanRule> {
    use UrlCleanMode::{Allowlist, Denylist};
    let preset = |id: &str, name: &str, host: &str, path: &str, mode, keys: &[&str]| UrlCleanRule {
        id: format!("preset-{id}"),
        name: name.into(),
        enabled: true,
        host_pattern: host.into(),
        path_prefix: path.into(),
        mode,
        params: keys.iter().map(|k| (*k).into()).collect(),
    };
    vec![
        preset(
            "youtube-watch",
            "YouTube 動画",
            "youtube.com",
            "/watch",
            Allowlist,
            &["v", "t", "list"],
        ),
        preset(
            "youtu-be",
            "YouTube 短縮 URL",
            "youtu.be",
            "",
            Allowlist,
            &["t"],
        ),
        preset(
            "youtube-shorts",
            "YouTube ショート",
            "youtube.com",
            "/shorts/",
            Allowlist,
            &[],
        ),
        preset(
            "x-status",
            "X ポスト",
            "x.com",
            "/*/status/*",
            Allowlist,
            &[],
        ),
        preset(
            "twitter-status",
            "Twitter ポスト",
            "twitter.com",
            "/*/status/*",
            Allowlist,
            &[],
        ),
        preset(
            "common-tracking",
            "共通トラッキングパラメータ",
            "*",
            "",
            Denylist,
            &[
                "utm_*", "fbclid", "gclid", "yclid", "mc_cid", "mc_eid", "si", "ref_src",
                "ref_url", "igshid",
            ],
        ),
    ]
}

impl UrlCleanRule {
    fn matches(&self, host: &str, path: &str) -> bool {
        let pattern = &self.host_pattern;
        let suffix = pattern.strip_prefix("*.").unwrap_or(pattern);
        if !self.enabled
            || !(pattern == "*"
                || pattern == host
                || host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.')))
        {
            return false;
        }
        let prefix = &self.path_prefix;
        if prefix.contains('*') {
            let mut segments = path.split('/');
            prefix.split('/').all(|p| {
                segments
                    .next()
                    .is_some_and(|s| p == s || (p == "*" && !s.is_empty()))
            })
        } else {
            path.strip_prefix(prefix).is_some_and(|tail| {
                tail.is_empty() || prefix.ends_with('/') || tail.starts_with('/')
            })
        }
    }

    fn includes(&self, key: &str) -> bool {
        self.params
            .iter()
            .any(|p| p.strip_suffix('*').map_or(p == key, |s| key.starts_with(s)))
    }
}

fn http_url(raw: &str) -> Option<url::Url> {
    url::Url::parse(raw)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
}

pub fn can_copy(raw: &str) -> bool {
    http_url(raw).is_some()
}

pub fn clean_url(raw: &str, rules: &[UrlCleanRule]) -> String {
    let Some(url) = http_url(raw) else {
        return raw.into();
    };
    let (base, fragment) = raw.split_at(raw.find('#').unwrap_or(raw.len()));
    let Some((prefix, query)) = base.split_once('?') else {
        return raw.into();
    };
    let (allow, deny): (Vec<_>, Vec<_>) = rules
        .iter()
        .filter(|r| r.matches(url.host_str().unwrap_or_default(), url.path()))
        .partition(|r| r.mode == UrlCleanMode::Allowlist);
    // Decode only for matching. Keep original escaping, repeated keys and bare flags.
    let kept = query
        .split('&')
        .filter(|pair| {
            let Some((key, _)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
                return false;
            };
            (allow.is_empty() || allow.iter().any(|r| r.includes(&key)))
                && !deny.iter().any(|r| r.includes(&key))
        })
        .collect::<Vec<_>>()
        .join("&");
    if kept.is_empty() {
        format!("{prefix}{fragment}")
    } else {
        format!("{prefix}?{kept}{fragment}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_count_host_and_path_limits() {
        let mut rule = default_url_clean_rules().remove(0);
        let label = "z".repeat(63);
        rule.host_pattern = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        let batch: Vec<_> = (0..=256)
            .map(|i| UrlCleanRule {
                id: i.to_string(),
                ..rule.clone()
            })
            .collect();
        assert!(normalize(batch[..256].to_vec()).is_ok());
        assert!(normalize(batch).is_err());
        rule.host_pattern.push('a');
        assert!(normalize(vec![rule.clone()]).is_err());
        for host in ["*.", "例.com", "-a", "a-", "a..b", &"a".repeat(64)] {
            rule.host_pattern = host.into();
            assert!(normalize(vec![rule.clone()]).is_err());
        }
        rule.host_pattern = "*".into();
        for path in ["watch", "/a b", "/a#b", "/a?b", "/a\u{1}b"] {
            rule.path_prefix = path.into();
            assert!(normalize(vec![rule.clone()]).is_err());
        }
        rule.path_prefix = String::new();
        rule.params = vec!["a".repeat(129)];
        assert!(normalize(vec![rule]).is_err());
    }

    #[test]
    fn presets() {
        let r = default_url_clean_rules();
        for (base, q, expected) in [
            (
                "youtube.com/watch",
                "?v=a&si=j&t=42&list=b",
                "?v=a&t=42&list=b",
            ),
            ("www.youtube.com/watch/a", "?a=x", ""),
            ("m.youtube.com/watch", "?a=x", ""),
            ("notyoutube.com/watch", "?a=x", "?a=x"),
            ("youtube.com/watching", "?a=x", "?a=x"),
            ("youtube.com/shorts/abc", "?v=a", ""),
            ("youtu.be/a", "?t=1&v=a", "?t=1"),
            ("x.com/a/status/12/photo/1", "?s=1", ""),
            ("twitter.com/a/status/12", "?s=1", ""),
            ("x.com/search", "?q=test", "?q=test"),
            (
                "example.com:8888/path",
                "?utm_x=1&UTM_X=2&a=%20&a=b&%73i=x",
                "?UTM_X=2&a=%20&a=b",
            ),
        ] {
            assert_eq!(
                clean_url(&format!("https://{base}{q}#f"), &r),
                format!("https://{base}{expected}#f")
            );
        }
        for raw in ["about:blank", "bad?si=1", "ftp://example.com/?si=1"] {
            assert_eq!(clean_url(raw, &r), raw);
        }
    }

    #[test]
    fn union_then_deny() {
        let mut r = default_url_clean_rules();
        let mut a = r[0].clone();
        a.host_pattern = "*.example.com".into();
        a.params = vec!["si".into(), "a".into()];
        let mut b = a.clone();
        b.params = vec!["b".into()];
        r.extend([a, b]);
        assert_eq!(
            clean_url("http://x.y.example.com/watch?a&b&si&c", &r),
            "http://x.y.example.com/watch?a&b"
        );
        assert_eq!(
            clean_url("http://example.com/watch?c", &r),
            "http://example.com/watch?c"
        );
        r.last_mut().unwrap().enabled = false;
        assert_eq!(
            clean_url("http://x.example.com/watch?b", &r),
            "http://x.example.com/watch"
        );
    }

    #[test]
    fn limits() {
        let mut a = default_url_clean_rules().remove(0);
        a.host_pattern = " *.EXAMPLE.COM ".into();
        a.params = vec![" b ".into(), "a".into(), "b".into()];
        let mut a = normalize(vec![a]).unwrap().remove(0);
        assert_eq!(a.params, ["b", "a"]);
        assert_eq!(a.host_pattern, "*.example.com");
        assert!(normalize(vec![a.clone(), a.clone()]).is_err());
        a.id = "a".repeat(128);
        a.name = "あ".repeat(120);
        a.path_prefix = "/".repeat(256);
        a.params = vec!["a".repeat(128); 128];
        assert!(normalize(vec![a.clone()]).is_ok());
        for field in ["id", "name", "path_prefix", "host_pattern", "params"] {
            let mut v = serde_json::to_value(&a).unwrap();
            v[field] = if field == "params" {
                serde_json::json!(vec!["a"; 129])
            } else {
                serde_json::json!(format!(
                    "{}x",
                    if field == "host_pattern" {
                        "-"
                    } else {
                        v[field].as_str().unwrap()
                    }
                ))
            };
            assert!(normalize(vec![serde_json::from_value(v).unwrap()]).is_err());
        }
        for p in ["", "a b", "&", "=", "?", "#", "\u{1}"] {
            a.params = vec![p.into()];
            assert!(normalize(vec![a.clone()]).is_err());
        }
    }
}
