use crate::url_clean::{UrlCleanRule, normalize};
use serde::Deserialize;
use std::time::Duration;

const INVALID: &str = "同期サーバーの URL を確認してください。";
const RESPONSE: &str = "同期サーバーの応答が不正です。";
pub fn normalize_url(input: &str) -> Result<Option<String>, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let authority = raw
        .split_once("://")
        .ok_or(INVALID)?
        .1
        .split('/')
        .next()
        .ok_or(INVALID)?;
    let u = url::Url::parse(raw).map_err(|_| INVALID)?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains(['\\', '\n', '\r', '\t'])
        || !matches!(u.scheme(), "http" | "https")
        || !u.has_host()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(INVALID.into());
    }
    Ok(Some(u.as_str().trim_end_matches('/').into()))
}

#[derive(Debug, Deserialize)]
pub struct State {
    pub revision: u64,
    pub updated_at: Option<String>,
    pub rules: Vec<UrlCleanRule>,
}
#[derive(Deserialize)]
struct Conflict {
    error: String,
    current: State,
}
#[derive(Debug)]
pub struct Outcome {
    pub state: State,
    pub conflict: bool,
    pub pushed: bool,
}

pub fn sync(base: &str, revision: Option<u64>, rules: &[UrlCleanRule]) -> Result<Outcome, String> {
    let base = normalize_url(base)?.ok_or(INVALID)?;
    let endpoint = format!("{base}/api/v1/url-clean-rules");
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    let mut rev = revision;
    loop {
        let mut response = if let Some(n) = rev {
            agent
                .put(&endpoint)
                .send_json(serde_json::json!({"base_revision":n,"rules":rules}))
        } else {
            agent.get(&endpoint).call()
        }
        .map_err(|_| "同期サーバーに接続できません。")?;
        let status = response.status().as_u16();
        let mut state: State = match status {
            200 => response.body_mut().read_json().map_err(|_| RESPONSE)?,
            409 if rev.is_some() => {
                let c: Conflict = response.body_mut().read_json().map_err(|_| RESPONSE)?;
                if c.error != "revision_conflict" {
                    return Err(RESPONSE.into());
                }
                c.current
            }
            400 => return Err("同期するルールを確認してください。".into()),
            413 => return Err("同期データが大きすぎます。".into()),
            _ => return Err(format!("同期に失敗しました（HTTP {status}）。")),
        };
        state.rules = normalize(state.rules)?;
        if rev.is_none() && state.revision == 0 && state.rules.is_empty() && !rules.is_empty() {
            rev = Some(0);
            continue;
        }
        return Ok(Outcome {
            state,
            conflict: status == 409,
            pushed: rev.is_some() && status == 200,
        });
    }
}

#[derive(Default)]
pub(crate) struct Session {
    generation: u64,
    running: Option<(u64, std::sync::mpsc::Receiver<Result<Outcome, String>>)>,
    queued: Option<bool>,
    pub status: String,
    pub failed: bool,
}

impl Session {
    pub fn start(&mut self, state: &crate::storage::PersistedBrowserState, push: bool) {
        self.generation += 1;
        self.failed = false;
        let Some(base) = state.url_clean_sync_url.clone() else {
            *self = Self::default();
            return;
        };
        self.status = "同期中…".into();
        if self.running.is_some() {
            self.queued = Some(push);
            return;
        }
        let revision = push.then_some(state.url_clean_sync_revision);
        let rules = state.url_clean_rules.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.running = Some((self.generation, rx));
        std::thread::spawn(move || {
            let _ = tx.send(sync(&base, revision, &rules));
            #[cfg(target_os = "macos")]
            crate::macos::wake_clean_sync();
            #[cfg(target_os = "linux")]
            crate::linux::wake_sync();
        });
    }
    pub fn finish(&mut self, state: &mut crate::storage::PersistedBrowserState) -> bool {
        let Some((generation, rx)) = &self.running else {
            return false;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(std::sync::mpsc::TryRecvError::Empty) => return false,
            Err(_) => Err("同期を完了できませんでした。".into()),
        };
        let superseded = *generation != self.generation;
        self.running = None;
        if superseded {
            // Only a saved local snapshot can advance the base of queued edits.
            if let Ok(out) = result
                && out.pushed
                && !out.conflict
            {
                state.url_clean_sync_revision = out.state.revision;
            }
            if let Some(push) = self.queued.take() {
                self.start(state, push);
            }
            return true;
        }
        match result {
            Ok(out) => {
                state.url_clean_rules = out.state.rules;
                state.url_clean_sync_revision = out.state.revision;
                self.failed = out.conflict;
                self.status = if out.conflict {
                    "競合のためサーバーの最新ルールを反映しました。".into()
                } else {
                    format!("同期済み（リビジョン {}）", out.state.revision)
                };
            }
            Err(e) => {
                self.failed = true;
                self.status = e;
            }
        }
        true
    }
}
