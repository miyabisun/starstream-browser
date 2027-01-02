//! Bidirectional Workspace synchronization client and 3-way merge logic for `starstream-sync`.
//!
//! Only non-secret Workspace topology metadata (names, preferred vault folder names, tabs,
//! pinned state, tab stacks, and active tab IDs) is synchronized. Cookies, site storage,
//! Bitwarden secrets/tokens, and device-local window geometry/MCP flags are never transmitted.

use std::{
    collections::{HashMap, HashSet},
    sync::mpsc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    storage::PersistedBrowserState,
    tabs::{BLANK_TAB_URL, TabId, TabManager, TabStack, TabStackId, VirtualTab},
    url_clean_sync,
    workspace::{DEFAULT_WORKSPACE_NAME, Workspace, WorkspaceRegistry},
};

const MAX_WORKSPACES: usize = 64;
const MAX_NAME_CHARS: usize = 120;
const MAX_VAULT_FOLDER_CHARS: usize = 120;
const MAX_STACKS: usize = 64;
const MAX_STACK_TITLE_CHARS: usize = 120;
const MAX_TABS: usize = 256;
const MAX_URL_CHARS: usize = 4096;
const MAX_TAB_TITLE_CHARS: usize = 512;
const MAX_CONFLICT_RETRIES: usize = 3;

const INVALID_URL_MSG: &str = "同期サーバーの URL を確認してください。";
const INVALID_RESPONSE_MSG: &str = "同期サーバーの応答が不正です。";

/// Wire representation of a single Workspace exchanged with `GET/PUT /api/v1/workspaces`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncedWorkspace {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preferred_vault_folder: Option<String>,
    pub active_tab_id: String,
    #[serde(default)]
    pub stacks: Vec<SyncedTabStack>,
    pub tabs: Vec<SyncedTab>,
}

/// Wire representation of a collapsible tab stack exchanged with `starstream-sync`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncedTabStack {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub collapsed: bool,
}

/// Wire representation of a virtual tab exchanged with `starstream-sync`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncedTab {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub stack_id: Option<String>,
}

/// Server snapshot returned by `GET/PUT /api/v1/workspaces`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub revision: u64,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub workspaces: Vec<SyncedWorkspace>,
}

#[derive(Deserialize)]
struct ConflictResponse {
    error: String,
    current: WorkspaceSnapshot,
}

/// Result of a pure 3-way Workspace merge against a remote snapshot.
#[derive(Clone, Debug)]
pub struct MergePlan {
    pub workspaces: Vec<Workspace>,
    pub exported: Vec<SyncedWorkspace>,
    pub needs_push: bool,
}

/// Outcome of a completed Workspace synchronization round-trip.
#[derive(Clone, Debug)]
pub struct SyncOutcome {
    pub revision: u64,
    pub updated_at: Option<String>,
    pub workspaces: Vec<Workspace>,
    pub known_ids: Vec<Uuid>,
    pub pushed: bool,
    pub conflict_resolved: bool,
    pub unsupported: bool,
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn valid_host_and_port(authority: &str) -> bool {
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match after {
            "" => true,
            s => s.strip_prefix(':').is_some_and(valid_port),
        };
    }
    if authority.contains(['[', ']']) {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port
        && !valid_port(p)
    {
        return false;
    }
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return false;
    }
    // Reject WHATWG forbidden host code points.
    !host.bytes().any(|b| {
        matches!(
            b,
            b'%' | b'<'
                | b'>'
                | b'^'
                | b'|'
                | b'['
                | b']'
                | b'\\'
                | b'@'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b' '
                | b'\t'
                | b'\r'
                | b'\n'
                | b'\0'
        )
    })
}

fn normalize_server_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_URL_CHARS
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if trimmed.eq_ignore_ascii_case(BLANK_TAB_URL) {
        return Some(BLANK_TAB_URL.to_owned());
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let normalized_scheme = if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return None;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if !valid_host_and_port(&rest[..authority_end]) {
        return None;
    }
    Some(format!("{normalized_scheme}://{rest}"))
}

/// Sanitizes any local tab URL into a value guaranteed to satisfy the `starstream-sync` contract.
///
/// Strips HTTP(S) userinfo and falls back to `"about:blank"` for non-HTTP(S) schemes
/// (`javascript:`, `data:`, `file:`, `blob:`, etc.) or malformed/oversized URLs.
pub fn sanitize_sync_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(BLANK_TAB_URL) {
        return BLANK_TAB_URL.to_owned();
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return BLANK_TAB_URL.to_owned();
    }
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return BLANK_TAB_URL.to_owned();
    };
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        return BLANK_TAB_URL.to_owned();
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        if parsed.set_username("").is_err() || parsed.set_password(None).is_err() {
            return BLANK_TAB_URL.to_owned();
        }
        return normalize_server_url(parsed.as_str()).unwrap_or_else(|| BLANK_TAB_URL.to_owned());
    }
    normalize_server_url(trimmed)
        .or_else(|| normalize_server_url(parsed.as_str()))
        .unwrap_or_else(|| BLANK_TAB_URL.to_owned())
}

fn parse_non_nil_uuid(raw: &str) -> Option<Uuid> {
    let trimmed = raw.trim();
    let uuid = Uuid::parse_str(trimmed).ok()?;
    (!uuid.is_nil()).then_some(uuid)
}

/// Exports a single `Workspace` into the wire schema, stripping secrets, local window metadata,
/// invalid URLs, and orphan tab stacks.
pub fn export_workspace(ws: &Workspace) -> SyncedWorkspace {
    let raw_name = truncate_chars(ws.name().trim(), MAX_NAME_CHARS);
    let name = if raw_name.is_empty() {
        DEFAULT_WORKSPACE_NAME.to_owned()
    } else {
        raw_name
    };
    let preferred_vault_folder = ws
        .preferred_vault_folder()
        .map(|f| truncate_chars(f.trim(), MAX_VAULT_FOLDER_CHARS))
        .filter(|f| !f.is_empty());

    let mgr = ws.tabs();
    let all_tabs = mgr.tabs();
    let active_id = mgr.active_tab_id();

    let mut selected_tabs: Vec<&VirtualTab> = all_tabs.iter().take(MAX_TABS).collect();
    if !selected_tabs.iter().any(|t| t.id == active_id)
        && let Some(active_tab) = all_tabs.iter().find(|t| t.id == active_id)
        && let Some(last) = selected_tabs.last_mut()
    {
        *last = active_tab;
    }

    let known_stacks: HashMap<TabStackId, &TabStack> =
        mgr.stacks().iter().map(|s| (s.id, s)).collect();
    let mut referenced_stacks: HashSet<TabStackId> = HashSet::new();

    let mut synced_tabs = Vec::with_capacity(selected_tabs.len());
    for tab in &selected_tabs {
        let stack_id = if tab.pinned {
            None
        } else {
            tab.stack_id.and_then(|sid| {
                if !known_stacks.contains_key(&sid) {
                    return None;
                }
                if referenced_stacks.contains(&sid) || referenced_stacks.len() < MAX_STACKS {
                    referenced_stacks.insert(sid);
                    Some(sid.0.hyphenated().to_string())
                } else {
                    None
                }
            })
        };
        synced_tabs.push(SyncedTab {
            id: tab.id.0.hyphenated().to_string(),
            url: sanitize_sync_url(&tab.url),
            title: truncate_chars(tab.title.trim(), MAX_TAB_TITLE_CHARS),
            pinned: tab.pinned,
            stack_id,
        });
    }

    // Emit only stacks referenced by at least one unpinned exported tab.
    let synced_stacks: Vec<SyncedTabStack> = mgr
        .stacks()
        .iter()
        .filter(|s| referenced_stacks.contains(&s.id))
        .map(|s| SyncedTabStack {
            id: s.id.0.hyphenated().to_string(),
            title: truncate_chars(s.title.trim(), MAX_STACK_TITLE_CHARS),
            collapsed: s.collapsed,
        })
        .collect();

    let active_tab_id = synced_tabs
        .iter()
        .find(|t| t.id == active_id.0.hyphenated().to_string())
        .or_else(|| synced_tabs.first())
        .map_or_else(|| active_id.0.hyphenated().to_string(), |t| t.id.clone());

    SyncedWorkspace {
        id: ws.id().hyphenated().to_string(),
        name,
        preferred_vault_folder,
        active_tab_id,
        stacks: synced_stacks,
        tabs: synced_tabs,
    }
}

/// Exports up to `MAX_WORKSPACES` entries from a `WorkspaceRegistry`.
pub fn export_registry(registry: &WorkspaceRegistry) -> Vec<SyncedWorkspace> {
    export_slice(registry.workspaces())
}

fn export_slice(workspaces: &[Workspace]) -> Vec<SyncedWorkspace> {
    workspaces
        .iter()
        .take(MAX_WORKSPACES)
        .map(export_workspace)
        .collect()
}

fn validate_remote_workspace(
    ws: SyncedWorkspace,
    seen_workspace_ids: &mut HashSet<Uuid>,
) -> Result<SyncedWorkspace, String> {
    let ws_uuid = parse_non_nil_uuid(&ws.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
    if !seen_workspace_ids.insert(ws_uuid) {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }
    let name = ws.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }
    let preferred_vault_folder = match ws.preferred_vault_folder {
        Some(folder) => {
            let trimmed = folder.trim().to_owned();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > MAX_VAULT_FOLDER_CHARS {
                return Err(INVALID_RESPONSE_MSG.to_owned());
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };
    let active_tab_uuid =
        parse_non_nil_uuid(&ws.active_tab_id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;

    if ws.stacks.len() > MAX_STACKS {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }
    let mut stack_ids = HashSet::new();
    let mut stacks = Vec::with_capacity(ws.stacks.len());
    for stack in ws.stacks {
        let sid = parse_non_nil_uuid(&stack.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
        if !stack_ids.insert(sid) {
            return Err(INVALID_RESPONSE_MSG.to_owned());
        }
        let title = stack.title.trim().to_owned();
        if title.chars().count() > MAX_STACK_TITLE_CHARS {
            return Err(INVALID_RESPONSE_MSG.to_owned());
        }
        stacks.push(SyncedTabStack {
            id: sid.hyphenated().to_string(),
            title,
            collapsed: stack.collapsed,
        });
    }

    if ws.tabs.is_empty() || ws.tabs.len() > MAX_TABS {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }
    let mut tab_ids = HashSet::new();
    let mut referenced_stacks = HashSet::new();
    let mut tabs = Vec::with_capacity(ws.tabs.len());
    for tab in ws.tabs {
        let tid = parse_non_nil_uuid(&tab.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
        if !tab_ids.insert(tid) {
            return Err(INVALID_RESPONSE_MSG.to_owned());
        }
        let url = normalize_server_url(&tab.url).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
        let title = tab.title.trim().to_owned();
        if title.chars().count() > MAX_TAB_TITLE_CHARS {
            return Err(INVALID_RESPONSE_MSG.to_owned());
        }
        let stack_id = match tab.stack_id {
            Some(raw_sid) => {
                if tab.pinned {
                    return Err(INVALID_RESPONSE_MSG.to_owned());
                }
                let sid =
                    parse_non_nil_uuid(&raw_sid).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
                if !stack_ids.contains(&sid) {
                    return Err(INVALID_RESPONSE_MSG.to_owned());
                }
                referenced_stacks.insert(sid);
                Some(sid.hyphenated().to_string())
            }
            None => None,
        };
        tabs.push(SyncedTab {
            id: tid.hyphenated().to_string(),
            url,
            title,
            pinned: tab.pinned,
            stack_id,
        });
    }

    if !tab_ids.contains(&active_tab_uuid) || referenced_stacks.len() != stack_ids.len() {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }

    Ok(SyncedWorkspace {
        id: ws_uuid.hyphenated().to_string(),
        name,
        preferred_vault_folder,
        active_tab_id: active_tab_uuid.hyphenated().to_string(),
        stacks,
        tabs,
    })
}

fn validate_remote_workspaces(
    workspaces: Vec<SyncedWorkspace>,
) -> Result<Vec<SyncedWorkspace>, String> {
    if workspaces.len() > MAX_WORKSPACES {
        return Err(INVALID_RESPONSE_MSG.to_owned());
    }
    let mut seen_ids = HashSet::new();
    let mut out = Vec::with_capacity(workspaces.len());
    for ws in workspaces {
        out.push(validate_remote_workspace(ws, &mut seen_ids)?);
    }
    Ok(out)
}

fn synced_to_tab_parts(
    synced: &SyncedWorkspace,
) -> Result<(Vec<VirtualTab>, Vec<TabStack>, TabId), String> {
    let active_tab_id = TabId(
        parse_non_nil_uuid(&synced.active_tab_id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?,
    );
    let stacks: Result<Vec<TabStack>, String> = synced
        .stacks
        .iter()
        .map(|s| {
            let id = TabStackId(
                parse_non_nil_uuid(&s.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?,
            );
            Ok(TabStack {
                id,
                title: s.title.clone(),
                collapsed: s.collapsed,
            })
        })
        .collect();
    let stacks = stacks?;

    let mut tabs = Vec::with_capacity(synced.tabs.len());
    for (idx, tab) in synced.tabs.iter().enumerate() {
        let id = TabId(parse_non_nil_uuid(&tab.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?);
        let stack_id = match &tab.stack_id {
            Some(raw) if !tab.pinned => Some(TabStackId(
                parse_non_nil_uuid(raw).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?,
            )),
            _ => None,
        };
        let seq = u64::try_from(idx + 1).unwrap_or(1);
        tabs.push(VirtualTab::from_synced(
            id,
            sanitize_sync_url(&tab.url),
            tab.title.clone(),
            tab.pinned,
            stack_id,
            seq,
        ));
    }
    Ok((tabs, stacks, active_tab_id))
}

fn build_workspace_from_synced(
    synced: &SyncedWorkspace,
    existing_local: Option<&Workspace>,
) -> Result<Workspace, String> {
    let id = parse_non_nil_uuid(&synced.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
    let (tabs, stacks, active_tab_id) = synced_to_tab_parts(synced)?;
    if let Some(local) = existing_local {
        let mut updated = local.clone();
        let mut next_tabs = updated.tabs().clone();
        next_tabs.apply_synced(tabs, stacks, active_tab_id)?;
        updated
            .apply_synced(
                synced.name.clone(),
                synced.preferred_vault_folder.clone(),
                next_tabs,
            )
            .map_err(|e| e.to_string())?;
        Ok(updated)
    } else {
        let mgr = TabManager::from_synced(tabs, stacks, active_tab_id)?;
        Workspace::from_synced(
            id,
            synced.name.clone(),
            synced.preferred_vault_folder.clone(),
            mgr,
        )
        .map_err(|e| e.to_string())
    }
}

/// Performs a pure 3-way merge of local Workspaces against a remote server snapshot.
pub fn merge_workspaces(
    local_registry: &WorkspaceRegistry,
    local_revision: u64,
    known_ids: &[Uuid],
    deleted_ids: &[Uuid],
    remote: &WorkspaceSnapshot,
    push: bool,
) -> Result<MergePlan, String> {
    // Initial pull on an untouched fresh installation adopts remote Workspaces directly
    // so an empty local "Default" Workspace does not duplicate across devices.
    if local_revision == 0
        && !push
        && !remote.workspaces.is_empty()
        && local_registry.is_initial_unedited_default()
    {
        let mut adopted = Vec::with_capacity(remote.workspaces.len());
        for synced in &remote.workspaces {
            adopted.push(build_workspace_from_synced(synced, None)?);
        }
        let exported = export_slice(&adopted);
        let needs_push = exported != remote.workspaces;
        return Ok(MergePlan {
            workspaces: adopted,
            exported,
            needs_push,
        });
    }

    let deleted_set: HashSet<Uuid> = deleted_ids.iter().copied().collect();
    let known_set: HashSet<Uuid> = known_ids.iter().copied().collect();

    let mut merged = Vec::new();
    let mut remote_seen = HashSet::new();

    for synced in &remote.workspaces {
        let uuid = parse_non_nil_uuid(&synced.id).ok_or_else(|| INVALID_RESPONSE_MSG.to_owned())?;
        remote_seen.insert(uuid);
        if deleted_set.contains(&uuid) {
            continue;
        }
        let local_match = local_registry.workspace(uuid);
        merged.push(build_workspace_from_synced(synced, local_match)?);
    }

    for local_ws in local_registry.workspaces() {
        let id = local_ws.id();
        if remote_seen.contains(&id) || deleted_set.contains(&id) {
            continue;
        }
        // Workspaces previously agreed with the server that vanished remotely were deleted
        // on another device; unsynced local-only Workspaces are retained and pushed.
        if known_set.contains(&id) {
            continue;
        }
        merged.push(local_ws.clone());
    }

    if merged.is_empty() {
        merged.push(Workspace::new(DEFAULT_WORKSPACE_NAME, None).map_err(|e| e.to_string())?);
    }

    let exported = export_slice(&merged);
    let needs_push = exported != remote.workspaces;
    Ok(MergePlan {
        workspaces: merged,
        exported,
        needs_push,
    })
}

fn send_put_workspaces(
    agent: &ureq::Agent,
    endpoint: &str,
    base_revision: u64,
    workspaces: &[SyncedWorkspace],
) -> Result<Result<WorkspaceSnapshot, WorkspaceSnapshot>, String> {
    let mut response = agent
        .put(endpoint)
        .send_json(serde_json::json!({
            "base_revision": base_revision,
            "workspaces": workspaces,
        }))
        .map_err(|_| "同期サーバーに接続できません。".to_owned())?;
    let status = response.status().as_u16();
    match status {
        200 => {
            let mut snapshot: WorkspaceSnapshot = response
                .body_mut()
                .read_json()
                .map_err(|_| INVALID_RESPONSE_MSG.to_owned())?;
            snapshot.workspaces = validate_remote_workspaces(snapshot.workspaces)?;
            Ok(Ok(snapshot))
        }
        409 => {
            let mut conflict: ConflictResponse = response
                .body_mut()
                .read_json()
                .map_err(|_| INVALID_RESPONSE_MSG.to_owned())?;
            if conflict.error != "revision_conflict" {
                return Err(INVALID_RESPONSE_MSG.to_owned());
            }
            conflict.current.workspaces = validate_remote_workspaces(conflict.current.workspaces)?;
            Ok(Err(conflict.current))
        }
        400 => Err("同期する Workspace データを確認してください。".into()),
        413 => Err("Workspace の同期データが大きすぎます。".into()),
        _ => Err(format!("Workspace の同期に失敗しました（HTTP {status}）。")),
    }
}

struct SyncContext<'a> {
    local_registry: &'a WorkspaceRegistry,
    local_revision: u64,
    known_ids: &'a [Uuid],
    deleted_ids: &'a [Uuid],
    push: bool,
}

fn unsupported_outcome(ctx: &SyncContext<'_>) -> SyncOutcome {
    SyncOutcome {
        revision: ctx.local_revision,
        updated_at: None,
        workspaces: ctx.local_registry.workspaces().to_vec(),
        known_ids: ctx.known_ids.to_vec(),
        pushed: false,
        conflict_resolved: false,
        unsupported: true,
    }
}

fn resolve_conflict_loop(
    agent: &ureq::Agent,
    endpoint: &str,
    ctx: &SyncContext<'_>,
    mut current: WorkspaceSnapshot,
) -> Result<SyncOutcome, String> {
    for _ in 0..MAX_CONFLICT_RETRIES {
        let plan = merge_workspaces(
            ctx.local_registry,
            ctx.local_revision,
            ctx.known_ids,
            ctx.deleted_ids,
            &current,
            ctx.push,
        )?;
        if !plan.needs_push {
            let final_ids = plan.workspaces.iter().map(Workspace::id).collect();
            return Ok(SyncOutcome {
                revision: current.revision,
                updated_at: current.updated_at,
                workspaces: plan.workspaces,
                known_ids: final_ids,
                pushed: false,
                conflict_resolved: true,
                unsupported: false,
            });
        }
        match send_put_workspaces(agent, endpoint, current.revision, &plan.exported)? {
            Ok(saved) => {
                let final_ids = plan.workspaces.iter().map(Workspace::id).collect();
                return Ok(SyncOutcome {
                    revision: saved.revision,
                    updated_at: saved.updated_at,
                    workspaces: plan.workspaces,
                    known_ids: final_ids,
                    pushed: true,
                    conflict_resolved: true,
                    unsupported: false,
                });
            }
            Err(next_current) => {
                current = next_current;
            }
        }
    }
    Err("Workspace の同期が競合しました。もう一度お試しください。".into())
}

fn sync_push(
    agent: &ureq::Agent,
    endpoint: &str,
    ctx: &SyncContext<'_>,
) -> Result<SyncOutcome, String> {
    let exported = export_registry(ctx.local_registry);
    let mut response = agent
        .put(endpoint)
        .send_json(serde_json::json!({
            "base_revision": ctx.local_revision,
            "workspaces": exported,
        }))
        .map_err(|_| "同期サーバーに接続できません。".to_owned())?;
    let status = response.status().as_u16();
    match status {
        200 => {
            let mut saved: WorkspaceSnapshot = response
                .body_mut()
                .read_json()
                .map_err(|_| INVALID_RESPONSE_MSG.to_owned())?;
            saved.workspaces = validate_remote_workspaces(saved.workspaces)?;
            let workspaces = ctx.local_registry.workspaces().to_vec();
            let final_ids = workspaces.iter().map(Workspace::id).collect();
            Ok(SyncOutcome {
                revision: saved.revision,
                updated_at: saved.updated_at,
                workspaces,
                known_ids: final_ids,
                pushed: true,
                conflict_resolved: false,
                unsupported: false,
            })
        }
        404 => Ok(unsupported_outcome(ctx)),
        409 => {
            let mut conflict: ConflictResponse = response
                .body_mut()
                .read_json()
                .map_err(|_| INVALID_RESPONSE_MSG.to_owned())?;
            if conflict.error != "revision_conflict" {
                return Err(INVALID_RESPONSE_MSG.to_owned());
            }
            conflict.current.workspaces = validate_remote_workspaces(conflict.current.workspaces)?;
            resolve_conflict_loop(agent, endpoint, ctx, conflict.current)
        }
        400 => Err("同期する Workspace データを確認してください。".into()),
        413 => Err("Workspace の同期データが大きすぎます。".into()),
        _ => Err(format!("Workspace の同期に失敗しました（HTTP {status}）。")),
    }
}

fn sync_pull(
    agent: &ureq::Agent,
    endpoint: &str,
    ctx: &SyncContext<'_>,
) -> Result<SyncOutcome, String> {
    let mut response = agent
        .get(endpoint)
        .call()
        .map_err(|_| "同期サーバーに接続できません。".to_owned())?;
    let status = response.status().as_u16();
    if status == 404 {
        return Ok(unsupported_outcome(ctx));
    }
    if status != 200 {
        return Err(format!("Workspace の同期に失敗しました（HTTP {status}）。"));
    }
    let mut remote: WorkspaceSnapshot = response
        .body_mut()
        .read_json()
        .map_err(|_| INVALID_RESPONSE_MSG.to_owned())?;
    remote.workspaces = validate_remote_workspaces(remote.workspaces)?;

    let plan = merge_workspaces(
        ctx.local_registry,
        ctx.local_revision,
        ctx.known_ids,
        ctx.deleted_ids,
        &remote,
        false,
    )?;

    if !plan.needs_push {
        let final_ids = plan.workspaces.iter().map(Workspace::id).collect();
        return Ok(SyncOutcome {
            revision: remote.revision,
            updated_at: remote.updated_at,
            workspaces: plan.workspaces,
            known_ids: final_ids,
            pushed: false,
            conflict_resolved: false,
            unsupported: false,
        });
    }

    match send_put_workspaces(agent, endpoint, remote.revision, &plan.exported)? {
        Ok(saved) => {
            let final_ids = plan.workspaces.iter().map(Workspace::id).collect();
            Ok(SyncOutcome {
                revision: saved.revision,
                updated_at: saved.updated_at,
                workspaces: plan.workspaces,
                known_ids: final_ids,
                pushed: true,
                conflict_resolved: false,
                unsupported: false,
            })
        }
        Err(current) => resolve_conflict_loop(agent, endpoint, ctx, current),
    }
}

/// Synchronizes Workspaces against `GET/PUT {base}/api/v1/workspaces`.
pub fn sync(
    base: &str,
    local_registry: &WorkspaceRegistry,
    local_revision: u64,
    known_ids: &[Uuid],
    deleted_ids: &[Uuid],
    push: bool,
) -> Result<SyncOutcome, String> {
    let base = url_clean_sync::normalize_url(base)?.ok_or_else(|| INVALID_URL_MSG.to_owned())?;
    let endpoint = format!("{base}/api/v1/workspaces");
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    let ctx = SyncContext {
        local_registry,
        local_revision,
        known_ids,
        deleted_ids,
        push,
    };
    if push {
        sync_push(&agent, &endpoint, &ctx)
    } else {
        sync_pull(&agent, &endpoint, &ctx)
    }
}

/// Asynchronous background Workspace sync coordinator preventing overlapping HTTP requests.
#[derive(Default)]
pub(crate) struct Session {
    generation: u64,
    running: Option<(u64, mpsc::Receiver<Result<SyncOutcome, String>>)>,
    queued: Option<bool>,
    pub status: String,
    pub failed: bool,
}

impl Session {
    pub fn start(&mut self, state: &PersistedBrowserState, push: bool) {
        self.generation = self.generation.saturating_add(1);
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
        let registry = state.registry.clone();
        let revision = state.workspace_sync_revision;
        let known_ids = state.workspace_sync_known_ids.clone();
        let deleted_ids = state.workspace_sync_deleted_ids.clone();
        let (tx, rx) = mpsc::channel();
        self.running = Some((self.generation, rx));
        std::thread::spawn(move || {
            let _ = tx.send(sync(
                &base,
                &registry,
                revision,
                &known_ids,
                &deleted_ids,
                push,
            ));
            #[cfg(target_os = "macos")]
            crate::macos::wake_clean_sync();
            #[cfg(target_os = "linux")]
            crate::linux::wake_sync();
        });
    }

    pub fn finish(&mut self, state: &mut PersistedBrowserState) -> (bool, Option<SyncOutcome>) {
        let Some((generation, rx)) = self.running.as_ref() else {
            return (false, None);
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return (false, None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("Workspace の同期を完了できませんでした。".into())
            }
        };
        let superseded = *generation != self.generation;
        self.running = None;
        if superseded {
            if let Ok(out) = result
                && !out.unsupported
                && out.pushed
                && !out.conflict_resolved
            {
                state.workspace_sync_revision = out.revision;
                state.workspace_sync_known_ids = out.known_ids;
                state.workspace_sync_deleted_ids.clear();
            }
            if let Some(push) = self.queued.take() {
                self.start(state, push);
            }
            return (true, None);
        }
        match result {
            Ok(out) => {
                self.failed = false;
                if out.unsupported {
                    self.status.clear();
                    return (true, None);
                }
                self.status = format!("同期済み（リビジョン {}）", out.revision);
                (true, Some(out))
            }
            Err(err) => {
                self.failed = true;
                self.status = err;
                (true, None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{WindowDisplayMeta, WindowRect};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
    };

    #[test]
    fn sanitize_sync_url_strips_userinfo_and_rejects_unsafe_schemes() {
        assert_eq!(
            sanitize_sync_url("https://alice:secret@sync.example.com/path?a=1#frag"),
            "https://sync.example.com/path?a=1#frag",
            "userinfo must be stripped from synced URLs"
        );
        assert_eq!(
            sanitize_sync_url("http://127.0.0.1:8080/dashboard"),
            "http://127.0.0.1:8080/dashboard",
            "loopback http URL is preserved"
        );
        assert_eq!(
            sanitize_sync_url("ABOUT:BLANK"),
            "about:blank",
            "about:blank is normalized to lowercase"
        );
        for unsafe_url in [
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "file:///etc/passwd",
            "blob:https://example.com/1234",
            "ftp://example.com/file",
            "https://example.com/\nnewline",
            "",
            "   ",
        ] {
            assert_eq!(
                sanitize_sync_url(unsafe_url),
                "about:blank",
                "unsafe or invalid URL must sanitize to about:blank: {unsafe_url}"
            );
        }
        let oversized = format!("https://example.com/{}", "a".repeat(5000));
        assert_eq!(
            sanitize_sync_url(&oversized),
            "about:blank",
            "URLs exceeding 4096 chars must sanitize to about:blank"
        );
    }

    #[test]
    fn export_excludes_orphan_stacks_local_window_meta_and_secrets() {
        let mut reg = WorkspaceRegistry::new();
        let ws_id = reg.workspaces()[0].id();
        reg.set_window_placement(
            ws_id,
            WindowRect::new(50.0, 60.0, 1400.0, 900.0),
            WindowDisplayMeta {
                display_uuid: Some("DISP-1".into()),
                screen_rect: Some(WindowRect::new(0.0, 0.0, 1920.0, 1080.0)),
                space_id: Some(3),
                space_uuid: Some("SPACE-3".into()),
            },
        )
        .expect("set placement");
        reg.set_workspace_mcp_allowed(ws_id, false)
            .expect("set mcp allowed");
        let ws = reg.workspace_mut(ws_id).expect("workspace");
        let tab1 = ws.tabs_mut().active_tab_id();
        let tab2 = ws
            .tabs_mut()
            .open_tab("https://user:pass@example.com/app")
            .expect("open tab")
            .active_tab_id;
        ws.tabs_mut().pin_tab(tab1).expect("pin tab");
        let stack_id = ws
            .tabs_mut()
            .create_stack_from_tab(tab2, Some("Docs".into()))
            .expect("create stack");
        // Verify JSON output contains only allowed wire fields.
        let exported = export_workspace(reg.workspace(ws_id).expect("ws"));
        assert_eq!(
            exported.stacks.len(),
            1,
            "referenced stack must be exported"
        );
        assert_eq!(
            exported.stacks[0].id,
            stack_id.0.hyphenated().to_string(),
            "exported stack ID matches"
        );
        assert_eq!(
            exported.tabs[0].stack_id, None,
            "pinned tab must have stack_id None"
        );
        assert_eq!(
            exported.tabs[1].url, "https://example.com/app",
            "userinfo must be stripped in exported tab URL"
        );

        let serialized = serde_json::to_string(&exported).expect("serialize synced workspace");
        for forbidden in [
            "window_rect",
            "display_uuid",
            "space_id",
            "mcp_allowed",
            "cookie",
            "user:pass",
            "secret",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "exported workspace JSON must not contain local/secret field: {forbidden}"
            );
        }
    }

    #[test]
    fn initial_pull_absorbs_empty_default_without_duplicating() {
        let local = WorkspaceRegistry::new();
        assert!(
            local.is_initial_unedited_default(),
            "fresh registry must be detected as initial unedited default"
        );
        let remote_ws_id = Uuid::new_v4();
        let remote_tab_id = Uuid::new_v4();
        let remote = WorkspaceSnapshot {
            revision: 3,
            updated_at: Some("2027-01-01T00:00:00Z".into()),
            workspaces: vec![SyncedWorkspace {
                id: remote_ws_id.hyphenated().to_string(),
                name: "Work".into(),
                preferred_vault_folder: Some("Corp".into()),
                active_tab_id: remote_tab_id.hyphenated().to_string(),
                stacks: vec![],
                tabs: vec![SyncedTab {
                    id: remote_tab_id.hyphenated().to_string(),
                    url: "https://example.com/work".into(),
                    title: "Work Home".into(),
                    pinned: false,
                    stack_id: None,
                }],
            }],
        };

        let plan = merge_workspaces(&local, 0, &[], &[], &remote, false).expect("merge");
        assert!(
            !plan.needs_push,
            "initial pull adopting remote should not need push"
        );
        assert_eq!(
            plan.workspaces.len(),
            1,
            "empty local Default must be replaced, not kept alongside remote"
        );
        assert_eq!(
            plan.workspaces[0].id(),
            remote_ws_id,
            "adopted workspace ID matches remote"
        );
        assert_eq!(
            plan.workspaces[0].name(),
            "Work",
            "adopted workspace name matches remote"
        );
        assert_eq!(
            plan.workspaces[0].preferred_vault_folder(),
            Some("Corp"),
            "adopted preferred vault folder matches remote"
        );
    }

    #[test]
    fn three_way_merge_handles_add_update_remote_delete_and_local_delete() {
        let mut local = WorkspaceRegistry::new();
        let ws_keep = local.workspaces()[0].id();
        local
            .rename_workspace(ws_keep, "OldName")
            .expect("rename keep");
        local
            .set_window_rect(ws_keep, WindowRect::new(300.0, 200.0, 1440.0, 900.0))
            .expect("set rect");
        local
            .set_workspace_mcp_allowed(ws_keep, false)
            .expect("set mcp_allowed");
        let ws_remote_deleted = local
            .create_workspace("DeletedElsewhere", None)
            .expect("create remote_deleted");
        let ws_local_new = local
            .create_workspace("CreatedLocally", Some("LocalFolder".into()))
            .expect("create local_new");
        let ws_local_deleted = Uuid::new_v4();
        let ws_remote_new = Uuid::new_v4();

        let keep_tab = Uuid::new_v4();
        let remote_new_tab = Uuid::new_v4();
        let local_del_tab = Uuid::new_v4();

        let remote = WorkspaceSnapshot {
            revision: 5,
            updated_at: None,
            workspaces: vec![
                SyncedWorkspace {
                    id: ws_keep.hyphenated().to_string(),
                    name: "UpdatedName".into(),
                    preferred_vault_folder: Some("SharedFolder".into()),
                    active_tab_id: keep_tab.hyphenated().to_string(),
                    stacks: vec![],
                    tabs: vec![SyncedTab {
                        id: keep_tab.hyphenated().to_string(),
                        url: "https://example.com/updated".into(),
                        title: "Updated".into(),
                        pinned: true,
                        stack_id: None,
                    }],
                },
                SyncedWorkspace {
                    id: ws_local_deleted.hyphenated().to_string(),
                    name: "ShouldStayDeleted".into(),
                    preferred_vault_folder: None,
                    active_tab_id: local_del_tab.hyphenated().to_string(),
                    stacks: vec![],
                    tabs: vec![SyncedTab {
                        id: local_del_tab.hyphenated().to_string(),
                        url: "https://example.com/del".into(),
                        title: "Del".into(),
                        pinned: false,
                        stack_id: None,
                    }],
                },
                SyncedWorkspace {
                    id: ws_remote_new.hyphenated().to_string(),
                    name: "FromOtherDevice".into(),
                    preferred_vault_folder: None,
                    active_tab_id: remote_new_tab.hyphenated().to_string(),
                    stacks: vec![],
                    tabs: vec![SyncedTab {
                        id: remote_new_tab.hyphenated().to_string(),
                        url: "https://example.com/other".into(),
                        title: "Other".into(),
                        pinned: false,
                        stack_id: None,
                    }],
                },
            ],
        };

        let known_ids = vec![ws_keep, ws_remote_deleted, ws_local_deleted];
        let deleted_ids = vec![ws_local_deleted];

        let plan = merge_workspaces(&local, 4, &known_ids, &deleted_ids, &remote, false)
            .expect("3-way merge");
        assert!(
            plan.needs_push,
            "local creation and local deletion must require pushing back to server"
        );
        let ids: Vec<Uuid> = plan.workspaces.iter().map(Workspace::id).collect();
        assert_eq!(
            ids,
            vec![ws_keep, ws_remote_new, ws_local_new],
            "merged list must keep updated ws, add remote new, keep local new, and drop both remote-deleted and local-deleted"
        );
        let kept = &plan.workspaces[0];
        assert_eq!(kept.name(), "UpdatedName", "remote name applied");
        assert_eq!(
            kept.preferred_vault_folder(),
            Some("SharedFolder"),
            "remote preferred folder applied"
        );
        assert_eq!(
            kept.window_rect(),
            WindowRect::new(300.0, 200.0, 1440.0, 900.0),
            "device-local window_rect must be preserved"
        );
        assert!(
            !kept.is_mcp_allowed(),
            "device-local mcp_allowed flag must be preserved"
        );
    }

    struct MockSyncState {
        revision: u64,
        workspaces: Vec<SyncedWorkspace>,
        put_count: usize,
        conflict_once: bool,
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut content_len = 0usize;
        let mut header_end = None;
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_len
            {
                break;
            }
        }
        let end = header_end?;
        let req_head = String::from_utf8_lossy(&buf[..end]);
        let mut parts = req_head
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let body = buf[end..buf.len().min(end + content_len)].to_vec();
        Some((method, path, body))
    }

    fn spawn_mock_sync_server(
        state: Arc<Mutex<MockSyncState>>,
    ) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let Some((method, path, body_bytes)) = read_http_request(&mut stream) else {
                    continue;
                };
                let (status_line, resp_body) = if path == "/api/v1/workspaces" {
                    let mut guard = state.lock().expect("lock mock state");
                    if method == "GET" {
                        let snap = serde_json::json!({
                            "revision": guard.revision,
                            "updated_at": "2027-01-01T00:00:00Z",
                            "workspaces": guard.workspaces,
                        });
                        ("200 OK", snap.to_string())
                    } else if method == "PUT" {
                        guard.put_count += 1;
                        let payload: serde_json::Value =
                            serde_json::from_slice(&body_bytes).expect("valid PUT JSON");
                        let base_rev = payload["base_revision"].as_u64();
                        let incoming: Vec<SyncedWorkspace> =
                            serde_json::from_value(payload["workspaces"].clone())
                                .expect("valid workspaces");
                        if guard.conflict_once {
                            guard.conflict_once = false;
                            guard.revision += 1;
                        }
                        if base_rev.is_some_and(|r| r != guard.revision) {
                            let conflict = serde_json::json!({
                                "error": "revision_conflict",
                                "message": "The revision has changed",
                                "current": {
                                    "revision": guard.revision,
                                    "updated_at": "2027-01-01T00:00:00Z",
                                    "workspaces": guard.workspaces,
                                }
                            });
                            ("409 Conflict", conflict.to_string())
                        } else {
                            guard.revision += 1;
                            guard.workspaces = incoming;
                            let snap = serde_json::json!({
                                "revision": guard.revision,
                                "updated_at": "2027-01-01T00:00:00Z",
                                "workspaces": guard.workspaces,
                            });
                            ("200 OK", snap.to_string())
                        }
                    } else {
                        ("405 Method Not Allowed", r#"{"error":"method"}"#.to_owned())
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        (format!("http://{addr}"), stop, handle)
    }

    #[test]
    fn http_sync_resolves_409_revision_conflict_and_propagates_across_two_devices() {
        let state = Arc::new(Mutex::new(MockSyncState {
            revision: 0,
            workspaces: Vec::new(),
            put_count: 0,
            conflict_once: false,
        }));
        let (base_url, stop, handle) = spawn_mock_sync_server(Arc::clone(&state));

        // Device A starts with a customized workspace and pushes to empty server.
        let mut dev_a = WorkspaceRegistry::new();
        let ws_a = dev_a.workspaces()[0].id();
        dev_a.rename_workspace(ws_a, "Main").expect("rename");
        dev_a
            .set_preferred_vault_folder(ws_a, Some("Personal".into()))
            .expect("folder");
        dev_a
            .workspace_mut(ws_a)
            .expect("ws_a")
            .tabs_mut()
            .open_tab("https://example.com/a")
            .expect("open tab");

        let alpha_push = sync(&base_url, &dev_a, 0, &[], &[], true).expect("dev_a initial push");
        assert_eq!(alpha_push.revision, 1, "first push advances revision to 1");
        assert!(alpha_push.pushed, "first push sends data");

        // Device B starts fresh and pulls -> empty Default is replaced by "Main".
        let mut dev_b = WorkspaceRegistry::new();
        let beta_pull = sync(&base_url, &dev_b, 0, &[], &[], false).expect("dev_b initial pull");
        assert_eq!(beta_pull.revision, 1, "dev_b sees revision 1");
        assert!(!beta_pull.pushed, "dev_b pull does not push");
        assert_eq!(
            beta_pull.workspaces.len(),
            1,
            "dev_b absorbs single remote workspace"
        );
        assert_eq!(beta_pull.workspaces[0].id(), ws_a, "dev_b adopts ws_a UUID");
        let _ = dev_b.replace_workspaces(beta_pull.workspaces);

        // Device B creates a second workspace while server triggers a 409 conflict on first PUT.
        let ws_b = dev_b
            .create_workspace("Research", Some("Docs".into()))
            .expect("create ws_b");
        state.lock().expect("lock").conflict_once = true;
        let beta_conflict_push = sync(&base_url, &dev_b, 1, &beta_pull.known_ids, &[], true)
            .expect("dev_b push resolves 409");
        assert!(
            beta_conflict_push.conflict_resolved,
            "409 conflict must be automatically re-merged and resolved"
        );
        assert!(
            beta_conflict_push.pushed,
            "re-merged workspaces must be pushed"
        );
        assert_eq!(
            beta_conflict_push.workspaces.len(),
            2,
            "both Main and Research must exist after conflict resolution"
        );
        assert!(
            beta_conflict_push.workspaces.iter().any(|w| w.id() == ws_b),
            "newly created local workspace survives 409 re-merge"
        );

        // Device A pulls and receives Research.
        let alpha_sync =
            sync(&base_url, &dev_a, 1, &alpha_push.known_ids, &[], false).expect("dev_a pull ws_b");
        assert_eq!(alpha_sync.workspaces.len(), 2, "dev_a receives Research");
        let _ = dev_a.replace_workspaces(alpha_sync.workspaces);

        // Device A deletes Research and pushes; Device B pulls and loses Research.
        let _ = dev_a.delete_workspace(ws_b).expect("delete ws_b");
        let alpha_del = sync(
            &base_url,
            &dev_a,
            alpha_sync.revision,
            &alpha_sync.known_ids,
            &[ws_b],
            true,
        )
        .expect("dev_a delete push");
        assert_eq!(alpha_del.workspaces.len(), 1, "dev_a has 1 workspace");

        let beta_after_del = sync(
            &base_url,
            &dev_b,
            beta_conflict_push.revision,
            &beta_conflict_push.known_ids,
            &[],
            false,
        )
        .expect("dev_b pull deletion");
        assert_eq!(
            beta_after_del.workspaces.len(),
            1,
            "deletion propagated to dev_b"
        );
        assert_eq!(
            beta_after_del.workspaces[0].id(),
            ws_a,
            "only Main remains on dev_b"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }
}
