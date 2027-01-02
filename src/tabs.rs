//! Virtual vertical tabs, pinned tabs, tab stacks, and deterministic LRU `WebView` budgets.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use uuid::Uuid;

use crate::url_input::{BLANK_URL, UrlInputError, is_blob_http_url, sanitize_navigable_url};

pub const MAX_LIVE_WEBVIEWS_PER_WINDOW: usize = 2;
pub const REMOTE_LOGIN_MAX_LIVE_WEBVIEWS: usize = 8;
pub const MAX_CONFIGURABLE_LIVE_WEBVIEWS: usize = 16;
pub const MAX_ACTIVE_STACK_LIVE_WEBVIEWS: usize = MAX_CONFIGURABLE_LIVE_WEBVIEWS;
pub const BLANK_TAB_URL: &str = BLANK_URL;

/// Unique identifier for a virtual tab within a Workspace window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TabId(pub Uuid);

impl TabId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TabId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Unique identifier for a collapsible tab stack within a Workspace window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TabStackId(pub Uuid);

impl TabStackId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TabStackId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TabStackId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Collapsible tab stack metadata persisted per Workspace window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabStack {
    pub id: TabStackId,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub collapsed: bool,
}

/// Saved viewport scroll offset `(x, y)` in CSS pixels for suspended tab restoration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ScrollPosition {
    pub x: f64,
    pub y: f64,
}

impl ScrollPosition {
    pub fn new(x: f64, y: f64) -> Self {
        Self {
            x: if x.is_finite() && x >= 0.0 { x } else { 0.0 },
            y: if y.is_finite() && y >= 0.0 { y } else { 0.0 },
        }
    }
}

/// Whether a virtual tab currently holds a live native `WebView` slot or is suspended in RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabResidency {
    Live,
    Suspended,
}

/// Transient back/forward history availability reported by a live `WebView`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TabHistoryState {
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Virtual tab metadata persisted and displayed in the vertical tab sidebar regardless of `WebView` residency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VirtualTab {
    pub id: TabId,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub favicon_key: Option<String>,
    pub scroll: ScrollPosition,
    pub residency: TabResidency,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub stack_id: Option<TabStackId>,
    #[serde(skip)]
    pub is_loading: bool,
    #[serde(skip)]
    pub history: TabHistoryState,
    #[serde(skip)]
    opener: Option<TabId>,
    #[serde(skip)]
    active_popup_count: usize,
    #[serde(skip)]
    has_blob_document: bool,
    pub(crate) last_active_seq: u64,
}

impl VirtualTab {
    fn new_blank(seq: u64) -> Self {
        Self {
            id: TabId::new(),
            url: BLANK_TAB_URL.to_owned(),
            title: String::new(),
            favicon_key: None,
            scroll: ScrollPosition::default(),
            residency: TabResidency::Live,
            pinned: false,
            stack_id: None,
            is_loading: false,
            history: TabHistoryState::default(),
            opener: None,
            active_popup_count: 0,
            has_blob_document: false,
            last_active_seq: seq,
        }
    }

    fn suspend(&mut self) {
        self.residency = TabResidency::Suspended;
        self.has_blob_document = false;
        self.is_loading = false;
        self.history = TabHistoryState::default();
    }
}

/// Instruction for the native window layer to instantiate and restore a `WebView`.
#[derive(Clone, Debug, PartialEq)]
pub struct RestorePlan {
    pub tab_id: TabId,
    pub url: String,
    pub scroll: ScrollPosition,
}

/// Deterministic `WebView` lifecycle transition returned by tab mutations.
#[derive(Clone, Debug, PartialEq)]
pub struct TabTransition {
    pub active_tab_id: TabId,
    pub spawn_or_restore: Option<RestorePlan>,
    pub destroy_webviews: Vec<TabId>,
}

/// Errors produced by virtual tab and tab stack operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabError {
    NotFound(TabId),
    StackNotFound(TabStackId),
    CannotStackPinnedTab(TabId),
    IndexOutOfBounds(usize),
    InvalidUrl(UrlInputError),
    InvalidMaxLiveWebviews,
}

impl fmt::Display for TabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "tab not found: {id}"),
            Self::StackNotFound(id) => write!(f, "tab stack not found: {id}"),
            Self::CannotStackPinnedTab(id) => {
                write!(f, "pinned tab cannot belong to a tab stack: {id}")
            }
            Self::IndexOutOfBounds(idx) => write!(f, "tab index out of bounds: {idx}"),
            Self::InvalidUrl(err) => write!(f, "{err}"),
            Self::InvalidMaxLiveWebviews => write!(
                f,
                "max_live_webviews must be within 1..={MAX_CONFIGURABLE_LIVE_WEBVIEWS}"
            ),
        }
    }
}

impl std::error::Error for TabError {}

/// Transient state of one native view, including its LRU timestamp.
#[derive(Clone, Debug, Default)]
pub(crate) struct LiveView {
    pub scroll: Option<ScrollPosition>,
    pub favicon_key: Option<String>,
    pub url: String,
    pub title: String,
    pub is_loading: bool,
    pub history: TabHistoryState,
    popup_count: usize,
    seq: u64,
}

pub(crate) fn same_http_origin(a: &str, b: &str) -> bool {
    use crate::url_input::WebOrigin;
    WebOrigin::from_url_str(a).is_some_and(|origin| Some(origin) == WebOrigin::from_url_str(b))
}

impl LiveView {
    fn restored(tab: &VirtualTab) -> Self {
        Self {
            scroll: Some(tab.scroll),
            url: tab.url.clone(),
            title: tab.title.clone(),
            favicon_key: tab.favicon_key.clone(),
            ..Self::default()
        }
    }

    pub fn update_page(
        &mut self,
        tabs: &mut TabManager,
        id: TabId,
        url: Option<&str>,
        title: Option<&str>,
        is_loading: bool,
    ) -> Result<(), TabError> {
        if let Some(blob) = url.filter(|s| is_blob_http_url(s)) {
            // Object URLs are meaningful only in the WebKit session that created them.
            if self.url != blob {
                blob.clone_into(&mut self.url);
                self.title.clear();
                self.favicon_key = None;
                self.scroll = Some(ScrollPosition::default());
            }
            if let Some(title) = title {
                title.clone_into(&mut self.title);
            }
            return Ok(());
        }
        if let Some(url) = url {
            tabs.update_url(id, url)?;
        }
        let tab = tabs.tab_mut(id)?;
        if url.is_some() && self.url != tab.url {
            let same_origin = same_http_origin(&self.url, &tab.url);
            if !same_origin {
                self.favicon_key = None;
            }
            // History API changes may leave the viewport untouched without a scroll event.
            if is_loading || !same_origin {
                self.scroll = Some(ScrollPosition::default());
            }
            self.url.clone_from(&tab.url);
            self.title.clear();
        }
        if let Some(title) = title {
            title.clone_into(&mut self.title);
        }
        if self.url == tab.url {
            tab.title.clone_from(&self.title);
            if url.is_some() {
                tab.favicon_key.clone_from(&self.favicon_key);
                tab.scroll = self.scroll.unwrap_or_default();
            }
        }
        Ok(())
    }
}

/// Only the session owns live views. Project its state before running the
/// existing tab transition rules, then capture the resulting residency.
#[derive(Clone, Debug)]
pub(crate) struct WindowLiveState {
    pub active: TabId,
    pub views: BTreeMap<TabId, LiveView>,
}
impl WindowLiveState {
    pub fn new(active: &VirtualTab) -> Self {
        Self {
            active: active.id,
            views: BTreeMap::from([(active.id, LiveView::restored(active))]),
        }
    }

    pub fn contains(&self, id: TabId) -> bool {
        self.views.contains_key(&id)
    }

    pub fn retain_popup_opener(&mut self, id: TabId) {
        if let Some(view) = self.views.get_mut(&id) {
            view.popup_count += 1;
        }
    }

    pub fn transition_with_limit(
        &mut self,
        tabs: &mut TabManager,
        limit: usize,
        action: impl FnOnce(&mut TabManager) -> Result<TabTransition, TabError>,
    ) -> Result<TabTransition, TabError> {
        let previous = tabs.active_tab_id;
        self.project_with_limit(tabs, limit);
        let result = action(tabs);
        if result.is_ok() {
            self.capture(tabs);
        } else {
            tabs.active_tab_id = previous;
        }
        tabs.reset_residency();
        result
    }

    pub fn release_popup_opener_with_limit(
        &mut self,
        tabs: &mut TabManager,
        id: TabId,
        limit: usize,
    ) -> Vec<TabId> {
        self.apply_eviction_with_limit(tabs, limit, |tabs| tabs.release_popup_opener(id))
    }

    pub fn effective_live_webview_limit(&self, tabs: &TabManager) -> usize {
        tabs.live_limit_for(self.active, MAX_LIVE_WEBVIEWS_PER_WINDOW)
    }

    pub fn evict_excess_live_tabs_with_limit(
        &mut self,
        tabs: &mut TabManager,
        limit: usize,
    ) -> Vec<TabId> {
        let clamped = limit.clamp(1, MAX_CONFIGURABLE_LIVE_WEBVIEWS);
        if self.views.len() <= clamped {
            return Vec::new();
        }
        self.apply_eviction_with_limit(tabs, clamped, TabManager::evict_excess_live_tabs)
    }

    fn apply_eviction_with_limit(
        &mut self,
        tabs: &mut TabManager,
        limit: usize,
        evict: impl FnOnce(&mut TabManager) -> Vec<TabId>,
    ) -> Vec<TabId> {
        let previous = tabs.active_tab_id;
        self.project_with_limit(tabs, limit);
        let removed = evict(tabs);
        self.capture(tabs);
        tabs.active_tab_id = previous;
        tabs.reset_residency();
        removed
    }

    fn project_with_limit(&self, tabs: &mut TabManager, limit: usize) {
        tabs.active_tab_id = self.active;
        tabs.max_live_webviews = limit.clamp(1, MAX_CONFIGURABLE_LIVE_WEBVIEWS);
        for tab in &mut tabs.tabs {
            if let Some(view) = self.views.get(&tab.id) {
                tab.residency = TabResidency::Live;
                tab.is_loading = view.is_loading;
                tab.history = view.history;
                tab.active_popup_count = view.popup_count;
                tab.has_blob_document = is_blob_http_url(&view.url);
                tab.last_active_seq = view.seq;
            } else {
                tab.suspend();
                tab.active_popup_count = 0;
            }
        }
    }

    fn capture(&mut self, tabs: &TabManager) {
        self.active = tabs.active_tab_id;
        self.views = tabs
            .tabs
            .iter()
            .filter(|t| t.residency == TabResidency::Live)
            .map(|t| {
                (
                    t.id,
                    LiveView {
                        is_loading: t.is_loading,
                        history: t.history,
                        popup_count: t.active_popup_count,
                        seq: t.last_active_seq,
                        ..self
                            .views
                            .remove(&t.id)
                            .unwrap_or_else(|| LiveView::restored(t))
                    },
                )
            })
            .collect();
    }

    pub fn reconcile_with_limit(&mut self, tabs: &mut TabManager, limit: usize) -> TabTransition {
        let mut destroy_webviews = Vec::new();
        self.views.retain(|&id, _| {
            let keep = tabs.tab(id).is_some();
            if !keep {
                destroy_webviews.push(id);
            }
            keep
        });
        let mut spawn_or_restore = None;
        if !self.contains(self.active) {
            let target = tabs.active_tab();
            self.active = target.id;
            if !self.contains(target.id) {
                spawn_or_restore = Some(target.restore_plan());
            }
            self.views
                .entry(target.id)
                .or_insert_with(|| LiveView::restored(target))
                .seq = tabs.seq_counter;
        }
        destroy_webviews.extend(self.evict_excess_live_tabs_with_limit(tabs, limit));
        TabTransition {
            active_tab_id: self.active,
            destroy_webviews,
            spawn_or_restore,
        }
    }

    pub fn reconcile_synced_with_limit(
        &mut self,
        tabs: &mut TabManager,
        limit: usize,
    ) -> (TabTransition, Vec<(TabId, String)>) {
        let mut destroy_webviews = Vec::new();
        let mut navigate_webviews = Vec::new();
        self.views.retain(|&id, view| {
            if let Some(tab) = tabs.tab(id) {
                if !is_blob_http_url(&view.url) && view.url != tab.url {
                    view.url.clone_from(&tab.url);
                    view.title.clone_from(&tab.title);
                    view.favicon_key.clone_from(&tab.favicon_key);
                    view.scroll = Some(tab.scroll);
                    navigate_webviews.push((id, tab.url.clone()));
                } else if view.url == tab.url {
                    view.title.clone_from(&tab.title);
                }
                true
            } else {
                destroy_webviews.push(id);
                false
            }
        });
        let target = tabs.active_tab();
        let mut spawn_or_restore = None;
        if self.active != target.id || !self.contains(self.active) {
            self.active = target.id;
            if !self.contains(target.id) {
                spawn_or_restore = Some(target.restore_plan());
            }
            self.views
                .entry(target.id)
                .or_insert_with(|| LiveView::restored(target))
                .seq = tabs.seq_counter;
        }
        destroy_webviews.extend(self.evict_excess_live_tabs_with_limit(tabs, limit));
        (
            TabTransition {
                active_tab_id: self.active,
                destroy_webviews,
                spawn_or_restore,
            },
            navigate_webviews,
        )
    }
}

impl VirtualTab {
    pub(crate) fn page_in<'a>(&'a self, live: Option<&'a WindowLiveState>) -> (&'a str, &'a str) {
        live.and_then(|window| window.views.get(&self.id))
            .map_or((&self.url, &self.title), |view| (&view.url, &view.title))
    }

    pub(crate) fn workspace_copy(&self, view: Option<&LiveView>) -> Self {
        // Only page metadata crosses the data store boundary.
        let (url, title, scroll, favicon_key) = match view {
            Some(v) if !v.url.is_empty() && !is_blob_http_url(&v.url) => (
                &v.url,
                &v.title,
                v.scroll.unwrap_or_default(),
                &v.favicon_key,
            ),
            _ => (&self.url, &self.title, self.scroll, &self.favicon_key),
        };
        Self {
            url: url.clone(),
            title: title.clone(),
            scroll,
            favicon_key: favicon_key.clone(),
            residency: TabResidency::Suspended,
            ..Self::new_blank(0)
        }
    }

    pub(crate) fn restore_plan(&self) -> RestorePlan {
        RestorePlan {
            tab_id: self.id,
            url: self.url.clone(),
            scroll: self.scroll,
        }
    }

    pub(crate) fn from_synced(
        id: TabId,
        url: String,
        title: String,
        pinned: bool,
        stack_id: Option<TabStackId>,
        seq: u64,
    ) -> Self {
        Self {
            id,
            url,
            title,
            favicon_key: None,
            scroll: ScrollPosition::default(),
            residency: TabResidency::Suspended,
            pinned,
            stack_id: if pinned { None } else { stack_id },
            is_loading: false,
            history: TabHistoryState::default(),
            opener: None,
            active_popup_count: 0,
            has_blob_document: false,
            last_active_seq: seq,
        }
    }
}

/// Workspace metadata and transition rules. Serialized residency is a snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TabManager {
    max_live_webviews: usize,
    tabs: Vec<VirtualTab>,
    #[serde(default)]
    stacks: Vec<TabStack>,
    active_tab_id: TabId,
    seq_counter: u64,
}

impl Default for TabManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TabManager {
    pub fn new() -> Self {
        let initial = VirtualTab::new_blank(1);
        let active_tab_id = initial.id;
        Self {
            max_live_webviews: MAX_LIVE_WEBVIEWS_PER_WINDOW,
            tabs: vec![initial],
            stacks: Vec::new(),
            active_tab_id,
            seq_counter: 1,
        }
    }

    pub fn with_max_live_webviews(max_live_webviews: usize) -> Result<Self, TabError> {
        if !(1..=MAX_CONFIGURABLE_LIVE_WEBVIEWS).contains(&max_live_webviews) {
            return Err(TabError::InvalidMaxLiveWebviews);
        }
        let mut mgr = Self::new();
        mgr.max_live_webviews = max_live_webviews;
        Ok(mgr)
    }

    pub const fn max_live_webviews(&self) -> usize {
        self.max_live_webviews
    }

    pub fn set_max_live_webviews(&mut self, max_live: usize) -> Result<Vec<TabId>, TabError> {
        if !(1..=MAX_CONFIGURABLE_LIVE_WEBVIEWS).contains(&max_live) {
            return Err(TabError::InvalidMaxLiveWebviews);
        }
        self.max_live_webviews = max_live;
        Ok(self.evict_excess_live_tabs())
    }

    fn next_seq(&mut self) -> u64 {
        self.seq_counter = self.seq_counter.saturating_add(1);
        self.seq_counter
    }

    pub fn retain_popup_opener(&mut self, opener: TabId) {
        if let Ok(tab) = self.tab_mut(opener) {
            tab.active_popup_count += 1;
        }
    }

    pub fn release_popup_opener(&mut self, opener: TabId) -> Vec<TabId> {
        let Ok(tab) = self.tab_mut(opener) else {
            return Vec::new();
        };
        if tab.active_popup_count == 0 {
            return Vec::new();
        }
        tab.active_popup_count -= 1;
        if tab.active_popup_count == 0 {
            return self.evict_excess_live_tabs();
        }
        Vec::new()
    }

    fn link_stack_id(&self, tab: &VirtualTab) -> Option<TabStackId> {
        if tab.pinned && tab.stack_id.is_none() {
            self.tabs
                .iter()
                .rfind(|t| t.opener == Some(tab.id) && t.stack_id.is_some())
                .and_then(|t| t.stack_id)
        } else {
            tab.stack_id
        }
    }

    fn expanded_stack_for(&self, active: &VirtualTab) -> Option<TabStackId> {
        self.link_stack_id(active)
            .filter(|&sid| self.stack(sid).is_some_and(|s| !s.collapsed))
    }

    pub fn active_expanded_stack_id(&self) -> Option<TabStackId> {
        self.expanded_stack_for(self.active_tab())
    }

    fn is_protected_by_active_stack(
        &self,
        tab: &VirtualTab,
        active_stack: Option<TabStackId>,
    ) -> bool {
        active_stack.is_some_and(|sid| {
            tab.stack_id == Some(sid)
                || (tab.pinned
                    && self
                        .tabs
                        .iter()
                        .any(|t| t.stack_id == Some(sid) && t.opener == Some(tab.id)))
        })
    }

    fn live_limit_for(&self, active: TabId, normal: usize) -> usize {
        if self
            .tab(active)
            .and_then(|tab| self.expanded_stack_for(tab))
            .is_some()
        {
            normal.max(MAX_ACTIVE_STACK_LIVE_WEBVIEWS)
        } else {
            normal
        }
    }

    pub fn effective_live_webview_limit(&self) -> usize {
        self.live_limit_for(self.active_tab_id, self.max_live_webviews)
    }

    fn evict_excess_live_tabs(&mut self) -> Vec<TabId> {
        let mut evicted = Vec::new();
        let active_stack = self.active_expanded_stack_id();
        let stack_cap = self.max_live_webviews.max(MAX_ACTIVE_STACK_LIVE_WEBVIEWS);
        // Evict outsiders first, then let the safety cap reach stack members.
        for (limit, protected) in [(self.max_live_webviews, active_stack), (stack_cap, None)] {
            while self.live_webview_count() > limit {
                let candidate_idx = self
                    .tabs
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| {
                        t.residency == TabResidency::Live
                            && t.id != self.active_tab_id
                            && t.active_popup_count == 0
                            && !t.has_blob_document
                            && !self.is_protected_by_active_stack(t, protected)
                    })
                    .min_by_key(|(idx, t)| (t.last_active_seq, *idx))
                    .map(|(idx, _)| idx);

                let Some(idx) = candidate_idx else {
                    break;
                };
                self.tabs[idx].suspend();
                evicted.push(self.tabs[idx].id);
            }
        }
        evicted
    }

    pub fn tabs(&self) -> &[VirtualTab] {
        &self.tabs
    }

    pub fn stacks(&self) -> &[TabStack] {
        &self.stacks
    }

    pub fn stack(&self, id: TabStackId) -> Option<&TabStack> {
        self.stacks.iter().find(|s| s.id == id)
    }

    fn stack_mut(&mut self, id: TabStackId) -> Result<&mut TabStack, TabError> {
        self.stacks
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(TabError::StackNotFound(id))
    }

    pub fn stack_member_count(&self, id: TabStackId) -> usize {
        self.tabs.iter().filter(|t| t.stack_id == Some(id)).count()
    }

    pub fn stack_contains_active_tab(&self, id: TabStackId) -> bool {
        self.active_tab().stack_id == Some(id)
    }

    pub fn stack_display_title(&self, id: TabStackId) -> Option<String> {
        self.stack_display_title_in(id, None)
    }

    pub(crate) fn stack_display_title_in(
        &self,
        id: TabStackId,
        live: Option<&WindowLiveState>,
    ) -> Option<String> {
        let stack = self.stack(id)?;
        if !stack.title.trim().is_empty() {
            return Some(stack.title.trim().to_owned());
        }
        if let Some(first_tab) = self.tabs.iter().find(|t| t.stack_id == Some(id)) {
            let (url, title) = first_tab.page_in(live);
            let parsed_host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .filter(|h| !h.is_empty());
            if let Some(host) = parsed_host.as_deref()
                && !matches!(host, "127.0.0.1" | "localhost" | "[::1]")
            {
                return Some(host.to_owned());
            }
            if !title.trim().is_empty() {
                return Some(title.trim().to_owned());
            }
            if let Some(host) = parsed_host {
                return Some(host);
            }
        }
        Some("タブスタック".to_owned())
    }

    fn prune_empty_stacks(&mut self) {
        let active_stack_ids: BTreeSet<TabStackId> =
            self.tabs.iter().filter_map(|t| t.stack_id).collect();
        self.stacks.retain(|s| active_stack_ids.contains(&s.id));
    }

    fn normalize_tab_order(&mut self) {
        let valid_stack_ids: BTreeSet<TabStackId> = self.stacks.iter().map(|s| s.id).collect();
        for tab in &mut self.tabs {
            if tab.pinned {
                tab.stack_id = None;
            } else if let Some(sid) = tab.stack_id
                && !valid_stack_ids.contains(&sid)
            {
                tab.stack_id = None;
            }
        }

        let old_tabs = std::mem::take(&mut self.tabs);
        let mut pinned_tabs = Vec::new();
        let mut unpinned_tabs = Vec::new();
        for tab in old_tabs {
            if tab.pinned {
                pinned_tabs.push(tab);
            } else {
                unpinned_tabs.push(tab);
            }
        }

        let mut ordered_unpinned = Vec::with_capacity(unpinned_tabs.len());
        let mut emitted_stacks = BTreeSet::new();
        for idx in 0..unpinned_tabs.len() {
            if let Some(sid) = unpinned_tabs[idx].stack_id {
                if emitted_stacks.insert(sid) {
                    for candidate in &unpinned_tabs {
                        if candidate.stack_id == Some(sid) {
                            ordered_unpinned.push(candidate.clone());
                        }
                    }
                }
            } else {
                ordered_unpinned.push(unpinned_tabs[idx].clone());
            }
        }

        self.tabs = pinned_tabs;
        self.tabs.extend(ordered_unpinned);
        self.prune_empty_stacks();
    }

    pub fn tab(&self, id: TabId) -> Option<&VirtualTab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    fn tab_mut(&mut self, id: TabId) -> Result<&mut VirtualTab, TabError> {
        self.tabs
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or(TabError::NotFound(id))
    }

    pub const fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    pub fn active_tab(&self) -> &VirtualTab {
        self.tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .expect("TabManager always maintains a valid active_tab_id")
    }

    pub fn live_webview_count(&self) -> usize {
        self.tabs
            .iter()
            .filter(|t| t.residency == TabResidency::Live)
            .count()
    }

    pub fn live_tab_ids(&self) -> Vec<TabId> {
        self.tabs
            .iter()
            .filter(|t| t.residency == TabResidency::Live)
            .map(|t| t.id)
            .collect()
    }

    fn tab_index(&self, id: TabId) -> Result<usize, TabError> {
        self.tabs
            .iter()
            .position(|t| t.id == id)
            .ok_or(TabError::NotFound(id))
    }

    fn stack_range(&self, id: TabStackId) -> Result<std::ops::Range<usize>, TabError> {
        self.stack(id).ok_or(TabError::StackNotFound(id))?;
        let start = self
            .tabs
            .iter()
            .position(|t| t.stack_id == Some(id))
            .ok_or(TabError::StackNotFound(id))?;
        Ok(self.block_at(start))
    }

    fn block_at(&self, i: usize) -> std::ops::Range<usize> {
        let Some(sid) = self.tabs[i].stack_id else {
            return i..i + 1;
        };
        let member = |t: &&VirtualTab| t.stack_id == Some(sid);
        let before = self.tabs[..i].iter().rev().take_while(member).count();
        let after = self.tabs[i..].iter().take_while(member).count();
        i - before..i + after
    }

    fn top_level_slot(&self, index: usize) -> usize {
        let slot = index.clamp(self.tabs.partition_point(|t| t.pinned), self.tabs.len());
        if slot == self.tabs.len() {
            return slot;
        }
        let block = self.block_at(slot);
        if slot - block.start <= block.end - slot {
            block.start
        } else {
            block.end
        }
    }

    /// Slots refer to the order before removal. Ties inside a block snap upward.
    pub fn reorder_tab(
        &mut self,
        tab_id: TabId,
        target_index: usize,
        target_stack_id: Option<TabStackId>,
    ) -> Result<bool, TabError> {
        let from = self.tab_index(tab_id)?;
        let tab = &self.tabs[from];
        let slot = if tab.pinned {
            if target_stack_id.is_some() {
                return Err(TabError::CannotStackPinnedTab(tab_id));
            }
            target_index.min(self.tabs.partition_point(|t| t.pinned))
        } else if let Some(id) = target_stack_id {
            let block = self.stack_range(id)?;
            target_index.clamp(block.start, block.end)
        } else {
            self.top_level_slot(target_index)
        };
        let to = slot - usize::from(slot > from);
        if from == to && tab.stack_id == target_stack_id {
            return Ok(false);
        }
        let mut tab = self.tabs.remove(from);
        tab.stack_id = target_stack_id;
        self.tabs.insert(to, tab);
        self.prune_empty_stacks();
        self.evict_excess_live_tabs();
        Ok(true)
    }

    pub fn reorder_stack(
        &mut self,
        stack_id: TabStackId,
        target_index: usize,
    ) -> Result<bool, TabError> {
        let block = self.stack_range(stack_id)?;
        let slot = self.top_level_slot(target_index);
        if slot < block.start {
            self.tabs[slot..block.end].rotate_right(block.len());
        } else if slot > block.end {
            self.tabs[block.start..slot].rotate_left(block.len());
        } else {
            return Ok(false);
        }
        // A pinned opener follows its last stacked child in tab order.
        self.evict_excess_live_tabs();
        Ok(true)
    }

    /// At a stack edge, one step exits to the adjacent top-level slot.
    /// The reverse step enters an expanded stack. Collapsed stacks are atomic.
    pub fn move_tab_by_step(&mut self, tab_id: TabId, delta: isize) -> Result<bool, TabError> {
        let i = self.tab_index(tab_id)?;
        if delta == 0 {
            return Ok(false);
        }
        let down = delta > 0;
        let edge = i + usize::from(down);
        let adjacent = i
            .checked_add_signed(delta.signum())
            .filter(|&j| j < self.tabs.len());
        if let Some(id) = self.tabs[i].stack_id
            && adjacent.is_none_or(|j| self.tabs[j].stack_id != Some(id))
        {
            return self.reorder_tab(tab_id, edge, None);
        }
        let Some(j) = adjacent else { return Ok(false) };
        if self.tabs[i].pinned != self.tabs[j].pinned {
            return Ok(false);
        }
        let stack = self.tabs[j].stack_id;
        if let Some(id) = stack
            && self.tabs[i].stack_id.is_none()
        {
            if self.stack(id).is_some_and(|s| s.collapsed) {
                let block = self.block_at(j);
                return self.reorder_tab(tab_id, if down { block.end } else { block.start }, None);
            }
            return self.reorder_tab(tab_id, edge, stack);
        }
        self.reorder_tab(tab_id, j + usize::from(down), stack)
    }

    pub fn move_stack_by_step(
        &mut self,
        stack_id: TabStackId,
        delta: isize,
    ) -> Result<bool, TabError> {
        let block = self.stack_range(stack_id)?;
        let slot = if delta < 0 && block.start > 0 {
            self.block_at(block.start - 1).start
        } else if delta > 0 && block.end < self.tabs.len() {
            self.block_at(block.end).end
        } else {
            return Ok(false);
        };
        self.reorder_stack(stack_id, slot)
    }

    pub fn pin_tab(&mut self, id: TabId) -> Result<(), TabError> {
        let idx = self.tab_index(id)?;
        if self.tabs[idx].pinned {
            self.tabs[idx].stack_id = None;
            return Ok(());
        }

        let pinned_count = self.tabs.iter().filter(|t| t.pinned).count();
        let mut tab = self.tabs.remove(idx);
        tab.pinned = true;
        tab.stack_id = None;
        self.tabs.insert(pinned_count, tab);
        self.prune_empty_stacks();
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn unpin_tab(&mut self, id: TabId) -> Result<(), TabError> {
        let idx = self.tab_index(id)?;
        if !self.tabs[idx].pinned {
            return Ok(());
        }

        let mut tab = self.tabs.remove(idx);
        tab.pinned = false;
        tab.stack_id = None;
        let remaining_pinned = self.tabs.iter().filter(|t| t.pinned).count();
        self.tabs.insert(remaining_pinned, tab);
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn toggle_pin_tab(&mut self, id: TabId) -> Result<bool, TabError> {
        let is_pinned = self.tab(id).ok_or(TabError::NotFound(id))?.pinned;
        if is_pinned {
            self.unpin_tab(id)?;
            Ok(false)
        } else {
            self.pin_tab(id)?;
            Ok(true)
        }
    }

    pub fn create_stack_from_tab(
        &mut self,
        id: TabId,
        title: Option<String>,
    ) -> Result<TabStackId, TabError> {
        let idx = self.tab_index(id)?;
        if self.tabs[idx].pinned {
            return Err(TabError::CannotStackPinnedTab(id));
        }

        let new_stack_id = TabStackId::new();
        self.stacks.push(TabStack {
            id: new_stack_id,
            title: title.unwrap_or_default().trim().to_owned(),
            collapsed: false,
        });

        if let Some(old_sid) = self.tabs[idx].stack_id {
            let mut tab = self.tabs.remove(idx);
            tab.stack_id = Some(new_stack_id);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.stack_id == Some(old_sid))
                .map_or(idx.min(self.tabs.len()), |last_idx| last_idx + 1);
            self.tabs.insert(insert_at, tab);
            self.prune_empty_stacks();
        } else {
            self.tabs[idx].stack_id = Some(new_stack_id);
        }
        self.evict_excess_live_tabs();
        Ok(new_stack_id)
    }

    pub fn move_tab_to_stack(
        &mut self,
        id: TabId,
        target_stack_id: TabStackId,
    ) -> Result<(), TabError> {
        if self.stack(target_stack_id).is_none() {
            return Err(TabError::StackNotFound(target_stack_id));
        }
        let idx = self.tab_index(id)?;
        if self.tabs[idx].pinned {
            return Err(TabError::CannotStackPinnedTab(id));
        }
        if self.tabs[idx].stack_id == Some(target_stack_id) {
            return Ok(());
        }

        let mut tab = self.tabs.remove(idx);
        tab.stack_id = Some(target_stack_id);
        let insert_at = self
            .tabs
            .iter()
            .rposition(|t| t.stack_id == Some(target_stack_id))
            .map_or(self.tabs.len(), |last_idx| last_idx + 1);
        self.tabs.insert(insert_at, tab);
        self.prune_empty_stacks();
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn remove_tab_from_stack(&mut self, id: TabId) -> Result<(), TabError> {
        let idx = self.tab_index(id)?;
        let Some(old_sid) = self.tabs[idx].stack_id else {
            return Ok(());
        };

        let mut tab = self.tabs.remove(idx);
        tab.stack_id = None;
        let insert_at = self
            .tabs
            .iter()
            .rposition(|t| t.stack_id == Some(old_sid))
            .map_or(idx.min(self.tabs.len()), |last_idx| last_idx + 1);
        self.tabs.insert(insert_at, tab);
        self.prune_empty_stacks();
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn ungroup_stack(&mut self, stack_id: TabStackId) -> Result<(), TabError> {
        if self.stack(stack_id).is_none() {
            return Err(TabError::StackNotFound(stack_id));
        }
        for tab in &mut self.tabs {
            if tab.stack_id == Some(stack_id) {
                tab.stack_id = None;
            }
        }
        self.stacks.retain(|s| s.id != stack_id);
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn set_stack_collapsed(
        &mut self,
        stack_id: TabStackId,
        collapsed: bool,
    ) -> Result<(), TabError> {
        self.stack_mut(stack_id)?.collapsed = collapsed;
        self.evict_excess_live_tabs();
        Ok(())
    }

    pub fn toggle_stack_collapsed(&mut self, stack_id: TabStackId) -> Result<bool, TabError> {
        let collapsed = !self.stack_mut(stack_id)?.collapsed;
        self.set_stack_collapsed(stack_id, collapsed)?;
        Ok(collapsed)
    }

    pub fn open_tab_in_stack(
        &mut self,
        stack_id: TabStackId,
        url: &str,
    ) -> Result<TabTransition, TabError> {
        if self.stack(stack_id).is_none() {
            return Err(TabError::StackNotFound(stack_id));
        }
        let clean_url = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;
        self.append_stack_tab(stack_id, clean_url, None)
    }

    fn append_stack_tab(
        &mut self,
        stack_id: TabStackId,
        clean_url: String,
        opener: Option<TabId>,
    ) -> Result<TabTransition, TabError> {
        self.stack_mut(stack_id)?.collapsed = false;

        let seq = self.next_seq();
        let tab = VirtualTab {
            id: TabId::new(),
            url: clean_url.clone(),
            title: String::new(),
            favicon_key: None,
            scroll: ScrollPosition::default(),
            residency: TabResidency::Live,
            pinned: false,
            stack_id: Some(stack_id),
            is_loading: false,
            history: TabHistoryState::default(),
            opener,
            active_popup_count: 0,
            has_blob_document: false,
            last_active_seq: seq,
        };
        let new_id = tab.id;
        let insert_at = self
            .tabs
            .iter()
            .rposition(|t| t.stack_id == Some(stack_id))
            .map_or(self.tabs.len(), |last_idx| last_idx + 1);
        self.tabs.insert(insert_at, tab);
        if opener.is_none() {
            self.active_tab_id = new_id;
        } else {
            // The visible tab is still more recent than the unseen child.
            self.tab_mut(self.active_tab_id)?.last_active_seq = self.next_seq();
        }
        let mut destroy_webviews = self.evict_excess_live_tabs();
        // An immediately suspended child never had a native view to destroy.
        let live = self.tabs[insert_at].residency == TabResidency::Live;
        if !live {
            destroy_webviews.retain(|id| *id != new_id);
        }

        Ok(TabTransition {
            active_tab_id: self.active_tab_id,
            spawn_or_restore: live.then_some(RestorePlan {
                tab_id: new_id,
                url: clean_url,
                scroll: ScrollPosition::default(),
            }),
            destroy_webviews,
        })
    }

    pub fn open_blank_tab_in_stack(
        &mut self,
        stack_id: TabStackId,
    ) -> Result<TabTransition, TabError> {
        self.open_tab_in_stack(stack_id, BLANK_TAB_URL)
    }

    pub fn close_stack_tabs(&mut self, stack_id: TabStackId) -> Result<TabTransition, TabError> {
        if self.stack(stack_id).is_none() {
            return Err(TabError::StackNotFound(stack_id));
        }
        let first_idx = self
            .tabs
            .iter()
            .position(|t| t.stack_id == Some(stack_id))
            .unwrap_or(0);
        let mut destroy_webviews = Vec::new();
        self.tabs.retain(|t| {
            if t.stack_id == Some(stack_id) {
                if t.residency == TabResidency::Live {
                    destroy_webviews.push(t.id);
                }
                false
            } else {
                true
            }
        });
        self.stacks.retain(|s| s.id != stack_id);

        if self.tabs.is_empty() {
            let seq = self.next_seq();
            let replacement = VirtualTab::new_blank(seq);
            let new_id = replacement.id;
            self.tabs.push(replacement);
            self.active_tab_id = new_id;
            return Ok(TabTransition {
                active_tab_id: new_id,
                spawn_or_restore: Some(RestorePlan {
                    tab_id: new_id,
                    url: BLANK_TAB_URL.to_owned(),
                    scroll: ScrollPosition::default(),
                }),
                destroy_webviews,
            });
        }

        if self.tabs.iter().any(|t| t.id == self.active_tab_id) {
            destroy_webviews.extend(self.evict_excess_live_tabs());
            return Ok(TabTransition {
                active_tab_id: self.active_tab_id,
                spawn_or_restore: None,
                destroy_webviews,
            });
        }

        let next_idx = first_idx.min(self.tabs.len() - 1);
        let next_id = self.tabs[next_idx].id;
        let mut sub_transition = self.select_tab(next_id)?;
        destroy_webviews.append(&mut sub_transition.destroy_webviews);

        Ok(TabTransition {
            active_tab_id: sub_transition.active_tab_id,
            spawn_or_restore: sub_transition.spawn_or_restore,
            destroy_webviews,
        })
    }

    pub fn open_link_in_tab_stack(
        &mut self,
        source_tab_id: TabId,
        url: &str,
    ) -> Result<TabTransition, TabError> {
        let source_idx = self
            .tabs
            .iter()
            .position(|t| t.id == source_tab_id)
            .ok_or(TabError::NotFound(source_tab_id))?;
        let clean_url = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;

        let pinned = self.tabs[source_idx].pinned;
        let existing = self.link_stack_id(&self.tabs[source_idx]);
        let stack_id = existing.unwrap_or_else(|| {
            let id = TabStackId::new();
            self.stacks.push(TabStack {
                id,
                title: String::new(),
                collapsed: false,
            });
            if !pinned {
                self.tabs[source_idx].stack_id = Some(id);
            }
            id
        });
        self.append_stack_tab(stack_id, clean_url, Some(source_tab_id))
    }

    pub fn open_tab(&mut self, url: &str) -> Result<TabTransition, TabError> {
        let clean_url = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;
        Ok(self.insert_live_tab(clean_url, None))
    }

    pub fn open_adopted_popup_tab(
        &mut self,
        opener: TabId,
        url: Option<&str>,
    ) -> Result<TabTransition, TabError> {
        let restorable = url.filter(|s| !s.is_empty() && !is_blob_http_url(s));
        let clean_url = sanitize_navigable_url(restorable.unwrap_or(BLANK_TAB_URL))
            .map_err(TabError::InvalidUrl)?;
        // A background page can also open a child. Keep its view resident.
        let source = self
            .tabs
            .iter()
            .position(|tab| tab.id == opener && tab.residency == TabResidency::Live)
            .ok_or(TabError::NotFound(opener))?;
        self.tabs[source].last_active_seq = self.next_seq();
        Ok(self.insert_live_tab(clean_url, Some(opener)))
    }

    fn insert_live_tab(&mut self, clean_url: String, opener: Option<TabId>) -> TabTransition {
        let seq = self.next_seq();
        let tab = VirtualTab {
            id: TabId::new(),
            url: clean_url.clone(),
            title: String::new(),
            favicon_key: None,
            scroll: ScrollPosition::default(),
            residency: TabResidency::Live,
            pinned: false,
            stack_id: None,
            is_loading: false,
            history: TabHistoryState::default(),
            opener,
            active_popup_count: 0,
            has_blob_document: false,
            last_active_seq: seq,
        };
        let new_id = tab.id;
        self.tabs.push(tab);
        self.active_tab_id = new_id;
        let destroy_webviews = self.evict_excess_live_tabs();

        TabTransition {
            active_tab_id: new_id,
            spawn_or_restore: opener.is_none().then_some(RestorePlan {
                tab_id: new_id,
                url: clean_url,
                scroll: ScrollPosition::default(),
            }),
            destroy_webviews,
        }
    }

    pub fn open_blank_tab(&mut self) -> TabTransition {
        self.open_tab(BLANK_TAB_URL)
            .expect("BLANK_TAB_URL is always a valid navigable URL")
    }

    pub fn open_background_tab(&mut self, url: &str) -> Result<TabId, TabError> {
        let clean_url = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;
        let seq = self.next_seq();
        let tab = VirtualTab {
            id: TabId::new(),
            url: clean_url,
            title: String::new(),
            favicon_key: None,
            scroll: ScrollPosition::default(),
            residency: TabResidency::Suspended,
            pinned: false,
            stack_id: None,
            is_loading: false,
            history: TabHistoryState::default(),
            opener: None,
            active_popup_count: 0,
            has_blob_document: false,
            last_active_seq: seq,
        };
        let id = tab.id;
        self.tabs.push(tab);
        Ok(id)
    }

    pub fn select_tab(&mut self, id: TabId) -> Result<TabTransition, TabError> {
        let idx = self.tab_index(id)?;

        let seq = self.next_seq();
        let was_suspended = self.tabs[idx].residency == TabResidency::Suspended;
        self.tabs[idx].last_active_seq = seq;
        self.tabs[idx].residency = TabResidency::Live;
        self.active_tab_id = id;

        let restore = was_suspended.then(|| RestorePlan {
            tab_id: id,
            url: self.tabs[idx].url.clone(),
            scroll: self.tabs[idx].scroll,
        });
        let destroy_webviews = self.evict_excess_live_tabs();

        Ok(TabTransition {
            active_tab_id: id,
            spawn_or_restore: restore,
            destroy_webviews,
        })
    }

    pub fn select_tab_by_index(&mut self, index: usize) -> Result<TabTransition, TabError> {
        let id = self
            .tabs
            .get(index)
            .map(|t| t.id)
            .ok_or(TabError::IndexOutOfBounds(index))?;
        self.select_tab(id)
    }

    pub(crate) fn append_workspace_copy(&mut self, mut tab: VirtualTab) {
        tab.last_active_seq = self.next_seq();
        self.tabs.push(tab);
    }

    pub fn close_tab(&mut self, id: TabId) -> Result<TabTransition, TabError> {
        let idx = self.tab_index(id)?;

        let removed = self.tabs.remove(idx);
        self.prune_empty_stacks();
        let mut destroy_webviews = Vec::new();
        if removed.residency == TabResidency::Live {
            destroy_webviews.push(removed.id);
        }

        // Prevent zero tabs: closing the last tab immediately creates a fresh blank tab.
        if self.tabs.is_empty() {
            let seq = self.next_seq();
            let replacement = VirtualTab::new_blank(seq);
            let new_id = replacement.id;
            self.tabs.push(replacement);
            self.active_tab_id = new_id;
            return Ok(TabTransition {
                active_tab_id: new_id,
                spawn_or_restore: Some(RestorePlan {
                    tab_id: new_id,
                    url: BLANK_TAB_URL.to_owned(),
                    scroll: ScrollPosition::default(),
                }),
                destroy_webviews,
            });
        }

        if removed.id != self.active_tab_id {
            destroy_webviews.extend(self.evict_excess_live_tabs());
            return Ok(TabTransition {
                active_tab_id: self.active_tab_id,
                spawn_or_restore: None,
                destroy_webviews,
            });
        }

        // Prefer the child's original opener, then fall back to the adjacent tab.
        let next_id = removed
            .opener
            .filter(|id| self.tab(*id).is_some())
            .unwrap_or_else(|| self.tabs[idx.min(self.tabs.len() - 1)].id);
        let mut sub_transition = self.select_tab(next_id)?;
        destroy_webviews.append(&mut sub_transition.destroy_webviews);

        Ok(TabTransition {
            active_tab_id: sub_transition.active_tab_id,
            spawn_or_restore: sub_transition.spawn_or_restore,
            destroy_webviews,
        })
    }

    pub fn update_url(&mut self, id: TabId, url: &str) -> Result<(), TabError> {
        let clean = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;
        let tab = self.tab_mut(id)?;
        if tab.url != clean {
            if !same_http_origin(&tab.url, &clean) {
                tab.favicon_key = None;
            }
            tab.url = clean;
            tab.scroll = ScrollPosition::default();
        }
        Ok(())
    }

    pub fn update_favicon(&mut self, id: TabId, key: Option<String>) -> bool {
        let Ok(tab) = self.tab_mut(id) else {
            return false;
        };
        if tab.favicon_key == key {
            return false;
        }
        tab.favicon_key = key;
        true
    }

    pub fn update_title(&mut self, id: TabId, title: impl Into<String>) -> Result<(), TabError> {
        let tab = self.tab_mut(id)?;
        tab.title = title.into();
        Ok(())
    }

    pub fn update_scroll(&mut self, id: TabId, scroll: ScrollPosition) -> Result<(), TabError> {
        let tab = self.tab_mut(id)?;
        tab.scroll = ScrollPosition::new(scroll.x, scroll.y);
        Ok(())
    }

    pub fn update_loading(&mut self, id: TabId, is_loading: bool) -> Result<(), TabError> {
        let tab = self.tab_mut(id)?;
        if tab.residency == TabResidency::Suspended {
            tab.is_loading = false;
            return Ok(());
        }
        tab.is_loading = is_loading;
        Ok(())
    }

    pub fn update_history_state(
        &mut self,
        id: TabId,
        can_go_back: bool,
        can_go_forward: bool,
    ) -> Result<(), TabError> {
        let tab = self.tab_mut(id)?;
        if tab.residency == TabResidency::Suspended {
            tab.history = TabHistoryState::default();
            return Ok(());
        }
        tab.history = TabHistoryState {
            can_go_back,
            can_go_forward,
        };
        Ok(())
    }

    /// Normalizes a deserialized snapshot on cold window launch so only the active tab spawns a `WebView`.
    pub fn prepare_cold_restore(&mut self) -> TabTransition {
        self.reset_residency();
        TabTransition {
            active_tab_id: self.active_tab_id,
            spawn_or_restore: Some(self.active_tab().restore_plan()),
            destroy_webviews: Vec::new(),
        }
    }

    pub(crate) fn from_synced(
        tabs: Vec<VirtualTab>,
        stacks: Vec<TabStack>,
        active_tab_id: TabId,
    ) -> Result<Self, String> {
        let mut mgr = Self {
            max_live_webviews: MAX_LIVE_WEBVIEWS_PER_WINDOW,
            tabs,
            stacks,
            active_tab_id,
            seq_counter: 1,
        };
        mgr.validate_invariants()?;
        mgr.reset_residency();
        Ok(mgr)
    }

    pub(crate) fn apply_synced(
        &mut self,
        mut tabs: Vec<VirtualTab>,
        stacks: Vec<TabStack>,
        active_tab_id: TabId,
    ) -> Result<(), String> {
        for incoming in &mut tabs {
            if let Some(existing) = self.tab(incoming.id)
                && existing.url == incoming.url
            {
                incoming.scroll = existing.scroll;
                incoming.favicon_key.clone_from(&existing.favicon_key);
                incoming.last_active_seq = existing.last_active_seq;
            }
        }
        let mut next = Self {
            max_live_webviews: self.max_live_webviews,
            tabs,
            stacks,
            active_tab_id,
            seq_counter: self.seq_counter.max(1),
        };
        next.validate_invariants()?;
        next.reset_residency();
        *self = next;
        Ok(())
    }

    pub(crate) fn reset_residency(&mut self) {
        for tab in &mut self.tabs {
            tab.active_popup_count = 0;
            tab.suspend();
            if tab.id == self.active_tab_id {
                tab.residency = TabResidency::Live;
            }
        }
    }

    pub(crate) fn validate_invariants(&mut self) -> Result<(), String> {
        if !(1..=MAX_CONFIGURABLE_LIVE_WEBVIEWS).contains(&self.max_live_webviews) {
            return Err(format!(
                "max_live_webviews must be within 1..={MAX_CONFIGURABLE_LIVE_WEBVIEWS}, got {}",
                self.max_live_webviews
            ));
        }
        if self.tabs.is_empty() {
            return Err("workspace tab list cannot be empty".into());
        }

        let mut seen_stack_ids = BTreeSet::new();
        for stack in &mut self.stacks {
            if stack.id.0.is_nil() || !seen_stack_ids.insert(stack.id) {
                return Err(format!("invalid or duplicate tab stack ID: {}", stack.id));
            }
            stack.title = stack.title.trim().to_owned();
        }

        let mut seen_ids = BTreeSet::new();
        let mut max_seq = self.seq_counter;
        for tab in &mut self.tabs {
            if tab.id.0.is_nil() || !seen_ids.insert(tab.id) {
                return Err(format!("invalid or duplicate tab ID: {}", tab.id));
            }
            let clean_url = sanitize_navigable_url(&tab.url)
                .map_err(|e| format!("unsafe persisted tab URL: {e}"))?;
            if clean_url == BLANK_TAB_URL {
                tab.favicon_key = None;
            }
            tab.url = clean_url;
            tab.scroll = ScrollPosition::new(tab.scroll.x, tab.scroll.y);
            max_seq = max_seq.max(tab.last_active_seq);
        }

        if !seen_ids.contains(&self.active_tab_id) {
            return Err("active_tab_id does not reference any tab".into());
        }
        self.seq_counter = max_seq;
        self.normalize_tab_order();
        let _ = self.prepare_cold_restore();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(m: &TabManager) -> Vec<TabId> {
        m.tabs().iter().map(|t| t.id).collect()
    }

    #[test]
    fn reorder_sections_membership_and_blocks() {
        let mut manager = TabManager::new();
        let [pin1, pin2, tab_a, tab_b, tab_c, tab_d, tab_e, tab_f] =
            std::array::from_fn(|_| manager.open_blank_tab().active_tab_id);
        let first = manager.tabs()[0].id;
        manager.pin_tab(pin1).unwrap();
        manager.pin_tab(pin2).unwrap();
        let stack = manager.create_stack_from_tab(tab_a, None).unwrap();
        manager.move_tab_to_stack(tab_b, stack).unwrap();
        let other = manager.create_stack_from_tab(tab_d, None).unwrap();
        manager.move_tab_to_stack(tab_e, other).unwrap();
        assert_eq!(
            manager.reorder_tab(pin1, 99, Some(stack)),
            Err(TabError::CannotStackPinnedTab(pin1))
        );
        let missing = TabStackId::new();
        let absent = TabId::new();
        assert_eq!(
            manager.reorder_tab(absent, 0, None),
            Err(TabError::NotFound(absent))
        );
        assert_eq!(
            manager.reorder_tab(tab_c, 0, Some(missing)),
            Err(TabError::StackNotFound(missing))
        );
        assert_eq!(
            manager.reorder_stack(missing, 0),
            Err(TabError::StackNotFound(missing))
        );
        manager.reorder_tab(pin1, 99, None).unwrap();
        manager.reorder_tab(tab_f, 0, None).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, first, tab_a, tab_b, tab_c, tab_d, tab_e]
        );
        assert_eq!(manager.reorder_tab(tab_f, 3, None), Ok(false));
        manager.reorder_tab(tab_b, 0, Some(stack)).unwrap();
        manager.reorder_tab(tab_c, 99, Some(stack)).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, first, tab_b, tab_a, tab_c, tab_d, tab_e]
        );
        assert_eq!(manager.tab(tab_c).unwrap().stack_id, Some(stack));
        assert_eq!(manager.reorder_tab(tab_b, 4, None), Ok(true));
        assert_eq!(manager.tab(tab_b).unwrap().stack_id, None);
        manager.reorder_tab(tab_a, 8, None).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, first, tab_b, tab_c, tab_a, tab_d, tab_e]
        );
        manager.reorder_tab(tab_c, 9, Some(other)).unwrap();
        assert_eq!(manager.stack(stack), None);
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, first, tab_b, tab_a, tab_d, tab_e, tab_c]
        );
        let third = manager.create_stack_from_tab(first, None).unwrap();
        manager.move_tab_to_stack(tab_b, third).unwrap();
        assert_eq!(manager.reorder_stack(other, 7), Ok(false));
        manager.reorder_stack(other, 0).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_d, tab_e, tab_c, tab_f, first, tab_b, tab_a]
        );
        manager.reorder_stack(other, 99).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, first, tab_b, tab_a, tab_d, tab_e, tab_c]
        );
        manager.reorder_tab(tab_a, 4, None).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_f, tab_a, first, tab_b, tab_d, tab_e, tab_c]
        );
    }

    #[test]
    fn reorder_stack_rechecks_protection_for_a_pinned_opener() {
        let mut manager = TabManager::new();
        let pin = manager.active_tab_id();
        manager.pin_tab(pin).unwrap();
        for _ in 0..3 {
            manager
                .open_link_in_tab_stack(pin, "https://example.com/")
                .unwrap();
        }
        let children: [TabId; 3] = std::array::from_fn(|i| manager.tabs()[i + 1].id);
        let separate = manager.create_stack_from_tab(children[2], None).unwrap();
        manager.reorder_stack(separate, 1).unwrap();
        manager.set_stack_collapsed(separate, true).unwrap();
        for tab in [children[0], children[1], pin] {
            manager.select_tab(tab).unwrap();
        }
        assert_eq!(manager.live_webview_count(), 3);
        manager.reorder_stack(separate, 4).unwrap();
        assert_eq!(manager.effective_live_webview_limit(), 2);
        assert_eq!(manager.live_webview_count(), 2);
    }

    #[test]
    fn reorder_steps_cross_expanded_edges_and_skip_collapsed_blocks() {
        let mut manager = TabManager::new();
        let pin1 = manager.active_tab_id();
        let [pin2, tab_a, tab_b, tab_c, tab_d, tab_e] =
            std::array::from_fn(|_| manager.open_blank_tab().active_tab_id);
        manager.pin_tab(pin1).unwrap();
        manager.pin_tab(pin2).unwrap();
        let stack = manager.create_stack_from_tab(tab_b, None).unwrap();
        manager.move_tab_to_stack(tab_c, stack).unwrap();
        let other = manager.create_stack_from_tab(tab_d, None).unwrap();
        manager.move_tab_to_stack(tab_e, other).unwrap();
        manager.set_stack_collapsed(other, true).unwrap();
        assert_eq!(manager.move_tab_by_step(pin2, 1), Ok(false));
        manager.move_tab_by_step(pin2, -1).unwrap();
        assert_eq!(manager.move_tab_by_step(tab_a, -1), Ok(false));
        manager.move_tab_by_step(tab_a, 1).unwrap();
        assert_eq!(manager.tab(tab_a).unwrap().stack_id, Some(stack));
        manager.move_tab_by_step(tab_a, 1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_a, tab_c, tab_d, tab_e]
        );
        manager.move_tab_by_step(tab_c, 1).unwrap();
        assert_eq!(manager.tab(tab_c).unwrap().stack_id, None);
        manager.move_tab_by_step(tab_c, 1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_a, tab_d, tab_e, tab_c]
        );
        assert_eq!(manager.move_tab_by_step(tab_c, 1), Ok(false));
        manager.move_tab_by_step(tab_c, -1).unwrap();
        manager.move_tab_by_step(tab_c, -1).unwrap();
        assert_eq!(manager.tab(tab_c).unwrap().stack_id, Some(stack));
        manager.move_tab_by_step(tab_b, -1).unwrap();
        assert_eq!(manager.tab(tab_b).unwrap().stack_id, None);
        manager.move_stack_by_step(other, -1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_d, tab_e, tab_a, tab_c]
        );
        manager.move_stack_by_step(other, -1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_d, tab_e, tab_b, tab_a, tab_c]
        );
        assert_eq!(manager.move_stack_by_step(other, -1), Ok(false));
        manager.move_stack_by_step(other, 1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_d, tab_e, tab_a, tab_c]
        );
        assert_eq!(manager.move_stack_by_step(stack, 1), Ok(false));
        manager.move_tab_by_step(tab_a, -1).unwrap();
        assert_eq!(manager.tab(tab_a).unwrap().stack_id, None);
        manager.move_tab_by_step(tab_a, -1).unwrap();
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_a, tab_d, tab_e, tab_c]
        );
        assert_eq!(manager.move_tab_by_step(tab_a, -1), Ok(true));
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_a, tab_b, tab_d, tab_e, tab_c]
        );
        assert_eq!(manager.move_tab_by_step(tab_a, 1), Ok(true));
        assert_eq!(
            order(&manager),
            [pin2, pin1, tab_b, tab_a, tab_d, tab_e, tab_c]
        );
        let only = manager.create_stack_from_tab(tab_b, None).unwrap();
        manager.move_tab_by_step(tab_b, 1).unwrap();
        assert_eq!(manager.stack(only), None);
    }

    #[test]
    fn workspace_copy_keeps_blob_urls_out_of_saved_tabs() {
        let tab = VirtualTab::new_blank(0);
        let view = LiveView {
            url: "blob:https://example.com/receipt".into(),
            ..LiveView::default()
        };
        assert_eq!(tab.workspace_copy(Some(&view)).url, BLANK_TAB_URL);
    }

    #[test]
    fn workspace_copy_never_fills_live_page_gaps_from_a_peer() {
        let mut tab = VirtualTab::new_blank(0);
        tab.url = "https://peer.example/".into();
        tab.title = "Peer".into();
        tab.favicon_key = Some("peer-icon".into());
        tab.scroll = ScrollPosition::new(0., 99.);
        let view = LiveView {
            url: "https://caller.example/".into(),
            ..LiveView::default()
        };
        let copy = tab.workspace_copy(Some(&view));
        assert_eq!(copy.url, view.url);
        assert_eq!(copy.title, "");
        assert_eq!(copy.favicon_key, None);
        assert_eq!(copy.scroll, ScrollPosition::default());
    }

    #[test]
    fn workspace_copy_falls_back_to_saved_metadata_and_drops_runtime_state() {
        let mut tabs = TabManager::new();
        let opener = tabs.active_tab_id();
        let id = tabs
            .open_adopted_popup_tab(opener, None)
            .unwrap()
            .active_tab_id;
        tabs.update_url(id, "https://example.org/").unwrap();
        let tab = tabs.tab_mut(id).unwrap();
        tab.title = "Saved".into();
        tab.favicon_key = Some("icon".into());
        tab.scroll = ScrollPosition::new(1., 23.);
        tab.active_popup_count = 1;
        for view in [None, Some(&LiveView::default())] {
            let copy = tab.workspace_copy(view);
            assert_ne!(copy.id, id);
            assert_eq!(copy.restore_plan().url, tab.url);
            assert_eq!(copy.title, tab.title);
            assert_eq!(copy.scroll, tab.scroll);
            assert_eq!(copy.favicon_key, tab.favicon_key);
            assert_eq!(copy.residency, TabResidency::Suspended);
            assert_eq!(copy.opener, None);
            assert_eq!(copy.active_popup_count, 0);
        }
    }

    #[test]
    fn adoption_rejects_stale_openers_without_mutation_and_handles_parent_close() {
        let mut tabs = TabManager::new();
        let parent = tabs.active_tab_id();
        let before = tabs.clone();
        assert!(
            tabs.open_adopted_popup_tab(TabId::new(), None).is_err(),
            "unknown source"
        );
        assert_eq!(tabs, before);
        let fallback = tabs.open_blank_tab().active_tab_id;
        let child = tabs
            .open_adopted_popup_tab(parent, Some(""))
            .unwrap()
            .active_tab_id;
        assert_eq!(tabs.active_tab().url, BLANK_TAB_URL);
        tabs.close_tab(parent).unwrap();
        let closed = tabs.close_tab(child).unwrap();
        assert_eq!(closed.active_tab_id, fallback);
        assert_eq!(closed.spawn_or_restore.unwrap().tab_id, fallback);
    }

    #[test]
    fn popup_opener_survives_lru_until_final_release() {
        let mut tabs = TabManager::new();
        let a = tabs.active_tab_id();
        tabs.retain_popup_opener(a);
        tabs.retain_popup_opener(a);
        let b = tabs.open_blank_tab().active_tab_id;
        let c = tabs.open_blank_tab();
        assert_eq!(c.destroy_webviews, vec![b]);
        assert_eq!(tabs.live_tab_ids(), vec![a, c.active_tab_id]);
        assert_eq!(tabs.set_max_live_webviews(1).unwrap(), vec![]);
        assert_eq!(tabs.release_popup_opener(a), vec![]);
        assert_eq!(tabs.live_tab_ids(), vec![a, c.active_tab_id]);
        assert_eq!(tabs.release_popup_opener(a), vec![a]);
        assert_eq!(tabs.live_tab_ids(), vec![c.active_tab_id]);
    }

    #[test]
    fn popup_opener_does_not_outlive_tab_or_cold_restore() {
        let mut tabs = TabManager::with_max_live_webviews(1).unwrap();
        let a = tabs.active_tab_id();
        tabs.retain_popup_opener(a);
        tabs.prepare_cold_restore();
        assert_eq!(tabs.open_blank_tab().destroy_webviews, vec![a]);
        let b = tabs.active_tab_id();
        tabs.retain_popup_opener(b);
        tabs.close_tab(b).unwrap();
        assert_eq!(tabs.release_popup_opener(b), vec![]);
        assert_eq!(tabs.live_tab_ids(), vec![a]);
    }

    #[test]
    fn adopted_child_keeps_and_returns_to_non_adjacent_opener() {
        let mut m = TabManager::new();
        let opener = m.active_tab_id();
        let other = m.open_blank_tab().active_tab_id;
        let t = m
            .open_adopted_popup_tab(opener, Some("https://example.com/login"))
            .unwrap();
        assert_eq!(t.destroy_webviews, vec![other]);
        assert_eq!(m.live_tab_ids(), vec![opener, t.active_tab_id]);
        assert_eq!(m.active_tab().url, "https://example.com/login");
        assert!(
            t.spawn_or_restore.is_none(),
            "WebKit already supplied the view"
        );
        assert_eq!(m.close_tab(t.active_tab_id).unwrap().active_tab_id, opener);
        assert!(
            m.open_adopted_popup_tab(opener, Some("about:srcdoc"))
                .is_err(),
            "unsafe adoption rejected"
        );
        assert_eq!(m.tabs().len(), 2);
    }

    #[test]
    fn maintains_max_two_live_webviews_across_six_consecutive_tabs() {
        let mut mgr = TabManager::new();
        assert_eq!(
            mgr.max_live_webviews(),
            MAX_LIVE_WEBVIEWS_PER_WINDOW,
            "default live WebView cap is 2"
        );
        assert_eq!(mgr.tabs().len(), 1, "starts with one initial blank tab");
        assert_eq!(mgr.live_webview_count(), 1, "initial blank tab is live");

        let tab0 = mgr.active_tab_id();
        mgr.update_url(tab0, "https://zero.example.com/").unwrap();
        mgr.update_title(tab0, "Zero").unwrap();
        mgr.update_scroll(tab0, ScrollPosition::new(16.0, 420.0))
            .unwrap();

        let mut opened = vec![tab0];
        for idx in 1..=5 {
            let url = format!("https://tab{idx}.example.com/");
            let transition = mgr.open_tab(&url).unwrap();
            assert!(
                mgr.live_webview_count() <= MAX_LIVE_WEBVIEWS_PER_WINDOW,
                "live WebView count must never exceed 2 (step {idx})"
            );
            if idx == 1 {
                assert!(
                    transition.destroy_webviews.is_empty(),
                    "second live tab fits within budget without eviction"
                );
            } else {
                assert_eq!(
                    transition.destroy_webviews,
                    vec![opened[idx - 2]],
                    "opening tab {idx} deterministically evicts oldest live tab"
                );
            }
            opened.push(transition.active_tab_id);
        }

        assert_eq!(mgr.tabs().len(), 6, "all 6 virtual tabs remain in strip");
        assert_eq!(mgr.live_webview_count(), 2, "only 2 tabs remain Live");

        let suspended_zero = mgr.tab(tab0).unwrap();
        assert_eq!(
            suspended_zero.residency,
            TabResidency::Suspended,
            "tab 0 was demoted to Suspended"
        );
        assert_eq!(
            suspended_zero.url, "https://zero.example.com/",
            "suspended tab retains URL"
        );
        assert_eq!(suspended_zero.title, "Zero", "suspended tab retains title");
        assert_eq!(
            suspended_zero.scroll,
            ScrollPosition::new(16.0, 420.0),
            "suspended tab retains scroll coordinates"
        );
    }

    #[test]
    fn reselecting_suspended_tab_returns_restore_plan_and_evicts_oldest_live_tab() {
        let mut mgr = TabManager::new();
        let t1 = mgr.active_tab_id();
        mgr.update_url(t1, "https://one.example.com/page").unwrap();
        mgr.update_scroll(t1, ScrollPosition::new(40.0, 880.0))
            .unwrap();

        let t2 = mgr
            .open_tab("https://two.example.com/")
            .unwrap()
            .active_tab_id;
        let t3 = mgr
            .open_tab("https://three.example.com/")
            .unwrap()
            .active_tab_id;
        assert_eq!(
            mgr.tab(t1).unwrap().residency,
            TabResidency::Suspended,
            "t1 suspended when t3 opened"
        );

        let warm_switch = mgr.select_tab(t2).unwrap();
        assert_eq!(
            warm_switch.spawn_or_restore, None,
            "switching to already-live tab needs no WebView recreation"
        );
        assert!(
            warm_switch.destroy_webviews.is_empty(),
            "switching between two live tabs destroys nothing"
        );

        let restore = mgr.select_tab(t1).unwrap();
        assert_eq!(restore.active_tab_id, t1, "t1 becomes active");
        assert_eq!(
            restore.spawn_or_restore,
            Some(RestorePlan {
                tab_id: t1,
                url: "https://one.example.com/page".into(),
                scroll: ScrollPosition::new(40.0, 880.0),
            }),
            "restoring t1 returns saved URL and scroll offset"
        );
        assert_eq!(
            restore.destroy_webviews,
            vec![t3],
            "t3 (oldest non-active live tab) is evicted"
        );
        assert_eq!(mgr.live_webview_count(), 2, "live WebView count stays 2");
    }

    #[test]
    fn closes_tabs_with_adjacent_selection_and_prevents_zero_tabs() {
        let mut mgr = TabManager::new();
        let t1 = mgr.active_tab_id();
        mgr.update_url(t1, "https://one.example.com/").unwrap();
        let t2 = mgr
            .open_tab("https://two.example.com/")
            .unwrap()
            .active_tab_id;
        let t3 = mgr
            .open_tab("https://three.example.com/")
            .unwrap()
            .active_tab_id;

        mgr.select_tab(t2).unwrap();
        let close_mid = mgr.close_tab(t2).unwrap();
        assert_eq!(
            close_mid.active_tab_id, t3,
            "closing middle active tab selects right neighbor"
        );
        assert_eq!(
            close_mid.destroy_webviews,
            vec![t2],
            "closed live tab WebView is destroyed"
        );

        let close_right = mgr.close_tab(t3).unwrap();
        assert_eq!(
            close_right.active_tab_id, t1,
            "closing rightmost active tab selects left neighbor"
        );
        assert_eq!(
            close_right.spawn_or_restore,
            Some(RestorePlan {
                tab_id: t1,
                url: "https://one.example.com/".into(),
                scroll: ScrollPosition::default(),
            }),
            "activating suspended neighbor restores its WebView"
        );

        let close_last = mgr.close_tab(t1).unwrap();
        assert_ne!(
            close_last.active_tab_id, t1,
            "last tab close spawns a fresh tab ID"
        );
        assert_eq!(
            close_last.destroy_webviews,
            vec![t1],
            "previous last tab WebView is destroyed"
        );
        assert_eq!(mgr.tabs().len(), 1, "tab strip never drops to 0 tabs");
        assert_eq!(
            mgr.active_tab().url,
            BLANK_TAB_URL,
            "replacement tab starts at about:blank"
        );
        assert_eq!(mgr.live_webview_count(), 1, "replacement tab is live");
    }

    #[test]
    fn updates_state_fields_and_blocks_unsafe_schemes() {
        let mut mgr = TabManager::new();
        let id = mgr.active_tab_id();
        mgr.update_loading(id, true).unwrap();
        mgr.update_history_state(id, true, false).unwrap();
        mgr.update_title(id, "Vault").unwrap();
        assert!(mgr.active_tab().is_loading, "loading flag updated");
        assert!(mgr.active_tab().history.can_go_back, "can_go_back updated");
        assert!(
            !mgr.active_tab().history.can_go_forward,
            "can_go_forward updated"
        );

        assert!(
            matches!(
                mgr.open_tab("javascript:alert(1)"),
                Err(TabError::InvalidUrl(UrlInputError::BlockedScheme(_)))
            ),
            "open_tab rejects javascript: URLs"
        );
        assert!(
            matches!(
                mgr.update_url(id, "file:///etc/passwd"),
                Err(TabError::InvalidUrl(UrlInputError::BlockedScheme(_)))
            ),
            "update_url rejects file: URLs"
        );
    }

    #[test]
    fn supports_configurable_budget_background_tabs_index_switch_and_cold_restore() {
        let mut mgr = TabManager::with_max_live_webviews(3).unwrap();
        let t0 = mgr.active_tab_id();
        mgr.update_url(t0, "https://zero.example.com/").unwrap();
        let t1 = mgr
            .open_tab("https://one.example.com/")
            .unwrap()
            .active_tab_id;
        let t2 = mgr
            .open_tab("https://two.example.com/")
            .unwrap()
            .active_tab_id;
        assert_eq!(
            mgr.live_webview_count(),
            3,
            "custom budget 3 holds 3 live tabs"
        );

        // Background tabs start Suspended without evicting active/warm live tabs.
        let bg = mgr
            .open_background_tab("https://background.example.com/")
            .unwrap();
        assert_eq!(
            mgr.tab(bg).unwrap().residency,
            TabResidency::Suspended,
            "background tab starts Suspended"
        );
        assert_eq!(
            mgr.active_tab_id(),
            t2,
            "background open preserves active tab"
        );

        // Tightening max_live_webviews from 3 -> 2 deterministically evicts oldest live tab t0.
        let evicted = mgr.set_max_live_webviews(2).unwrap();
        assert_eq!(evicted, vec![t0], "shrinking budget evicts oldest live tab");
        assert_eq!(mgr.live_webview_count(), 2, "live count matches new cap");

        // Closing non-active live tab t1 destroys t1 without changing active tab t2.
        let close_non_active = mgr.close_tab(t1).unwrap();
        assert_eq!(close_non_active.active_tab_id, t2, "active tab unchanged");
        assert_eq!(
            close_non_active.destroy_webviews,
            vec![t1],
            "closed non-active live tab WebView destroyed"
        );

        // Selecting by index activates tab 0 (t0) and cold restore suspends all non-active tabs.
        mgr.select_tab_by_index(0).unwrap();
        assert_eq!(
            mgr.active_tab_id(),
            t0,
            "select_tab_by_index activates slot 0"
        );
        let cold = mgr.prepare_cold_restore();
        assert_eq!(cold.active_tab_id, t0, "cold restore keeps active tab");
        assert_eq!(
            mgr.live_webview_count(),
            1,
            "cold restore spawns only the active tab WebView"
        );
    }

    #[test]
    fn ignores_loading_and_history_mutations_on_suspended_tabs_and_caps_max_live() {
        assert_eq!(
            TabManager::with_max_live_webviews(17).unwrap_err(),
            TabError::InvalidMaxLiveWebviews,
            "max_live_webviews above upper cap must be rejected"
        );

        let mut mgr = TabManager::new();
        assert_eq!(
            mgr.set_max_live_webviews(17).unwrap_err(),
            TabError::InvalidMaxLiveWebviews,
            "set_max_live_webviews above upper cap must be rejected"
        );

        let bg = mgr
            .open_background_tab("https://suspended.example.com/")
            .unwrap();
        assert_eq!(
            mgr.tab(bg).unwrap().residency,
            TabResidency::Suspended,
            "background tab is Suspended"
        );
        mgr.update_loading(bg, true).unwrap();
        mgr.update_history_state(bg, true, true).unwrap();
        let tab = mgr.tab(bg).unwrap();
        assert!(
            !tab.is_loading && !tab.history.can_go_back && !tab.history.can_go_forward,
            "Suspended tab must ignore true loading/history updates"
        );
    }

    #[test]
    fn validate_invariants_rejects_excessive_budget_and_normalizes_cold_active_residency() {
        let mut mgr = TabManager::new();
        let t0 = mgr.active_tab_id();
        mgr.update_url(t0, "https://zero.example.com/").unwrap();
        let t1 = mgr
            .open_tab("https://one.example.com/")
            .unwrap()
            .active_tab_id;
        let t2 = mgr
            .open_tab("https://two.example.com/")
            .unwrap()
            .active_tab_id;

        // Tamper active_tab_id to point to t0 (currently Suspended) while t1 and t2 are Live.
        let mut val = serde_json::to_value(&mgr).unwrap();
        val["active_tab_id"] = serde_json::to_value(t0).unwrap();
        let mut restored: TabManager = serde_json::from_value(val.clone()).unwrap();
        restored.validate_invariants().unwrap();
        assert_eq!(
            restored.active_tab().residency,
            TabResidency::Live,
            "active_tab_id must always become Live after validate_invariants"
        );
        assert_eq!(
            restored.tab(t1).unwrap().residency,
            TabResidency::Suspended,
            "non-active tab t1 suspended on cold load normalization"
        );
        assert_eq!(
            restored.tab(t2).unwrap().residency,
            TabResidency::Suspended,
            "non-active tab t2 suspended on cold load normalization"
        );
        assert_eq!(
            restored.live_webview_count(),
            1,
            "cold load normalization leaves only active tab Live"
        );

        val["max_live_webviews"] = serde_json::json!(99);
        let mut excessive: TabManager = serde_json::from_value(val).unwrap();
        assert!(
            excessive.validate_invariants().is_err(),
            "excessive max_live_webviews in persisted JSON must be rejected"
        );
    }

    fn assert_tab_manager_invariants(mgr: &TabManager) {
        assert!(
            mgr.live_webview_count() <= mgr.effective_live_webview_limit(),
            "live WebView budget must never be exceeded"
        );
        let mut seen_unpinned = false;
        let mut finished_stacks = BTreeSet::new();
        let mut current_run_stack: Option<TabStackId> = None;

        for tab in mgr.tabs() {
            if tab.pinned {
                assert!(
                    !seen_unpinned,
                    "all pinned tabs must precede unpinned tabs: {:?}",
                    mgr.tabs()
                );
                assert_eq!(
                    tab.stack_id, None,
                    "pinned tab must never belong to a stack"
                );
            } else {
                seen_unpinned = true;
            }

            if current_run_stack != tab.stack_id {
                if let Some(prev_sid) = current_run_stack {
                    finished_stacks.insert(prev_sid);
                }
                if let Some(next_sid) = tab.stack_id {
                    assert!(
                        !finished_stacks.contains(&next_sid),
                        "tabs in stack {next_sid} must remain contiguous"
                    );
                    assert!(
                        mgr.stack(next_sid).is_some(),
                        "tab stack_id {next_sid} must exist in mgr.stacks()"
                    );
                }
                current_run_stack = tab.stack_id;
            }
        }

        for stack in mgr.stacks() {
            assert!(
                mgr.stack_member_count(stack.id) >= 1,
                "zero-member stack {} must be automatically removed",
                stack.id
            );
        }
    }

    #[test]
    fn pins_and_unpins_tabs_preserving_partition_detaching_from_stacks_and_cleaning_empty_stacks() {
        let mut mgr = TabManager::new();
        let t0 = mgr.active_tab_id();
        mgr.update_url(t0, "https://zero.example.com/").unwrap();
        let t1 = mgr
            .open_tab("https://one.example.com/")
            .unwrap()
            .active_tab_id;
        let t2 = mgr
            .open_tab("https://two.example.com/")
            .unwrap()
            .active_tab_id;

        // Put t2 into a 1-tab stack, then pin t2 -> must detach from stack, delete 0-member stack, and move to index 0.
        let sid = mgr.create_stack_from_tab(t2, None).unwrap();
        assert_eq!(mgr.stacks().len(), 1, "1-tab stack is kept alive");
        assert_eq!(mgr.stacks()[0].id, sid, "created stack id matches");
        mgr.pin_tab(t2).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert!(
            mgr.stacks().is_empty(),
            "pinning sole member of a stack must prune the empty stack"
        );
        assert!(mgr.tab(t2).unwrap().pinned, "t2 is pinned");
        assert_eq!(mgr.tab(t2).unwrap().stack_id, None, "pinned tab detached");
        assert_eq!(
            mgr.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![t2, t0, t1],
            "pinned tab moved to front before unpinned tabs"
        );

        // Pinning t1 places it at the end of the pinned section [t2, t1, t0].
        mgr.pin_tab(t1).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert_eq!(
            mgr.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![t2, t1, t0],
            "second pinned tab sits at end of pinned range"
        );

        // Unpinning t2 moves it to the start of the unpinned range (right after pinned t1): [t1, t2, t0].
        mgr.unpin_tab(t2).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert!(!mgr.tab(t2).unwrap().pinned, "t2 unpinned");
        assert_eq!(
            mgr.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![t1, t2, t0],
            "unpinned tab moves immediately after remaining pinned section"
        );
    }

    #[test]
    fn foreground_tab_evicts_unviewed_stack_child_before_parent() {
        let mut mgr = TabManager::with_max_live_webviews(2).unwrap();
        let parent = mgr.active_tab_id();
        let first = mgr
            .open_link_in_tab_stack(parent, "https://example.com/first")
            .unwrap();
        let second = mgr
            .open_link_in_tab_stack(parent, "https://example.com/second")
            .unwrap();
        let child = second.spawn_or_restore.unwrap().tab_id;
        let older = first.spawn_or_restore.unwrap().tab_id;
        assert_eq!(second.destroy_webviews, vec![]);
        assert_eq!(mgr.active_tab_id(), parent);
        assert_eq!(mgr.live_tab_ids(), vec![parent, older, child]);

        let foreground = mgr.open_tab("https://example.com/third").unwrap();
        assert_eq!(foreground.destroy_webviews, vec![older, child]);
        assert_eq!(mgr.live_tab_ids(), vec![parent, foreground.active_tab_id]);
    }

    #[test]
    fn expanded_stack_retains_siblings_until_exit() {
        for pinned in [false, true] {
            let mut mgr = TabManager::new();
            let outside = mgr.active_tab_id();
            let parent = mgr.open_blank_tab().active_tab_id;
            if pinned {
                mgr.pin_tab(parent).unwrap();
            }
            let mut ids = vec![parent];
            for count in 2..=6 {
                let tr = mgr
                    .open_link_in_tab_stack(parent, "https://example.com/")
                    .unwrap();
                if count == 2 {
                    assert_eq!(tr.destroy_webviews, vec![outside]);
                } else {
                    assert_eq!(tr.destroy_webviews, vec![]);
                }
                ids.push(tr.spawn_or_restore.unwrap().tab_id);
                assert_eq!(mgr.live_tab_ids(), ids);
            }
            for &id in ids.iter().rev() {
                let tr = mgr.select_tab(id).unwrap();
                assert!(tr.spawn_or_restore.is_none() && tr.destroy_webviews.is_empty());
                assert_eq!(mgr.live_tab_ids(), ids);
            }
            let sid = mgr.tab(ids[1]).unwrap().stack_id.unwrap();
            let mut collapsed = mgr.clone();
            collapsed.set_stack_collapsed(sid, true).unwrap();
            assert_eq!(collapsed.live_webview_count(), 2);
            if pinned {
                let mut unpinned = mgr.clone();
                unpinned.unpin_tab(parent).unwrap();
                assert_eq!(unpinned.live_webview_count(), 2);
            }
            let tr = mgr.select_tab(outside).unwrap();
            assert_eq!(
                tr.destroy_webviews,
                ids[1..].iter().rev().copied().collect::<Vec<_>>()
            );
            assert_eq!(mgr.live_webview_count(), 2);
            assert!(mgr.live_tab_ids().contains(&parent));
        }
    }

    #[test]
    fn detaching_active_member_releases_old_stack() {
        let mut mgr = TabManager::new();
        let other = mgr
            .create_stack_from_tab(mgr.active_tab_id(), None)
            .unwrap();
        let parent = mgr.open_blank_tab().active_tab_id;
        for _ in 0..3 {
            mgr.open_link_in_tab_stack(parent, "https://example.com/")
                .unwrap();
        }
        assert_eq!(mgr.live_webview_count(), 4);
        let child = mgr.live_tab_ids()[1];
        mgr.select_tab(child).unwrap();
        let stack = mgr.tab(child).unwrap().stack_id.unwrap();
        for action in 0..6 {
            let mut tabs = mgr.clone();
            match action {
                0 => tabs.pin_tab(child).unwrap(),
                1 => tabs.remove_tab_from_stack(child).unwrap(),
                2 => tabs.move_tab_to_stack(child, other).unwrap(),
                3 => {
                    tabs.create_stack_from_tab(child, None).unwrap();
                }
                4 => tabs.ungroup_stack(stack).unwrap(),
                _ => {
                    tabs.toggle_stack_collapsed(stack).unwrap();
                }
            }
            assert_eq!(tabs.live_webview_count(), 2);
            assert!(tabs.live_tab_ids().contains(&child));
        }
    }

    #[test]
    fn stack_safety_cap_skips_popup_and_blob_views() {
        let mut mgr = TabManager::new();
        let parent = mgr.active_tab_id();
        for _ in 1..16 {
            mgr.open_link_in_tab_stack(parent, "https://example.com/")
                .unwrap();
        }
        let ids = mgr.live_tab_ids();
        assert_eq!(ids.len(), 16);
        mgr.retain_popup_opener(ids[1]);
        mgr.tab_mut(ids[2]).unwrap().has_blob_document = true;
        let tr = mgr
            .open_link_in_tab_stack(parent, "https://example.com/")
            .unwrap();
        assert_eq!(tr.destroy_webviews, vec![ids[3]]);
        assert_eq!(mgr.live_webview_count(), 16);
    }

    #[test]
    fn stack_child_waits_for_selection_when_no_view_can_be_evicted() {
        for limit in [1, 2] {
            let mut mgr = TabManager::with_max_live_webviews(limit).unwrap();
            let parent = mgr.active_tab_id();
            for i in 1..16 {
                let protected = mgr
                    .open_link_in_tab_stack(parent, "https://example.com/")
                    .unwrap()
                    .spawn_or_restore
                    .unwrap()
                    .tab_id;
                if i % 2 == 0 {
                    mgr.retain_popup_opener(protected);
                } else {
                    mgr.tab_mut(protected).unwrap().has_blob_document = true;
                }
            }
            let live = mgr.live_tab_ids();
            let url = "https://example.com/story";
            let tr = mgr.open_link_in_tab_stack(parent, url).unwrap();
            let child = mgr.tabs().last().unwrap();
            assert_eq!(tr.active_tab_id, parent);
            assert_eq!(mgr.live_tab_ids(), live);
            assert!(tr.spawn_or_restore.is_none());
            assert_eq!(tr.destroy_webviews, vec![]);
            assert_eq!(child.residency, TabResidency::Suspended);
            let id = child.id;
            let restored = mgr.select_tab(id).unwrap().spawn_or_restore.unwrap();
            assert_eq!(restored.tab_id, id);
            assert_eq!(restored.url, url);
            assert_eq!(mgr.close_tab(id).unwrap().active_tab_id, parent);
        }
    }

    #[test]
    fn manages_tab_stacks_contiguity_collapse_ungroup_and_open_link_in_tab_stack_within_lru_cap() {
        let mut mgr = TabManager::new();
        let t_pin = mgr.active_tab_id();
        mgr.update_url(t_pin, "https://pinned.example.com/")
            .unwrap();
        mgr.pin_tab(t_pin).unwrap();

        let t_a = mgr
            .open_tab("https://docs.example.com/intro")
            .unwrap()
            .active_tab_id;
        let t_b = mgr
            .open_tab("https://other.example.com/")
            .unwrap()
            .active_tab_id;
        assert_tab_manager_invariants(&mgr);

        // Cannot create a stack directly on a pinned tab.
        assert_eq!(
            mgr.create_stack_from_tab(t_pin, None).unwrap_err(),
            TabError::CannotStackPinnedTab(t_pin),
            "pinned tabs cannot enter a stack"
        );

        // 1. `open_link_in_tab_stack` from unpinned, unstacked `t_a` creates a 2-tab stack [t_a, t_a2].
        mgr.select_tab(t_a).unwrap();
        let tr1 = mgr
            .open_link_in_tab_stack(t_a, "https://docs.example.com/api")
            .unwrap();
        assert_eq!(tr1.active_tab_id, t_a);
        let t_a2 = tr1.spawn_or_restore.unwrap().tab_id;
        assert_eq!(mgr.tab(t_a2).unwrap().opener, Some(t_a));
        assert_tab_manager_invariants(&mgr);
        let stack_docs = mgr
            .tab(t_a)
            .unwrap()
            .stack_id
            .expect("t_a joined new stack");
        assert_eq!(
            mgr.tab(t_a2).unwrap().stack_id,
            Some(stack_docs),
            "new link tab shares t_a stack"
        );
        assert_eq!(
            mgr.stack_display_title(stack_docs).as_deref(),
            Some("docs.example.com"),
            "unnamed stack auto-derives host name from first member"
        );
        assert_eq!(
            mgr.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![t_pin, t_a, t_a2, t_b],
            "new stacked link tab inserted contiguously right after source tab"
        );

        // 2. Collapse `stack_docs`, then `open_link_in_tab_stack` from `t_a` -> auto-expands & appends in same stack.
        assert!(
            mgr.toggle_stack_collapsed(stack_docs).unwrap(),
            "stack collapsed"
        );
        assert!(
            mgr.stack_contains_active_tab(stack_docs),
            "collapsed stack tracks active member"
        );
        let tr2 = mgr
            .open_link_in_tab_stack(t_a, "https://docs.example.com/guide")
            .unwrap();
        assert_eq!(tr2.active_tab_id, t_a);
        let t_a3 = tr2.spawn_or_restore.unwrap().tab_id;
        assert_eq!(tr2.destroy_webviews, vec![]);
        assert_eq!(mgr.live_tab_ids(), vec![t_a, t_a2, t_a3]);
        assert_eq!(
            mgr.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![t_pin, t_a, t_a2, t_a3, t_b]
        );
        assert_tab_manager_invariants(&mgr);
        assert!(
            !mgr.stack(stack_docs).unwrap().collapsed,
            "opening link in collapsed stack auto-expands it"
        );
        assert_eq!(mgr.stack_member_count(stack_docs), 3);

        // 3. Removing the middle tab must keep the other members contiguous.
        mgr.remove_tab_from_stack(t_a2).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert_eq!(mgr.tab(t_a2).unwrap().stack_id, None);
        assert_eq!(mgr.live_tab_ids(), vec![t_a, t_a3]);
        assert_eq!(mgr.stack_member_count(stack_docs), 2);

        mgr.ungroup_stack(stack_docs).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert!(mgr.stack(stack_docs).is_none(), "stack_docs ungrouped");
        assert!(
            mgr.tab(t_a).is_some() && mgr.tab(t_a3).is_some(),
            "ungrouping preserves member tabs"
        );
    }

    #[test]
    fn pinned_links_reuse_a_separate_stack_and_return_to_the_opener() {
        let mut mgr = TabManager::new();
        let t_pin = mgr.active_tab_id();
        mgr.pin_tab(t_pin).unwrap();
        let t_b = mgr.open_blank_tab().active_tab_id;
        let stack_docs = mgr.create_stack_from_tab(t_b, None).unwrap();
        mgr.select_tab(t_pin).unwrap();
        let first = mgr
            .open_link_in_tab_stack(t_pin, "https://news.example.com/story")
            .unwrap();
        assert_eq!(first.active_tab_id, t_pin);
        let t_news = first.spawn_or_restore.unwrap().tab_id;
        assert_tab_manager_invariants(&mgr);
        assert!(
            mgr.tab(t_pin).unwrap().pinned && mgr.tab(t_pin).unwrap().stack_id.is_none(),
            "source pinned tab remains pinned and unstacked"
        );
        let stack_news = mgr
            .tab(t_news)
            .unwrap()
            .stack_id
            .expect("link from pinned tab opens in a new stack");
        assert_ne!(stack_news, stack_docs);
        mgr.set_stack_collapsed(stack_news, true).unwrap();
        let next = mgr
            .open_link_in_tab_stack(t_pin, "https://news.example.com/next")
            .unwrap();
        let child = next.spawn_or_restore.unwrap().tab_id;
        assert_eq!(next.active_tab_id, t_pin);
        assert_eq!(mgr.tab(child).unwrap().stack_id, Some(stack_news));
        assert!(!mgr.stack(stack_news).unwrap().collapsed);
        assert_eq!(mgr.live_tab_ids(), vec![t_pin, t_news, child]);
        mgr.select_tab(child).unwrap();
        assert_eq!(mgr.close_tab(child).unwrap().active_tab_id, t_pin);

        // Moving another tab into the stack must preserve its members.
        mgr.move_tab_to_stack(t_b, stack_news).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert_eq!(mgr.stack_member_count(stack_news), 2);

        let _ = mgr.open_blank_tab_in_stack(stack_news).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert_eq!(mgr.stack_member_count(stack_news), 3);

        let _ = mgr.close_stack_tabs(stack_news).unwrap();
        assert_tab_manager_invariants(&mgr);
        assert!(
            mgr.stack(stack_news).is_none() && mgr.tab(t_news).is_none() && mgr.tab(t_b).is_none(),
            "close_stack_tabs closes all member tabs and removes stack"
        );
    }

    #[test]
    fn switching_window_context_keeps_popup_protection_local() {
        let mut tabs = TabManager::new();
        let a = tabs.active_tab_id();
        let mut x = WindowLiveState::new(tabs.active_tab());
        let mut y = WindowLiveState::new(tabs.active_tab());
        x.retain_popup_opener(a);
        for (window, protected) in [(&mut x, true), (&mut y, false)] {
            let open = |tabs: &mut TabManager| Ok(tabs.open_blank_tab());
            let b = window
                .transition_with_limit(&mut tabs, MAX_LIVE_WEBVIEWS_PER_WINDOW, open)
                .unwrap()
                .active_tab_id;
            assert_eq!(
                window
                    .transition_with_limit(&mut tabs, MAX_LIVE_WEBVIEWS_PER_WINDOW, open)
                    .unwrap()
                    .destroy_webviews,
                vec![if protected { b } else { a }]
            );
        }
        assert!(x.contains(a));
        assert!(!y.contains(a));
    }
}
