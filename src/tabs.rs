//! Virtual tab strip and deterministic LRU `WebView` budget (`MAX_LIVE_WEBVIEWS_PER_WINDOW = 2`).

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt};
use uuid::Uuid;

use crate::url_input::{BLANK_URL, UrlInputError, sanitize_navigable_url};

pub const MAX_LIVE_WEBVIEWS_PER_WINDOW: usize = 2;
pub const MAX_CONFIGURABLE_LIVE_WEBVIEWS: usize = 16;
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

/// Virtual tab metadata persisted and displayed in the tab strip regardless of `WebView` residency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VirtualTab {
    pub id: TabId,
    pub url: String,
    pub title: String,
    pub scroll: ScrollPosition,
    pub residency: TabResidency,
    #[serde(skip)]
    pub is_loading: bool,
    #[serde(skip)]
    pub can_go_back: bool,
    #[serde(skip)]
    pub can_go_forward: bool,
    pub(crate) last_active_seq: u64,
}

impl VirtualTab {
    fn new_blank(seq: u64) -> Self {
        Self {
            id: TabId::new(),
            url: BLANK_TAB_URL.to_owned(),
            title: String::new(),
            scroll: ScrollPosition::default(),
            residency: TabResidency::Live,
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
            last_active_seq: seq,
        }
    }

    fn suspend(&mut self) {
        self.residency = TabResidency::Suspended;
        self.is_loading = false;
        self.can_go_back = false;
        self.can_go_forward = false;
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

/// Errors produced by virtual tab operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabError {
    NotFound(TabId),
    IndexOutOfBounds(usize),
    InvalidUrl(UrlInputError),
    InvalidMaxLiveWebviews,
}

impl fmt::Display for TabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "tab not found: {id}"),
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

/// Per-window virtual tab manager enforcing `live_webview_count() <= max_live_webviews`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TabManager {
    max_live_webviews: usize,
    tabs: Vec<VirtualTab>,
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

    fn evict_excess_live_tabs(&mut self) -> Vec<TabId> {
        let mut evicted = Vec::new();
        while self.live_webview_count() > self.max_live_webviews {
            let candidate_idx = self
                .tabs
                .iter()
                .enumerate()
                .filter(|(_, t)| t.residency == TabResidency::Live && t.id != self.active_tab_id)
                .min_by_key(|(idx, t)| (t.last_active_seq, *idx))
                .map(|(idx, _)| idx);

            let Some(idx) = candidate_idx else {
                break;
            };
            self.tabs[idx].suspend();
            evicted.push(self.tabs[idx].id);
        }
        evicted
    }

    pub fn tabs(&self) -> &[VirtualTab] {
        &self.tabs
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

    pub fn open_tab(&mut self, url: &str) -> Result<TabTransition, TabError> {
        let clean_url = sanitize_navigable_url(url).map_err(TabError::InvalidUrl)?;
        let seq = self.next_seq();
        let tab = VirtualTab {
            id: TabId::new(),
            url: clean_url.clone(),
            title: String::new(),
            scroll: ScrollPosition::default(),
            residency: TabResidency::Live,
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
            last_active_seq: seq,
        };
        let new_id = tab.id;
        self.tabs.push(tab);
        self.active_tab_id = new_id;
        let destroy_webviews = self.evict_excess_live_tabs();

        Ok(TabTransition {
            active_tab_id: new_id,
            spawn_or_restore: Some(RestorePlan {
                tab_id: new_id,
                url: clean_url,
                scroll: ScrollPosition::default(),
            }),
            destroy_webviews,
        })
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
            scroll: ScrollPosition::default(),
            residency: TabResidency::Suspended,
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
            last_active_seq: seq,
        };
        let id = tab.id;
        self.tabs.push(tab);
        Ok(id)
    }

    pub fn select_tab(&mut self, id: TabId) -> Result<TabTransition, TabError> {
        let idx = self
            .tabs
            .iter()
            .position(|t| t.id == id)
            .ok_or(TabError::NotFound(id))?;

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

    pub fn close_tab(&mut self, id: TabId) -> Result<TabTransition, TabError> {
        let idx = self
            .tabs
            .iter()
            .position(|t| t.id == id)
            .ok_or(TabError::NotFound(id))?;

        let removed = self.tabs.remove(idx);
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
            return Ok(TabTransition {
                active_tab_id: self.active_tab_id,
                spawn_or_restore: None,
                destroy_webviews,
            });
        }

        // Closed the active tab: select adjacent tab (right neighbor if present, else left).
        let next_idx = idx.min(self.tabs.len() - 1);
        let next_id = self.tabs[next_idx].id;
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
            tab.url = clean;
            tab.scroll = ScrollPosition::default();
        }
        Ok(())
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
            tab.can_go_back = false;
            tab.can_go_forward = false;
            return Ok(());
        }
        tab.can_go_back = can_go_back;
        tab.can_go_forward = can_go_forward;
        Ok(())
    }

    /// Normalizes a deserialized snapshot on cold window launch so only the active tab spawns a `WebView`.
    pub fn prepare_cold_restore(&mut self) -> TabTransition {
        let active_id = self.active_tab_id;
        let mut restore_plan = None;
        for tab in &mut self.tabs {
            if tab.id == active_id {
                tab.residency = TabResidency::Live;
                tab.is_loading = false;
                tab.can_go_back = false;
                tab.can_go_forward = false;
                restore_plan = Some(RestorePlan {
                    tab_id: tab.id,
                    url: tab.url.clone(),
                    scroll: tab.scroll,
                });
            } else {
                tab.suspend();
            }
        }
        TabTransition {
            active_tab_id: active_id,
            spawn_or_restore: restore_plan,
            destroy_webviews: Vec::new(),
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

        let mut seen_ids = BTreeSet::new();
        let mut max_seq = self.seq_counter;
        for tab in &mut self.tabs {
            if tab.id.0.is_nil() || !seen_ids.insert(tab.id) {
                return Err(format!("invalid or duplicate tab ID: {}", tab.id));
            }
            let clean_url = sanitize_navigable_url(&tab.url)
                .map_err(|e| format!("unsafe persisted tab URL: {e}"))?;
            tab.url = clean_url;
            tab.scroll = ScrollPosition::new(tab.scroll.x, tab.scroll.y);
            max_seq = max_seq.max(tab.last_active_seq);
        }

        if !seen_ids.contains(&self.active_tab_id) {
            return Err("active_tab_id does not reference any tab".into());
        }
        self.seq_counter = max_seq;
        let _ = self.prepare_cold_restore();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(mgr.active_tab().can_go_back, "can_go_back updated");
        assert!(!mgr.active_tab().can_go_forward, "can_go_forward updated");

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
            !tab.is_loading && !tab.can_go_back && !tab.can_go_forward,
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
}
