//! `chrome.history` backing model: the visit history an
//! extension may search and mutate through `history.search` /
//! `getVisits` / `addUrl` / `deleteUrl` / `deleteRange` /
//! `deleteAll`, with `onVisited` / `onVisitRemoved` change
//! planning.
//!
//! Semantics modeled on Chrome's history API:
//! - One [`HistoryItem`] per URL (normalized through the same
//!   `storable_url` rule as the library history, so credentials
//!   never persist and `data:`/`javascript:`/internal pages are
//!   refused by name), carrying `visitCount`, `typedCount`
//!   (visits whose transition is `typed`), and
//!   `lastVisitTime`. Each navigation is a [`VisitItem`] with
//!   its own ID, the referring visit's ID (`"0"` for none), a
//!   transition type, and `isLocal` (always true here: there is
//!   no account sync, and the model says so rather than
//!   implying synced visits exist).
//! - `search` is token-AND over title and URL (the library
//!   search rule), restricted to items with at least one visit
//!   inside the time window, most recent visit first, capped
//!   by `maxResults`. Counts and `lastVisitTime` on a result
//!   are the item's totals, not windowed subtotals. The
//!   dispatch layer applies Chrome's defaults (last 24 hours,
//!   100 results) when the caller omits them.
//! - `deleteRange` removes the visits inside the inclusive
//!   window; an item whose visits all go is removed from
//!   history and named in the `onVisitRemoved` record, while
//!   an item with visits outside the window stays with its
//!   counts decremented. `deleteAll` reports
//!   `allHistory: true` with no URL list, as Chrome does.
//! - Incognito visits are never recorded: the shell passes
//!   the flag to [`ExtensionHistory::record_visit`] and gets
//!   `None` back, so no item, visit, or event exists for them.
//!   There is no incognito history store to leak.
//! - The shell can seed the model from the library history
//!   ([`ExtensionHistory::seed_from_library`]); seeded items
//!   keep their library visit count even though only the most
//!   recent visit is materialized, so counts may exceed the
//!   number of stored visits for seeded items. That is stated
//!   here rather than fabricating backdated visits.
//! - Persistence is bounded and re-validated whole on load:
//!   any hostile or corrupt line (unknown transition,
//!   non-canonical URL, duplicate ID/URL, dangling referring
//!   visit, counts that contradict the visits) refuses the
//!   whole state instead of loading a partial history.
//!
//! Honest scope: this is the decision/model layer. The API
//! host owns the store and exposes it for the shell to adopt
//! (seed from the library, record live navigations, persist
//! [`ExtensionHistory::serialize`] beside the profile); that
//! live wiring, and executing extension code, remain owed
//! (see GAPS.md). Caps below are labeled subset limits.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::library::{
    clean_display_text, matches_tokens, query_tokens, storable_url, History, MAX_TITLE_CHARS,
};

/// History items kept (labeled subset cap; oldest-visited
/// items are evicted past it).
pub const MAX_HISTORY_ITEMS: usize = 10_000;
/// Visits kept across all items (labeled subset cap; oldest
/// visits are pruned past it).
pub const MAX_HISTORY_VISITS: usize = 100_000;
/// Persisted history state size cap.
pub const MAX_HISTORY_STATE_BYTES: usize = 8 * 1024 * 1024;
/// Largest `maxResults` a search may ask for (labeled subset
/// cap; Chrome's default is 100).
pub const MAX_HISTORY_SEARCH_RESULTS: usize = 10_000;
/// Longest accepted search text, in characters.
pub const MAX_HISTORY_SEARCH_CHARS: usize = 1_024;
/// Latest accepted visit time: 9999-12-31 in epoch ms.
const MAX_VISIT_TIME_MS: u64 = 253_402_300_799_999;

// ---------------------------------------------------------------- types

/// Chrome's transition types, in Chrome's spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransitionType {
    Link,
    Typed,
    AutoBookmark,
    AutoSubframe,
    ManualSubframe,
    Generated,
    AutoToplevel,
    FormSubmit,
    Reload,
    Keyword,
    KeywordGenerated,
}

impl TransitionType {
    pub fn label(self) -> &'static str {
        match self {
            TransitionType::Link => "link",
            TransitionType::Typed => "typed",
            TransitionType::AutoBookmark => "auto_bookmark",
            TransitionType::AutoSubframe => "auto_subframe",
            TransitionType::ManualSubframe => "manual_subframe",
            TransitionType::Generated => "generated",
            TransitionType::AutoToplevel => "auto_toplevel",
            TransitionType::FormSubmit => "form_submit",
            TransitionType::Reload => "reload",
            TransitionType::Keyword => "keyword",
            TransitionType::KeywordGenerated => "keyword_generated",
        }
    }

    pub fn parse(label: &str) -> Option<TransitionType> {
        Some(match label {
            "link" => TransitionType::Link,
            "typed" => TransitionType::Typed,
            "auto_bookmark" => TransitionType::AutoBookmark,
            "auto_subframe" => TransitionType::AutoSubframe,
            "manual_subframe" => TransitionType::ManualSubframe,
            "generated" => TransitionType::Generated,
            "auto_toplevel" => TransitionType::AutoToplevel,
            "form_submit" => TransitionType::FormSubmit,
            "reload" => TransitionType::Reload,
            "keyword" => TransitionType::Keyword,
            "keyword_generated" => TransitionType::KeywordGenerated,
            _ => return None,
        })
    }
}

/// Chrome's `HistoryItem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryItem {
    pub id: String,
    pub url: String,
    pub title: String,
    pub last_visit_time_ms: Option<u64>,
    pub visit_count: u32,
    pub typed_count: u32,
}

/// Chrome's `VisitItem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisitItem {
    /// The owning history item's ID.
    pub id: String,
    pub visit_id: String,
    pub visit_time_ms: Option<u64>,
    /// `"0"` when the visit had no referrer.
    pub referring_visit_id: String,
    pub transition: TransitionType,
    /// Always true: no account sync exists to import visits.
    pub is_local: bool,
}

/// A validated `history.search` query. The dispatch layer
/// fills Chrome's defaults before constructing this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistorySearchQuery {
    pub text: String,
    pub start_time_ms: u64,
    pub end_time_ms: u64,
    pub max_results: usize,
}

/// The `onVisitRemoved` record a mutation caused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRemoved {
    pub all_history: bool,
    /// URLs removed from history entirely; empty (and not
    /// shaped into the payload) when `all_history` is true.
    pub urls: Vec<String>,
}

/// What one recorded visit changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOutcome {
    pub item: HistoryItem,
    pub visit: VisitItem,
    /// Items evicted by the caps to make room, if any; the
    /// dispatch layer plans `onVisitRemoved` for them.
    pub evicted: Option<HistoryRemoved>,
}

/// What a range deletion changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRangeOutcome {
    pub visits_removed: usize,
    /// Set only when at least one item left history entirely.
    pub removed: Option<HistoryRemoved>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Visit {
    visit_id: u64,
    visit_time_ms: u64,
    referring_visit_id: u64,
    transition: TransitionType,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    id: u64,
    url: String,
    title: String,
    visit_count: u32,
    typed_count: u32,
    visits: Vec<Visit>,
    /// Cached max visit time. Recomputing it scanned every
    /// visit of the item, and it is read on every record
    /// (the result view), every search comparison, and
    /// every cap-eviction candidate scan -- with up to
    /// 100,000 visits on one URL that made each of those
    /// linear in the visit count. Maintained by every
    /// mutator: recording raises it, range deletion
    /// recomputes it for touched items, cap pruning never
    /// lowers it (pruning removes oldest visits first and
    /// always leaves one, so the maximum survives).
    last_visit_time_ms: Option<u64>,
}

impl Item {
    fn view(&self) -> HistoryItem {
        HistoryItem {
            id: self.id.to_string(),
            url: self.url.clone(),
            title: self.title.clone(),
            last_visit_time_ms: self.last_visit_time_ms,
            visit_count: self.visit_count,
            typed_count: self.typed_count,
        }
    }
}

/// The `chrome.history` store. One per browser profile; the
/// API host owns it and the shell adopts it.
#[derive(Clone, Debug)]
pub struct ExtensionHistory {
    items: Vec<Item>,
    next_item_id: u64,
    next_visit_id: u64,
    /// URL -> sequence number, kept in sync by every
    /// mutator below. Without it `record_visit` /
    /// `get_visits` / `delete_url` scan every item
    /// comparing URL strings, and `seed_from_library`
    /// (a batch of up to 5,000 library entries) is
    /// quadratic against the 10,000-item cap.
    ///
    /// Sequence numbers are assigned consecutively on
    /// append, never reused between rebuilds, and `items`
    /// is always in increasing sequence order, so storing
    /// sequences instead of positions keeps the index
    /// valid when deletions shift positions. The position
    /// of a live sequence is recovered in
    /// `position_of_seq`.
    url_index: HashMap<String, u64>,
    /// Sequence numbers removed since the last rebuild,
    /// sorted ascending for binary-search rank queries.
    /// Bounded by compaction in `remove_at_seq` /
    /// `enforce_caps`: never more than `items.len() + 1`
    /// entries (or 64, whichever is larger).
    removed_seqs: Vec<u64>,
    next_seq: u64,
    /// Every live visit ID. Referring-visit validation
    /// used to scan every visit of every item (100,000 at
    /// the cap) on each recorded navigation that named a
    /// referrer.
    visit_ids: HashSet<u64>,
    /// Reverse referring-visit index: visit ID -> the
    /// visits that name it as referrer, as (item sequence,
    /// referring visit ID). `deserialize` refuses a state
    /// whose referring ID names a missing visit, so every
    /// mutator that removes visits must clear the referring
    /// ID of survivors that pointed at them; without this
    /// index that meant scanning every visit on each point
    /// deletion. Maintained by `record_visit` /
    /// `push_item`, rebuilt by `rebuild_index` (which also
    /// renumbers the sequences stored here), cleared by
    /// `delete_all`, and pruned by `detach_removed_visits`
    /// on the deletion paths.
    referrers: HashMap<u64, Vec<(u64, u64)>>,
    /// Total stored visits, maintained incrementally:
    /// summing per-item visit counts made `visit_count`
    /// and the cap check in `enforce_caps` linear per
    /// recorded visit.
    total_visits: usize,
}

/// Equality is over the history itself (items and ID
/// counters), not the derived indexes: two stores with the
/// same history compare equal however their indexes were
/// compacted, which is what serialize/deserialize
/// round-trip equality relies on.
impl PartialEq for ExtensionHistory {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
            && self.next_item_id == other.next_item_id
            && self.next_visit_id == other.next_visit_id
    }
}
impl Eq for ExtensionHistory {}

impl Default for ExtensionHistory {
    fn default() -> Self {
        ExtensionHistory::new()
    }
}

impl ExtensionHistory {
    pub fn new() -> ExtensionHistory {
        ExtensionHistory {
            items: Vec::new(),
            next_item_id: 1,
            next_visit_id: 1,
            url_index: HashMap::new(),
            removed_seqs: Vec::new(),
            next_seq: 0,
            visit_ids: HashSet::new(),
            referrers: HashMap::new(),
            total_visits: 0,
        }
    }

    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    pub fn visit_count(&self) -> usize {
        self.total_visits
    }

    /// Rebuild every index from `items`, renumbering
    /// sequences to positions. Used by `deserialize`, by
    /// bulk deletion (`delete_range`), and as amortized
    /// compaction when removals outnumber live items.
    /// O(items + visits), so point mutations must not
    /// call it.
    fn rebuild_index(&mut self) {
        self.url_index.clear();
        self.removed_seqs.clear();
        self.visit_ids.clear();
        self.referrers.clear();
        self.total_visits = 0;
        for (index, item) in self.items.iter().enumerate() {
            self.url_index
                .entry(item.url.clone())
                .or_insert(index as u64);
            self.visit_ids
                .extend(item.visits.iter().map(|v| v.visit_id));
            for visit in &item.visits {
                if visit.referring_visit_id != 0 {
                    self.referrers
                        .entry(visit.referring_visit_id)
                        .or_default()
                        .push((index as u64, visit.visit_id));
                }
            }
            self.total_visits += item.visits.len();
        }
        self.next_seq = self.items.len() as u64;
    }

    /// Position in `items` of a live sequence number:
    /// sequences below it were assigned consecutively, so
    /// exactly the removed ones are missing before it.
    /// O(log r) in removals since the last rebuild.
    fn position_of_seq(&self, seq: u64) -> usize {
        debug_assert!(seq < self.next_seq);
        debug_assert!(self.removed_seqs.binary_search(&seq).is_err());
        seq as usize - self.removed_seqs.partition_point(|&r| r < seq)
    }

    /// Sequence numbers aligned with `items` positions, in
    /// one merge pass. Cap enforcement works in position
    /// space but must retire the evicted items' sequences.
    fn seqs_for_positions(&self) -> Vec<u64> {
        let mut seqs = Vec::with_capacity(self.items.len());
        let mut removed = self.removed_seqs.iter().peekable();
        let mut seq = 0u64;
        for _ in 0..self.items.len() {
            while removed.peek() == Some(&&seq) {
                removed.next();
                seq += 1;
            }
            seqs.push(seq);
            seq += 1;
        }
        seqs
    }

    fn maybe_compact(&mut self) {
        if self.removed_seqs.len() > self.items.len() && self.removed_seqs.len() >= 64 {
            self.rebuild_index();
        }
    }

    /// Remove the item with live sequence `seq`, preserving
    /// the order of the rest and dropping its visits from
    /// the visit index. Index work is O(visits removed):
    /// every other entry keeps its sequence.
    fn remove_at_seq(&mut self, seq: u64) -> Item {
        let position = self.position_of_seq(seq);
        let removed = self.items.remove(position);
        self.url_index.remove(&removed.url);
        for visit in &removed.visits {
            self.visit_ids.remove(&visit.visit_id);
        }
        self.total_visits -= removed.visits.len();
        let at = self.removed_seqs.partition_point(|&r| r < seq);
        self.removed_seqs.insert(at, seq);
        self.maybe_compact();
        removed
    }

    /// Maintain the referring-visit invariant for visits
    /// about to be removed, given as (visit ID, item
    /// sequence, referring visit ID) while those sequences
    /// still name live items. Surviving visits that named
    /// a removed visit as referrer have the ID cleared to
    /// 0 (the visit itself stays; only the dangling edge
    /// goes), grouped by item so each touched item is
    /// scanned once and untouched items not at all. The
    /// removed visits' own outgoing edges are pruned from
    /// the reverse index so a later deletion of their
    /// referrer does not chase visits that no longer
    /// exist. Duplicated entries are harmless.
    fn detach_removed_visits(&mut self, removed: &[(u64, u64, u64)]) {
        if removed.is_empty() {
            return;
        }
        let removed_ids: HashSet<u64> = removed.iter().map(|&(id, _, _)| id).collect();
        // Clear surviving referrers of removed visits.
        let mut clear_by_seq: HashMap<u64, HashSet<u64>> = HashMap::new();
        for &(visit_id, _, _) in removed {
            if let Some(children) = self.referrers.remove(&visit_id) {
                for (seq, child_id) in children {
                    if !removed_ids.contains(&child_id) {
                        clear_by_seq.entry(seq).or_default().insert(child_id);
                    }
                }
            }
        }
        for (seq, child_ids) in clear_by_seq {
            let position = self.position_of_seq(seq);
            for visit in &mut self.items[position].visits {
                if child_ids.contains(&visit.visit_id) {
                    debug_assert!(removed_ids.contains(&visit.referring_visit_id));
                    visit.referring_visit_id = 0;
                }
            }
        }
        // Prune removed visits from their referrer's entry
        // when that referrer survives (when it is removed
        // too, its whole entry went above).
        let mut prune_by_parent: HashMap<u64, HashSet<u64>> = HashMap::new();
        for &(visit_id, _, referring) in removed {
            if referring != 0 && !removed_ids.contains(&referring) {
                prune_by_parent
                    .entry(referring)
                    .or_default()
                    .insert(visit_id);
            }
        }
        for (parent, child_ids) in prune_by_parent {
            let emptied = match self.referrers.get_mut(&parent) {
                Some(children) => {
                    children.retain(|&(_, child_id)| !child_ids.contains(&child_id));
                    children.is_empty()
                }
                None => false,
            };
            if emptied {
                self.referrers.remove(&parent);
            }
        }
    }

    /// Append a new item, assigning its sequence.
    fn push_item(&mut self, item: Item) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.url_index.insert(item.url.clone(), seq);
        self.visit_ids
            .extend(item.visits.iter().map(|v| v.visit_id));
        for visit in &item.visits {
            if visit.referring_visit_id != 0 {
                self.referrers
                    .entry(visit.referring_visit_id)
                    .or_default()
                    .push((seq, visit.visit_id));
            }
        }
        self.total_visits += item.visits.len();
        self.items.push(item);
    }

    fn canonical(url: &str) -> Result<String, String> {
        storable_url(url, false).ok_or_else(|| {
            format!("\"{url}\" is not a history URL (http, https, or file only; credentials and internal/data/script URLs are refused)")
        })
    }

    fn check_time(now_ms: u64) -> Result<(), String> {
        if now_ms > MAX_VISIT_TIME_MS {
            return Err(format!("visit time {now_ms} is past the accepted range"));
        }
        Ok(())
    }

    /// Record one navigation. Incognito visits record nothing
    /// and return `Ok(None)`. `referring_visit_id` must name
    /// an existing visit (`"0"` or `None` for none); a dangling
    /// referrer is refused rather than silently dropped, so a
    /// caller bug cannot rewrite the visit graph.
    pub fn record_visit(
        &mut self,
        url: &str,
        title: &str,
        transition: TransitionType,
        referring_visit_id: Option<&str>,
        incognito: bool,
        now_ms: u64,
    ) -> Result<Option<RecordOutcome>, String> {
        if incognito {
            return Ok(None);
        }
        Self::check_time(now_ms)?;
        let url = Self::canonical(url)?;
        let referring = match referring_visit_id {
            None | Some("0") => 0,
            Some(raw) => {
                let id: u64 = raw
                    .parse()
                    .map_err(|_| format!("referringVisitId \"{raw}\" is not a visit ID"))?;
                if id == 0 || !self.visit_ids.contains(&id) {
                    return Err(format!(
                        "referringVisitId \"{raw}\" does not name an existing visit"
                    ));
                }
                id
            }
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        let visit = Visit {
            visit_id: self.next_visit_id,
            visit_time_ms: now_ms,
            referring_visit_id: referring,
            transition,
        };
        self.next_visit_id = self
            .next_visit_id
            .checked_add(1)
            .ok_or_else(|| "history visit IDs exhausted".to_string())?;
        let (pos, seq) = match self.url_index.get(&url) {
            Some(&seq) => (self.position_of_seq(seq), seq),
            None => {
                let id = self.next_item_id;
                self.next_item_id = self
                    .next_item_id
                    .checked_add(1)
                    .ok_or_else(|| "history item IDs exhausted".to_string())?;
                let seq = self.next_seq;
                self.push_item(Item {
                    id,
                    url: url.clone(),
                    title: String::new(),
                    visit_count: 0,
                    typed_count: 0,
                    visits: Vec::new(),
                    last_visit_time_ms: None,
                });
                (self.items.len() - 1, seq)
            }
        };
        self.visit_ids.insert(visit.visit_id);
        self.total_visits += 1;
        let item = &mut self.items[pos];
        if !title.is_empty() {
            item.title = title;
        }
        item.visit_count = item.visit_count.saturating_add(1);
        if transition == TransitionType::Typed {
            item.typed_count = item.typed_count.saturating_add(1);
        }
        item.last_visit_time_ms = Some(match item.last_visit_time_ms {
            Some(last) => last.max(visit.visit_time_ms),
            None => visit.visit_time_ms,
        });
        item.visits.push(visit.clone());
        let view = item.view();
        if referring != 0 {
            self.referrers
                .entry(referring)
                .or_default()
                .push((seq, visit.visit_id));
        }
        let mut visit_view = VisitItem {
            id: view.id.clone(),
            visit_id: visit.visit_id.to_string(),
            visit_time_ms: Some(visit.visit_time_ms),
            referring_visit_id: visit.referring_visit_id.to_string(),
            transition: visit.transition,
            is_local: true,
        };
        let evicted = self.enforce_caps();
        // Cap enforcement may have evicted or pruned the
        // referrer this visit named (clearing the stored
        // edge); the reported visit must not name a visit
        // that no longer exists either.
        if referring != 0 && !self.visit_ids.contains(&referring) {
            visit_view.referring_visit_id = "0".to_string();
        }
        Ok(Some(RecordOutcome {
            item: view,
            visit: visit_view,
            evicted,
        }))
    }

    /// `history.addUrl`: a visit at `now_ms` with no title and
    /// no referrer. The transition is recorded as `link`
    /// (Chrome does not let the caller choose; labeled here).
    pub fn add_url(&mut self, url: &str, now_ms: u64) -> Result<RecordOutcome, String> {
        self.record_visit(url, "", TransitionType::Link, None, false, now_ms)?
            .ok_or_else(|| "addUrl recorded nothing".to_string())
    }

    /// Evict least-recently-visited items and prune oldest
    /// visits until both caps hold. Returns the removal record
    /// for items that left history entirely, if any. The most
    /// recent visit overall is never pruned by this pass, so
    /// the visit that triggered it survives.
    ///
    /// Semantics are the old one-at-a-time loop's, batched:
    /// item-cap eviction repeatedly took the minimum
    /// (last-visit, id) item, which is a prefix of that
    /// ordering; visit pruning repeatedly took the oldest
    /// visit (ties by item order, then visit order) among
    /// items still holding at least two visits, falling back
    /// to whole-item eviction in the same (last-visit, id)
    /// order when no such visit remained. The old loop
    /// rescanned every visit per pruned visit, so a bulk
    /// seed landing thousands of visits over the cap was
    /// quadratic (100,000 visits rescanned per prune). Here
    /// one bounded-selection scan collects the only
    /// candidates that can be taken (see below), they are
    /// simulated in the old order, and the removals are
    /// applied in one sweep.
    fn enforce_caps(&mut self) -> Option<HistoryRemoved> {
        if self.items.len() <= MAX_HISTORY_ITEMS && self.total_visits <= MAX_HISTORY_VISITS {
            return None;
        }
        let seqs = self.seqs_for_positions();
        let mut evict = vec![false; self.items.len()];
        let mut urls: Vec<String> = Vec::new();
        let mut total = self.total_visits;

        // Item cap: evict the excess smallest (last-visit,
        // id) items. Selection, not a full sort: the excess
        // is usually one.
        if self.items.len() > MAX_HISTORY_ITEMS {
            let excess = self.items.len() - MAX_HISTORY_ITEMS;
            let mut order: Vec<usize> = (0..self.items.len()).collect();
            let by_age = |a: &usize, b: &usize| {
                let (ia, ib) = (&self.items[*a], &self.items[*b]);
                ia.last_visit_time_ms
                    .unwrap_or(0)
                    .cmp(&ib.last_visit_time_ms.unwrap_or(0))
                    .then(ia.id.cmp(&ib.id))
            };
            if excess < order.len() {
                order.select_nth_unstable_by(excess, by_age);
                order.truncate(excess);
            }
            for pos in order {
                evict[pos] = true;
                total -= self.items[pos].visits.len();
                urls.push(self.items[pos].url.clone());
            }
        }

        // Visit cap: prune oldest visits from items holding
        // at least two, in (time, item order, visit order).
        let mut pruned_ids: HashSet<u64> = HashSet::new();
        let mut pruned_per_item = vec![0usize; self.items.len()];
        let mut typed_pruned_per_item = vec![0u32; self.items.len()];
        if total > MAX_HISTORY_VISITS {
            let need = total - MAX_HISTORY_VISITS;
            // Bounded selection of the smallest candidates.
            // Simulating in ascending order, a candidate is
            // skipped only when its item has been pruned
            // down to one visit, which required an earlier
            // prune from that same item -- so skips never
            // outnumber prunes, and the smallest `2 * need`
            // candidates always suffice to make `need`
            // prunes (or to prove none are left). The scan
            // keeps only that many, however many visits the
            // store holds.
            let keep = need.saturating_mul(2);
            // (time, seq, position, visit position, visit id, typed)
            let mut candidates: Vec<(u64, u64, usize, usize, u64, bool)> = Vec::new();
            let mut threshold: Option<(u64, u64, usize)> = None;
            for (pos, item) in self.items.iter().enumerate() {
                if evict[pos] || item.visits.len() < 2 {
                    continue;
                }
                for (vpos, visit) in item.visits.iter().enumerate() {
                    let key = (visit.visit_time_ms, seqs[pos], vpos);
                    if threshold.is_some_and(|t| key >= t) {
                        continue;
                    }
                    candidates.push((
                        visit.visit_time_ms,
                        seqs[pos],
                        pos,
                        vpos,
                        visit.visit_id,
                        visit.transition == TransitionType::Typed,
                    ));
                    if candidates.len() >= keep.saturating_mul(2).max(64) {
                        candidates.select_nth_unstable_by(keep - 1, |a, b| {
                            (a.0, a.1, a.3).cmp(&(b.0, b.1, b.3))
                        });
                        candidates.truncate(keep);
                        threshold = candidates
                            .iter()
                            .map(|c| (c.0, c.1, c.3))
                            .max()
                            .map(|(t, seq, vpos)| (t, seq, vpos));
                    }
                }
            }
            candidates.sort_by(|a, b| (a.0, a.1, a.3).cmp(&(b.0, b.1, b.3)));
            let mut remaining: Vec<usize> = self.items.iter().map(|i| i.visits.len()).collect();
            for (_, _, pos, _, visit_id, typed) in candidates {
                if total <= MAX_HISTORY_VISITS {
                    break;
                }
                if remaining[pos] < 2 {
                    continue;
                }
                remaining[pos] -= 1;
                total -= 1;
                pruned_ids.insert(visit_id);
                pruned_per_item[pos] += 1;
                if typed {
                    typed_pruned_per_item[pos] += 1;
                }
            }
            // No prunable visit left (every remaining item
            // holds one visit): evict whole items oldest
            // first, as the old loop did. Last-visit times
            // are unchanged by pruning (the maximum visit
            // of a pruned item always survives), so this
            // ordering is the one the old loop saw.
            if total > MAX_HISTORY_VISITS {
                let mut order: Vec<usize> =
                    (0..self.items.len()).filter(|&pos| !evict[pos]).collect();
                order.sort_by(|a, b| {
                    let (ia, ib) = (&self.items[*a], &self.items[*b]);
                    ia.last_visit_time_ms
                        .unwrap_or(0)
                        .cmp(&ib.last_visit_time_ms.unwrap_or(0))
                        .then(ia.id.cmp(&ib.id))
                });
                for pos in order {
                    if total <= MAX_HISTORY_VISITS {
                        break;
                    }
                    evict[pos] = true;
                    total -= remaining[pos];
                    urls.push(self.items[pos].url.clone());
                }
            }
        }

        // Clear referring IDs that name visits this pass
        // removes (evicted items' visits and pruned
        // visits), while sequences still name live items:
        // a surviving visit must never point at a missing
        // visit, or the persisted state would refuse to
        // load. Only evicted/pruned items are scanned for
        // the removed set, which the sweep below scans
        // anyway.
        let mut removed_visits: Vec<(u64, u64, u64)> = Vec::new();
        for (pos, item) in self.items.iter().enumerate() {
            if evict[pos] {
                removed_visits.extend(
                    item.visits
                        .iter()
                        .map(|v| (v.visit_id, seqs[pos], v.referring_visit_id)),
                );
            } else if pruned_per_item[pos] > 0 {
                removed_visits.extend(
                    item.visits
                        .iter()
                        .filter(|v| pruned_ids.contains(&v.visit_id))
                        .map(|v| (v.visit_id, seqs[pos], v.referring_visit_id)),
                );
            }
        }
        self.detach_removed_visits(&removed_visits);

        // Apply in one sweep: drop evicted items, drop
        // pruned visits from the rest, decrement counts
        // exactly as the one-at-a-time loop did
        // (`visit_count` floors at 1 per prune, which
        // composes to the same floor applied once).
        let mut kept: Vec<Item> = Vec::with_capacity(self.items.len());
        let mut evicted_seqs: Vec<u64> = Vec::new();
        for (pos, mut item) in std::mem::take(&mut self.items).into_iter().enumerate() {
            if evict[pos] {
                evicted_seqs.push(seqs[pos]);
                self.url_index.remove(&item.url);
                for visit in &item.visits {
                    self.visit_ids.remove(&visit.visit_id);
                }
                continue;
            }
            if pruned_per_item[pos] > 0 {
                item.visits.retain(|v| !pruned_ids.contains(&v.visit_id));
                item.visit_count = item
                    .visit_count
                    .saturating_sub(pruned_per_item[pos] as u32)
                    .max(1);
                item.typed_count = item.typed_count.saturating_sub(typed_pruned_per_item[pos]);
            }
            kept.push(item);
        }
        self.items = kept;
        for visit_id in &pruned_ids {
            self.visit_ids.remove(visit_id);
        }
        self.total_visits = total;
        if !evicted_seqs.is_empty() {
            evicted_seqs.sort_unstable();
            // Merge two sorted lists of retired sequences.
            let mut merged = Vec::with_capacity(self.removed_seqs.len() + evicted_seqs.len());
            let mut a = self.removed_seqs.iter().peekable();
            let mut b = evicted_seqs.iter().peekable();
            loop {
                match (a.peek(), b.peek()) {
                    (Some(x), Some(y)) => {
                        if x <= y {
                            merged.push(**x);
                            a.next();
                        } else {
                            merged.push(**y);
                            b.next();
                        }
                    }
                    (Some(x), None) => {
                        merged.push(**x);
                        a.next();
                    }
                    (None, Some(y)) => {
                        merged.push(**y);
                        b.next();
                    }
                    (None, None) => break,
                }
            }
            self.removed_seqs = merged;
            self.maybe_compact();
        }
        debug_assert_eq!(
            self.total_visits,
            self.items.iter().map(|i| i.visits.len()).sum::<usize>()
        );
        if urls.is_empty() {
            None
        } else {
            urls.sort();
            Some(HistoryRemoved {
                all_history: false,
                urls,
            })
        }
    }

    /// `history.search` over an explicit window.
    pub fn search(&self, query: &HistorySearchQuery) -> Result<Vec<HistoryItem>, String> {
        if query
            .text
            .chars()
            .take(MAX_HISTORY_SEARCH_CHARS + 1)
            .count()
            > MAX_HISTORY_SEARCH_CHARS
        {
            return Err(format!(
                "search text is past the {MAX_HISTORY_SEARCH_CHARS}-character subset cap"
            ));
        }
        if query.start_time_ms > query.end_time_ms {
            return Err("startTime is after endTime".into());
        }
        if query.max_results > MAX_HISTORY_SEARCH_RESULTS {
            return Err(format!(
                "maxResults is past the {MAX_HISTORY_SEARCH_RESULTS} subset cap"
            ));
        }
        if query.max_results == 0 {
            return Ok(Vec::new());
        }
        let tokens = query_tokens(&query.text);
        // The cached last-visit time settles the window
        // check for most items: it is the maximum visit
        // time, so before the window no visit is inside,
        // and inside the window that visit itself is.
        // Only an item whose last visit is after the
        // window end can straddle it, and only those scan
        // their visits (previously every item scanned
        // every visit, up to 100,000 on one URL).
        let mut hits: Vec<&Item> = self
            .items
            .iter()
            .filter(|item| {
                let Some(last) = item.last_visit_time_ms else {
                    return false;
                };
                if last < query.start_time_ms {
                    return false;
                }
                matches_tokens([item.title.as_str(), item.url.as_str()], &tokens)
                    && (last <= query.end_time_ms
                        || item.visits.iter().any(|v| {
                            v.visit_time_ms >= query.start_time_ms
                                && v.visit_time_ms <= query.end_time_ms
                        }))
            })
            .collect();
        // Most recent first, ties by higher item ID (a
        // total order, IDs being unique). Select the top
        // `max_results` before sorting so a small cap
        // does not pay a full sort of every hit.
        let by_recency = |a: &&Item, b: &&Item| {
            b.last_visit_time_ms
                .cmp(&a.last_visit_time_ms)
                .then(b.id.cmp(&a.id))
        };
        if hits.len() > query.max_results {
            hits.select_nth_unstable_by(query.max_results - 1, by_recency);
            hits.truncate(query.max_results);
        }
        hits.sort_by(by_recency);
        Ok(hits.into_iter().map(|i| i.view()).collect())
    }

    /// `history.getVisits`: every stored visit to one URL,
    /// oldest first. An unvisited (but valid) URL is an empty
    /// list, as in Chrome; an invalid URL refuses by name.
    pub fn get_visits(&self, url: &str) -> Result<Vec<VisitItem>, String> {
        let url = Self::canonical(url)?;
        let Some(&seq) = self.url_index.get(&url) else {
            return Ok(Vec::new());
        };
        let item = &self.items[self.position_of_seq(seq)];
        let view = |v: &Visit| VisitItem {
            id: item.id.to_string(),
            visit_id: v.visit_id.to_string(),
            visit_time_ms: Some(v.visit_time_ms),
            referring_visit_id: v.referring_visit_id.to_string(),
            transition: v.transition,
            is_local: true,
        };
        // Visits are appended in recording order, so the
        // stored list is normally already oldest-first and
        // a linear sortedness check replaces the old
        // collect-then-sort (an extra Vec plus
        // O(v log v) on every call, up to 100,000 visits
        // on one URL). A backwards clock or a hand-ordered
        // profile can still leave the list unsorted; only
        // then pay for the sort, with the same stable
        // (time, visit ID) ordering as before.
        if item
            .visits
            .is_sorted_by_key(|v| (v.visit_time_ms, v.visit_id))
        {
            let mut out = Vec::with_capacity(item.visits.len());
            out.extend(item.visits.iter().map(view));
            return Ok(out);
        }
        let mut visits: Vec<&Visit> = item.visits.iter().collect();
        visits.sort_by_key(|v| (v.visit_time_ms, v.visit_id));
        Ok(visits.into_iter().map(view).collect())
    }

    /// `history.deleteUrl`. Deleting a URL that is not in
    /// history is a no-op with no removal record.
    pub fn delete_url(&mut self, url: &str) -> Result<Option<HistoryRemoved>, String> {
        let url = Self::canonical(url)?;
        let Some(&seq) = self.url_index.get(&url) else {
            return Ok(None);
        };
        // Survivors that named one of this item's visits
        // as referrer get the ID cleared, via the reverse
        // index, before the item (and its sequence) goes.
        let position = self.position_of_seq(seq);
        let removed: Vec<(u64, u64, u64)> = self.items[position]
            .visits
            .iter()
            .map(|v| (v.visit_id, seq, v.referring_visit_id))
            .collect();
        self.detach_removed_visits(&removed);
        let item = self.remove_at_seq(seq);
        Ok(Some(HistoryRemoved {
            all_history: false,
            urls: vec![item.url],
        }))
    }

    /// `history.deleteRange` over the inclusive window.
    pub fn delete_range(
        &mut self,
        start_time_ms: u64,
        end_time_ms: u64,
    ) -> Result<DeleteRangeOutcome, String> {
        if start_time_ms > end_time_ms {
            return Err("startTime is after endTime".into());
        }
        // Visits inside the window, collected first (the
        // same O(visits) class as the sweep below) so the
        // sweep can clear referring IDs naming them: a
        // surviving visit must never point at a removed
        // one, whichever item held it.
        let removed_ids: HashSet<u64> = self
            .items
            .iter()
            .flat_map(|item| item.visits.iter())
            .filter(|v| v.visit_time_ms >= start_time_ms && v.visit_time_ms <= end_time_ms)
            .map(|v| v.visit_id)
            .collect();
        let mut visits_removed = 0usize;
        let mut urls = Vec::new();
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in std::mem::take(&mut self.items) {
            let before = item.visits.len();
            let mut typed_removed = 0u32;
            item.visits.retain(|v| {
                let inside = v.visit_time_ms >= start_time_ms && v.visit_time_ms <= end_time_ms;
                if inside && v.transition == TransitionType::Typed {
                    typed_removed += 1;
                }
                !inside
            });
            for visit in &mut item.visits {
                if removed_ids.contains(&visit.referring_visit_id) {
                    visit.referring_visit_id = 0;
                }
            }
            let gone = before - item.visits.len();
            visits_removed += gone;
            if item.visits.is_empty() && gone > 0 {
                urls.push(item.url);
                continue;
            }
            if gone > 0 {
                // Seeded counts may exceed stored visits; only
                // the visits actually removed come off.
                item.visit_count = item
                    .visit_count
                    .saturating_sub(gone as u32)
                    .max(item.visits.len() as u32);
                item.typed_count = item.typed_count.saturating_sub(typed_removed);
                item.last_visit_time_ms = item.visits.iter().map(|v| v.visit_time_ms).max();
            }
            kept.push(item);
        }
        self.items = kept;
        if visits_removed > 0 {
            // Range deletion is already O(visits); rebuild
            // the indexes in the same pass class rather
            // than retiring sequences item by item.
            self.rebuild_index();
        }
        urls.sort();
        Ok(DeleteRangeOutcome {
            visits_removed,
            removed: if urls.is_empty() {
                None
            } else {
                Some(HistoryRemoved {
                    all_history: false,
                    urls,
                })
            },
        })
    }

    /// `history.deleteAll`. Always reports `allHistory`, even
    /// when the store was already empty, as Chrome fires the
    /// event for the call.
    pub fn delete_all(&mut self) -> HistoryRemoved {
        self.items.clear();
        self.url_index.clear();
        self.removed_seqs.clear();
        self.next_seq = 0;
        self.visit_ids.clear();
        self.referrers.clear();
        self.total_visits = 0;
        HistoryRemoved {
            all_history: true,
            urls: Vec::new(),
        }
    }

    /// Seed from the library history (shell adoption). Items
    /// already present keep their stored visits and counts;
    /// only missing URLs are added, with one materialized
    /// visit at the library's last-visited time (seconds
    /// there, milliseconds here) and the library visit count
    /// preserved. Returns how many items were added.
    pub fn seed_from_library(&mut self, library: &History) -> usize {
        let mut added = 0usize;
        // Library entries are most-recent-first; seed oldest
        // first so IDs increase with recency.
        for entry in library.entries().iter().rev() {
            if self.url_index.contains_key(&entry.url) {
                continue;
            }
            let Some(url) = storable_url(&entry.url, false) else {
                continue;
            };
            if url != entry.url {
                continue;
            }
            let visit_time_ms = entry.last_visited.saturating_mul(1_000);
            if visit_time_ms > MAX_VISIT_TIME_MS {
                continue;
            }
            let id = self.next_item_id;
            let visit_id = self.next_visit_id;
            let (Some(next_item), Some(next_visit)) = (
                self.next_item_id.checked_add(1),
                self.next_visit_id.checked_add(1),
            ) else {
                break;
            };
            self.next_item_id = next_item;
            self.next_visit_id = next_visit;
            self.push_item(Item {
                id,
                url,
                title: clean_display_text(&entry.title, MAX_TITLE_CHARS),
                visit_count: entry.visit_count.max(1),
                typed_count: 0,
                visits: vec![Visit {
                    visit_id,
                    visit_time_ms,
                    referring_visit_id: 0,
                    transition: TransitionType::Link,
                }],
                last_visit_time_ms: Some(visit_time_ms),
            });
            added += 1;
        }
        self.enforce_caps();
        added
    }

    // -- persistence (bounded, re-validated whole on load)

    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-extension-history v1\n");
        out.push_str(&format!(
            "next\t{}\t{}\n",
            self.next_item_id, self.next_visit_id
        ));
        let mut items: Vec<&Item> = self.items.iter().collect();
        items.sort_by_key(|i| i.id);
        for item in &items {
            out.push_str(&format!(
                "item\t{}\t{}\t{}\t{}\t{}\n",
                item.id,
                item.visit_count,
                item.typed_count,
                escape(&item.url),
                escape(&item.title)
            ));
        }
        let mut visits: Vec<(&Item, &Visit)> = items
            .iter()
            .flat_map(|item| item.visits.iter().map(move |v| (*item, v)))
            .collect();
        visits.sort_by_key(|(_, v)| v.visit_id);
        for (item, visit) in visits {
            out.push_str(&format!(
                "visit\t{}\t{}\t{}\t{}\t{}\n",
                visit.visit_id,
                item.id,
                visit.visit_time_ms,
                visit.referring_visit_id,
                visit.transition.label()
            ));
        }
        out
    }

    pub fn deserialize(text: &str) -> Result<ExtensionHistory, String> {
        if text.len() > MAX_HISTORY_STATE_BYTES {
            return Err("persisted history state is past the size cap".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-extension-history v1") {
            return Err("persisted history state has an unknown header".into());
        }
        let next = lines
            .next()
            .ok_or_else(|| "persisted history state is truncated".to_string())?;
        let mut fields = next.split('\t');
        if fields.next() != Some("next") {
            return Err("persisted history state is missing its ID counters".into());
        }
        let next_item_id = parse_u64(fields.next(), "next item ID")?;
        let next_visit_id = parse_u64(fields.next(), "next visit ID")?;
        if fields.next().is_some() || next_item_id == 0 || next_visit_id == 0 {
            return Err("persisted history ID counters are malformed".into());
        }
        let mut items: Vec<Item> = Vec::new();
        let mut item_ids = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut pending_visits: Vec<(u64, u64, Visit)> = Vec::new();
        let mut visit_ids = BTreeSet::new();
        for line in lines {
            if line.is_empty() {
                return Err("persisted history state has a blank line".into());
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.first().copied() {
                Some("item") => {
                    if fields.len() != 6 {
                        return Err("persisted history item line is malformed".into());
                    }
                    let id = parse_u64(Some(fields[1]), "item ID")?;
                    let visit_count = parse_u32(fields[2], "visit count")?;
                    let typed_count = parse_u32(fields[3], "typed count")?;
                    let url = unescape(fields[4])?;
                    let title = unescape(fields[5])?;
                    if id == 0 || id >= next_item_id || !item_ids.insert(id) {
                        return Err(format!("persisted history item ID {id} is invalid"));
                    }
                    if storable_url(&url, false).as_deref() != Some(url.as_str())
                        || !urls.insert(url.clone())
                    {
                        return Err(format!(
                            "persisted history URL \"{url}\" is not canonical or is duplicated"
                        ));
                    }
                    if clean_display_text(&title, MAX_TITLE_CHARS) != title {
                        return Err("persisted history title is not cleaned".into());
                    }
                    if visit_count == 0 || typed_count > visit_count {
                        return Err("persisted history counts contradict each other".into());
                    }
                    items.push(Item {
                        id,
                        url,
                        title,
                        visit_count,
                        typed_count,
                        visits: Vec::new(),
                        last_visit_time_ms: None,
                    });
                    if items.len() > MAX_HISTORY_ITEMS {
                        return Err("persisted history carries too many items".into());
                    }
                }
                Some("visit") => {
                    if fields.len() != 6 {
                        return Err("persisted history visit line is malformed".into());
                    }
                    let visit_id = parse_u64(Some(fields[1]), "visit ID")?;
                    let item_id = parse_u64(Some(fields[2]), "visit item ID")?;
                    let visit_time_ms = parse_u64(Some(fields[3]), "visit time")?;
                    let referring_visit_id = parse_u64(Some(fields[4]), "referring visit ID")?;
                    let transition = TransitionType::parse(fields[5]).ok_or_else(|| {
                        format!("persisted history transition \"{}\" is unknown", fields[5])
                    })?;
                    if visit_id == 0
                        || visit_id >= next_visit_id
                        || !visit_ids.insert(visit_id)
                        || referring_visit_id == visit_id
                        || referring_visit_id >= next_visit_id
                    {
                        return Err(format!("persisted history visit ID {visit_id} is invalid"));
                    }
                    Self::check_time(visit_time_ms)?;
                    pending_visits.push((
                        visit_id,
                        item_id,
                        Visit {
                            visit_id,
                            visit_time_ms,
                            referring_visit_id,
                            transition,
                        },
                    ));
                    if pending_visits.len() > MAX_HISTORY_VISITS {
                        return Err("persisted history carries too many visits".into());
                    }
                }
                _ => return Err("persisted history state has an unknown line".into()),
            }
        }
        // Attach visits through an id map: a linear find per
        // visit made loading a full state quadratic
        // (100,000 visits against 10,000 items).
        let item_positions: HashMap<u64, usize> = items
            .iter()
            .enumerate()
            .map(|(pos, i)| (i.id, pos))
            .collect();
        for (_, item_id, visit) in pending_visits {
            if visit.referring_visit_id != 0 && !visit_ids.contains(&visit.referring_visit_id) {
                return Err(format!(
                    "persisted history visit {} refers to missing visit {}",
                    visit.visit_id, visit.referring_visit_id
                ));
            }
            let item = item_positions
                .get(&item_id)
                .map(|&pos| &mut items[pos])
                .ok_or_else(|| format!("persisted history visit names missing item {item_id}"))?;
            item.visits.push(visit);
        }
        for item in &mut items {
            item.last_visit_time_ms = item.visits.iter().map(|v| v.visit_time_ms).max();
            if item.visits.is_empty() {
                return Err(format!("persisted history item {} has no visits", item.id));
            }
            if (item.visit_count as usize) < item.visits.len() {
                return Err(format!(
                    "persisted history item {} count is below its visits",
                    item.id
                ));
            }
            let typed_stored = item
                .visits
                .iter()
                .filter(|v| v.transition == TransitionType::Typed)
                .count();
            if (item.typed_count as usize) < typed_stored {
                return Err(format!(
                    "persisted history item {} typed count is below its typed visits",
                    item.id
                ));
            }
        }
        let mut history = ExtensionHistory {
            items,
            next_item_id,
            next_visit_id,
            url_index: HashMap::new(),
            removed_seqs: Vec::new(),
            next_seq: 0,
            visit_ids: HashSet::new(),
            referrers: HashMap::new(),
            total_visits: 0,
        };
        history.rebuild_index();
        Ok(history)
    }
}

fn parse_u64(raw: Option<&str>, what: &str) -> Result<u64, String> {
    raw.and_then(|r| r.parse().ok())
        .ok_or_else(|| format!("persisted history {what} is malformed"))
}

fn parse_u32(raw: &str, what: &str) -> Result<u32, String> {
    raw.parse()
        .map_err(|_| format!("persisted history {what} is malformed"))
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape(value: &str) -> Result<String, String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            _ => return Err("persisted history field has a bad escape".into()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000_000;

    fn query(text: &str) -> HistorySearchQuery {
        HistorySearchQuery {
            text: text.into(),
            start_time_ms: 0,
            end_time_ms: u64::MAX.min(MAX_VISIT_TIME_MS),
            max_results: 100,
        }
    }

    #[test]
    fn record_search_and_visits_round_trip() {
        let mut h = ExtensionHistory::new();
        let first = h
            .record_visit(
                "https://Example.com/rust",
                "Rust Async",
                TransitionType::Typed,
                None,
                false,
                T0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(first.item.url, "https://example.com/rust");
        assert_eq!(first.item.visit_count, 1);
        assert_eq!(first.item.typed_count, 1);
        assert_eq!(first.visit.referring_visit_id, "0");
        assert!(first.visit.is_local);
        let second = h
            .record_visit(
                "https://example.com/rust",
                "",
                TransitionType::Link,
                Some(&first.visit.visit_id),
                false,
                T0 + 1_000,
            )
            .unwrap()
            .unwrap();
        assert_eq!(second.item.id, first.item.id);
        assert_eq!(second.item.title, "Rust Async");
        assert_eq!(second.item.visit_count, 2);
        assert_eq!(second.item.typed_count, 1);
        assert_eq!(second.item.last_visit_time_ms, Some(T0 + 1_000));
        h.add_url("https://rust-lang.org/", T0 + 2_000).unwrap();

        // Token-AND across title and URL, most recent first.
        let hits = h.search(&query("rust async")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://example.com/rust");
        let all = h.search(&query("")).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].url, "https://rust-lang.org/");
        // Window excludes items with no visit inside it.
        let mut windowed = query("");
        windowed.start_time_ms = T0 + 1_500;
        assert_eq!(h.search(&windowed).unwrap().len(), 1);
        // maxResults caps; zero is an empty result, not an error.
        let mut capped = query("");
        capped.max_results = 1;
        assert_eq!(h.search(&capped).unwrap().len(), 1);
        capped.max_results = 0;
        assert!(h.search(&capped).unwrap().is_empty());

        let visits = h.get_visits("https://EXAMPLE.com/rust").unwrap();
        assert_eq!(visits.len(), 2);
        assert_eq!(visits[0].transition, TransitionType::Typed);
        assert_eq!(visits[1].referring_visit_id, visits[0].visit_id);
        assert!(h
            .get_visits("https://unvisited.example/")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn hostile_and_incognito_visits_never_record() {
        let mut h = ExtensionHistory::new();
        for url in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "crabby://history",
            "https://user:pass@example.com/",
            "",
            "not a url",
        ] {
            // The credential spelling canonicalizes (credentials
            // stripped) rather than refusing; the rest refuse.
            let result = h.add_url(url, T0);
            if url.contains("user:pass") {
                let out = result.unwrap();
                assert_eq!(out.item.url, "https://example.com/");
                assert!(!out.item.url.contains("pass"));
            } else {
                assert!(result.is_err(), "{url} must refuse");
            }
        }
        assert_eq!(h.item_count(), 1);
        let incognito = h
            .record_visit(
                "https://secret.example/",
                "Secret",
                TransitionType::Typed,
                None,
                true,
                T0,
            )
            .unwrap();
        assert!(incognito.is_none());
        assert!(h.search(&query("secret")).unwrap().is_empty());
        // Dangling referrer refuses whole.
        assert!(h
            .record_visit(
                "https://example.com/",
                "",
                TransitionType::Link,
                Some("999"),
                false,
                T0,
            )
            .is_err());
        assert!(h
            .record_visit(
                "https://example.com/",
                "",
                TransitionType::Link,
                Some("bogus"),
                false,
                T0,
            )
            .is_err());
        assert_eq!(h.visit_count(), 1);
    }

    #[test]
    fn delete_url_range_and_all() {
        let mut h = ExtensionHistory::new();
        h.record_visit(
            "https://a.example/",
            "A",
            TransitionType::Typed,
            None,
            false,
            T0,
        )
        .unwrap();
        h.record_visit(
            "https://a.example/",
            "A",
            TransitionType::Link,
            None,
            false,
            T0 + 10_000,
        )
        .unwrap();
        h.add_url("https://b.example/", T0 + 5_000).unwrap();

        // Partial range: item stays, counts decrement, no
        // removal record for it; b leaves entirely.
        let out = h.delete_range(T0 + 4_000, T0 + 6_000).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert_eq!(out.removed.unwrap().urls, vec!["https://b.example/"]);
        let out = h.delete_range(T0, T0).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert!(out.removed.is_none());
        let hits = h.search(&query("")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].visit_count, 1);
        assert_eq!(hits[0].typed_count, 0);

        assert!(h.delete_range(T0 + 1, T0).is_err());
        let removed = h.delete_url("https://A.example/").unwrap().unwrap();
        assert_eq!(removed.urls, vec!["https://a.example/"]);
        assert!(!removed.all_history);
        assert!(h.delete_url("https://a.example/").unwrap().is_none());

        h.add_url("https://c.example/", T0).unwrap();
        let removed = h.delete_all();
        assert!(removed.all_history);
        assert!(removed.urls.is_empty());
        assert_eq!(h.item_count(), 0);
    }

    #[test]
    fn seed_from_library_preserves_counts() {
        let mut library = History::new();
        library.record("https://a.example/", "A", 1_700_000_000);
        library.record("https://a.example/", "A", 1_700_000_100);
        library.record("https://b.example/", "B", 1_700_000_200);
        let mut h = ExtensionHistory::new();
        assert_eq!(h.seed_from_library(&library), 2);
        // Re-seeding is a no-op for known URLs.
        assert_eq!(h.seed_from_library(&library), 0);
        let hits = h.search(&query("")).unwrap();
        assert_eq!(hits[0].url, "https://b.example/");
        assert_eq!(hits[1].visit_count, 2);
        assert_eq!(hits[1].last_visit_time_ms, Some(1_700_000_100_000));
        assert_eq!(h.get_visits("https://a.example/").unwrap().len(), 1);
    }

    #[test]
    fn persistence_round_trip_and_hostile_refusal() {
        let mut h = ExtensionHistory::new();
        let first = h
            .record_visit(
                "https://a.example/x?q=1",
                "Title\twith\\escapes",
                TransitionType::Typed,
                None,
                false,
                T0,
            )
            .unwrap()
            .unwrap();
        h.record_visit(
            "https://b.example/",
            "B",
            TransitionType::FormSubmit,
            Some(&first.visit.visit_id),
            false,
            T0 + 1,
        )
        .unwrap();
        let text = h.serialize();
        let loaded = ExtensionHistory::deserialize(&text).unwrap();
        assert_eq!(loaded, h);
        // IDs continue past the loaded counters.
        let mut loaded = loaded;
        let next = loaded.add_url("https://c.example/", T0 + 2).unwrap();
        assert_eq!(next.item.id, "3");
        assert_eq!(next.visit.visit_id, "3");

        for hostile in [
            text.replacen("typed", "bogus_transition", 1),
            text.replacen("https://a.example/x?q=1", "javascript:alert(1)", 1),
            text.replacen("item\t1\t1\t1", "item\t1\t1\t2", 1),
            text.replacen("visit\t2\t2", "visit\t2\t99", 1),
            text.replacen("\t0\ttyped", "\t77\ttyped", 1),
            format!("{text}item\t1\t1\t0\thttps://dup.example/\tDup\n"),
            text.replacen("# crabby-extension-history v1", "# other v9", 1),
            text[..text.len() - 5].to_string(),
        ] {
            assert!(
                ExtensionHistory::deserialize(&hostile).is_err(),
                "hostile state must refuse whole: {hostile}"
            );
        }
        // Mutation fuzz: truncations and byte flips never panic.
        for cut in (0..text.len()).step_by(7) {
            let _ = ExtensionHistory::deserialize(&text[..cut]);
        }
        let mut bytes = text.clone().into_bytes();
        for i in (0..bytes.len()).step_by(11) {
            bytes[i] ^= 0xff;
            let _ = ExtensionHistory::deserialize(&String::from_utf8_lossy(&bytes));
            bytes[i] ^= 0xff;
        }
    }

    #[test]
    fn transition_labels_round_trip() {
        for transition in [
            TransitionType::Link,
            TransitionType::Typed,
            TransitionType::AutoBookmark,
            TransitionType::AutoSubframe,
            TransitionType::ManualSubframe,
            TransitionType::Generated,
            TransitionType::AutoToplevel,
            TransitionType::FormSubmit,
            TransitionType::Reload,
            TransitionType::Keyword,
            TransitionType::KeywordGenerated,
        ] {
            assert_eq!(TransitionType::parse(transition.label()), Some(transition));
        }
        assert_eq!(TransitionType::parse("LINK"), None);
    }
    #[test]
    fn chief1111_index_churn_roundtrip_equivalence() {
        // After any churn, a serialize/deserialize round
        // trip (which rebuilds every index canonically)
        // must behave identically to the churned store:
        // same search/getVisits answers and same outcomes
        // for the next mutations. Divergence means an
        // index fell out of sync.
        let mut h = ExtensionHistory::new();
        // Referrers chain within one URL only, and the
        // range deletion below takes the newest visits.
        // Deleting a visit another visit refers to clears
        // the survivor's referring ID (the invariant the
        // round trip below relies on).
        let mut last_visit: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for i in 0..120u64 {
            let url = format!("https://example.com/p{}", i % 17);
            let outcome = h
                .record_visit(
                    &url,
                    &format!("Page {}", i % 17),
                    if i % 3 == 0 {
                        TransitionType::Typed
                    } else {
                        TransitionType::Link
                    },
                    last_visit.get(&url).map(String::as_str),
                    false,
                    T0 + i * 1_000,
                )
                .unwrap()
                .unwrap();
            last_visit.insert(url, outcome.visit.visit_id);
            if i % 29 == 28 {
                let gone = format!("https://example.com/p{}", i % 17);
                h.delete_url(&gone).unwrap();
                last_visit.remove(&gone);
            }
        }
        h.delete_range(T0 + 110_000, T0 + 119_000).unwrap();
        let mut library = History::new();
        for i in 0..30u64 {
            library.record(
                &format!("https://seed.example/{i}"),
                "Seed",
                1_700_000_000 + i,
            );
        }
        assert_eq!(h.seed_from_library(&library), 30);
        assert_eq!(h.seed_from_library(&library), 0, "re-seed adds nothing");

        let mut loaded = ExtensionHistory::deserialize(&h.serialize()).unwrap();
        assert_eq!(loaded, h);
        assert_eq!(loaded.visit_count(), h.visit_count());
        assert_eq!(loaded.item_count(), h.item_count());
        assert_eq!(
            loaded.search(&query("page")).unwrap(),
            h.search(&query("page")).unwrap()
        );
        for i in 0..17 {
            let url = format!("https://example.com/p{i}");
            assert_eq!(
                loaded.get_visits(&url).unwrap(),
                h.get_visits(&url).unwrap()
            );
        }
        // Same next mutations, same outcomes.
        let a = h
            .record_visit(
                "https://example.com/p3",
                "Again",
                TransitionType::Typed,
                None,
                false,
                T0 + 999_000,
            )
            .unwrap();
        let b = loaded
            .record_visit(
                "https://example.com/p3",
                "Again",
                TransitionType::Typed,
                None,
                false,
                T0 + 999_000,
            )
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            h.delete_url("https://example.com/p4").unwrap(),
            loaded.delete_url("https://example.com/p4").unwrap()
        );
        assert_eq!(
            h.delete_range(T0, T0 + 50_000).unwrap(),
            loaded.delete_range(T0, T0 + 50_000).unwrap()
        );
        assert_eq!(loaded, h);
        assert_eq!(loaded.serialize(), h.serialize());
    }

    #[test]
    fn chief1111_delete_range_recomputes_last_visit() {
        let mut h = ExtensionHistory::new();
        for (i, t) in [T0, T0 + 1_000, T0 + 2_000].iter().enumerate() {
            h.record_visit(
                "https://example.com/a",
                "A",
                TransitionType::Link,
                None,
                false,
                *t,
            )
            .unwrap();
            let _ = i;
        }
        let outcome = h.delete_range(T0 + 2_000, T0 + 2_000).unwrap();
        assert_eq!(outcome.visits_removed, 1);
        let hits = h.search(&query("example")).unwrap();
        assert_eq!(hits[0].last_visit_time_ms, Some(T0 + 1_000));
        assert_eq!(hits[0].visit_count, 2);
        assert_eq!(h.visit_count(), 2);
        // The deleted visit ID no longer validates as a
        // referrer; a surviving one does.
        let visits = h.get_visits("https://example.com/a").unwrap();
        assert!(h
            .record_visit(
                "https://example.com/b",
                "B",
                TransitionType::Link,
                Some(&visits[0].visit_id),
                false,
                T0 + 3_000,
            )
            .is_ok());
        assert!(h
            .record_visit(
                "https://example.com/c",
                "C",
                TransitionType::Link,
                Some("3"),
                false,
                T0 + 4_000,
            )
            .is_err());
    }

    #[test]
    fn chief1111_cap_enforcement_batch_prune_and_item_eviction() {
        // Bulk seed landing 1,000 visits over the visit cap:
        // pruning takes the oldest visits first, stops at
        // one remaining visit per item, and decrements
        // counts (typed included) per pruned visit.
        let items = 200usize;
        let visits_per_item = 480usize;
        let mut text = String::from("# crabby-extension-history v1\n");
        text.push_str(&format!(
            "next\t{}\t{}\n",
            items + 1,
            items * visits_per_item + 1
        ));
        for i in 0..items {
            text.push_str(&format!(
                "item\t{}\t{visits_per_item}\t48\thttps://example.com/i{i}\tItem {i}\n",
                i + 1
            ));
        }
        let mut visit_id = 0u64;
        for i in 0..items {
            for v in 0..visits_per_item {
                visit_id += 1;
                let transition = if v % 10 == 0 { "typed" } else { "link" };
                text.push_str(&format!(
                    "visit\t{visit_id}\t{}\t{}\t0\t{transition}\n",
                    i + 1,
                    T0 + visit_id
                ));
            }
        }
        let mut h = ExtensionHistory::deserialize(&text).unwrap();
        assert_eq!(h.visit_count(), 96_000);
        let mut library = History::new();
        let seed_entries: Vec<crate::library::HistoryEntry> = (0..5_000)
            .map(|i| crate::library::HistoryEntry {
                url: format!("https://seed.example/{i}"),
                title: "Seed".into(),
                last_visited: 1_800_000_000 + i as u64,
                visit_count: 1,
            })
            .collect();
        library.restore(seed_entries);
        assert_eq!(h.seed_from_library(&library), 5_000);
        assert_eq!(h.item_count(), 5_200);
        assert_eq!(h.visit_count(), MAX_HISTORY_VISITS);
        // Oldest 1,000 visits pruned: item 0 and item 1
        // down to their last visit (479 pruned each), item
        // 2 loses 42, the rest are untouched.
        assert_eq!(h.get_visits("https://example.com/i0").unwrap().len(), 1);
        assert_eq!(h.get_visits("https://example.com/i1").unwrap().len(), 1);
        assert_eq!(h.get_visits("https://example.com/i2").unwrap().len(), 438);
        assert_eq!(h.get_visits("https://example.com/i3").unwrap().len(), 480);
        let hits = h.search(&query("i0")).unwrap();
        let item0 = hits.iter().find(|x| x.url.ends_with("/i0")).unwrap();
        assert_eq!(item0.visit_count, 1);
        assert_eq!(item0.typed_count, 0);
        assert_eq!(item0.last_visit_time_ms, Some(T0 + 480));

        // Item cap: one record past 10,000 items evicts the
        // least-recently-visited item and reports it.
        let mut text = String::from("# crabby-extension-history v1\n");
        text.push_str(&format!(
            "next\t{}\t{}\n",
            MAX_HISTORY_ITEMS + 1,
            MAX_HISTORY_ITEMS + 1
        ));
        for i in 0..MAX_HISTORY_ITEMS {
            text.push_str(&format!(
                "item\t{}\t1\t0\thttps://example.com/j{i}\tJ{i}\n",
                i + 1
            ));
        }
        for i in 0..MAX_HISTORY_ITEMS {
            text.push_str(&format!(
                "visit\t{}\t{}\t{}\t0\tlink\n",
                i + 1,
                i + 1,
                T0 + i as u64
            ));
        }
        let mut h = ExtensionHistory::deserialize(&text).unwrap();
        let outcome = h
            .record_visit(
                "https://example.com/new",
                "New",
                TransitionType::Typed,
                None,
                false,
                T0 + 999_999,
            )
            .unwrap()
            .unwrap();
        assert_eq!(h.item_count(), MAX_HISTORY_ITEMS);
        assert_eq!(h.visit_count(), MAX_HISTORY_ITEMS);
        let evicted = outcome.evicted.expect("eviction reported");
        assert_eq!(evicted.urls, vec!["https://example.com/j0".to_string()]);
        assert!(h.get_visits("https://example.com/j0").unwrap().is_empty());
        assert_eq!(h.get_visits("https://example.com/j1").unwrap().len(), 1);
    }

    fn round_trip(h: &ExtensionHistory) {
        // The invariant every deletion path must keep:
        // serialize/deserialize (which refuses dangling
        // referring IDs whole) accepts the state and
        // reproduces it exactly.
        let loaded = ExtensionHistory::deserialize(&h.serialize()).unwrap();
        assert_eq!(&loaded, h);
        assert_eq!(loaded.serialize(), h.serialize());
    }

    #[test]
    fn chief1141_delete_url_clears_dangling_referrers() {
        // Chain A <- B <- C across three items.
        let mut h = ExtensionHistory::new();
        let a = h.add_url("https://a.example/", T0).unwrap();
        let b = h
            .record_visit(
                "https://b.example/",
                "B",
                TransitionType::Link,
                Some(&a.visit.visit_id),
                false,
                T0 + 1_000,
            )
            .unwrap()
            .unwrap();
        let c = h
            .record_visit(
                "https://c.example/",
                "C",
                TransitionType::Link,
                Some(&b.visit.visit_id),
                false,
                T0 + 2_000,
            )
            .unwrap()
            .unwrap();
        // Deleting A clears B's referring ID; C still
        // names B, which survives.
        h.delete_url("https://a.example/").unwrap();
        let b_visits = h.get_visits("https://b.example/").unwrap();
        assert_eq!(b_visits[0].referring_visit_id, "0");
        let c_visits = h.get_visits("https://c.example/").unwrap();
        assert_eq!(c_visits[0].referring_visit_id, b.visit.visit_id);
        round_trip(&h);
        // Deleting B then clears C's.
        h.delete_url("https://b.example/").unwrap();
        let c_visits = h.get_visits("https://c.example/").unwrap();
        assert_eq!(c_visits[0].visit_id, c.visit.visit_id);
        assert_eq!(c_visits[0].referring_visit_id, "0");
        round_trip(&h);
    }

    #[test]
    fn chief1141_delete_range_clears_dangling_referrers() {
        // Cross-item: B refers to A; the range takes only
        // A's visit, so A leaves and B's edge clears.
        let mut h = ExtensionHistory::new();
        let a = h.add_url("https://a.example/", T0).unwrap();
        h.record_visit(
            "https://b.example/",
            "B",
            TransitionType::Link,
            Some(&a.visit.visit_id),
            false,
            T0 + 10_000,
        )
        .unwrap();
        let out = h.delete_range(T0, T0).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert_eq!(out.removed.unwrap().urls, vec!["https://a.example/"]);
        let b_visits = h.get_visits("https://b.example/").unwrap();
        assert_eq!(b_visits[0].referring_visit_id, "0");
        round_trip(&h);

        // Same-item partial: x1 <- x2 <- x3 on one URL;
        // the range takes only x2, x3's edge clears and
        // x1 is untouched.
        let mut h = ExtensionHistory::new();
        let x1 = h.add_url("https://x.example/", T0).unwrap();
        let x2 = h
            .record_visit(
                "https://x.example/",
                "X",
                TransitionType::Link,
                Some(&x1.visit.visit_id),
                false,
                T0 + 1_000,
            )
            .unwrap()
            .unwrap();
        h.record_visit(
            "https://x.example/",
            "X",
            TransitionType::Link,
            Some(&x2.visit.visit_id),
            false,
            T0 + 2_000,
        )
        .unwrap();
        let out = h.delete_range(T0 + 1_000, T0 + 1_000).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert!(out.removed.is_none());
        let visits = h.get_visits("https://x.example/").unwrap();
        assert_eq!(visits.len(), 2);
        assert_eq!(visits[0].visit_id, x1.visit.visit_id);
        assert_eq!(visits[1].referring_visit_id, "0");
        round_trip(&h);
    }

    #[test]
    fn chief1141_cap_pruning_clears_referrers_and_outcome() {
        // At the visit cap: item A holds one visit, item B
        // the rest. B's oldest visit (id 2) is named as
        // referrer by B's next visit (id 3). One more
        // recorded visit to B, also naming id 2, prunes
        // id 2 (oldest prunable); both edges clear and the
        // reported outcome names no missing visit.
        let b_visits = MAX_HISTORY_VISITS - 1;
        let mut text = String::from("# crabby-extension-history v1\n");
        text.push_str(&format!("next\t3\t{}\n", MAX_HISTORY_VISITS + 1));
        text.push_str("item\t1\t1\t0\thttps://a.example/\tA\n");
        text.push_str(&format!("item\t2\t{b_visits}\t0\thttps://b.example/\tB\n"));
        text.push_str(&format!("visit\t1\t1\t{T0}\t0\tlink\n"));
        for id in 2..=MAX_HISTORY_VISITS as u64 {
            let referring = if id == 3 { 2 } else { 0 };
            text.push_str(&format!("visit\t{id}\t2\t{}\t{referring}\tlink\n", T0 + id));
        }
        let mut h = ExtensionHistory::deserialize(&text).unwrap();
        assert_eq!(h.visit_count(), MAX_HISTORY_VISITS);
        let outcome = h
            .record_visit(
                "https://b.example/",
                "B",
                TransitionType::Link,
                Some("2"),
                false,
                T0 + 200_000,
            )
            .unwrap()
            .unwrap();
        assert!(outcome.evicted.is_none());
        assert_eq!(outcome.visit.referring_visit_id, "0");
        assert_eq!(h.visit_count(), MAX_HISTORY_VISITS);
        let visits = h.get_visits("https://b.example/").unwrap();
        assert_eq!(visits[0].visit_id, "3");
        assert_eq!(visits[0].referring_visit_id, "0");
        round_trip(&h);
    }

    #[test]
    fn chief1141_item_cap_eviction_clears_referrers_and_outcome() {
        // At the item cap, item 2's visit names item 1's
        // (the least-recently-visited). Recording a new
        // item naming that same visit evicts item 1; the
        // survivor's edge and the outcome both clear.
        let mut text = String::from("# crabby-extension-history v1\n");
        text.push_str(&format!(
            "next\t{}\t{}\n",
            MAX_HISTORY_ITEMS + 1,
            MAX_HISTORY_ITEMS + 1
        ));
        for i in 0..MAX_HISTORY_ITEMS {
            text.push_str(&format!(
                "item\t{}\t1\t0\thttps://example.com/j{i}\tJ{i}\n",
                i + 1
            ));
        }
        for i in 0..MAX_HISTORY_ITEMS {
            let referring = if i == 1 { 1 } else { 0 };
            text.push_str(&format!(
                "visit\t{}\t{}\t{}\t{referring}\tlink\n",
                i + 1,
                i + 1,
                T0 + i as u64
            ));
        }
        let mut h = ExtensionHistory::deserialize(&text).unwrap();
        let outcome = h
            .record_visit(
                "https://example.com/new",
                "New",
                TransitionType::Link,
                Some("1"),
                false,
                T0 + 999_999,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            outcome.evicted.expect("eviction reported").urls,
            vec!["https://example.com/j0".to_string()]
        );
        assert_eq!(outcome.visit.referring_visit_id, "0");
        let j1 = h.get_visits("https://example.com/j1").unwrap();
        assert_eq!(j1[0].referring_visit_id, "0");
        round_trip(&h);
    }

    #[test]
    fn chief1141_search_window_edges_and_top_n_ties() {
        let mut h = ExtensionHistory::new();
        // Straddling item: visits before and after the
        // window below, none inside it.
        h.add_url("https://straddle.example/", T0).unwrap();
        h.add_url("https://straddle.example/", T0 + 10_000).unwrap();
        h.add_url("https://inside.example/", T0 + 5_500).unwrap();
        h.add_url("https://before.example/", T0 + 1_000).unwrap();

        let mut windowed = query("");
        windowed.start_time_ms = T0 + 5_000;
        windowed.end_time_ms = T0 + 6_000;
        let hits = h.search(&windowed).unwrap();
        assert_eq!(hits.len(), 1, "straddling item has no visit inside");
        assert_eq!(hits[0].url, "https://inside.example/");

        // Window covering only the straddler's early visit
        // (last visit after the window end) still hits.
        windowed.start_time_ms = T0;
        windowed.end_time_ms = T0;
        let hits = h.search(&windowed).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://straddle.example/");

        // Inclusive edges: last visit exactly at start and
        // exactly at end both count; last before start
        // does not.
        windowed.start_time_ms = T0 + 5_500;
        windowed.end_time_ms = T0 + 5_500;
        let hits = h.search(&windowed).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://inside.example/");
        windowed.start_time_ms = T0 + 1_001;
        windowed.end_time_ms = T0 + 4_999;
        assert!(h.search(&windowed).unwrap().is_empty());

        // Top-N selection keeps the ordering exact: ties
        // on last-visit time break by higher item ID, and
        // a newer low-ID item outranks older high-ID ones.
        let mut h = ExtensionHistory::new();
        for i in 0..5 {
            h.add_url(&format!("https://tie.example/{i}"), T0).unwrap();
        }
        let mut capped = query("");
        capped.max_results = 2;
        let hits = h.search(&capped).unwrap();
        assert_eq!(
            hits.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            vec!["5", "4"]
        );
        h.add_url("https://tie.example/0", T0 + 1_000).unwrap();
        capped.max_results = 3;
        let hits = h.search(&capped).unwrap();
        assert_eq!(
            hits.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            vec!["1", "5", "4"]
        );
        // Cap above the hit count returns everything,
        // still ordered.
        capped.max_results = 100;
        let hits = h.search(&capped).unwrap();
        assert_eq!(
            hits.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            vec!["1", "5", "4", "3", "2"]
        );
    }

    #[test]
    fn chief1211_get_visits_sorted_fast_path_and_unsorted_fallback() {
        // Monotonic recording (the normal case, large N):
        // visits come back oldest-first, visit IDs in
        // recording order, equal times tied by visit ID.
        let mut h = ExtensionHistory::new();
        for i in 0..10_000u64 {
            h.add_url("https://example.com/hot", T0 + i / 2).unwrap();
        }
        let visits = h.get_visits("https://example.com/hot").unwrap();
        assert_eq!(visits.len(), 10_000);
        for (i, v) in visits.iter().enumerate() {
            assert_eq!(v.visit_id, (i + 1).to_string());
            assert_eq!(v.visit_time_ms, Some(T0 + i as u64 / 2));
        }

        // A backwards clock leaves the stored list
        // unsorted; get_visits must still return the
        // (time, visit ID) ordering, not recording order.
        let mut h = ExtensionHistory::new();
        h.add_url("https://example.com/a", T0 + 3_000).unwrap();
        h.add_url("https://example.com/a", T0 + 1_000).unwrap();
        h.add_url("https://example.com/a", T0 + 1_000).unwrap();
        h.add_url("https://example.com/a", T0 + 2_000).unwrap();
        let visits = h.get_visits("https://example.com/a").unwrap();
        assert_eq!(
            visits
                .iter()
                .map(|v| (v.visit_time_ms, v.visit_id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (Some(T0 + 1_000), "2"),
                (Some(T0 + 1_000), "3"),
                (Some(T0 + 2_000), "4"),
                (Some(T0 + 3_000), "1"),
            ]
        );
        // Unvisited and invalid URLs keep their old
        // answers on both paths.
        assert!(h
            .get_visits("https://unvisited.example/")
            .unwrap()
            .is_empty());
        assert!(h.get_visits("javascript:alert(1)").is_err());
    }
}
