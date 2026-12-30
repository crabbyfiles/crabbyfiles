//! History, bookmarks and downloads models.
//!
//! All three are plain data with search/prune/transition rules —
//! the shell renders them as internal pages. Timestamps are Unix
//! seconds supplied by the caller so the models stay testable.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Bounds so a hostile page, import file, agent call or corrupt
/// profile cannot grow the library (and the profile file on
/// disk) without limit. Titles/folders are display text, URLs
/// are capped well above any real address.
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_TITLE_CHARS: usize = 512;
pub const MAX_BOOKMARKS: usize = 10_000;
pub const MAX_DOWNLOADS: usize = 1_000;

/// Strip control/bidi-format characters (title spoofing, profile
/// line injection) and cap length on a char boundary.
pub fn clean_display_text(text: &str, max_chars: usize) -> String {
    // ZWJ/ZWNJ are kept (emoji sequences, Persian/Arabic
    // orthography); the invisible format characters around
    // them are spoofing surface and go.
    // One pass, one allocation. This runs per row on bulk
    // paths (profile restore, bookmark/history import), so
    // the old collect-then-trim-then-collect-then-copy
    // spelling paid three allocations and three scans per
    // title. Semantics are the old ones exactly: drop the
    // filtered characters, trim, cap at `max_chars` chars,
    // trim the end again. Trimming before capping keeps
    // leading padding from eating the whole budget.
    // Trailing whitespace within the cap is truncated back
    // off at the end, which is what trim_end after the
    // cap did.
    let mut out = String::new();
    let mut end = 0usize; // byte len of `out` past its last non-ws char
    let mut kept = 0usize; // chars taken so far, whitespace included
    for c in text.chars().filter(|c| {
        !c.is_control()
            && !matches!(
                c,
                '\u{ad}'
                    | '\u{61c}'
                    | '\u{180e}'
                    | '\u{200b}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
    }) {
        if kept >= max_chars {
            break;
        }
        if c.is_whitespace() && out.is_empty() {
            continue;
        }
        out.push(c);
        kept += 1;
        if !c.is_whitespace() {
            end = out.len();
        }
    }
    out.truncate(end);
    out
}

/// A URL safe to store in history/bookmarks/downloads: http,
/// https or file (plus crabby:// for bookmarks), normalized
/// through the URL parser so userinfo credentials never persist
/// and hostile spellings canonicalize. `data:`/`javascript:`
/// and friends are refused: a stored script/data URL is a
/// click-to-run payload and leaks its whole body into history.
pub fn storable_url(url: &str, allow_internal: bool) -> Option<String> {
    let cleaned = crate::url::preprocess_url_input(url);
    if cleaned.is_empty() || cleaned.len() > MAX_URL_BYTES {
        return None;
    }
    if allow_internal && cleaned.to_ascii_lowercase().starts_with("crabby://") {
        let name = cleaned[9..].split(['/', '?', '#']).next().unwrap_or("");
        return crate::url::InternalPage::from_name(&name.to_ascii_lowercase())
            .map(|page| page.url().to_string());
    }
    let parsed = crate::url::parse_absolute(&cleaned)?;
    if matches!(parsed.scheme.as_str(), "http" | "https" | "file") {
        Some(parsed.display())
    } else {
        None
    }
}

/// Bounds on a manager/agent search query. The token count
/// was already capped at 16; the scan and each token were
/// not, so one huge whitespace-free token (or megabytes of
/// leading whitespace) was lowercased/copied whole and then
/// substring-scanned against every field of every row.
pub(crate) const MAX_QUERY_TOKENS: usize = 16;
pub(crate) const MAX_QUERY_TOKEN_CHARS: usize = 1_024;
pub(crate) const MAX_QUERY_SCAN_BYTES: usize = 8_192;

/// The prefix of `query` a search may look at: at most
/// [`MAX_QUERY_SCAN_BYTES`] bytes, cut on a char boundary.
/// Queries inside the bound (every typed manager query and
/// the extension-history subset, capped at 1,024 chars) are
/// seen whole, exactly as before.
pub(crate) fn bounded_query_prefix(query: &str) -> &str {
    if query.len() <= MAX_QUERY_SCAN_BYTES {
        return query;
    }
    let mut end = MAX_QUERY_SCAN_BYTES;
    while !query.is_char_boundary(end) {
        end -= 1;
    }
    &query[..end]
}

/// Split a manager/agent search query into lowercase tokens.
/// Search is token-AND across fields (every token must appear
/// somewhere in title/URL/folder/tags/note), so "rust async"
/// finds a page titled "Async" on rust-lang.org. At most
/// [`MAX_QUERY_TOKENS`] tokens are kept, each truncated to
/// [`MAX_QUERY_TOKEN_CHARS`] chars before lowercasing, and
/// only the first [`MAX_QUERY_SCAN_BYTES`] bytes of the
/// query are scanned, so a hostile query cannot make search
/// quadratic or allocate without limit. Inside those bounds
/// the tokens are exactly the old ones.
pub(crate) fn query_tokens(query: &str) -> Vec<String> {
    bounded_query_prefix(query)
        .split_whitespace()
        .take(MAX_QUERY_TOKENS)
        .map(|t| {
            t.chars()
                .take(MAX_QUERY_TOKEN_CHARS)
                .collect::<String>()
                .to_lowercase()
        })
        .collect()
}

/// [`query_tokens`] with ASCII-only lowercasing, for the
/// permissions manager, whose haystack (origin/kind/
/// decision) has always been ASCII-lowercased: a non-ASCII
/// token must stay unfolded there or it would start
/// matching origins it never matched before. Same bounds.
pub(crate) fn query_tokens_ascii(query: &str) -> Vec<String> {
    bounded_query_prefix(query)
        .split_whitespace()
        .take(MAX_QUERY_TOKENS)
        .map(|t| {
            t.chars()
                .take(MAX_QUERY_TOKEN_CHARS)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .collect()
}

/// One bounded pass over a collection search: count every
/// match, but only collect the `offset..offset + limit`
/// window. Manager pages show at most a dozen rows yet
/// display the total match count, and previously collected
/// (then string-cloned) every match on every frame to do
/// it. `count_all == false` stops scanning once the window
/// is full -- the agent surfaces, which return at most
/// `MAX_RESULTS` rows and never report a total -- and the
/// returned count is then only the matches seen so far,
/// so callers in that mode must not present it as a total.
/// Window contents and (in count-all mode) the total are
/// exactly `search(..)` sliced and measured.
pub(crate) fn search_window<'a, T>(
    items: impl IntoIterator<Item = &'a T>,
    mut matches: impl FnMut(&T) -> bool,
    offset: usize,
    limit: usize,
    count_all: bool,
) -> (usize, Vec<&'a T>) {
    let mut total = 0usize;
    let mut window = Vec::with_capacity(limit.min(256));
    for item in items {
        if !count_all && window.len() >= limit {
            break;
        }
        if matches(item) {
            if total >= offset && window.len() < limit {
                window.push(item);
            }
            total += 1;
        }
    }
    (total, window)
}

/// ASCII case-insensitive substring search for an
/// already-lowercased ASCII `token` in an ASCII `field`,
/// without allocating. A field with no uppercase (stored
/// URLs, most filenames) defers to `str::contains`, whose
/// Two-Way search is linear even on crafted repeats; the
/// window scan is only used for short tokens, where its
/// constant factor is bounded by the token length, and a
/// long token against a mixed-case field pays one
/// lowercase copy instead of a quadratic window scan.
pub(crate) fn contains_ascii_ci(field: &str, token: &str) -> bool {
    debug_assert!(field.is_ascii() && token.is_ascii());
    if token.is_empty() {
        return true;
    }
    if token.len() > field.len() || token.bytes().any(|b| b.is_ascii_uppercase()) {
        // A lowercased field never contains an uppercase
        // ASCII byte, so such a token cannot match.
        return false;
    }
    if !field.bytes().any(|b| b.is_ascii_uppercase()) {
        return field.contains(token);
    }
    if token.len() <= 32 {
        field
            .as_bytes()
            .windows(token.len())
            .any(|w| w.eq_ignore_ascii_case(token.as_bytes()))
    } else {
        field.to_ascii_lowercase().contains(token)
    }
}

pub(crate) fn matches_tokens<'a>(
    fields: impl IntoIterator<Item = &'a str>,
    tokens: &[String],
) -> bool {
    if tokens.is_empty() {
        return true;
    }
    // Token-AND across fields, exactly as before (every
    // token must appear in some field's Unicode-lowercased
    // text), but fields are visited once, a token already
    // matched is never searched for again, and the scan
    // stops as soon as every token has matched -- the old
    // spelling lowercased and allocated every field of
    // every row up front (title + URL per history/bookmark
    // row, every snapshot paragraph per reading-list row)
    // even when the first field settled the query.
    // `query_tokens` caps at 16 tokens; the mask covers
    // that with room to spare and wider inputs fall back
    // to a matched-flag vector.
    if tokens.len() > 32 {
        let mut matched = vec![false; tokens.len()];
        let mut remaining = tokens.len();
        for field in fields {
            if field.is_ascii() {
                for (i, token) in tokens.iter().enumerate() {
                    if !matched[i] && token.is_ascii() && contains_ascii_ci(field, token) {
                        matched[i] = true;
                        remaining -= 1;
                    }
                }
            } else {
                let lowered = field.to_lowercase();
                for (i, token) in tokens.iter().enumerate() {
                    if !matched[i] && lowered.contains(token.as_str()) {
                        matched[i] = true;
                        remaining -= 1;
                    }
                }
            }
            if remaining == 0 {
                return true;
            }
        }
        return false;
    }
    let full: u32 = if tokens.len() == 32 {
        u32::MAX
    } else {
        (1u32 << tokens.len()) - 1
    };
    let mut matched: u32 = 0;
    for field in fields {
        if field.is_ascii() {
            // A lowercased ASCII field is ASCII, so a
            // non-ASCII token cannot match it.
            for (i, token) in tokens.iter().enumerate() {
                if matched & (1u32 << i) == 0 && token.is_ascii() && contains_ascii_ci(field, token)
                {
                    matched |= 1u32 << i;
                }
            }
        } else {
            // Exact Unicode lowering, final-sigma and all,
            // once per non-ASCII field actually reached.
            let lowered = field.to_lowercase();
            for (i, token) in tokens.iter().enumerate() {
                if matched & (1u32 << i) == 0 && lowered.contains(token.as_str()) {
                    matched |= 1u32 << i;
                }
            }
        }
        if matched == full {
            return true;
        }
    }
    false
}

/// Host of a stored URL for grouping/forgetting, bracket-aware
/// for IPv6 literals; empty for file URLs without a host.
pub(crate) fn stored_host(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or("");
    if let Some(stripped) = rest.strip_prefix('[') {
        return match stripped.find(']') {
            Some(end) => &rest[..end + 2],
            None => rest,
        };
    }
    rest.split(['/', '?', '#', ':']).next().unwrap_or("")
}

// ---------------- history ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub last_visited: u64,
    pub visit_count: u32,
}

#[derive(Clone, Debug, Default)]
pub struct History {
    entries: Vec<HistoryEntry>, // most recent first
    pub max_entries: usize,
    /// URL -> generation, kept in sync by every mutator
    /// below. Without it `record`/`remove` scan the whole
    /// list comparing URL strings on every navigation.
    ///
    /// Generations are assigned consecutively, one per
    /// `record` (a revisit takes a fresh generation, which
    /// is what moves it to the front), never reused between
    /// rebuilds, and `entries` is always in descending
    /// generation order. Storing generations instead of
    /// positions is what makes the index survive the
    /// move-to-front shuffle: no other entry's generation
    /// changes when positions shift. The position of a live
    /// generation is recovered in `position_of_gen`. First
    /// generation wins, matching the old linear `position`
    /// semantics if a duplicate ever existed.
    url_index: HashMap<String, u64>,
    /// Generations removed since the last rebuild, sorted
    /// ascending for binary-search rank queries. Bounded by
    /// compaction in `maybe_compact`: it never holds more
    /// than `entries.len() + 1` entries (or 64, whichever is
    /// larger), so revisit churn cannot grow it without
    /// limit.
    removed_gens: Vec<u64>,
    /// Next generation to assign. Compaction bounds it too:
    /// generations are consumed one per `record`, and every
    /// revisit retires its old generation into
    /// `removed_gens`, so sustained recording triggers a
    /// rebuild (resetting this to `entries.len()`) once
    /// retirements outnumber the live entries.
    next_gen: u64,
}

impl History {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            max_entries: 5_000,
            url_index: HashMap::new(),
            removed_gens: Vec::new(),
            next_gen: 0,
        }
    }

    /// Rebuild the index from `entries`, renumbering
    /// generations to descending positions. Used by the
    /// bulk mutators (`restore`, `forget_host`,
    /// `prune_before`), by the duplicate fallback in
    /// `remove`, and as amortized compaction when retired
    /// generations outnumber live entries. O(n) with a URL
    /// clone per entry, so point mutations must not call it.
    fn rebuild_index(&mut self) {
        self.url_index.clear();
        self.removed_gens.clear();
        let n = self.entries.len() as u64;
        for (index, e) in self.entries.iter().enumerate() {
            self.url_index
                .entry(e.url.clone())
                .or_insert(n - 1 - index as u64);
        }
        self.next_gen = n;
    }

    /// Position in `entries` of a live generation.
    /// Generations were assigned consecutively and
    /// `entries` is descending generation order, so exactly
    /// the live generations above `gen` precede it:
    /// position = generations above - removed above.
    /// O(log r) in removals since the last rebuild.
    fn position_of_gen(&self, gen: u64) -> usize {
        debug_assert!(gen < self.next_gen);
        let removed_at_or_below = self.removed_gens.partition_point(|&r| r <= gen);
        debug_assert!(self.removed_gens.binary_search(&gen).is_err());
        let removed_above = self.removed_gens.len() - removed_at_or_below;
        (self.next_gen - 1 - gen) as usize - removed_above
    }

    fn retire_gen(&mut self, gen: u64) {
        let at = self.removed_gens.partition_point(|&r| r < gen);
        self.removed_gens.insert(at, gen);
    }

    /// Amortized compaction: once retired generations
    /// outnumber live entries, rebuild (O(entries),
    /// generations reset to positions). The rebuild is
    /// charged to the retirements that caused it -- more
    /// retirements than live entries -- so recording stays
    /// amortized O(1) in index work and `removed_gens`
    /// stays bounded under revisit churn.
    fn maybe_compact(&mut self) {
        if self.removed_gens.len() > self.entries.len() && self.removed_gens.len() >= 64 {
            self.rebuild_index();
        }
    }

    /// True when the index cannot cover every entry, i.e. a
    /// duplicate URL exists. Unreachable through the public
    /// API (`record` dedupes, `restore` dedupes), but
    /// `remove` checks it so its old remove-every-duplicate
    /// semantics survive even then, via the
    /// retain-and-rebuild fallback.
    fn has_duplicate_keys(&self) -> bool {
        self.url_index.len() != self.entries.len()
    }

    /// Record a visit. Internal/data/script pages are not
    /// history. Re-visiting a URL bumps its count and moves it
    /// to the front. Credentials in the URL never persist.
    pub fn record(&mut self, url: &str, title: &str, now: u64) {
        let Some(url) = storable_url(url, false) else {
            return;
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        if let Some(&gen) = self.url_index.get(&url) {
            // Move to front in one memmove (no allocation,
            // hashing, or string clones): the entries before
            // it shift down one, the rest keep position.
            // That shift is the unavoidable cost of an
            // order-preserving contiguous `entries` slice;
            // the old code paid it twice (remove + insert)
            // plus a full URL-string scan to find the entry.
            let pos = self.position_of_gen(gen);
            self.entries[..=pos].rotate_right(1);
            let e = &mut self.entries[0];
            e.visit_count = e.visit_count.saturating_add(1);
            e.last_visited = now;
            if !title.is_empty() {
                e.title = title;
            }
            let fresh = self.next_gen;
            self.next_gen += 1;
            self.url_index.insert(url, fresh);
            self.retire_gen(gen);
            self.maybe_compact();
            return;
        }
        let gen = self.next_gen;
        self.next_gen += 1;
        self.url_index.insert(url.clone(), gen);
        self.entries.insert(
            0,
            HistoryEntry {
                title: if title.is_empty() { url.clone() } else { title },
                url,
                last_visited: now,
                visit_count: 1,
            },
        );
        let cap = if self.max_entries == 0 {
            5_000
        } else {
            self.max_entries
        };
        if self.entries.len() > cap {
            // Truncated tail entries retire their generations
            // and leave the index, so a later revisit of a
            // truncated URL records as new, as before.
            let truncated: Vec<HistoryEntry> = self.entries.drain(cap..).collect();
            for e in truncated {
                if let Some(gen) = self.url_index.remove(&e.url) {
                    self.retire_gen(gen);
                }
            }
            self.maybe_compact();
        }
    }

    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Token-AND search over title and URL; empty query
    /// returns everything, most recent first.
    pub fn search(&self, query: &str) -> Vec<&HistoryEntry> {
        self.search_limited(query, usize::MAX)
    }

    /// [`Self::search`] windowed: the total match count
    /// plus only the `offset..offset + limit` matches, so
    /// the history manager clones strings for the rows it
    /// paints, not for all 5,000 matches.
    pub fn search_window(
        &self,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<&HistoryEntry>) {
        let tokens = query_tokens(query);
        search_window(
            &self.entries,
            |e| matches_tokens([e.title.as_str(), e.url.as_str()], &tokens),
            offset,
            limit,
            true,
        )
    }

    /// The first `limit` matches of [`Self::search`],
    /// stopping the scan once they are found (the agent
    /// surface returns at most `MAX_RESULTS` rows).
    pub fn search_limited(&self, query: &str, limit: usize) -> Vec<&HistoryEntry> {
        let tokens = query_tokens(query);
        search_window(
            &self.entries,
            |e| matches_tokens([e.title.as_str(), e.url.as_str()], &tokens),
            0,
            limit,
            false,
        )
        .1
    }

    /// Most-visited first (ties broken by recency) — start-page tiles.
    pub fn top_sites(&self, n: usize) -> Vec<&HistoryEntry> {
        if n == 0 {
            return Vec::new();
        }
        // Position is the final tiebreak, reproducing the
        // old stable sort over the most-recent-first list
        // exactly (equal count and timestamp keeps recency
        // order). With the tiebreak explicit, the top `n`
        // can be selected in O(entries) instead of sorting
        // all 5,000 for a handful of tiles; only the
        // selected prefix is sorted.
        let mut indexed: Vec<(usize, &HistoryEntry)> = self.entries.iter().enumerate().collect();
        let by_rank = |a: &(usize, &HistoryEntry), b: &(usize, &HistoryEntry)| {
            b.1.visit_count
                .cmp(&a.1.visit_count)
                .then(b.1.last_visited.cmp(&a.1.last_visited))
                .then(a.0.cmp(&b.0))
        };
        if n < indexed.len() {
            indexed.select_nth_unstable_by(n, by_rank);
            indexed.truncate(n);
        }
        indexed.sort_by(by_rank);
        indexed.into_iter().map(|(_, e)| e).collect()
    }

    /// Remove one URL. The input is normalized the same way
    /// recording normalized it, so a differently-cased or
    /// credential-bearing spelling of a stored URL still
    /// removes it (the credentials themselves never stored).
    pub fn remove(&mut self, url: &str) -> bool {
        let target = storable_url(url, false).unwrap_or_else(|| url.to_string());
        if self.has_duplicate_keys() {
            // Unreachable via the public API; keep the old
            // remove-every-duplicate semantics verbatim.
            let before = self.entries.len();
            self.entries.retain(|e| e.url != target);
            let removed = self.entries.len() != before;
            if removed {
                self.rebuild_index();
            }
            return removed;
        }
        let Some(&gen) = self.url_index.get(&target) else {
            return false;
        };
        let pos = self.position_of_gen(gen);
        self.entries.remove(pos);
        self.url_index.remove(&target);
        self.retire_gen(gen);
        self.maybe_compact();
        true
    }

    /// Forget every entry from one host (case-insensitive,
    /// port-insensitive; IPv6 literals with or without
    /// brackets). Returns how many entries went. This is the
    /// "forget this site" privacy operation: bookmarks and
    /// the reading list are user-saved and untouched.
    pub fn forget_host(&mut self, host: &str) -> usize {
        // Accept "example.com:8443", "[::1]:8080", a root-dot
        // spelling, and a whole URL: this is a privacy
        // operation, so a spelling the caller plausibly hands
        // over must not silently leave entries behind.
        let host = host.trim();
        let from_url;
        let host = if host.contains("://") {
            from_url = crate::url::parse_absolute(host).map(|u| u.host);
            match &from_url {
                Some(h) => h.as_str(),
                None => return 0,
            }
        } else {
            let authority = host.split(['/', '?', '#']).next().unwrap_or("");
            let authority = authority.rsplit('@').next().unwrap_or(authority);
            if authority.starts_with('[') {
                authority.split(']').next().unwrap_or(authority)
            } else {
                authority.split(':').next().unwrap_or(authority)
            }
        };
        let want = host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_lowercase();
        if want.is_empty() {
            return 0;
        }
        let before = self.entries.len();
        self.entries.retain(|e| {
            // ASCII fast path avoids a lowercase allocation
            // per entry; stored hosts are URL-parser output
            // (punycode/ASCII in practice). The fallback
            // keeps the exact Unicode-lowercase comparison
            // for any non-ASCII host or query.
            let host = stored_host(&e.url).trim_matches(['[', ']']);
            if host.is_ascii() && want.is_ascii() {
                !host.eq_ignore_ascii_case(&want)
            } else {
                host.to_lowercase() != want
            }
        });
        let removed = before - self.entries.len();
        if removed > 0 {
            // Bulk clear-by-filter is already O(entries);
            // rebuilding the index in the same pass class
            // keeps every mutator's index invariant simple.
            self.rebuild_index();
        }
        removed
    }

    /// Drop entries last visited before `cutoff`. Returns count.
    pub fn prune_before(&mut self, cutoff: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.last_visited >= cutoff);
        let removed = before - self.entries.len();
        if removed > 0 {
            self.rebuild_index();
        }
        removed
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        self.url_index.clear();
        self.removed_gens.clear();
        self.next_gen = 0;
        n
    }

    /// Replace contents from a loaded profile (most-recent-first).
    pub fn restore(&mut self, entries: Vec<HistoryEntry>) {
        if self.max_entries == 0 {
            self.max_entries = 5_000;
        }
        // A corrupt/hostile profile gets the same rules as live
        // recording: storable URLs only, deduped, capped.
        let mut seen = std::collections::HashSet::new();
        self.entries = entries
            .into_iter()
            .filter_map(|mut e| {
                e.url = storable_url(&e.url, false)?;
                e.title = clean_display_text(&e.title, MAX_TITLE_CHARS);
                if e.title.is_empty() {
                    e.title = e.url.clone();
                }
                e.visit_count = e.visit_count.max(1);
                seen.insert(e.url.clone()).then_some(e)
            })
            .take(self.max_entries)
            .collect();
        self.rebuild_index();
    }
}

// ---------------- bookmarks ----------------

/// Day bucket label for the history manager ("Today",
/// "Yesterday", "Earlier"). UTC days; the shell has no local
/// timezone source yet, and the label says so nowhere false --
/// buckets are by UTC calendar day.
pub fn history_day_label(last_visited: u64, now: u64) -> &'static str {
    let day = |t: u64| t / 86_400;
    if day(last_visited) >= day(now) {
        "Today"
    } else if day(last_visited) + 1 == day(now) {
        "Yesterday"
    } else {
        "Earlier"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub folder: String,
    pub added: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Bookmarks {
    items: Vec<Bookmark>,
    next_id: u64,
    /// URL/id -> stable sequence number, kept in sync by
    /// every mutator below. Without them `add`/`contains`
    /// scan the whole list, so bulk paths that add or probe
    /// per row (bookmark import, apply-import-plan) are
    /// quadratic at the 10k cap.
    ///
    /// Sequence numbers are assigned consecutively on append
    /// (and reset to positions by `rebuild_index`), never
    /// reused between rebuilds, and `items` is always in
    /// increasing sequence order. Storing sequences instead
    /// of positions is what makes `toggle`/`remove`
    /// index-preserving: deleting one bookmark deletes only
    /// its own two index entries, because no other entry's
    /// sequence changes when positions shift. The position
    /// of a live sequence is recovered in `position_of_seq`.
    /// First sequence wins, matching the old linear `find`
    /// semantics if a duplicate ever existed.
    url_index: HashMap<String, u64>,
    id_index: HashMap<u64, u64>,
    /// Sequence numbers removed since the last rebuild,
    /// sorted ascending for binary-search rank queries.
    /// Bounded by compaction in `remove_at_seq`: it never
    /// holds more than `items.len() + 1` entries (or 64,
    /// whichever is larger), so it cannot grow without
    /// limit under toggle/remove churn.
    removed_seqs: Vec<u64>,
    /// Next sequence to assign. Compaction bounds it too:
    /// sequences are only consumed by successful appends,
    /// appends past the cap require removals, and removals
    /// trigger a rebuild (resetting this to `items.len()`)
    /// once they outnumber the live items.
    next_seq: u64,
}

impl Bookmarks {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
            url_index: HashMap::new(),
            id_index: HashMap::new(),
            removed_seqs: Vec::new(),
            next_seq: 0,
        }
    }

    /// Rebuild both indexes from `items`, renumbering
    /// sequences to positions. Used by `restore`, by the
    /// duplicate fallback in `toggle`/`remove`, and as
    /// amortized compaction when removals outnumber live
    /// items (see `remove_at_seq`). O(n) with a URL clone
    /// per item, so point mutations must not call it.
    fn rebuild_index(&mut self) {
        self.url_index.clear();
        self.id_index.clear();
        self.removed_seqs.clear();
        for (index, b) in self.items.iter().enumerate() {
            self.url_index.entry(b.url.clone()).or_insert(index as u64);
            self.id_index.entry(b.id).or_insert(index as u64);
        }
        self.next_seq = self.items.len() as u64;
    }

    /// Position in `items` of a live sequence number.
    /// Sequences below `seq` were assigned consecutively,
    /// so exactly the removed ones are missing from
    /// `items` before it: position = seq - removed-before.
    /// O(log r) in removals since the last rebuild.
    fn position_of_seq(&self, seq: u64) -> usize {
        debug_assert!(seq < self.next_seq);
        let removed_before = self.removed_seqs.partition_point(|&r| r < seq);
        debug_assert!(self.removed_seqs.get(removed_before) != Some(&seq));
        seq as usize - removed_before
    }

    /// True when the indexes cannot cover every item, i.e.
    /// a duplicate URL or id exists. Unreachable through
    /// the public API (`add` dedupes by URL, ids are
    /// monotonic, `restore` dedupes and renumbers), but
    /// `toggle`/`remove` check it so their old
    /// remove-every-duplicate semantics survive even then,
    /// via the retain-and-rebuild fallback.
    fn has_duplicate_keys(&self) -> bool {
        self.url_index.len() != self.items.len() || self.id_index.len() != self.items.len()
    }

    /// Remove the bookmark with live sequence `seq`,
    /// preserving the order of the rest. Index work is
    /// O(1): only the removed bookmark's own URL/id
    /// entries are deleted, every other entry keeps its
    /// sequence. The remaining costs are the unavoidable
    /// ones for an order-preserving contiguous `items`
    /// slice: memmoving the tail structs (no allocation,
    /// hashing, or string clones) and inserting `seq` into
    /// the sorted removed list (u64 memmove).
    ///
    /// Compaction: once removals since the last rebuild
    /// outnumber live items, rebuild (O(items), sequences
    /// reset to positions). That rebuild is charged to
    /// the removals that caused it -- more removals than
    /// live items -- so removal stays amortized O(1) in
    /// index work and `removed_seqs` stays bounded.
    fn remove_at_seq(&mut self, seq: u64) {
        let position = self.position_of_seq(seq);
        let removed = self.items.remove(position);
        self.url_index.remove(&removed.url);
        self.id_index.remove(&removed.id);
        let at = self.removed_seqs.partition_point(|&r| r < seq);
        self.removed_seqs.insert(at, seq);
        if self.removed_seqs.len() > self.items.len() && self.removed_seqs.len() >= 64 {
            self.rebuild_index();
        }
    }

    /// Add, or update the title/folder if the URL is already
    /// saved. Returns true when a new bookmark was created.
    /// Non-storable schemes (javascript:/data:/...) are refused
    /// outright, so an import or agent call cannot plant a
    /// click-to-run bookmark; credentials never persist.
    pub fn add(&mut self, title: &str, url: &str, folder: &str, now: u64) -> bool {
        let Some(url) = storable_url(url, true) else {
            return false;
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        let folder = clean_display_text(folder, 128);
        if let Some(&seq) = self.url_index.get(&url) {
            let position = self.position_of_seq(seq);
            let existing = &mut self.items[position];
            if !title.is_empty() {
                existing.title = title;
            }
            existing.folder = folder;
            return false;
        }
        if self.items.len() >= MAX_BOOKMARKS || self.next_id == u64::MAX {
            return false; // chief1111: exhausted id sentinel
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.url_index.insert(url.clone(), seq);
        self.id_index.insert(id, seq);
        self.items.push(Bookmark {
            id,
            title: if title.is_empty() { url.clone() } else { title },
            url,
            folder,
            added: now,
        });
        true
    }

    /// The bookmark stored for `url` (normalized the same
    /// way as [`Self::add`]/[`Self::contains`]), if any.
    pub fn get(&self, url: &str) -> Option<&Bookmark> {
        let normalized = storable_url(url, true)?;
        self.url_index
            .get(&normalized)
            .map(|&seq| &self.items[self.position_of_seq(seq)])
    }

    pub fn contains(&self, url: &str) -> bool {
        self.get(url).is_some()
    }

    /// Whether a bookmark with this id is stored.
    pub fn contains_id(&self, id: u64) -> bool {
        self.id_index.contains_key(&id)
    }

    /// Star-button behavior. Returns true if now bookmarked.
    pub fn toggle(&mut self, title: &str, url: &str, now: u64) -> bool {
        if self.has_duplicate_keys() {
            // Unreachable via the public API; keep the old
            // remove-every-duplicate semantics verbatim.
            if self.contains(url) {
                let normalized = storable_url(url, true).unwrap_or_default();
                self.items.retain(|b| b.url != normalized);
                self.rebuild_index();
                return false;
            }
        }
        // Normalize once: a non-storable URL is never stored,
        // so it can only take the refused-add path below.
        let Some(normalized) = storable_url(url, true) else {
            return false;
        };
        if let Some(&seq) = self.url_index.get(&normalized) {
            self.remove_at_seq(seq);
            false
        } else {
            // Report the truth: a refused add (script URL,
            // full list) is not "now bookmarked".
            self.add(title, url, "", now);
            self.contains(url)
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        if self.has_duplicate_keys() {
            // Unreachable via the public API; keep the old
            // remove-every-duplicate semantics verbatim.
            let before = self.items.len();
            self.items.retain(|b| b.id != id);
            let removed = self.items.len() != before;
            if removed {
                self.rebuild_index();
            }
            return removed;
        }
        let Some(&seq) = self.id_index.get(&id) else {
            return false;
        };
        self.remove_at_seq(seq);
        true
    }

    pub fn rename(&mut self, id: u64, title: &str) -> bool {
        // A title that cleans to nothing (format characters
        // only) is not a rename and must not blank the old one.
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        if title.is_empty() {
            return false;
        }
        match self.id_index.get(&id) {
            Some(&seq) => {
                let position = self.position_of_seq(seq);
                self.items[position].title = title;
                true
            }
            None => false,
        }
    }
    pub fn set_folder(&mut self, id: u64, folder: &str) -> bool {
        match self.id_index.get(&id) {
            Some(&seq) => {
                let position = self.position_of_seq(seq);
                self.items[position].folder = clean_display_text(folder, 128);
                true
            }
            _ => false,
        }
    }
    pub fn items(&self) -> &[Bookmark] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn folders(&self) -> Vec<String> {
        // Dedupe on borrowed folder names and clone only
        // the unique survivors: the old spelling cloned
        // every bookmark's folder (10,000 at the cap) into
        // the set, duplicates included.
        self.items
            .iter()
            .map(|b| b.folder.as_str())
            .filter(|f| !f.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    pub fn in_folder<'a>(&'a self, folder: &'a str) -> Vec<&'a Bookmark> {
        self.items.iter().filter(|b| b.folder == folder).collect()
    }

    /// Token-AND search over title, URL and folder.
    pub fn search(&self, query: &str) -> Vec<&Bookmark> {
        self.search_limited(query, usize::MAX)
    }

    /// [`Self::search`] windowed: total match count plus
    /// only the `offset..offset + limit` matches (see
    /// [`History::search_window`]).
    pub fn search_window(
        &self,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<&Bookmark>) {
        let tokens = query_tokens(query);
        search_window(
            &self.items,
            |b| {
                matches_tokens(
                    [b.title.as_str(), b.url.as_str(), b.folder.as_str()],
                    &tokens,
                )
            },
            offset,
            limit,
            true,
        )
    }

    /// The first `limit` matches of [`Self::search`],
    /// stopping the scan once they are found.
    pub fn search_limited(&self, query: &str, limit: usize) -> Vec<&Bookmark> {
        let tokens = query_tokens(query);
        search_window(
            &self.items,
            |b| {
                matches_tokens(
                    [b.title.as_str(), b.url.as_str(), b.folder.as_str()],
                    &tokens,
                )
            },
            0,
            limit,
            false,
        )
        .1
    }

    /// Replace contents from a loaded profile.
    pub fn restore(&mut self, items: Vec<Bookmark>) {
        let mut seen = std::collections::HashSet::new();
        self.items = items
            .into_iter()
            .filter_map(|mut b| {
                b.url = storable_url(&b.url, true)?;
                b.title = clean_display_text(&b.title, MAX_TITLE_CHARS);
                if b.title.is_empty() {
                    b.title = b.url.clone();
                }
                b.folder = clean_display_text(&b.folder, 128);
                seen.insert(b.url.clone()).then_some(b)
            })
            .take(MAX_BOOKMARKS)
            .collect();
        // Renumber: profile ids may collide after filtering.
        for (i, b) in self.items.iter_mut().enumerate() {
            b.id = (i + 1) as u64;
        }
        self.next_id = self.items.len() as u64 + 1;
        self.rebuild_index();
    }

    /// Netscape bookmark-file export (the format every browser
    /// imports). Ungrouped bookmarks first, then one
    /// `<H3>folder</H3><DL>` group per folder (first-appearance
    /// order, add order inside), so folders round-trip through
    /// [`Self::import_html`] and other browsers.
    pub fn export_html(&self) -> String {
        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" \
             CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n\
             <H1>Bookmarks</H1>\n<DL><p>\n",
        );
        // Written straight into `out`: a `format!` temp plus
        // two escaped-field Strings per bookmark was three
        // allocations a row at the 10,000 cap.
        let line = |out: &mut String, b: &Bookmark, indent: &str| {
            use std::fmt::Write as _;
            out.push_str(indent);
            out.push_str("<DT><A HREF=\"");
            html_escape_into(out, &b.url);
            let _ = write!(out, "\" ADD_DATE=\"{}\">", b.added);
            html_escape_into(out, &b.title);
            out.push_str("</A>\n");
        };
        for b in self.items.iter().filter(|b| b.folder.is_empty()) {
            line(&mut out, b, "    ");
        }
        // First-seen folder order, grouped in one pass:
        // a Vec membership scan plus a full items scan per
        // folder is quadratic at the 10k bookmark cap.
        let mut folders: Vec<&str> = Vec::new();
        let mut seen_folders: HashSet<&str> = HashSet::new();
        let mut by_folder: BTreeMap<&str, Vec<&Bookmark>> = BTreeMap::new();
        for b in &self.items {
            if !b.folder.is_empty() {
                if seen_folders.insert(b.folder.as_str()) {
                    folders.push(&b.folder);
                }
                by_folder.entry(b.folder.as_str()).or_default().push(b);
            }
        }
        for folder in folders {
            out.push_str("    <DT><H3>");
            html_escape_into(&mut out, folder);
            out.push_str("</H3>\n    <DL><p>\n");
            for b in &by_folder[folder] {
                line(&mut out, b, "        ");
            }
            out.push_str("    </DL><p>\n");
        }
        out.push_str("</DL><p>\n");
        out
    }

    /// Import the same format (also reads Chrome/Firefox
    /// exports): anchors become bookmarks with their folder
    /// path (nested `<H3>`/`<DL>` groups joined with `/`) and
    /// `ADD_DATE` preserved. Non-storable schemes
    /// (`javascript:`/`data:`/...) are refused by the same
    /// gate as live adds, so an import file cannot plant a
    /// click-to-run bookmark. Returns count of newly added
    /// bookmarks; re-importing updates titles/folders in
    /// place and adds nothing.
    pub fn import_html(&mut self, html: &str, now: u64) -> usize {
        let mut added = 0;
        for link in parse_netscape_links(html) {
            // An ungrouped re-import must not wipe a folder the
            // user already filed the bookmark under.
            let folder = if link.folder.is_empty() {
                self.get(&link.url)
                    .map(|b| b.folder.clone())
                    .unwrap_or_default()
            } else {
                link.folder.clone()
            };
            if self.add(&link.title, &link.url, &folder, link.added.unwrap_or(now)) {
                added += 1;
            }
        }
        added
    }
}

/// One anchor from a Netscape bookmark/reading-list file.
/// Shared by bookmark and reading-list import so both read
/// Chrome/Firefox exports (folders, `ADD_DATE`, Firefox
/// `TAGS`, `<DD>` descriptions) the same way.
pub(crate) struct ImportedLink {
    pub url: String,
    pub title: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub note: String,
    pub added: Option<u64>,
    /// Crabby reading-list extension attribute; other
    /// browsers ignore it, and their files simply import
    /// as unread.
    pub read: Option<u64>,
}

/// Bound the import scan: a multi-GB "bookmark file" is not one.
pub(crate) const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_IMPORT_LINKS: usize = MAX_BOOKMARKS;
/// 2100-01-01: `ADD_DATE` values past this are corrupt, not dates.
const MAX_IMPORT_DATE: u64 = 4_102_444_800;

fn find_ascii_ci(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len())
        .find(|&i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// Text between tags with inner markup removed and entities
/// decoded. Bounded by the caller's slice.
fn strip_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_tag = false;
    for c in text.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    html_unescape(out.trim())
}

/// Parse `name=value` attributes from a tag body (the part
/// between the tag name and `>`). Values may be double-,
/// single- or unquoted; names match case-insensitively.
fn tag_attr(body: &str, want: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &body[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = &body[value_start..i];
                i = (i + 1).min(bytes.len());
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = &body[value_start..i];
            }
        }
        if name.eq_ignore_ascii_case(want) {
            return Some(html_unescape(value));
        }
        if i == name_start {
            i += 1; // never spin on hostile punctuation
        }
    }
    None
}

fn import_date(value: Option<String>) -> Option<u64> {
    value?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|&t| t > 0 && t <= MAX_IMPORT_DATE)
}

/// Hostile-input-safe Netscape parser. It scans bytes with
/// ASCII case-insensitive tag matching instead of indexing a
/// lowercased copy (lowercasing can change byte lengths and
/// misalign every later slice), truncates on a char boundary,
/// caps links, and never panics: malformed tags are skipped,
/// unclosed anchors/folders just end the useful input.
pub(crate) fn parse_netscape_links(html: &str) -> Vec<ImportedLink> {
    let mut end = html.len().min(MAX_IMPORT_BYTES);
    while end > 0 && !html.is_char_boundary(end) {
        end -= 1;
    }
    let html = &html[..end];
    let bytes = html.as_bytes();
    let mut links: Vec<ImportedLink> = Vec::new();
    // One entry per open <DL>: the folder heading that
    // introduced it, if any.
    let mut stack: Vec<Option<String>> = Vec::new();
    let mut pending_folder: Option<String> = None;
    let mut i = 0;
    while i < bytes.len() && links.len() < MAX_IMPORT_LINKS {
        let Some(lt) = bytes[i..].iter().position(|&b| b == b'<').map(|r| i + r) else {
            break;
        };
        // Tag end, respecting quoted attribute values.
        let mut j = lt + 1;
        let mut quote = 0u8;
        while j < bytes.len() {
            let b = bytes[j];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            break; // unclosed tag: nothing trustworthy after it
        }
        let inner = &html[lt + 1..j];
        let (closing, rest) = match inner.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        let name = &rest[..name_len];
        let body = &rest[name_len..];
        i = j + 1;
        if name.eq_ignore_ascii_case("dl") {
            if closing {
                stack.pop();
            } else {
                stack.push(pending_folder.take());
            }
        } else if !closing && name.eq_ignore_ascii_case("h3") {
            let window = &bytes[..bytes.len().min(i + 4096)];
            if let Some(close) = find_ascii_ci(window, i, b"</h3") {
                pending_folder = Some(clean_display_text(&strip_tags(&html[i..close]), 128));
                i = close;
            }
        } else if !closing && name.eq_ignore_ascii_case("a") {
            let Some(url) = tag_attr(body, "href") else {
                continue;
            };
            let window = &bytes[..bytes.len().min(i + 65_536)];
            let (title, after) = match find_ascii_ci(window, i, b"</a") {
                Some(close) => (strip_tags(&html[i..close]), close),
                None => (String::new(), i),
            };
            i = after;
            // Optional <DD> description right after the anchor
            // is the note (Firefox writes bookmark descriptions
            // this way; our reading-list export does too).
            let mut note = String::new();
            // Start after the </A> close tag itself.
            let after_close = bytes[i..]
                .iter()
                .position(|&b| b == b'>')
                .map(|r| i + r + 1)
                .unwrap_or(i);
            let window = &bytes[..bytes.len().min(after_close + 512)];
            if let Some(dd) = find_ascii_ci(window, after_close, b"<dd") {
                let between = &html[after_close..dd];
                let only_markup = between
                    .chars()
                    .all(|c| c.is_whitespace() || "<>/pP".contains(c));
                if only_markup {
                    if let Some(gt) = bytes[dd..].iter().position(|&b| b == b'>') {
                        let text_start = dd + gt + 1;
                        let text_end = bytes[text_start..]
                            .iter()
                            .position(|&b| b == b'<')
                            .map(|r| text_start + r)
                            .unwrap_or(bytes.len());
                        note = strip_tags(&html[text_start..text_end]);
                        i = text_end;
                    }
                }
            }
            let folder = stack
                .iter()
                .filter_map(|f| f.as_deref())
                .filter(|f| !f.is_empty())
                .collect::<Vec<_>>()
                .join("/");
            links.push(ImportedLink {
                url,
                title,
                folder,
                tags: tag_attr(body, "tags")
                    .map(|t| t.split(',').map(|t| t.trim().to_string()).collect())
                    .unwrap_or_default(),
                note,
                added: import_date(tag_attr(body, "add_date")),
                read: import_date(tag_attr(body, "crabby_read_date")),
            });
        }
    }
    links
}

/// Append `s` HTML-escaped to `out` in one pass. The
/// chained-`replace` spelling scanned and allocated five
/// times per field, which bulk export paid per bookmark.
pub(crate) fn html_escape_into(out: &mut String, s: &str) {
    let mut rest = s;
    while let Some(at) = rest.find(['&', '<', '>', '"', '\'']) {
        out.push_str(&rest[..at]);
        out.push_str(match &rest[at..at + 1] {
            "&" => "&amp;",
            "<" => "&lt;",
            ">" => "&gt;",
            "\"" => "&quot;",
            _ => "&#39;",
        });
        rest = &rest[at + 1..];
    }
    out.push_str(rest);
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    html_escape_into(&mut out, s);
    out
}

/// Single-pass entity decoding: named entities plus decimal
/// and hex numeric references (`&#8212;`, `&#x2014;`, as
/// Chrome/Firefox exports write non-ASCII titles). Unknown or
/// malformed entities stay literal; decoding never recurses,
/// so `&amp;lt;` becomes `&lt;`, not `<`.
pub fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        // chief1111: search only the entity window; scanning
        // for ';' through the whole remainder per '&' was
        // quadratic on semicolon-free hostile text.
        let window = &tail.as_bytes()[1..tail.len().min(12)];
        let decoded = window
            .iter()
            .position(|&b| b == b';')
            .filter(|&semi| semi <= 10)
            .and_then(|semi| {
                let entity = &tail[1..1 + semi];
                let ch = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ => entity
                        .strip_prefix('#')
                        .and_then(|num| {
                            num.strip_prefix(['x', 'X'])
                                .map(|hex| u32::from_str_radix(hex, 16))
                                .unwrap_or_else(|| num.parse::<u32>())
                                .ok()
                        })
                        .and_then(char::from_u32)
                        .filter(|c| *c != '\0'),
                }?;
                Some((ch, semi + 2))
            });
        match decoded {
            Some((ch, consumed)) => {
                out.push(ch);
                rest = &tail[consumed..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------- downloads ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadState {
    Queued,
    Active,
    Paused,
    Complete,
    Failed,
    Cancelled,
}

impl DownloadState {
    pub fn label(self) -> &'static str {
        match self {
            DownloadState::Queued => "Queued",
            DownloadState::Active => "Downloading",
            DownloadState::Paused => "Paused",
            DownloadState::Complete => "Complete",
            DownloadState::Failed => "Failed",
            DownloadState::Cancelled => "Cancelled",
        }
    }
    pub fn is_finished(self) -> bool {
        matches!(
            self,
            DownloadState::Complete | DownloadState::Failed | DownloadState::Cancelled
        )
    }
}

#[derive(Clone, Debug)]
pub struct Download {
    pub id: u64,
    pub filename: String,
    pub source_url: String,
    pub total_bytes: Option<u64>,
    pub received_bytes: u64,
    pub state: DownloadState,
    pub started: u64,
    pub error: Option<String>,
    /// Where the completed file was saved (real downloads);
    /// None for list-only/legacy entries.
    pub saved_path: Option<String>,
    /// HTTP validators from the response that produced the
    /// bytes held so far. Resume is only safe with one of
    /// these (`If-Range`); without, a retry must restart.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// Fetch attempts so far (1 = first try). Bounded by
    /// [`MAX_DOWNLOAD_ATTEMPTS`] so retry cannot loop forever.
    pub attempts: u32,
    /// SHA-256 (lowercase hex) of the saved bytes, recorded
    /// only after verification at completion.
    pub sha256: Option<String>,
    /// Optional caller-pinned SHA-256 the saved bytes must
    /// match; a mismatch fails the download before saving.
    pub expected_sha256: Option<String>,
}

/// Retry bound: a download that keeps failing stays failed
/// instead of hammering the server on every resume click.
pub const MAX_DOWNLOAD_ATTEMPTS: u32 = 5;
/// Validator strings are server-controlled; cap them.
pub const MAX_VALIDATOR_CHARS: usize = 256;

/// Clean an HTTP validator (ETag / Last-Modified) for storage
/// and later `If-Range` use: control/bidi chars stripped,
/// length capped, empty becomes None. Weak ETags (`W/"..."`)
/// are kept verbatim -- If-Range must send the exact value,
/// and the resume planner refuses weak validators (RFC 9110:
/// If-Range requires a strong validator).
pub fn clean_validator(value: Option<&str>) -> Option<String> {
    let cleaned = clean_display_text(value?, MAX_VALIDATOR_CHARS);
    (!cleaned.is_empty()).then_some(cleaned)
}

/// A validated SHA-256 pin: exactly 64 hex chars, normalized
/// to lowercase. Anything else is refused, never stored.
pub fn clean_sha256(value: &str) -> Option<String> {
    let v = value.trim();
    (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then(|| v.to_ascii_lowercase())
}

/// How a paused/failed download may continue. The fetch layer
/// is whole-body today, so this is the contract a streaming
/// resume must obey; it is also what `retry` uses to decide
/// whether held bytes may be kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumePlan {
    /// Nothing held (or nothing trustworthy): fetch from byte 0.
    Fresh { reason: &'static str },
    /// Send `Range: bytes=<from>-` with `If-Range: <validator>`.
    /// A 200 (not 206) answer means the resource changed:
    /// discard held bytes, never append.
    Range { from: u64, if_range: String },
    /// All bytes already held; only verification remains.
    VerifyOnly,
    /// Complete/cancelled/attempts exhausted: no resume.
    NotResumable { reason: &'static str },
}

impl Download {
    pub fn progress(&self) -> Option<f32> {
        match self.total_bytes {
            Some(total) if total > 0 => {
                Some((self.received_bytes as f32 / total as f32).clamp(0.0, 1.0))
            }
            _ => None,
        }
    }
    pub fn eta_seconds(&self, bytes_per_sec: u64) -> Option<u64> {
        let total = self.total_bytes?;
        if bytes_per_sec == 0 || self.state != DownloadState::Active {
            return None;
        }
        Some(total.saturating_sub(self.received_bytes) / bytes_per_sec)
    }
    /// Strong validator usable for If-Range: a strong ETag
    /// first, else Last-Modified. Weak ETags never qualify.
    pub fn strong_validator(&self) -> Option<&str> {
        if let Some(etag) = &self.etag {
            if !etag.starts_with("W/") {
                return Some(etag);
            }
        }
        self.last_modified.as_deref()
    }

    pub fn resume_plan(&self) -> ResumePlan {
        match self.state {
            DownloadState::Complete => {
                return ResumePlan::NotResumable {
                    reason: "already complete",
                }
            }
            DownloadState::Cancelled => {
                return ResumePlan::NotResumable {
                    reason: "cancelled downloads restart as a new download",
                }
            }
            DownloadState::Active | DownloadState::Queued => {
                return ResumePlan::NotResumable {
                    reason: "already in progress",
                }
            }
            DownloadState::Paused | DownloadState::Failed => {}
        }
        if self.attempts >= MAX_DOWNLOAD_ATTEMPTS {
            return ResumePlan::NotResumable {
                reason: "retry limit reached",
            };
        }
        if self.received_bytes == 0 {
            return ResumePlan::Fresh {
                reason: "no bytes held",
            };
        }
        if let Some(total) = self.total_bytes {
            if self.received_bytes >= total {
                return ResumePlan::VerifyOnly;
            }
        }
        match self.strong_validator() {
            Some(v) => ResumePlan::Range {
                from: self.received_bytes,
                if_range: v.to_string(),
            },
            None => ResumePlan::Fresh {
                reason: "no strong validator; appending could splice two versions",
            },
        }
    }

    pub fn size_label(&self) -> String {
        match self.total_bytes {
            Some(total) => format!(
                "{} of {}",
                human_bytes(self.received_bytes),
                human_bytes(total)
            ),
            None => human_bytes(self.received_bytes),
        }
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Last path segment of a URL as a safe local filename: query and
/// fragment dropped, percent-escapes decoded for common cases,
/// path separators and Windows-illegal characters replaced, and
/// `..`/empty results fall back to `download`.
pub fn filename_from_url(url: &str) -> String {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .trim_end_matches('/');
    let last = path.rsplit('/').next().unwrap_or("");
    sanitize_filename(&percent_decode(last))
}

pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            // Bidi/format controls can spoof the displayed name
            // (e.g. U+202E reversing the extension).
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}' => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches(['.', ' ']).trim();
    // Leading dashes read as flags to tools that open the
    // file; strip the whole dash/space run together
    // (`--force`, `- -force`, and `- --force` must not
    // survive with a leading dash).
    let trimmed = trimmed.trim_start_matches(['-', ' ']);
    if trimmed.is_empty() {
        return "download".to_string();
    }
    // Windows reserved device stems cannot be created there.
    // Windows strips trailing spaces/dots from the stem and
    // treats superscript digits as digits for device names,
    // so `CON .txt` and `COM\u{b9}.txt` name devices too.
    let stem: String = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .chars()
        .map(|c| match c {
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    let mut name = if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM0"
            | "LPT0"
            | "CONIN$"
            | "CONOUT$"
            | "CLOCK$"
    ) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    };
    // Cap well under the 255-byte filesystem limit, keeping a
    // short extension, on a char boundary.
    const MAX_NAME_BYTES: usize = 200;
    if name.len() > MAX_NAME_BYTES {
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| !e.is_empty() && e.len() <= 10)
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let mut cut = MAX_NAME_BYTES - ext.len();
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        name.truncate(cut);
        name.push_str(&ext);
        // Truncation can leave trailing dots/spaces the
        // pre-cap trim never saw; Windows strips those, so
        // the saved name would differ from the shown one.
        while name.ends_with(['.', ' ']) {
            name.pop();
        }
        if name.is_empty() {
            return "download".to_string();
        }
    }
    name
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Byte-based: slicing the &str here panics when the
        // two bytes after '%' split a multi-byte char.
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => Some(hi * 16 + lo),
                _ => None,
            }
        } else {
            None
        };
        if let Some(v) = decoded {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Debug, Default)]
pub struct Downloads {
    items: Vec<Download>, // newest first
    next_id: u64,
    /// Download id -> sequence number, kept in sync by
    /// every mutator below. Without it every per-download
    /// operation (`get`, progress `advance`/`note_held`,
    /// pause/resume/cancel/fail, completion) scans the
    /// whole list, so progress reporting for many concurrent
    /// downloads is quadratic at the 1,000 cap.
    ///
    /// Sequence numbers are assigned consecutively on
    /// `start`, never reused between rebuilds, and `items`
    /// is always in descending sequence order (newest
    /// first). Storing sequences instead of positions is
    /// what makes the index survive `insert(0)` and
    /// pruning: no other entry's sequence changes when
    /// positions shift. The position of a live sequence is
    /// recovered in `position_of_seq`.
    id_index: HashMap<u64, u64>,
    /// Sequence numbers removed since the last rebuild,
    /// sorted ascending for binary-search rank queries.
    /// Bounded by compaction in `remove_at_seq`: it never
    /// holds more than `items.len() + 1` entries (or 64,
    /// whichever is larger), so start/prune churn cannot
    /// grow it without limit.
    removed_seqs: Vec<u64>,
    /// Next sequence to assign. Compaction bounds it too:
    /// sequences are consumed one per `start`, starts past
    /// the cap prune an entry first, and prunes trigger a
    /// rebuild (resetting this to `items.len()`) once
    /// removals outnumber the live items.
    next_seq: u64,
}

impl Downloads {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
            id_index: HashMap::new(),
            removed_seqs: Vec::new(),
            next_seq: 0,
        }
    }

    /// Rebuild the index from `items`, renumbering
    /// sequences to descending positions. Used by the bulk
    /// mutators (`restore`, `clear_finished`), by the
    /// duplicate fallback in `get`/`get_mut`, and as
    /// amortized compaction when removals outnumber live
    /// items. O(n), so point mutations must not call it.
    fn rebuild_index(&mut self) {
        self.id_index.clear();
        self.removed_seqs.clear();
        let n = self.items.len() as u64;
        for (index, d) in self.items.iter().enumerate() {
            self.id_index.entry(d.id).or_insert(n - 1 - index as u64);
        }
        self.next_seq = n;
    }

    /// Position in `items` of a live sequence number.
    /// Sequences were assigned consecutively and `items`
    /// is descending sequence order, so exactly the live
    /// sequences above `seq` precede it: position =
    /// sequences above - removed above. O(log r) in
    /// removals since the last rebuild.
    fn position_of_seq(&self, seq: u64) -> usize {
        debug_assert!(seq < self.next_seq);
        debug_assert!(self.removed_seqs.binary_search(&seq).is_err());
        let removed_at_or_below = self.removed_seqs.partition_point(|&r| r <= seq);
        let removed_above = self.removed_seqs.len() - removed_at_or_below;
        (self.next_seq - 1 - seq) as usize - removed_above
    }

    /// True when the index cannot cover every item, i.e. a
    /// duplicate id exists. Unreachable through the public
    /// API (ids are monotonic, `restore` renumbers), but
    /// `get`/`get_mut` check it so their old
    /// first-match-wins linear semantics survive even then.
    fn has_duplicate_keys(&self) -> bool {
        self.id_index.len() != self.items.len()
    }

    /// Remove the download with live sequence `seq`,
    /// preserving the order of the rest. Index work is
    /// O(1): only the removed download's own id entry is
    /// deleted. Compaction mirrors `History`: once
    /// removals outnumber live items, rebuild, charged to
    /// the removals that caused it.
    fn remove_at_seq(&mut self, seq: u64) -> Download {
        let position = self.position_of_seq(seq);
        let removed = self.items.remove(position);
        self.id_index.remove(&removed.id);
        let at = self.removed_seqs.partition_point(|&r| r < seq);
        self.removed_seqs.insert(at, seq);
        if self.removed_seqs.len() > self.items.len() && self.removed_seqs.len() >= 64 {
            self.rebuild_index();
        }
        removed
    }

    pub fn start(&mut self, url: &str, total_bytes: Option<u64>, now: u64) -> u64 {
        if self.next_id == u64::MAX {
            return 0; // chief1111: exhausted id sentinel
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        // Cap the list: prune oldest finished first, then oldest.
        // The victim search scans from the oldest end; it is
        // bounded by the 1,000 cap and runs once per start,
        // unlike the per-progress-chunk lookups the index
        // accelerates.
        while self.items.len() >= MAX_DOWNLOADS {
            let victim = self
                .items
                .iter()
                .rposition(|d| d.state.is_finished())
                .unwrap_or(self.items.len() - 1);
            let victim_id = self.items[victim].id;
            match self.id_index.get(&victim_id) {
                Some(&seq) if !self.has_duplicate_keys() => {
                    self.remove_at_seq(seq);
                }
                _ => {
                    // Duplicate-id fallback (unreachable via
                    // the public API): old remove + rebuild.
                    self.items.remove(victim);
                    self.rebuild_index();
                }
            }
        }
        // A data: source URL is the file body itself; never
        // persist it into the profile/download list.
        let source_url =
            storable_url(url, false).unwrap_or_else(|| "data: (embedded download)".to_string());
        let seq = self.next_seq;
        self.next_seq += 1;
        self.id_index.insert(id, seq);
        self.items.insert(
            0,
            Download {
                id,
                filename: filename_from_url(url),
                source_url,
                total_bytes,
                received_bytes: 0,
                state: DownloadState::Active,
                started: now,
                error: None,
                saved_path: None,
                etag: None,
                last_modified: None,
                attempts: 1,
                sha256: None,
                expected_sha256: None,
            },
        );
        id
    }

    /// Start with a server/link-suggested filename (already
    /// sanitized by the caller; sanitized again here).
    pub fn start_named(
        &mut self,
        url: &str,
        filename: &str,
        total_bytes: Option<u64>,
        now: u64,
    ) -> u64 {
        let id = self.start(url, total_bytes, now);
        if let Some(d) = self.get_mut(id) {
            d.filename = sanitize_filename(filename);
        }
        id
    }

    /// Record response metadata (total + validators) for a
    /// download in flight. Validators are cleaned/capped;
    /// a later response replaces them (the bytes held then
    /// belong to that response).
    pub fn note_response(
        &mut self,
        id: u64,
        total_bytes: Option<u64>,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                if total_bytes.is_some() {
                    d.total_bytes = total_bytes;
                }
                if let Some(v) = clean_validator(etag) {
                    d.etag = Some(v);
                }
                if let Some(v) = clean_validator(last_modified) {
                    d.last_modified = Some(v);
                }
                true
            }
            _ => false,
        }
    }

    /// Pin the SHA-256 the finished bytes must match.
    /// Refused (false) for malformed pins or finished rows.
    pub fn set_expected_sha256(&mut self, id: u64, hex: &str) -> bool {
        let Some(pin) = clean_sha256(hex) else {
            return false;
        };
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.expected_sha256 = Some(pin);
                true
            }
            _ => false,
        }
    }

    /// Verify candidate bytes against the recorded total and
    /// the optional SHA-256 pin BEFORE they are saved.
    /// Returns the bytes' SHA-256 hex on success; on failure
    /// the download is marked Failed with the reason and
    /// nothing may be saved. This is what stops a truncated
    /// or substituted body from being recorded Complete.
    pub fn verify_bytes(&mut self, id: u64, bytes: &[u8]) -> Result<String, String> {
        let Some(d) = self.get_mut(id) else {
            return Err(format!("no download with id {id}"));
        };
        if d.state.is_finished() {
            return Err(format!("download {id} is already finished"));
        }
        let digest = crate::downloads::sha256_hex(bytes);
        let problem = if let Some(total) = d.total_bytes {
            (bytes.len() as u64 != total).then(|| {
                format!(
                    "size mismatch: server promised {} but {} arrived; nothing was saved",
                    human_bytes(total),
                    human_bytes(bytes.len() as u64)
                )
            })
        } else {
            None
        }
        .or_else(|| {
            d.expected_sha256
                .as_ref()
                .filter(|pin| *pin != &digest)
                .map(|pin| {
                    format!("SHA-256 mismatch: expected {pin}, got {digest}; nothing was saved")
                })
        });
        match problem {
            Some(msg) => {
                d.state = DownloadState::Failed;
                d.error = Some(clean_display_text(&msg, MAX_TITLE_CHARS));
                Err(msg)
            }
            None => Ok(digest),
        }
    }

    /// Mark complete with the path the bytes were saved to.
    /// A known total that disagrees with `received` is a
    /// truncation, not a completion: the row fails instead
    /// of silently rewriting the total to whatever arrived.
    pub fn complete(&mut self, id: u64, received: u64, saved_path: &str) -> bool {
        self.complete_verified(id, received, saved_path, None)
    }

    /// [`complete`](Self::complete) plus the verified SHA-256
    /// of the saved bytes (from [`verify_bytes`](Self::verify_bytes)).
    /// A digest that contradicts a pinned expectation fails
    /// the row even if the caller skipped verification.
    pub fn complete_verified(
        &mut self,
        id: u64,
        received: u64,
        saved_path: &str,
        sha256: Option<&str>,
    ) -> bool {
        let Some(d) = self.get_mut(id) else {
            return false;
        };
        if d.state.is_finished() {
            return false;
        }
        let digest = sha256.and_then(clean_sha256);
        let problem = if let Some(total) = d.total_bytes {
            (received != total).then(|| {
                format!(
                    "size mismatch: expected {} but {} was saved",
                    human_bytes(total),
                    human_bytes(received)
                )
            })
        } else {
            None
        }
        .or_else(|| match (&d.expected_sha256, &digest) {
            (Some(pin), Some(got)) if pin != got => {
                Some(format!("SHA-256 mismatch: expected {pin}, got {got}"))
            }
            (Some(_), None) => {
                Some("a SHA-256 was pinned but completion carried no verified digest".into())
            }
            _ => None,
        });
        if let Some(msg) = problem {
            d.state = DownloadState::Failed;
            d.error = Some(clean_display_text(&msg, MAX_TITLE_CHARS));
            return false;
        }
        d.received_bytes = received;
        d.total_bytes = Some(received);
        d.state = DownloadState::Complete;
        d.saved_path = Some(saved_path.to_string());
        d.error = None;
        if digest.is_some() {
            d.sha256 = digest;
        }
        // The saved name may differ (collision suffix).
        if let Some(name) = std::path::Path::new(saved_path).file_name() {
            d.filename = name.to_string_lossy().into_owned();
        }
        true
    }

    /// Retry a paused/failed download within the attempt
    /// bound. Held bytes are kept only when the resume plan
    /// can range-request them safely; otherwise the retry
    /// restarts from byte 0 (validators dropped with them).
    /// Returns the plan the fetch layer must follow.
    pub fn retry(&mut self, id: u64) -> Option<ResumePlan> {
        let plan = self.get(id)?.resume_plan();
        if matches!(plan, ResumePlan::NotResumable { .. }) {
            return None;
        }
        let d = self.get_mut(id)?;
        d.attempts = d.attempts.saturating_add(1);
        d.error = None;
        d.state = DownloadState::Queued;
        if matches!(plan, ResumePlan::Fresh { .. }) {
            d.received_bytes = 0;
            d.etag = None;
            d.last_modified = None;
        }
        Some(plan)
    }

    pub fn get(&self, id: u64) -> Option<&Download> {
        if self.has_duplicate_keys() {
            return self.items.iter().find(|d| d.id == id);
        }
        self.id_index
            .get(&id)
            .map(|&seq| &self.items[self.position_of_seq(seq)])
    }

    /// Queued (retry planned) -> Active: the GUI ranged
    /// fetch is about to run (Leap-19).
    pub fn activate(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Queued => {
                d.state = DownloadState::Active;
                true
            }
            _ => false,
        }
    }

    /// Record the exact held `.part` size from disk and
    /// hold the row Paused (Leap-19 pause wiring): resume
    /// planning trusts `received_bytes`, so it must be the
    /// on-disk truth, never a stale progress report. Held
    /// bytes clamp to a known total; finished rows refuse.
    pub fn hold_paused(&mut self, id: u64, held: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.received_bytes = match d.total_bytes {
                    Some(total) => held.min(total),
                    None => held,
                };
                d.state = DownloadState::Paused;
                true
            }
            _ => false,
        }
    }

    /// Sync held bytes after a ranged append/restart
    /// without completing the row (verification/publish
    /// decides completion, not progress).
    pub fn note_held(&mut self, id: u64, held: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.received_bytes = match d.total_bytes {
                    Some(total) => held.min(total),
                    None => held,
                };
                true
            }
            _ => false,
        }
    }

    pub fn resume_plan(&self, id: u64) -> Option<ResumePlan> {
        self.get(id).map(|d| d.resume_plan())
    }

    pub fn items(&self) -> &[Download] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn active_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.state == DownloadState::Active)
            .count()
    }

    /// Whether any download is active, stopping at the
    /// first one. The toolbar badge asks this every frame
    /// and only ever needed `active_count() > 0`, which
    /// scanned all 1,000 rows at the cap per frame; rows
    /// are newest-first, so an active download is normally
    /// found in the first few.
    pub fn has_active(&self) -> bool {
        self.items.iter().any(|d| d.state == DownloadState::Active)
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut Download> {
        if self.has_duplicate_keys() {
            return self.items.iter_mut().find(|d| d.id == id);
        }
        let seq = *self.id_index.get(&id)?;
        let position = self.position_of_seq(seq);
        Some(&mut self.items[position])
    }

    /// Advance progress; reaching the total completes the download.
    pub fn advance(&mut self, id: u64, received: u64) {
        if let Some(d) = self.get_mut(id) {
            if d.state == DownloadState::Active {
                // Progress never regresses: a stale/duplicate
                // report must not rewind held bytes (resume
                // planning trusts this number).
                d.received_bytes = d.received_bytes.max(received);
                if let Some(total) = d.total_bytes {
                    if d.received_bytes >= total {
                        d.received_bytes = total;
                        d.state = DownloadState::Complete;
                    }
                }
            }
        }
    }

    pub fn pause(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Active => {
                d.state = DownloadState::Paused;
                true
            }
            _ => false,
        }
    }
    pub fn resume(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Paused => {
                d.state = DownloadState::Active;
                true
            }
            _ => false,
        }
    }
    pub fn cancel(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.state = DownloadState::Cancelled;
                true
            }
            _ => false,
        }
    }
    pub fn fail(&mut self, id: u64, error: impl Into<String>) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.state = DownloadState::Failed;
                d.error = Some(clean_display_text(&error.into(), MAX_TITLE_CHARS));
                true
            }
            _ => false,
        }
    }

    /// Remove finished entries from the list (files untouched).
    /// Token-AND search over filename, source URL and state
    /// label, so "complete pdf" narrows by both.
    pub fn search(&self, query: &str) -> Vec<&Download> {
        self.search_limited(query, usize::MAX)
    }

    /// [`Self::search`] windowed: total match count plus
    /// only the `offset..offset + limit` matches (see
    /// [`History::search_window`]).
    pub fn search_window(
        &self,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<&Download>) {
        let tokens = query_tokens(query);
        search_window(
            &self.items,
            |d| {
                matches_tokens(
                    [d.filename.as_str(), d.source_url.as_str(), d.state.label()],
                    &tokens,
                )
            },
            offset,
            limit,
            true,
        )
    }

    /// The first `limit` matches of [`Self::search`],
    /// stopping the scan once they are found.
    pub fn search_limited(&self, query: &str, limit: usize) -> Vec<&Download> {
        let tokens = query_tokens(query);
        search_window(
            &self.items,
            |d| {
                matches_tokens(
                    [d.filename.as_str(), d.source_url.as_str(), d.state.label()],
                    &tokens,
                )
            },
            0,
            limit,
            false,
        )
        .1
    }
    pub fn clear_finished(&mut self) -> usize {
        let before = self.items.len();
        self.items.retain(|d| !d.state.is_finished());
        let removed = before - self.items.len();
        if removed > 0 {
            // Bulk clear is already O(items); rebuild in
            // the same pass class.
            self.rebuild_index();
        }
        removed
    }

    pub fn clear_all(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        self.id_index.clear();
        self.removed_seqs.clear();
        self.next_seq = 0;
        n
    }

    /// Replace contents from a loaded profile.
    pub fn restore(&mut self, items: Vec<Download>) {
        self.items = items
            .into_iter()
            .map(|mut d| {
                d.filename = sanitize_filename(&d.filename);
                d.source_url = storable_url(&d.source_url, false)
                    .unwrap_or_else(|| "data: (embedded download)".to_string());
                d.error = d.error.map(|e| clean_display_text(&e, MAX_TITLE_CHARS));
                d.etag = clean_validator(d.etag.as_deref());
                d.last_modified = clean_validator(d.last_modified.as_deref());
                d.sha256 = d.sha256.as_deref().and_then(clean_sha256);
                d.expected_sha256 = d.expected_sha256.as_deref().and_then(clean_sha256);
                d.attempts = d.attempts.clamp(1, MAX_DOWNLOAD_ATTEMPTS);
                if d.state == DownloadState::Active {
                    d.state = DownloadState::Paused;
                }
                // Held bytes cannot exceed the promised total,
                // and a Complete row whose sizes disagree is a
                // truncated save, not a completion.
                if let Some(total) = d.total_bytes {
                    if d.state == DownloadState::Complete && d.received_bytes != total {
                        d.state = DownloadState::Failed;
                        d.error = Some(
                            "restored as failed: saved size disagrees with the recorded total"
                                .into(),
                        );
                    }
                    d.received_bytes = d.received_bytes.min(total);
                }
                d
            })
            .take(MAX_DOWNLOADS)
            .collect();
        for (i, d) in self.items.iter_mut().enumerate() {
            d.id = (i + 1) as u64;
        }
        self.next_id = self.items.len() as u64 + 1;
        self.rebuild_index();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_html_unescape_window_bounded() {
        assert_eq!(html_unescape("&amp;&lt;&#65;&#x42;"), "&<AB");
        let hostile = "&".repeat(100_000);
        assert_eq!(html_unescape(&hostile).len(), 100_000);
        assert_eq!(html_unescape("&notanentity;"), "&notanentity;");
    }

    #[test]
    fn chief1111_max_next_id_refused_not_reused() {
        let mut b = Bookmarks::new();
        b.next_id = u64::MAX;
        assert!(!b.add("t", "https://e.com/", "", 1));
        assert!(b.items.is_empty());
        let mut d = Downloads::new();
        d.next_id = u64::MAX;
        assert_eq!(d.start("https://e.com/f", None, 1), 0);
        assert!(d.items.is_empty());
    }

    #[test]
    fn history_dedupes_counts_and_skips_internal() {
        let mut h = History::new();
        h.record("crabby://history", "History", 10);
        assert!(h.is_empty());
        h.record("https://example.com/", "Example", 10);
        h.record("https://example.org/", "Org", 20);
        h.record("https://example.com/", "Example Domain", 30);
        assert_eq!(h.len(), 2);
        assert_eq!(h.entries()[0].url, "https://example.com/");
        assert_eq!(h.entries()[0].visit_count, 2);
        assert_eq!(h.entries()[0].title, "Example Domain");
        assert_eq!(h.search("ORG").len(), 1);
        assert_eq!(h.top_sites(1)[0].url, "https://example.com/");
        assert_eq!(h.prune_before(25), 1);
        assert!(h.remove("https://example.com/"));
        assert!(h.is_empty());
    }

    #[test]
    fn bookmark_toggle_and_folders() {
        let mut b = Bookmarks::new();
        assert!(b.toggle("CrabbyFiles", "https://crabbyfiles.com/", 1));
        assert!(b.contains("https://crabbyfiles.com/"));
        assert!(!b.toggle("CrabbyFiles", "https://crabbyfiles.com/", 2));
        b.add("Docs", "https://example.com/docs", "Reading", 3);
        b.add("Docs v2", "https://example.com/docs", "Reading", 4);
        assert_eq!(b.len(), 1);
        assert_eq!(b.items()[0].title, "Docs v2");
        assert_eq!(b.folders(), vec!["Reading".to_string()]);
        assert_eq!(b.in_folder("Reading").len(), 1);
    }

    #[test]
    fn export_html_first_seen_folder_order_and_case() {
        let mut b = Bookmarks::new();
        b.add("Z1", "https://z1.example/", "Zeta", 1);
        b.add("A1", "https://a1.example/", "Alpha", 2);
        b.add("Z2", "https://z2.example/", "Zeta", 3);
        b.add("Loose", "https://loose.example/", "", 4);
        b.add("z1", "https://zl.example/", "zeta", 5);
        let html = b.export_html();
        let pos = |needle: &str| {
            html.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {html}"))
        };
        // Loose bookmarks first, then folders in first-seen
        // (not alphabetical) order, case-sensitively distinct,
        // items in-folder in insertion order.
        assert!(pos("Loose") < pos("<H3>Zeta</H3>"));
        assert!(pos("<H3>Zeta</H3>") < pos("<H3>Alpha</H3>"));
        assert!(pos("<H3>Alpha</H3>") < pos("<H3>zeta</H3>"));
        assert!(pos("Z1") < pos("Z2") && pos("Z2") < pos("<H3>Alpha</H3>"));
    }

    #[test]
    fn bookmark_export_import_roundtrip() {
        let mut b = Bookmarks::new();
        b.add("A & B", "https://example.com/?a=1&b=2", "", 100);
        b.add("Plain", "https://example.org/", "", 101);
        let html = b.export_html();
        assert!(html.contains("NETSCAPE-Bookmark-file-1"));
        let mut imported = Bookmarks::new();
        assert_eq!(imported.import_html(&html, 200), 2);
        assert_eq!(imported.items()[0].title, "A & B");
        assert_eq!(imported.items()[0].url, "https://example.com/?a=1&b=2");
        // Re-import adds nothing new.
        assert_eq!(imported.import_html(&html, 201), 0);
    }

    #[test]
    fn download_lifecycle_and_progress() {
        let mut d = Downloads::new();
        let id = d.start(
            "https://example.com/files/report%20final.pdf?dl=1",
            Some(1000),
            5,
        );
        assert_eq!(d.items()[0].filename, "report final.pdf");
        d.advance(id, 250);
        assert_eq!(d.items()[0].progress(), Some(0.25));
        assert_eq!(d.items()[0].eta_seconds(250), Some(3));
        assert!(d.pause(id));
        d.advance(id, 900); // paused: no progress
        assert_eq!(d.items()[0].received_bytes, 250);
        assert!(d.resume(id));
        d.advance(id, 5000); // overshoot clamps and completes
        assert_eq!(d.items()[0].state, DownloadState::Complete);
        assert_eq!(d.items()[0].received_bytes, 1000);
        assert!(!d.cancel(id)); // finished downloads cannot cancel
        assert_eq!(d.clear_finished(), 1);
        assert!(d.is_empty());
    }

    #[test]
    fn filename_safety() {
        assert_eq!(
            filename_from_url("https://x.example/../../etc/passwd"),
            "passwd"
        );
        assert_eq!(filename_from_url("https://x.example/"), "x.example");
        assert_eq!(sanitize_filename(".."), "download");
        assert_eq!(sanitize_filename("a/b:c*.txt"), "a_b_c_.txt");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn manager_search_rename_and_day_labels() {
        let mut d = Downloads::new();
        d.start("https://example.com/files/Field-Guide.pdf", Some(10), 1);
        d.start("https://example.com/app.zip", Some(10), 2);
        assert_eq!(d.search("field").len(), 1);
        assert_eq!(d.search("EXAMPLE").len(), 2);
        assert_eq!(d.search("").len(), 2);
        let mut b = Bookmarks::new();
        b.add("Old", "https://example.com/", "", 1);
        let id = b.items()[0].id;
        assert!(b.rename(id, "New name"));
        assert!(b.set_folder(id, "Reading"));
        assert_eq!(b.items()[0].title, "New name");
        assert_eq!(b.folders(), vec!["Reading".to_string()]);
        assert!(!b.rename(999, "x"));
        let now = 86_400 * 100 + 3600;
        assert_eq!(history_day_label(now, now), "Today");
        assert_eq!(history_day_label(now - 86_400, now), "Yesterday");
        assert_eq!(history_day_label(now - 86_400 * 9, now), "Earlier");
    }

    #[test]
    fn leap2_library_privacy_and_bounds() {
        let mut h = History::new();
        h.record("data:text/html,<h1>secret</h1>", "Data", 1);
        h.record("javascript:alert(1)", "JS", 2);
        h.record(
            "https://user:pass@example.com/a?x=1",
            "Ex\nample\u{202e}",
            3,
        );
        assert_eq!(h.len(), 1);
        assert_eq!(h.entries()[0].url, "https://example.com/a?x=1");
        assert!(!h.entries()[0].title.contains('\n'));
        let mut b = Bookmarks::new();
        assert!(!b.add("Evil", "javascript:alert(1)", "", 1));
        assert!(!b.add("Evil", "data:text/html,hi", "", 1));
        assert!(b.add("Ok", "https://user:pass@example.com/", "", 1));
        assert_eq!(b.items()[0].url, "https://example.com/");
        // Import cannot plant script bookmarks either.
        let html =
            "<DT><A HREF=\"javascript:alert(1)\">x</A><DT><A HREF=\"https://ok.example/\">ok</A>";
        assert_eq!(b.import_html(html, 2), 1);
        // Restore filters hostile profile rows.
        let mut b2 = Bookmarks::new();
        b2.restore(vec![Bookmark {
            id: 9,
            title: "x".into(),
            url: "javascript:alert(1)".into(),
            folder: "".into(),
            added: 0,
        }]);
        assert!(b2.is_empty());
        // Filename spoofing / reserved / flag names.
        assert_eq!(sanitize_filename("-rf.txt"), "rf.txt");
        assert_eq!(sanitize_filename("- -force.txt"), "force.txt");
        assert_eq!(sanitize_filename("- --force.txt"), "force.txt");
        assert_eq!(sanitize_filename("CONIN$.txt"), "_CONIN$.txt");
        assert_eq!(sanitize_filename("CLOCK$.txt"), "_CLOCK$.txt");
        assert_eq!(sanitize_filename("CON .txt"), "_CON .txt");
        assert_eq!(sanitize_filename("COM\u{b9}.txt"), "_COM\u{b9}.txt");
        assert!(!sanitize_filename("report\u{202e}fdp.exe").contains('\u{202e}'));
        assert_eq!(sanitize_filename("name.txt. ."), "name.txt");
        assert_eq!(sanitize_filename("--force.txt"), "force.txt");
        assert_eq!(sanitize_filename("---"), "download");
        // A name truncated at the byte cap must not end in
        // dots/spaces Windows would strip after saving.
        let dotted = format!("{}. . . .{}", "a".repeat(196), "b".repeat(30));
        let clean = sanitize_filename(&dotted);
        assert!(clean.len() <= 200 && !clean.ends_with(['.', ' ']), "{clean}");
    }

    #[test]
    fn leap3_resume_plan_and_retry_bounds() {
        let mut d = Downloads::new();
        let id = d.start("https://example.com/big.zip", Some(1000), 1);
        d.advance(id, 400);
        d.advance(id, 100); // regression ignored
        assert_eq!(d.items()[0].received_bytes, 400);
        assert!(d.pause(id));
        // No validator: appending could splice versions.
        assert!(matches!(d.resume_plan(id), Some(ResumePlan::Fresh { .. })));
        // Weak ETag does not qualify for If-Range.
        assert!(d.note_response(id, None, Some("W/\"abc\""), None));
        assert!(matches!(d.resume_plan(id), Some(ResumePlan::Fresh { .. })));
        // Strong ETag: range resume from held offset.
        assert!(d.note_response(id, None, Some("\"abc\""), None));
        assert_eq!(
            d.resume_plan(id),
            Some(ResumePlan::Range {
                from: 400,
                if_range: "\"abc\"".into()
            })
        );
        let plan = d.retry(id).unwrap();
        assert!(matches!(plan, ResumePlan::Range { from: 400, .. }));
        assert_eq!(d.items()[0].state, DownloadState::Queued);
        assert_eq!(d.items()[0].received_bytes, 400);
        assert_eq!(d.items()[0].attempts, 2);
        // Exhaust attempts: no further retry.
        for _ in 0..MAX_DOWNLOAD_ATTEMPTS {
            d.fail(id, "boom");
            let _ = d.retry(id);
        }
        d.fail(id, "boom");
        assert!(d.retry(id).is_none());
        assert!(matches!(
            d.resume_plan(id),
            Some(ResumePlan::NotResumable { .. })
        ));
        // Fresh retry drops held bytes and validators.
        let mut d2 = Downloads::new();
        let id2 = d2.start("https://example.com/a.bin", Some(10), 1);
        d2.advance(id2, 5);
        d2.fail(id2, "net");
        assert!(matches!(d2.retry(id2), Some(ResumePlan::Fresh { .. })));
        assert_eq!(d2.items()[0].received_bytes, 0);
        assert!(d2.items()[0].error.is_none());
    }

    #[test]
    fn leap3_verification_gates_completion() {
        let mut d = Downloads::new();
        let id = d.start("https://example.com/f.bin", Some(5), 1);
        // Truncated body: verification fails, row Failed.
        assert!(d.verify_bytes(id, b"abc").is_err());
        assert_eq!(d.items()[0].state, DownloadState::Failed);
        // complete() no longer rewrites the total to hide it.
        let id2 = d.start("https://example.com/g.bin", Some(5), 2);
        assert!(!d.complete(id2, 3, "/tmp/g.bin"));
        assert_eq!(d.items()[0].state, DownloadState::Failed);
        assert_eq!(d.items()[0].total_bytes, Some(5));
        // Pinned digest: wrong bytes refused, right bytes pass
        // and the digest is recorded.
        let id3 = d.start("https://example.com/h.bin", Some(3), 3);
        let good = crate::downloads::sha256_hex(b"abc");
        assert!(!d.set_expected_sha256(id3, "not-hex"));
        assert!(d.set_expected_sha256(id3, &good.to_uppercase()));
        assert!(d.verify_bytes(id3, b"xyz").is_err());
        let id4 = d.start("https://example.com/h.bin", Some(3), 4);
        assert!(d.set_expected_sha256(id4, &good));
        let digest = d.verify_bytes(id4, b"abc").unwrap();
        assert_eq!(digest, good);
        assert!(d.complete_verified(id4, 3, "/tmp/h.bin", Some(&digest)));
        assert_eq!(d.items()[0].sha256.as_deref(), Some(good.as_str()));
        // Pinned but no digest at completion: refused.
        let id5 = d.start("https://example.com/i.bin", Some(3), 5);
        assert!(d.set_expected_sha256(id5, &good));
        assert!(!d.complete(id5, 3, "/tmp/i.bin"));
    }

    #[test]
    fn leap3_restore_sanitizes_resume_state() {
        let mut d = Downloads::new();
        d.restore(vec![Download {
            id: 9,
            filename: "x.zip".into(),
            source_url: "https://example.com/x.zip".into(),
            total_bytes: Some(100),
            received_bytes: 500,
            state: DownloadState::Complete,
            started: 1,
            error: None,
            saved_path: Some("/tmp/x.zip".into()),
            etag: Some("bad\u{202e}etag".into()),
            last_modified: None,
            attempts: 99,
            sha256: Some("zz".into()),
            expected_sha256: None,
        }]);
        let item = &d.items()[0];
        // Complete-but-size-disagreeing restores as Failed,
        // held bytes clamp, attempts clamp, bad digest drops.
        assert_eq!(item.state, DownloadState::Failed);
        assert_eq!(item.received_bytes, 100);
        assert_eq!(item.attempts, MAX_DOWNLOAD_ATTEMPTS);
        assert!(item.sha256.is_none());
        assert!(!item.etag.as_deref().unwrap_or("").contains('\u{202e}'));
    }

    #[test]
    fn leap6_token_search_forget_host_and_normalized_remove() {
        let mut h = History::new();
        h.record("https://rust-lang.org/async", "Async book", 10);
        h.record("https://example.com/rust", "Rust notes", 20);
        h.record("https://sub.example.com:8443/x", "Sub", 30);
        h.record("http://[::1]:8080/local", "Local", 40);
        // Token-AND across title and URL.
        assert_eq!(h.search("async rust-lang").len(), 1);
        assert_eq!(h.search("rust async").len(), 1);
        assert_eq!(h.search("rust missing").len(), 0);
        // Forget one host: port-insensitive, subdomains kept.
        assert_eq!(h.forget_host("EXAMPLE.com"), 1);
        assert_eq!(h.len(), 3);
        assert_eq!(h.forget_host("[::1]:8080"), 1);
        assert_eq!(h.forget_host(""), 0);
        // Remove accepts a differently-spelled stored URL.
        assert!(h.remove("https://RUST-LANG.org/async"));
        assert!(!h.remove("https://rust-lang.org/async"));

        let mut b = Bookmarks::new();
        b.add(
            "Async book",
            "https://rust-lang.org/async",
            "Reading/Rust",
            1,
        );
        assert_eq!(b.search("async reading").len(), 1);
        assert_eq!(b.search("async cooking").len(), 0);

        let mut d = Downloads::new();
        let id = d.start("https://example.com/field-guide.pdf", Some(4), 1);
        d.advance(id, 4);
        assert_eq!(d.search("complete pdf").len(), 1);
        assert_eq!(d.search("failed pdf").len(), 0);
    }

    #[test]
    fn leap6_bookmark_folders_dates_and_hostile_import() {
        // Folder groups + ADD_DATE round-trip.
        let mut b = Bookmarks::new();
        b.add("Loose", "https://loose.example/", "", 100);
        b.add("Grouped", "https://grouped.example/", "Reading/Rust", 200);
        b.add("Also grouped", "https://also.example/", "Reading/Rust", 300);
        let html = b.export_html();
        assert!(html.contains("<H3>Reading/Rust</H3>"));
        let mut imported = Bookmarks::new();
        assert_eq!(imported.import_html(&html, 999), 3);
        let grouped = imported
            .items()
            .iter()
            .find(|x| x.title == "Grouped")
            .unwrap();
        assert_eq!(grouped.folder, "Reading/Rust");
        assert_eq!(grouped.added, 200);
        // Ungrouped re-import does not wipe the folder.
        let loose = "<DT><A HREF=\"https://grouped.example/\">Grouped v2</A>";
        assert_eq!(imported.import_html(loose, 1000), 0);
        let grouped = imported
            .items()
            .iter()
            .find(|x| x.url == "https://grouped.example/")
            .unwrap();
        assert_eq!(grouped.folder, "Reading/Rust");
        assert_eq!(grouped.title, "Grouped v2");

        // Chrome/Firefox shape: nested folders, single-quoted
        // and unquoted hrefs, numeric entities, ADD_DATE.
        // The dotted capital I lowercases to two chars, which
        // used to misalign slices taken from a lowercased copy.
        let chrome = "<DL><p>\n<DT><H3 ADD_DATE=\"1700000000\">İSTANBUL</H3>\n\
            <DL><p>\n<DT><H3>Inner</H3>\n<DL><p>\n\
            <DT><A HREF='https://one.example/' ADD_DATE=\"1700000100\">One &#8212; &#x201C;quoted&#x201D;</A>\n\
            </DL><p>\n<DT><A HREF=https://two.example/>Two</A>\n</DL><p>\n</DL><p>";
        let mut b2 = Bookmarks::new();
        assert_eq!(b2.import_html(chrome, 5), 2);
        assert_eq!(b2.items()[0].folder, "İSTANBUL/Inner");
        assert_eq!(b2.items()[0].title, "One — “quoted”");
        assert_eq!(b2.items()[0].added, 1_700_000_100);
        assert_eq!(b2.items()[1].folder, "İSTANBUL");

        // Hostile: script/data schemes refused, unclosed tag
        // ends input, absurd dates fall back to now, entity
        // decoding does not recurse.
        let hostile = "<DT><A HREF=\"javascript:alert(1)\">x</A>\
            <DT><A HREF=\"data:text/html,hi\">y</A>\
            <DT><A HREF=\"https://ok.example/\" ADD_DATE=\"99999999999999\">&amp;lt;ok&amp;gt;</A>\
            <DT><A HREF=\"https://never.example/\"";
        let mut b3 = Bookmarks::new();
        assert_eq!(b3.import_html(hostile, 42), 1);
        assert_eq!(b3.items()[0].title, "&lt;ok&gt;");
        assert_eq!(b3.items()[0].added, 42);
        assert_eq!(html_unescape("&#0;&#xD800;&bogus;"), "&#0;&#xD800;&bogus;");
    }
    #[test]
    fn leap19_hold_activate_and_note_held() {
        let mut d = Downloads::new();
        let id = d.start_named("https://example.com/f.bin", "f.bin", Some(100), 1);
        d.note_response(id, Some(100), Some("\"v1\""), None);
        // Pause records on-disk truth (clamped to total).
        assert!(d.hold_paused(id, 40));
        assert_eq!(d.get(id).unwrap().received_bytes, 40);
        assert_eq!(d.get(id).unwrap().state, DownloadState::Paused);
        assert!(matches!(
            d.resume_plan(id),
            Some(ResumePlan::Range { from: 40, .. })
        ));
        let plan = d.retry(id).unwrap();
        assert!(matches!(plan, ResumePlan::Range { from: 40, .. }));
        assert!(d.activate(id));
        assert!(!d.activate(id));
        assert!(d.note_held(id, 100));
        // Progress alone never completes: publish verifies.
        assert_eq!(d.get(id).unwrap().state, DownloadState::Active);
        assert!(d.hold_paused(id, 10_000));
        assert_eq!(d.get(id).unwrap().received_bytes, 100);
    }

    #[test]
    fn chief1011_bookmark_index_sync_order_and_dedup() {
        // Indexed add/contains/get/rename/set_folder must
        // keep the old linear-scan semantics exactly: dedup
        // updates in place (order unchanged), removals shift
        // positions without breaking later lookups, and a
        // toggled-off URL re-adds at the end.
        let mut b = Bookmarks::new();
        assert!(b.add("A", "https://a.example/", "F1", 1));
        assert!(b.add("B", "https://b.example/", "F2", 2));
        assert!(b.add("C", "https://c.example/", "", 3));
        assert!(!b.add("B2", "https://b.example/", "F3", 4));
        assert_eq!(b.len(), 3);
        let urls: Vec<&str> = b.items().iter().map(|x| x.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://a.example/",
                "https://b.example/",
                "https://c.example/"
            ]
        );
        assert_eq!(b.get("https://B.example/").unwrap().title, "B2");
        assert_eq!(b.get("https://b.example/").unwrap().folder, "F3");
        assert!(b.contains("https://c.example/"));
        assert!(!b.contains("https://missing.example/"));
        assert!(!b.contains("javascript:alert(1)"));
        assert!(b.get("javascript:alert(1)").is_none());

        // Remove the head: positions shift, lookups must not.
        let a_id = b.items()[0].id;
        let c_id = b.items()[2].id;
        assert!(b.remove(a_id));
        assert!(!b.contains_id(a_id));
        assert!(b.contains_id(c_id));
        assert!(!b.contains("https://a.example/"));
        assert!(!b.add("B3", "https://b.example/", "F3", 5));
        assert_eq!(b.len(), 2);
        assert_eq!(b.items()[0].title, "B3");
        assert!(b.rename(c_id, "C2"));
        assert!(b.set_folder(c_id, "F9"));
        assert_eq!(b.get("https://c.example/").unwrap().title, "C2");
        assert_eq!(b.get("https://c.example/").unwrap().folder, "F9");
        assert!(!b.rename(a_id, "ghost"));
        assert!(!b.set_folder(a_id, "ghost"));

        // Toggle off then back on: appended, not resurrected
        // at its old position.
        assert!(!b.toggle("B3", "https://b.example/", 6));
        assert!(!b.contains("https://b.example/"));
        assert!(b.toggle("B4", "https://b.example/", 7));
        let urls: Vec<&str> = b.items().iter().map(|x| x.url.as_str()).collect();
        assert_eq!(urls, ["https://c.example/", "https://b.example/"]);

        // Restore dedupes first-wins and renumbers; the
        // index must follow the restored order/ids.
        let mk = |id: u64, title: &str, url: &str| Bookmark {
            id,
            title: title.to_string(),
            url: url.to_string(),
            folder: String::new(),
            added: 1,
        };
        b.restore(vec![
            mk(9, "First", "https://x.example/"),
            mk(9, "Dupe", "https://x.example/"),
            mk(9, "Y", "https://y.example/"),
            mk(9, "Bad", "javascript:alert(1)"),
        ]);
        assert_eq!(b.len(), 2);
        assert_eq!(b.get("https://x.example/").unwrap().title, "First");
        assert_eq!(b.items()[0].id, 1);
        assert_eq!(b.items()[1].id, 2);
        assert!(!b.add("X2", "https://x.example/", "", 8));
        assert_eq!(b.len(), 2);
        assert!(b.rename(2, "Y2"));
        assert_eq!(b.get("https://y.example/").unwrap().title, "Y2");
    }

    #[test]
    fn chief1011_bookmark_cap_unchanged_at_10k() {
        // At the cap a new URL is refused but updating an
        // existing one still works (pre-index semantics).
        let mut b = Bookmarks::new();
        b.restore(
            (0..=MAX_BOOKMARKS)
                .map(|i| Bookmark {
                    id: 0,
                    title: format!("T{i}"),
                    url: format!("https://e{i}.example/"),
                    folder: String::new(),
                    added: 1,
                })
                .collect(),
        );
        assert_eq!(b.len(), MAX_BOOKMARKS);
        assert!(!b.add("New", "https://new.example/", "", 2));
        assert_eq!(b.len(), MAX_BOOKMARKS);
        assert!(!b.contains("https://new.example/"));
        let last = format!("https://e{}.example/", MAX_BOOKMARKS - 1);
        assert!(b.contains(&last));
        assert!(!b.add("Last2", &last, "F", 3));
        assert_eq!(b.len(), MAX_BOOKMARKS);
        assert_eq!(b.get(&last).unwrap().title, "Last2");
        assert_eq!(b.items()[MAX_BOOKMARKS - 1].url, last);
    }

    #[test]
    fn chief1041_bookmark_toggle_remove_match_vec_model() {
        // Deterministic churn against an independent Vec
        // model with the pre-index semantics (add dedupes
        // in place, toggle-off/remove delete and preserve
        // survivor order, re-add appends with a fresh id).
        // The pool is small enough that removals repeatedly
        // outnumber live items, crossing the compaction
        // rebuild; items must match the model after every
        // single operation, not just at the end.
        let mut b = Bookmarks::new();
        let mut model: Vec<Bookmark> = Vec::new();
        let mut next_id = 1u64;
        let mut state = 0x1041_2026u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for step in 0..2_000u64 {
            let i = next() % 40;
            let url = format!("https://e{i}.example/");
            match next() % 4 {
                0 => {
                    let title = format!("T{step}");
                    let folder = format!("F{}", i % 3);
                    let created = b.add(&title, &url, &folder, step);
                    match model.iter_mut().find(|x| x.url == url) {
                        Some(existing) => {
                            assert!(!created, "step {step}");
                            existing.title = title;
                            existing.folder = folder;
                        }
                        None => {
                            assert!(created, "step {step}");
                            model.push(Bookmark {
                                id: next_id,
                                title,
                                url,
                                folder,
                                added: step,
                            });
                            next_id += 1;
                        }
                    }
                }
                1 => {
                    let title = format!("TT{step}");
                    let now_bookmarked = b.toggle(&title, &url, step);
                    match model.iter().position(|x| x.url == url) {
                        Some(pos) => {
                            assert!(!now_bookmarked, "step {step}");
                            model.remove(pos);
                        }
                        None => {
                            assert!(now_bookmarked, "step {step}");
                            model.push(Bookmark {
                                id: next_id,
                                title,
                                url,
                                folder: String::new(),
                                added: step,
                            });
                            next_id += 1;
                        }
                    }
                }
                2 => {
                    // Remove a live id, or a dead one when the
                    // model is empty.
                    let id = if model.is_empty() {
                        999_999
                    } else {
                        model[next() % model.len()].id
                    };
                    let removed = b.remove(id);
                    match model.iter().position(|x| x.id == id) {
                        Some(pos) => {
                            assert!(removed, "step {step}");
                            model.remove(pos);
                        }
                        None => assert!(!removed, "step {step}"),
                    }
                }
                _ => {
                    // Point lookups/mutations after shifts:
                    // get/rename/set_folder must hit the same
                    // bookmark the model finds by scan.
                    assert_eq!(
                        b.get(&url).map(|x| x.id),
                        model.iter().find(|x| x.url == url).map(|x| x.id),
                        "step {step}"
                    );
                    if let Some(existing) = model.iter_mut().find(|x| x.url == url) {
                        let id = existing.id;
                        assert!(b.contains_id(id), "step {step}");
                        assert!(b.rename(id, &format!("R{step}")), "step {step}");
                        assert!(b.set_folder(id, "Moved"), "step {step}");
                        existing.title = format!("R{step}");
                        existing.folder = "Moved".to_string();
                    }
                }
            }
            assert_eq!(b.items(), model.as_slice(), "step {step}");
            // Sequence invariant: every sequence assigned
            // since the last rebuild is either live or in
            // the removed list, and that list stays bounded
            // by compaction (never churn-unbounded).
            assert_eq!(b.next_seq, (b.len() + b.removed_seqs.len()) as u64);
            assert!(b.removed_seqs.len() <= 63.max(b.len()), "step {step}");
        }
    }

    #[test]
    fn chief1041_bookmark_remove_at_cap_order_and_export() {
        // At the cap, toggle-off/remove free exactly one
        // slot, survivor order is untouched, the freed slot
        // refills at the end, and export follows items
        // order (the persistence order profile save uses).
        let mut b = Bookmarks::new();
        b.restore(
            (0..MAX_BOOKMARKS)
                .map(|i| Bookmark {
                    id: 0,
                    title: format!("T{i}"),
                    url: format!("https://e{i}.example/"),
                    folder: String::new(),
                    added: 1,
                })
                .collect(),
        );
        assert!(!b.toggle("T0", "https://e0.example/", 2));
        assert_eq!(b.len(), MAX_BOOKMARKS - 1);
        assert_eq!(b.items()[0].url, "https://e1.example/");
        let mid_id = b.items()[MAX_BOOKMARKS / 2].id;
        assert!(b.remove(mid_id));
        assert!(!b.remove(mid_id));
        assert_eq!(b.len(), MAX_BOOKMARKS - 2);
        // Neighbours of the hole keep their relative order
        // and stay reachable by URL and id.
        let hole = MAX_BOOKMARKS / 2;
        assert_eq!(
            b.items()[hole - 1].url,
            format!("https://e{}.example/", hole)
        );
        assert_eq!(
            b.items()[hole].url,
            format!("https://e{}.example/", hole + 2)
        );
        assert!(b.contains(&format!("https://e{}.example/", hole + 2)));
        assert!(b.add("New", "https://new.example/", "", 3));
        assert!(b.add("Newer", "https://newer.example/", "", 4));
        assert_eq!(b.len(), MAX_BOOKMARKS);
        assert_eq!(b.items()[MAX_BOOKMARKS - 2].url, "https://new.example/");
        assert_eq!(b.items()[MAX_BOOKMARKS - 1].url, "https://newer.example/");
        assert!(!b.add("Overflow", "https://overflow.example/", "", 5));
        let html = b.export_html();
        let first = html.find("https://e1.example/").unwrap();
        let last = html.find("https://newer.example/").unwrap();
        assert!(first < last);
        assert!(!html.contains("https://e0.example/"));
    }

    #[test]
    fn chief1041_bookmark_duplicate_keys_keep_old_semantics() {
        // Duplicates are unreachable via add/restore, but
        // if they ever existed toggle/remove must still
        // delete every copy (the old retain semantics),
        // not just the indexed first one.
        let mk = |id: u64, url: &str| Bookmark {
            id,
            title: "T".to_string(),
            url: url.to_string(),
            folder: String::new(),
            added: 1,
        };
        let mut b = Bookmarks::new();
        b.items = vec![
            mk(1, "https://dup.example/"),
            mk(2, "https://keep.example/"),
            mk(3, "https://dup.example/"),
        ];
        b.next_id = 4;
        b.rebuild_index();
        assert!(!b.toggle("T", "https://dup.example/", 2));
        assert_eq!(b.len(), 1);
        assert_eq!(b.items()[0].url, "https://keep.example/");
        assert!(b.contains("https://keep.example/"));
        assert!(!b.contains("https://dup.example/"));

        let mut b = Bookmarks::new();
        b.items = vec![
            mk(7, "https://a.example/"),
            mk(8, "https://keep.example/"),
            mk(7, "https://b.example/"),
        ];
        b.next_id = 9;
        b.rebuild_index();
        assert!(b.remove(7));
        assert_eq!(b.len(), 1);
        assert_eq!(b.items()[0].url, "https://keep.example/");
        assert!(b.contains_id(8));
        assert!(!b.contains_id(7));
        // And the store keeps working normally afterwards.
        assert!(b.add("New", "https://new.example/", "", 3));
        assert_eq!(b.items()[1].url, "https://new.example/");
        assert!(b.contains("https://new.example/"));
    }

    #[test]
    fn chief0025_library_false_ready_and_spoofing() {
        // Format characters beyond the bidi controls (ZWSP,
        // word joiner, Arabic letter mark, Mongolian vowel
        // separator, soft hyphen) must not survive display
        // cleaning; leading padding must not eat the cap.
        assert_eq!(
            clean_display_text("a\u{200b}b\u{2060}c\u{61c}d\u{180e}e\u{ad}f", 512),
            "abcdef"
        );
        assert_eq!(
            clean_display_text(&format!("{}abc", " ".repeat(600)), 512),
            "abc"
        );
        assert!(!sanitize_filename("re\u{61c}port\u{180e}.pdf")
            .chars()
            .any(|c| matches!(c, '\u{61c}' | '\u{180e}')));
        // Toggle must not claim "bookmarked" when the add was
        // refused (script URL here; full list is the same path).
        let mut b = Bookmarks::new();
        assert!(!b.toggle("Evil", "javascript:alert(1)", 1));
        assert!(b.is_empty());
        // Rename to format-characters only is not a rename.
        assert!(b.add("Real", "https://example.com/", "", 2));
        let id = b.items()[0].id;
        assert!(!b.rename(id, "\u{202e}\u{200b}"));
        assert_eq!(b.items()[0].title, "Real");
        // Forget-this-site (privacy) must match the spellings
        // a caller can hand it: root dot, port, userinfo, a
        // whole URL. Missing one leaves history behind.
        let mut h = History::new();
        h.record("https://example.com/a", "A", 10);
        h.record("https://sub.example.com/b", "B", 20);
        h.record("https://other.example/c", "C", 30);
        assert_eq!(h.forget_host("https://user@EXAMPLE.com.:8443/a"), 1);
        assert_eq!(h.forget_host("sub.example.com."), 1);
        assert_eq!(h.len(), 1);
        assert_eq!(h.entries()[0].url, "https://other.example/c");
    }
    #[test]
    fn chief1111_history_index_churn_matches_naive_model() {
        // The generation index must reproduce the old
        // linear-scan record/remove/forget/prune semantics
        // exactly under churn, including cap truncation,
        // move-to-front revisits, and compaction rebuilds
        // (small cap, so retirements outnumber live entries
        // constantly). The model is the old implementation
        // written out plainly.
        let mut h = History::new();
        h.max_entries = 25;
        let mut model: Vec<HistoryEntry> = Vec::new();
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for step in 0..3_000u64 {
            let pick = next() % 40;
            let url = format!("https://h{}.example/p{pick}", pick % 5);
            match next() % 10 {
                0..=5 => {
                    let title = if next() % 4 == 0 {
                        String::new()
                    } else {
                        format!("Title {pick} v{step}")
                    };
                    h.record(&url, &title, step);
                    if let Some(pos) = model.iter().position(|e| e.url == url) {
                        let mut e = model.remove(pos);
                        e.visit_count += 1;
                        e.last_visited = step;
                        if !title.is_empty() {
                            e.title = title;
                        }
                        model.insert(0, e);
                    } else {
                        model.insert(
                            0,
                            HistoryEntry {
                                title: if title.is_empty() { url.clone() } else { title },
                                url,
                                last_visited: step,
                                visit_count: 1,
                            },
                        );
                        model.truncate(25);
                    }
                }
                6 => {
                    assert_eq!(h.remove(&url), model.iter().any(|e| e.url == url));
                    model.retain(|e| e.url != url);
                }
                7 => {
                    let host = format!("h{}.example", pick % 5);
                    let before = model.len();
                    model.retain(|e| stored_host(&e.url) != host);
                    assert_eq!(h.forget_host(&host), before - model.len());
                }
                8 => {
                    let cutoff = step.saturating_sub(50);
                    let before = model.len();
                    model.retain(|e| e.last_visited >= cutoff);
                    assert_eq!(h.prune_before(cutoff), before - model.len());
                }
                _ => {
                    // Restore of the current contents is a
                    // no-op semantically and rebuilds the index.
                    let snapshot = h.entries().to_vec();
                    h.restore(snapshot);
                }
            }
            assert_eq!(h.entries(), model.as_slice(), "step {step}");
            assert!(
                h.removed_gens.len() <= h.len() || h.removed_gens.len() < 64,
                "retired generations unbounded at step {step}"
            );
            assert_eq!(h.url_index.len(), h.len());
        }
    }

    #[test]
    fn chief1111_history_top_sites_selection_matches_full_sort() {
        // Partial selection must match the old stable full
        // sort for every n, including count/timestamp ties
        // (recency order wins) and n past the end.
        let mut h = History::new();
        let entries: Vec<HistoryEntry> = (0..60)
            .map(|i| HistoryEntry {
                url: format!("https://example.com/{i}"),
                title: format!("T{i}"),
                last_visited: 1_000 - (i % 7) as u64,
                visit_count: (i % 5) as u32 + 1,
            })
            .collect();
        h.restore(entries);
        let mut expected: Vec<&HistoryEntry> = h.entries().iter().collect();
        expected.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then(b.last_visited.cmp(&a.last_visited))
        });
        for n in 0..=h.len() + 2 {
            let got: Vec<&str> = h.top_sites(n).iter().map(|e| e.url.as_str()).collect();
            let want: Vec<&str> = expected.iter().take(n).map(|e| e.url.as_str()).collect();
            assert_eq!(got, want, "n={n}");
        }
    }

    #[test]
    fn chief1111_downloads_index_prune_and_churn() {
        // Cap pruning takes the oldest finished first, then
        // the oldest overall; the id index tracks every
        // survivor through pruning, clearing, and restore.
        let mut d = Downloads::new();
        for i in 0..MAX_DOWNLOADS {
            d.start(&format!("https://example.com/f{i}.bin"), Some(10), i as u64);
        }
        assert_eq!(d.len(), MAX_DOWNLOADS);
        assert!(d.complete(1, 10, "/tmp/f0.bin"));
        assert!(d.complete(2, 10, "/tmp/f1.bin"));
        let new_id = d.start("https://example.com/new.bin", Some(10), 2_000);
        assert_eq!(d.len(), MAX_DOWNLOADS);
        assert!(d.get(1).is_none(), "oldest finished pruned first");
        assert!(d.get(2).is_some());
        d.start("https://example.com/new2.bin", Some(10), 2_001);
        assert!(d.get(2).is_none());
        d.start("https://example.com/new3.bin", Some(10), 2_002);
        assert!(d.get(3).is_none(), "then oldest overall");
        assert_eq!(d.get(new_id).unwrap().filename, "new.bin");
        // Every live id resolves to its own row, newest first.
        for (pos, item) in d.items().iter().enumerate() {
            assert_eq!(d.get(item.id).unwrap().id, item.id);
            if pos > 0 {
                assert!(d.items()[pos - 1].started >= item.started);
            }
        }
        assert!(d.get(u64::MAX).is_none());
        assert!(
            d.removed_seqs.len() <= d.len() || d.removed_seqs.len() < 64,
            "retired sequences unbounded"
        );

        // Churn across the cap with mixed transitions; the
        // index must never resolve an id to the wrong row.
        let mut state = 0x0fed_cba9_8765_4321u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for step in 0..2_000u64 {
            match next() % 6 {
                0 => {
                    d.start(
                        &format!("https://example.com/c{step}.bin"),
                        Some(100),
                        3_000 + step,
                    );
                }
                1 => {
                    if let Some(item) = d.items().get(next() % d.len().max(1)) {
                        let id = item.id;
                        d.advance(id, 50);
                    }
                }
                2 => {
                    if let Some(item) = d.items().get(next() % d.len().max(1)) {
                        let id = item.id;
                        let _ = d.pause(id) || d.resume(id) || d.cancel(id);
                    }
                }
                3 => {
                    if let Some(item) = d.items().get(next() % d.len().max(1)) {
                        let id = item.id;
                        d.fail(id, "boom");
                    }
                }
                4 => {
                    d.clear_finished();
                }
                _ => {
                    if let Some(item) = d.items().get(next() % d.len().max(1)) {
                        let id = item.id;
                        assert_eq!(d.get(id).unwrap().id, id);
                        assert_eq!(d.resume_plan(id).is_some(), true);
                    }
                }
            }
            assert!(d.len() <= MAX_DOWNLOADS);
            assert_eq!(d.id_index.len(), d.len(), "step {step}");
        }
        for item in d.items() {
            assert_eq!(d.get(item.id).unwrap().id, item.id);
        }

        // Restore renumbers ids; clear_all keeps the id
        // counter (old semantics) and the index follows.
        let snapshot: Vec<Download> = d.items().to_vec();
        let mut restored = Downloads::new();
        restored.restore(snapshot);
        for (pos, item) in restored.items().iter().enumerate() {
            assert_eq!(item.id, pos as u64 + 1);
            assert_eq!(restored.get(item.id).unwrap().id, item.id);
        }
        let before_next = restored.next_id;
        let restored_len = restored.len();
        assert_eq!(restored.clear_all(), restored_len);
        assert!(restored.is_empty());
        let id = restored.start("https://example.com/after.bin", None, 9_999);
        assert_eq!(id, before_next);
        assert_eq!(restored.get(id).unwrap().filename, "after.bin");
    }

    #[test]
    fn chief1211_bulk_scan_helpers_match_naive_spellings() {
        // matches_tokens: the allocation-free ASCII path,
        // the exact Unicode fallback, the long-token path,
        // and the >32-token fallback must all agree with
        // lowercasing every field and substring-checking.
        let naive = |fields: &[&str], tokens: &[String]| {
            let hay: Vec<String> = fields.iter().map(|f| f.to_lowercase()).collect();
            tokens
                .iter()
                .all(|t| hay.iter().any(|f| f.contains(t.as_str())))
        };
        let long_token = "a".repeat(40);
        let cases: Vec<(Vec<&str>, Vec<String>)> = vec![
            (
                vec!["Rust Async", "https://rust-lang.org/"],
                vec!["rust".into(), "async".into()],
            ),
            (vec!["Rust Async"], vec!["RUST".into()]),
            (
                vec!["plain lowercase"],
                vec!["lower".into(), "missing".into()],
            ),
            (vec!["ΣΣ final sigma ς"], vec!["σς".into()]),
            (
                vec!["Straße İSTANBUL"],
                vec!["straße".into(), "i\u{307}stanbul".into()],
            ),
            (vec!["\u{212a}elvin"], vec!["kelvin".into()]),
            (vec!["ascii only"], vec!["ß".into()]),
            (vec![""], vec!["".into()]),
            (vec!["short"], vec!["muchlongertoken".into()]),
            (
                vec!["MixedCaseAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA tail"],
                vec![long_token.clone()],
            ),
            (
                vec!["MixedCaseAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA tail"],
                vec![long_token],
            ),
            (
                vec!["one two three"],
                (0..40).map(|i| format!("tok{i}")).collect(),
            ),
            (vec!["tok0 tok1 tok2"], vec!["tok0".into(), "tok2".into()]),
        ];
        for (fields, tokens) in &cases {
            assert_eq!(
                matches_tokens(fields.iter().copied(), tokens),
                naive(fields, tokens),
                "fields={fields:?} tokens={tokens:?}"
            );
        }
        // Every token matched by an early field: later
        // fields are never needed (reading-list snapshot
        // paragraphs rely on this to stay unscanned).
        assert!(matches_tokens(
            ["rust async", "unrelated"].into_iter(),
            &query_tokens("rust async")
        ));

        // clean_display_text: one-pass spelling against
        // the old collect/trim/cap/trim_end pipeline.
        let naive_clean = |text: &str, max: usize| {
            let cleaned: String = text
                .chars()
                .filter(|c| {
                    !c.is_control()
                        && !matches!(
                            c,
                            '\u{ad}'
                                | '\u{61c}'
                                | '\u{180e}'
                                | '\u{200b}'
                                | '\u{200e}'
                                | '\u{200f}'
                                | '\u{202a}'..='\u{202e}'
                                | '\u{2060}'..='\u{2064}'
                                | '\u{2066}'..='\u{2069}'
                                | '\u{feff}'
                        )
                })
                .collect();
            cleaned
                .trim()
                .chars()
                .take(max)
                .collect::<String>()
                .trim_end()
                .to_string()
        };
        for text in [
            "  hello   world  ",
            "\u{a0}\u{2003}pad\u{a0}ded\u{2003}",
            "a\u{202e}b\u{200b}c",
            "   ",
            "",
            "word",
            "ab cd ef",
            "\t\n x \r\n y \t",
            "é\u{301} combining marks here",
        ] {
            for max in [0, 1, 2, 3, 5, 512] {
                assert_eq!(
                    clean_display_text(text, max),
                    naive_clean(text, max),
                    "text={text:?} max={max}"
                );
            }
        }

        // html_escape: single pass, same output, and the
        // into-buffer spelling appends without clearing.
        assert_eq!(
            html_escape("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(html_escape("plain"), "plain");
        let mut buf = String::from("pre:");
        html_escape_into(&mut buf, "<&>");
        assert_eq!(buf, "pre:&lt;&amp;&gt;");

        // folders(): unique, sorted, empties dropped.
        let mut b = Bookmarks::new();
        for i in 0..50 {
            b.add(
                &format!("t{i}"),
                &format!("https://example.com/{i}"),
                ["zeta", "alpha", "zeta", ""][i % 4],
                i as u64,
            );
        }
        assert_eq!(b.folders(), vec!["alpha".to_string(), "zeta".to_string()]);
        let exported = b.export_html();
        assert!(exported.contains("<H3>zeta</H3>"));
        assert_eq!(exported.matches("<DT><A ").count(), 50);
    }

    #[test]
    fn chief1211_has_active_and_large_library_search() {
        // has_active agrees with active_count > 0 across
        // transitions, including when the only active row
        // is the oldest (last scanned) of a full list.
        let mut d = Downloads::new();
        assert!(!d.has_active());
        for i in 0..MAX_DOWNLOADS {
            d.start(&format!("https://example.com/f{i}.bin"), Some(10), i as u64);
        }
        assert!(d.has_active());
        assert_eq!(d.active_count(), MAX_DOWNLOADS);
        for id in 1..=MAX_DOWNLOADS as u64 {
            assert!(d.pause(id));
        }
        assert!(!d.has_active());
        assert_eq!(d.active_count(), 0);
        assert!(d.resume(1));
        assert!(d.has_active());
        assert_eq!(d.active_count(), 1);
        assert!(d.cancel(1));
        assert!(!d.has_active());

        // Large-N token search over a full history: exact
        // hit counts for match-all, match-one, match-none.
        let mut h = History::new();
        h.restore(
            (0..5_000)
                .map(|i| HistoryEntry {
                    url: format!("https://example.com/page{i}"),
                    title: format!("Page {i} Rust"),
                    last_visited: 1_700_000_000 + i as u64,
                    visit_count: 1,
                })
                .collect(),
        );
        assert_eq!(h.len(), 5_000);
        assert_eq!(h.search("rust example").len(), 5_000);
        assert_eq!(h.search("page4999").len(), 1);
        assert_eq!(h.search("rust missingtoken").len(), 0);
    }

    #[test]
    fn chief1341_query_tokens_bounded_and_windowed_search_equivalent() {
        // Representative queries: tokens exactly as the old
        // split_whitespace().take(16).to_lowercase() spelling.
        for query in [
            "",
            "   ",
            "rust async",
            "  RUST\tAsync\n",
            "Ärger ΣΣ ς",
            "one",
        ] {
            let naive: Vec<String> = query
                .split_whitespace()
                .take(16)
                .map(|t| t.to_lowercase())
                .collect();
            assert_eq!(query_tokens(query), naive, "query={query:?}");
        }
        // Count cap (pre-existing) still pinned.
        let many = (0..40)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(query_tokens(&many).len(), MAX_QUERY_TOKENS);
        // Token-length cap: one huge token is truncated to
        // MAX_QUERY_TOKEN_CHARS chars before lowercasing,
        // not copied whole.
        let huge = "A".repeat(100_000);
        let tokens = query_tokens(&huge);
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].chars().count(), MAX_QUERY_TOKEN_CHARS);
        assert!(tokens[0].chars().all(|c| c == 'a'));
        // Scan cap: only the first MAX_QUERY_SCAN_BYTES
        // bytes are looked at, cut on a char boundary.
        let padded = format!("{}rust", " ".repeat(MAX_QUERY_SCAN_BYTES + 10));
        assert!(query_tokens(&padded).is_empty());
        let multibyte = "é".repeat(MAX_QUERY_SCAN_BYTES);
        let tokens = query_tokens(&multibyte);
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].chars().count(), MAX_QUERY_TOKEN_CHARS);
        // ASCII variant keeps non-ASCII unfolded, same caps.
        assert_eq!(query_tokens_ascii("ÄBC def"), vec!["Äbc", "def"]);
        assert_eq!(query_tokens_ascii(&huge)[0].len(), MAX_QUERY_TOKEN_CHARS);

        // Windowed/limited search equals search() sliced,
        // for all three manager collections.
        let mut h = History::new();
        for i in 0..30 {
            h.record(
                &format!("https://example.com/p{i}"),
                &format!("Rust page {i}"),
                1_700_000_000 + i,
            );
        }
        h.record("https://other.example/", "Cooking", 1_700_000_100);
        let mut b = Bookmarks::new();
        for i in 0..30 {
            b.add(
                &format!("Rust mark {i}"),
                &format!("https://example.com/b{i}"),
                "reading",
                i,
            );
        }
        b.add("Cooking", "https://other.example/", "", 100);
        let mut d = Downloads::new();
        for i in 0..30 {
            d.start(&format!("https://example.com/rust{i}.pdf"), Some(10), i);
        }
        d.start("https://other.example/cooking.pdf", Some(10), 100);

        for query in ["", "rust", "RUST example", "cooking", "missing"] {
            let all = h.search(query);
            for (offset, limit) in [(0, 0), (0, 1), (0, 12), (5, 10), (29, 12), (100, 5)] {
                let (total, window) = h.search_window(query, offset, limit);
                assert_eq!(total, all.len(), "history {query:?}");
                let want: Vec<_> = all.iter().skip(offset).take(limit).collect();
                assert_eq!(window.iter().collect::<Vec<_>>(), want);
            }
            assert_eq!(h.search_limited(query, 7), all[..all.len().min(7)].to_vec());
            assert!(h.search_limited(query, 0).is_empty());

            let all = b.search(query);
            let (total, window) = b.search_window(query, 3, 9);
            assert_eq!(total, all.len(), "bookmarks {query:?}");
            assert_eq!(window, all[3.min(all.len())..all.len().min(12)].to_vec());
            assert_eq!(b.search_limited(query, 7), all[..all.len().min(7)].to_vec());

            let all = d.search(query);
            let (total, window) = d.search_window(query, 3, 9);
            assert_eq!(total, all.len(), "downloads {query:?}");
            // Download has no PartialEq; compare ids.
            assert_eq!(
                window.iter().map(|x| x.id).collect::<Vec<_>>(),
                all[3.min(all.len())..all.len().min(12)]
                    .iter()
                    .map(|x| x.id)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                d.search_limited(query, 7)
                    .iter()
                    .map(|x| x.id)
                    .collect::<Vec<_>>(),
                all[..all.len().min(7)]
                    .iter()
                    .map(|x| x.id)
                    .collect::<Vec<_>>()
            );
        }
    }
}
