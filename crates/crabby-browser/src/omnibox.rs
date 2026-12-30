//! Address-bar (omnibox) suggestions dropdown model (Leap-7).
//!
//! The ranking itself lives in [`crate::tools::suggestions_with_reading`]
//! (bookmarks, then unread reading-list items, then read ones, then
//! history by visits, deduped by URL). This module is the interactive
//! state machine the shell renders: open/closed, the highlighted row,
//! keyboard cycling (Down/Up wrap through "no highlight", i.e. the
//! typed text itself), Esc dismissal that sticks until the query
//! changes, click/Enter acceptance, a search-engine fallback row, and
//! inline (ghost-text) completion of the top host match.
//!
//! Hostile-input bounds: the query is display-cleaned (control and
//! bidi-format characters stripped, so a pasted title cannot spoof
//! row text) and capped; row titles/URLs are cleaned again here even
//! though the stores already clean on write, because restored or
//! imported state is not trusted at render time. Nothing here
//! fetches, and no query ever leaves the device: suggestions are
//! computed from local stores only (no search-engine autocomplete
//! network call, by design).

use crate::library::{clean_display_text, Bookmarks, History};
use crate::reading_list::ReadingList;
use crate::tools::{suggestions_with_reading, Suggestion};
use crate::url::SearchEngine;

/// Rows shown at most (visit rows plus the search fallback).
pub const MAX_OMNIBOX_ROWS: usize = 8;
/// Typed query cap for matching/rendering; longer input still
/// navigates verbatim on Enter, it just stops suggesting.
pub const MAX_OMNIBOX_QUERY_CHARS: usize = 512;

/// One dropdown row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OmniboxRow {
    /// A known page (bookmark / reading list / history, merged).
    Visit(Suggestion),
    /// Search the typed words with the configured engine.
    Search { query: String, engine: SearchEngine },
}

impl OmniboxRow {
    /// Input handed to address parsing when the row is accepted:
    /// the page URL, or the raw words (which parse as a search).
    pub fn accept_input(&self) -> String {
        match self {
            OmniboxRow::Visit(s) => s.url.clone(),
            OmniboxRow::Search { query, .. } => query.clone(),
        }
    }

    /// Primary line: page title (URL when untitled) or the query.
    pub fn title(&self) -> String {
        match self {
            OmniboxRow::Visit(s) if !s.title.trim().is_empty() => s.title.clone(),
            OmniboxRow::Visit(s) => s.url.clone(),
            OmniboxRow::Search { query, .. } => query.clone(),
        }
    }

    /// Secondary line: the URL, or the engine that will search.
    pub fn detail(&self) -> String {
        match self {
            OmniboxRow::Visit(s) => s.url.clone(),
            OmniboxRow::Search { engine, .. } => format!("Search with {}", engine.label()),
        }
    }

    /// Short source badge key for the shell to localize:
    /// "bookmark" / "reading" / "unread" / "history" / "search".
    /// A merged row reports its strongest source.
    pub fn source_key(&self) -> &'static str {
        match self {
            OmniboxRow::Search { .. } => "search",
            OmniboxRow::Visit(s) if s.bookmarked => "bookmark",
            OmniboxRow::Visit(s) if s.unread => "unread",
            OmniboxRow::Visit(s) if s.reading => "reading",
            OmniboxRow::Visit(_) => "history",
        }
    }

    /// Screen-reader label: title, detail and source in one line.
    pub fn a11y_label(&self) -> String {
        format!(
            "{} - {} ({})",
            self.title(),
            self.detail(),
            self.source_key()
        )
    }
}

/// Dropdown state. `highlighted == None` means the typed text
/// itself is the current choice (Enter navigates/searches it).
#[derive(Clone, Debug, Default)]
pub struct Omnibox {
    query: String,
    rows: Vec<OmniboxRow>,
    highlighted: Option<usize>,
    open: bool,
    /// Query the user dismissed with Esc; stays closed until the
    /// typed text differs from it.
    dismissed_for: Option<String>,
}

impl Omnibox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_open(&self) -> bool {
        self.open && !self.rows.is_empty()
    }
    pub fn rows(&self) -> &[OmniboxRow] {
        &self.rows
    }
    pub fn highlighted(&self) -> Option<usize> {
        self.highlighted.filter(|&i| i < self.rows.len())
    }
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Recompute rows for `typed` from the local stores. Closes
    /// (without forgetting an Esc dismissal) on empty/oversized
    /// input. Highlight resets: new rows, no stale selection.
    /// The search fallback row is appended unless the typed text
    /// already parses as a visit row's exact URL.
    pub fn refresh(
        &mut self,
        typed: &str,
        history: &History,
        bookmarks: &Bookmarks,
        reading: &ReadingList,
        engine: SearchEngine,
    ) {
        let cleaned = clean_display_text(typed, MAX_OMNIBOX_QUERY_CHARS);
        let truncated =
            typed.chars().take(MAX_OMNIBOX_QUERY_CHARS + 1).count() > MAX_OMNIBOX_QUERY_CHARS;
        self.highlighted = None;
        self.rows.clear();
        if cleaned.is_empty() || truncated {
            self.query = cleaned;
            self.open = false;
            return;
        }
        if self.dismissed_for.as_deref() == Some(cleaned.as_str()) {
            self.query = cleaned;
            self.open = false;
            return;
        }
        self.dismissed_for = None;
        for mut s in
            suggestions_with_reading(&cleaned, history, bookmarks, reading, MAX_OMNIBOX_ROWS - 1)
        {
            // Render-time cleaning of restored/imported state.
            s.title = clean_display_text(&s.title, 256);
            s.url = clean_display_text(&s.url, 1024);
            if !s.url.is_empty() {
                self.rows.push(OmniboxRow::Visit(s));
            }
        }
        let exact = self
            .rows
            .iter()
            .any(|r| matches!(r, OmniboxRow::Visit(s) if s.url == cleaned));
        if exact {
            self.query = cleaned;
        } else {
            self.query = cleaned.clone();
            self.rows.push(OmniboxRow::Search {
                query: cleaned,
                engine,
            });
        }
        self.open = !self.rows.is_empty();
    }

    /// Esc: close and stay closed for this exact query.
    pub fn dismiss(&mut self) {
        self.open = false;
        self.highlighted = None;
        if !self.query.is_empty() {
            self.dismissed_for = Some(self.query.clone());
        }
    }

    /// Focus lost / navigation started: close, forget dismissal.
    pub fn close(&mut self) {
        self.open = false;
        self.highlighted = None;
        self.dismissed_for = None;
    }

    /// Down: none -> first -> ... -> last -> none (typed text).
    pub fn move_next(&mut self) -> Option<&OmniboxRow> {
        if !self.is_open() {
            return None;
        }
        self.highlighted = match self.highlighted {
            None => Some(0),
            Some(i) if i + 1 < self.rows.len() => Some(i + 1),
            Some(_) => None,
        };
        self.highlighted.map(|i| &self.rows[i])
    }

    /// Up: none -> last -> ... -> first -> none.
    pub fn move_previous(&mut self) -> Option<&OmniboxRow> {
        if !self.is_open() {
            return None;
        }
        self.highlighted = match self.highlighted {
            None => Some(self.rows.len() - 1),
            Some(0) => None,
            Some(i) => Some(i - 1),
        };
        self.highlighted.map(|i| &self.rows[i])
    }

    /// Highlight a row by index (pointer hover); out-of-range
    /// clears instead of panicking on a stale hit rect.
    pub fn highlight(&mut self, index: Option<usize>) {
        self.highlighted = index.filter(|&i| i < self.rows.len());
    }

    /// Enter: the highlighted row's input, or None to navigate
    /// the typed text as-is.
    pub fn accept(&self) -> Option<String> {
        if !self.is_open() {
            return None;
        }
        self.highlighted().map(|i| self.rows[i].accept_input())
    }

    /// Click: accept row `index` (stale indices are refused).
    pub fn accept_index(&self, index: usize) -> Option<String> {
        if !self.is_open() {
            return None;
        }
        self.rows.get(index).map(|r| r.accept_input())
    }

    /// Ghost-text suffix completing the typed prefix to the top
    /// visit row's host (e.g. typed "crabbyf" -> "iles.com").
    /// Only for a single-token, host-like prefix with no scheme,
    /// path or spaces, and only when the completion is a strict
    /// extension -- never rewrites what the user typed.
    pub fn inline_completion(&self) -> Option<String> {
        if !self.is_open() || self.highlighted.is_some() {
            return None;
        }
        let typed = self.query.trim();
        if typed.len() < 2
            || typed.contains(char::is_whitespace)
            || typed.contains("://")
            || typed.contains('/')
        {
            return None;
        }
        for row in &self.rows {
            let OmniboxRow::Visit(s) = row else { continue };
            let host = host_of(&s.url)?;
            let host = host.strip_prefix("www.").unwrap_or(host);
            // ASCII-case-insensitive prefix test in place: no
            // lowercased copy of the typed text or of each host.
            // A byte-prefix match against the typed `str` keeps
            // `typed.len()` on a char boundary of `host`.
            if host.len() > typed.len()
                && host.as_bytes()[..typed.len()].eq_ignore_ascii_case(typed.as_bytes())
            {
                return Some(host[typed.len()..].to_string());
            }
        }
        None
    }
}

/// Host part of an absolute URL, bracket-aware for IPv6.
fn host_of(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    if rest.is_empty() {
        return None;
    }
    if let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']')?;
        return Some(&rest[..end + 2]);
    }
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or("");
    (!host.is_empty()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_completion_folds_host_case() {
        let omni = open("CRABBYF");
        assert_eq!(omni.inline_completion().as_deref(), Some("iles.com"));
        let omni = open("crabbyf");
        assert_eq!(omni.inline_completion().as_deref(), Some("iles.com"));
    }

    fn stores() -> (History, Bookmarks, ReadingList) {
        let mut history = History::new();
        history.record("https://crabbyfiles.com/", "CrabbyFiles", 100);
        history.record("https://crabbyfiles.com/", "CrabbyFiles", 200);
        history.record("https://example.com/crab", "Crab facts", 150);
        let mut bookmarks = Bookmarks::new();
        bookmarks.add("CrabbyFiles home", "https://crabbyfiles.com/", "", 100);
        let mut reading = ReadingList::new();
        reading.save("https://docs.rs/crabby", "Crabby docs", &["crab"], "", 100);
        (history, bookmarks, reading)
    }

    fn open(query: &str) -> Omnibox {
        let (h, b, r) = stores();
        let mut omni = Omnibox::new();
        omni.refresh(query, &h, &b, &r, SearchEngine::DuckDuckGo);
        omni
    }

    #[test]
    fn leap7_rows_merge_sources_and_append_search() {
        let omni = open("crab");
        assert!(omni.is_open());
        // Bookmarked+visited page once, strongest badge first.
        let first = &omni.rows()[0];
        assert_eq!(first.source_key(), "bookmark");
        assert_eq!(first.accept_input(), "https://crabbyfiles.com/");
        assert!(omni
            .rows()
            .iter()
            .any(|r| r.source_key() == "unread" && r.detail().contains("docs.rs")));
        // Search fallback last, accepting it yields the words.
        let last = omni.rows().last().unwrap();
        assert_eq!(last.source_key(), "search");
        assert_eq!(last.accept_input(), "crab");
        assert!(last.detail().contains("DuckDuckGo"));
        assert!(omni.rows().len() <= MAX_OMNIBOX_ROWS);
        // No duplicate URLs among visit rows.
        let mut urls: Vec<&str> = omni
            .rows()
            .iter()
            .filter_map(|r| match r {
                OmniboxRow::Visit(s) => Some(s.url.as_str()),
                _ => None,
            })
            .collect();
        urls.sort();
        urls.dedup();
        assert_eq!(
            urls.len(),
            omni.rows()
                .iter()
                .filter(|r| matches!(r, OmniboxRow::Visit(_)))
                .count()
        );
    }

    #[test]
    fn leap7_keyboard_cycles_through_typed_text() {
        let mut omni = open("crab");
        let n = omni.rows().len();
        assert_eq!(omni.accept(), None, "no highlight = typed text");
        for i in 0..n {
            assert!(omni.move_next().is_some());
            assert_eq!(omni.highlighted(), Some(i));
        }
        assert!(omni.move_next().is_none(), "wraps back to typed text");
        assert_eq!(omni.highlighted(), None);
        // Up from typed text lands on the last row, then walks up.
        assert!(omni.move_previous().is_some());
        assert_eq!(omni.highlighted(), Some(n - 1));
        for i in (0..n - 1).rev() {
            omni.move_previous();
            assert_eq!(omni.highlighted(), Some(i));
        }
        omni.move_previous();
        assert_eq!(omni.highlighted(), None);
        // Highlighted Enter accepts that row.
        omni.move_next();
        assert_eq!(omni.accept().as_deref(), Some("https://crabbyfiles.com/"));
    }

    #[test]
    fn leap7_dismiss_sticks_until_query_changes() {
        let (h, b, r) = stores();
        let mut omni = Omnibox::new();
        omni.refresh("crab", &h, &b, &r, SearchEngine::Bing);
        omni.dismiss();
        assert!(!omni.is_open());
        omni.refresh("crab", &h, &b, &r, SearchEngine::Bing);
        assert!(!omni.is_open(), "same query stays dismissed");
        omni.refresh("crabb", &h, &b, &r, SearchEngine::Bing);
        assert!(omni.is_open(), "edited query reopens");
        omni.close();
        omni.refresh("crabb", &h, &b, &r, SearchEngine::Bing);
        assert!(omni.is_open(), "close forgets dismissal");
    }

    #[test]
    fn leap7_empty_oversized_and_hostile_queries_close() {
        let (h, b, r) = stores();
        let mut omni = Omnibox::new();
        for q in ["", "   ", "\u{202e}\u{0007}"] {
            omni.refresh(q, &h, &b, &r, SearchEngine::Google);
            assert!(!omni.is_open(), "{q:?}");
            assert_eq!(omni.accept(), None);
            assert!(omni.move_next().is_none());
        }
        let huge = "crab ".repeat(400);
        omni.refresh(&huge, &h, &b, &r, SearchEngine::Google);
        assert!(!omni.is_open(), "oversized query stops suggesting");
        // Bidi/control spoofing is stripped from the stored query
        // and therefore from the search row.
        omni.refresh("cra\u{202e}b\u{0007}", &h, &b, &r, SearchEngine::Google);
        assert_eq!(omni.query(), "crab");
        assert!(omni.is_open());
    }

    #[test]
    fn leap7_stale_index_and_highlight_refused() {
        let mut omni = open("crab");
        assert_eq!(omni.accept_index(999), None);
        omni.highlight(Some(999));
        assert_eq!(omni.highlighted(), None);
        omni.highlight(Some(0));
        assert_eq!(
            omni.accept_index(0).as_deref(),
            Some("https://crabbyfiles.com/")
        );
        omni.close();
        assert_eq!(omni.accept_index(0), None, "closed accepts nothing");
    }

    #[test]
    fn leap7_inline_completion_host_prefix_only() {
        let omni = open("crabbyf");
        assert_eq!(omni.inline_completion().as_deref(), Some("iles.com"));
        // Spaces / scheme / path / single char: no ghost text.
        for q in ["crab by", "https://crabbyf", "crabbyf/x", "c"] {
            assert_eq!(open(q).inline_completion(), None, "{q}");
        }
        // Highlighting a row suppresses ghost text (the row wins).
        let mut omni = open("crabbyf");
        omni.move_next();
        assert_eq!(omni.inline_completion(), None);
    }

    #[test]
    fn leap7_exact_url_drops_search_row() {
        let omni = open("https://crabbyfiles.com/");
        assert!(omni.rows().iter().all(|r| r.source_key() != "search"));
    }
}
