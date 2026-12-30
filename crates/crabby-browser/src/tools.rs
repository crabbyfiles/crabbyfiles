//! Find-in-page, reader-mode text extraction, privacy settings,
//! clear-data, and address-bar suggestions.
//!
//! Reader extraction is an honest heuristic stub: it strips
//! script/style/chrome tags from HTML someone hands it and returns
//! readable paragraphs. It does not fetch pages and is not a
//! layout engine; the UI labels it as such.

use crate::library::{html_unescape, Bookmarks, Downloads, History};
use crate::reading_list::ReadingList;
use crate::url::SearchEngine;

// ---------------- find in page ----------------

/// Matches retained at most per search. A one-char query
/// over a huge page otherwise stores one offset per char;
/// past the cap the count is the cap (labeled subset limit,
/// matching browser find bars that stop counting).
pub const MAX_FIND_MATCHES: usize = 100_000;

#[derive(Clone, Debug, Default)]
pub struct FindInPage {
    pub query: String,
    pub case_sensitive: bool,
    pub whole_word: bool,
    matches: Vec<usize>, // byte offsets into the searched text
    // Byte offset one past each match. Tracked separately
    // because case folding can change byte length (Kelvin
    // sign U+212A is 3 bytes, folds to 1-byte 'k'): deriving
    // the end from the query length sliced inside a char
    // or past the text and panicked in whole-word mode.
    match_ends: Vec<usize>,
    current: Option<usize>,
}

impl FindInPage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Search `text`, returning the match count. Overlapping
    /// matches are not counted (standard browser behavior).
    pub fn search(&mut self, text: &str, query: &str) -> usize {
        self.query = query.to_string();
        self.matches.clear();
        self.match_ends.clear();
        self.current = None;
        if query.is_empty() || text.is_empty() {
            return 0;
        }
        // Whole-word is decided inline at match time: the
        // cap binds retained (post-filter) matches. Filtering
        // after a capped raw scan let a run of intra-word
        // matches exhaust the cap and hide a later standalone
        // match entirely.
        let whole_word = self.whole_word;
        let keep = |at: usize, end: usize| {
            !whole_word
                || (text[..at]
                    .chars()
                    .next_back()
                    .map(|c| !c.is_alphanumeric() && c != '_')
                    .unwrap_or(true)
                    && text[end..]
                        .chars()
                        .next()
                        .map(|c| !c.is_alphanumeric() && c != '_')
                        .unwrap_or(true))
        };
        if self.case_sensitive {
            let mut from = 0;
            while self.matches.len() < MAX_FIND_MATCHES {
                let Some(rel) = text[from..].find(query) else {
                    break;
                };
                let at = from + rel;
                let end = at + query.len();
                if keep(at, end) {
                    self.matches.push(at);
                    self.match_ends.push(end);
                }
                from = end;
            }
        } else {
            // KMP over chars, equality by full lowercase
            // sequence: the naive rescan was quadratic on
            // repetitive text/query pairs (a*100k vs
            // a*50k+b), and collecting every (offset, char)
            // amplified the resident text. A ring of the
            // last needle-length offsets gives match starts
            // without materializing the haystack.
            let needle: Vec<char> = query.chars().collect();
            let eq = |a: char, b: char| a.to_lowercase().eq(b.to_lowercase());
            let mut pi = vec![0usize; needle.len()];
            let mut k = 0usize;
            for i in 1..needle.len() {
                while k > 0 && !eq(needle[i], needle[k]) {
                    k = pi[k - 1];
                }
                if eq(needle[i], needle[k]) {
                    k += 1;
                }
                pi[i] = k;
            }
            let mut offsets: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
            let mut j = 0usize;
            for (at, c) in text.char_indices() {
                if self.matches.len() >= MAX_FIND_MATCHES {
                    break;
                }
                offsets.push_back(at);
                if offsets.len() > needle.len() {
                    offsets.pop_front();
                }
                while j > 0 && !eq(c, needle[j]) {
                    j = pi[j - 1];
                }
                if eq(c, needle[j]) {
                    j += 1;
                }
                if j == needle.len() {
                    let start = offsets.front().copied().unwrap_or(at);
                    let end = at + c.len_utf8();
                    if keep(start, end) {
                        self.matches.push(start);
                        self.match_ends.push(end);
                    }
                    // Non-overlapping: restart after the match.
                    j = 0;
                    offsets.clear();
                }
            }
        }
        if !self.matches.is_empty() {
            self.current = Some(0);
        }
        self.matches.len()
    }

    pub fn count(&self) -> usize {
        self.matches.len()
    }
    pub fn matches(&self) -> &[usize] {
        &self.matches
    }
    pub fn current_offset(&self) -> Option<usize> {
        self.current.map(|i| self.matches[i])
    }
    /// "3 of 12" for the find bar; "No results" when empty.
    pub fn label(&self) -> String {
        match self.current {
            Some(i) => format!("{} of {}", i + 1, self.matches.len()),
            None if self.query.is_empty() => String::new(),
            None => "No results".to_string(),
        }
    }
    pub fn next(&mut self) -> Option<usize> {
        if self.matches.is_empty() {
            return None;
        }
        let i = (self.current.unwrap_or(0) + 1) % self.matches.len();
        self.current = Some(i);
        Some(self.matches[i])
    }
    pub fn previous(&mut self) -> Option<usize> {
        if self.matches.is_empty() {
            return None;
        }
        let n = self.matches.len();
        let i = (self.current.unwrap_or(0) + n - 1) % n;
        self.current = Some(i);
        Some(self.matches[i])
    }
    pub fn current_index(&self) -> Option<usize> {
        self.current
    }
    pub fn clear(&mut self) {
        self.query.clear();
        self.matches.clear();
        self.match_ends.clear();
        self.current = None;
    }
}

// ---------------- reader mode (heuristic stub) ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderDoc {
    pub title: String,
    pub paragraphs: Vec<String>,
    pub word_count: usize,
}

impl ReaderDoc {
    pub fn reading_minutes(&self) -> usize {
        (self.word_count / 200).max(1)
    }
    pub fn plain_text(&self) -> String {
        self.paragraphs.join("\n\n")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderTheme {
    Paper,
    Sepia,
    Dark,
}

impl ReaderTheme {
    pub fn label(self) -> &'static str {
        match self {
            ReaderTheme::Paper => "Paper",
            ReaderTheme::Sepia => "Sepia",
            ReaderTheme::Dark => "Dark",
        }
    }
    pub fn next(self) -> Self {
        match self {
            ReaderTheme::Paper => ReaderTheme::Sepia,
            ReaderTheme::Sepia => ReaderTheme::Dark,
            ReaderTheme::Dark => ReaderTheme::Paper,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ReaderTheme::Paper => "paper",
            ReaderTheme::Sepia => "sepia",
            ReaderTheme::Dark => "dark",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "paper" => Some(ReaderTheme::Paper),
            "sepia" => Some(ReaderTheme::Sepia),
            "dark" => Some(ReaderTheme::Dark),
            _ => None,
        }
    }
}

/// Reader display preferences, persisted in the profile.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ReaderPrefs {
    /// Body font size in px, 13..=24.
    pub font_px: f32,
    /// Column width in px, 520..=920.
    pub column_px: f32,
    pub theme: ReaderTheme,
}

impl Default for ReaderPrefs {
    fn default() -> Self {
        Self {
            font_px: 15.5,
            column_px: 680.0,
            theme: ReaderTheme::Paper,
        }
    }
}

impl ReaderPrefs {
    pub fn adjust_font(&mut self, delta: f32) {
        self.font_px = (self.font_px + delta).clamp(13.0, 24.0);
    }
    pub fn adjust_width(&mut self, delta: f32) {
        self.column_px = (self.column_px + delta).clamp(520.0, 920.0);
    }
    pub fn to_config_string(&self) -> String {
        format!(
            "font={:.1};width={:.0};theme={}",
            self.font_px,
            self.column_px,
            self.theme.name()
        )
    }
    pub fn from_config_string(text: &str) -> Self {
        let mut prefs = ReaderPrefs::default();
        for part in text.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                match k.trim() {
                    "font" => {
                        if let Ok(n) = v.trim().parse::<f32>() {
                            prefs.font_px = n.clamp(13.0, 24.0);
                        }
                    }
                    "width" => {
                        if let Ok(n) = v.trim().parse::<f32>() {
                            prefs.column_px = n.clamp(520.0, 920.0);
                        }
                    }
                    "theme" => {
                        if let Some(t) = ReaderTheme::from_name(v.trim()) {
                            prefs.theme = t;
                        }
                    }
                    _ => {}
                }
            }
        }
        prefs
    }
}

const DROP_TAGS: [&str; 10] = [
    "script", "style", "nav", "header", "footer", "aside", "form", "noscript", "svg", "iframe",
];

/// Extract readable text from an HTML string. Block elements
/// (`p`, `h1`-`h3`, `li`, `blockquote`) become paragraphs;
/// chrome/script/style subtrees are dropped. This is a text
/// heuristic, not rendering — links, images and layout are lost.
///
/// Single pass, ASCII-case-insensitive tag matching. The
/// previous spelling lowercased the whole document per
/// dropped element and `replace_range`d it out (quadratic
/// on many small script/nav blocks, and lowercasing can
/// change byte lengths, so offsets taken from the lowered
/// copy could slice the original inside a char), then
/// rescanned the remainder for every block-tag kind per
/// paragraph (quadratic when a kind is absent).
pub fn extract_reader(html: &str) -> ReaderDoc {
    const BLOCK_TAGS: [&str; 6] = ["p", "h1", "h2", "h3", "li", "blockquote"];
    let bytes = html.as_bytes();
    let mut title = String::new();
    let mut title_seen = false;
    let mut in_title = false;
    let mut title_text = String::new();
    // Dropped subtrees, by tag name; nesting counts, so a
    // nested same-tag element cannot end the drop early and
    // leak the rest of the chrome into the text.
    let mut drop_stack: Vec<&'static str> = Vec::new();
    let mut paragraphs: Vec<String> = Vec::new();
    // Current open block element and its collected text
    // (tags inside become spaces, as strip-tags did).
    let mut block: Option<(&'static str, String)> = None;
    // All visible text, for the no-paragraphs fallback.
    // Collection stops once a paragraph exists.
    let mut fallback = String::new();

    let push_text = |text: &str,
                         block: &mut Option<(&'static str, String)>,
                         fallback: &mut String,
                         paragraphs_empty: bool| {
        if let Some((_, inner)) = block {
            inner.push_str(text);
        }
        if paragraphs_empty {
            fallback.push_str(text);
        }
    };

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next = html[i..]
                .find('<')
                .map(|rel| i + rel)
                .unwrap_or(bytes.len());
            if drop_stack.is_empty() {
                if in_title {
                    title_text.push_str(&html[i..next]);
                }
                let empty = paragraphs.is_empty();
                push_text(&html[i..next], &mut block, &mut fallback, empty);
            }
            i = next;
            continue;
        }
        // Comment: skip to `-->`, not the first `>`.
        if html[i..].starts_with("<!--") {
            i = html[i + 4..]
                .find("-->")
                .map(|rel| i + 4 + rel + 3)
                .unwrap_or(bytes.len());
            continue;
        }
        let mut j = i + 1;
        let closing = j < bytes.len() && bytes[j] == b'/';
        if closing {
            j += 1;
        }
        let name_start = j;
        while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if j == name_start {
            // Not a tag (`< `, `<!doctype`, `<?`): for `!`/`?`
            // skip the declaration; a bare `<` is text.
            if j < bytes.len() && (bytes[j] == b'!' || bytes[j] == b'?') {
                i = html[j..]
                    .find('>')
                    .map(|rel| j + rel + 1)
                    .unwrap_or(bytes.len());
            } else {
                if drop_stack.is_empty() {
                    if in_title {
                        title_text.push('<');
                    }
                    let empty = paragraphs.is_empty();
                    push_text("<", &mut block, &mut fallback, empty);
                }
                i += 1;
            }
            continue;
        }
        let name = &html[name_start..j];
        // Tag boundary: the byte after the name must not
        // extend it (`<paragraph>` is not `<p>`, `<scriptx>`
        // is not `<script>`).
        let boundary =
            j >= bytes.len() || matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/');
        // End of tag, respecting quoted attribute values.
        let mut k = j;
        let mut quote = 0u8;
        while k < bytes.len() {
            let b = bytes[k];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                break;
            }
            k += 1;
        }
        i = if k < bytes.len() { k + 1 } else { bytes.len() };
        if !boundary {
            continue;
        }
        let lower_name = |want: &str| name.eq_ignore_ascii_case(want);
        if let Some(drop) = DROP_TAGS.iter().find(|t| lower_name(t)) {
            if closing {
                if drop_stack.last() == Some(drop) {
                    drop_stack.pop();
                } else if let Some(pos) = drop_stack.iter().rposition(|t| t == drop) {
                    // Misnested close: drop through the match.
                    drop_stack.truncate(pos);
                }
            } else {
                drop_stack.push(drop);
            }
            continue;
        }
        if !drop_stack.is_empty() {
            continue;
        }
        if lower_name("title") {
            if closing {
                if in_title {
                    in_title = false;
                    title = collapse_ws(&html_unescape(&title_text));
                }
            } else if !title_seen {
                title_seen = true;
                in_title = true;
            }
            continue;
        }
        if let Some(tag) = BLOCK_TAGS.iter().find(|t| lower_name(t)) {
            if closing {
                if block.as_ref().is_some_and(|(open, _)| open == tag) {
                    let (_, inner) = block.take().unwrap();
                    let text = collapse_ws(&html_unescape(&inner));
                    if text.chars().take(2).count() >= 2 {
                        paragraphs.push(text);
                    }
                }
                continue;
            }
            if block.is_none() {
                block = Some((tag, String::new()));
                continue;
            }
            // Nested block open inside a block: a tag, hence
            // a space in the collected text (below).
        }
        // Any other tag is a word separator in collected text.
        if in_title {
            title_text.push(' ');
        }
        let empty = paragraphs.is_empty();
        push_text(" ", &mut block, &mut fallback, empty);
    }
    // Unclosed title/block at EOF: keep what was collected
    // rather than discarding the tail of the document.
    if in_title && title.is_empty() {
        title = collapse_ws(&html_unescape(&title_text));
    }
    if let Some((_, inner)) = block.take() {
        let text = collapse_ws(&html_unescape(&inner));
        if text.chars().take(2).count() >= 2 {
            paragraphs.push(text);
        }
    }
    if paragraphs.is_empty() {
        let text = collapse_ws(&html_unescape(&fallback));
        if !text.is_empty() {
            paragraphs.push(text);
        }
    }
    let word_count = paragraphs
        .iter()
        .map(|p| p.split_whitespace().count())
        .sum();
    ReaderDoc {
        title,
        paragraphs,
        word_count,
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------- privacy ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackingProtection {
    Off,
    Standard,
    Strict,
}

impl TrackingProtection {
    pub fn label(self) -> &'static str {
        match self {
            TrackingProtection::Off => "Off",
            TrackingProtection::Standard => "Standard",
            TrackingProtection::Strict => "Strict",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            TrackingProtection::Off => "Trackers are not blocked",
            TrackingProtection::Standard => "Known trackers blocked in private windows",
            TrackingProtection::Strict => "Known trackers and fingerprinting blocked everywhere",
        }
    }
    pub fn all() -> [TrackingProtection; 3] {
        [
            TrackingProtection::Off,
            TrackingProtection::Standard,
            TrackingProtection::Strict,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacySettings {
    pub tracking_protection: TrackingProtection,
    pub block_third_party_cookies: bool,
    pub do_not_track: bool,
    pub https_only: bool,
    pub clear_on_exit: bool,
    pub search_engine: SearchEngine,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            tracking_protection: TrackingProtection::Standard,
            block_third_party_cookies: true,
            do_not_track: false,
            https_only: true,
            clear_on_exit: false,
            search_engine: SearchEngine::DuckDuckGo,
        }
    }
}

impl PrivacySettings {
    /// Would this URL be upgraded under HTTPS-only mode?
    pub fn should_upgrade_to_https(&self, scheme: &str, is_local: bool) -> bool {
        self.https_only && scheme == "http" && !is_local
    }

    pub fn to_config_string(&self) -> String {
        format!(
            "tracking_protection={}\nblock_third_party_cookies={}\ndo_not_track={}\n\
             https_only={}\nclear_on_exit={}\nsearch_engine={}\n",
            match self.tracking_protection {
                TrackingProtection::Off => "off",
                TrackingProtection::Standard => "standard",
                TrackingProtection::Strict => "strict",
            },
            self.block_third_party_cookies,
            self.do_not_track,
            self.https_only,
            self.clear_on_exit,
            self.search_engine.name(),
        )
    }

    pub fn from_config_string(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let flag = value == "true";
            match key.trim() {
                "tracking_protection" => {
                    s.tracking_protection = match value {
                        "off" => TrackingProtection::Off,
                        "strict" => TrackingProtection::Strict,
                        _ => TrackingProtection::Standard,
                    }
                }
                "block_third_party_cookies" => s.block_third_party_cookies = flag,
                "do_not_track" => s.do_not_track = flag,
                "https_only" => s.https_only = flag,
                "clear_on_exit" => s.clear_on_exit = flag,
                "search_engine" => {
                    if let Some(engine) = SearchEngine::from_name(value) {
                        s.search_engine = engine;
                    }
                }
                _ => {}
            }
        }
        s
    }
}

/// Cookie/cache counts snapshot. The real stores live in
/// `crate::netstate` (engine-owned); the shell/agent refresh this
/// snapshot from them and clear-data empties the real stores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataStores {
    pub cookie_count: usize,
    pub cache_bytes: u64,
    pub storage_origins: usize,
    pub storage_entries: usize,
    /// Service worker registrations + Cache Storage entries
    /// (Leap-17; cleared with the service-workers selection).
    pub service_worker_registrations: usize,
    pub cache_storage_entries: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearSelection {
    pub history: bool,
    pub downloads: bool,
    pub cookies: bool,
    pub cache: bool,
    pub storage: bool,
    /// Service worker registrations + Cache Storage. A
    /// cleared site must not keep a worker (spec storage
    /// partitioning), so this defaults on with storage.
    pub service_workers: bool,
}

impl Default for ClearSelection {
    fn default() -> Self {
        Self {
            history: true,
            downloads: false,
            cookies: true,
            cache: true,
            storage: true,
            service_workers: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearReport {
    pub history_removed: usize,
    pub downloads_removed: usize,
    pub cookies_removed: usize,
    pub cache_bytes_removed: u64,
    pub storage_entries_removed: usize,
    pub service_workers_removed: usize,
    pub cache_storage_entries_removed: usize,
}

pub fn apply_clear(
    selection: ClearSelection,
    history: &mut History,
    downloads: &mut Downloads,
    stores: &mut DataStores,
) -> ClearReport {
    let mut report = ClearReport::default();
    if selection.history {
        report.history_removed = history.clear();
    }
    if selection.downloads {
        report.downloads_removed = downloads.clear_all();
    }
    if selection.cookies {
        report.cookies_removed = stores.cookie_count;
        stores.cookie_count = 0;
    }
    if selection.cache {
        report.cache_bytes_removed = stores.cache_bytes;
        stores.cache_bytes = 0;
    }
    if selection.storage {
        report.storage_entries_removed = stores.storage_entries;
        stores.storage_origins = 0;
        stores.storage_entries = 0;
    }
    if selection.service_workers {
        report.service_workers_removed = stores.service_worker_registrations;
        report.cache_storage_entries_removed = stores.cache_storage_entries;
        stores.service_worker_registrations = 0;
        stores.cache_storage_entries = 0;
    }
    report
}

// ---------------- suggestions ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub url: String,
    pub title: String,
    pub bookmarked: bool,
    /// Saved for later in the reading list.
    pub reading: bool,
    /// Reading-list item not yet read (implies `reading`).
    pub unread: bool,
    pub visit_count: u32,
}

/// Address-bar dropdown: bookmarks first, then unread
/// reading-list items, then read ones, then history by visit
/// count. Token-AND match on URL/title (reading items also
/// match tags/notes), deduped by URL with source flags
/// merged, so a page that is bookmarked, saved for later
/// and visited appears once with all three facts.
pub fn suggestions_with_reading(
    query: &str,
    history: &History,
    bookmarks: &Bookmarks,
    reading: &ReadingList,
    limit: usize,
) -> Vec<Suggestion> {
    if query.trim().is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut out: Vec<Suggestion> = Vec::new();
    let push = |out: &mut Vec<Suggestion>, candidate: Suggestion| match out
        .iter_mut()
        .find(|s| s.url == candidate.url)
    {
        Some(existing) => {
            existing.bookmarked |= candidate.bookmarked;
            existing.reading |= candidate.reading;
            existing.unread |= candidate.unread;
            existing.visit_count = existing.visit_count.max(candidate.visit_count);
        }
        None => out.push(candidate),
    };
    for b in bookmarks.search(query) {
        push(
            &mut out,
            Suggestion {
                url: b.url.clone(),
                title: b.title.clone(),
                bookmarked: true,
                reading: false,
                unread: false,
                visit_count: 0,
            },
        );
    }
    // Unread first: saved-and-not-yet-read is the strongest
    // "take me back there" signal after a bookmark.
    let mut reading_hits = reading.search(query);
    reading_hits.sort_by_key(|i| !i.is_unread());
    for item in reading_hits {
        push(
            &mut out,
            Suggestion {
                url: item.url.clone(),
                title: item.title.clone(),
                bookmarked: false,
                reading: true,
                unread: item.is_unread(),
                visit_count: 0,
            },
        );
    }
    let mut from_history: Vec<Suggestion> = history
        .search(query)
        .into_iter()
        .map(|e| Suggestion {
            url: e.url.clone(),
            title: e.title.clone(),
            bookmarked: false,
            reading: false,
            unread: false,
            visit_count: e.visit_count,
        })
        .collect();
    from_history.sort_by_key(|s| std::cmp::Reverse(s.visit_count));
    for candidate in from_history {
        push(&mut out, candidate);
    }
    out.truncate(limit);
    out
}

/// Bookmarks + history only; prefer
/// [`suggestions_with_reading`] where the reading list is
/// available (the address bar).
pub fn suggestions(
    query: &str,
    history: &History,
    bookmarks: &Bookmarks,
    limit: usize,
) -> Vec<Suggestion> {
    suggestions_with_reading(query, history, bookmarks, &ReadingList::new(), limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_counts_wraps_and_labels() {
        let mut f = FindInPage::new();
        assert_eq!(f.search("Crab crab CRAB crabby", "crab"), 4);
        assert_eq!(f.label(), "1 of 4");
        assert_eq!(f.next(), Some(5));
        f.next();
        f.next();
        assert_eq!(f.label(), "4 of 4");
        assert_eq!(f.next(), Some(0)); // wraps
        assert_eq!(f.previous(), Some(15));
        assert_eq!(f.search("hello", "xyz"), 0);
        assert_eq!(f.label(), "No results");
        f.clear();
        assert_eq!(f.label(), "");
    }

    #[test]
    fn find_case_sensitive_and_unicode_offsets() {
        let mut f = FindInPage::new();
        f.case_sensitive = true;
        assert_eq!(f.search("Crab crab", "crab"), 1);
        f.case_sensitive = false;
        // 'É' lowercases to 'é' (same byte length here); offsets must
        // point at the original text.
        let text = "café CAFÉ";
        assert_eq!(f.search(text, "café"), 2);
        assert_eq!(&text[f.matches()[1]..f.matches()[1] + 5], "CAFÉ");
    }

    #[test]
    fn reader_extracts_paragraphs_and_drops_chrome() {
        let html = r#"<html><head><title>  Crab &amp; Friends </title>
            <style>p{color:red}</style></head><body>
            <nav><p>Menu link text</p></nav>
            <script>var x = "<p>not text</p>";</script>
            <h1>The Tide Pools</h1>
            <p>Crabs &lt;love&gt;   tide pools
               at dawn.</p>
            <p>Second paragraph with <a href="/x">a link</a> inside.</p>
            <footer><p>Copyright nobody</p></footer>
            </body></html>"#;
        let doc = extract_reader(html);
        assert_eq!(doc.title, "Crab & Friends");
        assert_eq!(
            doc.paragraphs,
            vec![
                "The Tide Pools".to_string(),
                "Crabs <love> tide pools at dawn.".to_string(),
                "Second paragraph with a link inside.".to_string(),
            ]
        );
        assert!(doc.word_count >= 12);
        assert_eq!(doc.reading_minutes(), 1);
    }

    #[test]
    fn reader_fallback_plain_text() {
        let doc = extract_reader("<body>Just some words here</body>");
        assert_eq!(doc.paragraphs, vec!["Just some words here".to_string()]);
        assert!(extract_reader("").paragraphs.is_empty());
    }

    #[test]
    fn privacy_defaults_and_config_roundtrip() {
        let s = PrivacySettings::default();
        assert_eq!(s.tracking_protection, TrackingProtection::Standard);
        assert!(s.https_only && s.block_third_party_cookies);
        assert!(s.should_upgrade_to_https("http", false));
        assert!(!s.should_upgrade_to_https("http", true));
        assert!(!s.should_upgrade_to_https("https", false));

        let custom = PrivacySettings {
            tracking_protection: TrackingProtection::Strict,
            do_not_track: true,
            search_engine: SearchEngine::Bing,
            ..PrivacySettings::default()
        };
        let parsed = PrivacySettings::from_config_string(&custom.to_config_string());
        assert_eq!(parsed, custom);
        // Unknown keys and junk lines are ignored.
        assert_eq!(
            PrivacySettings::from_config_string("nonsense\nhttps_only=false\n").https_only,
            false
        );
    }

    #[test]
    fn clear_data_reports_counts() {
        let mut h = History::new();
        h.record("https://example.com/", "Example", 1);
        let mut d = Downloads::new();
        d.start("https://example.com/a.zip", Some(10), 1);
        let mut stores = DataStores {
            cookie_count: 42,
            cache_bytes: 1024,
            storage_origins: 2,
            storage_entries: 7,
            service_worker_registrations: 3,
            cache_storage_entries: 11,
        };
        let report = apply_clear(ClearSelection::default(), &mut h, &mut d, &mut stores);
        assert_eq!(report.history_removed, 1);
        assert_eq!(report.downloads_removed, 0); // not selected
        assert_eq!(report.cookies_removed, 42);
        assert_eq!(report.cache_bytes_removed, 1024);
        assert_eq!(report.storage_entries_removed, 7);
        assert_eq!(report.service_workers_removed, 3);
        assert_eq!(report.cache_storage_entries_removed, 11);
        assert_eq!(d.len(), 1);
        assert_eq!(stores, DataStores::default());
    }

    #[test]
    fn suggestions_bookmarks_first_then_visits() {
        let mut h = History::new();
        h.record("https://crabbyfiles.com/", "CrabbyFiles", 1);
        h.record("https://crabbyfiles.com/", "CrabbyFiles", 2);
        h.record("https://example.com/crab", "Crab page", 3);
        let mut b = Bookmarks::new();
        b.add("CrabbyFiles home", "https://crabbyfiles.com/", "", 1);
        b.add("Crab recipes", "https://recipes.example/", "", 1);
        let s = suggestions("crab", &h, &b, 10);
        assert_eq!(s.len(), 3);
        assert!(s[0].bookmarked && s[1].bookmarked);
        // crabbyfiles.com appears once (as the bookmark).
        assert_eq!(
            s.iter()
                .filter(|x| x.url == "https://crabbyfiles.com/")
                .count(),
            1
        );
        assert_eq!(s[2].url, "https://example.com/crab");
        assert!(suggestions("", &h, &b, 10).is_empty());
        assert_eq!(suggestions("crab", &h, &b, 1).len(), 1);
    }

    #[test]
    fn find_whole_word_and_reader_prefs() {
        let mut f = FindInPage::new();
        assert_eq!(f.search("crab crabby crab", "crab"), 3);
        f.whole_word = true;
        assert_eq!(f.search("crab crabby crab", "crab"), 2);
        f.case_sensitive = true;
        assert_eq!(f.search("Crab crab", "crab"), 1);
        let mut prefs = ReaderPrefs::default();
        prefs.adjust_font(10.0);
        assert_eq!(prefs.font_px, 24.0);
        prefs.theme = ReaderTheme::Sepia;
        let back = ReaderPrefs::from_config_string(&prefs.to_config_string());
        assert_eq!(back, prefs);
        assert_eq!(
            ReaderPrefs::from_config_string("junk"),
            ReaderPrefs::default()
        );
    }

    #[test]
    fn leap6_suggestions_include_reading_list_merged() {
        let mut h = History::new();
        h.record("https://crabbyfiles.com/", "CrabbyFiles", 1);
        h.record("https://crabbyfiles.com/", "CrabbyFiles", 2);
        h.record("https://example.com/crab", "Crab page", 3);
        let mut b = Bookmarks::new();
        b.add("CrabbyFiles home", "https://crabbyfiles.com/", "", 1);
        let mut r = crate::reading_list::ReadingList::new();
        // Same page bookmarked + saved + visited: one row,
        // all flags merged.
        r.save("https://crabbyfiles.com/", "CrabbyFiles", &[], "", 5)
            .unwrap();
        let read_id = r
            .save("https://read.example/crab", "Read crab", &["crab"], "", 6)
            .unwrap();
        r.mark_read(read_id, 7);
        r.save(
            "https://unread.example/x",
            "Later",
            &["crab"],
            "crab note",
            8,
        )
        .unwrap();
        let s = suggestions_with_reading("crab", &h, &b, &r, 10);
        assert_eq!(s.len(), 4);
        assert!(s[0].bookmarked && s[0].reading && s[0].unread);
        assert_eq!(s[0].visit_count, 2);
        // Unread reading before read reading before history.
        assert_eq!(s[1].url, "https://unread.example/x");
        assert!(s[1].reading && s[1].unread);
        assert_eq!(s[2].url, "https://read.example/crab");
        assert!(s[2].reading && !s[2].unread);
        assert_eq!(s[3].url, "https://example.com/crab");
        assert!(!s[3].reading && !s[3].bookmarked);
        // Token-AND across reading tags/notes.
        assert_eq!(
            suggestions_with_reading("crab note", &h, &b, &r, 10).len(),
            1
        );
        assert!(suggestions_with_reading("crab", &h, &b, &r, 0).is_empty());
    }

    #[test]
    fn chief0841_find_whole_word_fold_length_and_cap() {
        // Kelvin sign (3 bytes) folds to 'k' (1 byte): whole
        // word used the query byte length for the match end
        // and panicked slicing past/inside the char.
        let mut f = FindInPage::new();
        f.whole_word = true;
        assert_eq!(f.search("k", "\u{212a}"), 1);
        assert_eq!(f.search("\u{212a}", "k"), 1);
        assert_eq!(f.search("akb", "\u{212a}"), 0);
        // Repetitive near-match stays linear (KMP) and the
        // retained match count is capped.
        let text = "a".repeat(200_000);
        let query = format!("{}b", "a".repeat(50_000));
        assert_eq!(f.search(&text, &query), 0);
        f.whole_word = false;
        assert_eq!(f.search(&text, "a"), MAX_FIND_MATCHES);
        assert_eq!(f.count(), MAX_FIND_MATCHES);
    }

    #[test]
    fn chief1011_find_whole_word_cap_binds_retained_matches() {
        // Remy repro: 100,000 intra-word matches must not
        // exhaust the cap before the standalone match.
        let text = format!("{} a", "a".repeat(MAX_FIND_MATCHES));
        for case_sensitive in [false, true] {
            let mut f = FindInPage::new();
            f.whole_word = true;
            f.case_sensitive = case_sensitive;
            assert_eq!(f.search(&text, "a"), 1, "case_sensitive={case_sensitive}");
            assert_eq!(f.matches(), &[MAX_FIND_MATCHES + 1]);
        }
        // Retained matches still cap at MAX_FIND_MATCHES.
        let mut f = FindInPage::new();
        f.whole_word = true;
        let text = "a ".repeat(MAX_FIND_MATCHES + 10);
        assert_eq!(f.search(&text, "a"), MAX_FIND_MATCHES);
    }

    #[test]
    fn chief1011_reader_linear_shapes_and_fold_offsets() {
        // Many dropped blocks + many paragraphs with no
        // blockquote: the old per-element/per-paragraph
        // rescans were quadratic on exactly this shape.
        let mut html = String::from("<html><head><title>İ Title</title></head><body>");
        for i in 0..2_000 {
            html.push_str(&format!("<script>var x{i} = '<p>junk</p>';</script>"));
            html.push_str(&format!("<p>Paragraph {i} text</p>"));
        }
        html.push_str("</body></html>");
        let doc = extract_reader(&html);
        assert_eq!(doc.title, "İ Title");
        assert_eq!(doc.paragraphs.len(), 2_000);
        assert_eq!(doc.paragraphs[0], "Paragraph 0 text");
        assert_eq!(doc.paragraphs[1_999], "Paragraph 1999 text");
        // Nested chrome does not leak its tail.
        let doc = extract_reader("<nav><nav>inner</nav>leaked?</nav><p>Real text here</p>");
        assert_eq!(doc.paragraphs, vec!["Real text here".to_string()]);
        // Unclosed final block keeps its text.
        let doc = extract_reader("<p>First para</p><p>Second para");
        assert_eq!(
            doc.paragraphs,
            vec!["First para".to_string(), "Second para".to_string()]
        );
    }
}
