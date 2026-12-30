//! Unified search model: one item type across apps, files,
//! settings, actions, calculator and clipboard; a provider
//! trait; fuzzy ranking with frecency (frequency + recency);
//! and a small persistent history. UI-free and dependency-free
//! so the GUI and the agent API share exactly one ranking.

use std::collections::HashMap;

/// Hard bounds so a hostile query, provider, or history file
/// cannot turn one keystroke into unbounded work. The agent
/// API applies tighter caps on top of these.
pub const MAX_SEARCH_QUERY_CHARS: usize = 1_024;
pub const MAX_QUERY_TOKENS: usize = 32;
pub const MAX_CANDIDATES: usize = 20_000;
pub const MAX_ITEM_ID_CHARS: usize = 2_048;
pub const MAX_ITEM_TITLE_CHARS: usize = 512;
pub const MAX_HISTORY_ENTRIES: usize = 10_000;
/// Copy payloads are targets too: an oversized one rejects
/// the item instead of being truncated into different text.
pub const MAX_COPY_TEXT_CHARS: usize = 262_144;
const MAX_FUZZY_QUERY_CHARS: usize = 512;
const MAX_FUZZY_TEXT_CHARS: usize = 8_192;
const MAX_KEYWORDS_SCORED: usize = 32;

// ---------- categories ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    App,
    File,
    Setting,
    Action,
    Calculator,
    Clipboard,
    SavedSearch,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::App,
        Category::File,
        Category::Setting,
        Category::Action,
        Category::Calculator,
        Category::Clipboard,
        Category::SavedSearch,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Category::App => "Apps",
            Category::File => "Files",
            Category::Setting => "Settings",
            Category::Action => "Actions",
            Category::Calculator => "Calculator",
            Category::Clipboard => "Clipboard",
            Category::SavedSearch => "Saved",
        }
    }
    pub fn singular(self) -> &'static str {
        match self {
            Category::App => "App",
            Category::File => "File",
            Category::Setting => "Setting",
            Category::Action => "Action",
            Category::Calculator => "Calculator",
            Category::Clipboard => "Clipboard",
            Category::SavedSearch => "Saved search",
        }
    }
    /// Query prefix that scopes search to this category.
    pub fn prefix(self) -> &'static str {
        match self {
            Category::App => "app:",
            Category::File => "file:",
            Category::Setting => "set:",
            Category::Action => "act:",
            Category::Calculator => "=",
            Category::Clipboard => "clip:",
            Category::SavedSearch => "saved:",
        }
    }
    /// Ranking prior so a strong match in the category people
    /// usually mean beats a slightly stronger literal match
    /// elsewhere (e.g. query "terminal" prefers the Terminal
    /// app over a file named "terminal-notes.txt", whose
    /// title prefix would otherwise win).
    fn weight(self) -> i32 {
        match self {
            Category::Calculator => 300,
            Category::App => 260,
            Category::Action => 210,
            Category::Setting => 160,
            Category::File => 60,
            Category::Clipboard => 20,
            // A named query the user saved on purpose, but
            // re-running it only rewrites the query: below
            // direct actions/settings, above raw files.
            Category::SavedSearch => 140,
        }
    }
}

// ---------- honest provider status ----------

/// How real a provider's data is. Shown in the UI next to
/// every result and in the provider strip, so demo/stub data
/// is never mistaken for live OS data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceStatus {
    /// Real data read from this machine at startup.
    Live,
    /// Seeded fixture data (demo mode / tests).
    Demo,
    /// Built-in catalog; the underlying OS/shell hookup does
    /// not exist yet, so executing explains instead of acting.
    Catalog,
    /// Provider exists but is not wired to its data source.
    NotWired,
}

impl SourceStatus {
    pub fn label(self) -> &'static str {
        match self {
            SourceStatus::Live => "Live",
            SourceStatus::Demo => "Demo data",
            SourceStatus::Catalog => "Catalog only",
            SourceStatus::NotWired => "Not wired yet",
        }
    }
    pub fn is_real(self) -> bool {
        matches!(self, SourceStatus::Live)
    }
}

// ---------- items & actions ----------

#[derive(Clone, Debug, PartialEq)]
pub enum ItemAction {
    /// Launch an app by catalog/installed id (host spawns).
    LaunchApp(String),
    /// Open a file/folder path (host xdg-open).
    OpenPath(String),
    /// Open a settings page by slug (host spawns crabby-shell).
    OpenSetting(String),
    /// Run a named action; theme/clear-recents are real inside
    /// the overlay, system actions run via the host plan.
    RunAction(String),
    /// Copy text to the clipboard (real, via the platform).
    CopyText(String),
    /// Apply a saved search by name: the overlay replaces
    /// its query with the saved one (and records the run);
    /// nothing else executes. The query text itself lives
    /// in the saved-searches store, never in the action, so
    /// a stale item cannot smuggle a different query.
    ApplySavedSearch(String),
    /// Informational row; Enter only explains.
    Info,
}

impl ItemAction {
    pub fn verb(&self) -> &'static str {
        match self {
            ItemAction::LaunchApp(_) => "Launch",
            ItemAction::OpenPath(_) => "Open",
            ItemAction::OpenSetting(_) => "Open setting",
            ItemAction::RunAction(_) => "Run",
            ItemAction::CopyText(_) => "Copy",
            ItemAction::ApplySavedSearch(_) => "Run search",
            ItemAction::Info => "Details",
        }
    }
    /// Actions that destroy state need confirmation in the
    /// agent API and a confirm step in the GUI.
    pub fn is_destructive(&self) -> bool {
        matches!(self, ItemAction::RunAction(id)
            if matches!(id.as_str(), "empty-trash" | "clear-recents" | "restart" | "shut-down"))
    }
    /// Actions an agent caller must confirm when the host
    /// requires confirmation: destructive ones, plus
    /// screenshot (captures the screen and overwrites the
    /// previous shot), sleep and lock-screen (disrupt the
    /// session) -- none of which may run unconfirmed just
    /// because they destroy no files.
    pub fn needs_confirmation(&self) -> bool {
        self.is_destructive()
            || matches!(self, ItemAction::RunAction(id)
                if matches!(id.as_str(), "screenshot" | "sleep" | "lock-screen"))
    }
    /// Whether executing does the thing today: in-library
    /// (copy/theme/clear-recents) or via the overlay host
    /// plan (launch/open/settings/system actions). Info rows
    /// and unknown actions are not wired.
    pub fn is_wired(&self) -> bool {
        match self {
            ItemAction::CopyText(_)
            | ItemAction::ApplySavedSearch(_)
            | ItemAction::LaunchApp(_)
            | ItemAction::OpenPath(_)
            | ItemAction::OpenSetting(_) => true,
            ItemAction::RunAction(id) => matches!(
                id.as_str(),
                "theme-light"
                    | "theme-dark"
                    | "theme-glass"
                    | "clear-recents"
                    | "lock-screen"
                    | "sleep"
                    | "restart"
                    | "shut-down"
                    | "empty-trash"
                    | "screenshot"
                    | "new-folder"
                    | "open-terminal-here"
            ),
            ItemAction::Info => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Preview {
    pub heading: String,
    pub body: Vec<String>,
    pub meta: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchItem {
    /// Stable id, `provider:local-id`; history keys on this.
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: Category,
    pub keywords: Vec<String>,
    pub provider: String,
    pub status: SourceStatus,
    pub action: ItemAction,
    pub preview: Preview,
    /// Clipboard items can be sensitive; agent reads mask them
    /// without the clipboard permission.
    pub sensitive: bool,
    /// Provider-computed relevance for queries the generic
    /// fuzzy scorer cannot judge (file operators like
    /// `ext:pdf modified:week`, `content:fox`). When set, the
    /// engine trusts it instead of requiring every query token
    /// to fuzzy-match the title/keywords/subtitle.
    pub rank_hint: Option<i32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScoredItem {
    pub item: SearchItem,
    pub score: i32,
    /// Char indices into `item.title` matched by the query,
    /// for highlight rendering.
    pub matched: Vec<usize>,
    pub uses: u32,
    pub last_used_unix: i64,
}

// ---------- provider trait ----------

pub trait Provider: Send {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;
    fn category(&self) -> Category;
    fn status(&self) -> SourceStatus;
    /// One-line honest description for the provider strip.
    fn note(&self) -> String;
    /// Candidate items for a query. Static providers ignore
    /// the query; the calculator answers only math queries.
    fn items(&self, query: &str) -> Vec<SearchItem>;
}

// ---------- fuzzy matching ----------

/// Fold one char for matching: lowercase, strip Latin
/// diacritics and combining marks, expand ligatures/`ß`, and
/// normalise fullwidth ASCII and typographic punctuation.
/// This is deliberately a small, auditable table, not full
/// Unicode normalisation: `cafe` finds `café` (composed or
/// decomposed) and `strasse` finds `Straße`, while scripts
/// without case/diacritics pass through lowercased only.
fn fold_char(c: char, out: &mut impl FnMut(char)) {
    match c {
        // Combining diacritical marks: dropped, so decomposed
        // and composed spellings fold identically.
        '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}' => {}
        'ß' | 'ẞ' => {
            out('s');
            out('s');
        }
        // Greek final sigma is the same letter as sigma.
        'ς' => out('σ'),
        'æ' | 'Æ' => {
            out('a');
            out('e');
        }
        'œ' | 'Œ' => {
            out('o');
            out('e');
        }
        'ﬀ' => {
            out('f');
            out('f');
        }
        'ﬁ' => {
            out('f');
            out('i');
        }
        'ﬂ' => {
            out('f');
            out('l');
        }
        'ﬃ' => {
            out('f');
            out('f');
            out('i');
        }
        'ﬄ' => {
            out('f');
            out('f');
            out('l');
        }
        '‘' | '’' | 'ʼ' => out('\''),
        '“' | '”' => out('"'),
        '–' | '—' | '−' => out('-'),
        '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => out(' '),
        // Fullwidth ASCII.
        '\u{ff01}'..='\u{ff5e}' => {
            let ascii = char::from_u32(c as u32 - 0xfee0).unwrap_or(c);
            ascii.to_lowercase().for_each(&mut *out);
        }
        _ => {
            for lower in c.to_lowercase() {
                // Lowercasing can itself produce a combining
                // mark (`İ` -> `i` + U+0307); it must fold
                // away like a decomposed mark, not survive
                // and break the contiguous match.
                if matches!(lower, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}')
                {
                    continue;
                }
                out(strip_diacritic(lower));
            }
        }
    }
}

fn strip_diacritic(c: char) -> char {
    match c {
        'à'..='å'
        | 'ā'
        | 'ă'
        | 'ą'
        | 'ǎ'
        | 'ȁ'
        | 'ȃ'
        | 'ạ'
        | 'ả'
        | 'ấ'
        | 'ầ'
        | 'ẩ'
        | 'ẫ'
        | 'ậ'
        | 'ắ'
        | 'ằ'
        | 'ẳ'
        | 'ẵ'
        | 'ặ' => 'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ď' | 'đ' | 'ð' => 'd',
        'è'..='ë'
        | 'ē'
        | 'ĕ'
        | 'ė'
        | 'ę'
        | 'ě'
        | 'ȅ'
        | 'ȇ'
        | 'ẹ'
        | 'ẻ'
        | 'ẽ'
        | 'ế'
        | 'ề'
        | 'ể'
        | 'ễ'
        | 'ệ' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'ĥ' | 'ħ' => 'h',
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => 'i',
        'ĵ' => 'j',
        'ķ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => 'n',
        'ò'..='ö'
        | 'ø'
        | 'ō'
        | 'ŏ'
        | 'ő'
        | 'ǒ'
        | 'ȍ'
        | 'ȏ'
        | 'ọ'
        | 'ỏ'
        | 'ố'
        | 'ồ'
        | 'ổ'
        | 'ỗ'
        | 'ộ'
        | 'ớ'
        | 'ờ'
        | 'ở'
        | 'ỡ'
        | 'ợ' => 'o',
        'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => 's',
        'ţ' | 'ť' | 'ŧ' | 'ț' => 't',
        'ù'..='ü'
        | 'ũ'
        | 'ū'
        | 'ŭ'
        | 'ů'
        | 'ű'
        | 'ų'
        | 'ǔ'
        | 'ȕ'
        | 'ȗ'
        | 'ụ'
        | 'ủ'
        | 'ứ'
        | 'ừ'
        | 'ử'
        | 'ữ'
        | 'ự' => 'u',
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        'þ' => 't',
        other => other,
    }
}

/// A query token folded once, with its KMP failure table,
/// so scoring it against many items/fields neither
/// re-folds the token nor rebuilds the table per call.
/// Folding is per-char through [`fold_char`] exactly as
/// before (including `ß` -> `ss`, `İ` losing its combining
/// dot, and final sigma `ς` -> `σ`); there is no
/// whole-string lowercasing anywhere on this path, so no
/// context-sensitive sigma behaviour can creep in.
pub(crate) struct PreparedQuery {
    folded: Vec<char>,
    lps: Vec<usize>,
    /// `None` = scorable; `Some(result)` = the answer every
    /// field gets without looking at it (over-long query,
    /// empty query, or a query that folds away entirely).
    fixed: Option<Option<i32>>,
}

impl PreparedQuery {
    pub(crate) fn new(query: &str) -> Self {
        if query.chars().take(MAX_FUZZY_QUERY_CHARS + 1).count() > MAX_FUZZY_QUERY_CHARS {
            return Self {
                folded: Vec::new(),
                lps: Vec::new(),
                fixed: Some(None),
            };
        }
        let mut folded = Vec::with_capacity(query.len().min(MAX_FUZZY_QUERY_CHARS));
        for c in query.chars() {
            fold_char(c, &mut |ch| folded.push(ch));
        }
        if folded.is_empty() {
            // Empty query matches everything weakly; a query
            // of only combining marks folds away and matches
            // nothing.
            return Self {
                folded,
                lps: Vec::new(),
                fixed: Some(if query.is_empty() { Some(0) } else { None }),
            };
        }
        let lps = kmp_table(&folded);
        Self {
            folded,
            lps,
            fixed: None,
        }
    }

    /// Contiguous (folded) occurrence in `field`, if any.
    fn find_in(&self, field: &PreparedField) -> Option<usize> {
        if self.fixed.is_some() {
            return None;
        }
        find_subslice_with_table(
            field.chars.iter().map(|c| c.folded),
            field.chars.len(),
            &self.folded,
            &self.lps,
        )
    }

    pub(crate) fn score(&self, field: &PreparedField) -> Option<(i32, Vec<usize>)> {
        if let Some(fixed) = self.fixed {
            return fixed.map(|score| (score, Vec::new()));
        }
        let q = &self.folded;
        let tl = &field.chars;
        if q.len() > tl.len() {
            return None;
        }
        if let Some(start) = self.find_in(field) {
            return Some(self.contiguous_score(field, start));
        }
        // Subsequence with bonuses.
        let mut score = 0i32;
        let mut matched = Vec::with_capacity(q.len());
        let mut ti = 0usize;
        let mut prev_folded: Option<usize> = None;
        for qc in q {
            let mut found = None;
            while ti < tl.len() {
                if tl[ti].folded == *qc {
                    found = Some(ti);
                    ti += 1;
                    break;
                }
                ti += 1;
            }
            let idx = found?;
            score += 40;
            if prev_folded == Some(idx.wrapping_sub(1)) && idx > 0 {
                score += 35; // consecutive run
            }
            if field.chars[idx].boundary() {
                score += 30;
            }
            if idx == 0 {
                score += 30;
            }
            matched.push(field.chars[idx].orig_index());
            prev_folded = Some(idx);
        }
        // Penalize spread: tight matches beat scattered ones.
        let span = matched.last().unwrap() - matched.first().unwrap() + 1;
        score -= ((span - q.len().min(span)) as i32)
            .saturating_mul(6)
            .min(500);
        score -= (matched.first().copied().unwrap_or(0) as i32)
            .saturating_mul(4)
            .min(200);
        matched.dedup();
        // A match that exists never scores negative.
        Some((score.max(1), matched))
    }

    /// Score for a known contiguous hit at folded `start`:
    /// exact > prefix > word-prefix > substring. Split out
    /// so a quoted phrase (containment required) pays for
    /// one KMP scan, not a containment scan plus a rescore.
    fn contiguous_score(&self, field: &PreparedField, start: usize) -> (i32, Vec<usize>) {
        let q = &self.folded;
        let tl = &field.chars;
        let mut matched: Vec<usize> = (start..start + q.len())
            .map(|i| field.chars[i].orig_index())
            .collect();
        matched.dedup();
        let mut score = 600i32;
        if start == 0 {
            score += 400;
            if q.len() == tl.len() {
                score += 400;
            }
        } else if field.chars[start].boundary() {
            score += 200;
        }
        // Length penalty is capped: an exact/prefix hit in a
        // very long field is still a strong match, never a
        // negative score ranking below scattered letters.
        score -= ((tl.len() - q.len()) as i32).saturating_mul(2).min(500);
        (score.max(1), matched)
    }
}

/// One folded char of a [`PreparedField`], packed into
/// 8 bytes: the folded char plus the char index in the
/// original string it came from, with the word-boundary
/// flag for that original position in the index's top
/// bit (indices are capped by [`MAX_FUZZY_TEXT_CHARS`],
/// far below 2^31). The old layout kept three parallel
/// `Vec`s per fold -- original chars (read only for
/// boundary checks), folded chars, and a `usize` map --
/// so every field scored on a keystroke paid three
/// allocations and ~16 bytes per char; this is one
/// allocation at 8 bytes per folded char, and the
/// boundary answer is decided once while folding
/// instead of re-derived from the original chars on
/// every subsequence hit.
#[derive(Clone, Copy)]
struct PreparedChar {
    folded: char,
    /// Original char index | boundary << 31.
    orig: u32,
}

impl PreparedChar {
    fn orig_index(self) -> usize {
        (self.orig & !(1 << 31)) as usize
    }
    fn boundary(self) -> bool {
        self.orig & (1 << 31) != 0
    }
}

/// One searchable field folded once: for each folded
/// char, the char index in the original string it came
/// from and whether that original position is a word
/// boundary. Highlight indices must address the original
/// title even when folding expands (`ß` -> `ss`) or
/// contracts (combining marks) a char; indexing the
/// folded string directly highlighted the wrong letters
/// (and could run past the title). Built in a single
/// pass into a single allocation (see [`PreparedChar`]).
pub(crate) struct PreparedField {
    chars: Vec<PreparedChar>,
}

impl PreparedField {
    pub(crate) fn new(text: &str) -> Self {
        let cap = text.len().min(MAX_FUZZY_TEXT_CHARS);
        let mut chars = Vec::with_capacity(cap);
        let mut prev: Option<char> = None;
        for (idx, c) in text.chars().take(MAX_FUZZY_TEXT_CHARS).enumerate() {
            // Exactly the old `is_boundary(orig, idx)`:
            // start of field, after a non-alphanumeric, or
            // a camelCase hump. Every folded char from this
            // original char (expansion included) carries
            // the same answer, as the map-based check did.
            let boundary = match prev {
                None => true,
                Some(p) => !p.is_alphanumeric() || (p.is_lowercase() && c.is_uppercase()),
            };
            let orig = idx as u32 | if boundary { 1 << 31 } else { 0 };
            fold_char(c, &mut |folded| chars.push(PreparedChar { folded, orig }));
            prev = Some(c);
        }
        Self { chars }
    }
}

/// Score `query` against `text` (case- and diacritic-
/// insensitive; see [`fold_char`]). `None` = no match.
/// Exact > prefix > word-prefix > substring > subsequence;
/// consecutive and word-boundary hits pay extra, gaps and
/// length cost a little. Returns score + matched char
/// indices into the original `text`. Work is bounded:
/// queries over [`MAX_FUZZY_QUERY_CHARS`] chars never match
/// and only the first [`MAX_FUZZY_TEXT_CHARS`] chars of
/// `text` are considered. Callers scoring one query
/// against many fields (or many tokens against one field)
/// should prepare once via [`PreparedQuery`] /
/// [`PreparedField`] instead of paying both folds per call.
pub fn fuzzy_score(query: &str, text: &str) -> Option<(i32, Vec<usize>)> {
    PreparedQuery::new(query).score(&PreparedField::new(text))
}

/// Knuth-Morris-Pratt failure table for `needle`, built
/// once per prepared query instead of once per field.
fn kmp_table(needle: &[char]) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    for i in 1..needle.len() {
        while len > 0 && needle[i] != needle[len] {
            len = lps[len - 1];
        }
        if needle[i] == needle[len] {
            len += 1;
        }
        lps[i] = len;
    }
    lps
}

/// KMP substring search: linear even for adversarial
/// inputs (`aaaa…b` in `aaaa…`), where the naive
/// scan is quadratic.
fn find_subslice_with_table(
    hay: impl Iterator<Item = char>,
    hay_len: usize,
    needle: &[char],
    lps: &[usize],
) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay_len {
        return None;
    }
    let mut j = 0usize;
    for (i, c) in hay.enumerate() {
        while j > 0 && c != needle[j] {
            j = lps[j - 1];
        }
        if c == needle[j] {
            j += 1;
            if j == needle.len() {
                return Some(i + 1 - needle.len());
            }
        }
    }
    None
}

/// One query token: a bare word, a `"quoted phrase"` (matched
/// as a unit, spaces included), or a negation (`-word`,
/// `-"phrase"`) that excludes items containing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryToken {
    pub text: String,
    pub negated: bool,
    pub phrase: bool,
}

/// Split a query into tokens. Double quotes group a phrase
/// (`\"` and `\\` escape inside quotes); an unterminated
/// quote treats the rest as the phrase rather than failing.
/// A leading `-` negates when followed by a word or quote,
/// so `-5` in a file query excludes `5` but a bare `-` is
/// ignored. At most [`MAX_QUERY_TOKENS`] tokens are kept;
/// extras are dropped (the engine caps query length first).
pub fn tokenize_query(query: &str) -> Vec<QueryToken> {
    // Stream over a borrowed bounded slice: collecting the
    // first MAX_SEARCH_QUERY_CHARS chars into a Vec<char>
    // allocated ~4 KiB on every call (per keystroke, and
    // again per explain/suggestion rebuild) only to walk
    // them once. The cap is on chars, so the slice ends at
    // the byte offset of char MAX_SEARCH_QUERY_CHARS; a
    // phrase or token cut by the cap ends there exactly as
    // the collected-chars version ended.
    let end = query
        .char_indices()
        .nth(MAX_SEARCH_QUERY_CHARS)
        .map(|(i, _)| i)
        .unwrap_or(query.len());
    let bounded = &query[..end];
    let mut chars = bounded.chars().peekable();
    let mut tokens = Vec::new();
    while tokens.len() < MAX_QUERY_TOKENS {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            break;
        };
        let mut negated = false;
        if first == '-' {
            // Negation needs the char after '-': peek past
            // it without consuming when it does not negate
            // (a bare '-' or '--x' stays a bare token).
            let mut lookahead = chars.clone();
            lookahead.next();
            if lookahead
                .peek()
                .is_some_and(|c| !c.is_whitespace() && *c != '-')
            {
                negated = true;
                chars.next();
            }
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut text = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                    // Escaped quote/backslash: the backslash
                    // is dropped, the next char is literal.
                    text.push(chars.next().unwrap());
                } else {
                    text.push(c);
                }
            }
            if !text.trim().is_empty() {
                tokens.push(QueryToken {
                    text,
                    negated,
                    phrase: true,
                });
            }
        } else {
            let mut text = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                text.push(c);
                chars.next();
            }
            if !text.is_empty() && text != "-" {
                tokens.push(QueryToken {
                    text,
                    negated,
                    phrase: false,
                });
            }
        }
    }
    tokens
}

/// One query token prepared for scoring many items: folded
/// once (with its KMP table) instead of once per item per
/// field. Negations use containment, not fuzzy subsequence:
/// `-cat` must not exclude every item whose title merely
/// contains c…a…t in order.
pub(crate) struct PreparedToken {
    negated: bool,
    phrase: bool,
    /// Operator-shaped tokens (`ext:pdf`) never highlight.
    has_colon: bool,
    query: PreparedQuery,
}

pub(crate) fn prepare_tokens(tokens: &[QueryToken]) -> Vec<PreparedToken> {
    tokens
        .iter()
        .map(|t| PreparedToken {
            negated: t.negated,
            phrase: t.phrase,
            has_colon: t.text.contains(':'),
            query: PreparedQuery::new(&t.text),
        })
        .collect()
}

impl PreparedToken {
    /// Score against one prepared field. A quoted phrase is
    /// a unit: it must appear contiguously (folded) in the
    /// field — scattered subsequence letters do not satisfy
    /// a phrase. One KMP scan decides and scores it; the
    /// old path folded token and field for a containment
    /// check, then folded both again to rescore.
    fn field_score(&self, field: &PreparedField) -> Option<(i32, Vec<usize>)> {
        if self.phrase {
            let start = self.query.find_in(field)?;
            Some(self.query.contiguous_score(field, start))
        } else {
            self.query.score(field)
        }
    }

    /// True when the folded token appears contiguously in
    /// any searchable field, folding each field at most
    /// once (shared with positive scoring via `fields`) and
    /// stopping at the first hit, as before.
    fn contained_in_fields<K: AsRef<str>>(&self, fields: &mut PreparedFields<'_, K>) -> bool {
        if self.query.find_in(fields.title()).is_some() {
            return true;
        }
        if self.query.find_in(fields.subtitle()).is_some() {
            return true;
        }
        for i in 0..fields.keyword_count() {
            if self.query.find_in(fields.keyword(i)).is_some() {
                return true;
            }
        }
        false
    }
}

/// An item's searchable fields, each folded lazily on first
/// use and then shared by every token: scoring T tokens
/// used to fold the title, subtitle, and each keyword T
/// times (twice that for phrases, plus once per negation).
/// Laziness preserves the old short-circuits — a negation
/// hit in the title never folds the keywords, and a first
/// token that matches nothing folds no field a second
/// token would have needed.
pub(crate) struct PreparedFields<'a, K: AsRef<str>> {
    title: &'a str,
    subtitle: &'a str,
    keywords: &'a [K],
    title_prepared: Option<PreparedField>,
    subtitle_prepared: Option<PreparedField>,
    keywords_prepared: Vec<Option<PreparedField>>,
    /// Pre-folded fields shared across queries/items (the
    /// clipboard probe subtitle/keywords are one of a
    /// closed set of strings, and its entry titles are
    /// folded once per snapshot; all were re-folded for
    /// every entry on every keystroke). When set, the
    /// lazy slots above stay empty and unallocated.
    title_borrowed: Option<&'a PreparedField>,
    subtitle_borrowed: Option<&'a PreparedField>,
    keywords_borrowed: Option<&'a [PreparedField]>,
}

impl<'a, K: AsRef<str>> PreparedFields<'a, K> {
    pub(crate) fn new(title: &'a str, subtitle: &'a str, keywords: &'a [K]) -> Self {
        Self {
            title,
            subtitle,
            keywords,
            title_prepared: None,
            subtitle_prepared: None,
            keywords_prepared: (0..keywords.len().min(MAX_KEYWORDS_SCORED))
                .map(|_| None)
                .collect(),
            title_borrowed: None,
            subtitle_borrowed: None,
            keywords_borrowed: None,
        }
    }

    fn title(&mut self) -> &PreparedField {
        if let Some(prepared) = self.title_borrowed {
            return prepared;
        }
        self.title_prepared
            .get_or_insert_with(|| PreparedField::new(self.title))
    }

    fn subtitle(&mut self) -> &PreparedField {
        if let Some(prepared) = self.subtitle_borrowed {
            return prepared;
        }
        self.subtitle_prepared
            .get_or_insert_with(|| PreparedField::new(self.subtitle))
    }

    fn keyword_count(&self) -> usize {
        match self.keywords_borrowed {
            Some(keywords) => keywords.len().min(MAX_KEYWORDS_SCORED),
            None => self.keywords_prepared.len(),
        }
    }

    fn keyword(&mut self, i: usize) -> &PreparedField {
        if let Some(keywords) = self.keywords_borrowed {
            return &keywords[i];
        }
        let text = self.keywords[i].as_ref();
        self.keywords_prepared[i].get_or_insert_with(|| PreparedField::new(text))
    }
}

impl<'a> PreparedFields<'a, &'static str> {
    /// Fields already folded once by the caller and shared
    /// across queries (clipboard entry titles, folded once
    /// per snapshot, plus its probe statics): nothing
    /// folds here at all. Scoring is identical to
    /// [`PreparedFields::new`] over the same strings,
    /// including field order, keyword cap, and highlights.
    pub(crate) fn with_prepared_fields(
        title: &'a PreparedField,
        subtitle: &'a PreparedField,
        keywords: &'a [PreparedField],
    ) -> Self {
        Self {
            title: "",
            subtitle: "",
            keywords: &[],
            title_prepared: None,
            subtitle_prepared: None,
            keywords_prepared: Vec::new(),
            title_borrowed: Some(title),
            subtitle_borrowed: Some(subtitle),
            keywords_borrowed: Some(keywords),
        }
    }
}

/// Score one item against a query. Every positive token must
/// match title, a keyword, or subtitle (AND semantics);
/// title matches count most. Negated tokens exclude the
/// item when contained in a searchable field. A query of
/// only negations scores by category weight alone.
/// Tokenising and folding happen per call by definition;
/// callers scoring many items prepare once (see
/// [`prepare_tokens`]) — the engine used to call this per
/// candidate, re-tokenising the same query up to
/// [`MAX_CANDIDATES`] times per keystroke.
pub fn score_item(query: &str, item: &SearchItem) -> Option<(i32, Vec<usize>)> {
    let tokens = prepare_tokens(&tokenize_query(query));
    let mut fields = PreparedFields::new(&item.title, &item.subtitle, &item.keywords);
    score_fields_prepared(&tokens, item.category, &mut fields)
}

/// [`score_item`] over borrowed fields with tokens folded
/// once per query and fields folded once per item, shared
/// across tokens: a provider scoring many entries per
/// keystroke (clipboard) must not rebuild a probe
/// [`SearchItem`] (id/title/subtitle/keyword allocations),
/// re-tokenise the query, or re-fold a field per token
/// just to ask whether the title side matches. Identical
/// scoring, including field order, keyword cap, and
/// matched-index collection.
pub(crate) fn score_fields_prepared<K: AsRef<str>>(
    tokens: &[PreparedToken],
    category: Category,
    fields: &mut PreparedFields<'_, K>,
) -> Option<(i32, Vec<usize>)> {
    if tokens.is_empty() {
        return Some((0, Vec::new()));
    }
    let mut total = category.weight();
    let mut matched: Vec<usize> = Vec::new();
    for token in tokens {
        if token.negated {
            if token.contained_in_fields(fields) {
                return None;
            }
            continue;
        }
        // Same evaluation order and weights as always:
        // title, then every keyword (capped), then subtitle.
        let title = token.field_score(fields.title());
        let mut keyword: Option<i32> = None;
        for i in 0..fields.keyword_count() {
            if let Some((s, _)) = token.field_score(fields.keyword(i)) {
                keyword = Some(keyword.map_or(s, |best| best.max(s)));
            }
        }
        let subtitle = token.field_score(fields.subtitle()).map(|(s, _)| s);
        let best = [
            title.as_ref().map(|(s, _)| *s),
            keyword.map(|s| s.saturating_mul(3) / 4),
            subtitle.map(|s| s / 2),
        ]
        .into_iter()
        .flatten()
        .max()?;
        total = total.saturating_add(best);
        if let Some((_, idx)) = title {
            // Collect now, sort+dedup once at the end: the
            // old per-index `contains` scan made highlight
            // collection quadratic in matched indices.
            matched.extend(idx);
        }
    }
    matched.sort_unstable();
    matched.dedup();
    Some((total, matched))
}

// ---------- history: recents + frequents ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HistoryEntry {
    pub uses: u32,
    pub last_used_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct History {
    pub entries: HashMap<String, HistoryEntry>,
}

pub(crate) fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2028}' | '\u{2029}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn valid_history_id(id: &str) -> bool {
    !id.is_empty()
        && id.trim() == id
        && id.chars().take(MAX_ITEM_ID_CHARS + 1).count() <= MAX_ITEM_ID_CHARS
        && !id.chars().any(|c| {
            c.is_control()
                || is_format_char(c)
                // Unicode-space spoof: only a plain space may
                // appear inside an id, or identity and display
                // split (NBSP/ideographic-space lookalikes).
                || (c.is_whitespace() && c != ' ')
        })
}

pub(crate) fn canonical_i64(s: &str) -> Option<i64> {
    foundation::text::canonical_i64_option(s)
}

pub(crate) fn canonical_u64(s: &str) -> Option<u64> {
    foundation::text::canonical_u64_option(s)
}

impl History {
    /// Record a use. Ids with control characters (which would
    /// corrupt the line format or forge history lines) and
    /// over-long ids are ignored. The store is capped: a new
    /// id at capacity evicts the least-recently-used entry,
    /// so a runaway caller cannot grow it without bound.
    /// `last_used` never moves backwards (clock skew).
    pub fn record(&mut self, id: &str, now: i64) {
        if !valid_history_id(id) {
            return;
        }
        if !self.entries.contains_key(id) && self.entries.len() >= MAX_HISTORY_ENTRIES {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by(|a, b| {
                    a.1.last_used_unix
                        .cmp(&b.1.last_used_unix)
                        .then(a.1.uses.cmp(&b.1.uses))
                        .then(a.0.cmp(b.0))
                })
                .map(|(id, _)| id.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        let e = self.entries.entry(id.to_string()).or_default();
        e.uses = e.uses.saturating_add(1);
        e.last_used_unix = e.last_used_unix.max(now);
    }
    pub fn get(&self, id: &str) -> Option<&HistoryEntry> {
        self.entries.get(id)
    }
    /// Frecency boost: frequent + recent wins, decays over
    /// ~30 days, capped so it reorders near-ties rather than
    /// burying an exact title match.
    pub fn boost(&self, id: &str, now: i64) -> i32 {
        let Some(e) = self.entries.get(id) else {
            return 0;
        };
        let age_days = (now.saturating_sub(e.last_used_unix).max(0) as f64) / 86_400.0;
        let recency = (1.0 / (1.0 + age_days / 7.0)) * 120.0;
        let frequency = ((e.uses as f64).ln_1p() * 60.0).min(180.0);
        (recency + frequency) as i32
    }
    /// Ids ordered most-recent first.
    pub fn recents(&self) -> Vec<String> {
        let mut v: Vec<(&String, &HistoryEntry)> = self.entries.iter().collect();
        v.sort_by(|a, b| {
            b.1.last_used_unix
                .cmp(&a.1.last_used_unix)
                .then(b.1.uses.cmp(&a.1.uses))
                .then(a.0.cmp(b.0))
        });
        v.into_iter().map(|(id, _)| id.clone()).collect()
    }
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }
    /// Line format: `id<TAB>uses<TAB>last_used_unix`.
    pub fn serialize(&self) -> String {
        let mut ids: Vec<&String> = self
            .entries
            .keys()
            .filter(|id| {
                valid_history_id(id)
                    && self.entries[*id].uses >= 1
                    && self.entries[*id].last_used_unix >= 0
            })
            .collect();
        ids.sort();
        let mut out = String::from("# crabby-search history v1\n");
        for id in ids {
            let e = &self.entries[id];
            out.push_str(&format!("{id}\t{}\t{}\n", e.uses, e.last_used_unix));
        }
        out
    }
    /// Parse the line format, tolerating corruption: bad
    /// lines, control-character ids, and entries past the
    /// cap are skipped, duplicate ids are ambiguous evidence
    /// and poison the id whole (merging max uses with max
    /// last-used would synthesise a record no line asserted),
    /// and only a bounded number of lines is scanned so a
    /// hostile history file cannot stall startup.
    pub fn deserialize(text: &str) -> History {
        let mut h = History::default();
        // split('\n'), not lines(): lines() also strips a
        // trailing '\r', repairing a CRLF foreign file into
        // the LF writer grammar.
        let mut lines = text.split('\n');
        // Exact v1 header: a foreign/legacy file's lines are
        // not history evidence, however well-formed they look.
        if lines.next() != Some("# crabby-search history v1") {
            return h;
        }
        let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in lines.take(MAX_HISTORY_ENTRIES * 2) {
            // A valid line is bounded (id cap + two numbers);
            // never split a hostile megabyte of tabs into a
            // vector before rejecting it.
            if line.is_empty() || line.len() > MAX_ITEM_ID_CHARS * 4 + 64 {
                continue;
            }
            let mut parts = line.splitn(4, '\t');
            if let (Some(id), Some(uses), Some(last), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                if !valid_history_id(id) {
                    continue;
                }
                // Canonical numerics only, a recorded use means
                // uses >= 1, and last-used is a real timestamp.
                let parsed = canonical_u64(uses)
                    .and_then(|u| u32::try_from(u).ok())
                    .filter(|u| *u >= 1)
                    .zip(canonical_i64(last).filter(|t| *t >= 0));
                if let Some((uses, last)) = parsed {
                    if poisoned.contains(id) {
                        continue;
                    }
                    if h.entries.remove(id).is_some() {
                        poisoned.insert(id.to_string());
                    } else if h.entries.len() < MAX_HISTORY_ENTRIES {
                        h.entries.insert(
                            id.to_string(),
                            HistoryEntry {
                                uses,
                                last_used_unix: last,
                            },
                        );
                    }
                }
            }
        }
        h
    }
}

// ---------- engine ----------

pub struct Engine {
    pub providers: Vec<Box<dyn Provider>>,
    pub history: History,
}

pub struct ParsedQuery {
    pub text: String,
    pub scope: Option<Category>,
}

/// Scope prefixes, longest first so `settings:` is not
/// shadowed by a shorter alias. Includes the natural plural/
/// long forms people actually type (`apps:`, `settings:`,
/// `clipboard:`, `calc:`) beside the terse canonical ones.
const SCOPE_PREFIXES: &[(&str, Category)] = &[
    ("saved-searches:", Category::SavedSearch),
    ("clipboard:", Category::Clipboard),
    ("calculator:", Category::Calculator),
    ("settings:", Category::Setting),
    ("setting:", Category::Setting),
    ("actions:", Category::Action),
    ("action:", Category::Action),
    ("files:", Category::File),
    ("file:", Category::File),
    ("apps:", Category::App),
    ("app:", Category::App),
    ("saved:", Category::SavedSearch),
    ("clip:", Category::Clipboard),
    ("calc:", Category::Calculator),
    ("convert:", Category::Calculator),
    ("units:", Category::Calculator),
    ("unit:", Category::Calculator),
    ("set:", Category::Setting),
    ("act:", Category::Action),
];

pub fn parse_query(raw: &str) -> ParsedQuery {
    // Bounded like the engine path: direct callers (explain,
    // suggestions) must not hand back unbounded text, and the
    // escape below is deliberately non-recursive — a query of
    // 100k backslashes used to recurse once per backslash and
    // overflow the stack.
    let bounded: String = raw.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
    parse_query_bounded(bounded.trim())
}

fn parse_query_bounded(q: &str) -> ParsedQuery {
    // `\app:term` searches for the literal text: the escape
    // exists for files actually named like a scope prefix.
    // Exactly one backslash escapes; `\\app:term` is literal.
    if let Some(rest) = q.strip_prefix('\\') {
        if !rest.starts_with('\\') && parse_query_bounded(rest).scope.is_some() {
            return ParsedQuery {
                text: rest.to_string(),
                scope: None,
            };
        }
    }
    if let Some(rest) = q.strip_prefix('>') {
        return ParsedQuery {
            text: rest.trim().to_string(),
            scope: Some(Category::Action),
        };
    }
    if q.starts_with('=') {
        return ParsedQuery {
            text: q.to_string(),
            scope: Some(Category::Calculator),
        };
    }
    for (prefix, cat) in SCOPE_PREFIXES {
        if q.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            let rest = q[prefix.len()..].trim();
            // Calculator scope keeps the `=` marker so a bare
            // `calc:12` still answers (a bare number is
            // otherwise not treated as math).
            let is_conversion_scope = matches!(*prefix, "convert:" | "units:" | "unit:");
            let text =
                if *cat == Category::Calculator && !is_conversion_scope && !rest.starts_with('=') {
                    format!("={rest}")
                } else {
                    rest.to_string()
                };
            return ParsedQuery {
                text,
                scope: Some(*cat),
            };
        }
    }
    ParsedQuery {
        text: q.to_string(),
        scope: None,
    }
}

fn status_rank(status: SourceStatus) -> u8 {
    match status {
        SourceStatus::Live => 3,
        SourceStatus::Catalog => 2,
        SourceStatus::Demo => 1,
        SourceStatus::NotWired => 0,
    }
}

/// Bound display/scoring fields of a provider item. Scoring
/// only ever reads the first [`MAX_FUZZY_TEXT_CHARS`] chars,
/// so retaining megabyte subtitles/keywords/previews from a
/// hostile provider only buys allocation churn per token.
fn item_looks_sensitive(item: &SearchItem) -> bool {
    // Every field that can be matched, shown, or executed is
    // judged: a credential in keywords/preview/action must
    // not become a match oracle or disclosure.
    if item.sensitive
        || item.keywords.len() > 64
        || item.preview.body.len() > 64
        || item.preview.meta.len() > 64
    {
        return true;
    }
    let action = match &item.action {
        ItemAction::CopyText(v)
        | ItemAction::LaunchApp(v)
        | ItemAction::OpenPath(v)
        | ItemAction::OpenSetting(v)
        | ItemAction::RunAction(v)
        | ItemAction::ApplySavedSearch(v) => Some(v.as_str()),
        ItemAction::Info => None,
    };
    crate::providers::looks_sensitive(&item.title)
        || crate::providers::looks_sensitive(&item.subtitle)
        || crate::providers::looks_sensitive(&item.id)
        || crate::providers::looks_sensitive(&item.provider)
        || crate::providers::looks_sensitive(&item.preview.heading)
        || item
            .keywords
            .iter()
            .any(|k| crate::providers::looks_sensitive(k))
        || item
            .preview
            .body
            .iter()
            .any(|k| crate::providers::looks_sensitive(k))
        || item.preview.meta.iter().any(|(k, v)| {
            crate::providers::looks_sensitive(k) || crate::providers::looks_sensitive(v)
        })
        || action.is_some_and(crate::providers::looks_sensitive)
}

fn bound_item_fields(mut item: SearchItem) -> SearchItem {
    fn cap(s: &mut String, max_chars: usize) {
        if s.chars().take(max_chars + 1).count() > max_chars {
            *s = s.chars().take(max_chars).collect();
        }
    }
    cap(&mut item.subtitle, 1_024);
    cap(&mut item.provider, 128);
    item.keywords.truncate(MAX_KEYWORDS_SCORED);
    for k in &mut item.keywords {
        cap(k, MAX_ITEM_TITLE_CHARS);
    }
    cap(&mut item.preview.heading, MAX_ITEM_TITLE_CHARS);
    item.preview.body.truncate(16);
    for line in &mut item.preview.body {
        cap(line, 2_048);
    }
    item.preview.meta.truncate(32);
    for (k, v) in &mut item.preview.meta {
        // Target-bearing meta (launch entry/program, saved
        // query) is preserved up to the action-payload bound;
        // candidates() rejects anything longer, so bounding
        // here can never silently retarget an item.
        let target = matches!(k.as_str(), "Entry" | "Program" | "Query" | "Kind");
        cap(k, 128);
        cap(v, if target { 4_096 } else { 1_024 });
    }
    item
}

/// Target-bearing preview meta must survive bounding intact
/// and unambiguous, or the item is rejected: a truncated or
/// shadowed Entry/Program/Query would silently retarget
/// launch/apply to something other than what was displayed.
fn target_meta_invalid(item: &SearchItem) -> bool {
    // Linear: a hostile item with 200k meta entries must not
    // turn validation quadratic before bounding truncates.
    let mut seen: [Option<&str>; 4] = [None; 4];
    for (i, (k, v)) in item.preview.meta.iter().enumerate() {
        let slot = match k.as_str() {
            "Entry" => 0,
            "Program" => 1,
            "Query" => 2,
            "Kind" => 3,
            _ => continue,
        };
        if i >= 32 || v.chars().take(4_097).count() > 4_096 {
            return true;
        }
        match seen[slot] {
            Some(prev) if prev != v.as_str() => return true,
            _ => seen[slot] = Some(v.as_str()),
        }
    }
    false
}

impl Engine {
    pub fn new(providers: Vec<Box<dyn Provider>>) -> Self {
        Self {
            providers,
            history: History::default(),
        }
    }

    pub fn provider_notes(&self) -> Vec<(String, SourceStatus, String)> {
        self.providers
            .iter()
            .filter_map(|p| {
                // A panicking provider must not take the whole
                // overlay down with it (provider isolation).
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (p.label().to_string(), p.status(), p.note())
                }))
                .ok()
            })
            .collect()
    }

    /// Collect candidates with provider isolation: a provider
    /// that panics is skipped for this query, items outside
    /// the requested scope or with unusable id/title are
    /// dropped, and the total is capped. Other providers'
    /// results are unaffected.
    /// Candidates with permission filtering applied *before*
    /// scoring, counting, dedup or limiting, so a withheld
    /// item cannot influence result presence, order, scores
    /// or counts (no match oracle). A clipboard provider is
    /// not even queried when clipboard is withheld, and
    /// federation mode never queries clipboard/calculator/
    /// saved-search providers (they have no federation
    /// source). Saved-search items whose name/query/id look
    /// sensitive count as sensitive even if a provider forgot
    /// to flag them.
    #[cfg(test)]
    fn candidates(&self, query: &str, scope: Option<Category>) -> Vec<SearchItem> {
        self.candidates_filtered(query, scope, false, false, false)
    }

    pub(crate) fn candidates_filtered(
        &self,
        query: &str,
        scope: Option<Category>,
        exclude_clipboard: bool,
        exclude_sensitive: bool,
        federation_only: bool,
    ) -> Vec<SearchItem> {
        let mut out = Vec::new();
        for p in &self.providers {
            if out.len() >= MAX_CANDIDATES {
                break;
            }
            let category = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.category()));
            match category {
                Ok(cat) if scope.is_none_or(|s| s == cat) => {
                    if exclude_clipboard && cat == Category::Clipboard {
                        continue;
                    }
                    if federation_only
                        && matches!(
                            cat,
                            Category::Clipboard | Category::Calculator | Category::SavedSearch
                        )
                    {
                        continue;
                    }
                }
                _ => continue,
            }
            let items = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.items(query)));
            let Ok(items) = items else {
                continue;
            };
            // Scan budget as well as accept budget: a provider
            // returning endless invalid items must not stall
            // every keystroke.
            for item in items.into_iter().take(MAX_CANDIDATES) {
                if out.len() >= MAX_CANDIDATES {
                    break;
                }
                if exclude_clipboard && item.category == Category::Clipboard {
                    continue;
                }
                if federation_only
                    && matches!(
                        item.category,
                        Category::Clipboard | Category::Calculator | Category::SavedSearch
                    )
                {
                    continue;
                }
                if exclude_sensitive && item_looks_sensitive(&item) {
                    continue;
                }
                if scope.is_some_and(|s| s != item.category)
                    || !valid_history_id(&item.id)
                    || item.title.chars().take(MAX_ITEM_TITLE_CHARS + 1).count()
                        > MAX_ITEM_TITLE_CHARS
                    || !item
                        .title
                        .chars()
                        .any(|c| !c.is_whitespace() && !c.is_control() && !is_format_char(c))
                    // Action payloads are targets, never
                    // truncated into a different target; an
                    // oversized one rejects the item.
                    || match &item.action {
                        ItemAction::CopyText(v) => {
                            v.chars().take(MAX_COPY_TEXT_CHARS + 1).count() > MAX_COPY_TEXT_CHARS
                        }
                        ItemAction::LaunchApp(v)
                        | ItemAction::OpenPath(v)
                        | ItemAction::OpenSetting(v)
                        | ItemAction::RunAction(v)
                        | ItemAction::ApplySavedSearch(v) => {
                            v.chars().take(4_097).count() > 4_096
                        }
                        ItemAction::Info => false,
                    }
                    // Target-bearing preview meta likewise:
                    // oversized, duplicated-with-different
                    // values, or positioned past the meta bound
                    // (where bounding would drop it and a
                    // fallback target would silently take over)
                    // rejects the item.
                    || target_meta_invalid(&item)
                {
                    continue;
                }
                out.push(bound_item_fields(item));
            }
        }
        out
    }

    /// Ranked search. Empty query = recents/frequents first,
    /// then suggested catalog items. `filter` is the UI chip
    /// selection; a query prefix scope and a chip that
    /// disagree intersect to no results rather than one
    /// silently overriding the other. Duplicate ids (the
    /// same app from the catalog and the OS enumeration, a
    /// file from scan and index) collapse to the best-scored
    /// copy, preferring live data on ties. The query is
    /// truncated to [`MAX_SEARCH_QUERY_CHARS`] chars.
    pub fn search(
        &self,
        raw_query: &str,
        filter: Option<Category>,
        limit: usize,
        now: i64,
    ) -> Vec<ScoredItem> {
        self.search_filtered(raw_query, filter, limit, now, false, false)
    }

    /// [`Engine::search`] with withheld clipboard/sensitive
    /// items excluded before scoring/counting/limiting (the
    /// agent facade's permission view; see
    /// `candidates_filtered`).
    pub(crate) fn search_filtered(
        &self,
        raw_query: &str,
        filter: Option<Category>,
        limit: usize,
        now: i64,
        exclude_clipboard: bool,
        exclude_sensitive: bool,
    ) -> Vec<ScoredItem> {
        if limit == 0 {
            return Vec::new();
        }
        let bounded: String = raw_query.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
        let parsed = parse_query(&bounded);
        if let (Some(scope), Some(chip)) = (parsed.scope, filter) {
            if scope != chip {
                return Vec::new();
            }
        }
        let scope = parsed.scope.or(filter);
        let items = self.candidates_filtered(
            &parsed.text,
            scope,
            exclude_clipboard,
            exclude_sensitive,
            false,
        );
        let mut scored: Vec<ScoredItem> = Vec::new();
        if parsed.text.is_empty() {
            // Recents first (in recency order), then the rest
            // by frecency + category weight.
            // Renumber over visible items only: global rank
            // would leak how many withheld (clipboard/
            // sensitive) recents sit ahead via score gaps.
            let visible_ids: std::collections::HashSet<&str> =
                items.iter().map(|i| i.id.as_str()).collect();
            let recent_rank: HashMap<String, usize> = self
                .history
                .recents()
                .into_iter()
                .filter(|id| visible_ids.contains(id.as_str()))
                .enumerate()
                .map(|(i, id)| (id, i))
                .collect();
            for item in items {
                if item.category == Category::Calculator {
                    continue;
                }
                let (uses, last) = self
                    .history
                    .get(&item.id)
                    .map(|e| (e.uses, e.last_used_unix))
                    .unwrap_or((0, 0));
                let score = match recent_rank.get(&item.id) {
                    Some(rank) => 100_000i32.saturating_sub((*rank).min(9_000) as i32 * 10),
                    None => item
                        .category
                        .weight()
                        .saturating_add(self.history.boost(&item.id, now)),
                };
                scored.push(ScoredItem {
                    item,
                    score,
                    matched: Vec::new(),
                    uses,
                    last_used_unix: last,
                });
            }
        } else {
            // Tokenise and fold the query once for every
            // candidate: this loop used to call `score_item`
            // per item, re-tokenising and re-folding the same
            // tokens (and each item's fields once per token)
            // up to MAX_CANDIDATES times per keystroke.
            let query_tokens = prepare_tokens(&tokenize_query(&parsed.text));
            for item in items {
                let mut fields = PreparedFields::new(&item.title, &item.subtitle, &item.keywords);
                // A provider rank hint replaces positive-token
                // judging, never negation: `-draft` excludes
                // hinted items exactly like scored ones.
                if item.rank_hint.is_some()
                    && query_tokens
                        .iter()
                        .filter(|t| t.negated)
                        .any(|t| t.contained_in_fields(&mut fields))
                {
                    continue;
                }
                let judged = match item.rank_hint {
                    Some(hint) => {
                        // Highlight plain title words when they
                        // happen to match; operator tokens won't.
                        // A provider hint is clamped so it cannot
                        // overflow the score or bury every exact
                        // match from honest providers. The title
                        // folds once here, shared with the
                        // negation check above, not once per
                        // token.
                        let mut matched = Vec::new();
                        for token in query_tokens.iter().filter(|t| !t.negated && !t.has_colon) {
                            if let Some((_, idx)) = token.query.score(fields.title()) {
                                matched.extend(idx);
                            }
                        }
                        matched.sort_unstable();
                        matched.dedup();
                        Some((
                            item.category
                                .weight()
                                .saturating_add(hint.clamp(-1_000, 3_000)),
                            matched,
                        ))
                    }
                    None => score_fields_prepared(&query_tokens, item.category, &mut fields),
                };
                if let Some((mut score, matched)) = judged {
                    score = score.saturating_add(self.history.boost(&item.id, now));
                    let (uses, last) = self
                        .history
                        .get(&item.id)
                        .map(|e| (e.uses, e.last_used_unix))
                        .unwrap_or((0, 0));
                    scored.push(ScoredItem {
                        item,
                        score,
                        matched,
                        uses,
                        last_used_unix: last,
                    });
                }
            }
        }
        // Dedup by id, keeping the best copy.
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut deduped: Vec<ScoredItem> = Vec::with_capacity(scored.len());
        for candidate in scored {
            match by_id.get(&candidate.item.id) {
                Some(&idx) => {
                    let existing = &deduped[idx];
                    let better = candidate.score > existing.score
                        || (candidate.score == existing.score
                            && status_rank(candidate.item.status)
                                > status_rank(existing.item.status));
                    if better {
                        deduped[idx] = candidate;
                    }
                }
                None => {
                    by_id.insert(candidate.item.id.clone(), deduped.len());
                    deduped.push(candidate);
                }
            }
        }
        // Cache the sort key: lowercasing both titles on every
        // comparison made sorting quadratic in allocations.
        deduped.sort_by_cached_key(|s| {
            (
                std::cmp::Reverse(s.score),
                s.item.title.to_lowercase(),
                s.item.id.clone(),
            )
        });
        deduped.truncate(limit);
        deduped
    }

    /// Permission-filtered candidate items (empty query).
    pub(crate) fn candidate_items_filtered(
        &self,
        scope: Option<Category>,
        exclude_clipboard: bool,
        exclude_sensitive: bool,
    ) -> Vec<SearchItem> {
        self.candidates_filtered("", scope, exclude_clipboard, exclude_sensitive, false)
    }

    /// Typo-suggestion vocabulary for the overlay: candidate
    /// titles in `scope` with clipboard and sensitive items
    /// always excluded, so clipboard text can never leak into
    /// a "did you mean" chip. This is the only candidate-title
    /// surface outside the crate; raw candidates stay behind
    /// the agent facade's permission gate above.
    pub fn suggestion_titles(&self, scope: Option<Category>) -> Vec<String> {
        self.candidate_items_filtered(scope, true, true)
            .into_iter()
            .map(|item| item.title)
            .collect()
    }

    /// Find the item execute should act on for `id`, in the
    /// caller's permission view. Duplicate ids whose copies
    /// materially differ (action, category, sensitivity or
    /// target meta) are ambiguous: search may have displayed
    /// either copy depending on the query, so acting on an
    /// arbitrary one could act on a different target than
    /// the one shown. `Err(())` = ambiguous, refuse.
    /// Equivalent duplicates collapse to the most-live copy,
    /// matching search dedup's tie preference.
    pub(crate) fn find_filtered(
        &self,
        id: &str,
        exclude_clipboard: bool,
        exclude_sensitive: bool,
    ) -> Result<Option<SearchItem>, ()> {
        if id.is_empty() || id.chars().count() > MAX_ITEM_ID_CHARS {
            return Ok(None);
        }
        let mut copies: Vec<SearchItem> = self
            .candidates_filtered("", None, exclude_clipboard, exclude_sensitive, false)
            .into_iter()
            .filter(|i| i.id == id)
            .collect();
        // Calculator/conversion items are query-shaped; their
        // id encodes the expression so execute can rebuild
        // them. They join the duplicate set: a provider item
        // squatting on a calculator id with a different action
        // is ambiguous, not a silent override.
        if let Some(item) = crate::providers::calculator_item_from_id(id) {
            copies.push(item);
        }
        if let Some(item) = crate::providers::conversion_item_from_id(id) {
            copies.push(item);
        }
        let Some(first) = copies.first() else {
            return Ok(None);
        };
        // Compute the first copy's target meta once: the
        // equivalence closure rebuilt (and re-sorted) it for
        // every copy. Pick the most-live copy with a fold
        // instead of sorting all copies; first copy wins
        // status ties, exactly like the stable sort did.
        let first_meta = target_meta(first);
        if copies.iter().any(|c| {
            c.action != first.action
                || c.category != first.category
                || c.sensitive != first.sensitive
                || target_meta(c) != first_meta
        }) {
            return Err(());
        }
        let mut best: Option<SearchItem> = None;
        for copy in copies {
            let better = match &best {
                None => true,
                Some(b) => status_rank(copy.status) > status_rank(b.status),
            };
            if better {
                best = Some(copy);
            }
        }
        Ok(best)
    }

    /// Find an item by id. Ambiguous duplicate ids (copies
    /// that would act differently) return `None` rather than
    /// an arbitrary copy; see `find_filtered`.
    pub fn find(&self, id: &str) -> Option<SearchItem> {
        self.find_filtered(id, false, false).ok().flatten()
    }
}

/// The target-bearing preview meta of an item, sorted, for
/// duplicate-equivalence comparison.
fn target_meta(item: &SearchItem) -> Vec<(String, String)> {
    let mut meta: Vec<(String, String)> = item
        .preview
        .meta
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "Entry" | "Program" | "Query" | "Kind"))
        .cloned()
        .collect();
    meta.sort();
    meta.dedup();
    meta
}

pub fn relative_time(now: i64, then: i64) -> String {
    let secs = now.saturating_sub(then);
    if secs < -59 {
        // Genuinely in the future (scheduled item, clock skew
        // beyond a minute): say so instead of "just now".
        let ahead = secs.saturating_neg();
        return match ahead {
            60..=3599 => format!("in {} min", ahead / 60),
            3600..=86_399 => format!("in {} h", ahead / 3600),
            86_400..=2_591_999 => format!("in {} d", ahead / 86_400),
            2_592_000..=31_535_999 => format!("in {} mo", ahead / 2_592_000),
            _ => format!("in {} y", ahead / 31_536_000),
        };
    }
    match secs.max(0) {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", secs / 60),
        3600..=86_399 => format!("{} h ago", secs / 3600),
        86_400..=2_591_999 => format!("{} d ago", secs / 86_400),
        2_592_000..=31_535_999 => format!("{} mo ago", secs / 2_592_000),
        _ => format!("{} y ago", secs / 31_536_000),
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = bytes as f64;
    let mut u = 0;
    // Promote at the rounding boundary too: 1023.999 KB must
    // render as 1.0 MB, never "1024.0 KB".
    while v >= 1023.95 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_ordering() {
        let exact = fuzzy_score("terminal", "Terminal").unwrap().0;
        let prefix = fuzzy_score("term", "Terminal").unwrap().0;
        let substr = fuzzy_score("term", "Crabby Terminal").unwrap().0;
        let subseq = fuzzy_score("trmnl", "Terminal").unwrap().0;
        assert!(exact > prefix && prefix > substr && substr > subseq);
        assert!(fuzzy_score("xyz", "Terminal").is_none());
        assert!(fuzzy_score("terminalx", "Terminal").is_none());
        // Word-boundary subsequence beats scattered.
        let boundary = fuzzy_score("cf", "Crabby Files").unwrap().0;
        let scattered = fuzzy_score("cf", "Scruffy").unwrap().0;
        assert!(boundary > scattered);
        // Matched indices point at the query letters.
        let (_, idx) = fuzzy_score("cf", "Crabby Files").unwrap();
        assert_eq!(idx, vec![0, 7]);
    }

    #[test]
    fn query_prefixes() {
        assert_eq!(parse_query("app:term").scope, Some(Category::App));
        assert_eq!(parse_query("app:term").text, "term");
        assert_eq!(parse_query("> lock").scope, Some(Category::Action));
        assert_eq!(parse_query("=2+2").scope, Some(Category::Calculator));
        assert_eq!(parse_query("file:report").scope, Some(Category::File));
        assert_eq!(parse_query("clip:hello").scope, Some(Category::Clipboard));
        assert_eq!(parse_query("plain").scope, None);
    }

    #[test]
    fn history_frecency_and_roundtrip() {
        let mut h = History::default();
        let now = 1_797_372_330;
        h.record("apps:terminal", now - 3600);
        h.record("apps:terminal", now - 1800);
        h.record("apps:files", now - 40 * 86_400);
        assert!(h.boost("apps:terminal", now) > h.boost("apps:files", now));
        assert_eq!(h.recents()[0], "apps:terminal");
        let back = History::deserialize(&h.serialize());
        assert_eq!(back, h);
        assert_eq!(h.clear(), 2);
    }
    fn bare_item(id: &str, title: &str, category: Category, status: SourceStatus) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category,
            keywords: Vec::new(),
            provider: "Test".into(),
            status,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        }
    }

    struct FixedProvider(Vec<SearchItem>);
    impl Provider for FixedProvider {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
        }
        fn category(&self) -> Category {
            Category::App
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            "fixed".into()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            self.0.clone()
        }
    }

    struct PanicProvider;
    impl Provider for PanicProvider {
        fn id(&self) -> &'static str {
            "panic"
        }
        fn label(&self) -> &'static str {
            "Panic"
        }
        fn category(&self) -> Category {
            Category::App
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            panic!("note boom")
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            panic!("items boom")
        }
    }

    #[test]
    fn diacritic_and_expansion_folding() {
        assert!(fuzzy_score("cafe", "Café").is_some());
        assert!(fuzzy_score("café", "Cafe").is_some());
        // Decomposed e + combining acute folds like composed.
        assert!(fuzzy_score("cafe", "Cafe\u{0301}").is_some());
        assert!(fuzzy_score("resume", "Résumé").is_some());
        // ß expands to ss; matched indices address the
        // original title (Straße = 6 chars), never past it.
        let (_, idx) = fuzzy_score("strasse", "Straße").unwrap();
        assert_eq!(idx, vec![0, 1, 2, 3, 4, 5]);
        let (_, idx) = fuzzy_score("ss", "Straße").unwrap();
        assert_eq!(idx, vec![4]);
        assert!(fuzzy_score("ae", "Æsop").is_some());
        assert!(fuzzy_score("terminal", "Ｔｅｒｍｉｎａｌ").is_some());
        // A query of only combining marks matches nothing.
        assert!(fuzzy_score("\u{0301}", "Cafe").is_none());
        // Hostile sizes are bounded, not quadratic.
        assert!(fuzzy_score(&"a".repeat(10_000), "Terminal").is_none());
        let hay = "a".repeat(100_000);
        assert!(fuzzy_score("aaaaab", &hay).is_none());
    }

    #[test]
    fn phrases_and_negations() {
        let item = bare_item(
            "files:q",
            "Quarterly report final.pdf",
            Category::File,
            SourceStatus::Live,
        );
        assert!(score_item("\"quarterly report\"", &item).is_some());
        assert!(score_item("\"report quarterly\"", &item).is_none());
        assert!(score_item("report -final", &item).is_none());
        assert!(score_item("report -draft", &item).is_some());
        assert!(score_item("-\"report final\"", &item).is_none());
        // Negation is containment, not subsequence: -qrt must
        // not exclude via q...r...t in order.
        assert!(score_item("report -qrt", &item).is_some());
        // Unterminated quote is a phrase, not an error.
        assert!(score_item("\"quarterly report", &item).is_some());
        let toks = tokenize_query("  report  -draft \"two words\" -\"bad phrase\" ");
        assert_eq!(toks.len(), 4);
        assert!(toks[1].negated && toks[2].phrase && toks[3].negated && toks[3].phrase);
    }

    #[test]
    fn query_aliases_and_escape() {
        assert_eq!(parse_query("apps:term").scope, Some(Category::App));
        assert_eq!(
            parse_query("settings:appearance").scope,
            Some(Category::Setting)
        );
        assert_eq!(
            parse_query("clipboard:hello").scope,
            Some(Category::Clipboard)
        );
        assert_eq!(parse_query("calc:12").scope, Some(Category::Calculator));
        assert_eq!(parse_query("calc:12").text, "=12");
        assert_eq!(parse_query("FILES:report").text, "report");
        let escaped = parse_query("\\app:term");
        assert_eq!(escaped.scope, None);
        assert_eq!(escaped.text, "app:term");
        // Multibyte query heads must not panic the prefix scan.
        assert_eq!(parse_query("€€€ report").scope, None);
        assert_eq!(parse_query("日本語").text, "日本語");
    }

    #[test]
    fn dedup_panic_isolation_and_scope_intersection() {
        let dup_demo = bare_item(
            "apps:terminal",
            "Terminal",
            Category::App,
            SourceStatus::Demo,
        );
        let dup_live = bare_item(
            "apps:terminal",
            "Terminal",
            Category::App,
            SourceStatus::Live,
        );
        let engine = Engine::new(vec![
            Box::new(PanicProvider),
            Box::new(FixedProvider(vec![dup_demo])),
            Box::new(FixedProvider(vec![dup_live])),
        ]);
        let results = engine.search("terminal", None, 10, 0);
        assert_eq!(results.len(), 1, "duplicate ids collapse");
        assert_eq!(results[0].item.status, SourceStatus::Live);
        assert_eq!(engine.provider_notes().len(), 2, "panicking note skipped");
        // Chip and prefix disagree: intersect to empty.
        assert!(engine
            .search("app:terminal", Some(Category::File), 10, 0)
            .is_empty());
        assert_eq!(
            engine
                .search("app:terminal", Some(Category::App), 10, 0)
                .len(),
            1
        );
        assert!(engine.search("terminal", None, 0, 0).is_empty());
        // Hostile rank hints are clamped, never overflow.
        let mut hostile = bare_item("apps:x", "Xray", Category::App, SourceStatus::Live);
        hostile.rank_hint = Some(i32::MAX);
        let engine = Engine::new(vec![Box::new(FixedProvider(vec![hostile]))]);
        let results = engine.search("xray", None, 10, 0);
        assert!(results[0].score < 10_000);
    }

    #[test]
    fn history_hardening() {
        let mut h = History::default();
        h.record("bad\tid", 100);
        h.record("bad\nid", 100);
        h.record("", 100);
        assert!(h.entries.is_empty());
        h.record("apps:terminal", 1_000);
        h.record("apps:terminal", 500); // clock skew: no rewind
        assert_eq!(h.get("apps:terminal").unwrap().last_used_unix, 1_000);
        // Duplicate lines poison the id (no max-merge
        // synthesis); corrupt lines skipped, valid lines kept.
        let text = "# crabby-search history v1\napps:a\t2\t100\napps:a\t5\t50\ngarbage\napps:b\tx\t1\napps:c\t3\t7\n";
        let h = History::deserialize(text);
        assert!(h.get("apps:a").is_none());
        assert!(h.get("apps:b").is_none());
        assert_eq!(h.get("apps:c").unwrap().uses, 3);
        // Cap: recording past capacity evicts the oldest.
        let mut h = History::default();
        for i in 0..MAX_HISTORY_ENTRIES {
            h.entries.insert(
                format!("id:{i}"),
                HistoryEntry {
                    uses: 1,
                    last_used_unix: i as i64,
                },
            );
        }
        h.record("id:new", 999_999);
        assert_eq!(h.entries.len(), MAX_HISTORY_ENTRIES);
        assert!(h.get("id:0").is_none());
        assert!(h.get("id:new").is_some());
    }

    #[test]
    fn relative_time_future_and_sizes() {
        assert_eq!(relative_time(1_000, 1_000 + 3_600), "in 1 h");
        assert_eq!(relative_time(1_000, 1_030), "just now");
        assert!(relative_time(i64::MIN, i64::MAX).starts_with("in "));
        assert_eq!(human_size(1_500_000_000_000_000), "1.3 PB");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_history_strict_store() {
        let text = "# crabby-search history v1\n\
            apps:ok\t1\t2\n\
            apps:extra\t1\t2\t3\n\
            apps:lead\t01\t2\n\
            apps:plus\t+1\t2\n\
            apps:zero\t0\t2\n\
            apps:negative\t1\t-2\n\
            apps:format\u{2061}\t1\t2\n";
        let h = History::deserialize(text);
        assert_eq!(
            h.entries.len(),
            1,
            "{:?}",
            h.entries.keys().collect::<Vec<_>>()
        );
        assert!(h.get("apps:ok").is_some());
        assert_eq!(History::deserialize("apps:ok\t1\t2\n").entries.len(), 0);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_parse_query_bounded_and_engine_rejects_spoof_items() {
        // Backslash-escape recursion + unbounded text: a hostile
        // query must stay bounded, never recurse per backslash.
        let q = format!("{}app:term", "\\".repeat(100_000));
        let parsed = parse_query(&q);
        assert!(parsed.text.chars().count() <= MAX_SEARCH_QUERY_CHARS);
        assert_eq!(parse_query("\\app:term").text, "app:term");
        assert_eq!(parse_query("\\app:term").scope, None);
        // Blank/format-only titles and control/format ids are not
        // usable results, however a provider labels them.
        let mk = |id: &str, title: &str| SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category: Category::App,
            keywords: Vec::new(),
            provider: "T".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: String::new(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        };
        struct P(Vec<SearchItem>);
        impl Provider for P {
            fn id(&self) -> &'static str {
                "p"
            }
            fn label(&self) -> &'static str {
                "P"
            }
            fn category(&self) -> Category {
                Category::App
            }
            fn status(&self) -> SourceStatus {
                SourceStatus::Live
            }
            fn note(&self) -> String {
                String::new()
            }
            fn items(&self, _q: &str) -> Vec<SearchItem> {
                self.0.clone()
            }
        }
        let engine = Engine::new(vec![Box::new(P(vec![
            mk("apps:ok", "Terminal"),
            mk("apps:blank", "  \u{200b} "),
            mk("apps:bad\u{202e}id", "Terminal Two"),
            mk("apps:ctl\tid", "Terminal Three"),
        ]))]);
        let ids: Vec<String> = engine
            .search("terminal", None, 10, 0)
            .into_iter()
            .map(|r| r.item.id)
            .collect();
        assert_eq!(ids, vec!["apps:ok".to_string()]);
        // History serialize must not emit entries deserialize drops.
        let mut h = History::default();
        h.entries.insert(
            "apps:zero".into(),
            HistoryEntry {
                uses: 0,
                last_used_unix: 5,
            },
        );
        h.entries.insert(
            "apps:neg".into(),
            HistoryEntry {
                uses: 1,
                last_used_unix: -5,
            },
        );
        h.entries.insert(
            "apps:ok".into(),
            HistoryEntry {
                uses: 1,
                last_used_unix: 5,
            },
        );
        assert_eq!(History::deserialize(&h.serialize()).entries.len(), 1);
        assert!(!h.serialize().contains("apps:zero"));
        assert!(!h.serialize().contains("apps:neg"));
    }

    #[test]
    fn proof97_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert!(!valid_history_id(&format!("apps:term{c}inal")), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_char('a')));
    }
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    #[test]
    fn chief0025_history_duplicate_synthesis_crlf_and_space_spoof() {
        // Duplicate lines must not synthesise a frecency record
        // (max uses from one line, max time from another) that
        // no single line asserted; the id is ambiguous, drop it.
        let h = History::deserialize(
            "# crabby-search history v1\napps:a\t100\t1\napps:a\t1\t999999\napps:b\t2\t3\n",
        );
        assert!(h.get("apps:a").is_none(), "{:?}", h.entries);
        assert!(h.get("apps:b").is_some());
        // CRLF is a foreign file, not the LF writer grammar.
        let h = History::deserialize("# crabby-search history v1\r\napps:a\t1\t2\r\n");
        assert_eq!(h.entries.len(), 0);
        // Unicode-space spoof inside an id splits identity from
        // display; only plain spaces may appear inside an id.
        assert!(!valid_history_id("apps:my\u{a0}app"));
        assert!(!valid_history_id("apps:my\u{3000}app"));
        assert!(valid_history_id("apps:my app"));
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;

    fn item(id: &str, title: &str, rank_hint: Option<i32>) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category: Category::File,
            keywords: Vec::new(),
            provider: "test".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint,
        }
    }

    struct One(SearchItem);
    impl Provider for One {
        fn id(&self) -> &'static str {
            "test"
        }
        fn label(&self) -> &'static str {
            "Test"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            vec![self.0.clone()]
        }
    }

    #[test]
    fn chief1541_phrase_is_contiguous_and_hint_honours_negation() {
        // A quoted phrase is a unit: scattered subsequence
        // letters must not satisfy it.
        let scattered = item("files:a", "q3 stuff final", None);
        assert!(score_item("\"q3 final\"", &scattered).is_none());
        let exact = item("files:b", "the q3 final report", None);
        assert!(score_item("\"q3 final\"", &exact).is_some());
        // A provider rank hint must not bypass negations.
        let engine = Engine::new(vec![Box::new(One(item(
            "files:c",
            "draft report",
            Some(2_000),
        )))]);
        assert!(engine.search("report -draft", None, 10, 0).is_empty());
        assert_eq!(engine.search("report -final", None, 10, 0).len(), 1);
    }

    #[test]
    fn chief1541_fold_turkish_i_final_sigma_and_score_floor() {
        // İ lowercases to i + combining dot; the mark must not
        // survive folding and break the contiguous match.
        assert!(fuzzy_score("istanbul", "İstanbul").is_some());
        let (score, idx) = fuzzy_score("istanbul", "İstanbul").unwrap();
        assert!(score > 600, "{score}");
        assert_eq!(idx, (0..8).collect::<Vec<_>>());
        // Greek final sigma folds to sigma.
        assert!(fuzzy_score("οδοσ", "ΟΔΟΣ").is_some());
        // A real match never scores negative, however long the
        // field or scattered the subsequence.
        let long = format!("a{}", "x".repeat(8_000));
        assert!(fuzzy_score("a", &long).unwrap().0 > 0);
        let scattered = format!("a{}z", "x".repeat(2_000));
        assert!(fuzzy_score("az", &scattered).unwrap().0 > 0);
        // Exact still beats prefix-in-long-field.
        assert!(fuzzy_score("a", "a").unwrap().0 > fuzzy_score("a", &long).unwrap().0);
    }

    #[test]
    fn chief1541_human_size_and_relative_time_boundaries() {
        // Rounding must not render 1024.0 of a unit.
        assert_eq!(human_size(1_048_575), "1.0 MB");
        assert_eq!(human_size(1_023), "1023 B");
        assert_eq!(human_size(1_024), "1.0 KB");
        // Years, not a wall of months.
        assert_eq!(relative_time(10 * 365 * 86_400, 0), "10 y ago");
        assert_eq!(relative_time(0, 2 * 365 * 86_400), "in 2 y");
        assert_eq!(relative_time(40 * 86_400, 0), "1 mo ago");
    }
}

#[cfg(test)]
mod resume1_hardening_tests {
    use super::*;

    fn big_item() -> SearchItem {
        SearchItem {
            id: "test:big".into(),
            title: "Report".into(),
            subtitle: "x".repeat(100_000),
            category: Category::File,
            keywords: vec!["y".repeat(100_000); 64],
            provider: "p".repeat(10_000),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: "h".repeat(10_000),
                body: vec!["b".repeat(100_000); 64],
                meta: vec![("k".repeat(10_000), "v".repeat(100_000)); 64],
            },
            sensitive: false,
            rank_hint: None,
        }
    }

    struct One(SearchItem);
    impl Provider for One {
        fn id(&self) -> &'static str {
            "one"
        }
        fn label(&self) -> &'static str {
            "One"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            "one".into()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            vec![self.0.clone()]
        }
    }

    #[test]
    fn provider_fields_bounded_and_history_tabs_bounded() {
        let engine = Engine::new(vec![Box::new(One(big_item()))]);
        let got = engine.candidates("report", None);
        assert_eq!(got.len(), 1);
        assert!(got[0].subtitle.chars().count() <= 1_024);
        assert!(got[0].keywords.len() <= 32);
        assert!(got[0]
            .keywords
            .iter()
            .all(|k| k.chars().count() <= MAX_ITEM_TITLE_CHARS));
        assert!(got[0].preview.body.len() <= 16);
        assert!(got[0].preview.meta.len() <= 32);
        // Hostile tab flood: rejected without materialising it.
        let text = format!("# crabby-search history v1\n{}\n", "\t".repeat(1_000_000));
        assert!(History::deserialize(&text).entries.is_empty());
        let ok = History::deserialize("# crabby-search history v1\napps:x\t1\t123\n");
        assert_eq!(ok.entries.len(), 1);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    struct Fixed(Vec<SearchItem>);
    impl Provider for Fixed {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            self.0.clone()
        }
    }

    fn mk(id: &str, title: &str, sensitive: bool, action: ItemAction) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category: Category::File,
            keywords: Vec::new(),
            provider: "Fixed".into(),
            status: SourceStatus::Live,
            action,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: None,
        }
    }

    #[test]
    fn filtered_search_excludes_sensitive_before_scoring_and_limit() {
        let secret = mk("files:vault", "zebra vault", true, ItemAction::Info);
        let visible = mk("files:zebra", "zebra report", false, ItemAction::Info);
        let engine = Engine::new(vec![Box::new(Fixed(vec![secret, visible]))]);
        // Limit 1: the sensitive copy must not consume it.
        let results = engine.search_filtered("zebra", None, 1, 0, false, true);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].item.id, "files:zebra");
        // Unfiltered owner search still sees both.
        assert_eq!(engine.search("zebra", None, 10, 0).len(), 2);
    }

    #[test]
    fn find_refuses_ambiguous_duplicates_and_accepts_long_ids() {
        let a = mk("files:dup", "Dup", false, ItemAction::CopyText("a".into()));
        let mut b = a.clone();
        b.action = ItemAction::CopyText("b".into());
        let engine = Engine::new(vec![Box::new(Fixed(vec![a.clone(), b]))]);
        assert!(engine.find("files:dup").is_none());
        assert!(engine.find_filtered("files:dup", false, false).is_err());
        // Equivalent duplicates collapse to the live copy.
        let mut demo = a.clone();
        demo.status = SourceStatus::Demo;
        let engine = Engine::new(vec![Box::new(Fixed(vec![demo, a]))]);
        assert_eq!(engine.find("files:dup").unwrap().status, SourceStatus::Live);
        // Id at the item cap is findable.
        let long_id = format!("files:{}", "a".repeat(MAX_ITEM_ID_CHARS - 6));
        let engine = Engine::new(vec![Box::new(Fixed(vec![mk(
            &long_id,
            "Long",
            false,
            ItemAction::Info,
        )]))]);
        assert!(engine.find(&long_id).is_some());
    }

    #[test]
    fn chief0041_find_first_live_tie_and_meta_order() {
        // Equivalent copies (target meta in different order)
        // with equal status: the first copy wins, as the
        // stable sort chose.
        let mut a = mk("files:dup", "First", false, ItemAction::Info);
        a.preview.meta = vec![
            ("Entry".into(), "/tmp/x".into()),
            ("Kind".into(), "file".into()),
        ];
        let mut b = mk("files:dup", "Second", false, ItemAction::Info);
        b.preview.meta = vec![
            ("Kind".into(), "file".into()),
            ("Entry".into(), "/tmp/x".into()),
        ];
        let engine = Engine::new(vec![Box::new(Fixed(vec![a, b]))]);
        assert_eq!(engine.find("files:dup").unwrap().title, "First");
    }

    #[test]
    fn target_meta_and_copy_payload_bounds_reject_items() {
        // Oversized Entry meta: rejected, never truncated
        // into a different launch target.
        let mut item = mk("apps:x", "Xray", false, ItemAction::LaunchApp("x".into()));
        item.category = Category::App;
        item.preview.meta = vec![(
            "Entry".into(),
            format!("/usr/share/applications/{}.desktop", "a".repeat(5_000)),
        )];
        let engine = Engine::new(vec![Box::new(Fixed(vec![item]))]);
        assert!(engine.search("xray", None, 10, 0).is_empty());
        // Duplicated differing Query meta: rejected.
        let mut item = mk(
            "saved:X",
            "Xray saved",
            false,
            ItemAction::ApplySavedSearch("X".into()),
        );
        item.category = Category::SavedSearch;
        item.preview.meta = vec![
            ("Query".into(), "file:a".into()),
            ("Query".into(), "file:b".into()),
        ];
        let engine = Engine::new(vec![Box::new(Fixed(vec![item]))]);
        assert!(engine.search("xray", None, 10, 0).is_empty());
        // Oversized copy payload: rejected whole.
        let item = mk(
            "clip:big",
            "bigcopy",
            false,
            ItemAction::CopyText("x".repeat(MAX_COPY_TEXT_CHARS + 1)),
        );
        let engine = Engine::new(vec![Box::new(Fixed(vec![item]))]);
        assert!(engine.search("bigcopy", None, 10, 0).is_empty());
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    struct One(SearchItem);
    impl Provider for One {
        fn id(&self) -> &'static str {
            "one"
        }
        fn label(&self) -> &'static str {
            "One"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            "one".into()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            vec![self.0.clone()]
        }
    }

    #[test]
    fn secret_shaped_file_title_excluded_without_sensitive() {
        let item = SearchItem {
            id: "files:token".into(),
            title: "ghp_1234567890abcdefghij.txt".into(),
            subtitle: String::new(),
            category: Category::File,
            keywords: Vec::new(),
            provider: "One".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: String::new(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        };
        let engine = Engine::new(vec![Box::new(One(item))]);
        assert!(engine
            .search_filtered("ghp", None, 10, 0, false, true)
            .is_empty());
        assert_eq!(
            engine
                .search_filtered("ghp", None, 10, 0, false, false)
                .len(),
            1
        );
    }
}

#[cfg(test)]
mod chief1211_lane2_tests {
    use super::*;

    fn item(title: &str, subtitle: &str, keywords: Vec<&str>) -> SearchItem {
        SearchItem {
            id: "test:item".into(),
            title: title.into(),
            subtitle: subtitle.into(),
            category: Category::File,
            keywords: keywords.into_iter().map(str::to_string).collect(),
            provider: "test".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        }
    }

    struct One(SearchItem);
    impl Provider for One {
        fn id(&self) -> &'static str {
            "one"
        }
        fn label(&self) -> &'static str {
            "One"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            vec![self.0.clone()]
        }
    }

    #[test]
    fn chief1211_prepared_folding_exact_scores() {
        // Per-char folding, exactly as before the prepared
        // refactor: final sigma, ß expansion, and İ's
        // combining dot all fold to exact matches (1400).
        assert_eq!(fuzzy_score("οδοσ", "ΟΔΟΣ"), Some((1400, vec![0, 1, 2, 3])));
        assert_eq!(
            fuzzy_score("strasse", "Straße"),
            Some((1400, vec![0, 1, 2, 3, 4, 5]))
        );
        assert_eq!(
            fuzzy_score("istanbul", "İstanbul"),
            Some((1400, (0..8).collect()))
        );
        // A prepared query reused across fields scores each
        // exactly like a fresh `fuzzy_score` call.
        let prepared = PreparedQuery::new("straße");
        for text in ["Straße", "STRASSE", "die Straße ist", "Strassex", "Berlin"] {
            assert_eq!(
                prepared.score(&PreparedField::new(text)),
                fuzzy_score("straße", text),
                "{text}"
            );
        }
        // Empty vs folds-away queries keep their answers.
        assert_eq!(fuzzy_score("", "anything"), Some((0, Vec::new())));
        assert_eq!(fuzzy_score("\u{0301}", "anything"), None);
        let it = item("Report", "", vec![]);
        assert!(score_item("\"\u{0301}\"", &it).is_none());
    }

    #[test]
    fn chief1211_phrase_negation_and_overlong_token_precedence() {
        let it = item("Report Straße final", "quarterly", vec!["finance"]);
        // Negation containment folds ß like positive scoring.
        assert!(score_item("report -strasse", &it).is_none());
        assert!(score_item("report -strassx", &it).is_some());
        // Phrase must be contiguous in one field; the same
        // words split across title/subtitle do not satisfy it.
        assert!(score_item("\"report quarterly\"", &it).is_none());
        assert!(score_item("\"straße final\"", &it).is_some());
        // An over-long (>512 char) token never matches on its
        // truncated prefix, and as a negation never excludes.
        let long = "a".repeat(MAX_FUZZY_QUERY_CHARS + 1);
        let hay = item(&"a".repeat(600), "", vec![]);
        assert!(score_item(&long, &hay).is_none());
        assert!(score_item(&format!("\"{long}\""), &hay).is_none());
        assert!(score_item(&format!("report -{long}"), &it).is_some());
        // Keyword cap: only the first 32 keywords are scored.
        let mut kws = vec!["nomatch"; MAX_KEYWORDS_SCORED];
        kws.push("zebra");
        assert!(score_item("zebra", &item("Report", "", kws)).is_none());
        let mut kws = vec!["nomatch"; MAX_KEYWORDS_SCORED - 1];
        kws.push("zebra");
        assert!(score_item("zebra", &item("Report", "", kws)).is_some());
        // Duplicate tokens do not duplicate highlight indices.
        let (_, matched) = score_item("report report", &item("Report", "", vec![])).unwrap();
        assert_eq!(matched, vec![0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn chief1211_engine_matches_score_item_battery() {
        // The engine now prepares tokens once per query
        // instead of calling `score_item` per candidate;
        // results must be identical, score and highlights.
        let cases: &[(&str, &str, &str, &[&str])] = &[
            ("report", "Quarterly Report.pdf", "finance", &["q3"]),
            ("q3 report -draft", "Q3 Report final", "", &[]),
            ("\"q3 report\"", "the q3 report here", "", &[]),
            ("\"report q3\"", "the q3 report here", "", &[]),
            ("strasse -berlin", "Straße", "Berlin office", &[]),
            ("οδοσ", "ΟΔΟΣ", "", &[]),
            ("istanbul", "İstanbul guide", "", &["travel"]),
            ("cafe", "Cafe\u{0301} menu", "", &[]),
            ("rprt", "Report", "", &[]),
            ("-draft", "Report", "", &[]),
            ("zebra", "Report", "zebra crossing", &[]),
            ("zebra", "Report", "", &["zebra"]),
            ("nomatch", "Report", "", &[]),
        ];
        for (query, title, subtitle, keywords) in cases {
            let it = item(title, subtitle, keywords.to_vec());
            let expected = score_item(query, &it);
            let engine = Engine::new(vec![Box::new(One(it))]);
            let got = engine.search(query, None, 10, 0);
            match expected {
                Some((score, matched)) => {
                    assert_eq!(got.len(), 1, "{query} / {title}");
                    assert_eq!(got[0].score, score, "{query} / {title}");
                    assert_eq!(got[0].matched, matched, "{query} / {title}");
                }
                None => assert!(got.is_empty(), "{query} / {title}"),
            }
        }
    }

    #[test]
    fn chief1211_large_candidate_set_multi_token() {
        // MAX_CANDIDATES items, phrase + negation + keyword
        // tokens: one tokenisation/fold of the query, one
        // fold of each field, deterministic top hit.
        struct Many(Vec<SearchItem>);
        impl Provider for Many {
            fn id(&self) -> &'static str {
                "many"
            }
            fn label(&self) -> &'static str {
                "Many"
            }
            fn category(&self) -> Category {
                Category::File
            }
            fn status(&self) -> SourceStatus {
                SourceStatus::Live
            }
            fn note(&self) -> String {
                String::new()
            }
            fn items(&self, _q: &str) -> Vec<SearchItem> {
                self.0.clone()
            }
        }
        let items: Vec<SearchItem> = (0..MAX_CANDIDATES)
            .map(|i| {
                let mut it = item(
                    &format!("Report {i} Straße"),
                    "quarterly finance",
                    vec!["finance", "quarterly"],
                );
                it.id = format!("files:{i}");
                it
            })
            .collect();
        let engine = Engine::new(vec![Box::new(Many(items))]);
        let got = engine.search("report \"straße\" finance -draft", None, 10, 0);
        assert_eq!(got.len(), 10);
        assert_eq!(got[0].item.id, "files:0");
        assert!(got.windows(2).all(|w| w[0].score >= w[1].score));
        // Negation excludes the whole set.
        assert!(engine.search("report -strasse", None, 10, 0).is_empty());
    }
}

#[cfg(test)]
mod chief1241_lane2_tests {
    use super::*;

    /// The pre-streaming tokenizer (collected `Vec<char>`)
    /// as reference: the streaming rewrite must agree on
    /// every input, including cap/escape/negation edges.
    fn reference_tokenize(query: &str) -> Vec<QueryToken> {
        let chars: Vec<char> = query.chars().take(MAX_SEARCH_QUERY_CHARS).collect();
        let mut tokens = Vec::new();
        let mut i = 0usize;
        while i < chars.len() && tokens.len() < MAX_QUERY_TOKENS {
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            let mut negated = false;
            if chars[i] == '-'
                && chars
                    .get(i + 1)
                    .is_some_and(|c| !c.is_whitespace() && *c != '-')
            {
                negated = true;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
                let mut text = String::new();
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && chars.get(i + 1).is_some_and(|c| *c == '"' || *c == '\\')
                    {
                        i += 1;
                    }
                    text.push(chars[i]);
                    i += 1;
                }
                i = (i + 1).min(chars.len());
                if !text.trim().is_empty() {
                    tokens.push(QueryToken {
                        text,
                        negated,
                        phrase: true,
                    });
                }
            } else {
                let start = i;
                while i < chars.len() && !chars[i].is_whitespace() {
                    i += 1;
                }
                if start < i {
                    let text: String = chars[start..i].iter().collect();
                    if text != "-" {
                        tokens.push(QueryToken {
                            text,
                            negated,
                            phrase: false,
                        });
                    }
                }
            }
        }
        tokens
    }

    #[test]
    fn streaming_tokenize_equals_reference_across_corpus() {
        let mut corpus: Vec<String> = [
            "",
            " ",
            "-",
            "--",
            "--x",
            "- x",
            "-5",
            "report -draft \"two words\" -\"bad phrase\"",
            "\"unterminated phrase",
            "-\"unterminated",
            "\"\" \"  \" real",
            "\"a\\\"b\" \"c\\\\d\" \"e\\nf\"",
            "\\\"not a phrase\\\"",
            "a\"b c\"d",
            "-\"\" -\" \" keep",
            "tabs\tand\nnewlines\r\n-\"multi word\"",
            "café Straße ΟΔΟΣ \u{3000}fullwidth",
            "\"trailing backslash\\",
            "\"\\\"\"",
            "- - -x -- -\"y\"",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Cap edges: token/phrase/escape/negation cut at
        // exactly MAX_SEARCH_QUERY_CHARS chars, multibyte
        // included, and dropped tokens not eating the
        // MAX_QUERY_TOKENS budget.
        corpus.push("a".repeat(MAX_SEARCH_QUERY_CHARS + 500));
        corpus.push(format!("{} tail", "é".repeat(MAX_SEARCH_QUERY_CHARS - 2)));
        corpus.push(format!("\"{}\" after", "x".repeat(MAX_SEARCH_QUERY_CHARS)));
        corpus.push(format!("{}-draft", " ".repeat(MAX_SEARCH_QUERY_CHARS - 1)));
        corpus.push(format!("{}\\\"", "y".repeat(MAX_SEARCH_QUERY_CHARS - 2)));
        corpus.push("\"\" ".repeat(200) + "survivor");
        corpus.push("- ".repeat(200) + "survivor");
        corpus.push((0..100).map(|i| format!("tok{i} ")).collect());
        corpus.push("word ".repeat(10_000));
        for query in &corpus {
            assert_eq!(
                tokenize_query(query),
                reference_tokenize(query),
                "query {query:.80?}"
            );
        }
        // Token cap and char cap both hold on hostile input.
        let toks = tokenize_query(&"word ".repeat(10_000));
        assert_eq!(toks.len(), MAX_QUERY_TOKENS);
        let toks = tokenize_query(&"é".repeat(100_000));
        assert_eq!(toks.len(), 1);
        assert_eq!(toks[0].text.chars().count(), MAX_SEARCH_QUERY_CHARS);
    }

    #[test]
    fn prepared_statics_score_identically_to_lazy_fields() {
        // Borrowed pre-folded subtitle/keywords must score
        // exactly like folding them per item: same totals,
        // same highlights, negations included.
        let subtitle = PreparedField::new("Clipboard \u{b7} URL \u{b7} Pinned \u{b7} Enter copies");
        let keywords = [
            PreparedField::new("copy"),
            PreparedField::new("paste"),
            PreparedField::new("url"),
        ];
        for query in [
            "clipboard",
            "url pinned",
            "copy",
            "\"enter copies\"",
            "clipboard -pinned",
            "clipboard -missing",
            "zzzz",
            "-url",
        ] {
            let tokens = prepare_tokens(&tokenize_query(query));
            let title = PreparedField::new("Quarterly report");
            let mut borrowed = PreparedFields::with_prepared_fields(&title, &subtitle, &keywords);
            let mut lazy = PreparedFields::new(
                "Quarterly report",
                "Clipboard \u{b7} URL \u{b7} Pinned \u{b7} Enter copies",
                &["copy", "paste", "url"],
            );
            assert_eq!(
                score_fields_prepared(&tokens, Category::Clipboard, &mut borrowed),
                score_fields_prepared(&tokens, Category::Clipboard, &mut lazy),
                "query {query:?}"
            );
        }
    }
}

#[cfg(test)]
mod chief1341_lane2_tests {
    use super::*;

    /// The pre-packing scorer as reference: three parallel
    /// Vecs (original chars, folded chars, usize map),
    /// boundary re-derived from the original chars, naive
    /// contiguous search. The packed single-Vec
    /// `PreparedField` must agree on every input.
    fn reference_fuzzy(query: &str, text: &str) -> Option<(i32, Vec<usize>)> {
        if query.chars().take(MAX_FUZZY_QUERY_CHARS + 1).count() > MAX_FUZZY_QUERY_CHARS {
            return None;
        }
        let mut q = Vec::new();
        for c in query.chars() {
            fold_char(c, &mut |ch| q.push(ch));
        }
        if q.is_empty() {
            return if query.is_empty() {
                Some((0, Vec::new()))
            } else {
                None
            };
        }
        let mut orig = Vec::new();
        let mut folded = Vec::new();
        let mut map = Vec::new();
        for (idx, c) in text.chars().take(MAX_FUZZY_TEXT_CHARS).enumerate() {
            orig.push(c);
            let before = folded.len();
            fold_char(c, &mut |ch| folded.push(ch));
            for _ in before..folded.len() {
                map.push(idx);
            }
        }
        let boundary = |i: usize| {
            if i == 0 {
                return true;
            }
            let Some(&cur) = orig.get(i) else {
                return false;
            };
            let prev = orig[i - 1];
            !prev.is_alphanumeric() || (prev.is_lowercase() && cur.is_uppercase())
        };
        if q.len() > folded.len() {
            return None;
        }
        if let Some(start) = folded.windows(q.len()).position(|w| w == q.as_slice()) {
            let mut matched: Vec<usize> = (start..start + q.len()).map(|i| map[i]).collect();
            matched.dedup();
            let mut score = 600i32;
            if start == 0 {
                score += 400;
                if q.len() == folded.len() {
                    score += 400;
                }
            } else if boundary(map[start]) {
                score += 200;
            }
            score -= ((folded.len() - q.len()) as i32).saturating_mul(2).min(500);
            return Some((score.max(1), matched));
        }
        let mut score = 0i32;
        let mut matched = Vec::new();
        let mut ti = 0usize;
        let mut prev_folded: Option<usize> = None;
        for qc in &q {
            let mut found = None;
            while ti < folded.len() {
                if folded[ti] == *qc {
                    found = Some(ti);
                    ti += 1;
                    break;
                }
                ti += 1;
            }
            let idx = found?;
            score += 40;
            if prev_folded == Some(idx.wrapping_sub(1)) && idx > 0 {
                score += 35;
            }
            if boundary(map[idx]) {
                score += 30;
            }
            if idx == 0 {
                score += 30;
            }
            matched.push(map[idx]);
            prev_folded = Some(idx);
        }
        let span = matched.last().unwrap() - matched.first().unwrap() + 1;
        score -= ((span - q.len().min(span)) as i32)
            .saturating_mul(6)
            .min(500);
        score -= (matched.first().copied().unwrap_or(0) as i32)
            .saturating_mul(4)
            .min(200);
        matched.dedup();
        Some((score.max(1), matched))
    }

    #[test]
    fn packed_prepared_field_equals_three_vec_reference() {
        // One 8-byte entry per folded char, one allocation.
        assert_eq!(std::mem::size_of::<PreparedChar>(), 8);
        // Expansion/contraction/boundary packing, pinned:
        // "a ßB" folds to a, space, s, s, b; both s chars
        // address original index 2 and inherit its
        // boundary (after a space), B is a camel hump.
        let field = PreparedField::new("a ßB");
        let packed: Vec<(char, usize, bool)> = field
            .chars
            .iter()
            .map(|c| (c.folded, c.orig_index(), c.boundary()))
            .collect();
        assert_eq!(
            packed,
            vec![
                ('a', 0, true),
                (' ', 1, false),
                ('s', 2, true),
                ('s', 2, true),
                ('b', 3, true),
            ]
        );
        // A combining mark folds away and shifts nothing.
        let field = PreparedField::new("e\u{301}x");
        let packed: Vec<(char, usize)> = field
            .chars
            .iter()
            .map(|c| (c.folded, c.orig_index()))
            .collect();
        assert_eq!(packed, vec![('e', 0), ('x', 2)]);

        let texts = [
            "",
            "Quarterly Report.pdf",
            "fooBarBaz",
            "FOOBar",
            "a1B2c3",
            "under_score Name",
            "Straße fest",
            "a-ß",
            "Cafe\u{301} menu",
            "ﬀoo ﬁle ﬃsh",
            "İstanbul guide",
            "ΟΔΟΣ οδοσ",
            "Ｆｉｌｅ Ｎａｍｅ",
            "naïve—dash “quoted”",
            "Æsop Œuvre",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
            "x",
            "ß",
            "e\u{301}",
        ];
        let queries = [
            "",
            "report",
            "qrp",
            "fbb",
            "fb",
            "a1b",
            "usn",
            "strasse",
            "ss",
            "cafe",
            "ffoo",
            "file",
            "istanbul",
            "οδοσ",
            "file name",
            "naive-dash",
            "aesop",
            "oeuvre",
            "aaaaab",
            "x",
            "ß",
            "\u{301}",
            "zzzz",
            "reportpdf",
        ];
        for text in texts {
            for query in queries {
                assert_eq!(
                    fuzzy_score(query, text),
                    reference_fuzzy(query, text),
                    "query {query:?} text {text:?}"
                );
            }
        }
        // Caps: past MAX_FUZZY_TEXT_CHARS nothing matches,
        // and an over-long query never matches its prefix.
        let long_text = format!("{}zebra", "a".repeat(MAX_FUZZY_TEXT_CHARS));
        assert_eq!(
            fuzzy_score("zebra", &long_text),
            reference_fuzzy("zebra", &long_text)
        );
        assert_eq!(fuzzy_score("zebra", &long_text), None);
        let long_query = "a".repeat(MAX_FUZZY_QUERY_CHARS + 1);
        assert_eq!(
            fuzzy_score(&long_query, &"a".repeat(600)),
            reference_fuzzy(&long_query, &"a".repeat(600))
        );
    }

    #[test]
    fn prepared_fields_all_borrowed_score_like_lazy() {
        // Clipboard path: title folded once per snapshot,
        // subtitle/keywords statics. Identical totals and
        // highlights to folding everything per item,
        // negations and phrases included.
        let title = PreparedField::new("Straße Report");
        let subtitle = PreparedField::new("Clipboard \u{b7} Text \u{b7} Enter copies");
        let keywords = [
            PreparedField::new("copy"),
            PreparedField::new("paste"),
            PreparedField::new("text"),
        ];
        for query in [
            "strasse",
            "report copy",
            "\"enter copies\"",
            "report -pinned",
            "report -strasse",
            "-text",
            "srp",
            "zzzz",
        ] {
            let tokens = prepare_tokens(&tokenize_query(query));
            let mut borrowed = PreparedFields::with_prepared_fields(&title, &subtitle, &keywords);
            let mut lazy = PreparedFields::new(
                "Straße Report",
                "Clipboard \u{b7} Text \u{b7} Enter copies",
                &["copy", "paste", "text"],
            );
            assert_eq!(
                score_fields_prepared(&tokens, Category::Clipboard, &mut borrowed),
                score_fields_prepared(&tokens, Category::Clipboard, &mut lazy),
                "query {query:?}"
            );
        }
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_canonical_numbers_delegate_to_foundation() {
        for s in [
            "0",
            "7",
            "-7",
            "9223372036854775807",
            "-9223372036854775808",
        ] {
            assert_eq!(
                canonical_i64(s),
                foundation::text::canonical_i64_option(s),
                "{s}"
            );
            assert!(canonical_i64(s).is_some(), "{s}");
        }
        for s in ["", "-0", "07", "+7", " 7", "7 ", "9223372036854775808"] {
            assert_eq!(canonical_i64(s), None, "{s:?}");
        }
        for s in ["0", "7", "18446744073709551615"] {
            assert_eq!(
                canonical_u64(s),
                foundation::text::canonical_u64_option(s),
                "{s}"
            );
            assert!(canonical_u64(s).is_some(), "{s}");
        }
        for s in ["", "-1", "07", "+7", "18446744073709551616"] {
            assert_eq!(canonical_u64(s), None, "{s:?}");
        }
    }
}
