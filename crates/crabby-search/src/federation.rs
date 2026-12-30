//! Leap-12: Start/search federation ranking planner with
//! privacy gates.
//!
//! One deterministic plan over five sources (apps, files,
//! settings pages, commands, recent): per-source caps, tiered
//! ranking (exact > prefix > word-prefix > substring > fuzzy >
//! keyword), local-only recency/frequency signals, a pinned
//! boost that can never cross a tier, cross-source
//! deduplication, hostile-query sanitisation, and privacy
//! gates (per-source opt-out, private/incognito exclusion,
//! local-only history with clear/forget *planning*).
//!
//! Pure planning: this module executes nothing, reads no
//! files, and emits no telemetry. History signals are supplied
//! by the caller from the local store and never leave the
//! device; suppressed private/opted-out candidates contribute
//! counts only, never titles, to the plan. The shell crate
//! carries the same model over its Start corpus
//! (`start_search_federation`); the crates do not depend on
//! each other, so the two planners are kept in sync by their
//! mirrored tests until a shared crate is in scope.

use crate::model::{Category, History, SearchItem};

pub const MAX_FED_QUERY_CHARS: usize = 256;
pub const MAX_FED_TOKENS: usize = 16;
pub const MAX_FED_TOKEN_CHARS: usize = 64;
pub const MAX_FED_CANDIDATES: usize = 16_384;
pub const MAX_CANDIDATES_PER_SOURCE: usize = 4_096;
pub const MAX_PER_SOURCE_CAP: usize = 50;
pub const MAX_TOTAL_CAP: usize = 100;
pub const MAX_FED_LABEL_CHARS: usize = 160;
/// Aligned with the engine/agent id caps: a federation row
/// that is shown carries an id execute will accept.
pub const MAX_FED_ID_CHARS: usize = 2_048;
const MAX_KEYWORDS: usize = 16;
/// Frecency half-life, matching the shell Start model.
pub const FED_HALF_LIFE_SECS: f64 = 7.0 * 24.0 * 3600.0;

// ---------------------------------------------------------------- sources

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    Apps,
    Files,
    Settings,
    Commands,
    Recent,
}

impl Source {
    pub const ALL: [Source; 5] = [
        Source::Apps,
        Source::Files,
        Source::Settings,
        Source::Commands,
        Source::Recent,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Source::Apps => "apps",
            Source::Files => "files",
            Source::Settings => "settings",
            Source::Commands => "commands",
            Source::Recent => "recent",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Source::Apps => "Apps",
            Source::Files => "Files",
            Source::Settings => "Settings",
            Source::Commands => "Commands",
            Source::Recent => "Recent",
        }
    }
    pub fn from_id(id: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|s| s.id() == id)
    }
    fn index(self) -> usize {
        Source::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
    /// Small prior (< every boost gap): what people usually
    /// mean wins near-ties, never a stronger tier.
    fn prior(self) -> i32 {
        match self {
            Source::Apps => 50,
            Source::Commands => 45,
            Source::Settings => 40,
            Source::Files => 30,
            Source::Recent => 20,
        }
    }
}

// ---------------------------------------------------------------- sanitising

/// Characters that must never reach matching, rendering, or an
/// accessibility label: C0/C1 controls, bidi overrides/isolates
/// and marks, zero-width characters, the BOM, soft hyphen, and
/// Unicode tag characters (invisible instruction smuggling).
fn is_stripped(c: char) -> bool {
    c.is_control()
        || crate::model::is_format_char(c)
        || matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}')
}

/// Sanitise a display label: strip hostile characters, fold
/// all whitespace runs to one space, cap length. Returns
/// `None` when nothing printable remains.
pub fn sanitize_label(raw: &str, max_chars: usize) -> Option<String> {
    // A caller passing usize::MAX ("no truncation") must not
    // turn this into an unbounded scan/clone.
    let max_chars = max_chars.min(MAX_FED_ID_CHARS);
    if max_chars == 0 {
        return None;
    }
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut pending_space = false;
    // Bounded scan: a hostile label of megabytes of spaces/
    // stripped chars must not be walked whole per candidate.
    for c in raw
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(1_024))
    {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if is_stripped(c) {
            continue;
        }
        if pending_space {
            if out_chars.saturating_add(2) > max_chars {
                break; // no room for space + char; no trailing space
            }
            out.push(' ');
            out_chars += 1;
            pending_space = false;
        }
        out.push(c);
        out_chars += 1;
        if out_chars >= max_chars {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedQuery {
    pub text: String,
    pub tokens: Vec<String>,
    /// Input exceeded the length/token caps and was cut.
    pub truncated: bool,
    /// Hostile characters removed before matching.
    pub stripped: usize,
}

/// Sanitise a raw query: strip control/bidi/zero-width/tag
/// characters (tabs/newlines become spaces), cap total length,
/// token count, and per-token length. Deterministic and total:
/// any input, however hostile, yields a bounded query.
pub fn sanitize_query(raw: &str) -> SanitizedQuery {
    let mut stripped = 0usize;
    let mut cleaned = String::new();
    let mut truncated = false;
    // Bounded scan (stripped chars do not advance the length
    // cap, so without this a megabyte of bidi marks is
    // walked whole).
    let mut scanned = 0usize;
    // Track the cleaned length incrementally: recounting
    // `cleaned.chars()` per input char made sanitising
    // quadratic in the (bounded) scan.
    let mut cleaned_chars = 0usize;
    for c in raw.chars() {
        scanned += 1;
        if scanned > MAX_FED_QUERY_CHARS * 4 + 1_024 {
            truncated = true;
            break;
        }
        if cleaned_chars >= MAX_FED_QUERY_CHARS {
            truncated = true;
            break;
        }
        if c.is_whitespace() {
            cleaned.push(' ');
            cleaned_chars += 1;
        } else if is_stripped(c) {
            stripped += 1;
        } else {
            cleaned.push(c);
            cleaned_chars += 1;
        }
    }
    let mut tokens: Vec<String> = Vec::new();
    for tok in cleaned.split_whitespace() {
        if tokens.len() >= MAX_FED_TOKENS {
            truncated = true;
            break;
        }
        if tok.chars().count() > MAX_FED_TOKEN_CHARS {
            truncated = true;
        }
        tokens.push(tok.chars().take(MAX_FED_TOKEN_CHARS).collect());
    }
    SanitizedQuery {
        text: tokens.join(" "),
        tokens,
        truncated,
        stripped,
    }
}

/// Case/diacritic fold for matching (small auditable table,
/// mirroring `model`'s folder): `cafe` finds `café`.
fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{0300}'..='\u{036f}' => {}
            'ß' | 'ẞ' => out.push_str("ss"),
            _ => {
                for lower in c.to_lowercase() {
                    out.push(match lower {
                        'à'..='å' => 'a',
                        'ç' => 'c',
                        'è'..='ë' => 'e',
                        'ì'..='ï' => 'i',
                        'ñ' => 'n',
                        'ò'..='ö' => 'o',
                        'ù'..='ü' => 'u',
                        'ý' | 'ÿ' => 'y',
                        other => other,
                    });
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- inputs

/// One candidate from one source. Ids are opaque; titles and
/// subtitles are sanitised by the planner before use.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub source: Source,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub keywords: Vec<String>,
    pub pinned: bool,
    /// Private/incognito item: never planned, never titled in
    /// any output, counted only.
    pub private: bool,
    /// Local-only usage signals (never transmitted).
    pub uses: u32,
    pub last_used_unix: i64,
    /// Explicit cross-source identity (e.g. the same app from
    /// the suite catalog and the installed-apps scan).
    pub dedup_key: Option<String>,
}

impl Candidate {
    pub fn new(source: Source, id: impl Into<String>, title: impl Into<String>) -> Candidate {
        Candidate {
            source,
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            keywords: Vec::new(),
            pinned: false,
            private: false,
            uses: 0,
            last_used_unix: 0,
            dedup_key: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuppressReason {
    /// User opted this source out of federation.
    OptedOut,
    /// Private/incognito session: recent + history excluded.
    PrivateMode,
    /// History recording/signals switched off entirely.
    HistoryOff,
}

impl SuppressReason {
    pub fn label(self) -> &'static str {
        match self {
            SuppressReason::OptedOut => "Turned off in search privacy settings",
            SuppressReason::PrivateMode => "Hidden in private mode",
            SuppressReason::HistoryOff => "History is off",
        }
    }
}

/// Privacy gates. Defaults: every source on, history on, not
/// private. There is deliberately no telemetry switch: the
/// planner has no telemetry to switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyPolicy {
    pub disabled: [bool; 5],
    pub private_mode: bool,
    pub history_enabled: bool,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        PrivacyPolicy {
            disabled: [false; 5],
            private_mode: false,
            history_enabled: true,
        }
    }
}

impl PrivacyPolicy {
    pub fn disable(mut self, source: Source) -> Self {
        self.disabled[source.index()] = true;
        self
    }
    /// Why `source` is suppressed, if it is.
    pub fn suppression(&self, source: Source) -> Option<SuppressReason> {
        if self.disabled[source.index()] {
            return Some(SuppressReason::OptedOut);
        }
        if source == Source::Recent {
            if self.private_mode {
                return Some(SuppressReason::PrivateMode);
            }
            if !self.history_enabled {
                return Some(SuppressReason::HistoryOff);
            }
        }
        None
    }
    /// Recency/frequency signals may rank results only when
    /// history is on and the session is not private.
    pub fn signals_allowed(&self) -> bool {
        self.history_enabled && !self.private_mode
    }
}

/// Per-source and total caps, clamped to hard bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub per_source: [usize; 5],
    pub total: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Caps {
            per_source: [8, 8, 6, 6, 6],
            total: 30,
        }
    }
}

impl Caps {
    pub fn clamped(self) -> Caps {
        Caps {
            per_source: self.per_source.map(|c| c.min(MAX_PER_SOURCE_CAP)),
            total: self.total.clamp(1, MAX_TOTAL_CAP),
        }
    }
    pub fn for_source(&self, source: Source) -> usize {
        self.per_source[source.index()]
    }
}

// ---------------------------------------------------------------- ranking

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Keyword,
    Fuzzy,
    Substring,
    WordPrefix,
    Prefix,
    Exact,
    /// Empty-query Start home (pinned + recent only).
    Browse,
}

impl Tier {
    fn base(self) -> i32 {
        match self {
            Tier::Exact => 10_000,
            Tier::Prefix => 8_000,
            Tier::WordPrefix => 7_000,
            Tier::Substring => 6_000,
            Tier::Fuzzy => 4_000,
            Tier::Keyword => 3_000,
            Tier::Browse => 1_000,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Tier::Exact => "exact",
            Tier::Prefix => "prefix",
            Tier::WordPrefix => "word-prefix",
            Tier::Substring => "substring",
            Tier::Fuzzy => "fuzzy",
            Tier::Keyword => "keyword",
            Tier::Browse => "browse",
        }
    }
}

/// Tier at which one folded token matches the folded
/// title alone, or `None` when only a keyword/subtitle
/// could still match it. Split from the keyword check so
/// callers fold keywords/subtitle lazily: most candidates
/// settle on the title, yet every non-exact candidate
/// used to pay both folds up front. The subsequence scan
/// streams chars instead of collecting two `Vec<char>`s
/// per token per candidate.
fn token_title_tier(tok: &str, title_f: &str) -> Option<Tier> {
    if title_f == tok {
        return Some(Tier::Exact);
    }
    if title_f.starts_with(tok) {
        return Some(Tier::Prefix);
    }
    if title_f
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w.starts_with(tok))
    {
        return Some(Tier::WordPrefix);
    }
    if title_f.contains(tok) {
        return Some(Tier::Substring);
    }
    if tok.chars().nth(1).is_some() {
        let mut hay = title_f.chars();
        if tok.chars().all(|n| hay.by_ref().any(|h| h == n)) {
            return Some(Tier::Fuzzy);
        }
    }
    None
}

/// Capped local frecency: frequent + fresh, decaying with the
/// shell's weekly half-life. Future timestamps (clock skew)
/// count as now, never as extra freshness.
fn frecency(uses: u32, last_used_unix: i64, now_unix: i64) -> i32 {
    if uses == 0 {
        return 0;
    }
    let age = now_unix.saturating_sub(last_used_unix).max(0) as f64;
    let decay = 0.5f64.powf(age / FED_HALF_LIFE_SECS);
    let raw = (uses as f64).ln_1p() * 90.0 * decay;
    raw.round().clamp(0.0, 300.0) as i32
}

// ---------------------------------------------------------------- plan output

#[derive(Clone, Debug, PartialEq)]
pub struct PlannedResult {
    pub source: Source,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: i32,
    pub tier: Tier,
    pub pinned: bool,
    /// Other sources this result also appeared in (dedup).
    pub merged_sources: Vec<Source>,
    /// Sanitised screen-reader label, with rank once ordered.
    pub accessibility_label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceGroup {
    pub source: Source,
    pub results: Vec<PlannedResult>,
    /// Matches before the per-source cap (after dedup).
    pub total_matched: usize,
    pub cap: usize,
    pub suppressed: Option<SuppressReason>,
}

/// What the host may record locally after this search. Pure
/// plan: the host owns the store and the write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryPlan {
    pub record_query: bool,
    pub record_selection: bool,
    pub reason: &'static str,
    /// Always true; there is no remote history.
    pub local_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusTarget {
    Query,
    SourceTab(Option<Source>),
    Result { source: Source, index: usize },
}

#[derive(Clone, Debug, PartialEq)]
pub struct FederationPlan {
    pub query: SanitizedQuery,
    pub groups: Vec<SourceGroup>,
    /// All kept results in display/keyboard order.
    pub flat: Vec<PlannedResult>,
    pub duplicates_removed: usize,
    pub invalid_skipped: usize,
    /// Private candidates excluded (count only, no titles).
    pub suppressed_private: usize,
    /// Candidates from opted-out/suppressed sources.
    pub suppressed_by_policy: usize,
    /// Candidates beyond the input bounds, never scanned.
    pub truncated_candidates: usize,
    pub history: HistoryPlan,
}

impl FederationPlan {
    /// Focus order consistent with the shell overlay: query
    /// box, source filter tabs (Tab cycles them), then results
    /// in flat order (arrow keys move, wrapping).
    pub fn focus_order(&self) -> Vec<FocusTarget> {
        let mut out = vec![FocusTarget::Query, FocusTarget::SourceTab(None)];
        out.extend(
            Source::ALL
                .into_iter()
                .map(|s| FocusTarget::SourceTab(Some(s))),
        );
        out.extend(
            self.flat
                .iter()
                .enumerate()
                .map(|(index, r)| FocusTarget::Result {
                    source: r.source,
                    index,
                }),
        );
        out
    }
    pub fn group(&self, source: Source) -> Option<&SourceGroup> {
        self.groups.iter().find(|g| g.source == source)
    }
}

fn valid_id(id: &str) -> bool {
    // Byte-length pre-check first: chars().count() over a
    // megabyte hostile id is an unbounded scan despite the
    // cap (4 bytes/char is the UTF-8 maximum).
    !id.is_empty()
        && id.len() <= MAX_FED_ID_CHARS * 4
        && id.chars().take(MAX_FED_ID_CHARS + 1).count() <= MAX_FED_ID_CHARS
        && !id.chars().any(is_stripped)
        && id.trim() == id
}

/// Clone at most `max_chars` chars of `s` (bounded allocation
/// before planner caps apply).
fn bounded_clone(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

struct Scored {
    result: PlannedResult,
    title_fold: String,
    subtitle_fold: String,
    dedup_key: Option<String>,
}

/// What one candidate amounts to for one query, decided
/// in a single pass. The caller used to re-derive the
/// invalid case from a bare `None` -- re-running
/// `valid_id` and re-sanitising (allocating) the title
/// for every non-matching visible candidate, plus a
/// `valid_id` re-check on the match path that could
/// never fire -- so the verdict now carries the answer.
enum CandidateVerdict {
    /// Matches at this tier, with sanitised title/subtitle
    /// and folded title. The folded subtitle rides along
    /// when matching already paid for it, so the caller
    /// does not fold it a second time for dedup; `None`
    /// means it was never needed.
    Match(Tier, String, String, String, Option<String>),
    /// Valid id and title, but no match (or not a browse
    /// row): never counted anywhere.
    NoMatch,
    /// Invalid id or unusable title: counted as
    /// `invalid_skipped` when the candidate is visible.
    Invalid,
    /// A query token folds away entirely, so nothing can
    /// match and validity was never examined (examining
    /// it for private/suppressed candidates would be new
    /// work on a degenerate query): the caller checks
    /// validity once, only for visible candidates, as it
    /// always did on this path.
    EmptyFold,
}

/// Tier at which a candidate matches the query. Used for
/// visible candidates and to decide whether a suppressed
/// candidate counts at all (only query-matching
/// suppressed items are counted).
fn candidate_tier(
    cand: &Candidate,
    browse: bool,
    has_empty_fold: bool,
    query_fold: &str,
    tokens_fold: &[String],
) -> CandidateVerdict {
    if has_empty_fold {
        return CandidateVerdict::EmptyFold;
    }
    if !valid_id(&cand.id) {
        return CandidateVerdict::Invalid;
    }
    let Some(title) = sanitize_label(&cand.title, MAX_FED_LABEL_CHARS) else {
        return CandidateVerdict::Invalid;
    };
    let subtitle = sanitize_label(&cand.subtitle, MAX_FED_LABEL_CHARS).unwrap_or_default();
    let title_f = fold(&title);
    let mut subtitle_f: Option<String> = None;
    let tier = if browse {
        // Start home: pinned items and recents only.
        if cand.pinned || cand.source == Source::Recent {
            Tier::Browse
        } else {
            return CandidateVerdict::NoMatch;
        }
    } else if title_f == query_fold {
        Tier::Exact
    } else if title_f.starts_with(query_fold) && tokens_fold.len() == 1 {
        Tier::Prefix
    } else {
        // Keywords/subtitle fold lazily, once, only when a
        // token misses the title entirely: title-settled
        // candidates never pay for either fold.
        let mut keywords_f: Option<Vec<String>> = None;
        let mut worst: Option<Tier> = None;
        for tok in tokens_fold {
            let tier = match token_title_tier(tok, &title_f) {
                Some(t) => t,
                None => {
                    let keywords_f = keywords_f.get_or_insert_with(|| {
                        cand.keywords
                            .iter()
                            .take(MAX_KEYWORDS)
                            .filter_map(|k| sanitize_label(k, MAX_FED_LABEL_CHARS))
                            .map(|k| fold(&k))
                            .collect()
                    });
                    let subtitle_f = subtitle_f.get_or_insert_with(|| fold(&subtitle));
                    if keywords_f.iter().any(|k| k.contains(tok.as_str()))
                        || subtitle_f.contains(tok.as_str())
                    {
                        Tier::Keyword
                    } else {
                        return CandidateVerdict::NoMatch;
                    }
                }
            };
            worst = Some(worst.map_or(tier, |w: Tier| w.min(tier)));
        }
        worst.unwrap_or(Tier::Keyword)
    };
    CandidateVerdict::Match(tier, title, subtitle, title_f, subtitle_f)
}

/// Build the federation plan. Deterministic: same inputs,
/// same order, regardless of candidate input order (ties break
/// on tier, source order, folded title, then id).
pub fn plan_federation(
    raw_query: &str,
    candidates: &[Candidate],
    policy: &PrivacyPolicy,
    caps: Caps,
    now_unix: i64,
) -> FederationPlan {
    let query = sanitize_query(raw_query);
    let caps = caps.clamped();
    let browse = query.tokens.is_empty();
    // Fold each token once: the empty-fold check reads the
    // same folds the matcher uses (it used to fold every
    // token a second time just to test emptiness).
    let tokens_fold: Vec<String> = query.tokens.iter().map(|t| fold(t)).collect();
    // A token that folds away entirely (combining marks only)
    // is not a prefix of everything: it matches nothing.
    let has_empty_fold = tokens_fold.iter().any(|t| t.is_empty());
    let query_fold = fold(&query.text);

    let mut scored: Vec<Scored> = Vec::new();
    let mut invalid_skipped = 0usize;
    let mut suppressed_private = 0usize;
    let mut suppressed_by_policy = 0usize;
    let mut truncated_candidates = candidates.len().saturating_sub(MAX_FED_CANDIDATES);
    let mut seen_per_source = [0usize; 5];

    for cand in candidates.iter().take(MAX_FED_CANDIDATES) {
        // Per-source quota is charged below, only for
        // candidates that are visible, valid and matching:
        // private/invalid rows must not starve visible ones
        // behind them. Total work stays bounded by
        // MAX_FED_CANDIDATES.
        // Match first, count second: suppressed private/
        // opted-out candidates are counted only when they
        // would have matched this query, so the counts never
        // leak how many such items exist in total.
        let (tier, title, subtitle, title_f, subtitle_f) =
            match candidate_tier(cand, browse, has_empty_fold, &query_fold, &tokens_fold) {
                CandidateVerdict::Match(tier, title, subtitle, title_f, subtitle_f) => {
                    (tier, title, subtitle, title_f, subtitle_f)
                }
                CandidateVerdict::NoMatch => continue,
                CandidateVerdict::Invalid => {
                    // Only visible candidates count as
                    // invalid; a withheld item's shape is
                    // not reported.
                    if !cand.private && policy.suppression(cand.source).is_none() {
                        invalid_skipped += 1;
                    }
                    continue;
                }
                CandidateVerdict::EmptyFold => {
                    // Validity was not examined above; check
                    // it once here, visible candidates only,
                    // exactly as the old re-check did.
                    if !cand.private
                        && policy.suppression(cand.source).is_none()
                        && (!valid_id(&cand.id)
                            || sanitize_label(&cand.title, MAX_FED_LABEL_CHARS).is_none())
                    {
                        invalid_skipped += 1;
                    }
                    continue;
                }
            };
        if cand.private {
            suppressed_private += 1;
            continue;
        }
        if policy.suppression(cand.source).is_some() {
            suppressed_by_policy += 1;
            continue;
        }
        // No valid_id re-check here: a Match verdict already
        // established it, so the old check could never fire.
        seen_per_source[cand.source.index()] += 1;
        if seen_per_source[cand.source.index()] > MAX_CANDIDATES_PER_SOURCE {
            truncated_candidates += 1;
            continue;
        }

        // Boosts are capped so their sum (< 1000) can never
        // cross a tier boundary: pinned 400 + frecency 300 +
        // source prior 50 + token quality 100.
        let quality = if browse {
            0
        } else {
            (tokens_fold.len() as i32 * 10).min(100)
        };
        let mut score = tier.base() + quality + cand.source.prior();
        if cand.pinned {
            score += 400;
        }
        if policy.signals_allowed() {
            score += frecency(cand.uses, cand.last_used_unix, now_unix);
        }
        scored.push(Scored {
            result: PlannedResult {
                source: cand.source,
                id: cand.id.clone(),
                title,
                subtitle: subtitle.clone(),
                score,
                tier,
                pinned: cand.pinned,
                merged_sources: Vec::new(),
                accessibility_label: String::new(),
            },
            title_fold: title_f,
            // Reuse the matching fold when it was paid for;
            // browse/exact/prefix/title-only matches fold
            // here, once, as they always did.
            subtitle_fold: subtitle_f.unwrap_or_else(|| fold(&subtitle)),
            dedup_key: cand.dedup_key.as_deref().and_then(|k| {
                sanitize_label(k, MAX_FED_ID_CHARS).map(|clean| {
                    let folded = fold(&clean);
                    if k.chars().take(MAX_FED_ID_CHARS + 1).count() > MAX_FED_ID_CHARS {
                        // Keys differing only past the cap
                        // must not collide: bind the key with
                        // a hash suffix over a bounded
                        // head+tail sample plus total length
                        // (hashing the whole hostile key was
                        // an unbounded scan).
                        let mut hash = 0xcbf29ce484222325u64;
                        let bytes = k.as_bytes();
                        let head = &bytes[..bytes.len().min(4096)];
                        let tail = &bytes[bytes.len().saturating_sub(4096)..];
                        for b in head
                            .iter()
                            .chain(tail.iter())
                            .copied()
                            .chain(k.len().to_le_bytes())
                        {
                            hash ^= b as u64;
                            hash = hash.wrapping_mul(0x100000001b3);
                        }
                        format!("{folded}#{hash:016x}")
                    } else {
                        folded
                    }
                })
            }),
        });
    }

    // Deterministic order before dedup so the survivor of a
    // duplicate set is stable.
    scored.sort_by(|a, b| {
        b.result
            .score
            .cmp(&a.result.score)
            .then_with(|| b.result.tier.cmp(&a.result.tier))
            .then_with(|| a.result.source.cmp(&b.result.source))
            .then_with(|| a.title_fold.cmp(&b.title_fold))
            .then_with(|| a.result.id.cmp(&b.result.id))
    });

    // Cross-source dedup: explicit key, same id, same
    // title+subtitle, or a Recent row naming an item another
    // source already returned (the canonical row survives and
    // records the merge).
    // Hash-indexed dedup (the linear scan was quadratic at
    // the candidate caps). Each map holds the first kept
    // index for its predicate, so the survivor is the same
    // first match the linear scan chose.
    let mut kept: Vec<Scored> = Vec::new();
    let mut duplicates_removed = 0usize;
    let mut by_key: std::collections::HashMap<String, usize> = Default::default();
    let mut by_id: std::collections::HashMap<String, usize> = Default::default();
    let mut by_title_sub: std::collections::HashMap<(String, String), usize> = Default::default();
    let mut by_title: std::collections::HashMap<String, usize> = Default::default();
    let mut by_title_recent: std::collections::HashMap<String, usize> = Default::default();
    for item in scored {
        let mut dup_idx: Option<usize> = None;
        let mut identity_match = false;
        if let Some(key) = &item.dedup_key {
            if let Some(&i) = by_key.get(key) {
                dup_idx = Some(i);
                identity_match = true;
            }
        }
        if let Some(&i) = by_id.get(&item.result.id) {
            if dup_idx.is_none_or(|d| i < d) {
                dup_idx = Some(i);
                identity_match = true;
            }
        }
        if !item.subtitle_fold.is_empty() {
            if let Some(&i) =
                by_title_sub.get(&(item.title_fold.clone(), item.subtitle_fold.clone()))
            {
                if dup_idx.is_none_or(|d| i < d) {
                    dup_idx = Some(i);
                    identity_match = false;
                }
            }
        }
        let title_hit = if item.result.source == Source::Recent {
            by_title.get(&item.title_fold)
        } else {
            by_title_recent.get(&item.title_fold)
        };
        if let Some(&i) = title_hit {
            if dup_idx.is_none_or(|d| i < d) {
                dup_idx = Some(i);
                identity_match = false;
            }
        }
        match dup_idx {
            Some(i) => {
                duplicates_removed += 1;
                let existing = &mut kept[i];
                let src = item.result.source;
                if src != existing.result.source && !existing.result.merged_sources.contains(&src) {
                    existing.result.merged_sources.push(src);
                    existing.result.merged_sources.sort();
                }
                // Pinned transfers only on an identity match
                // (same key/id): a title-merged stranger must
                // not make the survivor display as pinned.
                if identity_match {
                    existing.result.pinned |= item.result.pinned;
                }
            }
            None => {
                let i = kept.len();
                if let Some(key) = &item.dedup_key {
                    by_key.entry(key.clone()).or_insert(i);
                }
                by_id.entry(item.result.id.clone()).or_insert(i);
                if !item.subtitle_fold.is_empty() {
                    by_title_sub
                        .entry((item.title_fold.clone(), item.subtitle_fold.clone()))
                        .or_insert(i);
                }
                by_title.entry(item.title_fold.clone()).or_insert(i);
                if item.result.source == Source::Recent {
                    by_title_recent.entry(item.title_fold.clone()).or_insert(i);
                }
                kept.push(item);
            }
        }
    }

    // Per-source caps, then the total cap, both in flat order.
    let mut totals = [0usize; 5];
    for item in &kept {
        totals[item.result.source.index()] += 1;
    }
    let mut taken = [0usize; 5];
    let mut flat: Vec<PlannedResult> = Vec::new();
    for item in kept {
        let idx = item.result.source.index();
        if taken[idx] >= caps.for_source(item.result.source) || flat.len() >= caps.total {
            continue;
        }
        taken[idx] += 1;
        flat.push(item.result);
    }
    let total_flat = flat.len();
    for (i, r) in flat.iter_mut().enumerate() {
        // Reserve room for the rank suffix: truncating the
        // whole label used to cut ", i of n" off long rows.
        let suffix = format!(", {} of {}", i + 1, total_flat);
        let mut label = format!("{}, {}", r.title, r.source.label());
        if !r.subtitle.is_empty() {
            label.push_str(&format!(", {}", r.subtitle));
        }
        if r.pinned {
            label.push_str(", pinned");
        }
        let budget = (MAX_FED_LABEL_CHARS * 2).saturating_sub(suffix.chars().count());
        let head = sanitize_label(&label, budget).unwrap_or_else(|| r.title.clone());
        r.accessibility_label = format!("{head}{suffix}");
    }

    let groups = Source::ALL
        .into_iter()
        .map(|source| SourceGroup {
            source,
            results: flat
                .iter()
                .filter(|r| r.source == source)
                .cloned()
                .collect(),
            total_matched: totals[source.index()],
            cap: caps.for_source(source),
            suppressed: policy.suppression(source),
        })
        .collect();

    let history = if policy.private_mode {
        HistoryPlan {
            record_query: false,
            record_selection: false,
            reason: "private mode: nothing is recorded",
            local_only: true,
        }
    } else if !policy.history_enabled {
        HistoryPlan {
            record_query: false,
            record_selection: false,
            reason: "history is off: nothing is recorded",
            local_only: true,
        }
    } else if browse {
        HistoryPlan {
            record_query: false,
            record_selection: true,
            reason: "empty query is not recorded; selection feeds local recents",
            local_only: true,
        }
    } else if crate::providers::looks_sensitive(&query.text) {
        HistoryPlan {
            record_query: false,
            record_selection: true,
            reason: "secret-shaped query is not recorded; selection feeds local recents",
            local_only: true,
        }
    } else {
        HistoryPlan {
            record_query: true,
            record_selection: true,
            reason: "recorded locally only, clearable in search privacy settings",
            local_only: true,
        }
    };

    FederationPlan {
        query,
        groups,
        flat,
        duplicates_removed,
        invalid_skipped,
        suppressed_private,
        suppressed_by_policy,
        truncated_candidates,
        history,
    }
}

// ---------------------------------------------------------------- keyboard nav

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavKey {
    Down,
    Up,
    PageDown,
    PageUp,
    Home,
    End,
    /// Cycle source filter tabs (shell convention).
    Tab,
    ShiftTab,
    Escape,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NavState {
    /// Index into the visible (filtered) flat list.
    pub selected: Option<usize>,
    pub filter: Option<Source>,
}

impl NavState {
    pub fn visible<'a>(&self, plan: &'a FederationPlan) -> Vec<&'a PlannedResult> {
        plan.flat
            .iter()
            .filter(|r| self.filter.is_none_or(|f| f == r.source))
            .collect()
    }
    /// Apply one key. Arrows wrap (shell overlay convention);
    /// paging clamps; Tab cycles All -> each source -> All and
    /// resets selection to the top; Escape clears the filter
    /// first, then the selection.
    pub fn apply(mut self, key: NavKey, plan: &FederationPlan) -> NavState {
        let count = self.visible(plan).len();
        match key {
            NavKey::Tab | NavKey::ShiftTab => {
                let tabs: Vec<Option<Source>> = std::iter::once(None)
                    .chain(Source::ALL.into_iter().map(Some))
                    .collect();
                let i = tabs.iter().position(|t| *t == self.filter).unwrap_or(0);
                let n = if key == NavKey::Tab {
                    (i + 1) % tabs.len()
                } else {
                    (i + tabs.len() - 1) % tabs.len()
                };
                self.filter = tabs[n];
                self.selected = (!self.visible(plan).is_empty()).then_some(0);
            }
            NavKey::Escape => {
                if self.filter.is_some() {
                    self.filter = None;
                    self.selected = (!plan.flat.is_empty()).then_some(0);
                } else {
                    self.selected = None;
                }
            }
            _ if count == 0 => self.selected = None,
            NavKey::Down => {
                self.selected = Some(self.selected.map_or(0, |s| (s % count + 1) % count));
            }
            NavKey::Up => {
                self.selected = Some(
                    self.selected
                        .map_or(count - 1, |s| (s % count + count - 1) % count),
                );
            }
            NavKey::PageDown => {
                self.selected = Some(
                    self.selected
                        .map_or(0, |s| s.saturating_add(10).min(count - 1)),
                );
            }
            NavKey::PageUp => {
                self.selected = Some(
                    self.selected
                        .map_or(0, |s| s.saturating_sub(10).min(count - 1)),
                );
            }
            NavKey::Home => self.selected = Some(0),
            NavKey::End => self.selected = Some(count - 1),
        }
        self
    }
}

// ---------------------------------------------------------------- forget planning

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForgetScope {
    All,
    Query(String),
    Result(String),
    Source(Source),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetStep {
    ClearQueryHistory,
    ClearResultHistory,
    ClearRecentSource,
    ResetRankingSignals,
    RemoveQueryHistoryEntry,
    RemoveResultHistoryEntry,
    RemoveRecentEntry,
    RemoveSourceHistory,
}

impl ForgetStep {
    pub fn label(self) -> &'static str {
        match self {
            ForgetStep::ClearQueryHistory => "Clear saved searches on this device",
            ForgetStep::ClearResultHistory => "Clear result usage history on this device",
            ForgetStep::ClearRecentSource => "Clear the Recent source on this device",
            ForgetStep::ResetRankingSignals => "Reset recency/frequency ranking signals",
            ForgetStep::RemoveQueryHistoryEntry => "Remove this saved search",
            ForgetStep::RemoveResultHistoryEntry => "Remove this result from usage history",
            ForgetStep::RemoveRecentEntry => "Remove this item from Recent",
            ForgetStep::RemoveSourceHistory => "Remove this source's local history",
        }
    }
}

/// A clear/forget *plan* for the host to execute against its
/// local stores. Planning never deletes and never reads the
/// history contents it describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgetPlan {
    pub steps: Vec<ForgetStep>,
    pub requires_confirmation: bool,
    pub local_only: bool,
    pub reason: &'static str,
}

pub fn plan_forget(scope: &ForgetScope) -> ForgetPlan {
    match scope {
        ForgetScope::All => ForgetPlan {
            steps: vec![
                ForgetStep::ClearQueryHistory,
                ForgetStep::ClearResultHistory,
                ForgetStep::ClearRecentSource,
                ForgetStep::ResetRankingSignals,
            ],
            requires_confirmation: true,
            local_only: true,
            reason: "clears every local search-history store; nothing remote exists",
        },
        ForgetScope::Query(raw) => {
            let q = sanitize_query(raw);
            if q.tokens.is_empty() {
                ForgetPlan {
                    steps: Vec::new(),
                    requires_confirmation: false,
                    local_only: true,
                    reason: "empty query: nothing to forget",
                }
            } else {
                ForgetPlan {
                    steps: vec![ForgetStep::RemoveQueryHistoryEntry],
                    requires_confirmation: false,
                    local_only: true,
                    reason: "removes one saved search from the local store",
                }
            }
        }
        ForgetScope::Result(id) => {
            if valid_id(id) {
                ForgetPlan {
                    steps: vec![
                        ForgetStep::RemoveResultHistoryEntry,
                        ForgetStep::RemoveRecentEntry,
                    ],
                    requires_confirmation: false,
                    local_only: true,
                    reason: "removes one result from local history and Recent",
                }
            } else {
                ForgetPlan {
                    steps: Vec::new(),
                    requires_confirmation: false,
                    local_only: true,
                    reason: "invalid result id: nothing to forget",
                }
            }
        }
        ForgetScope::Source(source) => ForgetPlan {
            steps: if *source == Source::Recent {
                vec![
                    ForgetStep::ClearRecentSource,
                    ForgetStep::ResetRankingSignals,
                ]
            } else {
                vec![ForgetStep::RemoveSourceHistory]
            },
            requires_confirmation: true,
            local_only: true,
            reason: "removes this source's local history only",
        },
    }
}

// ---------------------------------------------------------------- engine adapter

/// Map engine items to federation candidates. Clipboard,
/// calculator and saved-search items have no federation
/// source (clipboard and saved queries are private by
/// default and never federated); sensitive items
/// map to `private` so the planner excludes them (counted
/// only when they would match the query). History signals
/// attach by item id.
pub fn candidates_from_search_items(
    items: &[SearchItem],
    history: &History,
    pinned_ids: &[&str],
) -> Vec<Candidate> {
    // Pinned lookup is hash-indexed and capped: a linear
    // contains() over an uncapped slice is quadratic at the
    // candidate cap.
    let pinned: std::collections::HashSet<&str> = pinned_ids
        .iter()
        .take(MAX_FED_CANDIDATES)
        .copied()
        .collect();
    items
        .iter()
        .take(MAX_FED_CANDIDATES)
        .filter_map(|item| {
            // Skip (never truncate) over-long ids: truncation
            // could collide two items into one identity, and
            // hashing a huge id for history is unbounded.
            if !valid_id(&item.id) {
                return None;
            }
            let source = match item.category {
                Category::App => Source::Apps,
                Category::File => Source::Files,
                Category::Setting => Source::Settings,
                Category::Action => Source::Commands,
                Category::Calculator | Category::Clipboard | Category::SavedSearch => return None,
            };
            let entry = history.get(&item.id);
            Some(Candidate {
                source,
                id: item.id.clone(),
                // Bounded clones: planner caps apply after
                // this adapter, so allocation must be capped
                // here (labels sanitise to 160 chars later).
                title: bounded_clone(&item.title, MAX_FED_LABEL_CHARS * 4),
                subtitle: bounded_clone(&item.subtitle, MAX_FED_LABEL_CHARS * 4),
                keywords: item
                    .keywords
                    .iter()
                    .take(MAX_KEYWORDS)
                    .map(|k| bounded_clone(k, MAX_FED_LABEL_CHARS * 4))
                    .collect(),
                pinned: pinned.contains(item.id.as_str()),
                private: item.sensitive,
                uses: entry.map_or(0, |e| e.uses),
                last_used_unix: entry.map_or(0, |e| e.last_used_unix),
                dedup_key: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn cand(source: Source, id: &str, title: &str) -> Candidate {
        Candidate::new(source, id, title)
    }

    fn plan(q: &str, cands: &[Candidate]) -> FederationPlan {
        plan_federation(q, cands, &PrivacyPolicy::default(), Caps::default(), NOW)
    }

    #[test]
    fn tiers_rank_exact_prefix_word_substring_fuzzy_keyword() {
        let cands = vec![
            cand(Source::Apps, "kw", "Zebra").with_keywords(&["terminal"]),
            cand(Source::Apps, "fuzzy", "Text Editor Mini"),
            cand(Source::Files, "sub", "my-terminal-notes.txt"),
            cand(Source::Settings, "word", "Open Terminal Here"),
            cand(Source::Commands, "prefix", "Terminal Settings"),
            cand(Source::Apps, "exact", "Terminal"),
        ];
        let p = plan("terminal", &cands);
        let ids: Vec<&str> = p.flat.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids[0], "exact");
        assert_eq!(ids[1], "prefix");
        assert_eq!(ids[2], "word");
        assert_eq!(ids[3], "sub");
        assert_eq!(p.flat[0].tier, Tier::Exact);
        assert_eq!(p.flat[1].tier, Tier::Prefix);
        // Fuzzy subsequence and keyword both match, ranked last.
        let fuzzy = plan("tem", &cands);
        assert!(
            fuzzy
                .flat
                .iter()
                .any(|r| r.id == "fuzzy" && r.tier == Tier::Fuzzy)
                || fuzzy.flat.iter().any(|r| r.id == "exact")
        );
        let kw = plan("terminal", &cands);
        assert_eq!(kw.flat.last().unwrap().id, "kw");
        assert_eq!(kw.flat.last().unwrap().tier, Tier::Keyword);
    }

    #[test]
    fn pinned_and_frecency_never_cross_a_tier() {
        let mut pinned_fuzzy = cand(Source::Apps, "pinned", "Text Editor Mini");
        pinned_fuzzy.pinned = true;
        pinned_fuzzy.uses = 10_000;
        pinned_fuzzy.last_used_unix = NOW;
        let exact = cand(Source::Files, "exact", "Tem");
        let p = plan("tem", &[pinned_fuzzy, exact]);
        assert_eq!(p.flat[0].id, "exact");
        // Within a tier, pinned wins.
        let a = cand(Source::Apps, "a", "Terminal Alpha");
        let mut b = cand(Source::Apps, "b", "Terminal Beta");
        b.pinned = true;
        let p = plan("terminal", &[a, b]);
        assert_eq!(p.flat[0].id, "b");
    }

    #[test]
    fn frecency_orders_within_tier_and_decays() {
        let mut fresh = cand(Source::Files, "fresh", "Report Fresh");
        fresh.uses = 5;
        fresh.last_used_unix = NOW;
        let mut stale = cand(Source::Files, "stale", "Report Stale");
        stale.uses = 5;
        stale.last_used_unix = NOW - 90 * 86_400;
        let p = plan("report", &[stale, fresh]);
        assert_eq!(p.flat[0].id, "fresh");
        // History off: signals ignored, deterministic title order.
        let policy = PrivacyPolicy {
            history_enabled: false,
            ..PrivacyPolicy::default()
        };
        let mut fresh2 = cand(Source::Files, "fresh", "Report Fresh");
        fresh2.uses = 500;
        fresh2.last_used_unix = NOW;
        let plain = cand(Source::Files, "aaa", "Report Aaa");
        let p = plan_federation("report", &[fresh2, plain], &policy, Caps::default(), NOW);
        assert_eq!(p.flat[0].id, "aaa");
    }

    #[test]
    fn per_source_and_total_caps_bound_results() {
        let mut cands = Vec::new();
        for i in 0..40 {
            cands.push(cand(
                Source::Files,
                &format!("f{i}"),
                &format!("Report {i:02}"),
            ));
            cands.push(cand(
                Source::Apps,
                &format!("a{i}"),
                &format!("Report App {i:02}"),
            ));
        }
        let caps = Caps {
            per_source: [3, 2, 6, 6, 6],
            total: 4,
        };
        let p = plan_federation("report", &cands, &PrivacyPolicy::default(), caps, NOW);
        assert_eq!(p.flat.len(), 4);
        assert_eq!(p.group(Source::Apps).unwrap().results.len(), 3);
        assert_eq!(p.group(Source::Files).unwrap().results.len(), 1);
        assert_eq!(p.group(Source::Files).unwrap().total_matched, 40);
        // Caps clamp to hard bounds.
        let huge = Caps {
            per_source: [usize::MAX; 5],
            total: usize::MAX,
        }
        .clamped();
        assert_eq!(huge.total, MAX_TOTAL_CAP);
        assert!(huge.per_source.iter().all(|c| *c == MAX_PER_SOURCE_CAP));
    }

    #[test]
    fn opt_out_and_private_mode_suppress_sources() {
        let cands = vec![
            cand(Source::Apps, "app", "Terminal"),
            cand(Source::Files, "file", "Terminal Notes"),
            cand(Source::Recent, "recent", "Terminal Recent"),
        ];
        let policy = PrivacyPolicy::default().disable(Source::Files);
        let p = plan_federation("terminal", &cands, &policy, Caps::default(), NOW);
        assert!(p.flat.iter().all(|r| r.source != Source::Files));
        assert_eq!(
            p.group(Source::Files).unwrap().suppressed,
            Some(SuppressReason::OptedOut)
        );
        assert_eq!(p.suppressed_by_policy, 1);

        let private = PrivacyPolicy {
            private_mode: true,
            ..PrivacyPolicy::default()
        };
        let p = plan_federation("terminal", &cands, &private, Caps::default(), NOW);
        assert!(p.flat.iter().all(|r| r.source != Source::Recent));
        assert_eq!(
            p.group(Source::Recent).unwrap().suppressed,
            Some(SuppressReason::PrivateMode)
        );
        assert!(!p.history.record_query && !p.history.record_selection);
    }

    #[test]
    fn private_items_excluded_by_count_only() {
        let mut secret = cand(Source::Files, "secret", "Terminal Secret Plans");
        secret.private = true;
        let p = plan("terminal", &[secret, cand(Source::Apps, "app", "Terminal")]);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.suppressed_private, 1);
        assert!(!format!("{p:?}").contains("Secret Plans"));
    }

    #[test]
    fn dedup_across_sources_keeps_canonical_and_merges() {
        let mut suite = cand(Source::Apps, "apps:terminal", "Terminal");
        suite.dedup_key = Some("terminal-app".into());
        let mut installed = cand(Source::Apps, "installed:terminal", "Terminal");
        installed.dedup_key = Some("Terminal-App".into());
        let recent = cand(Source::Recent, "recent:1", "Terminal");
        let file = cand(Source::Files, "file:1", "Terminal");
        let p = plan("terminal", &[installed, recent, file, suite]);
        // Exact-tier duplicates collapse to one row; the file
        // with the same bare title merges via the recent rule
        // only if it is the survivor pair, so at most two rows.
        assert!(p.flat.len() <= 2, "{:?}", p.flat);
        assert!(p.duplicates_removed >= 2);
        let top = &p.flat[0];
        assert!(
            top.merged_sources.contains(&Source::Recent)
                || p.flat
                    .iter()
                    .any(|r| r.merged_sources.contains(&Source::Recent))
        );
    }

    #[test]
    fn hostile_query_sanitisation() {
        let q = sanitize_query("ter\u{202e}minal\u{200b}\u{feff}\n\t settings\u{0007}");
        assert_eq!(q.text, "terminal settings");
        assert!(q.stripped >= 4);
        // Tag-character smuggling and bidi isolates.
        let q = sanitize_query("\u{e0041}\u{2066}files\u{2069}\u{061c}");
        assert_eq!(q.text, "files");
        // Length and token caps.
        let long = "x".repeat(10_000);
        let q = sanitize_query(&long);
        assert!(q.truncated);
        assert!(q.text.chars().count() <= MAX_FED_QUERY_CHARS);
        let many = (0..100)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let q = sanitize_query(&many);
        assert_eq!(q.tokens.len(), MAX_FED_TOKENS);
        assert!(q.truncated);
        // All-hostile query becomes browse, not a crash.
        let q = sanitize_query("\u{202e}\u{200b}\u{0000}");
        assert!(q.tokens.is_empty());
    }

    #[test]
    fn hostile_candidates_skipped_or_sanitised() {
        let bad_id = cand(Source::Apps, "evil\nid", "Terminal");
        let bidi_title = cand(Source::Apps, "ok", "Ter\u{202e}minal\u{200b}");
        let empty = cand(Source::Apps, "empty", "\u{200b}\u{feff}");
        let long_id = cand(Source::Apps, &"x".repeat(3000), "Terminal");
        let p = plan("terminal", &[bad_id, bidi_title, empty, long_id]);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].title, "Terminal");
        assert_eq!(p.invalid_skipped, 3);
        assert!(!p.flat[0].accessibility_label.contains('\u{202e}'));
    }

    #[test]
    fn browse_shows_pinned_and_recent_only() {
        let mut pinned = cand(Source::Apps, "pinned", "Files");
        pinned.pinned = true;
        let cands = vec![
            pinned,
            cand(Source::Apps, "plain", "Calculator"),
            cand(Source::Recent, "recent", "Quarterly Report"),
            cand(Source::Settings, "setting", "Display"),
        ];
        let p = plan("", &cands);
        let ids: Vec<&str> = p.flat.iter().map(|r| r.id.as_str()).collect();
        assert!(ids.contains(&"pinned") && ids.contains(&"recent"));
        assert!(!ids.contains(&"plain") && !ids.contains(&"setting"));
        assert!(!p.history.record_query && p.history.record_selection);
        // Private mode browse: pinned only, no recent, no record.
        let private = PrivacyPolicy {
            private_mode: true,
            ..PrivacyPolicy::default()
        };
        let p = plan_federation("", &cands, &private, Caps::default(), NOW);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].id, "pinned");
    }

    #[test]
    fn multi_token_and_semantics() {
        let cands = vec![
            cand(Source::Settings, "both", "Display Brightness"),
            cand(Source::Settings, "one", "Display Only"),
        ];
        let p = plan("display brightness", &cands);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].id, "both");
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let cands = vec![
            cand(Source::Files, "f2", "Report B"),
            cand(Source::Apps, "a1", "Report A"),
            cand(Source::Files, "f1", "Report A"),
            cand(Source::Commands, "c1", "Report C"),
        ];
        let mut reversed = cands.clone();
        reversed.reverse();
        let p1 = plan("report", &cands);
        let p2 = plan("report", &reversed);
        let ids = |p: &FederationPlan| p.flat.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&p1), ids(&p2));
    }

    #[test]
    fn accessibility_labels_sanitised_with_rank() {
        let mut c = cand(Source::Apps, "app", "Ter\u{202e}minal");
        c.subtitle = "Shell\u{200b} app".into();
        c.pinned = true;
        let p = plan("terminal", &[c]);
        let label = &p.flat[0].accessibility_label;
        assert!(label.starts_with("Terminal, Apps"), "{label}");
        assert!(label.contains("pinned"));
        assert!(label.contains("1 of 1"));
        assert!(!label.chars().any(is_stripped));
    }

    #[test]
    fn keyboard_navigation_wraps_pages_and_tabs() {
        let cands: Vec<Candidate> = (0..15)
            .map(|i| cand(Source::Files, &format!("f{i}"), &format!("Report {i:02}")))
            .collect();
        let p = plan("report", &cands);
        let nav = NavState::default().apply(NavKey::Down, &p);
        assert_eq!(nav.selected, Some(0));
        let nav = nav.apply(NavKey::Up, &p);
        assert_eq!(nav.selected, Some(p.flat.len() - 1)); // wraps
        let nav = nav.apply(NavKey::Down, &p);
        assert_eq!(nav.selected, Some(0));
        let nav = nav.apply(NavKey::PageDown, &p);
        assert_eq!(nav.selected, Some(10.min(p.flat.len() - 1)));
        let nav = nav.apply(NavKey::End, &p).apply(NavKey::PageUp, &p);
        assert_eq!(nav.selected, Some((p.flat.len() - 1).saturating_sub(10)));
        // Tab cycles filters; Files tab keeps selection at top.
        let nav = NavState::default().apply(NavKey::Tab, &p);
        assert_eq!(nav.filter, Some(Source::Apps));
        assert_eq!(nav.selected, None); // no apps matched
        let nav = nav.apply(NavKey::Tab, &p);
        assert_eq!(nav.filter, Some(Source::Files));
        assert_eq!(nav.selected, Some(0));
        let nav = nav.apply(NavKey::Escape, &p);
        assert_eq!(nav.filter, None);
        let nav = nav.apply(NavKey::Escape, &p);
        assert_eq!(nav.selected, None);
        // Focus order: query, tabs, results.
        let focus = p.focus_order();
        assert_eq!(focus[0], FocusTarget::Query);
        assert_eq!(focus[1], FocusTarget::SourceTab(None));
        assert_eq!(focus.len(), 2 + Source::ALL.len() + p.flat.len());
    }

    #[test]
    fn forget_plans_are_local_and_bounded() {
        let all = plan_forget(&ForgetScope::All);
        assert_eq!(all.steps.len(), 4);
        assert!(all.requires_confirmation && all.local_only);
        let one = plan_forget(&ForgetScope::Query("terminal\u{202e}".into()));
        assert_eq!(one.steps, vec![ForgetStep::RemoveQueryHistoryEntry]);
        assert!(plan_forget(&ForgetScope::Query("\u{200b}".into()))
            .steps
            .is_empty());
        assert_eq!(
            plan_forget(&ForgetScope::Result("apps:terminal".into()))
                .steps
                .len(),
            2
        );
        assert!(plan_forget(&ForgetScope::Result("bad\nid".into()))
            .steps
            .is_empty());
        let recent = plan_forget(&ForgetScope::Source(Source::Recent));
        assert!(recent.steps.contains(&ForgetStep::ClearRecentSource));
    }

    #[test]
    fn input_bounds_truncate_hostile_candidate_flood() {
        let cands: Vec<Candidate> = (0..MAX_FED_CANDIDATES + 500)
            .map(|i| cand(Source::Files, &format!("f{i}"), "Report"))
            .collect();
        let p = plan("report", &cands);
        assert!(p.truncated_candidates >= 500);
        assert!(p.flat.len() <= MAX_TOTAL_CAP);
    }

    #[test]
    fn engine_adapter_excludes_clipboard_and_masks_sensitive() {
        use crate::model::{ItemAction, Preview, SourceStatus};
        let item = |id: &str, cat: Category, sensitive: bool| SearchItem {
            id: id.into(),
            title: "Terminal".into(),
            subtitle: String::new(),
            category: cat,
            keywords: Vec::new(),
            provider: "test".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: String::new(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: None,
        };
        let items = vec![
            item("apps:terminal", Category::App, false),
            item("clip:1", Category::Clipboard, false),
            item("calc:1", Category::Calculator, false),
            item("files:secret", Category::File, true),
        ];
        let mut history = History::default();
        history.record("apps:terminal", NOW);
        let cands = candidates_from_search_items(&items, &history, &["apps:terminal"]);
        assert_eq!(cands.len(), 2);
        assert!(cands[0].pinned && cands[0].uses == 1);
        let p = plan("terminal", &cands);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.suppressed_private, 1);
    }

    #[test]
    fn accent_folding_matches() {
        let p = plan("cafe", &[cand(Source::Files, "f", "Café Menu")]);
        assert_eq!(p.flat.len(), 1);
    }
}

impl Candidate {
    #[cfg(test)]
    fn with_keywords(mut self, keywords: &[&str]) -> Candidate {
        self.keywords = keywords.iter().map(|k| k.to_string()).collect();
        self
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_empty_fold_nav_overflow_and_label_bounds() {
        // A combining-mark-only token folds to "" and must match
        // nothing, not prefix-match every candidate.
        let cands = vec![Candidate::new(Source::Apps, "a", "Terminal")];
        let p = plan_federation(
            "\u{301}",
            &cands,
            &PrivacyPolicy::default(),
            Caps::default(),
            1_700_000_000,
        );
        assert!(p.flat.is_empty(), "{:?}", p.flat);
        let p = plan_federation(
            "terminal \u{301}",
            &cands,
            &PrivacyPolicy::default(),
            Caps::default(),
            1_700_000_000,
        );
        assert!(p.flat.is_empty(), "{:?}", p.flat);
        // Hostile selected index must not overflow-panic.
        let plan = plan_federation(
            "terminal",
            &cands,
            &PrivacyPolicy::default(),
            Caps::default(),
            1_700_000_000,
        );
        for key in [NavKey::Down, NavKey::Up, NavKey::PageDown, NavKey::PageUp] {
            let nav = NavState {
                selected: Some(usize::MAX),
                filter: None,
            }
            .apply(key, &plan);
            assert_eq!(nav.selected, Some(0), "{key:?}");
        }
        assert_eq!(sanitize_label("hello", 0), None);
        assert_eq!(sanitize_label("\u{fe0f}\u{3164}\u{2800}", 160), None);
        // Accessibility label keeps its rank suffix even when
        // title+subtitle fill the cap.
        let mut long = Candidate::new(Source::Apps, "long", "t".repeat(300));
        long.subtitle = "s".repeat(300);
        let p = plan_federation(
            &"t".repeat(60),
            &[long],
            &PrivacyPolicy::default(),
            Caps::default(),
            1_700_000_000,
        );
        assert_eq!(p.flat.len(), 1);
        assert!(
            p.flat[0].accessibility_label.ends_with("1 of 1"),
            "{}",
            p.flat[0].accessibility_label
        );
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn suppressed_counts_only_count_query_matches() {
        let mut secret = Candidate::new(Source::Files, "secret", "Terminal Secret");
        secret.private = true;
        let mut other_secret = Candidate::new(Source::Files, "secret2", "Unrelated Plans");
        other_secret.private = true;
        let opted = Candidate::new(Source::Files, "file", "Terminal Notes");
        let opted_other = Candidate::new(Source::Files, "file2", "Unrelated Notes");
        let policy = PrivacyPolicy::default().disable(Source::Files);
        // Query matches one private and (the same) opted-out
        // source items; non-matching suppressed items of both
        // kinds must not inflate the counts (no totals leak).
        let p = plan_federation(
            "terminal",
            &[secret.clone(), other_secret.clone(), opted, opted_other],
            &policy,
            Caps::default(),
            NOW,
        );
        assert_eq!(p.suppressed_private, 1);
        assert_eq!(p.suppressed_by_policy, 1);
        // A query matching nothing suppressed counts zero.
        let p = plan_federation(
            "zebraunicorn",
            &[secret, other_secret],
            &PrivacyPolicy::default(),
            Caps::default(),
            NOW,
        );
        assert_eq!(p.suppressed_private, 0);
        assert_eq!(p.suppressed_by_policy, 0);
        // Browse: only pinned/recent private items count.
        let mut pinned = Candidate::new(Source::Apps, "pinned", "Pinned Secret");
        pinned.private = true;
        pinned.pinned = true;
        let plain = {
            let mut c = Candidate::new(Source::Apps, "plain", "Plain Secret");
            c.private = true;
            c
        };
        let p = plan_federation(
            "",
            &[pinned, plain],
            &PrivacyPolicy::default(),
            Caps::default(),
            NOW,
        );
        assert_eq!(p.suppressed_private, 1);
    }

    #[test]
    fn long_federation_ids_are_shown_and_sanitiser_scan_is_bounded() {
        let id = format!("files:{}", "a".repeat(600));
        let cand = Candidate::new(Source::Files, id.clone(), "Terminal");
        let p = plan_federation(
            "terminal",
            &[cand],
            &PrivacyPolicy::default(),
            Caps::default(),
            NOW,
        );
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].id, id);
        // Megabytes of stripped characters do not hang the
        // sanitisers and yield no label/query.
        let hostile = "\u{200b}".repeat(1_000_000);
        assert_eq!(sanitize_label(&hostile, 160), None);
        let q = sanitize_query(&hostile);
        assert!(q.text.is_empty());
        assert!(q.truncated);
    }
    #[test]
    fn federation_bounds_pre_cap_scans_and_clones() {
        // Over-long id rejected without full scan semantics change.
        let huge = "x".repeat(1_000_000);
        assert!(!valid_id(&huge));
        assert!(valid_id(&"x".repeat(MAX_FED_ID_CHARS)));
        // sanitize_label clamps a usize::MAX cap.
        let label = sanitize_label(&"y ".repeat(100_000), usize::MAX).unwrap();
        assert!(label.chars().count() <= MAX_FED_ID_CHARS);
        // Adapter: over-long id skipped, keywords/labels bounded.
        let item = SearchItem {
            id: huge.clone(),
            title: "t".repeat(100_000),
            subtitle: String::new(),
            category: Category::App,
            keywords: vec!["k".repeat(100_000); 100],
            provider: "test".into(),
            status: crate::model::SourceStatus::Catalog,
            action: crate::model::ItemAction::LaunchApp("x".into()),
            preview: crate::model::Preview {
                heading: String::new(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive: false,
            rank_hint: None,
        };
        assert!(candidates_from_search_items(&[item.clone()], &History::default(), &[]).is_empty());
        let mut ok_item = item;
        ok_item.id = "apps:test".into();
        let cands = candidates_from_search_items(&[ok_item], &History::default(), &["apps:test"]);
        assert_eq!(cands.len(), 1);
        assert!(cands[0].pinned);
        assert!(cands[0].title.chars().count() <= MAX_FED_LABEL_CHARS * 4);
        assert!(cands[0].keywords.len() <= MAX_KEYWORDS);
        assert!(cands[0]
            .keywords
            .iter()
            .all(|k| k.chars().count() <= MAX_FED_LABEL_CHARS * 4));
    }
}

#[cfg(test)]
mod chief1241_lane2_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn plan(q: &str, cands: &[Candidate]) -> FederationPlan {
        plan_federation(q, cands, &PrivacyPolicy::default(), Caps::default(), NOW)
    }

    #[test]
    fn sanitize_query_caps_unchanged_on_hostile_input() {
        // Incremental length tracking must keep the exact
        // caps: 256 cleaned chars, stripped chars free,
        // scan bound past that.
        let q = sanitize_query(&"a".repeat(10_000));
        // Cleaned cap is MAX_FED_QUERY_CHARS; the joined
        // text then shows the per-token cap.
        assert_eq!(q.text.chars().count(), MAX_FED_TOKEN_CHARS);
        assert!(q.truncated);
        // Stripped marks do not advance the length cap.
        let q = sanitize_query(&format!("{}term", "\u{202e}".repeat(100)));
        assert_eq!(q.text, "term");
        assert_eq!(q.stripped, 100);
        assert!(!q.truncated);
        // A megabyte of stripped marks hits the scan bound.
        let q = sanitize_query(&"\u{202e}".repeat(100_000));
        assert!(q.truncated);
        assert!(q.text.is_empty());
        // Whitespace folds to spaces and counts toward
        // the cleaned cap, so the trailing token is cut.
        let q = sanitize_query(&format!("{}\tx", " ".repeat(300)));
        assert!(q.truncated);
        assert!(q.text.is_empty());
    }

    #[test]
    fn lazy_keyword_subtitle_fold_keeps_tiers() {
        // Title-settled, keyword-only, subtitle-only, and
        // fuzzy candidates keep their tiers now that
        // keywords/subtitle fold only on a title miss;
        // multi-token worst-tier still applies.
        let mut kw = Candidate::new(Source::Apps, "kw", "Zebra");
        kw.keywords = vec!["terminal".into()];
        let mut sub = Candidate::new(Source::Apps, "sub", "Zebra Two");
        sub.subtitle = "open terminal here".into();
        let cands = vec![
            kw,
            sub,
            Candidate::new(Source::Apps, "fuzzy", "Text Editor Mini"),
            Candidate::new(Source::Apps, "title", "Terminal"),
            Candidate::new(Source::Apps, "none", "Banana"),
        ];
        let p = plan("terminal", &cands);
        let tier_of = |id: &str| p.flat.iter().find(|r| r.id == id).map(|r| r.tier);
        assert_eq!(tier_of("title"), Some(Tier::Exact));
        assert_eq!(tier_of("kw"), Some(Tier::Keyword));
        assert_eq!(tier_of("sub"), Some(Tier::Keyword));
        assert_eq!(tier_of("none"), None);
        // Fuzzy subsequence (streaming, no Vec<char>) and
        // its two-char minimum are unchanged.
        let p = plan("tem", &cands);
        assert!(p
            .flat
            .iter()
            .any(|r| r.id == "fuzzy" && r.tier == Tier::Fuzzy));
        let p = plan("t", &cands);
        assert!(!p.flat.iter().any(|r| r.tier == Tier::Fuzzy));
        // Second token only in keywords: worst tier wins.
        let mut both = Candidate::new(Source::Apps, "both", "Terminal");
        both.keywords = vec!["settings".into()];
        let p = plan("terminal settings", &[both]);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].tier, Tier::Keyword);
        // A token folding away entirely still matches
        // nothing (empty-fold check on the shared folds).
        let p = plan("\u{301}", &cands);
        assert!(p.flat.is_empty());
    }

    #[test]
    fn large_candidate_set_plans_identically() {
        // Candidate-cap scale: dedup/order/counts stable
        // with the fold-once path.
        let cands: Vec<Candidate> = (0..MAX_FED_CANDIDATES)
            .map(|i| {
                let mut c =
                    Candidate::new(Source::Files, format!("file:{i}"), format!("Report {i}"));
                c.subtitle = "quarterly report".into();
                c.keywords = vec!["report".into(), "quarterly".into()];
                c
            })
            .collect();
        let p = plan("report", &cands);
        assert!(!p.flat.is_empty());
        assert!(p.flat.iter().all(|r| r.tier == Tier::Prefix));
        let p2 = plan("report quarterly", &cands);
        assert!(!p2.flat.is_empty());
        assert!(p2.flat.iter().all(|r| r.tier == Tier::Keyword));
    }
}

#[cfg(test)]
mod chief1341_lane2_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn cand(source: Source, id: &str, title: &str) -> Candidate {
        Candidate::new(source, id, title)
    }

    fn plan(q: &str, cands: &[Candidate]) -> FederationPlan {
        plan_federation(q, cands, &PrivacyPolicy::default(), Caps::default(), NOW)
    }

    #[test]
    fn invalid_counting_decided_once_per_candidate() {
        // Visible invalid id / unusable title count;
        // visible valid non-matches do not; a withheld
        // (private or suppressed) invalid candidate is
        // neither invalid-counted nor suppression-counted,
        // because it never matched.
        let mut private_invalid = cand(Source::Files, "bad\nid", "Terminal");
        private_invalid.private = true;
        let mut private_match = cand(Source::Files, "secret", "Terminal");
        private_match.private = true;
        let p = plan(
            "terminal",
            &[
                cand(Source::Apps, "bad\nid", "Terminal"),
                cand(Source::Apps, "empty-title", "\u{200b}\u{feff}"),
                cand(Source::Apps, "valid-nomatch", "Calculator"),
                cand(Source::Apps, "valid-match", "Terminal"),
                private_invalid,
                private_match,
            ],
        );
        assert_eq!(p.invalid_skipped, 2);
        assert_eq!(p.suppressed_private, 1);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].id, "valid-match");

        // Suppressed source: invalid shape stays unreported.
        let policy = PrivacyPolicy::default().disable(Source::Files);
        let p = plan_federation(
            "terminal",
            &[
                cand(Source::Files, "bad\nid", "Terminal"),
                cand(Source::Files, "ok", "Terminal"),
            ],
            &policy,
            Caps::default(),
            NOW,
        );
        assert_eq!(p.invalid_skipped, 0);
        assert_eq!(p.suppressed_by_policy, 1);
        assert!(p.flat.is_empty());

        // Browse: an invalid pinned row counts invalid; a
        // valid non-browse row is a plain no-match.
        let mut pinned_invalid = cand(Source::Apps, "bad\nid", "Files");
        pinned_invalid.pinned = true;
        let p = plan(
            "",
            &[pinned_invalid, cand(Source::Apps, "plain", "Calculator")],
        );
        assert_eq!(p.invalid_skipped, 1);
        assert!(p.flat.is_empty());
    }

    #[test]
    fn empty_fold_query_still_counts_visible_invalid_only() {
        // A combining-mark-only token folds away: nothing
        // matches, but visible invalid candidates still
        // count exactly as the old re-check counted them,
        // and withheld ones still do not.
        let mut private_invalid = cand(Source::Files, "bad\nid", "Terminal");
        private_invalid.private = true;
        let p = plan(
            "\u{301}",
            &[
                cand(Source::Apps, "bad\nid", "Terminal"),
                cand(Source::Apps, "empty-title", "\u{200b}\u{feff}"),
                cand(Source::Apps, "valid", "Terminal"),
                private_invalid,
            ],
        );
        assert_eq!(p.invalid_skipped, 2);
        assert_eq!(p.suppressed_private, 0);
        assert!(p.flat.is_empty());
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn cand(source: Source, id: &str, subtitle: &str) -> Candidate {
        let mut c = Candidate::new(source, id, "Terminal");
        c.subtitle = subtitle.into();
        c
    }
    fn plan(cands: &[Candidate]) -> FederationPlan {
        plan_federation(
            "terminal",
            cands,
            &PrivacyPolicy::default(),
            Caps::default(),
            NOW,
        )
    }
    fn ids(p: &FederationPlan) -> Vec<&str> {
        p.flat.iter().map(|r| r.id.as_str()).collect()
    }

    #[test]
    fn dedup_survivor_is_first_kept_across_all_predicates() {
        // Key points at kept[0]; id and title+subtitle point
        // at kept[1]. The first kept row survives.
        let mut a = cand(Source::Apps, "a", "one");
        a.pinned = true;
        a.dedup_key = Some("k1".into());
        let mut b = cand(Source::Files, "b", "two");
        b.pinned = true;
        let mut x = cand(Source::Settings, "b", "two");
        x.dedup_key = Some("k1".into());
        let p = plan(&[x, b, a]);
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.duplicates_removed, 1);
        assert_eq!(p.flat[0].merged_sources, [Source::Settings]);
        assert!(p.flat[1].merged_sources.is_empty());

        // Reverse: key points at kept[1]; id and
        // title+subtitle point at kept[0]. Still kept[0]:
        // survivor choice is by kept order, not by which
        // predicate is checked first.
        let mut a = cand(Source::Apps, "a", "one");
        a.pinned = true;
        a.dedup_key = Some("other".into());
        let mut b = cand(Source::Files, "b", "two");
        b.pinned = true;
        b.dedup_key = Some("k1".into());
        let mut x = cand(Source::Settings, "a", "one");
        x.dedup_key = Some("k1".into());
        let p = plan(&[x, b, a]);
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.duplicates_removed, 1);
        assert_eq!(p.flat[0].merged_sources, [Source::Settings]);
        assert!(p.flat[1].merged_sources.is_empty());
    }

    #[test]
    fn dedup_recent_title_both_directions_and_empty_subtitle() {
        // Recent kept first, canonical row merges into it.
        let mut recent = cand(Source::Recent, "r", "");
        recent.pinned = true;
        let p = plan(&[cand(Source::Apps, "a", ""), recent]);
        assert_eq!(ids(&p), ["r"]);
        assert_eq!(p.flat[0].merged_sources, [Source::Apps]);

        // Canonical kept first, Recent merges into it.
        let mut app = cand(Source::Apps, "a", "");
        app.pinned = true;
        let p = plan(&[cand(Source::Recent, "r", ""), app]);
        assert_eq!(ids(&p), ["a"]);
        assert_eq!(p.flat[0].merged_sources, [Source::Recent]);

        // Two Recent rows with the same title collapse.
        let mut recent = cand(Source::Recent, "r1", "");
        recent.pinned = true;
        let p = plan(&[cand(Source::Recent, "r2", ""), recent]);
        assert_eq!(ids(&p), ["r1"]);
        assert_eq!(p.duplicates_removed, 1);

        // Same title with an empty subtitle is not a
        // title+subtitle duplicate: both non-Recent rows stay.
        let p = plan(&[cand(Source::Files, "f", ""), cand(Source::Apps, "a", "")]);
        assert_eq!(ids(&p), ["a", "f"]);
        assert_eq!(p.duplicates_removed, 0);
    }
}
