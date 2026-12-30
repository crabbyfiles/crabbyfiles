//! Leap-12: Start/search federation ranking planner with
//! privacy gates (shell side).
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
//! files, and emits no telemetry. It federates the shell's
//! Start corpus (suite + installed apps, settings pages,
//! shell commands/panels, recents) with host-supplied file
//! candidates the shell itself does not index. History
//! signals are supplied by the caller from the local store
//! and never leave the device; suppressed private/opted-out
//! candidates contribute counts only, never titles, to the
//! plan. `crabby-search` carries the same model over its
//! provider engine (`federation`); the crates do not depend
//! on each other, so the two planners are kept in sync by
//! their mirrored tests until a shared crate is in scope.
//! Activation stays an intent the host dispatches, exactly
//! like `search_overlay_model::Intent`.

use crate::core::{Panel, ShellAction};
use crate::search_overlay_model::SearchCorpus;
use crate::suite::SUITE_APPS;

pub const MAX_FED_QUERY_CHARS: usize = 256;
pub const MAX_FED_TOKENS: usize = 16;
pub const MAX_FED_TOKEN_CHARS: usize = 64;
pub const MAX_FED_CANDIDATES: usize = 16_384;
pub const MAX_CANDIDATES_PER_SOURCE: usize = 4_096;
pub const MAX_PER_SOURCE_CAP: usize = 50;
pub const MAX_TOTAL_CAP: usize = 100;
pub const MAX_FED_LABEL_CHARS: usize = 160;
pub const MAX_FED_ID_CHARS: usize = 512;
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
        || matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{034f}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}' | '\u{17b5}' | '\u{2065}'
            | '\u{3164}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}')
}

/// Sanitise a display label: strip hostile characters, fold
/// all whitespace runs to one space, cap length. Returns
/// `None` when nothing printable remains.
pub fn sanitize_label(raw: &str, max_chars: usize) -> Option<String> {
    // A caller passing usize::MAX ("no truncation") must not
    // turn this into an unbounded scan/clone (mirrors the
    // search crate's federation bounds).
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
        // The cap is hard (proof26): a pending space plus this
        // char must both fit, or the label ends before them —
        // never one or two chars over max_chars.
        let need = if pending_space { 2 } else { 1 };
        if out_chars.saturating_add(need) > max_chars {
            break;
        }
        if pending_space {
            out.push(' ');
            out_chars += 1;
            pending_space = false;
        }
        out.push(c);
        out_chars += 1;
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
    let mut cleaned_chars = 0usize;
    let mut truncated = false;
    // Bounded scan (stripped chars do not advance the length
    // cap, so without this a megabyte of bidi marks is
    // walked whole).
    let mut scanned = 0usize;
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
/// Callers pass only bounded strings (sanitised labels,
/// capped tokens/keys, `bounded_clone`d adapter names), so
/// the scan and the folded result stay bounded; the
/// preallocation is capped regardless.
fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_FED_ID_CHARS * 4));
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
    /// What Enter/click asks the host to do. Opaque ids only;
    /// never an exec string.
    pub intent: FederatedIntent,
}

/// Host-dispatched activation intent (mirrors
/// `search_overlay_model::Intent`, plus host files).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FederatedIntent {
    LaunchApp { id: String },
    OpenFile { id: String },
    OpenSetting { link: String },
    RunShellAction { action: ShellAction },
    OpenPanel { panel: Panel },
    OpenRecent { id: String },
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
            intent: FederatedIntent::OpenRecent { id: String::new() },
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
            total: self.total.min(MAX_TOTAL_CAP),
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

fn is_subsequence(needle: &[char], hay: &[char]) -> bool {
    let mut it = hay.iter();
    needle.iter().all(|n| it.by_ref().any(|h| h == n))
}

/// Tier at which one folded token matches a candidate, or
/// `None`. Title matches outrank keyword/subtitle matches.
fn token_tier(tok: &str, title_f: &str, keywords_f: &[String], subtitle_f: &str) -> Option<Tier> {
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
    let tok_chars: Vec<char> = tok.chars().collect();
    let title_chars: Vec<char> = title_f.chars().collect();
    if tok_chars.len() >= 2 && is_subsequence(&tok_chars, &title_chars) {
        return Some(Tier::Fuzzy);
    }
    if keywords_f.iter().any(|k| k.contains(tok)) || subtitle_f.contains(tok) {
        return Some(Tier::Keyword);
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
    pub intent: FederatedIntent,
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

/// The intent is what Enter asks the host to do, so it is
/// validated like the candidate id: a launch id is a bare
/// app id (never a path), a settings link must resolve as
/// a settings deep link, file/recent ids are opaque but
/// must be present and clean. The empty `OpenRecent` from
/// `Candidate::new` is the unset placeholder.
fn valid_intent(intent: &FederatedIntent) -> bool {
    match intent {
        FederatedIntent::LaunchApp { id } => {
            valid_id(id) && !id.contains('/') && !id.contains("..") && !id.starts_with(['.', '-'])
        }
        FederatedIntent::OpenFile { id } => valid_id(id),
        FederatedIntent::OpenRecent { id } => id.is_empty() || valid_id(id),
        FederatedIntent::OpenSetting { link } => {
            // Byte-length pre-check: the deeplink parser trims
            // and counts chars, so a megabyte of padding/link
            // must be refused before it is walked (4 bytes/char
            // is the UTF-8 maximum).
            link.len() <= crate::settings_deeplink::MAX_DEEPLINK_CHARS * 4
                && crate::settings_deeplink::parse_settings_deeplink(link).is_ok()
        }
        FederatedIntent::RunShellAction { .. } | FederatedIntent::OpenPanel { .. } => true,
    }
}

fn valid_id(id: &str) -> bool {
    // Byte-length pre-check first: chars().count() over a
    // megabyte hostile id is an unbounded scan despite the
    // cap (4 bytes/char is the UTF-8 maximum). The stripped/
    // trim checks run only after both length checks pass, so
    // they too scan at most MAX_FED_ID_CHARS chars.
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

/// Normalise an explicit dedup key for comparison, or `None`
/// when nothing printable remains. Keys differing only past
/// the cap must not collide, so an over-cap key is bound
/// with a hash suffix over a bounded head+tail sample plus
/// total length (hashing the whole hostile key would be an
/// unbounded scan).
fn dedup_key(raw: &str) -> Option<String> {
    let clean = sanitize_label(raw, MAX_FED_ID_CHARS)?;
    let folded = fold(&clean);
    if raw.chars().take(MAX_FED_ID_CHARS + 1).count() > MAX_FED_ID_CHARS {
        let mut hash = 0xcbf29ce484222325u64;
        let bytes = raw.as_bytes();
        let head = &bytes[..bytes.len().min(4096)];
        let tail = &bytes[bytes.len().saturating_sub(4096)..];
        for b in head
            .iter()
            .chain(tail.iter())
            .copied()
            .chain(raw.len().to_le_bytes())
        {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        Some(format!("{folded}#{hash:016x}"))
    } else {
        Some(folded)
    }
}

struct Scored {
    result: PlannedResult,
    title_fold: String,
    subtitle_fold: String,
    dedup_key: Option<String>,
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
    // Tokens that fold to empty (combining marks only, proof26)
    // match nothing: drop them, and a query left with none is
    // browse — not a prefix match against every title.
    let tokens_fold: Vec<String> = query
        .tokens
        .iter()
        .map(|t| fold(t))
        .filter(|t| !t.is_empty())
        .collect();
    let browse = tokens_fold.is_empty();
    let query_fold = tokens_fold.join(" ");

    let mut scored: Vec<Scored> = Vec::new();
    let mut invalid_skipped = 0usize;
    let mut suppressed_private = 0usize;
    let mut suppressed_by_policy = 0usize;
    let mut truncated_candidates = candidates.len().saturating_sub(MAX_FED_CANDIDATES);
    let mut seen_per_source = [0usize; 5];

    for cand in candidates.iter().take(MAX_FED_CANDIDATES) {
        // Private/suppressed junk must not consume the
        // per-source scan cap and hide real candidates
        // behind it; the total cap bounds the scan.
        if cand.private {
            suppressed_private += 1;
            continue;
        }
        if policy.suppression(cand.source).is_some() {
            suppressed_by_policy += 1;
            continue;
        }
        seen_per_source[cand.source.index()] += 1;
        if seen_per_source[cand.source.index()] > MAX_CANDIDATES_PER_SOURCE {
            truncated_candidates += 1;
            continue;
        }
        if !valid_id(&cand.id) || !valid_intent(&cand.intent) {
            invalid_skipped += 1;
            continue;
        }
        let Some(title) = sanitize_label(&cand.title, MAX_FED_LABEL_CHARS) else {
            invalid_skipped += 1;
            continue;
        };
        let subtitle = sanitize_label(&cand.subtitle, MAX_FED_LABEL_CHARS).unwrap_or_default();
        let title_f = fold(&title);

        let tier = if browse {
            // Start home: pinned items and recents only.
            if cand.pinned || cand.source == Source::Recent {
                Tier::Browse
            } else {
                continue;
            }
        } else if title_f == query_fold {
            Tier::Exact
        } else if title_f.starts_with(&query_fold) && tokens_fold.len() == 1 {
            Tier::Prefix
        } else {
            // Junk keywords must not consume the keyword cap
            // and hide a real keyword behind them; scan is
            // bounded, valid keywords are capped.
            let keywords_f: Vec<String> = cand
                .keywords
                .iter()
                .take(MAX_KEYWORDS * 16)
                .filter_map(|k| sanitize_label(k, MAX_FED_LABEL_CHARS))
                .take(MAX_KEYWORDS)
                .map(|k| fold(&k))
                .collect();
            let subtitle_f = fold(&subtitle);
            let mut worst: Option<Tier> = None;
            let mut matched = true;
            for tok in &tokens_fold {
                match token_tier(tok, &title_f, &keywords_f, &subtitle_f) {
                    Some(t) => worst = Some(worst.map_or(t, |w: Tier| w.min(t))),
                    None => {
                        matched = false;
                        break;
                    }
                }
            }
            if !matched {
                continue;
            }
            worst.unwrap_or(Tier::Keyword)
        };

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
                intent: cand.intent.clone(),
            },
            title_fold: title_f,
            subtitle_fold: fold(&subtitle),
            dedup_key: cand.dedup_key.as_deref().and_then(dedup_key),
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

    // Cross-source dedup. Identity must actually identify
    // the same target: an explicit dedup key, the same id
    // within the same source (ids are per-source namespaces
    // — a bare "x" from Apps and from Files are unrelated),
    // the exact same activation intent corroborated by id
    // or title+subtitle, or a Recent row naming an item
    // another source already returned (the canonical row
    // survives and records the merge). Same bare id and/or
    // same title+subtitle across sources with different
    // intents are distinct targets and both survive.
    // Hash-indexed dedup (the linear scan was quadratic at
    // the candidate caps). Each map holds the first kept
    // index for its predicate and the survivor is the
    // minimum index across predicates, which is exactly
    // the first match the linear scan chose.
    let mut kept: Vec<Scored> = Vec::new();
    let mut duplicates_removed = 0usize;
    let mut by_key: std::collections::HashMap<String, usize> = Default::default();
    let mut by_source_id: std::collections::HashMap<(Source, String), usize> = Default::default();
    let mut by_intent_id: std::collections::HashMap<(FederatedIntent, String), usize> =
        Default::default();
    let mut by_intent_title_sub: std::collections::HashMap<
        (FederatedIntent, String, String),
        usize,
    > = Default::default();
    let mut by_title_recent: std::collections::HashMap<String, usize> = Default::default();
    let mut by_title_nonrecent: std::collections::HashMap<String, usize> = Default::default();
    for item in scored {
        let mut dup_idx: Option<usize> = None;
        let mut consider = |i: usize| {
            if dup_idx.is_none_or(|d| i < d) {
                dup_idx = Some(i);
            }
        };
        if let Some(key) = &item.dedup_key {
            if let Some(&i) = by_key.get(key) {
                consider(i);
            }
        }
        if let Some(&i) = by_source_id.get(&(item.result.source, item.result.id.clone())) {
            consider(i);
        }
        if let Some(&i) = by_intent_id.get(&(item.result.intent.clone(), item.result.id.clone())) {
            consider(i);
        }
        if !item.subtitle_fold.is_empty() {
            if let Some(&i) = by_intent_title_sub.get(&(
                item.result.intent.clone(),
                item.title_fold.clone(),
                item.subtitle_fold.clone(),
            )) {
                consider(i);
            }
        }
        // Recent row naming a non-Recent row, or a non-Recent
        // row naming a kept Recent row (sources must differ).
        let title_hit = if item.result.source == Source::Recent {
            by_title_nonrecent.get(&item.title_fold)
        } else {
            by_title_recent.get(&item.title_fold)
        };
        if let Some(&i) = title_hit {
            consider(i);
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
                existing.result.pinned |= item.result.pinned;
            }
            None => {
                let i = kept.len();
                if let Some(key) = &item.dedup_key {
                    by_key.entry(key.clone()).or_insert(i);
                }
                by_source_id
                    .entry((item.result.source, item.result.id.clone()))
                    .or_insert(i);
                by_intent_id
                    .entry((item.result.intent.clone(), item.result.id.clone()))
                    .or_insert(i);
                if !item.subtitle_fold.is_empty() {
                    by_intent_title_sub
                        .entry((
                            item.result.intent.clone(),
                            item.title_fold.clone(),
                            item.subtitle_fold.clone(),
                        ))
                        .or_insert(i);
                }
                if item.result.source == Source::Recent {
                    by_title_recent.entry(item.title_fold.clone()).or_insert(i);
                } else {
                    by_title_nonrecent
                        .entry(item.title_fold.clone())
                        .or_insert(i);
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
        let mut label = format!("{}, {}", r.title, r.source.label());
        if !r.subtitle.is_empty() {
            label.push_str(&format!(", {}", r.subtitle));
        }
        if r.pinned {
            label.push_str(", pinned");
        }
        label.push_str(&format!(", {} of {}", i + 1, total_flat));
        r.accessibility_label =
            sanitize_label(&label, MAX_FED_LABEL_CHARS * 2).unwrap_or_else(|| r.title.clone());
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
                self.selected = Some(self.selected.map_or(0, |s| (s + 1) % count));
            }
            NavKey::Up => {
                self.selected = Some(self.selected.map_or(count - 1, |s| (s + count - 1) % count));
            }
            NavKey::PageDown => {
                self.selected = Some(self.selected.map_or(0, |s| (s + 10).min(count - 1)));
            }
            NavKey::PageUp => {
                self.selected = Some(self.selected.map_or(0, |s| s.saturating_sub(10)));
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

// ---------------------------------------------------------------- corpus builder

/// Host-supplied file candidate. The shell does not index
/// files; the host (CrabbyFiles/search) supplies bounded
/// candidates with opaque ids, never paths the planner would
/// need to trust.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileCandidate {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub keywords: Vec<String>,
    pub pinned: bool,
    pub private: bool,
    pub uses: u32,
    pub last_used_unix: i64,
}

fn panel_label(panel: Panel) -> &'static str {
    match panel {
        Panel::Start => "Start",
        Panel::Search => "Search",
        Panel::QuickSettings => "Quick Settings",
        Panel::Notifications => "Notifications",
        Panel::Calendar => "Calendar",
        Panel::Widgets => "Widgets",
        Panel::TaskView => "Task View",
        Panel::AltTab => "Alt-Tab",
        Panel::ContextMenu => "Context Menu",
        Panel::ConfirmDialog => "Confirmation",
        Panel::ApprovalInbox => "Agent Approvals",
    }
}

/// Keywords from a whitespace-separated string, bounded
/// before the planner caps apply: the input scan is capped
/// (a megabyte single token or whitespace run must not be
/// walked whole), the vec at `MAX_KEYWORDS`, and each keyword
/// at the label bound the planner sanitises to.
fn bounded_keywords_str(raw: &str) -> Vec<String> {
    let bounded = bounded_clone(raw, MAX_KEYWORDS * MAX_FED_LABEL_CHARS * 4);
    bounded
        .split_whitespace()
        .take(MAX_KEYWORDS)
        .map(|k| bounded_clone(k, MAX_FED_LABEL_CHARS * 4))
        .collect()
}

/// Keywords from a caller-supplied vec, with the same bounds
/// as [`bounded_keywords_str`].
fn bounded_keywords_vec(raw: &[String]) -> Vec<String> {
    raw.iter()
        .take(MAX_KEYWORDS)
        .map(|k| bounded_clone(k, MAX_FED_LABEL_CHARS * 4))
        .collect()
}

/// Build federation candidates from the Start corpus plus
/// host files. `pinned_ids` are the user's Start pins (app
/// ids); pinned candidates get the within-tier boost and a
/// browse (empty-query) slot. Suite and installed apps share
/// a dedup key by folded name so the same app from both
/// catalogs collapses to one row.
///
/// Adapter bounds (mirroring the search crate): items whose
/// id fails `valid_id` are skipped, never truncated
/// (truncation could collide two items into one identity);
/// labels/keywords are `bounded_clone`d because planner caps
/// apply only after this adapter; the pinned lookup is
/// hash-indexed and capped.
pub fn candidates_from_corpus(
    corpus: &SearchCorpus,
    files: &[FileCandidate],
    pinned_ids: &[&str],
) -> Vec<Candidate> {
    // Pinned lookup is hash-indexed and capped at
    // MAX_FED_CANDIDATES (as in the search adapter): a linear
    // contains() over an uncapped slice is quadratic at the
    // candidate cap. Only valid ids are indexed — a pin can
    // only match a candidate that passes valid_id — which
    // also bounds the hash scan per pinned id.
    let pinned: std::collections::HashSet<&str> = pinned_ids
        .iter()
        .take(MAX_FED_CANDIDATES)
        .copied()
        .filter(|id| valid_id(id))
        .collect();
    let mut out = Vec::new();
    if corpus.include_suite_apps {
        for app in SUITE_APPS {
            if !valid_id(app.id) {
                continue;
            }
            let title = bounded_clone(app.name, MAX_FED_LABEL_CHARS * 4);
            out.push(Candidate {
                source: Source::Apps,
                id: app.id.to_string(),
                dedup_key: Some(format!("app:{}", fold(&title))),
                title,
                subtitle: bounded_clone(
                    &format!("{} - {}", app.category.label(), app.description),
                    MAX_FED_LABEL_CHARS * 4,
                ),
                keywords: bounded_keywords_str(app.keywords),
                pinned: pinned.contains(app.id),
                private: false,
                uses: 0,
                last_used_unix: 0,
                intent: FederatedIntent::LaunchApp {
                    id: app.id.to_string(),
                },
            });
        }
    }
    for app in corpus.installed_apps.iter().take(MAX_CANDIDATES_PER_SOURCE) {
        if !valid_id(&app.id) {
            continue;
        }
        // Bounded name feeds both the title and the dedup-key
        // fold: folding the raw name was an unbounded scan.
        let title = bounded_clone(&app.name, MAX_FED_LABEL_CHARS * 4);
        out.push(Candidate {
            source: Source::Apps,
            id: app.id.clone(),
            dedup_key: Some(format!("app:{}", fold(&title))),
            title,
            subtitle: "Installed app".to_string(),
            keywords: bounded_keywords_str(&app.keywords),
            pinned: pinned.contains(app.id.as_str()),
            private: false,
            uses: 0,
            last_used_unix: 0,
            intent: FederatedIntent::LaunchApp { id: app.id.clone() },
        });
    }
    for file in files.iter().take(MAX_CANDIDATES_PER_SOURCE) {
        if !valid_id(&file.id) {
            continue;
        }
        out.push(Candidate {
            source: Source::Files,
            id: file.id.clone(),
            title: bounded_clone(&file.title, MAX_FED_LABEL_CHARS * 4),
            subtitle: bounded_clone(&file.subtitle, MAX_FED_LABEL_CHARS * 4),
            keywords: bounded_keywords_vec(&file.keywords),
            pinned: file.pinned,
            private: file.private,
            uses: file.uses,
            last_used_unix: file.last_used_unix,
            dedup_key: None,
            intent: FederatedIntent::OpenFile {
                id: file.id.clone(),
            },
        });
    }
    for (category, row) in corpus.settings_rows.iter().take(MAX_CANDIDATES_PER_SOURCE) {
        // Refuse an over-long row id before deep_link clones
        // it into the candidate id/intent link.
        if row.id.len() > MAX_FED_ID_CHARS * 4 {
            continue;
        }
        let link = crate::settings_registry::deep_link(*category, &row.id);
        if !valid_id(&link) {
            continue;
        }
        out.push(Candidate {
            source: Source::Settings,
            id: link.clone(),
            title: bounded_clone(&row.label, MAX_FED_LABEL_CHARS * 4),
            subtitle: format!("Settings - {}", category.label()),
            keywords: vec![bounded_clone(&row.desc, MAX_FED_LABEL_CHARS * 4)],
            pinned: false,
            private: false,
            uses: 0,
            last_used_unix: 0,
            dedup_key: None,
            intent: FederatedIntent::OpenSetting { link },
        });
    }
    if corpus.include_actions {
        for action in ShellAction::all() {
            let id = format!("action:{}", action.id());
            if !valid_id(&id) {
                continue;
            }
            out.push(Candidate {
                source: Source::Commands,
                id,
                title: bounded_clone(&action.label(), MAX_FED_LABEL_CHARS * 4),
                subtitle: "Shell command".to_string(),
                keywords: vec![bounded_clone(&action.id(), MAX_FED_LABEL_CHARS * 4)],
                pinned: false,
                private: false,
                uses: 0,
                last_used_unix: 0,
                dedup_key: None,
                intent: FederatedIntent::RunShellAction { action },
            });
        }
        for panel in [
            Panel::Start,
            Panel::Search,
            Panel::QuickSettings,
            Panel::Notifications,
            Panel::Calendar,
            Panel::Widgets,
            Panel::TaskView,
            Panel::ApprovalInbox,
        ] {
            let id = format!("panel:{}", panel.id());
            if !valid_id(&id) {
                continue;
            }
            out.push(Candidate {
                source: Source::Commands,
                id,
                title: bounded_clone(
                    &format!("Open {}", panel_label(panel)),
                    MAX_FED_LABEL_CHARS * 4,
                ),
                subtitle: "Shell panel".to_string(),
                keywords: vec![bounded_clone(panel.id(), MAX_FED_LABEL_CHARS * 4)],
                pinned: false,
                private: false,
                uses: 0,
                last_used_unix: 0,
                dedup_key: None,
                intent: FederatedIntent::OpenPanel { panel },
            });
        }
    }
    for item in corpus.recents.iter().take(MAX_CANDIDATES_PER_SOURCE) {
        if !valid_id(&item.id) {
            continue;
        }
        out.push(Candidate {
            source: Source::Recent,
            id: item.id.clone(),
            title: bounded_clone(&item.title, MAX_FED_LABEL_CHARS * 4),
            subtitle: bounded_clone(&item.subtitle, MAX_FED_LABEL_CHARS * 4),
            keywords: Vec::new(),
            pinned: false,
            private: false,
            uses: item.opens,
            last_used_unix: item.last_opened_unix,
            dedup_key: None,
            intent: FederatedIntent::OpenRecent {
                id: item.id.clone(),
            },
        });
    }
    out
}
#[cfg(test)]
mod tests {
    #[test]
    fn proof8_hostile_intent_never_planned() {
        let mut a = cand(Source::Apps, "app", "Terminal");
        a.intent = FederatedIntent::LaunchApp {
            id: "../../etc/passwd".into(),
        };
        let mut b = cand(Source::Settings, "set", "Terminal Settings");
        b.intent = FederatedIntent::OpenSetting {
            link: "https://evil.example/x".into(),
        };
        let mut c = cand(Source::Files, "file", "Terminal Notes");
        c.intent = FederatedIntent::OpenFile { id: String::new() };
        let p = plan(
            "terminal",
            &[a, b, c, cand(Source::Apps, "ok", "Terminal Ok")],
        );
        let ids: Vec<&str> = p.flat.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["ok"]);
        assert_eq!(p.invalid_skipped, 3);
    }

    #[test]
    fn proof8_zero_total_cap_shows_nothing() {
        let caps = Caps {
            per_source: [8; 5],
            total: 0,
        };
        assert_eq!(caps.clamped().total, 0);
        let p = plan_federation(
            "terminal",
            &[cand(Source::Apps, "app", "Terminal")],
            &PrivacyPolicy::default(),
            caps,
            NOW,
        );
        assert!(p.flat.is_empty());
    }

    #[test]
    fn proof8_junk_keywords_and_private_prefix_do_not_hide_matches() {
        let mut c = cand(Source::Apps, "app", "Zebra");
        c.keywords = (0..40).map(|_| "\u{200b}".to_string()).collect();
        c.keywords.push("terminal".into());
        let p = plan("terminal", &[c]);
        assert_eq!(p.flat.len(), 1, "keyword past junk prefix hidden");
        // Private junk must not consume the per-source scan cap.
        let mut cands: Vec<Candidate> = (0..MAX_CANDIDATES_PER_SOURCE)
            .map(|i| {
                let mut c = cand(Source::Apps, &format!("junk{i}"), "Junk");
                c.private = true;
                c
            })
            .collect();
        cands.push(cand(Source::Apps, "real", "Terminal"));
        let p = plan("terminal", &cands);
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].id, "real");
    }

    #[test]
    fn proof8_variation_selectors_and_fillers_stripped() {
        assert_eq!(
            sanitize_label("Term\u{fe0f}inal", 160).as_deref(),
            Some("Terminal")
        );
        let q = sanitize_query("term\u{e0100}inal\u{034f}\u{3164}");
        assert_eq!(q.text, "terminal");
        assert!(q.stripped >= 3);
    }
    use super::*;
    use crate::search_overlay_model::{InstalledApp, RecentItem};

    const NOW: i64 = 1_797_372_330;

    fn cand(source: Source, id: &str, title: &str) -> Candidate {
        Candidate::new(source, id, title)
    }

    fn plan(q: &str, cands: &[Candidate]) -> FederationPlan {
        plan_federation(q, cands, &PrivacyPolicy::default(), Caps::default(), NOW)
    }

    #[test]
    fn tiers_and_pinned_boost_stay_in_tier() {
        let mut pinned_fuzzy = cand(Source::Apps, "pinned", "Text Editor Mini");
        pinned_fuzzy.pinned = true;
        pinned_fuzzy.uses = 10_000;
        pinned_fuzzy.last_used_unix = NOW;
        let p = plan("tem", &[pinned_fuzzy, cand(Source::Files, "exact", "Tem")]);
        assert_eq!(p.flat[0].id, "exact");
        let p = plan(
            "terminal",
            &[
                cand(Source::Files, "sub", "my-terminal-notes.txt"),
                cand(Source::Settings, "word", "Open Terminal Here"),
                cand(Source::Commands, "prefix", "Terminal Settings"),
                cand(Source::Apps, "exact", "Terminal"),
            ],
        );
        let ids: Vec<&str> = p.flat.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["exact", "prefix", "word", "sub"]);
    }

    #[test]
    fn privacy_gates_opt_out_private_and_history_off() {
        let cands = vec![
            cand(Source::Apps, "app", "Terminal"),
            cand(Source::Files, "file", "Terminal Notes"),
            cand(Source::Recent, "recent", "Terminal Recent"),
        ];
        let policy = PrivacyPolicy::default().disable(Source::Files);
        let p = plan_federation("terminal", &cands, &policy, Caps::default(), NOW);
        assert!(p.flat.iter().all(|r| r.source != Source::Files));
        assert_eq!(p.suppressed_by_policy, 1);
        let private = PrivacyPolicy {
            private_mode: true,
            ..PrivacyPolicy::default()
        };
        let p = plan_federation("terminal", &cands, &private, Caps::default(), NOW);
        assert!(p.flat.iter().all(|r| r.source != Source::Recent));
        assert!(!p.history.record_query && !p.history.record_selection);
        let off = PrivacyPolicy {
            history_enabled: false,
            ..PrivacyPolicy::default()
        };
        let p = plan_federation("", &cands, &off, Caps::default(), NOW);
        assert!(p.flat.is_empty());
        assert_eq!(
            p.group(Source::Recent).unwrap().suppressed,
            Some(SuppressReason::HistoryOff)
        );
    }

    #[test]
    fn private_items_counted_never_titled() {
        let mut secret = cand(Source::Files, "secret", "Terminal Secret Plans");
        secret.private = true;
        let p = plan("terminal", &[secret, cand(Source::Apps, "app", "Terminal")]);
        assert_eq!(p.suppressed_private, 1);
        assert!(!format!("{p:?}").contains("Secret Plans"));
    }

    #[test]
    fn hostile_query_and_candidates() {
        let q = sanitize_query("ter\u{202e}minal\u{200b}\u{e0041}\n settings\u{0007}");
        assert_eq!(q.text, "terminal settings");
        assert!(q.stripped >= 4);
        let long = sanitize_query(&"x".repeat(10_000));
        assert!(long.truncated && long.text.chars().count() <= MAX_FED_QUERY_CHARS);
        let p = plan(
            "terminal",
            &[
                cand(Source::Apps, "evil\nid", "Terminal"),
                cand(Source::Apps, "ok", "Ter\u{202e}minal\u{200b}"),
                cand(Source::Apps, "empty", "\u{200b}\u{feff}"),
            ],
        );
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.flat[0].title, "Terminal");
        assert!(!p.flat[0].accessibility_label.chars().any(is_stripped));
    }

    #[test]
    fn caps_dedup_and_determinism() {
        let mut cands: Vec<Candidate> = (0..40)
            .map(|i| cand(Source::Files, &format!("f{i}"), &format!("Report {i:02}")))
            .collect();
        let mut dup = cand(Source::Recent, "recent:1", "Report 00");
        dup.uses = 3;
        dup.last_used_unix = NOW;
        cands.push(dup);
        let caps = Caps {
            per_source: [8, 2, 6, 6, 6],
            total: 30,
        };
        let p = plan_federation("report", &cands, &PrivacyPolicy::default(), caps, NOW);
        assert_eq!(p.group(Source::Files).unwrap().results.len(), 2);
        assert!(p.duplicates_removed >= 1);
        let mut reversed = cands.clone();
        reversed.reverse();
        let p2 = plan_federation("report", &reversed, &PrivacyPolicy::default(), caps, NOW);
        let ids = |p: &FederationPlan| p.flat.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&p), ids(&p2));
    }

    #[test]
    fn browse_pinned_and_recent_only() {
        let mut pinned = cand(Source::Apps, "pinned", "Files");
        pinned.pinned = true;
        let cands = vec![
            pinned,
            cand(Source::Apps, "plain", "Calculator"),
            cand(Source::Recent, "recent", "Quarterly Report"),
        ];
        let p = plan("", &cands);
        assert_eq!(p.flat.len(), 2);
        assert!(p.flat.iter().all(|r| r.tier == Tier::Browse));
    }

    #[test]
    fn keyboard_nav_wraps_tabs_and_focus_order() {
        let cands: Vec<Candidate> = (0..12)
            .map(|i| cand(Source::Files, &format!("f{i}"), &format!("Report {i:02}")))
            .collect();
        let p = plan("report", &cands);
        let nav = NavState::default()
            .apply(NavKey::Down, &p)
            .apply(NavKey::Up, &p);
        assert_eq!(nav.selected, Some(p.flat.len() - 1));
        let nav = nav.apply(NavKey::Tab, &p).apply(NavKey::Tab, &p);
        assert_eq!(nav.filter, Some(Source::Files));
        assert_eq!(nav.selected, Some(0));
        let nav = nav.apply(NavKey::Escape, &p).apply(NavKey::Escape, &p);
        assert_eq!(nav.filter, None);
        assert_eq!(nav.selected, None);
        assert_eq!(p.focus_order()[0], FocusTarget::Query);
        assert_eq!(p.focus_order().len(), 2 + Source::ALL.len() + p.flat.len());
    }

    #[test]
    fn forget_plans_local_only() {
        let all = plan_forget(&ForgetScope::All);
        assert!(all.local_only && all.requires_confirmation);
        assert_eq!(all.steps.len(), 4);
        assert!(plan_forget(&ForgetScope::Query("\u{200b}".into()))
            .steps
            .is_empty());
        assert!(plan_forget(&ForgetScope::Result("bad\nid".into()))
            .steps
            .is_empty());
    }

    #[test]
    fn corpus_builder_federates_all_sources() {
        let mut corpus = SearchCorpus::builtin();
        corpus.installed_apps = vec![InstalledApp {
            id: "firefox".into(),
            name: "Firefox".into(),
            keywords: "browser web".into(),
        }];
        corpus.recents = vec![RecentItem {
            id: "recent:report".into(),
            title: "Quarterly Report".into(),
            subtitle: "Documents".into(),
            opens: 4,
            last_opened_unix: NOW - 3600,
        }];
        let files = vec![FileCandidate {
            id: "file:report".into(),
            title: "Quarterly Report.pdf".into(),
            subtitle: "Documents".into(),
            ..FileCandidate::default()
        }];
        let terminal_id = SUITE_APPS
            .iter()
            .find(|a| a.name == "Terminal")
            .map(|a| a.id)
            .unwrap();
        let cands = candidates_from_corpus(&corpus, &files, &[terminal_id]);
        let sources: Vec<Source> = Source::ALL
            .into_iter()
            .filter(|s| cands.iter().any(|c| c.source == *s))
            .collect();
        assert_eq!(sources.len(), 5);
        // Exact app beats file/recent for its own name; pin set.
        let p = plan("terminal", &cands);
        assert_eq!(p.flat[0].source, Source::Apps);
        assert_eq!(p.flat[0].title, "Terminal");
        assert!(p.flat[0].pinned);
        assert!(matches!(
            p.flat[0].intent,
            FederatedIntent::LaunchApp { .. }
        ));
        // File + recent both surface for the report query.
        let p = plan("quarterly report", &cands);
        assert!(p.flat.iter().any(|r| r.source == Source::Files));
        // Commands are searchable.
        let p = plan("workspace", &cands);
        assert!(p.flat.iter().any(|r| r.source == Source::Commands));
        // Settings pages are searchable with deep links.
        let p = plan("display", &cands);
        assert!(p
            .flat
            .iter()
            .any(|r| r.source == Source::Settings && r.id.starts_with("settings://")));
    }

    #[test]
    fn corpus_dedups_suite_and_installed_same_app() {
        let mut corpus = SearchCorpus::builtin();
        corpus.installed_apps = vec![InstalledApp {
            id: "installed-terminal".into(),
            name: "Terminal".into(),
            keywords: String::new(),
        }];
        let cands = candidates_from_corpus(&corpus, &[], &[]);
        let p = plan("terminal", &cands);
        let terminals: Vec<_> = p
            .flat
            .iter()
            .filter(|r| r.title == "Terminal" && r.source == Source::Apps)
            .collect();
        assert_eq!(terminals.len(), 1);
        assert!(p.duplicates_removed >= 1);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_cross_source_bare_id_and_title_do_not_collapse_distinct_targets() {
        let mut app = Candidate::new(Source::Apps, "x", "Report");
        app.subtitle = "Documents".into();
        app.intent = FederatedIntent::LaunchApp { id: "x".into() };
        let mut file = Candidate::new(Source::Files, "x", "Report");
        file.subtitle = "Documents".into();
        file.intent = FederatedIntent::OpenFile { id: "x".into() };
        let p = plan_federation(
            "report",
            &[app, file],
            &PrivacyPolicy::default(),
            Caps::default(),
            1_797_372_330,
        );
        assert_eq!(p.flat.len(), 2, "distinct targets collapsed: {:?}", p.flat);
        assert_eq!(p.duplicates_removed, 0);
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_label_cap_and_combining_mark_query() {
        assert_eq!(sanitize_label("a b", 2).as_deref(), Some("a"));
        assert_eq!(sanitize_label("a", 0), None);
        assert_eq!(sanitize_label("ab cd", 3).as_deref(), Some("ab"));
        // A query that folds to empty must not prefix-match all.
        let cands = [
            Candidate::new(Source::Apps, "files", "Files"),
            Candidate::new(Source::Files, "notes", "Notes"),
        ];
        let p = plan_federation(
            "\u{301}",
            &cands,
            &PrivacyPolicy::default(),
            Caps::default(),
            0,
        );
        assert!(
            p.flat.iter().all(|r| r.tier != Tier::Prefix),
            "combining-mark-only query prefix-matched candidates: {:?}",
            p.flat.iter().map(|r| &r.id).collect::<Vec<_>>()
        );
        assert!(p.flat.is_empty(), "fold-empty query is browse, not a match");
    }
}

#[cfg(test)]
mod federation_bounds_tests {
    use super::*;
    use crate::search_overlay_model::{InstalledApp, RecentItem};

    #[test]
    fn federation_bounds_pre_cap_scans_and_clones() {
        // Over-long id rejected; exact-cap id accepted.
        let huge = "x".repeat(1_000_000);
        assert!(!valid_id(&huge));
        assert!(valid_id(&"x".repeat(MAX_FED_ID_CHARS)));
        assert!(!valid_id(&"x".repeat(MAX_FED_ID_CHARS + 1)));
        // sanitize_label clamps a usize::MAX cap, and megabytes
        // of stripped chars yield no label/query (bounded scan).
        let label = sanitize_label(&"y ".repeat(100_000), usize::MAX).unwrap();
        assert!(label.chars().count() <= MAX_FED_ID_CHARS);
        let hostile = "\u{200b}".repeat(1_000_000);
        assert_eq!(sanitize_label(&hostile, MAX_FED_LABEL_CHARS), None);
        let q = sanitize_query(&hostile);
        assert!(q.text.is_empty() && q.truncated);
        // A hostile settings intent link is refused pre-parse.
        assert!(!valid_intent(&FederatedIntent::OpenSetting {
            link: format!("{}settings://display", " ".repeat(1_000_000)),
        }));

        // Long dedup keys differing only past the cap do not
        // collide; the identical long key still dedups.
        let key_a = format!("{}a", "k".repeat(MAX_FED_ID_CHARS + 100));
        let key_b = format!("{}b", "k".repeat(MAX_FED_ID_CHARS + 100));
        let mut a = Candidate::new(Source::Apps, "a", "Terminal Alpha");
        a.dedup_key = Some(key_a.clone());
        let mut b = Candidate::new(Source::Apps, "b", "Terminal Beta");
        b.dedup_key = Some(key_b);
        let p = plan_federation(
            "terminal",
            &[a.clone(), b],
            &PrivacyPolicy::default(),
            Caps::default(),
            0,
        );
        assert_eq!(p.flat.len(), 2, "long dedup keys collided: {:?}", p.flat);
        assert_eq!(p.duplicates_removed, 0);
        let mut a2 = Candidate::new(Source::Apps, "a2", "Terminal Alpha Two");
        a2.dedup_key = Some(key_a);
        let p = plan_federation(
            "terminal",
            &[a, a2],
            &PrivacyPolicy::default(),
            Caps::default(),
            0,
        );
        assert_eq!(p.flat.len(), 1);
        assert_eq!(p.duplicates_removed, 1);

        // Adapter: over-long ids skipped (never truncated) for
        // every source; labels/keywords bounded; pin still set.
        let builtin = SearchCorpus::builtin();
        let (cat, mut ok_row) = builtin.settings_rows[0].clone();
        ok_row.label = "l".repeat(100_000);
        ok_row.desc = "d".repeat(100_000);
        let mut huge_row = ok_row.clone();
        huge_row.id = huge.clone();
        let corpus = SearchCorpus {
            installed_apps: vec![
                InstalledApp {
                    id: huge.clone(),
                    name: "Huge".into(),
                    keywords: String::new(),
                },
                InstalledApp {
                    id: "apps:test".into(),
                    name: "t".repeat(100_000),
                    keywords: (0..100)
                        .map(|i| format!("kw{i} {}", "k".repeat(1_000)))
                        .collect::<Vec<_>>()
                        .join(" "),
                },
            ],
            settings_rows: vec![(cat, huge_row), (cat, ok_row)],
            recents: vec![
                RecentItem {
                    id: huge.clone(),
                    title: "Huge".into(),
                    subtitle: String::new(),
                    opens: 0,
                    last_opened_unix: 0,
                },
                RecentItem {
                    id: "recent:test".into(),
                    title: "r".repeat(100_000),
                    subtitle: "s".repeat(100_000),
                    opens: 1,
                    last_opened_unix: 0,
                },
            ],
            include_suite_apps: false,
            include_actions: false,
            ..SearchCorpus::default()
        };
        let files = vec![
            FileCandidate {
                id: huge,
                title: "Huge".into(),
                ..FileCandidate::default()
            },
            FileCandidate {
                id: "file:test".into(),
                title: "f".repeat(100_000),
                subtitle: "s".repeat(100_000),
                keywords: vec!["k".repeat(100_000); 100],
                ..FileCandidate::default()
            },
        ];
        let cands = candidates_from_corpus(&corpus, &files, &["apps:test"]);
        assert_eq!(cands.len(), 4, "huge-id items not skipped: {cands:?}");
        for c in &cands {
            assert!(valid_id(&c.id), "adapter emitted invalid id");
            assert!(c.title.chars().count() <= MAX_FED_LABEL_CHARS * 4);
            assert!(c.subtitle.chars().count() <= MAX_FED_LABEL_CHARS * 4);
            assert!(c.keywords.len() <= MAX_KEYWORDS);
            assert!(c
                .keywords
                .iter()
                .all(|k| k.chars().count() <= MAX_FED_LABEL_CHARS * 4));
        }
        let app = cands.iter().find(|c| c.id == "apps:test").unwrap();
        assert!(app.pinned, "pinned lookup lost the pin");
        assert!(
            app.dedup_key
                .as_deref()
                .is_some_and(|k| k.chars().count() <= MAX_FED_LABEL_CHARS * 4 + 4),
            "dedup key folded an unbounded name"
        );
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn cand(source: Source, id: &str, subtitle: &str, intent: FederatedIntent) -> Candidate {
        let mut c = Candidate::new(source, id, "Terminal");
        c.subtitle = subtitle.into();
        c.intent = intent;
        c
    }
    fn app_intent(id: &str) -> FederatedIntent {
        FederatedIntent::LaunchApp { id: id.into() }
    }
    fn file_intent(id: &str) -> FederatedIntent {
        FederatedIntent::OpenFile { id: id.into() }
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
        // Key points at kept[0]; intent+id and
        // intent+title+subtitle point at kept[1].
        let mut a = cand(Source::Apps, "a", "one", app_intent("a"));
        a.pinned = true;
        a.dedup_key = Some("k1".into());
        let mut b = cand(Source::Files, "b", "two", file_intent("b"));
        b.pinned = true;
        let mut x = cand(Source::Settings, "b", "two", file_intent("b"));
        x.dedup_key = Some("k1".into());
        let p = plan(&[x, b, a]);
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.duplicates_removed, 1);
        assert_eq!(p.flat[0].merged_sources, [Source::Settings]);
        assert!(p.flat[1].merged_sources.is_empty());

        // Reverse: key points at kept[1]; source+id and
        // intent predicates point at kept[0]. Still kept[0].
        let mut a = cand(Source::Apps, "a", "one", app_intent("a"));
        a.pinned = true;
        a.dedup_key = Some("other".into());
        let mut b = cand(Source::Files, "b", "two", file_intent("b"));
        b.pinned = true;
        b.dedup_key = Some("k1".into());
        let mut x = cand(Source::Apps, "a", "one", app_intent("a"));
        x.dedup_key = Some("k1".into());
        let p = plan(&[x, b, a]);
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.duplicates_removed, 1);
        assert!(p.flat[0].merged_sources.is_empty());
        assert!(p.flat[1].merged_sources.is_empty());
    }

    #[test]
    fn dedup_identity_needs_corroboration_and_empty_subtitle() {
        // Same bare id and same title+subtitle across
        // sources with different intents: distinct targets.
        let p = plan(&[
            cand(Source::Files, "x", "same", file_intent("f")),
            cand(Source::Apps, "x", "same", app_intent("a")),
        ]);
        assert_eq!(ids(&p), ["x", "x"]);
        assert_eq!(p.duplicates_removed, 0);

        // Same intent and title but empty subtitle and
        // different ids/sources: no corroboration, both stay.
        let p = plan(&[
            cand(Source::Files, "f", "", app_intent("same")),
            cand(Source::Apps, "a", "", app_intent("same")),
        ]);
        assert_eq!(ids(&p), ["a", "f"]);
        assert_eq!(p.duplicates_removed, 0);

        // Same intent, title and non-empty subtitle merge
        // even with different ids and sources.
        let mut a = cand(Source::Apps, "a", "same", app_intent("same"));
        a.pinned = true;
        let p = plan(&[cand(Source::Files, "f", "same", app_intent("same")), a]);
        assert_eq!(ids(&p), ["a"]);
        assert_eq!(p.flat[0].merged_sources, [Source::Files]);
        assert_eq!(p.duplicates_removed, 1);
    }

    #[test]
    fn dedup_recent_title_both_directions_not_recent_recent() {
        // Recent kept first, canonical row merges into it.
        let mut recent = cand(
            Source::Recent,
            "r",
            "",
            FederatedIntent::OpenRecent { id: "r".into() },
        );
        recent.pinned = true;
        let p = plan(&[cand(Source::Apps, "a", "", app_intent("a")), recent]);
        assert_eq!(ids(&p), ["r"]);
        assert_eq!(p.flat[0].merged_sources, [Source::Apps]);

        // Canonical kept first, Recent merges into it.
        let mut app = cand(Source::Apps, "a", "", app_intent("a"));
        app.pinned = true;
        let p = plan(&[
            cand(
                Source::Recent,
                "r",
                "",
                FederatedIntent::OpenRecent { id: "r".into() },
            ),
            app,
        ]);
        assert_eq!(ids(&p), ["a"]);
        assert_eq!(p.flat[0].merged_sources, [Source::Recent]);

        // Two Recent rows with the same title are distinct
        // (the Recent rule needs different sources).
        let mut recent = cand(
            Source::Recent,
            "r1",
            "",
            FederatedIntent::OpenRecent { id: "r1".into() },
        );
        recent.pinned = true;
        let p = plan(&[
            cand(
                Source::Recent,
                "r2",
                "",
                FederatedIntent::OpenRecent { id: "r2".into() },
            ),
            recent,
        ]);
        assert_eq!(ids(&p), ["r1", "r2"]);
        assert_eq!(p.duplicates_removed, 0);
    }
}
