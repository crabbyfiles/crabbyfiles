//! Window rules: declarative "when a window like this appears,
//! put it there, like that" matching, in the tradition of
//! KWin window rules, sway `assign`/`for_window`, Hyprland
//! `windowrulev2` and i3 `assign`.
//!
//! A rule matches on the app identifier and/or the title with
//! exact / contains / prefix / suffix / glob patterns, and
//! contributes actions: target workspace (by name or 1-based
//! index), monitor preference, floating vs tiled, sticky,
//! always-on-top, a snap zone, an initial state, minimum
//! size, opacity, stacking layer, and whether the window
//! takes focus (and whether the user follows it to its
//! workspace) when it opens.
//!
//! Resolution is a pure planner: [`resolve_rules`] folds every
//! matching rule in priority order into one
//! [`ResolvedPlacement`] plus an explanation trace naming
//! which rule supplied each field, so a settings UI can show
//! *why* a window landed where it did. Later (higher
//! priority) rules win per-field; fields no rule sets stay
//! `None` and the caller keeps its defaults.
//!
//! Honest limits: this module only *decides*. Applying the
//! decision to a model window is [`apply_to_window`]; applying
//! it to a real compositor window still needs the EWMH /
//! Wayland / Win32 / macOS control paths documented in
//! `probe`. There is no regex engine here on purpose: glob
//! (`*`, `?`) covers the rule use-cases without a dependency,
//! and matching is linear-time, so a hostile pattern cannot
//! cause backtracking blowups. Patterns and subjects are
//! length-capped for the same reason.

use crate::model::{
    Geo, Placement, SnapZone, Window, WindowState, Wm, MAX_MONITORS, MAX_WORKSPACES,
};
use crate::placement::StackLayer;

/// Invisible-format characters (bidi controls, zero-width,
/// tag/blank spoofs): never legitimate in a rule name, pattern
/// or workspace name, and a classic display-forgery vector in
/// traces/logs. Same extended set the rest of the suite uses.
pub(crate) fn is_format_char(c: char) -> bool {
    foundation::text::is_format_char(c)
}

/// Most characters scanned for hostile text. A string
/// longer than this is treated as hostile outright: the
/// old scan stopped at the cap, so a control/format
/// character past it spoofed past the check, while
/// scanning a forged megabyte string whole is unbounded
/// work. Every legitimate name/pattern is far shorter.
const MAX_HOSTILE_SCAN_CHARS: usize = 8192;

fn has_hostile_text(s: &str) -> bool {
    let mut chars = s.chars();
    for _ in 0..MAX_HOSTILE_SCAN_CHARS {
        match chars.next() {
            Some(c) => {
                if c.is_control() || is_format_char(c) {
                    return true;
                }
            }
            None => return false,
        }
    }
    // Anything past the scan cap is hostile by length.
    chars.next().is_some()
}

/// Rule name with control/format characters removed (as
/// word separators, so stripping cannot join two words
/// into a different name), whitespace collapsed, and
/// length capped. Bounded scan.
fn clean_rule_name(name: &str) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    for c in name.chars().take(1024) {
        if c.is_control() || is_format_char(c) || c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            if chars >= MAX_RULE_NAME_CHARS {
                break;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= MAX_RULE_NAME_CHARS {
            break;
        }
        out.push(c);
        chars += 1;
    }
    out
}

/// Rule name as it may appear in matched lists / traces:
/// control/format stripped, length capped, even when the rule
/// was hand-built bypassing [`WindowRule::new`].
fn display_rule_name(name: &str) -> String {
    clean_rule_name(name)
}

/// True when `s` has more than `cap` characters, scanning
/// at most `cap + 1` of them.
fn over_char_cap(s: &str, cap: usize) -> bool {
    s.chars().take(cap + 1).count() > cap
}

/// Longest pattern a rule may carry; longer patterns are
/// refused whole (never matched) rather than truncated into
/// a different pattern.
pub const MAX_PATTERN_CHARS: usize = 256;
/// Longest app/title subject considered when matching.
pub const MAX_SUBJECT_CHARS: usize = 1024;
/// Most rules one resolution pass will consider.
pub const MAX_RULES: usize = 512;
/// Most rules (enabled and disabled together) one
/// resolve/validate pass will scan. Past this the pass
/// reports truncation instead of silently pretending the
/// unscanned tail was considered; a forged `rules` vec of
/// millions of disabled rules cannot make a pass unbounded.
pub const MAX_RULES_SCANNED: usize = 4096;
/// Longest rule name resolution will seal/apply. Longer
/// names (only reachable by hand-forging the pub field;
/// [`WindowRule::new`] caps) are refused by validation
/// and skipped by resolution, so seal hashing is bounded.
pub const MAX_RULE_NAME_CHARS: usize = 128;
/// Longest workspace target name. Model workspace names
/// are capped at 64 chars, so a longer target can never
/// name a real workspace and is refused, not truncated
/// into a prefix that might name a different one.
pub const MAX_WORKSPACE_TARGET_CHARS: usize = 64;

/// How a pattern is compared against a subject string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchKind {
    /// Whole subject equals the pattern.
    Exact,
    /// Subject contains the pattern as a substring.
    Contains,
    /// Subject starts with the pattern.
    Prefix,
    /// Subject ends with the pattern.
    Suffix,
    /// Glob: `*` matches any run (including empty), `?`
    /// matches exactly one character. No character classes,
    /// no escaping: a literal `*`/`?` cannot be matched, which
    /// is acceptable for app ids and titles.
    Glob,
}

impl MatchKind {
    pub fn label(self) -> &'static str {
        match self {
            MatchKind::Exact => "exact",
            MatchKind::Contains => "contains",
            MatchKind::Prefix => "prefix",
            MatchKind::Suffix => "suffix",
            MatchKind::Glob => "glob",
        }
    }
    pub const ALL: [MatchKind; 5] = [
        MatchKind::Exact,
        MatchKind::Contains,
        MatchKind::Prefix,
        MatchKind::Suffix,
        MatchKind::Glob,
    ];
    pub fn from_label(s: &str) -> Option<MatchKind> {
        MatchKind::ALL.iter().find(|k| k.label() == s).copied()
    }
}

/// One pattern tested against one field of a window.
#[derive(Clone, PartialEq, Eq)]
pub struct Pattern {
    pub kind: MatchKind,
    pub text: String,
    pub case_sensitive: bool,
    /// The constructor input exceeded the pattern cap and
    /// `text` is a prefix of it. A truncated Exact/Suffix
    /// pattern must never match: it would fire for a
    /// different app/title sharing the prefix.
    pub truncated: bool,
}

impl std::fmt::Debug for Pattern {
    /// Pattern text is user-authored and, in a forged
    /// record, unbounded: show shape, never the text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pattern")
            .field("kind", &self.kind)
            .field("text", &"<redacted>")
            .field("text_len", &self.text.len())
            .field("case_sensitive", &self.case_sensitive)
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl Pattern {
    pub fn new(kind: MatchKind, text: &str) -> Pattern {
        // Over-cap patterns are refused whole (empty = never
        // matches, flagged by validation), never truncated into
        // a different pattern that matches its own prefix.
        // Union: main refuses over-cap patterns whole
        // (empty text), proof8 flags the truncation so
        // Exact/Suffix can never prefix-match.
        let truncated = text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS;
        let text = if truncated {
            String::new()
        } else {
            text.to_string()
        };
        Pattern {
            kind,
            text,
            case_sensitive: false,
            truncated,
        }
    }
    pub fn exact(text: &str) -> Pattern {
        Pattern::new(MatchKind::Exact, text)
    }
    pub fn contains(text: &str) -> Pattern {
        Pattern::new(MatchKind::Contains, text)
    }
    pub fn glob(text: &str) -> Pattern {
        Pattern::new(MatchKind::Glob, text)
    }
    pub fn case_sensitive(mut self, yes: bool) -> Pattern {
        self.case_sensitive = yes;
        self
    }

    /// Test this pattern against `subject`. An empty pattern
    /// never matches (a rule with an empty pattern is a
    /// configuration error, reported by [`validate_rule`],
    /// not a match-everything wildcard; use glob `*` for
    /// that, explicitly).
    pub fn matches(&self, subject: &str) -> bool {
        // Hand-built patterns bypass `new`: over-cap or
        // control/format-bearing text never matches.
        if self.text.is_empty()
            || self.text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
            || has_hostile_text(&self.text)
        {
            return false;
        }
        // A truncated (or forged over-cap) pattern must never
        // match for ANY kind: Prefix/Contains/Glob comparing
        // only the retained prefix fire for windows the full
        // pattern would not match. Bounded count so a forged
        // megabyte pattern is refused without scanning/cloning
        // it whole. Exact/Suffix/Glob also refuse an over-cap
        // subject (a truncated subject can false-match);
        // Prefix/Contains matches inside the retained subject
        // prefix are genuinely true regardless of the tail.
        if self.truncated
            || self.text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
        {
            return false;
        }
        if matches!(
            self.kind,
            MatchKind::Exact | MatchKind::Suffix | MatchKind::Glob
        ) && subject.chars().take(MAX_SUBJECT_CHARS + 1).count() > MAX_SUBJECT_CHARS
        {
            return false;
        }
        let subject: String = subject.chars().take(MAX_SUBJECT_CHARS).collect();
        let (pat, sub) = if self.case_sensitive {
            (self.text.clone(), subject)
        } else {
            (self.text.to_lowercase(), subject.to_lowercase())
        };
        match self.kind {
            MatchKind::Exact => pat == sub,
            MatchKind::Contains => sub.contains(&pat),
            MatchKind::Prefix => sub.starts_with(&pat),
            MatchKind::Suffix => sub.ends_with(&pat),
            MatchKind::Glob => glob_match(&pat, &sub),
        }
    }
}

/// Iterative glob matcher with single-star backtracking.
/// Worst case O(pattern * subject) with both capped, and no
/// recursion, so hostile input cannot blow the stack.
pub fn glob_match(pattern: &str, subject: &str) -> bool {
    // Over-cap pattern/subject or hostile pattern: refuse
    // rather than match on a silently truncated prefix
    // (proof9 subject cap + main hostile-text check).
    if pattern.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
        || subject.chars().take(MAX_SUBJECT_CHARS + 1).count() > MAX_SUBJECT_CHARS
        || has_hostile_text(pattern)
    {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = subject.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    // Position of the last '*' seen and the subject index it
    // had consumed up to; on mismatch we let it eat one more.
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            // Let the star consume one more character.
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Which workspace a rule sends a window to.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkspaceTarget {
    /// Workspace display name (exact, case-insensitive).
    Name(String),
    /// 1-based index into the workspace list, as users count.
    Index(usize),
    /// The workspace currently shown on the target monitor.
    Current,
}

impl std::fmt::Debug for WorkspaceTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkspaceTarget::Name(_) => f.debug_tuple("Name").field(&"<redacted>").finish(),
            WorkspaceTarget::Index(n) => f.debug_tuple("Index").field(n).finish(),
            WorkspaceTarget::Current => f.write_str("Current"),
        }
    }
}

/// Which monitor a rule prefers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorTarget {
    Primary,
    /// 0-based index into the monitor list.
    Index(usize),
    /// The monitor the pointer is on (caller supplies it;
    /// unknown/stale resolves to nothing, reported as
    /// monitor_missing — never silently to primary).
    Pointer,
    /// The monitor showing the target workspace, if any.
    WorkspaceMonitor,
}

/// What a matching rule asks for. Every field is optional;
/// `None` means "this rule has no opinion", which is what
/// makes per-field merging across rules work.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleActions {
    pub workspace: Option<WorkspaceTarget>,
    pub monitor: Option<MonitorTarget>,
    /// `true` float, `false` force tiled.
    pub floating: Option<bool>,
    pub sticky: Option<bool>,
    pub always_on_top: Option<bool>,
    pub snap: Option<SnapZone>,
    pub initial_state: Option<WindowState>,
    /// Minimum size floor (logical px), merged by taking the
    /// largest floor any matching rule demands.
    pub min_w: Option<i32>,
    pub min_h: Option<i32>,
    /// Opacity per-mille, 100..=1000 after sanitising.
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
    /// Take keyboard focus when the window opens.
    pub focus_on_open: Option<bool>,
    /// Switch the user to the window's workspace on open.
    /// Only meaningful with a workspace target; implies
    /// focus in most window managers, modelled explicitly
    /// here so the trace can say which rule asked.
    pub follow_on_open: Option<bool>,
    /// Explicit starting rect (floating windows). Sanitised
    /// and clamped into the work area at apply time.
    pub rect: Option<Geo>,
}

/// One window rule.
#[derive(Clone, PartialEq)]
pub struct WindowRule {
    pub name: String,
    /// Higher wins per-field. Ties keep list order (later in
    /// the list wins, matching "last rule in the file wins"
    /// conventions).
    pub priority: i32,
    pub enabled: bool,
    /// Match on app identifier; `None` = any app.
    pub app: Option<Pattern>,
    /// Match on window title; `None` = any title.
    pub title: Option<Pattern>,
    /// When true the rule fires only for the first matching
    /// window after it is (re)armed; the caller tracks which
    /// once-rules have fired via [`RuleSet::mark_fired`].
    pub once: bool,
    pub actions: RuleActions,
}

impl std::fmt::Debug for WindowRule {
    /// The rule name is user content (display-cleaned in
    /// traces, but a forged name is neither cleaned nor
    /// bounded): redact it and let `Pattern` redact itself.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowRule")
            .field("name", &"<redacted>")
            .field("priority", &self.priority)
            .field("enabled", &self.enabled)
            .field("app", &self.app)
            .field("title", &self.title)
            .field("once", &self.once)
            .field("actions", &self.actions)
            .finish()
    }
}

impl WindowRule {
    pub fn new(name: &str) -> WindowRule {
        WindowRule {
            // Strip control/format characters at entry so a
            // rule name cannot spoof traces/logs or another
            // rule's name with invisible characters.
            name: clean_rule_name(name),
            priority: 0,
            enabled: true,
            app: None,
            title: None,
            once: false,
            actions: RuleActions::default(),
        }
    }
    pub fn app(mut self, p: Pattern) -> WindowRule {
        self.app = Some(p);
        self
    }
    pub fn title(mut self, p: Pattern) -> WindowRule {
        self.title = Some(p);
        self
    }
    pub fn priority(mut self, p: i32) -> WindowRule {
        self.priority = p;
        self
    }
    pub fn once(mut self, yes: bool) -> WindowRule {
        self.once = yes;
        self
    }
    pub fn actions(mut self, a: RuleActions) -> WindowRule {
        self.actions = a;
        self
    }

    /// Both present patterns must match (AND semantics, like
    /// KWin/sway). A rule with no patterns matches everything;
    /// that is allowed but flagged by validation.
    pub fn matches(&self, app: &str, title: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(p) = &self.app {
            if !p.matches(app) {
                return false;
            }
        }
        if let Some(p) = &self.title {
            if !p.matches(title) {
                return false;
            }
        }
        true
    }
}

/// A problem found in a rule, for a settings UI to surface.
/// Identifier-free: messages name fields, never user data
/// beyond the rule's own name (which the user wrote).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub rule_index: usize,
    pub message: String,
}

/// Validate one rule; returns every problem found (empty =
/// clean). Validation never mutates the rule.
pub fn validate_rule(index: usize, rule: &WindowRule) -> Vec<RuleDiagnostic> {
    let mut out = Vec::new();
    let mut push = |m: &str| {
        out.push(RuleDiagnostic {
            rule_index: index,
            message: m.to_string(),
        })
    };
    // Every check is bounded: a forged megabyte name or
    // workspace target must not be trimmed/scanned whole.
    if clean_rule_name(&rule.name).is_empty() {
        push("rule has no name");
    }
    if over_char_cap(&rule.name, MAX_RULE_NAME_CHARS) {
        push("rule name exceeds the length cap and will not resolve");
    }
    if has_hostile_text(&rule.name) {
        push("rule name contains control or invisible-format characters");
    }
    if rule.app.is_none() && rule.title.is_none() {
        push("rule matches every window (no app or title pattern)");
    }
    for (field, pat) in [("app", &rule.app), ("title", &rule.title)] {
        if let Some(p) = pat {
            if p.text.is_empty() {
                push(match field {
                    "app" => "app pattern is empty and will never match",
                    _ => "title pattern is empty and will never match",
                });
            }
            if p.text.len() <= 4096
                && p.kind != MatchKind::Glob
                && (p.text.contains('*') || p.text.contains('?'))
            {
                push("pattern contains glob characters but kind is not glob");
            }
            if has_hostile_text(&p.text) {
                push(
                    "pattern contains control or invisible-format characters and will never match",
                );
            }
            if over_char_cap(&p.text, MAX_PATTERN_CHARS) {
                push("pattern exceeds the length cap and will never match");
            }
        }
    }
    let a = &rule.actions;
    if let Some(WorkspaceTarget::Index(0)) = a.workspace {
        push("workspace index is 1-based; 0 is invalid");
    }
    if let Some(WorkspaceTarget::Name(n)) = &a.workspace {
        if n.chars()
            .take(MAX_HOSTILE_SCAN_CHARS + 1)
            .all(char::is_whitespace)
        {
            push("workspace name is empty");
        } else if n.chars().next().is_some_and(char::is_whitespace)
            || n.chars().next_back().is_some_and(char::is_whitespace)
        {
            push("workspace name has surrounding whitespace");
        }
        if over_char_cap(n, MAX_WORKSPACE_TARGET_CHARS) {
            push("workspace name exceeds the length cap and will not resolve");
        }
        if has_hostile_text(n) {
            push("workspace name contains control or invisible-format characters");
        }
    }
    if let Some(o) = a.opacity_milli {
        if !(100..=1000).contains(&o) {
            push("opacity per-mille outside 100..=1000 will be clamped");
        }
    }
    if a.min_w.is_some_and(|v| !(1..=16384).contains(&v))
        || a.min_h.is_some_and(|v| !(1..=16384).contains(&v))
    {
        push("minimum size outside 1..=16384 will be clamped");
    }
    if a.snap.is_some() && a.floating == Some(true) {
        push("snap zone and floating conflict; snap wins at apply time");
    }
    if a.follow_on_open == Some(true) && a.workspace.is_none() {
        push("follow_on_open without a workspace target has no effect");
    }
    if a.initial_state == Some(WindowState::Minimized) && a.focus_on_open == Some(true) {
        push("window cannot both start minimized and take focus");
    }
    out
}

/// Length caps every string seal hashing touches. A rule
/// past any cap is refused by [`validate_rule`] and
/// skipped by resolution, so hashing a matched rule is
/// always over bounded strings.
fn rule_within_length_caps(rule: &WindowRule) -> bool {
    !over_char_cap(&rule.name, MAX_RULE_NAME_CHARS)
        && [&rule.app, &rule.title]
            .into_iter()
            .flatten()
            .all(|p| !over_char_cap(&p.text, MAX_PATTERN_CHARS))
        && match &rule.actions.workspace {
            Some(WorkspaceTarget::Name(n)) => !over_char_cap(n, MAX_WORKSPACE_TARGET_CHARS),
            _ => true,
        }
}

/// The merged decision for one new window, plus the trace.
#[derive(Clone, Default, PartialEq)]
pub struct ResolvedPlacement {
    pub workspace: Option<WorkspaceTarget>,
    pub monitor: Option<MonitorTarget>,
    pub floating: Option<bool>,
    pub sticky: Option<bool>,
    pub always_on_top: Option<bool>,
    pub snap: Option<SnapZone>,
    pub initial_state: Option<WindowState>,
    pub min_w: Option<i32>,
    pub min_h: Option<i32>,
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
    pub focus_on_open: Option<bool>,
    pub follow_on_open: Option<bool>,
    pub rect: Option<Geo>,
    /// Names of rules that matched, in application order.
    pub matched_rules: Vec<String>,
    /// Indices (into `RuleSet::rules`) of matched rules, same
    /// order: the unambiguous identity `mark_fired` uses, since
    /// distinct rules may share a name.
    pub matched_indices: Vec<usize>,
    /// Human-readable per-field provenance, e.g.
    /// "workspace <- rule 'Chat to 3'".
    pub trace: Vec<String>,
    /// True when resolution did not consider every rule:
    /// the scan hit [`MAX_RULES_SCANNED`] total rules or
    /// [`MAX_RULES`] enabled rules, so a rule past the cap
    /// may also have matched. Reported, never silent.
    pub truncated: bool,
    /// Seal set only by [`RuleSet::resolve`] over the matched
    /// indices/names (proof13): a hand-forged placement must
    /// not consume once-rules via [`RuleSet::mark_fired`].
    /// Private, so exhaustive literals outside this module no
    /// longer compile; `..Default::default()` in-module and
    /// field mutation still work, but tampering with the
    /// matched set breaks the seal.
    seal: u64,
    /// Seal over the resolved fields alone, set only by
    /// [`RuleSet::resolve`]: [`apply_to_window`] has no
    /// rule set to verify `seal` against, so it verifies
    /// this instead and refuses a hand-forged or tampered
    /// placement. (Full set identity is verified by
    /// [`RuleSet::apply_to_window`] / `mark_fired`.)
    action_seal: u64,
    /// Fingerprint of the (app, title) subject this
    /// placement was resolved for (wm5): applying a
    /// resolution minted for one window to another is
    /// refused whole, and once-rules are not consumed by
    /// a mismatched apply. 0 = unbound (empty/default);
    /// `SEAL_REFUSED` = subject over the fingerprint cap.
    subject: u64,
}

impl std::fmt::Debug for ResolvedPlacement {
    /// Never print the private seals, the subject
    /// fingerprint, matched rule names or the trace: the
    /// derived impl leaked all of them (including fields
    /// that are private precisely so they cannot be copied
    /// into a forged placement) into any stray log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedPlacement")
            .field("workspace", &self.workspace)
            .field("monitor", &self.monitor)
            .field("floating", &self.floating)
            .field("sticky", &self.sticky)
            .field("always_on_top", &self.always_on_top)
            .field("snap", &self.snap)
            .field("initial_state", &self.initial_state)
            .field("min_w", &self.min_w)
            .field("min_h", &self.min_h)
            .field("opacity_milli", &self.opacity_milli)
            .field("layer", &self.layer)
            .field("focus_on_open", &self.focus_on_open)
            .field("follow_on_open", &self.follow_on_open)
            .field("rect", &self.rect)
            .field("matched_rules", &self.matched_rules.len())
            .field("matched_indices", &self.matched_indices)
            .field("trace", &self.trace.len())
            .field("truncated", &self.truncated)
            .field("seal", &"<redacted>")
            .field("action_seal", &"<redacted>")
            .field("subject", &"<redacted>")
            .finish()
    }
}

/// Bounded fingerprint of a resolve subject. Over-cap
/// subjects are refused rather than hashed whole or
/// truncated into a prefix another window could share.
fn subject_fingerprint(app: &str, title: &str) -> u64 {
    const MAX_SUBJECT_BYTES: usize = 16_384;
    if app.len() > MAX_SUBJECT_BYTES || title.len() > MAX_SUBJECT_BYTES {
        return SEAL_REFUSED;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&app.len().to_le_bytes());
    mix(app.as_bytes());
    mix(&[0xff]);
    mix(&title.len().to_le_bytes());
    mix(title.as_bytes());
    if hash == 0 || hash == SEAL_REFUSED {
        1
    } else {
        hash
    }
}

/// Seal value for a placement whose strings exceed the
/// length caps seal hashing is bounded by. Never a valid
/// seal: verification refuses it explicitly, so hashing
/// a forged megabyte name/trace is never attempted.
const SEAL_REFUSED: u64 = u64::MAX;

/// True when every string in `resolved` is within the
/// caps seal hashing assumes (byte-length checks only,
/// so the check itself is O(1) per string).
fn resolved_within_length_caps(resolved: &ResolvedPlacement) -> bool {
    resolved.matched_indices.len() <= MAX_RULES
        && resolved.matched_rules.len() <= MAX_RULES
        && resolved
            .matched_rules
            .iter()
            .all(|n| n.len() <= MAX_RULE_NAME_CHARS * 4)
        && resolved.trace.len() <= MAX_RULES * 16
        && resolved.trace.iter().all(|l| l.len() <= 1024)
        && match &resolved.workspace {
            Some(WorkspaceTarget::Name(n)) => n.len() <= MAX_WORKSPACE_TARGET_CHARS * 4,
            _ => true,
        }
}

/// FNV-1a over the set identity, matched indices/names, and
/// every resolved action field + trace (proof14: tampering
/// with actions after resolve, or presenting the resolution
/// to a different RuleSet with same name/index, still
/// consumed once-rules). 0 is the unsealed value.
fn resolution_seal(set_id: u64, rules: &[WindowRule], resolved: &ResolvedPlacement) -> u64 {
    if !resolved_within_length_caps(resolved) {
        return SEAL_REFUSED;
    }
    if resolved.matched_indices.is_empty() && resolved.matched_rules.is_empty() {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&set_id.to_le_bytes());
    // Bind both lengths: zip alone would ignore an appended
    // index (or name) past the shorter vec, leaving the seal
    // intact over a matched set resolve never produced.
    mix(&resolved.matched_indices.len().to_le_bytes());
    mix(&resolved.matched_rules.len().to_le_bytes());
    for (index, name) in resolved.matched_indices.iter().zip(&resolved.matched_rules) {
        mix(&index.to_le_bytes());
        mix(name.as_bytes());
        mix(&[0xff]);
        // Bind the matched rule's contents (proof21): swapping
        // or reordering `rules` (pub) between resolve and
        // mark_fired must not transfer once-consumption to a
        // rule that never matched. Debug covers every field.
        // Hash every field incrementally: the previous
        // bounded branch (overlong name/pattern) omitted
        // once/priority/enabled/actions/kind/case and field
        // tails, so flipping `once` after resolve still
        // verified; Debug-formatting allocated huge forged
        // strings whole. Byte-wise mixing allocates nothing.
        match rules.get(*index) {
            Some(rule) if !rule_within_length_caps(rule) => return SEAL_REFUSED,
            Some(rule) => {
                mix(&rule.name.len().to_le_bytes());
                mix(rule.name.as_bytes());
                mix(&rule.priority.to_le_bytes());
                mix(&[u8::from(rule.enabled), u8::from(rule.once)]);
                for pat in [&rule.app, &rule.title] {
                    match pat {
                        Some(pat) => {
                            mix(format!("{:?}", pat.kind).as_bytes());
                            mix(&pat.text.len().to_le_bytes());
                            mix(pat.text.as_bytes());
                            mix(&[u8::from(pat.case_sensitive), u8::from(pat.truncated)]);
                        }
                        None => mix(&[0xfb]),
                    }
                }
                let a = &rule.actions;
                match &a.workspace {
                    Some(WorkspaceTarget::Name(n)) => {
                        mix(&[1]);
                        mix(&n.len().to_le_bytes());
                        mix(n.as_bytes());
                    }
                    other => mix(format!("{other:?}").as_bytes()),
                }
                mix(format!(
                    "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
                    a.monitor,
                    a.floating,
                    a.sticky,
                    a.always_on_top,
                    a.snap,
                    a.initial_state,
                    a.min_w,
                    a.min_h,
                    a.opacity_milli,
                    a.layer,
                    a.focus_on_open,
                    a.follow_on_open,
                    a.rect
                )
                .as_bytes());
            }
            None => mix(&[0xfd]),
        }
        mix(&[0xfc]);
    }
    // Debug form covers every action field deterministically.
    match &resolved.workspace {
        Some(WorkspaceTarget::Name(n)) => {
            mix(&[1]);
            mix(&n.len().to_le_bytes());
            mix(n.as_bytes());
        }
        other => mix(format!("{other:?}").as_bytes()),
    }
    let actions = format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        resolved.monitor,
        resolved.floating,
        resolved.sticky,
        resolved.always_on_top,
        resolved.snap,
        resolved.initial_state,
        resolved.min_w,
        resolved.min_h,
        resolved.opacity_milli,
        resolved.layer,
        resolved.focus_on_open,
        resolved.follow_on_open,
        resolved.rect,
    );
    mix(actions.as_bytes());
    for line in &resolved.trace {
        mix(line.as_bytes());
        mix(&[0xfe]);
    }
    mix(&[u8::from(resolved.truncated)]);
    mix(&resolved.subject.to_le_bytes());
    if hash == 0 || hash == SEAL_REFUSED {
        1
    } else {
        hash
    }
}

/// FNV-1a over the resolved fields, matched set, trace
/// and truncation flag — everything `apply_to_window`
/// acts on. Bounded by the same length caps as
/// [`resolution_seal`]; over-cap input is refused, not
/// hashed whole.
fn action_seal(resolved: &ResolvedPlacement) -> u64 {
    if !resolved_within_length_caps(resolved) {
        return SEAL_REFUSED;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&resolved.matched_indices.len().to_le_bytes());
    mix(&resolved.matched_rules.len().to_le_bytes());
    for (index, name) in resolved.matched_indices.iter().zip(&resolved.matched_rules) {
        mix(&index.to_le_bytes());
        mix(name.as_bytes());
        mix(&[0xff]);
    }
    match &resolved.workspace {
        Some(WorkspaceTarget::Name(n)) => {
            mix(&[1]);
            mix(&n.len().to_le_bytes());
            mix(n.as_bytes());
        }
        other => mix(format!("{other:?}").as_bytes()),
    }
    mix(format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        resolved.monitor,
        resolved.floating,
        resolved.sticky,
        resolved.always_on_top,
        resolved.snap,
        resolved.initial_state,
        resolved.min_w,
        resolved.min_h,
        resolved.opacity_milli,
        resolved.layer,
        resolved.focus_on_open,
        resolved.follow_on_open,
        resolved.rect,
    )
    .as_bytes());
    for line in &resolved.trace {
        mix(line.as_bytes());
        mix(&[0xfe]);
    }
    mix(&[u8::from(resolved.truncated)]);
    mix(&resolved.subject.to_le_bytes());
    if hash == 0 || hash == SEAL_REFUSED {
        1
    } else {
        hash
    }
}

fn next_set_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl ResolvedPlacement {
    /// True when no rule matched (caller uses plain defaults).
    pub fn is_empty(&self) -> bool {
        self.matched_rules.is_empty()
    }
}

/// A set of rules plus once-rule firing state.
#[derive(Clone)]
pub struct RuleSet {
    pub rules: Vec<WindowRule>,
    fired_once: Vec<String>,
    fired_once_idx: Vec<usize>,
    /// Identity bound into resolution seals (proof14).
    /// Clones share identity; independently built sets differ.
    set_id: u64,
    /// Rules dropped by the `new` caps (wm5): surfaced by
    /// `resolve` (truncated) and `validate_all`, never
    /// silent. Forged pub-vec growth is caught by the
    /// scan caps in those methods instead.
    dropped_rules: usize,
}

impl std::fmt::Debug for RuleSet {
    /// Counts only: the derived impl printed every rule
    /// and the private `set_id` bound into resolution seals.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("rules", &self.rules.len())
            .field("fired_once", &self.fired_once.len())
            .field("set_id", &"<redacted>")
            .field("dropped_rules", &self.dropped_rules)
            .finish_non_exhaustive()
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        RuleSet {
            rules: Vec::new(),
            fired_once: Vec::new(),
            fired_once_idx: Vec::new(),
            set_id: next_set_id(),
            dropped_rules: 0,
        }
    }
}

impl RuleSet {
    pub fn new(rules: Vec<WindowRule>) -> RuleSet {
        // Cap enabled and disabled separately (proof19):
        // truncating the raw list let disabled junk crowd
        // out an enabled rule past the cap.
        let (mut enabled, mut disabled) = (0usize, 0usize);
        let mut dropped_rules = 0usize;
        let rules: Vec<WindowRule> = rules
            .into_iter()
            .filter(|r| {
                let count = if r.enabled {
                    &mut enabled
                } else {
                    &mut disabled
                };
                *count += 1;
                if *count > MAX_RULES {
                    dropped_rules += 1;
                    false
                } else {
                    true
                }
            })
            .collect();
        RuleSet {
            rules,
            fired_once: Vec::new(),
            fired_once_idx: Vec::new(),
            set_id: next_set_id(),
            dropped_rules,
        }
    }

    pub fn validate_all(&self) -> Vec<RuleDiagnostic> {
        // `rules` is pub: a forged oversized vec must not
        // make validation unbounded. Scan at most
        // MAX_RULES_SCANNED rules in total (enabled and
        // disabled together); within the scan, cap enabled
        // and disabled separately so disabled junk cannot
        // crowd an enabled rule out of validation while
        // `resolve` still uses it. Anything not validated
        // is reported as a truncation diagnostic, never
        // silently passed over.
        let (mut enabled, mut disabled) = (0usize, 0usize);
        let mut first_omitted: Option<usize> = None;
        let mut selected: Vec<usize> = Vec::new();
        for (i, r) in self.rules.iter().enumerate().take(MAX_RULES_SCANNED) {
            let count = if r.enabled {
                &mut enabled
            } else {
                &mut disabled
            };
            *count += 1;
            if *count <= MAX_RULES {
                selected.push(i);
            } else if first_omitted.is_none() {
                first_omitted = Some(i);
            }
        }
        if self.rules.len() > MAX_RULES_SCANNED && first_omitted.is_none() {
            first_omitted = Some(MAX_RULES_SCANNED);
        }
        let mut out: Vec<RuleDiagnostic> = selected
            .iter()
            .flat_map(|&i| validate_rule(i, &self.rules[i]))
            .collect();
        if self.dropped_rules > 0 {
            out.push(RuleDiagnostic {
                rule_index: self.rules.len(),
                message: format!(
                    "{} rule(s) were dropped at construction past the {MAX_RULES} enabled / {MAX_RULES} disabled caps and never fire",
                    self.dropped_rules
                ),
            });
        }
        if let Some(i) = first_omitted {
            out.push(RuleDiagnostic {
                rule_index: i,
                message: format!(
                    "rule list truncated: scanned at most {MAX_RULES_SCANNED} rules, validated at most {MAX_RULES} enabled and {MAX_RULES} disabled; rules from index {i} were not validated"
                ),
            });
        }
        // Duplicate once-rule names are ambiguous in the UI and
        // in name-based reporting; flag every later duplicate.
        // Indexed with a set: the pairwise scan was quadratic,
        // and over-cap names (already flagged above) are not
        // hashed whole.
        let mut seen_once: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for &i in &selected {
            let r = &self.rules[i];
            if r.once
                && r.name.len() <= MAX_RULE_NAME_CHARS * 4
                && !seen_once.insert(r.name.as_str())
            {
                out.push(RuleDiagnostic {
                    rule_index: i,
                    message: "duplicate once-rule name; rename so firing state is unambiguous"
                        .to_string(),
                });
            }
        }
        out
    }

    /// Resolve rules for a window that is about to open.
    /// Once-rules that already fired are skipped. This does
    /// not mark anything fired; call [`RuleSet::mark_fired`]
    /// with the result after actually placing the window, so
    /// a preview resolution cannot consume a once-rule.
    pub fn resolve(&self, app: &str, title: &str) -> ResolvedPlacement {
        // Scan at most MAX_RULES_SCANNED rules in total
        // (disabled included: millions of disabled rules
        // before an enabled one must not make resolution
        // unbounded) and consider at most MAX_RULES enabled
        // rules, even when the pub vec was forged past the
        // caps. Either cap sets `truncated` on the result.
        // Rules past the length caps are skipped whole
        // (validation flags them), keeping seal hashing
        // over bounded strings.
        let fired: std::collections::HashSet<usize> = self.fired_once_idx.iter().copied().collect();
        let mut truncated = self.rules.len() > MAX_RULES_SCANNED || self.dropped_rules > 0;
        let mut considered = 0usize;
        let mut matching: Vec<(usize, &WindowRule)> = Vec::new();
        for (i, r) in self.rules.iter().enumerate().take(MAX_RULES_SCANNED) {
            if !r.enabled {
                continue;
            }
            considered += 1;
            if considered > MAX_RULES {
                truncated = true;
                break;
            }
            if rule_within_length_caps(r)
                && r.matches(app, title)
                && !(r.once && fired.contains(&i))
            {
                matching.push((i, r));
            }
        }
        // Stable sort by priority: equal priorities keep list
        // order, and later application wins per-field.
        matching.sort_by_key(|(_, r)| r.priority);
        let mut out = ResolvedPlacement {
            truncated,
            subject: subject_fingerprint(app, title),
            ..Default::default()
        };
        if truncated {
            out.trace.push(format!(
                "rules truncated: scanned at most {MAX_RULES_SCANNED} rules, considered at most {MAX_RULES} enabled"
            ));
        }
        for (i, rule) in matching {
            out.matched_rules.push(display_rule_name(&rule.name));
            out.matched_indices.push(i);
            merge_rule(&mut out, rule);
        }
        out.seal = resolution_seal(self.set_id, &self.rules, &out);
        out.action_seal = action_seal(&out);
        out
    }

    /// Record that the once-rules in a resolution have fired.
    pub fn mark_fired(&mut self, resolved: &ResolvedPlacement) {
        // Only a placement `resolve` actually produced (seal
        // intact over its matched set) may consume once-rules;
        // a forged or tampered one is ignored (proof13).
        // SEAL_REFUSED (over-cap strings) never verifies.
        if resolved.seal == SEAL_REFUSED
            || resolved.seal != resolution_seal(self.set_id, &self.rules, resolved)
        {
            return;
        }
        if !resolved.matched_indices.is_empty() {
            // Identity by index: distinct once-rules sharing a
            // name fire independently.
            for &i in &resolved.matched_indices {
                if let Some(rule) = self.rules.get(i) {
                    if rule.once && !self.fired_once_idx.contains(&i) {
                        self.fired_once_idx.push(i);
                        let name = display_rule_name(&rule.name);
                        if !self.fired_once.contains(&name) {
                            self.fired_once.push(name);
                        }
                    }
                }
            }
            return;
        }
        // Hand-built resolution without indices: name fallback.
        // (Seal verification above means this only runs for
        // a resolution `resolve` produced, or an empty one.)
        for name in &resolved.matched_rules {
            if self.rules.iter().any(|r| &r.name == name && r.once)
                && !self.fired_once.contains(name)
            {
                self.fired_once.push(name.clone());
            }
        }
    }

    /// Apply a resolution this set produced, verifying the
    /// full seal (set identity + matched rule contents)
    /// before mutating the window. A forged, tampered or
    /// cross-set resolution is refused whole
    /// (`ApplyReport::refused`). Prefer this over the free
    /// [`apply_to_window`], which can only verify the
    /// action seal.
    pub fn apply_to_window(
        &self,
        wm: &mut Wm,
        window_id: u64,
        resolved: &ResolvedPlacement,
        pointer_monitor: Option<u64>,
    ) -> ApplyReport {
        if resolved.seal == SEAL_REFUSED
            || resolved.seal != resolution_seal(self.set_id, &self.rules, resolved)
        {
            return ApplyReport {
                refused: true,
                ..Default::default()
            };
        }
        apply_to_window(wm, window_id, resolved, pointer_monitor)
    }

    /// Re-arm every once-rule (e.g. at session start).
    pub fn rearm_once(&mut self) {
        self.fired_once.clear();
        self.fired_once_idx.clear();
    }

    pub fn fired_once(&self) -> &[String] {
        &self.fired_once
    }
}

fn merge_rule(out: &mut ResolvedPlacement, rule: &WindowRule) {
    let a = &rule.actions;
    macro_rules! take {
        ($field:ident) => {
            if let Some(v) = &a.$field {
                out.$field = Some(v.clone());
                out.trace.push(format!(
                    "{} <- rule '{}'",
                    stringify!($field),
                    display_rule_name(&rule.name)
                ));
            }
        };
    }
    // Workspace target names are capped, never truncated:
    // an over-cap name is refused (trace says so) rather
    // than shortened into a prefix naming another
    // workspace. Resolution already skips such rules;
    // this is defence in depth for direct merges.
    match &a.workspace {
        Some(WorkspaceTarget::Name(n)) if over_char_cap(n, MAX_WORKSPACE_TARGET_CHARS) => {
            out.trace.push(format!(
                "workspace refused (name over cap) <- rule '{}'",
                display_rule_name(&rule.name)
            ));
        }
        Some(v) => {
            out.workspace = Some(v.clone());
            out.trace.push(format!(
                "workspace <- rule '{}'",
                display_rule_name(&rule.name)
            ));
        }
        None => {}
    }
    take!(monitor);
    take!(floating);
    take!(sticky);
    take!(always_on_top);
    take!(snap);
    take!(initial_state);
    take!(layer);
    take!(focus_on_open);
    take!(follow_on_open);
    take!(rect);
    // Minimum sizes merge by maximum floor, not last-wins:
    // a rule demanding at least 800px wide is a constraint,
    // and a later rule asking 400 must not silently shrink it.
    if let Some(v) = a.min_w {
        let v = v.clamp(1, 16384);
        if out.min_w.is_none_or(|cur| v > cur) {
            out.min_w = Some(v);
            out.trace
                .push(format!("min_w <- rule '{}'", display_rule_name(&rule.name)));
        }
    }
    if let Some(v) = a.min_h {
        let v = v.clamp(1, 16384);
        if out.min_h.is_none_or(|cur| v > cur) {
            out.min_h = Some(v);
            out.trace
                .push(format!("min_h <- rule '{}'", display_rule_name(&rule.name)));
        }
    }
    if let Some(v) = a.opacity_milli {
        out.opacity_milli = Some(v.clamp(100, 1000));
        out.trace.push(format!(
            "opacity_milli <- rule '{}'",
            display_rule_name(&rule.name)
        ));
    }
}

/// Resolve a workspace target against the live model.
/// Returns `None` when the named/indexed workspace does not
/// exist (caller keeps the current workspace and should
/// surface the miss, not invent a workspace silently).
fn unique_ws(wm: &Wm, id: u64) -> Option<u64> {
    // chief1141: over-cap forged collections resolve to
    // nothing instead of being scanned whole (the take(2)
    // filter still walks every record when fewer than two
    // match, and a duplicate past the cap is invisible to
    // the capped name search, so it is ambiguous anyway).
    if wm.workspaces.len() > MAX_WORKSPACES {
        return None;
    }
    (wm.workspaces.iter().filter(|w| w.id == id).take(2).count() == 1).then_some(id)
}
fn unique_mon(wm: &Wm, id: u64) -> Option<u64> {
    if wm.monitors.len() > MAX_MONITORS {
        return None;
    }
    (wm.monitors.iter().filter(|m| m.id == id).take(2).count() == 1).then_some(id)
}
pub fn resolve_workspace(wm: &Wm, target: &WorkspaceTarget, monitor: u64) -> Option<u64> {
    if wm.workspaces.len() > MAX_WORKSPACES || wm.monitors.len() > MAX_MONITORS {
        return None;
    }
    match target {
        WorkspaceTarget::Name(name) => {
            // Exact name, case-insensitive as documented on
            // WorkspaceTarget::Name; no trimming. Duplicate
            // names (forged model; creation refuses them)
            // are ambiguous and resolve to nothing. Bounded:
            // an over-cap target never matches, and a
            // workspace name too long to equal it is skipped
            // without a whole-string comparison.
            // A hostile, empty or padded target name never
            // resolves — not even against a forged workspace
            // carrying that exact invisible/padded name,
            // which would be a display-spoofed wrong target.
            // (Validation flags these; direct callers of
            // this resolver get the same refusal.)
            if over_char_cap(name, MAX_WORKSPACE_TARGET_CHARS)
                || has_hostile_text(name)
                || name.trim() != name.as_str()
                || name.is_empty()
            {
                return None;
            }
            let mut hit: Option<u64> = None;
            for w in wm.workspaces.iter().take(MAX_WORKSPACES) {
                if w.name.len() > MAX_WORKSPACE_TARGET_CHARS * 4 {
                    continue;
                }
                let equal = w
                    .name
                    .chars()
                    .flat_map(char::to_lowercase)
                    .eq(name.chars().flat_map(char::to_lowercase));
                if equal {
                    if hit.is_some() {
                        return None;
                    }
                    hit = Some(w.id);
                }
            }
            hit.and_then(|id| unique_ws(wm, id))
        }
        WorkspaceTarget::Index(n) => {
            // Past the workspace cap there is no workspace
            // to resolve to, forged list or not.
            if *n == 0 || *n > MAX_WORKSPACES {
                None
            } else {
                wm.workspaces
                    .get(n - 1)
                    .map(|w| w.id)
                    .and_then(|id| unique_ws(wm, id))
            }
        }
        WorkspaceTarget::Current => unique_mon(wm, monitor)
            .and_then(|_| wm.monitor(monitor))
            .map(|m| m.workspace)
            .filter(|ws| wm.workspace(*ws).is_some())
            .and_then(|id| unique_ws(wm, id)),
    }
}

/// Resolve a monitor target. `pointer_monitor` is the monitor
/// under the pointer if the caller knows it.
pub fn resolve_monitor(
    wm: &Wm,
    target: MonitorTarget,
    pointer_monitor: Option<u64>,
    workspace: Option<u64>,
) -> Option<u64> {
    // chief1141: see unique_ws — over-cap forged
    // collections are ambiguous and unscanned.
    if wm.monitors.len() > MAX_MONITORS || wm.workspaces.len() > MAX_WORKSPACES {
        return None;
    }
    match target {
        MonitorTarget::Primary => {
            // Two monitors flagged primary (forged model)
            // is ambiguous: picking the first sends the
            // window to a display nobody designated.
            if wm.monitors.iter().filter(|m| m.primary).take(2).count() > 1 {
                return None;
            }
            wm.primary_monitor()
                .map(|m| m.id)
                .and_then(|id| unique_mon(wm, id))
        }
        MonitorTarget::Index(n) => {
            if n >= MAX_MONITORS {
                return None;
            }
            wm.monitors
                .get(n)
                .map(|m| m.id)
                .and_then(|id| unique_mon(wm, id))
        }
        // Pointer/WorkspaceMonitor name a specific monitor:
        // when it is unknown or absent the target is
        // missing, not the primary monitor (applying to
        // primary would move the window to the wrong
        // display while reporting success).
        MonitorTarget::Pointer => pointer_monitor
            .filter(|id| wm.monitor(*id).is_some())
            .and_then(|id| unique_mon(wm, id)),
        MonitorTarget::WorkspaceMonitor => workspace
            .and_then(|ws| unique_ws(wm, ws))
            .and_then(|ws| {
                let mut hits = wm.monitors.iter().filter(|m| m.workspace == ws);
                match (hits.next(), hits.next()) {
                    (Some(m), None) => Some(m.id),
                    _ => None,
                }
            })
            .and_then(|id| unique_mon(wm, id)),
    }
}

/// What applying a resolution actually changed, for logging
/// and for the caller to act on focus/follow requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub workspace: Option<u64>,
    pub monitor: Option<u64>,
    pub workspace_missing: bool,
    pub monitor_missing: bool,
    pub want_focus: bool,
    pub want_follow: bool,
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
    /// The placement was refused whole before any
    /// mutation: forged/tampered seal, a missing window,
    /// or a snap/state combination that cannot apply.
    /// Nothing changed.
    pub refused: bool,
    /// A snap was requested but the model refused it
    /// (the rest of the placement may still have applied;
    /// focus/follow wants are dropped in that case).
    pub snap_failed: bool,
    /// An initial state was requested but the model
    /// refused the transition.
    pub state_failed: bool,
    /// Resolution did not consider every rule (scan/cap
    /// truncation, including rules dropped at
    /// construction): the apply is partial knowledge and
    /// once-rule consumption should be weighed as such.
    pub truncated: bool,
}

/// Apply a resolved placement to a model window. Workspace /
/// monitor moves go through the model's own methods so
/// retile and MRU invariants hold. Snap beats floating (see
/// validation). Focus/follow are *reported*, not performed:
/// only the caller knows whether stealing focus is right
/// right now (see `placement::focus_decision`).
///
/// The placement's action seal is verified first: a
/// hand-forged or tampered placement is refused whole
/// (`ApplyReport::refused`). Obtain placements from
/// [`RuleSet::resolve`], and prefer
/// [`RuleSet::apply_to_window`] where the set is at hand.
pub fn apply_to_window(
    wm: &mut Wm,
    window_id: u64,
    resolved: &ResolvedPlacement,
    pointer_monitor: Option<u64>,
) -> ApplyReport {
    // Verify the action seal like mark_fired verifies the
    // set seal: a hand-forged or tampered placement is
    // refused whole, before any mutation. A completely
    // empty placement (no actions, no matches, no trace)
    // is a no-op and needs no seal. Prefer
    // RuleSet::apply_to_window, which also verifies set
    // identity and matched rule contents.
    let noop = resolved.matched_rules.is_empty()
        && resolved.matched_indices.is_empty()
        && resolved.trace.is_empty()
        && !resolved.truncated
        && resolved.workspace.is_none()
        && resolved.monitor.is_none()
        && resolved.floating.is_none()
        && resolved.sticky.is_none()
        && resolved.always_on_top.is_none()
        && resolved.snap.is_none()
        && resolved.initial_state.is_none()
        && resolved.min_w.is_none()
        && resolved.min_h.is_none()
        && resolved.opacity_milli.is_none()
        && resolved.layer.is_none()
        && resolved.focus_on_open.is_none()
        && resolved.follow_on_open.is_none()
        && resolved.rect.is_none();
    if !noop
        && (resolved.action_seal == SEAL_REFUSED || resolved.action_seal != action_seal(resolved))
    {
        return ApplyReport {
            refused: true,
            ..Default::default()
        };
    }
    let mut report = ApplyReport {
        truncated: resolved.truncated,
        want_focus: resolved.focus_on_open.unwrap_or(false),
        want_follow: resolved.follow_on_open.unwrap_or(false),
        // Forged pub fields clamp like merge_rule (proof22):
        // an unsealed resolution must not report opacity
        // beyond the representable milli range.
        opacity_milli: resolved.opacity_milli.map(|v| v.clamp(100, 1000)),
        layer: resolved.layer,
        ..Default::default()
    };
    // wm6: duplicated window id refuses whole, no partial apply.
    if wm
        .windows
        .iter()
        .filter(|w| w.id == window_id)
        .take(2)
        .count()
        > 1
    {
        return ApplyReport {
            refused: true,
            ..Default::default()
        };
    }
    let Some(window) = wm.window(window_id) else {
        // Missing window: refused whole, not a silent
        // success-shaped no-op. No focus/follow wants.
        return ApplyReport {
            refused: true,
            ..Default::default()
        };
    };
    // Subject binding (wm5): a placement resolved for a
    // different (app, title) — or an over-cap subject —
    // is refused whole before any mutation. A completely
    // empty placement (subject 0, noop above) stays a
    // no-op for any window.
    if !noop
        && (resolved.subject == SEAL_REFUSED
            || resolved.subject != subject_fingerprint(&window.app, &window.title))
    {
        return ApplyReport {
            refused: true,
            truncated: resolved.truncated,
            ..Default::default()
        };
    }
    let (win_state, win_prev_state, win_monitor) =
        (window.state, window.prev_state, window.monitor);
    // Prevalidate the snap/state combination before any
    // mutation, so an infeasible combination refuses
    // whole instead of partially applying (monitor/
    // workspace/sticky/min-size) and then failing at the
    // snap. Effective state accounts for initial_state,
    // including restore-from-minimized returning to
    // prev_state.
    let effective_state = match resolved.initial_state {
        Some(WindowState::Normal) if win_state == WindowState::Minimized => {
            if win_prev_state == WindowState::Minimized {
                WindowState::Normal
            } else {
                win_prev_state
            }
        }
        Some(state) => state,
        None => win_state,
    };
    let state_infeasible = matches!(
        (win_state, resolved.initial_state),
        (WindowState::Fullscreen, Some(WindowState::Minimized))
    );
    let snap_infeasible = resolved.snap.is_some()
        && matches!(
            effective_state,
            WindowState::Minimized | WindowState::Fullscreen
        );
    // Pre-resolve both move targets before mutating
    // anything. The workspace target is read against the
    // prospective monitor (so `Current` means the target
    // monitor's workspace, as when the monitor move ran
    // first), and a missing workspace target blocks the
    // monitor move: moving monitors and only then
    // discovering the workspace does not exist was a
    // partial apply the report could not undo.
    let ws_hint = resolved
        .workspace
        .as_ref()
        .and_then(|t| resolve_workspace(wm, t, win_monitor));
    let monitor_target: Option<Option<u64>> = resolved
        .monitor
        .map(|mt| resolve_monitor(wm, mt, pointer_monitor, ws_hint));
    // Feasible means the model's own move will accept it:
    // target workspace exists *and* is unambiguous, and
    // the source monitor id is unambiguous (the move
    // refuses both). Checking existence alone let the move
    // fail after workspace/sticky/min-size had mutated.
    let source_monitor_unique = wm
        .monitors
        .iter()
        .filter(|m| m.id == win_monitor)
        .take(2)
        .count()
        <= 1;
    let monitor_feasible = match monitor_target {
        Some(Some(mid)) => {
            source_monitor_unique
                && wm.monitor(mid).is_some_and(|m| {
                    wm.workspace(m.workspace).is_some() && unique_ws(wm, m.workspace).is_some()
                })
        }
        _ => false,
    };
    let prospective_monitor = match monitor_target {
        Some(Some(mid)) if monitor_feasible => mid,
        _ => win_monitor,
    };
    let workspace_target: Option<Option<u64>> = resolved
        .workspace
        .as_ref()
        .map(|t| resolve_workspace(wm, t, prospective_monitor));
    let workspace_missing = matches!(workspace_target, Some(None));
    let monitor_missing = resolved.monitor.is_some() && !monitor_feasible;
    let monitor_will_move = monitor_feasible && !workspace_missing;
    // set_state/snap also need a monitor; if the window's
    // monitor is missing and no monitor move will fix it
    // (including a move blocked by a missing workspace),
    // they would fail after earlier fields mutated.
    let needs_monitor = resolved.snap.is_some() || resolved.initial_state.is_some();
    // Snap/state/float refuse an ambiguous monitor id, not
    // just a missing one: existence of a first twin is not
    // enough, or they fail after earlier fields mutated.
    let monitor_ok =
        (wm.monitor(win_monitor).is_some() && source_monitor_unique) || monitor_will_move;
    // Floating an orphan window is feasible (no clamp);
    // only an ambiguous source monitor makes it fail.
    let float_infeasible =
        resolved.snap.is_none() && resolved.floating == Some(true) && !source_monitor_unique;
    if state_infeasible || snap_infeasible || (needs_monitor && !monitor_ok) || float_infeasible {
        return ApplyReport {
            refused: true,
            workspace_missing,
            monitor_missing,
            ..Default::default()
        };
    }
    report.workspace_missing = workspace_missing;
    report.monitor_missing = monitor_missing;
    // Monitor first, so rect clamping uses the right area.
    let mut monitor_id = Some(win_monitor);
    if monitor_will_move {
        if let Some(Some(mid)) = monitor_target {
            if wm.move_window_to_monitor(window_id, mid).is_ok() {
                report.monitor = Some(mid);
                monitor_id = Some(mid);
            } else {
                // Prevalidated, so this should not happen;
                // report it rather than claim the move.
                report.monitor_missing = true;
            }
        }
    }
    if let Some(Some(wsid)) = workspace_target {
        if wm.move_window_to_workspace(window_id, wsid).is_ok() {
            report.workspace = Some(wsid);
        } else {
            report.workspace_missing = true;
        }
    }
    let final_work_area = monitor_id
        .and_then(|mid| wm.monitor(mid))
        .map(|m| m.work_area);
    if let Some(w) = wm.window_mut(window_id) {
        if let Some(v) = resolved.sticky {
            w.sticky = v;
        }
        if let Some(v) = resolved.always_on_top {
            w.always_on_top = v;
        }
        // Clamp the stored floors too: a forged existing
        // min_w of i32::MAX must not survive an apply.
        w.min_w = w.min_w.clamp(1, 16384);
        w.min_h = w.min_h.clamp(1, 16384);
        if let Some(v) = resolved.min_w {
            w.min_w = w.min_w.max(v.clamp(1, 16384));
        }
        if let Some(v) = resolved.min_h {
            w.min_h = w.min_h.max(v.clamp(1, 16384));
        }
        if let Some(rect) = resolved.rect {
            // Clamp now, into the monitor the window will
            // actually be on, and record the explicit rect
            // as the restore geometry: recording it only in
            // `rect` meant minimize/restore (or un-maximize
            // after an initial Maximized, which saves the
            // then-current rect) returned to the pre-rule
            // rect, and an unclamped explicit rect could be
            // saved as that restore geometry.
            let rect = rect.sanitized();
            let rect = match final_work_area {
                Some(area) => rect.clamped_inside(area),
                None => rect,
            };
            w.rect = rect;
            w.restore_rect = rect;
            w.placement = Placement::Floating;
        }
    }
    // Initial state first (proof24): restoring a minimized
    // window to Normal is what makes the snap below
    // possible; snapping first silently dropped it.
    if let Some(state) = resolved.initial_state {
        // Minimized + focus/follow is contradictory;
        // validation flags it, apply drops both requests.
        if state == WindowState::Minimized {
            report.want_focus = false;
            report.want_follow = false;
        }
        if wm.set_state(window_id, state).is_err() {
            report.state_failed = true;
            report.want_focus = false;
            report.want_follow = false;
        }
    }
    if let Some(zone) = resolved.snap {
        if wm.snap(window_id, zone).is_err() {
            // Placement did not happen (e.g. minimized): do
            // not claim focus/follow for it (proof22), and
            // say the snap failed instead of implying it
            // landed.
            report.snap_failed = true;
            report.want_focus = false;
            report.want_follow = false;
        }
    } else if let Some(floating) = resolved.floating {
        if wm.set_floating(window_id, floating).is_err() {
            report.want_focus = false;
            report.want_follow = false;
        }
    }
    // Follow needs a workspace that exists and was targeted
    // (proof23): a missing/unresolved target cannot be
    // followed to.
    if report.workspace_missing || resolved.workspace.is_none() {
        report.want_follow = false;
    }
    // A missing move target drops focus too (wm5): the
    // window did not land where the rule intended, so
    // stealing focus for it is not what was resolved.
    if report.workspace_missing || report.monitor_missing {
        report.want_focus = false;
        report.want_follow = false;
    }
    // Sticky/always-on-top were assigned directly above:
    // repair the invariants the model methods maintain —
    // un-stickying must not strand focus on a now-hidden
    // window, and always-on-top changes restack (wm5).
    if resolved.always_on_top == Some(true) {
        wm.z_order.retain(|x| *x != window_id);
        wm.z_order.push(window_id);
    } else if resolved.always_on_top == Some(false) {
        wm.z_order.retain(|x| *x != window_id);
        // Index once: a window lookup per z-order entry was
        // quadratic on a forged stacking order.
        let on_top: std::collections::HashSet<u64> = wm
            .windows
            .iter()
            .filter(|w| w.always_on_top)
            .map(|w| w.id)
            .collect();
        let insert_at = wm
            .z_order
            .iter()
            .rposition(|x| !on_top.contains(x))
            .map(|i| i + 1)
            .unwrap_or(0);
        wm.z_order.insert(insert_at, window_id);
    }
    if resolved.sticky == Some(false) {
        wm.repair_focus_if_invisible();
    }
    // Clamp an explicit rect into the final monitor work
    // area, unless a fullscreen/maximized state owns the
    // geometry (clamping would shrink it back).
    if resolved.rect.is_some()
        && !matches!(
            resolved.initial_state,
            Some(WindowState::Fullscreen) | Some(WindowState::Maximized)
        )
    {
        if let Some(mid) = monitor_id {
            if let Some(area) = wm.monitor(mid).map(|m| m.work_area) {
                if let Some(w) = wm.window_mut(window_id) {
                    w.rect = w.rect.clamped_inside(area);
                }
            }
        }
    }
    report
}

/// Convenience: does this window (already open) match a rule?
/// Used by "apply rules to existing windows" sweeps.
pub fn window_matches(rule: &WindowRule, window: &Window) -> bool {
    rule.matches(&window.app, &window.title)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_exact_pattern_truncation_never_false_matches() {
        assert!(!Pattern::exact(&"a".repeat(MAX_PATTERN_CHARS + 1))
            .matches(&"a".repeat(MAX_PATTERN_CHARS)));
        assert!(!Pattern::exact(&"a".repeat(MAX_SUBJECT_CHARS))
            .matches(&"a".repeat(MAX_SUBJECT_CHARS + 1)));
        assert!(!Pattern::new(MatchKind::Suffix, "end")
            .matches(&format!("{}endx", "a".repeat(MAX_SUBJECT_CHARS))));
        assert!(Pattern::exact("firefox").matches("Firefox"));
    }

    #[test]
    fn proof8_apply_fullscreen_rect_not_clamped_and_missing_window_no_wants() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let mon_rect = wm.monitor(wm.window(id).unwrap().monitor).unwrap().rect;
        // WM3: apply verifies the seal, so placements come
        // from resolve, not hand-built literals.
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            rect: Some(Geo::new(10, 10, 400, 300)),
            initial_state: Some(WindowState::Fullscreen),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(wm.window(id).unwrap().state, WindowState::Fullscreen);
        assert_eq!(wm.window(id).unwrap().rect, mon_rect);
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            focus_on_open: Some(true),
            follow_on_open: Some(true),
            workspace: Some(WorkspaceTarget::Index(1)),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, 999_999, &resolved, None);
        assert!(!report.want_focus && !report.want_follow);
    }
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*c", "abc"));
        assert!(glob_match("a*c", "ac"));
        assert!(!glob_match("a*c", "ab"));
        assert!(glob_match("?.rs", "a.rs"));
        assert!(!glob_match("?.rs", "ab.rs"));
        assert!(glob_match("*Terminal*", "Crabby Terminal"));
        assert!(!glob_match("*terminal*", "Crabby Terminal")); // case-sensitive here
        assert!(glob_match("a**b", "ab"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("*a*a*a*b", "aaaaaaaaaaaaaaaaaaaab"));
        assert!(!glob_match("*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn pattern_kinds_and_case() {
        assert!(Pattern::exact("firefox").matches("Firefox"));
        assert!(!Pattern::exact("firefox")
            .case_sensitive(true)
            .matches("Firefox"));
        assert!(Pattern::contains("term").matches("Crabby Terminal"));
        assert!(Pattern::new(MatchKind::Prefix, "crabby").matches("Crabby Mail"));
        assert!(Pattern::new(MatchKind::Suffix, ".rs").matches("main.rs"));
        assert!(!Pattern::contains("").matches("anything"));
        assert!(Pattern::glob("*.rs").matches("MAIN.RS"));
    }

    #[test]
    fn hostile_pattern_is_bounded() {
        let p = Pattern::glob(&"*a".repeat(5000));
        assert!(p.text.chars().count() <= MAX_PATTERN_CHARS);
        let subject = "a".repeat(100_000);
        // Must terminate quickly; result may be either way.
        let _ = p.matches(&subject);
    }

    fn chat_rule() -> WindowRule {
        WindowRule::new("Chat to 3")
            .app(Pattern::contains("chat"))
            .actions(RuleActions {
                workspace: Some(WorkspaceTarget::Index(3)),
                floating: Some(false),
                ..Default::default()
            })
    }

    #[test]
    fn resolve_merges_per_field_by_priority() {
        let low = WindowRule::new("low")
            .app(Pattern::glob("*"))
            .priority(1)
            .actions(RuleActions {
                floating: Some(true),
                opacity_milli: Some(900),
                min_w: Some(800),
                ..Default::default()
            });
        let high = chat_rule().priority(10);
        let set = RuleSet::new(vec![high, low]);
        let r = set.resolve("Crabby Chat", "general");
        assert_eq!(r.matched_rules, vec!["low", "Chat to 3"]);
        assert_eq!(r.workspace, Some(WorkspaceTarget::Index(3)));
        assert_eq!(r.floating, Some(false)); // high priority wins
        assert_eq!(r.opacity_milli, Some(900)); // untouched field survives
        assert_eq!(r.min_w, Some(800));
        assert!(r.trace.iter().any(|t| t.contains("workspace")));
    }

    #[test]
    fn min_size_merges_by_maximum() {
        let a = WindowRule::new("a").actions(RuleActions {
            min_w: Some(800),
            ..Default::default()
        });
        let b = WindowRule::new("b").priority(5).actions(RuleActions {
            min_w: Some(400),
            ..Default::default()
        });
        let r = RuleSet::new(vec![a, b]).resolve("x", "y");
        assert_eq!(r.min_w, Some(800));
    }

    #[test]
    fn no_match_is_empty() {
        let set = RuleSet::new(vec![chat_rule()]);
        assert!(set.resolve("editor", "main.rs").is_empty());
    }

    #[test]
    fn disabled_rule_never_matches() {
        let mut r = chat_rule();
        r.enabled = false;
        assert!(RuleSet::new(vec![r]).resolve("chat", "x").is_empty());
    }

    #[test]
    fn once_rule_fires_once() {
        let rule = WindowRule::new("once").once(true).actions(RuleActions {
            floating: Some(true),
            ..Default::default()
        });
        let mut set = RuleSet::new(vec![rule]);
        let first = set.resolve("a", "b");
        assert_eq!(first.matched_rules.len(), 1);
        // Preview resolve does not consume it.
        assert_eq!(set.resolve("a", "b").matched_rules.len(), 1);
        set.mark_fired(&first);
        assert!(set.resolve("a", "b").is_empty());
        set.rearm_once();
        assert_eq!(set.resolve("a", "b").matched_rules.len(), 1);
    }

    #[test]
    fn validation_flags_problems() {
        let bad = WindowRule::new("").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Index(0)),
            opacity_milli: Some(50),
            snap: Some(SnapZone::LeftHalf),
            floating: Some(true),
            follow_on_open: Some(true),
            ..Default::default()
        });
        let diags = validate_rule(0, &bad);
        assert!(diags.len() >= 5, "{diags:?}");
        assert!(validate_rule(0, &chat_rule()).is_empty());
    }

    #[test]
    fn apply_moves_window_and_reports_focus() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").app(Pattern::glob("*")).actions(
            RuleActions {
                workspace: Some(WorkspaceTarget::Index(2)),
                sticky: Some(true),
                always_on_top: Some(true),
                focus_on_open: Some(true),
                min_w: Some(640),
                ..Default::default()
            },
        )])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.want_focus);
        assert!(!report.workspace_missing);
        let w = wm.window(id).unwrap();
        assert_eq!(Some(w.workspace), report.workspace);
        assert!(w.sticky && w.always_on_top);
        assert!(w.min_w >= 640);
    }

    #[test]
    fn apply_missing_workspace_is_reported_not_invented() {
        let mut wm = demo_wm();
        let before = wm.workspaces.len();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing);
        assert_eq!(wm.workspaces.len(), before);
    }

    #[test]
    fn workspace_by_name_exact_only() {
        let wm = demo_wm();
        let name = wm.workspaces[1].name.clone();
        // WM3: exact name, case-insensitive as documented
        // on WorkspaceTarget::Name (still no trimming).
        let got = resolve_workspace(
            &wm,
            &WorkspaceTarget::Name(name.to_uppercase()),
            wm.monitors[0].id,
        );
        assert_eq!(got, Some(wm.workspaces[1].id));
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name), wm.monitors[0].id),
            Some(wm.workspaces[1].id)
        );
    }

    #[test]
    fn monitor_targets_resolve() {
        let wm = demo_wm();
        let primary = wm.primary_monitor().unwrap().id;
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            Some(primary)
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Index(99), None, None),
            None
        );
        // WM3: Pointer/WorkspaceMonitor missing is missing,
        // never a silent primary fallback.
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Pointer, Some(999_999), None),
            None
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Pointer, None, None),
            None
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::WorkspaceMonitor, None, Some(999_999)),
            None
        );
        assert_eq!(
            resolve_monitor(
                &wm,
                MonitorTarget::WorkspaceMonitor,
                None,
                Some(wm.monitors[0].workspace)
            ),
            Some(wm.monitors[0].id)
        );
    }

    #[test]
    fn snap_beats_floating_at_apply() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            snap: Some(SnapZone::LeftHalf),
            floating: Some(true),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(
            wm.window(id).unwrap().placement,
            Placement::Snapped(SnapZone::LeftHalf)
        );
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_non_once_rule_cannot_consume_same_named_once_rule() {
        let a = WindowRule::new("X").app(Pattern::contains("aaa"));
        let b = WindowRule::new("X")
            .app(Pattern::contains("bbb"))
            .once(true);
        let mut set = RuleSet::new(vec![a, b]);
        let r = set.resolve("aaa", "t");
        set.mark_fired(&r);
        let r2 = set.resolve("bbb", "t");
        assert_eq!(
            r2.matched_rules,
            vec!["X".to_string()],
            "once rule consumed by namesake"
        );
        set.mark_fired(&r2);
        assert!(set.resolve("bbb", "t").is_empty());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_truncated_prefix_contains_glob_never_false_match() {
        let a256 = "a".repeat(256);
        // Full patterns would not match these subjects; only
        // their 256-char prefixes do.
        assert!(!Pattern::new(MatchKind::Prefix, &format!("{a256}b")).matches(&format!("{a256}c")));
        assert!(!Pattern::contains(&format!("{a256}b")).matches(&a256));
        assert!(!Pattern::glob(&format!("{a256}b*")).matches(&a256));
        // Forged over-cap pattern text (truncated flag lied).
        let forged = Pattern {
            kind: MatchKind::Contains,
            text: "x".repeat(5000),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!forged.matches(&"x".repeat(300)));
        // A pattern exactly at the cap still matches honestly.
        assert!(Pattern::new(MatchKind::Prefix, &a256).matches(&format!("{a256}b")));
    }
    #[test]
    fn proof9_glob_match_refuses_over_cap_inputs() {
        let pat = format!("{}*", "a".repeat(MAX_PATTERN_CHARS));
        assert!(!glob_match(&pat, &"a".repeat(MAX_PATTERN_CHARS)));
        let subj = "a".repeat(MAX_SUBJECT_CHARS + 1);
        assert!(!glob_match("*", &subj));
        assert!(glob_match("a*", "abc"));
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_forged_resolution_cannot_consume_once_rule() {
        let rule = WindowRule::new("once")
            .app(Pattern::exact("Firefox"))
            .once(true);
        let mut set = RuleSet::new(vec![rule]);
        let forged = ResolvedPlacement {
            matched_indices: vec![0],
            ..Default::default()
        };
        set.mark_fired(&forged);
        assert_eq!(
            set.resolve("Firefox", "").matched_indices,
            vec![0],
            "forged resolution consumed the once-rule"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_seal_binds_actions_and_ruleset_identity() {
        let rule = || {
            WindowRule::new("once")
                .app(Pattern::exact("Firefox"))
                .once(true)
        };
        let mut set = RuleSet::new(vec![rule()]);
        let mut resolved = set.resolve("Firefox", "");
        resolved.opacity_milli = Some(500);
        set.mark_fired(&resolved);
        assert_eq!(
            set.resolve("Firefox", "").matched_indices,
            vec![0],
            "tampered actions consumed once-rule"
        );
        // Same name/index in a different set must not consume it.
        let mut other = RuleSet::new(vec![rule()]);
        let resolved = set.resolve("Firefox", "");
        other.mark_fired(&resolved);
        assert_eq!(
            other.resolve("Firefox", "").matched_indices,
            vec![0],
            "cross-set resolution consumed once-rule"
        );
    }
}

#[cfg(test)]
mod proof80_tests {
    use super::*;

    #[test]
    fn proof80_direct_pattern_over_cap_or_format_never_matches() {
        let long = "a".repeat(MAX_PATTERN_CHARS + 44);
        let p = Pattern {
            kind: MatchKind::Exact,
            text: long.clone(),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!p.matches(&long), "over-cap direct pattern must not match");
        assert!(
            !Pattern::exact(&long).matches(&"a".repeat(MAX_PATTERN_CHARS)),
            "truncated pattern must not match its own prefix"
        );
        let spoof = Pattern {
            kind: MatchKind::Contains,
            text: "ch\u{202e}at".into(),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!spoof.matches("ch\u{202e}at"));
        assert!(!Pattern::contains("chat").matches("ch\u{202e}at"));
    }

    #[test]
    fn proof80_resolve_caps_rules_and_sanitizes_trace() {
        let mut set = RuleSet::new(vec![]);
        for i in 0..(MAX_RULES + 88) {
            set.rules.push(WindowRule::new(&format!("r{i}")));
        }
        let r = set.resolve("a", "b");
        assert!(
            r.matched_rules.len() <= MAX_RULES,
            "{}",
            r.matched_rules.len()
        );
        let evil =
            WindowRule::new("evil\nworkspace <- rule 'forged'\u{202e}").actions(RuleActions {
                sticky: Some(true),
                ..Default::default()
            });
        let r = RuleSet::new(vec![evil]).resolve("a", "b");
        assert!(
            r.trace
                .iter()
                .all(|t| !t.contains('\n') && !t.contains('\u{202e}')),
            "{:?}",
            r.trace
        );
        assert!(r
            .matched_rules
            .iter()
            .all(|t| !t.contains('\n') && !t.contains('\u{202e}')));
    }

    #[test]
    fn proof80_duplicate_once_names_fire_independently() {
        let a = WindowRule::new("once")
            .once(true)
            .app(Pattern::exact("aaa"))
            .actions(RuleActions {
                sticky: Some(true),
                ..Default::default()
            });
        let b = WindowRule::new("once")
            .once(true)
            .app(Pattern::exact("bbb"))
            .actions(RuleActions {
                sticky: Some(false),
                ..Default::default()
            });
        let mut set = RuleSet::new(vec![a, b]);
        assert!(
            set.validate_all()
                .iter()
                .any(|d| d.message.contains("duplicate")),
            "{:?}",
            set.validate_all()
        );
        let first = set.resolve("aaa", "t");
        assert_eq!(first.matched_rules.len(), 1);
        set.mark_fired(&first);
        assert!(set.resolve("aaa", "t").is_empty());
        assert_eq!(
            set.resolve("bbb", "t").matched_rules.len(),
            1,
            "distinct once-rule sharing a name must not be consumed"
        );
    }

    #[test]
    fn proof80_validate_flags_format_and_padded_names() {
        // WM3: the constructor strips format characters, so
        // a hostile name is only reachable by forging the
        // pub field — validation still flags that.
        assert_eq!(WindowRule::new("ok\u{202e}").name, "ok");
        let mut rule = WindowRule::new("ok")
            .app(Pattern::contains("ch\u{200b}at"))
            .actions(RuleActions {
                workspace: Some(WorkspaceTarget::Name(" Code ".into())),
                ..Default::default()
            });
        rule.name = "ok\u{202e}".into();
        let diags = validate_rule(0, &rule);
        assert!(diags.len() >= 3, "{diags:?}");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_seal_binds_appended_matched_index_and_name() {
        // Rule 0 matches Firefox (not once); rule 1 is a
        // once-rule for Chrome that this resolution never
        // matched. Appending its index after resolve must
        // break the seal, not consume it via mark_fired.
        let mut set = RuleSet::new(vec![
            WindowRule::new("ff").app(Pattern::exact("Firefox")),
            WindowRule::new("chrome-once")
                .app(Pattern::exact("Chrome"))
                .once(true),
        ]);
        let mut resolved = set.resolve("Firefox", "");
        assert_eq!(resolved.matched_indices, vec![0]);
        resolved.matched_indices.push(1);
        set.mark_fired(&resolved);
        assert_eq!(
            set.resolve("Chrome", "").matched_indices,
            vec![1],
            "appended unmatched index consumed the once-rule"
        );
        // Appending only a name (indices untouched) must
        // likewise break the seal: the matched set the seal
        // covers is indices *and* names, at full length.
        let mut resolved = set.resolve("Firefox", "");
        resolved.matched_rules.push("chrome-once".into());
        assert_ne!(
            resolved.seal,
            resolution_seal(set.set_id, &set.rules, &resolved),
            "appended matched name left the seal intact"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_disabled_rules_do_not_crowd_out_enabled_rule() {
        // Truncation ran before filtering: 512 disabled junk
        // rules silently dropped the enabled rule after them.
        let mut rules: Vec<WindowRule> = (0..MAX_RULES)
            .map(|i| {
                let mut rule = WindowRule::new(&format!("junk{i}")).app(Pattern::exact("junk"));
                rule.enabled = false;
                rule
            })
            .collect();
        rules.push(WindowRule::new("real").app(Pattern::exact("firefox")));
        let set = RuleSet::new(rules);
        let resolved = set.resolve("firefox", "title");
        assert_eq!(resolved.matched_rules, vec!["real".to_string()]);
    }

    #[test]
    fn proof19_forged_oversized_rules_vec_is_bounded_in_resolve() {
        // `rules` is pub: pushing past MAX_RULES after
        // construction made resolve scan/clone unboundedly.
        let mut set = RuleSet::new(vec![WindowRule::new("real").app(Pattern::exact("firefox"))]);
        for i in 0..(MAX_RULES + 100) {
            set.rules
                .push(WindowRule::new(&format!("junk{i}")).app(Pattern::exact("firefox")));
        }
        let resolved = set.resolve("firefox", "title");
        assert!(
            resolved.matched_rules.len() <= MAX_RULES,
            "resolve matched {} rules past the cap",
            resolved.matched_rules.len()
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_resolution_seal_binds_matched_rule_contents() {
        let mut rs = RuleSet::new(vec![WindowRule::new("once")
            .app(Pattern::exact("firefox"))
            .once(true)]);
        let resolved = rs.resolve("firefox", "");
        assert_eq!(resolved.matched_rules.len(), 1);
        rs.rules[0] = WindowRule::new("once")
            .app(Pattern::exact("chrome"))
            .once(true);
        rs.mark_fired(&resolved);
        assert_eq!(
            rs.resolve("chrome", "").matched_rules.len(),
            1,
            "stale resolution consumed the replacement rule"
        );
    }
    #[test]
    fn proof21_validate_all_reaches_enabled_rule_past_disabled_junk() {
        let mut rs = RuleSet::new(vec![]);
        for i in 0..(MAX_RULES * 2) {
            let mut r = WindowRule::new(&format!("off{i}")).app(Pattern::exact("x"));
            r.enabled = false;
            rs.rules.push(r);
        }
        // No app/title pattern: validate_rule flags it.
        rs.rules.push(WindowRule::new("bad"));
        assert!(
            !rs.validate_all().is_empty(),
            "enabled invalid rule past disabled junk validated clean"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_forged_resolution_fields_clamped_and_failed_snap_not_focus() {
        // WM3: a forged (unsealed) placement is refused
        // whole — no min-size, opacity or focus claims.
        let mut wm = crate::model::demo_wm();
        let id = wm.windows[0].id;
        let _ = wm.set_state(id, WindowState::Minimized);
        let min_before = wm.window(id).unwrap().min_w;
        let forged = ResolvedPlacement {
            snap: Some(SnapZone::LeftHalf),
            min_w: Some(i32::MAX),
            min_h: Some(i32::MAX),
            opacity_milli: Some(u32::MAX),
            focus_on_open: Some(true),
            ..Default::default()
        };
        let report = apply_to_window(&mut wm, id, &forged, None);
        assert!(report.refused);
        assert_eq!(wm.window(id).unwrap().min_w, min_before);
        assert_eq!(report.opacity_milli, None);
        assert!(!report.want_focus);
        // A sealed resolution with extreme fields still
        // clamps them at merge/apply.
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            min_w: Some(i32::MAX),
            min_h: Some(i32::MAX),
            opacity_milli: Some(u32::MAX),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(!report.refused);
        assert_eq!(wm.window(id).unwrap().min_w, 16384);
        assert_eq!(wm.window(id).unwrap().min_h, 16384);
        assert_eq!(report.opacity_milli, Some(1000));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof23_follow_dropped_when_workspace_missing() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            follow_on_open: Some(true),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing);
        assert!(!report.want_follow, "follow claimed to a missing workspace");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use crate::demo_wm;
    #[test]
    fn proof24_rules_snap_applies_after_initial_state_restore() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.set_state(id, WindowState::Minimized).unwrap();
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            snap: Some(SnapZone::LeftHalf),
            initial_state: Some(WindowState::Normal),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(
            wm.window(id).unwrap().placement,
            Placement::Snapped(SnapZone::LeftHalf),
            "snap silently dropped before restore"
        );
    }
}

#[cfg(test)]
mod proof96_tests {
    use super::*;
    #[test]
    fn proof96_canonical_extended_format_set() {
        // Narrow set missed these canonical (proof93/94/95) spoof chars.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_char(c), "{c:?} must be refused/stripped");
        }
        assert!(!is_format_char('a'));
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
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
            assert!(is_format_char(c), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof170_match_kind_and_workspace_name_exact() {
        for bad in ["Exact", "EXACT", " exact"] {
            assert_eq!(MatchKind::from_label(bad), None, "{bad:?}");
        }
        let mut wm = demo_wm();
        let name = wm.workspaces[1].name.clone();
        let mon = wm.monitors[0].id;
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name.clone()), mon),
            Some(wm.workspaces[1].id)
        );
        // WM3: case-insensitive exact name, as documented.
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name.to_uppercase()), mon),
            Some(wm.workspaces[1].id)
        );
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(format!(" {name}")), mon),
            None
        );
        wm.workspaces[0].name = name.clone();
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name), mon),
            None,
            "duplicate names are ambiguous"
        );
    }
}

#[cfg(test)]
mod wm2_tests {
    use super::*;
    #[test]
    fn seal_binds_once_for_overlong_rule() {
        // WM3: an over-cap rule name is refused by
        // validation and skipped by resolution, so seal
        // hashing never runs over the forged string.
        let mut rule = WindowRule::new("x").app(Pattern::exact("firefox"));
        rule.name = "n".repeat(5000);
        let mut rs = RuleSet::new(vec![rule]);
        assert!(
            rs.validate_all()
                .iter()
                .any(|d| d.message.contains("length cap")),
            "{:?}",
            rs.validate_all()
        );
        let resolved = rs.resolve("firefox", "");
        assert!(resolved.matched_rules.is_empty());
        rs.rules[0].once = true;
        rs.mark_fired(&resolved);
        assert!(rs.resolve("firefox", "").matched_rules.is_empty());
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm3_scan_cap_reports_truncation() {
        // 5000 disabled rules forged past construction: the
        // enabled rule after them is beyond the scan cap,
        // and both passes say so instead of scanning all.
        let mut set = RuleSet::new(vec![]);
        for i in 0..5000 {
            let mut r = WindowRule::new(&format!("off{i}")).app(Pattern::exact("x"));
            r.enabled = false;
            set.rules.push(r);
        }
        set.rules
            .push(WindowRule::new("real").app(Pattern::exact("firefox")));
        let resolved = set.resolve("firefox", "");
        assert!(resolved.truncated);
        assert!(resolved.matched_rules.is_empty());
        assert!(
            set.validate_all()
                .iter()
                .any(|d| d.message.contains("truncated")),
            "{:?}",
            set.validate_all().len()
        );
        // Enabled cap also reports truncation.
        let mut set = RuleSet::new(vec![]);
        for i in 0..(MAX_RULES + 10) {
            set.rules.push(WindowRule::new(&format!("r{i}")));
        }
        let resolved = set.resolve("a", "b");
        assert!(resolved.truncated);
        assert_eq!(resolved.matched_rules.len(), MAX_RULES);
    }

    #[test]
    fn wm3_apply_verifies_seal_and_refuses_tamper() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let sticky_before = wm.window(id).unwrap().sticky;
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(!sticky_before),
            ..Default::default()
        })]);
        let mut resolved = set.resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        resolved.sticky = Some(sticky_before);
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.refused);
        assert_eq!(wm.window(id).unwrap().sticky, sticky_before);
        // Cross-set resolution refused by the set method.
        let resolved = set.resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let other = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(!sticky_before),
            ..Default::default()
        })]);
        assert!(other.apply_to_window(&mut wm, id, &resolved, None).refused);
        assert_eq!(wm.window(id).unwrap().sticky, sticky_before);
        // The producing set applies it.
        let report = set.apply_to_window(&mut wm, id, &resolved, None);
        assert!(!report.refused);
        assert_eq!(wm.window(id).unwrap().sticky, !sticky_before);
    }

    #[test]
    fn wm3_monitor_missing_not_primary_and_no_partial_apply() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let mon_before = wm.window(id).unwrap().monitor;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            monitor: Some(MonitorTarget::Pointer),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.monitor_missing);
        assert_eq!(wm.window(id).unwrap().monitor, mon_before);
        // Snap on a minimized window refuses whole: the
        // sticky field must not partially apply first.
        wm.set_state(id, WindowState::Minimized).unwrap();
        let sticky_before = wm.window(id).unwrap().sticky;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(!sticky_before),
            snap: Some(SnapZone::LeftHalf),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.refused);
        assert_eq!(wm.window(id).unwrap().sticky, sticky_before);
        assert_eq!(wm.window(id).unwrap().state, WindowState::Minimized);
    }

    #[test]
    fn wm3_hostile_text_past_scan_cap_and_name_spoof() {
        assert!(!has_hostile_text(&"a".repeat(MAX_HOSTILE_SCAN_CHARS)));
        assert!(has_hostile_text(&"a".repeat(MAX_HOSTILE_SCAN_CHARS + 1)));
        assert!(has_hostile_text(&format!(
            "{}\u{202e}",
            "a".repeat(MAX_HOSTILE_SCAN_CHARS + 100)
        )));
        let rule = WindowRule::new("Chat\u{202e} to\n3");
        assert!(!rule
            .name
            .chars()
            .any(|c| c.is_control() || is_format_char(c)));
        // Over-cap workspace target refused, not truncated.
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Name("w".repeat(100))),
            ..Default::default()
        })]);
        assert!(set.resolve("a", "b").matched_rules.is_empty());
        assert!(set
            .validate_all()
            .iter()
            .any(|d| d.message.contains("length cap")));
    }

    #[test]
    fn wm3_workspace_name_case_insensitive_unique_only() {
        let mut wm = demo_wm();
        let name = wm.workspaces[1].name.clone();
        let mon = wm.monitors[0].id;
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name.to_lowercase()), mon),
            Some(wm.workspaces[1].id)
        );
        // A case-variant duplicate makes it ambiguous.
        wm.workspaces[0].name = name.to_uppercase();
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name), mon),
            None
        );
    }

    #[test]
    fn wm3_forged_existing_min_size_clamped_on_apply() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.window_mut(id).unwrap().min_w = i32::MAX;
        wm.window_mut(id).unwrap().min_h = i32::MAX;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(true),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(wm.window(id).unwrap().min_w, 16384);
        assert_eq!(wm.window(id).unwrap().min_h, 16384);
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm4_missing_window_is_refused() {
        let mut wm = demo_wm();
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(true),
            focus_on_open: Some(true),
            ..Default::default()
        })])
        .resolve("a", "b");
        let report = apply_to_window(&mut wm, 999_999, &resolved, None);
        assert!(report.refused);
        assert!(!report.want_focus && !report.want_follow);
        // Even an empty (unsealed no-op) placement refuses
        // a missing window instead of looking applied.
        let report = apply_to_window(&mut wm, 999_999, &ResolvedPlacement::default(), None);
        assert!(report.refused);
    }

    #[test]
    fn wm4_missing_workspace_blocks_monitor_move_no_partial() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let (mon_before, ws_before) = {
            let w = wm.window(id).unwrap();
            (w.monitor, w.workspace)
        };
        assert_ne!(mon_before, wm.monitors[1].id);
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            monitor: Some(MonitorTarget::Index(1)),
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing);
        assert_eq!(report.monitor, None);
        let w = wm.window(id).unwrap();
        assert_eq!(
            w.monitor, mon_before,
            "monitor moved before workspace check"
        );
        assert_eq!(w.workspace, ws_before);
        // Current still reads the prospective monitor: a
        // monitor move plus Current lands on that monitor's
        // workspace.
        let target_ws = wm.monitors[1].workspace;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            monitor: Some(MonitorTarget::Index(1)),
            workspace: Some(WorkspaceTarget::Current),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(!report.workspace_missing && !report.monitor_missing);
        assert_eq!(report.workspace, Some(target_ws));
        assert_eq!(wm.window(id).unwrap().workspace, target_ws);
        assert_eq!(wm.window(id).unwrap().monitor, wm.monitors[1].id);
    }

    #[test]
    fn wm4_snap_and_state_failures_are_reported() {
        // Defaults are clean; a successful snap/state does
        // not set the failure flags.
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            snap: Some(crate::model::SnapZone::LeftHalf),
            initial_state: Some(WindowState::Normal),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(!report.refused && !report.snap_failed && !report.state_failed);
        // A snap that cannot apply refuses whole (with the
        // missing-target flags preserved), it does not
        // half-apply and claim success.
        wm.set_state(id, WindowState::Minimized).unwrap();
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            snap: Some(crate::model::SnapZone::LeftHalf),
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            ..Default::default()
        })])
        .resolve("Crabby Text Editor", "main.rs — Crabby Text Editor");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.refused && report.workspace_missing);
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn wm5_resolution_bound_to_subject() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let (app, title) = (wm.windows[0].app.clone(), wm.windows[0].title.clone());
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(true),
            ..Default::default()
        })]);
        // Resolved for another window: refused whole.
        let other = set.resolve("Chat", "general");
        let report = apply_to_window(&mut wm, id, &other, None);
        assert!(report.refused && !wm.window(id).unwrap().sticky);
        // Resolved for this window: applies.
        let mine = set.resolve(&app, &title);
        let report = apply_to_window(&mut wm, id, &mine, None);
        assert!(!report.refused && wm.window(id).unwrap().sticky);
    }
    #[test]
    fn wm5_dropped_rules_reported_truncated() {
        let rules: Vec<WindowRule> = (0..MAX_RULES + 1)
            .map(|i| WindowRule::new(&format!("r{i}")))
            .collect();
        let set = RuleSet::new(rules);
        assert!(set.resolve("a", "b").truncated);
        assert!(set
            .validate_all()
            .iter()
            .any(|d| d.message.contains("dropped at construction")));
    }
    #[test]
    fn wm5_missing_move_drops_focus_and_report_truncated() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let (app, title) = (wm.windows[0].app.clone(), wm.windows[0].title.clone());
        let resolved = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            focus_on_open: Some(true),
            follow_on_open: Some(true),
            ..Default::default()
        })])
        .resolve(&app, &title);
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing && !report.want_focus && !report.want_follow);
    }
}

#[cfg(test)]
mod wm_depth_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm_depth_debug_redacts_seals_and_user_text() {
        let set = RuleSet::new(vec![WindowRule::new("secret-rule-xyz")
            .app(Pattern::exact("secret-app-xyz"))
            .actions(RuleActions {
                workspace: Some(WorkspaceTarget::Name("secret-ws-xyz".into())),
                floating: Some(true),
                ..Default::default()
            })]);
        let resolved = set.resolve("secret-app-xyz", "title");
        for shown in [
            format!("{set:?}"),
            format!("{:?}", set.rules[0]),
            format!("{resolved:?}"),
        ] {
            assert!(!shown.contains("secret-"), "{shown}");
        }
        // Seal verification is unaffected by the Debug shape.
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        // Subject binding: resolve for this window instead.
        let (app, title) = {
            let w = wm.window(id).unwrap();
            (w.app.clone(), w.title.clone())
        };
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            floating: Some(true),
            ..Default::default()
        })]);
        let resolved = set.resolve(&app, &title);
        assert!(!set.apply_to_window(&mut wm, id, &resolved, None).refused);
    }

    #[test]
    fn wm_depth_resolve_targets_refuse_hostile_and_over_cap() {
        let mut wm = demo_wm();
        let mon = wm.monitors[0].id;
        // Forged workspace with a padded/hostile name must
        // not be reachable by that exact spoofed name.
        wm.workspaces[0].name = " Chat\u{202e}".into();
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(" Chat\u{202e}".into()), mon),
            None
        );
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Index(MAX_WORKSPACES + 1), mon),
            None
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Index(MAX_MONITORS), None, None),
            None
        );
        // Two primaries: ambiguous, not first-wins.
        wm.monitors[1].primary = true;
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            None
        );
    }

    #[test]
    fn chief1141_resolve_refuses_overcap_forged_collections() {
        // At the caps resolution still works; one past
        // either cap every target resolves to nothing
        // (ambiguous + unscanned), however valid the
        // named target looks.
        let mut wm = demo_wm();
        let mon = wm.primary_monitor().unwrap().id;
        let ws_name = wm.workspaces[0].name.clone();
        let ws_id = wm.workspaces[0].id;
        while wm.workspaces.len() < MAX_WORKSPACES {
            let mut ws = wm.workspaces[0].clone();
            ws.id = 5000 + wm.workspaces.len() as u64;
            ws.name = format!("extra{}", ws.id);
            wm.workspaces.push(ws);
        }
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(ws_name.clone()), mon),
            Some(ws_id)
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            Some(mon)
        );
        let mut ws = wm.workspaces[0].clone();
        ws.id = 5999;
        ws.name = "past-cap".into();
        wm.workspaces.push(ws);
        assert_eq!(wm.workspaces.len(), MAX_WORKSPACES + 1);
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(ws_name), mon),
            None
        );
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Index(1), mon),
            None
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            None
        );

        let mut wm = demo_wm();
        let mon = wm.primary_monitor().unwrap().id;
        while wm.monitors.len() < MAX_MONITORS {
            let mut m = wm.monitors[0].clone();
            m.id = 6000 + wm.monitors.len() as u64;
            m.primary = false;
            wm.monitors.push(m);
        }
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            Some(mon)
        );
        let mut m = wm.monitors[0].clone();
        m.id = 6999;
        m.primary = false;
        wm.monitors.push(m);
        assert_eq!(wm.monitors.len(), MAX_MONITORS + 1);
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            None
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Pointer, Some(mon), None),
            None
        );
        assert_eq!(resolve_workspace(&wm, &WorkspaceTarget::Current, mon), None);
    }

    #[test]
    fn wm_depth_apply_rect_survives_minimize_restore() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let (app, title) = {
            let w = wm.window(id).unwrap();
            (w.app.clone(), w.title.clone())
        };
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            rect: Some(Geo::new(50, 60, 400, 300)),
            initial_state: Some(WindowState::Minimized),
            ..Default::default()
        })]);
        let resolved = set.resolve(&app, &title);
        let report = set.apply_to_window(&mut wm, id, &resolved, None);
        assert!(!report.refused && !report.state_failed, "{report:?}");
        wm.set_state(id, WindowState::Normal).unwrap();
        assert_eq!(wm.window(id).unwrap().rect, Geo::new(50, 60, 400, 300));
    }

    #[test]
    fn wm_depth_apply_ambiguous_source_monitor_refuses_whole() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let (app, title, mon) = {
            let w = wm.window(id).unwrap();
            (w.app.clone(), w.title.clone(), w.monitor)
        };
        let dup = wm.monitors.iter().find(|m| m.id == mon).unwrap().clone();
        wm.monitors.push(dup);
        let before_sticky = wm.window(id).unwrap().sticky;
        let set = RuleSet::new(vec![WindowRule::new("r").actions(RuleActions {
            sticky: Some(!before_sticky),
            snap: Some(SnapZone::LeftHalf),
            ..Default::default()
        })]);
        let resolved = set.resolve(&app, &title);
        let report = set.apply_to_window(&mut wm, id, &resolved, None);
        // Refused whole: the sticky field must not have
        // mutated before the snap discovered the ambiguity.
        assert!(report.refused, "{report:?}");
        assert_eq!(wm.window(id).unwrap().sticky, before_sticky);
    }
}
