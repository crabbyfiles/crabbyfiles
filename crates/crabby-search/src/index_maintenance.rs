//! Leap-13: search index maintenance planner.
//!
//! Distinct from the neighbours, deliberately:
//! - `file_search` opens/builds/refreshes the persistent
//!   CrabbyFiles index and answers queries from it. It has
//!   no policy for WHEN a root is stale enough to refresh,
//!   when incremental refresh is no longer enough and a full
//!   rebuild is warranted, or how to order roots under a
//!   time/file budget. This module is that policy, as a pure
//!   planner over caller-supplied root statistics.
//! - `federation` (Leap-12) ranks results across sources
//!   with privacy gates at query time. This module applies
//!   privacy at INDEX time: exclusion patterns decide what
//!   must never enter (or must be purged from) the index, so
//!   a private path cannot surface even as a count.
//! - `overlay` models provider health for display; it does
//!   not score index staleness or schedule maintenance.
//!
//! What the planner decides, purely and deterministically:
//! - Per-root action: fresh (skip), incremental refresh,
//!   full rebuild (schema drift, high error/corruption
//!   ratio, or churn so large incremental costs more),
//!   purge-excluded (privacy patterns now cover indexed
//!   entries), or defer (battery, low disk, budget).
//! - Priority ordering under a run budget (max files and
//!   estimated milliseconds): stalest, most-queried,
//!   most-changed roots first; the rest defer with a
//!   reason instead of being silently dropped.
//! - Index health score (0..=100) with a grade and notes:
//!   staleness, error ratio, excluded-but-indexed entries,
//!   and roots never indexed all count against it.
//! - Next-run suggestion: when the earliest root crosses
//!   the staleness threshold, so the host can arm one timer
//!   instead of polling.
//!
//! Honest planner only: nothing here walks a filesystem,
//! opens the index, or deletes entries. Root labels and
//! statistics are caller-supplied; estimates are labelled
//! estimates (files/sec is a policy input, not a benchmark
//! claim). No telemetry; exclusion matching is local string
//! matching over labels the caller already holds.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

pub const MAX_ROOTS: usize = 256;
pub const MAX_LABEL_CHARS: usize = 512;
pub const MAX_PATTERNS: usize = 128;
pub const MAX_PATTERN_CHARS: usize = 256;
/// A root refreshed within this window is fresh by default.
pub const DEFAULT_STALE_AFTER_SECS: i64 = 6 * 3600;
/// Error ratio (per-mille) at/above which incremental
/// refresh is distrusted and a full rebuild is planned.
pub const DEFAULT_REBUILD_ERROR_PERMILLE: u32 = 100;
/// Changed ratio (per-mille) at/above which incremental
/// bookkeeping costs more than rebuilding the root.
pub const DEFAULT_REBUILD_CHURN_PERMILLE: u32 = 600;

// ---------------------------------------------------------------- inputs

/// What kind of root this is; affects default priority only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootKind {
    /// User documents/home subset: highest value.
    Documents,
    /// Installed-app metadata.
    Apps,
    /// Settings/catalog data.
    Catalog,
    /// Removable/network volume: expensive, defer-prone.
    Removable,
    Other,
}

impl RootKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Documents => "documents",
            Self::Apps => "apps",
            Self::Catalog => "catalog",
            Self::Removable => "removable",
            Self::Other => "other",
        }
    }
    fn priority_bonus(self) -> i64 {
        match self {
            Self::Documents => 30,
            Self::Apps => 20,
            Self::Catalog => 10,
            Self::Other => 0,
            Self::Removable => -20,
        }
    }
}

/// Caller-supplied statistics for one indexed root.
/// Counts only; the planner never sees file contents.
#[derive(Clone, Debug, PartialEq)]
pub struct RootState {
    /// Display label (path or name) supplied by the caller.
    pub label: String,
    pub kind: RootKind,
    /// Entries currently in the index for this root.
    pub indexed_files: u64,
    /// Entries known changed/added/removed since last index.
    pub changed_files: u64,
    /// Entries that errored on the last pass.
    pub error_files: u64,
    /// Indexed entries now covered by exclusion patterns.
    pub excluded_indexed_files: u64,
    /// Unix seconds of last completed index pass; None =
    /// never indexed.
    pub last_indexed_at: Option<i64>,
    /// Schema version this root's segment was built with.
    pub schema_version: u32,
    /// Queries that hit this root recently (local counter).
    pub recent_query_hits: u64,
    /// Root currently reachable (volume mounted, etc.).
    pub available: bool,
}

impl RootState {
    pub fn new(label: &str, kind: RootKind) -> Self {
        Self {
            label: label.to_string(),
            kind,
            indexed_files: 0,
            changed_files: 0,
            error_files: 0,
            excluded_indexed_files: 0,
            last_indexed_at: None,
            schema_version: 0,
            recent_query_hits: 0,
            available: true,
        }
    }
    fn error_permille(&self) -> u32 {
        if self.indexed_files == 0 {
            // Errors with nothing indexed is maximal, not clean.
            return if self.error_files > 0 { 1000 } else { 0 };
        }
        ((self.error_files.min(self.indexed_files) as u128 * 1000) / self.indexed_files as u128)
            as u32
    }
    fn churn_permille(&self) -> u32 {
        if self.indexed_files == 0 {
            return if self.changed_files > 0 { 1000 } else { 0 };
        }
        ((self.changed_files as u128 * 1000) / self.indexed_files as u128).min(1000) as u32
    }
}

/// Machine conditions at plan time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceConditions {
    pub now: i64,
    pub on_battery: bool,
    /// User is actively using the machine (not idle).
    pub user_active: bool,
    /// Free disk bytes where the index lives.
    pub disk_free_bytes: u64,
    /// Current index size, bytes.
    pub index_bytes: u64,
}

impl Default for MaintenanceConditions {
    fn default() -> Self {
        Self {
            now: 0,
            on_battery: false,
            user_active: false,
            disk_free_bytes: u64::MAX,
            index_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaintenancePolicy {
    /// Age after which a root counts as stale.
    pub stale_after_secs: i64,
    /// Schema version the current build writes.
    pub current_schema_version: u32,
    pub rebuild_error_permille: u32,
    pub rebuild_churn_permille: u32,
    /// Run budget: max files processed in one run.
    pub max_files_per_run: u64,
    /// Run budget: max estimated milliseconds in one run.
    pub max_estimated_ms_per_run: u64,
    /// Estimate input, files/sec for incremental work.
    /// An assumption for budgeting, not a measured claim.
    pub estimated_files_per_sec: u64,
    /// Defer non-urgent work on battery.
    pub defer_on_battery: bool,
    /// Defer full rebuilds while the user is active
    /// (incremental refresh may still run).
    pub defer_rebuild_when_active: bool,
    /// Refuse rebuilds when free disk is below this
    /// multiple of current index size (per-mille; 1500 =
    /// need 1.5x the index size free for the swap).
    pub min_free_disk_permille_of_index: u32,
    /// Privacy exclusion patterns (see `pattern_matches`).
    pub exclusion_patterns: Vec<String>,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            current_schema_version: 1,
            rebuild_error_permille: DEFAULT_REBUILD_ERROR_PERMILLE,
            rebuild_churn_permille: DEFAULT_REBUILD_CHURN_PERMILLE,
            max_files_per_run: 50_000,
            max_estimated_ms_per_run: 120_000,
            estimated_files_per_sec: 2_000,
            defer_on_battery: true,
            defer_rebuild_when_active: true,
            min_free_disk_permille_of_index: 1500,
            exclusion_patterns: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- exclusions

/// Privacy exclusion matching over a root-relative label.
/// Component-glob grammar, deliberately small and auditable:
/// - A single-component pattern (`name`, `*.key`, `key*`,
///   `a*b`) matches any path component it glob-matches
///   (case-insensitive), so an excluded directory name or
///   suffix prunes the whole subtree under it. A bare `*`
///   is refused (it matches everything and is almost
///   certainly a mistake); a bare `**` is the explicit
///   match-everything form.
/// - A multi-component pattern is anchored at the label
///   root and matches a prefix of the label: everything
///   under a matched directory is excluded. `*` inside a
///   component matches any run of characters within that
///   one component (`private/*`, `private/*.key`); a whole
///   `**` component matches zero or more components
///   (`**/*.key` at any depth, `*.key/**` a root-level key
///   directory and its subtree, `private/**` the directory
///   itself and everything under it).
/// - `prefix/**` additionally matches at any depth (the
///   prefix directory wherever it sits), preserving the
///   long-standing form: `private/**` covers
///   `home/private/notes.txt`.
/// No other glob syntax (`?`, `[...]`, `{...}` are literal):
/// a pattern the user cannot predict is a privacy bug
/// waiting to happen. Callers checking a root itself (or
/// entries under a root whose own path completes a
/// multi-component pattern, e.g. root `.../private` with
/// `private/*.key`) must supply root-context labels; see
/// `index_executor`'s root-context matching.
pub fn pattern_matches(pattern: &str, label: &str) -> bool {
    let pattern_parts = prepare_pattern_parts(pattern);
    let label = PreparedExclusionLabel::new(label);
    pattern_parts_match(&pattern_parts, &label)
}

/// One folded path component. Folding is full Unicode
/// lowercase plus ß->ss and final-sigma -> sigma, matching
/// how the filesystems this guards fold names.
type FoldedComponent = Vec<char>;

fn fold_component(s: &str) -> FoldedComponent {
    let mut out: FoldedComponent = Vec::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, 'ß' | 'ẞ') {
            out.push('s');
            out.push('s');
        } else if c == 'ς' {
            // Final sigma: Σ lowercases to σ, so a
            // naturally spelled Greek exclusion ending
            // in ς must fold to the same form.
            out.push('σ');
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// Component grammar, not string grammar: redundant
/// separators, `.` components and a trailing slash spell
/// the same path, and a privacy exclusion must not be
/// evaded by respelling it. `..` stays a real component
/// (it changes where the path points).
fn folded_components(s: &str) -> Vec<FoldedComponent> {
    s.replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(fold_component)
        .collect()
}

/// A label folded once, so checking it against every
/// exclusion pattern (and every root-context prefix)
/// does not refold it per pattern. A child label is an
/// `Arc` node pointing at its parent's node plus only
/// its own folded components, so deriving a label for
/// every entry in a tree (or every row of a flat pass
/// sharing a cached parent) costs O(own components),
/// not a clone of the ancestor component list per entry.
/// Chains flatten into one shared component list past
/// [`MAX_LABEL_CHAIN`] parent hops, so component access
/// during matching stays bounded-hop instead of walking
/// one node per tree level; flattening is amortised
/// over the hops it replaces and matching already costs
/// O(depth) per pattern. Cloning a label is one `Arc`
/// bump. Equality is by folded components, never by
/// node shape: a child-built label equals the one-shot
/// fold of the joined spelling.
#[derive(Clone, Default)]
pub struct PreparedExclusionLabel {
    node: Option<Arc<LabelNode>>,
}

/// Parent hops allowed before a child chain flattens.
const MAX_LABEL_CHAIN: usize = 16;

#[derive(Debug)]
struct LabelNode {
    parent: Option<Arc<LabelNode>>,
    /// This node's own components, after the parent's.
    parts: Arc<[Arc<FoldedComponent>]>,
    /// Total components including ancestors.
    depth: usize,
    /// Parent hops from this node to the root node.
    chain: usize,
}

impl LabelNode {
    fn root(parts: Vec<Arc<FoldedComponent>>) -> Arc<Self> {
        let depth = parts.len();
        Arc::new(Self {
            parent: None,
            parts: parts.into(),
            depth,
            chain: 0,
        })
    }
}

impl PreparedExclusionLabel {
    pub fn new(label: &str) -> Self {
        if label.is_empty() {
            return Self::default();
        }
        let parts: Vec<Arc<FoldedComponent>> =
            folded_components(label).into_iter().map(Arc::new).collect();
        if parts.is_empty() {
            Self::default()
        } else {
            Self {
                node: Some(LabelNode::root(parts)),
            }
        }
    }

    /// Label for `name` under this label, folding only
    /// `name`. Exactly `new(&format!("{parent}/{name}"))`
    /// for the parent spelling this label was folded
    /// from: components fold independently, redundant
    /// separators and `.` components drop on both paths,
    /// and a backslash inside `name` splits the same way
    /// it does in the joined spelling.
    pub fn child(&self, name: &str) -> Self {
        let own: Vec<Arc<FoldedComponent>> =
            folded_components(name).into_iter().map(Arc::new).collect();
        if own.is_empty() {
            return self.clone();
        }
        let Some(parent) = &self.node else {
            return Self {
                node: Some(LabelNode::root(own)),
            };
        };
        let node = Arc::new(LabelNode {
            parent: Some(parent.clone()),
            depth: parent.depth + own.len(),
            chain: parent.chain + 1,
            parts: own.into(),
        });
        if node.chain > MAX_LABEL_CHAIN {
            Self {
                node: Some(LabelNode::root(node.flattened())),
            }
        } else {
            Self { node: Some(node) }
        }
    }

    fn part_count(&self) -> usize {
        self.node.as_ref().map_or(0, |node| node.depth)
    }

    fn part(&self, index: usize) -> &[char] {
        let mut node = self.node.as_deref().expect("part of empty label");
        loop {
            let parent_depth = node.depth - node.parts.len();
            if index >= parent_depth {
                return &node.parts[index - parent_depth];
            }
            node = node.parent.as_deref().expect("label chain depth");
        }
    }
}

impl LabelNode {
    /// Every component in order, ancestors first.
    fn flattened(&self) -> Vec<Arc<FoldedComponent>> {
        let mut slices: Vec<&[Arc<FoldedComponent>]> = Vec::new();
        let mut node = self;
        loop {
            slices.push(&node.parts);
            match &node.parent {
                Some(parent) => node = parent,
                None => break,
            }
        }
        let mut parts = Vec::with_capacity(self.depth);
        for slice in slices.iter().rev() {
            parts.extend(slice.iter().cloned());
        }
        parts
    }
}

impl PartialEq for PreparedExclusionLabel {
    fn eq(&self, other: &Self) -> bool {
        self.part_count() == other.part_count()
            && (0..self.part_count()).all(|i| self.part(i) == other.part(i))
    }
}

impl Eq for PreparedExclusionLabel {}

impl std::fmt::Debug for PreparedExclusionLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = (0..self.part_count())
            .map(|i| self.part(i).iter().collect())
            .collect();
        f.debug_struct("PreparedExclusionLabel")
            .field("parts", &parts)
            .finish()
    }
}

/// Borrowed view over a folded label's components, so
/// matching reads components in place instead of
/// collecting a fresh `Vec<&[char]>` for every entry
/// checked (once per `matches_label`, and again per
/// root-context prefix in `matches_prefixed`).
trait LabelParts {
    fn part_count(&self) -> usize;
    fn part(&self, index: usize) -> &[char];
}

impl LabelParts for PreparedExclusionLabel {
    fn part_count(&self) -> usize {
        PreparedExclusionLabel::part_count(self)
    }

    fn part(&self, index: usize) -> &[char] {
        PreparedExclusionLabel::part(self, index)
    }
}

/// `prefix` + `label` as one component sequence without
/// materialising the joined parts.
struct PrefixedLabel<'a> {
    prefix: &'a PreparedExclusionLabel,
    label: &'a PreparedExclusionLabel,
}

impl LabelParts for PrefixedLabel<'_> {
    fn part_count(&self) -> usize {
        self.prefix.part_count() + self.label.part_count()
    }

    fn part(&self, index: usize) -> &[char] {
        if index < self.prefix.part_count() {
            self.prefix.part(index)
        } else {
            self.label.part(index - self.prefix.part_count())
        }
    }
}

/// Most parent labels one flat pass (manifest diff /
/// query over up to 200k entries) caches. Past the cap
/// labels still fold correctly, just without caching,
/// so a hostile manifest cannot grow the cache without
/// bound; parents deeper than the component cap are
/// never cached for the same reason.
const MAX_CACHED_LABEL_PARENTS: usize = 8_192;
const MAX_CACHED_LABEL_PARENT_PARTS: usize = 64;

/// Folds flat relative-path labels for one pass,
/// caching each distinct parent directory's folded
/// label so entries sharing a parent (the common case
/// in a sorted manifest) fold only their own final
/// component instead of refolding every ancestor per
/// entry. Results are exactly
/// [`PreparedExclusionLabel::new`] per label.
#[derive(Debug, Default)]
pub struct ExclusionLabelFolder {
    parents: HashMap<Box<str>, PreparedExclusionLabel>,
}

impl ExclusionLabelFolder {
    pub fn label(&mut self, rel: &str) -> PreparedExclusionLabel {
        let Some((parent, name)) = rel.rsplit_once('/') else {
            return PreparedExclusionLabel::new(rel);
        };
        if let Some(parent_label) = self.parents.get(parent) {
            return parent_label.child(name);
        }
        let parent_label = PreparedExclusionLabel::new(parent);
        let label = parent_label.child(name);
        if self.parents.len() < MAX_CACHED_LABEL_PARENTS
            && parent_label.part_count() <= MAX_CACHED_LABEL_PARENT_PARTS
        {
            self.parents.insert(parent.into(), parent_label);
        }
        label
    }
}

/// Fold and normalise one pattern once: trim, unify
/// separators, drop redundant components, and collapse
/// consecutive `**` (semantically one, and a repeated-`**`
/// flood must not inflate the match DP table). Empty when
/// the pattern can never match.
fn prepare_pattern_parts(pattern: &str) -> Vec<FoldedComponent> {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_matches('/');
    if pattern.is_empty() {
        return Vec::new();
    }
    let mut parts: Vec<FoldedComponent> = Vec::new();
    for part in folded_components(pattern) {
        if part == ['*', '*'] && parts.last().is_some_and(|p| p == &['*', '*']) {
            continue;
        }
        parts.push(part);
    }
    parts
}

/// `*` glob within one component (both sides folded).
fn component_matches(pattern: &[char], component: &[char]) -> bool {
    if !pattern.contains(&'*') {
        return pattern == component;
    }
    // Classic two-pointer wildcard match over chars;
    // linear-ish, no recursion, bounded by component
    // length (labels and patterns are both capped by
    // callers before this is reached in bulk).
    let (mut pi, mut ci) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while ci < component.len() {
        if pi < pattern.len() && pattern[pi] == component[ci] {
            pi += 1;
            ci += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = pi;
            retry = ci;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            retry += 1;
            ci = retry;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Anchored match of `pattern` against a prefix of
/// `label` (a matched ancestor excludes its subtree).
/// `**` consumes zero or more components. Memoised on
/// (pattern, label) indices so multiple `**` cannot
/// blow up combinatorially on a hostile pattern.
fn anchored_matches<L: LabelParts>(pattern: &[FoldedComponent], label: &L) -> bool {
    // Iterative DP over (pattern, label) suffixes: a
    // hostile repeated-`**` pattern must not overflow
    // the stack via recursion. dp[li] = pattern[pi..]
    // matches a prefix of label[li..]. Rows live on the
    // stack for ordinary depths so checking an entry
    // allocates nothing; only a label deeper than the
    // stack rows falls back to heap rows, same DP.
    const STACK_PARTS: usize = 64;
    fn run<'a, L: LabelParts>(
        pattern: &[FoldedComponent],
        label: &L,
        mut dp: &'a mut [bool],
        mut next: &'a mut [bool],
    ) -> bool {
        let label_len = label.part_count();
        dp[..=label_len].fill(true);
        for pi in (0..pattern.len()).rev() {
            next[..=label_len].fill(false);
            if pattern[pi] == ['*', '*'] {
                // Zero components (dp[li]) or consume one
                // and stay (next[li+1]).
                for li in (0..=label_len).rev() {
                    next[li] = dp[li] || (li < label_len && next[li + 1]);
                }
            } else {
                for li in 0..label_len {
                    next[li] = component_matches(&pattern[pi], label.part(li)) && dp[li + 1];
                }
            }
            std::mem::swap(&mut dp, &mut next);
        }
        dp[0]
    }
    if label.part_count() <= STACK_PARTS {
        let mut dp = [false; STACK_PARTS + 1];
        let mut next = [false; STACK_PARTS + 1];
        run(pattern, label, &mut dp, &mut next)
    } else {
        let mut dp = vec![false; label.part_count() + 1];
        let mut next = vec![false; label.part_count() + 1];
        run(pattern, label, &mut dp, &mut next)
    }
}

fn pattern_parts_match<L: LabelParts>(pattern_parts: &[FoldedComponent], label_parts: &L) -> bool {
    if pattern_parts.is_empty() || label_parts.part_count() == 0 {
        return false;
    }
    if pattern_parts.len() == 1 {
        let only = &pattern_parts[0];
        if only == &['*'] {
            return false;
        }
        if only == &['*', '*'] {
            return true;
        }
        // Any component: `*.key` covers the dotfile named
        // `.key`, a `x.key` directory and everything under
        // it, not only a final file name.
        return (0..label_parts.part_count()).any(|i| component_matches(only, label_parts.part(i)));
    }
    if anchored_matches(pattern_parts, label_parts) {
        return true;
    }
    // Legacy any-depth form: `prefix/**` (literal prefix,
    // no other glob) matches the prefix directory wherever
    // it sits in the label.
    if pattern_parts.last().is_some_and(|c| c == &['*', '*'])
        && pattern_parts[..pattern_parts.len() - 1]
            .iter()
            .all(|c| !c.contains(&'*'))
    {
        let prefix = &pattern_parts[..pattern_parts.len() - 1];
        if !prefix.is_empty() && label_parts.part_count() >= prefix.len() {
            return (0..=label_parts.part_count() - prefix.len()).any(|start| {
                prefix
                    .iter()
                    .enumerate()
                    .all(|(i, pattern_part)| label_parts.part(start + i) == pattern_part.as_slice())
            });
        }
    }
    false
}

/// Exclusion patterns folded once for a whole scan /
/// diff / query / watch pass. Checking entries one by
/// one through [`exclusion_for`] refolded every pattern
/// (and the entry label, once per pattern and again per
/// root-context prefix) for every entry; preparing up
/// front keeps the exact [`pattern_matches`] semantics
/// while each pattern and each label folds exactly once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedExclusions {
    /// Folded parts per pattern, in policy order; empty
    /// parts never match (empty / over-long pattern).
    patterns: Vec<Vec<FoldedComponent>>,
    /// Any pattern spelled with a separator, by the
    /// historical test root-context prefixing keys on.
    has_multi_component: bool,
}

impl PreparedExclusions {
    pub fn new(patterns: &[String]) -> Self {
        Self {
            patterns: patterns
                .iter()
                .map(|p| prepare_exclusion_parts(p))
                .collect(),
            has_multi_component: patterns
                .iter()
                .any(|p| p.trim().trim_matches(['/', '\\']).contains(['/', '\\'])),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn has_multi_component(&self) -> bool {
        self.has_multi_component
    }

    /// Index of the first pattern covering `label_parts`.
    fn exclusion_index<L: LabelParts>(&self, label_parts: &L) -> Option<usize> {
        self.patterns
            .iter()
            .position(|parts| pattern_parts_match(parts, label_parts))
    }

    pub fn matches(&self, label: &str) -> bool {
        self.matches_label(&PreparedExclusionLabel::new(label))
    }

    pub fn matches_label(&self, label: &PreparedExclusionLabel) -> bool {
        !self.patterns.is_empty() && self.exclusion_index(label).is_some()
    }

    /// Match `prefix` + `label` as one component sequence
    /// (the root-context completion of a relative path)
    /// without formatting or refolding either side.
    pub fn matches_prefixed(
        &self,
        prefix: &PreparedExclusionLabel,
        label: &PreparedExclusionLabel,
    ) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        self.exclusion_index(&PrefixedLabel { prefix, label })
            .is_some()
    }
}

/// Fold one policy pattern for [`PreparedExclusions`],
/// honouring the [`exclusion_for`] length rule: every
/// supplied pattern is honoured (silently dropping
/// patterns past a count/length cap would leave the files
/// they were meant to exclude indexed and searchable — a
/// privacy leak, not a performance guard); only absurdly
/// long patterns, which cannot match any bounded label
/// this crate produces, are skipped, and then only after
/// collapsing spellings that are semantically shorter.
fn prepare_exclusion_parts(pattern: &str) -> Vec<FoldedComponent> {
    if !crate::char_count_exceeds(pattern, 8192) {
        return prepare_pattern_parts(pattern);
    }
    // A long pattern can still match: repeated `**/`
    // components collapse to one. Collapse consecutive
    // `**` components before judging length instead of
    // silently dropping the exclusion (a privacy leak).
    let mut parts: Vec<String> = Vec::new();
    for part in pattern.split(['/', '\\']) {
        // Semantically collapsing spellings must not drop
        // the exclusion: empty/`..`-free `.` components
        // and repeated `*` runs.
        if part.is_empty() || part == "." {
            continue;
        }
        if part.chars().all(|c| c == '*') && part.len() >= 2 {
            if parts.last().map(String::as_str) != Some("**") {
                parts.push("**".into());
            }
            continue;
        }
        let mut collapsed = String::new();
        let mut prev_star = false;
        for c in part.chars() {
            if c == '*' && prev_star {
                continue;
            }
            prev_star = c == '*';
            collapsed.push(c);
        }
        if collapsed == "**" && parts.last().map(String::as_str) == Some("**") {
            continue;
        }
        parts.push(collapsed);
    }
    let collapsed = parts.join("/");
    if !crate::char_count_exceeds(&collapsed, 8192) {
        prepare_pattern_parts(&collapsed)
    } else {
        Vec::new()
    }
}

/// First exclusion pattern covering `label`, if any.
/// Every supplied pattern is honoured: silently dropping
/// patterns past a count/length cap would leave the files
/// they were meant to exclude indexed and searchable (a
/// privacy leak, not a performance guard). Patterns are
/// trusted local policy, so matching cost linear in the
/// pattern count is the caller's own configuration choice;
/// only absurdly long patterns (which cannot match any
/// bounded label this crate produces) are skipped.
/// Bulk callers checking many labels against the same
/// patterns should prepare once with
/// [`PreparedExclusions`] instead of refolding per label.
pub fn exclusion_for<'a>(patterns: &'a [String], label: &str) -> Option<&'a str> {
    let prepared = PreparedExclusions::new(patterns);
    let label = PreparedExclusionLabel::new(label);
    prepared
        .exclusion_index(&label)
        .map(|i| patterns[i].as_str())
}

// ---------------------------------------------------------------- plan

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootAction {
    /// Fresh enough; do nothing this run.
    SkipFresh,
    /// Refresh changed entries only.
    Incremental,
    /// Rebuild the root's segment from scratch.
    FullRebuild,
    /// Remove excluded entries from the index (privacy;
    /// runs even on battery / while active).
    PurgeExcluded,
    /// Work is due but conditions say wait.
    Defer,
    /// Root unreachable; keep existing entries, retry later.
    Unavailable,
}

impl RootAction {
    pub fn id(self) -> &'static str {
        match self {
            Self::SkipFresh => "skip-fresh",
            Self::Incremental => "incremental",
            Self::FullRebuild => "full-rebuild",
            Self::PurgeExcluded => "purge-excluded",
            Self::Defer => "defer",
            Self::Unavailable => "unavailable",
        }
    }
    /// Privacy purges outrank everything: excluded entries
    /// must not stay searchable while other work queues.
    fn urgency(self) -> i64 {
        match self {
            Self::PurgeExcluded => 10_000,
            Self::FullRebuild => 1_000,
            Self::Incremental => 500,
            Self::Defer => 0,
            Self::Unavailable => -500,
            Self::SkipFresh => -1_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RootPlan {
    pub label: String,
    pub kind: RootKind,
    pub action: RootAction,
    /// Higher runs earlier. Deterministic; ties break on
    /// label so equal inputs give equal plans.
    pub priority: i64,
    /// Files this action would process (estimate input).
    pub estimated_files: u64,
    /// Estimated milliseconds at the policy rate.
    pub estimated_ms: u64,
    /// Seconds since last index; None = never indexed.
    pub age_secs: Option<i64>,
    pub staleness_permille: u32,
    pub reason: String,
}

impl RootPlan {
    pub fn label_line(&self) -> String {
        format!("{} {}: {}", self.action.id(), self.label, self.reason)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthGrade {
    Healthy,
    Fair,
    Stale,
    Unhealthy,
}

impl HealthGrade {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Fair => "fair",
            Self::Stale => "stale",
            Self::Unhealthy => "unhealthy",
        }
    }
    fn from_score(score: u32) -> Self {
        match score {
            85..=100 => Self::Healthy,
            65..=84 => Self::Fair,
            40..=64 => Self::Stale,
            _ => Self::Unhealthy,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexHealth {
    /// 0..=100 across all roots.
    pub score: u32,
    pub grade: HealthGrade,
    pub total_indexed_files: u64,
    pub total_changed_files: u64,
    pub total_error_files: u64,
    pub total_excluded_indexed_files: u64,
    pub never_indexed_roots: usize,
    pub stale_roots: usize,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaintenancePlan {
    /// Roots in run order (actionable first by priority).
    pub roots: Vec<RootPlan>,
    pub health: IndexHealth,
    pub warnings: Vec<String>,
    /// Budget actually consumed by planned work.
    pub planned_files: u64,
    pub planned_estimated_ms: u64,
    /// When the next root goes stale (unix secs), if any
    /// root is currently fresh; the host arms one timer.
    pub next_run_at: Option<i64>,
}

impl MaintenancePlan {
    pub fn actionable(&self) -> usize {
        self.roots
            .iter()
            .filter(|r| {
                matches!(
                    r.action,
                    RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
                )
            })
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "index maintenance: health {} ({}/100), {} root(s) actionable, ~{} file(s), ~{}ms estimated",
            self.health.grade.label(),
            self.health.score,
            self.actionable(),
            self.planned_files,
            self.planned_estimated_ms
        )
    }
}

// ---------------------------------------------------------------- planner

fn estimate_ms(files: u64, policy: &MaintenancePolicy) -> u64 {
    let rate = policy.estimated_files_per_sec.max(1);
    files.saturating_mul(1000) / rate
}

fn staleness_permille(age_secs: Option<i64>, policy: &MaintenancePolicy) -> u32 {
    match age_secs {
        None => 1000,
        Some(age) => {
            let horizon = policy.stale_after_secs.max(1) as i128;
            ((age.max(0) as i128 * 1000) / horizon).clamp(0, 1000) as u32
        }
    }
}

pub fn assess_index_health(
    roots: &[RootState],
    policy: &MaintenancePolicy,
    now: i64,
) -> IndexHealth {
    let mut health = IndexHealth {
        score: 100,
        grade: HealthGrade::Healthy,
        total_indexed_files: 0,
        total_changed_files: 0,
        total_error_files: 0,
        total_excluded_indexed_files: 0,
        never_indexed_roots: 0,
        stale_roots: 0,
        notes: Vec::new(),
    };
    let mut penalty: i64 = 0;
    for root in roots.iter().take(MAX_ROOTS) {
        health.total_indexed_files = health
            .total_indexed_files
            .saturating_add(root.indexed_files);
        health.total_changed_files = health
            .total_changed_files
            .saturating_add(root.changed_files);
        health.total_error_files = health.total_error_files.saturating_add(root.error_files);
        health.total_excluded_indexed_files = health
            .total_excluded_indexed_files
            .saturating_add(root.excluded_indexed_files);
        let age = root.last_indexed_at.map(|at| now.saturating_sub(at));
        if root.last_indexed_at.is_none() {
            health.never_indexed_roots += 1;
        }
        if staleness_permille(age, policy) >= 1000 || age.is_some_and(|a| a < -300) {
            health.stale_roots += 1;
        }
        // Per-root penalty, capped so one bad root cannot
        // zero an otherwise healthy index on its own.
        let mut root_penalty = (staleness_permille(age, policy) / 40) as i64; // 0..=25
        if age.is_some_and(|a| a < -300) {
            root_penalty += 25; // far-future timestamp: untrusted
        }
        root_penalty += (root.error_permille() / 20) as i64; // 0..=50
        if root.excluded_indexed_files > 0 {
            root_penalty += 15;
        }
        if root.schema_version != policy.current_schema_version && root.last_indexed_at.is_some() {
            root_penalty += 10;
        }
        penalty += root_penalty.min(40);
    }
    let root_count = roots.len().min(MAX_ROOTS).max(1) as i64;
    // Average penalty, but excluded-but-indexed entries are
    // a privacy fault and always cost extra, un-averaged.
    penalty = penalty / root_count;
    if health.total_excluded_indexed_files > 0 {
        penalty += 15;
        health.notes.push(format!(
            "{} excluded file(s) are still indexed and searchable; purge planned first",
            health.total_excluded_indexed_files
        ));
    }
    if health.never_indexed_roots > 0 {
        health.notes.push(format!(
            "{} root(s) have never been indexed",
            health.never_indexed_roots
        ));
    }
    if health.stale_roots > 0 {
        health.notes.push(format!(
            "{} root(s) are beyond the {}s staleness threshold",
            health.stale_roots,
            policy.stale_after_secs.max(0)
        ));
    }
    if roots.len() > MAX_ROOTS {
        health.notes.push(format!(
            "{} roots supplied; only the first {MAX_ROOTS} are considered",
            roots.len()
        ));
    }
    health.score = (100 - penalty).clamp(0, 100) as u32;
    health.grade = HealthGrade::from_score(health.score);
    health
}

/// Plan one maintenance run. Pure and deterministic.
pub fn plan_index_maintenance(
    roots: &[RootState],
    conditions: &MaintenanceConditions,
    policy: &MaintenancePolicy,
) -> MaintenancePlan {
    let health = assess_index_health(roots, policy, conditions.now);
    let mut warnings: Vec<String> = Vec::new();
    let mut plans: Vec<RootPlan> = Vec::new();
    let mut seen_labels: BTreeSet<String> = BTreeSet::new();
    let mut next_run_at: Option<i64> = None;

    // Disk guard for rebuilds: a rebuild writes a new
    // segment beside the old one before swapping.
    let rebuild_disk_ok = {
        let need = (conditions.index_bytes as u128
            * policy.min_free_disk_permille_of_index as u128)
            / 1000;
        conditions.disk_free_bytes as u128 >= need
    };

    for root in roots.iter().take(MAX_ROOTS) {
        let label: String = root.label.chars().take(MAX_LABEL_CHARS).collect();
        if !seen_labels.insert(label.to_ascii_lowercase()) {
            warnings.push(format!("duplicate root label {label:?} ignored"));
            continue;
        }
        let age = root
            .last_indexed_at
            .map(|at| conditions.now.saturating_sub(at));
        let stale_pm = staleness_permille(age, policy);
        let excluded_root = exclusion_for(&policy.exclusion_patterns, &label);
        let mut plan = RootPlan {
            label: label.clone(),
            kind: root.kind,
            action: RootAction::SkipFresh,
            priority: 0,
            estimated_files: 0,
            estimated_ms: 0,
            age_secs: age,
            staleness_permille: stale_pm,
            reason: String::new(),
        };

        // Decide the wanted action first, then apply
        // condition/budget deferrals to it.
        let (wanted, reason, files) = if root.excluded_indexed_files > 0 || excluded_root.is_some()
        {
            let files = if excluded_root.is_some() {
                root.indexed_files
            } else {
                root.excluded_indexed_files
            };
            (
                RootAction::PurgeExcluded,
                match excluded_root {
                    Some(p) => format!(
                        "root matches exclusion pattern {p:?}; its {} indexed file(s) must be purged",
                        root.indexed_files
                    ),
                    None => format!(
                        "{} indexed file(s) now match exclusion patterns and must be purged",
                        root.excluded_indexed_files
                    ),
                },
                files,
            )
        } else if !root.available {
            (
                RootAction::Unavailable,
                "root is not currently available; existing entries kept".to_string(),
                0,
            )
        } else if root.last_indexed_at.is_none() {
            (
                RootAction::FullRebuild,
                "never indexed; initial build".to_string(),
                root.changed_files.max(root.indexed_files),
            )
        } else if root.schema_version != policy.current_schema_version {
            (
                RootAction::FullRebuild,
                format!(
                    "segment schema v{} != current v{}; rebuild required",
                    root.schema_version, policy.current_schema_version
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if root.error_permille() >= policy.rebuild_error_permille && root.error_files > 0 {
            (
                RootAction::FullRebuild,
                format!(
                    "error ratio {} permille is at/above the {} permille rebuild threshold",
                    root.error_permille(),
                    policy.rebuild_error_permille
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if root.churn_permille() >= policy.rebuild_churn_permille && root.changed_files > 0 {
            (
                RootAction::FullRebuild,
                format!(
                    "churn {} permille is at/above the {} permille threshold; rebuilding is cheaper than incremental bookkeeping",
                    root.churn_permille(),
                    policy.rebuild_churn_permille
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if age.is_some_and(|a| a < -300) {
            // Far-future last-indexed is untrusted (clock
            // skew/hostile stats), never "fresh".
            (
                RootAction::Incremental,
                format!(
                    "last indexed {}s in the future; timestamp untrusted, refreshing",
                    age.unwrap_or(0).saturating_neg()
                ),
                root.changed_files,
            )
        } else if stale_pm >= 1000 || root.changed_files > 0 {
            (
                RootAction::Incremental,
                if root.changed_files > 0 {
                    format!("{} changed file(s) since last index", root.changed_files)
                } else {
                    format!(
                        "last indexed {}s ago, beyond the {}s threshold",
                        age.unwrap_or(0),
                        policy.stale_after_secs.max(0)
                    )
                },
                root.changed_files,
            )
        } else {
            (
                RootAction::SkipFresh,
                format!(
                    "indexed {}s ago; fresh for another {}s",
                    age.unwrap_or(0),
                    (policy.stale_after_secs.max(0) - age.unwrap_or(0)).max(0)
                ),
                0,
            )
        };

        plan.action = wanted;
        plan.reason = reason;
        plan.estimated_files = files;
        plan.estimated_ms = estimate_ms(files, policy);

        // Condition deferrals. Privacy purge is never
        // deferred: excluded entries staying searchable is
        // worse than battery/user-activity cost.
        if matches!(wanted, RootAction::Incremental | RootAction::FullRebuild) {
            if conditions.on_battery && policy.defer_on_battery {
                plan.action = RootAction::Defer;
                plan.reason = format!("{}; deferred while on battery", plan.reason);
            } else if wanted == RootAction::FullRebuild
                && conditions.user_active
                && policy.defer_rebuild_when_active
            {
                plan.action = RootAction::Defer;
                plan.reason = format!(
                    "{}; full rebuild deferred while the user is active",
                    plan.reason
                );
            } else if wanted == RootAction::FullRebuild && !rebuild_disk_ok {
                plan.action = RootAction::Defer;
                plan.reason = format!(
                    "{}; deferred: free disk is below {} permille of index size",
                    plan.reason, policy.min_free_disk_permille_of_index
                );
                warnings.push(format!(
                    "rebuild of {label:?} deferred for low disk; freeing space unblocks it"
                ));
            }
        }
        if plan.action == RootAction::Defer {
            plan.estimated_files = 0;
            plan.estimated_ms = 0;
        }

        // Priority: action urgency, then staleness, query
        // demand (log-ish via capped hits), and kind.
        plan.priority = plan.action.urgency()
            + stale_pm as i64
            + (root.recent_query_hits.min(1000) as i64) / 10
            + root.kind.priority_bonus();

        if plan.action == RootAction::SkipFresh {
            if let Some(at) = root.last_indexed_at {
                let due = at.saturating_add(policy.stale_after_secs.max(0));
                next_run_at = Some(match next_run_at {
                    Some(current) => current.min(due),
                    None => due,
                });
            }
        }
        plans.push(plan);
    }

    // Run order, then budget: walk in priority order and
    // defer whatever no longer fits, with the reason on the
    // root instead of a silent cut.
    plans.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.label.cmp(&b.label))
    });
    let mut planned_files: u64 = 0;
    let mut planned_ms: u64 = 0;
    for plan in &mut plans {
        if !matches!(
            plan.action,
            RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
        ) {
            continue;
        }
        // Purges ignore the budget: privacy first, and a
        // purge is deletion, not indexing work.
        if plan.action == RootAction::PurgeExcluded {
            planned_files = planned_files.saturating_add(plan.estimated_files);
            planned_ms = planned_ms.saturating_add(plan.estimated_ms);
            continue;
        }
        let over_files =
            planned_files.saturating_add(plan.estimated_files) > policy.max_files_per_run.max(1);
        let over_ms =
            planned_ms.saturating_add(plan.estimated_ms) > policy.max_estimated_ms_per_run.max(1);
        if (over_files || over_ms) && planned_files > 0 {
            plan.reason = format!(
                "{}; deferred: run budget ({} file(s) / {}ms) already committed",
                plan.reason, policy.max_files_per_run, policy.max_estimated_ms_per_run
            );
            plan.action = RootAction::Defer;
            plan.estimated_files = 0;
            plan.estimated_ms = 0;
            continue;
        }
        // A single root larger than the whole budget still
        // runs (splitting a root is the executor's job);
        // say so instead of deferring it forever.
        if over_files || over_ms {
            warnings.push(format!(
                "root {:?} alone exceeds the run budget; planned anyway so it cannot starve",
                plan.label
            ));
        }
        planned_files = planned_files.saturating_add(plan.estimated_files);
        planned_ms = planned_ms.saturating_add(plan.estimated_ms);
    }
    // Re-sort after budget deferrals so actionable work
    // stays ahead of deferred work in the reported order.
    plans.sort_by(|a, b| {
        b.action
            .urgency()
            .cmp(&a.action.urgency())
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.label.cmp(&b.label))
    });

    MaintenancePlan {
        roots: plans,
        health,
        warnings,
        planned_files,
        planned_estimated_ms: planned_ms,
        next_run_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn conditions() -> MaintenanceConditions {
        MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        }
    }

    fn root(label: &str, age_secs: i64, indexed: u64, changed: u64) -> RootState {
        let mut r = RootState::new(label, RootKind::Documents);
        r.indexed_files = indexed;
        r.changed_files = changed;
        r.last_indexed_at = Some(NOW - age_secs);
        r.schema_version = 1;
        r
    }

    #[test]
    fn fresh_root_skips_and_sets_next_run() {
        let roots = vec![root("Documents", 600, 1000, 0)];
        let plan = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].action, RootAction::SkipFresh);
        assert_eq!(plan.actionable(), 0);
        assert_eq!(plan.next_run_at, Some(NOW - 600 + DEFAULT_STALE_AFTER_SECS));
        assert_eq!(plan.health.grade, HealthGrade::Healthy);
    }

    #[test]
    fn stale_or_changed_root_gets_incremental() {
        let roots = vec![
            root("stale", DEFAULT_STALE_AFTER_SECS + 10, 1000, 0),
            root("changed", 60, 1000, 25),
        ];
        let plan = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert!(plan
            .roots
            .iter()
            .all(|r| r.action == RootAction::Incremental));
        // Stalest first.
        assert_eq!(plan.roots[0].label, "stale");
        assert_eq!(plan.planned_files, 25);
    }

    #[test]
    fn schema_drift_errors_and_churn_force_rebuild() {
        let mut schema = root("schema", 60, 1000, 0);
        schema.schema_version = 0;
        let mut errors = root("errors", 60, 1000, 0);
        errors.error_files = 200; // 200 permille >= 100
        let churn = root("churn", 60, 1000, 700); // 700 >= 600
        let never = RootState::new("never", RootKind::Apps);
        let plan = plan_index_maintenance(
            &[schema, errors, churn, never],
            &conditions(),
            &MaintenancePolicy::default(),
        );
        assert!(plan
            .roots
            .iter()
            .all(|r| r.action == RootAction::FullRebuild));
        assert_eq!(plan.health.never_indexed_roots, 1);
    }

    #[test]
    fn privacy_purge_outranks_and_never_defers() {
        let mut docs = root("Documents", DEFAULT_STALE_AFTER_SECS + 10, 5000, 500);
        docs.excluded_indexed_files = 12;
        let other = root("Apps", DEFAULT_STALE_AFTER_SECS + 10, 100, 10);
        let mut cond = conditions();
        cond.on_battery = true;
        cond.user_active = true;
        let plan = plan_index_maintenance(&[other, docs], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].label, "Documents");
        assert_eq!(plan.roots[0].action, RootAction::PurgeExcluded);
        // Non-privacy work defers on battery.
        assert_eq!(plan.roots[1].action, RootAction::Defer);
        assert!(plan.roots[1].reason.contains("battery"));
        assert!(plan.health.score <= 85);
    }

    #[test]
    fn excluded_root_label_plans_full_purge() {
        let policy = MaintenancePolicy {
            exclusion_patterns: vec![".ssh".into(), "*.key".into()],
            ..MaintenancePolicy::default()
        };
        let roots = vec![root("home/.ssh", 60, 40, 0), root("Documents", 60, 100, 0)];
        let plan = plan_index_maintenance(&roots, &conditions(), &policy);
        let ssh = plan.roots.iter().find(|r| r.label == "home/.ssh").unwrap();
        assert_eq!(ssh.action, RootAction::PurgeExcluded);
        assert_eq!(ssh.estimated_files, 40);
    }

    #[test]
    fn exclusion_pattern_forms() {
        assert!(pattern_matches(".git", "repo/.git/config"));
        assert!(pattern_matches(
            "node_modules",
            "a/node_modules/pkg/index.js"
        ));
        assert!(!pattern_matches(".git", "repo/.github/workflows"));
        assert!(pattern_matches("*.pem", "certs/server.pem"));
        assert!(!pattern_matches("*.pem", "certs/pem"));
        assert!(!pattern_matches("*", "anything"));
        assert!(pattern_matches("private/**", "private/notes/todo.txt"));
        assert!(pattern_matches("private/**", "home/private/notes.txt"));
        assert!(!pattern_matches("private/**", "home/privateer/notes.txt"));
        assert!(pattern_matches("Home/Secret", "home/secret/file.txt"));
        assert!(!pattern_matches("", "x"));
        assert!(!pattern_matches(".ssh", ""));
    }

    #[test]
    fn budget_defers_lower_priority_roots_with_reason() {
        let policy = MaintenancePolicy {
            max_files_per_run: 1000,
            ..MaintenancePolicy::default()
        };
        let mut hot = root("hot", DEFAULT_STALE_AFTER_SECS * 2, 5000, 900);
        hot.recent_query_hits = 900;
        let cold = root("cold", DEFAULT_STALE_AFTER_SECS + 1, 5000, 900);
        let plan = plan_index_maintenance(&[cold, hot], &conditions(), &policy);
        assert_eq!(plan.roots[0].label, "hot");
        assert_eq!(plan.roots[0].action, RootAction::Incremental);
        let cold_plan = plan.roots.iter().find(|r| r.label == "cold").unwrap();
        assert_eq!(cold_plan.action, RootAction::Defer);
        assert!(cold_plan.reason.contains("budget"));
        assert_eq!(plan.planned_files, 900);
    }

    #[test]
    fn oversized_single_root_still_plans() {
        let policy = MaintenancePolicy {
            max_files_per_run: 10,
            ..MaintenancePolicy::default()
        };
        let roots = vec![root("big", DEFAULT_STALE_AFTER_SECS + 1, 100_000, 50_000)];
        let plan = plan_index_maintenance(&roots, &conditions(), &policy);
        // Churn 500 permille < 600, so incremental, over
        // budget alone: planned with a warning, not starved.
        assert_eq!(plan.roots[0].action, RootAction::Incremental);
        assert!(plan.warnings.iter().any(|w| w.contains("starve")));
    }

    #[test]
    fn rebuild_defers_when_active_or_low_disk_but_incremental_runs() {
        let mut schema = root("schema", 60, 1000, 0);
        schema.schema_version = 0;
        let changed = root("changed", 60, 1000, 5);
        let mut cond = conditions();
        cond.user_active = true;
        let plan = plan_index_maintenance(
            &[schema.clone(), changed.clone()],
            &cond,
            &MaintenancePolicy::default(),
        );
        let by_label = |l: &str| plan.roots.iter().find(|r| r.label == l).unwrap().action;
        assert_eq!(by_label("schema"), RootAction::Defer);
        assert_eq!(by_label("changed"), RootAction::Incremental);
        // Low disk defers rebuild even when idle.
        cond.user_active = false;
        cond.index_bytes = 1_000_000;
        cond.disk_free_bytes = 100_000;
        let plan = plan_index_maintenance(&[schema], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].action, RootAction::Defer);
        assert!(plan.roots[0].reason.contains("disk"));
    }

    #[test]
    fn unavailable_root_keeps_entries_and_duplicates_ignored() {
        let mut gone = root("usb", DEFAULT_STALE_AFTER_SECS * 3, 100, 50);
        gone.available = false;
        gone.kind = RootKind::Removable;
        let dup = root("USB", 60, 100, 0);
        let plan =
            plan_index_maintenance(&[gone, dup], &conditions(), &MaintenancePolicy::default());
        assert_eq!(plan.roots.len(), 1);
        assert_eq!(plan.roots[0].action, RootAction::Unavailable);
        assert!(plan.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn health_score_drops_with_staleness_and_errors() {
        let mut bad = root("bad", DEFAULT_STALE_AFTER_SECS * 4, 1000, 500);
        bad.error_files = 500;
        bad.excluded_indexed_files = 3;
        let health = assess_index_health(&[bad], &MaintenancePolicy::default(), NOW);
        assert!(health.score < 65, "score {}", health.score);
        assert_eq!(health.stale_roots, 1);
        assert!(health.notes.iter().any(|n| n.contains("excluded")));
        let good = root("good", 60, 1000, 0);
        let health = assess_index_health(&[good], &MaintenancePolicy::default(), NOW);
        assert_eq!(health.score, 100);
        assert_eq!(health.grade, HealthGrade::Healthy);
    }

    #[test]
    fn deterministic_and_capped() {
        let roots: Vec<RootState> = (0..1000)
            .map(|i| root(&format!("root{i}"), DEFAULT_STALE_AFTER_SECS + i, 100, 1))
            .collect();
        let a = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        let b = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert_eq!(a, b);
        assert_eq!(a.roots.len(), MAX_ROOTS);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_pattern_backslash_dotfile_future_and_overflow() {
        // Windows-spelled patterns match like POSIX ones.
        assert!(pattern_matches("home\\secret", "home/secret/file.txt"));
        assert!(pattern_matches("private\\**", "private/notes.txt"));
        // `*.key` covers the dotfile literally named `.key`.
        assert!(pattern_matches("*.key", "certs/.key"));
        assert!(!pattern_matches("*.key", "certs/key"));
        // A last-indexed time far in the future is untrusted,
        // never "fresh".
        let mut future = RootState::new("future", RootKind::Documents);
        future.indexed_files = 10;
        future.last_indexed_at = Some(NOW + 86_400);
        future.schema_version = 1;
        let cond = MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        };
        let plan = plan_index_maintenance(&[future], &cond, &MaintenancePolicy::default());
        assert_ne!(plan.roots[0].action, RootAction::SkipFresh);
        // Hostile counts saturate instead of overflowing.
        let mut a = RootState::new("a", RootKind::Documents);
        a.indexed_files = u64::MAX;
        a.changed_files = u64::MAX;
        a.error_files = u64::MAX;
        a.excluded_indexed_files = u64::MAX;
        let mut b = a.clone();
        b.label = "b".into();
        let health =
            assess_index_health(&[a.clone(), b.clone()], &MaintenancePolicy::default(), NOW);
        assert_eq!(health.total_indexed_files, u64::MAX);
        let plan = plan_index_maintenance(&[a, b], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.planned_files, u64::MAX);
    }
    const NOW: i64 = 1_700_000_000;
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    #[test]
    fn chief0025_pattern_component_grammar_privacy() {
        // Privacy exclusions must not be evaded by spelling the
        // same path with redundant separators / dot components,
        // a trailing slash on the excluded directory itself, or
        // non-ASCII case folding.
        assert!(pattern_matches("*.key", "certs/x.key/"));
        assert!(pattern_matches("*.key", "certs/x.key/."));
        assert!(pattern_matches("private/**", "a/private"));
        assert!(pattern_matches("private/**", "a/private/"));
        assert!(pattern_matches("home/secret", "home//secret/id"));
        assert!(pattern_matches("home/secret", "home/./secret/id"));
        assert!(pattern_matches("home/secret", "./home/secret/id"));
        assert!(pattern_matches("straße/**", "STRASSE/id"));
        assert!(pattern_matches("strasse", "Straße/id"));
        assert!(pattern_matches("geheim", "GEHEIM/id"));
        // Anchoring / suffix exactness pins stay.
        assert!(!pattern_matches("home/secret", "x/home/secret"));
        assert!(!pattern_matches("*.key", "certs/x.key.bak"));
        assert!(!pattern_matches("private/**", "privatex/id"));
        assert!(!pattern_matches("private/**", "a/privatex"));
        assert!(!pattern_matches("home/secret", "home/../secret/id"));
    }
}

#[cfg(test)]
mod search2_tests {
    use super::*;
    #[test]
    fn exclusion_patterns_beyond_old_caps_still_enforced() {
        // A privacy pattern past the old 128-pattern /
        // 256-char caps must not be silently dropped.
        let mut patterns: Vec<String> = (0..200).map(|i| format!("dir{i}")).collect();
        patterns.push("*.key".into());
        assert_eq!(exclusion_for(&patterns, "certs/server.key"), Some("*.key"));
        let long = format!("{}/**", "a".repeat(300));
        assert!(exclusion_for(&[long], &format!("{}/file", "a".repeat(300))).is_some());
    }
}

#[cfg(test)]
mod exclusion_glob_tests {
    use super::*;

    #[test]
    fn component_globs_star_and_double_star() {
        // `**/*.key`: key files/dirs at any depth, and
        // everything under a key directory.
        assert!(pattern_matches("**/*.key", "server.key"));
        assert!(pattern_matches("**/*.key", "a/b/server.key"));
        assert!(pattern_matches("**/*.key", "a/b.key/inner.txt"));
        assert!(!pattern_matches("**/*.key", "a/server.key.bak"));
        assert!(!pattern_matches("**/*.key", "a/key"));
        // `*.key/**`: root-level key directory itself and
        // its subtree; anchored, so a nested key dir is
        // the `**/*.key` form's job, not this one's.
        assert!(pattern_matches("*.key/**", "server.key"));
        assert!(pattern_matches("*.key/**", "server.key/inner.txt"));
        assert!(!pattern_matches("*.key/**", "a/server.key/inner.txt"));
        assert!(!pattern_matches("*.key/**", "server.keyx/inner.txt"));
        // `private/*`: exactly one component under private,
        // plus everything below that component.
        assert!(pattern_matches("private/*", "private/notes"));
        assert!(pattern_matches("private/*", "private/notes/todo.txt"));
        assert!(!pattern_matches("private/*", "private"));
        assert!(!pattern_matches("private/*", "x/private/notes"));
        assert!(!pattern_matches("private/*", "privateer/notes"));
        // `*` inside a component, and mid-pattern `**`.
        assert!(pattern_matches("private/*.key", "private/server.key"));
        assert!(!pattern_matches("private/*.key", "private/server.txt"));
        assert!(pattern_matches("a/**/secret", "a/secret"));
        assert!(pattern_matches("a/**/secret", "a/b/c/secret/file"));
        assert!(!pattern_matches("a/**/secret", "a/b/public/file"));
        assert!(pattern_matches("backup-*", "x/backup-2024/f.txt"));
        assert!(pattern_matches("**", "anything/at/all"));
        // Anchoring pin: multi-component literal patterns
        // do not float to any depth (root-context handling
        // in the executor is what protects a root itself).
        assert!(!pattern_matches("home/secret", "x/home/secret"));
        assert!(pattern_matches("home/secret", "home/secret"));
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn repeated_globstar_no_stack_overflow() {
        assert!(pattern_matches(&"**/".repeat(100_000), "a/b"));
        assert!(pattern_matches("a/**/b", "a/x/y/b"));
        assert!(!pattern_matches("a/**/b", "a/x/y/c"));
    }

    #[test]
    fn errors_with_nothing_indexed_not_clean() {
        let mut r = RootState::new("fresh", RootKind::Documents);
        r.error_files = 3;
        assert_eq!(r.error_permille(), 1000);
    }
}

#[cfg(test)]
mod chief1011_prepared_exclusion_tests {
    use super::*;

    #[test]
    fn prepared_matches_exclusion_for_across_corpus() {
        // The prepared (fold-once) path must agree with
        // the one-shot path on every spelling: unicode
        // folding, globs, anchoring, empty/degenerate
        // patterns, and the over-long collapse rule.
        let patterns: Vec<String> = [
            "",
            "*",
            "**",
            ".ssh",
            "*.KEY",
            "straße/**",
            "οδος",
            "private/*.key",
            "**/*.pem",
            "home/secret",
            "a/**/b",
            "backup-*",
            "./only-dot-prefix",
            "trailing/",
        ]
        .iter()
        .map(|s| s.to_string())
        .chain([
            "**/".repeat(5_000),
            format!("{}/**", "x".repeat(9_000)),
            "*".repeat(9_000),
        ])
        .collect();
        let prepared = PreparedExclusions::new(&patterns);
        assert!(!prepared.is_empty());
        assert!(prepared.has_multi_component());
        let labels = [
            "",
            ".",
            "a/b",
            "repo/.SSH/config",
            "certs/server.key",
            "certs/server.key.bak",
            "STRASSE/id",
            "ΟΔΟΣ/file",
            "private/server.key",
            "x/private/server.key",
            "deep/nested/cert.pem",
            "home/secret/id",
            "x/home/secret/id",
            "a/b",
            "a/x/y/b",
            "x/backup-2024/f.txt",
            "only-dot-prefix/file",
            "trailing/file",
            "notes.txt",
        ];
        for label in labels {
            assert_eq!(
                prepared.matches(label),
                exclusion_for(&patterns, label).is_some(),
                "label {label:?}"
            );
            assert_eq!(
                prepared.matches_label(&PreparedExclusionLabel::new(label)),
                prepared.matches(label),
                "label {label:?}"
            );
        }
        // First-match order is preserved, not just any-match.
        let ordered: Vec<String> = vec!["*.key".into(), "certs/**".into()];
        assert_eq!(exclusion_for(&ordered, "certs/server.key"), Some("*.key"));
        // Single-component-only policy: no root-context
        // prefixes are needed, as before.
        let single = PreparedExclusions::new(&[".ssh".to_string(), "*.key".to_string()]);
        assert!(!single.has_multi_component());
        assert!(PreparedExclusions::default().is_empty());
        assert!(!PreparedExclusions::default().matches(".ssh/id"));
    }

    #[test]
    fn prepared_prefixed_matches_formatted_label() {
        // Root-context completion via folded parts must
        // equal matching the formatted `prefix/rel` label.
        let patterns: Vec<String> =
            vec!["private/*.key".into(), "home/secret".into(), "*.pem".into()];
        let prepared = PreparedExclusions::new(&patterns);
        for (prefix, rel) in [
            ("private", "server.key"),
            ("private", "notes.txt"),
            ("home", "secret/id"),
            ("x/home", "secret/id"),
            ("", "cert.pem"),
            (".", "cert.pem"),
            ("private", ""),
            ("", ""),
        ] {
            assert_eq!(
                prepared.matches_prefixed(
                    &PreparedExclusionLabel::new(prefix),
                    &PreparedExclusionLabel::new(rel),
                ),
                exclusion_for(&patterns, &format!("{prefix}/{rel}")).is_some(),
                "prefix {prefix:?} rel {rel:?}"
            );
        }
    }

    #[test]
    fn child_label_equals_joined_label() {
        // Incremental folding (tree walks) must produce
        // exactly the label the joined spelling folds to,
        // including unicode folds, redundant separators,
        // dot components, and backslashes inside a name.
        for (parent, name) in [
            ("", "notes.txt"),
            ("docs", "STRASSE.txt"),
            ("straße", "id"),
            ("ΟΔΟΣ", "file"),
            ("Äpfel", "Kuchen"),
            ("a//b/", "c"),
            ("a/./b", "c"),
            (".", "c"),
            ("a", "."),
            ("a", ""),
            ("", ""),
            ("a", "b\\c"),
            ("a\\b", "c"),
            ("private", "server.KEY"),
            ("x", ".."),
            ("..", "x"),
        ] {
            assert_eq!(
                PreparedExclusionLabel::new(parent).child(name),
                PreparedExclusionLabel::new(&format!("{parent}/{name}")),
                "parent {parent:?} name {name:?}"
            );
        }
        // Deep incremental chain equals one-shot fold.
        let mut label = PreparedExclusionLabel::default();
        for part in ["Home", "STRASSE", "ΟΔΟΣ", ".SSH", "id_rsa"] {
            label = label.child(part);
        }
        assert_eq!(
            label,
            PreparedExclusionLabel::new("Home/STRASSE/ΟΔΟΣ/.SSH/id_rsa")
        );
    }

    #[test]
    fn label_folder_equals_one_shot_across_pass() {
        // Flat-pass parent caching (diff/query) must
        // agree with one-shot folding and matching on
        // every label, in sorted-manifest order with
        // shared, nested, and revisited parents, and
        // past the cache cap.
        let patterns: Vec<String> = vec![
            ".ssh".into(),
            "*.key".into(),
            "private/*.pem".into(),
            "straße/**".into(),
        ];
        let prepared = PreparedExclusions::new(&patterns);
        let mut labels: Vec<String> = [
            "a.txt",
            "docs/a.txt",
            "docs/b.txt",
            "docs/sub/c.txt",
            "docs/z.txt",
            "private/cert.pem",
            "private/notes.txt",
            "repo/.SSH/config",
            "STRASSE/id",
            "x/server.key",
            "x/server.key.bak",
            "",
            ".",
            "a//b",
            "a/./b",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // More distinct parents than the cache cap:
        // uncached labels must still fold exactly.
        for i in 0..(MAX_CACHED_LABEL_PARENTS + 16) {
            labels.push(format!("dir{i}/file.txt"));
        }
        // A parent deeper than the cached-parts cap.
        labels.push(format!("{}/leaf.txt", vec!["d"; 80].join("/")));
        let mut folder = ExclusionLabelFolder::default();
        for label in &labels {
            let folded = folder.label(label);
            assert_eq!(
                folded,
                PreparedExclusionLabel::new(label),
                "label {label:?}"
            );
            assert_eq!(
                prepared.matches_label(&folded),
                exclusion_for(&patterns, label).is_some(),
                "label {label:?}"
            );
        }
        assert!(folder.parents.len() <= MAX_CACHED_LABEL_PARENTS);
    }

    #[test]
    fn deep_labels_match_across_stack_and_heap_dp_rows() {
        // Anchored matching reads label parts in place
        // (no per-entry parts Vec) and runs its DP on
        // stack rows up to 64 components, heap rows past
        // that; both sides of the boundary, and a
        // prefixed label crossing it, must agree with
        // matching the joined spelling.
        let patterns: Vec<String> = vec![
            "a/**/secret/*.key".into(),
            "private/**".into(),
            "*.pem".into(),
        ];
        let prepared = PreparedExclusions::new(&patterns);
        for depth in [0usize, 1, 60, 63, 64, 65, 80, 130] {
            let filler = vec!["d"; depth].join("/");
            for rel in [
                format!("a/{filler}/secret/server.key"),
                format!("a/{filler}/secret/notes.txt"),
                format!("x/{filler}/private/id"),
                format!("{filler}/cert.pem"),
                format!("{filler}/cert.txt"),
            ] {
                let rel = rel.replace("//", "/");
                assert_eq!(
                    prepared.matches_label(&PreparedExclusionLabel::new(&rel)),
                    exclusion_for(&patterns, &rel).is_some(),
                    "label {rel:?}"
                );
                // Split at a component boundary: the
                // prefixed view must equal the joined one.
                if let Some((prefix, rest)) = rel.split_once('/') {
                    assert_eq!(
                        prepared.matches_prefixed(
                            &PreparedExclusionLabel::new(prefix),
                            &PreparedExclusionLabel::new(rest),
                        ),
                        exclusion_for(&patterns, &rel).is_some(),
                        "prefixed {rel:?}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod chief1141_label_sharing_tests {
    use super::*;

    /// Reference fold: the pre-sharing representation
    /// (one flat component list per label), spelled out
    /// independently so child/flatten paths are checked
    /// against it rather than against themselves.
    fn reference_parts(label: &str) -> Vec<Vec<char>> {
        folded_components(label)
    }

    fn label_parts(label: &PreparedExclusionLabel) -> Vec<Vec<char>> {
        (0..label.part_count())
            .map(|i| label.part(i).to_vec())
            .collect()
    }

    #[test]
    fn child_shares_parent_node_instead_of_cloning_components() {
        // Structural proof of the elimination: a child's
        // parent pointer is the parent's node itself, and
        // cloning a label reuses the same node. The old
        // representation cloned the ancestor Vec (one Arc
        // bump per ancestor) for every entry.
        let parent = PreparedExclusionLabel::new("home/docs/private");
        let child = parent.child("notes.txt");
        assert!(Arc::ptr_eq(
            child.node.as_ref().unwrap().parent.as_ref().unwrap(),
            parent.node.as_ref().unwrap()
        ));
        let cloned = child.clone();
        assert!(Arc::ptr_eq(
            cloned.node.as_ref().unwrap(),
            child.node.as_ref().unwrap()
        ));
        // A name folding to no components is the same label.
        for name in ["", ".", "/", "./"] {
            assert!(Arc::ptr_eq(
                parent.child(name).node.as_ref().unwrap(),
                parent.node.as_ref().unwrap()
            ));
        }
        assert_eq!(
            label_parts(&child),
            reference_parts("home/docs/private/notes.txt")
        );
    }

    #[test]
    fn deep_child_chain_flattens_and_stays_equivalent() {
        // Past MAX_LABEL_CHAIN hops the chain flattens;
        // every intermediate label, flattened or not, must
        // equal the one-shot fold and match identically,
        // including unicode folds at depth.
        let patterns: Vec<String> = vec![
            "a/**/secret/*.key".into(),
            "straße/**".into(),
            "*.pem".into(),
        ];
        let prepared = PreparedExclusions::new(&patterns);
        let mut label = PreparedExclusionLabel::new("a");
        let mut spelling = "a".to_string();
        for depth in 0..(MAX_LABEL_CHAIN * 4) {
            let name = match depth % 5 {
                0 => "STRASSE",
                1 => "ΟΔΟΣ",
                2 => "secret",
                3 => "server.KEY",
                _ => "d",
            };
            label = label.child(name);
            spelling.push('/');
            spelling.push_str(name);
            assert_eq!(
                label_parts(&label),
                reference_parts(&spelling),
                "depth {depth}"
            );
            assert_eq!(label, PreparedExclusionLabel::new(&spelling));
            assert_eq!(
                prepared.matches_label(&label),
                exclusion_for(&patterns, &spelling).is_some(),
                "depth {depth}"
            );
            assert!(label.node.as_ref().unwrap().chain <= MAX_LABEL_CHAIN);
        }
        // Prefixed matching over a flattened label too.
        assert_eq!(
            prepared.matches_prefixed(&PreparedExclusionLabel::new("x"), &label),
            exclusion_for(&patterns, &format!("x/{spelling}")).is_some()
        );
    }

    #[test]
    fn many_entries_under_shared_parent_stay_linear_and_exact() {
        // Large-N: 50k entries under one deep shared
        // parent. Child derivation is O(own name) with a
        // shared parent node (asserted structurally on
        // samples), so the pass is linear in entries;
        // every label still equals its one-shot fold and
        // matches exactly as the joined spelling does.
        let parent_spelling = (0..32)
            .map(|i| format!("dir{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let parent = PreparedExclusionLabel::new(&parent_spelling);
        let patterns: Vec<String> = vec!["*.key".into(), "dir0/**/private".into()];
        let prepared = PreparedExclusions::new(&patterns);
        let mut folder = ExclusionLabelFolder::default();
        for i in 0..50_000usize {
            let name = if i % 7 == 0 {
                format!("server{i}.KEY")
            } else {
                format!("file{i}.txt")
            };
            let label = parent.child(&name);
            if i % 10_000 == 0 {
                assert!(Arc::ptr_eq(
                    label.node.as_ref().unwrap().parent.as_ref().unwrap(),
                    parent.node.as_ref().unwrap()
                ));
            }
            assert_eq!(label.part_count(), 33);
            assert_eq!(prepared.matches_label(&label), i % 7 == 0, "entry {i}");
            // The flat-pass folder over the same entries
            // agrees with the shared-parent child.
            let via_folder = folder.label(&format!("{parent_spelling}/{name}"));
            assert_eq!(via_folder, label, "entry {i}");
        }
    }

    #[test]
    fn empty_and_degenerate_labels_share_the_empty_form() {
        for spelling in ["", ".", "/", "./.", "\\\\"] {
            let label = PreparedExclusionLabel::new(spelling);
            assert_eq!(label, PreparedExclusionLabel::default(), "{spelling:?}");
            assert_eq!(label.part_count(), 0);
            assert_eq!(
                label.child("x"),
                PreparedExclusionLabel::new("x"),
                "{spelling:?}"
            );
        }
    }
}
