//! Snapshot / restore *planning*: manifests, diffs, integrity
//! verification planning, retention thinning and restore plans.
//!
//! Honesty boundary (same posture as the rest of crabby-recovery):
//! this module computes what *would* be captured, changed, kept,
//! pruned or restored, and verifies checksums of data it is handed.
//! It never copies, deletes or restores a single byte, and every
//! plan it produces says so. Execution needs a privileged helper
//! that does not exist yet; a plan is the reviewable artifact that
//! helper would one day consume.

use std::collections::BTreeMap;

use crate::{
    format_bytes, now_unix, redact_capped_head, sane_point_time, sanitize_text, RestorePoint,
    SnapshotKind,
};

/// Redact secrets from `s` BEFORE capping it: capping first
/// can cut a `password=...`/userinfo value in half and leave
/// the surviving prefix in the report, and can also hide the
/// key that would have triggered redaction. Sanitising runs
/// last so control/format characters introduced by neither
/// step survive into a report, step, blocker or `Debug`.
fn redacted_capped(s: &str, cap_chars: usize) -> String {
    const MARKER: &str = "...[truncated]";
    // Bounded wide head only: redacting the whole input
    // first copied a fabricated multi-MB string whole
    // before the cap ever ran. `beyond` records that the
    // original continued past the cap even when redaction
    // shrinkage makes the output look complete.
    let (redacted, beyond) = redact_capped_head(s, cap_chars);
    // Sanitize before capping: escaping after the cap let
    // format-char expansion blow past it.
    let sanitized = sanitize_text(&redacted);
    if !beyond && sanitized.chars().count() <= cap_chars {
        return sanitized;
    }
    // Truncation is marked, never silent, and the marker
    // is reserved inside the cap so callers' length bound
    // still holds.
    if cap_chars == 0 {
        return String::new();
    }
    if cap_chars < MARKER.len() {
        return "\u{2026}".to_string();
    }
    let mut head: String = sanitized.chars().take(cap_chars - MARKER.len()).collect();
    // Never cut inside a sanitize escape (`\`, `\u`,
    // `\u{1b`): a severed escape reads as literal text
    // the original never contained.
    while let Some(pos) = head.rfind('\\') {
        let suffix = &head[pos + 1..];
        let incomplete = suffix.is_empty()
            || suffix == "u"
            || (suffix.starts_with("u{")
                && !suffix.ends_with('}')
                && suffix[2..].chars().all(|c| c.is_ascii_hexdigit()));
        if !incomplete {
            break;
        }
        head.truncate(pos);
    }
    format!("{head}{MARKER}")
}

/// Bounded redacted rendering of a report list for `Debug`:
/// the structs' fields are public and may be hand-built with
/// secret-bearing strings, so `Debug` must not echo them raw
/// (nor walk an unbounded hand-built list).
fn redacted_list(list: &[String]) -> Vec<String> {
    list.iter()
        .take(MAX_REPORT_PATHS)
        .map(|s| redacted_capped(s, MAX_REPORT_PATH_CHARS))
        .collect()
}

/// One file in a snapshot manifest. `sha256_hex` is `None` when the
/// source provider did not record a checksum — verification then
/// reports the entry as unverifiable instead of pretending it
/// checked something.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix: i64,
    pub sha256_hex: Option<String>,
}

impl std::fmt::Debug for ManifestEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestEntry")
            .field("path", &redacted_capped(&self.path, 256))
            .field("size_bytes", &self.size_bytes)
            .field("modified_unix", &self.modified_unix)
            // A malformed "checksum" is arbitrary attacker
            // text, not a digest: never echo it raw.
            .field(
                "sha256_hex",
                &self.sha256_hex.as_deref().map(|h| redacted_capped(h, 128)),
            )
            .finish()
    }
}

impl ManifestEntry {
    /// Build an entry from in-memory contents, hashing with the
    /// workspace's audited pure-Rust SHA-256 (foundation::crypto).
    pub fn from_contents(path: &str, contents: &[u8], modified_unix: i64) -> Self {
        Self {
            path: path.to_string(),
            size_bytes: contents.len() as u64,
            modified_unix,
            sha256_hex: Some(sha256_hex(contents)),
        }
    }
}

/// SHA-256 of `data` as lower-case hex.
pub fn sha256_hex(data: &[u8]) -> String {
    foundation::audit::to_hex(&foundation::crypto::sha256(data))
}

/// A point-in-time file manifest for one snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    pub snapshot_id: String,
    pub created_unix: i64,
    pub entries: Vec<ManifestEntry>,
}

impl std::fmt::Debug for Manifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Count, not the entries themselves: a hostile
        // manifest must not turn a log line into a dump of
        // every path it carries.
        f.debug_struct("Manifest")
            .field("snapshot_id", &redacted_capped(&self.snapshot_id, 256))
            .field("created_unix", &self.created_unix)
            .field("entries_len", &self.entries.len())
            .finish()
    }
}

/// Hard cap on manifest entries considered by any audit, diff,
/// verify or restore plan. Entries past the cap are not silently
/// dropped: every report carries `truncated` and plans block on
/// it, so a hostile or corrupt manifest cannot pin unbounded
/// clones/sorts or smuggle unexamined entries into a plan.
pub const MAX_MANIFEST_ENTRIES: usize = 65_536;
/// Hard cap on paths in any single report list. Counts beside
/// the lists are exact (distinct paths among considered
/// entries); only the spelled-out examples are capped, and the
/// cap is applied before cloning or sorting, never after.
pub const MAX_REPORT_PATHS: usize = 1_024;
/// Hard cap on characters per reported path.
pub const MAX_REPORT_PATH_CHARS: usize = 1_024;
/// Hard cap on a manifest path's bytes for alias computation;
/// longer paths are invalid and refused without building an
/// alias key from them.
pub const MAX_MANIFEST_PATH_BYTES: usize = 4_096;

impl Manifest {
    pub fn total_bytes(&self) -> u64 {
        // Saturating: hostile sizes must not overflow-panic or wrap.
        self.considered()
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes))
    }
    /// Entries past [`MAX_MANIFEST_ENTRIES`] were not examined.
    pub fn entries_truncated(&self) -> bool {
        self.entries.len() > MAX_MANIFEST_ENTRIES
    }
    fn considered(&self) -> &[ManifestEntry] {
        &self.entries[..self.entries.len().min(MAX_MANIFEST_ENTRIES)]
    }
    /// Paths appearing more than once (sorted, unique, capped
    /// at [`MAX_REPORT_PATHS`]; see `duplicate_path_count` for
    /// the exact count). A duplicate is reported, never
    /// silently collapsed. Exact duplicates AND aliases that
    /// collide on the filesystems a restore may land on:
    /// case-insensitive (Windows/macOS), separator-insensitive,
    /// trailing dot/space stripping (Windows), and decomposed
    /// vs precomposed accents (macOS). Two entries that would
    /// write the same file are duplicates, however spelled.
    pub fn duplicate_paths(&self) -> Vec<String> {
        self.audit().duplicate_paths
    }
    pub fn duplicate_path_count(&self) -> usize {
        self.audit().duplicate_count
    }
    /// Entries whose recorded checksum is present but malformed
    /// (not 64 lower-case hex): present-but-unusable is not
    /// "checksummed", and must never verify or diff as equal.
    pub fn malformed_checksum_paths(&self) -> Vec<String> {
        self.audit().malformed_paths
    }
    pub fn malformed_checksum_count(&self) -> usize {
        self.audit().malformed_count
    }
    /// Paths that escape the snapshot root or are unusable:
    /// absolute, `..` components, empty, or control characters.
    /// Manifest paths are relative to the snapshot root.
    pub fn invalid_paths(&self) -> Vec<String> {
        self.audit().invalid_paths
    }
    pub fn invalid_path_count(&self) -> usize {
        self.audit().invalid_count
    }
    /// Paths colliding with an ancestor/descendant entry
    /// (`a` beside `a/b`, alias spellings included): one entry
    /// claims a file where another needs a directory, so a
    /// restore cannot write both.
    pub fn ancestor_collision_paths(&self) -> Vec<String> {
        self.audit().ancestor_paths
    }
    pub fn ancestor_collision_count(&self) -> usize {
        self.audit().ancestor_count
    }
    pub fn checksummed_entries(&self) -> usize {
        self.considered()
            .iter()
            .filter(|e| e.sha256_hex.as_deref().is_some_and(valid_sha256_hex))
            .count()
    }
    /// Canonical content digest over considered entries:
    /// same snapshot id with a different digest is a
    /// different snapshot, however times/counts line up.
    pub fn content_digest(&self) -> String {
        // Streaming, length-prefixed hashing over borrowed
        // entries: formatting/cloning every path and
        // (unbounded, possibly malformed) checksum into rows
        // and joining them duplicated hostile input in memory.
        // Entries past the examination cap are hashed too, in
        // order, after a tail marker: two manifests differing
        // only past the cap must not share a digest a plan
        // could be rebound across.
        fn field(hasher: &mut foundation::crypto::Sha256, bytes: &[u8]) {
            hasher.update(&(bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }
        fn entry(hasher: &mut foundation::crypto::Sha256, e: &ManifestEntry) {
            field(hasher, e.path.as_bytes());
            hasher.update(&e.size_bytes.to_be_bytes());
            hasher.update(&e.modified_unix.to_be_bytes());
            match &e.sha256_hex {
                Some(h) => {
                    hasher.update(&[1]);
                    field(hasher, h.as_bytes());
                }
                None => hasher.update(&[0]),
            }
        }
        let mut hasher = foundation::crypto::Sha256::new();
        hasher.update(&self.created_unix.to_be_bytes());
        hasher.update(&(self.entries.len() as u64).to_be_bytes());
        let mut considered: Vec<&ManifestEntry> = self.considered().iter().collect();
        considered.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then(a.size_bytes.cmp(&b.size_bytes))
                .then(a.modified_unix.cmp(&b.modified_unix))
                .then(a.sha256_hex.cmp(&b.sha256_hex))
        });
        for e in considered {
            entry(&mut hasher, e);
        }
        let tail = &self.entries[self.considered().len()..];
        if !tail.is_empty() {
            hasher.update(b"past-cap-tail");
            for e in tail {
                entry(&mut hasher, e);
            }
        }
        foundation::audit::to_hex(&hasher.finalize())
    }
    fn by_path(&self) -> BTreeMap<&str, &ManifestEntry> {
        // First occurrence wins; duplicates are reported via
        // duplicate_paths(), not collapsed silently.
        let mut map = BTreeMap::new();
        for e in self.considered() {
            map.entry(e.path.as_str()).or_insert(e);
        }
        map
    }
    fn audit(&self) -> ManifestAudit {
        ManifestAudit::of(self)
    }
}

/// One pass over the considered entries computing every refusal
/// set uncapped (bounded by the entry/path caps) plus capped
/// report lists with exact counts. Refusal decisions in diff,
/// verify and plan_restore read these sets, never the capped
/// lists — capping a report must not un-refuse the entries
/// past the cap.

/// Aliases that are a proper component-prefix of another
/// alias, or have such an ancestor. Sorted-stack scan:
/// hashing every ancestor prefix of every alias was
/// quadratic in path length (~16 GiB of prefix hashing for
/// 4096 deep 4 KiB paths).
fn ancestor_collision_aliases<'a>(
    aliases: impl Iterator<Item = &'a String>,
) -> std::collections::HashSet<String> {
    let mut sorted: Vec<&str> = aliases.map(|a| a.as_str()).collect();
    // Component-wise order, not byte order: "a-b/c" sorts
    // between "a" and "a/b" bytewise ('-' < '/') and would
    // evict the ancestor from the stack before its children.
    sorted.sort_by(|x, y| x.split('/').cmp(y.split('/')));
    sorted.dedup();
    // Involved ancestors tracked by reference: cloning and
    // hashing every stack ancestor for every leaf was
    // quadratic in clones (chain aliases + many leaves).
    let mut involved_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Each stack entry carries whether it is already marked
    // involved: re-inserting every ancestor for every leaf
    // under a deep chain was quadratic in hash inserts
    // (deep chain + tens of thousands of leaves). An alias is
    // pushed once, so flagging bounds marking to O(n).
    let mut stack: Vec<(&str, bool)> = Vec::new();
    for alias in sorted {
        while let Some(&(top, _)) = stack.last() {
            if alias.len() > top.len()
                && alias.starts_with(top)
                && alias.as_bytes()[top.len()] == b'/'
            {
                break;
            }
            stack.pop();
        }
        if !stack.is_empty() {
            for entry in &mut stack {
                if !entry.1 {
                    entry.1 = true;
                    involved_refs.insert(entry.0);
                }
            }
            involved_refs.insert(alias);
        }
        stack.push((alias, false));
    }
    involved_refs.into_iter().map(str::to_string).collect()
}

struct ManifestAudit {
    entries_truncated: bool,
    duplicate_paths: Vec<String>,
    duplicate_count: usize,
    invalid_paths: Vec<String>,
    invalid_count: usize,
    malformed_paths: Vec<String>,
    malformed_count: usize,
    ancestor_paths: Vec<String>,
    ancestor_count: usize,
    /// Alias keys refused outright: duplicate aliases and
    /// ancestor-collision aliases.
    refused_aliases: std::collections::HashSet<String>,
    report_truncated: bool,
}

impl ManifestAudit {
    fn of(manifest: &Manifest) -> Self {
        let entries = manifest.considered();
        let mut alias_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        // Alias per entry, computed once; `None` for over-long
        // paths (invalid and refused without an alias key).
        let mut aliases: Vec<Option<String>> = Vec::with_capacity(entries.len());
        for e in entries {
            let alias = if e.path.len() <= MAX_MANIFEST_PATH_BYTES {
                let alias = path_alias_key(&e.path);
                *alias_counts.entry(alias.clone()).or_default() += 1;
                Some(alias)
            } else {
                None
            };
            aliases.push(alias);
        }
        let duplicate_aliases: std::collections::HashSet<&str> = alias_counts
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(a, _)| a.as_str())
            .collect();
        // Ancestor collisions: an alias that is a proper
        // component-prefix of another alias.
        let ancestor_aliases = ancestor_collision_aliases(alias_counts.keys());
        let mut duplicate_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut invalid_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut malformed_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut ancestor_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (e, alias) in entries.iter().zip(&aliases) {
            if let Some(alias) = alias {
                if duplicate_aliases.contains(alias.as_str()) {
                    duplicate_refs.insert(e.path.as_str());
                }
                if ancestor_aliases.contains(alias) {
                    ancestor_refs.insert(e.path.as_str());
                }
            }
            if !manifest_path_ok(&e.path) {
                invalid_refs.insert(e.path.as_str());
            }
            if e.sha256_hex
                .as_deref()
                .is_some_and(|h| !valid_sha256_hex(h))
            {
                malformed_refs.insert(e.path.as_str());
            }
        }
        let (duplicate_paths, duplicate_count) = capped_report(duplicate_refs);
        let (invalid_paths, invalid_count) = capped_report(invalid_refs);
        let (malformed_paths, malformed_count) = capped_report(malformed_refs);
        let (ancestor_paths, ancestor_count) = capped_report(ancestor_refs);
        let report_truncated = manifest.entries_truncated()
            || duplicate_count > duplicate_paths.len()
            || invalid_count > invalid_paths.len()
            || malformed_count > malformed_paths.len()
            || ancestor_count > ancestor_paths.len();
        let mut refused_aliases: std::collections::HashSet<String> =
            duplicate_aliases.iter().map(|a| a.to_string()).collect();
        refused_aliases.extend(ancestor_aliases);
        Self {
            entries_truncated: manifest.entries_truncated(),
            duplicate_paths,
            duplicate_count,
            invalid_paths,
            invalid_count,
            malformed_paths,
            malformed_count,
            ancestor_paths,
            ancestor_count,
            refused_aliases,
            report_truncated,
        }
    }

    /// An entry a restore must not write: invalid/escaping,
    /// a duplicate alias, or an ancestor collision. Decided
    /// from the uncapped sets, never the capped report lists.
    fn refuses(&self, entry: &ManifestEntry) -> bool {
        entry
            .sha256_hex
            .as_deref()
            .is_some_and(|h| !valid_sha256_hex(h))
            || !manifest_path_ok(&entry.path)
            || entry.path.len() > MAX_MANIFEST_PATH_BYTES
            || self.refused_aliases.contains(&path_alias_key(&entry.path))
    }
}

/// Exact distinct count plus the smallest [`MAX_REPORT_PATHS`]
/// spellings, selected with a bounded set so neither cloning
/// nor sorting ever sees the uncapped collection. Reported
/// paths are character-capped; the count is not.
fn capped_report<'a>(refs: impl IntoIterator<Item = &'a str>) -> (Vec<String>, usize) {
    let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in refs {
        distinct.insert(r);
    }
    capped_report_distinct(&distinct)
}

fn capped_report_distinct(distinct: &std::collections::HashSet<&str>) -> (Vec<String>, usize) {
    let count = distinct.len();
    // Bounded selection of the smallest spellings: the set
    // never holds more than the cap plus one candidate.
    let mut smallest: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for r in distinct {
        if smallest.len() < MAX_REPORT_PATHS {
            smallest.insert(r);
        } else if let Some(&largest) = smallest.iter().next_back() {
            if *r < largest {
                smallest.remove(largest);
                smallest.insert(r);
            }
        }
    }
    let list = smallest
        .into_iter()
        .map(|p| redacted_capped(p, MAX_REPORT_PATH_CHARS))
        .collect();
    (list, count)
}

pub fn valid_sha256_hex(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn path_alias_key(path: &str) -> String {
    // Fold spellings that collide on case-insensitive /
    // normalization-insensitive filesystems a restore may land
    // on: case, precomposed vs decomposed accents (Latin-1 and
    // Latin Extended-A), ß/ss, æ/ae, œ/oe, ligatures, and
    // fullwidth ASCII. Two entries that would write the same
    // file are duplicates, however spelled.
    fn fold(c: char, out: &mut String) {
        // Fullwidth ASCII folds to ASCII (incl. separators,
        // handled by the split below via their folded form).
        let c = if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
            char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
        } else {
            c
        };
        for c in c.to_lowercase() {
            match c {
                // Combining marks: decomposed accents alias the
                // precomposed spelling folded below.
                '\u{300}'..='\u{36f}'
                | '\u{1ab0}'..='\u{1aff}'
                | '\u{1dc0}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20ff}'
                | '\u{fe20}'..='\u{fe2f}' => {}
                '\u{df}' => out.push_str("ss"),
                '\u{3c2}' => out.push('\u{3c3}'),
                '\u{131}' => out.push('i'),
                '\u{e6}' => out.push_str("ae"),
                '\u{153}' => out.push_str("oe"),
                '\u{133}' => out.push_str("ij"),
                '\u{fe}' => out.push_str("th"),
                '\u{fb00}' => out.push_str("ff"),
                '\u{fb01}' => out.push_str("fi"),
                '\u{fb02}' => out.push_str("fl"),
                '\u{fb03}' => out.push_str("ffi"),
                '\u{fb04}' => out.push_str("ffl"),
                '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
                '\u{e0}'..='\u{e5}' | '\u{100}'..='\u{105}' => out.push('a'),
                '\u{e7}' | '\u{106}'..='\u{10d}' => out.push('c'),
                '\u{f0}' | '\u{10e}'..='\u{111}' => out.push('d'),
                '\u{e8}'..='\u{eb}' | '\u{112}'..='\u{11b}' => out.push('e'),
                '\u{11c}'..='\u{123}' => out.push('g'),
                '\u{124}'..='\u{127}' => out.push('h'),
                '\u{ec}'..='\u{ef}' | '\u{128}'..='\u{131}' => out.push('i'),
                '\u{134}' | '\u{135}' => out.push('j'),
                '\u{136}'..='\u{138}' => out.push('k'),
                '\u{139}'..='\u{142}' => out.push('l'),
                '\u{f1}' | '\u{143}'..='\u{14b}' => out.push('n'),
                '\u{f2}'..='\u{f6}' | '\u{f8}' | '\u{14c}'..='\u{151}' => out.push('o'),
                '\u{154}'..='\u{159}' => out.push('r'),
                '\u{15a}'..='\u{161}' | '\u{17f}' => out.push('s'),
                '\u{162}'..='\u{167}' => out.push('t'),
                '\u{f9}'..='\u{fc}' | '\u{168}'..='\u{173}' => out.push('u'),
                '\u{174}' | '\u{175}' => out.push('w'),
                '\u{fd}' | '\u{ff}' | '\u{176}'..='\u{178}' => out.push('y'),
                '\u{179}'..='\u{17e}' => out.push('z'),
                // Greek precomposed tonos folds to the base
                // letter (decomposed spelling strips the mark).
                '\u{3ac}' => out.push('\u{3b1}'),
                '\u{3ad}' => out.push('\u{3b5}'),
                '\u{3ae}' => out.push('\u{3b7}'),
                '\u{3af}' | '\u{390}' => out.push('\u{3b9}'),
                '\u{3cc}' => out.push('\u{3bf}'),
                '\u{3cd}' | '\u{3b0}' => out.push('\u{3c5}'),
                '\u{3ce}' => out.push('\u{3c9}'),
                '\u{1f00}'..='\u{1f07}'
                | '\u{1f70}'..='\u{1f71}'
                | '\u{1f80}'..='\u{1f87}'
                | '\u{1fb0}'..='\u{1fb7}' => out.push('\u{3b1}'),
                '\u{1f10}'..='\u{1f17}' | '\u{1f72}'..='\u{1f73}' => out.push('\u{3b5}'),
                '\u{1f20}'..='\u{1f27}'
                | '\u{1f74}'..='\u{1f75}'
                | '\u{1f90}'..='\u{1f97}'
                | '\u{1fc2}'..='\u{1fc7}' => out.push('\u{3b7}'),
                '\u{1f30}'..='\u{1f37}' | '\u{1f76}'..='\u{1f77}' | '\u{1fd0}'..='\u{1fd7}' => {
                    out.push('\u{3b9}')
                }
                '\u{1f40}'..='\u{1f47}' | '\u{1f78}'..='\u{1f79}' => out.push('\u{3bf}'),
                '\u{1f50}'..='\u{1f57}' | '\u{1f7a}'..='\u{1f7b}' | '\u{1fe0}'..='\u{1fe7}' => {
                    out.push('\u{3c5}')
                }
                '\u{1f60}'..='\u{1f67}'
                | '\u{1f7c}'..='\u{1f7d}'
                | '\u{1fa0}'..='\u{1fa7}'
                | '\u{1ff2}'..='\u{1ff7}' => out.push('\u{3c9}'),
                // Hangul syllable decomposes algorithmically
                // to its jamo sequence, aliasing the jamo
                // spelling on normalization-insensitive APFS.
                '\u{ac00}'..='\u{d7a3}' => {
                    let idx = c as u32 - 0xac00;
                    let l = 0x1100 + idx / 588;
                    let v = 0x1161 + (idx % 588) / 28;
                    let t = idx % 28;
                    if let Some(ch) = char::from_u32(l) {
                        out.push(ch);
                    }
                    if let Some(ch) = char::from_u32(v) {
                        out.push(ch);
                    }
                    if t > 0 {
                        if let Some(ch) = char::from_u32(0x11a7 + t) {
                            out.push(ch);
                        }
                    }
                }
                c => out.push(c),
            }
        }
    }
    path.split(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
        .map(|part| {
            let mut key = String::new();
            for c in part.trim_end_matches(['.', ' ']).chars() {
                fold(c, &mut key);
            }
            key
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// `NAME~<digit>` / `NAME~<digit>.EXT` 8.3 alias shape.
fn is_short_name_alias(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("");
    let Some((base, tail)) = stem.rsplit_once('~') else {
        return false;
    };
    !base.is_empty()
        && base.len() <= 6
        && !tail.is_empty()
        && tail.len() <= 4
        && tail.bytes().all(|b| b.is_ascii_digit())
}

pub fn manifest_path_ok(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_MANIFEST_PATH_BYTES {
        return false;
    }
    // ':' (ADS/drive) and the rest of the Windows-invalid set:
    // a restore landing on Windows cannot create these names,
    // so the manifest entry is invalid, not merely unusual.
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains([':', '<', '>', '"', '|', '?', '*'])
    {
        return false;
    }
    if path
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return false;
    }
    // Alias folding covers Latin precomposed/combining only.
    // A path carrying combining marks, or precomposed letters
    // outside that coverage (Greek/Cyrillic tonos/breve etc.),
    // can alias a differently-spelled twin on a
    // normalization-insensitive filesystem while folding to a
    // distinct key here: fail closed instead of verifying
    // both spellings as distinct files.
    if path.chars().any(|c| {
        matches!(c, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
            || (c as u32) >= 0x370 && (c as u32) <= 0x52f && c.is_alphabetic()
    }) {
        // Combining marks after a Latin base are folded
        // correctly; only refuse when a non-Latin letter is
        // present or a mark follows a non-Latin base. The
        // simple rule above would refuse plain Greek names,
        // so refine: refuse only if any combining mark is
        // present alongside a non-Latin letter, or the path
        // mixes precomposed non-Latin letters that have
        // canonical decompositions we cannot fold. Plain
        // non-Latin names without marks are accepted.
        let has_mark = path.chars().any(|c| {
            matches!(c, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
        });
        let has_non_latin = path
            .chars()
            .any(|c| (0x370..=0x52f).contains(&(c as u32)) && c.is_alphabetic());
        if has_mark && has_non_latin {
            return false;
        }
        // Precomposed Greek/Cyrillic letters with canonical
        // decompositions (tonos/dialytika/breve families):
        // their decomposed twins fold differently here.
        if path.chars().any(|c| {
            matches!(c, '\u{386}' | '\u{388}'..='\u{38a}' | '\u{38c}' | '\u{38e}'..='\u{390}' | '\u{3ac}'..='\u{3b0}' | '\u{3ca}'..='\u{3d7}' | '\u{400}'..='\u{40f}' | '\u{419}' | '\u{439}' | '\u{450}'..='\u{45f}')
        }) {
            return false;
        }
    }
    // Canonical-decomposition families the alias fold does
    // not cover (Latin Extended Additional, Greek Extended,
    // Hangul syllables/jamo, Indic precomposed nukta forms):
    // a decomposed twin aliases these on APFS while folding
    // to a distinct key here. Fail closed.
    if path.chars().any(|c| {
        matches!(c,
            '\u{180}'..='\u{24f}'
            | '\u{1e00}'..='\u{1fff}'
            | '\u{fb1d}'..='\u{fb4f}'
            | '\u{531}'..='\u{58f}'
            | '\u{f00}'..='\u{fff}'
            | '\u{1100}'..='\u{11ff}'
            | '\u{ac00}'..='\u{d7af}'
            | '\u{958}'..='\u{95f}'
            | '\u{9dc}'..='\u{9dd}'
            | '\u{a33}' | '\u{a36}' | '\u{a59}'..='\u{a5e}'
            | '\u{b5c}'..='\u{b5d}')
            // Combining marks outside the folded ranges.
            || matches!(c,
                '\u{483}'..='\u{489}' | '\u{591}'..='\u{5bd}' | '\u{5bf}'
                | '\u{5c1}'..='\u{5c2}' | '\u{5c4}'..='\u{5c7}'
                | '\u{610}'..='\u{61a}' | '\u{64b}'..='\u{65f}' | '\u{670}'
                | '\u{6d6}'..='\u{6dc}' | '\u{900}'..='\u{902}' | '\u{93a}'
                | '\u{93c}' | '\u{941}'..='\u{948}' | '\u{94d}'
                | '\u{951}'..='\u{957}' | '\u{962}'..='\u{963}')
    }) {
        return false;
    }
    // Separator lookalikes (fullwidth solidus/reverse
    // solidus, division slash, big solidus): alias folding
    // treats some as separators, and NFKC-normalising tools
    // rewrite the rest into separators, so a component
    // carrying one is not a stable manifest identity.
    if path.chars().any(|c| {
        matches!(
            c,
            '\u{ff0f}' | '\u{ff3c}' | '\u{2215}' | '\u{29f5}' | '\u{2044}' | '\u{29f8}'
            // One/two dot leaders NFKC-rewrite to `.`/`..`.
            | '\u{2024}' | '\u{2025}'
        )
    }) {
        return false;
    }
    // Reserved-device / NTFS-metadata stem, checked on both
    // the raw component and its fullwidth-folded spelling:
    // `ＣＯＮ.txt` or `＄ＭＦＴ` is one normalising tool away
    // from the reserved ASCII name.
    fn reserved_stem(part: &str) -> bool {
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(['.', ' '])
            .to_ascii_uppercase();
        matches!(
            stem.as_str(),
            "$MFT"
                | "$MFTMIRR"
                | "$LOGFILE"
                | "$VOLUME"
                | "$ATTRDEF"
                | "$BITMAP"
                | "$BOOT"
                | "$BADCLUS"
                | "$SECURE"
                | "$UPCASE"
                | "$EXTEND"
                | "$QUOTA"
                | "$OBJID"
                | "$REPARSE"
                | "$RMETA"
                | "$TXF"
                | "$TXFLOG"
                | "$TOPS"
                | "$USNJRNL"
                | "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "CONIN$"
                | "CONOUT$"
                | "CLOCK$"
                | "COM0"
                | "COM\u{b9}"
                | "COM\u{b2}"
                | "COM\u{b3}"
                | "LPT0"
                | "LPT\u{b9}"
                | "LPT\u{b2}"
                | "LPT\u{b3}"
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
        )
    }
    // No empty, `.` or `..` components, no trailing dot/space
    // (Windows strips them, aliasing another file), no reserved
    // device names, no over-long components. Fullwidth
    // spellings of `.`/`..`/trailing dot/space and Unicode
    // whitespace at either end alias the same way under
    // normalising tools, so they refuse too.
    path.split(['/', '\\']).all(|part| {
        let folded: String = part
            .chars()
            .map(|c| {
                if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
                    char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
                } else {
                    c
                }
            })
            .collect();
        folded != "."
            && folded != ".."
            && !folded.ends_with('.')
            && !folded.ends_with(' ')
            && !part.starts_with(char::is_whitespace)
            && !part.ends_with(char::is_whitespace)
        && !part.is_empty()
            && part != "."
            && part != ".."
            && part.len() <= 255
            && !part.ends_with('.')
            && !part.ends_with(' ')
            // Leading space: some Windows APIs/tools trim it,
            // aliasing the unspaced name on restore.
            && !part.starts_with(' ')
            && !part.starts_with('-')
            // 8.3 short-name spelling (PROGRA~1): on a Windows
            // restore target this can alias a different long
            // name, so it is not a safe manifest identity.
            && !is_short_name_alias(part)
            && !is_short_name_alias(&folded)
            // Fullwidth spellings of the Windows-invalid set
            // (：＜＞＂｜？＊) and of a leading space/hyphen
            // rewrite to the ASCII forms refused above.
            && !folded.contains([':', '<', '>', '"', '|', '?', '*'])
            && !folded.starts_with(' ')
            && !folded.starts_with('-')
            && !reserved_stem(part)
            && !reserved_stem(&folded)
    })
}

/// What changed between two manifests (older -> newer). This is
/// the "what would a restore actually touch" answer: restoring
/// `older` over a system matching `newer` reverts `changed`,
/// brings back `removed`, and deletes `added` (which is exactly
/// why restore stays gated).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ManifestDiff {
    /// Capped report lists (see [`MAX_REPORT_PATHS`]); the
    /// `*_count` fields beside them are exact.
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    /// Same path and size, but content equality is unproven:
    /// a checksum is missing or malformed on at least one
    /// side. Never reported as unchanged, and not claimed as
    /// proven-changed either.
    pub unproven: Vec<String>,
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
    pub unproven_count: usize,
    /// Proven unchanged: same size and same valid checksum.
    pub unchanged: usize,
    /// Bytes proven to differ (added + removed + new size of
    /// proven-changed). Unproven entries contribute nothing:
    /// their difference is not established.
    pub differing_bytes: u64,
    /// Duplicate paths in either manifest (reported, not collapsed).
    pub duplicates: Vec<String>,
    pub duplicate_count: usize,
    /// Escaping/invalid paths in either manifest (malformed
    /// checksums ride here too, counted in `malformed_count`).
    pub invalid_paths: Vec<String>,
    pub invalid_count: usize,
    pub malformed_count: usize,
    /// Ancestor/descendant collisions within or across the
    /// two manifests (`a` beside `a/b`).
    pub ancestor_collisions: Vec<String>,
    pub ancestor_count: usize,
    /// A report list was capped, or a manifest exceeded
    /// [`MAX_MANIFEST_ENTRIES`] and was only partly examined.
    /// Counts stay exact for the examined entries; the diff
    /// as a whole is partial and must not read as clean.
    pub truncated: bool,
    pub identity_blockers: Vec<String>,
}

impl std::fmt::Debug for ManifestDiff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestDiff")
            .field("added", &redacted_list(&self.added))
            .field("removed", &redacted_list(&self.removed))
            .field("changed", &redacted_list(&self.changed))
            .field("unproven", &redacted_list(&self.unproven))
            .field("added_count", &self.added_count)
            .field("removed_count", &self.removed_count)
            .field("changed_count", &self.changed_count)
            .field("unproven_count", &self.unproven_count)
            .field("unchanged", &self.unchanged)
            .field("differing_bytes", &self.differing_bytes)
            .field("duplicates", &redacted_list(&self.duplicates))
            .field("duplicate_count", &self.duplicate_count)
            .field("invalid_paths", &redacted_list(&self.invalid_paths))
            .field("invalid_count", &self.invalid_count)
            .field("malformed_count", &self.malformed_count)
            .field(
                "ancestor_collisions",
                &redacted_list(&self.ancestor_collisions),
            )
            .field("ancestor_count", &self.ancestor_count)
            .field("truncated", &self.truncated)
            .field("identity_blockers", &redacted_list(&self.identity_blockers))
            .finish()
    }
}

impl ManifestDiff {
    pub fn is_empty(&self) -> bool {
        self.added_count == 0
            && self.removed_count == 0
            && self.changed_count == 0
            && self.unproven_count == 0
            && self.duplicate_count == 0
            && self.invalid_count == 0
            && self.ancestor_count == 0
            && self.identity_blockers.is_empty()
            && !self.truncated
    }
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return format!("No differences ({} files unchanged)", self.unchanged);
        }
        let mut out = format!(
            "{} added, {} removed, {} changed, {} unproven, {} unchanged ({} proven differ)",
            self.added_count,
            self.removed_count,
            self.changed_count,
            self.unproven_count,
            self.unchanged,
            format_bytes(self.differing_bytes)
        );
        if self.duplicate_count > 0 {
            out.push_str(&format!("; {} duplicate", self.duplicate_count));
        }
        if self.invalid_count > 0 {
            out.push_str(&format!("; {} invalid", self.invalid_count));
        }
        if self.ancestor_count > 0 {
            out.push_str(&format!("; {} ancestor-collision", self.ancestor_count));
        }
        if !self.identity_blockers.is_empty() {
            out.push_str(&format!(
                "; {} identity blocker(s)",
                self.identity_blockers.len()
            ));
        }
        if self.truncated {
            out.push_str("; report truncated (counts exact for examined entries)");
        }
        out
    }
}

/// How one path present on both sides compares. Only a valid
/// checksum pair proves equality or change at equal size;
/// anything else at equal size is unproven, however the
/// mtimes line up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryComparison {
    Unchanged,
    Changed,
    Unproven,
}

/// A size that contradicts the recorded checksum (empty
/// size with a non-empty-content hash, or vice versa) cannot
/// describe real contents: the manifest entry is fabricated
/// or corrupt, however well-formed the hex looks.
fn size_hash_contradiction(entry: &ManifestEntry) -> bool {
    entry.sha256_hex.as_deref().is_some_and(|h| {
        valid_sha256_hex(h)
            && (entry.size_bytes == 0)
                != (h == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    })
}

/// A snapshot id that is empty, over-long, padded with
/// whitespace, or carrying control/format characters is not
/// a bindable identity: its sanitised/truncated rendering
/// can collide with a different snapshot's, so every report
/// that names it is blocked rather than merely displayed.
fn snapshot_id_blocker(label: &str, id: &str) -> Option<String> {
    if id.trim().is_empty() {
        Some(format!("{label} manifest has an empty snapshot id"))
    } else if id.chars().take(257).count() > 256 {
        Some(format!(
            "{label} manifest snapshot id exceeds 256 characters; identity cannot be bound exactly"
        ))
    } else if id.trim() != id
        || id
            .chars()
            .any(|c| c.is_control() || crate::is_format_char(c))
    {
        Some(format!(
            "{label} manifest snapshot id carries surrounding whitespace or control/format characters; identity cannot be bound exactly"
        ))
    } else {
        None
    }
}

fn compare_entries(prev: &ManifestEntry, entry: &ManifestEntry) -> EntryComparison {
    if prev.size_bytes != entry.size_bytes {
        return EntryComparison::Changed;
    }
    // Equal size and equal hash still prove nothing when
    // that size/hash pair is impossible (e.g. size 5 with
    // the empty-content hash on both sides).
    if size_hash_contradiction(prev) || size_hash_contradiction(entry) {
        return EntryComparison::Unproven;
    }
    match (&prev.sha256_hex, &entry.sha256_hex) {
        (Some(a), Some(b)) if valid_sha256_hex(a) && valid_sha256_hex(b) => {
            if a == b {
                EntryComparison::Unchanged
            } else {
                EntryComparison::Changed
            }
        }
        // Missing or malformed checksum on either side (the
        // identical-garbage case included): equality is
        // unproven, never "unchanged" by mtime.
        _ => EntryComparison::Unproven,
    }
}

/// Diff two manifests. An entry counts as changed when its size
/// or valid checksum provably differs; at equal size without a
/// valid checksum pair it is `unproven`, not unchanged.
pub fn diff_manifests(older: &Manifest, newer: &Manifest) -> ManifestDiff {
    let old = older.by_path();
    let new = newer.by_path();
    let mut added: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut removed: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut changed: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut unproven: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut unchanged = 0usize;
    let mut differing_bytes = 0u64;
    for (path, entry) in &new {
        match old.get(path) {
            None => {
                added.insert(path);
                differing_bytes = differing_bytes.saturating_add(entry.size_bytes);
            }
            Some(prev) => match compare_entries(prev, entry) {
                EntryComparison::Changed => {
                    changed.insert(path);
                    differing_bytes = differing_bytes.saturating_add(entry.size_bytes);
                }
                EntryComparison::Unproven => {
                    unproven.insert(path);
                }
                EntryComparison::Unchanged => unchanged += 1,
            },
        }
    }
    for (path, entry) in &old {
        if !new.contains_key(path) {
            removed.insert(path);
            differing_bytes = differing_bytes.saturating_add(entry.size_bytes);
        }
    }
    // Alias collisions within and across the two manifests:
    // 'Docs/A.txt' vs 'docs/a.txt' write the same file on a
    // case-insensitive restore target, however clean each
    // side looks alone; likewise an ancestor on one side
    // against a descendant on the other.
    let mut alias_spellings: BTreeMap<String, std::collections::HashSet<&str>> = BTreeMap::new();
    for e in older.considered().iter().chain(newer.considered()) {
        if e.path.len() <= MAX_MANIFEST_PATH_BYTES {
            alias_spellings
                .entry(path_alias_key(&e.path))
                .or_default()
                .insert(e.path.as_str());
        }
    }
    let mut duplicate_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Within-side duplicates (same alias twice on one side,
    // even with one spelling) come from each side's audit;
    // cross-side distinct spellings are added here.
    for manifest in [older, newer] {
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for e in manifest.considered() {
            if e.path.len() <= MAX_MANIFEST_PATH_BYTES {
                *counts.entry(path_alias_key(&e.path)).or_default() += 1;
            }
        }
        for e in manifest.considered() {
            if e.path.len() <= MAX_MANIFEST_PATH_BYTES
                && counts.get(&path_alias_key(&e.path)).copied().unwrap_or(0) > 1
            {
                duplicate_refs.insert(e.path.as_str());
            }
        }
    }
    for spellings in alias_spellings.values() {
        if spellings.len() > 1 {
            duplicate_refs.extend(spellings.iter().copied());
        }
    }
    let ancestor_aliases = ancestor_collision_aliases(alias_spellings.keys());
    let mut ancestor_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (alias, spellings) in &alias_spellings {
        if ancestor_aliases.contains(alias) {
            ancestor_refs.extend(spellings.iter().copied());
        }
    }
    // Invalid union malformed, exact distinct count.
    let mut invalid_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut malformed_refs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for e in older.considered().iter().chain(newer.considered()) {
        if !manifest_path_ok(&e.path) {
            invalid_refs.insert(e.path.as_str());
        }
        if e.sha256_hex
            .as_deref()
            .is_some_and(|h| !valid_sha256_hex(h))
        {
            malformed_refs.insert(e.path.as_str());
            invalid_refs.insert(e.path.as_str());
        }
    }
    let (added, added_count) = capped_report_distinct(&added);
    let (removed, removed_count) = capped_report_distinct(&removed);
    let (changed, changed_count) = capped_report_distinct(&changed);
    let (unproven, unproven_count) = capped_report_distinct(&unproven);
    let (duplicates, duplicate_count) = capped_report_distinct(&duplicate_refs);
    let (invalid_paths, invalid_count) = capped_report_distinct(&invalid_refs);
    let (ancestor_collisions, ancestor_count) = capped_report_distinct(&ancestor_refs);
    let truncated = older.entries_truncated()
        || newer.entries_truncated()
        || added_count > added.len()
        || removed_count > removed.len()
        || changed_count > changed.len()
        || unproven_count > unproven.len()
        || duplicate_count > duplicates.len()
        || invalid_count > invalid_paths.len()
        || ancestor_count > ancestor_collisions.len();
    ManifestDiff {
        added,
        removed,
        changed,
        unproven,
        added_count,
        removed_count,
        changed_count,
        unproven_count,
        unchanged,
        differing_bytes,
        duplicates,
        duplicate_count,
        invalid_paths,
        invalid_count,
        malformed_count: malformed_refs.len(),
        ancestor_collisions,
        ancestor_count,
        truncated,
        identity_blockers: {
            let mut blockers = Vec::new();
            for (label, m) in [("older", older), ("newer", newer)] {
                if let Some(blocker) = snapshot_id_blocker(label, &m.snapshot_id) {
                    blockers.push(blocker);
                }
                if !sane_point_time(m.created_unix, now_unix()) {
                    blockers.push(format!(
                        "{label} manifest creation time is insane or future-dated"
                    ));
                }
                if m.entries.is_empty() {
                    blockers.push(format!("{label} manifest is empty: no coverage proven"));
                }
                if m.considered()
                    .iter()
                    .any(|e| e.modified_unix > m.created_unix.saturating_add(86_400))
                {
                    blockers.push(format!(
                        "{label} manifest has an entry modified after the snapshot was created"
                    ));
                }
                if m.considered().iter().any(size_hash_contradiction) {
                    blockers.push(format!(
                        "{label} manifest has an entry whose size contradicts its checksum"
                    ));
                }
            }
            if older.created_unix > newer.created_unix {
                blockers.push(
                    "older manifest is newer than the newer manifest; diff direction cannot be trusted"
                        .to_string(),
                );
            }
            if !older.snapshot_id.trim().is_empty()
                && older.snapshot_id == newer.snapshot_id
                && older.content_digest() != newer.content_digest()
            {
                blockers.push(
                    "both manifests claim the same snapshot id with different contents".to_string(),
                );
            }
            blockers
        },
    }
}

/// Outcome of verifying a manifest against actual contents handed
/// to us (path -> bytes). Planning-grade verification: it proves
/// the bytes we were given match the manifest, nothing more.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub verified: usize,
    /// Capped report lists; the `*_count` fields are exact.
    pub mismatched: Vec<String>,
    pub missing: Vec<String>,
    /// Entries with no (or a malformed) recorded checksum:
    /// cannot be verified.
    pub unverifiable: Vec<String>,
    /// Duplicate paths (only the first occurrence is verified).
    pub duplicates: Vec<String>,
    /// Escaping/invalid manifest paths.
    pub invalid_paths: Vec<String>,
    /// Ancestor/descendant collisions (`a` beside `a/b`).
    pub ancestor_collisions: Vec<String>,
    /// Files present in `actual` but absent from the manifest:
    /// a superset tree is not the snapshot that was verified.
    pub extra: Vec<String>,
    pub mismatched_count: usize,
    pub missing_count: usize,
    pub unverifiable_count: usize,
    pub duplicate_count: usize,
    pub invalid_count: usize,
    pub ancestor_count: usize,
    pub extra_count: usize,
    /// Manifest identity/coverage problems (empty id, insane
    /// creation time, entries modified after creation):
    /// clean requires none.
    pub identity_blockers: Vec<String>,
    /// A report list was capped, or the manifest exceeded
    /// [`MAX_MANIFEST_ENTRIES`]: the verification is partial
    /// and must not read as clean.
    pub truncated: bool,
}

impl std::fmt::Debug for VerifyReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyReport")
            .field("verified", &self.verified)
            .field("mismatched", &redacted_list(&self.mismatched))
            .field("missing", &redacted_list(&self.missing))
            .field("unverifiable", &redacted_list(&self.unverifiable))
            .field("duplicates", &redacted_list(&self.duplicates))
            .field("invalid_paths", &redacted_list(&self.invalid_paths))
            .field(
                "ancestor_collisions",
                &redacted_list(&self.ancestor_collisions),
            )
            .field("extra", &redacted_list(&self.extra))
            .field("mismatched_count", &self.mismatched_count)
            .field("missing_count", &self.missing_count)
            .field("unverifiable_count", &self.unverifiable_count)
            .field("duplicate_count", &self.duplicate_count)
            .field("invalid_count", &self.invalid_count)
            .field("ancestor_count", &self.ancestor_count)
            .field("extra_count", &self.extra_count)
            .field("identity_blockers", &redacted_list(&self.identity_blockers))
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        // Unverifiable, duplicate, escaping, ancestor-colliding
        // or unexamined (truncated) entries mean the manifest
        // is NOT clean, however the rest checked out.
        self.verified > 0
            && self.mismatched_count == 0
            && self.missing_count == 0
            && self.unverifiable_count == 0
            && self.duplicate_count == 0
            && self.invalid_count == 0
            && self.ancestor_count == 0
            && self.extra_count == 0
            && self.identity_blockers.is_empty()
            && !self.truncated
    }
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} verified, {} mismatched, {} missing, {} without checksum, {} extra, {} duplicate, {} invalid, {} ancestor-collision",
            self.verified,
            self.mismatched_count,
            self.missing_count,
            self.unverifiable_count,
            self.extra_count,
            self.duplicate_count,
            self.invalid_count,
            self.ancestor_count
        );
        if !self.identity_blockers.is_empty() {
            out.push_str(&format!(
                "; {} identity blocker(s)",
                self.identity_blockers.len()
            ));
        }
        if self.truncated {
            out.push_str("; report truncated (counts exact for examined entries)");
        }
        out
    }
}

/// Cap on cumulative bytes hashed by one verification:
/// the caller hands us the contents in memory, and hashing
/// an unbounded total would pin the process on hostile or
/// corrupt input. Entries past the cap are unverifiable
/// and the report is truncated, never silently verified.
pub const MAX_VERIFY_HASH_BYTES: u64 = 256 * 1024 * 1024;

pub fn verify_manifest(manifest: &Manifest, actual: &BTreeMap<String, Vec<u8>>) -> VerifyReport {
    let audit = manifest.audit();
    let mut hashed_bytes: u64 = 0;
    let mut hash_capped = false;
    let mut verified = 0usize;
    let mut mismatched: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut missing: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut unverifiable: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen = std::collections::HashSet::new();
    let mut seen_alias = std::collections::HashSet::new();
    for entry in manifest.considered() {
        let alias =
            (entry.path.len() <= MAX_MANIFEST_PATH_BYTES).then(|| path_alias_key(&entry.path));
        if !seen.insert(entry.path.as_str())
            || alias
                .as_ref()
                .is_some_and(|alias| !seen_alias.insert(alias.clone()))
        {
            continue; // duplicate/alias: reported, not re-verified
        }
        if alias
            .as_ref()
            .is_some_and(|alias| audit.refused_aliases.contains(alias))
        {
            // Duplicate-alias or ancestor-colliding entry:
            // which file it names is ambiguous, so it counts
            // as neither verified, missing nor unverifiable —
            // it is reported in the duplicate/ancestor lists.
            // (Previously the first spelling of a duplicate
            // pair could still inflate `verified`.)
            continue;
        }
        if !manifest_path_ok(&entry.path) {
            // An escaping/invalid entry never counts verified,
            // however well its bytes match: it is reported in
            // invalid_paths and refused, not proven safe.
            continue;
        }
        let Some(expected) = &entry.sha256_hex else {
            unverifiable.insert(entry.path.as_str());
            continue;
        };
        if !valid_sha256_hex(expected) || size_hash_contradiction(entry) {
            unverifiable.insert(entry.path.as_str());
            continue;
        }
        match actual.get(&entry.path) {
            None => {
                missing.insert(entry.path.as_str());
            }
            Some(bytes) => {
                if bytes.len() as u64 != entry.size_bytes {
                    mismatched.insert(entry.path.as_str());
                } else if hashed_bytes.saturating_add(bytes.len() as u64) > MAX_VERIFY_HASH_BYTES {
                    hash_capped = true;
                    unverifiable.insert(entry.path.as_str());
                } else {
                    hashed_bytes = hashed_bytes.saturating_add(bytes.len() as u64);
                    if &sha256_hex(bytes) == expected {
                        verified += 1;
                    } else {
                        mismatched.insert(entry.path.as_str());
                    }
                }
            }
        }
    }
    // Extra files: exact count over the caller's map without
    // cloning or sorting it whole; only the capped report
    // list is materialised.
    let manifest_paths: std::collections::HashSet<&str> = manifest
        .considered()
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    // Bounded scan: an oversized actual map is truncated
    // evidence, not a licence to build an unbounded set.
    let extra_refs: std::collections::HashSet<&str> = actual
        .keys()
        .take(MAX_MANIFEST_ENTRIES)
        .map(|k| k.as_str())
        .filter(|k| !manifest_paths.contains(k))
        .collect();
    let (mismatched, mismatched_count) = capped_report_distinct(&mismatched);
    let (missing, missing_count) = capped_report_distinct(&missing);
    let (unverifiable, unverifiable_count) = capped_report_distinct(&unverifiable);
    let (extra, extra_count) = capped_report_distinct(&extra_refs);
    let mut identity_blockers = Vec::new();
    if let Some(blocker) = snapshot_id_blocker("the", &manifest.snapshot_id) {
        identity_blockers.push(blocker);
    }
    if !sane_point_time(manifest.created_unix, now_unix()) {
        identity_blockers.push("manifest creation time is insane or future-dated".to_string());
    }
    if manifest
        .considered()
        .iter()
        .any(|e| e.modified_unix > manifest.created_unix.saturating_add(86_400))
    {
        identity_blockers.push("an entry was modified after the snapshot was created".to_string());
    }
    if manifest.entries.is_empty() {
        identity_blockers.push("manifest is empty: no coverage proven".to_string());
    }
    if manifest.considered().iter().any(size_hash_contradiction) {
        identity_blockers.push("an entry's size contradicts its checksum".to_string());
    }
    // Bounded actual map: extras beyond the cap are partial.
    let actual_truncated = actual.len() > MAX_MANIFEST_ENTRIES;
    let truncated = actual_truncated
        || hash_capped
        || audit.report_truncated
        || mismatched_count > mismatched.len()
        || missing_count > missing.len()
        || unverifiable_count > unverifiable.len()
        || extra_count > extra.len();
    VerifyReport {
        verified,
        mismatched,
        missing,
        unverifiable,
        duplicates: audit.duplicate_paths,
        invalid_paths: audit.invalid_paths,
        ancestor_collisions: audit.ancestor_paths,
        extra,
        mismatched_count,
        missing_count,
        unverifiable_count,
        duplicate_count: audit.duplicate_count,
        invalid_count: audit.invalid_count,
        ancestor_count: audit.ancestor_count,
        extra_count,
        identity_blockers,
        truncated,
    }
}

/// Retention policy: how many snapshots to keep, with grandfather-
/// father-son style thinning. Planning only — the output is a
/// keep/prune *proposal* with a reason per point; nothing is
/// deleted by this crate, ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Always keep this many newest points.
    pub keep_last: usize,
    /// Then keep one point per day for this many days back.
    pub keep_daily_days: i64,
    /// Then keep one point per week for this many weeks back.
    pub keep_weekly_weeks: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_last: 3,
            keep_daily_days: 14,
            keep_weekly_weeks: 8,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RetentionDecision {
    pub point_id: String,
    /// Incarnation binding: a point deleted and recreated
    /// under the same id/provider is a different object;
    /// the decision names the creation time and verified
    /// state it was made against.
    pub created_unix: Option<i64>,
    pub verified: bool,
    /// Provider the decision is bound to: a prune proposal must
    /// never be applied to another provider's point that happens
    /// to share an id spelling.
    pub provider_id: String,
    pub keep: bool,
    pub reason: String,
}

impl std::fmt::Debug for RetentionDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The fields keep the exact identity a prune proposal
        // binds to; only the rendering is redacted/capped.
        f.debug_struct("RetentionDecision")
            .field("point_id", &redacted_capped(&self.point_id, 256))
            .field("created_unix", &self.created_unix)
            .field("verified", &self.verified)
            .field("provider_id", &redacted_capped(&self.provider_id, 128))
            .field("keep", &self.keep)
            .field("reason", &redacted_capped(&self.reason, 256))
            .finish()
    }
}

/// Normalised point identity for retention: ids name GUIDs
/// (VSS), paths (Time Machine) and timestamps (Timeshift) on
/// case-insensitive tools/filesystems, so spellings that name
/// the same point must collide — case, surrounding whitespace,
/// GUID braces, separator direction/repetition, `.`
/// components and a trailing separator are not distinct
/// points, one of which could be pruned while its twin is
/// kept. Decisions still carry the original id/provider.
fn normalize_point_id(id: &str) -> String {
    let lowered = id.trim().to_lowercase().replace('\\', "/");
    // Strip GUID braces around the whole id or the segment
    // after a provider prefix ("windows-restore:{GUID}").
    let unbraced = match lowered.rsplit_once(':') {
        Some((prefix, rest)) if rest.starts_with('{') && rest.ends_with('}') => {
            format!("{prefix}:{}", &rest[1..rest.len() - 1])
        }
        _ if lowered.starts_with('{') && lowered.ends_with('}') => {
            lowered[1..lowered.len() - 1].to_string()
        }
        _ => lowered,
    };
    // GUID hyphenation is spelling, not identity.
    let unbraced = {
        let hexish = unbraced
            .rsplit(':')
            .next()
            .unwrap_or("")
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-');
        if hexish && unbraced.contains('-') {
            unbraced.replace('-', "")
        } else {
            unbraced
        }
    };
    let mut parts: Vec<String> = Vec::new();
    for part in unbraced.split('/') {
        // Windows strips trailing dots/spaces per component.
        let part = part.trim_end_matches(['.', ' ']);
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            // Lexical parent resolution: /a/../a/x is /a/x.
            parts.pop();
            continue;
        }
        parts.push(part.to_string());
    }
    let mut out = parts.join("/");
    if unbraced.starts_with('/') {
        out.insert(0, '/');
    }
    // Accent/case alias folding (NFC vs NFD spellings of the
    // same point must collide).
    path_alias_key(&out)
}

fn normalize_provider_id(provider_id: &str) -> String {
    provider_id.trim().to_lowercase()
}

/// Creation times before 2000-01-01 are not sane restore-point
/// dates (mirrors `sane_point_time`'s floor): an insane-old
/// point is kept, never thinned as merely ancient.
const SANE_POINT_TIME_FLOOR: i64 = 946_684_800;

/// Plan retention over `points` at `now_unix`. Safety rules that
/// override thinning: the newest point per provider is always
/// kept, the newest *verified* point per provider is always
/// kept (a newer unverified point must not let thinning prune
/// the last proven one), manual and unknown-kind points are
/// always kept, and points with unknown, future or insane-old
/// creation times are kept (never prune what you cannot date
/// sanely).
pub fn plan_retention(
    points: &[RestorePoint],
    policy: &RetentionPolicy,
    now_unix: i64,
) -> Vec<RetentionDecision> {
    // An insane clock is not evidence every point is
    // ancient: a `now` past 2100 (corrupt clock, fabricated
    // caller) would otherwise age every real point beyond
    // the window and propose pruning all but the newest.
    // Never prune against a clock that cannot be trusted.
    if now_unix > 4_102_444_800 {
        return points
            .iter()
            .map(|p| RetentionDecision {
                point_id: p.id.clone(),
                created_unix: p.created_unix,
                verified: p.verified,
                provider_id: p.provider_id.clone(),
                keep: true,
                reason: "Clock is insane (past 2100); nothing pruned".into(),
            })
            .collect();
    }
    // A negative window is a malformed policy, not "prune
    // everything": never emit prune decisions from it.
    if policy.keep_daily_days < 0 || policy.keep_weekly_weeks < 0 {
        return points
            .iter()
            .map(|p| RetentionDecision {
                point_id: p.id.clone(),
                created_unix: p.created_unix,
                verified: p.verified,
                provider_id: p.provider_id.clone(),
                keep: true,
                reason: "Invalid retention policy (negative window); nothing pruned".into(),
            })
            .collect();
    }
    // Bounded work: an unbounded point list or identity
    // strings must not pin quadratic normalization. Over
    // cap, keep everything (never prune from a partial view).
    if points.len() > 65_536
        || points
            .iter()
            .any(|p| p.id.len() > 4096 || p.provider_id.len() > 512)
    {
        return points
            .iter()
            .map(|p| RetentionDecision {
                point_id: p.id.clone(),
                created_unix: p.created_unix,
                verified: p.verified,
                provider_id: p.provider_id.clone(),
                keep: true,
                reason: "Retention input over examination cap; nothing pruned".into(),
            })
            .collect();
    }
    let day = 86_400i64;
    // Index-based throughout: duplicate point ids each get their
    // own decision (reported, kept), never collapsed into one.
    let mut dated: Vec<usize> = points
        .iter()
        .enumerate()
        .filter(|(_, p)| p.created_unix.is_some())
        .map(|(i, _)| i)
        .collect();
    dated.sort_by_key(|&i| std::cmp::Reverse(points[i].created_unix.unwrap()));
    let provider_key: Vec<String> = points
        .iter()
        .map(|p| normalize_provider_id(&p.provider_id))
        .collect();
    // Every point sharing a duplicated normalised identity
    // (provider + id) is kept: pruning one spelling while
    // keeping another would emit keep+prune decisions for the
    // same point. An empty/blank id is ambiguous by itself.
    // Normalised identities computed once: re-normalising
    // (alias folding included) per check tripled the work
    // on the largest admitted input.
    let normalized_ids: Vec<String> = points.iter().map(|p| normalize_point_id(&p.id)).collect();
    let mut id_counts: std::collections::BTreeMap<(String, String), usize> =
        std::collections::BTreeMap::new();
    for (i, normalized) in normalized_ids.iter().enumerate() {
        *id_counts
            .entry((provider_key[i].clone(), normalized.clone()))
            .or_default() += 1;
    }
    let duplicate_idx: std::collections::BTreeSet<usize> = points
        .iter()
        .enumerate()
        .filter(|(i, p)| {
            let normalized = &normalized_ids[*i];
            normalized.is_empty()
                || provider_key[*i].is_empty()
                || p.provider_id
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
                || p.id
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
                || id_counts
                    .get(&(provider_key[*i].clone(), normalized.clone()))
                    .copied()
                    .unwrap_or(0)
                    > 1
        })
        .map(|(i, _)| i)
        .collect();
    // Retention is per provider: pooling all providers let
    // recent Snapper points fill keep_last/daily buckets and
    // propose pruning every Timeshift point including its
    // newest. Newest, rank and buckets are provider-scoped
    // (on the normalised provider identity).
    // Newest *sane* point: a future-dated or insane-old point
    // is kept by its own rule and must not displace the newest
    // real point.
    let sane_dated = |i: usize| {
        let created = points[i].created_unix.unwrap();
        created >= SANE_POINT_TIME_FLOOR && created <= now_unix
    };
    // Newest *timestamp* per provider: every point tied for
    // newest (or newest-verified) is kept; input order must
    // not decide which twin is pruned.
    let mut newest_by_provider: std::collections::BTreeMap<&str, i64> =
        std::collections::BTreeMap::new();
    let mut newest_verified_by_provider: std::collections::BTreeMap<&str, i64> =
        std::collections::BTreeMap::new();
    for &i in &dated {
        if sane_dated(i) {
            let created = points[i].created_unix.unwrap();
            newest_by_provider
                .entry(provider_key[i].as_str())
                .or_insert(created);
            if points[i].verified {
                newest_verified_by_provider
                    .entry(provider_key[i].as_str())
                    .or_insert(created);
            }
        }
    }
    let is_newest = |i: usize| {
        newest_by_provider.get(provider_key[i].as_str()) == points[i].created_unix.as_ref()
    };
    let is_newest_verified = |i: usize| {
        points[i].verified
            && newest_verified_by_provider.get(provider_key[i].as_str())
                == points[i].created_unix.as_ref()
    };
    // Points kept by an overriding safety rule do not consume
    // keep_last rank or daily/weekly buckets: they must not
    // shrink the window for ordinary points.
    let always_kept = |i: usize| {
        let point = &points[i];
        let created = point.created_unix.unwrap();
        duplicate_idx.contains(&i)
            || created > now_unix
            || created < SANE_POINT_TIME_FLOOR
            || matches!(point.kind, SnapshotKind::Manual | SnapshotKind::Unknown)
            || is_newest_verified(i)
    };
    let mut eligible_rank: std::collections::BTreeMap<usize, usize> =
        std::collections::BTreeMap::new();
    let mut rank_by_provider: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for &i in &dated {
        if sane_dated(i) && !always_kept(i) {
            let rank = rank_by_provider
                .entry(provider_key[i].as_str())
                .or_insert(0);
            eligible_rank.insert(i, *rank);
            *rank += 1;
        }
    }
    let daily_window = policy.keep_daily_days;
    let weekly_window = policy
        .keep_daily_days
        .saturating_add(policy.keep_weekly_weeks.saturating_mul(7));
    let mut kept_days: std::collections::BTreeSet<(&str, i64)> = std::collections::BTreeSet::new();
    let mut kept_weeks: std::collections::BTreeSet<(&str, i64)> = std::collections::BTreeSet::new();
    let mut decisions: Vec<Option<RetentionDecision>> = vec![None; points.len()];
    for &idx in &dated {
        let rank = eligible_rank.get(&idx).copied().unwrap_or(usize::MAX);
        let point = &points[idx];
        let created = point.created_unix.unwrap();
        let age_days = now_unix.saturating_sub(created) / day;
        let (keep, reason) = if duplicate_idx.contains(&idx) {
            (
                true,
                "Duplicate point id (reported, never pruned on ambiguous identity)".to_string(),
            )
        } else if created > now_unix {
            (
                true,
                "Future-dated point (never prune what cannot be dated sanely)".to_string(),
            )
        } else if created < SANE_POINT_TIME_FLOOR {
            (
                true,
                "Insane-old creation time (never prune what cannot be dated sanely)".to_string(),
            )
        } else if point.kind == SnapshotKind::Unknown {
            (
                true,
                "Unknown-kind restore point (never prune what cannot be classified)".to_string(),
            )
        } else if is_newest(idx) {
            (
                true,
                "Newest restore point for its provider (always kept)".to_string(),
            )
        } else if is_newest_verified(idx) {
            (
                true,
                "Newest verified restore point for its provider (always kept)".to_string(),
            )
        } else if point.kind == SnapshotKind::Manual {
            (true, "Manual restore point (always kept)".to_string())
        } else if rank < policy.keep_last {
            (true, format!("Within newest {} points", policy.keep_last))
        } else if daily_window > 0 && age_days <= daily_window {
            let day_bucket = (provider_key[idx].as_str(), created.div_euclid(day));
            if kept_days.contains(&day_bucket) {
                (
                    false,
                    "Older same-day snapshot (daily thinning)".to_string(),
                )
            } else {
                kept_days.insert(day_bucket);
                (true, "Daily keeper".to_string())
            }
        } else if policy.keep_weekly_weeks > 0 && age_days <= weekly_window {
            let week_bucket = (provider_key[idx].as_str(), created.div_euclid(day * 7));
            if kept_weeks.contains(&week_bucket) {
                (
                    false,
                    "Older same-week snapshot (weekly thinning)".to_string(),
                )
            } else {
                kept_weeks.insert(week_bucket);
                (true, "Weekly keeper".to_string())
            }
        } else {
            (false, "Beyond retention window".to_string())
        };
        decisions[idx] = Some(RetentionDecision {
            point_id: point.id.clone(),
            created_unix: point.created_unix,
            verified: point.verified,
            provider_id: point.provider_id.clone(),
            keep,
            reason,
        });
    }
    for (idx, point) in points.iter().enumerate() {
        if point.created_unix.is_none() {
            decisions[idx] = Some(RetentionDecision {
                point_id: point.id.clone(),
                created_unix: point.created_unix,
                verified: point.verified,
                provider_id: point.provider_id.clone(),
                keep: true,
                reason: if duplicate_idx.contains(&idx) {
                    "Duplicate point id (reported, never pruned on ambiguous identity)".into()
                } else if point.kind == SnapshotKind::Unknown {
                    "Unknown-kind restore point (never prune what cannot be classified)".into()
                } else {
                    "Creation time unknown (never prune undated points)".into()
                },
            });
        }
    }
    decisions.into_iter().map(|d| d.unwrap()).collect()
}

/// A reviewable restore plan. `executable` is always false in this
/// build: the privileged helper that could apply it does not exist,
/// and the plan states that instead of faking a completed restore.
#[derive(Clone, PartialEq, Eq)]
pub struct RestorePlan {
    pub snapshot_id: String,
    pub steps: Vec<String>,
    pub files_to_restore: usize,
    pub files_to_remove: usize,
    /// No current manifest: removals are unknown, and
    /// `files_to_remove == 0` must not read as proven none.
    pub removals_unknown: bool,
    pub target_created_unix: i64,
    /// Content binding: same id/time/counts with different
    /// paths or contents is a different plan target.
    pub target_digest: String,
    pub current_digest: Option<String>,
    pub current_snapshot_id: Option<String>,
    pub current_created_unix: Option<i64>,
    pub bytes_to_write: u64,
    pub blockers: Vec<String>,
    pub executable: bool,
    /// A manifest exceeded [`MAX_MANIFEST_ENTRIES`]: counts
    /// cover examined entries only and the plan is partial.
    pub truncated: bool,
}

impl std::fmt::Debug for RestorePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePlan")
            .field("snapshot_id", &redacted_capped(&self.snapshot_id, 256))
            .field("steps", &redacted_list(&self.steps))
            .field("files_to_restore", &self.files_to_restore)
            .field("files_to_remove", &self.files_to_remove)
            .field("removals_unknown", &self.removals_unknown)
            .field("target_created_unix", &self.target_created_unix)
            .field("target_digest", &redacted_capped(&self.target_digest, 128))
            .field(
                "current_digest",
                &self
                    .current_digest
                    .as_deref()
                    .map(|d| redacted_capped(d, 128)),
            )
            .field(
                "current_snapshot_id",
                &self
                    .current_snapshot_id
                    .as_deref()
                    .map(|id| redacted_capped(id, 256)),
            )
            .field("current_created_unix", &self.current_created_unix)
            .field("bytes_to_write", &self.bytes_to_write)
            .field("blockers", &redacted_list(&self.blockers))
            .field("executable", &self.executable)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Plan restoring `target` over a system currently matching
/// `current` (when a current manifest is available). Without a
/// current manifest the plan covers the full snapshot and says the
/// diff is unknown.
pub fn plan_restore(target: &Manifest, current: Option<&Manifest>) -> RestorePlan {
    let mut steps = vec![
        format!(
            "Verify {} checksums in snapshot {} before touching anything",
            0,
            redacted_capped(&target.snapshot_id, 256)
        ),
        "Create a fresh pre-restore snapshot of the current state".to_string(),
    ];
    // Refused entries (invalid/escaping, duplicate-alias or
    // ancestor-colliding) are blockers below and must not
    // inflate the counts or bytes the plan claims it would
    // write/remove. Refusal is decided from the audit's
    // uncapped sets — never from a capped report list, which
    // would un-refuse every entry past the cap.
    let target_audit = target.audit();
    let current_audit = current.map(|c| c.audit());
    // Cross-manifest collisions: an alias spelled differently
    // on the two sides, or an ancestor on one side against a
    // descendant on the other, cannot be written/removed
    // unambiguously either.
    let mut cross_refused_aliases: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if let Some(current) = current {
        let mut spellings: BTreeMap<String, std::collections::HashSet<&str>> = BTreeMap::new();
        for e in target.considered().iter().chain(current.considered()) {
            if e.path.len() <= MAX_MANIFEST_PATH_BYTES {
                spellings
                    .entry(path_alias_key(&e.path))
                    .or_default()
                    .insert(e.path.as_str());
            }
        }
        for (alias, paths) in &spellings {
            if paths.len() > 1 {
                cross_refused_aliases.insert(alias.clone());
            }
        }
        cross_refused_aliases.extend(ancestor_collision_aliases(spellings.keys()));
    }
    let cross_refuses = |entry: &ManifestEntry| {
        entry.path.len() <= MAX_MANIFEST_PATH_BYTES
            && cross_refused_aliases.contains(&path_alias_key(&entry.path))
    };
    // Checksum step counts only entries the plan would
    // actually write-check: refused/malformed excluded.
    let verify_count = target
        .considered()
        .iter()
        .filter(|e| {
            !target_audit.refuses(e)
                && !cross_refuses(e)
                && e.sha256_hex.as_deref().is_some_and(valid_sha256_hex)
        })
        .count();
    steps[0] = format!(
        "Verify {verify_count} checksums in snapshot {} before touching anything",
        redacted_capped(&target.snapshot_id, 256)
    );
    let (files_to_restore, files_to_remove, bytes_to_write) = match current {
        Some(current) => {
            let current_audit = current_audit.as_ref().unwrap();
            let target_by_path = target.by_path();
            let current_by_path = current.by_path();
            // Restore: target entries not refused whose content
            // is not proven already present (changed, unproven,
            // or absent from current). Remove: current entries
            // not refused and absent from target. Counted
            // directly over examined entries, so report caps
            // cannot shrink or inflate the plan.
            // Exact paths refused on the current side,
            // computed once: rescanning the whole current
            // manifest per target entry was quadratic
            // (65k x 65k) on the largest admitted manifests.
            let current_refused_paths: std::collections::HashSet<&str> = current
                .considered()
                .iter()
                .filter(|c| current_audit.refuses(c))
                .map(|c| c.path.as_str())
                .collect();
            let mut restore_count = 0usize;
            let mut bytes = 0u64;
            for entry in target.considered() {
                if target_audit.refuses(entry) || cross_refuses(entry) {
                    continue;
                }
                // Only the first spelling of an exact path is
                // the entry by_path would name; exact duplicates
                // are refused as duplicate aliases above.
                let current_refused_same = current_refused_paths.contains(entry.path.as_str());
                let needs_restore = current_refused_same
                    || match current_by_path.get(entry.path.as_str()) {
                        None => true,
                        Some(cur) => compare_entries(entry, cur) != EntryComparison::Unchanged,
                    };
                if needs_restore {
                    restore_count += 1;
                    bytes = bytes.saturating_add(entry.size_bytes);
                }
            }
            let mut remove_count = 0usize;
            for entry in current.considered() {
                if current_audit.refuses(entry) || cross_refuses(entry) {
                    continue;
                }
                if !target_by_path.contains_key(entry.path.as_str()) {
                    remove_count += 1;
                }
            }
            steps.push(format!(
                "Revert/bring back {restore_count} file(s) (refused entries excluded, see blockers)"
            ));
            if remove_count > 0 {
                steps.push(format!(
                    "Remove {remove_count} file(s) added since the snapshot (listed for review first)"
                ));
            }
            steps.push("Re-verify checksums after restore and report mismatches".to_string());
            (restore_count, remove_count, bytes)
        }
        None => {
            steps.push(
                "No current-state manifest: full snapshot would be written; \
                 exact diff unknown until one is captured"
                    .to_string(),
            );
            steps.push("Re-verify checksums after restore and report mismatches".to_string());
            let mut count = 0usize;
            let mut bytes = 0u64;
            for e in target.considered() {
                if target_audit.refuses(e) {
                    continue;
                }
                count += 1;
                bytes = bytes.saturating_add(e.size_bytes);
            }
            (count, 0, bytes)
        }
    };
    let mut blockers = vec![
        "Planning only: no privileged restore helper exists yet, so this plan \
         cannot be executed from Crabby Recovery"
            .to_string(),
    ];
    if target.snapshot_id.trim().is_empty() {
        blockers.push(
            "Snapshot manifest has an empty snapshot id; which snapshot this is cannot be verified"
                .to_string(),
        );
    } else if let Some(blocker) = snapshot_id_blocker("Snapshot", &target.snapshot_id) {
        blockers.push(blocker);
    }
    if !sane_point_time(target.created_unix, now_unix()) {
        blockers.push(
            "Snapshot manifest creation time is not sane (before 2000 or future-dated); which snapshot this is cannot be verified"
                .to_string(),
        );
    }
    if target.entries.is_empty() {
        blockers.push(
            "Snapshot manifest is empty: restoring it would write nothing and proves no coverage"
                .to_string(),
        );
    }
    if target_audit.entries_truncated {
        blockers.push(format!(
            "Snapshot manifest has {} entries, over the {MAX_MANIFEST_ENTRIES}-entry examination cap; entries past the cap were not examined and this plan is partial",
            target.entries.len()
        ));
    }
    if target_audit.malformed_count > 0 {
        blockers.push(format!(
            "{} file(s) carry a malformed checksum (e.g. {}) and cannot be integrity-checked",
            target_audit.malformed_count,
            redacted_capped(&target_audit.malformed_paths[0], MAX_REPORT_PATH_CHARS)
        ));
    }
    let unverifiable = target
        .considered()
        .iter()
        .filter(|e| e.sha256_hex.is_none())
        .count();
    if unverifiable > 0 {
        blockers.push(format!(
            "{unverifiable} file(s) have no recorded checksum and cannot be integrity-checked"
        ));
    }
    if target.considered().iter().any(|e| {
        e.sha256_hex.as_deref().is_some_and(|h| {
            (e.size_bytes == 0)
                != (h == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        })
    }) {
        blockers.push(
            "A target entry's size contradicts its checksum (empty size with non-empty hash or vice versa); the manifest does not describe real contents"
                .to_string(),
        );
    }
    if target_audit.invalid_count > 0 {
        blockers.push(format!(
            "{} manifest path(s) escape the snapshot root or are invalid (e.g. {}); restore refused for those entries",
            target_audit.invalid_count,
            redacted_capped(&target_audit.invalid_paths[0], MAX_REPORT_PATH_CHARS)
        ));
    }
    if target_audit.duplicate_count > 0 {
        blockers.push(format!(
            "{} duplicate manifest path(s) (e.g. {}); which entry is authoritative is ambiguous",
            target_audit.duplicate_count,
            redacted_capped(&target_audit.duplicate_paths[0], MAX_REPORT_PATH_CHARS)
        ));
    }
    if target_audit.ancestor_count > 0 {
        blockers.push(format!(
            "{} manifest path(s) collide with an ancestor/descendant entry (e.g. {}); a file and a directory cannot both be written there, restore refused for those entries",
            target_audit.ancestor_count,
            redacted_capped(&target_audit.ancestor_paths[0], MAX_REPORT_PATH_CHARS)
        ));
    }
    if target
        .considered()
        .iter()
        .any(|e| e.modified_unix > target.created_unix.saturating_add(86_400))
    {
        blockers.push(
            "A target entry was modified after the snapshot was created; the manifest does not describe one point in time"
                .to_string(),
        );
    }
    if let Some(current) = current {
        let current_audit = current_audit.as_ref().unwrap();
        if current.entries.is_empty() {
            blockers.push(
                "Current-state manifest is empty: removals are unknown, not proven none"
                    .to_string(),
            );
        }
        if let Some(blocker) = snapshot_id_blocker("Current-state", &current.snapshot_id) {
            blockers.push(blocker);
        }
        if !sane_point_time(current.created_unix, now_unix()) {
            blockers.push(
                "Current-state manifest has an insane creation time; which state the diff describes cannot be verified"
                    .to_string(),
            );
        }
        if current_audit.entries_truncated {
            blockers.push(format!(
                "Current-state manifest has {} entries, over the {MAX_MANIFEST_ENTRIES}-entry examination cap; the diff is partial",
                current.entries.len()
            ));
        }
        if current_audit.invalid_count > 0
            || current_audit.duplicate_count > 0
            || current_audit.ancestor_count > 0
        {
            blockers.push(format!(
                "Current-state manifest has {} escaping/invalid, {} duplicate and {} ancestor-collision path(s); diff cannot be trusted",
                current_audit.invalid_count,
                current_audit.duplicate_count,
                current_audit.ancestor_count
            ));
        }
        if current
            .considered()
            .iter()
            .any(|e| e.modified_unix > current.created_unix.saturating_add(86_400))
        {
            blockers.push(
                "A current-state entry was modified after the current manifest was created; it does not describe one point in time"
                    .to_string(),
            );
        }
        if current_audit.malformed_count > 0 {
            blockers.push(format!(
                "Current-state manifest has {} malformed checksum(s); which files actually changed cannot be proven",
                current_audit.malformed_count
            ));
        }
        if current.considered().iter().any(size_hash_contradiction) {
            blockers.push(
                "A current-state entry's size contradicts its checksum; which files actually changed cannot be proven"
                    .to_string(),
            );
        }
        if !current.snapshot_id.trim().is_empty()
            && current.snapshot_id == target.snapshot_id
            && current.content_digest() != target.content_digest()
        {
            blockers.push(
                "Target and current manifests claim the same snapshot id with different contents; which state is which cannot be verified".to_string(),
            );
        }
        if sane_point_time(target.created_unix, now_unix())
            && sane_point_time(current.created_unix, now_unix())
            && target.created_unix > current.created_unix
        {
            blockers.push(
                "Target snapshot is newer than the current-state manifest; restoring forward is not a rollback and the diff direction cannot be trusted".to_string(),
            );
        }
        if !cross_refused_aliases.is_empty() {
            blockers.push(
                "Target and current manifests collide on alias or ancestor/descendant paths; those entries are refused until the collision is resolved"
                    .to_string(),
            );
        }
    }
    RestorePlan {
        snapshot_id: redacted_capped(&target.snapshot_id, 256),
        steps,
        files_to_restore,
        files_to_remove,
        removals_unknown: current.is_none_or(|c| c.entries.is_empty())
            || current_audit.as_ref().is_some_and(|a| {
                a.entries_truncated
                    || a.invalid_count > 0
                    || a.duplicate_count > 0
                    || a.ancestor_count > 0
                    || a.malformed_count > 0
            }),
        target_created_unix: target.created_unix,
        target_digest: target.content_digest(),
        current_digest: current.map(|c| c.content_digest()),
        current_snapshot_id: current.map(|c| redacted_capped(&c.snapshot_id, 256)),
        current_created_unix: current.map(|c| c.created_unix),
        bytes_to_write,
        blockers,
        executable: false,
        truncated: target_audit.entries_truncated
            || current_audit.as_ref().is_some_and(|a| a.entries_truncated),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(id: &str, files: &[(&str, &[u8], i64)]) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: 1_700_000_000,
            entries: files
                .iter()
                .map(|(p, c, t)| ManifestEntry::from_contents(p, c, *t))
                .collect(),
        }
    }

    fn point(id: &str, created: Option<i64>, kind: SnapshotKind) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    #[test]
    fn diff_added_removed_changed_unchanged() {
        let older = manifest(
            "snap-1",
            &[
                ("etc/a", b"aaa", 100),
                ("etc/b", b"bbb", 100),
                ("etc/c", b"ccc", 100),
            ],
        );
        let newer = manifest(
            "snap-2",
            &[
                ("etc/a", b"aaa", 100),
                ("etc/b", b"BBB!", 200),
                ("etc/d", b"ddd", 200),
            ],
        );
        let diff = diff_manifests(&older, &newer);
        assert_eq!(diff.added, vec!["etc/d"]);
        assert_eq!(diff.removed, vec!["etc/c"]);
        assert_eq!(diff.changed, vec!["etc/b"]);
        assert_eq!(diff.unchanged, 1);
        assert!(!diff.is_empty());
        assert!(diff.summary().contains("1 added"));
        // Identical manifests diff to nothing.
        assert!(diff_manifests(&older, &older).is_empty());
    }

    #[test]
    fn verify_detects_mismatch_missing_and_unverifiable() {
        let mut m = manifest("snap-1", &[("a", b"hello", 1), ("b", b"world", 1)]);
        m.entries.push(ManifestEntry {
            path: "c".into(),
            size_bytes: 3,
            modified_unix: 1,
            sha256_hex: None,
        });
        let mut actual = BTreeMap::new();
        actual.insert("a".to_string(), b"hello".to_vec());
        actual.insert("b".to_string(), b"tampered".to_vec());
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.verified, 1);
        assert_eq!(report.mismatched, vec!["b"]);
        assert_eq!(report.unverifiable, vec!["c"]);
        assert!(!report.is_clean());
        // Known SHA-256 test vector ("abc").
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn retention_thins_but_protects_newest_manual_and_undated() {
        let now = 1_800_000_000;
        let day = 86_400;
        let points = vec![
            point("newest", Some(now - 3600), SnapshotKind::Scheduled),
            point("same-day-a", Some(now - 2 * 3600), SnapshotKind::Scheduled),
            point("same-day-b", Some(now - 3 * 3600), SnapshotKind::Scheduled),
            point("manual-old", Some(now - 300 * day), SnapshotKind::Manual),
            point("ancient", Some(now - 300 * day), SnapshotKind::Scheduled),
            point("undated", None, SnapshotKind::Unknown),
        ];
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 14,
            keep_weekly_weeks: 8,
        };
        let decisions = plan_retention(&points, &policy, now);
        let get = |id: &str| decisions.iter().find(|d| d.point_id == id).unwrap();
        assert!(get("newest").keep);
        assert!(get("manual-old").keep, "manual points are never thinned");
        assert!(get("undated").keep, "undated points are never pruned");
        assert!(!get("ancient").keep);
        assert!(get("ancient").reason.contains("Beyond retention"));
        // Same-day thinning keeps at most one of the pair beyond keep_last.
        assert!(
            !(get("same-day-a").keep && get("same-day-b").keep)
                || get("same-day-a").reason.contains("newest")
        );
    }

    #[test]
    fn restore_plan_is_honest_and_never_executable() {
        let target = manifest("snap-1", &[("a", b"aaa", 1), ("b", b"bbb", 1)]);
        let current = manifest("now", &[("a", b"changed!", 2), ("c", b"new", 2)]);
        let plan = plan_restore(&target, Some(&current));
        assert!(
            !plan.executable,
            "planning build must not claim executability"
        );
        assert_eq!(plan.files_to_restore, 2); // /a reverted, /b brought back
        assert_eq!(plan.files_to_remove, 1); // /c added since snapshot
        assert!(plan.blockers.iter().any(|b| b.contains("Planning only")));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("pre-restore snapshot")));
        // Without a current manifest the diff is stated unknown.
        let full = plan_restore(&target, None);
        assert_eq!(full.files_to_restore, 2);
        assert!(full.steps.iter().any(|s| s.contains("diff unknown")));
    }

    #[test]
    fn hostile_manifests_reported_not_collapsed() {
        let entry = |path: &str, size: u64| ManifestEntry {
            path: path.into(),
            size_bytes: size,
            modified_unix: 1,
            sha256_hex: None,
        };
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 1,
            entries: vec![
                entry("a", u64::MAX),
                entry("a", 1),
                entry("../escape", 1),
                entry("/absolute", 1),
                entry("ok", u64::MAX),
            ],
        };
        assert_eq!(m.total_bytes(), u64::MAX);
        assert_eq!(m.duplicate_paths(), vec!["a"]);
        assert_eq!(m.invalid_paths(), vec!["../escape", "/absolute"]);
        let diff = diff_manifests(&m, &m);
        assert!(!diff.is_empty());
        assert_eq!(diff.duplicates, vec!["a"]);
        let report = verify_manifest(&m, &BTreeMap::new());
        assert!(!report.is_clean());
        assert_eq!(report.duplicates, vec!["a"]);
        let plan = plan_restore(&m, None);
        assert!(
            plan.blockers.iter().any(|b| b.contains("escape")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.blockers.iter().any(|b| b.contains("duplicate")),
            "{:?}",
            plan.blockers
        );
        assert_eq!(plan.bytes_to_write, u64::MAX);
        let now = 1_800_000_000;
        let pts = vec![
            point("dup", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("dup", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("future", Some(now + 86_400), SnapshotKind::Scheduled),
        ];
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: i64::MAX,
            keep_weekly_weeks: i64::MAX,
        };
        let decisions = plan_retention(&pts, &policy, now);
        assert_eq!(decisions.len(), 3);
        assert!(decisions[1].keep && decisions[1].reason.contains("Duplicate"));
        assert!(decisions[2].keep && decisions[2].reason.contains("Future"));
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: -5,
            keep_weekly_weeks: i64::MIN,
        };
        assert_eq!(plan_retention(&pts, &policy, now).len(), 3);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn point(id: &str, created: Option<i64>, kind: SnapshotKind) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    fn entry(path: &str, size: u64, hash: Option<String>) -> ManifestEntry {
        ManifestEntry {
            path: path.into(),
            size_bytes: size,
            modified_unix: 100,
            sha256_hex: hash,
        }
    }

    #[test]
    fn verify_extra_empty_and_malformed_hash_not_clean() {
        let empty = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![],
        };
        assert!(!verify_manifest(&empty, &BTreeMap::new()).is_clean());
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![ManifestEntry::from_contents("a.txt", b"hi", 100)],
        };
        let mut actual = BTreeMap::new();
        actual.insert("a.txt".to_string(), b"hi".to_vec());
        actual.insert("extra.txt".to_string(), b"x".to_vec());
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.extra, vec!["extra.txt".to_string()]);
        assert!(!report.is_clean());
        let bad = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![entry("a.txt", 2, Some("ZZZ".into()))],
        };
        assert!(!verify_manifest(&bad, &actual).is_clean());
    }

    #[test]
    fn diff_one_sided_checksum_and_path_rules() {
        let older = Manifest {
            snapshot_id: "o".into(),
            created_unix: 0,
            entries: vec![entry("a", 2, Some(sha256_hex(b"hi")))],
        };
        let newer = Manifest {
            snapshot_id: "n".into(),
            created_unix: 0,
            entries: vec![entry("a", 2, None)],
        };
        // One-sided checksum at equal size: unproven, neither
        // unchanged nor proven-changed.
        let diff = diff_manifests(&older, &newer);
        assert_eq!(diff.unproven, vec!["a".to_string()]);
        assert!(diff.changed.is_empty() && diff.unchanged == 0);
        for bad in [".", "a/./b", "ab:c", "CON.txt", "a/b.", "a/b ", "nul"] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        assert!(manifest_path_ok("etc/hosts"));
    }

    #[test]
    fn alias_duplicates_and_malformed_checksums_block() {
        let m = Manifest {
            snapshot_id: "s\u{1b}[31m".into(),
            created_unix: 0,
            entries: vec![
                entry("Docs/A.txt", 2, Some("ZZZ".into())),
                entry("docs\\a.txt", 2, Some("ZZZ".into())),
                entry("cafe\u{301}.txt", 2, None),
                entry("caf\u{e9}.txt", 2, None),
            ],
        };
        assert_eq!(m.duplicate_paths().len(), 4, "{:?}", m.duplicate_paths());
        assert_eq!(m.checksummed_entries(), 0);
        assert_eq!(m.malformed_checksum_paths().len(), 2);
        assert!(!diff_manifests(&m, &m).is_empty());
        let plan = plan_restore(&m, None);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("malformed checksum")));
        assert!(!plan.snapshot_id.contains('\u{1b}'));
        for bad in ["COM0", "com\u{b9}.txt", "CONIN$", "LPT0.log", "CLOCK$"] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        let empty = Manifest {
            snapshot_id: "e".into(),
            created_unix: 0,
            entries: vec![],
        };
        assert!(plan_restore(&empty, None)
            .blockers
            .iter()
            .any(|b| b.contains("empty")));
        // Negative policy prunes nothing.
        let now = 1_800_000_000;
        let pts = vec![
            point("old", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("new", Some(now), SnapshotKind::Scheduled),
        ];
        let bad_policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: -1,
            keep_weekly_weeks: 0,
        };
        assert!(plan_retention(&pts, &bad_policy, now)
            .iter()
            .all(|d| d.keep));
    }

    #[test]
    fn proof33_future_and_duplicate_do_not_displace_retention() {
        let now = 1_800_000_000;
        let day = 86_400;
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let pts = vec![
            point("future", Some(now + 400 * day), SnapshotKind::Scheduled),
            point(
                "sane-newest",
                Some(now - 400 * day),
                SnapshotKind::Scheduled,
            ),
            point("older", Some(now - 401 * day), SnapshotKind::Scheduled),
        ];
        let d = plan_retention(&pts, &policy, now);
        assert!(d[0].keep && d[1].keep && !d[2].keep, "{d:?}");
        let pts = vec![
            point("dup", Some(now - day), SnapshotKind::Scheduled),
            point("dup", Some(now - 2 * day), SnapshotKind::Scheduled),
            point("sane", Some(now - 400 * day), SnapshotKind::Scheduled),
        ];
        let d = plan_retention(&pts, &policy, now);
        assert!(d.iter().all(|x| x.keep), "{d:?}");
    }

    #[test]
    fn proof33_alias_and_path_format_depth() {
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 1_700_000_000,
            entries: vec![
                entry("\u{101}.txt", 1, None),
                entry("a\u{304}.txt", 1, None),
                entry("stra\u{df}e.txt", 1, None),
                entry("strasse.txt", 1, None),
                entry("\u{ff21}.txt", 1, None),
                entry("a.txt", 1, None),
            ],
        };
        assert_eq!(m.duplicate_paths().len(), 6, "{:?}", m.duplicate_paths());
        for bad in [
            "CON .txt",
            "con..txt",
            "a\u{61c}b",
            "a\u{206a}b",
            "a\u{180e}b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        // Current-state malformed checksum + empty target id block.
        let target = Manifest {
            snapshot_id: String::new(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        let mut current = Manifest {
            snapshot_id: "cur".into(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        current.entries[0].sha256_hex = Some("ZZZ".into());
        let plan = plan_restore(&target, Some(&current));
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("Current-state") && b.contains("malformed")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("empty snapshot id")),
            "{:?}",
            plan.blockers
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    fn point(id: &str, created: Option<i64>) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    #[test]
    fn proof49_retention_case_variant_duplicate_ids_kept() {
        // Provider ids collide case-insensitively on the
        // filesystems/tools they name (VSS GUIDs, TM paths):
        // pruning one spelling while keeping the other emits
        // keep+prune for one identity.
        let now = 1_800_000_000;
        let day = 86_400;
        let pts = vec![
            point("timeshift:2025-01-01", Some(now - 400 * day)),
            point("TIMESHIFT:2025-01-01", Some(now - 400 * day)),
            point("newest", Some(now - day)),
        ];
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let d = plan_retention(&pts, &policy, now);
        assert!(d[0].keep && d[1].keep, "{d:?}");
        assert!(d[0].reason.contains("Duplicate"), "{d:?}");
    }

    #[test]
    fn proof49_restore_plan_insane_creation_time_blocked() {
        for created in [0, -1, i64::MAX / 2] {
            let target = Manifest {
                snapshot_id: "snap".into(),
                created_unix: created,
                entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
            };
            let plan = plan_restore(&target, None);
            assert!(
                plan.blockers.iter().any(|b| b.contains("creation time")),
                "{created}: {:?}",
                plan.blockers
            );
        }
        let sane = Manifest {
            snapshot_id: "snap".into(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        assert!(!plan_restore(&sane, None)
            .blockers
            .iter()
            .any(|b| b.contains("creation time")));
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    fn one(id: &str, created: i64, path: &str) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: created,
            entries: vec![ManifestEntry::from_contents(path, b"x", 1)],
        }
    }
    #[test]
    fn proof65_snapshot_format_alias_and_current_identity() {
        for bad in [
            "a\u{2061}b",
            "a\u{fff9}b",
            "a\u{3164}b",
            "a\u{ffa0}b",
            "a\u{2800}b",
            "a\u{17b4}b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        let older = one("old", 1_700_000_000, "Docs/A.txt");
        let newer = one("new", 1_700_000_100, "docs/a.txt");
        let diff = diff_manifests(&older, &newer);
        assert!(!diff.duplicates.is_empty(), "{diff:?}");
        let current = one("", 0, "Docs/A.txt");
        let plan = plan_restore(&older, Some(&current));
        assert!(
            plan.blockers.iter().any(|b| b.contains("Current-state")),
            "{:?}",
            plan.blockers
        );
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_manifest_windows_invalid_chars() {
        for bad in [
            "a<b.txt", "a>b.txt", "a\"b.txt", "a|b.txt", "a?b.txt", "a*b.txt", "dir/a|b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        assert!(manifest_path_ok("dir/ok-name_1.txt"));
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;
    #[test]
    fn ntfs_metadata_short_name_and_leading_space_paths_refused() {
        for bad in [
            "$MFT",
            "dir/$Extend",
            "$UsnJrnl:$J",
            "PROGRA~1",
            "dir/LONGFI~1.TXT",
            " leading.txt",
            "dir/ also.txt",
        ] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        // Ordinary $ and ~ names stay valid.
        assert!(manifest_path_ok("dir/$notes.txt"));
        assert!(manifest_path_ok("dir/backup~final.txt"));
        assert!(manifest_path_ok("dir/file~1-backup.txt"));
    }
    #[test]
    fn refused_entries_not_counted_or_verified() {
        let mut m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 1_700_000_000,
            entries: vec![
                ManifestEntry::from_contents("../escape", b"evil", 1),
                ManifestEntry::from_contents("ok", b"fine", 1),
                ManifestEntry::from_contents("OK", b"fine", 1),
            ],
        };
        let mut actual = BTreeMap::new();
        actual.insert("../escape".to_string(), b"evil".to_vec());
        actual.insert("ok".to_string(), b"fine".to_vec());
        actual.insert("OK".to_string(), b"fine".to_vec());
        let report = verify_manifest(&m, &actual);
        // Depth-2: neither spelling of a duplicate-alias pair counts verified.
        assert_eq!(report.verified, 0, "{report:?}");
        assert!(!report.is_clean());
        let plan = plan_restore(&m, None);
        assert_eq!(plan.files_to_restore, 0, "{plan:?}");
        assert_eq!(plan.bytes_to_write, 0);
        m.entries.retain(|e| e.path != "OK");
        let plan = plan_restore(&m, None);
        assert_eq!(plan.files_to_restore, 1);
        assert_eq!(plan.bytes_to_write, 4);
    }
}

#[cfg(test)]
mod recovery2_tests {
    use super::*;
    use crate::{RestorePoint, SnapshotKind};

    fn pt(id: &str, provider: &str, created: i64) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: provider.into(),
            label: id.into(),
            created_unix: Some(created),
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: true,
            tags: Vec::new(),
        }
    }

    #[test]
    fn retention_is_per_provider() {
        let now = 1_800_000_000i64;
        let day = 86_400i64;
        let mut points = Vec::new();
        // Recent snapper points must not evict timeshift's newest.
        for i in 0..5 {
            points.push(pt(&format!("snapper:{i}"), "snapper", now - i * day));
        }
        points.push(pt("timeshift:old", "timeshift", now - 200 * day));
        let decisions = plan_retention(&points, &RetentionPolicy::default(), now);
        let ts = decisions
            .iter()
            .find(|d| d.point_id == "timeshift:old")
            .unwrap();
        assert!(ts.keep, "{ts:?}");
        assert_eq!(ts.provider_id, "timeshift");
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    fn entry(path: &str) -> ManifestEntry {
        ManifestEntry::from_contents(path, b"x", 1)
    }

    fn manifest(entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            snapshot_id: "s".into(),
            created_unix: 1_700_000_000,
            entries,
        }
    }

    #[test]
    fn refusal_uses_uncapped_sets_with_exact_counts() {
        // 1500 duplicate paths: the report list caps at 1024,
        // but refusal and the count must not. Previously the
        // capped list was the refusal set, so duplicates past
        // the cap were counted as restorable.
        let mut entries = vec![entry("ok.txt")];
        for i in 0..1500 {
            entries.push(entry(&format!("dup{i}.txt")));
            entries.push(entry(&format!("dup{i}.txt")));
        }
        let m = manifest(entries);
        assert_eq!(m.duplicate_paths().len(), MAX_REPORT_PATHS);
        assert_eq!(m.duplicate_path_count(), 1500);
        let plan = plan_restore(&m, None);
        assert_eq!(plan.files_to_restore, 1, "{plan:?}");
        assert_eq!(plan.bytes_to_write, 1);
        assert!(
            plan.blockers.iter().any(|b| b.contains("1500 duplicate")),
            "{:?}",
            plan.blockers
        );
        // Same for invalid paths past the report cap.
        let mut entries = vec![entry("ok.txt")];
        for i in 0..1500 {
            entries.push(entry(&format!("../escape{i}")));
        }
        let m = manifest(entries);
        assert_eq!(m.invalid_paths().len(), MAX_REPORT_PATHS);
        assert_eq!(m.invalid_path_count(), 1500);
        assert_eq!(plan_restore(&m, None).files_to_restore, 1);
        // Verify extra list caps, count stays exact, not clean.
        let m = manifest(vec![entry("a.txt")]);
        let mut actual = BTreeMap::new();
        actual.insert("a.txt".to_string(), b"x".to_vec());
        for i in 0..1500 {
            actual.insert(format!("extra{i}.txt"), b"x".to_vec());
        }
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.extra.len(), MAX_REPORT_PATHS);
        assert_eq!(report.extra_count, 1500);
        assert!(report.truncated && !report.is_clean());
        assert!(
            report.summary().contains("1500 extra"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn entry_cap_is_partial_not_clean() {
        let entries: Vec<ManifestEntry> = (0..MAX_MANIFEST_ENTRIES + 5)
            .map(|i| entry(&format!("f{i}.txt")))
            .collect();
        let m = manifest(entries);
        assert!(m.entries_truncated());
        let diff = diff_manifests(&m, &m);
        assert!(diff.truncated && !diff.is_empty(), "{diff:?}");
        let plan = plan_restore(&m, None);
        assert!(plan.truncated);
        assert!(
            plan.blockers.iter().any(|b| b.contains("examination cap")),
            "{:?}",
            plan.blockers
        );
        assert_eq!(plan.files_to_restore, MAX_MANIFEST_ENTRIES);
        assert!(!verify_manifest(&m, &BTreeMap::new()).is_clean());
    }

    #[test]
    fn ancestor_collision_blocks_and_refuses() {
        let m = manifest(vec![
            entry("a"),
            entry("a/b.txt"),
            entry("Docs"),
            entry("docs/a.txt"),
            entry("ok.txt"),
        ]);
        assert_eq!(
            m.ancestor_collision_count(),
            4,
            "{:?}",
            m.ancestor_collision_paths()
        );
        let plan = plan_restore(&m, None);
        assert_eq!(plan.files_to_restore, 1, "{plan:?}");
        assert!(
            plan.blockers.iter().any(|b| b.contains("ancestor")),
            "{:?}",
            plan.blockers
        );
        let diff = diff_manifests(&m, &m);
        assert_eq!(diff.ancestor_count, 4);
        assert!(!diff.is_empty());
        assert!(diff.summary().contains("ancestor"), "{}", diff.summary());
        // Cross-manifest: target file vs current descendant.
        let target = manifest(vec![entry("a"), entry("ok.txt")]);
        let current = manifest(vec![entry("a/b.txt"), entry("ok.txt")]);
        let plan = plan_restore(&target, Some(&current));
        assert_eq!(plan.files_to_restore, 0, "{plan:?}");
        assert_eq!(plan.files_to_remove, 0, "{plan:?}");
        assert!(
            plan.blockers.iter().any(|b| b.contains("collide")),
            "{:?}",
            plan.blockers
        );
    }

    #[test]
    fn diff_unproven_is_honest() {
        let bare = |path: &str, hash: Option<String>| ManifestEntry {
            path: path.into(),
            size_bytes: 2,
            modified_unix: 100,
            sha256_hex: hash,
        };
        // No checksums, same size and mtime: not unchanged.
        let older = manifest(vec![bare("a", None)]);
        let newer = manifest(vec![bare("a", None)]);
        let diff = diff_manifests(&older, &newer);
        assert_eq!(diff.unproven_count, 1);
        assert_eq!(diff.unchanged, 0);
        assert_eq!(diff.differing_bytes, 0);
        assert!(!diff.is_empty());
        assert!(diff.summary().contains("1 unproven"), "{}", diff.summary());
        // Identical malformed checksums prove nothing either.
        let older = manifest(vec![bare("a", Some("ZZZ".into()))]);
        let newer = manifest(vec![bare("a", Some("ZZZ".into()))]);
        let diff = diff_manifests(&older, &newer);
        assert_eq!(diff.unproven_count, 1);
        assert_eq!(diff.malformed_count, 1);
        assert!(diff.summary().contains("invalid"), "{}", diff.summary());
        // Proven equality still diffs clean.
        let m = manifest(vec![entry("a")]);
        assert!(diff_manifests(&m, &m).is_empty());
    }

    fn point(
        id: &str,
        provider: &str,
        created: i64,
        kind: SnapshotKind,
        verified: bool,
    ) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: provider.into(),
            label: id.into(),
            created_unix: Some(created),
            created_label: String::new(),
            kind,
            size_bytes: None,
            description: String::new(),
            verified,
            tags: Vec::new(),
        }
    }

    #[test]
    fn retention_normalizes_ids_and_protects() {
        let now = 1_800_000_000i64;
        let day = 86_400i64;
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let points = vec![
            // Same GUID identity, different spellings/providers case.
            point(
                "windows-restore:{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                "windows-restore",
                now - 400 * day,
                SnapshotKind::Scheduled,
                false,
            ),
            point(
                " WINDOWS-RESTORE:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee ",
                "Windows-Restore",
                now - 401 * day,
                SnapshotKind::Scheduled,
                false,
            ),
            // Same path identity, separator/trailing variants.
            point(
                "/Volumes/Backup//2026-01-01/",
                "time-machine",
                now - 400 * day,
                SnapshotKind::Scheduled,
                false,
            ),
            point(
                "/volumes/backup/2026-01-01",
                "time-machine",
                now - 401 * day,
                SnapshotKind::Scheduled,
                false,
            ),
            // Unknown kind and insane-old are never thinned.
            point(
                "mystery",
                "timeshift",
                now - 400 * day,
                SnapshotKind::Unknown,
                false,
            ),
            point("epoch", "timeshift", 100, SnapshotKind::Scheduled, false),
            point("negative", "timeshift", -5, SnapshotKind::Scheduled, false),
        ];
        let d = plan_retention(&points, &policy, now);
        assert!(d.iter().all(|x| x.keep), "{d:?}");
        assert!(d[0].reason.contains("Duplicate"), "{d:?}");
        assert!(d[4].reason.contains("Unknown-kind"), "{d:?}");
        assert!(d[5].reason.contains("Insane-old"), "{d:?}");
    }

    #[test]
    fn retention_protects_newest_verified_per_provider() {
        let now = 1_800_000_000i64;
        let day = 86_400i64;
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let points = vec![
            point(
                "new-unverified",
                "snapper",
                now - day,
                SnapshotKind::Scheduled,
                false,
            ),
            point(
                "last-verified",
                "snapper",
                now - 400 * day,
                SnapshotKind::Scheduled,
                true,
            ),
            point(
                "older-verified",
                "snapper",
                now - 401 * day,
                SnapshotKind::Scheduled,
                true,
            ),
            point(
                "ts-verified",
                "timeshift",
                now - 400 * day,
                SnapshotKind::Scheduled,
                true,
            ),
            point(
                "ts-new",
                "timeshift",
                now - day,
                SnapshotKind::Scheduled,
                false,
            ),
        ];
        let d = plan_retention(&points, &policy, now);
        let get = |id: &str| d.iter().find(|x| x.point_id == id).unwrap();
        assert!(get("new-unverified").keep);
        assert!(get("last-verified").keep, "{d:?}");
        assert!(get("last-verified").reason.contains("verified"), "{d:?}");
        assert!(!get("older-verified").keep, "{d:?}");
        assert!(get("ts-verified").keep, "{d:?}");
    }
}

#[cfg(test)]
mod recovery4_tests {
    use super::*;

    fn pt(id: &str, provider: &str, created: i64) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: provider.into(),
            label: id.into(),
            created_unix: Some(created),
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: true,
            tags: Vec::new(),
        }
    }

    #[test]
    fn retention_alias_ties_and_empty_provider_kept() {
        let now = 1_800_000_000;
        let old = now - 400 * 86_400;
        // NFC/NFD + .. spellings of one point: both kept.
        let points = vec![
            pt("/Volumes/caf\u{e9}/2026-01-01", "tm", old),
            pt("/Volumes/cafe\u{301}/../cafe\u{301}/2026-01-01", "tm", old),
            pt("x", "", old),
        ];
        let decisions = plan_retention(&points, &RetentionPolicy::default(), now);
        assert!(decisions.iter().all(|d| d.keep), "{decisions:?}");
        // Newest tie beyond window: both kept.
        let points = vec![pt("a", "tm", old), pt("b", "tm", old)];
        let decisions = plan_retention(&points, &RetentionPolicy::default(), now);
        assert!(decisions.iter().all(|d| d.keep), "{decisions:?}");
    }

    #[test]
    fn verify_identity_and_restore_unknown_removals() {
        let m = Manifest {
            snapshot_id: String::new(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("a.txt", b"hi", 1_700_000_000)],
        };
        let mut actual = BTreeMap::new();
        actual.insert("a.txt".to_string(), b"hi".to_vec());
        let report = verify_manifest(&m, &actual);
        assert!(!report.is_clean());
        assert!(!report.identity_blockers.is_empty());
        let plan = plan_restore(&m, None);
        assert!(plan.removals_unknown);
        assert_eq!(plan.files_to_remove, 0);
        // Non-Latin decomposed alias path refused.
        assert!(!manifest_path_ok("\u{3b1}\u{301}.txt"));
        assert!(!manifest_path_ok("\u{3ac}.txt"));
        assert!(manifest_path_ok("\u{3b1}.txt"));
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    fn m(id: &str, files: &[(&str, &[u8], i64)]) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: 1_700_000_000,
            entries: files
                .iter()
                .map(|(p, c, t)| ManifestEntry::from_contents(p, c, *t))
                .collect(),
        }
    }
    #[test]
    fn identity_alias_and_zero_window_honesty() {
        // Same id/time/count, different content: blocker.
        let a = m("snap", &[("a", b"1", 1)]);
        let b = m("snap", &[("b", b"2", 1)]);
        let d = diff_manifests(&a, &b);
        assert!(!d.identity_blockers.is_empty());
        assert!(d.summary().contains("identity blocker"));
        let plan = plan_restore(&a, Some(&b));
        assert!(
            plan.blockers.iter().any(|x| x.contains("same snapshot id")),
            "{:?}",
            plan.blockers
        );
        // Empty current: removals unknown, blocker.
        let empty = m("cur", &[]);
        let plan = plan_restore(&a, Some(&empty));
        assert!(plan.removals_unknown);
        assert!(
            plan.blockers.iter().any(|x| x.contains("empty")),
            "{:?}",
            plan.blockers
        );
        // Post-creation modified target entry blocks.
        let late = m("snap", &[("a", b"1", 1_700_000_000 + 200_000)]);
        let plan = plan_restore(&late, None);
        assert!(
            plan.blockers.iter().any(|x| x.contains("modified after")),
            "{:?}",
            plan.blockers
        );
        // Canonical-decomposition families fail closed.
        for p in [
            "\u{1ea1}.txt",
            "\u{ac00}.txt",
            "\u{1f00}.txt",
            "\u{958}.txt",
        ] {
            assert!(!manifest_path_ok(p), "{p:?}");
        }
        // Ancestor stack cases.
        let keys: Vec<String> = ["a", "a/b", "a/b/c", "a/c", "ab", "a-b/c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let inv = ancestor_collision_aliases(keys.iter());
        for k in ["a", "a/b", "a/b/c", "a/c"] {
            assert!(inv.contains(k), "{k}");
        }
        assert!(!inv.contains("ab") && !inv.contains("a-b/c"));
        // Zero windows keep nothing via daily/weekly.
        let now = 1_700_000_000i64;
        let mk = |id: &str, age: i64| RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: Some(now - age),
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        };
        let pts = vec![mk("new", 3600), mk("old", 7200)];
        let pol = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let dec = plan_retention(&pts, &pol, now);
        // Newest always kept; the other must not be a daily keeper.
        assert!(dec.iter().filter(|d| !d.keep).count() >= 1, "{dec:?}");
        assert!(!dec.iter().any(|d| d.reason.contains("Daily keeper")));
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    fn manifest(id: &str, created: i64, modified: i64) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: created,
            entries: vec![ManifestEntry::from_contents("a.txt", b"a", modified)],
        }
    }

    #[test]
    fn diff_and_plan_identity_binding() {
        let now = now_unix();
        let bad = manifest("s1", now - 10 * 86_400, now - 86_400);
        let diff = diff_manifests(&bad, &bad);
        assert!(!diff.identity_blockers.is_empty());
        assert!(!diff.is_empty());
        let older = manifest("s1", now - 86_400, now - 86_400);
        let newer = manifest("s2", now - 2 * 86_400, now - 2 * 86_400);
        assert!(!diff_manifests(&older, &newer).identity_blockers.is_empty());
        let target = manifest("s1", now - 2 * 86_400, now - 2 * 86_400);
        let plan = plan_restore(&target, Some(&bad));
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("current-state entry was modified")));
        assert_eq!(plan.target_digest, target.content_digest());
        assert_eq!(plan.current_digest, Some(bad.content_digest()));
        assert_ne!(target.content_digest(), bad.content_digest());
    }

    #[test]
    fn retention_decision_incarnation_and_alias_folding() {
        let now = now_unix();
        let point = RestorePoint {
            id: "/Volumes/\u{ac00}/2026-12-15-101500.backup".into(),
            provider_id: "time-machine".into(),
            label: "x".into(),
            created_unix: Some(now - 400 * 86_400),
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: true,
            tags: Vec::new(),
        };
        let mut twin = point.clone();
        twin.id = "/Volumes/\u{1100}\u{1161}/2026-12-15-101500.backup".into();
        let decisions = plan_retention(&[point, twin], &RetentionPolicy::default(), now);
        assert!(decisions.iter().all(|d| d.keep));
        assert!(decisions
            .iter()
            .all(|d| d.created_unix == Some(now - 400 * 86_400) && d.verified));
        assert_eq!(path_alias_key("\u{3ac}"), path_alias_key("\u{3b1}\u{301}"));
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn extended_alias_and_plan_counts_honest() {
        assert!(!manifest_path_ok("\u{219}.txt"));
        assert!(!manifest_path_ok("-rf"));
        let now = now_unix();
        let target = Manifest {
            snapshot_id: "s1".into(),
            created_unix: now - 2 * 86_400,
            entries: vec![ManifestEntry::from_contents(
                "a.txt",
                b"a",
                now - 2 * 86_400,
            )],
        };
        let mut current = target.clone();
        current.snapshot_id = "s2".into();
        current.created_unix = now - 86_400;
        current.entries.push(current.entries[0].clone());
        let plan = plan_restore(&target, Some(&current));
        assert_eq!(plan.files_to_restore, 1);
        assert!(plan.removals_unknown);
        // Malformed checksum excluded from restore count.
        let mut bad = target.clone();
        bad.entries[0].sha256_hex = Some("zz".into());
        assert_eq!(plan_restore(&bad, None).files_to_restore, 0);
        // Report paths sanitized.
        let mut esc = target.clone();
        esc.entries[0].path = "a\u{1b}[31m.txt".into();
        assert!(!esc.invalid_paths()[0].contains('\u{1b}'));
    }
}

#[cfg(test)]
mod recovery_depth_tests {
    use super::*;

    fn entry(path: &str, size: u64, hash: Option<String>) -> ManifestEntry {
        ManifestEntry {
            path: path.into(),
            size_bytes: size,
            modified_unix: 100,
            sha256_hex: hash,
        }
    }

    #[test]
    fn size_hash_contradiction_never_proves_unchanged_or_clean() {
        let empty_hash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();
        // Size 5 carrying the empty-content hash on both
        // sides: equal size + equal hash, still unproven.
        let mk = |id: &str| Manifest {
            snapshot_id: id.into(),
            created_unix: 1_700_000_000,
            entries: vec![entry("etc/a", 5, Some(empty_hash.clone()))],
        };
        let diff = diff_manifests(&mk("s1"), &mk("s2"));
        assert_eq!(diff.unchanged, 0);
        assert_eq!(diff.unproven_count, 1);
        assert!(!diff.identity_blockers.is_empty());
        assert!(!diff.is_empty());
        let mut actual = BTreeMap::new();
        actual.insert("etc/a".to_string(), b"12345".to_vec());
        let report = verify_manifest(&mk("s1"), &actual);
        assert_eq!(report.verified, 0);
        assert_eq!(report.unverifiable_count, 1);
        assert!(!report.is_clean());
        // Current-side contradiction blocks a restore plan.
        let target = Manifest {
            snapshot_id: "s1".into(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("etc/a", b"aaa", 100)],
        };
        let plan = plan_restore(&target, Some(&mk("s2")));
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("current-state entry's size contradicts")),
            "{:?}",
            plan.blockers
        );
    }

    #[test]
    fn insane_clock_prunes_nothing() {
        let now = 1_700_000_000;
        let points: Vec<RestorePoint> = (0..10)
            .map(|i| RestorePoint {
                id: format!("p{i}"),
                provider_id: "timeshift".into(),
                label: format!("p{i}"),
                created_unix: Some(now - i * 86_400 * 30),
                created_label: String::new(),
                kind: SnapshotKind::Scheduled,
                size_bytes: None,
                description: String::new(),
                verified: false,
                tags: Vec::new(),
            })
            .collect();
        // A sane clock thins the ancient tail...
        let sane = plan_retention(&points, &RetentionPolicy::default(), now);
        assert!(sane.iter().any(|d| !d.keep));
        // ...a clock past 2100 proposes no pruning at all.
        for bad_now in [4_102_444_801, i64::MAX / 2] {
            let decisions = plan_retention(&points, &RetentionPolicy::default(), bad_now);
            assert!(decisions.iter().all(|d| d.keep), "{bad_now}");
            assert!(decisions[0].reason.contains("insane"));
        }
    }

    #[test]
    fn fullwidth_and_unicode_space_paths_refuse() {
        for bad in [
            "a/\u{ff0e}\u{ff0e}/b",
            "\u{ff0e}\u{ff0e}/etc/passwd",
            "a\u{ff0f}b",
            "a\u{2215}b",
            "dir/file\u{ff0e}",
            "dir/\u{a0}file",
            "dir/file\u{3000}",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        assert!(manifest_path_ok("dir/file.txt"));
        assert!(manifest_path_ok("caf\u{e9}/na\u{ef}ve.txt"));
    }

    #[test]
    fn verify_hash_cap_is_partial_not_clean() {
        // Two entries each just over half the cap: the
        // second is past the cumulative hashing budget.
        let half = (MAX_VERIFY_HASH_BYTES / 2 + 1) as usize;
        let contents = vec![7u8; half];
        let manifest = Manifest {
            snapshot_id: "s1".into(),
            created_unix: 1_700_000_000,
            entries: vec![
                ManifestEntry::from_contents("a", &contents, 100),
                ManifestEntry::from_contents("b", &contents, 100),
            ],
        };
        let mut actual = BTreeMap::new();
        actual.insert("a".to_string(), contents.clone());
        actual.insert("b".to_string(), contents);
        let report = verify_manifest(&manifest, &actual);
        assert_eq!(report.verified, 1);
        assert_eq!(report.unverifiable_count, 1);
        assert!(report.truncated);
        assert!(!report.is_clean());
    }
}

#[cfg(test)]
mod recovery_depth2_tests {
    use super::*;

    fn manifest(id: &str, entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: 1_700_000_000,
            entries,
        }
    }

    #[test]
    fn secrets_redacted_before_cap_in_reports_plan_and_debug() {
        // Secret value straddling the report cap: capping
        // first would leave its prefix in the excerpt.
        let secret = "hunter2hunter2";
        let path = format!("dir/password={secret}/file.txt");
        let m = manifest(
            "snap password=hunter2hunter2",
            vec![ManifestEntry::from_contents(&path, b"x", 100)],
        );
        let plan = plan_restore(&m, None);
        let rendered = format!(
            "{:?} {:?} {:?} {:?} {} {}",
            m,
            m.entries[0],
            plan,
            diff_manifests(&m, &manifest("other", vec![])),
            plan.snapshot_id,
            plan.steps.join(" ")
        );
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
        // Invalid-path excerpt (URL userinfo) redacts too.
        let bad = manifest(
            "s",
            vec![ManifestEntry::from_contents(
                "https://alice:hunter2hunter2@example.invalid/x",
                b"x",
                100,
            )],
        );
        let invalid = bad.invalid_paths();
        assert_eq!(invalid.len(), 1);
        assert!(!invalid[0].contains(secret), "{invalid:?}");
        // Retention decision fields keep exact identity;
        // only Debug redacts.
        let decision = RetentionDecision {
            point_id: "token=hunter2hunter2".into(),
            created_unix: Some(1),
            verified: false,
            provider_id: "p".into(),
            keep: true,
            reason: "kept".into(),
        };
        assert_eq!(decision.point_id, "token=hunter2hunter2");
        assert!(!format!("{decision:?}").contains(secret));
    }

    #[test]
    fn digest_binds_past_cap_tail_and_malformed_hash() {
        let filler: Vec<ManifestEntry> = (0..MAX_MANIFEST_ENTRIES)
            .map(|i| ManifestEntry::from_contents(&format!("f{i}.txt"), b"x", 100))
            .collect();
        let mut a = manifest("s", filler.clone());
        a.entries
            .push(ManifestEntry::from_contents("tail-a.txt", b"a", 100));
        let mut b = manifest("s", filler);
        b.entries
            .push(ManifestEntry::from_contents("tail-b.txt", b"b", 100));
        assert_ne!(a.content_digest(), b.content_digest());
        // Same-id diff past the cap is an identity blocker,
        // not a clean truncated diff.
        assert!(!diff_manifests(&a, &b).identity_blockers.is_empty());
        // Malformed (unbounded) checksum text is bound too.
        let mut c = manifest("s", vec![ManifestEntry::from_contents("a", b"x", 100)]);
        c.entries[0].sha256_hex = Some("z".repeat(10_000));
        let mut d = c.clone();
        d.entries[0].sha256_hex = Some("y".repeat(10_000));
        assert_ne!(c.content_digest(), d.content_digest());
    }

    #[test]
    fn fullwidth_reserved_and_invalid_components_refuse() {
        for bad in [
            "\u{ff23}\u{ff2f}\u{ff2e}.txt",     // fullwidth CON.txt
            "\u{ff04}\u{ff2d}\u{ff26}\u{ff34}", // fullwidth $MFT
            "dir/file\u{ff1a}ads",              // fullwidth colon (ADS)
            "dir/\u{ff0d}rf",                   // fullwidth leading hyphen
            "dir/\u{ff30}\u{ff32}\u{ff2f}\u{ff27}\u{ff32}\u{ff21}\u{ff5e}1", // fullwidth PROGRA~1
            "a\u{2024}txt",
            "dir/\u{2025}/etc",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        assert!(manifest_path_ok("dir/file.txt"));
    }

    #[test]
    fn unhygienic_snapshot_id_blocks_every_report() {
        for id in [" snap", "snap ", "snap\u{202e}x", "snap\nx"] {
            let m = manifest(id, vec![ManifestEntry::from_contents("a.txt", b"x", 100)]);
            let mut actual = BTreeMap::new();
            actual.insert("a.txt".to_string(), b"x".to_vec());
            assert!(
                !verify_manifest(&m, &actual).identity_blockers.is_empty(),
                "{id:?}"
            );
            assert!(
                !diff_manifests(&m, &m).identity_blockers.is_empty(),
                "{id:?}"
            );
            assert!(
                plan_restore(&m, None)
                    .blockers
                    .iter()
                    .any(|b| b.contains("identity cannot be bound")),
                "{id:?}"
            );
        }
    }

    #[test]
    fn ambiguous_entries_never_count_verified() {
        // Duplicate-alias pair + ancestor pair: bytes match,
        // but which file each entry names is ambiguous.
        let m = manifest(
            "s",
            vec![
                ManifestEntry::from_contents("Docs/A.txt", b"x", 100),
                ManifestEntry::from_contents("docs/a.txt", b"x", 100),
                ManifestEntry::from_contents("a", b"x", 100),
                ManifestEntry::from_contents("a/b.txt", b"x", 100),
                ManifestEntry::from_contents("ok.txt", b"x", 100),
            ],
        );
        let mut actual = BTreeMap::new();
        for p in ["Docs/A.txt", "docs/a.txt", "a", "a/b.txt", "ok.txt"] {
            actual.insert(p.to_string(), b"x".to_vec());
        }
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.verified, 1, "{report:?}");
        assert!(!report.is_clean());
    }

    #[test]
    fn redacted_capped_bounded_and_straddling() {
        let huge = format!("Digest response=hunter2secret {}", "x".repeat(1_000_000));
        let out = redacted_capped(&huge, 128);
        assert!(
            out.chars().count() <= 128 && !out.contains("hunter2"),
            "{out}"
        );
        let s = format!("{} password : hunter2secret", "a ".repeat(100));
        assert!(!redacted_capped(&s, 128).contains("hunter2"));
    }
}

#[cfg(test)]
mod residuals3_tests {
    use super::*;

    #[test]
    fn redacted_capped_marks_truncation_never_silent() {
        // Plain overflow: marker inside the cap.
        let out = redacted_capped(&"x".repeat(500), 128);
        assert_eq!(out.chars().count(), 128, "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        // Exactly at cap: whole, no marker.
        let exact = "x".repeat(128);
        assert_eq!(redacted_capped(&exact, 128), exact);
        // One past cap marks.
        assert!(redacted_capped(&"x".repeat(129), 128).ends_with("...[truncated]"));
        // Redaction shrinkage: the secret is gone and the
        // output fits, but the original ran past the cap,
        // so truncation is still marked (beyond flag).
        let shrunk = format!("password={}", "s".repeat(500));
        let out = redacted_capped(&shrunk, 128);
        assert!(!out.contains("ssss"), "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        assert!(out.chars().count() <= 128, "{out}");
        // Sanitize expansion past the cap marks too, and
        // the cut never lands inside a `\u{...}` escape.
        let out = redacted_capped(&"\u{e0001}".repeat(200), 128);
        assert!(out.chars().count() <= 128, "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        let head = out.strip_suffix("...[truncated]").unwrap();
        assert!(
            head.is_empty() || head.ends_with('}'),
            "severed escape: {out}"
        );
        // Escape straddling the reserved-marker boundary:
        // filler puts `\u{1b}` across the cut point.
        for filler in 100..128 {
            let s = format!("{}\u{1b}{}", "a".repeat(filler), "b".repeat(200));
            let out = redacted_capped(&s, 128);
            assert!(out.ends_with("...[truncated]"), "{filler}: {out}");
            let head = out.strip_suffix("...[truncated]").unwrap();
            assert!(
                !head.ends_with('\\')
                    && !head.ends_with("\\u")
                    && !(head
                        .rfind("\\u{")
                        .is_some_and(|pos| !head[pos..].contains('}'))),
                "{filler}: severed escape: {out}"
            );
        }
        // Short caps still mark, within the cap.
        assert_eq!(redacted_capped(&"x".repeat(50), 8), "\u{2026}");
        assert_eq!(redacted_capped("short", 8), "short");
    }
}

#[cfg(test)]
mod redact_migration_tests {
    use super::*;

    #[test]
    fn capped_ordinary_and_joined_tail_parity() {
        let raw = format!("UUID=1234-ABCD {}", "x".repeat(500));
        assert!(redacted_capped(&raw, 300).contains("UUID=1234-ABCD"));
        let raw = format!("{} password-ZZSECRETZZ", "x".repeat(290));
        assert!(!redacted_capped(&raw, 300).contains("ZZSECRETZZ"));
        assert_eq!(
            redacted_capped("password-rotation", 300),
            "password-rotation"
        );
    }
}
