//! Real executor for the index-maintenance planner.
//!
//! `index_maintenance` (Leap-13) decides purely: which roots
//! are fresh, stale, need rebuild, or must purge excluded
//! entries. This module is the half that touches the disk:
//!
//! - **Bounded root scan**: walks a root with entry/depth
//!   caps, never follows symlinks, records (relative path,
//!   size, mtime) per file, counts unreadable entries as
//!   errors instead of aborting, and reports truncation
//!   honestly when a cap hits.
//! - **Manifest**: the per-root index segment as plain text
//!   (`size\tmtime\trelpath` lines under a versioned header),
//!   saved atomically (write temp + rename) where the caller
//!   asks, loaded tolerantly (bad lines skipped and counted).
//! - **Diff**: added / changed (size or mtime) / removed /
//!   now-excluded, computed against the manifest; this feeds
//!   real `RootState` statistics back into the planner so
//!   plan -> execute -> re-plan converges.
//! - **Execute**: runs a `MaintenancePlan` root by root —
//!   Incremental merges the diff, FullRebuild replaces the
//!   manifest from a fresh scan, PurgeExcluded drops excluded
//!   entries without rescanning, Skip/Defer/Unavailable touch
//!   nothing and say why. Exclusion patterns are enforced at
//!   scan time too, so excluded files never enter a manifest
//!   in the first place (privacy at index time, per Leap-13).
//! - **Query**: term + `ext:` search over manifests with
//!   name-quality ranking, so an executed index is immediately
//!   answerable without the overlay. Content search stays in
//!   `file_search` (crabby-core index); this segment stores
//!   metadata only and labels itself as such.
//!
//! Honest limits: mtime+size change detection misses in-place
//! edits that preserve both (same blind spot `file_search`
//! documents; a full rebuild covers it). The host half
//! ([`IndexHost`]) arms the planner's `next_run_at` timer and
//! watches roots with the native `crabby-core` watcher
//! (pure-Rust OS FFI, no new dependency) on every platform
//! that has one: inotify on Linux (one watch per directory,
//! bounded depth/dir count, excluded subtrees unwatched),
//! `ReadDirectoryChangesW` on Windows and FSEvents on macOS
//! (one recursive kernel watch per root; excluded-subtree
//! events are filtered before they can dirty the index,
//! because a subtree watch cannot prune). Where the native
//! backend is unavailable, fails (descriptor limits), or
//! overflows, the host degrades all-or-nothing to the
//! bounded directory-mtime signature poll and the status
//! line labels which mechanism is actually live, never
//! claiming OS notifications it does not have. The Windows
//! and macOS backends are compile-checked in `crabby-core`
//! but not yet verified on real hardware; any runtime
//! failure there degrades to polling the same way. No
//! telemetry; the manifest contains only paths the user
//! chose to index.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crabby_core::watch::{native_backend, WatchBackend, WatchEvent, WatchKind, Watcher};

use crate::index_maintenance::{
    plan_index_maintenance, ExclusionLabelFolder, MaintenanceConditions, MaintenancePlan,
    MaintenancePolicy, PreparedExclusionLabel, PreparedExclusions, RootAction, RootKind, RootState,
};

pub const MANIFEST_VERSION: u32 = 1;
pub const MAX_SCAN_ENTRIES: usize = 200_000;
pub const MAX_SCAN_DEPTH: usize = 24;
pub const MAX_REL_PATH_CHARS: usize = 1024;
pub const MAX_QUERY_RESULTS: usize = 200;
/// Pending directories held by one scan. A tree wider
/// than this truncates honestly instead of growing the
/// walk stack (and its path strings) without bound.
pub const MAX_PENDING_SCAN_DIRS: usize = 16_384;
/// Longest manifest query accepted; longer queries are
/// refused whole rather than truncated into a wider one.
pub const MAX_MANIFEST_QUERY_CHARS: usize = 1_024;

fn valid_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && !crate::char_count_exceeds(rel, MAX_REL_PATH_CHARS)
        && !rel.starts_with('/')
        // Backslash is a separator on Windows: `a\..\evil`
        // and drive-spelled `C:/evil` are not relative paths.
        && !rel.contains('\\')
        && !(rel.len() >= 2 && rel.as_bytes()[1] == b':' && rel.as_bytes()[0].is_ascii_alphabetic())
        && !rel
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        && rel
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Root-relative path, `/`-separated on every OS.
    pub rel_path: String,
    pub size: u64,
    pub mtime_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub root_label: String,
    pub built_at_unix: i64,
    pub schema_version: u32,
    pub entries: BTreeMap<String, ManifestEntry>,
    /// Lines skipped as malformed on load (honesty counter).
    pub skipped_lines: usize,
    /// Load dropped data (skipped/duplicate/over-cap lines,
    /// oversize or non-UTF8 tail): ordinary save refuses to
    /// destroy the dropped tail until a complete rescan
    /// rebuilds the manifest from disk truth.
    pub incomplete: bool,
}

impl Manifest {
    pub fn new(root_label: &str) -> Self {
        Self {
            root_label: root_label.to_string(),
            built_at_unix: 0,
            schema_version: MANIFEST_VERSION,
            entries: BTreeMap::new(),
            skipped_lines: 0,
            incomplete: false,
        }
    }
    /// The label as it is stored in the manifest header:
    /// control/format characters replaced, truncated to
    /// 512 chars, empty becomes `root`. Load verification
    /// compares against this form, so a long or decorated
    /// label round-trips instead of looking foreign.
    pub(crate) fn stored_label(label: &str) -> String {
        let clean: String = label
            .chars()
            .map(|c| {
                if c.is_control() || crate::model::is_format_char(c) {
                    '\u{fffd}'
                } else {
                    c
                }
            })
            .take(512)
            .collect();
        if clean.trim().is_empty() {
            "root".to_string()
        } else {
            clean
        }
    }
    pub fn to_text(&self) -> String {
        // Label/path text can never forge manifest lines:
        // separators and controls are replaced, and entries
        // whose path is not a usable relative path are omitted
        // rather than written as evidence a load would trust.
        let label = Self::stored_label(&self.root_label);
        let label = &label;
        let mut s = format!(
            "crabby-index-manifest\t{}\t{}\t{}\n",
            MANIFEST_VERSION,
            self.built_at_unix.max(0),
            label
        );
        for e in self.entries.values().take(MAX_SCAN_ENTRIES) {
            if valid_rel_path(&e.rel_path) && e.mtime_unix >= 0 {
                s.push_str(&format!("{}\t{}\t{}\n", e.size, e.mtime_unix, e.rel_path));
            }
        }
        s
    }
    pub fn from_text(text: &str) -> Manifest {
        let mut m = Manifest::default();
        let mut lines = text.lines();
        // Exact v1 header or nothing is trusted: entries under
        // a foreign/future/malformed header are not an index
        // this build can claim to have read.
        let header_ok = match lines.next() {
            // Length first, like entry lines below: a writer
            // header is the magic, schema `1`, a non-negative
            // i64 timestamp, and a label capped at 512 chars
            // (<= 4 bytes each), so anything past this bound
            // is foreign and must not be split-scanned for
            // tabs or digit-scanned whole by `canonical_*`
            // (an unbounded digit field would otherwise be
            // walked end to end before rejection).
            Some(header) if header.len() <= 512 * 4 + 128 => {
                let parts: Vec<&str> = header.splitn(5, '\t').collect();
                match parts.as_slice() {
                    ["crabby-index-manifest", schema, built, label]
                        if crate::model::canonical_u64(schema)
                            == Some(u64::from(MANIFEST_VERSION))
                            && crate::model::canonical_i64(built).is_some_and(|t| t >= 0)
                            // Bound before trim: the writer caps
                            // the stored label at 512 chars
                            // (`stored_label`), so a longer label
                            // is foreign and must be rejected
                            // after scanning at most 513 chars --
                            // never trim-scanned whole first (a
                            // multi-MB whitespace label would
                            // otherwise be walked end to end
                            // before the bound ever ran). The
                            // trim/control scans below then only
                            // ever see <= 512 chars.
                            && label.chars().take(513).count() <= 512
                            && !label.trim().is_empty()
                            && !label
                                .chars()
                                .any(|c| c.is_control() || crate::model::is_format_char(c)) =>
                    {
                        m.schema_version = MANIFEST_VERSION;
                        m.built_at_unix = crate::model::canonical_i64(built).unwrap_or(0);
                        m.root_label = label.to_string();
                        true
                    }
                    _ => false,
                }
            }
            Some(_) => false,
            None => return m,
        };
        if !header_ok {
            m.skipped_lines = 1 + lines.count();
            m.incomplete = true;
            return m;
        }
        // Bounded line scan: entries cap at MAX_SCAN_ENTRIES,
        // so millions of duplicate/junk lines past a generous
        // multiple are counted skipped, not parsed.
        let mut lines = lines.peekable();
        for line in lines.by_ref().take(MAX_SCAN_ENTRIES * 2) {
            // A valid line is bounded (two numbers + a
            // capped relative path); an oversized line is
            // skipped evidence, never scanned whole by
            // `valid_rel_path`.
            if line.len() > MAX_REL_PATH_CHARS * 4 + 64 {
                m.skipped_lines += 1;
                continue;
            }
            let parts: Vec<&str> = line.splitn(3, '\t').collect();
            let parsed = (|| {
                let [size, mtime, rel] = parts.as_slice() else {
                    return None;
                };
                let size = crate::model::canonical_u64(size)?;
                let mtime = crate::model::canonical_i64(mtime).filter(|t| *t >= 0)?;
                if !valid_rel_path(rel) {
                    return None;
                }
                Some(ManifestEntry {
                    rel_path: rel.to_string(),
                    size,
                    mtime_unix: mtime,
                })
            })();
            match parsed {
                // First duplicate wins; a later line for the
                // same path is skipped evidence, not an update.
                Some(e)
                    if !m.entries.contains_key(&e.rel_path)
                        && m.entries.len() < MAX_SCAN_ENTRIES =>
                {
                    m.entries.insert(e.rel_path.clone(), e);
                }
                _ => m.skipped_lines += 1,
            }
        }
        if lines.peek().is_some() {
            m.skipped_lines += 1 + lines.count();
        }
        m.incomplete = m.skipped_lines > 0;
        m
    }
    /// Atomic save: temp file in the same directory +
    /// rename, so a crash mid-write keeps the previous
    /// manifest. Refuses a symlink or non-regular
    /// destination (FIFO, directory, device): rename would
    /// silently destroy the link/FIFO instead of writing
    /// through it, which is never what a planted or
    /// misconfigured manifest path should cause. The temp
    /// is `0600`, destination identity is re-verified
    /// immediately before the rename, and a restrictive
    /// destination mode is preserved (see
    /// `store_paths::atomic_write`). A regular file is
    /// replaced even if its header is corrupt/foreign --
    /// the manifest path is internal state, and rebuilding
    /// over a corrupt manifest is the recovery path.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if self.incomplete
            || self.entries.len() > MAX_SCAN_ENTRIES
            || self
                .entries
                .values()
                .any(|e| !valid_rel_path(&e.rel_path) || e.mtime_unix < 0)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "manifest is incomplete or invalid; refusing to overwrite the unloaded tail",
            ));
        }
        crate::store_paths::atomic_write(path, self.to_text().as_bytes(), "manifest")
    }
    pub fn load(path: &Path) -> std::io::Result<Manifest> {
        use std::io::Read;
        // Bounded read of a regular file only, opened
        // non-blocking: a FIFO/device at the manifest path
        // fails fast instead of hanging the host. The entry
        // cap bounds a real manifest far below this; a
        // runaway file is truncated and its partial tail
        // fails validation line by line.
        let mut bytes = Vec::new();
        crate::store_paths::open_regular_file(path)?
            .take(256 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        let oversize = bytes.len() > 256 * 1024 * 1024;
        if oversize {
            bytes.truncate(256 * 1024 * 1024);
        }
        // Borrow, don't copy: a 256 MiB manifest must not
        // sit in memory twice at startup.
        let (text, bad_utf8) = match std::str::from_utf8(&bytes) {
            Ok(t) => (t, false),
            Err(e) => (
                std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
                true,
            ),
        };
        let mut m = Manifest::from_text(text);
        if oversize || bad_utf8 {
            m.incomplete = true;
        }
        Ok(m)
    }
    pub fn total_bytes(&self) -> u64 {
        self.entries
            .values()
            .fold(0u64, |acc, e| acc.saturating_add(e.size))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub entries: Vec<ManifestEntry>,
    pub dirs_visited: u64,
    pub error_entries: u64,
    /// Root-relative paths (`` = the root itself) whose
    /// contents the scan could not prove: unreadable
    /// directory, failed metadata, unrepresentable name.
    /// Absence under one of these is not evidence of
    /// removal, so the diff must not declare removals
    /// there. Bounded; overflow marks the scan truncated.
    pub error_paths: Vec<String>,
    /// Files skipped because an exclusion pattern matched.
    pub excluded_skipped: u64,
    pub symlinks_skipped: u64,
    /// True when a cap stopped the walk early.
    pub truncated: bool,
}

impl ScanReport {
    /// A scan that saw everything: no cap hit, no errors.
    /// Only a complete scan may replace a manifest whole
    /// or prove entries were removed.
    pub fn is_complete(&self) -> bool {
        !self.truncated && self.error_entries == 0
    }
    fn record_error(&mut self, rel: &str) {
        self.error_entries += 1;
        if self.error_paths.len() < 1024 {
            if !self.error_paths.iter().any(|p| p == rel) {
                self.error_paths.push(rel.to_string());
            }
        } else {
            // Too many unknown subtrees to track precisely:
            // the scan is partial everywhere.
            self.truncated = true;
        }
    }
}

/// Bounded recursive scan. Excluded paths are pruned at
/// directory level when the pattern matches the directory
/// label, so `node_modules` costs one match, not a subtree.
///
/// Directory traversal is pinned: the root is resolved
/// once and opened without following a final symlink,
/// every subdirectory is `lstat`ed through its pinned
/// parent and opened `O_NOFOLLOW` with its identity
/// re-verified, and file metadata comes from that same
/// `lstat` — a directory swapped for a symlink between
/// listing and descent (or between check and metadata)
/// is skipped as an error, never followed into another
/// tree. The pending-directory stack is capped
/// ([`MAX_PENDING_SCAN_DIRS`]); hitting the cap marks
/// the scan truncated, so absence claims stay honest.
pub fn scan_root(root: &Path, exclusion_patterns: &[String]) -> ScanReport {
    scan_root_with_pending_cap(
        "",
        root,
        &PreparedExclusions::new(exclusion_patterns),
        MAX_PENDING_SCAN_DIRS,
    )
}

fn scan_root_with_pending_cap(
    label: &str,
    root: &Path,
    exclusions: &PreparedExclusions,
    pending_cap: usize,
) -> ScanReport {
    use crate::store_paths::{fs_identity, VerifiedDir};
    let mut report = ScanReport::default();
    // The root itself excluded (e.g. scanning `~/.ssh` with
    // a `.ssh` pattern, or `~/private/secret` with
    // `private/secret`): relative entry paths would not
    // carry the excluded components, so without this check
    // the whole tree would enter the manifest. Privacy
    // patterns match any path component, root included.
    if root_is_excluded_prepared(label, root, exclusions) {
        report.excluded_skipped = 1;
        return report;
    }
    let prefixes = root_context_prefixes(label, root, exclusions);
    let root_dir = match VerifiedDir::open_root(root) {
        Ok(d) => d,
        Err(_) => {
            report.dirs_visited = 1;
            report.record_error("");
            return report;
        }
    };
    // Stack entries: (open path under the resolved root,
    // relative path, depth, identity captured at listing,
    // folded label of the relative path). Carrying the
    // folded parent label means each entry folds only
    // its own name, not every ancestor again.
    let mut stack: Vec<(
        PathBuf,
        String,
        usize,
        Option<crate::store_paths::FsIdentity>,
        PreparedExclusionLabel,
    )> = vec![(
        root_dir.path().to_path_buf(),
        String::new(),
        0,
        root_dir.identity(),
        PreparedExclusionLabel::default(),
    )];
    while let Some((dir_path, rel, depth, identity, rel_label)) = stack.pop() {
        // Breadth bound: millions of empty dirs must not keep
        // the walk (and stack) growing past the entry cap.
        if report.dirs_visited >= 50_000 {
            report.truncated = true;
            break;
        }
        report.dirs_visited += 1;
        let dir = match VerifiedDir::open(&dir_path, identity) {
            Ok(d) => d,
            Err(_) => {
                // Swapped for a symlink, replaced, or
                // unreadable since listing: contents are
                // unproven, never followed.
                report.record_error(&rel);
                continue;
            }
        };
        let listing = match dir.entries(MAX_SCAN_ENTRIES + 1024) {
            Ok(l) => l,
            Err(_) => {
                report.record_error(&rel);
                continue;
            }
        };
        if listing.overflow {
            report.truncated = true;
        }
        if listing.had_error {
            // Unknown name in this directory: absence
            // anywhere under it is unproven.
            report.record_error(&rel);
        }
        let mut children = listing.entries;
        // Deterministic order regardless of FS enumeration.
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name_os, _file_type) in children {
            if report.entries.len() >= MAX_SCAN_ENTRIES {
                report.truncated = true;
                return report;
            }
            // A name that is not valid UTF-8 cannot be
            // represented in the manifest; lossy spelling
            // would index a path that does not exist and
            // could collide with a sibling. Skip honestly.
            let Some(name) = name_os.to_str() else {
                report.record_error(&rel);
                continue;
            };
            let child_rel = if rel.is_empty() {
                name.to_string()
            } else {
                format!("{rel}/{name}")
            };
            // lstat through the pinned parent: metadata
            // describes this directory's child, and a
            // symlink child is seen as a symlink, never
            // as its target.
            let Ok(meta) = dir.child_metadata(&name_os) else {
                report.record_error(&child_rel);
                continue;
            };
            if meta.file_type().is_symlink() {
                report.symlinks_skipped += 1;
                continue;
            }
            let child_label = if exclusions.is_empty() {
                PreparedExclusionLabel::default()
            } else {
                rel_label.child(name)
            };
            if excluded_in_context_label(exclusions, &prefixes, &child_label) {
                report.excluded_skipped += 1;
                continue;
            }
            if !valid_rel_path(&child_rel) {
                // Control/format/backslash in a name: the
                // manifest format cannot carry it, so it
                // must not enter the in-memory index either
                // (it would vanish on save and re-add every
                // run, and query would show a forged path).
                report.record_error(&child_rel);
                continue;
            }
            if meta.is_dir() {
                if depth + 1 > MAX_SCAN_DEPTH {
                    // Cap, not an error: truncated already
                    // blocks removal claims everywhere.
                    report.truncated = true;
                    continue;
                }
                if stack.len() >= pending_cap {
                    // Pending-dir cap: this subtree is not
                    // walked, and the scan says so instead
                    // of claiming completeness.
                    report.truncated = true;
                    continue;
                }
                stack.push((
                    dir.path().join(&name_os),
                    child_rel,
                    depth + 1,
                    fs_identity(&meta),
                    child_label,
                ));
            } else if meta.is_file() {
                if crate::char_count_exceeds(&child_rel, MAX_REL_PATH_CHARS) {
                    report.record_error(&child_rel);
                    continue;
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                report.entries.push(ManifestEntry {
                    rel_path: child_rel,
                    size: meta.len(),
                    mtime_unix: mtime,
                });
            }
        }
    }
    report.entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    report
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestDiff {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    /// In the manifest but now covered by exclusion patterns.
    pub now_excluded: Vec<String>,
}

impl ManifestDiff {
    pub fn changed_total(&self) -> u64 {
        (self.added.len() + self.changed.len() + self.removed.len()) as u64
    }
    pub fn is_clean(&self) -> bool {
        self.changed_total() == 0 && self.now_excluded.is_empty()
    }
}

pub fn diff_manifest(
    manifest: &Manifest,
    scan: &ScanReport,
    exclusion_patterns: &[String],
) -> ManifestDiff {
    diff_manifest_in_context(
        manifest,
        scan,
        &PreparedExclusions::new(exclusion_patterns),
        &[],
    )
}

/// Diff with root-context prefixes, so an entry indexed
/// before a multi-component pattern was added (root
/// `~/private`, pattern `private/*.key`, entry
/// `server.key`) is recognised as now-excluded and purged,
/// not merely hidden at query time.
fn diff_manifest_in_context(
    manifest: &Manifest,
    scan: &ScanReport,
    exclusions: &PreparedExclusions,
    prefixes: &[PreparedExclusionLabel],
) -> ManifestDiff {
    let mut diff = ManifestDiff::default();
    let scanned: BTreeMap<&str, &ManifestEntry> = scan
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    for e in &scan.entries {
        match manifest.entries.get(&e.rel_path) {
            None => diff.added.push(e.rel_path.clone()),
            Some(old) if old.size != e.size || old.mtime_unix != e.mtime_unix => {
                diff.changed.push(e.rel_path.clone())
            }
            Some(_) => {}
        }
    }
    // Precomputed error-path set: checking each absent
    // entry against up to 1024 error paths was quadratic.
    let error_set: std::collections::HashSet<&str> =
        scan.error_paths.iter().map(String::as_str).collect();
    let absence_unproven = |rel: &str| -> bool {
        if scan.truncated || (scan.error_entries > 0 && scan.error_paths.is_empty()) {
            return true;
        }
        if error_set.contains("") {
            return true;
        }
        let mut cur = rel;
        loop {
            if error_set.contains(cur) {
                return true;
            }
            match cur.rfind('/') {
                Some(i) => cur = &cur[..i],
                None => return false,
            }
        }
    };
    // Sorted manifest keys share parents in runs; the
    // folder caches each distinct parent's folded label
    // so only the final component folds per entry.
    let mut label_folder = ExclusionLabelFolder::default();
    for rel in manifest.entries.keys() {
        if !exclusions.is_empty()
            && excluded_in_context_label(exclusions, prefixes, &label_folder.label(rel))
        {
            diff.now_excluded.push(rel.clone());
        } else if !scanned.contains_key(rel.as_str()) && !absence_unproven(rel) {
            // A truncated or errored scan cannot prove
            // absence where it could not look: an unreadable
            // directory must not declare everything under it
            // removed (that would purge live entries from
            // the index on a transient permission error).
            diff.removed.push(rel.clone());
        }
    }
    diff
}

/// Suffixes of a root's path (and label) that can complete
/// a multi-component exclusion pattern. Multi-component
/// patterns are anchored at the label root, but a root at
/// `/home/u/private/secret` with pattern `private/secret`
/// is the excluded directory itself: its relative entry
/// paths (`id_rsa`) carry neither component, so matching
/// only the full absolute path (anchored, never matches)
/// or only relative paths leaves the whole tree indexed.
/// Testing every suffix (`home/u/private/secret`,
/// `u/private/secret`, `private/secret`, `secret`) against
/// the pattern, and prefixing relative paths with every
/// suffix (`private` + `server.key` for root
/// `/home/u/private` with `private/*.key`), closes that
/// hole without un-anchoring the pattern grammar itself.
/// Empty when no pattern is multi-component: single-
/// component patterns already match any component.
fn root_context_prefixes(
    label: &str,
    root: &Path,
    exclusions: &PreparedExclusions,
) -> Vec<PreparedExclusionLabel> {
    if !exclusions.has_multi_component() {
        return Vec::new();
    }
    let mut prefixes: Vec<String> = Vec::new();
    let mut add_suffixes = |text: &str| {
        let normalized = text.replace('\\', "/");
        let parts: Vec<&str> = normalized
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        for i in 0..parts.len() {
            let suffix = parts[i..].join("/");
            if !prefixes.contains(&suffix) {
                prefixes.push(suffix);
            }
        }
    };
    if !label.is_empty() {
        add_suffixes(label);
    }
    add_suffixes(&root.to_string_lossy());
    if let Ok(canonical) = std::fs::canonicalize(root) {
        add_suffixes(&canonical.to_string_lossy());
    }
    // Fold each suffix once here; per-entry checks reuse
    // them instead of reformatting and refolding
    // `prefix/rel` for every entry.
    prefixes
        .iter()
        .map(|suffix| PreparedExclusionLabel::new(suffix))
        .collect()
}

/// Exclusion test for a root-relative path, including
/// root-context completions (see `root_context_prefixes`).
fn excluded_in_context(
    exclusions: &PreparedExclusions,
    prefixes: &[PreparedExclusionLabel],
    rel: &str,
) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    excluded_in_context_label(exclusions, prefixes, &PreparedExclusionLabel::new(rel))
}

/// [`excluded_in_context`] for a label the caller
/// already folded (incrementally from its parent in a
/// tree walk, or via [`ExclusionLabelFolder`] in a flat
/// pass): no component refolds here, however many
/// patterns and root-context prefixes it is checked
/// against.
fn excluded_in_context_label(
    exclusions: &PreparedExclusions,
    prefixes: &[PreparedExclusionLabel],
    rel: &PreparedExclusionLabel,
) -> bool {
    !exclusions.is_empty()
        && (exclusions.matches_label(rel)
            || prefixes
                .iter()
                .any(|prefix| exclusions.matches_prefixed(prefix, rel)))
}

/// True when the root itself is covered by an exclusion
/// pattern, by label, by any component of its literal
/// path, by any component of the path it resolves to, or
/// by a multi-component pattern matching a suffix of
/// either path (the root *is* the excluded directory, or
/// sits under it). Relative entry paths inside such a
/// root do not carry the excluded components, so
/// entry-level matching alone would never purge them. The
/// canonical check closes the alias hole: a root that is
/// (or sits under) a symlink into an excluded tree —
/// `~/link` -> `~/.ssh`, or `~/docs/sub` where `docs`
/// links into `.ssh` — carries no excluded component
/// literally, yet scanning it would index the excluded
/// tree whole. The check is live, not cached at open, so
/// a root symlink retargeted into an excluded tree after
/// indexing is purged/hidden on the next run/query
/// instead of staying searchable.
fn root_is_excluded_prepared(label: &str, root: &Path, exclusions: &PreparedExclusions) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    if exclusions.matches(label) || exclusions.matches(&root.to_string_lossy().replace('\\', "/")) {
        return true;
    }
    // Multi-component pattern matching the root itself or
    // an ancestor suffix of it.
    if root_context_prefixes(label, root, exclusions)
        .iter()
        .any(|suffix| exclusions.matches_label(suffix))
    {
        return true;
    }
    match std::fs::canonicalize(root) {
        Ok(canonical) => exclusions.matches(&canonical.to_string_lossy().replace('\\', "/")),
        // Unresolvable. A plain missing root (unmounted
        // drive, deleted folder) keeps its literal verdict
        // so the offline index stays queryable. But when
        // the nearest existing component of the root is
        // itself a symlink — dangling alias, link loop,
        // target behind an unreadable ancestor — the root
        // may resolve into an excluded tree and we cannot
        // prove otherwise, so privacy fails closed. (A
        // symlink higher up, e.g. macOS `/tmp`, does not
        // count: the real directory below it is what the
        // missing remainder hangs from.)
        Err(_) => root
            .ancestors()
            .filter(|prefix| !prefix.as_os_str().is_empty())
            .find_map(|prefix| std::fs::symlink_metadata(prefix).ok())
            .map(|md| md.file_type().is_symlink())
            .unwrap_or(false),
    }
}

/// Real planner input for one root: scan + diff against the
/// stored manifest. This is what makes the planner's numbers
/// measured instead of caller-guessed.
pub fn root_state_from_disk(
    label: &str,
    kind: RootKind,
    root: &Path,
    manifest: &Manifest,
    exclusion_patterns: &[String],
) -> (RootState, ScanReport, ManifestDiff) {
    root_state_from_disk_inner(
        label,
        kind,
        root,
        manifest,
        &PreparedExclusions::new(exclusion_patterns),
        None,
    )
}

fn root_state_from_disk_inner(
    label: &str,
    kind: RootKind,
    root: &Path,
    manifest: &Manifest,
    exclusions: &PreparedExclusions,
    manifest_path: Option<&Path>,
) -> (RootState, ScanReport, ManifestDiff) {
    let available = root.is_dir();
    if root_is_excluded_prepared(label, root, exclusions) {
        // Do not even scan an excluded root, and every
        // indexed entry under it is now-excluded: the
        // planner's purge must empty the manifest, not
        // just the entries whose relative path happens to
        // match a pattern on its own.
        let diff = ManifestDiff {
            now_excluded: manifest.entries.keys().cloned().collect(),
            ..ManifestDiff::default()
        };
        let state = RootState {
            label: label.to_string(),
            kind,
            indexed_files: manifest.entries.len() as u64,
            changed_files: 0,
            error_files: 0,
            excluded_indexed_files: diff.now_excluded.len() as u64,
            last_indexed_at: if manifest.built_at_unix > 0 {
                Some(manifest.built_at_unix)
            } else {
                None
            },
            schema_version: manifest.schema_version,
            recent_query_hits: 0,
            available,
        };
        return (state, ScanReport::default(), diff);
    }
    let mut scan = if available {
        // Label-aware scan: an entry excluded only via the
        // root label must never enter the scan (and thus a
        // rebuild manifest) in the first place.
        scan_root_with_pending_cap(label, root, exclusions, MAX_PENDING_SCAN_DIRS)
    } else {
        ScanReport::default()
    };
    // The manifest (and its atomic-write temp siblings)
    // inside its own root is host state, not content:
    // indexing it makes the root permanently changed.
    if let Some(mp) = manifest_path {
        let rel_of = |base: &Path| {
            mp.strip_prefix(base)
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"))
        };
        let manifest_rel =
            rel_of(root).or_else(|| std::fs::canonicalize(root).ok().and_then(|c| rel_of(&c)));
        if let Some(mrel) = manifest_rel {
            let temp_prefix = match mrel.rfind('/') {
                Some(i) => format!("{}/.{}", &mrel[..i], &mrel[i + 1..]),
                None => format!(".{mrel}"),
            };
            scan.entries.retain(|e| {
                e.rel_path != mrel
                    && !e
                        .rel_path
                        .strip_prefix(&temp_prefix)
                        .is_some_and(|rest| rest.starts_with(".tmp-"))
            });
        }
    }
    let prefixes = root_context_prefixes(label, root, exclusions);
    let diff = diff_manifest_in_context(manifest, &scan, exclusions, &prefixes);
    let state = RootState {
        label: label.to_string(),
        kind,
        indexed_files: manifest.entries.len() as u64,
        changed_files: diff.changed_total(),
        error_files: scan.error_entries,
        excluded_indexed_files: diff.now_excluded.len() as u64,
        last_indexed_at: if manifest.built_at_unix > 0 {
            Some(manifest.built_at_unix)
        } else {
            None
        },
        schema_version: manifest.schema_version,
        recent_query_hits: 0,
        available,
    };
    (state, scan, diff)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootExecution {
    pub label: String,
    pub action: RootAction,
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub purged: usize,
    pub indexed_after: usize,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReport {
    pub roots: Vec<RootExecution>,
}

impl ExecutionReport {
    pub fn summary(&self) -> String {
        let acted = self
            .roots
            .iter()
            .filter(|r| {
                matches!(
                    r.action,
                    RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
                )
            })
            .count();
        // Saturating: pub indexed_after is unvalidated.
        let total: usize = self
            .roots
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.indexed_after));
        format!(
            "index execution: {} root(s), {} acted, {} entries indexed",
            self.roots.len(),
            acted,
            total
        )
    }
}

/// One root the executor manages: where it lives, where its
/// manifest persists, and the in-memory manifest itself.
pub struct ManagedRoot {
    pub label: String,
    pub kind: RootKind,
    pub root: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: Manifest,
}

impl ManagedRoot {
    pub fn open(label: &str, kind: RootKind, root: PathBuf, manifest_path: PathBuf) -> Self {
        // Verify the loaded manifest belongs to this root:
        // a manifest written for another root (shared or
        // misconfigured path, stale state dir) must not be
        // adopted as this root's index — its entries would
        // surface under this root's label in queries and
        // diff as phantom removals. A mismatch (including a
        // corrupt/foreign header, whose label is empty)
        // starts empty and rebuilds.
        let manifest = match Manifest::load(&manifest_path) {
            Ok(m) if m.root_label == Manifest::stored_label(label) => m,
            _ => Manifest::new(label),
        };
        Self {
            label: label.to_string(),
            kind,
            root,
            manifest_path,
            manifest,
        }
    }
}

/// Drop retained (unscanned) entries until the manifest
/// fits the save/load round-trip cap; scanned entries win.
/// Returns how many entries were dropped, so execution
/// counts can report them as removed instead of silently
/// shrinking the index.
fn drop_excess_retained(manifest: &mut Manifest, scan: &ScanReport) -> usize {
    if manifest.entries.len() <= MAX_SCAN_ENTRIES {
        return 0;
    }
    let scanned: std::collections::BTreeSet<&str> =
        scan.entries.iter().map(|e| e.rel_path.as_str()).collect();
    let excess = manifest.entries.len() - MAX_SCAN_ENTRIES;
    let drop_keys: Vec<String> = manifest
        .entries
        .keys()
        .filter(|k| !scanned.contains(k.as_str()))
        .take(excess)
        .cloned()
        .collect();
    let dropped = drop_keys.len();
    for k in drop_keys {
        manifest.entries.remove(&k);
    }
    dropped
}

/// Canonical comparison key for a manifest path, so two
/// roots pointing at the same file through different
/// spellings (`a/./m`, `a/sub/../m`, a symlinked parent, a
/// symlink to the manifest itself, case variants on
/// case-insensitive filesystems) are recognised as
/// sharing one manifest instead of overwriting each
/// other. Existing paths canonicalize fully; a missing
/// manifest canonicalizes its parent and appends the file
/// name; a missing parent falls back to lexical
/// normalisation of the absolute spelling.
fn canonical_path_key(path: &Path) -> String {
    let resolved =
        std::fs::canonicalize(path).unwrap_or_else(|_| match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                match std::fs::canonicalize(parent) {
                    Ok(parent) => parent.join(name),
                    Err(_) => lexical_absolute(path),
                }
            }
            _ => lexical_absolute(path),
        });
    let text = resolved.to_string_lossy().replace('\\', "/");
    #[cfg(any(target_os = "macos", windows))]
    let text = text.to_lowercase();
    text
}

fn lexical_absolute(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in absolute.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Plan + execute one maintenance run over managed roots.
/// Returns the plan that was executed (for display) and the
/// per-root results. Manifests persist only for roots that
/// acted; a save failure is reported in the root note and
/// the in-memory manifest still advances (next run re-diffs
/// against disk truth either way).
pub fn run_maintenance(
    roots: &mut [ManagedRoot],
    policy: &MaintenancePolicy,
    conditions: MaintenanceConditions,
) -> (MaintenancePlan, ExecutionReport) {
    // Measure roots the planner will consider (first
    // MAX_ROOTS, first of each truncated label) so the
    // planner sees real stats; scanning roots it will
    // ignore is pure waste. Ignored roots get a cheap
    // state so planner warnings/counts stay honest.
    // Patterns fold once for every root's scan + diff.
    let exclusions = PreparedExclusions::new(&policy.exclusion_patterns);
    let mut measured = Vec::with_capacity(roots.len());
    let mut seen_labels: std::collections::BTreeSet<String> = Default::default();
    for (i, r) in roots.iter().enumerate() {
        let label_key = r
            .label
            .chars()
            .take(crate::index_maintenance::MAX_LABEL_CHARS)
            .collect::<String>()
            .to_ascii_lowercase();
        let eligible = i < crate::index_maintenance::MAX_ROOTS && seen_labels.insert(label_key);
        if eligible {
            measured.push(root_state_from_disk_inner(
                &r.label,
                r.kind,
                &r.root,
                &r.manifest,
                &exclusions,
                Some(&r.manifest_path),
            ));
        } else {
            measured.push((
                RootState {
                    label: r.label.clone(),
                    kind: r.kind,
                    indexed_files: r.manifest.entries.len() as u64,
                    changed_files: 0,
                    error_files: 0,
                    excluded_indexed_files: 0,
                    last_indexed_at: if r.manifest.built_at_unix > 0 {
                        Some(r.manifest.built_at_unix)
                    } else {
                        None
                    },
                    schema_version: r.manifest.schema_version,
                    recent_query_hits: 0,
                    available: r.root.is_dir(),
                },
                ScanReport::default(),
                ManifestDiff::default(),
            ));
        }
    }
    // Two roots sharing one manifest path would overwrite
    // each other's index on every save. Detect it up front
    // and refuse those saves by name instead of clobbering.
    // Canonical keys: `a/./m.manifest` and `a/m.manifest`
    // (or a symlinked parent / manifest symlink) are the
    // same file and must not take turns overwriting it.
    let shared_manifest_paths: std::collections::BTreeSet<String> = {
        let mut seen: std::collections::BTreeSet<String> = Default::default();
        let mut shared: std::collections::BTreeSet<String> = Default::default();
        for r in roots.iter() {
            let key = canonical_path_key(&r.manifest_path);
            if !seen.insert(key.clone()) {
                shared.insert(key);
            }
        }
        shared
    };
    let states: Vec<RootState> = measured.iter().map(|(s, _, _)| s.clone()).collect();
    let plan = plan_index_maintenance(&states, &conditions, policy);
    let mut report = ExecutionReport::default();

    // Plan labels are truncated to MAX_LABEL_CHARS; match
    // on the truncated form (first unused) so a long-label
    // root is executed, not silently skipped. Truncated
    // labels are computed once and queued per label in
    // root order, so each plan root pops exactly the first
    // unused root the old position scan found, instead of
    // re-truncating every label per plan root.
    let mut roots_by_label: HashMap<String, std::collections::VecDeque<usize>> = HashMap::new();
    for (i, r) in roots.iter().enumerate() {
        let truncated: String = r
            .label
            .chars()
            .take(crate::index_maintenance::MAX_LABEL_CHARS)
            .collect();
        roots_by_label.entry(truncated).or_default().push_back(i);
    }
    for root_plan in &plan.roots {
        let Some(idx) = roots_by_label
            .get_mut(&root_plan.label)
            .and_then(|q| q.pop_front())
        else {
            continue;
        };
        let (_, scan, diff) = &measured[idx];
        let root = &mut roots[idx];
        let mut exec = RootExecution {
            label: root.label.clone(),
            action: root_plan.action,
            added: 0,
            changed: 0,
            removed: 0,
            purged: 0,
            indexed_after: root.manifest.entries.len(),
            note: root_plan.reason.clone(),
        };
        let acted = match root_plan.action {
            RootAction::Incremental => {
                for e in &scan.entries {
                    root.manifest.entries.insert(e.rel_path.clone(), e.clone());
                }
                for rel in &diff.removed {
                    root.manifest.entries.remove(rel);
                }
                let purged = diff
                    .now_excluded
                    .iter()
                    .filter(|rel| root.manifest.entries.remove(*rel).is_some())
                    .count();
                // Cap-dropped retained entries are removals
                // too; counting only the diff would report
                // a shrinking index as unchanged.
                let dropped = drop_excess_retained(&mut root.manifest, scan);
                exec.added = diff.added.len();
                exec.changed = diff.changed.len();
                exec.removed = diff.removed.len() + dropped;
                exec.purged = purged;
                if dropped > 0 {
                    exec.note = format!(
                        "{} ({dropped} retained entr{} dropped at the manifest cap)",
                        exec.note,
                        if dropped == 1 { "y" } else { "ies" }
                    );
                }
                true
            }
            RootAction::FullRebuild => {
                if scan.is_complete() {
                    root.manifest.entries = scan
                        .entries
                        .iter()
                        .map(|e| (e.rel_path.clone(), e.clone()))
                        .collect();
                    // Honest diff counts, not scan size:
                    // entries already indexed are neither
                    // added nor changed by a rebuild.
                    exec.added = diff.added.len();
                    exec.changed = diff.changed.len();
                    exec.removed = diff.removed.len();
                } else {
                    // Incomplete scan (cap hit or unreadable
                    // subtrees): replacing the manifest whole
                    // would clobber every previously indexed
                    // entry the scan could not reach. Merge
                    // instead, retaining prior entries except
                    // now-excluded ones (privacy still wins),
                    // and say the index is partial.
                    for e in &scan.entries {
                        root.manifest.entries.insert(e.rel_path.clone(), e.clone());
                    }
                    // Remove after inserting scanned entries:
                    // a now-excluded entry must not survive
                    // via the scan side of the merge.
                    for rel in &diff.now_excluded {
                        root.manifest.entries.remove(rel);
                    }
                    // Manifest cap: retained + scanned must
                    // not exceed what a save/load round-trip
                    // can carry, or the tail would silently
                    // vanish on reload. Scanned entries win;
                    // dropped retained entries count as
                    // removed (the diff's own removals are
                    // retained by a partial scan, so they do
                    // not count here).
                    let dropped = drop_excess_retained(&mut root.manifest, scan);
                    exec.added = diff.added.len();
                    exec.changed = diff.changed.len();
                    exec.removed = dropped;
                    exec.note = format!(
                        "{} (partial scan: {} error(s), truncated={}; previous entries retained{}, index is partial)",
                        root_plan.reason,
                        scan.error_entries,
                        scan.truncated,
                        if dropped > 0 {
                            format!(", {dropped} dropped at the manifest cap")
                        } else {
                            String::new()
                        }
                    );
                }
                exec.purged = diff
                    .now_excluded
                    .iter()
                    .filter(|rel| !root.manifest.entries.contains_key(*rel))
                    .count();
                true
            }
            RootAction::PurgeExcluded => {
                exec.purged = diff
                    .now_excluded
                    .iter()
                    .filter(|rel| root.manifest.entries.remove(*rel).is_some())
                    .count();
                true
            }
            RootAction::SkipFresh | RootAction::Defer | RootAction::Unavailable => false,
        };
        if acted {
            // Only a complete scan earns a fresh built_at:
            // advancing it after a partial scan would label
            // a partial index fresh and defer the retry that
            // would complete it until the stale threshold.
            // A failed/refused save must not advance
            // freshness either: the next run would diff
            // against the in-memory manifest, call it fresh,
            // and never rewrite the disk manifest.
            let prev_incomplete = root.manifest.incomplete;
            if scan.is_complete() {
                // Rebuilt/merged from a complete enumeration:
                // dropped load tail is superseded by disk truth.
                root.manifest.incomplete = false;
            }
            let prev_built = root.manifest.built_at_unix;
            let prev_schema = root.manifest.schema_version;
            let prev_label = root.manifest.root_label.clone();
            if scan.is_complete() {
                root.manifest.built_at_unix = conditions.now;
            }
            root.manifest.schema_version = MANIFEST_VERSION;
            root.manifest.root_label = root.label.clone();
            let save_failed =
                if shared_manifest_paths.contains(&canonical_path_key(&root.manifest_path)) {
                    exec.note = format!(
                        "{} (manifest not saved: {} is shared by multiple roots)",
                        exec.note,
                        root.manifest_path.display()
                    );
                    true
                } else if let Err(e) = root.manifest.save(&root.manifest_path) {
                    exec.note = format!("{} (manifest save failed: {e})", exec.note);
                    true
                } else {
                    false
                };
            if save_failed {
                root.manifest.incomplete = prev_incomplete;
                root.manifest.built_at_unix = prev_built;
                root.manifest.schema_version = prev_schema;
                root.manifest.root_label = prev_label;
            }
        }
        exec.indexed_after = root.manifest.entries.len();
        report.roots.push(exec);
    }
    (plan, report)
}

// ---------- query over manifests ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexHit {
    pub root_label: String,
    pub rel_path: String,
    pub size: u64,
    pub mtime_unix: i64,
    pub score: i64,
    /// Credential-shaped path: consumers must mask/refuse
    /// execution like file_search hits.
    pub sensitive: bool,
}

/// Fold `path` into a reused buffer, exactly
/// `path.to_lowercase()`: char-wise folding differs from
/// whole-string folding only for capital sigma, whose
/// final form (ς vs σ) depends on word context, so a
/// path containing `Σ` takes the allocating whole-string
/// path and every other path folds in place with no
/// per-entry allocation after the buffer warms up.
pub(crate) fn fold_lowercase_into(buf: &mut String, path: &str) {
    if path.contains('Σ') {
        *buf = path.to_lowercase();
        return;
    }
    buf.clear();
    for c in path.chars() {
        buf.extend(c.to_lowercase());
    }
}

/// Score one entry against already-lowercased `terms`
/// (and the `.ext` suffix, when present), or `None` when
/// it does not match. `path_l` is the entry path already
/// folded with `str::to_lowercase`; this is the exact
/// historical matching/ranking rule.
fn query_entry_score_folded(
    path_l: &str,
    terms: &[String],
    ext_suffix: Option<&str>,
) -> Option<i64> {
    let name_l = path_l.rsplit('/').next().unwrap_or(path_l);
    if let Some(suffix) = ext_suffix {
        if !name_l.ends_with(suffix) {
            return None;
        }
    }
    if !terms.iter().all(|t| path_l.contains(t.as_str())) {
        return None;
    }
    let mut score: i64 = 0;
    for t in terms {
        if name_l == t.as_str() {
            score += 100;
        } else if name_l.starts_with(t.as_str()) {
            score += 60;
        } else if name_l.contains(t.as_str()) {
            score += 40;
        } else {
            score += 10;
        }
    }
    Some(score)
}

/// `hay` (ASCII) folded byte-wise equals `needle`
/// (already lowercased, possibly non-ASCII: its bytes
/// then simply never equal an ASCII haystack byte).
fn ascii_folded_eq(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() == needle.len()
        && hay
            .iter()
            .zip(needle)
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
}

/// A needle prepared once per query for linear-time
/// substring search over ASCII-folded haystack bytes
/// (Knuth-Morris-Pratt). The naive windows scan is
/// quadratic on near-match input (`a^511+b` against a
/// 1024-char `a…` path, per entry over up to 200k
/// entries; likewise clipboard bodies). The needle is
/// stored as given (callers pass it already lowercased);
/// haystack bytes fold via `to_ascii_lowercase`, so a
/// non-ASCII needle byte never equals an ASCII haystack
/// byte, exactly as the windows scan behaved. An empty
/// needle matches everywhere; callers whose contract
/// differs guard before calling.
pub(crate) struct FoldedNeedle {
    needle: Vec<u8>,
    lps: Vec<usize>,
}

impl FoldedNeedle {
    pub(crate) fn new(needle: &[u8]) -> Self {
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
        Self {
            needle: needle.to_vec(),
            lps,
        }
    }

    pub(crate) fn contains_in(&self, hay: &[u8]) -> bool {
        if self.needle.is_empty() {
            return true;
        }
        if self.needle.len() > hay.len() {
            return false;
        }
        let mut matched = 0usize;
        for &byte in hay {
            let byte = byte.to_ascii_lowercase();
            while matched > 0 && byte != self.needle[matched] {
                matched = self.lps[matched - 1];
            }
            if byte == self.needle[matched] {
                matched += 1;
                if matched == self.needle.len() {
                    return true;
                }
            }
        }
        false
    }
}

/// Allocation-free [`query_entry_score_folded`] for an
/// ASCII relative path: its `to_lowercase()` is exactly
/// ASCII folding, so matching borrows the original path
/// and folds bytes on the fly instead of lowercasing
/// (and allocating) the whole path per entry. The name
/// boundary is the same `/` in both spellings, since
/// folding never produces or removes a `/`.
fn query_entry_score_ascii(
    rel_path: &str,
    terms: &[String],
    needles: &[FoldedNeedle],
    ext_suffix: Option<&str>,
) -> Option<i64> {
    debug_assert!(rel_path.is_ascii());
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if let Some(suffix) = ext_suffix {
        let name = name.as_bytes();
        let suffix = suffix.as_bytes();
        if name.len() < suffix.len() || !ascii_folded_eq(&name[name.len() - suffix.len()..], suffix)
        {
            return None;
        }
    }
    if !needles.iter().all(|n| n.contains_in(rel_path.as_bytes())) {
        return None;
    }
    let mut score: i64 = 0;
    for (t, needle) in terms.iter().zip(needles) {
        if ascii_folded_eq(name.as_bytes(), t.as_bytes()) {
            score += 100;
        } else if name.len() >= t.len()
            && ascii_folded_eq(&name.as_bytes()[..t.len()], t.as_bytes())
        {
            score += 60;
        } else if needle.contains_in(name.as_bytes()) {
            score += 40;
        } else {
            score += 10;
        }
    }
    Some(score)
}

/// Metadata query: whitespace terms must all match the path
/// (case-insensitive substring), `ext:pdf` filters extension.
/// Ranking: exact file-name match > name prefix > name
/// substring > path substring, then newest first.
/// Exclusion patterns are enforced at query time as well
/// as index time: an entry indexed before a pattern was
/// added (purge not yet run, or its save failed) must not
/// surface, and neither must anything under an excluded
/// root.
pub fn query_manifests(
    roots: &[ManagedRoot],
    query: &str,
    limit: usize,
    exclusion_patterns: &[String],
) -> Vec<IndexHit> {
    // Query length cap, refused whole: truncating a long
    // query would silently drop constraints and widen the
    // result set.
    if crate::char_count_exceeds(query, MAX_MANIFEST_QUERY_CHARS) {
        return Vec::new();
    }
    let limit = limit.clamp(1, MAX_QUERY_RESULTS);
    let mut terms: Vec<String> = Vec::new();
    let mut ext: Option<String> = None;
    // Strict: extra tokens and empty/invalid ext are not
    // silently dropped — dropping a constraint widens results.
    let tokens: Vec<&str> = query.split_whitespace().collect();
    if tokens.len() > 16 {
        return Vec::new();
    }
    for tok in tokens {
        if let Some(e) = tok.strip_prefix("ext:") {
            let e = e.trim_start_matches('.').to_lowercase();
            if e.is_empty()
                || crate::char_count_exceeds(&e, 16)
                || !e.chars().all(|c| c.is_ascii_alphanumeric())
                || ext.is_some()
            {
                return Vec::new();
            }
            ext = Some(e);
        } else {
            terms.push(tok.to_lowercase());
        }
    }
    let ext_suffix = ext.as_ref().map(|e| format!(".{e}"));
    // KMP automata per term, prepared once for all entries.
    let needles: Vec<FoldedNeedle> = terms
        .iter()
        .map(|t| FoldedNeedle::new(t.as_bytes()))
        .collect();
    // Bounded top-`limit` selection: at most `limit` hits
    // are ever retained, however many entries match. The
    // heap holds the current best set with the worst of
    // them on top; a candidate only allocates its hit
    // strings when it actually enters the set. Ordering is
    // the historical one (score desc, mtime desc, path
    // asc), with insertion sequence as the final tiebreak
    // so equal hits keep root/entry order.
    #[derive(PartialEq, Eq)]
    struct Ranked {
        score: i64,
        mtime_unix: i64,
        rel_path: String,
        root_label: String,
        sensitive: bool,
        size: u64,
        seq: u64,
    }
    impl Ord for Ranked {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            // "Greater" means "better hit".
            self.score
                .cmp(&other.score)
                .then(self.mtime_unix.cmp(&other.mtime_unix))
                .then(other.rel_path.cmp(&self.rel_path))
                .then(other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for Ranked {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<Ranked>> =
        std::collections::BinaryHeap::with_capacity(limit + 1);
    let mut seq: u64 = 0;
    // Exclusion patterns fold once for the whole query,
    // not once per entry (and per root-context prefix).
    let exclusions = PreparedExclusions::new(exclusion_patterns);
    // Manifest entries are sorted by relative path, so
    // parents repeat in runs across the whole query;
    // cache each distinct parent's folded label and fold
    // only the final component per entry.
    let mut label_folder = ExclusionLabelFolder::default();
    // Reused fold buffer for non-ASCII paths; ASCII paths
    // match allocation-free against the original spelling.
    let mut folded_path = String::new();
    for root in roots {
        if root_is_excluded_prepared(&root.label, &root.root, &exclusions) {
            continue;
        }
        let prefixes = root_context_prefixes(&root.label, &root.root, &exclusions);
        for e in root.manifest.entries.values() {
            if !exclusions.is_empty()
                && excluded_in_context_label(
                    &exclusions,
                    &prefixes,
                    &label_folder.label(&e.rel_path),
                )
            {
                continue;
            }
            let score = if e.rel_path.is_ascii() {
                query_entry_score_ascii(&e.rel_path, &terms, &needles, ext_suffix.as_deref())
            } else {
                fold_lowercase_into(&mut folded_path, &e.rel_path);
                query_entry_score_folded(&folded_path, &terms, ext_suffix.as_deref())
            };
            let Some(score) = score else {
                continue;
            };
            seq += 1;
            if heap.len() >= limit {
                // Compare against the worst retained hit
                // without allocating: only a strictly
                // better candidate displaces it.
                let worst = &heap.peek().unwrap().0;
                let better = score > worst.score
                    || (score == worst.score
                        && (e.mtime_unix > worst.mtime_unix
                            || (e.mtime_unix == worst.mtime_unix
                                && e.rel_path.as_str() < worst.rel_path.as_str())));
                if !better {
                    continue;
                }
                heap.pop();
            }
            heap.push(std::cmp::Reverse(Ranked {
                score,
                mtime_unix: e.mtime_unix,
                rel_path: e.rel_path.clone(),
                root_label: root.label.clone(),
                sensitive: crabby_agent_types::is_sensitive_file_name(
                    &root.root.join(&e.rel_path).to_string_lossy(),
                ) || crabby_agent_types::is_sensitive_file_name(&format!(
                    "{}/{}",
                    root.label, e.rel_path
                )),
                size: e.size,
                seq,
            }));
        }
    }
    let mut hits: Vec<Ranked> = heap.into_iter().map(|r| r.0).collect();
    hits.sort_by(|a, b| b.cmp(a));
    hits.into_iter()
        .map(|h| IndexHit {
            sensitive: h.sensitive,
            root_label: h.root_label,
            rel_path: h.rel_path,
            size: h.size,
            mtime_unix: h.mtime_unix,
            score: h.score,
        })
        .collect()
}

// ---------- host: watcher + next_run_at arming ----------

/// How often the host polls root signatures for changes on
/// the polling fallback path (native hosts drain events on
/// every tick instead).
pub const WATCH_POLL_SECS: i64 = 5;
/// Directory watches armed per host (all roots combined).
/// Beyond this the host degrades to signature polling
/// rather than holding unbounded kernel descriptors.
pub const MAX_WATCH_DIRS: usize = 512;
/// Watch recursion depth below each root, matching the
/// signature fallback's reach.
pub const WATCH_DEPTH: usize = 4;
/// Quiet period after the last detected change before the
/// maintenance run fires, so a burst of writes (an unzip, a
/// build) coalesces into one run.
pub const WATCH_DEBOUNCE_SECS: i64 = 10;
/// Directory entries folded into one root signature.
pub const MAX_SIGNATURE_DIRS: usize = 512;
/// Fallback re-arm when a plan carries no next_run_at (all
/// roots acted or unavailable): retry on the stale cadence,
/// never busy-loop.
pub const MIN_REARM_SECS: i64 = 60;

/// Bounded signature of a root: (relative dir, mtime) for
/// the root and its subdirectories, depth-capped, symlinks
/// never followed. Directory mtimes move on create/delete/
/// rename inside them, which is what an index refresh needs
/// to notice; in-place content edits are caught by the
/// scheduled stale run's size+mtime diff, not the watcher,
/// and the label says so.
pub fn root_signature(root: &Path) -> Vec<(String, i64)> {
    root_signature_excluding("", root, &PreparedExclusions::default())
}

fn root_signature_excluding(
    label: &str,
    root: &Path,
    exclusions: &PreparedExclusions,
) -> Vec<(String, i64)> {
    use crate::store_paths::{fs_identity, VerifiedDir};
    fn mtime_of(meta: &std::fs::Metadata) -> i64 {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    // Missing/non-directory root keeps the historical
    // one-entry signature, so appearing/disappearing is a
    // visible change.
    let root_dir = match VerifiedDir::open_root(root) {
        Ok(d) => d,
        Err(_) => {
            let mtime = std::fs::metadata(root).map(|m| mtime_of(&m)).unwrap_or(0);
            return vec![(String::new(), mtime)];
        }
    };
    let prefixes = root_context_prefixes(label, root, exclusions);
    let mut out: Vec<(String, i64)> = Vec::new();
    // Pending stack is capped like the scan's: signature
    // polling runs on a timer and must not allocate for a
    // hostile tree. Past the cap the signature is partial
    // (deterministic subset) and the scheduled stale
    // rescan is the backstop.
    const MAX_PENDING_SIGNATURE_DIRS: usize = 1024;
    // Stack also carries each directory's folded label,
    // so a child folds only its own name (see scan).
    let mut stack: Vec<(
        PathBuf,
        String,
        usize,
        Option<crate::store_paths::FsIdentity>,
        PreparedExclusionLabel,
    )> = vec![(
        root_dir.path().to_path_buf(),
        String::new(),
        0,
        root_dir.identity(),
        PreparedExclusionLabel::default(),
    )];
    while let Some((dir_path, rel, depth, identity, rel_label)) = stack.pop() {
        if out.len() >= MAX_SIGNATURE_DIRS {
            break;
        }
        // Pinned open: a directory swapped for a symlink
        // since listing contributes a zero-mtime marker
        // (a visible signature change) and is not followed.
        let dir = match VerifiedDir::open(&dir_path, identity) {
            Ok(d) => d,
            Err(_) => {
                out.push((rel, 0));
                continue;
            }
        };
        out.push((rel.clone(), mtime_of(dir.metadata())));
        if depth >= 4 {
            continue;
        }
        // Bounded enumeration: a directory with millions of
        // names must not allocate unboundedly on every poll
        // tick. Past the bound the signature is partial and
        // the scheduled stale rescan is the backstop.
        let Ok(listing) = dir.entries(8192) else {
            continue;
        };
        let mut children = listing.entries;
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name_os, _) in children {
            let Ok(meta) = dir.child_metadata(&name_os) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if stack.len() >= MAX_PENDING_SIGNATURE_DIRS {
                break;
            }
            let name = name_os.to_string_lossy().into_owned();
            let child_label = if exclusions.is_empty() {
                PreparedExclusionLabel::default()
            } else {
                rel_label.child(&name)
            };
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            // Excluded subtrees are not even polled: their
            // names/mtimes stay out of the signature and
            // writes there do not dirty the host.
            if excluded_in_context_label(exclusions, &prefixes, &child_label) {
                continue;
            }
            stack.push((
                dir.path().join(&name_os),
                child_rel,
                depth + 1,
                fs_identity(&meta),
                child_label,
            ));
        }
    }
    out.sort();
    out
}

/// What one host tick did, for the status line / log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostTick {
    /// Nothing due; next run armed at the given time.
    Armed { next_run_at: Option<i64> },
    /// A change was seen; run scheduled after the debounce.
    ChangeDetected { run_at: i64 },
    /// Maintenance ran; summary + re-armed time.
    Ran {
        summary: String,
        next_run_at: Option<i64>,
    },
}

/// Directories to watch under one root: the root plus
/// subdirectories to [`WATCH_DEPTH`], symlinks never
/// followed, excluded subtrees pruned (privacy: an excluded
/// tree is not even watched). Bounded by the caller's
/// remaining budget; `truncated` says the bound cut the set.
pub fn collect_watch_dirs(
    root: &Path,
    exclusion_patterns: &[String],
    budget: usize,
) -> (Vec<PathBuf>, bool) {
    collect_watch_dirs_labeled(
        "",
        root,
        &PreparedExclusions::new(exclusion_patterns),
        budget,
    )
}

fn collect_watch_dirs_labeled(
    label: &str,
    root: &Path,
    exclusions: &PreparedExclusions,
    budget: usize,
) -> (Vec<PathBuf>, bool) {
    use crate::store_paths::{fs_identity, VerifiedDir};
    // An excluded root — including a symlink alias into an
    // excluded tree, or a root that *is* a multi-component
    // pattern's directory — is not even watched.
    if root_is_excluded_prepared(label, root, exclusions) {
        return (Vec::new(), false);
    }
    if budget == 0 {
        return (Vec::new(), root.is_dir());
    }
    let prefixes = root_context_prefixes(label, root, exclusions);
    let root_dir = match VerifiedDir::open_root(root) {
        Ok(d) => d,
        Err(_) => return (Vec::new(), false),
    };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    // (display path, open path under the resolved root,
    // relative path, depth, identity at listing). Pending
    // entries are capped by the budget itself: more
    // pending dirs than watches available is truncation,
    // reported as partial coverage by the caller.
    // Stack also carries each directory's folded label,
    // so a child folds only its own name (see scan).
    let mut stack: Vec<(
        PathBuf,
        PathBuf,
        String,
        usize,
        Option<crate::store_paths::FsIdentity>,
        PreparedExclusionLabel,
    )> = vec![(
        root.to_path_buf(),
        root_dir.path().to_path_buf(),
        String::new(),
        0,
        root_dir.identity(),
        PreparedExclusionLabel::default(),
    )];
    while let Some((display, open_path, rel, depth, identity, rel_label)) = stack.pop() {
        if out.len() >= budget {
            truncated = true;
            break;
        }
        // Pinned open, identity re-verified: a directory
        // swapped for a symlink since listing is not
        // watched through the link, and the coverage gap
        // is reported as truncation/partial.
        let dir = match VerifiedDir::open(&open_path, identity) {
            Ok(d) => d,
            Err(_) => {
                truncated = true;
                continue;
            }
        };
        out.push(display.clone());
        let listing = match dir.entries(8192) {
            Ok(l) => l,
            Err(_) => {
                truncated = true;
                continue;
            }
        };
        if listing.overflow || listing.had_error {
            // Enumeration was cut: subdirectories beyond
            // the bound are unwatched, so coverage is
            // partial, never silently complete.
            truncated = true;
        }
        let mut children = listing.entries;
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name_os, _) in children {
            let Ok(meta) = dir.child_metadata(&name_os) else {
                truncated = true;
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let name = name_os.to_string_lossy().into_owned();
            let child_label = if exclusions.is_empty() {
                PreparedExclusionLabel::default()
            } else {
                rel_label.child(&name)
            };
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if excluded_in_context_label(exclusions, &prefixes, &child_label) {
                continue;
            }
            if depth >= WATCH_DEPTH {
                // Real subdirectories below the watch depth
                // are unwatched until a change arms them:
                // partial coverage, honestly labelled.
                truncated = true;
                continue;
            }
            if stack.len() + out.len() >= budget {
                truncated = true;
                continue;
            }
            stack.push((
                display.join(&name_os),
                dir.path().join(&name_os),
                child_rel,
                depth + 1,
                fs_identity(&meta),
                child_label,
            ));
        }
    }
    // Final re-verification before handing paths to the
    // watcher: a non-root directory swapped for a symlink
    // during collection is dropped (partial), not watched
    // through the link. The root itself may be a
    // host-chosen symlink and is exempt.
    out.retain(|dir| {
        if dir == root {
            return true;
        }
        let ok = std::fs::symlink_metadata(dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !ok {
            truncated = true;
        }
        ok
    });
    out.sort();
    (out, truncated)
}

/// Which change-notification mechanism is actually live.
/// The status line renders this verbatim; polling is never
/// dressed up as OS notifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchMode {
    Native {
        backend: WatchBackend,
        /// Directories covered. Linux: inotify watches
        /// armed. Windows/macOS: roots under a recursive
        /// kernel watch (one handle/stream each).
        dirs: usize,
        /// Coverage is partial (a recursive watch reported
        /// truncation/skipped dirs): the scheduled stale
        /// run is the backstop and the label says so.
        partial: bool,
    },
    Polling {
        reason: String,
    },
}

impl WatchMode {
    pub fn is_native(&self) -> bool {
        matches!(self, WatchMode::Native { .. })
    }
    pub fn backend(&self) -> Option<WatchBackend> {
        match self {
            WatchMode::Native { backend, .. } => Some(*backend),
            WatchMode::Polling { .. } => None,
        }
    }
    pub fn label(&self) -> String {
        match self {
            WatchMode::Native {
                backend,
                dirs,
                partial,
            } => {
                let unit = match backend {
                    WatchBackend::NativeInotify => "dirs",
                    _ => "root(s)",
                };
                let partial = if *partial {
                    ", partial coverage - periodic rescan covers the rest"
                } else {
                    ""
                };
                format!("watching ({}, {dirs} {unit}{partial})", backend.label())
            }
            WatchMode::Polling { reason } => format!("watching (polling: {reason})"),
        }
    }
}

/// How the host arms native watching for one backend. Pure
/// decision, unit-tested for every backend on any platform,
/// so the Windows/macOS paths are exercised logically even
/// where they cannot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchStrategy {
    /// Linux inotify: one watch per directory, walked by
    /// the host so excluded subtrees are never watched and
    /// depth/count stay bounded; new directories are armed
    /// as they appear.
    PerDirectoryPruned,
    /// Windows `ReadDirectoryChangesW` / macOS FSEvents:
    /// one recursive kernel watch per root via
    /// `Watcher::watch_recursive`. New subdirectories are
    /// covered natively; excluded subtrees cannot be pruned
    /// from a subtree watch, so their events are filtered
    /// in `event_is_relevant` instead.
    RecursiveSubtree,
    /// No native backend on this platform.
    Polling,
}

pub fn watch_strategy(backend: WatchBackend) -> WatchStrategy {
    match backend {
        WatchBackend::NativeInotify => WatchStrategy::PerDirectoryPruned,
        WatchBackend::NativeReadDirectoryChanges | WatchBackend::NativeFsEvents => {
            WatchStrategy::RecursiveSubtree
        }
        WatchBackend::PollingFallback { .. } => WatchStrategy::Polling,
    }
}

/// The long-lived host the overlay/shell drives: managed
/// roots + policy + the armed timer + the watcher.
/// `tick(now, conditions)` is the whole contract: call it
/// on the UI loop's existing timeout; it drains native
/// watcher events (or polls signatures at most every
/// [`WATCH_POLL_SECS`] on the fallback path), runs
/// maintenance when the armed time passes or a debounced
/// change settles, and re-arms from the executed plan's
/// `next_run_at`.
pub struct IndexHost {
    pub roots: Vec<ManagedRoot>,
    pub policy: MaintenancePolicy,
    next_run_at: Option<i64>,
    signatures: Vec<Vec<(String, i64)>>,
    last_poll_at: i64,
    dirty_since: Option<i64>,
    pub last_summary: String,
    watcher: Option<Watcher>,
    /// Per-directory watches (Linux strategy only):
    /// directory -> core watch token.
    watched: HashMap<PathBuf, u32>,
    /// Recursive root watches (Windows/macOS strategy):
    /// root -> core watch token.
    watched_roots: HashMap<PathBuf, u32>,
    watch_mode: WatchMode,
}

impl IndexHost {
    pub fn new(roots: Vec<ManagedRoot>, policy: MaintenancePolicy) -> Self {
        let signatures = Self::signatures_now(&roots, &policy.exclusion_patterns);
        let mut host = Self {
            roots,
            policy,
            // Due immediately: the first tick plans against
            // real disk state and arms from the result.
            next_run_at: Some(0),
            signatures,
            last_poll_at: i64::MIN / 2,
            dirty_since: None,
            last_summary: "index host not run yet".into(),
            watcher: None,
            watched: HashMap::new(),
            watched_roots: HashMap::new(),
            watch_mode: WatchMode::Polling {
                reason: "not armed yet".into(),
            },
        };
        host.arm_watcher();
        host
    }

    pub fn watch_mode(&self) -> &WatchMode {
        &self.watch_mode
    }

    /// Arm (or re-arm) native watching over every root.
    /// All-or-nothing: a partial watch set would silently
    /// miss changes, so any failure drops the whole host to
    /// signature polling with the reason kept for the
    /// status line. The one exception is a recursive watch
    /// reporting partial coverage (truncated/skipped): the
    /// watch stays native, the label says partial, and the
    /// scheduled stale run rescans the rest.
    fn arm_watcher(&mut self) {
        self.watcher = None;
        self.watched.clear();
        self.watched_roots.clear();
        let backend = native_backend();
        match watch_strategy(backend) {
            WatchStrategy::Polling => {
                self.watch_mode = WatchMode::Polling {
                    reason: backend.describe().into(),
                };
            }
            WatchStrategy::PerDirectoryPruned => self.arm_per_directory(backend),
            WatchStrategy::RecursiveSubtree => self.arm_recursive(backend),
        }
    }

    fn degrade_to_polling(&mut self, reason: String) {
        self.watcher = None;
        self.watched.clear();
        self.watched_roots.clear();
        self.watch_mode = WatchMode::Polling { reason };
    }

    /// Linux: walk each root (bounded, excluded subtrees
    /// pruned) and arm one inotify watch per directory.
    fn arm_per_directory(&mut self, backend: WatchBackend) {
        let label = backend.label();
        let exclusions = PreparedExclusions::new(&self.policy.exclusion_patterns);
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut partial = false;
        for root in &self.roots {
            let budget = MAX_WATCH_DIRS.saturating_sub(dirs.len());
            let (found, truncated) =
                collect_watch_dirs_labeled(&root.label, &root.root, &exclusions, budget);
            // Truncation (budget, depth, enumeration cap,
            // swapped/unreadable dirs) is partial native
            // coverage, labelled as such with the stale
            // rescan as backstop — not a silent claim of
            // full coverage, and not a reason to abandon
            // the watches that did arm.
            partial |= truncated;
            dirs.extend(found);
        }
        if dirs.is_empty() {
            self.degrade_to_polling("no root directory available to watch".into());
            return;
        }
        let mut watcher = match Watcher::new() {
            Ok(w) => w,
            Err(e) => {
                self.degrade_to_polling(format!("{label} unavailable ({e})"));
                return;
            }
        };
        let mut watched: HashMap<PathBuf, u32> = HashMap::new();
        for dir in &dirs {
            match watcher.watch(dir.clone()) {
                Ok(token) => {
                    watched.insert(dir.clone(), token);
                }
                Err(e) => {
                    self.degrade_to_polling(format!("{label} watch failed ({e})"));
                    return;
                }
            }
        }
        self.watch_mode = WatchMode::Native {
            backend,
            dirs: watched.len(),
            partial,
        };
        self.watched = watched;
        self.watcher = Some(watcher);
    }

    /// Windows/macOS: one recursive kernel watch per root
    /// (`ReadDirectoryChangesW` subtree / FSEvents stream).
    /// Roots that do not exist yet are skipped (the next
    /// maintenance run re-arms); a watch failure on a root
    /// that does exist degrades the whole host, same
    /// all-or-nothing rule as Linux.
    fn arm_recursive(&mut self, backend: WatchBackend) {
        let label = backend.label();
        // Excluded roots (symlink aliases included) get no
        // recursive kernel watch either: a subtree watch on
        // an alias into `.ssh` would observe the whole
        // excluded tree and only filter afterwards.
        let exclusions = PreparedExclusions::new(&self.policy.exclusion_patterns);
        let roots: Vec<PathBuf> = self
            .roots
            .iter()
            .filter(|r| {
                r.root.is_dir() && !root_is_excluded_prepared(&r.label, &r.root, &exclusions)
            })
            .map(|r| r.root.clone())
            .collect();
        if roots.is_empty() {
            self.degrade_to_polling("no root directory available to watch".into());
            return;
        }
        let mut watcher = match Watcher::new() {
            Ok(w) => w,
            Err(e) => {
                self.degrade_to_polling(format!("{label} unavailable ({e})"));
                return;
            }
        };
        let mut watched_roots: HashMap<PathBuf, u32> = HashMap::new();
        let mut partial = false;
        for root in &roots {
            if watched_roots.contains_key(root) {
                continue;
            }
            match watcher.watch_recursive(root.clone()) {
                Ok(report) => {
                    partial |= report.truncated || report.skipped_dirs > 0;
                    watched_roots.insert(root.clone(), report.token);
                }
                Err(e) => {
                    self.degrade_to_polling(format!("{label} watch failed ({e})"));
                    return;
                }
            }
        }
        self.watch_mode = WatchMode::Native {
            backend,
            dirs: watched_roots.len(),
            partial,
        };
        self.watched_roots = watched_roots;
        self.watcher = Some(watcher);
    }

    /// Is this event a change the index cares about?
    /// Manifest writes (the host's own output, when the
    /// state dir sits inside a root) and excluded paths
    /// never dirty the index; opens and unknown kinds are
    /// noise.
    fn event_is_relevant(&self, ev: &WatchEvent, exclusions: &PreparedExclusions) -> bool {
        match ev.kind {
            WatchKind::Opened | WatchKind::Other => return false,
            _ => {}
        }
        for root in &self.roots {
            // Our own manifest and its unique temp siblings
            // (`.{file}.tmp-{pid}-{counter}-{attempt}`).
            let is_manifest_temp = ev.path.parent() == root.manifest_path.parent()
                && root.manifest_path.file_name().is_some_and(|name| {
                    ev.path.file_name().is_some_and(|ev_name| {
                        ev_name
                            .to_string_lossy()
                            .starts_with(&format!(".{}.tmp-", name.to_string_lossy()))
                    })
                });
            if ev.path == root.manifest_path || is_manifest_temp {
                return false;
            }
            if let Ok(rel) = ev.path.strip_prefix(&root.root) {
                // Anything under an excluded root (symlink
                // alias included) is irrelevant: its relative
                // path carries no excluded component, so the
                // entry-level check alone would let excluded
                // writes dirty the index.
                if root_is_excluded_prepared(&root.label, &root.root, exclusions) {
                    return false;
                }
                let rel = rel.to_string_lossy().replace('\\', "/");
                let prefixes = root_context_prefixes(&root.label, &root.root, exclusions);
                if !rel.is_empty() && excluded_in_context(exclusions, &prefixes, &rel) {
                    return false;
                }
            }
        }
        true
    }

    /// Drain pending native watcher events. Returns true
    /// when a relevant change arrived. On the per-directory
    /// (Linux) strategy new directories get watches armed
    /// recursively so tomorrow's files are seen; recursive
    /// subtree watches (Windows/macOS) cover new directories
    /// natively. Overflow or a drain error degrades the host
    /// to polling (and counts as a change: events were lost,
    /// so the next run must re-diff from disk).
    fn drain_watcher(&mut self) -> bool {
        let label = self
            .watch_mode
            .backend()
            .map(|b| b.label())
            .unwrap_or("native watcher");
        let per_directory = matches!(
            self.watch_mode.backend().map(watch_strategy),
            Some(WatchStrategy::PerDirectoryPruned)
        );
        let Some(watcher) = &mut self.watcher else {
            return false;
        };
        let events = match watcher.poll(Duration::ZERO) {
            Ok(events) => events,
            Err(e) => {
                self.degrade_to_polling(format!("{label} drain failed ({e})"));
                self.refresh_signatures();
                return true;
            }
        };
        if events.iter().any(|e| e.kind == WatchKind::Overflow) {
            self.degrade_to_polling(format!("{label} queue overflowed; re-diffing from disk"));
            self.refresh_signatures();
            return true;
        }
        // Patterns fold once for the whole event batch,
        // not once per event/root/entry check.
        let exclusions = PreparedExclusions::new(&self.policy.exclusion_patterns);
        let mut changed = false;
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        for ev in &events {
            if !self.event_is_relevant(ev, &exclusions) {
                continue;
            }
            changed = true;
            if per_directory
                && ev.is_dir
                && matches!(ev.kind, WatchKind::Created | WatchKind::MovedTo)
                && !self.watched.contains_key(&ev.path)
            {
                new_dirs.push(ev.path.clone());
            }
            if matches!(ev.kind, WatchKind::Deleted | WatchKind::SelfDeleted) {
                self.watched.remove(&ev.path);
                // A recursive root watch whose root vanished
                // is dead; drop it so the label stops claiming
                // coverage. The next maintenance run re-arms
                // (and degrades honestly if no root remains).
                if self.watched_roots.remove(&ev.path).is_some() && self.watched_roots.is_empty() {
                    self.degrade_to_polling("watched root was removed".into());
                    self.refresh_signatures();
                    return true;
                }
            }
        }
        if changed {
            self.sync_watch_mode_dirs();
        }
        for dir in new_dirs {
            let budget = MAX_WATCH_DIRS.saturating_sub(self.watched.len());
            let (found, truncated) = collect_watch_dirs_labeled("", &dir, &exclusions, budget);
            if truncated {
                // Partial coverage from here on: keep the
                // watches that arm, label the gap, and let
                // the debounced run rescan the rest.
                self.mark_watch_partial();
            }
            let Some(watcher) = &mut self.watcher else {
                break;
            };
            for d in found {
                if self.watched.contains_key(&d) {
                    continue;
                }
                match watcher.watch(d.clone()) {
                    Ok(token) => {
                        self.watched.insert(d, token);
                    }
                    Err(e) => {
                        self.degrade_to_polling(format!("{label} watch failed ({e})"));
                        self.refresh_signatures();
                        return true;
                    }
                }
            }
            self.sync_watch_mode_dirs();
        }
        changed
    }

    /// Record that native coverage is partial (watch-dir
    /// truncation): the label must say so until a re-arm
    /// proves full coverage again.
    fn mark_watch_partial(&mut self) {
        if let WatchMode::Native { partial, .. } = &mut self.watch_mode {
            *partial = true;
        }
    }

    /// Keep the status label's coverage count in step with
    /// the watches actually armed.
    fn sync_watch_mode_dirs(&mut self) {
        if let WatchMode::Native { backend, dirs, .. } = &mut self.watch_mode {
            *dirs = match watch_strategy(*backend) {
                WatchStrategy::PerDirectoryPruned => self.watched.len(),
                WatchStrategy::RecursiveSubtree => self.watched_roots.len(),
                WatchStrategy::Polling => 0,
            };
        }
    }

    pub fn next_run_at(&self) -> Option<i64> {
        self.next_run_at
    }
    /// Query the managed manifests with this host's privacy
    /// exclusions enforced (see [`query_manifests`]).
    pub fn query(&self, query: &str, limit: usize) -> Vec<IndexHit> {
        query_manifests(&self.roots, query, limit, &self.policy.exclusion_patterns)
    }
    /// Seconds until the armed run (None = nothing armed,
    /// 0 = due now). The host loop can sleep this long.
    pub fn arm_in_secs(&self, now: i64) -> Option<i64> {
        self.next_run_at.map(|at| at.saturating_sub(now).max(0))
    }
    pub fn dirty(&self) -> bool {
        self.dirty_since.is_some()
    }

    /// Signatures for every root, except excluded roots
    /// (symlink aliases into excluded trees included):
    /// those are not even polled. A root that becomes
    /// excluded therefore changes signature (full -> empty),
    /// which dirties the index and lets the maintenance
    /// run purge it.
    fn signatures_now(
        roots: &[ManagedRoot],
        exclusion_patterns: &[String],
    ) -> Vec<Vec<(String, i64)>> {
        let exclusions = PreparedExclusions::new(exclusion_patterns);
        roots
            .iter()
            .map(|r| {
                if root_is_excluded_prepared(&r.label, &r.root, &exclusions) {
                    Vec::new()
                } else {
                    root_signature_excluding(&r.label, &r.root, &exclusions)
                }
            })
            .collect()
    }

    fn refresh_signatures(&mut self) {
        self.signatures = Self::signatures_now(&self.roots, &self.policy.exclusion_patterns);
    }

    /// Post-maintenance watcher handling: drain the old
    /// watcher (re-arming replaces it, and its queued
    /// events — a change that landed during the run —
    /// would be discarded with it), re-arm, drain the new
    /// watcher, and re-dirty the host if either drain saw
    /// a relevant change. Returns whether a change was
    /// seen; the caller schedules the debounced follow-up.
    fn drain_after_run(&mut self, now: i64) -> bool {
        let mut changed = false;
        if self.watcher.is_some() {
            changed = self.drain_watcher();
            if self.watcher.is_some() {
                self.arm_watcher();
                if self.watcher.is_some() {
                    changed |= self.drain_watcher();
                }
            }
        }
        if self.watcher.is_none() {
            // Degraded or roots missing at startup: retry
            // arming after each maintenance run so native
            // coverage recovers when roots appear, instead
            // of polling forever. Polling-strategy backends
            // simply stay polling.
            self.arm_watcher();
            if self.watcher.is_some() {
                changed |= self.drain_watcher();
            }
        }
        if changed {
            self.dirty_since = Some(now);
        }
        changed
    }

    /// One host tick. Conditions carry the caller's clock /
    /// battery / disk facts; `now` must match
    /// `conditions.now`.
    pub fn tick(&mut self, now: i64, conditions: MaintenanceConditions) -> HostTick {
        // Change detection: drain the native watcher when armed (every
        // tick; the UI loop's timeout bounds the rate), else
        // poll signatures at a bounded cadence.
        let changed = if self.watcher.is_some() {
            self.drain_watcher()
        } else if now.saturating_sub(self.last_poll_at) >= WATCH_POLL_SECS {
            self.last_poll_at = now;
            let fresh = Self::signatures_now(&self.roots, &self.policy.exclusion_patterns);
            if fresh != self.signatures {
                self.signatures = fresh;
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            let first = self.dirty_since.is_none();
            // Still changing extends the quiet period.
            self.dirty_since = Some(now);
            if first {
                return HostTick::ChangeDetected {
                    run_at: now.saturating_add(WATCH_DEBOUNCE_SECS),
                };
            }
        }
        let change_due = self
            .dirty_since
            .map(|since| now.saturating_sub(since) >= WATCH_DEBOUNCE_SECS)
            .unwrap_or(false);
        let timer_due = self.next_run_at.map(|at| now >= at).unwrap_or(false);
        if !change_due && !timer_due {
            return HostTick::Armed {
                next_run_at: match (self.next_run_at, self.dirty_since) {
                    (Some(at), Some(since)) => {
                        Some(at.min(since.saturating_add(WATCH_DEBOUNCE_SECS)))
                    }
                    (Some(at), None) => Some(at),
                    (None, Some(since)) => Some(since.saturating_add(WATCH_DEBOUNCE_SECS)),
                    (None, None) => None,
                },
            };
        }
        let (plan, report) = run_maintenance(&mut self.roots, &self.policy, conditions);
        self.dirty_since = None;
        self.refresh_signatures();
        self.last_poll_at = now;
        // Re-arm so directories created since the last run
        // (or roots that appeared) are watched, draining
        // watcher events before and after the re-arm. The
        // drain result is not discarded: a relevant change
        // that landed during the maintenance run (or an
        // overflow/degrade during drain) re-dirties the
        // host and schedules a debounced follow-up instead
        // of being lost until the stale timer.
        let change_during_run = self.drain_after_run(now);
        let fallback = now.saturating_add(self.policy.stale_after_secs.max(MIN_REARM_SECS));
        let planned = match plan.next_run_at {
            Some(at) if at > now => at,
            _ => fallback,
        };
        self.next_run_at = Some(if change_during_run {
            planned.min(now.saturating_add(WATCH_DEBOUNCE_SECS))
        } else {
            planned
        });
        self.last_summary = format!("{}; {}", plan.summary(), report.summary());
        HostTick::Ran {
            summary: self.last_summary.clone(),
            next_run_at: self.next_run_at,
        }
    }

    /// Status line: armed time + watcher state, labelled
    /// with the mechanism actually live (native backend vs the
    /// polling fallback and why).
    pub fn status_line(&self, now: i64) -> String {
        let armed = match self.arm_in_secs(now) {
            Some(0) => "due now".to_string(),
            Some(secs) => format!("next run in {secs}s"),
            None => "no run armed".to_string(),
        };
        let watch = if self.dirty() {
            "change detected, debouncing".to_string()
        } else {
            self.watch_mode.label()
        };
        format!(
            "Index: {} root(s), {armed}, {watch}. {}",
            self.roots.len(),
            self.last_summary
        )
    }
}

/// Default manifest path for a root label under a state dir:
/// label sanitized to a file name, never a path escape.
pub fn manifest_path_for(state_dir: &Path, label: &str) -> PathBuf {
    let safe: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let safe = if safe.trim_matches('-').is_empty() {
        "root".to_string()
    } else {
        safe
    };
    // Sanitizing/truncating alone collides (`a/b` vs `a-b`,
    // long labels sharing a prefix): distinct roots sharing
    // one manifest overwrite each other. A deterministic
    // FNV-1a suffix over the full label keeps them apart.
    // (Existing manifests under the old name are simply
    // rebuilt on next run; nothing is trusted from them.)
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in label.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    state_dir.join(format!("{safe}-{hash:016x}.manifest"))
}

/// Manifest path keyed to a specific root: same-basename
/// roots (`~/a/Documents`, `~/b/Documents`) get distinct
/// manifests instead of overwriting each other, while the
/// visible filename still carries only the label.
pub fn manifest_path_for_root(state_dir: &Path, label: &str, root: &Path) -> PathBuf {
    // Hash the canonical root spelling when it resolves,
    // so alias spellings of one root (`a/./Documents`, a
    // symlink to it) share one manifest identity instead
    // of forking the index per spelling.
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in canonical.to_string_lossy().bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    manifest_path_for(state_dir, &format!("{label}-{hash:016x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_saturates_extreme_indexed_counts() {
        // Pub indexed_after is unvalidated; summary sum must
        // clamp, not panic (debug) or wrap (release).
        let root = |indexed_after| RootExecution {
            label: "r".into(),
            action: RootAction::Incremental,
            added: 0,
            changed: 0,
            removed: 0,
            purged: 0,
            indexed_after,
            note: String::new(),
        };
        let report = ExecutionReport {
            roots: vec![root(usize::MAX), root(1)],
        };
        assert!(report.summary().contains(&usize::MAX.to_string()));
    }

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-index-executor-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write(root: &Path, rel: &str, contents: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, contents).unwrap();
    }
    fn policy() -> MaintenancePolicy {
        MaintenancePolicy {
            stale_after_secs: 0, // everything is due
            ..Default::default()
        }
    }
    fn conditions(now: i64) -> MaintenanceConditions {
        MaintenanceConditions {
            now,
            ..Default::default()
        }
    }

    #[test]
    fn scan_diff_and_incremental_cycle() {
        let dir = temp_root("cycle");
        write(&dir, "docs/report.pdf", "hello");
        write(&dir, "docs/notes.txt", "notes");
        write(&dir, "src/main.rs", "fn main() {}");
        for i in 0..10 {
            write(&dir, &format!("filler/f{i}.txt"), "filler");
        }
        let manifest_path = dir.with_extension("index.manifest");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            manifest_path.clone(),
        )];
        let (_plan, report) = run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(report.roots[0].indexed_after, 13);
        assert!(manifest_path.exists());
        // Clean re-run: planner sees no changes.
        let (state, _scan, diff) =
            root_state_from_disk("home", RootKind::Documents, &dir, &roots[0].manifest, &[]);
        assert!(diff.is_clean(), "{diff:?}");
        assert_eq!(state.changed_files, 0);
        // Add + change + remove, then incremental.
        write(&dir, "docs/new.txt", "new");
        write(&dir, "docs/notes.txt", "notes, longer now");
        std::fs::remove_file(dir.join("src/main.rs")).unwrap();
        let (_plan, report) = run_maintenance(&mut roots, &policy(), conditions(2_000));
        let r = &report.roots[0];
        assert_eq!(r.action, RootAction::Incremental);
        assert_eq!((r.added, r.removed), (1, 1));
        assert_eq!(r.indexed_after, 13);
        assert!(roots[0].manifest.entries.contains_key("docs/new.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclusions_never_enter_and_purge_works() {
        let dir = temp_root("excl");
        write(&dir, "keep.txt", "k");
        write(&dir, "node_modules/pkg/index.js", "x");
        write(&dir, "secret.key", "x");
        let mut pol = policy();
        pol.exclusion_patterns = vec!["node_modules".into(), "*.key".into()];
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        let (_p, report) = run_maintenance(&mut roots, &pol, conditions(1_000));
        assert_eq!(report.roots[0].indexed_after, 1);
        // Now index without exclusions, then re-add them: the
        // planner must purge, and purge must not need a rescan
        // of file contents.
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m2.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 3);
        let (_p, report) = run_maintenance(&mut roots, &pol, conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::PurgeExcluded);
        assert_eq!(report.roots[0].purged, 2);
        assert_eq!(roots[0].manifest.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_round_trip_and_tolerance() {
        let mut m = Manifest::new("home");
        m.built_at_unix = 42;
        m.entries.insert(
            "a/b.txt".into(),
            ManifestEntry {
                rel_path: "a/b.txt".into(),
                size: 5,
                mtime_unix: 7,
            },
        );
        let back = Manifest::from_text(&m.to_text());
        assert_eq!(back.entries, m.entries);
        assert_eq!(back.built_at_unix, 42);
        let bad = Manifest::from_text("crabby-index-manifest\t1\t9\thome\ngarbage\n1\t2\tok.txt\n");
        assert_eq!(bad.entries.len(), 1);
        assert_eq!(bad.skipped_lines, 1);
    }

    #[test]
    fn query_ranks_and_filters() {
        let dir = temp_root("query");
        write(&dir, "docs/report.pdf", "x");
        write(&dir, "docs/report-final.pdf", "x");
        write(&dir, "other/report.txt", "x");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        let hits = query_manifests(&roots, "report ext:pdf", 10, &[]);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.rel_path.ends_with(".pdf")));
        let hits = query_manifests(&roots, "docs report", 10, &[]);
        assert_eq!(hits.len(), 2);
        assert!(query_manifests(&roots, "nonexistent", 10, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_scoring_matches_whole_path_lowercase_reference() {
        // The ASCII allocation-free path and the reused
        // fold buffer must reproduce, exactly, scoring
        // against `rel_path.to_lowercase()` — including
        // final-sigma context, expanding folds, and
        // non-ASCII terms against ASCII paths.
        fn reference(rel: &str, terms: &[String], ext: Option<&str>) -> Option<i64> {
            let path_l = rel.to_lowercase();
            let name_l = path_l.rsplit('/').next().unwrap_or(&path_l);
            if let Some(suffix) = ext {
                if !name_l.ends_with(suffix) {
                    return None;
                }
            }
            if !terms.iter().all(|t| path_l.contains(t.as_str())) {
                return None;
            }
            let mut score = 0;
            for t in terms {
                if name_l == t.as_str() {
                    score += 100;
                } else if name_l.starts_with(t.as_str()) {
                    score += 60;
                } else if name_l.contains(t.as_str()) {
                    score += 40;
                } else {
                    score += 10;
                }
            }
            Some(score)
        }
        let paths = [
            "Docs/Report.PDF",
            "docs/report-final.pdf",
            "REPORT",
            "a/b/c.TXT",
            "noext",
            "trailing/",
            "/leading.txt",
            "Äpfel/Kuchen.TXT",
            "STRASSE/id",
            "straße/İSTANBUL.txt",
            "ΟΔΟΣ/ΣΑΣ.txt",
            "Σ/ΟΣ",
            "ﬀoo/ǅenana.txt",
            "ΚΣ/ΑΣΑ.txt",
        ];
        let term_sets: Vec<Vec<String>> = [
            vec![],
            vec!["report".into()],
            vec!["docs".into(), "report".into()],
            vec!["report.pdf".into()],
            vec!["äpfel".into()],
            vec!["strasse".into()],
            vec!["i̇stanbul".into()],
            vec!["οδος".into()],
            vec!["σας".into()],
            vec!["ος".into()],
            vec!["ﬀoo".into()],
            vec!["ǆenana".into()],
            vec!["missing".into()],
        ]
        .into_iter()
        .collect();
        let mut buf = String::new();
        for rel in paths {
            // Buffer reuse across entries, sigma and
            // non-sigma alike, must not leak prior folds.
            fold_lowercase_into(&mut buf, rel);
            assert_eq!(buf, rel.to_lowercase(), "fold {rel:?}");
            for terms in &term_sets {
                for ext in [None, Some(".pdf"), Some(".txt")] {
                    let expected = reference(rel, terms, ext);
                    assert_eq!(
                        query_entry_score_folded(&buf, terms, ext),
                        expected,
                        "folded {rel:?} {terms:?} {ext:?}"
                    );
                    if rel.is_ascii() {
                        let needles: Vec<FoldedNeedle> = terms
                            .iter()
                            .map(|t| FoldedNeedle::new(t.as_bytes()))
                            .collect();
                        assert_eq!(
                            query_entry_score_ascii(rel, terms, &needles, ext),
                            expected,
                            "ascii {rel:?} {terms:?} {ext:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn unavailable_root_keeps_manifest() {
        let dir = temp_root("gone");
        write(&dir, "a.txt", "x");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 1);
        roots[0].root = dir.join("does-not-exist");
        let (_p, report) = run_maintenance(&mut roots, &policy(), conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::Unavailable);
        assert_eq!(roots[0].manifest.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn host_arms_runs_and_rearms() {
        let dir = temp_root("host");
        std::fs::write(dir.join("a.txt"), "hello").unwrap();
        let state = temp_root("host-state");
        let manifest = state.join("docs.manifest");
        let root = ManagedRoot::open("docs", RootKind::Documents, dir.clone(), manifest);
        let mut host = IndexHost::new(vec![root], MaintenancePolicy::default());
        assert_eq!(host.arm_in_secs(1_000), Some(0), "due immediately");
        let cond = MaintenanceConditions {
            now: 1_000,
            ..Default::default()
        };
        match host.tick(1_000, cond) {
            HostTick::Ran { next_run_at, .. } => {
                let at = next_run_at.expect("re-armed");
                assert!(at > 1_000, "next run in the future: {at}");
            }
            other => panic!("expected Ran, got {other:?}"),
        }
        assert_eq!(host.roots[0].manifest.entries.len(), 1);
        // Not due again right away.
        let cond = MaintenanceConditions {
            now: 1_010,
            ..Default::default()
        };
        assert!(matches!(host.tick(1_010, cond), HostTick::Armed { .. }));
        assert!(host.status_line(1_010).contains("watching ("));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_watcher_debounces_changes() {
        let dir = temp_root("watch");
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        let state = temp_root("watch-state");
        let manifest = state.join("docs.manifest");
        let root = ManagedRoot::open("docs", RootKind::Documents, dir.clone(), manifest);
        let mut host = IndexHost::new(vec![root], MaintenancePolicy::default());
        let cond = |now| MaintenanceConditions {
            now,
            ..Default::default()
        };
        assert!(matches!(
            host.tick(2_000, cond(2_000)),
            HostTick::Ran { .. }
        ));
        // New file in a new subdir moves the signature.
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), "two").unwrap();
        let poll_at = 2_000 + WATCH_POLL_SECS + 1;
        match host.tick(poll_at, cond(poll_at)) {
            HostTick::ChangeDetected { run_at } => {
                assert_eq!(run_at, poll_at + WATCH_DEBOUNCE_SECS);
            }
            other => panic!("expected ChangeDetected, got {other:?}"),
        }
        assert!(host.dirty());
        // Inside the debounce window: armed, not run.
        let early = poll_at + 2;
        assert!(matches!(
            host.tick(early, cond(early)),
            HostTick::Armed { .. }
        ));
        // After the quiet period the run lands and indexes b.txt.
        // Native backends (ReadDirectoryChangesW) deliver the
        // subdir/file events asynchronously, so a late event can
        // legitimately extend the quiet period past `due`;
        // advance the fake clock until the run lands instead of
        // assuming every event arrived in the first drain.
        let mut due = poll_at + WATCH_DEBOUNCE_SECS + 1;
        loop {
            match host.tick(due, cond(due)) {
                HostTick::Ran { .. } => break,
                HostTick::Armed { .. } | HostTick::ChangeDetected { .. } => {
                    due += WATCH_DEBOUNCE_SECS + 1;
                    assert!(
                        due <= poll_at + 10 * (WATCH_DEBOUNCE_SECS + 1),
                        "debounced run never landed"
                    );
                    // Give async delivery a real moment to land
                    // before the next fake-clock tick.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => panic!("expected Ran/Armed, got {other:?}"),
            }
        }
        assert!(!host.dirty());
        assert!(host.roots[0].manifest.entries.contains_key("sub/b.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_watches_with_inotify_and_catches_edits() {
        let dir = temp_root("inotify");
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        let state = temp_root("inotify-state");
        let root = ManagedRoot::open(
            "docs",
            RootKind::Documents,
            dir.clone(),
            state.join("docs.manifest"),
        );
        let mut pol = MaintenancePolicy::default();
        pol.exclusion_patterns = vec!["node_modules".into()];
        let mut host = IndexHost::new(vec![root], pol);
        assert!(
            host.watch_mode().is_native(),
            "expected inotify, got {:?}",
            host.watch_mode()
        );
        assert!(host.status_line(0).contains("inotify"));
        let cond = |now| MaintenanceConditions {
            now,
            ..Default::default()
        };
        assert!(matches!(
            host.tick(3_000, cond(3_000)),
            HostTick::Ran { .. }
        ));
        // Excluded subtree is not watched: writes there do
        // not dirty the index.
        std::fs::write(dir.join("node_modules/pkg/index.js"), "x").unwrap();
        assert!(matches!(
            host.tick(3_001, cond(3_001)),
            HostTick::Armed { .. }
        ));
        assert!(!host.dirty());
        // In-place content edit (directory mtime unmoved,
        // the old signature's blind spot) is caught.
        std::fs::write(dir.join("a.txt"), "one, edited longer").unwrap();
        match host.tick(3_002, cond(3_002)) {
            HostTick::ChangeDetected { run_at } => {
                assert_eq!(run_at, 3_002 + WATCH_DEBOUNCE_SECS)
            }
            other => panic!("expected ChangeDetected, got {other:?}"),
        }
        let due = 3_002 + WATCH_DEBOUNCE_SECS + 1;
        assert!(matches!(host.tick(due, cond(due)), HostTick::Ran { .. }));
        // A brand-new nested directory gets watched, so a
        // later file inside it is seen without a rescan.
        std::fs::create_dir_all(dir.join("fresh/deep")).unwrap();
        std::fs::write(dir.join("fresh/deep/b.txt"), "two").unwrap();
        assert!(matches!(
            host.tick(due + 1, cond(due + 1)),
            HostTick::ChangeDetected { .. }
        ));
        let due2 = due + 1 + WATCH_DEBOUNCE_SECS + 1;
        assert!(matches!(host.tick(due2, cond(due2)), HostTick::Ran { .. }));
        assert!(host.roots[0]
            .manifest
            .entries
            .contains_key("fresh/deep/b.txt"));
        std::fs::write(dir.join("fresh/deep/c.txt"), "three").unwrap();
        assert!(matches!(
            host.tick(due2 + 1, cond(due2 + 1)),
            HostTick::ChangeDetected { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_strategy_covers_every_backend() {
        assert_eq!(
            watch_strategy(WatchBackend::NativeInotify),
            WatchStrategy::PerDirectoryPruned
        );
        assert_eq!(
            watch_strategy(WatchBackend::NativeReadDirectoryChanges),
            WatchStrategy::RecursiveSubtree
        );
        assert_eq!(
            watch_strategy(WatchBackend::NativeFsEvents),
            WatchStrategy::RecursiveSubtree
        );
        assert_eq!(
            watch_strategy(WatchBackend::PollingFallback {
                native_name: "native watcher"
            }),
            WatchStrategy::Polling
        );
        // Labels name the mechanism actually live, per backend.
        let win = WatchMode::Native {
            backend: WatchBackend::NativeReadDirectoryChanges,
            dirs: 2,
            partial: false,
        };
        assert!(win.is_native());
        assert_eq!(win.label(), "watching (ReadDirectoryChangesW, 2 root(s))");
        let mac = WatchMode::Native {
            backend: WatchBackend::NativeFsEvents,
            dirs: 1,
            partial: true,
        };
        assert!(mac.label().contains("FSEvents"));
        assert!(mac.label().contains("partial coverage"));
        let linux = WatchMode::Native {
            backend: WatchBackend::NativeInotify,
            dirs: 7,
            partial: false,
        };
        assert_eq!(linux.label(), "watching (inotify, 7 dirs)");
        assert!(!WatchMode::Polling { reason: "x".into() }.is_native());
    }

    #[test]
    fn recursive_watch_filters_excluded_events() {
        // Exercises the Windows/macOS arming strategy's host
        // logic (one recursive watch per root, excluded
        // events filtered rather than pruned) on whatever
        // native backend this platform has; the kernel
        // mechanism itself is crabby-core's.
        if !native_backend().is_native() {
            return;
        }
        let dir = temp_root("recursive");
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        let state = temp_root("recursive-state");
        let root = ManagedRoot::open(
            "docs",
            RootKind::Documents,
            dir.clone(),
            state.join("docs.manifest"),
        );
        let mut pol = MaintenancePolicy::default();
        pol.exclusion_patterns = vec!["node_modules".into()];
        let mut host = IndexHost::new(vec![root], pol);
        host.arm_recursive(native_backend());
        assert!(host.watch_mode().is_native(), "{:?}", host.watch_mode());
        assert_eq!(host.watched_roots.len(), 1);
        let _ = host.drain_watcher();
        // Excluded subtree: the kernel watch sees it, the
        // host must not dirty the index for it.
        std::fs::write(dir.join("node_modules/pkg/index.js"), "x").unwrap();
        // Native delivery is asynchronous on Windows/macOS:
        // give the excluded event time to arrive, then it must
        // still not dirty the index.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!host.drain_watcher(), "excluded write dirtied the index");
        // Included edit, including in a brand-new nested
        // directory the recursive watch covers natively.
        std::fs::create_dir_all(dir.join("fresh/deep")).unwrap();
        std::fs::write(dir.join("fresh/deep/b.txt"), "two").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !host.drain_watcher() {
            assert!(
                std::time::Instant::now() < deadline,
                "recursive watch missed a change"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn watch_dirs_prune_exclusions_and_bound() {
        let dir = temp_root("watchdirs");
        std::fs::create_dir_all(dir.join("keep/sub")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        let (dirs, truncated) = collect_watch_dirs(&dir, &["node_modules".into()], 512);
        assert!(!truncated);
        assert!(dirs.iter().any(|d| d.ends_with("keep/sub")));
        assert!(!dirs
            .iter()
            .any(|d| d.to_string_lossy().contains("node_modules")));
        let (dirs, truncated) = collect_watch_dirs(&dir, &[], 2);
        assert!(truncated);
        assert_eq!(dirs.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_path_is_sanitized() {
        let p = manifest_path_for(Path::new("/state"), "../etc/passwd");
        assert_eq!(p.parent(), Some(Path::new("/state")));
        assert!(!p.to_string_lossy().contains(".."));
        let fallback = manifest_path_for(Path::new("/state"), "///");
        assert_eq!(fallback.parent(), Some(Path::new("/state")));
        assert!(fallback
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("root-"));
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_manifest_strict_header_entries_and_total() {
        for text in [
            "crabby-index-manifest\t2\t9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t01\t9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t1\t+9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t1\t9\thome\textra\n1\t2\tok.txt\n",
            "wrong\t1\t9\thome\n1\t2\tok.txt\n",
        ] {
            let m = Manifest::from_text(text);
            assert!(m.entries.is_empty(), "{text}");
            assert!(m.skipped_lines >= 1, "{text}");
        }
        let m = Manifest::from_text(
            "crabby-index-manifest\t1\t9\thome\n\
             1\t2\tok.txt\n\
             9\t9\tok.txt\n\
             1\t2\t../escape.txt\n\
             1\t2\t/abs.txt\n\
             01\t2\tlead.txt\n\
             1\t+2\tplus.txt\n\
             1\t2\tbad\u{202e}name.txt\n",
        );
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.entries["ok.txt"].size, 1, "first duplicate wins");
        assert_eq!(m.skipped_lines, 6);
        let mut big = Manifest::new("home");
        for name in ["a", "b"] {
            big.entries.insert(
                name.into(),
                ManifestEntry {
                    rel_path: name.into(),
                    size: u64::MAX,
                    mtime_unix: 0,
                },
            );
        }
        assert_eq!(big.total_bytes(), u64::MAX);
        // Forged tab/newline in label/path cannot create entries.
        let mut forged = Manifest::new("home\n1\t2\tforged.txt");
        forged.entries.insert(
            "x".into(),
            ManifestEntry {
                rel_path: "x\n1\t2\tforged2.txt".into(),
                size: 1,
                mtime_unix: 2,
            },
        );
        let back = Manifest::from_text(&forged.to_text());
        assert!(!back.entries.contains_key("forged.txt"));
        assert!(!back.entries.contains_key("forged2.txt"));
    }

    #[test]
    fn manifest_header_label_and_entry_lines_are_bounded() {
        // The writer caps the stored label at 512 chars; a
        // longer header label is foreign, not retained whole.
        let ok_label = "l".repeat(512);
        let m = Manifest::from_text(&format!(
            "crabby-index-manifest\t1\t9\t{ok_label}\n1\t2\tok.txt\n"
        ));
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.root_label, ok_label);
        let big_label = "l".repeat(100_000);
        let m = Manifest::from_text(&format!(
            "crabby-index-manifest\t1\t9\t{big_label}\n1\t2\tok.txt\n"
        ));
        assert!(m.entries.is_empty());
        assert!(m.incomplete);
        assert!(m.root_label.len() <= 512);
        // A huge whitespace (or whitespace-padded) label is
        // rejected by the 513-char bound before any trim scan
        // can walk it whole; same foreign-header outcome.
        for hostile in [" ".repeat(1_000_000), format!("{}x", " ".repeat(1_000_000))] {
            let m = Manifest::from_text(&format!(
                "crabby-index-manifest\t1\t9\t{hostile}\n1\t2\tok.txt\n"
            ));
            assert!(m.entries.is_empty());
            assert!(m.incomplete);
            assert!(m.root_label.len() <= 512);
        }
        // A whitespace-padded label totalling exactly 512
        // chars is writer-valid (`stored_label` preserves
        // padding) and still loads byte-exact.
        let padded = format!("{}x{}", " ".repeat(255), " ".repeat(256));
        assert_eq!(padded.chars().count(), 512);
        let m = Manifest::from_text(&format!(
            "crabby-index-manifest\t1\t9\t{padded}\n1\t2\tok.txt\n"
        ));
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.root_label, padded);
        // The header line itself is length-capped before
        // split/digit scans: unbounded schema/built digit
        // fields are foreign, same outcome as a big label.
        for hostile in [
            format!("crabby-index-manifest\t{}\t9\thome", "1".repeat(1_000_000)),
            format!("crabby-index-manifest\t1\t{}\thome", "9".repeat(1_000_000)),
        ] {
            let m = Manifest::from_text(&format!("{hostile}\n1\t2\tok.txt\n"));
            assert!(m.entries.is_empty());
            assert!(m.incomplete);
            assert_eq!(m.skipped_lines, 2);
        }
        // A max-size writer-valid header still loads: label
        // of 512 four-byte chars and an i64::MAX timestamp.
        let wide_label = "\u{20000}".repeat(512);
        let m = Manifest::from_text(&format!(
            "crabby-index-manifest\t1\t{}\t{wide_label}\n1\t2\tok.txt\n",
            i64::MAX
        ));
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.root_label, wide_label);
        assert_eq!(m.built_at_unix, i64::MAX);
        // An oversized entry line is skipped evidence; the
        // valid line after it still loads.
        let tabs = "\t".repeat(100_000);
        let m = Manifest::from_text(&format!(
            "crabby-index-manifest\t1\t9\thome\n{tabs}\n1\t2\tok.txt\n"
        ));
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.skipped_lines, 1);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_manifest_strictness_query_and_path_collisions() {
        // Negative mtimes and backslash traversal are not
        // manifest evidence.
        let text = "crabby-index-manifest\t1\t100\troot\n\
                    10\t-5\tneg.txt\n\
                    10\t5\ta\\..\\..\\evil.txt\n\
                    10\t5\tC:/evil.txt\n\
                    10\t5\tgood.txt\n";
        let m = Manifest::from_text(text);
        assert_eq!(
            m.entries.len(),
            1,
            "{:?}",
            m.entries.keys().collect::<Vec<_>>()
        );
        assert!(m.entries.contains_key("good.txt"));
        // Query: empty ext and >16 tokens must not silently
        // widen into matches.
        let mut root = ManagedRoot::open(
            "r",
            RootKind::Documents,
            PathBuf::from("/nonexistent-proof82"),
            PathBuf::from("/nonexistent-proof82/manifest"),
        );
        root.manifest.entries.insert(
            "report.".into(),
            ManifestEntry {
                rel_path: "report.".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        root.manifest.entries.insert(
            "report.pdf".into(),
            ManifestEntry {
                rel_path: "report.pdf".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        assert!(query_manifests(&[root], "ext:", 10, &[]).is_empty());
        let mut root2 = ManagedRoot::open(
            "r",
            RootKind::Documents,
            PathBuf::from("/nonexistent-proof82"),
            PathBuf::from("/nonexistent-proof82/manifest"),
        );
        root2.manifest.entries.insert(
            "a b c d e f g h i j k l m n o p.pdf".into(),
            ManifestEntry {
                rel_path: "a b c d e f g h i j k l m n o p.pdf".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        // 17th token is a real constraint, not dropped.
        assert!(query_manifests(
            &[root2],
            "a b c d e f g h i j k l m n o p zzzmissing",
            10,
            &[]
        )
        .is_empty());
        // Distinct labels must not share one manifest file.
        assert_ne!(
            manifest_path_for(Path::new("/state"), "a/b"),
            manifest_path_for(Path::new("/state"), "a-b")
        );
        let long_a = format!("{}a", "x".repeat(100));
        let long_b = format!("{}b", "x".repeat(100));
        assert_ne!(
            manifest_path_for(Path::new("/state"), &long_a),
            manifest_path_for(Path::new("/state"), &long_b)
        );
    }
}

#[cfg(test)]
mod search2_tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-index-search2-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write(root: &Path, rel: &str, contents: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, contents).unwrap();
    }
    fn policy(patterns: &[&str]) -> MaintenancePolicy {
        MaintenancePolicy {
            stale_after_secs: 0,
            exclusion_patterns: patterns.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }
    fn conditions(now: i64) -> MaintenanceConditions {
        MaintenanceConditions {
            now,
            ..Default::default()
        }
    }

    #[test]
    fn excluded_root_purges_everything_and_query_hides_it() {
        // Root is itself the excluded directory: relative
        // paths (`id_rsa`) do not carry the `.ssh`
        // component, so entry-level matching alone would
        // leave them indexed and searchable forever.
        let dir = temp_root("excl-root");
        let ssh = dir.join(".ssh");
        write(&ssh, "id_rsa", "secret");
        write(&ssh, "config", "host");
        let manifest_path = dir.join("state.manifest");
        let mut roots = vec![ManagedRoot::open(
            ".ssh",
            RootKind::Documents,
            ssh.clone(),
            manifest_path,
        )];
        // Index without exclusions first.
        run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 2);
        // Query-time enforcement hides them even before purge.
        assert!(query_manifests(&roots, "id_rsa", 10, &[".ssh".into()]).is_empty());
        // Purge empties the manifest whole.
        let (_p, report) = run_maintenance(&mut roots, &policy(&[".ssh"]), conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::PurgeExcluded);
        assert_eq!(report.roots[0].purged, 2);
        assert!(roots[0].manifest.entries.is_empty());
        // And a fresh excluded root never enters at all.
        let mut roots = vec![ManagedRoot::open(
            ".ssh",
            RootKind::Documents,
            ssh,
            dir.join("state2.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[".ssh"]), conditions(3_000));
        assert!(roots[0].manifest.entries.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_root_into_excluded_tree_never_indexes() {
        // The alias carries no excluded component literally
        // (`link`, label `docs`), so literal matching alone
        // indexed the whole `.ssh` tree through it.
        let dir = temp_root("excl-alias");
        let ssh = dir.join(".ssh");
        write(&ssh, "id_rsa", "secret");
        write(&ssh, "nested/config", "host");
        let alias = dir.join("link");
        std::os::unix::fs::symlink(&ssh, &alias).unwrap();
        // Scan and watch refuse the alias root outright.
        let scan = scan_root(&alias, &[".ssh".into()]);
        assert!(scan.entries.is_empty());
        assert_eq!(scan.excluded_skipped, 1);
        let (dirs, _) = collect_watch_dirs(&alias, &[".ssh".into()], 512);
        assert!(dirs.is_empty(), "excluded alias must not be watched");
        // Ancestor symlink: root under a link into `.ssh`.
        let under = alias.join("nested");
        assert!(scan_root(&under, &[".ssh".into()]).entries.is_empty());
        // Index through the alias without exclusions, then
        // add the pattern: query hides, purge empties.
        let mut roots = vec![ManagedRoot::open(
            "docs",
            RootKind::Documents,
            alias.clone(),
            dir.join("state.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 2);
        assert!(query_manifests(&roots, "id_rsa", 10, &[".ssh".into()]).is_empty());
        let (_p, report) = run_maintenance(&mut roots, &policy(&[".ssh"]), conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::PurgeExcluded);
        assert_eq!(report.roots[0].purged, 2);
        assert!(roots[0].manifest.entries.is_empty());
        // Retarget: a root indexed as a real folder, then
        // swapped for an alias into `.ssh`, purges on the
        // next run instead of staying searchable.
        let real = dir.join("real");
        write(&real, "notes.txt", "hi");
        let mut roots = vec![ManagedRoot::open(
            "real",
            RootKind::Documents,
            real.clone(),
            dir.join("state2.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[".ssh"]), conditions(3_000));
        assert_eq!(roots[0].manifest.entries.len(), 1);
        std::fs::remove_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&ssh, &real).unwrap();
        assert!(query_manifests(&roots, "notes", 10, &[".ssh".into()]).is_empty());
        let (_p, report) = run_maintenance(&mut roots, &policy(&[".ssh"]), conditions(4_000));
        assert_eq!(report.roots[0].action, RootAction::PurgeExcluded);
        assert!(roots[0].manifest.entries.is_empty());
        // Dangling alias: cannot prove it does not resolve
        // into an excluded tree, so it fails closed; a
        // plain missing root keeps the literal verdict.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join(".ssh-gone"), &dangling).unwrap();
        assert!(root_is_excluded_prepared(
            "docs",
            &dangling,
            &PreparedExclusions::new(&[".ssh".into()])
        ));
        assert!(!root_is_excluded_prepared(
            "docs",
            &dir.join("missing"),
            &PreparedExclusions::new(&[".ssh".into()])
        ));
        // A symlink root into a non-excluded tree still
        // indexes normally.
        let docs = dir.join("documents");
        write(&docs, "report.txt", "r");
        let docs_alias = dir.join("docs-link");
        std::os::unix::fs::symlink(&docs, &docs_alias).unwrap();
        let scan = scan_root(&docs_alias, &[".ssh".into()]);
        assert_eq!(scan.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_scan_does_not_declare_removals_under_errors() {
        let mut manifest = Manifest::new("home");
        for rel in ["locked/keep.txt", "gone.txt", "stay.txt"] {
            manifest.entries.insert(
                rel.into(),
                ManifestEntry {
                    rel_path: rel.into(),
                    size: 1,
                    mtime_unix: 1,
                },
            );
        }
        let mut scan = ScanReport::default();
        scan.entries.push(ManifestEntry {
            rel_path: "stay.txt".into(),
            size: 1,
            mtime_unix: 1,
        });
        scan.record_error("locked");
        let diff = diff_manifest(&manifest, &scan, &[]);
        // Absence under the unreadable directory is unproven;
        // the sibling removal is proven by the complete
        // scan of its directory.
        assert_eq!(diff.removed, vec!["gone.txt".to_string()]);
        assert!(!scan.is_complete());
    }

    #[test]
    fn partial_rebuild_retains_previous_entries_and_stays_stale() {
        let dir = temp_root("partial");
        write(&dir, "a.txt", "a");
        write(&dir, "deep/b.txt", "b");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.join("state.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 2);
        assert_eq!(roots[0].manifest.built_at_unix, 1_000);
        // Schema drift plans FullRebuild; a depth-exceeding
        // tree makes that rebuild's scan genuinely partial.
        let mut deep = dir.clone();
        for i in 0..30 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("bottom.txt"), "x").unwrap();
        roots[0].manifest.schema_version = 0;
        let (_p, report) = run_maintenance(&mut roots, &policy(&[]), conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::FullRebuild);
        // Previous entries retained, partial noted, and the
        // index is not labelled fresh.
        assert!(roots[0].manifest.entries.contains_key("a.txt"));
        assert!(roots[0].manifest.entries.contains_key("deep/b.txt"));
        assert!(report.roots[0].note.contains("partial"));
        assert_eq!(roots[0].manifest.built_at_unix, 1_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_save_refuses_symlink_destination_recovers_corrupt() {
        let dir = temp_root("clobber");
        // Corrupt/foreign regular manifest: rebuilding over
        // it is the recovery path.
        let foreign = dir.join("foreign.manifest");
        std::fs::write(&foreign, "corrupt\n").unwrap();
        let m = Manifest::new("home");
        m.save(&foreign).unwrap();
        assert!(std::fs::read_to_string(&foreign)
            .unwrap()
            .starts_with("crabby-index-manifest"));
        // Empty and valid-manifest destinations may be replaced.
        let empty = dir.join("empty.manifest");
        std::fs::write(&empty, "").unwrap();
        m.save(&empty).unwrap();
        m.save(&empty).unwrap();
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            let link = dir.join("link.manifest");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(m.save(&link).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn manifest_load_fifo_fails_fast() {
        let dir = temp_root("fifo");
        let fifo = dir.join("manifest.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix test hosts");
        assert!(status.success());
        // Would hang forever on a plain File::open.
        assert!(Manifest::load(&fifo).is_err());
        assert!(crate::store_paths::open_regular_file(&fifo).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_manifest_path_is_not_saved() {
        let dir = temp_root("shared");
        write(&dir, "a/x.txt", "x");
        write(&dir, "b/y.txt", "y");
        let shared = dir.join("shared.manifest");
        let mut roots = vec![
            ManagedRoot::open("a", RootKind::Documents, dir.join("a"), shared.clone()),
            ManagedRoot::open("b", RootKind::Documents, dir.join("b"), shared.clone()),
        ];
        let (_p, report) = run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert!(!shared.exists(), "shared manifest must not be written");
        assert!(report
            .roots
            .iter()
            .all(|r| r.note.contains("shared by multiple roots")));
        // Same-basename roots get distinct manifest paths.
        assert_ne!(
            manifest_path_for_root(Path::new("/state"), "Documents", Path::new("/a/Documents")),
            manifest_path_for_root(Path::new("/state"), "Documents", Path::new("/b/Documents"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-index-hardening-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write(root: &Path, rel: &str, contents: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, contents).unwrap();
    }
    fn policy(patterns: &[&str]) -> MaintenancePolicy {
        MaintenancePolicy {
            stale_after_secs: 0,
            exclusion_patterns: patterns.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }
    fn conditions(now: i64) -> MaintenanceConditions {
        MaintenanceConditions {
            now,
            ..Default::default()
        }
    }

    #[test]
    fn multi_component_pattern_protects_root_itself_and_children() {
        let dir = temp_root("multi-root");
        write(&dir, "private/secret/id.txt", "s");
        write(&dir, "private/server.key", "k");
        write(&dir, "private/notes.txt", "n");
        // Root *is* the multi-component excluded directory.
        let scan = scan_root(&dir.join("private/secret"), &["private/secret".into()]);
        assert!(scan.entries.is_empty(), "{scan:?}");
        assert_eq!(scan.excluded_skipped, 1);
        let (dirs, _) =
            collect_watch_dirs(&dir.join("private/secret"), &["private/secret".into()], 512);
        assert!(dirs.is_empty(), "excluded root must not be watched");
        // Root completes the pattern for its children:
        // `private/*.key` excludes the key, keeps the note.
        let scan = scan_root(&dir.join("private"), &["private/*.key".into()]);
        let rels: Vec<&str> = scan.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(rels.contains(&"notes.txt"), "{rels:?}");
        assert!(!rels.iter().any(|r| r.ends_with(".key")), "{rels:?}");
        // Index first, then add the pattern: query hides
        // and maintenance purges through root context.
        let mut roots = vec![ManagedRoot::open(
            "private",
            RootKind::Documents,
            dir.join("private"),
            dir.join("state.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert!(roots[0].manifest.entries.contains_key("server.key"));
        assert!(query_manifests(&roots, "server", 10, &["private/*.key".into()]).is_empty());
        run_maintenance(&mut roots, &policy(&["private/*.key"]), conditions(2_000));
        assert!(!roots[0].manifest.entries.contains_key("server.key"));
        assert!(roots[0].manifest.entries.contains_key("notes.txt"));
        // Glob forms at scan level.
        write(&dir, "tree/a/b/deep.key", "k");
        write(&dir, "tree/a/keep.txt", "k");
        write(&dir, "tree/top.key/inner.txt", "k");
        let scan = scan_root(&dir.join("tree"), &["**/*.key".into()]);
        assert!(
            scan.entries.iter().all(|e| !e.rel_path.contains(".key")),
            "{scan:?}"
        );
        assert_eq!(scan.entries.len(), 1);
        let scan = scan_root(&dir.join("tree"), &["private/*".into()]);
        assert_eq!(scan.entries.len(), 3, "private/* must not match tree paths");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_subdir_never_descended_by_scan_watch_signature() {
        let dir = temp_root("symlink-subdir");
        write(&dir, "root/keep.txt", "k");
        write(&dir, "outside/secret.txt", "s");
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("root/linked")).unwrap();
        let scan = scan_root(&dir.join("root"), &[]);
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.symlinks_skipped, 1);
        let (dirs, truncated) = collect_watch_dirs(&dir.join("root"), &[], 512);
        assert!(!truncated);
        assert!(dirs.iter().all(|d| !d.ends_with("linked")), "{dirs:?}");
        let sig = root_signature(&dir.join("root"));
        assert!(sig.iter().all(|(rel, _)| rel != "linked"), "{sig:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_pending_dir_cap_truncates_honestly() {
        let dir = temp_root("pending-cap");
        for i in 0..12 {
            write(&dir, &format!("d{i}/f.txt"), "x");
        }
        let scan = scan_root_with_pending_cap("", &dir, &PreparedExclusions::default(), 2);
        assert!(scan.truncated, "pending cap must mark truncated");
        assert!(scan.entries.len() < 12, "{scan:?}");
        assert!(!scan.is_complete());
        // The public cap is finite and the uncapped scan of
        // the same tree is complete.
        assert!(MAX_PENDING_SCAN_DIRS > 0);
        let scan = scan_root(&dir, &[]);
        assert!(scan.is_complete(), "{scan:?}");
        assert_eq!(scan.entries.len(), 12);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_query_length_cap_and_bounded_top_limit() {
        let dir = temp_root("query-bound");
        let mut manifest = Manifest::new("home");
        for i in 0..5_000i64 {
            let rel = format!("docs/report-{i:04}.txt");
            manifest.entries.insert(
                rel.clone(),
                ManifestEntry {
                    rel_path: rel,
                    size: 1,
                    mtime_unix: i,
                },
            );
        }
        // Exact-name hit outranks substring hits.
        manifest.entries.insert(
            "report".into(),
            ManifestEntry {
                rel_path: "report".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        let roots = vec![ManagedRoot {
            label: "home".into(),
            kind: RootKind::Documents,
            root: dir.clone(),
            manifest_path: dir.join("m.manifest"),
            manifest,
        }];
        let hits = query_manifests(&roots, "report", 3, &[]);
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].rel_path, "report");
        assert_eq!(hits[1].rel_path, "docs/report-4999.txt");
        assert_eq!(hits[2].rel_path, "docs/report-4998.txt");
        // Over-long query refused whole, not truncated
        // into a matching one.
        let long = format!("report {}", "x".repeat(MAX_MANIFEST_QUERY_CHARS));
        assert!(query_manifests(&roots, &long, 3, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_manifest_canonical_spellings_and_root_label_verify() {
        let dir = temp_root("shared-canon");
        write(&dir, "a/x.txt", "x");
        write(&dir, "b/y.txt", "y");
        std::fs::create_dir_all(dir.join("state/sub")).unwrap();
        // Same manifest through `.` and `sub/..` spellings.
        let mut roots = vec![
            ManagedRoot::open(
                "a",
                RootKind::Documents,
                dir.join("a"),
                dir.join("state/./shared.manifest"),
            ),
            ManagedRoot::open(
                "b",
                RootKind::Documents,
                dir.join("b"),
                dir.join("state/sub/../shared.manifest"),
            ),
        ];
        let (_p, report) = run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert!(
            !dir.join("state/shared.manifest").exists(),
            "canonically shared manifest must not be written"
        );
        assert!(report
            .roots
            .iter()
            .all(|r| r.note.contains("shared by multiple roots")));
        // A manifest belonging to another root is not adopted.
        let foreign_path = dir.join("foreign.manifest");
        let mut foreign = Manifest::new("other-root");
        foreign.entries.insert(
            "secret.txt".into(),
            ManifestEntry {
                rel_path: "secret.txt".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        foreign.save(&foreign_path).unwrap();
        let root = ManagedRoot::open(
            "mine",
            RootKind::Documents,
            dir.join("a"),
            foreign_path.clone(),
        );
        assert!(root.manifest.entries.is_empty(), "foreign manifest adopted");
        assert_eq!(root.manifest.root_label, "mine");
        // The owning label loads it normally.
        let root = ManagedRoot::open(
            "other-root",
            RootKind::Documents,
            dir.join("a"),
            foreign_path,
        );
        assert_eq!(root.manifest.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn manifest_save_mode_0600_and_restrictive_preserved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_root("manifest-mode");
        let path = dir.join("m.manifest");
        let m = Manifest::new("home");
        m.save(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        m.save(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_counts_are_honest_diff_not_scan_size() {
        let dir = temp_root("rebuild-counts");
        write(&dir, "keep.txt", "k");
        write(&dir, "change.txt", "before");
        write(&dir, "gone.txt", "g");
        let state = temp_root("rebuild-counts-state");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            state.join("state.manifest"),
        )];
        run_maintenance(&mut roots, &policy(&[]), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 3);
        write(&dir, "change.txt", "after-longer");
        write(&dir, "new.txt", "n");
        std::fs::remove_file(dir.join("gone.txt")).unwrap();
        // Schema drift forces a full rebuild.
        roots[0].manifest.schema_version = 0;
        let (_p, report) = run_maintenance(&mut roots, &policy(&[]), conditions(2_000));
        let r = &report.roots[0];
        assert_eq!(r.action, RootAction::FullRebuild);
        assert_eq!((r.added, r.changed, r.removed), (1, 1, 1), "{r:?}");
        assert_eq!(r.indexed_after, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cap_drop_count_is_reported_removals() {
        // Retained entries dropped at the manifest cap are
        // removals the execution counts must include.
        let mut manifest = Manifest::new("home");
        for i in 0..(MAX_SCAN_ENTRIES + 3) {
            let rel = format!("f{i:06}.txt");
            manifest.entries.insert(
                rel.clone(),
                ManifestEntry {
                    rel_path: rel,
                    size: 1,
                    mtime_unix: 1,
                },
            );
        }
        let mut scan = ScanReport::default();
        scan.entries.push(ManifestEntry {
            rel_path: "f000000.txt".into(),
            size: 1,
            mtime_unix: 1,
        });
        let dropped = drop_excess_retained(&mut manifest, &scan);
        assert_eq!(dropped, 3);
        assert_eq!(manifest.entries.len(), MAX_SCAN_ENTRIES);
        assert!(
            manifest.entries.contains_key("f000000.txt"),
            "scanned entry wins"
        );
    }

    #[test]
    fn watch_dir_truncation_is_partial_coverage() {
        let dir = temp_root("watch-partial");
        // Deeper than WATCH_DEPTH: unwatched subdirectories
        // below the depth bound are partial coverage.
        let mut deep = dir.clone();
        for i in 0..(WATCH_DEPTH + 2) {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let (dirs, truncated) = collect_watch_dirs(&dir, &[], 512);
        assert!(truncated, "depth-truncated watch set must say so: {dirs:?}");
        // Budget truncation likewise.
        let (dirs, truncated) = collect_watch_dirs(&dir, &[], 2);
        assert!(truncated);
        assert_eq!(dirs.len(), 2);
        #[cfg(target_os = "linux")]
        {
            // The host keeps native watches and labels the
            // coverage partial instead of claiming full.
            let roots = vec![ManagedRoot::open(
                "home",
                RootKind::Documents,
                dir.clone(),
                dir.join("state.manifest"),
            )];
            let host = IndexHost::new(roots, policy(&[]));
            match host.watch_mode() {
                WatchMode::Native { partial, .. } => {
                    assert!(*partial, "truncated watch set must be partial");
                    assert!(host.watch_mode().label().contains("partial"));
                }
                other => panic!("expected native watch mode, got {other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drain_after_run_redirties_on_change_during_run() {
        let dir = temp_root("drain-after-run");
        write(&dir, "a.txt", "a");
        let state = temp_root("drain-after-run-state");
        let roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            state.join("state.manifest"),
        )];
        let mut host = IndexHost::new(roots, policy(&[]));
        assert!(host.watch_mode().is_native(), "{:?}", host.watch_mode());
        let tick = host.tick(1_000, conditions(1_000));
        assert!(matches!(tick, HostTick::Ran { .. }), "{tick:?}");
        assert!(!host.dirty());
        // A change landing after the run (queued on the
        // watcher) must re-dirty via the post-run drain,
        // not be discarded with the replaced watcher.
        write(&dir, "b.txt", "b");
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(host.drain_after_run(2_000), "queued change was discarded");
        assert!(host.dirty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn incomplete_manifest_save_refused() {
        let text = "crabby-index-manifest\t1\t100\tDocs\n\
                    3\t100\ta.txt\n\
                    junk line\n";
        let m = Manifest::from_text(text);
        assert!(m.incomplete);
        assert_eq!(m.skipped_lines, 1);
        let path = std::env::temp_dir().join(format!(
            "crabby-search6-manifest-{}.manifest",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        assert!(m.save(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn sensitive_hit_flagged() {
        let mut root = ManagedRoot::open(
            "Docs",
            RootKind::Documents,
            std::env::temp_dir(),
            std::env::temp_dir().join("crabby-search6-none.manifest"),
        );
        root.manifest.entries.insert(
            ".ssh/id_rsa".into(),
            ManifestEntry {
                rel_path: ".ssh/id_rsa".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        let hits = query_manifests(&[root], "id_rsa", 10, &[]);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].sensitive);
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-index-executor-lane3-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn duplicate_truncated_labels_execute_first_unused_root() {
        // Two roots whose labels collide after truncation
        // to MAX_LABEL_CHARS: the planner emits one plan
        // entry for the shared label and the executor must
        // run it against the first root, never the second.
        let dir_a = temp_root("dup-label-a");
        let dir_b = temp_root("dup-label-b");
        std::fs::write(dir_a.join("a.txt"), "a").unwrap();
        std::fs::write(dir_b.join("b.txt"), "b").unwrap();
        std::fs::write(dir_b.join("c.txt"), "c").unwrap();
        let shared = "x".repeat(crate::index_maintenance::MAX_LABEL_CHARS);
        let label_a = format!("{shared}-first");
        let label_b = format!("{shared}-second");
        let mut roots = vec![
            ManagedRoot::open(
                &label_a,
                RootKind::Documents,
                dir_a.clone(),
                dir_a.with_extension("a.manifest"),
            ),
            ManagedRoot::open(
                &label_b,
                RootKind::Documents,
                dir_b.clone(),
                dir_b.with_extension("b.manifest"),
            ),
        ];
        let policy = MaintenancePolicy {
            stale_after_secs: 0,
            ..Default::default()
        };
        let conditions = MaintenanceConditions {
            now: 1_000,
            ..Default::default()
        };
        let (plan, report) = run_maintenance(&mut roots, &policy, conditions);
        assert_eq!(plan.roots.len(), 1, "{plan:?}");
        assert_eq!(report.roots.len(), 1);
        assert_eq!(report.roots[0].label, label_a);
        assert_eq!(report.roots[0].indexed_after, 1);
        assert!(roots[0].manifest.entries.contains_key("a.txt"));
        assert!(roots[1].manifest.entries.is_empty());
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn chief2341_folded_needle_matches_naive_reference() {
        fn naive(hay: &[u8], needle: &[u8]) -> bool {
            needle.is_empty()
                || (needle.len() <= hay.len()
                    && hay.windows(needle.len()).any(|w| {
                        w.iter()
                            .zip(needle)
                            .all(|(h, n)| h.to_ascii_lowercase() == *n)
                    }))
        }
        let hays: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"a".to_vec(),
            b"AbAbAb".to_vec(),
            format!("{}b", "a".repeat(600)).into_bytes(),
            "a".repeat(600).into_bytes(),
            b"Docs/Report.PDF".to_vec(),
            b"aaaaabaaaaac".to_vec(),
        ];
        let needles: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"a".to_vec(),
            b"ab".to_vec(),
            b"abab".to_vec(),
            format!("{}b", "a".repeat(511)).into_bytes(),
            format!("{}c", "a".repeat(511)).into_bytes(),
            b"report.pdf".to_vec(),
            "äpfel".as_bytes().to_vec(),
            b"longer-than-any-haystack-needle".to_vec(),
        ];
        for hay in &hays {
            for needle in &needles {
                assert_eq!(
                    FoldedNeedle::new(needle).contains_in(hay),
                    naive(hay, needle),
                    "hay {hay:?} needle {needle:?}"
                );
            }
        }
    }
}
