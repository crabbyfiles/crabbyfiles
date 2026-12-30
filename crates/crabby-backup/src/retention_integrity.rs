//! Retention / restore-point integrity depth (chief lane 4,
//! 2026-12-21): the interrupted-backup and catalog-consistency
//! layer around the existing planners and executors.
//!
//! What this module adds:
//!
//! * **Interrupted backups are visible and discardable.**
//!   A crashed/killed run leaves a `.partial-<id>` directory
//!   (bundle import: `.partial-import-<id>`). Until now it was
//!   invisible to listing, blocked GC, and -- when a retry
//!   landed in the same second -- blocked the retry itself,
//!   with no supported way to clear it short of deleting by
//!   hand. [`list_partial_snapshots`] names the partials a
//!   bounded scan finds (see its truncation docs);
//!   [`discard_partial_snapshots`] removes them under the
//!   per-job lock (so a live backup's partial is never
//!   touched: the lock holder owns it), only ever real
//!   directories directly under `snapshots/` whose names are
//!   well-formed partial names. A symlinked or malformed
//!   "partial" is refused and reported, never followed or
//!   deleted. Discarding remains available, but the primary
//!   resume story is now [`crate::resume`]: a checkpointed
//!   partial is adopted and completed by the next run, reusing
//!   every file the interrupted run already ingested; chunks
//!   also stay in the content-addressed store either way. A
//!   partial manifest is
//!   never trusted or promoted -- a half-written snapshot
//!   must not become a restore point by renaming.
//! * **Catalog consistency after prune.** [`catalog_consistency`]
//!   reports the whole `snapshots/` directory as it lies:
//!   chain soundness ([`crate::integrity::analyze_chain`]),
//!   partials, unparseable snapshot directories, and
//!   symlinked/non-directory entries that listing silently
//!   skips. After a prefix prune the oldest remaining
//!   snapshot's missing parent is the expected warning, not
//!   an issue; anything else unsound is named. Retention's
//!   executor separately refuses to prune through a duplicate
//!   id or a directory/manifest mismatch (see
//!   [`crate::apply_retention`]).
//!
//! Honest limits: discard is explicit, never implicit -- no
//! daemon or backup run deletes a partial on its own, because
//! a partial can also be the only copy of a bundle import in
//! flight. Age gating uses the directory mtime, which a
//! hostile writer can forge; it guards against discarding a
//! just-interrupted run by accident, not against tampering.

use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use crate::integrity::{analyze_chain, ChainReport};
use crate::{
    append_history, list_snapshots, BackupJob, HistoryEntry, HistoryEvent, JobLock, Result,
    MANIFEST_NAME,
};

/// Most partial snapshots one listing/discard/scan pass will
/// process. Past it the excess is named as truncated (discard
/// re-runs clear the rest) instead of a checkpoint read per
/// partial without bound. This bounds partials kept, not
/// entries examined; see [`MAX_PARTIAL_SCAN_ENTRIES`].
pub const MAX_PARTIAL_SNAPSHOTS: usize = 1_000;
/// Most `snapshots/` entries one partial listing/discard
/// pass will examine, counting every entry the OS yields --
/// complete snapshots, non-partial dot entries, junk, and
/// unreadable entries included, exactly as
/// [`crate::MAX_SNAPSHOT_SCAN_ENTRIES`] counts for
/// [`list_snapshots`], whose value this matches. Keeping at
/// most [`MAX_PARTIAL_SNAPSHOTS`] partials did not bound the
/// scan itself: it walked every entry looking for
/// `.partial-` names, so a hostile or corrupt snapshots
/// folder with millions of entries made every partial
/// listing/report/discard pay for all of them. Past the cap
/// the scan stops (truncation, documented on
/// [`list_partial_snapshots`]).
pub const MAX_PARTIAL_SCAN_ENTRIES: usize = crate::MAX_SNAPSHOT_SCAN_ENTRIES;
/// Most `snapshots/` entries one catalog-consistency scan
/// will examine, counting every entry the OS yields --
/// complete snapshots, partials, non-partial dot entries,
/// junk, and unreadable entries included, exactly as
/// [`crate::MAX_SNAPSHOT_SCAN_ENTRIES`] counts for
/// [`list_snapshots`] and [`MAX_PARTIAL_SCAN_ENTRIES`]
/// counts for [`list_partial_snapshots`], whose value this
/// matches. Past the cap the scan stops without pulling
/// past it (truncation, documented on
/// [`catalog_consistency`]).
pub const MAX_CATALOG_SCAN_ENTRIES: usize = crate::MAX_SNAPSHOT_SCAN_ENTRIES;

/// Which operation an interrupted partial belonged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartialKind {
    Backup,
    BundleImport,
}

impl PartialKind {
    pub fn label(self) -> &'static str {
        match self {
            PartialKind::Backup => "interrupted backup",
            PartialKind::BundleImport => "interrupted bundle import",
        }
    }
}

/// One `.partial-` directory under a job's `snapshots/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialSnapshot {
    /// Directory name, e.g. `.partial-20261221-204500`.
    pub name: String,
    /// Snapshot id the partial was building toward.
    pub snapshot_id: String,
    pub kind: PartialKind,
    pub dir: PathBuf,
    /// A manifest file is present inside. It is never trusted
    /// (it may be half-written); this only tells the operator
    /// how far the interrupted run got.
    pub has_manifest: bool,
    /// True only for a real directory (not a symlink/file).
    /// Only real directories are ever discarded.
    pub is_real_dir: bool,
    /// Directory mtime, unix seconds; `None` when unreadable
    /// or before the epoch.
    pub modified_unix: Option<u64>,
    /// Files recorded in a parseable resume checkpoint inside
    /// the partial (see [`crate::resume`]); `None` when there
    /// is no checkpoint or it does not parse. A backup partial
    /// with a checkpoint matching the job is adopted and
    /// completed by the next run instead of restarted.
    pub checkpoint_files: Option<usize>,
}

impl PartialSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "{} {} ({}; manifest {}; {})",
            self.name,
            self.kind.label(),
            self.snapshot_id,
            if self.has_manifest {
                "present"
            } else {
                "absent"
            },
            if self.is_real_dir {
                "real directory"
            } else {
                "not a real directory -- refused"
            }
        ) + &match self.checkpoint_files {
            Some(files) => format!("; resumable: {files} file(s) checkpointed"),
            None => String::new(),
        }
    }
}

/// Snapshot ids this crate mints are `YYYYMMDD-HHMMSS[-n]`;
/// imported ids come from bundle manifests and are already
/// validated there. Accept the conservative charset both
/// share; anything else (path separators, `..`, control or
/// invisible characters, over-long names) is not a partial
/// this module will name or delete.
fn well_formed_partial_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !id.starts_with('.')
}

fn parse_partial_name(name: &str) -> Option<(PartialKind, String)> {
    let rest = name.strip_prefix(".partial-")?;
    if let Some(id) = rest.strip_prefix("import-") {
        well_formed_partial_id(id).then(|| (PartialKind::BundleImport, id.to_string()))
    } else {
        well_formed_partial_id(rest).then(|| (PartialKind::Backup, rest.to_string()))
    }
}

fn modified_unix_of(md: &fs::Metadata) -> Option<u64> {
    md.modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Identity of one real directory as observed by a scan:
/// the platform file identity where std exposes one
/// (device + inode on unix; std has no portable file id,
/// so elsewhere this is unit) plus the directory mtime.
/// Discard re-reads this immediately before removal and
/// refuses anything it cannot re-verify as the same
/// directory the scan judged (see
/// [`discard_partial_snapshots`]).
#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(not(unix))]
type FileIdentity = ();

#[cfg(unix)]
fn file_identity(md: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    (md.dev(), md.ino())
}
#[cfg(not(unix))]
fn file_identity(_md: &fs::Metadata) -> FileIdentity {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirIdentity {
    file: FileIdentity,
    modified: Option<std::time::SystemTime>,
}

/// The identity of `path` when it is a real directory
/// (never a symlink); `None` otherwise.
fn real_dir_identity(path: &std::path::Path) -> Option<DirIdentity> {
    let md = fs::symlink_metadata(path).ok()?;
    (md.is_dir() && !md.file_type().is_symlink()).then(|| DirIdentity {
        file: file_identity(&md),
        modified: md.modified().ok(),
    })
}

/// Re-verify, at removal time, that the partial about to
/// be discarded is still the directory the scan judged:
/// `snapshots/` itself is still the same real directory
/// (file identity only -- deleting sibling partials
/// legitimately moves its mtime), and the partial is
/// still a real directory with the same file identity
/// and mtime it had at scan time. Anything else -- a
/// swapped-in directory or symlink, a directory whose
/// entries changed since the scan, or an identity/mtime
/// that could not be read then or now -- is not
/// re-verified and must not be deleted on the scan's
/// say-so.
fn revalidate_discard_target(
    snapshots_dir: &std::path::Path,
    snapshots_identity: DirIdentity,
    partial_dir: &std::path::Path,
    scanned_identity: Option<DirIdentity>,
) -> bool {
    let Some(scanned) = scanned_identity else {
        return false;
    };
    if scanned.modified.is_none() {
        return false;
    }
    let Some(snapshots_now) = real_dir_identity(snapshots_dir) else {
        return false;
    };
    if snapshots_now.file != snapshots_identity.file {
        return false;
    }
    real_dir_identity(partial_dir) == Some(scanned)
}

/// Why a partial scan stopped before proving it had seen
/// the whole `snapshots/` directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartialTruncation {
    /// More partials exist than [`MAX_PARTIAL_SNAPSHOTS`]:
    /// proven, because the excess partial was examined.
    /// Discard re-runs clear the rest.
    KeptCap,
    /// The scan examined [`MAX_PARTIAL_SCAN_ENTRIES`]
    /// entries and stopped without pulling past the cap
    /// (the [`list_snapshots`] scan semantics), so it
    /// cannot prove whether partials past the cap exist:
    /// they may, even when none were found within it, and
    /// a catalog of exactly the cap is reported the same
    /// way. Discard re-runs alone may never reach a
    /// partial behind over-cap junk; the catalog itself
    /// needs clearing (catalog consistency flags it
    /// truncated/unsound at the same cap).
    ScanCap,
}

/// The `.partial-` entries among the first `max_examined`
/// entries, in OS directory order, keeping at most
/// [`MAX_PARTIAL_SNAPSHOTS`]. `None` entries (unreadable
/// directory entries) and every non-partial name --
/// complete snapshots, other dot entries, junk -- count
/// toward `max_examined` but are never kept, matching the
/// [`list_snapshots`] scan cap, where every entry counts.
/// Entries past the cap are not pulled from the iterator
/// at all, so scan work, not just retention, is bounded.
/// Below both caps the kept set (and therefore which
/// partials are listed, after the caller's sort) is
/// unchanged from the unbounded walk.
fn bounded_partial_entries(
    entries: impl Iterator<Item = Option<(String, PathBuf)>>,
    max_examined: usize,
) -> (Vec<(String, PathBuf)>, Option<PartialTruncation>) {
    let mut kept = Vec::new();
    let mut entries = entries;
    let mut examined: usize = 0;
    while examined < max_examined {
        let Some(entry) = entries.next() else {
            return (kept, None);
        };
        examined += 1;
        let Some((name, dir)) = entry else {
            continue;
        };
        if !name.starts_with(".partial-") {
            continue;
        }
        if kept.len() >= MAX_PARTIAL_SNAPSHOTS {
            return (kept, Some(PartialTruncation::KeptCap));
        }
        kept.push((name, dir));
    }
    (kept, Some(PartialTruncation::ScanCap))
}

/// The `.partial-` entries under the job's `snapshots/`
/// that a bounded scan finds, sorted by name. Malformed
/// partial names are included with their raw suffix as the
/// id only when they parse; a `.partial-` entry whose
/// suffix is not a well-formed id is still listed (kind
/// Backup, empty snapshot id, `is_real_dir` as found) so it
/// is visible -- but [`discard_partial_snapshots`] refuses
/// it by name.
///
/// Truncation, honestly: at most [`MAX_PARTIAL_SNAPSHOTS`]
/// partials are listed (the first found in OS directory
/// order), and at most [`MAX_PARTIAL_SCAN_ENTRIES`]
/// entries of `snapshots/` are examined to find them,
/// counting every entry the OS yields. The scan examines
/// entries in OS directory order, which is unspecified,
/// so past the scan cap a partial may be omitted simply
/// because its entry came after the cap; callers see a
/// bounded view of an over-cap catalog, not the whole
/// catalog. Below both caps the listing is exact, as
/// before. Use [`list_partial_snapshots_bounded`] when
/// the caller must know whether the pass was truncated.
pub fn list_partial_snapshots(job: &BackupJob) -> Vec<PartialSnapshot> {
    scan_partial_snapshots(job).partials
}

/// [`list_partial_snapshots`] plus whether the pass was
/// truncated: `true` when more partials exist than
/// [`MAX_PARTIAL_SNAPSHOTS`] (proven), or when the scan
/// stopped at [`MAX_PARTIAL_SCAN_ENTRIES`] entries
/// examined without proving the rest of the directory
/// holds no partials (partials past the cap, if any, are
/// not listed).
pub fn list_partial_snapshots_bounded(job: &BackupJob) -> (Vec<PartialSnapshot>, bool) {
    let scan = scan_partial_snapshots(job);
    let truncated = scan.truncated();
    (scan.partials, truncated)
}

/// One bounded partial scan, whole: the partials found
/// and why the scan stopped short of proving it saw the
/// whole `snapshots/` directory, when it did. A caller
/// that both reports and acts on a scan (the CLI
/// `--partials` report lines and its exit code) takes
/// both from this one pass, never a second scan that
/// could disagree under a racing writer or pay the
/// examined-entries cap twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialScan {
    pub partials: Vec<PartialSnapshot>,
    pub truncation: Option<PartialTruncation>,
}

impl PartialScan {
    /// The scan stopped at a cap; partials past it, if
    /// any, were not examined. Truncated counts as
    /// not-clean even when no partial was found within
    /// the cap.
    pub fn truncated(&self) -> bool {
        self.truncation.is_some()
    }
}

/// The single bounded partial scan behind
/// [`list_partial_snapshots`],
/// [`list_partial_snapshots_bounded`] and
/// [`partial_report_lines`]; see
/// [`list_partial_snapshots`] for the cap semantics.
pub fn scan_partial_snapshots(job: &BackupJob) -> PartialScan {
    let (scanned, truncation) = list_partial_snapshots_inner(job, true);
    PartialScan {
        partials: scanned.into_iter().map(|(partial, _)| partial).collect(),
        truncation,
    }
}

/// `((partial, identity), truncation)`: each partial
/// with the directory identity observed for it at scan
/// time (`None` when it was not a real directory then),
/// so discard can re-verify identity at removal time.
/// `count_checkpoints` streams a record count per
/// partial for display; discard passes `false` -- it
/// deletes by name/age/real-dir only and must not read
/// (let alone parse) every checkpoint first.
fn list_partial_snapshots_inner(
    job: &BackupJob,
    count_checkpoints: bool,
) -> (
    Vec<(PartialSnapshot, Option<DirIdentity>)>,
    Option<PartialTruncation>,
) {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(job.snapshots_dir()) else {
        return (out, None);
    };
    let (kept, truncation) = bounded_partial_entries(
        entries.map(|e| {
            e.ok()
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        }),
        MAX_PARTIAL_SCAN_ENTRIES,
    );
    for (name, dir) in kept {
        // One stat per kept partial feeds the real-dir
        // verdict, the mtime, and the identity discard
        // later re-verifies, so the three cannot disagree
        // with each other across separate stats.
        let md = fs::symlink_metadata(&dir).ok();
        let is_real_dir = md
            .as_ref()
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        let identity = if is_real_dir {
            md.as_ref().map(|m| DirIdentity {
                file: file_identity(m),
                modified: m.modified().ok(),
            })
        } else {
            None
        };
        let (kind, snapshot_id) =
            parse_partial_name(&name).unwrap_or((PartialKind::Backup, String::new()));
        out.push((
            PartialSnapshot {
                has_manifest: is_real_dir
                    && fs::symlink_metadata(dir.join(MANIFEST_NAME))
                        .map(|m| m.is_file() && !m.file_type().is_symlink())
                        .unwrap_or(false),
                checkpoint_files: if is_real_dir && count_checkpoints {
                    crate::resume::checkpoint_file_count(&dir)
                } else {
                    None
                },
                modified_unix: md.as_ref().and_then(modified_unix_of),
                name,
                snapshot_id,
                kind,
                dir,
                is_real_dir,
            },
            identity,
        ));
    }
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    (out, truncation)
}

/// Outcome of [`discard_partial_snapshots`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscardPartialReport {
    /// Partial directory names removed.
    pub discarded: Vec<String>,
    /// `name: reason` for every partial left in place.
    pub refused: Vec<String>,
    /// History-append failure after deletions happened. The
    /// deletions are real and reported; the missing history
    /// entry is named here instead of replacing the whole
    /// report with an `Err` that hides what was removed.
    pub history_error: Option<String>,
    /// The pass was truncated: more partials exist than
    /// one pass processes ([`MAX_PARTIAL_SNAPSHOTS`],
    /// re-run to continue), or the scan stopped at
    /// [`MAX_PARTIAL_SCAN_ENTRIES`] entries examined and
    /// partials past the cap, if any, were not processed
    /// (the refused line names which).
    pub truncated: bool,
}

impl DiscardPartialReport {
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} partial snapshot(s) discarded, {} refused; re-run the backup to resume (ingested chunks are reused)",
            self.discarded.len(),
            self.refused.len()
        );
        if self.truncated {
            out.push_str("; partial pass truncated, more partials may remain (see refused lines)");
        }
        if let Some(error) = &self.history_error {
            out.push_str(&format!(
                "; WARNING: discard history entry could not be written: {error}"
            ));
        }
        out
    }
}

/// Discard interrupted partial snapshots for a job, under the
/// per-job lock. Only real directories directly under
/// `snapshots/` with well-formed partial names are removed;
/// symlinks, files and malformed names are refused and
/// reported. `min_age_secs` (against the directory mtime at
/// `now_unix`) keeps a just-interrupted run from being
/// discarded by accident; a partial whose age cannot be
/// proven (unreadable/future mtime) is refused while a
/// minimum age is set. Chunks already ingested stay in the
/// store for the resuming backup; nothing else is deleted.
///
/// Scan-to-removal race, narrowed: the scan runs under
/// the job lock (a cooperating backup cannot be writing
/// a partial meanwhile), and each partial's directory
/// identity -- file identity where std exposes one,
/// plus mtime -- is re-verified immediately before its
/// removal, as is `snapshots/`' own identity; anything
/// not re-verified as the directory the scan judged is
/// refused, never deleted. The residual window is the
/// gap between that final stat and the recursive
/// removal itself, plus changes no directory stat can
/// see (in-place file edits that move neither the
/// directory mtime nor its identity, a swap inside the
/// tree during removal, inode reuse with a forged
/// mtime): a non-cooperating writer racing discard can
/// still win those, which the lock and the age gate --
/// not this re-check -- are the guard against.
pub fn discard_partial_snapshots(
    job: &BackupJob,
    now_unix: u64,
    min_age_secs: u64,
) -> Result<DiscardPartialReport> {
    let _job_lock = JobLock::acquire_for_job(job, "discard-partial")?;
    // backup7: snapshots/ itself must be a real directory; a
    // symlinked snapshots/ would let discard delete partials in
    // the target tree while lexical parent checks pass. Its
    // identity is kept so each removal re-verifies it is
    // still the same directory, not a swapped-in one.
    let Some(snapshots_identity) = real_dir_identity(&job.snapshots_dir()) else {
        return crate::invalid(format!(
            "snapshots directory {} is not a real directory; refusing to discard partials through it",
            job.snapshots_dir().display()
        ));
    };
    let mut report = DiscardPartialReport::default();
    let (partials, truncation) = list_partial_snapshots_inner(job, false);
    report.truncated = truncation.is_some();
    match truncation {
        Some(PartialTruncation::KeptCap) => report.refused.push(format!(
            "*: more than {MAX_PARTIAL_SNAPSHOTS} partials; only the first pass was processed, re-run discard"
        )),
        Some(PartialTruncation::ScanCap) => report.refused.push(format!(
            "*: partial scan stopped after examining {MAX_PARTIAL_SCAN_ENTRIES} snapshots/ entries; partials past the cap, if any, were not processed -- clear the over-cap catalog (see --catalog-check) and re-run discard"
        )),
        None => {}
    }
    for (partial, scanned_identity) in partials {
        let refuse = |report: &mut DiscardPartialReport, reason: &str| {
            report.refused.push(format!("{}: {reason}", partial.name));
        };
        if partial.snapshot_id.is_empty() {
            refuse(&mut report, "malformed partial name; inspect by hand");
            continue;
        }
        if partial.dir.parent() != Some(job.snapshots_dir().as_path()) {
            refuse(&mut report, "not directly under snapshots/");
            continue;
        }
        if !partial.is_real_dir {
            refuse(
                &mut report,
                "not a real directory (symlink or file); never followed or deleted",
            );
            continue;
        }
        if min_age_secs > 0 {
            match partial.modified_unix {
                Some(mtime) if now_unix >= mtime && now_unix - mtime >= min_age_secs => {}
                Some(_) => {
                    refuse(&mut report, "younger than the minimum discard age");
                    continue;
                }
                None => {
                    refuse(
                        &mut report,
                        "age cannot be proven (unreadable mtime) while a minimum age is set",
                    );
                    continue;
                }
            }
        }
        // Re-verify identity immediately before removal:
        // what the scan judged must still be that same
        // real directory (same file identity and mtime,
        // under the same snapshots/), or it is refused --
        // a partial swapped or written since the scan is
        // never deleted on the scan's say-so.
        if !revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial.dir,
            scanned_identity,
        ) {
            refuse(&mut report, "changed since listing; re-check");
            continue;
        }
        // One partial failing to remove (permissions, racing
        // writer) refuses that partial and continues: aborting
        // would lose the report of what already was removed.
        match fs::remove_dir_all(&partial.dir) {
            Ok(()) => report.discarded.push(partial.name.clone()),
            Err(e) => refuse(&mut report, &format!("removal failed: {e}")),
        }
    }
    if !report.discarded.is_empty() {
        if let Err(e) = append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::Pruned,
                snapshot_id: report.discarded.join(","),
                files: report.discarded.len(),
                bytes: 0,
                message: "discarded interrupted partial snapshot(s); re-run backup to resume"
                    .into(),
            },
        ) {
            report.history_error = Some(e.to_string());
        }
    }
    Ok(report)
}

/// The entries among the first `max_examined` entries, in
/// OS directory order, plus how many of the examined
/// entries were unreadable (`None`) and whether the scan
/// was truncated. Every entry counts toward `max_examined`
/// -- complete snapshots, partials, other dot entries,
/// junk, and unreadable entries alike -- matching the
/// [`list_snapshots`] / [`list_partial_snapshots`] scan
/// caps. Entries past the cap are not pulled from the
/// iterator at all, so scan work is bounded and a catalog
/// of exactly the cap reports truncated: the scan cannot
/// prove the directory ends there without pulling past
/// the cap. Below the cap the returned entries (and
/// therefore the classification) are unchanged from the
/// unbounded walk, except unreadable entries are now
/// counted instead of silently skipped.
fn bounded_catalog_entries(
    entries: impl Iterator<Item = Option<(String, PathBuf)>>,
    max_examined: usize,
) -> (Vec<(String, PathBuf)>, usize, bool) {
    let mut kept = Vec::new();
    let mut unreadable = 0usize;
    let mut entries = entries;
    let mut examined: usize = 0;
    while examined < max_examined {
        let Some(entry) = entries.next() else {
            return (kept, unreadable, false);
        };
        examined += 1;
        match entry {
            Some(entry) => kept.push(entry),
            None => unreadable += 1,
        }
    }
    (kept, unreadable, true)
}

/// Whole-catalog consistency for one job as it lies on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogReport {
    /// Complete, parseable snapshots listing found.
    pub snapshots: usize,
    /// Parent-chain analysis over those snapshots.
    pub chain: ChainReport,
    /// `.partial-` directory names (interrupted runs).
    pub partials: Vec<String>,
    /// Snapshot directories whose manifest is missing or
    /// unparseable -- invisible to listing, named here.
    pub unparseable: Vec<String>,
    /// Entries under `snapshots/` that are symlinks or
    /// non-directories -- never listed, pruned or restored
    /// from, named here.
    pub not_directories: Vec<String>,
    /// Entries the OS yielded but could not be read (or
    /// whose metadata could not be read during the scan),
    /// counted toward [`MAX_CATALOG_SCAN_ENTRIES`] like
    /// every other entry. They cannot be classified, so
    /// any unreadable entry makes the catalog unsound
    /// instead of being silently skipped.
    pub unreadable_entries: usize,
    /// The scan stopped at [`MAX_CATALOG_SCAN_ENTRIES`]
    /// entries examined without pulling past the cap, so
    /// it cannot prove whether entries past the cap exist
    /// (a catalog of exactly the cap reports the same);
    /// counts are a lower bound and the catalog is not
    /// called sound.
    pub truncated: bool,
    /// `snapshots/` could not be scanned: NOT sound (backup6).
    pub scan_error: Option<String>,
}

impl CatalogReport {
    /// Sound catalog: chain has no issues, nothing under
    /// `snapshots/` is unparseable or not a directory, no
    /// entry was unreadable, and the scan proved it saw
    /// the whole directory (not truncated).
    /// Partials do not make the catalog unsound (the complete
    /// snapshots still form their chain), but they block GC
    /// and are reported separately via [`Self::has_partials`].
    pub fn is_sound(&self) -> bool {
        !self.truncated
            && self.scan_error.is_none()
            && self.chain.is_sound()
            && self.unparseable.is_empty()
            && self.not_directories.is_empty()
            && self.unreadable_entries == 0
    }

    pub fn has_partials(&self) -> bool {
        !self.partials.is_empty()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} snapshot(s), chain {} issue(s)/{} warning(s), {} partial(s), {} unparseable, {} not-directories, {} unreadable entr(ies); catalog {}",
            self.snapshots,
            self.chain.issues.len(),
            self.chain.warnings.len(),
            self.partials.len(),
            self.unparseable.len(),
            self.not_directories.len(),
            self.unreadable_entries,
            if self.is_sound() { "sound" } else { "UNSOUND" }
        ) + if self.truncated {
            "; scan truncated at the entry cap, counts are a lower bound and entries past the cap, if any, were not examined"
        } else {
            ""
        }
    }
}

/// Catalog consistency for a job: chain analysis plus every
/// entry under `snapshots/` that normal listing skips, named.
/// Read-only; deletes and repairs nothing.
///
/// Truncation, honestly: at most
/// [`MAX_CATALOG_SCAN_ENTRIES`] entries of `snapshots/`
/// are examined, counting every entry the OS yields --
/// complete snapshots, partials, other dot entries, junk,
/// and unreadable entries included, exactly as the
/// [`list_snapshots`] and [`list_partial_snapshots`] scan
/// caps count. Entries past the cap are not pulled at
/// all, so a catalog of exactly the cap also reports
/// truncated (completeness unproven) and is not called
/// sound; below the cap the report is exact, as before,
/// except unreadable entries are now counted and make
/// the catalog unsound instead of being silently skipped.
/// The scan examines entries in OS directory order, which
/// is unspecified, so past the cap the named partials /
/// unparseable / non-directory entries are a lower bound.
/// In particular a partial past the cap behind over-cap
/// junk is named by neither this report nor a discard
/// pass, and discard re-runs alone may never reach it:
/// the junk entries named here (a lower bound) must be
/// cleared by hand first, after which re-running this
/// check and discard brings more of the catalog into the
/// scanned window.
pub fn catalog_consistency(job: &BackupJob) -> CatalogReport {
    let snapshots = list_snapshots(job);
    let chain = analyze_chain(&snapshots, Some(&job.id));
    let listed: std::collections::HashSet<PathBuf> =
        snapshots.iter().map(|s| s.dir.clone()).collect();
    let mut partials = Vec::new();
    let mut unparseable = Vec::new();
    let mut not_directories = Vec::new();
    let mut unreadable_entries = 0usize;
    let mut truncated = false;
    let mut scan_error: Option<String> = None;
    match fs::symlink_metadata(job.snapshots_dir()) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
        Ok(_) => scan_error = Some("snapshots entry is not a real directory".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => scan_error = Some(format!("snapshots folder unreadable: {e}")),
    }
    if scan_error.is_none() {
        if let Ok(entries) = fs::read_dir(job.snapshots_dir()) {
            let (kept, unreadable, scan_truncated) = bounded_catalog_entries(
                entries.map(|e| {
                    e.ok()
                        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                }),
                MAX_CATALOG_SCAN_ENTRIES,
            );
            unreadable_entries = unreadable;
            truncated = scan_truncated;
            for (name, dir) in kept {
                if name.starts_with(".partial-") {
                    partials.push(name);
                    continue;
                }
                match fs::symlink_metadata(&dir) {
                    Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                        if !listed.contains(&dir) {
                            unparseable.push(name);
                        }
                    }
                    Ok(_) => not_directories.push(name),
                    // Vanished or unreadable between the
                    // directory read and the stat: it was
                    // examined and cannot be classified, so
                    // count it unreadable (unsound) rather
                    // than misnaming it a non-directory.
                    Err(_) => unreadable_entries += 1,
                }
            }
        } else if fs::symlink_metadata(job.snapshots_dir()).is_ok() {
            scan_error = Some("snapshots folder could not be listed".into());
        }
    }
    partials.sort();
    unparseable.sort();
    not_directories.sort();
    CatalogReport {
        snapshots: snapshots.len(),
        chain,
        partials,
        unparseable,
        not_directories,
        unreadable_entries,
        truncated,
        scan_error,
    }
}

/// Report bound for the CLI/agent partial + catalog surfaces:
/// exact totals are always printed, detail rows stop here.
pub const MAX_CATALOG_REPORT_ROWS: usize = 1_000;

/// Build the minimal job shell the partial/catalog reports
/// need from a job directory alone (the CLI names
/// `<destination>/<job-id>`, not a jobs file). The directory
/// must be a real directory (never a symlink) whose final
/// component is a plausible job id, and `snapshots/` -- when
/// present -- must be a real directory too: a symlinked
/// snapshots tree would let a report (or worse, a discard)
/// act on a tree the operator did not name. Sources,
/// schedule and retention are inert defaults; nothing here
/// runs a backup.
pub fn job_shell_from_dir(job_dir: &std::path::Path) -> Result<BackupJob> {
    let md = fs::symlink_metadata(job_dir).map_err(|e| {
        crate::BackupError::NotFound(format!(
            "job directory {} cannot be read: {e}",
            job_dir.display()
        ))
    })?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(crate::BackupError::Invalid(format!(
            "job directory {} is not a real directory (symlink or file); refusing",
            job_dir.display()
        )));
    }
    let id = job_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if id.is_empty() || crate::slugify(&id) != id {
        return Err(crate::BackupError::Invalid(format!(
            "job directory name {id:?} is not a plain job id slug; refusing"
        )));
    }
    let destination = job_dir.parent().ok_or_else(|| {
        crate::BackupError::Invalid(format!(
            "job directory {} has no parent destination; refusing",
            job_dir.display()
        ))
    })?;
    let snapshots = job_dir.join("snapshots");
    if let Ok(md) = fs::symlink_metadata(&snapshots) {
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(crate::BackupError::Invalid(format!(
                "snapshots path {} is not a real directory (symlink or file); refusing",
                snapshots.display()
            )));
        }
    }
    // The shell carries one deliberately nonexistent source
    // beside the destination so job validation (which the
    // job lock runs) passes, while any attempt to actually
    // back up with the shell fails on the missing source
    // instead of scanning something real. It is disabled and
    // has no excludes/signing custody.
    let no_source = destination
        .parent()
        .map(|p| p.join(format!(".crabby-backup-shell-no-source-{id}")))
        .unwrap_or_else(|| PathBuf::from(format!(".crabby-backup-shell-no-source-{id}")));
    let mut job = BackupJob::new(id.clone(), vec![no_source], destination.to_path_buf());
    job.id = id;
    job.enabled = false;
    job.excludes.clear();
    Ok(job)
}

/// Escape a hostile on-disk name for one report line:
/// control characters (including newlines that would forge
/// extra report rows) and over-long names never reach the
/// terminal or an agent verbatim.
fn report_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if out.len() >= 200 {
            out.push_str("...");
            break;
        }
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn bounded_rows<T>(
    lines: &mut Vec<String>,
    rows: &[T],
    label: &str,
    mut render: impl FnMut(&T) -> String,
) {
    for row in rows.iter().take(MAX_CATALOG_REPORT_ROWS) {
        lines.push(render(row));
    }
    if rows.len() > MAX_CATALOG_REPORT_ROWS {
        lines.push(format!(
            "... and {} more {label} ({} total; bound {MAX_CATALOG_REPORT_ROWS})",
            rows.len() - MAX_CATALOG_REPORT_ROWS,
            rows.len()
        ));
    }
}

/// Bounded partial-snapshot report lines for a job (found
/// count first; exact only when the scan was not
/// truncated, which the next line names). Read-only.
pub fn partial_report_lines(job: &BackupJob) -> Vec<String> {
    partial_report_lines_for(job, &scan_partial_snapshots(job))
}

/// [`partial_report_lines`] for an already-computed
/// scan, so a caller that also acts on the scan (CLI
/// exit code, agent log) prints lines from the same
/// single scan it judged, never a second scan that
/// could disagree under a racing writer or pay the
/// examined-entries cap twice.
pub fn partial_report_lines_for(job: &BackupJob, scan: &PartialScan) -> Vec<String> {
    let partials = &scan.partials;
    let truncation = scan.truncation;
    let mut lines = vec![format!(
        "job {}: {} partial snapshot(s) found under {}",
        report_name(&job.id),
        partials.len(),
        job.snapshots_dir().display()
    )];
    match truncation {
        Some(PartialTruncation::KeptCap) => lines.push(format!(
            "partial list truncated at {MAX_PARTIAL_SNAPSHOTS}; more partials exist"
        )),
        Some(PartialTruncation::ScanCap) => lines.push(format!(
            "partial list truncated after examining {MAX_PARTIAL_SCAN_ENTRIES} snapshots/ entries; partials past the cap, if any, are not listed -- clear the over-cap catalog (see --catalog-check); discard re-runs alone may never reach a partial behind over-cap junk"
        )),
        None => {}
    }
    if partials.is_empty() {
        if truncation.is_none() {
            lines.push("no interrupted backup or bundle-import partials".into());
        } else {
            lines.push(
                "no partials found within the scanned entries; the scan did not prove the rest of the directory holds none"
                    .into(),
            );
        }
        return lines;
    }
    bounded_rows(&mut lines, partials, "partial(s)", |p| {
        let mut line = format!("partial {}", report_name(&p.summary()));
        if let Some(mtime) = p.modified_unix {
            line += &format!("; modified unix {mtime}");
        }
        line
    });
    lines.push(
        "a checkpointed backup partial is adopted and completed by the next run; \
         --discard-partials removes partials explicitly (chunks stay in the store)"
            .into(),
    );
    lines
}

/// Bounded catalog-consistency report lines for a job: chain
/// issues/warnings named, partials, unparseable dirs and
/// non-directory entries named, exact totals first.
/// Read-only; deletes and repairs nothing.
pub fn catalog_report_lines(job: &BackupJob) -> Vec<String> {
    catalog_report_lines_for(job, &catalog_consistency(job))
}

/// [`catalog_report_lines`] for an already-computed
/// report, so a caller that also acts on the report
/// (CLI exit code, agent log) prints lines from the same
/// single scan it judged, never a second scan that could
/// disagree under a racing writer.
pub fn catalog_report_lines_for(job: &BackupJob, report: &CatalogReport) -> Vec<String> {
    let mut lines = vec![format!(
        "job {}: {}",
        report_name(&job.id),
        report.summary()
    )];
    if let Some(error) = &report.scan_error {
        lines.push(format!(
            "scan error: {} (catalog not proven sound)",
            report_name(error)
        ));
    }
    if report.unreadable_entries > 0 {
        lines.push(format!(
            "{} unreadable entr(ies) under snapshots/ (counted toward the scan cap, could not be classified; catalog unsound)",
            report.unreadable_entries
        ));
    }
    if report.truncated {
        lines.push(format!(
            "catalog scan truncated after examining {MAX_CATALOG_SCAN_ENTRIES} snapshots/ entries; entries past the cap, if any, were not examined and counts are a lower bound -- clear the junk/unparseable/non-directory entries named below by hand and re-run; discard re-runs alone may never reach a partial past the cap behind over-cap junk"
        ));
    }
    bounded_rows(&mut lines, &report.chain.issues, "chain issue(s)", |i| {
        format!(
            "chain issue {}: {} ({})",
            report_name(&i.snapshot_id),
            i.kind.label(),
            report_name(&i.detail)
        )
    });
    bounded_rows(
        &mut lines,
        &report.chain.warnings,
        "chain warning(s)",
        |i| {
            format!(
                "chain warning {}: {} ({})",
                report_name(&i.snapshot_id),
                i.kind.label(),
                report_name(&i.detail)
            )
        },
    );
    bounded_rows(&mut lines, &report.partials, "partial(s)", |n| {
        format!("partial {}", report_name(n))
    });
    bounded_rows(&mut lines, &report.unparseable, "unparseable dir(s)", |n| {
        format!(
            "unparseable snapshot directory {} (manifest missing or unreadable; invisible to listing, never pruned or restored from)",
            report_name(n)
        )
    });
    bounded_rows(
        &mut lines,
        &report.not_directories,
        "non-directory entr(ies)",
        |n| {
            format!(
            "not a directory {} (symlink or file under snapshots/; never listed, pruned or restored from)",
            report_name(n)
        )
        },
    );
    if report.is_sound() && !report.has_partials() {
        lines.push("catalog sound; nothing to discard or repair".into());
    }
    lines
}

/// Discard report lines (bounded, sanitized) for a finished
/// [`discard_partial_snapshots`] run.
pub fn discard_report_lines(report: &DiscardPartialReport) -> Vec<String> {
    let mut lines = vec![report.summary()];
    if let Some(error) = &report.history_error {
        lines.push(format!(
            "history: discard entry could not be written ({error}); deletions above still happened"
        ));
    }
    bounded_rows(&mut lines, &report.discarded, "discarded partial(s)", |n| {
        format!("discarded {}", report_name(n))
    });
    bounded_rows(&mut lines, &report.refused, "refused partial(s)", |n| {
        format!("refused {}", report_name(n))
    });
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        apply_retention, execute_restore, plan_restore, run_backup, verify_snapshot,
        ConflictPolicy, RestoreActionKind, Retention,
    };
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-retention-integrity-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(tag: &str) -> (TempDir, BackupJob, PathBuf) {
        let dir = TempDir::new(tag);
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src.clone()], dir.path().join("dest"));
        (dir, job, src)
    }

    #[test]
    fn partials_listed_discarded_and_backup_resumes_reusing_chunks() {
        let (_dir, job, src) = fixture("partial");
        let first = run_backup(&job, 1_700_000_000).unwrap();
        // Simulate a crashed second run: partial with a
        // half-written manifest, plus a crashed import.
        let partial = job.snapshots_dir().join(".partial-20231114-221320");
        fs::create_dir_all(partial.join("files")).unwrap();
        fs::write(partial.join(MANIFEST_NAME), "half-written").unwrap();
        let import = job.snapshots_dir().join(".partial-import-20231115-000000");
        fs::create_dir_all(&import).unwrap();
        // Malformed and symlinked partials must be refused.
        let malformed = job.snapshots_dir().join(".partial-..");
        fs::create_dir_all(&malformed).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            &first.snapshot_dir,
            job.snapshots_dir().join(".partial-20231116-000000"),
        )
        .unwrap();

        let listed = list_partial_snapshots(&job);
        assert_eq!(listed.len(), if cfg!(unix) { 4 } else { 3 });
        let backup_partial = listed
            .iter()
            .find(|p| p.name == ".partial-20231114-221320")
            .unwrap();
        assert_eq!(backup_partial.kind, PartialKind::Backup);
        assert!(backup_partial.has_manifest && backup_partial.is_real_dir);
        // Partials never list as snapshots or break the chain.
        assert_eq!(list_snapshots(&job).len(), 1);
        let catalog = catalog_consistency(&job);
        assert!(catalog.is_sound(), "{}", catalog.summary());
        assert!(catalog.has_partials());

        // Age gate: a just-created partial is too young.
        let now = crate::now_unix();
        let report = discard_partial_snapshots(&job, now, 3600).unwrap();
        assert!(report.discarded.is_empty(), "{report:?}");
        assert!(partial.exists());

        let report = discard_partial_snapshots(&job, now, 0).unwrap();
        assert_eq!(report.discarded.len(), 2, "{report:?}");
        assert!(!partial.exists() && !import.exists());
        assert!(malformed.exists(), "malformed partial refused");
        #[cfg(unix)]
        assert!(
            job.snapshots_dir()
                .join(".partial-20231116-000000")
                .exists(),
            "symlinked partial refused, target untouched"
        );
        assert!(first.snapshot_dir.exists());

        // Resume: unchanged source reuses ingested chunks.
        let _ = src;
        let second = run_backup(&job, 1_700_003_600).unwrap();
        assert_eq!(second.new_chunks, 0, "resume reuses the chunk store");
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());
    }

    #[test]
    fn catalog_after_prefix_prune_is_sound_with_parent_warning() {
        let (_dir, mut job, src) = fixture("prune-catalog");
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        for i in 0..4u64 {
            fs::write(src.join("a.txt"), format!("version {i}")).unwrap();
            run_backup(&job, 1_700_000_000 + i * 86_400).unwrap();
        }
        assert_eq!(list_snapshots(&job).len(), 4);
        let removed = apply_retention(&job, 1_700_000_000 + 4 * 86_400).unwrap();
        assert_eq!(removed.len(), 3);
        let catalog = catalog_consistency(&job);
        assert_eq!(catalog.snapshots, 1);
        assert!(catalog.is_sound(), "{}", catalog.summary());
        // Oldest remaining parent was pruned: warning, not issue.
        assert_eq!(catalog.chain.warnings.len(), 1);
        assert!(catalog.chain.issues.is_empty());
        // Remaining snapshot still verifies end to end.
        let remaining = list_snapshots(&job);
        assert!(verify_snapshot(&remaining[0].dir).unwrap().is_healthy());
    }

    #[test]
    fn catalog_names_unparseable_and_symlinked_entries() {
        let (_dir, job, _src) = fixture("catalog-hostile");
        run_backup(&job, 1_700_000_000).unwrap();
        let bogus = job.snapshots_dir().join("20990101-000000");
        fs::create_dir_all(&bogus).unwrap();
        fs::write(bogus.join(MANIFEST_NAME), "not a manifest").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            job.snapshots_dir().join("20990101-000000"),
            job.snapshots_dir().join("20990102-000000"),
        )
        .unwrap();
        let catalog = catalog_consistency(&job);
        assert!(!catalog.is_sound());
        assert_eq!(catalog.unparseable, vec!["20990101-000000".to_string()]);
        #[cfg(unix)]
        assert_eq!(catalog.not_directories, vec!["20990102-000000".to_string()]);
        // Retention must not delete the unparseable directory:
        // only parseable, consistent snapshots are candidates.
        let removed = apply_retention(&job, 1_800_000_000).unwrap();
        assert!(removed.is_empty(), "{removed:?}");
        assert!(bogus.exists());
    }

    #[test]
    fn simple_retention_scrambled_and_future_input() {
        let retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        // Scrambled order + future entries: keep-last must
        // protect the real newest, future kept separately.
        let snaps = vec![
            ("newest".to_string(), 1_000),
            ("future".to_string(), 9_999),
            ("old".to_string(), 100),
            ("".to_string(), 50),
            ("mid".to_string(), 500),
        ];
        assert_eq!(
            retention.prune_candidates(&snaps, 2_000),
            vec!["old".to_string(), "mid".to_string()]
        );
    }

    #[test]
    fn restore_non_empty_target_conflict_rules() {
        let (dir, job, src) = fixture("restore-conflicts");
        fs::write(src.join("a.txt"), "snapshot a").unwrap();
        fs::write(src.join("a.txt.restored"), "snapshot sibling").unwrap();
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub").join("b.txt"), "snapshot b").unwrap();
        let report = run_backup(&job, 1_700_000_000).unwrap();
        // Manifest rel paths carry the source-root prefix.
        let rel_a = report
            .manifest
            .files
            .iter()
            .find(|f| f.rel_path.ends_with("a.txt") && !f.rel_path.ends_with(".restored"))
            .unwrap()
            .rel_path
            .clone();
        let rel_sibling = format!("{rel_a}.restored");
        let rel_b = report
            .manifest
            .files
            .iter()
            .find(|f| f.rel_path.ends_with("sub/b.txt"))
            .unwrap()
            .rel_path
            .clone();
        let rel_sub = rel_b.strip_suffix("/b.txt").unwrap().to_string();

        // Directory where a file belongs + file where a
        // directory ancestor belongs: named Fail in the plan
        // under Overwrite, Skip under SkipExisting, Rename
        // under KeepBoth -- and the rename must not land on
        // the manifest's own a.txt.restored.
        let target = dir.path().join("target");
        fs::create_dir_all(target.join(&rel_a)).unwrap();
        fs::write(target.join(&rel_a).join("keep.me"), "mine").unwrap();
        fs::write(target.join(&rel_sub), "blocking file").unwrap();

        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let kind = |rel: &str| {
            plan.actions
                .iter()
                .find(|a| a.rel_path == rel)
                .unwrap()
                .kind
        };
        assert_eq!(kind(&rel_a), RestoreActionKind::Fail);
        assert_eq!(kind(&rel_b), RestoreActionKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::read_to_string(target.join(&rel_a).join("keep.me")).unwrap(),
            "mine",
            "failed restore deletes nothing"
        );

        let plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::SkipExisting).unwrap();
        assert_eq!(
            plan.actions
                .iter()
                .find(|a| a.rel_path == rel_a)
                .unwrap()
                .kind,
            RestoreActionKind::Skip
        );

        // KeepBoth: a.txt renames past the reserved sibling.
        fs::remove_file(target.join(&rel_sub)).unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::KeepBoth).unwrap();
        let renamed = plan.actions.iter().find(|a| a.rel_path == rel_a).unwrap();
        assert_eq!(renamed.kind, RestoreActionKind::Rename);
        assert_eq!(
            renamed.destination.file_name().unwrap().to_string_lossy(),
            "a.txt.restored-2",
            "rename must not clobber the snapshot's own a.txt.restored"
        );
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.renamed, 1);
        assert_eq!(
            fs::read_to_string(target.join(&rel_sibling)).unwrap(),
            "snapshot sibling"
        );
        assert_eq!(
            fs::read_to_string(target.join(format!("{rel_sibling}-2"))).unwrap(),
            "snapshot a"
        );
        assert_eq!(
            fs::read_to_string(target.join(&rel_a).join("keep.me")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn corrupt_or_missing_chunk_refuses_restore_before_any_write() {
        let (dir, job, src) = fixture("chunk-fail-closed");
        // Two files; corrupt one's chunk same-size (presence
        // check would pass) and delete the other's chunk.
        fs::write(src.join("a.txt"), "alpha-content").unwrap();
        fs::write(src.join("z.txt"), "zulu-content!").unwrap();
        let report = run_backup(&job, 1_700_000_000).unwrap();
        let store = job.chunk_store_dir();
        let chunk_path = |rel: &str| {
            let f = report
                .manifest
                .files
                .iter()
                .find(|f| f.rel_path.ends_with(rel))
                .unwrap();
            crate::chunk_path(&store, &f.chunks[0].sha256_hex).unwrap()
        };
        let a_chunk = chunk_path("a.txt");
        let mut bytes = fs::read(&a_chunk).unwrap();
        // Flip a byte keeping the exact stored length.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&a_chunk, &bytes).unwrap();
        fs::remove_file(chunk_path("z.txt")).unwrap();

        // Verify names both damages exactly.
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(!verify.is_healthy());
        assert_eq!(verify.corrupt_chunks.len(), 1, "{verify:?}");
        assert_eq!(verify.missing_chunks.len(), 1, "{verify:?}");

        // Restore refuses in preflight: no partial tree.
        let target = dir.path().join("target");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let err = execute_restore(&plan).unwrap_err();
        assert!(
            err.to_string().contains("corrupt") || err.to_string().contains("missing"),
            "{err}"
        );
        assert!(
            !target.join("src/a.txt").exists() && !target.join("src/z.txt").exists(),
            "no file lands when a chunk is corrupt/missing"
        );
    }

    #[test]
    fn prune_refuses_duplicate_id_catalog() {
        let (_dir, mut job, src) = fixture("dup-prune");
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let old = run_backup(&job, 1_700_000_000).unwrap();
        fs::write(src.join("a.txt"), "newer").unwrap();
        run_backup(&job, 1_700_086_400).unwrap();
        // Duplicate the old snapshot directory under another
        // name: same manifest id, directory mismatch.
        let copy = job.snapshots_dir().join("copy-of-old");
        fs::create_dir_all(copy.join("files")).unwrap();
        fs::copy(
            old.snapshot_dir.join(MANIFEST_NAME),
            copy.join(MANIFEST_NAME),
        )
        .unwrap();
        let catalog = catalog_consistency(&job);
        assert!(!catalog.is_sound(), "{}", catalog.summary());
        // Listing binds manifest id to directory name, so the
        // spliced copy is never listed/pruned; the genuine old
        // snapshot is the unique candidate and prunes normally.
        let removed = apply_retention(&job, 1_700_172_800).unwrap();
        assert_eq!(removed, vec![old.snapshot_id.clone()], "{removed:?}");
        assert!(!old.snapshot_dir.exists() && copy.exists());
    }
    #[test]
    fn job_shell_and_report_lines_name_hostile_entries() {
        let (_dir, job, _src) = fixture("shell");
        run_backup(&job, 1_700_000_000).unwrap();
        let shell = job_shell_from_dir(&job.job_dir()).unwrap();
        assert_eq!(shell.id, job.id);
        assert_eq!(shell.snapshots_dir(), job.snapshots_dir());
        // Hostile entries: partial with a newline in its name,
        // an unparseable snapshot dir, a stray file.
        fs::create_dir_all(job.snapshots_dir().join(".partial-bad\nname")).unwrap();
        fs::create_dir_all(job.snapshots_dir().join("20231115-000000")).unwrap();
        fs::write(job.snapshots_dir().join("stray.txt"), "x").unwrap();
        let partials = partial_report_lines(&shell);
        assert!(
            partials[0].contains("1 partial snapshot(s)"),
            "{partials:?}"
        );
        assert!(
            partials.iter().all(|l| !l.contains('\n')),
            "report lines must not carry raw newlines: {partials:?}"
        );
        assert!(
            partials.iter().any(|l| l.contains("\\u{a}")),
            "{partials:?}"
        );
        let catalog = catalog_report_lines(&shell);
        assert!(catalog[0].contains("UNSOUND"), "{catalog:?}");
        assert!(
            catalog
                .iter()
                .any(|l| l.contains("unparseable snapshot directory 20231115-000000")),
            "{catalog:?}"
        );
        assert!(
            catalog
                .iter()
                .any(|l| l.contains("not a directory stray.txt")),
            "{catalog:?}"
        );
        // Discard refuses the malformed partial by name and
        // removes nothing else.
        let report = discard_partial_snapshots(&shell, 1_700_100_000, 0).unwrap();
        assert!(report.discarded.is_empty());
        assert_eq!(report.refused.len(), 1);
        let lines = discard_report_lines(&report);
        assert!(lines.iter().all(|l| !l.contains('\n')), "{lines:?}");
        assert!(job.snapshots_dir().join("stray.txt").exists());
    }

    #[test]
    fn job_shell_refuses_symlinks_and_bad_names() {
        let (dir, job, _src) = fixture("shell-refuse");
        run_backup(&job, 1_700_000_000).unwrap();
        assert!(job_shell_from_dir(&dir.path().join("missing")).is_err());
        assert!(job_shell_from_dir(&job.snapshots_dir().join("..").join("..")).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("linked-job");
            std::os::unix::fs::symlink(job.job_dir(), &link).unwrap();
            assert!(
                job_shell_from_dir(&link).is_err(),
                "symlinked job dir refused"
            );
            // Symlinked snapshots/ inside a real job dir.
            let fake = dir.path().join("fakejob");
            fs::create_dir_all(&fake).unwrap();
            std::os::unix::fs::symlink(job.snapshots_dir(), fake.join("snapshots")).unwrap();
            assert!(
                job_shell_from_dir(&fake).is_err(),
                "symlinked snapshots refused"
            );
            // A job dir whose snapshots/ is a plain file.
            let fake2 = dir.path().join("fakejob2");
            fs::create_dir_all(&fake2).unwrap();
            fs::write(fake2.join("snapshots"), "x").unwrap();
            assert!(job_shell_from_dir(&fake2).is_err());
        }
        // No snapshots/ at all is a valid empty catalog.
        let empty = dir.path().join("emptyjob");
        fs::create_dir_all(&empty).unwrap();
        let shell = job_shell_from_dir(&empty).unwrap();
        assert!(partial_report_lines(&shell)[0].contains("0 partial"));
        assert!(catalog_report_lines(&shell)
            .iter()
            .any(|l| l.contains("catalog sound")));
    }

    #[test]
    fn discard_history_failure_is_reported_not_substituted_for_deletions() {
        let (_dir, job, _src) = fixture("histfail");
        run_backup(&job, 1_700_000_000).unwrap();
        let partial = job.snapshots_dir().join(".partial-20231114-221320");
        fs::create_dir_all(&partial).unwrap();
        // History append will refuse: history.log is a directory.
        let history = job.job_dir().join(crate::HISTORY_NAME);
        let _ = fs::remove_file(&history);
        fs::create_dir_all(&history).unwrap();
        let report = discard_partial_snapshots(&job, 1_700_100_000, 0).unwrap();
        assert_eq!(report.discarded.len(), 1, "{report:?}");
        assert!(!partial.exists());
        assert!(report.history_error.is_some(), "{report:?}");
        assert!(report.summary().contains("WARNING"));
    }

    #[test]
    fn discard_partial_cap_is_named_and_rerun_continues() {
        let (_dir, job, _src) = fixture("cap");
        run_backup(&job, 1_700_000_000).unwrap();
        for i in 0..(MAX_PARTIAL_SNAPSHOTS + 5) {
            fs::create_dir_all(
                job.snapshots_dir()
                    .join(format!(".partial-20231114-{i:06}")),
            )
            .unwrap();
        }
        let report = discard_partial_snapshots(&job, 1_700_100_000, 0).unwrap();
        assert!(report.truncated, "{report:?}");
        assert_eq!(report.discarded.len(), MAX_PARTIAL_SNAPSHOTS);
        let report = discard_partial_snapshots(&job, 1_700_100_000, 0).unwrap();
        assert!(!report.truncated);
        assert_eq!(report.discarded.len(), 5);
    }

    #[test]
    fn bounded_partial_entries_scan_cap_counts_every_entry() {
        let entries = |raw: &[Option<&str>]| {
            raw.iter()
                .map(|n| n.map(|n| (n.to_string(), PathBuf::from(n))))
                .collect::<Vec<_>>()
                .into_iter()
        };
        let kept = |raw: &[Option<&str>], cap: usize| {
            let (kept, truncation) = bounded_partial_entries(entries(raw), cap);
            (
                kept.into_iter().map(|(name, _)| name).collect::<Vec<_>>(),
                truncation,
            )
        };
        // Below the cap: non-partial dot entries, junk, and
        // unreadable entries are skipped, partials keep OS
        // order (the caller sorts), and the scan proves
        // completeness.
        assert_eq!(
            kept(
                &[
                    Some(".hidden"),
                    None,
                    Some("20231114-221320"),
                    Some(".partial-b"),
                    Some(".partial-a"),
                ],
                100,
            ),
            (
                vec![".partial-b".to_string(), ".partial-a".to_string()],
                None,
            )
        );
        // Exactly at the cap: every entry is examined and
        // the partials among them are kept, but the scan
        // never pulls past the cap (the list_snapshots
        // semantics), so it cannot prove the directory
        // ends there and reports scan-cap truncation.
        assert_eq!(
            kept(&[Some(".hidden"), None, Some(".partial-a")], 3),
            (
                vec![".partial-a".to_string()],
                Some(PartialTruncation::ScanCap)
            )
        );
        // Over the cap: a partial past it is never examined.
        // Non-partial dot/junk/unreadable entries consume
        // scan budget exactly like partials do.
        assert_eq!(
            kept(
                &[Some(".hidden"), None, Some("junk"), Some(".partial-a")],
                3,
            ),
            (Vec::<String>::new(), Some(PartialTruncation::ScanCap))
        );
        assert_eq!(
            kept(&[Some(".partial-a"), Some("junk"), Some(".partial-b")], 2),
            (
                vec![".partial-a".to_string()],
                Some(PartialTruncation::ScanCap)
            )
        );
        // The iterator is not pulled past the cap at all:
        // scan work, not just retention, is bounded, even
        // when no partial is ever found.
        let pulls = std::cell::Cell::new(0usize);
        let endless = (0..).map(|i| {
            pulls.set(pulls.get() + 1);
            Some((
                format!("junk-{i:06}"),
                PathBuf::from(format!("junk-{i:06}")),
            ))
        });
        let (kept_entries, truncation) = bounded_partial_entries(endless, 5);
        assert_eq!(pulls.get(), 5);
        assert!(kept_entries.is_empty());
        assert_eq!(truncation, Some(PartialTruncation::ScanCap));
        // The kept cap still trips on the first excess
        // partial, proven, without walking the rest.
        let pulls = std::cell::Cell::new(0usize);
        let many = (0..(MAX_PARTIAL_SNAPSHOTS + 50)).map(|i| {
            pulls.set(pulls.get() + 1);
            Some((
                format!(".partial-{i:06}"),
                PathBuf::from(format!(".partial-{i:06}")),
            ))
        });
        let (kept_entries, truncation) = bounded_partial_entries(many, MAX_PARTIAL_SCAN_ENTRIES);
        assert_eq!(kept_entries.len(), MAX_PARTIAL_SNAPSHOTS);
        assert_eq!(truncation, Some(PartialTruncation::KeptCap));
        assert_eq!(pulls.get(), MAX_PARTIAL_SNAPSHOTS + 1);
        // The production scan cap matches list_snapshots'
        // 100,000-entry cap and leaves room for every kept
        // partial plus snapshots/junk.
        assert_eq!(MAX_PARTIAL_SCAN_ENTRIES, 100_000);
        assert_eq!(MAX_PARTIAL_SCAN_ENTRIES, crate::MAX_SNAPSHOT_SCAN_ENTRIES);
        assert!(MAX_PARTIAL_SCAN_ENTRIES > MAX_PARTIAL_SNAPSHOTS);
    }

    #[test]
    fn list_partial_snapshots_bounded_below_caps_is_exact() {
        let (_dir, job, _src) = fixture("bounded-list");
        run_backup(&job, 1_700_000_000).unwrap();
        fs::create_dir_all(job.snapshots_dir().join(".partial-20231114-221320")).unwrap();
        fs::create_dir_all(job.snapshots_dir().join(".hidden")).unwrap();
        let (partials, truncated) = list_partial_snapshots_bounded(&job);
        assert!(!truncated);
        assert_eq!(partials.len(), 1);
        assert_eq!(partials[0].name, ".partial-20231114-221320");
        assert_eq!(list_partial_snapshots(&job), partials);
    }

    #[test]
    fn report_rows_are_bounded_with_exact_totals() {
        let (_dir, job, _src) = fixture("bounded");
        run_backup(&job, 1_700_000_000).unwrap();
        for n in 0..(MAX_CATALOG_REPORT_ROWS + 5) {
            fs::create_dir_all(
                job.snapshots_dir()
                    .join(format!(".partial-20231114-{n:06}")),
            )
            .unwrap();
        }
        let lines = partial_report_lines(&job);
        // Listing itself caps at MAX_PARTIAL_SNAPSHOTS and says
        // so; rows are bounded with the truncation named.
        assert!(
            lines[0].contains(&format!("{MAX_PARTIAL_SNAPSHOTS} partial")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("partial list truncated")),
            "{lines:?}"
        );
        assert!(
            lines.len() <= MAX_CATALOG_REPORT_ROWS + 4,
            "{}",
            lines.len()
        );
    }
    #[test]
    fn bounded_catalog_entries_scan_cap_counts_every_entry() {
        let entries = |raw: &[Option<&str>]| {
            raw.iter()
                .map(|n| n.map(|n| (n.to_string(), PathBuf::from(n))))
                .collect::<Vec<_>>()
                .into_iter()
        };
        let scan = |raw: &[Option<&str>], cap: usize| {
            let (kept, unreadable, truncated) = bounded_catalog_entries(entries(raw), cap);
            (
                kept.into_iter().map(|(name, _)| name).collect::<Vec<_>>(),
                unreadable,
                truncated,
            )
        };
        // Below the cap: every readable entry is kept in OS
        // order for classification (dot entries and junk
        // included), unreadable entries are counted rather
        // than silently skipped, and completeness is proven.
        assert_eq!(
            scan(
                &[
                    Some(".hidden"),
                    None,
                    Some("20231114-221320"),
                    Some(".partial-a"),
                    Some("junk"),
                ],
                100,
            ),
            (
                vec![
                    ".hidden".to_string(),
                    "20231114-221320".to_string(),
                    ".partial-a".to_string(),
                    "junk".to_string(),
                ],
                1,
                false,
            )
        );
        // Exactly at the cap: every entry is examined, but
        // the scan never pulls past the cap (the
        // list_snapshots / partial-scan semantics), so it
        // cannot prove the directory ends there and
        // reports truncated -- previously it pulled one
        // entry past the cap to prove truncation.
        assert_eq!(
            scan(&[Some(".hidden"), None, Some(".partial-a")], 3),
            (
                vec![".hidden".to_string(), ".partial-a".to_string()],
                1,
                true,
            )
        );
        // Over the cap: entries past it are never examined.
        // Dot/junk/unreadable entries consume scan budget
        // exactly like snapshots and partials do, so an
        // unreadable entry can no longer hide work (or a
        // partial behind it) from the cap accounting.
        assert_eq!(
            scan(
                &[Some(".hidden"), None, Some("junk"), Some(".partial-a")],
                3,
            ),
            (vec![".hidden".to_string(), "junk".to_string()], 1, true,)
        );
        // The iterator is not pulled past the cap at all:
        // scan work is bounded even when every entry is
        // unreadable (the old flatten() walk skipped those
        // uncounted and unbounded).
        let pulls = std::cell::Cell::new(0usize);
        let endless = (0..).map(|_| {
            pulls.set(pulls.get() + 1);
            None::<(String, PathBuf)>
        });
        let (kept, unreadable, truncated) = bounded_catalog_entries(endless, 5);
        assert_eq!(pulls.get(), 5);
        assert!(kept.is_empty());
        assert_eq!(unreadable, 5);
        assert!(truncated);
        // Production cap matches the other catalog scans.
        assert_eq!(MAX_CATALOG_SCAN_ENTRIES, 100_000);
        assert_eq!(MAX_CATALOG_SCAN_ENTRIES, crate::MAX_SNAPSHOT_SCAN_ENTRIES);
        assert_eq!(MAX_CATALOG_SCAN_ENTRIES, MAX_PARTIAL_SCAN_ENTRIES);
    }

    #[test]
    fn catalog_below_cap_is_exact_and_unreadable_or_truncated_is_unsound() {
        let (_dir, job, _src) = fixture("catalog-exact");
        run_backup(&job, 1_700_000_000).unwrap();
        fs::create_dir_all(job.snapshots_dir().join(".hidden")).unwrap();
        fs::write(job.snapshots_dir().join("junk.txt"), "x").unwrap();
        let report = catalog_consistency(&job);
        assert!(!report.truncated, "{report:?}");
        assert_eq!(report.unreadable_entries, 0);
        // Dot/junk entries are examined and classified, not
        // skipped: the dot directory is unparseable, the
        // junk file is not a directory.
        assert_eq!(report.unparseable, vec![".hidden".to_string()]);
        assert_eq!(report.not_directories, vec!["junk.txt".to_string()]);
        assert!(!report.is_sound());
        assert!(
            report.summary().contains("0 unreadable"),
            "{}",
            report.summary()
        );

        // Unreadable entries, truncation, and a scan error
        // each make the catalog unsound and are named in
        // the report lines (the CLI --catalog-check exit
        // code keys off is_sound(), so each exits 1).
        let mut report = catalog_consistency(&job);
        report.unparseable.clear();
        report.not_directories.clear();
        report.unreadable_entries = 2;
        assert!(!report.is_sound());
        let lines = catalog_report_lines_for(&job, &report);
        assert!(
            lines.iter().any(|l| l.contains("2 unreadable entr(ies)")),
            "{lines:?}"
        );
        report.unreadable_entries = 0;
        report.truncated = true;
        assert!(!report.is_sound());
        let lines = catalog_report_lines_for(&job, &report);
        assert!(
            lines.iter().any(|l| {
                l.contains("catalog scan truncated")
                    && l.contains("lower bound")
                    && l.contains("discard re-runs alone may never reach")
            }),
            "{lines:?}"
        );
        report.truncated = false;
        report.scan_error = Some("snapshots folder unreadable: test".into());
        assert!(!report.is_sound());
        let lines = catalog_report_lines_for(&job, &report);
        assert!(lines.iter().any(|l| l.contains("scan error:")), "{lines:?}");
    }

    #[test]
    fn partial_report_lines_for_is_the_single_scan_it_judged() {
        let (_dir, job, _src) = fixture("partial-single-scan");
        run_backup(&job, 1_700_000_000).unwrap();
        // Empty catalog: lines from the scan equal the
        // rescanning convenience wrapper, and the scan
        // carries the exit-0 decision data (none found,
        // not truncated).
        let scan = scan_partial_snapshots(&job);
        assert!(scan.partials.is_empty() && !scan.truncated());
        assert_eq!(
            partial_report_lines_for(&job, &scan),
            partial_report_lines(&job)
        );
        // A partial appearing after the scan does not leak
        // into that scan's report or decision: report and
        // exit code judge the same pass, never a second
        // scan that could disagree.
        let partial = job.snapshots_dir().join(".partial-20231114-221320");
        fs::create_dir_all(&partial).unwrap();
        let lines = partial_report_lines_for(&job, &scan);
        assert!(lines[0].contains("0 partial"), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l == "no interrupted backup or bundle-import partials"),
            "{lines:?}"
        );
        // The reverse: a scan that found the partial keeps
        // reporting (and exiting 1 on) it after it vanishes,
        // while a fresh scan sees the empty catalog.
        let scan = scan_partial_snapshots(&job);
        assert_eq!(scan.partials.len(), 1);
        assert_eq!(
            partial_report_lines_for(&job, &scan),
            partial_report_lines(&job)
        );
        fs::remove_dir_all(&partial).unwrap();
        let lines = partial_report_lines_for(&job, &scan);
        assert!(lines[0].contains("1 partial"), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains(".partial-20231114-221320")),
            "{lines:?}"
        );
        assert!(partial_report_lines(&job)[0].contains("0 partial"));
        // The bounded wrapper is the same single scan,
        // truncation flag included.
        let (partials, truncated) = list_partial_snapshots_bounded(&job);
        assert!(partials.is_empty() && !truncated);
    }

    #[test]
    fn partial_report_lines_for_truncation_wording_is_exact() {
        let (_dir, job, _src) = fixture("partial-truncation-lines");
        // Scan-cap truncation with nothing found: exact
        // cap wording, no clean-catalog claim, and the
        // scan still counts truncated (the CLI exits 1).
        let scan = PartialScan {
            partials: Vec::new(),
            truncation: Some(PartialTruncation::ScanCap),
        };
        assert!(scan.truncated());
        assert_eq!(
            partial_report_lines_for(&job, &scan),
            vec![
                format!(
                    "job {}: 0 partial snapshot(s) found under {}",
                    job.id,
                    job.snapshots_dir().display()
                ),
                format!(
                    "partial list truncated after examining {MAX_PARTIAL_SCAN_ENTRIES} snapshots/ entries; partials past the cap, if any, are not listed -- clear the over-cap catalog (see --catalog-check); discard re-runs alone may never reach a partial behind over-cap junk"
                ),
                "no partials found within the scanned entries; the scan did not prove the rest of the directory holds none"
                    .to_string(),
            ]
        );
        assert_eq!(MAX_PARTIAL_SCAN_ENTRIES, 100_000);
        // Kept-cap truncation names the kept bound, not
        // the examined-entries cap.
        let scan = PartialScan {
            partials: vec![PartialSnapshot {
                name: ".partial-20231114-221320".into(),
                snapshot_id: "20231114-221320".into(),
                kind: PartialKind::Backup,
                dir: job.snapshots_dir().join(".partial-20231114-221320"),
                has_manifest: false,
                is_real_dir: true,
                modified_unix: None,
                checkpoint_files: None,
            }],
            truncation: Some(PartialTruncation::KeptCap),
        };
        assert!(scan.truncated());
        let lines = partial_report_lines_for(&job, &scan);
        assert_eq!(
            lines[1],
            format!("partial list truncated at {MAX_PARTIAL_SNAPSHOTS}; more partials exist")
        );
        assert!(lines[0].contains("1 partial"), "{lines:?}");
    }

    #[test]
    fn discard_revalidation_refuses_anything_not_the_scanned_directory() {
        let (_dir, job, _src) = fixture("discard-revalidate");
        run_backup(&job, 1_700_000_000).unwrap();
        let partial = job.snapshots_dir().join(".partial-20231114-221320");
        fs::create_dir_all(&partial).unwrap();
        let snapshots_identity = real_dir_identity(&job.snapshots_dir()).unwrap();
        let (scanned, truncation) = list_partial_snapshots_inner(&job, false);
        assert!(truncation.is_none());
        let (snapshot, identity) = &scanned[0];
        assert_eq!(snapshot.name, ".partial-20231114-221320");
        let identity = identity.expect("real partial carries an identity");
        // Unchanged: re-verifies, so discard proceeds.
        assert!(revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial,
            Some(identity),
        ));
        // No scanned identity, or an unreadable mtime at
        // scan time: not re-verified, never deleted.
        assert!(!revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial,
            None,
        ));
        assert!(!revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial,
            Some(DirIdentity {
                modified: None,
                ..identity
            }),
        ));
        // A directory whose mtime moved since the scan
        // (entries added/removed, or a swapped-in
        // directory) is not the one the scan judged.
        assert!(!revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial,
            Some(DirIdentity {
                modified: Some(UNIX_EPOCH),
                ..identity
            }),
        ));
        // snapshots/ itself swapped since the scan (a
        // different file identity; its mtime alone is not
        // compared, since deleting sibling partials moves
        // it): the partial under it is not re-verified
        // either. Std exposes no file identity off unix,
        // so there this half is the real-dir re-check
        // exercised by the symlink case below.
        #[cfg(unix)]
        {
            assert!(!revalidate_discard_target(
                &job.snapshots_dir(),
                DirIdentity {
                    file: (
                        snapshots_identity.file.0,
                        snapshots_identity.file.1.wrapping_add(1),
                    ),
                    ..snapshots_identity
                },
                &partial,
                Some(identity),
            ));
            assert!(!revalidate_discard_target(
                &job.snapshots_dir(),
                snapshots_identity,
                &partial,
                Some(DirIdentity {
                    file: (identity.file.0, identity.file.1.wrapping_add(1)),
                    ..identity
                }),
            ));
        }
        // The partial replaced by a symlink or removed
        // outright after the scan: refused, target (if
        // any) untouched.
        fs::remove_dir_all(&partial).unwrap();
        assert!(!revalidate_discard_target(
            &job.snapshots_dir(),
            snapshots_identity,
            &partial,
            Some(identity),
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(job.snapshots_dir(), &partial).unwrap();
            assert!(!revalidate_discard_target(
                &job.snapshots_dir(),
                snapshots_identity,
                &partial,
                Some(identity),
            ));
            fs::remove_file(&partial).unwrap();
        }
        // End to end, an unchanged partial still discards
        // through the revalidation gate.
        fs::create_dir_all(&partial).unwrap();
        let report = discard_partial_snapshots(&job, 1_700_100_000, 0).unwrap();
        assert_eq!(
            report.discarded,
            vec![".partial-20231114-221320".to_string()]
        );
        assert!(!partial.exists());
    }
}
