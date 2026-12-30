//! Per-window watch session: the app-facing wiring layer that
//! turns a platform watcher (or the polling fallback) plus a
//! [`Coalescer`] into semantic [`Change`] batches on a UI tick.
//!
//! One session per Explorer window. The app tells it which
//! folders are open ([`WatchSession::set_open_folders`]) and
//! which index roots to watch recursively
//! ([`WatchSession::set_index_roots`]) — both cheap to call
//! every tick, no-ops when unchanged — calls
//! [`WatchSession::tick`] from its UI loop with a monotonic
//! millisecond clock, and applies any returned batch through
//! [`crate::watch_coalesce::plan_refresh`]. Everything
//! platform-shaped is contained here:
//!
//! - Native watching where the platform has it: inotify on
//!   Linux, ReadDirectoryChangesW on Windows, FSEvents on
//!   macOS (see [`crate::watch::native_backend`] for the honest
//!   verification state of each). Open folders are watched
//!   non-recursively (what a listing shows); index roots are
//!   watched recursively so deep changes schedule index work
//!   without waiting for a crawl.
//! - Bounded polling snapshots ([`crate::watch_snapshot`])
//!   where there is no native backend, when the caller forces
//!   polling, and whenever native watching fails at runtime.
//!   Snapshot collection runs on a background worker thread
//!   ([`crate::watch_snapshot::SnapshotWorker`]) so a poll
//!   cycle over huge folders — and recursive index-root
//!   baselines in particular — never blocks the UI tick; the
//!   tick only drains finished results and diffs them. A
//!   synchronous mode remains for deterministic tests and as
//!   the fallback if the worker thread cannot spawn.
//! - Degrading native -> polling queues a `FullRescan` per open
//!   folder and index root: events may have been missed around
//!   the failure, and a fresh baseline snapshot taken after the
//!   fact would absorb those changes invisibly. Rescan is the
//!   correct answer. An index root that individually cannot be
//!   watched natively (Linux recursive directory cap aside,
//!   which keeps partial native coverage plus periodic
//!   rescans) falls back to recursive polling for that root
//!   only; open folders stay native.
//! - A polling snapshot that truncates (folder larger than the
//!   cap) or whose root vanishes escalates to `FullRescan`
//!   instead of diffing a partial view into phantom deletions.
//!   Truncation rescans are cooldown-limited so a permanently
//!   huge folder reloads periodically, not every poll cycle.
//! - An asynchronously collected first baseline queues one
//!   `FullRescan` when it lands: the walk raced the listing
//!   load, so a change in that window might be in the baseline
//!   but not the listing (or vice versa), and one reload is
//!   cheaper than a silently stale folder. Synchronous
//!   baselines are taken before enumeration and need no such
//!   guard; their races are caught by the next poll diff.
//!
//! The mode and the reason for any fallback are exposed, never
//! hidden: a session that silently stopped watching would leave
//! stale listings with no signal. No telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::watch::{native_backend, WatchBackend, WatchKind, Watcher};
use crate::watch_coalesce::{
    diff_snapshots, Change, CoalesceStats, Coalescer, RawEvent, SnapshotEntry, DEFAULT_DEBOUNCE_MS,
    DEFAULT_MAX_DELAY_MS,
};
use crate::watch_snapshot::{
    collect_snapshot, CollectedSnapshot, SnapshotJob, SnapshotOptions, SnapshotWorker,
};

/// Default interval between polling snapshot cycles for open
/// folders. Long enough that a depth-1 walk per open folder is
/// background noise, short enough that an external save shows
/// up promptly.
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1_500;
/// Default interval between recursive polling cycles for index
/// roots that are not natively watched. Recursive walks are
/// far more expensive than listing snapshots, and the index
/// layer throttles its own refresh work anyway.
pub const DEFAULT_INDEX_POLL_INTERVAL_MS: u64 = 15_000;
/// Minimum gap between truncation-driven rescans of one root.
pub const DEFAULT_TRUNCATION_RESCAN_COOLDOWN_MS: u64 = 30_000;
/// Minimum gap between truncation-driven rescans of an index
/// root. Far longer than the folder cooldown: an index rescan
/// is a full re-crawl, and a permanently over-cap root (a home
/// directory past the Linux recursive-watch cap) must not
/// schedule one every minute forever.
pub const DEFAULT_INDEX_TRUNCATION_RESCAN_COOLDOWN_MS: u64 = 600_000;
/// Bound on queued human-readable notices (fallback reasons,
/// root errors) awaiting the app's status line.
pub const MAX_WATCH_NOTICES: usize = 16;
/// Cap on recursive index roots watched at once. Roots nested
/// under another root are dropped (the ancestor's watch covers
/// them) before this cap applies.
pub const DEFAULT_MAX_INDEX_ROOTS: usize = 16;
/// Depth cap for recursive index-root polling snapshots.
pub const DEFAULT_INDEX_WATCH_DEPTH: usize = 32;

// Snapshot job tags (worker coalescing key alongside the root).
const TAG_BASELINE: u64 = 1;
const TAG_POLL: u64 = 2;
const TAG_INDEX_BASELINE: u64 = 3;
const TAG_INDEX_POLL: u64 = 4;

/// How this session is actually obtaining changes for open
/// folders. Index roots follow the same mode, with per-root
/// polling fallback when a root cannot be watched natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMode {
    /// Native platform watcher (inotify /
    /// ReadDirectoryChangesW / FSEvents).
    Native,
    /// Bounded polling snapshots (no native backend, forced,
    /// or native watching failed and the session degraded).
    Polling,
    /// Watching turned off by the caller; listings refresh only
    /// on explicit reload, exactly as before this wiring.
    Disabled,
}

impl WatchMode {
    pub fn label(self) -> &'static str {
        match self {
            WatchMode::Native => "native",
            WatchMode::Polling => "polling",
            WatchMode::Disabled => "disabled",
        }
    }
}

/// Session tuning. Zero values are clamped, never panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSessionOptions {
    pub debounce_ms: u64,
    pub max_delay_ms: u64,
    pub poll_interval_ms: u64,
    pub snapshot: SnapshotOptions,
    pub truncation_rescan_cooldown_ms: u64,
    pub enabled: bool,
    /// Force polling even where a native watcher exists
    /// (testing, diagnostics, filesystems where the native
    /// stream lies).
    pub force_polling: bool,
    /// Collect polling snapshots on the background worker
    /// thread instead of the UI tick. Disable only for
    /// deterministic tests; if the worker cannot spawn the
    /// session falls back to synchronous collection and says so.
    pub background_snapshots: bool,
    /// Interval between recursive polling cycles for index
    /// roots without native coverage.
    pub index_poll_interval_ms: u64,
    /// Snapshot shape for recursive index-root polling.
    pub index_snapshot: SnapshotOptions,
    /// Cap on recursive index roots (see
    /// [`DEFAULT_MAX_INDEX_ROOTS`]).
    pub max_index_roots: usize,
    /// Cooldown between truncation-driven index-root rescans
    /// (see [`DEFAULT_INDEX_TRUNCATION_RESCAN_COOLDOWN_MS`]).
    pub index_truncation_rescan_cooldown_ms: u64,
}

impl Default for WatchSessionOptions {
    fn default() -> Self {
        Self {
            debounce_ms: DEFAULT_DEBOUNCE_MS,
            max_delay_ms: DEFAULT_MAX_DELAY_MS,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            snapshot: SnapshotOptions::listing(),
            truncation_rescan_cooldown_ms: DEFAULT_TRUNCATION_RESCAN_COOLDOWN_MS,
            enabled: true,
            force_polling: false,
            background_snapshots: true,
            index_poll_interval_ms: DEFAULT_INDEX_POLL_INTERVAL_MS,
            index_snapshot: SnapshotOptions {
                max_entries: crate::watch_snapshot::DEFAULT_MAX_SNAPSHOT_ENTRIES,
                max_depth: DEFAULT_INDEX_WATCH_DEPTH,
                include_root: true,
                exclusions: Vec::new(),
            },
            max_index_roots: DEFAULT_MAX_INDEX_ROOTS,
            index_truncation_rescan_cooldown_ms: DEFAULT_INDEX_TRUNCATION_RESCAN_COOLDOWN_MS,
        }
    }
}

/// Counters for honest status/diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchSessionStats {
    pub native_events: u64,
    pub poll_cycles: u64,
    pub index_poll_cycles: u64,
    pub snapshots_collected: u64,
    pub snapshot_error_count: u64,
    pub truncated_snapshots: u64,
    /// Excluded entries pruned by the snapshot collector before
    /// stat/diff (index exclusions; see watch_snapshot).
    pub pruned_excluded_entries: u64,
    pub root_errors: u64,
    pub watch_failures: u64,
    pub mode_fallbacks: u64,
    pub batches_emitted: u64,
    pub changes_emitted: u64,
    /// Snapshot jobs submitted to the background worker (0 in
    /// synchronous mode).
    pub snapshot_jobs_submitted: u64,
    pub snapshot_jobs_completed: u64,
    pub coalesce: CoalesceStats,
}

/// Merge two change batches into one sorted, deduplicated batch
/// where a `FullRescan` swallows detail under its root (the
/// consumer rescans wholesale; applying deltas first would be
/// wasted and could resurrect vanished selection). Only the
/// shallowest rescan roots survive.
pub fn merge_changes(a: Vec<Change>, b: Vec<Change>) -> Vec<Change> {
    let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
    for change in a.iter().chain(b.iter()) {
        if let Change::FullRescan { root } = change {
            if roots.iter().any(|r| root.starts_with(r)) {
                continue;
            }
            roots.retain(|r| !r.starts_with(root));
            roots.insert(root.clone());
        }
    }
    let mut out: Vec<Change> = Vec::new();
    for root in &roots {
        out.push(Change::FullRescan { root: root.clone() });
    }
    for change in a.into_iter().chain(b) {
        if matches!(change, Change::FullRescan { .. }) {
            continue;
        }
        let swallowed = match &change {
            Change::Renamed { from, to, .. } => roots
                .iter()
                .any(|r| from.starts_with(r) || to.starts_with(r)),
            other => roots.iter().any(|r| other.path().starts_with(r)),
        };
        if !swallowed {
            out.push(change);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What one submitted snapshot job is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    /// First baseline for a newly opened folder.
    Baseline { async_collected: bool },
    /// Polling cycle snapshot for an open folder.
    Poll,
    /// First baseline for a polling index root.
    IndexBaseline,
    /// Recursive polling cycle snapshot for an index root.
    IndexPoll,
}

impl JobKind {
    fn tag(self) -> u64 {
        match self {
            JobKind::Baseline { .. } => TAG_BASELINE,
            JobKind::Poll => TAG_POLL,
            JobKind::IndexBaseline => TAG_INDEX_BASELINE,
            JobKind::IndexPoll => TAG_INDEX_POLL,
        }
    }
    fn is_index(self) -> bool {
        matches!(self, JobKind::IndexBaseline | JobKind::IndexPoll)
    }
}

#[derive(Debug, Clone)]
struct PendingJob {
    root: PathBuf,
    kind: JobKind,
}

/// One Explorer window's watch state. See the module docs.
pub struct WatchSession {
    options: WatchSessionOptions,
    mode: WatchMode,
    /// Why polling is in use when a native backend was expected
    /// (or why watching is disabled). `None` in native mode and
    /// in expected polling, where [`native_backend`] already
    /// explains it.
    fallback_reason: Option<String>,
    coalescer: Coalescer,
    watcher: Option<Watcher>,
    /// Open folders currently tracked (tabs + panes, deduped).
    open_folders: BTreeSet<PathBuf>,
    /// Native watch tokens by open folder.
    watches: BTreeMap<PathBuf, u32>,
    /// Polling baselines by open folder.
    baselines: BTreeMap<PathBuf, Vec<SnapshotEntry>>,
    partial_baselines: BTreeSet<PathBuf>,
    root_error_folders: BTreeSet<PathBuf>,
    /// Recursive index roots currently tracked (nested roots
    /// dropped, capped).
    index_roots: BTreeSet<PathBuf>,
    /// Native recursive watch tokens by index root.
    index_watches: BTreeMap<PathBuf, u32>,
    /// Index roots on recursive polling (polling mode: all;
    /// native mode: only roots that could not be watched).
    index_polling_roots: BTreeSet<PathBuf>,
    /// Index roots whose native coverage is partial (Linux
    /// directory cap / skipped subdirs): periodic rescans.
    index_truncated_roots: BTreeSet<PathBuf>,
    /// Paths excluded from index watching (the index's own
    /// exclusion list plus its database file, whose saves must
    /// not self-trigger refreshes). Events under an exclusion
    /// are dropped unless they also touch an open folder.
    index_exclusions: BTreeSet<PathBuf>,
    index_baselines: BTreeMap<PathBuf, Vec<SnapshotEntry>>,
    index_partial_baselines: BTreeSet<PathBuf>,
    index_root_error_roots: BTreeSet<PathBuf>,
    /// Background snapshot worker, spawned lazily on first use.
    worker: Option<SnapshotWorker>,
    /// Worker spawn failed once; collect synchronously and do
    /// not retry (or re-notice) every cycle.
    worker_failed: bool,
    next_job_id: u64,
    pending_jobs: BTreeMap<u64, PendingJob>,
    /// (root, is_index) with a snapshot job outstanding, so a
    /// slow walk never queues a second cycle behind itself.
    snapshot_in_flight: BTreeSet<(PathBuf, bool)>,
    /// Polling/degradation changes awaiting the debounce window.
    pending: Vec<Change>,
    pending_since_ms: Option<u64>,
    last_poll_ms: Option<u64>,
    last_index_poll_ms: Option<u64>,
    /// Entries seen in the current/last folder poll cycle,
    /// driving adaptive poll backoff for huge folders.
    last_poll_entries: usize,
    cycle_entries: usize,
    cycle_remaining: usize,
    /// Last native watch-retry instant for folders/roots that
    /// could not be watched yet (missing at open).
    last_watch_retry_ms: Option<u64>,
    last_truncation_rescan_ms: BTreeMap<PathBuf, u64>,
    index_last_truncation_rescan_ms: BTreeMap<PathBuf, u64>,
    notices: Vec<String>,
    stats: WatchSessionStats,
    /// Most recent caller clock, for `flush` bookkeeping.
    last_tick_ms: u64,
}

impl WatchSession {
    /// Session with default options: native where available,
    /// polling where not, degrading honestly on runtime failure.
    pub fn new() -> Self {
        Self::with_options(WatchSessionOptions::default())
    }

    pub fn with_options(options: WatchSessionOptions) -> Self {
        let (enabled, force_polling) = (options.enabled, options.force_polling);
        let coalescer = Coalescer::new(options.debounce_ms, options.max_delay_ms);
        let mut session = Self {
            options,
            mode: WatchMode::Polling,
            fallback_reason: None,
            coalescer,
            watcher: None,
            open_folders: BTreeSet::new(),
            watches: BTreeMap::new(),
            baselines: BTreeMap::new(),
            partial_baselines: BTreeSet::new(),
            root_error_folders: BTreeSet::new(),
            index_roots: BTreeSet::new(),
            index_watches: BTreeMap::new(),
            index_polling_roots: BTreeSet::new(),
            index_truncated_roots: BTreeSet::new(),
            index_exclusions: BTreeSet::new(),
            index_baselines: BTreeMap::new(),
            index_partial_baselines: BTreeSet::new(),
            index_root_error_roots: BTreeSet::new(),
            worker: None,
            worker_failed: false,
            next_job_id: 1,
            pending_jobs: BTreeMap::new(),
            snapshot_in_flight: BTreeSet::new(),
            pending: Vec::new(),
            pending_since_ms: None,
            last_poll_ms: None,
            last_index_poll_ms: None,
            last_poll_entries: 0,
            cycle_entries: 0,
            cycle_remaining: 0,
            last_watch_retry_ms: None,
            last_truncation_rescan_ms: BTreeMap::new(),
            index_last_truncation_rescan_ms: BTreeMap::new(),
            notices: Vec::new(),
            stats: WatchSessionStats::default(),
            last_tick_ms: 0,
        };
        if !enabled {
            session.mode = WatchMode::Disabled;
            session.fallback_reason = Some("folder watching disabled".to_string());
            return session;
        }
        if force_polling {
            session.fallback_reason = Some("polling forced by caller".to_string());
            return session;
        }
        match native_backend() {
            WatchBackend::PollingFallback { .. } => {
                // Expected on this platform; native_backend()
                // carries the explanation, no notice noise.
            }
            _ => match Watcher::new() {
                Ok(watcher) => {
                    session.watcher = Some(watcher);
                    session.mode = WatchMode::Native;
                }
                Err(e) => {
                    session.stats.watch_failures += 1;
                    session.stats.mode_fallbacks += 1;
                    session.fallback_reason =
                        Some(format!("native watcher unavailable ({e}); polling instead"));
                    session.push_notice(
                        "Folder watching fell back to polling: native watcher unavailable."
                            .to_string(),
                    );
                }
            },
        }
        session
    }

    /// Polling-only session (tests, forced fallback). The reason
    /// is recorded verbatim for diagnostics.
    pub fn polling_only(options: WatchSessionOptions, reason: impl Into<String>) -> Self {
        let mut options = options;
        options.force_polling = true;
        let mut session = Self::with_options(options);
        if session.mode == WatchMode::Polling {
            session.fallback_reason = Some(reason.into());
        }
        session
    }

    pub fn mode(&self) -> WatchMode {
        self.mode
    }

    pub fn backend(&self) -> WatchBackend {
        native_backend()
    }

    pub fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }

    pub fn open_folders(&self) -> Vec<PathBuf> {
        self.open_folders.iter().cloned().collect()
    }

    pub fn index_roots(&self) -> Vec<PathBuf> {
        self.index_roots.iter().cloned().collect()
    }

    /// Set paths excluded from index watching. Cheap no-op
    /// when unchanged; call alongside `set_index_roots`.
    pub fn set_index_exclusions(&mut self, exclusions: &[PathBuf]) -> bool {
        let wanted: BTreeSet<PathBuf> = exclusions.iter().cloned().collect();
        if wanted == self.index_exclusions {
            return false;
        }
        self.index_exclusions = wanted;
        true
    }

    fn is_index_excluded(&self, path: &Path) -> bool {
        self.index_exclusions
            .iter()
            .any(|excluded| path.starts_with(excluded))
    }

    /// Index roots with native recursive coverage.
    pub fn native_index_roots(&self) -> usize {
        self.index_watches.len()
    }

    /// Index roots on recursive polling snapshots.
    pub fn polling_index_roots(&self) -> usize {
        self.index_polling_roots.len()
    }

    /// Snapshot jobs currently outstanding on the background
    /// worker (0 in synchronous mode).
    pub fn snapshot_jobs_in_flight(&self) -> usize {
        self.pending_jobs.len()
    }

    pub fn stats(&self) -> WatchSessionStats {
        let mut stats = self.stats;
        stats.coalesce = self.coalescer.stats();
        stats
    }

    /// One-line honest status, e.g. for a diagnostics surface:
    /// names the mechanism actually in use, never implying a
    /// native watcher on a polling platform.
    pub fn status_label(&self) -> String {
        let n = self.open_folders.len();
        let folders = if n == 1 { "folder" } else { "folders" };
        let index = if self.index_roots.is_empty() {
            String::new()
        } else {
            let m = self.index_roots.len();
            let roots = if m == 1 { "index root" } else { "index roots" };
            if self.index_polling_roots.is_empty() {
                format!(" + {m} {roots} (recursive)")
            } else if self.index_watches.is_empty() {
                format!(" + {m} {roots} (recursive polling)")
            } else {
                format!(
                    " + {m} {roots} ({} recursive, {} polling)",
                    self.index_watches.len(),
                    self.index_polling_roots.len()
                )
            }
        };
        match self.mode {
            WatchMode::Native => format!(
                "Watching {n} {folders} ({}){index}",
                native_backend().label()
            ),
            WatchMode::Polling => match &self.fallback_reason {
                Some(reason) => format!("Watching {n} {folders} (polling: {reason}){index}"),
                None => format!(
                    "Watching {n} {folders} (polling; {}){index}",
                    native_backend().describe()
                ),
            },
            WatchMode::Disabled => "Folder watching disabled".to_string(),
        }
    }

    /// Drain queued notices (fallback/root-error explanations
    /// for the status line). Bounded; oldest drop first.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }

    fn push_notice(&mut self, notice: String) {
        push_notice_bounded(&mut self.notices, notice);
    }

    /// Tell the session which folders are open now (all tabs and
    /// panes). Returns true when the set changed. Cheap no-op
    /// when unchanged, so the app may call it every UI tick and
    /// before every listing load (watch-before-enumerate closes
    /// the race where a change lands during the load itself).
    ///
    /// Newly opened folders are baselined immediately in polling
    /// mode — on the background worker by default, with one
    /// guard rescan when the baseline lands (see module docs);
    /// deferring the baseline to the first poll cycle would
    /// absorb changes made in the first interval invisibly.
    pub fn set_open_folders(&mut self, folders: &[PathBuf], now_ms: u64) -> bool {
        self.last_tick_ms = now_ms;
        let wanted: BTreeSet<PathBuf> = folders.iter().cloned().collect();
        if wanted == self.open_folders {
            return false;
        }
        let removed: Vec<PathBuf> = self.open_folders.difference(&wanted).cloned().collect();
        let added: Vec<PathBuf> = wanted.difference(&self.open_folders).cloned().collect();
        self.open_folders = wanted;

        for folder in &removed {
            if let Some(token) = self.watches.remove(folder) {
                if let Some(watcher) = &mut self.watcher {
                    watcher.unwatch(token);
                }
            }
            self.baselines.remove(folder);
            self.partial_baselines.remove(folder);
            self.root_error_folders.remove(folder);
            self.last_truncation_rescan_ms.remove(folder);
            self.cancel_jobs(folder, false);
            // Queued detail for a closed folder is moot; the
            // coalescer's share is left to plan as a no-op for
            // folders (it may still matter to the index).
            self.pending.retain(|c| !change_under(c, folder));
        }
        if self.pending.is_empty() {
            self.pending_since_ms = None;
        }

        match self.mode {
            WatchMode::Disabled => {}
            WatchMode::Native => {
                for folder in &added {
                    let result = match &mut self.watcher {
                        Some(watcher) => watcher.watch(folder.clone()),
                        None => Err(crate::watch::WatchError::Unsupported),
                    };
                    match result {
                        Ok(token) => {
                            self.watches.insert(folder.clone(), token);
                        }
                        Err(e) => {
                            self.stats.watch_failures += 1;
                            if folder.exists() {
                                // An existing folder we cannot
                                // watch (descriptor limits, exotic
                                // filesystem) silently going stale
                                // is worse than polling
                                // everything: degrade the whole
                                // session, rescan to cover the gap.
                                self.degrade_to_polling(
                                    format!(
                                        "could not watch {} ({e}); polling instead",
                                        folder.display()
                                    ),
                                    now_ms,
                                );
                                break;
                            }
                            // Missing folder: the listing load
                            // already surfaces the error. Leave
                            // it unwatched; tick retries so a
                            // folder created later gets watched
                            // (and rescanned) without degrading
                            // every other folder to polling.
                        }
                    }
                }
            }
            WatchMode::Polling => {
                for folder in &added {
                    self.request_snapshot(
                        folder.clone(),
                        JobKind::Baseline {
                            async_collected: false,
                        },
                        now_ms,
                    );
                }
            }
        }
        true
    }

    /// Tell the session which index roots to watch recursively.
    /// Returns true when the effective set changed. Roots nested
    /// under another root are dropped (covered by the ancestor)
    /// and the set is capped at `max_index_roots`; both are
    /// deterministic (sorted order). Cheap no-op when unchanged.
    ///
    /// Native mode watches each root recursively; a root that
    /// cannot be watched (but exists) falls back to recursive
    /// polling for that root only, with a notice. A missing root
    /// is retried on tick and rescanned when it appears.
    /// Polling mode recursive-polls every root on the background
    /// worker at the slower index interval.
    pub fn set_index_roots(&mut self, roots: &[PathBuf], now_ms: u64) -> bool {
        self.last_tick_ms = now_ms;
        let mut sorted: Vec<PathBuf> = roots.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut wanted: BTreeSet<PathBuf> = BTreeSet::new();
        for root in sorted {
            // Sorted order: kept roots are pairwise disjoint
            // and every kept root sorts before `root`, so only
            // the last kept root can be its ancestor (an
            // earlier disjoint root's subtree sorts entirely
            // before the last kept root). Checking all kept
            // roots per input root was quadratic on a large
            // root list.
            if wanted.last().is_some_and(|kept| root.starts_with(kept)) {
                continue; // covered by an ancestor root
            }
            wanted.insert(root);
        }
        let cap = self.options.max_index_roots.max(1);
        let over_cap = wanted.len() > cap;
        if over_cap {
            wanted = wanted.into_iter().take(cap).collect();
        }
        if wanted == self.index_roots {
            return false;
        }
        if over_cap {
            self.push_notice(format!(
                "Index watching capped at {cap} roots; extra roots are not watched."
            ));
        }
        let removed: Vec<PathBuf> = self.index_roots.difference(&wanted).cloned().collect();
        let added: Vec<PathBuf> = wanted.difference(&self.index_roots).cloned().collect();
        self.index_roots = wanted;

        for root in &removed {
            if let Some(token) = self.index_watches.remove(root) {
                if let Some(watcher) = &mut self.watcher {
                    watcher.unwatch(token);
                }
            }
            self.index_polling_roots.remove(root);
            self.index_truncated_roots.remove(root);
            self.index_baselines.remove(root);
            self.index_partial_baselines.remove(root);
            self.index_root_error_roots.remove(root);
            self.index_last_truncation_rescan_ms.remove(root);
            self.cancel_jobs(root, true);
        }

        match self.mode {
            WatchMode::Disabled => {}
            WatchMode::Native => {
                for root in &added {
                    self.watch_index_root_native(root, now_ms, false);
                }
            }
            WatchMode::Polling => {
                for root in &added {
                    self.index_polling_roots.insert(root.clone());
                    self.request_snapshot(root.clone(), JobKind::IndexBaseline, now_ms);
                }
            }
        }
        true
    }

    /// Native recursive watch for one index root, with per-root
    /// polling fallback. `is_retry` roots that become watchable
    /// queue a rescan (changes during the unwatched gap are
    /// unknown); first-time roots do not (the index crawl that
    /// defined them is the baseline).
    fn watch_index_root_native(&mut self, root: &Path, now_ms: u64, is_retry: bool) {
        let result = match &mut self.watcher {
            Some(watcher) => watcher.watch_recursive(root.to_path_buf()),
            None => Err(crate::watch::WatchError::Unsupported),
        };
        match result {
            Ok(report) => {
                self.index_watches.insert(root.to_path_buf(), report.token);
                self.index_polling_roots.remove(root);
                if report.truncated || report.skipped_dirs > 0 {
                    self.index_truncated_roots.insert(root.to_path_buf());
                    self.index_last_truncation_rescan_ms
                        .insert(root.to_path_buf(), now_ms);
                    self.push_notice(format!(
                        "Index root {} is only partially watched ({} directories covered{}); \
                         periodic rescans cover the rest.",
                        root.display(),
                        report.dirs_watched,
                        if report.skipped_dirs > 0 {
                            format!(", {} skipped", report.skipped_dirs)
                        } else {
                            String::new()
                        }
                    ));
                } else {
                    self.index_truncated_roots.remove(root);
                }
                if is_retry {
                    self.queue_changes(
                        vec![Change::FullRescan {
                            root: root.to_path_buf(),
                        }],
                        now_ms,
                    );
                }
            }
            Err(e) => {
                self.stats.watch_failures += 1;
                if root.exists() {
                    self.push_notice(format!(
                        "Index root {} cannot be watched natively ({e}); \
                         recursive polling instead.",
                        root.display()
                    ));
                    self.index_polling_roots.insert(root.to_path_buf());
                    self.request_snapshot(root.to_path_buf(), JobKind::IndexBaseline, now_ms);
                    if is_retry {
                        self.queue_changes(
                            vec![Change::FullRescan {
                                root: root.to_path_buf(),
                            }],
                            now_ms,
                        );
                    }
                }
                // Missing root: tick retry watches it when it
                // appears; no polling baseline against a path
                // that does not exist.
            }
        }
    }

    /// UI-tick entry point. Drains finished background
    /// snapshots, polls the native watcher (zero-timeout) or
    /// submits due polling cycles, then drains whatever batch
    /// the debounce window has made ready. Returns `None` when
    /// nothing is ready to apply. Never blocks on a snapshot
    /// walk in background mode.
    pub fn tick(&mut self, now_ms: u64) -> Option<Vec<Change>> {
        self.last_tick_ms = now_ms;
        if self.mode == WatchMode::Disabled {
            return None;
        }
        self.drain_snapshot_results(now_ms);

        match self.mode {
            WatchMode::Disabled => return None,
            WatchMode::Native => {
                self.retry_missing_watches(now_ms);
                self.periodic_truncated_index_rescans(now_ms);
                let events = match &mut self.watcher {
                    Some(watcher) => watcher.poll(Duration::ZERO),
                    None => Err(crate::watch::WatchError::Unsupported),
                };
                match events {
                    Ok(events) => {
                        self.stats.native_events += events.len() as u64;
                        for event in &events {
                            if matches!(event.kind, WatchKind::SelfDeleted | WatchKind::SelfMoved) {
                                // The watched root is gone or
                                // moved; the watch is dead even if
                                // the path is recreated. Drop the
                                // token so retry re-watches the
                                // new inode. (Subdirectory
                                // self-events inside a recursive
                                // tree are filtered by the watcher
                                // itself.)
                                if let Some(token) = self.watches.remove(&event.path) {
                                    if let Some(watcher) = &mut self.watcher {
                                        watcher.unwatch(token);
                                    }
                                }
                                if let Some(token) = self.index_watches.remove(&event.path) {
                                    if let Some(watcher) = &mut self.watcher {
                                        watcher.unwatch(token);
                                    }
                                    self.index_truncated_roots.remove(&event.path);
                                }
                            }
                            // Index exclusions (cache dirs, the
                            // index database file itself) must
                            // not schedule index work; an event
                            // that also touches an open folder
                            // still counts for the listing.
                            if self.is_index_excluded(&event.path)
                                && !self
                                    .open_folders
                                    .iter()
                                    .any(|folder| event.path.starts_with(folder))
                            {
                                continue;
                            }
                            self.coalescer.push(now_ms, RawEvent::from(event));
                        }
                    }
                    Err(e) => {
                        self.stats.watch_failures += 1;
                        self.degrade_to_polling(
                            format!("native watcher failed ({e}); polling instead"),
                            now_ms,
                        );
                    }
                }
            }
            WatchMode::Polling => {
                let due = match self.last_poll_ms {
                    None => true,
                    Some(last) => now_ms.saturating_sub(last) >= self.effective_poll_interval_ms(),
                };
                if due && !self.open_folders.is_empty() && self.cycle_remaining == 0 {
                    self.submit_folder_poll_cycle(now_ms);
                }
            }
        }

        // Recursive polling for index roots without native
        // coverage runs in both modes (all roots in polling
        // mode, per-root fallbacks in native mode).
        if !self.index_polling_roots.is_empty() {
            let due = match self.last_index_poll_ms {
                None => true,
                Some(last) => {
                    now_ms.saturating_sub(last) >= self.options.index_poll_interval_ms.max(1)
                }
            };
            let index_in_flight = self
                .pending_jobs
                .values()
                .any(|job| job.kind == JobKind::IndexPoll);
            if due && !index_in_flight {
                self.submit_index_poll_cycle(now_ms);
            }
        }

        let coalesced = self.coalescer.drain_ready(now_ms);
        let pending_ready = self.pending_since_ms.is_some_and(|since| {
            now_ms.saturating_sub(since) >= self.options.debounce_ms
                || now_ms.saturating_sub(since) >= self.options.max_delay_ms
        });
        let pending = if pending_ready {
            self.pending_since_ms = None;
            merge_changes(std::mem::take(&mut self.pending), Vec::new())
        } else {
            Vec::new()
        };
        match (coalesced, pending.is_empty()) {
            (None, true) => None,
            (Some(changes), true) => Some(self.emit(changes)),
            (None, false) => Some(self.emit(pending)),
            (Some(changes), false) => Some(self.emit(merge_changes(changes, pending))),
        }
    }

    /// Force-drain everything queued (window close, explicit
    /// refresh, tests), including any background snapshot
    /// results already finished. Empty when nothing is pending.
    pub fn flush(&mut self) -> Vec<Change> {
        let now_ms = self.last_tick_ms;
        self.drain_snapshot_results(now_ms);
        let coalesced = self.coalescer.flush();
        self.pending_since_ms = None;
        let pending = merge_changes(std::mem::take(&mut self.pending), Vec::new());
        if coalesced.is_empty() && pending.is_empty() {
            return Vec::new();
        }
        self.emit(merge_changes(coalesced, pending))
    }

    /// Polling interval actually in force for open folders: the
    /// configured base, backed off as the total snapshot size
    /// grows so a huge open folder (tens of thousands of
    /// entries re-stat'ed per cycle) cannot turn polling into a
    /// background CPU load. Native mode never polls folders;
    /// this reports the base there.
    pub fn effective_poll_interval_ms(&self) -> u64 {
        let base = self.options.poll_interval_ms.max(1);
        let factor = match self.last_poll_entries {
            0..=2_000 => 1,
            2_001..=10_000 => 2,
            10_001..=40_000 => 4,
            _ => 8,
        };
        base.saturating_mul(factor).min(30_000).max(base)
    }

    fn emit(&mut self, changes: Vec<Change>) -> Vec<Change> {
        self.stats.batches_emitted += 1;
        self.stats.changes_emitted += changes.len() as u64;
        changes
    }

    fn queue_changes(&mut self, changes: Vec<Change>, now_ms: u64) {
        if changes.is_empty() {
            return;
        }
        if self.pending_since_ms.is_none() {
            self.pending_since_ms = Some(now_ms);
        }
        self.pending.extend(changes);
    }

    /// Forget outstanding snapshot jobs for one root/role; a
    /// result that still arrives is discarded by unknown id.
    fn cancel_jobs(&mut self, root: &Path, is_index: bool) {
        let cancelled_poll = self
            .pending_jobs
            .values()
            .filter(|job| {
                job.root == root && job.kind.is_index() == is_index && job.kind == JobKind::Poll
            })
            .count();
        self.pending_jobs
            .retain(|_, job| !(job.root == root && job.kind.is_index() == is_index));
        self.snapshot_in_flight
            .remove(&(root.to_path_buf(), is_index));
        for _ in 0..cancelled_poll {
            self.note_poll_job_finished(0);
        }
    }

    /// One folder poll job finished (processed, cancelled, or
    /// discarded): advance cycle accounting so a closed folder
    /// can never wedge future poll cycles.
    fn note_poll_job_finished(&mut self, entries: usize) {
        self.cycle_entries += entries;
        self.cycle_remaining = self.cycle_remaining.saturating_sub(1);
        if self.cycle_remaining == 0 {
            self.last_poll_entries = self.cycle_entries;
            self.cycle_entries = 0;
        }
    }

    /// Submit one snapshot collection, background or
    /// synchronous. Returns false when a job for the same
    /// root/role is already outstanding (the next cycle
    /// resubmits; queueing behind a slow walk would only
    /// deliver staler state later).
    fn request_snapshot(&mut self, root: PathBuf, kind: JobKind, now_ms: u64) -> bool {
        let key = (root.clone(), kind.is_index());
        if self.snapshot_in_flight.contains(&key) {
            return false;
        }
        let options = if kind.is_index() {
            // Prune exclusions in the collector itself: walking a
            // huge cache tree only to filter its changes later
            // wastes the entry cap (false truncation) and diffs
            // churn nobody wants. Open-folder snapshots keep no
            // exclusions — the listing must show what is there.
            let mut options = self.options.index_snapshot.clone();
            options.exclusions = self.index_exclusions.iter().cloned().collect();
            options
        } else {
            self.options.snapshot.clone()
        };
        if self.options.background_snapshots && !self.worker_failed {
            if self.worker.is_none() {
                match SnapshotWorker::spawn() {
                    Ok(worker) => self.worker = Some(worker),
                    Err(e) => {
                        self.worker_failed = true;
                        self.push_notice(format!(
                            "Background snapshot thread unavailable ({e}); \
                             collecting snapshots on the UI tick instead."
                        ));
                    }
                }
            }
            if let Some(worker) = &self.worker {
                let id = self.next_job_id;
                self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
                let kind = match kind {
                    JobKind::Baseline { .. } => JobKind::Baseline {
                        async_collected: true,
                    },
                    other => other,
                };
                if worker.submit(SnapshotJob {
                    id,
                    tag: kind.tag(),
                    root: root.clone(),
                    options: options.clone(),
                }) {
                    self.pending_jobs.insert(id, PendingJob { root, kind });
                    self.snapshot_in_flight.insert(key);
                    self.stats.snapshot_jobs_submitted += 1;
                    return true;
                }
                // Worker shut down under us (should not happen
                // while the session owns it): fall through to
                // synchronous collection rather than lose the
                // cycle.
                self.worker = None;
                self.worker_failed = true;
            }
        }
        let snapshot = collect_snapshot(&root, options);
        self.process_snapshot(root, kind, snapshot, now_ms);
        true
    }

    fn drain_snapshot_results(&mut self, now_ms: u64) {
        loop {
            let result = match &self.worker {
                Some(worker) => worker.try_recv(),
                None => None,
            };
            let Some(result) = result else { break };
            self.stats.snapshot_jobs_completed += 1;
            let Some(job) = self.pending_jobs.remove(&result.id) else {
                continue; // closed/superseded while walking
            };
            self.snapshot_in_flight
                .remove(&(job.root.clone(), job.kind.is_index()));
            // The folder/root may have closed after submission
            // without cancel (mode degrade); only process work
            // that is still wanted.
            let wanted = if job.kind.is_index() {
                self.index_roots.contains(&job.root)
            } else {
                self.open_folders.contains(&job.root)
            };
            if wanted {
                self.process_snapshot(job.root, job.kind, result.snapshot, now_ms);
            } else if job.kind == JobKind::Poll {
                self.note_poll_job_finished(0);
            }
        }
    }

    fn process_snapshot(
        &mut self,
        root: PathBuf,
        kind: JobKind,
        snapshot: CollectedSnapshot,
        now_ms: u64,
    ) {
        self.stats.snapshots_collected += 1;
        self.stats.snapshot_error_count += snapshot.error_count as u64;
        if snapshot.truncated {
            self.stats.truncated_snapshots += 1;
        }
        self.stats.pruned_excluded_entries += snapshot.pruned_excluded as u64;
        if snapshot.root_error.is_some() {
            self.stats.root_errors += 1;
        }
        match kind {
            JobKind::Baseline { async_collected } => {
                record_baseline(
                    &root,
                    &snapshot,
                    &mut self.baselines,
                    &mut self.partial_baselines,
                    &mut self.root_error_folders,
                );
                if async_collected && snapshot.root_error.is_none() {
                    // The baseline walk raced the listing load;
                    // one rescan guarantees the listing and the
                    // baseline describe the same state.
                    self.queue_changes(vec![Change::FullRescan { root }], now_ms);
                }
            }
            JobKind::IndexBaseline => {
                let root_error = snapshot.root_error.clone();
                record_baseline(
                    &root,
                    &snapshot,
                    &mut self.index_baselines,
                    &mut self.index_partial_baselines,
                    &mut self.index_root_error_roots,
                );
                if let Some(error) = root_error {
                    self.push_notice(format!(
                        "Index root {} is unavailable ({error}); will keep checking.",
                        root.display()
                    ));
                }
            }
            JobKind::Poll => {
                self.note_poll_job_finished(snapshot.entries.len());
                let changes = process_poll_snapshot(
                    &root,
                    snapshot,
                    now_ms,
                    self.options.truncation_rescan_cooldown_ms,
                    &mut self.baselines,
                    &mut self.partial_baselines,
                    &mut self.root_error_folders,
                    &mut self.last_truncation_rescan_ms,
                    &mut self.notices,
                );
                self.queue_changes(changes, now_ms);
            }
            JobKind::IndexPoll => {
                let changes = process_poll_snapshot(
                    &root,
                    snapshot,
                    now_ms,
                    self.options.index_truncation_rescan_cooldown_ms,
                    &mut self.index_baselines,
                    &mut self.index_partial_baselines,
                    &mut self.index_root_error_roots,
                    &mut self.index_last_truncation_rescan_ms,
                    &mut self.notices,
                );
                let changes: Vec<Change> = changes
                    .into_iter()
                    .filter(|change| {
                        matches!(change, Change::FullRescan { .. })
                            || !self.is_index_excluded(change.path())
                    })
                    .collect();
                self.queue_changes(changes, now_ms);
            }
        }
    }

    fn submit_folder_poll_cycle(&mut self, now_ms: u64) {
        self.last_poll_ms = Some(now_ms);
        self.stats.poll_cycles += 1;
        let folders: Vec<PathBuf> = self.open_folders.iter().cloned().collect();
        self.cycle_entries = 0;
        self.cycle_remaining = folders.len();
        for folder in folders {
            if !self.request_snapshot(folder, JobKind::Poll, now_ms) {
                // Baseline still walking for this folder; it
                // joins the next cycle.
                self.note_poll_job_finished(0);
            }
        }
    }

    fn submit_index_poll_cycle(&mut self, now_ms: u64) {
        self.last_index_poll_ms = Some(now_ms);
        self.stats.index_poll_cycles += 1;
        let roots: Vec<PathBuf> = self.index_polling_roots.iter().cloned().collect();
        for root in roots {
            self.request_snapshot(root, JobKind::IndexPoll, now_ms);
        }
    }

    /// Re-attempt native watches for open folders and index
    /// roots that have none (missing at open, or deleted and
    /// recreated since), throttled to the poll interval. A
    /// folder/root that becomes watchable queues a rescan: its
    /// listing/index may predate the watch, so deltas alone
    /// cannot be trusted.
    fn retry_missing_watches(&mut self, now_ms: u64) {
        let missing_folders: Vec<PathBuf> = self
            .open_folders
            .iter()
            .filter(|f| !self.watches.contains_key(*f))
            .cloned()
            .collect();
        let missing_roots: Vec<PathBuf> = self
            .index_roots
            .iter()
            .filter(|r| {
                !self.index_watches.contains_key(*r) && !self.index_polling_roots.contains(*r)
            })
            .cloned()
            .collect();
        if missing_folders.is_empty() && missing_roots.is_empty() {
            return;
        }
        let due = match self.last_watch_retry_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= self.options.poll_interval_ms.max(1),
        };
        if !due {
            return;
        }
        self.last_watch_retry_ms = Some(now_ms);
        for folder in missing_folders {
            if !folder.exists() {
                continue;
            }
            let result = match &mut self.watcher {
                Some(watcher) => watcher.watch(folder.clone()),
                None => Err(crate::watch::WatchError::Unsupported),
            };
            match result {
                Ok(token) => {
                    self.watches.insert(folder.clone(), token);
                    self.queue_changes(vec![Change::FullRescan { root: folder }], now_ms);
                }
                Err(e) => {
                    self.stats.watch_failures += 1;
                    self.degrade_to_polling(
                        format!(
                            "could not watch {} ({e}); polling instead",
                            folder.display()
                        ),
                        now_ms,
                    );
                    return;
                }
            }
        }
        for root in missing_roots {
            if root.exists() {
                self.watch_index_root_native(&root, now_ms, true);
            }
        }
    }

    /// Partial native index coverage (Linux cap/skips) gets a
    /// cooldown-limited periodic rescan, exactly like a
    /// truncated polling snapshot.
    fn periodic_truncated_index_rescans(&mut self, now_ms: u64) {
        if self.index_truncated_roots.is_empty() {
            return;
        }
        let roots: Vec<PathBuf> = self.index_truncated_roots.iter().cloned().collect();
        for root in roots {
            let last = self
                .index_last_truncation_rescan_ms
                .get(&root)
                .copied()
                .unwrap_or(0);
            let cooled = !self.index_last_truncation_rescan_ms.contains_key(&root)
                || now_ms.saturating_sub(last) >= self.options.index_truncation_rescan_cooldown_ms;
            if cooled {
                self.index_last_truncation_rescan_ms
                    .insert(root.clone(), now_ms);
                self.queue_changes(vec![Change::FullRescan { root }], now_ms);
            }
        }
    }

    /// Native watching failed: drop the watcher, baseline every
    /// open folder and index root for polling, and rescan them
    /// all — changes around the failure may have been missed,
    /// and the fresh baselines would otherwise absorb them
    /// invisibly.
    fn degrade_to_polling(&mut self, reason: String, now_ms: u64) {
        self.mode = WatchMode::Polling;
        self.stats.mode_fallbacks += 1;
        self.watcher = None;
        self.watches.clear();
        self.index_watches.clear();
        self.index_truncated_roots.clear();
        self.push_notice(format!("Folder watching fell back to polling: {reason}."));
        self.fallback_reason = Some(reason);
        let folders: Vec<PathBuf> = self.open_folders.iter().cloned().collect();
        for folder in &folders {
            self.request_snapshot(
                folder.clone(),
                JobKind::Baseline {
                    async_collected: false,
                },
                now_ms,
            );
        }
        let roots: Vec<PathBuf> = self.index_roots.iter().cloned().collect();
        for root in &roots {
            self.index_polling_roots.insert(root.clone());
            self.request_snapshot(root.clone(), JobKind::IndexBaseline, now_ms);
        }
        let rescans = folders
            .into_iter()
            .chain(roots)
            .map(|root| Change::FullRescan { root })
            .collect();
        self.queue_changes(rescans, now_ms);
        // Poll from now, not from a stale pre-failure instant.
        self.last_poll_ms = Some(now_ms);
        self.last_index_poll_ms = Some(now_ms);
    }
}

impl Default for WatchSession {
    fn default() -> Self {
        Self::new()
    }
}

fn push_notice_bounded(notices: &mut Vec<String>, notice: String) {
    if notices.len() >= MAX_WATCH_NOTICES {
        notices.remove(0);
    }
    notices.push(notice);
}

fn record_baseline(
    root: &Path,
    snapshot: &CollectedSnapshot,
    baselines: &mut BTreeMap<PathBuf, Vec<SnapshotEntry>>,
    partial_baselines: &mut BTreeSet<PathBuf>,
    root_error_roots: &mut BTreeSet<PathBuf>,
) {
    if snapshot.truncated {
        partial_baselines.insert(root.to_path_buf());
    } else {
        partial_baselines.remove(root);
    }
    if snapshot.root_error.is_some() {
        root_error_roots.insert(root.to_path_buf());
    } else {
        root_error_roots.remove(root);
    }
    baselines.insert(root.to_path_buf(), snapshot.entries.clone());
}

/// Diff one polling snapshot against its baseline, applying
/// the root-error and truncation honesty rules. Returns the
/// changes to queue (possibly a single FullRescan).
#[allow(clippy::too_many_arguments)]
fn process_poll_snapshot(
    root: &Path,
    snapshot: CollectedSnapshot,
    now_ms: u64,
    truncation_cooldown_ms: u64,
    baselines: &mut BTreeMap<PathBuf, Vec<SnapshotEntry>>,
    partial_baselines: &mut BTreeSet<PathBuf>,
    root_error_roots: &mut BTreeSet<PathBuf>,
    last_truncation_rescan_ms: &mut BTreeMap<PathBuf, u64>,
    notices: &mut Vec<String>,
) -> Vec<Change> {
    if let Some(error) = &snapshot.root_error {
        let mut changes = Vec::new();
        if root_error_roots.insert(root.to_path_buf()) {
            // Entering root-error state: one rescan so the view
            // runs its normal load-error path, one notice;
            // repeated cycles stay quiet until recovery.
            push_notice_bounded(
                notices,
                format!(
                    "Watched folder {} is unavailable ({error}); will keep checking.",
                    root.display()
                ),
            );
            changes.push(Change::FullRescan {
                root: root.to_path_buf(),
            });
        }
        baselines.insert(root.to_path_buf(), snapshot.entries);
        partial_baselines.remove(root);
        return changes;
    }
    root_error_roots.remove(root);

    let baseline_partial = partial_baselines.contains(root);
    if snapshot.truncated || baseline_partial {
        // Partial views must not diff into phantom deletions.
        // Periodic rescan (cooldown-limited) is the honest
        // refresh for an over-cap folder/root.
        let mut changes = Vec::new();
        let last = last_truncation_rescan_ms.get(root).copied().unwrap_or(0);
        let cooled = !last_truncation_rescan_ms.contains_key(root)
            || now_ms.saturating_sub(last) >= truncation_cooldown_ms;
        if cooled {
            last_truncation_rescan_ms.insert(root.to_path_buf(), now_ms);
            changes.push(Change::FullRescan {
                root: root.to_path_buf(),
            });
        }
        if snapshot.truncated {
            partial_baselines.insert(root.to_path_buf());
        } else {
            partial_baselines.remove(root);
        }
        baselines.insert(root.to_path_buf(), snapshot.entries);
        return changes;
    }

    let baseline = baselines.get(root).cloned().unwrap_or_default();
    let diff = diff_snapshots(&baseline, &snapshot.entries);
    baselines.insert(root.to_path_buf(), snapshot.entries);
    if diff.truncated {
        vec![Change::FullRescan {
            root: root.to_path_buf(),
        }]
    } else {
        diff.changes
    }
}

fn change_under(change: &Change, root: &Path) -> bool {
    match change {
        Change::Renamed { from, to, .. } => from.starts_with(root) || to.starts_with(root),
        other => other.path().starts_with(root),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-watch-session-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Deterministic polling session: synchronous snapshots, so
    /// synthetic-clock ticks observe completed cycles. The
    /// background path has its own real-time tests below.
    fn polling_session() -> WatchSession {
        WatchSession::polling_only(
            WatchSessionOptions {
                debounce_ms: 100,
                max_delay_ms: 1_000,
                poll_interval_ms: 500,
                index_poll_interval_ms: 500,
                background_snapshots: false,
                ..Default::default()
            },
            "test polling",
        )
    }

    #[test]
    fn merge_changes_rescan_swallows_detail() {
        let merged = merge_changes(
            vec![
                Change::Created {
                    path: PathBuf::from("/tree/new.txt"),
                    is_dir: false,
                },
                Change::ContentModified {
                    path: PathBuf::from("/elsewhere/a.txt"),
                },
            ],
            vec![
                Change::FullRescan {
                    root: PathBuf::from("/tree/sub"),
                },
                Change::FullRescan {
                    root: PathBuf::from("/tree"),
                },
                Change::Renamed {
                    from: PathBuf::from("/tree/old.txt"),
                    to: PathBuf::from("/outside/new.txt"),
                    is_dir: false,
                },
            ],
        );
        assert_eq!(
            merged,
            vec![
                Change::ContentModified {
                    path: PathBuf::from("/elsewhere/a.txt")
                },
                Change::FullRescan {
                    root: PathBuf::from("/tree")
                },
            ]
        );
    }

    #[test]
    fn polling_session_detects_create_edit_delete_rename() {
        let dir = temp_dir("polling");
        fs::write(dir.join("edit.txt"), b"before").unwrap();
        fs::write(dir.join("gone.txt"), b"bye").unwrap();
        fs::write(dir.join("old.txt"), b"rename").unwrap();

        let mut session = polling_session();
        assert_eq!(session.mode(), WatchMode::Polling);
        assert!(session.set_open_folders(&[dir.clone()], 0));
        assert!(!session.set_open_folders(&[dir.clone()], 0), "no-op sync");
        // Baseline only: first poll cycle sees no change.
        assert!(session.tick(0).is_none());
        assert!(session.tick(10_000).is_none());

        fs::write(dir.join("edit.txt"), b"after, longer").unwrap();
        fs::remove_file(dir.join("gone.txt")).unwrap();
        fs::write(dir.join("new.txt"), b"hi").unwrap();
        fs::rename(dir.join("old.txt"), dir.join("renamed.txt")).unwrap();

        // Poll cycle queues, debounce holds, then the batch drains.
        assert!(session.tick(20_000).is_none(), "debounce window");
        let changes = session.tick(20_100).expect("batch after debounce");
        assert!(changes.contains(&Change::ContentModified {
            path: dir.join("edit.txt")
        }));
        assert!(changes.contains(&Change::Deleted {
            path: dir.join("gone.txt"),
            is_dir: false
        }));
        assert!(changes.contains(&Change::Created {
            path: dir.join("new.txt"),
            is_dir: false
        }));
        #[cfg(unix)]
        assert!(changes.contains(&Change::Renamed {
            from: dir.join("old.txt"),
            to: dir.join("renamed.txt"),
            is_dir: false
        }));
        assert_eq!(session.stats().batches_emitted, 1);
        assert!(session.status_label().contains("polling"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn polling_root_vanish_rescans_once_then_recovers() {
        let dir = temp_dir("vanish");
        fs::write(dir.join("a.txt"), b"a").unwrap();
        let mut session = polling_session();
        session.set_open_folders(&[dir.clone()], 0);
        assert!(session.tick(0).is_none());

        fs::remove_dir_all(&dir).unwrap();
        assert!(session.tick(1_000).is_none(), "queued, debouncing");
        let changes = session.tick(1_100).expect("rescan batch");
        assert_eq!(changes, vec![Change::FullRescan { root: dir.clone() }]);
        assert_eq!(session.take_notices().len(), 1);
        // Still gone next cycle: no repeat rescan/notice spam.
        assert!(session.tick(2_000).is_none());
        assert!(session.tick(2_100).is_none());
        assert!(session.take_notices().is_empty());

        // Recovery: folder reappears with a file; diff resumes.
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("back.txt"), b"back").unwrap();
        assert!(session.tick(3_000).is_none());
        let changes = session.tick(3_100).expect("recovery batch");
        assert!(changes.iter().any(|c| c.path() == dir.join("back.txt")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_folder_rescans_on_cooldown_not_every_poll() {
        let dir = temp_dir("truncated");
        for i in 0..10 {
            fs::write(dir.join(format!("f{i}.txt")), b"x").unwrap();
        }
        let mut session = WatchSession::polling_only(
            WatchSessionOptions {
                debounce_ms: 100,
                max_delay_ms: 1_000,
                poll_interval_ms: 500,
                background_snapshots: false,
                snapshot: SnapshotOptions {
                    max_entries: 4,
                    max_depth: 1,
                    include_root: true,
                    exclusions: Vec::new(),
                },
                truncation_rescan_cooldown_ms: 10_000,
                ..Default::default()
            },
            "test polling",
        );
        session.set_open_folders(&[dir.clone()], 0);
        assert!(session.tick(0).is_none(), "queued, debouncing");
        let changes = session.tick(100).expect("first truncation rescan");
        assert_eq!(changes, vec![Change::FullRescan { root: dir.clone() }]);
        // Within cooldown: quiet, no phantom deletions.
        assert!(session.tick(1_000).is_none());
        assert!(session.tick(1_100).is_none());
        // After cooldown: periodic rescan resumes.
        assert!(session.tick(11_000).is_none());
        let changes = session.tick(11_100).expect("cooldown rescan");
        assert_eq!(changes, vec![Change::FullRescan { root: dir.clone() }]);
        assert!(session.stats().truncated_snapshots >= 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_folder_drops_its_queued_changes() {
        let dir = temp_dir("close");
        let other = temp_dir("close-other");
        fs::write(dir.join("a.txt"), b"a").unwrap();
        let mut session = polling_session();
        session.set_open_folders(&[dir.clone(), other.clone()], 0);
        assert!(session.tick(0).is_none());
        fs::write(dir.join("b.txt"), b"b").unwrap();
        assert!(session.tick(1_000).is_none(), "queued, debouncing");
        // Folder closed before the debounce elapsed: its queued
        // detail is dropped, not applied to a closed tab.
        session.set_open_folders(&[other.clone()], 1_050);
        assert!(session.tick(1_200).is_none());
        assert_eq!(session.open_folders(), vec![other.clone()]);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn poll_interval_backs_off_for_huge_folders() {
        let mut session = polling_session();
        assert_eq!(session.effective_poll_interval_ms(), 500);
        session.last_poll_entries = 5_000;
        assert_eq!(session.effective_poll_interval_ms(), 1_000);
        session.last_poll_entries = 20_000;
        assert_eq!(session.effective_poll_interval_ms(), 2_000);
        session.last_poll_entries = 100_000;
        assert_eq!(session.effective_poll_interval_ms(), 4_000);
    }

    #[test]
    fn disabled_session_never_emits() {
        let dir = temp_dir("disabled");
        let mut session = WatchSession::with_options(WatchSessionOptions {
            enabled: false,
            ..Default::default()
        });
        assert_eq!(session.mode(), WatchMode::Disabled);
        session.set_open_folders(&[dir.clone()], 0);
        session.set_index_roots(&[dir.clone()], 0);
        fs::write(dir.join("a.txt"), b"a").unwrap();
        assert!(session.tick(10_000).is_none());
        assert!(session.flush().is_empty());
        assert!(session.status_label().contains("disabled"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_polling_session_detects_changes_off_thread() {
        let dir = temp_dir("background");
        fs::write(dir.join("before.txt"), b"before").unwrap();
        // Default background_snapshots: baselines and poll
        // cycles run on the worker thread; drive real ticks.
        let mut session = WatchSession::polling_only(
            WatchSessionOptions {
                debounce_ms: 10,
                max_delay_ms: 500,
                poll_interval_ms: 50,
                ..Default::default()
            },
            "test background polling",
        );
        session.set_open_folders(&[dir.clone()], 0);
        // The async baseline lands with its guard rescan.
        let mut now = 0u64;
        let mut saw_rescan = false;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(10));
            now += 10;
            if let Some(changes) = session.tick(now) {
                if changes.contains(&Change::FullRescan { root: dir.clone() }) {
                    saw_rescan = true;
                    break;
                }
            }
        }
        assert!(saw_rescan, "async baseline guard rescan");
        assert!(session.stats().snapshot_jobs_submitted >= 1);
        assert!(session.stats().snapshot_jobs_completed >= 1);

        fs::write(dir.join("created.txt"), b"new").unwrap();
        let mut saw_create = false;
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(10));
            now += 10;
            if let Some(changes) = session.tick(now) {
                if changes.iter().any(|c| c.path() == dir.join("created.txt")) {
                    saw_create = true;
                    break;
                }
            }
        }
        assert!(saw_create, "background poll cycle detects create");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0641_index_roots_last_kept_ancestor_matches_reference() {
        // Reference: keep a root iff no earlier kept root is
        // its ancestor (the old all-kept scan). Tricky sibling
        // spellings sort around subtrees component-wise.
        let roots: Vec<PathBuf> = [
            "/a", "/a/c", "/a-b", "/a-b/d", "/ab", "/b", "/b/a", "/b-a", "/c", "/c",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        let mut sorted = roots.clone();
        sorted.sort();
        sorted.dedup();
        let mut reference: Vec<PathBuf> = Vec::new();
        for root in sorted {
            if !reference.iter().any(|kept| root.starts_with(kept)) {
                reference.push(root);
            }
        }
        let mut session = polling_session();
        session.set_index_roots(&roots, 0);
        assert_eq!(session.index_roots(), reference);
        assert_eq!(
            reference,
            ["/a", "/a-b", "/ab", "/b", "/b-a", "/c"]
                .iter()
                .map(PathBuf::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn index_roots_dedupe_nested_and_cap() {
        let dir = temp_dir("index-dedupe");
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        let mut session = polling_session();
        assert!(session.set_index_roots(&[sub.clone(), dir.clone(), dir.clone()], 0));
        assert_eq!(
            session.index_roots(),
            vec![dir.clone()],
            "ancestor covers nested"
        );
        assert!(!session.set_index_roots(&[dir.clone()], 0), "no-op sync");
        assert_eq!(session.polling_index_roots(), 1);
        assert!(session.status_label().contains("index root"));
        // Removing the root drops its polling state.
        assert!(session.set_index_roots(&[], 0));
        assert!(session.index_roots().is_empty());
        assert_eq!(session.polling_index_roots(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn polling_index_root_detects_deep_changes() {
        let dir = temp_dir("index-polling");
        fs::create_dir_all(dir.join("a").join("b")).unwrap();
        fs::write(dir.join("a").join("b").join("deep.txt"), b"before").unwrap();
        let mut session = polling_session();
        session.set_index_roots(&[dir.clone()], 0);
        // Baseline only: first index cycle sees no change.
        assert!(session.tick(0).is_none());
        assert!(session.tick(1_000).is_none());

        fs::write(dir.join("a").join("b").join("deep.txt"), b"after, longer").unwrap();
        fs::write(dir.join("a").join("new.txt"), b"new").unwrap();
        assert!(session.tick(2_000).is_none(), "queued, debouncing");
        let changes = session.tick(2_100).expect("index batch");
        assert!(
            changes.contains(&Change::ContentModified {
                path: dir.join("a").join("b").join("deep.txt")
            }),
            "deep edit in batch: {changes:?}"
        );
        assert!(
            changes.contains(&Change::Created {
                path: dir.join("a").join("new.txt"),
                is_dir: false
            }),
            "nested create in batch: {changes:?}"
        );
        assert!(session.stats().index_poll_cycles >= 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn polling_index_root_honors_exclusions() {
        let dir = temp_dir("index-exclusions");
        fs::create_dir_all(dir.join("cache")).unwrap();
        fs::create_dir_all(dir.join("docs")).unwrap();
        let mut session = polling_session();
        session.set_index_roots(&[dir.clone()], 0);
        assert!(session.set_index_exclusions(&[dir.join("cache")]));
        assert!(
            !session.set_index_exclusions(&[dir.join("cache")]),
            "no-op sync"
        );
        assert!(session.tick(0).is_none());

        // Churn under the exclusion schedules nothing; a real
        // change beside it still reports.
        fs::write(dir.join("cache").join("blob.bin"), b"cache").unwrap();
        assert!(session.tick(1_000).is_none());
        assert!(session.tick(1_100).is_none(), "excluded change is dropped");
        fs::write(dir.join("docs").join("note.txt"), b"note").unwrap();
        assert!(session.tick(2_000).is_none(), "queued, debouncing");
        let changes = session.tick(2_100).expect("real change batch");
        assert!(changes.iter().any(|c| c.path().ends_with("note.txt")));
        assert!(!changes
            .iter()
            .any(|c| c.path().starts_with(dir.join("cache"))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_session_end_to_end_inotify() {
        let dir = temp_dir("native");
        fs::write(dir.join("before.txt"), b"before").unwrap();
        let mut session = WatchSession::with_options(WatchSessionOptions {
            debounce_ms: 50,
            max_delay_ms: 500,
            ..Default::default()
        });
        if session.mode() != WatchMode::Native {
            // inotify unavailable in this sandbox: the honest
            // fallback is the behavior under test elsewhere.
            assert_eq!(session.mode(), WatchMode::Polling);
            assert!(session.fallback_reason().is_some());
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        session.set_open_folders(&[dir.clone()], 0);
        assert!(session.tick(0).is_none());
        fs::write(dir.join("created.txt"), b"new").unwrap();
        fs::rename(dir.join("before.txt"), dir.join("after.txt")).unwrap();

        // Drive ticks with a synthetic clock, sleeping briefly
        // so inotify delivery lands; debounce is 50ms of
        // synthetic time, advanced per iteration.
        let mut batch = None;
        for i in 1..=40u64 {
            std::thread::sleep(Duration::from_millis(25));
            if let Some(changes) = session.tick(i * 50) {
                batch = Some(changes);
                break;
            }
        }
        let changes = batch.expect("native batch within 1s");
        assert!(
            changes.iter().any(|c| c.path() == dir.join("created.txt")),
            "created file in batch: {changes:?}"
        );
        assert!(
            changes.contains(&Change::Renamed {
                from: dir.join("before.txt"),
                to: dir.join("after.txt"),
                is_dir: false
            }),
            "cookie-paired rename in batch: {changes:?}"
        );
        assert!(session.stats().native_events > 0);
        assert!(session.status_label().contains("inotify"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_missing_folder_does_not_degrade_and_recovers() {
        let dir = temp_dir("native-missing");
        let missing = dir.join("not-yet");
        let mut session = WatchSession::with_options(WatchSessionOptions {
            debounce_ms: 50,
            max_delay_ms: 500,
            poll_interval_ms: 100,
            ..Default::default()
        });
        if session.mode() != WatchMode::Native {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        session.set_open_folders(&[missing.clone()], 0);
        assert_eq!(
            session.mode(),
            WatchMode::Native,
            "missing folder must not degrade the session"
        );
        assert!(session.tick(0).is_none());
        // Folder appears later: retry watches it and rescans.
        fs::create_dir_all(&missing).unwrap();
        fs::write(missing.join("a.txt"), b"a").unwrap();
        assert!(session.tick(200).is_none(), "rescan queued, debouncing");
        let changes = session.tick(300).expect("recovery rescan");
        assert!(changes.contains(&Change::FullRescan {
            root: missing.clone()
        }));
        assert_eq!(session.mode(), WatchMode::Native);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_index_root_watches_recursively() {
        let dir = temp_dir("native-index");
        fs::create_dir_all(dir.join("a").join("b")).unwrap();
        let mut session = WatchSession::with_options(WatchSessionOptions {
            debounce_ms: 50,
            max_delay_ms: 500,
            ..Default::default()
        });
        if session.mode() != WatchMode::Native {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        session.set_index_roots(&[dir.clone()], 0);
        assert_eq!(session.native_index_roots(), 1);
        assert_eq!(session.polling_index_roots(), 0);
        assert!(session.status_label().contains("index root (recursive)"));
        assert!(session.tick(0).is_none());

        fs::write(dir.join("a").join("b").join("deep.txt"), b"deep").unwrap();
        // New nested subtree: auto-watch must cover its inside.
        fs::create_dir_all(dir.join("new").join("inner")).unwrap();
        let mut seen: Vec<Change> = Vec::new();
        for i in 1..=40u64 {
            std::thread::sleep(Duration::from_millis(25));
            if let Some(changes) = session.tick(i * 50) {
                seen.extend(changes);
            }
            if seen.iter().any(|c| c.path().ends_with("deep.txt"))
                && seen.iter().any(|c| c.path() == dir.join("new"))
            {
                break;
            }
        }
        fs::write(dir.join("new").join("inner").join("leaf.txt"), b"leaf").unwrap();
        for i in 41..=80u64 {
            std::thread::sleep(Duration::from_millis(25));
            if let Some(changes) = session.tick(i * 50) {
                seen.extend(changes);
            }
            if seen.iter().any(|c| c.path().ends_with("leaf.txt")) {
                break;
            }
        }
        assert!(
            seen.iter().any(|c| c.path().ends_with("deep.txt")),
            "deep change under index root: {seen:?} mode={:?} stats={:?} notices={:?}",
            session.mode(),
            session.stats(),
            session.take_notices()
        );
        assert!(
            seen.iter().any(|c| c.path().ends_with("leaf.txt")),
            "change in newly created subtree: {seen:?} mode={:?} stats={:?}",
            session.mode(),
            session.stats()
        );
        assert_eq!(session.mode(), WatchMode::Native);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_missing_index_root_recovers_without_degrading() {
        let dir = temp_dir("native-index-missing");
        let missing = dir.join("root-not-yet");
        let mut session = WatchSession::with_options(WatchSessionOptions {
            debounce_ms: 50,
            max_delay_ms: 500,
            poll_interval_ms: 100,
            ..Default::default()
        });
        if session.mode() != WatchMode::Native {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        session.set_index_roots(&[missing.clone()], 0);
        assert_eq!(session.native_index_roots(), 0);
        assert_eq!(session.polling_index_roots(), 0);
        assert_eq!(session.mode(), WatchMode::Native);
        assert!(session.tick(0).is_none());

        fs::create_dir_all(&missing).unwrap();
        assert!(session.tick(200).is_none(), "rescan queued, debouncing");
        let changes = session.tick(300).expect("recovery rescan");
        assert!(changes.contains(&Change::FullRescan {
            root: missing.clone()
        }));
        assert_eq!(session.native_index_roots(), 1);
        assert_eq!(session.mode(), WatchMode::Native);
        let _ = fs::remove_dir_all(&dir);
    }
}
