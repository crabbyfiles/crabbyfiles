//! Download-queue planner (Leap-13): the scheduling layer
//! above the single-download state machine in [`crate::library`]
//! and the fetch/resume primitives in [`crate::downloads`].
//!
//! What already existed before this module: one download's
//! lifecycle (`Queued/Active/Paused/Complete/Failed/Cancelled`),
//! its resume contract (`ResumePlan`: fresh vs `Range` +
//! `If-Range` vs verify-only), range-response verdicts, and
//! filename sanitising. What was missing was everything that
//! decides *which* downloads may run at the same time:
//!
//! * a concurrency cap plus a per-host cap, so one origin
//!   cannot monopolise every slot (and polite-client limits
//!   per origin are honoured);
//! * priority with aging, so a user-boosted download jumps
//!   the queue but a low-priority one is never starved
//!   forever;
//! * a bandwidth budget split across the running set by
//!   priority weight (water-filling, integer-exact, never
//!   over the cap), with a minimum usable slice;
//! * a disk-space budget: known remaining bytes plus a
//!   provisional allowance for unknown-size downloads must
//!   fit in free space minus a reserve, so the queue does
//!   not start work it cannot store;
//! * retry backoff (exponential, capped, deterministic
//!   jitter, `Retry-After` as a floor) so failed downloads
//!   re-enter the queue at a planned time instead of
//!   hammering the origin on every resume click;
//! * stall detection for active downloads that stopped
//!   making progress, with a restart recommendation that
//!   keeps the slot;
//! * duplicate detection on canonical URLs (credentials and
//!   fragments never distinguish two downloads of one file)
//!   and deterministic target-filename de-collision
//!   (`name (2).ext`), planned before anything is fetched;
//! * executable holds: an unconfirmed executable is planned
//!   as held, never silently started.
//!
//! Honest planner only: this module opens no sockets, writes
//! no files and starts nothing. It returns a complete,
//! deterministic [`QueuePlan`] accounting for every input
//! candidate; the host fetch layer executes `Start` /
//! `KeepActive` / `RestartStalled` decisions and re-plans on
//! every state change (completion, failure, progress tick,
//! policy change). All times are caller-supplied Unix
//! seconds, so plans are reproducible in tests.

use std::collections::{BTreeMap, BTreeSet};

use crate::downloads::is_executable_name;
use crate::library::{
    sanitize_filename, storable_url, Download, DownloadState, MAX_DOWNLOAD_ATTEMPTS,
};

/// Hard cap on candidates considered in one plan. Inputs past
/// the cap are still accounted for (held as over-limit), so a
/// hostile or corrupt list cannot allocate unbounded plan
/// state and no candidate silently disappears.
pub const MAX_QUEUE_CANDIDATES: usize = 500;
/// Concurrency bounds: at least one slot (a zero-slot policy
/// would deadlock the queue), at most sixteen (past that the
/// bottleneck is the disk/origin, not the scheduler).
pub const MIN_CONCURRENT: usize = 1;
pub const MAX_CONCURRENT: usize = 16;
/// Per-host bounds, same reasoning as the global cap.
pub const MIN_PER_HOST: usize = 1;
pub const MAX_PER_HOST: usize = 8;
/// Default slots when the host has no preference: enough to
/// saturate a link with a few large files, few enough that
/// each download still makes visible progress.
pub const DEFAULT_MAX_CONCURRENT: usize = 4;
pub const DEFAULT_MAX_PER_HOST: usize = 2;
/// A bandwidth share below this is not worth a slot: the
/// download would crawl and hold concurrency hostage. When
/// the cap cannot give every would-be runner this slice,
/// lower-priority candidates wait instead.
pub const DEFAULT_MIN_SHARE_BPS: u64 = 16 * 1024;
/// Provisional disk allowance charged for a download whose
/// total size is unknown, when a disk budget is in force.
pub const DEFAULT_UNKNOWN_SIZE_ALLOWANCE: u64 = 64 * 1024 * 1024;
/// Free space the planner refuses to plan into, so finishing
/// a download never fills the volume to the last byte.
pub const DEFAULT_DISK_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
/// An active download with no progress for this long (and no
/// observed throughput) is planned as stalled.
pub const DEFAULT_STALL_AFTER_SECS: i64 = 120;
/// Retry backoff: first retry after ~30 s, doubling per
/// attempt, capped at one hour (plus deterministic jitter).
pub const DEFAULT_RETRY_BASE_SECS: i64 = 30;
pub const DEFAULT_RETRY_MAX_SECS: i64 = 3_600;
/// Waiting this long raises effective priority by one tier
/// (capped), which is the anti-starvation guarantee.
pub const DEFAULT_AGING_STEP_SECS: i64 = 600;
/// Sanity bounds for policy values a host/settings file may
/// supply; `normalized` clamps into these ranges.
pub const MAX_BANDWIDTH_CAP_BPS: u64 = 100 * 1024 * 1024 * 1024;
pub const MAX_STALL_AFTER_SECS: i64 = 86_400;
pub const MAX_RETRY_SECS: i64 = 86_400;

/// User-visible priority tier. `Boost` is the explicit
/// "download this first" action; the other tiers come from
/// how the download was queued (foreground click vs
/// background/queued-later).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueuePriority {
    Low = 0,
    Normal = 1,
    High = 2,
    Boost = 3,
}

impl QueuePriority {
    pub fn name(self) -> &'static str {
        match self {
            QueuePriority::Low => "low",
            QueuePriority::Normal => "normal",
            QueuePriority::High => "high",
            QueuePriority::Boost => "boost",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "low" => Some(QueuePriority::Low),
            "normal" => Some(QueuePriority::Normal),
            "high" => Some(QueuePriority::High),
            "boost" => Some(QueuePriority::Boost),
            _ => None,
        }
    }

    /// Bandwidth weight: a boosted download gets four times
    /// the share of a low one when both run under a cap.
    pub fn weight(self) -> u64 {
        match self {
            QueuePriority::Low => 1,
            QueuePriority::Normal => 2,
            QueuePriority::High => 3,
            QueuePriority::Boost => 4,
        }
    }

    fn tier(self) -> u8 {
        self as u8
    }
}

impl Default for QueuePriority {
    fn default() -> Self {
        QueuePriority::Normal
    }
}

/// Scheduling policy. Every field is clamped by
/// [`QueuePolicy::normalized`] before use, so a corrupt
/// settings file degrades to sane bounds instead of a
/// zero-slot or unbounded queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuePolicy {
    pub max_concurrent: usize,
    pub max_per_host: usize,
    /// Total bytes/sec across all running downloads; `None`
    /// means uncapped (shares are then not planned).
    pub bandwidth_cap_bps: Option<u64>,
    pub min_share_bps: u64,
    /// Free bytes on the target volume as the host measured
    /// it; `None` disables disk budgeting (host could not
    /// measure, planner must not invent a number).
    pub disk_free_bytes: Option<u64>,
    pub disk_reserve_bytes: u64,
    pub unknown_size_allowance_bytes: u64,
    pub stall_after_secs: i64,
    pub retry_base_secs: i64,
    pub retry_max_secs: i64,
    pub aging_step_secs: i64,
    /// Hold unconfirmed executables instead of starting them.
    pub hold_executables: bool,
    /// `file:` downloads are a user/GUI act; agent-planned
    /// queues refuse them by default.
    pub allow_file_urls: bool,
}

impl Default for QueuePolicy {
    fn default() -> Self {
        Self {
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            max_per_host: DEFAULT_MAX_PER_HOST,
            bandwidth_cap_bps: None,
            min_share_bps: DEFAULT_MIN_SHARE_BPS,
            disk_free_bytes: None,
            disk_reserve_bytes: DEFAULT_DISK_RESERVE_BYTES,
            unknown_size_allowance_bytes: DEFAULT_UNKNOWN_SIZE_ALLOWANCE,
            stall_after_secs: DEFAULT_STALL_AFTER_SECS,
            retry_base_secs: DEFAULT_RETRY_BASE_SECS,
            retry_max_secs: DEFAULT_RETRY_MAX_SECS,
            aging_step_secs: DEFAULT_AGING_STEP_SECS,
            hold_executables: true,
            allow_file_urls: false,
        }
    }
}

impl QueuePolicy {
    /// Clamp every field into its sane range. Idempotent.
    pub fn normalized(self) -> Self {
        let retry_base = self.retry_base_secs.clamp(1, MAX_RETRY_SECS);
        Self {
            max_concurrent: self.max_concurrent.clamp(MIN_CONCURRENT, MAX_CONCURRENT),
            max_per_host: self
                .max_per_host
                .clamp(MIN_PER_HOST, MAX_PER_HOST)
                .min(self.max_concurrent.clamp(MIN_CONCURRENT, MAX_CONCURRENT)),
            bandwidth_cap_bps: self
                .bandwidth_cap_bps
                .map(|cap| cap.clamp(1, MAX_BANDWIDTH_CAP_BPS)),
            min_share_bps: self.min_share_bps.min(MAX_BANDWIDTH_CAP_BPS),
            disk_free_bytes: self.disk_free_bytes,
            disk_reserve_bytes: self.disk_reserve_bytes,
            unknown_size_allowance_bytes: self.unknown_size_allowance_bytes,
            stall_after_secs: self.stall_after_secs.clamp(1, MAX_STALL_AFTER_SECS),
            retry_base_secs: retry_base,
            retry_max_secs: self.retry_max_secs.clamp(retry_base, MAX_RETRY_SECS),
            aging_step_secs: self.aging_step_secs.clamp(1, MAX_STALL_AFTER_SECS),
            hold_executables: self.hold_executables,
            allow_file_urls: self.allow_file_urls,
        }
    }

    /// Bytes the planner may commit to running downloads:
    /// free space minus the reserve, saturating at zero.
    pub fn disk_budget_bytes(&self) -> Option<u64> {
        self.disk_free_bytes
            .map(|free| free.saturating_sub(self.disk_reserve_bytes))
    }
}

/// One download as the queue sees it: the library record's
/// scheduling-relevant fields plus host signals (priority,
/// queue/progress/failure times, observed throughput) the
/// library model does not carry.
#[derive(Clone, Debug, PartialEq)]
pub struct QueueCandidate {
    pub id: u64,
    pub url: String,
    pub filename: String,
    pub state: DownloadState,
    pub total_bytes: Option<u64>,
    pub received_bytes: u64,
    pub attempts: u32,
    pub priority: QueuePriority,
    /// When the download entered the queue (aging base).
    pub queued_at: i64,
    /// Last time bytes arrived (stall detection); `None`
    /// means the host has no progress signal for it.
    pub last_progress_at: Option<i64>,
    /// When the last attempt failed (backoff base).
    pub last_failure_at: Option<i64>,
    /// Server `Retry-After` from the failed attempt, seconds.
    pub retry_after_secs: Option<i64>,
    /// Recently observed throughput, bytes/sec, if measured.
    pub observed_bps: Option<u64>,
    /// The user explicitly confirmed downloading an
    /// executable; unconfirmed executables are held.
    pub executable_confirmed: bool,
    /// A strong validator is held, so a restart may resume
    /// with `Range` + `If-Range` instead of byte zero.
    pub has_strong_validator: bool,
}

impl QueueCandidate {
    /// Build a candidate from a library download record plus
    /// the host signals. The validator flag is derived from
    /// the record's own strong-validator rule, so the queue
    /// and the resume planner can never disagree.
    pub fn from_download(download: &Download, priority: QueuePriority, queued_at: i64) -> Self {
        Self {
            id: download.id,
            url: download.source_url.clone(),
            filename: download.filename.clone(),
            state: download.state,
            total_bytes: download.total_bytes,
            received_bytes: download.received_bytes,
            attempts: download.attempts,
            priority,
            queued_at,
            last_progress_at: None,
            last_failure_at: None,
            retry_after_secs: None,
            observed_bps: None,
            executable_confirmed: false,
            has_strong_validator: download.strong_validator().is_some(),
        }
    }

    /// Bytes still to fetch, when the total is known.
    pub fn remaining_bytes(&self) -> Option<u64> {
        self.total_bytes
            .map(|total| total.saturating_sub(self.received_bytes))
    }

    /// Disk bytes this download commits the queue to: known
    /// remaining bytes, else the policy's provisional
    /// allowance for unknown-size downloads.
    pub fn disk_commitment(&self, policy: &QueuePolicy) -> u64 {
        self.remaining_bytes()
            .unwrap_or(policy.unknown_size_allowance_bytes)
    }

    pub fn is_executable(&self) -> bool {
        is_executable_name(&sanitize_filename(&self.filename))
    }
}

/// How a started/restarted download should fetch: mirrors
/// the library `ResumePlan` contract in queue terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeKind {
    /// Fetch from byte zero (nothing held, or held bytes
    /// cannot be trusted without a strong validator).
    Fresh,
    /// `Range: bytes=<received>-` with `If-Range`.
    Range { from: u64 },
    /// All bytes held; only verification remains.
    VerifyOnly,
}

impl ResumeKind {
    pub fn name(self) -> &'static str {
        match self {
            ResumeKind::Fresh => "fresh",
            ResumeKind::Range { .. } => "range",
            ResumeKind::VerifyOnly => "verify_only",
        }
    }
}

fn resume_kind(candidate: &QueueCandidate) -> ResumeKind {
    if candidate.received_bytes == 0 {
        return ResumeKind::Fresh;
    }
    if let Some(total) = candidate.total_bytes {
        if candidate.received_bytes >= total {
            return ResumeKind::VerifyOnly;
        }
    }
    if candidate.has_strong_validator {
        ResumeKind::Range {
            from: candidate.received_bytes,
        }
    } else {
        // Appending without If-Range could splice two
        // versions of the file; restart honestly.
        ResumeKind::Fresh
    }
}

/// Why an eligible download must wait for a later plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitReason {
    /// All concurrency slots are taken by higher-ranked work.
    ConcurrencyCap,
    /// Its origin already has the per-host maximum running.
    PerHostCap,
    /// The bandwidth cap cannot give it the minimum slice.
    BandwidthCap,
    /// Starting it would over-commit the disk budget.
    DiskBudget,
    /// Retry backoff (or `Retry-After`) has not elapsed.
    Backoff,
}

impl WaitReason {
    pub fn name(self) -> &'static str {
        match self {
            WaitReason::ConcurrencyCap => "concurrency_cap",
            WaitReason::PerHostCap => "per_host_cap",
            WaitReason::BandwidthCap => "bandwidth_cap",
            WaitReason::DiskBudget => "disk_budget",
            WaitReason::Backoff => "backoff",
        }
    }
}

/// Why a download is held until something outside the queue
/// changes (user action, another download finishing, or the
/// input being fixed). Holds never consume a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldReason {
    /// User-paused; only the user resumes it.
    Paused,
    /// Unconfirmed executable under a hold policy.
    ExecutableUnconfirmed,
    /// Same canonical URL as an earlier non-terminal download.
    DuplicateUrl,
    /// Same candidate id as an earlier candidate.
    DuplicateId,
    /// URL is not a storable http/https (or allowed file) URL.
    UnsafeUrl,
    /// Retry attempts exhausted (library bound).
    AttemptsExhausted,
    /// Past [`MAX_QUEUE_CANDIDATES`] in this plan's input.
    OverLimit,
}

impl HoldReason {
    pub fn name(self) -> &'static str {
        match self {
            HoldReason::Paused => "paused",
            HoldReason::ExecutableUnconfirmed => "executable_unconfirmed",
            HoldReason::DuplicateUrl => "duplicate_url",
            HoldReason::DuplicateId => "duplicate_id",
            HoldReason::UnsafeUrl => "unsafe_url",
            HoldReason::AttemptsExhausted => "attempts_exhausted",
            HoldReason::OverLimit => "over_limit",
        }
    }
}

/// What the host should do with one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueDecisionKind {
    /// Start (or resume) it now, in the given slot.
    Start,
    /// It is active and healthy; leave it running.
    KeepActive,
    /// Active but stalled: restart it (per `resume`) in its
    /// existing slot rather than waiting forever.
    RestartStalled,
    /// Eligible, but a cap/budget/backoff says not yet.
    Wait,
    /// Held pending an outside change; see `hold_reason`.
    Hold,
    /// Complete/cancelled: no queue action, ever.
    Terminal,
}

impl QueueDecisionKind {
    pub fn name(self) -> &'static str {
        match self {
            QueueDecisionKind::Start => "start",
            QueueDecisionKind::KeepActive => "keep_active",
            QueueDecisionKind::RestartStalled => "restart_stalled",
            QueueDecisionKind::Wait => "wait",
            QueueDecisionKind::Hold => "hold",
            QueueDecisionKind::Terminal => "terminal",
        }
    }

    /// Whether this decision occupies a concurrency slot.
    pub fn occupies_slot(self) -> bool {
        matches!(
            self,
            QueueDecisionKind::Start
                | QueueDecisionKind::KeepActive
                | QueueDecisionKind::RestartStalled
        )
    }
}

/// One planned candidate. `order` is the schedule rank
/// (running set first, then starts, then waits in the order
/// they would start, then holds/terminals); decisions are
/// returned sorted by it, so the host and the UI read the
/// same queue order the planner used.
#[derive(Clone, Debug, PartialEq)]
pub struct PlannedDownload {
    pub id: u64,
    pub order: usize,
    pub kind: QueueDecisionKind,
    pub wait_reason: Option<WaitReason>,
    pub hold_reason: Option<HoldReason>,
    /// Concurrency slot for running decisions.
    pub slot: Option<usize>,
    /// Planned bandwidth share under a cap; `None` when
    /// uncapped or not running.
    pub bandwidth_bps: Option<u64>,
    pub resume: ResumeKind,
    /// Sanitised, de-collided target filename.
    pub target_filename: String,
    /// True when de-collision renamed the target.
    pub renamed: bool,
    /// For `DuplicateUrl` holds, the keeper's id.
    pub duplicate_of: Option<u64>,
    /// Earliest start time for backoff waits.
    pub not_before: Option<i64>,
    /// Estimated seconds to finish at the planned/observed
    /// rate; `None` when size or rate is unknown.
    pub eta_secs: Option<u64>,
    /// Priority tier after aging (0=low .. 3=boost, aging
    /// may raise it by at most two tiers, capped at boost).
    pub effective_tier: u8,
    /// Canonical host for per-host accounting ("" if none).
    pub host: String,
}

/// Counts/bytes roll-up of a plan: what a status line or an
/// agent facade may show without exposing URLs/filenames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueSummary {
    pub candidates: usize,
    pub start_now: usize,
    pub keep_active: usize,
    pub restart_stalled: usize,
    pub waiting: usize,
    pub held: usize,
    pub terminal: usize,
    pub duplicates_held: usize,
    pub executables_held: usize,
    pub renamed_targets: usize,
    /// Slots occupied by the running set in this plan.
    pub slots_used: usize,
    pub slots_total: usize,
    /// Distinct hosts in the running set.
    pub hosts_running: usize,
    /// Known remaining bytes across non-terminal candidates.
    pub remaining_known_bytes: u64,
    /// Unknown-size non-terminal candidates.
    pub unknown_size: usize,
    /// Disk bytes committed by the running set.
    pub disk_committed_bytes: u64,
    pub disk_budget_bytes: Option<u64>,
    /// Sum of planned shares (never above the cap).
    pub bandwidth_allocated_bps: u64,
    pub bandwidth_cap_bps: Option<u64>,
    /// Earliest `not_before` among backoff waits: when the
    /// host should next re-plan even if nothing else changes.
    pub next_retry_at: Option<i64>,
    /// Longest ETA among running downloads, when estimable.
    pub running_eta_secs: Option<u64>,
}

/// A complete plan: every input candidate accounted for
/// exactly once, in schedule order.
#[derive(Clone, Debug, PartialEq)]
pub struct QueuePlan {
    pub decisions: Vec<PlannedDownload>,
    pub summary: QueueSummary,
    /// The normalised policy the plan was made under.
    pub policy: QueuePolicy,
}

impl QueuePlan {
    pub fn decision_for(&self, id: u64) -> Option<&PlannedDownload> {
        self.decisions.iter().find(|d| d.id == id)
    }

    /// Ids the host should start now, in slot order.
    pub fn start_ids(&self) -> Vec<u64> {
        let mut starts: Vec<&PlannedDownload> = self
            .decisions
            .iter()
            .filter(|d| d.kind == QueueDecisionKind::Start)
            .collect();
        starts.sort_by_key(|d| d.slot.unwrap_or(usize::MAX));
        starts.iter().map(|d| d.id).collect()
    }
}

/// Canonical form for duplicate detection: the storable URL
/// (credentials stripped by the URL parser, hostile
/// spellings normalised) with the fragment removed, since a
/// fragment never changes the downloaded bytes. `None` for
/// URLs the queue must refuse.
pub fn canonical_queue_url(url: &str, allow_file: bool) -> Option<String> {
    let stored = storable_url(url, false)?;
    if stored.starts_with("file:") && !allow_file {
        return None;
    }
    let without_fragment = stored.split('#').next().unwrap_or(&stored);
    Some(without_fragment.to_string())
}

/// Host key for per-host accounting: the parsed host,
/// lowercased by the URL parser; `file:` URLs share the
/// empty host so local copies still respect the caps.
pub fn queue_host(url: &str) -> String {
    crate::url::parse_absolute(&crate::url::preprocess_url_input(url))
        .map(|parsed| parsed.host)
        .unwrap_or_default()
}

/// Deterministic jitter in `[0, base/4]`: an FNV-1a hash of
/// the download id and attempt count, so retries from many
/// downloads failing together spread out, while any single
/// plan stays reproducible (no RNG in the planner).
fn jitter_secs(id: u64, attempts: u32, base: i64) -> i64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in id.to_le_bytes().iter().chain(attempts.to_le_bytes().iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let spread = (base / 4).max(0) as u64;
    if spread == 0 {
        0
    } else {
        (hash % (spread + 1)) as i64
    }
}

/// Backoff before the next retry: `base * 2^(attempts-1)`,
/// capped at the policy maximum, plus deterministic jitter,
/// with a server `Retry-After` honoured as a floor (never
/// retry sooner than the origin asked, even past the cap:
/// the origin's explicit instruction wins).
pub fn retry_backoff_secs(
    id: u64,
    attempts: u32,
    retry_after_secs: Option<i64>,
    policy: &QueuePolicy,
) -> i64 {
    let policy = policy.normalized();
    let exponent = attempts.saturating_sub(1).min(20);
    let grown = policy
        .retry_base_secs
        .saturating_mul(1i64 << exponent)
        .min(policy.retry_max_secs);
    let with_jitter = grown.saturating_add(jitter_secs(id, attempts, policy.retry_base_secs));
    match retry_after_secs {
        Some(after) => with_jitter.max(after.clamp(0, MAX_RETRY_SECS)),
        None => with_jitter,
    }
}

/// Effective priority tier after aging: one tier per
/// `aging_step_secs` waited, at most +2, capped at boost.
/// Future queue times (clock skew) age by zero, never
/// negative.
pub fn effective_tier(candidate: &QueueCandidate, policy: &QueuePolicy, now: i64) -> u8 {
    let policy = policy.normalized();
    let waited = now.saturating_sub(candidate.queued_at).max(0);
    let boost = (waited / policy.aging_step_secs).min(2) as u8;
    candidate
        .priority
        .tier()
        .saturating_add(boost)
        .min(QueuePriority::Boost.tier())
}

/// Split a bandwidth cap across weighted runners.
/// Water-filling with a minimum slice: every runner first
/// gets `min_share` if the cap affords it, the remainder is
/// split by weight, and integer leftovers go to the
/// highest-weight runners first. The sum never exceeds the
/// cap; a cap too small for the minimum slice is split by
/// weight alone (the queue planner separately decides who
/// may run at all under such a cap). Empty input, zero cap
/// and zero weights are handled without panicking.
pub fn allocate_bandwidth(weights: &[u64], cap_bps: u64, min_share_bps: u64) -> Vec<u64> {
    let n = weights.len();
    if n == 0 || cap_bps == 0 {
        return vec![0; n];
    }
    let weights: Vec<u64> = weights.iter().map(|w| (*w).max(1)).collect();
    // u128: weights are unvalidated, and the exact total keeps
    // shares proportional even at u64::MAX (saturating would
    // skew the split).
    let total_weight: u128 = weights.iter().map(|w| u128::from(*w)).sum();
    let mut shares = vec![0u64; n];
    let mut remaining = cap_bps;
    let min_total = min_share_bps.saturating_mul(n as u64);
    if min_share_bps > 0 && min_total <= cap_bps {
        for share in &mut shares {
            *share = min_share_bps;
        }
        remaining -= min_total;
    }
    // Weighted split of the remainder, floor each share,
    // then hand leftover bytes out by descending weight
    // (ties by index) so the total is exact.
    let mut handed_out: u64 = 0;
    for (i, weight) in weights.iter().enumerate() {
        let extra = (remaining as u128 * u128::from(*weight) / total_weight) as u64;
        shares[i] += extra;
        handed_out += extra;
    }
    let mut leftover = remaining - handed_out;
    let mut by_weight: Vec<usize> = (0..n).collect();
    by_weight.sort_by(|a, b| weights[*b].cmp(&weights[*a]).then(a.cmp(b)));
    let mut cursor = 0;
    while leftover > 0 {
        shares[by_weight[cursor % n]] += 1;
        leftover -= 1;
        cursor += 1;
    }
    shares
}

/// De-collide a target filename against names already
/// planned: `name.ext`, then `name (2).ext`, `name (3).ext`,
/// ... Comparison is case-insensitive (Windows/macOS
/// volumes), the stem/extension split uses the last dot
/// unless it leads the name (dotfiles keep their name).
pub fn de_collide_filename(filename: &str, taken: &BTreeSet<String>) -> String {
    use std::fmt::Write as _;
    let clean = sanitize_filename(filename);
    if !taken.contains(&clean.to_ascii_lowercase()) {
        return clean;
    }
    let (stem, ext) = match clean.rfind('.') {
        Some(dot) if dot > 0 => (&clean[..dot], &clean[dot..]),
        _ => (clean.as_str(), ""),
    };
    // Probe with one reused lowercased buffer (the taken set is
    // keyed by lowercased names); only the winning candidate
    // is formatted in its original case. The old loop allocated
    // a candidate plus its lowercase for every collision.
    let stem_lower = stem.to_ascii_lowercase();
    let ext_lower = ext.to_ascii_lowercase();
    let mut probe = String::with_capacity(stem_lower.len() + ext_lower.len() + 8);
    for n in 2..=10_000u32 {
        probe.clear();
        let _ = write!(probe, "{stem_lower} ({n}){ext_lower}");
        if !taken.contains(&probe) {
            return format!("{stem} ({n}){ext}");
        }
    }
    // Pathological collision count: fall back to a name
    // that is still unique within this plan's inputs.
    format!("{stem} ({}){ext}", taken.len() + 2)
}

/// Internal per-candidate working state for one plan pass.
struct Work {
    index: usize,
    tier: u8,
    host: String,
    canonical: Option<String>,
    kind: Option<QueueDecisionKind>,
    wait_reason: Option<WaitReason>,
    hold_reason: Option<HoldReason>,
    duplicate_of: Option<u64>,
    not_before: Option<i64>,
}

impl Work {
    fn hold(&mut self, reason: HoldReason) {
        self.kind = Some(QueueDecisionKind::Hold);
        self.hold_reason = Some(reason);
    }
    fn wait(&mut self, reason: WaitReason) {
        self.kind = Some(QueueDecisionKind::Wait);
        self.wait_reason = Some(reason);
    }
}

/// Whether an active candidate is stalled: no progress for
/// at least the policy threshold and no observed throughput.
/// Without a progress signal the planner does not guess:
/// the host must supply `last_progress_at` for stall
/// detection to engage.
fn is_stalled(candidate: &QueueCandidate, policy: &QueuePolicy, now: i64) -> bool {
    if candidate.state != DownloadState::Active {
        return false;
    }
    if candidate.observed_bps.is_some_and(|bps| bps > 0) {
        return false;
    }
    match candidate.last_progress_at {
        Some(last) => now.saturating_sub(last) >= policy.stall_after_secs,
        None => false,
    }
}

/// Schedule rank for eligible candidates: effective tier
/// first (boost/aged work first), then smaller known
/// remaining size (short jobs clear slots sooner), unknown
/// sizes after known ones in the same tier, then oldest
/// queued, then id. Fully deterministic.
fn rank_key(candidate: &QueueCandidate, tier: u8) -> (std::cmp::Reverse<u8>, u8, u64, i64, u64) {
    let (unknown, remaining) = match candidate.remaining_bytes() {
        Some(bytes) => (0u8, bytes),
        None => (1u8, u64::MAX),
    };
    (
        std::cmp::Reverse(tier),
        unknown,
        remaining,
        candidate.queued_at,
        candidate.id,
    )
}

/// Plan the whole queue. Pure and deterministic: same
/// inputs, same plan, no state mutated, nothing started.
///
/// Order of the rules (each candidate gets exactly one
/// decision):
/// 1. Over-limit inputs, duplicate ids, terminal states.
/// 2. Unsafe URLs, exhausted attempts, user-paused,
///    unconfirmed executables: held.
/// 3. Duplicate canonical URLs: the highest-ranked
///    non-terminal candidate keeps the URL, later ones are
///    held pointing at it. An already-active download
///    always wins over a queued duplicate.
/// 4. Failed downloads inside their backoff window wait
///    with `not_before`; past it they are eligible again.
/// 5. Healthy/stalled active downloads keep their slots
///    first (restarting a stalled one in place), up to the
///    concurrency cap; actives beyond a shrunken cap wait
///    rather than being killed by the planner.
/// 6. Eligible queued/failed candidates start in rank
///    order while slots, per-host caps, the bandwidth
///    minimum-slice rule and the disk budget allow; the
///    first cap that refuses each one is its wait reason.
/// 7. Bandwidth shares are allocated across the final
///    running set; target filenames are de-collided in
///    schedule order across all non-terminal candidates.
pub fn plan_download_queue(
    candidates: &[QueueCandidate],
    policy: &QueuePolicy,
    now: i64,
) -> QueuePlan {
    let policy = policy.normalized();
    // Past-cap candidates are accounted as held without
    // preprocessing: canonicalizing/host-parsing every
    // input URL before the cap check cloned and parsed
    // unbounded hostile input the plan would never use.
    let mut work: Vec<Work> = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| Work {
            index,
            tier: effective_tier(candidate, &policy, now),
            host: if index < MAX_QUEUE_CANDIDATES {
                queue_host(&candidate.url)
            } else {
                String::new()
            },
            canonical: if index < MAX_QUEUE_CANDIDATES {
                canonical_queue_url(&candidate.url, policy.allow_file_urls)
            } else {
                None
            },
            kind: None,
            wait_reason: None,
            hold_reason: None,
            duplicate_of: None,
            not_before: None,
        })
        .collect();

    // 1-2. Structural holds and terminal states.
    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    for (i, candidate) in candidates.iter().enumerate() {
        if i >= MAX_QUEUE_CANDIDATES {
            work[i].hold(HoldReason::OverLimit);
            continue;
        }
        if !seen_ids.insert(candidate.id) {
            work[i].hold(HoldReason::DuplicateId);
            continue;
        }
        match candidate.state {
            DownloadState::Complete | DownloadState::Cancelled => {
                work[i].kind = Some(QueueDecisionKind::Terminal);
            }
            _ if work[i].canonical.is_none() => work[i].hold(HoldReason::UnsafeUrl),
            _ if candidate.attempts >= MAX_DOWNLOAD_ATTEMPTS
                && candidate.state == DownloadState::Failed =>
            {
                work[i].hold(HoldReason::AttemptsExhausted);
            }
            DownloadState::Paused => work[i].hold(HoldReason::Paused),
            _ if policy.hold_executables
                && candidate.is_executable()
                && !candidate.executable_confirmed =>
            {
                work[i].hold(HoldReason::ExecutableUnconfirmed);
            }
            _ => {}
        }
    }

    // 3. Duplicate canonical URLs among undecided candidates.
    // Rank order decides the keeper, except an active
    // download always keeps its URL over a queued twin.
    let mut by_url: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, w) in work.iter().enumerate() {
        if w.kind.is_none() {
            if let Some(canonical) = &w.canonical {
                by_url.entry(canonical.clone()).or_default().push(i);
            }
        }
    }
    for group in by_url.values() {
        if group.len() < 2 {
            continue;
        }
        let keeper = *group
            .iter()
            .min_by_key(|&&i| {
                let candidate = &candidates[i];
                let active = candidate.state == DownloadState::Active;
                (std::cmp::Reverse(active), rank_key(candidate, work[i].tier))
            })
            .expect("group is non-empty");
        for &i in group {
            if i != keeper {
                work[i].duplicate_of = Some(candidates[keeper].id);
                work[i].hold(HoldReason::DuplicateUrl);
            }
        }
    }

    // 4. Retry backoff for failed downloads.
    for (i, candidate) in candidates.iter().enumerate() {
        if work[i].kind.is_some() || candidate.state != DownloadState::Failed {
            continue;
        }
        let backoff = retry_backoff_secs(
            candidate.id,
            candidate.attempts,
            candidate.retry_after_secs,
            &policy,
        );
        let base = candidate.last_failure_at.unwrap_or(candidate.queued_at);
        let not_before = base.saturating_add(backoff);
        if now < not_before {
            work[i].not_before = Some(not_before);
            work[i].wait(WaitReason::Backoff);
        }
    }

    // 5-6. Fill slots: actives first (rank order), then
    // eligible queued/failed candidates (rank order).
    let mut eligible: Vec<usize> = work
        .iter()
        .filter(|w| w.kind.is_none())
        .map(|w| w.index)
        .collect();
    eligible.sort_by_key(|&i| {
        let candidate = &candidates[i];
        let active = candidate.state == DownloadState::Active;
        (std::cmp::Reverse(active), rank_key(candidate, work[i].tier))
    });

    let disk_budget = policy.disk_budget_bytes();
    let mut slots_used = 0usize;
    let mut per_host: BTreeMap<String, usize> = BTreeMap::new();
    let mut disk_committed: u64 = 0;
    // Bandwidth minimum-slice rule: under a cap, at most
    // cap/min_share runners can each get a usable slice.
    let bandwidth_runner_cap = match (policy.bandwidth_cap_bps, policy.min_share_bps) {
        (Some(cap), min_share) if min_share > 0 => {
            (usize::try_from(cap / min_share).unwrap_or(usize::MAX)).max(1)
        }
        _ => usize::MAX,
    };

    for &i in &eligible {
        let candidate = &candidates[i];
        let active = candidate.state == DownloadState::Active;
        let host_count = per_host.get(&work[i].host).copied().unwrap_or(0);
        let commitment = candidate.disk_commitment(&policy);
        // Actives already hold their bytes/slot in reality;
        // the planner never evicts them for disk or host
        // caps, only a shrunken concurrency cap or the
        // bandwidth floor can move one to Wait (host pauses
        // it) -- and even then only past the caps.
        let refusal = if slots_used >= policy.max_concurrent {
            Some(WaitReason::ConcurrencyCap)
        } else if !active && host_count >= policy.max_per_host {
            Some(WaitReason::PerHostCap)
        } else if slots_used >= bandwidth_runner_cap {
            Some(WaitReason::BandwidthCap)
        } else if !active
            && disk_budget.is_some_and(|budget| disk_committed.saturating_add(commitment) > budget)
        {
            Some(WaitReason::DiskBudget)
        } else {
            None
        };
        match refusal {
            Some(reason) => work[i].wait(reason),
            None => {
                work[i].kind = Some(if active {
                    if is_stalled(candidate, &policy, now) {
                        QueueDecisionKind::RestartStalled
                    } else {
                        QueueDecisionKind::KeepActive
                    }
                } else {
                    QueueDecisionKind::Start
                });
                slots_used += 1;
                *per_host.entry(work[i].host.clone()).or_insert(0) += 1;
                disk_committed = disk_committed.saturating_add(commitment);
            }
        }
    }

    // Schedule order: running set (rank order), waits in
    // would-start order (backoff waits by not_before first
    // among themselves after cap waits), holds, terminals.
    // Within each band, rank order; input index breaks any
    // remaining tie so the order is total.
    let band = |kind: QueueDecisionKind, wait: Option<WaitReason>| -> u8 {
        match kind {
            QueueDecisionKind::KeepActive
            | QueueDecisionKind::RestartStalled
            | QueueDecisionKind::Start => 0,
            QueueDecisionKind::Wait if wait != Some(WaitReason::Backoff) => 1,
            QueueDecisionKind::Wait => 2,
            QueueDecisionKind::Hold => 3,
            QueueDecisionKind::Terminal => 4,
        }
    };
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by_key(|&i| {
        let w = &work[i];
        let kind = w.kind.expect("every candidate decided");
        (
            band(kind, w.wait_reason),
            rank_key(&candidates[i], w.tier),
            i,
        )
    });

    // 7. Bandwidth shares across the running set, in
    // schedule order, weighted by declared priority.
    let running: Vec<usize> = order
        .iter()
        .copied()
        .filter(|&i| work[i].kind.expect("decided").occupies_slot())
        .collect();
    let shares: Vec<u64> = match policy.bandwidth_cap_bps {
        Some(cap) => {
            let weights: Vec<u64> = running
                .iter()
                .map(|&i| candidates[i].priority.weight())
                .collect();
            allocate_bandwidth(&weights, cap, policy.min_share_bps)
        }
        None => vec![0; running.len()],
    };
    let mut share_of: BTreeMap<usize, u64> = BTreeMap::new();
    let mut slot_of: BTreeMap<usize, usize> = BTreeMap::new();
    for (slot, &i) in running.iter().enumerate() {
        slot_of.insert(i, slot);
        if policy.bandwidth_cap_bps.is_some() {
            share_of.insert(i, shares[slot]);
        }
    }

    // Target filenames de-collided in schedule order across
    // non-terminal candidates (a completed file already on
    // disk is the host's unique_path concern, not the
    // queue's; two queued downloads must not plan one name).
    let mut taken: BTreeSet<String> = BTreeSet::new();
    let mut target_of: BTreeMap<usize, (String, bool)> = BTreeMap::new();
    for &i in &order {
        let kind = work[i].kind.expect("decided");
        let clean = sanitize_filename(&candidates[i].filename);
        if kind == QueueDecisionKind::Terminal || i >= MAX_QUEUE_CANDIDATES {
            // Over-limit candidates do not claim a target
            // name: de-colliding them renamed in-cap
            // candidates that shared their filename.
            target_of.insert(i, (clean, false));
            continue;
        }
        let target = de_collide_filename(&candidates[i].filename, &taken);
        let renamed = target != clean;
        taken.insert(target.to_ascii_lowercase());
        target_of.insert(i, (target, renamed));
    }

    let mut summary = QueueSummary {
        candidates: candidates.len(),
        slots_used: running.len(),
        slots_total: policy.max_concurrent,
        disk_committed_bytes: disk_committed,
        disk_budget_bytes: disk_budget,
        bandwidth_cap_bps: policy.bandwidth_cap_bps,
        ..QueueSummary::default()
    };
    let mut hosts_running: BTreeSet<&str> = BTreeSet::new();
    let mut decisions: Vec<PlannedDownload> = Vec::with_capacity(candidates.len());
    for (position, &i) in order.iter().enumerate() {
        let candidate = &candidates[i];
        let w = &work[i];
        let kind = w.kind.expect("decided");
        match kind {
            QueueDecisionKind::Start => summary.start_now += 1,
            QueueDecisionKind::KeepActive => summary.keep_active += 1,
            QueueDecisionKind::RestartStalled => summary.restart_stalled += 1,
            QueueDecisionKind::Wait => summary.waiting += 1,
            QueueDecisionKind::Hold => summary.held += 1,
            QueueDecisionKind::Terminal => summary.terminal += 1,
        }
        if w.hold_reason == Some(HoldReason::DuplicateUrl) {
            summary.duplicates_held += 1;
        }
        if w.hold_reason == Some(HoldReason::ExecutableUnconfirmed) {
            summary.executables_held += 1;
        }
        let (target_filename, renamed) = target_of[&i].clone();
        if renamed {
            summary.renamed_targets += 1;
        }
        if kind != QueueDecisionKind::Terminal {
            match candidate.remaining_bytes() {
                Some(bytes) => {
                    summary.remaining_known_bytes =
                        summary.remaining_known_bytes.saturating_add(bytes)
                }
                None => summary.unknown_size += 1,
            }
        }
        if kind.occupies_slot() {
            hosts_running.insert(w.host.as_str());
        }
        if let Some(not_before) = w.not_before {
            summary.next_retry_at = Some(match summary.next_retry_at {
                Some(current) => current.min(not_before),
                None => not_before,
            });
        }
        let bandwidth_bps = share_of.get(&i).copied();
        if let Some(share) = bandwidth_bps {
            summary.bandwidth_allocated_bps = summary.bandwidth_allocated_bps.saturating_add(share);
        }
        // ETA from the planned share when capped, else the
        // observed rate; unknown size or rate means no ETA
        // rather than a fabricated one.
        let rate = bandwidth_bps
            .filter(|share| *share > 0)
            .or(candidate.observed_bps.filter(|bps| *bps > 0));
        let eta_secs = match (kind.occupies_slot(), candidate.remaining_bytes(), rate) {
            (true, Some(remaining), Some(rate)) => Some(remaining.div_ceil(rate)),
            _ => None,
        };
        if let Some(eta) = eta_secs {
            summary.running_eta_secs = Some(match summary.running_eta_secs {
                Some(current) => current.max(eta),
                None => eta,
            });
        }
        decisions.push(PlannedDownload {
            id: candidate.id,
            order: position,
            kind,
            wait_reason: w.wait_reason,
            hold_reason: w.hold_reason,
            slot: slot_of.get(&i).copied(),
            bandwidth_bps,
            resume: resume_kind(candidate),
            target_filename,
            renamed,
            duplicate_of: w.duplicate_of,
            not_before: w.not_before,
            eta_secs,
            effective_tier: w.tier,
            host: w.host.clone(),
        });
    }
    summary.hosts_running = hosts_running.len();

    QueuePlan {
        decisions,
        summary,
        policy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn de_collide_many_collisions_pin_numbering() {
        let mut taken = std::collections::BTreeSet::new();
        taken.insert("report.pdf".to_string());
        for n in 2..50 {
            taken.insert(format!("report ({n}).pdf"));
        }
        assert_eq!(de_collide_filename("Report.PDF", &taken), "Report (50).PDF");
        assert_eq!(de_collide_filename("fresh.txt", &taken), "fresh.txt");
    }

    fn cand(id: u64, url: &str) -> QueueCandidate {
        QueueCandidate {
            id,
            url: url.to_string(),
            filename: format!("file{id}.zip"),
            state: DownloadState::Queued,
            total_bytes: Some(1_000_000),
            received_bytes: 0,
            attempts: 0,
            priority: QueuePriority::Normal,
            queued_at: 1_000,
            last_progress_at: None,
            last_failure_at: None,
            retry_after_secs: None,
            observed_bps: None,
            executable_confirmed: false,
            has_strong_validator: false,
        }
    }

    fn kind(plan: &QueuePlan, id: u64) -> QueueDecisionKind {
        plan.decision_for(id).expect("decision").kind
    }

    #[test]
    fn policy_normalizes_to_sane_bounds() {
        let wild = QueuePolicy {
            max_concurrent: 0,
            max_per_host: 99,
            bandwidth_cap_bps: Some(0),
            stall_after_secs: -5,
            retry_base_secs: 0,
            retry_max_secs: 1,
            aging_step_secs: 0,
            ..QueuePolicy::default()
        }
        .normalized();
        assert_eq!(wild.max_concurrent, MIN_CONCURRENT);
        assert_eq!(wild.max_per_host, MIN_CONCURRENT);
        assert_eq!(wild.bandwidth_cap_bps, Some(1));
        assert_eq!(wild.stall_after_secs, 1);
        assert_eq!(wild.retry_base_secs, 1);
        assert!(wild.retry_max_secs >= wild.retry_base_secs);
        assert_eq!(wild.aging_step_secs, 1);
        assert_eq!(wild.normalized(), wild, "normalization is idempotent");
        let huge = QueuePolicy {
            max_concurrent: 10_000,
            ..QueuePolicy::default()
        }
        .normalized();
        assert_eq!(huge.max_concurrent, MAX_CONCURRENT);
    }

    #[test]
    fn concurrency_cap_starts_highest_rank_first() {
        let mut low = cand(1, "https://a.example/1");
        low.priority = QueuePriority::Low;
        let mut boost = cand(2, "https://b.example/2");
        boost.priority = QueuePriority::Boost;
        let normal = cand(3, "https://c.example/3");
        let policy = QueuePolicy {
            max_concurrent: 2,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&[low, boost, normal], &policy, 2_000);
        assert_eq!(plan.start_ids(), vec![2, 3]);
        assert_eq!(kind(&plan, 1), QueueDecisionKind::Wait);
        assert_eq!(
            plan.decision_for(1).unwrap().wait_reason,
            Some(WaitReason::ConcurrencyCap)
        );
        assert_eq!(plan.summary.slots_used, 2);
        assert_eq!(plan.summary.start_now, 2);
        assert_eq!(plan.summary.waiting, 1);
    }

    #[test]
    fn per_host_cap_lets_other_hosts_run() {
        let candidates = vec![
            cand(1, "https://same.example/a"),
            cand(2, "https://same.example/b"),
            cand(3, "https://same.example/c"),
            cand(4, "https://other.example/d"),
        ];
        let policy = QueuePolicy {
            max_concurrent: 4,
            max_per_host: 2,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&candidates, &policy, 2_000);
        assert_eq!(kind(&plan, 1), QueueDecisionKind::Start);
        assert_eq!(kind(&plan, 2), QueueDecisionKind::Start);
        assert_eq!(kind(&plan, 4), QueueDecisionKind::Start);
        assert_eq!(
            plan.decision_for(3).unwrap().wait_reason,
            Some(WaitReason::PerHostCap)
        );
        assert_eq!(plan.summary.hosts_running, 2);
    }

    #[test]
    fn aging_prevents_starvation() {
        let mut old_low = cand(1, "https://a.example/old");
        old_low.priority = QueuePriority::Low;
        old_low.queued_at = 0;
        let mut fresh_high = cand(2, "https://b.example/new");
        fresh_high.priority = QueuePriority::High;
        fresh_high.queued_at = 10_000;
        let policy = QueuePolicy {
            max_concurrent: 1,
            aging_step_secs: 600,
            ..QueuePolicy::default()
        };
        // Old low aged +2 tiers (capped) to tier 2, tying the
        // fresh high; smaller/older tie-breaks pick the old one.
        let plan = plan_download_queue(&[fresh_high, old_low], &policy, 10_000);
        assert_eq!(plan.start_ids(), vec![1]);
        assert_eq!(plan.decision_for(1).unwrap().effective_tier, 2);
        // Clock skew: queued in the future ages by zero.
        let mut future = cand(3, "https://c.example/f");
        future.queued_at = 99_999;
        assert_eq!(effective_tier(&future, &policy, 10_000), 1);
    }

    #[test]
    fn smaller_known_download_wins_same_tier() {
        let mut big = cand(1, "https://a.example/big");
        big.total_bytes = Some(900_000_000);
        let mut small = cand(2, "https://b.example/small");
        small.total_bytes = Some(10_000);
        let mut unknown = cand(3, "https://c.example/unknown");
        unknown.total_bytes = None;
        let policy = QueuePolicy {
            max_concurrent: 1,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&[big, unknown, small], &policy, 2_000);
        assert_eq!(plan.start_ids(), vec![2]);
        assert_eq!(plan.summary.unknown_size, 1);
    }

    #[test]
    fn active_downloads_keep_slots_before_queued() {
        let mut active = cand(1, "https://a.example/active");
        active.state = DownloadState::Active;
        active.priority = QueuePriority::Low;
        let mut boost = cand(2, "https://b.example/boost");
        boost.priority = QueuePriority::Boost;
        let policy = QueuePolicy {
            max_concurrent: 1,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&[boost, active], &policy, 2_000);
        assert_eq!(kind(&plan, 1), QueueDecisionKind::KeepActive);
        assert_eq!(kind(&plan, 2), QueueDecisionKind::Wait);
    }

    #[test]
    fn stalled_active_restarts_in_place_healthy_does_not() {
        let mut stalled = cand(1, "https://a.example/stalled");
        stalled.state = DownloadState::Active;
        stalled.received_bytes = 500_000;
        stalled.has_strong_validator = true;
        stalled.last_progress_at = Some(1_000);
        let mut healthy = cand(2, "https://b.example/healthy");
        healthy.state = DownloadState::Active;
        healthy.last_progress_at = Some(1_000);
        healthy.observed_bps = Some(50_000);
        let mut no_signal = cand(3, "https://c.example/quiet");
        no_signal.state = DownloadState::Active;
        let plan = plan_download_queue(
            &[stalled, healthy, no_signal],
            &QueuePolicy::default(),
            1_000 + DEFAULT_STALL_AFTER_SECS,
        );
        assert_eq!(kind(&plan, 1), QueueDecisionKind::RestartStalled);
        assert_eq!(
            plan.decision_for(1).unwrap().resume,
            ResumeKind::Range { from: 500_000 }
        );
        assert_eq!(kind(&plan, 2), QueueDecisionKind::KeepActive);
        // No progress signal: planner does not guess a stall.
        assert_eq!(kind(&plan, 3), QueueDecisionKind::KeepActive);
        assert_eq!(plan.summary.restart_stalled, 1);
    }

    #[test]
    fn bandwidth_shares_are_weighted_exact_and_capped() {
        let shares = allocate_bandwidth(&[4, 2, 1], 700_000, 16_384);
        assert_eq!(shares.iter().sum::<u64>(), 700_000);
        assert!(shares[0] > shares[1] && shares[1] > shares[2]);
        assert!(shares.iter().all(|s| *s >= 16_384));
        // Cap below the minimum-slice total: weighted split,
        // still exact, nobody negative or over cap.
        let tight = allocate_bandwidth(&[1, 1, 1], 100, 16_384);
        assert_eq!(tight.iter().sum::<u64>(), 100);
        assert_eq!(allocate_bandwidth(&[], 100, 10), Vec::<u64>::new());
        assert_eq!(allocate_bandwidth(&[1, 2], 0, 10), vec![0, 0]);
        assert_eq!(allocate_bandwidth(&[0, 0], 100, 0).iter().sum::<u64>(), 100);
    }

    #[test]
    fn bandwidth_extreme_weights_split_exactly() {
        // Weights are an unvalidated pub slice: two u64::MAX
        // weights must split the cap evenly, not panic summing
        // the total weight.
        assert_eq!(
            allocate_bandwidth(&[u64::MAX, u64::MAX], 100, 0),
            vec![50, 50]
        );
        assert_eq!(allocate_bandwidth(&[u64::MAX, 1], 100, 0), vec![100, 0]);
    }

    #[test]
    fn bandwidth_min_slice_limits_runners() {
        let candidates = vec![
            cand(1, "https://a.example/1"),
            cand(2, "https://b.example/2"),
            cand(3, "https://c.example/3"),
        ];
        let policy = QueuePolicy {
            max_concurrent: 4,
            bandwidth_cap_bps: Some(32 * 1024),
            min_share_bps: 16 * 1024,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&candidates, &policy, 2_000);
        assert_eq!(plan.summary.start_now, 2);
        assert_eq!(
            plan.decisions
                .iter()
                .find(|d| d.kind == QueueDecisionKind::Wait)
                .unwrap()
                .wait_reason,
            Some(WaitReason::BandwidthCap)
        );
        assert_eq!(plan.summary.bandwidth_allocated_bps, 32 * 1024);
        // A cap below one minimum slice still runs one
        // download rather than deadlocking the queue.
        let tiny = QueuePolicy {
            bandwidth_cap_bps: Some(1_024),
            ..policy
        };
        let plan = plan_download_queue(&candidates, &tiny, 2_000);
        assert_eq!(plan.summary.start_now, 1);
        assert_eq!(plan.summary.bandwidth_allocated_bps, 1_024);
    }

    #[test]
    fn disk_budget_blocks_starts_it_cannot_store() {
        let mut big = cand(1, "https://a.example/big");
        big.total_bytes = Some(800);
        let mut small = cand(2, "https://b.example/small");
        small.total_bytes = Some(100);
        let mut unknown = cand(3, "https://c.example/unknown");
        unknown.total_bytes = None;
        let policy = QueuePolicy {
            max_concurrent: 4,
            disk_free_bytes: Some(1_000),
            disk_reserve_bytes: 100,
            unknown_size_allowance_bytes: 500,
            ..QueuePolicy::default()
        };
        // Budget 900: big (800) starts, small (100) fits
        // exactly, unknown (500 allowance) does not.
        let plan = plan_download_queue(&[unknown, small, big], &policy, 2_000);
        assert_eq!(kind(&plan, 1), QueueDecisionKind::Start);
        assert_eq!(kind(&plan, 2), QueueDecisionKind::Start);
        assert_eq!(
            plan.decision_for(3).unwrap().wait_reason,
            Some(WaitReason::DiskBudget)
        );
        assert_eq!(plan.summary.disk_budget_bytes, Some(900));
        assert_eq!(plan.summary.disk_committed_bytes, 900);
        // No measurement, no invented budget.
        let unmeasured = QueuePolicy {
            disk_free_bytes: None,
            ..policy
        };
        let plan = plan_download_queue(&[cand(9, "https://a.example/x")], &unmeasured, 2_000);
        assert_eq!(plan.summary.disk_budget_bytes, None);
        assert_eq!(kind(&plan, 9), QueueDecisionKind::Start);
    }

    #[test]
    fn backoff_grows_caps_jitters_and_honours_retry_after() {
        let policy = QueuePolicy::default();
        let first = retry_backoff_secs(7, 1, None, &policy);
        let second = retry_backoff_secs(7, 2, None, &policy);
        let later = retry_backoff_secs(7, 5, None, &policy);
        assert!(first >= DEFAULT_RETRY_BASE_SECS);
        assert!(second > first && later > second);
        let capped = retry_backoff_secs(7, 20, None, &policy);
        assert!(capped <= DEFAULT_RETRY_MAX_SECS + DEFAULT_RETRY_BASE_SECS / 4);
        // Deterministic: same inputs, same backoff.
        assert_eq!(first, retry_backoff_secs(7, 1, None, &policy));
        // Retry-After is a floor, even past the cap.
        assert_eq!(retry_backoff_secs(7, 1, Some(7_200), &policy), 7_200);
        // Different ids spread (jitter actually varies).
        let spread: BTreeSet<i64> = (0..32)
            .map(|id| retry_backoff_secs(id, 1, None, &policy))
            .collect();
        assert!(spread.len() > 1);
    }

    #[test]
    fn failed_download_waits_out_backoff_then_is_eligible() {
        let mut failed = cand(1, "https://a.example/flaky");
        failed.state = DownloadState::Failed;
        failed.attempts = 1;
        failed.last_failure_at = Some(2_000);
        let policy = QueuePolicy::default();
        let early = plan_download_queue(&[failed.clone()], &policy, 2_010);
        assert_eq!(kind(&early, 1), QueueDecisionKind::Wait);
        assert_eq!(
            early.decision_for(1).unwrap().wait_reason,
            Some(WaitReason::Backoff)
        );
        let not_before = early.decision_for(1).unwrap().not_before.unwrap();
        assert!(not_before > 2_010);
        assert_eq!(early.summary.next_retry_at, Some(not_before));
        let later = plan_download_queue(&[failed], &policy, not_before);
        assert_eq!(kind(&later, 1), QueueDecisionKind::Start);
    }

    #[test]
    fn attempts_exhausted_and_paused_and_terminal_are_not_started() {
        let mut exhausted = cand(1, "https://a.example/dead");
        exhausted.state = DownloadState::Failed;
        exhausted.attempts = MAX_DOWNLOAD_ATTEMPTS;
        exhausted.last_failure_at = Some(0);
        let mut paused = cand(2, "https://b.example/paused");
        paused.state = DownloadState::Paused;
        let mut done = cand(3, "https://c.example/done");
        done.state = DownloadState::Complete;
        let mut cancelled = cand(4, "https://d.example/no");
        cancelled.state = DownloadState::Cancelled;
        let plan = plan_download_queue(
            &[exhausted, paused, done, cancelled],
            &QueuePolicy::default(),
            100_000,
        );
        assert_eq!(
            plan.decision_for(1).unwrap().hold_reason,
            Some(HoldReason::AttemptsExhausted)
        );
        assert_eq!(
            plan.decision_for(2).unwrap().hold_reason,
            Some(HoldReason::Paused)
        );
        assert_eq!(kind(&plan, 3), QueueDecisionKind::Terminal);
        assert_eq!(kind(&plan, 4), QueueDecisionKind::Terminal);
        assert_eq!(plan.summary.slots_used, 0);
    }

    #[test]
    fn duplicate_urls_hold_later_copies_credentials_and_fragment_ignored() {
        let keeper = cand(1, "https://a.example/file.bin");
        let twin = cand(2, "https://user:secret@a.example/file.bin#section");
        let other = cand(3, "https://a.example/other.bin?x=1");
        let plan = plan_download_queue(&[twin, other, keeper], &QueuePolicy::default(), 2_000);
        let held = plan
            .decisions
            .iter()
            .find(|d| d.hold_reason == Some(HoldReason::DuplicateUrl))
            .expect("one duplicate held");
        assert_eq!(plan.summary.duplicates_held, 1);
        assert!(held.duplicate_of.is_some());
        assert_ne!(held.id, held.duplicate_of.unwrap());
        // Query strings do distinguish downloads.
        assert_eq!(kind(&plan, 3), QueueDecisionKind::Start);
    }

    #[test]
    fn active_download_wins_duplicate_over_queued_twin() {
        let mut queued = cand(1, "https://a.example/file.bin");
        queued.priority = QueuePriority::Boost;
        let mut active = cand(2, "https://a.example/file.bin");
        active.state = DownloadState::Active;
        active.priority = QueuePriority::Low;
        let plan = plan_download_queue(&[queued, active], &QueuePolicy::default(), 2_000);
        assert_eq!(kind(&plan, 2), QueueDecisionKind::KeepActive);
        assert_eq!(plan.decision_for(1).unwrap().duplicate_of, Some(2));
    }

    #[test]
    fn unsafe_urls_and_unconfirmed_executables_are_held() {
        let script = cand(1, "javascript:alert(1)");
        let data = cand(2, "data:text/plain;base64,SGVsbG8=");
        let local = cand(3, "file:///etc/passwd");
        let mut exe = cand(4, "https://a.example/setup.exe");
        exe.filename = "setup.exe".to_string();
        let mut confirmed = cand(5, "https://b.example/tool.msi");
        confirmed.filename = "tool.msi".to_string();
        confirmed.executable_confirmed = true;
        let plan = plan_download_queue(
            &[script, data, local, exe, confirmed],
            &QueuePolicy::default(),
            2_000,
        );
        for id in [1, 2, 3] {
            assert_eq!(
                plan.decision_for(id).unwrap().hold_reason,
                Some(HoldReason::UnsafeUrl),
                "id {id}"
            );
        }
        assert_eq!(
            plan.decision_for(4).unwrap().hold_reason,
            Some(HoldReason::ExecutableUnconfirmed)
        );
        assert_eq!(kind(&plan, 5), QueueDecisionKind::Start);
        assert_eq!(plan.summary.executables_held, 1);
        // file: allowed only when the policy says so.
        let allowing = QueuePolicy {
            allow_file_urls: true,
            ..QueuePolicy::default()
        };
        let plan = plan_download_queue(&[cand(3, "file:///tmp/a.bin")], &allowing, 2_000);
        assert_eq!(kind(&plan, 3), QueueDecisionKind::Start);
    }

    #[test]
    fn filename_collisions_are_renamed_deterministically() {
        let mut a = cand(1, "https://a.example/report.pdf");
        a.filename = "report.pdf".to_string();
        let mut b = cand(2, "https://b.example/report.pdf");
        b.filename = "Report.PDF".to_string();
        let mut c = cand(3, "https://c.example/report.pdf");
        c.filename = "report.pdf".to_string();
        let plan = plan_download_queue(&[a, b, c], &QueuePolicy::default(), 2_000);
        let names: Vec<&str> = plan
            .decisions
            .iter()
            .map(|d| d.target_filename.as_str())
            .collect();
        assert_eq!(names.len(), 3);
        let lowered: BTreeSet<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        assert_eq!(
            lowered.len(),
            3,
            "targets unique case-insensitively: {names:?}"
        );
        assert_eq!(plan.summary.renamed_targets, 2);
        // Dotfiles and extensionless names de-collide sanely.
        let mut taken = BTreeSet::new();
        // sanitize_filename strips the leading dot, so the
        // planned target is the sanitised form, de-collided.
        taken.insert("gitignore".to_string());
        assert_eq!(de_collide_filename(".gitignore", &taken), "gitignore (2)");
        taken.insert("archive".to_string());
        assert_eq!(de_collide_filename("archive", &taken), "archive (2)");
        taken.insert("a.tar.gz".to_string());
        assert_eq!(de_collide_filename("a.tar.gz", &taken), "a.tar (2).gz");
    }

    #[test]
    fn resume_kinds_follow_validator_and_held_bytes() {
        let mut fresh = cand(1, "https://a.example/1");
        fresh.received_bytes = 0;
        fresh.has_strong_validator = true;
        let mut ranged = cand(2, "https://b.example/2");
        ranged.received_bytes = 400_000;
        ranged.has_strong_validator = true;
        let mut untrusted = cand(3, "https://c.example/3");
        untrusted.received_bytes = 400_000;
        let mut verify = cand(4, "https://d.example/4");
        verify.received_bytes = 1_000_000;
        let plan = plan_download_queue(
            &[fresh, ranged, untrusted, verify],
            &QueuePolicy::default(),
            2_000,
        );
        assert_eq!(plan.decision_for(1).unwrap().resume, ResumeKind::Fresh);
        assert_eq!(
            plan.decision_for(2).unwrap().resume,
            ResumeKind::Range { from: 400_000 }
        );
        assert_eq!(plan.decision_for(3).unwrap().resume, ResumeKind::Fresh);
        assert_eq!(plan.decision_for(4).unwrap().resume, ResumeKind::VerifyOnly);
    }

    #[test]
    fn eta_uses_share_then_observed_and_never_fabricates() {
        let mut observed = cand(1, "https://a.example/1");
        observed.total_bytes = Some(100_000);
        observed.observed_bps = Some(10_000);
        let mut unknown = cand(2, "https://b.example/2");
        unknown.total_bytes = None;
        unknown.observed_bps = Some(10_000);
        let mut no_rate = cand(3, "https://c.example/3");
        no_rate.total_bytes = Some(100_000);
        let plan = plan_download_queue(
            &[observed, unknown, no_rate],
            &QueuePolicy::default(),
            2_000,
        );
        assert_eq!(plan.decision_for(1).unwrap().eta_secs, Some(10));
        assert_eq!(plan.decision_for(2).unwrap().eta_secs, None);
        assert_eq!(plan.decision_for(3).unwrap().eta_secs, None);
        assert_eq!(plan.summary.running_eta_secs, Some(10));
    }

    #[test]
    fn every_candidate_accounted_once_and_order_is_total() {
        let mut candidates: Vec<QueueCandidate> = (0..40)
            .map(|i| cand(i, &format!("https://h{}.example/f{i}", i % 5)))
            .collect();
        candidates[3].state = DownloadState::Active;
        candidates[4].state = DownloadState::Paused;
        candidates[5].state = DownloadState::Complete;
        candidates[6].url = "javascript:x".to_string();
        let plan = plan_download_queue(&candidates, &QueuePolicy::default(), 2_000);
        assert_eq!(plan.decisions.len(), candidates.len());
        let orders: BTreeSet<usize> = plan.decisions.iter().map(|d| d.order).collect();
        assert_eq!(orders.len(), candidates.len());
        let ids: BTreeSet<u64> = plan.decisions.iter().map(|d| d.id).collect();
        assert_eq!(ids.len(), candidates.len());
        let s = &plan.summary;
        assert_eq!(
            s.start_now + s.keep_active + s.restart_stalled + s.waiting + s.held + s.terminal,
            candidates.len()
        );
        assert!(s.slots_used <= s.slots_total);
        // Deterministic: planning again yields the same plan.
        let again = plan_download_queue(&candidates, &QueuePolicy::default(), 2_000);
        assert_eq!(plan, again);
    }

    #[test]
    fn over_limit_and_duplicate_ids_are_held_not_dropped() {
        let candidates: Vec<QueueCandidate> = (0..MAX_QUEUE_CANDIDATES as u64 + 3)
            .map(|i| cand(i, &format!("https://h.example/f{i}")))
            .collect();
        let plan = plan_download_queue(&candidates, &QueuePolicy::default(), 2_000);
        assert_eq!(plan.decisions.len(), candidates.len());
        assert_eq!(
            plan.decisions
                .iter()
                .filter(|d| d.hold_reason == Some(HoldReason::OverLimit))
                .count(),
            3
        );
        let dup = vec![
            cand(1, "https://a.example/1"),
            cand(1, "https://b.example/2"),
        ];
        let plan = plan_download_queue(&dup, &QueuePolicy::default(), 2_000);
        assert_eq!(
            plan.decisions
                .iter()
                .filter(|d| d.hold_reason == Some(HoldReason::DuplicateId))
                .count(),
            1
        );
    }

    #[test]
    fn from_download_derives_validator_and_fields() {
        let download = Download {
            id: 9,
            filename: "a.bin".to_string(),
            source_url: "https://a.example/a.bin".to_string(),
            total_bytes: Some(10),
            received_bytes: 4,
            state: DownloadState::Paused,
            started: 5,
            error: None,
            saved_path: None,
            etag: Some("\"strong\"".to_string()),
            last_modified: None,
            attempts: 1,
            sha256: None,
            expected_sha256: None,
        };
        let candidate = QueueCandidate::from_download(&download, QueuePriority::High, 100);
        assert!(candidate.has_strong_validator);
        assert_eq!(candidate.remaining_bytes(), Some(6));
        let mut weak = download.clone();
        weak.etag = Some("W/\"weak\"".to_string());
        let candidate = QueueCandidate::from_download(&weak, QueuePriority::Normal, 100);
        assert!(!candidate.has_strong_validator);
    }

    #[test]
    fn canonical_url_and_host_rules() {
        assert_eq!(
            canonical_queue_url("https://User@A.Example:443/f#frag", false).as_deref(),
            Some("https://a.example/f")
        );
        assert_eq!(canonical_queue_url("javascript:x", false), None);
        assert_eq!(canonical_queue_url("file:///tmp/a", false), None);
        assert!(canonical_queue_url("file:///tmp/a", true).is_some());
        assert_eq!(queue_host("https://a.example:8443/f"), "a.example");
        assert_eq!(queue_host("not a url"), "");
    }

    #[test]
    fn empty_queue_plans_cleanly() {
        let plan = plan_download_queue(&[], &QueuePolicy::default(), 2_000);
        assert!(plan.decisions.is_empty());
        assert_eq!(plan.summary.candidates, 0);
        assert_eq!(plan.summary.next_retry_at, None);
        assert!(plan.start_ids().is_empty());
    }

    #[test]
    fn chief1011_over_limit_candidates_not_preprocessed_or_renaming() {
        // One in-cap candidate sharing a filename with the
        // over-limit tail: the tail must not claim the name
        // (renaming the in-cap download) and carries no
        // parsed host.
        let mut candidates: Vec<QueueCandidate> = (1..=MAX_QUEUE_CANDIDATES as u64)
            .map(|id| cand(id, &format!("https://h{id}.example/f.zip")))
            .collect();
        candidates[0].filename = "shared.zip".into();
        candidates[0].state = DownloadState::Paused;
        let mut over = cand(9_999, "https://over.example/f.zip");
        over.filename = "shared.zip".into();
        // Ranked ahead of the in-cap held candidate, so it
        // would claim the shared name first if de-collided.
        over.priority = QueuePriority::Boost;
        candidates.push(over);
        let plan = plan_download_queue(&candidates, &QueuePolicy::default(), 2_000);
        let first = plan.decision_for(1).unwrap();
        assert_eq!(first.target_filename, "shared.zip");
        assert!(!first.renamed);
        let over = plan.decision_for(9_999).unwrap();
        assert_eq!(over.kind, QueueDecisionKind::Hold);
        assert_eq!(over.hold_reason, Some(HoldReason::OverLimit));
        assert!(over.host.is_empty());
        assert!(!over.renamed);
    }
}
