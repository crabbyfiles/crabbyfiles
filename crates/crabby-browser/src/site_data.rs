//! Site-data planner (Leap-14): the unified per-site storage
//! accounting, quota and cleanup layer above the individual
//! stores.
//!
//! What already existed before this module: the cookie jar and
//! HTTP cache in [`crate::netstate`] (per-domain cookie caps,
//! cache LRU), `localStorage` in [`crate::storage`] (5 MiB
//! per-origin quota, 64 MiB total), per-site permission
//! decisions with expiry in [`crate::permissions`] /
//! [`crate::permission_planner`], and the all-or-nothing
//! clear-data selection in [`crate::tools`]. What was missing
//! was everything that sees a site's data as one surface, the
//! way mainstream browsers' "Site data / Cookies and site
//! data" settings do:
//!
//! * one usage rollup per origin and per site (registrable
//!   domain approximation) across every bucket -- cookies,
//!   local storage, IndexedDB, Cache Storage, service-worker
//!   registrations and the HTTP cache -- so "how much does
//!   this site store?" has one answer;
//! * quota policy at three levels (per-bucket, per-origin,
//!   global budget) with a write planner: a new write is
//!   allowed, allowed after evicting named colder buckets of
//!   the same origin, or denied -- never silently over quota;
//! * third-party partitioning: data an embedded origin stored
//!   under a top-level site is accounted separately from its
//!   first-party data, and unpartitioned third-party writes
//!   are denied when the policy requires partitioning;
//! * expiry and inactivity cleanup planning: expired buckets,
//!   sites with no user interaction inside the inactivity
//!   window (the Safari-ITP-style purge), clear-on-exit, and
//!   quota-pressure LRU eviction, all as one deterministic
//!   plan naming every entry kept or deleted and why;
//! * persistence protection: an origin the user granted
//!   persistent storage to is never evicted or inactivity-
//!   purged by a plan (manual clear still can, and says so).
//!
//! Honest planner only: this module reads no store, deletes
//! nothing and exposes no stored values -- inputs are counts
//! and byte totals the host measured, outputs are decisions
//! the host executes against the real stores and re-plans
//! after. All times are caller-supplied Unix seconds, so
//! plans are reproducible in tests. Fail-closed: an entry
//! whose origin does not strictly canonicalize (or carries
//! credentials), whose timestamps are implausible, or that
//! exceeds the input bounds is refused with a reason and
//! never counted toward usage or scheduled for deletion --
//! a planner must not delete what it cannot identify.

use std::collections::{BTreeMap, BTreeSet};

use crate::permission_planner::{canonical_origin, parent_origins};

/// Hard bound on entries in one plan, so a hostile or buggy
/// host inventory cannot make planning unbounded.
pub const MAX_SITE_DATA_ENTRIES: usize = 4096;
/// Refusals recorded per normalize pass. The entry cap
/// bounds accepted entries, but a hostile inventory could
/// still force one refusal record per input entry
/// (millions); past this bound the list is truncated,
/// entries are still refused, and the omitted count is
/// reported (`refused_omitted`) so consumers can tell a
/// complete refusal list from a truncated one.
pub const MAX_REFUSED_ENTRIES: usize = 4096;
/// Sanity cap on one bucket's reported size (1 TiB). A store
/// claiming more is corrupt, not large.
pub const MAX_ENTRY_BYTES: u64 = 1 << 40;
/// Sanity cap on one bucket's reported item count.
pub const MAX_ENTRY_ITEMS: u64 = 10_000_000;
/// How far into the future a timestamp may sit (clock skew)
/// before the entry is refused as implausible.
pub const MAX_CLOCK_SKEW_SECS: i64 = 3600;
/// Default per-origin quota across all buckets (64 MiB).
pub const DEFAULT_ORIGIN_QUOTA_BYTES: u64 = 64 * 1024 * 1024;
/// Default global budget across all origins (512 MiB).
pub const DEFAULT_GLOBAL_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// Default inactivity purge window: no user interaction for
/// 30 days. `0` in the policy disables the purge.
pub const DEFAULT_INACTIVE_PURGE_SECS: i64 = 30 * 86400;
/// Policy clamps: a quota below this is a configuration error
/// that would deny every write; above the ceiling it is not
/// a quota at all.
pub const MIN_QUOTA_BYTES: u64 = 64 * 1024;
pub const MAX_QUOTA_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_INACTIVE_PURGE_SECS: i64 = 10 * 365 * 86400;

/// One storage bucket a site can hold data in. The planner
/// treats buckets uniformly for accounting and differently
/// for eviction order and per-bucket caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BucketKind {
    Cookies,
    LocalStorage,
    IndexedDb,
    CacheStorage,
    ServiceWorker,
    HttpCache,
}

impl BucketKind {
    pub fn name(self) -> &'static str {
        match self {
            BucketKind::Cookies => "cookies",
            BucketKind::LocalStorage => "local_storage",
            BucketKind::IndexedDb => "indexed_db",
            BucketKind::CacheStorage => "cache_storage",
            BucketKind::ServiceWorker => "service_worker",
            BucketKind::HttpCache => "http_cache",
        }
    }

    pub fn from_name(name: &str) -> Option<BucketKind> {
        Some(match name {
            "cookies" => BucketKind::Cookies,
            "local_storage" => BucketKind::LocalStorage,
            "indexed_db" => BucketKind::IndexedDb,
            "cache_storage" => BucketKind::CacheStorage,
            "service_worker" => BucketKind::ServiceWorker,
            "http_cache" => BucketKind::HttpCache,
            _ => return None,
        })
    }

    pub const ALL: [BucketKind; 6] = [
        BucketKind::Cookies,
        BucketKind::LocalStorage,
        BucketKind::IndexedDb,
        BucketKind::CacheStorage,
        BucketKind::ServiceWorker,
        BucketKind::HttpCache,
    ];

    /// Built-in per-bucket cap, where the underlying store
    /// already enforces one (cookies via the jar's count caps
    /// are byte-bounded here at 180 x 4 KiB; local storage
    /// matches [`crate::storage`]'s 5 MiB). `None` = bounded
    /// only by the origin quota.
    pub fn builtin_cap_bytes(self) -> Option<u64> {
        match self {
            BucketKind::Cookies => Some(180 * 4096),
            BucketKind::LocalStorage => Some(crate::storage::MAX_STORAGE_BYTES_PER_ORIGIN as u64),
            _ => None,
        }
    }

    /// Eviction preference under quota pressure: rebuildable
    /// caches go first, user-meaningful storage last. Cookies
    /// are never eviction candidates (deleting them logs the
    /// user out; the jar's own caps govern them).
    fn eviction_rank(self) -> Option<u8> {
        match self {
            BucketKind::HttpCache => Some(0),
            BucketKind::CacheStorage => Some(1),
            BucketKind::ServiceWorker => Some(2),
            BucketKind::IndexedDb => Some(3),
            BucketKind::LocalStorage => Some(4),
            BucketKind::Cookies => None,
        }
    }
}

/// One measured bucket of one origin, as reported by the
/// host. Counts and bytes only -- never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteDataEntry {
    /// Origin as reported; strictly canonicalized by the
    /// planner, refused if it does not canonicalize.
    pub origin: String,
    pub bucket: BucketKind,
    pub bytes: u64,
    pub item_count: u64,
    /// Last read or write of this bucket, Unix seconds.
    pub last_accessed: i64,
    /// Last user interaction with the origin as a top-level
    /// site, if ever. Drives the inactivity purge; embedded
    /// (partitioned) data normally has none.
    pub last_interaction: Option<i64>,
    /// Top-level site this data is partitioned under, for
    /// third-party storage. `None` = first-party.
    pub partitioned_under: Option<String>,
    /// The user granted this origin persistent storage:
    /// exempt from eviction and inactivity purge.
    pub persistent_granted: bool,
    /// Bucket-level expiry (e.g. the latest cookie expiry),
    /// if the store reports one.
    pub expires_at: Option<i64>,
}

impl SiteDataEntry {
    pub fn new(origin: &str, bucket: BucketKind, bytes: u64, last_accessed: i64) -> Self {
        Self {
            origin: origin.to_string(),
            bucket,
            bytes,
            item_count: 0,
            last_accessed,
            last_interaction: None,
            partitioned_under: None,
            persistent_granted: false,
            expires_at: None,
        }
    }
}

/// Planner policy. Defaults mirror mainstream browsers:
/// 64 MiB per origin, 512 MiB global, third-party data must
/// be partitioned, 30-day inactivity purge, no clear-on-exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteDataPolicy {
    pub origin_quota_bytes: u64,
    pub global_budget_bytes: u64,
    /// Per-bucket cap overrides; a bucket absent here uses
    /// its built-in cap (if any).
    pub bucket_caps: BTreeMap<BucketKind, u64>,
    pub require_partitioning: bool,
    /// `0` disables the inactivity purge.
    pub inactive_purge_secs: i64,
    pub clear_on_exit: bool,
    /// Origins (canonicalized by the planner) whose data a
    /// periodic/quota plan must never delete. Manual clear
    /// of a named site still overrides, and says so.
    pub protected_origins: BTreeSet<String>,
}

impl Default for SiteDataPolicy {
    fn default() -> Self {
        Self {
            origin_quota_bytes: DEFAULT_ORIGIN_QUOTA_BYTES,
            global_budget_bytes: DEFAULT_GLOBAL_BUDGET_BYTES,
            bucket_caps: BTreeMap::new(),
            require_partitioning: true,
            inactive_purge_secs: DEFAULT_INACTIVE_PURGE_SECS,
            clear_on_exit: false,
            protected_origins: BTreeSet::new(),
        }
    }
}

impl SiteDataPolicy {
    /// Clamp every numeric field into its sane range. A
    /// policy is configuration, not user data: out-of-range
    /// values are clamped, never trusted as-is.
    pub fn clamped(mut self) -> Self {
        self.origin_quota_bytes = self
            .origin_quota_bytes
            .clamp(MIN_QUOTA_BYTES, MAX_QUOTA_BYTES);
        self.global_budget_bytes = self
            .global_budget_bytes
            .clamp(self.origin_quota_bytes, MAX_QUOTA_BYTES);
        for cap in self.bucket_caps.values_mut() {
            *cap = (*cap).clamp(MIN_QUOTA_BYTES, MAX_QUOTA_BYTES);
        }
        self.inactive_purge_secs = self.inactive_purge_secs.clamp(0, MAX_INACTIVE_PURGE_SECS);
        self.protected_origins = self
            .protected_origins
            .iter()
            .filter_map(|o| canonical_origin(o).map(|c| c.origin))
            .take(MAX_SITE_DATA_ENTRIES)
            .collect();
        self
    }

    fn bucket_cap(&self, bucket: BucketKind) -> Option<u64> {
        self.bucket_caps
            .get(&bucket)
            .copied()
            .or_else(|| bucket.builtin_cap_bytes())
    }
}

/// Why an input entry was refused. Refused entries are
/// reported, never counted and never scheduled for deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefuseReason {
    InvalidOrigin,
    OriginHadCredentials,
    InvalidPartition,
    BytesTooLarge,
    TooManyItems,
    ImplausibleTimestamp,
    OverEntryBound,
}

impl RefuseReason {
    pub fn name(self) -> &'static str {
        match self {
            RefuseReason::InvalidOrigin => "invalid_origin",
            RefuseReason::OriginHadCredentials => "origin_had_credentials",
            RefuseReason::InvalidPartition => "invalid_partition",
            RefuseReason::BytesTooLarge => "bytes_too_large",
            RefuseReason::TooManyItems => "too_many_items",
            RefuseReason::ImplausibleTimestamp => "implausible_timestamp",
            RefuseReason::OverEntryBound => "over_entry_bound",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedEntry {
    /// Index into the caller's input slice.
    pub index: usize,
    pub reason: RefuseReason,
}

/// A validated, canonicalized entry. Duplicates (same
/// origin, bucket and partition) are merged by summing, so
/// a host reporting a bucket twice cannot double-count
/// quota headroom or split an eviction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedEntry {
    pub origin: String,
    /// Registrable-domain approximation for site rollups:
    /// the outermost parent origin, or the origin itself.
    /// Scheme/port are kept, so `http://` and `https://`
    /// data never merge into one site.
    pub site: String,
    pub bucket: BucketKind,
    pub bytes: u64,
    pub item_count: u64,
    pub last_accessed: i64,
    pub last_interaction: Option<i64>,
    pub partitioned_under: Option<String>,
    pub persistent_granted: bool,
    pub expires_at: Option<i64>,
}

impl NormalizedEntry {
    pub fn is_third_party(&self) -> bool {
        self.partitioned_under.is_some()
    }
}

fn plausible(ts: i64, now: i64) -> bool {
    ts >= 0 && ts <= now.saturating_add(MAX_CLOCK_SKEW_SECS)
}

/// Validate and canonicalize the host inventory. Returns
/// the merged entries (sorted by origin, partition, bucket),
/// refusals with their input index (capped at
/// [`MAX_REFUSED_ENTRIES`]), and how many further refusals
/// were omitted past that cap.
pub fn normalize_entries(
    entries: &[SiteDataEntry],
    now: i64,
) -> (Vec<NormalizedEntry>, Vec<RefusedEntry>, usize) {
    let mut refused = Vec::new();
    let mut refused_omitted = 0usize;
    let mut merged: BTreeMap<(String, Option<String>, BucketKind), NormalizedEntry> =
        BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let refuse = |reason| RefusedEntry { index, reason };
        if index >= MAX_SITE_DATA_ENTRIES {
            // Every remaining entry is over-bound; record
            // refusals up to the cap and stop scanning a
            // potentially huge hostile inventory.
            let remaining = entries.len() - index;
            let record = remaining.min(MAX_REFUSED_ENTRIES - refused.len());
            for over in index..index + record {
                refused.push(RefusedEntry {
                    index: over,
                    reason: RefuseReason::OverEntryBound,
                });
            }
            refused_omitted += remaining - record;
            break;
        }
        if entry.bytes > MAX_ENTRY_BYTES {
            if refused.len() < MAX_REFUSED_ENTRIES {
                refused.push(refuse(RefuseReason::BytesTooLarge));
            } else {
                refused_omitted += 1;
            }
            continue;
        }
        if entry.item_count > MAX_ENTRY_ITEMS {
            if refused.len() < MAX_REFUSED_ENTRIES {
                refused.push(refuse(RefuseReason::TooManyItems));
            } else {
                refused_omitted += 1;
            }
            continue;
        }
        if !plausible(entry.last_accessed, now)
            || entry.last_interaction.is_some_and(|t| !plausible(t, now))
        {
            if refused.len() < MAX_REFUSED_ENTRIES {
                refused.push(refuse(RefuseReason::ImplausibleTimestamp));
            } else {
                refused_omitted += 1;
            }
            continue;
        }
        let Some(canon) = canonical_origin(&entry.origin) else {
            if refused.len() < MAX_REFUSED_ENTRIES {
                refused.push(refuse(RefuseReason::InvalidOrigin));
            } else {
                refused_omitted += 1;
            }
            continue;
        };
        if canon.had_credentials {
            if refused.len() < MAX_REFUSED_ENTRIES {
                refused.push(refuse(RefuseReason::OriginHadCredentials));
            } else {
                refused_omitted += 1;
            }
            continue;
        }
        let partition = match &entry.partitioned_under {
            None => None,
            Some(top) => match canonical_origin(top) {
                Some(c) if !c.had_credentials && c.origin != canon.origin => Some(c.origin),
                // A partition under itself is first-party data
                // mislabeled; anything else unparseable is
                // refused rather than guessed at.
                Some(c) if c.origin == canon.origin => None,
                _ => {
                    if refused.len() < MAX_REFUSED_ENTRIES {
                        refused.push(refuse(RefuseReason::InvalidPartition));
                    } else {
                        refused_omitted += 1;
                    }
                    continue;
                }
            },
        };
        let site = parent_origins(&canon)
            .last()
            .cloned()
            .unwrap_or_else(|| canon.origin.clone());
        let key = (canon.origin.clone(), partition.clone(), entry.bucket);
        match merged.get_mut(&key) {
            Some(existing) => {
                existing.bytes = existing.bytes.saturating_add(entry.bytes);
                existing.item_count = existing.item_count.saturating_add(entry.item_count);
                existing.last_accessed = existing.last_accessed.max(entry.last_accessed);
                existing.last_interaction =
                    match (existing.last_interaction, entry.last_interaction) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                existing.persistent_granted |= entry.persistent_granted;
                existing.expires_at = match (existing.expires_at, entry.expires_at) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
            }
            None => {
                merged.insert(
                    key,
                    NormalizedEntry {
                        origin: canon.origin,
                        site,
                        bucket: entry.bucket,
                        bytes: entry.bytes,
                        item_count: entry.item_count,
                        last_accessed: entry.last_accessed,
                        last_interaction: entry.last_interaction,
                        partitioned_under: partition,
                        persistent_granted: entry.persistent_granted,
                        expires_at: entry.expires_at,
                    },
                );
            }
        }
    }
    (merged.into_values().collect(), refused, refused_omitted)
}

/// Usage rollup for one origin (first-party and partitioned
/// data kept apart: they have different owners).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginUsage {
    pub origin: String,
    pub site: String,
    pub first_party_bytes: u64,
    pub partitioned_bytes: u64,
    pub by_bucket: BTreeMap<BucketKind, u64>,
    pub item_count: u64,
    pub quota_bytes: u64,
    /// Bytes the origin may still write first-party before
    /// hitting its quota (saturates at 0).
    pub headroom_bytes: u64,
    pub over_quota: bool,
    pub persistent_granted: bool,
    pub last_interaction: Option<i64>,
}

/// Usage rollup for one site (all its origins).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteUsage {
    pub site: String,
    pub origins: usize,
    pub total_bytes: u64,
    pub last_interaction: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageReport {
    pub origins: Vec<OriginUsage>,
    pub sites: Vec<SiteUsage>,
    pub total_bytes: u64,
    pub first_party_bytes: u64,
    pub partitioned_bytes: u64,
    pub global_budget_bytes: u64,
    pub over_global_budget: bool,
    pub refused: Vec<RefusedEntry>,
    /// Refusals omitted past the recording cap; nonzero
    /// means `refused` is truncated, not complete.
    pub refused_omitted: usize,
}

/// Account current usage against the policy. Read-only;
/// refused entries are reported, not counted.
pub fn usage_report(entries: &[SiteDataEntry], policy: &SiteDataPolicy, now: i64) -> UsageReport {
    let policy = policy.clone().clamped();
    let (normalized, refused, refused_omitted) = normalize_entries(entries, now);
    let mut origins: BTreeMap<String, OriginUsage> = BTreeMap::new();
    let mut sites: BTreeMap<String, SiteUsage> = BTreeMap::new();
    let mut report = UsageReport {
        global_budget_bytes: policy.global_budget_bytes,
        refused,
        refused_omitted,
        ..UsageReport::default()
    };
    for entry in &normalized {
        report.total_bytes = report.total_bytes.saturating_add(entry.bytes);
        if entry.is_third_party() {
            report.partitioned_bytes = report.partitioned_bytes.saturating_add(entry.bytes);
        } else {
            report.first_party_bytes = report.first_party_bytes.saturating_add(entry.bytes);
        }
        let usage = origins
            .entry(entry.origin.clone())
            .or_insert_with(|| OriginUsage {
                origin: entry.origin.clone(),
                site: entry.site.clone(),
                first_party_bytes: 0,
                partitioned_bytes: 0,
                by_bucket: BTreeMap::new(),
                item_count: 0,
                quota_bytes: policy.origin_quota_bytes,
                headroom_bytes: policy.origin_quota_bytes,
                over_quota: false,
                persistent_granted: false,
                last_interaction: None,
            });
        if entry.is_third_party() {
            usage.partitioned_bytes = usage.partitioned_bytes.saturating_add(entry.bytes);
        } else {
            usage.first_party_bytes = usage.first_party_bytes.saturating_add(entry.bytes);
            *usage.by_bucket.entry(entry.bucket).or_insert(0) += entry.bytes;
            usage.item_count = usage.item_count.saturating_add(entry.item_count);
        }
        usage.persistent_granted |= entry.persistent_granted;
        usage.last_interaction = match (usage.last_interaction, entry.last_interaction) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let site = sites
            .entry(entry.site.clone())
            .or_insert_with(|| SiteUsage {
                site: entry.site.clone(),
                origins: 0,
                total_bytes: 0,
                last_interaction: None,
            });
        site.total_bytes = site.total_bytes.saturating_add(entry.bytes);
        site.last_interaction = match (site.last_interaction, entry.last_interaction) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    for usage in origins.values_mut() {
        usage.headroom_bytes = usage.quota_bytes.saturating_sub(usage.first_party_bytes);
        usage.over_quota = usage.first_party_bytes > usage.quota_bytes;
    }
    // One counting pass (was sites x origins rescans).
    let mut origins_per_site: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    for origin in origins.values() {
        *origins_per_site.entry(origin.site.as_str()).or_insert(0) += 1;
    }
    for site in sites.values_mut() {
        site.origins = origins_per_site
            .get(site.site.as_str())
            .copied()
            .unwrap_or(0);
    }
    // Largest first, origin name as the deterministic tiebreak.
    let mut origin_list: Vec<OriginUsage> = origins.into_values().collect();
    origin_list.sort_by(|a, b| {
        b.first_party_bytes
            .cmp(&a.first_party_bytes)
            .then_with(|| a.origin.cmp(&b.origin))
    });
    let mut site_list: Vec<SiteUsage> = sites.into_values().collect();
    site_list.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.site.cmp(&b.site))
    });
    report.origins = origin_list;
    report.sites = site_list;
    report.over_global_budget = report.total_bytes > report.global_budget_bytes;
    report
}

/// A proposed write the host wants a verdict on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteRequest {
    pub origin: String,
    pub bucket: BucketKind,
    pub add_bytes: u64,
    /// Top-level site when the writer is embedded.
    pub partitioned_under: Option<String>,
    /// The writer is an embedded frame. An embedded write
    /// with no partition is unpartitioned third-party
    /// storage, denied when the policy requires partitioning.
    pub embedded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteDenial {
    InvalidOrigin,
    OriginHadCredentials,
    InvalidPartition,
    /// Embedded write without a partition while the policy
    /// requires partitioning (unpartitioned third-party
    /// storage is exactly what partitioning exists to stop).
    UnpartitionedThirdParty,
    BucketCapExceeded,
    OriginQuotaExceeded,
    GlobalBudgetExceeded,
    WriteTooLarge,
}

impl WriteDenial {
    pub fn name(self) -> &'static str {
        match self {
            WriteDenial::InvalidOrigin => "invalid_origin",
            WriteDenial::OriginHadCredentials => "origin_had_credentials",
            WriteDenial::InvalidPartition => "invalid_partition",
            WriteDenial::UnpartitionedThirdParty => "unpartitioned_third_party",
            WriteDenial::BucketCapExceeded => "bucket_cap_exceeded",
            WriteDenial::OriginQuotaExceeded => "origin_quota_exceeded",
            WriteDenial::GlobalBudgetExceeded => "global_budget_exceeded",
            WriteDenial::WriteTooLarge => "write_too_large",
        }
    }
}

/// One bucket the host must evict (whole-bucket: partial
/// eviction inside a store is that store's own LRU) before
/// the write fits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eviction {
    pub origin: String,
    pub bucket: BucketKind,
    pub partitioned_under: Option<String>,
    pub bytes_freed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteDecision {
    Allow,
    AllowAfterEvicting(Vec<Eviction>),
    Deny(WriteDenial),
}

impl WriteDecision {
    pub fn name(&self) -> &'static str {
        match self {
            WriteDecision::Allow => "allow",
            WriteDecision::AllowAfterEvicting(_) => "allow_after_evicting",
            WriteDecision::Deny(_) => "deny",
        }
    }
}

/// Decide whether a write fits. Order of checks is
/// fail-closed: identity, partitioning, bucket cap, then
/// origin quota (with same-origin eviction of colder,
/// non-persistent, rebuildable buckets), then the global
/// budget (evicting other origins' coldest unprotected
/// buckets only if the write is first-party). A write that
/// cannot fit even after every legal eviction is denied;
/// the plan never proposes evicting cookies, a persistent-
/// granted origin, a protected origin, or the bucket being
/// written to.
pub fn plan_write(
    entries: &[SiteDataEntry],
    request: &WriteRequest,
    policy: &SiteDataPolicy,
    now: i64,
) -> WriteDecision {
    let policy = policy.clone().clamped();
    if request.add_bytes > MAX_ENTRY_BYTES {
        return WriteDecision::Deny(WriteDenial::WriteTooLarge);
    }
    let Some(canon) = canonical_origin(&request.origin) else {
        return WriteDecision::Deny(WriteDenial::InvalidOrigin);
    };
    if canon.had_credentials {
        return WriteDecision::Deny(WriteDenial::OriginHadCredentials);
    }
    let partition = match &request.partitioned_under {
        None => None,
        Some(top) => match canonical_origin(top) {
            Some(c) if !c.had_credentials && c.origin != canon.origin => Some(c.origin),
            Some(c) if c.origin == canon.origin => None,
            _ => return WriteDecision::Deny(WriteDenial::InvalidPartition),
        },
    };
    if request.embedded && partition.is_none() && policy.require_partitioning {
        return WriteDecision::Deny(WriteDenial::UnpartitionedThirdParty);
    }

    let (normalized, _refused, _refused_omitted) = normalize_entries(entries, now);
    let same_partition = |e: &NormalizedEntry| e.partitioned_under == partition;
    let bucket_now: u64 = normalized
        .iter()
        .filter(|e| e.origin == canon.origin && e.bucket == request.bucket && same_partition(e))
        .map(|e| e.bytes)
        .sum();
    if let Some(cap) = policy.bucket_cap(request.bucket) {
        if bucket_now.saturating_add(request.add_bytes) > cap {
            return WriteDecision::Deny(WriteDenial::BucketCapExceeded);
        }
    }
    // Partitioned data is charged to the partition, not the
    // embedded origin's first-party quota: the top-level
    // site is what the user visited. Its cap is the bucket
    // cap plus the global budget.
    let origin_now: u64 = if partition.is_none() {
        normalized
            .iter()
            .filter(|e| e.origin == canon.origin && !e.is_third_party())
            .map(|e| e.bytes)
            .sum()
    } else {
        0
    };
    let total_now: u64 = normalized.iter().map(|e| e.bytes).sum();
    let origin_over = origin_now
        .saturating_add(request.add_bytes)
        .saturating_sub(policy.origin_quota_bytes);
    let global_over = total_now
        .saturating_add(request.add_bytes)
        .saturating_sub(policy.global_budget_bytes);
    if origin_over == 0 && global_over == 0 {
        return WriteDecision::Allow;
    }

    // Eviction candidates, coldest first within each rank.
    let mut candidates: Vec<&NormalizedEntry> = normalized
        .iter()
        .filter(|e| {
            e.bucket.eviction_rank().is_some()
                && !e.persistent_granted
                && !policy.protected_origins.contains(&e.origin)
                && !(e.origin == canon.origin
                    && e.bucket == request.bucket
                    && e.partitioned_under == partition)
        })
        .collect();
    // Same-origin buckets first (the writer pays for itself),
    // then other origins; within each, rank then LRU.
    candidates.sort_by(|a, b| {
        let a_same = a.origin == canon.origin && a.partitioned_under == partition;
        let b_same = b.origin == canon.origin && b.partitioned_under == partition;
        b_same
            .cmp(&a_same)
            .then_with(|| a.bucket.eviction_rank().cmp(&b.bucket.eviction_rank()))
            .then_with(|| a.last_accessed.cmp(&b.last_accessed))
            .then_with(|| a.origin.cmp(&b.origin))
    });

    let mut evictions = Vec::new();
    let mut freed_same = 0u64;
    let mut freed_total = 0u64;
    for candidate in candidates {
        if freed_same >= origin_over && freed_total >= global_over {
            break;
        }
        // Only same-origin evictions relieve the origin
        // quota; only take other origins' data for the
        // global budget, and only for a first-party write.
        let same = candidate.origin == canon.origin && candidate.partitioned_under == partition;
        if !same && (global_over == 0 || partition.is_some()) {
            continue;
        }
        if same {
            freed_same = freed_same.saturating_add(candidate.bytes);
        }
        freed_total = freed_total.saturating_add(candidate.bytes);
        evictions.push(Eviction {
            origin: candidate.origin.clone(),
            bucket: candidate.bucket,
            partitioned_under: candidate.partitioned_under.clone(),
            bytes_freed: candidate.bytes,
        });
    }
    if freed_same < origin_over {
        return WriteDecision::Deny(WriteDenial::OriginQuotaExceeded);
    }
    if freed_total < global_over {
        return WriteDecision::Deny(WriteDenial::GlobalBudgetExceeded);
    }
    if evictions.is_empty() {
        WriteDecision::Allow
    } else {
        WriteDecision::AllowAfterEvicting(evictions)
    }
}

/// Why a cleanup plan deletes or keeps one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupReason {
    Expired,
    InactiveSite,
    ClearOnExit,
    QuotaPressure,
    ManualSiteClear,
    ManualClearAll,
    KeptPersistentGrant,
    KeptProtected,
    KeptActive,
}

impl CleanupReason {
    pub fn name(self) -> &'static str {
        match self {
            CleanupReason::Expired => "expired",
            CleanupReason::InactiveSite => "inactive_site",
            CleanupReason::ClearOnExit => "clear_on_exit",
            CleanupReason::QuotaPressure => "quota_pressure",
            CleanupReason::ManualSiteClear => "manual_site_clear",
            CleanupReason::ManualClearAll => "manual_clear_all",
            CleanupReason::KeptPersistentGrant => "kept_persistent_grant",
            CleanupReason::KeptProtected => "kept_protected",
            CleanupReason::KeptActive => "kept_active",
        }
    }

    pub fn deletes(self) -> bool {
        !matches!(
            self,
            CleanupReason::KeptPersistentGrant
                | CleanupReason::KeptProtected
                | CleanupReason::KeptActive
        )
    }
}

/// What prompted a cleanup plan. Manual clears are the
/// user's explicit act: they override persistence grants
/// and protected origins, and the plan records that they
/// did. Every other trigger respects both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupTrigger {
    /// Routine sweep: expiry + inactivity.
    Periodic,
    /// Browser closing with clear-on-exit set (the policy
    /// flag is also honoured; either one triggers it).
    OnExit,
    /// Global budget exceeded: evict coldest unprotected
    /// buckets until back under budget (expiry/inactivity
    /// deletions count toward the relief first).
    QuotaPressure,
    /// User cleared one site (origin or site spelling).
    ManualSite(String),
    /// User cleared all site data.
    ManualAll,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupAction {
    pub origin: String,
    pub bucket: BucketKind,
    pub partitioned_under: Option<String>,
    pub bytes: u64,
    pub reason: CleanupReason,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupPlan {
    /// Every normalized entry, exactly once, deletions
    /// first (coldest first), then keeps by origin/bucket.
    pub actions: Vec<CleanupAction>,
    pub bytes_to_free: u64,
    pub bytes_kept: u64,
    pub entries_deleted: usize,
    pub entries_kept: usize,
    /// Bytes still over the global budget after the plan
    /// (quota-pressure plans that could not legally free
    /// enough). Zero when not applicable or fully relieved.
    pub shortfall_bytes: u64,
    pub refused: Vec<RefusedEntry>,
    /// Refusals omitted past the recording cap; nonzero
    /// means `refused` is truncated, not complete.
    pub refused_omitted: usize,
}

impl CleanupPlan {
    pub fn deletions(&self) -> impl Iterator<Item = &CleanupAction> {
        self.actions.iter().filter(|a| a.reason.deletes())
    }
}

/// Plan a cleanup sweep. Deterministic and total: every
/// normalized entry appears once with a reason. Inactivity
/// is judged per site by last user interaction (falling
/// back to last access for data that never had one, e.g.
/// partitioned third-party buckets, which is exactly the
/// tracking-storage case the purge exists for).
pub fn plan_cleanup(
    entries: &[SiteDataEntry],
    trigger: &CleanupTrigger,
    policy: &SiteDataPolicy,
    now: i64,
) -> CleanupPlan {
    let policy = policy.clone().clamped();
    let (normalized, refused, refused_omitted) = normalize_entries(entries, now);
    let manual_site = match trigger {
        CleanupTrigger::ManualSite(spelling) => canonical_origin(spelling).map(|c| {
            let site = parent_origins(&c)
                .last()
                .cloned()
                .unwrap_or_else(|| c.origin.clone());
            (c.origin, site)
        }),
        _ => None,
    };
    let clear_on_exit = policy.clear_on_exit || matches!(trigger, CleanupTrigger::OnExit);
    let total: u64 = normalized.iter().map(|e| e.bytes).sum();

    // Site-level last interaction for the inactivity rule.
    let mut site_interaction: BTreeMap<String, i64> = BTreeMap::new();
    for entry in &normalized {
        if let Some(t) = entry.last_interaction {
            let slot = site_interaction.entry(entry.site.clone()).or_insert(t);
            *slot = (*slot).max(t);
        }
    }

    let mut actions: Vec<CleanupAction> = Vec::with_capacity(normalized.len());
    let mut undecided: Vec<&NormalizedEntry> = Vec::new();
    for entry in &normalized {
        let reason = match trigger {
            CleanupTrigger::ManualAll => Some(CleanupReason::ManualClearAll),
            CleanupTrigger::ManualSite(_) => match &manual_site {
                // An unparseable manual target deletes
                // nothing: fail closed, never guess.
                None => Some(CleanupReason::KeptActive),
                Some((origin, site)) => {
                    // Partitioned data clears with the site
                    // it was partitioned under, subdomains
                    // of that site included.
                    let partition_matches = entry.partitioned_under.as_ref().is_some_and(|top| {
                        top == origin
                            || top == site
                            || canonical_origin(top).is_some_and(|c| {
                                parent_origins(&c).last().map_or(&c.origin, |p| p) == site
                            })
                    });
                    if &entry.origin == origin || &entry.site == site || partition_matches {
                        Some(CleanupReason::ManualSiteClear)
                    } else {
                        Some(CleanupReason::KeptActive)
                    }
                }
            },
            _ => {
                if entry.expires_at.is_some_and(|t| t <= now) {
                    // Expiry is the store's own contract; it
                    // applies even to persistent grants.
                    Some(CleanupReason::Expired)
                } else if entry.persistent_granted {
                    Some(CleanupReason::KeptPersistentGrant)
                } else if policy.protected_origins.contains(&entry.origin) {
                    Some(CleanupReason::KeptProtected)
                } else if clear_on_exit {
                    Some(CleanupReason::ClearOnExit)
                } else if policy.inactive_purge_secs > 0 && {
                    let reference = site_interaction
                        .get(&entry.site)
                        .copied()
                        .unwrap_or(entry.last_accessed);
                    now.saturating_sub(reference) >= policy.inactive_purge_secs
                } {
                    Some(CleanupReason::InactiveSite)
                } else {
                    None
                }
            }
        };
        match reason {
            Some(reason) => actions.push(CleanupAction {
                origin: entry.origin.clone(),
                bucket: entry.bucket,
                partitioned_under: entry.partitioned_under.clone(),
                bytes: entry.bytes,
                reason,
            }),
            None => undecided.push(entry),
        }
    }

    // Quota pressure: keep evicting coldest unprotected
    // rebuildable buckets until under budget. Cookies and
    // persistent/protected data were already decided above
    // and are never reconsidered here.
    let mut freed: u64 = actions
        .iter()
        .filter(|a| a.reason.deletes())
        .map(|a| a.bytes)
        .sum();
    let mut shortfall = 0u64;
    if matches!(trigger, CleanupTrigger::QuotaPressure) {
        let mut evictable: Vec<&NormalizedEntry> = undecided
            .iter()
            .copied()
            .filter(|e| e.bucket.eviction_rank().is_some())
            .collect();
        evictable.sort_by(|a, b| {
            a.bucket
                .eviction_rank()
                .cmp(&b.bucket.eviction_rank())
                .then_with(|| a.last_accessed.cmp(&b.last_accessed))
                .then_with(|| a.origin.cmp(&b.origin))
                .then_with(|| a.bucket.cmp(&b.bucket))
        });
        let mut evicted: BTreeSet<(String, Option<String>, BucketKind)> = BTreeSet::new();
        for entry in evictable {
            if total.saturating_sub(freed) <= policy.global_budget_bytes {
                break;
            }
            freed = freed.saturating_add(entry.bytes);
            evicted.insert((
                entry.origin.clone(),
                entry.partitioned_under.clone(),
                entry.bucket,
            ));
            actions.push(CleanupAction {
                origin: entry.origin.clone(),
                bucket: entry.bucket,
                partitioned_under: entry.partitioned_under.clone(),
                bytes: entry.bytes,
                reason: CleanupReason::QuotaPressure,
            });
        }
        shortfall = total
            .saturating_sub(freed)
            .saturating_sub(policy.global_budget_bytes);
        undecided.retain(|e| {
            !evicted.contains(&(e.origin.clone(), e.partitioned_under.clone(), e.bucket))
        });
    }
    for entry in undecided {
        actions.push(CleanupAction {
            origin: entry.origin.clone(),
            bucket: entry.bucket,
            partitioned_under: entry.partitioned_under.clone(),
            bytes: entry.bytes,
            reason: CleanupReason::KeptActive,
        });
    }

    actions.sort_by(|a, b| {
        b.reason
            .deletes()
            .cmp(&a.reason.deletes())
            .then_with(|| a.origin.cmp(&b.origin))
            .then_with(|| a.partitioned_under.cmp(&b.partitioned_under))
            .then_with(|| a.bucket.cmp(&b.bucket))
    });
    let mut plan = CleanupPlan {
        refused,
        refused_omitted,
        shortfall_bytes: shortfall,
        ..CleanupPlan::default()
    };
    for action in &actions {
        if action.reason.deletes() {
            plan.bytes_to_free = plan.bytes_to_free.saturating_add(action.bytes);
            plan.entries_deleted += 1;
        } else {
            plan.bytes_kept = plan.bytes_kept.saturating_add(action.bytes);
            plan.entries_kept += 1;
        }
    }
    plan.actions = actions;
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86400;

    fn entry(origin: &str, bucket: BucketKind, bytes: u64) -> SiteDataEntry {
        let mut e = SiteDataEntry::new(origin, bucket, bytes, NOW - DAY);
        e.last_interaction = Some(NOW - DAY);
        e
    }

    #[test]
    fn bucket_names_round_trip_and_caps() {
        for bucket in BucketKind::ALL {
            assert_eq!(BucketKind::from_name(bucket.name()), Some(bucket));
        }
        assert_eq!(BucketKind::from_name("session_storage"), None);
        assert_eq!(BucketKind::Cookies.builtin_cap_bytes(), Some(180 * 4096));
        assert_eq!(
            BucketKind::LocalStorage.builtin_cap_bytes(),
            Some(5 * 1024 * 1024)
        );
        assert_eq!(BucketKind::IndexedDb.builtin_cap_bytes(), None);
        assert_eq!(BucketKind::Cookies.eviction_rank(), None);
    }

    #[test]
    fn policy_clamps_and_canonicalizes_protected() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 1,
            global_budget_bytes: 1,
            inactive_purge_secs: -5,
            protected_origins: ["HTTPS://Example.COM:443/path".into(), "not a url".into()]
                .into_iter()
                .collect(),
            ..SiteDataPolicy::default()
        }
        .clamped();
        assert_eq!(policy.origin_quota_bytes, MIN_QUOTA_BYTES);
        assert_eq!(policy.global_budget_bytes, MIN_QUOTA_BYTES);
        assert_eq!(policy.inactive_purge_secs, 0);
        assert_eq!(policy.protected_origins.len(), 1);
        assert!(policy.protected_origins.contains("https://example.com"));
    }

    #[test]
    fn normalize_refuses_hostile_entries() {
        let mut creds = entry("https://user:pass@example.com", BucketKind::Cookies, 10);
        creds.last_interaction = None;
        let entries = vec![
            entry("https://example.com", BucketKind::Cookies, 10),
            creds,
            entry("javascript:alert(1)", BucketKind::Cookies, 10),
            entry(
                "https://big.example",
                BucketKind::IndexedDb,
                MAX_ENTRY_BYTES + 1,
            ),
            entry("https://future.example", BucketKind::IndexedDb, 10),
            {
                let mut e = entry("https://many.example", BucketKind::Cookies, 10);
                e.item_count = MAX_ENTRY_ITEMS + 1;
                e
            },
            {
                let mut e = entry("https://embed.example", BucketKind::Cookies, 10);
                e.partitioned_under = Some("not a url".into());
                e
            },
        ];
        let mut entries = entries;
        entries[4].last_accessed = NOW + MAX_CLOCK_SKEW_SECS + 1;
        let (normalized, refused, refused_omitted) = normalize_entries(&entries, NOW);
        assert_eq!(normalized.len(), 1);
        assert_eq!(refused.len(), 6);
        let reasons: Vec<_> = refused.iter().map(|r| r.reason.name()).collect();
        assert!(reasons.contains(&"origin_had_credentials"));
        assert!(reasons.contains(&"invalid_origin"));
        assert!(reasons.contains(&"bytes_too_large"));
        assert!(reasons.contains(&"implausible_timestamp"));
        assert!(reasons.contains(&"too_many_items"));
        assert!(reasons.contains(&"invalid_partition"));
    }

    #[test]
    fn normalize_merges_duplicates_and_self_partition_is_first_party() {
        let mut a = entry("https://EXAMPLE.com:443", BucketKind::IndexedDb, 100);
        a.item_count = 2;
        let mut b = entry("https://example.com", BucketKind::IndexedDb, 50);
        b.item_count = 3;
        b.partitioned_under = Some("https://example.com".into());
        b.persistent_granted = true;
        let (normalized, refused, _omitted) = normalize_entries(&[a, b], NOW);
        assert!(refused.is_empty());
        assert_eq!(normalized.len(), 1);
        assert_eq!(normalized[0].bytes, 150);
        assert_eq!(normalized[0].item_count, 5);
        assert!(normalized[0].persistent_granted);
        assert!(!normalized[0].is_third_party());
    }

    #[test]
    fn entry_bound_is_enforced() {
        let entries: Vec<_> = (0..MAX_SITE_DATA_ENTRIES + 3)
            .map(|i| entry(&format!("https://s{i}.example"), BucketKind::Cookies, 1))
            .collect();
        let (normalized, refused, refused_omitted) = normalize_entries(&entries, NOW);
        assert_eq!(normalized.len(), MAX_SITE_DATA_ENTRIES);
        assert_eq!(refused.len(), 3);
        assert!(refused
            .iter()
            .all(|r| r.reason == RefuseReason::OverEntryBound));
    }

    #[test]
    fn usage_rolls_up_origin_site_and_partitions() {
        let mut tracker = entry("https://tracker.example", BucketKind::Cookies, 500);
        tracker.partitioned_under = Some("https://news.example".into());
        tracker.last_interaction = None;
        let entries = vec![
            entry("https://www.example.com", BucketKind::LocalStorage, 1000),
            entry("https://api.example.com", BucketKind::IndexedDb, 2000),
            entry("http://www.example.com", BucketKind::Cookies, 10),
            tracker,
        ];
        let report = usage_report(&entries, &SiteDataPolicy::default(), NOW);
        assert_eq!(report.total_bytes, 3510);
        assert_eq!(report.first_party_bytes, 3010);
        assert_eq!(report.partitioned_bytes, 500);
        assert!(!report.over_global_budget);
        // https subdomains roll into one site; http is separate.
        let https_site = report
            .sites
            .iter()
            .find(|s| s.site == "https://example.com")
            .unwrap();
        assert_eq!(https_site.origins, 2);
        assert_eq!(https_site.total_bytes, 3000);
        let www = report
            .origins
            .iter()
            .find(|o| o.origin == "https://www.example.com")
            .unwrap();
        assert_eq!(www.headroom_bytes, DEFAULT_ORIGIN_QUOTA_BYTES - 1000);
        assert!(!www.over_quota);
        let tracker = report
            .origins
            .iter()
            .find(|o| o.origin == "https://tracker.example")
            .unwrap();
        assert_eq!(tracker.first_party_bytes, 0);
        assert_eq!(tracker.partitioned_bytes, 500);
    }

    #[test]
    fn usage_flags_over_quota_and_budget() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 150_000,
            ..SiteDataPolicy::default()
        };
        let entries = vec![
            entry("https://a.example", BucketKind::IndexedDb, 120_000),
            entry("https://b.example", BucketKind::IndexedDb, 60_000),
        ];
        let report = usage_report(&entries, &policy, NOW);
        assert!(report.over_global_budget);
        assert!(report.origins[0].over_quota);
        assert_eq!(report.origins[0].headroom_bytes, 0);
    }

    fn write(origin: &str, bucket: BucketKind, add: u64) -> WriteRequest {
        WriteRequest {
            origin: origin.into(),
            bucket,
            add_bytes: add,
            partitioned_under: None,
            embedded: false,
        }
    }

    #[test]
    fn write_allows_within_quota_and_denies_bucket_cap() {
        let entries = vec![entry(
            "https://example.com",
            BucketKind::LocalStorage,
            5 * 1024 * 1024 - 10,
        )];
        let policy = SiteDataPolicy::default();
        assert_eq!(
            plan_write(
                &entries,
                &write("https://example.com", BucketKind::IndexedDb, 1000),
                &policy,
                NOW
            ),
            WriteDecision::Allow
        );
        assert_eq!(
            plan_write(
                &entries,
                &write("https://example.com", BucketKind::LocalStorage, 11),
                &policy,
                NOW
            ),
            WriteDecision::Deny(WriteDenial::BucketCapExceeded)
        );
        assert_eq!(
            plan_write(
                &entries,
                &write("https://user:pass@example.com", BucketKind::IndexedDb, 1),
                &policy,
                NOW
            ),
            WriteDecision::Deny(WriteDenial::OriginHadCredentials)
        );
        assert_eq!(
            plan_write(
                &entries,
                &write(
                    "https://example.com",
                    BucketKind::IndexedDb,
                    MAX_ENTRY_BYTES + 1
                ),
                &policy,
                NOW
            ),
            WriteDecision::Deny(WriteDenial::WriteTooLarge)
        );
    }

    #[test]
    fn write_evicts_same_origin_caches_before_denying() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 10_000_000,
            ..SiteDataPolicy::default()
        };
        let mut cache = entry("https://example.com", BucketKind::HttpCache, 60_000);
        cache.last_accessed = NOW - 10 * DAY;
        let entries = vec![
            cache,
            entry("https://example.com", BucketKind::IndexedDb, 30_000),
            entry("https://example.com", BucketKind::Cookies, 1000),
        ];
        // 91k used + 20k write = 111k > 100k quota; evicting
        // the 60k HTTP cache fits it. Cookies never proposed.
        match plan_write(
            &entries,
            &write("https://example.com", BucketKind::IndexedDb, 20_000),
            &policy,
            NOW,
        ) {
            WriteDecision::AllowAfterEvicting(evictions) => {
                assert_eq!(evictions.len(), 1);
                assert_eq!(evictions[0].bucket, BucketKind::HttpCache);
                assert_eq!(evictions[0].bytes_freed, 60_000);
            }
            other => panic!("expected eviction plan, got {other:?}"),
        }
        // A write bigger than quota + everything evictable denies.
        assert_eq!(
            plan_write(
                &entries,
                &write("https://example.com", BucketKind::IndexedDb, 200_000),
                &policy,
                NOW
            ),
            WriteDecision::Deny(WriteDenial::OriginQuotaExceeded)
        );
    }

    #[test]
    fn write_never_evicts_persistent_or_protected() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 120_000,
            protected_origins: ["https://protected.example".into()].into_iter().collect(),
            ..SiteDataPolicy::default()
        };
        let mut persistent = entry("https://keep.example", BucketKind::CacheStorage, 90_000);
        persistent.persistent_granted = true;
        let entries = vec![
            persistent,
            entry("https://protected.example", BucketKind::HttpCache, 20_000),
        ];
        // Global budget has 10k free; a 50k first-party write
        // cannot evict either holder, so it denies.
        assert_eq!(
            plan_write(
                &entries,
                &write("https://new.example", BucketKind::IndexedDb, 50_000),
                &policy,
                NOW
            ),
            WriteDecision::Deny(WriteDenial::GlobalBudgetExceeded)
        );
    }

    #[test]
    fn partitioned_write_charged_to_partition_not_origin_quota() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 10_000_000,
            ..SiteDataPolicy::default()
        };
        // Embedded origin already holds 90k first-party; a
        // 50k partitioned write still fits (bucket cap and
        // global budget only).
        let entries = vec![entry(
            "https://embed.example",
            BucketKind::IndexedDb,
            90_000,
        )];
        let mut request = write("https://embed.example", BucketKind::IndexedDb, 50_000);
        request.partitioned_under = Some("https://news.example".into());
        assert_eq!(
            plan_write(&entries, &request, &policy, NOW),
            WriteDecision::Allow
        );
        request.embedded = true;
        request.partitioned_under = None;
        assert_eq!(
            plan_write(&entries, &request, &policy, NOW),
            WriteDecision::Deny(WriteDenial::UnpartitionedThirdParty)
        );
        request.partitioned_under = Some("not a url".into());
        assert_eq!(
            plan_write(&entries, &request, &policy, NOW),
            WriteDecision::Deny(WriteDenial::InvalidPartition)
        );
    }

    #[test]
    fn periodic_cleanup_expires_and_purges_inactive() {
        let mut expired = entry("https://old.example", BucketKind::Cookies, 100);
        expired.expires_at = Some(NOW - 1);
        let mut inactive = entry("https://stale.example", BucketKind::LocalStorage, 200);
        inactive.last_interaction = Some(NOW - 31 * DAY);
        inactive.last_accessed = NOW - 31 * DAY;
        let mut tracker = entry("https://tracker.example", BucketKind::Cookies, 300);
        tracker.partitioned_under = Some("https://news.example".into());
        tracker.last_interaction = None;
        tracker.last_accessed = NOW - 40 * DAY;
        let active = entry("https://example.com", BucketKind::IndexedDb, 400);
        let plan = plan_cleanup(
            &[expired, inactive, tracker, active],
            &CleanupTrigger::Periodic,
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(plan.entries_deleted, 3);
        assert_eq!(plan.bytes_to_free, 600);
        assert_eq!(plan.entries_kept, 1);
        let reasons: Vec<_> = plan.deletions().map(|a| a.reason.name()).collect();
        assert!(reasons.contains(&"expired"));
        assert_eq!(reasons.iter().filter(|r| **r == "inactive_site").count(), 2);
    }

    #[test]
    fn inactivity_is_per_site_and_persistent_grant_protects() {
        // One subdomain interacted recently: the whole site
        // is active, including its stale sibling.
        let mut stale = entry("https://api.example.com", BucketKind::IndexedDb, 100);
        stale.last_interaction = Some(NOW - 90 * DAY);
        stale.last_accessed = NOW - 90 * DAY;
        let fresh = entry("https://www.example.com", BucketKind::Cookies, 10);
        let mut granted = entry("https://keep.example", BucketKind::IndexedDb, 500);
        granted.persistent_granted = true;
        granted.last_interaction = Some(NOW - 90 * DAY);
        granted.last_accessed = NOW - 90 * DAY;
        let plan = plan_cleanup(
            &[stale, fresh, granted],
            &CleanupTrigger::Periodic,
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(plan.entries_deleted, 0);
        assert!(plan
            .actions
            .iter()
            .any(|a| a.reason == CleanupReason::KeptPersistentGrant));
    }

    #[test]
    fn expiry_beats_persistence_and_clear_on_exit_respects_it() {
        let mut granted = entry("https://keep.example", BucketKind::Cookies, 100);
        granted.persistent_granted = true;
        granted.expires_at = Some(NOW);
        let normal = entry("https://example.com", BucketKind::IndexedDb, 200);
        let plan = plan_cleanup(
            &[granted.clone(), normal.clone()],
            &CleanupTrigger::OnExit,
            &SiteDataPolicy::default(),
            NOW,
        );
        // Expired cookie deletes despite the grant; the
        // active origin clears on exit.
        assert_eq!(plan.entries_deleted, 2);
        granted.expires_at = None;
        let plan = plan_cleanup(
            &[granted, normal],
            &CleanupTrigger::OnExit,
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(plan.entries_deleted, 1);
        assert_eq!(
            plan.deletions().next().unwrap().reason,
            CleanupReason::ClearOnExit
        );
    }

    #[test]
    fn quota_pressure_evicts_coldest_rebuildable_first() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 100_000,
            inactive_purge_secs: 0,
            ..SiteDataPolicy::default()
        };
        let mut cold_cache = entry("https://a.example", BucketKind::HttpCache, 80_000);
        cold_cache.last_accessed = NOW - 20 * DAY;
        let mut warm_db = entry("https://b.example", BucketKind::IndexedDb, 80_000);
        warm_db.last_accessed = NOW - DAY;
        let cookies = entry("https://c.example", BucketKind::Cookies, 1000);
        let plan = plan_cleanup(
            &[cold_cache, warm_db, cookies],
            &CleanupTrigger::QuotaPressure,
            &policy,
            NOW,
        );
        // 161k total, 100k budget: evicting the cold cache
        // alone relieves it; IndexedDB and cookies stay.
        assert_eq!(plan.entries_deleted, 1);
        assert_eq!(
            plan.deletions().next().unwrap().bucket,
            BucketKind::HttpCache
        );
        assert_eq!(plan.shortfall_bytes, 0);
    }

    #[test]
    fn quota_pressure_reports_shortfall_when_nothing_evictable() {
        let policy = SiteDataPolicy {
            origin_quota_bytes: 100_000,
            global_budget_bytes: 100_000,
            inactive_purge_secs: 0,
            ..SiteDataPolicy::default()
        };
        let mut granted = entry("https://keep.example", BucketKind::IndexedDb, 500_000);
        granted.persistent_granted = true;
        let plan = plan_cleanup(&[granted], &CleanupTrigger::QuotaPressure, &policy, NOW);
        assert_eq!(plan.entries_deleted, 0);
        assert_eq!(plan.shortfall_bytes, 400_000);
    }

    #[test]
    fn manual_site_clear_covers_subdomains_and_partitions() {
        let mut tracker = entry("https://tracker.example", BucketKind::Cookies, 300);
        tracker.partitioned_under = Some("https://www.example.com".into());
        tracker.last_interaction = None;
        let mut granted = entry("https://www.example.com", BucketKind::IndexedDb, 500);
        granted.persistent_granted = true;
        let other = entry("https://other.example", BucketKind::IndexedDb, 100);
        let plan = plan_cleanup(
            &[
                entry("https://api.example.com", BucketKind::LocalStorage, 200),
                tracker,
                granted,
                other,
            ],
            &CleanupTrigger::ManualSite("https://example.com".into()),
            &SiteDataPolicy::default(),
            NOW,
        );
        // Subdomain, partitioned-under and persistent-grant
        // entries all clear; the unrelated site stays.
        assert_eq!(plan.entries_deleted, 3);
        assert_eq!(plan.bytes_to_free, 1000);
        assert!(plan
            .deletions()
            .all(|a| a.reason == CleanupReason::ManualSiteClear));
    }

    #[test]
    fn manual_clear_with_invalid_target_deletes_nothing() {
        let plan = plan_cleanup(
            &[entry("https://example.com", BucketKind::IndexedDb, 100)],
            &CleanupTrigger::ManualSite("not a url".into()),
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(plan.entries_deleted, 0);
        assert_eq!(plan.entries_kept, 1);
    }

    #[test]
    fn manual_all_and_protected_origin() {
        let policy = SiteDataPolicy {
            protected_origins: ["https://protected.example".into()].into_iter().collect(),
            inactive_purge_secs: 0,
            ..SiteDataPolicy::default()
        };
        let entries = vec![
            entry("https://protected.example", BucketKind::IndexedDb, 100),
            entry("https://example.com", BucketKind::IndexedDb, 100),
        ];
        let plan = plan_cleanup(&entries, &CleanupTrigger::Periodic, &policy, NOW);
        assert!(plan
            .actions
            .iter()
            .any(|a| a.reason == CleanupReason::KeptProtected));
        let plan = plan_cleanup(&entries, &CleanupTrigger::ManualAll, &policy, NOW);
        assert_eq!(plan.entries_deleted, 2);
        assert_eq!(plan.bytes_kept, 0);
    }

    #[test]
    fn cleanup_plan_is_total_and_deterministic() {
        let entries = vec![
            entry("https://b.example", BucketKind::IndexedDb, 100),
            entry("https://a.example", BucketKind::Cookies, 100),
            entry("https://a.example", BucketKind::IndexedDb, 100),
        ];
        let first = plan_cleanup(
            &entries,
            &CleanupTrigger::Periodic,
            &SiteDataPolicy::default(),
            NOW,
        );
        let mut shuffled = entries.clone();
        shuffled.reverse();
        let second = plan_cleanup(
            &shuffled,
            &CleanupTrigger::Periodic,
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(first.actions.len(), 3);
        assert_eq!(first, second);
    }
    #[test]
    fn chief0641b_refused_list_bounded_and_site_origin_counts() {
        // Hostile inventory far past the entry bound: the
        // refusal list itself stays bounded.
        let entries: Vec<_> = (0..MAX_SITE_DATA_ENTRIES + 100_000)
            .map(|_| entry("https://example.com", BucketKind::Cookies, 1))
            .collect();
        let (normalized, refused, refused_omitted) = normalize_entries(&entries, NOW);
        assert_eq!(normalized.len(), 1);
        assert_eq!(refused.len(), MAX_REFUSED_ENTRIES);
        // Truncation is reported, not silent: every
        // over-bound entry is accounted for.
        assert_eq!(refused_omitted, 100_000 - MAX_REFUSED_ENTRIES);
        assert_eq!(refused.len() + refused_omitted, 100_000);
        let report = usage_report(&entries, &SiteDataPolicy::default(), NOW);
        assert_eq!(report.refused_omitted, refused_omitted);
        let plan = plan_cleanup(
            &entries,
            &CleanupTrigger::Periodic,
            &SiteDataPolicy::default(),
            NOW,
        );
        assert_eq!(plan.refused_omitted, refused_omitted);
        // Site origin counts: two origins, one site.
        let report = usage_report(
            &[
                entry("https://a.example.com", BucketKind::Cookies, 10),
                entry("https://b.example.com", BucketKind::Cookies, 20),
                entry("https://other.org", BucketKind::Cookies, 30),
            ],
            &SiteDataPolicy::default(),
            NOW,
        );
        let example = report
            .sites
            .iter()
            .find(|s| s.site.contains("example.com"))
            .expect("example site");
        assert_eq!(example.origins, 2);
    }
}
