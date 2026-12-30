//! Crabby Store / Updater core (P1).
//!
//! What this is, honestly:
//! - A catalog model for the Crabby suite only. Entries come from a
//!   local manifest ([`builtin_catalog`] for the shipped preview), a
//!   signed manifest file loaded from disk, or a signed manifest
//!   fetched over HTTPS ([`remote`]). There is no production remote
//!   store service or signing key yet, no third-party catalog, no
//!   purchases, and no telemetry. Every suite app is free and
//!   MIT-licensed; "Get" never charges.
//! - An install / update / uninstall state machine
//!   ([`InstallState`] + [`Store::apply`]) with explicit legal
//!   transitions; illegal transitions are errors, never silent no-ops.
//! - A signed update manifest: canonical text bytes signed with
//!   Ed25519 via `foundation::verify` (audited pure-Rust
//!   `ed25519-dalek`, ADR 0002) and verified against a caller-pinned
//!   public key. Tampered manifests are rejected (see tests).
//!   Artifact bytes are checked against the manifest's SHA-256 + size
//!   before install. No production signing key exists yet, so the
//!   shipped app pins no key and says so; the test/demo key in the CLI
//!   is labeled test-only wherever it appears.
//! - Library integrity audit + safe reclaim ([`library`]): every
//!   installed/staged artifact directory is re-hashed and
//!   classified against the persisted state (and a signed manifest
//!   when available); superseded/orphan/redundant bytes are
//!   reclaimable, the current install and unknown files never are.
//! - Disk-space preflight ([`preflight`]): peak space (staged +
//!   installed copies) is checked against the real free space of
//!   the destination volume before any download, staging, or
//!   install copy; a known shortfall refuses with exact numbers,
//!   an unprobeable platform is labeled unchecked, never "enough".
//! - Update policy ([`channels`] + [`state`]): per-app pin/skip
//!   and a global hold are persisted in the state file and gate
//!   which signature-verified offers become installable; held
//!   offers stay visible with their decision label instead of
//!   silently disappearing. Staged rollout is publisher-set in
//!   the signed manifest (`rollout-percent:`) and evaluated
//!   locally against a persisted device id that is never sent
//!   anywhere; deferred offers stay visible with their wave.
//! - Security floor: a signed per-app `floor:` line names the
//!   minimum supported version. An installed build below the
//!   floor is offered the update even when pin/skip/hold or the
//!   rollout wave would defer it (channel and signature gates
//!   still apply; nothing installs without the user). Absent
//!   line = no floor, byte-identical canonical bytes.
//! - Expiry: a signed `expires-at:` line bounds how long a
//!   manifest may be trusted at all. Past it the freshness gate
//!   refuses the manifest outright (not merely "stale"), so a
//!   replayed old-but-validly-signed manifest cannot keep
//!   offering its versions forever; the publisher must re-sign
//!   a fresh one. Absent line = no expiry, byte-identical
//!   canonical bytes (every pre-expiry manifest).
//! - Revocation: signed per-app `revoked:` lines yank specific
//!   versions (a bad/compromised build, including the offered
//!   version itself) with a publisher reason. A revoked offered
//!   version is never offered, staged, or installed; an
//!   installed revoked build's update overrides deferral like
//!   the floor, and [`revoked_installed`] names it even when no
//!   replacement exists yet. Unlike the floor (a range), this
//!   targets exact versions, so older good builds stay valid.
//! - Local activity journal ([`JournalEntry`] in [`state`]):
//!   real persisted mutations (install/update/rollback/
//!   uninstall/pin/skip/hold) recorded with timestamps in the
//!   state file, bounded, shown by `--history`; preview/
//!   simulated lifecycle never journals, nothing is transmitted.
//! - Download progress modeling ([`DownloadProgress`]: percent,
//!   throughput, ETA), update checking against a local manifest
//!   file ([`check_updates`], [`load_signed_manifest_file`]), and
//!   remote update checking / verified download / install staging
//!   ([`remote`]: HTTPS via the Crabby TLS 1.3 stack, Ed25519
//!   manifest verification, SHA-256 artifact verification).
//!
//! What this is not yet: a production store. No store server or
//! production signing key exists, so the shipped app pins no key
//! and its GUI downloads stay clearly labeled simulated until a
//! remote manifest is configured (debug fixture or, later, the
//! pinned production key). Staging never executes an installer;
//! see `docs/SIGNING.md`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crabby_suite_ui::{adler32, png_chunk};

pub mod agent;
pub mod i18n;
pub use i18n::{availability_label, category_label, tr, Locale};
pub mod plan;
pub mod portability;
pub mod preflight;
pub use plan::{
    build_install_plan, build_install_plan_with_space, InstallPlan, PlanStep, PlanStepStatus,
};
pub use portability::{
    apply_import, export_state, parse_bundle, preview_import, ImportPolicy, ImportPreview,
    ImportedBundle, BUNDLE_HEADER, MAX_BUNDLE_BYTES,
};
pub use preflight::{
    assess_batch, assess_space, available_space_bytes, batch_requirement, check_space_for,
    SpaceRequirement, SpaceVerdict, SPACE_MARGIN_BYTES,
};
pub mod channels;
pub mod deps;
pub use deps::{
    merge_ranged_relations, merge_relations, plan_uninstall, relations_from_manifest,
    resolve_install, resolve_install_full, signed_install_blockers, AppRelations, Dependency,
    FullResolutionPlan, PlannedUninstall, ResolutionPlan, ResolveAction, ResolvedApp,
    UninstallPlan, UninstallPolicy, UninstallReason,
};
pub mod delta;
pub mod entitlement;
pub use entitlement::{
    evaluate_entitlement, install_rollout_bucket, plan_update_access, plan_update_access_batch,
    resolve_channel, transition as entitlement_transition, AccessDecision, ChannelOffer,
    ChannelResolution, Entitlement, EntitlementAudit, EntitlementEvent, EntitlementPolicy,
    EntitlementState, UpdateAccessBatch, UpdateAccessDecision, UpdateAccessInput, UpdateAccessPlan,
    MAX_AUDIT_ENTRIES, MAX_CHANNEL_OFFERS, MAX_ENTITLEMENT_BATCH,
};
pub mod download_queue;
pub mod library;
pub use download_queue::{
    load_queue, queue_path, save_queue, DownloadQueue, IntegrityState, QueueEntry, QueueState,
    MAX_QUEUE_ENTRIES,
};
pub mod reviews;
pub use reviews::{
    load_reviews, reviews_path, save_reviews, RatingSummary, Review, ReviewState, Reviews,
    MAX_REVIEWS,
};
pub mod gift_redeem;
pub use gift_redeem::{
    code_from_payload, gift_path, load_gift_plans, save_gift_plans, validate_code, GiftPlans,
    RedeemPlan, RedeemState,
};
pub mod storage_usage;
pub use storage_usage::{
    category_root, execute_clear_cache, human_bytes, load_usage, measure_and_record,
    measure_app_storage, parse_sizes, save_usage, usage_path, AppUsage, ClearCachePlan,
    ClearReport, ClearTarget, ClearedCategory, MeasuredCategory, StorageUsage, UsageCategory,
    MAX_MEASURE_DEPTH, MAX_MEASURE_ENTRIES,
};
pub mod bundles;
pub use bundles::{
    bundles_path, load_bundles, money as bundle_money, save_bundles, Bundle,
    BundleItem as AppBundleItem, BundlePlan, BundleQuote, Bundles,
};
pub mod compat;
pub use compat::{
    compat_path, load_compat, save_compat, AppRequirements, CompatBook, DeviceProfile,
};
pub mod addons;
pub mod bundle_depth;
pub mod dev_responses;
pub mod editorial;
pub mod preorder;
pub mod region_pricing;
pub mod sandbox_grants;
pub mod search_facets;
pub mod update_notes_diff;
pub use editorial::{
    editorial_path, load_editorial, save_editorial, Collection, CollectionState, EditorialBook,
};
pub mod parental;
pub use addons::{
    addons_path, load_addons, save_addons, Addon, AddonKind, AddonState, AddonsBook, Ownership,
    OwnershipState,
};
pub use bundle_depth::{
    bundle_depth_path, load_bundle_depth, save_bundle_depth, BundleDepthBook, BundleDepthEntry,
};
pub use dev_responses::{
    dev_responses_path, load_dev_responses, save_dev_responses, DevResponse, DevResponsesBook,
};
pub use family_approvals::{
    family_approvals_path, load_family_approvals, save_family_approvals, FamilyApproval,
    FamilyApprovalsBook,
};
pub use parental::{
    load_parental, parental_path, save_parental, AppRating, Approval, ApprovalState, FamilyProfile,
    ParentalBook,
};
pub use preorder::{
    load_preorder, preorder_path, save_preorder, Offer, OfferState, PreorderBook, Reservation,
    ReservationState,
};
pub use region_pricing::{
    load_region_pricing, region_pricing_path, save_region_pricing, RegionPrice, RegionPricingBook,
};
pub use sandbox_grants::{
    load_sandbox_grants, sandbox_grants_path, save_sandbox_grants, GrantScope, GrantState,
    Permission, SandboxGrant, SandboxGrantsBook,
};
pub use search_facets::{
    load_search_facets, save_search_facets, search_facets_path, FacetEntry, FacetFilter,
    SearchFacetsBook,
};
pub use subscriptions::{
    load_subscriptions, save_subscriptions, subscriptions_path, Subscription, SubscriptionsBook,
};
pub use update_notes_diff::{
    load_update_notes_diff, save_update_notes_diff, update_notes_diff_path, DiffNote, NoteCategory,
    UpdateNotesDiffBook,
};
pub use update_scheduling::{
    load_update_scheduling, save_update_scheduling, update_scheduling_path, UpdateSchedule,
    UpdateSchedulingBook,
};
pub mod detail_media;
pub use detail_media::{
    app_detail_path, load_app_detail, save_app_detail, AppDetail, MediaItem, MediaKind,
    PermissionDeclaration, PrivacyDeclaration, PrivacyUse,
};
pub mod price_history;
pub use price_history::{
    load_price_history, money as price_money, price_history_path, save_price_history, AlertState,
    PriceHistory, PriceObservation, SaleAlert,
};
pub mod download_history;
pub mod ratings_histogram;
pub use download_history::{
    download_history_path, load_download_history, save_download_history, DownloadHistoryBook,
    DownloadRecord,
};
pub use ratings_histogram::{
    load_ratings_histogram, ratings_histogram_path, save_ratings_histogram, RatingsHistogram,
    RatingsHistogramBook,
};
pub mod developer_verification;
pub use developer_verification::{
    developer_verification_path, load_developer_verification, save_developer_verification,
    DeveloperVerificationBook, VerificationCheck,
};
pub mod family_approvals;
pub mod sharing;
pub mod subscriptions;
pub mod update_scheduling;
pub use sharing::{load_sharing, save_sharing, sharing_path, ShareEntry, ShareState, Sharing};
pub mod wishlist;
pub use wishlist::{
    load_wishlist, save_wishlist, valid_collection, wishlist_path, Wishlist, DEFAULT_COLLECTION,
    MAX_WISHLIST_ENTRIES, WISHLIST_FILE,
};
pub mod offline_bundle;
pub use offline_bundle::{
    plan_offline_bundle, plan_offline_bundle_ranged, verify_bundle_contents, BundleBlocker,
    BundleContentsReport, BundleItem, BundlePolicy, BundlePurpose, BundleVolume, OfflineBundlePlan,
    PresentArtifact, MAX_BUNDLE_ITEMS, MAX_BUNDLE_VOLUMES,
};
pub mod remote;
pub mod rollout_plan;
pub use rollout_plan::{
    device_wave_decision, plan_channel_promotion, plan_rollout, DeviceWave, PromotionFacts,
    PromotionGate, PromotionPlan, RolloutBlocker, RolloutDecision, RolloutPlan, RolloutSchedule,
    RolloutWaveSpec, WaveOutcomes, MAX_ROLLOUT_WAVES,
};
pub mod schedule;
pub use schedule::{
    backoff_secs, parse_ioreg_idle_active, parse_loginctl_idle_at, parse_loginctl_sessions,
    parse_nmcli_metered, probe_from_pmset_batt, probe_from_windows_power_status,
    probe_host_conditions, probe_real_host_conditions, user_active_from_idle_ms, AutoUpdateMode,
    AutoUpdatePolicy, DeferReason, DeviceConditions, HostProbe, MaintenanceWindow, PendingUpdate,
    QueuePlan, UpdateAction, UpdateDecision, BASE_BACKOFF_SECS, MAX_BACKOFF_SECS,
    MAX_PENDING_UPDATES, MAX_WINDOWS, USER_ACTIVE_IDLE_SECS,
};
pub mod state;
pub use channels::{
    assess_channel_switch, evaluate_offer, evaluate_offers, plan_rollback, rollout_bucket, Channel,
    ChannelSwitch, OfferDecision, RollbackPlan, RollbackRefusal, UpdatePolicy, VersionHistory,
};
pub mod install_exec;
pub use install_exec::{
    execute_install_batch, install_batch_txn_path, recover_install_batch, BatchInstallItem,
    InstallBatchReport, InstallBatchTxn, InstalledBatchApp, INSTALL_BATCH_TXN_FILE,
    MAX_INSTALL_BATCH,
};
pub mod txn;
pub mod uninstall_exec;
pub use uninstall_exec::{
    execute_uninstall_batch, recover_uninstalls, uninstall_txn_path, RemovedApp,
    UninstallExecReport, UninstallTxn, MAX_UNINSTALL_BATCH, UNINSTALL_TXN_FILE,
};
#[cfg(test)]
mod proof100;
#[cfg(test)]
mod proof102;
#[cfg(test)]
mod proof107;
#[cfg(test)]
mod proof114;
#[cfg(test)]
mod proof151;
#[cfg(test)]
mod proof152;
#[cfg(test)]
mod proof76;
pub mod update_plan;
pub mod version_range;
pub use library::{
    audit_library, reclaim_library, ArtifactLocation, ArtifactRole, Integrity, LibraryAudit,
    LibraryFinding, ReclaimReport, MAX_AUDIT_FINDINGS, MAX_AUDIT_HASH_BYTES,
};
pub use state::{
    generate_device_id, load_state, save_state, state_path, valid_app_id, valid_device_id,
    JournalEntry, JournalKind, StoreState, MAX_JOURNAL_ENTRIES, STATE_FILE,
};
pub use txn::{
    abort_install, begin_install, commit_install, pending_txn, recover_installs, txn_path,
    InstallTxn, RecoveryOutcome, RecoveryReport, TXN_FILE,
};
pub use update_plan::{
    assess_migration, build_update_plan, build_updates_report, channel_switch_report,
    compare_versions, downgrade_guard, plan_rollback_detailed, retention_plan, rollout_wave,
    verify_rollback_confirmation, verify_update_confirmation, ChannelSwitchReport,
    ChannelSwitchRow, DetailedRollbackPlan, DetailedRollbackRefusal, DowngradeGuard, GuardedEntry,
    MigrationAssessment, MigrationFlags, MigrationLevel, RetentionDecision, RetentionPlan,
    RetentionPolicy, RollbackRequest, RolloutWave, UpdatePlan, UpdatePlanRow, UpdatePlanStep,
    VersionRelation, VersionStep,
};
pub use version_range::{
    offered_from_manifest, plan_from_manifest, plan_optional, ranged_relations_from_manifest,
    signed_range_blockers, IncludedApp, InclusionAction, OfferedApp, OptionalPlan, OptionalPolicy,
    RangedRelation, RelationKind, SignedRangeRelation, SkippedApp, VersionRange,
    MAX_INTERSECT_ALTERNATIVES, MAX_INTERSECT_COMPARATORS, MAX_OPTIONAL_APPS, MAX_OPTIONAL_DEPTH,
    MAX_OPTIONAL_RELATIONS, MAX_RANGE_TEXT_LEN, MAX_UNION_ALTERNATIVES,
};

pub use delta::{
    apply_delta, apply_delta_streaming, create_delta, inspect_delta, is_worthwhile, DeltaError,
    DeltaHeader,
};
pub use remote::{
    accept_fetched_manifest, cached_manifest_epoch, check_remote_updates,
    check_remote_updates_gated, check_remote_updates_gated_report,
    check_remote_updates_gated_report_with_digest, check_remote_updates_gated_with_digest,
    discard_staged, download_and_stage, download_delta_and_stage, download_delta_and_stage_reader,
    fetch_bytes, fetch_bytes_conditional, fetch_remote_manifest, fetch_remote_signed_manifest,
    fetch_streaming, gate_fetched_manifest, gate_fetched_manifest_with_digest, install_staged,
    load_cached_manifest, load_cached_validators, parse_pubkey_hex, parse_retry_after,
    pending_staged, plan_download, redact_url_for_display, remote_config_from_env,
    require_secure_url, resolve_remote_config, resolve_remote_config_with_mirrors,
    save_cached_manifest, save_cached_validators, stage_artifact_bytes, stage_artifact_reader,
    uninstall_artifact, CachedManifest, DownloadPlan, FetchOutcome, GatedCheckReport,
    InstalledArtifact, RemoteConfig, RemoteError, StagedInstall, Validators, ENV_MANIFEST_MIRRORS,
    MAX_MANIFEST_MIRRORS, STORE_MANIFEST_MIRRORS, STORE_MANIFEST_URL, STORE_PUBLIC_KEY,
};

// ------------------------------------------------------------------ version

/// `MAJOR.MINOR.PATCH[-prerelease]`, compared numerically; a release
/// outranks its own prereleases (`1.0.0` > `1.0.0-rc1`).
#[derive(Clone, Debug, Eq)]
pub struct Version {
    pub parts: [u64; 3],
    pub prerelease: Vec<String>,
    pub raw: String,
}

impl Version {
    pub fn parse(raw: &str) -> Option<Version> {
        let raw = raw.trim().trim_start_matches('v');
        if raw.is_empty() || raw.len() > 64 {
            return None;
        }
        let (core, pre) = match raw.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (raw, None),
        };
        let mut parts = [0u64; 3];
        let mut seen = 0;
        for (i, piece) in core.split('.').enumerate() {
            // Semver-canonical: no leading zeros ("01" is not a
            // version, and accepting it would let two spellings of
            // one version occupy two install directories).
            if i >= 3
                || piece.is_empty()
                || !piece.bytes().all(|b| b.is_ascii_digit())
                || (piece.len() > 1 && piece.starts_with('0'))
            {
                return None;
            }
            parts[i] = piece.parse().ok()?;
            seen += 1;
        }
        if seen == 0 {
            return None;
        }
        let prerelease = match pre {
            None => Vec::new(),
            Some(p) => {
                // Prerelease identifiers are [0-9A-Za-z-] only
                // (the raw string becomes a directory name, so a
                // slash or ".." must never parse), numeric ones
                // carry no leading zeros.
                if p.is_empty()
                    || p.split('.').any(|s| {
                        s.is_empty()
                            || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            || (s.len() > 1
                                && s.starts_with('0')
                                && s.bytes().all(|b| b.is_ascii_digit()))
                    })
                {
                    return None;
                }
                p.split('.').map(|s| s.to_string()).collect()
            }
        };
        Some(Version {
            parts,
            prerelease,
            raw: raw.to_string(),
        })
    }
}

impl Version {
    /// True only when `raw` is the canonical spelling of
    /// `parts`/`prerelease`. Hand-built versions with a forged
    /// `raw` (pipes/newlines) must never reach signed text,
    /// directory names, or markers.
    pub fn is_canonical(&self) -> bool {
        Version::parse(&self.raw).is_some_and(|p| {
            p.raw == self.raw && p.parts == self.parts && p.prerelease == self.prerelease
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.raw)
    }
}
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}
impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        match self.parts.cmp(&other.parts) {
            Equal => {}
            ord => return ord,
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Equal,
            (true, false) => Greater,
            (false, true) => Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(&other.prerelease) {
                    // Numeric identifiers compare numerically
                    // even wider than u64: no leading zeros are
                    // allowed, so length then lexical order is
                    // numeric order. (Parsing to u64 would demote
                    // a huge numeric identifier to alphanumeric
                    // and could rank a downgrade as an update.)
                    let a_num = a.bytes().all(|c| c.is_ascii_digit());
                    let b_num = b.bytes().all(|c| c.is_ascii_digit());
                    let ord = match (a_num, b_num) {
                        (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
                        (true, false) => Less,
                        (false, true) => Greater,
                        (false, false) => a.cmp(b),
                    };
                    if ord != Equal {
                        return ord;
                    }
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// ------------------------------------------------------------------ catalog

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Files,
    System,
    Developer,
    Productivity,
    Suite,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Files => "Files",
            Category::System => "System",
            Category::Developer => "Developer tools",
            Category::Productivity => "Productivity",
            Category::Suite => "Crabby suite",
        }
    }
    pub const ALL: [Category; 5] = [
        Category::Files,
        Category::System,
        Category::Developer,
        Category::Productivity,
        Category::Suite,
    ];
}

/// Honest availability. `Planned` entries are roadmap items shown for
/// transparency; they have no version, no size, and cannot install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Released (pre-release builds today; unsigned, labeled as such).
    Available,
    /// Built and usable, not yet a numbered public release.
    Preview,
    /// On the roadmap; not built yet.
    Planned,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::Available => "Available",
            Availability::Preview => "Preview",
            Availability::Planned => "Planned",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseNote {
    pub version: String,
    /// ISO date `YYYY-MM-DD`, or empty when not dated.
    pub date: String,
    pub highlights: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AppEntry {
    /// Stable reverse-style id, e.g. `com.crabbyfiles.files`.
    pub id: String,
    pub name: String,
    pub tagline: String,
    pub description: String,
    pub category: Category,
    /// `None` for planned apps that have no build yet.
    pub version: Option<Version>,
    /// Download size when a real artifact size is known. `None` is
    /// shown as "size varies by platform" rather than invented.
    pub size_bytes: Option<u64>,
    pub publisher: String,
    pub license: String,
    pub availability: Availability,
    pub platforms: Vec<&'static str>,
    pub release_notes: Vec<ReleaseNote>,
}

impl AppEntry {
    pub fn installable(&self) -> bool {
        self.availability != Availability::Planned && self.version.is_some()
    }
    pub fn version_label(&self) -> String {
        match &self.version {
            Some(v) => format!("v{v}"),
            None => "No release yet".to_string(),
        }
    }
    pub fn size_label(&self) -> String {
        match self.size_bytes {
            Some(n) => format_bytes(n),
            None if self.availability == Availability::Planned => "—".to_string(),
            None => "Varies by platform".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Catalog {
    pub apps: Vec<AppEntry>,
    /// Where these entries came from, shown in the UI verbatim so a
    /// local/preview catalog is never mistaken for a live store.
    pub source_label: String,
}

impl Catalog {
    /// First app with exactly this id, if any. A single
    /// lookup is a linear scan by design: `apps` is a
    /// public, unsorted vec (a merged remote catalog can
    /// hold far more than the builtin 21), so there is
    /// no index to binary-search and building one for
    /// one lookup would cost more than the scan. Batch
    /// callers use [`Catalog::get_many`].
    pub fn get(&self, id: &str) -> Option<&AppEntry> {
        self.apps.iter().find(|a| a.id == id)
    }

    /// [`Catalog::get`] for a batch of ids, in input
    /// order (duplicates included, first match per id,
    /// exact case-sensitive identity as `get`). Small
    /// batches keep the per-id scan; larger ones build
    /// a borrowed first-match index once instead of
    /// rescanning the whole catalog per id.
    pub fn get_many(&self, ids: &[&str]) -> Vec<Option<&AppEntry>> {
        if ids.len() <= 8 {
            return ids.iter().map(|id| self.get(id)).collect();
        }
        let mut index: std::collections::HashMap<&str, &AppEntry> =
            std::collections::HashMap::with_capacity(self.apps.len());
        for app in &self.apps {
            index.entry(app.id.as_str()).or_insert(app);
        }
        ids.iter().map(|id| index.get(id).copied()).collect()
    }
    /// Case-insensitive search: every whitespace-separated token
    /// must appear in the name, tagline, description, category,
    /// publisher, or app id, optionally restricted to one
    /// category. Empty query = all (in category).
    pub fn search<'a>(&'a self, query: &str, category: Option<Category>) -> Vec<&'a AppEntry> {
        // The 16-token cap applies before deduplication, as
        // before: a 17th token is ignored even when the
        // first 16 repeat. Exact duplicate tokens are then
        // folded away (an `all` over duplicates is the same
        // verdict), so a repeated token is not rescanned
        // against every app.
        let mut tokens: Vec<String> = Vec::new();
        for token in query.split_whitespace().take(16) {
            let token = token.to_lowercase();
            if !tokens.contains(&token) {
                tokens.push(token);
            }
        }
        if tokens.is_empty() {
            return self
                .apps
                .iter()
                .filter(|a| category.is_none_or(|c| a.category == c))
                .collect();
        }
        // One reused haystack buffer instead of a fresh
        // `format!` + `to_lowercase` allocation per app
        // (the catalog is caller-sized: a merged remote
        // catalog can hold far more than the builtin 21).
        // ASCII text lowercases in place, which is exactly
        // `to_lowercase` for ASCII; other text folds
        // char-wise into a second reused buffer, except
        // text containing `Σ`, whose whole-string final
        // sigma form is context-dependent and keeps the
        // allocating reference path.
        let mut haystack = String::new();
        let mut folded = String::new();
        let mut hits = Vec::new();
        for app in &self.apps {
            if !category.is_none_or(|c| app.category == c) {
                continue;
            }
            haystack.clear();
            for (i, field) in [
                app.name.as_str(),
                app.tagline.as_str(),
                app.description.as_str(),
                app.category.label(),
                app.publisher.as_str(),
                app.id.as_str(),
            ]
            .into_iter()
            .enumerate()
            {
                if i > 0 {
                    haystack.push(' ');
                }
                haystack.push_str(field);
            }
            let matched = if haystack.is_ascii() {
                haystack.make_ascii_lowercase();
                tokens.iter().all(|t| haystack.contains(t))
            } else if haystack.contains('\u{3a3}') {
                let lowered = haystack.to_lowercase();
                tokens.iter().all(|t| lowered.contains(t))
            } else {
                folded.clear();
                folded.extend(haystack.chars().flat_map(char::to_lowercase));
                tokens.iter().all(|t| folded.contains(t))
            };
            if matched {
                hits.push(app);
            }
        }
        hits
    }
}

fn entry(
    id: &str,
    name: &str,
    tagline: &str,
    description: &str,
    category: Category,
    version: Option<&str>,
    availability: Availability,
    notes: Vec<ReleaseNote>,
) -> AppEntry {
    AppEntry {
        id: id.to_string(),
        name: name.to_string(),
        tagline: tagline.to_string(),
        description: description.to_string(),
        category,
        version: version.and_then(Version::parse),
        // Real artifact sizes differ per OS/arch and are not pinned
        // here; a signed manifest carries the exact size per artifact.
        size_bytes: None,
        publisher: "CrabbyFiles".to_string(),
        license: "MIT (free, open source)".to_string(),
        availability,
        platforms: vec!["Windows", "Linux", "macOS"],
        release_notes: notes,
    }
}

/// The shipped preview catalog: every core suite app (the 19 of
/// `docs/CORE_SUITE_GAPS.md`) plus Shell and Widgets, at their
/// workspace version (0.2.0 preview; CrabbyFiles itself is the
/// released 0.1.3). Sizes are deliberately not invented (see
/// [`AppEntry::size_bytes`]); a signed manifest carries exact
/// per-artifact sizes and supersedes these versions when fetched.
pub fn builtin_catalog() -> Catalog {
    let apps = vec![
        entry(
            "com.crabbyfiles.files",
            "CrabbyFiles",
            "Fast file explorer with a familiar Windows feel",
            "A polished cross-platform file explorer built on the Crabby UI engine: own platform layer, CPU renderer, and text engine in pure Rust. Tabs, search, previews, and nearby sharing, with no telemetry.",
            Category::Files,
            Some("0.1.3"),
            Availability::Available,
            vec![ReleaseNote {
                version: "0.1.3".into(),
                date: "2026-12-14".into(),
                highlights: vec![
                    "Fixed blank text on Arch Linux (first real-user bug report)".into(),
                    "Pre-release builds for Windows, Linux, and macOS (unsigned)".into(),
                ],
            }],
        ),
        entry(
            "com.crabbyfiles.browser",
            "Crabby Browser",
            "Tabbed browser on the Crabby engine, no webview",
            "A tabbed browser with the Crabby pure-Rust HTML/CSS engine slice: file, data, HTTP and HTTPS fetch, DOM, basic CSS layout, links, reader fallback, and a JavaScript subset interpreter.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.mail",
            "Crabby Mail",
            "Local-first mail with IMAP/SMTP over TLS",
            "A three-pane mail client on the Crabby UI engine: IMAP and SMTP over TLS, offline outbox queue, folders, search, and local-first storage. No telemetry.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.calendar",
            "Crabby Calendar",
            "Month, week, day and agenda with reminders",
            "A calendar with recurrence, reminders, and ICS import/export on the Crabby UI engine, plus CalDAV sync support in the core.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.notes",
            "Crabby Notes",
            "Notebooks, tags and markdown notes",
            "Notebooks, tags, wiki links, search, and markdown notes on the Crabby UI engine, stored locally.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.media",
            "Crabby Media",
            "Music and video player and library",
            "A music and video player and library for the Crabby suite on the Crabby UI engine, with pure-Rust demuxers and decoders; formats that are indexed only are labeled as such.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.pdf",
            "Crabby PDF",
            "PDF reader with forms and annotations",
            "A standalone PDF reader and editor-lite on the Crabby UI engine: outline, search, AcroForm fields, annotations, and layers, rendered by the own engine.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.archive",
            "Crabby Archive",
            "ZIP, TAR, 7z and RAR archive manager",
            "A standalone archive manager on the Crabby engine: list, preview, test, and extract ZIP, TAR and compressed TAR, 7z, and RAR, including encrypted archives with a password prompt.",
            Category::Files,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.backup",
            "Crabby Backup",
            "Local snapshot backup, verify and restore",
            "Local snapshot backup with incremental diff, integrity verify, and restore on the Crabby UI engine. Backups stay on your disks; no cloud account, no telemetry.",
            Category::System,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.office",
            "Crabby Office",
            "Writer, Sheets and Slides",
            "Documents, spreadsheets, and presentations with real document, spreadsheet, and presentation models on the Crabby UI engine. Imports and exports common Office and OpenDocument formats; macros never run.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.store",
            "Crabby Store",
            "Suite catalog and signed updater (this app)",
            "Browse the Crabby suite, see what is installed, and check for updates against an Ed25519-signed manifest (local file or HTTPS). Free apps only; no purchases and no telemetry.",
            Category::Suite,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.terminal",
            "Crabby Terminal",
            "Tabbed terminal on the Crabby engine",
            "A native tabbed terminal with profiles and sessions, rendered by the Crabby engine instead of a webview. PowerShell-first on Windows.",
            Category::Developer,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.text-editor",
            "Crabby Text Editor",
            "Tabbed editor with syntax highlighting",
            "A standalone tabbed editor with syntax highlighting, find and replace, folding, and session restore on the Crabby UI engine.",
            Category::Developer,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.image-viewer",
            "Crabby Image Viewer",
            "Fast image viewing and light edits",
            "A standalone photo viewer with zoom, gallery, EXIF, and light edits on the Crabby UI engine.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.task-manager",
            "Crabby Task Manager",
            "CPU, memory, and process manager",
            "Live CPU (total, per-core, history graph), memory and swap, and a sortable, searchable process table with guarded End task. Same engine and themes as CrabbyFiles.",
            Category::System,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.paint",
            "Crabby Paint",
            "Raster drawing with layers and text",
            "Lightweight raster drawing on the Crabby UI engine: brush, shapes, fill, selections, layers, and editable text objects.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.calculator",
            "Crabby Calculator",
            "Standard, scientific, units and programmer",
            "Standard and scientific calculator, unit converter, and programmer mode on the Crabby UI engine.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.clock",
            "Crabby Clock",
            "World clock, stopwatch, timers and alarms",
            "World clock, stopwatch, countdown timers, and alarms on the Crabby UI engine.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.clipboard",
            "Crabby Clipboard",
            "Clipboard history with pins and search",
            "Clipboard history with search, pins, kind detection, and sensitive-entry masking on the Crabby UI engine. History stays local.",
            Category::System,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.shell",
            "Crabby Shell",
            "Taskbar, launcher, and control center layer",
            "A shell layer (taskbar, Start/launcher, control center) over your existing window manager, not a shell replacement. Boot-proven in the Crabby distro image.",
            Category::System,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
        entry(
            "com.crabbyfiles.widgets",
            "Crabby Widgets",
            "Widget board: clock, calendar, system and notes",
            "A reorderable widget dashboard on the Crabby UI engine: live clock, mini calendar, system, battery, and network readouts, notes, and to-dos. Weather and media show an honest not-connected state until a provider or session backend is wired.",
            Category::Productivity,
            Some("0.2.0"),
            Availability::Preview,
            vec![],
        ),
    ];
    Catalog {
        apps,
        source_label: "Local catalog manifest (preview) - no remote store service".to_string(),
    }
}

/// Human byte size, binary units, one decimal past KB.
pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

// ---------------------------------------------------------- download progress

/// Byte-count progress for one artifact download. Time is supplied by
/// the caller (elapsed seconds) so the model stays deterministic and
/// testable; the GUI feeds it a real clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: u64,
}

impl DownloadProgress {
    pub fn new(total: u64) -> Self {
        Self {
            downloaded: 0,
            total,
        }
    }
    /// Record progress; clamped so a buggy transport can never report
    /// more than the signed manifest size.
    pub fn advance_to(&mut self, downloaded: u64) {
        self.downloaded = downloaded.min(self.total);
    }
    pub fn advance_by(&mut self, delta: u64) {
        self.advance_to(self.downloaded.saturating_add(delta));
    }
    pub fn fraction(&self) -> f64 {
        if self.total == 0 {
            return 1.0;
        }
        self.downloaded as f64 / self.total as f64
    }
    pub fn percent(&self) -> u32 {
        (self.fraction() * 100.0).round() as u32
    }
    pub fn is_complete(&self) -> bool {
        self.downloaded >= self.total
    }
    pub fn remaining(&self) -> u64 {
        self.total.saturating_sub(self.downloaded)
    }
    /// Bytes/sec over `elapsed_secs`; `None` before any measurable time.
    pub fn bytes_per_sec(&self, elapsed_secs: f64) -> Option<f64> {
        if elapsed_secs <= 0.0 || self.downloaded == 0 {
            None
        } else {
            Some(self.downloaded as f64 / elapsed_secs)
        }
    }
    /// Estimated seconds left at the average rate; `None` when the
    /// rate is unknown, `Some(0)` when complete.
    pub fn eta_secs(&self, elapsed_secs: f64) -> Option<f64> {
        if self.is_complete() {
            return Some(0.0);
        }
        self.bytes_per_sec(elapsed_secs)
            .map(|rate| self.remaining() as f64 / rate)
    }
    pub fn label(&self, elapsed_secs: f64) -> String {
        let mut s = format!(
            "{} of {} ({}%)",
            format_bytes(self.downloaded),
            format_bytes(self.total),
            self.percent()
        );
        if let Some(rate) = self.bytes_per_sec(elapsed_secs) {
            s.push_str(&format!(" · {}/s", format_bytes(rate as u64)));
        }
        if let Some(eta) = self.eta_secs(elapsed_secs) {
            if eta > 0.0 {
                s.push_str(&format!(" · {} left", format_duration(eta)));
            }
        }
        s
    }
}

pub fn format_duration(secs: f64) -> String {
    let s = secs.round().max(0.0) as u64;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    }
}

// ------------------------------------------------------------- state machine

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailStage {
    Download,
    Verify,
    Install,
    Uninstall,
}

impl FailStage {
    pub fn label(self) -> &'static str {
        match self {
            FailStage::Download => "Download",
            FailStage::Verify => "Verification",
            FailStage::Install => "Install",
            FailStage::Uninstall => "Uninstall",
        }
    }
}

/// Per-app install lifecycle. Busy states carry the data the UI needs
/// (progress, from/to versions) so rendering never guesses.
#[derive(Clone, Debug, PartialEq)]
pub enum InstallState {
    NotInstalled,
    Queued {
        target: Version,
    },
    Downloading {
        target: Version,
        progress: DownloadProgress,
        /// Installed version being replaced, when this is an update.
        updating_from: Option<Version>,
    },
    Verifying {
        target: Version,
        updating_from: Option<Version>,
    },
    Installing {
        target: Version,
        updating_from: Option<Version>,
    },
    Installed {
        version: Version,
    },
    UpdateAvailable {
        installed: Version,
        available: Version,
    },
    Uninstalling {
        version: Version,
    },
    Failed {
        stage: FailStage,
        reason: String,
        /// Version still usable on disk, if any (failed update keeps
        /// the old install; failed first install keeps nothing).
        installed: Option<Version>,
        retryable: bool,
    },
}

impl InstallState {
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            InstallState::Queued { .. }
                | InstallState::Downloading { .. }
                | InstallState::Verifying { .. }
                | InstallState::Installing { .. }
                | InstallState::Uninstalling { .. }
        )
    }
    pub fn installed_version(&self) -> Option<&Version> {
        match self {
            InstallState::Installed { version } => Some(version),
            InstallState::UpdateAvailable { installed, .. } => Some(installed),
            InstallState::Downloading { updating_from, .. }
            | InstallState::Verifying { updating_from, .. }
            | InstallState::Installing { updating_from, .. } => updating_from.as_ref(),
            InstallState::Uninstalling { version } => Some(version),
            InstallState::Failed { installed, .. } => installed.as_ref(),
            InstallState::NotInstalled | InstallState::Queued { .. } => None,
        }
    }
    /// Short chip text for cards/lists.
    pub fn chip_label(&self) -> String {
        match self {
            InstallState::NotInstalled => "Not installed".into(),
            InstallState::Queued { .. } => "Queued".into(),
            InstallState::Downloading { progress, .. } => {
                format!("Downloading {}%", progress.percent())
            }
            InstallState::Verifying { .. } => "Verifying signature".into(),
            InstallState::Installing { .. } => "Installing".into(),
            InstallState::Installed { version } => format!("Installed v{version}"),
            InstallState::UpdateAvailable { available, .. } => {
                format!("Update to v{available}")
            }
            InstallState::Uninstalling { .. } => "Uninstalling".into(),
            InstallState::Failed { stage, .. } => format!("{} failed", stage.label()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum StoreEvent {
    /// User asked to install (from NotInstalled / Failed-retryable)
    /// or update (from UpdateAvailable). `total_bytes` is the signed
    /// manifest size when known.
    RequestInstall {
        target: Version,
        total_bytes: u64,
    },
    /// User explicitly confirmed a rollback to a strictly older
    /// version (planner-gated in `channels::plan_rollback`: signed
    /// manifest listing that exact version, explicit confirmation,
    /// data-risk acknowledgement). Deliberately distinct from
    /// `RequestInstall` so a downgrade can never ride the ordinary
    /// install/update path.
    RequestRollback {
        target: Version,
        total_bytes: u64,
    },
    DownloadStarted,
    DownloadProgressed {
        downloaded: u64,
    },
    DownloadFinished,
    /// Artifact hash + manifest signature checked OK.
    VerificationPassed,
    InstallFinished,
    RequestUninstall,
    UninstallFinished,
    /// An update check found a newer version than installed.
    UpdateFound {
        available: Version,
    },
    /// An update check found nothing newer (clears a stale offer).
    UpdateCleared,
    Failed {
        stage: FailStage,
        reason: String,
        retryable: bool,
    },
    /// User cancelled a queued/downloading operation.
    Cancelled,
    /// Dismiss a failure, returning to the pre-failure resting state.
    DismissFailure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionError {
    pub from: String,
    pub event: String,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "illegal store transition: {} on state {}",
            self.event, self.from
        )
    }
}
impl std::error::Error for TransitionError {}

fn state_name(s: &InstallState) -> &'static str {
    match s {
        InstallState::NotInstalled => "NotInstalled",
        InstallState::Queued { .. } => "Queued",
        InstallState::Downloading { .. } => "Downloading",
        InstallState::Verifying { .. } => "Verifying",
        InstallState::Installing { .. } => "Installing",
        InstallState::Installed { .. } => "Installed",
        InstallState::UpdateAvailable { .. } => "UpdateAvailable",
        InstallState::Uninstalling { .. } => "Uninstalling",
        InstallState::Failed { .. } => "Failed",
    }
}

fn event_name(e: &StoreEvent) -> &'static str {
    match e {
        StoreEvent::RequestInstall { .. } => "RequestInstall",
        StoreEvent::RequestRollback { .. } => "RequestRollback",
        StoreEvent::DownloadStarted => "DownloadStarted",
        StoreEvent::DownloadProgressed { .. } => "DownloadProgressed",
        StoreEvent::DownloadFinished => "DownloadFinished",
        StoreEvent::VerificationPassed => "VerificationPassed",
        StoreEvent::InstallFinished => "InstallFinished",
        StoreEvent::RequestUninstall => "RequestUninstall",
        StoreEvent::UninstallFinished => "UninstallFinished",
        StoreEvent::UpdateFound { .. } => "UpdateFound",
        StoreEvent::UpdateCleared => "UpdateCleared",
        StoreEvent::Failed { .. } => "Failed",
        StoreEvent::Cancelled => "Cancelled",
        StoreEvent::DismissFailure => "DismissFailure",
    }
}

/// Pure transition function: `(state, event) -> Result<state>`.
/// `pending_total` remembers the queued download size between
/// `RequestInstall` and `DownloadStarted` (kept by [`Store`]).
pub fn transition(
    state: &InstallState,
    event: &StoreEvent,
    pending_total: u64,
) -> Result<InstallState, TransitionError> {
    use InstallState as S;
    use StoreEvent as E;
    let illegal = || TransitionError {
        from: state_name(state).to_string(),
        event: event_name(event).to_string(),
    };
    match (state, event) {
        // --- start install / update / retry
        (S::NotInstalled, E::RequestInstall { target, .. }) => Ok(S::Queued {
            target: target.clone(),
        }),
        // Retry may only move forward from whatever is still
        // installed: a downgrade must ride RequestRollback with
        // its planner/consent gates, never a failure retry.
        (
            S::Failed {
                retryable: true,
                installed,
                ..
            },
            E::RequestInstall { target, .. },
        ) if installed.as_ref().is_none_or(|v| target > v) => Ok(S::Queued {
            target: target.clone(),
        }),
        (S::UpdateAvailable { available, .. }, E::RequestInstall { target, .. })
            if target == available =>
        {
            Ok(S::Queued {
                target: target.clone(),
            })
        }
        // Reinstall same/newer over an installed app is an update path.
        (S::Installed { version }, E::RequestInstall { target, .. }) if target > version => {
            Ok(S::Queued {
                target: target.clone(),
            })
        }
        // Rollback is the only downgrade transition, and only to a
        // strictly older version from a resting installed state.
        // The planner/consent/signature gates live in the caller
        // (`channels::plan_rollback`); this machine only enforces
        // that the move really is a downgrade of an installed app.
        (S::Installed { version }, E::RequestRollback { target, .. }) if target < version => {
            Ok(S::Queued {
                target: target.clone(),
            })
        }
        (S::UpdateAvailable { installed, .. }, E::RequestRollback { target, .. })
            if target < installed =>
        {
            Ok(S::Queued {
                target: target.clone(),
            })
        }
        // --- download
        (S::Queued { target }, E::DownloadStarted) => Ok(S::Downloading {
            target: target.clone(),
            progress: DownloadProgress::new(pending_total),
            updating_from: None,
        }),
        (
            S::Downloading {
                target,
                progress,
                updating_from,
            },
            E::DownloadProgressed { downloaded },
        ) => {
            let mut progress = *progress;
            progress.advance_to(*downloaded);
            Ok(S::Downloading {
                target: target.clone(),
                progress,
                updating_from: updating_from.clone(),
            })
        }
        (
            S::Downloading {
                target,
                progress,
                updating_from,
            },
            E::DownloadFinished,
        ) if progress.is_complete() => Ok(S::Verifying {
            target: target.clone(),
            updating_from: updating_from.clone(),
        }),
        // --- verify + install
        (
            S::Verifying {
                target,
                updating_from,
            },
            E::VerificationPassed,
        ) => Ok(S::Installing {
            target: target.clone(),
            updating_from: updating_from.clone(),
        }),
        (S::Installing { target, .. }, E::InstallFinished) => Ok(S::Installed {
            version: target.clone(),
        }),
        // --- uninstall
        (S::Installed { version }, E::RequestUninstall) => Ok(S::Uninstalling {
            version: version.clone(),
        }),
        (S::UpdateAvailable { installed, .. }, E::RequestUninstall) => Ok(S::Uninstalling {
            version: installed.clone(),
        }),
        (S::Uninstalling { .. }, E::UninstallFinished) => Ok(S::NotInstalled),
        // --- update offers
        (S::Installed { version }, E::UpdateFound { available }) if available > version => {
            Ok(S::UpdateAvailable {
                installed: version.clone(),
                available: available.clone(),
            })
        }
        (S::UpdateAvailable { installed, .. }, E::UpdateFound { available })
            if available > installed =>
        {
            Ok(S::UpdateAvailable {
                installed: installed.clone(),
                available: available.clone(),
            })
        }
        (S::UpdateAvailable { installed, .. }, E::UpdateCleared) => Ok(S::Installed {
            version: installed.clone(),
        }),
        (S::Installed { .. }, E::UpdateCleared) => Ok(state.clone()),
        // --- failure from any busy state; old install survives
        (
            s,
            E::Failed {
                stage,
                reason,
                retryable,
            },
        ) if s.is_busy() => Ok(S::Failed {
            stage: *stage,
            reason: reason.clone(),
            installed: s.installed_version().cloned(),
            retryable: *retryable,
        }),
        // --- cancel queued/downloading; back to resting state
        (S::Queued { .. }, E::Cancelled) => Ok(S::NotInstalled),
        (
            S::Downloading {
                updating_from: Some(v),
                target,
                ..
            },
            E::Cancelled,
        ) => Ok(S::UpdateAvailable {
            installed: v.clone(),
            available: target.clone(),
        }),
        (
            S::Downloading {
                updating_from: None,
                ..
            },
            E::Cancelled,
        ) => Ok(S::NotInstalled),
        // --- dismiss failure
        (
            S::Failed {
                installed: Some(v), ..
            },
            E::DismissFailure,
        ) => Ok(S::Installed { version: v.clone() }),
        (
            S::Failed {
                installed: None, ..
            },
            E::DismissFailure,
        ) => Ok(S::NotInstalled),
        _ => Err(illegal()),
    }
}

/// The store's per-app state registry. Unknown ids read as
/// `NotInstalled`; only catalog ids should ever be written.
#[derive(Clone, Debug, Default)]
pub struct Store {
    states: BTreeMap<String, InstallState>,
    pending_totals: BTreeMap<String, u64>,
    /// Version being replaced, remembered across Queued -> Downloading
    /// so a failed/cancelled update restores the old install.
    updating_from: BTreeMap<String, Version>,
    /// Apps whose in-flight download is a rollback, so cancelling
    /// it restores `Installed` instead of inventing an "update
    /// available" offer for the older target.
    rolling_back: BTreeMap<String, Version>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn state(&self, app_id: &str) -> InstallState {
        self.states
            .get(app_id)
            .cloned()
            .unwrap_or(InstallState::NotInstalled)
    }
    pub fn set_installed(&mut self, app_id: &str, version: Version) {
        self.states
            .insert(app_id.to_string(), InstallState::Installed { version });
    }
    pub fn installed(&self) -> Vec<(&String, &Version)> {
        self.states
            .iter()
            .filter_map(|(id, s)| s.installed_version().map(|v| (id, v)))
            .collect()
    }
    pub fn updates_pending(&self) -> usize {
        self.states
            .values()
            .filter(|s| matches!(s, InstallState::UpdateAvailable { .. }))
            .count()
    }
    pub fn apply(
        &mut self,
        app_id: &str,
        event: StoreEvent,
    ) -> Result<InstallState, TransitionError> {
        let current = self.state(app_id);
        let request_total = match &event {
            StoreEvent::RequestInstall { total_bytes, .. }
            | StoreEvent::RequestRollback { total_bytes, .. } => Some(*total_bytes),
            _ => None,
        };
        let pending =
            request_total.unwrap_or_else(|| self.pending_totals.get(app_id).copied().unwrap_or(0));
        // Transition first: an illegal request must not poison the
        // remembered replaced-version / rollback bookkeeping.
        let mut next = transition(&current, &event, pending)?;
        if let Some(total_bytes) = request_total {
            self.pending_totals.insert(app_id.to_string(), total_bytes);
            if let Some(v) = current.installed_version() {
                self.updating_from.insert(app_id.to_string(), v.clone());
            } else {
                self.updating_from.remove(app_id);
            }
            if matches!(event, StoreEvent::RequestRollback { .. }) {
                if let Some(v) = current.installed_version() {
                    self.rolling_back.insert(app_id.to_string(), v.clone());
                }
            } else {
                self.rolling_back.remove(app_id);
            }
        }
        // Failure from Queued: the pure transition cannot know
        // the replaced version (Queued carries only the target),
        // so stamp the remembered one or dismiss/retry would
        // lose a real install and admit a downgrade.
        if let InstallState::Failed { installed, .. } = &mut next {
            if installed.is_none() {
                *installed = self.updating_from.get(app_id).cloned();
            }
        }
        // Stamp the remembered replaced-version onto busy states.
        if let InstallState::Downloading { updating_from, .. } = &mut next {
            if updating_from.is_none() {
                *updating_from = self.updating_from.get(app_id).cloned();
            }
        }
        // Cancelling returns to the version still on disk. The
        // pure transition cannot know it from `Queued` (it would
        // say NotInstalled and lose a real install), and for a
        // rollback it would report the older target as an
        // available "update"; the registry remembers both.
        if matches!(event, StoreEvent::Cancelled) {
            if let Some(from) = self.rolling_back.get(app_id) {
                next = InstallState::Installed {
                    version: from.clone(),
                };
            } else if let Some(from) = self.updating_from.get(app_id).cloned() {
                let target = match &current {
                    InstallState::Queued { target } | InstallState::Downloading { target, .. } => {
                        Some(target.clone())
                    }
                    _ => None,
                };
                next = match target {
                    Some(target) if target > from => InstallState::UpdateAvailable {
                        installed: from,
                        available: target,
                    },
                    _ => InstallState::Installed { version: from },
                };
            }
        }
        if matches!(
            next,
            InstallState::Installed { .. }
                | InstallState::NotInstalled
                | InstallState::Failed { .. }
        ) {
            self.pending_totals.remove(app_id);
            self.updating_from.remove(app_id);
            self.rolling_back.remove(app_id);
        }
        self.states.insert(app_id.to_string(), next.clone());
        Ok(next)
    }
}

// --------------------------------------------------------- signed manifest
//
// Envelope format (UTF-8 text, LF lines):
//
//   crabby-store-manifest v1
//   channel: stable
//   generated-at: 2026-12-15T00:00:00Z
//   rollout-percent: 25            (optional; absent = 100)
//   app: <id>|<version>|<size_bytes>|<sha256_hex>|<url>|<notes>
//   floor: <id>|<version>          (optional per app; absent = none)
//   ...
//   signature: <128 hex chars, Ed25519 over all bytes above this line>
//
// The signed bytes are exactly the canonical serialization produced
// by `Manifest::canonical_bytes` (entries sorted by id, fields
// validated to contain no `|` or newline). Verification recomputes
// the canonical bytes from the parsed manifest and checks the
// signature against a caller-pinned public key, so any tampering
// with version, size, hash, URL, or notes invalidates it.

pub const MANIFEST_HEADER: &str = "crabby-store-manifest v1";
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Aggregate cap across one manifest: 1,024 entries at the
/// per-artifact cap would otherwise describe half a terabyte of
/// downloads inside a 1 MiB signed file. The suite is ~21 apps;
/// 32 GiB is generous headroom, not a plausible release.
pub const MAX_MANIFEST_TOTAL_BYTES: u64 = 32 * 1024 * 1024 * 1024;
pub const MAX_ARTIFACT_URL_CHARS: usize = 2_048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub app_id: String,
    pub version: Version,
    pub size_bytes: u64,
    pub sha256_hex: String,
    /// `https://…` download URL, or a local relative path for
    /// file-based distribution. Plain `http://` is refused.
    pub url: String,
    pub release_notes: String,
    /// Optional binary deltas from earlier versions to this one.
    /// Each delta is itself size+SHA-256 pinned here (inside the
    /// signed manifest) and reconstructs exactly this entry's
    /// artifact or is refused; see [`delta`]. Empty = full download.
    pub deltas: Vec<DeltaEntry>,
    /// Signed minimum supported version for this app, if the
    /// publisher set one (`floor:` line). Installed builds below
    /// it are below the security floor: the update offer
    /// overrides pin/skip/hold/rollout deferral (see
    /// [`channels::evaluate_offer`]). `None` (line absent, every
    /// manifest signed before this field existed) = no floor.
    pub security_floor: Option<Version>,
    /// Signed yanked versions for this app (`revoked:` lines).
    /// Empty (every manifest signed before this field existed)
    /// = nothing revoked. See [`RevokedVersion`].
    pub revoked: Vec<RevokedVersion>,
    /// Signed hard dependencies (`depends:` lines, Leap-8):
    /// each named app must be present at `min_version` or newer
    /// (any version when `None`) before this app installs.
    /// Empty (every manifest signed before this field existed)
    /// = no dependencies. Targets need not be offered by this
    /// manifest: an already-installed build can satisfy one.
    /// See [`deps::relations_from_manifest`].
    pub depends_on: Vec<deps::Dependency>,
    /// Signed conflicts (`conflicts:` lines, Leap-8): apps
    /// that must not be installed alongside this one. Empty =
    /// no conflicts. A conflict is never resolved by removing
    /// the other app automatically.
    pub conflicts_with: Vec<String>,
    /// Signed ranged relations (`range-depends:` lines,
    /// Leap-19): required/recommended/optional dependencies
    /// with a version range, in canonical signed encoding.
    /// Empty (every manifest signed before this field
    /// existed) = none, byte-identical canonical bytes.
    /// See [`version_range::SignedRangeRelation`].
    pub range_relations: Vec<version_range::SignedRangeRelation>,
}

/// One signed revocation: an exact version the publisher has
/// yanked (critical bug, compromised artifact, …) and why.
/// Distinct from the security floor, which condemns a whole
/// range below a version; revocation condemns only the named
/// build, so rolling back to an older good build stays legal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedVersion {
    pub version: Version,
    /// Publisher-stated reason, shown to the user verbatim.
    /// Single line, no `|`, bounded by validation.
    pub reason: String,
}

/// Bound on `revoked:` lines per app, so a manifest cannot
/// grow an unbounded yank list inside the 1 MiB cap.
pub const MAX_REVOKED_PER_APP: usize = 64;
/// Bound on a revocation reason's length, in chars.
pub const MAX_REVOKE_REASON_CHARS: usize = 200;
/// Bounds on signed `depends:` / `conflicts:` lines per app,
/// matching the resolution planner's per-app cap so a signed
/// manifest can never describe a graph the planner refuses.
pub const MAX_DEPENDS_PER_APP: usize = deps::MAX_DEPS_PER_APP;
pub const MAX_CONFLICTS_PER_APP: usize = deps::MAX_DEPS_PER_APP;
/// Bound on signed `range-depends:` lines per app (Leap-19).
pub const MAX_RANGE_RELATIONS_PER_APP: usize = deps::MAX_DEPS_PER_APP;

/// One signed delta descriptor: patch `from_version`'s artifact
/// (identified by hash, not just version) up to the parent entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaEntry {
    pub from_version: Version,
    /// SHA-256 of the installed artifact this delta applies to.
    pub from_sha256_hex: String,
    /// Size + SHA-256 of the delta file itself.
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub url: String,
}

impl ManifestEntry {
    /// True when `installed` is below this entry's signed
    /// security floor (no floor = never below).
    pub fn below_security_floor(&self, installed: &Version) -> bool {
        self.security_floor
            .as_ref()
            .is_some_and(|floor| installed < floor)
    }

    /// The signed revocation of exactly `version`, if any.
    /// First match wins for a hand-built duplicate list.
    /// Linear by design: a validated manifest caps this
    /// list at [`MAX_REVOKED_PER_APP`] and the vec is
    /// public/unsorted, so sorting or indexing per
    /// lookup would cost more than the bounded scan
    /// (and a binary search would be wrong on an
    /// unsorted hand-built entry).
    pub fn revocation(&self, version: &Version) -> Option<&RevokedVersion> {
        self.revoked.iter().find(|r| &r.version == version)
    }

    /// True when exactly `version` is yanked for this app.
    pub fn is_revoked(&self, version: &Version) -> bool {
        self.revocation(version).is_some()
    }

    /// True when the version this entry itself offers is
    /// yanked: it must not be offered, staged, or installed,
    /// however new it is. This is the emergency-yank case the
    /// floor cannot express (the floor must be <= the offer).
    pub fn offered_revoked(&self) -> bool {
        self.is_revoked(&self.version)
    }

    /// Delta usable from exactly this installed version+hash, if
    /// the manifest carries one and it is actually smaller.
    /// First usable match wins (a duplicate source whose
    /// hash mismatches or whose delta is not worthwhile
    /// is skipped, not terminal). Linear by design, as
    /// [`ManifestEntry::revocation`]: validation caps
    /// deltas at 64 per app and the vec is unsorted.
    pub fn delta_for(&self, from: &Version, from_sha256_hex: &str) -> Option<&DeltaEntry> {
        self.deltas.iter().find(|d| {
            &d.from_version == from
                && d.from_sha256_hex.eq_ignore_ascii_case(from_sha256_hex)
                && delta::is_worthwhile(d.size_bytes, self.size_bytes)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub channel: String,
    pub generated_at: String,
    /// Publisher expiry (`YYYY-MM-DDTHH:MM:SSZ`), after which
    /// the freshness gate refuses this manifest entirely.
    /// `None` (line absent) = no expiry. Inside the signed
    /// canonical bytes when present, so a server cannot extend
    /// a manifest's life without the signing key. Validated to
    /// be after `generated_at` and at most
    /// [`MAX_MANIFEST_VALIDITY_SECS`] past it, so an expiry
    /// cannot be set so far out that it never bites.
    pub expires_at: Option<String>,
    /// Publisher staged-rollout wave, 0..=100: only devices
    /// whose local bucket (see [`channels::rollout_bucket`]) is
    /// below this percent are offered the update yet. `None`
    /// (line absent, every manifest signed before this field
    /// existed) means no staging: everyone. The line is inside
    /// the signed canonical bytes when present, so a server
    /// cannot widen or narrow the wave without the signing key.
    pub rollout_percent: Option<u8>,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Wave percent with the absent-line default applied.
    pub fn effective_rollout_percent(&self) -> u8 {
        self.rollout_percent.unwrap_or(100)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    Invalid(String),
    BadSignature,
    Io(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Invalid(m) => write!(f, "invalid update manifest: {m}"),
            ManifestError::BadSignature => {
                write!(f, "update manifest signature did not verify; refusing")
            }
            ManifestError::Io(m) => write!(f, "update manifest I/O error: {m}"),
        }
    }
}
impl std::error::Error for ManifestError {}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ManifestError> {
    Err(ManifestError::Invalid(msg.into()))
}

/// Unicode format/bidi characters that spoof displayed
/// identity or verdict text (zero-width, bidi controls and
/// isolates, BOM, soft hyphen, Arabic letter mark).
pub fn is_format_char(c: char) -> bool {
    foundation::text::is_format_char(c)
}

/// Canonical unsigned decimal: the only spelling `encode`/
/// spec writers emit. Refuses "+1", "001" and padded forms,
/// which are second spellings of one recorded value.
pub fn parse_canonical_u64(text: &str) -> Option<u64> {
    let value: u64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

/// Canonical signed decimal, same rule as above.
pub fn parse_canonical_i64(text: &str) -> Option<i64> {
    let value: i64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

/// Strict inverse of the store modules' `esc`: only the exact
/// uppercase escapes `esc` emits decode (`%25 %7C %0A %0D`, plus
/// `%2C` where the module escapes commas). Any other `%XX` —
/// identity rewrites like `%41`, lowercase hex, foreign escapes —
/// is a record the writer could not have minted; refuse it
/// rather than silently rewriting the stored identity.
pub(crate) fn unesc_canonical(text: &str, comma: bool) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text
                .get(i + 1..i + 3)
                .ok_or_else(|| "bad escape at end of file".to_string())?;
            let byte = match hex {
                "25" => b'%',
                "7C" => b'|',
                "0A" => b'\n',
                "0D" => b'\r',
                "2C" if comma => b',',
                _ => return Err(format!("non-canonical escape %{hex} in file")),
            };
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "file is not UTF-8".to_string())
}

fn field_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['|', '\n', '\r'])
        && !s.chars().any(|c| c.is_control() || is_format_char(c))
}

/// The strict app-id charset shared by `app:` ids and signed
/// `depends:`/`conflicts:` targets: ids become directory names
/// at install time, so no separators, no "..", no leading or
/// trailing dot, and no Windows reserved device name.
fn app_id_ok(id: &str) -> bool {
    if !field_ok(id)
        || id.len() > 128
        || id.starts_with('.')
        || id.ends_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let stem = id.split('.').next().unwrap_or("").to_ascii_uppercase();
    !(matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0'))
}

/// https, loopback http (local fixtures/dev servers only), or a
/// local relative path. Plain http to any other host is refused
/// even inside a signed manifest. Relative paths must stay
/// relative on every OS: no `..`, backslashes, or drive colon.
fn artifact_url_ok(url: &str) -> bool {
    if !field_ok(url)
        || url.len() > 2048
        || url.bytes().any(|b| b <= b' ' || b == 0x7f)
        // Backslash is a path separator to some URL parsers
        // (WHATWG) and a literal to others: a signed artifact
        // URL must name the same path under every parser.
        || url.contains('\\')
    {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        // Authority must be a bare host[:port]: no userinfo (it
        // would leak into markers/logs), no empty host, and a
        // canonical port/host spelling so the audited bytes
        // name exactly one endpoint.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let (host, port, bracketed) = if let Some(v6) = authority.strip_prefix('[') {
            match v6.split_once(']') {
                Some((host, "")) => (host, None, true),
                Some((host, rest)) => match rest.strip_prefix(':') {
                    Some(port) => (host, Some(port), true),
                    None => return false,
                },
                None => return false,
            }
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port), false),
                None => (authority, None, false),
            }
        };
        if let Some(port) = port {
            let canonical = !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (port.len() == 1 || !port.starts_with('0'))
                && port.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
            if !canonical {
                return false;
            }
        }
        if bracketed {
            // Bracketed host: a real IPv6 literal only. A
            // shape check accepted [:::], nine groups, and
            // [::ffff:999.1.1.1] as signed endpoints no fetcher
            // could dial as written.
            return host.parse::<std::net::Ipv6Addr>().is_ok();
        }
        return !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
    }
    if let Some(rest) = url.strip_prefix("http://") {
        // Loopback only, exact host: a prefix check would accept
        // http://127.0.0.1.evil.example and
        // http://localhost.evil.example as "loopback". The port
        // gets the same canonical rule as https (1..=65535, no
        // leading zeros, exactly one colon): the old digit-only
        // check signed localhost:99999 and [::1]:80:90.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            match v6.split_once(']') {
                Some((host, "")) => (host, None),
                Some((host, rest)) => match rest.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None => return false,
                },
                None => return false,
            }
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if let Some(port) = port {
            let canonical = !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (port.len() == 1 || !port.starts_with('0'))
                && port.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
            if !canonical {
                return false;
            }
        }
        return host == "localhost"
            || host == "::1"
            || (host.split('.').count() == 4
                && host.split('.').next() == Some("127")
                && host.split('.').all(|o| {
                    // Canonical octets only (see remote.rs):
                    // 127.999.1.1 is a DNS name to some
                    // resolvers, not a loopback literal.
                    !o.is_empty()
                        && o.bytes().all(|b| b.is_ascii_digit())
                        && (o.len() == 1 || !o.starts_with('0'))
                        && o.parse::<u16>().is_ok_and(|n| n <= 255)
                }));
    }
    // Percent-encoded dot/separator/NUL segments decode to
    // traversal (or a truncated name) in downstream path
    // handling; the literal-component check below cannot see
    // them, so refuse the encodings outright.
    !["%2e", "%2f", "%5c", "%00"]
        .iter()
        .any(|enc| url.to_ascii_lowercase().contains(enc))
        && !url.contains("://")
        && !url.starts_with('/')
        && !url.contains('\\')
        && !url.contains(':')
        && !url.contains(['?', '#'])
        && url
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

impl Manifest {
    pub fn validate(&self) -> Result<(), ManifestError> {
        if !field_ok(&self.channel)
            || !self
                .channel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return invalid("channel must be a bare [A-Za-z0-9_-] name");
        }
        // Fixed-width UTC so lexical comparison is chronological;
        // the agent facade uses it for anti-rollback (a replayed
        // older signed manifest must not downgrade anyone).
        // Real calendar stamps only: a shape-only check would
        // sign/verify Feb 31 at 99:99:99 and leave freshness
        // to refuse a manifest validate() called good.
        if generated_at_epoch(&self.generated_at).is_none() {
            return invalid("generated-at must be YYYY-MM-DDTHH:MM:SSZ (UTC)");
        }
        if let Some(expires_at) = &self.expires_at {
            if generated_at_epoch(expires_at).is_none() {
                return invalid("expires-at must be YYYY-MM-DDTHH:MM:SSZ (UTC)");
            }
            let (Some(generated), Some(expires)) = (
                generated_at_epoch(&self.generated_at),
                generated_at_epoch(expires_at),
            ) else {
                return invalid("expires-at must be YYYY-MM-DDTHH:MM:SSZ (UTC)");
            };
            if expires <= generated {
                return invalid("expires-at must be after generated-at");
            }
            if expires.saturating_sub(generated) > MAX_MANIFEST_VALIDITY_SECS {
                return invalid(format!(
                    "expires-at is more than {} day(s) after generated-at; re-sign sooner instead",
                    MAX_MANIFEST_VALIDITY_SECS / 86_400
                ));
            }
        }
        if self.rollout_percent.is_some_and(|p| p > 100) {
            return invalid("rollout-percent must be 0..=100");
        }
        if self.channel.len() > 64 {
            return invalid("channel name too long");
        }
        if self.entries.is_empty() {
            // An empty signed manifest would silently clear every
            // offer; that is a publisher error, not a release.
            return invalid("manifest lists no apps");
        }
        if self.entries.len() > 1024 {
            return invalid("manifest lists too many apps");
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            if !app_id_ok(&e.app_id) {
                return invalid(format!("bad app id {:?}", e.app_id));
            }
            // Case-insensitive: app ids become directory
            // names, and case variants are one app on
            // case-insensitive filesystems.
            if !seen.insert(e.app_id.to_ascii_lowercase()) {
                return invalid(format!("duplicate app id {}", e.app_id));
            }
            if !e.version.is_canonical()
                || e.security_floor.as_ref().is_some_and(|v| !v.is_canonical())
                || e.revoked.iter().any(|r| !r.version.is_canonical())
                || e.deltas.iter().any(|d| !d.from_version.is_canonical())
                || e.depends_on
                    .iter()
                    .any(|d| d.min_version.as_ref().is_some_and(|v| !v.is_canonical()))
            {
                return invalid(format!("non-canonical version spelling for {}", e.app_id));
            }
            if e.size_bytes == 0 || e.size_bytes > MAX_ARTIFACT_BYTES {
                return invalid(format!("implausible size for {}", e.app_id));
            }
            if e.sha256_hex.len() != 64 || !e.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return invalid(format!("bad sha256 for {}", e.app_id));
            }
            if !field_ok(&e.url) || e.url.chars().count() > MAX_ARTIFACT_URL_CHARS {
                return invalid(format!("bad url for {}", e.app_id));
            }
            // https, loopback http (local fixtures/dev servers
            // only), or a local relative path. Plain http to any
            // other host is refused even inside a signed manifest.
            // Relative paths must stay relative on every OS: no
            // ".." components, backslashes, or drive colon.
            if !artifact_url_ok(&e.url) {
                return invalid(format!(
                    "url for {} must be https, loopback http, or a local relative path",
                    e.app_id
                ));
            }
            if e.deltas.len() > 64 {
                return invalid(format!("too many deltas for {}", e.app_id));
            }
            // Borrowed-version set (semantic `Ord`
            // identity): membership was a linear scan
            // plus a version clone per delta, per entry.
            let mut delta_from: std::collections::BTreeSet<&Version> =
                std::collections::BTreeSet::new();
            for d in &e.deltas {
                if d.from_version >= e.version {
                    return invalid(format!(
                        "delta for {} must come from an older version",
                        e.app_id
                    ));
                }
                // Semantic duplicate: 1.2 and 1.2.0 are one version.
                if !delta_from.insert(&d.from_version) {
                    return invalid(format!("duplicate delta source version for {}", e.app_id));
                }
                if d.size_bytes == 0 || d.size_bytes >= e.size_bytes {
                    return invalid(format!(
                        "delta for {} is not smaller than the full artifact",
                        e.app_id
                    ));
                }
                for hash in [&d.from_sha256_hex, &d.sha256_hex] {
                    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return invalid(format!("bad delta sha256 for {}", e.app_id));
                    }
                }
                if d.from_sha256_hex.eq_ignore_ascii_case(&e.sha256_hex) {
                    return invalid(format!(
                        "delta for {} claims the target as its own base",
                        e.app_id
                    ));
                }
                if !artifact_url_ok(&d.url) {
                    return invalid(format!(
                        "delta url for {} must be https, loopback http, or a local relative path",
                        e.app_id
                    ));
                }
            }
            if let Some(floor) = &e.security_floor {
                // A floor above the offered version would demand
                // an update the manifest itself does not provide;
                // that is a publisher error, refused outright.
                if floor > &e.version {
                    return invalid(format!(
                        "security floor for {} is above the offered version",
                        e.app_id
                    ));
                }
            }
            if e.revoked.len() > MAX_REVOKED_PER_APP {
                return invalid(format!(
                    "too many revoked versions for {} (max {MAX_REVOKED_PER_APP})",
                    e.app_id
                ));
            }
            let mut revoked_seen: std::collections::BTreeSet<&Version> =
                std::collections::BTreeSet::new();
            for r in &e.revoked {
                if !revoked_seen.insert(&r.version) {
                    return invalid(format!(
                        "duplicate revoked version {} for {}",
                        r.version, e.app_id
                    ));
                }
                // Revoking a version newer than the offer is a
                // publisher error (nothing to yank yet); revoking
                // the offered version itself is the emergency
                // yank and is explicitly allowed.
                if r.version > e.version {
                    return invalid(format!(
                        "revoked version {} for {} is newer than the offered version",
                        r.version, e.app_id
                    ));
                }
                if !field_ok(&r.reason) || r.reason.chars().count() > MAX_REVOKE_REASON_CHARS {
                    return invalid(format!(
                        "revocation reason for {} v{} must be 1..={MAX_REVOKE_REASON_CHARS} chars, single-line, no '|'",
                        e.app_id, r.version
                    ));
                }
            }
            if e.depends_on.len() > MAX_DEPENDS_PER_APP {
                return invalid(format!(
                    "too many dependencies for {} (max {MAX_DEPENDS_PER_APP})",
                    e.app_id
                ));
            }
            if e.conflicts_with.len() > MAX_CONFLICTS_PER_APP {
                return invalid(format!(
                    "too many conflicts for {} (max {MAX_CONFLICTS_PER_APP})",
                    e.app_id
                ));
            }
            // Folded-id hash sets, each id folded once:
            // the old Vec scans refolded (allocating) up
            // to three times per conflict/range row and
            // linearly probed every earlier row, per
            // manifest entry. Error order is unchanged.
            let mut dep_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for dep in &e.depends_on {
                if !app_id_ok(&dep.app_id) {
                    return invalid(format!(
                        "bad dependency id {:?} for {}",
                        dep.app_id, e.app_id
                    ));
                }
                if dep.app_id.eq_ignore_ascii_case(&e.app_id) {
                    return invalid(format!("{} depends on itself", e.app_id));
                }
                if !dep_seen.insert(dep.app_id.to_ascii_lowercase()) {
                    return invalid(format!(
                        "duplicate dependency {} for {}",
                        dep.app_id, e.app_id
                    ));
                }
            }
            let mut conflict_seen: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for conflict in &e.conflicts_with {
                if !app_id_ok(conflict) {
                    return invalid(format!("bad conflict id {conflict:?} for {}", e.app_id));
                }
                if conflict.eq_ignore_ascii_case(&e.app_id) {
                    return invalid(format!("{} conflicts with itself", e.app_id));
                }
                let folded = conflict.to_ascii_lowercase();
                if dep_seen.contains(&folded) {
                    return invalid(format!(
                        "{} both depends on and conflicts with {conflict}",
                        e.app_id
                    ));
                }
                if !conflict_seen.insert(folded) {
                    return invalid(format!("duplicate conflict {conflict} for {}", e.app_id));
                }
            }
            if e.range_relations.len() > MAX_RANGE_RELATIONS_PER_APP {
                return invalid(format!(
                    "too many ranged relations for {} (max {MAX_RANGE_RELATIONS_PER_APP})",
                    e.app_id
                ));
            }
            let mut range_seen: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for rel in &e.range_relations {
                if !app_id_ok(&rel.dependency) {
                    return invalid(format!(
                        "bad ranged dependency id {:?} for {}",
                        rel.dependency, e.app_id
                    ));
                }
                if rel.dependency.eq_ignore_ascii_case(&e.app_id) {
                    return invalid(format!("{} range-depends on itself", e.app_id));
                }
                let folded = rel.dependency.to_ascii_lowercase();
                if range_seen.contains(&folded) {
                    return invalid(format!(
                        "duplicate ranged relation {} for {}",
                        rel.dependency, e.app_id
                    ));
                }
                // One relation per target: a plain depends or a
                // conflict on the same app would make the
                // signed intent ambiguous.
                if dep_seen.contains(&folded) {
                    return invalid(format!(
                        "{} both depends on and range-depends on {}",
                        e.app_id, rel.dependency
                    ));
                }
                if conflict_seen.contains(&folded) {
                    return invalid(format!(
                        "{} both conflicts with and range-depends on {}",
                        e.app_id, rel.dependency
                    ));
                }
                if rel.parsed_range().is_none() {
                    return invalid(format!(
                        "ranged relation {} for {} is not a canonical signed range: {:?}",
                        rel.dependency, e.app_id, rel.range
                    ));
                }
                range_seen.insert(folded);
            }
            if e.release_notes.contains(['|', '\n', '\r'])
                || e.release_notes
                    .chars()
                    .any(|c| c.is_control() || is_format_char(c))
                || e.release_notes.chars().count() > 500
            {
                return invalid(format!(
                    "release notes for {} must be single-line, at most 500 chars",
                    e.app_id
                ));
            }
        }
        let total: u64 = self
            .entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
        if total > MAX_MANIFEST_TOTAL_BYTES {
            return invalid(format!(
                "manifest artifacts total {total} bytes, over the {MAX_MANIFEST_TOTAL_BYTES} cap"
            ));
        }
        Ok(())
    }

    /// SHA-256 of the canonical bytes: the anti-rollback
    /// binding for a same-second manifest variant.
    pub fn digest_hex(&self) -> String {
        hex_encode(&foundation::crypto::sha256(&self.canonical_bytes()))
    }

    /// Deterministic bytes the signature covers (entries sorted by id).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut entries: Vec<&ManifestEntry> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        let mut out = String::new();
        out.push_str(MANIFEST_HEADER);
        out.push('\n');
        out.push_str(&format!("channel: {}\n", self.channel));
        out.push_str(&format!("generated-at: {}\n", self.generated_at));
        // Emitted only when set, so pre-expiry manifests keep
        // byte-identical canonical bytes; stripping or pushing
        // out the line after signing breaks the signature.
        if let Some(expires_at) = &self.expires_at {
            out.push_str(&format!("expires-at: {expires_at}\n"));
        }
        // Emitted only when set, so manifests signed before the
        // field existed keep byte-identical canonical bytes and
        // their signatures still verify.
        if let Some(percent) = self.rollout_percent {
            out.push_str(&format!("rollout-percent: {percent}\n"));
        }
        for e in entries {
            out.push_str(&format!(
                "app: {}|{}|{}|{}|{}|{}\n",
                e.app_id,
                e.version.raw,
                e.size_bytes,
                e.sha256_hex.to_lowercase(),
                e.url,
                e.release_notes
            ));
            // Emitted only when set, so pre-floor manifests keep
            // byte-identical canonical bytes; stripping or
            // lowering the line after signing breaks the signature.
            if let Some(floor) = &e.security_floor {
                out.push_str(&format!("floor: {}|{}\n", e.app_id, floor.raw));
            }
            // Emitted only when set (pre-revocation manifests
            // keep byte-identical canonical bytes), sorted by
            // version so signer and verifier agree regardless
            // of authoring order; stripping a line after signing
            // breaks the signature, so a server cannot un-yank.
            let mut revoked: Vec<&RevokedVersion> = e.revoked.iter().collect();
            revoked.sort_by(|a, b| a.version.cmp(&b.version));
            for r in revoked {
                out.push_str(&format!(
                    "revoked: {}|{}|{}\n",
                    e.app_id, r.version.raw, r.reason
                ));
            }
            // Emitted only when set (pre-Leap-8 manifests keep
            // byte-identical canonical bytes), sorted by target
            // id so signer and verifier agree regardless of
            // authoring order; stripping or weakening a line
            // after signing breaks the signature, so a server
            // cannot drop a dependency or a conflict. An empty
            // third field means any version satisfies.
            let mut depends: Vec<&deps::Dependency> = e.depends_on.iter().collect();
            depends.sort_by(|a, b| a.app_id.cmp(&b.app_id));
            for dep in depends {
                out.push_str(&format!(
                    "depends: {}|{}|{}\n",
                    e.app_id,
                    dep.app_id,
                    dep.min_version.as_ref().map_or("", |v| v.raw.as_str())
                ));
            }
            let mut conflicts: Vec<&String> = e.conflicts_with.iter().collect();
            conflicts.sort();
            for conflict in conflicts {
                out.push_str(&format!("conflicts: {}|{conflict}\n", e.app_id));
            }
            // Emitted only when set (pre-Leap-19 manifests
            // keep byte-identical canonical bytes), sorted by
            // dependency id; stripping or weakening a line
            // (required -> optional, wider range) after
            // signing breaks the signature.
            let mut range_rels: Vec<&version_range::SignedRangeRelation> =
                e.range_relations.iter().collect();
            range_rels.sort_by(|a, b| a.dependency.cmp(&b.dependency));
            for rel in range_rels {
                out.push_str(&format!(
                    "range-depends: {}|{}|{}|{}\n",
                    e.app_id,
                    rel.dependency,
                    rel.kind.token(),
                    rel.range
                ));
            }
            let mut deltas: Vec<&DeltaEntry> = e.deltas.iter().collect();
            deltas.sort_by(|a, b| a.from_version.cmp(&b.from_version));
            for d in deltas {
                out.push_str(&format!(
                    "delta: {}|{}|{}|{}|{}|{}\n",
                    e.app_id,
                    d.from_version.raw,
                    d.from_sha256_hex.to_lowercase(),
                    d.size_bytes,
                    d.sha256_hex.to_lowercase(),
                    d.url
                ));
            }
        }
        out.into_bytes()
    }

    pub fn entry(&self, app_id: &str) -> Option<&ManifestEntry> {
        // App ids are case-insensitive identities (validation
        // refuses case-variant duplicates): a case-variant
        // lookup must find the same signed entry, and an
        // ambiguous hand-built manifest finds none.
        let mut found = self
            .entries
            .iter()
            .filter(|e| e.app_id.eq_ignore_ascii_case(app_id));
        match (found.next(), found.next()) {
            (Some(entry), None) => Some(entry),
            _ => None,
        }
    }

    /// [`Manifest::entry`] for a batch of ids, in input
    /// order (duplicates included; a case-variant
    /// duplicated entry is ambiguous and finds none, as
    /// `entry`). Small batches keep the per-id scan;
    /// larger ones binary-search a sorted folded-id
    /// index built once instead of rescanning every
    /// entry per id.
    pub fn entries_for(&self, ids: &[&str]) -> Vec<Option<&ManifestEntry>> {
        if ids.len() <= 8 {
            return ids.iter().map(|id| self.entry(id)).collect();
        }
        let order = manifest_order(self);
        ids.iter()
            .map(|id| manifest_entry_in_order(self, &order, id))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedManifest {
    pub manifest: Manifest,
    pub signature: [u8; 64],
}

impl SignedManifest {
    /// Sign with a 32-byte Ed25519 seed. Release tooling only: the
    /// seed must live offline, never on a server or in the app.
    pub fn sign(manifest: Manifest, seed: &[u8; 32]) -> Result<SignedManifest, ManifestError> {
        manifest.validate()?;
        let signature = foundation::verify::sign_ed25519(seed, &manifest.canonical_bytes());
        Ok(SignedManifest {
            manifest,
            signature,
        })
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<(), ManifestError> {
        self.manifest.validate()?;
        if foundation::verify::verify_ed25519(
            public_key,
            &self.manifest.canonical_bytes(),
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(ManifestError::BadSignature)
        }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::from_utf8(self.manifest.canonical_bytes())
            .expect("canonical manifest is UTF-8");
        s.push_str(&format!("signature: {}\n", hex_encode(&self.signature)));
        s
    }

    /// Parse the envelope. Does NOT verify — call [`Self::verify`]
    /// with the pinned key before trusting any entry.
    pub fn parse(text: &str) -> Result<SignedManifest, ManifestError> {
        let (manifest, signature) = Self::parse_envelope(text, true)?;
        Ok(SignedManifest {
            manifest,
            signature: signature.expect("required signature checked"),
        })
    }

    /// Parse an *unsigned* manifest (release tooling input for
    /// `--sign-manifest`). Refuses input that already carries a
    /// signature line, so re-signing is never accidental.
    pub fn parse_unsigned(text: &str) -> Result<Manifest, ManifestError> {
        let (manifest, signature) = Self::parse_envelope(text, false)?;
        if signature.is_some() {
            return invalid("manifest already has a signature line");
        }
        Ok(manifest)
    }

    fn parse_envelope(
        text: &str,
        require_signature: bool,
    ) -> Result<(Manifest, Option<[u8; 64]>), ManifestError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return invalid("manifest too large");
        }
        // Writer grammar only, as with staged markers: LF
        // endings and a final LF. `str::lines` would otherwise
        // silently accept CRLF and a missing final newline, so
        // the audited file bytes would differ from the
        // canonical bytes the signature covers.
        if !text.ends_with('\n') || text.contains('\r') {
            return invalid("manifest must use LF line endings and end with a newline");
        }
        let mut lines = text.lines();
        if lines.next() != Some(MANIFEST_HEADER) {
            return invalid("missing manifest header");
        }
        let mut channel = None;
        let mut generated_at = None;
        let mut expires_at: Option<String> = None;
        let mut rollout_percent: Option<u8> = None;
        let mut entries: Vec<ManifestEntry> = Vec::new();
        let mut pending_deltas: Vec<(String, DeltaEntry)> = Vec::new();
        let mut pending_floors: Vec<(String, Version)> = Vec::new();
        let mut pending_revoked: Vec<(String, RevokedVersion)> = Vec::new();
        let mut pending_depends: Vec<(String, deps::Dependency)> = Vec::new();
        let mut pending_conflicts: Vec<(String, String)> = Vec::new();
        let mut pending_range: Vec<(String, version_range::SignedRangeRelation)> = Vec::new();
        let mut signature = None;
        for line in lines {
            if line.is_empty() {
                // No blank lines in writer grammar: silently
                // skipping them lets a second, unsigned-looking
                // document hide inside the signed envelope.
                return invalid("blank line in manifest");
            }
            if signature.is_some() {
                // The signature line ends the envelope; anything
                // after it is not covered by it and must not be
                // silently ignored (or override a signed field).
                return invalid("content after signature line");
            }
            if let Some(v) = line.strip_prefix("channel: ") {
                if channel.is_some() {
                    return invalid("duplicate channel");
                }
                channel = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("generated-at: ") {
                if generated_at.is_some() {
                    return invalid("duplicate generated-at");
                }
                generated_at = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("expires-at: ") {
                if expires_at.is_some() {
                    return invalid("duplicate expires-at");
                }
                expires_at = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("rollout-percent: ") {
                if rollout_percent.is_some() {
                    return invalid("duplicate rollout-percent");
                }
                // Canonical form only: bare decimal, no sign or
                // leading zeros, so the signed bytes the parser
                // recomputes are the bytes the signer wrote.
                let percent: u8 = v
                    .parse()
                    .map_err(|_| ManifestError::Invalid("bad rollout-percent".into()))?;
                if percent > 100 || v != percent.to_string() {
                    return invalid("rollout-percent must be 0..=100");
                }
                rollout_percent = Some(percent);
            } else if let Some(v) = line.strip_prefix("app: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 6 {
                    return invalid("app line needs 6 fields");
                }
                let version = Version::parse(f[1])
                    .ok_or_else(|| ManifestError::Invalid("bad version".into()))?;
                let size_bytes: u64 = f[2]
                    .parse()
                    .map_err(|_| ManifestError::Invalid("bad size".into()))?;
                // Canonical spellings only, so the bytes a human
                // audits are the bytes the signature covers.
                if version.raw != f[1]
                    || size_bytes.to_string() != f[2]
                    || f[3] != f[3].to_lowercase()
                {
                    return invalid("app line is not canonical");
                }
                if entries.len() >= 1024 {
                    // Refuse during the scan, not after it: a
                    // 1 MiB file of app lines must not build an
                    // unbounded entry list before validate().
                    return invalid("manifest lists too many apps");
                }
                entries.push(ManifestEntry {
                    app_id: f[0].to_string(),
                    version,
                    size_bytes,
                    sha256_hex: f[3].to_lowercase(),
                    url: f[4].to_string(),
                    release_notes: f[5].to_string(),
                    deltas: Vec::new(),
                    security_floor: None,
                    revoked: Vec::new(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                    range_relations: Vec::new(),
                });
            } else if let Some(v) = line.strip_prefix("floor: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 2 {
                    return invalid("floor line needs 2 fields");
                }
                let floor = Version::parse(f[1])
                    .ok_or_else(|| ManifestError::Invalid("bad security floor".into()))?;
                // Canonical form only, as with rollout-percent:
                // the recomputed signed bytes must be the bytes
                // the signer wrote (no "v" prefix, no padding).
                if floor.raw != f[1] {
                    return invalid("security floor must be canonical");
                }
                if pending_floors.len() >= 1024 {
                    return invalid("manifest lists too many floors lines");
                }
                pending_floors.push((f[0].to_string(), floor));
            } else if let Some(v) = line.strip_prefix("revoked: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 3 {
                    return invalid("revoked line needs 3 fields");
                }
                let version = Version::parse(f[1])
                    .ok_or_else(|| ManifestError::Invalid("bad revoked version".into()))?;
                // Canonical form only, as with floor lines.
                if version.raw != f[1] {
                    return invalid("revoked version must be canonical");
                }
                if pending_revoked.len() >= 1024 * MAX_REVOKED_PER_APP {
                    return invalid("manifest lists too many revoked lines");
                }
                pending_revoked.push((
                    f[0].to_string(),
                    RevokedVersion {
                        version,
                        reason: f[2].to_string(),
                    },
                ));
            } else if let Some(v) = line.strip_prefix("depends: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 3 {
                    return invalid("depends line needs 3 fields");
                }
                let min_version = if f[2].is_empty() {
                    None
                } else {
                    let version = Version::parse(f[2])
                        .ok_or_else(|| ManifestError::Invalid("bad dependency minimum".into()))?;
                    // Canonical form only, as with floor lines.
                    if version.raw != f[2] {
                        return invalid("dependency minimum must be canonical");
                    }
                    Some(version)
                };
                if pending_depends.len() >= 1024 * MAX_DEPENDS_PER_APP {
                    return invalid("manifest lists too many depends lines");
                }
                pending_depends.push((
                    f[0].to_string(),
                    deps::Dependency {
                        app_id: f[1].to_string(),
                        min_version,
                    },
                ));
            } else if let Some(v) = line.strip_prefix("conflicts: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 2 {
                    return invalid("conflicts line needs 2 fields");
                }
                if pending_conflicts.len() >= 1024 * MAX_CONFLICTS_PER_APP {
                    return invalid("manifest lists too many conflicts lines");
                }
                pending_conflicts.push((f[0].to_string(), f[1].to_string()));
            } else if let Some(v) = line.strip_prefix("range-depends: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 4 {
                    return invalid("range-depends line needs 4 fields");
                }
                let kind = version_range::RelationKind::from_token(f[2])
                    .ok_or_else(|| ManifestError::Invalid("bad range-depends kind".into()))?;
                // Canonical signed encoding only, as with the
                // other signed lines.
                if version_range::VersionRange::parse_signed_text(f[3]).is_none() {
                    return invalid(format!(
                        "range-depends range must be canonical signed encoding"
                    ));
                }
                if pending_range.len() >= 1024 * MAX_RANGE_RELATIONS_PER_APP {
                    return invalid("manifest lists too many range lines");
                }
                pending_range.push((
                    f[0].to_string(),
                    version_range::SignedRangeRelation {
                        dependency: f[1].to_string(),
                        kind,
                        range: f[3].to_string(),
                    },
                ));
            } else if let Some(v) = line.strip_prefix("delta: ") {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() != 6 {
                    return invalid("delta line needs 6 fields");
                }
                let from_version = Version::parse(f[1])
                    .ok_or_else(|| ManifestError::Invalid("bad delta from-version".into()))?;
                let size_bytes: u64 = f[3]
                    .parse()
                    .map_err(|_| ManifestError::Invalid("bad delta size".into()))?;
                if from_version.raw != f[1]
                    || size_bytes.to_string() != f[3]
                    || f[2] != f[2].to_lowercase()
                    || f[4] != f[4].to_lowercase()
                {
                    return invalid("delta line is not canonical");
                }
                if pending_deltas.len() >= 1024 * 64 {
                    return invalid("manifest lists too many deltas lines");
                }
                pending_deltas.push((
                    f[0].to_string(),
                    DeltaEntry {
                        from_version,
                        from_sha256_hex: f[2].to_lowercase(),
                        size_bytes,
                        sha256_hex: f[4].to_lowercase(),
                        url: f[5].to_string(),
                    },
                ));
            } else if let Some(v) = line.strip_prefix("signature: ") {
                if v != v.trim() || v != v.to_lowercase() {
                    return invalid("signature is not canonical hex");
                }
                let bytes = hex_decode(v)
                    .ok_or_else(|| ManifestError::Invalid("signature is not hex".into()))?;
                signature =
                    Some(<[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                        ManifestError::Invalid("signature must be 64 bytes".into())
                    })?);
            } else {
                return invalid("unknown manifest line");
            }
        }
        // First index per app id (duplicates are refused by
        // validate below): attaching pending lines by linear
        // scan is O(pending * entries), which a crafted 1 MiB
        // manifest could drive to hundreds of millions of
        // comparisons before any cap in validate() runs.
        let mut entry_index: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for (i, entry) in entries.iter().enumerate() {
            entry_index.entry(entry.app_id.clone()).or_insert(i);
        }
        for (app_id, floor) in pending_floors {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("security floor for unknown app");
            };
            if entry.security_floor.is_some() {
                return invalid("duplicate security floor");
            }
            entry.security_floor = Some(floor);
        }
        for (app_id, revoked) in pending_revoked {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("revoked version for unknown app");
            };
            entry.revoked.push(revoked);
        }
        for (app_id, dep) in pending_depends {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("dependency for unknown app");
            };
            entry.depends_on.push(dep);
        }
        for (app_id, conflict) in pending_conflicts {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("conflict for unknown app");
            };
            entry.conflicts_with.push(conflict);
        }
        for (app_id, rel) in pending_range {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("ranged relation for unknown app");
            };
            entry.range_relations.push(rel);
        }
        for (app_id, delta) in pending_deltas {
            let Some(entry) = entry_index.get(&app_id).and_then(|&i| entries.get_mut(i)) else {
                return invalid("delta for unknown app");
            };
            entry.deltas.push(delta);
        }
        let manifest = Manifest {
            channel: channel.ok_or_else(|| ManifestError::Invalid("missing channel".into()))?,
            generated_at: generated_at
                .ok_or_else(|| ManifestError::Invalid("missing generated-at".into()))?,
            expires_at,
            rollout_percent,
            entries,
        };
        manifest.validate()?;
        if require_signature && signature.is_none() {
            return invalid("missing signature");
        }
        Ok((manifest, signature))
    }
}

/// Open a regular file without following a final symlink and
/// without blocking on a FIFO/device swapped in at the path
/// (single open + fstat: the inode checked is the inode read).
/// Shared by every sidecar-book loader.
///
/// Hard links are deliberately *not* refused here (chief
/// 0641 posture decision): a crash between the hard-link and
/// temp-unlink in `write_atomic_no_replace` legitimately
/// leaves a recovery journal at link count 2, and refusing
/// it would block the recovery it exists for; user-named
/// artifacts/manifests may likewise be hardlinked from a
/// content-addressed cache and are trusted only after
/// size + SHA-256 / signature verification, never by path.
/// Places where a hard link is an escape from a contained
/// tree (Notes ENEX attachments, installer os-release)
/// refuse it at that call site instead.
pub use foundation::fs::open_regular_nofollow;

/// Load + verify a signed manifest from a local file (USB, shared
/// folder, downloaded by hand). The remote transport in
/// [`remote::fetch_remote_manifest`] reuses this same verification
/// before trusting entries.
pub fn load_signed_manifest_file(
    path: &Path,
    public_key: &[u8; 32],
) -> Result<Manifest, ManifestError> {
    // Single open via foundation, bounded read (see
    // foundation::fs::open_regular_nofollow).
    let text = {
        use std::io::Read as _;
        let file = open_regular_nofollow(path)
            .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
        let mut buf = Vec::new();
        file.take((MAX_MANIFEST_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
        if buf.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Invalid("manifest too large".into()));
        }
        String::from_utf8(buf)
            .map_err(|_| ManifestError::Invalid("manifest is not UTF-8".into()))?
    };
    let signed = SignedManifest::parse(&text)?;
    signed.verify(public_key)?;
    Ok(signed.manifest)
}

/// Check downloaded artifact bytes against a (verified) manifest
/// entry: exact size + SHA-256. Run before staging/installing.
pub fn verify_artifact(bytes: &[u8], entry: &ManifestEntry) -> bool {
    bytes.len() as u64 == entry.size_bytes
        && hex_encode(&foundation::crypto::sha256(bytes)) == entry.sha256_hex.to_lowercase()
}

// ------------------------------------------------------------ update check

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOffer {
    pub app_id: String,
    pub installed: Version,
    pub available: Version,
    /// Full artifact size.
    pub size_bytes: u64,
    pub release_notes: String,
    /// Smallest signed delta from the installed version, when the
    /// manifest carries one. The installed artifact's hash is
    /// still checked against the descriptor before use, and any
    /// mismatch falls back to the full download.
    pub delta_size_bytes: Option<u64>,
    /// Signed minimum supported version from the manifest
    /// entry, when the publisher set one.
    pub security_floor: Option<Version>,
    /// Publisher reason when the *installed* build is yanked
    /// by a signed `revoked:` line. Like below-floor, this
    /// offer overrides deferral policy. `None` = not revoked.
    pub installed_revocation: Option<String>,
}

impl UpdateOffer {
    /// Bytes the user actually downloads if the delta applies.
    pub fn download_size_bytes(&self) -> u64 {
        self.delta_size_bytes.unwrap_or(self.size_bytes)
    }
    /// Installed build is below the signed security floor:
    /// this offer overrides deferral policy (pin/skip/hold/
    /// rollout), never channel or signature gates.
    pub fn below_security_floor(&self) -> bool {
        self.security_floor
            .as_ref()
            .is_some_and(|floor| &self.installed < floor)
    }
    /// Installed build is yanked: this offer overrides
    /// deferral policy (pin/skip/hold/rollout), never channel
    /// or signature gates.
    pub fn installed_revoked(&self) -> bool {
        self.installed_revocation.is_some()
    }
    pub fn savings_bytes(&self) -> u64 {
        self.size_bytes.saturating_sub(self.download_size_bytes())
    }
}

/// ASCII-folded app-id ordering, matching
/// `eq_ignore_ascii_case` identity without allocating a
/// lowercased key per row.
fn cmp_ascii_folded(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// Manifest entry indices sorted by ASCII-folded app id, so
/// repeated lookups binary-search instead of rescanning
/// every entry per installed row (`Manifest::entry` is a
/// linear scan; a validated manifest caps entries at 1024,
/// but these functions do not validate and `installed` has
/// no cap at this layer).
fn manifest_order(manifest: &Manifest) -> Vec<usize> {
    let mut order: Vec<usize> = (0..manifest.entries.len()).collect();
    order.sort_by(|&a, &b| {
        cmp_ascii_folded(&manifest.entries[a].app_id, &manifest.entries[b].app_id)
    });
    order
}

/// The unique manifest entry for `app_id` under
/// [`manifest_order`], with `Manifest::entry` semantics: a
/// case-variant duplicate is ambiguous and finds none.
fn manifest_entry_in_order<'m>(
    manifest: &'m Manifest,
    order: &[usize],
    app_id: &str,
) -> Option<&'m ManifestEntry> {
    let at = order
        .binary_search_by(|&i| cmp_ascii_folded(&manifest.entries[i].app_id, app_id))
        .ok()?;
    let duplicated = [at.checked_sub(1), at.checked_add(1)]
        .into_iter()
        .flatten()
        .filter_map(|j| order.get(j))
        .any(|&i| manifest.entries[i].app_id.eq_ignore_ascii_case(app_id));
    if duplicated {
        None
    } else {
        Some(&manifest.entries[order[at]])
    }
}

/// Installed-row indices sorted by ASCII-folded app id
/// (input order breaking ties), for repeated first-match
/// lookups against a caller-sized installed set.
pub(crate) fn folded_installed_order(installed: &[(String, Version)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..installed.len()).collect();
    order.sort_by(|&a, &b| cmp_ascii_folded(&installed[a].0, &installed[b].0).then(a.cmp(&b)));
    order
}

/// First installed version for `app_id` (ASCII
/// case-insensitive), exactly the row a linear `find`
/// returns, via [`folded_installed_order`].
pub(crate) fn installed_first_match<'a>(
    installed: &'a [(String, Version)],
    order: &[usize],
    app_id: &str,
) -> Option<&'a Version> {
    let at = order.partition_point(|&i| {
        cmp_ascii_folded(&installed[i].0, app_id) == std::cmp::Ordering::Less
    });
    let &i = order.get(at)?;
    installed[i]
        .0
        .eq_ignore_ascii_case(app_id)
        .then(|| &installed[i].1)
}

/// Compare installed versions against a verified manifest. Only
/// strictly newer versions are offered (downgrades and same-version
/// entries are ignored); manifest entries for apps that are not
/// installed are not updates and are skipped.
pub fn check_updates(installed: &[(String, Version)], manifest: &Manifest) -> Vec<UpdateOffer> {
    // Both inputs are caller-sized here (a validated manifest
    // caps entries at 1024, but this function does not
    // validate, and `installed` has no cap at this layer), so
    // the old shape was quadratic three ways: a `seen` Vec
    // linearly probed (with a fresh lowercase allocation)
    // twice per installed row, an `offers` scan per row, and
    // `Manifest::entry` rescanning every manifest entry per
    // row. Sorting borrowed indices by ASCII-folded app id
    // makes grouping and lookup O((n + m) log (n + m)) with
    // no per-row allocation. Semantics are preserved
    // exactly: app identity is ASCII case-insensitive, the
    // first row per app (by input order) supplies the
    // spelling and version, rows disagreeing on the version
    // are ambiguous and yield no offer, an ambiguous
    // (case-variant duplicated) manifest entry yields none,
    // and offers are sorted by app id as before (offer ids
    // are unique case-insensitively, so generation order
    // cannot affect the sorted result).
    let order = manifest_order(manifest);
    let manifest_entry = |app_id: &str| manifest_entry_in_order(manifest, &order, app_id);
    let mut installed_order: Vec<usize> = (0..installed.len()).collect();
    installed_order
        .sort_by(|&a, &b| cmp_ascii_folded(&installed[a].0, &installed[b].0).then(a.cmp(&b)));
    let mut offers = Vec::new();
    let mut group_start = 0;
    while group_start < installed_order.len() {
        let first = installed_order[group_start];
        let (app_id, version) = &installed[first];
        let mut group_end = group_start + 1;
        let mut ambiguous = false;
        while group_end < installed_order.len()
            && installed[installed_order[group_end]]
                .0
                .eq_ignore_ascii_case(app_id)
        {
            if installed[installed_order[group_end]].1 != *version {
                ambiguous = true;
            }
            group_end += 1;
        }
        group_start = group_end;
        if ambiguous {
            continue;
        }
        if let Some(entry) = manifest_entry(app_id) {
            // A yanked offered version is never an update,
            // however new: the publisher pulled that build.
            if entry.version > *version && !entry.offered_revoked() {
                offers.push(UpdateOffer {
                    app_id: app_id.clone(),
                    installed: version.clone(),
                    available: entry.version.clone(),
                    size_bytes: entry.size_bytes,
                    release_notes: entry.release_notes.clone(),
                    delta_size_bytes: entry
                        .deltas
                        .iter()
                        .filter(|d| &d.from_version == version)
                        .map(|d| d.size_bytes)
                        .filter(|n| delta::is_worthwhile(*n, entry.size_bytes))
                        .min(),
                    security_floor: entry.security_floor.clone(),
                    installed_revocation: entry.revocation(version).map(|r| r.reason.clone()),
                });
            }
        }
    }
    offers.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    offers
}

/// An installed build the signed manifest yanks, whether or
/// not a replacement is offered. [`check_updates`] covers the
/// replacement-exists case; this also names the emergency
/// case where the yanked build is the newest there is (or the
/// offered replacement is itself yanked), so the user is told
/// to stop trusting it / roll back instead of hearing nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedInstalled {
    pub app_id: String,
    pub installed: Version,
    pub reason: String,
    /// Newer non-revoked version the manifest offers, if any.
    pub replacement: Option<Version>,
}

pub fn revoked_installed(
    installed: &[(String, Version)],
    manifest: &Manifest,
) -> Vec<RevokedInstalled> {
    // Same caller-sized-input discipline as
    // `check_updates`: binary-search a sorted manifest
    // index instead of rescanning every manifest entry
    // per installed row. Semantics are unchanged: every
    // installed row is judged on its own (duplicates each
    // name their yank, unlike `check_updates` grouping),
    // an ambiguous case-variant-duplicated manifest entry
    // finds none, and the stable sort by app id keeps
    // input order among equal ids.
    let order = manifest_order(manifest);
    let mut out = Vec::new();
    for (app_id, version) in installed {
        if let Some(entry) = manifest_entry_in_order(manifest, &order, app_id) {
            if let Some(r) = entry.revocation(version) {
                out.push(RevokedInstalled {
                    app_id: app_id.clone(),
                    installed: version.clone(),
                    reason: r.reason.clone(),
                    replacement: (entry.version > *version && !entry.offered_revoked())
                        .then(|| entry.version.clone()),
                });
            }
        }
    }
    out.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    out
}

/// Apply update-check results to the store registry: offers become
/// `UpdateAvailable`, previously offered apps with no offer anymore
/// are cleared back to `Installed`. Busy apps are left alone.
pub fn apply_update_offers(store: &mut Store, offers: &[UpdateOffer], known_ids: &[String]) {
    let offered: std::collections::BTreeSet<&str> =
        offers.iter().map(|o| o.app_id.as_str()).collect();
    for offer in offers {
        let _ = store.apply(
            &offer.app_id,
            StoreEvent::UpdateFound {
                available: offer.available.clone(),
            },
        );
    }
    for id in known_ids {
        if !offered.contains(id.as_str())
            && matches!(store.state(id), InstallState::UpdateAvailable { .. })
        {
            let _ = store.apply(id, StoreEvent::UpdateCleared);
        }
    }
}

// ------------------------------------------------------- remote catalog

/// Merge a *signature-verified* manifest into the local catalog:
/// known apps take the manifest's version, exact artifact size and
/// release note; apps the local catalog does not know are added
/// with only what the manifest actually states (no invented
/// publisher, license, or marketing copy). Planned apps that a
/// signed manifest lists become available — a signed artifact
/// existing is stronger evidence than the local roadmap label.
/// The caller must verify the signature first
/// (`remote::fetch_remote_manifest` / `SignedManifest::verify`);
/// this function trusts its input by design and says so in the
/// resulting `source_label`.
pub fn merge_remote_catalog(base: &Catalog, manifest: &Manifest, source_label: &str) -> Catalog {
    let mut apps = base.apps.clone();
    // Folded-id index over the growing catalog: `Some(i)`
    // is the unique app with that ASCII-folded id, `None`
    // an ambiguous case-variant duplicate pair (or worse)
    // that merges into neither. The old shape counted
    // matches over the whole catalog and then rescanned
    // for the match, per manifest entry -- quadratic in
    // caller-sized base + manifest, since neither is
    // validated here. Newly pushed apps join the index,
    // so a later manifest entry for the same app merges
    // into the pushed row exactly as the rescan found it.
    let mut index: std::collections::HashMap<String, Option<usize>> =
        std::collections::HashMap::with_capacity(apps.len());
    for (i, app) in apps.iter().enumerate() {
        match index.entry(app.id.to_ascii_lowercase()) {
            std::collections::hash_map::Entry::Occupied(mut slot) => *slot.get_mut() = None,
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(Some(i));
            }
        }
    }
    // Release-note versions already present, per app,
    // seeded lazily on the first note merge for that app:
    // repeated merges into one app otherwise rescanned a
    // note list that grows with every merged version.
    let mut note_versions: std::collections::HashMap<usize, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    // Notes merged into an existing app, in merge order,
    // applied as one prepend per app after the loop:
    // inserting each at index 0 memmoved the whole note
    // list per merged version (quadratic when one app
    // merges many versions). Final order is the old one:
    // latest merged note first, then earlier merged
    // notes, then the notes the app already carried.
    let mut pending_notes: std::collections::HashMap<usize, Vec<ReleaseNote>> =
        std::collections::HashMap::new();
    for entry in &manifest.entries {
        // Never present a yanked build as the catalog version
        // or flip a planned app to available on its strength.
        if entry.offered_revoked() {
            continue;
        }
        let note = (!entry.release_notes.trim().is_empty()).then(|| ReleaseNote {
            version: entry.version.raw.clone(),
            date: manifest
                .generated_at
                .get(..10)
                .unwrap_or_default()
                .to_string(),
            highlights: vec![entry.release_notes.clone()],
        });
        // App identity is case-insensitive: a case-variant
        // manifest entry is the same app, never a second
        // catalog entry whose fresh state bypasses the
        // installed record's downgrade protection. An
        // ambiguous catalog (case-variant duplicates) merges
        // into neither.
        let key = entry.app_id.to_ascii_lowercase();
        let existing = match index.get(&key) {
            Some(None) => continue,
            Some(Some(i)) => Some(*i),
            None => None,
        };
        if let Some(i) = existing {
            let app = &mut apps[i];
            let newer = app.version.as_ref().is_none_or(|v| entry.version >= *v);
            if newer {
                app.version = Some(entry.version.clone());
                app.size_bytes = Some(entry.size_bytes);
                // A signed artifact at this version is a real
                // release, whatever the local preview label said.
                app.availability = Availability::Available;
                if let Some(note) = note {
                    let seen = note_versions.entry(i).or_insert_with(|| {
                        apps[i]
                            .release_notes
                            .iter()
                            .map(|n| n.version.clone())
                            .collect()
                    });
                    if !seen.contains(&note.version) {
                        seen.insert(note.version.clone());
                        pending_notes.entry(i).or_default().push(note);
                    }
                }
            }
        } else {
            let short = entry.app_id.rsplit('.').next().unwrap_or(&entry.app_id);
            let name = short
                .split(['-', '_'])
                .filter(|w| !w.is_empty())
                .map(|w| {
                    let mut c = w.chars();
                    match c.next() {
                        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            apps.push(AppEntry {
                id: entry.app_id.clone(),
                name: if name.is_empty() { entry.app_id.clone() } else { name },
                tagline: "Listed in the signed remote manifest".into(),
                description: "This app appears in the signature-verified remote manifest, but the local catalog has no description for it yet. Only the version, size, and release note from the manifest are shown.".into(),
                category: Category::Suite,
                version: Some(entry.version.clone()),
                size_bytes: Some(entry.size_bytes),
                publisher: "Not stated in manifest".into(),
                license: "Not stated in manifest".into(),
                availability: Availability::Available,
                platforms: vec![],
                release_notes: note.into_iter().collect(),
            });
            index.insert(key, Some(apps.len() - 1));
        }
    }
    for (i, mut notes) in pending_notes {
        notes.reverse();
        notes.extend(std::mem::take(&mut apps[i].release_notes));
        apps[i].release_notes = notes;
    }
    Catalog {
        apps,
        source_label: format!(
            "{source_label} · channel={} generated-at={} (Ed25519 verified)",
            manifest.channel, manifest.generated_at
        ),
    }
}

/// Epoch seconds for a validated `YYYY-MM-DDTHH:MM:SSZ` stamp
/// (Howard Hinnant's days-from-civil; no date dependency).
pub fn generated_at_epoch(generated_at: &str) -> Option<i64> {
    let b = generated_at.as_bytes();
    if b.len() != 20 || b[19] != b'Z' {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || c.is_ascii_digit())
    {
        return None;
    }
    let num = |from: usize, to: usize| generated_at.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    // Real calendar dates only: 2026-02-31 must not roll into
    // March and shift the anti-rollback clock.
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1970..=9999).contains(&y)
        || !(1..=days_in_month).contains(&d)
        || hh > 23
        || mm > 59
        || ss > 59
    {
        return None;
    }
    let days = foundation::time::days_from_civil(y, m as u32, d as u32);
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// How a verified manifest stands against the clock and the last
/// manifest this device accepted. Signature validity is separate:
/// a replayed *old* signed manifest verifies perfectly, which is
/// exactly why rollback is checked here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestFreshness {
    Fresh {
        age_secs: i64,
    },
    /// Older than the caller's max age: usable offline, labeled.
    Stale {
        age_secs: i64,
    },
    /// Dated implausibly far ahead of this device's clock.
    FromFuture {
        ahead_secs: i64,
    },
    /// Older than a manifest already accepted on this device.
    Rollback {
        last_seen_generated_at_epoch: i64,
    },
    /// Past the publisher-signed `expires-at`: refused
    /// outright, however fresh it looks by age. This is what
    /// stops a replayed signed manifest living forever.
    Expired {
        expired_ago_secs: i64,
    },
}

impl ManifestFreshness {
    /// Fresh and stale manifests may be used (stale must be
    /// labeled); future-dated, rollback, and expired manifests
    /// may not.
    pub fn acceptable(self) -> bool {
        matches!(
            self,
            ManifestFreshness::Fresh { .. } | ManifestFreshness::Stale { .. }
        )
    }
    pub fn label(self) -> String {
        match self {
            ManifestFreshness::Fresh { .. } => "fresh".into(),
            ManifestFreshness::Stale { age_secs } => {
                format!("stale ({} day(s) old)", age_secs.max(0) / 86_400)
            }
            ManifestFreshness::FromFuture { ahead_secs } => {
                format!("dated {}s ahead of this device's clock", ahead_secs)
            }
            ManifestFreshness::Rollback { .. } => {
                "older than the last manifest accepted on this device (rollback refused)".into()
            }
            ManifestFreshness::Expired { expired_ago_secs } => format!(
                "expired {} day(s) ago (publisher expiry passed; refusing)",
                expired_ago_secs.max(0) / 86_400
            ),
        }
    }
}

/// Clock-skew allowance for `generated-at` (signing machine vs
/// this device). Beyond it, something is wrong with a clock or
/// the manifest, and updates pause rather than guess.
pub const MAX_MANIFEST_CLOCK_SKEW_SECS: i64 = 3600;
/// Default staleness horizon for the cached catalog.
pub const DEFAULT_MANIFEST_MAX_AGE_SECS: i64 = 30 * 86_400;
/// Longest publisher validity window `validate` accepts
/// (`expires-at` minus `generated-at`): a year, so expiry
/// always bites within a bounded time and the signing
/// ceremony repeats at least that often.
pub const MAX_MANIFEST_VALIDITY_SECS: i64 = 366 * 86_400;

pub fn assess_manifest_freshness(
    manifest: &Manifest,
    now_epoch: i64,
    last_seen_generated_at_epoch: Option<i64>,
    max_age_secs: i64,
) -> ManifestFreshness {
    let Some(generated) = generated_at_epoch(&manifest.generated_at) else {
        // validate() rejects malformed stamps before this is
        // reachable with a verified manifest; treat as rollback-
        // class refusal rather than trusting it.
        return ManifestFreshness::Rollback {
            last_seen_generated_at_epoch: last_seen_generated_at_epoch.unwrap_or(0),
        };
    };
    if let Some(last) = last_seen_generated_at_epoch {
        if generated < last {
            return ManifestFreshness::Rollback {
                last_seen_generated_at_epoch: last,
            };
        }
    }
    // Saturating: now_epoch is caller/clock supplied and may be
    // at an i64 extreme; plain subtraction would panic in debug
    // or wrap into the opposite verdict in release (a future
    // manifest classified fresh, an expired one acceptable).
    let age = now_epoch.saturating_sub(generated);
    if age < -MAX_MANIFEST_CLOCK_SKEW_SECS {
        return ManifestFreshness::FromFuture {
            ahead_secs: generated.saturating_sub(now_epoch),
        };
    }
    if let Some(expires_at) = &manifest.expires_at {
        match generated_at_epoch(expires_at) {
            // At the expiry instant the manifest is already
            // dead; no clock-skew grace, the publisher chose
            // the bound knowing device clocks drift.
            Some(expires) if now_epoch >= expires => {
                return ManifestFreshness::Expired {
                    expired_ago_secs: now_epoch.saturating_sub(expires),
                };
            }
            Some(_) => {}
            // validate() rejects malformed stamps before this
            // is reachable with a verified manifest; refuse
            // rather than guess, as with generated-at above.
            None => {
                return ManifestFreshness::Rollback {
                    last_seen_generated_at_epoch: last_seen_generated_at_epoch.unwrap_or(0),
                };
            }
        }
    }
    if age > max_age_secs {
        ManifestFreshness::Stale { age_secs: age }
    } else {
        ManifestFreshness::Fresh {
            age_secs: age.max(0),
        }
    }
}

/// Human-checkable fingerprint of a signing public key, for the
/// ceremony's two-person read-back (docs/SIGNING_CEREMONY.md):
/// SHA-256 of the raw key, grouped in fours. The fingerprint
/// identifies the key; it is not itself a credential.
pub fn key_fingerprint(public_key: &[u8; 32]) -> String {
    let hex = hex_encode(&foundation::crypto::sha256(public_key));
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ helpers

pub fn hex_encode(bytes: &[u8]) -> String {
    foundation::text::hex_encode(bytes)
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    // Byte-wise, never str slicing: a malformed signature or
    // public-key field holding multi-byte UTF-8 at an odd byte
    // offset ("a\u{e9}a...") used to panic on a char boundary
    // instead of refusing as non-hex. Parsers of untrusted
    // catalog text must refuse by name, never panic.
    let s = s.trim().as_bytes();
    if s.len() % 2 != 0 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    s.chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

/// Minimal PNG encoder (8-bit RGB, stored DEFLATE blocks) for
/// headless screenshots. Same approach as the other suite apps'
/// `--render` path; compression is not a goal here.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Checked dimensions with a hard pixel cap: hostile or
    // buggy dims (u32::MAX x u32::MAX) must refuse with an
    // empty result, never overflow the capacity math, panic,
    // or attempt a multi-gigabyte allocation. 64 Mpx is far
    // past any screenshot this encoder serves.
    const MAX_PNG_PIXELS: u64 = 64 * 1024 * 1024;
    let pixel_count = (width as u64).checked_mul(height as u64);
    match pixel_count {
        Some(n) if n > 0 && n <= MAX_PNG_PIXELS => {}
        _ => return Vec::new(),
    }
    let (w, h) = (width as usize, height as usize);
    let raw_len = match w
        .checked_mul(3)
        .and_then(|row| row.checked_add(1))
        .and_then(|row| h.checked_mul(row))
    {
        Some(n) => n,
        None => return Vec::new(),
    };
    let mut raw = Vec::with_capacity(raw_len);
    let mut index = 0usize;
    for _y in 0..h {
        raw.push(0u8); // filter: none
        for _x in 0..w {
            let px = pixels.get(index).copied().unwrap_or(0xff00_0000);
            index = index.saturating_add(1);
            raw.extend_from_slice(&[(px >> 16) as u8, (px >> 8) as u8, px as u8]);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(if chunks.peek().is_none() { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn version_ordering_and_parse() {
        assert!(v("0.1.3") < v("0.1.4"));
        assert!(v("1.0.0-rc1") < v("1.0.0"));
        assert!(v("1.0.0-rc2") > v("1.0.0-rc1"));
        assert_eq!(v("1.2"), v("1.2.0"));
        assert_eq!(v("v2.0.0").raw, "2.0.0");
        assert!(Version::parse("").is_none());
        assert!(Version::parse("1..2").is_none());
        assert!(Version::parse("1.2.3.4").is_none());
        assert!(Version::parse("a.b.c").is_none());
    }

    #[test]
    fn version_parse_is_semver_canonical() {
        assert!(Version::parse("01.2.3").is_none());
        assert!(Version::parse("1.0.0-rc.01").is_none());
        assert!(Version::parse("1.0.0-a/b").is_none());
        assert!(Version::parse("1.0.0-..").is_none());
        assert!(Version::parse("1.0.0-rc-1").is_some());
        assert!(Version::parse("0.0.0").is_some());
    }

    #[test]
    fn chief2141_version_ordering_hostile_chain() {
        // Semver precedence chain, including numeric vs
        // alphanumeric identifiers and identifier-count order:
        // a downgrade must never sort as an update.
        let chain = [
            "1.0.0-1",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
            "10.0.0",
        ];
        for pair in chain.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
            assert!(v(pair[1]) > v(pair[0]));
        }
        // Hostile spellings never parse as a version.
        for bad in [
            "1.0.0+build",
            "1.0.0-",
            "1.0.0-alpha..1",
            "-1.0.0",
            "+1.0.0",
            "1.0.0-alpha_1",
            "1.0.0-alpha/beta",
            "18446744073709551616.0.0",
            "1.0.0-\u{200b}rc1",
            "V1.0.0",
            "1.0.0-rc.01",
            "01.0.0",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad:?}");
        }
        // Equal versions compare equal across accepted
        // spellings, so neither is offered over the other.
        assert_eq!(v("1.2"), v("1.2.0"));
        assert_eq!(v("v1.2.0"), v("1.2.0"));
    }

    #[test]
    fn generated_at_epoch_rejects_impossible_dates() {
        assert!(generated_at_epoch("2026-02-31T00:00:00Z").is_none());
        assert!(generated_at_epoch("2025-02-29T00:00:00Z").is_none());
        assert!(generated_at_epoch("2024-02-29T00:00:00Z").is_some());
        assert!(generated_at_epoch("2026/12/15T00:00:00Z").is_none());
        assert!(generated_at_epoch("2026-12-15T00:00:60Z").is_none());
        assert!(generated_at_epoch("1969-12-31T23:59:59Z").is_none());
    }

    #[test]
    fn proof51_prerelease_huge_numeric_identifiers_order_numerically() {
        // Numeric identifiers wider than u64 are still numeric:
        // lexical order would rank the 21-digit value below the
        // 20-digit one and could offer a downgrade as an update.
        assert!(v("1.0.0-100000000000000000000") > v("1.0.0-99999999999999999999"));
        assert!(v("1.0.0-99999999999999999999") > v("1.0.0-2"));
        assert!(v("1.0.0-99999999999999999999") < v("1.0.0-alpha"));
    }

    #[test]
    fn proof51_manifest_validate_rejects_impossible_generated_at() {
        // Shape-only stamp validation would sign/verify a
        // manifest dated Feb 31 at 99:99:99; freshness refuses
        // it later, but validate() is the documented gate.
        for stamp in [
            "2026-02-31T00:00:00Z",
            "2026-12-15T99:99:99Z",
            "1969-12-31T23:59:59Z",
        ] {
            let mut m = demo_manifest();
            m.generated_at = stamp.into();
            assert!(m.validate().is_err(), "{stamp}");
            assert!(SignedManifest::sign(m, &TEST_SEED).is_err(), "{stamp}");
        }
    }

    #[test]
    fn proof51_manifest_case_variant_app_ids_are_duplicates() {
        // App ids become directory names; on case-insensitive
        // filesystems Com.Example and com.example are one app,
        // so a manifest must not carry both (or a case-variant
        // self-dependency that evades the self check).
        let mut m = demo_manifest();
        let mut twin = m.entries[0].clone();
        twin.app_id = "Com.CrabbyFiles.Files".into();
        m.entries.push(twin);
        assert!(m.validate().is_err());
        let mut m = demo_manifest();
        m.entries[0].depends_on = vec![deps::Dependency {
            app_id: "COM.CRABBYFILES.FILES".into(),
            min_version: None,
        }];
        assert!(m.validate().is_err());
        let mut m = demo_manifest();
        m.entries[0].conflicts_with = vec!["Com.Crabbyfiles.Terminal".into()];
        m.entries[0].depends_on = vec![deps::Dependency {
            app_id: "com.crabbyfiles.terminal".into(),
            min_version: None,
        }];
        assert!(m.validate().is_err());
    }

    #[test]
    fn proof51_manifest_notes_and_reasons_reject_format_and_control_chars() {
        // Release notes and revocation reasons are printed to
        // terminals/dialogs: ESC sequences and bidi overrides
        // must not ride inside a signed manifest.
        for bad in ["Bug\u{1b}[2Jfixes", "Bug\u{202e}fixes", "Bug\u{200b}fixes"] {
            let mut m = demo_manifest();
            m.entries[0].release_notes = bad.into();
            assert!(m.validate().is_err(), "{bad:?}");
        }
        let mut m = demo_manifest();
        m.entries[0].revoked = vec![RevokedVersion {
            version: v("0.1.3"),
            reason: "yanked\u{202e}safe".into(),
        }];
        assert!(m.validate().is_err());
    }

    #[test]
    fn proof51_https_authority_port_and_host_are_canonical() {
        for bad in [
            "https://example.com:99999/a.zip",
            "https://example.com:/a.zip",
            "https://example.com:0443/a.zip",
            "https://example.com:+443/a.zip",
            "https://../a.zip",
            "https://.example.com/a.zip",
            "https://example..com/a.zip",
            "https://-example.com/a.zip",
            "https://example-.com/a.zip",
        ] {
            assert!(!artifact_url_ok(bad), "{bad}");
        }
        assert!(artifact_url_ok("https://example.com:443/a.zip"));
        assert!(artifact_url_ok("https://sub.example.co.uk/a.zip"));
    }

    #[test]
    fn artifact_url_loopback_is_exact_host() {
        assert!(artifact_url_ok("http://127.0.0.1:8080/a.zip"));
        assert!(artifact_url_ok("http://127.0.0.2/a.zip"));
        assert!(artifact_url_ok("http://localhost/a.zip"));
        assert!(artifact_url_ok("http://[::1]:9000/a.zip"));
        assert!(!artifact_url_ok("http://127.0.0.1.evil.example/a.zip"));
        assert!(!artifact_url_ok("http://localhost.evil.example/a.zip"));
        assert!(!artifact_url_ok("http://127.999.1.1/a.zip"));
        assert!(!artifact_url_ok("http://127.000.0.1/a.zip"));
        assert!(!artifact_url_ok("http://example.com/a.zip"));
        assert!(artifact_url_ok("https://example.com/a.zip"));
        assert!(!artifact_url_ok("https://user@example.com/a.zip"));
        assert!(!artifact_url_ok("https:///a.zip"));
        assert!(artifact_url_ok("artifacts/a.zip"));
        assert!(!artifact_url_ok("../a.zip"));
    }

    #[test]
    fn chief0025_store_artifact_url_hostile_authority_and_encoded_paths() {
        // Loopback http got a weaker port check than https: an
        // out-of-range / leading-zero / doubled port is not an
        // endpoint any fetcher would dial as written.
        for bad in [
            "http://localhost:99999/a.zip",
            "http://localhost:0/a.zip",
            "http://localhost:08080/a.zip",
            "http://localhost:80:90/a.zip",
            "http://127.0.0.1:99999/a.zip",
            "http://[::1]:80:90/a.zip",
            "http://[::1]:99999/a.zip",
            // Bracketed https hosts were shape-checked only:
            // none of these is an IPv6 literal.
            "https://[:::]/a.zip",
            "https://[1:2:3:4:5:6:7:8:9]/a.zip",
            "https://[::ffff:999.1.1.1]/a.zip",
            "https://[12345::]/a.zip",
            "https://[1.2.3.4]/a.zip",
            // Backslash is a separator to some URL parsers; a
            // signed artifact URL must name one path everywhere.
            "https://example.com/a\\b.zip",
            "http://localhost/a\\b.zip",
            // Percent-encoded dot/separator segments in a local
            // relative path decode to traversal downstream.
            "%2e%2e/a.zip",
            "artifacts/%2E%2E/secret.zip",
            "artifacts/%2e%2e%2fsecret.zip",
            "artifacts/a%5cb.zip",
            "artifacts/a%2Fb.zip",
        ] {
            assert!(!artifact_url_ok(bad), "{bad}");
        }
        for good in [
            "https://[::1]/a.zip",
            "https://[2001:db8::1]:443/a.zip",
            "https://[::ffff:127.0.0.1]/a.zip",
            "http://[::1]:9000/a.zip",
            "artifacts/a%20b.zip",
        ] {
            assert!(artifact_url_ok(good), "{good}");
        }
    }

    #[test]
    fn cancel_queued_update_restores_installed_offer() {
        let mut store = Store::new();
        let id = "com.crabbyfiles.files";
        store.set_installed(id, v("1.0.0"));
        store
            .apply(
                id,
                StoreEvent::UpdateFound {
                    available: v("1.1.0"),
                },
            )
            .unwrap();
        store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("1.1.0"),
                    total_bytes: 10,
                },
            )
            .unwrap();
        // Cancelling while still Queued must not lose the install.
        let state = store.apply(id, StoreEvent::Cancelled).unwrap();
        assert_eq!(
            state,
            InstallState::UpdateAvailable {
                installed: v("1.0.0"),
                available: v("1.1.0")
            }
        );
    }

    #[test]
    fn failed_retry_cannot_downgrade() {
        let failed = InstallState::Failed {
            stage: FailStage::Download,
            reason: "boom".into(),
            installed: Some(v("2.0.0")),
            retryable: true,
        };
        assert!(transition(
            &failed,
            &StoreEvent::RequestInstall {
                target: v("1.0.0"),
                total_bytes: 1
            },
            1
        )
        .is_err());
        assert!(transition(
            &failed,
            &StoreEvent::RequestInstall {
                target: v("2.1.0"),
                total_bytes: 1
            },
            1
        )
        .is_ok());
    }

    #[test]
    fn builtin_catalog_is_honest_and_searchable() {
        let cat = builtin_catalog();
        assert!(cat.source_label.contains("Local catalog"));
        let files = cat.get("com.crabbyfiles.files").unwrap();
        assert_eq!(files.version.as_ref().unwrap().raw, "0.1.3");
        assert!(files.installable());
        assert_eq!(files.size_label(), "Varies by platform");
        // The whole core suite is listed and built: no stale
        // "Planned" labels for apps that exist.
        assert_eq!(cat.apps.len(), 21);
        assert!(cat
            .apps
            .iter()
            .all(|a| a.availability != Availability::Planned && a.installable()));
        for id in [
            "browser",
            "mail",
            "calendar",
            "notes",
            "media",
            "pdf",
            "archive",
            "backup",
            "office",
            "store",
            "terminal",
            "text-editor",
            "image-viewer",
            "task-manager",
            "paint",
            "calculator",
            "clock",
            "clipboard",
        ] {
            assert!(
                cat.get(&format!("com.crabbyfiles.{id}")).is_some(),
                "missing {id}"
            );
        }
        // Multi-token search reaches description/id, not just name.
        assert_eq!(cat.search("pdf forms", None).len(), 1);
        assert_eq!(cat.search("com.crabbyfiles.mail", None).len(), 1);
        // No invented prices/sizes anywhere; everything MIT/free.
        assert!(cat.apps.iter().all(|a| a.license.contains("MIT")));
        assert_eq!(cat.search("terminal", None).len(), 1);
        let office = cat.get("com.crabbyfiles.office").unwrap();
        assert_eq!(office.availability, Availability::Preview);
        assert!(office.tagline.contains("Writer"));
        assert_eq!(cat.search("", Some(Category::System)).len(), 4);
        assert!(cat.search("nonexistent-xyz", None).is_empty());
    }

    #[test]
    fn progress_math_clamps_and_estimates() {
        let mut p = DownloadProgress::new(1000);
        p.advance_to(250);
        assert_eq!(p.percent(), 25);
        assert_eq!(p.bytes_per_sec(2.0), Some(125.0));
        assert_eq!(p.eta_secs(2.0), Some(6.0));
        p.advance_by(10_000); // transport overshoot clamps to signed size
        assert_eq!(p.downloaded, 1000);
        assert!(p.is_complete());
        assert_eq!(p.eta_secs(2.0), Some(0.0));
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_duration(125.0), "2m 05s");
    }

    #[test]
    fn install_happy_path_and_illegal_transitions() {
        let mut store = Store::new();
        let id = "com.crabbyfiles.terminal";
        // Cannot finish what never started.
        assert!(store.apply(id, StoreEvent::InstallFinished).is_err());
        assert!(store.apply(id, StoreEvent::RequestUninstall).is_err());
        store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("0.1.3"),
                    total_bytes: 100,
                },
            )
            .unwrap();
        // Double-request while queued is illegal.
        assert!(store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("0.1.3"),
                    total_bytes: 100,
                },
            )
            .is_err());
        store.apply(id, StoreEvent::DownloadStarted).unwrap();
        // Cannot finish download before bytes arrive.
        assert!(store.apply(id, StoreEvent::DownloadFinished).is_err());
        store
            .apply(id, StoreEvent::DownloadProgressed { downloaded: 100 })
            .unwrap();
        store.apply(id, StoreEvent::DownloadFinished).unwrap();
        // Cannot skip verification.
        assert!(store.apply(id, StoreEvent::InstallFinished).is_err());
        store.apply(id, StoreEvent::VerificationPassed).unwrap();
        let s = store.apply(id, StoreEvent::InstallFinished).unwrap();
        assert_eq!(
            s,
            InstallState::Installed {
                version: v("0.1.3")
            }
        );
        store.apply(id, StoreEvent::RequestUninstall).unwrap();
        assert_eq!(
            store.apply(id, StoreEvent::UninstallFinished).unwrap(),
            InstallState::NotInstalled
        );
    }

    #[test]
    fn update_flow_and_failed_update_keeps_old_install() {
        let mut store = Store::new();
        let id = "com.crabbyfiles.files";
        store.set_installed(id, v("0.1.2"));
        // Same/older "updates" are rejected by the machine.
        assert!(store
            .apply(
                id,
                StoreEvent::UpdateFound {
                    available: v("0.1.2")
                }
            )
            .is_err());
        store
            .apply(
                id,
                StoreEvent::UpdateFound {
                    available: v("0.1.3"),
                },
            )
            .unwrap();
        assert_eq!(store.updates_pending(), 1);
        store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("0.1.3"),
                    total_bytes: 50,
                },
            )
            .unwrap();
        store.apply(id, StoreEvent::DownloadStarted).unwrap();
        let s = store
            .apply(
                id,
                StoreEvent::Failed {
                    stage: FailStage::Download,
                    reason: "connection reset".into(),
                    retryable: true,
                },
            )
            .unwrap();
        // Old version survives a failed update.
        assert_eq!(s.installed_version(), Some(&v("0.1.2")));
        let s = store.apply(id, StoreEvent::DismissFailure).unwrap();
        assert_eq!(
            s,
            InstallState::Installed {
                version: v("0.1.2")
            }
        );
    }

    #[test]
    fn cancel_download_restores_resting_state() {
        let mut store = Store::new();
        let id = "com.crabbyfiles.shell";
        store.set_installed(id, v("0.1.2"));
        store
            .apply(
                id,
                StoreEvent::UpdateFound {
                    available: v("0.1.3"),
                },
            )
            .unwrap();
        store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("0.1.3"),
                    total_bytes: 10,
                },
            )
            .unwrap();
        store.apply(id, StoreEvent::DownloadStarted).unwrap();
        let s = store.apply(id, StoreEvent::Cancelled).unwrap();
        assert_eq!(
            s,
            InstallState::UpdateAvailable {
                installed: v("0.1.2"),
                available: v("0.1.3"),
            }
        );
    }

    #[test]
    fn rollback_is_the_only_downgrade_transition() {
        let mut store = Store::new();
        let id = "com.crabbyfiles.files";
        store.set_installed(id, v("0.1.4"));
        // Ordinary install path still refuses a downgrade.
        assert!(store
            .apply(
                id,
                StoreEvent::RequestInstall {
                    target: v("0.1.3"),
                    total_bytes: 10,
                },
            )
            .is_err());
        // Rollback to the same/newer version is not a rollback.
        for target in ["0.1.4", "0.1.5"] {
            assert!(store
                .apply(
                    id,
                    StoreEvent::RequestRollback {
                        target: v(target),
                        total_bytes: 10,
                    },
                )
                .is_err());
        }
        // Not-installed apps cannot roll back.
        assert!(store
            .apply(
                "com.crabbyfiles.notes",
                StoreEvent::RequestRollback {
                    target: v("0.1.0"),
                    total_bytes: 10,
                },
            )
            .is_err());
        // Legal rollback walks the same verified pipeline, and
        // cancelling it restores the newer installed version
        // (never an "update" offer for the older target).
        store
            .apply(
                id,
                StoreEvent::RequestRollback {
                    target: v("0.1.3"),
                    total_bytes: 10,
                },
            )
            .unwrap();
        let s = store.apply(id, StoreEvent::DownloadStarted).unwrap();
        assert_eq!(s.installed_version(), Some(&v("0.1.4")));
        let s = store.apply(id, StoreEvent::Cancelled).unwrap();
        assert_eq!(
            s,
            InstallState::Installed {
                version: v("0.1.4")
            }
        );
        // Full rollback completion installs the older version.
        store
            .apply(
                id,
                StoreEvent::RequestRollback {
                    target: v("0.1.3"),
                    total_bytes: 10,
                },
            )
            .unwrap();
        store.apply(id, StoreEvent::DownloadStarted).unwrap();
        store
            .apply(id, StoreEvent::DownloadProgressed { downloaded: 10 })
            .unwrap();
        store.apply(id, StoreEvent::DownloadFinished).unwrap();
        store.apply(id, StoreEvent::VerificationPassed).unwrap();
        let s = store.apply(id, StoreEvent::InstallFinished).unwrap();
        assert_eq!(
            s,
            InstallState::Installed {
                version: v("0.1.3")
            }
        );
    }

    // Test-only signing seed. Production release signing must use an
    // offline seed whose public half is pinned in the binary; no such
    // key exists yet (same honest state as crabby_core::update).
    const TEST_SEED: [u8; 32] = [7u8; 32];

    fn demo_manifest() -> Manifest {
        let artifact = b"fake-crabbyfiles-artifact-bytes";
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![
                ManifestEntry {
                    app_id: "com.crabbyfiles.files".into(),
                    version: v("0.1.4"),
                    size_bytes: artifact.len() as u64,
                    sha256_hex: hex_encode(&foundation::crypto::sha256(artifact)),
                    url: "artifacts/crabbyfiles-0.1.4.zip".into(),
                    release_notes: "Bug fixes".into(),
                    deltas: Vec::new(),
                    security_floor: None,
                    revoked: Vec::new(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                    range_relations: Vec::new(),
                },
                ManifestEntry {
                    app_id: "com.crabbyfiles.terminal".into(),
                    version: v("0.1.3"),
                    size_bytes: 1234,
                    sha256_hex: "a".repeat(64),
                    url: "artifacts/crabby-terminal.zip".into(),
                    release_notes: String::new(),
                    deltas: Vec::new(),
                    security_floor: None,
                    revoked: Vec::new(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                    range_relations: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn signed_manifest_roundtrip_and_verify() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        signed.verify(&pubkey).unwrap();
        let parsed = SignedManifest::parse(&signed.to_text()).unwrap();
        assert_eq!(parsed, signed);
        parsed.verify(&pubkey).unwrap();
    }

    #[test]
    fn signed_depends_and_conflicts_roundtrip_and_tamper_breaks() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        // Absent (every manifest signed before Leap-8): no
        // canonical lines, so old signatures still verify.
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        assert!(!signed.to_text().contains("depends:"));
        assert!(!signed.to_text().contains("conflicts:"));

        // Present, authored out of order: canonical bytes sort
        // by target id, round-trip exactly, and verify. A
        // dependency target need not be offered by this
        // manifest (an installed build can satisfy it).
        let mut m = demo_manifest();
        m.entries[0].depends_on = vec![
            deps::Dependency {
                app_id: "com.crabbyfiles.terminal".into(),
                min_version: Some(v("0.1.2")),
            },
            deps::Dependency {
                app_id: "com.example.runtime".into(),
                min_version: None,
            },
        ];
        m.entries[0].conflicts_with = vec!["com.example.legacy-files".into()];
        let signed = SignedManifest::sign(m, &TEST_SEED).unwrap();
        let text = signed.to_text();
        let runtime = text
            .find("depends: com.crabbyfiles.files|com.example.runtime|\n")
            .unwrap();
        let terminal = text
            .find("depends: com.crabbyfiles.files|com.crabbyfiles.terminal|0.1.2\n")
            .unwrap();
        assert!(terminal < runtime, "canonical depends lines sort by target");
        assert!(text.contains("conflicts: com.crabbyfiles.files|com.example.legacy-files\n"));
        let parsed = SignedManifest::parse(&text).unwrap();
        assert_eq!(parsed.manifest.entries[0].depends_on.len(), 2);
        parsed.verify(&pubkey).unwrap();
        // Re-signing the parsed form reproduces identical bytes
        // (authoring order does not change the signed form).
        let resigned = SignedManifest::sign(parsed.manifest.clone(), &TEST_SEED).unwrap();
        assert_eq!(resigned.to_text(), text);

        // Stripping, weakening, or retargeting a signed line
        // after signing breaks the signature.
        for tampered in [
            text.replace(
                "depends: com.crabbyfiles.files|com.crabbyfiles.terminal|0.1.2\n",
                "",
            ),
            text.replace(
                "depends: com.crabbyfiles.files|com.crabbyfiles.terminal|0.1.2",
                "depends: com.crabbyfiles.files|com.crabbyfiles.terminal|",
            ),
            text.replace(
                "conflicts: com.crabbyfiles.files|com.example.legacy-files\n",
                "",
            ),
        ] {
            let parsed = SignedManifest::parse(&tampered).unwrap();
            assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        }

        // Strict parse: unknown app, non-canonical minimum,
        // wrong field counts, and duplicates fail closed.
        for bad in [
            "depends: com.example.unknown|com.crabbyfiles.terminal|",
            "depends: com.crabbyfiles.files|com.crabbyfiles.terminal|v0.1.2",
            "depends: com.crabbyfiles.files|com.crabbyfiles.terminal",
            "depends: com.crabbyfiles.files|com.crabbyfiles.terminal|0.1.2|extra",
            "depends: com.crabbyfiles.files|com.example.runtime|",
            "conflicts: com.example.unknown|com.example.legacy-files",
            "conflicts: com.crabbyfiles.files",
            "conflicts: com.crabbyfiles.files|com.example.legacy-files",
        ] {
            let dup = text.replace(
                "conflicts: com.crabbyfiles.files|com.example.legacy-files\n",
                &format!("conflicts: com.crabbyfiles.files|com.example.legacy-files\n{bad}\n"),
            );
            assert!(SignedManifest::parse(&dup).is_err(), "{bad}");
        }

        // Validation refuses self-relations, a target that is
        // both dependency and conflict, malformed/reserved ids,
        // and over-cap lists at signing time.
        let mut bad = demo_manifest();
        bad.entries[0].depends_on = vec![deps::Dependency {
            app_id: "com.crabbyfiles.files".into(),
            min_version: None,
        }];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut bad = demo_manifest();
        bad.entries[0].depends_on = vec![deps::Dependency {
            app_id: "com.crabbyfiles.terminal".into(),
            min_version: None,
        }];
        bad.entries[0].conflicts_with = vec!["com.crabbyfiles.terminal".into()];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut bad = demo_manifest();
        bad.entries[0].conflicts_with = vec!["../escape".into()];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut bad = demo_manifest();
        bad.entries[0].depends_on = vec![deps::Dependency {
            app_id: "con".into(),
            min_version: None,
        }];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut bad = demo_manifest();
        bad.entries[0].conflicts_with = (0..=MAX_CONFLICTS_PER_APP)
            .map(|i| format!("com.example.app{i}"))
            .collect();
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
    }

    #[test]
    fn signed_range_depends_roundtrip_tamper_and_gate() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        // Absent: no canonical lines (pre-Leap-19 bytes intact).
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        assert!(!signed.to_text().contains("range-depends:"));

        let mut m = demo_manifest();
        let app_id = m.entries[0].app_id.clone();
        m.entries[0].range_relations = vec![
            version_range::SignedRangeRelation::new(
                "com.example.runtime",
                version_range::RelationKind::Required,
                "^1.2.3",
            )
            .unwrap(),
            version_range::SignedRangeRelation::new(
                "com.example.extras",
                version_range::RelationKind::Optional,
                "~2.0.0",
            )
            .unwrap(),
        ];
        let signed = SignedManifest::sign(m, &TEST_SEED).unwrap();
        let text = signed.to_text();
        assert!(
            text.contains(&format!(
                "range-depends: {app_id}|com.example.runtime|required|>=1.2.3,<2.0.0\n"
            )),
            "{text}"
        );
        assert!(text.contains("|optional|>=2.0.0,<2.1.0"));
        let parsed = SignedManifest::parse(&text).unwrap();
        parsed.verify(&pubkey).unwrap();
        assert_eq!(parsed.manifest.entries[0].range_relations.len(), 2);
        let resigned = SignedManifest::sign(parsed.manifest.clone(), &TEST_SEED).unwrap();
        assert_eq!(resigned.to_text(), text);

        // Stripping, weakening kind, or widening the range
        // after signing breaks the signature.
        for tampered in [
            text.replace("|required|>=1.2.3,<2.0.0", "|optional|>=1.2.3,<2.0.0"),
            text.replace(">=1.2.3,<2.0.0", ">=1.0.0,<3.0.0"),
            text.lines()
                .filter(|l| !l.starts_with("range-depends:"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        ] {
            let parsed = SignedManifest::parse(&tampered).unwrap();
            assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        }
        // Strict parse: non-canonical range, bad kind, unknown
        // app, duplicate target, depends+range ambiguity.
        for bad in [
            format!("range-depends: {app_id}|com.example.x|required|^1.2.3"),
            format!("range-depends: {app_id}|com.example.x|wanted|*"),
            "range-depends: com.example.unknown|com.example.x|required|*".to_string(),
            format!("range-depends: {app_id}|com.example.runtime|optional|*"),
        ] {
            // Insert before the signature line.
            let (body, sig) = text.split_once("signature: ").unwrap();
            let dup = format!("{body}{bad}\nsignature: {sig}");
            assert!(SignedManifest::parse(&dup).is_err(), "{bad}");
        }
        // Single-app gate: required range blocks, optional not.
        let entry = &parsed.manifest.entries[0];
        let blockers = deps::signed_install_blockers(entry, &[]);
        assert_eq!(blockers.len(), 1, "{blockers:?}");
        assert!(blockers[0].contains("com.example.runtime"));
        let ok = vec![("com.example.runtime".to_string(), v("1.9.0"))];
        assert!(deps::signed_install_blockers(entry, &ok).is_empty());
        let old = vec![("com.example.runtime".to_string(), v("2.0.0"))];
        assert_eq!(deps::signed_install_blockers(entry, &old).len(), 1);
        // Planner relations carry kinds through.
        let rels = version_range::ranged_relations_from_manifest(&parsed.manifest);
        assert_eq!(rels.len(), 2);
        assert!(rels
            .iter()
            .any(|r| r.kind == version_range::RelationKind::Optional));
    }

    #[test]
    fn rollout_percent_is_signed_and_absent_means_everyone() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        // Absent (every manifest signed before the field): no
        // canonical line, so old signatures still verify, and
        // the wave defaults to everyone.
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        assert!(!signed.to_text().contains("rollout-percent"));
        let parsed = SignedManifest::parse(&signed.to_text()).unwrap();
        assert_eq!(parsed.manifest.rollout_percent, None);
        assert_eq!(parsed.manifest.effective_rollout_percent(), 100);
        parsed.verify(&pubkey).unwrap();

        // Present: inside the signed bytes, round-trips, and a
        // server widening the wave after signing breaks it.
        let mut staged = demo_manifest();
        staged.rollout_percent = Some(25);
        let signed = SignedManifest::sign(staged, &TEST_SEED).unwrap();
        assert!(signed.to_text().contains("rollout-percent: 25\n"));
        let parsed = SignedManifest::parse(&signed.to_text()).unwrap();
        assert_eq!(parsed.manifest.rollout_percent, Some(25));
        parsed.verify(&pubkey).unwrap();
        let widened = signed
            .to_text()
            .replace("rollout-percent: 25", "rollout-percent: 100");
        let parsed = SignedManifest::parse(&widened).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        // Removing the line after signing also breaks it.
        let stripped = signed.to_text().replace("rollout-percent: 25\n", "");
        let parsed = SignedManifest::parse(&stripped).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));

        // Strict parse/validate: out of range, duplicate, and
        // non-canonical forms fail closed.
        for bad_line in [
            "rollout-percent: 101",
            "rollout-percent: 025",
            "rollout-percent: -1",
            "rollout-percent: soon",
        ] {
            let text = signed.to_text().replace("rollout-percent: 25", bad_line);
            assert!(SignedManifest::parse(&text).is_err(), "{bad_line}");
        }
        let dup = signed.to_text().replace(
            "rollout-percent: 25\n",
            "rollout-percent: 25\nrollout-percent: 50\n",
        );
        assert!(SignedManifest::parse(&dup).is_err());
        let mut invalid = demo_manifest();
        invalid.rollout_percent = Some(101);
        assert!(SignedManifest::sign(invalid, &TEST_SEED).is_err());
    }

    #[test]
    fn security_floor_is_signed_and_absent_means_none() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        // Absent: no canonical line, old signatures still verify.
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        assert!(!signed.to_text().contains("floor:"));
        assert_eq!(
            SignedManifest::parse(&signed.to_text())
                .unwrap()
                .manifest
                .entries[0]
                .security_floor,
            None
        );

        // Present: round-trips inside the signed bytes.
        let mut m = demo_manifest();
        m.entries[0].security_floor = Some(v("0.1.3"));
        let signed = SignedManifest::sign(m, &TEST_SEED).unwrap();
        assert!(signed
            .to_text()
            .contains("floor: com.crabbyfiles.files|0.1.3\n"));
        let parsed = SignedManifest::parse(&signed.to_text()).unwrap();
        assert_eq!(parsed, signed);
        parsed.verify(&pubkey).unwrap();

        // Lowering or stripping the floor after signing breaks it.
        for tampered in [
            signed.to_text().replace(
                "floor: com.crabbyfiles.files|0.1.3",
                "floor: com.crabbyfiles.files|0.1.0",
            ),
            signed
                .to_text()
                .replace("floor: com.crabbyfiles.files|0.1.3\n", ""),
        ] {
            let parsed = SignedManifest::parse(&tampered).unwrap();
            assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        }

        // Strict parse: duplicate, unknown app, non-canonical.
        let dup = signed.to_text().replace(
            "floor: com.crabbyfiles.files|0.1.3\n",
            "floor: com.crabbyfiles.files|0.1.3\nfloor: com.crabbyfiles.files|0.1.2\n",
        );
        assert!(SignedManifest::parse(&dup).is_err());
        for bad in [
            "floor: com.example.unknown|0.1.3",
            "floor: com.crabbyfiles.files|v0.1.3",
            "floor: com.crabbyfiles.files|soon",
            "floor: com.crabbyfiles.files",
        ] {
            let text = signed
                .to_text()
                .replace("floor: com.crabbyfiles.files|0.1.3", bad);
            assert!(SignedManifest::parse(&text).is_err(), "{bad}");
        }

        // A floor above the offered version is a publisher
        // error: refused at sign/validate time. Floor equal to
        // the offered version is legal (all older builds unsafe).
        let mut m = demo_manifest();
        m.entries[0].security_floor = Some(v("0.1.5"));
        assert!(SignedManifest::sign(m, &TEST_SEED).is_err());
        let mut m = demo_manifest();
        m.entries[0].security_floor = Some(v("0.1.4"));
        assert!(SignedManifest::sign(m, &TEST_SEED).is_ok());

        // Offers carry the floor; below/at/above is exact.
        let mut m = demo_manifest();
        m.entries[0].security_floor = Some(v("0.1.3"));
        for (installed, below) in [("0.1.2", true), ("0.1.3", false)] {
            let offers = check_updates(&[("com.crabbyfiles.files".into(), v(installed))], &m);
            assert_eq!(offers.len(), 1);
            assert_eq!(offers[0].security_floor, Some(v("0.1.3")));
            assert_eq!(offers[0].below_security_floor(), below, "{installed}");
        }
    }

    #[test]
    fn revoked_versions_are_signed_and_yank_exact_builds() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        // Absent: no canonical line, old signatures still verify.
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        assert!(!signed.to_text().contains("revoked:"));

        // Present, authored out of order: canonical bytes sort
        // by version and round-trip inside the signature.
        let mut m = demo_manifest();
        m.entries[0].revoked = vec![
            RevokedVersion {
                version: v("0.1.3"),
                reason: "data loss on save".into(),
            },
            RevokedVersion {
                version: v("0.1.1"),
                reason: "compromised artifact".into(),
            },
        ];
        let signed = SignedManifest::sign(m.clone(), &TEST_SEED).unwrap();
        let text = signed.to_text();
        let first = text
            .find("revoked: com.crabbyfiles.files|0.1.1|compromised artifact\n")
            .unwrap();
        let second = text
            .find("revoked: com.crabbyfiles.files|0.1.3|data loss on save\n")
            .unwrap();
        assert!(first < second, "canonical order is by version");
        let parsed = SignedManifest::parse(&text).unwrap();
        parsed.verify(&pubkey).unwrap();
        assert!(parsed.manifest.entries[0].is_revoked(&v("0.1.3")));
        assert!(!parsed.manifest.entries[0].is_revoked(&v("0.1.2")));
        assert!(!parsed.manifest.entries[0].offered_revoked());

        // Stripping a line or softening the reason after
        // signing breaks the signature: a server cannot un-yank.
        for tampered in [
            text.replace(
                "revoked: com.crabbyfiles.files|0.1.3|data loss on save\n",
                "",
            ),
            text.replace("data loss on save", "minor issue"),
        ] {
            let parsed = SignedManifest::parse(&tampered).unwrap();
            assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        }

        // Strict parse: duplicate, unknown app, non-canonical,
        // missing/empty reason, pipe in reason.
        for bad in [
            "revoked: com.crabbyfiles.files|0.1.3|again",
            "revoked: com.example.unknown|0.1.3|nope",
            "revoked: com.crabbyfiles.files|v0.1.3|nope",
            "revoked: com.crabbyfiles.files|0.1.3",
            "revoked: com.crabbyfiles.files|0.1.2|",
            "revoked: com.crabbyfiles.files|0.1.2|a|b",
        ] {
            let t = format!("{bad}\n");
            let tampered = if bad.contains("|0.1.3|again") {
                text.replace("signature:", &format!("{t}signature:"))
            } else {
                text.replace(
                    "revoked: com.crabbyfiles.files|0.1.3|data loss on save",
                    bad,
                )
            };
            assert!(SignedManifest::parse(&tampered).is_err(), "{bad}");
        }

        // Publisher errors refused at sign/validate time:
        // revoking a future version, an over-long reason, and
        // too many lines. Revoking the offered version itself
        // (emergency yank) is legal.
        let mut bad = demo_manifest();
        bad.entries[0].revoked = vec![RevokedVersion {
            version: v("0.1.5"),
            reason: "future".into(),
        }];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut bad = demo_manifest();
        bad.entries[0].revoked = vec![RevokedVersion {
            version: v("0.1.3"),
            reason: "x".repeat(MAX_REVOKE_REASON_CHARS + 1),
        }];
        assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        let mut yanked_offer = demo_manifest();
        yanked_offer.entries[0].revoked = vec![RevokedVersion {
            version: v("0.1.4"),
            reason: "bad build".into(),
        }];
        assert!(SignedManifest::sign(yanked_offer.clone(), &TEST_SEED).is_ok());
        assert!(yanked_offer.entries[0].offered_revoked());

        // Installed yanked build: offer carries the reason.
        let offers = check_updates(&[("com.crabbyfiles.files".into(), v("0.1.3"))], &m);
        assert_eq!(offers.len(), 1);
        assert!(offers[0].installed_revoked());
        assert_eq!(
            offers[0].installed_revocation.as_deref(),
            Some("data loss on save")
        );
        // Installed good build between two yanks: plain offer.
        let offers = check_updates(&[("com.crabbyfiles.files".into(), v("0.1.2"))], &m);
        assert_eq!(offers.len(), 1);
        assert!(!offers[0].installed_revoked());

        // Yanked offered build is never an update, and the
        // installed yank is still named with no replacement.
        assert!(check_updates(
            &[("com.crabbyfiles.files".into(), v("0.1.3"))],
            &yanked_offer
        )
        .is_empty());
        let named = revoked_installed(
            &[("com.crabbyfiles.files".into(), v("0.1.4"))],
            &yanked_offer,
        );
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].reason, "bad build");
        assert_eq!(named[0].replacement, None);
        // With a good replacement, it is named too.
        let named = revoked_installed(&[("com.crabbyfiles.files".into(), v("0.1.3"))], &m);
        assert_eq!(named[0].replacement, Some(v("0.1.4")));

        // A yanked build is not presented as the catalog version.
        let merged = merge_remote_catalog(&builtin_catalog(), &yanked_offer, "test");
        let files = merged.get("com.crabbyfiles.files").unwrap();
        assert_ne!(files.version, Some(v("0.1.4")));
    }

    #[test]
    fn tampered_manifest_is_rejected() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        let text = signed.to_text();
        // Bump a version after signing.
        let tampered = text.replace("0.1.4", "9.9.9");
        let parsed = SignedManifest::parse(&tampered).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        // Swap the artifact hash after signing.
        let hash = &demo_manifest().entries[0].sha256_hex;
        let tampered = text.replace(hash.as_str(), &"b".repeat(64));
        let parsed = SignedManifest::parse(&tampered).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        // Point the URL elsewhere after signing.
        let tampered = text.replace("artifacts/crabbyfiles", "evil/crabbyfiles");
        let parsed = SignedManifest::parse(&tampered).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        // Right manifest, wrong pinned key.
        let other = foundation::verify::ed25519_public_key(&[9u8; 32]);
        assert_eq!(signed.verify(&other), Err(ManifestError::BadSignature));
        // Truncated / garbage envelopes fail parsing, never panic.
        assert!(SignedManifest::parse("hello").is_err());
        assert!(SignedManifest::parse(&text[..text.len() / 2]).is_err());
    }

    #[test]
    fn manifest_validation_refuses_http_and_duplicates() {
        let mut m = demo_manifest();
        m.entries[0].url = "http://example.invalid/x.zip".into();
        assert!(SignedManifest::sign(m, &TEST_SEED).is_err());
        let mut m = demo_manifest();
        m.entries.push(m.entries[0].clone());
        assert!(SignedManifest::sign(m, &TEST_SEED).is_err());
        let mut m = demo_manifest();
        m.entries[0].sha256_hex = "xyz".into();
        assert!(SignedManifest::sign(m, &TEST_SEED).is_err());
        // App ids / relative URLs must not be path-traversal vectors.
        for bad_id in ["../evil", "a/b", ".hidden", "a..b", "a b"] {
            let mut m = demo_manifest();
            m.entries[0].app_id = bad_id.into();
            assert!(SignedManifest::sign(m, &TEST_SEED).is_err(), "{bad_id}");
        }
        for bad_url in [
            "../evil.zip",
            "a/../../evil.zip",
            "C:\\evil.zip",
            "//evil/x",
        ] {
            let mut m = demo_manifest();
            m.entries[0].url = bad_url.into();
            assert!(SignedManifest::sign(m, &TEST_SEED).is_err(), "{bad_url}");
        }
        let mut m = demo_manifest();
        m.generated_at = "yesterday".into();
        assert!(SignedManifest::sign(m, &TEST_SEED).is_err());
    }

    #[test]
    fn artifact_verification_checks_size_and_hash() {
        let m = demo_manifest();
        let entry = &m.entries[0];
        assert!(verify_artifact(b"fake-crabbyfiles-artifact-bytes", entry));
        assert!(!verify_artifact(b"fake-crabbyfiles-artifact-bytez", entry));
        assert!(!verify_artifact(b"short", entry));
    }

    #[test]
    fn update_check_offers_only_strictly_newer() {
        let m = demo_manifest();
        let installed = vec![
            ("com.crabbyfiles.files".to_string(), v("0.1.3")),
            ("com.crabbyfiles.terminal".to_string(), v("0.1.3")), // same
            ("com.crabbyfiles.shell".to_string(), v("0.1.3")),    // not in manifest
        ];
        let offers = check_updates(&installed, &m);
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].app_id, "com.crabbyfiles.files");
        assert_eq!(offers[0].available, v("0.1.4"));
        // Downgrade in manifest is never offered.
        let installed = vec![("com.crabbyfiles.files".to_string(), v("0.2.0"))];
        assert!(check_updates(&installed, &m).is_empty());
    }

    #[test]
    fn check_updates_matches_naive_reference_and_scales() {
        // Naive reference: the pre-index algorithm verbatim in
        // shape (seen-Vec probes, offers scan, linear
        // `Manifest::entry`), so equivalence is pinned against
        // the old semantics, not the new code's own logic.
        fn naive(installed: &[(String, Version)], manifest: &Manifest) -> Vec<UpdateOffer> {
            let mut offers = Vec::new();
            let mut seen: Vec<(String, Version, bool)> = Vec::new();
            for (app_id, version) in installed {
                let key = app_id.to_ascii_lowercase();
                if let Some((_, first, ambiguous)) = seen.iter_mut().find(|(k, _, _)| *k == key) {
                    if first != version {
                        *ambiguous = true;
                    }
                    continue;
                }
                seen.push((key, version.clone(), false));
            }
            for (app_id, version) in installed {
                let key = app_id.to_ascii_lowercase();
                let Some((_, first, ambiguous)) = seen.iter().find(|(k, _, _)| *k == key) else {
                    continue;
                };
                if *ambiguous || first != version {
                    continue;
                }
                if offers
                    .iter()
                    .any(|o: &UpdateOffer| o.app_id.eq_ignore_ascii_case(app_id))
                {
                    continue;
                }
                if let Some(entry) = manifest.entry(app_id) {
                    if entry.version > *version && !entry.offered_revoked() {
                        offers.push(UpdateOffer {
                            app_id: app_id.clone(),
                            installed: version.clone(),
                            available: entry.version.clone(),
                            size_bytes: entry.size_bytes,
                            release_notes: entry.release_notes.clone(),
                            delta_size_bytes: entry
                                .deltas
                                .iter()
                                .filter(|d| &d.from_version == version)
                                .map(|d| d.size_bytes)
                                .filter(|n| delta::is_worthwhile(*n, entry.size_bytes))
                                .min(),
                            security_floor: entry.security_floor.clone(),
                            installed_revocation: entry
                                .revocation(version)
                                .map(|r| r.reason.clone()),
                        });
                    }
                }
            }
            offers.sort_by(|a, b| a.app_id.cmp(&b.app_id));
            offers
        }
        fn entry(app_id: &str, version: &str) -> ManifestEntry {
            ManifestEntry {
                app_id: app_id.into(),
                version: v(version),
                size_bytes: 100_000,
                sha256_hex: "a".repeat(64),
                url: "artifacts/x.zip".into(),
                release_notes: format!("notes for {app_id}"),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }
        }
        let mut m = demo_manifest();
        m.entries = vec![
            entry("com.example.Alpha", "2.0.0"),
            entry("com.example.beta", "1.0.0"),
            entry("COM.EXAMPLE.BETA", "3.0.0"), // ambiguous manifest pair
            entry("com.example.gamma", "1.5.0"),
            entry("com.example.delta", "0.9.0"),
        ];
        m.entries[0].deltas.push(DeltaEntry {
            from_version: v("1.0.0"),
            from_sha256_hex: "c".repeat(64),
            size_bytes: 4_096,
            sha256_hex: "d".repeat(64),
            url: "artifacts/alpha.crabdlt".into(),
        });
        m.entries[0].revoked.push(RevokedVersion {
            version: v("1.0.0"),
            reason: "yanked".into(),
        });
        m.entries[3].revoked.push(RevokedVersion {
            version: v("1.5.0"),
            reason: "offer yanked".into(),
        });
        let cases: Vec<Vec<(String, Version)>> = vec![
            vec![],
            // Case-variant duplicates, agreeing: one offer,
            // first spelling wins.
            vec![
                ("COM.EXAMPLE.ALPHA".into(), v("1.0.0")),
                ("com.example.alpha".into(), v("1.0")),
                ("com.example.Alpha".into(), v("1.0.0")),
            ],
            // Disagreeing duplicates (incl. semantic-equal
            // spelling first): ambiguous, no offer.
            vec![
                ("com.example.alpha".into(), v("1.0")),
                ("COM.EXAMPLE.ALPHA".into(), v("1.0.1")),
            ],
            vec![
                ("com.example.alpha".into(), v("1.0.1")),
                ("com.example.alpha".into(), v("1.0.1")),
                ("com.example.alpha".into(), v("1.0.0")),
            ],
            // Ambiguous manifest entry, yanked offer,
            // downgrade, unknown app, and a plain offer
            // interleaved out of sorted order.
            vec![
                ("com.example.beta".into(), v("0.1.0")),
                ("com.example.gamma".into(), v("1.0.0")),
                ("com.example.delta".into(), v("1.0.0")),
                ("com.example.unknown".into(), v("1.0.0")),
                ("com.example.alpha".into(), v("1.0.0")),
            ],
            // Non-ASCII ids fold ASCII-only, never Unicode.
            vec![
                ("com.example.\u{130}stanbul".into(), v("1.0.0")),
                ("com.example.alpha".into(), v("2.0.0")),
            ],
        ];
        for installed in &cases {
            assert_eq!(
                check_updates(installed, &m),
                naive(installed, &m),
                "{installed:?}"
            );
        }
        // Large N: 20,000 installed rows (half case-variant
        // duplicates, a slice ambiguous) against 5,000
        // manifest entries. The old shape probed ~10^8 rows
        // here; the indexed one returns promptly. Exact
        // expected shape is asserted, not just completion.
        let mut big = demo_manifest();
        big.entries = (0..5_000)
            .map(|i| entry(&format!("com.example.app{i:05}"), "2.0.0"))
            .collect();
        let mut installed: Vec<(String, Version)> = Vec::new();
        for i in 0..10_000 {
            installed.push((format!("com.example.app{:05}", i % 5_000), v("1.0.0")));
            installed.push((format!("COM.EXAMPLE.APP{:05}", i % 5_000), v("1.0.0")));
        }
        // Make app00042 ambiguous and app00043 already current.
        installed.push(("com.example.app00042".into(), v("1.0.1")));
        installed.retain(|(id, _)| !id.eq_ignore_ascii_case("com.example.app00043"));
        installed.push(("com.example.app00043".into(), v("2.0.0")));
        let offers = check_updates(&installed, &big);
        assert_eq!(offers.len(), 5_000 - 2);
        assert!(offers.iter().all(|o| o.available == v("2.0.0")));
        assert!(!offers
            .iter()
            .any(|o| o.app_id.eq_ignore_ascii_case("com.example.app00042")));
        assert!(!offers
            .iter()
            .any(|o| o.app_id.eq_ignore_ascii_case("com.example.app00043")));
        assert!(offers.windows(2).all(|w| w[0].app_id < w[1].app_id));
        // First spelling wins at scale too.
        assert_eq!(offers[0].app_id, "com.example.app00000");
    }

    fn scan_app(id: &str, name: &str, description: &str, category: Category) -> AppEntry {
        AppEntry {
            id: id.into(),
            name: name.into(),
            tagline: "tag".into(),
            description: description.into(),
            category,
            version: Some(v("1.0.0")),
            size_bytes: None,
            publisher: "Pub".into(),
            license: "MIT".into(),
            availability: Availability::Preview,
            platforms: vec![],
            release_notes: Vec::new(),
        }
    }

    fn scan_manifest_entry(app_id: &str, version: &str) -> ManifestEntry {
        ManifestEntry {
            app_id: app_id.into(),
            version: v(version),
            size_bytes: 100,
            sha256_hex: "a".repeat(64),
            url: "artifacts/x.zip".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    #[test]
    fn catalog_search_matches_naive_reference_and_scales() {
        // Naive reference: the pre-buffer algorithm
        // verbatim in shape (fresh format + whole-string
        // lowercase per app, no token dedup).
        fn naive<'a>(
            catalog: &'a Catalog,
            query: &str,
            category: Option<Category>,
        ) -> Vec<&'a str> {
            let tokens: Vec<String> = query
                .split_whitespace()
                .take(16)
                .map(|t| t.to_lowercase())
                .collect();
            catalog
                .apps
                .iter()
                .filter(|a| category.is_none_or(|c| a.category == c))
                .filter(|a| {
                    if tokens.is_empty() {
                        return true;
                    }
                    let haystack = format!(
                        "{} {} {} {} {} {}",
                        a.name,
                        a.tagline,
                        a.description,
                        a.category.label(),
                        a.publisher,
                        a.id
                    )
                    .to_lowercase();
                    tokens.iter().all(|t| haystack.contains(t))
                })
                .map(|a| a.id.as_str())
                .collect()
        }
        let catalog = Catalog {
            apps: vec![
                scan_app(
                    "com.example.alpha",
                    "Alpha Tools",
                    "w0 w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15",
                    Category::System,
                ),
                // Final-sigma and dotted-capital-I folding
                // must keep whole-string semantics.
                scan_app(
                    "com.example.greek",
                    "\u{39f}\u{394}\u{39f}\u{3a3}",
                    "\u{130}STANBUL guide",
                    Category::Files,
                ),
                scan_app(
                    "com.example.beta",
                    "Beta",
                    "alpha beta gamma",
                    Category::System,
                ),
            ],
            source_label: "test".into(),
        };
        let queries = [
            "",
            "alpha",
            "ALPHA alpha Alpha",
            "alpha beta",
            "alpha missing",
            // 16 tokens match; the 17th is past the cap.
            "w0 w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15 missing",
            // Duplicates consume cap slots before dedup:
            // 16 alphas, then a 17th token that is ignored.
            "alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha missing",
            // ...but a missing 16th token still refuses.
            "alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha alpha missing",
            "\u{3bf}\u{3b4}\u{3bf}\u{3c2}",
            "\u{3bf}\u{3b4}\u{3bf}\u{3c3}",
            "\u{130}stanbul",
            "i\u{307}stanbul",
            "system pub",
            "com.example.beta",
        ];
        for query in queries {
            for category in [None, Some(Category::System), Some(Category::Files)] {
                let got: Vec<&str> = catalog
                    .search(query, category)
                    .iter()
                    .map(|a| a.id.as_str())
                    .collect();
                assert_eq!(
                    got,
                    naive(&catalog, query, category),
                    "{query:?} {category:?}"
                );
            }
        }
        // Large N: 20,000 apps, a repeated-token query.
        let big = Catalog {
            apps: (0..20_000)
                .map(|i| {
                    scan_app(
                        &format!("com.example.app{i:05}"),
                        "App",
                        if i % 1_000 == 0 {
                            "common special"
                        } else {
                            "common plain"
                        },
                        Category::Suite,
                    )
                })
                .collect(),
            source_label: "test".into(),
        };
        assert_eq!(big.search("common common special", None).len(), 20);
        assert_eq!(big.search("common", None).len(), 20_000);
        assert!(big.search("common missing", None).is_empty());
    }

    #[test]
    fn revoked_installed_matches_naive_reference_and_scales() {
        fn naive(installed: &[(String, Version)], manifest: &Manifest) -> Vec<RevokedInstalled> {
            let mut out = Vec::new();
            for (app_id, version) in installed {
                if let Some(entry) = manifest.entry(app_id) {
                    if let Some(r) = entry.revocation(version) {
                        out.push(RevokedInstalled {
                            app_id: app_id.clone(),
                            installed: version.clone(),
                            reason: r.reason.clone(),
                            replacement: (entry.version > *version && !entry.offered_revoked())
                                .then(|| entry.version.clone()),
                        });
                    }
                }
            }
            out.sort_by(|a, b| a.app_id.cmp(&b.app_id));
            out
        }
        let mut m = demo_manifest();
        let mut alpha = scan_manifest_entry("com.example.Alpha", "2.0.0");
        alpha.revoked = vec![
            RevokedVersion {
                version: v("1.0.0"),
                reason: "alpha one".into(),
            },
            RevokedVersion {
                version: v("1.1.0"),
                reason: "alpha two".into(),
            },
        ];
        let mut yanked_offer = scan_manifest_entry("com.example.gamma", "1.5.0");
        yanked_offer.revoked = vec![
            RevokedVersion {
                version: v("1.0.0"),
                reason: "gamma old".into(),
            },
            RevokedVersion {
                version: v("1.5.0"),
                reason: "gamma offer".into(),
            },
        ];
        m.entries = vec![
            alpha,
            scan_manifest_entry("com.example.beta", "1.0.0"),
            scan_manifest_entry("COM.EXAMPLE.BETA", "3.0.0"),
            yanked_offer,
        ];
        // Ambiguous manifest pair: even a revoked-looking
        // install finds no entry.
        m.entries[1].revoked.push(RevokedVersion {
            version: v("0.9.0"),
            reason: "beta yank".into(),
        });
        let cases: Vec<Vec<(String, Version)>> = vec![
            vec![],
            vec![
                ("com.example.alpha".into(), v("1.0.0")),
                ("COM.EXAMPLE.ALPHA".into(), v("1.1.0")),
                // Exact duplicate row: named again, stable
                // order among equal ids.
                ("com.example.alpha".into(), v("1.1.0")),
                ("com.example.alpha".into(), v("1.0.0")),
                ("com.example.beta".into(), v("0.9.0")),
                ("com.example.gamma".into(), v("1.0.0")),
                ("com.example.gamma".into(), v("1.5.0")),
                ("com.example.unknown".into(), v("1.0.0")),
                ("com.example.alpha".into(), v("1.2.0")),
            ],
        ];
        for installed in &cases {
            assert_eq!(revoked_installed(installed, &m), naive(installed, &m));
        }
        let named = revoked_installed(&cases[1], &m);
        assert_eq!(named.len(), 6);
        assert!(named
            .iter()
            .filter(|n| n.app_id == "com.example.alpha")
            .map(|n| n.reason.as_str())
            .eq(["alpha one", "alpha two", "alpha one"]));
        // Large N: 20,000 installed rows against 5,000
        // manifest entries, every row yanked.
        let mut big = demo_manifest();
        big.entries = (0..5_000)
            .map(|i| {
                let mut e = scan_manifest_entry(&format!("com.example.app{i:05}"), "2.0.0");
                e.revoked.push(RevokedVersion {
                    version: v("1.0.0"),
                    reason: "yanked".into(),
                });
                e
            })
            .collect();
        let installed: Vec<(String, Version)> = (0..20_000)
            .map(|i| (format!("COM.EXAMPLE.APP{:05}", i % 5_000), v("1.0.0")))
            .collect();
        let named = revoked_installed(&installed, &big);
        assert_eq!(named.len(), 20_000);
        assert!(named.iter().all(|n| n.replacement == Some(v("2.0.0"))));
        assert!(named.windows(2).all(|w| w[0].app_id <= w[1].app_id));
    }

    #[test]
    fn merge_remote_catalog_indexed_semantics_and_scales() {
        let mut planned = scan_app("com.example.planned", "Planned", "later", Category::Suite);
        planned.version = None;
        planned.availability = Availability::Planned;
        let base = Catalog {
            apps: vec![
                scan_app("com.example.alpha", "Alpha", "a", Category::System),
                scan_app("com.example.dup", "Dup One", "d", Category::System),
                scan_app("COM.EXAMPLE.DUP", "Dup Two", "d", Category::System),
                planned,
            ],
            source_label: "base".into(),
        };
        let mut m = demo_manifest();
        let note = |e: &mut ManifestEntry, text: &str| e.release_notes = text.into();
        let mut entries = Vec::new();
        // Case-variant merge into the unique alpha.
        let mut e = scan_manifest_entry("COM.EXAMPLE.ALPHA", "2.0.0");
        e.size_bytes = 200;
        note(&mut e, "alpha two");
        entries.push(e);
        // Same version again: size follows the later
        // entry, the first note for the version is kept.
        let mut e = scan_manifest_entry("com.example.alpha", "2.0.0");
        e.size_bytes = 201;
        note(&mut e, "alpha two rewritten");
        entries.push(e);
        // Older: no downgrade, no note.
        let mut e = scan_manifest_entry("com.example.alpha", "1.5.0");
        note(&mut e, "alpha old");
        entries.push(e);
        // Ambiguous base pair merges into neither and
        // pushes no third row.
        entries.push(scan_manifest_entry("com.example.dup", "9.0.0"));
        // Planned app becomes available.
        entries.push(scan_manifest_entry("com.example.planned", "0.5.0"));
        // New app pushed, then a case-variant second entry
        // merges into the pushed row instead of duplicating.
        let mut e = scan_manifest_entry("com.example.new-tool", "1.0.0");
        note(&mut e, "new one");
        entries.push(e);
        let mut e = scan_manifest_entry("COM.EXAMPLE.NEW-TOOL", "1.1.0");
        e.size_bytes = 300;
        note(&mut e, "new two");
        entries.push(e);
        // Yanked offer: never pushed, never merged.
        let mut e = scan_manifest_entry("com.example.yanked", "1.0.0");
        e.revoked.push(RevokedVersion {
            version: v("1.0.0"),
            reason: "bad".into(),
        });
        entries.push(e);
        let mut e = scan_manifest_entry("com.example.alpha", "3.0.0");
        e.revoked.push(RevokedVersion {
            version: v("3.0.0"),
            reason: "bad".into(),
        });
        entries.push(e);
        m.entries = entries;
        let merged = merge_remote_catalog(&base, &m, "Remote");
        assert_eq!(merged.apps.len(), 5);
        let alpha = merged.get("com.example.alpha").unwrap();
        assert_eq!(alpha.version, Some(v("2.0.0")));
        assert_eq!(alpha.size_bytes, Some(201));
        assert_eq!(alpha.availability, Availability::Available);
        assert_eq!(alpha.release_notes.len(), 1);
        assert_eq!(alpha.release_notes[0].highlights, ["alpha two"]);
        for id in ["com.example.dup", "COM.EXAMPLE.DUP"] {
            let dup = merged.apps.iter().find(|a| a.id == id).unwrap();
            assert_eq!(dup.version, Some(v("1.0.0")), "{id}");
        }
        let planned = merged.get("com.example.planned").unwrap();
        assert_eq!(planned.version, Some(v("0.5.0")));
        assert_eq!(planned.availability, Availability::Available);
        let new_tool = merged.get("com.example.new-tool").unwrap();
        assert_eq!(new_tool.version, Some(v("1.1.0")));
        assert_eq!(new_tool.size_bytes, Some(300));
        assert_eq!(
            new_tool
                .release_notes
                .iter()
                .map(|n| n.highlights[0].as_str())
                .collect::<Vec<_>>(),
            ["new two", "new one"]
        );
        assert!(merged.get("com.example.yanked").is_none());
        // Large N: 5,000 base apps, 15,000 manifest
        // entries (5,000 merges, 5,000 pushes, 5,000
        // repeat merges whose notes dedup).
        let base = Catalog {
            apps: (0..5_000)
                .map(|i| {
                    scan_app(
                        &format!("com.example.app{i:05}"),
                        "App",
                        "d",
                        Category::Suite,
                    )
                })
                .collect(),
            source_label: "base".into(),
        };
        let mut m = demo_manifest();
        m.entries = (0..5_000)
            .map(|i| {
                let mut e = scan_manifest_entry(&format!("com.example.app{i:05}"), "2.0.0");
                e.release_notes = "two".into();
                e
            })
            .chain(
                (0..5_000)
                    .map(|i| scan_manifest_entry(&format!("com.example.extra{i:05}"), "1.0.0")),
            )
            .chain((0..5_000).map(|i| {
                let mut e = scan_manifest_entry(&format!("COM.EXAMPLE.APP{i:05}"), "2.0.0");
                e.release_notes = "two again".into();
                e
            }))
            .collect();
        let merged = merge_remote_catalog(&base, &m, "Remote");
        assert_eq!(merged.apps.len(), 10_000);
        assert!(merged.apps[..5_000]
            .iter()
            .all(|a| a.version == Some(v("2.0.0")) && a.release_notes.len() == 1));
        assert!(merged.apps[5_000..]
            .iter()
            .all(|a| a.version == Some(v("1.0.0"))));
    }

    #[test]
    fn merge_remote_catalog_note_order_latest_first_over_existing() {
        // Pinning for the deferred note prepend: several
        // versions merging into one app land latest-first
        // ahead of the notes it already carried, a repeated
        // version keeps its first note, and a pushed app
        // merged again orders the same way.
        let mut alpha = scan_app("com.example.alpha", "Alpha", "a", Category::System);
        alpha.release_notes = vec![ReleaseNote {
            version: "1.0.0".into(),
            date: "2026-01-01".into(),
            highlights: vec!["alpha one".into()],
        }];
        let base = Catalog {
            apps: vec![alpha],
            source_label: "base".into(),
        };
        let mut m = demo_manifest();
        let entry = |id: &str, version: &str, note: &str| {
            let mut e = scan_manifest_entry(id, version);
            e.release_notes = note.into();
            e
        };
        m.entries = vec![
            entry("com.example.alpha", "2.0.0", "alpha two"),
            entry("com.example.new", "1.0.0", "new one"),
            entry("com.example.alpha", "3.0.0", "alpha three"),
            entry("com.example.alpha", "3.0.0", "alpha three rewritten"),
            entry("com.example.new", "2.0.0", "new two"),
            entry("com.example.new", "3.0.0", "new three"),
        ];
        let merged = merge_remote_catalog(&base, &m, "Remote");
        let notes = |id: &str| {
            merged
                .get(id)
                .unwrap()
                .release_notes
                .iter()
                .map(|n| n.highlights[0].as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            notes("com.example.alpha"),
            ["alpha three", "alpha two", "alpha one"]
        );
        assert_eq!(
            notes("com.example.new"),
            ["new three", "new two", "new one"]
        );
    }

    #[test]
    fn local_manifest_file_roundtrip_and_tamper() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        let dir = std::env::temp_dir().join(format!("crabby-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manifest.txt");
        std::fs::write(&path, signed.to_text()).unwrap();
        let loaded = load_signed_manifest_file(&path, &pubkey).unwrap();
        assert_eq!(loaded, demo_manifest());
        // Tamper on disk -> refused.
        std::fs::write(&path, signed.to_text().replace("0.1.4", "0.1.5")).unwrap();
        assert_eq!(
            load_signed_manifest_file(&path, &pubkey),
            Err(ManifestError::BadSignature)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn png_encoder_emits_valid_header() {
        let png = encode_png_argb(&[0xff11_2233; 4], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IHDR"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn freshness_and_png_survive_extreme_inputs() {
        let mut m = demo_manifest();
        m.expires_at = Some("2027-01-15T00:00:00Z".into());
        // Clock at i64 extremes: no overflow panic/wrap into
        // the opposite verdict.
        assert!(matches!(
            assess_manifest_freshness(&m, i64::MAX, None, 86_400),
            ManifestFreshness::Expired { .. }
        ));
        assert!(matches!(
            assess_manifest_freshness(&m, i64::MIN, None, 86_400),
            ManifestFreshness::FromFuture { .. }
        ));
        let no_expiry = demo_manifest();
        assert!(matches!(
            assess_manifest_freshness(&no_expiry, i64::MAX, None, 86_400),
            ManifestFreshness::Stale { .. }
        ));
        assert!(matches!(
            assess_manifest_freshness(&no_expiry, i64::MIN, None, i64::MAX),
            ManifestFreshness::FromFuture { .. }
        ));
        // PNG dims: zero, over the 64 Mpx cap, and overflow
        // shapes refuse empty instead of allocating/panicking.
        assert!(encode_png_argb(&[], 0, 0).is_empty());
        assert!(encode_png_argb(&[0; 4], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0; 4], 8192, 8193).is_empty());
        assert!(!encode_png_argb(&[0xff11_2233; 4], 2, 2).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn signed_manifest_file_refuses_fifo_and_symlink_without_echoing_lines() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        let dir =
            std::env::temp_dir().join(format!("crabby-store-manifest-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("manifest.txt");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        // Completing at all is the no-hang proof.
        assert!(load_signed_manifest_file(&fifo, &pubkey).is_err());
        // Symlink to a genuine signed manifest is still refused.
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        let real = dir.join("real.txt");
        std::fs::write(&real, signed.to_text()).unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(load_signed_manifest_file(&link, &pubkey).is_err());
        // Parse errors name the problem, never echo the line.
        let secret = "planted-secret-line-content";
        let bad = format!("{}\n{secret}\n", signed.to_text().trim_end());
        // (content after signature / unknown line either way)
        let err = SignedManifest::parse(&bad).unwrap_err();
        assert!(!format!("{err:?}").contains(secret), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_descriptor_roundtrips_and_tamper_breaks_signature() {
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        let mut m = demo_manifest();
        m.entries[0].size_bytes = 100_000;
        m.entries[0].deltas.push(DeltaEntry {
            from_version: v("0.1.3"),
            from_sha256_hex: "c".repeat(64),
            size_bytes: 4_096,
            sha256_hex: "d".repeat(64),
            url: "artifacts/crabbyfiles-0.1.3-to-0.1.4.crabdlt".into(),
        });
        let signed = SignedManifest::sign(m.clone(), &TEST_SEED).unwrap();
        let parsed = SignedManifest::parse(&signed.to_text()).unwrap();
        assert_eq!(parsed.manifest, m);
        parsed.verify(&pubkey).unwrap();
        // Rewriting the delta URL after signing breaks verification.
        let tampered = signed.to_text().replace("0.1.3-to-0.1.4", "evil");
        let parsed = SignedManifest::parse(&tampered).unwrap();
        assert_eq!(parsed.verify(&pubkey), Err(ManifestError::BadSignature));
        // Delta validation: not-smaller, same-version, http, dup.
        for mutate in [
            |m: &mut Manifest| m.entries[0].deltas[0].size_bytes = 100_000,
            |m: &mut Manifest| m.entries[0].deltas[0].from_version = v("0.1.4"),
            |m: &mut Manifest| m.entries[0].deltas[0].url = "http://example.invalid/d".into(),
            |m: &mut Manifest| {
                let d = m.entries[0].deltas[0].clone();
                m.entries[0].deltas.push(d);
            },
        ] {
            let mut bad = m.clone();
            mutate(&mut bad);
            assert!(SignedManifest::sign(bad, &TEST_SEED).is_err());
        }
        // Offer surfaces the delta size; download size follows it.
        let installed = vec![("com.crabbyfiles.files".to_string(), v("0.1.3"))];
        let offers = check_updates(&installed, &m);
        assert_eq!(offers[0].delta_size_bytes, Some(4_096));
        assert_eq!(offers[0].download_size_bytes(), 4_096);
        assert_eq!(offers[0].savings_bytes(), 100_000 - 4_096);
        // delta_for demands the exact installed hash.
        let entry = &m.entries[0];
        assert!(entry.delta_for(&v("0.1.3"), &"c".repeat(64)).is_some());
        assert!(entry.delta_for(&v("0.1.3"), &"e".repeat(64)).is_none());
        assert!(entry.delta_for(&v("0.1.2"), &"c".repeat(64)).is_none());
    }

    #[test]
    fn remote_catalog_merge_updates_known_and_labels_unknown() {
        let mut m = demo_manifest();
        m.entries.push(ManifestEntry {
            app_id: "com.crabbyfiles.new-tool".into(),
            version: v("1.0.0"),
            size_bytes: 777,
            sha256_hex: "f".repeat(64),
            url: "artifacts/new-tool.zip".into(),
            release_notes: "First signed release".into(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        });
        // Planned local app listed in a signed manifest.
        m.entries.push(ManifestEntry {
            app_id: "com.crabbyfiles.text-editor".into(),
            version: v("0.2.0"),
            size_bytes: 555,
            sha256_hex: "a".repeat(64),
            url: "artifacts/editor.zip".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        });
        let merged = merge_remote_catalog(&builtin_catalog(), &m, "Remote store manifest");
        let files = merged.get("com.crabbyfiles.files").unwrap();
        assert_eq!(files.version, Some(v("0.1.4")));
        assert_eq!(files.size_bytes, Some(31));
        assert_eq!(
            files.release_notes[0].highlights,
            vec!["Bug fixes".to_string()]
        );
        let editor = merged.get("com.crabbyfiles.text-editor").unwrap();
        assert_eq!(editor.availability, Availability::Available);
        let unknown = merged.get("com.crabbyfiles.new-tool").unwrap();
        assert_eq!(unknown.name, "New Tool");
        assert_eq!(unknown.publisher, "Not stated in manifest");
        assert_eq!(unknown.license, "Not stated in manifest");
        assert!(merged.source_label.contains("Ed25519 verified"));
        // An older manifest never downgrades the local catalog.
        let mut old = demo_manifest();
        old.entries[0].version = v("0.1.0");
        let merged = merge_remote_catalog(&builtin_catalog(), &old, "Remote");
        assert_eq!(
            merged.get("com.crabbyfiles.files").unwrap().version,
            Some(v("0.1.3"))
        );
    }

    #[test]
    fn manifest_freshness_rollback_future_and_stale() {
        assert_eq!(generated_at_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            generated_at_epoch("2026-12-15T00:00:00Z"),
            Some(1_797_292_800)
        );
        assert_eq!(generated_at_epoch("not-a-date"), None);
        let m = demo_manifest(); // generated 2026-12-15
        let gen = generated_at_epoch(&m.generated_at).unwrap();
        assert!(matches!(
            assess_manifest_freshness(&m, gen + 60, None, 86_400),
            ManifestFreshness::Fresh { .. }
        ));
        let stale = assess_manifest_freshness(&m, gen + 40 * 86_400, None, 30 * 86_400);
        assert!(matches!(stale, ManifestFreshness::Stale { .. }) && stale.acceptable());
        let future = assess_manifest_freshness(&m, gen - 86_400, None, 86_400);
        assert!(matches!(future, ManifestFreshness::FromFuture { .. }) && !future.acceptable());
        // Replay of an older signed manifest: signature is fine,
        // freshness is not.
        let rollback = assess_manifest_freshness(&m, gen + 60, Some(gen + 3600), 86_400);
        assert!(matches!(rollback, ManifestFreshness::Rollback { .. }) && !rollback.acceptable());
        // Fingerprint is stable and grouped for read-back.
        let fp = key_fingerprint(&[1u8; 32]);
        assert_eq!(fp.len(), 64 + 15);
        assert_eq!(fp, key_fingerprint(&[1u8; 32]));
        assert_ne!(fp, key_fingerprint(&[2u8; 32]));
    }

    #[test]
    fn signed_manifest_expiry_gates_freshness() {
        let mut m = demo_manifest(); // generated 2026-12-15
        m.expires_at = Some("2027-01-15T00:00:00Z".into());
        let gen = generated_at_epoch(&m.generated_at).unwrap();
        let expires = generated_at_epoch("2027-01-15T00:00:00Z").unwrap();
        // Before expiry: fresh even though older than a tight
        // max-age would call stale is still stale, not expired.
        assert!(matches!(
            assess_manifest_freshness(&m, expires - 1, None, i64::MAX / 2),
            ManifestFreshness::Fresh { .. }
        ));
        // At and after the expiry instant: refused outright,
        // even with an unbounded max-age (the agent gate).
        for now in [expires, expires + 86_400] {
            let verdict = assess_manifest_freshness(&m, now, None, i64::MAX / 2);
            assert!(
                matches!(verdict, ManifestFreshness::Expired { .. }) && !verdict.acceptable(),
                "{verdict:?}"
            );
            assert!(verdict.label().contains("expired"));
        }
        // No expiry line: same age is merely stale/acceptable.
        let mut no_expiry = m.clone();
        no_expiry.expires_at = None;
        assert!(assess_manifest_freshness(&no_expiry, expires + 86_400, None, 86_400).acceptable());
        // Canonical bytes carry the line only when set, and
        // stripping/extending it after signing breaks verify.
        let signed = SignedManifest::sign(m.clone(), &TEST_SEED).unwrap();
        let text = signed.to_text();
        assert!(
            text.contains("expires-at: 2027-01-15T00:00:00Z\n"),
            "{text}"
        );
        let parsed = SignedManifest::parse(&text).unwrap();
        assert_eq!(
            parsed.manifest.expires_at.as_deref(),
            Some("2027-01-15T00:00:00Z")
        );
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        parsed.verify(&pubkey).unwrap();
        for tampered in [
            text.replace("expires-at: 2027-01-15T00:00:00Z\n", ""),
            text.replace("2027-01-15", "2027-06-15"),
        ] {
            let parsed = SignedManifest::parse(&tampered).unwrap();
            assert!(
                parsed.verify(&pubkey).is_err(),
                "tampered expiry must not verify"
            );
        }
        // Absent line = byte-identical to pre-expiry canonical.
        assert!(!String::from_utf8(no_expiry.canonical_bytes())
            .unwrap()
            .contains("expires-at"));
        // Validation: expiry must be well-formed, after
        // generated-at, and within the validity cap.
        for bad in [
            "2026-12-15T00:00:00Z", // equal to generated-at
            "2026-12-14T00:00:00Z", // before
            "2028-12-15T00:00:00Z", // beyond the 366-day cap
            "2027/01/15T00:00:00Z", // wrong separators
            "soon",
        ] {
            let mut bad_m = m.clone();
            bad_m.expires_at = Some(bad.into());
            assert!(bad_m.validate().is_err(), "{bad}");
            assert!(SignedManifest::sign(bad_m, &TEST_SEED).is_err(), "{bad}");
        }
        // Duplicate expires-at line is refused on parse.
        let dup = text.replace(
            "expires-at: 2027-01-15T00:00:00Z\n",
            "expires-at: 2027-01-15T00:00:00Z\nexpires-at: 2027-01-15T00:00:00Z\n",
        );
        assert!(SignedManifest::parse(&dup).is_err());
        let _ = gen;
    }

    #[test]
    fn leap2_manifest_aggregate_url_and_reserved_id_caps() {
        let mut m = demo_manifest();
        assert!(m.validate().is_ok());
        // Aggregate: many max-size entries exceed the total cap
        // even though each entry alone is legal.
        m.entries = (0..100)
            .map(|i| ManifestEntry {
                app_id: format!("com.example.app{i}"),
                version: v("1.0.0"),
                size_bytes: MAX_ARTIFACT_BYTES,
                sha256_hex: "a".repeat(64),
                url: "https://example.invalid/a.zip".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            })
            .collect();
        assert!(m.validate().is_err());
        let mut m = demo_manifest();
        m.entries[0].url = format!("https://example.invalid/{}", "a".repeat(3_000));
        assert!(m.validate().is_err());
        let mut m = demo_manifest();
        m.entries[0].app_id = "con".into();
        assert!(m.validate().is_err());
        m.entries[0].app_id = "console".into();
        assert!(m.validate().is_ok());
    }

    #[test]
    fn malformed_hex_and_manifest_grammar_refuse_without_panic() {
        // Multi-byte UTF-8 at an odd byte offset used to panic
        // hex_decode on a char boundary (reachable from a
        // crafted signature line and --pubkey value).
        assert_eq!(hex_decode("a\u{e9}a"), None);
        assert_eq!(hex_decode("\u{e9}\u{e9}"), None);
        assert_eq!(hex_decode("0g"), None);
        assert_eq!(hex_decode("0aFF"), Some(vec![0x0a, 0xff]));
        let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED).unwrap();
        let text = signed.to_text();
        assert!(SignedManifest::parse(&text).is_ok());
        // CRLF, blank lines and a missing final newline are
        // not writer grammar, even though the canonical bytes
        // (and signature) would recompute identically.
        assert!(SignedManifest::parse(&text.replace('\n', "\r\n")).is_err());
        assert!(SignedManifest::parse(&text.replacen('\n', "\n\n", 1)).is_err());
        assert!(SignedManifest::parse(text.trim_end_matches('\n')).is_err());
        // Crafted non-ASCII signature refuses, never panics.
        let bad_sig = format!(
            "{}signature: a\u{e9}{}\n",
            &text[..text.find("signature: ").unwrap()],
            "a".repeat(125)
        );
        assert!(SignedManifest::parse(&bad_sig).is_err());
        // Entry cap refuses during the scan.
        let mut many = String::from(MANIFEST_HEADER);
        many.push_str("\nchannel: stable\ngenerated-at: 2026-12-15T00:00:00Z\n");
        for i in 0..1025 {
            many.push_str(&format!(
                "app: com.example.a{i}|1.0.0|1|{}|https://example.invalid/a.zip|\n",
                "a".repeat(64)
            ));
        }
        many.push_str(&format!("signature: {}\n", "b".repeat(128)));
        assert!(SignedManifest::parse(&many).is_err());
    }
}

#[cfg(test)]
mod store3_tests {
    use super::*;
    #[test]
    fn forged_version_raw_is_not_canonical() {
        let mut v = Version::parse("1.2.3").unwrap();
        assert!(v.is_canonical());
        v.raw = "1.2.3|forged\nentry: evil".into();
        assert!(!v.is_canonical());
        let mut w = Version::parse("1.2.3").unwrap();
        w.parts = [9, 9, 9];
        assert!(!w.is_canonical());
    }
}

#[cfg(test)]
mod chief1241_tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn manifest_entry(id: &str, version: &str) -> ManifestEntry {
        ManifestEntry {
            app_id: id.into(),
            version: v(version),
            size_bytes: 1_000,
            sha256_hex: "a".repeat(64),
            url: format!("https://example.invalid/{id}"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn manifest(entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries,
        }
    }

    #[test]
    fn chief1241_catalog_get_many_first_match_order_and_scale() {
        // Large catalog with a duplicate id: first match
        // wins, input order and duplicates are preserved,
        // exact case-sensitive identity (as `get`), and
        // the batch result equals per-id `get` exactly.
        let mut apps: Vec<AppEntry> = (0..2_000)
            .map(|i| {
                entry(
                    &format!("com.example.app{i:04}"),
                    &format!("App {i}"),
                    "",
                    "",
                    Category::Suite,
                    Some("1.0.0"),
                    Availability::Available,
                    Vec::new(),
                )
            })
            .collect();
        apps.push(entry(
            "com.example.app0007",
            "Duplicate Seven",
            "",
            "",
            Category::Suite,
            Some("2.0.0"),
            Availability::Available,
            Vec::new(),
        ));
        let catalog = Catalog {
            apps,
            source_label: "test".into(),
        };
        let mut ids: Vec<String> = (0..2_000)
            .rev()
            .map(|i| format!("com.example.app{i:04}"))
            .collect();
        ids.push("com.example.app0007".into());
        ids.push("COM.EXAMPLE.APP0007".into());
        ids.push("com.example.missing".into());
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let batch = catalog.get_many(&id_refs);
        let naive: Vec<Option<&AppEntry>> = id_refs.iter().map(|id| catalog.get(id)).collect();
        assert_eq!(batch.len(), naive.len());
        for (got, want) in batch.iter().zip(naive.iter()) {
            assert_eq!(got.map(|a| a.name.as_str()), want.map(|a| a.name.as_str()));
        }
        assert_eq!(batch[2_000].unwrap().name, "App 7");
        assert!(batch[2_001].is_none(), "case-sensitive, as get");
        assert!(batch[2_002].is_none());
        // Small-batch path agrees too.
        assert_eq!(
            catalog.get_many(&["com.example.app0007", "nope"])[0]
                .unwrap()
                .name,
            "App 7"
        );
    }

    #[test]
    fn chief1241_manifest_entries_for_ambiguity_order_and_scale() {
        // Case-variant duplicates are ambiguous (None),
        // unique ids match case-insensitively, input
        // order/duplicates preserved, batch equals
        // per-id `entry` exactly at scale.
        let mut entries: Vec<ManifestEntry> = (0..1_000)
            .map(|i| manifest_entry(&format!("com.example.app{i:04}"), "1.0.0"))
            .collect();
        entries.push(manifest_entry("COM.EXAMPLE.APP0007", "2.0.0"));
        let m = manifest(entries);
        let mut ids: Vec<String> = (0..1_000)
            .map(|i| format!("com.example.app{i:04}"))
            .collect();
        ids.push("Com.Example.App0008".into());
        ids.push("com.example.missing".into());
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let batch = m.entries_for(&id_refs);
        for (id, got) in id_refs.iter().zip(batch.iter()) {
            assert_eq!(
                got.map(|e| e.version.raw.as_str()),
                m.entry(id).map(|e| e.version.raw.as_str()),
                "{id}"
            );
        }
        assert!(batch[7].is_none(), "ambiguous case-variant duplicate");
        assert_eq!(batch[1_000].unwrap().app_id, "com.example.app0008");
        assert!(batch[1_001].is_none());
    }

    #[test]
    fn chief1241_revocation_and_delta_first_usable_match() {
        // Unsorted, hand-built duplicate lists: the
        // bounded linear scans keep first-match /
        // first-usable-match semantics a binary search
        // over an assumed-sorted list would break.
        let mut e = manifest_entry("com.example.app", "3.0.0");
        e.revoked = vec![
            RevokedVersion {
                version: v("2.0.0"),
                reason: "first".into(),
            },
            RevokedVersion {
                version: v("1.0.0"),
                reason: "older".into(),
            },
            RevokedVersion {
                version: v("2.0"),
                reason: "second".into(),
            },
        ];
        assert_eq!(e.revocation(&v("2.0.0")).unwrap().reason, "first");
        assert_eq!(e.revocation(&v("1.0.0")).unwrap().reason, "older");
        assert!(e.revocation(&v("3.0.0")).is_none());

        let delta = |from: &str, from_hash: &str, size: u64, url: &str| DeltaEntry {
            from_version: v(from),
            from_sha256_hex: from_hash.into(),
            size_bytes: size,
            sha256_hex: "b".repeat(64),
            url: url.into(),
        };
        e.deltas = vec![
            // Hash mismatch: skipped, not terminal.
            delta(
                "2.0.0",
                &"c".repeat(64),
                10,
                "https://example.invalid/wrong",
            ),
            // Not worthwhile (not smaller): skipped.
            delta(
                "2.0.0",
                &"d".repeat(64),
                1_000,
                "https://example.invalid/big",
            ),
            delta("2.0.0", &"d".repeat(64), 10, "https://example.invalid/good"),
            delta(
                "1.0.0",
                &"d".repeat(64),
                10,
                "https://example.invalid/older",
            ),
        ];
        let got = e.delta_for(&v("2.0.0"), &"D".repeat(64)).unwrap();
        assert_eq!(got.url, "https://example.invalid/good");
        assert!(e.delta_for(&v("2.0.0"), &"e".repeat(64)).is_none());
    }

    #[test]
    fn chief1241_validate_duplicate_sets_keep_error_order() {
        // Semantic-version duplicates (1.2 == 1.2.0) and
        // case-insensitive relation duplicates still
        // refuse with the same messages, at the cap.
        let mut e = manifest_entry("com.example.app", "3.0.0");
        e.revoked = (0..64)
            .map(|i| RevokedVersion {
                version: v(&format!("1.0.{i}")),
                reason: "yanked".into(),
            })
            .collect();
        assert!(manifest(vec![e.clone()]).validate().is_ok());
        e.revoked.push(RevokedVersion {
            version: v("1.0.0"),
            reason: "again".into(),
        });
        // Over the 64 cap refuses before duplicate naming.
        let err = manifest(vec![e.clone()]).validate().unwrap_err();
        assert!(err.to_string().contains("too many revoked"), "{err}");
        e.revoked.truncate(64);
        e.revoked[63].version = v("1.0");
        let err = manifest(vec![e.clone()]).validate().unwrap_err();
        assert!(
            err.to_string().contains("duplicate revoked version 1.0"),
            "{err}"
        );

        let mut e = manifest_entry("com.example.app", "3.0.0");
        e.depends_on = vec![
            deps::Dependency {
                app_id: "com.example.lib".into(),
                min_version: None,
            },
            deps::Dependency {
                app_id: "COM.EXAMPLE.LIB".into(),
                min_version: None,
            },
        ];
        let err = manifest(vec![e]).validate().unwrap_err();
        assert!(err.to_string().contains("duplicate dependency"), "{err}");

        // Depends+conflicts on one target names that
        // clash before any duplicate-conflict naming.
        let mut e = manifest_entry("com.example.app", "3.0.0");
        e.depends_on = vec![deps::Dependency {
            app_id: "com.example.lib".into(),
            min_version: None,
        }];
        e.conflicts_with = vec!["COM.EXAMPLE.LIB".into(), "com.example.lib".into()];
        let err = manifest(vec![e]).validate().unwrap_err();
        assert!(
            err.to_string()
                .contains("both depends on and conflicts with"),
            "{err}"
        );
    }
}
