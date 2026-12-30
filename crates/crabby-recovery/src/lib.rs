//! Crabby Recovery — model, honest detection, gated actions and the
//! semantic agent API. Pure Rust, zero external dependencies; the GUI
//! binary draws on the Crabby UI engine (foundation/platform/render/
//! text/ui path crates).
//!
//! Safety posture (P0/P1): this tool *reads* what it can verify and
//! *plans* what it cannot safely do. It never escalates privileges,
//! never runs Timeshift/snapper/btrfs commands (Windows/macOS
//! enumeration runs vssadmin/reagentc/tmutil read-only, by absolute
//! path, bounded), and every
//! destructive path (restore, reset, recovery-drive write) is
//! disabled by construction — the model says so, the GUI shows so,
//! and the agent API denies it and writes an audit entry. Creating a
//! restore point is gated (label + available provider + admin
//! acknowledgement + typed phrase for agents) and, even then, stops
//! at a reviewed plan: execution needs a privileged helper that does
//! not exist yet, so claiming otherwise would be dishonest.

use crabby_suite_ui::png::BitWriter;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub mod boot_mode;
pub mod i18n;
pub mod prefs;
pub mod snapshot_plan;
mod winmac;
pub use boot_mode::{
    boot_status_from_cmdline, boot_status_unknown, parse_cmdline, BootMode, BootStatus,
};
pub use i18n::{tr, Key as I18nKey, Locale};
pub use prefs::Prefs;
pub use snapshot_plan::{
    diff_manifests, plan_restore, plan_retention, sha256_hex, verify_manifest, Manifest,
    ManifestDiff, ManifestEntry, RestorePlan, RetentionDecision, RetentionPolicy, VerifyReport,
};
pub use winmac::{
    parse_reagentc_info, parse_tmutil_destinationinfo, parse_tmutil_listbackups,
    parse_tmutil_listbackups_report, parse_tmutil_status, parse_vss_creation_time,
    parse_vssadmin_shadows, parse_vssadmin_shadows_report, ReagentcInfo, TmDestination, TmStatus,
};

// ------------------------------------------------------------------
// Core model
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformKind {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl PlatformKind {
    pub fn current() -> Self {
        if cfg!(target_os = "linux") {
            PlatformKind::Linux
        } else if cfg!(windows) {
            PlatformKind::Windows
        } else if cfg!(target_os = "macos") {
            PlatformKind::MacOs
        } else {
            PlatformKind::Other
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PlatformKind::Linux => "Linux",
            PlatformKind::Windows => "Windows",
            PlatformKind::MacOs => "macOS",
            PlatformKind::Other => "Unknown OS",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    Timeshift,
    Snapper,
    Btrfs,
    WindowsRestore,
    TimeMachine,
}

impl ProviderKind {
    pub fn id(self) -> &'static str {
        match self {
            ProviderKind::Timeshift => "timeshift",
            ProviderKind::Snapper => "snapper",
            ProviderKind::Btrfs => "btrfs",
            ProviderKind::WindowsRestore => "windows-restore",
            ProviderKind::TimeMachine => "time-machine",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ProviderKind::Timeshift => "Timeshift",
            ProviderKind::Snapper => "Snapper (Btrfs)",
            ProviderKind::Btrfs => "Btrfs subvolumes",
            ProviderKind::WindowsRestore => "Windows System Restore",
            ProviderKind::TimeMachine => "Time Machine",
        }
    }
}

/// Which providers can exist on which platform. A state naming
/// e.g. Time Machine on Linux (or Timeshift on Windows) is
/// fabricated/mismatched evidence: it must not score readiness
/// or ground a create plan, however "Available" it claims.
fn provider_belongs_on_platform(kind: ProviderKind, platform: PlatformKind) -> bool {
    match platform {
        PlatformKind::Linux => matches!(
            kind,
            ProviderKind::Timeshift | ProviderKind::Snapper | ProviderKind::Btrfs
        ),
        PlatformKind::Windows => kind == ProviderKind::WindowsRestore,
        PlatformKind::MacOs => kind == ProviderKind::TimeMachine,
        PlatformKind::Other => false,
    }
}

/// Provider kinds usable in this state: exactly one row,
/// on-platform, Available, and not sample data. Every
/// readiness/agent/export verdict binds through this, never
/// status alone.
fn usable_provider_kinds(state: &RecoveryState) -> Vec<ProviderKind> {
    if state.sample_data {
        return Vec::new();
    }
    let mut kinds: Vec<ProviderKind> = Vec::new();
    let mut duplicated: Vec<ProviderKind> = Vec::new();
    for p in &state.providers {
        if kinds.contains(&p.kind) {
            if !duplicated.contains(&p.kind) {
                duplicated.push(p.kind);
            }
        } else {
            kinds.push(p.kind);
        }
    }
    kinds.retain(|kind| {
        !duplicated.contains(kind)
            && provider_belongs_on_platform(*kind, state.platform)
            && state
                .providers
                .iter()
                .any(|p| p.kind == *kind && p.status.is_usable())
    });
    kinds
}

/// A Healthy backup row that actually proves freshness:
/// unique row, bound to a usable provider, sane timestamp
/// inside the freshness window. Healthy with last=1/None
/// or a duplicated row proves nothing.
fn healthy_backup_confirmed(state: &RecoveryState, now_unix: i64) -> bool {
    // Oversize fabricated backup lists prove nothing and
    // must not turn the duplicate check quadratic.
    if state.backups.len() > 8192 {
        return false;
    }
    let usable = usable_provider_kinds(state);
    // Count once: per-row duplicate scans made an 8192-row
    // fabricated list quadratic (67M string compares).
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for b in &state.backups {
        *counts.entry(b.provider_id.as_str()).or_default() += 1;
    }
    state.backups.iter().any(|b| {
        b.state == BackupState::Healthy
            && usable.iter().any(|k| k.id() == b.provider_id)
            && counts.get(b.provider_id.as_str()).copied().unwrap_or(0) == 1
            && b.last_backup_unix.is_some_and(|t| {
                sane_point_time(t, now_unix) && now_unix.saturating_sub(t) <= 7 * 86_400
            })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderStatus {
    Available,
    NotConfigured,
    NotInstalled,
    Stub,
    PermissionDenied,
    UnsupportedPlatform,
    /// Tool ran but its answer could not be read/trusted:
    /// distinct from NotConfigured, which claims a known
    /// absence the evidence does not support.
    Unknown,
}

impl ProviderStatus {
    pub fn label(self) -> &'static str {
        match self {
            ProviderStatus::Available => "Available",
            ProviderStatus::NotConfigured => "Not configured",
            ProviderStatus::NotInstalled => "Not detected",
            ProviderStatus::Stub => "Stub",
            ProviderStatus::PermissionDenied => "No access",
            ProviderStatus::UnsupportedPlatform => "Unsupported",
            ProviderStatus::Unknown => "Unknown",
        }
    }
    pub fn is_usable(self) -> bool {
        matches!(self, ProviderStatus::Available)
    }
}

#[derive(Clone, PartialEq)]
pub struct Provider {
    pub kind: ProviderKind,
    pub status: ProviderStatus,
    pub detail: String,
    pub executable: Option<String>,
    pub store_path: Option<String>,
    /// Structured provider config names (snapper configs).
    /// Identity is carried as data, never re-parsed out of the
    /// human-readable `detail` prose: a truncation note or a
    /// config name containing separator punctuation must not
    /// silently change which config a plan binds to.
    pub configs: Vec<String>,
    /// The config listing hit the scan cap: the full config
    /// set is unknown, so no config may be bound by elimination.
    pub configs_truncated: bool,
}

impl Provider {
    pub fn id(&self) -> &'static str {
        self.kind.id()
    }
    pub fn name(&self) -> &'static str {
        self.kind.name()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    Manual,
    Scheduled,
    PreUpdate,
    System,
    Unknown,
}

impl SnapshotKind {
    pub fn label(self) -> &'static str {
        match self {
            SnapshotKind::Manual => "Manual",
            SnapshotKind::Scheduled => "Scheduled",
            SnapshotKind::PreUpdate => "Pre-update",
            SnapshotKind::System => "System",
            SnapshotKind::Unknown => "Snapshot",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct RestorePoint {
    pub id: String,
    pub provider_id: String,
    pub label: String,
    pub created_unix: Option<i64>,
    pub created_label: String,
    pub kind: SnapshotKind,
    pub size_bytes: Option<u64>,
    pub description: String,
    pub verified: bool,
    pub tags: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupState {
    Healthy,
    Stale,
    NeverRun,
    NotConfigured,
    Unknown,
}

impl BackupState {
    pub fn label(self) -> &'static str {
        match self {
            BackupState::Healthy => "Up to date",
            BackupState::Stale => "Stale",
            BackupState::NeverRun => "No backups yet",
            BackupState::NotConfigured => "Not configured",
            BackupState::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct BackupStatus {
    pub provider_id: String,
    pub state: BackupState,
    pub last_backup_unix: Option<i64>,
    pub destination: Option<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    InfoOnly,
    NeedsReboot,
    DisabledDangerous,
    Unsupported,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::InfoOnly => "Info only",
            Availability::NeedsReboot => "Needs reboot",
            Availability::DisabledDangerous => "Disabled",
            Availability::Unsupported => "Unsupported",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct BootOption {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub availability: Availability,
    pub reference: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DangerLevel {
    Moderate,
    High,
    Critical,
}

impl DangerLevel {
    pub fn label(self) -> &'static str {
        match self {
            DangerLevel::Moderate => "Moderate risk",
            DangerLevel::High => "High risk",
            DangerLevel::Critical => "Critical risk",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct ResetOption {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub danger: DangerLevel,
    pub keeps_files: bool,
    pub enabled: bool,
    pub gate_reason: String,
}

#[derive(Clone, PartialEq)]
pub struct RecoveryState {
    pub platform: PlatformKind,
    pub providers: Vec<Provider>,
    pub points: Vec<RestorePoint>,
    pub backups: Vec<BackupStatus>,
    pub boot_options: Vec<BootOption>,
    pub reset_options: Vec<ResetOption>,
    pub scanned_unix: i64,
    pub sample_data: bool,
    pub notes: Vec<String>,
}

impl RecoveryState {
    pub fn provider(&self, id: &str) -> Option<&Provider> {
        // Duplicate rows are ambiguous identity: never pick
        // the first copy as if it were the provider.
        let mut found = self.providers.iter().filter(|p| p.id() == id);
        match (found.next(), found.next()) {
            (Some(p), None) => Some(p),
            _ => None,
        }
    }
    pub fn point(&self, id: &str) -> Option<&RestorePoint> {
        let mut found = self.points.iter().filter(|p| p.id == id);
        match (found.next(), found.next()) {
            (Some(p), None) => Some(p),
            _ => None,
        }
    }
    pub fn usable_providers(&self) -> usize {
        // One verdict everywhere: sample data, duplicated
        // kinds and off-platform rows score nothing, exactly
        // as readiness/agent/export judge them.
        usable_provider_kinds(self).len()
    }
    pub fn latest_point(&self) -> Option<&RestorePoint> {
        // Latest *sane* point only: a future-dated or pre-2000
        // timestamp must not win "latest", and an undated first
        // point is not a fallback answer. `None` when no point
        // carries a sane date.
        let now = now_unix();
        let mut best: Option<&RestorePoint> = None;
        let mut tied = false;
        for p in self
            .points
            .iter()
            .filter(|p| p.created_unix.is_some_and(|t| sane_point_time(t, now)))
        {
            match best {
                None => best = Some(p),
                Some(b) if p.created_unix > b.created_unix => {
                    best = Some(p);
                    tied = false;
                }
                Some(b) if p.created_unix == b.created_unix => tied = true,
                _ => {}
            }
        }
        // A tie for latest is ambiguous, not a licence to
        // pick whichever copy happens to sort last.
        if tied {
            None
        } else {
            best
        }
    }
    pub fn points_for(&self, provider_id: &str) -> usize {
        self.points
            .iter()
            .filter(|p| p.provider_id == provider_id)
            .count()
    }

    pub fn readiness(&self, now_unix: i64) -> (u32, Vec<String>) {
        // Sample data is fabricated: it scores nothing, however
        // available/verified its invented providers look.
        if self.sample_data {
            return (
                0,
                vec!["Sample data (--demo): readiness is not measured on this machine".into()],
            );
        }
        let mut score = 0u32;
        let mut reasons = Vec::new();
        if self.usable_providers() > 0 {
            score += 30;
            reasons.push(format!("{} provider(s) available", self.usable_providers()));
        } else {
            reasons.push("No usable snapshot provider detected".into());
        }
        // Only verified points score: an unverified date-named
        // directory (or sample data) is listed, never counted as
        // protection. Freshness likewise needs a verified, sane,
        // non-future point. Points are deduped by (provider, id)
        // and must belong to a usable provider for this
        // platform: duplicate rows, or verified rows naming a
        // provider that is absent/unusable/off-platform, prove
        // no coverage and must not inflate the count.
        let usable_kinds = usable_provider_kinds(self);
        // Duplicated (provider, id) is ambiguous in either
        // order: an unverified copy listed first must not
        // suppress a verified twin, nor vice versa. Neither
        // copy scores.
        // Cap aggregation work on fabricated state: counts
        // cover the first 8192 points and say so, rather
        // than building an unbounded map before any cap.
        let considered_points = &self.points[..self.points.len().min(8192)];
        if self.points.len() > considered_points.len() {
            reasons.push("Restore point list capped at 8192 entries for readiness".into());
        }
        let mut point_counts: std::collections::BTreeMap<(&str, &str), usize> =
            std::collections::BTreeMap::new();
        for p in considered_points {
            *point_counts
                .entry((p.provider_id.as_str(), p.id.as_str()))
                .or_default() += 1;
        }
        let mut verified_points = 0usize;
        let mut unverified_points = 0usize;
        let mut latest: Option<i64> = None;
        for p in considered_points {
            if point_counts
                .get(&(p.provider_id.as_str(), p.id.as_str()))
                .copied()
                .unwrap_or(0)
                > 1
            {
                continue;
            }
            let bound = usable_kinds.iter().any(|k| k.id() == p.provider_id);
            if p.verified && bound {
                verified_points += 1;
                if let Some(t) = p.created_unix.filter(|t| sane_point_time(*t, now_unix)) {
                    latest = Some(latest.map_or(t, |l: i64| l.max(t)));
                }
            } else {
                unverified_points += 1;
            }
        }
        if verified_points > 0 {
            score += 30;
            reasons.push(format!("{verified_points} verified restore point(s) found"));
            if let Some(latest) = latest {
                let age_days = now_unix.saturating_sub(latest).max(0) / 86_400;
                if age_days <= 7 {
                    score += 25;
                    reasons.push(format!("Latest verified point is {age_days} day(s) old"));
                } else if age_days <= 30 {
                    score += 12;
                    reasons.push(format!("Latest verified point is {age_days} days old"));
                } else {
                    reasons.push(format!(
                        "Latest verified point is {age_days} days old (stale)"
                    ));
                }
            }
        } else {
            reasons.push("No verified restore points found".into());
        }
        if unverified_points > 0 {
            reasons.push(format!(
                "{unverified_points} unverified restore point(s) do not count toward readiness"
            ));
        }
        if self
            .points
            .iter()
            .filter_map(|p| p.created_unix)
            .any(|t| t > now_unix.saturating_add(86_400))
        {
            reasons.push("A restore point is future-dated and does not count as fresh".into());
        }
        // A Healthy backup only scores when a verified fresh
        // point backs it; a bare state value proves nothing.
        let fresh_verified = latest
            .map(|t| now_unix.saturating_sub(t) <= 7 * 86_400)
            .unwrap_or(false);
        if fresh_verified && healthy_backup_confirmed(self, now_unix) {
            score += 15;
            reasons.push("A backup is up to date".into());
        } else {
            reasons.push("No up-to-date backup confirmed".into());
        }
        (score.min(100), reasons)
    }

    pub fn readiness_label(score: u32) -> &'static str {
        match score.min(100) {
            85..=100 => "Well covered",
            55..=84 => "Partially covered",
            25..=54 => "Thin coverage",
            _ => "Not protected",
        }
    }
}

// ------------------------------------------------------------------
// Platform catalogues: boot + reset options (info / disabled only)
// ------------------------------------------------------------------

pub fn boot_options(platform: PlatformKind) -> Vec<BootOption> {
    let opt = |id: &str, title: &str, detail: &str, a: Availability, r: Option<&str>| BootOption {
        id: id.into(),
        title: title.into(),
        detail: detail.into(),
        availability: a,
        reference: r.map(str::to_string),
    };
    match platform {
        PlatformKind::Linux => vec![
            opt("boot-menu", "Boot menu / previous kernel",
                "Hold Shift (BIOS) or tap Esc (UEFI) during boot to pick an older kernel or a snapshot entry if your bootloader offers one.",
                Availability::NeedsReboot, None),
            opt("recovery-mode", "Recovery mode (single-user)",
                "The GRUB \"Advanced options\" recovery entry boots to a root maintenance shell for fsck, password and network repair.",
                Availability::NeedsReboot, None),
            opt("uefi-firmware", "UEFI firmware settings",
                "Reboot into firmware setup to change boot order or Secure Boot. Crabby Recovery never writes firmware variables.",
                Availability::NeedsReboot, Some("systemctl reboot --firmware-setup")),
            opt("live-usb", "Live USB rescue",
                "Boot a Linux live image to repair the bootloader, chroot into the install, or restore a Timeshift/Snapper snapshot offline.",
                Availability::InfoOnly, None),
            opt("memory-test", "Memory diagnostic",
                "Memtest86+ from the boot menu checks RAM when crashes look like hardware faults rather than software.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::Windows => vec![
            opt("startup-repair", "Startup Repair",
                "Windows Recovery Environment (WinRE) repairs boot configuration automatically. Reach it via Settings > Recovery > Advanced startup.",
                Availability::NeedsReboot, Some("shutdown /r /o /t 0")),
            opt("safe-mode", "Safe Mode",
                "WinRE > Troubleshoot > Advanced options > Startup Settings boots with minimal drivers for driver/rollback work.",
                Availability::NeedsReboot, None),
            opt("uefi-firmware", "UEFI firmware settings",
                "WinRE > Troubleshoot > Advanced options > UEFI Firmware Settings.",
                Availability::NeedsReboot, None),
            opt("system-restore-winre", "System Restore from WinRE",
                "Restore points can be applied from WinRE even when Windows will not start. Enumeration here reads vssadmin shadow copies; WinRE is authoritative for applying.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::MacOs => vec![
            opt("macos-recovery", "macOS Recovery",
                "Hold Command-R (Intel) or press-and-hold power (Apple silicon) for Disk Utility, reinstall and Time Machine restore.",
                Availability::NeedsReboot, None),
            opt("safe-mode", "Safe Mode",
                "Hold Shift at startup (Intel) or via startup options (Apple silicon) to load only essential extensions.",
                Availability::NeedsReboot, None),
            opt("time-machine-restore", "Restore from Time Machine",
                "Available from macOS Recovery or Migration Assistant. Enumeration here reads tmutil; the backup disk is authoritative.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::Other => vec![opt(
            "unknown",
            "No boot options catalogued",
            "This OS is not covered yet; use its vendor recovery environment.",
            Availability::Unsupported,
            None,
        )],
    }
}

pub fn reset_options(platform: PlatformKind) -> Vec<ResetOption> {
    let reason = "Disabled in Crabby Recovery: destructive reset is not implemented and will not run from here. Use the OS vendor flow after a verified backup.";
    let opt = |id: &str, title: &str, detail: &str, d: DangerLevel, keeps: bool| ResetOption {
        id: id.into(),
        title: title.into(),
        detail: detail.into(),
        danger: d,
        keeps_files: keeps,
        enabled: false,
        gate_reason: reason.into(),
    };
    match platform {
        PlatformKind::Windows => vec![
            opt("reset-keep-files", "Reset this PC (keep my files)",
                "Reinstalls Windows, keeps personal files, removes apps and settings. Vendor flow: Settings > Recovery > Reset this PC.",
                DangerLevel::High, true),
            opt("reset-remove-everything", "Reset this PC (remove everything)",
                "Reinstalls Windows and removes files, apps and settings; optional drive cleaning makes recovery impractical.",
                DangerLevel::Critical, false),
            opt("cloud-download", "Cloud download reinstall",
                "Downloads a fresh Windows image instead of using local files; needs network and several GB.",
                DangerLevel::High, true),
        ],
        PlatformKind::MacOs => vec![
            opt("erase-all-content", "Erase All Content and Settings",
                "Returns the Mac to factory state while keeping the OS. Vendor flow: System Settings > General > Transfer or Reset.",
                DangerLevel::Critical, false),
            opt("reinstall-macos", "Reinstall macOS (keep data)",
                "Reinstalls the OS from macOS Recovery; normally preserves user data, but a verified Time Machine backup comes first.",
                DangerLevel::High, true),
        ],
        PlatformKind::Linux => vec![
            opt("restore-snapshot", "Roll back to a snapshot",
                "Timeshift/Snapper rollback replaces system files with the snapshot state. Personal files depend on provider settings; verify before any rollback.",
                DangerLevel::High, true),
            opt("reinstall-keep-home", "Reinstall, keep /home",
                "Reinstall the distribution without formatting the home partition. Partition choices are destructive if misread.",
                DangerLevel::Critical, true),
            opt("clean-install", "Clean install (erase disk)",
                "Erases the target disk and installs fresh. Everything not backed up elsewhere is lost.",
                DangerLevel::Critical, false),
        ],
        PlatformKind::Other => vec![opt(
            "reset-unknown",
            "Factory reset",
            "Not catalogued for this OS; use the vendor recovery flow.",
            DangerLevel::Critical,
            false,
        )],
    }
}

// ------------------------------------------------------------------
// Honest detection
// ------------------------------------------------------------------

pub fn now_unix() -> i64 {
    foundation::time::now_unix()
}

/// Escape control/ANSI characters for plain-text output: scan
/// data (labels, root= values, provider details) must not be
/// able to inject terminal escape sequences or fake lines into
/// a report a human or agent reads.
pub(crate) fn is_format_char(c: char) -> bool {
    // Private-use material (Unicode category Co) has no
    // standard identity a reader can verify, and the
    // foundation strips it for judgement: recovery
    // treats it as format material in every sink, so a
    // private-use badge attached to a label
    // (`colleague\u{e000} …`) judges before sanitizing
    // can strip it into a bare label, benign private-use
    // text stands exact in display, sanitizers escape
    // it, and labels refuse it — display, contains,
    // capped, and label agree, where the glyph alone
    // diverged by sink.
    foundation::text::is_format_char(c)
        || matches!(c,
            '\u{e000}'..='\u{f8ff}'
            | '\u{f0000}'..='\u{ffffd}'
            | '\u{100000}'..='\u{10fffd}')
}

pub fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// A timestamp is sane for a restore point when it is after
/// 2000-01-01 and not more than a day in the future (clock
/// skew allowance). Future-dated points are never "fresh".
/// Redact URL userinfo and common key=value secrets from
/// retained text (audit fields, findings).
#[doc(hidden)]
pub fn redact_secret_text(s: &str) -> String {
    redact_engine(s)
}

/// Recovery-specific extra keys on top of the shared
/// foundation set: the old local engine treated these as
/// secret keys, the foundation does not list them all.
const REDACT_EXTRA_KEYS: &[&str] = &["oauthcode", "authenticate"];

fn foundation_redactor() -> crabby_redact::Redactor {
    crabby_redact::Redactor::with_extra_keys(REDACT_EXTRA_KEYS)
}

/// Secret-key names the supplement judges by segment shape.
/// The foundation owns the general engine; this list only
/// drives the recovery residuals below (joined `-_.+`
/// forms, non-ASCII-folded key spellings, URL/path context),
/// where a segment naming one of these keys joins a tail.
const SUPPLEMENT_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "token",
    "secret",
    "apikey",
    "credential",
    "credentials",
    "authorization",
    "authenticate",
    "auth",
    "pin",
    "otp",
    "pwd",
    "cookie",
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "cnonce",
    "nonce",
    "opaque",
    "response",
    "session",
    "csrf",
    "xsrf",
    "signature",
    "sig",
    "sid",
    "jwt",
    "key",
    "secretkey",
    "accesskey",
    "privatekey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "sessionid",
    "authcode",
    "oauthcode",
    "sshkey",
    "signingkey",
];

/// Combining-mark material: Unicode mark category
/// (Mn/Me/Mc), judged by category ranges like the
/// sentence-punctuation table, never a block list.
/// A mark drops out of the fold wherever it sits, so
/// a decomposed spelling judges as its precomposed
/// form (`e\u{301}bcd.` is `ébcd.`, a pointed or
/// vowel-signed spelling is its base letters), and a
/// mark attached to a core letter makes that core
/// wildcard-bearing in `wildcard_bearing_core`.
fn combining_mark_char(c: char) -> bool {
    if c.is_ascii() {
        return false;
    }
    const RANGES: &[(u32, u32)] = &[
        (0x300, 0x36f),
        (0x483, 0x489),
        (0x591, 0x5bd),
        (0x5bf, 0x5bf),
        (0x5c1, 0x5c2),
        (0x5c4, 0x5c5),
        (0x5c7, 0x5c7),
        (0x610, 0x61a),
        (0x64b, 0x65f),
        (0x670, 0x670),
        (0x6d6, 0x6dc),
        (0x6df, 0x6e4),
        (0x6e7, 0x6e8),
        (0x6ea, 0x6ed),
        (0x711, 0x711),
        (0x730, 0x74a),
        (0x7a6, 0x7b0),
        (0x7eb, 0x7f3),
        (0x7fd, 0x7fd),
        (0x816, 0x819),
        (0x81b, 0x823),
        (0x825, 0x827),
        (0x829, 0x82d),
        (0x859, 0x85b),
        (0x898, 0x89f),
        (0x8ca, 0x8e1),
        (0x8e3, 0x903),
        (0x93a, 0x93c),
        (0x93e, 0x94f),
        (0x951, 0x957),
        (0x962, 0x963),
        (0x981, 0x983),
        (0x9bc, 0x9bc),
        (0x9be, 0x9c4),
        (0x9c7, 0x9c8),
        (0x9cb, 0x9cd),
        (0x9d7, 0x9d7),
        (0x9e2, 0x9e3),
        (0x9fe, 0x9fe),
        (0xa01, 0xa03),
        (0xa3c, 0xa3c),
        (0xa3e, 0xa42),
        (0xa47, 0xa48),
        (0xa4b, 0xa4d),
        (0xa51, 0xa51),
        (0xa70, 0xa71),
        (0xa75, 0xa75),
        (0xa81, 0xa83),
        (0xabc, 0xabc),
        (0xabe, 0xac5),
        (0xac7, 0xac9),
        (0xacb, 0xacd),
        (0xae2, 0xae3),
        (0xafa, 0xaff),
        (0xb01, 0xb03),
        (0xb3c, 0xb3c),
        (0xb3e, 0xb44),
        (0xb47, 0xb48),
        (0xb4b, 0xb4d),
        (0xb55, 0xb57),
        (0xb62, 0xb63),
        (0xb82, 0xb82),
        (0xbbe, 0xbc2),
        (0xbc6, 0xbc8),
        (0xbca, 0xbcd),
        (0xbd7, 0xbd7),
        (0xc00, 0xc04),
        (0xc3c, 0xc3c),
        (0xc3e, 0xc44),
        (0xc46, 0xc48),
        (0xc4a, 0xc4d),
        (0xc55, 0xc56),
        (0xc62, 0xc63),
        (0xc81, 0xc83),
        (0xcbc, 0xcbc),
        (0xcbe, 0xcc4),
        (0xcc6, 0xcc8),
        (0xcca, 0xccd),
        (0xcd5, 0xcd6),
        (0xce2, 0xce3),
        (0xcf3, 0xcf3),
        (0xd00, 0xd03),
        (0xd3b, 0xd3c),
        (0xd3e, 0xd44),
        (0xd46, 0xd48),
        (0xd4a, 0xd4d),
        (0xd57, 0xd57),
        (0xd62, 0xd63),
        (0xd81, 0xd83),
        (0xdca, 0xdca),
        (0xdcf, 0xdd4),
        (0xdd6, 0xdd6),
        (0xdd8, 0xddf),
        (0xdf2, 0xdf3),
        (0xe31, 0xe31),
        (0xe34, 0xe3a),
        (0xe47, 0xe4e),
        (0xeb1, 0xeb1),
        (0xeb4, 0xebc),
        (0xec8, 0xece),
        (0xf18, 0xf19),
        (0xf35, 0xf35),
        (0xf37, 0xf37),
        (0xf39, 0xf39),
        (0xf3e, 0xf3f),
        (0xf71, 0xf84),
        (0xf86, 0xf87),
        (0xf8d, 0xf97),
        (0xf99, 0xfbc),
        (0xfc6, 0xfc6),
        (0x102b, 0x103e),
        (0x1056, 0x1059),
        (0x105e, 0x1060),
        (0x1062, 0x1064),
        (0x1067, 0x106d),
        (0x1071, 0x1074),
        (0x1082, 0x108d),
        (0x108f, 0x108f),
        (0x109a, 0x109d),
        (0x135d, 0x135f),
        (0x1712, 0x1715),
        (0x1732, 0x1734),
        (0x1752, 0x1753),
        (0x1772, 0x1773),
        (0x17b4, 0x17d3),
        (0x17dd, 0x17dd),
        (0x180b, 0x180d),
        (0x180f, 0x180f),
        (0x1885, 0x1886),
        (0x18a9, 0x18a9),
        (0x1920, 0x192b),
        (0x1930, 0x193b),
        (0x1a17, 0x1a1b),
        (0x1a55, 0x1a5e),
        (0x1a60, 0x1a7c),
        (0x1a7f, 0x1a7f),
        (0x1ab0, 0x1ace),
        (0x1b00, 0x1b04),
        (0x1b34, 0x1b44),
        (0x1b6b, 0x1b73),
        (0x1b80, 0x1b82),
        (0x1ba1, 0x1bad),
        (0x1be6, 0x1bf3),
        (0x1c24, 0x1c37),
        (0x1cd0, 0x1cd2),
        (0x1cd4, 0x1ce8),
        (0x1ced, 0x1ced),
        (0x1cf4, 0x1cf4),
        (0x1cf7, 0x1cf9),
        (0x1dc0, 0x1dff),
        (0x20d0, 0x20f0),
        (0x2cef, 0x2cf1),
        (0x2d7f, 0x2d7f),
        (0x2de0, 0x2dff),
        (0x302a, 0x302f),
        (0x3099, 0x309a),
        (0xa66f, 0xa672),
        (0xa674, 0xa67d),
        (0xa69e, 0xa69f),
        (0xa6f0, 0xa6f1),
        (0xa802, 0xa802),
        (0xa806, 0xa806),
        (0xa80b, 0xa80b),
        (0xa823, 0xa827),
        (0xa82c, 0xa82c),
        (0xa880, 0xa881),
        (0xa8b4, 0xa8c5),
        (0xa8e0, 0xa8f1),
        (0xa8ff, 0xa8ff),
        (0xa926, 0xa92d),
        (0xa947, 0xa953),
        (0xa980, 0xa983),
        (0xa9b3, 0xa9c0),
        (0xa9e5, 0xa9e5),
        (0xaa29, 0xaa36),
        (0xaa43, 0xaa43),
        (0xaa4c, 0xaa4d),
        (0xaa7b, 0xaa7d),
        (0xaab0, 0xaab0),
        (0xaab2, 0xaab4),
        (0xaab7, 0xaab8),
        (0xaabe, 0xaabf),
        (0xaac1, 0xaac1),
        (0xaaeb, 0xaaef),
        (0xaaf5, 0xaaf6),
        (0xabe3, 0xabea),
        (0xabec, 0xabed),
        (0xfb1e, 0xfb1e),
        (0xfe00, 0xfe0f),
        (0xfe20, 0xfe2f),
        (0x101fd, 0x101fd),
        (0x102e0, 0x102e0),
        (0x10376, 0x1037a),
        (0x10a01, 0x10a03),
        (0x10a05, 0x10a06),
        (0x10a0c, 0x10a0f),
        (0x10a38, 0x10a3a),
        (0x10a3f, 0x10a3f),
        (0x10ae5, 0x10ae6),
        (0x10d24, 0x10d27),
        (0x10eab, 0x10eac),
        (0x10efd, 0x10eff),
        (0x10f46, 0x10f50),
        (0x10f82, 0x10f85),
        (0x11000, 0x11002),
        (0x11038, 0x11046),
        (0x11070, 0x11070),
        (0x11073, 0x11074),
        (0x1107f, 0x11082),
        (0x110b0, 0x110ba),
        (0x110c2, 0x110c2),
        (0x11100, 0x11102),
        (0x11127, 0x11134),
        (0x11145, 0x11146),
        (0x11173, 0x11173),
        (0x11180, 0x11182),
        (0x111b3, 0x111c0),
        (0x111c9, 0x111cc),
        (0x111ce, 0x111cf),
        (0x1122c, 0x11237),
        (0x1123e, 0x1123e),
        (0x11241, 0x11241),
        (0x112df, 0x112ea),
        (0x11300, 0x11303),
        (0x1133b, 0x1133c),
        (0x1133e, 0x11344),
        (0x11347, 0x11348),
        (0x1134b, 0x1134d),
        (0x11357, 0x11357),
        (0x11362, 0x11363),
        (0x11366, 0x1136c),
        (0x11370, 0x11374),
        (0x11435, 0x11446),
        (0x1145e, 0x1145e),
        (0x114b0, 0x114c3),
        (0x115af, 0x115b5),
        (0x115b8, 0x115c0),
        (0x115dc, 0x115dd),
        (0x11630, 0x11640),
        (0x116ab, 0x116b7),
        (0x1171d, 0x1172b),
        (0x1182c, 0x1183a),
        (0x11930, 0x11935),
        (0x11937, 0x11938),
        (0x1193b, 0x1193e),
        (0x11940, 0x11940),
        (0x11942, 0x11943),
        (0x119d1, 0x119d7),
        (0x119da, 0x119e0),
        (0x119e4, 0x119e4),
        (0x11a01, 0x11a0a),
        (0x11a33, 0x11a39),
        (0x11a3b, 0x11a3e),
        (0x11a47, 0x11a47),
        (0x11a51, 0x11a5b),
        (0x11a8a, 0x11a99),
        (0x11c2f, 0x11c36),
        (0x11c38, 0x11c3f),
        (0x11c92, 0x11ca7),
        (0x11ca9, 0x11cb6),
        (0x11d31, 0x11d36),
        (0x11d3a, 0x11d3a),
        (0x11d3c, 0x11d3d),
        (0x11d3f, 0x11d45),
        (0x11d47, 0x11d47),
        (0x11d8a, 0x11d8e),
        (0x11d90, 0x11d91),
        (0x11d93, 0x11d97),
        (0x11ef3, 0x11ef6),
        (0x11f00, 0x11f01),
        (0x11f03, 0x11f03),
        (0x11f34, 0x11f3a),
        (0x11f3e, 0x11f42),
        (0x13440, 0x13440),
        (0x13447, 0x13455),
        (0x16af0, 0x16af4),
        (0x16b30, 0x16b36),
        (0x16f4f, 0x16f4f),
        (0x16f51, 0x16f87),
        (0x16f8f, 0x16f92),
        (0x16fe4, 0x16fe4),
        (0x16ff0, 0x16ff1),
        (0x1bc9d, 0x1bc9e),
        (0x1cf00, 0x1cf2d),
        (0x1cf30, 0x1cf46),
        (0x1d165, 0x1d169),
        (0x1d16d, 0x1d172),
        (0x1d17b, 0x1d182),
        (0x1d185, 0x1d18b),
        (0x1d1aa, 0x1d1ad),
        (0x1d242, 0x1d244),
        (0x1da00, 0x1da36),
        (0x1da3b, 0x1da6c),
        (0x1da75, 0x1da75),
        (0x1da84, 0x1da84),
        (0x1da9b, 0x1da9f),
        (0x1daa1, 0x1daaf),
        (0x1e000, 0x1e006),
        (0x1e008, 0x1e018),
        (0x1e01b, 0x1e021),
        (0x1e023, 0x1e024),
        (0x1e026, 0x1e02a),
        (0x1e08f, 0x1e08f),
        (0x1e130, 0x1e136),
        (0x1e2ae, 0x1e2ae),
        (0x1e2ec, 0x1e2ef),
        (0x1e4ec, 0x1e4ef),
        (0x1e8d0, 0x1e8d6),
        (0x1e944, 0x1e94a),
        (0xe0100, 0xe01ef),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Enclosing-mark material (Unicode category Me:
/// enclosing circle/square/diamond/keycap and kin):
/// a mark that turns its base character into a badge,
/// never letter decoration. It survives the fold as
/// badge material (`colleague\u{20e3} …` arms like
/// `colleague★ …`), where dropping it with the other
/// combining marks glued the badge into a bare label
/// whose follower stood as prose. Non-enclosing marks
/// (Mn/Mc: accents, vowel signs) remain letter
/// decoration and drop out below; variation selectors
/// are judged by position (`variation_selector_char`).
fn enclosing_mark_char(c: char) -> bool {
    matches!(c,
        '\u{488}'..='\u{489}'
        | '\u{1abe}'
        | '\u{20dd}'..='\u{20e0}'
        | '\u{20e2}'..='\u{20e4}'
        | '\u{a670}'..='\u{a672}')
}

/// Variation-selector material: a mark that selects a
/// glyph variant of its base character. Inside a word
/// it is letter decoration like any combining mark
/// (`e\u{fe0f}bcd.` is the wildcard core `ébcd.`,
/// `pass\u{fe0f}word` is `password`), so it drops out
/// of the fold; at a label boundary or glued between
/// label and value it is badge material like an
/// enclosing mark (`colleague\u{fe0f} …`,
/// `\u{fe0f}colleague …`, `colleague\u{fe0f}hunterx`
/// arm / judge like `colleague\u{20e3} …`), judged
/// on the decoded spelling before any sanitizer
/// strips it — dropping it everywhere let the VS
/// badge expire the label in display/capped while
/// the label sink refused it as format material.
fn variation_selector_char(c: char) -> bool {
    matches!(c,
        '\u{180b}'..='\u{180d}'
        | '\u{180f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Fold one character for supplement key judgement:
/// foundation folding (fullwidth/math/circled/homoglyph),
/// combining marks and format characters drop out, and any
/// other non-ASCII alphabetic character becomes a wildcard
/// letter (`?`): a key spelled with accented or otherwise
/// non-ASCII letters (`pässword`, `passwörd`) names the
/// same credential as its ASCII spelling, whatever glyph
/// was chosen — judgement by category, not a glyph list.
/// Enclosing marks are the exception: badge material,
/// kept as themselves.
fn supplement_fold(c: char) -> Option<char> {
    if enclosing_mark_char(c) {
        return Some(c);
    }
    if combining_mark_char(c) {
        return None;
    }
    if is_format_char(c) || (c.is_control() && !c.is_whitespace()) {
        // Format/control material between a key and its
        // tail is separator material (`token<ZWSP>secret`),
        // never a join that glues key and value into one
        // unjudged segment.
        return Some('\u{1}');
    }
    if matches!(c, '\u{2018}'..='\u{201f}') {
        // Curly quotes are non-ASCII badge/placement
        // material (`colleague“ …` arms like
        // `colleague« …`, paired `“results”` stands):
        // folding them to ASCII quotes erased that
        // class, like fullwidth percent below.
        return Some(c);
    }
    if c == '％' {
        // Fullwidth percent is non-ASCII separator
        // material (assignment class, like modifier
        // colon): folding it to ASCII `%` erased that
        // class and `ab％<secret>` stood while the
        // encoded-equals spelling judged. ASCII `%`
        // keeps its own bare-join class.
        return Some(c);
    }
    if matches!(c, '\u{2100}'..='\u{214f}') {
        // Letterlike symbols (`ℵ`, `ℂ`, `ℹ`, `№`) are
        // symbol material whatever letter category
        // some carry: folding them to a wildcard or
        // ASCII letter glued an attached badge into
        // the label core (`colleagueℵ …` stood where
        // `colleague★ …` judges).
        return Some(c);
    }
    let folded = crabby_redact::fold_char(c);
    if folded.is_ascii_alphanumeric() {
        Some(folded.to_ascii_lowercase())
    } else if folded.is_ascii() {
        // Folded separator spelling (`：`, `＝`, `％`):
        // keep its ASCII separator class.
        Some(folded)
    } else if matches!(c,
        '\u{2b0}'..='\u{2ff}'
        | '\u{1d2c}'..='\u{1d6a}'
        | '\u{a700}'..='\u{a71f}'
        | '\u{a788}'..='\u{a78a}')
    {
        // Spacing modifier letters (`ː`, `˸`, `꞉`, `꞊`)
        // are separator material, not script letters:
        // the wildcard-letter fold glued
        // `colleagueː<secret>` into one unjudged segment.
        Some(c)
    } else if c.is_alphabetic() {
        Some('?')
    } else {
        Some(folded)
    }
}

/// Fold preserving letter case, for generic value
/// judgement (`ZZAB` is credential-shaped, `menu` is
/// not; the key fold lowercases both).
fn supplement_fold_preserve_case(c: char) -> Option<char> {
    let folded = supplement_fold(c)?;
    if folded.is_ascii_alphabetic()
        && (c.is_uppercase() || crabby_redact::fold_char(c).is_ascii_uppercase())
    {
        Some(folded.to_ascii_uppercase())
    } else {
        Some(folded)
    }
}

/// One percent-encoded byte at the head of `rest`,
/// through any number of encoding layers (`%3d`,
/// `%253d`, `%25253d` all spell `=`): returns the byte
/// and the original bytes consumed. Layered spelling
/// is `%` + `25`×layers + final hex pair.
fn percent_byte_at(rest: &str) -> Option<(u8, usize)> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'%') {
        return None;
    }
    let mut pos = 1usize;
    loop {
        let pair = bytes.get(pos..pos + 2)?;
        if pair == b"25"
            && bytes
                .get(pos + 2..pos + 4)
                .is_some_and(|next| next.iter().all(|b| b.is_ascii_hexdigit()))
        {
            pos += 2;
            continue;
        }
        if !pair.iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let hex = std::str::from_utf8(pair).ok()?;
        return Some((u8::from_str_radix(hex, 16).ok()?, pos + 2));
    }
}

/// An encoded character spelling at the head of `rest`:
/// percent-encoding (layered, UTF-8 sequences included),
/// HTML numeric/named entities, and backslash escapes
/// (`\u003d`, `\u{3d}`, `\x3d`). Encoded separator
/// spellings judge as the separator they spell
/// (`ab%3d<secret>`, `ab&#61;<secret>`,
/// `ab\u003d<secret>` leaked while `ab%3a<secret>`
/// judged through the foundation): judgement by the
/// decoded category, not the spelling list: an encoded
/// percent spells the percent character itself, with
/// its bare-join class (`100%25off` stands), while the
/// fullwidth percent glyph carries the non-ASCII
/// separator class. A named entity outside the decoded
/// table (`&numsp;`, `&MediumSpace;`, `&copy;`, any
/// `&name;` run) is boundary material, never an ordinary
/// alpha core: the finite whitespace-entity list let the
/// unlisted spellings disarm a badge segment chain
/// (`colleague★+a&numsp;hunterx` stood where
/// `colleague★+a&nbsp;hunterx` judged), so the entity
/// run itself carries the boundary class, whatever name
/// spells it. Bounded scans only: a flood of partial
/// spellings stays linear (each `&` scans its own name
/// run once, and a decoded run is consumed whole).
fn encoded_char_at(rest: &str) -> Option<(char, usize)> {
    let first = rest.chars().next()?;
    let decoded = match first {
        '%' => {
            let (byte, mut consumed) = percent_byte_at(rest)?;
            if byte.is_ascii() {
                (byte as char, consumed)
            } else {
                // Percent-encoded UTF-8 (`%EF%BC%9D` is
                // the fullwidth equals): gather the
                // continuation bytes, decode one char.
                let mut buf = vec![byte];
                while buf.len() < 4 {
                    match percent_byte_at(&rest[consumed..]) {
                        Some((next, used)) if (0x80..0xc0).contains(&next) => {
                            buf.push(next);
                            consumed += used;
                        }
                        _ => break,
                    }
                }
                let text = std::str::from_utf8(&buf).ok()?;
                let mut chars = text.chars();
                let c = chars.next()?;
                if chars.next().is_some() {
                    return None;
                }
                (c, consumed)
            }
        }
        '&' => {
            // Numeric entity, semicolon optional like
            // the HTML spelling (`&#32hunterx`,
            // `&#x20hunterx` spell the spaced phrase);
            // an unparseable numeric run closed by `;`
            // is boundary material like any entity run.
            if let Some(after_hash) = rest.strip_prefix("&#") {
                let (digits, radix, prefix) = if let Some(hex) = after_hash.strip_prefix(['x', 'X'])
                {
                    (hex, 16, 3)
                } else {
                    (after_hash, 10, 2)
                };
                let digit_len = digits
                    .bytes()
                    .take_while(|b| {
                        if radix == 16 {
                            b.is_ascii_hexdigit()
                        } else {
                            b.is_ascii_digit()
                        }
                    })
                    .count();
                if digit_len == 0 {
                    let run = after_hash
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric())
                        .count();
                    if run > 0 && after_hash[run..].starts_with(';') {
                        return Some((' ', run + 3));
                    }
                    return None;
                }
                let mut consumed = prefix + digit_len;
                if rest[consumed..].starts_with(';') {
                    consumed += 1;
                }
                let c = u32::from_str_radix(&digits[..digit_len], radix)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or(' ');
                return Some((c, consumed));
            }
            // Named entity run: `&` + name + `;`, any
            // name length (the longest HTML names run
            // past the old 14-byte semi scan, and an
            // unlisted name is boundary material, not
            // a core — see the fn doc).
            let name_len = rest[1..]
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if name_len == 0 || !rest[1 + name_len..].starts_with(';') {
                // Legacy whitespace spelling without the
                // semicolon (`&nbsphunterx` in text
                // decodes `&nbsp` + tail).
                if rest[1..]
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case("nbsp"))
                {
                    return Some(('\u{a0}', 5));
                }
                return None;
            }
            let body = &rest[1..1 + name_len];
            let semi = name_len + 1;
            let c = {
                // Named separator/whitespace entities:
                // the vocabulary is the entity table's,
                // the judgement is the decoded category
                // (`&nbsp;` / `&Tab;` / `&NewLine;` are
                // whitespace spellings like `&#32;`, and
                // the whole named-whitespace set —
                // `&numsp;`, `&puncsp;`, `&MediumSpace;`
                // and kin — spells the same boundary).
                // A name outside the table keeps the
                // boundary class as a plain space: an
                // entity run is encoded material, never
                // an ordinary word that can disarm a
                // label chain.
                if body.len() > 20 {
                    // Longer than any table name: boundary
                    // material without allocating a fold
                    // of a hostile name run.
                    ' '
                } else {
                    match body.to_ascii_lowercase().as_str() {
                        "nbsp" | "nonbreakingspace" => '\u{a0}',
                        "ensp" => '\u{2002}',
                        "emsp" => '\u{2003}',
                        "emsp13" | "threeperemspace" => '\u{2004}',
                        "emsp14" | "fourperemspace" => '\u{2005}',
                        "sixperemspace" => '\u{2006}',
                        "numsp" => '\u{2007}',
                        "puncsp" => '\u{2008}',
                        "thinsp" | "thinspace" => '\u{2009}',
                        "hairsp" | "verythinspace" => '\u{200a}',
                        "mediumspace" | "thickspace" => '\u{205f}',
                        "tab" => '\t',
                        "newline" => '\n',
                        "equals" => '=',
                        "colon" => ':',
                        "percnt" => '%',
                        "sol" => '/',
                        "plus" => '+',
                        "hyphen" | "dash" => '-',
                        "period" => '.',
                        "lowbar" => '_',
                        "num" => '#',
                        "verbar" | "vert" => '|',
                        "tilde" => '~',
                        "commat" => '@',
                        "semi" => ';',
                        "quest" => '?',
                        "amp" => '&',
                        "comma" => ',',
                        "lpar" => '(',
                        "rpar" => ')',
                        "lsqb" => '[',
                        "rsqb" => ']',
                        "lcub" => '{',
                        "rcub" => '}',
                        "quot" => '"',
                        "apos" => '\'',
                        "bsol" => '\\',
                        "dollar" => '$',
                        "ast" => '*',
                        "excl" => '!',
                        "grave" => '`',
                        "circ" => '^',
                        _ => ' ',
                    }
                }
            };
            (c, semi + 1)
        }
        '\\' => {
            let tail = &rest[1..];
            if let Some(hex) = tail.strip_prefix('x') {
                let pair = hex.get(..2)?;
                if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                (u8::from_str_radix(pair, 16).ok()? as char, 4)
            } else if let Some(after_u) = tail.strip_prefix('u') {
                if let Some(braced) = after_u.strip_prefix('{') {
                    let close = braced[..braced.len().min(8)].find('}')?;
                    let value = u32::from_str_radix(&braced[..close], 16).ok()?;
                    (char::from_u32(value)?, close + 4)
                } else {
                    let quad = after_u.get(..4)?;
                    if !quad.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    (char::from_u32(u32::from_str_radix(quad, 16).ok()?)?, 6)
                }
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(decoded)
}

/// Folded view of a token with original byte spans:
/// (byte start, byte end, folded char) per judged
/// character. Encoded spellings collapse to the
/// character they spell, spanning the whole spelling,
/// so prefix-keeping redaction keeps the original
/// spelling through the separator. Combining marks
/// drop out, as in `supplement_fold`.
fn fold_view(tok: &str, preserve_case: bool) -> Vec<(usize, usize, char)> {
    decoded_view(tok)
        .into_iter()
        .filter_map(|(start, end, c)| {
            let folded = if preserve_case {
                supplement_fold_preserve_case(c)
            } else {
                supplement_fold(c)
            };
            folded.map(|f| (start, end, f))
        })
        .collect()
}

/// Decoded view of a token with original byte spans:
/// (byte start, byte end, decoded char) per judged
/// character, before folding. Encoded spellings
/// collapse to the character they spell, spanning
/// the whole spelling.
fn decoded_view(tok: &str) -> Vec<(usize, usize, char)> {
    let mut view = Vec::with_capacity(tok.len());
    let mut pos = 0usize;
    while pos < tok.len() {
        let rest = &tok[pos..];
        let (c, consumed) = match encoded_char_at(rest) {
            Some((decoded, used)) => (decoded, used),
            None => {
                let c = rest.chars().next().unwrap_or('\0');
                (c, c.len_utf8())
            }
        };
        view.push((pos, pos + consumed, c));
        pos += consumed;
    }
    view
}

/// Folded text of a token (decoded spellings judged as
/// what they spell), for label/word judgement.
fn folded_text(tok: &str) -> String {
    fold_view(tok, false).iter().map(|(_, _, c)| *c).collect()
}

/// Decoded characters of a token spelling, before
/// folding: encoded spellings judge as the character
/// they spell (`%C3%A9bcd.` is `ébcd.`).
fn decoded_chars(tok: &str) -> Vec<char> {
    decoded_view(tok).into_iter().map(|(_, _, c)| c).collect()
}

/// A variation-selector badge at a label boundary:
/// a VS run leading a core word
/// (`\u{fe0f}colleague …`) or trailing one
/// (`colleague\u{fe0f} …`, `host\u{fe0f} …`), on
/// the decoded spelling (encoded VS included).
/// The fold drops the selector as letter
/// decoration, so the boundary badge is judged
/// here, like the enclosing-mark badge the fold
/// keeps; a VS inside a word or after a symbol
/// (`❤\u{fe0f} …`) is decoration, not a badge.
/// An adjacent join/mark run does not expire the
/// badge (`\u{fe0f}+colleague …`,
/// `colleague\u{fe0f}+ …`,
/// `colleague\u{301}\u{fe0f} …` judge like
/// `★+colleague …` / `colleague★+ …`): once badge
/// material arms a label, the run after it is a
/// trailing segment, never a position table. A
/// selector segment token carrying join/badge
/// material but no core (`\u{fe0f}+ …`,
/// `host \u{fe0f}: …`) is the same badge in
/// token-split spelling, like `★+ …`; a lone
/// selector or a terminator spelling
/// (`\u{fe0f}. …`) is decoration, like `★. …`.
fn vs_boundary_badge(tok: &str) -> bool {
    // Fast path: a spelling with no selector and no
    // encoded-character marker carries no badge
    // (symbol floods stay allocation-free here).
    if !tok.contains(['%', '&', '\\']) && !tok.chars().any(variation_selector_char) {
        return false;
    }
    let chars = decoded_chars(tok);
    if !chars.iter().any(|c| variation_selector_char(*c)) {
        return false;
    }
    let first_core = chars.iter().position(|c| c.is_alphanumeric());
    let last_core = chars.iter().rposition(|c| c.is_alphanumeric());
    match (first_core, last_core) {
        (Some(first), Some(last)) => {
            // Badge material in the leading run before
            // the first core or the trailing run after
            // the last core, whatever join/mark material
            // spells the rest of the run; a selector
            // between cores is internal decoration.
            chars[..first].iter().any(|c| variation_selector_char(*c))
                || chars[last + 1..]
                    .iter()
                    .any(|c| variation_selector_char(*c))
        }
        _ => chars.iter().any(|c| {
            !variation_selector_char(*c)
                && !combining_mark_char(*c)
                && !terminator_comma_char(*c)
                && !c.is_whitespace()
        }),
    }
}

/// A label token ending in a badge-armed short
/// segment (`colleague★+a …`, `colleague★+123 …`,
/// `menu#+a …`, `colleague\u{fe0f}+a …`): the badge
/// already armed the label, and the segment core at
/// the token's tail is the same trailing segment as
/// the spaced segment token (`colleague★ +a …`), so
/// the spaced follower is judged like the glued
/// value (`colleague★+a+hunterx`). Segment cores
/// chain to the token's end, whatever join spells
/// either side of each; an ordinary or
/// credential-shaped core after the badge is the
/// value itself and disarms the tail
/// (`colleague★+menu …`, `colleague★+a+menu …`
/// stand by value judgement), symbol ornament on a
/// decorated prose core stands (`menu★+a today`,
/// `data★+a …`), and an ANSI escape tail
/// (`a<ESC>[31 …`) is escape material, not a badge
/// segment. Decoded whitespace inside the spelling
/// (`colleague★+a%20…`, `colleague★%20+a …`) is a
/// token boundary like literal whitespace, never
/// material the chain can spin on: the supplement
/// pass splits on it, and this judgement sees
/// through the same boundary (segment cores chain
/// across it, an ordinary core after it disarms, a
/// chain ending in it awaits the next token). Every
/// chain iteration strictly advances or breaks — an
/// empty core can never re-enter the loop.
fn badge_segment_tail(tok: &str) -> bool {
    // Fast path: no badge-join material, selector, or
    // encoded-character marker carries no badge tail
    // (plain-word floods stay allocation-free here).
    if !tok.contains(['%', '&', '\\'])
        && !tok
            .chars()
            .any(|c| badge_join_char(c) || variation_selector_char(c))
    {
        return false;
    }
    // Badge spelling, on the folded token.
    {
        let preserve = fold_view(tok, true);
        let pchars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        let mut idx = 0usize;
        while idx < pchars.len() {
            if !badge_join_char(pchars[idx]) {
                idx += 1;
                continue;
            }
            let badge_start = idx;
            while idx < pchars.len() && badge_join_char(pchars[idx]) {
                idx += 1;
            }
            let badge_end = idx;
            // The join run after the badge includes
            // decoded whitespace (`colleague★%20+a …`
            // like `colleague★ +a …`): an encoded
            // boundary is a boundary, never a wall the
            // chain stops at and spins on.
            while idx < pchars.len() && !label_core_char(pchars[idx]) {
                idx += 1;
            }
            if badge_start == 0
                || idx >= pchars.len()
                || !pchars[..badge_start].iter().any(|c| label_core_char(*c))
            {
                continue;
            }
            // Chain segment cores to the token's end,
            // across join and decoded-whitespace runs
            // alike (`colleague★+a%20+b …` like the
            // spaced segment tokens); a non-segment
            // core is the value and disarms this split
            // (`colleague★+a%20menu …`), a credential
            // core is judged by the glued judgement.
            // Strict progress: an empty core breaks,
            // never re-enters.
            let first_core_start = idx;
            let mut segments = 0usize;
            let mut tail = false;
            loop {
                let core_start = idx;
                while idx < pchars.len() && label_core_char(pchars[idx]) {
                    idx += 1;
                }
                if idx == core_start || !segment_shaped_core(&pchars[core_start..idx]) {
                    break;
                }
                segments += 1;
                while idx < pchars.len() && !label_core_char(pchars[idx]) {
                    idx += 1;
                }
                if idx >= pchars.len() {
                    tail = true;
                    break;
                }
            }
            if !tail || segments == 0 {
                continue;
            }
            // ANSI escape tail, as in the glued
            // judgement: sentinel alone before a
            // bracketed digit segment.
            if pchars[badge_start..badge_end].iter().all(|c| *c == '\u{1}')
                && pchars.get(badge_end) == Some(&'[')
                && pchars[first_core_start].is_ascii_digit()
            {
                continue;
            }
            let symbol_only = pchars[badge_start..]
                .iter()
                .filter(|c| !label_core_char(**c))
                .all(|c| symbol_badge_char(*c) || !badge_join_char(*c));
            if symbol_only {
                let label_lower: String = pchars[..badge_start]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let metadata_or_key = core_runs(&label_chars).iter().any(|run| {
                    let run: String = run.iter().collect();
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(&run)
                });
                if !metadata_or_key && prose_decorated_core(&label_lower) {
                    continue;
                }
            }
            return true;
        }
    }
    // Variation-selector spelling, on the decoded
    // token: the fold drops the selector, so a
    // selector between cores is internal decoration
    // to the boundary judgement — but a segment core
    // after it is the badge-armed tail above
    // (`colleague\u{fe0f}+a …` like
    // `colleague★+a …`); a value core after it
    // (`pass\u{fe0f}word …`,
    // `colleague\u{fe0f}+menu …`) stands.
    if tok.contains(['%', '&', '\\']) || tok.chars().any(variation_selector_char) {
        let dchars = decoded_chars(tok);
        let mut idx = 0usize;
        while idx < dchars.len() {
            if !variation_selector_char(dchars[idx]) {
                idx += 1;
                continue;
            }
            let mut badge_start = idx;
            while badge_start > 0
                && !dchars[badge_start - 1].is_alphanumeric()
                && !dchars[badge_start - 1].is_whitespace()
            {
                badge_start -= 1;
            }
            // Decoded whitespace in the run after the
            // selector is a boundary the chain sees
            // through, like the badge spelling above
            // (`colleague\u{fe0f}+a%20…`); strict
            // progress, an empty core breaks.
            while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                idx += 1;
            }
            if badge_start == 0
                || idx >= dchars.len()
                || !dchars[..badge_start].iter().any(|c| c.is_alphanumeric())
            {
                continue;
            }
            let mut segments = 0usize;
            let mut tail = false;
            loop {
                let core_start = idx;
                while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if idx == core_start {
                    break;
                }
                let core: Vec<char> = dchars[core_start..idx]
                    .iter()
                    .filter_map(|c| supplement_fold_preserve_case(*c))
                    .collect();
                if !segment_shaped_core(&core) {
                    break;
                }
                segments += 1;
                while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if idx >= dchars.len() {
                    tail = true;
                    break;
                }
            }
            if !tail || segments == 0 {
                continue;
            }
            let symbol_only = dchars[badge_start..]
                .iter()
                .filter(|c| !c.is_alphanumeric())
                .all(|c| {
                    variation_selector_char(*c)
                        || combining_mark_char(*c)
                        || supplement_fold(*c)
                            .is_some_and(|f| symbol_badge_char(f) || !badge_join_char(f))
                });
            if symbol_only {
                let label_lower: String = dchars[..badge_start]
                    .iter()
                    .filter_map(|c| supplement_fold(*c))
                    .collect();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let metadata_or_key = core_runs(&label_chars).iter().any(|run| {
                    let run: String = run.iter().collect();
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(&run)
                });
                if !metadata_or_key && prose_decorated_core(&label_lower) {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

/// Is a decoded character a wildcard letter — a
/// non-ASCII letter whose identity the fold cannot
/// pin to one ASCII letter (`é` in `ébcd.`, a Greek
/// or CJK letter), rather than a compatibility
/// spelling of an ASCII letter (fullwidth, circled,
/// mathematical alphanumeric) or a spacing modifier
/// letter carrying separator class? A wildcard-
/// bearing core is credential material at any length
/// in the segment slot, like its `?`-spelled form
/// (`?abcd`, `abcd?`): the fold's diacritic table
/// (`é` → `e`) is for key matching, and letting it
/// also turn a decorated core into an ordinary
/// 4-char word (`ébcd.` standing where `?bcd.`
/// judges) was a length-table expiry. The cost is
/// foreign-prose over-redaction in that slot only
/// (`colleague café. …` judges; `café menu`,
/// `café=menu` stand by their own judgements).
fn wildcard_letter_char(c: char) -> bool {
    !c.is_ascii()
        && c.is_alphabetic()
        && !matches!(c,
            '\u{2b0}'..='\u{2ff}'
            | '\u{1d2c}'..='\u{1d6a}'
            | '\u{a700}'..='\u{a71f}'
            | '\u{a788}'..='\u{a78a}'
            | '\u{24b6}'..='\u{24e9}'
            | '\u{ff21}'..='\u{ff3a}'
            | '\u{ff41}'..='\u{ff5a}'
            | '\u{1d400}'..='\u{1d6a5}')
}

/// Is a folded character label core material — an
/// alphanumeric or wildcard letter the fold pinned
/// the label's identity to? Symbol/emoji, private-use
/// (folded to the format sentinel), and enclosing-mark
/// material after the last core character is a
/// trailing badge segment in spaced-label judgement
/// (`colleague★ …`, `host🔑 …`,
/// `colleague\u{e000} …`, `colleague\u{20e3} …`
/// arm like `colleague# …`), never part of the core
/// a plain follower stands behind; leading/internal
/// symbol material and a symbol-only label keep their
/// identity (`★ab …`, `🔑 …` are bare labels,
/// `🔑: …` awaits its value).
fn label_core_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '?'
}

/// Is a folded character label material — part of a
/// label's identity rather than separator material?
/// Alphanumeric and wildcard letters, plus symbol/
/// emoji material (`🔑=…`, `★=…`, `★ab=…` leaked
/// whole while `ab★=…` judged: the label scan knew
/// only ASCII/wildcard material). Separator blocks
/// (modifier letters, general/CJK punctuation, math
/// operators carrying the colon class) are not
/// material; every other non-ASCII character is.
/// Sentence punctuation in any script (`。`, `«»`,
/// `、`) is separator material, never label identity:
/// a prose word it decorates (`results。`,
/// `«results»`) is the same word as its ASCII-
/// punctuated spelling (`results.`, `"results"`).
/// Trailing symbol material after a core is judged
/// as a badge segment in the spaced-label pass (see
/// `label_core_char`); this predicate still names
/// the material a joined label carries.
fn label_material_char(c: char) -> bool {
    if c.is_ascii_alphanumeric() || c == '?' {
        return true;
    }
    if c.is_ascii() || c.is_whitespace() || c.is_control() || sentence_punctuation_char(c) {
        return false;
    }
    !matches!(c,
        '\u{a1}'..='\u{bf}'
        | '\u{2b0}'..='\u{2ff}'
        | '\u{2000}'..='\u{206f}'
        | '\u{2200}'..='\u{22ff}'
        | '\u{1d2c}'..='\u{1d6a}'
        | '\u{a700}'..='\u{a71f}'
        | '\u{a788}'..='\u{a78a}'
        | '\u{3000}'..='\u{303f}'
        | '\u{fe10}'..='\u{fe6f}'
        | '\u{ff01}'..='\u{ff0f}'
        | '\u{ff1a}'..='\u{ff20}'
        | '\u{ff3b}'..='\u{ff40}'
        | '\u{ff5b}'..='\u{ff65}')
}

/// Is a folded character assignment-class separator
/// material (`=`, `:`, fullwidth percent, or a
/// colon-like spelling: modifier/fullwidth/math
/// punctuation)? Judged by category — non-ASCII
/// punctuation between label and value carries the
/// colon class wherever it sits (firewall lesson);
/// slash/at and the ASCII compound joins (`+`, `%`,
/// `~`, `#`, `|`) keep their own classes, and symbol
/// material is label material, not a separator.
fn assignment_separator_char(c: char) -> bool {
    matches!(c, '=' | ':' | '％' | '\u{2a74}')
        || matches!(c, '\u{2b0}'..='\u{2ff}' | '\u{1d2c}'..='\u{1d6a}' | '\u{a700}'..='\u{a71f}' | '\u{a788}'..='\u{a78a}')
        // Sentence punctuation joined between label and
        // value carries the separator class in any
        // script (`colleague。…`, `colleague«…`,
        // `colleague⸮…` judge like `colleague:…`); a
        // trailing sentence mark after a prose word is
        // not an assignment awaiting a value (spaced-
        // label judgement below), and slash/at
        // spellings keep their path/userinfo class.
        || (sentence_punctuation_char(c)
            && !c.is_ascii()
            && !matches!(c, '⁄' | '／' | '∕' | '＠'))
        || (!c.is_ascii()
            && !c.is_alphanumeric()
            && !c.is_whitespace()
            && !label_material_char(c)
            && !matches!(c, '⁄' | '／' | '∕' | '＠'))
}

/// Placement material around a separator or value
/// (brackets, quotes, sentence punctuation in any
/// script, control/format sentinel): it neither
/// joins nor separates by itself.
fn placement_char(c: char) -> bool {
    // `?` is a wildcard letter in folded spelling
    // (`同事:` folds to `??:`), never placement
    // material trimming a label core.
    c.is_control() || (c != '?' && sentence_punctuation_char(c))
}

/// Does a folded label carry label material anywhere
/// (compound labels judge by their whole spelling;
/// separator-only prefixes are not labels)?
fn label_has_material(label: &str) -> bool {
    label.chars().any(label_material_char)
}

/// Does a folded segment name a secret key? Exact match,
/// wildcard letters matching any key letter, or a compound
/// segment ending in a key name (`dbpassword`, `xpin`,
/// `myotp`, a long qualifier before `password`): judgement
/// by suffix category at any key/qualifier length, on
/// chars — a folded segment may still carry multibyte
/// separator material (`y∷a123` as a label word), and
/// byte-slicing it by key length panicked inside a char.
fn supplement_key_segment(folded: &str) -> bool {
    let chars: Vec<char> = folded.chars().collect();
    if chars.is_empty() {
        return false;
    }
    SUPPLEMENT_KEYS.iter().any(|key| {
        let key_chars: Vec<char> = key.chars().collect();
        chars.len() >= key_chars.len()
            && chars[chars.len() - key_chars.len()..]
                .iter()
                .zip(key_chars.iter())
                .all(|(a, b)| *a == '?' || a == b)
    })
}

/// Bare words whose secret-key suffix is prose, not a
/// key (`monkey business`, `author notes`): the word
/// stands by follower shape, never exempting a
/// credential-shaped follower whole.
const PROSE_EXCEPTION_WORDS: &[&str] =
    &["monkey", "turnkey", "hockey", "donkey", "turkey", "author"];

/// Bare-word key judgement for a label's first word:
/// compound suffixes count (`xpin <secret>`,
/// `dbpassword <secret>` refuse), but a prose-exception
/// word is not a credential label by itself. The joined
/// spelling (`monkey-<secret>`) keeps the fail-closed
/// joined judgement through `supplement_key_segment`.
fn supplement_bare_key_word(folded: &str) -> bool {
    !PROSE_EXCEPTION_WORDS.contains(&folded) && supplement_key_segment(folded)
}

/// Is a folded character a pure assignment spelling —
/// an equals/colon glyph itself (ASCII, fullwidth
/// percent, modifier-letter colon/equals, math ratio/
/// proportion/colon-equals, presentation/small colon/
/// equals) rather than separator material in the same
/// blocks (`˂`, `˃`, `∀`, tone marks, variation
/// selectors) or quote/badge/general punctuation
/// (`»`, `·`, `“`, `›`)? The broad assignment category
/// above judges generic labels joined by any non-ASCII
/// punctuation; the exact-metadata exemption is the
/// narrow documented chief call, so only the pinned
/// pure spellings keep it: a metadata key followed by
/// any other separator token (`host ˂: …`, `host ∀: …`,
/// `host»: …`, `host·=…`) carries a trailing segment
/// and is a generic label, like `host-: …`, never the
/// exact key. Benign values still stand by value
/// judgement either way.
fn pure_assignment_char(c: char) -> bool {
    matches!(
        c,
        '=' | ':'
            | '％'
            | '\u{2d0}'
            | '\u{2f8}'
            | '\u{a789}'
            | '\u{a78a}'
            | '\u{2236}'
            | '\u{2237}'
            | '\u{2254}'
            | '\u{2255}'
            | '\u{2a74}'
            | '\u{fe13}'
            | '\u{fe30}'
            | '\u{fe55}'
            | '\u{fe66}'
    )
}

/// Is a separator run a pure assignment spelling?
/// Placement material after the assignment separator
/// is value placement (`host=[…]`, the pinned metadata
/// spelling); placement or quote/badge material before
/// it is a label segment (`host]=…`, `host»=…`).
fn pure_assignment_run(run: &[char]) -> bool {
    let mut seen_pure = false;
    for c in run {
        if pure_assignment_char(*c) {
            seen_pure = true;
        } else if !(seen_pure && placement_char(*c)) {
            return false;
        }
    }
    seen_pure
}

/// Generic plain-value judgement shared by joined and
/// spaced labels, whatever the label script/shape: a
/// non-prose alphanumeric value is credential material
/// when long (any plain value), short identity-shaped
/// (2–3 chars, `alice:bb` / `colleague=bb`), or
/// mixed/upper-case at 4 chars (`a1b2`, `ZZAB`).
/// Ordinary 4-char words (`menu`, `pass`) and prose
/// values (`paris`, `rotation`) stand by value
/// judgement, not by label script.
///
/// The plain core of a generic value: leading separator/
/// placement material (`colleague=-<secret>`,
/// `colleague=[<secret>]`) is not part of the value,
/// but a slash/at lead is path/userinfo shape, judged
/// by its own classes, never stripped into a value.
fn generic_value_core(value: &str) -> String {
    value
        .trim_start_matches(|c: char| {
            !c.is_ascii_alphanumeric() && c != '?' && !matches!(c, '/' | '@' | '／' | '＠')
        })
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '?')
        .collect()
}

/// Judgement statistics of one plain core segment:
/// length, alpha/digit/upper-or-wildcard presence, and
/// prose-word standing. Computed once per segment so
/// a separator-chain token (`=-`×n before a value)
/// judges every split in linear time, never rescanning
/// the separator run or the core per split.
#[derive(Clone, Copy, Default)]
struct CoreStats {
    len: usize,
    has_alpha: bool,
    has_digit: bool,
    has_upper: bool,
    prose: bool,
}

fn core_stats(chars: &[char]) -> CoreStats {
    let mut stats = CoreStats {
        len: chars.len(),
        ..CoreStats::default()
    };
    for c in chars {
        stats.has_alpha |= c.is_ascii_alphabetic() || *c == '?';
        stats.has_digit |= c.is_ascii_digit();
        stats.has_upper |= c.is_ascii_uppercase() || *c == '?';
    }
    if stats.len <= 16 {
        // Prose standing is case-insensitive: a badge
        // value (`protected) · SAMPLE DATA`) is the same
        // prose word as its lowercase spelling, in every
        // sink — joined `colleague=SAMPLE` already stood
        // through ordinary-value protection.
        let core: String = chars.iter().collect::<String>().to_ascii_lowercase();
        stats.prose = supplement_tail_is_prose(&core);
    }
    stats
}

fn generic_credential_stats(stats: CoreStats) -> bool {
    if stats.len < 2 || stats.prose || !stats.has_alpha {
        return false;
    }
    stats.len >= 5 || stats.len <= 3 || (stats.len == 4 && (stats.has_digit || stats.has_upper))
}

fn generic_credential_value(value: &str) -> bool {
    let core = generic_value_core(value);
    generic_credential_stats(core_stats(&core.chars().collect::<Vec<_>>()))
}

/// Credential judgement for a chained assignment split
/// (a later separator in the same token, or a label
/// already carrying one: `colleague:host=<secret>`,
/// `host=server=<secret>`): the value must be
/// credential-shaped beyond short-identity length, so
/// benign chains keep standing (`theme=dark=1a`,
/// `a:b:c`) while a long tail cannot hide behind an
/// earlier innocent split.
fn chained_credential_value(value: &str) -> bool {
    generic_credential_value(value) && generic_value_core(value).len() >= 4
}

fn chained_credential_stats(stats: CoreStats) -> bool {
    generic_credential_stats(stats) && stats.len >= 4
}

/// Prose words that keep a joined/assignment form
/// innocent (`password-rotation`, `secret.txt`,
/// `token-ring`): a tail naming a topic, not a value.
/// Anything else joined to a secret key is credential
/// material (fail closed; benign over-redaction of an
/// unlisted prose word is the documented chief-call
/// cost, a leaked tail is not).
const PROSE_WORDS: &[&str] = &[
    "rotation",
    "business",
    "solution",
    "policy",
    "update",
    "change",
    "manager",
    "entry",
    "ring",
    "reset",
    "recovery",
    "check",
    "audit",
    "hygiene",
    "expiry",
    "expiration",
    "age",
    "strength",
    "txt",
    "md",
    "json",
    "yaml",
    "toml",
    "csv",
    "pdf",
    "png",
    "jpg",
    "zip",
    "tar",
    "token",
    "education",
    "file",
    "files",
    "dir",
    "path",
    "name",
    "id",
    "type",
    "status",
    "mode",
    "list",
    "info",
    "help",
    "guide",
    "docs",
    "documentation",
    "history",
    "log",
    "logs",
    "backup",
    "restore",
    "snapshot",
    "point",
    "points",
    "provider",
    "service",
    "system",
    "user",
    "users",
    "account",
    "login",
    "auth",
    "security",
    "privacy",
    "settings",
    "config",
    "configuration",
    "management",
    "administration",
    "admin",
    "support",
    "center",
    "centre",
    "page",
    "pages",
    "form",
    "field",
    "fields",
    "input",
    "prompt",
    "dialog",
    "window",
    "screen",
    "view",
    "display",
    "text",
    "label",
    "title",
    "description",
    "detail",
    "details",
    "summary",
    "note",
    "notes",
    "comment",
    "message",
    "error",
    "warning",
    "alert",
    "notice",
    "event",
    "events",
    "record",
    "records",
    "data",
    "metadata",
    "value",
    "values",
    "key",
    "keys",
    "code",
    "codes",
    "hash",
    "digest",
    "signature",
    "certificate",
    "cert",
    "keyring",
    "report",
    "reports",
    "findings",
    "failed",
    "failure",
    "received",
    "required",
    "available",
    "present",
    "missing",
    "invalid",
    "expired",
    "locked",
    "enabled",
    "disabled",
    "active",
    "inactive",
    "pending",
    "complete",
    "completed",
    "live",
    "quiet",
    "splash",
    "sample",
    "demo",
    "dark",
    "light",
    "glass",
    "points",
    "backup",
    "startup",
    "drive",
    "home",
    "root",
    "host",
    "server",
    "client",
    "local",
    "remote",
    "public",
    "private",
    "internal",
    "external",
    "default",
    "custom",
    "manual",
    "automatic",
    "true",
    "false",
    "weekly",
    "paris",
    "menu",
    "daily",
    "monthly",
    "yearly",
    "hourly",
];

fn supplement_tail_is_prose(tail: &str) -> bool {
    let segments: Vec<&str> = tail
        .split(|c: char| matches!(c, '-' | '_' | '.' | '+' | '/'))
        .filter(|seg| !seg.is_empty())
        .collect();
    !segments.is_empty()
        && segments
            .iter()
            .all(|seg| seg.chars().all(|c| c.is_ascii_alphabetic()) && PROSE_WORDS.contains(seg))
}

/// Segment material in a token between a label and its
/// value: symbol/emoji material, a digit, or any
/// separator material — sentence/placement punctuation
/// and the wildcard/question glyph included (`a,`,
/// `a.`, `(a)`, `?` are segments when their core is
/// segment-shaped; excluding that material class let
/// a punctuation-decorated short core shield the
/// follower where the same core decorated by symbol
/// material judged). Assignment material counts only
/// in the segment-token judgement, where it sits
/// leading or internal in the label part (`:a`, `＝a`
/// spelled `=a`, `％a`); an assignment pair itself is
/// judged by the joined assignment judgement, never
/// as a credential segment token (`colleague:host` is
/// a chained label, not a value). Whether a decorated
/// core is a segment, a credential value, or a
/// decorated prose word is judged by core shape in
/// `segment_token` / `credential_segment_token`, never
/// by the decorating glyph class alone.
fn segment_material_char(c: char, assignment_counts: bool) -> bool {
    if c.is_ascii_digit() {
        return true;
    }
    if c.is_ascii_alphabetic() {
        return false;
    }
    if assignment_separator_char(c) {
        return assignment_counts;
    }
    true
}

/// Sentence/placement punctuation material: the
/// decoration ordinary prose carries (`results.`,
/// `ext4,`, `(demo)`), in any script — judged by
/// Unicode punctuation category (dash, bracket,
/// quote, and other punctuation; connector
/// punctuation like `‿` is a join, not sentence
/// material, and symbol/math material `★`, `©`,
/// `∀`, `˂` is strong segment material, never
/// sentence punctuation). An ASCII-only list let
/// non-ASCII sentence punctuation (`results。`,
/// `«results»`, `results、`) judge a prose word as
/// a credential segment where `results.` /
/// `"results"` stand. It is segment material like
/// any other separator class, but a core decorated
/// only by it (and digits/wildcards) is judged by
/// core shape — a short identity, upper-case, or
/// wildcard-bearing core (`ab.`, `ab。`, `«ab»`,
/// `ZZAB.`, `?abcd`, `ébcd.`) is credential
/// material, a plain prose-shaped word (`results.`,
/// `results。`, `«results»`, `menu.`, `ext4,`)
/// stands.
fn sentence_punctuation_char(c: char) -> bool {
    if c.is_ascii() {
        return matches!(
            c,
            '.' | ',' | ';' | '!' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\''
        );
    }
    // Non-ASCII punctuation-category ranges (dash,
    // bracket, quote, and other punctuation),
    // binary-searched: a linear range scan per
    // character made symbol-token floods quadratic
    // in constant factor.
    const RANGES: &[(u32, u32)] = &[
        (0xa1, 0xa1),
        (0xa7, 0xa7),
        (0xab, 0xab),
        (0xb6, 0xb7),
        (0xbb, 0xbb),
        (0xbf, 0xbf),
        (0x37e, 0x37e),
        (0x387, 0x387),
        (0x55a, 0x55f),
        (0x589, 0x58a),
        (0x5be, 0x5be),
        (0x5c0, 0x5c0),
        (0x5c3, 0x5c3),
        (0x5c6, 0x5c6),
        (0x5f3, 0x5f4),
        (0x609, 0x60a),
        (0x60c, 0x60d),
        (0x61b, 0x61b),
        (0x61d, 0x61f),
        (0x66a, 0x66d),
        (0x6d4, 0x6d4),
        (0x700, 0x70d),
        (0x7f7, 0x7f9),
        (0x830, 0x83e),
        (0x85e, 0x85e),
        (0x964, 0x965),
        (0x970, 0x970),
        (0x9fd, 0x9fd),
        (0xa76, 0xa76),
        (0xaf0, 0xaf0),
        (0xc77, 0xc77),
        (0xc84, 0xc84),
        (0xdf4, 0xdf4),
        (0xe4f, 0xe4f),
        (0xe5a, 0xe5b),
        (0xf04, 0xf12),
        (0xf14, 0xf14),
        (0xf3a, 0xf3d),
        (0xf85, 0xf85),
        (0xfd0, 0xfd4),
        (0xfd9, 0xfda),
        (0x104a, 0x104f),
        (0x10fb, 0x10fb),
        (0x1360, 0x1368),
        (0x1400, 0x1400),
        (0x166e, 0x166e),
        (0x169b, 0x169c),
        (0x16eb, 0x16ed),
        (0x1735, 0x1736),
        (0x17d4, 0x17d6),
        (0x17d8, 0x17da),
        (0x1800, 0x180a),
        (0x1944, 0x1945),
        (0x1a1e, 0x1a1f),
        (0x1aa0, 0x1aa6),
        (0x1aa8, 0x1aad),
        (0x1b5a, 0x1b60),
        (0x1b7d, 0x1b7e),
        (0x1bfc, 0x1bff),
        (0x1c3b, 0x1c3f),
        (0x1c7e, 0x1c7f),
        (0x1cc0, 0x1cc7),
        (0x1cd3, 0x1cd3),
        (0x2010, 0x2027),
        (0x2030, 0x203e),
        (0x2041, 0x2043),
        (0x2045, 0x2051),
        (0x2053, 0x2053),
        (0x2055, 0x205e),
        (0x207d, 0x207e),
        (0x208d, 0x208e),
        (0x2308, 0x230b),
        (0x2329, 0x232a),
        (0x2768, 0x2775),
        (0x27c5, 0x27c6),
        (0x27e6, 0x27ef),
        (0x2983, 0x2998),
        (0x29d8, 0x29db),
        (0x29fc, 0x29fd),
        (0x2cf9, 0x2cfc),
        (0x2cfe, 0x2cff),
        (0x2d70, 0x2d70),
        (0x2e00, 0x2e2e),
        (0x2e30, 0x2e4f),
        (0x2e52, 0x2e5d),
        (0x3001, 0x3003),
        (0x3008, 0x3011),
        (0x3014, 0x301f),
        (0x3030, 0x3030),
        (0x303d, 0x303d),
        (0x30a0, 0x30a0),
        (0x30fb, 0x30fb),
        (0xa4fe, 0xa4ff),
        (0xa60d, 0xa60f),
        (0xa673, 0xa673),
        (0xa67e, 0xa67e),
        (0xa6f2, 0xa6f7),
        (0xa874, 0xa877),
        (0xa8ce, 0xa8cf),
        (0xa8f8, 0xa8fa),
        (0xa8fc, 0xa8fc),
        (0xa92e, 0xa92f),
        (0xa95f, 0xa95f),
        (0xa9c1, 0xa9cd),
        (0xa9de, 0xa9df),
        (0xaa5c, 0xaa5f),
        (0xaade, 0xaadf),
        (0xaaf0, 0xaaf1),
        (0xabeb, 0xabeb),
        (0xfd3e, 0xfd3f),
        (0xfe10, 0xfe19),
        (0xfe30, 0xfe32),
        (0xfe35, 0xfe4c),
        (0xfe50, 0xfe52),
        (0xfe54, 0xfe61),
        (0xfe63, 0xfe63),
        (0xfe68, 0xfe68),
        (0xfe6a, 0xfe6b),
        (0xff01, 0xff03),
        (0xff05, 0xff0a),
        (0xff0c, 0xff0f),
        (0xff1a, 0xff1b),
        (0xff1f, 0xff20),
        (0xff3b, 0xff3d),
        (0xff5b, 0xff5b),
        (0xff5d, 0xff5d),
        (0xff5f, 0xff65),
        (0x10100, 0x10102),
        (0x1039f, 0x1039f),
        (0x103d0, 0x103d0),
        (0x1056f, 0x1056f),
        (0x10857, 0x10857),
        (0x1091f, 0x1091f),
        (0x1093f, 0x1093f),
        (0x10a50, 0x10a58),
        (0x10a7f, 0x10a7f),
        (0x10af0, 0x10af6),
        (0x10b39, 0x10b3f),
        (0x10b99, 0x10b9c),
        (0x10ead, 0x10ead),
        (0x10f55, 0x10f59),
        (0x10f86, 0x10f89),
        (0x11047, 0x1104d),
        (0x110bb, 0x110bc),
        (0x110be, 0x110c1),
        (0x11140, 0x11143),
        (0x11174, 0x11175),
        (0x111c5, 0x111c8),
        (0x111cd, 0x111cd),
        (0x111db, 0x111db),
        (0x111dd, 0x111df),
        (0x11238, 0x1123d),
        (0x112a9, 0x112a9),
        (0x1144b, 0x1144f),
        (0x1145a, 0x1145b),
        (0x1145d, 0x1145d),
        (0x114c6, 0x114c6),
        (0x115c1, 0x115d7),
        (0x11641, 0x11643),
        (0x11660, 0x1166c),
        (0x116b9, 0x116b9),
        (0x1173c, 0x1173e),
        (0x1183b, 0x1183b),
        (0x11944, 0x11946),
        (0x119e2, 0x119e2),
        (0x11a3f, 0x11a46),
        (0x11a9a, 0x11a9c),
        (0x11a9e, 0x11aa2),
        (0x11b00, 0x11b09),
        (0x11c41, 0x11c45),
        (0x11c70, 0x11c71),
        (0x11ef7, 0x11ef8),
        (0x11f43, 0x11f4f),
        (0x11fff, 0x11fff),
        (0x12470, 0x12474),
        (0x12ff1, 0x12ff2),
        (0x16a6e, 0x16a6f),
        (0x16af5, 0x16af5),
        (0x16b37, 0x16b3b),
        (0x16b44, 0x16b44),
        (0x16e97, 0x16e9a),
        (0x16fe2, 0x16fe2),
        (0x1bc9f, 0x1bc9f),
        (0x1da87, 0x1da8b),
        (0x1e95e, 0x1e95f),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Sentence terminator/comma material: full stop,
/// comma, semicolon, danda, and non-inverted
/// question/exclamation marks in any script
/// (`。`, `、`, `։`, `।`, `،`, `؛`, `؟`), judged
/// by Unicode punctuation name category ranges
/// like the sentence-punctuation table. A trailing
/// terminator/comma after a word is prose
/// punctuation (`results。 …`, `colleague、 …`
/// stand), never an assignment awaiting a value.
/// Opening/inverted marks (`¡`, `¿`, `«`) and
/// apostrophe/emphasis marks that double as badge
/// material in trailing position (`՝`, `׳`) are
/// not terminators: unpaired, they are a trailing
/// segment (below).
fn terminator_comma_char(c: char) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0x21, 0x21),
        (0x2c, 0x2c),
        (0x2e, 0x2e),
        (0x3b, 0x3b),
        (0x3f, 0x3f),
        (0x37e, 0x37e),
        (0x55c, 0x55c),
        (0x55e, 0x55e),
        (0x589, 0x589),
        (0x5c3, 0x5c3),
        (0x60c, 0x60c),
        (0x61b, 0x61b),
        (0x61d, 0x61d),
        (0x61f, 0x61f),
        (0x6d4, 0x6d4),
        (0x700, 0x702),
        (0x7f8, 0x7f9),
        (0x964, 0x965),
        (0xf0d, 0xf0e),
        (0xf11, 0xf11),
        (0x104a, 0x104b),
        (0x1362, 0x1364),
        (0x1367, 0x1367),
        (0x166e, 0x166e),
        (0x17d4, 0x17d5),
        (0x1802, 0x1803),
        (0x1808, 0x1809),
        (0x1944, 0x1945),
        (0x203c, 0x203c),
        (0x2047, 0x2049),
        (0x2cf9, 0x2cfb),
        (0x2cfe, 0x2cfe),
        (0x2e3c, 0x2e3c),
        (0x2e49, 0x2e49),
        (0x2e4c, 0x2e4c),
        (0x2e53, 0x2e54),
        (0x3001, 0x3002),
        (0xa4fe, 0xa4ff),
        (0xa60d, 0xa60f),
        (0xa6f3, 0xa6f3),
        (0xa6f5, 0xa6f7),
        (0xa8ce, 0xa8cf),
        (0xaa5d, 0xaa5f),
        (0xfe10, 0xfe12),
        (0xfe14, 0xfe16),
        (0xfe50, 0xfe52),
        (0xfe54, 0xfe54),
        (0xfe56, 0xfe57),
        (0xff01, 0xff01),
        (0xff0c, 0xff0c),
        (0xff0e, 0xff0e),
        (0xff1b, 0xff1b),
        (0xff1f, 0xff1f),
        (0xff61, 0xff61),
        (0xff64, 0xff64),
        (0x10a56, 0x10a57),
        (0x11047, 0x11048),
        (0x110c0, 0x110c1),
        (0x11141, 0x11143),
        (0x111c5, 0x111c6),
        (0x11238, 0x11239),
        (0x1144b, 0x1144d),
        (0x1145a, 0x1145a),
        (0x115c2, 0x115c3),
        (0x11641, 0x11642),
        (0x11944, 0x11944),
        (0x11c41, 0x11c42),
        (0x11f43, 0x11f44),
        (0x16a6e, 0x16a6f),
        (0x16af5, 0x16af5),
        (0x16e97, 0x16e98),
        (0x1bc9f, 0x1bc9f),
        (0x1da87, 0x1da89),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Badge material in a label's trailing segment:
/// any punctuation/symbol material that is not a
/// terminator/comma, in any script — quote, dash,
/// bullet, bracket, editorial, and opening marks
/// (`»`, `«`, `·`, `›`, `•`, `—`, `【】`, `¡`,
/// `¿`, `§`, `¶`, `٪`, `՝`, `׳`), the ASCII /
/// fullwidth-folded spellings of the same class
/// (`#`, `%`, `+`, `-`, `/`, `@`, `^`, `_`, `"`,
/// brackets, `＃`, `％` apart as pure assignment),
/// and symbol/emoji, private-use, and enclosing-mark
/// material attached after the label core
/// (`colleague★ …`, `host🔑 …`, `colleague™ …`,
/// `colleague\u{e000} …`, `colleague\u{20e3} …`).
/// A trailing badge segment after a label
/// (`host» …`, `host« …`, `colleague§ …`,
/// `host· …`, `colleague# …`, `host% …`,
/// `colleague★ …`) is a trailing segment arming
/// its follower, like `host»: …` and the separate
/// segment token (`colleague ★ …`); a paired
/// quote/bracket around a prose word
/// (`«results»`, `【results】`, `"results"`,
/// `point(s) are …`) is placement, judged by the
/// word, so a sentence-punctuation badge paired
/// with leading sentence placement or an internal
/// opening bracket does not arm, while a
/// non-sentence badge arms even after a leading
/// quote (`"colleague# …`) and an unpaired closing
/// badge arms (`colleague) …`). Badge judged only
/// over non-ASCII sentence punctuation let every
/// ASCII badge expire the label (`colleague# …`
/// stood where `colleague« …` judges), and badge
/// judged only over punctuation let every attached
/// symbol badge expire it (`colleague★ …` stood
/// where `colleague ★ …` judges), so badge is
/// judged generatively over the whole material
/// class: pure assignment spellings and
/// non-sentence assignment separators arm outright,
/// everything else arms unless it is
/// terminator/comma prose punctuation, paired
/// placement, or symbol ornament on a decorated
/// prose core (below).
fn badge_material_char(c: char, paired_placement: bool) -> bool {
    pure_assignment_char(c)
        || (assignment_separator_char(c) && !sentence_punctuation_char(c))
        || (!terminator_comma_char(c) && !(paired_placement && sentence_punctuation_char(c)))
}

/// Symbol-badge material in a trailing segment:
/// symbol/emoji, private-use (the format sentinel
/// it folds to), enclosing-mark, and kin material
/// the label scan carries as identity — everything
/// in the suffix after the last core character that
/// is label material without being core, plus the
/// format sentinel. Punctuation badge material
/// (`#`, `»`, `:`) is not symbol ornament: it arms
/// even on a prose core (`menu# …`, `menu» …`,
/// `menu:★ …` judge), where a symbol suffix on a
/// decorated prose word is ornament (`menu★ …`,
/// `results★ …` stand like `★menu …`).
fn symbol_badge_char(c: char) -> bool {
    c == '\u{1}' || (label_material_char(c) && !label_core_char(c))
}

/// Badge material joining a label to a glued value
/// (`colleague★hunterx`, `colleague#hunterx`,
/// `colleague«hunterx`, `colleague🔑hunterx`):
/// badge material of any category that is not an
/// assignment separator (judged by the joined
/// assignment judgement), a compound join
/// (`colleague+hunterx`, `colleague-hunterx`,
/// `colleague_hunterx` keep their compound-word
/// class), a path/userinfo join (`colleague/…`,
/// `colleague@…`), or terminator/comma prose
/// punctuation (`colleague.hunterx` is a decorated
/// word, like `results.`), an apostrophe
/// (`o'clock`, `don't` are contractions, never a
/// label glued to a value), a conjunction join
/// (`fish&amp;chips`), whitespace spelled encoded
/// (`hello%20world` is two words), or opening
/// placement around the value (`host=[…]` is the
/// pinned metadata spelling, `SUM(A1)` a formula,
/// `colleague"hunterx` a quoted value; the closing
/// badge `colleague)hunterx` / `colleague»hunterx`
/// is a trailing segment glued to the value). A
/// badge joining label
/// to value judges like the same badge trailing
/// the label before a spaced value
/// (`colleague★ hunterx`); judging only the spaced
/// spelling let the glued spelling stand whole.
fn badge_join_char(c: char) -> bool {
    !label_core_char(c)
        && !c.is_whitespace()
        && badge_material_char(c, false)
        && !assignment_separator_char(c)
        && !matches!(
            c,
            '-' | '_'
                | '+'
                | '/'
                | '%'
                | '~'
                | '|'
                | '@'
                | '&'
                | '('
                | '['
                | '{'
                | '<'
                | '"'
                | '\''
                | '\u{2019}'
        )
}

/// Badge material leading a label (`★colleague …`,
/// `#colleague …`, `«colleague …`,
/// `🔑colleague …`): badge material of any
/// category that is not a compound/path/userinfo/
/// conjunction join leading an ordinary segment
/// (`+menu …`, `/.snapshots …`, `@colleague …`,
/// `~colleague …`, `_colleague …` keep their
/// segment class; they arm only through a trailing
/// assignment separator, `+host: …`), and not
/// whitespace spelled encoded. Opening placement
/// unpaired (`(colleague …`, `"colleague …`) is a
/// leading badge segment; paired placement and
/// symbol ornament on a prose core stand by the
/// caller's judgement.
fn leading_badge_char(c: char, paired_placement: bool) -> bool {
    !label_core_char(c)
        && !c.is_whitespace()
        && badge_material_char(c, paired_placement)
        && !matches!(
            c,
            '-' | '_' | '+' | '/' | '%' | '~' | '|' | '@' | '&' | '^' | '\\'
        )
}

/// Split a token's preserve-case folded chars into the
/// part before a trailing assignment/placement run
/// and that run. The run is the token's assignment
/// spelling (`★abc:`, `ab:`), never part of the core;
/// placement material in it (`ab)`, `ab):`) is still
/// decoration of the core and counts as segment
/// material, where trimming it whole let a
/// placement-decorated core shield its follower.
fn segment_token_parts(chars: &[char]) -> (&[char], &[char]) {
    let mut end = chars.len();
    while end > 0 && (assignment_separator_char(chars[end - 1]) || placement_char(chars[end - 1])) {
        end -= 1;
    }
    (&chars[..end], &chars[end..])
}

/// Alphanumeric core runs of a folded token part, in
/// order (wildcard letters count as letters).
fn core_runs(chars: &[char]) -> Vec<&[char]> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_alphanumeric() || chars[i] == '?' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '?') {
                i += 1;
            }
            runs.push(&chars[start..i]);
        } else {
            i += 1;
        }
    }
    runs
}

/// A decorated prose core: every core run is a prose
/// word or a single-letter segment beside one
/// (`menu★`, `results★`, `point(s)★`, `menu-a★`,
/// `results-menu★` are decorated ordinary words,
/// like `★menu` / `.menu` in segment position, and
/// a symbol suffix on them is ornament, never a
/// label awaiting its value). A non-prose core
/// (`colleague★`, `abcd★`, `café★`, `well★`) is a
/// label the badge arms, and a metadata or secret-key
/// core (`host★`, `theme★`, `key★`, `token★`) is a
/// label by definition however prose-shaped its
/// spelling — the caller overrides those. A lone
/// single-letter core (`a★`, `x★`) is a short label,
/// never decorated prose.
fn prose_decorated_core(label_part: &str) -> bool {
    // Allocation-free run scan: this runs per
    // symbol-badged token, floods included.
    let mut any_prose = false;
    let mut run_start: Option<usize> = None;
    let mut check_run = |run: &str| -> bool {
        if run.len() <= 1 {
            return true;
        }
        let prose = run.bytes().all(|b| b.is_ascii_alphabetic()) && PROSE_WORDS.contains(&run);
        any_prose |= prose;
        prose
    };
    for (idx, c) in label_part.char_indices() {
        if label_core_char(c) {
            run_start.get_or_insert(idx);
        } else if let Some(start) = run_start.take() {
            if !check_run(&label_part[start..idx]) {
                return false;
            }
        }
    }
    if let Some(start) = run_start {
        if !check_run(&label_part[start..]) {
            return false;
        }
    }
    any_prose
}

/// An ordinary alphabetic run: a prose word, or a plain
/// 4-char lowercase word (`menu`, `well`, `data`) —
/// the value judgement's ordinary category. A token
/// whose core run is ordinary is a decorated ordinary
/// word (`★menu`, `.menu`, `menu.a`, `well-known`,
/// `point(s)`), never a segment arming the next
/// token; an ordinary run after a short segment core
/// joined by sentence punctuation (`a.menu`,
/// `a.data`, `1.menu`) does not disarm it — the
/// short segment already armed, and letting any
/// ordinary run anywhere in the token expire the
/// chain let `a.menu` shield its follower where
/// `.a` / `a.` / `a.bcd` judge. A compound join
/// makes the ordinary run part of the token's core
/// (`a-menu`, `x-host`, `a-b-menu` stand as compound
/// words, like `well-known`).
fn ordinary_alpha_run(run: &[char]) -> bool {
    if !run.iter().all(|c| c.is_ascii_alphabetic() || *c == '?')
        || run.iter().any(|c| c.is_ascii_uppercase())
    {
        return false;
    }
    if run.len() == 4 {
        return true;
    }
    let word: String = run.iter().collect::<String>().to_ascii_lowercase();
    supplement_tail_is_prose(&word)
}

/// A segment token between a label and its value
/// (`colleague ★ …`, `host 🔑 …`, `host +a …`,
/// `host 1 …`, `host »a …`, `colleague .a …`,
/// `colleague: ? …`, `colleague a.menu …`,
/// `colleague 1.menu …`): segment material with no
/// value-shaped core — the first core run is empty, a
/// single character, or digit-only. An ordinary run
/// disarms only when it is the token's core
/// (`.menu`, `★menu`, `menu.a`, `well-known`, and
/// compound-joined `a-menu` / `x-host` stand); after
/// a short segment core joined by sentence
/// punctuation (`a.menu`, `a.bcde`, `a.data`,
/// `1.menu`) it is a second run the segment already
/// armed past, never a shield.
/// Judgement is by material/value
/// category, never by glyph class or a trailing colon:
/// the same token with a colon (`host ★: …`) already
/// judged as a label awaiting its value, and ASCII/
/// badge separator tokens (`host + …`, `host » …`)
/// already armed as separator-only tokens. Sentence/
/// placement punctuation and `?` are segment material
/// like any other class (`colleague: .a …`,
/// `colleague ? …`, `colleague: hunterx ? …` keep
/// arming), judged by the short core they decorate,
/// never excluded by glyph. A plain alphabetic word
/// (`colleague menu …`, `colleague a …`) carries no
/// segment material and does not arm; benign
/// followers stand by value judgement
/// (`colleague ★ menu`, `colleague . menu`).
/// A segment-shaped core (`a`, `1`, `123`, `?`): the
/// first core of a segment token, with no
/// value-shaped core of its own. Judged by core shape
/// alone, like `segment_token`'s first run — a short
/// segment a badge already armed past must not expire
/// the chain before the value core behind it
/// (`colleague★+a+hunterx` like `colleague★ +a
/// hunterx`), where an ordinary core disarms it
/// (`colleague★+menu+hunterx`).
fn segment_shaped_core(chars: &[char]) -> bool {
    chars.len() <= 1 || chars.iter().all(|c| c.is_ascii_digit())
}

fn segment_token(chars: &[char]) -> bool {
    let (part, trailing) = segment_token_parts(chars);
    // Trailing sentence punctuation is decoration of
    // the core (`a。`, `a、`, `a»`), like placement
    // material (`a)`): trimming it whole let a short
    // core spelled with a non-ASCII sentence mark
    // shield its follower where `a.` arms.
    let material = part.iter().any(|c| segment_material_char(*c, true))
        || trailing.iter().any(|c| {
            (placement_char(*c) || sentence_punctuation_char(*c)) && !pure_assignment_char(*c)
        });
    if !material {
        return false;
    }
    let runs = core_runs(part);
    let first_segment_shaped = match runs.first() {
        None => true,
        Some(run) => run.len() <= 1 || run.iter().all(|c| c.is_ascii_digit()),
    };
    if !first_segment_shaped || runs.first().is_some_and(|run| ordinary_alpha_run(run)) {
        return false;
    }
    // Compound-joined ordinary word (`a-menu`,
    // `x-host`, `a-b-menu`, `1-menu`): every join in
    // the token is a compound join and a later run is
    // ordinary, so the ordinary run is part of the
    // token's core. A sentence-punctuation join
    // (`a.menu`, `a。menu`) is segment material the
    // short core already armed past.
    let compound_ordinary = runs.len() > 1
        && runs[1..].iter().any(|run| ordinary_alpha_run(run))
        && part
            .iter()
            .filter(|c| !(c.is_ascii_alphanumeric() || **c == '?'))
            .all(|c| matches!(c, '-' | '_' | '+' | '/' | '%' | '~' | '#' | '|' | '@'));
    !compound_ordinary
}

/// Is a token's plain core wildcard-bearing — a `?`
/// core letter, or a decoded non-ASCII letter the
/// fold pinned to an ASCII letter for key matching
/// (`ébcd.` folds to the ordinary-looking `ebcd`)?
fn wildcard_bearing_core(folded_preserve: &str, tok: &str) -> bool {
    if generic_value_core(folded_preserve).contains('?') {
        return true;
    }
    // Fast path: a plain ASCII spelling with no
    // encoded-character marker carries no wildcard
    // letter (an encoded spelling `%C3%A9…` still
    // decodes and judges as what it spells).
    if tok.is_ascii() && !tok.contains(['%', '&', '\\']) {
        return false;
    }
    // A combining mark attached to a core letter is
    // wildcard material like the precomposed letter
    // it composes (`e\u{301}bcd.` is `ébcd.`): the
    // fold drops the mark, so the folded core is the
    // ordinary-looking `ebcd`, and asking only for a
    // non-ASCII alphabetic letter let the decomposed
    // spelling stand where the precomposed spelling
    // judges. Judgement is normalization-invariant,
    // over the whole mark category the fold drops,
    // encoded spellings included (`e%CC%81bcd.`).
    let mut attached_letter = false;
    for c in decoded_chars(tok) {
        if combining_mark_char(c) {
            if attached_letter {
                return true;
            }
        } else {
            if wildcard_letter_char(c) {
                return true;
            }
            attached_letter = c.is_alphabetic();
        }
    }
    false
}

/// A credential-shaped segment token (`colleague ★abc
/// …`, `colleague abc★ …`, `colleague a1 …`,
/// `colleague ab-cd …`, `colleague ab. …`,
/// `host abc. …`, `colleague (ab) …`): segment
/// material joined to a credential-shaped first core,
/// judged as the value itself after a bare/metadata
/// label, like the leading-separator spelling
/// (`colleague +ab …`) already was. A plain
/// alphabetic credential word after a bare label
/// (`colleague hunterx …`) carries no segment
/// material and stands as prose. A core decorated
/// only by sentence/placement punctuation, digits,
/// or wildcards is judged by core shape: a short
/// identity core (`ab.`, `abc.`, `?a`, `ab1.`,
/// `ab。`, `«ab»`), an upper-case core (`ZZAB.`), or
/// a wildcard-bearing core at any length (`?abcd`,
/// `abcd?`, `?bcd.`, `ébcd.`, `bécd.`) is credential
/// material — counting only ASCII upper-case beyond
/// the initial letter let a wildcard core judge at
/// length ≤3 and stand at length ≥4 — while a plain
/// prose-shaped word or alphanumeric identifier
/// (`the report shows results.`, `results。`,
/// `«results»`, `filesystem is ext4,`,
/// `provider snapper123`, `colleague .menu …`,
/// `colleague abcd. …`) stands. Assignment/path/
/// userinfo material is its own judgement class
/// (`https://[::1]:8080/path`, `host=server-01`,
/// `ab/cd` stand after a bare label); sentence
/// punctuation carrying assignment class joined
/// (`«ab»`, `ab。`) is decoration, not an assignment
/// pair.
fn credential_segment_token(chars: &[char], folded_preserve: &str, tok: &str) -> bool {
    let (part, trailing) = segment_token_parts(chars);
    if part.iter().any(|c| {
        (assignment_separator_char(*c) && !sentence_punctuation_char(*c)) || matches!(c, '/' | '@')
    }) {
        return false;
    }
    let material: Vec<char> = part
        .iter()
        .copied()
        .filter(|c| segment_material_char(*c, false) || sentence_punctuation_char(*c))
        .chain(
            trailing
                .iter()
                .copied()
                .filter(|c| placement_char(*c) || sentence_punctuation_char(*c)),
        )
        .collect();
    if material.is_empty() {
        return false;
    }
    let core = generic_value_core(folded_preserve);
    let wildcard_bearing = wildcard_bearing_core(folded_preserve, tok);
    if !generic_credential_value(folded_preserve)
        && !(wildcard_bearing
            && core.len() >= 4
            && !core_stats(&core.chars().collect::<Vec<_>>()).prose)
    {
        return false;
    }
    let strong_material = material
        .iter()
        .any(|c| !c.is_ascii_digit() && !sentence_punctuation_char(*c));
    if strong_material {
        return true;
    }
    // Punctuation/digit/wildcard decoration only: the
    // core shape decides, as above. A wildcard-bearing
    // core is credential material at any length. An
    // upper-case core is credential material
    // (`ZZAB.`), a title-case prose word is not
    // (`Btrfs.`, `Paris.` stand): upper-case beyond
    // the initial letter decides. A mixed digit core
    // is credential material (`a1b2.`) unless it is a
    // plain alphanumeric identifier, letters then a
    // digit suffix (`ext4,`, `snapper123` stand).
    if wildcard_bearing || core.len() <= 3 {
        return true;
    }
    let identifier = core
        .find(|c: char| c.is_ascii_digit())
        .is_some_and(|split| {
            split > 0
                && core[..split].chars().all(|c| c.is_ascii_alphabetic())
                && core[split..].chars().all(|c| c.is_ascii_digit())
        });
    !identifier
        && (core.chars().any(|c| c.is_ascii_digit())
            || core.chars().skip(1).any(|c| c.is_ascii_uppercase()))
}

/// A token in preserve-case folded spelling, whole:
/// segment judgement splits off the trailing
/// assignment/placement run itself
/// (`segment_token_parts`), so placement decoration
/// is never trimmed away before it can judge.
fn token_preserve_chars(tok: &str) -> Vec<char> {
    fold_view(tok, true).iter().map(|(_, _, c)| *c).collect()
}

/// Is a token a separator/segment token for aside
/// judgement: separator-only or a segment token? An
/// aside guard skips it like a separator token
/// (`(--demo) ★ it is …`); a credential segment token
/// is a value, never skipped.
fn separator_segment_token(tok: &str) -> bool {
    !label_has_material(&folded_text(tok)) || segment_token(&token_preserve_chars(tok))
}

/// Is a token a separator/segment/credential-segment
/// token for whitespace judgement? Whitespace category
/// before it does not disarm the label
/// (`colleague\n★ …`, `colleague\n+a …`,
/// `colleague\n★abc …` judge like their space
/// spellings). An assignment separator glued to its
/// value is the same trailing segment in joined
/// spelling (`colleague\n:…`, `colleague%0a:…`,
/// `colleague\n+:…` judge like `colleague :…`):
/// whitespace before the separator is not a
/// judgement boundary, whatever side of it the
/// value sits.
fn whitespace_segment_token(tok: &str) -> bool {
    if separator_segment_token(tok) {
        return true;
    }
    let preserve_chars = token_preserve_chars(tok);
    if let Some(first_core) = preserve_chars.iter().position(|c| label_core_char(*c)) {
        if first_core > 0
            && preserve_chars[..first_core]
                .iter()
                .any(|c| assignment_separator_char(*c))
        {
            return true;
        }
    }
    let preserve: String = preserve_chars.iter().collect();
    credential_segment_token(&preserve_chars, &preserve, tok)
}

/// One supplement pass over a single whitespace-delimited
/// token: redact the tail of a secret-key segment joined
/// by `-_.+` (the joins the foundation treats as prose),
/// in URL/path context or with a credential-shaped tail,
/// and of a non-ASCII-folded key segment joined by any
/// separator. The kept prefix is the original spelling up
/// to and including the separator run; everything from
/// the tail on is replaced, so a prefix carrying earlier
/// material (`https://user:pass@host/password-secret`)
/// cannot shield the joined tail (the old `prefix_clean`
/// expiry), and the foundation pass still judges the
/// prefix itself.
fn supplement_token(tok: &str) -> String {
    // Folded view with original byte spans; encoded
    // spellings judge as the character they spell.
    let view = fold_view(tok, false);
    let text: String = view.iter().map(|(_, _, c)| *c).collect();
    let chars: Vec<char> = text.chars().collect();
    let url_context = tok.contains(['/', '@', '?', '#', '&', ';']) || tok.contains("://");
    // Generic assignment/identity judgement (services /
    // firewall lesson): a label joined by an assignment
    // separator to a credential-shaped plain value
    // (`colleague=hunterx`, `alice:bb`, `café=ZZSECRETZZ`,
    // `colleague1=…`, `colleague-x=…`, `colleagueː…`,
    // `colleague=…/path`) is a credential pair, not
    // config — whatever the label script/shape or the
    // separator spelling. The label is the whole prefix
    // before the separator, judged generatively over
    // compound-separator category: `x+host=…`, `x/host=…`,
    // `x%host=…`, `x~host=…`, encoded joins
    // (`x%2dhost=…`), symbol material (`🔑=…`, `★ab=…`),
    // and trailing empty segments (`host-=…`, `host.=…`)
    // are generic labels, never the exact-metadata
    // exemption a segment or a trimmed label would
    // inherit. Every assignment split in the token is
    // judged (a chained tail cannot hide behind an
    // earlier innocent split); metadata keys and prose/
    // ordinary values stand by value judgement (see
    // `protect_ordinary_assignments`).
    {
        let preserve = fold_view(tok, true);
        let preserve_chars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        // Core-run statistics and next-core/barrier
        // lookups, precomputed once: judging each split
        // by rescanning its separator run and value core
        // is quadratic on a separator-chain flood
        // (`=-`×n before one long value).
        let n = preserve_chars.len();
        let mut run_stats: Vec<Option<CoreStats>> = vec![None; n];
        let mut core_starts: Vec<usize> = Vec::new();
        {
            let mut i = 0usize;
            while i < n {
                if preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?' {
                    let start = i;
                    while i < n
                        && (preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?')
                    {
                        i += 1;
                    }
                    run_stats[start] = Some(core_stats(&preserve_chars[start..i]));
                    core_starts.push(start);
                } else {
                    i += 1;
                }
            }
        }
        let mut next_core: Vec<Option<usize>> = vec![None; n + 1];
        for i in (0..n).rev() {
            next_core[i] = if preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?'
            {
                Some(i)
            } else {
                next_core[i + 1]
            };
        }
        let mut barrier_prefix: Vec<usize> = vec![0; n + 1];
        for i in 0..n {
            barrier_prefix[i + 1] = barrier_prefix[i]
                + usize::from(matches!(preserve_chars[i], '/' | '@' | '／' | '＠'));
        }
        // Final core of a short-segment chain, per core
        // start, precomputed right to left: a segment
        // core after an assignment separator
        // (`colleague«+a+hunterx`, `colleague:+a+hunterx`
        // like `colleague: +a hunterx`) does not expire
        // the pair before the value behind it, an
        // ordinary core disarms it
        // (`colleague:a+menu+hunterx`), a slash/at
        // barrier keeps its path/userinfo class
        // (`colleague:a/hunterx`), and a second
        // assignment separator in the join is a chained
        // split judged by chained value shape, never a
        // segment hop (`backup:x,"=cmd`, `a:b:c` stand;
        // the later split itself still judges a long
        // tail). Judging each split by rescanning its
        // segment chain is quadratic on a segment-chain
        // flood.
        let mut assignment_prefix: Vec<usize> = vec![0; n + 1];
        for i in 0..n {
            assignment_prefix[i + 1] =
                assignment_prefix[i] + usize::from(assignment_separator_char(chars[i]));
        }
        let mut final_core: Vec<Option<usize>> = vec![None; n];
        for &start in core_starts.iter().rev() {
            let stats = run_stats[start].unwrap_or_default();
            let segment = stats.len <= 1 || (stats.has_digit && !stats.has_alpha);
            let end = start + stats.len;
            final_core[start] = if segment {
                match next_core[end] {
                    Some(next)
                        if barrier_prefix[next] == barrier_prefix[end]
                            && assignment_prefix[next] == assignment_prefix[end] =>
                    {
                        final_core[next].or(Some(next))
                    }
                    _ => Some(start),
                }
            } else {
                Some(start)
            };
        }
        let mut seen_assignment = false;
        let mut label_material = false;
        let mut idx = 0usize;
        while idx < chars.len() {
            if !assignment_separator_char(chars[idx]) {
                label_material |= label_material_char(chars[idx]);
                idx += 1;
                continue;
            }
            // Separator run: assignment material plus
            // placement (`colleague:=[…]`), never the
            // compound joins — `https://…` keeps its
            // slash class and is not a generic pair.
            let sep_start = idx;
            while idx < chars.len()
                && (assignment_separator_char(chars[idx]) || placement_char(chars[idx]))
            {
                idx += 1;
            }
            // Value core statistics via the precomputed
            // next-core lookup; a slash/at barrier before
            // the core is path/userinfo shape, no value.
            let stats = match next_core.get(idx).copied().flatten() {
                Some(start) if barrier_prefix[start] == barrier_prefix[idx] => {
                    let start = final_core[start].unwrap_or(start);
                    run_stats[start].unwrap_or_default()
                }
                _ => CoreStats::default(),
            };
            // Metadata exemption is exact whole-label
            // only, joined by a pure assignment spelling:
            // a compound containing a metadata segment, a
            // label minus trailing segment punctuation, or
            // quote/badge/placement material before the
            // assignment separator (`host»=…`, `host)=…`)
            // is a generic label.
            let metadata_key = pure_assignment_run(&chars[sep_start..idx])
                && METADATA_KEYS.iter().any(|key| {
                    key.len() == sep_start
                        && key
                            .chars()
                            .zip(chars[..sep_start].iter())
                            .all(|(a, b)| a == *b)
                });
            let credential = if seen_assignment {
                chained_credential_stats(stats)
            } else {
                generic_credential_stats(stats)
            };
            if !metadata_key && label_material && credential {
                let byte = view.get(idx).map(|(b, _, _)| *b).unwrap_or(tok.len());
                return format!("{}[redacted]", &tok[..byte]);
            }
            // A leading separator run (`:ab=bb`, `»ab=bb`)
            // is an empty leading segment, not an earlier
            // assignment split: only a split after label
            // material chains the next one.
            seen_assignment |= label_material;
        }
    }
    // Glued badge judgement: a badge joining a label
    // to a credential-shaped value in one token
    // (`colleague★hunterx`, `host★hunterx`,
    // `ab★hunterx`, `colleague#hunterx`,
    // `colleague«hunterx`, `colleague🔑hunterx`,
    // `colleague\u{e000}hunterx`,
    // `colleague\u{20e3}hunterx`,
    // `colleague\u{fe0f}hunterx`) judges like the
    // same badge trailing the label before a spaced
    // value (`colleague★ hunterx`) or an assignment
    // separator joining the pair (`colleague:hunterx`):
    // badge position / join spelling never expires
    // the label. Every badge split is judged (a
    // later split cannot hide behind an ordinary
    // earlier value: `colleague★menu★hunterx`), and
    // a join / terminator / opening run after the
    // badge is part of the same split
    // (`colleague★+hunterx`, `colleague★.hunterx`,
    // `colleague★(hunterx` judge like
    // `colleague+★hunterx`): once badge material
    // arms a label, the run after it must not
    // disarm it before the value core. Symbol
    // ornament on a decorated prose core stands
    // (`menu★today`, `menu★+today`, `data★hunterx`,
    // a prose word split by the badge `me★nu`), a
    // metadata or secret-key core arms
    // (`host★hunterx`, `key★hunterx`), punctuation
    // badge material arms even on prose
    // (`menu#today`, `menu#+today`), and an ordinary
    // value stands by value judgement
    // (`colleague★menu`, `colleague★+menu`).
    // Fast path: a plain ASCII token with no badge-join
    // material and no encoded-character marker carries
    // no glued badge (floods stay linear without a
    // per-token fold).
    let glued_possible = (tok.contains(['%', '&', '\\'])
        || tok.chars().any(|c| c.is_alphanumeric() || c == '?'))
        && (!tok.is_ascii() || tok.contains(['%', '&', '\\']) || tok.chars().any(badge_join_char));
    if glued_possible {
        let preserve = fold_view(tok, true);
        let pchars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        let mut idx = 0usize;
        while idx < pchars.len() {
            if !badge_join_char(pchars[idx]) {
                idx += 1;
                continue;
            }
            let badge_start = idx;
            while idx < pchars.len() && badge_join_char(pchars[idx]) {
                idx += 1;
            }
            let badge_end = idx;
            // A join / terminator / opening run after the
            // badge does not disarm it before the value
            // core (`colleague★+hunterx`,
            // `colleague★.hunterx`,
            // `colleague★(hunterx`,
            // `colleague#+hunterx`, encoded
            // `colleague★%2Bhunterx` judge like the
            // spaced trailing segment `colleague★+
            // hunterx` and the reverse order
            // `colleague+★hunterx`): the value is judged
            // after the whole badge+join run, never by
            // which side of the badge the join sits. The
            // compound/path join exemption is the join's
            // alone (`colleague+hunterx`,
            // `colleague/hunterx` stand); a badge before
            // it is a trailing segment glued through it.
            // Decoded whitespace in the run is the same
            // boundary spelled encoded
            // (`colleague★%20hunterx`,
            // `colleague★+%20hunterx` judge like
            // `colleague★ hunterx`; the supplement pass
            // splits on it, this judgement agrees for a
            // token judged whole).
            while idx < pchars.len() && !label_core_char(pchars[idx]) {
                idx += 1;
            }
            if badge_start == 0
                || idx >= pchars.len()
                || !pchars[..badge_start].iter().any(|c| label_core_char(*c))
            {
                continue;
            }
            // A short segment between the badge+join
            // run and the value does not expire the
            // chain (`colleague★+a+hunterx`,
            // `colleague★+123+hunterx`,
            // `colleague★.a.hunterx` judge like the
            // spaced segment token `colleague★ +a
            // hunterx` and the credential-shaped
            // segment `colleague★+ab+hunterx`): segment
            // cores chain, whatever join spells either
            // side of each, and the value is judged
            // after the whole chain. An ordinary core
            // disarms (`colleague★+menu+hunterx`,
            // `colleague★+a+menu+hunterx` stand by value
            // judgement, like the pinned
            // `colleague★+menu` follower standing).
            // Decoded whitespace after a segment core
            // terminates the segment, not the chain:
            // the follower after it is judged like the
            // spaced spelling (`colleague★+a%20hunterx`
            // like `colleague★+a hunterx`,
            // `colleague★+a%20menu` stands). Strict
            // progress: a join run that advances
            // nothing breaks.
            let first_value_start = idx;
            let mut value_start = idx;
            while idx < pchars.len() && label_core_char(pchars[idx]) {
                idx += 1;
            }
            let mut value = &pchars[value_start..idx];
            while !generic_credential_stats(core_stats(value)) && segment_shaped_core(value) {
                let mut next = idx;
                while next < pchars.len() && !label_core_char(pchars[next]) {
                    next += 1;
                }
                if next == idx || next >= pchars.len() {
                    break;
                }
                idx = next;
                value_start = idx;
                while idx < pchars.len() && label_core_char(pchars[idx]) {
                    idx += 1;
                }
                value = &pchars[value_start..idx];
            }
            if !generic_credential_stats(core_stats(value)) {
                continue;
            }
            // An escape sequence is not a badge+join
            // pair: a format/control sentinel alone
            // before a bracketed digit-led core
            // (`a<ESC>[31mb`) is ANSI material the
            // sanitizer escapes at display, never a
            // label glued to a value. The exemption is
            // that shape only — a private-use badge
            // before an alphabetic value
            // (`colleague\u{e000}[hunterx`) still judges.
            if pchars[badge_start..badge_end].iter().all(|c| *c == '\u{1}')
                && pchars.get(badge_end) == Some(&'[')
                && pchars[first_value_start].is_ascii_digit()
            {
                continue;
            }
            // The label is the badge's own word: a
            // decoded-whitespace boundary before it
            // (`colleague★%20menu★today` like the
            // spaced phrase) starts a new label, the
            // earlier phrase is not its ornament
            // judgement.
            let label_start = pchars[..badge_start]
                .iter()
                .rposition(|c| c.is_whitespace())
                .map(|pos| pos + 1)
                .unwrap_or(0);
            let label_lower: String = pchars[label_start..badge_start]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase();
            // Symbol ornament is the whole badge+join
            // run, segment chain included: a punctuation
            // badge anywhere in it (`menu★#today`,
            // `menu#+today`, `menu★+a#+hunterx`) arms
            // even on prose, where symbol material
            // joined by a compound/terminator/opening
            // run (`menu★+today`, `menu★.today`,
            // `menu★+a+hunterx`) is ornament on the
            // decorated prose core.
            let symbol_only = pchars[badge_start..value_start]
                .iter()
                .filter(|c| !label_core_char(**c))
                .all(|c| symbol_badge_char(*c) || !badge_join_char(*c));
            if symbol_only {
                let label_chars: Vec<char> = label_lower.chars().collect();
                let label_runs = core_runs(&label_chars)
                    .iter()
                    .map(|run| run.iter().collect::<String>())
                    .collect::<Vec<_>>();
                let metadata_or_key = label_runs.iter().any(|run| {
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(run)
                });
                // A prose word split by the badge
                // (`me★nu`) is the decorated word, not
                // a label glued to a short value.
                let combined: String = label_runs
                    .iter()
                    .flat_map(|run| run.chars())
                    .chain(value.iter().map(|c| c.to_ascii_lowercase()))
                    .collect();
                if !metadata_or_key
                    && (prose_decorated_core(&label_lower)
                        || PROSE_WORDS.contains(&combined.as_str()))
                {
                    continue;
                }
            }
            let byte = preserve[value_start].0;
            return format!("{}[redacted]", &tok[..byte]);
        }
        // Variation-selector glued spelling: the fold
        // drops the selector as letter decoration, so
        // the split is judged on the decoded spelling
        // (`colleague\u{fe0f}hunterx` like
        // `colleague★hunterx`; `me\u{fe0f}nu` is the
        // decorated prose word, `menu\u{fe0f}today`
        // symbol ornament on a prose core). An adjacent
        // join/mark run does not expire the selector
        // badge (`colleague\u{fe0f}+hunterx`,
        // `colleague+\u{fe0f}hunterx`,
        // `colleague\u{301}\u{fe0f}hunterx`,
        // `colleague\u{fe0f}\u{301}hunterx` judge like
        // `colleague★+hunterx`): the split is the whole
        // non-core run carrying the selector, judged
        // by the label before it and the value after
        // it, never by the selector's exact position
        // in the run.
        if !tok.is_ascii() || tok.contains(['%', '&', '\\']) {
            let decoded = decoded_view(tok);
            let dchars: Vec<char> = decoded.iter().map(|(_, _, c)| *c).collect();
            let mut idx = 0usize;
            while idx < dchars.len() {
                if !variation_selector_char(dchars[idx]) {
                    idx += 1;
                    continue;
                }
                let mut badge_start = idx;
                while badge_start > 0
                    && !dchars[badge_start - 1].is_alphanumeric()
                    && !dchars[badge_start - 1].is_whitespace()
                {
                    badge_start -= 1;
                }
                // Decoded whitespace in the selector
                // run is the same boundary spelled
                // encoded (`colleague\u{fe0f}%20hunterx`
                // like the spaced spelling).
                while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if badge_start == 0
                    || idx >= dchars.len()
                    || !dchars[..badge_start].iter().any(|c| c.is_alphanumeric())
                {
                    continue;
                }
                // A short segment after the selector
                // run chains like the badge spelling
                // (`colleague\u{fe0f}+a+hunterx` like
                // `colleague★+a+hunterx`): the value is
                // judged after the whole segment chain,
                // an ordinary core disarms it, and
                // decoded whitespace after a segment
                // core terminates the segment, not the
                // chain (`colleague\u{fe0f}+a%20hunterx`
                // like the spaced follower). Strict
                // progress: a join run that advances
                // nothing breaks.
                let mut value_start = idx;
                while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                let mut value: Vec<char> = dchars[value_start..idx]
                    .iter()
                    .filter_map(|c| supplement_fold_preserve_case(*c))
                    .collect();
                while !generic_credential_stats(core_stats(&value)) && segment_shaped_core(&value) {
                    let mut next = idx;
                    while next < dchars.len() && !dchars[next].is_alphanumeric() {
                        next += 1;
                    }
                    if next == idx || next >= dchars.len() {
                        break;
                    }
                    idx = next;
                    value_start = idx;
                    while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                        idx += 1;
                    }
                    value = dchars[value_start..idx]
                        .iter()
                        .filter_map(|c| supplement_fold_preserve_case(*c))
                        .collect();
                }
                if !generic_credential_stats(core_stats(&value)) {
                    continue;
                }
                // The label is the selector's own word,
                // as in the badge spelling above.
                let label_start = dchars[..badge_start]
                    .iter()
                    .rposition(|c| c.is_whitespace())
                    .map(|pos| pos + 1)
                    .unwrap_or(0);
                let label_lower: String = dchars[label_start..badge_start]
                    .iter()
                    .filter_map(|c| supplement_fold(*c))
                    .collect();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let label_runs = core_runs(&label_chars)
                    .iter()
                    .map(|run| run.iter().collect::<String>())
                    .collect::<Vec<_>>();
                let metadata_or_key = label_runs.iter().any(|run| {
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(run)
                });
                let combined: String = label_runs
                    .iter()
                    .flat_map(|run| run.chars())
                    .chain(value.iter().map(|c| c.to_ascii_lowercase()))
                    .collect();
                // Symbol ornament is the whole run,
                // segment chain included: a punctuation
                // badge beside the selector
                // (`menu\u{fe0f}#today`,
                // `menu\u{fe0f}+a#+hunterx`) arms even on
                // prose, where selector/mark material
                // joined by a compound/terminator run
                // (`menu\u{fe0f}+today`,
                // `menu\u{fe0f}+a+hunterx`) is ornament.
                let symbol_only = dchars[badge_start..value_start]
                    .iter()
                    .filter(|c| !c.is_alphanumeric())
                    .all(|c| {
                        variation_selector_char(*c)
                            || combining_mark_char(*c)
                            || supplement_fold(*c)
                                .is_some_and(|f| symbol_badge_char(f) || !badge_join_char(f))
                    });
                if symbol_only
                    && !metadata_or_key
                    && (prose_decorated_core(&label_lower)
                        || PROSE_WORDS.contains(&combined.as_str()))
                {
                    continue;
                }
                let byte = decoded[value_start].0;
                return format!("{}[redacted]", &tok[..byte]);
            }
        }
    }
    // Segment boundaries: alphanumeric runs (wildcards
    // count as letters) separated by punctuation runs.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
            continue;
        }
        let seg_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
        }
        let segment = &text[seg_start..i];
        if !supplement_key_segment(segment) {
            continue;
        }
        // Separator run after the segment.
        let sep_start = i;
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let seps = &text[sep_start..i];
        let tail = &text[i..];
        let joined_join = seps
            .chars()
            .all(|c| matches!(c, '-' | '_' | '.' | '+' | '\u{1}'));
        let nonascii_key = segment.contains('?');
        if !joined_join && !nonascii_key {
            // Ordinary separator joins are the foundation's
            // judgement; only the prose joins and folded
            // key spellings are supplement residuals.
            continue;
        }
        if joined_join
            && supplement_tail_is_prose(tail)
            && (!url_context
                || tail
                    .split(['-', '_', '.', '+'])
                    .all(|seg| seg.is_empty() || PROSE_WORDS.contains(&seg)))
        {
            continue;
        }
        // Keep original prefix through the separator run.
        let keep_chars = text[..i].chars().count();
        let byte = view
            .get(keep_chars)
            .map(|(b, _, _)| *b)
            .unwrap_or(tok.len());
        return format!("{}[redacted]", &tok[..byte]);
    }
    tok.to_string()
}

/// A token carrying a planted marker in credential
/// position (`password=[redacted]`, `user:[redacted]@host`):
/// the following tokens on the line are the continuation
/// the marker was shielding, not prose.
fn supplement_marker_credential(tok: &str) -> bool {
    let folded = folded_text(tok);
    if !folded.contains("[redacted]") {
        return false;
    }
    let before = folded.split("[redacted]").next().unwrap_or("");
    folded.contains('@')
        || folded.contains("://")
        || before
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
            .any(supplement_key_segment)
}

/// A token ending in an auth scheme joined by an
/// assignment separator (`Authorization=Digest`,
/// `auth:Bearer`, badge-decorated
/// `Authorization=Digest★`): the credential follows
/// as the next token, however ordinary it looks.
fn supplement_scheme_awaiting(tok: &str) -> bool {
    let folded = folded_text(tok);
    let folded = folded.trim_end_matches(|c: char| !label_core_char(c));
    let Some((before, last)) =
        folded.rsplit_once(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
    else {
        return false;
    };
    !before.is_empty() && matches!(last, "digest" | "negotiate" | "ntlm" | "bearer" | "basic")
}

/// Supplement pass over free text: token by token,
/// preserving whitespace exactly. Bounded by the
/// foundation scan bound; callers needing a cap use
/// `redact_capped_head` for the window discipline.
fn supplement_redact(text: &str) -> String {
    supplement_redact_bounded(text, crabby_redact::MAX_SCAN_CHARS)
}

fn supplement_redact_bounded(text: &str, bound: usize) -> String {
    let bounded: String = text.chars().take(bound).collect();
    // Pieces: (is_whitespace, has_newline, slice),
    // preserving exact spacing; lookahead judges bare
    // scheme context. Encoded whitespace is a token
    // boundary like literal whitespace
    // (`colleague★+a%20hunterx`, `&#32;`, `\u0020`,
    // `&nbsp;` spell the spaced phrase): splitting
    // only on literal whitespace left the decoded
    // boundary inside one token, where the badge
    // segment chain stopped at it — and spun on it.
    // The original spelling is preserved in the
    // whitespace piece; an encoded newline resets
    // like a literal one. Scanning consumes each
    // encoded spelling whole, so a flood of partial
    // spellings stays linear.
    let mut pieces: Vec<(bool, bool, &str)> = Vec::new();
    let mut rest = bounded.as_str();
    while !rest.is_empty() {
        let mut ws_len = 0usize;
        let mut has_newline = false;
        while ws_len < rest.len() {
            let tail = &rest[ws_len..];
            if let Some((c, used)) = encoded_char_at(tail).filter(|(c, _)| c.is_whitespace()) {
                has_newline |= matches!(c, '\n' | '\r');
                ws_len += used;
                continue;
            }
            let c = tail.chars().next().unwrap_or('\0');
            if !c.is_whitespace() {
                break;
            }
            has_newline |= matches!(c, '\n' | '\r');
            ws_len += c.len_utf8();
        }
        if ws_len > 0 {
            pieces.push((true, has_newline, &rest[..ws_len]));
            rest = &rest[ws_len..];
            continue;
        }
        let mut tok_len = 0usize;
        while tok_len < rest.len() {
            let tail = &rest[tok_len..];
            if let Some((c, used)) = encoded_char_at(tail) {
                if c.is_whitespace() {
                    break;
                }
                tok_len += used;
                continue;
            }
            let c = tail.chars().next().unwrap_or('\0');
            if c.is_whitespace() {
                break;
            }
            tok_len += c.len_utf8();
        }
        pieces.push((false, false, &rest[..tok_len]));
        rest = &rest[tok_len..];
    }
    // A token's core word, minus leading/trailing
    // badge material of any category (`Authorization★`,
    // `Digest★`, `monkey★` are the same words as their
    // bare spellings; trimming only non-material
    // suffixes glued a symbol badge to the word).
    let folded_word = |tok: &str| -> String {
        folded_text(tok)
            .trim_matches(|c: char| !label_core_char(c))
            .to_string()
    };
    let mut out = String::with_capacity(bounded.len());
    let mut redact_rest_of_line = false;
    let mut prev_auth_context = false;
    let mut prev_ordinary_label = false;
    let mut prev_ordinary_chain = false;
    let mut prev_bare_label = false;
    let mut prev_bare_chain = false;
    let mut prev_bare_metadata_label = false;
    let mut prev_metadata_awaiting = false;
    let mut prev_separator_token = false;
    let mut prev_follower_label = false;
    let mut prev_sample_label = false;
    for (idx, (is_ws, has_newline, piece)) in pieces.iter().enumerate() {
        if *is_ws {
            if *has_newline {
                redact_rest_of_line = false;
                // Whitespace category before a separator/
                // segment token is not a judgement
                // boundary: `colleague\n: …`, `host\n+:
                // …`, `colleague\n★ …`, and `colleague
                // +\n: …` judge like their space/tab
                // spellings, and a separator/segment
                // token before a label (`+\n host: …`,
                // `★\n host: …`) keeps its leading-
                // segment standing. A label already
                // carrying its assignment separator
                // awaits its value across the line break
                // too (`colleague:\n…`, `colleague: \n
                // …`, `ab:\r…` judge like every other
                // whitespace spelling in the value slot;
                // exact metadata `host:\n…` keeps its
                // exemption). A newline before a plain
                // value token still resets bare-label and
                // credential-follower arming
                // (`colleague\n…`, `colleague: hunterx\n…`
                // stand on the next line).
                let next_is_separator = pieces
                    .get(idx + 1)
                    .filter(|(ws, _, _)| !ws)
                    .is_some_and(|(_, _, tok)| whitespace_segment_token(tok));
                if !next_is_separator && !prev_separator_token {
                    prev_auth_context = false;
                    prev_bare_label = false;
                    prev_bare_chain = false;
                    prev_bare_metadata_label = false;
                    prev_metadata_awaiting = false;
                    prev_separator_token = false;
                    prev_follower_label = false;
                    prev_sample_label = false;
                }
            }
            out.push_str(piece);
            continue;
        }
        let tok = *piece;
        if redact_rest_of_line {
            out.push_str("[redacted]");
            continue;
        }
        let mut redacted = supplement_token(tok);
        let mut judged_credential = false;
        // Spaced generic label (`colleague: hunterx`,
        // `colleague = hunterx`, `café: ZZSECRETZZ`):
        // non-metadata label awaiting a plain
        // credential-shaped value, same value judgement
        // as the joined spelling. A credential-shaped
        // value judged here keeps the chain armed for
        // its follower (`colleague: hunterx <secret>`,
        // `colleague: alice:bb <secret>` redact the
        // follower too, like `password: hunterx
        // <secret>` redacts the rest); an ordinary
        // value disarms (`colleague: menu <secret>`
        // stands by value judgement).
        if prev_ordinary_label || prev_follower_label {
            let folded_tok: String = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            let credential = if prev_ordinary_label && prev_ordinary_chain {
                chained_credential_value(&folded_tok)
            } else {
                generic_credential_value(&folded_tok)
            };
            if credential {
                redacted = "[redacted]".to_string();
                judged_credential = true;
            }
        }
        // Separator segment joined to the value token
        // (`colleague +:…`, `host +…`, `colleague :…`):
        // the same separator-token judgement in joined
        // spelling. A generic bare label judges any
        // leading separator run; an exact-metadata label
        // awaiting its value judges only a non-pure run
        // (`host =…` / `host :…` keep the exemption,
        // `host +…` / `host +:…` carry a trailing
        // segment). A token that is itself a label
        // awaiting a value (`»colleague: …` after a bare
        // label) is not a value: its leading run carries
        // no assignment separator and it ends in one.
        if redacted == tok && (prev_bare_label || prev_metadata_awaiting) {
            let folded_preserve: Vec<char> =
                fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            if let Some(first_material) =
                folded_preserve.iter().position(|c| label_material_char(*c))
            {
                if first_material > 0 {
                    let leading = &folded_preserve[..first_material];
                    let label_awaiting_shape =
                        !leading.iter().any(|c| assignment_separator_char(*c))
                            && folded_preserve.last().is_some_and(|c| {
                                assignment_separator_char(*c) || placement_char(*c)
                            });
                    // A leading run of sentence
                    // punctuation alone is quote/bracket
                    // placement around a prose word
                    // (`colleague «results» …`,
                    // `host 【results】 …`), never a
                    // separator segment joined to a
                    // value; a short/credential core it
                    // wraps (`«ab»`) judges through the
                    // credential-segment judgement below.
                    let judged = if leading.iter().all(|c| sentence_punctuation_char(*c)) {
                        false
                    } else if prev_bare_label {
                        true
                    } else {
                        !pure_assignment_run(leading)
                    };
                    if judged && !label_awaiting_shape {
                        let folded_tok: String = folded_preserve.iter().collect();
                        let credential = if prev_bare_label && prev_bare_chain {
                            chained_credential_value(&folded_tok)
                        } else {
                            generic_credential_value(&folded_tok)
                        };
                        if credential {
                            redacted = "[redacted]".to_string();
                            judged_credential = true;
                        }
                    }
                }
            }
        }
        // Credential-shaped segment token after a bare/
        // metadata/awaiting label or a judged value
        // (`colleague ★abc …`, `host abc★ …`,
        // `host: a1 …`, `colleague: ébcd. …` and its
        // decomposed spelling `colleague: e\u{301}bcd.
        // …`): segment
        // material joined to a credential core is the
        // value itself, judged like the leading-
        // separator spelling, and its follower stays
        // armed. A segment token with no value-shaped
        // core (`colleague ★ …`, `host 1 …`) arms the
        // next token instead (state below).
        if redacted == tok
            && (prev_bare_label
                || prev_bare_metadata_label
                || prev_metadata_awaiting
                || prev_ordinary_label
                || prev_follower_label)
        {
            let folded_preserve: String = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            if credential_segment_token(&token_preserve_chars(tok), &folded_preserve, tok) {
                // A wildcard-bearing core (`ébcd.`) is
                // credential material at any length in
                // this slot even where the generic value
                // judgement reads its folded spelling as
                // an ordinary 4-char word.
                let wildcard_credential = wildcard_bearing_core(&folded_preserve, tok)
                    && generic_value_core(&folded_preserve).len() >= 4;
                let credential = if prev_bare_label && prev_bare_chain {
                    chained_credential_value(&folded_preserve) || wildcard_credential
                } else {
                    generic_credential_value(&folded_preserve) || wildcard_credential
                };
                if credential {
                    redacted = "[redacted]".to_string();
                    judged_credential = true;
                }
            }
        }
        let word = folded_word(tok);
        let next_tok = pieces[idx + 1..]
            .iter()
            .find(|(ws, _, _)| !ws)
            .map(|(_, _, tok)| *tok);
        let next_credential_shaped = next_tok.is_some_and(|next| {
            next.chars().any(|c| c.is_ascii_digit())
                || next.contains(['=', ',', '"', '\''])
                || next.chars().count() > 12
        });
        if supplement_marker_credential(tok)
            || supplement_scheme_awaiting(tok)
            // `Authorization: Digest <secret>`: scheme word
            // in auth context awaits its credential even
            // when the following word is not parameter
            // shaped; bare `Digest <secret>` likewise when
            // the next token is credential-shaped, while
            // prose (`Digest report`) stands.
            || (matches!(
                word.as_str(),
                "digest" | "negotiate" | "ntlm" | "bearer" | "basic"
            ) && (prev_auth_context
                || (matches!(word.as_str(), "digest" | "negotiate" | "ntlm")
                    && next_credential_shaped)))
        {
            redact_rest_of_line = true;
        }
        // Label awaiting a spaced value: the whole token
        // is the label, judged generatively over
        // compound-separator category and label material
        // (`x+host: …`, `x/host: …`, `host-: …`, `🔑: …`,
        // `ab％ …`, encoded `ab%3d …`), joined to a
        // trailing assignment separator, or a bare label
        // followed by a separator token (`x+host = …`,
        // `host- = …`, `🔑 = …`). A leading separator
        // segment is the same empty-segment class as a
        // trailing one (`+host: …`, `/ab: …`, `%2dhost:
        // …`, `«host»: …`, `(host): …`, a separator token
        // before the label `+ host = …`): the label is
        // its whole spelling, never the material core a
        // separator run would trim it to. Exact
        // whole-label metadata joined by a pure
        // assignment spelling stands by key (`host: …`,
        // `host꞉ …`); quote/badge/placement material
        // before the separator (`host»: …`, `host): …`)
        // is a trailing segment, not the exact key.
        // Ordinary values stand by value judgement
        // above. A label already carrying an assignment
        // split after its material is a chain
        // (`theme=dark: 1a` stands, a long tail judges);
        // a leading separator run is not a split
        // (`:ab: bb` judges like `ab: bb`). A
        // separator-only token after the label is a
        // trailing segment in token-split spelling
        // whatever its category (`host +: …`,
        // `colleague - …`), and whitespace category
        // before that token or the assignment separator
        // (`colleague\n: …`) does not disarm the label.
        let folded_tok = folded_text(tok);
        let folded_chars: Vec<char> = folded_tok.chars().collect();
        // The label's trailing segment is its whole
        // suffix after the last core character, whatever
        // category spells it: trimming only assignment/
        // placement material glued an ASCII badge to
        // the label (`colleague# …`, `colleague% …`,
        // fullwidth `colleague＃ …` folded to the same
        // spelling), degrading it to a bare label whose
        // plain follower stood as prose, where the
        // non-ASCII badge (`colleague« …`) arms; and
        // trimming only non-material suffixes glued a
        // symbol/private-use/enclosing badge the same
        // way (`colleague★ …`, `host🔑 …`,
        // `colleague\u{e000} …`,
        // `colleague\u{20e3} …` stood where the
        // separate segment token `colleague ★ …`
        // judges). A symbol-only label keeps its
        // identity (`🔑 …` is a bare label, `🔑: …`
        // awaits its value); a leading badge segment
        // arms like a trailing one (below), and a
        // badge glued to a value judges in
        // `supplement_token` (`ab★cd` is a label glued
        // to a short value, not a bare label).
        let has_core = folded_chars.iter().any(|c| label_core_char(*c));
        let mut label_end = folded_chars.len();
        if has_core {
            while label_end > 0 && !label_core_char(folded_chars[label_end - 1]) {
                label_end -= 1;
            }
        } else {
            while label_end > 0 && !label_material_char(folded_chars[label_end - 1]) {
                label_end -= 1;
            }
        }
        let trailing_run = &folded_chars[label_end..];
        // A trailing sentence terminator/comma is not
        // an assignment awaiting a value (`results。
        // …`, `colleague、 …` are prose words, like
        // `results. …`), whatever script spells it,
        // and a paired quote/bracket around a prose
        // word (`«results» …`, `【results】 …`,
        // `"results" …`) is placement; only a pure
        // assignment spelling (`host︰ …`, `host％ …`),
        // a non-sentence assignment separator
        // (`host»: …`, `host꞉ …`), or an unpaired
        // trailing badge segment arms the spaced
        // label. Badge is judged generatively over
        // the whole punctuation/symbol material class,
        // ASCII, fullwidth-folded, symbol/emoji,
        // private-use, and enclosing-mark included
        // (`host» …`, `colleague» …`, `host· …`,
        // `colleague# …`, `host% …`, `colleague" …`,
        // `colleague★ …`, `host🔑 …`,
        // `colleague\u{e000} …`,
        // `colleague\u{20e3} …`): any non-terminator
        // material in the trailing segment arms its
        // follower, with benign followers standing by
        // value judgement (`colleague★ menu`). A
        // sentence-punctuation badge paired with
        // leading sentence placement or an internal
        // opening bracket (`point(s) are …`) stands
        // as placement; a non-sentence badge arms
        // even after a leading quote
        // (`"colleague# …`), and an unpaired closing
        // badge arms (`colleague) …`). Symbol ornament
        // on a decorated prose core stands as the
        // ordinary word it decorates (`menu★ today`,
        // `results★ …`, `colleague menu★ …` like
        // `★menu …`), unless the core is a metadata
        // or secret-key label (`host★ …`, `theme★ …`,
        // `key★ …` arm) or the trailing segment also
        // carries punctuation/assignment badge
        // material (`menu# …`, `menu»★ …`,
        // `menu:★ …` judge). Joined sentence
        // punctuation between label and value
        // (`colleague。…`) keeps its separator class
        // in the joined judgement.
        let label_part: String = folded_chars[..label_end].iter().collect();
        let paired_placement = folded_chars
            .first()
            .is_some_and(|c| sentence_punctuation_char(*c))
            || (trailing_run
                .iter()
                .any(|c| sentence_punctuation_char(*c) && !terminator_comma_char(*c))
                && [
                    ('(', ')'),
                    ('[', ']'),
                    ('{', '}'),
                    ('«', '»'),
                    ('‹', '›'),
                    ('“', '”'),
                    ('‘', '’'),
                    ('"', '"'),
                    ('\'', '\''),
                ]
                .iter()
                .any(|(open, close)| label_part.contains(*open) && trailing_run.contains(close)));
        let core_word = label_part.trim_start_matches(|c: char| !label_core_char(c));
        let symbol_ornament = !trailing_run.is_empty()
            && trailing_run.iter().all(|c| {
                symbol_badge_char(*c)
                    || terminator_comma_char(*c)
                    || (paired_placement && sentence_punctuation_char(*c))
            })
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        // A leading badge segment arms like a trailing
        // one (`★colleague …`, `★★colleague …`,
        // `#colleague …`, `«colleague …`,
        // `🔑colleague …`, `★host …`, `★ab …` like
        // `colleague★ …`): badge judgement is
        // position-generative, never trailing-only.
        // Symbol ornament on a decorated prose core
        // stands in leading position too (`★menu
        // today`, `★data …` like `menu★ today`), a
        // metadata or secret-key core arms (`★host
        // …`, `★key …`), punctuation badge material
        // arms even on prose (`#menu …` like `menu#
        // …`), paired placement stands (`«results»
        // …`, `"results" …`, `(results) …`), and a
        // leading terminator/comma is prose placement
        // (`.colleague …` like `colleague. …`).
        // Benign followers stand by value judgement
        // (`★colleague menu`).
        let leading_end = if has_core {
            folded_chars
                .iter()
                .position(|c| label_core_char(*c))
                .unwrap_or(0)
        } else {
            0
        };
        let leading_run = &folded_chars[..leading_end];
        let leading_paired = !leading_run.is_empty()
            && leading_run.iter().all(|c| sentence_punctuation_char(*c))
            && trailing_run
                .iter()
                .any(|c| sentence_punctuation_char(*c) && !terminator_comma_char(*c));
        let leading_ornament = !leading_run.is_empty()
            && leading_run.iter().all(|c| {
                symbol_badge_char(*c)
                    || terminator_comma_char(*c)
                    || (leading_paired && sentence_punctuation_char(*c))
            })
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        let leading_badge = has_core
            && !leading_ornament
            && leading_run
                .iter()
                .any(|c| leading_badge_char(*c, leading_paired));
        // A variation-selector badge at either label
        // boundary arms like an enclosing-mark badge
        // (`colleague\u{fe0f} …`, `host\u{fe0f} …`,
        // `\u{fe0f}colleague …` like
        // `colleague\u{20e3} …`), judged on the
        // decoded spelling before a sanitizer strips
        // it; symbol ornament on a decorated prose
        // core stands (`menu\u{fe0f} today`,
        // `\u{fe0f}menu today`), a metadata or
        // secret-key core arms.
        let vs_badge = vs_boundary_badge(tok);
        let vs_ornament = vs_badge
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        // A badge-armed short segment at the token's
        // tail (`colleague★+a …`,
        // `colleague\u{fe0f}+a …`) awaits its spaced
        // value like the glued spelling
        // (`colleague★+a+hunterx`) and the spaced
        // segment token (`colleague★ +a …`).
        let trailing_assignment = (!symbol_ornament
            && trailing_run
                .iter()
                .any(|c| badge_material_char(*c, paired_placement)))
            || leading_badge
            || (vs_badge && !vs_ornament)
            || badge_segment_tail(tok);
        // Exact-metadata standing is standalone only: a
        // separator/segment token before the label
        // (`★ host: …`, `1 host: …`), a generic label
        // already awaiting its value (`colleague:
        // host: …`), or a judged credential value
        // before it (`colleague: hunterx host: …`)
        // makes it a chain segment, never the exempt
        // key. A plain word before it (`report host:
        // …`) keeps the documented whitespace-joined
        // standing.
        let exact_metadata = METADATA_KEYS.contains(&label_part.as_str())
            && trailing_run.iter().all(|c| pure_assignment_char(*c))
            && !vs_badge
            && !prev_separator_token
            && !prev_ordinary_label
            && !prev_follower_label;
        // A placement-wrapped aside followed by a prose
        // sentence (`Sample data (--demo): it is not
        // measured`) is composed prose, not a label
        // awaiting its value; the same wrapped label
        // before a credential-shaped value (`(host):
        // ZZSECRETZZ`, `(ab): bb`) judges. The sentence
        // guard is value-shape only: at least three
        // lowercase alphabetic words on the line.
        let wrapped_aside = folded_chars.first().is_some_and(|c| placement_char(*c))
            && (trailing_run.iter().any(|c| placement_char(*c))
                || label_part
                    .chars()
                    .skip_while(|c| !label_material_char(*c))
                    .any(placement_char));
        // A sample/demo data label before a prose
        // sentence (`Sample data: no snapper binary,
        // config or …`) is composed prose like the
        // wrapped aside, not a generic label awaiting a
        // credential value; a credential-shaped
        // follower (`Sample data: ZZSECRETZZ …`) is not
        // a sentence and judges.
        let sample_data_label = prev_sample_label && label_part == "data" && trailing_assignment;
        let aside_sentence = (wrapped_aside || sample_data_label) && {
            let mut words = 0usize;
            let mut skipped_separator = trailing_assignment;
            let mut sentence = true;
            for (offset, (ws, has_newline, piece)) in pieces[idx + 1..].iter().enumerate() {
                if *ws {
                    if *has_newline {
                        // Whitespace before the separator/
                        // segment token (`(--demo)\n: it is
                        // …`, `(--demo)\n★ it is …`) is the
                        // same aside spelling, as is a line
                        // break after the separator before
                        // the sentence (`(--demo):\n it is
                        // …`): the guard is the prose
                        // sentence shape, and a credential
                        // follower across the break is not
                        // a sentence and judges.
                        let next_is_separator = skipped_separator
                            || pieces
                                .get(idx + 2 + offset)
                                .filter(|(ws, _, _)| !ws)
                                .is_some_and(|(_, _, tok)| separator_segment_token(tok));
                        if !next_is_separator {
                            break;
                        }
                    }
                    continue;
                }
                if words == 0 && separator_segment_token(piece) {
                    // Bare wrapped label: separator/segment
                    // tokens (`(--demo) : …`, `(--demo) +
                    // …`, `(--demo) ★ …`, repeated alike)
                    // precede the value.
                    skipped_separator = true;
                    continue;
                }
                if !skipped_separator {
                    sentence = false;
                    break;
                }
                let word = piece.trim_matches(|c: char| {
                    matches!(
                        c,
                        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '"' | '\''
                    )
                });
                if word.is_empty() || !word.chars().all(|c| c.is_alphabetic() && c.is_lowercase()) {
                    sentence = false;
                    break;
                }
                words += 1;
                if words >= 3 {
                    break;
                }
            }
            sentence && words >= 3
        };
        // A selector segment token (`\u{fe0f}+ …`,
        // `host \u{fe0f}: …`) carries no folded label
        // material — the fold drops the selector — so
        // its badge standing is the label material,
        // like the symbol segment token (`★+ …`) the
        // folded spelling keeps.
        let label_ordinary =
            (label_has_material(&label_part) || vs_badge) && !exact_metadata && !aside_sentence;
        let label_chain = {
            let mut seen_material = false;
            let mut chain = false;
            for c in label_part.chars() {
                if label_material_char(c) {
                    seen_material = true;
                } else if seen_material && assignment_separator_char(c) {
                    chain = true;
                }
            }
            chain
        };
        // A separator-only token between label and
        // assignment/value is a trailing segment in
        // token-split spelling, whatever its separator
        // category (`host +: …`, `host - …`,
        // `colleague + = …`, `host %2b: …`, runs and
        // repeated tokens alike): a generic bare label
        // arms on any of them, an exact-metadata label
        // awaiting its value arms on a non-pure one
        // (`host » …`, `host + …`, `host = + …`,
        // `host ˂: …`, `host ∀: …`), and a label
        // already awaiting its value keeps arming
        // through them (`colleague: + …`). A pure
        // assignment token (`host = …`, `host ꞉ …`)
        // keeps the metadata exemption. A segment
        // token with material but no value-shaped core
        // (`colleague ★ …`, `host 🔑 …`, `host +a …`,
        // `host 1 …`, `host »a …`, `colleague .a …`,
        // `colleague ? …`) is the same trailing
        // segment without a trailing colon, whatever
        // its material class — sentence/placement
        // punctuation and `?` included: it arms after
        // a bare/metadata label and keeps arming after
        // a label awaiting its value or a judged
        // credential value (`colleague: ★ …`,
        // `host: ★ …`, `colleague: hunterx ★ …`,
        // `colleague: hunterx ? …`), with an ordinary
        // follower after it still disarming
        // (`colleague: hunterx . menu …`).
        let separator_only = !label_has_material(&folded_tok);
        let pure_separator = separator_only && pure_assignment_run(&folded_chars);
        let nonpure_separator = separator_only && !pure_separator;
        let preserve_chars: Vec<char> = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
        let segment = segment_token(&preserve_chars);
        let credential_segment = credential_segment_token(
            &preserve_chars,
            &preserve_chars.iter().collect::<String>(),
            tok,
        );
        let segment_arm = segment
            && (prev_bare_label
                || prev_bare_metadata_label
                || prev_metadata_awaiting
                || prev_ordinary_label
                || prev_follower_label);
        let keep_awaiting = (separator_only || segment) && prev_ordinary_label;
        let awaiting_chain = if label_ordinary && trailing_assignment {
            label_chain
        } else if prev_bare_label && (separator_only || segment) {
            prev_bare_chain
        } else {
            prev_ordinary_chain
        };
        prev_ordinary_label = (label_ordinary && trailing_assignment)
            || (prev_bare_label && separator_only)
            || ((prev_bare_metadata_label || prev_metadata_awaiting) && nonpure_separator)
            || keep_awaiting
            || segment_arm;
        prev_ordinary_chain = prev_ordinary_label && awaiting_chain;
        prev_metadata_awaiting = exact_metadata
            || ((prev_bare_metadata_label || prev_metadata_awaiting) && pure_separator);
        // A bare label ends in label material or any
        // separator segment (`host* = …`, `host, = …`,
        // `host) = …`, `+host = …`): the separator token
        // that follows is the assignment, and the value
        // stands or judges by value judgement (badge
        // prose `protected) · SAMPLE DATA` stands by
        // prose value, not by label shape).
        prev_bare_label = label_ordinary && !trailing_assignment;
        prev_bare_chain = label_chain;
        prev_bare_metadata_label = exact_metadata && !trailing_assignment;
        prev_sample_label =
            exact_metadata && !trailing_assignment && matches!(word.as_str(), "sample" | "demo");
        // A separator/segment token before a label is a
        // leading empty segment for that label
        // (`+ host: …`, `- host = …`, encoded `%2d
        // host: …`, `★ host: …`, `1 host: …`,
        // `★abc host: …`): exact-metadata standing
        // does not survive it.
        prev_separator_token = separator_only || segment || credential_segment;
        // A judged credential value keeps the chain
        // armed for its follower, however it was judged
        // (`colleague: hunterx <secret>`,
        // `colleague=hunterx <secret>`, `alice:bb
        // <secret>`, `password-hunterx <secret>`): the
        // follower judges by generic value judgement,
        // an ordinary follower disarms, and a separator/
        // segment token converts the arming back to a
        // label awaiting its value above. A newline
        // before a plain follower resets it (whitespace
        // handling above).
        prev_follower_label = judged_credential || redacted != tok;
        // Auth context survives a separator/segment
        // token (`Authorization + Digest …`,
        // `Authorization ★ Digest …`,
        // `Authorization\n: Digest …`): the scheme word
        // after it still awaits its credential.
        prev_auth_context = matches!(
            word.as_str(),
            "authorization" | "authenticate" | "wwwauthenticate" | "proxyauthorization"
        ) || supplement_scheme_awaiting(tok)
            || (prev_auth_context && (separator_only || segment));
        out.push_str(&redacted);
    }
    if text.chars().nth(bound).is_some() {
        out.push('\u{2026}');
    }
    out
}

/// Supplement-judge a capped wide head whole, masking
/// every changed token length-preservingly (common
/// prefix kept, remainder digit filler): a generic
/// secret straddling the cap (`colleague: ZZSECRETZZ`
/// at cap 24) is judged on its whole value before the
/// window is emitted, so no secret fragment renders,
/// and offsets of ordinary material after it do not
/// shift (no shrinkage pull-in).
fn supplement_masked_wide(wide: &str) -> String {
    let supplemented = supplement_redact_bounded(wide, wide.chars().count());
    if supplemented == wide {
        return wide.to_string();
    }
    let split = |text: &str| -> Vec<(bool, String)> {
        let mut pieces = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let ws_len = rest.len() - rest.trim_start().len();
            if ws_len > 0 {
                pieces.push((true, rest[..ws_len].to_string()));
                rest = &rest[ws_len..];
                continue;
            }
            let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            pieces.push((false, rest[..tok_len].to_string()));
            rest = &rest[tok_len..];
        }
        pieces
    };
    let original = split(wide);
    let judged = split(&supplemented);
    if original.len() != judged.len() {
        return supplemented;
    }
    let mut out = String::with_capacity(wide.len());
    for ((is_ws, tok), (_, judged_tok)) in original.iter().zip(judged.iter()) {
        if *is_ws || tok == judged_tok {
            out.push_str(tok);
            continue;
        }
        let common = tok
            .chars()
            .zip(judged_tok.chars())
            .take_while(|(a, b)| a == b)
            .count();
        out.extend(tok.chars().take(common));
        out.extend(std::iter::repeat_n(
            '9',
            tok.chars().count().saturating_sub(common),
        ));
    }
    out
}

/// Ordinary metadata keys whose assignment values are
/// identifiers, not credentials (`UUID=1234-ABCD`,
/// `LABEL=Crabby`, `host=server-01`): the foundation's
/// generic-assignment judgement over-redacts these, and
/// recovery roots/ids must render. Documented metadata
/// exemption, same chief-call class as the firewall
/// metadata-percent exemption: a secret-key name or a
/// secret-shaped value is never protected.
const METADATA_KEYS: &[&str] = &[
    "uuid",
    "label",
    "id",
    "name",
    "host",
    "hostname",
    "path",
    "version",
    "locale",
    "theme",
    "section",
    "provider",
    "status",
    "mode",
    "root",
    "device",
    "mount",
    "destination",
    "type",
    "kind",
    "platform",
    "os",
    "kernel",
    "boot",
    "model",
    "team",
    "instance",
    "region",
    "zone",
    "created",
    "updated",
    "format",
    "encoding",
    "language",
    "country",
    "city",
    "owner",
    "user",
    "username",
    "account",
    "group",
    "service",
    "unit",
    "state",
    "result",
    "action",
    "target",
    "outcome",
    "detail",
    "reason",
    "description",
    "title",
    "summary",
    "note",
    "comment",
    "message",
    "error",
    "warning",
    "level",
    "priority",
    "category",
    "source",
    "size",
    "count",
    "total",
    "free",
    "used",
    "time",
    "date",
    "enabled",
    "available",
    "healthy",
    "sample",
    "demo",
    "quiet",
    "splash",
    "recovery",
    "smoke",
    "persistence",
    "media",
    "encryption",
];

/// Is a folded label an exact metadata label (`host`,
/// `uuid`)? Segment inheritance (`x-host`, `host-x`,
/// `uuid-x`), compound separators (`x+host`), and
/// trailing empty segments (`host-`) are not the
/// documented exemption: compound labels judge
/// generically by value category, whole label only.
fn metadata_label(key: &str) -> bool {
    METADATA_KEYS.contains(&key)
}

/// Is an assignment value an ordinary identifier shape
/// (word, number, version, host, path, UUID) rather than
/// an opaque credential? Judged by value category in
/// every label script: `café=menu` stands, `café=
/// ZZSECRETZZ` does not — the old non-ASCII whole-token
/// protection exempted the secret spelling too.
fn ordinary_assignment_value(key: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if !value
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '+'))
    {
        return false;
    }
    let has_digit = value.chars().any(|c| c.is_ascii_digit());
    let has_alpha = value.chars().any(|c| c.is_alphabetic());
    if !(has_digit && has_alpha) {
        // Pure-alpha values are ordinary under a metadata
        // key, when prose, or when short ordinary-shaped
        // (`menu`, `pass`); a plain credential-shaped
        // value under an ordinary label is the generic
        // shape the supplement judges.
        let folded: String = fold_view(value, true).iter().map(|(_, _, c)| *c).collect();
        return metadata_label(key)
            || supplement_tail_is_prose(&value.to_ascii_lowercase())
            || !generic_credential_value(&folded);
    }
    if metadata_label(key) {
        // Identifier value under a metadata key (UUID/
        // host/model shapes), any segment length: the
        // documented metadata exemption.
        return true;
    }
    // Non-metadata mixed values are ordinary only as
    // version/host/path shapes: dotted or slashed, with
    // short segments (`1.2.3`, `server/01`, `sda2` is a
    // device name under no key at all and never reaches
    // here as an assignment).
    (value.contains(['.', '/']))
        && value
            .split(['-', '_', '.', '/', ':'])
            .all(|seg| seg.chars().count() <= 8)
}

/// Placeholder-protect ordinary assignments from the
/// foundation's generic-assignment over-redaction.
/// Returns the protected text and (placeholder, original
/// value) pairs to restore when they survive verbatim;
/// a placeholder the foundation redacts (secret context
/// around it) is never restored.

/// Numeric placeholder for a protected ordinary value.
/// Length-preserving mode must stay unique at every
/// length and absent from the original text, or refuse
/// protection: the old tail-digit encoding collided for
/// 1-char values past index 9 (`host=a … host=o`
/// restored swapped values). A sentinel digit substring
/// absent from the text prefixes the restore index;
/// 1-char values take a digit absent from the text and
/// unused so far. When no unique placeholder fits, the
/// value is left unprotected (foundation judgement,
/// possibly over-redaction) rather than swapped.
fn ordinary_placeholder(
    value_chars: usize,
    idx: usize,
    length_preserving: bool,
    prefix: &str,
    sentinel: &str,
    absent_digits: &[char],
    restores: &[(String, String)],
) -> Option<String> {
    if !length_preserving {
        // Repeated-sentinel shape: a descending-prefix
        // placeholder sequence (`9876543210`, `…11`, `…12`)
        // reads as credential material to the foundation
        // in sequence; repeated-digit placeholders stand.
        if sentinel.is_empty() {
            return Some(format!("{prefix}{idx}"));
        }
        let filler: String = sentinel.chars().cycle().take(10).collect();
        return Some(format!("{filler}{idx}"));
    }
    let len = value_chars.max(1);
    if len == 1 {
        return absent_digits
            .iter()
            .find(|d| !restores.iter().any(|(p, _)| p == &d.to_string()))
            .map(|d| d.to_string());
    }
    if sentinel.is_empty() || len <= sentinel.len() {
        return None;
    }
    let width = len - sentinel.len();
    let capacity = 10usize.checked_pow(width as u32).unwrap_or(usize::MAX);
    if idx >= capacity {
        return None;
    }
    Some(format!("{sentinel}{idx:0width$}"))
}

fn protect_ordinary_assignments(text: &str) -> (String, Vec<(String, String)>) {
    protect_ordinary_assignments_mode(text, false)
}

fn protect_ordinary_assignments_mode(
    text: &str,
    length_preserving: bool,
) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(text.len());
    let mut restores = Vec::new();
    // Placeholder material absent from the text, chosen
    // once in one bounded pass: growing a prefix by
    // repeated `contains` rescans is quadratic on a
    // prefix-shaped flood (`987654321` + `9`×n matches
    // at offset 0 with a growing needle), and checking
    // collision per assignment would make an assignment
    // flood quadratic too.
    // Length-preserving sentinel: shortest digit substring
    // absent from the text (digit-run substrings up to 5,
    // collected in one pass), plus digits absent entirely
    // for 1-char values. The fallback placeholder prefix
    // is an absent 5-digit substring from the same pass:
    // a bounded text holds fewer distinct 5-digit
    // substrings than the 100k candidates, so one always
    // exists and candidate checks are hash lookups.
    let (placeholder_prefix, sentinel, absent_digits) = {
        let mut present: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut window: Vec<char> = Vec::new();
        for c in text.chars() {
            if c.is_ascii_digit() {
                window.push(c);
                if window.len() > 5 {
                    window.remove(0);
                }
                for len in 1..=window.len() {
                    present.insert(window[window.len() - len..].iter().collect());
                }
            } else {
                window.clear();
            }
        }
        let placeholder_prefix = (0..100_000usize)
            .rev()
            .map(|n| format!("{n:05}"))
            .find(|cand| !present.contains(cand))
            .unwrap_or_else(|| "98765".to_string());
        // Prefer a non-zero sentinel: an all-zero
        // placeholder reads as a marker value to the
        // foundation (`UUID=00000000000` redacts).
        let mut sentinel = String::new();
        'outer: for len in 1..=4usize {
            let total = 10usize.pow(len as u32);
            for k in 0..total {
                let n = (k + total / 10) % total;
                let cand = format!("{n:0len$}");
                if !present.contains(&cand) {
                    sentinel = cand;
                    break 'outer;
                }
            }
        }
        let absent: Vec<char> = ('1'..='9')
            .chain(std::iter::once('0'))
            .filter(|d| !present.contains(&d.to_string()))
            .collect();
        (placeholder_prefix, sentinel, absent)
    };
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        if ws_len > 0 {
            out.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..tok_len];
        rest = &rest[tok_len..];
        let protected = (|| {
            // Ordinary URL with a bracketed host
            // (`https://[::1]:8080/path`): the foundation
            // reads the bracket literal as a marker shape.
            // No userinfo/query, no secret-key path segment:
            // protect the whole token.
            if let Some((scheme, rest)) = tok.split_once("://") {
                let ordinary_url = !scheme.is_empty()
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && !rest.contains(['@', '?', '#'])
                    && rest.chars().count() <= 128
                    && rest.chars().all(|c| {
                        c.is_alphanumeric()
                            || matches!(c, '-' | '_' | '.' | '/' | ':' | '[' | ']' | '%')
                    })
                    && !rest
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
                        .any(|seg| {
                            let folded = folded_text(seg);
                            supplement_key_segment(&folded)
                        });
                if ordinary_url {
                    let placeholder = ordinary_placeholder(
                        tok.chars().count(),
                        restores.len(),
                        length_preserving,
                        &placeholder_prefix,
                        &sentinel,
                        &absent_digits,
                        &restores,
                    )?;
                    restores.push((placeholder.clone(), tok.to_string()));
                    return Some(placeholder);
                }
                return None;
            }
            if tok.contains("://") {
                return None;
            }
            // Sentence-punctuation-wrapped prose core
            // (`«results»`, `【results】`, `results。`):
            // the foundation reads non-ASCII quote/
            // bracket material as a generic assignment
            // separator and redacts the prose word (and
            // its follower) where `"results"` stands.
            // Protect the whole token when its core is
            // ordinary by value judgement and carries no
            // wildcard letter, or its folded core is a
            // prose word however spelled (`ménu.`,
            // `re\u{301}sults.` stand like `menu.`,
            // `results.`); a short/credential core
            // (`«ab»`, `ab。`, `?abcd`, `ébcd.`,
            // `e\u{301}bcd.`) is never shielded — the
            // supplement judges it in segment position
            // before this pass.
            {
                let preserve: Vec<char> = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
                let mut start = 0usize;
                let mut end = preserve.len();
                while start < end && sentence_punctuation_char(preserve[start]) {
                    start += 1;
                }
                while end > start && sentence_punctuation_char(preserve[end - 1]) {
                    end -= 1;
                }
                let core: String = preserve[start..end].iter().collect();
                // Ordinary by the credential-segment
                // core shape: a prose-shaped word or
                // plain identifier (`results`, `menu`,
                // `Btrfs`, `ext4`), never a short,
                // upper-case, mixed-digit, or wildcard
                // core (`ab`, `ZZAB`, `a1b2`, `ébcd`).
                let identifier = core
                    .find(|c: char| c.is_ascii_digit())
                    .is_some_and(|split| {
                        split > 0
                            && core[..split].chars().all(|c| c.is_ascii_alphabetic())
                            && core[split..].chars().all(|c| c.is_ascii_digit())
                    });
                let ordinary_core = core.len() >= 4
                    && (identifier
                        || (!core.chars().any(|c| c.is_ascii_digit())
                            && !core.chars().skip(1).any(|c| c.is_ascii_uppercase())));
                if (start > 0 || end < preserve.len())
                    && core.chars().all(|c| c.is_ascii_alphanumeric() || c == '?')
                    && ordinary_core
                    && (!wildcard_bearing_core(&core, tok)
                        || supplement_tail_is_prose(&core.to_ascii_lowercase()))
                {
                    let placeholder = ordinary_placeholder(
                        tok.chars().count(),
                        restores.len(),
                        length_preserving,
                        &placeholder_prefix,
                        &sentinel,
                        &absent_digits,
                        &restores,
                    )?;
                    restores.push((placeholder.clone(), tok.to_string()));
                    return Some(placeholder);
                }
            }
            // Assignment parse by category: the whole
            // label prefix before the first assignment
            // separator, whatever compound separators or
            // symbol/encoded material it carries
            // (`x+host=menu`, `host-=menu`, `🔑=menu`,
            // `ab%3dmenu`), value after the separator
            // run. Exact whole-label metadata is the
            // only exemption: protection is value-gated,
            // so a credential-shaped value under a
            // compound/trailing label (`host-=<secret>`)
            // is never placeholder-shielded, while a
            // benign value stands by value judgement.
            let view = fold_view(tok, false);
            let folded_chars: Vec<char> = view.iter().map(|(_, _, c)| *c).collect();
            let Some(sep_start) = folded_chars
                .iter()
                .position(|c| assignment_separator_char(*c))
            else {
                return None;
            };
            let label: String = folded_chars[..sep_start].iter().collect();
            if !label_has_material(&label) {
                return None;
            }
            // Compound joins beyond `-_.` (`x+host=menu`,
            // `x/host=menu`) stand in the foundation
            // judgement by their join class; placeholder-
            // protecting them breaks that shape
            // (`x+host=<digits>` redacts whole). The
            // supplement already judges their secret
            // values, so protection is only for label
            // shapes the foundation over-redacts.
            if label
                .chars()
                .any(|c| !label_material_char(c) && !matches!(c, '-' | '_' | '.'))
            {
                return None;
            }
            // Consume only assignment-class material (plus
            // placement): a value beginning with other
            // punctuation (`UUID=\u{1b}[31mred` after
            // sanitizer escaping) is the value, not
            // separator run.
            let mut idx = sep_start;
            while idx < folded_chars.len()
                && (assignment_separator_char(folded_chars[idx])
                    || placement_char(folded_chars[idx]))
            {
                idx += 1;
            }
            if idx >= folded_chars.len() {
                return None;
            }
            let value_byte = view.get(idx).map(|(b, _, _)| *b).unwrap_or(tok.len());
            let (key_raw, value_full) = tok.split_at(value_byte);
            if label
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
                .any(supplement_key_segment)
            {
                return None;
            }
            let value_core_len = value_full
                .trim_end_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''))
                .len();
            let (value, suffix) = value_full.split_at(value_core_len);
            // Judge the decoded, cleaned value: control/
            // format material inside an ordinary value
            // (`UUID=<ESC>[31mred`) is display-escaped by
            // sanitizers, not credential shape. A slash/
            // at-led value is path/userinfo shape, never
            // an ordinary assignment value to shield.
            let cleaned_value: String = fold_view(value, true)
                .iter()
                .map(|(_, _, c)| *c)
                .filter(|c| {
                    !(c.is_control()
                        || is_format_char(*c)
                        || matches!(c, '[' | ']' | '\\' | '{' | '}'))
                })
                .collect();
            if cleaned_value.starts_with(['/', '@']) {
                return None;
            }
            let exact_metadata = METADATA_KEYS.contains(&label.as_str());
            if !exact_metadata && generic_credential_value(&cleaned_value) {
                return None;
            }
            // Benign-value ordinary judgement may look
            // past trailing segment/badge material
            // (`host-=server-01`, `host★=menu` render);
            // the credential gate above is what keeps
            // that from ever shielding a secret value.
            let ordinary_key = label.trim_end_matches(|c: char| !label_core_char(c));
            if !ordinary_assignment_value(ordinary_key, &cleaned_value) {
                return None;
            }
            // Numeric placeholder: assignment/colon shapes
            // with a numeric value stand in the foundation
            // judgement (`host:8080`, `count=3`, `café=
            // 9811`), where an alphabetic placeholder would
            // itself read as a generic credential tail.
            // Length-preserving mode: same char count as
            // the value, so capped position-aware emission
            // keeps original offsets (`UUID=1234-ABCD` in
            // a capped window renders, not `[redacted]`),
            // unique or refused (see `ordinary_placeholder`).
            let placeholder = ordinary_placeholder(
                value.chars().count(),
                restores.len(),
                length_preserving,
                &placeholder_prefix,
                &sentinel,
                &absent_digits,
                &restores,
            )?;
            restores.push((placeholder.clone(), value.to_string()));
            Some(format!("{key_raw}{placeholder}{suffix}"))
        })();
        out.push_str(protected.as_deref().unwrap_or(tok));
    }
    (out, restores)
}

/// Restore surviving placeholders in one pass: a
/// per-placeholder replace over an assignment flood is
/// quadratic. Placeholders are numeric; scan for digit
/// runs and look each up.
fn restore_placeholders(redacted: &str, restores: &[(String, String)]) -> String {
    if restores.is_empty() {
        return redacted.to_string();
    }
    let lookup: std::collections::HashMap<&str, &str> = restores
        .iter()
        .map(|(placeholder, original)| (placeholder.as_str(), original.as_str()))
        .collect();
    let max_placeholder = restores.iter().map(|(p, _)| p.len()).max().unwrap_or(0);
    let first_chars: std::collections::HashSet<char> = restores
        .iter()
        .filter_map(|(p, _)| p.chars().next())
        .collect();
    let mut out = String::with_capacity(redacted.len());
    let mut rest = redacted;
    while !rest.is_empty() {
        let first = rest.chars().next().unwrap_or('\0');
        let mut hit: Option<(&str, &str)> = None;
        if first_chars.contains(&first) {
            // Longest placeholder prefixing this position
            // (bounded length, hash lookup: linear over an
            // assignment flood).
            for len in (1..=rest.len().min(max_placeholder)).rev() {
                if !rest.is_char_boundary(len) {
                    continue;
                }
                if let Some(original) = lookup.get(&rest[..len]) {
                    hit = Some((&rest[..len], original));
                    break;
                }
            }
        }
        match hit {
            Some((placeholder, original)) => {
                out.push_str(original);
                rest = &rest[placeholder.len()..];
            }
            None => {
                let ch_len = first.len_utf8();
                out.push_str(&rest[..ch_len]);
                rest = &rest[ch_len..];
            }
        }
    }
    out
}

/// Shared-engine redaction with the recovery supplement:
/// supplement, foundation (ordinary assignments
/// placeholder-protected), supplement again (a foundation
/// pass can expose a joined tail it kept, and a supplement
/// marker must not shield a following secret from the
/// foundation — its planted-marker judgement covers that).
/// Benign text keeps its exact original spelling,
/// control/format characters included: the foundation
/// strips those for judgement, and recovery sanitizers
/// escape them at display, so dropping them here would
/// change benign rendering (`a<ESC>[31mb`).
fn redact_engine(text: &str) -> String {
    let supplemented = supplement_redact(text);
    let (protected, restores) = protect_ordinary_assignments(&supplemented);
    let mut redacted = foundation_redactor().redact(&protected);
    redacted = restore_placeholders(&redacted, &restores);
    let cleaned: String = supplemented
        .chars()
        .filter(|c| !((c.is_control() && !matches!(c, '\n' | '\t' | '\r')) || is_format_char(*c)))
        .collect();
    if redacted == cleaned {
        return supplemented;
    }
    let again = supplement_redact(&redacted);
    if again != redacted {
        foundation_redactor().redact(&again)
    } else {
        redacted
    }
}

/// Display/`contains_secret`/capped parity judgement: a
/// text is secret-bearing exactly when the display sink
/// would change it (protected ordinary assignments and
/// benign control/format text stand in every sink).
pub(crate) fn contains_secret_text(text: &str) -> bool {
    redact_engine(text) != text
}

/// Redact `s` for a `cap`-char display window, by
/// *original* offset: redaction runs over a bounded wide
/// head (`cap + 4096` chars, so a secret straddling the
/// cap is recognised whole), but only material whose
/// original offset lies inside the cap is emitted.
/// Capping the redacted text instead let shrinkage pull
/// wide-head tail fragments into the narrow window
/// (second straddle). Returns the redacted head and
/// whether the original continued past the cap.
pub(crate) fn redact_capped_head(s: &str, cap: usize) -> (String, bool) {
    let beyond = s.chars().take(cap.saturating_add(1)).count() > cap;
    if cap == 0 {
        return (String::new(), beyond || !s.is_empty());
    }
    if !beyond {
        return (redact_engine(s), false);
    }
    // Foundation capped redaction is position-aware over a
    // `cap + 4096` wide window: only material whose
    // original offset lies inside the cap is emitted, so
    // shrinkage cannot pull wide-head tail fragments in.
    // Its ellipsis is stripped here; callers mark
    // truncation in their own style from `beyond`.
    // Ordinary assignments placeholder-protected over the
    // wide head with length-preserving placeholders, so
    // capped ordinary metadata (`UUID=1234-ABCD`,
    // bracket-host URLs) renders exactly as uncapped
    // display does, at the same offsets.
    let wide: String = s.chars().take(cap.saturating_add(4096)).collect();
    // Judge the wide head with the full supplement before
    // emitting the cap window (length-preserving mask):
    // supplement-judging only the capped fragment let a
    // straddling generic secret render its head fragment
    // (`colleague: ZZ…` at cap 24).
    let wide = supplement_masked_wide(&wide);
    let (protected, restores) = protect_ordinary_assignments_mode(&wide, true);
    // Foundation capped emission reserves the last kept
    // char for its ellipsis; ask for cap+1 and truncate
    // to cap so callers keep exactly `cap` chars of head
    // (their own truncation marker follows).
    let head = foundation_redactor().redact_capped(&protected, cap.saturating_add(1));
    let head = head.strip_suffix('\u{2026}').unwrap_or(&head);
    let head: String = head.chars().take(cap).collect();
    let head = restore_placeholders(&head, &restores);
    // Supplement shapes straddling the cap (`password-secr`
    // fragment inside the window) judge on the capped
    // fragment; supplement only removes material, so no
    // beyond-cap text can be pulled in by shrinkage.
    let supplemented = supplement_redact(&head);
    let head = if supplemented != head {
        foundation_redactor().redact(&supplemented)
    } else {
        head
    };
    (head, true)
}

/// `prefix + s` variant without cloning all of `s`.
fn redact_capped_prefixed(prefix: &str, s: &str, cap: usize) -> (String, bool) {
    let room = cap
        .saturating_add(4096)
        .saturating_sub(prefix.chars().count());
    let wide = format!("{prefix}{}", s.chars().take(room).collect::<String>());
    let beyond = prefix.chars().count() + s.chars().take(cap.saturating_add(1)).count() > cap;
    let (head, _) = redact_capped_head(&wide, cap);
    (head, beyond)
}

/// Redact-then-cap for echoed caller/scan text (error
/// messages, plan fields, Debug): at most `cap` chars of
/// sanitized, redacted text, truncation marked.
pub(crate) fn redacted_capped(s: &str, cap: usize) -> String {
    let (redacted, beyond) = redact_capped_head(s, cap);
    let sanitized = sanitize_text(&redacted);
    let mut it = sanitized.chars();
    let head: String = it.by_ref().take(cap).collect();
    if it.next().is_some() || beyond {
        format!("{head}...[truncated]")
    } else {
        head
    }
}

/// Renderer/echo cap: position-aware redaction (see
/// `redact_capped_head`), sanitized, at most `cap` chars
/// plus an ellipsis when the original was truncated —
/// never silent, even when shrinkage or a dropped
/// straddling token made the output look complete.
#[doc(hidden)]
pub fn redact_capped_text(s: &str, cap: usize) -> String {
    let (redacted, beyond) = redact_capped_head(s, cap);
    let sanitized = sanitize_text(&redacted);
    let mut it = sanitized.chars();
    let head: String = it.by_ref().take(cap).collect();
    if it.next().is_some() || beyond {
        format!("{head}…")
    } else {
        head
    }
}

pub fn sane_point_time(t: i64, now: i64) -> bool {
    t >= 946_684_800 && t <= now.saturating_add(86_400)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH") {
        // Cap PATH entries scanned: a million-entry PATH must
        // not turn detection into millions of filesystem probes.
        for dir in std::env::split_paths(&path).take(256) {
            // Empty/relative PATH entries resolve under the launch
            // cwd: a planted ./timeshift must not count as an
            // installed provider.
            if !dir.is_absolute() {
                continue;
            }
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return std::fs::canonicalize(&cand).ok();
            }
        }
    }
    for cand in [
        format!("/usr/bin/{name}"),
        format!("/usr/sbin/{name}"),
        format!("/bin/{name}"),
    ] {
        let p = PathBuf::from(&cand);
        if is_executable_file(&p) {
            return std::fs::canonicalize(&p).ok();
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    // Trusted-tool binding: the canonical target must live in a
    // system directory, be root-owned (Unix) and not group/world
    // writable. A planted ~/bin/timeshift on PATH, or a trusted
    // symlink escaping into a home directory, is not the provider
    // binary an admin-terminal preview may name.
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    const TRUSTED: [&str; 6] = [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/local/bin/",
        "/usr/local/sbin/",
    ];
    if !TRUSTED
        .iter()
        .any(|d| canon.to_string_lossy().starts_with(d))
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The parent directory too: a root-owned binary in a
        // group/world-writable directory can be replaced by
        // whoever can write the directory, however clean the
        // file's own mode looks.
        let parent_ok = canon
            .parent()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.is_dir() && m.uid() == 0 && m.permissions().mode() & 0o022 == 0)
            .unwrap_or(false);
        parent_ok
            && std::fs::metadata(&canon)
                .map(|m| {
                    m.is_file()
                        && m.uid() == 0
                        && m.permissions().mode() & 0o111 != 0
                        && m.permissions().mode() & 0o022 == 0
                })
                .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        canon.is_file()
    }
}

pub fn root_fstype_from_mounts(mounts: &str) -> Option<String> {
    // Last root mount wins: a later overmount of / is the
    // effective root filesystem, not the first line in the table.
    // A malformed root line (missing/invalid fstype) clears any
    // earlier verdict: the effective root is then unknown, not
    // whatever an earlier, overmounted line claimed. Fstype is
    // a kernel token ([a-z0-9._-]); anything else (control or
    // escape bytes, uppercase inventions) is not a fstype.
    let mut found = None;
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(_dev), Some(mount)) = (f.next(), f.next()) else {
            continue;
        };
        if mount == "/" {
            found = f
                .next()
                .filter(|t| {
                    !t.is_empty()
                        && t.len() <= 64
                        && t.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'_' | b'-')
                        })
                })
                .map(str::to_string);
        }
    }
    found
}

/// Read a kernel-generated text file (`/proc/...`, `/sys/...`)
/// bounded and lossily. A non-UTF8 mountpoint/device elsewhere in
/// `/proc/mounts` must not fail the whole read and leave the root
/// filesystem "unreadable"; lossy conversion keeps every parseable
/// line. No regular-file requirement: kernel files report size 0
/// and are not all regular. Mirrors the installer helper (#518),
/// including fail-closed oversize: a table cut at the cap could
/// hide the root line, so oversize errors (root fstype then
/// reports unknown) instead of parsing a truncated prefix.
fn read_kernel_text(path: &Path, cap: u64) -> std::io::Result<String> {
    use std::io::Read;
    if cap == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "kernel-text cap must be positive",
        ));
    }
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {cap}-byte kernel-text cap", path.display()),
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Strict JSON object field extraction. The whole document must
/// be one well-formed JSON object (no trailing garbage, no
/// duplicate top-level keys, strict string escapes, no raw
/// control characters, bounded nesting) and the field must be a
/// top-level string. A `"comments"` buried in a nested object, a
/// string value, or a malformed document proves nothing about a
/// snapshot, so it must not verify one.
/// Presence-aware field state: a present-but-non-string field
/// is not the same evidence as an absent one (a `created`
/// number/null/object cannot agree with a directory date).
enum JsonField {
    Malformed,
    Absent,
    NonString,
    Str(String),
}

pub fn json_string_field(json: &str, key: &str) -> Option<String> {
    match json_field(json, key) {
        JsonField::Str(v) => Some(v),
        _ => None,
    }
}

fn json_field(json: &str, key: &str) -> JsonField {
    match json_field_inner(json, key) {
        None => JsonField::Malformed,
        Some(None) => JsonField::Absent,
        Some(Some(None)) => JsonField::NonString,
        Some(Some(Some(v))) => JsonField::Str(v),
    }
}

/// `None` = malformed document, `Some(None)` = key absent,
/// `Some(Some(None))` = present but not a string,
/// `Some(Some(Some(v)))` = present string value.
fn json_field_inner(json: &str, key: &str) -> Option<Option<Option<String>>> {
    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl P<'_> {
        fn ws(&mut self) {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.ws();
            self.b.get(self.i).copied()
        }
        fn eat(&mut self, c: u8) -> Option<()> {
            if self.peek() == Some(c) {
                self.i += 1;
                Some(())
            } else {
                None
            }
        }
        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = String::new();
            loop {
                let c = *self.b.get(self.i)?;
                self.i += 1;
                match c {
                    b'"' => return Some(out),
                    b'\\' => {
                        let e = *self.b.get(self.i)?;
                        self.i += 1;
                        match e {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{8}'),
                            b'f' => out.push('\u{c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let hex = |p: &mut Self| -> Option<u32> {
                                    let mut v = 0u32;
                                    for _ in 0..4 {
                                        let d = *p.b.get(p.i)? as char;
                                        p.i += 1;
                                        v = v * 16 + d.to_digit(16)?;
                                    }
                                    Some(v)
                                };
                                let mut cp = hex(self)?;
                                if (0xd800..0xdc00).contains(&cp) {
                                    // High surrogate needs its pair.
                                    if self.b.get(self.i) != Some(&b'\\')
                                        || self.b.get(self.i + 1) != Some(&b'u')
                                    {
                                        return None;
                                    }
                                    self.i += 2;
                                    let lo = hex(self)?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return None;
                                    }
                                    cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                } else if (0xdc00..0xe000).contains(&cp) {
                                    return None;
                                }
                                out.push(char::from_u32(cp)?);
                            }
                            _ => return None,
                        }
                    }
                    0x00..=0x1f => return None,
                    _ => {
                        // Copy one UTF-8 scalar (input is &str, so
                        // sequences are well-formed; step by its
                        // leading-byte length).
                        let len = if c < 0x80 {
                            1
                        } else if c >= 0xf0 {
                            4
                        } else if c >= 0xe0 {
                            3
                        } else {
                            2
                        };
                        let end = self.i - 1 + len;
                        out.push_str(std::str::from_utf8(self.b.get(self.i - 1..end)?).ok()?);
                        self.i = end;
                    }
                }
            }
        }
        fn value(&mut self, depth: usize) -> Option<Option<String>> {
            if depth > 32 {
                return None;
            }
            match self.peek()? {
                b'"' => self.string().map(Some),
                b'{' => {
                    self.i += 1;
                    let mut seen: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    if self.eat(b'}').is_some() {
                        return Some(None);
                    }
                    loop {
                        let k = self.string()?;
                        // Hash set + key cap: Vec::contains made
                        // a 64 KiB info.json with ~6.5k keys
                        // quadratic, five parses per point.
                        if seen.len() >= 512 || !seen.insert(k) {
                            return None;
                        }
                        self.eat(b':')?;
                        self.value(depth + 1)?;
                        if self.eat(b',').is_some() {
                            continue;
                        }
                        self.eat(b'}')?;
                        return Some(None);
                    }
                }
                b'[' => {
                    self.i += 1;
                    if self.eat(b']').is_some() {
                        return Some(None);
                    }
                    loop {
                        self.value(depth + 1)?;
                        if self.eat(b',').is_some() {
                            continue;
                        }
                        self.eat(b']')?;
                        return Some(None);
                    }
                }
                b't' => self.lit("true"),
                b'f' => self.lit("false"),
                b'n' => self.lit("null"),
                b'-' | b'0'..=b'9' => self.number(),
                _ => None,
            }
        }
        fn lit(&mut self, word: &str) -> Option<Option<String>> {
            if self.b[self.i..].starts_with(word.as_bytes()) {
                self.i += word.len();
                Some(None)
            } else {
                None
            }
        }
        fn number(&mut self) -> Option<Option<String>> {
            let start = self.i;
            if self.b.get(self.i) == Some(&b'-') {
                self.i += 1;
            }
            match self.b.get(self.i) {
                Some(b'0') => self.i += 1,
                Some(b'1'..=b'9') => {
                    while self
                        .b
                        .get(self.i)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                    {
                        self.i += 1;
                    }
                }
                _ => return None,
            }
            if self.b.get(self.i) == Some(&b'.') {
                self.i += 1;
                if !self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    return None;
                }
                while self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    self.i += 1;
                }
            }
            if matches!(self.b.get(self.i), Some(b'e') | Some(b'E')) {
                self.i += 1;
                if matches!(self.b.get(self.i), Some(b'+') | Some(b'-')) {
                    self.i += 1;
                }
                if !self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    return None;
                }
                while self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    self.i += 1;
                }
            }
            if self.i == start {
                return None;
            }
            Some(None)
        }
    }
    let mut p = P {
        b: json.as_bytes(),
        i: 0,
    };
    p.eat(b'{')?;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut found: Option<Option<String>> = None;
    if p.eat(b'}').is_none() {
        loop {
            let k = p.string()?;
            if seen.len() >= 512 || !seen.insert(k.clone()) {
                return None;
            }
            p.eat(b':')?;
            let v = p.value(0)?;
            if k == key {
                // Present (string or not): record which, and
                // still validate the rest of the document.
                found = Some(v);
            }
            if p.eat(b',').is_some() {
                continue;
            }
            p.eat(b'}')?;
            break;
        }
    }
    p.ws();
    if p.i != p.b.len() {
        return None;
    }
    Some(found)
}

/// Strict-enough XML field extraction for snapper `info.xml`:
/// comments/CDATA/processing instructions are skipped (a field
/// inside a comment is not a field), duplicate fields are
/// ambiguous and refuse, nested markup inside the field refuses,
/// and entities are decoded (invalid entities refuse). Text is
/// exact: snapper writes field values unpadded, so a value with
/// leading/trailing whitespace (ASCII, NBSP/Unicode space, an
/// entity spelling, or a whitespace format char) is refused
/// instead of trim-repaired into the identity it names; empty
/// is `None`.
///
/// The scan is tag-aware, not substring search: a field spelled
/// inside another element's attribute value
/// (`<x note="<date>...</date>">`) is not an element and must
/// never verify a restore point. Unbalanced/malformed markup
/// refuses whole.
pub fn xml_field(xml: &str, tag: &str) -> Option<String> {
    xml_field_scan(xml, tag, false)
}

/// Like [`xml_field`], but only a direct child of the fragment
/// counts: snapper fields nested inside a wrapper element are
/// not the `<snapshot>` children snapper itself would read.
fn xml_direct_child_field(xml: &str, tag: &str) -> Option<String> {
    xml_field_scan(xml, tag, true)
}

fn xml_field_scan(xml: &str, tag: &str, direct_only: bool) -> Option<String> {
    if xml.len() > 1024 * 1024 {
        return None;
    }
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let bytes = xml.as_bytes();
    let name_ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    let mut stack: Vec<&str> = Vec::new();
    let mut occurrences = 0usize;
    let mut result: Option<String> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel) = xml[i..].find('<') else { break };
        let lt = i + rel;
        // Comments/CDATA/PIs at tag position are skipped whole;
        // the same spellings inside an attribute value never
        // reach here (opening tags are scanned quote-aware).
        let mut skipped = false;
        for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
            if xml[lt..].starts_with(open) {
                let after = lt + open.len();
                i = after + xml[after..].find(close)? + close.len();
                skipped = true;
                break;
            }
        }
        if skipped {
            continue;
        }
        if xml[lt..].starts_with("<!") {
            // DOCTYPE/ENTITY can define entities or carry fake
            // fields in an internal subset; never needed here.
            return None;
        }
        if xml[lt..].starts_with("</") {
            let name_start = lt + 2;
            let mut j = name_start;
            while j < bytes.len() && name_ok(bytes[j]) {
                j += 1;
            }
            if j == name_start {
                return None;
            }
            let name = &xml[name_start..j];
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if bytes.get(j) != Some(&b'>') || stack.pop() != Some(name) {
                return None; // malformed or unbalanced close
            }
            i = j + 1;
            continue;
        }
        // Opening tag: name, then quote-aware scan to '>'.
        let name_start = lt + 1;
        if !bytes
            .get(name_start)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return None; // bare '<' in text is not XML
        }
        let mut j = name_start;
        while j < bytes.len() && name_ok(bytes[j]) {
            j += 1;
        }
        let name = &xml[name_start..j];
        let mut quote: Option<u8> = None;
        let mut gt = None;
        for k in j..bytes.len() {
            match (quote, bytes[k]) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(bytes[k]),
                (None, b'>') => {
                    gt = Some(k);
                    break;
                }
                (None, b'<') => return None,
                (None, _) => {}
            }
        }
        let gt = gt?;
        let self_closing = xml[lt..gt].trim_end().ends_with('/');
        if name == tag {
            // Snapper writes field elements bare: attributes
            // (or malformed tag junk) on the field itself are
            // not that grammar and verify nothing.
            let inner = xml[j..gt].trim();
            let inner = if self_closing {
                inner.strip_suffix('/').unwrap_or(inner).trim()
            } else {
                inner
            };
            if !inner.is_empty() {
                return None;
            }
        }
        if name != tag {
            if !self_closing {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(name);
            }
            i = gt + 1;
            continue;
        }
        occurrences += 1;
        if occurrences > 1 {
            return None; // duplicate field: ambiguous
        }
        if direct_only && !stack.is_empty() {
            // Nested occurrence: not a direct child, and a
            // second (direct) one would be ambiguous above.
            if !self_closing {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(name);
            }
            i = gt + 1;
            continue;
        }
        if self_closing {
            i = gt + 1; // empty field: result stays None
            continue;
        }
        // Capture text up to the matching close; any other '<'
        // is nested markup, not a text field.
        let content = gt + 1;
        let close_lt = content + xml[content..].find('<')?;
        if !xml[close_lt..].starts_with(&format!("</{tag}")) {
            return None;
        }
        let mut j = close_lt + 2 + tag.len();
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if bytes.get(j) != Some(&b'>') {
            return None;
        }
        let text = decode_xml_entities(&xml[content..close_lt])?;
        if text.trim() != text.as_str() || text.chars().any(|c| c.is_control() || is_format_char(c))
        {
            return None;
        }
        result = if text.is_empty() { None } else { Some(text) };
        i = j + 1;
    }
    if !stack.is_empty() {
        return None; // unclosed elements: malformed document
    }
    result
}

fn decode_xml_entities(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let semi = rest[i..].find(';')? + i;
        let ent = &rest[i + 1..semi];
        let ch = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let cp = if let Some(hex) = ent.strip_prefix("#x").or(ent.strip_prefix("#X")) {
                    if hex.is_empty() || hex.len() > 6 {
                        return None;
                    }
                    u32::from_str_radix(hex, 16).ok()?
                } else if let Some(dec) = ent.strip_prefix('#') {
                    if dec.is_empty() || dec.len() > 7 || !dec.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    dec.parse().ok()?
                } else {
                    return None;
                };
                char::from_u32(cp).filter(|c| !c.is_control() && !is_format_char(*c))?
            }
        };
        out.push(ch);
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

pub fn unix_from_ymd_hms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    // Real calendar validation: days-in-month with leap years,
    // a bounded year range, and checked arithmetic throughout,
    // so hostile fields (2026-02-30, year 10^18) refuse instead
    // of rolling over or overflowing.
    if !(1900..=9999).contains(&y) || !(1..=12).contains(&mo) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if d == 0 || d > days_in_month {
        return None;
    }
    let days = foundation::time::days_from_civil(y, mo, d);
    days.checked_mul(86_400)?
        .checked_add(h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

/// Strict unsigned decimal field of an exact width: digits only
/// (no sign, spaces or leading `+` that `parse` would otherwise
/// accept), and exactly `width` of them, so a 10-digit field can
/// never wrap through an `as u32` cast into a valid month/hour.
fn parse_digits_width(s: &str, width: usize) -> Option<i64> {
    if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn parse_timeshift_dir_name(name: &str) -> Option<i64> {
    let (date, time) = name.split_once('_')?;
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split('-').collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    unix_from_ymd_hms(
        parse_digits_width(d[0], 4)?,
        parse_digits_width(d[1], 2)? as u32,
        parse_digits_width(d[2], 2)? as u32,
        parse_digits_width(t[0], 2)? as u32,
        parse_digits_width(t[1], 2)? as u32,
        parse_digits_width(t[2], 2)? as u32,
    )
}

pub fn parse_snapper_date(s: &str) -> Option<i64> {
    // Exact writer spelling `YYYY-MM-DD HH:MM:SS`: no trim
    // repair of padded text, one ASCII-space separator (the
    // exact field widths below refuse any other spacing).
    let (date, time) = s.split_once(' ')?;
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    unix_from_ymd_hms(
        parse_digits_width(d[0], 4)?,
        parse_digits_width(d[1], 2)? as u32,
        parse_digits_width(d[2], 2)? as u32,
        parse_digits_width(t[0], 2)? as u32,
        parse_digits_width(t[1], 2)? as u32,
        parse_digits_width(t[2], 2)? as u32,
    )
}

/// Cap for snapshot metadata text (`info.json` / `info.xml`): a
/// planted multi-GB or fifo file in a snapshot store must not be
/// loaded whole (or block detection) before field extraction.
const MAX_SNAPSHOT_INFO_BYTES: u64 = 65_536;

fn read_snapshot_info(path: &Path) -> String {
    use std::io::Read;
    // O_NONBLOCK + fstat, not stat-then-open: a fifo swapped in
    // after a metadata check would block a plain open forever
    // before any regular-file check could refuse it.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK: a symlinked info/config file
        // must not fabricate a verified point (or a valid config)
        // from outside the store, and a fifo must not block.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const FLAGS: i32 = 0x0100 | 0x0004;
        opts.custom_flags(FLAGS);
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return String::new();
        }
    }
    let Ok(file) = opts.open(path) else {
        return String::new();
    };
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return String::new();
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_SNAPSHOT_INFO_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_SNAPSHOT_INFO_BYTES
    {
        return String::new();
    }
    String::from_utf8(buf).unwrap_or_default()
}

/// Bounds for snapshot-store listings: a planted huge directory
/// must not exhaust memory or stall detection by sheer entry
/// count. Real timeshift/snapper stores hold far fewer entries.
const MAX_STORE_ENTRIES_SCANNED: usize = 8192;
const MAX_STORE_SUBDIRS: usize = 1024;
const MAX_SNAPPER_CONFIGS: usize = 256;

/// `(subdirs, truncated)`: `truncated` is true when a cap cut
/// the listing short, so callers must not present the result
/// as the store's complete contents.
fn list_subdirs(path: &Path) -> Result<(Vec<PathBuf>, bool), std::io::Error> {
    list_subdirs_capped(path, MAX_STORE_ENTRIES_SCANNED, MAX_STORE_SUBDIRS)
}

fn list_subdirs_capped(
    path: &Path,
    max_scanned: usize,
    max_collected: usize,
) -> Result<(Vec<PathBuf>, bool), std::io::Error> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut scanned = 0usize;
    let mut rd = std::fs::read_dir(path)?;
    if max_collected == 0 {
        return Ok((out, rd.next().is_some()));
    }
    // Cap during iteration, not after collecting: collecting
    // first is exactly the unbounded allocation being refused.
    loop {
        if scanned >= max_scanned {
            truncated = rd.next().is_some();
            break;
        }
        let Some(entry) = rd.next() else { break };
        scanned += 1;
        // One unreadable entry must not hide every other point.
        let Ok(entry) = entry else { continue };
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            out.push(entry.path());
            if out.len() >= max_collected {
                truncated = rd.next().is_some();
                break;
            }
        }
    }
    out.sort();
    Ok((out, truncated))
}

/// Snapper config names, bounded the same way: only the first
/// `MAX_SNAPPER_CONFIGS` names are kept for the status detail.
/// The bool flags a listing cut short by either cap.
/// A snapper config is `KEY="value"` lines; an empty or
/// garbage regular file in the configs directory is not a
/// config and must not make the provider Available. Require
/// a plausible SUBVOLUME assignment (every real snapper
/// config carries one) in a bounded, regular-file read.
/// The exact SUBVOLUME a snapper config names, or None when
/// the config is not snapper grammar: exactly one
/// `SUBVOLUME="<absolute normalized path>"` assignment.
/// Relative/traversal/duplicate/spaced/single-quoted forms
/// would snapshot a different target than the name implies.
fn snapper_config_subvolume(path: &Path) -> Option<String> {
    let text = read_snapshot_info(path);
    if text.is_empty() || text.len() > 64 * 1024 {
        return None;
    }
    let mut found: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "SUBVOLUME" {
            continue;
        }
        if key != "SUBVOLUME" || found.is_some() {
            return None;
        }
        let value = value.trim();
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        if inner.is_empty()
            || inner.len() > 1024
            || !inner.starts_with('/')
            || inner.contains(['"', '\'', '\\'])
            || inner.chars().any(|c| c.is_control() || is_format_char(c))
            || inner.split('/').any(|part| part == "." || part == "..")
            || (inner.len() > 1 && inner.ends_with('/'))
            || inner.contains("//")
        {
            return None;
        }
        found = Some(inner.to_string());
    }
    found
}

fn snapper_config_names(dir: &Path) -> (Vec<String>, bool) {
    if has_symlink_component(dir) {
        return (Vec::new(), false);
    }
    let Ok(mut rd) = std::fs::read_dir(dir) else {
        return (Vec::new(), false);
    };
    let mut names = Vec::new();
    let mut truncated = false;
    let mut scanned = 0usize;
    loop {
        if scanned >= MAX_STORE_ENTRIES_SCANNED || names.len() >= MAX_SNAPPER_CONFIGS {
            truncated = rd.next().is_some();
            break;
        }
        let Some(entry) = rd.next() else { break };
        scanned += 1;
        let Ok(entry) = entry else { continue };
        // Regular files only: a directory or symlink in
        // the configs dir is not a snapper config.
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        // Config names are joined into the provider detail:
        // a planted name carrying control/format chars (or
        // path punctuation) must not spoof that detail.
        // Snapper config names are plain identifiers.
        if !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && !name.starts_with('.')
            && !name.ends_with('.')
            && snapper_config_subvolume(&entry.path())
                .is_some_and(|sub| name != "root" || sub == "/")
        {
            names.push(name);
        }
    }
    // Deterministic order: read_dir order must not change
    // which config a plan binds to.
    names.sort();
    names.dedup();
    (names, truncated)
}

/// Minimal timeshift.json validity: a JSON object carrying a
/// backup-device choice. A garbage or empty file is not a
/// configuration, however it got there.
pub fn timeshift_config_valid(text: &str) -> bool {
    // Shape, not mere presence: a planted "x" uuid or a relative
    // / traversing device path is not a backup-device choice,
    // however valid the JSON around it. UUID spellings timeshift
    // records: filesystem GUID, FAT XXXX-XXXX, NTFS 16-hex.
    // No trim-repair: timeshift records the device choice
    // unpadded; a padded string is not that evidence.
    let uuid_ok = |v: &str| {
        let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
        let parts: Vec<&str> = v.split('-').collect();
        match parts.len() {
            5 => [8, 4, 4, 4, 12]
                .iter()
                .zip(&parts)
                .all(|(w, p)| p.len() == *w && hex(p)),
            2 => parts.iter().all(|p| p.len() == 4 && hex(p)),
            1 => v.len() == 16 && hex(v),
            _ => false,
        }
    };
    let path_ok = |v: &str| {
        v.starts_with('/')
            && v.len() <= 512
            && !v
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || is_format_char(c))
            && v.split('/')
                .skip(1)
                .all(|p| !p.is_empty() && p != "." && p != "..")
    };
    json_string_field(text, "backup_device_uuid")
        .map(|v| uuid_ok(&v))
        .unwrap_or(false)
        || json_string_field(text, "backup_device_path")
            .map(|v| path_ok(&v))
            .unwrap_or(false)
}

/// Build a Timeshift point from a store directory name + its
/// info.json text. `verified` only when the metadata parses
/// (JSON object with a known field) and the date is sane; a
/// bare directory with a date-shaped name is listed honestly
/// as unverified, never claimed as a proven restore point.
fn timeshift_point(name: &str, info: &str, now: i64) -> Option<RestorePoint> {
    let created = parse_timeshift_dir_name(name)?;
    // Cap retained text: a planted store must not pin megabytes
    // of label/tags per point in memory (and every export).
    let comment: String = json_string_field(info, "comments")
        .unwrap_or_default()
        .chars()
        .take(256)
        .collect();
    let tags_raw = json_string_field(info, "tags").unwrap_or_default();
    let tags: Vec<String> = tags_raw
        .split_whitespace()
        .take(16)
        .map(|t| t.chars().take(64).collect())
        .collect();
    let kind = if tags.iter().any(|t| t == "ondemand") {
        SnapshotKind::Manual
    } else if tags.is_empty() {
        SnapshotKind::Unknown
    } else {
        SnapshotKind::Scheduled
    };
    // json_string_field validates the whole document; a present
    // `created` must also agree with the directory date, so
    // metadata copied from another snapshot verifies nothing.
    let created_field = json_field(info, "created");
    let created_agrees = match &created_field {
        // Absent is the only non-string state that can agree:
        // a present number/null/object/array/bool (or a
        // malformed document) proves nothing about this
        // snapshot's date.
        JsonField::Absent => true,
        JsonField::Str(c) => {
            // Exact agreement only: a padded created string
            // is not the metadata timeshift writes.
            c.as_str() == name.replace('_', " ")
                || (c.len() <= 19
                    && !c.is_empty()
                    && !(c.len() > 1 && c.starts_with('0'))
                    && c.bytes().all(|b| b.is_ascii_digit())
                    && c.parse::<i64>().map(|t| t == created).unwrap_or(false))
        }
        JsonField::NonString | JsonField::Malformed => false,
    };
    // Present-but-empty fields prove nothing: {"comments":""}
    // is a planted shell, not metadata.
    let nonempty = |k: &str| json_string_field(info, k).is_some_and(|v| !v.trim().is_empty());
    let metadata_ok = created_agrees
        && (nonempty("comments") || nonempty("tags") || matches!(created_field, JsonField::Str(_)));
    let verified = metadata_ok && sane_point_time(created, now);
    Some(RestorePoint {
        id: format!("timeshift:{name}"),
        provider_id: "timeshift".into(),
        label: if comment.is_empty() {
            format!("Timeshift {name}")
        } else {
            comment.clone()
        },
        created_unix: Some(created),
        created_label: name.replace('_', " "),
        kind,
        size_bytes: None,
        description: if verified {
            "Read from the Timeshift snapshot store on disk. Size is not computed (would need a privileged scan).".into()
        } else {
            "Directory in the Timeshift store, but its info.json metadata is missing/unparseable or its date is not sane: unverified, not a proven restore point.".into()
        },
        verified,
        tags,
    })
}

/// The `<snapshot>` body of a snapper `info.xml`, or `None`
/// when the document is not the shape snapper writes: XML
/// whitespace (space/tab/CR/LF only -- NBSP/BOM padding is not
/// trimmed into a document) around one `<snapshot>` element,
/// optionally preceded by a real XML declaration
/// (`version="1.0"`, optional UTF-8 encoding / standalone).
/// A declaration lookalike (`<?xmlfoo?>`, `<?xml?>`, a foreign
/// encoding the UTF-8 read would misdecode) verifies nothing.
fn snapper_info_inner(info: &str) -> Option<&str> {
    let xml_ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let t = info.trim_matches(xml_ws);
    let t = if let Some(rest) = t.strip_prefix("<?xml") {
        // Declaration grammar: whitespace, then version, then
        // optional encoding, then optional standalone, in
        // order, each `name="value"` (either quote).
        fn attr<'a>(rest: &'a str, name: &str, values: &[&str]) -> Option<&'a str> {
            let rest = rest.strip_prefix(name)?.strip_prefix('=')?;
            let (quote, rest) = rest.split_at_checked(1)?;
            if quote != "\"" && quote != "'" {
                return None;
            }
            let (value, rest) = rest.split_once(quote)?;
            values.contains(&value).then_some(rest)
        }
        let mut rest = rest;
        let mut seen_ws = false;
        while let Some(r) = rest.strip_prefix(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n')) {
            seen_ws = true;
            rest = r;
        }
        if !seen_ws {
            return None;
        }
        rest = attr(rest, "version", &["1.0"])?;
        for (name, values) in [
            ("encoding", &["UTF-8"][..]),
            ("standalone", &["yes", "no"][..]),
        ] {
            let mut r = rest;
            let mut ws = false;
            while let Some(x) = r.strip_prefix(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n')) {
                ws = true;
                r = x;
            }
            if ws {
                if let Some(x) = attr(r, name, values) {
                    rest = x;
                }
            }
        }
        let rest = rest.trim_start_matches(xml_ws);
        rest.strip_prefix("?>")?.trim_start_matches(xml_ws)
    } else {
        t
    };
    let body = t.strip_prefix("<snapshot>")?.strip_suffix("</snapshot>")?;
    if body.contains("<snapshot>") || body.contains("</snapshot>") {
        return None;
    }
    Some(body)
}

/// Build a snapper point from a numeric store directory + its
/// info.xml text. `verified` only when the metadata parses
/// (snapshot element, known type, sane date).
fn snapper_point(num: &str, info: &str, now: i64) -> Option<RestorePoint> {
    // Canonical number only: "01" and "1" are one snapshot,
    // not two points; unbounded digit strings are not ids.
    if num.is_empty()
        || num.len() > 10
        || !num.bytes().all(|b| b.is_ascii_digit())
        || (num.len() > 1 && num.starts_with('0'))
    {
        return None;
    }
    // Fields count only inside the single <snapshot> element
    // of an exact-shape document: a date/type after
    // </snapshot> (or in a second element) verifies nothing.
    let document = snapper_info_inner(info);
    let inner = document.unwrap_or("");
    let date_label = xml_direct_child_field(inner, "date").unwrap_or_default();
    let desc: String = xml_direct_child_field(inner, "description")
        .unwrap_or_default()
        .chars()
        .take(256)
        .collect();
    let typ = xml_direct_child_field(inner, "type").unwrap_or_default();
    let kind = match typ.as_str() {
        "single" => SnapshotKind::Manual,
        "pre" | "post" => SnapshotKind::PreUpdate,
        _ => SnapshotKind::Unknown,
    };
    // A present <num> must name this directory: metadata
    // copied from another snapshot (or a duplicate/empty/
    // non-canonical num) verifies nothing. Absent keeps the
    // historical behaviour.
    let num_agrees = match xml_direct_child_field(inner, "num") {
        Some(v) => v == num,
        None => !inner.match_indices("<num").any(|(i, _)| {
            matches!(
                inner.as_bytes().get(i + 4),
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
            )
        }),
    };
    let created = parse_snapper_date(&date_label);
    let verified = num_agrees
        && document.is_some()
        && matches!(typ.as_str(), "single" | "pre" | "post")
        && created.map(|t| sane_point_time(t, now)).unwrap_or(false);
    Some(RestorePoint {
        id: format!("snapper:{num}"),
        provider_id: "snapper".into(),
        label: if desc.is_empty() {
            format!("Snapper #{num}")
        } else {
            desc.clone()
        },
        created_unix: created,
        created_label: if date_label.is_empty() {
            format!("snapshot {num}")
        } else {
            date_label
        },
        kind,
        size_bytes: None,
        description: if verified {
            "Read from /.snapshots info.xml. Size is not computed (needs a privileged btrfs scan)."
                .into()
        } else {
            "Directory in /.snapshots, but its info.xml metadata is missing/unparseable or its date is not sane: unverified, not a proven restore point.".into()
        },
        verified,
        tags: if typ.is_empty() {
            Vec::new()
        } else {
            vec![typ]
        },
    })
}

/// True when any existing component of `path` (including
/// itself) is a symlink: a linked parent (/timeshift -> /tmp/x)
/// makes the store under it prove nothing, even when the leaf
/// directory itself is real.
fn has_symlink_component(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if std::fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// A snapshot directory holding only metadata is a planted
/// shell, not a restore point: verified additionally requires
/// the provider's exact payload entry — Timeshift's
/// `localhost/` tree, Snapper's `snapshot/` subvolume — as a
/// real (non-symlink) directory holding at least one real
/// (non-symlink) entry. Any other file beside the info file
/// (a planted `payload.txt`, an empty `localhost/`, a symlinked
/// `snapshot -> /etc`) proves nothing. Bounded: only the named
/// entry and its first entries are probed.
fn has_snapshot_payload(dir: &Path, payload_name: &str) -> bool {
    let payload = dir.join(payload_name);
    // symlink_metadata, not metadata: a symlinked payload dir
    // must not be followed into whatever it points at.
    match std::fs::symlink_metadata(&payload) {
        Ok(m) if m.file_type().is_dir() => {}
        _ => return false,
    }
    let Ok(rd) = std::fs::read_dir(&payload) else {
        return false;
    };
    for entry in rd.take(64) {
        let Ok(entry) = entry else { continue };
        if entry
            .file_type()
            .map(|t| t.is_dir() || t.is_file())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn detect_timeshift(points: &mut Vec<RestorePoint>) -> Provider {
    let exe = find_in_path("timeshift");
    let stores = [
        "/timeshift/snapshots",
        "/run/timeshift/backup/timeshift/snapshots",
    ];
    let mut store_found: Option<PathBuf> = None;
    // Store that actually holds a verified point, preferred
    // for store_path/detail over a merely-readable first store.
    let mut verified_store: Option<PathBuf> = None;
    let mut denied = false;
    let mut truncated = false;
    // Both stores are checked: the root-device store and the
    // mounted backup-device store can each hold points the
    // other lacks, so stopping at the first readable one hid
    // real points (and let an empty first store mask them).
    // Same-id points across stores are listed once.
    for store in stores {
        let p = Path::new(store);
        // A symlinked store root points outside the expected
        // store; its contents prove nothing about Timeshift.
        if has_symlink_component(p) || !p.is_dir() {
            continue;
        }
        match list_subdirs(p) {
            Ok((dirs, cut)) => {
                truncated |= cut;
                if store_found.is_none() {
                    store_found = Some(p.to_path_buf());
                }
                for dir in dirs {
                    let name = dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let info = read_snapshot_info(&dir.join("info.json"));
                    if let Some(mut point) = timeshift_point(&name, &info, now_unix()) {
                        if point.verified && !has_snapshot_payload(&dir, "localhost") {
                            point.verified = false;
                            point.description = "Directory in the Timeshift store with parseable info.json but no non-empty localhost/ payload tree: unverified, not a proven restore point.".into();
                        }
                        if point.verified && verified_store.is_none() {
                            verified_store = Some(p.to_path_buf());
                        }
                        // Cross-store merge preferring the
                        // verified copy: an unverified shell in
                        // the first store must not shadow the
                        // verified point of the same name in
                        // the second (or vice versa).
                        match points.iter_mut().find(|pt| pt.id == point.id) {
                            Some(existing) => {
                                if point.verified && !existing.verified {
                                    *existing = point;
                                }
                            }
                            None => points.push(point),
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => {}
        }
    }
    let truncated_note = if truncated {
        " Listing was truncated at the scan cap: more points may exist than are listed."
    } else {
        ""
    };
    let config = timeshift_config_valid(&read_snapshot_info(Path::new(
        "/etc/timeshift/timeshift.json",
    )));
    // Available requires proof: a valid config plus the binary,
    // or at least one verified point in the readable store. An
    // empty/garbage store directory alone proves nothing.
    let verified_points = points
        .iter()
        .filter(|pt| pt.provider_id == "timeshift" && pt.verified)
        .count();
    let store_found = verified_store.clone().or(store_found);
    let (status, detail) = if let Some(store) = &store_found {
        if (config && exe.is_some()) || verified_points > 0 {
            (
                ProviderStatus::Available,
                format!(
                    "Snapshot store readable at {}.{truncated_note}",
                    store.display()
                ),
            )
        } else {
            (
                ProviderStatus::NotConfigured,
                format!(
                    "Snapshot store at {} is readable but holds no verified point and Timeshift is not fully configured (valid config + binary required).{truncated_note}",
                    store.display()
                ),
            )
        }
    } else if denied {
        (
            ProviderStatus::PermissionDenied,
            "Snapshot store exists but is not readable without admin rights; no points are claimed.".into(),
        )
    } else if exe.is_some() || config {
        (
            ProviderStatus::NotConfigured,
            "Timeshift is installed but no readable snapshot store was found (not set up yet, or stored on an unmounted device).".into(),
        )
    } else {
        (
            ProviderStatus::NotInstalled,
            "No timeshift binary, config or snapshot store found.".into(),
        )
    };
    Provider {
        kind: ProviderKind::Timeshift,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: verified_store
            .or(store_found)
            .map(|p| p.display().to_string()),
        configs: Vec::new(),
        configs_truncated: false,
    }
}

fn detect_snapper(points: &mut Vec<RestorePoint>) -> Provider {
    let exe = find_in_path("snapper");
    let (config_names, configs_truncated) = snapper_config_names(Path::new("/etc/snapper/configs"));
    let store = Path::new("/.snapshots");
    let mut denied = false;
    let mut readable = false;
    let mut truncated = configs_truncated;
    if store.is_dir() && !has_symlink_component(store) {
        match list_subdirs(store) {
            Ok((dirs, cut)) => {
                readable = true;
                truncated |= cut;
                for dir in dirs {
                    let num = dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let info = read_snapshot_info(&dir.join("info.xml"));
                    if let Some(mut point) = snapper_point(&num, &info, now_unix()) {
                        if point.verified && !has_snapshot_payload(&dir, "snapshot") {
                            point.verified = false;
                            point.description = "Directory in /.snapshots with parseable info.xml but no non-empty snapshot/ payload subvolume: unverified, not a proven restore point.".into();
                        }
                        points.push(point);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => {}
        }
    }
    let verified_points = points
        .iter()
        .filter(|pt| pt.provider_id == "snapper" && pt.verified)
        .count();
    let truncated_note = if truncated {
        " Listing was truncated at the scan cap: more points/configs may exist than are listed."
    } else {
        ""
    };
    let (status, detail) = if readable {
        if (!config_names.is_empty() && exe.is_some()) || verified_points > 0 {
            (
                ProviderStatus::Available,
                format!(
                    "/.snapshots is readable{}.{truncated_note}",
                    if config_names.is_empty() {
                        String::new()
                    } else {
                        format!("; config(s): {}", config_names.join(", "))
                    }
                ),
            )
        } else {
            (
                ProviderStatus::NotConfigured,
                format!("/.snapshots is readable but holds no verified point and snapper is not fully configured (config + binary required).{truncated_note}"),
            )
        }
    } else if denied {
        (
            ProviderStatus::PermissionDenied,
            "/.snapshots exists but is not readable without admin rights; no points are claimed."
                .into(),
        )
    } else if exe.is_some() || !config_names.is_empty() {
        (
            ProviderStatus::NotConfigured,
            "Snapper is installed but no readable /.snapshots store was found.".into(),
        )
    } else {
        (
            ProviderStatus::NotInstalled,
            "No snapper binary, config or /.snapshots store found.".into(),
        )
    };
    Provider {
        kind: ProviderKind::Snapper,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: if readable {
            Some("/.snapshots".into())
        } else {
            None
        },
        configs: config_names,
        configs_truncated,
    }
}

fn detect_btrfs() -> Provider {
    let exe = find_in_path("btrfs");
    let fstype = read_kernel_text(Path::new("/proc/mounts"), 4 * 1024 * 1024)
        .ok()
        .and_then(|m| root_fstype_from_mounts(&m));
    let (status, detail) = match (fstype.as_deref(), exe.is_some()) {
        (Some("btrfs"), true) => (
            ProviderStatus::NotConfigured,
            "Root filesystem is Btrfs and btrfs tools are present. Subvolume listing needs admin rights, so no snapshots are claimed here; Snapper/Timeshift entries above are the readable view.".into(),
        ),
        (Some("btrfs"), false) => (
            ProviderStatus::NotConfigured,
            "Root filesystem is Btrfs but btrfs tools were not found in PATH.".into(),
        ),
        (Some(other), _) => (
            ProviderStatus::NotInstalled,
            format!("Root filesystem is {other}, not Btrfs; subvolume snapshots do not apply."),
        ),
        (None, _) => (
            ProviderStatus::NotInstalled,
            "Could not read /proc/mounts to determine the root filesystem.".into(),
        ),
    };
    Provider {
        kind: ProviderKind::Btrfs,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: None,
        configs: Vec::new(),
        configs_truncated: false,
    }
}

pub fn stub_providers(platform: PlatformKind) -> Vec<Provider> {
    match platform {
        PlatformKind::Windows => vec![Provider {
            kind: ProviderKind::WindowsRestore,
            status: ProviderStatus::Stub,
            detail: "Not scanned on this platform: on Windows, restore points are enumerated via vssadmin (needs elevation). No points are claimed here.".into(),
            executable: None,
            store_path: None,
        configs: Vec::new(),
        configs_truncated: false,
        }],
        PlatformKind::MacOs => vec![Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::Stub,
            detail: "Not scanned on this platform: on macOS, backups are enumerated via tmutil. No backups are claimed here.".into(),
            executable: None,
            store_path: None,
        configs: Vec::new(),
        configs_truncated: false,
        }],
        _ => Vec::new(),
    }
}

fn derive_backups(providers: &[Provider], points: &[RestorePoint], now: i64) -> Vec<BackupStatus> {
    providers
        .iter()
        .map(|p| {
            // Freshness from sane, non-future points only; a
            // future-dated point is reported, never counted fresh.
            let last = points
                .iter()
                .filter(|pt| pt.provider_id == p.id() && pt.verified)
                .filter_map(|pt| pt.created_unix)
                .filter(|t| sane_point_time(*t, now))
                .max();
            let has_unverified = points
                .iter()
                .any(|pt| pt.provider_id == p.id() && !pt.verified);
            let has_future = points
                .iter()
                .filter(|pt| pt.provider_id == p.id())
                .filter_map(|pt| pt.created_unix)
                .any(|t| t > now.saturating_add(86_400));
            let (state, detail) = match p.status {
                ProviderStatus::Available => match last {
                    Some(t) if now.saturating_sub(t) <= 7 * 86_400 => (
                        BackupState::Healthy,
                        format!("Latest {} point is within 7 days.", p.name()),
                    ),
                    Some(_) => (
                        BackupState::Stale,
                        format!("Latest {} point is older than 7 days.", p.name()),
                    ),
                    None if has_future => (
                        BackupState::Unknown,
                        format!(
                            "{} points are future-dated; freshness cannot be trusted.",
                            p.name()
                        ),
                    ),
                    None if has_unverified => (
                        BackupState::Unknown,
                        format!(
                            "{} has only unverified points; no backup is confirmed.",
                            p.name()
                        ),
                    ),
                    None => (
                        BackupState::NeverRun,
                        format!("{} is available but no points exist yet.", p.name()),
                    ),
                },
                ProviderStatus::Stub => (
                    BackupState::Unknown,
                    format!("{} was not scanned on this platform.", p.name()),
                ),
                ProviderStatus::PermissionDenied => (
                    BackupState::Unknown,
                    format!("{} store is not readable without admin rights.", p.name()),
                ),
                ProviderStatus::NotConfigured => (
                    BackupState::NotConfigured,
                    format!("{} is present but not set up.", p.name()),
                ),
                _ => (
                    BackupState::NotConfigured,
                    format!("{} was not detected on this machine.", p.name()),
                ),
            };
            BackupStatus {
                provider_id: p.id().into(),
                state,
                last_backup_unix: last,
                destination: p.store_path.clone(),
                detail,
            }
        })
        .collect()
}

pub fn scan_system() -> RecoveryState {
    let platform = PlatformKind::current();
    let now = now_unix();
    let mut points = Vec::new();
    let providers = match platform {
        PlatformKind::Linux => vec![
            detect_timeshift(&mut points),
            detect_snapper(&mut points),
            detect_btrfs(),
        ],
        #[cfg(windows)]
        PlatformKind::Windows => vec![winmac::detect_windows_restore(&mut points)],
        #[cfg(target_os = "macos")]
        PlatformKind::MacOs => vec![winmac::detect_time_machine(&mut points)],
        #[cfg(not(windows))]
        PlatformKind::Windows => stub_providers(platform),
        #[cfg(not(target_os = "macos"))]
        PlatformKind::MacOs => stub_providers(platform),
        PlatformKind::Other => Vec::new(),
    };
    points.sort_by_key(|p| std::cmp::Reverse(p.created_unix.unwrap_or(i64::MIN)));
    let backups = derive_backups(&providers, &points, now);
    let mut notes = vec![match platform {
        // Windows/macOS enumeration does run read-only system
        // tools; claiming otherwise would be false.
        PlatformKind::Windows | PlatformKind::MacOs => {
            "Read-only scan: only read-only enumeration tools were run and no privileges were requested.".into()
        }
        _ => {
            "Read-only scan: no snapshot commands were run and no privileges were requested.".into()
        }
    }];
    if providers.iter().any(|p| p.detail.contains("truncated")) {
        notes.push(
            "A snapshot-store listing hit the scan cap and was truncated: the point list may be incomplete."
                .into(),
        );
    }
    match platform {
        PlatformKind::Windows => notes.push(
            "Windows enumeration reads vssadmin/reagentc (unverified on hardware); applying a restore point stays in WinRE.".into(),
        ),
        PlatformKind::MacOs => notes.push(
            "macOS enumeration reads tmutil (unverified on hardware); restoring stays in macOS Recovery / Migration Assistant.".into(),
        ),
        _ => {}
    }
    RecoveryState {
        platform,
        providers,
        points,
        backups,
        boot_options: boot_options(platform),
        reset_options: reset_options(platform),
        scanned_unix: now,
        sample_data: false,
        notes,
    }
}

pub fn sample_state(now: i64) -> RecoveryState {
    let day = 86_400i64;
    let providers = vec![
        Provider {
            kind: ProviderKind::Timeshift,
            status: ProviderStatus::Available,
            detail: "Sample data: snapshot store readable at /timeshift/snapshots.".into(),
            executable: Some("/usr/bin/timeshift".into()),
            store_path: Some("/timeshift/snapshots".into()),
            configs: Vec::new(),
            configs_truncated: false,
        },
        Provider {
            kind: ProviderKind::Snapper,
            status: ProviderStatus::NotInstalled,
            detail: "Sample data: no snapper binary, config or /.snapshots store found.".into(),
            executable: None,
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        },
        Provider {
            kind: ProviderKind::Btrfs,
            status: ProviderStatus::NotInstalled,
            detail: "Sample data: root filesystem is ext4, not Btrfs.".into(),
            executable: None,
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        },
    ];
    let mk =
        |id: &str, label: &str, age_days: i64, kind: SnapshotKind, size: u64, tags: &[&str]| {
            let created = now.saturating_sub(age_days * day + 3600);
            RestorePoint {
                id: format!("timeshift:sample-{id}"),
                provider_id: "timeshift".into(),
                label: label.into(),
                created_unix: Some(created),
                created_label: format_unix_utc(created),
                kind,
                size_bytes: Some(size),
                description: "Sample restore point for layout QA. Not read from this machine."
                    .into(),
                verified: false,
                tags: tags.iter().map(|s| s.to_string()).collect(),
            }
        };
    let points = vec![
        mk(
            "1",
            "Before kernel 6.12 update",
            1,
            SnapshotKind::PreUpdate,
            2_415_919_104,
            &["ondemand"],
        ),
        mk(
            "2",
            "Weekly scheduled snapshot",
            3,
            SnapshotKind::Scheduled,
            2_308_456_448,
            &["weekly"],
        ),
        mk(
            "3",
            "Before GPU driver change",
            6,
            SnapshotKind::Manual,
            2_201_993_216,
            &["ondemand"],
        ),
        mk(
            "4",
            "Weekly scheduled snapshot",
            10,
            SnapshotKind::Scheduled,
            2_147_483_648,
            &["weekly"],
        ),
        mk(
            "5",
            "Monthly baseline",
            24,
            SnapshotKind::Scheduled,
            2_040_109_056,
            &["monthly"],
        ),
    ];
    let backups = derive_backups(&providers, &points, now);
    RecoveryState {
        platform: PlatformKind::Linux,
        providers,
        points,
        backups,
        boot_options: boot_options(PlatformKind::Linux),
        reset_options: reset_options(PlatformKind::Linux),
        scanned_unix: now,
        sample_data: true,
        notes: vec!["Sample data (--demo): not read from this machine.".into()],
    }
}

// ------------------------------------------------------------------
// Formatting helpers
// ------------------------------------------------------------------

pub fn format_unix_utc(unix: i64) -> String {
    // i128 throughout: hostile i64 extremes must not overflow.
    let unix = unix as i128;
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

pub fn format_age(now: i64, then: i64) -> String {
    if then > now {
        return "in the future".into();
    }
    let diff = now.saturating_sub(then).max(0);
    match diff {
        0..=3599 => format!("{} min ago", (diff / 60).max(1)),
        3600..=86_399 => format!("{} h ago", diff / 3600),
        _ => {
            let d = diff / 86_400;
            if d == 1 {
                "1 day ago".into()
            } else {
                format!("{d} days ago")
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

// ------------------------------------------------------------------
// Gated actions: plans only, destructive paths disabled
// ------------------------------------------------------------------

pub const CREATE_PHRASE: &str = "CREATE RESTORE POINT";

#[derive(Clone, PartialEq)]
pub struct GateCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, PartialEq)]
pub struct CreatePlan {
    pub provider_id: String,
    pub label: String,
    pub command_preview: String,
    pub checks: Vec<GateCheck>,
    pub executable: bool,
    pub blocked_reason: String,
}

impl CreatePlan {
    pub fn gates_passed(&self) -> bool {
        // Empty checks are not a pass: all() on an empty
        // iterator is true, so a fabricated/cleared plan
        // would present as gate-approved.
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }
}

/// Control or invisible format characters (bidi controls,
/// zero-width, soft hyphen, word joiner, BOM, ...): the same
/// set `sanitize_text` escapes. A label carrying them does not
/// display as the identity it claims.
#[doc(hidden)]
pub fn has_format_or_control(c: char) -> bool {
    c.is_control() || is_format_char(c)
}

pub fn validate_label(label: &str) -> Result<String, String> {
    // Bound the raw input before trim() walks it: a multi-MB
    // all-whitespace label must be refused from its head.
    if label.chars().take(4097).count() > 4096 {
        return Err("Label must be 80 characters or fewer.".into());
    }
    let label = label.trim();
    if label.is_empty() {
        return Err("Label must not be empty.".into());
    }
    // Cap before counting/scanning: a multi-MB label is
    // refused from its first 81 chars, not walked whole.
    if label.chars().take(81).count() > 80 {
        return Err("Label must be 80 characters or fewer.".into());
    }
    if label.chars().any(has_format_or_control) {
        return Err("Label must not contain control characters.".into());
    }
    // The label lands in a command preview a user may paste into
    // an admin shell, so shell metacharacters are refused
    // outright (previews additionally quote-escape: belt and
    // braces). A leading '-' would read as a flag.
    if label.starts_with('-')
        || label.chars().any(|c| {
            matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '$'
                    | '\\'
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '!'
                    | '#'
                    | '~'
                    | '*'
                    | '?'
                    | '\n'
                    | '\r'
            )
        })
    {
        return Err("Label must not contain shell metacharacters or start with '-'.".into());
    }
    // The label is retained in snapshot metadata, the plan
    // and agent JSON: a credential-shaped label
    // (`password=…`, `Bearer …`, URL userinfo) would publish
    // the secret it names. Plain prose mentioning passwords
    // ("password rotation") carries no credential and stays.
    // Consult the redactor unconditionally: separator-joined
    // (`password/<secret>`), fullwidth and entity forms carry
    // no `=:@%` for a pre-filter to notice. Plain prose
    // ("password rotation") is the one exception: a bare
    // secret key followed only by prose words stays, a bare
    // key followed by anything else is a credential label.
    // Folded judgement: non-ASCII spellings of a key or
    // prose word (`pässword rotation`, `password－…`)
    // judge as their ASCII names, by category.
    // Folded words judge minus leading/trailing
    // badge material of any category: a
    // prose-exception or bare key head spelled
    // `monkey,`, `monkey.`, `author,`, `monkey★`,
    // `password★` (or encoded `monkey%2c`) is the
    // same head word, never a spelling that shields
    // its follower.
    let folded_words: Vec<String> = label
        .split_whitespace()
        .map(|w| {
            folded_text(w)
                .trim_matches(|c: char| !label_core_char(c))
                .to_string()
        })
        .collect();
    let prose_after_key = folded_words.len() >= 2
        && supplement_bare_key_word(&folded_words[0])
        && folded_words[1..]
            .iter()
            .all(|w| PROSE_WORDS.contains(&w.as_str()));
    // Prose-exception head (`monkey`, `author`) stands
    // only by follower shape: a credential-shaped
    // follower (`monkey ZZSECRETZZ`) is a credential
    // label, prose (`monkey business`) stays.
    if folded_words.len() >= 2
        && PROSE_EXCEPTION_WORDS.contains(&folded_words[0].as_str())
        && folded_words[1..]
            .iter()
            .any(|w| generic_credential_value(w))
    {
        return Err("Label must not contain a credential or secret value.".into());
    }
    if !prose_after_key && contains_secret_text(label) {
        return Err("Label must not contain a credential or secret value.".into());
    }
    // A bare secret key followed by any non-prose word is
    // a credential label even when free-text redaction
    // would let the phrase stand (`password rotation
    // extra`): the label is retained metadata.
    if folded_words.len() >= 2 && supplement_bare_key_word(&folded_words[0]) && !prose_after_key {
        return Err("Label must not contain a credential or secret value.".into());
    }
    // Joined forms are prose in free text (`bearer-token`)
    // but a label is retained metadata: a secret-key
    // segment joined to a non-prose tail by any separator
    // (`password-<secret>`, `pässword_<secret>`,
    // `password－<secret>`) refuses, through the same
    // supplement judgement the display sink uses.
    if label
        .split_whitespace()
        .any(|tok| supplement_token(tok) != tok)
    {
        return Err("Label must not contain a credential or secret value.".into());
    }
    Ok(label.to_string())
}

/// POSIX single-quote a string for a command preview:
/// `a'b` becomes `'a'\''b'`, inert in any POSIX shell.
pub fn shell_quote_posix(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// PowerShell single-quote a string: embedded quotes double.
pub fn shell_quote_powershell(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// How old a scan may be and still ground a create plan. The
/// preview is pasted into an admin terminal, so it must rest
/// on current evidence (provider still installed/trusted),
/// not a state captured hours ago or fabricated with a stale
/// `scanned_unix`.
pub const MAX_SCAN_AGE_SECS: i64 = 3600;

/// Re-validate a provider executable string from state before
/// naming it in an admin-terminal preview. State is just data:
/// a fabricated or stale `executable` must not pass on shape
/// alone. The path must be absolute, free of `.`/`..`
/// components, already canonical (canonicalizing it changes
/// nothing, so no symlink hop is hidden), named for the
/// expected tool, and trusted *now* (canonical target in a
/// system directory, root-owned, not group/world-writable —
/// see `is_executable_file`).
fn revalidate_executable(exe: &str, expected_name: &str) -> bool {
    if exe.len() > 512
        || exe.ends_with('/')
        || exe.contains("//")
        || !exe.starts_with('/')
        || exe
            .chars()
            .any(|c| c.is_control() || is_format_char(c) || c == '\'')
    {
        return false;
    }
    let path = Path::new(exe);
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) || path.file_name().map(|n| n != expected_name).unwrap_or(true)
    {
        return false;
    }
    match std::fs::canonicalize(path) {
        Ok(canon) => canon == path && is_executable_file(path),
        Err(_) => false,
    }
}

/// Live revalidation of the config/store a create preview
/// will actually use, beyond the scanned state snapshot:
/// Timeshift's config must still parse as a device choice,
/// the bound Snapper config must still exist with a valid
/// SUBVOLUME ("/" for root), and the Windows System32
/// evidence file must still exist. Stale/fabricated state
/// naming a vanished target grounds no preview.
fn live_provider_identity_ok(provider_id: &str, provider: Option<&Provider>) -> bool {
    match provider_id {
        "timeshift" => timeshift_config_valid(&read_snapshot_info(Path::new(
            "/etc/timeshift/timeshift.json",
        ))),
        "snapper" => {
            let Some(provider) = provider else {
                return false;
            };
            let bound = if provider.configs.iter().any(|c| c == "root") {
                Some("root")
            } else if provider.configs.len() == 1 {
                Some(provider.configs[0].as_str())
            } else {
                None
            };
            let Some(bound) = bound else {
                return false;
            };
            if bound.is_empty()
                || bound.len() > 64
                || !bound
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                || bound.starts_with('.')
                || bound.ends_with('.')
            {
                return false;
            }
            snapper_config_subvolume(&Path::new("/etc/snapper/configs").join(bound))
                .is_some_and(|sub| bound != "root" || sub == "/")
        }
        "windows-restore" => provider
            .and_then(|p| p.executable.as_deref())
            .is_some_and(|exe| {
                exe.eq_ignore_ascii_case(r"C:\Windows\System32\vssadmin.exe")
                    && Path::new(exe).is_file()
            }),
        // Time Machine plans already refuse on label honesty;
        // other providers have no identity to bind.
        _ => true,
    }
}

pub fn plan_create_point(
    state: &RecoveryState,
    provider_id: &str,
    label: &str,
    admin_acknowledged: bool,
    typed_phrase: Option<&str>,
) -> CreatePlan {
    plan_create_point_inner(
        state,
        provider_id,
        label,
        admin_acknowledged,
        typed_phrase,
        now_unix(),
        &revalidate_executable,
        state.platform == PlatformKind::current(),
        &live_provider_identity_ok,
    )
}

fn plan_create_point_inner(
    state: &RecoveryState,
    provider_id: &str,
    label: &str,
    admin_acknowledged: bool,
    typed_phrase: Option<&str>,
    now: i64,
    exe_trusted: &dyn Fn(&str, &str) -> bool,
    platform_is_current: bool,
    live_identity_ok: &dyn Fn(&str, Option<&Provider>) -> bool,
) -> CreatePlan {
    let mut checks = Vec::new();
    let label_ok = validate_label(label);
    checks.push(GateCheck {
        name: "Label".into(),
        passed: label_ok.is_ok(),
        detail: match &label_ok {
            Ok(l) => format!("\"{l}\""),
            Err(e) => e.clone(),
        },
    });
    let provider = state.provider(provider_id);
    // Cap before counting: duplicate detection only needs two.
    let provider_dup = state
        .providers
        .iter()
        .filter(|p| p.id() == provider_id)
        .take(2)
        .count()
        > 1;
    // Provider-platform binding: a Time Machine row inside a
    // Linux state (or Timeshift inside a Windows one) is
    // mismatched evidence and grounds no plan.
    let provider_ok = !provider_dup
        && provider
            .map(|p| p.status.is_usable() && provider_belongs_on_platform(p.kind, state.platform))
            .unwrap_or(false);
    checks.push(GateCheck {
        name: "Provider available".into(),
        passed: provider_ok,
        detail: match provider {
            _ if provider_dup => "Ambiguous provider: duplicate ids, refusing to pick one.".into(),
            Some(p) if !provider_belongs_on_platform(p.kind, state.platform) => format!(
                "{} does not belong on {}: mismatched provider/platform evidence.",
                p.name(),
                state.platform.label()
            ),
            Some(p) => format!("{}: {}", p.name(), p.status.label()),
            None => format!("Unknown provider \"{}\"", redacted_capped(provider_id, 128)),
        },
    });
    checks.push(GateCheck {
        name: "Platform matches this machine".into(),
        passed: platform_is_current,
        detail: if platform_is_current {
            format!("State platform {} is this machine.", state.platform.label())
        } else {
            format!(
                "State claims {} but this machine is {}; fabricated or foreign state grounds no preview.",
                state.platform.label(),
                PlatformKind::current().label()
            )
        },
    });
    checks.push(GateCheck {
        name: "Admin acknowledgement".into(),
        passed: admin_acknowledged,
        detail: if admin_acknowledged {
            "Caller acknowledged admin rights are required.".into()
        } else {
            "Not acknowledged: creating a point needs admin rights.".into()
        },
    });
    // Always gated: omitting the phrase fails, it never skips the
    // check (an agent caller must not bypass typed confirmation by
    // simply not sending one).
    checks.push(GateCheck {
        name: "Typed confirmation".into(),
        passed: typed_phrase == Some(CREATE_PHRASE),
        detail: if typed_phrase == Some(CREATE_PHRASE) {
            "Phrase matches.".into()
        } else {
            format!("Type \"{CREATE_PHRASE}\" exactly.")
        },
    });
    // Identity binding: the preview is pasted into an admin
    // terminal, so it must name the exact detected executable
    // (absolute, trusted), and for snapper the exact config.
    // A bare name resolves through the admin shell's PATH, not
    // the binary that was scanned; a hardcoded `-c root` with
    // only a `home` config snapshots the wrong config.
    let exe = provider.and_then(|p| p.executable.as_deref());
    // Revalidate against the live filesystem, not the shape
    // recorded at scan time: canonical, in a trusted directory,
    // root-owned and non-writable, no `..`, named for the tool.
    let expected_exe = match provider_id {
        "timeshift" => "timeshift",
        "snapper" => "snapper",
        "time-machine" => "tmutil",
        _ => "",
    };
    let exe_ok = exe
        .map(|e| !expected_exe.is_empty() && exe_trusted(e, expected_exe))
        .unwrap_or(false);
    let snapper_config: Option<String> = if provider_id == "snapper" {
        provider.and_then(|p| {
            // Structured config identity only: never re-parse
            // display prose. A truncated listing means the
            // full set is unknown, so binding by elimination
            // (sole name) or even to "root" beside unseen
            // configs is refused. Names must be plain
            // identifiers with no trailing dot.
            if p.configs_truncated || p.configs.len() > MAX_SNAPPER_CONFIGS {
                return None;
            }
            let names: Vec<&str> = p
                .configs
                .iter()
                .map(String::as_str)
                .filter(|n| {
                    !n.is_empty()
                        && n.len() <= 64
                        && n.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                        && !n.starts_with('.')
                        && !n.ends_with('.')
                })
                .collect();
            if names.len() != p.configs.len() {
                return None;
            }
            // Duplicate names are ambiguous evidence.
            let mut sorted = names.clone();
            sorted.sort_unstable();
            if sorted.windows(2).any(|w| w[0] == w[1]) {
                return None;
            }
            if names.contains(&"root") {
                Some("root".to_string())
            } else if names.len() == 1 {
                Some(names[0].to_string())
            } else {
                None
            }
        })
    } else {
        None
    };
    let identity_ok = live_identity_ok(provider_id, provider)
        && match provider_id {
            "timeshift" | "time-machine" => exe_ok,
            "snapper" => exe_ok && snapper_config.is_some(),
            // Windows: the preview names the fully module-qualified
            // cmdlet (a bare Checkpoint-Computer can be shadowed by
            // a profile function/alias in the admin shell), and the
            // scanned evidence must be exactly the System32
            // vssadmin the detector records — any other executable
            // string is fabricated state, not a scan result.
            "windows-restore" => {
                state.platform == PlatformKind::Windows
                    && exe
                        .map(|e| e.eq_ignore_ascii_case(r"C:\Windows\System32\vssadmin.exe"))
                        .unwrap_or(false)
            }
            _ => false,
        };
    checks.push(GateCheck {
        name: "Command identity bound".into(),
        passed: identity_ok,
        detail: if identity_ok {
            match provider_id {
                "snapper" => format!(
                    "Preview names the detected executable and config \"{}\".",
                    snapper_config.as_deref().unwrap_or_default()
                ),
                "windows-restore" => {
                    "Preview names the fully qualified Microsoft.PowerShell.Management\\Checkpoint-Computer cmdlet, bound to the scanned System32 vssadmin evidence.".into()
                }
                _ => format!("Preview names the detected executable {}.", exe.unwrap_or_default()),
            }
        } else if provider_id == "snapper" && exe_ok {
            "Snapper config is ambiguous or unknown (no single config and no \"root\"); refusing to guess which config to snapshot.".into()
        } else {
            "No trusted absolute executable was detected for this provider; a bare command name would resolve through the admin shell's PATH, not the scanned binary.".into()
        },
    });
    checks.push(GateCheck {
        name: "Not sample data".into(),
        passed: !state.sample_data,
        detail: if state.sample_data {
            "Sample data (--demo) can never create a real point.".into()
        } else {
            "Live scan.".into()
        },
    });
    // Scan-age cap: provider/executable evidence older than
    // MAX_SCAN_AGE_SECS (or dated in the future beyond clock
    // skew) no longer grounds an admin-terminal preview.
    let scan_age = now.saturating_sub(state.scanned_unix);
    let scan_fresh = (-300..=MAX_SCAN_AGE_SECS).contains(&scan_age);
    checks.push(GateCheck {
        name: "Scan is current".into(),
        passed: scan_fresh,
        detail: if scan_fresh {
            format!("Scanned {scan_age} second(s) ago.")
        } else if scan_age < 0 {
            "Scan timestamp is in the future; rescan before planning.".into()
        } else {
            format!(
                "Scan is {scan_age} seconds old (limit {MAX_SCAN_AGE_SECS}); rescan before planning."
            )
        },
    });
    // Label honesty: `tmutil snapshot` takes no label, so a
    // Time Machine plan must not pretend the caller's label
    // will be attached to the snapshot it previews.
    if provider_id == "time-machine" {
        checks.push(GateCheck {
            name: "Label applied".into(),
            passed: false,
            detail: "tmutil snapshot cannot attach a label; refusing to preview a labelled Time Machine point that would be created unlabelled. Run tmutil snapshot in Terminal if an unlabelled local snapshot is acceptable.".into(),
        });
    }
    // Cap retained label/provider text before cloning: a
    // rejected multi-MB label must not be copied whole into
    // the plan only to be truncated afterwards.
    let label: String = match label_ok {
        Ok(l) => l,
        Err(_) => redacted_capped(label, 128),
    };
    let provider_id_owned: String = redacted_capped(provider_id, 128);
    let provider_id = provider_id_owned.as_str();
    let all_passed = checks.iter().all(|c| c.passed);
    // Preview withheld until every gate passes: the documented
    // execution path is pasting it into an admin terminal, so a
    // runnable preview beside failed gates (typed phrase, admin
    // ack, sample data) makes those gates decorative. When
    // shown, it names the detected absolute executable and the
    // bound snapper config, label quoted inert.
    let command_preview = if !all_passed {
        "(preview withheld until all gates pass)".to_string()
    } else {
        match provider_id {
            "timeshift" => format!(
                "{} --create --comments {} --tags O",
                shell_quote_posix(exe.unwrap_or_default()),
                shell_quote_posix(&label)
            ),
            "snapper" => format!(
                "{} -c {} create --description {}",
                shell_quote_posix(exe.unwrap_or_default()),
                shell_quote_posix(snapper_config.as_deref().unwrap_or_default()),
                shell_quote_posix(&label)
            ),
            "windows-restore" => format!(
                "Microsoft.PowerShell.Management\\Checkpoint-Computer -Description {}",
                shell_quote_powershell(&label)
            ),
            "time-machine" => format!("{} snapshot", shell_quote_posix(exe.unwrap_or_default())),
            _ => "(no command: provider not supported)".to_string(),
        }
    };
    CreatePlan {
        provider_id: provider_id.into(),
        label,
        command_preview,
        checks,
        executable: false,
        blocked_reason: if all_passed {
            "All gates passed, but execution is disabled in this build: no privileged helper exists yet, so Crabby Recovery will not claim to have created a point. Run the previewed command in an admin terminal, or use the provider's own UI.".into()
        } else {
            "One or more gates failed; see checks.".into()
        },
    }
}

pub fn gate_restore(state: &RecoveryState, point_id: &str) -> Result<(), String> {
    if state
        .points
        .iter()
        .filter(|p| p.id == point_id)
        .take(2)
        .count()
        > 1
    {
        return Err(format!(
            "Ambiguous restore point \"{}\": duplicate ids, refusing to pick one.",
            redacted_capped(point_id, 128)
        ));
    }
    if state.point(point_id).is_none() {
        return Err(format!(
            "Unknown restore point \"{}\".",
            redacted_capped(point_id, 128)
        ));
    }
    Err("Restore is disabled in Crabby Recovery: rolling back replaces system files and needs a privileged, reboot-aware helper that does not exist yet. Use the provider's own restore flow (Timeshift/Snapper/WinRE/macOS Recovery).".into())
}

pub fn gate_reset(state: &RecoveryState, reset_id: &str) -> Result<(), String> {
    if state
        .reset_options
        .iter()
        .filter(|r| r.id == reset_id)
        .take(2)
        .count()
        > 1
    {
        return Err(format!(
            "Ambiguous reset option \"{}\": duplicate ids, refusing to pick one.",
            redacted_capped(reset_id, 128)
        ));
    }
    match state.reset_options.iter().find(|r| r.id == reset_id) {
        None => Err(format!(
            "Unknown reset option \"{}\".",
            redacted_capped(reset_id, 128)
        )),
        Some(r) if !r.enabled => Err(redacted_capped(&r.gate_reason, 512)),
        Some(_) => Err("Reset is disabled.".into()),
    }
}

// ------------------------------------------------------------------
// Recovery-drive creator model (plan + validation, no writes)
// ------------------------------------------------------------------

pub const RECOVERY_DRIVE_MIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Clone, PartialEq)]
pub struct DriveCandidate {
    pub label: String,
    pub size_bytes: u64,
    pub removable: bool,
    pub is_system_disk: bool,
    pub filesystem: String,
}

#[derive(Clone, PartialEq)]
pub struct RecoveryDrivePlan {
    pub candidate_label: String,
    pub required_bytes: u64,
    pub target_filesystem: String,
    pub steps: Vec<String>,
    pub blockers: Vec<String>,
    pub ready: bool,
    pub writable: bool,
    pub blocked_reason: String,
}

pub fn plan_recovery_drive(candidate: &DriveCandidate) -> RecoveryDrivePlan {
    let mut blockers = Vec::new();
    if candidate.is_system_disk {
        blockers.push(
            "Target is the system disk. A recovery drive must be separate removable media.".into(),
        );
    }
    if !candidate.removable {
        blockers.push("Target is not removable media.".into());
    }
    if candidate.size_bytes < RECOVERY_DRIVE_MIN_BYTES {
        blockers.push(format!(
            "Target is {} but at least {} is required.",
            format_bytes(candidate.size_bytes),
            format_bytes(RECOVERY_DRIVE_MIN_BYTES)
        ));
    }
    // Bounded emptiness checks: trim() on a multi-MB
    // all-whitespace label/filesystem walked it whole.
    if !candidate
        .label
        .chars()
        .take(129)
        .any(|c| !c.is_whitespace())
    {
        blockers
            .push("Target has no label; refusing to plan against an unidentified device.".into());
    }
    // Cap before counting: only the first 129 chars matter.
    if candidate.label.chars().take(129).count() > 128
        || candidate.label.chars().take(129).any(has_format_or_control)
    {
        blockers.push(
            "Target label is oversized or contains control/format characters; refusing to plan against an unidentified device."
                .into(),
        );
    }
    if !candidate
        .filesystem
        .chars()
        .take(129)
        .any(|c| !c.is_whitespace())
    {
        blockers.push(
            "Target filesystem is unknown; the candidate was not identified by a device scan."
                .into(),
        );
    }
    // Honest unsupported: this build has no recovery image, no
    // bootloader payload and no privileged device writer, so
    // there is no partition/copy/verify sequence to plan. The
    // candidate checks above are validation only; presenting
    // invented GPT/FAT32 steps (or a "ready" verdict) would
    // claim a capability that does not exist.
    blockers.push(
        "Recovery-drive creation is unsupported in this build: no recovery image or privileged device writer exists yet."
            .into(),
    );
    RecoveryDrivePlan {
        candidate_label: redacted_capped(&candidate.label, 128),
        required_bytes: RECOVERY_DRIVE_MIN_BYTES,
        target_filesystem: "Not determined (unsupported: no recovery image in this build)".into(),
        steps: vec![
            "Use the OS vendor recovery-media tool, or a verified live-USB image from your distribution.".into(),
            "Verify the target device identity in that tool before writing; its contents will be erased.".into(),
            "Test-boot the finished drive before relying on it.".into(),
        ],
        ready: false,
        blockers,
        writable: false,
        blocked_reason: "Writing a recovery drive is unsupported in this build: raw device writes need a privileged helper with device-identity checks, and a recovery image to write, neither of which exists yet. Candidate validation above is for review only.".into(),
    }
}

// ------------------------------------------------------------------
// Semantic agent API: list / get / actions, permissions, audit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Read,
    Plan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Human,
    Agent,
    System,
}

impl Actor {
    pub fn label(self) -> &'static str {
        match self {
            Actor::Human => "human",
            Actor::Agent => "agent",
            Actor::System => "system",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: i64,
    pub actor: Actor,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Length-prefixed canonical form, so field boundaries can never be
/// shifted by embedding a separator in a target/detail string.
fn audit_hash(e: &AuditEntry) -> String {
    let mut canonical = String::from("crabby-recovery-audit-v1");
    for field in [
        e.seq.to_string(),
        e.unix.to_string(),
        e.actor.label().to_string(),
        e.action.clone(),
        e.target.clone(),
        e.outcome.clone(),
        e.detail.clone(),
        e.prev_hash.clone(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    foundation::crypto::sha256(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub const MAX_AUDIT_ENTRIES: usize = 4096;

#[derive(Clone, Default, PartialEq)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    dropped: u64,
    next_seq: u64,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Entries evicted by the retention cap (oldest first).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    pub fn record(
        &mut self,
        actor: Actor,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &str,
    ) -> &AuditEntry {
        // Bounded retention: field caps alone left entry count
        // (and to_json_lines output) unbounded under repeated
        // dispatch. Evict oldest; seq stays monotonic and the
        // retained chain still verifies from its first entry's
        // prev_hash anchor.
        if self.entries.len() >= MAX_AUDIT_ENTRIES {
            let evict = self.entries.len() - MAX_AUDIT_ENTRIES + 1;
            self.entries.drain(..evict);
            self.dropped += evict as u64;
        }
        self.next_seq += 1;
        let seq = self.next_seq;
        // Cap stored fields: a hostile caller must not pin
        // unbounded strings in the log (or its hash input).
        // Cap before counting/cloning: only 513 chars are ever
        // walked or copied, however large the input field is.
        let cap = |v: &str| -> String {
            // Redact a wider head BEFORE truncating: cutting
            // at 512 first leaked partial URL credentials
            // whose '@' fell past the cap.
            let (head, beyond) = redact_capped_head(v, 512);
            let redacted = sanitize_text(&head);
            let mut it = redacted.chars();
            let mut t: String = it.by_ref().take(512).collect();
            if it.next().is_some() || beyond {
                t.push_str("...[truncated]");
            }
            t
        };
        let mut entry = AuditEntry {
            seq,
            unix: now_unix(),
            actor,
            action: cap(action),
            target: cap(target),
            outcome: cap(outcome),
            detail: cap(detail),
            prev_hash: self
                .entries
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| "genesis".into()),
            hash: String::new(),
        };
        entry.hash = audit_hash(&entry);
        self.entries.push(entry);
        self.entries.last().unwrap()
    }
    /// Verify the hash chain: editing, deleting, or reordering an
    /// entry breaks it. (Tail truncation needs an externally
    /// anchored head hash; the log is in-memory until a host
    /// persists it.)
    pub fn verify(&self) -> Result<(), String> {
        // After cap eviction the first retained entry anchors on
        // its recorded prev_hash (the evicted head); seq must
        // still be consecutive from there.
        let mut prev = self
            .entries
            .first()
            .map(|e| e.prev_hash.clone())
            .unwrap_or_else(|| "genesis".to_string());
        let first_seq = self.entries.first().map(|e| e.seq).unwrap_or(1);
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != first_seq + i as u64 {
                return Err(format!("audit seq gap at entry {}", i + 1));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }
    pub fn to_json_lines(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                Json::obj(vec![
                    ("seq", Json::UNum(e.seq)),
                    ("unix", Json::num(e.unix)),
                    ("actor", Json::str(e.actor.label())),
                    ("action", Json::str(&e.action)),
                    ("target", Json::str(&e.target)),
                    ("outcome", Json::str(&e.outcome)),
                    ("detail", Json::str(&e.detail)),
                    ("prev_hash", Json::str(&e.prev_hash)),
                    ("hash", Json::str(&e.hash)),
                ])
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    UNum(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn str(s: &str) -> Json {
        Json::Str(s.to_string())
    }
    pub fn num(n: i64) -> Json {
        Json::Num(n)
    }
    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn to_string(&self) -> String {
        // Iterative serializer: deeply nested Json (pub enum)
        // must not overflow the stack.
        enum Work<'a> {
            Val(&'a Json),
            Raw(&'static str),
            Key(&'a str),
        }
        let mut out = String::new();
        let mut stack = vec![Work::Val(self)];
        while let Some(work) = stack.pop() {
            match work {
                Work::Raw(r) => out.push_str(r),
                Work::Key(k) => {
                    out.push('"');
                    out.push_str(&escape_json(k));
                    out.push_str("\":");
                }
                Work::Val(v) => match v {
                    Json::Null => out.push_str("null"),
                    Json::Bool(b) => out.push_str(&b.to_string()),
                    Json::Num(n) => out.push_str(&n.to_string()),
                    Json::UNum(n) => out.push_str(&n.to_string()),
                    Json::Str(s) => {
                        out.push('"');
                        out.push_str(&escape_json(s));
                        out.push('"');
                    }
                    Json::Arr(items) => {
                        out.push('[');
                        stack.push(Work::Raw("]"));
                        for (i, item) in items.iter().enumerate().rev() {
                            stack.push(Work::Val(item));
                            if i > 0 {
                                stack.push(Work::Raw(","));
                            }
                        }
                    }
                    Json::Obj(fields) => {
                        out.push('{');
                        stack.push(Work::Raw("}"));
                        for (i, (k, val)) in fields.iter().enumerate().rev() {
                            stack.push(Work::Val(val));
                            stack.push(Work::Key(k));
                            if i > 0 {
                                stack.push(Work::Raw(","));
                            }
                        }
                    }
                },
            }
        }
        out
    }
}

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Bidi/format characters are escaped too: raw
            // U+202E & friends in JSON output spoof the
            // identity a human/agent reading it sees, exactly
            // as in plain text (sanitize_text parity).
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) || is_format_char(c) => {
                if (c as u32) <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                } else {
                    // JSON \u is BMP-only: astral format chars
                    // need a surrogate pair, not a 5+-digit
                    // escape no parser accepts.
                    let v = c as u32 - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, PartialEq)]
pub struct AgentRequest {
    pub action: String,
    pub target: String,
    pub label: String,
    pub admin_acknowledged: bool,
    pub typed_phrase: Option<String>,
}

impl AgentRequest {
    pub fn new(action: &str) -> Self {
        Self {
            action: action.into(),
            target: String::new(),
            label: String::new(),
            admin_acknowledged: false,
            typed_phrase: None,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AgentResponse {
    pub ok: bool,
    pub code: String,
    pub message: String,
    pub data: Json,
}

// Redacted, capped Debug for every secret-bearing type:
// derived Debug printed scan/caller strings whole (labels,
// details, destinations, gate reasons, typed phrase), so a
// single `{:?}` in a log leaked whatever they carried and
// a fabricated huge state flooded it. Strings go through
// redact-before-cap; lists show a bounded head plus count.
fn dbg_str(s: &str) -> String {
    redacted_capped(s, 256)
}
fn dbg_opt(s: &Option<String>) -> Option<String> {
    s.as_deref().map(dbg_str)
}
fn dbg_strs(v: &[String]) -> Vec<String> {
    v.iter().take(16).map(|s| dbg_str(s)).collect()
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("kind", &self.kind)
            .field("status", &self.status)
            .field("detail", &dbg_str(&self.detail))
            .field("executable", &dbg_opt(&self.executable))
            .field("store_path", &dbg_opt(&self.store_path))
            .field("configs", &dbg_strs(&self.configs))
            .field("configs_len", &self.configs.len())
            .field("configs_truncated", &self.configs_truncated)
            .finish()
    }
}
impl std::fmt::Debug for RestorePoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePoint")
            .field("id", &dbg_str(&self.id))
            .field("provider_id", &dbg_str(&self.provider_id))
            .field("label", &dbg_str(&self.label))
            .field("created_unix", &self.created_unix)
            .field("created_label", &dbg_str(&self.created_label))
            .field("kind", &self.kind)
            .field("size_bytes", &self.size_bytes)
            .field("description", &dbg_str(&self.description))
            .field("verified", &self.verified)
            .field("tags", &dbg_strs(&self.tags))
            .field("tags_len", &self.tags.len())
            .finish()
    }
}
impl std::fmt::Debug for BackupStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupStatus")
            .field("provider_id", &dbg_str(&self.provider_id))
            .field("state", &self.state)
            .field("last_backup_unix", &self.last_backup_unix)
            .field("destination", &dbg_opt(&self.destination))
            .field("detail", &dbg_str(&self.detail))
            .finish()
    }
}
impl std::fmt::Debug for BootOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootOption")
            .field("id", &dbg_str(&self.id))
            .field("title", &dbg_str(&self.title))
            .field("detail", &dbg_str(&self.detail))
            .field("availability", &self.availability)
            .field("reference", &dbg_opt(&self.reference))
            .finish()
    }
}
impl std::fmt::Debug for ResetOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetOption")
            .field("id", &dbg_str(&self.id))
            .field("title", &dbg_str(&self.title))
            .field("detail", &dbg_str(&self.detail))
            .field("danger", &self.danger)
            .field("keeps_files", &self.keeps_files)
            .field("enabled", &self.enabled)
            .field("gate_reason", &dbg_str(&self.gate_reason))
            .finish()
    }
}
impl std::fmt::Debug for RecoveryState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryState")
            .field("platform", &self.platform)
            .field(
                "providers",
                &self.providers.iter().take(8).collect::<Vec<_>>(),
            )
            .field("providers_len", &self.providers.len())
            .field("points", &self.points.iter().take(8).collect::<Vec<_>>())
            .field("points_len", &self.points.len())
            .field("backups", &self.backups.iter().take(8).collect::<Vec<_>>())
            .field("backups_len", &self.backups.len())
            .field(
                "boot_options",
                &self.boot_options.iter().take(8).collect::<Vec<_>>(),
            )
            .field("boot_options_len", &self.boot_options.len())
            .field(
                "reset_options",
                &self.reset_options.iter().take(8).collect::<Vec<_>>(),
            )
            .field("reset_options_len", &self.reset_options.len())
            .field("scanned_unix", &self.scanned_unix)
            .field("sample_data", &self.sample_data)
            .field("notes", &dbg_strs(&self.notes))
            .field("notes_len", &self.notes.len())
            .finish()
    }
}
impl std::fmt::Debug for GateCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateCheck")
            .field("name", &dbg_str(&self.name))
            .field("passed", &self.passed)
            .field("detail", &dbg_str(&self.detail))
            .finish()
    }
}
impl std::fmt::Debug for CreatePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePlan")
            .field("provider_id", &dbg_str(&self.provider_id))
            .field("label", &dbg_str(&self.label))
            .field("command_preview", &dbg_str(&self.command_preview))
            .field("checks", &self.checks.iter().take(16).collect::<Vec<_>>())
            .field("checks_len", &self.checks.len())
            .field("executable", &self.executable)
            .field("blocked_reason", &dbg_str(&self.blocked_reason))
            .finish()
    }
}
impl std::fmt::Debug for DriveCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriveCandidate")
            .field("label", &dbg_str(&self.label))
            .field("size_bytes", &self.size_bytes)
            .field("removable", &self.removable)
            .field("is_system_disk", &self.is_system_disk)
            .field("filesystem", &dbg_str(&self.filesystem))
            .finish()
    }
}
impl std::fmt::Debug for RecoveryDrivePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryDrivePlan")
            .field("candidate_label", &dbg_str(&self.candidate_label))
            .field("required_bytes", &self.required_bytes)
            .field("target_filesystem", &dbg_str(&self.target_filesystem))
            .field("steps", &dbg_strs(&self.steps))
            .field("steps_len", &self.steps.len())
            .field("blockers", &dbg_strs(&self.blockers))
            .field("blockers_len", &self.blockers.len())
            .field("ready", &self.ready)
            .field("writable", &self.writable)
            .field("blocked_reason", &dbg_str(&self.blocked_reason))
            .finish()
    }
}
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("unix", &self.unix)
            .field("actor", &self.actor)
            .field("action", &dbg_str(&self.action))
            .field("target", &dbg_str(&self.target))
            .field("outcome", &dbg_str(&self.outcome))
            .field("detail", &dbg_str(&self.detail))
            .field("prev_hash", &dbg_str(&self.prev_hash))
            .field("hash", &dbg_str(&self.hash))
            .finish()
    }
}
impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries", &self.entries.iter().take(8).collect::<Vec<_>>())
            .field("entries_len", &self.entries.len())
            .field("dropped", &self.dropped)
            .finish()
    }
}
fn fmt_json_debug(f: &mut std::fmt::Formatter<'_>, j: &Json, depth: usize) -> std::fmt::Result {
    if depth > 8 {
        return f.write_str("...");
    }
    match j {
        Json::Null => f.write_str("Null"),
        Json::Bool(b) => write!(f, "Bool({b})"),
        Json::Num(n) => write!(f, "Num({n})"),
        Json::UNum(n) => write!(f, "UNum({n})"),
        Json::Str(s) => write!(f, "Str({:?})", dbg_str(s)),
        Json::Arr(items) => {
            f.write_str("Arr([")?;
            for (i, item) in items.iter().take(8).enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                fmt_json_debug(f, item, depth + 1)?;
            }
            if items.len() > 8 {
                write!(f, ", ...({} total)", items.len())?;
            }
            f.write_str("])")
        }
        Json::Obj(fields) => {
            f.write_str("Obj([")?;
            for (i, (k, v)) in fields.iter().take(8).enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "({:?}, ", dbg_str(k))?;
                fmt_json_debug(f, v, depth + 1)?;
                f.write_str(")")?;
            }
            if fields.len() > 8 {
                write!(f, ", ...({} total)", fields.len())?;
            }
            f.write_str("])")
        }
    }
}
impl std::fmt::Debug for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_json_debug(f, self, 0)
    }
}
impl std::fmt::Debug for AgentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRequest")
            .field("action", &dbg_str(&self.action))
            .field("target", &dbg_str(&self.target))
            .field("label", &dbg_str(&self.label))
            .field("admin_acknowledged", &self.admin_acknowledged)
            .field(
                "typed_phrase",
                &self.typed_phrase.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}
impl std::fmt::Debug for AgentResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentResponse")
            .field("ok", &self.ok)
            .field("code", &dbg_str(&self.code))
            .field("message", &dbg_str(&self.message))
            .field("data", &self.data)
            .finish()
    }
}
impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field("render", &dbg_opt(&self.render))
            .field("section", &self.section)
            .field("dialog", &dbg_opt(&self.dialog))
            .field("once", &self.once)
            .field("json", &self.json)
            .field("locale", &self.locale)
            .field("export_csv", &self.export_csv)
            .field("boot_status", &self.boot_status)
            .field("boot_status_json", &self.boot_status_json)
            .field("cmdline_file", &dbg_opt(&self.cmdline_file))
            .field("demo", &self.demo)
            .field("help", &self.help)
            .finish()
    }
}

/// Cap a state string before cloning it into agent JSON.
fn capped_json_str(s: &str) -> Json {
    // Truncation is marked, never silent: two ids differing
    // only past the cap must not render identical, and a
    // truncated id must not exactly match another object's
    // full id (wrong-object follow-up).
    // Free text (detail/label/destination) is redacted
    // before capping, exactly like audit fields: agent
    // JSON must not export URL/query/bearer secrets that
    // scan data happened to carry.
    capped_json_str_cap(s, 1024)
}

fn capped_json_str_cap(s: &str, cap: usize) -> Json {
    let (redacted, beyond) = redact_capped_head(s, cap);
    capped_json_render(&redacted, beyond, cap)
}

/// Sanitize, then take only what fits `cap` *after* JSON
/// escaping: capping unsanitized text let format chars
/// expand ~12x past the cap at render.
fn capped_json_render(redacted: &str, beyond: bool, cap: usize) -> Json {
    let sanitized = sanitize_text(redacted);
    let mut head = String::new();
    let mut used = 0usize;
    let mut truncated = beyond;
    for c in sanitized.chars() {
        let cost = if matches!(c, '"' | '\\') { 2 } else { 1 };
        if used + cost > cap {
            truncated = true;
            break;
        }
        used += cost;
        head.push(c);
    }
    if truncated {
        Json::Str(format!("{head}...[truncated]"))
    } else {
        Json::Str(head)
    }
}

/// `prefix + s` capped without first cloning all of `s`:
/// `format!("backup:{huge}")` copied a fabricated multi-MB
/// id whole before the cap ever ran.
fn capped_json_prefixed(prefix: &str, s: &str) -> Json {
    let (redacted, beyond) = redact_capped_prefixed(prefix, s, 1024);
    capped_json_render(&redacted, beyond, 1024)
}

fn provider_json(p: &Provider, usable: &[ProviderKind]) -> Json {
    Json::obj(vec![
        ("id", Json::str(&format!("provider:{}", p.id()))),
        ("name", Json::str(p.name())),
        ("status", Json::str(p.status.label())),
        ("usable", Json::Bool(usable.contains(&p.kind))),
        (
            "configs",
            Json::Arr(
                p.configs
                    .iter()
                    .take(64)
                    .map(|c| capped_json_str_cap(c, 128))
                    .collect(),
            ),
        ),
        (
            "configs_truncated",
            Json::Bool(p.configs_truncated || p.configs.len() > 64),
        ),
        ("detail", capped_json_str(&p.detail)),
        (
            "executable",
            p.executable
                .as_deref()
                .map(capped_json_str)
                .unwrap_or(Json::Null),
        ),
        (
            "store_path",
            p.store_path
                .as_deref()
                .map(capped_json_str)
                .unwrap_or(Json::Null),
        ),
    ])
}

fn point_json(p: &RestorePoint) -> Json {
    Json::obj(vec![
        ("id", capped_json_str(&p.id)),
        ("provider_id", capped_json_str(&p.provider_id)),
        ("label", capped_json_str(&p.label)),
        (
            "created_unix",
            p.created_unix.map(Json::num).unwrap_or(Json::Null),
        ),
        ("created_label", capped_json_str(&p.created_label)),
        ("kind", Json::str(p.kind.label())),
        (
            "size_bytes",
            p.size_bytes.map(Json::UNum).unwrap_or(Json::Null),
        ),
        ("verified", Json::Bool(p.verified)),
        (
            "tags",
            Json::Arr(
                p.tags
                    .iter()
                    .take(64)
                    .map(|t| capped_json_str_cap(t, 128))
                    .collect(),
            ),
        ),
        ("tags_truncated", Json::Bool(p.tags.len() > 64)),
    ])
}

fn summary_json(state: &RecoveryState) -> Json {
    let usable = usable_provider_kinds(state);
    let now = now_unix();
    let (score, reasons) = state.readiness(now);
    let scan_age = now.saturating_sub(state.scanned_unix);
    Json::obj(vec![
        ("platform", Json::str(state.platform.label())),
        ("sample_data", Json::Bool(state.sample_data)),
        ("scanned_unix", Json::num(state.scanned_unix)),
        (
            "scan_stale",
            Json::Bool(!(-300..=MAX_SCAN_AGE_SECS).contains(&scan_age)),
        ),
        (
            "truncated",
            Json::Bool(
                state.providers.len() > 1024
                    || state.points.len() > 8192
                    || state.backups.len() > 1024,
            ),
        ),
        ("readiness_score", Json::num(score as i64)),
        (
            "readiness_label",
            Json::str(RecoveryState::readiness_label(score)),
        ),
        (
            "readiness_reasons",
            Json::Arr(reasons.iter().map(|r| Json::str(r)).collect()),
        ),
        (
            "providers",
            Json::Arr(
                state
                    .providers
                    .iter()
                    .take(1024)
                    .map(|p| provider_json(p, &usable))
                    .collect(),
            ),
        ),
        (
            "restore_points",
            Json::num({
                // Deduped (provider, id) count: raw length
                // double-counts duplicate rows readiness
                // already refuses to score.
                let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
                state.points[..state.points.len().min(8192)]
                    .iter()
                    .filter(|p| seen.insert((p.provider_id.as_str(), p.id.as_str())))
                    .count() as i64
            }),
        ),
        (
            "backups",
            Json::Arr(
                state
                    .backups
                    .iter()
                    .take(1024)
                    .map(|b| {
                        Json::obj(vec![
                            ("id", capped_json_prefixed("backup:", &b.provider_id)),
                            ("state", Json::str(b.state.label())),
                            ("detail", capped_json_str(&b.detail)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("destructive_actions_enabled", Json::Bool(false)),
    ])
}

/// Evidence-based next steps. Every item names what was (not)
/// found; nothing here claims protection that was not verified.
pub fn recommendations(state: &RecoveryState, now_unix: i64) -> Vec<String> {
    let mut out = Vec::new();
    if state.sample_data {
        out.push("Sample data: run a real scan before trusting any of this.".into());
    }
    if state.usable_providers() == 0 {
        out.push(
            "No usable snapshot provider detected: install/enable Timeshift, snapper, \
             btrfs snapshots, VSS or Time Machine, then rescan."
                .into(),
        );
    }
    let usable = usable_provider_kinds(state);
    // Duplicate (provider, id) copies are ambiguous and
    // prove nothing here either, matching readiness.
    let considered = &state.points[..state.points.len().min(8192)];
    let mut counts: std::collections::BTreeMap<(&str, &str), usize> =
        std::collections::BTreeMap::new();
    for p in considered {
        *counts
            .entry((p.provider_id.as_str(), p.id.as_str()))
            .or_default() += 1;
    }
    let unique = |p: &RestorePoint| {
        counts
            .get(&(p.provider_id.as_str(), p.id.as_str()))
            .copied()
            .unwrap_or(0)
            == 1
    };
    let verified_latest = considered
        .iter()
        .filter(|p| unique(p) && p.verified && usable.iter().any(|k| k.id() == p.provider_id))
        .filter_map(|p| p.created_unix)
        .filter(|t| sane_point_time(*t, now_unix))
        .max();
    if state.points.is_empty() {
        out.push("No restore points found: create one before the next system change.".into());
    } else if verified_latest.is_none() {
        out.push(
            "No verified restore point with a sane date: existing points are unproven.".into(),
        );
    } else if let Some(latest) = verified_latest {
        let age_days = now_unix.saturating_sub(latest).max(0) / 86_400;
        if age_days > 30 {
            out.push(format!(
                "Latest verified restore point is {age_days} days old: create a fresh one."
            ));
        }
    }
    let unverified = considered
        .iter()
        .filter(|p| unique(p) && !p.verified)
        .count();
    if unverified > 0 {
        out.push(format!(
            "{unverified} restore point(s) are unverified: integrity is unproven."
        ));
    }
    if state
        .points
        .iter()
        .filter_map(|p| p.created_unix)
        .any(|t| t > now_unix.saturating_add(86_400))
    {
        out.push(
            "A restore point is future-dated: check the system clock and provider metadata.".into(),
        );
    }
    if !healthy_backup_confirmed(state, now_unix) {
        out.push("No up-to-date backup confirmed: snapshots are not a backup.".into());
    }
    if out.is_empty() {
        out.push("Coverage looks current; keep the cadence and test a restore.".into());
    }
    out
}

/// Cross-field composition: a field that is a bare secret
/// key/scheme (`password`, `Bearer`) makes the *next*
/// field its value when a consumer reads the row whole.
fn csv_fields_cross_checked(fields: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(fields.len());
    let mut redact_next = false;
    let mut prev_head: Option<String> = None;
    for f in fields {
        if redact_next {
            // Every later field in the row: rendered order
            // interleaves numeric/enum columns, so adjacency
            // in this list is not adjacency for the reader.
            out.push(csv_field("[redacted]"));
            continue;
        }
        // Bounded probe head: a fabricated multi-MB field
        // must not be cloned/scanned whole to judge whether
        // it awaits a value in the next field. The probe
        // token is credential-shaped; if composing it after
        // the field redacts it, the field is a bare
        // key/scheme/label awaiting its value (`password`,
        // `password:`, `Authorization: Digest`,
        // `colleague:`), and later fields are that value.
        let head: String = f.trim().chars().take(4096).collect();
        let probe = format!("{head} PROBEVALUE987654321");
        // Composition with the previous field: a leading
        // separator field (`+`, `host:`, …) or a bare
        // label plus separator field (`colleague`, `=`,
        // …) awaits its value exactly like the spaced
        // spelling read whole.
        let composed = prev_head
            .as_ref()
            .map(|prev| format!("{prev} {head} PROBEVALUE987654321"));
        let bare_marker = head == "[redacted]";
        redact_next = bare_marker
            || supplement_marker_credential(&head)
            || !redact_secret_text(&probe).contains("PROBEVALUE987654321")
            || composed
                .is_some_and(|probe| !redact_secret_text(&probe).contains("PROBEVALUE987654321"));
        prev_head = Some(head);
        out.push(csv_field(f));
    }
    out
}

fn csv_field(raw: &str) -> String {
    // Cap before cloning/sanitizing: one fabricated multi-MB
    // field must not be copied whole into the export.
    // Redact a wider head before capping so a secret split
    // by the 1024-char cap cannot leak its head.
    let (redacted, beyond) = redact_capped_head(raw, 1024);
    csv_field_capped(&redacted, beyond)
}

/// `prefix + raw` CSV field without cloning all of `raw`.
fn csv_field_prefixed(prefix: &str, raw: &str) -> String {
    let (redacted, beyond) = redact_capped_prefixed(prefix, raw, 1024);
    csv_field_capped(&redacted, beyond)
}

fn csv_field_capped(redacted: &str, beyond: bool) -> String {
    // Sanitize before capping: escaping after the cap let
    // format-char expansion blow past it (~10x).
    let sanitized = sanitize_text(redacted);
    let capped: String = {
        let mut it = sanitized.chars();
        let head: String = it.by_ref().take(1024).collect();
        if it.next().is_some() || beyond {
            format!("{head}...[truncated]")
        } else {
            head
        }
    };
    let s = &capped;
    // Spreadsheet formula-injection guard: provider/point labels
    // are scan data, so a leading = + - @ (or tab/CR) is quoted
    // with a leading apostrophe before any CSV quoting.
    let guarded;
    // Spreadsheets trim leading spaces/BOM before evaluating a
    // formula, so the guard must look past them too.
    let probe = s.trim_start_matches(|c: char| c == ' ' || c == '\u{feff}' || c.is_whitespace());
    let s = if probe.starts_with(['=', '+', '-', '@', '\t', '\r', '|', '%']) {
        guarded = format!("'{s}");
        &guarded
    } else {
        s
    };
    // Semicolon too: locales whose spreadsheets use `;` as the
    // field separator would otherwise split one field into
    // several (and a leading-`;` formula cell could follow).
    if s.contains([',', ';', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Inventory export: providers, points, backups. Read-only data,
/// safe to share; sample data is labelled in the first row.
pub fn export_inventory_csv(state: &RecoveryState) -> String {
    // Cap rows and total bytes before building: sanitized
    // fields expand, so a row cap alone still allowed a
    // hundreds-of-MiB export from fabricated state.
    // Truncation is a labelled meta row, never silent.
    const MAX_EXPORT_ROWS: usize = 8192;
    const MAX_EXPORT_BYTES: usize = 4 * 1024 * 1024;
    let mut truncated = state.providers.len() > MAX_EXPORT_ROWS
        || state.points.len() > MAX_EXPORT_ROWS
        || state.backups.len() > MAX_EXPORT_ROWS;
    let mut out = String::from(
        "kind,id,provider,label,created_unix,state_or_kind,detail,verified
",
    );
    if state.sample_data {
        out.push_str(
            "meta,sample_data,,,,sample,Not read from this machine,
",
        );
    }
    // Stream rows into the output under the byte budget:
    // building every row first let sanitized expansion
    // reach hundreds of MiB before the cap was checked.
    let push_row = |out: &mut String, row: String, truncated: &mut bool| -> bool {
        if out.len() + row.len() > MAX_EXPORT_BYTES {
            *truncated = true;
            return false;
        }
        out.push_str(&row);
        true
    };
    'rows: {
        for p in state.providers.iter().take(MAX_EXPORT_ROWS) {
            let row = format!(
                "provider,{},{},{},,{},{},
",
                csv_field(p.id()),
                csv_field(p.id()),
                csv_field(p.name()),
                csv_field(p.status.label()),
                csv_field(&p.detail)
            );
            if !push_row(&mut out, row, &mut truncated) {
                break 'rows;
            }
        }
        for p in state.points.iter().take(MAX_EXPORT_ROWS) {
            let f = csv_fields_cross_checked(&[
                &p.id,
                &p.provider_id,
                &p.label,
                p.kind.label(),
                &p.description,
            ]);
            let row = format!(
                "point,{},{},{},{},{},{},{}
",
                f[0],
                f[1],
                f[2],
                p.created_unix.map(|n| n.to_string()).unwrap_or_default(),
                f[3],
                f[4],
                p.verified
            );
            if !push_row(&mut out, row, &mut truncated) {
                break 'rows;
            }
        }
        for b in state.backups.iter().take(MAX_EXPORT_ROWS) {
            let row = format!(
                "backup,{},{},,{},{},{},
",
                csv_field_prefixed("backup:", &b.provider_id),
                csv_field(&b.provider_id),
                b.last_backup_unix
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                csv_field(b.state.label()),
                csv_field(&b.detail)
            );
            if !push_row(&mut out, row, &mut truncated) {
                break 'rows;
            }
        }
    }
    if truncated {
        out.push_str(
            "meta,truncated,,,,truncated,Export capped; inventory may be incomplete,
",
        );
    }
    out
}

fn health_json(state: &RecoveryState) -> Json {
    let now = now_unix();
    let (score, reasons) = state.readiness(now);
    Json::obj(vec![
        ("readiness_score", Json::num(score as i64)),
        (
            "readiness_label",
            Json::str(RecoveryState::readiness_label(score)),
        ),
        (
            "readiness_reasons",
            Json::Arr(reasons.iter().map(|r| Json::str(r)).collect()),
        ),
        (
            "recommendations",
            Json::Arr(
                recommendations(state, now)
                    .iter()
                    .map(|r| Json::str(r))
                    .collect(),
            ),
        ),
        ("sample_data", Json::Bool(state.sample_data)),
        ("scanned_unix", Json::num(state.scanned_unix)),
        (
            "scan_stale",
            Json::Bool(
                !(-300..=MAX_SCAN_AGE_SECS).contains(&now.saturating_sub(state.scanned_unix)),
            ),
        ),
        ("destructive_actions_enabled", Json::Bool(false)),
    ])
}

pub fn agent_dispatch(
    state: &RecoveryState,
    actor: Actor,
    permissions: &BTreeSet<Permission>,
    req: &AgentRequest,
    audit: &mut AuditLog,
) -> AgentResponse {
    let respond = |audit: &mut AuditLog, ok: bool, code: &str, message: String, data: Json| {
        audit.record(actor, &req.action, &req.target, code, &message);
        AgentResponse {
            ok,
            code: code.into(),
            message,
            data,
        }
    };
    let need = |perm: Permission| permissions.contains(&perm);

    // Permission before lookup, for every action class: an
    // unauthorized caller must not learn whether a target
    // exists, whether an action name is known, or which gate
    // a destructive action would fail (no existence oracle).
    // Read actions need Read; plan actions need Read+Plan
    // (planning reveals inventory-derived detail); destructive
    // and unknown actions also need Read+Plan: their gate
    // answers distinguish known/ambiguous/unknown targets,
    // which is inventory-derived information a Plan-only
    // caller must not oracle out.
    let required: &[Permission] = match req.action.as_str() {
        "recovery.summary" | "recovery.list" | "recovery.get" | "recovery.health"
        | "recovery.export" => &[Permission::Read],
        "recovery.plan_retention" | "recovery.plan_create" | "recovery.plan_drive" => {
            &[Permission::Read, Permission::Plan]
        }
        _ => &[Permission::Read, Permission::Plan],
    };
    if !required.iter().all(|p| need(*p)) {
        return respond(
            audit,
            false,
            "permission_denied",
            "This action requires permissions the caller does not hold.".into(),
            Json::Null,
        );
    }

    match req.action.as_str() {
        "recovery.summary" | "recovery.list" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.list/summary requires the Read permission.".into(),
                    Json::Null,
                );
            }
            if req.action == "recovery.summary" {
                respond(audit, true, "ok", "Recovery summary.".into(), summary_json(state))
            } else {
                // Cap before cloning into Json: a fabricated
                // huge state must not turn list into an
                // unbounded allocation. Truncation is flagged,
                // never silent.
                const MAX_LIST_ENTRIES: usize = 1024;
                let truncated = state.providers.len() > MAX_LIST_ENTRIES
                    || state.points.len() > MAX_LIST_ENTRIES
                    || state.boot_options.len() > MAX_LIST_ENTRIES
                    || state.reset_options.len() > MAX_LIST_ENTRIES;
                let data = Json::obj(vec![
                    ("sample_data", Json::Bool(state.sample_data)),
                    ("scanned_unix", Json::num(state.scanned_unix)),
                    (
                        "scan_stale",
                        Json::Bool(
                            !(-300..=MAX_SCAN_AGE_SECS)
                                .contains(&now_unix().saturating_sub(state.scanned_unix)),
                        ),
                    ),
                    ("truncated", Json::Bool(truncated)),
                    (
                        "providers",
                        Json::Arr(
                            state
                                .providers
                                .iter()
                                .take(MAX_LIST_ENTRIES)
                                .map(|p| provider_json(p, &usable_provider_kinds(state)))
                                .collect(),
                        ),
                    ),
                    (
                        "points",
                        Json::Arr(
                            state
                                .points
                                .iter()
                                .take(MAX_LIST_ENTRIES)
                                .map(point_json)
                                .collect(),
                        ),
                    ),
                    (
                        "boot_options",
                        Json::Arr(
                            state
                                .boot_options
                                .iter()
                                .take(MAX_LIST_ENTRIES)
                                .map(|b| {
                                    Json::obj(vec![
                                        ("id", capped_json_prefixed("boot:", &b.id)),
                                        ("title", capped_json_str(&b.title)),
                                        ("availability", Json::str(b.availability.label())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "reset_options",
                        Json::Arr(
                            state
                                .reset_options
                                .iter()
                                .take(MAX_LIST_ENTRIES)
                                .map(|r| {
                                    Json::obj(vec![
                                        ("id", capped_json_prefixed("reset:", &r.id)),
                                        ("title", capped_json_str(&r.title)),
                                        ("danger", Json::str(r.danger.label())),
                                        ("enabled", Json::Bool(r.enabled)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
                respond(audit, true, "ok", "Recovery inventory.".into(), data)
            }
        }
        "recovery.get" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.get requires the Read permission.".into(),
                    Json::Null,
                );
            }
            let target = req.target.as_str();
            // Duplicate ids are ambiguous, never first-wins
            // (parity with gate_restore/plan_create).
            let dup = if let Some(id) = target.strip_prefix("provider:") {
                state.providers.iter().filter(|p| p.id() == id).take(2).count() > 1
            } else if let Some(id) = target.strip_prefix("boot:") {
                state.boot_options.iter().filter(|b| b.id == id).take(2).count() > 1
            } else if let Some(id) = target.strip_prefix("reset:") {
                state.reset_options.iter().filter(|r| r.id == id).take(2).count() > 1
            } else if let Some(id) = target.strip_prefix("backup:") {
                state.backups.iter().filter(|b| b.provider_id == id).take(2).count() > 1
            } else {
                state.points.iter().filter(|p| p.id == target).take(2).count() > 1
            };
            if dup {
                return respond(
                    audit,
                    false,
                    "ambiguous",
                    format!(
                        "Ambiguous id \"{}\": duplicate entries, refusing to pick one.",
                        redacted_capped(target, 128)
                    ),
                    Json::Null,
                );
            }
            let found: Option<Json> = if let Some(id) = target.strip_prefix("provider:") {
                state.provider(id).map(|p| provider_json(p, &usable_provider_kinds(state)))
            } else if let Some(id) = target.strip_prefix("boot:") {
                state.boot_options.iter().find(|b| b.id == id).map(|b| {
                    Json::obj(vec![
                        ("id", capped_json_prefixed("boot:", &b.id)),
                        ("title", capped_json_str(&b.title)),
                        ("detail", capped_json_str(&b.detail)),
                        ("availability", Json::str(b.availability.label())),
                        (
                            "reference",
                            b.reference.as_deref().map(capped_json_str).unwrap_or(Json::Null),
                        ),
                    ])
                })
            } else if let Some(id) = target.strip_prefix("reset:") {
                state.reset_options.iter().find(|r| r.id == id).map(|r| {
                    Json::obj(vec![
                        ("id", capped_json_prefixed("reset:", &r.id)),
                        ("title", capped_json_str(&r.title)),
                        ("detail", capped_json_str(&r.detail)),
                        ("danger", Json::str(r.danger.label())),
                        ("keeps_files", Json::Bool(r.keeps_files)),
                        ("enabled", Json::Bool(r.enabled)),
                        ("gate_reason", capped_json_str(&r.gate_reason)),
                    ])
                })
            } else if let Some(id) = target.strip_prefix("backup:") {
                state.backups.iter().find(|b| b.provider_id == id).map(|b| {
                    Json::obj(vec![
                        ("id", capped_json_prefixed("backup:", &b.provider_id)),
                        ("state", Json::str(b.state.label())),
                        (
                            "last_backup_unix",
                            b.last_backup_unix.map(Json::num).unwrap_or(Json::Null),
                        ),
                        (
                            "destination",
                            b.destination.as_deref().map(capped_json_str).unwrap_or(Json::Null),
                        ),
                        ("detail", capped_json_str(&b.detail)),
                    ])
                })
            } else {
                state.point(target).map(point_json)
            };
            match found {
                Some(data) => respond(
                    audit,
                    true,
                    "ok",
                    format!(
                        "Found {}.",
                        redacted_capped(target, 128)
                    ),
                    data,
                ),
                None => respond(
                    audit,
                    false,
                    "not_found",
                    format!(
                        "No recovery object with id \"{}\".",
                        redacted_capped(target, 128)
                    ),
                    Json::Null,
                ),
            }
        }
        "recovery.health" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.health requires the Read permission.".into(),
                    Json::Null,
                );
            }
            respond(
                audit,
                true,
                "ok",
                "Recovery health and recommendations.".into(),
                health_json(state),
            )
        }
        "recovery.export" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.export requires the Read permission.".into(),
                    Json::Null,
                );
            }
            respond(
                audit,
                true,
                "ok",
                "Recovery inventory CSV.".into(),
                Json::obj(vec![
                    ("format", Json::str("csv")),
                    ("csv", Json::str(&export_inventory_csv(state))),
                ]),
            )
        }
        "recovery.plan_retention" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_retention requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            // Sample data is fabricated: a retention plan over
            // invented points (with prune candidates) must not
            // be produced at all.
            if state.sample_data {
                return respond(
                    audit,
                    false,
                    "sample_data",
                    "Sample data (--demo): retention planning requires a live scan.".into(),
                    Json::Null,
                );
            }
            // Freshness binding (parity with plan_create): a
            // retention plan over a stale scan could propose
            // pruning points whose newer siblings arrived
            // after the scan.
            let scan_age = now_unix().saturating_sub(state.scanned_unix);
            if !(-300..=MAX_SCAN_AGE_SECS).contains(&scan_age) {
                return respond(
                    audit,
                    false,
                    "stale_scan",
                    "Scan is stale or future-dated; rescan before planning retention.".into(),
                    Json::Null,
                );
            }
            // Target scope: empty plans over all providers; a
            // provider target scopes decisions to that provider
            // only. An unknown/duplicate/off-platform target is
            // refused, never silently widened to everything.
            let scope: Option<String> = if req.target.trim().is_empty() {
                None
            } else {
                let id = req
                    .target
                    .strip_prefix("provider:")
                    .unwrap_or(&req.target)
                    .trim();
                let matches: Vec<&Provider> =
                    state.providers.iter().filter(|p| p.id() == id).take(2).collect();
                match matches.as_slice() {
                    [p] if usable_provider_kinds(state).contains(&p.kind) => {
                        Some(id.to_string())
                    }
                    [p] if provider_belongs_on_platform(p.kind, state.platform) => {
                        return respond(
                            audit,
                            false,
                            "invalid_argument",
                            "Retention target provider is not usable; refusing to propose pruning its points.".into(),
                            Json::Null,
                        );
                    }
                    [_] => {
                        return respond(
                            audit,
                            false,
                            "invalid_argument",
                            "Retention target provider does not belong on this platform.".into(),
                            Json::Null,
                        );
                    }
                    [] => {
                        return respond(
                            audit,
                            false,
                            "not_found",
                            format!(
                                "Unknown retention target provider \"{}\".",
                                redacted_capped(id, 128)
                            ),
                            Json::Null,
                        );
                    }
                    _ => {
                        return respond(
                            audit,
                            false,
                            "ambiguous",
                            "Ambiguous retention target: duplicate provider ids.".into(),
                            Json::Null,
                        );
                    }
                }
            };
            // Strict: a malformed keep_last is an error, never a
            // silently substituted default the caller did not ask
            // for. Empty means the documented default of 3.
            let label = req.label.trim();
            let keep_last = if label.is_empty() {
                3
            } else if label.len() <= 3
                && label.bytes().all(|b| b.is_ascii_digit())
                && label.parse::<usize>().map(|n| (1..=100).contains(&n)).unwrap_or(false)
            {
                label.parse().unwrap()
            } else {
                return respond(
                    audit,
                    false,
                    "invalid_argument",
                    "recovery.plan_retention label must be empty (default 3) or an integer 1..=100."
                        .into(),
                    Json::Null,
                );
            };
            let policy = RetentionPolicy {
                keep_last,
                ..RetentionPolicy::default()
            };
            // Scope first, cap before cloning/planning: a prune
            // plan over a truncated point set could propose
            // deleting points whose newer siblings were cut, so
            // oversize refuses instead of truncating.
            const MAX_RETENTION_POINTS: usize = 4096;
            // Slim clones only (identity/date/kind/verified,
            // the fields retention reads): cloning whole
            // points copied fabricated multi-MB labels/tags
            // for up to 4096 points before any cap ran.
            let scoped: Vec<RestorePoint> = state
                .points
                .iter()
                .filter(|p| scope.as_deref().is_none_or(|s| p.provider_id == s))
                .take(MAX_RETENTION_POINTS + 1)
                .map(|p| RestorePoint {
                    id: p.id.chars().take(1025).collect(),
                    provider_id: p.provider_id.chars().take(1025).collect(),
                    label: String::new(),
                    created_unix: p.created_unix,
                    created_label: String::new(),
                    kind: p.kind,
                    size_bytes: None,
                    description: String::new(),
                    verified: p.verified,
                    tags: Vec::new(),
                })
                .collect();
            if scoped.len() > MAX_RETENTION_POINTS {
                return respond(
                    audit,
                    false,
                    "invalid_argument",
                    format!(
                        "Too many restore points in scope (over {MAX_RETENTION_POINTS}); refusing to plan retention over a partial set."
                    ),
                    Json::Null,
                );
            }
            // Every scoped point must bind to exactly one
            // usable on-platform provider: empty scope over
            // points naming unknown/off-platform/duplicated/
            // unusable providers must not propose pruning them.
            {
                let usable = usable_provider_kinds(state);
                if scoped
                    .iter()
                    .any(|p| !usable.iter().any(|k| k.id() == p.provider_id))
                {
                    return respond(
                        audit,
                        false,
                        "invalid_argument",
                        "Restore points in scope name a provider that is unknown, duplicated, off-platform or unusable; refusing to plan retention.".into(),
                        Json::Null,
                    );
                }
            }
            // Duplicate point ids in scope are ambiguous
            // identity: refuse rather than emit decisions a
            // caller might apply to the wrong copy.
            {
                let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
                if scoped
                    .iter()
                    .any(|p| !seen.insert((p.provider_id.as_str(), p.id.as_str())))
                {
                    return respond(
                        audit,
                        false,
                        "ambiguous",
                        "Duplicate restore point ids in scope; refusing to plan retention on ambiguous identity.".into(),
                        Json::Null,
                    );
                }
            }
            if scoped
                .iter()
                .any(|p| p.id.chars().count() > 1024 || p.provider_id.chars().count() > 1024)
            {
                return respond(
                    audit,
                    false,
                    "ambiguous",
                    "Restore point id/provider exceeds the output cap; truncated decisions would name the wrong object, refusing to plan retention.".into(),
                    Json::Null,
                );
            }
            let decisions = plan_retention(&scoped, &policy, now_unix());
            let prune = decisions.iter().filter(|d| !d.keep).count();
            let data = Json::obj(vec![
                (
                    "scope_provider_id",
                    scope.as_deref().map(Json::str).unwrap_or(Json::Null),
                ),
                ("keep_last", Json::num(keep_last as i64)),
                ("keep_daily_days", Json::num(policy.keep_daily_days)),
                ("keep_weekly_weeks", Json::num(policy.keep_weekly_weeks)),
                ("scanned_unix", Json::num(state.scanned_unix)),
                (
                    "point_set_digest",
                    Json::str(&{
                        // Length-prefixed: "x\ntimeshift:y"
                        // in one id must not digest as two
                        // points x and y.
                        let mut ids: Vec<String> = scoped
                            .iter()
                            .map(|p| {
                                format!(
                                    "{}:{}|{}:{}",
                                    p.provider_id.len(),
                                    p.provider_id,
                                    p.id.len(),
                                    p.id
                                )
                            })
                            .collect();
                        ids.sort();
                        foundation::audit::to_hex(&foundation::crypto::sha256(
                            ids.join("\n").as_bytes(),
                        ))
                    }),
                ),
                ("prune_candidates", Json::num(prune as i64)),
                ("executable", Json::Bool(false)),
                (
                    "decisions",
                    Json::Arr(
                        decisions
                            .iter()
                            .map(|d| {
                                Json::obj(vec![
                                    ("point_id", capped_json_str(&d.point_id)),
                                    ("provider_id", capped_json_str(&d.provider_id)),
                                    ("keep", Json::Bool(d.keep)),
                                    (
                                        "created_unix",
                                        d.created_unix.map(Json::num).unwrap_or(Json::Null),
                                    ),
                                    ("verified", Json::Bool(d.verified)),
                                    ("reason", capped_json_str(&d.reason)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            respond(
                audit,
                false,
                "planned_not_executed",
                "Retention is plan-only: pruning needs the provider's own tool or a privileged helper that does not exist yet.".into(),
                data,
            )
        }
        "recovery.plan_create" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_create requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            let provider_id = req.target.strip_prefix("provider:").unwrap_or(&req.target);
            // An agent caller cannot attest a human typed the
            // phrase or acknowledged admin rights: those fields
            // are plain caller-supplied data and the phrase is
            // a published constant. For Actor::Agent the gates
            // are evaluated as unconfirmed, so the runnable
            // preview is withheld; a human confirms in the GUI.
            // Only a Human attests confirmation; System is
            // not human and is sealed exactly like Agent.
            let (admin_ack, phrase) = if actor != Actor::Human {
                (false, None)
            } else {
                (req.admin_acknowledged, req.typed_phrase.as_deref())
            };
            let plan = plan_create_point(state, provider_id, &req.label, admin_ack, phrase);
            let data = Json::obj(vec![
                // Bind the plan to the scan it rests on: a
                // preview pasted later must be re-planned
                // against a fresh scan, not silently reused.
                ("scanned_unix", Json::num(state.scanned_unix)),
                ("provider_id", Json::str(&plan.provider_id)),
                ("label", Json::str(&plan.label)),
                ("command_preview", Json::str(&plan.command_preview)),
                ("gates_passed", Json::Bool(plan.gates_passed())),
                ("executable", Json::Bool(plan.executable)),
                ("blocked_reason", Json::str(&plan.blocked_reason)),
                (
                    "checks",
                    Json::Arr(
                        plan.checks
                            .iter()
                            .map(|c| {
                                Json::obj(vec![
                                    ("name", Json::str(&c.name)),
                                    ("passed", Json::Bool(c.passed)),
                                    ("detail", Json::str(&c.detail)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            // ok=false even when gates pass: nothing was
            // executed (parity with plan_retention/plan_drive);
            // gates_passed in data carries the gate verdict.
            let ok = plan.gates_passed();
            respond(
                audit,
                false,
                if ok { "planned_not_executed" } else { "gate_failed" },
                plan.blocked_reason.clone(),
                data,
            )
        }
        "recovery.plan_drive" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_drive requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            // No device scan backs this candidate (size/media
            // unknown), and drive creation is unsupported: the
            // response says so instead of presenting a plan.
            // Label capped before cloning (129 chars still trips
            // the oversized-label blocker).
            let candidate = DriveCandidate {
                label: req.label.chars().take(129).collect(),
                size_bytes: 0,
                removable: false,
                is_system_disk: false,
                filesystem: String::new(),
            };
            let plan = plan_recovery_drive(&candidate);
            let data = Json::obj(vec![
                ("ready", Json::Bool(plan.ready)),
                ("writable", Json::Bool(plan.writable)),
                ("required_bytes", Json::num(plan.required_bytes as i64)),
                ("target_filesystem", Json::str(&plan.target_filesystem)),
                (
                    "blockers",
                    Json::Arr(plan.blockers.iter().map(|b| Json::str(b)).collect()),
                ),
                (
                    "steps",
                    Json::Arr(plan.steps.iter().map(|s| Json::str(s)).collect()),
                ),
                ("blocked_reason", Json::str(&plan.blocked_reason)),
            ]);
            respond(
                audit,
                false,
                "unsupported",
                plan.blocked_reason.clone(),
                data,
            )
        }
        "recovery.execute_create" => respond(
            audit,
            false,
            "disabled",
            "Executing restore-point creation is disabled: no privileged helper exists yet. Use recovery.plan_create and run the previewed command in an admin terminal.".into(),
            Json::Null,
        ),
        "recovery.restore" => {
            let msg = gate_restore(state, &req.target).unwrap_err();
            respond(audit, false, "disabled", msg, Json::Null)
        }
        "recovery.reset" => {
            let id = req.target.strip_prefix("reset:").unwrap_or(&req.target);
            let msg = gate_reset(state, id).unwrap_err();
            respond(audit, false, "disabled", msg, Json::Null)
        }
        "recovery.write_drive" => respond(
            audit,
            false,
            "disabled",
            "Writing a recovery drive is disabled: raw device writes need a privileged helper that does not exist yet.".into(),
            Json::Null,
        ),
        other => respond(
            audit,
            false,
            "unknown_action",
            format!(
                "Unknown action \"{}\".",
                redacted_capped(other, 128)
            ),
            Json::Null,
        ),
    }
}

// ------------------------------------------------------------------
// CLI args
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Points,
    Backup,
    Startup,
    Reset,
    Drive,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Section::Points => "Restore points",
            Section::Backup => "Backup status",
            Section::Startup => "Startup repair",
            Section::Reset => "System reset",
            Section::Drive => "Recovery drive",
        }
    }
    pub fn parse(s: &str) -> Option<Section> {
        // Length first: lowercasing a multi-MB value copies it.
        if s.len() > 16 {
            return None;
        }
        match s.to_ascii_lowercase().as_str() {
            "points" | "restore" => Some(Section::Points),
            "backup" => Some(Section::Backup),
            "startup" | "boot" => Some(Section::Startup),
            "reset" => Some(Section::Reset),
            "drive" => Some(Section::Drive),
            _ => None,
        }
    }
    pub const ALL: [Section; 5] = [
        Section::Points,
        Section::Backup,
        Section::Startup,
        Section::Reset,
        Section::Drive,
    ];
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub section: Option<Section>,
    pub dialog: Option<String>,
    pub once: bool,
    pub json: bool,
    pub locale: Option<Locale>,
    pub export_csv: bool,
    pub boot_status: bool,
    pub boot_status_json: bool,
    pub cmdline_file: Option<String>,
    pub demo: bool,
    pub help: bool,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    if s.len() > 16 {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

fn parse_dialog(v: &str) -> Result<String, String> {
    if matches!(v, "create" | "drive" | "reset") {
        Ok(v.to_string())
    } else {
        Err(format!(
            "unknown dialog {:?} (create|drive|reset)",
            redacted_capped(v, 128)
        ))
    }
}

pub fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args, String> {
    // Strict: a repeated flag, a flag-shaped or empty value, or two
    // output modes at once is a usage error instead of silently
    // last-winning / being prioritized away in main's dispatch
    // (--boot-status --json used to run boot-status, --once
    // --render x never rendered, --render --demo wrote a PNG
    // literally named "--demo").
    fn once(seen: &mut Vec<&'static str>, name: &'static str) -> Result<(), String> {
        if seen.contains(&name) {
            return Err(format!("{name} given more than once (try --help)"));
        }
        seen.push(name);
        Ok(())
    }
    fn value<I: Iterator<Item = String>>(
        it: &mut I,
        name: &str,
        needs: &str,
    ) -> Result<String, String> {
        let v = it.next().ok_or(format!("{name} needs {needs}"))?;
        if v.is_empty() || v.starts_with('-') {
            return Err(format!(
                "{name} needs {needs}, not {:?} (use {name}=<value> for a value starting with '-')",
                redacted_capped(&v, 128)
            ));
        }
        Ok(v)
    }
    fn eq_value<'a>(arg: &'a str, name: &str) -> Result<&'a str, String> {
        let v = &arg[name.len() + 1..];
        if v.is_empty() {
            return Err(format!("{name}= needs a non-empty value (try --help)"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                once(&mut seen, "--help")?;
                a.help = true;
            }
            "--once" => {
                once(&mut seen, "--once")?;
                a.once = true;
            }
            "--json" => {
                once(&mut seen, "--json")?;
                a.json = true;
            }
            "--demo" => {
                once(&mut seen, "--demo")?;
                a.demo = true;
            }
            "--export-csv" => {
                once(&mut seen, "--export-csv")?;
                a.export_csv = true;
            }
            "--boot-status" => {
                once(&mut seen, "--boot-status")?;
                a.boot_status = true;
            }
            "--boot-status-json" => {
                once(&mut seen, "--boot-status")?; // --boot-status-json is the same mode
                a.boot_status = true;
                a.boot_status_json = true;
            }
            "--cmdline-file" => {
                once(&mut seen, "--cmdline-file")?;
                a.cmdline_file = Some(value(&mut it, "--cmdline-file", "a path")?);
            }
            "--locale" => {
                once(&mut seen, "--locale")?;
                let v = value(&mut it, "--locale", "en|fr|de|es")?;
                a.locale = Some(
                    Locale::parse(&v)
                        .ok_or(format!("unknown locale {:?}", redacted_capped(&v, 128)))?,
                );
            }
            "--theme" => {
                once(&mut seen, "--theme")?;
                let v = value(&mut it, "--theme", "light|dark|glass")?;
                a.theme = Some(
                    parse_theme(&v)
                        .ok_or(format!("unknown theme {:?}", redacted_capped(&v, 128)))?,
                );
            }
            "--render" => {
                once(&mut seen, "--render")?;
                a.render = Some(value(&mut it, "--render", "a .png path")?);
            }
            "--section" => {
                once(&mut seen, "--section")?;
                let v = value(&mut it, "--section", "points|backup|startup|reset|drive")?;
                a.section = Some(
                    Section::parse(&v)
                        .ok_or(format!("unknown section {:?}", redacted_capped(&v, 128)))?,
                );
            }
            "--dialog" => {
                once(&mut seen, "--dialog")?;
                let v = value(&mut it, "--dialog", "create|drive|reset")?;
                a.dialog = Some(parse_dialog(&v)?);
            }
            other if other.starts_with("--theme=") => {
                once(&mut seen, "--theme")?;
                let v = eq_value(other, "--theme")?;
                a.theme = Some(
                    parse_theme(v)
                        .ok_or(format!("unknown theme {:?}", redacted_capped(&v, 128)))?,
                );
            }
            other if other.starts_with("--render=") => {
                once(&mut seen, "--render")?;
                a.render = Some(eq_value(other, "--render")?.to_string());
            }
            other if other.starts_with("--section=") => {
                once(&mut seen, "--section")?;
                let v = eq_value(other, "--section")?;
                a.section = Some(
                    Section::parse(v)
                        .ok_or(format!("unknown section {:?}", redacted_capped(&v, 128)))?,
                );
            }
            other if other.starts_with("--dialog=") => {
                once(&mut seen, "--dialog")?;
                a.dialog = Some(parse_dialog(eq_value(other, "--dialog")?)?);
            }
            other if other.starts_with("--cmdline-file=") => {
                once(&mut seen, "--cmdline-file")?;
                a.cmdline_file = Some(eq_value(other, "--cmdline-file")?.to_string());
            }
            other if other.starts_with("--locale=") => {
                once(&mut seen, "--locale")?;
                let v = eq_value(other, "--locale")?;
                a.locale = Some(
                    Locale::parse(v)
                        .ok_or(format!("unknown locale {:?}", redacted_capped(&v, 128)))?,
                );
            }
            other => {
                return Err(format!(
                    "unknown argument {:?} (try --help)",
                    redacted_capped(other, 128)
                ))
            }
        }
    }
    // One output mode per run: main dispatches help, boot-status,
    // export-csv, once/json, then render/GUI in that order, so a
    // second mode would be silently dropped.
    let modes: Vec<&str> = [
        (a.help, "--help"),
        (a.boot_status, "--boot-status"),
        (a.export_csv, "--export-csv"),
        (a.once, "--once"),
        (a.json, "--json"),
        (a.render.is_some(), "--render"),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| name)
    .collect();
    if modes.len() > 1 {
        return Err(format!(
            "{} cannot be combined (try --help)",
            modes.join(" and ")
        ));
    }
    if a.cmdline_file.is_some() && !a.boot_status {
        return Err("--cmdline-file only applies with --boot-status/--boot-status-json".into());
    }
    // --help stands alone and --boot-status takes only
    // --cmdline-file: GUI/demo flags beside them would be
    // silently ignored by main's dispatch.
    if a.help
        && (a.theme.is_some()
            || a.section.is_some()
            || a.dialog.is_some()
            || a.locale.is_some()
            || a.demo
            || a.cmdline_file.is_some())
    {
        return Err("--help cannot be combined with other flags (try --help)".into());
    }
    if a.boot_status
        && (a.theme.is_some()
            || a.section.is_some()
            || a.dialog.is_some()
            || a.locale.is_some()
            || a.demo)
    {
        return Err("--boot-status only combines with --cmdline-file (try --help)".into());
    }
    if a.dialog.is_some() && (a.once || a.json || a.export_csv || a.boot_status) {
        return Err("--dialog only applies to the GUI/--render (try --help)".into());
    }
    // One-shot modes ignore GUI presentation flags in main's
    // dispatch; refuse instead of silently dropping them.
    if (a.once || a.json || a.export_csv)
        && (a.theme.is_some() || a.section.is_some() || a.locale.is_some())
    {
        return Err(
            "--theme/--section/--locale only apply to the GUI/--render (try --help)".into(),
        );
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Recovery — restore points, backup status and gated recovery options

Usage: crabby-recovery [--theme light|dark|glass] [--section points|backup|startup|reset|drive]
                       [--render out.png] [--dialog create|drive|reset] [--once] [--json] [--demo]

  --theme <name>    Start in Light, Dark or Glass (default: glass;
                    env CRABBY_RECOVERY_THEME works too)
  --section <name>  Open on a section (default: points)
  --render <path>   Render one frame headlessly to a PNG and exit
                    (env CRABBY_RECOVERY_RENDER works too)
  --dialog <name>   Open a dialog at start (create|drive|reset; for QA)
  --locale <name>   UI language en|fr|de|es (default: persisted pref,
                    else env CRABBY_RECOVERY_LOCALE/LC_ALL/LANG, else en)
  --once            Print a one-shot recovery report to stdout and exit
  --json            Print the agent-API summary as JSON and exit
  --export-csv      Print the inventory CSV (providers/points/backups)
                    to stdout and exit
  --boot-status     Classify this boot from the kernel command line
                    (crabby.recovery=1) and print the safe recovery
                    plan + refusals; exit 3 if inconsistent/unknown
  --boot-status-json  Same as --boot-status, as JSON
  --cmdline-file <path>  Read the command line from <path> instead of
                    /proc/cmdline (env CRABBY_CMDLINE_FILE; for tests)
  --demo            Use clearly-labelled sample data (layout QA only)
  --help            This text

Safety: scanning is read-only. Restore, reset and recovery-drive
writes are disabled in this build; creating a restore point stops
at a gated, reviewed plan. Nothing here escalates privileges.
";

// ------------------------------------------------------------------
// PNG writer (fixed-Huffman DEFLATE, no dependencies)
// ------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32_chunked(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    foundation::checksum::png_chunk(out, kind, data)
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

// Shared BitWriter::code differs from the former local manual loop
// only at n=0 (no-op there); every call site below passes a constant
// n in {5, 7, 8, 9}, never 0, so output is unchanged.
fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.bits(1, 1);
    w.bits(0b01, 2);
    let lit = |w: &mut BitWriter, sym: u16| match sym {
        0..=143 => w.code(0x30 + sym as u32, 8),
        144..=255 => w.code(0x190 + (sym as u32 - 144), 9),
        256..=279 => w.code(sym as u32 - 256, 7),
        _ => w.code(0xc0 + (sym as u32 - 280), 8),
    };
    let mut table = vec![usize::MAX; 1 << 15];
    let hash = |i: usize| -> usize {
        let v = (data[i] as usize) << 16 | (data[i + 1] as usize) << 8 | data[i + 2] as usize;
        (v.wrapping_mul(0x9e37_79b1) >> 17) & ((1 << 15) - 1)
    };
    let mut i = 0usize;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let h = hash(i);
            let cand = table[h];
            table[h] = i;
            if cand != usize::MAX && cand < i && i - cand <= 32_768 {
                let max_len = (data.len() - i).min(258);
                let mut len = 0;
                while len < max_len && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 {
                    best_len = len;
                    best_dist = i - cand;
                }
            }
        }
        if best_len >= 3 {
            let li = (0..29)
                .rev()
                .find(|&k| LENGTH_BASE[k] as usize <= best_len)
                .unwrap();
            lit(&mut w, 257 + li as u16);
            if LENGTH_EXTRA[li] > 0 {
                w.bits(
                    (best_len - LENGTH_BASE[li] as usize) as u32,
                    LENGTH_EXTRA[li],
                );
            }
            let di = (0..30)
                .rev()
                .find(|&k| DIST_BASE[k] as usize <= best_dist)
                .unwrap();
            w.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                w.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]);
            }
            let end = i + best_len;
            let mut j = i + 1;
            while j + 3 <= data.len() && j < end {
                table[hash(j)] = j;
                j += 4;
            }
            i = end;
        } else {
            lit(&mut w, data[i] as u16);
            i += 1;
        }
    }
    lit(&mut w, 256);
    w.finish()
}

/// Encode ARGB pixels as a PNG. Returns an empty vec for
/// zero/oversized dimensions or a pixel-count mismatch instead
/// of overflowing, aborting on a huge allocation, or emitting
/// an invalid PNG that looks like success.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let Some(stride) = w.checked_mul(3) else {
        return Vec::new();
    };
    let Some(raw_len) = h.checked_mul(stride + 1) else {
        return Vec::new();
    };
    if w == 0 || h == 0 || raw_len > 64 * 1024 * 1024 || pixels.len() != w * h {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u64)
                .sum::<u64>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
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

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_info_read_is_bounded() {
        let dir = std::env::temp_dir().join(format!("crabby-snapinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("info.json");
        std::fs::write(&small, "{\"comments\":\"x\"}").unwrap();
        assert!(super::read_snapshot_info(&small).contains("comments"));
        let big = dir.join("big.json");
        std::fs::write(
            &big,
            vec![b'x'; (super::MAX_SNAPSHOT_INFO_BYTES + 1) as usize],
        )
        .unwrap();
        assert_eq!(super::read_snapshot_info(&big), "");
        assert_eq!(super::read_snapshot_info(&dir), "");
        // A fifo must read as empty, never block detection.
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo.json");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert_eq!(super::read_snapshot_info(&fifo), "");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_listings_are_bounded_during_iteration() {
        let dir = std::env::temp_dir().join(format!("crabby-listbounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..20 {
            std::fs::create_dir_all(dir.join(format!("snap{i:02}"))).unwrap();
            std::fs::write(dir.join(format!("file{i:02}")), "SUBVOLUME=\"/\"\n").unwrap();
        }
        // Collected cap honoured; result still sorted, and the
        // truncation flag is set (more entries existed).
        let (capped, truncated) = super::list_subdirs_capped(&dir, 8192, 5).unwrap();
        assert_eq!(capped.len(), 5);
        assert!(truncated);
        let mut sorted = capped.clone();
        sorted.sort();
        assert_eq!(capped, sorted);
        // Scanned cap honoured: scanning 3 entries can collect
        // at most 3 subdirs however many exist.
        let (scanned, truncated) = super::list_subdirs_capped(&dir, 3, 4096).unwrap();
        assert!(scanned.len() <= 3);
        assert!(truncated);
        // Uncapped-shape call still lists every subdir, no
        // files, and reports no truncation.
        let (all, truncated) = super::list_subdirs(&dir).unwrap();
        assert_eq!(all.len(), 20);
        assert!(!truncated);
        // Snapper config names are capped too.
        let (names, truncated) = super::snapper_config_names(&dir);
        assert_eq!(names.len(), 20, "only regular files count as configs");
        assert!(!truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    fn perms(list: &[Permission]) -> BTreeSet<Permission> {
        list.iter().copied().collect()
    }

    #[test]
    fn timestamp_parsers_and_formatting() {
        let t = parse_timeshift_dir_name("2026-12-14_09-30-00").unwrap();
        assert_eq!(format_unix_utc(t), "2026-12-14 09:30 UTC");
        assert_eq!(parse_snapper_date("2026-12-14 09:30:00"), Some(t));
        assert_eq!(parse_timeshift_dir_name("not-a-snapshot"), None);
        assert_eq!(parse_timeshift_dir_name("2026-13-14_09-30-00"), None);
        assert_eq!(parse_snapper_date("2026-12-14"), None);
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_age(t + 3600, t), "1 h ago");
        assert_eq!(format_age(t + 2 * 86_400, t), "2 days ago");
        assert_eq!(format_bytes(2_415_919_104), "2.2 GiB");
        // Calendar validation: Feb 30, non-leap Feb 29, Apr 31.
        assert_eq!(parse_snapper_date("2026-02-30 09:30:00"), None);
        assert_eq!(parse_snapper_date("2025-02-29 09:30:00"), None);
        assert!(parse_snapper_date("2024-02-29 09:30:00").is_some());
        assert_eq!(parse_snapper_date("2026-04-31 09:30:00"), None);
        assert_eq!(parse_timeshift_dir_name("2026-02-30_09-30-00"), None);
        // Hostile years refuse, never overflow-panic.
        assert_eq!(unix_from_ymd_hms(i64::MAX, 1, 1, 0, 0, 0), None);
        assert_eq!(unix_from_ymd_hms(i64::MIN, 1, 1, 0, 0, 0), None);
        assert_eq!(unix_from_ymd_hms(10000, 1, 1, 0, 0, 0), None);
        // i64 extremes format without panic.
        let _ = format_unix_utc(i64::MAX);
        let _ = format_unix_utc(i64::MIN);
        assert_eq!(format_age(i64::MAX, i64::MIN).contains("days ago"), true);
        assert_eq!(format_age(i64::MIN, i64::MAX), "in the future");
        assert_eq!(format_age(t, t + 3600), "in the future");
    }

    #[test]
    fn verified_requires_metadata_and_sane_date() {
        let now = 1_800_000_000;
        let good = super::timeshift_point(
            "2026-12-14_09-30-00",
            "{\"comments\":\"x\",\"tags\":\"ondemand\"}",
            now,
        )
        .unwrap();
        assert!(good.verified);
        for info in ["", "garbage", "{}", "{\"unrelated\":\"y\"}"] {
            let pt = super::timeshift_point("2026-12-14_09-30-00", info, now).unwrap();
            assert!(!pt.verified, "{info}");
        }
        // Future-dated metadata point is not verified/fresh.
        let future =
            super::timeshift_point("2099-12-14_09-30-00", "{\"comments\":\"x\"}", now).unwrap();
        assert!(!future.verified);
        let xml = "<snapshot><type>pre</type><date>2026-12-14 09:30:00</date><description>u</description></snapshot>";
        assert!(super::snapper_point("3", xml, now).unwrap().verified);
        for bad in ["", "garbage", "<snapshot><type>pre</type></snapshot>"] {
            assert!(
                !super::snapper_point("3", bad, now).unwrap().verified,
                "{bad}"
            );
        }
        assert!(super::snapper_point("x", xml, now).is_none());
        assert!(super::timeshift_config_valid(
            "{\"backup_device_uuid\":\"12345678-1234-1234-1234-1234567890ab\"}"
        ));
        assert!(!super::timeshift_config_valid("garbage"));
        assert!(!super::timeshift_config_valid("{}"));
        assert!(!super::timeshift_config_valid(
            "{\"backup_device_uuid\":\"\"}"
        ));
    }

    #[test]
    fn future_points_not_fresh() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        for pt in &mut state.points {
            pt.created_unix = Some(now + 365 * 86_400);
        }
        state.backups = super::derive_backups(&state.providers, &state.points, now);
        assert!(state
            .backups
            .iter()
            .all(|b| b.state != BackupState::Healthy));
        let (score, reasons) = state.readiness(now);
        assert!(score < 100, "{score} {reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("future-dated")));
    }

    #[test]
    fn flat_format_extractors() {
        let info = r#"{"created" : "1765704600", "comments" : "Before \"big\" update", "tags" : "ondemand"}"#;
        assert_eq!(
            json_string_field(info, "comments").as_deref(),
            Some("Before \"big\" update")
        );
        assert_eq!(json_string_field(info, "tags").as_deref(), Some("ondemand"));
        assert_eq!(json_string_field(info, "missing"), None);
        assert_eq!(json_string_field("garbage", "tags"), None);
        let xml = "<snapshot><type>pre</type><date>2026-12-14 09:30:00</date><description>dnf update</description></snapshot>";
        assert_eq!(xml_field(xml, "type").as_deref(), Some("pre"));
        assert_eq!(xml_field(xml, "description").as_deref(), Some("dnf update"));
        assert_eq!(xml_field(xml, "nope"), None);
        let mounts = "proc /proc proc rw 0 0\n/dev/sda2 / btrfs rw,subvol=/@ 0 0\n";
        assert_eq!(root_fstype_from_mounts(mounts).as_deref(), Some("btrfs"));
        assert_eq!(root_fstype_from_mounts("proc /proc proc rw 0 0\n"), None);
        // A malformed/short line before the root line is skipped,
        // not fatal to the whole table.
        let mounts = "garbage\n\n/dev/sda2 / ext4 rw 0 0\n";
        assert_eq!(root_fstype_from_mounts(mounts).as_deref(), Some("ext4"));
    }

    #[test]
    fn kernel_text_read_is_bounded_and_lossy() {
        let dir = std::env::temp_dir().join(format!("crabby-kerneltext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Non-UTF8 mountpoint elsewhere in the table: read_to_string
        // would fail whole and root would report unreadable.
        let mounts = dir.join("mounts");
        let mut bytes = b"/dev/sdb1 /mnt/\xff\xfe ext4 rw 0 0\n".to_vec();
        bytes.extend_from_slice(b"/dev/sda2 / btrfs rw,subvol=/@ 0 0\n");
        std::fs::write(&mounts, &bytes).unwrap();
        assert!(std::fs::read_to_string(&mounts).is_err());
        let text = super::read_kernel_text(&mounts, 4 * 1024 * 1024).unwrap();
        assert_eq!(root_fstype_from_mounts(&text).as_deref(), Some("btrfs"));
        // Oversize errors, never a truncated prefix that could
        // hide the root line; exactly-at-cap still reads.
        let big = dir.join("big");
        std::fs::write(&big, vec![b'x'; 8192]).unwrap();
        assert!(super::read_kernel_text(&big, 1024).is_err());
        let exact = dir.join("exact");
        std::fs::write(&exact, vec![b'x'; 1024]).unwrap();
        assert_eq!(super::read_kernel_text(&exact, 1024).unwrap().len(), 1024);
        assert!(super::read_kernel_text(&dir.join("missing"), 1024).is_err());
        assert!(super::read_kernel_text(&exact, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalogues_are_disabled_and_platform_specific() {
        for platform in [
            PlatformKind::Linux,
            PlatformKind::Windows,
            PlatformKind::MacOs,
        ] {
            let resets = reset_options(platform);
            assert!(!resets.is_empty());
            assert!(
                resets.iter().all(|r| !r.enabled),
                "reset must stay disabled"
            );
            assert!(resets.iter().all(|r| !r.gate_reason.is_empty()));
            let boots = boot_options(platform);
            assert!(!boots.is_empty());
            assert!(boots
                .iter()
                .all(|b| b.availability != Availability::DisabledDangerous));
        }
        assert!(reset_options(PlatformKind::Windows)
            .iter()
            .any(|r| r.danger == DangerLevel::Critical && !r.keeps_files));
    }

    #[test]
    fn stub_providers_claim_nothing() {
        for platform in [PlatformKind::Windows, PlatformKind::MacOs] {
            let providers = stub_providers(platform);
            assert_eq!(providers.len(), 1);
            assert_eq!(providers[0].status, ProviderStatus::Stub);
            assert!(!providers[0].status.is_usable());
        }
        assert!(stub_providers(PlatformKind::Linux).is_empty());
    }

    #[test]
    fn readiness_scores_only_verifiable_facts() {
        let now = 1_800_000_000;
        let empty = RecoveryState {
            platform: PlatformKind::Linux,
            providers: stub_providers(PlatformKind::Windows),
            points: Vec::new(),
            backups: Vec::new(),
            boot_options: Vec::new(),
            reset_options: Vec::new(),
            scanned_unix: now,
            sample_data: false,
            notes: Vec::new(),
        };
        let (score, reasons) = empty.readiness(now);
        assert_eq!(score, 0);
        assert_eq!(RecoveryState::readiness_label(score), "Not protected");
        assert!(reasons.len() >= 3);

        // Sample data scores nothing at all: fabricated
        // providers/points must never read as coverage.
        let demo = sample_state(now);
        let (score, _) = demo.readiness(now);
        assert_eq!(score, 0);
        assert_eq!(demo.points.len(), 5);
        assert!(demo.sample_data);
        assert!(demo.points.iter().all(|p| !p.verified));
    }

    #[test]
    fn create_plan_gates() {
        let now = now_unix();
        let mut state = sample_state(now);
        let plan = plan_create_point(
            &state,
            "timeshift",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
        );
        assert!(!plan.gates_passed());
        assert!(!plan.executable);

        state.sample_data = false;
        // Inner form with a current scan time and a trusted-exe
        // stub: the public form revalidates /usr/bin/timeshift
        // against the live filesystem and wall clock, which a
        // fabricated sample state cannot satisfy.
        let plan = super::plan_create_point_inner(
            &state,
            "timeshift",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
            now,
            &|_, _| true,
            true,
            &|_, _| true,
        );
        assert!(plan.gates_passed(), "{:?}", plan.checks);
        assert!(!plan.executable);
        assert!(
            plan.command_preview.contains("/usr/bin/timeshift")
                && plan.command_preview.contains("--create"),
            "{}",
            plan.command_preview
        );
        assert!(plan.blocked_reason.contains("execution is disabled"));

        assert!(
            !plan_create_point(&state, "timeshift", "  ", true, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "snapper", "x", true, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "timeshift", "x", false, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "timeshift", "x", true, Some("create please"))
                .gates_passed()
        );
        // Omitting the phrase must fail the gate, not skip it.
        assert!(!plan_create_point(&state, "timeshift", "x", true, None).gates_passed());
        assert!(validate_label(&"x".repeat(81)).is_err());
        // Hostile labels: shell metacharacters refused, and the
        // preview stays inert even when a plan is built anyway.
        for hostile in [
            "x\"; rm -rf /; echo \"",
            "$(reboot)",
            "`reboot`",
            "a'b",
            "x && reboot",
            "-rf",
            "a|b",
        ] {
            assert!(validate_label(hostile).is_err(), "{hostile}");
            let plan = plan_create_point(&state, "timeshift", hostile, true, Some(CREATE_PHRASE));
            assert!(!plan.gates_passed(), "{hostile}");
            // Preview is withheld while gates fail, so the
            // hostile label never reaches a runnable command.
            assert!(
                plan.command_preview.contains("withheld"),
                "{}",
                plan.command_preview
            );
            let plan = plan_create_point(
                &state,
                "windows-restore",
                hostile,
                true,
                Some(CREATE_PHRASE),
            );
            assert!(
                plan.command_preview.contains("withheld"),
                "{}",
                plan.command_preview
            );
        }
        assert_eq!(shell_quote_posix("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote_powershell("a'b"), "'a''b'");
        assert!(validate_label("Before kernel 6.12 update").is_ok());
    }

    #[test]
    fn destructive_gates_always_deny() {
        let state = sample_state(now_unix());
        let point_id = state.points[0].id.clone();
        assert!(gate_restore(&state, &point_id)
            .unwrap_err()
            .contains("disabled"));
        assert!(gate_restore(&state, "timeshift:nope").is_err());
        for r in &state.reset_options {
            assert!(gate_reset(&state, &r.id).is_err());
        }
        assert!(gate_reset(&state, "nope").is_err());
    }

    #[test]
    fn duplicate_ids_are_ambiguous_not_first_wins() {
        let mut state = sample_state(now_unix());
        let point_id = state.points[0].id.clone();
        state.points.push(state.points[0].clone());
        assert!(gate_restore(&state, &point_id)
            .unwrap_err()
            .contains("Ambiguous"));
        let reset_id = state.reset_options[0].id.clone();
        state.reset_options.push(state.reset_options[0].clone());
        assert!(gate_reset(&state, &reset_id)
            .unwrap_err()
            .contains("Ambiguous"));
        state.providers.push(state.providers[0].clone());
        let provider_id = state.providers[0].id().to_string();
        let plan = plan_create_point(&state, &provider_id, "x", true, Some(CREATE_PHRASE));
        assert!(!plan.gates_passed(), "{plan:?}");
        assert!(plan
            .checks
            .iter()
            .any(|c| c.detail.contains("Ambiguous provider")));
    }

    #[test]
    fn recovery_drive_model_validation() {
        let good = DriveCandidate {
            label: "USB 32GB".into(),
            size_bytes: 32 * 1024 * 1024 * 1024,
            removable: true,
            is_system_disk: false,
            filesystem: "exFAT".into(),
        };
        let plan = plan_recovery_drive(&good);
        // Honest unsupported: even a perfect candidate is not
        // "ready" — no image/writer exists in this build.
        assert!(!plan.ready);
        assert!(!plan.writable);
        assert_eq!(plan.blockers.len(), 1);
        assert!(
            plan.blockers[0].contains("unsupported"),
            "{:?}",
            plan.blockers
        );
        assert!(plan.target_filesystem.contains("Not determined"));

        let bad = DriveCandidate {
            label: String::new(),
            size_bytes: 1024,
            removable: false,
            is_system_disk: true,
            filesystem: String::new(),
        };
        let plan = plan_recovery_drive(&bad);
        assert!(!plan.ready);
        // system disk, not removable, too small, no label,
        // unknown filesystem, unsupported.
        assert_eq!(plan.blockers.len(), 6);
    }

    #[test]
    fn agent_api_permissions_audit_and_denials() {
        let mut state = sample_state(now_unix());
        state.sample_data = false;
        let mut audit = AuditLog::new();
        let read = perms(&[Permission::Read]);
        let read_plan = perms(&[Permission::Read, Permission::Plan]);
        let none = perms(&[]);

        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &none,
            &AgentRequest::new("recovery.list"),
            &mut audit,
        );
        assert!(!r.ok && r.code == "permission_denied");

        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read,
            &AgentRequest::new("recovery.list"),
            &mut audit,
        );
        assert!(r.ok);
        assert!(r.data.to_string().contains("provider:timeshift"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = state.points[0].id.clone();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(r.ok && r.data.to_string().contains("Before kernel"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = "reset:clean-install".into();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(r.ok && r.data.to_string().contains("\"enabled\":false"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = "provider:nope".into();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(!r.ok && r.code == "not_found");

        let mut plan = AgentRequest::new("recovery.plan_create");
        plan.target = "provider:timeshift".into();
        plan.label = "Agent point".into();
        plan.admin_acknowledged = true;
        plan.typed_phrase = Some(CREATE_PHRASE.into());
        let r = agent_dispatch(&state, Actor::Agent, &read, &plan, &mut audit);
        assert!(!r.ok && r.code == "permission_denied");
        let r = agent_dispatch(&state, Actor::Agent, &read_plan, &plan, &mut audit);
        // Fabricated sample state cannot pass exe revalidation /
        // scan-age gates against the live machine.
        assert!(!r.ok && r.code == "gate_failed", "{}", r.code);
        assert!(r.data.to_string().contains("\"executable\":false"));

        for action in [
            "recovery.execute_create",
            "recovery.restore",
            "recovery.reset",
            "recovery.write_drive",
        ] {
            let mut req = AgentRequest::new(action);
            req.target = state.points[0].id.clone();
            if action == "recovery.reset" {
                req.target = "reset:clean-install".into();
            }
            let r = agent_dispatch(&state, Actor::Agent, &read_plan, &req, &mut audit);
            assert!(!r.ok && r.code == "disabled", "{action}: {}", r.message);
        }

        // Unknown actions need Plan before anything is
        // enumerated: Read alone gets a generic denial.
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read,
            &AgentRequest::new("recovery.explode"),
            &mut audit,
        );
        assert!(!r.ok && r.code == "permission_denied");
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read_plan,
            &AgentRequest::new("recovery.explode"),
            &mut audit,
        );
        assert!(!r.ok && r.code == "unknown_action");

        assert_eq!(audit.entries().len(), 13);
        assert_eq!(audit.entries()[0].seq, 1);
        assert!(audit.verify().is_ok());
        let mut tampered = audit.clone();
        tampered.entries[0].detail = "edited".into();
        assert!(tampered.verify().is_err());
        // Agent plan_create without the typed phrase fails its gates
        // (still planned_not_executed territory: never executable).
        let mut no_phrase = AgentRequest::new("recovery.plan_create");
        no_phrase.target = "provider:timeshift".into();
        no_phrase.label = "Agent point".into();
        no_phrase.admin_acknowledged = true;
        let r = agent_dispatch(&state, Actor::Agent, &read_plan, &no_phrase, &mut audit);
        assert!(!r.ok && r.code == "gate_failed");
        let jsonl = audit.to_json_lines();
        assert_eq!(jsonl.lines().count(), 14);
        assert!(jsonl.contains("\"outcome\":\"disabled\""));
    }

    #[test]
    fn json_escaping() {
        let j = Json::obj(vec![("k\"y", Json::str("a\"b\\c\nd\u{1}"))]);
        assert_eq!(j.to_string(), "{\"k\\\"y\":\"a\\\"b\\\\c\\nd\\u0001\"}");
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(
            [
                "--theme",
                "dark",
                "--section=reset",
                "--demo",
                "--dialog",
                "create",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert_eq!(a.section, Some(Section::Reset));
        assert!(a.demo);
        assert_eq!(a.dialog.as_deref(), Some("create"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--dialog", "explode"].into_iter().map(String::from)).is_err());
        // Strict: repeats, conflicting modes, flag-shaped/empty
        // values, and orphaned --cmdline-file are usage errors,
        // not silent last-wins/prioritization.
        for bad in [
            vec!["--theme", "light", "--theme", "dark"],
            vec!["--theme=light", "--theme", "dark"],
            vec!["--demo", "--demo"],
            vec!["--boot-status", "--boot-status-json"],
            vec!["--boot-status", "--json"],
            vec!["--once", "--render", "x.png"],
            vec!["--once", "--json"],
            vec!["--export-csv", "--once"],
            vec!["--help", "--once"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--cmdline-file="],
            vec!["--cmdline-file", "/tmp/cmdline"],
            vec!["--once", "--dialog", "create"],
            vec!["--locale"],
            vec!["--help", "--theme", "dark"],
            vec!["--help", "--demo"],
            vec!["--boot-status", "--theme", "dark"],
            vec!["--boot-status", "--demo"],
            vec!["--boot-status-json", "--section", "points"],
            vec!["--boot-status", "--locale", "fr"],
        ] {
            assert!(
                parse_args(bad.iter().copied().map(String::from)).is_err(),
                "{bad:?} must be refused"
            );
        }
        // Valid combinations still parse.
        let a = parse_args(
            ["--boot-status-json", "--cmdline-file=/tmp/cmdline"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(a.boot_status && a.boot_status_json);
        let a = parse_args(
            ["--locale=fr", "--render", "x.png"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.locale, Some(Locale::Fr));
        assert!(a.render.is_some());
        assert!(parse_args(["--locale=fr", "--once"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn png_encoder_structure_and_compression() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let mut px = vec![0xff16_2c47u32; 400 * 300];
        for (i, p) in px.iter_mut().enumerate() {
            if i % 400 < 8 || (i / 400) % 30 == 0 {
                *p = 0xfff0_6423;
            }
        }
        let big = encode_png_argb(&px, 400, 300);
        assert!(big.len() < 20_000, "flat png was {} bytes", big.len());
        let decoded = render::decode_image(&big).expect("decode own png");
        assert_eq!((decoded.width, decoded.height), (400, 300));
        assert_eq!(decoded.pixels, px);
    }

    #[test]
    fn shared_bit_writer_code_matches_former_local_loop_for_used_widths() {
        // Pin the n=0 divergence: the former local manual loop was a
        // no-op at n=0, the shared reverse_bits shift is not. Every
        // deflate_fixed call site passes a constant n in {5, 7, 8, 9},
        // never 0; for those widths both formulations agree exactly.
        for (code, n) in [
            (0u32, 5u32),
            (31, 5),
            (0, 7),
            (0x7f, 7),
            (0x30, 8),
            (0xff, 8),
            (0x190, 9),
            (0x1ff, 9),
        ] {
            let mut rev = 0u32;
            for i in 0..n {
                if code & (1 << (n - 1 - i)) != 0 {
                    rev |= 1 << i;
                }
            }
            let mut w = BitWriter::new();
            w.code(code, n);
            let expected = if n <= 8 {
                vec![rev as u8]
            } else {
                vec![rev as u8, (rev >> 8) as u8]
            };
            assert_eq!(w.finish(), expected, "code={code:#x} n={n}");
        }
    }

    #[test]
    fn health_export_retention_agent_verbs() {
        let state = sample_state(now_unix());
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let mut audit = AuditLog::new();
        let health = agent_dispatch(
            &state,
            Actor::Agent,
            &perms,
            &AgentRequest::new("recovery.health"),
            &mut audit,
        );
        assert!(health.ok);
        assert!(health.data.to_string().contains("recommendations"));
        assert!(!recommendations(&state, 1_800_000_000).is_empty());
        let csv = export_inventory_csv(&state);
        assert!(csv.starts_with("kind,id,provider"));
        assert!(csv.contains("sample_data"));
        // Formula-injection guard + CR quoting on scan-derived text.
        assert_eq!(csv_field("=2+5"), "'=2+5");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("a\rb"), "a\\rb");
        assert_eq!(csv_field("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(csv_field("plain"), "plain");
        let mut req = AgentRequest::new("recovery.plan_retention");
        req.label = "2".into();
        // Sample data: retention planning is refused outright.
        let plan = agent_dispatch(&state, Actor::Agent, &perms, &req, &mut audit);
        assert_eq!(plan.code, "sample_data");
        let mut live = state.clone();
        live.sample_data = false;
        let plan = agent_dispatch(&live, Actor::Agent, &perms, &req, &mut audit);
        assert_eq!(plan.code, "planned_not_executed");
        assert!(plan.data.to_string().contains("\"executable\":false"));
        let denied = agent_dispatch(
            &state,
            Actor::Agent,
            &BTreeSet::new(),
            &AgentRequest::new("recovery.health"),
            &mut audit,
        );
        assert_eq!(denied.code, "permission_denied");
        // --locale only applies to GUI/--render; with --export-csv
        // it is refused rather than silently ignored.
        assert!(parse_args(
            ["--locale", "fr", "--export-csv"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
        let args = parse_args(
            ["--locale", "fr", "--render", "x.png"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(args.locale, Some(Locale::Fr));
    }

    #[test]
    fn live_scan_is_honest_on_this_machine() {
        let state = scan_system();
        for point in &state.points {
            let provider = state
                .provider(&point.provider_id)
                .expect("point provider exists");
            assert!(
                provider.status.is_usable(),
                "point claimed for unusable provider"
            );
            // Points may be listed unverified (metadata absent);
            // what must never happen is claiming a point for an
            // unusable provider (asserted above).
        }
        assert!(state.reset_options.iter().all(|r| !r.enabled));
        assert!(!state.sample_data);
        assert_eq!(state.backups.len(), state.providers.len());
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn strict_json_and_xml_metadata() {
        // Malformed / nested / duplicate / trailing-garbage JSON
        // must not extract (and therefore not verify) a field.
        for bad in [
            "{\"comments\":\"x\" GARBAGE}",
            "{\"x\":{\"comments\":\"hi\"}}",
            "{\"comments\":\"a\",\"comments\":\"b\"}",
            "{\"comments\":\"x\",}",
            "{\"comments\":\"\\x\"}",
            "{\"comments\":\"a\u{1b}b\"}",
            "{\"comments\":123}",
            "garbage {\"comments\":\"x\"}",
        ] {
            assert_eq!(json_string_field(bad, "comments"), None, "{bad}");
        }
        assert_eq!(
            json_string_field("{\"comments\":\"a\\u0041\\n\"}", "comments").as_deref(),
            Some("aA\n")
        );
        assert!(!timeshift_config_valid("{\"backup_device_uuid\":\"x\",}"));
        assert!(!timeshift_config_valid(
            "{\"x\":{\"backup_device_uuid\":\"u\"}}"
        ));
        assert!(timeshift_config_valid(
            "{\"backup_device_uuid\":\"12345678-1234-1234-1234-1234567890ab\",\"n\":[1,true,null]}"
        ));
        // XML: comment-hidden, duplicate and nested fields refuse;
        // entities decode.
        assert_eq!(xml_field("<!-- <type>single</type> -->", "type"), None);
        assert_eq!(
            xml_field("<type>single</type><type>pre</type>", "type"),
            None
        );
        assert_eq!(xml_field("<type><b>single</b></type>", "type"), None);
        assert_eq!(
            xml_field("<description>a &amp; b</description>", "description").as_deref(),
            Some("a & b")
        );
        assert_eq!(
            xml_field("<description>a &bogus; b</description>", "description"),
            None
        );
        // A field spelled inside another element's attribute value
        // is not an element, and fields nested inside a wrapper
        // are not snapper's direct <snapshot> children: neither
        // may verify a restore point.
        assert_eq!(
            xml_field("<x note=\"<type>single</type>\"></x>", "type"),
            None
        );
        let now = 1_800_000_000;
        for bad in [
            "<snapshot><x note=\"<date>2026-12-14 09:30:00</date>\">\
             </x><type>single</type></snapshot>",
            "<snapshot><description><date>2026-12-14 09:30:00</date>\
             <type>single</type></description></snapshot>",
        ] {
            assert!(
                !super::snapper_point("3", bad, now).unwrap().verified,
                "{bad}"
            );
        }
    }

    #[test]
    fn date_fields_do_not_wrap() {
        assert_eq!(
            parse_timeshift_dir_name("2026-4294967297-15_10-00-00"),
            None
        );
        assert_eq!(
            parse_timeshift_dir_name("2026-01-15_4294967306-00-00"),
            None
        );
        assert_eq!(parse_timeshift_dir_name("2026-1-15_10-00-00"), None);
        assert_eq!(parse_snapper_date("2026-4294967297-15 10:00:00"), None);
        assert!(parse_timeshift_dir_name("2026-01-15_10-00-00").is_some());
    }

    #[test]
    fn unverified_points_do_not_score_or_healthy() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        state.backups = derive_backups(&state.providers, &state.points, now);
        assert!(state
            .backups
            .iter()
            .all(|b| b.state != BackupState::Healthy));
        let (score, reasons) = state.readiness(now);
        assert!(score < 85, "{score} {reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("unverified")));
        // Verified fresh point + healthy backup reaches 100.
        for p in &mut state.points {
            p.verified = true;
        }
        state.backups = derive_backups(&state.providers, &state.points, now);
        assert_eq!(state.readiness(now).0, 100);
    }

    #[test]
    fn csv_and_sanitize_hostile() {
        assert!(sanitize_text("a\u{202e}b\u{2028}c").contains("\\u{202e}"));
        assert!(escape_json("a\u{85}b").contains("\\u0085"));
        let mut state = sample_state(now_unix());
        state.backups[0].provider_id = "x,\"=cmd\n".into();
        state.points[0].label = " =2+2".into();
        let csv = export_inventory_csv(&state);
        assert!(csv.contains("' =2+2"), "{csv}");
        assert!(csv.contains("\"backup:x,\"\"=cmd"), "{csv}");
    }

    #[test]
    fn png_and_format_extremes() {
        assert!(encode_png_argb(&[], 0, 0).is_empty());
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0, 0], 1, 1).is_empty());
        assert!(!encode_png_argb(&[0xff000000], 1, 1).is_empty());
        let _ = format_unix_utc(i64::MIN);
        let _ = format_unix_utc(i64::MAX);
        let _ = sample_state(i64::MIN);
    }

    #[test]
    fn audit_fields_capped_and_json_deep() {
        let mut audit = AuditLog::new();
        audit.record(Actor::Agent, &"a".repeat(5000), "t", "ok", "d");
        assert!(audit.entries()[0].action.len() < 600);
        assert!(audit.verify().is_ok());
        let mut v = Json::Num(1);
        for _ in 0..500 {
            v = Json::Arr(vec![v]);
        }
        assert!(v.to_string().starts_with("[[["));
        // Avoid recursive drop of the deep value in the test.
        std::mem::forget(v);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_snapper_num_must_agree_with_directory() {
        let now = 1_800_000_000;
        let mk = |num_field: &str| {
            format!(
                "<snapshot>{num_field}<type>single</type><date>2026-12-14 09:30:00</date></snapshot>"
            )
        };
        // Matching or absent <num> keeps existing behaviour.
        assert!(
            snapper_point("3", &mk("<num>3</num>"), now)
                .unwrap()
                .verified
        );
        assert!(snapper_point("3", &mk(""), now).unwrap().verified);
        // Metadata copied from another snapshot, a duplicate or
        // non-canonical/empty num: identity unproven.
        for bad in [
            "<num>4</num>",
            "<num>3</num><num>3</num>",
            "<num>03</num>",
            "<num></num>",
            "<num/>",
            "<num>three</num>",
        ] {
            assert!(
                !snapper_point("3", &mk(bad), now).unwrap().verified,
                "{bad}"
            );
        }
    }

    #[test]
    fn proof49_timeshift_created_present_non_string_unverified() {
        let now = 1_800_000_000;
        let name = "2026-12-14_09-30-00";
        let epoch = parse_timeshift_dir_name(name).unwrap();
        // Agreeing string forms verify.
        for good in [
            format!("{{\"comments\":\"x\",\"created\":\"2026-12-14 09-30-00\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"{epoch}\"}}"),
        ] {
            assert!(
                timeshift_point(name, &good, now).unwrap().verified,
                "{good}"
            );
        }
        // A present-but-non-string created is not "absent": it
        // cannot agree with the directory date, so a comments
        // field alone must not verify the point. A leading-zero
        // epoch is non-canonical evidence too.
        for bad in [
            "{\"comments\":\"x\",\"created\":123}".to_string(),
            "{\"comments\":\"x\",\"created\":null}".to_string(),
            "{\"comments\":\"x\",\"created\":{}}".to_string(),
            "{\"comments\":\"x\",\"created\":[]}".to_string(),
            "{\"comments\":\"x\",\"created\":true}".to_string(),
            format!("{{\"comments\":\"x\",\"created\":\"0{epoch}\"}}"),
        ] {
            assert!(!timeshift_point(name, &bad, now).unwrap().verified, "{bad}");
        }
    }

    #[test]
    fn proof49_label_and_drive_format_chars_refused() {
        for bad in [
            "a\u{ad}b",
            "a\u{34f}b",
            "a\u{61c}b",
            "a\u{180e}b",
            "a\u{2060}b",
            "a\u{206a}b",
        ] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
            let plan = plan_recovery_drive(&DriveCandidate {
                label: bad.to_string(),
                size_bytes: RECOVERY_DRIVE_MIN_BYTES,
                removable: true,
                is_system_disk: false,
                filesystem: "FAT32".into(),
            });
            assert!(!plan.ready, "{bad:?}");
        }
        // Bidi override in a drive label is not a plain identity.
        let plan = plan_recovery_drive(&DriveCandidate {
            label: "USB\u{202e}gpj".into(),
            size_bytes: RECOVERY_DRIVE_MIN_BYTES,
            removable: true,
            is_system_disk: false,
            filesystem: "FAT32".into(),
        });
        assert!(!plan.ready);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_xml_format_chars_refused() {
        for bad in [
            "<snapshot><description>a\u{202e}b</description></snapshot>",
            "<snapshot><description>a&#x202e;b</description></snapshot>",
            "<snapshot><description>a\u{34f}b</description></snapshot>",
            "<snapshot><description>a&#xe0020;b</description></snapshot>",
        ] {
            assert_eq!(xml_field(bad, "description"), None, "{bad:?}");
        }
        assert_eq!(
            xml_field(
                "<snapshot><description>ok</description></snapshot>",
                "description"
            ),
            Some("ok".to_string())
        );
    }
    #[test]
    fn proof81_timeshift_config_shape() {
        for bad in [
            r#"{"backup_device_uuid":"x"}"#,
            r#"{"backup_device_uuid":"not-a-uuid-at-all"}"#,
            r#"{"backup_device_path":"relative/path"}"#,
            r#"{"backup_device_path":"/dev/../etc/passwd"}"#,
            "{\"backup_device_path\":\"/dev/sda1\\u202e\"}",
        ] {
            assert!(!timeshift_config_valid(bad), "{bad}");
        }
        for good in [
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab"}"#,
            r#"{"backup_device_uuid":"ABCD-1234"}"#,
            r#"{"backup_device_path":"/dev/sda1"}"#,
        ] {
            assert!(timeshift_config_valid(good), "{good}");
        }
    }
    #[test]
    fn proof81_snapper_config_names_sanitised() {
        let dir = std::env::temp_dir().join(format!("crabby-proof81-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root"), b"SUBVOLUME=\"/\"\n").unwrap();
        std::fs::write(dir.join("evil\u{202e}name"), b"x").unwrap();
        std::fs::write(dir.join("bad\nname"), b"x").unwrap();
        let (names, _) = snapper_config_names(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(names, vec!["root".to_string()], "{names:?}");
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_timeshift_config_padded_device_not_valid() {
        // Timeshift records the device uuid/path unpadded;
        // trim-repairing a padded JSON string into a valid
        // backup-device choice is false-ready evidence.
        for bad in [
            r#"{"backup_device_uuid":" 12345678-1234-1234-1234-1234567890ab"}"#,
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab "}"#,
            r#"{"backup_device_path":" /dev/sda1"}"#,
            r#"{"backup_device_path":"/dev/sda1 "}"#,
            r#"{"backup_device_path":"/dev/ sda1"}"#,
        ] {
            assert!(!timeshift_config_valid(bad), "{bad}");
        }
        assert!(timeshift_config_valid(
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab"}"#
        ));
        assert!(timeshift_config_valid(
            r#"{"backup_device_path":"/dev/sda1"}"#
        ));
    }

    #[test]
    fn proof158_timeshift_created_padded_not_verified() {
        // A present `created` must agree exactly with the
        // directory date; padded spellings are not the
        // metadata timeshift writes and verify nothing.
        let now = 1_800_000_000;
        let name = "2026-12-14_09-30-00";
        let epoch = parse_timeshift_dir_name(name).unwrap();
        for bad in [
            format!("{{\"comments\":\"x\",\"created\":\" 2026-12-14 09-30-00\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"2026-12-14 09-30-00 \"}}"),
            format!("{{\"comments\":\"x\",\"created\":\" {epoch}\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"{epoch} \"}}"),
        ] {
            assert!(!timeshift_point(name, &bad, now).unwrap().verified, "{bad}");
        }
        let good = format!("{{\"comments\":\"x\",\"created\":\"{epoch}\"}}");
        assert!(timeshift_point(name, &good, now).unwrap().verified);
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_snapper_xml_field_padding_not_trim_repaired() {
        // Snapper writes field text unpadded. Trimming a padded
        // <type>/<num>/<date> into the identity it names verifies
        // a point on metadata snapper never wrote, whether the
        // padding is ASCII, NBSP/Unicode space, an entity, or a
        // format char that is also whitespace (U+2028).
        let now = 1_800_000_000;
        let good = "<snapshot><type>single</type><num>3</num>\
                    <date>2026-12-14 09:30:00</date></snapshot>";
        assert!(snapper_point("3", good, now).unwrap().verified);
        for bad in [
            "<snapshot><type> single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single </type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>\u{a0}single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>&#32;single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>&#xa0;single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>\u{2028}single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num> 3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3 </num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3</num><date> 2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3</num><date>2026-12-14 09:30:00\n</date></snapshot>",
        ] {
            assert!(!snapper_point("3", bad, now).unwrap().verified, "{bad:?}");
        }
        assert_eq!(xml_field("<type> single</type>", "type"), None);
        assert_eq!(
            xml_field("<type>single</type>", "type").as_deref(),
            Some("single")
        );
        // Internal spaces in a description are writer text, kept.
        assert_eq!(
            xml_field("<description>dnf update</description>", "description").as_deref(),
            Some("dnf update")
        );
    }

    #[test]
    fn proof161_snapper_date_and_document_exact_grammar() {
        // parse_snapper_date is the exact writer spelling; outer
        // padding (ASCII or Unicode) is not repaired, and the
        // date/time separator is one ASCII space.
        assert!(parse_snapper_date("2026-12-14 09:30:00").is_some());
        for bad in [
            " 2026-12-14 09:30:00",
            "2026-12-14 09:30:00 ",
            "\u{a0}2026-12-14 09:30:00",
            "2026-12-14  09:30:00",
            "2026-12-14\t09:30:00",
            "2026-12-14\u{a0}09:30:00",
        ] {
            assert_eq!(parse_snapper_date(bad), None, "{bad:?}");
        }
        // Document level: XML whitespace around the root and a
        // real XML declaration are writer shape; NBSP padding and
        // a declaration lookalike (`<?xmlfoo?>`, no version, a
        // foreign encoding) are not.
        let now = 1_800_000_000;
        let body = "<snapshot><type>single</type><num>3</num>\
                    <date>2026-12-14 09:30:00</date></snapshot>";
        for good in [
            body.to_string(),
            format!("{body}\n"),
            format!("<?xml version=\"1.0\"?>\n{body}\n"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{body}"),
        ] {
            assert!(snapper_point("3", &good, now).unwrap().verified, "{good:?}");
        }
        for bad in [
            format!("\u{a0}{body}"),
            format!("{body}\u{a0}"),
            format!("\u{feff}{body}"),
            format!("<?xmlfoo?>{body}"),
            format!("<?xml?>{body}"),
            format!("<?xml evil?>{body}"),
            format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{body}"),
            format!("<?xml version=\"2.0\"?>{body}"),
        ] {
            assert!(!snapper_point("3", &bad, now).unwrap().verified, "{bad:?}");
        }
    }

    #[test]
    fn proof161_recovery_format_char_parity() {
        // The canonical identity-format set (firewall/agent
        // parity): Mongolian vowel separators, Egyptian format
        // controls, noncharacters and specials must not spoof a
        // snapper description or a restore-point label here
        // while being refused everywhere else.
        for c in [
            '\u{180b}',
            '\u{180d}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
        ] {
            let xml = format!("<description>a{c}b</description>");
            assert_eq!(xml_field(&xml, "description"), None, "{c:?}");
            assert!(validate_label(&format!("a{c}b")).is_err(), "{c:?}");
        }
        assert!(validate_label("before update").is_ok());
    }
}

#[cfg(test)]
mod recovery2_tests {
    use super::*;

    #[test]
    fn preview_withheld_and_snapper_config_bound() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        // Failed phrase: no runnable preview.
        let plan = plan_create_point(&state, "timeshift", "x", true, Some("nope"));
        assert!(plan.command_preview.contains("withheld"));
        // Snapper with only a home config: preview binds home,
        // never hardcoded root.
        state.providers[1].status = ProviderStatus::Available;
        state.providers[1].executable = Some("/usr/bin/snapper".into());
        state.providers[1].configs = vec!["home".into()];
        let plan = plan_create_point_inner(
            &state,
            "snapper",
            "x",
            true,
            Some(CREATE_PHRASE),
            now,
            &|_, _| true,
            true,
            &|_, _| true,
        );
        assert!(plan.gates_passed(), "{:?}", plan.checks);
        assert!(
            plan.command_preview.contains("-c 'home'"),
            "{}",
            plan.command_preview
        );
        // Ambiguous configs refuse.
        state.providers[1].configs = vec!["home".into(), "data".into()];
        let plan = plan_create_point(&state, "snapper", "x", true, Some(CREATE_PHRASE));
        assert!(!plan.gates_passed());
        assert!(plan.command_preview.contains("withheld"));
    }

    #[test]
    fn audit_log_bounded_and_json_key_cap() {
        let mut log = AuditLog::new();
        for _ in 0..(MAX_AUDIT_ENTRIES + 5) {
            log.record(Actor::Agent, "a", "t", "ok", "d");
        }
        assert_eq!(log.entries().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(log.dropped(), 5);
        assert!(log.verify().is_ok());
        // >512 keys refused whole, not quadratic-scanned.
        let mut doc = String::from("{");
        for i in 0..600 {
            if i > 0 {
                doc.push(',');
            }
            doc.push_str(&format!("\"k{i}\":0"));
        }
        doc.push('}');
        assert_eq!(json_string_field(&doc, "k0"), None);
    }

    #[test]
    fn payload_required_for_verified() {
        let dir = std::env::temp_dir().join(format!("crabby-rec2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("info.json"), "{}").unwrap();
        assert!(!has_snapshot_payload(&dir, "localhost"));
        // An empty localhost/ is still a planted shell.
        std::fs::create_dir_all(dir.join("localhost")).unwrap();
        assert!(!has_snapshot_payload(&dir, "localhost"));
        std::fs::create_dir_all(dir.join("localhost/etc")).unwrap();
        assert!(has_snapshot_payload(&dir, "localhost"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod recovery3_tests {
    use super::*;

    fn perms(list: &[Permission]) -> BTreeSet<Permission> {
        list.iter().copied().collect()
    }

    #[test]
    fn payload_must_be_exact_named_nonempty_nonsymlink() {
        let dir = std::env::temp_dir().join(format!("crabby-rec3-payload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("info.json"), "{}").unwrap();
        // Any other file beside the metadata proves nothing.
        std::fs::write(dir.join("payload.txt"), "x").unwrap();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        assert!(!has_snapshot_payload(&dir, "localhost"));
        assert!(!has_snapshot_payload(&dir, "snapshot"));
        // Exact name but empty: still a shell.
        std::fs::create_dir_all(dir.join("localhost")).unwrap();
        assert!(!has_snapshot_payload(&dir, "localhost"));
        // Only a symlink inside: not a real payload entry.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", dir.join("localhost/link")).unwrap();
        assert!(!has_snapshot_payload(&dir, "localhost"));
        // A real entry inside the exact payload dir counts.
        std::fs::write(dir.join("localhost/hostname"), "x").unwrap();
        assert!(has_snapshot_payload(&dir, "localhost"));
        // Snapper's exact name, same rules.
        std::fs::create_dir_all(dir.join("snapshot/etc")).unwrap();
        assert!(has_snapshot_payload(&dir, "snapshot"));
        // A symlinked payload dir is never followed.
        #[cfg(unix)]
        {
            let dir2 =
                std::env::temp_dir().join(format!("crabby-rec3-payload2-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir2);
            std::fs::create_dir_all(&dir2).unwrap();
            std::os::unix::fs::symlink(&dir, dir2.join("localhost")).unwrap();
            assert!(!has_snapshot_payload(&dir2, "localhost"));
            let _ = std::fs::remove_dir_all(&dir2);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_create_revalidates_exe_platform_scan_age_and_label() {
        // Live-filesystem revalidation refuses shape-only paths.
        for bad in [
            "timeshift",
            "/usr/bin/../bin/timeshift",
            "/usr/bin/./timeshift",
            "/usr/bin/definitely-not-a-tool-xyz",
            "/tmp/timeshift",
            "/home/user/bin/timeshift",
            "/usr/bin/snapper",
        ] {
            assert!(!revalidate_executable(bad, "timeshift"), "{bad}");
        }
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        let trust = &|_: &str, _: &str| true;
        // Scan-age cap: stale and future scans refuse.
        for at in [now + MAX_SCAN_AGE_SECS + 1, now - 3600] {
            let plan = plan_create_point_inner(
                &state,
                "timeshift",
                "x",
                true,
                Some(CREATE_PHRASE),
                at,
                trust,
                true,
                &|_, _| true,
            );
            assert!(!plan.gates_passed(), "at={at}");
            assert!(plan.command_preview.contains("withheld"));
        }
        // Provider-platform binding: Time Machine in a Linux
        // state grounds no plan.
        state.providers.push(Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::Available,
            detail: "fabricated".into(),
            executable: Some("/usr/bin/tmutil".into()),
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        });
        let plan = plan_create_point_inner(
            &state,
            "time-machine",
            "x",
            true,
            Some(CREATE_PHRASE),
            now,
            trust,
            true,
            &|_, _| true,
        );
        assert!(!plan.gates_passed());
        assert!(plan
            .checks
            .iter()
            .any(|c| c.detail.contains("does not belong")));
        // Windows: qualified cmdlet bound to System32 vssadmin
        // evidence; any other executable string refuses.
        let mut win = sample_state(now);
        win.sample_data = false;
        win.platform = PlatformKind::Windows;
        win.providers = vec![Provider {
            kind: ProviderKind::WindowsRestore,
            status: ProviderStatus::Available,
            detail: "vss".into(),
            executable: Some(r"C:\Windows\System32\vssadmin.exe".into()),
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        }];
        let plan = plan_create_point_inner(
            &win,
            "windows-restore",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
            now,
            trust,
            true,
            &|_, _| true,
        );
        assert!(plan.gates_passed(), "{:?}", plan.checks);
        assert!(
            plan.command_preview
                .contains(r"Microsoft.PowerShell.Management\Checkpoint-Computer"),
            "{}",
            plan.command_preview
        );
        win.providers[0].executable = Some(r"C:\Users\evil\vssadmin.exe".into());
        let plan = plan_create_point_inner(
            &win,
            "windows-restore",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
            now,
            trust,
            true,
            &|_, _| true,
        );
        assert!(!plan.gates_passed());
        assert!(plan.command_preview.contains("withheld"));
        // Time Machine label honesty: tmutil cannot attach the
        // label, so the plan refuses instead of pretending.
        let mut mac = sample_state(now);
        mac.sample_data = false;
        mac.platform = PlatformKind::MacOs;
        mac.providers = vec![Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::Available,
            detail: "tm".into(),
            executable: Some("/usr/bin/tmutil".into()),
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        }];
        let plan = plan_create_point_inner(
            &mac,
            "time-machine",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
            now,
            trust,
            true,
            &|_, _| true,
        );
        assert!(!plan.gates_passed());
        assert!(plan
            .checks
            .iter()
            .any(|c| c.name == "Label applied" && !c.passed));
        assert!(plan.command_preview.contains("withheld"));
    }

    #[test]
    fn agent_permission_before_lookup_no_oracle() {
        let mut state = sample_state(now_unix());
        state.sample_data = false;
        let mut audit = AuditLog::new();
        let none = perms(&[]);
        let read = perms(&[Permission::Read]);
        let plan_only = perms(&[Permission::Plan]);
        // Destructive: existing vs nonexistent target are
        // indistinguishable without permission.
        for action in ["recovery.restore", "recovery.reset"] {
            let mut a = AgentRequest::new(action);
            a.target = state.points[0].id.clone();
            let mut b = AgentRequest::new(action);
            b.target = "nope:does-not-exist".into();
            let ra = agent_dispatch(&state, Actor::Agent, &none, &a, &mut audit);
            let rb = agent_dispatch(&state, Actor::Agent, &none, &b, &mut audit);
            assert_eq!(ra.code, "permission_denied", "{action}");
            assert_eq!((ra.code, ra.message), (rb.code, rb.message), "{action}");
            // Read alone is not enough either.
            let r = agent_dispatch(&state, Actor::Agent, &read, &a, &mut audit);
            assert_eq!(r.code, "permission_denied", "{action}");
        }
        // Unknown action: generic denial, no action list.
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read,
            &AgentRequest::new("recovery.explode"),
            &mut audit,
        );
        assert_eq!(r.code, "permission_denied");
        assert!(!r.message.contains("recovery.summary"));
        // Plan actions require Read as well as Plan.
        for action in [
            "recovery.plan_create",
            "recovery.plan_retention",
            "recovery.plan_drive",
        ] {
            let r = agent_dispatch(
                &state,
                Actor::Agent,
                &plan_only,
                &AgentRequest::new(action),
                &mut audit,
            );
            assert_eq!(r.code, "permission_denied", "{action}");
        }
    }

    #[test]
    fn retention_target_scope_and_drive_unsupported() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        let mut snap = state.points[0].clone();
        snap.id = "snapper:1".into();
        snap.provider_id = "snapper".into();
        state.points.push(snap);
        for p in &mut state.providers {
            if p.kind == ProviderKind::Snapper {
                p.status = ProviderStatus::Available;
            }
        }
        let both = perms(&[Permission::Read, Permission::Plan]);
        let mut audit = AuditLog::new();
        // Scoped to snapper: no timeshift decisions leak in.
        let mut req = AgentRequest::new("recovery.plan_retention");
        req.target = "provider:snapper".into();
        req.label = "1".into();
        let r = agent_dispatch(&state, Actor::Agent, &both, &req, &mut audit);
        assert_eq!(r.code, "planned_not_executed", "{}", r.message);
        let data = r.data.to_string();
        assert!(data.contains("snapper:1"), "{data}");
        assert!(!data.contains("timeshift:sample"), "{data}");
        assert!(data.contains("\"scope_provider_id\":\"snapper\""), "{data}");
        // Unknown target refuses instead of widening to all.
        req.target = "provider:nope".into();
        let r = agent_dispatch(&state, Actor::Agent, &both, &req, &mut audit);
        assert_eq!(r.code, "not_found");
        // Off-platform target refuses.
        state.providers.push(Provider {
            kind: ProviderKind::WindowsRestore,
            status: ProviderStatus::Available,
            detail: "fabricated".into(),
            executable: None,
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        });
        req.target = "provider:windows-restore".into();
        let r = agent_dispatch(&state, Actor::Agent, &both, &req, &mut audit);
        assert_eq!(r.code, "invalid_argument");
        // Drive plan: honest unsupported, never ready.
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.plan_drive"),
            &mut audit,
        );
        assert_eq!(r.code, "unsupported");
        assert!(r.data.to_string().contains("\"ready\":false"));
    }

    #[test]
    fn readiness_dedupes_and_binds_providers_latest_sane() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        for p in &mut state.points {
            p.verified = true;
        }
        // Duplicate provider rows and duplicate points count once.
        let dup_provider = state.providers[0].clone();
        state.providers.push(dup_provider);
        let dup_point = state.points[0].clone();
        state.points.push(dup_point.clone());
        state.points.push(dup_point);
        // Off-platform available provider does not count.
        state.providers.push(Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::Available,
            detail: "fabricated".into(),
            executable: None,
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        });
        assert_eq!(state.usable_providers(), 0);
        let (_, reasons) = state.readiness(now);
        assert!(
            reasons
                .iter()
                .any(|r| r == "No usable snapshot provider detected"),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r == "No verified restore points found"),
            "{reasons:?}"
        );
        // A verified point naming an unusable provider scores
        // nothing.
        let mut orphan = sample_state(now);
        orphan.sample_data = false;
        for p in &mut orphan.points {
            p.provider_id = "snapper".into(); // NotInstalled in sample
            p.verified = true;
        }
        let (_, reasons) = orphan.readiness(now);
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("No verified restore points")),
            "{reasons:?}"
        );
        // latest_point: future/ancient dates never win; undated
        // is not a fallback.
        let real_now = now_unix();
        let mut s = sample_state(real_now);
        s.points[0].created_unix = Some(real_now + 10 * 86_400);
        s.points[1].created_unix = Some(1000);
        s.points[2].created_unix = Some(real_now - 100);
        for p in &mut s.points[3..] {
            p.created_unix = None;
        }
        assert_eq!(
            s.latest_point().map(|p| p.id.as_str()),
            Some(s.points[2].id.as_str())
        );
        for p in &mut s.points {
            p.created_unix = None;
        }
        assert!(s.latest_point().is_none());
    }

    #[test]
    fn json_escapes_bidi_format_and_csv_quotes_semicolon() {
        let escaped = escape_json("a\u{202e}b\u{2066}c\u{200b}d\u{e0001}e");
        assert!(escaped.contains("\\u202e"), "{escaped}");
        assert!(escaped.contains("\\u2066"), "{escaped}");
        assert!(escaped.contains("\\u200b"), "{escaped}");
        // Astral format char: valid surrogate pair, not \ue0001.
        assert!(escaped.contains("\\udb40\\udc01"), "{escaped}");
        assert!(!escaped.contains('\u{202e}'));
        assert_eq!(csv_field("a;b"), "\"a;b\"");
        assert_eq!(csv_field("a;b\"c"), "\"a;b\"\"c\"");
        let mut state = sample_state(now_unix());
        state.points[0].label = "before; update".into();
        assert!(export_inventory_csv(&state).contains("\"before; update\""));
    }

    #[test]
    fn caps_before_count_and_clone() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        let point = state.points[0].clone();
        state.points = vec![point; 9000];
        // List truncates with a flag instead of cloning all.
        let both = perms(&[Permission::Read, Permission::Plan]);
        let mut audit = AuditLog::new();
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.list"),
            &mut audit,
        );
        assert!(r.data.to_string().contains("\"truncated\":true"));
        // Export truncates with a labelled meta row.
        let csv = export_inventory_csv(&state);
        assert!(csv.contains("meta,truncated"));
        assert!(csv.lines().count() < 8300, "{}", csv.lines().count());
        // Retention refuses an oversize scope rather than
        // planning over a partial set.
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.plan_retention"),
            &mut audit,
        );
        assert_eq!(r.code, "invalid_argument");
        // One huge field is capped before sanitizing/cloning.
        assert!(csv_field(&"x".repeat(100_000)).len() <= 1024 + 16);
        assert!(validate_label(&"x".repeat(100_000)).is_err());
    }

    #[test]
    fn snapper_config_listing_truncation_flag() {
        let dir = std::env::temp_dir().join(format!("crabby-rec3-configs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..(MAX_SNAPPER_CONFIGS + 10) {
            std::fs::write(dir.join(format!("cfg{i}")), "SUBVOLUME=\"/\"\n").unwrap();
        }
        let (names, truncated) = snapper_config_names(&dir);
        assert_eq!(names.len(), MAX_SNAPPER_CONFIGS);
        assert!(truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod recovery4_tests {
    use super::*;

    #[test]
    fn snapper_truncated_configs_never_bind_by_elimination() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        state.providers[1].status = ProviderStatus::Available;
        state.providers[1].executable = Some("/usr/bin/snapper".into());
        // Truncation note in detail must not turn home+root
        // into a sole "home" binding.
        state.providers[1].detail =
            "/.snapshots is readable; config(s): home, root. Listing was truncated.".into();
        state.providers[1].configs = vec!["home".into(), "root".into()];
        state.providers[1].configs_truncated = true;
        let plan = plan_create_point_inner(
            &state,
            "snapper",
            "x",
            true,
            Some(CREATE_PHRASE),
            now,
            &|_, _| true,
            true,
            &|_, _| true,
        );
        assert!(!plan.gates_passed(), "{:?}", plan.checks);
        assert!(plan.command_preview.contains("withheld"));
        // Untruncated structured configs bind root.
        state.providers[1].configs_truncated = false;
        let plan = plan_create_point_inner(
            &state,
            "snapper",
            "x",
            true,
            Some(CREATE_PHRASE),
            now,
            &|_, _| true,
            true,
            &|_, _| true,
        );
        assert!(plan.gates_passed(), "{:?}", plan.checks);
        assert!(plan.command_preview.contains("-c 'root'"));
    }

    #[test]
    fn agent_cannot_self_assert_confirmation_and_plan_only_no_oracle() {
        let mut state = sample_state(now_unix());
        state.sample_data = false;
        let both: BTreeSet<Permission> = [Permission::Read, Permission::Plan].into_iter().collect();
        let mut req = AgentRequest::new("recovery.plan_create");
        req.target = "provider:timeshift".into();
        req.label = "x".into();
        req.admin_acknowledged = true;
        req.typed_phrase = Some(CREATE_PHRASE.into());
        let mut audit = AuditLog::new();
        let r = agent_dispatch(&state, Actor::Agent, &both, &req, &mut audit);
        assert_eq!(r.code, "gate_failed");
        assert!(r.data.to_string().contains("withheld"));
        // Plan-only caller gets uniform denial, no oracle.
        let plan_only: BTreeSet<Permission> = [Permission::Plan].into_iter().collect();
        for action in ["recovery.restore", "recovery.reset", "recovery.bogus"] {
            let mut req = AgentRequest::new(action);
            req.target = "timeshift:nope".into();
            let r = agent_dispatch(&state, Actor::Agent, &plan_only, &req, &mut audit);
            assert_eq!(r.code, "permission_denied", "{action}");
            assert!(!r.message.contains("Known:"), "{action}");
        }
    }

    #[test]
    fn retention_stale_scan_and_duplicate_ids_refused() {
        let mut state = sample_state(now_unix() - 100_000);
        state.sample_data = false;
        let both: BTreeSet<Permission> = [Permission::Read, Permission::Plan].into_iter().collect();
        let mut audit = AuditLog::new();
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.plan_retention"),
            &mut audit,
        );
        assert_eq!(r.code, "stale_scan");
        state.scanned_unix = now_unix();
        let dup = state.points[0].clone();
        state.points.push(dup);
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.plan_retention"),
            &mut audit,
        );
        assert_eq!(r.code, "ambiguous");
    }

    #[test]
    fn truncation_marked_and_summary_honest() {
        let long = "a".repeat(2000);
        let capped = capped_json_str(&long).to_string();
        assert!(capped.contains("[truncated]"));
        assert!(csv_field(&long).contains("[truncated]"));
        let mut state = sample_state(now_unix() - 100_000);
        state.sample_data = false;
        let summary = summary_json(&state).to_string();
        assert!(summary.contains("\"scan_stale\":true"), "{summary}");
        assert!(summary.contains("\"scanned_unix\""), "{summary}");
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    fn perms() -> BTreeSet<Permission> {
        [Permission::Read, Permission::Plan].into_iter().collect()
    }
    #[test]
    fn retention_binds_usable_provider_and_system_cannot_attest() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        let mut audit = AuditLog::new();
        // Empty scope over a point naming an unknown provider refuses.
        let mut evil = state.points[0].clone();
        evil.id = "evil:1".into();
        evil.provider_id = "evil".into();
        state.points.push(evil);
        let mut req = AgentRequest::new("recovery.plan_retention");
        req.label = "1".into();
        let r = agent_dispatch(&state, Actor::Agent, &perms(), &req, &mut audit);
        assert_eq!(r.code, "invalid_argument", "{}", r.message);
        state.points.pop();
        // Scoped NotInstalled provider refuses.
        req.target = "provider:snapper".into();
        let r = agent_dispatch(&state, Actor::Agent, &perms(), &req, &mut audit);
        assert_eq!(r.code, "invalid_argument", "{}", r.message);
        // System is sealed like Agent for confirmation.
        let mut req = AgentRequest::new("recovery.plan_create");
        req.target = "provider:timeshift".into();
        req.label = "x".into();
        req.admin_acknowledged = true;
        req.typed_phrase = Some(CREATE_PHRASE.into());
        let r = agent_dispatch(&state, Actor::System, &perms(), &req, &mut audit);
        let data = r.data.to_string();
        assert!(data.contains("\"gates_passed\":false"), "{data}");
    }
    #[test]
    fn healthy_backup_needs_fresh_timestamp_and_csv_verified() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        for p in &mut state.points {
            p.verified = true;
        }
        state.backups = vec![BackupStatus {
            provider_id: "timeshift".into(),
            state: BackupState::Healthy,
            last_backup_unix: Some(1),
            destination: None,
            detail: String::new(),
        }];
        let (_, reasons) = state.readiness(now);
        assert!(
            !reasons.iter().any(|r| r.contains("backup is up to date")),
            "{reasons:?}"
        );
        assert!(recommendations(&state, now)
            .iter()
            .any(|r| r.to_lowercase().contains("backup")));
        let csv = export_inventory_csv(&state);
        assert!(
            csv.starts_with("kind,id,provider,label,created_unix,state_or_kind,detail,verified\n")
        );
        assert!(csv.contains(",true\n"), "{csv}");
        // provider_json usable binds state, configs surfaced.
        let dup = state.providers[0].clone();
        state.providers.push(dup);
        let j = provider_json(&state.providers[0], &usable_provider_kinds(&state)).to_string();
        assert!(j.contains("\"usable\":false"), "{j}");
        assert!(j.contains("\"configs\""), "{j}");
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    #[test]
    fn secret_redaction_spellings_and_exports() {
        for raw in [
            "--password=hunter2",
            "access_token=hunter2",
            "password: hunter2",
            "password:hunter2",
            "Authorization: Bearer hunter2",
            "Bearer hunter2",
            "https://host/x?token=hunter2",
            "https://user:hunter2@host/x",
            "nfs:user:hunter2@host",
            "client_secret=hunter2",
        ] {
            let out = redact_secret_text(raw);
            assert!(!out.contains("hunter2"), "{raw} -> {out}");
        }
        let mut state = sample_state(now_unix());
        state.points[0].label = "https://user:hunter2@host token=hunter2".into();
        state.providers[0].detail = "Authorization: Bearer hunter2".into();
        assert!(!export_inventory_csv(&state).contains("hunter2"));
        assert!(!point_json(&state.points[0]).to_string().contains("hunter2"));
        assert!(!provider_json(&state.providers[0], &[])
            .to_string()
            .contains("hunter2"));
        // Audit truncation cannot leak a partial credential.
        let mut audit = AuditLog::new();
        let filler = "x".repeat(500);
        audit.record(
            Actor::Agent,
            "a",
            "t",
            "ok",
            &format!("{filler} https://user:hunter2@host"),
        );
        assert!(!audit.entries()[0].detail.contains("hunter2"));
    }

    #[test]
    fn born_state_and_identity_verdicts() {
        let plan = CreatePlan {
            provider_id: "timeshift".into(),
            label: "x".into(),
            command_preview: String::new(),
            checks: Vec::new(),
            executable: false,
            blocked_reason: String::new(),
        };
        assert!(!plan.gates_passed());
        let mut state = sample_state(now_unix());
        assert_eq!(state.usable_providers(), 0);
        state.sample_data = false;
        let dup = state.providers[0].clone();
        state.providers.push(dup);
        assert!(state.provider("timeshift").is_none());
        let dup_point = state.points[0].clone();
        state.points.push(dup_point);
        assert!(state.point(&state.points[0].id.clone()).is_none());
        // Latest tie is ambiguous.
        state.points.truncate(2);
        state.points[1].created_unix = state.points[0].created_unix;
        assert!(state.latest_point().is_none());
        // Foreign-platform state grounds no public plan.
        state.platform = if PlatformKind::current() == PlatformKind::Windows {
            PlatformKind::Linux
        } else {
            PlatformKind::Windows
        };
        let plan = plan_create_point(&state, "windows-restore", "x", true, Some(CREATE_PHRASE));
        assert!(!plan.gates_passed());
        assert!(plan.command_preview.contains("withheld"));
    }

    #[test]
    fn xml_depth_and_snapper_subvolume_strict() {
        let deep = format!(
            "{}<date>2026-01-01</date>{}",
            "<a>".repeat(100),
            "</a>".repeat(100)
        );
        assert_eq!(xml_field(&deep, "date"), None);
        let dir = std::env::temp_dir().join(format!("crabby-recovery6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("root");
        for (text, ok) in [
            ("SUBVOLUME=\"/\"\n", true),
            ("SUBVOLUME=\"/home\"\n", true), // valid config, but not root
            ("SUBVOLUME=\"../../home\"\n", false),
            ("SUBVOLUME = \"/\"\n", false),
            ("SUBVOLUME='/'\n", false),
            ("SUBVOLUME=\"/\"\nSUBVOLUME=\"/home\"\n", false),
            ("SUBVOLUME=\"relative\"\n", false),
        ] {
            std::fs::write(&cfg, text).unwrap();
            assert_eq!(snapper_config_subvolume(&cfg).is_some(), ok, "{text}");
        }
        std::fs::write(&cfg, "SUBVOLUME=\"/home\"\n").unwrap();
        assert!(snapper_config_names(&dir).0.is_empty());
        std::fs::write(&cfg, "SUBVOLUME=\"/\"\n").unwrap();
        assert_eq!(snapper_config_names(&dir).0, vec!["root".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn redaction_spaced_header_path_and_format_split() {
        for raw in [
            "password = hunter2",
            "password= hunter2",
            "X-Api-Key: hunter2",
            "x-api-key=hunter2",
            "Authorization: Basic aHVudGVyMg==",
            "Cookie: session=hunter2",
            "Bearer:hunter2",
            "https://host/password=hunter2/x",
            "https://host/x;password=hunter2",
            "passcode=hunter2",
            "pwd=hunter2",
            "secretkey=hunter2",
            "access-key=hunter2",
            "pass\u{200b}word=hunter2",
        ] {
            let out = redact_secret_text(raw);
            assert!(!out.contains("hunter2"), "{raw} -> {out}");
        }
    }
}

#[cfg(test)]
mod recovery8_tests {
    use super::*;
    const SECRET: &str = "s3cr3t-value";
    #[test]
    fn redaction_quoted_escaped_scheme_and_quoted_values() {
        for raw in [
            format!("{{\"Authorization\": \"Bearer {SECRET}\"}}"),
            format!("{{\"Authorization\":\"Basic {SECRET}\"}}"),
            format!("Authorization: \"Bearer\" {SECRET}"),
            format!("Authorization: 'Bearer {SECRET}'"),
            format!("Authorization:Bearer {SECRET}"),
            format!("Authorization=Bearer {SECRET}"),
            format!("x Authorization:\\\"Bearer {SECRET}\\\""),
            format!("bearer=\"{SECRET}\""),
            format!("password=\"{SECRET} second-word\""),
            format!("{{\"password\": \"{SECRET} second-word\"}}"),
            format!("--password {SECRET}"),
            format!("Authorization: Digest {SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
            assert!(!out.contains("second-word"), "{raw} -> {out}");
        }
    }
    #[test]
    fn redact_before_cap_straddling_and_echoes() {
        // Credential token cut by the wide head: '@host'
        // past 4096 chars, password containing '/'.
        let long = format!("https://user:{SECRET}/{}@host", "p/".repeat(3000));
        assert!(!capped_json_str(&long).to_string().contains(SECRET));
        assert!(!csv_field(&long).contains(SECRET));
        let mut audit = AuditLog::new();
        audit.record(Actor::Agent, "a", "t", "ok", &long);
        assert!(!audit.entries()[0].detail.contains(SECRET));
        let mut state = sample_state(now_unix());
        state.reset_options[0].gate_reason = long.clone();
        let id = state.reset_options[0].id.clone();
        assert!(!gate_reset(&state, &id).unwrap_err().contains(SECRET));
        // Caller-supplied echoes are redacted, not just capped.
        let both: BTreeSet<Permission> = [Permission::Read, Permission::Plan].into_iter().collect();
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new(&format!("password={SECRET}")),
            &mut audit,
        );
        assert!(!r.message.contains(SECRET), "{}", r.message);
        let err = parse_args(vec![format!("--password={SECRET}")].into_iter()).unwrap_err();
        assert!(!err.contains(SECRET), "{err}");
        assert!(!gate_restore(&state, &format!("password={SECRET}"))
            .unwrap_err()
            .contains(SECRET));
    }
    #[test]
    fn debug_is_redacted_and_bounded() {
        let mut state = sample_state(now_unix());
        state.points[0].label = format!("password={SECRET}");
        state.providers[0].detail = format!("Authorization: Bearer {SECRET}");
        let dbg = format!("{state:?}");
        assert!(!dbg.contains(SECRET), "{dbg}");
        let mut req = AgentRequest::new("recovery.plan_create");
        req.label = format!("token={SECRET}");
        req.typed_phrase = Some(CREATE_PHRASE.into());
        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains(SECRET) && !dbg.contains(CREATE_PHRASE),
            "{dbg}"
        );
        let mut deep = Json::Str(format!("password={SECRET}"));
        for _ in 0..100 {
            deep = Json::Arr(vec![deep]);
        }
        let dbg = format!("{deep:?}");
        assert!(!dbg.contains(SECRET) && dbg.len() < 500, "{dbg}");
    }
    #[test]
    fn label_secret_rejected_prose_kept_and_xml_attributes_refused() {
        assert!(validate_label(&format!("password={SECRET}")).is_err());
        assert!(validate_label(&format!("Bearer {SECRET}")).is_err());
        assert!(validate_label("password rotation").is_ok());
        assert_eq!(
            xml_field(
                "<snapshot><date x=\"1\">2026-01-01</date></snapshot>",
                "date"
            ),
            None
        );
        assert_eq!(
            xml_field("<snapshot><date>2026-01-01</date></snapshot>", "date").as_deref(),
            Some("2026-01-01")
        );
    }
    #[test]
    fn healthy_backup_duplicate_and_retention_slim_and_zero_cap() {
        let now = now_unix();
        let mut state = sample_state(now);
        state.sample_data = false;
        for p in &mut state.points {
            p.verified = true;
        }
        let backup = BackupStatus {
            provider_id: "timeshift".into(),
            state: BackupState::Healthy,
            last_backup_unix: Some(now),
            destination: None,
            detail: String::new(),
        };
        state.backups = vec![backup.clone(), backup];
        assert!(!healthy_backup_confirmed(&state, now));
        state.backups.truncate(1);
        assert!(healthy_backup_confirmed(&state, now));
        // Retention planning does not need (or clone) labels.
        state.points[0].label = "x".repeat(1_000_000);
        let both: BTreeSet<Permission> = [Permission::Read, Permission::Plan].into_iter().collect();
        let mut audit = AuditLog::new();
        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &both,
            &AgentRequest::new("recovery.plan_retention"),
            &mut audit,
        );
        assert_eq!(r.code, "planned_not_executed", "{}", r.message);
        let (dirs, truncated) = list_subdirs_capped(Path::new("/"), 8192, 0).unwrap();
        assert!(dirs.is_empty() && truncated);
    }
}

#[cfg(test)]
mod recovery9_tests {
    use super::*;
    const SECRET: &str = "s3cr3t-value";

    #[test]
    fn spaced_colon_separator_redacts_value() {
        for raw in [
            format!("password : {SECRET}"),
            format!("password := {SECRET}"),
            format!("password : = {SECRET}"),
            format!("password = : {SECRET}"),
            format!("password: : {SECRET}"),
            format!("Authorization : Bearer {SECRET}"),
            format!("Bearer : {SECRET}"),
            format!("\"password\" : \"{SECRET}\""),
            format!("password\t:\t{SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
    }

    #[test]
    fn percent_encoded_forms_redact() {
        for raw in [
            format!("password%3d{SECRET}"),
            format!("password%3D{SECRET}"),
            format!("pass%77ord={SECRET}"),
            format!("%70assword={SECRET}"),
            format!("password%3a{SECRET}"),
            format!("password%3A {SECRET}"),
            format!("password %3A {SECRET}"),
            format!("password%20%3A%20{SECRET}"),
            format!("password%20:%20{SECRET}"),
            format!("password %20:%20 {SECRET}"),
            format!("Authorization%3A%20Bearer%20{SECRET}"),
            format!("Authorization: Bearer%20{SECRET}"),
            format!("Bearer%20{SECRET}"),
            format!("%42earer {SECRET}"),
            format!("password%253d{SECRET}"),
            format!("pass%2577ord%253d{SECRET}"),
            format!("https://host/password%3d{SECRET}"),
            format!("https://host/pass%77ord={SECRET}"),
            format!("token%3d%22{SECRET} second%22"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
            assert!(!out.contains("second"), "{raw} -> {out}");
        }
        // Non-credential encodings keep their spelling.
        assert_eq!(redact_secret_text("hello%20world"), "hello%20world");
        assert_eq!(redact_secret_text("100%25off today"), "100%25off today");
        assert_eq!(redact_secret_text("/mnt/my%20backup"), "/mnt/my%20backup");
    }

    #[test]
    fn digest_parameters_redact_to_end_of_line() {
        for raw in [
            format!(
                "Authorization: Digest username=\"u\", response=\"{SECRET}\", cnonce=\"{SECRET}\""
            ),
            format!("Authorization:Digest username=u, response={SECRET}"),
            format!("Authorization=Digest username=u, response={SECRET}"),
            format!("Digest username=\"u\", response=\"{SECRET}\""),
            format!("WWW-Authenticate: Digest realm=\"r\", nonce=\"{SECRET}\""),
            format!("Authorization: Negotiate {SECRET} {SECRET}"),
            format!("Authorization%3A%20Digest%20response%3D{SECRET}"),
            format!("Digest%20response%3D{SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
        // The next line is not credential material.
        let out = redact_secret_text(&format!(
            "Authorization: Digest response=\"{SECRET}\"\nstatus ok"
        ));
        assert!(!out.contains(SECRET) && out.contains("status ok"), "{out}");
    }

    #[test]
    fn label_rejects_residual_forms_prose_kept() {
        assert!(validate_label(&format!("password : {SECRET}")).is_err());
        assert!(validate_label(&format!("password%3d{SECRET}")).is_err());
        assert!(validate_label(&format!("Digest response={SECRET}")).is_err());
        assert!(validate_label("password rotation").is_ok());
        assert!(validate_label("100% backup").is_ok());
    }
}

#[cfg(test)]
mod recovery10_tests {
    use super::*;
    const SECRET: &str = "s3cr3t-value";

    #[test]
    fn separator_joined_bare_digest_and_analogues() {
        for sep in [
            ":", "=", ";", ",", "/", "|", "#", "?", "&", "+", "~", "@", "$", "*", "\\", "\"", "'",
            "(", ")", "[", "]", "{", "}", "<", ">", "^", "`", "::", ":=", "==", "--", "//",
        ] {
            for raw in [
                format!("Digest{sep}response={SECRET}"),
                format!("Digest{sep}{SECRET}"),
                format!("Negotiate{sep}{SECRET}"),
                format!("NTLM{sep}response={SECRET}"),
                format!("Bearer{sep}{SECRET}"),
                format!("Basic{sep}{SECRET}"),
                format!("Authorization: Digest{sep}username=u, response={SECRET}"),
                format!("Authorization{sep}Digest response={SECRET}, nonce={SECRET}"),
            ] {
                let out = redact_secret_text(&raw);
                assert!(!out.contains(SECRET), "{raw} -> {out}");
            }
        }
        for raw in [
            format!("Digest-response={SECRET}"),
            format!("Digest_response={SECRET}"),
            format!("Digest.response={SECRET}"),
            format!("x-Digest:response={SECRET}"),
            format!("/Digest response={SECRET}"),
            format!("x-Digest response={SECRET}, nonce={SECRET}"),
            format!("Digest%3Aresponse%3D{SECRET}"),
            format!("Digest%2F{SECRET}"),
            format!("Digest%7Cresponse%3D{SECRET}"),
            format!("%44igest:response={SECRET}"),
            format!("Digest%253Aresponse%253D{SECRET}"),
            format!("Digest ; {SECRET}"),
            format!("Digest / {SECRET}"),
            format!("Bearer ; {SECRET}"),
            format!("Bearer [redacted] {SECRET}"),
            format!("password - {SECRET}"),
            format!("password -> {SECRET}"),
            format!("password= password: {SECRET}"),
            format!("password password: {SECRET}"),
            format!("Digest\u{200b}:response={SECRET}"),
            format!("password=alpha {SECRET}"),
            format!("password: alpha {SECRET}"),
            format!("Bearer alpha {SECRET}"),
            format!("Cookie: session=alpha; other={SECRET}"),
            format!("password%3dalpha%20{SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
        // Hyphenated prose survives.
        assert_eq!(redact_secret_text("basic-education"), "basic-education");
        assert_eq!(redact_secret_text("bearer-token"), "bearer-token");
        assert_eq!(redact_secret_text("Digestive report"), "Digestive report");
    }

    #[test]
    fn shrinkage_second_straddle_position_aware_caps() {
        // A ~4k secret shrinks to `[redacted]`; material at
        // original offset ~4090 must not be pulled into a
        // narrow cap by that shrinkage.
        let raw = format!("password={} password=alpha LEAKFRAG beta", "x".repeat(4063));
        assert!(!redacted_capped(&raw, 128).contains("LEAKFRAG"));
        assert!(!redacted_capped(&raw, 512).contains("LEAKFRAG"));
        assert!(!capped_json_str(&raw).to_string().contains("LEAKFRAG"));
        assert!(!csv_field(&raw).contains("LEAKFRAG"));
        let mut audit = AuditLog::new();
        audit.record(Actor::Agent, "a", "t", "ok", &raw);
        assert!(!audit.entries()[0].detail.contains("LEAKFRAG"));
        let mut state = sample_state(now_unix());
        state.points[0].label = raw.clone();
        assert!(!format!("{:?}", state.points[0]).contains("LEAKFRAG"));
        // Trailing-whitespace wide head: fragment before the
        // space, evidence past the head.
        let raw = format!("password={} user:LEAKFRAG @host", "x".repeat(4050));
        assert!(!redacted_capped(&raw, 512).contains("LEAKFRAG"));
        // Sanitize expansion cannot blow past the CSV cap.
        let raw = "\u{e0001}".repeat(2000);
        assert!(csv_field(&raw).chars().count() < 1100);
    }
}

#[cfg(test)]
mod residuals3_tests {
    use super::*;
    const SECRET: &str = "s3cr3t-value";

    #[test]
    fn separator_joined_generic_keys_redact() {
        for sep in [
            ";", "|", "/", "#", ",", "(", "[", "<", "\"", "'", "+", "~", "\\", "`", "?", "&", "$",
            "*", "^", "{", "·", "—", "＝", "：", "\u{200b}", "\u{202e}",
        ] {
            for key in [
                "password",
                "token",
                "api_key",
                "api-key",
                "access_token",
                "client_secret",
                "sessionid",
                "session",
                "cookie",
                "otp",
                "pwd",
                "ssh_key",
                "signing_key",
                "x-password",
                "db_password",
            ] {
                let raw = format!("{key}{sep}{SECRET}");
                let out = redact_secret_text(&raw);
                assert!(!out.contains(SECRET), "{raw} -> {out}");
            }
        }
        for raw in [
            format!("dir/password/{SECRET}"),
            format!("https://host/password/{SECRET}"),
            format!("https://host/token/{SECRET}"),
            format!("https://host/password;{SECRET}"),
            format!("cookie;session={SECRET}"),
            format!("password%3B{SECRET}"),
            format!("password%2f{SECRET}"),
            format!("pass%77ord%7c{SECRET}"),
            format!("Digest response/{SECRET}"),
            format!("Bearer password/{SECRET}"),
            format!("?ssh_key={SECRET}"),
            format!("?sig={SECRET}"),
            format!("?jwt={SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
        // Prose joins survive.
        assert_eq!(redact_secret_text("secret.txt"), "secret.txt");
        assert_eq!(redact_secret_text("password-rotation"), "password-rotation");
        assert_eq!(redact_secret_text("token-ring"), "token-ring");
    }

    #[test]
    fn fullwidth_entity_escape_recognition() {
        for raw in [
            format!("password＝{SECRET}"),
            format!("password：{SECRET}"),
            format!("ｐａｓｓｗｏｒｄ={SECRET}"),
            format!("Ｂｅａｒｅｒ {SECRET}"),
            format!("password&#61;{SECRET}"),
            format!("password&#x3d;{SECRET}"),
            format!("password&equals;{SECRET}"),
            format!("password&#59;{SECRET}"),
            format!("&#112;assword={SECRET}"),
            format!("password&nbsp;{SECRET}"),
            format!("password%26%2361%3B{SECRET}"),
            format!("password%EF%BC%9D{SECRET}"),
            format!("password\\u003d{SECRET}"),
            format!("password\\x3d{SECRET}"),
            format!("pаssword={SECRET}"),
            format!("passwo\u{301}rd={SECRET}"),
            format!("password%2525253d{SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
        assert_eq!(redact_secret_text("fish&amp;chips"), "fish&amp;chips");
    }

    #[test]
    fn marker_value_continuation_and_straddle_shrinkage() {
        // Pre-capped piece joined to a second piece.
        for raw in [
            format!("password=[redacted] · {SECRET}"),
            format!("password:[redacted] {SECRET}"),
            format!("user:[redacted]@host {SECRET}"),
            format!("https://user:[redacted]@host {SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
        }
        // Shrinkage inside one cap-straddling token must not
        // pull beyond-cap tail material into the window.
        let raw = format!("https://user:{}@host/LEAKFRAG", "x".repeat(600));
        for cap in [64usize, 128, 512] {
            assert!(
                !redacted_capped(&raw, cap).contains("LEAKFRAG"),
                "cap {cap}"
            );
            assert!(
                !redact_capped_text(&raw, cap).contains("LEAKFRAG"),
                "cap {cap}"
            );
        }
        let raw = format!("user:{}@host/LEAKFRAG", "x".repeat(300));
        assert!(!redacted_capped(&raw, 128).contains("LEAKFRAG"));
    }

    #[test]
    fn label_and_json_and_csv_residuals() {
        for bad in [
            format!("password {SECRET}"),
            format!("password/{SECRET}"),
            format!("password-{SECRET}"),
            format!("password_{SECRET}"),
            format!("Bearer-{SECRET}"),
            format!("password＝{SECRET}"),
            format!("token {SECRET}"),
        ] {
            assert!(validate_label(&bad).is_err(), "{bad}");
        }
        assert!(validate_label("password rotation").is_ok());
        assert!(validate_label("before update").is_ok());
        // JSON cap holds after escaping.
        let raw = "\u{e0001}".repeat(2000);
        assert!(capped_json_str(&raw).to_string().chars().count() < 1100);
        // CSV cross-field: bare key field, secret next field.
        let mut state = sample_state(now_unix());
        state.points[0].label = "password".into();
        state.points[0].description = SECRET.into();
        let csv = export_inventory_csv(&state);
        assert!(!csv.contains(SECRET), "{csv}");
    }
}

#[cfg(test)]
mod redact_migration_tests {
    use super::*;
    const SECRET: &str = "ZZSECRETZZ";

    #[test]
    fn prefix_joined_url_and_path_tails_redact() {
        // The old `prefix_clean` expiry: earlier material in
        // the token must not shield a joined tail.
        for raw in [
            format!("https://user:{SECRET}@host/password-{SECRET}"),
            format!("https://host/password-{SECRET}"),
            format!("https://host/password_{SECRET}"),
            format!("https://host/password.{SECRET}"),
            format!("https://host/password+{SECRET}"),
            format!("dir/password-{SECRET}"),
            format!("host/password.{SECRET}"),
            format!("password-{SECRET}"),
            format!("token_{SECRET}"),
        ] {
            let out = redact_secret_text(&raw);
            assert!(!out.contains(SECRET), "{raw} -> {out}");
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
        }
        // Prose joins stand in every sink.
        for benign in [
            "password-rotation",
            "secret.txt",
            "token-ring",
            "bearer-token",
            "basic-education",
            "https://host/password-rotation",
        ] {
            assert_eq!(redact_secret_text(benign), benign);
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign);
        }
    }

    #[test]
    fn nonascii_folded_keys_and_benign_neighbours() {
        for raw in [
            format!("pässword={SECRET}"),
            format!("passwörd: {SECRET}"),
            format!("pässword {SECRET}"),
            format!("pässword-{SECRET}"),
            format!("password－{SECRET}"),
            format!("ｐａｓｓｗｏｒｄ={SECRET}"),
        ] {
            assert!(!redact_secret_text(&raw).contains(SECRET), "{raw}");
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
        }
        for benign in ["café=menu", "résumé: update", "naïve=paris"] {
            assert_eq!(redact_secret_text(benign), benign);
            assert!(!contains_secret_text(benign), "{benign}");
        }
    }

    #[test]
    fn generic_assignment_and_marker_continuation() {
        for raw in [
            format!("colleague={SECRET}"),
            format!("colleague: {SECRET}"),
            "alice:bb".to_string(),
            format!("password=[redacted] {SECRET}"),
            format!("user:[redacted]@host {SECRET}"),
            format!("https://user:[redacted]@host {SECRET}"),
            format!("Authorization: Digest {SECRET}"),
            format!("Authorization: \"Bearer\" {SECRET}"),
        ] {
            assert!(!redact_secret_text(&raw).contains(SECRET), "{raw}");
            assert!(contains_secret_text(&raw), "{raw}");
        }
        for benign in [
            "name: alice",
            "host: server-01",
            "time: 12:30",
            "version=1.2.3",
            "model=iphone15",
            "team=k8s",
            "test=pass",
            "status [redacted] ok",
            "UUID=1234-ABCD",
            "LABEL=Crabby",
            "snapper:1",
            "https://[::1]:8080/path",
            "https://host/path",
            "10.0.0.1:/srv/root",
            "nfs:10.0.0.1:/srv/root",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
        }
    }

    #[test]
    fn capped_ordinary_and_straddle_parity() {
        // Ordinary metadata renders in a capped window
        // exactly as uncapped, even with material beyond.
        let raw = format!(
            "UUID=1234-ABCD host=server-01 https://[::1]:8080/path {}",
            "x".repeat(500)
        );
        let capped = redact_capped_text(&raw, 300);
        assert!(capped.contains("UUID=1234-ABCD"), "{capped}");
        assert!(capped.contains("host=server-01"), "{capped}");
        assert!(capped.contains("https://[::1]:8080/path"), "{capped}");
        // Joined secret straddling the cap never leaks its
        // tail fragment, and shrinkage pulls nothing in.
        let raw = format!("{} password-{SECRET} LEAKFRAG", "x".repeat(290));
        let capped = redact_capped_text(&raw, 300);
        assert!(!capped.contains(SECRET), "{capped}");
        assert!(!capped.contains("LEAKFRAG"), "{capped}");
        let raw = format!("password-{} LEAKFRAG beta", "x".repeat(4000));
        assert!(!redact_capped_text(&raw, 128).contains("LEAKFRAG"));
        assert!(!redacted_capped(&raw, 128).contains("LEAKFRAG"));
        assert!(!csv_field(&raw).contains("LEAKFRAG"));
    }

    #[test]
    fn validate_label_folded_joined_and_flood() {
        for bad in [
            format!("password-{SECRET}"),
            format!("pässword-{SECRET}"),
            format!("password－{SECRET}"),
            format!("Bearer_{SECRET}"),
            format!("password rotation {SECRET}"),
            format!("colleague={SECRET}"),
            "alice:bb".to_string(),
        ] {
            assert!(validate_label(&bad).is_err(), "{bad}");
        }
        for good in [
            "password rotation",
            "pässword rotation",
            "before update",
            "100% backup",
            "café menu",
            "weekly snapshot",
        ] {
            assert!(validate_label(good).is_ok(), "{good}");
        }
        // Floods refuse from the bounded head.
        assert!(validate_label(&" ".repeat(1_000_000)).is_err());
        assert!(validate_label(&"a".repeat(1_000_000)).is_err());
        assert!(validate_label(&format!("password-{}", "x".repeat(100_000))).is_err());
    }

    #[test]
    fn csv_cross_field_variants() {
        for fields in [
            vec!["password", SECRET],
            vec!["password:", SECRET],
            vec!["Authorization: Digest", SECRET],
            vec!["colleague:", SECRET],
            vec!["[redacted]", SECRET],
            vec!["password", ":", SECRET],
            vec!["Bearer", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Ordinary rows stand.
        let out = csv_fields_cross_checked(&["provider", "snapper", "weekly"]);
        assert_eq!(out, vec!["provider", "snapper", "weekly"]);
        // A huge field is probed from its bounded head.
        let huge = "x".repeat(1_000_000);
        let out = csv_fields_cross_checked(&[&huge, "ok"]);
        assert!(out[0].chars().count() < 1100);
    }

    #[test]
    fn remy_2481_panic_generic_compound_cap_placeholder() {
        // Panic: multibyte separator in a label word must
        // judge on chars, never byte-slice inside a char.
        for bad in [
            "y∷a123 y=1e2 alice:bb",
            "yːa123 y=1e2 alice:bb",
            "theme∷dark∷1a y=1e2 alice:bb",
            "collègue=ZZSECRETZZ",
        ] {
            assert!(validate_label(bad).is_err(), "{bad}");
        }
        // Non-ASCII generic label, compound joined keys
        // (short key, long qualifier), and generic
        // label/separator/value shapes: one judgement in
        // every sink.
        let long_qualifier = format!("{}password-{SECRET}", "q".repeat(30));
        for raw in [
            format!("collègue={SECRET}"),
            format!("naïve={SECRET}"),
            format!("café={SECRET}"),
            format!("collègue: {SECRET}"),
            format!("café: {SECRET}"),
            format!("xpin-{SECRET}"),
            format!("myotp-{SECRET}"),
            format!("xauth-{SECRET}"),
            long_qualifier,
            format!("colleague1={SECRET}"),
            format!("colleague-x={SECRET}"),
            format!("colleague={SECRET}/path"),
            format!("colleagueː{SECRET}"),
            "colleague=bb".to_string(),
            "colleague: bb".to_string(),
            format!("monkey-{SECRET}"),
            format!("turnkey-{SECRET}"),
            format!("collègueː{SECRET}"),
            format!("colleague = {SECRET}"),
            format!("café = {SECRET}"),
            format!("xpin: {SECRET}"),
            "colleague=ZZAB".to_string(),
            "café=a1b2".to_string(),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw} -> {}",
                redact_secret_text(&raw)
            );
            assert!(!redact_secret_text(&raw).contains("bb"), "{raw}");
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
            assert!(validate_label(&raw).is_err(), "{raw}");
        }
        // Benign neighbours stand by value judgement.
        for benign in [
            "café=menu",
            "naïve=paris",
            "collègue=menu",
            "café: menu",
            "test=pass",
            "colleague=menu",
            "visible=false",
            "caféːmenu",
            "colleague=abcd",
            "monkey business",
            "turnkey solution",
            "author notes",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Cap-straddle: generic secret judged whole on the
        // wide head, no fragment inside the window.
        for cap in [18usize, 24, 32, 64] {
            for raw in [
                format!("0123456789 colleague: {SECRET} tail tail tail"),
                format!("0123456789 colleague={SECRET} tail tail tail"),
                format!("0123456789 collègue={SECRET} tail tail tail"),
                format!("0123456789 xpin-{SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw} -> {capped}");
            }
        }
        // Capped placeholder identity: many same-length
        // short ordinary values restore as themselves,
        // never swapped.
        let mut raw = String::new();
        for c in 'a'..='z' {
            raw.push_str(&format!("host={c} "));
        }
        raw.push_str(&"x".repeat(500));
        let capped = redact_capped_text(&raw, 300);
        for c in 'a'..='z' {
            assert!(capped.contains(&format!("host={c} ")), "{capped}");
        }
        let mut raw = String::new();
        for i in 0..20 {
            raw.push_str(&format!("host=a{} ", (b'a' + i) as char));
        }
        raw.push_str(&"x".repeat(500));
        let capped = redact_capped_text(&raw, 300);
        for i in 0..20 {
            assert!(
                capped.contains(&format!("host=a{} ", (b'a' + i) as char)),
                "{capped}"
            );
        }
        // Placeholder-shaped original digit text is not
        // restored over: sentinel absent from the text.
        let raw = format!("500000000 host=ab host=cd {}", "x".repeat(500));
        let capped = redact_capped_text(&raw, 300);
        assert!(capped.contains("500000000 host=ab host=cd"), "{capped}");
        // Documented metadata exemption, sink-pinned:
        // display stands, label refuses (brackets).
        let raw = format!("host=[{SECRET}]");
        assert_eq!(redact_secret_text(&raw), raw);
        assert!(validate_label(&raw).is_err());
        // CSV cross-field parity for the new label shapes.
        for fields in [
            vec!["collègue:", SECRET],
            vec!["xpin", SECRET],
            vec!["colleague1:", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn remy_2483_flood_short_label_metadata_segment() {
        // Placeholder-prefix flood: prefix-shaped text
        // must not make placeholder choice quadratic.
        let raw = format!(
            "987654321{} host=server-01 uuid=1234-abcd",
            "9".repeat(60_000)
        );
        let start = std::time::Instant::now();
        let out = redact_secret_text(&raw);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "prefix flood took {:?}",
            start.elapsed()
        );
        assert!(out.contains("host=server-01"), "{out:.200}");
        assert!(out.contains("uuid=1234-abcd"), "{out:.200}");
        let capped = redact_capped_text(&raw, 300);
        assert!(!capped.contains(SECRET), "{capped}");
        // Short generic labels judge by value category at
        // any label length/script, every sink.
        for raw in [
            format!("ab={SECRET}"),
            format!("xy={SECRET}"),
            format!("x={SECRET}"),
            format!("ab: {SECRET}"),
            format!("xy: {SECRET}"),
            format!("同事={SECRET}"),
            format!("同={SECRET}"),
            format!("ab = {SECRET}"),
            format!("x: {SECRET}"),
            "ab=bb".to_string(),
            format!("a={SECRET}/path"),
            format!("abː{SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
            assert!(validate_label(&raw).is_err(), "{raw}");
        }
        // Metadata exemption is exact-key only: compound
        // labels containing a metadata segment judge
        // generically in every sink.
        for raw in [
            format!("x-host={SECRET}"),
            format!("host-x={SECRET}"),
            format!("my-host={SECRET}"),
            format!("uuid-x={SECRET}"),
            format!("label-x={SECRET}"),
            format!("x-label={SECRET}"),
            format!("x-host: {SECRET}"),
            format!("host-x: {SECRET}"),
            format!("myuuid={SECRET}"),
            format!("hosts={SECRET}"),
            format!("host_name={SECRET}"),
            format!("x_host={SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
            assert!(validate_label(&raw).is_err(), "{raw}");
        }
        // Exact metadata keys keep the documented
        // exemption; benign short/compound labels stand
        // by value judgement.
        for benign in [
            "ab=menu",
            "x=menu",
            "x=1",
            "ab: menu",
            "同事=menu",
            "host=server-01",
            "uuid=1234-abcd",
            "x-host=menu",
            "host-x=menu",
            "monkey business",
            "author notes",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Prose-exception head shields no credential
        // follower in a label.
        for bad in [
            format!("monkey {SECRET}"),
            format!("donkey {SECRET}"),
            format!("author {SECRET}"),
            format!("turnkey {SECRET}"),
            format!("hockey {SECRET}"),
        ] {
            assert!(validate_label(&bad).is_err(), "{bad}");
        }
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 ab: {SECRET} tail tail tail"),
                format!("0123456789 x-host={SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw} -> {capped}");
            }
        }
        // CSV cross-field parity for short/compound labels.
        for fields in [
            vec!["ab:", SECRET],
            vec!["x-host:", SECRET],
            vec!["同事:", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn remy_2486_compound_generic_prose() {
        // Compound label separators judge generatively:
        // every separator category, encoded joins, and
        // trailing empty segments are generic labels,
        // never exact-metadata inheritance.
        for raw in [
            format!("x+host={SECRET}"),
            format!("host+x={SECRET}"),
            format!("x/host={SECRET}"),
            format!("host/x={SECRET}"),
            format!("x%host={SECRET}"),
            format!("host%x={SECRET}"),
            format!("x~host={SECRET}"),
            format!("x#host={SECRET}"),
            format!("x|host={SECRET}"),
            format!("colleague+host={SECRET}"),
            format!("colleague/host={SECRET}"),
            format!("colleague%host={SECRET}"),
            format!("x%2dhost={SECRET}"),
            format!("x%5fhost={SECRET}"),
            format!("host%2dx={SECRET}"),
            format!("x%252dhost={SECRET}"),
            format!("x＋host={SECRET}"),
            format!("x％host={SECRET}"),
            format!("host-={SECRET}"),
            format!("host.={SECRET}"),
            format!("host_={SECRET}"),
            format!("host--={SECRET}"),
            format!("uuid-={SECRET}"),
            format!("x+host: {SECRET}"),
            format!("x/host: {SECRET}"),
            format!("host-: {SECRET}"),
            format!("x+host = {SECRET}"),
            format!("host- = {SECRET}"),
            // Generic separator spellings: fullwidth
            // percent, encoded/entity/escape equals.
            format!("ab％{SECRET}"),
            format!("colleague％{SECRET}"),
            format!("ab%3d{SECRET}"),
            format!("colleague%3d{SECRET}"),
            format!("ab%253d{SECRET}"),
            format!("ab&#61;{SECRET}"),
            format!("ab&#x3d;{SECRET}"),
            format!("ab&equals;{SECRET}"),
            format!("ab\\u003d{SECRET}"),
            format!("ab\\x3d{SECRET}"),
            format!("ab％ {SECRET}"),
            format!("ab꞉{SECRET}"),
            format!("ab꞊{SECRET}"),
            format!("ab︓{SECRET}"),
            format!("ab%3d {SECRET}"),
            // Symbol-only label material.
            format!("🔑={SECRET}"),
            format!("★={SECRET}"),
            format!("🔑🔑={SECRET}"),
            format!("★ab={SECRET}"),
            format!("ab★={SECRET}"),
            format!("🔑: {SECRET}"),
            format!("★ab: {SECRET}"),
            format!("🔑 = {SECRET}"),
            // Chained splits cannot hide a long tail.
            format!("colleague:host={SECRET}"),
            format!("host=server={SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
            assert!(validate_label(&raw).is_err(), "{raw}");
        }
        // Benign neighbours stand by value judgement,
        // exact metadata (folded spellings included) by
        // the documented exemption.
        for benign in [
            "host-=menu",
            "host-=server-01",
            "x+host=menu",
            "x/host=menu",
            "colleague+host=menu",
            "x%host=menu",
            "ab％menu",
            "ab%3dmenu",
            "🔑=menu",
            "★=menu",
            "★ab=menu",
            "monkey business",
            "monkey: business",
            "monkey, business",
            "theme=dark=1a",
            "https://example.com/path",
            "12:30",
            "host:8080",
            "HOST=server-01",
            "ｈｏｓｔ=server-01",
            "100%25off today",
            "sale%natural",
            "hello%20world",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Composed prose lines stand in display/capped
        // (parenthetical asides and closing placement
        // are not spaced labels awaiting a value).
        for benign in [
            "protected) \u{b7} SAMPLE DATA",
            "Sample data (--demo): it is not measured",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
        }
        // Exact-metadata exemption, folded spellings
        // pinned explicit (chief call): display stands.
        for raw in [
            format!("HOST={SECRET}"),
            format!("ｈｏｓｔ={SECRET}"),
            format!("host%3d{SECRET}"),
        ] {
            assert_eq!(redact_secret_text(&raw), raw, "{raw}");
            assert!(!contains_secret_text(&raw), "{raw}");
        }
        // Prose-exception head minus trailing punctuation
        // shields no credential follower in a label;
        // display stands as with the bare spelling.
        for bad in [
            format!("monkey, {SECRET}"),
            format!("monkey. {SECRET}"),
            format!("author, {SECRET}"),
            format!("donkey, {SECRET}"),
            format!("turnkey. {SECRET}"),
            format!("monkey%2c {SECRET}"),
        ] {
            assert!(validate_label(&bad).is_err(), "{bad}");
        }
        assert_eq!(
            redact_secret_text(&format!("monkey, {SECRET}")),
            format!("monkey, {SECRET}")
        );
        // Cap-straddle: compound/symbol/encoded generic
        // secrets judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 x+host={SECRET} tail tail tail"),
                format!("0123456789 host-={SECRET} tail tail tail"),
                format!("0123456789 🔑={SECRET} tail tail tail"),
                format!("0123456789 ab％{SECRET} tail tail tail"),
                format!("0123456789 ab%3d{SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw} -> {capped}");
            }
        }
        // CSV cross-field parity for compound/symbol/
        // fullwidth-percent label fields.
        for fields in [
            vec!["x+host:", SECRET],
            vec!["host-:", SECRET],
            vec!["🔑:", SECRET],
            vec!["ab％", SECRET],
            vec!["x/host:", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Separator-chain flood stays linear: every
        // split judged from precomputed core statistics.
        let raw = format!("{} host=server-01", "=-".repeat(30_000));
        let start = std::time::Instant::now();
        let out = redact_secret_text(&raw);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "separator-chain flood took {:?}",
            start.elapsed()
        );
        assert!(out.contains("host=server-01"), "{out:.200}");
    }

    #[test]
    fn remy_2492_leading_separator() {
        // A leading separator segment before a spaced
        // label is the trailing empty-segment class on
        // the other side: any separator category,
        // encoded/fullwidth spellings, placement-wrapped
        // and quote-glyph labels, and a separator token
        // before the label judge generatively in every
        // sink, never inheriting exact-metadata standing.
        for raw in [
            format!("+host: {SECRET}"),
            format!("/host: {SECRET}"),
            format!("%host: {SECRET}"),
            format!(".host: {SECRET}"),
            format!("_host: {SECRET}"),
            format!("@host: {SECRET}"),
            format!("＋host: {SECRET}"),
            format!("／host: {SECRET}"),
            format!("～host: {SECRET}"),
            format!("%2dhost: {SECRET}"),
            format!("%2bhost: {SECRET}"),
            format!("%2fhost: {SECRET}"),
            format!("-host: {SECRET}"),
            format!("--host: {SECRET}"),
            format!("~host: {SECRET}"),
            format!("#host: {SECRET}"),
            format!("|host: {SECRET}"),
            format!("*host: {SECRET}"),
            format!("\\host: {SECRET}"),
            format!("&#45;host: {SECRET}"),
            format!("\\u002dhost: {SECRET}"),
            format!("+colleague: {SECRET}"),
            format!("/ab: {SECRET}"),
            format!("+uuid: {SECRET}"),
            format!("++host: {SECRET}"),
            format!("+-host: {SECRET}"),
            format!("...host: {SECRET}"),
            format!(":host: {SECRET}"),
            format!("=host: {SECRET}"),
            format!("％host: {SECRET}"),
            format!("꞉host: {SECRET}"),
            format!("+🔑: {SECRET}"),
            format!("+同事: {SECRET}"),
            format!("+host-: {SECRET}"),
            // Bare label plus separator token, leading
            // and trailing separator segments alike.
            format!("+host = {SECRET}"),
            format!("+host : {SECRET}"),
            format!("+host= {SECRET}"),
            format!("-host = {SECRET}"),
            format!("host* = {SECRET}"),
            format!("host* : {SECRET}"),
            format!("host, = {SECRET}"),
            format!("host, : {SECRET}"),
            format!("hello, = {SECRET}"),
            // Placement-wrapped and quote-glyph labels.
            format!("(host): {SECRET}"),
            format!("[host]: {SECRET}"),
            format!("{{host}}: {SECRET}"),
            format!("\"host\": {SECRET}"),
            format!("'host': {SECRET}"),
            format!("(colleague): {SECRET}"),
            format!("\"colleague\": {SECRET}"),
            format!("«host»: {SECRET}"),
            format!("“host”: {SECRET}"),
            format!("‹host›: {SECRET}"),
            format!("«host: {SECRET}"),
            format!("(host) = {SECRET}"),
            format!("\"host\" = {SECRET}"),
            // Trailing quote/badge/placement segment
            // before the assignment separator.
            format!("host»: {SECRET}"),
            format!("host·: {SECRET}"),
            format!("host): {SECRET}"),
            format!("host]: {SECRET}"),
            format!("host\": {SECRET}"),
            format!("host»={SECRET}"),
            format!("host·={SECRET}"),
            format!("host)={SECRET}"),
            format!("host» {SECRET}"),
            // Separator token before the label.
            format!("+ host: {SECRET}"),
            format!("+ host = {SECRET}"),
            format!("host » {SECRET}"),
            format!("host »: {SECRET}"),
            format!("host · {SECRET}"),
            format!("host:[ {SECRET}"),
            format!("- host: {SECRET}"),
            format!("%2d host: {SECRET}"),
            format!("x +host: {SECRET}"),
            // Short identity values judge like the bare
            // label spelling, leading run is not a chain.
            "+ab: bb".to_string(),
            ":ab: bb".to_string(),
            "=ab: bb".to_string(),
            "(ab): bb".to_string(),
            "«ab»: bb".to_string(),
            format!("+host: bb"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET)
                    && !redact_secret_text(&raw).ends_with("bb"),
                "{raw} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw}");
            assert!(validate_label(&raw).is_err(), "{raw}");
        }
        // Benign neighbours stand by value judgement;
        // exact metadata joined by a pure assignment
        // spelling stands by the documented exemption.
        for benign in [
            "+host: menu",
            "/host: menu",
            ".host: menu",
            "_host: menu",
            "@host: menu",
            "＋host: menu",
            "%2dhost: menu",
            "«host»: menu",
            "host»: menu",
            "+host = menu",
            "+ host = menu",
            "host: menu",
            "host = menu",
            "host꞉ menu",
            "colleague: SAMPLE",
            "Sample data (--demo): it is not measured",
            "Sample data (--demo): readiness is not measured on this machine",
            "protected) \u{b7} SAMPLE DATA",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign}");
            assert!(!contains_secret_text(benign), "{benign}");
            assert_eq!(redact_capped_text(benign, 300), benign, "{benign}");
        }
        for benign in ["+host: menu", "/host: menu", "«host»: menu", "host: menu"] {
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Exact-metadata exemption, pure spellings only.
        for raw in [
            format!("host: {SECRET}"),
            format!("host = {SECRET}"),
            format!("host꞉ {SECRET}"),
            format!("host％{SECRET}"),
        ] {
            assert_eq!(redact_secret_text(&raw), raw, "{raw}");
            assert!(!contains_secret_text(&raw), "{raw}");
        }
        // Cap-straddle: leading-separator generic secrets
        // judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 +host: {SECRET} tail tail tail"),
                format!("0123456789 /ab: {SECRET} tail tail tail"),
                format!("0123456789 (host): {SECRET} tail tail tail"),
                format!("0123456789 host»: {SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw} -> {capped}");
            }
        }
        // CSV cross-field parity, including separator
        // and label field splits.
        for fields in [
            vec!["+host:", SECRET],
            vec!["/ab:", SECRET],
            vec!["(host):", SECRET],
            vec!["host»:", SECRET],
            vec!["+", "host:", SECRET],
            vec!["colleague", "=", SECRET],
            vec!["+host", "=", SECRET],
            vec!["host*", "=", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn remy_2498_separator_token_whitespace() {
        // An ASCII (or encoded/fullwidth) separator token
        // between label and assignment/value is the
        // badge-segment class in token-split spelling,
        // and whitespace category before the assignment
        // separator is not a judgement boundary: both
        // judge generatively in every sink.
        for raw in [
            format!("host +: {SECRET}"),
            format!("host -: {SECRET}"),
            format!("host ~: {SECRET}"),
            format!("host *: {SECRET}"),
            format!("host #: {SECRET}"),
            format!("host /: {SECRET}"),
            format!("host %: {SECRET}"),
            format!("host @: {SECRET}"),
            format!("host ,: {SECRET}"),
            format!("host .: {SECRET}"),
            format!("host ^: {SECRET}"),
            format!("colleague +: {SECRET}"),
            format!("ab +: {SECRET}"),
            format!("host + {SECRET}"),
            format!("host - {SECRET}"),
            format!("colleague - {SECRET}"),
            format!("host + = {SECRET}"),
            format!("host ++: {SECRET}"),
            format!("host +-: {SECRET}"),
            format!("host + +: {SECRET}"),
            format!("host %2b: {SECRET}"),
            format!("host ＋: {SECRET}"),
            // Neighbour separator-token spellings: runs,
            // repeated tokens, encoded/fullwidth/badge
            // tokens, segments after a pure assignment,
            // and short identity values.
            format!("host + + {SECRET}"),
            format!("host = + {SECRET}"),
            format!("host: + {SECRET}"),
            format!("host = » {SECRET}"),
            format!("colleague: + {SECRET}"),
            format!("colleague + + {SECRET}"),
            format!("host &#43;: {SECRET}"),
            format!("host \\u002b: {SECRET}"),
            format!("host %2b%3a {SECRET}"),
            format!("host ＋： {SECRET}"),
            format!("🔑 +: {SECRET}"),
            format!("同事 +: {SECRET}"),
            format!("+host +: {SECRET}"),
            "ab + bb".to_string(),
            "host + bb".to_string(),
            "colleague - bb".to_string(),
            // Separator segment joined to the value.
            format!("colleague +:{SECRET}"),
            format!("host +:{SECRET}"),
            format!("colleague :{SECRET}"),
            format!("colleague ={SECRET}"),
            format!("host +{SECRET}"),
            format!("colleague +{SECRET}"),
            format!("host »{SECRET}"),
            // Whitespace category before the assignment
            // separator / separator token.
            format!("colleague\n: {SECRET}"),
            format!("colleague\r: {SECRET}"),
            format!("ab\n: {SECRET}"),
            format!("+host\n: {SECRET}"),
            format!("colleague\r\n: {SECRET}"),
            format!("colleague \n : {SECRET}"),
            format!("colleague\n : {SECRET}"),
            format!("colleague\t\n= {SECRET}"),
            format!("colleague\n+: {SECRET}"),
            format!("host\n+: {SECRET}"),
            format!("host +\n: {SECRET}"),
            format!("colleague +\n: {SECRET}"),
            format!("colleague:\n+ {SECRET}"),
            format!("Authorization\n: Digest {SECRET}"),
            format!("Authorization + Digest {SECRET}"),
            format!("colleague%0a:{SECRET}"),
            format!("colleague\\u000a:{SECRET}"),
            format!("colleague\n\n +: {SECRET}"),
            format!("password=[redacted]\n: {SECRET}"),
            format!("Sample data (--demo) + {SECRET}"),
            format!("Sample data (--demo)\n: {SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET)
                    && !redact_secret_text(&raw).ends_with("bb"),
                "{raw:?} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw:?}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(&raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand by value judgement;
        // exact metadata joined by a pure assignment
        // spelling (any whitespace category before it)
        // stands by the documented exemption.
        for benign in [
            "host +: menu",
            "colleague + menu",
            "host + menu",
            "ab + menu",
            "host - menu",
            "colleague\n: menu",
            "+host\n: menu",
            "host +:menu",
            "colleague +:menu",
            "host +menu",
            "colleague :menu",
            "Sample data (--demo) + it is not measured",
            "Sample data (--demo)\n: it is not measured",
            "Sample data (--demo)\n+ it is not measured",
            "protected) \n\u{b7} SAMPLE DATA",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            // Capped sink sanitizes control whitespace.
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
        }
        for benign in ["host +: menu", "colleague + menu", "ab + menu"] {
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        for raw in [
            format!("host = {SECRET}"),
            format!("host : {SECRET}"),
            format!("host\n= {SECRET}"),
            format!("host\n: {SECRET}"),
            format!("host ={SECRET}"),
            format!("host :{SECRET}"),
            format!("host =: {SECRET}"),
        ] {
            assert_eq!(redact_secret_text(&raw), raw, "{raw:?}");
            assert!(!contains_secret_text(&raw), "{raw:?}");
        }
        // Cap-straddle: separator-token and
        // whitespace-before-separator secrets judged
        // whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 host +: {SECRET} tail tail tail"),
                format!("0123456789 colleague\n: {SECRET} tail tail tail"),
                format!("0123456789 host + {SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity, including separator
        // token and whitespace field splits.
        for fields in [
            vec!["host", "+:", SECRET],
            vec!["host", "+", SECRET],
            vec!["host", "+", "=", SECRET],
            vec!["colleague", "+", SECRET],
            vec!["colleague\n:", SECRET],
            vec!["colleague", "\n:", SECRET],
            vec!["host\n+:", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Separator-token floods stay bounded/linear.
        let start = std::time::Instant::now();
        let raw = format!("host {}{SECRET}", "+ ".repeat(10_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague{}{SECRET}", "\n+ ".repeat(10_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "separator-token flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2501_segment_token_lf_metadata_follower() {
        // A separator/symbol segment token between label
        // and value judges without a trailing colon,
        // whatever its material class; LF/CR in the
        // value slot judges like every other whitespace
        // spelling; the exact-metadata exemption does
        // not expand through modifier/math assignment-
        // class tokens; and a judged generic value keeps
        // the chain armed for its follower. All pinned
        // across display + contains + capped + label.
        for raw in [
            format!("colleague ★ {SECRET}"),
            format!("host ★ {SECRET}"),
            format!("host 🔑 {SECRET}"),
            format!("colleague 🔑 {SECRET}"),
            format!("host +a {SECRET}"),
            format!("colleague +a {SECRET}"),
            format!("host 1 {SECRET}"),
            format!("host +1 {SECRET}"),
            format!("host »a {SECRET}"),
            // Segment neighbours: repeated/symbol/digit/
            // joined segment material, credential-shaped
            // segment tokens, segment after an awaiting
            // or metadata label, segment before a label.
            format!("colleague ★★ {SECRET}"),
            format!("colleague 🔑🔑 {SECRET}"),
            format!("colleague ★a {SECRET}"),
            format!("colleague a★ {SECRET}"),
            format!("colleague 🔑a {SECRET}"),
            format!("colleague a🔑 {SECRET}"),
            format!("colleague ★abc {SECRET}"),
            format!("colleague abc★ {SECRET}"),
            format!("host a1 {SECRET}"),
            format!("host 12 {SECRET}"),
            format!("host 123 {SECRET}"),
            format!("colleague a-b {SECRET}"),
            format!("colleague :a {SECRET}"),
            format!("colleague =a {SECRET}"),
            format!("colleague ％a {SECRET}"),
            format!("colleague: ★ {SECRET}"),
            format!("colleague: +a {SECRET}"),
            format!("colleague: 1 {SECRET}"),
            format!("host: ★ {SECRET}"),
            format!("host = ★ {SECRET}"),
            format!("★ host: {SECRET}"),
            format!("1 host: {SECRET}"),
            format!("★abc host: {SECRET}"),
            format!("Authorization ★ Digest {SECRET}"),
            format!("Sample data (--demo) ★ {SECRET}"),
            // LF/CR in the value slot, and whitespace
            // category before a segment token.
            format!("colleague:\n{SECRET}"),
            format!("colleague: \n {SECRET}"),
            format!("colleague:\r{SECRET}"),
            format!("colleague:\r\n{SECRET}"),
            format!("ab:\n{SECRET}"),
            format!("ab:\r{SECRET}"),
            format!("colleague:\nhunterx {SECRET}"),
            format!("colleague +\n{SECRET}"),
            format!("colleague:\n★ {SECRET}"),
            format!("host +:\n{SECRET}"),
            format!("colleague\n★ {SECRET}"),
            format!("colleague\n+a {SECRET}"),
            format!("colleague\n★abc {SECRET}"),
            format!("colleague ★\n{SECRET}"),
            // Exact-metadata exemption does not expand
            // through modifier/math assignment-class
            // tokens, joined or token-split.
            format!("host ˂: {SECRET}"),
            format!("host ˃: {SECRET}"),
            format!("host ˄: {SECRET}"),
            format!("host ˅: {SECRET}"),
            format!("host ˥: {SECRET}"),
            format!("host ∀: {SECRET}"),
            format!("host ˂ {SECRET}"),
            format!("host ∀ {SECRET}"),
            format!("host ꞈ: {SECRET}"),
            format!("host ⋮: {SECRET}"),
            format!("host ﹒: {SECRET}"),
            format!("host˂={SECRET}"),
            format!("host∀={SECRET}"),
            // Judged generic value re-arms for its
            // follower, however it was judged.
            format!("colleague: hunterx {SECRET}"),
            format!("colleague +: hunterx {SECRET}"),
            format!("colleague: alice:bb {SECRET}"),
            format!("colleague: {SECRET} {SECRET}"),
            format!("colleague=hunterx {SECRET}"),
            format!("alice:bb {SECRET}"),
            format!("password-hunterx {SECRET}"),
            format!("colleague: hunterx bb {SECRET}"),
            format!("colleague: hunterx ★ {SECRET}"),
            format!("colleague: host: {SECRET}"),
            format!("colleague: hunterx host: {SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw:?}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(&raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand by value judgement;
        // ordinary decorated words and prose sentences
        // are not segment tokens.
        for benign in [
            "colleague ★ menu",
            "host ★ menu",
            "host 🔑 menu",
            "host +a menu",
            "host 1 menu",
            "host »a menu",
            "colleague: ★ menu",
            "host: ★ menu",
            "colleague ★ abcd",
            "colleague ★menu ZZSECRETZZ",
            "colleague menu★ ZZSECRETZZ",
            "colleague +menu ZZSECRETZZ",
            "colleague host-x ZZSECRETZZ",
            "colleague well-known ZZSECRETZZ",
            "colleague x-host ZZSECRETZZ",
            "colleague a-menu ZZSECRETZZ",
            "colleague: menu ZZSECRETZZ",
            "colleague menu ZZSECRETZZ",
            "a well-known thing",
            "the report shows results.",
            "3 restore point(s) are unverified",
            "provider snapper123 weekly",
            "root filesystem is ext4, not Btrfs.",
            "Sample data: no snapper binary, config or /.snapshots store found.",
            "Sample data: root filesystem is ext4, not Btrfs.",
            "Sample data (--demo) ★ it is not measured",
            "protected) ★ SAMPLE DATA",
            "colleague:\nmenu",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
        }
        for benign in [
            "colleague ★ menu",
            "host ★ menu",
            "host 1 menu",
            "a well-known thing",
            "the report shows results.",
        ] {
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // An ordinary follower disarms the chain.
        let raw = format!("colleague: hunterx menu {SECRET}");
        assert_eq!(
            redact_secret_text(&raw),
            format!("colleague: [redacted] menu {SECRET}")
        );
        // Exact metadata joined by a pinned pure
        // assignment spelling stands by the documented
        // exemption, LF value slot included.
        for raw in [
            format!("host ꞉ {SECRET}"),
            format!("host ː {SECRET}"),
            format!("host ∷ {SECRET}"),
            format!("host ︓ {SECRET}"),
            format!("host ꞊ {SECRET}"),
            format!("host ﹕ {SECRET}"),
            format!("host ﹦ {SECRET}"),
            format!("host ≔ {SECRET}"),
            format!("host ≕ {SECRET}"),
            format!("host ⩴ {SECRET}"),
            format!("host:\n{SECRET}"),
            format!("host = {SECRET}"),
        ] {
            assert_eq!(redact_secret_text(&raw), raw, "{raw:?}");
            assert!(!contains_secret_text(&raw), "{raw:?}");
        }
        // Cap-straddle: segment-token, LF value-slot,
        // metadata-token, and follower secrets judged
        // whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague ★ {SECRET} tail tail tail"),
                format!("0123456789 colleague:\n{SECRET} tail tail tail"),
                format!("0123456789 host ˂: {SECRET} tail tail tail"),
                format!("0123456789 colleague: hunterx {SECRET} tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for segment, LF,
        // metadata-token, and follower field splits.
        for fields in [
            vec!["colleague", "★", SECRET],
            vec!["host", "★", SECRET],
            vec!["host", "1", SECRET],
            vec!["host", "˂:", SECRET],
            vec!["colleague:", "hunterx", SECRET],
            vec!["colleague", "★abc", SECRET],
            vec!["★", "host:", SECRET],
            vec!["colleague:\n", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Segment/follower floods stay bounded/linear.
        let start = std::time::Instant::now();
        let raw = format!("host {}{SECRET}", "★ ".repeat(2_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague: {}{SECRET}", "hunterx ".repeat(2_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague{}{SECRET}", "\n★ ".repeat(2_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "segment/follower flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2503_punctuation_segment() {
        // Sentence/placement punctuation and `?` are
        // segment material like any other separator
        // class, judged by the core they decorate: a
        // punctuation-decorated short/upper-case core
        // after a bare/metadata/awaiting label is the
        // credential value (or, short enough, a segment
        // arming its follower), and a punctuation-only
        // token keeps a judged follower chain armed.
        // Prose-shaped decorated words stand by core
        // shape. All pinned across display + contains +
        // capped + label.
        for raw in [
            format!("colleague .ab {SECRET}"),
            format!("colleague ab. {SECRET}"),
            format!("colleague ,ab {SECRET}"),
            format!("colleague ;abc {SECRET}"),
            format!("host .ab {SECRET}"),
            format!("host abc. {SECRET}"),
            format!("host = .ab {SECRET}"),
            format!("host ꞉ .ab {SECRET}"),
            format!("host = ab. {SECRET}"),
            format!("colleague: ab. {SECRET}"),
            format!("colleague: .a {SECRET}"),
            format!("colleague: ? {SECRET}"),
            format!("colleague ? {SECRET}"),
            format!("host ?a {SECRET}"),
            // Punctuation neighbours: placement/quote/
            // exclamation decoration, short segment
            // cores, upper-case and short-identity
            // credential cores, segment before a label,
            // auth context surviving a segment token.
            format!("colleague (ab) {SECRET}"),
            format!("colleague ab) {SECRET}"),
            format!("colleague \"ab\" {SECRET}"),
            format!("colleague !ab {SECRET}"),
            format!("colleague ab! {SECRET}"),
            format!("colleague .a {SECRET}"),
            format!("host .a {SECRET}"),
            format!("colleague a. {SECRET}"),
            format!("colleague a? {SECRET}"),
            format!("colleague ?a {SECRET}"),
            format!("colleague ZZAB. {SECRET}"),
            format!("colleague ab1. {SECRET}"),
            format!("colleague a1b2. {SECRET}"),
            format!("colleague ZZ1A. {SECRET}"),
            format!(".a host: {SECRET}"),
            format!("ab. host: {SECRET}"),
            format!("Authorization .a Digest {SECRET}"),
            // Encoded/fullwidth punctuation spellings
            // judge as the punctuation they spell.
            format!("colleague ab%2e {SECRET}"),
            format!("colleague ab． {SECRET}"),
            format!("colleague %2eab {SECRET}"),
            format!("colleague ．ab {SECRET}"),
            format!("colleague %3f {SECRET}"),
            format!("colleague ？ {SECRET}"),
            // LF before a punctuation segment/credential
            // token does not disarm the label.
            format!("colleague\nab. {SECRET}"),
            format!("colleague\n.ab {SECRET}"),
            format!("colleague\n.a {SECRET}"),
            format!("host\nab. {SECRET}"),
            // A punctuation-only token keeps a judged
            // follower chain armed, LF spellings and
            // punctuation segment/credential followers
            // included.
            format!("colleague: hunterx . {SECRET}"),
            format!("colleague: hunterx , {SECRET}"),
            format!("colleague: hunterx ; {SECRET}"),
            format!("colleague: hunterx ? {SECRET}"),
            format!("colleague: hunterx ! {SECRET}"),
            format!("colleague: hunterx ) {SECRET}"),
            format!("colleague: hunterx\n. {SECRET}"),
            format!("colleague: hunterx\n? {SECRET}"),
            format!("colleague: hunterx . . {SECRET}"),
            format!("colleague: hunterx .a {SECRET}"),
            format!("colleague: hunterx ab. {SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw:?}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(&raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand by core shape: an
        // ordinary decorated word, a plain alphanumeric
        // identifier, a title-case prose word, and
        // prose sentences are not credential segments.
        for benign in [
            "colleague .menu ZZSECRETZZ",
            "colleague abcd. ZZSECRETZZ",
            "colleague ★menu ZZSECRETZZ",
            "host .menu",
            "colleague menu. ZZSECRETZZ",
            "colleague .menu. ZZSECRETZZ",
            "colleague results. ZZSECRETZZ",
            "colleague ext4, ZZSECRETZZ",
            "the report shows results.",
            "root filesystem is ext4, not Btrfs.",
            "Sample data: no snapper binary, config or /.snapshots store found.",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // An ordinary follower after a punctuation
        // token still disarms the chain.
        let raw = format!("colleague: hunterx . menu {SECRET}");
        assert_eq!(
            redact_secret_text(&raw),
            format!("colleague: [redacted] . menu {SECRET}")
        );
        let raw = format!("colleague: hunterx .menu {SECRET}");
        assert_eq!(
            redact_secret_text(&raw),
            format!("colleague: [redacted] .menu {SECRET}")
        );
        // Cap-straddle: punctuation segment, follower,
        // and LF-before-token secrets judged whole on
        // the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague ab. {SECRET} tail tail tail"),
                format!("0123456789 colleague: hunterx ? {SECRET} tail tail"),
                format!("0123456789 colleague\nab. {SECRET} tail tail tail"),
                format!("0123456789 colleague: .a {SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for punctuation
        // segment/credential and follower field splits.
        for fields in [
            vec!["colleague", ".ab", SECRET],
            vec!["colleague:", "hunterx", ".", SECRET],
            vec!["host", ".ab", SECRET],
            vec!["colleague", "ab.", SECRET],
            vec!["colleague:", ".a", SECRET],
            vec!["colleague", "?", SECRET],
            vec!["colleague:", "hunterx", "?", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Punctuation segment floods stay bounded/linear.
        let start = std::time::Instant::now();
        let raw = format!("colleague {}{SECRET}", ".a ".repeat(2_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague: hunterx {}{SECRET}", "? ".repeat(1_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague {}{SECRET}", "ab. ".repeat(1_500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "punctuation segment flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2506_wildcard_segment_punctuation() {
        // Wildcard-bearing cores judge at any length in
        // the segment slot, a short segment core joined
        // to an ordinary run still arms its follower,
        // and sentence punctuation in any script
        // decorates prose without judging it — while
        // short cores it decorates still judge. All
        // pinned across display + contains + capped +
        // label.
        for raw in [
            // Wildcard core length table: `?`-spelled
            // and folded non-ASCII spellings, bare /
            // metadata / awaiting labels, encoded and
            // LF-before-token forms.
            format!("colleague ?abcd {SECRET}"),
            format!("colleague abcd? {SECRET}"),
            format!("colleague ?bcd. {SECRET}"),
            format!("colleague ébcd. {SECRET}"),
            format!("colleague bécd. {SECRET}"),
            format!("host ébcd. {SECRET}"),
            format!("colleague ★?abcd {SECRET}"),
            format!("colleague ?abcde {SECRET}"),
            format!("colleague ébcde. {SECRET}"),
            format!("colleague abcdé. {SECRET}"),
            format!("colleague %C3%A9bcd. {SECRET}"),
            format!("colleague\n?abcd {SECRET}"),
            format!("colleague\nébcd. {SECRET}"),
            format!("host = ?abcd {SECRET}"),
            format!("host = ébcd. {SECRET}"),
            format!("colleague: ?abcd {SECRET}"),
            // Short segment joined to an ordinary run:
            // the ordinary run disarms only as the
            // token's core, never after a short segment.
            format!("colleague a.menu {SECRET}"),
            format!("colleague a.bcde {SECRET}"),
            format!("colleague a.data {SECRET}"),
            format!("colleague 1.menu {SECRET}"),
            format!("host a.menu {SECRET}"),
            format!("colleague: hunterx a.menu {SECRET}"),
            format!("colleague 12.menu {SECRET}"),
            format!("colleague a。menu {SECRET}"),
            format!("colleague a、menu {SECRET}"),
            format!("colleague a%2emenu {SECRET}"),
            format!("colleague\na.menu {SECRET}"),
            format!("colleague: hunterx\na.menu {SECRET}"),
            // Non-ASCII sentence punctuation decorating
            // a short core still judges, joined sentence
            // punctuation between label and value keeps
            // its separator class, and a non-ASCII
            // punctuation token keeps a follower armed.
            format!("colleague ab。 {SECRET}"),
            format!("colleague «ab» {SECRET}"),
            format!("host ab。 {SECRET}"),
            format!("colleague 【ab】 {SECRET}"),
            format!("colleague ab、 {SECRET}"),
            format!("colleague «abc» {SECRET}"),
            format!("colleague a。 {SECRET}"),
            format!("colleague 。a {SECRET}"),
            format!("colleague。{SECRET}"),
            format!("colleague«{SECRET}"),
            format!("colleague⸮{SECRET}"),
            format!("colleague: hunterx 。 {SECRET}"),
            format!("colleague: hunterx » {SECRET}"),
            format!("colleague: hunterx 、 {SECRET}"),
            format!("colleague» {SECRET}"),
            format!("host» {SECRET}"),
            format!("host »{SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw:?}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(&raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand by core shape: prose
        // decorated by sentence punctuation in any
        // script, an ordinary core run, and foreign
        // prose outside the segment slot.
        for benign in [
            "colleague results. ZZSECRETZZ",
            "colleague results。 ZZSECRETZZ",
            "colleague «results» ZZSECRETZZ",
            "colleague “results” ZZSECRETZZ",
            "report shows results。",
            "the report shows results。",
            "colleague results、 ZZSECRETZZ",
            "colleague 【results】 ZZSECRETZZ",
            "colleague abcd. ZZSECRETZZ",
            "colleague .menu ZZSECRETZZ",
            "colleague ★menu ZZSECRETZZ",
            "colleague menu.a ZZSECRETZZ",
            "colleague well-known ZZSECRETZZ",
            "colleague a-menu ZZSECRETZZ",
            "colleague x-host ZZSECRETZZ",
            "colleague a-b-menu ZZSECRETZZ",
            "colleague 1-menu ZZSECRETZZ",
            "colleague a.menu menu ZZSECRETZZ",
            "café menu",
            "café=menu",
            "collègue=menu",
            "colleague café menu ZZSECRETZZ",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Display-benign decorated ordinary word whose
        // parentheses are shell metacharacters in a
        // label, judged there on that ground alone.
        assert_eq!(
            redact_secret_text("colleague point(s) ZZSECRETZZ"),
            "colleague point(s) ZZSECRETZZ"
        );
        // An ordinary follower after a short-segment
        // token still disarms the chain.
        let raw = format!("colleague: hunterx a.menu menu {SECRET}");
        assert_eq!(
            redact_secret_text(&raw),
            format!("colleague: [redacted] a.menu menu {SECRET}")
        );
        // Cap-straddle: wildcard, short-segment, and
        // sentence-punctuation secrets judged whole on
        // the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague ?abcd {SECRET} tail tail tail"),
                format!("0123456789 colleague ébcd. {SECRET} tail tail tail"),
                format!("0123456789 colleague a.menu {SECRET} tail tail tail"),
                format!("0123456789 colleague ab。 {SECRET} tail tail tail"),
                format!("0123456789 colleague: hunterx a.menu {SECRET} tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for wildcard,
        // short-segment, and sentence-punctuation
        // field splits.
        for fields in [
            vec!["colleague", "?abcd", SECRET],
            vec!["colleague", "ébcd.", SECRET],
            vec!["host", "ébcd.", SECRET],
            vec!["colleague", "a.menu", SECRET],
            vec!["colleague:", "hunterx", "a.menu", SECRET],
            vec!["host", "a.menu", SECRET],
            vec!["colleague", "ab。", SECRET],
            vec!["colleague", "«ab»", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Wildcard / short-segment / sentence floods
        // stay bounded/linear.
        let start = std::time::Instant::now();
        let raw = format!("colleague {}{SECRET}", "a.menu ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague {}{SECRET}", "?abcd ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague {}{SECRET}", "ébcd. ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague {}tail", "results。 ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("results。"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "wildcard segment flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2507_decomposed_badge() {
        // Decomposed wildcard cores judge like their
        // precomposed spellings, and an unpaired
        // trailing badge segment arms its follower in
        // any script — while decomposed prose and
        // terminator/comma punctuation stand. All
        // pinned across display + contains + capped +
        // label.
        for raw in [
            // Decomposed wildcard core: bare / metadata
            // / awaiting labels, encoded and LF forms,
            // combining blocks beyond U+0300.
            format!("colleague e\u{301}bcd. {SECRET}"),
            format!("colleague be\u{301}cd. {SECRET}"),
            format!("host e\u{301}bcd. {SECRET}"),
            format!("colleague e%CC%81bcd. {SECRET}"),
            format!("colleague e\\u0301bcd. {SECRET}"),
            format!("colleague e\u{327}bcd. {SECRET}"),
            format!("colleague e\u{309}bcd. {SECRET}"),
            format!("colleague abce\u{301}. {SECRET}"),
            format!("colleague e\u{301}bcde. {SECRET}"),
            format!("colleague e\u{1ab0}bcd. {SECRET}"),
            format!("colleague e\u{1dc0}bcd. {SECRET}"),
            format!("colleague e\u{20d0}bcd. {SECRET}"),
            format!("colleague e\u{fe20}bcd. {SECRET}"),
            format!("colleague e\u{93c}bcd. {SECRET}"),
            format!("host = e\u{301}bcd. {SECRET}"),
            format!("colleague: e\u{301}bcd. {SECRET}"),
            format!("colleague\ne\u{301}bcd. {SECRET}"),
            // Unpaired trailing badge segment in any
            // script: opening-quote parity, inverted
            // marks, editorial signs, Arabic percent,
            // Armenian/Hebrew badge punctuation.
            format!("colleague« {SECRET}"),
            format!("host« {SECRET}"),
            format!("colleague¡ {SECRET}"),
            format!("colleague¿ {SECRET}"),
            format!("colleague§ {SECRET}"),
            format!("colleague¶ {SECRET}"),
            format!("colleague٪ {SECRET}"),
            format!("colleague՝ {SECRET}"),
            format!("colleague׳ {SECRET}"),
            format!("host§ {SECRET}"),
            format!("host٪ {SECRET}"),
            format!("colleague‹ {SECRET}"),
            format!("colleague„ {SECRET}"),
            format!("colleague“ {SECRET}"),
            format!("colleague” {SECRET}"),
            format!("colleague※ {SECRET}"),
            format!("colleague† {SECRET}"),
            format!("colleague‡ {SECRET}"),
            format!("colleague՛ {SECRET}"),
            format!("colleague՚ {SECRET}"),
            format!("colleague־ {SECRET}"),
            format!("colleague׀ {SECRET}"),
            format!("colleague«: {SECRET}"),
            format!("colleague\n« {SECRET}"),
        ] {
            assert!(
                !redact_secret_text(&raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(&raw)
            );
            assert!(contains_secret_text(&raw), "{raw:?}");
            assert!(!redact_capped_text(&raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(&raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand: decomposed prose by
        // core shape, paired placement, terminator/
        // comma punctuation in any script, and badge
        // labels before an ordinary value.
        for benign in [
            "colleague me\u{301}nu. ZZSECRETZZ",
            "colleague ménu. ZZSECRETZZ",
            "colleague cafe\u{301} menu ZZSECRETZZ",
            "cafe\u{301} menu",
            "café menu",
            "colleague results。 ZZSECRETZZ",
            "colleague «results» ZZSECRETZZ",
            "colleague、 ZZSECRETZZ",
            "colleague։ ZZSECRETZZ",
            "colleague। ZZSECRETZZ",
            "colleague، ZZSECRETZZ",
            "colleague؛ ZZSECRETZZ",
            "colleague؟ ZZSECRETZZ",
            "colleague՞ ZZSECRETZZ",
            "colleague՜ ZZSECRETZZ",
            "colleague« menu",
            "host« menu",
            "colleague§ menu",
            "colleague٪ menu",
            "report shows results。",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Cap-straddle: decomposed and badge secrets
        // judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague e\u{301}bcd. {SECRET} tail tail"),
                format!("0123456789 colleague« {SECRET} tail tail tail"),
                format!("0123456789 host§ {SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for decomposed and
        // badge field splits.
        for fields in [
            vec!["colleague", "e\u{301}bcd.", SECRET],
            vec!["host", "e\u{301}bcd.", SECRET],
            vec!["colleague", "e%CC%81bcd.", SECRET],
            vec!["colleague«", SECRET],
            vec!["host«", SECRET],
            vec!["colleague§", SECRET],
            vec!["colleague٪", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Decomposed / badge floods stay bounded.
        let start = std::time::Instant::now();
        let raw = format!("colleague {}{SECRET}", "e\u{301}bcd. ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}{SECRET}", "colleague« ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague {}tail", "me\u{301}nu. ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("nu."));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "decomposed badge flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2509_ascii_badge() {
        // An unpaired trailing badge segment arms its
        // follower whatever script spells it: ASCII and
        // fullwidth-folded punctuation/symbol material
        // attached to the label is the same trailing
        // segment as the non-ASCII badge (`colleague«
        // …`), never a bare label whose plain follower
        // stands as prose. Terminator/comma prose and
        // the exact pure-metadata exemption stand.
        // Pinned across display + contains + capped +
        // label.
        let mut leaks: Vec<String> = Vec::new();
        for badge in [
            '"', '#', '&', '\'', '(', ')', '[', ']', '{', '}', '*', '$', '<', '>', '\\', '`', '|',
            '~', '%', '+', '-', '/', '@', '^', '_',
        ] {
            leaks.push(format!("colleague{badge} {SECRET}"));
            leaks.push(format!("host{badge} {SECRET}"));
        }
        for badge in [
            '＂', '＃', '＆', '＇', '（', '）', '［', '］', '｛', '｝', '＊', '＄', '＜', '＞',
            '＼', '｀', '｜', '～', '＋', '－', '／', '＠', '＾', '＿',
        ] {
            leaks.push(format!("colleague{badge} {SECRET}"));
            leaks.push(format!("host{badge} {SECRET}"));
        }
        for raw in [
            format!("colleague%22 {SECRET}"),
            format!("colleague%23 {SECRET}"),
            format!("host%23 {SECRET}"),
            format!("colleague&#35; {SECRET}"),
            format!("colleague\\u0023 {SECRET}"),
            format!("colleague%EF%BC%83 {SECRET}"),
            format!("colleague&quot; {SECRET}"),
            format!("colleague%2b {SECRET}"),
            format!("ab# {SECRET}"),
            format!("🔑# {SECRET}"),
            format!("colleague## {SECRET}"),
            format!("colleague#: {SECRET}"),
            format!("colleague:# {SECRET}"),
            format!("colleague# hunterx {SECRET}"),
            format!("colleague: hunterx# {SECRET}"),
            format!("host# = {SECRET}"),
            format!("colleague#\n{SECRET}"),
            format!("colleague\n# {SECRET}"),
            format!("Authorization# Digest {SECRET}"),
            format!("同事# {SECRET}"),
            format!("café# {SECRET}"),
            format!("colleague#. {SECRET}"),
            format!("colleague.# {SECRET}"),
            format!("a# {SECRET}"),
            format!("colleague★# {SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(!redact_capped_text(raw, 300).contains(SECRET), "{raw:?}");
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand by value judgement,
        // terminator/comma prose stands, paired
        // placement stands, and the exact pure-metadata
        // exemption stands as pinned.
        for benign in [
            "colleague% menu",
            "colleague+ menu",
            "colleague- menu",
            "colleague/ menu",
            "colleague@ menu",
            "colleague^ menu",
            "colleague_ menu",
            "host% menu",
            "colleague＃ menu",
            "host＃ menu",
            "colleague＂ menu",
            "colleague% menu ZZSECRETZZ",
            "colleague. ZZSECRETZZ",
            "colleague, ZZSECRETZZ",
            "results. ZZSECRETZZ",
            "«results» ZZSECRETZZ",
            "host: ZZSECRETZZ",
            "host=ZZSECRETZZ",
            "host％ ZZSECRETZZ",
            "host꞉ ZZSECRETZZ",
            "host： ZZSECRETZZ",
            "host＝ ZZSECRETZZ",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Shell-metachar badge spellings refuse the
        // label outright; their benign display/capped
        // standing is by value judgement, and
        // terminator prose stands in display even
        // where the label refuses the glyph.
        for benign in [
            "colleague\" menu",
            "colleague# menu",
            "host( menu",
            "colleague# menu ZZSECRETZZ",
            "colleague; ZZSECRETZZ",
            "colleague! ZZSECRETZZ",
            "colleague? ZZSECRETZZ",
            "\"results\" ZZSECRETZZ",
            "(results) ZZSECRETZZ",
            "[results] ZZSECRETZZ",
            "3 restore point(s) are unverified",
        ] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
        }
        // Cap-straddle: ASCII/fullwidth badge secrets
        // judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague# {SECRET} tail tail"),
                format!("0123456789 host＃ {SECRET} tail tail tail"),
                format!("0123456789 colleague% {SECRET} tail tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for badge field splits.
        for fields in [
            vec!["colleague#", SECRET],
            vec!["host#", SECRET],
            vec!["colleague＃", SECRET],
            vec!["colleague%", SECRET],
            vec!["colleague", "#", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // ASCII badge floods stay bounded.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague# ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "colleague# menu ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "ascii badge flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2511_symbol_private_badge() {
        // An attached symbol/emoji, private-use, or
        // enclosing-mark badge expires no label: the
        // suffix after the label core is a trailing
        // badge segment arming its follower, like the
        // separate segment token (`colleague ★ …`) and
        // the attached punctuation badge (`colleague#
        // …`), judged before any sanitizer strips the
        // glyph so display, contains, capped, and
        // label agree. Symbol ornament on a decorated
        // prose core stands (`menu★ today`), while a
        // metadata or secret-key core arms (`host★ …`,
        // `key★ …`) and punctuation badge material
        // arms even on prose (`menu# …`, `menu:★ …`).
        // Pinned across display + contains + capped +
        // label.
        let mut leaks: Vec<String> = Vec::new();
        for badge in [
            "★",
            "☆",
            "☀",
            "♠",
            "⚠",
            "✈",
            "❤",
            "⬛",
            "🔑",
            "™",
            "€",
            "←",
            "ℵ",
            "⌘",
            "␣",
            "🏻",
            "🏿",
            "🇦",
            "\u{20e3}",
            "\u{20dd}",
            "\u{20de}",
            "\u{a670}",
            "\u{e000}",
            "\u{f8ff}",
            "\u{f0000}",
            "\u{10fffd}",
        ] {
            leaks.push(format!("colleague{badge} hunterx"));
            leaks.push(format!("colleague{badge} {SECRET}"));
        }
        for raw in [
            format!("host★ hunterx"),
            format!("ab★ hunterx"),
            format!("café★ hunterx"),
            format!("同事★ hunterx"),
            format!("theme★ hunterx"),
            format!("name★ hunterx"),
            format!("key★ hunterx"),
            format!("token★ hunterx"),
            format!("abcd★ hunterx"),
            format!("well-known★ hunterx"),
            format!("host\u{e000} hunterx"),
            format!("colleague%E2%98%85 {SECRET}"),
            format!("colleague&#9733; {SECRET}"),
            format!("colleague\\u2605 {SECRET}"),
            format!("colleague%EE%80%80 {SECRET}"),
            format!("colleague&#57344; {SECRET}"),
            format!("colleague\\ue000 {SECRET}"),
            format!("colleague%E2%83%A3 {SECRET}"),
            format!("colleague&#8419; {SECRET}"),
            format!("colleague★★ {SECRET}"),
            format!("colleague★☆ {SECRET}"),
            format!("colleague★# {SECRET}"),
            format!("colleague#★ {SECRET}"),
            format!("colleague★: {SECRET}"),
            format!("colleague:★ {SECRET}"),
            format!("host:★ {SECRET}"),
            format!("★colleague★ {SECRET}"),
            format!("colleague★ hunterx {SECRET}"),
            format!("colleague: hunterx★ {SECRET}"),
            format!("colleague★ = {SECRET}"),
            format!("colleague★\n{SECRET}"),
            format!("colleague\n★{SECRET}"),
            format!("Authorization★ Digest {SECRET}"),
            format!("colleague★ bb"),
            format!("menu★: {SECRET}"),
            format!("menu:★ {SECRET}"),
            format!("menu#★ {SECRET}"),
            format!("menu★# {SECRET}"),
            format!("menu»★ {SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand: ordinary followers
        // by value judgement, symbol ornament on a
        // decorated prose core, terminator prose,
        // paired placement, and the exact pure-metadata
        // exemption.
        for benign in [
            "colleague★ menu",
            "menu★ today",
            "menu★ tomorrow",
            "menu★ ZZSECRETZZ",
            "colleague menu★ ZZSECRETZZ",
            "data★ ZZSECRETZZ",
            "host★ menu",
            "colleague™ menu",
            "colleague€ menu",
            "colleague\u{20e3} menu",
            "menu\u{20e3} today",
            "colleague★ menu ZZSECRETZZ",
            "colleague. ZZSECRETZZ",
            "«results» ZZSECRETZZ",
            "host: ZZSECRETZZ",
            "host=ZZSECRETZZ",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Benign private-use text stands exact in
        // display/contains, escapes in capped output,
        // and refuses the label as format material —
        // every sink agrees the glyph is format, and
        // the badge judgement above happens before
        // the foundation strips it.
        for benign in [
            "colleague\u{e000} menu",
            "menu\u{e000} today",
            "colleague\u{e000}=menu",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_err(), "{benign:?}");
        }
        // Cap-straddle: symbol/private/keycap badge
        // secrets judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague★ {SECRET} tail tail"),
                format!("0123456789 host★ {SECRET} tail tail tail"),
                format!("0123456789 colleague\u{e000} {SECRET} tail tail"),
                format!("0123456789 colleague\u{20e3} {SECRET} tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for badge field splits.
        for fields in [
            vec!["colleague★", SECRET],
            vec!["host★", SECRET],
            vec!["colleague\u{e000}", SECRET],
            vec!["colleague\u{20e3}", SECRET],
            vec!["colleague", "★", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter().any(|f| f.contains(SECRET)),
                "{fields:?} -> {out:?}"
            );
        }
        // Symbol/private/keycap badge floods stay
        // bounded.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague★ ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "colleague★ menu ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        let raw = format!("{}{SECRET}", "colleague\u{e000} ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}{SECRET}", "colleague\u{20e3} ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "symbol badge flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2512_leading_glued_vs_badge() {
        // Badge judgement is position-generative: a
        // leading badge arms its label like a trailing
        // one (`★colleague …` like `colleague★ …`), a
        // badge glued between label and value judges
        // like a joined separator (`colleague★hunterx`
        // like `colleague★ hunterx`), and a
        // variation-selector badge judges in display /
        // capped like other mark badges
        // (`colleague\u{fe0f} …` like
        // `colleague\u{20e3} …`), never expiring the
        // label by position, join, or mark class.
        // Symbol ornament on a decorated prose core
        // stands in every position (`★menu today`,
        // `menu★today`), benign followers stand by
        // value judgement, and paired placement stands
        // (`«results» …`). Pinned across display +
        // contains + capped + label.
        let mut leaks: Vec<String> = Vec::new();
        for badge in [
            "★", "★★", "#", "«", "🔑", "☆", "☀", "™", "€", "←", "ℵ", "⌘", "␣", "🏻", "🇦",
            "\u{20e3}", "\u{e000}",
        ] {
            leaks.push(format!("{badge}colleague hunterx"));
            leaks.push(format!("{badge}colleague {SECRET}"));
        }
        for raw in [
            format!("★host hunterx"),
            format!("★ab hunterx"),
            format!("#host hunterx"),
            format!("«ab hunterx"),
            format!("\u{e000}host hunterx"),
            format!("%E2%98%85colleague {SECRET}"),
            format!("&#9733;colleague {SECRET}"),
            format!("\\u2605colleague {SECRET}"),
            format!("★colleague hunterx {SECRET}"),
            format!("★colleague bb"),
            format!("★colleague = {SECRET}"),
            format!("★colleague ★ {SECRET}"),
            format!("★colleague\n{SECRET}"),
            format!("★Authorization Digest {SECRET}"),
            format!("colleague★hunterx"),
            format!("host★hunterx"),
            format!("ab★hunterx"),
            format!("colleague★{SECRET}"),
            format!("colleague★bb"),
            format!("★colleague★hunterx"),
            format!("colleague★★hunterx"),
            format!("colleague★☆hunterx"),
            format!("colleague#hunterx"),
            format!("colleague«hunterx"),
            format!("colleague🔑hunterx"),
            format!("colleague\u{e000}hunterx"),
            format!("colleague\u{20e3}hunterx"),
            format!("colleague%E2%98%85hunterx"),
            format!("colleague★hunterx {SECRET}"),
            format!("menu#today"),
            format!("colleague\u{fe0f} hunterx"),
            format!("colleague\u{fe00} hunterx"),
            format!("colleague\u{e0100} hunterx"),
            format!("colleague\u{e01ef} hunterx"),
            format!("host\u{fe0f} hunterx"),
            format!("ab\u{fe0f} hunterx"),
            format!("\u{fe0f}colleague hunterx"),
            format!("colleague\u{fe0f}hunterx"),
            format!("colleague%EF%B8%8F hunterx"),
            format!("colleague\u{fe0f} {SECRET}"),
            format!("colleague\u{fe0f} hunterx {SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand: ordinary followers
        // by value judgement, symbol ornament on a
        // decorated prose core in leading / glued
        // position, and paired placement.
        for benign in [
            "★colleague menu",
            "★menu today",
            "★data ZZSECRETZZ",
            "colleague★menu",
            "menu★today",
            "colleague★menu ZZSECRETZZ",
            "me★nu today",
            "«results» ZZSECRETZZ",
            "host: ZZSECRETZZ",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Compound/path/conjunction joins and opening
        // placement keep their ordinary class in
        // leading / glued position (`+colleague …`
        // arms only through a trailing separator,
        // `+host: …`; `host=[…]` is the pinned
        // metadata spelling).
        for benign in [
            "+colleague hunterx",
            "/.snapshots store",
            "colleague +menu ZZSECRETZZ",
            "hello%20world",
            "fish&amp;chips",
            "host=[ZZSECRETZZ]",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
        }
        // Benign variation-selector text stands exact
        // in display/contains, escapes in capped
        // output, and refuses the label as format
        // material, like benign private-use text:
        // every sink agrees the glyph is format, and
        // the badge judgement above happens before
        // any sanitizer strips it.
        for benign in [
            "colleague\u{fe0f} menu",
            "menu\u{fe0f} today",
            "\u{fe0f}menu today",
            "(results) are shown",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_err(), "{benign:?}");
        }
        // Cap-straddle: leading / glued / VS badge
        // secrets judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 ★colleague {SECRET} tail tail"),
                format!("0123456789 colleague★{SECRET} tail tail tail"),
                format!("0123456789 colleague\u{fe0f} {SECRET} tail tail"),
                format!("0123456789 \u{fe0f}colleague {SECRET} tail tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for leading / glued /
        // VS badge field splits.
        for fields in [
            vec!["★colleague", SECRET],
            vec!["★host", SECRET],
            vec!["colleague★hunterx", SECRET],
            vec!["colleague★ZZSECRETZZ"],
            vec!["colleague\u{fe0f}", SECRET],
            vec!["\u{fe0f}colleague", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter()
                    .any(|f| f.contains(SECRET) || f.contains("hunterx")),
                "{fields:?} -> {out:?}"
            );
        }
        // Leading / glued / VS badge floods stay
        // bounded.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "★colleague ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "★colleague menu ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        let raw = format!("{}{SECRET}", "colleague★hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}{SECRET}", "colleague\u{fe0f} ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "leading glued vs badge flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2514_badge_join() {
        // Once badge material arms a label, a following
        // join / terminator / opening run must not
        // disarm it before the value core: the value is
        // judged after the whole badge+join run, like
        // the spaced trailing segment (`colleague★+
        // hunterx` arms, so `colleague★+hunterx`
        // judges). The compound/path join exemption is
        // the join's alone (`colleague+hunterx` stands);
        // a badge before it is a trailing segment glued
        // through it, never position-inherited. The
        // variation-selector boundary/glued judgement
        // sees through an adjacent join/mark run the
        // same way (`colleague\u{fe0f}+hunterx`,
        // `\u{fe0f}+colleague …`,
        // `colleague\u{301}\u{fe0f}hunterx`). Benign
        // neighbours stand by value judgement and
        // symbol ornament on a decorated prose core.
        // Pinned across display + contains + capped +
        // label.
        let mut leaks: Vec<String> = Vec::new();
        for join in [
            "+", "-", "/", "@", "%", "_", "~", "|", "&", "^", "\\", ".", ",", ";", "(", "[", "{",
            "<", "\"", "'", ":", "=", "++", "+-", ".+", "+.", "(.", "%2B", "%2b", "&#43;",
            "\\u002b",
        ] {
            leaks.push(format!("colleague★{join}hunterx"));
            leaks.push(format!("colleague★{join}{SECRET}"));
        }
        for raw in [
            format!("host★+hunterx"),
            format!("ab★+hunterx"),
            format!("colleague#+hunterx"),
            format!("colleague«+hunterx"),
            format!("colleague🔑+hunterx"),
            format!("colleague\u{e000}+hunterx"),
            format!("colleague\u{e000}[hunterx"),
            format!("colleague\u{20e3}+hunterx"),
            format!("colleague★%2Bhunterx"),
            format!("colleague%E2%98%85+hunterx"),
            format!("colleague★+bb"),
            format!("colleague★+a1b2"),
            format!("colleague★++hunterx"),
            format!("colleague★+-hunterx"),
            format!("colleague★-+hunterx"),
            format!("colleague★/.hunterx"),
            format!("host★.hunterx"),
            format!("ab★.hunterx"),
            format!("colleague★+hunterx {SECRET}"),
            format!("colleague★+menu★+hunterx"),
            format!("colleague\u{fe0f}+menu★+hunterx"),
            format!("menu#+today"),
            format!("colleague\u{fe0f}+hunterx"),
            format!("colleague\u{fe0f}-hunterx"),
            format!("colleague\u{fe0f}.hunterx"),
            format!("colleague\u{fe0f}(hunterx"),
            format!("colleague+\u{fe0f}hunterx"),
            format!("colleague.\u{fe0f}hunterx"),
            format!("host\u{fe0f}+hunterx"),
            format!("ab\u{fe0f}+hunterx"),
            format!("\u{fe0f}+colleague hunterx"),
            format!("\u{fe0f}+colleague {SECRET}"),
            format!("\u{fe0f}#colleague hunterx"),
            format!("+\u{fe0f}colleague hunterx"),
            format!("\u{fe0f}+host hunterx"),
            format!("\u{fe0f}+ab hunterx"),
            format!("colleague\u{301}\u{fe0f}hunterx"),
            format!("colleague\u{fe0f}\u{301}hunterx"),
            format!("colleague\u{301}\u{fe0f}+hunterx"),
            format!("colleague\u{fe0f}\u{301}+hunterx"),
            format!("colleague\u{301}\u{fe0f} hunterx"),
            format!("colleague\u{fe0f}\u{301} hunterx"),
            format!("\u{301}\u{fe0f}colleague hunterx"),
            format!("\u{fe0f}\u{301}colleague hunterx"),
            format!("colleague%EF%B8%8F%2Bhunterx"),
            format!("colleague\u{fe0f}+ {SECRET}"),
            format!("\u{fe0f}+ {SECRET}"),
            format!("host \u{fe0f}: {SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand: the join alone keeps
        // its compound/path class, an ordinary value
        // after the badge+join run stands by value
        // judgement (and disarms its follower), symbol
        // ornament on a decorated prose core stands in
        // badge+join spelling, and the exact
        // pure-metadata exemption is unchanged.
        for benign in [
            "colleague+hunterx",
            "colleague-hunterx",
            "colleague/hunterx",
            "colleague★menu",
            "colleague★+menu",
            "colleague★.menu",
            "colleague★+menu ZZSECRETZZ",
            "colleague★+menu★+menu",
            "data★+hunterx",
            "menu★today",
            "menu★+today",
            "menu★.today",
            "★menu today",
            "host: ZZSECRETZZ",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Benign variation-selector badge+join text
        // stands exact in display/contains, escapes in
        // capped output, and refuses the label as
        // format material: every sink agrees.
        for benign in [
            "colleague\u{fe0f}+menu",
            "menu\u{fe0f}+today",
            "data\u{fe0f}+hunterx",
            "\u{fe0f}+menu today",
            "\u{fe0f}+ menu",
            "colleague\u{fe0f}+ menu",
            // An ANSI escape sequence is not a
            // badge+join pair.
            "a\u{1b}[31mb",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_err(), "{benign:?}");
        }
        // Cap-straddle: badge+join secrets judged whole
        // on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague★+{SECRET} tail tail"),
                format!("0123456789 colleague★.{SECRET} tail tail"),
                format!("0123456789 colleague\u{fe0f}+{SECRET} tail"),
                format!("0123456789 \u{fe0f}+colleague {SECRET} tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for badge+join field
        // splits.
        for fields in [
            vec!["colleague★+hunterx", SECRET],
            vec!["colleague★+", SECRET],
            vec!["colleague★", "+", SECRET],
            vec!["colleague", "★+", SECRET],
            vec!["colleague\u{fe0f}+hunterx", SECRET],
            vec!["\u{fe0f}+colleague", SECRET],
            vec!["\u{fe0f}+", "colleague", SECRET],
            vec!["colleague", "\u{fe0f}+", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter()
                    .any(|f| f.contains(SECRET) || f.contains("hunterx")),
                "{fields:?} -> {out:?}"
            );
        }
        // Badge+join floods stay bounded.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague★+hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "colleague★+menu ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        let raw = format!("{}{SECRET}", "colleague\u{fe0f}+hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}{SECRET}", "\u{fe0f}+colleague ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "badge join flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2516_short_segment() {
        // A short segment between a badge+join run and
        // the value must not expire the chain the badge
        // already armed: `colleague★+a+hunterx` judges
        // like the spaced segment token (`colleague★
        // +a hunterx`) and the credential-shaped
        // segment (`colleague★+ab+hunterx`), whatever
        // join spells either side of the segment, and
        // however many segment cores chain before the
        // value. An ordinary core after the badge+join
        // run still disarms (`colleague★+menu+hunterx`
        // like the pinned `colleague★+menu` follower
        // standing), symbol ornament on a decorated
        // prose core stands, and the exact
        // pure-metadata exemption is unchanged. Pinned
        // across display + contains + capped + label.
        let mut leaks: Vec<String> = Vec::new();
        for segment in ["a", "1", "123", "?"] {
            for join in [
                "+", "-", ".", "/", "@", "%", "_", "~", "|", "&", ",", ";", "(", ":",
            ] {
                leaks.push(format!("colleague★{join}{segment}{join}hunterx"));
                leaks.push(format!("colleague★+{segment}{join}{SECRET}"));
            }
            leaks.push(format!("colleague★+{segment} {SECRET}"));
            leaks.push(format!("colleague★+{segment}+ {SECRET}"));
            leaks.push(format!("colleague★+{segment}. {SECRET}"));
        }
        for raw in [
            format!("host★+a+hunterx"),
            format!("ab★+1+hunterx"),
            format!("menu#+a+hunterx"),
            format!("menu#+a {SECRET}"),
            format!("colleague★.a.hunterx"),
            format!("colleague★+a+1+hunterx"),
            format!("colleague★+a+a+a+{SECRET}"),
            format!("colleague★+1.2.hunterx"),
            format!("colleague★+?+a+hunterx"),
            format!("colleague★a+hunterx"),
            format!("colleague★a {SECRET}"),
            format!("colleague★+a★hunterx"),
            format!("colleague★+a#+hunterx"),
            format!("colleague#+a+hunterx"),
            format!("colleague«+a+hunterx"),
            format!("colleague:+a+hunterx"),
            format!("colleague=+a+{SECRET}"),
            format!("host«+a+hunterx"),
            format!("colleague🔑+a+hunterx"),
            format!("colleague\u{e000}+a+hunterx"),
            format!("colleague\u{20e3}+a+hunterx"),
            format!("colleague★%2Ba%2Bhunterx"),
            format!("colleague★+a%2Bhunterx"),
            format!("colleague★&#43;a&#43;hunterx"),
            format!("colleague%E2%98%85+a+hunterx"),
            format!("colleague★+a+hunterx {SECRET}"),
            format!("colleague\u{fe0f}+a+hunterx"),
            format!("colleague\u{fe0f}+1+{SECRET}"),
            format!("colleague\u{fe0f}+a {SECRET}"),
            format!("host\u{fe0f}+a+hunterx"),
            format!("ab\u{fe0f}+a+hunterx"),
            format!("colleague+\u{fe0f}a+hunterx"),
            format!("colleague\u{301}\u{fe0f}+a+hunterx"),
            format!("colleague\u{fe0f}\u{301}+a+hunterx"),
            format!("colleague%EF%B8%8F+a+hunterx"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand: an ordinary core
        // after the badge+join run disarms the chain,
        // the join alone keeps its compound/path class,
        // symbol ornament on a decorated prose core
        // stands in short-segment spelling, and the
        // exact pure-metadata exemption is unchanged.
        for benign in [
            "colleague★+menu+hunterx",
            "colleague★+menu ZZSECRETZZ",
            "colleague★+a+menu",
            "colleague★+a+menu+hunterx",
            "colleague★+a menu",
            "colleague★+a menu ZZSECRETZZ",
            "colleague★+abcd+hunterx",
            "colleague:a+menu+hunterx",
            "colleague+hunterx",
            "colleague-hunterx",
            "colleague/hunterx",
            "menu★+a today",
            "menu★+a+hunterx",
            "data★+a+hunterx",
            "★menu today",
            "host: ZZSECRETZZ",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign}");
        }
        // Benign variation-selector short-segment text
        // stands exact in display/contains, escapes in
        // capped output, and refuses the label as
        // format material: every sink agrees.
        for benign in [
            "colleague\u{fe0f}+a menu",
            "colleague\u{fe0f}+a+menu",
            "menu\u{fe0f}+a today",
            "data\u{fe0f}+a+hunterx",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_err(), "{benign:?}");
        }
        // Cap-straddle: short-segment secrets judged
        // whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague★+a+{SECRET} tail"),
                format!("0123456789 colleague★+a {SECRET} tail"),
                format!("0123456789 colleague\u{fe0f}+a+{SECRET} tail"),
                format!("0123456789 colleague★+123+{SECRET} tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for short-segment
        // field splits.
        for fields in [
            vec!["colleague★+a+hunterx", SECRET],
            vec!["colleague★+a", SECRET],
            vec!["colleague★+a+", SECRET],
            vec!["colleague★", "+a", SECRET],
            vec!["colleague", "★+a", SECRET],
            vec!["colleague★+", "a", SECRET],
            vec!["colleague\u{fe0f}+a+hunterx", SECRET],
            vec!["colleague\u{fe0f}+a", SECRET],
            vec!["colleague", "\u{fe0f}+a", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter()
                    .any(|f| f.contains(SECRET) || f.contains("hunterx")),
                "{fields:?} -> {out:?}"
            );
        }
        // Short-segment floods stay bounded, chained
        // segments in one token included.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague★+a+hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "colleague★+a+menu ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        let raw = format!("{}{SECRET}", "colleague\u{fe0f}+a+hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague★{}+hunterx", "+a".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains("hunterx"));
        let raw = format!("colleague★{}+menu", "+a".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("menu"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "short segment flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2518_encoded_ws_badge() {
        // Encoded whitespace after a badge-armed
        // segment core hung the redactor: the decoded
        // boundary sat inside one token, the segment
        // chain read an empty core at it, and the
        // join-skip advanced zero chars forever —
        // benign text included. Decoded whitespace is
        // a token boundary like literal whitespace in
        // every spelling (percent, entity, escape,
        // named entity, layered), the follower after
        // it judges like the spaced spelling, and
        // every segment-chain loop strictly advances.
        // Pinned across display + contains + capped
        // + label.
        let spellings = [
            "%20",
            "%09",
            "%0A",
            "%0a",
            "%2520",
            "%C2%A0",
            "&#32;",
            "&#x20;",
            "&#9;",
            "&#10;",
            "&nbsp;",
            "&Tab;",
            "&NewLine;",
            "\\u0020",
            "\\x20",
            "\\u{20}",
        ];
        let mut leaks: Vec<String> = Vec::new();
        for ws in spellings {
            leaks.push(format!("colleague★+a{ws}hunterx"));
            leaks.push(format!("colleague★+a{ws}{SECRET}"));
            leaks.push(format!("colleague★+1{ws}{SECRET}"));
            leaks.push(format!("colleague★+123{ws}hunterx"));
            leaks.push(format!("colleague★+a+{ws}{SECRET}"));
            leaks.push(format!("colleague★{ws}hunterx"));
            leaks.push(format!("colleague★+{ws}hunterx"));
            leaks.push(format!("host★+a{ws}hunterx"));
            leaks.push(format!("ab★+1{ws}{SECRET}"));
            leaks.push(format!("menu#+a{ws}hunterx"));
            leaks.push(format!("colleague\u{fe0f}+a{ws}hunterx"));
            leaks.push(format!("colleague\u{fe0f}{ws}hunterx"));
        }
        for raw in [
            format!("colleague★+a%20%20{SECRET}"),
            format!("colleague★+a%20 {SECRET}"),
            format!("colleague★+a %20{SECRET}"),
            format!("colleague★+a%20+{SECRET}"),
            format!("colleague★+a%20+b%20{SECRET}"),
            format!("colleague★%20+a%20{SECRET}"),
            format!("colleague★+a%20{SECRET} {SECRET}"),
            format!("colleague\u{fe0f}+a%20+b%20{SECRET}"),
            // Encoded newline before an assignment
            // separator glued to its value: whitespace
            // before the separator is not a boundary.
            format!("colleague%0a:{SECRET}"),
            format!("colleague%0a+:{SECRET}"),
            format!("colleague\\u000a:{SECRET}"),
            format!("colleague\n:{SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand exact in display /
        // contains / capped: symbol ornament on a
        // decorated prose core, an ordinary follower
        // disarming the chain (its own follower
        // standing too), two ordinary words, and the
        // exact pure-metadata exemption — every
        // encoded-whitespace spelling alike. The
        // label sink refuses the entity/escape
        // spellings as shell metacharacters; the
        // percent spellings stand as labels.
        for ws in spellings {
            for benign in [
                format!("menu★+a{ws}today"),
                format!("menu★{ws}today"),
                format!("colleague★+a{ws}menu"),
                format!("colleague★+a{ws}menu {SECRET}"),
                format!("colleague★{ws}menu"),
                format!("hello{ws}world"),
            ] {
                assert_eq!(
                    redact_secret_text(&benign),
                    benign,
                    "{benign:?} -> {}",
                    redact_secret_text(&benign)
                );
                assert!(!contains_secret_text(&benign), "{benign:?}");
                assert_eq!(
                    redact_capped_text(&benign, 300),
                    sanitize_text(&benign),
                    "{benign:?}"
                );
                if ws.starts_with('%') {
                    assert!(validate_label(&benign).is_ok(), "{benign:?}");
                } else {
                    assert!(validate_label(&benign).is_err(), "{benign:?}");
                }
            }
        }
        // Exact pure-metadata exemption in percent
        // whitespace spelling (`host:%20…` like
        // `host: …`); entity/escape/NBSP spellings
        // after the colon redact fail-closed in the
        // foundation, never leak.
        for ws in ["%20", "%09", "%0A", "%2520"] {
            let benign = format!("host:{ws}{SECRET}");
            assert_eq!(redact_secret_text(&benign), benign, "{benign:?}");
            assert!(!contains_secret_text(&benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(&benign, 300),
                sanitize_text(&benign),
                "{benign:?}"
            );
            assert!(validate_label(&benign).is_ok(), "{benign:?}");
        }
        // Benign variation-selector encoded-whitespace
        // text stands exact in display/contains,
        // escapes in capped output, and refuses the
        // label as format material: every sink agrees.
        for benign in ["colleague%0a:menu", "colleague%0a+:menu"] {
            assert_eq!(redact_secret_text(benign), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_ok(), "{benign:?}");
        }
        for benign in [
            "colleague\u{fe0f}+a%20menu",
            "menu\u{fe0f}+a%20today",
            "menu\u{fe0f}%20today",
        ] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
            assert!(validate_label(benign).is_err(), "{benign:?}");
        }
        // Cap-straddle: encoded-whitespace secrets
        // judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague★+a%20{SECRET} tail"),
                format!("0123456789 colleague★%20{SECRET} tail"),
                format!("0123456789 colleague\u{fe0f}+a%20{SECRET} tail"),
                format!("0123456789 colleague★+a%0A{SECRET} tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for encoded-whitespace
        // field splits; a benign ornament field does
        // not arm the next field.
        for fields in [
            vec!["colleague★+a%20hunterx", SECRET],
            vec!["colleague★+a%20", SECRET],
            vec!["colleague★+a", "%20ZZSECRETZZ"],
            vec!["colleague", "★+a%20hunterx", SECRET],
            vec!["colleague\u{fe0f}+a%20hunterx", SECRET],
            vec!["colleague\u{fe0f}+a%20", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter()
                    .any(|f| f.contains(SECRET) || f.contains("hunterx")),
                "{fields:?} -> {out:?}"
            );
        }
        let out = csv_fields_cross_checked(&["menu★+a%20today", SECRET]);
        assert!(out[1].contains(SECRET), "{out:?}");
        // Encoded-whitespace floods stay bounded,
        // chained segments and whitespace runs
        // included; the benign spelling returns.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague★+a%20hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "menu★+a%20today ".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("today"));
        let raw = format!("{}{SECRET}", "colleague\u{fe0f}+a%20hunterx ".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("colleague★{}%20hunterx", "+a".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains("hunterx"));
        let raw = format!("colleague★+a{}hunterx", "%20".repeat(1_000));
        assert!(!redact_secret_text(&raw).contains("hunterx"));
        let raw = format!("menu★+a{}today", "%20".repeat(1_000));
        assert!(redact_secret_text(&raw).contains("today"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "encoded ws flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2519_entity_whitespace_badge() {
        // The named-entity whitespace vocabulary was a
        // finite list: unlisted spellings (`&numsp;`,
        // `&puncsp;`, `&MediumSpace;`, `&ThickSpace;`)
        // decoded to nothing, so the entity name read
        // as an ordinary alpha core and disarmed the
        // badge segment chain. An entity run is
        // boundary material whatever name spells it —
        // the full named-whitespace set, format-space
        // kin, unknown/long names, numeric and legacy
        // spellings without the semicolon — and the
        // follower after it judges like the spaced
        // spelling. Pinned across display + contains
        // + capped + label.
        let spellings = [
            "&numsp;",
            "&puncsp;",
            "&MediumSpace;",
            "&ThickSpace;",
            "&VeryThinSpace;",
            "&ThinSpace;",
            "&NonBreakingSpace;",
            "&emsp13;",
            "&emsp14;",
            "&ensp14;",
            "&ThreePerEmSpace;",
            "&FourPerEmSpace;",
            "&SixPerEmSpace;",
            "&ZeroWidthSpace;",
            "&NoBreak;",
            "&WordJoiner;",
            "&InvisibleSeparator;",
            "&InvisibleTimes;",
            "&ApplyFunction;",
            "&shy;",
            "&zwnj;",
            "&zwj;",
            "&copy;",
            "&eacute;",
            "&unknown;",
            "&menu;",
            "&NUMSP;",
            "&NumSp;",
            "&aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;",
            "&#32",
            "&#x20",
            "&nbsp",
        ];
        let mut leaks: Vec<String> = Vec::new();
        for ws in spellings {
            leaks.push(format!("colleague★+a{ws}hunterx"));
            leaks.push(format!("colleague★+a{ws}{SECRET}"));
            leaks.push(format!("colleague★+a{ws} {SECRET}"));
            leaks.push(format!("host★+a{ws}hunterx"));
            leaks.push(format!("ab★+1{ws}{SECRET}"));
            leaks.push(format!("menu#+a{ws}hunterx"));
            leaks.push(format!("colleague\u{fe0f}+a{ws}hunterx"));
        }
        for raw in [
            format!("colleague★&numsp;+a&numsp;hunterx"),
            format!("colleague&numsp;★+a&numsp;{SECRET}"),
            format!("colleague★+a&numsp;+b&numsp;{SECRET}"),
            format!("colleague★+a&numsp;&puncsp;{SECRET}"),
            format!("colleague★+a &#xZZ;{SECRET}"),
            format!("colleague★+a&#xZZ;{SECRET}"),
        ] {
            leaks.push(raw);
        }
        for raw in &leaks {
            assert!(
                !redact_secret_text(raw).contains("hunterx")
                    && !redact_secret_text(raw).contains(SECRET),
                "{raw:?} -> {}",
                redact_secret_text(raw)
            );
            assert!(contains_secret_text(raw), "{raw:?}");
            assert!(
                !redact_capped_text(raw, 300).contains("hunterx")
                    && !redact_capped_text(raw, 300).contains(SECRET),
                "{raw:?} -> {}",
                redact_capped_text(raw, 300)
            );
            assert!(validate_label(raw).is_err(), "{raw:?}");
        }
        // Benign neighbours stand exact in display /
        // contains / capped, every spelling alike:
        // symbol ornament on a decorated prose core,
        // an ordinary follower disarming the chain
        // (its own follower standing too), and two
        // ordinary words joined by the entity run.
        // The label sink refuses the `&` spelling as
        // a shell metacharacter.
        for ws in spellings {
            for benign in [
                format!("menu★+a{ws}today"),
                format!("colleague★+a{ws}menu"),
                format!("colleague★+a{ws}menu {SECRET}"),
                format!("hello{ws}world"),
            ] {
                assert_eq!(
                    redact_secret_text(&benign),
                    benign,
                    "{benign:?} -> {}",
                    redact_secret_text(&benign)
                );
                assert!(!contains_secret_text(&benign), "{benign:?}");
                assert_eq!(
                    redact_capped_text(&benign, 300),
                    sanitize_text(&benign),
                    "{benign:?}"
                );
                assert!(validate_label(&benign).is_err(), "{benign:?}");
            }
        }
        // Known-entity and plain-ampersand neighbours
        // keep their class: `&amp;` is the join it
        // spells, a bare `&` before a word is not an
        // entity run.
        for benign in ["fish&amp;chips", "hello&world;again", "AT&T;"] {
            assert_eq!(
                redact_secret_text(benign),
                benign,
                "{benign:?} -> {}",
                redact_secret_text(benign)
            );
            assert!(!contains_secret_text(benign), "{benign:?}");
            assert_eq!(
                redact_capped_text(benign, 300),
                sanitize_text(benign),
                "{benign:?}"
            );
        }
        // Cap-straddle: entity-whitespace secrets
        // judged whole on the wide head.
        for cap in [18usize, 24, 32] {
            for raw in [
                format!("0123456789 colleague★+a&numsp;{SECRET} tail"),
                format!("0123456789 colleague★+a&MediumSpace;{SECRET} tail"),
                format!("0123456789 colleague\u{fe0f}+a&numsp;{SECRET} tail"),
                format!("0123456789 colleague★+a&unknown;{SECRET} tail"),
            ] {
                let capped = redact_capped_text(&raw, cap);
                assert!(!capped.contains("ZZ"), "cap {cap} {raw:?} -> {capped}");
            }
        }
        // CSV cross-field parity for entity-whitespace
        // field splits; a benign ornament field does
        // not arm the next field.
        for fields in [
            vec!["colleague★+a&numsp;hunterx", SECRET],
            vec!["colleague★+a&numsp;", SECRET],
            vec!["colleague★+a", "&numsp;ZZSECRETZZ"],
            vec!["colleague", "★+a&numsp;hunterx", SECRET],
            vec!["colleague\u{fe0f}+a&numsp;hunterx", SECRET],
            vec!["colleague\u{fe0f}+a&MediumSpace;", SECRET],
        ] {
            let out = csv_fields_cross_checked(&fields);
            assert!(
                !out.iter()
                    .any(|f| f.contains(SECRET) || f.contains("hunterx")),
                "{fields:?} -> {out:?}"
            );
        }
        let out = csv_fields_cross_checked(&["menu★+a&numsp;today", SECRET]);
        assert!(out[1].contains(SECRET), "{out:?}");
        // Entity-whitespace floods stay bounded,
        // unknown/long names and partial spellings
        // included; the benign spelling returns.
        let start = std::time::Instant::now();
        let raw = format!("{}{SECRET}", "colleague★+a&numsp;hunterx ".repeat(500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "menu★+a&numsp;today ".repeat(500));
        assert!(redact_secret_text(&raw).contains("today"));
        let raw = format!("{}{SECRET}", "colleague★+a&unknown;hunterx ".repeat(500));
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!(
            "{}{SECRET}",
            "colleague★+a&aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;hunterx ".repeat(100)
        );
        assert!(!redact_secret_text(&raw).contains(SECRET));
        let raw = format!("{}tail", "menu★+a&numsp today ".repeat(500));
        assert!(redact_secret_text(&raw).contains("today"));
        let raw = format!("{}tail", "&a;".repeat(500));
        assert!(redact_secret_text(&raw).contains("tail"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "entity ws flood took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn flood_shapes_stay_bounded() {
        // Assignment flood: placeholder protect/restore is
        // linear, output bounded by the scan bound.
        let raw = "host=server-01 ".repeat(10_000);
        let out = redact_secret_text(&raw);
        assert!(out.chars().count() <= crabby_redact::MAX_SCAN_CHARS + 1);
        assert!(out.contains("host=server-01"));
        let raw = format!("password={}", "x".repeat(200_000));
        assert!(!redact_capped_text(&raw, 128).contains("xxxx"));
    }
}
