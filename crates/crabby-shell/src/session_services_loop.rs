//! Session services loop: the runner that repeatedly ticks
//! [`SessionServices`] with real (or injected) clock, power,
//! and activity observations, sleeping between ticks for the
//! delay each tick reports.
//!
//! [`crate::session_services`] is deliberately deterministic:
//! it reads no clock, power source, or calendar itself, and
//! leaves observing those to "the loop". This module is that
//! loop, split into injectable seams so tests never sleep,
//! never read the host's power supplies, and never run a real
//! actuator:
//!
//! - [`LoopClock`] supplies epoch seconds and the sleep
//!   between ticks; [`SystemClock`] is the real one.
//! - [`InputProbe`] supplies the power source and whether
//!   activity was seen; [`SysfsProbe`] is the filesystem one
//!   (power-supply sysfs plus an activity seam file and/or
//!   opt-in input-directory metadata, below).
//! - Execution stays behind
//!   [`crate::idle_actuators::ActuatorExecutor`]; pass
//!   `CommandExecutor` for real, [`DryRunExecutor`] to record
//!   what would have run without running anything.
//!
//! [`run_loop`] ticks, hands each [`SessionTickReport`] to the
//! caller's callback, accumulates a [`LoopSummary`], and
//! sleeps `next_wake_delay_secs` clamped to `1..=wake_cap`
//! between ticks (never after the final tick when
//! `max_ticks` bounds the run). With `max_ticks: None` it
//! runs until the process stops it; there is no stop flag,
//! so a caller that needs graceful shutdown bounds the run
//! and re-enters, or stops the thread/process.
//!
//! Honest limits:
//!
//! - Activity comes from an *activity seam file* and/or an
//!   opt-in input directory, both metadata-only. For the
//!   seam, some other component (input watcher, compositor,
//!   unlock hook) must touch the file for activity to be
//!   seen. For the input directory (see
//!   [`SysfsProbe::with_input_activity_dir`]), only the
//!   modification times of `event<N>` entries are stat'ed:
//!   devices are never opened or read, so there is no
//!   keystroke or input-event surface here at all, and
//!   logind idle hints are not observed either. Whether
//!   real `/dev/input` device mtimes actually advance on
//!   activity in a live session is unproven and still owed
//!   — evidence so far is fixture files only — and
//!   `/dev/input` is usually readable only by root or the
//!   `input` group, so an unreadable directory simply
//!   reports no input activity. With neither source
//!   configured, no activity is ever reported and idle
//!   deadlines fire from the first tick's anchor.
//! - The sysfs AC check is a heuristic over
//!   `/sys/class/power_supply`-shaped trees: a `Mains` supply
//!   reporting `online=1` means AC, `Mains` supplies all
//!   reporting `online=0` means battery, and anything else
//!   (no mains supply, unreadable files, a missing root) is
//!   treated as AC. Fail-safe AC is deliberate: AC timeouts
//!   are normally the less aggressive ones, so a desktop, a
//!   VM, or a broken sysfs read does not get battery
//!   timeouts. USB-C PD sources that do not present as
//!   `Mains`, and supplies beyond the scan cap, are not seen.
//! - The timezone is either a fixed `tz_offset_secs` or,
//!   when the caller supplies one, a [`TzDatabase`] whose
//!   offset is resolved per tick at that tick's epoch, so
//!   the family date/hour follows DST transitions in the
//!   loaded TZif data. The database is loaded once by the
//!   caller and never re-read: a tzdata update on disk, or
//!   a zone change, needs a restart to take effect, and
//!   nothing here discovers the system zone or reads
//!   `/etc/localtime` on its own. Evidence so far is
//!   synthetic TZif fixtures; proof against real system
//!   tzdata in a live session is still owed.
//! - When `status_file` is configured, each lifecycle
//!   transition publishes a counts-only snapshot to the
//!   session-services status seam
//!   ([`crate::session_services_status`]): `starting`
//!   before the first tick, `running` after each tick,
//!   `finished` when the loop returns. Publishing is
//!   best-effort — a failure counts into
//!   [`LoopSummary::status_errors`] and the loop continues;
//!   the seam is a snapshot for readers, not liveness
//!   proof, and a crashed run leaves a stale `running`
//!   file behind. Each snapshot stamps this process's pid
//!   as the writer pid, so readers can judge freshness
//!   (live writer, writer gone, finished, or a legacy
//!   pid-less file) instead of trusting `running` alone.
//! - A family block is counted and reported, and each tick's
//!   family decision is published to the family-gate seam
//!   (`applets/family-gate.txt`) by the tick itself, unless
//!   publishing was opted out in the services config.
//!   Enforcement is login/lock reading that seam; ending or
//!   locking the already-running blocked session, and warning
//!   UI, remain the caller's job (the callback sees the
//!   events), and gate publishing happens regardless of
//!   actuator dry-run, since keeping the seam current is the
//!   point. Likewise there is no live-session proof in
//!   this module that a dispatched lock/sleep does anything
//!   in a running Crabby session; that depends on the
//!   executor the caller passes.

use crate::family_session::SessionEvent;
use crate::idle_actuators::{ActuatorExecutor, ActuatorPlan};
use crate::session_services::{SessionServices, SessionTickReport, TickInput};
use crate::session_services_status::{publish_status, SessionServicesState, SessionServicesStatus};
use crate::tz_database::TzDatabase;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Most power-supply entries scanned per AC check. Real
/// machines have a handful; the cap keeps a hostile or
/// pathological tree from making each tick walk it all.
const MAX_POWER_SUPPLIES: usize = 64;
/// Most bytes read from a sysfs attribute (`type`, `online`).
/// Real values are a few bytes plus a newline; anything
/// longer is not a value this module will act on.
const MAX_ATTRIBUTE_BYTES: u64 = 64;
/// Most input devices (`event<N>` entries) whose metadata
/// is examined per activity check, and so also the most
/// per-device mtimes remembered between checks. Real
/// machines have a handful of evdev nodes; matching names
/// are collected, sorted, and only then capped, so which
/// devices count is deterministic even in a directory with
/// more than this many. Devices beyond the cap are not
/// seen at all.
const MAX_INPUT_DEVICES: usize = 256;
/// Most raw directory entries scanned for `event<N>` names
/// per activity check, before the sort-and-cap above. This
/// bounds the name scan itself against a hostile or
/// pathological directory while leaving room for the
/// non-device entries a real `/dev/input` carries
/// (`by-id`, `by-path`, `mouse<N>`, ...); only the
/// [`MAX_INPUT_DEVICES`] cap bounds how many entries are
/// actually stat'ed.
const MAX_INPUT_DIR_ENTRIES: usize = 4_096;

/// Loop tuning. `max_ticks: None` runs until stopped
/// externally; `Some(0)` runs no ticks at all.
/// `wake_cap_secs` bounds both the wake delay requested from
/// each tick and the sleep between ticks, and is clamped to
/// at least 1. The family date/hour offset east of UTC is
/// resolved per tick: when `tz_database` is set, its
/// [`TzDatabase::offset_at`] for the tick's epoch wins (so
/// DST transitions in the loaded TZif data are followed);
/// otherwise the fixed `tz_offset_secs` is used for every
/// tick. When `status_file` is set, the loop publishes a
/// counts-only snapshot there at each lifecycle transition
/// (see [`crate::session_services_status`]); its parent
/// directory must already exist. `status_dry_run` and
/// `status_family_child_configured` are the flags recorded
/// in that snapshot — the caller states them because the
/// executor and family config live outside the loop. See
/// the module docs for the honest limits.
#[derive(Clone, Debug)]
pub struct LoopOptions {
    pub max_ticks: Option<u64>,
    pub wake_cap_secs: i64,
    pub tz_offset_secs: i64,
    pub tz_database: Option<Arc<TzDatabase>>,
    pub status_file: Option<PathBuf>,
    pub status_dry_run: bool,
    pub status_family_child_configured: bool,
}

impl LoopOptions {
    /// Offset east of UTC in effect at `epoch_secs`: the
    /// timezone database's answer when one is configured,
    /// else the fixed `tz_offset_secs`.
    pub fn tz_offset_at(&self, epoch_secs: i64) -> i64 {
        match &self.tz_database {
            Some(database) => database.offset_at(epoch_secs),
            None => self.tz_offset_secs,
        }
    }
}

impl Default for LoopOptions {
    fn default() -> LoopOptions {
        LoopOptions {
            max_ticks: None,
            wake_cap_secs: 60,
            tz_offset_secs: 0,
            tz_database: None,
            status_file: None,
            status_dry_run: false,
            status_family_child_configured: false,
        }
    }
}

/// Totals over a [`run_loop`] run. `executed`, `refusals`,
/// and `failures` count actuator plans across all ticks;
/// `family_blocks` counts family block *transitions*
/// ([`SessionEvent::Blocked`] events), so a session that
/// stays blocked across many ticks counts once, on entry;
/// `family_gate_publishes` counts ticks that wrote the
/// family-gate seam (unchanged snapshots are deduped by the
/// tick and do not count) and `family_gate_errors` counts
/// ticks whose gate publish failed; `audit_errors` counts
/// failed policy-audit writes; `status_errors` counts
/// failed status-seam publishes (always zero when no
/// `status_file` is configured, and a failed publish only
/// appears in the seam itself on the next successful one).
/// `last_next_wake_delay_secs` is the final tick's reported
/// delay, or `None` when no tick ran (or the final tick
/// reported nothing pending and no cap applied — the loop
/// always passes a cap, so after a tick it is `Some`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopSummary {
    pub ticks: u64,
    pub executed: u64,
    pub refusals: u64,
    pub failures: u64,
    pub family_blocks: u64,
    pub family_gate_publishes: u64,
    pub family_gate_errors: u64,
    pub audit_errors: u64,
    pub status_errors: u64,
    pub last_next_wake_delay_secs: Option<i64>,
}

/// Clock seam: epoch seconds now, and sleeping between
/// ticks. Tests substitute a fake that records sleeps and
/// advances instantly.
pub trait LoopClock {
    fn now_secs(&self) -> i64;
    fn sleep_secs(&self, secs: i64);
}

/// The real clock: [`SystemTime`] epoch seconds (negative
/// before 1970) and [`std::thread::sleep`], clamped to a
/// non-negative duration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemClock;

impl LoopClock for SystemClock {
    fn now_secs(&self) -> i64 {
        epoch_secs(SystemTime::now())
    }

    fn sleep_secs(&self, secs: i64) {
        if secs > 0 {
            std::thread::sleep(Duration::from_secs(secs as u64));
        }
    }
}

/// Epoch seconds for a [`SystemTime`], floored, saturating
/// at the `i64` ends instead of panicking on absurd times.
fn epoch_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
        Err(before_epoch) => {
            let elapsed = before_epoch.duration();
            let secs = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
            // Floor, not truncate: 1969-12-31T23:59:59.5 is
            // epoch second -1, not 0.
            if elapsed.subsec_nanos() == 0 {
                secs.saturating_neg()
            } else {
                secs.saturating_add(1).saturating_neg()
            }
        }
    }
}

/// Input seam: the current power source, and whether user
/// activity was seen since a given epoch second.
pub trait InputProbe {
    fn on_ac(&self) -> bool;
    fn activity_since(&mut self, since_secs: i64) -> bool;
}

/// Filesystem [`InputProbe`]: AC from a power-supply sysfs
/// root (see [`on_ac_from_sysfs`]), activity from a seam
/// file's modification time and/or, when opted in via
/// [`SysfsProbe::with_input_activity_dir`], from the
/// modification times of `event<N>` entries in an input
/// directory. Activity is the OR of the two sources, and
/// both are consulted on every check so each one's
/// change-detection state stays current even when the
/// other already reports activity.
///
/// Seam activity is reported when the seam file's mtime
/// (epoch seconds) is after `since_secs`, or when the
/// mtime has changed since the previous check — the second
/// clause catches touches within the same wall-clock
/// second as the previous tick, at the cost of one
/// spurious activity report if the file is touched for
/// unrelated reasons. The first check has no previous
/// mtime, so only the `since_secs` comparison applies and
/// a long-untouched seam file does not read as fresh
/// activity at startup. Only metadata is read, never the
/// file's contents, and the link itself is stat'ed
/// (`symlink_metadata`), not followed to its target. A
/// missing or unreadable seam file, or no seam file
/// configured, reports no seam activity.
///
/// Input-directory activity is metadata-only in the same
/// spirit, and stricter: entries are stat'ed with
/// `symlink_metadata` and never opened or read, so no
/// keystrokes or input events are ever observed — only
/// whether an `event<N>` node's mtime moved. See
/// [`SysfsProbe::with_input_activity_dir`] for the exact
/// rules and the module docs for the honest limits (live
/// `/dev/input` mtime behavior unproven, permissions
/// usually root/`input`-group only).
#[derive(Clone, Debug)]
pub struct SysfsProbe {
    power_root: PathBuf,
    activity_file: Option<PathBuf>,
    /// Mtime at the previous activity check; outer `None`
    /// means no check has happened yet, inner `None` means
    /// the file was missing/unreadable at that check.
    last_activity_mtime: Option<Option<SystemTime>>,
    /// Opt-in input directory (`/dev/input`-shaped); `None`
    /// (the default) disables input-directory activity.
    input_activity_dir: Option<PathBuf>,
    /// Per-device mtimes at the previous input check, keyed
    /// by entry name and pruned to the devices present at
    /// that check, so hotplug churn cannot grow it beyond
    /// [`MAX_INPUT_DEVICES`]. `None` means no baseline yet:
    /// no check has happened, the directory was
    /// missing/unreadable at the last check, or the
    /// directory was (re)configured since.
    last_input_mtimes: Option<BTreeMap<String, SystemTime>>,
}

impl SysfsProbe {
    /// `power_root` is a `/sys/class/power_supply`-shaped
    /// directory; `activity_file` is the seam file another
    /// component touches on user activity, if any.
    /// Input-directory activity is disabled until
    /// [`SysfsProbe::with_input_activity_dir`] opts in.
    pub fn new(power_root: PathBuf, activity_file: Option<PathBuf>) -> SysfsProbe {
        SysfsProbe {
            power_root,
            activity_file,
            last_activity_mtime: None,
            input_activity_dir: None,
            last_input_mtimes: None,
        }
    }

    /// Opt in to (or, with `None`, back out of)
    /// input-directory activity from `dir`, a
    /// `/dev/input`-shaped directory. Disabled by default.
    ///
    /// Each check scans at most [`MAX_INPUT_DIR_ENTRIES`]
    /// raw entries for names that are exactly `event`
    /// followed by one or more ASCII digits (`event0`,
    /// `event12`; not `event`, `eventX`, `mouse0`, or
    /// `by-id`), sorts the matching names, and examines at
    /// most [`MAX_INPUT_DEVICES`] of them, so the counted
    /// set is deterministic. Examination is
    /// `symlink_metadata` only — a device is never opened
    /// or read, so there is no keystroke/event surface —
    /// and symlinks and directories are skipped; regular
    /// files and character devices count.
    ///
    /// Activity is reported when a counted entry's mtime
    /// (epoch seconds) is after `since_secs`, or when its
    /// mtime has advanced since the previous check (the
    /// seam's change-detection clause, so a touch within
    /// the same wall-clock second still counts). A newly
    /// appearing device counts only through the
    /// `since_secs` comparison — hotplug alone, with an old
    /// mtime, is not activity — and a removal is never
    /// activity. The first check has no baseline, so
    /// pre-existing old mtimes report nothing. A missing
    /// or unreadable directory (the usual case for an
    /// unprivileged process facing `/dev/input`) reports
    /// no input activity and resets the baseline, so a
    /// directory that later appears is treated as a first
    /// check rather than a burst of changes.
    ///
    /// (Re)configuring the directory resets the baseline
    /// for the same reason.
    pub fn with_input_activity_dir(mut self, dir: Option<PathBuf>) -> SysfsProbe {
        self.input_activity_dir = dir;
        self.last_input_mtimes = None;
        self
    }

    /// Seam-file half of [`InputProbe::activity_since`];
    /// see the struct docs for the rules.
    fn seam_activity_since(&mut self, since_secs: i64) -> bool {
        let Some(activity_file) = &self.activity_file else {
            return false;
        };
        let mtime = std::fs::symlink_metadata(activity_file)
            .ok()
            .filter(|metadata| {
                let file_type = metadata.file_type();
                file_type.is_file() || file_type.is_symlink()
            })
            .and_then(|metadata| metadata.modified().ok());
        let previous = self.last_activity_mtime.replace(mtime);
        let Some(mtime) = mtime else {
            return false;
        };
        if epoch_secs(mtime) > since_secs {
            return true;
        }
        // Changed since the last check (including appearing
        // after being absent). The first check has no
        // baseline, so it cannot report a change.
        matches!(previous, Some(previous) if previous != Some(mtime))
    }

    /// Input-directory half of
    /// [`InputProbe::activity_since`]; see
    /// [`SysfsProbe::with_input_activity_dir`] for the
    /// rules. Metadata only: nothing here opens or reads a
    /// device.
    fn input_activity_since(&mut self, since_secs: i64) -> bool {
        let Some(dir) = &self.input_activity_dir else {
            return false;
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            // Missing or unreadable (e.g. /dev/input
            // permissions): no activity, and no baseline,
            // so a later appearance reads as a first check.
            self.last_input_mtimes = None;
            return false;
        };
        // Collect matching names first, then sort and cap,
        // so the counted set does not depend on the order
        // the filesystem happens to list entries in.
        let mut names: Vec<String> = Vec::new();
        for entry in entries.take(MAX_INPUT_DIR_ENTRIES) {
            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if is_input_event_name(name) {
                names.push(name.to_string());
            }
        }
        names.sort_unstable();
        names.truncate(MAX_INPUT_DEVICES);
        let mut current: BTreeMap<String, SystemTime> = BTreeMap::new();
        for name in names {
            let Ok(metadata) = std::fs::symlink_metadata(dir.join(&name)) else {
                continue;
            };
            if !is_counted_input_file_type(metadata.file_type()) {
                continue;
            }
            let Ok(mtime) = metadata.modified() else {
                continue;
            };
            current.insert(name, mtime);
        }
        let previous = self.last_input_mtimes.replace(current.clone());
        current.iter().any(|(name, mtime)| {
            if epoch_secs(*mtime) > since_secs {
                return true;
            }
            // Advanced since the previous check. A name the
            // previous check did not see (hotplug, or the
            // first check) has no baseline to advance from,
            // and names only in the previous map are
            // removals, which are not activity; replacing
            // the map above already pruned them.
            matches!(
                previous.as_ref().and_then(|map| map.get(name)),
                Some(previous_mtime) if mtime > previous_mtime
            )
        })
    }
}

/// Whether `name` is an evdev node name: exactly `event`
/// followed by one or more ASCII digits. `event0` and
/// `event12` match; `event`, `eventX`, `event1x`, `mouse0`,
/// and `by-id` do not.
fn is_input_event_name(name: &str) -> bool {
    match name.strip_prefix("event") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()),
        None => false,
    }
}

/// Whether an input-directory entry counts toward activity:
/// regular files (fixtures) and character devices (real
/// evdev nodes) do; symlinks, directories, and everything
/// else (FIFOs, sockets, block devices) do not. The
/// metadata inspected here comes from `symlink_metadata`,
/// so a symlink to a device still reads as a symlink and
/// is skipped rather than followed.
fn is_counted_input_file_type(file_type: std::fs::FileType) -> bool {
    if file_type.is_symlink() || file_type.is_dir() {
        return false;
    }
    if file_type.is_file() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        file_type.is_char_device()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

impl InputProbe for SysfsProbe {
    fn on_ac(&self) -> bool {
        on_ac_from_sysfs(&self.power_root)
    }

    fn activity_since(&mut self, since_secs: i64) -> bool {
        // Both sources are consulted on every call, in
        // full, before combining: short-circuiting on the
        // first `true` would leave the other source's
        // change-detection baseline stale and report its
        // already-seen touch again on the next check.
        let seam = self.seam_activity_since(since_secs);
        let input = self.input_activity_since(since_secs);
        seam || input
    }
}

/// Read a sysfs attribute file with a hard byte cap. Only
/// regular files are opened — a FIFO, device, directory, or
/// symlink in place of an attribute is refused rather than
/// followed or blocked on — and a value longer than
/// [`MAX_ATTRIBUTE_BYTES`], or not UTF-8, reads as absent.
/// Enforcement is one atomic non-blocking `O_NOFOLLOW`
/// regular-only open plus the capped read inside
/// `read_text_no_follow_bounded`, never a
/// symlink-metadata-then-open pair a swap can slip past.
/// Never panics on hostile fixtures.
fn read_attribute(path: &Path) -> Option<String> {
    crate::core::read_text_no_follow_bounded(path, MAX_ATTRIBUTE_BYTES)
        .ok()
        .flatten()
}

/// Whether a power-supply sysfs tree says the machine is on
/// AC power. Scans at most [`MAX_POWER_SUPPLIES`] entries of
/// `root`; for each, a `type` attribute of exactly `Mains`
/// (trimmed) marks a mains supply, and its `online`
/// attribute decides: any mains supply with `online` trimmed
/// to `1` means AC, mains supplies present but all readable
/// ones reporting `0` means battery. No mains supply, an
/// unreadable root, or unreadable/garbage attributes all
/// mean AC — the fail-safe direction, since AC idle
/// timeouts are normally the less aggressive ones and a
/// desktop, VM, or broken sysfs must not be treated as
/// running on battery. Attribute reads are bounded and
/// regular-file-only (see `read_attribute`); entry
/// directories themselves may be symlinks, as they are in
/// real sysfs.
pub fn on_ac_from_sysfs(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return true;
    };
    let mut saw_mains_offline = false;
    for entry in entries.take(MAX_POWER_SUPPLIES) {
        let Ok(entry) = entry else {
            continue;
        };
        let supply = entry.path();
        let Some(kind) = read_attribute(&supply.join("type")) else {
            continue;
        };
        if kind.trim() != "Mains" {
            continue;
        }
        match read_attribute(&supply.join("online"))
            .as_deref()
            .map(str::trim)
        {
            Some("1") => return true,
            Some("0") => saw_mains_offline = true,
            // Unreadable or garbage: no evidence either way
            // from this supply; the fail-safe default stands
            // unless another supply reports offline.
            _ => {}
        }
    }
    !saw_mains_offline
}

/// Local civil date (`YYYY-MM-DD`, proleptic Gregorian) and
/// hour (0..=23) for `epoch_secs` shifted by a fixed
/// `offset_secs` east of UTC. Leap years follow the
/// Gregorian rule (2024 and 2000 leap, 1900 not), and
/// negative epochs (before 1970) are handled with Euclidean
/// division, so `-1` is `1969-12-31` hour 23. The offset is
/// exactly what the caller passes; resolving which offset
/// is in effect at an epoch (fixed, or from a
/// [`TzDatabase`]) is the caller's job — see
/// [`LoopOptions::tz_offset_at`].
pub fn civil_date_hour(epoch_secs: i64, offset_secs: i64) -> (String, u8) {
    let shifted = epoch_secs.saturating_add(offset_secs);
    let days = shifted.div_euclid(86_400);
    let secs_of_day = shifted.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u8;
    // Civil-from-days (Howard Hinnant's algorithm), with
    // Euclidean division so pre-1970 dates work unchanged.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (format!("{year:04}-{month:02}-{day:02}"), hour)
}

/// Executor that runs nothing: records every plan it is
/// handed, in order, and reports success. For dry runs,
/// `--check`-style surfaces, and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRunExecutor {
    pub plans: Vec<ActuatorPlan>,
}

impl ActuatorExecutor for DryRunExecutor {
    fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
        self.plans.push(plan.clone());
        Ok(())
    }
}

/// Publish one lifecycle snapshot to `options.status_file`
/// (a no-op when unset), counting a failure into
/// `summary.status_errors` instead of propagating it: the
/// seam must never stop the loop. The snapshot carries the
/// counts as they stand before this publish, so a failure
/// here is recorded by the next successful publish.
fn publish_loop_status(
    options: &LoopOptions,
    summary: &mut LoopSummary,
    state: SessionServicesState,
    started_epoch_secs: i64,
    updated_epoch_secs: i64,
    next_wake_delay_secs: Option<i64>,
) {
    let Some(status_file) = &options.status_file else {
        return;
    };
    let status = SessionServicesStatus {
        state,
        started_epoch_secs,
        updated_epoch_secs,
        ticks: summary.ticks,
        executed: summary.executed,
        refusals: summary.refusals,
        failures: summary.failures,
        family_blocks: summary.family_blocks,
        family_gate_publishes: summary.family_gate_publishes,
        family_gate_errors: summary.family_gate_errors,
        audit_errors: summary.audit_errors,
        status_errors: summary.status_errors,
        next_wake_delay_secs,
        dry_run: options.status_dry_run,
        family_child_configured: options.status_family_child_configured,
        writer_pid: Some(std::process::id()),
    };
    if publish_status(status_file, &status).is_err() {
        summary.status_errors = summary.status_errors.saturating_add(1);
    }
}

/// Run the session services loop: tick `services` through
/// `executor`, observing time from `clock` and power/activity
/// from `probe`, until `options.max_ticks` ticks have run
/// (`None` runs until stopped externally; `Some(0)` runs
/// none).
///
/// Each tick observes `now` from the clock, asks the probe
/// for activity since the previous tick's `now` (the first
/// tick asks since its own `now`, so pre-startup activity
/// does not spuriously rebase the idle watcher), reads the
/// power source, derives the family date/hour from `now`
/// plus the offset [`LoopOptions::tz_offset_at`] resolves
/// for `now` (timezone database when configured, so a DST
/// transition between ticks moves the family date/hour;
/// otherwise the fixed offset), and caps the requested
/// wake delay at `options.wake_cap_secs` clamped to at
/// least 1. The report goes to `on_report` and into the
/// returned [`LoopSummary`] — `family_blocks` counts
/// [`SessionEvent::Blocked`] transitions, not ticks spent
/// blocked, and the family-gate publish/error counts come
/// from each report's gate fields. Between ticks the loop
/// sleeps the report's `next_wake_delay_secs` (or the cap
/// when the report has none) clamped to `1..=cap`; it never
/// sleeps after the final bounded tick. The clamp floor of
/// 1 means a report asking to tick again immediately still
/// yields a one-second sleep, so a stuck deadline cannot
/// busy-spin the loop.
///
/// When `options.status_file` is set, a counts-only
/// snapshot is published there (see
/// [`crate::session_services_status`]): `starting` before
/// the first tick (zero counts, started and updated both
/// the clock's now), `running` after each tick (cumulative
/// counts, updated at that tick's now, the report's next
/// wake delay), and `finished` when the loop returns
/// (updated at the last tick's now, or the start when no
/// tick ran; no next wake). Publish failures increment
/// [`LoopSummary::status_errors`] and never stop the loop;
/// a failed publish cannot record itself in the file, so
/// the next successful publish carries the count. With no
/// `status_file`, behavior is exactly as before.
pub fn run_loop<E: ActuatorExecutor, C: LoopClock, P: InputProbe>(
    services: &mut SessionServices,
    executor: &mut E,
    clock: &C,
    probe: &mut P,
    options: &LoopOptions,
    on_report: &mut dyn FnMut(&SessionTickReport),
) -> LoopSummary {
    let wake_cap_secs = options.wake_cap_secs.max(1);
    let mut summary = LoopSummary::default();
    let mut previous_now: Option<i64> = None;
    // The status seam's start stamp; read only when a
    // status file is configured, so an unconfigured loop
    // observes the clock exactly as before.
    let started_epoch_secs = if options.status_file.is_some() {
        clock.now_secs()
    } else {
        0
    };
    publish_loop_status(
        options,
        &mut summary,
        SessionServicesState::Starting,
        started_epoch_secs,
        started_epoch_secs,
        None,
    );
    loop {
        if let Some(max_ticks) = options.max_ticks {
            if summary.ticks >= max_ticks {
                break;
            }
        }
        let now_secs = clock.now_secs();
        let activity = probe.activity_since(previous_now.unwrap_or(now_secs));
        let (date, hour) = civil_date_hour(now_secs, options.tz_offset_at(now_secs));
        let input = TickInput {
            now_secs,
            activity,
            on_ac: probe.on_ac(),
            date: &date,
            hour,
            max_wake_delay_secs: Some(wake_cap_secs),
        };
        let report = services.tick(&input, executor);
        summary.ticks = summary.ticks.saturating_add(1);
        summary.executed = summary
            .executed
            .saturating_add(report.executed.len() as u64);
        summary.refusals = summary
            .refusals
            .saturating_add(report.refusals.len() as u64);
        summary.failures = summary
            .failures
            .saturating_add(report.execution_failures.len() as u64);
        summary.family_blocks = summary.family_blocks.saturating_add(
            report
                .family_events
                .iter()
                .filter(|event| matches!(event, SessionEvent::Blocked(_)))
                .count() as u64,
        );
        if report.family_gate_published {
            summary.family_gate_publishes = summary.family_gate_publishes.saturating_add(1);
        }
        if report.family_gate_error.is_some() {
            summary.family_gate_errors = summary.family_gate_errors.saturating_add(1);
        }
        summary.audit_errors = summary
            .audit_errors
            .saturating_add(report.audit_errors.len() as u64);
        summary.last_next_wake_delay_secs = report.next_wake_delay_secs;
        publish_loop_status(
            options,
            &mut summary,
            SessionServicesState::Running,
            started_epoch_secs,
            now_secs,
            report.next_wake_delay_secs,
        );
        on_report(&report);
        previous_now = Some(now_secs);
        if let Some(max_ticks) = options.max_ticks {
            if summary.ticks >= max_ticks {
                break;
            }
        }
        let delay = report
            .next_wake_delay_secs
            .unwrap_or(wake_cap_secs)
            .clamp(1, wake_cap_secs);
        clock.sleep_secs(delay);
    }
    publish_loop_status(
        options,
        &mut summary,
        SessionServicesState::Finished,
        started_epoch_secs,
        previous_now.unwrap_or(started_epoch_secs),
        None,
    );
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_actuators::SessionKind;
    use crate::idle_watcher::IdleAction;
    use crate::session_services::{FamilyConfig, SessionServicesConfig};
    use crate::session_services_status::load_status;
    use crate::settings_applet_backends::BackendRoots;
    use crate::settings_power_plans::EffectiveTimeouts;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique temp directory, removed on drop.
    struct TempDir {
        base: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "crabby-sessionloop-{tag}-{}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&base).unwrap();
            TempDir { base }
        }

        fn roots(&self) -> BackendRoots {
            BackendRoots {
                state_dir: self.base.join("applets"),
                config_home: self.base.join("config"),
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    /// X11, on AC, no family, no roots; tests opt into more.
    fn services(ac: EffectiveTimeouts, lock_secs: i64, kind: SessionKind) -> SessionServices {
        SessionServices::new(SessionServicesConfig::new(ac, ac, lock_secs, true, kind))
    }

    /// Jo with an optional daily cap, family + roots wired
    /// into a services instance (gate publishing on, as by
    /// default).
    fn family_services(roots: BackendRoots, cap_mins: Option<u32>) -> SessionServices {
        let mut settings = crate::settings_family::FamilySettings::default();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = cap_mins;
        settings.add_child(jo).unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&roots, "family"),
            settings.to_text(),
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        config.roots = Some(roots);
        SessionServices::new(config)
    }

    // --- civil date/hour -----------------------------------

    #[test]
    fn civil_epoch_leap_negative_and_offset_crossing() {
        assert_eq!(civil_date_hour(0, 0), ("1970-01-01".to_string(), 0));
        assert_eq!(civil_date_hour(3_600, 0), ("1970-01-01".to_string(), 1));
        assert_eq!(civil_date_hour(86_399, 0), ("1970-01-01".to_string(), 23));
        // Leap day: 2024-02-29 12:00 UTC, and the day after.
        assert_eq!(
            civil_date_hour(1_709_208_000, 0),
            ("2024-02-29".to_string(), 12)
        );
        assert_eq!(
            civil_date_hour(1_709_208_000 + 12 * 3_600, 0),
            ("2024-03-01".to_string(), 0)
        );
        // 1900 is not a leap year: Feb 28 is followed by Mar 1.
        assert_eq!(
            civil_date_hour(-2_203_891_200, 0),
            ("1900-03-01".to_string(), 0)
        );
        assert_eq!(
            civil_date_hour(-2_203_891_200 - 3_600, 0),
            ("1900-02-28".to_string(), 23)
        );
        // Negative epochs floor into the previous day.
        assert_eq!(civil_date_hour(-1, 0), ("1969-12-31".to_string(), 23));
        assert_eq!(civil_date_hour(-86_400, 0), ("1969-12-31".to_string(), 0));
        assert_eq!(civil_date_hour(-86_401, 0), ("1969-12-30".to_string(), 23));
        // Offset crossing midnight in both directions.
        assert_eq!(civil_date_hour(0, -3_600), ("1969-12-31".to_string(), 23));
        assert_eq!(
            civil_date_hour(0, 5 * 3_600 + 1_800),
            ("1970-01-01".to_string(), 5)
        );
        // 2024-02-29 23:30 UTC is already Mar 1 at UTC+1.
        assert_eq!(
            civil_date_hour(1_709_208_000 + 11 * 3_600 + 1_800, 3_600),
            ("2024-03-01".to_string(), 0)
        );
        // Absurd inputs saturate instead of panicking.
        let (_, hour) = civil_date_hour(i64::MAX, i64::MAX);
        assert!(hour <= 23);
        let (_, hour) = civil_date_hour(i64::MIN, i64::MIN);
        assert!(hour <= 23);
    }

    // --- sysfs AC probe ------------------------------------

    fn write_supply(root: &Path, name: &str, kind: &str, online: Option<&str>) {
        let supply = root.join(name);
        std::fs::create_dir_all(&supply).unwrap();
        std::fs::write(supply.join("type"), kind).unwrap();
        if let Some(online) = online {
            std::fs::write(supply.join("online"), online).unwrap();
        }
    }

    #[test]
    fn sysfs_mains_online_offline_and_mixed() {
        let temp = TempDir::new("sysfs-mains");
        write_supply(&temp.base, "AC", "Mains\n", Some("1\n"));
        write_supply(&temp.base, "BAT0", "Battery\n", Some("0\n"));
        assert!(on_ac_from_sysfs(&temp.base), "mains online means AC");

        std::fs::write(temp.base.join("AC/online"), "0\n").unwrap();
        assert!(
            !on_ac_from_sysfs(&temp.base),
            "the only mains supply offline means battery"
        );

        // A second mains supply online wins over the offline one.
        write_supply(&temp.base, "AC2", "Mains\n", Some("1\n"));
        assert!(on_ac_from_sysfs(&temp.base));
    }

    #[test]
    fn sysfs_no_mains_or_missing_root_fails_safe_to_ac() {
        let temp = TempDir::new("sysfs-battery-only");
        // Battery only, even reporting online=0: no mains
        // evidence, so fail-safe AC.
        write_supply(&temp.base, "BAT0", "Battery\n", Some("0\n"));
        assert!(on_ac_from_sysfs(&temp.base));

        // Empty root and missing root likewise.
        let empty = TempDir::new("sysfs-empty");
        assert!(on_ac_from_sysfs(&empty.base));
        assert!(on_ac_from_sysfs(&empty.base.join("does-not-exist")));
        // A root that is a plain file is unreadable as a tree.
        let file = empty.base.join("file");
        std::fs::write(&file, "Mains\n").unwrap();
        assert!(on_ac_from_sysfs(&file));
    }

    #[test]
    fn sysfs_hostile_fixtures_never_panic_or_misread() {
        let temp = TempDir::new("sysfs-hostile");
        // Overlong type file: bounded read refuses it, so it
        // is not a mains supply and the fail-safe stands.
        let long_type = format!("Mains{}\n", " ".repeat(10_000));
        write_supply(&temp.base, "AC", &long_type, Some("0\n"));
        assert!(on_ac_from_sysfs(&temp.base));

        // Garbage / missing online on a real mains supply:
        // no offline evidence, fail-safe AC.
        write_supply(&temp.base, "AC2", "Mains\n", Some("yes\n"));
        write_supply(&temp.base, "AC3", "Mains\n", None);
        assert!(on_ac_from_sysfs(&temp.base));

        // Attribute paths that are directories are not opened.
        let supply = temp.base.join("AC4");
        std::fs::create_dir_all(supply.join("type")).unwrap();
        std::fs::create_dir_all(supply.join("online")).unwrap();
        assert!(on_ac_from_sysfs(&temp.base));

        // Non-UTF8 type is not "Mains".
        let supply = temp.base.join("AC5");
        std::fs::create_dir_all(&supply).unwrap();
        std::fs::write(supply.join("type"), [0xff, 0xfe, b'\n']).unwrap();
        std::fs::write(supply.join("online"), "0\n").unwrap();
        assert!(on_ac_from_sysfs(&temp.base));

        // But a genuine offline mains among the noise still
        // reads as battery.
        write_supply(&temp.base, "AC6", "Mains\n", Some("0\n"));
        assert!(!on_ac_from_sysfs(&temp.base));
    }

    // --- activity seam -------------------------------------

    #[test]
    fn activity_seam_mtime_and_change_detection() {
        let temp = TempDir::new("activity");
        let seam = temp.base.join("activity");
        let mut probe = SysfsProbe::new(temp.base.clone(), Some(seam.clone()));

        // Missing seam file: no activity, repeatedly.
        assert!(!probe.activity_since(0));
        assert!(!probe.activity_since(0));

        std::fs::write(&seam, "").unwrap();
        let mtime_secs = epoch_secs(
            std::fs::symlink_metadata(&seam)
                .unwrap()
                .modified()
                .unwrap(),
        );
        // Fresh probe (no baseline): mtime after `since` is
        // activity; mtime at or before `since` is not, even
        // though the file exists.
        let mut fresh = SysfsProbe::new(temp.base.clone(), Some(seam.clone()));
        assert!(fresh.activity_since(mtime_secs - 1));
        let mut fresh = SysfsProbe::new(temp.base.clone(), Some(seam.clone()));
        assert!(!fresh.activity_since(mtime_secs));
        assert!(!fresh.activity_since(mtime_secs + 1_000));

        // The file appearing after the missing-file checks
        // above is itself a change; after that, an unchanged
        // file stays quiet, and a touch is activity via the
        // change clause even when `since` is in the future.
        assert!(probe.activity_since(mtime_secs + 1_000));
        assert!(!probe.activity_since(mtime_secs + 1_000));
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(&seam, "touched").unwrap();
        assert!(probe.activity_since(mtime_secs + 1_000));
        assert!(!probe.activity_since(mtime_secs + 1_000));

        // No seam file configured: never activity. And the
        // probe's on_ac goes through the sysfs root.
        let mut none = SysfsProbe::new(temp.base.clone(), None);
        assert!(!none.activity_since(0));
        write_supply(&temp.base, "AC", "Mains\n", Some("0\n"));
        assert!(!none.on_ac());
    }

    // --- input-directory activity --------------------------

    /// A `since_secs` far past any fixture mtime, so only
    /// change detection (never the mtime comparison) can
    /// report activity.
    const FUTURE_SINCE: i64 = 4_000_000_000;

    fn mtime_secs_of(path: &Path) -> i64 {
        epoch_secs(std::fs::symlink_metadata(path).unwrap().modified().unwrap())
    }

    fn input_probe(temp: &TempDir, dir: &Path) -> SysfsProbe {
        SysfsProbe::new(temp.base.clone(), None).with_input_activity_dir(Some(dir.to_path_buf()))
    }

    #[test]
    fn input_event_name_filter() {
        for name in ["event0", "event12", "event007", "event255"] {
            assert!(is_input_event_name(name), "{name} should match");
        }
        for name in [
            "", "event", "eventX", "event1x", "event-1", "event 1", "mouse0", "by-id", "by-path",
            "Event0", " event0", "event0 ",
        ] {
            assert!(!is_input_event_name(name), "{name:?} should not match");
        }
    }

    #[test]
    fn input_activity_ignores_non_event_names() {
        let temp = TempDir::new("input-names");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(dir.join("by-id")).unwrap();
        for name in ["mouse0", "event", "eventX", "js0"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        // Fresh mtimes everywhere, but no counted name:
        // nothing reports, even against `since` at the epoch.
        let mut probe = input_probe(&temp, &dir);
        assert!(!probe.activity_since(0));
        assert!(!probe.activity_since(0));
    }

    #[test]
    fn input_activity_mtime_after_before_since_and_first_check() {
        let temp = TempDir::new("input-mtime");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        let device = dir.join("event0");
        std::fs::write(&device, "").unwrap();
        let mtime_secs = mtime_secs_of(&device);

        // First check, no baseline: only the `since`
        // comparison applies, so a pre-existing device with
        // an old mtime is not spurious startup activity.
        let mut fresh = input_probe(&temp, &dir);
        assert!(fresh.activity_since(mtime_secs - 1));
        let mut fresh = input_probe(&temp, &dir);
        assert!(!fresh.activity_since(mtime_secs));
        assert!(!fresh.activity_since(FUTURE_SINCE));
        // Unchanged on the next check: still quiet.
        assert!(!fresh.activity_since(FUTURE_SINCE));
    }

    #[test]
    fn input_activity_advance_hotplug_and_removal() {
        let temp = TempDir::new("input-advance");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("event0"), "").unwrap();
        let mut probe = input_probe(&temp, &dir);
        assert!(!probe.activity_since(FUTURE_SINCE), "baseline check");

        // Mtime advance counts via change detection even
        // though `since` is in the future, then goes quiet.
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE));
        assert!(!probe.activity_since(FUTURE_SINCE));

        // A newly appearing device with an mtime before
        // `since` is hotplug, not activity; its later
        // advance is activity.
        std::fs::write(dir.join("event1"), "").unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event1"), "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE));
        assert!(!probe.activity_since(FUTURE_SINCE));

        // Removal is not activity, and the removed name is
        // pruned: re-adding it reads as a new device, not
        // as an advance against the stale baseline.
        std::fs::remove_file(dir.join("event1")).unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::fs::remove_file(dir.join("event0")).unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::fs::write(dir.join("event0"), "").unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));

        // But a new device whose mtime is after `since`
        // does count, through the mtime comparison alone.
        std::fs::remove_file(dir.join("event0")).unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::fs::write(dir.join("event2"), "").unwrap();
        assert!(probe.activity_since(0));
    }

    #[cfg(unix)]
    #[test]
    fn input_activity_skips_symlinks_and_directories() {
        let temp = TempDir::new("input-skip");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        // A symlink named like a device (pointing at a fresh
        // regular file) and a directory named like a device
        // are both skipped, however fresh their mtimes.
        let target = temp.base.join("target");
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("event0")).unwrap();
        std::fs::create_dir_all(dir.join("event9")).unwrap();
        let mut probe = input_probe(&temp, &dir);
        assert!(!probe.activity_since(0));
        // Control: a real counted entry in the same
        // directory does report.
        std::fs::write(dir.join("event1"), "").unwrap();
        assert!(probe.activity_since(0));
    }

    #[test]
    fn input_activity_missing_dir_resets_baseline() {
        let temp = TempDir::new("input-missing");
        let dir = temp.base.join("input");
        let mut probe = input_probe(&temp, &dir);
        // Missing directory: no activity, repeatedly, no panic.
        assert!(!probe.activity_since(0));
        assert!(!probe.activity_since(0));

        // When it appears, it is a first check: the
        // pre-existing device is not a burst of changes.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("event0"), "").unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE));

        // Vanishing and reappearing resets the baseline
        // again rather than comparing against the old one.
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!probe.activity_since(0));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("event0"), "").unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));

        // A plain file where the directory should be is
        // unreadable as a directory: no activity.
        let file = temp.base.join("not-a-dir");
        std::fs::write(&file, "").unwrap();
        let mut probe = input_probe(&temp, &file);
        assert!(!probe.activity_since(0));
    }

    #[test]
    fn input_activity_cap_is_sorted_and_bounded() {
        let temp = TempDir::new("input-cap");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        for index in 0..300 {
            std::fs::write(dir.join(format!("event{index}")), "").unwrap();
        }
        let mut probe = input_probe(&temp, &dir);
        assert!(!probe.activity_since(FUTURE_SINCE), "baseline check");
        assert_eq!(
            probe.last_input_mtimes.as_ref().map(|map| map.len()),
            Some(MAX_INPUT_DEVICES),
            "remembered mtimes are capped too"
        );
        // Names sort lexicographically before the cap, so
        // `event99` (the lexicographically last of
        // event0..event299) is beyond it and its advance is
        // not seen, while `event0` (first) is counted.
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event99"), "touched").unwrap();
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE));
        assert!(!probe.activity_since(FUTURE_SINCE));
    }

    #[test]
    fn seam_and_input_activity_or_with_both_consulted() {
        let temp = TempDir::new("seam-plus-input");
        let seam = temp.base.join("activity");
        std::fs::write(&seam, "").unwrap();
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("event0"), "").unwrap();
        let mut probe = SysfsProbe::new(temp.base.clone(), Some(seam.clone()))
            .with_input_activity_dir(Some(dir.clone()));
        assert!(!probe.activity_since(FUTURE_SINCE), "baseline check");

        // Either source alone reports.
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(&seam, "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE), "seam only");
        assert!(!probe.activity_since(FUTURE_SINCE));
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE), "input only");
        assert!(!probe.activity_since(FUTURE_SINCE));

        // Both touched in the same interval: one report,
        // then quiet. If either source were skipped when
        // the other reported, its touch would still be
        // pending against a stale baseline and the quiet
        // check would spuriously report.
        for _ in 0..2 {
            std::thread::sleep(Duration::from_millis(2));
            std::fs::write(&seam, "touched again").unwrap();
            std::fs::write(dir.join("event0"), "touched again").unwrap();
            assert!(probe.activity_since(FUTURE_SINCE), "both touched");
            assert!(
                !probe.activity_since(FUTURE_SINCE),
                "both baselines stayed current"
            );
        }
    }

    #[test]
    fn input_activity_disabled_by_default_and_by_none() {
        let temp = TempDir::new("input-disabled");
        let dir = temp.base.join("input");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("event0"), "").unwrap();

        // No builder call, and an explicit `None`: the
        // fresh device in `dir` is never consulted.
        let mut probe = SysfsProbe::new(temp.base.clone(), None);
        assert!(!probe.activity_since(0));
        let mut probe = probe.with_input_activity_dir(None);
        assert!(!probe.activity_since(0));

        // Enabling, then disabling, then re-enabling resets
        // the baseline each time: a touch while disabled
        // does not read as an advance after re-enabling.
        let mut probe = probe.with_input_activity_dir(Some(dir.clone()));
        assert!(!probe.activity_since(FUTURE_SINCE), "baseline check");
        let mut probe = probe.with_input_activity_dir(None);
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched").unwrap();
        assert!(!probe.activity_since(0), "disabled means disabled");
        let mut probe = probe.with_input_activity_dir(Some(dir.clone()));
        assert!(!probe.activity_since(FUTURE_SINCE), "fresh baseline");
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(dir.join("event0"), "touched again").unwrap();
        assert!(probe.activity_since(FUTURE_SINCE));
    }

    // --- dry-run executor ----------------------------------

    #[test]
    fn dry_run_records_plans_and_succeeds() {
        let mut executor = DryRunExecutor::default();
        assert!(executor.plans.is_empty());
        let plan = ActuatorPlan {
            action: IdleAction::Lock,
            argv: vec!["loginctl".to_string(), "lock-session".to_string()],
            description: "Lock the session via loginctl".to_string(),
        };
        assert_eq!(executor.run(&plan), Ok(()));
        assert_eq!(executor.run(&plan), Ok(()));
        assert_eq!(executor.plans, vec![plan.clone(), plan]);
    }

    // --- run_loop with fakes -------------------------------

    /// Fake clock: `now` only moves when the loop sleeps;
    /// every sleep is recorded.
    struct FakeClock {
        now: Cell<i64>,
        sleeps: RefCell<Vec<i64>>,
    }

    impl FakeClock {
        fn new(now: i64) -> FakeClock {
            FakeClock {
                now: Cell::new(now),
                sleeps: RefCell::new(Vec::new()),
            }
        }
    }

    impl LoopClock for FakeClock {
        fn now_secs(&self) -> i64 {
            self.now.get()
        }

        fn sleep_secs(&self, secs: i64) {
            self.sleeps.borrow_mut().push(secs);
            self.now.set(self.now.get() + secs);
        }
    }

    /// Fake probe: scripted activity answers (then `false`),
    /// fixed power source, records every `since` it was asked.
    struct FakeProbe {
        on_ac: bool,
        activity: VecDeque<bool>,
        sinces: Vec<i64>,
    }

    impl FakeProbe {
        fn new(on_ac: bool, activity: &[bool]) -> FakeProbe {
            FakeProbe {
                on_ac,
                activity: activity.iter().copied().collect(),
                sinces: Vec::new(),
            }
        }
    }

    impl InputProbe for FakeProbe {
        fn on_ac(&self) -> bool {
            self.on_ac
        }

        fn activity_since(&mut self, since_secs: i64) -> bool {
            self.sinces.push(since_secs);
            self.activity.pop_front().unwrap_or(false)
        }
    }

    fn options(max_ticks: Option<u64>, wake_cap_secs: i64) -> LoopOptions {
        LoopOptions {
            max_ticks,
            wake_cap_secs,
            tz_offset_secs: 0,
            tz_database: None,
            status_file: None,
            status_dry_run: false,
            status_family_child_configured: false,
        }
    }

    #[test]
    fn loop_defaults_and_zero_ticks() {
        let defaults = LoopOptions::default();
        assert_eq!(defaults.max_ticks, None);
        assert_eq!(defaults.wake_cap_secs, 60);
        assert_eq!(defaults.tz_offset_secs, 0);
        assert!(defaults.tz_database.is_none());
        assert!(defaults.status_file.is_none());
        assert!(!defaults.status_dry_run);
        assert!(!defaults.status_family_child_configured);
        // No database: the fixed offset answers for every epoch.
        assert_eq!(defaults.tz_offset_at(0), 0);
        assert_eq!(defaults.tz_offset_at(1_772_928_000), 0);
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(1_000);
        let mut probe = FakeProbe::new(true, &[true]);
        let mut reports = 0;
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(0), 60),
            &mut |_| reports += 1,
        );
        assert_eq!(summary, LoopSummary::default());
        assert_eq!(reports, 0);
        assert!(clock.sleeps.borrow().is_empty());
        assert!(probe.sinces.is_empty());
    }

    #[test]
    fn loop_ticks_sleeps_between_only_and_asks_since_previous() {
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(1_700_000_000);
        let mut probe = FakeProbe::new(true, &[]);
        let mut report_wakes = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(3), 60),
            &mut |report| report_wakes.push(report.next_wake_delay_secs),
        );
        assert_eq!(summary.ticks, 3);
        assert_eq!(summary.executed, 0);
        assert_eq!(summary.refusals, 0);
        assert_eq!(summary.failures, 0);
        assert_eq!(summary.family_blocks, 0);
        assert_eq!(summary.family_gate_publishes, 0);
        assert_eq!(summary.family_gate_errors, 0);
        assert_eq!(summary.audit_errors, 0);
        // Nothing pending, so each tick reports the cap.
        assert_eq!(summary.last_next_wake_delay_secs, Some(60));
        assert_eq!(report_wakes, vec![Some(60), Some(60), Some(60)]);
        // Sleeps happen between ticks only: 3 ticks, 2 sleeps,
        // none after the last.
        assert_eq!(*clock.sleeps.borrow(), vec![60, 60]);
        // First tick asks activity since its own now; later
        // ticks since the previous tick's now.
        assert_eq!(
            probe.sinces,
            vec![1_700_000_000, 1_700_000_000, 1_700_000_060]
        );
        assert!(executor.plans.is_empty());
    }

    #[test]
    fn loop_sleeps_until_deadline_and_counts_execution() {
        // Lock after 120s idle; cap far away, so the sleep is
        // the tick's own next-wake delay.
        let mut svc = services(timeouts(0, 0, 0), 120, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(0);
        // Activity on the first tick anchors the idle watcher.
        let mut probe = FakeProbe::new(true, &[true]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(2), 3_600),
            &mut |_| {},
        );
        assert_eq!(*clock.sleeps.borrow(), vec![120]);
        assert_eq!(summary.ticks, 2);
        assert_eq!(summary.executed, 1, "the lock dispatched on tick two");
        assert_eq!(executor.plans.len(), 1);
        assert_eq!(executor.plans[0].action, IdleAction::Lock);
        assert_eq!(executor.plans[0].argv, ["loginctl", "lock-session"]);
    }

    #[test]
    fn loop_wake_cap_clamped_to_at_least_one() {
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(0);
        let mut probe = FakeProbe::new(true, &[]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(2), 0),
            &mut |_| {},
        );
        assert_eq!(summary.ticks, 2);
        assert_eq!(summary.last_next_wake_delay_secs, Some(1));
        assert_eq!(*clock.sleeps.borrow(), vec![1]);
    }

    #[test]
    fn loop_counts_refusals() {
        // Wayland display-off is refused by the planner.
        let mut svc = services(timeouts(5, 0, 0), 0, SessionKind::Wayland);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(0);
        let mut probe = FakeProbe::new(true, &[true]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(2), 3_600),
            &mut |_| {},
        );
        assert_eq!(*clock.sleeps.borrow(), vec![300]);
        assert_eq!(summary.refusals, 1);
        assert_eq!(summary.executed, 0);
        assert!(executor.plans.is_empty(), "refused plan never executes");
    }

    #[test]
    fn loop_counts_execution_failures() {
        struct FailingExecutor;
        impl ActuatorExecutor for FailingExecutor {
            fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
                Err(format!("fake failure for {:?}", plan.action))
            }
        }
        let mut svc = services(timeouts(0, 0, 0), 60, SessionKind::X11);
        let mut executor = FailingExecutor;
        let clock = FakeClock::new(0);
        let mut probe = FakeProbe::new(true, &[true]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(2), 3_600),
            &mut |_| {},
        );
        assert_eq!(summary.failures, 1);
        assert_eq!(summary.executed, 0);
    }

    #[test]
    fn loop_counts_audit_errors_without_stopping() {
        let temp = TempDir::new("audit-errors");
        let roots = temp.roots();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::policy_audit::audit_file(&roots),
            "not an audit line\n",
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            60,
            true,
            SessionKind::X11,
        );
        config.roots = Some(roots);
        let mut svc = SessionServices::new(config);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(0);
        let mut probe = FakeProbe::new(true, &[true]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(2), 3_600),
            &mut |_| {},
        );
        // The lock still dispatched; only its audit write failed.
        assert_eq!(summary.executed, 1);
        assert_eq!(summary.audit_errors, 1);
    }

    #[test]
    fn loop_counts_family_block_transition_once() {
        // Jo: 15-minute daily cap, mirroring the
        // session_services test seeding.
        let temp = TempDir::new("family-block");
        let roots = temp.roots();
        let mut settings = crate::settings_family::FamilySettings::default();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(15);
        settings.add_child(jo).unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&roots, "family"),
            settings.to_text(),
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        config.roots = Some(roots);
        let mut svc = SessionServices::new(config);
        let mut executor = DryRunExecutor::default();
        // 2026-12-18 12:00 UTC; the family minute cadence
        // wakes the loop every 60s, so 17 ticks span 16
        // minutes: the block lands at minute 15 and tick 17
        // is still blocked without a new transition.
        let clock = FakeClock::new(1_797_595_200);
        let mut probe = FakeProbe::new(true, &[]);
        let mut blocked_ticks = 0;
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(17), 60),
            &mut |report| {
                if matches!(
                    report.family_decision,
                    Some(crate::settings_applet_consumers::FamilyDecision::ScreenTimeExhausted)
                ) {
                    blocked_ticks += 1;
                }
            },
        );
        assert_eq!(summary.ticks, 17);
        assert_eq!(blocked_ticks, 2, "two ticks spent blocked");
        assert_eq!(summary.family_blocks, 1, "only the block transition counts");
        // Gate seam: remaining-mins changes every minute
        // until exhaustion (16 distinct snapshots), then the
        // final still-blocked tick dedups.
        assert_eq!(summary.family_gate_publishes, 16);
        assert_eq!(summary.family_gate_errors, 0);
        assert_eq!(summary.audit_errors, 0);
        assert_eq!(clock.sleeps.borrow().len(), 16);
        assert!(clock.sleeps.borrow().iter().all(|delay| *delay == 60));
    }

    #[test]
    fn loop_counts_family_gate_publishes_with_dedup() {
        // Jo with no cap: every tick renders the same
        // allowed/none snapshot within the hour. Ticks at
        // +0/+60/+120s: publish, dedup, then stamp refresh
        // at GATE_REFRESH_SECS so readers never see the
        // verdict age out under a live loop.
        let temp = TempDir::new("gate-publishes");
        let roots = temp.roots();
        let mut svc = family_services(roots.clone(), None);
        let mut executor = DryRunExecutor::default();
        // 2026-12-18 12:00 UTC; family cadence sleeps 60s.
        let clock = FakeClock::new(1_797_595_200);
        let mut probe = FakeProbe::new(true, &[]);
        let mut published_flags = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(3), 60),
            &mut |report| published_flags.push(report.family_gate_published),
        );
        assert_eq!(summary.ticks, 3);
        assert_eq!(published_flags, vec![true, false, true]);
        assert_eq!(summary.family_gate_publishes, 2);
        assert_eq!(summary.family_gate_errors, 0);
        let gate = crate::family_gate::family_gate_file(&roots);
        let text = std::fs::read_to_string(&gate).unwrap();
        assert!(text.contains("child\tJo\n"), "{text:?}");
        assert!(text.contains("decision\tallowed\n"), "{text:?}");
        assert!(text.contains("remaining-mins\tnone\n"), "{text:?}");
        assert!(
            text.contains("updated-epoch-secs\t1797595320\n"),
            "{text:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn loop_counts_family_gate_errors_without_stopping() {
        // Symlinked gate target: every tick's publish fails,
        // is counted, and the loop keeps ticking; the victim
        // is never written through.
        let temp = TempDir::new("gate-errors");
        let roots = temp.roots();
        let mut svc = family_services(roots.clone(), Some(15));
        let victim = temp.base.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, crate::family_gate::family_gate_file(&roots)).unwrap();
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(1_797_595_200);
        let mut probe = FakeProbe::new(true, &[]);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(3), 60),
            &mut |_| {},
        );
        assert_eq!(summary.ticks, 3);
        assert_eq!(summary.family_gate_publishes, 0);
        assert_eq!(summary.family_gate_errors, 3);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
    }

    /// Minimal synthetic TZif v1 fixture: standard time
    /// UTC-5 ("EST") until 2026-03-08T00:00:00Z
    /// (epoch 1_772_928_000), then daylight UTC-4 ("EDT").
    /// One transition, two types, no leap seconds.
    fn tzif_dst_fixture() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"TZif");
        bytes.push(0); // version 1
        bytes.extend_from_slice(&[0; 15]); // reserved
                                           // Header counts: isutcnt, isstdcnt, leapcnt,
                                           // timecnt, typecnt, charcnt.
        for count in [0i32, 0, 0, 1, 2, 8] {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        // The single transition, to type index 1 (daylight).
        bytes.extend_from_slice(&1_772_928_000i32.to_be_bytes());
        bytes.push(1);
        // ttinfo records: gmtoff, isdst, abbreviation index.
        for (gmtoff, isdst, abbrind) in [(-18_000i32, 0u8, 0u8), (-14_400, 1, 4)] {
            bytes.extend_from_slice(&gmtoff.to_be_bytes());
            bytes.push(isdst);
            bytes.push(abbrind);
        }
        bytes.extend_from_slice(b"EST\0EDT\0");
        bytes
    }

    #[test]
    fn loop_tz_database_flips_family_hour_across_dst_transition() {
        const TRANSITION: i64 = 1_772_928_000; // 2026-03-08T00:00:00Z
        let database = TzDatabase::parse(&tzif_dst_fixture()).expect("fixture parses");
        assert_eq!(database.offset_at(TRANSITION - 1), -18_000);
        assert!(!database.is_dst_at(TRANSITION - 1));
        assert_eq!(database.abbreviation_at(TRANSITION - 1), "EST");
        assert_eq!(database.offset_at(TRANSITION), -14_400);
        assert!(database.is_dst_at(TRANSITION));
        assert_eq!(database.abbreviation_at(TRANSITION), "EDT");

        // The database wins over the fixed offset (left at 0
        // here, which would put both ticks on 2026-03-08).
        let mut opts = options(Some(3), 60);
        opts.tz_database = Some(Arc::new(database));
        assert_eq!(opts.tz_offset_at(TRANSITION - 3_600), -18_000);
        assert_eq!(opts.tz_offset_at(TRANSITION), -14_400);
        // Spring forward: local 18:00 jumps to 20:00, skipping
        // 19:00, on the same local date.
        assert_eq!(
            civil_date_hour(TRANSITION - 3_600, opts.tz_offset_at(TRANSITION - 3_600)),
            ("2026-03-07".to_string(), 18)
        );
        assert_eq!(
            civil_date_hour(TRANSITION, opts.tz_offset_at(TRANSITION)),
            ("2026-03-07".to_string(), 20)
        );

        // Jo has a 20:00-07:00 bedtime and no screen-time cap,
        // so the family decision flips to Bedtime exactly when
        // the database offset springs forward. Ticks run at
        // TRANSITION-120, -60, and TRANSITION (family cadence
        // sleeps 60s): local 18:58, 18:59, then 20:00.
        fn bedtime_services(tag: &str) -> (TempDir, SessionServices) {
            let temp = TempDir::new(tag);
            let roots = temp.roots();
            let mut settings = crate::settings_family::FamilySettings::default();
            let mut jo = crate::settings_family::ChildProfile::new(
                "Jo",
                crate::settings_family::AgeBand::Under13,
            )
            .unwrap();
            jo.bedtime = Some(crate::settings_family::BedtimeWindow::new(20, 7).unwrap());
            settings.add_child(jo).unwrap();
            std::fs::create_dir_all(&roots.state_dir).unwrap();
            std::fs::write(
                crate::settings_applet_backends::state_file(&roots, "family"),
                settings.to_text(),
            )
            .unwrap();
            let mut config = SessionServicesConfig::new(
                timeouts(0, 0, 0),
                timeouts(0, 0, 0),
                0,
                true,
                SessionKind::X11,
            );
            config.family = Some(FamilyConfig::new("Jo", None));
            config.roots = Some(roots);
            (temp, SessionServices::new(config))
        }

        let (_temp, mut svc) = bedtime_services("tz-database-dst");
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(TRANSITION - 120);
        let mut probe = FakeProbe::new(true, &[]);
        let mut decisions = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &opts,
            &mut |report| decisions.push(report.family_decision.clone()),
        );
        assert_eq!(summary.ticks, 3);
        assert_eq!(decisions.len(), 3);
        assert_ne!(
            decisions[0],
            Some(crate::settings_applet_consumers::FamilyDecision::Bedtime),
            "18:58 local is before bedtime"
        );
        assert_ne!(
            decisions[1],
            Some(crate::settings_applet_consumers::FamilyDecision::Bedtime),
            "18:59 local is before bedtime"
        );
        assert_eq!(
            decisions[2],
            Some(crate::settings_applet_consumers::FamilyDecision::Bedtime),
            "the spring-forward tick lands at 20:00 local"
        );
        assert_eq!(summary.family_blocks, 1);

        // Control: the fixed standard-time offset alone would
        // read 19:00 at the transition tick and stay allowed,
        // so the flip above came from the database.
        let (_temp, mut svc) = bedtime_services("tz-fixed-control");
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(TRANSITION - 120);
        let mut probe = FakeProbe::new(true, &[]);
        let mut fixed = options(Some(3), 60);
        fixed.tz_offset_secs = -18_000;
        let mut decisions = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &fixed,
            &mut |report| decisions.push(report.family_decision.clone()),
        );
        assert_eq!(summary.family_blocks, 0);
        assert!(decisions
            .iter()
            .all(|decision| *decision
                != Some(crate::settings_applet_consumers::FamilyDecision::Bedtime)));
    }

    // --- status seam -------------------------------------

    /// Probe that snapshots the status file on every
    /// activity check (which happens before each tick, so
    /// the first snapshot is the `starting` publish) and
    /// reports activity only on the first check.
    struct StatusProbe {
        status_file: PathBuf,
        seen: Vec<Option<SessionServicesStatus>>,
    }

    impl InputProbe for StatusProbe {
        fn on_ac(&self) -> bool {
            true
        }

        fn activity_since(&mut self, _since_secs: i64) -> bool {
            let first = self.seen.is_empty();
            self.seen.push(load_status(&self.status_file).ok());
            first
        }
    }

    fn expected_status(
        state: SessionServicesState,
        updated_epoch_secs: i64,
        ticks: u64,
        executed: u64,
        next_wake_delay_secs: Option<i64>,
    ) -> SessionServicesStatus {
        SessionServicesStatus {
            state,
            started_epoch_secs: 1_000,
            updated_epoch_secs,
            ticks,
            executed,
            refusals: 0,
            failures: 0,
            family_blocks: 0,
            family_gate_publishes: 0,
            family_gate_errors: 0,
            audit_errors: 0,
            status_errors: 0,
            next_wake_delay_secs,
            dry_run: true,
            family_child_configured: true,
            // The loop stamps its own pid on every publish,
            // so the seam roundtrips with this process's pid.
            writer_pid: Some(std::process::id()),
        }
    }

    #[test]
    fn loop_status_lifecycle_starting_running_finished() {
        let temp = TempDir::new("status-lifecycle");
        let status_file = temp.base.join("session-services-status.txt");
        // Lock after 120s idle, as in the deadline test, so
        // the counts move between ticks.
        let mut svc = services(timeouts(0, 0, 0), 120, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(1_000);
        let mut probe = StatusProbe {
            status_file: status_file.clone(),
            seen: Vec::new(),
        };
        let mut opts = options(Some(2), 3_600);
        opts.status_file = Some(status_file.clone());
        opts.status_dry_run = true;
        opts.status_family_child_configured = true;
        // The running snapshot is published before the
        // report callback, so the callback reads it back.
        let mut running = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &opts,
            &mut |_| running.push(load_status(&status_file).unwrap()),
        );
        assert_eq!(summary.ticks, 2);
        assert_eq!(summary.executed, 1);
        assert_eq!(summary.status_errors, 0);
        // Before tick one the seam said `starting` with zero
        // counts; before tick two, tick one's `running`.
        assert_eq!(
            probe.seen,
            vec![
                Some(expected_status(
                    SessionServicesState::Starting,
                    1_000,
                    0,
                    0,
                    None
                )),
                Some(expected_status(
                    SessionServicesState::Running,
                    1_000,
                    1,
                    0,
                    Some(120)
                )),
            ]
        );
        assert_eq!(
            running,
            vec![
                expected_status(SessionServicesState::Running, 1_000, 1, 0, Some(120)),
                expected_status(SessionServicesState::Running, 1_120, 2, 1, Some(3_600)),
            ]
        );
        assert_eq!(
            load_status(&status_file).unwrap(),
            expected_status(SessionServicesState::Finished, 1_120, 2, 1, None)
        );
    }

    #[test]
    fn loop_status_zero_ticks_still_finishes() {
        let temp = TempDir::new("status-zero-ticks");
        let status_file = temp.base.join("status.txt");
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(500);
        let mut probe = FakeProbe::new(true, &[]);
        let mut opts = options(Some(0), 60);
        opts.status_file = Some(status_file.clone());
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &opts,
            &mut |_| {},
        );
        assert_eq!(summary, LoopSummary::default());
        let finished = load_status(&status_file).unwrap();
        assert_eq!(finished.state, SessionServicesState::Finished);
        assert_eq!(finished.started_epoch_secs, 500);
        // No tick ran, so updated is the start stamp.
        assert_eq!(finished.updated_epoch_secs, 500);
        assert_eq!(finished.ticks, 0);
        assert_eq!(finished.next_wake_delay_secs, None);
        assert_eq!(finished.writer_pid, Some(std::process::id()));
    }

    #[test]
    fn loop_status_errors_counted_and_loop_completes() {
        // Missing parent: every publish fails (starting,
        // two running, finished), the loop still completes,
        // and the parent is never created.
        let temp = TempDir::new("status-missing-parent");
        let status_file = temp.base.join("nope").join("status.txt");
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(0);
        let mut probe = FakeProbe::new(true, &[]);
        let mut opts = options(Some(2), 60);
        opts.status_file = Some(status_file);
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &opts,
            &mut |_| {},
        );
        assert_eq!(summary.ticks, 2);
        assert_eq!(summary.status_errors, 4);
        assert!(!temp.base.join("nope").exists());

        // Symlinked status path: same counting, victim
        // intact, loop completes.
        #[cfg(unix)]
        {
            let temp = TempDir::new("status-symlink");
            let victim = temp.base.join("victim.txt");
            std::fs::write(&victim, "victim\n").unwrap();
            let status_file = temp.base.join("status.txt");
            std::os::unix::fs::symlink(&victim, &status_file).unwrap();
            let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
            let mut executor = DryRunExecutor::default();
            let clock = FakeClock::new(0);
            let mut probe = FakeProbe::new(true, &[]);
            let mut opts = options(Some(2), 60);
            opts.status_file = Some(status_file);
            let summary = run_loop(
                &mut svc,
                &mut executor,
                &clock,
                &mut probe,
                &opts,
                &mut |_| {},
            );
            assert_eq!(summary.ticks, 2);
            assert_eq!(summary.status_errors, 4);
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        }
    }

    #[test]
    fn loop_status_error_carried_by_next_successful_publish() {
        // The parent appears only once the first tick is
        // being prepared, so the `starting` publish fails
        // and the first `running` publish must carry the
        // failure in its status_errors count.
        struct ParentCreatingProbe {
            parent: PathBuf,
        }
        impl InputProbe for ParentCreatingProbe {
            fn on_ac(&self) -> bool {
                true
            }
            fn activity_since(&mut self, _since_secs: i64) -> bool {
                std::fs::create_dir_all(&self.parent).unwrap();
                false
            }
        }
        let temp = TempDir::new("status-error-carried");
        let parent = temp.base.join("appears");
        let status_file = parent.join("status.txt");
        let mut svc = services(timeouts(0, 0, 0), 0, SessionKind::X11);
        let mut executor = DryRunExecutor::default();
        let clock = FakeClock::new(42);
        let mut probe = ParentCreatingProbe {
            parent: parent.clone(),
        };
        let mut opts = options(Some(1), 60);
        opts.status_file = Some(status_file.clone());
        let mut running = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &opts,
            &mut |_| running.push(load_status(&status_file).unwrap()),
        );
        assert_eq!(summary.ticks, 1);
        assert_eq!(summary.status_errors, 1);
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].state, SessionServicesState::Running);
        assert_eq!(running[0].status_errors, 1);
        let finished = load_status(&status_file).unwrap();
        assert_eq!(finished.state, SessionServicesState::Finished);
        assert_eq!(finished.status_errors, 1);
        assert_eq!(finished.started_epoch_secs, 42);
        assert_eq!(finished.updated_epoch_secs, 42);
    }
    #[test]
    fn loop_threads_family_app_identity_to_gate_seam() {
        // Jo with a Paint-only allowlist; the loop is
        // configured with Browser as the launching app, so
        // the tick report and the published gate seam must
        // carry the exact refusal, not a session-level pass.
        let temp = TempDir::new("family-app");
        let roots = temp.roots();
        let mut settings = crate::settings_family::FamilySettings::default();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.allowed_apps = vec!["Paint".into()];
        settings.add_child(jo).unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&roots, "family"),
            settings.to_text(),
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new_with_app("Jo", None, Some("Browser")));
        config.roots = Some(roots.clone());
        let mut svc = SessionServices::new(config);
        let mut executor = DryRunExecutor::default();
        // 2026-12-18 12:00 UTC, one tick.
        let clock = FakeClock::new(1_797_595_200);
        let mut probe = FakeProbe::new(true, &[]);
        let mut launches = Vec::new();
        let summary = run_loop(
            &mut svc,
            &mut executor,
            &clock,
            &mut probe,
            &options(Some(1), 60),
            &mut |report| {
                launches.push((
                    report.family_app.clone(),
                    report.family_launch_decision.clone(),
                ))
            },
        );
        assert_eq!(summary.ticks, 1);
        assert_eq!(summary.family_gate_publishes, 1);
        assert_eq!(summary.family_gate_errors, 0);
        assert_eq!(
            launches,
            vec![(
                Some("Browser".to_string()),
                Some(
                    crate::settings_applet_consumers::FamilyLaunchDecision::AppNotAllowed(
                        "Browser".into()
                    )
                )
            )]
        );
        let text = std::fs::read_to_string(crate::family_gate::family_gate_file(&roots)).unwrap();
        assert!(text.contains("decision\tapp-not-allowed\n"), "{text:?}");
        assert!(text.contains("app\tBrowser\n"), "{text:?}");
    }
}
