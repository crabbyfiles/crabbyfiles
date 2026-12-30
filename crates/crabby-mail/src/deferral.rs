//! Mail Leap-11: snooze / send-later *planning* depth.
//!
//! What already existed: fixed-offset presets and two separate
//! deadline queues ([`crate::productivity::snooze_until`] /
//! [`crate::SnoozeQueue`], [`crate::triage::send_later_at`] /
//! [`crate::ScheduledSendQueue`]). Those honestly state their
//! limit: a fixed UTC offset, so a "tomorrow 08:00" snooze set
//! the evening before a DST change wakes an hour off, there is
//! no quiet-hours or workday policy, no recurring preset, and
//! nothing orders snoozes and scheduled sends against each
//! other (or notices the same item sitting in both queues).
//!
//! This module is that planner layer, pure and deterministic:
//!
//! * [`ZoneClock`] — a caller-supplied offset-transition table
//!   (the host owns the tz database; mail deliberately carries
//!   none). Wall times resolve with explicit DST gap (spring
//!   forward) and overlap (fall back) policies, and the
//!   resolution that applied is reported, never hidden.
//! * [`plan_deferral`] — one preset (later today, tomorrow,
//!   next weekday, in N days, custom wall/unix, after a delay)
//!   through a [`DeferPolicy`]: quiet hours (windows may wrap
//!   midnight) with defer/advance/reject behaviour, allowed
//!   weekdays, minimum lead and maximum horizon. Every change
//!   the policy makes is an [`Adjustment`] on the plan.
//! * [`expand_recurring`] — recurring snooze/send presets
//!   (daily, selected weekdays, weekly, monthly-by-day) that
//!   keep their wall-clock time across DST transitions.
//! * [`DeferralQueue`] — one ordered queue over both kinds:
//!   due, then priority, then insertion order; cancellation
//!   tombstones, rescheduling, bounded batch draining with
//!   lateness/staleness, same-target cross-kind conflict
//!   detection, and bounded serialization.
//!
//! Honest limits: nothing here talks to a server, wakes mail,
//! or sends anything — a plan is an instant plus its reasons,
//! and draining hands entries to the caller exactly like the
//! Leap-3 queues. A [`ZoneClock`] is only as correct as the
//! transition table the host supplies; an empty table is a
//! fixed offset and is labelled as such by construction.

use crate::{ScheduledSendQueue, SnoozeQueue};
use std::collections::BTreeSet;
use std::fmt;

const DAY_SECS: i64 = 86_400;
/// Largest offset magnitude accepted (UTC+14:00 is the extreme).
pub const MAX_OFFSET_SECS: i64 = 14 * 3_600;
/// Most transitions one [`ZoneClock`] may carry.
pub const MAX_ZONE_TRANSITIONS: usize = 512;
/// Largest single offset jump accepted (a skipped civil day,
/// e.g. Samoa 2011, is 24h; anything beyond is corrupt input).
pub const MAX_OFFSET_JUMP_SECS: i64 = 26 * 3_600;
/// Instants the planner accepts: 1970-01-01 ..= 2100-01-01 UTC.
pub const MIN_PLAN_UNIX: i64 = 0;
pub const MAX_PLAN_UNIX: i64 = 4_102_444_800;
/// Default furthest a deferral may be planned ahead (366 days,
/// matching the Leap-3 scheduled-send horizon).
pub const DEFAULT_MAX_AHEAD_SECS: i64 = 366 * DAY_SECS;
/// Most occurrences one recurring expansion returns.
pub const MAX_RECURRING_OCCURRENCES: usize = 366;
/// Most entries one [`DeferralQueue`] retains (incl. tombstones).
pub const MAX_DEFERRAL_ENTRIES: usize = 1_024;
/// Longest entry/target id accepted (chars are bytes here; ids
/// are local identifiers, and tab/newline are refused so the
/// serialized form stays line-safe).
pub const MAX_DEFERRAL_ID_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeferError {
    InvalidNow(i64),
    InvalidOffset(i64),
    InvalidTransition(String),
    InvalidWallTime(String),
    InvalidPreset(String),
    InvalidPolicy(String),
    /// Wall time falls in a DST gap and the policy rejects it.
    GapRejected,
    /// Wall time occurs twice and the policy rejects it.
    OverlapRejected,
    /// Due instant is not far enough in the future.
    TooSoon {
        due_unix: i64,
        earliest_unix: i64,
    },
    /// Due instant is beyond the policy horizon.
    TooFarAhead {
        due_unix: i64,
        latest_unix: i64,
    },
    /// Due instant lands in quiet hours and the policy rejects.
    QuietHours {
        due_unix: i64,
    },
    /// Quiet/workday adjustments did not converge.
    PolicyLoop,
    InvalidId(String),
    DuplicateId(String),
    UnknownId(String),
    AlreadyCancelled(String),
    QueueFull,
    /// Same target already pending as the other kind.
    CrossKindConflict {
        target_id: String,
    },
    Overflow,
}

impl fmt::Display for DeferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeferError::InvalidNow(t) => write!(f, "invalid current time {t}"),
            DeferError::InvalidOffset(o) => write!(f, "invalid UTC offset {o}s"),
            DeferError::InvalidTransition(m)
            | DeferError::InvalidWallTime(m)
            | DeferError::InvalidPreset(m)
            | DeferError::InvalidPolicy(m)
            | DeferError::InvalidId(m) => write!(f, "{m}"),
            DeferError::GapRejected => {
                write!(
                    f,
                    "wall time does not occur (DST gap) and policy rejects it"
                )
            }
            DeferError::OverlapRejected => {
                write!(
                    f,
                    "wall time occurs twice (DST overlap) and policy rejects it"
                )
            }
            DeferError::TooSoon {
                due_unix,
                earliest_unix,
            } => write!(
                f,
                "due {due_unix} is before the earliest allowed {earliest_unix}"
            ),
            DeferError::TooFarAhead {
                due_unix,
                latest_unix,
            } => write!(
                f,
                "due {due_unix} is beyond the latest allowed {latest_unix}"
            ),
            DeferError::QuietHours { due_unix } => {
                write!(
                    f,
                    "due {due_unix} falls in quiet hours and policy rejects it"
                )
            }
            DeferError::PolicyLoop => {
                write!(f, "quiet-hours/workday policy did not converge")
            }
            DeferError::DuplicateId(id) => write!(f, "duplicate deferral id {id:?}"),
            DeferError::UnknownId(id) => write!(f, "unknown deferral id {id:?}"),
            DeferError::AlreadyCancelled(id) => {
                write!(f, "deferral {id:?} is already cancelled")
            }
            DeferError::QueueFull => write!(f, "deferral queue is full"),
            DeferError::CrossKindConflict { target_id } => write!(
                f,
                "target {target_id:?} is already pending as the other deferral kind"
            ),
            DeferError::Overflow => write!(f, "time arithmetic overflow"),
        }
    }
}

impl std::error::Error for DeferError {}

pub type DeferResult<T> = Result<T, DeferError>;

fn check_now(now_unix: i64) -> DeferResult<()> {
    if !(MIN_PLAN_UNIX..=MAX_PLAN_UNIX).contains(&now_unix) {
        return Err(DeferError::InvalidNow(now_unix));
    }
    Ok(())
}

fn check_offset(offset_secs: i64) -> DeferResult<()> {
    if offset_secs.abs() > MAX_OFFSET_SECS {
        return Err(DeferError::InvalidOffset(offset_secs));
    }
    Ok(())
}

// ---------------- civil calendar helpers ----------------

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's algorithm; exact for all inputs here).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    foundation::time::days_from_civil_any_month(year, month, day)
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    foundation::time::civil_from_days(days)
}

pub fn is_leap_year(year: i64) -> bool {
    foundation::time::is_leap_year(year)
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    foundation::time::days_in_month(year, month)
}

/// Monday-first weekday for a day count (1970-01-01 was Thursday,
/// index 3). Returns 0=Mon .. 6=Sun.
pub fn weekday_of_days(days: i64) -> u8 {
    (days + 3).rem_euclid(7) as u8
}

/// A local wall-clock time: a civil day plus seconds into it.
/// Deliberately zone-free; [`ZoneClock`] turns it into an
/// instant (or explains why it cannot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WallTime {
    pub days: i64,
    pub secs_of_day: u32,
}

impl WallTime {
    pub fn new(days: i64, secs_of_day: u32) -> DeferResult<WallTime> {
        if secs_of_day >= DAY_SECS as u32 {
            return Err(DeferError::InvalidWallTime(format!(
                "seconds of day {secs_of_day} out of range"
            )));
        }
        // Keep the naive reading inside the planner's instant
        // range plus one day of offset slack on either side.
        let naive = days
            .checked_mul(DAY_SECS)
            .and_then(|d| d.checked_add(i64::from(secs_of_day)))
            .ok_or(DeferError::Overflow)?;
        if naive < MIN_PLAN_UNIX - DAY_SECS || naive > MAX_PLAN_UNIX + DAY_SECS {
            return Err(DeferError::InvalidWallTime(format!(
                "wall time day {days} outside the supported range"
            )));
        }
        Ok(WallTime { days, secs_of_day })
    }

    pub fn from_civil(
        year: i64,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> DeferResult<WallTime> {
        if !(1970..=2100).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour >= 24
            || minute >= 60
            || second >= 60
        {
            return Err(DeferError::InvalidWallTime(format!(
                "invalid civil time {year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
            )));
        }
        WallTime::new(
            days_from_civil(year, month, day),
            hour * 3_600 + minute * 60 + second,
        )
    }

    pub fn civil(self) -> (i64, u32, u32) {
        civil_from_days(self.days)
    }

    pub fn weekday(self) -> u8 {
        weekday_of_days(self.days)
    }

    pub fn add_days(self, days: i64) -> DeferResult<WallTime> {
        WallTime::new(
            self.days.checked_add(days).ok_or(DeferError::Overflow)?,
            self.secs_of_day,
        )
    }

    pub fn with_secs_of_day(self, secs_of_day: u32) -> DeferResult<WallTime> {
        WallTime::new(self.days, secs_of_day)
    }

    /// The wall reading as if it were UTC (the naive value the
    /// offset is subtracted from).
    pub fn naive_unix(self) -> i64 {
        self.days * DAY_SECS + i64::from(self.secs_of_day)
    }

    pub fn label(self) -> String {
        let (y, m, d) = self.civil();
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
            self.secs_of_day / 3_600,
            (self.secs_of_day % 3_600) / 60,
            self.secs_of_day % 60
        )
    }
}

// ---------------- zone clock ----------------

/// One offset change: at `at_unix` the offset moves from
/// `offset_before_secs` to `offset_after_secs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffsetTransition {
    pub at_unix: i64,
    pub offset_before_secs: i64,
    pub offset_after_secs: i64,
}

/// What to do with a wall time that never occurs (spring
/// forward). `ShiftForward` reads it under the pre-transition
/// offset, landing after the gap with the wall clock advanced
/// by the jump (the RFC 5545 reading).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GapPolicy {
    #[default]
    ShiftForward,
    /// Read under the post-transition offset (before the gap).
    ShiftBackward,
    Reject,
}

/// What to do with a wall time that occurs twice (fall back).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OverlapPolicy {
    #[default]
    Earlier,
    Later,
    Reject,
}

/// How a wall time resolved to an instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WallResolutionKind {
    Unique,
    GapShiftedForward,
    GapShiftedBackward,
    AmbiguousEarlier,
    AmbiguousLater,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedWall {
    pub unix: i64,
    pub offset_secs: i64,
    pub kind: WallResolutionKind,
}

/// A timezone as an offset-transition table supplied by the
/// host. Validation is strict: transitions must be strictly
/// increasing, chain (each `before` equals the previous
/// `after`, the first equals the base offset), and jump by at
/// most [`MAX_OFFSET_JUMP_SECS`], so a corrupt table is refused
/// rather than silently producing wrong due times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneClock {
    base_offset_secs: i64,
    transitions: Vec<OffsetTransition>,
}

impl ZoneClock {
    pub fn fixed(offset_secs: i64) -> DeferResult<ZoneClock> {
        ZoneClock::new(offset_secs, Vec::new())
    }

    pub fn new(
        base_offset_secs: i64,
        transitions: Vec<OffsetTransition>,
    ) -> DeferResult<ZoneClock> {
        check_offset(base_offset_secs)?;
        if transitions.len() > MAX_ZONE_TRANSITIONS {
            return Err(DeferError::InvalidTransition(format!(
                "too many transitions ({} > {MAX_ZONE_TRANSITIONS})",
                transitions.len()
            )));
        }
        let mut expected_before = base_offset_secs;
        let mut prev_at: Option<i64> = None;
        for t in &transitions {
            check_offset(t.offset_before_secs)?;
            check_offset(t.offset_after_secs)?;
            if !(MIN_PLAN_UNIX..=MAX_PLAN_UNIX).contains(&t.at_unix) {
                return Err(DeferError::InvalidTransition(format!(
                    "transition instant {} outside the supported range",
                    t.at_unix
                )));
            }
            if let Some(prev) = prev_at {
                if t.at_unix <= prev {
                    return Err(DeferError::InvalidTransition(
                        "transitions must be strictly increasing".into(),
                    ));
                }
            }
            if t.offset_before_secs != expected_before {
                return Err(DeferError::InvalidTransition(format!(
                    "transition at {} expects offset_before {} but the table so far gives {}",
                    t.at_unix, t.offset_before_secs, expected_before
                )));
            }
            let jump = t.offset_after_secs - t.offset_before_secs;
            if jump == 0 || jump.abs() > MAX_OFFSET_JUMP_SECS {
                return Err(DeferError::InvalidTransition(format!(
                    "transition at {} jumps by {jump}s",
                    t.at_unix
                )));
            }
            expected_before = t.offset_after_secs;
            prev_at = Some(t.at_unix);
        }
        Ok(ZoneClock {
            base_offset_secs,
            transitions,
        })
    }

    pub fn base_offset_secs(&self) -> i64 {
        self.base_offset_secs
    }

    pub fn transitions(&self) -> &[OffsetTransition] {
        &self.transitions
    }

    pub fn is_fixed(&self) -> bool {
        self.transitions.is_empty()
    }

    /// Offset in force at an instant.
    pub fn offset_at(&self, unix: i64) -> i64 {
        let idx = self.transitions.partition_point(|t| t.at_unix <= unix);
        if idx == 0 {
            self.base_offset_secs
        } else {
            self.transitions[idx - 1].offset_after_secs
        }
    }

    /// Wall reading of an instant, with the offset in force.
    pub fn unix_to_wall(&self, unix: i64) -> DeferResult<(WallTime, i64)> {
        let offset = self.offset_at(unix);
        let local = unix.checked_add(offset).ok_or(DeferError::Overflow)?;
        let days = local.div_euclid(DAY_SECS);
        let secs = local.rem_euclid(DAY_SECS) as u32;
        Ok((WallTime::new(days, secs)?, offset))
    }

    fn distinct_offsets(&self) -> Vec<i64> {
        let mut out = vec![self.base_offset_secs];
        for t in &self.transitions {
            if !out.contains(&t.offset_after_secs) {
                out.push(t.offset_after_secs);
            }
        }
        out
    }

    /// Resolve a wall time to an instant under explicit gap /
    /// overlap policies. Candidate instants are checked against
    /// the table itself, so the answer is exact for the table
    /// given: one candidate is unique, two are an overlap, zero
    /// is a gap.
    pub fn wall_to_unix(
        &self,
        wall: WallTime,
        gap: GapPolicy,
        overlap: OverlapPolicy,
    ) -> DeferResult<ResolvedWall> {
        let naive = wall.naive_unix();
        let mut candidates: Vec<ResolvedWall> = Vec::new();
        for offset in self.distinct_offsets() {
            let unix = naive.checked_sub(offset).ok_or(DeferError::Overflow)?;
            if self.offset_at(unix) == offset {
                candidates.push(ResolvedWall {
                    unix,
                    offset_secs: offset,
                    kind: WallResolutionKind::Unique,
                });
            }
        }
        candidates.sort_by_key(|c| c.unix);
        candidates.dedup_by_key(|c| c.unix);
        match candidates.len() {
            1 => Ok(candidates[0]),
            0 => {
                // Gap: find the forward jump whose skipped wall
                // interval [at+before, at+after) contains `naive`.
                for t in &self.transitions {
                    if t.offset_after_secs > t.offset_before_secs {
                        let gap_start = t.at_unix + t.offset_before_secs;
                        let gap_end = t.at_unix + t.offset_after_secs;
                        if naive >= gap_start && naive < gap_end {
                            return match gap {
                                GapPolicy::ShiftForward => Ok(ResolvedWall {
                                    unix: naive - t.offset_before_secs,
                                    offset_secs: t.offset_after_secs,
                                    kind: WallResolutionKind::GapShiftedForward,
                                }),
                                GapPolicy::ShiftBackward => Ok(ResolvedWall {
                                    unix: naive - t.offset_after_secs,
                                    offset_secs: t.offset_before_secs,
                                    kind: WallResolutionKind::GapShiftedBackward,
                                }),
                                GapPolicy::Reject => Err(DeferError::GapRejected),
                            };
                        }
                    }
                }
                // Zero candidates without a containing gap means
                // the wall time is outside the table's coverage
                // in a way validation should have prevented.
                Err(DeferError::InvalidWallTime(format!(
                    "wall time {} does not resolve in this zone table",
                    wall.label()
                )))
            }
            _ => match overlap {
                OverlapPolicy::Earlier => Ok(ResolvedWall {
                    kind: WallResolutionKind::AmbiguousEarlier,
                    ..candidates[0]
                }),
                OverlapPolicy::Later => Ok(ResolvedWall {
                    kind: WallResolutionKind::AmbiguousLater,
                    ..*candidates.last().expect("at least two candidates")
                }),
                OverlapPolicy::Reject => Err(DeferError::OverlapRejected),
            },
        }
    }
}

// ---------------- presets and policy ----------------

/// Which queue a deferral belongs to. Snoozed mail wakes into
/// the inbox; a scheduled send is handed to the Outbox. The
/// planner treats them uniformly; the caller drains each kind
/// to its own surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeferKind {
    Snooze,
    SendLater,
}

impl DeferKind {
    pub fn label(self) -> &'static str {
        match self {
            DeferKind::Snooze => "snooze",
            DeferKind::SendLater => "send-later",
        }
    }

    pub fn other(self) -> DeferKind {
        match self {
            DeferKind::Snooze => DeferKind::SendLater,
            DeferKind::SendLater => DeferKind::Snooze,
        }
    }
}

/// A due-time preset. Wall-clock presets keep their local time
/// across DST transitions (that is the point of the planner);
/// `AfterSecs` and `AtUnix` are instant-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferPreset {
    /// `now + secs` (secs must be positive).
    AfterSecs(i64),
    /// Today at `secs_of_day` local; if that has passed, the
    /// same time tomorrow (reported as an adjustment).
    LaterTodayAt {
        secs_of_day: u32,
    },
    TomorrowAt {
        secs_of_day: u32,
    },
    /// Next `weekday` (0=Mon..6=Sun) at `secs_of_day`. With
    /// `strict`, today never counts even if the time is ahead.
    NextWeekdayAt {
        weekday: u8,
        secs_of_day: u32,
        strict: bool,
    },
    /// `days` local days from today at `secs_of_day`
    /// (days >= 1; use `LaterTodayAt` for today).
    InDaysAt {
        days: i64,
        secs_of_day: u32,
    },
    AtWall(WallTime),
    AtUnix(i64),
}

impl DeferPreset {
    pub fn label(self) -> &'static str {
        match self {
            DeferPreset::AfterSecs(_) => "after delay",
            DeferPreset::LaterTodayAt { .. } => "later today",
            DeferPreset::TomorrowAt { .. } => "tomorrow",
            DeferPreset::NextWeekdayAt { .. } => "next weekday",
            DeferPreset::InDaysAt { .. } => "in days",
            DeferPreset::AtWall(_) => "custom wall time",
            DeferPreset::AtUnix(_) => "custom instant",
        }
    }
}

/// One quiet-hours window in local wall time. `end <= start`
/// wraps midnight (22:00-07:00); `start == end` is invalid (a
/// full quiet day is expressed with allowed weekdays instead).
/// The window belongs to the weekday it *starts* on, so a
/// Friday 22:00-07:00 window covers early Saturday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietWindow {
    /// Monday-first flags for the day the window starts.
    pub weekdays: [bool; 7],
    pub start_secs: u32,
    pub end_secs: u32,
}

impl QuietWindow {
    pub fn validate(&self) -> DeferResult<()> {
        if self.start_secs >= DAY_SECS as u32 || self.end_secs >= DAY_SECS as u32 {
            return Err(DeferError::InvalidPolicy(
                "quiet window bounds must be seconds of day".into(),
            ));
        }
        if self.start_secs == self.end_secs {
            return Err(DeferError::InvalidPolicy(
                "quiet window start equals end; use allowed weekdays for a quiet day".into(),
            ));
        }
        if !self.weekdays.iter().any(|d| *d) {
            return Err(DeferError::InvalidPolicy(
                "quiet window has no weekdays".into(),
            ));
        }
        Ok(())
    }

    fn wraps(&self) -> bool {
        self.end_secs < self.start_secs
    }
}

/// What planning does when the due instant lands in quiet hours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuietPolicy {
    #[default]
    Ignore,
    /// Move to the end of the quiet window.
    DeferToEnd,
    /// Move to just before the window starts when that is at
    /// most `max_advance_secs` earlier and still satisfies the
    /// minimum lead; otherwise defer to the end. (Send-later
    /// before the recipient's night; snooze rarely wants this.)
    AdvanceBefore {
        max_advance_secs: i64,
    },
    Reject,
}

/// Everything [`plan_deferral`] applies after the preset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferPolicy {
    pub quiet_windows: Vec<QuietWindow>,
    pub quiet_policy: QuietPolicy,
    /// When set, a due instant on a disallowed local weekday
    /// rolls forward to the next allowed day at the same wall
    /// time. `None` allows every day.
    pub allowed_weekdays: Option<[bool; 7]>,
    /// Due must be at least this far after `now` (seconds, >= 0).
    pub min_lead_secs: i64,
    /// Due may be at most this far after `now` (seconds, > 0).
    pub max_ahead_secs: i64,
    pub gap_policy: GapPolicy,
    pub overlap_policy: OverlapPolicy,
}

impl Default for DeferPolicy {
    fn default() -> Self {
        DeferPolicy {
            quiet_windows: Vec::new(),
            quiet_policy: QuietPolicy::Ignore,
            allowed_weekdays: None,
            min_lead_secs: 60,
            max_ahead_secs: DEFAULT_MAX_AHEAD_SECS,
            gap_policy: GapPolicy::ShiftForward,
            overlap_policy: OverlapPolicy::Earlier,
        }
    }
}

impl DeferPolicy {
    /// Weekday mornings policy: Mon-Fri only, quiet 22:00-07:00
    /// deferred to the morning. A starting point hosts adjust.
    pub fn workday() -> DeferPolicy {
        DeferPolicy {
            quiet_windows: vec![QuietWindow {
                weekdays: [true; 7],
                start_secs: 22 * 3_600,
                end_secs: 7 * 3_600,
            }],
            quiet_policy: QuietPolicy::DeferToEnd,
            allowed_weekdays: Some([true, true, true, true, true, false, false]),
            ..DeferPolicy::default()
        }
    }

    pub fn validate(&self) -> DeferResult<()> {
        if self.quiet_windows.len() > 32 {
            return Err(DeferError::InvalidPolicy(
                "too many quiet windows (max 32)".into(),
            ));
        }
        for window in &self.quiet_windows {
            window.validate()?;
        }
        if let QuietPolicy::AdvanceBefore { max_advance_secs } = self.quiet_policy {
            if !(0..=DAY_SECS).contains(&max_advance_secs) {
                return Err(DeferError::InvalidPolicy(
                    "quiet advance limit must be within a day".into(),
                ));
            }
        }
        if let Some(days) = self.allowed_weekdays {
            if !days.iter().any(|d| *d) {
                return Err(DeferError::InvalidPolicy(
                    "allowed weekdays selects no day".into(),
                ));
            }
        }
        if self.min_lead_secs < 0 || self.min_lead_secs > DAY_SECS {
            return Err(DeferError::InvalidPolicy(
                "minimum lead must be within a day".into(),
            ));
        }
        if self.max_ahead_secs <= 0 || self.max_ahead_secs > 5 * 366 * DAY_SECS {
            return Err(DeferError::InvalidPolicy(
                "maximum horizon must be positive and within five years".into(),
            ));
        }
        if self.max_ahead_secs < self.min_lead_secs {
            return Err(DeferError::InvalidPolicy(
                "maximum horizon is below the minimum lead".into(),
            ));
        }
        Ok(())
    }
}

/// One change planning made to the requested due instant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adjustment {
    pub kind: AdjustmentKind,
    pub from_unix: i64,
    pub to_unix: i64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjustmentKind {
    /// "Later today" had passed; rolled to tomorrow.
    RolledToNextDay,
    /// Wall time was in a DST gap / overlap.
    DstResolution,
    QuietDeferred,
    QuietAdvanced,
    NonWorkdayRolled,
}

/// A planned deferral: the due instant, how it was derived, and
/// every adjustment, so the UI can say "tomorrow 08:00, moved
/// past quiet hours to 08:00 Monday" instead of guessing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDeferral {
    pub kind: DeferKind,
    pub preset_label: &'static str,
    pub due_unix: i64,
    /// Wall reading of `due_unix` in the planning zone.
    pub due_wall: WallTime,
    pub due_offset_secs: i64,
    /// Wall time originally requested, when the preset is
    /// wall-based.
    pub requested_wall: Option<WallTime>,
    pub resolution: WallResolutionKind,
    pub adjustments: Vec<Adjustment>,
}

impl PlannedDeferral {
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} due {} local (unix {})",
            self.kind.label(),
            self.due_wall.label(),
            self.due_unix
        );
        for adj in &self.adjustments {
            out.push_str(&format!("; {}", adj.reason));
        }
        out
    }
}

fn check_secs_of_day(secs: u32) -> DeferResult<()> {
    if secs >= DAY_SECS as u32 {
        return Err(DeferError::InvalidPreset(format!(
            "seconds of day {secs} out of range"
        )));
    }
    Ok(())
}

/// The quiet window covering `wall`, with the wall interval
/// `[start, end)` it spans (end may be the next day).
fn quiet_covering(
    windows: &[QuietWindow],
    wall: WallTime,
) -> Option<(QuietWindow, WallTime, WallTime)> {
    for window in windows {
        // Window starting today.
        if window.weekdays[wall.weekday() as usize] {
            let start = WallTime {
                days: wall.days,
                secs_of_day: window.start_secs,
            };
            let end = if window.wraps() {
                WallTime {
                    days: wall.days + 1,
                    secs_of_day: window.end_secs,
                }
            } else {
                WallTime {
                    days: wall.days,
                    secs_of_day: window.end_secs,
                }
            };
            if wall >= start && wall < end {
                return Some((*window, start, end));
            }
        }
        // Wrapping window that started yesterday.
        if window.wraps() {
            let yesterday = wall.days - 1;
            if window.weekdays[weekday_of_days(yesterday) as usize] {
                let start = WallTime {
                    days: yesterday,
                    secs_of_day: window.start_secs,
                };
                let end = WallTime {
                    days: wall.days,
                    secs_of_day: window.end_secs,
                };
                if wall >= start && wall < end {
                    return Some((*window, start, end));
                }
            }
        }
    }
    None
}

/// Is `unix` inside a quiet window in `clock`'s wall time?
pub fn is_quiet(unix: i64, clock: &ZoneClock, windows: &[QuietWindow]) -> bool {
    match clock.unix_to_wall(unix) {
        Ok((wall, _)) => quiet_covering(windows, wall).is_some(),
        Err(_) => false,
    }
}

/// Plan one deferral. Pure: same inputs, same plan, with every
/// policy change recorded. Refuses (never clamps) a due instant
/// that is too soon, too far ahead, in rejected quiet hours,
/// or in a rejected DST gap/overlap.
pub fn plan_deferral(
    kind: DeferKind,
    preset: DeferPreset,
    now_unix: i64,
    clock: &ZoneClock,
    policy: &DeferPolicy,
) -> DeferResult<PlannedDeferral> {
    check_now(now_unix)?;
    policy.validate()?;
    let (now_wall, _) = clock.unix_to_wall(now_unix)?;
    let mut adjustments: Vec<Adjustment> = Vec::new();

    // 1. Preset -> requested wall time or raw instant.
    let (mut due_unix, requested_wall, mut resolution) = match preset {
        DeferPreset::AfterSecs(secs) => {
            if secs <= 0 || secs > policy.max_ahead_secs {
                return Err(DeferError::InvalidPreset(format!(
                    "delay {secs}s must be positive and within the horizon"
                )));
            }
            (
                now_unix.checked_add(secs).ok_or(DeferError::Overflow)?,
                None,
                WallResolutionKind::Unique,
            )
        }
        DeferPreset::AtUnix(t) => {
            if !(MIN_PLAN_UNIX..=MAX_PLAN_UNIX).contains(&t) {
                return Err(DeferError::InvalidPreset(format!(
                    "custom instant {t} outside the supported range"
                )));
            }
            (t, None, WallResolutionKind::Unique)
        }
        wall_preset => {
            let wall = match wall_preset {
                DeferPreset::LaterTodayAt { secs_of_day } => {
                    check_secs_of_day(secs_of_day)?;
                    let today = now_wall.with_secs_of_day(secs_of_day)?;
                    // Compare instants, not wall readings: on a
                    // fall-back day a wall time still ahead in
                    // reading may already have occurred once.
                    let resolved =
                        clock.wall_to_unix(today, policy.gap_policy, policy.overlap_policy)?;
                    if resolved.unix <= now_unix {
                        let tomorrow = today.add_days(1)?;
                        let rolled = clock.wall_to_unix(
                            tomorrow,
                            policy.gap_policy,
                            policy.overlap_policy,
                        )?;
                        adjustments.push(Adjustment {
                            kind: AdjustmentKind::RolledToNextDay,
                            from_unix: resolved.unix,
                            to_unix: rolled.unix,
                            reason: format!(
                                "later-today time {} had passed; rolled to {}",
                                today.label(),
                                tomorrow.label()
                            ),
                        });
                        tomorrow
                    } else {
                        today
                    }
                }
                DeferPreset::TomorrowAt { secs_of_day } => {
                    check_secs_of_day(secs_of_day)?;
                    now_wall.add_days(1)?.with_secs_of_day(secs_of_day)?
                }
                DeferPreset::NextWeekdayAt {
                    weekday,
                    secs_of_day,
                    strict,
                } => {
                    check_secs_of_day(secs_of_day)?;
                    if weekday >= 7 {
                        return Err(DeferError::InvalidPreset(format!(
                            "weekday {weekday} out of range (0=Mon..6=Sun)"
                        )));
                    }
                    let today = now_wall.weekday();
                    let mut delta = (i64::from(weekday) - i64::from(today)).rem_euclid(7);
                    if delta == 0 {
                        if strict {
                            delta = 7;
                        } else {
                            let candidate = now_wall.with_secs_of_day(secs_of_day)?;
                            let resolved = clock.wall_to_unix(
                                candidate,
                                policy.gap_policy,
                                policy.overlap_policy,
                            )?;
                            if resolved.unix <= now_unix {
                                delta = 7;
                            }
                        }
                    }
                    now_wall.add_days(delta)?.with_secs_of_day(secs_of_day)?
                }
                DeferPreset::InDaysAt { days, secs_of_day } => {
                    check_secs_of_day(secs_of_day)?;
                    if !(1..=366).contains(&days) {
                        return Err(DeferError::InvalidPreset(format!(
                            "in-days count {days} must be 1..=366"
                        )));
                    }
                    now_wall.add_days(days)?.with_secs_of_day(secs_of_day)?
                }
                DeferPreset::AtWall(wall) => wall,
                DeferPreset::AfterSecs(_) | DeferPreset::AtUnix(_) => {
                    unreachable!("handled above")
                }
            };
            let resolved = clock.wall_to_unix(wall, policy.gap_policy, policy.overlap_policy)?;
            if resolved.kind != WallResolutionKind::Unique {
                adjustments.push(Adjustment {
                    kind: AdjustmentKind::DstResolution,
                    from_unix: wall.naive_unix(),
                    to_unix: resolved.unix,
                    reason: match resolved.kind {
                        WallResolutionKind::GapShiftedForward => format!(
                            "wall time {} falls in a DST gap; shifted forward past it",
                            wall.label()
                        ),
                        WallResolutionKind::GapShiftedBackward => format!(
                            "wall time {} falls in a DST gap; shifted backward before it",
                            wall.label()
                        ),
                        WallResolutionKind::AmbiguousEarlier => format!(
                            "wall time {} occurs twice; earlier occurrence chosen",
                            wall.label()
                        ),
                        WallResolutionKind::AmbiguousLater => format!(
                            "wall time {} occurs twice; later occurrence chosen",
                            wall.label()
                        ),
                        WallResolutionKind::Unique => unreachable!(),
                    },
                });
            }
            (resolved.unix, Some(wall), resolved.kind)
        }
    };

    // 2. Policy loop: allowed weekdays, then quiet hours.
    // Bounded, with a visited set so an advance/defer pair of
    // adjacent windows cannot oscillate forever.
    let mut visited: BTreeSet<i64> = BTreeSet::new();
    for _ in 0..40 {
        if !visited.insert(due_unix) {
            return Err(DeferError::PolicyLoop);
        }
        let (due_wall, _) = clock.unix_to_wall(due_unix)?;
        if let Some(allowed) = policy.allowed_weekdays {
            if !allowed[due_wall.weekday() as usize] {
                let mut delta = 1i64;
                while !allowed[weekday_of_days(due_wall.days + delta) as usize] {
                    delta += 1;
                }
                let rolled_wall = due_wall.add_days(delta)?;
                let rolled =
                    clock.wall_to_unix(rolled_wall, policy.gap_policy, policy.overlap_policy)?;
                adjustments.push(Adjustment {
                    kind: AdjustmentKind::NonWorkdayRolled,
                    from_unix: due_unix,
                    to_unix: rolled.unix,
                    reason: format!(
                        "due {} is not an allowed weekday; rolled to {}",
                        due_wall.label(),
                        rolled_wall.label()
                    ),
                });
                due_unix = rolled.unix;
                resolution = rolled.kind;
                continue;
            }
        }
        if policy.quiet_policy != QuietPolicy::Ignore {
            if let Some((_, quiet_start, quiet_end)) =
                quiet_covering(&policy.quiet_windows, due_wall)
            {
                match policy.quiet_policy {
                    QuietPolicy::Ignore => unreachable!(),
                    QuietPolicy::Reject => {
                        return Err(DeferError::QuietHours { due_unix });
                    }
                    QuietPolicy::AdvanceBefore { max_advance_secs } => {
                        let start = clock.wall_to_unix(
                            quiet_start,
                            GapPolicy::ShiftBackward,
                            OverlapPolicy::Earlier,
                        )?;
                        let candidate = start.unix - 60;
                        let advance = due_unix - candidate;
                        if advance > 0
                            && advance <= max_advance_secs
                            && candidate >= now_unix + policy.min_lead_secs
                        {
                            adjustments.push(Adjustment {
                                kind: AdjustmentKind::QuietAdvanced,
                                from_unix: due_unix,
                                to_unix: candidate,
                                reason: format!(
                                    "due {} is in quiet hours; advanced to just before {}",
                                    due_wall.label(),
                                    quiet_start.label()
                                ),
                            });
                            due_unix = candidate;
                            continue;
                        }
                        // Too far to advance (or too soon):
                        // fall through to deferring.
                        due_unix = defer_past_quiet(
                            due_unix,
                            due_wall,
                            quiet_end,
                            clock,
                            &mut adjustments,
                        )?;
                        continue;
                    }
                    QuietPolicy::DeferToEnd => {
                        due_unix = defer_past_quiet(
                            due_unix,
                            due_wall,
                            quiet_end,
                            clock,
                            &mut adjustments,
                        )?;
                        continue;
                    }
                }
            }
        }
        break;
    }
    // Convergence check: the loop must have exited via `break`
    // with a due instant that satisfies weekday + quiet policy.
    {
        let (due_wall, _) = clock.unix_to_wall(due_unix)?;
        let weekday_ok = policy
            .allowed_weekdays
            .map(|allowed| allowed[due_wall.weekday() as usize])
            .unwrap_or(true);
        let quiet_ok = policy.quiet_policy == QuietPolicy::Ignore
            || quiet_covering(&policy.quiet_windows, due_wall).is_none();
        if !weekday_ok || !quiet_ok {
            return Err(DeferError::PolicyLoop);
        }
    }

    // 3. Lead / horizon, refused honestly rather than clamped.
    let earliest = now_unix + policy.min_lead_secs;
    if due_unix < earliest {
        return Err(DeferError::TooSoon {
            due_unix,
            earliest_unix: earliest,
        });
    }
    let latest = now_unix + policy.max_ahead_secs;
    if due_unix > latest {
        return Err(DeferError::TooFarAhead {
            due_unix,
            latest_unix: latest,
        });
    }
    let (due_wall, due_offset_secs) = clock.unix_to_wall(due_unix)?;
    Ok(PlannedDeferral {
        kind,
        preset_label: preset.label(),
        due_unix,
        due_wall,
        due_offset_secs,
        requested_wall,
        resolution,
        adjustments,
    })
}

/// Move `due_unix` to the end of its quiet window. The end wall
/// time is resolved to the first instant strictly after the due
/// instant (an ambiguous fall-back end is tried both ways), so
/// the result always makes progress.
fn defer_past_quiet(
    due_unix: i64,
    due_wall: WallTime,
    quiet_end: WallTime,
    clock: &ZoneClock,
    adjustments: &mut Vec<Adjustment>,
) -> DeferResult<i64> {
    let mut candidates = Vec::new();
    for overlap in [OverlapPolicy::Earlier, OverlapPolicy::Later] {
        if let Ok(resolved) = clock.wall_to_unix(quiet_end, GapPolicy::ShiftForward, overlap) {
            if resolved.unix > due_unix {
                candidates.push(resolved.unix);
            }
        }
    }
    let next = match candidates.into_iter().min() {
        Some(t) => t,
        None => {
            // End wall time resolves at/before the due instant
            // (repeated hour): step a day and let the loop
            // re-evaluate from there.
            let next_day = quiet_end.add_days(1)?;
            clock
                .wall_to_unix(next_day, GapPolicy::ShiftForward, OverlapPolicy::Earlier)?
                .unix
        }
    };
    adjustments.push(Adjustment {
        kind: AdjustmentKind::QuietDeferred,
        from_unix: due_unix,
        to_unix: next,
        reason: format!(
            "due {} is in quiet hours; deferred to {}",
            due_wall.label(),
            quiet_end.label()
        ),
    });
    Ok(next)
}

// ---------------- recurring presets ----------------

/// A recurring snooze/send preset. Occurrences keep their
/// wall-clock time across DST transitions. Intervals anchor at
/// the expansion start (the day/week/month containing
/// `after_unix`), which is stated here because anchor choice
/// is observable behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferRecurrence {
    DailyAt {
        secs_of_day: u32,
        interval_days: u32,
    },
    WeekdaysAt {
        secs_of_day: u32,
        weekdays: [bool; 7],
    },
    WeeklyAt {
        weekday: u8,
        secs_of_day: u32,
        interval_weeks: u32,
    },
    /// Same day each month, clamped to the month's last day
    /// (Jan 31 -> Feb 28), never spilling into the next month.
    MonthlyDayAt {
        day: u8,
        secs_of_day: u32,
        interval_months: u32,
    },
}

impl DeferRecurrence {
    fn validate(&self) -> DeferResult<()> {
        let secs = match *self {
            DeferRecurrence::DailyAt {
                secs_of_day,
                interval_days,
            } => {
                if interval_days == 0 || interval_days > 366 {
                    return Err(DeferError::InvalidPreset(
                        "daily interval must be 1..=366".into(),
                    ));
                }
                secs_of_day
            }
            DeferRecurrence::WeekdaysAt {
                secs_of_day,
                weekdays,
            } => {
                if !weekdays.iter().any(|d| *d) {
                    return Err(DeferError::InvalidPreset(
                        "weekday recurrence selects no day".into(),
                    ));
                }
                secs_of_day
            }
            DeferRecurrence::WeeklyAt {
                weekday,
                secs_of_day,
                interval_weeks,
            } => {
                if weekday >= 7 || interval_weeks == 0 || interval_weeks > 52 {
                    return Err(DeferError::InvalidPreset(
                        "weekly recurrence needs weekday 0..=6 and interval 1..=52".into(),
                    ));
                }
                secs_of_day
            }
            DeferRecurrence::MonthlyDayAt {
                day,
                secs_of_day,
                interval_months,
            } => {
                if day == 0 || day > 31 || interval_months == 0 || interval_months > 24 {
                    return Err(DeferError::InvalidPreset(
                        "monthly recurrence needs day 1..=31 and interval 1..=24".into(),
                    ));
                }
                secs_of_day
            }
        };
        check_secs_of_day(secs)
    }

    fn secs_of_day(&self) -> u32 {
        match *self {
            DeferRecurrence::DailyAt { secs_of_day, .. }
            | DeferRecurrence::WeekdaysAt { secs_of_day, .. }
            | DeferRecurrence::WeeklyAt { secs_of_day, .. }
            | DeferRecurrence::MonthlyDayAt { secs_of_day, .. } => secs_of_day,
        }
    }

    /// Does the recurrence fire on local day `days`, anchored at
    /// `anchor_days` (the local day containing the start)?
    fn fires_on(&self, days: i64, anchor_days: i64) -> bool {
        match *self {
            DeferRecurrence::DailyAt { interval_days, .. } => {
                (days - anchor_days).rem_euclid(i64::from(interval_days)) == 0
            }
            DeferRecurrence::WeekdaysAt { weekdays, .. } => {
                weekdays[weekday_of_days(days) as usize]
            }
            DeferRecurrence::WeeklyAt {
                weekday,
                interval_weeks,
                ..
            } => {
                if weekday_of_days(days) != weekday {
                    return false;
                }
                let anchor_monday = anchor_days - i64::from(weekday_of_days(anchor_days));
                let monday = days - i64::from(weekday_of_days(days));
                ((monday - anchor_monday) / 7).rem_euclid(i64::from(interval_weeks)) == 0
            }
            DeferRecurrence::MonthlyDayAt {
                day,
                interval_months,
                ..
            } => {
                let (year, month, dom) = civil_from_days(days);
                let (anchor_year, anchor_month, _) = civil_from_days(anchor_days);
                let month_delta =
                    (year - anchor_year) * 12 + i64::from(month) - i64::from(anchor_month);
                if month_delta.rem_euclid(i64::from(interval_months)) != 0 {
                    return false;
                }
                dom == u32::from(day).min(days_in_month(year, month))
            }
        }
    }
}

/// Expand a recurring preset into planned deferrals strictly
/// after `after_unix`, at most `count` (capped at
/// [`MAX_RECURRING_OCCURRENCES`]) and not past `until_unix`
/// when given. Each occurrence goes through the full policy;
/// if a policy adjustment would collide with or pass the next
/// occurrence, the earlier plan wins and the colliding one is
/// skipped, so the result is strictly increasing.
pub fn expand_recurring(
    kind: DeferKind,
    recurrence: DeferRecurrence,
    after_unix: i64,
    count: usize,
    until_unix: Option<i64>,
    clock: &ZoneClock,
    policy: &DeferPolicy,
) -> DeferResult<Vec<PlannedDeferral>> {
    check_now(after_unix)?;
    recurrence.validate()?;
    policy.validate()?;
    if count == 0 || count > MAX_RECURRING_OCCURRENCES {
        return Err(DeferError::InvalidPreset(format!(
            "recurring count {count} must be 1..={MAX_RECURRING_OCCURRENCES}"
        )));
    }
    if let Some(until) = until_unix {
        if until <= after_unix {
            return Err(DeferError::InvalidPreset(
                "recurring until must be after the start".into(),
            ));
        }
    }
    let (anchor_wall, _) = clock.unix_to_wall(after_unix)?;
    let anchor_days = anchor_wall.days;
    let mut out: Vec<PlannedDeferral> = Vec::new();
    // Bounded scan: five years of days is far beyond any count
    // the cap allows at the sparsest interval, and the horizon
    // check in plan_deferral stops earlier in practice.
    for offset in 0..(5 * 366) {
        if out.len() >= count {
            break;
        }
        let days = anchor_days + offset;
        if !recurrence.fires_on(days, anchor_days) {
            continue;
        }
        let wall = WallTime::new(days, recurrence.secs_of_day())?;
        // Plan relative to `after_unix` so lead/horizon mean
        // the same thing for every occurrence; a candidate at
        // or before the start is simply not an occurrence yet.
        let planned =
            match plan_deferral(kind, DeferPreset::AtWall(wall), after_unix, clock, policy) {
                Ok(planned) => planned,
                Err(DeferError::TooSoon { .. }) => continue,
                Err(DeferError::TooFarAhead { .. }) => break,
                Err(e) => return Err(e),
            };
        if planned.due_unix <= after_unix {
            continue;
        }
        if let Some(until) = until_unix {
            if planned.due_unix > until {
                break;
            }
        }
        if let Some(prev) = out.last() {
            if planned.due_unix <= prev.due_unix {
                continue;
            }
        }
        out.push(planned);
    }
    Ok(out)
}

// ---------------- unified queue ----------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeferPriority {
    Low,
    #[default]
    Normal,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferState {
    Pending,
    Cancelled,
}

/// One queued deferral. `id` identifies the entry (for
/// cancellation); `target_id` is the message (snooze) or draft
/// (send-later) it acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferralEntry {
    pub id: String,
    pub target_id: String,
    pub kind: DeferKind,
    pub due_unix: i64,
    pub priority: DeferPriority,
    pub created_unix: i64,
    /// Insertion order; the final tie-breaker so equal due +
    /// priority entries drain FIFO, deterministically.
    pub seq: u64,
    pub state: DeferState,
}

/// What enqueueing did, so callers can tell the user honestly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Inserted,
    /// Same target + kind was already pending; its due moved.
    Rescheduled {
        old_due_unix: i64,
    },
    /// The other kind for this target was cancelled to make
    /// room (see [`CrossKindPolicy::ReplaceOther`]).
    ReplacedOther,
}

/// Same-target cross-kind behaviour on enqueue: a message that
/// is both snoozed and scheduled to send is almost always a
/// mistake, so the caller picks what it means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrossKindPolicy {
    #[default]
    AllowBoth,
    RejectSecond,
    ReplaceOther,
}

/// A drained entry with how late the drain ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainedDeferral {
    pub entry: DeferralEntry,
    pub lateness_secs: i64,
    /// Lateness beyond the caller's grace: the host was away
    /// (sleep, closed app) and should say so, not pretend the
    /// wake/send happened on time.
    pub stale: bool,
}

/// A same-target cross-kind conflict found in the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueConflict {
    pub target_id: String,
    pub snooze_entry_id: String,
    pub send_entry_id: String,
    pub reason: String,
}

fn check_id(id: &str, what: &str) -> DeferResult<()> {
    if id.trim().is_empty() || id.len() > MAX_DEFERRAL_ID_BYTES || id.contains(['\t', '\n', '\r']) {
        return Err(DeferError::InvalidId(format!(
            "{what} id is empty, oversized, or contains tab/newline"
        )));
    }
    Ok(())
}

/// One ordered queue over snoozes and scheduled sends.
/// Ordering: due instant, then higher priority first, then
/// insertion sequence. Cancelled entries stay as tombstones
/// until [`DeferralQueue::prune_cancelled`] so a second cancel
/// is reported as already-cancelled, not unknown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeferralQueue {
    entries: Vec<DeferralEntry>,
    next_seq: u64,
}

impl DeferralQueue {
    pub fn new() -> DeferralQueue {
        DeferralQueue::default()
    }

    /// Build the unified view over the existing Leap-3 queues
    /// (entry ids `snooze:<target>` / `send:<target>`), which
    /// is how the agent facade lists both kinds in one order
    /// without a second store.
    pub fn from_existing(snoozed: &SnoozeQueue, scheduled: &ScheduledSendQueue) -> DeferralQueue {
        let mut queue = DeferralQueue::new();
        for item in snoozed.pending() {
            let _ = queue.push_raw(DeferralEntry {
                id: format!("snooze:{}", item.message_id),
                target_id: item.message_id.clone(),
                kind: DeferKind::Snooze,
                due_unix: item.until_unix,
                priority: DeferPriority::Normal,
                created_unix: 0,
                seq: 0,
                state: DeferState::Pending,
            });
        }
        for item in scheduled.pending() {
            let _ = queue.push_raw(DeferralEntry {
                id: format!("send:{}", item.draft_id),
                target_id: item.draft_id.clone(),
                kind: DeferKind::SendLater,
                due_unix: item.send_at_unix,
                priority: DeferPriority::Normal,
                created_unix: 0,
                seq: 0,
                state: DeferState::Pending,
            });
        }
        queue.sort_entries();
        queue
    }

    fn push_raw(&mut self, mut entry: DeferralEntry) -> DeferResult<()> {
        if self.entries.len() >= MAX_DEFERRAL_ENTRIES {
            return Err(DeferError::QueueFull);
        }
        entry.seq = self.next_seq;
        self.next_seq += 1;
        self.entries.push(entry);
        Ok(())
    }

    fn sort_entries(&mut self) {
        self.entries.sort_by(|a, b| {
            a.due_unix
                .cmp(&b.due_unix)
                .then(b.priority.cmp(&a.priority))
                .then(a.seq.cmp(&b.seq))
                .then(a.id.cmp(&b.id))
        });
    }

    /// Enqueue (or reschedule the same target + kind). Due must
    /// be in the future and within the default horizon from
    /// `now_unix`; nothing is clamped.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        id: &str,
        target_id: &str,
        kind: DeferKind,
        due_unix: i64,
        priority: DeferPriority,
        cross_kind: CrossKindPolicy,
        now_unix: i64,
    ) -> DeferResult<EnqueueOutcome> {
        check_now(now_unix)?;
        check_id(id, "entry")?;
        check_id(target_id, "target")?;
        if due_unix <= now_unix {
            return Err(DeferError::TooSoon {
                due_unix,
                earliest_unix: now_unix + 1,
            });
        }
        if due_unix - now_unix > DEFAULT_MAX_AHEAD_SECS {
            return Err(DeferError::TooFarAhead {
                due_unix,
                latest_unix: now_unix + DEFAULT_MAX_AHEAD_SECS,
            });
        }
        if self.entries.iter().any(|e| e.id == id) {
            return Err(DeferError::DuplicateId(id.to_string()));
        }
        // Cross-kind check first: refusing must not move the
        // existing same-kind entry as a side effect.
        let other_pending = self.entries.iter().any(|e| {
            e.target_id == target_id && e.kind == kind.other() && e.state == DeferState::Pending
        });
        if other_pending && cross_kind == CrossKindPolicy::RejectSecond {
            return Err(DeferError::CrossKindConflict {
                target_id: target_id.to_string(),
            });
        }
        let mut replaced_other = false;
        if other_pending && cross_kind == CrossKindPolicy::ReplaceOther {
            for entry in &mut self.entries {
                if entry.target_id == target_id
                    && entry.kind == kind.other()
                    && entry.state == DeferState::Pending
                {
                    entry.state = DeferState::Cancelled;
                    replaced_other = true;
                }
            }
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.target_id == target_id && e.kind == kind && e.state == DeferState::Pending)
        {
            let old_due_unix = existing.due_unix;
            existing.due_unix = due_unix;
            existing.priority = priority;
            self.sort_entries();
            return Ok(EnqueueOutcome::Rescheduled { old_due_unix });
        }
        self.push_raw(DeferralEntry {
            id: id.to_string(),
            target_id: target_id.to_string(),
            kind,
            due_unix,
            priority,
            created_unix: now_unix,
            seq: 0,
            state: DeferState::Pending,
        })?;
        self.sort_entries();
        if replaced_other {
            Ok(EnqueueOutcome::ReplacedOther)
        } else {
            Ok(EnqueueOutcome::Inserted)
        }
    }

    pub fn get(&self, id: &str) -> Option<&DeferralEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Pending entries in drain order.
    pub fn pending(&self) -> Vec<&DeferralEntry> {
        self.entries
            .iter()
            .filter(|e| e.state == DeferState::Pending)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn pending_len(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.state == DeferState::Pending)
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    /// Cancel by entry id. The tombstone stays until pruned.
    pub fn cancel(&mut self, id: &str) -> DeferResult<DeferralEntry> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| DeferError::UnknownId(id.to_string()))?;
        if entry.state == DeferState::Cancelled {
            return Err(DeferError::AlreadyCancelled(id.to_string()));
        }
        entry.state = DeferState::Cancelled;
        Ok(entry.clone())
    }

    /// Cancel every pending entry for a target (either kind, or
    /// one kind when given). Returns how many were cancelled.
    pub fn cancel_target(&mut self, target_id: &str, kind: Option<DeferKind>) -> usize {
        let mut cancelled = 0;
        for entry in &mut self.entries {
            if entry.target_id == target_id
                && entry.state == DeferState::Pending
                && kind.map(|k| k == entry.kind).unwrap_or(true)
            {
                entry.state = DeferState::Cancelled;
                cancelled += 1;
            }
        }
        cancelled
    }

    /// Move a pending entry's due instant (re-validated).
    pub fn reschedule(&mut self, id: &str, due_unix: i64, now_unix: i64) -> DeferResult<i64> {
        check_now(now_unix)?;
        if due_unix <= now_unix {
            return Err(DeferError::TooSoon {
                due_unix,
                earliest_unix: now_unix + 1,
            });
        }
        if due_unix - now_unix > DEFAULT_MAX_AHEAD_SECS {
            return Err(DeferError::TooFarAhead {
                due_unix,
                latest_unix: now_unix + DEFAULT_MAX_AHEAD_SECS,
            });
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| DeferError::UnknownId(id.to_string()))?;
        if entry.state == DeferState::Cancelled {
            return Err(DeferError::AlreadyCancelled(id.to_string()));
        }
        let old = entry.due_unix;
        entry.due_unix = due_unix;
        self.sort_entries();
        Ok(old)
    }

    /// Earliest pending due instant: when the host's timer
    /// should next fire. `None` when nothing is pending.
    pub fn next_wakeup(&self) -> Option<i64> {
        self.pending().first().map(|e| e.due_unix)
    }

    /// Pending entries due in `[from_unix, to_unix)`, in order.
    pub fn due_between(&self, from_unix: i64, to_unix: i64) -> Vec<&DeferralEntry> {
        if to_unix <= from_unix {
            return Vec::new();
        }
        self.pending()
            .into_iter()
            .filter(|e| e.due_unix >= from_unix && e.due_unix < to_unix)
            .collect()
    }

    /// Remove and return up to `max_batch` entries due at
    /// `now_unix`, in drain order, with lateness measured
    /// against `grace_secs`. A zero batch drains nothing (the
    /// caller asked for no work, not for everything).
    pub fn drain_due(
        &mut self,
        now_unix: i64,
        max_batch: usize,
        grace_secs: i64,
    ) -> Vec<DrainedDeferral> {
        if max_batch == 0 {
            return Vec::new();
        }
        let mut drained = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            if entry.state == DeferState::Pending
                && entry.due_unix <= now_unix
                && drained.len() < max_batch
            {
                let lateness_secs = now_unix - entry.due_unix;
                drained.push(DrainedDeferral {
                    entry,
                    lateness_secs,
                    stale: lateness_secs > grace_secs.max(0),
                });
            } else {
                kept.push(entry);
            }
        }
        self.entries = kept;
        drained
    }

    /// Same-target entries pending as both kinds.
    pub fn conflicts(&self) -> Vec<QueueConflict> {
        // Group pending sends by target once: rescanning
        // (and reallocating) the pending list per snooze
        // was quadratic in queue size. Output order is
        // unchanged: snoozes in queue order, then their
        // sends in queue order.
        let pending = self.pending();
        let mut sends_by_target: std::collections::HashMap<&str, Vec<&DeferralEntry>> =
            std::collections::HashMap::new();
        for send in &pending {
            if send.kind == DeferKind::SendLater {
                sends_by_target
                    .entry(send.target_id.as_str())
                    .or_default()
                    .push(send);
            }
        }
        let mut out = Vec::new();
        for snooze in &pending {
            if snooze.kind != DeferKind::Snooze {
                continue;
            }
            if let Some(sends) = sends_by_target.get(snooze.target_id.as_str()) {
                for send in sends {
                    out.push(QueueConflict {
                        target_id: snooze.target_id.clone(),
                        snooze_entry_id: snooze.id.clone(),
                        send_entry_id: send.id.clone(),
                        reason: format!(
                            "target {:?} is both snoozed (due {}) and scheduled to send (due {})",
                            snooze.target_id, snooze.due_unix, send.due_unix
                        ),
                    });
                }
            }
        }
        out
    }

    /// Windows where more than `threshold` entries come due
    /// within `window_secs`: a burst the host may want to
    /// stagger (fifty sends at 08:00:00). Returns
    /// `(window_start_unix, count)` for each maximal burst,
    /// non-overlapping, earliest first.
    pub fn bursts(&self, window_secs: i64, threshold: usize) -> Vec<(i64, usize)> {
        if window_secs <= 0 || threshold == 0 {
            return Vec::new();
        }
        let dues: Vec<i64> = self.pending().iter().map(|e| e.due_unix).collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < dues.len() {
            let mut j = i;
            while j < dues.len() && dues[j] < dues[i] + window_secs {
                j += 1;
            }
            if j - i > threshold {
                out.push((dues[i], j - i));
                i = j;
            } else {
                i += 1;
            }
        }
        out
    }

    /// Drop cancelled tombstones created before `before_unix`
    /// (their `created_unix`; entries loaded from the Leap-3
    /// queues carry 0). Returns how many were dropped.
    pub fn prune_cancelled(&mut self, before_unix: i64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.state == DeferState::Cancelled && e.created_unix < before_unix));
        before - self.entries.len()
    }

    /// Line format `id<TAB>target<TAB>kind<TAB>due<TAB>priority
    /// <TAB>created<TAB>state`, ids validated tab-free on entry.
    pub fn serialize(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    e.id,
                    e.target_id,
                    match e.kind {
                        DeferKind::Snooze => "snooze",
                        DeferKind::SendLater => "send",
                    },
                    e.due_unix,
                    match e.priority {
                        DeferPriority::Low => "low",
                        DeferPriority::Normal => "normal",
                        DeferPriority::High => "high",
                    },
                    e.created_unix,
                    match e.state {
                        DeferState::Pending => "pending",
                        DeferState::Cancelled => "cancelled",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Bounded, forgiving load: malformed, duplicate, or
    /// oversized lines are skipped and counted, never trusted.
    /// Returns `(queue, skipped_lines)`.
    pub fn deserialize(text: &str) -> (DeferralQueue, usize) {
        let mut queue = DeferralQueue::new();
        let mut skipped = 0usize;
        for line in text.lines().take(MAX_DEFERRAL_ENTRIES * 2) {
            let fields: Vec<&str> = line.split('\t').collect();
            let parsed = (|| -> Option<DeferralEntry> {
                if fields.len() != 7 {
                    return None;
                }
                check_id(fields[0], "entry").ok()?;
                check_id(fields[1], "target").ok()?;
                let kind = match fields[2] {
                    "snooze" => DeferKind::Snooze,
                    "send" => DeferKind::SendLater,
                    _ => return None,
                };
                let due_unix: i64 = fields[3].parse().ok()?;
                if !(MIN_PLAN_UNIX..=MAX_PLAN_UNIX).contains(&due_unix) {
                    return None;
                }
                let priority = match fields[4] {
                    "low" => DeferPriority::Low,
                    "normal" => DeferPriority::Normal,
                    "high" => DeferPriority::High,
                    _ => return None,
                };
                let created_unix: i64 = fields[5].parse().ok()?;
                let state = match fields[6] {
                    "pending" => DeferState::Pending,
                    "cancelled" => DeferState::Cancelled,
                    _ => return None,
                };
                Some(DeferralEntry {
                    id: fields[0].to_string(),
                    target_id: fields[1].to_string(),
                    kind,
                    due_unix,
                    priority,
                    created_unix,
                    seq: 0,
                    state,
                })
            })();
            match parsed {
                Some(entry) if queue.get(&entry.id).is_none() => {
                    if queue.push_raw(entry).is_err() {
                        skipped += 1;
                    }
                }
                _ => skipped += 1,
            }
        }
        queue.sort_entries();
        (queue, skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // America/New_York 2026 transitions, as a host tz table
    // would supply them: spring forward Sun 2026-03-08 07:00
    // UTC (EST -5 -> EDT -4), fall back Sun 2026-11-01 06:00
    // UTC (EDT -4 -> EST -5).
    const SPRING_2026: i64 = 1_772_953_200; // 2026-03-08T07:00Z
    const FALL_2026: i64 = 1_793_512_800; // 2026-11-01T06:00Z
    const EST: i64 = -5 * 3_600;
    const EDT: i64 = -4 * 3_600;

    fn new_york_2026() -> ZoneClock {
        ZoneClock::new(
            EST,
            vec![
                OffsetTransition {
                    at_unix: SPRING_2026,
                    offset_before_secs: EST,
                    offset_after_secs: EDT,
                },
                OffsetTransition {
                    at_unix: FALL_2026,
                    offset_before_secs: EDT,
                    offset_after_secs: EST,
                },
            ],
        )
        .unwrap()
    }

    fn wall(y: i64, m: u32, d: u32, h: u32, min: u32) -> WallTime {
        WallTime::from_civil(y, m, d, h, min, 0).unwrap()
    }

    #[test]
    fn civil_round_trip_and_weekdays() {
        // 2026-12-18 is a Friday (weekday 4, Monday-first).
        let w = wall(2026, 12, 18, 8, 0);
        assert_eq!(w.weekday(), 4);
        assert_eq!(w.civil(), (2026, 12, 18));
        for days in [0, 1, 19_000, 20_000, 47_482] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "day {days}");
        }
        assert!(WallTime::from_civil(2026, 2, 29, 0, 0, 0).is_err()); // not leap
        assert!(WallTime::from_civil(2028, 2, 29, 0, 0, 0).is_ok());
        assert!(WallTime::from_civil(2026, 13, 1, 0, 0, 0).is_err());
        assert!(WallTime::from_civil(2026, 1, 1, 24, 0, 0).is_err());
        assert!(WallTime::new(0, 86_400).is_err());
    }

    #[test]
    fn zone_table_validation_is_strict() {
        assert!(ZoneClock::fixed(15 * 3_600).is_err());
        // Broken chain: before does not match base.
        assert!(ZoneClock::new(
            EST,
            vec![OffsetTransition {
                at_unix: SPRING_2026,
                offset_before_secs: EDT,
                offset_after_secs: EST,
            }],
        )
        .is_err());
        // Non-increasing instants.
        assert!(ZoneClock::new(
            EST,
            vec![
                OffsetTransition {
                    at_unix: FALL_2026,
                    offset_before_secs: EST,
                    offset_after_secs: EDT,
                },
                OffsetTransition {
                    at_unix: SPRING_2026,
                    offset_before_secs: EDT,
                    offset_after_secs: EST,
                },
            ],
        )
        .is_err());
        // Zero jump and absurd jump.
        assert!(ZoneClock::new(
            EST,
            vec![OffsetTransition {
                at_unix: SPRING_2026,
                offset_before_secs: EST,
                offset_after_secs: EST,
            }],
        )
        .is_err());
        // Offset lookup either side of a transition.
        let clock = new_york_2026();
        assert_eq!(clock.offset_at(SPRING_2026 - 1), EST);
        assert_eq!(clock.offset_at(SPRING_2026), EDT);
        assert_eq!(clock.offset_at(FALL_2026), EST);
        assert!(!clock.is_fixed());
        assert!(ZoneClock::fixed(EST).unwrap().is_fixed());
    }

    #[test]
    fn dst_gap_and_overlap_policies() {
        let clock = new_york_2026();
        // 2026-03-08 02:30 never happens in New York.
        let gap_wall = wall(2026, 3, 8, 2, 30);
        let fwd = clock
            .wall_to_unix(gap_wall, GapPolicy::ShiftForward, OverlapPolicy::Earlier)
            .unwrap();
        assert_eq!(fwd.kind, WallResolutionKind::GapShiftedForward);
        assert_eq!(fwd.unix, SPRING_2026 + 30 * 60); // 03:30 EDT
        let back = clock
            .wall_to_unix(gap_wall, GapPolicy::ShiftBackward, OverlapPolicy::Earlier)
            .unwrap();
        assert_eq!(back.kind, WallResolutionKind::GapShiftedBackward);
        assert_eq!(back.unix, SPRING_2026 - 30 * 60); // 01:30 EST
        assert_eq!(
            clock.wall_to_unix(gap_wall, GapPolicy::Reject, OverlapPolicy::Earlier),
            Err(DeferError::GapRejected)
        );
        // 2026-11-01 01:30 happens twice.
        let amb_wall = wall(2026, 11, 1, 1, 30);
        let earlier = clock
            .wall_to_unix(amb_wall, GapPolicy::ShiftForward, OverlapPolicy::Earlier)
            .unwrap();
        assert_eq!(earlier.kind, WallResolutionKind::AmbiguousEarlier);
        assert_eq!(earlier.unix, FALL_2026 - 30 * 60); // 01:30 EDT
        let later = clock
            .wall_to_unix(amb_wall, GapPolicy::ShiftForward, OverlapPolicy::Later)
            .unwrap();
        assert_eq!(later.unix, FALL_2026 + 30 * 60); // 01:30 EST
        assert_eq!(
            clock.wall_to_unix(amb_wall, GapPolicy::ShiftForward, OverlapPolicy::Reject),
            Err(DeferError::OverlapRejected)
        );
        // Ordinary wall time is unique, and round-trips.
        let plain = wall(2026, 6, 15, 9, 0);
        let resolved = clock
            .wall_to_unix(plain, GapPolicy::Reject, OverlapPolicy::Reject)
            .unwrap();
        assert_eq!(resolved.kind, WallResolutionKind::Unique);
        assert_eq!(resolved.offset_secs, EDT);
        assert_eq!(clock.unix_to_wall(resolved.unix).unwrap().0, plain);
    }

    #[test]
    fn tomorrow_morning_keeps_wall_time_across_spring_forward() {
        let clock = new_york_2026();
        // Sat 2026-03-07 12:00 EST = 17:00 UTC.
        let now = 1_772_902_800;
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::TomorrowAt {
                secs_of_day: 8 * 3_600,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        // Sun 08:00 EDT = 12:00 UTC, not 13:00 (the fixed-offset
        // preset in productivity.rs would give 13:00 UTC).
        assert_eq!(plan.due_unix, 1_772_971_200);
        assert_eq!(plan.due_wall, wall(2026, 3, 8, 8, 0));
        assert_eq!(plan.due_offset_secs, EDT);
        assert!(plan.adjustments.is_empty());
        // And across fall back: Sat 2026-10-31 12:00 EDT.
        let now = 1_793_462_400; // 2026-10-31T16:00Z
        let plan = plan_deferral(
            DeferKind::SendLater,
            DeferPreset::TomorrowAt {
                secs_of_day: 8 * 3_600,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_unix, 1_793_538_000); // Sun 08:00 EST = 13:00Z
        assert_eq!(plan.due_offset_secs, EST);
    }

    #[test]
    fn presets_later_today_next_weekday_in_days() {
        let clock = ZoneClock::fixed(0).unwrap();
        // Fri 2026-12-18 12:00 UTC.
        let now = 1_797_595_200;
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::LaterTodayAt {
                secs_of_day: 15 * 3_600,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 18, 15, 0));
        // Later-today time already passed rolls to tomorrow.
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::LaterTodayAt {
                secs_of_day: 9 * 3_600,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 19, 9, 0));
        assert_eq!(plan.adjustments.len(), 1);
        assert_eq!(plan.adjustments[0].kind, AdjustmentKind::RolledToNextDay);
        // Next Monday 08:00 from Friday.
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::NextWeekdayAt {
                weekday: 0,
                secs_of_day: 8 * 3_600,
                strict: true,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 21, 8, 0));
        // Same weekday, non-strict, time still ahead: today.
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::NextWeekdayAt {
                weekday: 4,
                secs_of_day: 15 * 3_600,
                strict: false,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 18, 15, 0));
        // Same weekday, time passed: next week.
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::NextWeekdayAt {
                weekday: 4,
                secs_of_day: 9 * 3_600,
                strict: false,
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 25, 9, 0));
        // Hostile presets refuse.
        assert!(plan_deferral(
            DeferKind::Snooze,
            DeferPreset::NextWeekdayAt {
                weekday: 7,
                secs_of_day: 0,
                strict: false
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .is_err());
        assert!(plan_deferral(
            DeferKind::Snooze,
            DeferPreset::InDaysAt {
                days: 0,
                secs_of_day: 0
            },
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .is_err());
        assert!(plan_deferral(
            DeferKind::Snooze,
            DeferPreset::AfterSecs(-60),
            now,
            &clock,
            &DeferPolicy::default(),
        )
        .is_err());
        assert!(matches!(
            plan_deferral(
                DeferKind::Snooze,
                DeferPreset::AtUnix(now - 3_600),
                now,
                &clock,
                &DeferPolicy::default(),
            ),
            Err(DeferError::TooSoon { .. })
        ));
        assert!(matches!(
            plan_deferral(
                DeferKind::Snooze,
                DeferPreset::AtUnix(now + 400 * DAY_SECS),
                now,
                &clock,
                &DeferPolicy::default(),
            ),
            Err(DeferError::TooFarAhead { .. })
        ));
        assert!(matches!(
            plan_deferral(
                DeferKind::Snooze,
                DeferPreset::TomorrowAt { secs_of_day: 0 },
                -1,
                &clock,
                &DeferPolicy::default(),
            ),
            Err(DeferError::InvalidNow(-1))
        ));
    }

    fn quiet_policy(policy: QuietPolicy) -> DeferPolicy {
        DeferPolicy {
            quiet_windows: vec![QuietWindow {
                weekdays: [true; 7],
                start_secs: 22 * 3_600,
                end_secs: 7 * 3_600,
            }],
            quiet_policy: policy,
            ..DeferPolicy::default()
        }
    }

    #[test]
    fn quiet_hours_defer_advance_reject() {
        let clock = ZoneClock::fixed(0).unwrap();
        // Fri 2026-12-18 12:00 UTC; preset due 23:30 tonight.
        let now = 1_797_595_200;
        let preset = DeferPreset::LaterTodayAt {
            secs_of_day: 23 * 3_600 + 1_800,
        };
        let plan = plan_deferral(
            DeferKind::Snooze,
            preset,
            now,
            &clock,
            &quiet_policy(QuietPolicy::DeferToEnd),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 19, 7, 0));
        assert!(plan
            .adjustments
            .iter()
            .any(|a| a.kind == AdjustmentKind::QuietDeferred));
        // Advance: 23:30 is 90 minutes into quiet; a 2h advance
        // budget moves it to 21:59, a 1h budget defers instead.
        let plan = plan_deferral(
            DeferKind::SendLater,
            preset,
            now,
            &clock,
            &quiet_policy(QuietPolicy::AdvanceBefore {
                max_advance_secs: 2 * 3_600,
            }),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 18, 21 * 60 / 60, 59));
        let plan = plan_deferral(
            DeferKind::SendLater,
            preset,
            now,
            &clock,
            &quiet_policy(QuietPolicy::AdvanceBefore {
                max_advance_secs: 3_600,
            }),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 19, 7, 0));
        assert!(matches!(
            plan_deferral(
                DeferKind::Snooze,
                preset,
                now,
                &clock,
                &quiet_policy(QuietPolicy::Reject),
            ),
            Err(DeferError::QuietHours { .. })
        ));
        // Early-morning due inside a wrapping window started
        // yesterday defers to this morning's end, not tomorrow's.
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::TomorrowAt {
                secs_of_day: 5 * 3_600,
            },
            now,
            &clock,
            &quiet_policy(QuietPolicy::DeferToEnd),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 19, 7, 0));
        // is_quiet agrees at the boundaries (start inclusive,
        // end exclusive).
        let windows = quiet_policy(QuietPolicy::DeferToEnd).quiet_windows;
        let at = |h: u32, m: u32| wall(2026, 12, 18, h, m).naive_unix();
        assert!(is_quiet(at(22, 0), &clock, &windows));
        assert!(!is_quiet(at(21, 59), &clock, &windows));
        assert!(is_quiet(at(6, 59), &clock, &windows));
        assert!(!is_quiet(at(7, 0), &clock, &windows));
    }

    #[test]
    fn workday_policy_rolls_weekend_and_quiet_together() {
        let clock = ZoneClock::fixed(0).unwrap();
        // Fri 2026-12-18 12:00 UTC, due tomorrow (Sat) 05:00:
        // quiet defers to Sat 07:00, weekday rolls to Mon 07:00.
        let now = 1_797_595_200;
        let plan = plan_deferral(
            DeferKind::Snooze,
            DeferPreset::TomorrowAt {
                secs_of_day: 5 * 3_600,
            },
            now,
            &clock,
            &DeferPolicy::workday(),
        )
        .unwrap();
        assert_eq!(plan.due_wall, wall(2026, 12, 21, 7, 0));
        assert!(plan
            .adjustments
            .iter()
            .any(|a| a.kind == AdjustmentKind::QuietDeferred));
        assert!(plan
            .adjustments
            .iter()
            .any(|a| a.kind == AdjustmentKind::NonWorkdayRolled));
        // Invalid policies refuse.
        let mut bad = DeferPolicy::default();
        bad.allowed_weekdays = Some([false; 7]);
        assert!(bad.validate().is_err());
        let mut bad = DeferPolicy::default();
        bad.quiet_windows = vec![QuietWindow {
            weekdays: [true; 7],
            start_secs: 3_600,
            end_secs: 3_600,
        }];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn recurring_weekdays_keep_wall_time_across_dst() {
        let clock = new_york_2026();
        // Fri 2026-03-06 12:00 EST = 17:00 UTC. Weekday 08:00
        // snoozes: Fri (passed), Mon 3/9 .. Fri 3/13, all EDT.
        let now = SPRING_2026 - 2 * DAY_SECS + 10 * 3_600;
        let plans = expand_recurring(
            DeferKind::Snooze,
            DeferRecurrence::WeekdaysAt {
                secs_of_day: 8 * 3_600,
                weekdays: [true, true, true, true, true, false, false],
            },
            now,
            5,
            None,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert_eq!(plans.len(), 5);
        for plan in &plans {
            assert_eq!(plan.due_wall.secs_of_day, 8 * 3_600);
            assert_eq!(plan.due_offset_secs, EDT);
        }
        assert_eq!(plans[0].due_wall, wall(2026, 3, 9, 8, 0));
        assert!(plans.windows(2).all(|w| w[0].due_unix < w[1].due_unix));
        // Monthly clamp: Jan 31 anchor -> Feb 28, Mar 31.
        let clock = ZoneClock::fixed(0).unwrap();
        let jan31 = wall(2026, 1, 31, 12, 0).naive_unix();
        let plans = expand_recurring(
            DeferKind::SendLater,
            DeferRecurrence::MonthlyDayAt {
                day: 31,
                secs_of_day: 9 * 3_600,
                interval_months: 1,
            },
            jan31,
            3,
            None,
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        let days: Vec<(i64, u32, u32)> = plans.iter().map(|p| p.due_wall.civil()).collect();
        assert_eq!(days, vec![(2026, 2, 28), (2026, 3, 31), (2026, 4, 30)]);
        // Until bound and hostile counts.
        let plans = expand_recurring(
            DeferKind::Snooze,
            DeferRecurrence::DailyAt {
                secs_of_day: 8 * 3_600,
                interval_days: 1,
            },
            jan31,
            30,
            Some(jan31 + 3 * DAY_SECS),
            &clock,
            &DeferPolicy::default(),
        )
        .unwrap();
        assert!(plans.len() <= 3);
        assert!(expand_recurring(
            DeferKind::Snooze,
            DeferRecurrence::DailyAt {
                secs_of_day: 0,
                interval_days: 0
            },
            jan31,
            1,
            None,
            &clock,
            &DeferPolicy::default(),
        )
        .is_err());
        assert!(expand_recurring(
            DeferKind::Snooze,
            DeferRecurrence::DailyAt {
                secs_of_day: 0,
                interval_days: 1
            },
            jan31,
            MAX_RECURRING_OCCURRENCES + 1,
            None,
            &clock,
            &DeferPolicy::default(),
        )
        .is_err());
    }

    #[test]
    fn queue_ordering_cancel_reschedule_drain() {
        let now = 1_797_595_200;
        let mut q = DeferralQueue::new();
        let enq = |q: &mut DeferralQueue, id: &str, target: &str, kind, due, prio| {
            q.enqueue(id, target, kind, due, prio, CrossKindPolicy::AllowBoth, now)
                .unwrap()
        };
        enq(
            &mut q,
            "a",
            "m1",
            DeferKind::Snooze,
            now + 3_600,
            DeferPriority::Low,
        );
        enq(
            &mut q,
            "b",
            "m2",
            DeferKind::SendLater,
            now + 3_600,
            DeferPriority::High,
        );
        enq(
            &mut q,
            "c",
            "m3",
            DeferKind::Snooze,
            now + 3_600,
            DeferPriority::Normal,
        );
        enq(
            &mut q,
            "d",
            "m4",
            DeferKind::Snooze,
            now + 60,
            DeferPriority::Low,
        );
        // Due first, then priority, then insertion.
        let order: Vec<&str> = q.pending().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(order, vec!["d", "b", "c", "a"]);
        assert_eq!(q.next_wakeup(), Some(now + 60));
        // Reschedule same target+kind via enqueue.
        let outcome = enq(
            &mut q,
            "a2",
            "m1",
            DeferKind::Snooze,
            now + 7_200,
            DeferPriority::Normal,
        );
        assert_eq!(
            outcome,
            EnqueueOutcome::Rescheduled {
                old_due_unix: now + 3_600
            }
        );
        assert_eq!(q.pending_len(), 4);
        // Duplicate entry id refuses (even the rescheduled one
        // kept its original id).
        assert!(matches!(
            q.enqueue(
                "a",
                "m9",
                DeferKind::Snooze,
                now + 60,
                DeferPriority::Low,
                CrossKindPolicy::AllowBoth,
                now
            ),
            Err(DeferError::DuplicateId(_))
        ));
        // Cancel + tombstone semantics.
        q.cancel("b").unwrap();
        assert!(matches!(
            q.cancel("b"),
            Err(DeferError::AlreadyCancelled(_))
        ));
        assert!(matches!(q.cancel("nope"), Err(DeferError::UnknownId(_))));
        assert_eq!(q.prune_cancelled(now + 1), 1);
        // Drain with batch cap and staleness.
        let drained = q.drain_due(now + 3_600, 1, 3_600);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].entry.id, "d");
        assert_eq!(drained[0].lateness_secs, 3_540);
        assert!(!drained[0].stale);
        let drained = q.drain_due(now + 90_000, 10, 3_600);
        assert_eq!(drained.len(), 2);
        assert!(drained.iter().all(|d| d.stale));
        assert!(q.is_empty());
        // Zero batch drains nothing.
        enq(
            &mut q,
            "e",
            "m5",
            DeferKind::Snooze,
            now + 60,
            DeferPriority::Normal,
        );
        assert!(q.drain_due(now + 3_600, 0, 0).is_empty());
        assert_eq!(q.pending_len(), 1);
        // Hostile enqueue inputs.
        assert!(q
            .enqueue(
                "",
                "m",
                DeferKind::Snooze,
                now + 60,
                DeferPriority::Low,
                CrossKindPolicy::AllowBoth,
                now
            )
            .is_err());
        assert!(q
            .enqueue(
                "x\ty",
                "m",
                DeferKind::Snooze,
                now + 60,
                DeferPriority::Low,
                CrossKindPolicy::AllowBoth,
                now
            )
            .is_err());
        assert!(matches!(
            q.enqueue(
                "x",
                "m",
                DeferKind::Snooze,
                now - 1,
                DeferPriority::Low,
                CrossKindPolicy::AllowBoth,
                now
            ),
            Err(DeferError::TooSoon { .. })
        ));
        assert!(matches!(
            q.enqueue(
                "x",
                "m",
                DeferKind::Snooze,
                now + 400 * DAY_SECS,
                DeferPriority::Low,
                CrossKindPolicy::AllowBoth,
                now
            ),
            Err(DeferError::TooFarAhead { .. })
        ));
    }

    #[test]
    fn queue_cross_kind_policies_and_conflicts() {
        let now = 1_797_595_200;
        let mut q = DeferralQueue::new();
        q.enqueue(
            "s1",
            "m1",
            DeferKind::Snooze,
            now + 3_600,
            DeferPriority::Normal,
            CrossKindPolicy::AllowBoth,
            now,
        )
        .unwrap();
        // RejectSecond refuses and changes nothing.
        assert!(matches!(
            q.enqueue(
                "d1",
                "m1",
                DeferKind::SendLater,
                now + 7_200,
                DeferPriority::Normal,
                CrossKindPolicy::RejectSecond,
                now
            ),
            Err(DeferError::CrossKindConflict { .. })
        ));
        assert_eq!(q.pending_len(), 1);
        // AllowBoth records a detectable conflict.
        q.enqueue(
            "d1",
            "m1",
            DeferKind::SendLater,
            now + 7_200,
            DeferPriority::Normal,
            CrossKindPolicy::AllowBoth,
            now,
        )
        .unwrap();
        let conflicts = q.conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].target_id, "m1");
        // ReplaceOther cancels the snooze.
        q.enqueue(
            "d2",
            "m2",
            DeferKind::SendLater,
            now + 3_600,
            DeferPriority::Normal,
            CrossKindPolicy::AllowBoth,
            now,
        )
        .unwrap();
        let outcome = q
            .enqueue(
                "s2",
                "m2",
                DeferKind::Snooze,
                now + 7_200,
                DeferPriority::Normal,
                CrossKindPolicy::ReplaceOther,
                now,
            )
            .unwrap();
        assert_eq!(outcome, EnqueueOutcome::ReplacedOther);
        assert_eq!(q.get("d2").unwrap().state, DeferState::Cancelled);
        // cancel_target by kind and both.
        assert_eq!(q.cancel_target("m1", Some(DeferKind::Snooze)), 1);
        assert_eq!(q.cancel_target("m1", None), 1);
        assert!(q.conflicts().is_empty());
    }

    #[test]
    fn chief0641_conflicts_grouped_order_preserved() {
        // Grouped-by-target conflicts keep the old output
        // order: snoozes in queue order, each with its
        // sends in queue order; cancelled entries excluded.
        let now = 1_797_595_200;
        let mut q = DeferralQueue::new();
        // Entries pushed directly: enqueue reschedules a
        // same target+kind pair, but a loaded/merged queue
        // can hold several, and conflicts() must report
        // every pair in queue order.
        for (seq, (id, target, kind)) in [
            ("d1", "m2", DeferKind::SendLater),
            ("s1", "m1", DeferKind::Snooze),
            ("d2", "m1", DeferKind::SendLater),
            ("s2", "m2", DeferKind::Snooze),
            ("d3", "m1", DeferKind::SendLater),
            ("s3", "m1", DeferKind::Snooze),
        ]
        .into_iter()
        .enumerate()
        {
            q.entries.push(DeferralEntry {
                id: id.into(),
                target_id: target.into(),
                kind,
                due_unix: now + 3_600,
                priority: DeferPriority::Normal,
                created_unix: now,
                seq: seq as u64,
                state: DeferState::Pending,
            });
        }
        let pairs: Vec<(String, String)> = q
            .conflicts()
            .iter()
            .map(|c| (c.snooze_entry_id.clone(), c.send_entry_id.clone()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("s1".into(), "d2".into()),
                ("s1".into(), "d3".into()),
                ("s2".into(), "d1".into()),
                ("s3".into(), "d2".into()),
                ("s3".into(), "d3".into()),
            ]
        );
    }

    #[test]
    fn queue_bursts_serialize_and_existing_queues() {
        let now = 1_797_595_200;
        let mut q = DeferralQueue::new();
        for i in 0..12 {
            q.enqueue(
                &format!("e{i}"),
                &format!("m{i}"),
                DeferKind::SendLater,
                now + 3_600 + i,
                DeferPriority::Normal,
                CrossKindPolicy::AllowBoth,
                now,
            )
            .unwrap();
        }
        assert_eq!(q.bursts(60, 10), vec![(now + 3_600, 12)]);
        assert!(q.bursts(60, 12).is_empty());
        assert_eq!(q.due_between(now, now + 3_605).len(), 5);
        assert!(q.due_between(now + 10, now).is_empty());
        // Serialize round trip, then hostile lines are skipped.
        q.cancel("e0").unwrap();
        let (back, skipped) = DeferralQueue::deserialize(&q.serialize());
        assert_eq!(skipped, 0);
        assert_eq!(back.len(), q.len());
        assert_eq!(back.get("e0").unwrap().state, DeferState::Cancelled);
        let hostile = format!(
            "{}\ngarbage\ne1\tm1\tsnooze\tnotanumber\tnormal\t0\tpending\ne1\tm1\tsnooze\t{}\tnormal\t0\tpending",
            q.serialize(),
            now + 60
        );
        let (back, skipped) = DeferralQueue::deserialize(&hostile);
        assert_eq!(skipped, 3);
        assert_eq!(back.len(), q.len());
        // Unified view over the Leap-3 queues.
        let mut snoozed = SnoozeQueue::new();
        snoozed.snooze("m1", now + 7_200);
        let mut scheduled = ScheduledSendQueue::new();
        assert!(scheduled.schedule("draft1", now + 3_600, now));
        let unified = DeferralQueue::from_existing(&snoozed, &scheduled);
        let order: Vec<&str> = unified.pending().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(order, vec!["send:draft1", "snooze:m1"]);
    }

    #[test]
    fn delegated_days_in_month_pins_leap_and_invalid_months() {
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2026, 4), 30);
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2026, 0), 0);
        assert_eq!(days_in_month(2026, 13), 0);
    }
}
