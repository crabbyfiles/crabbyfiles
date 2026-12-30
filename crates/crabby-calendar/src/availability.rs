//! Calendar Leap-12: single-calendar free/busy *availability*
//! planner with ranked slots.
//!
//! What already existed: Leap-9 multi-attendee scheduling
//! ([`crate::scheduling::find_meeting_slots`], VFREEBUSY-shaped,
//! per-attendee zones), the Leap-11 conflict audit/resolution
//! planner ([`crate::conflict_planner`]), and a wall-clock
//! free-gap finder ([`crate::tasks::find_free_slots`]). None of
//! those answer "given *my* calendar, my working windows
//! (including split days), buffers, and a minimum useful slot,
//! what are my best openings in this horizon, in my timezone?"
//! — with all-day / tentative / declined treatment stated
//! explicitly. This module does, purely over event intervals:
//!
//! * [`plan_availability`] — working windows (multiple per day,
//!   e.g. 09:00–12:00 and 13:00–17:00) are materialised in the
//!   caller's [`TimeZone`] (embedded DST rules honoured via
//!   `wall_to_utc`), busy events are buffer-expanded and merged,
//!   free gaps are cut, and candidate slots of the requested
//!   duration are generated on a granularity grid aligned to
//!   local wall time and ranked deterministically
//!   ([`SlotRank::Earliest`] / [`SlotRank::BestFit`] /
//!   [`SlotRank::LeastFragmentation`]) with reasons per slot.
//! * Treatment rules are explicit and counted: declined and
//!   cancelled events never block; transparent (`busy: false`)
//!   events never block; all-day events block whole local days
//!   when `all_day_blocks` (default), otherwise are ignored;
//!   tentative events block when `tentative_blocks`, otherwise
//!   slots may overlap them at a score penalty that is reported
//!   per slot (`tentative_overlap_minutes`).
//! * Bounded horizon (<= 366 days), bounded events, bounded
//!   candidate evaluation — every bound that bites is counted
//!   in the [`AvailabilityReport`].
//!
//! Honest limits: planning only — nothing books, edits, or
//! contacts a server. Timed event start/end are UTC instants
//! (naive [`DateTime`] read as UTC, the crate convention);
//! all-day start/end carry *dates* (end exclusive at midnight,
//! RFC 5545 style) interpreted in the planner zone. The store
//! helper ([`availability_events_from_store_assuming_utc`])
//! reads stored occurrence times as UTC exactly like
//! `scheduling::availability_from_store_assuming_utc`, and the
//! store does not record per-occurrence declined state, so
//! declined events only enter via caller-supplied input. A
//! floating or unresolved zone is refused, never silently
//! treated as UTC.

use crate::datetime::{Date, DateTime, TimeOfDay, TimeZone, Weekday};
use crate::model::{CalendarStore, EventStatus};
use crate::sharing::PartStat;
use crate::tasks::WorkingHours;
use std::collections::HashMap;
use std::fmt;

/// Widest horizon one plan covers (days).
pub const MAX_AVAILABILITY_HORIZON_DAYS: i64 = 366;
/// Most events one plan considers.
pub const MAX_AVAILABILITY_EVENTS: usize = 10_000;
/// Most slots one plan returns.
pub const MAX_AVAILABILITY_SLOTS: usize = 100;
/// Most candidate starts one plan evaluates.
pub const MAX_AVAILABILITY_CANDIDATES: usize = 20_000;
/// Longest slot duration planned (one day, minutes).
pub const MAX_AVAILABILITY_DURATION_MINUTES: u32 = 24 * 60;
/// Largest buffer either side of a busy block (minutes).
pub const MAX_AVAILABILITY_BUFFER_MINUTES: u32 = 12 * 60;
/// Most daily working windows (split days included).
pub const MAX_DAILY_WINDOWS: usize = 14;

/// One recurring daily working window, wall-clock in the
/// planner zone. `end_minute` may be 1440 (midnight).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyWindow {
    /// Monday-first flags.
    pub weekdays: [bool; 7],
    pub start_minute: u32,
    pub end_minute: u32,
}

impl DailyWindow {
    pub fn weekdays(start_minute: u32, end_minute: u32) -> DailyWindow {
        DailyWindow {
            weekdays: [true, true, true, true, true, false, false],
            start_minute,
            end_minute,
        }
    }

    fn validate(&self) -> Option<String> {
        if self.start_minute >= self.end_minute {
            return Some("working window start must be before end".into());
        }
        if self.end_minute > 24 * 60 {
            return Some("working window end past midnight".into());
        }
        if !self.weekdays.iter().any(|d| *d) {
            return Some("working window has no weekdays".into());
        }
        None
    }

    fn includes(&self, date: Date) -> bool {
        let idx = match date.weekday() {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        };
        self.weekdays[idx]
    }
}

impl From<WorkingHours> for DailyWindow {
    fn from(hours: WorkingHours) -> DailyWindow {
        DailyWindow {
            weekdays: hours.weekdays,
            start_minute: hours.start_minute,
            end_minute: hours.end_minute,
        }
    }
}

/// How an event counts toward availability. `Declined` is the
/// invitee-side state (RFC 5545 `PARTSTAT=DECLINED`); it never
/// blocks, exactly like `Cancelled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvailabilityStatus {
    Confirmed,
    Tentative,
    Cancelled,
    Declined,
}

impl AvailabilityStatus {
    pub fn from_event_status(status: EventStatus) -> AvailabilityStatus {
        match status {
            EventStatus::Confirmed => AvailabilityStatus::Confirmed,
            EventStatus::Tentative => AvailabilityStatus::Tentative,
            EventStatus::Cancelled => AvailabilityStatus::Cancelled,
        }
    }

    pub fn from_part_stat(stat: PartStat) -> AvailabilityStatus {
        match stat {
            PartStat::Declined => AvailabilityStatus::Declined,
            PartStat::Tentative => AvailabilityStatus::Tentative,
            PartStat::NeedsAction | PartStat::Accepted | PartStat::Delegated => {
                AvailabilityStatus::Confirmed
            }
        }
    }
}

/// One event as the availability planner sees it. Timed
/// start/end are UTC instants; all-day start/end carry dates
/// (end exclusive when it is exactly midnight after start).
/// Titles are never carried: availability is a times surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityEvent {
    pub id: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    /// `TRANSP`: false = transparent/free, never blocks.
    pub busy: bool,
    pub status: AvailabilityStatus,
}

/// Occurrences in `[from, to)` as availability events, stored
/// times read as UTC (the `scheduling` store convention).
/// Bounded; declined state is not stored per occurrence, so
/// store events are never `Declined` here.
pub fn availability_events_from_store_assuming_utc(
    store: &CalendarStore,
    from: DateTime,
    to: DateTime,
) -> Vec<AvailabilityEvent> {
    if to <= from || from.seconds_until(to) > MAX_AVAILABILITY_HORIZON_DAYS * 86_400 {
        return Vec::new();
    }
    // Index series busy flags once: a per-occurrence linear
    // scan of `store.events` is quadratic on a full store
    // (10k occurrences x 10k series). First series wins on a
    // duplicate id, matching the old `iter().find(...)`.
    let mut busy_by_id: HashMap<&str, bool> = HashMap::with_capacity(store.events.len());
    for series in &store.events {
        busy_by_id.entry(series.id.as_str()).or_insert(series.busy);
    }
    store
        .occurrences_between(from, to)
        .into_iter()
        .take(MAX_AVAILABILITY_EVENTS)
        .map(|occ| {
            let busy = busy_by_id
                .get(occ.event_id.as_str())
                .copied()
                .unwrap_or(true);
            AvailabilityEvent {
                id: occ.event_id,
                start: occ.start,
                end: occ.end,
                all_day: occ.all_day,
                busy,
                status: AvailabilityStatus::from_event_status(occ.status),
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SlotRank {
    /// Soonest first (tentative overlap breaks ties).
    #[default]
    Earliest,
    /// Tightest sufficient free block first, then soonest —
    /// preserves long open stretches.
    BestFit,
    /// Highest intrinsic score first (edge alignment, usable
    /// leftovers, no tentative overlap), then soonest.
    LeastFragmentation,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AvailabilityConfig {
    /// Horizon `[start, end)` as UTC instants.
    pub horizon_start: DateTime,
    pub horizon_end: DateTime,
    pub zone: TimeZone,
    pub windows: Vec<DailyWindow>,
    pub duration_minutes: u32,
    /// Free blocks shorter than this are not offered, even if
    /// they could fit the duration (raised to the duration).
    pub min_slot_minutes: u32,
    pub buffer_before_minutes: u32,
    pub buffer_after_minutes: u32,
    /// Candidate starts align to this local grid (1..=120).
    pub granularity_minutes: u32,
    pub max_slots: usize,
    /// Tentative events block like confirmed ones.
    pub tentative_blocks: bool,
    /// All-day busy events block their whole local days.
    pub all_day_blocks: bool,
    pub rank: SlotRank,
}

impl AvailabilityConfig {
    /// Weekday 09:00–17:00, 30-minute slots on a 15-minute
    /// grid, tentative and all-day events blocking.
    pub fn new(
        horizon_start: DateTime,
        horizon_end: DateTime,
        zone: TimeZone,
    ) -> AvailabilityConfig {
        AvailabilityConfig {
            horizon_start,
            horizon_end,
            zone,
            windows: vec![DailyWindow::weekdays(9 * 60, 17 * 60)],
            duration_minutes: 30,
            min_slot_minutes: 30,
            buffer_before_minutes: 0,
            buffer_after_minutes: 0,
            granularity_minutes: 15,
            max_slots: 20,
            tentative_blocks: true,
            all_day_blocks: true,
            rank: SlotRank::Earliest,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvailabilityError {
    InvalidHorizon,
    HorizonTooLong,
    InvalidDuration(u32),
    InvalidBuffer(u32),
    InvalidGranularity(u32),
    InvalidWindows(String),
    ZoneUnresolved(String),
}

impl fmt::Display for AvailabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AvailabilityError::InvalidHorizon => {
                write!(f, "horizon end must be after start")
            }
            AvailabilityError::HorizonTooLong => write!(
                f,
                "horizon longer than {MAX_AVAILABILITY_HORIZON_DAYS} days"
            ),
            AvailabilityError::InvalidDuration(d) => write!(
                f,
                "duration {d} minutes outside 1..={MAX_AVAILABILITY_DURATION_MINUTES}"
            ),
            AvailabilityError::InvalidBuffer(b) => write!(
                f,
                "buffer {b} minutes over {MAX_AVAILABILITY_BUFFER_MINUTES}"
            ),
            AvailabilityError::InvalidGranularity(g) => {
                write!(f, "granularity {g} minutes outside 1..=120")
            }
            AvailabilityError::InvalidWindows(m) => write!(f, "{m}"),
            AvailabilityError::ZoneUnresolved(id) => {
                write!(f, "timezone {id} cannot be resolved; refusing to guess UTC")
            }
        }
    }
}

impl std::error::Error for AvailabilityError {}

/// A UTC span `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSpan {
    pub start: DateTime,
    pub end: DateTime,
}

impl TimeSpan {
    pub fn minutes(&self) -> i64 {
        self.start.seconds_until(self.end) / 60
    }
    pub fn overlaps(&self, other: &TimeSpan) -> bool {
        self.start < other.end && other.start < self.end
    }
    pub fn overlap_minutes(&self, other: &TimeSpan) -> i64 {
        let s = self.start.max(other.start);
        let e = self.end.min(other.end);
        if e > s {
            s.seconds_until(e) / 60
        } else {
            0
        }
    }
}

/// Sort and merge overlapping/touching spans. Invalid spans
/// (`end <= start`) are dropped.
pub fn merge_time_spans(spans: &[TimeSpan]) -> Vec<TimeSpan> {
    let mut sorted: Vec<TimeSpan> = spans.iter().copied().filter(|s| s.end > s.start).collect();
    sorted.sort_by_key(|s| (s.start, s.end));
    let mut out: Vec<TimeSpan> = Vec::new();
    for span in sorted {
        match out.last_mut() {
            Some(last) if span.start <= last.end => {
                if span.end > last.end {
                    last.end = span.end;
                }
            }
            _ => out.push(span),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilitySlot {
    /// UTC instants.
    pub start: DateTime,
    pub end: DateTime,
    /// The same slot in planner-zone wall time.
    pub local_start: DateTime,
    pub local_end: DateTime,
    /// The free block this slot was cut from (UTC).
    pub free_block: TimeSpan,
    pub tentative_overlap_minutes: i64,
    /// Intrinsic quality: edge alignment and usable leftovers
    /// raise it, tentative overlap and unusable slivers lower
    /// it. Ranking mode decides how it orders against time.
    pub score: i64,
    pub reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AvailabilityReport {
    pub events_considered: usize,
    pub dropped_events: usize,
    pub invalid_events: usize,
    pub ignored_declined: usize,
    pub ignored_cancelled: usize,
    pub ignored_transparent: usize,
    pub ignored_all_day: usize,
    pub tentative_events: usize,
    pub merged_busy_blocks: usize,
    pub working_windows: usize,
    pub free_blocks: usize,
    pub candidates_evaluated: usize,
    pub candidates_truncated: bool,
    pub unresolved_windows: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityPlan {
    pub slots: Vec<AvailabilitySlot>,
    /// Merged, buffer-expanded hard-busy blocks (UTC), clipped
    /// to the horizon.
    pub busy_blocks: Vec<TimeSpan>,
    /// Materialised working windows (UTC), merged, clipped.
    pub working_windows: Vec<TimeSpan>,
    pub report: AvailabilityReport,
}

impl AvailabilityPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} slot(s) from {} working window(s), {} busy block(s), {} free block(s)",
            self.slots.len(),
            self.report.working_windows,
            self.report.merged_busy_blocks,
            self.report.free_blocks
        )
    }
}

fn wall_at(date: Date, minute_of_day: u32) -> DateTime {
    if minute_of_day >= 24 * 60 {
        DateTime::midnight(date.add_days(1))
    } else {
        DateTime::new(date, TimeOfDay::hm(minute_of_day / 60, minute_of_day % 60))
    }
}

/// Materialise working windows as merged UTC spans clipped to
/// the horizon. Windows whose wall times cannot convert are
/// counted in `unresolved`, never guessed.
fn materialise_windows(config: &AvailabilityConfig, unresolved: &mut usize) -> Vec<TimeSpan> {
    let zone = &config.zone;
    let first_date = zone
        .utc_to_wall(config.horizon_start)
        .map(|w| w.date.add_days(-1))
        .unwrap_or(config.horizon_start.date);
    let last_date = zone
        .utc_to_wall(config.horizon_end)
        .map(|w| w.date.add_days(1))
        .unwrap_or(config.horizon_end.date);
    let mut spans = Vec::new();
    let mut date = first_date;
    // Bounded by the validated horizon plus slack days.
    for _ in 0..(MAX_AVAILABILITY_HORIZON_DAYS + 4) {
        if date > last_date {
            break;
        }
        for window in &config.windows {
            if !window.includes(date) {
                continue;
            }
            let start_wall = wall_at(date, window.start_minute);
            let end_wall = wall_at(date, window.end_minute);
            match (zone.wall_to_utc(start_wall), zone.wall_to_utc(end_wall)) {
                (Some(start), Some(end)) if end > start => {
                    let clipped = TimeSpan {
                        start: start.max(config.horizon_start),
                        end: end.min(config.horizon_end),
                    };
                    if clipped.end > clipped.start {
                        spans.push(clipped);
                    }
                }
                _ => *unresolved += 1,
            }
        }
        date = date.add_days(1);
    }
    merge_time_spans(&spans)
}

/// The UTC span an all-day event blocks: whole local days from
/// its start date to its end date (exclusive at midnight).
fn all_day_span(event: &AvailabilityEvent, zone: &TimeZone) -> Option<TimeSpan> {
    let start_date = event.start.date;
    let end_is_midnight = event.end.time.seconds_since_midnight() == 0;
    let end_date = if end_is_midnight && event.end.date > start_date {
        event.end.date
    } else {
        event.end.date.add_days(1)
    };
    if end_date <= start_date
        || start_date.to_days().abs_diff(end_date.to_days()) > MAX_AVAILABILITY_HORIZON_DAYS as u64
    {
        return None;
    }
    let start = zone.wall_to_utc(DateTime::midnight(start_date))?;
    let end = zone.wall_to_utc(DateTime::midnight(end_date))?;
    (end > start).then_some(TimeSpan { start, end })
}

/// Plan ranked availability slots. Pure and deterministic:
/// event input order does not affect the result.
pub fn plan_availability(
    events: &[AvailabilityEvent],
    config: &AvailabilityConfig,
) -> Result<AvailabilityPlan, AvailabilityError> {
    if config.horizon_end <= config.horizon_start {
        return Err(AvailabilityError::InvalidHorizon);
    }
    if config.horizon_start.seconds_until(config.horizon_end)
        > MAX_AVAILABILITY_HORIZON_DAYS * 86_400
    {
        return Err(AvailabilityError::HorizonTooLong);
    }
    if config.duration_minutes == 0 || config.duration_minutes > MAX_AVAILABILITY_DURATION_MINUTES {
        return Err(AvailabilityError::InvalidDuration(config.duration_minutes));
    }
    for buffer in [config.buffer_before_minutes, config.buffer_after_minutes] {
        if buffer > MAX_AVAILABILITY_BUFFER_MINUTES {
            return Err(AvailabilityError::InvalidBuffer(buffer));
        }
    }
    if config.granularity_minutes == 0 || config.granularity_minutes > 120 {
        return Err(AvailabilityError::InvalidGranularity(
            config.granularity_minutes,
        ));
    }
    if config.windows.is_empty() || config.windows.len() > MAX_DAILY_WINDOWS {
        return Err(AvailabilityError::InvalidWindows(format!(
            "need 1..={MAX_DAILY_WINDOWS} working windows"
        )));
    }
    for window in &config.windows {
        if let Some(problem) = window.validate() {
            return Err(AvailabilityError::InvalidWindows(problem));
        }
    }
    if !config.zone.offset_is_known() {
        return Err(AvailabilityError::ZoneUnresolved(config.zone.label()));
    }
    let max_slots = config.max_slots.clamp(1, MAX_AVAILABILITY_SLOTS);
    let min_block = config.min_slot_minutes.max(config.duration_minutes) as i64;

    let mut report = AvailabilityReport::default();
    let mut sorted: Vec<&AvailabilityEvent> = events.iter().collect();
    sorted.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.id.cmp(&b.id))
    });
    if sorted.len() > MAX_AVAILABILITY_EVENTS {
        report.dropped_events = sorted.len() - MAX_AVAILABILITY_EVENTS;
        sorted.truncate(MAX_AVAILABILITY_EVENTS);
    }
    report.events_considered = sorted.len();

    let mut hard_busy: Vec<TimeSpan> = Vec::new();
    let mut tentative: Vec<TimeSpan> = Vec::new();
    for event in sorted {
        match event.status {
            AvailabilityStatus::Declined => {
                report.ignored_declined += 1;
                continue;
            }
            AvailabilityStatus::Cancelled => {
                report.ignored_cancelled += 1;
                continue;
            }
            _ => {}
        }
        if !event.busy {
            report.ignored_transparent += 1;
            continue;
        }
        let span = if event.all_day {
            if !config.all_day_blocks {
                report.ignored_all_day += 1;
                continue;
            }
            match all_day_span(event, &config.zone) {
                Some(span) => span,
                None => {
                    report.invalid_events += 1;
                    continue;
                }
            }
        } else {
            if event.end <= event.start {
                report.invalid_events += 1;
                continue;
            }
            TimeSpan {
                start: event.start,
                end: event.end,
            }
        };
        let expanded = TimeSpan {
            start: span
                .start
                .add_minutes(-(config.buffer_before_minutes as i64)),
            end: span.end.add_minutes(config.buffer_after_minutes as i64),
        };
        if event.status == AvailabilityStatus::Tentative {
            report.tentative_events += 1;
            if config.tentative_blocks {
                hard_busy.push(expanded);
            } else {
                tentative.push(expanded);
            }
        } else {
            hard_busy.push(expanded);
        }
    }
    let busy_blocks: Vec<TimeSpan> = merge_time_spans(&hard_busy)
        .into_iter()
        .map(|s| TimeSpan {
            start: s.start.max(config.horizon_start),
            end: s.end.min(config.horizon_end),
        })
        .filter(|s| s.end > s.start)
        .collect();
    let tentative_blocks = merge_time_spans(&tentative);
    report.merged_busy_blocks = busy_blocks.len();

    let working_windows = materialise_windows(config, &mut report.unresolved_windows);
    report.working_windows = working_windows.len();

    // Free blocks = working windows minus merged busy. Both
    // lists are sorted and disjoint, so an advancing index
    // visits each busy block once instead of rescanning every
    // busy block for every window.
    let mut free_blocks: Vec<TimeSpan> = Vec::new();
    let mut busy_start = 0usize;
    for window in &working_windows {
        while busy_start < busy_blocks.len() && busy_blocks[busy_start].end <= window.start {
            busy_start += 1;
        }
        let mut cursor = window.start;
        for busy in busy_blocks[busy_start..]
            .iter()
            .take_while(|b| b.start < window.end)
        {
            if busy.start > cursor {
                free_blocks.push(TimeSpan {
                    start: cursor,
                    end: busy.start.min(window.end),
                });
            }
            cursor = cursor.max(busy.end);
            if cursor >= window.end {
                break;
            }
        }
        if cursor < window.end {
            free_blocks.push(TimeSpan {
                start: cursor,
                end: window.end,
            });
        }
    }
    let free_blocks: Vec<TimeSpan> = free_blocks
        .into_iter()
        .filter(|b| b.end > b.start)
        .collect();
    report.free_blocks = free_blocks.len();

    let duration = config.duration_minutes as i64;
    let granularity = config.granularity_minutes as i64;
    let mut slots: Vec<AvailabilitySlot> = Vec::new();
    'outer: for block in &free_blocks {
        if block.minutes() < min_block {
            continue;
        }
        // Align the first start up to the local wall grid.
        let mut start = block.start;
        if let Some(wall) = config.zone.utc_to_wall(start) {
            let minute_of_day = wall.time.minutes_since_midnight();
            let remainder = minute_of_day.rem_euclid(granularity);
            if remainder != 0 {
                start = start.add_minutes(granularity - remainder);
            }
            // Seconds past the minute also push to the next grid.
            if wall.time.second > 0 && remainder == 0 {
                start = start.add_minutes(granularity);
            }
        }
        while start.add_minutes(duration) <= block.end {
            if report.candidates_evaluated >= MAX_AVAILABILITY_CANDIDATES {
                report.candidates_truncated = true;
                break 'outer;
            }
            report.candidates_evaluated += 1;
            let end = start.add_minutes(duration);
            let span = TimeSpan { start, end };
            // Tentative blocks are merged/sorted: jump to the
            // first that can overlap instead of scanning all
            // of them for every candidate (20k candidates).
            let first = tentative_blocks.partition_point(|t| t.end <= span.start);
            let tentative_overlap: i64 = tentative_blocks[first..]
                .iter()
                .take_while(|t| t.start < span.end)
                .map(|t| t.overlap_minutes(&span))
                .sum();
            let leftover_before = block.start.seconds_until(start) / 60;
            let leftover_after = end.seconds_until(block.end) / 60;
            let mut score: i64 = 10_000;
            let mut reasons: Vec<String> = Vec::new();
            if leftover_before == 0 {
                score += 10;
                reasons.push("starts at free-block edge".into());
            } else if leftover_before < duration {
                score -= 25;
                reasons.push(format!(
                    "leaves an unusable {leftover_before}-minute sliver before"
                ));
            }
            if leftover_after == 0 {
                score += 10;
                reasons.push("ends at free-block edge".into());
            } else if leftover_after < duration {
                score -= 25;
                reasons.push(format!(
                    "leaves an unusable {leftover_after}-minute sliver after"
                ));
            }
            if tentative_overlap > 0 {
                score -= tentative_overlap * 10;
                reasons.push(format!(
                    "overlaps tentative time by {tentative_overlap} minute(s)"
                ));
            }
            if reasons.is_empty() {
                reasons.push("clean slot inside a free block".into());
            }
            let local_start = config.zone.utc_to_wall(start).unwrap_or(start);
            let local_end = config.zone.utc_to_wall(end).unwrap_or(end);
            slots.push(AvailabilitySlot {
                start,
                end,
                local_start,
                local_end,
                free_block: *block,
                tentative_overlap_minutes: tentative_overlap,
                score,
                reasons,
            });
            start = start.add_minutes(granularity);
        }
    }

    match config.rank {
        SlotRank::Earliest => slots.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| {
                    a.tentative_overlap_minutes
                        .cmp(&b.tentative_overlap_minutes)
                })
                .then_with(|| b.score.cmp(&a.score))
        }),
        SlotRank::BestFit => slots.sort_by(|a, b| {
            a.free_block
                .minutes()
                .cmp(&b.free_block.minutes())
                .then_with(|| {
                    a.tentative_overlap_minutes
                        .cmp(&b.tentative_overlap_minutes)
                })
                .then_with(|| a.start.cmp(&b.start))
        }),
        SlotRank::LeastFragmentation => slots.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| {
                    a.tentative_overlap_minutes
                        .cmp(&b.tentative_overlap_minutes)
                })
                .then_with(|| a.start.cmp(&b.start))
        }),
    }
    slots.truncate(max_slots);

    Ok(AvailabilityPlan {
        slots,
        busy_blocks,
        working_windows,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
    }

    /// Monday 2026-12-21 00:00 UTC .. Saturday 2026-12-26.
    fn week_config() -> AvailabilityConfig {
        AvailabilityConfig::new(
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 26, 0, 0),
            TimeZone::utc(),
        )
    }

    fn event(id: &str, start: DateTime, end: DateTime) -> AvailabilityEvent {
        AvailabilityEvent {
            id: id.into(),
            start,
            end,
            all_day: false,
            busy: true,
            status: AvailabilityStatus::Confirmed,
        }
    }

    #[test]
    fn empty_calendar_offers_working_hours() {
        let plan = plan_availability(&[], &week_config()).unwrap();
        assert_eq!(plan.report.working_windows, 5);
        assert!(!plan.slots.is_empty());
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 9, 0));
        assert_eq!(plan.slots[0].end, dt(2026, 12, 21, 9, 30));
        // No weekend slots.
        assert!(plan
            .slots
            .iter()
            .all(|s| s.start.date.weekday() != Weekday::Sat));
    }

    #[test]
    fn busy_event_carves_gap() {
        let events = vec![event("a", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 10, 0))];
        let plan = plan_availability(&events, &week_config()).unwrap();
        assert_eq!(plan.busy_blocks.len(), 1);
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 10, 0));
    }

    #[test]
    fn overlapping_busy_merges() {
        let events = vec![
            event("a", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 10, 30)),
            event("b", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 11, 0)),
            event("c", dt(2026, 12, 21, 11, 0), dt(2026, 12, 21, 11, 30)),
        ];
        let plan = plan_availability(&events, &week_config()).unwrap();
        assert_eq!(plan.busy_blocks.len(), 1);
        assert_eq!(plan.busy_blocks[0].end, dt(2026, 12, 21, 11, 30));
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 11, 30));
    }

    #[test]
    fn buffers_expand_busy() {
        let mut cfg = week_config();
        cfg.buffer_before_minutes = 15;
        cfg.buffer_after_minutes = 15;
        let events = vec![event("a", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 11, 0))];
        let plan = plan_availability(&events, &cfg).unwrap();
        assert_eq!(plan.busy_blocks[0].start, dt(2026, 12, 21, 9, 45));
        assert_eq!(plan.busy_blocks[0].end, dt(2026, 12, 21, 11, 15));
        // Morning block 09:00-09:45 still fits 30 minutes.
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 9, 0));
        assert!(plan.slots.iter().all(|s| s.end <= dt(2026, 12, 21, 9, 45)
            || s.start >= dt(2026, 12, 21, 11, 15)
            || s.start.date != dt(2026, 12, 21, 0, 0).date));
    }

    #[test]
    fn min_slot_filters_small_blocks() {
        let mut cfg = week_config();
        cfg.min_slot_minutes = 120;
        let events = vec![
            event("a", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 17, 0)),
            // Monday free block is 60m: below min, not offered.
        ];
        let plan = plan_availability(&events, &cfg).unwrap();
        assert!(plan
            .slots
            .iter()
            .all(|s| s.start.date != dt(2026, 12, 21, 0, 0).date));
        assert_eq!(plan.slots[0].start, dt(2026, 12, 22, 9, 0));
    }

    #[test]
    fn duration_must_fit_block() {
        let mut cfg = week_config();
        cfg.duration_minutes = 90;
        cfg.min_slot_minutes = 30; // raised to duration
        let events = vec![event("a", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 17, 0))];
        let plan = plan_availability(&events, &cfg).unwrap();
        assert!(plan
            .slots
            .iter()
            .all(|s| s.start.date != dt(2026, 12, 21, 0, 0).date));
    }

    #[test]
    fn split_working_windows() {
        let mut cfg = week_config();
        cfg.windows = vec![
            DailyWindow::weekdays(9 * 60, 12 * 60),
            DailyWindow::weekdays(13 * 60, 17 * 60),
        ];
        let plan = plan_availability(&[], &cfg).unwrap();
        assert_eq!(plan.report.working_windows, 10);
        assert!(plan.slots.iter().all(|s| {
            let h = s.local_start.time.hour;
            h < 12 || h >= 13
        }));
    }

    #[test]
    fn fixed_offset_zone_shifts_windows() {
        let mut cfg = week_config();
        cfg.zone = TimeZone::fixed(330); // UTC+05:30
        let plan = plan_availability(&[], &cfg).unwrap();
        // 09:00 IST Monday = 03:30 UTC Monday.
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 3, 30));
        assert_eq!(plan.slots[0].local_start, dt(2026, 12, 21, 9, 0));
    }

    #[test]
    fn named_zone_dst_offsets_differ() {
        // America/New_York: EST (-5) in December, EDT (-4) in July.
        let winter = AvailabilityConfig::new(
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 22, 0, 0),
            TimeZone::named("America/New_York"),
        );
        let plan = plan_availability(&[], &winter).unwrap();
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 14, 0));
        let summer = AvailabilityConfig::new(
            dt(2026, 7, 20, 0, 0), // Monday
            dt(2026, 7, 21, 0, 0),
            TimeZone::named("America/New_York"),
        );
        let plan = plan_availability(&[], &summer).unwrap();
        assert_eq!(plan.slots[0].start, dt(2026, 7, 20, 13, 0));
    }

    #[test]
    fn unresolved_zone_refused() {
        let mut cfg = week_config();
        cfg.zone = TimeZone::floating();
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::ZoneUnresolved(_))
        ));
    }

    #[test]
    fn all_day_blocks_whole_day() {
        let mut ev = event("holiday", dt(2026, 12, 21, 0, 0), dt(2026, 12, 22, 0, 0));
        ev.all_day = true;
        let plan = plan_availability(&[ev.clone()], &week_config()).unwrap();
        assert!(plan
            .slots
            .iter()
            .all(|s| s.start.date != dt(2026, 12, 21, 0, 0).date));
        let mut cfg = week_config();
        cfg.all_day_blocks = false;
        let plan = plan_availability(&[ev], &cfg).unwrap();
        assert_eq!(plan.report.ignored_all_day, 1);
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 9, 0));
    }

    #[test]
    fn all_day_multi_day_and_non_midnight_end() {
        let mut ev = event("trip", dt(2026, 12, 21, 0, 0), dt(2026, 12, 23, 12, 0));
        ev.all_day = true;
        let plan = plan_availability(&[ev], &week_config()).unwrap();
        // Mon, Tue, Wed blocked (non-midnight end includes Wed).
        assert_eq!(plan.slots[0].start, dt(2026, 12, 24, 9, 0));
    }

    #[test]
    fn tentative_blocks_by_default() {
        let mut ev = event("t", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 17, 0));
        ev.status = AvailabilityStatus::Tentative;
        let plan = plan_availability(&[ev.clone()], &week_config()).unwrap();
        assert_eq!(plan.report.tentative_events, 1);
        assert_eq!(plan.slots[0].start, dt(2026, 12, 22, 9, 0));
        let mut cfg = week_config();
        cfg.tentative_blocks = false;
        let plan = plan_availability(&[ev], &cfg).unwrap();
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 9, 0));
        assert_eq!(plan.slots[0].tentative_overlap_minutes, 30);
        assert!(plan.slots[0].score < 10_000);
    }

    #[test]
    fn declined_cancelled_transparent_never_block() {
        let mut declined = event("d", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 17, 0));
        declined.status = AvailabilityStatus::Declined;
        let mut cancelled = event("c", dt(2026, 12, 22, 9, 0), dt(2026, 12, 22, 17, 0));
        cancelled.status = AvailabilityStatus::Cancelled;
        let mut transparent = event("f", dt(2026, 12, 23, 9, 0), dt(2026, 12, 23, 17, 0));
        transparent.busy = false;
        let plan = plan_availability(&[declined, cancelled, transparent], &week_config()).unwrap();
        assert_eq!(plan.report.ignored_declined, 1);
        assert_eq!(plan.report.ignored_cancelled, 1);
        assert_eq!(plan.report.ignored_transparent, 1);
        assert!(plan.busy_blocks.is_empty());
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 9, 0));
    }

    #[test]
    fn granularity_aligns_to_local_grid() {
        let mut cfg = week_config();
        cfg.zone = TimeZone::fixed(345); // UTC+05:45
        cfg.granularity_minutes = 30;
        let plan = plan_availability(&[], &cfg).unwrap();
        // Local starts land on :00/:30 wall time.
        assert!(plan
            .slots
            .iter()
            .all(|s| s.local_start.time.minute % 30 == 0));
    }

    #[test]
    fn best_fit_prefers_tight_block() {
        let mut cfg = week_config();
        cfg.rank = SlotRank::BestFit;
        // Monday: one 60m gap; other days wide open.
        let events = vec![
            event("a", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 12, 0)),
            event("b", dt(2026, 12, 21, 13, 0), dt(2026, 12, 21, 17, 0)),
        ];
        let plan = plan_availability(&events, &cfg).unwrap();
        assert_eq!(plan.slots[0].free_block.minutes(), 60);
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 12, 0));
    }

    #[test]
    fn least_fragmentation_prefers_edge_slots() {
        let mut cfg = week_config();
        cfg.rank = SlotRank::LeastFragmentation;
        cfg.max_slots = 5;
        let plan = plan_availability(&[], &cfg).unwrap();
        // Edge-aligned starts score highest.
        assert!(plan.slots[0].score >= plan.slots[1].score);
        assert_eq!(plan.slots[0].start.time.hour, 9);
    }

    #[test]
    fn deterministic_regardless_of_event_order() {
        let events = vec![
            event("a", dt(2026, 12, 21, 9, 0), dt(2026, 12, 21, 10, 0)),
            event("b", dt(2026, 12, 21, 11, 0), dt(2026, 12, 21, 12, 0)),
            event("c", dt(2026, 12, 22, 9, 0), dt(2026, 12, 22, 17, 0)),
        ];
        let forward = plan_availability(&events, &week_config()).unwrap();
        let mut reversed = events.clone();
        reversed.reverse();
        let backward = plan_availability(&reversed, &week_config()).unwrap();
        assert_eq!(forward, backward);
    }

    #[test]
    fn validation_errors() {
        let mut cfg = week_config();
        cfg.horizon_end = cfg.horizon_start;
        assert_eq!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidHorizon)
        );
        let mut cfg = week_config();
        cfg.horizon_end = cfg.horizon_start.add_days(400);
        assert_eq!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::HorizonTooLong)
        );
        let mut cfg = week_config();
        cfg.duration_minutes = 0;
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidDuration(0))
        ));
        let mut cfg = week_config();
        cfg.buffer_after_minutes = 10_000;
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidBuffer(_))
        ));
        let mut cfg = week_config();
        cfg.granularity_minutes = 0;
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidGranularity(0))
        ));
        let mut cfg = week_config();
        cfg.windows = vec![DailyWindow::weekdays(17 * 60, 9 * 60)];
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidWindows(_))
        ));
        let mut cfg = week_config();
        cfg.windows.clear();
        assert!(matches!(
            plan_availability(&[], &cfg),
            Err(AvailabilityError::InvalidWindows(_))
        ));
    }

    #[test]
    fn invalid_events_counted_not_fatal() {
        let events = vec![
            event("bad", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 9, 0)),
            event("zero", dt(2026, 12, 21, 10, 0), dt(2026, 12, 21, 10, 0)),
        ];
        let plan = plan_availability(&events, &week_config()).unwrap();
        assert_eq!(plan.report.invalid_events, 2);
        assert!(!plan.slots.is_empty());
    }

    #[test]
    fn horizon_clips_windows_and_busy() {
        let mut cfg = week_config();
        cfg.horizon_start = dt(2026, 12, 21, 12, 0);
        cfg.horizon_end = dt(2026, 12, 21, 15, 0);
        let events = vec![event("a", dt(2026, 12, 20, 0, 0), dt(2026, 12, 21, 13, 0))];
        let plan = plan_availability(&events, &cfg).unwrap();
        assert_eq!(plan.working_windows.len(), 1);
        assert_eq!(plan.working_windows[0].start, dt(2026, 12, 21, 12, 0));
        assert_eq!(plan.slots[0].start, dt(2026, 12, 21, 13, 0));
        assert!(plan.slots.iter().all(|s| s.end <= dt(2026, 12, 21, 15, 0)));
    }

    #[test]
    fn weekend_only_window() {
        let mut cfg = AvailabilityConfig::new(
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 28, 0, 0),
            TimeZone::utc(),
        );
        cfg.windows = vec![DailyWindow {
            weekdays: [false, false, false, false, false, true, true],
            start_minute: 10 * 60,
            end_minute: 12 * 60,
        }];
        let plan = plan_availability(&[], &cfg).unwrap();
        assert_eq!(plan.report.working_windows, 2);
        assert_eq!(plan.slots[0].start, dt(2026, 12, 26, 10, 0));
    }

    #[test]
    fn max_slots_capped() {
        let mut cfg = week_config();
        cfg.max_slots = usize::MAX;
        cfg.granularity_minutes = 5;
        let plan = plan_availability(&[], &cfg).unwrap();
        assert_eq!(plan.slots.len(), MAX_AVAILABILITY_SLOTS);
    }

    #[test]
    fn merge_time_spans_basics() {
        let spans = vec![
            TimeSpan {
                start: dt(2026, 1, 1, 10, 0),
                end: dt(2026, 1, 1, 11, 0),
            },
            TimeSpan {
                start: dt(2026, 1, 1, 9, 0),
                end: dt(2026, 1, 1, 10, 0),
            },
            TimeSpan {
                start: dt(2026, 1, 1, 12, 0),
                end: dt(2026, 1, 1, 12, 0),
            },
            TimeSpan {
                start: dt(2026, 1, 1, 13, 0),
                end: dt(2026, 1, 1, 14, 0),
            },
        ];
        let merged = merge_time_spans(&spans);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].minutes(), 120);
    }

    #[test]
    fn status_mappings() {
        assert_eq!(
            AvailabilityStatus::from_event_status(EventStatus::Tentative),
            AvailabilityStatus::Tentative
        );
        assert_eq!(
            AvailabilityStatus::from_part_stat(PartStat::Declined),
            AvailabilityStatus::Declined
        );
        assert_eq!(
            AvailabilityStatus::from_part_stat(PartStat::Accepted),
            AvailabilityStatus::Confirmed
        );
    }

    #[test]
    fn working_hours_conversion() {
        let window = DailyWindow::from(WorkingHours::default());
        assert_eq!(window.start_minute, 9 * 60);
        assert_eq!(window.end_minute, 17 * 60);
        assert!(window.weekdays[0] && !window.weekdays[5]);
    }

    #[test]
    fn fully_booked_horizon_has_no_slots() {
        let events = vec![event("a", dt(2026, 12, 21, 0, 0), dt(2026, 12, 26, 0, 0))];
        let plan = plan_availability(&events, &week_config()).unwrap();
        assert!(plan.slots.is_empty());
        assert_eq!(plan.report.free_blocks, 0);
    }

    #[test]
    fn store_adapter_indexes_series_busy_at_scale() {
        use crate::model::{Calendar, Event};
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("work", "Work", "#2563EB"));
        // 2,000 series on one day, alternating busy/transparent,
        // plus a duplicate id whose first series must win.
        for i in 0..2_000u32 {
            let start = dt(2026, 12, 21, 0, 0).add_minutes(i64::from(i % 1_400));
            let mut ev = Event::new(
                format!("ev-{i}"),
                "work",
                format!("Event {i}"),
                start,
                start.add_minutes(30),
            );
            ev.busy = i % 2 == 0;
            store.events.push(ev);
        }
        let mut first = Event::new(
            "dup",
            "work",
            "First",
            dt(2026, 12, 21, 9, 0),
            dt(2026, 12, 21, 10, 0),
        );
        first.busy = false;
        let mut second = Event::new(
            "dup",
            "work",
            "Second",
            dt(2026, 12, 21, 11, 0),
            dt(2026, 12, 21, 12, 0),
        );
        second.busy = true;
        store.events.push(first);
        store.events.push(second);
        let events = availability_events_from_store_assuming_utc(
            &store,
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 22, 0, 0),
        );
        assert_eq!(events.len(), 2_002);
        for ev in &events {
            if let Some(n) = ev.id.strip_prefix("ev-") {
                let n: u32 = n.parse().unwrap();
                assert_eq!(ev.busy, n % 2 == 0, "{}", ev.id);
            }
        }
        // Both duplicate occurrences read the first series.
        assert!(events.iter().filter(|e| e.id == "dup").all(|e| !e.busy));
    }

    #[test]
    fn event_outside_horizon_ignored_by_clipping() {
        let events = vec![event("a", dt(2027, 6, 1, 9, 0), dt(2027, 6, 1, 17, 0))];
        let plan = plan_availability(&events, &week_config()).unwrap();
        assert!(plan.busy_blocks.is_empty());
        assert!(!plan.slots.is_empty());
    }
}
