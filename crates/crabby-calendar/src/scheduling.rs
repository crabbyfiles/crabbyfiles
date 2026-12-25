//! Calendar Leap-9: multi-attendee free/busy + meeting
//! scheduling assistant.
//!
//! What already existed before this module: the local store's
//! merged busy spans ([`crate::model::CalendarStore::free_busy`]),
//! a single-user working-hours free-slot finder
//! ([`crate::tasks::find_free_slots`], wall-clock, one person),
//! and VFREEBUSY *export* of the local store
//! ([`crate::sharing::write_freebusy`]). Imported `VFREEBUSY`
//! components were skipped by the ICS parser.
//!
//! This module is the whole multi-person surface on top of that:
//!
//! * [`AttendeeAvailability`] — one attendee's busy periods (UTC
//!   instants), timezone, working hours, and required/optional
//!   standing, whether they came from a parsed VFREEBUSY document
//!   ([`availability_from_freebusy`]), the local store
//!   ([`availability_from_store_assuming_utc`]), or tentative
//!   holds ([`HoldBook::busy_periods_for`]).
//! * [`find_meeting_slots`] — timezone-aware candidate search:
//!   every candidate start (aligned to a granularity grid) is
//!   scored per attendee in *their* local time. A required
//!   attendee who is busy, outside working hours, or whose zone
//!   cannot be resolved disqualifies the slot (unless the request
//!   explicitly asks for least-bad conflicting slots); optional
//!   attendees, tentative overlaps, edge-of-day starts, and
//!   lateness only lower the score. [`explain_slot`] gives the
//!   same per-attendee verdicts for one arbitrary start, which is
//!   what a UI shows when the user drags a proposed time.
//! * [`parse_freebusy`] / [`write_freebusy_document`] — strict,
//!   bounded RFC 5545 `VFREEBUSY` import/export (all four
//!   `FBTYPE`s, period end *or* duration, `METHOD`
//!   PUBLISH/REQUEST/REPLY, unknown non-`X-` properties and
//!   nested components rejected, `X-` properties preserved).
//! * [`HoldBook`] — tentative holds: place/release/confirm/expire
//!   with overlap refusal per attendee, so a proposed time can be
//!   pencilled in (as `BUSY-TENTATIVE`) while replies come in.
//! * [`SchedulingAssistantModel`] — the UI model (candidate rows,
//!   selection, localized labels/a11y text) following the
//!   view-model pattern in [`crate::views`]; the GUI paints it,
//!   tests assert on it. No GUI dialog is wired yet (honest gap,
//!   recorded in the README).
//!
//! Honest limits: no server is contacted (no CalDAV
//! free-busy-query REPORT, no iTIP send — documents are built and
//! parsed in-band only); working hours are a single daily window
//! per attendee (no lunch breaks or per-day exceptions); an
//! attendee whose named zone is outside the embedded tz table
//! and carries no `VTIMEZONE` definition is reported as
//! zone-unknown, never silently treated as UTC; holds persist
//! in the store file (`meta-holds`) and expire on schedule.

use crate::datetime::{Date, DateTime, TimeZone, TzKind};
use crate::i18n::LocaleNames;
use crate::model::CalendarStore;
use crate::tasks::WorkingHours;

/// Widest scheduling window one search may scan (days).
pub const MAX_SCHEDULING_WINDOW_DAYS: i64 = 62;
/// Most attendees one search may consider.
pub const MAX_ATTENDEES: usize = 64;
/// Most busy periods one attendee may carry into a search.
pub const MAX_BUSY_PERIODS_PER_ATTENDEE: usize = 10_000;
/// Most candidate starts one search may evaluate, so a
/// minute-granularity two-month window stays bounded.
pub const MAX_CANDIDATES_EVALUATED: usize = 20_000;
/// Most slots one search returns.
pub const MAX_SLOTS_RETURNED: usize = 100;
/// Longest meeting the assistant will place (one day).
pub const MAX_DURATION_MINUTES: u32 = 24 * 60;
/// Largest buffer before/after a meeting (half a day).
pub const MAX_BUFFER_MINUTES: u32 = 12 * 60;
/// Cap on one VFREEBUSY document (bytes).
pub const MAX_FREEBUSY_BYTES: usize = 1024 * 1024;
/// Cap on VFREEBUSY components in one document.
pub const MAX_FREEBUSY_COMPONENTS: usize = 64;
/// Cap on FREEBUSY periods in one component.
pub const MAX_FREEBUSY_PERIODS: usize = 10_000;
/// Cap on one unfolded VFREEBUSY line (bytes).
pub const MAX_FREEBUSY_LINE_BYTES: usize = 64 * 1024;
/// Most tentative holds a [`HoldBook`] retains.
pub const MAX_HOLDS: usize = 1_000;
/// Longest a tentative hold may live before it must expire
/// (30 days), so pencilled-in time cannot block forever.
pub const MAX_HOLD_LIFETIME_MINUTES: i64 = 30 * 24 * 60;
/// Longest hold title / attendee address accepted (chars).
pub const MAX_HOLD_TITLE_CHARS: usize = 200;
pub const MAX_ADDRESS_CHARS: usize = 320;

// ----------------------------------------------------------------
// Busy periods
// ----------------------------------------------------------------

/// RFC 5545 `FBTYPE` of a free/busy period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FbType {
    Free,
    #[default]
    Busy,
    BusyUnavailable,
    BusyTentative,
}

impl FbType {
    pub fn ics_name(self) -> &'static str {
        match self {
            FbType::Free => "FREE",
            FbType::Busy => "BUSY",
            FbType::BusyUnavailable => "BUSY-UNAVAILABLE",
            FbType::BusyTentative => "BUSY-TENTATIVE",
        }
    }

    /// Strict parse: only the four RFC 5545 values (any case).
    pub fn from_ics_name(s: &str) -> Option<FbType> {
        Some(match s.to_ascii_uppercase().as_str() {
            "FREE" => FbType::Free,
            "BUSY" => FbType::Busy,
            "BUSY-UNAVAILABLE" => FbType::BusyUnavailable,
            "BUSY-TENTATIVE" => FbType::BusyTentative,
            _ => return None,
        })
    }

    /// True when the period blocks a meeting outright.
    pub fn is_hard_busy(self) -> bool {
        matches!(self, FbType::Busy | FbType::BusyUnavailable)
    }
}

/// One busy (or explicitly free) span. `start`/`end` are UTC
/// instants (naive [`DateTime`] read as UTC, the convention the
/// rest of the crate uses for UTC values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusyPeriod {
    pub start: DateTime,
    pub end: DateTime,
    pub fbtype: FbType,
}

impl BusyPeriod {
    pub fn new(start: DateTime, end: DateTime, fbtype: FbType) -> Option<BusyPeriod> {
        if end <= start {
            return None;
        }
        Some(BusyPeriod { start, end, fbtype })
    }

    pub fn minutes(&self) -> i64 {
        self.start.seconds_until(self.end) / 60
    }

    /// Overlap in whole minutes with `[start, end)`; 0 when the
    /// spans merely touch.
    pub fn overlap_minutes(&self, start: DateTime, end: DateTime) -> i64 {
        let s = self.start.max(start);
        let e = self.end.min(end);
        if e > s {
            s.seconds_until(e) / 60
        } else {
            0
        }
    }
}

/// Sort and merge overlapping/touching periods *of the same
/// `FBTYPE`*; different types stay distinct so a tentative span
/// inside a busy span is not silently upgraded or downgraded.
pub fn merge_busy_periods(periods: &[BusyPeriod]) -> Vec<BusyPeriod> {
    let mut sorted: Vec<BusyPeriod> = periods
        .iter()
        .copied()
        .filter(|p| p.end > p.start)
        .collect();
    sorted.sort_by_key(|p| (p.start, p.end));
    let mut out: Vec<BusyPeriod> = Vec::new();
    for period in sorted {
        match out
            .iter_mut()
            .rev()
            .find(|last| last.fbtype == period.fbtype && period.start <= last.end)
        {
            Some(last) => {
                if period.end > last.end {
                    last.end = period.end;
                }
            }
            None => out.push(period),
        }
    }
    out.sort_by_key(|p| (p.start, p.end));
    out
}

// ----------------------------------------------------------------
// Attendees and requests
// ----------------------------------------------------------------

/// Everything the assistant knows about one attendee. Busy
/// periods are UTC instants; working hours are wall-clock in
/// `zone` (converted per candidate, so DST transitions inside
/// the window are honoured by the embedded tz rules).
#[derive(Clone, Debug, PartialEq)]
pub struct AttendeeAvailability {
    /// Mail address (or any stable identifier); compared
    /// case-insensitively for holds.
    pub address: String,
    pub display_name: String,
    pub zone: TimeZone,
    pub working_hours: WorkingHours,
    /// Required attendees disqualify conflicting slots;
    /// optional attendees only lower the score.
    pub required: bool,
    pub busy: Vec<BusyPeriod>,
}

impl AttendeeAvailability {
    pub fn new(address: impl Into<String>, zone: TimeZone) -> AttendeeAvailability {
        let address = address.into();
        AttendeeAvailability {
            display_name: address.clone(),
            address,
            zone,
            working_hours: WorkingHours::default(),
            required: true,
            busy: Vec::new(),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.address.trim().is_empty() {
            problems.push("attendee address is empty".into());
        }
        if self.address.chars().count() > MAX_ADDRESS_CHARS {
            problems.push(format!(
                "attendee address too long (max {MAX_ADDRESS_CHARS} characters)"
            ));
        }
        if self.busy.len() > MAX_BUSY_PERIODS_PER_ATTENDEE {
            problems.push(format!(
                "too many busy periods for {} (max {MAX_BUSY_PERIODS_PER_ATTENDEE})",
                self.address
            ));
        }
        for period in &self.busy {
            if period.end <= period.start {
                problems.push(format!(
                    "busy period for {} ends before it starts",
                    self.address
                ));
                break;
            }
        }
        for problem in self.working_hours.validate() {
            problems.push(format!("{}: {problem}", self.address));
        }
        problems
    }

    /// True when wall-clock conversion is possible at all.
    pub fn zone_is_known(&self) -> bool {
        self.zone.offset_is_known()
    }
}

/// One scheduling search. All instants UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulingRequest {
    pub window_start: DateTime,
    pub window_end: DateTime,
    pub duration_minutes: u32,
    /// Candidate starts align to this grid (minutes since the
    /// epoch), e.g. 15 for quarter-hour starts.
    pub granularity_minutes: u32,
    /// Clear time required before/after the meeting: busy
    /// overlap is tested against the buffered span, working
    /// hours against the meeting itself.
    pub buffer_before_minutes: u32,
    pub buffer_after_minutes: u32,
    pub max_results: usize,
    /// Keep slots a required attendee cannot make, ranked
    /// least-bad last, instead of dropping them. Off by
    /// default: the assistant should not propose impossible
    /// times unless asked.
    pub include_conflicting: bool,
}

impl SchedulingRequest {
    pub fn new(
        window_start: DateTime,
        window_end: DateTime,
        duration_minutes: u32,
    ) -> SchedulingRequest {
        SchedulingRequest {
            window_start,
            window_end,
            duration_minutes,
            granularity_minutes: 15,
            buffer_before_minutes: 0,
            buffer_after_minutes: 0,
            max_results: 10,
            include_conflicting: false,
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.window_end <= self.window_start {
            problems.push("window end must be after window start".into());
        }
        if self.window_start.seconds_until(self.window_end) > MAX_SCHEDULING_WINDOW_DAYS * 86_400 {
            problems.push(format!(
                "window wider than {MAX_SCHEDULING_WINDOW_DAYS} days; search in slices"
            ));
        }
        if self.duration_minutes == 0 || self.duration_minutes > MAX_DURATION_MINUTES {
            problems.push(format!(
                "duration must be 1..={MAX_DURATION_MINUTES} minutes"
            ));
        }
        if self.granularity_minutes == 0 || self.granularity_minutes > 24 * 60 {
            problems.push("granularity must be 1..=1440 minutes".into());
        }
        if self.buffer_before_minutes > MAX_BUFFER_MINUTES
            || self.buffer_after_minutes > MAX_BUFFER_MINUTES
        {
            problems.push(format!(
                "buffers must be at most {MAX_BUFFER_MINUTES} minutes"
            ));
        }
        if self.max_results == 0 || self.max_results > MAX_SLOTS_RETURNED {
            problems.push(format!("max_results must be 1..={MAX_SLOTS_RETURNED}"));
        }
        problems
    }
}

/// How one attendee stands for one candidate slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttendeeState {
    /// Inside working hours, no busy overlap.
    Free,
    /// Overlaps a `BUSY-TENTATIVE` period (or a tentative hold).
    TentativeConflict,
    /// Overlaps a hard-busy period.
    BusyConflict,
    /// Outside the attendee's working hours / working days.
    OutsideWorkingHours,
    /// The attendee's zone cannot be resolved, so working
    /// hours cannot be verified. Never treated as free.
    ZoneUnknown,
}

impl AttendeeState {
    pub fn label(self) -> &'static str {
        match self {
            AttendeeState::Free => "free",
            AttendeeState::TentativeConflict => "tentative conflict",
            AttendeeState::BusyConflict => "busy",
            AttendeeState::OutsideWorkingHours => "outside working hours",
            AttendeeState::ZoneUnknown => "timezone unknown",
        }
    }

    /// True when a required attendee in this state makes the
    /// slot impossible (tentative overlap is possible, just
    /// discouraged).
    pub fn disqualifies_required(self) -> bool {
        matches!(
            self,
            AttendeeState::BusyConflict
                | AttendeeState::OutsideWorkingHours
                | AttendeeState::ZoneUnknown
        )
    }
}

/// Per-attendee verdict for one candidate, with the slot shown
/// in the attendee's own local time when convertible.
#[derive(Clone, Debug, PartialEq)]
pub struct AttendeeVerdict {
    pub address: String,
    pub required: bool,
    pub state: AttendeeState,
    /// Minutes of hard/tentative overlap (buffered span).
    pub overlap_minutes: i64,
    pub local_start: Option<DateTime>,
    pub local_end: Option<DateTime>,
    /// e.g. `America/New_York (EDT, UTC-04:00)`.
    pub zone_label: String,
}

/// One scored candidate. Higher `score` is better; the
/// components are documented on [`find_meeting_slots`].
#[derive(Clone, Debug, PartialEq)]
pub struct SlotCandidate {
    pub start: DateTime,
    pub end: DateTime,
    pub score: i64,
    pub verdicts: Vec<AttendeeVerdict>,
}

impl SlotCandidate {
    /// True when every required attendee can make it.
    pub fn is_viable(&self) -> bool {
        self.verdicts
            .iter()
            .all(|v| !v.required || !v.state.disqualifies_required())
    }

    pub fn everyone_free(&self) -> bool {
        self.verdicts.iter().all(|v| v.state == AttendeeState::Free)
    }
}

fn working_hours_contain(hours: WorkingHours, local_start: DateTime, local_end: DateTime) -> bool {
    // End exactly at local midnight belongs to the start day
    // when the window runs to 24:00.
    let (end_date, end_minute) = if local_end.time.hour == 0
        && local_end.time.minute == 0
        && local_end.time.second == 0
        && local_end.date == local_start.date.add_days(1)
    {
        (local_start.date, 24 * 60)
    } else {
        (
            local_end.date,
            local_end.time.minutes_since_midnight() + i64::from(local_end.time.second > 0),
        )
    };
    if end_date != local_start.date {
        return false;
    }
    let weekday_idx = local_start.date.weekday().index() as usize;
    if !hours.weekdays[weekday_idx] {
        return false;
    }
    let start_minute = local_start.time.minutes_since_midnight();
    start_minute >= i64::from(hours.start_minute) && end_minute <= i64::from(hours.end_minute)
}

fn verdict_for(
    attendee: &AttendeeAvailability,
    start: DateTime,
    end: DateTime,
    buffered_start: DateTime,
    buffered_end: DateTime,
) -> AttendeeVerdict {
    let local_start = attendee.zone.utc_to_wall(start);
    let local_end = attendee.zone.utc_to_wall(end);
    let mut hard_overlap = 0i64;
    let mut tentative_overlap = 0i64;
    for period in &attendee.busy {
        let overlap = period.overlap_minutes(buffered_start, buffered_end);
        if overlap == 0 {
            continue;
        }
        match period.fbtype {
            FbType::Busy | FbType::BusyUnavailable => hard_overlap += overlap,
            FbType::BusyTentative => tentative_overlap += overlap,
            FbType::Free => {}
        }
    }
    let state = if hard_overlap > 0 {
        AttendeeState::BusyConflict
    } else if local_start.is_none() || local_end.is_none() {
        AttendeeState::ZoneUnknown
    } else if !working_hours_contain(
        attendee.working_hours,
        local_start.expect("checked above"),
        local_end.expect("checked above"),
    ) {
        AttendeeState::OutsideWorkingHours
    } else if tentative_overlap > 0 {
        AttendeeState::TentativeConflict
    } else {
        AttendeeState::Free
    };
    AttendeeVerdict {
        address: attendee.address.clone(),
        required: attendee.required,
        state,
        overlap_minutes: hard_overlap + tentative_overlap,
        local_start,
        local_end,
        zone_label: attendee.zone.label_at_utc(start),
    }
}

/// Score one candidate. Base 1000. Penalties: required
/// disqualifying state -10000 each (only reachable with
/// `include_conflicting`), optional busy/outside-hours/unknown
/// -300 each, tentative overlap -2/minute (required) or
/// -1/minute (optional), optional hard overlap a further
/// -2/minute, edge-of-day local start (before 10:00 or ending
/// after 16:00) -15 per attendee, lateness -1 per hour after
/// the window start (capped). Bonus: +20 per attendee whose
/// busy period ends exactly at the buffered start or starts
/// exactly at the buffered end (packing against existing
/// commitments leaves bigger free blocks elsewhere).
fn score_candidate(
    attendees: &[AttendeeAvailability],
    verdicts: &[AttendeeVerdict],
    start: DateTime,
    buffered_start: DateTime,
    buffered_end: DateTime,
    window_start: DateTime,
) -> i64 {
    let mut score: i64 = 1000;
    for (attendee, verdict) in attendees.iter().zip(verdicts) {
        match verdict.state {
            AttendeeState::Free => {}
            AttendeeState::TentativeConflict => {
                score -= verdict.overlap_minutes * if verdict.required { 2 } else { 1 };
            }
            AttendeeState::BusyConflict
            | AttendeeState::OutsideWorkingHours
            | AttendeeState::ZoneUnknown => {
                if verdict.required {
                    score -= 10_000;
                } else {
                    score -= 300;
                }
                if verdict.state == AttendeeState::BusyConflict {
                    score -= verdict.overlap_minutes * 2;
                }
            }
        }
        if let (Some(local_start), Some(local_end)) = (verdict.local_start, verdict.local_end) {
            let start_minute = local_start.time.minutes_since_midnight();
            let end_minute = if local_end.date == local_start.date {
                local_end.time.minutes_since_midnight()
            } else {
                24 * 60
            };
            if start_minute < 10 * 60 || end_minute > 16 * 60 {
                score -= 15;
            }
        }
        if attendee.busy.iter().any(|p| {
            p.fbtype.is_hard_busy() && (p.end == buffered_start || p.start == buffered_end)
        }) {
            score += 20;
        }
    }
    let late_hours = (window_start.seconds_until(start) / 3600).clamp(0, 24 * 14);
    score - late_hours
}

/// Verdicts + score for one arbitrary proposed start (the
/// "explain this time" path). Does not check the window.
pub fn explain_slot(
    attendees: &[AttendeeAvailability],
    start: DateTime,
    duration_minutes: u32,
    buffer_before_minutes: u32,
    buffer_after_minutes: u32,
) -> SlotCandidate {
    let end = start.add_minutes(i64::from(duration_minutes));
    let buffered_start = start.add_minutes(-i64::from(buffer_before_minutes));
    let buffered_end = end.add_minutes(i64::from(buffer_after_minutes));
    let verdicts: Vec<AttendeeVerdict> = attendees
        .iter()
        .map(|a| verdict_for(a, start, end, buffered_start, buffered_end))
        .collect();
    let score = score_candidate(
        attendees,
        &verdicts,
        start,
        buffered_start,
        buffered_end,
        start,
    );
    SlotCandidate {
        start,
        end,
        score,
        verdicts,
    }
}

/// Find the best meeting slots for `attendees` under `request`,
/// best first (score descending, then earliest). Candidate
/// starts align to the granularity grid; evaluation is bounded
/// ([`MAX_CANDIDATES_EVALUATED`]) — a finer grid over a long
/// window evaluates the earliest candidates and says so by
/// returning fewer, never by running unbounded. Returns the
/// validation problems instead of searching when the request or
/// any attendee is invalid.
pub fn find_meeting_slots(
    attendees: &[AttendeeAvailability],
    request: &SchedulingRequest,
) -> Result<Vec<SlotCandidate>, Vec<String>> {
    let mut problems = request.validate();
    if attendees.is_empty() {
        problems.push("no attendees".into());
    }
    if attendees.len() > MAX_ATTENDEES {
        problems.push(format!("too many attendees (max {MAX_ATTENDEES})"));
    }
    let mut seen: Vec<String> = Vec::new();
    for attendee in attendees {
        problems.extend(attendee.validate());
        let key = attendee.address.trim().to_ascii_lowercase();
        if seen.contains(&key) {
            problems.push(format!("duplicate attendee {}", attendee.address));
        } else {
            seen.push(key);
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }

    let granularity_seconds = i64::from(request.granularity_minutes) * 60;
    let window_start_epoch = request.window_start.epoch_seconds_as_utc();
    let first_epoch = window_start_epoch.div_euclid(granularity_seconds) * granularity_seconds;
    let first_epoch = if first_epoch < window_start_epoch {
        first_epoch + granularity_seconds
    } else {
        first_epoch
    };
    let duration = i64::from(request.duration_minutes);
    let mut candidates: Vec<SlotCandidate> = Vec::new();
    let mut evaluated = 0usize;
    let mut start = DateTime::from_epoch_seconds_utc(first_epoch);
    loop {
        let end = start.add_minutes(duration);
        if end > request.window_end || evaluated >= MAX_CANDIDATES_EVALUATED {
            break;
        }
        evaluated += 1;
        let buffered_start = start.add_minutes(-i64::from(request.buffer_before_minutes));
        let buffered_end = end.add_minutes(i64::from(request.buffer_after_minutes));
        let verdicts: Vec<AttendeeVerdict> = attendees
            .iter()
            .map(|a| verdict_for(a, start, end, buffered_start, buffered_end))
            .collect();
        let viable = verdicts
            .iter()
            .all(|v| !v.required || !v.state.disqualifies_required());
        if viable || request.include_conflicting {
            let score = score_candidate(
                attendees,
                &verdicts,
                start,
                buffered_start,
                buffered_end,
                request.window_start,
            );
            candidates.push(SlotCandidate {
                start,
                end,
                score,
                verdicts,
            });
        }
        start = start.add_minutes(i64::from(request.granularity_minutes));
    }
    candidates.sort_by(|a, b| b.score.cmp(&a.score).then(a.start.cmp(&b.start)));
    candidates.truncate(request.max_results);
    Ok(candidates)
}

// ----------------------------------------------------------------
// VFREEBUSY documents (strict import / export)
// ----------------------------------------------------------------

/// One parsed `VFREEBUSY` component.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FreeBusyDocument {
    /// `PUBLISH` / `REQUEST` / `REPLY` when the calendar named
    /// one (RFC 5546); `None` for a bare publish document.
    pub method: Option<String>,
    pub uid: Option<String>,
    pub dtstamp: Option<DateTime>,
    pub range_start: Option<DateTime>,
    pub range_end: Option<DateTime>,
    pub organizer: Option<String>,
    pub attendees: Vec<String>,
    pub url: Option<String>,
    pub comment: Option<String>,
    pub periods: Vec<BusyPeriod>,
    /// `X-` properties preserved verbatim (unfolded lines).
    pub extra: Vec<String>,
}

impl FreeBusyDocument {
    /// The address whose availability this describes: the first
    /// attendee (a `REPLY` names its owner there), else the
    /// organizer.
    pub fn owner_address(&self) -> Option<&str> {
        self.attendees
            .first()
            .map(String::as_str)
            .or(self.organizer.as_deref())
    }
}

fn unfold_lines(text: &str) -> Result<Vec<String>, String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix([' ', '\t']) {
            match lines.last_mut() {
                Some(last) => {
                    last.push_str(rest);
                    if last.len() > MAX_FREEBUSY_LINE_BYTES {
                        return Err("VFREEBUSY line too long after unfolding".into());
                    }
                }
                None => return Err("VFREEBUSY document starts with a continuation line".into()),
            }
        } else {
            if line.len() > MAX_FREEBUSY_LINE_BYTES {
                return Err("VFREEBUSY line too long".into());
            }
            lines.push(line.to_string());
        }
    }
    Ok(lines)
}

/// (name, params, value) of one content line.
type PropertyParts = (String, Vec<(String, String)>, String);

/// Split `NAME;PARAM=VALUE;...:value` respecting quoted
/// parameter values.
fn split_property(line: &str) -> Result<PropertyParts, String> {
    let mut in_quotes = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon.ok_or_else(|| format!("malformed VFREEBUSY line (no colon): {line}"))?;
    let (head, value) = line.split_at(colon);
    let value = &value[1..];
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in head.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ';' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    parts.push(current);
    let name = parts[0].trim().to_ascii_uppercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!("malformed VFREEBUSY property name in line: {line}"));
    }
    let mut params = Vec::new();
    for part in &parts[1..] {
        let (pname, pvalue) = part
            .split_once('=')
            .ok_or_else(|| format!("malformed VFREEBUSY parameter in line: {line}"))?;
        let pvalue = pvalue.trim().trim_matches('"').to_string();
        params.push((pname.trim().to_ascii_uppercase(), pvalue));
    }
    Ok((name, params, value.to_string()))
}

/// Strict UTC DATE-TIME: `YYYYMMDDTHHMMSSZ` and nothing else.
/// VFREEBUSY periods must be UTC (RFC 5545 §3.6.4), so a
/// floating or TZID form is an error, not a guess.
fn parse_utc_stamp(value: &str) -> Result<DateTime, String> {
    let bytes = value.as_bytes();
    let bad = || format!("expected UTC DATE-TIME YYYYMMDDTHHMMSSZ, got: {value}");
    // Non-ASCII input can still be 16 bytes (e.g. an 'é' in a
    // digit slot); reject it before the fixed-offset slices
    // below, which would split inside the multi-byte char.
    if bytes.len() != 16 || !value.is_ascii() || bytes[8] != b'T' || bytes[15] != b'Z' {
        return Err(bad());
    }
    let num = |from: usize, len: usize| -> Result<u32, String> {
        value[from..from + len].parse::<u32>().map_err(|_| bad())
    };
    let date = Date::new(num(0, 4)? as i32, num(4, 2)?, num(6, 2)?).ok_or_else(bad)?;
    let (hour, minute, second) = (num(9, 2)?, num(11, 2)?, num(13, 2)?);
    if hour > 23 || minute > 59 || second > 60 {
        return Err(bad());
    }
    Ok(DateTime::at(date, hour, minute).add_seconds(i64::from(second.min(59))))
}

/// RFC 5545 DURATION subset used by FREEBUSY periods:
/// `[+-]P<n>W` or `[+-]P[<n>D][T[<n>H][<n>M][<n>S]]`, at least
/// one component, non-negative result required by the caller.
fn parse_duration_minutes(value: &str) -> Result<i64, String> {
    let bad = || format!("malformed DURATION: {value}");
    let (sign, rest) = match value.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, value.strip_prefix('+').unwrap_or(value)),
    };
    let rest = rest.strip_prefix('P').ok_or_else(bad)?;
    if rest.is_empty() {
        return Err(bad());
    }
    let mut total_seconds: i64 = 0;
    let mut components = 0usize;
    let mut in_time = false;
    let mut digits = String::new();
    for c in rest.chars() {
        match c {
            '0'..='9' => digits.push(c),
            'T' if !in_time && digits.is_empty() => in_time = true,
            'W' | 'D' | 'H' | 'M' | 'S' => {
                if digits.is_empty() {
                    return Err(bad());
                }
                let n: i64 = digits.parse().map_err(|_| bad())?;
                digits.clear();
                let factor = match (c, in_time) {
                    ('W', false) => 7 * 86_400,
                    ('D', false) => 86_400,
                    ('H', true) => 3_600,
                    ('M', true) => 60,
                    ('S', true) => 1,
                    _ => return Err(bad()),
                };
                total_seconds = total_seconds
                    .checked_add(n.checked_mul(factor).ok_or_else(bad)?)
                    .ok_or_else(bad)?;
                components += 1;
            }
            _ => return Err(bad()),
        }
    }
    if !digits.is_empty() || components == 0 {
        return Err(bad());
    }
    Ok(sign * total_seconds / 60)
}

fn parse_freebusy_periods(
    params: &[(String, String)],
    value: &str,
) -> Result<Vec<BusyPeriod>, String> {
    let mut fbtype = FbType::Busy;
    for (name, pvalue) in params {
        match name.as_str() {
            "FBTYPE" => {
                fbtype = FbType::from_ics_name(pvalue)
                    .ok_or_else(|| format!("unknown FBTYPE: {pvalue}"))?;
            }
            // VALUE=PERIOD is the only value type FREEBUSY takes.
            "VALUE" if pvalue.eq_ignore_ascii_case("PERIOD") => {}
            other => return Err(format!("unsupported FREEBUSY parameter: {other}")),
        }
    }
    let mut periods = Vec::new();
    for item in value.split(',') {
        let (start_text, end_text) = item
            .split_once('/')
            .ok_or_else(|| format!("malformed FREEBUSY period: {item}"))?;
        let start = parse_utc_stamp(start_text.trim())?;
        let end = if end_text.trim().starts_with(['P', '+', '-']) {
            let minutes = parse_duration_minutes(end_text.trim())?;
            if minutes <= 0 {
                return Err(format!("FREEBUSY period duration must be positive: {item}"));
            }
            start.add_minutes(minutes)
        } else {
            parse_utc_stamp(end_text.trim())?
        };
        periods.push(
            BusyPeriod::new(start, end, fbtype)
                .ok_or_else(|| format!("FREEBUSY period ends before it starts: {item}"))?,
        );
    }
    if periods.is_empty() {
        return Err("FREEBUSY property with no periods".into());
    }
    Ok(periods)
}

fn mailto_address(value: &str) -> Result<String, String> {
    let address = value
        .strip_prefix("mailto:")
        .or_else(|| value.strip_prefix("MAILTO:"))
        .unwrap_or(value)
        .trim();
    if address.is_empty() || !address.contains('@') || address.chars().count() > MAX_ADDRESS_CHARS {
        return Err(format!("malformed calendar address: {value}"));
    }
    Ok(address.to_string())
}

fn unescape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse a VFREEBUSY document strictly. The whole input must be
/// one `VCALENDAR` (`VERSION:2.0` required) containing only
/// `VFREEBUSY` components; anything else — nested components,
/// unknown non-`X-` properties, duplicate singleton properties,
/// non-UTC period times, content after `END:VCALENDAR` — is an
/// error naming the problem, never a silent skip. Bounded by
/// [`MAX_FREEBUSY_BYTES`] / [`MAX_FREEBUSY_COMPONENTS`] /
/// [`MAX_FREEBUSY_PERIODS`].
pub fn parse_freebusy(text: &str) -> Result<Vec<FreeBusyDocument>, String> {
    if text.len() > MAX_FREEBUSY_BYTES {
        return Err(format!(
            "VFREEBUSY document too large (max {MAX_FREEBUSY_BYTES} bytes)"
        ));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines = unfold_lines(text)?;
    let mut docs: Vec<FreeBusyDocument> = Vec::new();
    let mut method: Option<String> = None;
    let mut version_seen = false;
    let mut state = 0u8; // 0 before VCALENDAR, 1 in VCALENDAR, 2 in VFREEBUSY, 3 done
    let mut current: Option<FreeBusyDocument> = None;
    for line in &lines {
        let (name, params, value) = split_property(line)?;
        match (state, name.as_str()) {
            (0, "BEGIN") if value.eq_ignore_ascii_case("VCALENDAR") => state = 1,
            (0, _) => {
                return Err(format!(
                    "VFREEBUSY document must start with BEGIN:VCALENDAR, got: {line}"
                ))
            }
            (1, "BEGIN") if value.eq_ignore_ascii_case("VFREEBUSY") => {
                if docs.len() >= MAX_FREEBUSY_COMPONENTS {
                    return Err(format!(
                        "too many VFREEBUSY components (max {MAX_FREEBUSY_COMPONENTS})"
                    ));
                }
                current = Some(FreeBusyDocument {
                    method: method.clone(),
                    ..FreeBusyDocument::default()
                });
                state = 2;
            }
            (1, "BEGIN") => {
                return Err(format!(
                    "only VFREEBUSY components are accepted here, got BEGIN:{value}"
                ))
            }
            (1, "END") if value.eq_ignore_ascii_case("VCALENDAR") => state = 3,
            (1, "VERSION") => {
                if version_seen {
                    return Err("duplicate VERSION".into());
                }
                if value.trim() != "2.0" {
                    return Err(format!("unsupported VERSION: {value}"));
                }
                version_seen = true;
            }
            (1, "METHOD") => {
                let m = value.trim().to_ascii_uppercase();
                if !matches!(m.as_str(), "PUBLISH" | "REQUEST" | "REPLY") {
                    return Err(format!("unsupported METHOD for VFREEBUSY: {value}"));
                }
                if method.is_some() {
                    return Err("duplicate METHOD".into());
                }
                method = Some(m);
            }
            (1, "PRODID") | (1, "CALSCALE") => {}
            (1, other) if other.starts_with("X-") => {}
            (1, other) => return Err(format!("unexpected calendar property: {other}")),
            (2, "END") if value.eq_ignore_ascii_case("VFREEBUSY") => {
                let doc = current.take().expect("in VFREEBUSY");
                if doc.dtstamp.is_none() {
                    return Err("VFREEBUSY component without DTSTAMP".into());
                }
                if let (Some(start), Some(end)) = (doc.range_start, doc.range_end) {
                    if end <= start {
                        return Err("VFREEBUSY DTEND is not after DTSTART".into());
                    }
                }
                docs.push(doc);
                state = 1;
            }
            (2, "BEGIN") => {
                return Err(format!("nested component inside VFREEBUSY: BEGIN:{value}"))
            }
            (2, _) => {
                let doc = current.as_mut().expect("in VFREEBUSY");
                match name.as_str() {
                    "DTSTAMP" | "DTSTART" | "DTEND" => {
                        if !params.is_empty() {
                            return Err(format!("{name} must be a plain UTC DATE-TIME"));
                        }
                        let slot = match name.as_str() {
                            "DTSTAMP" => &mut doc.dtstamp,
                            "DTSTART" => &mut doc.range_start,
                            _ => &mut doc.range_end,
                        };
                        if slot.is_some() {
                            return Err(format!("duplicate {name} in VFREEBUSY"));
                        }
                        *slot = Some(parse_utc_stamp(value.trim())?);
                    }
                    "UID" => {
                        if doc.uid.is_some() {
                            return Err("duplicate UID in VFREEBUSY".into());
                        }
                        doc.uid = Some(unescape_text(value.trim()));
                    }
                    "ORGANIZER" => {
                        if doc.organizer.is_some() {
                            return Err("duplicate ORGANIZER in VFREEBUSY".into());
                        }
                        doc.organizer = Some(mailto_address(&value)?);
                    }
                    "ATTENDEE" => {
                        if doc.attendees.len() >= MAX_ATTENDEES {
                            return Err(format!("too many ATTENDEE lines (max {MAX_ATTENDEES})"));
                        }
                        doc.attendees.push(mailto_address(&value)?);
                    }
                    "URL" => doc.url = Some(value.trim().to_string()),
                    "COMMENT" => doc.comment = Some(unescape_text(&value)),
                    "CONTACT" | "REQUEST-STATUS" => {
                        doc.extra.push(line.clone());
                    }
                    "FREEBUSY" => {
                        let periods = parse_freebusy_periods(&params, &value)?;
                        if doc.periods.len() + periods.len() > MAX_FREEBUSY_PERIODS {
                            return Err(format!(
                                "too many FREEBUSY periods (max {MAX_FREEBUSY_PERIODS})"
                            ));
                        }
                        doc.periods.extend(periods);
                    }
                    other if other.starts_with("X-") => doc.extra.push(line.clone()),
                    other => return Err(format!("unexpected VFREEBUSY property: {other}")),
                }
            }
            (3, _) => return Err(format!("content after END:VCALENDAR: {line}")),
            _ => return Err(format!("malformed VFREEBUSY document at line: {line}")),
        }
    }
    match state {
        3 if version_seen => Ok(docs),
        3 => Err("VFREEBUSY document without VERSION:2.0".into()),
        0 => Err("empty VFREEBUSY document".into()),
        _ => Err("unterminated VFREEBUSY document".into()),
    }
}

fn utc_stamp(dt: DateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

fn fold_line(line: &str, out: &mut String) {
    // RFC 5545 folding at 75 octets, UTF-8 boundary safe (same
    // rule as the sharing/ICS writers).
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

fn escape_text(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn sanitize_address(address: &str) -> String {
    address
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | ';' | ',' | '"' | '<' | '>'))
        .collect()
}

/// Write one VFREEBUSY component as a complete document.
/// Periods are merged per `FBTYPE` and emitted one `FREEBUSY`
/// line per type present; addresses are sanitised so a stored
/// field cannot inject ICS lines. `dtstamp_utc` is supplied so
/// output is deterministic. Building the document sends
/// nothing — there is no transport here.
pub fn write_freebusy_document(doc: &FreeBusyDocument, dtstamp_utc: DateTime) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    if let Some(method) = &doc.method {
        let method = method.to_ascii_uppercase();
        if matches!(method.as_str(), "PUBLISH" | "REQUEST" | "REPLY") {
            push(format!("METHOD:{method}"));
        }
    }
    push("BEGIN:VFREEBUSY".into());
    if let Some(uid) = &doc.uid {
        push(format!("UID:{}", escape_text(uid)));
    }
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    if let Some(start) = doc.range_start {
        push(format!("DTSTART:{}", utc_stamp(start)));
    }
    if let Some(end) = doc.range_end {
        push(format!("DTEND:{}", utc_stamp(end)));
    }
    if let Some(organizer) = &doc.organizer {
        push(format!("ORGANIZER:mailto:{}", sanitize_address(organizer)));
    }
    for attendee in &doc.attendees {
        push(format!("ATTENDEE:mailto:{}", sanitize_address(attendee)));
    }
    if let Some(url) = &doc.url {
        let url: String = url.chars().filter(|c| !c.is_control()).collect();
        push(format!("URL:{url}"));
    }
    if let Some(comment) = &doc.comment {
        push(format!("COMMENT:{}", escape_text(comment)));
    }
    let merged = merge_busy_periods(&doc.periods);
    for fbtype in [
        FbType::Busy,
        FbType::BusyUnavailable,
        FbType::BusyTentative,
        FbType::Free,
    ] {
        let periods: Vec<String> = merged
            .iter()
            .filter(|p| p.fbtype == fbtype)
            .map(|p| format!("{}/{}", utc_stamp(p.start), utc_stamp(p.end)))
            .collect();
        if !periods.is_empty() {
            push(format!(
                "FREEBUSY;FBTYPE={}:{}",
                fbtype.ics_name(),
                periods.join(",")
            ));
        }
    }
    for extra in &doc.extra {
        // Only X- lines round-trip; anything else a caller put
        // here is dropped rather than emitted unchecked.
        if extra.to_ascii_uppercase().starts_with("X-") && !extra.contains(['\r', '\n']) {
            push(extra.clone());
        }
    }
    push("END:VFREEBUSY".into());
    push("END:VCALENDAR".into());
    out
}

/// Availability for the owner of a parsed VFREEBUSY document,
/// in the zone / working hours the caller knows for them (the
/// document itself carries neither).
pub fn availability_from_freebusy(
    doc: &FreeBusyDocument,
    zone: TimeZone,
    working_hours: WorkingHours,
    required: bool,
) -> Result<AttendeeAvailability, String> {
    let address = doc
        .owner_address()
        .ok_or("VFREEBUSY document names no attendee or organizer")?
        .to_string();
    Ok(AttendeeAvailability {
        display_name: address.clone(),
        address,
        zone,
        working_hours,
        required,
        busy: merge_busy_periods(&doc.periods),
    })
}

/// Availability from the local store's merged busy spans.
/// The store's spans are wall-clock times; they are taken as
/// UTC instants verbatim, so this is only correct when the
/// caller's window is expressed in the same frame (the honest
/// name says so). Prefer VFREEBUSY import for other people.
pub fn availability_from_store_assuming_utc(
    store: &CalendarStore,
    address: impl Into<String>,
    zone: TimeZone,
    working_hours: WorkingHours,
    required: bool,
    range_start: DateTime,
    range_end: DateTime,
) -> AttendeeAvailability {
    let address = address.into();
    AttendeeAvailability {
        display_name: address.clone(),
        address,
        zone,
        working_hours,
        required,
        busy: store
            .free_busy(range_start, range_end)
            .into_iter()
            .filter_map(|(start, end)| BusyPeriod::new(start, end, FbType::Busy))
            .collect(),
    }
}

// ----------------------------------------------------------------
// Tentative holds
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HoldStatus {
    Active,
    Confirmed,
    Released,
    Expired,
}

impl HoldStatus {
    pub fn label(self) -> &'static str {
        match self {
            HoldStatus::Active => "active",
            HoldStatus::Confirmed => "confirmed",
            HoldStatus::Released => "released",
            HoldStatus::Expired => "expired",
        }
    }
}

/// A pencilled-in meeting time. While active it reads as
/// `BUSY-TENTATIVE` for its attendees; confirming or releasing
/// it is an explicit act, and it expires on its own so a
/// forgotten hold cannot block a calendar forever.
#[derive(Clone, Debug, PartialEq)]
pub struct TentativeHold {
    pub id: String,
    pub title: String,
    pub organizer: String,
    pub attendees: Vec<String>,
    pub start: DateTime,
    pub end: DateTime,
    pub created: DateTime,
    pub expires: DateTime,
    pub status: HoldStatus,
}

impl TentativeHold {
    pub fn involves(&self, address: &str) -> bool {
        let needle = address.trim();
        self.organizer.eq_ignore_ascii_case(needle)
            || self
                .attendees
                .iter()
                .any(|a| a.eq_ignore_ascii_case(needle))
    }

    pub fn overlaps(&self, start: DateTime, end: DateTime) -> bool {
        self.start < end && start < self.end
    }
}

/// Hold collection, persisted in the store file via
/// `StoreMeta::holds` (swoop) so pencilled-in times survive
/// restarts; expiry still applies on read paths.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HoldBook {
    holds: Vec<TentativeHold>,
    next_id: u64,
}

impl HoldBook {
    pub fn new() -> HoldBook {
        HoldBook::default()
    }

    pub fn holds(&self) -> &[TentativeHold] {
        &self.holds
    }

    pub fn get(&self, id: &str) -> Option<&TentativeHold> {
        self.holds.iter().find(|h| h.id == id)
    }

    /// Place a hold. Refuses (naming the clash) when an active
    /// or confirmed hold already covers any of the same people
    /// at an overlapping time, so two organisers cannot pencil
    /// the same person into two meetings.
    #[allow(clippy::too_many_arguments)]
    pub fn place(
        &mut self,
        title: &str,
        organizer: &str,
        attendees: Vec<String>,
        start: DateTime,
        end: DateTime,
        created: DateTime,
        expires: DateTime,
    ) -> Result<TentativeHold, String> {
        if title.trim().is_empty() || title.chars().count() > MAX_HOLD_TITLE_CHARS {
            return Err(format!(
                "hold title must be 1..={MAX_HOLD_TITLE_CHARS} characters"
            ));
        }
        if organizer.trim().is_empty() || organizer.chars().count() > MAX_ADDRESS_CHARS {
            return Err("hold organizer address is empty or too long".into());
        }
        if attendees.len() > MAX_ATTENDEES {
            return Err(format!("too many hold attendees (max {MAX_ATTENDEES})"));
        }
        if end <= start {
            return Err("hold end must be after its start".into());
        }
        if expires <= created {
            return Err("hold expiry must be after its creation".into());
        }
        if created.seconds_until(expires) > MAX_HOLD_LIFETIME_MINUTES * 60 {
            return Err(format!(
                "hold lifetime over {MAX_HOLD_LIFETIME_MINUTES} minutes; holds must expire"
            ));
        }
        if self.holds.len() >= MAX_HOLDS {
            return Err(format!(
                "hold book full (max {MAX_HOLDS}); prune finished holds"
            ));
        }
        let people: Vec<&str> = std::iter::once(organizer)
            .chain(attendees.iter().map(String::as_str))
            .collect();
        for existing in &self.holds {
            if !matches!(existing.status, HoldStatus::Active | HoldStatus::Confirmed) {
                continue;
            }
            if !existing.overlaps(start, end) {
                continue;
            }
            if let Some(person) = people.iter().find(|p| existing.involves(p)) {
                return Err(format!(
                    "hold {} ({}) already covers {person} at that time",
                    existing.id, existing.title
                ));
            }
        }
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or("hold id space exhausted")?;
        let hold = TentativeHold {
            id: format!("hold-{}", self.next_id),
            title: title.trim().to_string(),
            organizer: organizer.trim().to_string(),
            attendees,
            start,
            end,
            created,
            expires,
            status: HoldStatus::Active,
        };
        self.holds.push(hold.clone());
        Ok(hold)
    }

    fn transition(&mut self, id: &str, to: HoldStatus) -> Result<TentativeHold, String> {
        let hold = self
            .holds
            .iter_mut()
            .find(|h| h.id == id)
            .ok_or_else(|| format!("no such hold: {id}"))?;
        match (hold.status, to) {
            (HoldStatus::Active, HoldStatus::Confirmed)
            | (HoldStatus::Active, HoldStatus::Released)
            | (HoldStatus::Confirmed, HoldStatus::Released) => {
                hold.status = to;
                Ok(hold.clone())
            }
            (from, _) => Err(format!(
                "hold {id} is {}; it cannot become {}",
                from.label(),
                to.label()
            )),
        }
    }

    pub fn confirm(&mut self, id: &str) -> Result<TentativeHold, String> {
        self.transition(id, HoldStatus::Confirmed)
    }

    pub fn release(&mut self, id: &str) -> Result<TentativeHold, String> {
        self.transition(id, HoldStatus::Released)
    }

    /// Expire active holds whose expiry has passed; returns
    /// their ids. Confirmed holds do not expire.
    pub fn expire_due(&mut self, now: DateTime) -> Vec<String> {
        let mut expired = Vec::new();
        for hold in &mut self.holds {
            if hold.status == HoldStatus::Active && hold.expires <= now {
                hold.status = HoldStatus::Expired;
                expired.push(hold.id.clone());
            }
        }
        expired
    }

    /// Drop released/expired holds; returns how many went.
    pub fn prune_finished(&mut self) -> usize {
        let before = self.holds.len();
        self.holds
            .retain(|h| matches!(h.status, HoldStatus::Active | HoldStatus::Confirmed));
        before - self.holds.len()
    }

    /// Active/confirmed holds overlapping `[start, end)`.
    pub fn active_between(&self, start: DateTime, end: DateTime) -> Vec<&TentativeHold> {
        self.holds
            .iter()
            .filter(|h| {
                matches!(h.status, HoldStatus::Active | HoldStatus::Confirmed)
                    && h.overlaps(start, end)
            })
            .collect()
    }

    /// Busy periods one person's holds contribute to a search:
    /// active holds are tentative, confirmed holds are hard
    /// busy.
    pub fn busy_periods_for(&self, address: &str) -> Vec<BusyPeriod> {
        self.holds
            .iter()
            .filter(|h| h.involves(address))
            .filter_map(|h| {
                let fbtype = match h.status {
                    HoldStatus::Active => FbType::BusyTentative,
                    HoldStatus::Confirmed => FbType::Busy,
                    HoldStatus::Released | HoldStatus::Expired => return None,
                };
                BusyPeriod::new(h.start, h.end, fbtype)
            })
            .collect()
    }

    /// Active (not confirmed/released/expired) hold count.
    pub fn active_count(&self) -> usize {
        self.holds
            .iter()
            .filter(|h| h.status == HoldStatus::Active)
            .count()
    }
    pub fn confirmed_count(&self) -> usize {
        self.holds
            .iter()
            .filter(|h| h.status == HoldStatus::Confirmed)
            .count()
    }

    /// Versioned line format for the store file. Fields are
    /// percent-encoded so titles/addresses cannot inject
    /// records; no credentials exist here to leak.
    pub fn serialize(&self) -> String {
        fn enc(s: &str) -> String {
            let mut out = String::new();
            for b in s.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'@') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        }
        let mut out = format!("crabby-holds v1\nnext-id\t{}\n", self.next_id);
        for h in &self.holds {
            out.push_str(&format!(
                "hold\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                enc(&h.id),
                enc(&h.title),
                enc(&h.organizer),
                enc(&h.attendees.join("\u{1f}")),
                h.start.epoch_seconds_as_utc(),
                h.end.epoch_seconds_as_utc(),
                h.created.epoch_seconds_as_utc(),
                h.expires.epoch_seconds_as_utc(),
                h.status.label()
            ));
        }
        out
    }

    /// Strict bounded inverse of [`HoldBook::serialize`]:
    /// duplicate ids, out-of-range fields, inverted spans and
    /// a `next-id` that would reissue an existing id are all
    /// refused rather than repaired silently.
    pub fn parse(text: &str) -> Result<HoldBook, String> {
        fn dec(s: &str) -> Result<String, String> {
            let bytes = s.as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    if i + 2 >= bytes.len() {
                        return Err("bad percent escape in holds".into());
                    }
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                        .map_err(|_| "bad percent escape in holds")?;
                    out.push(
                        u8::from_str_radix(hex, 16).map_err(|_| "bad percent escape in holds")?,
                    );
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).map_err(|_| "holds record is not UTF-8".into())
        }
        if text.len() > 4 * 1024 * 1024 {
            return Err("holds record too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-holds v1") {
            return Err("missing crabby-holds v1 header".into());
        }
        let mut book = HoldBook::new();
        let mut seen_next = false;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["next-id", n] if !seen_next => {
                    seen_next = true;
                    book.next_id = n.parse().map_err(|_| "bad holds next-id")?;
                }
                ["hold", id, title, organizer, attendees, start, end, created, expires, status] => {
                    if book.holds.len() >= MAX_HOLDS {
                        return Err(format!("too many holds (max {MAX_HOLDS})"));
                    }
                    let id = dec(id)?;
                    if id.is_empty() || book.holds.iter().any(|h| h.id == id) {
                        return Err(format!("duplicate or empty hold id {id:?}"));
                    }
                    let title = dec(title)?;
                    let organizer = dec(organizer)?;
                    let attendees_raw = dec(attendees)?;
                    let attendees: Vec<String> = if attendees_raw.is_empty() {
                        Vec::new()
                    } else {
                        attendees_raw.split('\u{1f}').map(str::to_string).collect()
                    };
                    if title.trim().is_empty()
                        || title.chars().count() > MAX_HOLD_TITLE_CHARS
                        || organizer.trim().is_empty()
                        || organizer.chars().count() > MAX_ADDRESS_CHARS
                        || attendees.len() > MAX_ATTENDEES
                        || attendees
                            .iter()
                            .any(|a| a.chars().count() > MAX_ADDRESS_CHARS)
                    {
                        return Err(format!("hold {id} fields out of range"));
                    }
                    let num = |v: &str| {
                        v.parse::<i64>()
                            .map(DateTime::from_epoch_seconds_utc)
                            .map_err(|_| format!("hold {id} has a bad timestamp"))
                    };
                    let (start, end, created, expires) =
                        (num(start)?, num(end)?, num(created)?, num(expires)?);
                    if end <= start
                        || expires <= created
                        || created.seconds_until(expires) > MAX_HOLD_LIFETIME_MINUTES * 60
                    {
                        return Err(format!("hold {id} spans are inverted or over-long"));
                    }
                    let status = match *status {
                        "active" => HoldStatus::Active,
                        "confirmed" => HoldStatus::Confirmed,
                        "released" => HoldStatus::Released,
                        "expired" => HoldStatus::Expired,
                        other => return Err(format!("hold {id} bad status {other:?}")),
                    };
                    book.holds.push(TentativeHold {
                        id,
                        title,
                        organizer,
                        attendees,
                        start,
                        end,
                        created,
                        expires,
                        status,
                    });
                }
                _ => return Err("unknown holds record".into()),
            }
        }
        if !seen_next {
            return Err("holds record missing next-id".into());
        }
        // next-id must not reissue an existing hold-N id.
        for h in &book.holds {
            if let Some(n) =
                h.id.strip_prefix("hold-")
                    .and_then(|v| v.parse::<u64>().ok())
            {
                if n > book.next_id {
                    return Err(format!("holds next-id would reissue {}", h.id));
                }
            }
        }
        Ok(book)
    }

    /// VFREEBUSY document advertising one person's holds
    /// (active as `BUSY-TENTATIVE`, confirmed as `BUSY`).
    pub fn freebusy_document_for(
        &self,
        address: &str,
        range_start: DateTime,
        range_end: DateTime,
        dtstamp_utc: DateTime,
    ) -> String {
        let doc = FreeBusyDocument {
            method: Some("PUBLISH".into()),
            range_start: Some(range_start),
            range_end: Some(range_end),
            organizer: Some(address.to_string()),
            periods: self.busy_periods_for(address),
            ..FreeBusyDocument::default()
        };
        write_freebusy_document(&doc, dtstamp_utc)
    }
}

// ----------------------------------------------------------------
// UI model
// ----------------------------------------------------------------

/// One candidate row for the assistant surface.
#[derive(Clone, Debug, PartialEq)]
pub struct SchedulingRow {
    /// `Mon 21 Dec 2026 14:00-15:00 UTC` (organizer frame).
    pub label: String,
    /// Per-attendee local times + states, one line.
    pub detail: String,
    pub score_label: String,
    pub a11y_label: String,
    pub is_best: bool,
    pub everyone_free: bool,
    pub viable: bool,
}

/// UI model for the scheduling assistant: request + attendees
/// in, scored candidate rows + selection out. Painted by the
/// Calendar GUI dialog (Find a time in the event form, Chunk
/// 3): organizer busy time from local calendars + holds,
/// attendees constrain working hours only until free/busy
/// import is wired into the dialog.
#[derive(Clone, Debug)]
pub struct SchedulingAssistantModel {
    pub attendees: Vec<AttendeeAvailability>,
    pub request: SchedulingRequest,
    pub candidates: Vec<SlotCandidate>,
    pub selected: Option<usize>,
    /// Last validation/search problem, shown verbatim.
    pub problem: Option<String>,
}

impl SchedulingAssistantModel {
    pub fn new(
        attendees: Vec<AttendeeAvailability>,
        request: SchedulingRequest,
    ) -> SchedulingAssistantModel {
        SchedulingAssistantModel {
            attendees,
            request,
            candidates: Vec::new(),
            selected: None,
            problem: None,
        }
    }

    /// Re-run the search; selects the best slot when any.
    pub fn refresh(&mut self) {
        match find_meeting_slots(&self.attendees, &self.request) {
            Ok(candidates) => {
                self.selected = if candidates.is_empty() { None } else { Some(0) };
                self.candidates = candidates;
                self.problem = None;
            }
            Err(problems) => {
                self.candidates = Vec::new();
                self.selected = None;
                self.problem = Some(problems.join("; "));
            }
        }
    }

    pub fn select_next(&mut self) {
        if let Some(selected) = self.selected {
            if selected + 1 < self.candidates.len() {
                self.selected = Some(selected + 1);
            }
        }
    }

    pub fn select_previous(&mut self) {
        if let Some(selected) = self.selected {
            self.selected = Some(selected.saturating_sub(1));
        }
    }

    pub fn selected_candidate(&self) -> Option<&SlotCandidate> {
        self.selected.and_then(|i| self.candidates.get(i))
    }

    /// Localized rows for the candidate list. An empty result
    /// yields one non-selectable row saying so (or the stored
    /// problem), never a blank surface.
    pub fn rows(&self, locale: LocaleNames) -> Vec<SchedulingRow> {
        if self.candidates.is_empty() {
            let label = self
                .problem
                .clone()
                .unwrap_or_else(|| locale.no_slots_found.to_string());
            return vec![SchedulingRow {
                a11y_label: label.clone(),
                label,
                detail: String::new(),
                score_label: String::new(),
                is_best: false,
                everyone_free: false,
                viable: false,
            }];
        }
        self.candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                let label = format!(
                    "{} {}-{} UTC",
                    candidate.start.date.pretty(),
                    candidate.start.time.hhmm(),
                    candidate.end.time.hhmm()
                );
                let detail = candidate
                    .verdicts
                    .iter()
                    .map(|v| {
                        let state = match v.state {
                            AttendeeState::Free => locale.free_word.to_string(),
                            AttendeeState::BusyConflict => locale.busy_word.to_string(),
                            AttendeeState::TentativeConflict => locale.tentative.to_string(),
                            AttendeeState::OutsideWorkingHours => {
                                locale.outside_working_hours.to_string()
                            }
                            AttendeeState::ZoneUnknown => locale.unknown_timezone.to_string(),
                        };
                        let local = match v.local_start {
                            Some(local) => format!("{} {}", local.date.pretty(), local.time.hhmm()),
                            None => "?".to_string(),
                        };
                        let standing = if v.required {
                            locale.required_attendee
                        } else {
                            locale.optional_attendee
                        };
                        format!("{} ({standing}) {local} - {state}", v.address)
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                let score_label =
                    locale.fill(locale.slot_score_template, &[&candidate.score.to_string()]);
                let mut a11y_label = format!("{label}. {score_label}. {detail}");
                if index == 0 {
                    a11y_label = format!("{}: {a11y_label}", locale.best_slot);
                }
                if candidate.everyone_free() {
                    a11y_label = format!("{a11y_label}. {}", locale.all_attendees_free);
                }
                SchedulingRow {
                    label,
                    detail,
                    score_label,
                    a11y_label,
                    is_best: index == 0,
                    everyone_free: candidate.everyone_free(),
                    viable: candidate.is_viable(),
                }
            })
            .collect()
    }
}

/// True when a zone can take part in working-hours checks.
/// (Floating and unresolved named zones cannot.)
pub fn zone_supports_scheduling(zone: &TimeZone) -> bool {
    zone.offset_is_known() && zone.kind != TzKind::Floating
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Weekday;

    fn dt(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime {
        DateTime::at(Date::new(year, month, day).unwrap(), hour, minute)
    }

    fn attendee(address: &str, zone: &str) -> AttendeeAvailability {
        AttendeeAvailability::new(address, TimeZone::named(zone))
    }

    fn busy(a: &mut AttendeeAvailability, start: DateTime, end: DateTime) {
        a.busy
            .push(BusyPeriod::new(start, end, FbType::Busy).unwrap());
    }

    // 2026-12-21 is a Monday.
    fn monday_request() -> SchedulingRequest {
        SchedulingRequest::new(dt(2026, 12, 21, 0, 0), dt(2026, 12, 22, 0, 0), 60)
    }

    #[test]
    fn fbtype_names_round_trip_and_reject_unknown() {
        for fbtype in [
            FbType::Free,
            FbType::Busy,
            FbType::BusyUnavailable,
            FbType::BusyTentative,
        ] {
            assert_eq!(FbType::from_ics_name(fbtype.ics_name()), Some(fbtype));
        }
        assert_eq!(
            FbType::from_ics_name("busy-tentative"),
            Some(FbType::BusyTentative)
        );
        assert_eq!(FbType::from_ics_name("MAYBE"), None);
    }

    #[test]
    fn merge_keeps_types_distinct() {
        let periods = vec![
            BusyPeriod::new(
                dt(2026, 12, 21, 9, 0),
                dt(2026, 12, 21, 10, 0),
                FbType::Busy,
            )
            .unwrap(),
            BusyPeriod::new(
                dt(2026, 12, 21, 10, 0),
                dt(2026, 12, 21, 11, 0),
                FbType::Busy,
            )
            .unwrap(),
            BusyPeriod::new(
                dt(2026, 12, 21, 9, 30),
                dt(2026, 12, 21, 10, 30),
                FbType::BusyTentative,
            )
            .unwrap(),
            BusyPeriod::new(
                dt(2026, 12, 21, 12, 0),
                dt(2026, 12, 21, 12, 0),
                FbType::Busy,
            )
            .unwrap_or(BusyPeriod {
                start: dt(2026, 12, 21, 12, 0),
                end: dt(2026, 12, 21, 12, 0),
                fbtype: FbType::Busy,
            }),
        ];
        let merged = merge_busy_periods(&periods);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].end, dt(2026, 12, 21, 11, 0));
        assert_eq!(merged[1].fbtype, FbType::BusyTentative);
    }

    #[test]
    fn timezone_aware_slots_respect_each_local_workday() {
        // New York (EST, UTC-5) 9-17 = 14-22 UTC; London (GMT)
        // 9-17 = 9-17 UTC. Overlap: 14-17 UTC.
        let ny = attendee("ny@example.com", "America/New_York");
        let london = attendee("london@example.com", "Europe/London");
        let slots = find_meeting_slots(&[ny, london], &monday_request()).unwrap();
        assert!(!slots.is_empty());
        for slot in &slots {
            assert!(slot.start >= dt(2026, 12, 21, 14, 0), "{}", slot.start);
            assert!(slot.end <= dt(2026, 12, 21, 17, 0), "{}", slot.end);
            assert!(slot.everyone_free());
        }
        // Verdicts carry each attendee's local time.
        let first = &slots[0];
        let ny_verdict = &first.verdicts[0];
        assert_eq!(
            ny_verdict.local_start.unwrap().time.hhmm(),
            format!("{:02}:00", first.start.time.hour - 5)
        );
    }

    #[test]
    fn required_busy_disqualifies_optional_only_penalises() {
        let mut required = attendee("req@example.com", "UTC");
        busy(
            &mut required,
            dt(2026, 12, 21, 9, 0),
            dt(2026, 12, 21, 12, 0),
        );
        let mut optional = attendee("opt@example.com", "UTC");
        optional.required = false;
        busy(
            &mut optional,
            dt(2026, 12, 21, 9, 0),
            dt(2026, 12, 21, 17, 0),
        );
        let slots = find_meeting_slots(&[required, optional], &monday_request()).unwrap();
        assert!(!slots.is_empty());
        for slot in &slots {
            assert!(slot.start >= dt(2026, 12, 21, 12, 0));
            assert!(slot.is_viable());
            assert_eq!(slot.verdicts[1].state, AttendeeState::BusyConflict);
        }
    }

    #[test]
    fn include_conflicting_returns_least_bad_last() {
        let mut a = attendee("a@example.com", "UTC");
        busy(&mut a, dt(2026, 12, 21, 0, 0), dt(2026, 12, 22, 0, 0));
        let mut request = monday_request();
        assert!(find_meeting_slots(std::slice::from_ref(&a), &request)
            .unwrap()
            .is_empty());
        request.include_conflicting = true;
        let slots = find_meeting_slots(&[a], &request).unwrap();
        assert!(!slots.is_empty());
        assert!(slots.iter().all(|s| !s.is_viable()));
    }

    #[test]
    fn tentative_overlap_discourages_but_allows() {
        let mut a = attendee("a@example.com", "UTC");
        a.busy.push(
            BusyPeriod::new(
                dt(2026, 12, 21, 10, 0),
                dt(2026, 12, 21, 11, 0),
                FbType::BusyTentative,
            )
            .unwrap(),
        );
        let explained = explain_slot(&[a.clone()], dt(2026, 12, 21, 10, 0), 60, 0, 0);
        assert_eq!(
            explained.verdicts[0].state,
            AttendeeState::TentativeConflict
        );
        assert_eq!(explained.verdicts[0].overlap_minutes, 60);
        assert!(explained.is_viable());
        let slots = find_meeting_slots(&[a], &monday_request()).unwrap();
        assert_ne!(slots[0].start, dt(2026, 12, 21, 10, 0));
    }

    #[test]
    fn unknown_zone_required_attendee_is_never_assumed_free() {
        let a = attendee("a@example.com", "Mars/Olympus_Mons");
        assert!(!a.zone_is_known());
        assert!(
            find_meeting_slots(std::slice::from_ref(&a), &monday_request())
                .unwrap()
                .is_empty()
        );
        let explained = explain_slot(&[a], dt(2026, 12, 21, 14, 0), 60, 0, 0);
        assert_eq!(explained.verdicts[0].state, AttendeeState::ZoneUnknown);
        assert!(explained.verdicts[0].local_start.is_none());
    }

    #[test]
    fn buffers_and_granularity_and_weekends() {
        let mut a = attendee("a@example.com", "UTC");
        busy(&mut a, dt(2026, 12, 21, 11, 0), dt(2026, 12, 21, 12, 0));
        let mut request = monday_request();
        request.buffer_after_minutes = 30;
        request.granularity_minutes = 30;
        let slots = find_meeting_slots(&[a.clone()], &request).unwrap();
        // 10:00-11:00 ends flush against the busy span but the
        // 30-minute buffer overlaps it, so it is excluded.
        assert!(slots.iter().all(|s| s.start != dt(2026, 12, 21, 10, 0)));
        assert!(slots.iter().all(|s| s.start.time.minute % 30 == 0));
        // Saturday window: no working day, no slots.
        let saturday = SchedulingRequest::new(dt(2026, 12, 26, 0, 0), dt(2026, 12, 27, 0, 0), 60);
        assert_eq!(dt(2026, 12, 26, 0, 0).date.weekday(), Weekday::Sat);
        assert!(find_meeting_slots(&[a], &saturday).unwrap().is_empty());
    }

    #[test]
    fn adjacency_bonus_packs_against_existing_meetings() {
        let mut a = attendee("a@example.com", "UTC");
        busy(&mut a, dt(2026, 12, 21, 12, 0), dt(2026, 12, 21, 13, 0));
        let adjacent = explain_slot(std::slice::from_ref(&a), dt(2026, 12, 21, 11, 0), 60, 0, 0);
        let floating = explain_slot(&[a], dt(2026, 12, 21, 14, 0), 60, 0, 0);
        assert!(adjacent.score > floating.score);
    }

    #[test]
    fn validation_reports_every_problem() {
        let mut request = monday_request();
        request.duration_minutes = 0;
        request.max_results = 0;
        let problems = find_meeting_slots(&[], &request).unwrap_err();
        assert!(problems.len() >= 3, "{problems:?}");
        let dup = vec![
            attendee("a@example.com", "UTC"),
            attendee("A@example.com", "UTC"),
        ];
        let problems = find_meeting_slots(&dup, &monday_request()).unwrap_err();
        assert!(
            problems.iter().any(|p| p.contains("duplicate")),
            "{problems:?}"
        );
    }

    const SAMPLE: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\nMETHOD:REPLY\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20261220T120000Z\r\nDTSTART:20261221T000000Z\r\nDTEND:20261222T000000Z\r\nORGANIZER:mailto:organizer@example.com\r\nATTENDEE;CN=Alice:mailto:alice@example.com\r\nFREEBUSY;FBTYPE=BUSY:20261221T140000Z/20261221T150000Z,20261221T160000Z/PT1H\r\nFREEBUSY;FBTYPE=BUSY-TENTATIVE:20261221T170000Z/P1DT0H30M\r\nX-CRABBY-TEST:kept\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";

    #[test]
    fn parse_freebusy_strict_happy_path() {
        let docs = parse_freebusy(SAMPLE).unwrap();
        assert_eq!(docs.len(), 1);
        let doc = &docs[0];
        assert_eq!(doc.method.as_deref(), Some("REPLY"));
        assert_eq!(doc.owner_address(), Some("alice@example.com"));
        assert_eq!(doc.periods.len(), 3);
        assert_eq!(doc.periods[1].end, dt(2026, 12, 21, 17, 0));
        assert_eq!(doc.periods[2].fbtype, FbType::BusyTentative);
        assert_eq!(doc.periods[2].minutes(), 24 * 60 + 30);
        assert_eq!(doc.extra, vec!["X-CRABBY-TEST:kept".to_string()]);
        let availability =
            availability_from_freebusy(doc, TimeZone::utc(), WorkingHours::default(), true)
                .unwrap();
        assert_eq!(availability.address, "alice@example.com");
        assert_eq!(availability.busy.len(), 3);
    }

    #[test]
    fn parse_freebusy_rejects_malformed_documents() {
        for (name, text) in [
            ("empty", ""),
            ("no version", "BEGIN:VCALENDAR\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("vevent", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nEND:VEVENT\nEND:VCALENDAR\n"),
            ("floating period", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nFREEBUSY:20261221T140000/20261221T150000\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("backwards period", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nFREEBUSY:20261221T150000Z/20261221T140000Z\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("unknown fbtype", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nFREEBUSY;FBTYPE=MAYBE:20261221T140000Z/20261221T150000Z\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("unknown property", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nSUMMARY:nope\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("nested", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nBEGIN:VALARM\nEND:VALARM\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("trailing", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nEND:VFREEBUSY\nEND:VCALENDAR\nBEGIN:VCALENDAR\n"),
            ("duplicate dtstamp", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nDTSTAMP:20261220T130000Z\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("bad method", "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:CANCEL\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("no dtstamp", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nEND:VFREEBUSY\nEND:VCALENDAR\n"),
            ("unterminated", "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VFREEBUSY\nDTSTAMP:20261220T120000Z\n"),
        ] {
            assert!(parse_freebusy(text).is_err(), "{name} should be rejected");
        }
    }

    #[test]
    fn freebusy_write_parse_round_trip_and_sanitises() {
        let doc = FreeBusyDocument {
            method: Some("PUBLISH".into()),
            uid: Some("fb-2".into()),
            range_start: Some(dt(2026, 12, 21, 0, 0)),
            range_end: Some(dt(2026, 12, 22, 0, 0)),
            organizer: Some("alice@example.com\r\nBEGIN:VEVENT".into()),
            attendees: vec!["bob@example.com".into()],
            comment: Some("busy; mostly".into()),
            periods: vec![
                BusyPeriod::new(
                    dt(2026, 12, 21, 9, 0),
                    dt(2026, 12, 21, 10, 0),
                    FbType::Busy,
                )
                .unwrap(),
                BusyPeriod::new(
                    dt(2026, 12, 21, 10, 0),
                    dt(2026, 12, 21, 11, 0),
                    FbType::Busy,
                )
                .unwrap(),
                BusyPeriod::new(
                    dt(2026, 12, 21, 12, 0),
                    dt(2026, 12, 21, 13, 0),
                    FbType::BusyTentative,
                )
                .unwrap(),
            ],
            extra: vec!["X-KEPT:1".into(), "SUMMARY:injected".into()],
            ..FreeBusyDocument::default()
        };
        let text = write_freebusy_document(&doc, dt(2026, 12, 20, 12, 0));
        assert!(!text.contains("BEGIN:VEVENT"));
        assert!(!text.contains("SUMMARY"));
        assert!(text.lines().all(|l| l.len() <= 75));
        let parsed = parse_freebusy(&text).unwrap();
        assert_eq!(parsed[0].periods.len(), 2); // busy spans merged
        assert_eq!(parsed[0].comment.as_deref(), Some("busy; mostly"));
        assert_eq!(parsed[0].extra, vec!["X-KEPT:1".to_string()]);
    }

    #[test]
    fn hold_book_serialize_parse_roundtrip_and_refusals() {
        let mut book = HoldBook::new();
        let a = book
            .place(
                "Plan\tning; sync",
                "org@example.com",
                vec!["alice@example.com".into(), "bob@example.com".into()],
                dt(2026, 12, 21, 14, 0),
                dt(2026, 12, 21, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2026, 12, 21, 9, 0),
            )
            .unwrap();
        let b = book
            .place(
                "Review",
                "org@example.com",
                vec![],
                dt(2026, 12, 22, 14, 0),
                dt(2026, 12, 22, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2026, 12, 21, 9, 0),
            )
            .unwrap();
        book.confirm(&b.id).unwrap();
        let text = book.serialize();
        assert!(!text.contains("Plan\tning"), "tabs are encoded: {text}");
        let back = HoldBook::parse(&text).unwrap();
        assert_eq!(back, book);
        assert_eq!(back.active_count(), 1);
        assert_eq!(back.confirmed_count(), 1);
        assert_eq!(back.get(&a.id).unwrap().title, "Plan\tning; sync");
        // A reloaded book never reissues an id.
        let mut back = back;
        let c = back
            .place(
                "Next",
                "org@example.com",
                vec![],
                dt(2026, 12, 23, 14, 0),
                dt(2026, 12, 23, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2026, 12, 21, 9, 0),
            )
            .unwrap();
        assert_eq!(c.id, "hold-3");
        // Corrupt records refused, not repaired.
        assert!(HoldBook::parse("nope\n").is_err());
        assert!(
            HoldBook::parse(&text.replace("next-id\t2", "next-id\t1")).is_err(),
            "next-id reissue refused"
        );
        let dup = format!("{text}{}", text.lines().nth(2).unwrap().to_string() + "\n");
        assert!(HoldBook::parse(&dup).is_err(), "duplicate id refused");
        assert!(HoldBook::parse(&text.replace("confirmed", "bogus")).is_err());
    }

    #[test]
    fn hold_book_lifecycle_and_conflicts() {
        let mut book = HoldBook::new();
        let hold = book
            .place(
                "Planning",
                "organizer@example.com",
                vec!["alice@example.com".into()],
                dt(2026, 12, 21, 14, 0),
                dt(2026, 12, 21, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2026, 12, 21, 9, 0),
            )
            .unwrap();
        assert_eq!(hold.status, HoldStatus::Active);
        // Overlapping hold for the same person is refused.
        let clash = book.place(
            "Other",
            "someone@example.com",
            vec!["ALICE@example.com".into()],
            dt(2026, 12, 21, 14, 30),
            dt(2026, 12, 21, 15, 30),
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 21, 9, 0),
        );
        assert!(clash
            .unwrap_err()
            .to_ascii_lowercase()
            .contains("alice@example.com"));
        // Active hold reads tentative; confirmed reads busy.
        assert_eq!(
            book.busy_periods_for("alice@example.com")[0].fbtype,
            FbType::BusyTentative
        );
        book.confirm(&hold.id).unwrap();
        assert_eq!(
            book.busy_periods_for("alice@example.com")[0].fbtype,
            FbType::Busy
        );
        // Confirmed holds do not expire; released ones free the time.
        assert!(book.expire_due(dt(2026, 12, 22, 0, 0)).is_empty());
        book.release(&hold.id).unwrap();
        assert!(book.busy_periods_for("alice@example.com").is_empty());
        assert!(book.release(&hold.id).is_err());
        assert_eq!(book.prune_finished(), 1);
        // Expiry path.
        let expiring = book
            .place(
                "Short",
                "organizer@example.com",
                vec![],
                dt(2026, 12, 22, 14, 0),
                dt(2026, 12, 22, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2026, 12, 20, 10, 0),
            )
            .unwrap();
        assert_eq!(book.expire_due(dt(2026, 12, 20, 10, 0)), vec![expiring.id]);
        // A hold may not live forever.
        assert!(book
            .place(
                "Forever",
                "organizer@example.com",
                vec![],
                dt(2027, 2, 1, 14, 0),
                dt(2027, 2, 1, 15, 0),
                dt(2026, 12, 20, 9, 0),
                dt(2027, 2, 1, 9, 0),
            )
            .is_err());
    }

    #[test]
    fn holds_feed_the_assistant_and_freebusy_export() {
        let mut book = HoldBook::new();
        book.place(
            "Pencilled",
            "organizer@example.com",
            vec!["alice@example.com".into()],
            dt(2026, 12, 21, 10, 0),
            dt(2026, 12, 21, 11, 0),
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 21, 9, 0),
        )
        .unwrap();
        let mut alice = attendee("alice@example.com", "UTC");
        alice.busy = book.busy_periods_for("alice@example.com");
        let explained = explain_slot(&[alice], dt(2026, 12, 21, 10, 0), 60, 0, 0);
        assert_eq!(
            explained.verdicts[0].state,
            AttendeeState::TentativeConflict
        );
        let text = book.freebusy_document_for(
            "alice@example.com",
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 22, 0, 0),
            dt(2026, 12, 20, 12, 0),
        );
        assert!(text.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20261221T100000Z/20261221T110000Z"));
        assert_eq!(parse_freebusy(&text).unwrap()[0].periods.len(), 1);
    }

    #[test]
    fn assistant_model_rows_and_selection() {
        let ny = attendee("ny@example.com", "America/New_York");
        let london = attendee("london@example.com", "Europe/London");
        let mut model = SchedulingAssistantModel::new(vec![ny, london], monday_request());
        model.refresh();
        assert!(model.problem.is_none());
        assert_eq!(model.selected, Some(0));
        let rows = model.rows(LocaleNames::for_tag("en"));
        assert!(rows[0].is_best && rows[0].everyone_free && rows[0].viable);
        assert!(rows[0].a11y_label.contains("Best time"));
        assert!(rows[0].detail.contains("ny@example.com"));
        let rows_es = model.rows(LocaleNames::for_tag("es"));
        assert!(rows_es[0].a11y_label.contains("Mejor horario"));
        model.select_next();
        assert_eq!(model.selected, Some(1));
        model.select_previous();
        model.select_previous();
        assert_eq!(model.selected, Some(0));
        assert!(model.selected_candidate().is_some());
        // Empty result is an explicit row, not a blank surface.
        let mut empty = SchedulingAssistantModel::new(
            vec![attendee("a@example.com", "Mars/Olympus_Mons")],
            monday_request(),
        );
        empty.refresh();
        let rows = empty.rows(LocaleNames::for_tag("de"));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].label.contains("Keine geeigneten Zeiten"));
        assert!(!rows[0].viable);
    }

    #[test]
    fn dst_transition_week_uses_offset_in_force() {
        // US DST ends 2026-11-01; on Mon 2026-11-02 New York is
        // EST (UTC-5), the week before it was EDT (UTC-4). A
        // 9:00 local start is 14:00 UTC after, 13:00 UTC before.
        let ny = attendee("ny@example.com", "America/New_York");
        let mut before = SchedulingRequest::new(dt(2026, 10, 26, 0, 0), dt(2026, 10, 27, 0, 0), 60);
        before.max_results = MAX_SLOTS_RETURNED;
        before.granularity_minutes = 60;
        let mut after = SchedulingRequest::new(dt(2026, 11, 2, 0, 0), dt(2026, 11, 3, 0, 0), 60);
        after.max_results = MAX_SLOTS_RETURNED;
        after.granularity_minutes = 60;
        let earliest = |r: &SchedulingRequest| {
            find_meeting_slots(std::slice::from_ref(&ny), r)
                .unwrap()
                .iter()
                .map(|s| s.start)
                .min()
                .unwrap()
        };
        assert_eq!(earliest(&before), dt(2026, 10, 26, 13, 0));
        assert_eq!(earliest(&after), dt(2026, 11, 2, 14, 0));
    }

    #[test]
    fn parse_utc_stamp_rejects_non_ascii() {
        // 16 bytes with a multi-byte 'é' in a digit slot: the
        // fixed-offset slices must not split inside it.
        assert!(parse_utc_stamp("20260101T000é0Z").is_err());
        assert_eq!(
            parse_utc_stamp("20260101T000000Z").unwrap(),
            dt(2026, 1, 1, 0, 0)
        );
    }
}
