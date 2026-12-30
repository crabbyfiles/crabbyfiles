//! Calendar presence depth: working location, out-of-office,
//! focus time, and a day brief.
//!
//! Scheduling (`scheduling`), availability (`availability`), and
//! conflict planning (`conflict_planner`) answer "when can we
//! meet"; this module answers "where am I, am I away, and is my
//! focus time actually protected". A [`PresenceProfile`] bundles
//! a weekly working-location pattern with per-date overrides,
//! out-of-office blocks with a decline policy and an honest
//! auto-reply draft, and weekly focus windows audited against
//! the real store.
//!
//! Honest limits: everything is a local plan. Nothing declines
//! an invitation, sends an auto-reply, or publishes a location
//! anywhere; the host shows the plan and the user confirms.
//! Times are wall-clock in the caller's frame, matching the rest
//! of the crate. The text serialization is a versioned local
//! format for the profile only, not an interchange standard.

use crate::datetime::{Date, DateTime, Weekday};
use crate::model::{CalendarStore, EventStatus, Occurrence};
use crate::textfold::char_count_exceeds;

pub const MAX_LOCATION_OVERRIDES: usize = 512;
pub const MAX_OOO_BLOCKS: usize = 128;
pub const MAX_FOCUS_WINDOWS: usize = 64;
pub const MAX_PRESENCE_TEXT_CHARS: usize = 2_000;
pub const MAX_PRESENCE_FILE_BYTES: usize = 256 * 1024;
/// Longest horizon a focus/OOO audit will expand.
pub const MAX_PRESENCE_HORIZON_DAYS: i64 = 366;

// ---------------------------------------------------------------------
// Working location
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkingLocation {
    Home,
    Office,
    /// A named place ("Client site", "Library").
    Custom(String),
    /// Not working that day.
    Off,
}

impl WorkingLocation {
    pub fn label(&self) -> String {
        match self {
            WorkingLocation::Home => "Home".into(),
            WorkingLocation::Office => "Office".into(),
            WorkingLocation::Custom(name) => name.clone(),
            WorkingLocation::Off => "Off".into(),
        }
    }
    fn code(&self) -> String {
        match self {
            WorkingLocation::Home => "home".into(),
            WorkingLocation::Office => "office".into(),
            WorkingLocation::Off => "off".into(),
            WorkingLocation::Custom(name) => format!("custom:{}", escape_field(name)),
        }
    }
    fn from_code(s: &str) -> Option<WorkingLocation> {
        match s {
            "home" => Some(WorkingLocation::Home),
            "office" => Some(WorkingLocation::Office),
            "off" => Some(WorkingLocation::Off),
            _ => s
                .strip_prefix("custom:")
                .map(|n| WorkingLocation::Custom(unescape_field(n))),
        }
    }
    pub fn is_working(&self) -> bool {
        !matches!(self, WorkingLocation::Off)
    }
}

/// Weekly pattern (Mon..Sun) plus per-date overrides.
#[derive(Clone, Debug, PartialEq)]
pub struct LocationSchedule {
    pub weekly: [WorkingLocation; 7],
    pub overrides: Vec<(Date, WorkingLocation)>,
}

impl Default for LocationSchedule {
    fn default() -> Self {
        LocationSchedule {
            weekly: [
                WorkingLocation::Office,
                WorkingLocation::Office,
                WorkingLocation::Office,
                WorkingLocation::Office,
                WorkingLocation::Office,
                WorkingLocation::Off,
                WorkingLocation::Off,
            ],
            overrides: Vec::new(),
        }
    }
}

impl LocationSchedule {
    pub fn location_on(&self, date: Date) -> WorkingLocation {
        if let Some((_, loc)) = self.overrides.iter().find(|(d, _)| *d == date) {
            return loc.clone();
        }
        self.weekly[date.weekday().index() as usize].clone()
    }
    /// Set/replace an override. Returns false when the bounded
    /// override list is full and this is a new date.
    pub fn set_override(&mut self, date: Date, loc: WorkingLocation) -> bool {
        if let Some(slot) = self.overrides.iter_mut().find(|(d, _)| *d == date) {
            slot.1 = loc;
            return true;
        }
        if self.overrides.len() >= MAX_LOCATION_OVERRIDES {
            return false;
        }
        self.overrides.push((date, loc));
        self.overrides.sort_by_key(|(d, _)| *d);
        true
    }
    pub fn clear_override(&mut self, date: Date) -> bool {
        let before = self.overrides.len();
        self.overrides.retain(|(d, _)| *d != date);
        self.overrides.len() != before
    }
    /// Locations for `days` consecutive dates from `start`
    /// (bounded to the presence horizon).
    pub fn plan(&self, start: Date, days: i64) -> Vec<(Date, WorkingLocation)> {
        let days = days.clamp(0, MAX_PRESENCE_HORIZON_DAYS);
        (0..days)
            .map(|i| {
                let d = start.add_days(i);
                (d, self.location_on(d))
            })
            .collect()
    }
    /// Count of each location kind in a plan window, for a
    /// hybrid-work summary ("3 office / 2 home this week").
    pub fn counts(&self, start: Date, days: i64) -> LocationCounts {
        let mut c = LocationCounts::default();
        for (_, loc) in self.plan(start, days) {
            match loc {
                WorkingLocation::Home => c.home += 1,
                WorkingLocation::Office => c.office += 1,
                WorkingLocation::Custom(_) => c.custom += 1,
                WorkingLocation::Off => c.off += 1,
            }
        }
        c
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocationCounts {
    pub home: usize,
    pub office: usize,
    pub custom: usize,
    pub off: usize,
}

impl LocationCounts {
    pub fn summary(&self) -> String {
        format!(
            "{} office, {} home, {} other, {} off",
            self.office, self.home, self.custom, self.off
        )
    }
}

// ---------------------------------------------------------------------
// Out of office
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OooDeclinePolicy {
    /// Decline new invitations during the block; existing
    /// meetings are listed for the user to handle.
    DeclineNew,
    /// Decline new and existing (plan only; user confirms).
    DeclineAll,
    /// Never decline; only the auto-reply draft is offered.
    NotifyOnly,
}

impl OooDeclinePolicy {
    fn code(self) -> &'static str {
        match self {
            OooDeclinePolicy::DeclineNew => "decline-new",
            OooDeclinePolicy::DeclineAll => "decline-all",
            OooDeclinePolicy::NotifyOnly => "notify-only",
        }
    }
    fn from_code(s: &str) -> Option<OooDeclinePolicy> {
        match s {
            "decline-new" => Some(OooDeclinePolicy::DeclineNew),
            "decline-all" => Some(OooDeclinePolicy::DeclineAll),
            "notify-only" => Some(OooDeclinePolicy::NotifyOnly),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct OutOfOffice {
    pub start: DateTime,
    pub end: DateTime,
    pub message: String,
    /// Who to contact instead, when named.
    pub delegate: Option<String>,
    pub policy: OooDeclinePolicy,
}

impl OutOfOffice {
    pub fn validate(&self) -> Result<(), String> {
        if self.end <= self.start {
            return Err("out-of-office end must be after its start".into());
        }
        if self.start.seconds_until(self.end) > MAX_PRESENCE_HORIZON_DAYS * 86_400 {
            return Err("out-of-office block exceeds the one-year horizon".into());
        }
        if char_count_exceeds(&self.message, MAX_PRESENCE_TEXT_CHARS) {
            return Err("out-of-office message too long".into());
        }
        Ok(())
    }
    pub fn contains(&self, at: DateTime) -> bool {
        self.start <= at && at < self.end
    }
    pub fn overlaps(&self, start: DateTime, end: DateTime) -> bool {
        start < self.end && self.start < end
    }
    /// Auto-reply draft text. A draft only: nothing sends it.
    pub fn auto_reply_draft(&self) -> String {
        let mut out = String::new();
        if self.message.trim().is_empty() {
            out.push_str(&format!(
                "I am out of office from {} until {} and will reply when I return.",
                self.start.date.pretty(),
                self.end.date.pretty()
            ));
        } else {
            out.push_str(self.message.trim());
        }
        if let Some(delegate) = &self.delegate {
            out.push_str(&format!("\nFor urgent matters, please contact {delegate}."));
        }
        out.push_str(&format!(
            "\n(Out of office {} to {}.)",
            self.start.iso(),
            self.end.iso()
        ));
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteDecision {
    Acceptable,
    Decline,
    AskUser,
}

#[derive(Clone, Debug, PartialEq)]
pub struct InvitePlan {
    pub decision: InviteDecision,
    pub reason: String,
    /// The block that caused a decline/ask, when any.
    pub block: Option<OutOfOffice>,
}

/// What to do with an invitation (new or existing) that lands
/// inside an out-of-office block.
pub fn plan_invite_during_ooo(
    blocks: &[OutOfOffice],
    invite_start: DateTime,
    invite_end: DateTime,
    is_existing: bool,
) -> InvitePlan {
    for block in blocks.iter().take(MAX_OOO_BLOCKS) {
        if block.overlaps(invite_start, invite_end) {
            let (decision, reason) = match (block.policy, is_existing) {
                (OooDeclinePolicy::DeclineAll, _) => (
                    InviteDecision::Decline,
                    "out of office with decline-all policy".to_string(),
                ),
                (OooDeclinePolicy::DeclineNew, false) => (
                    InviteDecision::Decline,
                    "out of office; new invitations are declined".to_string(),
                ),
                (OooDeclinePolicy::DeclineNew, true) => (
                    InviteDecision::AskUser,
                    "existing meeting inside out-of-office; user decides".to_string(),
                ),
                (OooDeclinePolicy::NotifyOnly, _) => (
                    InviteDecision::AskUser,
                    "out of office with notify-only policy".to_string(),
                ),
            };
            return InvitePlan {
                decision,
                reason,
                block: Some(block.clone()),
            };
        }
    }
    InvitePlan {
        decision: InviteDecision::Acceptable,
        reason: "no out-of-office block overlaps".into(),
        block: None,
    }
}

/// Existing occurrences that fall inside any OOO block, so the
/// user can move/decline them before leaving.
pub fn ooo_conflicts(
    store: &CalendarStore,
    blocks: &[OutOfOffice],
) -> Vec<(Occurrence, OutOfOffice)> {
    let mut out = Vec::new();
    for block in blocks.iter().take(MAX_OOO_BLOCKS) {
        for occ in store.occurrences_between(block.start, block.end) {
            if occ.status == EventStatus::Cancelled {
                continue;
            }
            if block.overlaps(occ.start, occ.end) {
                out.push((occ, block.clone()));
            }
        }
    }
    out.sort_by(|a, b| a.0.start.cmp(&b.0.start).then(a.0.title.cmp(&b.0.title)));
    out.dedup_by(|a, b| a.0.event_id == b.0.event_id && a.0.start == b.0.start);
    out
}

// ---------------------------------------------------------------------
// Focus time
// ---------------------------------------------------------------------

/// A weekly recurring focus window, e.g. Tue/Thu 09:00-11:00.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusWindow {
    pub weekdays: [bool; 7],
    /// Minutes since midnight, start < end, same day.
    pub start_minute: u32,
    pub end_minute: u32,
    pub label: String,
}

impl FocusWindow {
    pub fn validate(&self) -> Result<(), String> {
        if !self.weekdays.iter().any(|d| *d) {
            return Err("focus window selects no weekday".into());
        }
        if self.start_minute >= self.end_minute || self.end_minute > 24 * 60 {
            return Err("focus window must start before it ends, within one day".into());
        }
        if char_count_exceeds(&self.label, 200) {
            return Err("focus label too long".into());
        }
        Ok(())
    }
    pub fn minutes(&self) -> u32 {
        self.end_minute - self.start_minute
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FocusBlock {
    pub start: DateTime,
    pub end: DateTime,
    pub label: String,
}

/// Concrete focus blocks between two dates (inclusive start,
/// exclusive end), bounded to the presence horizon.
pub fn focus_blocks_between(windows: &[FocusWindow], from: Date, to: Date) -> Vec<FocusBlock> {
    let mut out = Vec::new();
    let span = (to.to_days() - from.to_days()).clamp(0, MAX_PRESENCE_HORIZON_DAYS);
    for i in 0..span {
        let date = from.add_days(i);
        for w in windows.iter().take(MAX_FOCUS_WINDOWS) {
            if w.validate().is_err() {
                continue;
            }
            if w.weekdays[date.weekday().index() as usize] {
                out.push(FocusBlock {
                    start: DateTime::midnight(date).add_minutes(w.start_minute as i64),
                    end: DateTime::midnight(date).add_minutes(w.end_minute as i64),
                    label: if w.label.trim().is_empty() {
                        "Focus time".into()
                    } else {
                        w.label.clone()
                    },
                });
            }
        }
    }
    out.sort_by_key(|b| b.start);
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct FocusIntrusion {
    pub block: FocusBlock,
    pub occurrence: Occurrence,
    pub overlap_minutes: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FocusAudit {
    pub blocks: usize,
    pub planned_minutes: i64,
    pub intruded_minutes: i64,
    pub intrusions: Vec<FocusIntrusion>,
}

impl FocusAudit {
    /// Protected share of planned focus, 0..=100. A window with
    /// no planned focus reports 100 (nothing to protect).
    pub fn protected_percent(&self) -> i64 {
        if self.planned_minutes <= 0 {
            return 100;
        }
        ((self.planned_minutes - self.intruded_minutes).max(0) * 100) / self.planned_minutes
    }
    pub fn summary(&self) -> String {
        format!(
            "{} focus block(s), {} planned minute(s), {} intruded minute(s) across {} meeting(s), {}% protected",
            self.blocks,
            self.planned_minutes,
            self.intruded_minutes,
            self.intrusions.len(),
            self.protected_percent()
        )
    }
}

/// Audit focus windows against real occurrences: which meetings
/// intrude, and how much focus survives. All-day and cancelled
/// occurrences never intrude; overlapping intrusions on one
/// block are merged so minutes are not double-counted.
pub fn audit_focus(
    store: &CalendarStore,
    windows: &[FocusWindow],
    from: Date,
    to: Date,
) -> FocusAudit {
    let blocks = focus_blocks_between(windows, from, to);
    let mut audit = FocusAudit {
        blocks: blocks.len(),
        planned_minutes: blocks
            .iter()
            .map(|b| b.start.seconds_until(b.end) / 60)
            .sum(),
        ..Default::default()
    };
    if blocks.is_empty() {
        return audit;
    }
    let range_start = blocks.first().unwrap().start;
    let range_end = blocks.last().unwrap().end;
    let occurrences = store.occurrences_between(range_start, range_end);
    for block in &blocks {
        let mut spans: Vec<(DateTime, DateTime)> = Vec::new();
        for occ in &occurrences {
            if occ.all_day || occ.status == EventStatus::Cancelled {
                continue;
            }
            let start = occ.start.max(block.start);
            let end = occ.end.min(block.end);
            if start < end {
                spans.push((start, end));
                audit.intrusions.push(FocusIntrusion {
                    block: block.clone(),
                    occurrence: occ.clone(),
                    overlap_minutes: start.seconds_until(end) / 60,
                });
            }
        }
        spans.sort();
        let mut merged_until: Option<DateTime> = None;
        for (start, end) in spans {
            let effective_start = match merged_until {
                Some(u) if u > start => u,
                _ => start,
            };
            if effective_start < end {
                audit.intruded_minutes += effective_start.seconds_until(end) / 60;
            }
            merged_until = Some(match merged_until {
                Some(u) => u.max(end),
                None => end,
            });
        }
    }
    audit
}

/// The next focus block starting at/after `now`, looking ahead
/// up to eight weeks.
pub fn next_focus_block(windows: &[FocusWindow], now: DateTime) -> Option<FocusBlock> {
    focus_blocks_between(windows, now.date, now.date.add_days(56))
        .into_iter()
        .find(|b| b.end > now)
}

// ---------------------------------------------------------------------
// Day brief / next up
// ---------------------------------------------------------------------

/// Human countdown: "in 25 min", "in 2 h 5 min", "tomorrow",
/// "in 3 days", "now", "started 10 min ago".
pub fn countdown_label(now: DateTime, start: DateTime) -> String {
    let secs = now.seconds_until(start);
    if secs <= 0 {
        let ago = -secs / 60;
        if ago < 1 {
            return "now".into();
        }
        if ago < 60 {
            return format!("started {ago} min ago");
        }
        return format!("started {} h ago", ago / 60);
    }
    let mins = secs / 60;
    if mins < 1 {
        "in under a minute".into()
    } else if mins < 60 {
        format!("in {mins} min")
    } else if start.date == now.date {
        format!("in {} h {} min", mins / 60, mins % 60)
    } else if start.date == now.date.add_days(1) {
        format!("tomorrow {}", start.time.hhmm())
    } else {
        format!("in {} days", start.date.to_days() - now.date.to_days())
    }
}

/// The next non-cancelled occurrence ending after `now`,
/// looking ahead 31 days.
pub fn next_up(store: &CalendarStore, now: DateTime) -> Option<Occurrence> {
    store
        .occurrences_between(now.add_days(-1), now.add_days(31))
        .into_iter()
        .filter(|o| o.status != EventStatus::Cancelled && o.end > now)
        .min_by(|a, b| a.start.cmp(&b.start).then(a.title.cmp(&b.title)))
}

#[derive(Clone, Debug, PartialEq)]
pub struct DayBrief {
    pub date: Date,
    pub location: WorkingLocation,
    pub out_of_office: Option<OutOfOffice>,
    pub event_count: usize,
    pub busy_minutes: i64,
    pub first: Option<Occurrence>,
    pub last_end: Option<DateTime>,
    /// Longest free gap between timed events, in minutes.
    pub longest_gap_minutes: i64,
    pub focus_minutes: i64,
    pub summary: String,
}

/// One-glance brief for a date: where, away or not, how full,
/// and how much focus is planned.
pub fn day_brief(store: &CalendarStore, profile: &PresenceProfile, date: Date) -> DayBrief {
    let day_start = DateTime::midnight(date);
    let day_end = day_start.add_days(1);
    let mut occurrences: Vec<Occurrence> = store
        .occurrences_between(day_start, day_end)
        .into_iter()
        .filter(|o| o.status != EventStatus::Cancelled && o.start < day_end && o.end > day_start)
        .collect();
    occurrences.sort_by(|a, b| a.start.cmp(&b.start).then(a.title.cmp(&b.title)));
    let timed: Vec<&Occurrence> = occurrences.iter().filter(|o| !o.all_day).collect();
    // Busy minutes with overlaps merged.
    let mut spans: Vec<(DateTime, DateTime)> = timed
        .iter()
        .map(|o| (o.start.max(day_start), o.end.min(day_end)))
        .filter(|(s, e)| s < e)
        .collect();
    spans.sort();
    let mut busy_minutes = 0i64;
    let mut longest_gap = 0i64;
    let mut cursor: Option<DateTime> = None;
    for (start, end) in spans {
        if let Some(prev_end) = cursor {
            if start > prev_end {
                longest_gap = longest_gap.max(prev_end.seconds_until(start) / 60);
                busy_minutes += start.seconds_until(end) / 60;
                cursor = Some(end);
            } else if end > prev_end {
                busy_minutes += prev_end.seconds_until(end) / 60;
                cursor = Some(end);
            }
        } else {
            busy_minutes += start.seconds_until(end) / 60;
            cursor = Some(end);
        }
    }
    let location = profile.locations.location_on(date);
    let out_of_office = profile
        .out_of_office
        .iter()
        .find(|b| b.overlaps(day_start, day_end))
        .cloned();
    let focus_minutes: i64 = focus_blocks_between(&profile.focus, date, date.add_days(1))
        .iter()
        .map(|b| b.start.seconds_until(b.end) / 60)
        .sum();
    let summary = format!(
        "{} {}: {}, {} event(s), {} busy minute(s), {} focus minute(s){}",
        date.weekday().long(),
        date.iso(),
        location.label(),
        occurrences.len(),
        busy_minutes,
        focus_minutes,
        if out_of_office.is_some() {
            ", out of office"
        } else {
            ""
        }
    );
    DayBrief {
        date,
        location,
        out_of_office,
        event_count: occurrences.len(),
        busy_minutes,
        first: occurrences.first().cloned(),
        last_end: timed.iter().map(|o| o.end).max(),
        longest_gap_minutes: longest_gap,
        focus_minutes,
        summary,
    }
}

// ---------------------------------------------------------------------
// Profile + serialization
// ---------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PresenceProfile {
    pub locations: LocationSchedule,
    pub out_of_office: Vec<OutOfOffice>,
    pub focus: Vec<FocusWindow>,
}

impl PresenceProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.out_of_office.len() > MAX_OOO_BLOCKS {
            return Err("too many out-of-office blocks".into());
        }
        if self.focus.len() > MAX_FOCUS_WINDOWS {
            return Err("too many focus windows".into());
        }
        for block in &self.out_of_office {
            block.validate()?;
        }
        for window in &self.focus {
            window.validate()?;
        }
        Ok(())
    }
    pub fn ooo_at(&self, at: DateTime) -> Option<&OutOfOffice> {
        self.out_of_office.iter().find(|b| b.contains(at))
    }
}

fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
        .replace('|', "\\|")
}

fn unescape_field(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('|') => out.push('|'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            current.push(c);
            if let Some(n) = chars.next() {
                current.push(n);
            }
        } else if c == '|' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    fields.push(current);
    fields
}

/// Versioned local text format (`crabby-presence 1`). Bounded
/// and strict on parse: unknown lines are an error, never
/// silently dropped profile data.
pub fn serialize_presence(profile: &PresenceProfile) -> String {
    let mut out = String::from("crabby-presence 1\n");
    let weekly: Vec<String> = profile.locations.weekly.iter().map(|l| l.code()).collect();
    out.push_str(&format!("weekly|{}\n", weekly.join("|")));
    for (date, loc) in &profile.locations.overrides {
        out.push_str(&format!("override|{}|{}\n", date.iso(), loc.code()));
    }
    for block in &profile.out_of_office {
        out.push_str(&format!(
            "ooo|{}|{}|{}|{}|{}\n",
            block.start.epoch_seconds_as_utc(),
            block.end.epoch_seconds_as_utc(),
            block.policy.code(),
            escape_field(block.delegate.as_deref().unwrap_or("")),
            escape_field(&block.message),
        ));
    }
    for window in &profile.focus {
        let days: String = window
            .weekdays
            .iter()
            .map(|d| if *d { '1' } else { '0' })
            .collect();
        out.push_str(&format!(
            "focus|{}|{}|{}|{}\n",
            days,
            window.start_minute,
            window.end_minute,
            escape_field(&window.label),
        ));
    }
    out
}

fn parse_date_iso(s: &str) -> Option<Date> {
    let mut parts = s.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Date::new(year, month, day)
}

pub fn parse_presence(text: &str) -> Result<PresenceProfile, String> {
    if text.len() > MAX_PRESENCE_FILE_BYTES {
        return Err("presence profile too large".into());
    }
    let mut lines = text.lines();
    match lines.next() {
        Some("crabby-presence 1") => {}
        _ => return Err("unsupported presence profile version".into()),
    }
    let mut profile = PresenceProfile::default();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let fields = split_fields(line);
        match fields.first().map(|s| s.as_str()) {
            Some("weekly") => {
                if fields.len() != 8 {
                    return Err("weekly line needs seven locations".into());
                }
                for (i, code) in fields[1..].iter().enumerate() {
                    // Custom locations may contain escaped pipes,
                    // already handled by split_fields; the code
                    // itself is one field.
                    profile.locations.weekly[i] =
                        WorkingLocation::from_code(code).ok_or("bad weekly location")?;
                }
            }
            Some("override") => {
                if fields.len() != 3 {
                    return Err("bad override line".into());
                }
                let date = parse_date_iso(&fields[1]).ok_or("bad override date")?;
                let loc = WorkingLocation::from_code(&fields[2]).ok_or("bad override location")?;
                if !profile.locations.set_override(date, loc) {
                    return Err("too many location overrides".into());
                }
            }
            Some("ooo") => {
                if fields.len() != 6 {
                    return Err("bad out-of-office line".into());
                }
                let start: i64 = fields[1].parse().map_err(|_| "bad ooo start")?;
                let end: i64 = fields[2].parse().map_err(|_| "bad ooo end")?;
                let policy = OooDeclinePolicy::from_code(&fields[3]).ok_or("bad ooo policy")?;
                let delegate = unescape_field(&fields[4]);
                profile.out_of_office.push(OutOfOffice {
                    start: DateTime::from_epoch_seconds_utc(start),
                    end: DateTime::from_epoch_seconds_utc(end),
                    message: unescape_field(&fields[5]),
                    delegate: if delegate.is_empty() {
                        None
                    } else {
                        Some(delegate)
                    },
                    policy,
                });
            }
            Some("focus") => {
                if fields.len() != 5 || fields[1].len() != 7 {
                    return Err("bad focus line".into());
                }
                let mut weekdays = [false; 7];
                for (i, c) in fields[1].chars().enumerate() {
                    weekdays[i] = match c {
                        '1' => true,
                        '0' => false,
                        _ => return Err("bad focus weekdays".into()),
                    };
                }
                profile.focus.push(FocusWindow {
                    weekdays,
                    start_minute: fields[2].parse().map_err(|_| "bad focus start")?,
                    end_minute: fields[3].parse().map_err(|_| "bad focus end")?,
                    label: unescape_field(&fields[4]),
                });
            }
            _ => {
                return Err(format!(
                    "unknown presence line: {}",
                    line.chars().take(40).collect::<String>()
                ))
            }
        }
    }
    profile.validate()?;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Calendar, Event};

    fn date(y: i32, m: u32, d: u32) -> Date {
        Date::new(y, m, d).unwrap()
    }
    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(date(y, m, d), h, min)
    }

    fn store_with(events: Vec<Event>) -> CalendarStore {
        let mut store = CalendarStore::new();
        store.calendars.push(Calendar {
            id: "cal".into(),
            name: "Work".into(),
            color_hex: "#3366cc".into(),
            default_reminder_minutes: None,
            visible: true,
        });
        store.events = events;
        store
    }

    fn event(id: &str, title: &str, start: DateTime, end: DateTime) -> Event {
        let mut e = Event::new(id, "cal", title, start, end);
        e.status = EventStatus::Confirmed;
        e
    }

    #[test]
    fn location_weekly_override_and_counts() {
        let mut schedule = LocationSchedule::default();
        // 2026-12-14 is a Monday.
        assert_eq!(date(2026, 12, 14).weekday(), Weekday::Mon);
        assert_eq!(
            schedule.location_on(date(2026, 12, 14)),
            WorkingLocation::Office
        );
        assert_eq!(
            schedule.location_on(date(2026, 12, 19)),
            WorkingLocation::Off
        );
        assert!(schedule.set_override(date(2026, 12, 14), WorkingLocation::Home));
        assert_eq!(
            schedule.location_on(date(2026, 12, 14)),
            WorkingLocation::Home
        );
        assert!(schedule.clear_override(date(2026, 12, 14)));
        assert_eq!(
            schedule.location_on(date(2026, 12, 14)),
            WorkingLocation::Office
        );
        let counts = schedule.counts(date(2026, 12, 14), 7);
        assert_eq!(counts.office, 5);
        assert_eq!(counts.off, 2);
        assert!(counts.summary().contains("5 office"));
    }

    #[test]
    fn ooo_plan_policies() {
        let block = OutOfOffice {
            start: dt(2026, 12, 21, 0, 0),
            end: dt(2026, 12, 28, 0, 0),
            message: "Away for the holidays.".into(),
            delegate: Some("Sam".into()),
            policy: OooDeclinePolicy::DeclineNew,
        };
        assert!(block.validate().is_ok());
        assert!(block.contains(dt(2026, 12, 23, 10, 0)));
        let new_invite = plan_invite_during_ooo(
            std::slice::from_ref(&block),
            dt(2026, 12, 23, 10, 0),
            dt(2026, 12, 23, 11, 0),
            false,
        );
        assert_eq!(new_invite.decision, InviteDecision::Decline);
        let existing = plan_invite_during_ooo(
            std::slice::from_ref(&block),
            dt(2026, 12, 23, 10, 0),
            dt(2026, 12, 23, 11, 0),
            true,
        );
        assert_eq!(existing.decision, InviteDecision::AskUser);
        let outside = plan_invite_during_ooo(
            std::slice::from_ref(&block),
            dt(2026, 12, 29, 10, 0),
            dt(2026, 12, 29, 11, 0),
            false,
        );
        assert_eq!(outside.decision, InviteDecision::Acceptable);
        let draft = block.auto_reply_draft();
        assert!(draft.contains("Away for the holidays."));
        assert!(draft.contains("contact Sam"));
    }

    #[test]
    fn ooo_conflicts_lists_existing_meetings() {
        let store = store_with(vec![
            event(
                "e1",
                "Standup",
                dt(2026, 12, 23, 10, 0),
                dt(2026, 12, 23, 10, 30),
            ),
            event(
                "e2",
                "Later",
                dt(2026, 12, 30, 10, 0),
                dt(2026, 12, 30, 11, 0),
            ),
        ]);
        let block = OutOfOffice {
            start: dt(2026, 12, 21, 0, 0),
            end: dt(2026, 12, 28, 0, 0),
            message: String::new(),
            delegate: None,
            policy: OooDeclinePolicy::DeclineAll,
        };
        let conflicts = ooo_conflicts(&store, &[block]);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].0.title, "Standup");
    }

    fn focus_window() -> FocusWindow {
        FocusWindow {
            weekdays: [true, true, true, true, true, false, false],
            start_minute: 9 * 60,
            end_minute: 11 * 60,
            label: "Deep work".into(),
        }
    }

    #[test]
    fn focus_blocks_and_audit() {
        let windows = vec![focus_window()];
        let blocks = focus_blocks_between(&windows, date(2026, 12, 14), date(2026, 12, 21));
        assert_eq!(blocks.len(), 5);
        assert_eq!(blocks[0].start, dt(2026, 12, 14, 9, 0));
        let store = store_with(vec![
            event(
                "e1",
                "Intruder",
                dt(2026, 12, 14, 9, 30),
                dt(2026, 12, 14, 10, 0),
            ),
            event(
                "e2",
                "Overlap",
                dt(2026, 12, 14, 9, 45),
                dt(2026, 12, 14, 10, 15),
            ),
            event(
                "e3",
                "Outside",
                dt(2026, 12, 14, 13, 0),
                dt(2026, 12, 14, 14, 0),
            ),
        ]);
        let audit = audit_focus(&store, &windows, date(2026, 12, 14), date(2026, 12, 21));
        assert_eq!(audit.planned_minutes, 600);
        // 09:30-10:15 merged = 45 intruded minutes, not 30+30.
        assert_eq!(audit.intruded_minutes, 45);
        assert_eq!(audit.intrusions.len(), 2);
        assert_eq!(audit.protected_percent(), 92);
        assert!(audit.summary().contains("92% protected"));
        let next = next_focus_block(&windows, dt(2026, 12, 14, 12, 0)).unwrap();
        assert_eq!(next.start, dt(2026, 12, 15, 9, 0));
    }

    #[test]
    fn countdown_and_next_up() {
        let now = dt(2026, 12, 14, 9, 0);
        assert_eq!(countdown_label(now, dt(2026, 12, 14, 9, 25)), "in 25 min");
        assert_eq!(
            countdown_label(now, dt(2026, 12, 14, 11, 5)),
            "in 2 h 5 min"
        );
        assert!(countdown_label(now, dt(2026, 12, 15, 9, 0)).starts_with("tomorrow"));
        assert_eq!(countdown_label(now, dt(2026, 12, 17, 9, 0)), "in 3 days");
        assert_eq!(
            countdown_label(now, dt(2026, 12, 14, 8, 50)),
            "started 10 min ago"
        );
        let store = store_with(vec![
            event("e1", "Past", dt(2026, 12, 14, 7, 0), dt(2026, 12, 14, 8, 0)),
            event(
                "e2",
                "Next",
                dt(2026, 12, 14, 10, 0),
                dt(2026, 12, 14, 11, 0),
            ),
        ]);
        assert_eq!(next_up(&store, now).unwrap().title, "Next");
    }

    #[test]
    fn day_brief_merges_busy_and_reports_focus() {
        let store = store_with(vec![
            event("e1", "A", dt(2026, 12, 14, 9, 0), dt(2026, 12, 14, 10, 0)),
            event("e2", "B", dt(2026, 12, 14, 9, 30), dt(2026, 12, 14, 10, 30)),
            event("e3", "C", dt(2026, 12, 14, 13, 0), dt(2026, 12, 14, 14, 0)),
        ]);
        let profile = PresenceProfile {
            focus: vec![focus_window()],
            ..Default::default()
        };
        let brief = day_brief(&store, &profile, date(2026, 12, 14));
        assert_eq!(brief.event_count, 3);
        assert_eq!(brief.busy_minutes, 150);
        assert_eq!(brief.longest_gap_minutes, 150);
        assert_eq!(brief.focus_minutes, 120);
        assert_eq!(brief.location, WorkingLocation::Office);
        assert!(brief.summary.contains("Monday"));
    }

    #[test]
    fn presence_serialization_round_trips() {
        let mut profile = PresenceProfile::default();
        profile.locations.weekly[0] = WorkingLocation::Custom("Client | site".into());
        profile
            .locations
            .set_override(date(2026, 12, 25), WorkingLocation::Off);
        profile.out_of_office.push(OutOfOffice {
            start: dt(2026, 12, 21, 0, 0),
            end: dt(2026, 12, 28, 0, 0),
            message: "Away\nback soon | really".into(),
            delegate: Some("Sam".into()),
            policy: OooDeclinePolicy::NotifyOnly,
        });
        profile.focus.push(focus_window());
        let text = serialize_presence(&profile);
        let parsed = parse_presence(&text).unwrap();
        assert_eq!(parsed, profile);
        assert!(parse_presence("crabby-presence 99\n").is_err());
        assert!(parse_presence("crabby-presence 1\nbogus|x\n").is_err());
    }

    #[test]
    fn validation_rejects_bad_windows_and_blocks() {
        let bad_focus = FocusWindow {
            weekdays: [false; 7],
            start_minute: 600,
            end_minute: 500,
            label: String::new(),
        };
        assert!(bad_focus.validate().is_err());
        let bad_ooo = OutOfOffice {
            start: dt(2026, 12, 28, 0, 0),
            end: dt(2026, 12, 21, 0, 0),
            message: String::new(),
            delegate: None,
            policy: OooDeclinePolicy::DeclineNew,
        };
        assert!(bad_ooo.validate().is_err());
    }
}
