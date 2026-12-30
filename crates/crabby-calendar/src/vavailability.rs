//! Calendar Leap-15: availability documents (RFC 7953
//! `VAVAILABILITY` / `AVAILABLE`).
//!
//! Crabby Calendar could already plan around busy time
//! (free/busy, scheduling assistant, availability planner),
//! but it could not read or write the standard document that
//! says when someone *is* available: a `VAVAILABILITY`
//! component arriving in an `.ics` import or over CalDAV was
//! skipped as an unsupported component. This module gives it
//! a real model, following the tasks/journal pattern:
//!
//! - bounded, no-panic parse/write of `VAVAILABILITY` with
//!   nested `AVAILABLE` periods inside a `VCALENDAR` (or
//!   bare), `BUSYTYPE`, `PRIORITY`, organizer/categories/url,
//!   TZID preserved as written, unknown properties and nested
//!   components preserved verbatim in `extra`;
//! - recurrence on `AVAILABLE` periods (`RRULE`/`EXDATE`/
//!   `RDATE` through the same rule text and expansion engine
//!   as events, so the formats cannot drift);
//! - expansion to merged free spans in a range, clipped to
//!   the document's own `DTSTART`/`DTEND`/`DURATION` window,
//!   plus the busy complement (the gaps), `is_available_at`,
//!   next-available lookup, and validation diagnostics
//!   (inverted periods, overlaps, out-of-window periods);
//! - persistence: the store file carries the documents as one
//!   `meta-availability` record (see `persist`), and
//!   `parse_ics` surfaces them on `IcsImport::availability`
//!   instead of warning them away.
//!
//! Honest limits: times are wall-clock in the frame as written
//! (TZID is preserved and re-emitted, not converted — the same
//! frame discipline as tasks/journal); there is no GUI surface
//! or CalDAV availability-collection wiring yet, and no
//! real-server proof. A document with no `AVAILABLE` periods
//! means available for its whole window (RFC 7953 section
//! 3.1); with no window either, it carries no usable
//! availability and expansion is empty, never invented.

use crate::availability::{merge_time_spans, TimeSpan};
use crate::datetime::{Date, DateTime};
use crate::ics::{escape_text, format_rrule, parse_ics_duration, parse_rrule, unescape_text};
use crate::model::{Event, RecurrenceRule};
use crate::tasks::merge_recurrence_dates;

/// Bounds (Leap-2 discipline).
pub const MAX_AVAILABILITY_DOCS: usize = 256;
pub const MAX_AVAILABLE_PERIODS: usize = 1024;
pub const MAX_AVAILABILITY_TEXT: usize = 8192;
pub const MAX_AVAILABILITY_EXTRA_LINES: usize = 64;
pub const MAX_AVAILABILITY_DATES: usize = 1024;
pub const MAX_AVAILABILITY_SPANS: usize = 50_000;

/// RFC 7953 `BUSYTYPE`: how the *unavailable* time outside
/// the `AVAILABLE` periods reads in free/busy terms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BusyType {
    #[default]
    Busy,
    BusyUnavailable,
    BusyTentative,
}

impl BusyType {
    pub fn ics_name(self) -> &'static str {
        match self {
            BusyType::Busy => "BUSY",
            BusyType::BusyUnavailable => "BUSY-UNAVAILABLE",
            BusyType::BusyTentative => "BUSY-TENTATIVE",
        }
    }
    pub fn from_ics_name(s: &str) -> Option<BusyType> {
        match s.trim().to_ascii_uppercase().as_str() {
            "BUSY" => Some(BusyType::Busy),
            "BUSY-UNAVAILABLE" => Some(BusyType::BusyUnavailable),
            "BUSY-TENTATIVE" => Some(BusyType::BusyTentative),
            _ => None,
        }
    }
}

/// One `AVAILABLE` period: a (possibly recurring) span during
/// which the owner is available.
#[derive(Clone, Debug, PartialEq)]
pub struct AvailablePeriod {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start: DateTime,
    /// End as written (`DTEND`, or `start + DURATION`).
    pub end: DateTime,
    /// TZID as written on `DTSTART`, preserved verbatim.
    pub tzid: Option<String>,
    pub recurrence: Option<RecurrenceRule>,
    pub exdates: Vec<DateTime>,
    pub rdates: Vec<DateTime>,
    pub categories: Vec<String>,
    /// Unknown properties / nested components, verbatim.
    pub extra: Vec<String>,
}

impl AvailablePeriod {
    pub fn duration_seconds(&self) -> i64 {
        self.start.seconds_until(self.end)
    }
}

/// One `VAVAILABILITY` document.
#[derive(Clone, Debug, PartialEq)]
pub struct AvailabilityDoc {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub organizer: String,
    pub url: String,
    pub categories: Vec<String>,
    pub busy_type: BusyType,
    /// RFC 5545 priority 0..=9 (0 = undefined).
    pub priority: u8,
    /// Optional bounding window (`DTSTART` + `DTEND`/`DURATION`).
    pub window_start: Option<DateTime>,
    pub window_end: Option<DateTime>,
    pub tzid: Option<String>,
    pub periods: Vec<AvailablePeriod>,
    pub extra: Vec<String>,
}

impl AvailabilityDoc {
    pub fn new(uid: impl Into<String>) -> AvailabilityDoc {
        AvailabilityDoc {
            uid: uid.into(),
            summary: String::new(),
            description: String::new(),
            location: String::new(),
            organizer: String::new(),
            url: String::new(),
            categories: Vec::new(),
            busy_type: BusyType::Busy,
            priority: 0,
            window_start: None,
            window_end: None,
            tzid: None,
            periods: Vec::new(),
            extra: Vec::new(),
        }
    }

    /// Merged free spans inside `[range_start, range_end)`,
    /// clipped to the document window. Bounded; an inverted
    /// range yields nothing.
    pub fn free_spans(&self, range_start: DateTime, range_end: DateTime) -> Vec<TimeSpan> {
        if range_end <= range_start {
            return Vec::new();
        }
        let lo = self
            .window_start
            .map_or(range_start, |w| w.max(range_start));
        let hi = self.window_end.map_or(range_end, |w| w.min(range_end));
        if hi <= lo {
            return Vec::new();
        }
        if self.periods.is_empty() {
            // Whole-window availability needs a window; without
            // one there is nothing honest to expand.
            return if self.window_start.is_some() || self.window_end.is_some() {
                vec![TimeSpan { start: lo, end: hi }]
            } else {
                Vec::new()
            };
        }
        let mut spans: Vec<TimeSpan> = Vec::new();
        for period in &self.periods {
            if period.end <= period.start {
                continue;
            }
            let mut event = Event::new(
                period.uid.clone(),
                "availability",
                period.summary.clone(),
                period.start,
                period.end,
            );
            event.recurrence = period.recurrence.clone();
            event.exdates = period.exdates.clone();
            event.rdates = period.rdates.clone();
            for occ in event.occurrences_between(lo, hi) {
                let start = occ.start.max(lo);
                let end = occ.end.min(hi);
                if end > start {
                    spans.push(TimeSpan { start, end });
                    if spans.len() >= MAX_AVAILABILITY_SPANS {
                        return merge_time_spans(&spans);
                    }
                }
            }
        }
        merge_time_spans(&spans)
    }

    /// The busy complement: gaps between free spans inside the
    /// range (clipped to the document window). Empty when the
    /// document carries no usable availability, so a missing
    /// document never reads as "busy forever".
    pub fn busy_spans(&self, range_start: DateTime, range_end: DateTime) -> Vec<TimeSpan> {
        let free = self.free_spans(range_start, range_end);
        if free.is_empty() {
            return Vec::new();
        }
        let lo = self
            .window_start
            .map_or(range_start, |w| w.max(range_start));
        let hi = self.window_end.map_or(range_end, |w| w.min(range_end));
        let mut out = Vec::new();
        let mut cursor = lo;
        for span in &free {
            if span.start > cursor {
                out.push(TimeSpan {
                    start: cursor,
                    end: span.start,
                });
            }
            cursor = cursor.max(span.end);
        }
        if cursor < hi {
            out.push(TimeSpan {
                start: cursor,
                end: hi,
            });
        }
        out
    }

    pub fn is_available_at(&self, at: DateTime) -> bool {
        // Search a window around `at` wide enough to catch a
        // period that started earlier the same day; recurring
        // periods longer than a day still resolve because the
        // expansion range overlaps them.
        let lo = at.add_seconds(-7 * 86_400);
        let hi = at.add_seconds(1);
        self.free_spans(lo, hi)
            .iter()
            .any(|s| s.start <= at && at < s.end)
    }

    /// First free span starting at or after `from` (a span
    /// already in progress counts, returned whole from `from`
    /// clipped), searching up to `horizon_days` ahead.
    pub fn next_available(&self, from: DateTime, horizon_days: u32) -> Option<TimeSpan> {
        let hi = from.add_seconds(i64::from(horizon_days.min(3660)) * 86_400);
        self.free_spans(from.add_seconds(-7 * 86_400), hi)
            .into_iter()
            .find(|s| s.end > from)
            .map(|s| TimeSpan {
                start: s.start.max(from),
                end: s.end,
            })
    }

    pub fn available_minutes(&self, range_start: DateTime, range_end: DateTime) -> i64 {
        self.free_spans(range_start, range_end)
            .iter()
            .map(|s| s.minutes())
            .sum()
    }

    /// Diagnostics a human should see before trusting the
    /// document. Empty means clean.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.uid.trim().is_empty() {
            out.push("availability document has no UID".to_string());
        }
        if self.priority > 9 {
            out.push(format!("priority {} is outside 0..=9", self.priority));
        }
        if let (Some(start), Some(end)) = (self.window_start, self.window_end) {
            if end <= start {
                out.push("document window ends at or before it starts".to_string());
            }
        }
        if self.periods.is_empty() && self.window_start.is_none() && self.window_end.is_none() {
            out.push(
                "no AVAILABLE periods and no window: carries no usable availability".to_string(),
            );
        }
        for period in &self.periods {
            if period.end <= period.start {
                out.push(format!(
                    "AVAILABLE {:?} ends at or before it starts",
                    period.uid
                ));
            }
            if let Some(w) = self.window_start {
                if period.start < w {
                    out.push(format!(
                        "AVAILABLE {:?} starts before the document window",
                        period.uid
                    ));
                }
            }
            if let Some(w) = self.window_end {
                if period.end > w && period.recurrence.is_none() {
                    out.push(format!(
                        "AVAILABLE {:?} ends after the document window",
                        period.uid
                    ));
                }
            }
        }
        // Overlapping non-recurring periods are legal but worth
        // naming: expansion merges them.
        let mut plain: Vec<&AvailablePeriod> = self
            .periods
            .iter()
            .filter(|p| p.recurrence.is_none() && p.end > p.start)
            .collect();
        plain.sort_by_key(|p| p.start);
        for pair in plain.windows(2) {
            if pair[1].start < pair[0].end {
                out.push(format!(
                    "AVAILABLE {:?} overlaps {:?} (merged on expansion)",
                    pair[0].uid, pair[1].uid
                ));
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        format!(
            "availability {:?}: {} period(s), busy-type {}, priority {}",
            self.uid,
            self.periods.len(),
            self.busy_type.ics_name(),
            self.priority
        )
    }
}

/// Free spans from several documents combined (union), for a
/// person with more than one availability document.
pub fn combined_free_spans(
    docs: &[AvailabilityDoc],
    range_start: DateTime,
    range_end: DateTime,
) -> Vec<TimeSpan> {
    let mut spans = Vec::new();
    for doc in docs.iter().take(MAX_AVAILABILITY_DOCS) {
        spans.extend(doc.free_spans(range_start, range_end));
        if spans.len() >= MAX_AVAILABILITY_SPANS {
            break;
        }
    }
    merge_time_spans(&spans)
}

// ---------------- parse / write ----------------

fn bounded(s: &str) -> String {
    s.chars().take(MAX_AVAILABILITY_TEXT).collect()
}

fn parse_ics_datetime(value: &str) -> Option<DateTime> {
    let v = value.trim().trim_end_matches('Z');
    if v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()) {
        let date = Date::new(
            v[0..4].parse().ok()?,
            v[4..6].parse().ok()?,
            v[6..8].parse().ok()?,
        )?;
        return Some(DateTime::midnight(date));
    }
    if v.len() == 15
        && v.as_bytes()[8] == b'T'
        && v.bytes()
            .enumerate()
            .all(|(i, b)| i == 8 || b.is_ascii_digit())
    {
        let date = Date::new(
            v[0..4].parse().ok()?,
            v[4..6].parse().ok()?,
            v[6..8].parse().ok()?,
        )?;
        let (h, m, s) = (
            v[9..11].parse::<u32>().ok()?,
            v[11..13].parse::<u32>().ok()?,
            v[13..15].parse::<u32>().ok()?,
        );
        if h > 23 || m > 59 || s > 60 {
            return None;
        }
        return Some(DateTime::new(
            date,
            crate::datetime::TimeOfDay {
                hour: h,
                minute: m,
                second: s.min(59),
            },
        ));
    }
    None
}

fn format_ics_datetime(dt: DateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().unwrap();
            if last.len() < MAX_AVAILABILITY_TEXT * 2 {
                last.push_str(&raw[1..]);
            }
        } else {
            lines.push(raw.trim_end_matches('\r').to_string());
        }
        if lines.len() >= 100_000 {
            break;
        }
    }
    lines
}

fn tzid_param(name_params: &str) -> Option<String> {
    name_params.split(';').skip(1).find_map(|param| {
        let (k, v) = param.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("TZID") {
            let v = v.trim().trim_matches('"');
            // A TZID that could inject lines on re-emit is not
            // preserved; the wall time still parses.
            if !v.is_empty()
                && v.len() <= 128
                && !v.chars().any(|c| c.is_control() || c == ':' || c == ';')
            {
                Some(v.to_string())
            } else {
                None
            }
        } else {
            None
        }
    })
}

fn push_extra(extra: &mut Vec<String>, line: &str) {
    if extra.len() < MAX_AVAILABILITY_EXTRA_LINES {
        extra.push(bounded(line));
    }
}

struct PeriodBuilder {
    uid: String,
    summary: String,
    description: String,
    location: String,
    start: Option<DateTime>,
    end: Option<DateTime>,
    duration: Option<i64>,
    tzid: Option<String>,
    recurrence: Option<RecurrenceRule>,
    exdates: Vec<DateTime>,
    rdates: Vec<DateTime>,
    categories: Vec<String>,
    extra: Vec<String>,
}

impl PeriodBuilder {
    fn finish(self) -> Option<AvailablePeriod> {
        let start = self.start?;
        let end = match (self.end, self.duration) {
            (Some(end), _) => end,
            (None, Some(d)) if d > 0 => start.add_seconds(d),
            _ => return None,
        };
        if self.uid.trim().is_empty() {
            return None;
        }
        Some(AvailablePeriod {
            uid: self.uid,
            summary: self.summary,
            description: self.description,
            location: self.location,
            start,
            end,
            tzid: self.tzid,
            recurrence: self.recurrence,
            exdates: self.exdates,
            rdates: self.rdates,
            categories: self.categories,
            extra: self.extra,
        })
    }
}

/// Parse every `VAVAILABILITY` in a `VCALENDAR` document (or
/// bare). Bounded; documents without a UID and periods
/// without UID/DTSTART/DTEND-or-DURATION are skipped, never
/// half-imported.
pub fn parse_vavailability(text: &str) -> Vec<AvailabilityDoc> {
    let mut docs: Vec<AvailabilityDoc> = Vec::new();
    let mut doc: Option<AvailabilityDoc> = None;
    let mut doc_duration: Option<i64> = None;
    let mut period: Option<PeriodBuilder> = None;
    let mut nested_depth = 0usize;
    for line in unfold(text) {
        let upper = line.to_ascii_uppercase();
        match upper.as_str() {
            "BEGIN:VAVAILABILITY" => {
                doc = Some(AvailabilityDoc::new(""));
                doc_duration = None;
                period = None;
                nested_depth = 0;
                continue;
            }
            "END:VAVAILABILITY" => {
                if let Some(mut done) = doc.take() {
                    if done.window_end.is_none() {
                        if let (Some(start), Some(d)) = (done.window_start, doc_duration) {
                            if d > 0 {
                                done.window_end = Some(start.add_seconds(d));
                            }
                        }
                    }
                    if !done.uid.trim().is_empty() && docs.len() < MAX_AVAILABILITY_DOCS {
                        docs.push(done);
                    }
                }
                period = None;
                continue;
            }
            "BEGIN:AVAILABLE" if doc.is_some() => {
                period = Some(PeriodBuilder {
                    uid: String::new(),
                    summary: String::new(),
                    description: String::new(),
                    location: String::new(),
                    start: None,
                    end: None,
                    duration: None,
                    tzid: None,
                    recurrence: None,
                    exdates: Vec::new(),
                    rdates: Vec::new(),
                    categories: Vec::new(),
                    extra: Vec::new(),
                });
                nested_depth = 0;
                continue;
            }
            "END:AVAILABLE" => {
                if let (Some(builder), Some(doc)) = (period.take(), doc.as_mut()) {
                    if let Some(done) = builder.finish() {
                        if doc.periods.len() < MAX_AVAILABLE_PERIODS {
                            doc.periods.push(done);
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        let Some(doc_ref) = doc.as_mut() else {
            continue;
        };
        if upper.starts_with("BEGIN:") {
            nested_depth += 1;
            match period.as_mut() {
                Some(p) => push_extra(&mut p.extra, &line),
                None => push_extra(&mut doc_ref.extra, &line),
            }
            continue;
        }
        if upper.starts_with("END:") {
            nested_depth = nested_depth.saturating_sub(1);
            match period.as_mut() {
                Some(p) => push_extra(&mut p.extra, &line),
                None => push_extra(&mut doc_ref.extra, &line),
            }
            continue;
        }
        if nested_depth > 0 {
            match period.as_mut() {
                Some(p) => push_extra(&mut p.extra, &line),
                None => push_extra(&mut doc_ref.extra, &line),
            }
            continue;
        }
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        let name = name_params
            .split(';')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let value = value.trim();
        if let Some(p) = period.as_mut() {
            match name.as_str() {
                "UID" => p.uid = bounded(value),
                "SUMMARY" => p.summary = bounded(&unescape_text(value)),
                "DESCRIPTION" => p.description = bounded(&unescape_text(value)),
                "LOCATION" => p.location = bounded(&unescape_text(value)),
                "DTSTART" => {
                    p.start = parse_ics_datetime(value);
                    p.tzid = tzid_param(name_params);
                }
                "DTEND" => p.end = parse_ics_datetime(value),
                "DURATION" => p.duration = parse_ics_duration(value),
                "RRULE" => match parse_rrule(value, 0) {
                    Ok(rule) if p.recurrence.is_none() => p.recurrence = Some(rule),
                    _ => push_extra(&mut p.extra, &line),
                },
                "EXDATE" | "RDATE" => {
                    // Count before parsing (see tasks.rs):
                    // over-cap and unparseable lines both
                    // stay verbatim in `extra`, without
                    // materialising a hostile date list.
                    let over_cap = p.exdates.len() + p.rdates.len() + value.split(',').count()
                        > MAX_AVAILABILITY_DATES;
                    let parsed: Option<Vec<DateTime>> = if over_cap {
                        None
                    } else {
                        value
                            .split(',')
                            .map(|v| {
                                let start = v.trim().split('/').next().unwrap_or("");
                                parse_ics_datetime(start)
                            })
                            .collect()
                    };
                    match parsed {
                        Some(dates) => {
                            let target = if name == "EXDATE" {
                                &mut p.exdates
                            } else {
                                &mut p.rdates
                            };
                            merge_recurrence_dates(target, dates);
                        }
                        _ => push_extra(&mut p.extra, &line),
                    }
                }
                "CATEGORIES" => {
                    p.categories = value
                        .split(',')
                        .map(|c| bounded(&unescape_text(c.trim())))
                        .filter(|c| !c.is_empty())
                        .take(32)
                        .collect();
                }
                "DTSTAMP" | "CREATED" | "LAST-MODIFIED" | "SEQUENCE" => {}
                _ => push_extra(&mut p.extra, &line),
            }
            continue;
        }
        match name.as_str() {
            "UID" => doc_ref.uid = bounded(value),
            "SUMMARY" => doc_ref.summary = bounded(&unescape_text(value)),
            "DESCRIPTION" => doc_ref.description = bounded(&unescape_text(value)),
            "LOCATION" => doc_ref.location = bounded(&unescape_text(value)),
            "ORGANIZER" => doc_ref.organizer = bounded(value),
            "URL" => doc_ref.url = bounded(value),
            "BUSYTYPE" => {
                if let Some(bt) = BusyType::from_ics_name(value) {
                    doc_ref.busy_type = bt;
                } else {
                    push_extra(&mut doc_ref.extra, &line);
                }
            }
            "PRIORITY" => {
                if let Ok(n) = value.parse::<u8>() {
                    doc_ref.priority = n.min(9);
                }
            }
            "DTSTART" => {
                doc_ref.window_start = parse_ics_datetime(value);
                doc_ref.tzid = tzid_param(name_params);
            }
            "DTEND" => doc_ref.window_end = parse_ics_datetime(value),
            "DURATION" => doc_duration = parse_ics_duration(value),
            "CATEGORIES" => {
                doc_ref.categories = value
                    .split(',')
                    .map(|c| bounded(&unescape_text(c.trim())))
                    .filter(|c| !c.is_empty())
                    .take(32)
                    .collect();
            }
            "DTSTAMP" | "CREATED" | "LAST-MODIFIED" | "SEQUENCE" => {}
            _ => push_extra(&mut doc_ref.extra, &line),
        }
    }
    docs
}

fn write_text_prop(out: &mut String, name: &str, value: &str) {
    if !value.is_empty() {
        out.push_str(&format!("{name}:{}\r\n", escape_text(value)));
    }
}

fn write_dt_prop(out: &mut String, name: &str, dt: DateTime, tzid: Option<&str>) {
    match tzid {
        Some(tz) => out.push_str(&format!("{name};TZID={tz}:{}\r\n", format_ics_datetime(dt))),
        None => out.push_str(&format!("{name}:{}\r\n", format_ics_datetime(dt))),
    }
}

/// Serialize documents as a `VCALENDAR` of `VAVAILABILITY`
/// components (CRLF, escaped text, unknown properties
/// re-emitted verbatim). `dtstamp` is the caller's clock.
pub fn write_vavailability_ics(docs: &[AvailabilityDoc], dtstamp: DateTime) -> String {
    let mut out =
        String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Calendar//EN\r\n");
    for doc in docs.iter().take(MAX_AVAILABILITY_DOCS) {
        out.push_str("BEGIN:VAVAILABILITY\r\n");
        out.push_str(&format!("UID:{}\r\n", escape_text(&doc.uid)));
        out.push_str(&format!("DTSTAMP:{}\r\n", format_ics_datetime(dtstamp)));
        write_text_prop(&mut out, "SUMMARY", &doc.summary);
        write_text_prop(&mut out, "DESCRIPTION", &doc.description);
        write_text_prop(&mut out, "LOCATION", &doc.location);
        if !doc.organizer.is_empty() {
            // Organizer is a cal-address, not TEXT: emit as
            // written, but never let it inject a line.
            let safe: String = doc
                .organizer
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_AVAILABILITY_TEXT)
                .collect();
            out.push_str(&format!("ORGANIZER:{safe}\r\n"));
        }
        if !doc.url.is_empty() {
            let safe: String = doc
                .url
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_AVAILABILITY_TEXT)
                .collect();
            out.push_str(&format!("URL:{safe}\r\n"));
        }
        if doc.busy_type != BusyType::Busy {
            out.push_str(&format!("BUSYTYPE:{}\r\n", doc.busy_type.ics_name()));
        }
        if doc.priority > 0 {
            out.push_str(&format!("PRIORITY:{}\r\n", doc.priority.min(9)));
        }
        if let Some(start) = doc.window_start {
            write_dt_prop(&mut out, "DTSTART", start, doc.tzid.as_deref());
        }
        if let Some(end) = doc.window_end {
            write_dt_prop(&mut out, "DTEND", end, doc.tzid.as_deref());
        }
        if !doc.categories.is_empty() {
            let cats: Vec<String> = doc.categories.iter().map(|c| escape_text(c)).collect();
            out.push_str(&format!("CATEGORIES:{}\r\n", cats.join(",")));
        }
        for line in doc.extra.iter().take(MAX_AVAILABILITY_EXTRA_LINES) {
            out.push_str(line);
            out.push_str("\r\n");
        }
        for period in doc.periods.iter().take(MAX_AVAILABLE_PERIODS) {
            out.push_str("BEGIN:AVAILABLE\r\n");
            out.push_str(&format!("UID:{}\r\n", escape_text(&period.uid)));
            out.push_str(&format!("DTSTAMP:{}\r\n", format_ics_datetime(dtstamp)));
            write_text_prop(&mut out, "SUMMARY", &period.summary);
            write_text_prop(&mut out, "DESCRIPTION", &period.description);
            write_text_prop(&mut out, "LOCATION", &period.location);
            write_dt_prop(&mut out, "DTSTART", period.start, period.tzid.as_deref());
            write_dt_prop(&mut out, "DTEND", period.end, period.tzid.as_deref());
            if let Some(rule) = &period.recurrence {
                out.push_str(&format!("RRULE:{}\r\n", format_rrule(rule)));
            }
            if !period.exdates.is_empty() {
                let dates: Vec<String> = period
                    .exdates
                    .iter()
                    .map(|d| format_ics_datetime(*d))
                    .collect();
                out.push_str(&format!("EXDATE:{}\r\n", dates.join(",")));
            }
            if !period.rdates.is_empty() {
                let dates: Vec<String> = period
                    .rdates
                    .iter()
                    .map(|d| format_ics_datetime(*d))
                    .collect();
                out.push_str(&format!("RDATE:{}\r\n", dates.join(",")));
            }
            if !period.categories.is_empty() {
                let cats: Vec<String> = period.categories.iter().map(|c| escape_text(c)).collect();
                out.push_str(&format!("CATEGORIES:{}\r\n", cats.join(",")));
            }
            for line in period.extra.iter().take(MAX_AVAILABILITY_EXTRA_LINES) {
                out.push_str(line);
                out.push_str("\r\n");
            }
            out.push_str("END:AVAILABLE\r\n");
        }
        out.push_str("END:VAVAILABILITY\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(s: &str) -> DateTime {
        parse_ics_datetime(s).unwrap()
    }

    const DOC: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VAVAILABILITY\r\n\
        UID:avail-1\r\nDTSTAMP:20261201T000000Z\r\nSUMMARY:Work hours\r\n\
        BUSYTYPE:BUSY-UNAVAILABLE\r\nPRIORITY:5\r\n\
        DTSTART;TZID=America/New_York:20261201T000000\r\nDTEND;TZID=America/New_York:20270101T000000\r\n\
        X-CUSTOM:keep-me\r\n\
        BEGIN:AVAILABLE\r\nUID:avail-1-mon\r\nDTSTAMP:20261201T000000Z\r\n\
        SUMMARY:Weekdays\\, office\r\nDTSTART;TZID=America/New_York:20261207T090000\r\n\
        DURATION:PT8H\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\n\
        EXDATE:20261225T090000\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";

    #[test]
    fn chief0641_availability_exdate_dedupe_and_over_cap_extra() {
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\n\
            BEGIN:AVAILABLE\r\nUID:p1\r\nDTSTART:20261207T090000\r\n\
            DURATION:PT8H\r\n\
            EXDATE:20261203T090000,20261201T090000,20261203T090000\r\n\
            END:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
        let docs = parse_vavailability(doc);
        assert_eq!(docs[0].periods[0].exdates.len(), 2);
        assert!(docs[0].periods[0].exdates[0] < docs[0].periods[0].exdates[1]);
        let many = vec!["20261201T090000"; MAX_AVAILABILITY_DATES + 1].join(",");
        let doc = format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\n\
             BEGIN:AVAILABLE\r\nUID:p1\r\nDTSTART:20261207T090000\r\n\
             DURATION:PT8H\r\nEXDATE:{many}\r\n\
             END:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"
        );
        let docs = parse_vavailability(&doc);
        assert!(docs[0].periods[0].exdates.is_empty());
        assert!(
            docs[0].periods[0]
                .extra
                .iter()
                .any(|l| l.starts_with("EXDATE:")),
            "over-cap line verbatim in extra"
        );
    }

    #[test]
    fn chief0741_availability_exdate_many_duplicate_lines() {
        let mut doc = String::from(
            "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\n\
             BEGIN:AVAILABLE\r\nUID:p1\r\nDTSTART:20261207T090000\r\n\
             DURATION:PT8H\r\nEXDATE:20261203T090000,20261201T090000\r\n",
        );
        for _ in 0..5_000 {
            doc.push_str("EXDATE:20261201T090000,20261203T090000\r\n");
        }
        doc.push_str("RDATE:20261202T090000,20261202T090000\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n");
        let docs = parse_vavailability(&doc);
        let period = &docs[0].periods[0];
        assert_eq!(period.exdates.len(), 2);
        assert!(period.exdates[0] < period.exdates[1]);
        assert_eq!(period.rdates.len(), 1);
        assert!(period.extra.is_empty(), "{:?}", period.extra);
    }

    #[test]
    fn parses_rfc7953_document() {
        let docs = parse_vavailability(DOC);
        assert_eq!(docs.len(), 1);
        let doc = &docs[0];
        assert_eq!(doc.uid, "avail-1");
        assert_eq!(doc.busy_type, BusyType::BusyUnavailable);
        assert_eq!(doc.priority, 5);
        assert_eq!(doc.tzid.as_deref(), Some("America/New_York"));
        assert!(doc.extra.iter().any(|l| l.contains("X-CUSTOM")));
        assert_eq!(doc.periods.len(), 1);
        let p = &doc.periods[0];
        assert_eq!(p.summary, "Weekdays, office");
        assert_eq!(p.duration_seconds(), 8 * 3600);
        assert!(p.recurrence.is_some());
        assert_eq!(p.exdates.len(), 1);
        assert!(doc.validate().is_empty(), "{:?}", doc.validate());
    }

    #[test]
    fn expansion_weekdays_exdate_and_window_clip() {
        let doc = &parse_vavailability(DOC)[0];
        // Mon 2026-12-07 .. Mon 2026-12-14: five 9-17 spans.
        let spans = doc.free_spans(dt("20261207T000000"), dt("20261214T000000"));
        assert_eq!(spans.len(), 5);
        assert_eq!(spans[0].start, dt("20261207T090000"));
        assert_eq!(spans[0].end, dt("20261207T170000"));
        assert_eq!(
            doc.available_minutes(dt("20261207T000000"), dt("20261214T000000")),
            5 * 480
        );
        // Christmas 2026 is a Friday and EXDATE'd.
        let xmas = doc.free_spans(dt("20261225T000000"), dt("20261226T000000"));
        assert!(xmas.is_empty());
        // Window ends Jan 1: nothing after.
        assert!(doc
            .free_spans(dt("20270104T000000"), dt("20270111T000000"))
            .is_empty());
        assert!(doc.is_available_at(dt("20261207T100000")));
        assert!(!doc.is_available_at(dt("20261207T180000")));
        assert!(!doc.is_available_at(dt("20261212T100000"))); // Saturday
        let next = doc.next_available(dt("20261212T100000"), 7).unwrap();
        assert_eq!(next.start, dt("20261214T090000"));
    }

    #[test]
    fn busy_complement_and_whole_window() {
        let doc = &parse_vavailability(DOC)[0];
        let busy = doc.busy_spans(dt("20261207T000000"), dt("20261208T000000"));
        assert_eq!(busy.len(), 2);
        assert_eq!(busy[0].end, dt("20261207T090000"));
        assert_eq!(busy[1].start, dt("20261207T170000"));
        // No periods + window = available the whole window.
        let whole = parse_vavailability(
            "BEGIN:VAVAILABILITY\r\nUID:w\r\nDTSTART:20261201T090000\r\nDURATION:P5D\r\nEND:VAVAILABILITY\r\n",
        );
        assert_eq!(whole.len(), 1);
        assert_eq!(
            whole[0].free_spans(dt("20261201T000000"), dt("20261210T000000")),
            vec![TimeSpan {
                start: dt("20261201T090000"),
                end: dt("20261206T090000")
            }]
        );
        // No periods, no window: nothing invented.
        let empty = parse_vavailability("BEGIN:VAVAILABILITY\r\nUID:e\r\nEND:VAVAILABILITY\r\n");
        assert!(empty[0]
            .free_spans(dt("20261201T000000"), dt("20261210T000000"))
            .is_empty());
        assert!(!empty[0].validate().is_empty());
    }

    #[test]
    fn round_trip_preserves_model_and_extra() {
        let docs = parse_vavailability(DOC);
        let written = write_vavailability_ics(&docs, dt("20261202T000000"));
        let back = parse_vavailability(&written);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].uid, docs[0].uid);
        assert_eq!(back[0].busy_type, docs[0].busy_type);
        assert_eq!(back[0].periods[0].start, docs[0].periods[0].start);
        assert_eq!(back[0].periods[0].end, docs[0].periods[0].end);
        assert_eq!(back[0].periods[0].exdates, docs[0].periods[0].exdates);
        assert!(back[0].extra.iter().any(|l| l.contains("X-CUSTOM")));
        assert!(written.contains("BEGIN:AVAILABLE"));
    }

    #[test]
    fn malformed_documents_skipped_not_half_imported() {
        // No UID.
        assert!(
            parse_vavailability("BEGIN:VAVAILABILITY\r\nSUMMARY:x\r\nEND:VAVAILABILITY\r\n")
                .is_empty()
        );
        // Period without end/duration dropped; doc kept.
        let docs = parse_vavailability(
            "BEGIN:VAVAILABILITY\r\nUID:d\r\nBEGIN:AVAILABLE\r\nUID:p\r\nDTSTART:20261207T090000\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n",
        );
        assert_eq!(docs.len(), 1);
        assert!(docs[0].periods.is_empty());
        // Hostile input never panics.
        for s in [
            "",
            "BEGIN:VAVAILABILITY",
            "BEGIN:AVAILABLE\r\nDTSTART:99\r\n",
            "\u{1f980}",
        ] {
            let _ = parse_vavailability(s);
        }
        let long = format!(
            "BEGIN:VAVAILABILITY\r\nUID:{}\r\nEND:VAVAILABILITY\r\n",
            "x".repeat(50_000)
        );
        let docs = parse_vavailability(&long);
        assert_eq!(docs.len(), 1);
        assert!(docs[0].uid.chars().count() <= MAX_AVAILABILITY_TEXT);
    }

    #[test]
    fn validate_names_problems() {
        let mut doc = AvailabilityDoc::new("d");
        doc.periods.push(AvailablePeriod {
            uid: "p1".into(),
            summary: String::new(),
            description: String::new(),
            location: String::new(),
            start: dt("20261207T170000"),
            end: dt("20261207T090000"),
            tzid: None,
            recurrence: None,
            exdates: Vec::new(),
            rdates: Vec::new(),
            categories: Vec::new(),
            extra: Vec::new(),
        });
        let problems = doc.validate();
        assert!(problems.iter().any(|p| p.contains("ends at or before")));
        // Inverted period expands to nothing.
        assert!(doc
            .free_spans(dt("20261207T000000"), dt("20261208T000000"))
            .is_empty());
    }
}
