//! Calendar Leap-4 (continued): journal entries (RFC 5545
//! `VJOURNAL`).
//!
//! `VJOURNAL` was the last named component gap: `VTODO` got a
//! model in Leap-3, but journal entries arriving over CalDAV or
//! in an imported `.ics` were still skipped. This module gives
//! them the same treatment as [`crate::tasks`]: bounded
//! parse/write inside a `VCALENDAR`, status
//! (`DRAFT`/`FINAL`/`CANCELLED`), multiple `DESCRIPTION`s (the
//! RFC allows several; each is a paragraph block), categories,
//! organizer/attendees/url/related-to, sequence and
//! created/modified stamps, date queries, full-text search, and
//! per-category counts. Unknown properties and nested
//! components are preserved verbatim in `extra` so a round-trip
//! never silently drops server data.
//!
//! Honest limits: entries are a library model — no GUI surface,
//! no CalDAV collection wiring for journal-only calendars, and
//! no real-server proof yet. Times are wall-clock in the
//! caller's frame, matching [`crate::tasks`]; a `TZID` parameter
//! is preserved in `extra`-adjacent form via `tzid` so export
//! does not silently relabel the zone.

use crate::datetime::{Date, DateTime};
use crate::ics::{escape_text, unescape_text};
use crate::textfold::LowercaseNeedle;

pub const MAX_JOURNAL_ENTRIES: usize = 4096;
pub const MAX_JOURNAL_TEXT: usize = 32_768;
pub const MAX_JOURNAL_EXTRA_LINES: usize = 64;
pub const MAX_JOURNAL_DESCRIPTIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalStatus {
    Draft,
    Final,
    Cancelled,
}

impl JournalStatus {
    pub fn ics_name(self) -> &'static str {
        match self {
            JournalStatus::Draft => "DRAFT",
            JournalStatus::Final => "FINAL",
            JournalStatus::Cancelled => "CANCELLED",
        }
    }
    pub fn from_ics_name(s: &str) -> Option<JournalStatus> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DRAFT" => Some(JournalStatus::Draft),
            "FINAL" => Some(JournalStatus::Final),
            "CANCELLED" => Some(JournalStatus::Cancelled),
            _ => None,
        }
    }
    pub fn is_visible(self) -> bool {
        self != JournalStatus::Cancelled
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct JournalEntry {
    pub uid: String,
    pub calendar_id: String,
    pub summary: String,
    /// One entry per `DESCRIPTION` property, in document order.
    pub descriptions: Vec<String>,
    pub status: JournalStatus,
    pub starts: Option<DateTime>,
    pub all_day: bool,
    /// `TZID` parameter on `DTSTART`, preserved verbatim.
    pub tzid: Option<String>,
    pub created: Option<DateTime>,
    pub last_modified: Option<DateTime>,
    pub sequence: u32,
    pub categories: Vec<String>,
    pub location: String,
    pub organizer: String,
    pub attendees: Vec<String>,
    pub url: String,
    /// `RELATED-TO` UIDs (e.g. the event/task an entry reflects on).
    pub related_to: Vec<String>,
    /// Unknown properties / nested components, verbatim lines.
    pub extra: Vec<String>,
}

impl JournalEntry {
    pub fn new(
        uid: impl Into<String>,
        calendar_id: impl Into<String>,
        summary: impl Into<String>,
        starts: DateTime,
    ) -> JournalEntry {
        JournalEntry {
            uid: uid.into(),
            calendar_id: calendar_id.into(),
            summary: summary.into(),
            descriptions: Vec::new(),
            status: JournalStatus::Draft,
            starts: Some(starts),
            all_day: false,
            tzid: None,
            created: None,
            last_modified: None,
            sequence: 0,
            categories: Vec::new(),
            location: String::new(),
            organizer: String::new(),
            attendees: Vec::new(),
            url: String::new(),
            related_to: Vec::new(),
            extra: Vec::new(),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.uid.trim().is_empty() {
            problems.push("journal uid is empty".into());
        }
        if self.summary.trim().is_empty() {
            problems.push("journal summary is empty".into());
        }
        if self.starts.is_none() {
            problems.push("journal entry has no DTSTART".into());
        }
        if self.descriptions.len() > MAX_JOURNAL_DESCRIPTIONS {
            problems.push("too many DESCRIPTION blocks".into());
        }
        if let (Some(created), Some(modified)) = (self.created, self.last_modified) {
            if modified < created {
                problems.push("last-modified before created".into());
            }
        }
        if !self.url.is_empty()
            && !self.url.starts_with("https://")
            && !self.url.starts_with("http://")
        {
            problems.push("journal url is not http(s)".into());
        }
        problems
    }

    /// Publish a draft: status FINAL, sequence bump, modified stamp.
    pub fn publish(&mut self, now: DateTime) {
        self.status = JournalStatus::Final;
        self.sequence = self.sequence.saturating_add(1);
        self.last_modified = Some(now);
        if self.created.is_none() {
            self.created = Some(now);
        }
    }

    pub fn cancel(&mut self, now: DateTime) {
        self.status = JournalStatus::Cancelled;
        self.sequence = self.sequence.saturating_add(1);
        self.last_modified = Some(now);
    }

    /// Append a paragraph block; bounded, empty blocks refused.
    pub fn add_description(&mut self, text: &str) -> bool {
        let text = text.trim();
        if text.is_empty() || self.descriptions.len() >= MAX_JOURNAL_DESCRIPTIONS {
            return false;
        }
        self.descriptions
            .push(text.chars().take(MAX_JOURNAL_TEXT).collect());
        true
    }

    pub fn word_count(&self) -> usize {
        self.summary.split_whitespace().count()
            + self
                .descriptions
                .iter()
                .map(|d| d.split_whitespace().count())
                .sum::<usize>()
    }

    /// First non-empty description line, truncated for list rows.
    pub fn excerpt(&self, max_chars: usize) -> String {
        // Stream at most max_chars + 1 mapped chars instead of
        // materialising (trim + newline-replace) and counting
        // a whole description that may be far over the cap.
        let source = self
            .descriptions
            .iter()
            .find(|d| !d.trim().is_empty())
            .map(|d| d.trim())
            .unwrap_or_default();
        let mut head = String::new();
        let mut head_chars = 0usize;
        let mut overflow = false;
        for ch in source.chars() {
            if head_chars > max_chars {
                overflow = true;
                break;
            }
            head.push(if ch == '\n' { ' ' } else { ch });
            head_chars += 1;
        }
        if !overflow && head_chars <= max_chars {
            head
        } else {
            let cut: String = head.chars().take(max_chars.saturating_sub(1)).collect();
            format!("{}…", cut.trim_end())
        }
    }

    fn matches_search(&self, needle: &LowercaseNeedle) -> bool {
        if needle.is_empty() {
            return false;
        }
        needle.matches(&self.summary)
            || self.descriptions.iter().any(|d| needle.matches(d))
            || self.categories.iter().any(|c| needle.matches(c))
            || needle.matches(&self.location)
    }
}

/// Newest first (undated last), cancelled excluded unless asked.
pub fn sorted_journal<'a>(
    entries: &'a [JournalEntry],
    include_cancelled: bool,
) -> Vec<&'a JournalEntry> {
    let mut out: Vec<&JournalEntry> = entries
        .iter()
        .filter(|e| include_cancelled || e.status.is_visible())
        .collect();
    // Cached key: the lowercased summary is built once per
    // entry, not twice per sort comparison.
    out.sort_by_cached_key(|e| {
        (
            std::cmp::Reverse(
                e.starts
                    .map(|d| d.epoch_seconds_as_utc())
                    .unwrap_or(i64::MIN),
            ),
            e.summary.to_lowercase(),
        )
    });
    out
}

pub fn journal_on<'a>(entries: &'a [JournalEntry], date: Date) -> Vec<&'a JournalEntry> {
    sorted_journal(entries, false)
        .into_iter()
        .filter(|e| e.starts.map(|d| d.date == date).unwrap_or(false))
        .collect()
}

/// Entries starting in `[from, to)`, newest first.
pub fn journal_between<'a>(
    entries: &'a [JournalEntry],
    from: DateTime,
    to: DateTime,
) -> Vec<&'a JournalEntry> {
    sorted_journal(entries, false)
        .into_iter()
        .filter(|e| e.starts.map(|d| d >= from && d < to).unwrap_or(false))
        .collect()
}

pub fn search_journal<'a>(entries: &'a [JournalEntry], query: &str) -> Vec<&'a JournalEntry> {
    // The needle folds once for the whole search, not once
    // per entry.
    let needle = LowercaseNeedle::new(query.trim().to_lowercase());
    sorted_journal(entries, false)
        .into_iter()
        .filter(|e| e.matches_search(&needle))
        .collect()
}

/// `(category, visible entry count)`, count-desc then name.
pub fn journal_category_counts(entries: &[JournalEntry]) -> Vec<(String, usize)> {
    // Hash index by ASCII-folded category (first spelling
    // wins, insertion order kept) instead of a linear
    // case-insensitive scan per category occurrence, which
    // was quadratic in distinct categories.
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for entry in entries.iter().filter(|e| e.status.is_visible()) {
        for cat in &entry.categories {
            match index.get(&cat.to_ascii_lowercase()) {
                Some(&i) => counts[i].1 += 1,
                None => {
                    index.insert(cat.to_ascii_lowercase(), counts.len());
                    counts.push((cat.clone(), 1));
                }
            }
        }
    }
    counts.sort_by_cached_key(|(name, count)| (std::cmp::Reverse(*count), name.to_lowercase()));
    counts
}

/// Consecutive-day writing streak ending on `today` (visible
/// entries only). A gap day breaks it; multiple entries a day
/// count once.
pub fn journal_streak_days(entries: &[JournalEntry], today: Date) -> u32 {
    let mut days: Vec<i64> = entries
        .iter()
        .filter(|e| e.status.is_visible())
        .filter_map(|e| e.starts.map(|d| d.date.to_days()))
        .collect();
    days.sort_unstable();
    days.dedup();
    let mut streak = 0u32;
    let mut expect = today.to_days();
    // Today may not have an entry yet; the streak then ends yesterday.
    // `days` is sorted+deduped: binary search, not a linear
    // scan per streak day (quadratic on a long journal).
    if days.binary_search(&expect).is_err() {
        expect -= 1;
    }
    while days.binary_search(&expect).is_ok() {
        streak += 1;
        expect -= 1;
    }
    streak
}

// ---------------- VJOURNAL parse / write ----------------

fn parse_ics_datetime(value: &str) -> Option<(DateTime, bool)> {
    let v = value.trim().trim_end_matches('Z');
    if v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()) {
        let date = Date::new(
            v[0..4].parse().ok()?,
            v[4..6].parse().ok()?,
            v[6..8].parse().ok()?,
        )?;
        return Some((DateTime::midnight(date), true));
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
        return Some((
            DateTime::new(
                date,
                crate::datetime::TimeOfDay {
                    hour: h,
                    minute: m,
                    second: s.min(59),
                },
            ),
            false,
        ));
    }
    None
}

fn format_ics_datetime(dt: DateTime, all_day: bool) -> String {
    if all_day {
        format!("{:04}{:02}{:02}", dt.date.year, dt.date.month, dt.date.day)
    } else {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}",
            dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
        )
    }
}

fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    // Bound total work: hostile documents cannot allocate a
    // line vector proportional to an unbounded input.
    for raw in text.lines().take(200_000) {
        let raw = if raw.len() > 65_536 {
            let mut end = 65_536;
            while !raw.is_char_boundary(end) {
                end -= 1;
            }
            &raw[..end]
        } else {
            raw
        };
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().unwrap();
            if last.len() < MAX_JOURNAL_TEXT * 2 {
                last.push_str(&raw[1..]);
            }
        } else {
            lines.push(raw.trim_end_matches('\r').to_string());
        }
    }
    lines
}

fn bounded(s: &str) -> String {
    s.chars().take(MAX_JOURNAL_TEXT).collect()
}

fn push_extra(entry: &mut JournalEntry, line: &str) {
    if entry.extra.len() < MAX_JOURNAL_EXTRA_LINES {
        entry.extra.push(bounded(line));
    }
}

/// Parse every `VJOURNAL` in a `VCALENDAR` (or a bare
/// `VJOURNAL`). Bounded; entries without UID+SUMMARY are
/// skipped, never half-imported.
pub fn parse_journal(text: &str, calendar_id: &str) -> Vec<JournalEntry> {
    let mut entries = Vec::new();
    let mut current: Option<JournalEntry> = None;
    let mut nested_depth = 0usize;
    for line in unfold(text) {
        let upper = line.to_ascii_uppercase();
        if upper == "BEGIN:VJOURNAL" {
            let mut e = JournalEntry::new(
                "",
                calendar_id,
                "",
                DateTime::midnight(Date::new(1970, 1, 1).unwrap()),
            );
            e.starts = None;
            current = Some(e);
            nested_depth = 0;
            continue;
        }
        if upper == "END:VJOURNAL" {
            if let Some(entry) = current.take() {
                if !entry.uid.trim().is_empty() && !entry.summary.trim().is_empty() {
                    entries.push(entry);
                    if entries.len() >= MAX_JOURNAL_ENTRIES {
                        break;
                    }
                }
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        if upper.starts_with("BEGIN:") {
            nested_depth += 1;
            push_extra(entry, &line);
            continue;
        }
        if upper.starts_with("END:") {
            nested_depth = nested_depth.saturating_sub(1);
            push_extra(entry, &line);
            continue;
        }
        if nested_depth > 0 {
            push_extra(entry, &line);
            continue;
        }
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        let mut parts = name_params.split(';');
        let name = parts.next().unwrap_or("").to_ascii_uppercase();
        let params: Vec<&str> = parts.collect();
        let value = value.trim();
        match name.as_str() {
            "UID" => entry.uid = bounded(value),
            "SUMMARY" => entry.summary = bounded(&unescape_text(value)),
            "DESCRIPTION" => {
                if entry.descriptions.len() < MAX_JOURNAL_DESCRIPTIONS {
                    entry.descriptions.push(bounded(&unescape_text(value)));
                }
            }
            "STATUS" => {
                if let Some(s) = JournalStatus::from_ics_name(value) {
                    entry.status = s;
                }
            }
            "DTSTART" => {
                if let Some((dt, all_day)) = parse_ics_datetime(value) {
                    entry.starts = Some(dt);
                    entry.all_day = all_day;
                }
                for param in &params {
                    if let Some(tzid) = param
                        .split_once('=')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("TZID"))
                        .map(|(_, v)| v.trim_matches('"'))
                    {
                        entry.tzid = Some(bounded(tzid));
                    }
                }
            }
            "CREATED" => entry.created = parse_ics_datetime(value).map(|(d, _)| d),
            "LAST-MODIFIED" => entry.last_modified = parse_ics_datetime(value).map(|(d, _)| d),
            "SEQUENCE" => {
                if let Ok(n) = value.parse::<u32>() {
                    entry.sequence = n;
                }
            }
            "CATEGORIES" => {
                entry.categories = value
                    .split(',')
                    .map(|c| bounded(&unescape_text(c.trim())))
                    .filter(|c| !c.is_empty())
                    .take(32)
                    .collect();
            }
            "LOCATION" => entry.location = bounded(&unescape_text(value)),
            "ORGANIZER" => entry.organizer = bounded(value),
            "ATTENDEE" => {
                if entry.attendees.len() < 128 {
                    entry.attendees.push(bounded(value));
                }
            }
            "URL" => entry.url = bounded(value),
            "RELATED-TO" => {
                if entry.related_to.len() < 32 {
                    entry.related_to.push(bounded(value));
                }
            }
            // DTSTAMP is regenerated by writers; preserving a
            // stale one verbatim would be wrong, dropping it is
            // the standard sync behaviour.
            "DTSTAMP" => {}
            _ => push_extra(entry, &line),
        }
    }
    entries
}

/// Serialize entries as a `VCALENDAR` of `VJOURNAL`s (CRLF,
/// escaped text, unknown properties re-emitted verbatim).
/// `dtstamp` is supplied by the caller (no hidden clock).
pub fn write_journal_ics(entries: &[JournalEntry], dtstamp: DateTime) -> String {
    let mut out =
        String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Calendar//EN\r\n");
    for entry in entries.iter().take(MAX_JOURNAL_ENTRIES) {
        out.push_str("BEGIN:VJOURNAL\r\n");
        out.push_str(&format!("UID:{}\r\n", escape_text(&entry.uid)));
        out.push_str(&format!(
            "DTSTAMP:{}Z\r\n",
            format_ics_datetime(dtstamp, false)
        ));
        if let Some(starts) = entry.starts {
            match (&entry.tzid, entry.all_day) {
                (Some(tzid), false) => out.push_str(&format!(
                    "DTSTART;TZID={}:{}\r\n",
                    tzid,
                    format_ics_datetime(starts, false)
                )),
                (_, true) => out.push_str(&format!(
                    "DTSTART;VALUE=DATE:{}\r\n",
                    format_ics_datetime(starts, true)
                )),
                _ => out.push_str(&format!(
                    "DTSTART:{}\r\n",
                    format_ics_datetime(starts, false)
                )),
            }
        }
        out.push_str(&format!("SUMMARY:{}\r\n", escape_text(&entry.summary)));
        for desc in &entry.descriptions {
            out.push_str(&format!("DESCRIPTION:{}\r\n", escape_text(desc)));
        }
        out.push_str(&format!("STATUS:{}\r\n", entry.status.ics_name()));
        if entry.sequence > 0 {
            out.push_str(&format!("SEQUENCE:{}\r\n", entry.sequence));
        }
        if let Some(created) = entry.created {
            out.push_str(&format!(
                "CREATED:{}Z\r\n",
                format_ics_datetime(created, false)
            ));
        }
        if let Some(modified) = entry.last_modified {
            out.push_str(&format!(
                "LAST-MODIFIED:{}Z\r\n",
                format_ics_datetime(modified, false)
            ));
        }
        if !entry.categories.is_empty() {
            let cats: Vec<String> = entry.categories.iter().map(|c| escape_text(c)).collect();
            out.push_str(&format!("CATEGORIES:{}\r\n", cats.join(",")));
        }
        if !entry.location.is_empty() {
            out.push_str(&format!("LOCATION:{}\r\n", escape_text(&entry.location)));
        }
        if !entry.organizer.is_empty() {
            out.push_str(&format!("ORGANIZER:{}\r\n", entry.organizer));
        }
        for attendee in &entry.attendees {
            out.push_str(&format!("ATTENDEE:{attendee}\r\n"));
        }
        if !entry.url.is_empty() {
            out.push_str(&format!("URL:{}\r\n", entry.url));
        }
        for related in &entry.related_to {
            out.push_str(&format!("RELATED-TO:{}\r\n", escape_text(related)));
        }
        for line in &entry.extra {
            out.push_str(line);
            out.push_str("\r\n");
        }
        out.push_str("END:VJOURNAL\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(y: i32, m: u32, d: u32, h: u32) -> DateTime {
        DateTime::at(Date::new(y, m, d).unwrap(), h, 0)
    }

    const DOC: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VJOURNAL\r\nUID:j1@example.com\r\nDTSTAMP:20261217T120000Z\r\n\
DTSTART;TZID=America/New_York:20261217T210000\r\n\
SUMMARY:Shipped Leap-3\\, finally\r\n\
DESCRIPTION:First paragraph with a folded\r\n  continuation line.\r\n\
DESCRIPTION:Second block.\r\n\
STATUS:FINAL\r\nSEQUENCE:2\r\nCATEGORIES:Work,Reflection\r\n\
LOCATION:Desk\r\nORGANIZER:mailto:me@example.com\r\n\
RELATED-TO:event-42\r\nX-CUSTOM-THING:keep-me\r\n\
BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n\
END:VJOURNAL\r\n\
BEGIN:VJOURNAL\r\nUID:j2@example.com\r\nDTSTART;VALUE=DATE:20261218\r\n\
SUMMARY:Morning pages\r\nSTATUS:DRAFT\r\nEND:VJOURNAL\r\n\
BEGIN:VJOURNAL\r\nSUMMARY:No uid, skipped\r\nEND:VJOURNAL\r\n\
END:VCALENDAR\r\n";

    #[test]
    fn parse_vjournal_full_surface() {
        let entries = parse_journal(DOC, "cal-1");
        assert_eq!(entries.len(), 2, "uid-less entry skipped");
        let e = &entries[0];
        assert_eq!(e.summary, "Shipped Leap-3, finally");
        assert_eq!(e.descriptions.len(), 2);
        assert!(e.descriptions[0].contains("folded continuation"));
        assert_eq!(e.status, JournalStatus::Final);
        assert_eq!(e.sequence, 2);
        assert_eq!(e.tzid.as_deref(), Some("America/New_York"));
        assert_eq!(e.categories, vec!["Work", "Reflection"]);
        assert_eq!(e.related_to, vec!["event-42"]);
        assert!(e.extra.iter().any(|l| l.contains("X-CUSTOM-THING")));
        assert!(e.extra.iter().any(|l| l.contains("BEGIN:VALARM")));
        assert!(entries[1].all_day);
        assert_eq!(entries[1].status, JournalStatus::Draft);
    }

    #[test]
    fn round_trip_preserves_unknown_and_tzid() {
        let entries = parse_journal(DOC, "cal-1");
        let written = write_journal_ics(&entries, dt(2026, 12, 18, 0));
        assert!(written.contains("DTSTART;TZID=America/New_York:20261217T210000"));
        assert!(written.contains("DTSTART;VALUE=DATE:20261218"));
        assert!(written.contains("X-CUSTOM-THING:keep-me"));
        assert!(written.contains("BEGIN:VALARM"));
        let again = parse_journal(&written, "cal-1");
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].summary, entries[0].summary);
        assert_eq!(again[0].descriptions, entries[0].descriptions);
        assert_eq!(again[0].extra, entries[0].extra);
        assert_eq!(again[1].starts, entries[1].starts);
    }

    #[test]
    fn lifecycle_publish_cancel_validate() {
        let mut e = JournalEntry::new("j", "cal", "Draft notes", dt(2026, 12, 17, 9));
        assert!(e.validate().is_empty());
        assert!(e.add_description("  Some thoughts.  "));
        assert!(!e.add_description("   "));
        e.publish(dt(2026, 12, 17, 10));
        assert_eq!(e.status, JournalStatus::Final);
        assert_eq!(e.sequence, 1);
        assert_eq!(e.created, Some(dt(2026, 12, 17, 10)));
        e.cancel(dt(2026, 12, 17, 11));
        assert!(!e.status.is_visible());
        let mut bad = JournalEntry::new("", "cal", "", dt(2026, 12, 17, 9));
        bad.url = "ftp://example.com".into();
        assert_eq!(bad.validate().len(), 3);
    }

    #[test]
    fn queries_search_categories_streak() {
        let mut entries = parse_journal(DOC, "cal-1");
        let mut third = JournalEntry::new("j3", "cal-1", "Reflection on work", dt(2026, 12, 16, 8));
        third.categories = vec!["work".into()];
        third.status = JournalStatus::Final;
        entries.push(third);
        let mut cancelled =
            JournalEntry::new("j4", "cal-1", "Reflection deleted", dt(2026, 12, 18, 8));
        cancelled.status = JournalStatus::Cancelled;
        entries.push(cancelled);

        assert_eq!(
            journal_on(&entries, Date::new(2026, 12, 17).unwrap()).len(),
            1
        );
        assert_eq!(
            journal_between(&entries, dt(2026, 12, 16, 0), dt(2026, 12, 18, 0)).len(),
            2
        );
        assert_eq!(search_journal(&entries, "REFLECTION").len(), 2);
        assert_eq!(search_journal(&entries, "second block").len(), 1);
        assert!(search_journal(&entries, "").is_empty());
        let counts = journal_category_counts(&entries);
        assert_eq!(counts[0], ("Work".to_string(), 2));
        // Entries on 16, 17, 18 Dec: streak of 3 ending 18th,
        // and still 3 on the 19th (today not yet written).
        assert_eq!(
            journal_streak_days(&entries, Date::new(2026, 12, 18).unwrap()),
            3
        );
        assert_eq!(
            journal_streak_days(&entries, Date::new(2026, 12, 19).unwrap()),
            3
        );
        assert_eq!(
            journal_streak_days(&entries, Date::new(2026, 12, 25).unwrap()),
            0
        );
        // Newest first, cancelled hidden by default.
        let sorted = sorted_journal(&entries, false);
        assert_eq!(sorted[0].uid, "j2@example.com");
        assert_eq!(sorted_journal(&entries, true).len(), 4);
    }

    #[test]
    fn excerpt_and_word_count() {
        let mut e = JournalEntry::new("j", "cal", "Two words", dt(2026, 12, 17, 9));
        e.add_description("alpha beta gamma delta epsilon zeta eta theta");
        assert_eq!(e.word_count(), 10);
        assert_eq!(
            e.excerpt(100),
            "alpha beta gamma delta epsilon zeta eta theta"
        );
        let short = e.excerpt(12);
        assert!(short.chars().count() <= 12 && short.ends_with('…'));
    }

    #[test]
    fn malformed_documents_never_panic() {
        for doc in [
            "",
            "BEGIN:VJOURNAL",
            "BEGIN:VJOURNAL\r\nUID:x\r\nSUMMARY:y\r\nDTSTART:garbage\r\nEND:VJOURNAL",
            "BEGIN:VJOURNAL\r\nUID:x\r\nSUMMARY:y\r\nDTSTART:20261340T250000\r\nEND:VJOURNAL",
            "not ics at all \u{1f600}",
        ] {
            let entries = parse_journal(doc, "cal");
            for e in &entries {
                let _ = write_journal_ics(std::slice::from_ref(e), dt(2026, 1, 1, 0));
            }
        }
        // Truncation sweep of the valid document.
        for cut in (0..DOC.len()).step_by(37) {
            let _ = parse_journal(&DOC[..cut], "cal");
        }
    }
}
