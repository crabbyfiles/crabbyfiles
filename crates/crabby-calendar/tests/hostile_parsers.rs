//! Deterministic mutation-fuzz regression for public parsers that
//! consume untrusted input (ICS attachments, CalDAV/Graph bodies,
//! JSCalendar JSON, persisted store files). Fixed-seed xorshift
//! mutations of small valid seeds; every parser must return
//! Ok/Err/empty -- never panic, hang, or allocate without bound.
//! Offline evidence only; no real-server interop is claimed.

use crabby_calendar::alarm_ext::parse_extended_alarms;
use crabby_calendar::caldav::parse_multistatus;
use crabby_calendar::caldav_sync::parse_http_response;
use crabby_calendar::calendar_meta::{parse_calendar_meta, parse_document_meta};
use crabby_calendar::datetime::parse_offset_id;
use crabby_calendar::dav_auth::parse_challenges;
use crabby_calendar::graph::parse_json as parse_graph_json;
use crabby_calendar::graph::{parse_calendars, parse_graph_http_response};
use crabby_calendar::ics::{parse_ics, parse_ics_duration, parse_rrule, parse_vtimezone};
use crabby_calendar::itip::parse_itip;
use crabby_calendar::journal::parse_journal;
use crabby_calendar::jscalendar::{
    import_jscalendar, parse_duration, parse_json, parse_local_datetime, parse_recurrence_rule,
};
use crabby_calendar::oauth_vault::parse_token_response;
use crabby_calendar::participant::parse_participants;
use crabby_calendar::persist::{deserialize_store, deserialize_store_with_meta};
use crabby_calendar::presence::parse_presence;
use crabby_calendar::scheduling::parse_freebusy;
use crabby_calendar::sharing::parse_attendee_line;
use crabby_calendar::tasks::parse_tasks;
use crabby_calendar::vavailability::parse_vavailability;
use crabby_calendar::vtimezone::parse_utc_offset;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const TOKENS: &[&str] = &[
    "\r\n",
    "\n",
    ":",
    ";",
    "=",
    "\"",
    "<",
    ">",
    "[",
    "]",
    "{",
    "}",
    "\\",
    "/",
    "@",
    "999999999999999999999999",
    "-1",
    "0",
    "\u{0}",
    "ü",
    "İ",
    "BEGIN:VEVENT",
    "END:VCALENDAR",
    "RRULE:FREQ=SECONDLY;COUNT=999999999",
    "FREQ=YEARLY;BYWEEKNO=53;BYDAY=SU",
    "P999999999999W",
    "20261219T999999Z",
    "TZID=../../etc",
    "%2e%2e",
    "\t",
    " ",
    "..",
    "Z",
    "T",
    "*",
    "+",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
];

fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut s = seed.to_string();
    for _ in 0..1 + rng.below(4) {
        if s.is_empty() {
            s.push_str(TOKENS[rng.below(TOKENS.len())]);
            continue;
        }
        let boundaries: Vec<usize> = s.char_indices().map(|(i, _)| i).chain([s.len()]).collect();
        let at = boundaries[rng.below(boundaries.len())];
        match rng.below(5) {
            0 => s.truncate(at),
            1 => s.insert_str(at, TOKENS[rng.below(TOKENS.len())]),
            2 => {
                let end = boundaries[rng.below(boundaries.len())];
                let (lo, hi) = if at <= end { (at, end) } else { (end, at) };
                s.replace_range(lo..hi, "");
            }
            3 => {
                let end = boundaries[rng.below(boundaries.len())];
                let (lo, hi) = if at <= end { (at, end) } else { (end, at) };
                let chunk = s[lo..hi].to_string();
                if s.len() + chunk.len() <= 64 * 1024 {
                    let pos = boundaries[rng.below(boundaries.len())];
                    s.insert_str(pos, &chunk);
                }
            }
            _ => {
                if at < s.len() {
                    let ch_len = s[at..].chars().next().map_or(0, |c| c.len_utf8());
                    s.replace_range(at..at + ch_len, TOKENS[rng.below(TOKENS.len())]);
                }
            }
        }
        if s.len() > 64 * 1024 {
            s.truncate(64 * 1024);
            while !s.is_char_boundary(s.len()) {
                s.pop();
            }
        }
    }
    s
}

fn exercise<F: Fn(&str)>(seed: &str, rounds: usize, f: F) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.len() as u64);
    f(seed);
    for cut in (0..seed.len()).step_by(7) {
        if seed.is_char_boundary(cut) {
            f(&seed[..cut]);
        }
    }
    for _ in 0..rounds {
        f(&mutate(&mut rng, seed));
    }
}

const ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\nMETHOD:REQUEST\r\nX-WR-CALNAME:Work\r\nBEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\nBEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nRRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:evt-1@example.com\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;TZID=Custom/Zone:20261214T093000\r\nDTEND;TZID=Custom/Zone:20261214T094500\r\nSUMMARY:Standup ü\r\nORGANIZER;CN=Alice:mailto:alice@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@example.com\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=12\r\nEXDATE;TZID=Custom/Zone:20261223T093000\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nUID:todo-1@example.com\r\nSUMMARY:Ship it\r\nDUE:20261220T170000Z\r\nSTATUS:NEEDS-ACTION\r\nEND:VTODO\r\nBEGIN:VJOURNAL\r\nUID:j-1@example.com\r\nDTSTART;VALUE=DATE:20261219\r\nSUMMARY:Notes\r\nEND:VJOURNAL\r\nBEGIN:VFREEBUSY\r\nUID:fb-1@example.com\r\nDTSTAMP:20261201T120000Z\r\nFREEBUSY;FBTYPE=BUSY:20261214T093000Z/20261214T103000Z\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";

#[test]
fn ics_family_never_panics() {
    exercise(ICS, 900, |s| {
        let _ = parse_ics(s, "work", "Fallback", "#1E3A5F");
        let _ = parse_itip(s, "work");
        let _ = parse_journal(s, "work");
        let _ = parse_tasks(s, "work");
        let _ = parse_vavailability(s);
        let _ = parse_freebusy(s);
        let _ = parse_extended_alarms(s);
        let _ = parse_document_meta(s);
        let _ = parse_calendar_meta(s);
        let _ = parse_participants(s);
        let _ = parse_vtimezone(s);
        let _ = parse_presence(s);
        let _ = deserialize_store(s);
        let _ = deserialize_store_with_meta(s);
    });
    // Hostile recurrence shapes: parse must reject or bound them;
    // expansion caps are covered in model tests.
    for rule in [
        "FREQ=SECONDLY;COUNT=999999999999",
        "FREQ=DAILY;INTERVAL=999999999",
        "FREQ=YEARLY;BYYEARDAY=1,2,3;BYSETPOS=-999999",
        "FREQ=MONTHLY;BYDAY=99SU",
        "FREQ=WEEKLY;UNTIL=99991231T235959Z;COUNT=5",
    ] {
        let _ = parse_rrule(rule, 1);
    }
    // Multibyte chars straddling fixed DTSTART offsets in the
    // journal/task/availability datetime parsers.
    for doc in [
        "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\nUID:j\r\nDTSTART:20261\u{e9}14T09300\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t\r\nDUE:20261\u{e9}14T09300\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
    ] {
        let _ = parse_journal(doc, "work");
        let _ = parse_tasks(doc, "work");
        let _ = parse_vavailability(doc);
    }
    for dur in [
        "P999999999999999W",
        "-P999999999999999999DT999999999H",
        "PT999999999999999999S",
    ] {
        let _ = parse_ics_duration(dur);
        let _ = parse_duration(dur);
    }
}

#[test]
fn json_family_never_panics() {
    let seed = r#"{"@type":"Group","entries":[{"@type":"Event","uid":"e1","title":"Standup","start":"2026-12-19T09:30:00","duration":"PT30M","timeZone":"America/New_York","recurrenceRules":[{"frequency":"weekly","count":12,"byDay":[{"day":"mo"}]}]}]}"#;
    exercise(seed, 800, |s| {
        let _ = parse_json(s);
        let _ = import_jscalendar(s, "work");
        let _ = parse_token_response(s, 1_700_000_000);
        let _ = parse_local_datetime(s);
        let _ = parse_duration(s);
    });
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let _ = parse_json(&deep);
    let _ = import_jscalendar(&deep, "work");
    // Multibyte characters at fixed-offset positions.
    for s in [
        "2026-éé-19T09:30:00",
        "éééé-12-19T09:30:00",
        "2026-12-19T09:30:0é",
    ] {
        let _ = parse_local_datetime(s);
    }
}

#[test]
fn dav_and_http_never_panic() {
    let xml = "<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>/cal/e1.ics</d:href><d:propstat><d:prop><d:getetag>\"e1\"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:sync-token>tok-1</d:sync-token></d:multistatus>";
    exercise(xml, 700, |s| {
        let _ = parse_multistatus(s);
        let _ = parse_challenges(&[s.to_string()]);
    });
    let deep = format!("{}x{}", "<a>".repeat(50_000), "</a>".repeat(50_000));
    let _ = parse_multistatus(&deep);

    let seed: &[u8] =
        b"HTTP/1.1 207 Multi-Status\r\nContent-Length: 5\r\nETag: \"e1\"\r\n\r\nhello";
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..1200 {
        let mut buf = seed.to_vec();
        for _ in 0..1 + rng.below(6) {
            if buf.is_empty() {
                break;
            }
            let at = rng.below(buf.len());
            match rng.below(3) {
                0 => buf[at] ^= 1u8 << rng.below(8),
                1 => buf[at] = rng.next() as u8,
                _ => buf.truncate(at),
            }
        }
        let _ = parse_http_response(&buf);
        let _ = parse_graph_http_response(&buf);
    }
    // Claimed Content-Length far beyond the buffer.
    let _ =
        parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nx");
    let _ = parse_graph_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nx",
    );
}

#[test]
fn uncovered_parsers_never_panic() {
    // Second-wave coverage: offset/attendee line parsers and
    // the Graph/JSCalendar object parsers the first pass did
    // not reach.
    let seed = "UTC+05:30\r\n-0500\r\nATTENDEE;CN=Bob;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:bob@example.com\r\n";
    exercise(seed, 800, |s| {
        let _ = parse_offset_id(s);
        let _ = parse_utc_offset(s);
        let _ = parse_attendee_line(s);
    });
    // Multibyte "digits" of byte-length 4 and signed
    // components must be refused, not panic or wrap.
    assert_eq!(parse_offset_id("+\u{20ac}x"), None);
    assert_eq!(parse_offset_id("+-5:-30"), None);
    assert_eq!(parse_offset_id("+14:01"), None);
    assert_eq!(parse_offset_id("+14:00"), Some(840));
    assert_eq!(parse_offset_id("UTC-0400"), Some(-240));
    assert_eq!(parse_utc_offset("+\u{20ac}x"), None);

    let graph = r#"{"value":[{"id":"c1","name":"Work","isDefaultCalendar":true,"canEdit":true}]}"#;
    exercise(graph, 700, |s| {
        if let Ok(v) = parse_graph_json(s) {
            let _ = parse_calendars(&v);
        }
    });
    let rule = r#"{"frequency":"weekly","interval":2,"count":12,"byDay":[{"day":"mo","nthOfPeriod":1}],"byMonth":[1,12]}"#;
    exercise(rule, 700, |s| {
        if let Ok(v) = parse_json(s) {
            let mut losses = Vec::new();
            let _ = parse_recurrence_rule(&v, &mut losses);
        }
    });
    // Huge interval/count must error, not wrap to small u32s.
    for bad in [
        r#"{"frequency":"daily","interval":4294967297}"#,
        r#"{"frequency":"daily","count":4294967297}"#,
        r#"{"frequency":"daily","count":-1}"#,
    ] {
        let v = parse_json(bad).expect("json parses");
        let mut losses = Vec::new();
        assert!(parse_recurrence_rule(&v, &mut losses).is_err(), "{bad}");
    }
    // Out-of-range by* values are dropped with a loss note,
    // never wrapped (byHour 256 is not hour 0).
    let v = parse_json(
        r#"{"frequency":"daily","byHour":[9,256,-1],"byMonthDay":[0,32,-31],"byDay":[{"day":"mo","nthOfPeriod":300}]}"#,
    )
    .expect("json parses");
    let mut losses = Vec::new();
    let rule = parse_recurrence_rule(&v, &mut losses).expect("rule parses");
    assert_eq!(rule.by_hour, vec![9]);
    assert_eq!(rule.by_month_day, vec![-31]);
    assert!(
        rule.by_weekday.is_empty(),
        "bogus nthOfPeriod drops the entry, not just the ordinal"
    );
    assert_eq!(losses.len(), 3, "{losses:?}");
}

#[test]
fn datetime_extremes_saturate_never_wrap_or_panic() {
    use crabby_calendar::datetime::{Date, DateTime};
    // Extreme day/second/month offsets clamp to the representable
    // range instead of overflowing (debug panic) or wrapping to
    // a plausible different era (release).
    assert_eq!(Date::from_days(i64::MAX).year, i32::MAX);
    assert_eq!(Date::from_days(i64::MIN).year, i32::MIN);
    let d = Date::new(2026, 12, 19).expect("date");
    assert_eq!(d.add_days(i64::MAX).year, i32::MAX);
    assert_eq!(d.add_days(i64::MIN).year, i32::MIN);
    assert_eq!(d.add_months_clamped(i64::MAX).year, i32::MAX);
    assert_eq!(d.add_months_clamped(i64::MIN).year, i32::MIN);
    let dt = DateTime::from_epoch_seconds_utc(0);
    assert_eq!(dt.add_seconds(i64::MAX).date.year, i32::MAX);
    assert_eq!(dt.add_minutes(i64::MIN).date.year, i32::MIN);
    assert_eq!(
        DateTime::from_epoch_seconds_utc(i64::MAX).date.year,
        i32::MAX
    );
    // Ordinary arithmetic is unchanged.
    assert_eq!(d.add_days(1).iso(), "2026-12-20");
    assert_eq!(dt.add_minutes(90).iso(), "1970-01-01 01:30");
}
