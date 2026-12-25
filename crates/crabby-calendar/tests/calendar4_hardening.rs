//! Calendar fourth-pass regression tests.
use crabby_calendar::alarm_ext::{write_extended_alarm, ExtendedAlarm};
use crabby_calendar::caldav::{parse_multistatus, ServerUrl};
use crabby_calendar::caldav_sync::parse_http_response;
use crabby_calendar::datetime::{Date, DateTime};
use crabby_calendar::graph::{merge_graph_fetch_full, GraphFetch};
use crabby_calendar::itip::{parse_itip, plan_itip, ProposalKind};
use crabby_calendar::model::{Calendar, CalendarStore, Event};
use crabby_calendar::oauth_vault::{
    is_invalid_grant, parse_http_response as parse_token_http, parse_token_response,
};
use crabby_calendar::sharing::{redact_event, SharePermission};

fn dt(d: u32, h: u32) -> DateTime {
    DateTime::at(Date::new(2026, 12, d).unwrap(), h, 0)
}

#[test]
fn caldav_hrefs_stay_on_origin_and_clean() {
    let base = ServerUrl::parse("https://dav.example.com/cal/").unwrap();
    assert!(base.resolve_href("https://evil.example/x.ics").is_err());
    assert!(base.resolve_href("http://127.0.0.1:2375/x.ics").is_err());
    assert!(base.resolve_href("/cal/x.ics\r\nInjected: 1").is_err());
    assert!(base.resolve_href("//evil.example/x.ics").is_err());
    assert!(base.resolve_href("/cal/x.ics?token=secret").is_err());
    assert!(!base.is_same_origin_url("https://dav.example.com.evil.example/cal/"));
    assert!(base.is_same_origin_url("https://dav.example.com/cal/x.ics"));
    assert!(ServerUrl::parse("https://dav.example.com:0/cal/").is_err());
    assert!(ServerUrl::parse("https://dav.example.com/cal path/").is_err());
    // Error text never echoes a credential-bearing href.
    let err = base
        .resolve_href("https://user:secret@evil.example/x.ics")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("secret"), "{err}");
}

#[test]
fn multistatus_propstat_404_is_not_deletion() {
    let xml = "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
        <d:response><d:href>/cal/a.ics</d:href>\
        <d:propstat><d:prop><d:getcontenttype/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>\
        <d:propstat><d:prop><d:getetag>\"e1\"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>\
        </d:response>\
        <d:response><d:href>/cal/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype></d:prop>\
        <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>";
    let parsed = parse_multistatus(xml).unwrap();
    assert_eq!(parsed.resources.len(), 2);
    assert!(!parsed.resources[0].deleted);
    assert!(parsed.resources[1].is_calendar);
}

#[test]
fn chunked_utf8_boundary_does_not_panic() {
    // "é" = 2 bytes split across chunks.
    let raw =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n";
    let resp = parse_http_response(raw).unwrap();
    assert_eq!(resp.body, "é");
    let body = parse_token_http(raw).unwrap();
    assert_eq!(body, "é");
}

#[test]
fn oauth_expiry_clamped_and_grant_code_exact() {
    let minted = parse_token_response(
        r#"{"access_token":"t","expires_in":9223372036854775807}"#,
        i64::MAX - 10,
    )
    .unwrap();
    assert!(minted.expires_at_unix <= i64::MAX);
    assert!(is_invalid_grant("OAuth token error: invalid_grant revoked"));
    assert!(!is_invalid_grant(
        "OAuth token error: temporarily_unavailable mentions invalid_grant in prose"
    ));
}

#[test]
fn itip_organizer_takeover_needs_review() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
    let mut local = Event::new("e1", "work", "Review", dt(21, 14), dt(21, 15));
    local.uid = "uid-1".into();
    local.organizer = "boss@example.com".into();
    local.sequence = 1;
    store.add_event(local);
    let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\n\
        UID:uid-1\r\nDTSTAMP:20261220T120000Z\r\nDTSTART:20261221T140000Z\r\n\
        DTEND:20261221T150000Z\r\nSUMMARY:Review\r\nSEQUENCE:9\r\n\
        ORGANIZER:mailto:attacker@evil.example\r\nSTATUS:CANCELLED\r\n\
        END:VEVENT\r\nEND:VCALENDAR\r\n";
    let message = parse_itip(doc, "work").unwrap();
    let proposals = plan_itip(
        &store,
        &message,
        &["me@example.com"],
        Some("attacker@evil.example"),
    );
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
}

#[test]
fn alarm_writer_cannot_inject_structure() {
    let alarm = ExtendedAlarm {
        action: "DISPLAY\r\nBEGIN:VEVENT".into(),
        trigger: Some("-PT15M\r\nSUMMARY:pwned".into()),
        unknown_properties: vec!["BEGIN:VEVENT".into(), "X-OK:1".into()],
        ..ExtendedAlarm::default()
    };
    let out = write_extended_alarm(&alarm);
    assert!(!out.contains("BEGIN:VEVENT"), "{out}");
    assert!(!out.contains("SUMMARY:pwned"), "{out}");
    assert!(out.contains("X-OK:1"));
}

#[test]
fn graph_partial_fetch_never_prunes() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("personal", "Personal", "#3b82f6"));
    let mut event = Event::new("graph:1", "personal", "Kept", dt(21, 14), dt(21, 15));
    event.uid = "graph:1".into();
    store.add_event(event);
    let fetch = GraphFetch::default(); // complete=false
    let report = merge_graph_fetch_full(&mut store, fetch, "personal", dt(20, 0), dt(28, 0));
    assert_eq!(report.removed, 0);
    assert_eq!(store.events.len(), 1);
}

#[test]
fn redacted_event_drops_partstats() {
    let mut event = Event::new("e1", "work", "Secret", dt(21, 14), dt(21, 15));
    event.attendees = vec!["alice@example.com".into()];
    event.attendee_partstats = vec![("alice@example.com".into(), "ACCEPTED".into())];
    let redacted = redact_event(&event, SharePermission::FreeBusyOnly);
    assert!(redacted.attendees.is_empty());
    assert!(redacted.attendee_partstats.is_empty());
    assert_eq!(redacted.title, "Busy");
}
