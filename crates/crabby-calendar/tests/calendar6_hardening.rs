//! Calendar sixth-pass regression tests.
use crabby_calendar::agent::{AgentApi, AgentPermissions};
use crabby_calendar::caldav::{href_in_element, ServerUrl};
use crabby_calendar::caldav_schedule::{run_schedule_discovery, ScheduleDiscovery};
use crabby_calendar::caldav_sync::{CalDavResponse, CalDavTransport};
use crabby_calendar::conflict_planner::{audit_conflicts, ConflictPlannerConfig, PlannerEvent};
use crabby_calendar::datetime::{Date, DateTime, TimeZone, Weekday};
use crabby_calendar::ics::parse_ics;
use crabby_calendar::itip::{apply_proposal, parse_itip, plan_itip, ProposalKind};
use crabby_calendar::jscalendar::{export_jscalendar_group, import_jscalendar};
use crabby_calendar::model::{
    Calendar, CalendarStore, Event, EventStatus, Reminder, ReminderAction, ReminderRepeat,
    ReminderTrigger,
};
use crabby_calendar::oauth_vault::parse_https_url;
use crabby_calendar::reminders::ReminderEngine;
use crabby_calendar::tasks::Task;
use crabby_calendar::views::{plan_drag, year_view, DragMode};
use crabby_calendar::webcal::{refresh_subscription, WebCalSubscription};
use std::cell::RefCell;

fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
    DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
}

struct Mock {
    body: String,
    requests: RefCell<Vec<String>>,
}
impl CalDavTransport for Mock {
    fn send(
        &self,
        request: &crabby_calendar::caldav::CalDavRequest,
        _authorization: Option<&str>,
    ) -> Result<CalDavResponse, String> {
        self.requests.borrow_mut().push(request.url.clone());
        Ok(CalDavResponse {
            status: 200,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

#[test]
fn request_url_preserves_resource_path_and_query() {
    let url = ServerUrl::parse_request("https://dav.example.com/cal/event.ics?x=1").unwrap();
    assert_eq!(url.path, "/cal/event.ics?x=1");
    let collection = ServerUrl::parse("https://dav.example.com/cal").unwrap();
    assert_eq!(collection.path, "/cal/");
    assert!(ServerUrl::parse_request("https://dav.example.com/cal/e.ics#frag").is_err());
}

#[test]
fn discovery_href_is_scoped_to_property() {
    let xml = "<D:multistatus><D:response><D:href>/dav/</D:href><D:propstat><D:prop>\
               <D:current-user-principal><D:href>/principals/ada/</D:href></D:current-user-principal>\
               </D:prop></D:propstat></D:response></D:multistatus>";
    assert_eq!(
        href_in_element(xml, "current-user-principal").as_deref(),
        Some("/principals/ada/")
    );
    assert_eq!(href_in_element(xml, "calendar-home-set"), None);
}

#[test]
fn schedule_runner_refuses_off_origin_principal() {
    let base = ServerUrl::parse("https://dav.example.com/cal/").unwrap();
    let mock = Mock {
        body: String::new(),
        requests: RefCell::new(Vec::new()),
    };
    let err = run_schedule_discovery(
        &mock,
        "https://evil.example/principals/ada/",
        &base,
        Some("Basic secret"),
    )
    .unwrap_err();
    assert!(err.contains("off the configured origin"), "{err}");
    assert!(mock.requests.borrow().is_empty());
    let _ = ScheduleDiscovery::default();
}

#[test]
fn https_url_rejects_header_injection() {
    assert!(parse_https_url("https://graph.microsoft.com/v1.0/me\r\nX: y").is_err());
    assert!(parse_https_url("https://graph.microsoft.com/v1.0/me messages").is_err());
    assert!(parse_https_url("https://graph.microsoft.com/v1.0/me/calendars").is_ok());
}

#[test]
fn webcal_empty_feed_and_collision_keep_existing_events() {
    let empty = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n";
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("personal", "Personal", "#123456"));
    store.add_event(Event::new(
        "e1",
        "personal",
        "Mine",
        dt(2026, 12, 15, 9, 0),
        dt(2026, 12, 15, 10, 0),
    ));
    // Collision: subscription never synced into a nonempty calendar.
    let mut sub =
        WebCalSubscription::new("personal", "Feed", "https://example.com/feed.ics").unwrap();
    let mock = Mock {
        body: empty.into(),
        requests: RefCell::new(Vec::new()),
    };
    assert!(refresh_subscription(&mock, &mut sub, &mut store, "#123456", 100).is_err());
    assert_eq!(store.events.len(), 1);
    // Empty feed for a previously-synced nonempty subscription.
    sub.last_sync_unix = Some(50);
    sub.event_count = 1;
    assert!(refresh_subscription(&mock, &mut sub, &mut store, "#123456", 100).is_err());
    assert_eq!(store.events.len(), 1);
    assert_eq!(store.events[0].title, "Mine");
}

fn store_with_event() -> CalendarStore {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("work", "Work", "#123456"));
    let mut event = Event::new(
        "e1",
        "work",
        "Planning",
        dt(2026, 12, 15, 9, 0),
        dt(2026, 12, 15, 10, 0),
    );
    event.organizer = "ada@example.com".into();
    event.attendees = vec!["bob@example.com".into()];
    event.description = "zebraunicorn notes".into();
    store.add_event(event);
    store
}

#[test]
fn needs_review_reply_and_cancel_never_replace_event() {
    // Sender-mismatched REPLY.
    let reply = "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                 UID:e1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261215T090000\r\n\
                 DTEND:20261215T100000\r\nSUMMARY:Hijacked\r\nORGANIZER:mailto:ada@example.com\r\n\
                 ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let mut store = store_with_event();
    let message = parse_itip(reply, "work").unwrap();
    let proposals = plan_itip(
        &store,
        &message,
        &["ada@example.com"],
        Some("mallory@evil.example"),
    );
    assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
    assert!(apply_proposal(&mut store, &proposals[0], true).is_err());
    assert_eq!(store.events[0].title, "Planning");

    // Organizer-mismatched CANCEL: confirming marks cancelled
    // but keeps local content.
    let cancel = "BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                  UID:e1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261215T090000\r\n\
                  DTEND:20261215T100000\r\nSUMMARY:Hijacked\r\nORGANIZER:mailto:mallory@evil.example\r\n\
                  SEQUENCE:9\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let message = parse_itip(cancel, "work").unwrap();
    let proposals = plan_itip(&store, &message, &["ada@example.com"], None);
    assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
    apply_proposal(&mut store, &proposals[0], true).unwrap();
    assert_eq!(store.events[0].title, "Planning");
    assert_eq!(store.events[0].status, EventStatus::Cancelled);
}

#[test]
fn agent_details_redaction_and_id_allocation() {
    let perms = AgentPermissions {
        can_read: true,
        can_read_details: false,
        can_control: true,
        require_confirmation: false,
    };
    let mut api = AgentApi::new(store_with_event(), perms);
    let now = 1_797_422_400;
    // Description/attendee oracle closed without details.
    assert!(api
        .event_search_filter("zebraunicorn", "", "", "", now)
        .unwrap()
        .is_empty());
    assert!(api
        .event_search_filter("", "bob@", "", "", now)
        .unwrap()
        .is_empty());
    assert_eq!(
        api.event_search_filter("Planning", "", "", "", now)
            .unwrap()
            .len(),
        1
    );
    // Private feed URL redacted to origin.
    api.webcal_subscriptions.push(
        WebCalSubscription::new(
            "webcal-9",
            "Private",
            "https://example.com/private/token123/feed.ics",
        )
        .unwrap(),
    );
    let subs = api.webcal_subscriptions(now).unwrap();
    assert_eq!(subs[0].url, "https://example.com/");
    // Task uid allocation skips existing ids; ambiguous uid refuses.
    api.tasks
        .push(Task::new("task-2@crabby-calendar", "work", "Existing"));
    let added = api.add_task("work", "New", "", None, 0, true, now).unwrap();
    assert_ne!(added.uid, "task-2@crabby-calendar");
    api.tasks
        .push(Task::new("task-2@crabby-calendar", "work", "Duplicate"));
    assert!(api
        .delete_task("task-2@crabby-calendar", true, now)
        .is_err());
    assert_eq!(
        api.tasks
            .iter()
            .filter(|t| t.uid == "task-2@crabby-calendar")
            .count(),
        2
    );
}

#[test]
fn jscalendar_absolute_alert_converts_zone_and_roundtrips_repeat() {
    let mut event = Event::new(
        "e1",
        "work",
        "Planning",
        dt(2026, 12, 15, 9, 0),
        dt(2026, 12, 15, 10, 0),
    );
    event.reminders = vec![Reminder {
        trigger: ReminderTrigger::Absolute {
            at: dt(2026, 12, 15, 9, 0),
            timezone: TimeZone::named("America/New_York"),
        },
        action: ReminderAction::Audio,
        repeat: ReminderRepeat::new(2, 900),
    }];
    let json = export_jscalendar_group(&[event], "Work");
    // 09:00 EST = 14:00Z, not 09:00Z.
    assert!(json.contains("2026-12-15T14:00:00Z"), "{json}");
    let back = import_jscalendar(&json, "work").unwrap();
    let reminder = &back.events[0].reminders[0];
    assert_eq!(reminder.action, ReminderAction::Audio);
    assert_eq!(reminder.repeat, ReminderRepeat::new(2, 900));
    match &reminder.trigger {
        ReminderTrigger::Absolute { at, .. } => assert_eq!(*at, dt(2026, 12, 15, 14, 0)),
        other => panic!("expected absolute, got {other:?}"),
    }
    // Duplicate keys still rejected.
    assert!(import_jscalendar("{\"uid\":\"a\",\"uid\":\"b\"}", "work").is_err());
}

#[test]
fn byweekno_byyearday_does_not_spill_year() {
    let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:w1\r\n\
               DTSTART:20261228T090000\r\nDTEND:20261228T100000\r\n\
               RRULE:FREQ=YEARLY;BYWEEKNO=-1;BYYEARDAY=366\r\nSUMMARY:T\r\n\
               END:VEVENT\r\nEND:VCALENDAR\r\n";
    let import = parse_ics(doc, "cal", "Cal", "#123456").unwrap();
    let occs = import.events[0].occurrences_between(dt(2026, 1, 1, 0, 0), dt(2028, 1, 1, 0, 0));
    assert!(
        occs.iter()
            .all(|o| o.start.date.year != 2027 || o.start.date.month != 1),
        "spill occurrence: {occs:?}"
    );
}

#[test]
fn views_and_drag_do_not_panic_on_extremes() {
    let store = store_with_event();
    let view = year_view(
        &store,
        i32::MAX,
        Weekday::Mon,
        Date::new(2026, 12, 15).unwrap(),
        Date::new(2026, 12, 15).unwrap(),
    );
    assert_eq!(view.year, 9999);
    let plan = plan_drag(
        dt(2026, 12, 15, 21, 50),
        dt(2026, 12, 15, 22, 30),
        DragMode::ResizeEnd,
        Date::new(2026, 12, 15).unwrap(),
        22 * 60,
        6 * 60,
        22 * 60,
    );
    assert_eq!(plan.end, dt(2026, 12, 15, 22, 0));
}

#[test]
fn reminder_poll_window_bounded_and_duplicates_refused() {
    let text = "crabby-reminders\tv2\n\
                e1\t0\t-62135596800\t15\t0\tsnoozed\t9999999999\n";
    let engine = ReminderEngine::deserialize(text).unwrap();
    let now = dt(2026, 12, 15, 9, 0);
    assert!(engine.poll_window_start(now) >= now.add_days(-366));
    let dup = "crabby-reminders\tv2\n\
               e1\t100\t50\t15\t0\tfired\t60\n\
               e1\t100\t50\t15\t0\tdismissed\t0\n";
    assert!(ReminderEngine::deserialize(dup).is_err());
}

#[test]
fn subminute_overlap_is_a_conflict() {
    let mk = |id: &str, start: DateTime, end: DateTime| PlannerEvent {
        event_id: id.into(),
        calendar_id: "work".into(),
        title: id.into(),
        start,
        end,
        all_day: false,
        busy: true,
        status: EventStatus::Confirmed,
        movable: true,
    };
    let a = mk("a", dt(2026, 12, 15, 9, 0), dt(2026, 12, 15, 10, 0));
    let mut b_start = dt(2026, 12, 15, 9, 59);
    b_start.time.second = 45;
    let b = mk("b", b_start, dt(2026, 12, 15, 11, 0));
    let audit = audit_conflicts(&[a, b], &ConflictPlannerConfig::default());
    assert_eq!(audit.pairs.len(), 1);
    assert_eq!(audit.pairs[0].overlap_minutes, 1);
}
