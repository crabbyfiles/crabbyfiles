//! Calendar fifth-pass regression tests.
use crabby_calendar::agent::{AgentApi, AgentPermissions};
use crabby_calendar::datetime::{Date, DateTime};
use crabby_calendar::demo::demo_store;
use crabby_calendar::ics::parse_ics;
use crabby_calendar::itip::{apply_proposal, parse_itip, plan_itip, ProposalKind};
use crabby_calendar::jscalendar::import_jscalendar;
use crabby_calendar::model::{Calendar, CalendarStore, Event, Frequency, RecurrenceRule};
use crabby_calendar::sharing::{ShareList, SharePermission};
use crabby_calendar::tasks::{
    plan_task_sync, task_resource_href, RemoteTaskResource, Task, TaskSyncAction, MAX_TASKS,
};

fn dt(d: u32, h: u32) -> DateTime {
    DateTime::at(Date::new(2026, 12, d).unwrap(), h, 0)
}

#[test]
fn always_confirm_agent_actions_refuse_unconfirmed() {
    // require_confirmation=false must not waive the actions
    // advertised as always-confirm.
    let perms = AgentPermissions {
        can_read: true,
        can_read_details: true,
        can_control: true,
        require_confirmation: false,
    };
    let mut api = AgentApi::new(demo_store(Date::new(2026, 12, 15).unwrap()), perms);
    let now = 1_797_422_400;
    let cal = api.store.calendars[0].id.clone();
    let event = api.store.events[0].id.clone();
    assert!(api
        .resource_book_apply("room-1", &event, now, now + 3600, false, false, now)
        .is_err());
    assert!(api
        .sharing_apply(&cal, "sam@example.com", "viewer", false, false, now)
        .is_err());
    assert!(api
        .invitee_create(&cal, "sam@example.com", "viewer", false, now)
        .is_err());
    assert!(api
        .event_attachment_add(&event, "notes", "file:///tmp/notes", false, now)
        .is_err());
    assert!(api
        .planner_move_apply(&event, 30, false, false, now)
        .is_err());
    assert!(api
        .reminder_escalation_apply(&event, 15, "dismiss", false, now)
        .is_err());
    assert!(api.focus_block_apply(&cal, now, 60, false, now).is_err());
    assert!(api.shares.grants().is_empty());
    // Owner is refused even confirmed, at every layer.
    assert!(api
        .sharing_apply(&cal, "sam@example.com", "owner", false, true, now)
        .is_err());
    assert!(api.shares.grants().is_empty());
    let mut shares = ShareList::new();
    assert!(!shares.grant(&cal, "sam@example.com", SharePermission::Owner, now, None));
    assert!(shares.grants().is_empty());
}

#[test]
fn ordinal_byday_rejected_outside_monthly_yearly() {
    for freq in ["DAILY", "WEEKLY", "HOURLY"] {
        let doc = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTART:20261215T090000\r\nDTEND:20261215T100000\r\nRRULE:FREQ={freq};BYDAY=2TU\r\nSUMMARY:T\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let import = parse_ics(&doc, "cal", "Cal", "#123456").unwrap();
        assert!(
            import.events[0].recurrence.is_none(),
            "{freq} ordinal BYDAY must not expand as every Tuesday"
        );
        assert!(
            import.warnings.iter().any(|w| w.contains("ordinal")),
            "{:?}",
            import.warnings
        );
    }
    let ok = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTART:20261215T090000\r\nDTEND:20261215T100000\r\nRRULE:FREQ=MONTHLY;BYDAY=2TU\r\nSUMMARY:T\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let import = parse_ics(ok, "cal", "Cal", "#123456").unwrap();
    assert!(import.events[0].recurrence.is_some());
    // JSCalendar: valid ordinal with weekly frequency errors;
    // a bogus ordinal drops the entry, never becomes weekly.
    assert!(import_jscalendar(
        r#"{"@type":"Event","uid":"j1","title":"T","start":"2026-12-15T09:00:00","recurrenceRules":[{"frequency":"weekly","byDay":[{"day":"tu","nthOfPeriod":2}]}]}"#,
        "cal",
    )
    .is_err());
}

#[test]
fn jscalendar_override_does_not_replace_master() {
    let json = r#"{"@type":"Group","entries":[
        {"@type":"Event","uid":"series-1","title":"Series","start":"2026-12-15T09:00:00","duration":"PT1H",
         "recurrenceRules":[{"frequency":"weekly","count":4}]},
        {"@type":"Event","uid":"series-1","title":"Moved","start":"2026-12-22T11:00:00","duration":"PT1H",
         "recurrenceId":"2026-12-22T09:00:00"}
    ]}"#;
    let report = import_jscalendar(json, "cal").unwrap();
    assert_eq!(report.events.len(), 2);
    assert_ne!(report.events[0].id, report.events[1].id);
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("cal", "Cal", "#123456"));
    for event in report.events {
        store.add_event(event);
    }
    assert_eq!(store.events.len(), 2, "master and override both survive");
}

#[test]
fn task_sync_cap_and_duplicates_never_plan_delete() {
    // Past the planning cap: known remote copy is a conflict,
    // not a DELETE.
    let mut local: Vec<Task> = (0..MAX_TASKS)
        .map(|i| Task::new(&format!("t-{i}"), "cal", "T"))
        .collect();
    local.push(Task::new("t-last", "cal", "Last"));
    let remote = vec![RemoteTaskResource {
        href: "/cal/t-last.ics".into(),
        etag: Some("\"e\"".into()),
        uid: Some("t-last".into()),
        content_hash: Some("h".into()),
    }];
    let known = vec![("t-last".to_string(), "h".to_string())];
    let plan = plan_task_sync("/cal", &local, &remote, &known);
    assert!(
        !plan
            .iter()
            .any(|a| matches!(a, TaskSyncAction::Delete { .. })),
        "{plan:?}"
    );
    assert!(plan
        .iter()
        .any(|a| matches!(a, TaskSyncAction::Conflict { uid, .. } if uid == "t-last")));

    // Duplicate local UID: conflict, no upload to a shared href.
    let dup = vec![
        Task::new("dup", "cal", "One"),
        Task::new("dup", "cal", "Two"),
    ];
    let plan = plan_task_sync("/cal", &dup, &[], &[]);
    assert_eq!(plan.len(), 1);
    assert!(matches!(plan[0], TaskSyncAction::Conflict { .. }));

    // Long UIDs sharing a 200-byte prefix get distinct hrefs.
    let a = format!("{}a", "x".repeat(220));
    let b = format!("{}b", "x".repeat(220));
    assert_ne!(
        task_resource_href("/cal", &a),
        task_resource_href("/cal", &b)
    );
}

#[test]
fn itip_foreign_organizer_exception_needs_review() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("cal", "Cal", "#123456"));
    let mut master = Event::new("series-1", "cal", "Series", dt(15, 9), dt(15, 10));
    master.uid = "series-1".into();
    master.organizer = "alice@example.com".into();
    let mut rule = RecurrenceRule::new(Frequency::Weekly);
    rule.count = Some(4);
    master.recurrence = Some(rule);
    store.add_event(master);
    let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:series-1\r\nRECURRENCE-ID:20261222T090000\r\nDTSTAMP:20261220T120000Z\r\nDTSTART:20261222T110000\r\nDTEND:20261222T120000\r\nSUMMARY:Hijacked\r\nSEQUENCE:1\r\nORGANIZER:mailto:bob@example.com\r\nATTENDEE:mailto:me@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let message = parse_itip(doc, "cal").unwrap();
    let proposals = plan_itip(
        &store,
        &message,
        &["me@example.com"],
        Some("bob@example.com"),
    );
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
    // And a Create proposal cannot duplicate UID+RECURRENCE-ID.
    let mut create = proposals[0].clone();
    create.kind = ProposalKind::Create;
    create.incoming.as_mut().unwrap().recurrence_id = None;
    assert!(apply_proposal(&mut store, &create, true).is_err());
}

#[test]
fn conflicts_scan_is_bounded_for_self_overlapping_series() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("cal", "Cal", "#123456"));
    let mut event = Event::new("s1", "cal", "Secondly", dt(15, 0), dt(17, 0));
    event.uid = "s1".into();
    event.recurrence = Some(RecurrenceRule::new(Frequency::Secondly));
    store.add_event(event);
    // 50k same-event occurrences all overlapping: no pairs,
    // and the examined-pair budget keeps this fast.
    let pairs = store.conflicts_between(dt(15, 0), dt(16, 0));
    assert!(pairs.is_empty());
}
