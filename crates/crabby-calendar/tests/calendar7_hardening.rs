//! Calendar seventh-pass pinning tests: semantics of the
//! allocation-free fold search, cached sort keys and
//! hash-indexed dedupe/merge paths must match the previous
//! allocating/linear implementations exactly.
use crabby_calendar::datetime::{Date, DateTime};
use crabby_calendar::graph::{merge_graph_fetch, GraphFetch};
use crabby_calendar::ics::parse_ics;
use crabby_calendar::journal::{
    journal_category_counts, journal_streak_days, search_journal, sorted_journal, JournalEntry,
};
use crabby_calendar::leap33::{search_events_filtered, EventFilter};
use crabby_calendar::model::{Calendar, CalendarStore, Event};
use crabby_calendar::sharing::attendees_of;
use crabby_calendar::tasks::{sorted_tasks, Task};

fn dt(day: u32, hour: u32) -> DateTime {
    DateTime::at(Date::new(2026, 12, day).unwrap(), hour, 0)
}

#[test]
fn journal_search_keeps_unicode_lowercase_semantics() {
    // Final sigma: "ΟΣ".to_lowercase() == "ος", not "οσ"; the
    // ASCII fast path must not change non-ASCII results.
    let mut greek = JournalEntry::new("j1", "cal", "ΟΣ report", dt(20, 9));
    greek.categories = vec!["Work".into()];
    let mut plain = JournalEntry::new("j2", "cal", "Weekly WORK notes", dt(21, 9));
    plain.descriptions = vec!["İstanbul trip".into()];
    let entries = vec![greek, plain];
    let hits: Vec<&str> = search_journal(&entries, "ος")
        .iter()
        .map(|e| e.uid.as_str())
        .collect();
    assert_eq!(hits, ["j1"]);
    assert!(search_journal(&entries, "οσ").is_empty());
    let hits: Vec<&str> = search_journal(&entries, "work")
        .iter()
        .map(|e| e.uid.as_str())
        .collect();
    assert_eq!(hits, ["j2", "j1"], "newest first, category match kept");
    let hits: Vec<&str> = search_journal(&entries, "i̇")
        .iter()
        .map(|e| e.uid.as_str())
        .collect();
    assert_eq!(hits, ["j2"]);
    assert!(search_journal(&entries, "   ").is_empty());
}

#[test]
fn journal_counts_streak_excerpt_and_sort_unchanged() {
    let mut a = JournalEntry::new("a", "cal", "banana", dt(20, 9));
    a.categories = vec!["Work".into(), "home".into()];
    a.descriptions = vec!["first line\nsecond line here".into()];
    let mut b = JournalEntry::new("b", "cal", "Apple", dt(20, 9));
    b.categories = vec!["WORK".into(), "Home".into(), "work".into()];
    let c = JournalEntry::new("c", "cal", "cherry", dt(19, 9));
    let entries = vec![a, b, c];
    // First spelling wins; count-desc then lowercase name.
    assert_eq!(
        journal_category_counts(&entries),
        vec![("Work".to_string(), 3), ("home".to_string(), 2)]
    );
    // Same start: lowercase summary order.
    let sorted: Vec<&str> = sorted_journal(&entries, false)
        .iter()
        .map(|e| e.uid.as_str())
        .collect();
    assert_eq!(sorted, ["b", "a", "c"]);
    assert_eq!(
        journal_streak_days(&entries, Date::new(2026, 12, 20).unwrap()),
        2
    );
    assert_eq!(
        journal_streak_days(&entries, Date::new(2026, 12, 21).unwrap()),
        2,
        "streak may end yesterday"
    );
    assert_eq!(
        journal_streak_days(&entries, Date::new(2026, 12, 25).unwrap()),
        0
    );
    assert_eq!(entries[0].excerpt(100), "first line second line here");
    assert_eq!(entries[0].excerpt(12), "first line…");
    assert_eq!(entries[0].excerpt(0), "…");
    assert_eq!(entries[1].excerpt(12), "");
}

#[test]
fn sorted_tasks_order_unchanged() {
    let now = dt(20, 12);
    let mut low = Task::new("t1", "cal", "zebra");
    low.priority = 9;
    let mut high = Task::new("t2", "cal", "Apple");
    high.priority = 1;
    let mut overdue = Task::new("t3", "cal", "middle");
    overdue.priority = 5;
    overdue.due = Some(dt(19, 9));
    let tasks = vec![low, high, overdue];
    let order: Vec<&str> = sorted_tasks(&tasks, now)
        .iter()
        .map(|t| t.uid.as_str())
        .collect();
    assert_eq!(order, ["t3", "t2", "t1"]);
}

#[test]
fn event_filter_ascii_fold_unchanged() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("cal", "Cal", "#123456"));
    let mut e1 = Event::new("e1", "cal", "Team Lunch", dt(20, 12), dt(20, 13));
    e1.location = "Café Central".into();
    e1.categories = vec!["Social".into()];
    e1.attendees = vec!["Maya@Example.com".into()];
    let e2 = Event::new("e2", "cal", "Focus", dt(20, 9), dt(20, 10));
    store.add_event(e1);
    store.add_event(e2);
    let filter = EventFilter {
        text: "  LUNCH ".into(),
        ..EventFilter::default()
    };
    let hits: Vec<&str> = search_events_filtered(&store, &filter, 50)
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(hits, ["e1"]);
    let filter = EventFilter {
        attendee: "maya@example".into(),
        category: "SOC".into(),
        location: "central".into(),
        ..EventFilter::default()
    };
    let hits: Vec<&str> = search_events_filtered(&store, &filter, 50)
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(hits, ["e1"]);
    let filter = EventFilter {
        text: "absent".into(),
        ..EventFilter::default()
    };
    assert!(search_events_filtered(&store, &filter, 50).is_empty());
}

#[test]
fn graph_merge_duplicates_and_tombstones_unchanged() {
    let mut store = CalendarStore::new();
    store.add_calendar(Calendar::new("cal", "Cal", "#123456"));
    store.add_event(Event::new("graph:1", "cal", "Old", dt(20, 9), dt(20, 10)));
    store.add_event(Event::new("graph:2", "cal", "Gone", dt(20, 9), dt(20, 10)));
    store.add_event(Event::new("local", "cal", "Kept", dt(20, 9), dt(20, 10)));
    let fetch = GraphFetch {
        events: vec![
            Event::new("graph:1", "cal", "New", dt(20, 9), dt(20, 10)),
            // Duplicate id in one fetch: second wins as update.
            Event::new("graph:1", "cal", "Newer", dt(20, 9), dt(20, 10)),
            Event::new("graph:3", "cal", "Added", dt(20, 9), dt(20, 10)),
            Event::new("graph:3", "cal", "Added", dt(20, 9), dt(20, 10)),
        ],
        // Duplicate tombstone counts once; unknown id ignored.
        removed_graph_ids: vec!["2".into(), "2".into(), "missing".into()],
        warnings: Vec::new(),
        pages: 1,
        complete: true,
        skipped_events: 0,
        delta_link: None,
    };
    let report = merge_graph_fetch(&mut store, fetch);
    assert_eq!(report.added, 1);
    assert_eq!(report.updated, 2);
    assert_eq!(report.unchanged, 1);
    assert_eq!(report.removed, 1);
    let titles: Vec<(&str, &str)> = store
        .events
        .iter()
        .map(|e| (e.id.as_str(), e.title.as_str()))
        .collect();
    assert_eq!(
        titles,
        [
            ("graph:1", "Newer"),
            ("local", "Kept"),
            ("graph:3", "Added")
        ]
    );
}

#[test]
fn attendees_of_dedupe_and_partstat_unchanged() {
    let mut event = Event::new("e1", "cal", "Meet", dt(20, 9), dt(20, 10));
    event.attendees = vec![
        "Maya@Example.com".into(),
        "mailto:maya@example.com".into(),
        "sam@example.com".into(),
    ];
    event.attendee_partstats = vec![
        ("MAYA@example.com".into(), "ACCEPTED".into()),
        ("maya@example.com".into(), "DECLINED".into()),
    ];
    let attendees = attendees_of(&event);
    assert_eq!(attendees.len(), 2);
    assert_eq!(attendees[0].address, "Maya@Example.com");
    assert_eq!(
        attendees[0].partstat,
        crabby_calendar::sharing::PartStat::Accepted,
        "first partstat wins"
    );
    assert_eq!(attendees[1].address, "sam@example.com");
}

#[test]
fn ics_import_dedupe_unchanged() {
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\n\
               DTSTART:20261220T090000Z\r\nDTEND:20261220T100000Z\r\nSUMMARY:Meet\r\n\
               SUMMARY:Duplicate summary\r\n\
               CATEGORIES:Work,Home,Work\r\nCATEGORIES:Home,Travel\r\n\
               ATTENDEE;PARTSTAT=ACCEPTED:mailto:maya@example.com\r\n\
               ATTENDEE;PARTSTAT=DECLINED:mailto:maya@example.com\r\n\
               ATTENDEE:mailto:sam@example.com\r\n\
               RRULE:FREQ=DAILY;UNTIL=20261225\r\n\
               END:VEVENT\r\nEND:VCALENDAR\r\n";
    let import = parse_ics(ics, "cal", "Cal", "#123456").unwrap();
    assert_eq!(import.events.len(), 1);
    let event = &import.events[0];
    assert_eq!(event.title, "Meet", "first SUMMARY wins");
    assert_eq!(event.categories, ["Work", "Home", "Travel"]);
    assert_eq!(event.attendees, ["maya@example.com", "sam@example.com"]);
    assert_eq!(
        event.attendee_partstats,
        [("maya@example.com".to_string(), "ACCEPTED".to_string())],
        "first partstat wins, case-insensitively"
    );
    assert!(
        import
            .warnings
            .iter()
            .any(|w| w.contains("duplicate SUMMARY")),
        "{:?}",
        import.warnings
    );
}
