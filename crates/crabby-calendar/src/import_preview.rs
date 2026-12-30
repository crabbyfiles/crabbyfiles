//! Calendar Leap-29: ICS import dedupe + conflict resolution
//! preview. Before this module, `--ics` import merged by UID
//! silently; now every incoming component is classified
//! against the store first:
//!
//! * `New` — UID not present;
//! * `Duplicate` — same UID, same SEQUENCE, same content;
//! * `Updated` — same UID, higher SEQUENCE, changed content;
//! * `Conflicting` — same UID, changed content at the same or
//!   lower SEQUENCE (someone edited both copies).
//!
//! The user chooses per item (keep existing / replace / keep
//! both under a new UID) or in bulk; defaults are safe
//! (duplicate: keep existing, updated: replace, conflicting:
//! keep existing). Nothing is overwritten silently: applying
//! returns a report of exactly what changed.

use std::collections::{HashMap, HashSet};

use crate::caldav_sync::event_content_hash;
use crate::datetime::DateTime;
use crate::model::{Calendar, CalendarStore, Event};

/// Most incoming components one preview classifies.
pub const MAX_IMPORT_PREVIEW_ITEMS: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportClass {
    New,
    Duplicate,
    Updated,
    Conflicting,
}

impl ImportClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportClass::New => "new",
            ImportClass::Duplicate => "duplicate",
            ImportClass::Updated => "updated",
            ImportClass::Conflicting => "conflicting",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ImportClass::New => "New",
            ImportClass::Duplicate => "Duplicate",
            ImportClass::Updated => "Updated",
            ImportClass::Conflicting => "Conflicting",
        }
    }
    pub fn default_choice(self) -> ImportChoice {
        match self {
            ImportClass::New => ImportChoice::Replace,
            ImportClass::Duplicate => ImportChoice::KeepExisting,
            ImportClass::Updated => ImportChoice::Replace,
            ImportClass::Conflicting => ImportChoice::KeepExisting,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportChoice {
    KeepExisting,
    /// Insert (New) or overwrite the existing component.
    Replace,
    /// Keep both: incoming lands under a fresh UID.
    KeepBoth,
}

impl ImportChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportChoice::KeepExisting => "keep_existing",
            ImportChoice::Replace => "replace",
            ImportChoice::KeepBoth => "keep_both",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ImportChoice::KeepExisting => "Keep existing",
            ImportChoice::Replace => "Replace",
            ImportChoice::KeepBoth => "Keep both",
        }
    }
    pub fn next(self) -> ImportChoice {
        match self {
            ImportChoice::KeepExisting => ImportChoice::Replace,
            ImportChoice::Replace => ImportChoice::KeepBoth,
            ImportChoice::KeepBoth => ImportChoice::KeepExisting,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPreviewItem {
    pub uid: String,
    pub title: String,
    pub class: ImportClass,
    pub existing_sequence: Option<u32>,
    pub incoming_sequence: u32,
    pub existing_title: Option<String>,
    pub choice: ImportChoice,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportPreview {
    pub items: Vec<ImportPreviewItem>,
    pub new_count: usize,
    pub duplicate_count: usize,
    pub updated_count: usize,
    pub conflicting_count: usize,
    pub truncated: bool,
}

impl ImportPreview {
    pub fn summary(&self) -> String {
        format!(
            "{} new, {} duplicate, {} updated, {} conflicting; nothing is overwritten until you apply",
            self.new_count, self.duplicate_count, self.updated_count, self.conflicting_count
        )
    }
    /// Bulk choice: apply one choice to every item of a class
    /// (or all items when `class` is None).
    pub fn set_bulk_choice(&mut self, class: Option<ImportClass>, choice: ImportChoice) {
        for item in &mut self.items {
            if class.is_none() || class == Some(item.class) {
                // KeepBoth is meaningless for a brand-new UID;
                // it degrades to a plain insert.
                item.choice = if item.class == ImportClass::New && choice == ImportChoice::KeepBoth
                {
                    ImportChoice::Replace
                } else {
                    choice
                };
            }
        }
    }
}

fn content_hash(event: &Event) -> String {
    // Same dummy calendar both sides so the hash compares the
    // component, not which calendar it sits in.
    let dummy = Calendar::new("import-preview", "Import preview", "#000000");
    let mut probe = event.clone();
    probe.calendar_id = dummy.id.clone();
    event_content_hash(&dummy, &probe)
}

/// Classify incoming components against the store. Matching
/// is by UID + RECURRENCE-ID (an override matches its own
/// component, not the series master).
pub fn classify_import(store: &CalendarStore, incoming: &[Event]) -> ImportPreview {
    let mut preview = ImportPreview {
        truncated: incoming.len() > MAX_IMPORT_PREVIEW_ITEMS,
        ..ImportPreview::default()
    };
    // Index the store once by (UID, RECURRENCE-ID): a linear
    // find per incoming component is O(incoming x store),
    // which is seconds of CPU on a large store (the incoming
    // side alone may hold MAX_IMPORT_PREVIEW_ITEMS). First
    // entry wins, matching the old `iter().find(...)`.
    let mut by_key: HashMap<(&str, Option<DateTime>), &Event> =
        HashMap::with_capacity(store.events.len());
    for stored in &store.events {
        by_key
            .entry((stored.uid(), stored.recurrence_id))
            .or_insert(stored);
    }
    for event in incoming.iter().take(MAX_IMPORT_PREVIEW_ITEMS) {
        let existing = by_key.get(&(event.uid(), event.recurrence_id)).copied();
        let (class, detail) = match existing {
            None => (ImportClass::New, "UID not in the store".to_string()),
            Some(old) => {
                let same_content = content_hash(old) == content_hash(event);
                if same_content && old.sequence == event.sequence {
                    (
                        ImportClass::Duplicate,
                        "identical content and SEQUENCE".into(),
                    )
                } else if event.sequence > old.sequence {
                    (
                        ImportClass::Updated,
                        format!("SEQUENCE {} replaces {}", event.sequence, old.sequence),
                    )
                } else if same_content {
                    (
                        ImportClass::Duplicate,
                        "identical content (SEQUENCE differs only)".into(),
                    )
                } else {
                    (
                        ImportClass::Conflicting,
                        format!(
                            "content differs at SEQUENCE {} vs stored {}",
                            event.sequence, old.sequence
                        ),
                    )
                }
            }
        };
        match class {
            ImportClass::New => preview.new_count += 1,
            ImportClass::Duplicate => preview.duplicate_count += 1,
            ImportClass::Updated => preview.updated_count += 1,
            ImportClass::Conflicting => preview.conflicting_count += 1,
        }
        preview.items.push(ImportPreviewItem {
            uid: event.uid().to_string(),
            title: event.title.clone(),
            class,
            existing_sequence: existing.map(|e| e.sequence),
            incoming_sequence: event.sequence,
            existing_title: existing.map(|e| e.title.clone()),
            choice: class.default_choice(),
            detail,
        });
    }
    preview
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportApplyReport {
    pub inserted: usize,
    pub replaced: usize,
    pub kept_both: usize,
    pub skipped: usize,
    /// True when items past the preview cap (or a truncated
    /// preview) were not applied; they are also counted in
    /// `skipped`, never dropped silently.
    pub truncated: bool,
}

impl ImportApplyReport {
    pub fn summary(&self) -> String {
        let base = format!(
            "import applied: {} inserted, {} replaced, {} kept both, {} skipped",
            self.inserted, self.replaced, self.kept_both, self.skipped
        );
        if self.truncated {
            format!("{base} (truncated at the import cap)")
        } else {
            base
        }
    }
}

/// Apply the preview's choices to the store. Incoming events
/// land in `target_calendar_id`. KeepBoth mints a fresh UID
/// (`<uid>-copy-<n>`, collision-checked) and a fresh internal
/// id. The preview and incoming slice must align by index
/// (both from [`classify_import`] over the same slice).
pub fn apply_import(
    store: &mut CalendarStore,
    incoming: &[Event],
    preview: &ImportPreview,
    target_calendar_id: &str,
) -> ImportApplyReport {
    let mut report = ImportApplyReport::default();
    // Indexes over the store, maintained as events land, so
    // each incoming component is O(1) instead of a linear
    // scan of the whole store (KeepBoth also rescanned once
    // per candidate copy number). First position wins,
    // matching the old `iter().position(...)`; replacements
    // keep the stored id and the incoming UID/RECURRENCE-ID,
    // so no index entry changes on replace.
    let mut pos_by_key: HashMap<(String, Option<DateTime>), usize> =
        HashMap::with_capacity(store.events.len());
    let mut ids: HashSet<String> = HashSet::with_capacity(store.events.len());
    let mut uids: HashSet<String> = HashSet::with_capacity(store.events.len());
    for (pos, stored) in store.events.iter().enumerate() {
        pos_by_key
            .entry((stored.uid().to_string(), stored.recurrence_id))
            .or_insert(pos);
        ids.insert(stored.id.clone());
        uids.insert(stored.uid().to_string());
    }
    // Enforce the preview cap on apply too: a hand-built
    // preview/incoming pair must not insert unbounded
    // events past what classify_import would classify.
    // Excess (including a truncated preview's unclassified
    // tail) is counted as skipped and flagged, not dropped
    // silently.
    let paired = incoming.len().min(preview.items.len());
    let applied = paired.min(MAX_IMPORT_PREVIEW_ITEMS);
    let not_applied = incoming
        .len()
        .max(preview.items.len())
        .saturating_sub(applied);
    report.truncated = preview.truncated || not_applied > 0;
    report.skipped += not_applied;
    for (event, item) in incoming
        .iter()
        .zip(&preview.items)
        .take(MAX_IMPORT_PREVIEW_ITEMS)
    {
        match item.choice {
            ImportChoice::KeepExisting => report.skipped += 1,
            ImportChoice::Replace => {
                let mut fresh = event.clone();
                fresh.calendar_id = target_calendar_id.to_string();
                let key = (event.uid().to_string(), event.recurrence_id);
                if let Some(&pos) = pos_by_key.get(&key) {
                    // Preserve the stored internal id so local
                    // references (reminders, exceptions) hold.
                    fresh.id = store.events[pos].id.clone();
                    store.events[pos] = fresh;
                    report.replaced += 1;
                } else {
                    if ids.contains(&fresh.id) {
                        fresh.id = format!("{}-imported", fresh.id);
                    }
                    // Key by the landed event's UID: with an
                    // empty uid field it falls back to the id,
                    // which the collision rename just changed.
                    pos_by_key.insert(
                        (fresh.uid().to_string(), fresh.recurrence_id),
                        store.events.len(),
                    );
                    ids.insert(fresh.id.clone());
                    uids.insert(fresh.uid().to_string());
                    store.events.push(fresh);
                    report.inserted += 1;
                }
            }
            ImportChoice::KeepBoth => {
                let mut fresh = event.clone();
                fresh.calendar_id = target_calendar_id.to_string();
                let mut n = 1u32;
                loop {
                    let candidate = format!("{}-copy-{n}", event.uid());
                    if !uids.contains(&candidate) {
                        fresh.uid = candidate.clone();
                        fresh.id = candidate;
                        break;
                    }
                    n += 1;
                }
                pos_by_key
                    .entry((fresh.uid().to_string(), fresh.recurrence_id))
                    .or_insert(store.events.len());
                ids.insert(fresh.id.clone());
                uids.insert(fresh.uid().to_string());
                store.events.push(fresh);
                report.kept_both += 1;
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, DateTime};

    fn dt(h: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, 15).unwrap(), h, 0)
    }

    fn event(uid: &str, title: &str, sequence: u32) -> Event {
        let mut e = Event::new(uid, "personal", title, dt(9), dt(10));
        e.uid = uid.into();
        e.sequence = sequence;
        e
    }

    fn store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        store.events = vec![
            event("a@x", "Standup", 1),
            event("b@x", "Review", 2),
            event("c@x", "Planning", 3),
        ];
        store
    }

    #[test]
    fn classification_covers_all_four_classes() {
        let store = store();
        let incoming = vec![
            event("d@x", "New thing", 0),
            event("a@x", "Standup", 1),
            event("b@x", "Review (moved)", 3),
            event("c@x", "Planning (edited elsewhere)", 3),
        ];
        let preview = classify_import(&store, &incoming);
        assert_eq!(preview.new_count, 1);
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(preview.updated_count, 1);
        assert_eq!(preview.conflicting_count, 1);
        // Safe defaults.
        assert_eq!(preview.items[1].choice, ImportChoice::KeepExisting);
        assert_eq!(preview.items[2].choice, ImportChoice::Replace);
        assert_eq!(preview.items[3].choice, ImportChoice::KeepExisting);
    }

    #[test]
    fn apply_respects_choices_and_keep_both_mints_uid() {
        let mut store = store();
        let incoming = vec![
            event("d@x", "New thing", 0),
            event("b@x", "Review (moved)", 3),
            event("c@x", "Planning (edited elsewhere)", 3),
        ];
        let mut preview = classify_import(&store, &incoming);
        preview.items[2].choice = ImportChoice::KeepBoth;
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.inserted, 1);
        assert_eq!(report.replaced, 1);
        assert_eq!(report.kept_both, 1);
        assert!(store.events.iter().any(|e| e.uid() == "c@x-copy-1"));
        assert_eq!(
            store
                .events
                .iter()
                .find(|e| e.uid() == "b@x")
                .unwrap()
                .title,
            "Review (moved)"
        );
        // Original conflicting copy untouched.
        assert_eq!(
            store
                .events
                .iter()
                .find(|e| e.uid() == "c@x")
                .unwrap()
                .title,
            "Planning"
        );
    }

    #[test]
    fn duplicate_store_keys_match_first_entry_only() {
        // The indexed lookup must keep the old linear-find
        // semantics: with two stored components sharing a
        // UID + RECURRENCE-ID, classify and replace both see
        // the first, and the second is never touched.
        let mut store = store();
        store.events.push(event("b@x", "Review (shadow copy)", 9));
        let incoming = vec![event("b@x", "Review (moved)", 3)];
        let preview = classify_import(&store, &incoming);
        assert_eq!(preview.items[0].existing_sequence, Some(2));
        assert_eq!(preview.items[0].existing_title.as_deref(), Some("Review"));
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.replaced, 1);
        let titles: Vec<&str> = store
            .events
            .iter()
            .filter(|e| e.uid() == "b@x")
            .map(|e| e.title.as_str())
            .collect();
        assert_eq!(titles, ["Review (moved)", "Review (shadow copy)"]);
    }

    #[test]
    fn keep_both_skips_existing_and_freshly_minted_copies() {
        let mut store = store();
        store.events.push(event("c@x-copy-1", "Planning copy", 3));
        store.events.push(event("c@x-copy-2", "Planning copy", 3));
        let incoming = vec![
            event("c@x", "Planning (edited elsewhere)", 3),
            event("c@x", "Planning (edited again)", 4),
        ];
        let mut preview = classify_import(&store, &incoming);
        for item in &mut preview.items {
            item.choice = ImportChoice::KeepBoth;
        }
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.kept_both, 2);
        let uids: Vec<&str> = store.events.iter().map(|e| e.uid()).collect();
        assert!(uids.contains(&"c@x-copy-3"), "{uids:?}");
        assert!(uids.contains(&"c@x-copy-4"), "{uids:?}");
    }

    #[test]
    fn large_store_classify_and_apply_counts() {
        // Regression shape for the quadratic scan: thousands
        // of stored events against hundreds of incoming, half
        // matching stored UIDs (replace), half brand new.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        store.events = (0..2_000)
            .map(|i| event(&format!("stored-{i}@x"), "Stored", 1))
            .collect();
        let mut incoming: Vec<Event> = (0..250)
            .map(|i| event(&format!("stored-{i}@x"), "Stored (moved)", 2))
            .collect();
        incoming.extend((0..250).map(|i| event(&format!("incoming-{i}@x"), "Incoming", 1)));
        let preview = classify_import(&store, &incoming);
        assert_eq!(preview.updated_count, 250);
        assert_eq!(preview.new_count, 250);
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.replaced, 250);
        assert_eq!(report.inserted, 250);
        assert_eq!(store.events.len(), 2_250);
        assert_eq!(store.events[0].title, "Stored (moved)");
        assert_eq!(store.events[249].title, "Stored (moved)");
        assert_eq!(store.events[250].title, "Stored");
    }

    #[test]
    fn bulk_choice_and_lower_sequence_conflict() {
        let store = store();
        let incoming = vec![event("c@x", "Old edit", 1), event("a@x", "Standup", 1)];
        let mut preview = classify_import(&store, &incoming);
        assert_eq!(preview.items[0].class, ImportClass::Conflicting);
        preview.set_bulk_choice(None, ImportChoice::KeepExisting);
        assert!(preview
            .items
            .iter()
            .all(|i| i.choice == ImportChoice::KeepExisting));
    }

    #[test]
    fn apply_enforces_preview_cap() {
        let mut store = store();
        let incoming: Vec<Event> = (0..MAX_IMPORT_PREVIEW_ITEMS + 10)
            .map(|i| event(&format!("u{i}@x"), "Bulk", 0))
            .collect();
        // Hand-built preview past the classify cap.
        let preview = ImportPreview {
            items: incoming
                .iter()
                .map(|e| ImportPreviewItem {
                    uid: e.uid().to_string(),
                    title: e.title.clone(),
                    class: ImportClass::New,
                    existing_sequence: None,
                    incoming_sequence: 0,
                    existing_title: None,
                    choice: ImportChoice::Replace,
                    detail: String::new(),
                })
                .collect(),
            ..ImportPreview::default()
        };
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.inserted, MAX_IMPORT_PREVIEW_ITEMS);
        // Excess is reported, not dropped silently.
        assert!(report.truncated);
        assert_eq!(report.skipped, 10);
        assert!(
            report.summary().contains("truncated"),
            "{}",
            report.summary()
        );
        // A truncated classify preview reports its tail too:
        // 5010 incoming classify to 5000 items, apply inserts
        // 5000 and counts the other 10 skipped.
        let mut fresh_store = CalendarStore::new();
        fresh_store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        let preview = classify_import(&fresh_store, &incoming);
        assert!(preview.truncated);
        assert_eq!(preview.items.len(), MAX_IMPORT_PREVIEW_ITEMS);
        let report = apply_import(&mut fresh_store, &incoming, &preview, "personal");
        assert_eq!(report.inserted, MAX_IMPORT_PREVIEW_ITEMS);
        assert!(report.truncated);
        assert_eq!(report.skipped, 10);
    }
}
