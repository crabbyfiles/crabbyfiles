//! Leap-15: chrome editor state machine.
//!
//! The reading-list tags/notes editor backend (Leap-6) and the
//! tab-group rename/recolor backend (Leap-8) shipped without a
//! shell editor; GAPS.md carried both as owed UI. This module is
//! the shared, testable state behind the one modal editor dialog
//! the shell now draws for both surfaces: field values seeded
//! from the live model, focus movement, bounded text entry,
//! validation, and applying back through the existing backends
//! (`ReadingList::update`, `Session::rename_group` /
//! `set_group_color`) so every storage rule (cleaning, caps,
//! dedupe) stays in one place. Nothing here draws, fetches, or
//! touches disk; the shell owns pixels, keys, and persistence.

use crate::library::MAX_TITLE_CHARS;
use crate::reading_list::{ReadingItem, ReadingList, MAX_NOTE_CHARS, MAX_TAGS_PER_ITEM};
use crate::session::{GroupColor, Session, TabGroup, MAX_GROUP_NAME_CHARS};

/// What the open editor is editing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditorTarget {
    Reading(u64),
    Group(u64),
}

/// One editable text field. `key` is the i18n label key the
/// shell renders; `max_chars` bounds typing so a held key or a
/// huge paste can never grow the dialog state without limit
/// (the backends cap again on save).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorField {
    pub key: &'static str,
    pub value: String,
    pub max_chars: usize,
}

/// The open modal editor. `original` snapshots the seeded field
/// values (and color) so the shell can tell a no-op save from a
/// real change and label the status honestly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChromeEditor {
    pub target: EditorTarget,
    /// Context line under the heading (item URL, member count).
    pub subtitle: String,
    pub fields: Vec<EditorField>,
    pub focus: usize,
    /// Group editors only: the palette color being chosen.
    pub color: Option<GroupColor>,
    /// Validation / apply error shown in the dialog; cleared on
    /// the next edit so it never describes stale input.
    pub error: Option<String>,
    original: Vec<String>,
    original_color: Option<GroupColor>,
}

/// Tags field cap: every tag at its stored cap plus separators.
const MAX_TAGS_FIELD_CHARS: usize = MAX_TAGS_PER_ITEM * 50;

impl ChromeEditor {
    /// Editor for one reading-list item: title, tags (comma
    /// separated, as stored), note.
    pub fn for_reading(item: &ReadingItem) -> Self {
        let fields = vec![
            EditorField {
                key: "field_title",
                value: item.title.clone(),
                max_chars: MAX_TITLE_CHARS,
            },
            EditorField {
                key: "field_tags",
                value: item.tags.join(", "),
                max_chars: MAX_TAGS_FIELD_CHARS,
            },
            EditorField {
                key: "field_note",
                value: item.note.clone(),
                max_chars: MAX_NOTE_CHARS,
            },
        ];
        Self::new(
            EditorTarget::Reading(item.id),
            item.url.clone(),
            fields,
            None,
        )
    }

    /// Editor for one tab group: name plus the palette color.
    /// `members` is the live member count for the subtitle.
    pub fn for_group(group: &TabGroup, members: usize) -> Self {
        let fields = vec![EditorField {
            key: "field_group_name",
            value: group.name.clone(),
            max_chars: MAX_GROUP_NAME_CHARS,
        }];
        let subtitle = if members == 1 {
            "1 tab in this group".to_string()
        } else {
            format!("{members} tabs in this group")
        };
        Self::new(
            EditorTarget::Group(group.id),
            subtitle,
            fields,
            Some(group.color),
        )
    }

    fn new(
        target: EditorTarget,
        subtitle: String,
        fields: Vec<EditorField>,
        color: Option<GroupColor>,
    ) -> Self {
        let original = fields.iter().map(|f| f.value.clone()).collect();
        Self {
            target,
            subtitle,
            fields,
            focus: 0,
            color,
            error: None,
            original,
            original_color: color,
        }
    }

    pub fn is_group(&self) -> bool {
        matches!(self.target, EditorTarget::Group(_))
    }

    /// True when any field or the color differs from the seed.
    pub fn is_dirty(&self) -> bool {
        self.color != self.original_color
            || self
                .fields
                .iter()
                .zip(&self.original)
                .any(|(f, o)| &f.value != o)
    }

    /// Append typed text to the focused field. Control
    /// characters (including newlines: every field is one line)
    /// are dropped, and the field cap is enforced by character,
    /// never splitting a multi-byte character.
    pub fn type_text(&mut self, text: &str) {
        let Some(field) = self.fields.get_mut(self.focus) else {
            return;
        };
        let mut room = field.max_chars.saturating_sub(field.value.chars().count());
        for c in text.chars() {
            if room == 0 {
                break;
            }
            if c.is_control() {
                continue;
            }
            field.value.push(c);
            room -= 1;
        }
        self.error = None;
    }

    pub fn backspace(&mut self) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            field.value.pop();
        }
        self.error = None;
    }

    /// Move focus to the next field, wrapping. With one field
    /// (group editor) focus stays put.
    pub fn focus_next(&mut self) {
        if !self.fields.is_empty() {
            self.focus = self.focus.saturating_add(1) % self.fields.len(); // chief1111
        }
    }

    pub fn focus_prev(&mut self) {
        if !self.fields.is_empty() {
            self.focus =
                (self.focus % self.fields.len() + self.fields.len() - 1) % self.fields.len();
            // chief1111
        }
    }

    /// Focus field `index` (a click). False when out of range,
    /// so a stale hit rect can never panic or misfocus.
    pub fn set_focus(&mut self, index: usize) -> bool {
        if index < self.fields.len() {
            self.focus = index;
            true
        } else {
            false
        }
    }

    pub fn set_color(&mut self, color: GroupColor) {
        if self.color.is_some() {
            self.color = Some(color);
            self.error = None;
        }
    }

    fn field_value(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    /// Save a reading editor through `ReadingList::update`.
    /// Returns the status line on success; on failure the error
    /// is also stored in the dialog and nothing is written
    /// (validation runs before the backend call, so a refused
    /// title cannot half-apply tags/note).
    pub fn apply_reading(&mut self, list: &mut ReadingList) -> Result<String, String> {
        let EditorTarget::Reading(id) = self.target else {
            return Err("This editor is not for a reading-list item".into());
        };
        let title = self.field_value("field_title").trim().to_string();
        if title.is_empty() {
            let msg = "Title cannot be empty; the item keeps its current title".to_string();
            self.error = Some(msg.clone());
            return Err(msg);
        }
        let tags = parse_tags(self.field_value("field_tags"));
        let tag_refs: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
        let note = self.field_value("field_note").to_string();
        if !list.update(id, Some(&title), Some(&tag_refs), Some(&note)) {
            let msg = "That reading-list item no longer exists; nothing was saved".to_string();
            self.error = Some(msg.clone());
            return Err(msg);
        }
        Ok(if self.is_dirty() {
            format!("Saved changes to \"{title}\"")
        } else {
            format!("\"{title}\" unchanged")
        })
    }

    /// Save a group editor through the session backend. An
    /// empty name is allowed (the chip then shows the color
    /// label, as for auto-created groups).
    pub fn apply_group(&mut self, session: &mut Session) -> Result<String, String> {
        let EditorTarget::Group(id) = self.target else {
            return Err("This editor is not for a tab group".into());
        };
        // Existence first, so a vanished group cannot half-apply
        // (rename landing before a refused recolor).
        if session.group(id).is_none() {
            let msg = "That tab group no longer exists; nothing was saved".to_string();
            self.error = Some(msg.clone());
            return Err(msg);
        }
        let name = self.field_value("field_group_name").to_string();
        let renamed = session.rename_group(id, &name);
        let recolored = match self.color {
            Some(color) => session.set_group_color(id, color),
            None => true,
        };
        if !renamed || !recolored {
            let msg = "That tab group no longer exists; nothing was saved".to_string();
            self.error = Some(msg.clone());
            return Err(msg);
        }
        let label = session
            .group(id)
            .map(|g| g.label())
            .unwrap_or_else(|| name.clone());
        Ok(if self.is_dirty() {
            format!("Tab group saved: {label}")
        } else {
            format!("Tab group unchanged: {label}")
        })
    }
}

/// Parse the tags field: comma-separated, whitespace trimmed, a
/// leading `#` is display syntax and dropped, empties skipped.
/// Case folding, dedupe, and caps stay with the reading-list
/// backend (`clean_tags`), so what the editor shows after a
/// save is exactly what storage kept.
pub fn parse_tags(text: &str) -> Vec<String> {
    text.split(',')
        .map(|t| t.trim().trim_start_matches('#').trim())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::NavEntry;

    fn reading_list_with_item() -> (ReadingList, u64) {
        let mut list = ReadingList::new();
        let id = list
            .save(
                "https://example.com/tide",
                "Tide pools",
                &["rust", "docs"],
                "read on the train",
                1_700_000_000,
            )
            .expect("storable url");
        (list, id)
    }

    #[test]
    fn reading_editor_seeds_fields_and_applies_through_backend() {
        let (mut list, id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        assert_eq!(editor.fields.len(), 3);
        assert_eq!(editor.fields[0].value, "Tide pools");
        assert_eq!(editor.fields[1].value, "rust, docs");
        assert!(!editor.is_dirty());
        // Retitle, retag (mixed case + # + dupes normalize in
        // the backend), clear the note.
        editor.fields[0].value = "  Tide pools, revisited  ".into();
        editor.fields[1].value = "#Rust, Async, rust, ".into();
        editor.fields[2].value = String::new();
        assert!(editor.is_dirty());
        let status = editor.apply_reading(&mut list).expect("applies");
        assert!(status.contains("Tide pools, revisited"), "{status}");
        let item = &list.items()[0];
        assert_eq!(item.id, id);
        assert_eq!(item.title, "Tide pools, revisited");
        assert_eq!(item.tags, vec!["rust".to_string(), "async".to_string()]);
        assert_eq!(item.note, "");
    }

    #[test]
    fn reading_editor_refuses_empty_title_without_half_applying() {
        let (mut list, _id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        editor.fields[0].value = "   ".into();
        editor.fields[1].value = "changed".into();
        let err = editor.apply_reading(&mut list).expect_err("refused");
        assert!(err.contains("Title cannot be empty"), "{err}");
        assert_eq!(editor.error.as_deref(), Some(err.as_str()));
        // Nothing was written, tags included.
        assert_eq!(list.items()[0].title, "Tide pools");
        assert_eq!(
            list.items()[0].tags,
            vec!["rust".to_string(), "docs".to_string()]
        );
        // Typing clears the stale error.
        editor.type_text("x");
        assert!(editor.error.is_none());
    }

    #[test]
    fn reading_editor_reports_vanished_item() {
        let (mut list, id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        assert!(list.remove(id));
        let err = editor.apply_reading(&mut list).expect_err("gone");
        assert!(err.contains("no longer exists"), "{err}");
    }

    #[test]
    fn typing_is_bounded_and_drops_controls() {
        let (list, _id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        editor.fields[0].value.clear();
        editor.type_text("a\nb\tc\u{7}d");
        assert_eq!(editor.fields[0].value, "abcd");
        // Cap by character, multi-byte safe.
        editor.fields[0].value = "é".repeat(MAX_TITLE_CHARS - 1);
        editor.type_text("ééé");
        assert_eq!(editor.fields[0].value.chars().count(), MAX_TITLE_CHARS);
        editor.backspace();
        assert_eq!(editor.fields[0].value.chars().count(), MAX_TITLE_CHARS - 1);
    }

    #[test]
    fn focus_cycles_and_stale_clicks_are_safe() {
        let (list, _id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        editor.focus_next();
        assert_eq!(editor.focus, 1);
        editor.focus_prev();
        editor.focus_prev();
        assert_eq!(editor.focus, 2);
        assert!(editor.set_focus(1));
        assert!(!editor.set_focus(99));
        assert_eq!(editor.focus, 1);
    }

    #[test]
    fn group_editor_renames_recolors_and_allows_empty_name() {
        let mut session = Session::new();
        session.open_tab(NavEntry::new("https://rust.example/", "Rust"), false);
        session.open_tab(NavEntry::new("https://docs.example/", "Docs"), false);
        let gid = session
            .create_group(&[1, 2], "Rust", GroupColor::Purple)
            .expect("group");
        let group = session.group(gid).expect("group exists").clone();
        let mut editor = ChromeEditor::for_group(&group, 2);
        assert_eq!(editor.subtitle, "2 tabs in this group");
        assert_eq!(editor.color, Some(GroupColor::Purple));
        assert!(!editor.is_dirty());
        editor.fields[0].value = "Research".into();
        editor.set_color(GroupColor::Green);
        assert!(editor.is_dirty());
        let status = editor.apply_group(&mut session).expect("applies");
        assert!(status.contains("Research"), "{status}");
        let group = session.group(gid).expect("still there");
        assert_eq!(group.name, "Research");
        assert_eq!(group.color, GroupColor::Green);
        // Empty name: allowed, chip falls back to the color label.
        let group = group.clone();
        let mut editor = ChromeEditor::for_group(&group, 2);
        editor.fields[0].value = "   ".into();
        editor.apply_group(&mut session).expect("empty name ok");
        assert_eq!(session.group(gid).expect("there").label(), "green group");
        // Vanished group reports instead of panicking.
        let group = session.group(gid).expect("there").clone();
        let mut editor = ChromeEditor::for_group(&group, 2);
        session.ungroup(gid);
        assert!(editor.apply_group(&mut session).is_err());
    }

    #[test]
    fn group_name_typing_caps_at_backend_limit() {
        let mut session = Session::new();
        session.open_tab(NavEntry::new("https://a.example/", "A"), false);
        let gid = session
            .create_group(&[1], "G", GroupColor::Blue)
            .expect("group");
        let group = session.group(gid).expect("there").clone();
        let mut editor = ChromeEditor::for_group(&group, 1);
        assert_eq!(editor.subtitle, "1 tab in this group");
        editor.fields[0].value.clear();
        editor.type_text(&"x".repeat(MAX_GROUP_NAME_CHARS + 50));
        assert_eq!(editor.fields[0].value.chars().count(), MAX_GROUP_NAME_CHARS);
        // Single-field focus cycling is a no-op, not a panic.
        editor.focus_next();
        assert_eq!(editor.focus, 0);
    }

    #[test]
    fn parse_tags_handles_display_syntax_and_empties() {
        assert_eq!(parse_tags(""), Vec::<String>::new());
        assert_eq!(parse_tags(" , ,"), Vec::<String>::new());
        assert_eq!(
            parse_tags("#rust, docs ,, #async "),
            vec!["rust".to_string(), "docs".to_string(), "async".to_string()]
        );
        // Spaces inside a tag survive (comma is the separator).
        assert_eq!(parse_tags("deep sea, rust"), vec!["deep sea", "rust"]);
    }

    #[test]
    fn wrong_target_apply_is_an_error_not_a_panic() {
        let (list, _id) = reading_list_with_item();
        let item = list.items()[0].clone();
        let mut editor = ChromeEditor::for_reading(&item);
        let mut session = Session::new();
        assert!(editor.apply_group(&mut session).is_err());
        assert!(list.len() == 1);
    }
}
