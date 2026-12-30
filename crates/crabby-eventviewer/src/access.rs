//! Accessibility semantics model: a flat, screen-reader-friendly
//! node list describing sources, level toggles, event rows and the
//! detail pane. The GUI/host maps these onto the platform a11y
//! bridge; agents can read the same description. Labels carry
//! level + provider + message so severity is never colour-only.

use crate::{Event, Level, Source};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    List,
    ListItem,
    Checkbox,
    SearchBox,
    Button,
    Heading,
    Text,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::List => "list",
            Role::ListItem => "listitem",
            Role::Checkbox => "checkbox",
            Role::SearchBox => "searchbox",
            Role::Button => "button",
            Role::Heading => "heading",
            Role::Text => "text",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Node {
    pub role: Role,
    pub label: String,
    pub selected: bool,
    pub checked: Option<bool>,
}

/// Labels can carry event message/provider text (secrets
/// included): Debug shows shape only, never the label itself.
/// Use [`Node::describe`] for the deliberate, sanitized display.
impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("role", &self.role)
            .field("label_chars", &self.label.chars().take(4097).count())
            .field("selected", &self.selected)
            .field("checked", &self.checked)
            .finish()
    }
}

impl Node {
    fn new(role: Role, label: String) -> Self {
        Node {
            role,
            label,
            selected: false,
            checked: None,
        }
    }
    pub fn describe(&self) -> String {
        // Public fields: clean at describe time too, so a
        // hand-built node cannot forge lines or state markers.
        let mut s = format!("{}: {}", self.role.label(), clean_field(&self.label, 1024));
        if self.selected {
            s.push_str(" [selected]");
        }
        if let Some(c) = self.checked {
            s.push_str(if c { " [checked]" } else { " [unchecked]" });
        }
        s
    }
}

/// Sanitize, cap and flatten one untrusted field for a node
/// label: control/format chars are neutralised, every line/tab
/// break becomes a space (one node is one line), and literal
/// `[selected]`/`[checked]`/`[unchecked]` markers in the text are
/// defused so untrusted content cannot spoof node state that
/// [`Node::describe`] appends itself.
fn clean_field(s: &str, cap: usize) -> String {
    // Redact before cap: a11y labels are a display sink, and
    // capping first leaked the prefix of a quoted credential
    // straddling the cap (provider/message/query alike).
    let flat: String = crate::correlation::redact_capped(s, cap)
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    // Single-pass ASCII-case-insensitive marker defusing
    // (lowercasing the remainder per marker was quadratic).
    let bytes = flat.as_bytes();
    let mut out = String::with_capacity(flat.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let marker = ["[selected]", "[checked]", "[unchecked]"].iter().find(|m| {
            bytes.len() - i >= m.len() && bytes[i..i + m.len()].eq_ignore_ascii_case(m.as_bytes())
        });
        match marker {
            Some(m) => {
                out.push('(');
                out.push_str(&flat[i + 1..i + m.len() - 1]);
                out.push(')');
                i += m.len();
            }
            None => {
                let c = flat[i..].chars().next().unwrap_or('\u{fffd}');
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    out
}

pub fn event_label(e: &Event) -> String {
    // Sanitized + capped + flattened at this boundary: hostile
    // message/provider/time text must not spoof nodes or
    // [selected] markers, break the one-line label, or flood agents.
    let message = clean_field(&e.message, 512);
    let provider = clean_field(&e.provider, 128);
    let time = clean_field(&e.time, 64);
    let pid = e.pid.map(|p| format!(", pid {p}")).unwrap_or_default();
    // Time/provider Debug-quoted: unquoted provider text
    // could forge pid/level field structure in the label.
    format!(
        "{}, {}, {}{}: {}",
        e.level.label(),
        if time.trim().is_empty() {
            "unknown time".to_string()
        } else {
            format!("{time:?}")
        },
        if provider.trim().is_empty() {
            "unknown provider".to_string()
        } else {
            format!("{provider:?}")
        },
        pid,
        message
    )
}

/// Build the node list for the current view. `visible` is the
/// filtered/sorted rows; `selected_id` marks the detail event.
pub fn describe_view(
    sources: &[Source],
    current_source: &str,
    level_on: impl Fn(Level) -> bool,
    level_counts: &[(Level, usize); 5],
    query: &str,
    visible: &[&Event],
    selected_id: Option<u64>,
) -> Vec<Node> {
    let mut nodes = vec![Node::new(Role::Heading, "Event Viewer".into())];
    nodes.push(Node::new(
        Role::List,
        format!(
            "Log sources, {} available",
            // Exact over the whole list: counting only the
            // first 500 understated availability past the cap.
            sources.iter().filter(|s| s.available).count()
        ),
    ));
    const MAX_SOURCE_NODES: usize = 500;
    let mut source_selected_seen = false;
    for s in sources.iter().take(MAX_SOURCE_NODES) {
        // Source label/note are untrusted too (paths, platform
        // channel names, error text): sanitize, cap, flatten.
        let label = clean_field(&s.label, 128);
        let mut n = Node::new(
            Role::ListItem,
            if s.available {
                format!("{:?}, {}", label, s.kind.label())
            } else {
                format!("{:?}, unavailable: {}", label, clean_field(&s.note, 256))
            },
        );
        // Duplicate source ids mark only the first row, like
        // duplicate event ids below: two "selected" sources
        // would point a listener at the wrong target.
        n.selected = !current_source.is_empty() && s.id == current_source && !source_selected_seen;
        source_selected_seen |= n.selected;
        nodes.push(n);
    }
    if sources.len() > MAX_SOURCE_NODES {
        nodes.push(Node::new(
            Role::Text,
            format!(
                "Showing first {MAX_SOURCE_NODES} of {} log sources; {} more not listed.",
                sources.len(),
                sources.len() - MAX_SOURCE_NODES
            ),
        ));
    }
    // Canonical Level::ALL order, one checkbox per level: a
    // hand-built counts array with a duplicated/missing level
    // must not mint duplicate toggles or drop one silently
    // (missing counts as 0, first duplicate wins).
    for level in Level::ALL {
        let count = level_counts
            .iter()
            .find(|(l, _)| *l == level)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let mut n = Node::new(
            Role::Checkbox,
            format!("Show {} events, {} in view", level.label(), count),
        );
        n.checked = Some(level_on(level));
        nodes.push(n);
    }
    nodes.push(Node::new(
        Role::SearchBox,
        if query.is_empty() {
            "Search events".into()
        } else {
            format!("Search events, current query {:?}", clean_field(query, 128))
        },
    ));
    nodes.push(Node::new(
        Role::List,
        format!("Events, {} shown", visible.len()),
    ));
    if visible.is_empty() {
        nodes.push(Node::new(
            Role::Text,
            "No events match the current filter.".into(),
        ));
    }
    // Bounded node list; truncation past the cap is announced,
    // never silent, so a listener knows rows are missing.
    const MAX_EVENT_NODES: usize = 500;
    let mut selected_seen = false;
    for e in visible.iter().take(MAX_EVENT_NODES) {
        let mut n = Node::new(Role::ListItem, event_label(e));
        // Duplicate ids mark only the first row selected,
        // matching the detail pane's first-match event.
        n.selected = Some(e.id) == selected_id && !selected_seen;
        selected_seen |= n.selected;
        nodes.push(n);
    }
    if visible.len() > MAX_EVENT_NODES {
        nodes.push(Node::new(
            Role::Text,
            format!(
                "Showing first {MAX_EVENT_NODES} of {} events; {} more not listed.",
                visible.len(),
                visible.len() - MAX_EVENT_NODES
            ),
        ));
    }
    if let Some(e) = visible.iter().find(|e| Some(e.id) == selected_id) {
        nodes.push(Node::new(Role::Heading, "Event detail".into()));
        nodes.push(Node::new(Role::Text, event_label(e)));
        if !e.raw.is_empty() && e.raw != e.message {
            nodes.push(Node::new(
                Role::Text,
                format!("Raw: {}", clean_field(&e.raw, 1024)),
            ));
        }
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sample_events, sample_source, LevelSet};

    #[test]
    fn nodes_carry_level_and_selection() {
        let events = sample_events();
        let visible: Vec<&Event> = events.iter().take(3).collect();
        let counts = crate::level_counts(&events);
        let nodes = describe_view(
            &[sample_source()],
            "sample",
            |l| LevelSet::all().contains(l),
            &counts,
            "sshd",
            &visible,
            visible.first().map(|e| e.id),
        );
        let text: Vec<String> = nodes.iter().map(|n| n.describe()).collect();
        assert!(text.iter().any(|t| t.contains("[selected]")));
        assert!(text.iter().any(|t| t.starts_with("checkbox: Show Error")));
        assert!(text.iter().any(|t| t.contains("current query")));
        assert!(text.iter().any(|t| t == "heading: Event detail"));
    }

    #[test]
    fn untrusted_fields_cannot_spoof_state_or_break_lines() {
        let mut src = sample_source();
        src.label = "evil\nlistitem: fake [selected]".into();
        src.available = false;
        src.note = "nope\t[checked]\u{1b}[31m".repeat(100);
        let mut e = sample_events().remove(0);
        e.provider = "prov\n[SELECTED]".into();
        e.time = "t\r[checked]".into();
        e.message = "msg [selected] [Unchecked]\nnext".into();
        e.raw = "raw [selected]\nline".into();
        let counts = crate::level_counts(std::slice::from_ref(&e));
        let nodes = describe_view(
            &[src],
            "other",
            |_| false,
            &counts,
            "q [selected]\n",
            &[&e],
            Some(e.id),
        );
        for n in &nodes {
            assert!(!n.label.contains(['\n', '\r', '\t', '\u{1b}']), "{n:?}");
            assert!(n.label.chars().count() <= 1100, "{n:?}");
        }
        // Exactly one real [selected] (the event row) in describe()
        // output; every spoofed marker was defused to parentheses.
        let text: Vec<String> = nodes.iter().map(|n| n.describe()).collect();
        let selected = text.iter().filter(|t| t.contains("[selected]")).count();
        assert_eq!(selected, 1, "{text:?}");
        assert!(!text.iter().any(|t| t.contains("[checked]")), "{text:?}");
        assert!(text.iter().any(|t| t.contains("(selected)")), "{text:?}");
    }

    #[test]
    fn event_node_cap_truncation_is_announced() {
        let base = sample_events().remove(0);
        let events: Vec<Event> = (0..501)
            .map(|i| Event {
                id: i,
                ..base.clone()
            })
            .collect();
        let visible: Vec<&Event> = events.iter().collect();
        let counts = crate::level_counts(&events);
        let nodes = describe_view(&[], "", |_| true, &counts, "", &visible, None);
        let rows = nodes.iter().filter(|n| n.role == Role::ListItem).count();
        assert_eq!(rows, 500);
        assert!(
            nodes
                .iter()
                .any(|n| n.label == "Showing first 500 of 501 events; 1 more not listed."),
            "{nodes:?}"
        );
        // Exactly at the cap: no truncation announcement.
        let nodes = describe_view(&[], "", |_| true, &counts, "", &visible[..500], None);
        assert!(!nodes.iter().any(|n| n.label.contains("not listed")));
    }

    #[test]
    fn empty_view_is_announced() {
        let counts = crate::level_counts(&[]);
        let nodes = describe_view(&[], "", |_| true, &counts, "", &[], None);
        assert!(nodes.iter().any(|n| n.label.contains("No events match")));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;
    use crate::sample_source;

    #[test]
    fn duplicate_source_ids_select_first_only_and_count_is_exact() {
        let mut sources: Vec<Source> = (0..501)
            .map(|i| {
                let mut s = sample_source();
                s.id = format!("src{i}");
                s.available = true;
                s
            })
            .collect();
        sources[1].id = "src0".into();
        let counts = crate::level_counts(&[]);
        let nodes = describe_view(&sources, "src0", |_| true, &counts, "", &[], None);
        assert!(
            nodes
                .iter()
                .any(|n| n.label == "Log sources, 501 available"),
            "{nodes:?}"
        );
        let selected = nodes
            .iter()
            .filter(|n| n.role == Role::ListItem && n.selected)
            .count();
        assert_eq!(selected, 1);
        // Empty current source selects nothing, even an
        // empty-id source row.
        sources[0].id = String::new();
        let nodes = describe_view(&sources[..1], "", |_| true, &counts, "", &[], None);
        assert!(!nodes.iter().any(|n| n.selected));
    }

    #[test]
    fn level_checkboxes_canonical_despite_duplicate_counts() {
        let counts = [
            (Level::Error, 7),
            (Level::Error, 9),
            (Level::Info, 3),
            (Level::Warn, 4),
            (Level::Critical, 5),
        ];
        let nodes = describe_view(&[], "", |_| true, &counts, "", &[], None);
        let boxes: Vec<&Node> = nodes.iter().filter(|n| n.role == Role::Checkbox).collect();
        assert_eq!(boxes.len(), 5);
        assert!(boxes[0].label.contains("Debug") && boxes[0].label.contains(", 0 in view"));
        assert!(boxes
            .iter()
            .any(|n| n.label.contains("Error") && n.label.contains(", 7 in view")));
        assert!(!boxes.iter().any(|n| n.label.contains(", 9 in view")));
    }

    #[test]
    fn node_debug_redacts_label() {
        let n = Node::new(Role::Text, "SECRETVALUE hunter2".into());
        let dbg = format!("{n:?}");
        assert!(!dbg.contains("SECRETVALUE"), "{dbg}");
        assert!(dbg.contains("label_chars"), "{dbg}");
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;
    use crate::sample_events;

    #[test]
    fn event_label_redacts_quoted_secret_straddling_cap() {
        let mut e = sample_events().remove(0);
        e.provider = "svc password=hunter2secret".into();
        e.message = format!(
            "{} password=\"SECRETSTRADDLE{}\"",
            "m ".repeat(240),
            "x".repeat(400)
        );
        let label = event_label(&e);
        assert!(!label.contains("hunter2secret"), "{label}");
        assert!(!label.contains("SECRETSTRADDLE"), "{label}");
    }
}
