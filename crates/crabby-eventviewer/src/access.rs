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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub role: Role,
    pub label: String,
    pub selected: bool,
    pub checked: Option<bool>,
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
        let mut s = format!("{}: {}", self.role.label(), self.label);
        if self.selected {
            s.push_str(" [selected]");
        }
        if let Some(c) = self.checked {
            s.push_str(if c { " [checked]" } else { " [unchecked]" });
        }
        s
    }
}

pub fn event_label(e: &Event) -> String {
    // Sanitized + capped at this boundary: hostile message text
    // must not spoof nodes/[selected] markers or flood agents.
    let message = crate::sanitize_log_text(&e.message, 512).replace('\n', " ");
    let provider = crate::sanitize_log_text(&e.provider, 128);
    let time = crate::sanitize_log_text(&e.time, 64);
    let pid = e.pid.map(|p| format!(", pid {p}")).unwrap_or_default();
    format!(
        "{}, {}, {}{}: {}",
        e.level.label(),
        if time.is_empty() {
            "unknown time"
        } else {
            &time
        },
        if provider.is_empty() {
            "unknown provider"
        } else {
            &provider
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
            sources.iter().filter(|s| s.available).count()
        ),
    ));
    for s in sources {
        let mut n = Node::new(
            Role::ListItem,
            if s.available {
                format!("{}, {}", s.label, s.kind.label())
            } else {
                format!("{}, unavailable: {}", s.label, s.note)
            },
        );
        n.selected = s.id == current_source;
        nodes.push(n);
    }
    for (level, count) in level_counts {
        let mut n = Node::new(
            Role::Checkbox,
            format!("Show {} events, {} in view", level.label(), count),
        );
        n.checked = Some(level_on(*level));
        nodes.push(n);
    }
    nodes.push(Node::new(
        Role::SearchBox,
        if query.is_empty() {
            "Search events".into()
        } else {
            format!(
                "Search events, current query {:?}",
                crate::sanitize_log_text(query, 128)
            )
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
    // Bounded node list; count above already reports the total.
    for e in visible.iter().take(500) {
        let mut n = Node::new(Role::ListItem, event_label(e));
        n.selected = Some(e.id) == selected_id;
        nodes.push(n);
    }
    if let Some(e) = visible.iter().find(|e| Some(e.id) == selected_id) {
        nodes.push(Node::new(Role::Heading, "Event detail".into()));
        nodes.push(Node::new(Role::Text, event_label(e)));
        if !e.raw.is_empty() && e.raw != e.message {
            nodes.push(Node::new(
                Role::Text,
                format!(
                    "Raw: {}",
                    crate::sanitize_log_text(&e.raw, 1024).replace('\n', " ")
                ),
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
    fn empty_view_is_announced() {
        let counts = crate::level_counts(&[]);
        let nodes = describe_view(&[], "", |_| true, &counts, "", &[], None);
        assert!(nodes.iter().any(|n| n.label.contains("No events match")));
    }
}
