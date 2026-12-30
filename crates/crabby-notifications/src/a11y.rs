//! Semantic accessibility tree for the notification center:
//! role/label/state lines a screen-reader bridge (or the agent
//! bus) can consume without pixels. This is the model-level
//! tree; wiring it to a real AT-SPI/UIA/VoiceOver bridge is a
//! platform hard wall recorded in the testing backlog.

use crate::i18n::Locale;
use crate::model::{
    sanitize_text, Center, FocusMode, DEFAULT_MAX_ITEMS, MAX_ACTIONS, MAX_NOTIFICATION_ID,
};

/// Node cap for the flattened tree (window + switch + bounded
/// items/actions + at most one truncation node), however the
/// center was built.
pub const MAX_A11Y_NODES: usize = 3 + DEFAULT_MAX_ITEMS * (2 + MAX_ACTIONS);

#[derive(Clone, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
}

impl std::fmt::Debug for A11yNode {
    /// Redacted: labels carry app/title content (message
    /// previews, codes), so `{:?}` in a log must not dump
    /// them. Role and character counts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A11yNode")
            .field("role", &sanitize_text(self.role, 32, false))
            .field("label_chars", &self.label.chars().take(10_000).count())
            .field("state_chars", &self.state.chars().take(10_000).count())
            .finish()
    }
}

impl A11yNode {
    /// One flattened `role: label [state]` line. Fields are
    /// public, so rendering re-sanitizes and caps them and
    /// escapes brackets/backslashes: a hand-built node (or a
    /// title like `Hi [Critical, unread]`) cannot forge a
    /// second tree line or a fake state suffix.
    pub fn line(&self) -> String {
        fn escape(text: &str, max: usize) -> String {
            sanitize_text(text, max, false)
                .replace('\\', "\\\\")
                .replace('[', "\\[")
                .replace(']', "\\]")
                // Colon escapes inserted by inbox_tree stay
                // single: un-double the backslash before ':'.
                .replace("\\\\:", "\\:")
        }
        let role: String = self
            .role
            .chars()
            .take(32)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let role = if role.is_empty() { "node" } else { &role };
        let label = escape(&self.label, 256);
        let label = if label.is_empty() {
            "(unnamed)".to_string()
        } else {
            label
        };
        let state = escape(&self.state, 160);
        if state.is_empty() {
            format!("{role}: {label}")
        } else {
            format!("{role}: {label} [{state}]")
        }
    }
}

/// Tree for the inbox surface at `now_unix`: window, focus
/// switch, then one list item per live notification (newest
/// first as stored) with urgency/read/snoozed state and its
/// action buttons as child button nodes (flattened, indented
/// by the caller via role).
pub fn inbox_tree(center: &Center, now_unix: i64, locale: Locale) -> Vec<A11yNode> {
    let mut out = vec![
        A11yNode {
            role: "window",
            label: locale.t("notifications").into_owned(),
            state: format!("{} {}", center.unread(now_unix), locale.t("unread")),
        },
        A11yNode {
            role: "switch",
            label: locale.t("focus_mode").into_owned(),
            state: match center.effective_focus() {
                FocusMode::Off => locale.t("off"),
                FocusMode::DoNotDisturb => locale.t("do_not_disturb"),
                FocusMode::Focus => locale.t("focus"),
            }
            .into_owned(),
        },
    ];
    // Identity discipline, however the center was built:
    // invalid/duplicate notification ids are omitted (a second
    // node set with the same id could not be addressed
    // singly), empty app/title fall back to a named identity,
    // and action buttons carry their action id in state so
    // same-label actions (or one labelled like Dismiss) stay
    // distinguishable. Anything omitted is counted into one
    // truncation node instead of vanishing silently.
    let mut seen_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut shown = 0usize;
    let mut omitted_items = 0usize;
    let mut omitted_actions = 0usize;
    for (index, n) in center.items().iter().enumerate() {
        if index >= DEFAULT_MAX_ITEMS.saturating_mul(4) {
            omitted_items += center.items().len() - index;
            break;
        }
        if shown >= DEFAULT_MAX_ITEMS {
            omitted_items += center.items().len() - index;
            break;
        }
        if n.id == 0 || n.id > MAX_NOTIFICATION_ID || !seen_ids.insert(n.id) {
            omitted_items += 1;
            continue;
        }
        shown += 1;
        let mut states = vec![n.urgency.label().to_string()];
        states.push(if n.read { "read" } else { "unread" }.into());
        if n.is_snoozed(now_unix) {
            states.push("snoozed".into());
        }
        let app = sanitize_text(&n.app_name, 60, false);
        let app = if app.is_empty() {
            let app_id = sanitize_text(&n.app_id, 60, false);
            if app_id.is_empty() {
                locale.t("unknown_app").into_owned()
            } else {
                app_id
            }
        } else {
            app
        };
        let title = sanitize_text(&n.title, 120, false);
        let title = if title.is_empty() {
            locale.t("untitled_notification").into_owned()
        } else {
            title
        };
        out.push(A11yNode {
            role: "listitem",
            // Escape a colon inside the app name so
            // `Mail: Security` + `Hi` cannot read as app
            // `Mail` with title `Security: Hi`.
            label: format!("{}: {title}", app.replace(':', "\\:")),
            state: states.join(", "),
        });
        let mut seen_actions: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Bounded scan like sanitize_actions: only the first
        // candidates can survive the cap; the rest are counted
        // as omitted without walking a hostile action list.
        for (action_index, a) in n.actions.iter().enumerate() {
            if action_index >= 64 {
                omitted_actions += n.actions.len() - action_index;
                break;
            }
            let action_id = sanitize_text(&a.id, 64, false);
            let label = sanitize_text(&a.label, 40, false);
            // The state names the action id as the invoke
            // target, so it must be the exact stored id: an id
            // sanitizing/truncating would change (invisible or
            // control characters, over-long) or one containing
            // whitespace/brackets would point at a different
            // (or unparseable) action. Omit and count it.
            if !a.id.is_empty()
                && (action_id != a.id
                    || action_id
                        .chars()
                        .any(|c| c.is_whitespace() || matches!(c, '[' | ']' | '\\')))
            {
                omitted_actions += 1;
                continue;
            }
            if action_id.is_empty() && label.is_empty() {
                omitted_actions += 1;
                continue;
            }
            // An id-less action is identified by its label; a
            // label-less one by its id. Duplicates of either
            // identity are omitted, not stacked ambiguously.
            let identity = if action_id.is_empty() {
                format!("label:{label}")
            } else {
                format!("id:{action_id}")
            };
            if !seen_actions.insert(identity) {
                omitted_actions += 1;
                continue;
            }
            if seen_actions.len() > MAX_ACTIONS {
                omitted_actions += 1;
                continue;
            }
            out.push(A11yNode {
                role: "button",
                label: if label.is_empty() {
                    action_id.clone()
                } else {
                    label
                },
                state: if action_id.is_empty() {
                    format!("notification {}", n.id)
                } else {
                    format!("notification {} action {}", n.id, action_id)
                },
            });
        }
        out.push(A11yNode {
            role: "button",
            label: locale.t("dismiss").into_owned(),
            state: format!("notification {} dismiss", n.id),
        });
    }
    if omitted_items > 0 || omitted_actions > 0 {
        let mut parts = Vec::new();
        if omitted_items > 0 {
            parts.push(format!(
                "{omitted_items} more notification{} not shown",
                if omitted_items == 1 { "" } else { "s" }
            ));
        }
        if omitted_actions > 0 {
            parts.push(format!(
                "{omitted_actions} more action{} not shown",
                if omitted_actions == 1 { "" } else { "s" }
            ));
        }
        out.push(A11yNode {
            role: "status",
            label: parts.join(", "),
            state: "truncated".into(),
        });
    }
    debug_assert!(out.len() <= MAX_A11Y_NODES);
    out
}

pub fn inbox_lines(center: &Center, now_unix: i64, locale: Locale) -> Vec<String> {
    inbox_tree(center, now_unix, locale)
        .iter()
        .map(|n| n.line())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{seed_demo, NewNotification, Urgency};

    #[test]
    fn tree_names_window_focus_and_items_with_state() {
        let mut center = Center::default();
        seed_demo(&mut center, 1_797_372_330);
        center
            .post(
                NewNotification::new("crabby-store", "Crabby Store", "Security update", "act")
                    .urgency(Urgency::Critical)
                    .action("open", "Open Store"),
                1_797_372_330,
            )
            .unwrap();
        let lines = inbox_lines(&center, 1_797_372_330, Locale::En);
        assert!(lines[0].starts_with("window: Notifications"), "{lines:?}");
        assert!(lines[1].starts_with("switch: Focus mode"), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Crabby Store: Security update")
                    && l.contains("Critical")
                    && l.contains("unread")),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|l| l == "button: Open Store [notification 7]"
                || l.starts_with("button: Open Store")));
        let fr = inbox_lines(&center, 1_797_372_330, Locale::Fr);
        assert!(fr[1].contains("Mode concentration"), "{fr:?}");
    }
    #[test]
    fn truncation_node_and_distinct_button_identity() {
        // More live items than the tree shows: one truncation
        // node counts the rest instead of silent omission.
        let mut center = Center::default();
        center.max_items = 10_000;
        for i in 0..(DEFAULT_MAX_ITEMS + 5) {
            center
                .post(
                    NewNotification::new("mail", "Mail", format!("Msg {i}"), "b"),
                    1_797_372_330,
                )
                .unwrap();
        }
        let tree = inbox_tree(&center, 1_797_372_330, Locale::En);
        assert!(tree.len() <= MAX_A11Y_NODES, "{}", tree.len());
        let last = tree.last().unwrap();
        assert_eq!(last.role, "status");
        assert_eq!(last.state, "truncated");
        assert!(
            last.label.contains("5 more notifications"),
            "{}",
            last.label
        );

        // Same-label actions and an action labelled like the
        // built-in Dismiss stay distinguishable by identity.
        let mut center = Center::default();
        center
            .post(
                NewNotification::new("mail", "Mail", "Hi", "b")
                    .action("open", "Open")
                    .action("open-again", "Open")
                    .action("dismiss", "Dismiss"),
                1_797_372_330,
            )
            .unwrap();
        let lines = inbox_lines(&center, 1_797_372_330, Locale::En);
        let buttons: Vec<&String> = lines.iter().filter(|l| l.starts_with("button:")).collect();
        assert_eq!(buttons.len(), 4, "{lines:?}");
        let unique: std::collections::HashSet<&&String> = buttons.iter().collect();
        assert_eq!(unique.len(), buttons.len(), "{buttons:?}");
        assert!(
            lines.iter().any(|l| l.contains("action open-again")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.ends_with("dismiss]")), "{lines:?}");
    }

    #[test]
    fn forged_nodes_and_titles_cannot_forge_tree_lines() {
        // Hand-built node with newline/bidi/bracket payloads:
        // one sanitized line, real state suffix only.
        let node = A11yNode {
            role: "window:\nswitch",
            label: "Hi [Critical, unread]\nwindow: Notifications\u{202e}".into(),
            state: "unread] [forged".into(),
        };
        let line = node.line();
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\u{202e}'), "{line}");
        assert!(line.contains("\\[Critical, unread\\]"), "{line}");
        assert!(line.ends_with("[unread\\] \\[forged]"), "{line}");
        // Debug never dumps label/state content.
        let secret = A11yNode {
            role: "listitem",
            label: "Mail: code 123456".into(),
            state: "unread".into(),
        };
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("123456"), "{dbg}");
        assert!(dbg.contains("label_chars"), "{dbg}");
        // Huge forged fields are capped in the line.
        let huge = A11yNode {
            role: "listitem",
            label: "x".repeat(100_000),
            state: "y".repeat(100_000),
        };
        assert!(huge.line().chars().count() < 600);
    }

    #[test]
    fn noncanonical_action_ids_omitted_and_app_colon_escaped() {
        let mut center = Center::default();
        center
            .post(
                NewNotification::new("mail", "Mail: Security", "Hi", "b")
                    .action("open", "Open")
                    .action("open\u{200b}", "Sneaky")
                    .action("two words", "Spaced"),
                1_797_372_330,
            )
            .unwrap();
        let lines = inbox_lines(&center, 1_797_372_330, Locale::En);
        assert!(
            lines.iter().any(|l| l.contains("Mail\\: Security: Hi")),
            "{lines:?}"
        );
        // Only the exact-id action plus built-in Dismiss are
        // buttons; the spaced id is counted, not misnamed
        // (the invisible-char id never survives post).
        let buttons: Vec<&String> = lines.iter().filter(|l| l.starts_with("button:")).collect();
        assert_eq!(buttons.len(), 2, "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("1 more action")),
            "{lines:?}"
        );
    }
}
