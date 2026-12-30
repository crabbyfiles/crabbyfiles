//! Mail Leap-29: conversation (threaded) message-list view
//! model over the Leap-12 JWZ planner ([`crate::threading`]).
//!
//! The planner already builds reply trees with missing-parent
//! placeholders, cycle breaking and subject fallback; what the
//! list needed was flattening with collapse state, per-thread
//! rollups (unread / flagged / attachments), latest-activity
//! ordering, and a persisted view preference. This module is
//! that layer: pure, deterministic, and honest about
//! placeholders (a missing parent row is labelled, never
//! presented as a real message).

use crate::threading::{plan_threads_from_messages, PlannedThread, ThreadPlan, ThreadingConfig};
use crate::Message;
use std::collections::{BTreeSet, HashMap};

/// Examination budget for
/// [`ConversationViewState::deserialize`]: duplicate,
/// empty, and over-long roots are filtered during the
/// scan so they cannot evict distinct valid roots, but
/// the scan is capped so a hostile preference string
/// (e.g. one root repeated millions of times) is never
/// walked whole. Tradeoff: valid roots past this budget
/// (16x the kept cap in parts, 8 MiB in bytes; a full
/// legitimately-serialized state is ~4.2 MiB) are not
/// recovered.
pub const MAX_COLLAPSED_EXAMINED_PARTS: usize = 65_536;
pub const MAX_COLLAPSED_EXAMINED_BYTES: usize = 8 * 1024 * 1024;

/// One visible row of the threaded list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRow {
    /// Local message id; empty for a placeholder row.
    pub message_id: String,
    /// Root id of the owning thread (collapse key).
    pub thread_root: String,
    pub depth: usize,
    pub placeholder: bool,
    /// Real messages in this thread.
    pub thread_count: usize,
    pub unread: usize,
    pub flagged: usize,
    pub attachments: usize,
    pub has_children: bool,
    pub collapsed: bool,
    /// True for the first row of a thread (summary header).
    pub is_thread_header: bool,
    pub subject: String,
    pub latest_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadView {
    pub rows: Vec<ThreadRow>,
    pub thread_count: usize,
    pub message_count: usize,
    pub placeholder_count: usize,
    pub summary: String,
}

/// Persisted conversation-view preference: enabled flag plus
/// collapsed thread roots. Serialized as one line so it can
/// ride the existing store-meta string slots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversationViewState {
    pub enabled: bool,
    pub collapsed: BTreeSet<String>,
}

impl ConversationViewState {
    pub fn toggle_thread(&mut self, root: &str) {
        if !self.collapsed.remove(root) && root.len() <= 1024 && self.collapsed.len() < 4096 {
            self.collapsed.insert(root.to_string());
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = if self.enabled { "1" } else { "0" }.to_string();
        for root in &self.collapsed {
            // Roots are message ids; escape the separator.
            out.push('\t');
            out.push_str(&root.replace(['\t', '\n'], " "));
        }
        out
    }

    pub fn deserialize(text: &str) -> ConversationViewState {
        // Bounded before copying: at most 4096 roots, each
        // at most 1024 bytes (message ids). Over-long roots
        // are dropped, never truncated into a different
        // thread's id. The examined-parts/byte budget above
        // bounds total work even when distinct valid roots
        // never reach the kept cap (duplicate-root flood).
        // Floor the cut to a char boundary on the
        // original string before slicing: slicing at the
        // raw budget first panics when a multibyte char
        // straddles it.
        let mut cut = text.len().min(MAX_COLLAPSED_EXAMINED_BYTES);
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let mut examined = &text[..cut];
        if examined.len() < text.len() {
            // Drop a partial final part rather than
            // inventing a root from a truncated id.
            examined = match examined.rfind('\t') {
                Some(at) => &examined[..at],
                None => "",
            };
        }
        let mut parts = examined.split('\t');
        let enabled = parts.next() == Some("1");
        let mut collapsed = BTreeSet::new();
        for part in parts.take(MAX_COLLAPSED_EXAMINED_PARTS) {
            if collapsed.len() >= 4096 {
                break;
            }
            if !part.is_empty() && part.len() <= 1024 {
                collapsed.insert(part.to_string());
            }
        }
        ConversationViewState { enabled, collapsed }
    }
}

fn rollups(thread: &PlannedThread, by_id: &HashMap<&str, &Message>) -> (usize, usize, usize) {
    let mut attachments = 0usize;
    for node in &thread.nodes {
        if let Some(m) = by_id.get(node.id.as_str()) {
            if m.has_attachment() {
                attachments += 1;
            }
        }
    }
    (thread.unread_count, thread.flagged_count, attachments)
}

/// Build threaded rows for `messages` (already filtered to the
/// visible folder/search set). Threads order by latest
/// activity; nodes keep planner pre-order with depth. A
/// collapsed thread contributes only its header row.
pub fn build_thread_view(messages: &[&Message], state: &ConversationViewState) -> ThreadView {
    let plan: ThreadPlan = plan_threads_from_messages(messages, &ThreadingConfig::default());
    build_thread_view_from_plan(&plan, messages, state)
}

pub fn build_thread_view_from_plan(
    plan: &ThreadPlan,
    messages: &[&Message],
    state: &ConversationViewState,
) -> ThreadView {
    let by_id: HashMap<&str, &Message> = messages.iter().map(|m| (m.id.as_str(), *m)).collect();
    let mut threads: Vec<&PlannedThread> = plan.threads.iter().collect();
    threads.sort_by(|a, b| {
        b.latest_unix
            .cmp(&a.latest_unix)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    let mut view = ThreadView {
        thread_count: threads.len(),
        message_count: messages.len(),
        placeholder_count: plan.report.placeholder_nodes,
        summary: plan.summary(),
        ..ThreadView::default()
    };
    for thread in threads {
        let (unread, flagged, attachments) = rollups(thread, &by_id);
        let collapsed = state.collapsed.contains(&thread.root_id);
        // Child presence per node id (for chevrons).
        let parents: BTreeSet<&str> = thread
            .nodes
            .iter()
            .filter_map(|n| n.parent_id.as_deref())
            .collect();
        for (i, node) in thread.nodes.iter().enumerate() {
            if collapsed && i > 0 {
                break;
            }
            view.rows.push(ThreadRow {
                message_id: if node.placeholder {
                    String::new()
                } else {
                    node.id.clone()
                },
                thread_root: thread.root_id.clone(),
                depth: node.depth.min(6),
                placeholder: node.placeholder,
                thread_count: thread.message_count,
                unread,
                flagged,
                attachments,
                has_children: parents.contains(node.id.as_str()),
                collapsed,
                is_thread_header: i == 0,
                subject: thread.subject.clone(),
                latest_unix: thread.latest_unix,
            });
        }
    }
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_messages() -> Vec<Message> {
        crate::demo_mailbox(1_700_000_000).messages
    }

    #[test]
    fn threaded_rows_group_demo_thread_with_rollups() {
        let messages = demo_messages();
        let refs: Vec<&Message> = messages.iter().collect();
        let state = ConversationViewState {
            enabled: true,
            collapsed: BTreeSet::new(),
        };
        let view = build_thread_view(&refs, &state);
        assert!(view.thread_count >= 1);
        // The 3-message design-review thread appears as rows
        // sharing one root with a count badge of 3.
        let threaded: Vec<&ThreadRow> = view.rows.iter().filter(|r| r.thread_count == 3).collect();
        assert_eq!(threaded.len(), 3, "rows: {:?}", view.rows);
        assert!(threaded.iter().any(|r| r.is_thread_header));
        assert!(threaded.iter().map(|r| r.depth).max().unwrap() >= 1);
    }

    #[test]
    fn collapse_hides_children_and_state_round_trips() {
        let messages = demo_messages();
        let refs: Vec<&Message> = messages.iter().collect();
        let open = build_thread_view(
            &refs,
            &ConversationViewState {
                enabled: true,
                collapsed: BTreeSet::new(),
            },
        );
        let root = open
            .rows
            .iter()
            .find(|r| r.thread_count == 3)
            .unwrap()
            .thread_root
            .clone();
        let mut state = ConversationViewState {
            enabled: true,
            collapsed: BTreeSet::new(),
        };
        state.toggle_thread(&root);
        let closed = build_thread_view(&refs, &state);
        assert_eq!(
            closed.rows.iter().filter(|r| r.thread_count == 3).count(),
            1
        );
        let restored = ConversationViewState::deserialize(&state.serialize());
        assert_eq!(restored, state);
    }

    #[test]
    fn missing_parent_placeholder_row_is_labelled() {
        let mut messages = demo_messages();
        // Orphan reply referencing a parent not in the set.
        let mut orphan = messages[0].clone();
        orphan.id = "orphan-1".into();
        orphan.message_id_header = Some("orphan@x".into());
        orphan.in_reply_to = Some("missing@x".into());
        orphan.references = vec!["missing@x".into()];
        orphan.subject = "Re: Orphan topic".into();
        messages.retain(|m| m.id != orphan.id);
        let refs: Vec<&Message> = std::iter::once(&orphan).collect();
        let view = build_thread_view(
            &refs,
            &ConversationViewState {
                enabled: true,
                collapsed: BTreeSet::new(),
            },
        );
        assert!(
            view.rows.iter().any(|r| r.placeholder),
            "rows: {:?}",
            view.rows
        );
    }

    #[test]
    fn deserialize_drops_overlong_roots_and_caps_count() {
        let long = "x".repeat(2_000);
        let state = ConversationViewState::deserialize(&format!("1\t{long}\tok"));
        assert_eq!(state.collapsed.len(), 1);
        assert!(state.collapsed.contains("ok"));
        let many = format!(
            "1{}",
            (0..5_000).map(|i| format!("\tr{i}")).collect::<String>()
        );
        assert_eq!(
            ConversationViewState::deserialize(&many).collapsed.len(),
            4096
        );
        let mut state = ConversationViewState::default();
        state.toggle_thread(&long);
        assert!(state.collapsed.is_empty());
    }

    #[test]
    fn deserialize_duplicate_roots_do_not_evict_valid_within_budget() {
        // More duplicates than the kept cap, then a valid
        // root: filter-during-scan must still recover it.
        let text = format!("1{}\tok", "\tdup".repeat(5_000));
        let state = ConversationViewState::deserialize(&text);
        assert_eq!(state.collapsed.len(), 2);
        assert!(state.collapsed.contains("ok"));
        // Past the examined-parts budget the scan stops
        // (documented tradeoff), so a duplicate flood
        // cannot make deserialize walk the string whole.
        let text = format!("1{}\tok", "\tdup".repeat(MAX_COLLAPSED_EXAMINED_PARTS));
        let state = ConversationViewState::deserialize(&text);
        assert_eq!(state.collapsed.len(), 1);
        assert!(!state.collapsed.contains("ok"));
    }

    #[test]
    fn deserialize_multibyte_straddling_byte_budget_does_not_panic() {
        // A multibyte char straddling the examined-byte
        // budget: the cut must floor to a char boundary
        // before slicing, dropping the partial final part
        // rather than panicking inside the char.
        let prefix = "1\tok\t";
        let filler = "x".repeat(MAX_COLLAPSED_EXAMINED_BYTES - prefix.len() - 1);
        let text = format!("{prefix}{filler}\u{e9}\tlate");
        let state = ConversationViewState::deserialize(&text);
        assert!(state.enabled);
        assert_eq!(state.collapsed.len(), 1);
        assert!(state.collapsed.contains("ok"));
        assert!(!state.collapsed.contains("late"));
    }
}
