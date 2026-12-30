//! Mail Leap-29: duplicate-message detection and review
//! planning. Exact duplicates share a Message-ID header;
//! near-duplicates share normalized subject + sender + body
//! hash (the shape a re-delivered or double-imported message
//! takes when the Message-ID was stripped or rewritten).
//!
//! Safety contract: detection never deletes, moves, or flags
//! anything. The output is groups with a keep recommendation
//! (newest, then largest, then flagged/read state) and a
//! move-to-trash *plan* the user confirms per group in the
//! review dialog. Applying the plan goes through the normal
//! mailbox trash path; permanent deletion is never offered.

use crate::threading::{canonical_message_id, normalize_thread_subject};
use crate::Message;
use std::collections::BTreeMap;

/// Most messages one detection pass considers.
pub const MAX_DUPLICATE_SCAN: usize = 20_000;
/// Most groups one report carries.
pub const MAX_DUPLICATE_GROUPS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateKind {
    /// Same canonical Message-ID header.
    ExactMessageId,
    /// Same normalized subject + sender + body hash.
    NearDuplicate,
}

impl DuplicateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DuplicateKind::ExactMessageId => "exact_message_id",
            DuplicateKind::NearDuplicate => "near_duplicate",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DuplicateKind::ExactMessageId => "Same Message-ID",
            DuplicateKind::NearDuplicate => "Same subject, sender and body",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateMember {
    pub id: String,
    pub folder_id: String,
    pub subject: String,
    pub from: String,
    pub date_unix: i64,
    pub size_bytes: usize,
    pub unread: bool,
    pub flagged: bool,
    pub has_attachment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub kind: DuplicateKind,
    /// Grouping key (Message-ID, or subject|sender|hash).
    pub key: String,
    pub members: Vec<DuplicateMember>,
    /// Recommended member to keep (index into `members`).
    pub recommended_keep: usize,
    pub rationale: String,
}

impl DuplicateGroup {
    pub fn subject(&self) -> &str {
        self.members
            .first()
            .map(|m| m.subject.as_str())
            .unwrap_or("")
    }
    /// Ids that would move to Trash if `keep` is kept.
    pub fn trash_ids(&self, keep: usize) -> Vec<String> {
        self.members
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != keep)
            .map(|(_, m)| m.id.clone())
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DuplicateReport {
    pub scanned: usize,
    pub groups: Vec<DuplicateGroup>,
    pub exact_groups: usize,
    pub near_groups: usize,
    /// Messages in any group beyond the kept one.
    pub redundant_messages: usize,
    pub truncated: bool,
}

impl DuplicateReport {
    pub fn summary(&self) -> String {
        format!(
            "{} duplicate group(s) ({} exact, {} near) covering {} redundant message(s) of {} scanned; nothing is deleted automatically",
            self.groups.len(),
            self.exact_groups,
            self.near_groups,
            self.redundant_messages,
            self.scanned
        )
    }
}

fn member(m: &Message) -> DuplicateMember {
    DuplicateMember {
        id: m.id.clone(),
        folder_id: m.folder_id.clone(),
        subject: m.subject_display().to_string(),
        from: m.from.email.to_ascii_lowercase(),
        date_unix: m.date_unix,
        // Attachment size_bytes is unvalidated metadata
        // (imported/hostile); saturate instead of
        // panicking in debug or wrapping in release,
        // and clamp per-item so 32-bit usize cannot
        // truncate a huge declared size to a small one.
        size_bytes: m
            .body_text
            .len()
            .saturating_add(m.body_html.as_ref().map(|h| h.len()).unwrap_or(0))
            .saturating_add(m.attachments.iter().fold(0usize, |acc, a| {
                acc.saturating_add(usize::try_from(a.size_bytes).unwrap_or(usize::MAX))
            })),
        unread: m.is_unread(),
        flagged: m.flags.flagged,
        has_attachment: m.has_attachment(),
    }
}

/// FNV-1a over the whitespace-normalized body: re-wrapped or
/// re-quoted copies still hash alike, different bodies do not.
pub fn normalized_body_hash(body: &str) -> String {
    format!("{:016x}", normalized_body_hash_u64(body))
}

fn normalized_body_hash_u64(body: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut last_space = true;
    for ch in body.chars() {
        if ch.is_whitespace() {
            if last_space {
                continue;
            }
            last_space = true;
            hash ^= b' ' as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        } else {
            last_space = false;
            // Lower-case in place: collecting a String per
            // character made hashing a large body allocate
            // once per character.
            let mut buf = [0u8; 4];
            for lower in ch.to_lowercase() {
                for b in lower.encode_utf8(&mut buf).as_bytes() {
                    hash ^= *b as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
        }
    }
    hash
}

fn recommend(members: &[DuplicateMember]) -> (usize, String) {
    // Keep newest; tie-break largest (attachments intact),
    // then flagged, then read (already triaged).
    let mut best = 0usize;
    for (i, m) in members.iter().enumerate().skip(1) {
        let b = &members[best];
        let better = (m.date_unix, m.size_bytes, m.flagged, !m.unread)
            > (b.date_unix, b.size_bytes, b.flagged, !b.unread);
        if better {
            best = i;
        }
    }
    let rationale = format!(
        "keep the newest copy{}; the rest can move to Trash after review",
        if members[best].has_attachment {
            " (it carries the attachment)"
        } else {
            ""
        }
    );
    (best, rationale)
}

/// Detect duplicate groups over `messages`. Exact Message-ID
/// groups win: a message already in an exact group is not
/// repeated in a near-duplicate group.
pub fn detect_duplicates(messages: &[Message]) -> DuplicateReport {
    let scanned = messages.len().min(MAX_DUPLICATE_SCAN);
    // Compare against the pre-slice length: exactly at the
    // cap nothing was truncated, and the sliced length can
    // never exceed the cap.
    let truncated = messages.len() > MAX_DUPLICATE_SCAN;
    let messages = &messages[..scanned];
    let mut report = DuplicateReport {
        scanned,
        truncated,
        ..DuplicateReport::default()
    };

    let mut by_mid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, m) in messages.iter().enumerate() {
        if let Some(mid) = m
            .message_id_header
            .as_deref()
            .and_then(canonical_message_id)
        {
            by_mid.entry(mid).or_default().push(i);
        }
    }
    let mut grouped: Vec<bool> = vec![false; messages.len()];
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (mid, idxs) in by_mid {
        if idxs.len() < 2 {
            continue;
        }
        for &i in &idxs {
            grouped[i] = true;
        }
        let members: Vec<DuplicateMember> = idxs.iter().map(|&i| member(&messages[i])).collect();
        let (keep, rationale) = recommend(&members);
        report.exact_groups += 1;
        groups.push(DuplicateGroup {
            kind: DuplicateKind::ExactMessageId,
            key: mid,
            members,
            recommended_keep: keep,
            rationale,
        });
    }

    // Group by tuple first so the formatted key string is
    // built once per distinct (subject, sender, body)
    // instead of once per message, then merge by that
    // formatted key: grouping identity has always been the
    // `subject|sender|hash` string, so a `|` inside a
    // subject or sender that makes two tuples format to
    // one key still merges them, in input order.
    let mut by_tuple: BTreeMap<(String, String, u64), Vec<usize>> = BTreeMap::new();
    for (i, m) in messages.iter().enumerate() {
        if grouped[i] {
            continue;
        }
        let subject = normalize_thread_subject(&m.subject);
        if subject.is_empty() || m.body_text.trim().is_empty() {
            continue;
        }
        let key = (
            subject,
            m.from.email.trim().to_ascii_lowercase(),
            normalized_body_hash_u64(&m.body_text),
        );
        by_tuple.entry(key).or_default().push(i);
    }
    let mut by_near: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for ((subject, sender, hash), idxs) in by_tuple {
        by_near
            .entry(format!("{subject}|{sender}|{hash:016x}"))
            .or_default()
            .extend(idxs);
    }
    for (key, mut idxs) in by_near {
        if !idxs.is_sorted() {
            idxs.sort_unstable();
        }
        if idxs.len() < 2 {
            continue;
        }
        // Near groups need a plausible re-delivery shape: same
        // sender is in the key; also require dates within a
        // year so a yearly identical reminder is not flagged.
        let (mut min_date, mut max_date) = (i64::MAX, i64::MIN);
        for &i in &idxs {
            min_date = min_date.min(messages[i].date_unix);
            max_date = max_date.max(messages[i].date_unix);
        }
        // i128: hostile/imported dates at i64 extremes must
        // not overflow the span into a false near-duplicate.
        let span = i128::from(max_date) - i128::from(min_date);
        if span > 366 * 86_400 {
            continue;
        }
        let members: Vec<DuplicateMember> = idxs.iter().map(|&i| member(&messages[i])).collect();
        let (keep, rationale) = recommend(&members);
        report.near_groups += 1;
        groups.push(DuplicateGroup {
            kind: DuplicateKind::NearDuplicate,
            key,
            members,
            recommended_keep: keep,
            rationale,
        });
    }

    groups.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then_with(|| a.subject().cmp(b.subject()))
    });
    if groups.len() > MAX_DUPLICATE_GROUPS {
        groups.truncate(MAX_DUPLICATE_GROUPS);
        report.truncated = true;
    }
    report.redundant_messages = groups.iter().map(|g| g.members.len() - 1).sum();
    report.groups = groups;
    report
}

/// A confirmed move-to-trash plan: exactly the ids the user
/// approved, grouped for the audit/notice text. Building a
/// plan changes nothing; applying it is the mailbox trash
/// path, one message at a time, never permanent deletion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DuplicateTrashPlan {
    pub message_ids: Vec<String>,
    pub groups: usize,
}

impl DuplicateTrashPlan {
    pub fn summary(&self) -> String {
        format!(
            "move {} duplicate message(s) from {} group(s) to Trash (recoverable; nothing is permanently deleted)",
            self.message_ids.len(),
            self.groups
        )
    }
}

/// Pure state behind the duplicate review dialog: the report,
/// per-group keep choice (defaults to the recommendation),
/// selection, and two-click confirmation for applying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateReviewState {
    pub report: DuplicateReport,
    pub keep_choices: Vec<usize>,
    pub selected_group: usize,
    pub confirm_apply: bool,
    pub notice: String,
}

impl DuplicateReviewState {
    pub fn new(report: DuplicateReport) -> DuplicateReviewState {
        let keep_choices = report.groups.iter().map(|g| g.recommended_keep).collect();
        DuplicateReviewState {
            report,
            keep_choices,
            selected_group: 0,
            confirm_apply: false,
            notice: String::new(),
        }
    }

    pub fn cycle_keep(&mut self, group: usize) {
        if let Some(g) = self.report.groups.get(group) {
            if !g.members.is_empty() {
                // keep_choices is pub: it may be shorter
                // than groups or hold usize::MAX. Grow to
                // fit and wrap via modulo before adding,
                // so neither indexing nor +1 can panic.
                if self.keep_choices.len() <= group {
                    self.keep_choices.resize(group + 1, 0);
                }
                let cur = self.keep_choices[group] % g.members.len();
                self.keep_choices[group] = (cur + 1) % g.members.len();
                self.confirm_apply = false;
            }
        }
    }

    pub fn plan(&self) -> DuplicateTrashPlan {
        let mut ids = Vec::new();
        for (g, keep) in self.report.groups.iter().zip(&self.keep_choices) {
            ids.extend(g.trash_ids(*keep));
        }
        DuplicateTrashPlan {
            message_ids: ids,
            groups: self.report.groups.len(),
        }
    }

    /// Two-click apply: first call arms and describes the
    /// plan, second returns it for the caller to execute
    /// through the normal trash path.
    pub fn apply(&mut self) -> Option<DuplicateTrashPlan> {
        let plan = self.plan();
        if plan.message_ids.is_empty() {
            self.notice = "No duplicates to move.".into();
            return None;
        }
        if !self.confirm_apply {
            self.confirm_apply = true;
            self.notice = format!("Confirm: {}. Click Apply again.", plan.summary());
            return None;
        }
        self.confirm_apply = false;
        Some(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Flags};

    fn msg(id: &str, mid: Option<&str>, subject: &str, body: &str, date: i64) -> Message {
        let mut m = crate::demo_mailbox(0).messages[0].clone();
        m.id = id.into();
        m.date_unix = date;
        m.attachments = Vec::new();
        m.message_id_header = mid.map(str::to_string);
        m.from = Address::new(Some("Maya"), "maya@example.com");
        m.subject = subject.into();
        m.body_text = body.into();
        m.flags = Flags {
            read: true,
            ..Flags::default()
        };
        m
    }

    #[test]
    fn exact_and_near_groups_with_recommendation() {
        let messages = vec![
            msg("1", Some("<a@x>"), "Invoice", "pay up", 100),
            msg("2", Some("a@x"), "Invoice", "pay up", 200),
            msg("3", None, "Re: Report", "same  body\n here", 300),
            msg("4", None, "Report", "same body here", 400),
            msg("5", Some("<b@x>"), "Unique", "other", 500),
        ];
        let report = detect_duplicates(&messages);
        assert_eq!(report.exact_groups, 1);
        assert_eq!(report.near_groups, 1);
        assert_eq!(report.redundant_messages, 2);
        let exact = &report.groups[0];
        assert_eq!(exact.members[exact.recommended_keep].id, "2");
    }

    #[test]
    fn yearly_identical_mail_is_not_near_duplicate() {
        let messages = vec![
            msg("1", None, "Reminder", "renew now", 0),
            msg("2", None, "Reminder", "renew now", 400 * 86_400),
        ];
        assert_eq!(detect_duplicates(&messages).groups.len(), 0);
    }

    #[test]
    fn extreme_dates_do_not_overflow_span() {
        // Hostile/imported dates at i64 extremes: the
        // near-duplicate span check must not panic/wrap
        // into grouping mail millennia apart.
        let messages = vec![
            msg("1", None, "Reminder", "renew now", i64::MIN),
            msg("2", None, "Reminder", "renew now", i64::MAX),
        ];
        assert_eq!(detect_duplicates(&messages).groups.len(), 0);
    }

    #[test]
    fn extreme_attachment_sizes_saturate_not_wrap() {
        // Two metadata-only attachments declaring
        // u64::MAX bytes: member size must saturate,
        // never panic (debug) or wrap to a small size
        // that would skew the keep recommendation.
        let att = |name: &str| crate::Attachment {
            filename: name.into(),
            content_type: "application/octet-stream".into(),
            size_bytes: u64::MAX,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        };
        let mut a = msg("1", Some("<a@x>"), "Invoice", "pay", 100);
        a.attachments = vec![att("a.bin"), att("b.bin")];
        let b = msg("2", Some("<a@x>"), "Invoice", "pay", 200);
        let report = detect_duplicates(&[a, b]);
        assert_eq!(report.groups.len(), 1);
        let huge = &report.groups[0].members[0];
        assert_eq!(huge.size_bytes, usize::MAX);
    }

    #[test]
    fn cycle_keep_tolerates_extreme_and_short_choices() {
        let messages = vec![
            msg("1", Some("<a@x>"), "Invoice", "pay", 100),
            msg("2", Some("<a@x>"), "Invoice", "pay", 200),
        ];
        let mut state = DuplicateReviewState::new(detect_duplicates(&messages));
        state.keep_choices = vec![usize::MAX];
        state.cycle_keep(0);
        assert_eq!(state.keep_choices[0], (usize::MAX % 2 + 1) % 2);
        state.keep_choices = Vec::new();
        state.cycle_keep(0);
        assert_eq!(state.keep_choices, vec![1]);
    }

    #[test]
    fn review_plan_is_two_click_and_never_auto() {
        let messages = vec![
            msg("1", Some("<a@x>"), "Invoice", "pay", 100),
            msg("2", Some("<a@x>"), "Invoice", "pay", 200),
        ];
        let mut state = DuplicateReviewState::new(detect_duplicates(&messages));
        assert_eq!(state.plan().message_ids, vec!["1".to_string()]);
        assert!(state.apply().is_none());
        let plan = state.apply().unwrap();
        assert_eq!(plan.message_ids, vec!["1".to_string()]);
        state.cycle_keep(0);
        assert_eq!(state.plan().message_ids, vec!["2".to_string()]);
    }

    #[test]
    fn chief1441_body_hash_and_key_collision_exact() {
        // Hash values pinned against the previous
        // collect-per-char implementation, including
        // multi-char lower-casing and whitespace folding.
        fn reference(body: &str) -> String {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            let mut last_space = true;
            for ch in body.chars() {
                if ch.is_whitespace() {
                    if last_space {
                        continue;
                    }
                    last_space = true;
                    hash ^= b' ' as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                } else {
                    last_space = false;
                    for b in ch.to_lowercase().collect::<String>().as_bytes() {
                        hash ^= *b as u64;
                        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                }
            }
            format!("{hash:016x}")
        }
        for body in [
            "",
            "Hello  World\n",
            "\u{130}STANBUL \u{df}",
            "a\u{a0}b",
            "Re: \u{212a}",
        ] {
            assert_eq!(normalized_body_hash(body), reference(body), "{body:?}");
        }
        // Grouping identity is the formatted
        // `subject|sender|hash` string: a `|` in the subject
        // of one copy and in the sender of the other formats
        // to the same key and still merges, in input order.
        let mut a = msg("1", None, "a|b", "same body", 100);
        a.from = Address::new(None, "c@example.com");
        let mut b = msg("2", None, "a", "same body", 200);
        b.from = Address::new(None, "b|c@example.com");
        let report = detect_duplicates(&[a, b]);
        assert_eq!(report.near_groups, 1);
        assert_eq!(report.groups.len(), 1);
        let ids: Vec<&str> = report.groups[0]
            .members
            .iter()
            .map(|m| m.id.as_str())
            .collect();
        assert_eq!(ids, ["1", "2"]);
    }

    #[test]
    fn exactly_at_scan_cap_is_not_truncated() {
        let messages = vec![msg("1", Some("a@x"), "S", "body", 100); MAX_DUPLICATE_SCAN];
        let report = detect_duplicates(&messages);
        assert_eq!(report.scanned, MAX_DUPLICATE_SCAN);
        assert!(!report.truncated);
        let mut over = messages;
        over.push(msg("2", Some("b@x"), "S", "body", 100));
        assert!(detect_duplicates(&over).truncated);
    }
}
