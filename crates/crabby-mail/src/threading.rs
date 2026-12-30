//! Mail Leap-12: conversation *threading* planner (tree form).
//!
//! What already existed: [`crate::group_threads`] groups messages
//! into flat threads by the References/In-Reply-To graph plus a
//! normalized-subject fallback, and [`crate::conversation`] acts on
//! those groups (mute, focused/other, summaries). Neither exposes
//! the *tree*: who replied to whom, which parents are missing,
//! where a hostile header graph cycles, or how deep a chain runs.
//! This module is that planner layer, pure and deterministic:
//!
//! * [`plan_threads`] builds reply trees from References /
//!   In-Reply-To chains (JWZ-style: missing ancestors become
//!   placeholder nodes so an orphan reply still shows its place),
//!   with cycle protection, self-reference removal, duplicate
//!   Message-ID handling (first chronological wins as the link
//!   target), and bounded input / thread size / depth / reference
//!   chain length — every bound that bites is counted in the
//!   [`ThreadingReport`], never silent.
//! * Subject fallback for header-less mail: locale reply/forward
//!   prefixes (`Re:`, `Fwd:`, `Aw:`, `Sv:`, `Antw:`, …) and
//!   `[list]` tags are stripped by [`normalize_thread_subject`];
//!   header-less roots sharing a normalized subject merge only
//!   when at least one carries a reply/forward prefix *and*
//!   (by default) the participant sets overlap, so two strangers
//!   mailing about "Hello" stay in separate conversations.
//! * Participant sanitisation: display names go through the
//!   crate's control/bidi/zero-width stripper, a display name that
//!   is itself a *different* address is dropped (spoof shape),
//!   and addresses are canonicalised (trimmed, angle brackets
//!   removed, lower-cased) before de-duplication.
//! * Deterministic ordering everywhere (children by date then
//!   id, threads by latest activity then subject then root id)
//!   and unread/flagged rollups per thread.
//!
//! Honest limits: Message-ID local parts are matched
//! case-sensitively (only the domain is lower-cased, per RFC
//! 5322); address canonicalisation lower-cases the whole address
//! as a practical mailbox identity and does *not* strip `+tags`
//! or dots, so `a+x@` and `a@` remain distinct participants.
//! Subject fallback is a heuristic and is labelled
//! [`LinkKind::SubjectFallback`] on every node it attaches.
//! Nothing here moves, deletes, or sends mail.

use crate::{is_valid_email, sanitize_display_text, Address, Message};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Most messages one planning call considers (newest kept).
pub const MAX_THREAD_MESSAGES: usize = 5_000;
/// Most nodes (real + placeholder) one returned thread carries.
pub const MAX_THREAD_SIZE: usize = 500;
/// Deepest reply nesting returned; deeper nodes are flattened
/// onto the deepest allowed ancestor and labelled.
pub const MAX_THREAD_DEPTH: usize = 32;
/// Most References entries honoured per message (nearest kept).
pub const MAX_REFERENCES_PER_MESSAGE: usize = 64;
/// Most participants listed per thread.
pub const MAX_THREAD_PARTICIPANTS: usize = 100;
/// Longest Message-ID header value accepted (bytes).
pub const MAX_MESSAGE_ID_BYTES: usize = 998;
/// Longest normalized subject kept (chars).
pub const MAX_THREAD_SUBJECT_CHARS: usize = 300;
/// Longest sanitised display name kept (chars).
pub const MAX_PARTICIPANT_NAME_CHARS: usize = 80;

/// Reply/forward subject prefixes across common locales,
/// lower-cased, without the colon. Deliberately conservative:
/// single ambiguous letters from some clients are included only
/// where the colon form is unambiguous in practice.
const SUBJECT_PREFIXES: &[&str] = &[
    "re", // English reply (near-universal)
    "fwd",
    "fw",     // English forward
    "aw",     // German Antwort
    "wg",     // German Weitergeleitet
    "sv",     // Swedish/Danish/Norwegian svar
    "vs",     // Finnish vastaus (also Dutch, older)
    "antw",   // Dutch antwoord
    "doorst", // Dutch doorgestuurd
    "tr",     // French transféré
    "rif",    // Italian riferimento
    "i",      // Italian inoltro
    "yt",     // Turkish yanıt
    "res",    // Spanish/Portuguese respuesta/resposta
    "odp",    // Polish odpowiedź
    "pd",     // Polish przekazano dalej
    "antwort",
    "weitergeleitet",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadingConfig {
    pub max_messages: usize,
    pub max_thread_size: usize,
    pub max_depth: usize,
    pub max_references: usize,
    /// Merge header-less roots by normalized subject.
    pub subject_fallback: bool,
    /// Subject merges additionally need a shared participant.
    pub require_participant_overlap: bool,
}

impl Default for ThreadingConfig {
    fn default() -> Self {
        ThreadingConfig {
            max_messages: MAX_THREAD_MESSAGES,
            max_thread_size: MAX_THREAD_SIZE,
            max_depth: MAX_THREAD_DEPTH,
            max_references: MAX_REFERENCES_PER_MESSAGE,
            subject_fallback: true,
            require_participant_overlap: true,
        }
    }
}

impl ThreadingConfig {
    /// Clamp every bound into its supported range; a zero or
    /// oversized bound can never disable a limit.
    fn effective(&self) -> ThreadingConfig {
        ThreadingConfig {
            max_messages: self.max_messages.clamp(1, MAX_THREAD_MESSAGES),
            max_thread_size: self.max_thread_size.clamp(1, MAX_THREAD_SIZE),
            max_depth: self.max_depth.clamp(1, MAX_THREAD_DEPTH),
            max_references: self.max_references.clamp(1, MAX_REFERENCES_PER_MESSAGE),
            subject_fallback: self.subject_fallback,
            require_participant_overlap: self.require_participant_overlap,
        }
    }
}

/// One message as the threading planner sees it. Bodies are
/// never carried: threading is a header/metadata surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadInput {
    pub id: String,
    pub message_id_header: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub subject: String,
    pub from: Address,
    pub recipients: Vec<Address>,
    pub date_unix: i64,
    pub unread: bool,
    pub flagged: bool,
}

impl ThreadInput {
    pub fn from_message(m: &Message) -> ThreadInput {
        let mut recipients = m.to.clone();
        recipients.extend(m.cc.iter().cloned());
        ThreadInput {
            id: m.id.clone(),
            message_id_header: m.message_id_header.clone(),
            in_reply_to: m.in_reply_to.clone(),
            references: m.references.clone(),
            subject: m.subject.clone(),
            from: m.from.clone(),
            recipients,
            date_unix: m.date_unix,
            unread: m.is_unread(),
            flagged: m.flags.flagged,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadParticipant {
    /// Canonical address (lower-cased, validated).
    pub address: String,
    /// Sanitised display name; falls back to the local part.
    pub display_name: String,
}

/// How a node came to sit where it sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    /// Thread root with no parent evidence.
    Root,
    /// Parent found via References / In-Reply-To.
    Header,
    /// Parent header names a message not in the input; the
    /// parent node is a placeholder.
    MissingParent,
    /// Attached by the normalized-subject heuristic.
    SubjectFallback,
    /// Header link refused because it would close a cycle.
    CycleBroken,
    /// Re-parented onto a shallower ancestor by the depth cap.
    DepthCapped,
}

impl LinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkKind::Root => "root",
            LinkKind::Header => "header",
            LinkKind::MissingParent => "missing_parent",
            LinkKind::SubjectFallback => "subject_fallback",
            LinkKind::CycleBroken => "cycle_broken",
            LinkKind::DepthCapped => "depth_capped",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadNode {
    /// Local message id, or the missing Message-ID for a
    /// placeholder node.
    pub id: String,
    pub parent_id: Option<String>,
    pub depth: usize,
    pub date_unix: i64,
    pub unread: bool,
    pub flagged: bool,
    /// True when this node stands in for a referenced message
    /// that is not in the input.
    pub placeholder: bool,
    pub link: LinkKind,
    /// The immediate parent Message-ID when it is missing.
    pub missing_parent_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedThread {
    pub root_id: String,
    /// Normalized subject of the earliest real message.
    pub subject: String,
    /// Nodes in deterministic depth-first pre-order.
    pub nodes: Vec<ThreadNode>,
    /// Real messages included (placeholders excluded).
    pub message_count: usize,
    pub placeholder_count: usize,
    pub unread_count: usize,
    pub flagged_count: usize,
    pub any_flagged: bool,
    pub participants: Vec<ThreadParticipant>,
    pub earliest_unix: i64,
    pub latest_unix: i64,
    pub max_depth: usize,
    /// Nodes omitted by the thread-size cap.
    pub truncated_count: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadingReport {
    pub input_messages: usize,
    /// Dropped by the input cap (oldest first).
    pub dropped_messages: usize,
    pub thread_count: usize,
    pub placeholder_nodes: usize,
    pub missing_parents: usize,
    pub duplicate_message_ids: usize,
    pub invalid_message_ids: usize,
    pub self_references: usize,
    pub cycles_broken: usize,
    pub depth_capped: usize,
    pub subject_merges: usize,
    pub truncated_references: usize,
    pub truncated_nodes: usize,
    pub invalid_participants: usize,
    pub truncated_participants: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadPlan {
    pub threads: Vec<PlannedThread>,
    pub report: ThreadingReport,
}

impl ThreadPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} thread(s) from {} message(s); {} missing parent(s), {} cycle(s) broken, {} subject merge(s)",
            self.report.thread_count,
            self.report.input_messages - self.report.dropped_messages,
            self.report.missing_parents,
            self.report.cycles_broken,
            self.report.subject_merges
        )
    }
}

/// Canonicalise a Message-ID header value: strip surrounding
/// angle brackets and whitespace/control/bidi characters, reject
/// empty/oversized values and values still containing brackets
/// or whitespace, lower-case only the domain part.
pub fn canonical_message_id(raw: &str) -> Option<String> {
    // Borrow when nothing needs stripping (the common case,
    // and the hostile oversized-header case: the length
    // refusal below then happens without first allocating a
    // cleaned copy of the whole value).
    fn stripped(c: char) -> bool {
        c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
    }
    let cleaned: std::borrow::Cow<'_, str> = if raw.chars().any(stripped) {
        std::borrow::Cow::Owned(raw.chars().filter(|c| !stripped(*c)).collect())
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let mut s = cleaned.trim();
    while s.len() >= 2 && s.starts_with('<') && s.ends_with('>') {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty()
        || s.len() > MAX_MESSAGE_ID_BYTES
        || s.chars()
            .any(|c| c.is_whitespace() || c == '<' || c == '>' || c.is_control())
    {
        return None;
    }
    Some(match s.rsplit_once('@') {
        Some((local, domain))
            if !local.is_empty()
                && !domain.is_empty()
                && domain.bytes().any(|b| b.is_ascii_uppercase()) =>
        {
            let mut out = String::with_capacity(s.len());
            out.push_str(local);
            out.push('@');
            out.push_str(domain);
            out[local.len() + 1..].make_ascii_lowercase();
            out
        }
        _ => s.to_string(),
    })
}

/// Canonicalise a mailbox address for participant identity:
/// trim, strip one pair of angle brackets, lower-case, and
/// validate with the crate's address check. `+tags` and dots
/// are preserved (distinct participants).
pub fn canonical_address(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 2 && s.starts_with('<') && s.ends_with('>') {
        s = s[1..s.len() - 1].trim();
    }
    let lower = s.to_ascii_lowercase();
    is_valid_email(&lower).then_some(lower)
}

/// Sanitise one participant: canonical address plus a display
/// name with control/bidi/zero-width characters stripped. A
/// display name that is itself a different valid address is
/// dropped (the classic spoof shape); an empty name falls back
/// to the address local part.
pub fn sanitize_participant(address: &Address) -> Option<ThreadParticipant> {
    let canonical = canonical_address(&address.email)?;
    let mut name = address
        .name
        .as_deref()
        .map(|n| sanitize_display_text(n, MAX_PARTICIPANT_NAME_CHARS))
        .unwrap_or_default();
    if let Some(name_addr) = canonical_address(&name) {
        if name_addr != canonical {
            name.clear();
        }
    }
    if name.is_empty() {
        name = sanitize_display_text(
            canonical.split('@').next().unwrap_or_default(),
            MAX_PARTICIPANT_NAME_CHARS,
        );
    }
    Some(ThreadParticipant {
        address: canonical,
        display_name: name,
    })
}

/// Parse one leading reply/forward prefix; returns the rest.
fn strip_subject_prefix(s: &str) -> Option<&str> {
    let token_end = s.find(|c: char| !c.is_alphabetic()).unwrap_or(s.len());
    if token_end == 0 {
        return None;
    }
    let token = &s[..token_end];
    // Prefixes are ASCII: compare in place for ASCII tokens,
    // keep the allocating Unicode fold for the rest (a
    // non-ASCII letter can still lower-case into a prefix).
    let is_prefix = if token.is_ascii() {
        SUBJECT_PREFIXES
            .iter()
            .any(|p| token.eq_ignore_ascii_case(p))
    } else {
        SUBJECT_PREFIXES.contains(&token.to_lowercase().as_str())
    };
    if !is_prefix {
        return None;
    }
    let mut rest = s[token_end..].trim_start();
    // Optional count: Re[2]: / Re(2): / Re^2:
    if let Some(stripped) = rest.strip_prefix('[').or_else(|| rest.strip_prefix('(')) {
        let close = if rest.starts_with('[') { ']' } else { ')' };
        let end = stripped.find(close)?;
        if end > 0 && stripped[..end].bytes().all(|b| b.is_ascii_digit()) {
            rest = stripped[end + 1..].trim_start();
        }
    } else if let Some(stripped) = rest.strip_prefix('^') {
        let digits: usize = stripped.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            rest = stripped[digits..].trim_start();
        }
    }
    let rest = rest.strip_prefix(':').or_else(|| rest.strip_prefix('：'))?;
    Some(rest.trim_start())
}

/// True when the subject starts with a reply/forward prefix in
/// any supported locale.
pub fn subject_has_reply_prefix(subject: &str) -> bool {
    strip_subject_prefix(subject.trim()).is_some()
}

/// Normalize a subject for threading: repeatedly strip locale
/// reply/forward prefixes and `[list]` tags, drop a trailing
/// `(fwd)`, strip control/bidi characters, collapse whitespace,
/// and cap the length. Case is preserved for display; callers
/// compare lower-cased.
pub fn normalize_thread_subject(subject: &str) -> String {
    // Slice-only stripping: each step returns a strict
    // suffix, so a subject carrying thousands of stacked
    // `Re:` / `[list]` prefixes is linear instead of
    // copying the remaining string per prefix.
    let mut s = subject.trim();
    loop {
        let trimmed = s.trim_start();
        let next = if let Some(rest) = strip_subject_prefix(trimmed) {
            Some(rest)
        } else if trimmed.starts_with('[') {
            trimmed.find(']').map(|end| trimmed[end + 1..].trim_start())
        } else {
            None
        };
        match next {
            Some(n) => s = n,
            None => break,
        }
    }
    if s.len() >= "(fwd)".len()
        && s.get(s.len() - "(fwd)".len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case("(fwd)"))
    {
        s = &s[..s.len() - "(fwd)".len()];
    }
    sanitize_display_text(s, MAX_THREAD_SUBJECT_CHARS)
}

// ---------------- planner internals ----------------

struct Node {
    id: String,
    input: Option<usize>, // index into kept inputs; None = placeholder
    parent: Option<usize>,
    children: Vec<usize>,
    date_unix: i64,
    link: LinkKind,
    missing_parent_id: Option<String>,
    has_header_linkage: bool,
}

/// Would linking `child` under `parent` close a cycle?
fn creates_cycle(nodes: &[Node], child: usize, parent: usize) -> bool {
    let mut cur = Some(parent);
    let mut steps = 0usize;
    while let Some(i) = cur {
        if i == child {
            return true;
        }
        steps += 1;
        if steps > nodes.len() + 1 {
            return true; // corrupt chain: refuse rather than loop
        }
        cur = nodes[i].parent;
    }
    false
}

fn link(
    nodes: &mut [Node],
    child: usize,
    parent: usize,
    kind: LinkKind,
    report: &mut ThreadingReport,
) -> bool {
    if child == parent || nodes[child].parent.is_some() {
        return false;
    }
    if creates_cycle(nodes, child, parent) {
        report.cycles_broken += 1;
        if nodes[child].input.is_some() {
            nodes[child].link = LinkKind::CycleBroken;
        }
        return false;
    }
    nodes[child].parent = Some(parent);
    nodes[parent].children.push(child);
    if nodes[child].input.is_some() {
        nodes[child].link = kind;
    }
    true
}

/// Plan conversation trees for `inputs`. Pure and deterministic:
/// input order does not affect the result.
pub fn plan_threads(inputs: &[ThreadInput], config: &ThreadingConfig) -> ThreadPlan {
    let config = config.effective();
    let mut report = ThreadingReport {
        input_messages: inputs.len(),
        ..ThreadingReport::default()
    };

    // Deterministic order; keep the newest `max_messages`.
    let mut kept: Vec<&ThreadInput> = inputs.iter().collect();
    kept.sort_by(|a, b| {
        a.date_unix
            .cmp(&b.date_unix)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.subject.cmp(&b.subject))
    });
    if kept.len() > config.max_messages {
        report.dropped_messages = kept.len() - config.max_messages;
        kept.drain(..report.dropped_messages);
    }

    // Real nodes first, with unique local ids.
    let mut nodes: Vec<Node> = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    for (i, input) in kept.iter().enumerate() {
        let mut id = sanitize_display_text(&input.id, 256);
        if id.is_empty() || !used_ids.insert(id.clone()) {
            id = format!("msg-{}", i + 1);
            let mut n = 1usize;
            while !used_ids.insert(id.clone()) {
                n += 1;
                id = format!("msg-{}-{n}", i + 1);
            }
        }
        nodes.push(Node {
            id,
            input: Some(i),
            parent: None,
            children: Vec::new(),
            date_unix: input.date_unix,
            link: LinkKind::Root,
            missing_parent_id: None,
            has_header_linkage: false,
        });
    }

    // Message-ID map: first chronological occurrence is the
    // link target; later duplicates are counted, still nodes.
    let mut by_header: HashMap<String, usize> = HashMap::new();
    let mut own_header: Vec<Option<String>> = vec![None; kept.len()];
    for (i, input) in kept.iter().enumerate() {
        if let Some(raw) = &input.message_id_header {
            match canonical_message_id(raw) {
                Some(id) => {
                    if by_header.contains_key(&id) {
                        report.duplicate_message_ids += 1;
                    } else {
                        by_header.insert(id.clone(), i);
                    }
                    own_header[i] = Some(id);
                }
                None => report.invalid_message_ids += 1,
            }
        }
    }

    // Placeholder budget: bounded by the input cap, so a
    // hostile References chain cannot mint unbounded nodes,
    // while one orphan chain may still nest several ancestors.
    let placeholder_budget = config.max_messages;
    let mut placeholders: HashMap<String, usize> = HashMap::new();

    for i in 0..kept.len() {
        let input = kept[i];
        let mut chain: Vec<String> = Vec::new();
        // A hostile References list can carry far more
        // entries than the 64 honoured; dedup by linear
        // scan would be quadratic in its length. Small
        // lists keep the scan (no extra allocation).
        let mut seen: Option<HashSet<String>> = (input.references.len() > 128).then(HashSet::new);
        for raw in &input.references {
            match canonical_message_id(raw) {
                Some(id) => {
                    if Some(&id) == own_header[i].as_ref() {
                        report.self_references += 1;
                    } else if let Some(seen) = &mut seen {
                        if seen.insert(id.clone()) {
                            chain.push(id);
                        }
                    } else if !chain.contains(&id) {
                        chain.push(id);
                    }
                }
                None => report.invalid_message_ids += 1,
            }
        }
        if chain.len() > config.max_references {
            report.truncated_references += chain.len() - config.max_references;
            chain.drain(..chain.len() - config.max_references);
        }
        if let Some(raw) = &input.in_reply_to {
            match canonical_message_id(raw) {
                Some(id) => {
                    if Some(&id) == own_header[i].as_ref() {
                        report.self_references += 1;
                    } else if !chain.contains(&id) {
                        chain.push(id);
                    }
                }
                None => report.invalid_message_ids += 1,
            }
        }
        if chain.is_empty() {
            continue;
        }
        nodes[i].has_header_linkage = true;
        let immediate = chain.last().cloned();
        let mut prev: Option<usize> = None;
        for header in &chain {
            let target = if let Some(&idx) = by_header.get(header) {
                Some(idx)
            } else if let Some(&idx) = placeholders.get(header) {
                Some(idx)
            } else if placeholders.len() < placeholder_budget {
                let idx = nodes.len();
                nodes.push(Node {
                    id: header.clone(),
                    input: None,
                    parent: None,
                    children: Vec::new(),
                    date_unix: input.date_unix,
                    link: LinkKind::Root,
                    missing_parent_id: None,
                    has_header_linkage: true,
                });
                placeholders.insert(header.clone(), idx);
                Some(idx)
            } else {
                None // budget exhausted: skip this ancestor
            };
            if let Some(target) = target {
                if target != i {
                    if let Some(p) = prev {
                        link(&mut nodes, target, p, LinkKind::Header, &mut report);
                    }
                    // Placeholder dates track their earliest child.
                    if nodes[target].input.is_none() && input.date_unix < nodes[target].date_unix {
                        nodes[target].date_unix = input.date_unix;
                    }
                    prev = Some(target);
                }
            }
        }
        if let Some(parent) = prev {
            let missing = nodes[parent].input.is_none();
            if link(
                &mut nodes,
                i,
                parent,
                if missing {
                    LinkKind::MissingParent
                } else {
                    LinkKind::Header
                },
                &mut report,
            ) && missing
            {
                nodes[i].missing_parent_id = immediate;
                report.missing_parents += 1;
            }
        }
    }
    report.placeholder_nodes = placeholders.len();

    // Subject fallback over header-less real roots.
    if config.subject_fallback {
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for i in 0..kept.len() {
            if nodes[i].parent.is_none() && !nodes[i].has_header_linkage {
                let key = normalize_thread_subject(&kept[i].subject).to_lowercase();
                if !key.is_empty() {
                    groups.entry(key).or_default().push(i);
                }
            }
        }
        for idxs in groups.into_values() {
            if idxs.len() < 2
                || !idxs
                    .iter()
                    .any(|&i| subject_has_reply_prefix(&kept[i].subject))
            {
                continue;
            }
            // idxs are chronological (kept order); anchor is first.
            let anchor = idxs[0];
            let mut anchor_participants: HashSet<String> =
                participant_addresses(kept[anchor]).into_iter().collect();
            for &i in &idxs[1..] {
                let mine = participant_addresses(kept[i]);
                let overlaps = mine.iter().any(|a| anchor_participants.contains(a));
                if config.require_participant_overlap && !overlaps {
                    continue;
                }
                if link(
                    &mut nodes,
                    i,
                    anchor,
                    LinkKind::SubjectFallback,
                    &mut report,
                ) {
                    report.subject_merges += 1;
                    anchor_participants.extend(mine);
                }
            }
        }
    }

    // Depth cap: flatten nodes deeper than the cap onto their
    // ancestor at depth `max_depth - 1`. Re-parenting only
    // ever shallows the moved subtree, so the first too-deep
    // node (by index) strictly advances: one index-order pass
    // with maintained depths performs exactly the same caps,
    // in the same order, as rescanning from scratch after
    // every cap -- which was cubic on a deep reply chain
    // (thousands of caps x quadratic depth recomputation).
    let mut depths = compute_depths(&nodes);
    for deep in 0..nodes.len() {
        if depths[deep] <= config.max_depth {
            continue;
        }
        let mut ancestor = deep;
        while depths[ancestor] > config.max_depth.saturating_sub(1) {
            match nodes[ancestor].parent {
                Some(p) => ancestor = p,
                None => break,
            }
        }
        if ancestor == deep {
            break; // cannot happen with max_depth >= 1; stay safe
        }
        let delta = depths[deep] - config.max_depth;
        if let Some(old) = nodes[deep].parent.take() {
            nodes[old].children.retain(|&c| c != deep);
        }
        nodes[deep].parent = Some(ancestor);
        nodes[ancestor].children.push(deep);
        // The moved subtree shallows by exactly `delta`
        // (the parent graph is acyclic: `link` refuses
        // cycles), keeping `depths` exact for later nodes.
        let mut stack = vec![deep];
        while let Some(node) = stack.pop() {
            depths[node] -= delta;
            stack.extend_from_slice(&nodes[node].children);
        }
        if nodes[deep].input.is_some() {
            nodes[deep].link = LinkKind::DepthCapped;
        }
        report.depth_capped += 1;
    }

    // Sort children deterministically, then emit threads.
    for i in 0..nodes.len() {
        let mut children = std::mem::take(&mut nodes[i].children);
        children.sort_by(|&a, &b| {
            nodes[a]
                .date_unix
                .cmp(&nodes[b].date_unix)
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        nodes[i].children = children;
    }
    let depths = compute_depths(&nodes);
    let mut threads: Vec<PlannedThread> = Vec::new();
    for root in 0..nodes.len() {
        if nodes[root].parent.is_some() {
            continue;
        }
        // Iterative DFS pre-order.
        let mut order: Vec<usize> = Vec::new();
        let mut stack = vec![root];
        while let Some(i) = stack.pop() {
            order.push(i);
            for &child in nodes[i].children.iter().rev() {
                stack.push(child);
            }
        }
        let truncated_count = order.len().saturating_sub(config.max_thread_size);
        report.truncated_nodes += truncated_count;
        order.truncate(config.max_thread_size);

        let mut thread_nodes: Vec<ThreadNode> = Vec::new();
        let mut participants: Vec<ThreadParticipant> = Vec::new();
        let mut seen_participants: HashSet<String> = HashSet::new();
        let mut subject = String::new();
        let mut earliest = i64::MAX;
        let mut latest = i64::MIN;
        // Participants/subject follow chronological real nodes.
        let mut chronological: Vec<usize> = order
            .iter()
            .copied()
            .filter(|&i| nodes[i].input.is_some())
            .collect();
        chronological.sort_by(|&a, &b| {
            nodes[a]
                .date_unix
                .cmp(&nodes[b].date_unix)
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        for &i in &chronological {
            let input = kept[nodes[i].input.unwrap()];
            if subject.is_empty() {
                subject = normalize_thread_subject(&input.subject);
            }
            earliest = earliest.min(input.date_unix);
            latest = latest.max(input.date_unix);
            for address in std::iter::once(&input.from).chain(input.recipients.iter()) {
                match sanitize_participant(address) {
                    Some(p) => {
                        if seen_participants.insert(p.address.clone()) {
                            if participants.len() < MAX_THREAD_PARTICIPANTS {
                                participants.push(p);
                            } else {
                                report.truncated_participants += 1;
                            }
                        }
                    }
                    None => report.invalid_participants += 1,
                }
            }
        }
        for &i in &order {
            let (unread, flagged) = match nodes[i].input {
                Some(idx) => (kept[idx].unread, kept[idx].flagged),
                None => (false, false),
            };
            thread_nodes.push(ThreadNode {
                id: nodes[i].id.clone(),
                parent_id: nodes[i].parent.map(|p| nodes[p].id.clone()),
                depth: depths[i],
                date_unix: nodes[i].date_unix,
                unread,
                flagged,
                placeholder: nodes[i].input.is_none(),
                link: nodes[i].link,
                missing_parent_id: nodes[i].missing_parent_id.clone(),
            });
        }
        let message_count = thread_nodes.iter().filter(|n| !n.placeholder).count();
        threads.push(PlannedThread {
            root_id: nodes[root].id.clone(),
            subject,
            unread_count: thread_nodes.iter().filter(|n| n.unread).count(),
            flagged_count: thread_nodes.iter().filter(|n| n.flagged).count(),
            any_flagged: thread_nodes.iter().any(|n| n.flagged),
            placeholder_count: thread_nodes.iter().filter(|n| n.placeholder).count(),
            message_count,
            participants,
            earliest_unix: if message_count == 0 {
                nodes[root].date_unix
            } else {
                earliest
            },
            latest_unix: if message_count == 0 {
                nodes[root].date_unix
            } else {
                latest
            },
            max_depth: thread_nodes.iter().map(|n| n.depth).max().unwrap_or(0),
            truncated_count,
            nodes: thread_nodes,
        });
    }
    // Lower-case each subject once, not per comparison.
    let lowered: Vec<String> = threads.iter().map(|t| t.subject.to_lowercase()).collect();
    let mut order: Vec<usize> = (0..threads.len()).collect();
    order.sort_by(|&a, &b| {
        threads[b]
            .latest_unix
            .cmp(&threads[a].latest_unix)
            .then_with(|| lowered[a].cmp(&lowered[b]))
            .then_with(|| threads[a].root_id.cmp(&threads[b].root_id))
    });
    let mut slots: Vec<Option<PlannedThread>> = threads.into_iter().map(Some).collect();
    let threads: Vec<PlannedThread> = order
        .into_iter()
        .map(|i| slots[i].take().expect("permutation index"))
        .collect();
    report.thread_count = threads.len();
    ThreadPlan { threads, report }
}

fn participant_addresses(input: &ThreadInput) -> Vec<String> {
    std::iter::once(&input.from)
        .chain(input.recipients.iter())
        .filter_map(|a| canonical_address(&a.email))
        .collect()
}

fn compute_depths(nodes: &[Node]) -> Vec<usize> {
    // Memoized ancestor walks: linear on a deep chain
    // instead of one full walk per node.
    const UNKNOWN: usize = usize::MAX;
    let mut depths = vec![UNKNOWN; nodes.len()];
    let mut visiting = vec![false; nodes.len()];
    let mut path: Vec<usize> = Vec::new();
    for i in 0..nodes.len() {
        if depths[i] != UNKNOWN {
            continue;
        }
        path.clear();
        let mut cur = i;
        let mut base = loop {
            if depths[cur] != UNKNOWN {
                break depths[cur];
            }
            if visiting[cur] {
                // A parent cycle cannot arise through
                // `link`; keep the old bounded-walk
                // depths verbatim if one ever did.
                return compute_depths_bounded(nodes);
            }
            match nodes[cur].parent {
                Some(parent) => {
                    visiting[cur] = true;
                    path.push(cur);
                    cur = parent;
                }
                None => {
                    depths[cur] = 0;
                    break 0;
                }
            }
        };
        for &node in path.iter().rev() {
            base += 1;
            depths[node] = base;
            visiting[node] = false;
        }
    }
    depths
}

fn compute_depths_bounded(nodes: &[Node]) -> Vec<usize> {
    let mut depths = vec![0usize; nodes.len()];
    for i in 0..nodes.len() {
        let mut depth = 0usize;
        let mut cur = nodes[i].parent;
        let mut steps = 0usize;
        while let Some(p) = cur {
            depth += 1;
            steps += 1;
            if steps > nodes.len() + 1 {
                break;
            }
            cur = nodes[p].parent;
        }
        depths[i] = depth;
    }
    depths
}

/// Convenience: plan directly over stored messages.
pub fn plan_threads_from_messages(messages: &[&Message], config: &ThreadingConfig) -> ThreadPlan {
    let inputs: Vec<ThreadInput> = messages
        .iter()
        .map(|m| ThreadInput::from_message(m))
        .collect();
    plan_threads(&inputs, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str, date: i64) -> ThreadInput {
        ThreadInput {
            id: id.into(),
            message_id_header: Some(format!("{id}@example.com")),
            in_reply_to: None,
            references: Vec::new(),
            subject: "Hello".into(),
            from: Address::new(Some("Alice"), "alice@example.com"),
            recipients: vec![Address::new(Some("Bob"), "bob@example.com")],
            date_unix: date,
            unread: false,
            flagged: false,
        }
    }

    fn reply(id: &str, date: i64, parent: &str, refs: &[&str]) -> ThreadInput {
        let mut m = msg(id, date);
        m.in_reply_to = Some(format!("{parent}@example.com"));
        m.references = refs.iter().map(|r| format!("{r}@example.com")).collect();
        m.subject = "Re: Hello".into();
        m
    }

    #[test]
    fn references_chain_builds_tree() {
        let inputs = vec![
            msg("a", 100),
            reply("b", 200, "a", &["a"]),
            reply("c", 300, "b", &["a", "b"]),
        ];
        let plan = plan_threads(&inputs, &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        let t = &plan.threads[0];
        assert_eq!(t.root_id, "a");
        assert_eq!(t.message_count, 3);
        assert_eq!(t.max_depth, 2);
        let ids: Vec<&str> = t.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(t.nodes[2].parent_id.as_deref(), Some("b"));
        assert_eq!(t.nodes[2].link, LinkKind::Header);
        assert_eq!(t.subject, "Hello");
    }

    #[test]
    fn in_reply_to_alone_links() {
        let mut b = msg("b", 200);
        b.in_reply_to = Some("<a@example.com>".into());
        let plan = plan_threads(&[msg("a", 100), b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        assert_eq!(plan.threads[0].nodes[1].parent_id.as_deref(), Some("a"));
    }

    #[test]
    fn missing_parent_becomes_placeholder() {
        let plan = plan_threads(
            &[reply("b", 200, "ghost", &["ghost"])],
            &ThreadingConfig::default(),
        );
        assert_eq!(plan.threads.len(), 1);
        let t = &plan.threads[0];
        assert_eq!(t.placeholder_count, 1);
        assert_eq!(t.message_count, 1);
        assert!(t.nodes[0].placeholder);
        assert_eq!(t.nodes[0].id, "ghost@example.com");
        assert_eq!(t.nodes[1].link, LinkKind::MissingParent);
        assert_eq!(
            t.nodes[1].missing_parent_id.as_deref(),
            Some("ghost@example.com")
        );
        assert_eq!(plan.report.missing_parents, 1);
    }

    #[test]
    fn missing_ancestor_chain_placeholders_nest() {
        let plan = plan_threads(
            &[reply("c", 300, "b", &["a", "b"])],
            &ThreadingConfig::default(),
        );
        let t = &plan.threads[0];
        assert_eq!(t.placeholder_count, 2);
        assert_eq!(t.max_depth, 2);
        assert_eq!(t.nodes[1].parent_id.as_deref(), Some("a@example.com"));
    }

    #[test]
    fn late_parent_fills_placeholder_position() {
        // Reply arrives (in input) before its parent exists as a
        // separate message later in the slice; order must not matter.
        let inputs = vec![reply("b", 200, "a", &["a"]), msg("a", 100)];
        let plan = plan_threads(&inputs, &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        assert_eq!(plan.threads[0].placeholder_count, 0);
        assert_eq!(plan.threads[0].root_id, "a");
    }

    #[test]
    fn cycle_is_broken_not_looped() {
        let mut a = msg("a", 100);
        a.in_reply_to = Some("b@example.com".into());
        let mut b = msg("b", 200);
        b.in_reply_to = Some("a@example.com".into());
        let plan = plan_threads(&[a, b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        assert_eq!(plan.report.cycles_broken, 1);
        assert_eq!(plan.threads[0].message_count, 2);
    }

    #[test]
    fn self_reference_ignored() {
        let mut a = msg("a", 100);
        a.in_reply_to = Some("a@example.com".into());
        a.references = vec!["a@example.com".into()];
        let plan = plan_threads(&[a], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        assert_eq!(plan.threads[0].nodes[0].link, LinkKind::Root);
        assert!(plan.report.self_references >= 1);
    }

    #[test]
    fn duplicate_message_id_first_wins() {
        let mut dup = msg("dup", 150);
        dup.message_id_header = Some("a@example.com".into());
        let inputs = vec![msg("a", 100), dup, reply("b", 200, "a", &["a"])];
        let plan = plan_threads(&inputs, &ThreadingConfig::default());
        assert_eq!(plan.report.duplicate_message_ids, 1);
        let main = plan
            .threads
            .iter()
            .find(|t| t.root_id == "a")
            .expect("thread rooted at first a");
        assert_eq!(main.message_count, 2);
    }

    #[test]
    fn domain_case_insensitive_local_case_sensitive() {
        let mut b = msg("b", 200);
        b.in_reply_to = Some("a@EXAMPLE.COM".into());
        let plan = plan_threads(&[msg("a", 100), b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        let mut c = msg("c", 200);
        c.in_reply_to = Some("A@example.com".into());
        let plan = plan_threads(&[msg("a", 100), c], &ThreadingConfig::default());
        assert_eq!(plan.report.missing_parents, 1);
    }

    #[test]
    fn subject_fallback_merges_headerless_replies() {
        let mut a = msg("a", 100);
        a.message_id_header = None;
        let mut b = msg("b", 200);
        b.message_id_header = None;
        b.subject = "Re: Hello".into();
        b.from = Address::new(Some("Bob"), "bob@example.com");
        b.recipients = vec![Address::new(None, "alice@example.com")];
        let plan = plan_threads(&[a, b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        assert_eq!(plan.report.subject_merges, 1);
        assert_eq!(plan.threads[0].nodes[1].link, LinkKind::SubjectFallback);
    }

    #[test]
    fn subject_fallback_needs_reply_prefix() {
        let mut a = msg("a", 100);
        a.message_id_header = None;
        let mut b = msg("b", 200);
        b.message_id_header = None;
        let plan = plan_threads(&[a, b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 2);
    }

    #[test]
    fn subject_fallback_needs_participant_overlap() {
        let mut a = msg("a", 100);
        a.message_id_header = None;
        let mut b = msg("b", 200);
        b.message_id_header = None;
        b.subject = "Re: Hello".into();
        b.from = Address::new(None, "carol@example.com");
        b.recipients = vec![Address::new(None, "dave@example.com")];
        let plan = plan_threads(&[a.clone(), b.clone()], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 2);
        let relaxed = ThreadingConfig {
            require_participant_overlap: false,
            ..ThreadingConfig::default()
        };
        assert_eq!(plan_threads(&[a, b], &relaxed).threads.len(), 1);
    }

    #[test]
    fn subject_fallback_can_be_disabled() {
        let mut a = msg("a", 100);
        a.message_id_header = None;
        let mut b = msg("b", 200);
        b.message_id_header = None;
        b.subject = "Re: Hello".into();
        let cfg = ThreadingConfig {
            subject_fallback: false,
            ..ThreadingConfig::default()
        };
        assert_eq!(plan_threads(&[a, b], &cfg).threads.len(), 2);
    }

    #[test]
    fn header_linked_roots_do_not_subject_merge() {
        // Both have header linkage (missing parents): subject
        // fallback must not glue two distinct orphan chains.
        let a = reply("a", 100, "ghost1", &["ghost1"]);
        let b = reply("b", 200, "ghost2", &["ghost2"]);
        let plan = plan_threads(&[a, b], &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 2);
        assert_eq!(plan.report.subject_merges, 0);
    }

    #[test]
    fn normalize_subject_locale_prefixes() {
        for raw in [
            "Re: Hello",
            "RE: Hello",
            "Fwd: Hello",
            "Fw: Hello",
            "Aw: Hello",
            "Wg: Hello",
            "Sv: Hello",
            "Antw: Hello",
            "Doorst: Hello",
            "Tr: Hello",
            "Re[2]: Hello",
            "Re^3: Hello",
            "Re: Aw: [list] Hello",
            "[announce] Re: Hello",
            "Hello (fwd)",
        ] {
            assert_eq!(normalize_thread_subject(raw), "Hello", "{raw}");
        }
        assert_eq!(
            normalize_thread_subject("Research: Hello"),
            "Research: Hello"
        );
        assert_eq!(normalize_thread_subject("  Hello   world "), "Hello world");
        assert!(!subject_has_reply_prefix("Hello"));
        assert!(subject_has_reply_prefix("Aw: Hello"));
    }

    #[test]
    fn normalize_subject_strips_bidi_and_controls() {
        let raw = "Re: Hel\u{202e}lo\u{0007} world";
        assert_eq!(normalize_thread_subject(raw), "Hello world");
    }

    #[test]
    fn participant_sanitisation() {
        let p = sanitize_participant(&Address::new(
            Some("Al\u{202e}ice\u{200b}  Smith"),
            " Alice@Example.COM ",
        ))
        .unwrap();
        assert_eq!(p.address, "alice@example.com");
        assert_eq!(p.display_name, "Alice Smith");
        // Spoof shape: display name is a different address.
        let p = sanitize_participant(&Address::new(
            Some("boss@example.com"),
            "mallory@example.com",
        ))
        .unwrap();
        assert_eq!(p.display_name, "mallory");
        // Plus tags stay distinct.
        assert_ne!(
            canonical_address("a+x@example.com"),
            canonical_address("a@example.com")
        );
        assert!(sanitize_participant(&Address::new(None, "not an address")).is_none());
        assert_eq!(
            canonical_address("<Bob@Example.com>"),
            Some("bob@example.com".into())
        );
    }

    #[test]
    fn unread_flag_rollup_and_participants() {
        let mut a = msg("a", 100);
        a.unread = true;
        let mut b = reply("b", 200, "a", &["a"]);
        b.unread = true;
        b.flagged = true;
        b.from = Address::new(Some("Bob"), "BOB@example.com");
        b.recipients = vec![Address::new(None, "alice@example.com")];
        let plan = plan_threads(&[a, b], &ThreadingConfig::default());
        let t = &plan.threads[0];
        assert_eq!(t.unread_count, 2);
        assert_eq!(t.flagged_count, 1);
        assert!(t.any_flagged);
        let addrs: Vec<&str> = t.participants.iter().map(|p| p.address.as_str()).collect();
        assert_eq!(addrs, ["alice@example.com", "bob@example.com"]);
        assert_eq!(t.earliest_unix, 100);
        assert_eq!(t.latest_unix, 200);
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let inputs = vec![
            msg("a", 100),
            reply("b", 200, "a", &["a"]),
            reply("c", 200, "a", &["a"]),
            msg("z", 50),
        ];
        let forward = plan_threads(&inputs, &ThreadingConfig::default());
        let mut reversed = inputs.clone();
        reversed.reverse();
        let backward = plan_threads(&reversed, &ThreadingConfig::default());
        assert_eq!(forward, backward);
        // Siblings at the same date order by id.
        let t = &forward.threads[0];
        let ids: Vec<&str> = t.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
    }

    #[test]
    fn threads_sorted_latest_first() {
        let mut old = msg("old", 100);
        old.subject = "Old".into();
        let mut new = msg("new", 900);
        new.subject = "New".into();
        let plan = plan_threads(&[old, new], &ThreadingConfig::default());
        assert_eq!(plan.threads[0].root_id, "new");
        assert_eq!(plan.threads[1].root_id, "old");
    }

    #[test]
    fn input_cap_keeps_newest() {
        let inputs: Vec<ThreadInput> = (0..10).map(|i| msg(&format!("m{i}"), i * 100)).collect();
        let cfg = ThreadingConfig {
            max_messages: 3,
            ..ThreadingConfig::default()
        };
        let plan = plan_threads(&inputs, &cfg);
        assert_eq!(plan.report.dropped_messages, 7);
        assert_eq!(plan.report.thread_count, 3);
    }

    #[test]
    fn thread_size_cap_truncates_and_counts() {
        let mut inputs = vec![msg("a", 0)];
        for i in 1..10 {
            inputs.push(reply(
                &format!("m{i}"),
                i * 100,
                if i == 1 { "a" } else { "m1" },
                &["a"],
            ));
        }
        let cfg = ThreadingConfig {
            max_thread_size: 4,
            ..ThreadingConfig::default()
        };
        let plan = plan_threads(&inputs, &cfg);
        assert_eq!(plan.threads[0].nodes.len(), 4);
        assert_eq!(plan.threads[0].truncated_count, 6);
        assert_eq!(plan.report.truncated_nodes, 6);
    }

    #[test]
    fn depth_cap_flattens() {
        let mut inputs = vec![msg("m0", 0)];
        for i in 1..8 {
            let parent = format!("m{}", i - 1);
            inputs.push(reply(&format!("m{i}"), i * 100, &parent, &[&parent]));
        }
        let cfg = ThreadingConfig {
            max_depth: 2,
            ..ThreadingConfig::default()
        };
        let plan = plan_threads(&inputs, &cfg);
        assert_eq!(plan.threads.len(), 1);
        assert!(plan.threads[0].max_depth <= 2);
        assert!(plan.report.depth_capped > 0);
        assert_eq!(plan.threads[0].message_count, 8);
    }

    #[test]
    fn references_cap_keeps_nearest() {
        let refs: Vec<String> = (0..100).map(|i| format!("r{i}@example.com")).collect();
        let mut m = msg("x", 100);
        m.references = refs;
        m.in_reply_to = Some("r99@example.com".into());
        let cfg = ThreadingConfig {
            max_references: 4,
            ..ThreadingConfig::default()
        };
        let plan = plan_threads(&[m], &cfg);
        assert_eq!(plan.report.truncated_references, 96);
        assert!(plan.threads[0].placeholder_count <= 4);
    }

    #[test]
    fn hostile_headers_rejected() {
        assert!(canonical_message_id("").is_none());
        assert!(canonical_message_id("<>").is_none());
        assert!(canonical_message_id("a b@example.com").is_none());
        assert!(canonical_message_id(&"x".repeat(2000)).is_none());
        assert_eq!(
            canonical_message_id("<<a@Example.com>>"),
            Some("a@example.com".into())
        );
        let mut m = msg("x", 100);
        m.message_id_header = Some("bad id".into());
        m.references = vec!["also bad".into(), "".into()];
        let plan = plan_threads(&[m], &ThreadingConfig::default());
        assert_eq!(plan.report.invalid_message_ids, 3);
        assert_eq!(plan.threads.len(), 1);
    }

    #[test]
    fn empty_and_single_inputs() {
        let plan = plan_threads(&[], &ThreadingConfig::default());
        assert!(plan.threads.is_empty());
        assert_eq!(plan.report.thread_count, 0);
        let plan = plan_threads(&[msg("a", 1)], &ThreadingConfig::default());
        assert_eq!(plan.threads[0].message_count, 1);
    }

    #[test]
    fn branching_tree_preorder() {
        let inputs = vec![
            msg("a", 100),
            reply("b", 200, "a", &["a"]),
            reply("c", 300, "a", &["a"]),
            reply("d", 400, "b", &["a", "b"]),
        ];
        let plan = plan_threads(&inputs, &ThreadingConfig::default());
        let ids: Vec<&str> = plan.threads[0]
            .nodes
            .iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(ids, ["a", "b", "d", "c"]);
        assert_eq!(plan.threads[0].nodes[2].depth, 2);
    }

    #[test]
    fn invalid_participants_counted_not_fatal() {
        let mut a = msg("a", 100);
        a.from = Address::new(Some("Ghost"), "not-an-address");
        a.recipients = vec![Address::new(None, "also bad")];
        let plan = plan_threads(&[a], &ThreadingConfig::default());
        assert_eq!(plan.report.invalid_participants, 2);
        assert!(plan.threads[0].participants.is_empty());
    }

    #[test]
    fn config_bounds_cannot_be_disabled() {
        let cfg = ThreadingConfig {
            max_messages: 0,
            max_thread_size: usize::MAX,
            max_depth: 0,
            max_references: 0,
            ..ThreadingConfig::default()
        };
        let plan = plan_threads(&[msg("a", 1), msg("b", 2)], &cfg);
        assert_eq!(plan.report.dropped_messages, 1);
    }

    #[test]
    fn chief1441_deep_chain_depth_cap_exact() {
        // A 900-deep reply chain: every node past the depth
        // cap is flattened exactly once, the tree stays one
        // thread, and no returned depth exceeds the cap.
        let n = 900usize;
        let mut inputs = vec![msg("m0", 0)];
        for i in 1..n {
            inputs.push(reply(
                &format!("m{i}"),
                i as i64,
                &format!("m{}", i - 1),
                &[&format!("m{}", i - 1)],
            ));
        }
        let plan = plan_threads(&inputs, &ThreadingConfig::default());
        assert_eq!(plan.threads.len(), 1);
        let t = &plan.threads[0];
        assert_eq!(t.message_count, MAX_THREAD_SIZE);
        assert_eq!(t.truncated_count, n - MAX_THREAD_SIZE);
        assert!(t.max_depth <= MAX_THREAD_DEPTH, "{}", t.max_depth);
        assert_eq!(plan.report.depth_capped, n - 1 - MAX_THREAD_DEPTH);
        let capped = t
            .nodes
            .iter()
            .filter(|node| node.link == LinkKind::DepthCapped)
            .count();
        assert!(capped > 0);
        // Parent of a capped node sits one level above it.
        for node in &t.nodes {
            if node.link == LinkKind::DepthCapped {
                assert_eq!(node.depth, MAX_THREAD_DEPTH);
            }
        }
    }

    #[test]
    fn chief1441_subject_and_message_id_slicing_exact() {
        assert_eq!(
            normalize_thread_subject("Re: [list] Fwd: Hello (FWD)"),
            "Hello"
        );
        assert_eq!(normalize_thread_subject("AW: Antwort"), "Antwort");
        assert_eq!(normalize_thread_subject("[a][b]Re[2]: X"), "X");
        assert_eq!(normalize_thread_subject("Re^3: X"), "X");
        // Stacked prefixes strip fully (linear slice walk).
        let stacked = format!("{}Hello", "Re: ".repeat(5_000));
        assert_eq!(normalize_thread_subject(&stacked), "Hello");
        let stacked = format!("{}Hello", "[tag]".repeat(5_000));
        assert_eq!(normalize_thread_subject(&stacked), "Hello");
        // A non-prefix and a trailing (fwd) lookalike stay.
        assert_eq!(
            normalize_thread_subject("Regarding: Hello"),
            "Regarding: Hello"
        );
        assert_eq!(normalize_thread_subject("Hello (fwd) x"), "Hello (fwd) x");
        assert_eq!(
            canonical_message_id(" <<AbC@EXAMPLE.com>> "),
            Some("AbC@example.com".to_string())
        );
        assert_eq!(
            canonical_message_id("<a\u{200b}b@EXAMPLE.com>"),
            Some("ab@example.com".to_string())
        );
        assert_eq!(canonical_message_id(&"a".repeat(2_000)), None);
        assert_eq!(canonical_message_id("<a b@example.com>"), None);
        assert_eq!(
            canonical_message_id("plain-id"),
            Some("plain-id".to_string())
        );
    }

    #[test]
    fn chief1441_large_references_dedup_counts_exact() {
        // >128 references take the hash-set dedup path;
        // self/invalid/duplicate/truncated counts match the
        // linear-scan semantics.
        let mut a = msg("a", 100);
        let mut refs: Vec<String> = (0..300).map(|i| format!("r{i}@example.com")).collect();
        refs.extend((0..300).map(|i| format!("r{i}@example.com"))); // duplicates
        refs.push("a@example.com".into()); // self
        refs.push("not a valid id".into()); // invalid
        a.references = refs;
        a.in_reply_to = Some("r299@example.com".into());
        let plan = plan_threads(&[a], &ThreadingConfig::default());
        assert_eq!(plan.report.self_references, 1);
        assert_eq!(plan.report.invalid_message_ids, 1);
        assert_eq!(
            plan.report.truncated_references,
            300 - MAX_REFERENCES_PER_MESSAGE
        );
        assert_eq!(plan.report.placeholder_nodes, MAX_REFERENCES_PER_MESSAGE);
    }
}
