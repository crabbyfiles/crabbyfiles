//! Wiki-style links between notes: `[[Title]]`, `[[Title|alias]]`,
//! and `[[Title#Heading]]`, with backlinks, unresolved-link and
//! orphan reporting, and related-note ranking (shared tags +
//! link neighbourhood).
//!
//! Honest scope: resolution is exact-title, case-folded
//! (Unicode lowercase plus `ß` -> `ss`, `ς` -> `σ`, matching
//! search tokenising),
//! against live (non-trashed) notes. Duplicate titles are
//! reported as ambiguous instead of silently picking one. Links
//! inside fenced code blocks and inline code spans are not links.
//! Renaming a note rewrites inbound `[[...]]` targets in live
//! (including archived) notes via [`rename_note`], and restoring
//! a revision whose title differs from the current one does the
//! same via [`restore_revision_rewriting_links`] (the GUI History
//! panel and the agent facade share that one path); the rewrite
//! is skipped, and reported, when the old title is ambiguous or
//! the new title cannot be written as a link target, and trashed
//! notes are left untouched (their links do not resolve).

use crate::model::{Id, Note, Store};
use crate::persist::MAX_BODY_BYTES;
use crate::search::fold_case;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WikiLink {
    /// Target title as written (trimmed).
    pub target: String,
    pub alias: Option<String>,
    pub heading: Option<String>,
    /// Byte offset of `[[` in the body.
    pub offset: usize,
    /// Byte length of the whole `[[...]]` span in the body.
    pub len: usize,
}

impl WikiLink {
    pub fn display_text(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.target)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    Resolved(Id),
    Unresolved,
    /// More than one live note carries this title. The
    /// id list is shared, not cloned per link: a body
    /// with millions of links to one ambiguous title
    /// (200k notes sharing it) otherwise cloned the
    /// whole list for every link.
    Ambiguous(Rc<[Id]>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLink {
    pub link: WikiLink,
    pub resolution: Resolution,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backlink {
    pub from_id: Id,
    pub from_title: String,
    /// How many times the source note links here.
    pub mentions: usize,
    pub archived: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedNote {
    pub id: Id,
    pub title: String,
    pub score: i64,
    pub shared_tags: Vec<String>,
    pub links_here: bool,
    pub linked_from_here: bool,
}

/// Parse wiki links out of a markdown body, skipping fenced code
/// blocks and inline code spans. Unterminated `[[` is plain text.
/// Fences are run-length aware (a ```` ``` ```` line inside a
/// four-backtick fence does not close it, and a closing fence
/// carries no info string), as are inline code spans (a
/// double-backtick span may contain single backticks and links).
/// An escaped `\[[...]]` is not a link, and the table-escaped
/// alias form `[[Title\|alias]]` parses like `[[Title|alias]]`.
pub fn parse_wiki_links(body: &str) -> Vec<WikiLink> {
    let mut out = Vec::new();
    // (fence char, opening run length) while inside a fence.
    let mut fence: Option<(u8, usize)> = None;
    let mut line_start = 0usize;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let bytes = trimmed.as_bytes();
        let run = bytes
            .first()
            .filter(|c| **c == b'`' || **c == b'~')
            .map(|c| bytes.iter().take_while(|b| *b == c).count())
            .unwrap_or(0);
        match fence {
            Some((ch, len)) => {
                if bytes.first() == Some(&ch) && run >= len && trimmed[run..].trim().is_empty() {
                    fence = None;
                }
            }
            None if run >= 3 => fence = Some((bytes[0], run)),
            None => parse_line(line, line_start, &mut out),
        }
        line_start += line.len();
    }
    out
}

fn parse_line(line: &str, base: usize, out: &mut Vec<WikiLink>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    // Backtick run length of the code span we are inside, if any;
    // only a run of the same length closes it. An unmatched
    // opener suppresses links to end of line (conservative: the
    // text may be a code sample).
    let mut code_run: Option<usize> = None;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|b| **b == b'`').count();
            match code_run {
                Some(open) if open == run => code_run = None,
                Some(_) => {}
                None => code_run = Some(run),
            }
            i += run;
            continue;
        }
        if code_run.is_some() {
            i += 1;
            continue;
        }
        if bytes[i] == b'[' && bytes.get(i + 1) == Some(&b'[') {
            // `\[[...]]` is escaped literal text (an even run of
            // backslashes is itself escaped and the link stands).
            let backslashes = line[..i].bytes().rev().take_while(|b| *b == b'\\').count();
            if backslashes % 2 == 1 {
                i += 2;
                continue;
            }
            // Scan the inner text once. Rescanning to the closer
            // for every opener (or checking `inner.contains('[')`
            // over the whole span) is quadratic on a hostile line
            // of openers with one closer at the end; here the
            // scan always resumes at or past the first inner `[`,
            // so each byte is visited a bounded number of times.
            let mut j = i + 2;
            let mut saw_backtick = false;
            let closer = loop {
                if j >= bytes.len() {
                    break None;
                }
                match bytes[j] {
                    b'[' => break None,
                    b'`' => saw_backtick = true,
                    b']' if bytes.get(j + 1) == Some(&b']') => break Some(j),
                    _ => {}
                }
                j += 1;
            };
            match closer {
                Some(end) => {
                    let inner = &line[i + 2..end];
                    if !inner.trim().is_empty() {
                        let (target_part, alias) = match inner.split_once('|') {
                            Some((t, a)) => (t, Some(a.trim().to_string())),
                            None => (inner, None),
                        };
                        // Table-escaped alias pipe: `[[Title\|alias]]`.
                        let target_part = if alias.is_some() {
                            target_part
                                .trim_end()
                                .strip_suffix('\\')
                                .unwrap_or(target_part)
                        } else {
                            target_part
                        };
                        let (target, heading) = match target_part.split_once('#') {
                            Some((t, h)) => (t.trim().to_string(), Some(h.trim().to_string())),
                            None => (target_part.trim().to_string(), None),
                        };
                        if !target.is_empty() {
                            out.push(WikiLink {
                                target,
                                alias: alias.filter(|a| !a.is_empty()),
                                heading: heading.filter(|h| !h.is_empty()),
                                offset: base + i,
                                len: end + 2 - i,
                            });
                        }
                    }
                    i = end + 2;
                    continue;
                }
                None if j >= bytes.len() => break, // unterminated
                // Inner `[`: this opener is not a link. Resume at
                // the inner bracket — unless a backtick came
                // first, in which case rescan the segment so the
                // code-span state is honoured.
                None if saw_backtick => i += 2,
                None => i = j,
            }
            continue;
        }
        i += 1;
    }
}

fn title_key(title: &str) -> String {
    fold_case(title.trim())
}

/// Live-note ids by folded title, built in one pass. Bulk graph
/// queries (outgoing/broken/orphans/related) resolve through
/// this instead of rescanning — and re-folding — every title
/// for every link, which was O(links x notes) on a large vault.
type TitleIndex = HashMap<String, Rc<[Id]>>;

fn title_index(store: &Store) -> TitleIndex {
    let mut index: HashMap<String, Vec<Id>> = HashMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        index
            .entry(title_key(note.display_title()))
            .or_default()
            .push(note.id);
    }
    index
        .into_iter()
        .map(|(key, ids)| (key, Rc::from(ids)))
        .collect()
}

fn resolution_in(index: &TitleIndex, title: &str) -> Resolution {
    match index.get(&title_key(title)) {
        None => Resolution::Unresolved,
        Some(ids) if ids.len() == 1 => Resolution::Resolved(ids[0]),
        Some(ids) => Resolution::Ambiguous(Rc::clone(ids)),
    }
}

/// The uniquely resolved id for `title`, if any:
/// clone-free form for callers that only act on a
/// unique resolution (orphan/backlink scans over every
/// link in the vault).
fn unique_resolution_in(index: &TitleIndex, title: &str) -> Option<Id> {
    match index.get(&title_key(title)) {
        Some(ids) if ids.len() == 1 => Some(ids[0]),
        _ => None,
    }
}

/// Live notes (not trashed) carrying `title`, exact match,
/// case-folded. Archived notes still resolve (they exist; the
/// UI can badge them), trashed notes do not. A single lookup is
/// O(notes); bulk callers use the internal title index.
pub fn resolve_title(store: &Store, title: &str) -> Resolution {
    resolution_in(&title_index(store), title)
}

/// Outgoing links of one note, resolved against the store.
pub fn outgoing_links(store: &Store, note_id: Id) -> Vec<ResolvedLink> {
    outgoing_links_in(store, note_id, &title_index(store))
}

fn outgoing_links_in(store: &Store, note_id: Id, index: &TitleIndex) -> Vec<ResolvedLink> {
    let Some(note) = store.note(note_id) else {
        return Vec::new();
    };
    parse_wiki_links(&note.body)
        .into_iter()
        .map(|link| {
            let resolution = resolution_in(index, &link.target);
            ResolvedLink { link, resolution }
        })
        .collect()
}

/// Notes that link to `note_id` (by resolved title), newest
/// updated first. Self-links are excluded.
pub fn backlinks(store: &Store, note_id: Id) -> Vec<Backlink> {
    backlinks_in(store, note_id, &title_index(store))
}

fn backlinks_in(store: &Store, note_id: Id, index: &TitleIndex) -> Vec<Backlink> {
    let Some(target) = store.note(note_id) else {
        return Vec::new();
    };
    let key = title_key(target.display_title());
    // Only count mentions when this note is the unique resolution;
    // an ambiguous title cannot honestly attribute backlinks.
    if index
        .get(&key)
        .is_none_or(|ids| ids.len() != 1 || ids[0] != note_id)
    {
        return Vec::new();
    }
    let mut out: Vec<(i64, Backlink)> = Vec::new();
    for note in &store.notes {
        if note.id == note_id || note.trashed {
            continue;
        }
        let mentions = parse_wiki_links(&note.body)
            .iter()
            .filter(|l| title_key(&l.target) == key)
            .count();
        if mentions > 0 {
            out.push((
                note.updated_at,
                Backlink {
                    from_id: note.id,
                    from_title: note.display_title().to_string(),
                    mentions,
                    archived: note.archived,
                },
            ));
        }
    }
    out.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.from_title.cmp(&b.1.from_title))
            .then_with(|| a.1.from_id.cmp(&b.1.from_id))
    });
    out.into_iter().map(|(_, b)| b).collect()
}

/// Every unresolved or ambiguous link target in live notes, with
/// the notes that mention it. This is the broken-link report.
pub fn broken_links(store: &Store) -> Vec<(String, Resolution, Vec<Id>)> {
    let index = title_index(store);
    let mut by_target: BTreeMap<String, (String, Vec<Id>)> = BTreeMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        for link in parse_wiki_links(&note.body) {
            let key = title_key(&link.target);
            let entry = by_target
                .entry(key)
                .or_insert_with(|| (link.target.clone(), Vec::new()));
            // Notes are visited one at a time, so this note's
            // repeat mentions are consecutive: checking the last
            // id dedupes in O(1) where `contains` was O(mentions)
            // per link (quadratic when a whole vault links one
            // missing note).
            if entry.1.last() != Some(&note.id) {
                entry.1.push(note.id);
            }
        }
    }
    by_target
        .into_iter()
        .filter_map(|(_, (target, from))| match resolution_in(&index, &target) {
            Resolution::Resolved(_) => None,
            other => Some((target, other, from)),
        })
        .collect()
}

/// Live, unarchived notes with no resolved link in or out.
/// One pass over the vault (parse each body once, resolve via
/// the title index); the previous per-note `outgoing_links`
/// rescanned every title per link.
pub fn orphan_notes(store: &Store) -> Vec<Id> {
    let index = title_index(store);
    let mut linked: HashSet<Id> = HashSet::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        for link in parse_wiki_links(&note.body) {
            if let Some(id) = unique_resolution_in(&index, &link.target) {
                linked.insert(note.id);
                linked.insert(id);
            }
        }
    }
    store
        .notes
        .iter()
        .filter(|n| !n.trashed && !n.archived && !linked.contains(&n.id))
        .map(|n| n.id)
        .collect()
}

/// Tag co-occurrence: tags that appear alongside `tag` on live
/// notes, most frequent first. Powers "related tags" chips.
pub fn cooccurring_tags(store: &Store, tag: &str) -> Vec<(String, usize)> {
    let tag = crate::model::normalize_tag(tag);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed && !n.archived) {
        if note.tags.contains(&tag) {
            for t in &note.tags {
                if *t != tag {
                    *counts.entry(t.clone()).or_default() += 1;
                }
            }
        }
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// Related notes for the editor footer: shared tags weigh 2 each,
/// a link in either direction weighs 5, same notebook weighs 1.
/// Trashed/archived notes are excluded; ties break by recency.
pub fn related_notes(store: &Store, note_id: Id, limit: usize) -> Vec<RelatedNote> {
    let Some(me) = store.note(note_id) else {
        return Vec::new();
    };
    // One title index for both directions, and set membership
    // below: Vec `contains` per note was O(notes x links).
    let index = title_index(store);
    let my_out: HashSet<Id> = outgoing_links_in(store, note_id, &index)
        .into_iter()
        .filter_map(|l| match l.resolution {
            Resolution::Resolved(id) => Some(id),
            _ => None,
        })
        .collect();
    let linking_here: HashSet<Id> = backlinks_in(store, note_id, &index)
        .into_iter()
        .map(|b| b.from_id)
        .collect();
    let my_tags: HashSet<&str> = me.tags.iter().map(String::as_str).collect();
    let mut scored: Vec<(i64, i64, RelatedNote)> = Vec::new();
    for note in &store.notes {
        if note.id == note_id || note.trashed || note.archived {
            continue;
        }
        let shared: Vec<String> = note
            .tags
            .iter()
            .filter(|t| my_tags.contains(t.as_str()))
            .cloned()
            .collect();
        let links_here = linking_here.contains(&note.id);
        let linked_from_here = my_out.contains(&note.id);
        let mut score = shared.len() as i64 * 2;
        if links_here || linked_from_here {
            score += 5;
        }
        if me.notebook_id.is_some() && me.notebook_id == note.notebook_id {
            score += 1;
        }
        if score > 0 {
            scored.push((
                score,
                note.updated_at,
                RelatedNote {
                    id: note.id,
                    title: note.display_title().to_string(),
                    score,
                    shared_tags: shared,
                    links_here,
                    linked_from_here,
                },
            ));
        }
    }
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.title.cmp(&b.2.title))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    scored.into_iter().take(limit).map(|(_, _, r)| r).collect()
}

/// One-line link summary for a note, e.g.
/// `Links to 2 notes · linked from 1 · 1 broken`.
pub fn link_summary(store: &Store, note_id: Id) -> String {
    let index = title_index(store);
    let outs = outgoing_links_in(store, note_id, &index);
    let resolved = outs
        .iter()
        .filter(|l| matches!(l.resolution, Resolution::Resolved(_)))
        .count();
    let broken = outs.len() - resolved;
    let backs = backlinks_in(store, note_id, &index).len();
    let mut parts = vec![format!(
        "Links to {resolved} note{}",
        if resolved == 1 { "" } else { "s" }
    )];
    parts.push(format!("linked from {backs}"));
    if broken > 0 {
        parts.push(format!("{broken} broken"));
    }
    parts.join(" · ")
}

/// Convenience for the GUI: does this note participate in the
/// link graph at all?
pub fn has_links(store: &Store, note: &Note) -> bool {
    !parse_wiki_links(&note.body).is_empty() || !backlinks(store, note.id).is_empty()
}

/// Why a rename did not rewrite inbound links. The title change
/// itself still happens; only the link maintenance is skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameSkip {
    /// Another live note shares the old title, so inbound links
    /// cannot honestly be attributed to the renamed note.
    AmbiguousOldTitle,
    /// The new title is empty (displayed as "Untitled note"),
    /// which no `[[...]]` target can name.
    EmptyNewTitle,
    /// The new title contains `[`, `]`, `|`, `#` or a control
    /// character, so it cannot be written as a link target.
    UnsafeNewTitle,
    /// Rewriting some note's links would grow its body
    /// past the persist body cap (many links to a short
    /// title renamed to a long one expands without
    /// bound); the whole rewrite is skipped rather than
    /// producing an unsavable body.
    RewriteTooLarge,
    /// The note itself is in Trash, where its links do not
    /// resolve; a revision restore still restores its content,
    /// but inbound links are left as written (agent restore
    /// refuses trashed notes outright, so this is GUI-only).
    TrashedNote,
}

impl RenameSkip {
    pub fn describe(&self) -> &'static str {
        match self {
            RenameSkip::AmbiguousOldTitle => {
                "another note shares the old title, so inbound links were left as written"
            }
            RenameSkip::EmptyNewTitle => "the new title is empty, so inbound links were left as written",
            RenameSkip::UnsafeNewTitle => {
                "the new title cannot be written as a [[link]] target, so inbound links were left as written"
            }
            RenameSkip::RewriteTooLarge => {
                "rewriting inbound links would grow a note past the body size cap, \
                 so inbound links were left as written"
            }
            RenameSkip::TrashedNote => {
                "the note is in Trash, so inbound links were left as written"
            }
        }
    }
}

/// Outcome of [`rename_note`] / [`rewrite_inbound_links`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameReport {
    pub old_title: String,
    pub new_title: String,
    /// Individual `[[...]]` targets rewritten.
    pub links_rewritten: usize,
    /// Notes whose bodies were rewritten, in store order.
    pub notes_touched: Vec<Id>,
    /// Set when link rewriting was skipped (title still changed).
    pub skipped: Option<RenameSkip>,
}

impl RenameReport {
    /// One-line status for the GUI / agent audit log.
    pub fn summary(&self) -> String {
        if let Some(skip) = self.skipped {
            return format!("Renamed to {:?} — {}.", self.new_title, skip.describe());
        }
        match (self.links_rewritten, self.notes_touched.len()) {
            (0, _) => format!("Renamed to {:?}.", self.new_title),
            (1, 1) => format!(
                "Renamed to {:?} — updated 1 link in 1 note.",
                self.new_title
            ),
            (links, 1) => format!(
                "Renamed to {:?} — updated {links} links in 1 note.",
                self.new_title
            ),
            (links, notes) => format!(
                "Renamed to {:?} — updated {links} links in {notes} notes.",
                self.new_title
            ),
        }
    }
}

/// Can `title` be written as a `[[...]]` target and parse back as
/// exactly that target?
fn link_safe_title(title: &str) -> bool {
    !title.is_empty()
        && !title
            .chars()
            .any(|c| matches!(c, '[' | ']' | '|' | '#') || c.is_control())
}

/// Rewrite every parsed wiki link in `body` whose target matches
/// `old_title` (exact, case-folded) to `new_title`, returning
/// the new body and how many links changed. Only the target text
/// is replaced: alias, heading and the author's inner whitespace
/// are preserved verbatim, and links in fenced/inline code are
/// not links and stay untouched. A no-op (empty/unchanged titles,
/// or no matching link) returns the body unchanged with count 0.
pub fn rewrite_link_target(body: &str, old_title: &str, new_title: &str) -> (String, usize) {
    match rewrite_link_target_opt(body, old_title, new_title) {
        Ok(Some(rewritten)) => rewritten,
        // No match, or the rewrite would grow the body
        // past the persist cap: body unchanged.
        Ok(None) | Err(()) => (body.to_string(), 0),
    }
}

/// [`rewrite_link_target`] without copying an untouched body:
/// `Ok(None)` when nothing matches, so a rename over a large
/// vault does not allocate a copy of every note it does not
/// touch; `Err(())` when the rewritten body would exceed
/// the persist body cap -- checked from the exact output
/// length before allocating, since replacing millions of
/// short targets with a long title otherwise expands a
/// 16 MiB body to gigabytes and leaves it unsavable.
fn rewrite_link_target_opt(
    body: &str,
    old_title: &str,
    new_title: &str,
) -> Result<Option<(String, usize)>, ()> {
    let old_key = title_key(old_title);
    let new_title = new_title.trim();
    if old_key.is_empty() || new_title.is_empty() || old_title.trim() == new_title {
        return Ok(None);
    }
    let links: Vec<WikiLink> = parse_wiki_links(body)
        .into_iter()
        .filter(|l| title_key(&l.target) == old_key)
        .collect();
    if links.is_empty() {
        return Ok(None);
    }
    let replaced: usize = links.iter().map(|l| l.target.len()).sum();
    let output_len = body
        .len()
        .checked_sub(replaced)
        .and_then(|len| len.checked_add(links.len().checked_mul(new_title.len())?))
        .ok_or(())?;
    if output_len > MAX_BODY_BYTES {
        return Err(());
    }
    let mut out = String::with_capacity(output_len);
    let mut cursor = 0usize;
    for link in &links {
        // Inner text between the brackets; the trimmed target is a
        // contiguous span at its start (before any `#`/`|` suffix,
        // including a table-escaped `\|`).
        let inner_start = link.offset + 2;
        let inner = &body[inner_start..link.offset + link.len - 2];
        let lead = inner.len() - inner.trim_start().len();
        let target_start = inner_start + lead;
        let target_end = target_start + link.target.len();
        debug_assert_eq!(&body[target_start..target_end], link.target.as_str());
        out.push_str(&body[cursor..target_start]);
        out.push_str(new_title);
        cursor = target_end;
    }
    out.push_str(&body[cursor..]);
    debug_assert_eq!(out.len(), output_len);
    Ok(Some((out, links.len())))
}

/// Rewrite inbound links to `note_id` from `old_title` to
/// `new_title` across every live (non-trashed) note, including
/// the renamed note's own self-links and archived notes. Each
/// touched note is snapshotted first, so the rewrite is undoable
/// from its revision history; `updated_at` is deliberately not
/// bumped, because link maintenance is not a user edit and must
/// not reorder the note list. Does not change any title — see
/// [`rename_note`] for the atomic operation. Returns `None` only
/// when the note does not exist.
pub fn rewrite_inbound_links(
    store: &mut Store,
    note_id: Id,
    old_title: &str,
    new_title: &str,
    now: i64,
) -> Option<RenameReport> {
    store.note(note_id)?;
    let old_title = old_title.trim().to_string();
    let new_title = new_title.trim().to_string();
    let mut report = RenameReport {
        old_title: old_title.clone(),
        new_title: new_title.clone(),
        links_rewritten: 0,
        notes_touched: Vec::new(),
        skipped: None,
    };
    if old_title == new_title {
        return Some(report);
    }
    if new_title.is_empty() {
        report.skipped = Some(RenameSkip::EmptyNewTitle);
        return Some(report);
    }
    if !link_safe_title(&new_title) {
        report.skipped = Some(RenameSkip::UnsafeNewTitle);
        return Some(report);
    }
    // Ambiguity is judged on the old title as it stood before the
    // rename: if another live note still carries it, inbound
    // links may belong to that note and must not be stolen. The
    // renamed note itself may already carry the new title (the
    // GUI commits keystrokes before the rename is finished), so
    // only *other* notes count.
    let old_key = title_key(&old_title);
    let ambiguous = store
        .notes
        .iter()
        .any(|n| n.id != note_id && !n.trashed && title_key(n.display_title()) == old_key);
    if ambiguous {
        report.skipped = Some(RenameSkip::AmbiguousOldTitle);
        return Some(report);
    }
    // One pass to collect rewrites (untouched bodies are not
    // copied), one batch snapshot, one pass to assign. The
    // per-note `note()`/`note_mut()` lookups and per-note
    // revision rescans made this O(notes^2 + touched x
    // revisions) on a large vault.
    let mut rewritten: Vec<(Id, String, usize)> = Vec::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        match rewrite_link_target_opt(&note.body, &old_title, &new_title) {
            Ok(Some((body, count))) => rewritten.push((note.id, body, count)),
            Ok(None) => {}
            Err(()) => {
                // Atomic skip: no note is rewritten, the
                // report says why.
                report.skipped = Some(RenameSkip::RewriteTooLarge);
                return Some(report);
            }
        }
    }
    if rewritten.is_empty() {
        return Some(report);
    }
    let touched: Vec<Id> = rewritten.iter().map(|(id, _, _)| *id).collect();
    store.snapshot_revisions_batch(&touched, now);
    let mut bodies: HashMap<Id, String> = HashMap::with_capacity(rewritten.len());
    for (id, body, count) in rewritten {
        bodies.insert(id, body);
        report.links_rewritten += count;
        report.notes_touched.push(id);
    }
    for note in &mut store.notes {
        if let Some(body) = bodies.remove(&note.id) {
            note.body = body;
        }
    }
    Some(report)
}

/// Rename a note and rewrite inbound `[[old title]]` links to the
/// new title in one operation. The renamed note is snapshotted
/// before the change (via the usual edit-session coalescing in
/// `set_title`), each rewritten note is snapshotted too, and the
/// report says exactly what happened — including when rewriting
/// was skipped and why. Returns `None` for a missing note.
pub fn rename_note(
    store: &mut Store,
    note_id: Id,
    new_title: &str,
    now: i64,
) -> Option<RenameReport> {
    let old_title = store.note(note_id)?.title.clone();
    // Rewrite first, while the old title is still the note's own:
    // ambiguity checks and target matching see the pre-rename
    // store, exactly as the links were written against it.
    let report = rewrite_inbound_links(store, note_id, &old_title, new_title, now)?;
    store.set_title(note_id, new_title, now);
    Some(report)
}

/// Outcome of [`restore_revision_rewriting_links`]: the content
/// restore happened (pre-restore state snapshotted by the model),
/// and `links` says what happened to inbound wiki links when the
/// restored title differs from the pre-restore title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    pub links: RenameReport,
}

impl RestoreReport {
    /// One-line status for the GUI History panel.
    pub fn summary(&self) -> String {
        let base = "Revision restored (pre-restore state snapshotted)";
        if let Some(skip) = self.links.skipped {
            return format!("{base}; {}.", skip.describe());
        }
        match (self.links.links_rewritten, self.links.notes_touched.len()) {
            (0, _) => format!("{base}."),
            (1, 1) => format!("{base} — updated 1 link in 1 note to the restored title."),
            (links, 1) => {
                format!("{base} — updated {links} links in 1 note to the restored title.")
            }
            (links, notes) => {
                format!("{base} — updated {links} links in {notes} notes to the restored title.")
            }
        }
    }

    /// Audit-log clause for the agent facade (empty when nothing
    /// was rewritten and nothing was skipped).
    pub fn link_note(&self) -> String {
        if self.links.links_rewritten > 0 {
            format!(
                "; {} inbound link(s) in {} note(s) rewritten to the restored title",
                self.links.links_rewritten,
                self.links.notes_touched.len()
            )
        } else if let Some(skip) = self.links.skipped {
            format!("; inbound links not rewritten ({})", skip.describe())
        } else {
            String::new()
        }
    }
}

/// Restore a note's content from one of its revisions and, when
/// the restored title differs from the current one, rewrite
/// inbound `[[wiki links]]` to the restored title — the restore
/// counterpart of [`rename_note`], shared by the GUI History
/// panel and the agent facade so the two cannot drift. The
/// model snapshots the pre-restore state first, so the restore
/// is itself undoable, and each rewritten note is snapshotted
/// too (see [`rewrite_inbound_links`]). A same-title restore
/// rewrites nothing. Restoring a trashed note restores its
/// content but skips the rewrite (reported as
/// [`RenameSkip::TrashedNote`]), matching the GUI rename path;
/// the agent facade refuses trashed notes before calling this.
/// Returns `None` when the note or revision does not exist or
/// the revision belongs to another note; nothing changes then.
pub fn restore_revision_rewriting_links(
    store: &mut Store,
    note_id: Id,
    revision_id: Id,
    now: i64,
) -> Option<RestoreReport> {
    let note = store.note(note_id)?;
    let (old_title, trashed) = (note.title.clone(), note.trashed);
    let revision = store.revision(revision_id)?;
    if revision.note_id != note_id {
        return None;
    }
    let new_title = revision.title.clone();
    if !store.restore_revision(note_id, revision_id, now) {
        return None;
    }
    let links = if old_title.trim() == new_title.trim() {
        RenameReport {
            old_title: old_title.trim().to_string(),
            new_title: new_title.trim().to_string(),
            links_rewritten: 0,
            notes_touched: Vec::new(),
            skipped: None,
        }
    } else if trashed {
        RenameReport {
            old_title: old_title.trim().to_string(),
            new_title: new_title.trim().to_string(),
            links_rewritten: 0,
            notes_touched: Vec::new(),
            skipped: Some(RenameSkip::TrashedNote),
        }
    } else {
        // The note already carries the restored title here, as in
        // the agent path this replaces: ambiguity is judged on
        // other live notes still carrying the old title.
        rewrite_inbound_links(store, note_id, &old_title, &new_title, now)?
    };
    Some(RestoreReport { links })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> (Store, Id, Id, Id) {
        let mut s = Store::new();
        let nb = s.create_notebook("Personal", 0xf06423);
        let alpha = s.create_note(
            "Alpha",
            "See [[Beta]] and [[Beta|the beta note]] plus [[Missing Note]].\n\n```\n[[Not A Link]]\n```\nInline `[[Also Not]]` code.\n",
            Some(nb),
            300,
        );
        let beta = s.create_note("Beta", "Back to [[alpha#Details]].", Some(nb), 200);
        let gamma = s.create_note("Gamma", "No links here.", None, 100);
        s.add_tag(alpha, "demo", 300);
        s.add_tag(beta, "demo", 200);
        s.add_tag(beta, "release", 200);
        s.add_tag(gamma, "demo", 100);
        (s, alpha, beta, gamma)
    }

    #[test]
    fn hostile_openers_without_closers_parse_empty() {
        let body = "[[".repeat(50_000);
        assert!(parse_wiki_links(&body).is_empty());
        // A later real link after complete (non-nesting) text
        // still parses.
        let body = format!("{} [[Real]]", "plain ".repeat(10_000));
        let links = parse_wiki_links(&body);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "Real");
    }

    #[test]
    fn parses_alias_heading_and_skips_code() {
        let links = parse_wiki_links("[[Beta]] [[Beta|alias]] [[Beta#Head]] [[ ]] [[open");
        assert_eq!(links.len(), 3);
        assert_eq!(links[1].display_text(), "alias");
        assert_eq!(links[2].heading.as_deref(), Some("Head"));
        let (s, alpha, _, _) = seeded();
        let outs = outgoing_links(&s, alpha);
        assert_eq!(outs.len(), 3, "fenced/inline code links excluded");
        assert_eq!(
            outs.iter()
                .filter(|l| matches!(l.resolution, Resolution::Resolved(_)))
                .count(),
            2
        );
    }

    #[test]
    fn backlinks_broken_and_orphans() {
        let (s, alpha, beta, gamma) = seeded();
        let backs = backlinks(&s, beta);
        assert_eq!(backs.len(), 1);
        assert_eq!(backs[0].from_id, alpha);
        assert_eq!(backs[0].mentions, 2);
        assert_eq!(backlinks(&s, alpha)[0].from_id, beta);
        let broken = broken_links(&s);
        assert_eq!(broken.len(), 1);
        assert_eq!(broken[0].0, "Missing Note");
        assert_eq!(orphan_notes(&s), vec![gamma]);
        assert_eq!(
            link_summary(&s, alpha),
            "Links to 2 notes · linked from 1 · 1 broken"
        );
    }

    #[test]
    fn ambiguous_and_trashed_titles_do_not_resolve() {
        let (mut s, _, beta, _) = seeded();
        let dupe = s.create_note("beta", "duplicate title", None, 400);
        assert!(matches!(
            resolve_title(&s, "Beta"),
            Resolution::Ambiguous(ids) if ids.len() == 2
        ));
        assert!(backlinks(&s, beta).is_empty(), "ambiguous: no attribution");
        s.trash(dupe, 500);
        assert_eq!(resolve_title(&s, "Beta"), Resolution::Resolved(beta));
        s.trash(beta, 600);
        assert_eq!(resolve_title(&s, "Beta"), Resolution::Unresolved);
    }

    #[test]
    fn chief1011_ambiguous_ids_shared_and_rename_expansion_capped() {
        // Ambiguous id lists are shared (Rc), not cloned
        // per link: thousands of links to one ambiguous
        // title all point at the same list.
        let mut store = Store::new();
        for _ in 0..2_000 {
            store.create_note("Dup", "x", None, 100);
        }
        let linker = store.create_note("Linker", &"[[Dup]] ".repeat(5_000), None, 100);
        let outs = outgoing_links(&store, linker);
        assert_eq!(outs.len(), 5_000);
        let first = match &outs[0].resolution {
            Resolution::Ambiguous(ids) => ids,
            other => panic!("expected ambiguous, got {other:?}"),
        };
        assert_eq!(first.len(), 2_000);
        assert!(outs.iter().all(|link| match &link.resolution {
            Resolution::Ambiguous(ids) => Rc::ptr_eq(ids, first),
            _ => false,
        }));
        // Orphan scan over the same shape: ambiguous
        // links resolve to nobody, so the linker (and
        // every Dup) is an orphan.
        assert!(orphan_notes(&store).contains(&linker));

        // Rename expansion cap: 100k links to a 1-byte
        // title renamed to 4,096 bytes would grow the
        // linker body to ~410 MB, past the persist cap.
        // The rewrite is skipped atomically and reported;
        // the title change itself still happens.
        let mut store = Store::new();
        let target = store.create_note("T", "x", None, 100);
        let body = "[[T]] ".repeat(100_000);
        let linker = store.create_note("Linker", &body, None, 100);
        let long_title = "n".repeat(4_096);
        assert_eq!(
            rewrite_link_target(&body, "T", &long_title),
            (body.clone(), 0)
        );
        let report = rename_note(&mut store, target, &long_title, 1_000).unwrap();
        assert_eq!(report.skipped, Some(RenameSkip::RewriteTooLarge));
        assert_eq!(report.links_rewritten, 0);
        assert!(report.notes_touched.is_empty());
        assert_eq!(store.note(target).unwrap().title, long_title);
        assert_eq!(store.note(linker).unwrap().body, body);
        assert!(
            report.summary().contains("body size cap"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn rewrite_preserves_alias_heading_whitespace_and_code() {
        let body = "See [[Beta]] and [[ beta |the beta note]] plus [[Beta#Details]].\n\
                    ```\n[[Beta]] in a fence\n```\nInline `[[Beta]]` code, [[Betamax]] other.\n";
        let (out, count) = rewrite_link_target(body, "Beta", "Gamma Ray");
        assert_eq!(count, 3);
        assert_eq!(
            out,
            "See [[Gamma Ray]] and [[ Gamma Ray |the beta note]] plus [[Gamma Ray#Details]].\n\
             ```\n[[Beta]] in a fence\n```\nInline `[[Beta]]` code, [[Betamax]] other.\n"
        );
        // No-ops return the body untouched.
        assert_eq!(rewrite_link_target(body, "Beta", "Beta"), (body.into(), 0));
        assert_eq!(rewrite_link_target(body, "", "X"), (body.into(), 0));
        assert_eq!(rewrite_link_target(body, "Beta", "  "), (body.into(), 0));
        assert_eq!(rewrite_link_target(body, "Missing", "X"), (body.into(), 0));
    }

    #[test]
    fn rename_rewrites_inbound_self_and_archived_but_not_trashed() {
        let (mut s, alpha, beta, gamma) = seeded();
        // Self-link on the renamed note, an archived linker, and a
        // trashed linker.
        s.set_body(beta, "Self [[Beta]]; back to [[alpha#Details]].", 250);
        let archived = s.create_note("Old", "See [[Beta]].", None, 260);
        s.set_archived(archived, true, 260);
        let trashed = s.create_note("Gone", "See [[Beta]].", None, 270);
        s.trash(trashed, 270);
        let alpha_updated = s.note(alpha).unwrap().updated_at;

        let report = rename_note(&mut s, beta, "Beta Renamed", 1_000).unwrap();
        assert_eq!(report.skipped, None);
        assert_eq!(report.links_rewritten, 4, "alpha x2, self, archived");
        assert_eq!(report.notes_touched, vec![alpha, beta, archived]);
        assert_eq!(s.note(beta).unwrap().title, "Beta Renamed");
        assert!(s.note(alpha).unwrap().body.contains("[[Beta Renamed]]"));
        assert!(s
            .note(alpha)
            .unwrap()
            .body
            .contains("[[Beta Renamed|the beta note]]"));
        assert!(s.note(beta).unwrap().body.contains("[[Beta Renamed]]"));
        assert!(s.note(archived).unwrap().body.contains("[[Beta Renamed]]"));
        assert!(
            s.note(trashed).unwrap().body.contains("[[Beta]]"),
            "trashed notes are left untouched"
        );
        assert_eq!(
            s.note(alpha).unwrap().updated_at,
            alpha_updated,
            "link maintenance does not bump updated_at"
        );
        // The graph still resolves under the new title, and every
        // touched note kept a pre-rewrite revision to undo from.
        assert_eq!(backlinks(&s, beta).len(), 2, "alpha + archived");
        assert!(broken_links(&s).iter().all(|(t, _, _)| t == "Missing Note"));
        for id in [alpha, beta, archived] {
            assert!(
                s.revisions_for(id)
                    .iter()
                    .any(|r| r.body.contains("[[Beta]]") || r.title == "Beta"),
                "pre-rename revision kept for note {id}"
            );
        }
        assert_eq!(s.note(gamma).unwrap().body, "No links here.");
        assert!(rename_note(&mut s, 999_999, "Nope", 1_000).is_none());
    }

    #[test]
    fn rename_skips_rewrite_when_ambiguous_empty_or_unsafe() {
        let (mut s, alpha, beta, _) = seeded();
        let dupe = s.create_note("beta", "duplicate title", None, 400);
        let report = rename_note(&mut s, beta, "Beta Two", 1_000).unwrap();
        assert_eq!(report.skipped, Some(RenameSkip::AmbiguousOldTitle));
        assert_eq!(report.links_rewritten, 0);
        assert_eq!(
            s.note(beta).unwrap().title,
            "Beta Two",
            "title still changes"
        );
        assert!(s.note(alpha).unwrap().body.contains("[[Beta]]"));

        s.trash(dupe, 1_100);
        let report = rename_note(&mut s, beta, "  ", 1_200).unwrap();
        assert_eq!(report.skipped, Some(RenameSkip::EmptyNewTitle));
        let report = rename_note(&mut s, beta, "Has [brackets]", 1_300).unwrap();
        assert_eq!(report.skipped, Some(RenameSkip::UnsafeNewTitle));
        assert!(report.summary().contains("left as written"));
        // Same-title rename is a clean no-op.
        let report = rename_note(&mut s, beta, "Has [brackets]", 1_400).unwrap();
        assert_eq!(report.skipped, None);
        assert_eq!(report.links_rewritten, 0);
    }

    #[test]
    fn restore_rewrites_inbound_links_to_restored_title() {
        let (mut s, alpha, beta, _) = seeded();
        // Beta gains a self-link, then is snapshotted under its
        // original title and renamed (inbound links follow).
        s.set_body(beta, "Self [[Beta]]; back to [[alpha#Details]].", 250);
        let rev = s.snapshot_labeled(beta, "Original title", 260).unwrap();
        let report = rename_note(&mut s, beta, "Beta Renamed", 1_000).unwrap();
        assert_eq!(report.links_rewritten, 3, "alpha x2 + self");
        assert!(s.note(alpha).unwrap().body.contains("[[Beta Renamed]]"));

        // Restoring the pre-rename revision brings the title back
        // and rewrites inbound links back with it.
        let report = restore_revision_rewriting_links(&mut s, beta, rev, 2_000).unwrap();
        assert_eq!(report.links.skipped, None);
        assert_eq!(report.links.old_title, "Beta Renamed");
        assert_eq!(report.links.new_title, "Beta");
        // Alpha's two links rewrite; beta's restored self-link
        // already names the restored title, so it needs none.
        assert_eq!(report.links.links_rewritten, 2, "alpha x2");
        assert_eq!(report.links.notes_touched, vec![alpha]);
        assert_eq!(s.note(beta).unwrap().title, "Beta");
        assert!(s.note(alpha).unwrap().body.contains("[[Beta]]"));
        assert!(s
            .note(alpha)
            .unwrap()
            .body
            .contains("[[Beta|the beta note]]"));
        assert!(s.note(beta).unwrap().body.contains("Self [[Beta]]"));
        assert!(
            report
                .summary()
                .contains("updated 2 links in 1 note to the restored title"),
            "{}",
            report.summary()
        );
        assert!(report
            .link_note()
            .contains("2 inbound link(s) in 1 note(s) rewritten"));
        // Undoable both ways: the pre-restore (renamed) state was
        // snapshotted, and alpha kept a pre-rewrite revision.
        assert!(s
            .revisions_for(beta)
            .iter()
            .any(|r| r.title == "Beta Renamed"));
        assert!(s
            .revisions_for(alpha)
            .iter()
            .any(|r| r.body.contains("[[Beta Renamed]]")));
        assert_eq!(backlinks(&s, beta).len(), 1);

        // Same-title restore rewrites nothing and says so plainly.
        let rev2 = s.snapshot_labeled(beta, "Same title", 2_100).unwrap();
        s.set_body(beta, "edited body", 2_200);
        let report = restore_revision_rewriting_links(&mut s, beta, rev2, 2_300).unwrap();
        assert_eq!(report.links.links_rewritten, 0);
        assert_eq!(report.links.skipped, None);
        assert_eq!(
            report.summary(),
            "Revision restored (pre-restore state snapshotted)."
        );
        assert_eq!(report.link_note(), "");

        // Missing note / foreign revision: None, nothing changes.
        assert!(restore_revision_rewriting_links(&mut s, 999_999, rev, 2_400).is_none());
        let foreign = s.snapshot_labeled(alpha, "Alpha snap", 2_400).unwrap();
        assert!(restore_revision_rewriting_links(&mut s, beta, foreign, 2_500).is_none());
        assert_eq!(s.note(beta).unwrap().title, "Beta");
    }

    #[test]
    fn restore_skips_rewrite_when_ambiguous_or_trashed() {
        let (mut s, alpha, beta, _) = seeded();
        let rev = s.snapshot_labeled(beta, "Original", 260).unwrap();
        rename_note(&mut s, beta, "Beta Renamed", 1_000).unwrap();
        // Another live note now carries the pre-restore title, so
        // inbound [[Beta Renamed]] links cannot be attributed.
        let dupe = s.create_note("Beta Renamed", "impostor", None, 1_100);
        let report = restore_revision_rewriting_links(&mut s, beta, rev, 2_000).unwrap();
        assert_eq!(report.links.skipped, Some(RenameSkip::AmbiguousOldTitle));
        assert_eq!(report.links.links_rewritten, 0);
        assert_eq!(s.note(beta).unwrap().title, "Beta", "restore still happens");
        assert!(s.note(alpha).unwrap().body.contains("[[Beta Renamed]]"));
        assert!(report.summary().contains("left as written"));

        // Trashed note: content restores, links are left as
        // written and the skip is reported (GUI parity with the
        // rename path; the agent refuses trashed notes outright).
        s.trash(dupe, 2_100);
        let rev2 = s.snapshot_labeled(beta, "Beta again", 2_200).unwrap();
        // Point alpha at the current title again, then rename so
        // its link carries the pre-restore title.
        s.set_body(alpha, "See [[Beta]].", 2_250);
        rename_note(&mut s, beta, "Beta Final", 2_300).unwrap();
        assert!(s.note(alpha).unwrap().body.contains("[[Beta Final]]"));
        s.trash(beta, 2_400);
        let report = restore_revision_rewriting_links(&mut s, beta, rev2, 2_500).unwrap();
        assert_eq!(report.links.skipped, Some(RenameSkip::TrashedNote));
        assert_eq!(s.note(beta).unwrap().title, "Beta");
        assert!(s.note(alpha).unwrap().body.contains("[[Beta Final]]"));
        assert!(report.summary().contains("in Trash"));
    }

    #[test]
    fn related_and_cooccurring_tags() {
        let (s, alpha, beta, gamma) = seeded();
        let related = related_notes(&s, alpha, 10);
        assert_eq!(related[0].id, beta, "link + shared tag + notebook wins");
        assert!(related[0].links_here && related[0].linked_from_here);
        assert_eq!(related[0].shared_tags, vec!["demo".to_string()]);
        assert_eq!(related[1].id, gamma);
        assert_eq!(
            cooccurring_tags(&s, "#Demo"),
            vec![("release".to_string(), 1)]
        );
    }

    #[test]
    fn parse_code_runs_fences_escapes_and_table_alias() {
        // Double-backtick span may contain a single backtick and
        // a link; only the matching run closes it.
        let links = parse_wiki_links("``code ` [[Hidden]] still code`` [[Shown]]");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "Shown");
        // Unmatched backtick suppresses to end of line.
        assert!(parse_wiki_links("` [[Hidden]]").is_empty());
        // Four-backtick fence: a ``` line inside does not close.
        let body = "````\n```\n[[Hidden]]\n````\n[[Shown]]\n";
        let links = parse_wiki_links(body);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "Shown");
        // Closing fence with an info string is not a closing fence.
        let body = "```\n[[Hidden]]\n```rust\n[[AlsoHidden]]\n```\n[[Shown]]\n";
        let links = parse_wiki_links(body);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "Shown");
        // Escaped opener is literal; escaped backslash is not.
        let links = parse_wiki_links(r"\[[Hidden]] \\[[Shown]]");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "Shown");
        // Table-escaped alias pipe parses and rewrites in place.
        let links = parse_wiki_links(r"[[Beta\|the beta]] [[Beta#Head\|h]]");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].display_text(), "the beta");
        assert_eq!(links[1].heading.as_deref(), Some("Head"));
        let (out, count) = rewrite_link_target(r"[[Beta\|the beta]]", "Beta", "Gamma");
        assert_eq!(count, 1);
        assert_eq!(out, r"[[Gamma\|the beta]]");
        // Hostile openers with one closer stay linear and sane:
        // only the innermost opener can form a link.
        let body = format!("{}]]", "[[a ".repeat(50_000));
        let links = parse_wiki_links(&body);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target, "a");
        assert!(parse_wiki_links(&format!("{}]]", "[[".repeat(50_000))).is_empty());
    }

    #[test]
    fn rename_onto_existing_title_rewrites_then_resolves_ambiguous() {
        let (mut s, alpha, beta, gamma) = seeded();
        let report = rename_note(&mut s, beta, "Gamma", 1_000).unwrap();
        assert_eq!(report.skipped, None);
        assert_eq!(report.links_rewritten, 2, "alpha's two Beta links");
        assert!(s.note(alpha).unwrap().body.contains("[[Gamma]]"));
        // Two live notes now share the title: resolution is
        // honestly ambiguous and backlinks unattributable.
        assert!(matches!(
            resolve_title(&s, "Gamma"),
            Resolution::Ambiguous(ids) if ids.len() == 2 && ids.contains(&beta) && ids.contains(&gamma)
        ));
        assert!(backlinks(&s, beta).is_empty());
        assert!(backlinks(&s, gamma).is_empty());
    }

    #[test]
    fn large_vault_rename_and_restore_rewrite() {
        // Backlog: wiki-link rewrite on rename/restore with a
        // large vault. Deterministic fixture: 3,000 notes in a
        // link chain, two thirds linking to the hub in different
        // forms, some archived, plus trashed linkers, code-span
        // non-links, and isolated orphans. Expected counts come
        // from the fixture rule.
        let mut s = Store::new();
        let hub = s.create_note("Hub", "Self [[Hub]].", None, 100);
        let hub_rev = s.snapshot_labeled(hub, "Before rename", 110).unwrap();
        let mut ids = Vec::new();
        for i in 0..3_000i64 {
            let chain = if i + 1 < 3_000 {
                format!(" Next [[Note {}]].", i + 1)
            } else {
                String::new()
            };
            let body = match i % 3 {
                0 => format!("See [[Hub]] and [[hub|the hub]].{chain}"),
                1 => format!("See [[Hub#Section]].{chain}"),
                _ => format!("Code `[[Hub]]` is not a link.{chain}"),
            };
            let id = s.create_note(&format!("Note {i}"), &body, None, 1_000 + i);
            if i % 500 == 0 {
                s.set_archived(id, true, 1_000 + i);
            }
            ids.push(id);
        }
        let mut trashed = Vec::new();
        for i in 0..10 {
            let id = s.create_note(&format!("Gone {i}"), "See [[Hub]].", None, 5_000 + i);
            s.trash(id, 5_000 + i);
            trashed.push(id);
        }
        let orphans: Vec<Id> = (0..5)
            .map(|i| s.create_note(&format!("Isolated {i}"), "alone", None, 6_000 + i))
            .collect();
        assert_eq!(orphan_notes(&s), orphans);
        assert!(broken_links(&s).is_empty());
        let touched_before = s.note(ids[0]).unwrap().updated_at;

        let report = rename_note(&mut s, hub, "Hub Renamed", 10_000).unwrap();
        assert_eq!(report.skipped, None);
        // 1,000 notes x2 links + 1,000 x1 + hub self-link.
        assert_eq!(report.links_rewritten, 3_001);
        // Hub first (store order), then every i%3 != 2 note.
        assert_eq!(report.notes_touched.len(), 2_001);
        assert_eq!(report.notes_touched[0], hub);
        assert!(s.note(ids[0]).unwrap().body.contains("[[Hub Renamed]]"));
        assert!(s
            .note(ids[0])
            .unwrap()
            .body
            .contains("[[Hub Renamed|the hub]]"));
        assert!(s
            .note(ids[1])
            .unwrap()
            .body
            .contains("[[Hub Renamed#Section]]"));
        assert!(
            s.note(ids[2]).unwrap().body.contains("`[[Hub]]`"),
            "code-span text untouched"
        );
        assert!(trashed
            .iter()
            .all(|id| s.note(*id).unwrap().body.contains("[[Hub]]")));
        assert_eq!(s.note(ids[0]).unwrap().updated_at, touched_before);
        // Touched notes kept a pre-rewrite revision; untouched
        // notes gained none.
        assert!(s
            .revisions_for(ids[0])
            .iter()
            .any(|r| r.body.contains("[[Hub]]")));
        assert!(s.revisions_for(ids[2]).is_empty());
        assert_eq!(backlinks(&s, hub).len(), 2_000);
        assert!(broken_links(&s).is_empty());
        assert_eq!(orphan_notes(&s), orphans);

        // Restore the pre-rename hub revision: title and inbound
        // links come back (hub's restored self-link already
        // names the restored title).
        let report = restore_revision_rewriting_links(&mut s, hub, hub_rev, 20_000).unwrap();
        assert_eq!(report.links.skipped, None);
        assert_eq!(report.links.links_rewritten, 3_000);
        assert_eq!(report.links.notes_touched.len(), 2_000);
        assert_eq!(s.note(hub).unwrap().title, "Hub");
        assert!(s.note(ids[0]).unwrap().body.contains("[[Hub]]"));
        assert!(s.note(ids[1]).unwrap().body.contains("[[Hub#Section]]"));
        assert_eq!(backlinks(&s, hub).len(), 2_000);
        assert!(broken_links(&s).is_empty());
    }
}
