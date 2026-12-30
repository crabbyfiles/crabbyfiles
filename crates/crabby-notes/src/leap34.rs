//! Notes Leap-34: library health dashboard, tag taxonomy
//! cleanup (near-duplicate tag merge plan + confirmed apply),
//! hub-note graph stats, and checklist/reminder rollup.
//!
//! Audit substitutions: orphan/broken-link/backlink
//! primitives already exist (`links`); Leap-34 aggregates
//! them with stale/duplicate/untagged/empty detection into
//! one health report, and adds tag-similarity merging, which
//! did not exist. Honesty: similarity is a deterministic
//! edit-distance heuristic, merges only happen on confirmed
//! apply, trashed notes are never counted or edited, and
//! nothing is deleted by any function here.

use crate::links::{broken_links, orphan_notes, parse_wiki_links};
use crate::markdown::checklist;
use crate::model::{Id, Store};
use crate::search::fold_case;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MAX_HEALTH_ROWS: usize = 500;
pub const STALE_DAYS: i64 = 180;

fn clean(s: &str, max: usize) -> String {
    foundation::text::clean_line(s, max)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoteHealth {
    pub live_notes: usize,
    pub orphan_notes: usize,
    pub broken_link_targets: usize,
    pub duplicate_title_groups: usize,
    pub stale_notes: usize,
    pub untagged_notes: usize,
    pub empty_notes: usize,
    pub unfiled_notes: usize,
    pub rows: Vec<HealthRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthRow {
    pub note_id: Id,
    pub title: String,
    pub verdict: &'static str,
    pub detail: String,
}

impl NoteHealth {
    pub fn summary(&self) -> String {
        format!(
            "{} live note(s): {} orphan, {} broken link target(s), {} duplicate title group(s), {} stale ({}d+), {} untagged, {} empty, {} unfiled",
            self.live_notes,
            self.orphan_notes,
            self.broken_link_targets,
            self.duplicate_title_groups,
            self.stale_notes,
            STALE_DAYS,
            self.untagged_notes,
            self.empty_notes,
            self.unfiled_notes
        )
    }
    /// 0..=100, deterministic: starts at 100, each issue class
    /// deducts proportionally to affected share, capped.
    pub fn score(&self) -> i64 {
        if self.live_notes == 0 {
            return 100;
        }
        let n = self.live_notes as f64;
        let mut score = 100.0;
        score -= (self.orphan_notes as f64 / n * 20.0).min(20.0);
        score -= (self.broken_link_targets as f64 * 2.0).min(20.0);
        score -= (self.duplicate_title_groups as f64 * 3.0).min(15.0);
        score -= (self.stale_notes as f64 / n * 15.0).min(15.0);
        score -= (self.untagged_notes as f64 / n * 10.0).min(10.0);
        score -= (self.empty_notes as f64 / n * 10.0).min(10.0);
        score -= (self.unfiled_notes as f64 / n * 10.0).min(10.0);
        score.round().clamp(0.0, 100.0) as i64
    }
}

pub fn note_health(store: &Store, now: i64) -> NoteHealth {
    let live: Vec<_> = store.notes.iter().filter(|n| !n.trashed).collect();
    let orphans: Vec<Id> = orphan_notes(store);
    // Membership is checked once per live note below; a Vec
    // `contains` made note_health quadratic in vault size
    // when most notes are orphans.
    let orphan_set: HashSet<Id> = orphans.iter().copied().collect();
    let broken = broken_links(store);
    let mut titles: BTreeMap<String, Vec<Id>> = BTreeMap::new();
    for note in &live {
        titles
            .entry(note.title.trim().to_ascii_lowercase())
            .or_default()
            .push(note.id);
    }
    let dup_groups: Vec<(&String, &Vec<Id>)> = titles
        .iter()
        .filter(|(t, ids)| !t.is_empty() && ids.len() > 1)
        .collect();
    let mut health = NoteHealth {
        live_notes: live.len(),
        orphan_notes: orphans.len(),
        broken_link_targets: broken.len(),
        duplicate_title_groups: dup_groups.len(),
        ..Default::default()
    };
    // Detail is formatted lazily: past the row cap the
    // counts above still accumulate, but formatting a
    // detail string (and, below, resolving titles) for
    // rows that will be discarded made a hostile vault
    // pay per-issue work for a 500-row report.
    fn push(
        health: &mut NoteHealth,
        id: Id,
        title: &str,
        verdict: &'static str,
        detail: impl FnOnce() -> String,
    ) {
        if health.rows.len() < MAX_HEALTH_ROWS {
            health.rows.push(HealthRow {
                note_id: id,
                title: clean(title, 160),
                verdict,
                detail: detail(),
            });
        }
    }
    for note in &live {
        let age_days = now.saturating_sub(note.updated_at).max(0) / 86_400;
        if age_days >= STALE_DAYS && !note.archived {
            health.stale_notes += 1;
            push(&mut health, note.id, &note.title, "stale", || {
                format!("not edited in {age_days} day(s)")
            });
        }
        if note.tags.is_empty() {
            health.untagged_notes += 1;
        }
        if note.body.trim().is_empty() {
            health.empty_notes += 1;
            push(&mut health, note.id, &note.title, "empty", || {
                "no body text".into()
            });
        }
        if note.notebook_id.is_none() {
            health.unfiled_notes += 1;
        }
        if orphan_set.contains(&note.id) {
            push(&mut health, note.id, &note.title, "orphan", || {
                "no inbound or outbound wiki links".into()
            });
        }
    }
    // No counts accumulate in these two loops, so stop
    // once the row cap is full instead of walking (and
    // title-resolving) every remaining issue.
    'dup: for (title, ids) in dup_groups {
        for id in ids {
            if health.rows.len() >= MAX_HEALTH_ROWS {
                break 'dup;
            }
            push(&mut health, *id, title, "duplicate-title", || {
                format!(
                    "{} notes share this title; wiki links to it are ambiguous",
                    ids.len()
                )
            });
        }
    }
    if health.rows.len() < MAX_HEALTH_ROWS && !broken.is_empty() {
        // Resolve titles only for the source notes whose
        // rows will actually be emitted (at most the
        // remaining row slots): indexing every note's
        // title for as little as one remaining slot made
        // the report pay vault-size hashing/allocation,
        // while `store.note()` per target was targets x
        // notes. One scan collects the needed first
        // titles (first match wins, as the scan did) and
        // stops once all are found.
        let remaining = MAX_HEALTH_ROWS - health.rows.len();
        let needed: HashSet<Id> = broken
            .iter()
            .filter_map(|(_, _, sources)| sources.first().copied())
            .take(remaining)
            .collect();
        let mut title_by_id: HashMap<Id, &str> = HashMap::with_capacity(needed.len());
        for note in &store.notes {
            if needed.contains(&note.id) {
                title_by_id.entry(note.id).or_insert(note.title.as_str());
                if title_by_id.len() == needed.len() {
                    break;
                }
            }
        }
        for (target, _resolution, sources) in &broken {
            if health.rows.len() >= MAX_HEALTH_ROWS {
                break;
            }
            if let Some(first) = sources.first() {
                let title = title_by_id.get(first).copied().unwrap_or_default();
                push(&mut health, *first, title, "broken-link", || {
                    format!(
                        "[[{target}]] resolves to no note ({} source(s))",
                        sources.len()
                    )
                });
            }
        }
    }
    health
}

// ------------------------------------------------------------ tag taxonomy

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagMergeSuggestion {
    pub from_tag: String,
    pub to_tag: String,
    pub from_notes: usize,
    pub to_notes: usize,
    pub reason: String,
}

impl TagMergeSuggestion {
    pub fn summary(&self) -> String {
        format!(
            "merge #{} ({} note(s)) into #{} ({} note(s)): {}",
            self.from_tag, self.from_notes, self.to_tag, self.to_notes, self.reason
        )
    }
}

/// True exactly when the edit distance is 1, judged in
/// O(n) with no allocation: equal lengths need exactly one
/// substitution, lengths differing by one need a single
/// skip in the longer string, anything else cannot be
/// distance 1. The full DP this replaced made the
/// candidate-pair budget meaningless as a work budget:
/// 100k pairs of 128-char tags each paid a 128x128 DP.
fn edit_distance_is_one(a: &str, b: &str) -> bool {
    let a_len = a.chars().count();
    let b_len = b.chars().count();
    if a_len == b_len {
        let mut mismatches = 0usize;
        for (x, y) in a.chars().zip(b.chars()) {
            if x != y {
                mismatches += 1;
                if mismatches > 1 {
                    return false;
                }
            }
        }
        return mismatches == 1;
    }
    if a_len.abs_diff(b_len) != 1 {
        return false;
    }
    let (short, long) = if a_len < b_len { (a, b) } else { (b, a) };
    let mut short_chars = short.chars().peekable();
    let mut skipped = false;
    for y in long.chars() {
        match short_chars.peek() {
            Some(&x) if x == y => {
                short_chars.next();
            }
            _ => {
                if skipped {
                    return false;
                }
                skipped = true;
            }
        }
    }
    // The length difference guarantees exactly one skip was
    // needed and every short char was consumed.
    skipped && short_chars.next().is_none()
}

pub fn tag_counts(store: &Store) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        for tag in &note.tags {
            *counts.entry(tag.clone()).or_default() += 1;
        }
    }
    counts
}

/// Near-duplicate tags: plural/singular, separator variants
/// (`-`/`_`/none), or edit distance 1 on tags of 4+ chars.
/// The larger tag wins as the merge target.
pub fn tag_merge_suggestions(store: &Store) -> Vec<TagMergeSuggestion> {
    // Borrowed counts: cloning every tag occurrence (the
    // `tag_counts` shape) is a full extra copy of the tag
    // text per redraw, before any budget below applies.
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        for tag in &note.tags {
            *counts.entry(tag.as_str()).or_default() += 1;
        }
    }
    let mut tags: Vec<&str> = counts.keys().copied().collect();
    tags.sort_unstable();
    // Candidate pairs only, instead of comparing every pair of
    // distinct tags (millions of norm allocations + full
    // Levenshtein DP at a few thousand tags). Each rule below
    // indexes exactly the pairs it can match, and candidates
    // are then judged by the original rules in the original
    // precedence, so the output is unchanged for tag sets
    // inside the budgets:
    // - separator variant: same norm with `-`/`_` removed;
    // - plural/singular: one tag is the other plus `s`;
    // - edit distance 1: the tags share a single-deletion
    //   variant (or one is a deletion variant of the other).
    // Work budgets: this runs per GUI redraw and via the
    // agent, over tags that arrive by sync/import, so every
    // materialisation is charged in aggregate, not only the
    // candidate-pair count. A huge same-norm bucket
    // (separator variants of one tag) is quadratic in bucket
    // size; deletion variants of a max-length tag copy
    // ~16 KiB per 128-byte tag, so indexing every distinct
    // tag first would copy hundreds of MiB before the pair
    // cap is ever consulted; separator norms are a full copy
    // of every tag however long; and each emitted suggestion
    // clones both tag names. Past a budget the affected rule
    // simply stops indexing/emitting (tags are visited in
    // sorted order, so degradation is deterministic) while
    // the other rules keep working, mirroring how the pair
    // cap already degrades. Only index/judge edit-distance
    // for tags up to a typo-plausible length (separator and
    // plural rules still apply to long tags).
    const MAX_TAG_CANDIDATE_PAIRS: usize = 100_000;
    const MAX_TAG_EDIT_CHARS: usize = 128;
    const MAX_TAG_DELETION_VARIANTS: usize = 262_144;
    const MAX_TAG_DELETION_BYTES: usize = 16 * 1024 * 1024;
    const MAX_TAG_NORM_BYTES: usize = 8 * 1024 * 1024;
    const MAX_TAG_SUGGESTION_BYTES: usize = 32 * 1024 * 1024;
    let mut candidates: std::collections::BTreeSet<(usize, usize)> = Default::default();
    let add_pair =
        |candidates: &mut std::collections::BTreeSet<(usize, usize)>, i: usize, j: usize| {
            if i != j {
                candidates.insert((i.min(j), i.max(j)));
            }
        };
    let index_of: HashMap<&str, usize> = tags.iter().enumerate().map(|(i, t)| (*t, i)).collect();
    // Separator norms built once, under an aggregate byte
    // budget (a norm is never longer than its tag, so the
    // tag length is charged before allocating); `by_norm`
    // borrows them instead of holding a second copy.
    let mut norms: Vec<Option<String>> = Vec::with_capacity(tags.len());
    let mut norm_bytes = 0usize;
    for tag in &tags {
        if norm_bytes.saturating_add(tag.len()) <= MAX_TAG_NORM_BYTES {
            norm_bytes += tag.len();
            norms.push(Some(tag.replace(['-', '_'], "")));
        } else {
            norms.push(None);
        }
    }
    let mut by_norm: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_deletion: HashMap<String, Vec<usize>> = HashMap::new();
    let mut deletion_variants = 0usize;
    let mut deletion_bytes = 0usize;
    for (i, tag) in tags.iter().enumerate() {
        if let Some(norm) = &norms[i] {
            by_norm.entry(norm.as_str()).or_default().push(i);
        }
        // Plural pair by suffix lookup: formatting `{tag}s`
        // per tag would copy every tag however long.
        if let Some(singular) = tag.strip_suffix('s') {
            if let Some(&j) = index_of.get(singular) {
                add_pair(&mut candidates, i, j);
            }
        }
        if tag.len() >= 4 {
            let chars = tag.chars().take(MAX_TAG_EDIT_CHARS + 1).count();
            if chars <= MAX_TAG_EDIT_CHARS {
                // This tag plus every single deletion:
                // `chars + 1` entries copying `chars *
                // tag.len()` bytes in total. Index the tag
                // only if its whole variant set fits the
                // remaining aggregate budget.
                let variant_entries = chars + 1;
                let variant_bytes = chars.saturating_mul(tag.len());
                if deletion_variants.saturating_add(variant_entries) <= MAX_TAG_DELETION_VARIANTS
                    && deletion_bytes.saturating_add(variant_bytes) <= MAX_TAG_DELETION_BYTES
                {
                    deletion_variants += variant_entries;
                    deletion_bytes += variant_bytes;
                    by_deletion.entry((*tag).to_string()).or_default().push(i);
                    for (pos, ch) in tag.char_indices() {
                        let mut variant = String::with_capacity(tag.len() - ch.len_utf8());
                        variant.push_str(&tag[..pos]);
                        variant.push_str(&tag[pos + ch.len_utf8()..]);
                        by_deletion.entry(variant).or_default().push(i);
                    }
                }
            }
        }
    }
    'buckets: for bucket in by_norm.values().chain(by_deletion.values()) {
        for x in 0..bucket.len() {
            for y in (x + 1)..bucket.len() {
                if candidates.len() >= MAX_TAG_CANDIDATE_PAIRS {
                    break 'buckets;
                }
                add_pair(&mut candidates, bucket[x], bucket[y]);
            }
        }
    }
    let mut out = Vec::new();
    let mut suggestion_bytes = 0usize;
    for (i, j) in candidates {
        let (a, b) = (tags[i], tags[j]);
        let reason = if matches!((&norms[i], &norms[j]), (Some(x), Some(y)) if x == y) {
            Some("separator variant".to_string())
        } else if b.strip_suffix('s') == Some(a) || a.strip_suffix('s') == Some(b) {
            Some("plural/singular variant".to_string())
        } else if a.len() >= 4
            && b.len() >= 4
            && a.chars().take(MAX_TAG_EDIT_CHARS + 1).count() <= MAX_TAG_EDIT_CHARS
            && b.chars().take(MAX_TAG_EDIT_CHARS + 1).count() <= MAX_TAG_EDIT_CHARS
            && edit_distance_is_one(a, b)
        {
            Some("edit distance 1 (likely typo)".to_string())
        } else {
            None
        };
        if let Some(reason) = reason {
            // Emitting clones both names; charge them so a
            // pair of huge tags cannot materialise unbounded
            // output past the candidate cap.
            let pair_bytes = a.len().saturating_add(b.len());
            if suggestion_bytes.saturating_add(pair_bytes) > MAX_TAG_SUGGESTION_BYTES {
                continue;
            }
            suggestion_bytes += pair_bytes;
            let (from, to) = if counts[a] <= counts[b] {
                (a, b)
            } else {
                (b, a)
            };
            out.push(TagMergeSuggestion {
                from_tag: from.to_string(),
                to_tag: to.to_string(),
                from_notes: counts[from],
                to_notes: counts[to],
                reason,
            });
        }
    }
    out.sort_by(|x, y| {
        y.from_notes
            .cmp(&x.from_notes)
            .then(x.from_tag.cmp(&y.from_tag))
    });
    out
}

/// Confirmed tag merge: retag live notes, dedupe + resort
/// tags. Trashed notes are untouched. Returns notes changed.
pub fn apply_tag_merge(store: &mut Store, from_tag: &str, to_tag: &str) -> Result<usize, String> {
    let from = from_tag.trim().trim_start_matches('#').to_ascii_lowercase();
    let to = to_tag.trim().trim_start_matches('#').to_ascii_lowercase();
    if from.is_empty() || to.is_empty() {
        return Err("both tags are required".into());
    }
    if from == to {
        return Err("source and target tags are the same".into());
    }
    let mut changed = 0usize;
    for note in store.notes.iter_mut().filter(|n| !n.trashed) {
        if note.tags.iter().any(|t| t == &from) {
            note.tags.retain(|t| t != &from);
            if !note.tags.iter().any(|t| t == &to) {
                note.tags.push(to.clone());
            }
            note.tags.sort();
            note.tags.dedup();
            changed += 1;
        }
    }
    if changed == 0 {
        return Err(format!("no live note carries #{from}"));
    }
    Ok(changed)
}

// ------------------------------------------------------------ hubs + rollup

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubNote {
    pub note_id: Id,
    pub title: String,
    pub inbound: usize,
    pub outbound: usize,
}

impl HubNote {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} inbound, {} outbound link(s)",
            self.title, self.inbound, self.outbound
        )
    }
}

/// Most-linked notes (inbound + outbound), ties by title.
///
/// One pass over the vault: build the folded-title index once,
/// parse each live body once, and credit each distinct resolved
/// target once per source note. Calling `backlinks` per note
/// instead rebuilt the title index and reparsed every body for
/// every note -- O(notes * vault) even for a top-3 query, on a
/// store that may hold 200_000 notes. Semantics match
/// `backlinks`: trashed notes neither appear nor count as
/// sources, ambiguous titles get no inbound credit, repeat
/// mentions from one source count once, and self-links (by id)
/// do not count. Positions, not ids, key the counts so rows
/// sharing an id keep their separate tallies.
pub fn hub_notes(store: &Store, limit: usize) -> Vec<HubNote> {
    let mut by_title: HashMap<String, Vec<usize>> = HashMap::new();
    for (pos, note) in store.notes.iter().enumerate() {
        if !note.trashed {
            by_title
                .entry(fold_case(note.display_title().trim()))
                .or_default()
                .push(pos);
        }
    }
    let mut inbound = vec![0usize; store.notes.len()];
    let mut outbound = vec![0usize; store.notes.len()];
    for (pos, note) in store.notes.iter().enumerate() {
        if note.trashed {
            continue;
        }
        let links = parse_wiki_links(&note.body);
        outbound[pos] = links.len();
        let mut targets: HashSet<usize> = HashSet::new();
        for link in &links {
            if let Some(positions) = by_title.get(&fold_case(link.target.trim())) {
                if positions.len() == 1 {
                    targets.insert(positions[0]);
                }
            }
        }
        for target in targets {
            if store.notes[target].id != note.id {
                inbound[target] += 1;
            }
        }
    }
    let mut hubs: Vec<HubNote> = store
        .notes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.trashed)
        .map(|(pos, n)| HubNote {
            note_id: n.id,
            title: clean(n.display_title(), 160),
            inbound: inbound[pos],
            outbound: outbound[pos],
        })
        .filter(|h| h.inbound + h.outbound > 0)
        .collect();
    hubs.sort_by(|a, b| {
        (b.inbound + b.outbound)
            .cmp(&(a.inbound + a.outbound))
            .then(a.title.cmp(&b.title))
    });
    hubs.truncate(limit.min(MAX_HEALTH_ROWS));
    hubs
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChecklistRollup {
    pub notes_with_checklists: usize,
    pub items_total: usize,
    pub items_done: usize,
    pub reminders_pending: usize,
    pub reminders_overdue: usize,
}

impl ChecklistRollup {
    pub fn summary(&self) -> String {
        format!(
            "{} checklist note(s), {}/{} items done, {} reminder(s) pending, {} overdue",
            self.notes_with_checklists,
            self.items_done,
            self.items_total,
            self.reminders_pending,
            self.reminders_overdue
        )
    }
}

pub fn checklist_rollup(store: &Store, now: i64) -> ChecklistRollup {
    let mut rollup = ChecklistRollup::default();
    for note in store.notes.iter().filter(|n| !n.trashed) {
        let items = checklist(&note.body);
        if !items.is_empty() {
            rollup.notes_with_checklists += 1;
            rollup.items_total += items.len();
            rollup.items_done += items.iter().filter(|done| **done).count();
        }
        if let Some(reminder) = &note.reminder {
            if !reminder.done {
                rollup.reminders_pending += 1;
                if reminder.at <= now {
                    rollup.reminders_overdue += 1;
                }
            }
        }
    }
    rollup
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    #[test]
    fn health_counts_and_score() {
        let now = 1_800_000_000;
        let mut store = demo_store(now);
        let before = note_health(&store, now);
        assert!(before.live_notes > 0);
        assert!((0..=100).contains(&before.score()));
        // Add an empty, stale, duplicate-titled note.
        let title = store.notes[0].title.clone();
        let mut note = store.notes[0].clone();
        note.id = 999_001;
        note.title = title;
        note.body = String::new();
        note.updated_at = now - 400 * 86_400;
        note.archived = false;
        note.trashed = false;
        store.notes.push(note);
        let after = note_health(&store, now);
        assert_eq!(after.empty_notes, before.empty_notes + 1);
        assert!(after.duplicate_title_groups >= 1);
        assert!(after.score() <= before.score());
    }

    #[test]
    fn tag_suggestions_and_merge() {
        let now = 1_800_000_000;
        let mut store = demo_store(now);
        for (i, note) in store.notes.iter_mut().take(3).enumerate() {
            note.trashed = false;
            note.tags = match i {
                0 => vec!["project".into()],
                1 => vec!["projects".into()],
                _ => vec!["projct".into()],
            };
        }
        let suggestions = tag_merge_suggestions(&store);
        assert!(suggestions
            .iter()
            .any(|s| s.from_tag == "projects" || s.to_tag == "projects"));
        let changed = apply_tag_merge(&mut store, "projects", "project").unwrap();
        assert_eq!(changed, 1);
        assert!(store.notes[1].tags.contains(&"project".to_string()));
        assert!(apply_tag_merge(&mut store, "project", "project").is_err());
        assert!(apply_tag_merge(&mut store, "nope", "project").is_err());
    }

    #[test]
    fn hubs_and_rollup() {
        let now = 1_800_000_000;
        let store = demo_store(now);
        let hubs = hub_notes(&store, 5);
        for pair in hubs.windows(2) {
            assert!(pair[0].inbound + pair[0].outbound >= pair[1].inbound + pair[1].outbound);
        }
        let rollup = checklist_rollup(&store, now);
        assert!(rollup.items_done <= rollup.items_total);
        assert!(rollup.reminders_overdue <= rollup.reminders_pending);
    }

    #[test]
    fn hub_notes_counts_distinct_sources_once_and_skips_ambiguous_and_trashed() {
        let mut store = demo_store(0);
        let template = store.notes[0].clone();
        store.notes.clear();
        // (id, title, body, archived, trashed)
        for (id, title, body, archived, trashed) in [
            (
                1,
                "Alpha",
                "[[Beta]] [[Beta]] [[Alpha]] [[Missing]]",
                false,
                false,
            ),
            (2, "Beta", "[[Alpha]]", false, false),
            (3, "Gamma", "[[Alpha]] [[Dup]]", true, false),
            (4, "Dup", "", false, false),
            (5, "Dup", "[[Alpha]]", false, false),
            (6, "Trashed", "[[Alpha]] [[Beta]]", false, true),
        ] {
            let mut note = template.clone();
            note.id = id;
            note.title = title.into();
            note.body = body.into();
            note.archived = archived;
            note.trashed = trashed;
            store.notes.push(note);
        }
        let got: Vec<(Id, usize, usize)> = hub_notes(&store, 10)
            .iter()
            .map(|h| (h.note_id, h.inbound, h.outbound))
            .collect();
        // Alpha: inbound from Beta + archived Gamma + Dup#5 (the
        // trashed source and the self-link do not count), 4 links
        // out. Beta: Alpha counts once despite two mentions.
        // Ambiguous "Dup" gets no inbound; Dup#4 (0 + 0) is absent.
        assert_eq!(got, vec![(1, 3, 4), (2, 1, 1), (3, 0, 2), (5, 0, 1)]);
    }

    #[test]
    fn hub_notes_large_vault_is_single_pass() {
        // Regression: hub_notes used to call backlinks() once per
        // note, and each call rebuilt the title index and reparsed
        // every body in the vault -- O(notes * vault) for a top-3
        // query, on a store that may hold 200_000 notes. A ring of
        // 4_000 notes made that 16M body parses; one pass over the
        // vault answers it directly.
        let mut store = demo_store(0);
        let template = store.notes[0].clone();
        store.notes.clear();
        let n = 4_000usize;
        for i in 0..n {
            let mut note = template.clone();
            note.id = (i + 1) as Id;
            note.title = format!("Note {i}");
            note.body = format!("[[Note {}]] {}", (i + 1) % n, "padding ".repeat(32));
            note.archived = false;
            note.trashed = false;
            store.notes.push(note);
        }
        let hubs = hub_notes(&store, 3);
        assert_eq!(hubs.len(), 3);
        assert!(hubs.iter().all(|h| h.inbound == 1 && h.outbound == 1));
    }

    #[test]
    fn edit_distance_is_one_basics() {
        assert!(edit_distance_is_one("project", "projct"));
        assert!(edit_distance_is_one("project", "projects"));
        assert!(edit_distance_is_one("project", "projett"));
        assert!(!edit_distance_is_one("abc", "abc"));
        assert!(!edit_distance_is_one("abc", "xyz"));
        assert!(!edit_distance_is_one("ab", "ba"));
        assert!(!edit_distance_is_one("abc", "abcde"));
        assert!(!edit_distance_is_one("kitten", "sitting"));
        assert!(edit_distance_is_one("aa", "ba"));
        assert!(edit_distance_is_one("abc", "ac"));
        assert!(edit_distance_is_one("", "a"));
        assert!(!edit_distance_is_one("", ""));
    }

    #[test]
    fn tag_merge_suggestions_large_tag_set() {
        // Regression seed: tag_merge_suggestions compared every
        // pair of distinct tags (allocating both separator norms
        // per pair and running full Levenshtein DP), so a vault
        // with a few thousand distinct tags paid millions of
        // pair checks. Planted near-duplicates must still be
        // found among 3_000 unrelated same-length tags.
        let mut store = demo_store(0);
        let template = store.notes[0].clone();
        store.notes.clear();
        for i in 0..3_000usize {
            let mut note = template.clone();
            note.id = (i + 1) as Id;
            note.title = format!("Note {i}");
            note.body = "x".into();
            note.tags = vec![format!(
                "tag{:010x}",
                (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            )];
            note.archived = false;
            note.trashed = false;
            store.notes.push(note);
        }
        for (id, tag) in [(9_001, "project"), (9_002, "projects"), (9_003, "proj-ect")] {
            let mut note = template.clone();
            note.id = id;
            note.title = format!("Planted {id}");
            note.body = "x".into();
            note.tags = vec![tag.into()];
            note.archived = false;
            note.trashed = false;
            store.notes.push(note);
        }
        let suggestions = tag_merge_suggestions(&store);
        assert!(suggestions.iter().any(|s| {
            (s.from_tag == "projects" && s.to_tag == "project")
                || (s.from_tag == "project" && s.to_tag == "projects")
        }));
        assert!(suggestions.iter().any(|s| {
            (s.from_tag == "proj-ect" && s.to_tag == "project")
                || (s.from_tag == "project" && s.to_tag == "proj-ect")
        }));
    }

    #[test]
    fn note_health_large_orphan_vault() {
        // Regression seed: note_health checked
        // `orphans.contains(&note.id)` (linear Vec scan) for
        // every live note, quadratic in vault size when most
        // notes are orphans.
        let mut store = demo_store(0);
        let template = store.notes[0].clone();
        store.notes.clear();
        let n = 30_000usize;
        for i in 0..n {
            let mut note = template.clone();
            note.id = (i + 1) as Id;
            note.title = format!("Note {i}");
            note.body = "x".into();
            note.tags = vec!["t".into()];
            note.archived = false;
            note.trashed = false;
            note.updated_at = 0;
            store.notes.push(note);
        }
        let health = note_health(&store, 0);
        assert_eq!(health.live_notes, n);
        assert_eq!(health.orphan_notes, n);
        assert_eq!(health.rows.len(), MAX_HEALTH_ROWS);
    }

    #[test]
    fn chief0741_note_health_broken_links_cap_and_first_title() {
        // Broken-link rows resolve titles through a
        // first-match index and stop at the row cap;
        // counts still cover every target. A duplicate
        // note id yields the first note's title.
        let mut store = Store::new();
        let first = store.create_note("First Title", "[[missing-0]]", None, 0);
        store.create_note("Second Title", "x", None, 0);
        store.notes[1].id = first;
        let mut body = String::new();
        for i in 0..2_000 {
            body.push_str(&format!("[[missing-{i}]] "));
        }
        let source = store.create_note("Source", &body, None, 0);
        for note in &mut store.notes {
            note.tags = vec!["t".into()];
            note.updated_at = 0;
        }
        let health = note_health(&store, 0);
        assert_eq!(health.broken_link_targets, 2_000);
        assert_eq!(health.rows.len(), MAX_HEALTH_ROWS);
        let broken: Vec<_> = health
            .rows
            .iter()
            .filter(|r| r.verdict == "broken-link")
            .collect();
        assert!(!broken.is_empty());
        assert!(broken
            .iter()
            .all(|r| r.note_id == source || r.note_id == first));
        // The missing-0 row sources from the first note.
        assert!(broken
            .iter()
            .any(|r| r.note_id == first && r.title == "First Title"));
    }

    #[test]
    fn tag_merge_suggestions_bounded_under_separator_flood() {
        // Thousands of distinct separator variants of one
        // tag: candidate pairs are budgeted, so suggestions
        // stay bounded instead of quadratic.
        let mut store = demo_store(1_800_000_000);
        let template = store.notes[0].clone();
        store.notes.clear();
        for i in 0..2_000usize {
            let mut note = template.clone();
            note.id = 500_000 + i as u64;
            note.trashed = false;
            // Distinct tags, all normalising to "ab".
            let mut tag = String::from("a");
            for bit in 0..11 {
                tag.push(if i & (1 << bit) != 0 { '-' } else { '_' });
            }
            tag.push('b');
            note.tags = vec![tag];
            store.notes.push(note);
        }
        let suggestions = tag_merge_suggestions(&store);
        assert!(suggestions.len() <= 100_000, "{}", suggestions.len());
        assert!(!suggestions.is_empty());
        // Benign typo neighbour still suggested.
        let mut store = demo_store(1_800_000_000);
        for (i, note) in store.notes.iter_mut().take(2).enumerate() {
            note.trashed = false;
            note.tags = if i == 0 {
                vec!["project".into()]
            } else {
                vec!["projct".into()]
            };
        }
        assert!(tag_merge_suggestions(&store)
            .iter()
            .any(|s| s.reason.contains("edit distance")));
    }

    #[test]
    fn tag_merge_suggestions_long_tags_at_pair_cap() {
        // 450 distinct 128-char tags differing only in the
        // last char: ~101k candidate pairs at the pair cap,
        // each judged for edit distance 1. Judging must be
        // linear per pair, not a full DP per pair.
        let mut store = demo_store(1_800_000_000);
        let template = store.notes[0].clone();
        store.notes.clear();
        for i in 0..450usize {
            let mut note = template.clone();
            note.id = 600_000 + i as u64;
            note.trashed = false;
            let mut tag = "a".repeat(127);
            tag.push(char::from_u32(0x100 + i as u32).unwrap());
            note.tags = vec![tag];
            store.notes.push(note);
        }
        let suggestions = tag_merge_suggestions(&store);
        assert_eq!(suggestions.len(), 100_000);
        assert!(suggestions
            .iter()
            .all(|s| s.reason.contains("edit distance")));
    }

    #[test]
    fn remy_2599_tag_merge_index_construction_is_budgeted() {
        // 5_000 distinct 128-char tags: indexing every tag's
        // deletion variants up front would copy ~80 MiB per
        // call before the candidate-pair cap applies. Index
        // construction is charged in aggregate, so edit-
        // distance indexing stops once the budget is spent
        // (tags are visited in sorted order) while the
        // separator and plural rules keep working.
        let mut store = demo_store(1_800_000_000);
        let template = store.notes[0].clone();
        store.notes.clear();
        let push = |store: &mut Store, id: u64, tag: String| {
            let mut note = template.clone();
            note.id = id;
            note.trashed = false;
            note.tags = vec![tag];
            store.notes.push(note);
        };
        // Benign typo pair sorting before the flood: still
        // indexed and suggested.
        push(&mut store, 700_001, format!("{}b", "a".repeat(127)));
        push(&mut store, 700_002, format!("{}c", "a".repeat(127)));
        for i in 0..5_000usize {
            push(&mut store, 701_000 + i as u64, format!("m{i:0127}"));
        }
        // Past the deletion budget: this typo pair is no
        // longer edit-distance indexed, but separator and
        // plural neighbours sorting just as late still are.
        push(&mut store, 710_001, format!("{}a", "z".repeat(127)));
        push(&mut store, 710_002, format!("{}b", "z".repeat(127)));
        push(&mut store, 710_003, "zz-top".into());
        push(&mut store, 710_004, "zztop".into());
        push(&mut store, 710_005, "zebra".into());
        push(&mut store, 710_006, "zebras".into());
        let suggestions = tag_merge_suggestions(&store);
        assert!(suggestions.len() <= 100_000, "{}", suggestions.len());
        let pair = |x: &str, y: &str| {
            suggestions
                .iter()
                .any(|s| (s.from_tag == x && s.to_tag == y) || (s.from_tag == y && s.to_tag == x))
        };
        assert!(pair(
            &format!("{}b", "a".repeat(127)),
            &format!("{}c", "a".repeat(127))
        ));
        assert!(!pair(
            &format!("{}a", "z".repeat(127)),
            &format!("{}b", "z".repeat(127))
        ));
        assert!(pair("zz-top", "zztop"));
        assert!(pair("zebra", "zebras"));
    }
}
