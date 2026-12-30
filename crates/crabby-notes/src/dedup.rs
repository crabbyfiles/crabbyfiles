//! Notes content near-duplicate detection + merge plan/apply.
//!
//! Leap-34 health only groups duplicate *titles*; two notes with
//! different titles and (nearly) identical bodies were invisible.
//! This module adds the missing content layer:
//!
//! - exact groups: identical normalised token streams (verified by
//!   token equality, never by hash alone);
//! - near pairs: word-3-gram shingle Jaccard + containment, found
//!   through an inverted shingle index (no O(n^2) all-pairs scan);
//! - clusters: union-find over exact + near links;
//! - a merge plan per cluster (survivor choice with reasons, tag /
//!   attachment / reminder union, notebook conflict flag, lines
//!   unique to the merged notes) and a confirmed apply that folds
//!   the union into the survivor and *trashes* the merged notes.
//!   Nothing is ever deleted, trashed notes are never scanned or
//!   merged, and apply refuses unconfirmed or stale plans.
//!
//! Honesty: similarity is a deterministic shingle heuristic over a
//! bounded token prefix of each note (truncation is counted and
//! reported, not hidden); it is not semantic duplicate detection.

use crate::model::{Attachment, Id, Reminder, Store};
use crate::persist::{
    valid_file_name, valid_mime, valid_recorded_rel_path, valid_sha256_hex,
    MAX_ATTACHMENTS_PER_NOTE, MAX_ATTACHMENT_SIZE_BYTES, MAX_BODY_BYTES, MAX_SHORT_FIELD_BYTES,
    MAX_TAGS_PER_RECORD,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const MAX_DEDUP_NOTES: usize = 2_000;
pub const MAX_TOKENS_PER_NOTE: usize = 4_096;
pub const MAX_TOKEN_CHARS: usize = 64;
pub const SHINGLE_WORDS: usize = 3;
/// A shingle present in more notes than this is boilerplate; it is
/// skipped for candidate generation and counted, so a corpus of
/// near-identical templates cannot blow up the pair map.
pub const MAX_SHINGLE_POSTINGS: usize = 64;
pub const MAX_PAIRS: usize = 500;
/// Total candidate-pair increments one scan may perform.
/// The per-shingle posting cap alone does not bound
/// pair work: groups of 64 notes sharing ~4k shingles
/// each contribute ~2k pair increments per shingle.
/// Past the budget, remaining shingles (in deterministic
/// shingle order) are skipped and the report says so
/// (`pair_work_truncated`); pairs/clusters are then a
/// lower bound, never silently exact.
pub const MAX_PAIR_WORK: usize = 8_000_000;
pub const MAX_CLUSTERS: usize = 200;
pub const MAX_UNIQUE_LINES: usize = 200;
pub const MAX_UNIQUE_LINE_CHARS: usize = 512;
pub const DEFAULT_THRESHOLD_MILLI: u32 = 700;

/// Normalised tokens: lowercase alphanumeric runs (Unicode-aware),
/// each capped at [`MAX_TOKEN_CHARS`] chars, at most
/// [`MAX_TOKENS_PER_NOTE`] tokens. Second value: input had more
/// tokens than the cap (truncated).
pub fn normalize_tokens(text: &str) -> (Vec<String>, bool) {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    // Tracked char count: recounting `cur` per input char
    // made tokenising O(cap x body).
    let mut cur_chars = 0usize;
    let mut truncated = false;
    let flush = |cur: &mut String, cur_chars: &mut usize, tokens: &mut Vec<String>| -> bool {
        if cur.is_empty() {
            return false;
        }
        if tokens.len() >= MAX_TOKENS_PER_NOTE {
            cur.clear();
            *cur_chars = 0;
            return true;
        }
        tokens.push(std::mem::take(cur));
        *cur_chars = 0;
        false
    };
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            if cur_chars < MAX_TOKEN_CHARS {
                for lower in ch.to_lowercase() {
                    cur.push(lower);
                    cur_chars += 1;
                }
            }
        } else if flush(&mut cur, &mut cur_chars, &mut tokens) {
            truncated = true;
            break;
        }
    }
    if !truncated && flush(&mut cur, &mut cur_chars, &mut tokens) {
        truncated = true;
    }
    (tokens, truncated)
}

fn fnv1a<'a>(parts: impl IntoIterator<Item = &'a str>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn shingles(tokens: &[String]) -> HashSet<u64> {
    if tokens.is_empty() {
        return HashSet::new();
    }
    if tokens.len() < SHINGLE_WORDS {
        return HashSet::from([fnv1a(tokens.iter().map(String::as_str))]);
    }
    tokens
        .windows(SHINGLE_WORDS)
        .map(|w| fnv1a([w[0].as_str(), w[1].as_str(), w[2].as_str()]))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearPair {
    pub a: Id,
    pub b: Id,
    /// |A∩B| / |A∪B| over shingle sets, per mille.
    pub jaccard_milli: u32,
    /// |A∩B| / min(|A|,|B|), per mille: 1000 when the smaller
    /// note's shingles are wholly contained in the larger.
    pub containment_milli: u32,
    pub shared_shingles: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DedupReport {
    pub scanned: usize,
    pub skipped_trashed: usize,
    pub skipped_empty: usize,
    /// Notes whose token stream hit the cap; similarity for these
    /// covers the bounded prefix only.
    pub truncated_notes: usize,
    /// Boilerplate shingles skipped during candidate generation.
    pub skipped_common_shingles: usize,
    pub exact_groups: Vec<Vec<Id>>,
    pub pairs: Vec<NearPair>,
    pub pairs_truncated: bool,
    /// Candidate generation hit [`MAX_PAIR_WORK`]: near
    /// pairs/clusters may be incomplete.
    pub pair_work_truncated: bool,
    pub clusters: Vec<Vec<Id>>,
    pub clusters_truncated: bool,
}

impl DedupReport {
    pub fn summary(&self) -> String {
        format!(
            "{} live note(s) scanned: {} exact group(s), {} near pair(s), {} cluster(s) ({} trashed, {} empty skipped, {} truncated)",
            self.scanned,
            self.exact_groups.len(),
            self.pairs.len(),
            self.clusters.len(),
            self.skipped_trashed,
            self.skipped_empty,
            self.truncated_notes
        )
    }
}

/// Scan live notes for exact and near content duplicates.
/// `threshold_milli` is the minimum shingle Jaccard (1..=1000);
/// exact groups are always reported regardless of threshold.
pub fn find_duplicates(store: &Store, threshold_milli: u32) -> Result<DedupReport, String> {
    if !(1..=1000).contains(&threshold_milli) {
        return Err(format!(
            "threshold {threshold_milli} per mille out of range 1..=1000"
        ));
    }
    let mut report = DedupReport::default();
    // (id, tokens, shingle set) for scanned notes, in store order.
    let mut scanned: Vec<(Id, Vec<String>, HashSet<u64>)> = Vec::new();
    for note in &store.notes {
        if note.trashed {
            report.skipped_trashed += 1;
            continue;
        }
        if scanned.len() >= MAX_DEDUP_NOTES {
            break;
        }
        let (tokens, truncated) = normalize_tokens(&note.body);
        if tokens.is_empty() {
            report.skipped_empty += 1;
            continue;
        }
        if truncated {
            report.truncated_notes += 1;
        }
        let sh = shingles(&tokens);
        scanned.push((note.id, tokens, sh));
    }
    report.scanned = scanned.len();

    // Exact groups: bucket by (fingerprint, token count), then
    // split buckets by real token equality.
    let mut buckets: BTreeMap<(u64, usize), Vec<usize>> = BTreeMap::new();
    for (i, (_, tokens, _)) in scanned.iter().enumerate() {
        buckets
            .entry((fnv1a(tokens.iter().map(String::as_str)), tokens.len()))
            .or_default()
            .push(i);
    }
    let mut exact_links: Vec<(usize, usize)> = Vec::new();
    for idxs in buckets.values().filter(|v| v.len() > 1) {
        // Split by token equality via a secondary hash index:
        // comparing against every existing group leader was
        // quadratic when many distinct notes collided into
        // one fingerprint bucket. Group creation order (first
        // appearance) and exact-equality verification are
        // unchanged; only same-secondary-hash groups compare.
        let mut groups: Vec<Vec<usize>> = Vec::new();
        let mut by_secondary: HashMap<u64, Vec<usize>> = HashMap::new();
        for &i in idxs {
            let secondary = {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                scanned[i].1.hash(&mut hasher);
                hasher.finish()
            };
            let found = by_secondary.get(&secondary).and_then(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .find(|&g| scanned[groups[g][0]].1 == scanned[i].1)
            });
            match found {
                Some(g) => groups[g].push(i),
                None => {
                    by_secondary
                        .entry(secondary)
                        .or_default()
                        .push(groups.len());
                    groups.push(vec![i]);
                }
            }
        }
        for g in groups.into_iter().filter(|g| g.len() > 1) {
            for w in g.windows(2) {
                exact_links.push((w[0], w[1]));
            }
            let mut ids: Vec<Id> = g.iter().map(|&i| scanned[i].0).collect();
            ids.sort_unstable();
            report.exact_groups.push(ids);
        }
    }
    report.exact_groups.sort();

    // Near pairs via inverted shingle index.
    let mut postings: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, (_, _, sh)) in scanned.iter().enumerate() {
        for &s in sh {
            postings.entry(s).or_default().push(i);
        }
    }
    // Pair-work budget (see MAX_PAIR_WORK). Estimated
    // first; only the over-budget path pays to sort
    // shingle ids for a deterministic cut.
    let estimated_work: usize = postings
        .values()
        .filter(|idxs| idxs.len() <= MAX_SHINGLE_POSTINGS)
        .map(|idxs| idxs.len() * (idxs.len() - 1) / 2)
        .sum();
    let mut ordered_postings: Vec<&Vec<usize>> = Vec::new();
    if estimated_work > MAX_PAIR_WORK {
        let mut shingle_ids: Vec<u64> = postings.keys().copied().collect();
        shingle_ids.sort_unstable();
        ordered_postings = shingle_ids.iter().map(|id| &postings[id]).collect();
    }
    let posting_lists: Vec<&Vec<usize>> = if ordered_postings.is_empty() {
        postings.values().collect()
    } else {
        ordered_postings
    };
    let mut shared: HashMap<(usize, usize), usize> = HashMap::new();
    let mut pair_work = 0usize;
    for idxs in posting_lists {
        if idxs.len() > MAX_SHINGLE_POSTINGS {
            report.skipped_common_shingles += 1;
            continue;
        }
        let work = idxs.len() * (idxs.len() - 1) / 2;
        if pair_work + work > MAX_PAIR_WORK {
            report.pair_work_truncated = true;
            report.pairs_truncated = true;
            continue;
        }
        pair_work += work;
        for x in 0..idxs.len() {
            for y in (x + 1)..idxs.len() {
                *shared.entry((idxs[x], idxs[y])).or_insert(0) += 1;
            }
        }
    }
    let mut pairs: Vec<NearPair> = Vec::new();
    let mut near_links: Vec<(usize, usize)> = Vec::new();
    for ((i, j), inter) in shared {
        let (a, b) = (scanned[i].2.len(), scanned[j].2.len());
        let union = a + b - inter;
        if union == 0 {
            continue;
        }
        let jaccard = (inter * 1000 / union) as u32;
        if jaccard < threshold_milli {
            continue;
        }
        let containment = (inter * 1000 / a.min(b).max(1)) as u32;
        let (lo, hi) = if scanned[i].0 <= scanned[j].0 {
            (scanned[i].0, scanned[j].0)
        } else {
            (scanned[j].0, scanned[i].0)
        };
        pairs.push(NearPair {
            a: lo,
            b: hi,
            jaccard_milli: jaccard,
            containment_milli: containment,
            shared_shingles: inter,
        });
        near_links.push((i, j));
    }
    pairs.sort_by(|x, y| {
        y.jaccard_milli
            .cmp(&x.jaccard_milli)
            .then((x.a, x.b).cmp(&(y.a, y.b)))
            .then(y.shared_shingles.cmp(&x.shared_shingles))
            .then(y.containment_milli.cmp(&x.containment_milli))
    });
    if pairs.len() > MAX_PAIRS {
        pairs.truncate(MAX_PAIRS);
        report.pairs_truncated = true;
    }
    report.pairs = pairs;

    // Clusters: union-find over exact + near links.
    let mut parent: Vec<usize> = (0..scanned.len()).collect();
    fn find(parent: &mut [usize], x: usize) -> usize {
        foundation::checksum::union_find(parent, x)
    }
    for (i, j) in exact_links.iter().chain(near_links.iter()) {
        let (ri, rj) = (find(&mut parent, *i), find(&mut parent, *j));
        if ri != rj {
            parent[ri.max(rj)] = ri.min(rj);
        }
    }
    let mut by_root: BTreeMap<usize, Vec<Id>> = BTreeMap::new();
    for i in 0..scanned.len() {
        let r = find(&mut parent, i);
        by_root.entry(r).or_default().push(scanned[i].0);
    }
    let mut clusters: Vec<Vec<Id>> = by_root
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|mut g| {
            g.sort_unstable();
            g
        })
        .collect();
    clusters.sort();
    if clusters.len() > MAX_CLUSTERS {
        clusters.truncate(MAX_CLUSTERS);
        report.clusters_truncated = true;
    }
    report.clusters = clusters;
    Ok(report)
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergePlan {
    pub survivor: Id,
    pub merged: Vec<Id>,
    pub survivor_reasons: Vec<&'static str>,
    pub tags_union: Vec<String>,
    pub pinned: bool,
    /// True only when every note in the cluster is archived.
    pub archived: bool,
    pub notebook_id: Option<Id>,
    /// Cluster spans more than one notebook; survivor's (or the
    /// first filed) notebook wins and the conflict is named.
    pub notebook_conflict: bool,
    /// Earliest not-done reminder in the cluster, if any.
    pub reminder: Option<Reminder>,
    pub attachments_to_add: Vec<Attachment>,
    /// Non-empty lines present in merged notes but not the
    /// survivor, bounded; appended to the survivor on apply.
    pub unique_lines: Vec<String>,
    pub unique_lines_truncated: bool,
}

fn attachment_key(a: &Attachment) -> String {
    match &a.sha256_hex {
        Some(h) if !h.is_empty() => format!("sha:{h}"),
        _ => format!("name:{}:{}", a.file_name.to_lowercase(), a.size_bytes),
    }
}

/// Plan merging one cluster (ids from [`DedupReport::clusters`]).
/// Survivor: pinned first, then most body tokens, then most
/// recently updated, then lowest id — deterministic.
pub fn plan_merge(store: &Store, cluster: &[Id]) -> Result<MergePlan, String> {
    let mut ids: Vec<Id> = cluster.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() < 2 {
        return Err("merge cluster needs at least two distinct notes".into());
    }
    if ids.len() > MAX_DEDUP_NOTES {
        return Err(format!(
            "merge cluster has {} notes (max {MAX_DEDUP_NOTES})",
            ids.len()
        ));
    }
    // First-match id index for large clusters:
    // `store.note()` per id was cluster x store.
    let by_id: Option<HashMap<Id, &crate::model::Note>> = (ids.len() > 32).then(|| {
        let mut map: HashMap<Id, &crate::model::Note> = HashMap::with_capacity(store.notes.len());
        for note in &store.notes {
            map.entry(note.id).or_insert(note);
        }
        map
    });
    let mut notes = Vec::with_capacity(ids.len());
    for id in &ids {
        let note = match &by_id {
            Some(map) => map.get(id).copied(),
            None => store.note(*id),
        }
        .ok_or_else(|| format!("note {id} not found"))?;
        if note.trashed {
            return Err(format!("note {id} is trashed; refusing to merge"));
        }
        notes.push(note);
    }
    let token_counts: Vec<usize> = notes
        .iter()
        .map(|n| normalize_tokens(&n.body).0.len())
        .collect();
    let mut best = 0usize;
    for i in 1..notes.len() {
        let (n, b) = (notes[i], notes[best]);
        let better = (
            n.pinned,
            token_counts[i],
            n.updated_at,
            std::cmp::Reverse(n.id),
        ) > (
            b.pinned,
            token_counts[best],
            b.updated_at,
            std::cmp::Reverse(b.id),
        );
        if better {
            best = i;
        }
    }
    let survivor = notes[best];
    let mut reasons: Vec<&'static str> = Vec::new();
    if survivor.pinned && notes.iter().filter(|n| n.pinned).count() == 1 {
        reasons.push("only pinned note");
    }
    if token_counts[best] == *token_counts.iter().max().unwrap_or(&0)
        && token_counts
            .iter()
            .filter(|&&c| c == token_counts[best])
            .count()
            == 1
    {
        reasons.push("longest body");
    }
    if survivor.updated_at == notes.iter().map(|n| n.updated_at).max().unwrap_or(0)
        && notes
            .iter()
            .filter(|n| n.updated_at == survivor.updated_at)
            .count()
            == 1
    {
        reasons.push("most recently updated");
    }
    if reasons.is_empty() {
        reasons.push("deterministic tie-break (lowest id)");
    }

    let mut tags: BTreeSet<String> = BTreeSet::new();
    for n in &notes {
        for tag in &n.tags {
            if tag.len() > MAX_SHORT_FIELD_BYTES {
                return Err("cluster tag exceeds the per-note tag length cap".into());
            }
            tags.insert(tag.clone());
            if tags.len() > MAX_TAGS_PER_RECORD {
                return Err("merged tag union exceeds the per-note tag cap".into());
            }
        }
    }
    let notebooks: BTreeSet<Id> = notes.iter().filter_map(|n| n.notebook_id).collect();
    let notebook_id = survivor
        .notebook_id
        .or_else(|| notes.iter().find_map(|n| n.notebook_id));
    let reminder = notes
        .iter()
        .filter_map(|n| n.reminder.clone())
        .filter(|r| !r.done)
        .min_by_key(|r| r.at);
    let have: HashSet<String> = survivor.attachments.iter().map(attachment_key).collect();
    let mut seen = have;
    let mut attachments_to_add: Vec<Attachment> = Vec::new();
    for n in &notes {
        if n.id == survivor.id {
            continue;
        }
        for a in &n.attachments {
            if seen.insert(attachment_key(a)) {
                attachments_to_add.push(a.clone());
                if survivor.attachments.len() + attachments_to_add.len() > MAX_ATTACHMENTS_PER_NOTE
                {
                    return Err("merged attachments exceed the per-note attachment cap".into());
                }
            }
        }
    }
    let survivor_lines: HashSet<&str> = survivor
        .body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut unique_lines: Vec<String> = Vec::new();
    let mut unique_seen: HashSet<String> = HashSet::new();
    let mut unique_lines_truncated = false;
    'outer: for n in &notes {
        if n.id == survivor.id {
            continue;
        }
        for line in n.body.lines() {
            let line = line.trim();
            if line.is_empty() || survivor_lines.contains(line) {
                continue;
            }
            if unique_lines.len() >= MAX_UNIQUE_LINES {
                unique_lines_truncated = true;
                break 'outer;
            }
            let capped: String = line.chars().take(MAX_UNIQUE_LINE_CHARS).collect();
            if unique_seen.insert(capped.clone()) {
                unique_lines.push(capped);
            }
        }
    }
    Ok(MergePlan {
        survivor: survivor.id,
        merged: ids.into_iter().filter(|&id| id != survivor.id).collect(),
        survivor_reasons: reasons,
        tags_union: tags.into_iter().collect(),
        pinned: notes.iter().any(|n| n.pinned),
        archived: notes.iter().all(|n| n.archived),
        notebook_id,
        notebook_conflict: notebooks.len() > 1,
        reminder,
        attachments_to_add,
        unique_lines,
        unique_lines_truncated,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeReport {
    pub survivor: Id,
    pub trashed: Vec<Id>,
    pub tags_added: usize,
    pub attachments_added: usize,
    pub lines_appended: usize,
}

/// Apply a merge plan. Requires explicit confirmation; refuses
/// stale plans (survivor/merged missing or already trashed).
/// Merged notes are trashed (recoverable), never deleted.
pub fn apply_merge(
    store: &mut Store,
    plan: &MergePlan,
    confirmed: bool,
    now: i64,
) -> Result<MergeReport, String> {
    if !confirmed {
        return Err("merge requires confirmation".into());
    }
    if plan.merged.contains(&plan.survivor) {
        return Err("merge plan lists the survivor as merged; plan is stale".into());
    }
    if let Some(reminder) = &plan.reminder {
        if !crate::model::valid_reminder_at(reminder.at)
            || reminder
                .repeat
                .is_some_and(|rep| !rep.is_valid(reminder.at))
        {
            return Err("merge plan reminder is out of range".into());
        }
    }
    if plan.merged.len() >= MAX_DEDUP_NOTES {
        return Err(format!(
            "merge plan has {} merged notes (max {})",
            plan.merged.len(),
            MAX_DEDUP_NOTES - 1
        ));
    }
    // First-match id index for large plans, as in
    // plan_merge; positions for the trash pass below.
    let positions: Option<HashMap<Id, usize>> = (plan.merged.len() > 32).then(|| {
        let mut map: HashMap<Id, usize> = HashMap::with_capacity(store.notes.len());
        for (position, note) in store.notes.iter().enumerate() {
            map.entry(note.id).or_insert(position);
        }
        map
    });
    for id in std::iter::once(&plan.survivor).chain(plan.merged.iter()) {
        let found = match &positions {
            Some(map) => map.get(id).map(|&position| &store.notes[position]),
            None => store.note(*id),
        };
        match found {
            None => return Err(format!("note {id} not found; plan is stale")),
            Some(n) if n.trashed => {
                return Err(format!("note {id} already trashed; plan is stale"))
            }
            Some(_) => {}
        }
    }
    // Preflight before mutating: a stale plan must not plant a
    // state persist refuses (dangling notebook, tag/attachment/
    // body over cap), or the merge succeeds in memory and every
    // later save fails. Attachments the survivor already gained
    // since planning (same dedupe key) are not added twice.
    let survivor = store
        .note(plan.survivor)
        .ok_or("survivor vanished during merge")?;
    if plan
        .notebook_id
        .is_some_and(|nb| store.notebook(nb).is_none())
    {
        return Err("plan notebook no longer exists; plan is stale".into());
    }
    if plan.tags_union.len() > MAX_TAGS_PER_RECORD
        || plan
            .tags_union
            .iter()
            .any(|tag| tag.len() > MAX_SHORT_FIELD_BYTES)
    {
        return Err("merged tag union exceeds the per-note tag cap".into());
    }
    if plan.unique_lines.len() > MAX_UNIQUE_LINES
        || plan.unique_lines.iter().any(|line| {
            line.len() > MAX_UNIQUE_LINE_CHARS * 4 || line.chars().count() > MAX_UNIQUE_LINE_CHARS
        })
    {
        return Err("merged unique lines exceed the plan caps".into());
    }
    if survivor.attachments.len() > MAX_ATTACHMENTS_PER_NOTE {
        return Err("merged attachments exceed the per-note attachment cap".into());
    }
    let have: HashSet<String> = survivor.attachments.iter().map(attachment_key).collect();
    let mut fresh_attachments: Vec<Attachment> = Vec::new();
    let mut seen_keys = have;
    for att in &plan.attachments_to_add {
        // A crafted/stale plan must not plant attachment
        // records persist refuses (traversal path, bad
        // mime/hash, oversized) onto the survivor.
        if att.size_bytes > MAX_ATTACHMENT_SIZE_BYTES
            || !valid_mime(&att.mime)
            || !valid_file_name(&att.file_name)
            || !valid_recorded_rel_path(&att.relative_path)
            || att
                .sha256_hex
                .as_deref()
                .is_some_and(|h| !valid_sha256_hex(h))
        {
            return Err("merge plan carries an invalid attachment record".into());
        }
        if seen_keys.insert(attachment_key(att)) {
            // Refuse as soon as the cap is exceeded
            // instead of cloning a crafted plan's whole
            // attachment list first.
            if survivor.attachments.len() + fresh_attachments.len() >= MAX_ATTACHMENTS_PER_NOTE {
                return Err("merged attachments exceed the per-note attachment cap".into());
            }
            fresh_attachments.push(att.clone());
        }
    }
    if !plan.unique_lines.is_empty() {
        let appended: usize = plan
            .unique_lines
            .iter()
            .fold(0usize, |total, l| total.saturating_add(l.len() + 1))
            .saturating_add("\n## Merged from duplicate notes\n\n".len() + 1);
        if survivor.body.len().saturating_add(appended) > MAX_BODY_BYTES {
            return Err("merged body exceeds the per-note body cap".into());
        }
    }
    // Copied attachments get fresh local ids: the merged notes
    // stay in the store (trashed, recoverable) carrying the
    // original ids, so cloning them verbatim onto the survivor
    // duplicates a global id and persist refuses every save.
    for att in &mut fresh_attachments {
        att.id = store.alloc_id();
    }
    let (tags_added, attachments_added, lines_appended) = {
        let s = store
            .note_mut(plan.survivor)
            .ok_or("survivor vanished during merge")?;
        let before_tags = s.tags.len();
        s.tags = plan.tags_union.clone();
        s.pinned = plan.pinned;
        s.archived = plan.archived;
        s.notebook_id = plan.notebook_id;
        if plan.reminder.is_some() {
            s.reminder = plan.reminder.clone();
        }
        let attachments_added = fresh_attachments.len();
        s.attachments.extend(fresh_attachments);
        let lines_appended = plan.unique_lines.len();
        if lines_appended > 0 {
            if !s.body.ends_with('\n') {
                s.body.push('\n');
            }
            s.body.push_str("\n## Merged from duplicate notes\n\n");
            for line in &plan.unique_lines {
                s.body.push_str(line);
                s.body.push('\n');
            }
        }
        s.updated_at = now;
        (
            s.tags.len().saturating_sub(before_tags),
            attachments_added,
            lines_appended,
        )
    };
    let mut trashed = Vec::with_capacity(plan.merged.len());
    for id in &plan.merged {
        let note = match &positions {
            Some(map) => map
                .get(id)
                .and_then(|&position| store.notes.get_mut(position)),
            None => store.note_mut(*id),
        };
        if let Some(n) = note {
            n.trashed = true;
            n.pinned = false;
            n.updated_at = now;
            trashed.push(*id);
        }
    }
    Ok(MergeReport {
        survivor: plan.survivor,
        trashed,
        tags_added,
        attachments_added,
        lines_appended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Note;

    fn note(id: Id, title: &str, body: &str) -> Note {
        Note {
            id,
            title: title.into(),
            body: body.into(),
            notebook_id: None,
            tags: Vec::new(),
            pinned: false,
            archived: false,
            trashed: false,
            created_at: 100,
            updated_at: 100,
            attachments: Vec::new(),
            reminder: None,
        }
    }

    fn store(notes: Vec<Note>) -> Store {
        let next = notes.iter().map(|n| n.id).max().unwrap_or(0) + 1;
        Store {
            notebooks: Vec::new(),
            notes,
            revisions: Vec::new(),
            next_id: next,
        }
    }

    const BODY: &str =
        "the quick brown fox jumps over the lazy dog near the river bank every morning";

    #[test]
    fn exact_groups_ignore_case_and_punctuation() {
        let s = store(vec![
            note(1, "A", BODY),
            note(
                2,
                "B",
                "The Quick, brown FOX! jumps over the lazy dog near the river bank every morning.",
            ),
            note(
                3,
                "C",
                "completely different content about cooking rice and beans",
            ),
        ]);
        let r = find_duplicates(&s, DEFAULT_THRESHOLD_MILLI).unwrap();
        assert_eq!(r.exact_groups, vec![vec![1, 2]]);
        assert_eq!(r.clusters, vec![vec![1, 2]]);
        assert_eq!(r.scanned, 3);
    }

    #[test]
    fn chief1011_pair_work_budget_and_merge_caps() {
        // 31 groups of 64 notes sharing ~500 shingles:
        // pair increments would be ~31M, past the budget.
        // The scan reports truncation instead of paying
        // it, deterministically.
        let mut notes = Vec::new();
        let mut id = 1u64;
        for group in 0..31 {
            let body: String = (0..500)
                .map(|i| format!("g{group}w{i}"))
                .collect::<Vec<_>>()
                .join(" ");
            for _ in 0..64 {
                notes.push(note(id, "t", &body));
                id += 1;
            }
        }
        let report = find_duplicates(&store(notes), DEFAULT_THRESHOLD_MILLI).unwrap();
        assert!(report.pair_work_truncated, "{report:?}");
        assert!(report.pairs_truncated);
        assert_eq!(report.scanned, 31 * 64);

        // Cluster/plan size caps refuse before scanning.
        let s = store(vec![note(1, "A", BODY), note(2, "B", BODY)]);
        let big_cluster: Vec<Id> = (1..=(MAX_DEDUP_NOTES as u64 + 1)).collect();
        assert!(plan_merge(&s, &big_cluster).is_err());
        let mut plan = plan_merge(&s, &[1, 2]).unwrap();
        plan.merged = (2..=(MAX_DEDUP_NOTES as u64 + 1)).collect();
        let mut s2 = s.clone();
        assert!(apply_merge(&mut s2, &plan, true, 500).is_err());
        let mut plan = plan_merge(&s, &[1, 2]).unwrap();
        plan.tags_union = vec!["t".repeat(MAX_SHORT_FIELD_BYTES + 1)];
        assert!(apply_merge(&mut s2, &plan, true, 500).is_err());
        // A normal plan still applies.
        let plan = plan_merge(&s, &[1, 2]).unwrap();
        let report = apply_merge(&mut s2, &plan, true, 500).unwrap();
        assert_eq!(report.trashed.len(), 1);
    }

    #[test]
    fn near_pair_and_containment() {
        let longer =
            format!("{BODY} and then walks home slowly through the quiet village streets at dusk");
        let s = store(vec![note(1, "A", BODY), note(2, "B", &longer)]);
        let r = find_duplicates(&s, 300).unwrap();
        assert_eq!(r.pairs.len(), 1);
        assert_eq!(r.pairs[0].containment_milli, 1000);
        assert!(r.pairs[0].jaccard_milli >= 300);
        // A strict threshold drops the pair but exact logic is apart.
        let strict = find_duplicates(&s, 1000).unwrap();
        assert!(strict.pairs.is_empty() && strict.clusters.is_empty());
    }

    #[test]
    fn threshold_validation_and_empty_trashed_skips() {
        let mut trashed = note(2, "T", BODY);
        trashed.trashed = true;
        let s = store(vec![note(1, "A", BODY), trashed, note(3, "E", "  !!!  ")]);
        assert!(find_duplicates(&s, 0).is_err());
        assert!(find_duplicates(&s, 1001).is_err());
        let r = find_duplicates(&s, 700).unwrap();
        assert_eq!((r.scanned, r.skipped_trashed, r.skipped_empty), (1, 1, 1));
        assert!(r.clusters.is_empty());
    }

    #[test]
    fn short_notes_and_unicode_tokens() {
        let s = store(vec![
            note(1, "A", "café Über"),
            note(2, "B", "CAFÉ über"),
            note(3, "C", "café under"),
        ]);
        let r = find_duplicates(&s, 700).unwrap();
        assert_eq!(r.exact_groups, vec![vec![1, 2]]);
        let (tokens, truncated) = normalize_tokens(&"word ".repeat(MAX_TOKENS_PER_NOTE + 5));
        assert_eq!(tokens.len(), MAX_TOKENS_PER_NOTE);
        assert!(truncated);
        let (long, _) = normalize_tokens(&"x".repeat(500));
        assert_eq!(long[0].chars().count(), MAX_TOKEN_CHARS);
    }

    #[test]
    fn boilerplate_shingles_do_not_explode_pairs() {
        // 80 notes sharing one boilerplate sentence plus unique tails:
        // shared shingles exceed the posting cap and are skipped.
        let notes: Vec<Note> = (1..=80)
            .map(|i| {
                note(
                    i,
                    "T",
                    &format!("{BODY} unique{i} tail{i} words{i} here{i} now{i}"),
                )
            })
            .collect();
        let r = find_duplicates(&store(notes), 700).unwrap();
        assert!(r.skipped_common_shingles > 0);
        assert!(r.pairs.len() <= MAX_PAIRS);
    }

    #[test]
    fn plan_and_apply_merge_unions_and_trashes() {
        let mut a = note(1, "A", BODY);
        a.tags = vec!["work".into()];
        a.notebook_id = Some(10);
        let mut b = note(2, "B", &format!("{BODY}\nextra line only here"));
        b.tags = vec!["home".into(), "work".into()];
        b.notebook_id = Some(20);
        b.pinned = true;
        b.reminder = Some(Reminder::once(500));
        b.attachments.push(Attachment {
            id: 9,
            file_name: "scan.pdf".into(),
            mime: "application/pdf".into(),
            size_bytes: 42,
            sha256_hex: Some("ab".repeat(32)),
            relative_path: "scan.pdf".into(),
        });
        let mut s = store(vec![a, b]);
        // Notebook records must exist: apply refuses a plan
        // whose notebook is gone rather than planting a
        // dangling reference persist would reject.
        s.notebooks = vec![
            crate::model::Notebook {
                id: 10,
                name: "Ten".into(),
                color_rgb: 0,
            },
            crate::model::Notebook {
                id: 20,
                name: "Twenty".into(),
                color_rgb: 0,
            },
        ];
        s.next_id = 21;
        let plan = plan_merge(&s, &[2, 1]).unwrap();
        assert_eq!(plan.survivor, 2, "pinned + longest wins");
        assert_eq!(plan.merged, vec![1]);
        assert_eq!(plan.tags_union, vec!["home".to_string(), "work".into()]);
        assert!(plan.notebook_conflict);
        assert_eq!(plan.notebook_id, Some(20));
        assert_eq!(plan.attachments_to_add.len(), 0, "survivor already has it");
        assert!(apply_merge(&mut s, &plan, false, 999).is_err());
        let report = apply_merge(&mut s, &plan, true, 999).unwrap();
        assert_eq!(report.trashed, vec![1]);
        let survivor = s.note(2).unwrap();
        assert!(survivor.pinned && survivor.updated_at == 999);
        assert_eq!(survivor.tags, vec!["home".to_string(), "work".into()]);
        assert!(
            s.note(1).unwrap().trashed,
            "merged note trashed, not deleted"
        );
        assert_eq!(s.notes.len(), 2);
        // Stale plan refuses a second apply.
        assert!(apply_merge(&mut s, &plan, true, 1000).is_err());
    }

    #[test]
    fn apply_appends_unique_lines_and_attachments() {
        let mut a = note(1, "A", &format!("{BODY}\nshared line\nonly in a"));
        a.pinned = true;
        let mut b = note(2, "B", &format!("{BODY}\nshared line\nonly in b"));
        b.attachments.push(Attachment {
            id: 7,
            file_name: "photo.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
            sha256_hex: None,
            relative_path: "photo.png".into(),
        });
        let mut s = store(vec![a, b]);
        let plan = plan_merge(&s, &[1, 2]).unwrap();
        assert_eq!(plan.survivor, 1);
        assert_eq!(plan.unique_lines, vec!["only in b".to_string()]);
        let report = apply_merge(&mut s, &plan, true, 42).unwrap();
        assert_eq!((report.attachments_added, report.lines_appended), (1, 1));
        let body = &s.note(1).unwrap().body;
        assert!(body.contains("## Merged from duplicate notes"));
        assert!(body.contains("only in b") && body.contains("only in a"));
    }

    #[test]
    fn plan_refuses_bad_clusters() {
        let mut t = note(2, "T", BODY);
        t.trashed = true;
        let s = store(vec![note(1, "A", BODY), t]);
        assert!(plan_merge(&s, &[1]).is_err());
        assert!(plan_merge(&s, &[1, 1]).is_err());
        assert!(plan_merge(&s, &[1, 99]).is_err());
        assert!(plan_merge(&s, &[1, 2]).is_err(), "trashed member refused");
    }

    #[test]
    fn deterministic_output_order() {
        let s = store(vec![
            note(5, "E", BODY),
            note(3, "C", BODY),
            note(9, "I", "alpha beta gamma delta epsilon zeta eta theta"),
            note(7, "G", "alpha beta gamma delta epsilon zeta eta theta"),
        ]);
        let r1 = find_duplicates(&s, 700).unwrap();
        let r2 = find_duplicates(&s, 700).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(r1.exact_groups, vec![vec![3, 5], vec![7, 9]]);
        assert!(r1.summary().contains("2 exact group(s)"));
    }

    #[test]
    fn apply_reallocates_attachment_ids_and_refuses_stale_plans() {
        let mut a = note(1, "A", &format!("{BODY}\nonly in a"));
        a.pinned = true;
        let mut b = note(2, "B", &format!("{BODY}\nonly in b"));
        b.attachments.push(Attachment {
            id: 7,
            file_name: "photo.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
            sha256_hex: None,
            relative_path: "photo.png".into(),
        });
        let mut s = store(vec![a, b]);
        s.next_id = 8;
        let plan = plan_merge(&s, &[1, 2]).unwrap();
        let report = apply_merge(&mut s, &plan, true, 42).unwrap();
        assert_eq!(report.attachments_added, 1);
        // Survivor copy carries a fresh id; the trashed original
        // keeps id 7, so no global id is duplicated.
        let survivor_att = s.note(1).unwrap().attachments[0].id;
        assert_ne!(survivor_att, 7);
        assert_eq!(s.note(2).unwrap().attachments[0].id, 7);

        // Stale plan: survivor gained the same attachment after
        // planning -> not added a second time.
        let mut a2 = note(1, "A", &format!("{BODY}\nonly in a"));
        a2.pinned = true;
        let mut b2 = note(2, "B", &format!("{BODY}\nonly in b"));
        b2.attachments.push(Attachment {
            id: 7,
            file_name: "photo.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
            sha256_hex: None,
            relative_path: "photo.png".into(),
        });
        let mut s2 = store(vec![a2, b2]);
        s2.next_id = 8;
        let plan2 = plan_merge(&s2, &[1, 2]).unwrap();
        s2.note_mut(1).unwrap().attachments.push(Attachment {
            id: 9,
            file_name: "photo.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
            sha256_hex: None,
            relative_path: "photo.png".into(),
        });
        s2.next_id = 10;
        let report2 = apply_merge(&mut s2, &plan2, true, 42).unwrap();
        assert_eq!(report2.attachments_added, 0);
        assert_eq!(s2.note(1).unwrap().attachments.len(), 1);

        // Stale notebook / over-cap tag union refuse unmutated.
        let mut s3 = store(vec![
            note(1, "A", &format!("{BODY}\nonly in a")),
            note(2, "B", &format!("{BODY}\nonly in b")),
        ]);
        let mut plan3 = plan_merge(&s3, &[1, 2]).unwrap();
        plan3.notebook_id = Some(424_242);
        assert!(apply_merge(&mut s3, &plan3, true, 42).is_err());
        assert!(!s3.note(2).unwrap().trashed);
        plan3.notebook_id = None;
        plan3.tags_union = (0..=crate::persist::MAX_TAGS_PER_RECORD)
            .map(|i| format!("t{i}"))
            .collect();
        assert!(apply_merge(&mut s3, &plan3, true, 42).is_err());
        assert!(!s3.note(2).unwrap().trashed);
        assert!(s3.note(1).unwrap().tags.is_empty());
    }
}
