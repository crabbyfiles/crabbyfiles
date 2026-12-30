//! Document compare + three-way merge planner (Leap-13).
//!
//! Writer has undo/redo inside a session and [`crate::history`]
//! plans persisted versions, but nothing could answer "what
//! changed between these two drafts?" or "we both edited the
//! same base — what merges cleanly and what conflicts?" This
//! module is that pure planner over Writer [`Document`] values:
//! it reads blocks, never mutates either document, and writes
//! no files. Applying a merge stays a host/user action.
//!
//! * [`compare_documents`] — block-level alignment (LCS over
//!   block signatures: kind + style + plain text) producing
//!   unchanged / added / removed / modified rows. Removed+added
//!   blocks inside one hunk are paired as *modified* when their
//!   word similarity clears a threshold, and each modified pair
//!   carries a bounded word-level diff so a UI can highlight
//!   what actually changed instead of repainting paragraphs.
//!   Formatting-only changes (same text, different style/align/
//!   list) are reported as their own row kind, never hidden
//!   inside "unchanged" and never inflated into text edits.
//! * [`plan_merge`] — three-way merge plan over base/ours/
//!   theirs: per base block, unchanged / ours-only / theirs-only
//!   / both-same / conflict, plus insertions anchored between
//!   base blocks from either side (identical insertions from
//!   both sides collapse to one). A resolution policy
//!   (manual / prefer-ours / prefer-theirs) decides conflict
//!   rows in the *plan*; under manual, conflicts stay listed
//!   with both texts and the merged output marks the spot
//!   instead of silently picking a side.
//! * Similarity is reported in permille of unchanged blocks so
//!   "these are basically the same draft" is a number, not a
//!   vibe. Tables compare by their cell text grid signature.
//!
//! Hostile-input posture: block counts and total characters are
//! capped before the O(n·m) LCS table is allocated, word diffs
//! are capped per pair (oversized pairs report counts only),
//! and every cap refusal is an error, never a truncated diff
//! presented as complete.

use crate::writer::{Block, Document};

/// Most blocks per document one compare/merge will align.
/// 2,000² LCS cells is the bounded worst case.
pub const MAX_COMPARE_BLOCKS: usize = 2_000;
/// Most characters (summed plain text) per document.
pub const MAX_COMPARE_CHARS: usize = 2_000_000;
/// Most words per side of one word-level diff.
pub const MAX_WORD_DIFF_WORDS: usize = 2_000;
/// Word-similarity permille at/above which a removed+added
/// pair inside a hunk is reported as one modified block.
pub const MODIFY_SIMILARITY_PERMILLE: u32 = 400;
/// Most inverted-index posting visits one hunk pairing may
/// spend. Past it, remaining added blocks stay plain Added
/// (counted in `pairings_skipped`) instead of the pairing
/// scan growing with removed x added x words inside the
/// block/char caps.
pub const MAX_PAIR_WORD_OPS: usize = 8_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Unchanged,
    Added,
    Removed,
    /// Text changed (paired removed+added above threshold).
    Modified,
    /// Same text, different paragraph formatting.
    FormattingOnly,
}

impl ChangeKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::FormattingOnly => "formatting-only",
        }
    }
}

/// One word-level span of a modified pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WordSpan {
    Same(String),
    Removed(String),
    Added(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareRow {
    pub kind: ChangeKind,
    /// Block index in the left (old/base) document.
    pub left_index: Option<usize>,
    /// Block index in the right (new) document.
    pub right_index: Option<usize>,
    pub left_text: Option<String>,
    pub right_text: Option<String>,
    /// Word diff for `Modified` rows within the word cap;
    /// empty when the pair was too large to diff by words
    /// (counts in the report still cover it).
    pub word_diff: Vec<WordSpan>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareReport {
    pub rows: Vec<CompareRow>,
    pub unchanged: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub formatting_only: usize,
    pub left_blocks: usize,
    pub right_blocks: usize,
    /// Unchanged+formatting blocks as permille of the larger
    /// document (1000 = identical block sequence).
    pub similarity_permille: u32,
    /// Modified pairs whose word diff was skipped for size.
    pub word_diffs_skipped: usize,
    /// Added blocks left unpaired because the hunk pairing
    /// work budget ran out (reported as plain Added).
    pub pairings_skipped: usize,
}

impl CompareReport {
    pub fn is_identical(&self) -> bool {
        self.added == 0 && self.removed == 0 && self.modified == 0 && self.formatting_only == 0
    }
    pub fn summary(&self) -> String {
        format!(
            "compare: {} unchanged, {} modified, {} added, {} removed, {} formatting-only ({} permille similar)",
            self.unchanged,
            self.modified,
            self.added,
            self.removed,
            self.formatting_only,
            self.similarity_permille
        )
    }
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for row in &self.rows {
            if row.kind == ChangeKind::Unchanged {
                continue;
            }
            lines.push(format!(
                "{} left={:?} right={:?} {:?} -> {:?}",
                row.kind.name(),
                row.left_index,
                row.right_index,
                row.left_text.as_deref().unwrap_or(""),
                row.right_text.as_deref().unwrap_or("")
            ));
        }
        lines
    }
}

/// Comparable signature of one block: kind, formatting, text.
#[derive(Clone, PartialEq, Eq)]
struct BlockSig {
    text: String,
    format: String,
}

fn block_sig(block: &Block) -> BlockSig {
    match block {
        Block::Para(p) => BlockSig {
            text: p.text(),
            format: format!(
                "para:{}:{:?}:{:?}:{}",
                p.style.name(),
                p.align,
                p.list,
                p.level
            ),
        },
        Block::Table(t) => {
            // Actual cells per row, not the first row's
            // width: a ragged hand-built table's extra cells
            // are part of its identity, never silently
            // dropped from the signature.
            let mut text = String::new();
            for row in &t.cells {
                for (c, cell) in row.iter().enumerate() {
                    if c > 0 {
                        text.push('\t');
                    }
                    text.push_str(cell);
                }
                text.push('\n');
            }
            BlockSig {
                text,
                format: format!("table:{}x{}", t.rows(), t.cols()),
            }
        }
    }
}

fn sigs(doc: &Document, label: &str) -> Result<Vec<BlockSig>, String> {
    if doc.blocks.len() > MAX_COMPARE_BLOCKS {
        return Err(format!(
            "{label} document has {} blocks, over the {MAX_COMPARE_BLOCKS} compare cap",
            doc.blocks.len()
        ));
    }
    // Char budget judged on the source text (separators
    // included, so a table of millions of empty cells is
    // bounded too) before any signature string is
    // materialised; counting stops just past the cap
    // instead of walking a hostile megabyte run whole.
    let mut chars = 0usize;
    let charge = |text: &str, chars: &mut usize| -> bool {
        let room = MAX_COMPARE_CHARS + 1 - (*chars).min(MAX_COMPARE_CHARS + 1);
        *chars += text.chars().take(room).count();
        *chars > MAX_COMPARE_CHARS
    };
    for block in &doc.blocks {
        let over = match block {
            Block::Para(p) => p.runs.iter().any(|r| charge(&r.text, &mut chars)),
            // Charge max(cells, 1) per row: an empty row
            // still materialises its newline in the
            // signature, so millions of empty rows must
            // not bypass the cap.
            Block::Table(t) => t.cells.iter().any(|row| {
                row.is_empty() && {
                    chars += 1;
                    chars > MAX_COMPARE_CHARS
                } || row.iter().any(|cell| {
                    chars += 1; // separator / cell slot
                    chars > MAX_COMPARE_CHARS || charge(cell, &mut chars)
                })
            }),
        };
        if over {
            return Err(format!(
                "{label} document text over the {MAX_COMPARE_CHARS} compare cap"
            ));
        }
    }
    Ok(doc.blocks.iter().map(block_sig).collect())
}

fn word_counts<'a>(text: &'a str) -> (std::collections::HashMap<&'a str, usize>, usize) {
    let mut map: std::collections::HashMap<&'a str, usize> = std::collections::HashMap::new();
    let mut len = 0usize;
    for w in text.split_whitespace() {
        *map.entry(w).or_default() += 1;
        len += 1;
    }
    (map, len)
}

fn intern<'a>(text: &'a str, ids: &mut std::collections::HashMap<&'a str, u32>) -> u32 {
    let next = ids.len() as u32;
    *ids.entry(text).or_insert(next)
}

/// LCS alignment as (left, right) index pairs, monotone.
/// Equality is on text only; formatting differences on aligned
/// pairs surface as `FormattingOnly` rows.
fn align(left: &[BlockSig], right: &[BlockSig]) -> Vec<(usize, usize)> {
    let (n, m) = (left.len(), right.len());
    // Intern texts once: comparing block strings inside the
    // O(n*m) table re-walks shared prefixes per cell.
    let mut ids: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let left_ids: Vec<u32> = left.iter().map(|s| intern(&s.text, &mut ids)).collect();
    let right_ids: Vec<u32> = right.iter().map(|s| intern(&s.text, &mut ids)).collect();
    // dp[i][j] = LCS length of left[i..], right[j..].
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if left_ids[i] == right_ids[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if left_ids[i] == right_ids[j] {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

fn words(text: &str) -> Vec<&str> {
    text.split_whitespace().collect()
}

/// Word-set similarity permille (multiset intersection / max).
fn word_similarity_permille(a: &str, b: &str) -> u32 {
    let (wa, wb) = (words(a), words(b));
    if wa.is_empty() && wb.is_empty() {
        return 1000;
    }
    if wa.is_empty() || wb.is_empty() {
        return 0;
    }
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for w in &wa {
        *counts.entry(w).or_default() += 1;
    }
    let mut common = 0usize;
    for w in &wb {
        if let Some(c) = counts.get_mut(w) {
            if *c > 0 {
                *c -= 1;
                common += 1;
            }
        }
    }
    ((common as u128 * 1000) / wa.len().max(wb.len()) as u128) as u32
}

/// Bounded word LCS diff; `None` past the word cap.
fn word_diff(a: &str, b: &str) -> Option<Vec<WordSpan>> {
    // Collect one past the cap only: a block at the char cap
    // can hold a million words, and materialising them all
    // to refuse the diff defeats the cap.
    let wa: Vec<&str> = a.split_whitespace().take(MAX_WORD_DIFF_WORDS + 1).collect();
    let wb: Vec<&str> = b.split_whitespace().take(MAX_WORD_DIFF_WORDS + 1).collect();
    if wa.len() > MAX_WORD_DIFF_WORDS || wb.len() > MAX_WORD_DIFF_WORDS {
        return None;
    }
    let mut ids: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let wa_ids: Vec<u32> = wa.iter().map(|w| intern(w, &mut ids)).collect();
    let wb_ids: Vec<u32> = wb.iter().map(|w| intern(w, &mut ids)).collect();
    let (n, m) = (wa.len(), wb.len());
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if wa_ids[i] == wb_ids[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut spans: Vec<WordSpan> = Vec::new();
    let push = |span: WordSpan, spans: &mut Vec<WordSpan>| {
        // Coalesce adjacent spans of the same kind.
        let text = match &span {
            WordSpan::Same(t) | WordSpan::Removed(t) | WordSpan::Added(t) => t.clone(),
        };
        match (spans.last_mut(), &span) {
            (Some(WordSpan::Same(prev)), WordSpan::Same(_))
            | (Some(WordSpan::Removed(prev)), WordSpan::Removed(_))
            | (Some(WordSpan::Added(prev)), WordSpan::Added(_)) => {
                prev.push(' ');
                prev.push_str(&text);
            }
            _ => spans.push(span),
        }
    };
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if wa_ids[i] == wb_ids[j] {
            push(WordSpan::Same(wa[i].into()), &mut spans);
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            push(WordSpan::Removed(wa[i].into()), &mut spans);
            i += 1;
        } else {
            push(WordSpan::Added(wb[j].into()), &mut spans);
            j += 1;
        }
    }
    while i < n {
        push(WordSpan::Removed(wa[i].into()), &mut spans);
        i += 1;
    }
    while j < m {
        push(WordSpan::Added(wb[j].into()), &mut spans);
        j += 1;
    }
    Some(spans)
}

/// Pair removed/added blocks inside one hunk as edits of each
/// other. Equal counts pair positionally (a rewrite keeps its
/// identity even at low similarity). Unequal counts pair by
/// best word similarity above the modify threshold, so a
/// deletion next to an edit is not misread as editing the
/// deleted block and deleting the edited one; leftovers are
/// plain deletions/insertions.
///
/// Similarity candidates come from an inverted word index
/// (word counts precomputed once per block), never a
/// removed x added scan re-splitting both texts per pair.
/// Posting visits are budgeted; past the budget the
/// remaining added blocks stay unpaired and are counted in
/// the returned skipped total.
fn pair_hunk(
    left: &[BlockSig],
    right: &[BlockSig],
    removed: &[usize],
    added: &[usize],
) -> (Vec<(usize, usize)>, usize) {
    if removed.len() == added.len() {
        return (
            removed.iter().copied().zip(added.iter().copied()).collect(),
            0,
        );
    }
    use std::collections::HashMap;
    let removed_counts: Vec<(HashMap<&str, usize>, usize)> = removed
        .iter()
        .map(|&l| word_counts(&left[l].text))
        .collect();
    // word -> (removed slot, count in that block)
    let mut index: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
    let mut empty_removed: Vec<usize> = Vec::new();
    for (k, (map, len)) in removed_counts.iter().enumerate() {
        if *len == 0 {
            empty_removed.push(k);
        }
        for (w, c) in map {
            index.entry(w).or_default().push((k, *c));
        }
    }
    let mut used: Vec<bool> = vec![false; removed.len()];
    let mut empty_cursor = 0usize;
    let mut pairs = Vec::new();
    let mut work = 0usize;
    let mut skipped = 0usize;
    for (pos, &r) in added.iter().enumerate() {
        let (added_counts, added_len) = word_counts(&right[r].text);
        if added_len == 0 {
            // Empty/empty similarity is 1000 by definition.
            // Empty blocks only ever pair with empty ones,
            // in order: a cursor, not a rescan per block.
            if let Some(&k) = empty_removed.get(empty_cursor) {
                empty_cursor += 1;
                used[k] = true;
                pairs.push((removed[k], r));
            }
            continue;
        }
        // Multiset intersection size per candidate removed
        // block, accumulated only over shared words.
        let mut common: HashMap<usize, usize> = HashMap::new();
        let mut over_budget = false;
        for (w, added_c) in &added_counts {
            if let Some(postings) = index.get(w) {
                work = work.saturating_add(postings.len());
                if work > MAX_PAIR_WORD_OPS {
                    over_budget = true;
                    break;
                }
                for &(k, removed_c) in postings {
                    if !used[k] {
                        *common.entry(k).or_default() += (*added_c).min(removed_c);
                    }
                }
            }
        }
        if over_budget {
            skipped = added.len() - pos;
            break;
        }
        let mut best: Option<(usize, u32)> = None;
        for (k, common_n) in common {
            let sim =
                ((common_n as u128 * 1000) / added_len.max(removed_counts[k].1) as u128) as u32;
            if sim >= MODIFY_SIMILARITY_PERMILLE
                && best.is_none_or(|(bk, bs)| sim > bs || (sim == bs && k < bk))
            {
                best = Some((k, sim));
            }
        }
        if let Some((k, _)) = best {
            used[k] = true;
            pairs.push((removed[k], r));
        }
    }
    pairs.sort_unstable();
    (pairs, skipped)
}

/// Compare two Writer documents block by block. Pure; mutates
/// neither document.
pub fn compare_documents(left: &Document, right: &Document) -> Result<CompareReport, String> {
    let ls = sigs(left, "left")?;
    let rs = sigs(right, "right")?;
    let pairs = align(&ls, &rs);
    let mut rows = Vec::new();
    let mut word_diffs_skipped = 0usize;
    let mut pairings_skipped = 0usize;
    let (mut li, mut ri) = (0usize, 0usize);
    // Walk hunks between aligned pairs (plus a sentinel).
    let mut anchors: Vec<(usize, usize)> = pairs.clone();
    anchors.push((ls.len(), rs.len()));
    for (ai, aj) in anchors {
        let removed: Vec<usize> = (li..ai).collect();
        let added: Vec<usize> = (ri..aj).collect();
        let (pairs_hunk, skipped) = pair_hunk(&ls, &rs, &removed, &added);
        pairings_skipped += skipped;
        let paired_left: std::collections::HashSet<usize> =
            pairs_hunk.iter().map(|(l, _)| *l).collect();
        let paired_right: std::collections::HashSet<usize> =
            pairs_hunk.iter().map(|(_, r)| *r).collect();
        for &(l, r) in &pairs_hunk {
            if word_similarity_permille(&ls[l].text, &rs[r].text) < MODIFY_SIMILARITY_PERMILLE {
                // Positionally paired but unrelated text: an
                // honest Removed + Added, not a fake Modified.
                rows.push(CompareRow {
                    kind: ChangeKind::Removed,
                    left_index: Some(l),
                    right_index: None,
                    left_text: Some(ls[l].text.clone()),
                    right_text: None,
                    word_diff: Vec::new(),
                });
                rows.push(CompareRow {
                    kind: ChangeKind::Added,
                    left_index: None,
                    right_index: Some(r),
                    left_text: None,
                    right_text: Some(rs[r].text.clone()),
                    word_diff: Vec::new(),
                });
            } else if ls[l].text != rs[r].text {
                let diff = word_diff(&ls[l].text, &rs[r].text);
                if diff.is_none() {
                    word_diffs_skipped += 1;
                }
                rows.push(CompareRow {
                    kind: ChangeKind::Modified,
                    left_index: Some(l),
                    right_index: Some(r),
                    left_text: Some(ls[l].text.clone()),
                    right_text: Some(rs[r].text.clone()),
                    word_diff: diff.unwrap_or_default(),
                });
            }
        }
        for &l in removed.iter().filter(|l| !paired_left.contains(l)) {
            rows.push(CompareRow {
                kind: ChangeKind::Removed,
                left_index: Some(l),
                right_index: None,
                left_text: Some(ls[l].text.clone()),
                right_text: None,
                word_diff: Vec::new(),
            });
        }
        for &r in added.iter().filter(|r| !paired_right.contains(r)) {
            rows.push(CompareRow {
                kind: ChangeKind::Added,
                left_index: None,
                right_index: Some(r),
                left_text: None,
                right_text: Some(rs[r].text.clone()),
                word_diff: Vec::new(),
            });
        }
        if ai < ls.len() {
            let kind = if ls[ai].format == rs[aj].format {
                ChangeKind::Unchanged
            } else {
                ChangeKind::FormattingOnly
            };
            rows.push(CompareRow {
                kind,
                left_index: Some(ai),
                right_index: Some(aj),
                left_text: Some(ls[ai].text.clone()),
                right_text: Some(rs[aj].text.clone()),
                word_diff: Vec::new(),
            });
            li = ai + 1;
            ri = aj + 1;
        }
    }
    let count = |k: ChangeKind| rows.iter().filter(|r| r.kind == k).count();
    let (unchanged, formatting_only) = (
        count(ChangeKind::Unchanged),
        count(ChangeKind::FormattingOnly),
    );
    let larger = ls.len().max(rs.len()).max(1);
    Ok(CompareReport {
        unchanged,
        added: count(ChangeKind::Added),
        removed: count(ChangeKind::Removed),
        modified: count(ChangeKind::Modified),
        formatting_only,
        left_blocks: ls.len(),
        right_blocks: rs.len(),
        similarity_permille: (((unchanged + formatting_only) as u128 * 1000) / larger as u128)
            as u32,
        word_diffs_skipped,
        pairings_skipped,
        rows,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergePolicy {
    /// Conflicts stay open; merged output marks them.
    Manual,
    PreferOurs,
    PreferTheirs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeRowKind {
    Unchanged,
    OursOnly,
    TheirsOnly,
    BothSame,
    Conflict,
    /// Insertion by one side (or both, collapsed).
    InsertedOurs,
    InsertedTheirs,
    InsertedBoth,
    /// Deleted by one side, untouched by the other.
    DeletedOurs,
    DeletedTheirs,
    DeletedBoth,
    /// Deleted by one side, edited by the other: conflict.
    DeleteVsEdit,
}

impl MergeRowKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::OursOnly => "ours-only",
            Self::TheirsOnly => "theirs-only",
            Self::BothSame => "both-same",
            Self::Conflict => "conflict",
            Self::InsertedOurs => "inserted-ours",
            Self::InsertedTheirs => "inserted-theirs",
            Self::InsertedBoth => "inserted-both",
            Self::DeletedOurs => "deleted-ours",
            Self::DeletedTheirs => "deleted-theirs",
            Self::DeletedBoth => "deleted-both",
            Self::DeleteVsEdit => "delete-vs-edit",
        }
    }
    pub fn is_conflict(self) -> bool {
        matches!(self, Self::Conflict | Self::DeleteVsEdit)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeRow {
    pub kind: MergeRowKind,
    /// Base block index, or insertion anchor (base index the
    /// insertion sits before; `base_blocks` = at end).
    pub base_index: usize,
    pub base_text: Option<String>,
    pub ours_text: Option<String>,
    pub theirs_text: Option<String>,
    /// What the plan puts in the merged output for this row
    /// (`None` = row contributes nothing / unresolved manual
    /// conflict, which is marked in `merged_texts`).
    pub resolved_text: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergePlan {
    pub rows: Vec<MergeRow>,
    /// Merged block texts in order. Manual conflicts appear as
    /// a marked placeholder line naming both sides' presence,
    /// never as a silent pick.
    pub merged_texts: Vec<String>,
    pub conflicts: usize,
    pub auto_merged: usize,
    pub base_blocks: usize,
}

impl MergePlan {
    pub fn is_clean(&self) -> bool {
        self.conflicts == 0
    }
    pub fn summary(&self) -> String {
        format!(
            "merge plan: {} row(s), {} auto-merged, {} conflict(s), {} merged block(s)",
            self.rows.len(),
            self.auto_merged,
            self.conflicts,
            self.merged_texts.len()
        )
    }
}

/// Per-base-block state of one side, plus insertions per anchor.
struct SideView {
    /// For each base index: None = deleted, Some(text) = kept
    /// or edited text.
    state: Vec<Option<String>>,
    /// Insertions before base index i (i == len = at end).
    insertions: Vec<Vec<String>>,
}

fn side_view(base: &[BlockSig], side: &[BlockSig]) -> SideView {
    let pairs = align(base, side);
    let mut state: Vec<Option<String>> = vec![None; base.len()];
    let mut insertions: Vec<Vec<String>> = vec![Vec::new(); base.len() + 1];
    let (mut bi, mut si) = (0usize, 0usize);
    let mut anchors = pairs;
    anchors.push((base.len(), side.len()));
    for (ai, aj) in anchors {
        let removed: Vec<usize> = (bi..ai).collect();
        let added: Vec<usize> = (si..aj).collect();
        // Paired blocks = edit of that base block; unpaired
        // added blocks are insertions anchored at ai; unpaired
        // removed blocks stay deleted (state None).
        let (pairs_hunk, _skipped) = pair_hunk(base, side, &removed, &added);
        let paired_right: std::collections::HashSet<usize> =
            pairs_hunk.iter().map(|(_, r)| *r).collect();
        for &(l, r) in &pairs_hunk {
            state[l] = Some(side[r].text.clone());
        }
        for &r in added.iter().filter(|r| !paired_right.contains(r)) {
            insertions[ai].push(side[r].text.clone());
        }
        if ai < base.len() {
            state[ai] = Some(side[aj].text.clone());
            bi = ai + 1;
            si = aj + 1;
        }
    }
    SideView { state, insertions }
}

/// Three-way merge plan. Pure; mutates none of the documents.
pub fn plan_merge(
    base: &Document,
    ours: &Document,
    theirs: &Document,
    policy: MergePolicy,
) -> Result<MergePlan, String> {
    let bs = sigs(base, "base")?;
    let os = sigs(ours, "ours")?;
    let ts = sigs(theirs, "theirs")?;
    let ov = side_view(&bs, &os);
    let tv = side_view(&bs, &ts);
    let mut rows = Vec::new();
    let mut merged_texts: Vec<String> = Vec::new();

    let resolve = |kind: MergeRowKind,
                   ours_text: &Option<String>,
                   theirs_text: &Option<String>|
     -> Option<String> {
        match kind {
            MergeRowKind::Unchanged
            | MergeRowKind::OursOnly
            | MergeRowKind::BothSame
            | MergeRowKind::InsertedOurs
            | MergeRowKind::InsertedBoth => ours_text.clone(),
            MergeRowKind::TheirsOnly | MergeRowKind::InsertedTheirs => theirs_text.clone(),
            MergeRowKind::DeletedOurs | MergeRowKind::DeletedTheirs | MergeRowKind::DeletedBoth => {
                None
            }
            MergeRowKind::Conflict | MergeRowKind::DeleteVsEdit => match policy {
                MergePolicy::Manual => None,
                MergePolicy::PreferOurs => ours_text.clone(),
                MergePolicy::PreferTheirs => theirs_text.clone(),
            },
        }
    };

    for anchor in 0..=bs.len() {
        // Insertions anchored before base[anchor].
        let (oi, ti) = (&ov.insertions[anchor], &tv.insertions[anchor]);
        if oi == ti {
            for text in oi {
                rows.push(MergeRow {
                    kind: MergeRowKind::InsertedBoth,
                    base_index: anchor,
                    base_text: None,
                    ours_text: Some(text.clone()),
                    theirs_text: Some(text.clone()),
                    resolved_text: Some(text.clone()),
                });
                merged_texts.push(text.clone());
            }
        } else {
            for text in oi {
                rows.push(MergeRow {
                    kind: MergeRowKind::InsertedOurs,
                    base_index: anchor,
                    base_text: None,
                    ours_text: Some(text.clone()),
                    theirs_text: None,
                    resolved_text: Some(text.clone()),
                });
                merged_texts.push(text.clone());
            }
            for text in ti {
                rows.push(MergeRow {
                    kind: MergeRowKind::InsertedTheirs,
                    base_index: anchor,
                    base_text: None,
                    ours_text: None,
                    theirs_text: Some(text.clone()),
                    resolved_text: Some(text.clone()),
                });
                merged_texts.push(text.clone());
            }
        }
        if anchor == bs.len() {
            break;
        }
        let base_text = bs[anchor].text.clone();
        let (o, t) = (&ov.state[anchor], &tv.state[anchor]);
        let kind = match (o, t) {
            (None, None) => MergeRowKind::DeletedBoth,
            (None, Some(tt)) if *tt == base_text => MergeRowKind::DeletedOurs,
            (Some(oo), None) if *oo == base_text => MergeRowKind::DeletedTheirs,
            (None, Some(_)) | (Some(_), None) => MergeRowKind::DeleteVsEdit,
            (Some(oo), Some(tt)) if oo == &base_text && tt == &base_text => MergeRowKind::Unchanged,
            (Some(oo), Some(tt)) if oo == tt => MergeRowKind::BothSame,
            (Some(oo), Some(tt)) if tt == &base_text => {
                let _ = oo;
                MergeRowKind::OursOnly
            }
            (Some(oo), Some(_)) if oo == &base_text => MergeRowKind::TheirsOnly,
            (Some(_), Some(_)) => MergeRowKind::Conflict,
        };
        let resolved = resolve(kind, o, t);
        match &resolved {
            Some(text) => merged_texts.push(text.clone()),
            None if kind.is_conflict() && policy == MergePolicy::Manual => {
                merged_texts.push(format!(
                    "[unresolved {} at base block {}: ours={:?} theirs={:?}]",
                    kind.name(),
                    anchor,
                    o.as_deref().unwrap_or("<deleted>"),
                    t.as_deref().unwrap_or("<deleted>")
                ));
            }
            None => {}
        }
        rows.push(MergeRow {
            kind,
            base_index: anchor,
            base_text: Some(base_text),
            ours_text: o.clone(),
            theirs_text: t.clone(),
            resolved_text: resolved,
        });
    }
    let conflicts = rows.iter().filter(|r| r.kind.is_conflict()).count();
    let auto_merged = rows
        .iter()
        .filter(|r| !r.kind.is_conflict() && r.kind != MergeRowKind::Unchanged)
        .count();
    Ok(MergePlan {
        rows,
        merged_texts,
        conflicts,
        auto_merged,
        base_blocks: bs.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{ParaStyle, Paragraph};

    fn doc(texts: &[&str]) -> Document {
        let mut d = Document::new("t");
        d.blocks = texts
            .iter()
            .map(|t| Block::Para(Paragraph::new(*t)))
            .collect();
        d
    }

    #[test]
    fn identical_documents() {
        let a = doc(&["alpha", "beta"]);
        let report = compare_documents(&a, &a.clone()).unwrap();
        assert!(report.is_identical());
        assert_eq!(report.similarity_permille, 1000);
    }

    #[test]
    fn modified_added_removed_and_word_diff() {
        let a = doc(&["the quick brown fox", "keep me", "delete me please now"]);
        let b = doc(&["the quick red fox jumps", "keep me", "brand new block here"]);
        let report = compare_documents(&a, &b).unwrap();
        assert_eq!(report.unchanged, 1);
        assert_eq!(report.modified, 1, "{}", report.summary());
        let modified = report
            .rows
            .iter()
            .find(|r| r.kind == ChangeKind::Modified)
            .unwrap();
        assert!(modified
            .word_diff
            .iter()
            .any(|s| matches!(s, WordSpan::Removed(t) if t == "brown")));
        assert!(modified
            .word_diff
            .iter()
            .any(|s| matches!(s, WordSpan::Added(t) if t.contains("red"))));
    }

    #[test]
    fn formatting_only_is_its_own_kind() {
        let mut a = doc(&["heading text"]);
        let mut b = doc(&["heading text"]);
        a.blocks[0] = Block::Para(Paragraph::styled("heading text", ParaStyle::Heading1));
        b.blocks[0] = Block::Para(Paragraph::new("heading text"));
        let report = compare_documents(&a, &b).unwrap();
        assert_eq!(report.formatting_only, 1);
        assert_eq!(report.modified, 0);
        assert!(!report.is_identical());
    }

    #[test]
    fn merge_clean_disjoint_edits_and_insertions() {
        let base = doc(&["one", "two", "three"]);
        let ours = doc(&["one ours", "two", "three", "ours tail"]);
        let theirs = doc(&["one", "two", "three theirs"]);
        let plan = plan_merge(&base, &ours, &theirs, MergePolicy::Manual).unwrap();
        assert!(plan.is_clean(), "{:?}", plan.rows);
        assert_eq!(
            plan.merged_texts,
            vec!["one ours", "two", "three theirs", "ours tail"]
        );
    }

    #[test]
    fn merge_conflict_manual_marks_and_prefer_resolves() {
        let base = doc(&["shared line here"]);
        let ours = doc(&["shared line ours"]);
        let theirs = doc(&["shared line theirs"]);
        let manual = plan_merge(&base, &ours, &theirs, MergePolicy::Manual).unwrap();
        assert_eq!(manual.conflicts, 1);
        assert!(manual.merged_texts[0].contains("unresolved conflict"));
        let prefer = plan_merge(&base, &ours, &theirs, MergePolicy::PreferTheirs).unwrap();
        assert_eq!(prefer.merged_texts, vec!["shared line theirs"]);
        // Conflict still counted under a prefer policy: the plan
        // resolved it, it did not vanish.
        assert_eq!(prefer.conflicts, 1);
    }

    #[test]
    fn merge_delete_vs_edit_and_both_same() {
        let base = doc(&["keep", "contested block text", "same edit target"]);
        let ours = doc(&["keep", "same edit done"]);
        let theirs = doc(&["keep", "contested block edited", "same edit done"]);
        let plan = plan_merge(&base, &ours, &theirs, MergePolicy::Manual).unwrap();
        assert!(plan
            .rows
            .iter()
            .any(|r| r.kind == MergeRowKind::DeleteVsEdit));
        assert!(plan.rows.iter().any(|r| r.kind == MergeRowKind::BothSame));
        assert_eq!(plan.conflicts, 1);
    }

    #[test]
    fn merge_identical_insertions_collapse() {
        let base = doc(&["a", "b"]);
        let ours = doc(&["a", "inserted", "b"]);
        let theirs = doc(&["a", "inserted", "b"]);
        let plan = plan_merge(&base, &ours, &theirs, MergePolicy::Manual).unwrap();
        assert_eq!(plan.merged_texts, vec!["a", "inserted", "b"]);
        assert!(plan
            .rows
            .iter()
            .any(|r| r.kind == MergeRowKind::InsertedBoth));
    }

    #[test]
    fn caps_refuse_instead_of_truncating() {
        let mut big = Document::new("t");
        big.blocks = (0..=MAX_COMPARE_BLOCKS)
            .map(|i| Block::Para(Paragraph::new(format!("block {i}"))))
            .collect();
        assert!(compare_documents(&big, &doc(&["x"])).is_err());
    }

    #[test]
    fn chief2211_disjoint_hunk_pairing_is_bounded_and_ragged_table_identity() {
        // 2,000 vs 1,999 disjoint blocks: no pair clears the
        // similarity threshold; pairing must not rescan
        // removed x added with per-pair splitting.
        let left_texts: Vec<String> = (0..2000)
            .map(|i| {
                (0..50)
                    .map(|j| format!("l{i}w{j}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        let right_texts: Vec<String> = (0..1999)
            .map(|i| {
                (0..50)
                    .map(|j| format!("r{i}w{j}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        let mut left = Document::new("l");
        left.blocks = left_texts
            .iter()
            .map(|s| Block::Para(Paragraph::new(s.clone())))
            .collect();
        let mut right = Document::new("r");
        right.blocks = right_texts
            .iter()
            .map(|s| Block::Para(Paragraph::new(s.clone())))
            .collect();
        let report = compare_documents(&left, &right).unwrap();
        assert_eq!(report.modified, 0);
        assert_eq!(report.pairings_skipped, 0);
        // Ragged table extra cells are identity, not dropped.
        let mut a = Document::new("a");
        let mut ta = crate::writer::Table::new(1, 1);
        ta.cells = vec![vec!["x".into(), "extra".into()]];
        a.blocks = vec![Block::Table(ta)];
        let mut b = Document::new("b");
        let mut tb = crate::writer::Table::new(1, 1);
        tb.cells = vec![vec!["x".into()]];
        b.blocks = vec![Block::Table(tb)];
        assert!(!compare_documents(&a, &b).unwrap().is_identical());
    }

    #[test]
    fn remy_2532_empty_table_rows_charge_against_char_cap() {
        // One block, no cells at all: each empty row still
        // costs its signature newline, so MAX+1 empty rows
        // refuse instead of materialising an unbounded
        // signature past the char cap.
        let mut a = Document::new("a");
        let mut ta = crate::writer::Table::new(1, 1);
        ta.cells = vec![Vec::new(); MAX_COMPARE_CHARS + 1];
        a.blocks = vec![Block::Table(ta)];
        let err = compare_documents(&a, &doc(&["x"])).unwrap_err();
        assert!(err.contains("compare cap"), "{err}");
        // Exactly at the cap is accepted (identical docs).
        let mut b = Document::new("b");
        let mut tb = crate::writer::Table::new(1, 1);
        tb.cells = vec![Vec::new(); MAX_COMPARE_CHARS];
        b.blocks = vec![Block::Table(tb)];
        let mut c = Document::new("c");
        let mut tc = crate::writer::Table::new(1, 1);
        tc.cells = vec![Vec::new(); MAX_COMPARE_CHARS];
        c.blocks = vec![Block::Table(tc)];
        assert!(compare_documents(&b, &c).unwrap().is_identical());
    }
}
