//! Mail Leap-4: a real inverted search index plus a query
//! language, replacing the linear scan in
//! [`crate::MailStore::search`] for large mailboxes.
//!
//! The Leap-1..3 search lowercased every subject/body on every
//! query and substring-matched whitespace tokens. That is fine
//! for a demo mailbox and quadratic-feeling for a real one, and
//! it cannot express `from:alice has:attachment before:2026-01-01
//! -label:bulk "quarterly report" OR invoice`.
//!
//! This module is local and deterministic like the rest of the
//! crate: an in-memory inverted index (term -> postings with
//! field, term frequency and token positions), incremental
//! add/remove/update, a bounded query parser (field operators,
//! quoted phrases, negation, `OR` groups, date/size/flag
//! filters), ranked results (field-weighted term frequency,
//! phrase-adjacency bonus, recency tiebreak), prefix
//! suggestions for the search box, and a rules dry-run preview
//! so a filter can be checked before it moves real mail.
//! Nothing here talks to a server; the index is rebuilt from
//! the local store and never persisted as a source of truth.

use crate::{days_from_civil, Message, MessageId, Rule};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;

/// Bounds (Leap-2 discipline): a hostile message or query
/// cannot grow the index or a result set without limit.
pub const MAX_INDEXED_MESSAGES: usize = 200_000;
pub const MAX_TERMS_PER_MESSAGE: usize = 4_096;
pub const MAX_POSITIONS_PER_POSTING: usize = 64;
pub const MAX_QUERY_CLAUSES: usize = 64;
pub const MAX_QUERY_BYTES: usize = 2_048;
pub const MAX_HITS: usize = 1_000;
const MAX_BODY_INDEX_CHARS: usize = 65_536;

/// Which part of a message a term came from. Weights make a
/// subject hit outrank a body hit, as every mail client does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndexField {
    Subject,
    From,
    To,
    Label,
    Attachment,
    Body,
}

impl IndexField {
    pub fn weight(self) -> f64 {
        match self {
            IndexField::Subject => 8.0,
            IndexField::From => 6.0,
            IndexField::To => 4.0,
            IndexField::Label => 5.0,
            IndexField::Attachment => 4.0,
            IndexField::Body => 1.0,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            IndexField::Subject => "subject",
            IndexField::From => "from",
            IndexField::To => "to",
            IndexField::Label => "label",
            IndexField::Attachment => "attachment",
            IndexField::Body => "body",
        }
    }
    fn from_operator(op: &str) -> Option<IndexField> {
        match op {
            "subject" => Some(IndexField::Subject),
            "from" => Some(IndexField::From),
            "to" | "cc" => Some(IndexField::To),
            "label" => Some(IndexField::Label),
            "filename" | "attachment" => Some(IndexField::Attachment),
            "body" => Some(IndexField::Body),
            _ => None,
        }
    }
}

/// Split text into index terms: Unicode-lowercased runs of
/// alphanumeric characters. Email addresses therefore index as
/// their local part, domain labels and TLD separately, so
/// `from:alice`, `from:example` and `from:alice@example.com`
/// (parsed as three ANDed terms) all find the message.
pub fn tokenize(text: &str) -> Vec<String> {
    // A token is truncated to its first 64 lowercased chars
    // (the rest of the run is still consumed as one token).
    // Counting the running length and simply not pushing past
    // the cap preserves that exactly -- including a lowercase
    // expansion straddling the cap -- without rescanning and
    // reallocating the token for every character past it,
    // which a hostile mega-token (a 65k-char body with no
    // separators, an unbounded subject) made per-char work.
    const MAX_TOKEN_CHARS: usize = 64;
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                if cur_chars < MAX_TOKEN_CHARS {
                    cur.push(lower);
                    cur_chars += 1;
                }
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_chars = 0;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
struct Posting {
    message_id: MessageId,
    field: IndexField,
    positions: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq)]
struct DocMeta {
    date_unix: i64,
    folder_id: String,
    unread: bool,
    flagged: bool,
    has_attachment: bool,
    size_bytes: u64,
    /// Terms this doc contributed, so removal is exact.
    terms: Vec<String>,
}

/// Inverted index over a set of messages.
///
/// Invariants the fast paths rely on, both established by
/// `add_message` being the only way postings enter and
/// `remove_message` the only way they leave:
/// - `postings` is keyed in term order (`BTreeMap`), so a
///   prefix is one contiguous key range.
/// - Within one term's list, a doc's postings (at most one
///   per field) form a single contiguous run: they are all
///   pushed during that doc's one `add_message` call, and a
///   replacement removes the old run before pushing the new
///   one at the end. Distinct-doc counting and removal both
///   use the run instead of rescanning the whole list.
#[derive(Clone, Debug, Default)]
pub struct SearchIndex {
    postings: BTreeMap<String, Vec<Posting>>,
    docs: HashMap<MessageId, DocMeta>,
}

impl SearchIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn build(messages: &[Message]) -> SearchIndex {
        let mut index = SearchIndex::new();
        for message in messages.iter().take(MAX_INDEXED_MESSAGES) {
            index.add_message(message);
        }
        index
    }

    pub fn message_count(&self) -> usize {
        self.docs.len()
    }
    pub fn term_count(&self) -> usize {
        self.postings.len()
    }
    pub fn contains(&self, id: &str) -> bool {
        self.docs.contains_key(id)
    }

    /// Rough in-memory footprint, for the storage/settings
    /// surface. Honest estimate, not an allocator measurement.
    pub fn approx_bytes(&self) -> usize {
        let posting_bytes: usize = self
            .postings
            .iter()
            .map(|(term, list)| {
                term.len()
                    + 48
                    + list
                        .iter()
                        .map(|p| p.message_id.len() + 32 + p.positions.len() * 4)
                        .sum::<usize>()
            })
            .sum();
        posting_bytes + self.docs.len() * 128
    }

    fn field_tokens(message: &Message) -> Vec<(IndexField, Vec<String>)> {
        let mut to_text = String::new();
        for addr in message.to.iter().chain(&message.cc) {
            to_text.push_str(&addr.display());
            to_text.push(' ');
            to_text.push_str(&addr.email);
            to_text.push(' ');
        }
        let body: String = message
            .display_body()
            .chars()
            .take(MAX_BODY_INDEX_CHARS)
            .collect();
        vec![
            (IndexField::Subject, tokenize(&message.subject)),
            (
                IndexField::From,
                tokenize(&format!(
                    "{} {}",
                    message.from.display(),
                    message.from.email
                )),
            ),
            (IndexField::To, tokenize(&to_text)),
            (IndexField::Label, tokenize(&message.labels.join(" "))),
            (
                IndexField::Attachment,
                tokenize(
                    &message
                        .attachments
                        .iter()
                        .map(|a| a.filename.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            ),
            (IndexField::Body, tokenize(&body)),
        ]
    }

    /// Index one message, replacing any previous version of it.
    /// Returns false when the index is at capacity and this is a
    /// new message (never silently evicts another message).
    pub fn add_message(&mut self, message: &Message) -> bool {
        if !self.docs.contains_key(&message.id) && self.docs.len() >= MAX_INDEXED_MESSAGES {
            return false;
        }
        self.remove_message(&message.id);
        let mut contributed: HashSet<String> = HashSet::new();
        let mut budget = MAX_TERMS_PER_MESSAGE;
        for (field, tokens) in Self::field_tokens(message) {
            // term -> positions within this field
            let mut per_term: BTreeMap<String, Vec<u32>> = BTreeMap::new();
            for (pos, token) in tokens.into_iter().enumerate() {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                let positions = per_term.entry(token).or_default();
                if positions.len() < MAX_POSITIONS_PER_POSTING {
                    positions.push(pos as u32);
                }
            }
            for (term, positions) in per_term {
                contributed.insert(term.clone());
                self.postings.entry(term).or_default().push(Posting {
                    message_id: message.id.clone(),
                    field,
                    positions,
                });
            }
        }
        let size_bytes = (message.body_text.len() as u64).saturating_add(
            message
                .attachments
                .iter()
                .map(|a| a.size_bytes)
                .fold(0u64, u64::saturating_add),
        );
        self.docs.insert(
            message.id.clone(),
            DocMeta {
                date_unix: message.date_unix,
                folder_id: message.folder_id.clone(),
                unread: message.is_unread(),
                flagged: message.flags.flagged,
                has_attachment: message.has_attachment(),
                size_bytes,
                terms: contributed.into_iter().collect(),
            },
        );
        true
    }

    /// Remove a message from the index. True when it was present.
    pub fn remove_message(&mut self, id: &str) -> bool {
        let Some(meta) = self.docs.remove(id) else {
            return false;
        };
        for term in &meta.terms {
            if let Some(list) = self.postings.get_mut(term) {
                // The doc's postings in this list are one
                // contiguous run (see the type invariants), so
                // locate and drain that run instead of
                // `retain`-scanning -- and string-comparing --
                // every posting of a common term (a term in
                // most of a 200k mailbox made removing or
                // replacing one message visit the whole list
                // per contributed term, tail included). The
                // scan now stops at the run and the tail moves
                // with one memmove; the resulting list is
                // exactly what `retain` produced.
                if let Some(start) = list.iter().position(|p| p.message_id == id) {
                    let mut end = start + 1;
                    while end < list.len() && list[end].message_id == id {
                        end += 1;
                    }
                    list.drain(start..end);
                }
                if list.is_empty() {
                    self.postings.remove(term);
                }
            }
        }
        true
    }

    /// Prefix suggestions for the search box, most widely used
    /// terms first. Bounded and deterministic.
    pub fn suggest(&self, prefix: &str, limit: usize) -> Vec<String> {
        let prefix = prefix.trim().to_lowercase();
        if prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        // Terms are key-ordered, so the prefix matches are
        // one contiguous range: visit only those instead of
        // scanning the whole vocabulary on every search-box
        // keystroke. The distinct-doc count per term is its
        // number of contiguous same-doc runs (see the type
        // invariants) -- the old form built a hash set of
        // doc ids for every matching term just to count it.
        let mut hits: Vec<(&String, usize)> = self
            .postings
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(term, _)| term.starts_with(&prefix))
            .filter(|(term, _)| term.as_str() != prefix)
            .map(|(term, list)| {
                let mut docs = 0usize;
                let mut prev: Option<&str> = None;
                for posting in list {
                    if prev != Some(posting.message_id.as_str()) {
                        docs += 1;
                        prev = Some(posting.message_id.as_str());
                    }
                }
                (term, docs)
            })
            .collect();
        // Select the capped top set before sorting instead of
        // fully sorting every prefix match; the comparator is
        // a total order (terms are unique), so the selected
        // set and its order are exactly the sorted prefix.
        let cap = limit.min(50);
        let by_rank =
            |a: &(&String, usize), b: &(&String, usize)| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0));
        if hits.len() > cap {
            hits.select_nth_unstable_by(cap - 1, by_rank);
            hits.truncate(cap);
        }
        hits.sort_by(by_rank);
        hits.into_iter().map(|(term, _)| term.clone()).collect()
    }

    /// The posting list for `term` (empty when absent);
    /// callers filter by field inline instead of collecting a
    /// fresh `Vec` of references per lookup.
    fn postings_for(&self, term: &str) -> &[Posting] {
        self.postings.get(term).map_or(&[], Vec::as_slice)
    }

    /// Run a parsed query. Groups are ORed, clauses inside a
    /// group are ANDed, negated clauses exclude. A query with
    /// only filters (e.g. `is:unread has:attachment`) matches
    /// every doc passing them, scored by recency alone.
    pub fn search(&self, query: &ParsedQuery, limit: usize) -> Vec<SearchHit> {
        let limit = limit.min(MAX_HITS);
        if limit == 0 || query.groups.is_empty() {
            return Vec::new();
        }
        // id -> (score, matched fields)
        let mut best: HashMap<MessageId, (f64, HashSet<IndexField>)> = HashMap::new();
        for group in &query.groups {
            // Positive clauses intersect (scores add, fields
            // union); negated clauses only exclude, at zero
            // score and no fields. The old form evaluated a
            // negated clause as a candidate map of the whole
            // complement -- every indexed doc cloned into a
            // hash map with its own empty field set -- then
            // intersected that with the positives, so
            // `quarterly -label:bulk` over a 200k mailbox
            // built a ~200k-entry map to discard nearly all
            // of it. Now positives intersect first (in their
            // original relative order; the skipped negated
            // `+ 0.0` changed no score) and negated clauses
            // contribute only a borrowed exclusion id set.
            // A group of only negated clauses still yields
            // the complement, built in one pass below.
            let mut candidates: Option<HashMap<MessageId, (f64, HashSet<IndexField>)>> = None;
            for clause in group.iter().filter(|c| !c.negated) {
                let matched = self.eval_positive(clause);
                candidates = Some(match candidates {
                    None => matched,
                    Some(prev) => {
                        // Iterate the smaller side of the
                        // intersection; score addition is
                        // commutative and field union is
                        // order-free, so the result is exact.
                        if matched.len() < prev.len() {
                            matched
                                .into_iter()
                                .filter_map(|(id, (score, mut fields))| {
                                    prev.get(&id).map(|(s2, f2)| {
                                        fields.extend(f2.iter().copied());
                                        (id, (score + s2, fields))
                                    })
                                })
                                .collect()
                        } else {
                            prev.into_iter()
                                .filter_map(|(id, (score, mut fields))| {
                                    matched.get(&id).map(|(s2, f2)| {
                                        fields.extend(f2.iter().copied());
                                        (id, (score + s2, fields))
                                    })
                                })
                                .collect()
                        }
                    }
                });
                if candidates.as_ref().is_some_and(|c| c.is_empty()) {
                    break;
                }
            }
            let negated: Vec<&Clause> = group.iter().filter(|c| c.negated).collect();
            if !negated.is_empty() && !candidates.as_ref().is_some_and(|c| c.is_empty()) {
                let mut excluded: HashSet<&str> = HashSet::new();
                for clause in negated {
                    excluded.extend(self.eval_match_ids(clause));
                }
                candidates = Some(match candidates {
                    Some(prev) => prev
                        .into_iter()
                        .filter(|(id, _)| !excluded.contains(id.as_str()))
                        .collect(),
                    // Only-negated group: the complement, at
                    // zero score, exactly as before. An empty
                    // group (constructible by hand, never by
                    // the parser) has no negated clauses and
                    // stays empty via `unwrap_or_default`.
                    None => self
                        .docs
                        .keys()
                        .filter(|id| !excluded.contains(id.as_str()))
                        .map(|id| (id.clone(), (0.0, HashSet::new())))
                        .collect(),
                });
            }
            for (id, (score, fields)) in candidates.unwrap_or_default() {
                let entry = best.entry(id).or_insert((0.0, HashSet::new()));
                if score > entry.0 {
                    entry.0 = score;
                }
                entry.1.extend(fields);
            }
        }
        let mut hits: Vec<SearchHit> = best
            .into_iter()
            .map(|(id, (score, fields))| {
                let date = self.docs.get(&id).map(|d| d.date_unix).unwrap_or(0);
                let mut matched: Vec<IndexField> = fields.into_iter().collect();
                matched.sort();
                SearchHit {
                    message_id: id,
                    score,
                    date_unix: date,
                    matched_fields: matched,
                }
            })
            .collect();
        // Select the limited top set before sorting instead
        // of fully sorting every hit (a filter-only or
        // negated query can match the whole 200k index for a
        // 1,000-hit cap). The comparator is a total order
        // (message ids are unique), so the selected set and
        // its order are exactly the sorted prefix.
        let by_rank = |a: &SearchHit, b: &SearchHit| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.date_unix.cmp(&a.date_unix))
                .then_with(|| a.message_id.cmp(&b.message_id))
        };
        if hits.len() > limit {
            hits.select_nth_unstable_by(limit - 1, by_rank);
            hits.truncate(limit);
        }
        hits.sort_by(by_rank);
        hits
    }

    pub fn search_text(&self, text: &str, limit: usize) -> Result<Vec<SearchHit>, String> {
        Ok(self.search(&parse_query(text)?, limit))
    }

    /// Ids the clause's positive form matches, borrowed --
    /// no scores, no field sets, no id clones. This is all
    /// a negated clause needs (an exclusion set); the match
    /// test per kind is exactly `eval_positive`'s: term
    /// postings in the clause's field, phrase docs holding
    /// every term, docs passing the filter.
    fn eval_match_ids<'a>(&'a self, clause: &Clause) -> HashSet<&'a str> {
        match &clause.kind {
            ClauseKind::Term { field, term } => self
                .postings_for(term)
                .iter()
                .filter(|p| field.is_none() || *field == Some(p.field))
                .map(|p| p.message_id.as_str())
                .collect(),
            ClauseKind::Phrase { field, terms } => {
                if terms.is_empty() {
                    return HashSet::new();
                }
                self.phrase_postings(*field, terms)
                    .into_iter()
                    .filter(|(_, postings)| phrase_verdict(postings, terms.len()).is_some())
                    .map(|(id, _)| id)
                    .collect()
            }
            ClauseKind::Filter(filter) => self
                .docs
                .iter()
                .filter(|(_, meta)| filter.matches(meta))
                .map(|(id, _)| id.as_str())
                .collect(),
        }
    }

    /// Gather each candidate doc's postings for the phrase
    /// terms once, borrowed (term index, field, positions).
    fn phrase_postings<'a>(
        &'a self,
        field: Option<IndexField>,
        terms: &[String],
    ) -> HashMap<&'a str, Vec<(usize, IndexField, &'a [u32])>> {
        let mut per_doc: HashMap<&str, Vec<(usize, IndexField, &[u32])>> = HashMap::new();
        for (term_idx, term) in terms.iter().enumerate() {
            for posting in self
                .postings_for(term)
                .iter()
                .filter(|p| field.is_none() || field == Some(p.field))
            {
                per_doc
                    .entry(posting.message_id.as_str())
                    .or_default()
                    .push((term_idx, posting.field, &posting.positions));
            }
        }
        per_doc
    }

    fn eval_positive(&self, clause: &Clause) -> HashMap<MessageId, (f64, HashSet<IndexField>)> {
        let mut out: HashMap<MessageId, (f64, HashSet<IndexField>)> = HashMap::new();
        match &clause.kind {
            ClauseKind::Term { field, term } => {
                // Borrowed keys while accumulating: a doc
                // holding the term in several fields cloned
                // its id once per posting for `entry`, all
                // but one clone discarded. Own each id once,
                // at the end. Accumulation order per doc is
                // unchanged, so scores are bit-identical.
                let mut borrowed: HashMap<&str, (f64, HashSet<IndexField>)> = HashMap::new();
                for posting in self
                    .postings_for(term)
                    .iter()
                    .filter(|p| field.is_none() || *field == Some(p.field))
                {
                    let tf = posting.positions.len() as f64;
                    let score = posting.field.weight() * (1.0 + tf.ln());
                    let entry = borrowed
                        .entry(posting.message_id.as_str())
                        .or_insert((0.0, HashSet::new()));
                    entry.0 += score;
                    entry.1.insert(posting.field);
                }
                out = borrowed
                    .into_iter()
                    .map(|(id, value)| (id.to_string(), value))
                    .collect();
            }
            ClauseKind::Phrase { field, terms } => {
                if terms.is_empty() {
                    return out;
                }
                // Gather each candidate doc's postings for the
                // phrase terms once, borrowed (term index,
                // field, positions). Adjacency of the terms
                // (consecutive positions, same field) earns the
                // phrase bonus; a doc with all terms scattered
                // still matches, at plain term score; a doc
                // missing a term does not match.
                //
                // The previous form re-derived both answers
                // per candidate doc by rescanning every phrase
                // term's whole posting list for every field
                // (`phrase_is_adjacent` / `doc_has_all_terms`):
                // a common phrase over D matching docs cost
                // O(D^2 x terms x fields) posting visits plus
                // a positions clone and hash sets per doc, so
                // `"quarterly report"` over a large mailbox
                // hung the search box. Everything needed is
                // already in the gathered postings; judging a
                // doc from them is bounded by its own entries
                // (at most terms x fields, positions capped at
                // MAX_POSITIONS_PER_POSTING).
                for (id, postings) in self.phrase_postings(*field, terms) {
                    let mut score = 0.0;
                    let mut fields = HashSet::new();
                    for (_, f, positions) in &postings {
                        score += f.weight() * (1.0 + (positions.len() as f64).ln());
                        fields.insert(*f);
                    }
                    match phrase_verdict(&postings, terms.len()) {
                        // Adjacent (or a one-term phrase, which
                        // the old code also doubled): bonus.
                        Some(true) => score *= 2.0,
                        // All terms present but scattered.
                        Some(false) => {}
                        // A term is missing: no match.
                        None => continue,
                    }
                    out.insert(id.to_string(), (score, fields));
                }
            }
            ClauseKind::Filter(filter) => {
                for (id, meta) in &self.docs {
                    if filter.matches(meta) {
                        out.insert(id.clone(), (0.0, HashSet::new()));
                    }
                }
            }
        }
        out
    }
}

/// Judge one doc's gathered phrase postings: `None` when a
/// phrase term is absent from the doc (in the clause's field,
/// already filtered by the caller), `Some(true)` when the
/// terms occur adjacently in order within one field (a
/// one-term phrase counts as adjacent, preserving the old
/// scoring), `Some(false)` when all terms are present but
/// scattered. Duplicate phrase terms are judged by index, so
/// `"alpha alpha"` needs two consecutive `alpha` positions
/// for the bonus but only one `alpha` posting to match at
/// all -- exactly the old `doc_has_all_terms` semantics.
/// Positions within a posting are ascending (pushed in token
/// order in `add_message`, capped), so membership is a
/// binary search.
fn phrase_verdict(postings: &[(usize, IndexField, &[u32])], term_count: usize) -> Option<bool> {
    // Small phrases (the real search-box case) judge by
    // linear scans over the doc's own few entries; a hostile
    // many-term phrase (the query cap still allows ~1,000
    // one-char terms) goes through hash indexes so judging
    // stays linear in the doc's entries instead of
    // terms x entries.
    if term_count > 8 {
        let mut by_term_field: HashMap<(usize, IndexField), Vec<&[u32]>> = HashMap::new();
        let mut present: HashSet<usize> = HashSet::new();
        for (term_idx, field, positions) in postings {
            present.insert(*term_idx);
            by_term_field
                .entry((*term_idx, *field))
                .or_default()
                .push(positions);
        }
        if present.len() < term_count {
            return None;
        }
        if term_count < 2 {
            return Some(true);
        }
        let adjacent = postings
            .iter()
            .filter(|(term_idx, _, _)| *term_idx == 0)
            .any(|(_, field, starts)| {
                starts.iter().any(|start| {
                    (1..term_count).all(|i| {
                        by_term_field.get(&(i, *field)).is_some_and(|lists| {
                            lists.iter().any(|positions| {
                                start
                                    .checked_add(i as u32)
                                    .is_some_and(|want| positions.binary_search(&want).is_ok())
                            })
                        })
                    })
                })
            });
        return Some(adjacent);
    }
    if !(0..term_count).all(|i| postings.iter().any(|(term_idx, _, _)| *term_idx == i)) {
        return None;
    }
    if term_count < 2 {
        return Some(true);
    }
    let adjacent = postings
        .iter()
        .filter(|(term_idx, _, _)| *term_idx == 0)
        .any(|(_, field, starts)| {
            starts.iter().any(|start| {
                (1..term_count).all(|i| {
                    postings.iter().any(|(term_idx, f, positions)| {
                        *term_idx == i
                            && f == field
                            && start
                                .checked_add(i as u32)
                                .is_some_and(|want| positions.binary_search(&want).is_ok())
                    })
                })
            })
        });
    Some(adjacent)
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub message_id: MessageId,
    pub score: f64,
    pub date_unix: i64,
    pub matched_fields: Vec<IndexField>,
}

// ---------------- query language ----------------

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    Unread,
    Read,
    Flagged,
    HasAttachment,
    Before(i64),
    After(i64),
    LargerThan(u64),
    SmallerThan(u64),
    InFolder(String),
}

impl Filter {
    fn matches(&self, meta: &DocMeta) -> bool {
        match self {
            Filter::Unread => meta.unread,
            Filter::Read => !meta.unread,
            Filter::Flagged => meta.flagged,
            Filter::HasAttachment => meta.has_attachment,
            Filter::Before(t) => meta.date_unix < *t,
            Filter::After(t) => meta.date_unix >= *t,
            Filter::LargerThan(n) => meta.size_bytes > *n,
            Filter::SmallerThan(n) => meta.size_bytes < *n,
            Filter::InFolder(f) => meta.folder_id.eq_ignore_ascii_case(f),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ClauseKind {
    Term {
        field: Option<IndexField>,
        term: String,
    },
    Phrase {
        field: Option<IndexField>,
        terms: Vec<String>,
    },
    Filter(Filter),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Clause {
    pub kind: ClauseKind,
    pub negated: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedQuery {
    /// OR of AND-groups.
    pub groups: Vec<Vec<Clause>>,
}

impl ParsedQuery {
    pub fn clause_count(&self) -> usize {
        self.groups.iter().map(|g| g.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.clause_count() == 0
    }
}

fn parse_date_value(value: &str) -> Option<i64> {
    // YYYY-MM-DD (UTC midnight) or a raw unix timestamp.
    if let Ok(ts) = value.parse::<i64>() {
        return Some(ts);
    }
    let mut parts = value.split(['-', '/']);
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

fn parse_size_value(value: &str) -> Option<u64> {
    let value = value.trim().to_ascii_lowercase();
    let (num, mult) = if let Some(n) = value.strip_suffix("mb") {
        (n, 1024 * 1024)
    } else if let Some(n) = value.strip_suffix("kb") {
        (n, 1024)
    } else if let Some(n) = value.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = value.strip_suffix('k') {
        (n, 1024)
    } else if let Some(n) = value.strip_suffix('b') {
        (n, 1)
    } else {
        (value.as_str(), 1)
    };
    let n: f64 = num.trim().parse().ok()?;
    if !(0.0..=1e12).contains(&n) {
        return None;
    }
    Some((n * mult as f64) as u64)
}

/// Lex the query into raw tokens, keeping quoted phrases and
/// `operator:"quoted value"` together.
fn lex_query(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut token = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                break;
            }
            chars.next();
            if ch == '"' {
                token.push(ch);
                let mut closed = false;
                for inner in chars.by_ref() {
                    token.push(inner);
                    if inner == '"' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated quoted phrase in search".into());
                }
            } else {
                token.push(ch);
            }
        }
        tokens.push(token);
        if tokens.len() > MAX_QUERY_CLAUSES * 2 {
            return Err("search has too many terms".into());
        }
    }
    Ok(tokens)
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Parse the search-box query language:
///
/// - bare terms and `"quoted phrases"` (ANDed)
/// - `from:` `to:` `cc:` `subject:` `body:` `label:`
///   `filename:` field operators (value may be quoted)
/// - `is:unread|read|flagged|starred`, `has:attachment`
/// - `before:2026-01-31`, `after:2026-01-01`
/// - `larger:1mb`, `smaller:500kb`, `in:folder-id`
/// - `-term` / `-from:x` negation, `OR` between groups
///
/// Unknown operators are an error, never silently treated as
/// text (a typo'd operator returning everything is worse than
/// a message). An empty query parses to zero groups.
pub fn parse_query(input: &str) -> Result<ParsedQuery, String> {
    if input.len() > MAX_QUERY_BYTES {
        return Err("search is too long".into());
    }
    let tokens = lex_query(input)?;
    let mut groups: Vec<Vec<Clause>> = vec![Vec::new()];
    for token in tokens {
        if token == "OR" {
            if groups.last().is_some_and(|g| g.is_empty()) {
                return Err("OR needs a search term on both sides".into());
            }
            groups.push(Vec::new());
            continue;
        }
        let (negated, token) = match token.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, token),
        };
        let clauses = parse_token(&token, negated)?;
        groups.last_mut().expect("group exists").extend(clauses);
        if groups.iter().map(|g| g.len()).sum::<usize>() > MAX_QUERY_CLAUSES {
            return Err("search has too many terms".into());
        }
    }
    if groups.len() > 1 && groups.last().is_some_and(|g| g.is_empty()) {
        return Err("OR needs a search term on both sides".into());
    }
    groups.retain(|g| !g.is_empty());
    Ok(ParsedQuery { groups })
}

fn parse_token(token: &str, negated: bool) -> Result<Vec<Clause>, String> {
    // Quoted phrase, no operator.
    if token.starts_with('"') {
        let terms = tokenize(unquote(token));
        if terms.is_empty() {
            return Err("empty quoted phrase in search".into());
        }
        return Ok(vec![Clause {
            kind: ClauseKind::Phrase { field: None, terms },
            negated,
        }]);
    }
    if let Some((op, value)) = token.split_once(':') {
        let op = op.to_ascii_lowercase();
        let value = unquote(value);
        if value.is_empty() {
            return Err(format!("search operator {op}: needs a value"));
        }
        if let Some(field) = IndexField::from_operator(&op) {
            let terms = tokenize(value);
            if terms.is_empty() {
                return Err(format!("search operator {op}: needs a value"));
            }
            // A multi-term field value (an email address, a
            // quoted name) is a phrase when quoted, ANDed terms
            // otherwise.
            if token.contains('"') && terms.len() > 1 {
                return Ok(vec![Clause {
                    kind: ClauseKind::Phrase {
                        field: Some(field),
                        terms,
                    },
                    negated,
                }]);
            }
            return Ok(terms
                .into_iter()
                .map(|term| Clause {
                    kind: ClauseKind::Term {
                        field: Some(field),
                        term,
                    },
                    negated,
                })
                .collect());
        }
        let filter = match op.as_str() {
            "is" => match value.to_ascii_lowercase().as_str() {
                "unread" => Filter::Unread,
                "read" => Filter::Read,
                "flagged" | "starred" => Filter::Flagged,
                other => return Err(format!("unknown is: value {other:?}")),
            },
            "has" => match value.to_ascii_lowercase().as_str() {
                "attachment" | "attachments" => Filter::HasAttachment,
                other => return Err(format!("unknown has: value {other:?}")),
            },
            "before" => Filter::Before(
                parse_date_value(value).ok_or_else(|| format!("bad before: date {value:?}"))?,
            ),
            "after" => Filter::After(
                parse_date_value(value).ok_or_else(|| format!("bad after: date {value:?}"))?,
            ),
            "larger" => Filter::LargerThan(
                parse_size_value(value).ok_or_else(|| format!("bad larger: size {value:?}"))?,
            ),
            "smaller" => Filter::SmallerThan(
                parse_size_value(value).ok_or_else(|| format!("bad smaller: size {value:?}"))?,
            ),
            "in" => Filter::InFolder(value.to_string()),
            _ => return Err(format!("unknown search operator {op}:")),
        };
        return Ok(vec![Clause {
            kind: ClauseKind::Filter(filter),
            negated,
        }]);
    }
    let terms = tokenize(token);
    if terms.is_empty() {
        return Err(format!("unusable search term {token:?}"));
    }
    Ok(terms
        .into_iter()
        .map(|term| Clause {
            kind: ClauseKind::Term { field: None, term },
            negated,
        })
        .collect())
}

// ---------------- rules dry-run ----------------

/// What one rule would do, without doing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulePreview {
    pub rule_id: String,
    pub rule_name: String,
    pub enabled: bool,
    pub matched_count: usize,
    /// Matching message ids, newest first, capped.
    pub matched_ids: Vec<MessageId>,
    /// Action descriptions in rule order.
    pub actions: Vec<String>,
    /// Validation problems; a rule with problems previews as
    /// matching nothing, exactly as applying it would behave
    /// for its structural errors.
    pub problems: Vec<String>,
}

pub const MAX_PREVIEW_IDS: usize = 100;

/// Dry-run every rule over `messages` (typically one folder):
/// which messages each rule would touch, in order, with
/// `stop_processing` honoured across rules per message — the
/// same semantics as [`crate::apply_rules`], minus the doing.
/// This is the "preview before you save a filter that archives
/// your whole inbox" surface.
pub fn preview_rules(rules: &[Rule], messages: &[Message]) -> Vec<RulePreview> {
    let mut stopped: HashSet<&str> = HashSet::new();
    let mut previews = Vec::new();
    for rule in rules {
        let problems = rule.validate();
        let mut matched: Vec<&Message> = Vec::new();
        if problems.is_empty() {
            for message in messages {
                if stopped.contains(message.id.as_str()) {
                    continue;
                }
                if rule.matches(message) {
                    matched.push(message);
                }
            }
        }
        if rule.stop_processing && problems.is_empty() {
            for message in &matched {
                stopped.insert(message.id.as_str());
            }
        }
        matched.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| b.id.cmp(&a.id)));
        previews.push(RulePreview {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            enabled: rule.enabled,
            matched_count: matched.len(),
            matched_ids: matched
                .iter()
                .take(MAX_PREVIEW_IDS)
                .map(|m| m.id.clone())
                .collect(),
            actions: rule.actions.iter().map(|a| a.describe()).collect(),
            problems,
        });
    }
    previews
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Attachment, Condition, Flags, MatchMode, RuleAction};

    fn msg(id: &str, from: &str, subject: &str, body: &str, date: i64) -> Message {
        Message {
            id: id.into(),
            account_id: "acc".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(None, from),
            to: vec![Address::new(None, "me@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.into(),
            date_unix: date,
            body_text: body.into(),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    fn corpus() -> Vec<Message> {
        let mut a = msg(
            "a",
            "alice@example.com",
            "Quarterly report",
            "the quarterly report is attached",
            1_700_000_000,
        );
        a.attachments.push(Attachment {
            filename: "report.pdf".into(),
            content_type: "application/pdf".into(),
            size_bytes: 2_000_000,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        });
        let mut b = msg(
            "b",
            "bob@news.example",
            "Weekly digest",
            "quarterly things and a report of sorts",
            1_700_100_000,
        );
        b.labels.push("bulk".into());
        b.flags.read = true;
        let c = msg(
            "c",
            "alice@example.com",
            "Lunch?",
            "sandwich at noon",
            1_700_200_000,
        );
        vec![a, b, c]
    }

    #[test]
    fn tokenize_splits_addresses_and_folds_case() {
        assert_eq!(
            tokenize("Alice@Example.COM"),
            vec!["alice", "example", "com"]
        );
        assert_eq!(tokenize("  "), Vec::<String>::new());
    }

    #[test]
    fn field_operators_and_filters() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("from:alice", 10).unwrap();
        assert_eq!(hits.len(), 2);
        let hits = index
            .search_text("from:alice has:attachment larger:1mb", 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "a");
        let hits = index.search_text("is:read label:bulk", 10).unwrap();
        assert_eq!(hits[0].message_id, "b");
        assert!(index
            .search_text("is:unread label:bulk", 10)
            .unwrap()
            .is_empty());
        assert!(index.search_text("bogus:x", 10).is_err());
        assert!(index.search_text("before:not-a-date", 10).is_err());
    }

    #[test]
    fn phrase_outranks_scattered_terms() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("\"quarterly report\"", 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].message_id, "a", "adjacent phrase wins");
        assert!(hits[0].score > hits[1].score);
    }

    #[test]
    fn negation_and_or_groups() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("quarterly -label:bulk", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "a");
        let hits = index.search_text("sandwich OR digest", 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(parse_query("OR digest").is_err());
        assert!(parse_query("digest OR").is_err());
    }

    #[test]
    fn date_filters_use_utc_midnight() {
        let index = SearchIndex::build(&corpus());
        // a/b/c are Nov 2023; after:2024-01-01 excludes all.
        assert!(index
            .search_text("after:2024-01-01", 10)
            .unwrap()
            .is_empty());
        assert_eq!(index.search_text("before:2024-01-01", 10).unwrap().len(), 3);
    }

    #[test]
    fn incremental_update_and_remove_are_exact() {
        let mut index = SearchIndex::build(&corpus());
        assert_eq!(index.message_count(), 3);
        let mut changed = corpus().remove(2);
        changed.subject = "Quarterly lunch".into();
        index.add_message(&changed);
        assert_eq!(index.message_count(), 3, "replace, not duplicate");
        assert_eq!(index.search_text("subject:quarterly", 10).unwrap().len(), 2);
        assert!(index.remove_message("c"));
        assert!(!index.remove_message("c"));
        assert_eq!(index.search_text("sandwich", 10).unwrap().len(), 0);
        assert!(index.suggest("quar", 5).contains(&"quarterly".to_string()));
    }

    #[test]
    fn rules_preview_honours_stop_processing() {
        let messages = corpus();
        let rules = vec![
            Rule {
                id: "r1".into(),
                name: "Alice".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::FromDomain("example.com".into())],
                actions: vec![RuleAction::AddLabel("alice".into())],
                stop_processing: true,
            },
            Rule {
                id: "r2".into(),
                name: "Reports".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::SubjectContains("report".into())],
                actions: vec![RuleAction::Flag],
                stop_processing: false,
            },
            Rule {
                id: "r3".into(),
                name: "Broken".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: Vec::new(),
                actions: vec![RuleAction::Flag],
                stop_processing: false,
            },
        ];
        let previews = preview_rules(&rules, &messages);
        assert_eq!(previews[0].matched_count, 2);
        // "a" matched r1 and r1 stops processing, so r2 sees
        // nothing even though a's subject contains "report".
        assert_eq!(previews[1].matched_count, 0);
        assert!(!previews[2].problems.is_empty());
        assert_eq!(previews[2].matched_count, 0);
    }
    #[test]
    fn tokenize_truncates_mega_token_without_splitting_it() {
        // First 64 lowercased chars kept, the rest of the run
        // consumed as the same token, next token intact.
        let long = format!("{} tail", "Ab".repeat(5_000));
        let tokens = tokenize(&long);
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0], "ab".repeat(32));
        assert_eq!(tokens[1], "tail");
        // A lowercase expansion straddling the cap keeps only
        // the chars that fit ('\u{130}' lowercases to two).
        let straddle = format!("{}\u{130}bbb", "a".repeat(63));
        assert_eq!(tokenize(&straddle), vec![format!("{}i", "a".repeat(63))]);
        // Exactly at the cap is untouched.
        assert_eq!(tokenize(&"x".repeat(64)), vec!["x".repeat(64)]);
    }

    #[test]
    fn phrase_semantics_scattered_cross_field_and_repeated_terms() {
        let adjacent = msg("adj", "a@x.example", "alpha beta", "gamma", 100);
        let scattered = msg("scat", "a@x.example", "alpha gamma beta", "gamma", 200);
        // Terms split across fields: present, never adjacent.
        let cross = msg("cross", "a@x.example", "alpha", "beta gamma", 300);
        let missing = msg("miss", "a@x.example", "Hi", "alpha gamma", 400);
        let index = SearchIndex::build(&[adjacent, scattered, cross, missing]);
        let hits = index.search_text("\"alpha beta\"", 10).unwrap();
        let ids: Vec<&str> = hits.iter().map(|h| h.message_id.as_str()).collect();
        assert_eq!(ids.len(), 3, "missing-term doc excluded: {ids:?}");
        assert_eq!(ids[0], "adj", "adjacent phrase earns the bonus");
        assert!(ids.contains(&"scat") && ids.contains(&"cross"));
        let score = |id: &str| hits.iter().find(|h| h.message_id == id).unwrap().score;
        // Same subject tf for adj/scat: adjacency exactly doubles.
        assert!((score("adj") - 2.0 * score("scat")).abs() < 1e-9);
        // Field-restricted phrase judges only that field: the
        // cross-field doc has no subject beta, so it drops out.
        let hits = index.search_text("subject:\"alpha beta\"", 10).unwrap();
        let ids: Vec<&str> = hits.iter().map(|h| h.message_id.as_str()).collect();
        assert_eq!(ids, vec!["adj", "scat"], "cross-field doc excluded");
        // Repeated term: bonus needs consecutive repeats, but a
        // single occurrence still matches (has-all-terms).
        let twice = msg("twice", "a@x.example", "Hi", "alpha alpha", 100);
        let once = msg("once", "a@x.example", "Hi", "alpha beta alpha", 200);
        let single = msg("single", "a@x.example", "Hi", "alpha", 300);
        let index = SearchIndex::build(&[twice, once, single]);
        let hits = index.search_text("\"alpha alpha\"", 10).unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].message_id, "twice");
        // Many-term phrase (hash-index path) still judges order.
        let ordered = msg(
            "ord",
            "a@x.example",
            "Hi",
            "t0 t1 t2 t3 t4 t5 t6 t7 t8 t9",
            100,
        );
        let shuffled = msg(
            "shuf",
            "a@x.example",
            "Hi",
            "t9 t8 t7 t6 t5 t4 t3 t2 t1 t0",
            200,
        );
        let index = SearchIndex::build(&[ordered, shuffled]);
        let hits = index
            .search_text("\"t0 t1 t2 t3 t4 t5 t6 t7 t8 t9\"", 10)
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].message_id, "ord");
        assert!(hits[0].score > hits[1].score);
    }

    #[test]
    fn phrase_and_top_limit_at_scale() {
        // 20,000 docs carrying the same phrase: the old
        // per-doc posting-list rescan was quadratic in this
        // count. Every tenth doc has the terms scattered
        // instead, so adjacency must still separate them, and
        // the limited result must be the exact top set.
        let mut messages = Vec::new();
        for i in 0..20_000i64 {
            let body = if i % 10 == 0 {
                "quarterly figures and a report"
            } else {
                "the quarterly report is ready"
            };
            messages.push(msg(
                &format!("m{i:05}"),
                "alice@example.com",
                "Update",
                body,
                1_700_000_000 + i,
            ));
        }
        let index = SearchIndex::build(&messages);
        let hits = index.search_text("\"quarterly report\"", 1_000).unwrap();
        assert_eq!(hits.len(), 1_000);
        // Adjacent docs outscore scattered ones, newest first
        // among equals: m19999 down, skipping scattered
        // multiples of ten.
        let expected: Vec<String> = (0..20_000i64)
            .rev()
            .filter(|i| i % 10 != 0)
            .take(1_000)
            .map(|i| format!("m{i:05}"))
            .collect();
        let ids: Vec<String> = hits.iter().map(|h| h.message_id.clone()).collect();
        assert_eq!(ids, expected);
        // A plain term over the same corpus: exact top-limit
        // selection under score ties broken by date then id.
        let hits = index.search_text("quarterly", 5).unwrap();
        let ids: Vec<&str> = hits.iter().map(|h| h.message_id.as_str()).collect();
        assert_eq!(ids, vec!["m19999", "m19998", "m19997", "m19996", "m19995"]);
    }

    #[test]
    fn suggest_selects_exact_top_cap() {
        // 200 prefix-matching terms with cycling doc counts;
        // the cap-50 selection must match a full sort,
        // including alphabetical tie-breaking.
        let mut messages = Vec::new();
        for i in 0..200usize {
            // Term preNNN appears in (i % 7) + 1 docs.
            for copy in 0..(i % 7) + 1 {
                messages.push(msg(
                    &format!("s{i}-{copy}"),
                    "a@x.example",
                    &format!("pre{i:03}"),
                    "body",
                    100,
                ));
            }
        }
        let index = SearchIndex::build(&messages);
        let got = index.suggest("pre", 50);
        let mut expected: Vec<(usize, String)> = (0..200usize)
            .map(|i| ((i % 7) + 1, format!("pre{i:03}")))
            .collect();
        expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let expected: Vec<String> = expected.into_iter().take(50).map(|(_, t)| t).collect();
        assert_eq!(got, expected);
        assert_eq!(index.suggest("pre", 3), expected[..3].to_vec());
    }

    #[test]
    fn suggest_range_and_distinct_doc_counting() {
        // "shared" sits in subject+body+label of one doc
        // (three postings, one doc) and in two other docs;
        // "sharedx" is in one doc's subject+body. Distinct
        // counts are 3 vs 1, so shared ranks first despite
        // sharedx's extra posting. Neighbour terms outside
        // the "share" prefix range ("shard" sorts before
        // it, "shore" after it) never appear, and the exact
        // prefix term is excluded.
        let mut a = msg("a", "x@y.example", "shared shard", "shared body", 100);
        a.labels.push("shared".into());
        let b = msg("b", "x@y.example", "shared", "plain", 200);
        let c = msg("c", "x@y.example", "plain", "shared shore", 300);
        let d = msg("d", "x@y.example", "sharedx", "sharedx", 400);
        let mut index = SearchIndex::build(&[a, b, c, d]);
        assert_eq!(index.suggest("share", 10), vec!["shared", "sharedx"]);
        assert_eq!(index.suggest("shared", 10), vec!["sharedx"]);
        assert_eq!(index.suggest("shore", 10), Vec::<String>::new());
        // Replacing a doc moves its run to the end of each
        // list; the count must not double-count it.
        let a2 = msg("a", "x@y.example", "shared", "shared", 500);
        index.add_message(&a2);
        assert_eq!(index.suggest("share", 10), vec!["shared", "sharedx"]);
        // Removing docs drops the count, then the term.
        assert!(index.remove_message("b"));
        assert!(index.remove_message("c"));
        // Now shared and sharedx tie at one doc: alphabetical.
        assert_eq!(index.suggest("share", 10), vec!["shared", "sharedx"]);
        assert!(index.remove_message("a"));
        assert_eq!(index.suggest("share", 10), vec!["sharedx"]);
    }

    #[test]
    fn remove_message_drains_only_that_docs_run() {
        // Every doc carries "common" in subject and body;
        // the middle doc also owns a unique term. Removing
        // it must leave the other docs' postings (and so
        // their scores) bit-identical and drop the unique
        // term from the vocabulary.
        let mk = |id: &str, extra: &str, date: i64| {
            msg(
                id,
                "x@y.example",
                &format!("common {extra}"),
                "common body",
                date,
            )
        };
        let mut index = SearchIndex::build(&[
            mk("first", "alpha", 100),
            mk("middle", "unique", 200),
            mk("last", "omega", 300),
        ]);
        let before = index.search_text("common", 10).unwrap();
        let terms_before = index.term_count();
        assert!(index.remove_message("middle"));
        assert_eq!(index.term_count(), terms_before - 1, "unique term gone");
        assert!(index.search_text("unique", 10).unwrap().is_empty());
        let after = index.search_text("common", 10).unwrap();
        let expected: Vec<SearchHit> = before
            .into_iter()
            .filter(|h| h.message_id != "middle")
            .collect();
        assert_eq!(after, expected, "survivors' hits unchanged");
        // First and last runs drain cleanly too, and a
        // re-added doc is searchable again.
        assert!(index.remove_message("first"));
        assert!(index.remove_message("last"));
        assert!(index.search_text("common", 10).unwrap().is_empty());
        index.add_message(&mk("middle", "unique", 200));
        assert_eq!(index.search_text("unique", 10).unwrap().len(), 1);
        assert_eq!(index.search_text("common", 10).unwrap().len(), 1);
    }

    #[test]
    fn negated_clauses_exclude_without_changing_survivors() {
        let index = SearchIndex::build(&corpus());
        let ids = |q: &str| -> Vec<String> {
            index
                .search_text(q, 10)
                .unwrap()
                .into_iter()
                .map(|h| h.message_id)
                .collect()
        };
        // Negated position in the group is irrelevant, for
        // term, field, filter, and phrase negations alike.
        for (neg_first, neg_last) in [
            ("-label:bulk quarterly", "quarterly -label:bulk"),
            ("-is:read quarterly", "quarterly -is:read"),
            (
                "-\"quarterly report\" quarterly",
                "quarterly -\"quarterly report\"",
            ),
            ("-from:bob quarterly", "quarterly -from:bob"),
        ] {
            assert_eq!(
                index.search_text(neg_first, 10).unwrap(),
                index.search_text(neg_last, 10).unwrap(),
                "{neg_first} vs {neg_last}"
            );
        }
        // Survivors keep exactly their positive-only score
        // and matched fields.
        let plain = index.search_text("quarterly", 10).unwrap();
        let filtered = index.search_text("quarterly -label:bulk", 10).unwrap();
        assert_eq!(
            filtered,
            plain
                .into_iter()
                .filter(|h| h.message_id != "b")
                .collect::<Vec<_>>()
        );
        // Only-negated groups are the complement at zero
        // score, newest first; stacking negations unions
        // the exclusions.
        let hits = index.search_text("-label:bulk", 10).unwrap();
        assert_eq!(ids("-label:bulk"), vec!["c", "a"]);
        assert!(hits.iter().all(|h| h.score == 0.0));
        assert_eq!(ids("-label:bulk -sandwich"), vec!["a"]);
        assert!(ids("-quarterly -sandwich").is_empty());
        // A negated phrase excludes scattered matches too
        // (has-all-terms), not only adjacent ones.
        assert_eq!(ids("-\"quarterly report\""), vec!["c"]);
        // Positive side matching nothing stays empty however
        // permissive the negation; an OR group that is only
        // negated unions with the positive group, best
        // score winning.
        assert!(ids("nonexistent -label:bulk").is_empty());
        let hits = index.search_text("sandwich OR -label:bulk", 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].message_id, "c");
        assert!(hits[0].score > 0.0, "positive group score kept");
        assert_eq!(hits[1].message_id, "a");
        assert_eq!(hits[1].score, 0.0);
    }

    #[test]
    fn negated_and_suggest_at_scale() {
        // 20,000 docs, every tenth labelled bulk: a mixed
        // query and an only-negated query must return the
        // exact capped sets, and suggest must count
        // distinct docs across the whole corpus.
        let mut messages = Vec::new();
        for i in 0..20_000i64 {
            let mut m = msg(
                &format!("m{i:05}"),
                "alice@example.com",
                "quarterly update",
                "quarterly body",
                1_700_000_000 + i,
            );
            if i % 10 == 0 {
                m.labels.push("bulk".into());
            }
            messages.push(m);
        }
        let index = SearchIndex::build(&messages);
        let expected: Vec<String> = (0..20_000i64)
            .rev()
            .filter(|i| i % 10 != 0)
            .take(1_000)
            .map(|i| format!("m{i:05}"))
            .collect();
        for query in [
            "quarterly -label:bulk",
            "-label:bulk quarterly",
            "-label:bulk",
        ] {
            let hits = index.search_text(query, 1_000).unwrap();
            let got: Vec<String> = hits.into_iter().map(|h| h.message_id).collect();
            assert_eq!(got, expected, "{query}");
        }
        assert_eq!(index.suggest("quart", 5), vec!["quarterly"]);
        assert_eq!(index.suggest("bul", 5), vec!["bulk"]);
    }
}
