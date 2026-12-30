//! Search Leap-3: query explanation, result grouping/facets,
//! bounded pagination, and typo-correction suggestions.
//!
//! Pure model code shared by the overlay and the agent API:
//! it explains *how* a query will be interpreted (scope,
//! tokens, phrases, negations, `key:value` operators) without
//! running it, groups an already-ranked result list into
//! category sections with facet counts for filter chips,
//! pages through results with an honest total, and suggests
//! corrections for a query that matched nothing, drawn only
//! from candidate titles the caller already holds (never
//! invented words, never a network dictionary).
//!
//! Honest limits: suggestions are edit-distance over title
//! words, so they fix typos, not synonyms; grouping preserves
//! the engine's ranking inside each section and does not
//! re-rank; the agent facade wires these helpers behind
//! `AgentApi::explain_query` (permission-filtered suggestion
//! vocabulary), and the overlay renders them as
//! query-understanding chips (`overlay_chips`).

use crate::model::{parse_query, tokenize_query, Category, QueryToken, ScoredItem};
use crate::unit_convert;

/// Caps so a hostile query or result list cannot turn one
/// keystroke into unbounded work.
pub const MAX_SUGGESTION_CANDIDATES: usize = 4_000;
pub const MAX_SUGGESTION_WORD_CHARS: usize = 48;
pub const MAX_SUGGESTIONS: usize = 8;
pub const MAX_PAGE_SIZE: usize = 200;

/// How a raw query will be interpreted, for UI hints
/// ("Searching Files for …", operator chips) and for the
/// agent API to echo back what it understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryExplanation {
    /// Category scope from a prefix (`file:`, `>`, `=`), if any.
    pub scope: Option<Category>,
    /// Text actually searched, scope prefix stripped.
    pub text: String,
    /// Positive bare-word tokens (AND semantics).
    pub terms: Vec<String>,
    /// Positive quoted phrases, matched as units.
    pub phrases: Vec<String>,
    /// Negated tokens/phrases that exclude matches.
    pub exclusions: Vec<String>,
    /// `key:value` operator tokens (e.g. `ext:pdf`), lowercased key.
    pub operators: Vec<(String, String)>,
    /// True when nothing positive remains (empty or only
    /// negations): the engine answers with recents/suggestions.
    pub is_browse: bool,
    /// Set when the query parses completely as a unit
    /// conversion (`5 km in miles`): the quick-answer line the
    /// overlay will offer. Currency/cross-dimension stay None.
    pub conversion: Option<String>,
}

fn is_operator(token: &QueryToken) -> Option<(String, String)> {
    if token.phrase || token.negated {
        return None;
    }
    let (key, value) = token.text.split_once(':')?;
    if key.is_empty()
        || value.is_empty()
        || !key.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
    {
        return None;
    }
    Some((key.to_ascii_lowercase(), value.to_string()))
}

/// Explain a raw query exactly as [`crate::model::Engine`]
/// parses it: same scope prefixes, same tokenizer.
pub fn explain_query(raw: &str) -> QueryExplanation {
    let parsed = parse_query(raw);
    let tokens = tokenize_query(&parsed.text);
    let mut terms = Vec::new();
    let mut phrases = Vec::new();
    let mut exclusions = Vec::new();
    let mut operators = Vec::new();
    // Consume the tokens (chief1441): cloning each text
    // out of a Vec that is dropped right after doubled
    // every term/phrase/exclusion allocation per keystroke.
    for token in tokens {
        if token.negated {
            exclusions.push(token.text);
        } else if let Some(op) = is_operator(&token) {
            operators.push(op);
        } else if token.phrase {
            phrases.push(token.text);
        } else {
            terms.push(token.text);
        }
    }
    let is_browse = terms.is_empty() && phrases.is_empty() && operators.is_empty();
    // A conversion quick-answer is only offered unscoped or
    // calculator-scoped: inside `file:`/`app:` scope the same
    // text is a scoped search, not a unit question.
    let conversion = if matches!(parsed.scope, None | Some(Category::Calculator)) {
        unit_convert::parse_conversion(&parsed.text).map(|c| c.answer_line())
    } else {
        None
    };
    QueryExplanation {
        scope: parsed.scope,
        text: parsed.text,
        terms,
        phrases,
        exclusions,
        operators,
        is_browse,
        conversion,
    }
}

impl QueryExplanation {
    /// One-line human summary, e.g.
    /// `Files · terms: report, q3 · excluding: draft · ext=pdf`.
    pub fn summary(&self) -> String {
        // Echoed query text is rendered/announced: strip
        // control and format/bidi spoofing characters.
        // Streamed into one buffer (chief1441): the old
        // form allocated a cleaned String per term, a Vec
        // per list, a joined String per part, then joined
        // the parts again. Output is byte-identical.
        fn push_clean(out: &mut String, s: &str) {
            out.extend(
                s.chars()
                    .filter(|c| !c.is_control() && !crate::model::is_format_char(*c)),
            );
        }
        fn push_part(out: &mut String, first: &mut bool) {
            if *first {
                *first = false;
            } else {
                out.push_str(" \u{b7} ");
            }
        }
        fn push_list(out: &mut String, first: &mut bool, label: &str, list: &[String]) {
            if list.is_empty() {
                return;
            }
            push_part(out, first);
            out.push_str(label);
            for (i, item) in list.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                push_clean(out, item);
            }
        }
        let mut out = String::new();
        let mut first = true;
        push_part(&mut out, &mut first);
        out.push_str(match self.scope {
            Some(cat) => cat.label(),
            None => "All categories",
        });
        if self.is_browse {
            push_part(&mut out, &mut first);
            out.push_str("browse (recents first)");
        }
        push_list(&mut out, &mut first, "terms: ", &self.terms);
        push_list(&mut out, &mut first, "phrases: ", &self.phrases);
        push_list(&mut out, &mut first, "excluding: ", &self.exclusions);
        for (key, value) in &self.operators {
            push_part(&mut out, &mut first);
            push_clean(&mut out, key);
            out.push('=');
            push_clean(&mut out, value);
        }
        if let Some(answer) = &self.conversion {
            push_part(&mut out, &mut first);
            out.push_str("conversion: ");
            out.push_str(answer);
        }
        out
    }
}

/// One category section of a grouped result list. Items keep
/// the engine's ranked order inside the section.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultGroup {
    pub category: Category,
    pub items: Vec<ScoredItem>,
}

impl ResultGroup {
    pub fn label(&self) -> &'static str {
        self.category.label()
    }
    /// Best (first, since ranked) score in the section.
    pub fn top_score(&self) -> Option<i32> {
        self.items.first().map(|i| i.score)
    }
}

/// Position in [`Category::ALL`], spelled out so the
/// single-pass grouping/faceting below needs no linear
/// position scan per item or per sort comparison
/// (chief1441). Pinned against `Category::ALL` by test.
fn category_rank(c: Category) -> usize {
    match c {
        Category::App => 0,
        Category::File => 1,
        Category::Setting => 2,
        Category::Action => 3,
        Category::Calculator => 4,
        Category::Clipboard => 5,
        Category::SavedSearch => 6,
    }
}

/// Group ranked results by category. Sections are ordered by
/// their best item's score (so the section containing the
/// overall top hit leads), ties broken by category order in
/// [`Category::ALL`]. Empty sections are omitted.
pub fn group_results(results: Vec<ScoredItem>) -> Vec<ResultGroup> {
    // Fixed slots by category instead of a linear group
    // search per item. Slot order before the sort cannot
    // matter: (top score, category rank) is a total order
    // over distinct categories, exactly as before.
    let mut slots: [Option<ResultGroup>; Category::ALL.len()] = Default::default();
    for item in results {
        let slot = &mut slots[category_rank(item.item.category)];
        match slot {
            Some(group) => group.items.push(item),
            None => {
                *slot = Some(ResultGroup {
                    category: item.item.category,
                    items: vec![item],
                })
            }
        }
    }
    let mut groups: Vec<ResultGroup> = slots.into_iter().flatten().collect();
    groups.sort_by(|a, b| {
        b.top_score()
            .cmp(&a.top_score())
            .then_with(|| category_rank(a.category).cmp(&category_rank(b.category)))
    });
    groups
}

/// Facet counts for filter chips: every category with its
/// result count, in [`Category::ALL`] order, zeros included
/// so chips can render disabled instead of disappearing.
pub fn facet_counts(results: &[ScoredItem]) -> Vec<(Category, usize)> {
    // One pass (chief1441): rescanning the whole result
    // list once per category made facet chips quadratic
    // in categories x results on every keystroke.
    let mut counts = [0usize; Category::ALL.len()];
    for r in results {
        counts[category_rank(r.item.category)] += 1;
    }
    Category::ALL.iter().copied().zip(counts).collect()
}

/// One page of results with the honest total, for agent/API
/// consumers that cannot take the whole ranked list.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultPage {
    pub items: Vec<ScoredItem>,
    pub total: usize,
    pub offset: usize,
    /// Offset of the next page, `None` when exhausted.
    pub next_offset: Option<usize>,
}

/// Page through ranked results. `page_size` is clamped to
/// `1..=MAX_PAGE_SIZE`; an offset past the end yields an
/// empty page with the true total, never a panic or wrap.
pub fn page_results(results: &[ScoredItem], offset: usize, page_size: usize) -> ResultPage {
    let total = results.len();
    let size = page_size.clamp(1, MAX_PAGE_SIZE);
    let start = offset.min(total);
    let end = start.saturating_add(size).min(total);
    ResultPage {
        items: results[start..end].to_vec(),
        total,
        offset: start,
        next_offset: if end < total { Some(end) } else { None },
    }
}

/// Char-wise lowercase fold, exactly the folding
/// [`edit_distance_at_most`] has always applied
/// (`Σ` folds to `σ` regardless of position; whole-string
/// folding would produce final `ς` and change distances).
fn fold_chars(s: &str) -> Vec<char> {
    s.chars().flat_map(|c| c.to_lowercase()).collect()
}

/// Bounded Levenshtein distance over pre-folded chars:
/// returns `None` as soon as the distance provably
/// exceeds `max`, so long words stay cheap. Callers fold
/// each term and vocabulary word once; folding both sides
/// (two `Vec<char>` allocations) inside this call made
/// suggestion search allocate per term x vocabulary word.
/// DP rows live on the stack for folded words up to
/// [`MAX_SUGGESTION_WORD_CHARS`] chars with maximal
/// lowercase expansion, heap only past that.
fn edit_distance_at_most(a: &[char], b: &[char], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    // 48 chars, each lowercasing to at most 3 chars.
    const STACK_ROW: usize = MAX_SUGGESTION_WORD_CHARS * 3 + 1;
    fn run(
        a: &[char],
        b: &[char],
        max: usize,
        prev: &mut [usize],
        cur: &mut [usize],
    ) -> Option<usize> {
        for (j, cell) in prev.iter_mut().take(b.len() + 1).enumerate() {
            *cell = j;
        }
        let mut prev = &mut prev[..=b.len()];
        let mut cur = &mut cur[..=b.len()];
        for i in 1..=a.len() {
            cur[0] = i;
            let mut row_min = cur[0];
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
                row_min = row_min.min(cur[j]);
            }
            if row_min > max {
                return None;
            }
            std::mem::swap(&mut prev, &mut cur);
        }
        let dist = prev[b.len()];
        (dist <= max).then_some(dist)
    }
    if b.len() < STACK_ROW {
        let mut prev = [0usize; STACK_ROW];
        let mut cur = [0usize; STACK_ROW];
        run(a, b, max, &mut prev, &mut cur)
    } else {
        let mut prev = vec![0usize; b.len() + 1];
        let mut cur = vec![0usize; b.len() + 1];
        run(a, b, max, &mut prev, &mut cur)
    }
}

/// A suggested corrected query, with the word it fixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    /// Full corrected query text, ready to re-run.
    pub query: String,
    /// The mistyped term as typed.
    pub mistyped: String,
    /// The candidate word it was corrected to.
    pub correction: String,
    pub distance: usize,
}

/// Suggest typo corrections for the positive terms of a
/// query, drawn from words in `candidate_titles` (the titles
/// the caller already holds, e.g. provider catalogs). A term
/// that already appears verbatim in some title is left alone.
/// Short terms (<4 chars) are never "corrected" — too many
/// false friends. At most [`MAX_SUGGESTIONS`] suggestions,
/// closest first, duplicates removed.
pub fn suggest_corrections(raw_query: &str, candidate_titles: &[&str]) -> Vec<Suggestion> {
    let explanation = explain_query(raw_query);
    // Vocabulary: distinct title words, bounded in titles
    // scanned, chars scanned per title, and distinct words
    // kept — one huge title must not turn a keystroke into
    // unbounded vocabulary harvesting (dedup is hashed, not
    // the old quadratic scan).
    const MAX_VOCAB_WORDS: usize = 4_096;
    const MAX_TITLE_SCAN_CHARS: usize = 4_096;
    // Each vocabulary word is folded once, here: its
    // char-wise fold for edit distance and its
    // whole-string lowercase for the candidate sort key
    // (the two differ for final sigma, and both spellings
    // are historical semantics). Re-folding per term x
    // word was the allocation hot spot.
    struct VocabWord {
        word: String,
        folded: Vec<char>,
        lower: String,
    }
    let mut vocab: Vec<VocabWord> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    'titles: for title in candidate_titles.iter().take(MAX_SUGGESTION_CANDIDATES) {
        // Borrow the scanned prefix instead of collecting
        // a fresh String per title.
        let scan_end = title
            .char_indices()
            .nth(MAX_TITLE_SCAN_CHARS)
            .map(|(i, _)| i)
            .unwrap_or(title.len());
        for word in title[..scan_end].split(|c: char| !c.is_alphanumeric()) {
            let n = word.chars().take(MAX_SUGGESTION_WORD_CHARS + 1).count();
            if !(3..=MAX_SUGGESTION_WORD_CHARS).contains(&n) {
                continue;
            }
            // Dedup key is the ASCII fold; a word already
            // ASCII-lowercase (the common case) checks the
            // set borrowed, allocating only when kept.
            let fresh = if word.bytes().any(|b| b.is_ascii_uppercase()) {
                seen.insert(word.to_ascii_lowercase())
            } else if seen.contains(word) {
                false
            } else {
                seen.insert(word.to_string())
            };
            if fresh {
                vocab.push(VocabWord {
                    folded: fold_chars(word),
                    lower: word.to_lowercase(),
                    word: word.to_string(),
                });
                if vocab.len() >= MAX_VOCAB_WORDS {
                    break 'titles;
                }
            }
        }
    }
    let mut out: Vec<Suggestion> = Vec::new();
    // Rebuild inputs are query-constant: tokenising the
    // explanation and re-deriving the scope prefix inside
    // the per-correction loop repeated both up to three
    // times per term. Computed lazily on first correction
    // so a query with nothing to suggest pays neither.
    let mut rebuild: Option<(Vec<QueryToken>, &'static str)> = None;
    let mut seen_terms: std::collections::HashSet<String> = std::collections::HashSet::new();
    for term in explanation.terms.iter().take(32) {
        // One ASCII fold per term serves both dedup and
        // the vocabulary membership test.
        let term_ascii = term.to_ascii_lowercase();
        if seen_terms.contains(&term_ascii) {
            continue;
        }
        // `seen` already holds every vocab word ASCII-folded,
        // which is exactly the eq_ignore_ascii_case test
        // below it replaced (chief0941): rescanning the whole
        // vocab per term was quadratic in vocab x terms.
        let in_vocab = seen.contains(&term_ascii);
        seen_terms.insert(term_ascii);
        let term_len = term.chars().take(MAX_SUGGESTION_WORD_CHARS + 1).count();
        if term_len < 4 || term_len > MAX_SUGGESTION_WORD_CHARS {
            continue;
        }
        if in_vocab {
            continue; // spelled as some real title spells it
        }
        let term_folded = fold_chars(term);
        // Allow 1 edit for short words, 2 for longer ones
        // (a transposition like reprot/report costs 2).
        let max_dist = if term_len >= 6 { 2 } else { 1 };
        // Decorate once with the folded correction and keep
        // only the best three (chief0941): fully sorting up
        // to MAX_VOCAB_WORDS candidates with a comparator
        // that lowercased both sides per comparison, just to
        // take three, was the keystroke-path cost. The vocab
        // index tiebreak reproduces the old stable sort's
        // order among equal (distance, folded) pairs exactly.
        // Bounded top-three insertion (chief1441):
        // collecting every matching vocabulary word (up to
        // MAX_VOCAB_WORDS) per term just to keep three
        // allocated a Vec proportional to the vocabulary
        // on the zero-result keystroke path. The kept
        // three, their order, and the (distance, folded,
        // vocab index) tiebreak are exactly the old
        // collect-select-sort result.
        let mut best: Vec<(usize, &String, usize, &String)> = Vec::with_capacity(3);
        for (i, w) in vocab.iter().enumerate() {
            let Some(d) =
                edit_distance_at_most(&term_folded, &w.folded, max_dist).filter(|d| *d > 0)
            else {
                continue;
            };
            let cand = (d, &w.lower, i, &w.word);
            let pos = best.partition_point(|b| {
                b.0.cmp(&cand.0)
                    .then_with(|| b.1.cmp(cand.1))
                    .then(b.2.cmp(&cand.2))
                    == std::cmp::Ordering::Less
            });
            if pos < 3 {
                best.insert(pos, cand);
                best.truncate(3);
            }
        }
        for (distance, _, _, correction) in best {
            // Rebuild from the original tokens in order, with
            // this one term replaced: scope, operators
            // (`ext:pdf`), phrases and negated phrases all
            // survive — dropping an operator silently widened
            // the corrected search.
            let (rebuild_tokens, prefix) = rebuild.get_or_insert_with(|| {
                // An escaped scope (`\app:notes reprot`) must
                // keep its backslash, or re-running the
                // correction would scope the search the user
                // escaped from.
                let trimmed = raw_query.trim_start();
                let escaped_scope = explanation.scope.is_none()
                    && trimmed
                        .strip_prefix('\\')
                        .is_some_and(|rest| parse_query(rest).scope.is_some());
                let prefix = if escaped_scope {
                    "\\"
                } else {
                    match explanation.scope {
                        // Calculator scope keeps its `=` marker:
                        // dropping it silently un-scopes the
                        // corrected query into a plain search.
                        Some(cat) => cat.prefix(),
                        None => "",
                    }
                };
                (tokenize_query(&explanation.text), prefix)
            });
            let quote = |text: &str| -> String {
                format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
            };
            let parts: Vec<String> = rebuild_tokens
                .iter()
                .map(|tok| {
                    let body = if tok.phrase {
                        quote(&tok.text)
                    } else if !tok.negated && is_operator(tok).is_none() && tok.text == *term {
                        correction.clone()
                    } else {
                        tok.text.clone()
                    };
                    if tok.negated {
                        format!("-{body}")
                    } else {
                        body
                    }
                })
                .collect();
            let query = format!("{prefix}{}", parts.join(" "));
            let suggestion = Suggestion {
                query,
                mistyped: term.clone(),
                correction: correction.clone(),
                distance,
            };
            if !out.contains(&suggestion) {
                out.push(suggestion);
            }
        }
    }
    out.sort_by_cached_key(|s| (s.distance, s.query.to_lowercase()));
    out.truncate(MAX_SUGGESTIONS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemAction, Preview, SearchItem, SourceStatus};

    fn scored(id: &str, title: &str, category: Category, score: i32) -> ScoredItem {
        ScoredItem {
            item: SearchItem {
                id: id.to_string(),
                title: title.to_string(),
                subtitle: String::new(),
                category,
                keywords: Vec::new(),
                provider: "test".to_string(),
                status: SourceStatus::Live,
                action: ItemAction::Info,
                preview: Preview {
                    heading: title.to_string(),
                    body: Vec::new(),
                    meta: Vec::new(),
                },
                sensitive: false,
                rank_hint: None,
            },
            score,
            matched: Vec::new(),
            uses: 0,
            last_used_unix: 0,
        }
    }

    #[test]
    fn explain_scoped_query_with_phrase_exclusion_operator() {
        let e = explain_query("file:report \"q3 final\" -draft ext:pdf");
        assert_eq!(e.scope, Some(Category::File));
        assert_eq!(e.terms, vec!["report"]);
        assert_eq!(e.phrases, vec!["q3 final"]);
        assert_eq!(e.exclusions, vec!["draft"]);
        assert_eq!(e.operators, vec![("ext".to_string(), "pdf".to_string())]);
        assert!(!e.is_browse);
        assert!(e.summary().contains("Files"));
        assert!(e.summary().contains("ext=pdf"));
    }

    #[test]
    fn explain_browse_and_action_and_calc_scopes() {
        assert!(explain_query("").is_browse);
        assert!(explain_query("-draft").is_browse);
        assert_eq!(explain_query(">theme").scope, Some(Category::Action));
        assert_eq!(explain_query("=2+2").scope, Some(Category::Calculator));
        assert_eq!(explain_query("terminal").scope, None);
    }

    #[test]
    fn explain_escaped_scope_is_literal_term() {
        let e = explain_query("\\app:notes");
        assert_eq!(e.scope, None);
    }

    #[test]
    fn operator_requires_alpha_key_and_value() {
        let e = explain_query("12:30 a: :b path:/tmp/x");
        assert_eq!(
            e.operators,
            vec![("path".to_string(), "/tmp/x".to_string())]
        );
        assert!(e.terms.contains(&"12:30".to_string()));
    }

    #[test]
    fn group_orders_sections_by_top_score_and_keeps_rank() {
        let groups = group_results(vec![
            scored("f1", "report.pdf", Category::File, 500),
            scored("a1", "Reports", Category::App, 900),
            scored("f2", "report2.pdf", Category::File, 400),
            scored("s1", "Report settings", Category::Setting, 100),
        ]);
        let cats: Vec<Category> = groups.iter().map(|g| g.category).collect();
        assert_eq!(cats, vec![Category::App, Category::File, Category::Setting]);
        assert_eq!(groups[1].items.len(), 2);
        assert_eq!(groups[1].items[0].item.id, "f1");
        assert_eq!(groups[0].top_score(), Some(900));
        assert!(group_results(Vec::new()).is_empty());
    }

    #[test]
    fn facet_counts_include_zero_categories() {
        let results = vec![
            scored("a1", "A", Category::App, 1),
            scored("a2", "B", Category::App, 1),
            scored("f1", "C", Category::File, 1),
        ];
        let facets = facet_counts(&results);
        assert_eq!(facets.len(), Category::ALL.len());
        assert_eq!(facets[0], (Category::App, 2));
        assert_eq!(facets[1], (Category::File, 1));
        assert_eq!(facets[5], (Category::Clipboard, 0));
    }

    #[test]
    fn paging_is_bounded_and_honest() {
        let results: Vec<ScoredItem> = (0..5)
            .map(|i| scored(&format!("i{i}"), "T", Category::File, 100 - i))
            .collect();
        let page = page_results(&results, 0, 2);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total, 5);
        assert_eq!(page.next_offset, Some(2));
        let last = page_results(&results, 4, 2);
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.next_offset, None);
        let past = page_results(&results, 999, 2);
        assert!(past.items.is_empty());
        assert_eq!(past.total, 5);
        assert_eq!(past.offset, 5);
        // Zero/huge page sizes clamp, never panic.
        assert_eq!(page_results(&results, 0, 0).items.len(), 1);
        assert_eq!(page_results(&results, 0, usize::MAX).items.len(), 5);
    }

    #[test]
    fn suggestions_fix_typo_from_candidate_titles_only() {
        let titles = ["Terminal", "Text Editor", "Quarterly report.pdf"];
        let s = suggest_corrections("terminl", &titles);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].correction, "Terminal");
        assert_eq!(s[0].query, "Terminal");
        assert_eq!(s[0].distance, 1);
    }

    #[test]
    fn chief0941_suggestions_top_three_from_large_vocab() {
        // Regression (chief0941): the candidate list (vocab up
        // to 4096) was fully sorted with a comparator that
        // lowercased both sides per comparison, only to keep
        // three; the already-spelled check also rescanned the
        // whole vocab per term. Order: distance, then folded
        // correction.
        let mut titles: Vec<String> = (0..2_000).map(|i| format!("filler{i}")).collect();
        titles.extend([
            "Report".into(),
            "reports".into(),
            "repot".into(),
            "repeat".into(),
        ]);
        let refs: Vec<&str> = titles.iter().map(String::as_str).collect();
        let s = suggest_corrections("reprot", &refs);
        let corrections: Vec<&str> = s.iter().map(|x| x.correction.as_str()).collect();
        assert_eq!(corrections, vec!["repot", "repeat", "Report"], "{s:?}");
        // Correctly spelled (any ASCII case) stays silent.
        assert!(suggest_corrections("REPORT", &refs).is_empty());
    }

    #[test]
    fn suggestions_leave_correct_and_short_terms_alone() {
        let titles = ["Terminal", "Cat"];
        assert!(suggest_corrections("terminal", &titles).is_empty());
        assert!(suggest_corrections("cta", &titles).is_empty());
        assert!(suggest_corrections("", &titles).is_empty());
    }

    #[test]
    fn suggestions_preserve_scope_phrases_exclusions() {
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("file:reprot \"q3\" -draft", &titles);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].query, "file:report \"q3\" -draft");
    }

    #[test]
    fn edit_distance_is_bounded_and_case_insensitive() {
        let dist = |a: &str, b: &str, max: usize| {
            edit_distance_at_most(&fold_chars(a), &fold_chars(b), max)
        };
        assert_eq!(dist("Report", "report", 1), Some(0));
        assert_eq!(dist("reprot", "report", 2), Some(2));
        assert_eq!(dist("aaaa", "bbbb", 2), None);
        assert_eq!(dist("a", "abcdefghij", 2), None);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_suggestions_preserve_operators_and_negated_phrases() {
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("file:reprot ext:pdf -\"draft final\"", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "file:report ext:pdf -\"draft final\"");
        // A phrase containing a quote round-trips escaped.
        let s = suggest_corrections("reprot \"say \\\"hi\\\" now\"", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "report \"say \\\"hi\\\" now\"");
        // Summary must not echo bidi/control spoofing from terms.
        let e = explain_query("rep\u{202e}ort\u{7}");
        assert!(!e.summary().contains('\u{202e}'));
        assert!(!e.summary().contains('\u{7}'));
        // Vocabulary scan is bounded: a correction buried past
        // the scan cap in one huge title is not harvested.
        let mut huge = String::new();
        for i in 0..20_000 {
            huge.push_str(&format!("word{i} "));
        }
        huge.push_str("report");
        assert!(suggest_corrections("reprot", &[&huge]).is_empty());
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_suggestion_keeps_escape_and_scoped_conversion() {
        // A corrected query must not lose the scope escape:
        // re-running it would scope to Apps instead of
        // searching the literal text.
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("\\app:notes reprot", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "\\app:notes report");
        // A conversion is only offered unscoped / calc-scoped;
        // inside Files scope the text is a file search.
        assert!(explain_query("5 km in miles").conversion.is_some());
        assert!(explain_query("file:5 km in miles").conversion.is_none());
        assert!(explain_query("app:5 km in miles").conversion.is_none());
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    #[test]
    fn typo_suggestion_preserves_calculator_scope() {
        let s = suggest_corrections("=terminl", &["Terminal"]);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "=Terminal");
    }
}

#[cfg(test)]
mod chief1141_prefold_tests {
    use super::*;

    /// Reference distance: the pre-prefold implementation
    /// (fold both sides inside the call, heap rows).
    fn reference_distance(a: &str, b: &str, max: usize) -> Option<usize> {
        let a: Vec<char> = a.chars().flat_map(|c| c.to_lowercase()).collect();
        let b: Vec<char> = b.chars().flat_map(|c| c.to_lowercase()).collect();
        if a.len().abs_diff(b.len()) > max {
            return None;
        }
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        let mut cur: Vec<usize> = vec![0; b.len() + 1];
        for i in 1..=a.len() {
            cur[0] = i;
            let mut row_min = cur[0];
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
                row_min = row_min.min(cur[j]);
            }
            if row_min > max {
                return None;
            }
            std::mem::swap(&mut prev, &mut cur);
        }
        let dist = prev[b.len()];
        (dist <= max).then_some(dist)
    }

    #[test]
    fn prefolder_distance_equals_reference_across_unicode() {
        // Sigma (char-wise fold, never final form), sharp
        // s, dotted capital I (expands), and words past
        // the stack-row boundary all agree with the
        // reference, at every bound.
        let words = [
            "report",
            "Report",
            "ΟΔΟΣ",
            "οδος",
            "οδοσ",
            "straße",
            "STRASSE",
            "İstanbul",
            "istanbul",
            "Äpfel",
            "apfel",
            "",
            "a",
        ];
        for a in words {
            for b in words {
                for max in [0usize, 1, 2, 5] {
                    assert_eq!(
                        edit_distance_at_most(&fold_chars(a), &fold_chars(b), max),
                        reference_distance(a, b, max),
                        "{a:?} vs {b:?} max {max}"
                    );
                }
            }
        }
        // Folded length past the stack rows (heap path):
        // 60 dotted capitals fold to 120 chars.
        let long_a = "İ".repeat(60);
        let long_b = "i\u{307}".repeat(59);
        assert_eq!(
            edit_distance_at_most(&fold_chars(&long_a), &fold_chars(&long_b), 2),
            reference_distance(&long_a, &long_b, 2)
        );
    }

    #[test]
    fn suggestions_unchanged_for_unicode_and_duplicate_vocab() {
        // Duplicate words in mixed case dedup exactly as
        // before (ASCII fold key, first spelling kept),
        // and a Greek typo corrects through the
        // char-wise-folded vocabulary.
        let titles = ["Report report REPORT Quarterly", "ΟΔΟΣ οδοσ"];
        let s = suggest_corrections("reprot", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].correction, "Report");
        // Already-spelled terms (any ASCII case) stay silent
        // even when the term fold is reused for membership.
        assert!(suggest_corrections("REPORT report", &titles).is_empty());
        // Large vocabulary: 4k distinct words, suggestion
        // still exact and bounded (no per-word refold).
        let many: Vec<String> = (0..4_000).map(|i| format!("word{i} report")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let s = suggest_corrections("reprot", &refs);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].correction, "report");
    }
}

#[cfg(test)]
mod chief1241_lane2_tests {
    use super::*;

    #[test]
    fn multi_term_corrections_rebuild_from_shared_tokens() {
        // Two mistyped terms in one scoped query: each
        // correction rebuilds from the same hoisted token
        // list/prefix, preserving scope, operator, phrase,
        // and the other term verbatim.
        let titles = ["Quarterly report.pdf", "Terminal settings"];
        let s = suggest_corrections("file:reprot terminl ext:pdf \"q3 final\"", &titles);
        let queries: Vec<&str> = s.iter().map(|x| x.query.as_str()).collect();
        assert!(
            queries.contains(&"file:report terminl ext:pdf \"q3 final\""),
            "{queries:?}"
        );
        assert!(
            queries.contains(&"file:reprot Terminal ext:pdf \"q3 final\""),
            "{queries:?}"
        );
        // Escaped scope prefix is shared the same way.
        let s = suggest_corrections("\\app:notes reprot terminl", &titles);
        let queries: Vec<&str> = s.iter().map(|x| x.query.as_str()).collect();
        assert!(
            queries.iter().all(|q| q.starts_with("\\app:notes ")),
            "{queries:?}"
        );
        assert_eq!(queries.len(), 2, "{queries:?}");
    }
}

#[cfg(test)]
mod chief1441_tests {
    use super::*;
    use crate::model::{ItemAction, Preview, SearchItem, SourceStatus};

    fn scored(category: Category, score: i32) -> ScoredItem {
        ScoredItem {
            item: SearchItem {
                id: format!("{}:{score}", category.label()),
                title: "t".into(),
                subtitle: String::new(),
                category,
                keywords: Vec::new(),
                provider: "test".into(),
                status: SourceStatus::Live,
                action: ItemAction::Info,
                preview: Preview {
                    heading: "t".into(),
                    body: Vec::new(),
                    meta: Vec::new(),
                },
                sensitive: false,
                rank_hint: None,
            },
            score,
            matched: Vec::new(),
            uses: 0,
            last_used_unix: 0,
        }
    }

    #[test]
    fn chief1441_category_rank_and_single_pass_facets() {
        for (i, cat) in Category::ALL.iter().enumerate() {
            assert_eq!(category_rank(*cat), i);
        }
        let results: Vec<ScoredItem> = [
            (Category::File, 10),
            (Category::App, 30),
            (Category::File, 5),
            (Category::SavedSearch, 30),
            (Category::App, 1),
        ]
        .iter()
        .map(|(c, s)| scored(*c, *s))
        .collect();
        let facets = facet_counts(&results);
        for (cat, count) in &facets {
            assert_eq!(
                *count,
                results.iter().filter(|r| r.item.category == *cat).count(),
                "{cat:?}"
            );
        }
        let groups = group_results(results);
        let order: Vec<Category> = groups.iter().map(|g| g.category).collect();
        // Top scores: App 30, Saved 30 (rank breaks tie), File 10.
        assert_eq!(
            order,
            [Category::App, Category::SavedSearch, Category::File]
        );
        assert_eq!(groups[2].items.len(), 2);
        assert_eq!(groups[2].items[0].score, 10);
    }

    #[test]
    fn chief1441_summary_streamed_byte_identical() {
        let e = explain_query("file:report \"q3 plan\" -draft ext:pdf");
        assert_eq!(
            e.summary(),
            "Files \u{b7} terms: report \u{b7} phrases: q3 plan \
             \u{b7} excluding: draft \u{b7} ext=pdf"
        );
        let spoof = QueryExplanation {
            scope: None,
            text: String::new(),
            terms: vec!["a\u{202e}b".into(), "c\u{7}d".into()],
            phrases: Vec::new(),
            exclusions: Vec::new(),
            operators: vec![("ext".into(), "p\u{2066}df".into())],
            is_browse: false,
            conversion: None,
        };
        assert_eq!(
            spoof.summary(),
            "All categories \u{b7} terms: ab, cd \u{b7} ext=pdf"
        );
    }

    #[test]
    fn chief1441_suggestion_top_three_matches_collect_sort() {
        // Many near words, including case variants that tie
        // on (distance, folded): the bounded insertion must
        // keep exactly the old collect-select-sort three.
        let titles = [
            "Report", "report", "REPORT", "repot", "repeat", "reports", "resort", "retort",
            "deport", "export", "rapport", "repert",
        ];
        let got: Vec<String> = suggest_corrections("reprot", &titles)
            .iter()
            .map(|s| s.correction.clone())
            .collect();
        // Reference over the same vocabulary construction:
        // distinct ASCII-folded words in title order.
        let mut seen = std::collections::HashSet::new();
        let mut vocab: Vec<&str> = Vec::new();
        for title in titles {
            if seen.insert(title.to_ascii_lowercase()) {
                vocab.push(title);
            }
        }
        let term_folded = fold_chars("reprot");
        let mut best: Vec<(usize, String, usize, &str)> = vocab
            .iter()
            .enumerate()
            .filter_map(|(i, w)| {
                edit_distance_at_most(&term_folded, &fold_chars(w), 2)
                    .filter(|d| *d > 0)
                    .map(|d| (d, w.to_lowercase(), i, *w))
            })
            .collect();
        best.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then(a.2.cmp(&b.2))
        });
        let want: Vec<String> = best
            .iter()
            .take(3)
            .map(|(_, _, _, w)| w.to_string())
            .collect();
        assert_eq!(got, want);
        assert_eq!(got.len(), 3);
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;

    #[test]
    fn verbatim_terms_are_skipped_case_insensitively() {
        let titles = ["Terminal", "Quarterly report.pdf"];
        assert!(suggest_corrections("terminal", &titles).is_empty());
        assert!(suggest_corrections("TERMINAL", &titles).is_empty());
        // A verbatim term is left alone while its neighbour
        // is still corrected in place.
        let s = suggest_corrections("terminal reprot", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "terminal report");
        assert_eq!(s[0].mistyped, "reprot");
    }

    #[test]
    fn suggestion_ordering_distance_then_folded_query() {
        // Within one term: equal distances order by the
        // folded correction, spelling preserved.
        let titles = ["Cats", "Cata", "Catb"];
        let s = suggest_corrections("catx", &titles);
        let queries: Vec<&str> = s.iter().map(|x| x.query.as_str()).collect();
        assert_eq!(queries, ["Cata", "Catb", "Cats"]);
        assert!(s.iter().all(|x| x.distance == 1));

        // Across terms: the closer correction leads even
        // when its term comes second in the query.
        let titles = ["Terminal", "Quarterly report.pdf"];
        let s = suggest_corrections("reprot terminl", &titles);
        let queries: Vec<&str> = s.iter().map(|x| x.query.as_str()).collect();
        assert_eq!(queries, ["reprot Terminal", "report terminl"]);
        assert_eq!(s[0].distance, 1);
        assert_eq!(s[1].distance, 2);
    }
}
