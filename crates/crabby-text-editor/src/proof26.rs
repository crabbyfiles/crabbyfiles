//! Proof round 26 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof25 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof26_histogram_trailing_newline_and_lone_cr() {
        use crate::histogram::similarity;
        // Trailing-newline state was discarded and a final
        // unterminated CR stripped as if CRLF, so different
        // texts scored identical.
        assert!(similarity("a", "a\n") < 1.0);
        assert!(similarity("a\r", "a") < 1.0);
        assert!(similarity("a\r\nb", "a\nb") < 1.0 || similarity("a", "a\n") < 1.0);
        // Guard: identical stays 1.0.
        assert_eq!(similarity("a\n", "a\n"), 1.0);
    }

    #[test]
    fn proof26_bidi_level_cap_and_overflow_count() {
        use crate::bidi::{resolve_levels, MAX_LEVEL};
        // 63 RLEs reach explicit level 125; implicit
        // resolution then pushed the Latin char to 126.
        let text = format!("{}a", "\u{202b}".repeat(63));
        let (levels, report) = resolve_levels(&text, None);
        assert!(report.max_level <= MAX_LEVEL, "max {}", report.max_level);
        assert!(levels.iter().all(|&(_, l)| l <= MAX_LEVEL));
        // Overflow embeddings were erased by matching PDFs:
        // the report claimed none ever overflowed.
        let text2 = format!("{}{}", "\u{202b}".repeat(200), "\u{202c}".repeat(200));
        let (_, report2) = resolve_levels(&text2, None);
        assert!(report2.overflow_embeddings > 0);
    }

    #[test]
    fn proof26_column_replace_absurd_column_refused() {
        use crate::column::ColumnSelection;
        // insert_each_line refused usize::MAX columns but
        // replace silently relocated them to end-of-line.
        let sel = ColumnSelection::new(0, usize::MAX, 1, usize::MAX, 4);
        assert!(sel.replace("a\nb", "X\nY").is_err());
    }

    #[test]
    fn proof26_column_insert_crlf_not_split() {
        use crate::column::ColumnSelection;
        // Insertion landed between CR and LF, corrupting
        // the line ending.
        let sel = ColumnSelection::new(0, 2, 0, 2, 4);
        let out = sel.insert_each_line("a\r\nb\r\n", "X").unwrap();
        assert_eq!(out, "a X\r\nb\r\n");
    }

    #[test]
    fn proof26_emmet_duplicate_attr_after_numbering() {
        use crate::emmet::expand;
        // Duplicate check compared unsubstituted names, so
        // data-$ and data-1 both rendered data-1.
        assert!(expand("div[data-$=a][data-1=b]").is_err());
        // Guard: distinct numbered attrs still expand.
        assert!(expand("div[data-$=a][data-x=b]").is_ok());
    }

    #[test]
    fn proof26_emmet_numbering_only_tag_refused() {
        use crate::emmet::expand;
        // "$" as whole tag rendered <1></1>.
        assert!(expand("$").is_err());
        assert!(expand("$$").is_err());
        // Guard: numbering suffix on a real tag works.
        assert!(expand("li$*2").is_ok());
    }

    #[test]
    fn proof26_conflicts_eof_resolution_keeps_newline() {
        use crate::conflicts::{resolve_all_conflicts, Resolution};
        // Empty ours section at EOF: the newline terminating
        // "before" was lost.
        let text = "before\n<<<<<<< HEAD\n=======\ntheirs\n>>>>>>> x";
        let (out, _) = resolve_all_conflicts(text, Resolution::Ours).unwrap();
        assert_eq!(out, "before\n");
    }

    #[test]
    fn proof26_annotations_due_word_boundary_and_junk() {
        use crate::annotations::{scan_annotations, AnnotationOptions};
        // "overdue:" contains "due:"; trailing junk after
        // the date was silently ignored.
        let r = scan_annotations("// TODO: overdue:2026-01-01", &AnnotationOptions::default());
        assert_eq!(r.annotations.len(), 1);
        assert_eq!(r.annotations[0].due, None);
        let r2 = scan_annotations("// TODO: due:2026-01-01junk", &AnnotationOptions::default());
        assert_eq!(r2.annotations[0].due, None);
        assert!(!r2.diagnostics.is_empty(), "junk due needs diagnostic");
        // Guard: a clean due date still parses.
        let r3 = scan_annotations("// TODO: due:2026-01-01", &AnnotationOptions::default());
        assert!(r3.annotations[0].due.is_some());
    }

    #[test]
    fn proof26_a11y_verbalize_negative_and_fraction() {
        use crate::a11y::{verbalize, AnnounceOptions};
        // "-5" spoke as "five" (sign dropped); ".5" as "five".
        let opts = AnnounceOptions::default();
        assert_eq!(verbalize("-5 degrees", &opts), "minus five degrees");
        assert!(
            verbalize(".5 degrees", &opts).contains("point"),
            "got: {}",
            verbalize(".5 degrees", &opts)
        );
    }

    #[test]
    fn proof26_a11y_checkbox_state_spoken() {
        use crate::a11y::{reading_order, AnnounceOptions};
        // Checked and unchecked tasks spoke identically.
        let blocks = reading_order("- [ ] ship\n- [x] ship", &AnnounceOptions::default());
        assert_eq!(blocks.len(), 2);
        assert_ne!(blocks[0].spoken, blocks[1].spoken);
        assert!(
            blocks[0].spoken.contains("unchecked"),
            "{}",
            blocks[0].spoken
        );
        assert!(blocks[1].spoken.contains("checked"), "{}", blocks[1].spoken);
        assert!(!blocks[1].spoken.contains("unchecked"));
    }

    #[test]
    fn proof26_fuzzy_overcap_candidates_do_not_burn_budget() {
        use crate::fuzzy::fuzzy_rank;
        // Over-cap candidates perform no DP but were charged
        // DP cells, starving a later exact match.
        let query = "a".repeat(128);
        let mut cands: Vec<String> = (0..31).map(|_| "b".repeat(1025)).collect();
        cands.push(query.clone());
        let ranked = fuzzy_rank(&query, &cands, 10);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].0, 31);
    }

    #[test]
    fn proof26_autopair_forged_plan_kind_refused() {
        use crate::autopair::{apply_plan, PlanKind, TypingPlan};
        // TypeOver is documented as leaving text unchanged;
        // a forged plan deleted the whole document.
        let forged = TypingPlan {
            replace: (0, 5),
            insert: "x".to_string(),
            caret: 1,
            anchor: 1,
            kind: PlanKind::TypeOver,
        };
        assert!(apply_plan("hello", &forged).is_none());
    }

    #[test]
    fn proof26_increment_signed_number() {
        use crate::multi_plan::{apply_plan, plan_increment};
        // Caret after '-' incremented the magnitude: -5 + 1
        // produced -6.
        let plan = plan_increment("-5", &[(1, 1)], 1);
        assert_eq!(apply_plan("-5", &plan).unwrap(), "-4");
        let plan2 = plan_increment("+5", &[(1, 2)], -10);
        assert_eq!(apply_plan("+5", &plan2).unwrap(), "-5");
        // Guard: unsigned still works; a-b is not signed.
        let plan3 = plan_increment("a-5", &[(2, 2)], 1);
        assert_eq!(apply_plan("a-5", &plan3).unwrap(), "a-6");
    }

    #[test]
    fn proof26_plan_case_final_sigma() {
        use crate::multi_plan::{apply_plan, plan_case, CaseTransform};
        // Char-by-char lowercase lost Greek final sigma.
        let plan = plan_case("ΟΣ", &[(0, 4)], CaseTransform::Lower);
        assert_eq!(apply_plan("ΟΣ", &plan).unwrap(), "ος");
    }

    #[test]
    fn proof26_spell_ignored_do_not_starve_findings() {
        use crate::spell::{Dictionary, UserDictionary};
        // 500 ignored findings filled the cap before the
        // ignore filter ran; the real misspelling vanished.
        let mut user = UserDictionary::new();
        assert!(user.ignore("teh"));
        let text = format!("{}zzzzz", "teh ".repeat(500));
        let report = user.check(&text, &Dictionary::builtin());
        assert!(
            report.misspellings.iter().any(|m| m.word == "zzzzz"),
            "misspellings: {:?}",
            report.misspellings.len()
        );
    }

    #[test]
    fn proof26_textobject_inner_opener_selects_its_pair() {
        use crate::textobjects::{text_object, Scope, TextObjectKind};
        // Caret on inner '(' selected the outer pair.
        assert_eq!(
            text_object("((x))", 1, TextObjectKind::Paren, Scope::Inner),
            Some((2, 3))
        );
        assert_eq!(
            text_object("((x))", 1, TextObjectKind::Paren, Scope::Around),
            Some((1, 4))
        );
    }

    #[test]
    fn proof26_macro_end_trailing_junk_refused() {
        use crate::macros::MacroLibrary;
        assert!(MacroLibrary::from_text("crabby-macro 1\nmacro a\nend junk\n").is_err());
        // Guard: clean library parses.
        assert!(MacroLibrary::from_text("crabby-macro 1\nmacro a\nend\n").is_ok());
    }

    #[test]
    fn proof26_macro_coalesced_zero_count_refused() {
        use crate::macros::{MacroEvent, MacroRecorder};
        // Zero-count validation was bypassed when the event
        // coalesced with the previous one.
        let mut rec = MacroRecorder::new();
        rec.start("m").unwrap();
        assert!(rec.record(MacroEvent::DeleteBackward(1)).unwrap());
        assert!(rec.record(MacroEvent::DeleteBackward(0)).is_err());
        let mut rec2 = MacroRecorder::new();
        rec2.start("m").unwrap();
        assert!(rec2.record(MacroEvent::DeleteForward(1)).unwrap());
        assert!(rec2.record(MacroEvent::DeleteForward(0)).is_err());
    }

    #[test]
    fn proof26_locale_punctuation_only_suffix_refused() {
        use crate::strings::parse_supported_locale;
        assert_eq!(parse_supported_locale("fr.-"), None);
        assert_eq!(parse_supported_locale("fr@_"), None);
        assert_eq!(parse_supported_locale("fr.--"), None);
        assert_eq!(parse_supported_locale("de@-"), None);
        // Guards.
        assert_eq!(parse_supported_locale("fr.UTF-8"), Some("fr"));
        assert_eq!(parse_supported_locale("de@euro"), Some("de"));
    }

    #[test]
    fn proof26_unicode_confusable_counts_exact() {
        use crate::unicode_audit::audit_unicode;
        // Two Cyrillic а in one word counted once, despite
        // "counts are exact".
        let audit = audit_unicode("p\u{430}yp\u{430}l");
        assert_eq!(audit.high, 2);
        assert_eq!(audit.total_findings, 2);
    }

    #[test]
    fn proof26_largefile_window_clamped_to_indexed_bytes() {
        use crate::largefile::LineIndex;
        // A longer mismatched buffer fabricated line content
        // beyond the indexed bytes.
        let index = LineIndex::build(b"a\n");
        assert_eq!(index.window(b"a\nZZZZ", 0, 10), vec![(0, 0, 1), (1, 2, 2)]);
        assert_eq!(index.line_range(b"a\nZZZZ", 1), (2, 2));
    }

    #[test]
    fn proof26_piecetable_compact_reclaims_deleted_original() {
        use crate::piecetable::PieceTable;
        // Delete-all + compact retained the whole original.
        let text = "x".repeat(100_000);
        let mut table = PieceTable::from_text(&text).unwrap();
        table.delete(0, text.len());
        table.compact();
        assert_eq!(table.stats().len_bytes, 0);
        assert!(
            table.stats().retained_bytes < 1024,
            "retained {}",
            table.stats().retained_bytes
        );
    }

    #[test]
    fn proof26_grammar_dollar_terminal_refused() {
        use crate::leap23_grammar::Grammar;
        // "$" is the LL(1) end marker; as a user terminal
        // empty input falsely parsed and ["$"] failed.
        assert!(Grammar::parse_bnf("S ::= '$';").is_err());
    }

    #[test]
    fn proof26_grammar_epsilon_mixed_refused() {
        use crate::leap23_grammar::Grammar;
        // Epsilon beside other symbols was silently dropped.
        assert!(Grammar::parse_bnf("S ::= ε 'a';").is_err());
        assert!(Grammar::parse_bnf("S ::= 'a' ε 'b';").is_err());
        assert!(Grammar::parse_bnf("S ::= '' 'a';").is_err());
        // Guard: sole epsilon alternative still parses.
        assert!(Grammar::parse_bnf("S ::= ε;").is_ok());
    }

    #[test]
    fn proof26_glob_globstar_respects_dot_rule() {
        use crate::leap17::glob_match;
        // ** consumed leading-dot segments the dot rule
        // protects from * / ? / classes.
        assert_eq!(glob_match("**", ".hidden"), Ok(false));
        assert_eq!(glob_match("**/*.txt", ".hidden/x.txt"), Ok(false));
        // Guards: explicit dot and ordinary paths match.
        assert_eq!(glob_match("**", "visible"), Ok(true));
        assert_eq!(glob_match(".hidden", ".hidden"), Ok(true));
        assert_eq!(glob_match("**/*.txt", "a/b.txt"), Ok(true));
    }

    #[test]
    fn proof26_uri_ipv6_embedded_ipv4_last_only() {
        use crate::leap17::parse_uri;
        assert!(parse_uri("http://[::1.2.3.4:5]/").is_err());
        assert!(parse_uri("http://[1.2.3.4:5:6:7:8:9:10]/").is_err());
        // Guard: trailing embedded IPv4 is valid.
        assert!(parse_uri("http://[::ffff:1.2.3.4]/").is_ok());
    }

    #[test]
    fn proof26_rrule_yearly_bymonthday_all_months() {
        use crate::leap18::{expand_rrule, parse_rrule, CivilDate, CivilDateTime, CivilTime};
        // YEARLY;BYMONTHDAY=1 without BYMONTH expanded only
        // in DTSTART's month (RFC 5545: every month).
        let start = CivilDateTime {
            date: CivilDate::new(2026, 1, 15).unwrap(),
            time: CivilTime {
                hour: 9,
                minute: 0,
                second: 0,
                nanos: 0,
            },
            offset_minutes: None,
        };
        let rule = parse_rrule("FREQ=YEARLY;BYMONTHDAY=1").unwrap();
        let out = expand_rrule(start, &rule, 4).unwrap();
        let dates: Vec<(i32, u32, u32)> = out
            .iter()
            .map(|d| (d.date.year, d.date.month, d.date.day))
            .collect();
        assert_eq!(
            dates,
            vec![(2026, 1, 15), (2026, 2, 1), (2026, 3, 1), (2026, 4, 1)]
        );
    }

    #[test]
    fn proof26_yaml_document_end_string_round_trips() {
        use crate::leap17::JsonValue;
        use crate::leap18::{emit_yaml, parse_yaml};
        // Root "..." emitted unquoted and parsed back Null.
        let v = JsonValue::String("...".to_string());
        let emitted = emit_yaml(&v).unwrap();
        assert_eq!(parse_yaml(&emitted).unwrap(), v);
    }

    #[test]
    fn proof26_xml_reserved_pi_and_doctype() {
        use crate::leap18::parse_xml;
        // Reserved <?xml target anywhere but a well-formed
        // declaration at offset 0; duplicate/mismatched
        // DOCTYPE.
        assert!(parse_xml("<?xml version=banana?><root/>").is_err());
        assert!(parse_xml("<!--c--><?xml version=\"1.0\"?><root/>").is_err());
        assert!(parse_xml("<root><?xml v?></root>").is_err());
        assert!(parse_xml("<!DOCTYPE other><root/>").is_err());
        assert!(parse_xml("<!DOCTYPE root><!DOCTYPE root><root/>").is_err());
        // Guards: proper declaration / matching doctype.
        assert!(parse_xml("<?xml version=\"1.0\"?><root/>").is_ok());
        assert!(parse_xml("<!DOCTYPE root><root/>").is_ok());
    }

    #[test]
    fn proof26_dotenv_quoted_trailing_junk_diagnosed() {
        use crate::leap17::parse_dotenv;
        // Quoted value + junk kept quotes / absorbed junk
        // with no diagnostic.
        for text in ["A=\"x\"junk\n", "A='x'junk'\n"] {
            let d = parse_dotenv(text);
            assert!(!d.diagnostics.is_empty(), "no diagnostic for {text:?}");
        }
        // Guard: quoted value + comment is clean.
        let d = parse_dotenv("A=\"x\" # comment\n");
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        assert_eq!(d.entries[0].value, "x");
    }

    #[test]
    fn proof26_bpe_duplicate_merges_refused() {
        use crate::leap23::BpeModel;
        // Duplicate merge pair created an unreachable token.
        assert!(BpeModel::load("LEAP23-BPE-1\nmerges 2\n97 98\n97 98\n").is_err());
        // Guard: distinct merges load.
        assert!(BpeModel::load("LEAP23-BPE-1\nmerges 2\n97 98\n256 99\n").is_ok());
    }

    #[test]
    fn proof26_mime_empty_header_block_body() {
        use crate::leap19::parse_multipart;
        // Zero-header part kept the blank line in its body.
        let parts = parse_multipart(b"--b\r\n\r\nhello\r\n--b--\r\n", "b").unwrap();
        assert_eq!(parts.len(), 1);
        assert!(parts[0].headers.is_empty());
        assert_eq!(parts[0].body, b"hello");
    }

    #[test]
    fn proof26_msgpack_timestamp_nanos_validated() {
        use crate::leap20::{msgpack_decode, msgpack_encode, MsgValue};
        // 12-byte timestamp with nanos == 1e9 decoded fine
        // though the constructor refuses it; encode emitted
        // ext -1 shapes its own decoder rejects.
        let bytes: [u8; 15] = [
            0xc7, 0x0c, 0xff, 0x3b, 0x9a, 0xca, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(msgpack_decode(&bytes).is_err());
        assert!(msgpack_encode(&MsgValue::Ext(-1, vec![0; 5])).is_err());
        // Guard: valid timestamp round-trips via constructor
        // if present in bytes (nanos 0, secs 0).
        let ok: [u8; 15] = [0xc7, 0x0c, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(msgpack_decode(&ok).is_ok());
    }

    #[test]
    fn proof26_search_same_term_two_fields() {
        use crate::leap21::{IndexDocument, SearchIndex, SearchOptions};
        // title:rust body:rust kept only the first field;
        // a body-only match vanished (order-dependent).
        let index = SearchIndex::build(&[IndexDocument::new("d", "other", "rust")]).unwrap();
        let hits = index
            .search_text("title:rust body:rust", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        let hits2 = index
            .search_text("body:rust title:rust", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits2.len(), 1);
    }
}
