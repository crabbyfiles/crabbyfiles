//! Proof round 32 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof31 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    fn assert_fast(t: Instant, what: &str) {
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "{what} took {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn proof32_guides_rust_lifetime_not_string() {
        use crate::guides::bracket_pairs;
        use crate::Language;
        // The first `'` of a lifetime opened a "string" that
        // swallowed the parameter list: `(` got no mark and
        // `)` was reported unmatched.
        let (marks, _) = bracket_pairs("fn f<'a>(x: &'a str) {}", Language::Rust);
        assert!(
            marks.iter().any(|m| m.offset == 8 && m.partner == Some(19)),
            "{marks:?}"
        );
        // Guard: a real char literal still masks its contents.
        let (marks, _) = bracket_pairs("let c = '('; f()", Language::Rust);
        assert!(
            marks.iter().all(|m| m.offset != 9),
            "char literal bracket marked: {marks:?}"
        );
    }

    #[test]
    fn proof32_heading_thematic_break_not_setext_title() {
        use crate::heading_ops::parse_headings;
        // `---` after a blank line is a thematic break; the
        // following `===` promoted it to a level-1 heading
        // titled "---".
        assert!(parse_headings("para\n\n---\n===\n").is_empty());
        // Guard: a real setext heading still parses.
        let headings = parse_headings("Title\n===\n");
        assert_eq!(headings.len(), 1);
        assert_eq!(headings[0].title, "Title");
    }

    #[test]
    fn proof32_brackets_repair_counts_after_truncate() {
        use crate::brackets::{repair, DiagnoseOptions, RepairStrategy};
        // The `([)]` mismatch truncates the planner stack
        // without decrementing the per-kind counts, so the
        // square count stays positive and every stray `]`
        // rescans the 4,096-deep stack (proof25's quadratic,
        // back through the mismatch path).
        let text = format!("([)]{}{}", "(".repeat(4096), "]".repeat(500_000));
        let t = Instant::now();
        let _ = repair(
            &text,
            &DiagnoseOptions::default(),
            RepairStrategy::InsertClosers,
        );
        assert_fast(t, "brackets repair mismatch flood");
    }

    #[test]
    fn proof32_adjust_number_exponent_digit_untouched() {
        use crate::Document;
        use std::path::PathBuf;
        // Scientific notation is not a documented adjustable
        // form; the exponent digit was treated as a standalone
        // token and 1e-5 became 1e-6.
        let mut d = Document::from_path(PathBuf::from("t.rs"), "1e-5".to_string());
        d.anchor = 0;
        d.cursor = 4;
        assert_eq!(d.adjust_number(1), 0);
        assert_eq!(d.text, "1e-5");
        // Guard: an ordinary integer still adjusts.
        let mut d = Document::from_path(PathBuf::from("t.rs"), "x = 41".to_string());
        d.anchor = 6;
        d.cursor = 6;
        assert_eq!(d.adjust_number(1), 1);
        assert_eq!(d.text, "x = 42");
    }

    #[test]
    fn proof32_column_caret_inside_wide_char_extracts_nothing() {
        use crate::column::ColumnSelection;
        // A zero-width caret block at visual column 1 (inside
        // the wide scalar spanning columns 0..2) extracted and
        // deleted the whole character: is_caret() disagreed
        // with the byte range.
        let sel = ColumnSelection::new(0, 1, 0, 1, 4);
        assert!(sel.normalized().is_caret());
        assert_eq!(sel.extract("你\n").unwrap(), "");
        assert_eq!(sel.delete("你\n").unwrap(), "你\n");
        // Same inside a tab expansion.
        let sel = ColumnSelection::new(0, 2, 0, 2, 4);
        assert_eq!(sel.extract("\tx\n").unwrap(), "");
        assert_eq!(sel.delete("\tx\n").unwrap(), "\tx\n");
        // Guard: a real block over the wide char still works.
        let sel = ColumnSelection::new(0, 0, 0, 2, 4);
        assert_eq!(sel.extract("你\n").unwrap(), "你");
    }

    #[test]
    fn proof32_textobjects_shrink_clamps_hostile_range() {
        use crate::textobjects::SelectionHistory;
        // expand() clamped the hostile range for computing the
        // next rung but remembered it verbatim; shrink()
        // handed back offsets outside the document.
        let text = "hello world";
        let mut history = SelectionHistory::new();
        assert_eq!(history.expand(text, (999, 1000)), Some((6, 11)));
        assert_eq!(history.shrink(), Some((11, 11)));
    }

    #[test]
    fn proof32_multicursor_vertical_absorbed_reports_false() {
        use crate::multicursor::MultiCursor;
        use crate::Document;
        use std::path::PathBuf;
        // The spawned caret lands inside the existing
        // multi-line selection and is absorbed by
        // normalisation, but the call reported success.
        let mut d = Document::from_path(PathBuf::from("t.rs"), "a\nb\nc\n".to_string());
        d.anchor = 0;
        d.cursor = 4;
        let mut mc = MultiCursor::from_doc(&d);
        assert!(!mc.add_cursor_vertical(&mut d, -1));
        assert_eq!(mc.count(), 1);
    }

    #[test]
    fn proof32_folding_four_backtick_fence() {
        use crate::folding::compute_folds;
        use crate::Document;
        use std::path::PathBuf;
        // The heading fold scanner stored the fence as the
        // fixed string "```", so a three-backtick line closed
        // a four-backtick fence and `# Code` folded as a real
        // heading.
        let text = "# Real\n````\n```\n# Code\n````\nbody\n";
        let d = Document::from_path(PathBuf::from("a.md"), text.to_string());
        let folds = compute_folds(&d);
        assert!(
            folds.iter().all(|f| f.start_line != 3),
            "fenced heading folded: {folds:?}"
        );
    }

    #[test]
    fn proof32_prose_reflow_keeps_setext_heading() {
        use crate::prose::{reflow_text, WrapMode};
        // ATX headings survive reflow; a setext heading was
        // gathered as paragraph words ("Title ===").
        let text = "Title\n===\n\nBody text here.\n";
        assert_eq!(reflow_text(text, 20, WrapMode::Greedy), text);
        let text = "Title\n---\n\nBody text here.\n";
        assert_eq!(reflow_text(text, 20, WrapMode::Greedy), text);
    }

    #[test]
    fn proof32_fuzzy_impossible_candidates_do_not_starve_budget() {
        use crate::fuzzy::fuzzy_rank;
        // Candidates shorter than the query cannot match and
        // run no DP, but were charged full DP cells: 313 of
        // them exhausted the budget and the exact match after
        // them was never considered.
        let query = "a".repeat(128);
        let mut candidates = vec!["a".repeat(100); 313];
        candidates.push(query.clone());
        let ranked = fuzzy_rank(&query, &candidates, 10);
        assert_eq!(ranked.first().map(|(i, _)| *i), Some(313));
    }

    #[test]
    fn proof32_heading_shift_zero_delta_validates_target() {
        use crate::heading_ops::shift_section_level;
        // delta == 0 returned success before validating the
        // heading line, unlike every non-zero delta.
        assert!(shift_section_level("no headings\n", 99, 0).is_none());
        // Guard: delta 0 on a real heading is a no-op success.
        assert_eq!(
            shift_section_level("# Title\n", 0, 0),
            Some(("# Title\n".to_string(), 0))
        );
    }

    #[test]
    fn proof32_a11y_link_truncation_not_clean() {
        // The 2,001st link ("click here", a vague-text issue)
        // past the stored-links cap set links.truncated, but
        // the a11y report never propagated it and claimed
        // clean.
        let mut text = "[a](https://example.com) ".repeat(2000);
        text.push_str("[click here](https://example.com)");
        let report = crate::a11y::audit_accessibility(&text);
        assert!(!report.is_clean(), "{report:?}");
        assert!(report.truncated, "{report:?}");
    }

    #[test]
    fn proof32_editorconfig_dot_directory_applies() {
        // "." is the natural spelling of the project-root
        // config directory for a relative target; it was
        // skipped entirely, silently reporting no settings.
        let s = crate::editorconfig::resolve_editorconfig(
            &[(".", "[*.rs]\nindent_size = 2")],
            "src/main.rs",
        )
        .unwrap();
        assert_eq!(s.indent_size, Some(2));
        // Guard: "./" spelling works the same way.
        let s = crate::editorconfig::resolve_editorconfig(
            &[("./", "[*.rs]\nindent_size = 3")],
            "src/main.rs",
        )
        .unwrap();
        assert_eq!(s.indent_size, Some(3));
    }

    #[test]
    fn proof32_keymap_emacs_typed_spaces_kept() {
        use crate::keymap::{plan_emacs, PlannedAction};
        // Bare word tokens are typed text; the space between
        // them was silently dropped ("helloworld").
        let plan = plan_emacs("hello world").unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::InsertText("hello world".to_string())]
        );
    }

    #[test]
    fn proof32_concordance_sentence_count_no_phantoms() {
        use crate::concordance::tokenize;
        // Every terminal '.' created a phantom following
        // sentence; leading punctuation shifted the first
        // token's sentence index.
        assert_eq!(tokenize("Hello.", true).sentences, 1);
        assert_eq!(tokenize("Hello...", true).sentences, 1);
        assert_eq!(tokenize("... hello", true).sentences, 1);
        // Guard: two real sentences still count as two.
        assert_eq!(tokenize("One. Two.", true).sentences, 2);
    }

    #[test]
    fn proof32_annotations_unicode_glued_marker_not_whole_word() {
        use crate::annotations::{scan_annotations, AnnotationOptions};
        // Byte-based word runs treated the UTF-8 bytes of `é`
        // as a boundary, so glued markers counted as whole
        // words.
        let r = scan_annotations("// éTODO: x", &AnnotationOptions::default());
        assert!(r.annotations.is_empty(), "{r:?}");
        let r = scan_annotations("// TODOé: x", &AnnotationOptions::default());
        assert!(r.annotations.is_empty(), "{r:?}");
        // Guard: a real marker still scans.
        let r = scan_annotations("// TODO: x", &AnnotationOptions::default());
        assert_eq!(r.annotations.len(), 1);
    }

    #[test]
    fn proof32_links_footnote_tail_column() {
        // The footnote tail scan restarted the column cache,
        // so `col` was relative to the tail while `start` was
        // absolute: inconsistent coordinates in one struct.
        let report = crate::links::audit_links("[^a]: see [x](https://example.com)");
        let link = &report.links[0];
        assert_eq!(link.start, 10);
        assert_eq!(link.col, 11);
    }

    #[test]
    fn proof32_a11y_verbalize_token_boundaries() {
        use crate::a11y::{verbalize, AnnounceOptions};
        // Adjacent spoken tokens glued together: number+unit
        // is the common screen-reader case.
        assert_eq!(verbalize("5kg", &AnnounceOptions::default()), "five kg");
        assert_eq!(verbalize("kg5", &AnnounceOptions::default()), "kg five");
    }

    #[test]
    fn proof32_macros_word_move_escapes_punctuation() {
        use crate::macros::{apply_events, MacroEvent, MacroMove};
        // WordRight on '.' moved zero columns (neither the
        // word loop nor the whitespace loop advances), so a
        // macro could never escape punctuation.
        let out = apply_events(
            "a. b",
            1,
            &[MacroEvent::Move {
                kind: MacroMove::WordRight,
                count: 1,
            }],
        )
        .unwrap();
        assert!(out.caret > 1, "caret stuck at {}", out.caret);
        let out = apply_events(
            "a. b",
            2,
            &[MacroEvent::Move {
                kind: MacroMove::WordLeft,
                count: 1,
            }],
        )
        .unwrap();
        assert!(out.caret < 2, "caret stuck at {}", out.caret);
    }

    #[test]
    fn proof32_semantic_tokens_exponent_and_range() {
        use crate::semantic_tokens::classify;
        // `1e-5` split into number/operator/number and the
        // range `1..2` merged into one number token.
        let text = "let x = 1e-5;";
        let toks = classify(text);
        let numbers: Vec<&str> = toks
            .iter()
            .filter(|t| t.type_name() == "number")
            .map(|t| &text[t.byte_start..t.byte_start + t.len as usize])
            .collect();
        assert_eq!(numbers, vec!["1e-5"], "{toks:?}");
        let text = "let x = 1..2;";
        let toks = classify(text);
        let numbers: Vec<&str> = toks
            .iter()
            .filter(|t| t.type_name() == "number")
            .map(|t| &text[t.byte_start..t.byte_start + t.len as usize])
            .collect();
        assert_eq!(numbers, vec!["1", "2"], "{toks:?}");
    }

    #[test]
    fn proof32_cbor_strict_decoder_bytewise_key_order() {
        use crate::leap19::{cbor_decode_with, CborOptions};
        // {1000: 2, "a": 1} in core deterministic encoding:
        // keys 19 03 e8 and 61 61 compare bytewise (19 < 61).
        // The strict decoder still used RFC 7049 length-first
        // order and rejected the crate's own canonical output.
        let bytes = [0xa2, 0x19, 0x03, 0xe8, 0x02, 0x61, 0x61, 0x01];
        assert!(
            cbor_decode_with(
                &bytes,
                CborOptions {
                    strict_canonical: true
                }
            )
            .is_ok(),
            "canonical bytewise order rejected"
        );
        // Guard: the reverse (non-canonical) order is refused.
        let bytes = [0xa2, 0x61, 0x61, 0x01, 0x19, 0x03, 0xe8, 0x02];
        assert!(
            cbor_decode_with(
                &bytes,
                CborOptions {
                    strict_canonical: true
                }
            )
            .is_err(),
            "non-canonical order accepted"
        );
    }

    #[test]
    fn proof32_yaml_quoted_scalar_trailing_junk() {
        // After a quoted scalar only separation space, a
        // comment, or node end may follow; the junk was
        // absorbed into the value.
        assert!(crate::leap18::parse_yaml("a: 'x' junk'\n").is_err());
        assert!(crate::leap18::parse_yaml("a: \"x\" junk\"\n").is_err());
        // Guard: quoted scalar with a comment still parses.
        assert!(crate::leap18::parse_yaml("a: 'x' # ok\n").is_ok());
    }

    #[test]
    fn proof32_xml_long_leading_zero_char_ref_dom() {
        use crate::leap18::{parse_xml, XmlNode};
        // The DOM parser searched for ';' only within 12
        // bytes; the structured checker already accepted long
        // leading-zero char refs (proof29). Entry points must
        // agree on valid input.
        let doc = parse_xml("<r>&#000000000065;</r>").unwrap();
        assert_eq!(doc.children, vec![XmlNode::Text("A".to_string())]);
    }

    #[test]
    fn proof32_toml_inline_table_not_extended_by_dotted_key() {
        // Inline tables are self-contained: `a.c` adds a key
        // to the inline table {b = 1} from outside its braces.
        assert!(crate::leap18::parse_toml("x = {a = {b = 1}, a.c = 2}\n").is_err());
        // Guard: dotted-created tables may be extended by
        // sibling dotted keys (proof28).
        assert!(crate::leap18::parse_toml("x = {a.b = 1, a.c = 2}\n").is_ok());
    }

    #[test]
    fn proof32_uri_forged_double_slash_path() {
        use crate::leap17::{serialize_uri, validate_uri, Uri};
        // No authority + path "//evil.com/x" serialised to
        // "http://evil.com/x", which reparses with an
        // authority: a silent structural round-trip change.
        let uri = Uri {
            scheme: Some("http".to_string()),
            authority: None,
            path: "//evil.com/x".to_string(),
            query: None,
            fragment: None,
        };
        assert!(validate_uri(&uri).is_err());
        assert!(serialize_uri(&uri).is_err());
    }

    #[test]
    fn proof32_yaml_flow_empty_entry_rejected() {
        // Empty flow entries were silently skipped, dropping
        // an entry position.
        assert!(crate::leap18::parse_yaml("a: [1,,2]\n").is_err());
        assert!(crate::leap18::parse_yaml("a: {x: 1,, y: 2}\n").is_err());
        // Guard: ordinary flow collections still parse.
        assert!(crate::leap18::parse_yaml("a: [1, 2]\n").is_ok());
    }

    #[test]
    fn proof32_check_schema_huge_finite_bound() {
        // 1e999 is a valid JSON number and a valid `minimum`;
        // the validator handles it exactly, but check_schema
        // used as_f64() and flagged it "must be a number".
        let schema = crate::leap17::parse_json(r#"{"minimum":1e999}"#).unwrap();
        assert!(
            crate::leap23_schema::check_schema(&schema).is_empty(),
            "{:?}",
            crate::leap23_schema::check_schema(&schema)
        );
        // Guard: a non-number minimum is still flagged.
        let schema = crate::leap17::parse_json(r#"{"minimum":"x"}"#).unwrap();
        assert!(!crate::leap23_schema::check_schema(&schema).is_empty());
    }

    #[test]
    fn proof32_semver_range_operator_space() {
        use crate::leap16::{parse_range, parse_version};
        // node-semver permits whitespace between a comparator
        // operator and its version.
        let range = parse_range(">= 1.2.3 < 2.0.0").unwrap();
        assert!(range.satisfies(&parse_version("1.5.0").unwrap()));
        assert!(!range.satisfies(&parse_version("2.0.0").unwrap()));
    }
}
