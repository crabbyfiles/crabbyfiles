//! Proof round 27 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof26 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof27_css_part_and_host_specificity() {
        use crate::leap16::{specificity, Specificity};
        // ::part(foo) is one pseudo-element; its identifier
        // argument adds nothing. :host()/:host-context() add
        // their compound argument on top of the pseudo-class.
        assert_eq!(
            specificity("::part(foo)").unwrap(),
            Specificity::new(0, 0, 1)
        );
        assert_eq!(
            specificity(":host(.active)").unwrap(),
            Specificity::new(0, 2, 0)
        );
        assert_eq!(
            specificity(":host-context(.dark)").unwrap(),
            Specificity::new(0, 2, 0)
        );
        // Guard: ::slotted() keeps argument specificity.
        assert_eq!(
            specificity("::slotted(.x)").unwrap(),
            Specificity::new(0, 1, 1)
        );
    }

    #[test]
    fn proof27_css_has_relative_selector_list() {
        use crate::leap16::{specificity, Specificity};
        // Every relative selector in a :has() list may lead
        // with a combinator, not just the first.
        for sel in [":has(> .a, > .b)", ":has(.a, > .b)", ":has(+ .a, ~ .b)"] {
            assert_eq!(
                specificity(sel).unwrap(),
                Specificity::new(0, 1, 0),
                "{sel}"
            );
        }
    }

    #[test]
    fn proof27_css_nth_whitespace_rules() {
        use crate::leap16::{specificity, Specificity};
        // Whitespace inside the An+B token is invalid; tabs
        // around `of` are valid whitespace.
        assert!(specificity(":nth-child(2 n)").is_err());
        assert_eq!(
            specificity(":nth-child(2n+1\tof\t.item)").unwrap(),
            Specificity::new(0, 2, 0)
        );
    }

    #[test]
    fn proof27_ngrams_vocab_cap_not_silent() {
        use crate::concordance::{ngrams, ConcordanceOptions};
        // Fill the n-gram vocabulary past its cap with
        // count-1 bigrams, then add the true leader. A
        // partial table presented as "most frequent" is
        // false-ready: refuse (empty) instead.
        let mut text = String::new();
        for i in 0..50_002usize {
            let mut n = i;
            let mut word = String::from("w");
            for _ in 0..4 {
                word.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
            }
            text.push_str(&word);
            text.push(' ');
        }
        for _ in 0..100 {
            text.push_str("zz yy ");
        }
        let opts = ConcordanceOptions {
            exclude_stopwords: false,
            ..ConcordanceOptions::default()
        };
        let out = ngrams(&text, 2, &opts, 10);
        assert!(
            out.is_empty() || out[0].text() == "zz yy",
            "partial ngram table presented as most frequent: {out:?}"
        );
    }

    #[test]
    fn proof27_group_tabs_over_cap_and_sentinels() {
        use crate::workspace::{group_tabs, DesiredTab, MAX_DESIRED_TABS};
        // Tabs past the cap silently vanished.
        let desired: Vec<DesiredTab> = (0..MAX_DESIRED_TABS + 1)
            .map(|i| DesiredTab {
                path: format!("/d{i}/f.txt"),
                ..DesiredTab::untitled(None)
            })
            .collect();
        let groups = group_tabs(&desired);
        let total: usize = groups.iter().map(|(_, v)| v.len()).sum();
        assert_eq!(total, MAX_DESIRED_TABS + 1);
        // A real "(untitled)" directory merged with the
        // untitled sentinel bucket.
        let desired = vec![
            DesiredTab::untitled(None),
            DesiredTab {
                path: "(untitled)/x.txt".into(),
                ..DesiredTab::untitled(None)
            },
        ];
        let groups = group_tabs(&desired);
        assert_eq!(groups.len(), 2, "{groups:?}");
        assert!(groups.iter().all(|(_, v)| v.len() == 1));
    }

    #[test]
    fn proof27_eviction_duplicate_pinned_path() {
        use crate::workspace::{eviction_plan, RememberedEntry};
        // Duplicate paths: evicting the unpinned copy by
        // path also evicts the pinned record for a
        // path-keyed caller.
        let entries = vec![
            RememberedEntry {
                path: "/a".into(),
                bytes: 10,
                last_used: 0,
                pinned: true,
            },
            RememberedEntry {
                path: "/a".into(),
                bytes: 10,
                last_used: 1,
                pinned: false,
            },
        ];
        let (evict, kept, kept_bytes) = eviction_plan(&entries, 1, 1_000);
        assert!(evict.is_empty(), "{evict:?}");
        assert_eq!(kept, 1);
        assert_eq!(kept_bytes, 10);
    }

    #[test]
    fn proof27_single_byte_audit_truncation_visible() {
        use crate::encoding_audit::{audit_single_byte, MAX_AUDIT_BYTES};
        // Over-cap input was indistinguishable from an exact
        // clean scan: reported bytes must be the true length.
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES];
        bytes.push(0x81);
        let audit = audit_single_byte(&bytes);
        assert_eq!(audit.bytes, MAX_AUDIT_BYTES + 1);
    }

    #[test]
    fn proof27_sticky_lines_bounded_capacity() {
        use crate::breadcrumbs::sticky_lines;
        use crate::folding::{FoldKind, FoldRange};
        // The returned vec retained capacity for every
        // enclosing fold, not just the pinned few.
        let folds: Vec<FoldRange> = (0..100_000)
            .map(|i| FoldRange {
                start_line: i,
                end_line: 200_000,
                level: i,
                kind: FoldKind::Brace,
                fingerprint: 1,
            })
            .collect();
        let out = sticky_lines(&folds, 150_000, 3);
        assert_eq!(out.len(), 3);
        assert!(out.capacity() <= 16, "capacity {}", out.capacity());
    }

    #[test]
    fn proof27_cron_step_day_fields_restrict() {
        use crate::leap16::parse_cron;
        // 2026-12-21 is a Monday (odd day), 2026-12-22 a
        // Tuesday (even day). */2 must restrict, not count
        // as unrestricted for the DOM/DOW rule.
        let mon = 1_797_811_200i64;
        let tue = 1_797_897_600i64;
        let dom = parse_cron("0 0 */2 * *").unwrap();
        assert!(dom.matches(mon));
        assert!(!dom.matches(tue));
        // DOW */2 = Sun/Tue/Thu/Sat: Monday must not match.
        let dow = parse_cron("0 0 * * */2").unwrap();
        assert!(!dow.matches(mon));
        assert!(dow.matches(tue));
    }

    #[test]
    fn proof27_max_satisfying_first_tie_wins() {
        use crate::leap16::{max_satisfying, parse_range, parse_version};
        // Build metadata does not break ties; the first
        // maximal version wins (documented contract).
        let versions = vec![
            parse_version("1.0.0+aaa").unwrap(),
            parse_version("1.0.0+bbb").unwrap(),
        ];
        let range = parse_range("*").unwrap();
        assert_eq!(max_satisfying(&versions, &range).unwrap().build, "aaa");
    }

    #[test]
    fn proof27_idna_reserved_xn_prefix_refused() {
        use crate::leap15::{idna_decode_label, idna_encode_label};
        // Encoding manufactured an A-label its own decoder
        // rejects.
        assert!(idna_encode_label("xn--a").is_err());
        assert!(idna_encode_label("XN--a").is_err());
        // Guard: a real A-label still decodes, plain ASCII
        // still encodes.
        assert!(idna_decode_label("xn--bcher-kva").is_ok());
        assert_eq!(idna_encode_label("example").unwrap(), "example");
    }

    #[test]
    fn proof27_json_bom_format_and_minify() {
        use crate::structured::{format_json, minify_json};
        // Sniff/validate accept a BOM; format/minify refused
        // the same file.
        let text = "\u{feff}{\"a\":1}";
        assert_eq!(minify_json(text, false).unwrap(), "{\"a\":1}");
        assert!(format_json(text, 2, false).unwrap().contains("\"a\""));
    }

    #[test]
    fn proof27_editorconfig_root_anchored_glob() {
        use crate::editorconfig::resolve_editorconfig;
        // A config at filesystem root: anchored patterns are
        // relative to "/", so src/*.rs matches /src/main.rs.
        let resolved =
            resolve_editorconfig(&[("/", "[src/*.rs]\nindent_size = 2\n")], "/src/main.rs")
                .unwrap();
        assert_eq!(resolved.indent_size, Some(2));
    }

    #[test]
    fn proof27_editorconfig_mixed_indent_visual_width() {
        use crate::editorconfig::{apply_editorconfig, EcIndentStyle, ResolvedSettings};
        // " \t" at tabstop 4 advances to column 4, not 5.
        let settings = ResolvedSettings {
            indent_style: Some(EcIndentStyle::Space),
            indent_size: Some(4),
            ..ResolvedSettings::default()
        };
        assert_eq!(apply_editorconfig(" \tx\n", &settings), "    x\n");
    }

    #[test]
    fn proof27_prose_crlf_lint_and_fix() {
        use crate::prose::{apply_style_fixes, lint_style, StyleOptions, StyleRule};
        // Trailing space before CRLF was missed by lint;
        // the fixer rewrote clean CRLF endings to LF and
        // counted them as fixes.
        let opts = StyleOptions::default();
        let report = lint_style("a \r\n", &opts);
        assert_eq!(report.count(StyleRule::TrailingWhitespace), 1);
        let (fixed, fixes) = apply_style_fixes("a\r\nb\r\n", &opts);
        assert_eq!(fixed, "a\r\nb\r\n");
        assert_eq!(fixes, 0);
    }

    #[test]
    fn proof27_prose_tab_indent_not_double_space() {
        use crate::prose::{apply_style_fixes, lint_style, StyleOptions, StyleRule};
        // Spaces after a tab indent are indentation, not an
        // interior double space.
        let opts = StyleOptions::default();
        let report = lint_style("\t  indented text\n", &opts);
        assert_eq!(report.count(StyleRule::DoubleSpace), 0);
        let (fixed, fixes) = apply_style_fixes("\t  indented text\n", &opts);
        assert_eq!(fixed, "\t  indented text\n");
        assert_eq!(fixes, 0);
    }

    #[test]
    fn proof27_slug_keeps_intraword_underscore() {
        use crate::heading_ops::{plain_title, slugify};
        // Intraword underscores are identifier characters,
        // not emphasis: GitHub anchor keeps them.
        assert_eq!(plain_title("snake_case"), "snake_case");
        assert_eq!(slugify("snake_case"), "snake_case");
    }

    #[test]
    fn proof27_minimap_h2_heading_and_outline_indented_code() {
        use crate::outline::MinimapKind;
        use crate::Document;
        use std::path::PathBuf;
        // Only H1 was a minimap heading; indented code was
        // an outline heading.
        let doc = Document::from_path(PathBuf::from("a.md"), "## Title\n".to_string());
        assert_eq!(doc.minimap_rows(10)[0].kind, MinimapKind::Heading);
        let doc = Document::from_path(
            PathBuf::from("a.md"),
            "    # not a heading\n".to_string(),
        );
        assert!(doc.outline().is_empty(), "{:?}", doc.outline());
    }

    #[test]
    fn proof27_signature_help_grouped_argument() {
        use crate::completion::signature_help_at;
        // Parenthesizing an argument must not end signature
        // help for the enclosing call.
        let help = signature_help_at("foo((a", 6).expect("signature help");
        assert_eq!(help.callee, "foo");
        assert_eq!(help.active_param, 0);
    }

    #[test]
    fn proof27_metaphone_science() {
        use crate::phonetic::metaphone_lite;
        // SCI after S is silent (the rule existed but was
        // unreachable): science -> SNS, not SNSS.
        assert_eq!(metaphone_lite("science"), "SNS");
    }

    #[test]
    fn proof27_brackets_rust_lifetimes() {
        use crate::brackets::{diagnose, DiagnoseOptions};
        // Lifetime quotes are not string delimiters.
        let d = diagnose(
            "fn f<'a>(x: &'a str) { }\n",
            &DiagnoseOptions::default(),
        );
        assert!(d.is_balanced(), "{}", d.summary());
    }

    #[test]
    fn proof27_indent_guide_active_block_only() {
        use crate::guides::indent_guides;
        // The active guide leaked into a later block
        // separated by a dedent.
        let rows = indent_guides("    a\nx\n    b\n", 0, 3, 4, 4, Some(0));
        assert_eq!(rows[0].active, Some(0));
        assert_eq!(rows[2].active, None);
    }

    #[test]
    fn proof27_patience_crlf_equals_lf() {
        use crate::patience::{patience_diff, similarity_percent};
        // CRLF vs LF is the same content, not a rewrite.
        assert_eq!(similarity_percent("a\r\nb\r\n", "a\nb\n"), 100);
        let diff = patience_diff("a\r\nb\r\n", "a\nb\n");
        assert_eq!(diff.stats().equal, 2);
    }

    #[test]
    fn proof27_color_grad_hue() {
        use crate::colors::{parse_color, Notation, Rgba};
        // grad is a CSS angle unit: 100grad = 90deg.
        let (rgba, notation) = parse_color("hsl(100grad, 100%, 50%)").expect("grad hue");
        assert_eq!(rgba, Rgba::rgb(128, 255, 0));
        assert_eq!(notation, Notation::Hsl);
    }

    #[test]
    fn proof27_grapheme_zwj_before_crlf() {
        use crate::grapheme::{next_grapheme, prev_grapheme};
        // ZWJ must not join a following CR, splitting CRLF;
        // forward and backward stepping must agree.
        let text = "a\u{200d}\r\nb";
        assert_eq!(next_grapheme(text, 0), 4);
        assert_eq!(next_grapheme(text, 4), 6);
        assert_eq!(prev_grapheme(text, 6), 4);
    }

    #[test]
    fn proof27_rational_abs_min_not_saturated() {
        use crate::leap20::{expr_eval_rational, expr_parse, Rational};
        use std::collections::HashMap;
        // abs(i128::MIN) is unrepresentable: exact mode must
        // error, not silently return i128::MAX.
        let mut vars = HashMap::new();
        vars.insert("x".to_string(), Rational::int(i128::MIN));
        let expr = expr_parse("abs(x)").unwrap();
        assert!(expr_eval_rational(&expr, &vars).is_err());
    }

    #[test]
    fn proof27_schema_diff_contains_not_property_names() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::schema_diff;
        // Content changes under contains/not/propertyNames
        // produced an empty diff.
        for (old, new) in [
            (
                "{\"contains\":{\"type\":\"string\"}}",
                "{\"contains\":{\"type\":\"integer\"}}",
            ),
            (
                "{\"not\":{\"type\":\"string\"}}",
                "{\"not\":{\"type\":\"integer\"}}",
            ),
            (
                "{\"propertyNames\":{\"pattern\":\"^a\"}}",
                "{\"propertyNames\":{\"pattern\":\"^b\"}}",
            ),
        ] {
            let diff = schema_diff(&parse_json(old).unwrap(), &parse_json(new).unwrap());
            assert!(!diff.is_empty(), "{old} -> {new}");
        }
    }

    #[test]
    fn proof27_generate_example_never_invalid_ok() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{generate_example, validate};
        // Ok examples that fail their own schema.
        for schema in [
            "{\"allOf\":[{\"type\":\"string\"},{\"minLength\":100}]}",
            "{\"type\":\"integer\",\"minimum\":10,\"maximum\":5}",
        ] {
            let schema = parse_json(schema).unwrap();
            match generate_example(&schema, 1) {
                Err(_) => {}
                Ok(example) => {
                    let report = validate(&schema, &example).unwrap();
                    assert!(report.valid, "invalid example {example:?}");
                }
            }
        }
    }

    #[test]
    fn proof27_infer_schema_bounds_exact() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{infer_schema_with_options, validate, InferOptions};
        // Bounds rounded through f64 rejected the very
        // sample they were inferred from.
        let sample = parse_json("9007199254740993").unwrap();
        let opts = InferOptions {
            include_numeric_bounds: true,
            ..InferOptions::default()
        };
        let schema = infer_schema_with_options(std::slice::from_ref(&sample), &opts).unwrap();
        let report = validate(&schema, &sample).unwrap();
        assert!(report.valid, "schema {schema:?} rejects its sample");
    }

    #[test]
    fn proof27_xpath_text_terminal_per_node() {
        use crate::leap18::{parse_xml, xpath_lite, XpathHit};
        // /text() aggregated sibling text nodes and invented
        // an empty hit for elements with no text.
        let root = parse_xml("<a>x<b/>y</a>").unwrap();
        let hits = xpath_lite(&root, "/a/text()").unwrap();
        let texts: Vec<&str> = hits
            .iter()
            .filter_map(|h| match h {
                XpathHit::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, vec!["x", "y"]);
        assert!(xpath_lite(&root, "/a/b/text()").unwrap().is_empty());
    }

    #[test]
    fn proof27_rrule_duplicate_parts_refused() {
        use crate::leap18::parse_rrule;
        // Duplicate rule parts silently overwrote (last
        // wins); RFC 5545 parts occur at most once.
        assert!(parse_rrule("FREQ=DAILY;FREQ=WEEKLY;COUNT=2").is_err());
        assert!(parse_rrule("FREQ=DAILY;COUNT=2;COUNT=3").is_err());
        // Guard: a normal rule still parses.
        assert!(parse_rrule("FREQ=DAILY;COUNT=2").is_ok());
    }

    #[test]
    fn proof27_parse_tree_output_budget() {
        use crate::leap23_grammar::{ParseNode, ParseTree};
        // A forged huge symbol blew past the stated output
        // budget in both to_sexp and leaves.
        let tree = ParseTree(vec![ParseNode("x".repeat(2_000_000), true, vec![])], 0);
        assert!(tree.to_sexp().len() <= 1024 * 1024 + 64);
        let leaves = tree.leaves();
        assert!(leaves.iter().map(|s| s.len()).sum::<usize>() <= 1024 * 1024);
    }

    #[test]
    fn proof27_xml_comment_trailing_dash_refused() {
        use crate::leap18::parse_xml;
        // A comment body ending in '-' cannot round-trip:
        // the validator/serializer reject what the parser
        // accepted.
        assert!(parse_xml("<root><!--x---></root>").is_err());
        // Guard: an ordinary comment still parses.
        assert!(parse_xml("<root><!--x--></root>").is_ok());
    }

    #[test]
    fn proof27_plan_surround_pre_cap_refusal() {
        use crate::multi_plan::plan_surround;
        // The replacement was materialized before the plan
        // cap check; budgeted planners refuse up front with
        // the cap error.
        let text = "a".repeat(1024 * 1024 + 10);
        let plan = plan_surround(&text, &[(0, text.len())], "(", ")");
        assert!(plan.edits.is_empty());
        assert!(
            plan.errors
                .iter()
                .any(|e| e.message == "plan replacements exceed cap"),
            "{:?}",
            plan.errors
        );
    }
}
