//! Proof round 29 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof28 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof29_patch_stray_body_after_blank_line() {
        use crate::patch::parse_patch;
        // A body line separated from its hunk by a blank line
        // was silently dropped as "preamble": the patch
        // applied without the +evil line and reported clean.
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n\n+evil\n").is_err());
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n\n\n-evil\n").is_err());
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n\n stray\n").is_err());
        // Guard: the plain patch and a following file still parse.
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n").is_ok());
        assert!(parse_patch(
            "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n\n--- a/g\n+++ b/g\n@@ -1 +1 @@\n-c\n+d\n"
        )
        .is_ok());
    }

    #[test]
    fn proof29_merge3_mixed_endings_preserved() {
        use crate::merge3::{merge3, MergeOptions};
        // Untouched lines keep their own endings; the merge
        // must not rewrite LF lines to the majority CRLF.
        let out = merge3(
            "a\r\nb\nc\r\nd\n",
            "A\r\nb\nc\r\nd\n",
            "a\r\nb\nc\r\nD\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean());
        assert_eq!(out.text, "A\r\nb\nc\r\nD\n");
    }

    #[test]
    fn proof29_concordance_truncated_kwic_fails_closed() {
        use crate::concordance::{collocates, dispersion, kwic};
        // The byte scan cap lands right after `needle`,
        // inside the real token `needleZZZ`: kwic invented
        // a hit. Long tokens keep the token cap out of it.
        let text = format!(
            "{}{} needleZZZ",
            format!("{} ", "x".repeat(99)).repeat(10_485),
            "y".repeat(69)
        );
        assert!(kwic(&text, "needle", 0, 10).is_empty());
        // Truncation must not present as a complete census.
        let text = format!("{}needle", "x y ".repeat(100_001));
        assert!(kwic(&text, "needle", 0, 10).is_empty());
        assert!(collocates(&text, "x", 1, 10).is_empty());
        assert!(dispersion(&text, "x", 4).iter().all(|&n| n == 0));
        // Guard: untruncated text still answers.
        assert_eq!(kwic("a needle b", "needle", 1, 10).len(), 1);
    }

    #[test]
    fn proof29_prose_reflow_indented_code_verbatim() {
        use crate::prose::{reflow_text, WrapMode};
        let out = reflow_text(
            "Intro text here.\n\n    let x  = 1;\n    let yy = 22;\n\nAfter.\n",
            80,
            WrapMode::Greedy,
        );
        assert!(
            out.contains("    let x  = 1;\n    let yy = 22;\n"),
            "indented code mangled: {out:?}"
        );
    }

    #[test]
    fn proof29_histogram_over_cap_final_cr() {
        use crate::histogram::{histogram_diff, similarity, MAX_LINES};
        // Over the line cap, the final unterminated line's CR
        // is content, not a line ending: the texts differ.
        let old = format!("{}a\r", "x\n".repeat(MAX_LINES + 1));
        let new = format!("{}a", "x\n".repeat(MAX_LINES + 1));
        let d = histogram_diff(&old, &new);
        assert_eq!(d.stats.deleted, 1, "{:?}", d.stats);
        assert_eq!(d.stats.inserted, 1, "{:?}", d.stats);
        assert!(similarity(&old, &new) < 1.0);
    }

    #[test]
    fn proof29_table_validate_out_of_range_columns() {
        use crate::table::parse_table;
        use crate::table_ops::validate_table;
        let t = parse_table("id,amt\n1,10\n", ',');
        // Numeric/unique columns past the table width looked
        // like empty columns and validated clean.
        let issues = validate_table(&t, true, &[], Some(99), &[99]);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert!(issues[0].message.contains("out of range"), "{issues:?}");
        // Required out-of-range, and duplicates reported once.
        let issues = validate_table(&t, true, &[98, 98], None, &[99, 99]);
        assert_eq!(issues.len(), 2, "{issues:?}");
        // Guard: in-range validation still works.
        assert!(validate_table(&t, true, &[0], Some(0), &[1]).is_empty());
    }

    #[test]
    fn proof29_spell_ignore_sets_capped() {
        use crate::spell::{UserDictionary, MAX_DICTIONARY_WORDS};
        let mut user = UserDictionary::new();
        for i in 0..MAX_DICTIONARY_WORDS {
            assert!(user.ignore(&format!("w{i}")));
        }
        assert!(!user.ignore("one-too-many"));
        assert_eq!(user.ignored_len(), MAX_DICTIONARY_WORDS);
        for i in 0..MAX_DICTIONARY_WORDS {
            assert!(user.ignore_session(&format!("s{i}")));
        }
        assert!(!user.ignore_session("one-too-many"));
        assert_eq!(user.session_ignored_len(), MAX_DICTIONARY_WORDS);
    }

    #[test]
    fn proof29_spell_suggestion_budget_charges_length() {
        use crate::spell::{check_text, Dictionary};
        // 200 dictionary words of 64 chars sharing a prefix,
        // 200 distinct 64-char misspellings at distance 1.
        // Charging only dict.len() per token never trips the
        // budget while edit distance does ~64x the work.
        let prefix = "a".repeat(60);
        let suffix = |i: usize| {
            let mut s = String::new();
            let mut n = i;
            for _ in 0..3 {
                s.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
            }
            s
        };
        let words: Vec<String> = (0..200)
            .map(|i| format!("{prefix}a{}", suffix(i)))
            .collect();
        let dict = Dictionary::from_words(words.iter().map(String::as_str));
        assert_eq!(dict.len(), 200);
        let text = (0..200)
            .map(|i| format!("{prefix}b{}", suffix(i)))
            .collect::<Vec<_>>()
            .join(" ");
        let report = check_text(&text, &dict);
        assert_eq!(report.misspellings.len(), 200);
        assert!(report.truncated, "suggestion budget never tripped");
        assert!(
            report.misspellings[0].suggestions.is_empty()
                || report.misspellings[199].suggestions.is_empty(),
            "budget tripped but suggestions still computed for all"
        );
    }

    #[test]
    fn proof29_adjust_number_explicit_plus() {
        use crate::Document;
        // `+0` decremented to `+-1`: the plus was not part of
        // the token. Caret on the `+` did nothing at all.
        let mut doc = Document::from_path("t.txt".into(), "n = +0\n".into());
        doc.cursor = 5;
        doc.anchor = 5;
        assert_eq!(doc.adjust_number(-1), 1);
        assert_eq!(doc.text, "n = -1\n");
        let mut doc = Document::from_path("t.txt".into(), "n = +1\n".into());
        doc.cursor = 4;
        doc.anchor = 4;
        assert_eq!(doc.adjust_number(-1), 1);
        assert_eq!(doc.text, "n = +0\n");
        // Fraction and radix keep the explicit plus.
        let mut doc = Document::from_path("t.txt".into(), "+0.50".into());
        doc.cursor = 5;
        doc.anchor = 5;
        assert_eq!(doc.adjust_number(-1), 1);
        assert_eq!(doc.text, "+0.49");
        let mut doc = Document::from_path("t.txt".into(), "+0x10".into());
        doc.cursor = 5;
        doc.anchor = 5;
        assert_eq!(doc.adjust_number(-1), 1);
        assert_eq!(doc.text, "+0x0f");
        // Guard: `a+1` is an operator plus a number.
        let mut doc = Document::from_path("t.txt".into(), "x = a+1".into());
        doc.cursor = 7;
        doc.anchor = 7;
        assert_eq!(doc.adjust_number(1), 1);
        assert_eq!(doc.text, "x = a+2");
    }

    #[test]
    fn proof29_tsquery_anchored_plus_skips_punctuation() {
        use crate::syntax_tree::parse;
        use crate::tsquery::{parse_query, run_query};
        // Anchors are relative to named children; commas
        // between repetitions must not end an anchored `+`.
        let text = "f(a, b, c)";
        let tree = parse(text).unwrap();
        for src in [
            "(paren_group . (identifier)+ @arg)",
            "(paren_group . (identifier)+ @arg .)",
        ] {
            let q = parse_query(src).unwrap();
            let (matches, _) = run_query(&q, &tree, text);
            assert_eq!(matches.len(), 1, "{src}: {matches:?}");
            assert_eq!(matches[0].captures.len(), 3, "{src}: {matches:?}");
        }
    }

    #[test]
    fn proof29_xml_comment_trailing_dash_and_feff() {
        use crate::structured::check_xml;
        // XML comments must not end in `-` before `-->`.
        assert!(!check_xml("<r><!-- x ---></r>").valid);
        // U+FEFF is only legal as the leading BOM.
        assert!(!check_xml("<r>\u{feff}</r>").valid);
        // Guards.
        assert!(check_xml("<r><!-- x --></r>").valid);
        assert!(check_xml("\u{feff}<r/>").valid);
    }

    #[test]
    fn proof29_grammar_fence_char_must_match() {
        use crate::grammar::{check_grammar, GrammarOptions};
        // A `~~~` line does not close a backtick fence: the
        // code line is not prose, the prose after is.
        let report = check_grammar(
            "```\n~~~\ndont\n```\nthey was here.\n",
            &GrammarOptions::default(),
        );
        let flagged: Vec<&str> = report
            .findings
            .iter()
            .map(|f| &"```\n~~~\ndont\n```\nthey was here.\n"[f.start..f.end])
            .collect();
        assert!(
            flagged.iter().all(|s| !s.contains("dont")),
            "code flagged: {flagged:?}"
        );
        assert!(!report.findings.is_empty(), "prose swallowed by fence");
    }

    #[test]
    fn proof29_grammar_fence_length_and_info_closer() {
        use crate::grammar::{check_grammar, GrammarOptions};
        // A 4-backtick fence is not closed by 3 backticks,
        // and a closer may not carry an info string.
        let text = "````\n```\ndont\n````\nthey was here.\n";
        let report = check_grammar(text, &GrammarOptions::default());
        assert!(
            report
                .findings
                .iter()
                .all(|f| !text[f.start..f.end].contains("dont")),
            "code flagged: {:?}",
            report.findings
        );
        assert!(!report.findings.is_empty(), "prose swallowed");
        let text = "```\ndont\n```rust\nmore dont\n```\nthey was here.\n";
        let report = check_grammar(text, &GrammarOptions::default());
        assert!(
            report
                .findings
                .iter()
                .all(|f| !text[f.start..f.end].contains("dont")),
            "info-string closer ended fence: {:?}",
            report.findings
        );
        assert!(!report.findings.is_empty(), "prose swallowed");
    }

    #[test]
    fn proof29_syntax_tree_forged_has_error() {
        use crate::syntax_tree::{Edit, Node, NodeKind, Tree};
        // A forged tree whose Error node claims has_error =
        // false must not be trusted for incremental reuse:
        // the result reported clean over an error node.
        let leaf = |kind, start, end| Node {
            kind,
            start,
            end,
            children: Vec::new(),
            has_error: false,
        };
        let tree = Tree {
            root: Node {
                kind: NodeKind::Root,
                start: 0,
                end: 5,
                has_error: false,
                children: vec![
                    leaf(NodeKind::Error, 0, 2),
                    leaf(NodeKind::Trivia, 2, 3),
                    leaf(NodeKind::Identifier, 3, 5),
                ],
            },
            text_len: 5,
            version: 1,
        };
        let (out, reuse) = tree
            .apply_edit(
                Edit {
                    start: 3,
                    old_end: 5,
                    new_end: 5,
                },
                "?? xy",
            )
            .unwrap();
        assert_eq!(
            out.root.has_error,
            out.stats().errors > 0,
            "has_error disagrees with error nodes"
        );
        // The forged tree is refused for reuse entirely.
        assert_eq!(reuse.reused_nodes, 0);
    }

    #[test]
    fn proof29_session_serialize_scan_bounded() {
        use crate::session::SessionState;
        use std::path::PathBuf;
        // A flood of duplicate/invalid entries must not make
        // serialize scan the whole forged list (proof23
        // tradeoff: valid entries past the scan bound drop).
        let mut recent = vec![PathBuf::from("/x"); 10_000];
        recent.push(PathBuf::from("/valid-recent"));
        let mut file_folds = vec![(PathBuf::new(), Vec::new()); 100_000];
        file_folds.push((PathBuf::from("/valid-folds"), vec![(3, 7)]));
        let state = SessionState {
            recent,
            file_folds,
            ..Default::default()
        };
        let out = state.serialize();
        assert!(!out.contains("/valid-recent"), "{out}");
        assert!(!out.contains("/valid-folds"), "{out}");
        // Guard: ordinary entries still serialize.
        let state = SessionState {
            recent: vec![PathBuf::from("/a")],
            file_folds: vec![(PathBuf::from("/b"), vec![(3, 7)])],
            ..Default::default()
        };
        let out = state.serialize();
        assert!(out.contains("/a") && out.contains("/b"), "{out}");
    }

    #[test]
    fn proof29_session_forged_selection_fold_offsets_clamp() {
        use crate::session::{SessionState, TabState, MAX_SESSION_BYTES};
        // Cursor/scroll/find clamp on serialize (proof28);
        // selections and fold lines round-tripped usize::MAX.
        let state = SessionState {
            tabs: vec![TabState {
                path: None,
                cursor: 0,
                scroll_line: 0,
                recovery: None,
                folds: vec![(usize::MAX, 0)],
                selections: vec![(usize::MAX, usize::MAX)],
                primary_selection: 0,
            }],
            ..Default::default()
        };
        let out = state.serialize();
        assert!(!out.contains(&usize::MAX.to_string()), "{out}");
        assert!(out.contains(&MAX_SESSION_BYTES.to_string()), "{out}");
    }

    #[test]
    fn proof29_xml_pi_xml_stylesheet() {
        use crate::structured::check_xml;
        // Only the exact target `xml` is reserved.
        assert!(check_xml("<?xml-stylesheet type=\"text/xsl\"?><r/>").valid);
        // Guard: the reserved target itself still refused
        // away from the declaration position.
        assert!(!check_xml("<r><?xml foo?></r>").valid);
    }

    #[test]
    fn proof29_xml_dtd_declared_entity() {
        use crate::structured::check_xml;
        // An entity declared in the internal subset is
        // well-formed to reference.
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>").valid);
        // Guard: undeclared entities still refused.
        assert!(!check_xml("<r>&x;</r>").valid);
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY x \"y\">]><r>&z;</r>").valid);
    }

    #[test]
    fn proof29_xml_long_leading_zero_char_ref() {
        use crate::structured::check_xml;
        assert!(check_xml("<r>&#00000000065;</r>").valid);
        assert!(check_xml("<r>&#x00000000041;</r>").valid);
        // Guard: out-of-range refs still refused however
        // many leading zeros pad them.
        assert!(!check_xml("<r>&#000001114112;</r>").valid);
    }

    #[test]
    fn proof29_structured_bom_diagnostic_offset() {
        use crate::structured::{check_xml, validate_json};
        // Diagnostic offsets are byte offsets into the
        // checked text, BOM included.
        let text = "\u{feff}<a></b>";
        let report = check_xml(text);
        assert!(!report.valid);
        assert!(
            report.diagnostics.iter().all(|d| d.offset >= 3),
            "{:?}",
            report.diagnostics
        );
        let text = "\u{feff}{bad}";
        let report = validate_json(text);
        assert!(!report.valid);
        assert!(
            report.diagnostics.iter().all(|d| d.offset >= 3),
            "{:?}",
            report.diagnostics
        );
    }

    #[test]
    fn proof29_encoding_audit_straddle_invalid_lead() {
        use crate::encoding_audit::{audit_utf8, MAX_AUDIT_BYTES};
        // A never-valid lead byte straddling the audit cap
        // was excused as a possibly-valid truncated sequence.
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES - 1];
        bytes.extend_from_slice(&[0xF5, 0x80, 0x80, 0x80]);
        let audit = audit_utf8(&bytes);
        assert_eq!(audit.invalid_sequences, 1, "{audit:?}");
        assert_eq!(audit.first_invalid_offset, Some(MAX_AUDIT_BYTES - 1));
        // Overlong lead straddling likewise.
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES - 1];
        bytes.extend_from_slice(&[0xC0, 0x80]);
        let audit = audit_utf8(&bytes);
        assert_eq!(audit.invalid_sequences, 1, "{audit:?}");
        // Guard: a genuinely valid straddling sequence is
        // excused (truncated, not invalid).
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES - 1];
        bytes.extend_from_slice(&[0xE2, 0x82, 0xAC]);
        let audit = audit_utf8(&bytes);
        assert_eq!(audit.invalid_sequences, 0, "{audit:?}");
        assert!(audit.truncated);
    }

    #[test]
    fn proof29_editorconfig_section_trailing_junk() {
        use crate::editorconfig::parse_editorconfig;
        // Junk after the closing bracket was silently
        // ignored and the section applied anyway.
        let cfg = parse_editorconfig("[*.rs] junk\nindent_size = 2\n").unwrap();
        assert!(
            !cfg.warnings.is_empty() || cfg.sections.iter().all(|s| s.properties.is_empty()),
            "trailing junk silently accepted: {cfg:?}"
        );
        // Guard: a clean header still applies.
        let cfg = parse_editorconfig("[*.rs]\nindent_size = 2\n").unwrap();
        assert_eq!(cfg.sections.len(), 1);
        assert_eq!(cfg.sections[0].properties.len(), 1);
    }

    #[test]
    fn proof29_email_shape_strictness() {
        use crate::links::looks_like_email;
        // Consecutive dots, over-long local part and
        // over-long domain labels are not valid addresses.
        assert!(!looks_like_email("a..b@example.com"));
        assert!(!looks_like_email(&format!(
            "{}@example.com",
            "a".repeat(65)
        )));
        assert!(!looks_like_email(&format!("a@{}.com", "b".repeat(64))));
        // Guard.
        assert!(looks_like_email("a.b+tag@sub.example.co"));
    }
}
