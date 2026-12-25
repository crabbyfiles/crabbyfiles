//! Proof round 31 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof30 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof31_merge3_uniform_plus_partial_conversion() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours uniformly converts LF -> CRLF; theirs converts
        // most lines. Theirs' majority already equals the
        // converted ending, so convert-all stayed off while
        // ours' uniform conversion emitted no per-line hunks:
        // untouched d kept base LF, clean.
        let out = merge3(
            "a\nb\nc\nd\n",
            "a\r\nb\r\nc\r\nd\r\n",
            "a\r\nb\r\nc\r\nd\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\r\nb\r\nc\r\nd\r\n");
        // Both sides uniformly convert plus disjoint edits:
        // the untouched line must convert too.
        let out = merge3(
            "a\nb\nc\n",
            "a\r\nB\r\nc\r\n",
            "a\r\nb\r\nC\r\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\r\nB\r\nC\r\n");
    }

    #[test]
    fn proof31_merge3_trailing_newline_deleted_line() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours removes b's trailing newline; theirs deletes
        // b. Neither touched a's terminator, but the final
        // trailing-state selection ate it: clean "a".
        let out = merge3("a\nb\n", "a\nb", "a\n", &MergeOptions::default()).unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\n");
        // Mirror: theirs removes the newline, ours deletes.
        let out = merge3("a\nb\n", "a\n", "a\nb", &MergeOptions::default()).unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\n");
    }

    #[test]
    fn proof31_diff_unterminated_both_sides_roundtrip() {
        use crate::diff::diff_texts;
        use crate::patch::{apply_patch, parse_patch, ApplyOptions};
        // Both sides unterminated, line count shrinks: the
        // shared final line b was terminated in old but is
        // the unterminated tail in new. Rendering it as
        // plain context made the patch apply to "a\nb\n".
        let d = diff_texts("a\nb\nc", "a\nb");
        let rendered = d.render_unified("old", "new", 3);
        let patch = parse_patch(&rendered).unwrap();
        let applied = apply_patch("a\nb\nc", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(applied.text, "a\nb", "rendered:\n{rendered}");
        // Mirror: line count grows; the marker landed
        // mid-file and the crate's own parser refused it.
        let d = diff_texts("a\nb", "a\nb\nc");
        let rendered = d.render_unified("old", "new", 3);
        let patch = parse_patch(&rendered).unwrap();
        let applied = apply_patch("a\nb", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(applied.text, "a\nb\nc", "rendered:\n{rendered}");
    }

    #[test]
    fn proof31_patch_stray_space_context_line() {
        use crate::patch::parse_patch;
        // A context line containing one space after a
        // complete hunk: header counts lied, but the stray
        // check trimmed it away and dropped it silently.
        let patch = "--- a/f\n+++ b/f\n@@ -1,1 +1,1 @@\n-old\n+new\n  \n";
        assert!(parse_patch(patch).is_err());
        // Guard: a truly blank separator line stays allowed.
        let patch = "--- a/f\n+++ b/f\n@@ -1,1 +1,1 @@\n-old\n+new\n\n";
        assert!(parse_patch(patch).is_ok());
    }

    #[test]
    fn proof31_conflicts_resolution_preserves_endings() {
        use crate::conflicts::{resolve_all_conflicts, Resolution};
        // Chosen side's lines were flattened to the opener
        // marker's ending instead of keeping their own.
        let text = "<<<<<<< ours\r\nours\n=======\ntheirs\r\n>>>>>>> theirs\n";
        let (out, _) = resolve_all_conflicts(text, Resolution::Ours).unwrap();
        assert_eq!(out, "ours\n");
        let (out, _) = resolve_all_conflicts(text, Resolution::Theirs).unwrap();
        assert_eq!(out, "theirs\r\n");
        // Mixed endings within the chosen side survive.
        let text = "<<<<<<< ours\na\r\nb\n=======\nc\n>>>>>>> theirs\n";
        let (out, _) = resolve_all_conflicts(text, Resolution::Ours).unwrap();
        assert_eq!(out, "a\r\nb\n");
    }

    #[test]
    fn proof31_patience_truncated_not_identical() {
        use crate::patience::{choose_algorithm, similarity_percent, MAX_DIFF_LINES};
        // The only difference sits past the line cap: the
        // capped prefixes are equal, but claiming 100% /
        // "identical" is a false all-clear.
        let prefix = "x\n".repeat(MAX_DIFF_LINES);
        let old = format!("{prefix}a\n");
        let new = format!("{prefix}b\n");
        assert!(similarity_percent(&old, &new) < 100);
        let (_, reason) = choose_algorithm(&old, &new);
        assert!(!reason.contains("identical"), "{reason}");
        // Guard: genuinely identical small texts still say so.
        assert_eq!(similarity_percent("a\n", "a\n"), 100);
    }

    #[test]
    fn proof31_patience_lcs_compare_bytes_charged() {
        use crate::patience::lcs_diff;
        // Cell count at the cap, but every comparison scans
        // ~2 KB of common prefix: the cell cap bounded
        // cells, not compare work (~8 GB of memcmp).
        let old_line = format!("{}x", "a".repeat(1_999));
        let new_line = format!("{}y", "a".repeat(1_999));
        let old = format!("{old_line}\n").repeat(1_999);
        let new = format!("{new_line}\n").repeat(1_999);
        let d = lcs_diff(&old, &new);
        assert!(d.coarse, "compare-byte budget not charged");
        // Guard: ordinary LCS still runs fine-grained.
        let d = lcs_diff("a\nb\nc\n", "a\nx\nc\n");
        assert!(!d.coarse);
    }

    #[test]
    fn proof31_histogram_move_compare_bytes_charged() {
        use crate::histogram::{detect_moves, HOp};
        // MAX_MOVE_WORK counted line steps, not compared
        // bytes: 2 KB lines made each step ~2 KB of memcmp
        // (~2 GB over the step budget), and the exhausted
        // budget then starved the greedy pass entirely, so
        // an exact 2,000-line move reported no moves.
        let old_owned: Vec<String> = (0..2_000)
            .map(|i| format!("{i:04}{}", "a".repeat(1_996)))
            .collect();
        let new_owned = old_owned.clone();
        let old: Vec<&str> = old_owned.iter().map(String::as_str).collect();
        let new: Vec<&str> = new_owned.iter().map(String::as_str).collect();
        let mut ops: Vec<HOp> = (0..2_000).map(|old| HOp::Delete { old }).collect();
        ops.extend((0..2_000).map(|new| HOp::Insert { new }));
        let moves = detect_moves(&old, &new, &ops);
        let moved: usize = moves.iter().map(|m| m.lines).sum();
        assert!(moved >= 1_500, "exact move lost: {moves:?}");
        // Guard: small real moves still detected.
        let old = ["aa", "bb", "cc", "dd"];
        let new = ["cc", "dd", "aa", "bb"];
        let ops = [
            HOp::Delete { old: 2 },
            HOp::Delete { old: 3 },
            HOp::Insert { new: 0 },
            HOp::Insert { new: 1 },
            HOp::Equal { old: 0, new: 2 },
            HOp::Equal { old: 1, new: 3 },
        ];
        assert!(!detect_moves(&old, &new, &ops).is_empty());
    }

    #[test]
    fn proof31_column_insert_sequence_crlf() {
        use crate::column::ColumnSelection;
        // insert_sequence split on '\n' without stripping
        // '\r', inserting the label between CR and LF.
        let sel = ColumnSelection::new(0, 1, 1, 1, 4);
        let out = sel.insert_sequence("a\r\nb\r\n", 1, 1, " ").unwrap();
        assert_eq!(out, "a1 \r\nb2 \r\n");
    }

    #[test]
    fn proof31_table_fill_series_zero_count() {
        use crate::table::Table;
        use crate::table_ops::fill_series;
        // Filling zero cells materialised a 5x3 empty
        // rectangle instead of being a no-op.
        let out = fill_series(&Table::default(), 5, 2, 0.0, 1.0, 0).unwrap();
        assert_eq!(out.row_count(), 0);
        assert_eq!(out.col_count(), 0);
        // Guard: a real fill still works.
        let out = fill_series(&Table::default(), 0, 0, 1.0, 2.0, 3).unwrap();
        assert_eq!(out.row_count(), 3);
    }

    #[test]
    fn proof31_table_diagnostics_overflow_not_truncated() {
        use crate::table::parse_table;
        // 201 rows, each with a diagnostic: all rows parsed,
        // only the diagnostics list capped. `truncated`
        // means "rows are a prefix" — false claim here.
        let text = "a\"b\n".repeat(201);
        let table = parse_table(&text, ',');
        assert_eq!(table.row_count(), 201);
        assert_eq!(table.diagnostics.len(), 200);
        assert!(!table.truncated);
    }

    #[test]
    fn proof31_encoding_audit_overlong_straddle() {
        use crate::encoding_audit::{audit_utf8, MAX_AUDIT_BYTES};
        // E0 41 is invalid, not overlong (41 is not a
        // continuation byte). Past the audit cap the
        // straddle branch invented an overlong sequence.
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES - 2];
        bytes.extend_from_slice(&[0xE0, b'A']);
        let at_cap = audit_utf8(&bytes);
        assert_eq!(at_cap.overlong_sequences, 0);
        bytes.push(b'a');
        let over_cap = audit_utf8(&bytes);
        assert!(over_cap.truncated);
        assert_eq!(over_cap.overlong_sequences, 0);
        // Guard: a real overlong straddle still counts.
        let mut bytes = vec![b'a'; MAX_AUDIT_BYTES - 2];
        bytes.extend_from_slice(&[0xE0, 0x80, b'a']);
        assert_eq!(audit_utf8(&bytes).overlong_sequences, 1);
    }

    #[test]
    fn proof31_grapheme_zwj_forward_backward_agree() {
        use crate::grapheme::{next_grapheme, prev_grapheme};
        // Consecutive ZWJs: forward stopped before b,
        // backward joined b all the way to a. Right-arrow
        // and Backspace disagreed about the same cluster.
        let text = "a\u{200d}\u{200d}b";
        assert_eq!(prev_grapheme(text, text.len()), 0);
        assert_eq!(next_grapheme(text, 0), text.len());
        // Round-trip from every boundary.
        let mut at = 0;
        while at < text.len() {
            let next = next_grapheme(text, at);
            assert!(next > at);
            assert_eq!(prev_grapheme(text, next), at);
            at = next;
        }
        // Flag pair + ZWJ + b: backward landed inside the
        // flag, forward stopped after it.
        let text = "\u{1f1fa}\u{1f1f8}\u{200d}b";
        assert_eq!(next_grapheme(text, 0), text.len());
        assert_eq!(prev_grapheme(text, text.len()), 0);
    }

    #[test]
    fn proof31_table_computed_column_no_data_rows() {
        use crate::table::Table;
        use crate::table_ops::computed_column;
        // Header-only: the formula was never evaluated, so
        // 1/0 (and malformed formulas) reported clean.
        let header_only = Table {
            rows: vec![vec!["a".to_string()]],
            ..Default::default()
        };
        assert!(computed_column(&header_only, true, "x", "1/0").is_err());
        assert!(computed_column(&header_only, true, "x", "").is_err());
        // Empty table: Ok with the column silently vanished.
        assert!(computed_column(&Table::default(), false, "x", "1").is_err());
        // Guard: header-only with a valid formula appends.
        let (out, errors) = computed_column(&header_only, true, "x", "1+2").unwrap();
        assert_eq!(errors, 0);
        assert_eq!(out.rows[0], vec!["a".to_string(), "x".to_string()]);
    }

    #[test]
    fn proof31_table_infer_date_suffix_validated() {
        use crate::table_ops::{infer_cell_type, CellType};
        // Byte 10 being 'T'/space was enough: garbage after
        // the date still classified as Date.
        assert_eq!(infer_cell_type("2024-01-01Tgarbage"), CellType::Text);
        assert_eq!(infer_cell_type("2024-01-01 garbage"), CellType::Text);
        assert_eq!(infer_cell_type("2024-01-01T25:99"), CellType::Text);
        // Guards: real datetimes still classify.
        assert_eq!(infer_cell_type("2024-01-01"), CellType::Date);
        assert_eq!(infer_cell_type("2024-01-01T12:30"), CellType::Date);
        assert_eq!(infer_cell_type("2024-01-01 12:30:45"), CellType::Date);
    }

    #[test]
    fn proof31_references_rename_assert_eq_string() {
        use crate::references::rename_preview;
        use crate::Language;
        // assert_eq!'s format string is the optional third
        // argument; the second is a compared value. Rename
        // rewrote inside that string literal.
        let text = "let count = 1;\nassert_eq!(other, \"{count}\");\n";
        let preview = rename_preview(text, "count", "total", Language::Rust).unwrap();
        assert_eq!(preview.skipped_in_strings, 1);
        assert!(
            preview.new_text.contains("assert_eq!(other, \"{count}\")"),
            "{}",
            preview.new_text
        );
        // Guard: a real third-argument format string renames.
        let text = "let count = 1;\nassert_eq!(other, 2, \"{count}\");\n";
        let preview = rename_preview(text, "count", "total", Language::Rust).unwrap();
        assert!(
            preview.new_text.contains("\"{total}\""),
            "{}",
            preview.new_text
        );
    }

    #[test]
    fn proof31_links_escaped_backtick_unsafe_scheme() {
        use crate::links::{audit_links, LinkDiagKind};
        // Escaped backticks are literal text, not a code
        // span: the unsafe-scheme link was hidden and the
        // audit reported clean.
        let report = audit_links("\\`[x](javascript:alert)\\`");
        assert_eq!(report.stats.links, 1);
        assert_eq!(report.diagnostics_of(LinkDiagKind::UnsafeScheme), 1);
        assert!(!report.is_clean());
        // Guard: a real code span still hides its contents.
        let report = audit_links("`[x](javascript:alert)`");
        assert_eq!(report.stats.links, 0);
    }

    #[test]
    fn proof31_tsquery_literal_matches_only_anonymous() {
        use crate::tsquery::{parse_query, run_query};
        // "literal" is documented as an anonymous-node
        // pattern; it matched the root and identifier by
        // whole-span text.
        let text = "foo";
        let query = parse_query("\"foo\"").unwrap();
        let tree = crate::syntax_tree::parse(text).unwrap();
        let (matches, _) = run_query(&query, &tree, text);
        assert!(matches.is_empty(), "{matches:?}");
    }

    #[test]
    fn proof31_keymap_visual_u_lowercases() {
        use crate::keymap::{plan_vim, Operator, PlannedAction, VimMode};
        // Visual u lowercases the selection in Vim; the
        // planner emitted Undo and stayed in visual mode.
        let plan = plan_vim("vu", VimMode::Normal).unwrap();
        assert!(!plan.actions.contains(&PlannedAction::Undo), "{plan:?}");
        assert!(
            plan.actions.iter().any(|a| matches!(
                a,
                PlannedAction::Operate {
                    operator: Operator::LowerCase,
                    ..
                }
            )),
            "{plan:?}"
        );
        assert_eq!(plan.mode_after, "normal");
        // Guard: normal-mode u is still undo.
        let plan = plan_vim("u", VimMode::Normal).unwrap();
        assert!(plan.actions.contains(&PlannedAction::Undo));
    }

    #[test]
    fn proof31_grammar_double_backtick_code_span() {
        use crate::grammar::{check_grammar, GrammarOptions, GrammarRule};
        // ``...`` is one code span with two-backtick
        // delimiters; pairing single backticks left the
        // contents checked as prose.
        let report = check_grammar("``a apple``\n", &GrammarOptions::default());
        assert_eq!(report.count(GrammarRule::ArticleAgreement), 0);
        // Guard: the same words as prose still flag.
        let report = check_grammar("a apple\n", &GrammarOptions::default());
        assert_eq!(report.count(GrammarRule::ArticleAgreement), 1);
    }

    #[test]
    fn proof31_macros_keysequence_aggregate_cap() {
        use crate::macros::{LastChange, MacroEvent, MacroRecorder, MAX_MACRO_INSERT_BYTES};
        // Each KeySequence may carry the full insert cap,
        // but only Insert bytes were aggregated: the
        // recorder retained unbounded payload.
        let mut recorder = MacroRecorder::new();
        recorder.start("a").unwrap();
        assert!(recorder
            .record(MacroEvent::KeySequence("x".repeat(MAX_MACRO_INSERT_BYTES)))
            .unwrap());
        assert!(recorder
            .record(MacroEvent::KeySequence("x".repeat(MAX_MACRO_INSERT_BYTES)))
            .is_err());
        // LastChange had the same aggregate gap.
        let mut last = LastChange::new();
        last.record(vec![
            MacroEvent::KeySequence("x".repeat(MAX_MACRO_INSERT_BYTES)),
            MacroEvent::KeySequence("x".repeat(MAX_MACRO_INSERT_BYTES)),
        ]);
        assert!(last.is_empty());
    }

    #[test]
    fn proof31_outline_css_universal_selector() {
        use crate::Document;
        // `*` is the CSS universal selector, not a block
        // comment continuation.
        let doc = Document::from_path(
            std::path::PathBuf::from("style.css"),
            "* { margin: 0; }\n.a { color: red; }\n".to_string(),
        );
        let names: Vec<_> = doc.outline().into_iter().map(|item| item.name).collect();
        assert_eq!(names, vec!["*", ".a"]);
    }

    #[test]
    fn proof31_autopair_remove_surround_empty_inner() {
        use crate::autopair::{apply_plan, plan_remove_surround};
        // The planner produced a Surround plan that
        // apply_plan then refused (empty insert): the two
        // halves of the API disagreed.
        let plan = plan_remove_surround("()", (1, 1)).expect("plan");
        let (out, caret, anchor) = apply_plan("()", &plan).expect("apply");
        assert_eq!(out, "");
        assert_eq!((caret, anchor), (0, 0));
    }
}
