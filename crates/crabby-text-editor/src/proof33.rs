//! Proof round 33 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof32 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

#[cfg(test)]
mod tests {
    #[test]
    fn proof33_breadcrumbs_siblings_cap_includes_self() {
        use crate::breadcrumbs::siblings_of;
        use crate::outline::{OutlineItem, SymbolKind};
        // siblings_of documents "including itself", but the
        // 500 cap truncated from the left: for the 600th
        // sibling the result did not contain the symbol the
        // dropdown was opened for.
        let items: Vec<OutlineItem> = (0..600)
            .map(|i| OutlineItem {
                name: format!("f{i}"),
                kind: SymbolKind::Function,
                line: i,
                depth: 1,
            })
            .collect();
        let sib = siblings_of(&items, 599);
        assert_eq!(sib.len(), 500);
        assert_eq!(sib.first().map(|c| c.index), Some(100));
        assert_eq!(sib.last().map(|c| c.index), Some(599));
    }

    #[test]
    fn proof33_colors_hsl_angle_unit_case_insensitive() {
        use crate::colors::{parse_color, Rgba};
        // CSS units are ASCII case-insensitive; the hue-unit
        // suffixes were matched lowercase-only, so a valid
        // stylesheet colour was refused.
        assert_eq!(
            parse_color("hsl(120DEG, 100%, 50%)").map(|(c, _)| c),
            Some(Rgba::rgb(0, 255, 0))
        );
        assert_eq!(
            parse_color("hsl(0.5TURN, 100%, 50%)").map(|(c, _)| c),
            Some(Rgba::rgb(0, 255, 255))
        );
        assert_eq!(
            parse_color("hsl(200Grad, 100%, 50%)").map(|(c, _)| c),
            Some(Rgba::rgb(0, 255, 255))
        );
    }

    #[test]
    fn proof33_colors_scan_function_glued_suffix() {
        use crate::colors::{scan_colors, ColorScanOptions};
        // Hex and named literals reject a glued identifier
        // suffix; a function literal did not, so convert
        // would rewrite inside `rgb(1,2,3)foo`.
        let scan = scan_colors("x rgb(1,2,3)foo y", &ColorScanOptions::default());
        assert!(scan.literals.is_empty(), "{scan:?}");
        // Guard: a properly delimited function still scans.
        let scan = scan_colors("x rgb(1,2,3); y", &ColorScanOptions::default());
        assert_eq!(scan.literals.len(), 1);
    }

    #[test]
    fn proof33_yaml_keep_chomping_at_eof() {
        use crate::leap17::JsonValue;
        // Keep chomping at EOF invented trailing newlines:
        // the phantom line after the final newline was
        // counted as blank content lines, twice over.
        let value = crate::leap18::parse_yaml("a: |+\n  x\n").unwrap();
        assert_eq!(
            value,
            JsonValue::Object(vec![("a".to_string(), JsonValue::String("x\n".to_string()))])
        );
        let value = crate::leap18::parse_yaml("a: |+\n  x\n\n\n").unwrap();
        assert_eq!(
            value,
            JsonValue::Object(vec![(
                "a".to_string(),
                JsonValue::String("x\n\n\n".to_string())
            )])
        );
        // Guard: keep chomping before a following key was
        // already exact and stays exact.
        let value = crate::leap18::parse_yaml("a: |+\n  x\n\nb: 1\n").unwrap();
        assert_eq!(
            value,
            JsonValue::Object(vec![
                ("a".to_string(), JsonValue::String("x\n\n".to_string())),
                ("b".to_string(), JsonValue::Number("1".to_string())),
            ])
        );
    }

    #[test]
    fn proof33_bibtex_author_von_particle() {
        // BibTeX name parsing: lowercase von particles belong
        // with the surname. The comma form kept them there;
        // the natural-order form put them in the first name,
        // so sorting/citation disagreed by spelling.
        let list = crate::leap22::parse_authors("Jan van der Berg");
        assert_eq!(list.authors[0].first, "Jan");
        assert_eq!(list.authors[0].last, "van der Berg");
        let list = crate::leap22::parse_authors("Maria de la Cruz");
        assert_eq!(list.authors[0].first, "Maria");
        assert_eq!(list.authors[0].last, "de la Cruz");
        // Guard: an ordinary two-part name is unchanged.
        let list = crate::leap22::parse_authors("John Smith");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[0].last, "Smith");
    }

    #[test]
    fn proof33_doi_legacy_resolver_hosts() {
        // DOIs copied from older papers carry the legacy
        // dx.doi.org resolver (and plain http); only
        // https://doi.org/ was stripped.
        assert_eq!(
            crate::leap22::normalize_doi("http://dx.doi.org/10.1016/j.jbmb.2015.09.001"),
            Some("10.1016/j.jbmb.2015.09.001".to_string())
        );
        assert_eq!(
            crate::leap22::normalize_doi("http://doi.org/10.1000/xyz123"),
            Some("10.1000/xyz123".to_string())
        );
        assert_eq!(
            crate::leap22::normalize_doi("https://dx.doi.org/10.1000/xyz123"),
            Some("10.1000/xyz123".to_string())
        );
    }

    #[test]
    fn proof33_a11y_verbalize_percent_and_dollars() {
        use crate::a11y::{verbalize, AnnounceOptions};
        // Percent and currency are content, not punctuation:
        // at default verbosity "100%" spoke as "one hundred"
        // and "$5" as "five", dropping the unit entirely.
        assert_eq!(
            verbalize("100%", &AnnounceOptions::default()),
            "one hundred percent"
        );
        assert_eq!(verbalize("$5", &AnnounceOptions::default()), "five dollars");
        assert_eq!(verbalize("$1", &AnnounceOptions::default()), "one dollar");
    }

    #[test]
    fn proof33_grammar_i_you_has() {
        // The pronoun-verb table covered he/she/it/they/we
        // with has/have but not I/you, so "I has" and
        // "you has" passed clean.
        for text in ["I has a cat.", "You has a cat."] {
            let report = crate::grammar::check_grammar(
                text,
                &crate::grammar::GrammarOptions::default(),
            );
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        // Guard: the correct forms stay clean.
        for text in ["I have a cat.", "You have a cat.", "She has a cat."] {
            let report = crate::grammar::check_grammar(
                text,
                &crate::grammar::GrammarOptions::default(),
            );
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof33_prose_sentences_dotted_abbreviations() {
        // Dotted abbreviations and month abbreviations split
        // sentences mid-phrase.
        let sentences = crate::prose::split_sentences("The U.S. Army is here. It left.");
        assert_eq!(sentences.len(), 2, "{sentences:?}");
        assert_eq!(sentences[0].1, "The U.S. Army is here.");
        let sentences = crate::prose::split_sentences("Jan. 5 was cold. Feb. 6 too.");
        assert_eq!(sentences.len(), 2, "{sentences:?}");
        assert_eq!(sentences[0].1, "Jan. 5 was cold.");
    }

    #[test]
    fn proof33_leap21_sentences_dotted_abbreviations() {
        // The Leap-21 splitter has the same abbreviation
        // table copy and the same dotted-abbreviation hole;
        // entry points must agree.
        let sentences =
            crate::leap21::split_sentences21("U.S.A. is big. Canada too.").unwrap();
        assert_eq!(sentences.len(), 2, "{sentences:?}");
        assert_eq!(sentences[0].text, "U.S.A. is big.");
    }

    #[test]
    fn proof33_quickfix_rustc_short_error_code() {
        // rustc's short message format puts the error code
        // on the severity word; that line was unparsed, so
        // the commonest Rust diagnostic never reached the
        // problems list.
        let report = crate::quickfix::parse_output(
            "src/main.rs:10:5: error[E0308]: mismatched types",
        );
        assert_eq!(report.items.len(), 1, "{report:?}");
        assert_eq!(report.items[0].path, "src/main.rs");
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[0].col, 4);
        assert_eq!(report.items[0].code.as_deref(), Some("E0308"));
        assert_eq!(report.items[0].message, "mismatched types");
    }

    #[test]
    fn proof33_references_javascript_dollar_identifier() {
        use crate::references::is_valid_identifier;
        use crate::Language;
        // `$` is a valid JavaScript/TypeScript identifier
        // character (jQuery-style names); rename validation
        // refused it for every language.
        assert!(is_valid_identifier("$foo", Language::JavaScript));
        assert!(is_valid_identifier("foo$", Language::TypeScript));
        // Guard: `$` stays invalid where the language
        // does not allow it.
        assert!(!is_valid_identifier("$foo", Language::Rust));
    }

    #[test]
    fn proof33_annotations_quote_in_string_not_comment() {
        use crate::annotations::{scan_annotations, AnnotationOptions};
        // A `"` anywhere after whitespace counted as a
        // Vimscript comment opener, so a marker inside a
        // string literal was reported as a comment task
        // under the default only-comments scan.
        let report = scan_annotations(
            "let x = \"TODO: in string\";",
            &AnnotationOptions::default(),
        );
        assert!(report.annotations.is_empty(), "{report:?}");
        // Guard: a real Vimscript comment still counts.
        let report = scan_annotations("\" TODO: vim comment", &AnnotationOptions::default());
        assert_eq!(report.annotations.len(), 1, "{report:?}");
    }

    #[test]
    fn proof33_table_ragged_modal_width_tie() {
        // Widths 2/1/3 tie for modal width; the tie broke
        // to the smallest width, flagging the header row
        // itself as ragged ("expected 1").
        let table = crate::table::parse_table("a,b\n1\n2,3,4\n", ',');
        let messages: Vec<&str> = table
            .diagnostics
            .iter()
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            messages,
            vec![
                "row has 1 cells, expected 2",
                "row has 3 cells, expected 2"
            ],
            "{:?}",
            table.diagnostics
        );
    }

    #[test]
    fn proof33_css_toggle_comment_not_line_comment() {
        use crate::{CaseTransform, Document};
        use std::path::PathBuf;
        let _ = CaseTransform::Title;
        // CSS has no line comment; toggle-comment wrote
        // `//` into stylesheets, which is not a comment
        // there and breaks the rule that follows.
        let mut d = Document::from_path(
            PathBuf::from("t.css"),
            "a { color: red; }\n".to_string(),
        );
        d.anchor = 0;
        d.cursor = d.text.len();
        assert!(!d.toggle_comment());
        assert_eq!(d.text, "a { color: red; }\n");
        // Guard: Rust line comments still toggle.
        let mut d = Document::from_path(PathBuf::from("t.rs"), "let x = 1;\n".to_string());
        d.anchor = 0;
        d.cursor = d.text.len();
        assert!(d.toggle_comment());
        assert_eq!(d.text, "// let x = 1;\n");
    }

    #[test]
    fn proof33_title_case_apostrophe() {
        use crate::{CaseTransform, Document};
        use std::path::PathBuf;
        // Title case treated the apostrophe as a word
        // boundary: "don't" became "Don'T".
        let mut d = Document::from_path(PathBuf::from("t.txt"), "don't stop".to_string());
        d.select_all();
        assert!(d.transform_case(CaseTransform::Title));
        assert_eq!(d.text, "Don't Stop");
    }

    #[test]
    fn proof33_join_lines_phantom_line_noop() {
        use crate::Document;
        use std::path::PathBuf;
        // Joining the only real line with the phantom line
        // after the trailing newline reported success (and
        // dirtied the buffer) while changing nothing.
        let mut d = Document::from_path(PathBuf::from("t.txt"), "one\n".to_string());
        d.anchor = 0;
        d.cursor = 0;
        assert!(!d.join_lines());
        assert_eq!(d.text, "one\n");
        // Guard: a real two-line join still works.
        let mut d = Document::from_path(PathBuf::from("t.txt"), "a\nb\n".to_string());
        d.anchor = 0;
        d.cursor = 0;
        assert!(d.join_lines());
        assert_eq!(d.text, "a b\n");
    }

    #[test]
    fn proof33_sorting_natural_unicode_digits() {
        use crate::sorting::{compare_lines, SortMode};
        use std::cmp::Ordering;
        // Natural sort only recognised ASCII digit runs, so
        // Arabic-Indic and fullwidth numbers ordered by
        // codepoint: 2 sorted after 10.
        assert_eq!(
            compare_lines("file\u{662}", "file\u{661}\u{660}", SortMode::Natural),
            Ordering::Less
        );
        assert_eq!(
            compare_lines("file\u{ff12}", "file\u{ff11}\u{ff10}", SortMode::Natural),
            Ordering::Less
        );
        // Guard: ASCII natural order is unchanged.
        assert_eq!(
            compare_lines("file2", "file10", SortMode::Natural),
            Ordering::Less
        );
    }
}
