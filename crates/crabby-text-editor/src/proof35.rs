//! Proof round 35 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof34 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

#[cfg(test)]
mod tests {
    #[test]
    fn proof35_identifier_at_dollar_name() {
        // `$` is a JS/TS identifier character (proof33 made
        // is_valid_identifier accept `$foo`), but identifier_at
        // excluded it: rename/completion on `$foo` targeted
        // the distinct name `foo`.
        let text = "let $foo = $foo + foo;";
        assert_eq!(
            crate::references::identifier_at(text, 4),
            Some(((4, 8), "$foo".to_string()))
        );
        assert_eq!(
            crate::references::identifier_at(text, 6).unwrap().1,
            "$foo"
        );
        // Guard: a bare `$` is not an identifier.
        assert!(crate::references::identifier_at("a $ b", 2).is_none());
    }

    #[test]
    fn proof35_completion_prefix_and_harvest_dollar() {
        // The completion prefix dropped the `$`, so accepting
        // a completion for `$fo` inserted after a stray `$`;
        // harvest likewise recorded `foo` for `$foo`.
        assert_eq!(crate::completion::word_prefix_at("$fo", 3), (0, "$fo"));
        let labels: Vec<String> = crate::completion::harvest("let $foo = 1; $foo();")
            .into_iter()
            .map(|c| c.label)
            .collect();
        assert!(labels.iter().any(|l| l == "$foo"), "{labels:?}");
        assert!(!labels.iter().any(|l| l == "foo"), "{labels:?}");
    }

    #[test]
    fn proof35_find_references_dollar_boundary() {
        // `foo` matched inside `$foo` (the `$` was not an
        // identifier char, so the boundary check passed):
        // renaming `foo` would have rewritten `$foo` too.
        let text = "$foo + foo + $foo";
        let report =
            crate::references::find_references(text, "foo", crate::Language::JavaScript);
        assert_eq!(report.code_count(), 1, "{report:?}");
        let report =
            crate::references::find_references(text, "$foo", crate::Language::JavaScript);
        assert_eq!(report.code_count(), 2, "{report:?}");
    }

    #[test]
    fn proof35_scss_is_not_plain_css() {
        // `.scss` detected as Css, and proof34 removed `//`
        // comments from Css — so SCSS line comments painted
        // as live code, toggle-comment did nothing, and
        // rename treated comment text as code.
        use crate::{highlight, Language, TokenKind};
        use std::path::Path;
        let lang = Language::detect(Some(Path::new("a.scss")));
        assert_eq!(lang.name(), "SCSS");
        assert_eq!(lang.line_comment(), Some("//"));
        let spans = highlight("// note\nx { color: red; }", lang);
        assert!(
            spans.iter().flatten().any(|s| s.kind == TokenKind::Comment),
            "{spans:?}"
        );
        let report = crate::references::find_references("// color\nx { color: red; }", "color", lang);
        assert_eq!(report.code_count(), 1, "{report:?}");
        assert_eq!(report.comment_count(), 1, "{report:?}");
        // Guard: plain CSS still has no line comment.
        let css = Language::detect(Some(Path::new("a.css")));
        assert_eq!(css.name(), "CSS");
        assert_eq!(css.line_comment(), None);
    }

    #[test]
    fn proof35_less_and_sass_detection() {
        // `.less` / `.sass` fell through to Plain: no
        // highlighting, no comment toggling, no outline.
        use crate::Language;
        use std::path::Path;
        for (file, name) in [("a.less", "LESS"), ("a.sass", "Sass")] {
            let lang = Language::detect(Some(Path::new(file)));
            assert_eq!(lang.name(), name, "{file}");
            assert_eq!(lang.line_comment(), Some("//"), "{file}");
        }
    }

    #[test]
    fn proof35_scss_folding_ignores_comment_braces() {
        // A `}` inside an SCSS `//` comment closed the rule
        // for folding, because the file was plain Css.
        use crate::Document;
        use std::path::PathBuf;
        let d = Document::from_path(
            PathBuf::from("a.scss"),
            "a {\n  // }\n  color: red;\n}\n".to_string(),
        );
        let folds = crate::folding::compute_folds(&d);
        assert!(
            folds.iter().any(|f| f.start_line == 0 && f.end_line == 2),
            "{folds:?}"
        );
    }

    #[test]
    fn proof35_a11y_fraction_slash() {
        // "1/2" verbalised as "one two" — the slash (the
        // whole meaning) was dropped at normal verbosity.
        use crate::a11y::{verbalize, AnnounceOptions};
        assert_eq!(
            verbalize("1/2 cup", &AnnounceOptions::default()),
            "one over two cup"
        );
        assert_eq!(
            verbalize("3/4", &AnnounceOptions::default()),
            "three over four"
        );
        // Guard: a slash between words is not a fraction.
        assert_eq!(
            verbalize("and/or", &AnnounceOptions::default()),
            "and or"
        );
    }

    #[test]
    fn proof35_a11y_degree_unit() {
        // "72°F" verbalised as "seventy-two F": the degree
        // unit was dropped like punctuation.
        use crate::a11y::{verbalize, AnnounceOptions};
        assert_eq!(
            verbalize("72°F", &AnnounceOptions::default()),
            "seventy-two degrees F"
        );
        assert_eq!(
            verbalize("20°", &AnnounceOptions::default()),
            "twenty degrees"
        );
        assert_eq!(
            verbalize("1°", &AnnounceOptions::default()),
            "one degree"
        );
    }

    #[test]
    fn proof35_grammar_there_is_are() {
        // Existential there-agreement was unchecked in the
        // unambiguous shapes: plural quantifier/demonstrative
        // after "is", singular article/numeral after "are".
        for text in [
            "There is many people here.",
            "There is several items left.",
            "There is these books on the table.",
            "There are one book on the table.",
            "There are an apple on the table.",
            "There are this book on the table.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        // Guards: correct agreement (incl. "a lot of", where
        // the verb agrees with the following noun) stays clean.
        for text in [
            "There is a book on the table.",
            "There are many people here.",
            "There is one book on the table.",
            "There are a lot of people here.",
            "There is water in the glass.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof35_table_quoted_cell_padding() {
        // Padded CSV (`"a" , "b" ,c`): the space after a
        // closing quote became part of the cell ("a "), and
        // the space before the next quote made it a
        // quote-in-unquoted diagnostic with the quotes kept.
        let table = crate::table::parse_table("\"a\" , \"b\" ,c\n", ',');
        assert_eq!(table.rows, vec![vec!["a", "b", "c"]], "{table:?}");
        assert!(table.diagnostics.is_empty(), "{table:?}");
        // Guard: real text after a closing quote is still a
        // diagnostic and is kept, space included.
        let table = crate::table::parse_table("\"a\" x,b\n", ',');
        assert_eq!(table.cell(0, 0), Some("a x"), "{table:?}");
        assert_eq!(table.diagnostics.len(), 1, "{table:?}");
        // Guard: spaces inside the quotes are content.
        let table = crate::table::parse_table("\" a \",b\n", ',');
        assert_eq!(table.cell(0, 0), Some(" a "), "{table:?}");
    }

    #[test]
    fn proof35_doi_parenthesised_and_angle_forms() {
        // DOIs copied from prose arrive wrapped: "(10.…)",
        // "<https://doi.org/10.…>", or with the sentence's
        // closing paren glued on. All were refused, so
        // duplicate detection missed them.
        for raw in [
            "(10.1000/xyz123)",
            "<https://doi.org/10.1000/xyz123>",
            "10.1000/xyz123)",
            "[10.1000/xyz123]",
        ] {
            assert_eq!(
                crate::leap22::normalize_doi(raw),
                Some("10.1000/xyz123".to_string()),
                "{raw}"
            );
        }
        // Guard: a balanced paren inside the suffix is part
        // of the DOI and stays.
        assert_eq!(
            crate::leap22::normalize_doi("10.1000/xyz(123)"),
            Some("10.1000/xyz(123)".to_string())
        );
        // Guard: an unbalanced opener is not repaired.
        assert!(crate::leap22::normalize_doi("(10.1000/xyz123").is_none());
    }

    #[test]
    fn proof35_bibtex_oxford_comma_authors() {
        // Author lists imported from prose use commas (with
        // an Oxford "and"), not BibTeX "and": the first
        // comma pair was read as one Last, First author.
        let list = crate::leap22::parse_authors("John Smith, Jane Doe, and Bob Ray");
        assert_eq!(list.authors.len(), 3, "{list:?}");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[0].last, "Smith");
        assert_eq!(list.authors[1].last, "Doe");
        assert_eq!(list.authors[2].last, "Ray");
        let list = crate::leap22::parse_authors("Smith, John, and Doe, Jane");
        assert_eq!(list.authors.len(), 2, "{list:?}");
        assert_eq!(list.authors[0].last, "Smith");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[1].last, "Doe");
        assert_eq!(list.authors[1].first, "Jane");
        // Guards: canonical BibTeX forms unchanged.
        let list = crate::leap22::parse_authors("Smith, John and Doe, Jane");
        assert_eq!(list.authors.len(), 2, "{list:?}");
        assert_eq!(list.authors[0].last, "Smith");
        let list = crate::leap22::parse_authors("Smith, John");
        assert_eq!(list.authors.len(), 1, "{list:?}");
        assert_eq!(list.authors[0].first, "John");
    }

    #[test]
    fn proof35_marks_wrap_to_sole_bookmark() {
        // With one bookmark and the caret on it, next/prev
        // with wrap returned that same bookmark: the jump
        // "moved" nowhere while reporting success.
        let mut marks = crate::marks::Bookmarks::new();
        marks.add(5, "only");
        assert!(marks.next(5, true).is_none());
        assert!(marks.prev(5, true).is_none());
        // Guards: wrap still finds it from elsewhere, and
        // multi-bookmark wrap still cycles.
        assert_eq!(marks.next(9, true).map(|m| m.line), Some(5));
        assert_eq!(marks.prev(1, true).map(|m| m.line), Some(5));
        marks.add(9, "second");
        assert_eq!(marks.next(9, true).map(|m| m.line), Some(5));
        assert_eq!(marks.prev(5, true).map(|m| m.line), Some(9));
    }

    #[test]
    fn proof35_quickfix_tsc_dash_form() {
        // tsc's pretty output separates location and severity
        // with " - ": `src/app.ts:10:5 - error TS2304: …`.
        // It matched no form, so tsc diagnostics vanished.
        let report = crate::quickfix::parse_output(
            "src/app.ts:10:5 - error TS2304: Cannot find name 'foo'.",
        );
        assert_eq!(report.items.len(), 1, "{report:?}");
        assert_eq!(report.items[0].path, "src/app.ts");
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[0].col, 4);
        assert_eq!(report.items[0].severity, crate::quickfix::Severity::Error);
        assert_eq!(report.items[0].code.as_deref(), Some("TS2304"));
        assert_eq!(report.items[0].message, "Cannot find name 'foo'.");
        // Guard: a dash in prose is not a diagnostic.
        let report = crate::quickfix::parse_output("note: 3:4 - meeting moved");
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn proof35_quickfix_node_stack_frames() {
        // Node stack frames (`at fn (path:line:col)` and the
        // anonymous `at path:line:col`) were unparsed.
        let report = crate::quickfix::parse_output(
            "Error: boom\n    at doWork (/home/u/app.js:10:5)\n    at /home/u/main.js:3:1",
        );
        assert_eq!(report.items.len(), 2, "{report:?}");
        assert_eq!(report.items[0].path, "/home/u/app.js");
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[0].col, 4);
        assert!(report.items[0].message.contains("doWork"), "{report:?}");
        assert_eq!(report.items[1].path, "/home/u/main.js");
        assert_eq!(report.items[1].line, 2);
        // Guard: prose starting with "at" is not a frame.
        let report = crate::quickfix::parse_output("at the park (see notes:10:5)");
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn proof35_links_mailto_needs_address() {
        // `mailto:` with no (or a non-) address classified
        // as Email — a ready-looking link that mails nobody.
        use crate::links::{classify_target, TargetKind};
        assert_eq!(classify_target("mailto:"), TargetKind::OtherScheme);
        assert_eq!(classify_target("mailto:not-an-email"), TargetKind::OtherScheme);
        // Guards: real mailto forms, incl. query and several
        // recipients, stay Email.
        assert_eq!(classify_target("mailto:a@b.com"), TargetKind::Email);
        assert_eq!(
            classify_target("mailto:a@b.com?subject=Hi"),
            TargetKind::Email
        );
        assert_eq!(
            classify_target("mailto:a@b.com,c@d.com"),
            TargetKind::Email
        );
    }

    #[test]
    fn proof35_workspace_windows_path_identity() {
        // The same Windows file spelled with backslashes vs
        // slashes normalised to two identities, so restore
        // dedupe/conflict checks missed the collision.
        use crate::workspace::normalize_path;
        assert_eq!(normalize_path("C:\\a\\.\\b.txt"), "C:/a/b.txt");
        assert_eq!(
            normalize_path("C:\\a\\b.txt"),
            normalize_path("C:/a/b.txt")
        );
        assert_eq!(
            normalize_path("\\\\server\\share\\f.txt"),
            "//server/share/f.txt"
        );
        // Guard: a backslash in a Unix relative filename is
        // a filename character, not a separator.
        assert_ne!(normalize_path("a\\b.txt"), normalize_path("a/b.txt"));
        assert_eq!(normalize_path("a\\b.txt"), "a\\b.txt");
    }

    #[test]
    fn proof35_goto_trailing_separator_refused() {
        // "42:" silently meant line 42 (the empty column was
        // dropped), and "+42" parsed as a line number: a
        // mistyped/pasted entry jumped somewhere plausible
        // instead of being refused.
        use crate::Document;
        assert_eq!(Document::parse_goto("42:"), None);
        assert_eq!(Document::parse_goto("42,"), None);
        assert_eq!(Document::parse_goto("42: "), None);
        assert_eq!(Document::parse_goto("+42"), None);
        // Guards: the documented forms still parse.
        assert_eq!(Document::parse_goto("42"), Some((42, None)));
        assert_eq!(Document::parse_goto("42:7"), Some((42, Some(7))));
        assert_eq!(Document::parse_goto("42 7"), Some((42, Some(7))));
    }
}
