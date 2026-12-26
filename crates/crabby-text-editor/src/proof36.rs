//! Proof round 36 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof35 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

#[cfg(test)]
mod tests {
    #[test]
    fn proof36_a11y_time_colon() {
        // "3:05" verbalised as "three zero five" and
        // "12:00" as "twelve zero zero": the colon was
        // dropped and the minutes read as an identifier.
        use crate::a11y::{verbalize, AnnounceOptions};
        let normal = AnnounceOptions::default();
        assert_eq!(verbalize("at 3:05", &normal), "at three oh five");
        assert_eq!(verbalize("12:00", &normal), "twelve o'clock");
        assert_eq!(verbalize("1:02:03", &normal), "one oh two oh three");
        // Guards: ordinary minutes already read as a time,
        // and a one-digit right side is not claimed as one.
        assert_eq!(verbalize("3:30", &normal), "three thirty");
        assert_eq!(verbalize("ratio 3:1", &normal), "ratio three one");
    }

    #[test]
    fn proof36_a11y_prime_inch_units() {
        // Height/length primes were dropped like
        // punctuation: 5'6" spoke as "five six", losing
        // both units (the whole meaning).
        use crate::a11y::{verbalize, AnnounceOptions};
        let normal = AnnounceOptions::default();
        assert_eq!(verbalize("5'6\"", &normal), "five feet six inches");
        assert_eq!(verbalize("1'", &normal), "one foot");
        assert_eq!(verbalize("6\u{2033}", &normal), "six inches");
        assert_eq!(verbalize("5\u{2032}", &normal), "five feet");
        // Guards: apostrophes inside words and quotes
        // around words are not units.
        assert_eq!(verbalize("don't", &normal), "don't");
        assert_eq!(verbalize("say \"hi\"", &normal), "say hi");
    }

    #[test]
    fn proof36_grammar_there_is_countable_plural() {
        // proof35 covered quantifiers after "there is" but
        // not the countable-plural nouns themselves (the
        // closed COUNTABLE_PLURALS set) or plural numerals.
        for text in [
            "There is people here.",
            "There is items on the list.",
            "There is two books on the table.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        // Guards: correct agreement stays clean.
        for text in [
            "There are people here.",
            "There is a person here.",
            "There are two books on the table.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof36_grammar_there_are_a_singular() {
        // "a" was exempt after "there are" wholesale (for
        // "a lot of"), so "there are a problem" passed.
        // A closed singular-countable noun after "a" is
        // unambiguous; lot/few/couple stay exempt.
        for text in [
            "There are a problem with this.",
            "There are a file missing.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        for text in [
            "There are a lot of people here.",
            "There are a few people here.",
            "There are a couple of people here.",
            "There is a problem with this.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof36_grammar_there_was_were() {
        // The existential rule only knew is/are; the past
        // tense shapes were unchecked.
        for text in ["There was people here.", "There were a problem with this."] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        for text in ["There was a problem with this.", "There were people here."] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof36_table_padded_unquoted_cells() {
        // Space-padded CSV (`a , b , c`): proof35 trimmed
        // padding around quoted cells, but unquoted cells
        // kept it, so header lookup / dedupe / sort keys
        // saw " b " as a different value from "b".
        let table = crate::table::parse_table("name , city\nAda , New York\n", ',');
        assert_eq!(
            table.rows,
            vec![vec!["name", "city"], vec!["Ada", "New York"]],
            "{table:?}"
        );
        assert!(table.diagnostics.is_empty(), "{table:?}");
        // Guard: spaces inside quotes are content, and
        // internal spaces in unquoted cells stay.
        let table = crate::table::parse_table("\" a \",b c\n", ',');
        assert_eq!(table.rows, vec![vec![" a ", "b c"]], "{table:?}");
    }

    #[test]
    fn proof36_table_padded_empty_cell() {
        // A padded empty cell kept its spaces, so it was
        // not the empty cell the file plainly contains.
        let table = crate::table::parse_table("a, ,c\n1,  ,3\n", ',');
        assert_eq!(
            table.rows,
            vec![vec!["a", "", "c"], vec!["1", "", "3"]],
            "{table:?}"
        );
        assert_eq!(table.report(false).empty_cells, 2, "{table:?}");
    }

    #[test]
    fn proof36_doi_www_resolver() {
        // www.doi.org spellings (with or without scheme)
        // were refused, so duplicate detection missed
        // DOIs copied from a browser address bar.
        for raw in [
            "www.doi.org/10.1000/xyz123",
            "https://www.doi.org/10.1000/xyz123",
            "http://www.dx.doi.org/10.1000/xyz123",
        ] {
            assert_eq!(
                crate::leap22::normalize_doi(raw),
                Some("10.1000/xyz123".to_string()),
                "{raw}"
            );
        }
        // Guards: lookalike hosts are not resolvers.
        assert!(crate::leap22::normalize_doi("www.example.org/10.1000/xyz123").is_none());
        assert!(crate::leap22::normalize_doi("doi.org.example.com/10.1000/xyz123").is_none());
    }

    #[test]
    fn proof36_doi_bare_resolver_host() {
        // Scheme-less resolver hosts (doi.org/…, the form
        // pasted from prose) were refused outright.
        for raw in ["doi.org/10.1000/xyz123", "dx.doi.org/10.1000/xyz123"] {
            assert_eq!(
                crate::leap22::normalize_doi(raw),
                Some("10.1000/xyz123".to_string()),
                "{raw}"
            );
        }
        // Guard: a bare host with no DOI suffix is nothing.
        assert!(crate::leap22::normalize_doi("doi.org/").is_none());
    }

    #[test]
    fn proof36_bibtex_mixed_comma_authors() {
        // Mixed prose list: a First Last author, a
        // surname-only author, then First Last. proof35
        // required every comma segment to have 2+ tokens,
        // so this collapsed to two wrong authors.
        let list = crate::leap22::parse_authors("John Smith, Doe, and Bob Ray");
        assert_eq!(list.authors.len(), 3, "{list:?}");
        assert_eq!(list.authors[0].last, "Smith");
        assert_eq!(list.authors[1].last, "Doe");
        assert_eq!(list.authors[1].first, "");
        assert_eq!(list.authors[2].last, "Ray");
        // Guard: a name suffix is not a second author.
        let list = crate::leap22::parse_authors("Martin Luther King, Jr.");
        assert_eq!(list.authors.len(), 1, "{list:?}");
    }

    #[test]
    fn proof36_bibtex_comma_pairs_without_and() {
        // "Smith, John, Doe, Jane" (comma pairs, no "and")
        // was read as one author: last=Smith, first=Jane.
        let list = crate::leap22::parse_authors("Smith, John, Doe, Jane");
        assert_eq!(list.authors.len(), 2, "{list:?}");
        assert_eq!(list.authors[0].last, "Smith");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[1].last, "Doe");
        assert_eq!(list.authors[1].first, "Jane");
        // Guard: one canonical pair with a two-token given
        // name stays one author.
        let list = crate::leap22::parse_authors("Smith, John Doe");
        assert_eq!(list.authors.len(), 1, "{list:?}");
        assert_eq!(list.authors[0].first, "John Doe");
    }

    #[test]
    fn proof36_bibtex_canonical_then_prose_authors() {
        // A canonical Last, First pair followed by prose
        // First Last authors in one comma list.
        let list = crate::leap22::parse_authors("Smith, John, Jane Doe, and Bob Ray");
        assert_eq!(list.authors.len(), 3, "{list:?}");
        assert_eq!(list.authors[0].last, "Smith");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[1].last, "Doe");
        assert_eq!(list.authors[2].last, "Ray");
        // Guard: canonical "and" list unchanged.
        let list = crate::leap22::parse_authors("Smith, John and Doe, Jane");
        assert_eq!(list.authors.len(), 2, "{list:?}");
        assert_eq!(list.authors[1].first, "Jane");
    }

    #[test]
    fn proof36_quickfix_java_stack_frames() {
        // Java frames carry file:line with no column
        // (`at com.example.App.main(App.java:42)`); the
        // Node parser requires a column, so every Java
        // frame vanished from the problems list.
        let report = crate::quickfix::parse_output(
            "Exception in thread \"main\" java.lang.IllegalStateException: boom\n\
             \tat com.example.App.main(App.java:42)\n\
             \tat com.example.Worker.run(Worker.java:7)",
        );
        assert_eq!(report.items.len(), 2, "{report:?}");
        assert_eq!(report.items[0].path, "App.java");
        assert_eq!(report.items[0].line, 41);
        assert!(report.items[0].message.contains("com.example.App.main"));
        assert_eq!(report.items[1].path, "Worker.java");
        assert_eq!(report.items[1].line, 6);
        // Guards: native/unknown frames have no location
        // to jump to and stay unparsed.
        let report = crate::quickfix::parse_output(
            "\tat java.base/java.lang.Thread.run(Native Method)\n\
             \tat com.example.App.main(Unknown Source)",
        );
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn proof36_quickfix_pytest_short_summary() {
        // pytest's short summary (`FAILED path::test -
        // message`) matched no form, so the failing tests
        // a user pastes in produced an empty list.
        let report = crate::quickfix::parse_output(
            "FAILED tests/test_app.py::test_login - AssertionError: assert 1 == 2\n\
             ERROR tests/test_app.py::TestAuth::test_token - fixture 'db' not found",
        );
        assert_eq!(report.items.len(), 2, "{report:?}");
        assert_eq!(report.items[0].path, "tests/test_app.py");
        assert_eq!(report.items[0].severity, crate::quickfix::Severity::Error);
        assert!(report.items[0].message.contains("test_login"), "{report:?}");
        assert!(
            report.items[0].message.contains("AssertionError"),
            "{report:?}"
        );
        assert_eq!(report.items[1].path, "tests/test_app.py");
        assert!(report.items[1].message.contains("test_token"), "{report:?}");
        // Guard: prose starting with FAILED is not a test.
        let report = crate::quickfix::parse_output("FAILED to connect to the server");
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn proof36_marks_collapsed_label_loses_to_survivor() {
        // Deleting lines 5..8 collapsed the bookmark on a
        // deleted line onto line 5, where dedupe kept its
        // label over the bookmark of the surviving line
        // that shifted onto 5: the mark claimed the
        // deleted line's label on different text.
        let mut marks = crate::marks::Bookmarks::new();
        marks.add(6, "deleted");
        marks.add(8, "survivor");
        marks.apply_edit(5, 3, 0);
        assert_eq!(marks.lines(), vec![5]);
        assert_eq!(marks.get(5).unwrap().label, "survivor");
        // Guard: two deleted-line bookmarks still collapse
        // to one (first label wins, as before).
        let mut marks = crate::marks::Bookmarks::new();
        marks.add(5, "first");
        marks.add(6, "second");
        marks.apply_edit(5, 3, 0);
        assert_eq!(marks.lines(), vec![5]);
        assert_eq!(marks.get(5).unwrap().label, "first");
    }

    #[test]
    fn proof36_jump_history_collapse_dedupes() {
        // Entries inside a deleted span collapsed onto the
        // span start, leaving consecutive duplicates:
        // back() then "moved" to the location the caret
        // was already on.
        let mut history = crate::marks::JumpHistory::new();
        for line in [1, 5, 6, 20] {
            history.push(crate::marks::JumpLocation { line, col: 0 });
        }
        history.apply_edit(5, 2, 0);
        // Entries were 1, 5, 6, 20; deleting 5..7 leaves
        // 1, 5, 18 with the cursor on 18.
        assert_eq!(history.current().map(|l| l.line), Some(18));
        assert_eq!(history.back().map(|l| l.line), Some(5));
        assert_eq!(history.back().map(|l| l.line), Some(1));
        assert!(history.back().is_none());
    }
}
