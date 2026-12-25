//! Proof round 34 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof33 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

#[cfg(test)]
mod tests {
    #[test]
    fn proof34_table_delimiter_quoted_commas_in_semicolon_file() {
        // European CSV: semicolon delimiter, quoted fields
        // containing commas. The comma parse also yields a
        // consistent 3-wide shape (splitting inside the
        // quotes), tied on score, and comma won the tie —
        // so the file opened with the wrong delimiter.
        assert_eq!(
            crate::table::detect_delimiter("a;b;\"x,y,z\"\n1;2;\"p,q,r\"\n"),
            ';'
        );
        // Guard: a plain comma file still detects comma.
        assert_eq!(crate::table::detect_delimiter("a,b,c\n1,2,3\n"), ',');
    }

    #[test]
    fn proof34_table_bom_not_part_of_first_cell() {
        // A UTF-8 BOM (Excel's CSV signature) pasted/opened
        // as table text became part of the first header cell,
        // so the header read "\u{feff}name".
        let table = crate::table::parse_table("\u{feff}name,age\nada,36\n", ',');
        assert_eq!(table.cell(0, 0), Some("name"));
        assert_eq!(table.cell(0, 1), Some("age"));
    }

    #[test]
    fn proof34_grammar_pronoun_verb_table_gaps() {
        // The closed table covered they/we/you was, he/she/it
        // are, I is/are and has/have — but not he/she/it
        // were, anyone am (except I), I doesn't, or the
        // demonstratives this/that/these/those with is/are.
        for text in [
            "He were happy.",
            "She were happy.",
            "It were happy.",
            "They am happy.",
            "We am happy.",
            "You am happy.",
            "He am happy.",
            "I doesn't know.",
            "This are wrong.",
            "That are wrong.",
            "These is wrong.",
            "Those is wrong.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        // Guards: the correct forms (incl. subjunctive-adjacent
        // "if I were", which must not be flagged) stay clean.
        for text in [
            "He was happy.",
            "They were happy.",
            "I am happy.",
            "I don't know.",
            "This is wrong.",
            "These are wrong.",
            "If I were rich, I would travel.",
        ] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
    }

    #[test]
    fn proof34_grammar_article_honorable_and_acronyms() {
        // "honorable" was missing from the silent-h list, so
        // correct "an honorable" was flagged and wrong
        // "a honorable" passed. All-caps acronyms are read
        // letter by letter: "an MBA", "an FBI" — the article
        // rule only saw the lowercased word and demanded "a".
        for text in ["An honorable man.", "An MBA degree.", "An FBI agent."] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert!(report.findings.is_empty(), "{text}: {report:?}");
        }
        for text in ["A honorable man.", "A MBA degree.", "A FBI agent."] {
            let report =
                crate::grammar::check_grammar(text, &crate::grammar::GrammarOptions::default());
            assert_eq!(report.findings.len(), 1, "{text}: {report:?}");
        }
        // Guard: a lowercase word starting with those letters
        // is not an acronym ("a mba" in prose is not read
        // letter-by-letter by this rule).
        let report = crate::grammar::check_grammar(
            "A university.",
            &crate::grammar::GrammarOptions::default(),
        );
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn proof34_quickfix_go_severityless_location() {
        // Go compiler/vet output has no severity word:
        // `path:line:col: message`. It was unparsed, so Go
        // diagnostics never reached the problems list.
        let report = crate::quickfix::parse_output("main.go:10:5: undefined: foo");
        assert_eq!(report.items.len(), 1, "{report:?}");
        assert_eq!(report.items[0].path, "main.go");
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[0].col, 4);
        assert_eq!(report.items[0].message, "undefined: foo");
        let report = crate::quickfix::parse_output("./pkg/util.go:3: declared and not used: x");
        assert_eq!(report.items.len(), 1, "{report:?}");
        assert_eq!(report.items[0].line, 2);
        // Guard: prose with colon numbers is not a location.
        let report = crate::quickfix::parse_output("note: 3:4: meeting moved");
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn proof34_a11y_currency_euro_pound_yen() {
        use crate::a11y::{verbalize, AnnounceOptions};
        // Proof33 kept $/% units; €/£/¥ were still dropped,
        // so "€5" spoke as "five" with no currency.
        assert_eq!(verbalize("€5", &AnnounceOptions::default()), "five euros");
        assert_eq!(verbalize("€1", &AnnounceOptions::default()), "one euro");
        assert_eq!(verbalize("£5", &AnnounceOptions::default()), "five pounds");
        assert_eq!(verbalize("£1", &AnnounceOptions::default()), "one pound");
        assert_eq!(
            verbalize("¥500", &AnnounceOptions::default()),
            "five hundred yen"
        );
        // Guard: dollars still work.
        assert_eq!(verbalize("$5", &AnnounceOptions::default()), "five dollars");
    }

    #[test]
    fn proof34_a11y_ordinals() {
        use crate::a11y::{verbalize, AnnounceOptions};
        // Ordinal suffixes were read as separate letter
        // tokens: "1st" spoke as "one st".
        assert_eq!(verbalize("1st", &AnnounceOptions::default()), "first");
        assert_eq!(verbalize("2nd", &AnnounceOptions::default()), "second");
        assert_eq!(verbalize("3rd", &AnnounceOptions::default()), "third");
        assert_eq!(verbalize("4th", &AnnounceOptions::default()), "fourth");
        assert_eq!(verbalize("11th", &AnnounceOptions::default()), "eleventh");
        assert_eq!(
            verbalize("21st", &AnnounceOptions::default()),
            "twenty-first"
        );
        assert_eq!(
            verbalize("the 3rd place", &AnnounceOptions::default()),
            "the third place"
        );
        // Guard: a glued unit is not an ordinal.
        assert_eq!(verbalize("5kg", &AnnounceOptions::default()), "five kg");
    }

    #[test]
    fn proof34_spell_repeated_word_across_line_break() {
        // The classic doubled word at a wrap point ("the\nthe")
        // was invisible because the scan reset at every
        // newline.
        let report = crate::spell::find_repeated_words("the cat sat on the\nthe mat");
        assert_eq!(report.repeats.len(), 1, "{report:?}");
        assert_eq!(report.repeats[0].word, "the");
        assert_eq!(report.repeats[0].line, 1);
        // Guard: a paragraph break still separates (a word
        // ending one paragraph and starting the next is not
        // a doubling), and sentence punctuation still breaks.
        let report = crate::spell::find_repeated_words("end of the\n\nthe start");
        assert!(report.repeats.is_empty(), "{report:?}");
        let report = crate::spell::find_repeated_words("It ended. Ended badly.");
        assert!(report.repeats.is_empty(), "{report:?}");
    }

    #[test]
    fn proof34_heading_plain_title_html_entities() {
        // Entities were kept verbatim, so the TOC label read
        // "Fish &amp; Chips" and the anchor slug was
        // "fish-amp-chips" instead of GitHub's "fish--chips".
        assert_eq!(
            crate::heading_ops::plain_title("Fish &amp; Chips"),
            "Fish & Chips"
        );
        assert_eq!(
            crate::heading_ops::slugify("Fish &amp; Chips"),
            "fish--chips"
        );
        assert_eq!(crate::heading_ops::plain_title("A &lt; B"), "A < B");
        assert_eq!(crate::heading_ops::plain_title("&#65;pple"), "Apple");
        assert_eq!(crate::heading_ops::plain_title("Caf&eacute;"), "Café");
        // Guard: an unknown entity is left as written, not
        // swallowed.
        assert_eq!(
            crate::heading_ops::plain_title("a &nosuch; b"),
            "a &nosuch; b"
        );
    }

    #[test]
    fn proof34_links_drive_letter_and_bare_www() {
        use crate::links::{classify_target, host_of, TargetKind};
        // A Windows drive path classified as an unknown URL
        // scheme ("c"), and bare "www." classified as a web
        // link whose host was "www".
        assert_eq!(classify_target("C:/windows/path"), TargetKind::AbsolutePath);
        assert_eq!(
            classify_target("C:\\windows\\path"),
            TargetKind::AbsolutePath
        );
        assert_ne!(classify_target("www."), TargetKind::Web);
        assert_eq!(host_of("www."), None);
        // Guards: real web targets and schemes unchanged.
        assert_eq!(classify_target("www.example.com"), TargetKind::Web);
        assert_eq!(
            host_of("www.example.com").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(classify_target("tel:+1234"), TargetKind::OtherScheme);
    }

    #[test]
    fn proof34_workspace_unc_path_not_collapsed() {
        // Normalising "//server/share" to "/server/share"
        // made a UNC path identical to a local absolute path
        // for tab dedupe / disk-fact matching.
        assert_eq!(
            crate::workspace::normalize_path("//server/share/file.txt"),
            "//server/share/file.txt"
        );
        assert_ne!(
            crate::workspace::normalize_path("//server/share"),
            crate::workspace::normalize_path("/server/share")
        );
        // Guard: ordinary duplicate separators still collapse.
        assert_eq!(crate::workspace::normalize_path("/a//b/"), "/a/b");
        assert_eq!(crate::workspace::normalize_path("a//b"), "a/b");
    }

    #[test]
    fn proof34_completion_unicode_camel_score() {
        // Camel-initial and subsequence tiers folded case
        // ASCII-only, so a typed "fé" never matched the
        // identifier "fooÉclair" at all.
        assert!(crate::completion::score_match("fé", "fooÉclair").is_some());
        // Guard: ASCII camel matching unchanged.
        assert!(crate::completion::score_match("fb", "fooBar").is_some());
        assert!(crate::completion::score_match("fz", "fooBar").is_none());
    }

    #[test]
    fn proof34_language_detect_sibling_extensions() {
        use crate::Language;
        use std::path::Path;
        // Sibling extensions of already-supported languages
        // opened as Plain Text: .cts beside .mts, .pyi stubs
        // beside .py, .mdx beside .md.
        assert_eq!(
            Language::detect(Some(Path::new("a.cts"))),
            Language::TypeScript
        );
        assert_eq!(Language::detect(Some(Path::new("a.pyi"))), Language::Python);
        assert_eq!(
            Language::detect(Some(Path::new("a.mdx"))),
            Language::Markdown
        );
        // Guards.
        assert_eq!(
            Language::detect(Some(Path::new("a.mts"))),
            Language::TypeScript
        );
        assert_eq!(Language::detect(Some(Path::new("a.txt"))), Language::Plain);
    }

    #[test]
    fn proof34_colors_fractional_rgb_channel() {
        use crate::colors::{parse_color, Rgba};
        // CSS Color 4 rgb() channels are <number>s, not just
        // integers: rgb(255.5, 0, 0) is a valid colour
        // (rounded), but was refused.
        assert_eq!(
            parse_color("rgb(255.5, 0, 0)").map(|(c, _)| c),
            Some(Rgba::rgb(255, 0, 0))
        );
        assert_eq!(
            parse_color("rgb(127.5, 0, 0)").map(|(c, _)| c),
            Some(Rgba::rgb(128, 0, 0))
        );
        // Guard: out-of-range channels still refused.
        assert_eq!(parse_color("rgb(300, 0, 0)"), None);
        assert_eq!(parse_color("rgb(-1, 0, 0)"), None);
    }

    #[test]
    fn proof34_bibtex_corporate_author_braces() {
        // A fully-braced BibTeX name is a corporate author:
        // the whole phrase is the surname. It was split into
        // first="World Health", last="Organization".
        let list = crate::leap22::parse_authors("{World Health Organization}");
        assert_eq!(list.authors.len(), 1);
        assert_eq!(list.authors[0].first, "");
        assert_eq!(list.authors[0].last, "World Health Organization");
        // Guard: ordinary names unchanged.
        let list = crate::leap22::parse_authors("John Smith");
        assert_eq!(list.authors[0].first, "John");
        assert_eq!(list.authors[0].last, "Smith");
    }

    #[test]
    fn proof34_highlight_css_line_comment_not_comment() {
        use crate::{highlight, Language, TokenKind};
        // CSS has no // comment (proof33 fixed toggle), but
        // the highlighter still painted // to end of line as
        // a comment in stylesheets.
        let spans = highlight("// not a comment\nx { color: red; }", Language::Css);
        assert!(
            spans.iter().flatten().all(|s| s.kind != TokenKind::Comment),
            "{spans:?}"
        );
        // Guard: CSS block comments still highlight, and //
        // is still a comment where the language has one.
        let spans = highlight("/* real */ x {}", Language::Css);
        assert!(spans.iter().flatten().any(|s| s.kind == TokenKind::Comment));
        let spans = highlight("// real\nlet x = 1;", Language::Rust);
        assert!(spans.iter().flatten().any(|s| s.kind == TokenKind::Comment));
        // The same table copy in references classified CSS
        // `//` text as comment, so rename skipped it.
        let report = crate::references::find_references(
            "// color\nx { color: red; }",
            "color",
            Language::Css,
        );
        assert_eq!(report.code_count(), 2, "{report:?}");
        assert_eq!(report.comment_count(), 0, "{report:?}");
    }

    #[test]
    fn proof34_sorting_numeric_thousands_separator() {
        use crate::sorting::{compare_lines, SortMode};
        use std::cmp::Ordering;
        // Numeric sort keyed "x1,000" on 1 (the comma ended
        // the number), so it sorted before "x999".
        assert_eq!(
            compare_lines("x1,000", "x999", SortMode::Numeric),
            Ordering::Greater
        );
        assert_eq!(
            compare_lines("x1,000.50", "x1000.25", SortMode::Numeric),
            Ordering::Greater
        );
        // Guard: a comma that is not a thousands separator
        // does not glue numbers together ("x1,5" is 1, then
        // prose, in this ordering's documented grammar).
        assert_eq!(
            compare_lines("x1,5", "x2", SortMode::Numeric),
            Ordering::Less
        );
    }

    #[test]
    fn proof34_word_count_punctuation_tokens() {
        use crate::Document;
        use std::path::PathBuf;
        // Word count counted whitespace-separated tokens, so
        // a standalone dash or emoji inflated the count.
        let d = Document::from_path(PathBuf::from("t.txt"), "hello — world 🎉 !".to_string());
        assert_eq!(d.word_count(), 2);
        // Guard: numbers and hyphenated words still count.
        let d = Document::from_path(PathBuf::from("t.txt"), "well-known fact 123".to_string());
        assert_eq!(d.word_count(), 3);
    }

    #[test]
    fn proof34_goto_spaces_around_separator() {
        use crate::Document;
        // "10 : 5" (spaces around the colon, as typed or
        // pasted from a diagnostic) was refused: the first
        // separator found was the space, leaving ": 5" as
        // the column.
        assert_eq!(Document::parse_goto("10 : 5"), Some((10, Some(5))));
        assert_eq!(Document::parse_goto(" 10 : 5 "), Some((10, Some(5))));
        // Guards: existing forms unchanged.
        assert_eq!(Document::parse_goto("10:5"), Some((10, Some(5))));
        assert_eq!(Document::parse_goto("10 5"), Some((10, Some(5))));
        assert_eq!(Document::parse_goto("10"), Some((10, None)));
    }

    #[test]
    fn proof34_detect_indent_one_space_step() {
        use crate::{detect_indent, IndentStyle};
        // A consistent 1-space indent (widths 1/2/3) has
        // gcd 1 and fell back to a step whose multiples
        // explain the most lines — never 1 — reporting
        // "2 spaces" for a 1-space file.
        assert_eq!(
            detect_indent("a\n b\n  c\n   d\n b\n  c\n b\n"),
            IndentStyle::Spaces(1)
        );
        // Guards: ordinary steps unchanged.
        assert_eq!(
            detect_indent("a\n  b\n    c\n  d\n"),
            IndentStyle::Spaces(2)
        );
        assert_eq!(
            detect_indent("a\n    b\n        c\n    d\n"),
            IndentStyle::Spaces(4)
        );
    }
}
