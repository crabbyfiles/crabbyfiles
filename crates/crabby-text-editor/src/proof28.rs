//! Proof round 28 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof27 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof28_toml_sibling_dotted_keys() {
        use crate::leap17::JsonValue;
        use crate::leap18::parse_toml;
        // Dotted keys may add siblings to the implicitly
        // created table; only redefinition is refused.
        let v = parse_toml("a.b = 1\na.c = 2\n").unwrap();
        let a = v.get("a").unwrap();
        assert_eq!(a.get("b"), Some(&JsonValue::Number("1".into())));
        assert_eq!(a.get("c"), Some(&JsonValue::Number("2".into())));
        // Guard: redefining the dotted table still refused.
        assert!(parse_toml("a.b = 1\n[a]\nc = 2\n").is_err());
        assert!(parse_toml("a.b = 1\na.b = 2\n").is_err());
    }

    #[test]
    fn proof28_yaml_quoted_scalar_no_continuation() {
        use crate::leap18::parse_yaml;
        // Plain scalars fold continuation lines; a completed
        // quoted scalar must not absorb indented junk.
        assert!(parse_yaml("a: \"foo\"\n  bar\n").is_err());
        assert!(parse_yaml("a: 'foo'\n  bar\n").is_err());
        // Guard: plain continuation still folds.
        let v = parse_yaml("a: foo\n  bar\n").unwrap();
        assert_eq!(v.get("a").and_then(|x| x.as_str()), Some("foo bar"));
    }

    #[test]
    fn proof28_rrule_byday_limits_bymonthday() {
        use crate::leap18::{expand_rrule, parse_rrule, CivilDate, CivilDateTime, CivilTime};
        // RFC 5545: for MONTHLY, BYDAY limits BYMONTHDAY
        // (only 15ths that are Mondays), not union. In 2026
        // the 15th is a Monday in June only (Jan 15 Thu,
        // Feb Sun, Mar Sun, Apr Wed, May Fri, Jun Mon).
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
        let rule = parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=MO;COUNT=3").unwrap();
        let out = expand_rrule(start, &rule, 10).unwrap();
        let dates: Vec<(i32, u32, u32)> = out
            .iter()
            .map(|d| (d.date.year, d.date.month, d.date.day))
            .collect();
        assert_eq!(dates[0], (2026, 1, 15), "DTSTART always first: {dates:?}");
        assert!(
            dates[1..].iter().all(|&(_, _, d)| d == 15),
            "non-15th Mondays leaked: {dates:?}"
        );
        assert_eq!(dates[1], (2026, 6, 15), "{dates:?}");
    }

    #[test]
    fn proof28_cbor_map_key_order_bytewise() {
        use crate::leap19::{cbor_encode, CborValue};
        // RFC 8949 deterministic encoding sorts encoded keys
        // bytewise: 1000 = 19 03 e8 sorts before "a" = 61 61.
        // Length-first was the RFC 7049 rule.
        let v = CborValue::Map(vec![
            (CborValue::Text("a".into()), CborValue::Int(1)),
            (CborValue::Int(1000), CborValue::Int(2)),
        ]);
        let bytes = cbor_encode(&v).unwrap();
        assert_eq!(bytes, vec![0xa2, 0x19, 0x03, 0xe8, 0x02, 0x61, 0x61, 0x01]);
    }

    #[test]
    fn proof28_cbor_indefinite_text_chunk_utf8() {
        use crate::leap19::cbor_decode;
        // Each indefinite-length text chunk must itself be
        // valid UTF-8; a scalar split across chunks is invalid.
        assert!(cbor_decode(&[0x7f, 0x61, 0xc3, 0x61, 0xa9, 0xff]).is_err());
        // Guard: well-formed chunks still decode.
        assert!(cbor_decode(&[0x7f, 0x62, 0xc3, 0xa9, 0x61, 0x61, 0xff]).is_ok());
    }

    #[test]
    fn proof28_xpath_descendant_position_per_parent() {
        use crate::leap18::{parse_xml, xpath_lite, XpathHit};
        // //a[1]: root is first a of the document, first child
        // is first a of root — both match.
        let root = parse_xml("<a><a/><a/></a>").unwrap();
        let hits = xpath_lite(&root, "//a[1]").unwrap();
        let elems = hits
            .iter()
            .filter(|h| matches!(h, XpathHit::Element(_)))
            .count();
        assert_eq!(elems, 2, "{hits:?}");
    }

    #[test]
    fn proof28_gitignore_caret_class_literal() {
        use crate::leap16::parse_gitignore;
        // Git wildmatch negation is [!...] only; [^a] is the
        // class {^, a}.
        let set = parse_gitignore("[^a]\n");
        assert!(set.is_ignored("^", false));
        assert!(set.is_ignored("a", false));
        assert!(!set.is_ignored("b", false));
        // Guard: [!a] still negates.
        let set = parse_gitignore("[!a]\n");
        assert!(set.is_ignored("b", false));
        assert!(!set.is_ignored("a", false));
    }

    #[test]
    fn proof28_glob_extglob_dot_rule() {
        use crate::leap17::glob_match;
        // A segment-leading dot must be matched by an explicit
        // dot, also through extglob paths (proof26 globstar).
        assert_eq!(glob_match("!(x)", ".hidden").unwrap(), false);
        assert_eq!(glob_match("@(a/)*", "a/.hidden").unwrap(), false);
        // Guards: ordinary extglob still matches.
        assert_eq!(glob_match("!(x)", "visible").unwrap(), true);
        assert_eq!(glob_match("@(a/)*", "a/visible").unwrap(), true);
    }

    #[test]
    fn proof28_css_specificity_invalid_selectors() {
        use crate::leap16::specificity;
        // Identifiers cannot start -digit, ::slotted needs its
        // argument, pseudo-element must end the compound.
        assert!(specificity(".-5").is_err());
        assert!(specificity("::slotted").is_err());
        assert!(specificity("div::before.a").is_err());
        // Guards.
        assert!(specificity(".-foo").is_ok());
        assert!(specificity("div.a::before").is_ok());
    }

    #[test]
    fn proof28_der_time_strict_form() {
        use crate::leap20::der_decode;
        // DER UTCTime/GeneralizedTime use Z form; offsets are
        // BER. GeneralizedTime requires seconds in DER.
        let mut utc = vec![0x17, 0x11];
        utc.extend_from_slice(b"260101000000+0100");
        assert!(der_decode(&utc).is_err());
        let mut gen = vec![0x18, 13];
        gen.extend_from_slice(b"202601010000Z");
        assert!(der_decode(&gen).is_err());
        // Guard: proper Z forms decode.
        let mut utc = vec![0x17, 13];
        utc.extend_from_slice(b"260101000000Z");
        assert!(der_decode(&utc).is_ok());
    }

    #[test]
    fn proof28_bibtex_concat_no_separator() {
        use crate::leap22::parse_bibtex;
        // BibTeX # is direct concatenation, no inserted space.
        let db = parse_bibtex("@misc{k, title = \"a\" # \"b\"}").unwrap();
        assert_eq!(db.entries[0].get("title"), Some("ab"));
    }

    #[test]
    fn proof28_prototext_injection_refused() {
        use crate::leap20::{prototext_render, TextValue};
        // Forged field names / identifiers must not render as
        // different prototext than they represent.
        assert!(prototext_render(&[("x: 1\ny".into(), TextValue::Int(2))]).is_err());
        assert!(prototext_render(&[("x".into(), TextValue::Ident("a\nb: 1".into()))]).is_err());
        // Guard: ordinary fields render.
        assert!(prototext_render(&[("x".into(), TextValue::Int(2))]).is_ok());
    }

    #[test]
    fn proof28_uri_valid_authorities() {
        use crate::leap17::parse_uri;
        // RFC 3986: port = *DIGIT (empty ok), IP-literal
        // includes IPvFuture, reg-name permits consecutive dots.
        assert!(parse_uri("http://example.com:/").is_ok());
        assert!(parse_uri("http://[v1.fe]/").is_ok());
        assert!(parse_uri("http://a..b/").is_ok());
    }

    #[test]
    fn proof28_xml_attribute_crlf_normalised() {
        use crate::leap18::parse_xml;
        // Line-ending normalisation first: CRLF in an attribute
        // is one space, not two.
        let root = parse_xml("<r a=\"x\r\ny\"/>").unwrap();
        assert_eq!(root.attr("a"), Some("x y"));
    }

    #[test]
    fn proof28_encoding_audit_counts_true_totals() {
        use crate::encoding_audit::{audit_bytes, MAX_AUDIT_BYTES};
        // Over-cap input: reported NUL/control counts must be
        // true totals, not capped-scan counts (proof27 made
        // bytes/truncated honest; counts lagged).
        let bytes = vec![0u8; MAX_AUDIT_BYTES + 10];
        let audit = audit_bytes(&bytes);
        assert_eq!(audit.nul_bytes, MAX_AUDIT_BYTES + 10);
        assert_eq!(audit.control_bytes, MAX_AUDIT_BYTES + 10);
    }

    #[test]
    fn proof28_session_forged_cursor_capped() {
        use crate::session::{SessionState, TabState, MAX_SESSION_BYTES};
        use std::path::PathBuf;
        // A forged cursor must not round-trip unbounded.
        let mut state = SessionState::default();
        state.tabs = vec![TabState {
            path: Some(PathBuf::from("/tmp/a.txt")),
            cursor: usize::MAX,
            scroll_line: usize::MAX,
            recovery: None,
            folds: Vec::new(),
            selections: Vec::new(),
            primary_selection: 0,
        }];
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert!(parsed.tabs[0].cursor <= MAX_SESSION_BYTES);
        assert!(parsed.tabs[0].scroll_line <= MAX_SESSION_BYTES);
    }

    #[test]
    fn proof28_spell_is_ignored_trims() {
        use crate::spell::UserDictionary;
        // ignore() trims; is_ignored must agree on the same
        // input spelling.
        let mut user = UserDictionary::new();
        assert!(user.ignore(" teh "));
        assert!(user.is_ignored(" teh "));
        assert!(user.is_ignored("teh"));
    }

    #[test]
    fn proof28_grapheme_control_and_ri_extend() {
        use crate::grapheme::{next_grapheme, prev_grapheme};
        // Controls are their own cluster (GB4/GB5): ZWJ and
        // extenders must not join across them, and forward /
        // backward stepping must agree.
        let text = "a\u{200d}\u{7}b";
        assert_eq!(next_grapheme(text, 0), 4);
        assert_eq!(next_grapheme(text, 4), 5);
        assert_eq!(prev_grapheme(text, 5), 4);
        let text = "\u{7}\u{301}x";
        assert_eq!(next_grapheme(text, 0), 1);
        assert_eq!(prev_grapheme(text, 3), 1);
        // Regional indicator + extender is one cluster both ways.
        let text = "\u{1f1e6}\u{301}x";
        assert_eq!(next_grapheme(text, 0), 6);
        assert_eq!(prev_grapheme(text, 6), 0);
    }

    #[test]
    fn proof28_session_forged_find_offset_capped() {
        use crate::session::{SessionState, MAX_SESSION_BYTES};
        // A forged find match offset must not round-trip
        // unbounded (same class as the forged tab cursor).
        let mut state = SessionState::default();
        state.find.query = "x".into();
        state.find.current_match_start = Some(usize::MAX);
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert!(
            parsed
                .find
                .current_match_start
                .is_none_or(|n| n <= MAX_SESSION_BYTES),
            "{:?}",
            parsed.find.current_match_start
        );
    }

    #[test]
    fn proof28_table_aggregate_overflow_not_inf() {
        use crate::table::parse_table;
        use crate::table_ops::{group_by, Agg};
        // Sum overflowing f64 must not render as inf/nan.
        let t = parse_table("g,v\na,1e308\na,1e308\n", ',');
        let out = group_by(&t, true, 0, 1, Agg::Sum).unwrap();
        let cell = &out.rows[1][1];
        assert!(
            !cell.contains("inf") && !cell.contains("NaN") && !cell.is_empty(),
            "aggregate cell: {cell:?}"
        );
    }

    #[test]
    fn proof28_color_css_grammar_spaces() {
        use crate::colors::parse_color;
        // CSS function/dimension/percentage tokens cannot
        // contain spaces; "5." is not a CSS number.
        assert!(parse_color("rgb (255, 0, 0)").is_none());
        assert!(parse_color("hsl(120 deg, 100%, 50%)").is_none());
        assert!(parse_color("rgb(50 %, 0%, 0%)").is_none());
        assert!(parse_color("rgb(5., 0, 0)").is_none());
        // Guards.
        assert!(parse_color("rgb(255, 0, 0)").is_some());
        assert!(parse_color("hsl(120deg, 100%, 50%)").is_some());
    }

    #[test]
    fn proof28_keymap_emacs_format_keeps_shift() {
        use crate::keymap::{parse_stroke, Key, KeyStroke};
        // Emacs rendering must round-trip: Shift+Tab is not Tab.
        let stroke = KeyStroke::new(false, false, true, false, Key::Tab);
        let rendered = stroke.format_emacs();
        assert_eq!(parse_stroke(&rendered).unwrap(), stroke, "{rendered}");
        let stroke = KeyStroke::new(false, false, true, false, Key::F(5));
        let rendered = stroke.format_emacs();
        assert_eq!(parse_stroke(&rendered).unwrap(), stroke, "{rendered}");
    }

    #[test]
    fn proof28_schema_diff_not_polarity() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{schema_diff, ChangeKind};
        // Tightening inside `not` loosens the outer schema:
        // minLength 5 -> 10 inside not admits more values.
        let old = parse_json("{\"not\":{\"type\":\"string\",\"minLength\":5}}").unwrap();
        let new = parse_json("{\"not\":{\"type\":\"string\",\"minLength\":10}}").unwrap();
        let diff = schema_diff(&old, &new);
        assert!(!diff.is_empty());
        assert!(
            diff.iter().all(|c| c.kind != ChangeKind::Breaking),
            "{diff:?}"
        );
    }

    #[test]
    fn proof28_generate_example_pattern_exemption_narrow() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{generate_example, validate};
        // A pattern elsewhere must not exempt a length
        // violation: contradictory min/maxLength cannot
        // validate, pattern or not.
        let schema = parse_json(
            "{\"type\":\"string\",\"pattern\":\"^a+$\",\"minLength\":100,\"maxLength\":2}",
        )
        .unwrap();
        match generate_example(&schema, 1) {
            Err(_) => {}
            Ok(example) => {
                let report = validate(&schema, &example).unwrap();
                assert!(report.valid, "invalid example {example:?}");
            }
        }
    }

    #[test]
    fn proof28_rewrap_preserves_crlf() {
        use crate::analysis::rewrap_text;
        // CRLF prose must not silently become LF.
        let text = "one two three four five six seven eight nine ten eleven twelve\r\n";
        let out = rewrap_text(text, 20);
        assert!(out.contains("\r\n"), "{out:?}");
        assert!(!out.replace("\r\n", "").contains('\n'), "{out:?}");
    }

    #[test]
    fn proof28_diff_reconstruct_forged_ops() {
        use crate::diff::{Diff, DiffOp};
        // Forged ops that skip/repeat lines must not
        // reconstruct a plausible-looking wrong text silently:
        // reconstruction covers new_lines exactly or is empty.
        let d = Diff {
            old_lines: vec!["a".into(), "b".into()],
            new_lines: vec!["a".into(), "b".into()],
            ops: vec![DiffOp::Equal { old: 1, new: 1 }],
            coarse: false,
            old_trailing_newline: true,
            new_trailing_newline: true,
        };
        assert_eq!(d.reconstruct_new(), "");
    }
}
