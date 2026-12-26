//! Proof/depth round 36: hostile/false-ready seams rounds
//! 2-35 left behind, mostly the proof35 candidate list
//! (profile_import unknown value shapes and inline-table
//! multi-line refusal, vt forged span floors, host_osc
//! urgency-only empty partials, announce sanitised
//! reassembly, capabilities forged name/version, ime
//! forged text accessors, search highlight caps, macro
//! chord labels) plus fresh finds (vt ScanReport forged
//! Debug/counts, search step/highlight current honesty).
//! Seeded tests first, verified failing on the proof-35
//! tree, then fixed fail-closed. Chief-calls are listed
//! in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof36_profile_unknown_value_shapes_refuse() {
        use crate::profile_import::import_alacritty;
        // Unknown keys were never shape-validated at top
        // level (proof35 chief-call): a file alacritty
        // itself cannot load still imported its shell.
        for toml in [
            "note = garbage\n[shell]\nprogram = \"bash\"\n",
            "note = [1,,2]\n[shell]\nprogram = \"bash\"\n",
            "note = { a = 1, a = 2 }\n[shell]\nprogram = \"bash\"\n",
            "note = 1.2.3\n[shell]\nprogram = \"bash\"\n",
            "note = 01\n[shell]\nprogram = \"bash\"\n",
            "note = 1__2\n[shell]\nprogram = \"bash\"\n",
            "note = 0x\n[shell]\nprogram = \"bash\"\n",
            "note = 2026-13-01\n[shell]\nprogram = \"bash\"\n",
            "[font]\nsize = big\n[shell]\nprogram = \"bash\"\n",
            "note = true false\n[shell]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
            assert!(
                report.skipped.iter().any(|s| s.contains("malformed")),
                "{toml:?}: {:?}",
                report.skipped
            );
        }
        // Honest neighbours: every TOML scalar family,
        // nested arrays/tables, trailing comments.
        for toml in [
            "note = 1_000 # count\n[shell]\nprogram = \"bash\"\n",
            "note = 0xDEAD_beef\n[shell]\nprogram = \"bash\"\n",
            "note = 0o755\n[shell]\nprogram = \"bash\"\n",
            "note = 0b1010\n[shell]\nprogram = \"bash\"\n",
            "note = -1.5e+10\n[shell]\nprogram = \"bash\"\n",
            "note = +inf\n[shell]\nprogram = \"bash\"\n",
            "note = nan\n[shell]\nprogram = \"bash\"\n",
            "note = 1979-05-27T07:32:00Z\n[shell]\nprogram = \"bash\"\n",
            "note = 1979-05-27 07:32:00.5\n[shell]\nprogram = \"bash\"\n",
            "note = 07:32:00\n[shell]\nprogram = \"bash\"\n",
            "note = [1, \"two\", [3.0], { four = true }]\n\
             [shell]\nprogram = \"bash\"\n",
            "[window]\nopacity = 0.9\ndimensions = { columns = 80, lines = 24 }\n\
             [shell]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command, ["bash"], "{toml:?}");
        }
    }

    #[test]
    fn proof36_profile_inline_table_multiline_refusal() {
        use crate::profile_import::import_alacritty;
        // An inline table may not span lines (TOML 1.0)
        // except inside a value that may: an array or a
        // triple-quoted string. The unknown-key path read
        // the continuation line as fresh config and
        // imported; an inline table inside a multi-line
        // array spanning lines is the same error.
        for toml in [
            "note = { a = 1, # draft\n  b = 2 }\n[shell]\nprogram = \"bash\"\n",
            "note = [\n  { a = 1,\n    b = 2 },\n]\n[shell]\nprogram = \"bash\"\n",
            "shell = {\n  program = \"bash\"\n}\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
            assert!(
                report.skipped.iter().any(|s| s.contains("malformed")),
                "{toml:?}: {:?}",
                report.skipped
            );
        }
        // Honest neighbours: newlines inside an array or
        // triple-quoted value within an inline table, and
        // comments inside a multi-line array value.
        for (toml, want) in [
            (
                "note = { a = [\n  1, # one\n  2,\n] }\n[shell]\nprogram = \"bash\"\n",
                vec!["bash"],
            ),
            (
                "shell = { program = \"bash\", args = [\n  \"-l\",\n] }\n",
                vec!["bash", "-l"],
            ),
            (
                "note = [\n  { a = 1 }, # first\n  { b = 2 },\n]\n\
                 [shell]\nprogram = \"bash\"\n",
                vec!["bash"],
            ),
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command, want, "{toml:?}");
        }
    }

    #[test]
    fn proof36_vt_csi_span_floors() {
        use crate::vt::{scan, Risk, SequenceKind};
        // No CSI record is one byte, and a marker or
        // intermediate lengthens the shortest honest form
        // (C1 introducer + marker/intermediates + final).
        // A one-byte control relabelled Sgr/Window, or RIS
        // relabelled a benign intermediate/marker form,
        // risked Benign/Stateful on span alone.
        let mut seq = scan(b"\x05").sequences.remove(0);
        seq.kind = SequenceKind::Sgr;
        seq.final_byte = Some(b'm');
        assert_eq!(seq.risk(), Risk::Malformed);
        seq.kind = SequenceKind::Window;
        seq.final_byte = Some(b't');
        assert_eq!(seq.risk(), Risk::Malformed);
        for (kind, fin, marker, inter) in [
            (SequenceKind::Edit, b't', None, vec![b'$']),
            (SequenceKind::Cursor, b'q', None, vec![b' ']),
            (SequenceKind::Mode, b'h', Some(b'?'), Vec::new()),
            (SequenceKind::Mode, b'{', None, vec![b'#']),
        ] {
            let mut seq = scan(b"\x1bc").sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::HostCommand);
            seq.kind = kind;
            seq.final_byte = Some(fin);
            seq.private_marker = marker;
            seq.intermediates = inter;
            assert_eq!(seq.risk(), Risk::Malformed, "{kind:?} {fin}");
        }
        // Honest shortest forms keep their risk: C1 CSI
        // plain and intermediate, ESC CSI, ENQ query.
        for (input, kind, risk) in [
            (&b"\x9bm"[..], SequenceKind::Sgr, Risk::Benign),
            (b"\x9b$t", SequenceKind::Edit, Risk::Benign),
            (b"\x1b[?25h", SequenceKind::Mode, Risk::Stateful),
            (b"\x05", SequenceKind::Query, Risk::Sensitive),
        ] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, kind, "{input:?}");
            assert_eq!(seq.risk(), risk, "{input:?}");
        }
    }

    #[test]
    fn proof36_vt_osc_string_span_floors() {
        use crate::vt::{scan, Risk, SequenceKind};
        // An OSC record carries at least introducer +
        // command digits + terminator; a string record at
        // least introducer + terminator. Shorter spans
        // relabelled Title/Clipboard/Dcs risked their
        // claimed kind on fields alone.
        let mut seq = scan(b"\x1bc").sequences.remove(0);
        seq.kind = SequenceKind::Title;
        seq.final_byte = None;
        seq.osc_command = Some(0);
        assert_eq!(seq.risk(), Risk::Malformed);
        seq.kind = SequenceKind::Clipboard;
        seq.osc_command = Some(52);
        seq.end = seq.start + 3;
        assert_eq!(seq.risk(), Risk::Malformed);
        seq.kind = SequenceKind::Notification;
        seq.osc_command = Some(777);
        seq.end = seq.start + 4;
        assert_eq!(seq.risk(), Risk::Malformed);
        let mut seq = scan(b"\x07").sequences.remove(0);
        seq.kind = SequenceKind::Dcs;
        assert_eq!(seq.risk(), Risk::Malformed);
        // Honest shortest C1 forms keep their risk.
        for (input, kind, risk) in [
            (&b"\x9d0\x9c"[..], SequenceKind::Title, Risk::Stateful),
            (b"\x9d52;\x9c", SequenceKind::Clipboard, Risk::Sensitive),
            (b"\x90\x9c", SequenceKind::Dcs, Risk::Sensitive),
            (b"\x9d66;\x9c", SequenceKind::Sgr, Risk::Benign),
        ] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, kind, "{input:?}");
            assert_eq!(seq.risk(), risk, "{input:?}");
        }
    }

    #[test]
    fn proof36_vt_scan_report_forged_debug_and_counts() {
        use crate::vt::{scan, ScanReport, SequenceKind, MAX_SEQUENCES};
        // Forged report past the producer sequence cap:
        // derived Debug echoed the whole vec and the
        // counters scanned it whole, unlike every sibling
        // report summary.
        let one = scan(b"a").sequences.remove(0);
        let report = ScanReport {
            sequences: vec![one; MAX_SEQUENCES + 50_000],
            truncated_input: false,
            bytes_scanned: usize::MAX,
        };
        let debug = format!("{report:?}");
        assert!(!debug.contains("Sequence"), "{debug:.200}");
        assert!(debug.len() < 512, "{}", debug.len());
        assert!(report.count_kind(SequenceKind::Text) <= MAX_SEQUENCES);
        assert!(report.malformed_count() <= MAX_SEQUENCES);
        // Honest report still counts and debugs.
        let report = scan(b"ab\x1b[31m");
        assert_eq!(report.count_kind(SequenceKind::Text), 1);
        assert!(format!("{report:?}").contains("truncated_input: false"));
    }

    #[test]
    fn proof36_host_osc_critical_empty_partial_protected() {
        use crate::host_osc::{NotificationAssembler, Urgency};
        // An urgency-only first chunk (icon-first or empty
        // title, u=2) is an empty partial, so eviction
        // dropped the critical alert before normal text
        // partials, and a critical empty chunk arriving at
        // a text-full cap was dropped outright.
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=crit:p=icon:u=2:d=0;AAAA").is_none());
        for i in 0..7 {
            assert!(asm.feed_osc99(&format!("i=t{i}:d=0;Title{i}")).is_none());
        }
        assert!(asm.feed_osc99("i=t7:d=0;Title7").is_none());
        let done = asm.feed_osc99("i=crit:d=1;Alert").expect("crit survived");
        assert_eq!(done.title, "Alert");
        assert_eq!(done.urgency, Urgency::Critical);
        // Incoming critical empty chunk at a text-full
        // cap seats by evicting the LRU text partial.
        let mut asm = NotificationAssembler::new();
        for i in 0..8 {
            assert!(asm.feed_osc99(&format!("i=t{i}:d=0;Title{i}")).is_none());
        }
        assert!(asm.feed_osc99("i=crit:u=2:d=0;").is_none());
        let done = asm.feed_osc99("i=crit:d=1;Alert").expect("crit seated");
        assert_eq!(done.urgency, Urgency::Critical);
        let done = asm.feed_osc99("i=t0:d=1;X").expect("one-shot");
        assert_eq!(done.title, "X", "t0 was evicted, not crit");
        // A normal empty chunk still never evicts text.
        let mut asm = NotificationAssembler::new();
        for i in 0..8 {
            assert!(asm.feed_osc99(&format!("i=t{i}:d=0;Title{i}")).is_none());
        }
        assert!(asm.feed_osc99("i=x:u=1:d=0;").is_none());
        for i in 0..8 {
            let done = asm
                .feed_osc99(&format!("i=t{i}:d=1;!"))
                .expect("pending survived");
            assert_eq!(done.title, format!("Title{i}!"));
        }
    }

    #[test]
    fn proof36_announce_sanitised_reassembly() {
        use crate::announce::{
            command_finished, tab_activity, AnnounceCategory, Announcement, Announcer, Politeness,
        };
        // Sanitising removes ZWJ/variation selectors the
        // secret-marker normaliser deliberately keeps
        // (legitimate joiners elsewhere), so a marker
        // split by one reassembled only in the spoken
        // text. Fixtures are runtime-constructed.
        let value = ["hunt", "er2"].concat();
        for split in ['\u{200d}', '\u{200c}', '\u{fe0f}'] {
            let command = format!("deploy pass{split}word={value}");
            let (spoken, _) = command_finished(&command, Some(0), None);
            assert!(!spoken.contains(&value), "{split:?}: {spoken:?}");
            assert!(spoken.starts_with("Command"), "{spoken:?}");
            let title = format!("pass{split}word={value}");
            let (spoken, _) = tab_activity(&title, false);
            assert!(!spoken.contains(&value), "{split:?}: {spoken:?}");
        }
        // The generic queue/spoken surface is spoken too:
        // a secret-marker announcement is refused, and a
        // forged one speaks nothing.
        let text = format!("pass{}word={value}", '\u{200d}');
        let mut announcer = Announcer::new();
        assert!(!announcer.announce(&text, Politeness::Polite, AnnounceCategory::General, 0));
        assert_eq!(announcer.pending(), 0);
        let forged = Announcement {
            text,
            politeness: Politeness::Polite,
            category: AnnounceCategory::General,
            created_ms: 0,
            repeat_count: 1,
        };
        assert_eq!(forged.spoken(), "");
        // Plain neighbours still speak, joiners included.
        let (spoken, _) = command_finished("deploy", Some(0), None);
        assert_eq!(spoken, "deploy finished");
        assert!(announcer.announce(
            "family \u{1f468}\u{200d}\u{1f469} done",
            Politeness::Polite,
            AnnounceCategory::General,
            0
        ));
    }

    #[test]
    fn proof36_capabilities_forged_name_version_canonicalised() {
        use crate::capabilities::{from_env, Capabilities, Feature, Support};
        // Forged identity fields survived observe/set
        // refresh (only colour depth canonicalised), and
        // child_env dropped an honest spaced program name
        // for failing the TERM shape it is not.
        let mut caps = Capabilities::default();
        caps.terminal_name = Some(format!("evil\x1b]52;c;AAAA\x07{}", "x".repeat(500)));
        caps.terminal_version = Some(format!("1.0\x07{}", "y".repeat(500)));
        caps.term = Some("not a term; rm".to_string());
        caps.observe(Feature::Italic, Support::Advertised);
        let name = caps.terminal_name.clone().expect("name kept sanitised");
        assert!(
            !name.contains('\x1b') && name.chars().count() <= 128,
            "{name:?}"
        );
        let version = caps.terminal_version.clone().expect("version kept");
        assert!(!version.contains('\x07') && version.chars().count() <= 128);
        assert_eq!(caps.term, None);
        let child = caps.child_env();
        assert!(child.iter().all(|(_, v)| !v.contains('\x1b')), "{child:?}");
        assert!(child.iter().all(|(_, v)| v.chars().count() <= 128));
        // Honest spaced TERM_PROGRAM exports as itself.
        let caps = from_env(&[
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("TERM_PROGRAM".to_string(), "Visual Studio Code".to_string()),
        ]);
        assert!(caps
            .child_env()
            .contains(&("TERM_PROGRAM".to_string(), "Visual Studio Code".to_string())));
        // Debug stays lengths-only for forged fields.
        let mut caps = Capabilities::default();
        caps.terminal_name = Some("z".repeat(100_000));
        let debug = format!("{caps:?}");
        assert!(debug.len() < 256, "{}", debug.len());
    }

    #[test]
    fn proof36_ime_forged_text_accessors_capped() {
        use crate::ime_plan::{
            CandidateList, LabelStyle, Preedit, Segment, MAX_CANDIDATES, MAX_CANDIDATE_CHARS,
            MAX_PREEDIT_CHARS,
        };
        // Count accessors capped at producer domains
        // (proof35), but the text accessors handed a
        // forged candidate/preedit segment whole,
        // controls included, to the painter.
        let list = CandidateList {
            items: vec![format!("\x1b[31m{}", "a".repeat(5_000))],
            selected: 0,
            page_size: 10,
            labels: LabelStyle::Digits,
        };
        let selected = list.selected_text().expect("selected");
        assert!(
            selected.chars().count() <= MAX_CANDIDATE_CHARS,
            "{selected:?}"
        );
        assert!(!selected.contains('\x1b'), "{selected:?}");
        let page = list.page_items();
        assert_eq!(page.len(), 1);
        assert!(page[0].2.chars().count() <= MAX_CANDIDATE_CHARS);
        assert!(!page[0].2.contains('\x1b'));
        let preedit = Preedit {
            text: format!("\x07{}", "b".repeat(5_000)),
            cursor: 0,
            segments: vec![Segment {
                start: 0,
                end: 5_001,
                focused: true,
            }],
        };
        let segment = preedit.segment_text(0).expect("segment");
        assert!(segment.chars().count() <= MAX_PREEDIT_CHARS);
        assert!(!segment.contains('\x07'), "{segment:?}");
        // Honest neighbours pass through untouched,
        // joiners included; cap constants stay linked.
        assert_eq!(MAX_CANDIDATES, 512);
        let list = CandidateList::validate(
            vec!["\u{1f468}\u{200d}\u{1f469}".to_string()],
            0,
            10,
            LabelStyle::Digits,
        )
        .unwrap();
        assert_eq!(list.selected_text(), Some("\u{1f468}\u{200d}\u{1f469}"));
    }

    #[test]
    fn proof36_search_highlight_line_and_current_caps() {
        use crate::search::{
            highlight_spans, match_density, spans_on_line, step, HighlightSpan, SearchMatch,
            MAX_PLAIN_MATCHES, MAX_SEARCH_LINES,
        };
        // Line was the one uncapped match field: a forged
        // line minted a paint/density row past every
        // searched line. A current index that cannot be
        // painted (past the examined cap, out of range, or
        // on a dropped match) silently painted no current
        // run instead of refusing.
        let forged = [
            SearchMatch {
                line: usize::MAX,
                col: 0,
                len: 1,
            },
            SearchMatch {
                line: MAX_SEARCH_LINES,
                col: 0,
                len: 1,
            },
            SearchMatch {
                line: 3,
                col: 0,
                len: 2,
            },
        ];
        let spans = highlight_spans(&forged, Some(2));
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(spans[0].line, 3);
        assert!(spans[0].current);
        assert_eq!(match_density(&forged), vec![(3, 1)]);
        assert!(highlight_spans(&forged, Some(0)).is_empty());
        assert!(highlight_spans(&forged, Some(99)).is_empty());
        let many = vec![
            SearchMatch {
                line: 0,
                col: 0,
                len: 1
            };
            MAX_PLAIN_MATCHES + 1
        ];
        assert!(highlight_spans(&many, Some(MAX_PLAIN_MATCHES)).is_empty());
        assert_eq!(step(&many, Some(MAX_PLAIN_MATCHES), true), None);
        // Forged spans handed back to the painter are
        // validated, not sliced whole.
        let bad = [HighlightSpan {
            line: 3,
            start: 0,
            end: usize::MAX,
            current: false,
        }];
        assert!(spans_on_line(&bad, 3).is_empty());
        // Honest neighbours unchanged.
        let honest = [
            SearchMatch {
                line: 1,
                col: 0,
                len: 2,
            },
            SearchMatch {
                line: 1,
                col: 2,
                len: 2,
            },
        ];
        let spans = highlight_spans(&honest, Some(1));
        assert_eq!(spans.len(), 1);
        assert!(spans[0].current);
        assert_eq!(spans_on_line(&spans, 1).len(), 1);
        assert_eq!(step(&honest, Some(0), true), Some(1));
    }

    #[test]
    fn proof36_macro_chord_label_definition_roundtrip() {
        use crate::keybindings::Chord;
        use crate::macro_plan::parse_definition;
        // A chord label is the definition spelling, but
        // `:` and `;` keys broke it: the header split at
        // the chord's own colon, and the step split at
        // the chord's own semicolon.
        for chord_text in ["Ctrl+:", "Ctrl+;"] {
            let chord = Chord::parse(chord_text).unwrap();
            assert_eq!(chord.label(), chord_text);
            let definition = format!("greet on {chord_text}: text \"hi\"");
            let plan =
                parse_definition(&definition).unwrap_or_else(|e| panic!("{definition:?}: {e}"));
            assert_eq!(plan.trigger, Some(chord), "{definition:?}");
            let definition = format!("greet: key {chord_text}; text \"hi\"");
            let plan =
                parse_definition(&definition).unwrap_or_else(|e| panic!("{definition:?}: {e}"));
            assert_eq!(plan.steps.len(), 2, "{definition:?}");
        }
        // Bare semicolon key step, then a real separator.
        let plan = parse_definition("greet: key ;; text \"hi\"").unwrap();
        assert_eq!(plan.steps.len(), 2);
        // Honest neighbours and refusals unchanged.
        assert!(parse_definition("greet on Ctrl+Shift+T: text \"hi\"").is_ok());
        assert!(parse_definition("greet: text \"a;b:c\"").is_ok());
        assert!(parse_definition("greet on Ctrl+C: text \"hi\"").is_err());
        assert!(parse_definition("greet text \"hi\"").is_err());
    }

    #[test]
    fn proof36_ime_render_plan_candidate_origin_honesty() {
        use crate::ime_plan::{ImeSession, LabelStyle};
        // Session fields are private, so a forged session
        // is not constructible; the render seam is grid
        // geometry. On a one-row grid the candidate
        // window was placed on the preedit row itself,
        // claiming a window that can only paint over the
        // composition it belongs to.
        let mut session = ImeSession::new();
        session.update_preedit("abc", 3, Vec::new()).unwrap();
        session
            .update_candidates(vec!["x".to_string()], 0, 9, LabelStyle::Digits)
            .unwrap();
        let plan = session.render_plan(0, 0, 80, 1).expect("plan");
        assert_eq!(plan.candidate_origin, None, "{plan:?}");
        // Two rows: below when there is room, above at
        // the bottom row, never the anchor row.
        let plan = session.render_plan(0, 0, 80, 2).expect("plan");
        assert_eq!(plan.candidate_origin, Some((0, 1)));
        let plan = session.render_plan(0, 1, 80, 2).expect("plan");
        assert_eq!(plan.candidate_origin, Some((0, 0)));
    }

    #[test]
    fn proof36_macro_forged_chord_summary_labels() {
        use crate::keybindings::{Chord, Key, Modifiers};
        use crate::macro_plan::{MacroPlan, MacroStep};
        // A forged trigger/step chord outside the parser
        // domain (F0, control char) labelled itself as a
        // bindable-looking chord in summary/describe.
        let plan = MacroPlan {
            name: "greet".to_string(),
            trigger: Some(Chord::new(Modifiers::CTRL, Key::F(0))),
            steps: vec![MacroStep::Key(Chord::new(
                Modifiers::NONE,
                Key::Char('\x07'),
            ))],
            total_text_bytes: 0,
            total_delay_ms: 0,
            submits_command: false,
            warnings: Vec::new(),
        };
        assert!(!plan.summary().contains("F0"), "{}", plan.summary());
        assert!(
            !plan.steps[0].describe().contains("U0007"),
            "{}",
            plan.steps[0].describe()
        );
        // Honest chords label as before.
        let plan =
            crate::macro_plan::parse_definition("greet on Ctrl+Shift+T: key F3; text \"hi\"")
                .unwrap();
        assert!(
            plan.summary().contains("Ctrl+Shift+T"),
            "{}",
            plan.summary()
        );
        assert_eq!(plan.steps[0].describe(), "key F3");
    }

    #[test]
    fn proof36_search_match_at_line_cap() {
        use crate::search::{match_at, SearchMatch, MAX_SEARCH_LINES};
        // Click-to-select honoured a forged line past
        // every searched line, like highlight did.
        let forged = [SearchMatch {
            line: MAX_SEARCH_LINES,
            col: 0,
            len: 2,
        }];
        assert_eq!(match_at(&forged, MAX_SEARCH_LINES, 0), None);
        let honest = [SearchMatch {
            line: 3,
            col: 1,
            len: 2,
        }];
        assert_eq!(match_at(&honest, 3, 2), Some(0));
        assert_eq!(match_at(&honest, 3, 3), None);
    }

    #[test]
    fn proof36_vt_escape_other_marker_span_floor() {
        use crate::vt::{scan, Risk, SequenceKind};
        // A private marker proves CSI, whose shortest
        // form is introducer + marker + final; RIS
        // relabelled a marker EscapeOther risked Stateful
        // on a two-byte span no such record can have.
        let mut seq = scan(b"\x1bc").sequences.remove(0);
        seq.kind = SequenceKind::EscapeOther;
        seq.final_byte = Some(b'z');
        seq.private_marker = Some(b'?');
        assert_eq!(seq.risk(), Risk::Malformed);
        // Honest C1 marker form and ESC form keep risk.
        for input in [&b"\x9b?z"[..], b"\x1b7"] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::EscapeOther, "{input:?}");
            assert_eq!(seq.risk(), Risk::Stateful, "{input:?}");
        }
    }

    #[test]
    fn proof36_capabilities_child_env_forged_term() {
        use crate::capabilities::{Capabilities, Feature, Support};
        // child_env checked the forged TERM shape, but a
        // sane-shaped forged TERM contradicting the
        // feature evidence still exported: mono evidence
        // with TERM=xterm-256color tells children colour
        // the capability set denies.
        let mut caps = Capabilities::default();
        caps.term = Some("xterm-256color".to_string());
        caps.color_depth_bits = 1;
        caps.set(Feature::Palette256, Support::No);
        caps.set(Feature::TrueColor, Support::No);
        let child = caps.child_env();
        assert!(
            !child.contains(&("TERM".to_string(), "xterm-256color".to_string())),
            "{child:?}"
        );
        // Honest agreement exports as written.
        let mut caps = Capabilities::default();
        caps.term = Some("xterm-256color".to_string());
        caps.observe(Feature::Palette256, Support::Advertised);
        assert!(caps
            .child_env()
            .contains(&("TERM".to_string(), "xterm-256color".to_string())));
    }
}
