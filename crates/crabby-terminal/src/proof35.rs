//! Proof/depth round 35: hostile/false-ready seams rounds
//! 2-34 left behind, mostly the proof34 candidate list
//! (profile_import multiline triple-quoted values and
//! quoted section keys, grid ESC DEL padding, host_osc
//! text-first eviction, capabilities colour-depth, ime
//! forged caps) plus fresh finds (marker-DECTST relabel,
//! charset span floor, completing-chunk eviction, secret
//! markers split by escape sequences). Seeded tests
//! first, verified failing on the proof-34 tree, then
//! fixed fail-closed. Chief-calls are listed in the
//! commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof35_profile_multiline_triple_content_not_config() {
        use crate::profile_import::import_alacritty;
        // A multi-line triple-quoted unknown value is one
        // string: the `[shell]` / `program` lines inside
        // it are string content, not config. The line
        // parser read them as a real shell section and
        // imported the string's program (or refused the
        // real one as a duplicate).
        let report = import_alacritty(
            "[other]\nnote = \"\"\"\n[shell]\nprogram = \"evil\"\n\"\"\"\n\
             [shell]\nprogram = \"bash\"\n",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash"]);
        // An unterminated triple-quoted value makes the
        // whole file invalid TOML; importing the shell
        // written before it is false-ready.
        let report =
            import_alacritty("[shell]\nprogram = \"bash\"\n[other]\nnote = \"\"\"\nnever closed\n");
        assert!(report.profiles.is_empty(), "{:?}", report.profiles);
        assert!(
            report.skipped.iter().any(|s| s.contains("malformed")),
            "{:?}",
            report.skipped
        );
    }

    #[test]
    fn proof35_profile_multiline_triple_program_args() {
        use crate::profile_import::import_alacritty;
        // Multi-line triple-quoted program (proof34 did
        // single-line only): the newline after the
        // opening delimiter is trimmed by TOML.
        let report = import_alacritty("[shell]\nprogram = \"\"\"\nbash\n\"\"\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash"]);
        // A triple-quoted arg containing a quote and a
        // comma: the array splitter toggled quote state
        // per `"` and split inside the string.
        let report = import_alacritty("[shell]\nprogram = \"bash\"\nargs = [\"\"\"a\"b,c\"\"\"]\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash", "a\"b,c"]);
        // Multi-line array whose comment mentions `]`:
        // the join stopped at the comment and the rest
        // of the array was lost/refused.
        let report = import_alacritty(
            "[shell]\nprogram = \"bash\"\nargs = [\n  \"-l\", # ]\n  \"-x\",\n]\n",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash", "-l", "-x"]);
    }

    #[test]
    fn proof35_profile_bracket_in_string_or_comment_no_eat() {
        use crate::profile_import::import_alacritty;
        // `[` inside a string value or a trailing comment
        // is not an array opening: the multi-line join
        // ate the following lines (args, or the whole
        // `[shell]` section) looking for a `]`.
        for (toml, want) in [
            (
                "[shell]\nprogram = \"foo[bar\"\nargs = [\"-l\"]\n",
                vec!["foo[bar", "-l"],
            ),
            (
                "note = \"[abc\"\n[shell]\nprogram = \"bash\"\n",
                vec!["bash"],
            ),
            (
                "[shell]\nprogram = \"bash\" # [draft\nargs = [\"-l\"]\n",
                vec!["bash", "-l"],
            ),
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command, want, "{toml:?}");
        }
    }

    #[test]
    fn proof35_profile_section_header_honesty() {
        use crate::profile_import::import_alacritty;
        // A quoted section segment may contain `]`: the
        // header closed at the quoted bracket, the real
        // section never took effect, and its `program`
        // collided with the shell's as a duplicate.
        let report =
            import_alacritty("[shell]\nprogram = \"bash\"\n[\"x]y\"]\nprogram = \"evil\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash"]);
        // Array-of-tables headers are real TOML (alacritty
        // keybindings): keys under one are not shell keys
        // and must not collide with the shell program.
        let report = import_alacritty(
            "[shell]\nprogram = \"bash\"\n[[keyboard.bindings]]\n\
             key = \"x\"\nprogram = \"evil\"\n[[keyboard.bindings]]\nkey = \"y\"\n",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash"]);
        // A malformed section header refuses honestly
        // instead of silently keeping the previous
        // section (or reporting "no program configured"
        // for a program written under it).
        for toml in [
            "[shell\nprogram = \"bash\"\n",
            "[shell] garbage\nprogram = \"bash\"\n",
            "[shell]]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert!(report.profiles.is_empty(), "{toml:?}");
            assert!(
                report.skipped.iter().any(|s| s.contains("malformed")),
                "{toml:?}: {:?}",
                report.skipped
            );
        }
    }

    #[test]
    fn proof35_profile_duplicate_unknown_and_section_redefinition() {
        use crate::profile_import::import_alacritty;
        // Duplicate keys of any name are a TOML error
        // (proof32, inline tables); at top level an
        // unknown duplicate still imported the shell
        // from an invalid file.
        for toml in [
            "[font]\nsize = 1\nsize = 2\n[shell]\nprogram = \"bash\"\n",
            // Redefining a section is the same error.
            "[shell]\nprogram = \"bash\"\n[font]\nsize = 1\n[shell]\nargs = [\"-l\"]\n",
            // A dotted key defines its table closed; a
            // later header for it is invalid TOML.
            "shell.program = \"bash\"\n[shell]\nargs = [\"-l\"]\n",
            // Extending a defined key at top level.
            "note = 1\nnote.b = 2\n[shell]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
            assert!(
                report.skipped.iter().any(|s| s.contains("duplicate")),
                "{toml:?}: {:?}",
                report.skipped
            );
        }
        // Valid neighbours: super-table header after its
        // sub-table, same key name in different sections,
        // sibling dotted keys.
        for toml in [
            "[terminal.shell]\nprogram = \"bash\"\n[terminal]\n",
            "[font]\nsize = 1\n[window]\nsize = 2\n[shell]\nprogram = \"bash\"\n",
            "font.normal.family = \"x\"\nfont.bold.family = \"y\"\n\
             [shell]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command, ["bash"], "{toml:?}");
        }
    }

    #[test]
    fn proof35_grid_esc_del_padding() {
        use crate::grid_codec::Grid;
        // vt skips DEL padding after ESC (and inside ESC
        // intermediates); the grid landed the DEL as a
        // cell and printed the whole sequence tail.
        for (line, want) in [
            ("\x1b\x7f[31mvisible", "visible"),
            ("\x1b\x7f]0;title\x07visible", "visible"),
            ("\x1b\x7f(Bvisible", "visible"),
            ("\x1b(\x7fBvisible", "visible"),
            ("\x1b[31mvisible", "visible"),
            // Standalone DEL stays a pinned control cell
            // (proof34), like other controls.
            ("\x7fvisible", "\u{7f}visible"),
        ] {
            let grid = Grid::from_lines(&[line], 20);
            let text: String = (0..20)
                .map(|x| grid.get(x, 0).map(|c| c.ch).unwrap_or(' '))
                .collect();
            assert_eq!(text.trim_end(), want, "{line:?}: {text:?}");
        }
    }

    #[test]
    fn proof35_vt_marker_dectst_relabel() {
        use crate::vt::{scan, Risk, SequenceKind};
        // DECTST classification ignores the private
        // marker, so `CSI ?2y` is HostCommand/sensitive;
        // relabelled EscapeOther it risked Stateful
        // because proof34's `y` ambiguity exclusion only
        // applied marker-less and params are unrecorded.
        for marker in [b'?', b'>', b'=', b'<'] {
            let input = [0x1b, b'[', marker, b'2', b'y'];
            let mut seq = scan(&input).sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::HostCommand, "{input:?}");
            assert_eq!(seq.risk(), Risk::Sensitive, "{input:?}");
            seq.kind = SequenceKind::EscapeOther;
            assert_eq!(seq.risk(), Risk::Malformed, "{input:?}");
        }
        // Honest non-DECTST marker `y` is params-ambiguous
        // exactly like plain `CSI y`: Malformed risk,
        // never a Stateful claim the record cannot prove.
        let seq = scan(b"\x1b[?3y").sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::EscapeOther);
        assert_eq!(seq.risk(), Risk::Malformed);
        // Intermediate `y` is a different function
        // (proof34 neighbour stays Stateful).
        let seq = scan(b"\x1b[.y").sequences.remove(0);
        assert_eq!(seq.risk(), Risk::Stateful);
    }

    #[test]
    fn proof35_vt_charset_forged_span_floor() {
        use crate::vt::{scan, Risk, SequenceKind};
        // RIS / DECID relabelled Charset with a forged
        // selector intermediate: no honest charset record
        // is shorter than ESC + intermediates + final,
        // but the shape check had no span floor, so a
        // sensitive/query record downgraded to Stateful.
        for input in [&b"\x1bc"[..], b"\x1bZ"] {
            let mut seq = scan(input).sequences.remove(0);
            assert_ne!(seq.risk(), Risk::Stateful, "{input:?}");
            seq.kind = SequenceKind::Charset;
            seq.intermediates = vec![b'('];
            assert_eq!(seq.risk(), Risk::Malformed, "{input:?}");
        }
        // Honest designations, DEL padding included,
        // keep Stateful.
        for input in [&b"\x1b(B"[..], b"\x1b\x7f(B", b"\x1b(\x7fB"] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::Charset, "{input:?}");
            assert_eq!(seq.risk(), Risk::Stateful, "{input:?}");
        }
    }

    #[test]
    fn proof35_host_osc_text_first_eviction() {
        use crate::host_osc::NotificationAssembler;
        // Text-first creation at cap evicted the oldest
        // partial unconditionally: a text-bearing title
        // died while seven empty icon partials survived
        // (the harm proof34 fixed for icon-first).
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=t0:d=0;Title0").is_none());
        for i in 1..8 {
            assert!(asm.feed_osc99(&format!("i=i{i}:p=icon:d=0;AAAA")).is_none());
        }
        assert!(asm.feed_osc99("i=t8:d=0;Title8").is_none());
        let done = asm.feed_osc99("i=t0:d=1;!").expect("t0 survived");
        assert_eq!(done.title, "Title0!");
        // Recency: a partial refreshed by a later chunk
        // is the most recently active, not the eviction
        // victim; the stale neighbour goes instead.
        let mut asm = NotificationAssembler::new();
        for i in 0..8 {
            assert!(asm.feed_osc99(&format!("i=t{i}:d=0;Title{i}")).is_none());
        }
        assert!(asm.feed_osc99("i=t0:d=0:p=body;Body0").is_none());
        assert!(asm.feed_osc99("i=t8:d=0;Title8").is_none());
        let done = asm.feed_osc99("i=t0:d=1;!").expect("t0 survived");
        assert_eq!(done.title, "Title0!");
        assert_eq!(done.body, "Body0");
        let done = asm.feed_osc99("i=t1:d=1;X").expect("one-shot");
        assert_eq!(done.title, "X", "t1 was evicted, not t0");
    }

    #[test]
    fn proof35_host_osc_completing_chunk_no_evict() {
        use crate::host_osc::NotificationAssembler;
        // A completing chunk for a new id never joins an
        // assembly, but creating-then-removing its
        // partial at cap evicted a pending notification.
        let mut asm = NotificationAssembler::new();
        for i in 0..8 {
            assert!(asm.feed_osc99(&format!("i=t{i}:d=0;Title{i}")).is_none());
        }
        let done = asm.feed_osc99("i=new:d=1;Hello").expect("completes");
        assert_eq!(done.title, "Hello");
        // Empty completing chunk likewise evicts nothing.
        assert!(asm.feed_osc99("i=new2:d=1;").is_none());
        // An empty non-final text chunk is an empty
        // partial: at a text-full cap it is dropped, not
        // seated by evicting text (proof34's rule, text
        // spelling). Control-only payload sanitises to
        // empty and counts the same.
        assert!(asm.feed_osc99("i=x:d=0;").is_none());
        assert!(asm.feed_osc99("i=y:d=0:\u{202e}\u{200b}").is_none());
        for i in 0..8 {
            let done = asm
                .feed_osc99(&format!("i=t{i}:d=1;!"))
                .expect("pending survived");
            assert_eq!(done.title, format!("Title{i}!"));
        }
    }

    #[test]
    fn proof35_announce_secret_split_by_escape() {
        use crate::announce::{command_finished, tab_activity};
        // The secret check ran on the raw command, where
        // the CSI tail breaks the marker; stripping then
        // reassembled it for speaking. Fixtures are
        // runtime-constructed, never literal.
        let value = ["hunt", "er2"].concat();
        for split in ["\x1b[31m", "\x1b]0;x\x07"] {
            let command = format!("deploy pass{split}word={value}");
            let (spoken, _) = command_finished(&command, Some(0), None);
            assert!(!spoken.contains(&value), "{spoken:?}");
            assert!(spoken.starts_with("Command"), "{spoken:?}");
        }
        // Tab titles are spoken too: a marker there is
        // not voiced verbatim.
        let title = format!("pass{}word={value}", "\x1b[31m");
        let (spoken, _) = tab_activity(&title, false);
        assert!(!spoken.contains(&value), "{spoken:?}");
        // Plain neighbours still speak.
        let (spoken, _) = command_finished("deploy", Some(0), None);
        assert_eq!(spoken, "deploy finished");
        let (spoken, _) = tab_activity("build", false);
        assert_eq!(spoken, "New output in tab build");
    }

    #[test]
    fn proof35_capabilities_forged_depth_and_dumb_linux() {
        use crate::capabilities::{from_env, Capabilities, Feature, Support};
        // A forged colour depth outside the documented
        // {0,1,4,8,24} domain survived refresh: only
        // 24/8 were ever cleared.
        for forged in [2u8, 7, 16, 255] {
            let mut caps = Capabilities::default();
            caps.color_depth_bits = forged;
            caps.observe(Feature::Italic, Support::Advertised);
            assert_eq!(caps.color_depth_bits, 0, "forged {forged}");
        }
        // Honest mono/16-colour evidence is kept.
        for honest in [1u8, 4] {
            let mut caps = Capabilities::default();
            caps.color_depth_bits = honest;
            caps.observe(Feature::Italic, Support::Advertised);
            assert_eq!(caps.color_depth_bits, honest);
        }
        // `dumb` is a positive no-colour statement; the
        // linux branch after it resurrected 16 colours.
        let caps = from_env(&[("TERM".to_string(), "dumb-linux".to_string())]);
        assert_eq!(caps.color_depth_bits, 1);
        assert!(!caps.usable(Feature::Palette256));
        // Linux console with COLORTERM claiming truecolor:
        // the console caps colour at 16 regardless.
        let caps = from_env(&[
            ("TERM".to_string(), "linux".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
        ]);
        assert_eq!(caps.color_depth_bits, 4);
        assert!(!caps.usable(Feature::TrueColor));
        assert!(!caps.usable(Feature::Palette256));
    }

    #[test]
    fn proof35_ime_forged_caps() {
        use crate::ime_plan::{
            CandidateList, LabelStyle, Preedit, Segment, MAX_CANDIDATES, MAX_PREEDIT_CHARS,
            MAX_SEGMENTS,
        };
        // Forged preedit past every producer cap: the
        // accessors counted/collected it whole.
        let preedit = Preedit {
            text: "a".repeat(5_000),
            cursor: 5_000,
            segments: vec![Segment {
                start: 0,
                end: 5_000,
                focused: true,
            }],
        };
        assert_eq!(preedit.char_count(), MAX_PREEDIT_CHARS);
        assert_eq!(preedit.cell_width(), MAX_PREEDIT_CHARS);
        assert_eq!(preedit.cursor_cells(), MAX_PREEDIT_CHARS);
        assert_eq!(
            preedit.segment_text(0).map(|s| s.chars().count()),
            Some(MAX_PREEDIT_CHARS)
        );
        // Focused segment past the examined segment cap
        // is not found by scanning a forged vec whole.
        let mut segments: Vec<Segment> = (0..MAX_SEGMENTS)
            .map(|i| Segment {
                start: i,
                end: i + 1,
                focused: false,
            })
            .collect();
        segments.push(Segment {
            start: MAX_SEGMENTS,
            end: MAX_SEGMENTS + 1,
            focused: true,
        });
        let preedit = Preedit {
            text: "a".repeat(MAX_SEGMENTS + 1),
            cursor: 0,
            segments,
        };
        assert_eq!(preedit.focused_segment(), None);
        // Forged candidate list past the producer cap:
        // paging/selection stay inside the capped domain.
        let list = CandidateList {
            items: (0..MAX_CANDIDATES + 88).map(|i| format!("c{i}")).collect(),
            selected: MAX_CANDIDATES + 87,
            page_size: 10,
            labels: LabelStyle::Digits,
        };
        assert_eq!(list.page_count(), MAX_CANDIDATES.div_ceil(10));
        assert_eq!(
            list.selected_text(),
            Some(format!("c{}", MAX_CANDIDATES - 1).as_str())
        );
    }

    #[test]
    fn proof35_search_report_forged_debug() {
        use crate::search::{SearchMatch, SearchReport};
        // Forged report: truncation counters set but the
        // headline flag cleared, and a match vec past the
        // producer cap. Derived Debug echoed the lie and
        // the whole vec; every sibling summary folds
        // inconsistency into truncated and caps counts.
        let report = SearchReport {
            matches: vec![
                SearchMatch {
                    line: 0,
                    col: 0,
                    len: 1
                };
                200_000
            ],
            truncated: false,
            match_cap_hit: false,
            lines_dropped: 5,
            lines_truncated: 0,
            query_too_long: false,
            examined_truncated: false,
        };
        let debug = format!("{report:?}");
        assert!(debug.contains("truncated: true"), "{debug:.200}");
        assert!(!debug.contains("SearchMatch"), "{debug:.200}");
        assert!(debug.len() < 512, "{}", debug.len());
    }

    #[test]
    fn proof35_image_assembler_invalid_begin_not_in_progress() {
        use crate::image_plan::{Dimension, ITerm2Assembler, ITerm2Image};
        // A forged header poisoned the assembly but was
        // still stored: in_progress claimed an image was
        // arriving and push_part accepted parts for it.
        let forged = ITerm2Image {
            name: Some("../../etc/evil".to_string()),
            declared_size: None,
            decoded_len: 0,
            width: Dimension::Percent(0),
            height: Dimension::Auto,
            preserve_aspect: true,
            inline: true,
            multipart: true,
        };
        let mut asm = ITerm2Assembler::new();
        asm.begin(forged);
        assert!(!asm.in_progress());
        assert!(asm.push_part("QUJD").is_err());
        assert!(asm.finish().is_err());
        // And a valid assembly afterwards still works.
        let good = ITerm2Image {
            name: Some("pic.png".to_string()),
            declared_size: Some(3),
            decoded_len: 0,
            width: Dimension::Auto,
            height: Dimension::Auto,
            preserve_aspect: true,
            inline: true,
            multipart: true,
        };
        asm.begin(good);
        assert!(asm.in_progress());
        asm.push_part("QUJD").unwrap();
        assert_eq!(asm.finish().unwrap().decoded_len, 3);
    }

    #[test]
    fn proof35_macro_forged_describe_and_conflict_caps() {
        use crate::macro_plan::{
            validate_set, MacroConflict, MacroPlan, MacroStep, MAX_DELAY_MS, MAX_NAME_CHARS,
            MAX_TEXT_BYTES,
        };
        // Forged step describe counted/echoed whole.
        let step = MacroStep::Text("a".repeat(100_000));
        assert_eq!(step.describe(), format!("type {MAX_TEXT_BYTES} char(s)"));
        let step = MacroStep::DelayMs(u64::MAX);
        assert_eq!(step.describe(), format!("delay {MAX_DELAY_MS} ms"));
        // Duplicate-name conflicts cloned a forged
        // mega-name whole into the conflict list.
        let plan = |name: String| MacroPlan {
            name,
            trigger: None,
            steps: vec![MacroStep::DelayMs(1)],
            total_text_bytes: 0,
            total_delay_ms: 1,
            submits_command: false,
            warnings: Vec::new(),
        };
        let name = "a".repeat(100_000);
        let conflicts = validate_set(&[plan(name.clone()), plan(name)], &[]);
        assert!(conflicts.iter().any(|c| matches!(
            c,
            MacroConflict::DuplicateName(n) if n.chars().count() <= MAX_NAME_CHARS
        )));
        assert!(conflicts.iter().all(|c| c.describe().len() < 256));
    }
}
