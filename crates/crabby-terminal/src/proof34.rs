//! Proof/depth round 34: hostile/false-ready seams rounds
//! 2-33 left behind, mostly the proof33 candidate list
//! (vt EscapeOther charset intermediates, grid C0 abort
//! cells, sgr compose both-true identity, bidi duplicate
//! findings, host_osc non-text-first eviction,
//! profile_import quoted dotted keys and triple-quoted
//! program strings, recording pending_bytes summary fold,
//! announce future-dated coalesce, flow forged frame
//! shapes) plus forged-summary caps in colour/font/reflow/
//! drop/damage/terminfo and a truncated paste report.
//! Seeded tests first, verified failing on the proof-33
//! tree, then fixed fail-closed. Chief-calls are listed
//! in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof34_vt_charset_intermediate_csi() {
        use crate::vt::{scan, Risk, SequenceKind};
        // A CSI whose intermediate starts with a charset
        // selector (`CSI ( B`) is EscapeOther to the
        // scanner, but risk()'s both-classifiers check
        // read the ESC-charset reading as a veto and
        // called the honest record Malformed (proof33's
        // private-marker case, without the marker).
        // Charset and EscapeOther are both Stateful, so
        // the charset reading is no downgrade.
        for input in [
            &b"\x1b[(B"[..],
            b"\x1b[)q",
            b"\x1b[+p",
            b"\x1b[-x",
            b"\x1b[.y",
            b"\x1b[/z",
            b"\x1b[1(B",
        ] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::EscapeOther, "{input:?} {seq:?}");
            assert_eq!(seq.risk(), Risk::Stateful, "{input:?} {seq:?}");
        }
        let input = b"\x1b[1(B";
        assert_eq!(scan(input).sequences[0].csi_params(input), vec![Some(1)]);
        // The ESC form is still a charset designation.
        let seq = scan(b"\x1b(B").sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::Charset);
        assert_eq!(seq.risk(), Risk::Stateful);
    }

    #[test]
    fn proof34_grid_c0_abort_cells() {
        use crate::grid_codec::Grid;
        // vt aborts a CSI on any C0/C1 control and scans
        // it as its own unit; the grid consumed through
        // it to the final byte, hiding both the control
        // (a pinned cell elsewhere) and the final byte
        // as text. CAN/SUB/ST stay consumed terminators
        // (proof29/33 pinned).
        for (line, want) in [
            ("\x1b[31\x07mvisible", "\u{7}mvisible"),
            ("\u{9b}31\x07mvisible", "\u{7}mvisible"),
            ("\x1b[31\u{85}mvisible", "\u{85}mvisible"),
            ("\x1b[31\x18visible", "visible"),
            ("\x1b]0;title\x18visible", "visible"),
            ("\x1bPpayload\x1avisible", "visible"),
            ("\x1b(\x07visible", "\u{7}visible"),
            // BEL still terminates OSC and is consumed;
            // other C0s inside a string are payload.
            ("\x1b]0;title\x07visible", "visible"),
            ("\x1b]0;ti\x01tle\x07visible", "visible"),
            ("\x1b[31mvisible", "visible"),
        ] {
            let grid = Grid::from_lines(&[line], 20);
            let text: String = (0..20)
                .map(|x| grid.get(x, 0).map(|c| c.ch).unwrap_or(' '))
                .collect();
            assert_eq!(text.trim_end(), want, "{line:?}: {text:?}");
        }
    }

    #[test]
    fn proof34_sgr_compose_both_true() {
        use crate::sgr_state::AttrPatch;
        // compose() canonicalised a both-true `next` but
        // not a both-true `self`: composing with the
        // identity kept both sides true, and a following
        // patch turning the rendered side off resurrected
        // the sibling rendering had dropped (proof33's
        // apply_to case, one layer up).
        let both = AttrPatch {
            blink: Some(true),
            rapid_blink: Some(true),
            framed: Some(true),
            encircled: Some(true),
            ..Default::default()
        };
        let identity = both.compose(AttrPatch::default());
        assert_eq!(identity.blink, Some(false), "{identity:?}");
        assert_eq!(identity.rapid_blink, Some(true), "{identity:?}");
        assert_eq!(identity.framed, Some(false), "{identity:?}");
        assert_eq!(identity.encircled, Some(true), "{identity:?}");
        let off = both.compose(AttrPatch {
            rapid_blink: Some(false),
            encircled: Some(false),
            ..Default::default()
        });
        assert_eq!(off.blink, Some(false), "{off:?}");
        assert_eq!(off.framed, Some(false), "{off:?}");
        let base = crate::sgr_state::Attrs {
            blink: true,
            framed: true,
            ..Default::default()
        };
        let out = off.apply_to(base);
        assert!(!out.blink && !out.rapid_blink && !out.framed && !out.encircled);
    }

    #[test]
    fn proof34_bidi_mixed_direction_findings() {
        use crate::bidi_guard::{analyze, BidiReport, Finding, FindingKind};
        // MixedDirection is pushed once, at index 0.
        // A duplicate, or one at any other index, is a
        // shape analyze cannot produce yet read
        // display-safe (it is the only Info finding).
        let honest = analyze("abc \u{05d0}");
        assert!(honest.is_display_safe(), "{honest:?}");
        assert_eq!(honest.findings.len(), 1);
        let mut dup = honest.clone();
        dup.findings.push(honest.findings[0]);
        assert!(!dup.is_display_safe(), "{dup:?}");
        let mut moved = honest.clone();
        moved.findings[0].char_index = 1;
        assert!(!moved.is_display_safe(), "{moved:?}");
        let report = BidiReport {
            findings: vec![
                Finding {
                    kind: FindingKind::MixedDirection,
                    char_index: 0,
                },
                Finding {
                    kind: FindingKind::MixedDirection,
                    char_index: 0,
                },
            ],
            ..honest
        };
        assert!(!report.is_display_safe(), "{report:?}");
    }

    #[test]
    fn proof34_host_osc_icon_first_eviction() {
        use crate::host_osc::NotificationAssembler;
        // An icon-first partial carries no text yet, but
        // creating one at the assembly cap evicted the
        // oldest text-bearing partial: eight real
        // notifications lost one to an empty icon chunk.
        let mut asm = NotificationAssembler::new();
        for n in 0..8 {
            assert!(asm.feed_osc99(&format!("i=t{n}:d=0;Title{n}")).is_none());
        }
        assert_eq!(asm.pending_count(), 8);
        assert!(asm.feed_osc99("i=icon:p=icon:d=0;AAAA").is_none());
        // Every text partial still completes.
        for n in 0..8 {
            let done = asm
                .feed_osc99(&format!("i=t{n}:p=body:d=1;Body{n}"))
                .unwrap_or_else(|| panic!("t{n} evicted by icon-first partial"));
            assert_eq!(done.title, format!("Title{n}"), "t{n} title lost");
        }
        // Icon-first urgency still lands when there is
        // room (proof33), and empty partials evict each
        // other before text.
        let mut asm = NotificationAssembler::new();
        for n in 0..8 {
            assert!(asm
                .feed_osc99(&format!("i=i{n}:p=icon:d=0:u=2;AAAA"))
                .is_none());
        }
        assert!(asm.feed_osc99("i=t:d=0;Title").is_none());
        assert_eq!(asm.pending_count(), 8);
        assert_eq!(
            asm.feed_osc99("i=t:p=body:d=1;Body").unwrap().title,
            "Title"
        );
    }

    #[test]
    fn proof34_profile_inline_quoted_dotted_keys() {
        use crate::profile_import::import_alacritty;
        // A quoted "note.b" is one key, not a dotted
        // pair: it may sit beside `note`. A quoted
        // segment ("note".b) is dotted and extending a
        // defined `note` is the proof33 TOML error.
        // The flat string compare got both backwards.
        for toml in [
            "shell = { program = \"bash\", \"note.b\" = 2, note = { a = 1 } }\n",
            "shell = { program = \"bash\", note.b = 2, \"note.b\" = 3 }\n",
            "shell = { program = \"bash\", note = { \"a.b\" = 1, a = 2 } }\n",
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
        }
        for toml in [
            "shell = { program = \"bash\", \"note\".b = 2, note = { a = 1 } }\n",
            "shell = { program = \"bash\", note = { a = 1 }, \"note\".b = 2 }\n",
            "shell = { program = \"bash\", note = { \"a\".b = 1, a = 2 } }\n",
            "shell = { program = \"bash\", \"program\" = \"sh\" }\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
        }
    }

    #[test]
    fn proof34_profile_triple_quoted_program() {
        use crate::profile_import::import_alacritty;
        // Single-line triple-quoted strings are valid
        // TOML (valid_toml_value already accepts them
        // for unknown keys), but a program spelled that
        // way refused as "not a string".
        for toml in [
            "[shell]\nprogram = \"\"\"bash\"\"\"\n",
            "[shell]\nprogram = '''bash'''\n",
            "shell = { program = \"\"\"bash\"\"\", args = [\"-l\"] }\n",
            "[shell]\nprogram = \"bash\"\nargs = [\"\"\"-l\"\"\"]\n",
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command[0], "bash", "{toml:?}");
        }
        // Unterminated / trailing garbage still refuses.
        for toml in [
            "[shell]\nprogram = \"\"\"bash\"\"\n",
            "[shell]\nprogram = \"\"\"bash\"\"\" evil\n",
        ] {
            assert!(import_alacritty(toml).profiles.is_empty(), "{toml:?}");
        }
    }

    #[test]
    fn proof34_profile_quoted_top_level_keys() {
        use crate::profile_import::import_alacritty;
        // Quoted keys and section names are the same
        // TOML keys: "program" imported nothing, and a
        // quoted duplicate of a bare key was ignored
        // instead of refusing the invalid file.
        for toml in [
            "[shell]\n\"program\" = \"bash\"\n",
            "['shell']\nprogram = \"bash\"\n",
            "\"shell\".program = \"bash\"\n",
            "shell.\"program\" = \"bash\"\n",
            "[\"terminal\".shell]\nprogram = \"bash\"\n",
        ] {
            let report = import_alacritty(toml);
            assert_eq!(report.profiles.len(), 1, "{toml:?}: {:?}", report.skipped);
            assert_eq!(report.profiles[0].command[0], "bash", "{toml:?}");
        }
        for toml in [
            "[shell]\nprogram = \"bash\"\n\"program\" = \"sh\"\n",
            "shell.program = \"bash\"\n\"shell\".\"program\" = \"sh\"\n",
        ] {
            assert!(import_alacritty(toml).profiles.is_empty(), "{toml:?}");
        }
    }

    #[test]
    fn proof34_recording_pending_fold() {
        use crate::recording::{parse_asciicast, CastHeader, InputPolicy, Recorder};
        // A held unterminated tail is output the export
        // does not contain, yet summary/export claimed
        // truncated=false beside pending_bytes>0
        // (proof33's dropped fold, one field over).
        let mut recorder = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        assert!(!recorder.record_output(0, "\x1b]0;partial"));
        let summary = recorder.summary();
        assert!(summary.pending_bytes > 0, "{summary:?}");
        assert!(summary.truncated, "{summary:?}");
        let parsed = parse_asciicast(&recorder.export_asciicast()).unwrap();
        assert!(parsed.truncated);
        assert!(parsed.pending_bytes > 0);
    }

    #[test]
    fn proof34_announce_future_coalesce() {
        use crate::announce::{AnnounceCategory, Announcer, Politeness};
        // A pending announcement dated in the future
        // (clock stepped back past the coalesce window
        // but inside expiry) minted a duplicate of
        // itself instead of coalescing (proof33 handled
        // regression inside the window only).
        let mut a = Announcer::new();
        assert!(a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            20_000
        ));
        assert!(!a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            10_000
        ));
        assert_eq!(a.pending(), 1);
        let spoken = a.next(20_000).unwrap();
        assert_eq!(spoken.repeat_count, 2);
    }

    #[test]
    fn proof34_flow_forged_frame_shapes() {
        use crate::flow_control::{summary, FlushReason, Frame, PacingPlan};
        // Honest frames are monotonic in at_ms, latency
        // never exceeds at_ms (oldest byte at >= 0), and
        // an ImmediateEcho frame carries exactly one
        // event. Forged shapes summarised as a complete
        // exact trace.
        let frame = |at_ms, events, reason, max_latency_ms| Frame {
            at_ms,
            bytes: 10,
            events,
            reason,
            max_latency_ms,
        };
        for frames in [
            vec![
                frame(100, 1, FlushReason::FrameTick, 0),
                frame(50, 1, FlushReason::FrameTick, 0),
            ],
            vec![frame(10, 1, FlushReason::FrameTick, 9_999)],
            vec![frame(10, 5, FlushReason::ImmediateEcho, 0)],
        ] {
            let plan = PacingPlan {
                frames,
                ..PacingPlan::default()
            };
            let text = summary(&plan);
            assert!(text.contains("trace truncated"), "{text}");
        }
        let plan = PacingPlan {
            frames: vec![
                frame(10, 1, FlushReason::ImmediateEcho, 0),
                frame(20, 2, FlushReason::FrameTick, 5),
            ],
            ..PacingPlan::default()
        };
        assert!(!summary(&plan).contains("trace truncated"));
    }

    #[test]
    fn proof34_paste_truncated_forged() {
        use crate::paste_guard::{analyze_paste, PasteReport, PasteRisk};
        // A truncated report's tail was never analysed:
        // forged Clean/Notice with no findings read as
        // safe to paste (summary None, no confirmation
        // even with submitting lines).
        let report = PasteReport {
            risk: PasteRisk::Clean,
            findings: Vec::new(),
            lines: 1,
            submitting_lines: 1,
            truncated: true,
            preview: String::new(),
        };
        assert!(report.summary().is_some());
        assert!(report.should_confirm());
        // Honest bracketed truncation still does not
        // demand confirmation (nothing submits).
        let text = "x".repeat(crate::paste_guard::MAX_ANALYZE_BYTES + 1);
        let honest = analyze_paste(&text, true);
        assert!(honest.truncated);
        assert!(!honest.should_confirm());
        assert!(honest.summary().is_some());
    }

    #[test]
    fn proof34_color_summary_batch_forged() {
        use crate::color_quantize::{batch_error, summary, ColorDepth, Quantized};
        use crate::color_scheme::Rgb;
        // Summary echoed a forged index past the depth's
        // palette, a shown colour that is not that
        // palette entry, and exact=true beside a huge
        // distance; batch_error averaged forged
        // distances past any colour pair's maximum.
        let forged = Quantized {
            depth: ColorDepth::Ansi16,
            index: Some(200),
            shown: Rgb::new(1, 2, 3),
            distance: u32::MAX,
            exact: true,
        };
        let text = summary(&forged);
        assert!(!text.contains("200"), "{text}");
        assert!(!text.contains(&u32::MAX.to_string()), "{text}");
        assert!(!text.contains("exact=true"), "{text}");
        let (mean, max) = batch_error(&[forged]);
        assert!(mean <= 650_250.0 && max <= 650_250, "{mean} {max}");
        let honest = crate::color_quantize::quantize(Rgb::new(255, 0, 0), ColorDepth::Ansi16);
        assert!(summary(&honest).contains("exact=true"));
    }

    #[test]
    fn proof34_font_summary_forged() {
        use crate::font_fallback::{summary, FontRun, Resolution, Script, SegmentReport};
        // Summary echoed forged counters past every
        // producer cap and a face index past the chain
        // cap, with truncated=false.
        let report = SegmentReport {
            runs: vec![FontRun {
                start: 0,
                end: 1,
                face: Resolution::Face(usize::MAX),
                script: Script::Latin,
                cells: usize::MAX,
                clusters: usize::MAX,
            }],
            total_cells: usize::MAX,
            missing_clusters: usize::MAX,
            emoji_clusters: usize::MAX,
            shaping_clusters: usize::MAX,
            truncated: false,
        };
        let text = summary(&report);
        assert!(!text.contains(&usize::MAX.to_string()), "{text}");
        assert!(text.contains("truncated=true"), "{text}");
    }

    #[test]
    fn proof34_reflow_summary_forged() {
        use crate::reflow_plan::{summary, Anchor, PlannedRow, ReflowPlan};
        // Summary echoed forged geometry/counters past
        // the planner caps with truncated=false, and
        // screen_start past the rows it claimed.
        let plan = ReflowPlan {
            rows: vec![PlannedRow {
                text: "x".into(),
                soft_wrap: false,
                logical_line: 0,
                logical_offset: 0,
                old_row: 0,
            }],
            new_cols: usize::MAX,
            new_rows: usize::MAX,
            screen_start: usize::MAX,
            cursor: Anchor {
                row: usize::MAX,
                col: usize::MAX,
            },
            anchors: vec![Anchor { row: 0, col: 0 }; crate::reflow_plan::MAX_ANCHORS + 1],
            logical_lines: usize::MAX,
            dropped_rows: usize::MAX,
            truncated: false,
        };
        let text = summary(&plan);
        assert!(!text.contains(&usize::MAX.to_string()), "{text}");
        assert!(text.contains("truncated=true"), "{text}");
        assert!(text.contains("scrollback=1"), "{text}");
    }

    #[test]
    fn proof34_drop_summary_forged() {
        use crate::drop_quote::{DropKind, DropPlan, PlannedItem, ShellDialect};
        // Summary counted forged items/refused past the
        // plan caps (warnings already capped).
        let item = PlannedItem {
            kind: DropKind::Path,
            value: "x".into(),
            quoted: "x".into(),
            warnings: Vec::new(),
        };
        let plan = DropPlan {
            dialect: ShellDialect::Posix,
            items: vec![item; crate::drop_quote::MAX_DROP_ITEMS + 50],
            refused: vec![("x".into(), "no"); crate::drop_quote::MAX_DROP_ITEMS + 50],
            refused_dropped: usize::MAX,
            text: String::new(),
        };
        let text = plan.summary();
        // refused_dropped stays exact/saturating
        // (proof24); the vec counts cap.
        assert!(text.contains(&usize::MAX.to_string()), "{text}");
        assert!(
            text.contains(&format!("{} item(s)", crate::drop_quote::MAX_DROP_ITEMS)),
            "{text}"
        );
    }

    #[test]
    fn proof34_damage_summary_forged() {
        use crate::damage::{summary, DamageTracker};
        // Lifetime counters are pub: full/scroll frames
        // past frames planned and cells saved past the
        // grid area per frame summarised as fact.
        let mut tracker = DamageTracker::new(80, 24);
        tracker.frames_planned = 2;
        tracker.full_frames = u64::MAX;
        tracker.scroll_frames = u64::MAX;
        tracker.cells_saved_by_scroll = u64::MAX;
        let text = summary(&tracker);
        assert!(!text.contains(&u64::MAX.to_string()), "{text}");
        assert!(text.contains("2 full"), "{text}");
        assert!(text.contains("2 scroll-optimised"), "{text}");
    }

    #[test]
    fn proof34_terminfo_summary_forged() {
        use crate::terminfo::{summary, CapValue, Entry, ParseReport};
        // Summary echoed forged cap/issue counts past
        // the parser caps.
        let mut entry = Entry::default();
        entry.names = vec!["xterm".into()];
        for n in 0..(crate::terminfo::MAX_CAPS + 50) {
            entry.caps.insert(format!("cap{n}"), CapValue::Bool);
        }
        let report = ParseReport {
            entry,
            issues: vec!["issue".into(); 500],
            padding_stripped: 0,
        };
        let text = summary(&report, "xterm");
        assert!(
            text.contains(&format!("{} cap(s)", crate::terminfo::MAX_CAPS)),
            "{text}"
        );
        assert!(text.contains("65 issue(s)"), "{text}");
    }
}
