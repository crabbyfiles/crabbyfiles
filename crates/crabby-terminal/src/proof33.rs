//! Proof/depth round 33: hostile/false-ready seams rounds
//! 2-32 left behind, mostly the proof32 candidate list
//! (vt classifier private+intermediate forms vs risk shape,
//! grid C1 abort resync, sgr between() exclusive pairs,
//! bidi runs/findings/counter consistency, graphics
//! kitty_response forged chunks and error text, host_osc
//! icon-first urgency, profile_import inline nested-table
//! unknown values, recording dropped without truncated,
//! cast summary audit caps vs excess counts, announce
//! coalesce under clock regression, bidi summary forged
//! caps, image_plan wire-cost
//! zero geometry and summary forged caps, flow
//! coalescing_permille forged zero-event frames). Seeded
//! tests first, verified failing on the proof-32 tree,
//! then fixed fail-closed. Chief-calls are listed in the
//! commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof33_vt_private_intermediate_classifier() {
        use crate::vt::{scan, Risk, SequenceKind};
        // classify_csi matched the intermediate table
        // ignoring the private marker, so `CSI ? $ x`
        // classified Benign Edit while risk()'s shape
        // table called the same honest record Malformed
        // (and csi_params handed out nothing). A private
        // marker makes it a different function (proof23):
        // EscapeOther/Stateful, never Benign/Mode.
        for input in [
            &b"\x1b[?$x"[..],
            b"\x1b[? q",
            b"\x1b[?#{",
            b"\x1b[?\"q",
            b"\x1b[?*x",
            b"\x1b[<$v",
            b"\x1b[=$t",
        ] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, SequenceKind::EscapeOther, "{input:?} {seq:?}");
            assert_eq!(seq.risk(), Risk::Stateful, "{input:?} {seq:?}");
        }
        // Honest plain forms keep their kinds, and the
        // sensitive private forms stay sensitive.
        for (input, kind) in [
            (&b"\x1b[$x"[..], SequenceKind::Edit),
            (b"\x1b[ q", SequenceKind::Cursor),
            (b"\x1b[#{", SequenceKind::Mode),
            (b"\x1b[>1u", SequenceKind::Mode),
            (b"\x1b[?2026$p", SequenceKind::Query),
            (b"\x1b[?5i", SequenceKind::HostCommand),
            (b"\x1b[?*z", SequenceKind::HostCommand),
            (b"\x1b[?u", SequenceKind::Query),
            // DECRQTSR: the $u query form keeps any
            // private marker (sensitive, fail-closed).
            (b"\x1b[>$u", SequenceKind::Query),
        ] {
            let seq = scan(input).sequences.remove(0);
            assert_eq!(seq.kind, kind, "{input:?} {seq:?}");
            assert_ne!(seq.risk(), Risk::Malformed, "{input:?} {seq:?}");
        }
    }

    #[test]
    fn proof33_grid_c1_abort_resync() {
        use crate::grid_codec::Grid;
        // An ESC aborting a sequence starts the real one
        // (proof29), but a C1 introducer aborting one was
        // consumed as payload: the following sequence's
        // tail printed as cells, or the visible text was
        // eaten as string payload.
        for line in [
            "\x1b[31\u{9d}0;title\u{07}visible",
            "\u{9b}31\u{9d}0;title\u{07}visible",
            "\x1b]0;title\u{9b}31mvisible",
            "\x1bPpayload\u{9b}31mvisible",
            "\u{90}payload\u{9b}31mvisible",
            "\x1b[31\u{9c}visible",
        ] {
            let grid = Grid::from_lines(&[line], 20);
            let text: String = (0..20)
                .map(|x| grid.get(x, 0).map(|c| c.ch).unwrap_or(' '))
                .collect();
            assert_eq!(text.trim_end(), "visible", "{line:?}: {text:?}");
        }
    }

    #[test]
    fn proof33_sgr_between_exclusive_pairs() {
        use crate::sgr_state::{AttrPatch, Attrs};
        // between() diffed the exclusive pairs per-field:
        // rapid -> both-true produced blink=Some(true)
        // alone, which apply_to reads as "blink claims
        // the slot", landing on blink instead of the
        // canonical rapid the target renders as.
        let rapid = Attrs {
            rapid_blink: true,
            ..Default::default()
        };
        let both = Attrs {
            blink: true,
            rapid_blink: true,
            framed: true,
            encircled: true,
            ..Default::default()
        };
        let out = AttrPatch::between(rapid, both).apply_to(rapid);
        assert!(!out.blink && out.rapid_blink, "{out:?}");
        let encircled = Attrs {
            encircled: true,
            ..Default::default()
        };
        let out = AttrPatch::between(encircled, both).apply_to(encircled);
        assert!(!out.framed && out.encircled, "{out:?}");
        // Turning the canonical side off over a forged
        // both-true base must not resurrect the sibling
        // rendering had already dropped.
        let out = AttrPatch {
            rapid_blink: Some(false),
            encircled: Some(false),
            ..Default::default()
        }
        .apply_to(both);
        assert!(!out.blink && !out.rapid_blink, "{out:?}");
        assert!(!out.framed && !out.encircled, "{out:?}");
        // Ordinary diffs still land exactly.
        let blink = Attrs {
            blink: true,
            ..Default::default()
        };
        assert_eq!(AttrPatch::between(rapid, blink).apply_to(rapid), blink);
        assert_eq!(AttrPatch::between(blink, rapid).apply_to(blink), rapid);
    }

    #[test]
    fn proof33_bidi_counter_sum() {
        use crate::bidi_guard::{analyze, BidiReport};
        // Every examined char lands in exactly one class
        // counter, but is_display_safe never checked the
        // sum: a report claiming ten chars and no classes
        // at all read display-safe.
        for report in [
            BidiReport {
                chars: 10,
                ..Default::default()
            },
            BidiReport {
                chars: 1,
                strong_l: 2,
                ..Default::default()
            },
            BidiReport {
                chars: 3,
                strong_l: 1,
                numbers: 1,
                ..Default::default()
            },
            BidiReport {
                chars: 2,
                neutrals: 3,
                ..Default::default()
            },
        ] {
            assert!(!report.is_display_safe(), "{report:?}");
        }
        assert!(analyze("abc 123").is_display_safe());
        assert!(analyze("").is_display_safe());
    }

    #[test]
    fn proof33_bidi_runs_forged() {
        use crate::bidi_guard::{analyze, BidiClass, BidiReport, Run};
        // Runs were never consistency-checked: a run past
        // the examined text, a zero-length run, an
        // explicit-class run (explicit controls form no
        // runs), overlapping runs, and runs_truncated
        // with room to spare all read display-safe.
        let base = analyze("abc");
        for runs in [
            vec![Run {
                class: BidiClass::L,
                start: 0,
                len: 99,
            }],
            vec![Run {
                class: BidiClass::L,
                start: 0,
                len: 0,
            }],
            vec![Run {
                class: BidiClass::Explicit,
                start: 0,
                len: 3,
            }],
            vec![
                Run {
                    class: BidiClass::L,
                    start: 0,
                    len: 2,
                },
                Run {
                    class: BidiClass::L,
                    start: 1,
                    len: 2,
                },
            ],
            vec![Run {
                class: BidiClass::L,
                start: 1,
                len: 2,
            }],
        ] {
            let report = BidiReport {
                runs,
                ..base.clone()
            };
            assert!(!report.is_display_safe(), "{report:?}");
        }
        let report = BidiReport {
            runs_truncated: true,
            ..base.clone()
        };
        assert!(!report.is_display_safe(), "{report:?}");
        assert!(base.is_display_safe());
        assert!(analyze("\u{2066}abc\u{2069}").is_display_safe());
    }

    #[test]
    fn proof33_bidi_findings_forged() {
        use crate::bidi_guard::{analyze, BidiReport, Finding, FindingKind};
        // A lone MixedDirection finding is Info, hence
        // display-safe, but with no strong-R/AL counter
        // behind it (or an index past the text) it is a
        // shape analyze cannot produce.
        let report = BidiReport {
            findings: vec![Finding {
                kind: FindingKind::MixedDirection,
                char_index: 0,
            }],
            ..analyze("abc")
        };
        assert!(!report.is_display_safe(), "{report:?}");
        let mut honest = analyze("abc \u{05d0}");
        assert!(honest.is_display_safe(), "{honest:?}");
        honest.findings[0].char_index = 99;
        assert!(!honest.is_display_safe(), "{honest:?}");
        let report = BidiReport {
            findings: vec![Finding {
                kind: FindingKind::MixedDirection,
                char_index: 0,
            }],
            ..Default::default()
        };
        assert!(!report.is_display_safe(), "{report:?}");
    }

    #[test]
    fn proof33_graphics_kitty_response_forged_chunk() {
        use crate::graphics::{kitty_response, parse_kitty};
        // kitty_response revalidated operands (proof32)
        // but not the chunk: it minted OK for a
        // non-final chunk, zero geometry, an out-of-range
        // offset, and payloads whose recorded length or
        // declared size disagrees with the bytes — all
        // states the assembler refuses.
        let mut cmd = parse_kitty(b"Ga=t,f=24,s=1,v=1,i=7;AAAA").unwrap();
        cmd.more_chunks = true;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=t,f=24,s=1,v=1,i=7;AAAA").unwrap();
        cmd.width = Some(0);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=p,i=7,c=1,r=1").unwrap();
        cmd.cols = Some(0);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        cmd.x_offset = 100_001;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        cmd.payload_decoded_len = 99;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        cmd.payload_b64 = "A!AA".into();
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=t,f=24,s=1,v=1,i=7;AAAA").unwrap();
        cmd.declared_data_size = Some(99);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        // Honest final commands still get their reply.
        let cmd = parse_kitty(b"Ga=t,f=24,s=1,v=1,i=7;AAAA").unwrap();
        assert!(kitty_response(&cmd, Ok(())).is_some());
    }

    #[test]
    fn proof33_graphics_kitty_response_error_text() {
        use crate::graphics::{kitty_response, parse_kitty, GraphicsError};
        // Error text was filtered for controls/spoof
        // format only: a forged error carrying ';' (the
        // reply's own field separator) or other framing
        // punctuation rode into the APC body verbatim.
        let cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        for err in [
            GraphicsError::Unsupported("x;OK"),
            GraphicsError::Malformed("x;OK"),
            GraphicsError::Unsupported("a=b,c"),
        ] {
            let reply = kitty_response(&cmd, Err(&err)).unwrap();
            let text = String::from_utf8(reply).unwrap();
            let body = text
                .strip_prefix("\x1b_Gi=7;")
                .and_then(|t| t.strip_suffix("\x1b\\"))
                .unwrap_or_else(|| panic!("{text:?}"));
            assert!(!body.contains([';', '=', ',']), "{text:?}");
            assert!(body.starts_with("EINVAL:"), "{text:?}");
        }
        // Honest error text survives.
        let err = GraphicsError::Unsupported("kitty action");
        let reply = kitty_response(&cmd, Err(&err)).unwrap();
        assert_eq!(reply, b"\x1b_Gi=7;EINVAL:unsupported kitty action\x1b\\");
    }

    #[test]
    fn proof33_host_osc_nontext_first_partial() {
        use crate::host_osc::{NotificationAssembler, Urgency};
        // A non-final icon/buttons/alive chunk arriving
        // before any text chunk created no partial, so
        // its u= was lost even though proof32 made u=
        // count on non-text chunks: a critical alert
        // announced icon-first gated as normal.
        for kind in ["icon", "buttons", "alive"] {
            let mut asm = NotificationAssembler::new();
            assert!(asm
                .feed_osc99(&format!("i=x:p={kind}:d=0:u=2;AAAA"))
                .is_none());
            assert_eq!(asm.pending_count(), 1, "{kind}");
            let done = asm.feed_osc99("i=x:d=1;Title").unwrap();
            assert_eq!(done.urgency, Urgency::Critical, "{kind}");
        }
        // Icon-first partials respect the assembly cap.
        let mut asm = NotificationAssembler::new();
        for n in 0..20 {
            assert!(asm
                .feed_osc99(&format!("i=id{n}:p=icon:d=0;AAAA"))
                .is_none());
        }
        assert!(asm.pending_count() <= 8, "{}", asm.pending_count());
    }

    #[test]
    fn proof33_profile_inline_nested_unknown_values() {
        use crate::profile_import::import_alacritty;
        // Unknown inline keys were accepted with any
        // value shape at all: duplicate keys inside a
        // nested table, empty nested entries, garbage
        // scalars and empty array slots all minted a
        // spawnable profile from a file alacritty itself
        // cannot load (proof32, one level down).
        for toml in [
            "shell = { program = \"bash\", note = { a = 1, a = 2 } }\n",
            "shell = { program = \"bash\", note = { , } }\n",
            "shell = { program = \"bash\", note = @@ }\n",
            "shell = { program = \"bash\", note = banana }\n",
            "shell = { program = \"bash\", note = [1,,2] }\n",
            "shell = { program = \"bash\", note = [{ a = 1, a = 2 }] }\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
        }
        // Valid nested values stay forward-compatible.
        let report = import_alacritty(
            "shell = { program = \"bash\", note = { a = [1, 2.5, true], b = \"x\" } }\n",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
    }

    #[test]
    fn proof33_profile_inline_dotted_conflicts() {
        use crate::profile_import::import_alacritty;
        // A dotted key extending an inline-table-defined
        // key (or redefining a dotted-created table) is
        // a TOML error; both orders minted a profile.
        for toml in [
            "shell = { program = \"bash\", note = { a = 1 }, note.b = 2 }\n",
            "shell = { program = \"bash\", note.b = 2, note = { a = 1 } }\n",
            "shell = { program = \"bash\", note.b = 2, note = 3 }\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
        }
        // Sibling dotted keys are valid TOML.
        let report = import_alacritty("shell = { program = \"bash\", note.b = 2, note.c = 3 }\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
    }

    #[test]
    fn proof33_recording_dropped_without_truncated() {
        use crate::recording::{parse_asciicast, CastHeader, InputPolicy, Recorder};
        // Dropped events only ever accumulate once
        // truncation latches, yet a header declaring
        // dropped>0 with truncated=false parsed as a
        // complete cast, and a forged Recorder exported
        // and summarised the same false-ready shape
        // (proof32's clipboard-drop fold, one field over).
        let cast = "{\"version\":2,\"width\":80,\"height\":24,\
                    \"crabby_truncated\":false,\"crabby_dropped_events\":3,\
                    \"crabby_pending_bytes\":0,\
                    \"crabby_pending_clipboard_drop\":false}\n";
        assert!(parse_asciicast(cast).is_err());
        let mut recorder = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        recorder.dropped_events = 3;
        assert!(recorder.summary().truncated);
        let parsed = parse_asciicast(&recorder.export_asciicast()).unwrap();
        assert!(parsed.truncated);
        assert_eq!(parsed.dropped_events, 3);
    }

    #[test]
    fn proof33_cast_summary_excess_audit_exact() {
        use crate::cast_playback::{summary, PlaybackPlan, PlaybackPolicy, MAX_EVENTS};
        use crate::recording::{CastEvent, EventKind};
        // Excess events are audited exactly (proof31/32),
        // so dropped can honestly exceed MAX_EVENTS, but
        // summary capped every audit count at MAX_EVENTS:
        // the summary understated the audit it echoed.
        let events: Vec<_> = (0..MAX_EVENTS + MAX_EVENTS + 3)
            .map(|_| CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: String::new(),
            })
            .collect();
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.audit.dropped_events, MAX_EVENTS + 3);
        let text = summary(&plan);
        assert!(
            text.contains(&format!("dropped={}", MAX_EVENTS + 3)),
            "{text}"
        );
        assert!(text.contains("truncated=true"), "{text}");
    }

    #[test]
    fn proof33_flow_zero_event_frames() {
        use crate::flow_control::{summary, FlushReason, Frame, PacingPlan};
        // Honest frames carry at least one event
        // (flush() refuses events==0), but forged
        // zero-event frames minted bytes in the summary
        // and diluted coalescing_permille's denominator.
        let plan = PacingPlan {
            frames: vec![
                Frame {
                    at_ms: 0,
                    bytes: 100,
                    events: 2,
                    reason: FlushReason::FrameTick,
                    max_latency_ms: 0,
                },
                Frame {
                    at_ms: 0,
                    bytes: 999,
                    events: 0,
                    reason: FlushReason::ImmediateEcho,
                    max_latency_ms: 0,
                },
            ],
            ..PacingPlan::default()
        };
        assert_eq!(plan.coalescing_permille(), 2000);
        let text = summary(&plan);
        assert!(text.contains("100 byte(s)"), "{text}");
        assert!(text.contains("trace truncated"), "{text}");
    }

    #[test]
    fn proof33_image_wire_cost_zero_geometry() {
        use crate::image_plan::{wire_cost, ImageProtocol};
        // Zero display geometry is outside plan_image's
        // domain, but wire_cost returned a plausible
        // finite estimate for it (sixel even with no
        // encoded bytes at all).
        for protocol in [
            ImageProtocol::Kitty,
            ImageProtocol::ITerm2,
            ImageProtocol::Sixel,
        ] {
            assert_eq!(wire_cost(protocol, 300, 0, 10), (u64::MAX, u64::MAX));
            assert_eq!(wire_cost(protocol, 300, 10, 0), (u64::MAX, u64::MAX));
        }
        assert_eq!(wire_cost(ImageProtocol::None, 300, 0, 0), (0, 0));
        assert!(wire_cost(ImageProtocol::Kitty, 300, 10, 10).0 < u64::MAX);
    }

    #[test]
    fn proof33_image_summary_forged_caps() {
        use crate::image_plan::{summary, ImagePlan, ImageProtocol};
        // summary echoed every pub field verbatim: a
        // forged plan claimed a billion-pixel display in
        // a billion cells at u64::MAX wire bytes, where
        // sibling summaries cap to the producer domain.
        let plan = ImagePlan {
            protocol: ImageProtocol::Kitty,
            display_w_px: u32::MAX,
            display_h_px: u32::MAX,
            cols: u32::MAX,
            rows: u32::MAX,
            scale_permille: u32::MAX,
            wire_bytes: u64::MAX,
            chunks: u64::MAX,
            warnings: Vec::new(),
        };
        let text = summary(&plan);
        assert!(!text.contains(&u32::MAX.to_string()), "{text}");
        assert!(!text.contains(&u64::MAX.to_string()), "{text}");
        assert!(text.contains("8192x8192px"), "{text}");
        assert!(text.contains("1024x1024 cells"), "{text}");
    }

    #[test]
    fn proof33_announce_coalesce_clock_regression() {
        use crate::announce::{AnnounceCategory, Announcer, Politeness};
        // Expiry and polite spacing already tolerate a
        // stepped-back clock, but coalescing required a
        // non-negative age: a repeat 1s after a 1s clock
        // regression minted a duplicate announcement.
        let mut a = Announcer::new();
        assert!(a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            10_000
        ));
        assert!(!a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            9_000
        ));
        assert_eq!(a.pending(), 1);
        let spoken = a.next(10_000).unwrap();
        assert_eq!(spoken.repeat_count, 2);
        // A repeat far outside the window either way
        // still mints a new entry.
        let mut a = Announcer::new();
        assert!(a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            10_000
        ));
        assert!(a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            20_000
        ));
        assert_eq!(a.pending(), 2);
    }

    #[test]
    fn proof33_bidi_summary_forged_caps() {
        use crate::bidi_guard::{summary, BidiReport};
        // summary added strong_r + strong_al unchecked
        // (overflow panic on a forged report) and echoed
        // every counter past the producer caps.
        let report = BidiReport {
            chars: usize::MAX,
            strong_l: usize::MAX,
            strong_r: usize::MAX,
            strong_al: usize::MAX,
            explicit_controls: usize::MAX,
            overrides: usize::MAX,
            isolates: usize::MAX,
            invisibles: usize::MAX,
            max_depth: usize::MAX,
            ..Default::default()
        };
        let text = summary(&report);
        assert!(!text.contains(&usize::MAX.to_string()), "{text}");
        assert!(text.contains("100000 char(s)"), "{text}");
        assert!(text.contains("display-safe false"), "{text}");
    }
}
