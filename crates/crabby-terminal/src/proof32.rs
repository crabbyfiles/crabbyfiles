//! Proof/depth round 32: hostile/false-ready seams rounds
//! 2-31 left behind, mostly the proof31 candidate list
//! (vt csi_params forged DECTST params, grid from_lines C1
//! introducers, sgr AttrPatch compose exclusive pairs, bidi
//! explicit/isolate counter consistency, graphics
//! kitty_response forged delete, host_osc urgency on
//! non-text final chunk, profile_import alacritty inline
//! unknown keys/trailing comment, recording pending_bytes
//! round-trip cap, cast excess out-of-order/over-duration
//! audit, announce queue order after coalesce refresh,
//! search regex query-too-long reporting, image_plan
//! unknown arg values, flow summary forged frame
//! bytes/latency caps). Seeded tests first, verified
//! failing on the proof-31 tree, then fixed fail-closed.
//! Chief-calls are listed in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof32_vt_forged_csi_kind_params() {
        use crate::vt::{scan, Risk, SequenceKind};
        // csi_param_bytes validated marker/intermediates/
        // final against the record but never reclassified
        // the actual parameter bytes (the proof31
        // string_payload pattern, CSI side): a non-DECTST
        // `y` relabelled HostCommand handed out its params.
        for (input, forged) in [
            (&b"\x1b[3;1y"[..], SequenceKind::HostCommand),
            (b"\x1b[?14t", SequenceKind::Window),
            (b"\x1b[0c", SequenceKind::HostCommand),
            (b"\x1b[1Z", SequenceKind::Query),
        ] {
            let mut seq = scan(input).sequences.remove(0);
            assert_ne!(seq.kind, forged, "{input:?}");
            seq.kind = forged;
            assert!(seq.csi_params(input).is_empty(), "{input:?} {seq:?}");
            assert!(seq.csi_subparams(input, 0).is_empty(), "{input:?}");
        }
        // Honest records still hand out params, DECTST
        // included.
        let input = b"\x1b[2;1y";
        let seq = scan(input).sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::HostCommand);
        assert_eq!(seq.csi_params(input), vec![Some(2), Some(1)]);
        assert_ne!(seq.risk(), Risk::Malformed);
        let input = b"\x1b[14t";
        let seq = scan(input).sequences.remove(0);
        assert_eq!(seq.csi_params(input), vec![Some(14)]);
    }

    #[test]
    fn proof32_vt_risk_edit_window_private_marker() {
        use crate::vt::{scan, Risk, SequenceKind};
        // risk()'s shape table let Edit `s`/`r` carry any
        // private marker except `?` and Window `t` carry
        // any marker at all: `CSI >1s` relabelled Edit
        // risked Benign, a downgrade from EscapeOther.
        for (input, forged) in [
            (&b"\x1b[>1s"[..], SequenceKind::Edit),
            (b"\x1b[=1r", SequenceKind::Edit),
            (b"\x1b[<1r", SequenceKind::Edit),
            (b"\x1b[?14t", SequenceKind::Window),
        ] {
            let mut seq = scan(input).sequences.remove(0);
            seq.kind = forged;
            assert_eq!(seq.risk(), Risk::Malformed, "{input:?} {seq:?}");
        }
        // Honest neighbours keep their risk.
        let seq = scan(b"\x1b[1s").sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::Edit);
        assert_eq!(seq.risk(), Risk::Benign);
        let seq = scan(b"\x1b[?1s").sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::Mode);
        assert_ne!(seq.risk(), Risk::Malformed);
    }

    #[test]
    fn proof32_grid_from_lines_c1_introducers() {
        use crate::grid_codec::Grid;
        // from_lines stripped only ESC-introduced
        // sequences; C1 introducers (which vt::scan treats
        // as DCS/SOS/CSI/OSC/PM/APC) printed their payload
        // as cells, the proof31 BEL bug one family over.
        for line in [
            "\u{90}payload\u{9c}visible",
            "\u{9b}31mvisible",
            "\u{9d}0;title\u{07}visible",
            "\u{98}payload\u{9c}visible",
            "\u{9e}payload\u{9c}visible",
            "\u{9f}payload\u{9c}visible",
            // BEL does not terminate a C1 DCS.
            "\u{90}payload\u{07}secret\u{9c}visible",
        ] {
            let grid = Grid::from_lines(&[line], 20);
            let text: String = (0..20)
                .map(|x| grid.get(x, 0).map(|c| c.ch).unwrap_or(' '))
                .collect();
            assert_eq!(text.trim_end(), "visible", "{line:?}: {text:?}");
        }
    }

    #[test]
    fn proof32_sgr_patch_exclusive_pairs() {
        use crate::color_quantize::ColorDepth;
        use crate::sgr_state::{encode_full, AttrPatch, Attrs};
        // Blink/rapid and framed/encircled are one
        // rendition slot each, but patch merge was purely
        // per-field: the later layer silently lost to
        // canonical rendering.
        let p = AttrPatch {
            rapid_blink: Some(true),
            ..Default::default()
        }
        .compose(AttrPatch {
            blink: Some(true),
            ..Default::default()
        });
        let out = p.apply_to(Attrs::default());
        assert!(out.blink && !out.rapid_blink, "{out:?}");
        assert_eq!(encode_full(out, ColorDepth::Truecolor), "5");
        let p = AttrPatch {
            encircled: Some(true),
            ..Default::default()
        }
        .compose(AttrPatch {
            framed: Some(true),
            ..Default::default()
        });
        let out = p.apply_to(Attrs::default());
        assert!(out.framed && !out.encircled, "{out:?}");
        assert_eq!(encode_full(out, ColorDepth::Truecolor), "51");
        // A patch over a base carrying the sibling too.
        let out = AttrPatch {
            blink: Some(true),
            ..Default::default()
        }
        .apply_to(Attrs {
            rapid_blink: true,
            ..Default::default()
        });
        assert!(out.blink && !out.rapid_blink, "{out:?}");
        // Both true in one patch canonicalises like
        // rendering (rapid/encircled win).
        let out = AttrPatch {
            blink: Some(true),
            rapid_blink: Some(true),
            framed: Some(true),
            encircled: Some(true),
            ..Default::default()
        }
        .apply_to(Attrs::default());
        assert!(!out.blink && out.rapid_blink, "{out:?}");
        assert!(!out.framed && out.encircled, "{out:?}");
        assert_eq!(out.active_count(), 2);
    }

    #[test]
    fn proof32_bidi_forged_counter_consistency() {
        use crate::bidi_guard::{analyze, BidiReport};
        // is_display_safe checked overrides/invisibles/
        // max_depth past the cap, but not counter
        // consistency: none of these is producible by
        // analyze, yet all read display-safe.
        for report in [
            BidiReport {
                isolates: 1,
                ..Default::default()
            },
            BidiReport {
                max_depth: 1,
                ..Default::default()
            },
            BidiReport {
                explicit_controls: 1,
                ..Default::default()
            },
            BidiReport {
                chars: 1,
                explicit_controls: 1,
                isolates: 1,
                max_depth: 1,
                ..Default::default()
            },
            BidiReport {
                chars: 1,
                explicit_controls: 1,
                ..Default::default()
            },
            BidiReport {
                chars: 2,
                explicit_controls: 2,
                max_depth: 2,
                ..Default::default()
            },
            BidiReport {
                chars: 3,
                explicit_controls: 3,
                isolates: 2,
                max_depth: 2,
                ..Default::default()
            },
        ] {
            assert!(!report.is_display_safe(), "{report:?}");
        }
        // Honest balanced shapes stay safe.
        assert!(analyze("\u{2066}abc\u{2069}").is_display_safe());
        assert!(analyze("\u{202a}abc\u{202c}").is_display_safe());
        assert!(analyze("\u{2066}\u{202a}x\u{2069}").is_display_safe());
        assert!(analyze("plain").is_display_safe());
    }

    #[test]
    fn proof32_graphics_kitty_response_forged() {
        use crate::graphics::{kitty_response, parse_kitty, KittyDelete};
        // kitty_response revalidated only quiet and id:
        // it minted OK for commands the parser, assembler
        // and store all refuse.
        let mut cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        cmd.delete = Some(KittyDelete::AllFree);
        cmd.delete_frees = true;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=d,d=a,i=7").unwrap();
        cmd.delete_frees = true;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=d,d=a,i=7").unwrap();
        cmd.delete = Some(KittyDelete::Other('?'));
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=d,d=a,i=7").unwrap();
        cmd.delete = None;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=p,i=7").unwrap();
        cmd.payload_b64 = "AAAA".into();
        cmd.payload_decoded_len = 3;
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Gm=0;AAAA").unwrap();
        cmd.image_id = Some(7);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        let mut cmd = parse_kitty(b"Ga=t,f=24,s=1,v=1,i=7;AAAA").unwrap();
        cmd.cols = Some(2);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
        // Honest commands still get their reply.
        let cmd = parse_kitty(b"Ga=q,i=7;AAAA").unwrap();
        assert!(kitty_response(&cmd, Ok(())).is_some());
        let cmd = parse_kitty(b"Ga=d,d=I,i=7").unwrap();
        assert!(kitty_response(&cmd, Ok(())).is_some());
    }

    #[test]
    fn proof32_host_osc_urgency_non_text_chunk() {
        use crate::host_osc::{NotificationAssembler, Urgency};
        // A final icon/buttons/alive chunk completes the
        // assembly (proof26) but its u= was dropped: a
        // critical alert announced there gated as normal.
        for kind in ["icon", "buttons", "alive"] {
            let mut asm = NotificationAssembler::new();
            assert!(asm.feed_osc99("i=x:d=0;Title").is_none());
            let done = asm
                .feed_osc99(&format!("i=x:p={kind}:d=1:u=2;AAAA"))
                .unwrap();
            assert_eq!(done.urgency, Urgency::Critical, "{kind}");
        }
        // Non-final non-text chunks carry it too, and an
        // explicit downgrade on the final chunk counts,
        // like the text path.
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=x:d=0;Title").is_none());
        assert!(asm.feed_osc99("i=x:p=icon:d=0:u=2;AAAA").is_none());
        let done = asm.feed_osc99("i=x:p=body:d=1;Body").unwrap();
        assert_eq!(done.urgency, Urgency::Critical);
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=x:d=0:u=2;Title").is_none());
        let done = asm.feed_osc99("i=x:p=icon:d=1:u=0;AAAA").unwrap();
        assert_eq!(done.urgency, Urgency::Low);
    }

    #[test]
    fn proof32_host_osc_close_form() {
        use crate::host_osc::NotificationAssembler;
        // p=close ignored d=0 and a payload: a non-final
        // or payload-carrying close discarded the pending
        // assembly, where neighbouring malformed metadata
        // refuses without touching pending state.
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=x:d=0;Title").is_none());
        assert!(asm.feed_osc99("i=x:p=close:d=0;").is_none());
        assert_eq!(asm.pending_count(), 1);
        assert!(asm.feed_osc99("i=x:p=close;banana").is_none());
        assert_eq!(asm.pending_count(), 1);
        // The canonical close still closes.
        assert!(asm.feed_osc99("i=x:p=close;").is_none());
        assert_eq!(asm.pending_count(), 0);
    }

    #[test]
    fn proof32_profile_inline_trailing_comment() {
        use crate::profile_import::import_alacritty;
        // Every other alacritty form accepts a trailing
        // comment; the inline shell table refused it as
        // malformed, a valid-TOML false refusal.
        let report = import_alacritty("shell = { program = \"bash\", args = [\"-l\"] } # mine\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["bash", "-l"]);
        // A `#`/`}` inside a string value is not a comment
        // or the closing brace.
        let report = import_alacritty("shell = { program = \"ba#}sh\" } # mine\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, ["ba#}sh"]);
        // Trailing garbage still refuses.
        let report = import_alacritty("shell = { program = \"bash\" } evil\n");
        assert!(report.profiles.is_empty(), "{:?}", report.profiles);
    }

    #[test]
    fn proof32_profile_inline_duplicate_empty_entries() {
        use crate::profile_import::import_alacritty;
        // Duplicate keys are a TOML error in any version
        // and empty entries are not entries: both minted
        // a spawnable profile from a file alacritty itself
        // cannot load. (Unknown keys alone stay codified
        // correct, proof9.)
        for toml in [
            "shell = { program = \"bash\", note = \"a\", note = \"b\" }\n",
            "shell = { , program = \"bash\" }\n",
            "shell = { program = \"bash\", , args = [\"-l\"] }\n",
        ] {
            let report = import_alacritty(toml);
            assert!(
                report.profiles.is_empty(),
                "{toml:?}: {:?}",
                report.profiles
            );
        }
        let report = import_alacritty("shell = { note = \"a\", program = \"bash\" }\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
    }

    #[test]
    fn proof32_recording_pending_bytes_declared() {
        use crate::recording::parse_asciicast;
        // The held tail is capped at 8192 by the producer,
        // yet the parser accepted pending_bytes up to
        // 16 MiB; and clipboard-drop without truncated,
        // or with a held tail, is a state the exporter
        // never emits (it folds drop into truncated).
        let cast = |pending: u64, drop: bool, truncated: bool| {
            format!(
                "{{\"version\":2,\"width\":80,\"height\":24,\
                 \"crabby_truncated\":{truncated},\"crabby_dropped_events\":0,\
                 \"crabby_pending_bytes\":{pending},\
                 \"crabby_pending_clipboard_drop\":{drop}}}\n"
            )
        };
        assert!(parse_asciicast(&cast(16 * 1024 * 1024, false, false)).is_err());
        assert!(parse_asciicast(&cast(8193, false, false)).is_err());
        assert!(parse_asciicast(&cast(0, true, false)).is_err());
        assert!(parse_asciicast(&cast(10, true, true)).is_err());
        // Producer-shaped declarations still parse.
        let parsed = parse_asciicast(&cast(8192, false, false)).unwrap();
        assert_eq!(parsed.pending_bytes, 8192);
        let parsed = parse_asciicast(&cast(0, true, true)).unwrap();
        assert!(parsed.pending_clipboard_drop && parsed.truncated);
    }

    #[test]
    fn proof32_cast_excess_time_audit() {
        use crate::cast_playback::{PlaybackPlan, PlaybackPolicy, MAX_DURATION_MS, MAX_EVENTS};
        use crate::recording::{CastEvent, EventKind};
        // Proof31 audited excess events by kind but not by
        // time: the most hostile excess events were the
        // unaudited ones.
        let ev = |time_ms| CastEvent {
            time_ms,
            kind: EventKind::Output,
            data: String::new(),
        };
        let mut events: Vec<_> = (0..MAX_EVENTS).map(|_| ev(0)).collect();
        events.push(ev(MAX_DURATION_MS + 1));
        events.push(ev(5));
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.audit.dropped_events, 2);
        assert_eq!(plan.audit.over_duration, 1);
        assert_eq!(plan.audit.out_of_order, 1);
    }

    #[test]
    fn proof32_cast_dropped_time_audit() {
        use crate::cast_playback::{
            PlaybackPlan, PlaybackPolicy, MAX_DURATION_MS, MAX_EVENT_DATA_BYTES,
        };
        use crate::recording::{CastEvent, EventKind};
        // Audit-before-drop was incomplete in the main
        // loop too: over-duration was checked only after
        // the oversized drop, and dropped events did not
        // advance the out-of-order watermark.
        let plan = PlaybackPlan::build(
            &[CastEvent {
                time_ms: MAX_DURATION_MS + 1,
                kind: EventKind::Output,
                data: "x".repeat(MAX_EVENT_DATA_BYTES + 1),
            }],
            PlaybackPolicy::default(),
        );
        assert_eq!(plan.audit.dropped_events, 1);
        assert_eq!(plan.audit.over_duration, 1);
        let plan = PlaybackPlan::build(
            &[
                CastEvent {
                    time_ms: 100,
                    kind: EventKind::Output,
                    data: "x".repeat(MAX_EVENT_DATA_BYTES + 1),
                },
                CastEvent {
                    time_ms: 50,
                    kind: EventKind::Output,
                    data: "x".into(),
                },
            ],
            PlaybackPolicy::default(),
        );
        assert_eq!(plan.audit.out_of_order, 1);
    }

    #[test]
    fn proof32_announce_queue_order_after_coalesce() {
        use crate::announce::{AnnounceCategory, Announcer, Politeness};
        // Proof31 refreshed the coalesced timestamp but
        // not the queue position: next() is documented
        // oldest-assertive-first, yet a just-upgraded
        // entry jumped an assertive queued before it.
        let mut a = Announcer::new();
        a.announce("alpha", Politeness::Polite, AnnounceCategory::General, 0);
        a.announce(
            "bravo",
            Politeness::Assertive,
            AnnounceCategory::Bell,
            1_000,
        );
        assert!(!a.announce(
            "alpha",
            Politeness::Assertive,
            AnnounceCategory::General,
            2_000
        ));
        assert_eq!(a.next(2_000).unwrap().text, "bravo");
        assert_eq!(a.next(2_000).unwrap().text, "alpha");
        // Polite order likewise runs from last activity.
        let mut a = Announcer::new();
        a.announce("alpha", Politeness::Polite, AnnounceCategory::General, 0);
        a.announce("bravo", Politeness::Polite, AnnounceCategory::Bell, 1_000);
        assert!(!a.announce(
            "alpha",
            Politeness::Polite,
            AnnounceCategory::General,
            4_000
        ));
        assert_eq!(a.next(4_000).unwrap().text, "bravo");
    }

    #[test]
    fn proof32_search_regex_whitespace_too_long() {
        use crate::search::{find_matches_reported, SearchOptions};
        // The proof31 whitespace early return ran before
        // Regex::new, so the 512-char pattern cap never
        // applied to whitespace queries of any length.
        let lines = vec!["a b".to_string()];
        let regex = SearchOptions {
            regex: true,
            ..SearchOptions::default()
        };
        assert!(find_matches_reported(&lines, &" ".repeat(4097), regex).is_err());
        assert!(find_matches_reported(&lines, &" ".repeat(513), regex).is_err());
        // Short whitespace still matches nothing, no error.
        let report = find_matches_reported(&lines, "   ", regex).unwrap();
        assert!(report.matches.is_empty());
        assert!(!report.query_too_long);
    }

    #[test]
    fn proof32_image_plan_unknown_arg_values() {
        use crate::image_plan::parse_iterm2;
        // Known keys reject empty and are length-bounded;
        // unknown keys accepted any value up to the
        // payload cap, making the arg caps meaningless.
        assert!(parse_iterm2(b"File=foo=:AAAA").is_err());
        let payload = format!("File=foo={};inline=1:AAAA", "a".repeat(100_000));
        assert!(parse_iterm2(payload.as_bytes()).is_err());
        // Sane unknown pairs stay forward-compatible.
        assert!(parse_iterm2(b"File=foo=bar;inline=1:AAAA").is_ok());
    }

    #[test]
    fn proof32_flow_summary_frame_caps() {
        use crate::flow_control::{
            plan_frames, summary, FlushReason, Frame, OutputEvent, PacingConfig, PacingPlan,
            MAX_EVENTS, MAX_EVENT_BYTES,
        };
        // Summary capped per-frame bytes at MAX_EVENT_BYTES,
        // but an honest frame can reach 2*MAX-1: one byte
        // was silently shaved with no truncation marker.
        let plan = plan_frames(
            &[
                OutputEvent::output(0, 1),
                OutputEvent::output(0, MAX_EVENT_BYTES),
            ],
            PacingConfig::default(),
        );
        assert_eq!(plan.frames[0].bytes, MAX_EVENT_BYTES + 1);
        assert!(
            summary(&plan).contains(&format!("{} byte(s)", MAX_EVENT_BYTES + 1)),
            "{}",
            summary(&plan)
        );
        assert!(!summary(&plan).contains("trace truncated"));
        // Forged out-of-domain frame fields are capped and
        // signalled, not echoed as exact.
        let plan = PacingPlan {
            frames: vec![Frame {
                at_ms: 0,
                bytes: usize::MAX,
                events: MAX_EVENTS + 1,
                reason: FlushReason::FrameTick,
                max_latency_ms: u64::MAX,
            }],
            ..PacingPlan::default()
        };
        let text = summary(&plan);
        assert!(text.contains("trace truncated"), "{text}");
        assert!(!text.contains(&u64::MAX.to_string()), "{text}");
        assert!(text.contains("worst latency 10000 ms"), "{text}");
    }
}
