//! Proof/depth round 31: hostile/false-ready seams rounds
//! 2-30 left behind, mostly the proof30 candidate list
//! (forged OSC sub-form payloads, vt_stream kind() ignoring
//! truncated/dropped, grid BEL terminating non-OSC strings,
//! mode apply_change net movement, sgr downgrade
//! canonicalisation, bidi forged max_depth, capabilities
//! ModeStatus::Other(0..=4), SGR mouse code 3 with `M`,
//! graphics delete_frees inconsistency, host_osc encoded
//! non-text chunks, profile TOML escapes and duplicate
//! GUIDs, recording dropped/unknown-code caps, cast excess
//! non-output audit, announce coalesce refresh, regex
//! whitespace search, empty command-line program, multipart
//! size=0 header, flow summary excess frames). Seeded tests
//! first, verified failing on the proof-30 tree, then fixed
//! fail-closed. Chief-calls are listed in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof31_vt_forged_osc_subform_payload() {
        use crate::vt::{scan, SequenceKind};
        // risk() checks kind/subform consistency, but
        // string_payload never reclassified the actual
        // bytes: a notification relabelled as cwd (with the
        // matching tag forged too) handed out its payload
        // at the Stateful kind.
        let input = b"\x1b]9;hello\x07";
        let mut seq = scan(input).sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::Notification);
        seq.kind = SequenceKind::WorkingDirectory;
        seq.osc_subform = Some("cwd");
        assert!(seq.string_payload(input).is_empty(), "{seq:?}");
        // Colour query relabelled as a colour set.
        let input = b"\x1b]10;?\x07";
        let mut seq = scan(input).sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::Query);
        seq.kind = SequenceKind::Color;
        seq.osc_subform = Some("set");
        assert!(seq.string_payload(input).is_empty(), "{seq:?}");
        // 1337 host command relabelled as cwd.
        let input = b"\x1b]1337;StealFocus\x07";
        let mut seq = scan(input).sequences.remove(0);
        assert_eq!(seq.kind, SequenceKind::HostCommand);
        seq.kind = SequenceKind::WorkingDirectory;
        seq.osc_subform = Some("cwd");
        assert!(seq.string_payload(input).is_empty(), "{seq:?}");
        // Honest records still hand out payloads.
        let input = b"\x1b]9;9;/tmp\x07";
        let seq = scan(input).sequences.remove(0);
        assert_eq!(seq.string_payload(input), b"9;9;/tmp");
    }

    #[test]
    fn proof31_vt_stream_kind_truncated_dropped() {
        use crate::vt::SequenceKind;
        use crate::vt_stream::{StreamEvent, StringKind};
        // risk() calls truncated/dropped events Malformed,
        // but kind() recomputed the benign kind from the
        // surviving prefix: a consumer keying on kind()
        // acted on a prefix as the whole sequence.
        let csi = StreamEvent::Csi {
            kind: SequenceKind::Sgr,
            private_marker: None,
            params: b"31".to_vec(),
            intermediates: Vec::new(),
            final_byte: b'm',
            truncated: true,
        };
        assert_eq!(csi.kind(), SequenceKind::Malformed);
        let esc = StreamEvent::Escape {
            kind: SequenceKind::EscapeOther,
            intermediates: Vec::new(),
            final_byte: b'7',
            truncated: true,
        };
        assert_eq!(esc.kind(), SequenceKind::Malformed);
        // Dropped strings keep the family kind for policy
        // (proof2 codified; corrected during audit), but
        // risk() must stay Malformed.
        let osc = StreamEvent::Str {
            kind: SequenceKind::Title,
            string_kind: StringKind::Osc,
            osc_command: Some(0),
            payload: b"0;title".to_vec(),
            dropped: 5,
        };
        assert_eq!(osc.kind(), SequenceKind::Title);
        assert_eq!(osc.risk(), crate::vt::Risk::Malformed);
        // Untruncated neighbours keep their kind.
        let csi = StreamEvent::Csi {
            kind: SequenceKind::Sgr,
            private_marker: None,
            params: b"31".to_vec(),
            intermediates: Vec::new(),
            final_byte: b'm',
            truncated: false,
        };
        assert_eq!(csi.kind(), SequenceKind::Sgr);
    }

    #[test]
    fn proof31_grid_bel_only_terminates_osc() {
        use crate::grid_codec::Grid;
        // BEL terminates OSC only; a DCS/APC payload may
        // carry it. from_lines ended every string at BEL,
        // printing the rest of the payload as cells.
        for intro in [b'P', b'_', b'^', b'X'] {
            let line = format!("\x1b{}payload\x07secret\x1b\\visible", intro as char);
            let grid = Grid::from_lines(&[&line], 20);
            let text: String = (0..20)
                .map(|x| grid.get(x, 0).map(|c| c.ch).unwrap_or(' '))
                .collect();
            assert_eq!(text.trim_end(), "visible", "{intro:?}: {text:?}");
        }
        // OSC still ends at BEL, and C1 ST ends a DCS.
        let grid = Grid::from_lines(&["\x1b]0;title\x07visible"], 20);
        assert_eq!(grid.get(0, 0).unwrap().ch, 'v');
        let grid = Grid::from_lines(&["\x1bPpayload\u{9c}visible"], 20);
        assert_eq!(grid.get(0, 0).unwrap().ch, 'v');
    }

    #[test]
    fn proof31_mode_apply_change_net_movement() {
        use crate::mode_report::{apply_change, ChangeOutcome, ModeChange, ModeId, ModeState};
        // Exclusive siblings set in one sequence: the first
        // is cleared by the second, so net only the second
        // moved. Per-step outcomes claimed both changed.
        let mut state = ModeState::new();
        let outcomes = apply_change(
            &mut state,
            &ModeChange::Set(vec![ModeId::dec(1000), ModeId::dec(1002)]),
        );
        assert_eq!(
            outcomes,
            vec![
                ChangeOutcome::Applied { changed: false },
                ChangeOutcome::Applied { changed: true },
            ]
        );
        assert!(!state.is_set(ModeId::dec(1000)));
        assert!(state.is_set(ModeId::dec(1002)));
        // Starting from 1000 set, the same batch nets both
        // modes moving.
        let mut state = ModeState::new();
        state.set(ModeId::dec(1000), true);
        let outcomes = apply_change(
            &mut state,
            &ModeChange::Set(vec![ModeId::dec(1000), ModeId::dec(1002)]),
        );
        assert_eq!(
            outcomes,
            vec![
                ChangeOutcome::Applied { changed: true },
                ChangeOutcome::Applied { changed: true },
            ]
        );
    }

    #[test]
    fn proof31_sgr_downgrade_canonicalises_exclusive() {
        use crate::color_quantize::ColorDepth;
        use crate::sgr_state::{downgrade, equivalent_at_depth, summary, Attrs};
        // Forged both-flags states render as rapid/encircled
        // (encode_full/transition canonicalise), but
        // downgrade kept both, so equivalence and the
        // summary count disagreed with the rendering.
        let forged = Attrs {
            blink: true,
            rapid_blink: true,
            framed: true,
            encircled: true,
            ..Attrs::default()
        };
        let rendered = Attrs {
            rapid_blink: true,
            encircled: true,
            ..Attrs::default()
        };
        assert!(equivalent_at_depth(forged, rendered, ColorDepth::Truecolor));
        assert_eq!(downgrade(forged, ColorDepth::Truecolor), rendered);
        assert_eq!(
            summary(&forged, ColorDepth::Truecolor),
            summary(&rendered, ColorDepth::Truecolor)
        );
    }

    #[test]
    fn proof31_bidi_forged_max_depth() {
        use crate::bidi_guard::{analyze, BidiReport, MAX_EMBEDDING_DEPTH};
        // A report claiming nesting past the cap with no
        // findings is internally inconsistent, like the
        // forged override/invisible counters (proof29).
        let report = BidiReport {
            max_depth: MAX_EMBEDDING_DEPTH + 1,
            ..BidiReport::default()
        };
        assert!(!report.is_display_safe());
        assert!(analyze("plain").is_display_safe());
        assert!(analyze("\u{2066}wrapped\u{2069}").is_display_safe());
    }

    #[test]
    fn proof31_capabilities_mode_status_other_canonical() {
        use crate::capabilities::{apply_decrqm, Capabilities, Feature, ModeStatus, Support};
        // Other(0..=4) is a forged spelling of the named
        // statuses; as Unknown it neither confirmed nor
        // authoritatively denied, so a stale Confirmed
        // survived an Other(0) not-recognised answer.
        assert_eq!(ModeStatus::Other(0).support(), Support::No);
        assert_eq!(ModeStatus::Other(4).support(), Support::No);
        assert_eq!(ModeStatus::Other(1).support(), Support::Confirmed);
        assert_eq!(ModeStatus::Other(2).support(), Support::Confirmed);
        assert_eq!(ModeStatus::Other(3).support(), Support::Confirmed);
        assert_eq!(ModeStatus::Other(9).support(), Support::Unknown);
        let mut caps = Capabilities::default();
        apply_decrqm(&mut caps, 2026, ModeStatus::Set);
        assert_eq!(caps.get(Feature::SynchronizedOutput), Support::Confirmed);
        apply_decrqm(&mut caps, 2026, ModeStatus::Other(0));
        assert_eq!(caps.get(Feature::SynchronizedOutput), Support::No);
    }

    #[test]
    fn proof31_input_sgr_mouse_code3_press() {
        use crate::input::{decode_mouse_report, MouseEventKind};
        // Code 3 is "no button": with the press final `M`
        // and no motion bit it is a report encode_mouse
        // never emits (release uses `m`), yet it decoded
        // as a release.
        assert!(decode_mouse_report(b"\x1b[<3;10;5M").is_none());
        assert!(decode_mouse_report(b"\x1b[<7;10;5M").is_none()); // +shift
                                                                  // Neighbours stay: code 3 release, no-button motion,
                                                                  // ordinary press.
        let release = decode_mouse_report(b"\x1b[<3;10;5m").unwrap();
        assert_eq!(release.kind, MouseEventKind::Release);
        let motion = decode_mouse_report(b"\x1b[<35;10;5M").unwrap();
        assert_eq!(motion.kind, MouseEventKind::Motion);
        assert!(decode_mouse_report(b"\x1b[<0;10;5M").is_some());
    }

    #[test]
    fn proof31_graphics_delete_frees_inconsistent() {
        use crate::graphics::{parse_kitty, ImageStore, KittyDelete};
        // d=a (placements only) with a forged delete_frees
        // cleared stored image data; d=A without the flag
        // is the same inconsistency in the other direction.
        let mut store = ImageStore::new(1 << 20);
        store.insert(Some(1), 2, 2, 1, 1, 0, "kitty").unwrap();
        let mut cmd = parse_kitty(b"Ga=d,d=a").unwrap();
        assert_eq!(cmd.delete, Some(KittyDelete::All));
        cmd.delete_frees = true;
        assert_eq!(store.delete(&cmd), 0);
        assert_eq!(store.len(), 1);
        let mut cmd = parse_kitty(b"Ga=d,d=A").unwrap();
        assert_eq!(cmd.delete, Some(KittyDelete::AllFree));
        cmd.delete_frees = false;
        assert_eq!(store.delete(&cmd), 0);
        assert_eq!(store.len(), 1);
        // The honest d=A still frees.
        let cmd = parse_kitty(b"Ga=d,d=A").unwrap();
        assert_eq!(store.delete(&cmd), 1);
    }

    #[test]
    fn proof31_host_osc_encoded_nontext_chunk() {
        use crate::host_osc::NotificationAssembler;
        // An e=1 non-text chunk's payload was never
        // validated: garbage base64 on a final icon chunk
        // completed the pending notification, and on a
        // close chunk discarded it.
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=x:d=0;Title").is_none());
        assert!(asm.feed_osc99("i=x:p=icon:e=1:d=1;!!!").is_none());
        assert_eq!(asm.pending_count(), 1);
        let done = asm.feed_osc99("i=x:p=body:d=1;Body").unwrap();
        assert_eq!(done.title, "Title");
        let mut asm = NotificationAssembler::new();
        assert!(asm.feed_osc99("i=x:d=0;Title").is_none());
        assert!(asm.feed_osc99("i=x:p=close:e=1;!!!").is_none());
        assert_eq!(asm.pending_count(), 1);
    }

    #[test]
    fn proof31_profile_toml_escapes() {
        use crate::profile_import::import_alacritty;
        // TOML \uXXXX was kept literal (importing a
        // different program than written) and an invalid
        // escape was kept literal instead of refusing.
        let report = import_alacritty("[shell]\nprogram = \"bash\\u002dlogin\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command[0], "bash-login");
        let report = import_alacritty("[shell]\nprogram = \"ba\\qsh\"\n");
        assert!(report.profiles.is_empty(), "{:?}", report.profiles.len());
        let report = import_alacritty("[shell]\nprogram = \"bash\\U0000002dlogin\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command[0], "bash-login");
    }

    #[test]
    fn proof31_profile_duplicate_guid() {
        use crate::profile_import::import_windows_terminal;
        // Two profiles sharing one GUID: defaultProfile
        // silently resolved to the second. GUID identity
        // is unique in the schema; the duplicate refuses.
        let report = import_windows_terminal(
            "{\"defaultProfile\":\"{g1}\",\"profiles\":{\"list\":[\
             {\"name\":\"A\",\"commandline\":\"bash\",\"guid\":\"{g1}\"},\
             {\"name\":\"B\",\"commandline\":\"zsh\",\"guid\":\"{G1}\"}]}}",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].name, "A");
        assert_eq!(report.default_profile.as_deref(), Some("A"));
    }

    #[test]
    fn proof31_recording_dropped_events_roundtrip() {
        use crate::recording::{parse_asciicast, CastHeader, InputPolicy, Recorder, MAX_EVENTS};
        // A long recording drops more events than the
        // retained-event cap; the export declared that
        // count and our own parser refused it as out of
        // range.
        let mut rec = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        rec.dropped_events = MAX_EVENTS + 1;
        let exported = rec.export_asciicast();
        let parsed = parse_asciicast(&exported).unwrap();
        assert_eq!(parsed.dropped_events, MAX_EVENTS + 1);
    }

    #[test]
    fn proof31_recording_unknown_code_cap() {
        use crate::recording::{parse_asciicast, MAX_EVENTS};
        // Unknown-code lines were skipped without counting
        // toward the event cap: unbounded skipped lines
        // (within the byte cap) parsed whole.
        let mut text = String::from("{\"version\":2,\"width\":80,\"height\":24}\n");
        for _ in 0..=MAX_EVENTS {
            text.push_str("[0,\"x\",\"\"]\n");
        }
        assert!(parse_asciicast(&text).is_err());
    }

    #[test]
    fn proof31_cast_excess_nonoutput_audit() {
        use crate::cast_playback::{PlaybackPlan, PlaybackPolicy, MAX_EVENTS};
        use crate::recording::{CastEvent, EventKind};
        // Events past the cap were all counted as
        // osc52-unaudited whatever their kind, and excess
        // input events were not counted as input at all.
        let mut events: Vec<CastEvent> = (0..MAX_EVENTS)
            .map(|_| CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: String::new(),
            })
            .collect();
        events.push(CastEvent {
            time_ms: 0,
            kind: EventKind::Input,
            data: "x".to_string(),
        });
        events.push(CastEvent {
            time_ms: 0,
            kind: EventKind::Resize,
            data: "banana".to_string(),
        });
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.audit.dropped_events, 2);
        assert_eq!(plan.audit.input_events, 1);
        assert_eq!(plan.audit.bad_resizes, 1);
        assert_eq!(plan.audit.osc52_unaudited_events, 0);
    }

    #[test]
    fn proof31_announce_coalesce_refresh() {
        use crate::announce::{AnnounceCategory, Announcer, Politeness};
        // Coalescing did not refresh the timestamp: a
        // steady repeat every 4s minted a second pending
        // announcement at 8s, and the original expired at
        // 30s however recent the last repeat was.
        let mut announcer = Announcer::new();
        assert!(announcer.announce("bell", Politeness::Polite, AnnounceCategory::Bell, 0));
        for t in (4_000..=32_000).step_by(4_000) {
            assert!(
                !announcer.announce("bell", Politeness::Polite, AnnounceCategory::Bell, t),
                "t={t}"
            );
            assert_eq!(announcer.pending(), 1, "t={t}");
        }
        let spoken = announcer.next(32_000).unwrap();
        assert_eq!(spoken.repeat_count, 9);
    }

    #[test]
    fn proof31_search_regex_whitespace_query() {
        use crate::search::{find_matches_reported, SearchOptions};
        // Plain whitespace-only queries match nothing (a
        // find bar full of spaces highlights the grid);
        // the same query in regex mode highlighted every
        // space.
        let lines = vec!["a b c".to_string()];
        let options = SearchOptions {
            regex: true,
            ..SearchOptions::default()
        };
        let report = find_matches_reported(&lines, " ", options).unwrap();
        assert!(report.matches.is_empty(), "{:?}", report.matches);
        // An explicit whitespace class still searches.
        let report = find_matches_reported(&lines, "\\s", options).unwrap();
        assert_eq!(report.matches.len(), 2);
    }

    #[test]
    fn proof31_profiles_empty_program_command_line() {
        use crate::profiles::command_line_wide;
        // An empty/whitespace program quoted to `""` and
        // spawned as a program name instead of refusing
        // like the NUL/over-cap cases (vec![0]).
        assert_eq!(command_line_wide("", &[]), vec![0]);
        assert_eq!(command_line_wide("   ", &["-l".to_string()]), vec![0]);
        assert_ne!(command_line_wide("bash", &[]), vec![0]);
    }

    #[test]
    fn proof31_image_multipart_size_zero() {
        use crate::image_plan::parse_iterm2;
        // A multipart header declaring size=0 can never
        // finish (no parts is an error, any part
        // mismatches); it parsed as a ready header.
        assert!(parse_iterm2(b"MultipartFile=size=0;inline=1:").is_err());
        assert!(parse_iterm2(b"MultipartFile=size=3;inline=1:").is_ok());
    }

    #[test]
    fn proof31_flow_summary_excess_frames() {
        use crate::flow_control::{summary, FlushReason, Frame, PacingPlan, MAX_EVENTS};
        // A forged plan with more frames than the planner
        // cap summarised from a truncated slice while
        // claiming no truncation.
        let plan = PacingPlan {
            frames: vec![
                Frame {
                    at_ms: 0,
                    bytes: 1,
                    events: 1,
                    reason: FlushReason::FrameTick,
                    max_latency_ms: 0,
                };
                MAX_EVENTS + 1
            ],
            ..PacingPlan::default()
        };
        assert!(summary(&plan).contains("truncated"), "{}", summary(&plan));
    }
}
