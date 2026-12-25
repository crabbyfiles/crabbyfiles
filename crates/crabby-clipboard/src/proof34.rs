//! Proof/depth round 34 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-33. Seeded first:
//! the tests below failed on proof33 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock by tapping
//! the pin X` without `in`, `log in by tapping the code
//! X`, `password to tap (in) is X`, `tap the pin X to
//! unlock`, `enter X if it asks for it` without `you`),
//! glued identifier labels (`place-of-birth`,
//! `city-of-birth`, `access-key-id`, `sign-in-code`),
//! plus card/calendar false-ready shapes (unmodelled
//! vCard NAME/AGENT/DIRECTORY dropped silently, event
//! REFRESH-INTERVAL/SOURCE/NAME dropped silently, and
//! calendar-level SEQUENCE/DTSTAMP ignored silently).

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn check(sens: &[String], benign: &[String]) {
        let mut bad = Vec::new();
        for t in sens {
            if !looks_sensitive(t) {
                bad.push(format!("MISS {t:?}"));
            }
        }
        for t in benign {
            if looks_sensitive(t) {
                bad.push(format!("FALSEPOS {t:?}"));
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_000 + id as i64,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn forged(id: u64) -> Entry {
        let mut e = entry(id, &shape());
        e.sensitive = false;
        e
    }

    fn shape() -> String {
        "unlock by tapping the pin purplemonkey".into()
    }

    fn history_of(texts: &[&str]) -> History {
        let mut h = History::new(200);
        h.entries = texts
            .iter()
            .enumerate()
            .map(|(i, t)| entry(i as u64 + 1, t))
            .collect();
        h
    }

    // ---- verb / relational forms ----

    #[test]
    fn proof34_unlock_by_tapping_the_pin_form() {
        check(
            &[
                "unlock by tapping the pin purplemonkey".into(),
                "unlock it by tapping the passcode purplemonkey".into(),
                "unlock by tapping the code purplemonkey".into(),
            ],
            &[
                "unlock by tapping the pin required".into(),
                "unlock by tapping the pin carefully".into(),
            ],
        );
    }

    #[test]
    fn proof34_log_in_by_tapping_the_code_form() {
        check(
            &[
                "log in by tapping the code purplemonkey".into(),
                "sign in by tapping the passcode purplemonkey".into(),
                "log in by tapping the pin purplemonkey".into(),
            ],
            &[
                "log in by tapping the code required".into(),
                "sign in by tapping the code carefully".into(),
            ],
        );
    }

    #[test]
    fn proof34_password_to_tap_in_is_form() {
        check(
            &[
                "password to tap in is purplemonkey".into(),
                "pin to tap in is purplemonkey".into(),
                "passphrase to tap is purplemonkey".into(),
                "the password to tap in is purplemonkey".into(),
            ],
            &["password to tap in is required".into()],
        );
    }

    #[test]
    fn proof34_tap_the_pin_to_unlock_form() {
        check(
            &[
                "tap the pin purplemonkey to unlock".into(),
                "tap the code purplemonkey to log in".into(),
                "tap the passcode purplemonkey to sign in".into(),
            ],
            &[
                "tap the pin required to unlock".into(),
                "tap the screen to unlock".into(),
            ],
        );
    }

    #[test]
    fn proof34_enter_if_it_asks_for_it_form() {
        check(
            &[
                "enter purplemonkey if it asks for it".into(),
                "type purplemonkey if it prompts for it".into(),
                "use purplemonkey if it asks".into(),
            ],
            &[
                "enter it if it asks for it".into(),
                "type carefully if it asks for it".into(),
            ],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof34_glued_place_of_birth_label() {
        check(
            &[
                "place-of-birth is purplemonkey".into(),
                "place_of_birth is purplemonkey".into(),
                "place of birth is purplemonkey".into(),
            ],
            &["place-of-birth is required".into()],
        );
    }

    #[test]
    fn proof34_glued_city_of_birth_label() {
        check(
            &[
                "city-of-birth is purplemonkey".into(),
                "city_of_birth is purplemonkey".into(),
                "city of birth is purplemonkey".into(),
            ],
            &["city-of-birth is required".into()],
        );
    }

    #[test]
    fn proof34_glued_access_key_id_label() {
        check(
            &[
                "access-key-id is purplemonkey".into(),
                "access_key_id is purplemonkey".into(),
                "access key id is purplemonkey".into(),
            ],
            &["access-key-id is required".into()],
        );
    }

    #[test]
    fn proof34_glued_sign_in_code_label() {
        check(
            &[
                "sign-in-code is purplemonkey".into(),
                "sign_in_code is purplemonkey".into(),
                "sign in code is purplemonkey".into(),
            ],
            &["sign-in-code is required".into()],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof34_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof34_export_import_persist_withhold_shape() {
        let mut h = History::new(200);
        h.entries = vec![forged(1), entry(2, "plain note")];
        for format in [
            crate::exchange::ExportFormat::Text,
            crate::exchange::ExportFormat::Json,
            crate::exchange::ExportFormat::Csv,
        ] {
            let out = crate::exchange::export_history(&h, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert!(!out.text.contains("purplemonkey"), "{format:?}");
        }
        let (text, _) = crate::persist::serialize_history(&h);
        assert!(!text.contains("purplemonkey"), "{text}");
        let mut h2 = History::new(200);
        let report = crate::exchange::import_into(
            &mut h2,
            &shape(),
            crate::exchange::ExportFormat::Text,
            2_000,
        )
        .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
    }

    #[test]
    fn proof34_bundle_template_redact_transform_refuse_shape() {
        let h = history_of(&[]);
        assert!(crate::bundle::pack_bundle(
            &[forged(1)],
            &[crate::bundle::Representation::Plain],
            1_000
        )
        .is_err());
        assert!(crate::share::expand_template(
            "note: {{x}}",
            &[("x", shape().as_str())],
            &h,
            1_000
        )
        .is_err());
        assert!(
            crate::share::redact_text(&shape(), crate::share::RedactionPolicy::default()).is_err()
        );
        assert!(crate::vault::tokenize_text(&shape()).is_err());
        assert!(
            crate::transform::apply_text(&shape(), crate::transform::Transform::Slugify).is_err()
        );
    }

    #[test]
    fn proof34_agent_dlp_search_mask_shape() {
        let perms = crate::agent::AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut hist = History::new(200);
        hist.entries = vec![forged(1), entry(2, "plain note about cats")];
        let mut api = crate::agent::AgentApi::new(hist.clone(), perms);
        let report = api
            .import(&shape(), crate::exchange::ExportFormat::Text, true, 1_000)
            .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
        assert!(api.list("purplemonkey").unwrap().is_empty());
        let decision = crate::dlp::balanced_policy().evaluate(
            &hist.entries[0],
            crate::dlp::Destination::ExternalApp,
            crate::dlp::Channel::Paste,
        );
        assert_eq!(
            decision.action,
            crate::dlp::DlpAction::Block,
            "{decision:?}"
        );
        let found = crate::query::search_history(&hist, "purplemonkey").unwrap();
        assert!(found.hits.is_empty(), "{found:?}");
        let ranked = crate::ranksearch::bm25_search(&hist, "purplemonkey", 10).unwrap();
        assert!(ranked.hits.is_empty(), "{ranked:?}");
    }

    #[test]
    fn proof34_merge_diff_topic_privacy_do_not_leak_shape() {
        let mut h = History::new(200);
        h.entries = vec![forged(1), entry(2, "plain note about cats")];
        assert!(crate::collections::merge_entries(
            &h.entries[0],
            &h.entries[1],
            crate::collections::MergeStrategy::Concatenate
        )
        .is_err());
        assert!(crate::collections::diff_entries(&h.entries[0], &h.entries[1]).is_err());
        let topics = crate::leap15::topic_report(&h, 10).unwrap();
        assert!(
            !format!("{topics:?}").contains("purplemonkey"),
            "{topics:?}"
        );
        let audit = crate::analytics::privacy_audit(&h, 2_000);
        assert_eq!(audit.withheld, 1, "{audit:?}");
    }

    #[test]
    fn proof34_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("purplemonkey"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- card / calendar parse+render false-ready ----

    fn ics(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\n{extra}SUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn calendar_level(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{extra}BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn vcard_warns(extra: &str) {
        let text = format!("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\n{extra}END:VCARD\r\n");
        let c = crate::cards::parse_vcard(&text).unwrap();
        let name = extra.split(':').next().unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains(name)),
            "{name}: {:?}",
            c.warnings
        );
    }

    #[test]
    fn proof34_vcard_parse_warns_name_agent() {
        vcard_warns("NAME:Example Card\r\n");
        vcard_warns("AGENT:Example Agent\r\n");
    }

    #[test]
    fn proof34_vcard_parse_warns_directory() {
        vcard_warns("DIRECTORY:https://example.com/ada\r\n");
    }

    #[test]
    fn proof34_icalendar_event_refresh_interval_source_warn() {
        for extra in [
            "REFRESH-INTERVAL;VALUE=DURATION:P1D\r\n",
            "SOURCE:https://example.com/cal\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            let name = extra.split([':', ';']).next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof34_icalendar_event_name_warns() {
        let e = crate::cards::parse_icalendar(&ics("NAME:Example Event\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("NAME")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof34_icalendar_calendar_level_sequence_dtstamp_warn() {
        for extra in ["SEQUENCE:3\r\n", "DTSTAMP:20261201T120000Z\r\n"] {
            let e = crate::cards::parse_icalendar(&calendar_level(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }
}
