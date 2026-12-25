//! Proof/depth round 32 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-31. Seeded first:
//! the tests below failed on proof31 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock by keying in
//! the pin X`, `enter X when it asks you`, `password to
//! punch in is X`, `log in by punching in X`, `unlock by
//! punching in X`, `log in by keying in the pin X`), glued
//! identifier labels (`patient-record-number`,
//! `insurance-policy-number`, `loyalty-card-number`), plus
//! card/calendar false-ready shapes (unmodelled vCard
//! DEATHDATE/DEATHPLACE/LANGUAGE/CLASS dropped silently,
//! event PARTICIPANT/LOCATION-TYPE/VIRTUAL-LOCATION
//! dropped silently, and calendar-level CALENDAR-ADDRESS
//! ignored silently).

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
        "enter purplemonkey when it asks you".into()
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
    fn proof32_unlock_by_keying_in_the_pin_form() {
        check(
            &[
                "unlock by keying in the pin purplemonkey".into(),
                "unlock it by typing in the passcode purplemonkey".into(),
                "unlock by entering in the code purplemonkey".into(),
            ],
            &["unlock by keying in the pin required".into()],
        );
    }

    #[test]
    fn proof32_enter_when_it_asks_you_form() {
        check(
            &[
                "enter purplemonkey when it asks you".into(),
                "type purplemonkey when it prompts you".into(),
                "use purplemonkey when it asks you for it".into(),
            ],
            &[
                "enter it when it asks you".into(),
                "type carefully when it asks you".into(),
            ],
        );
    }

    #[test]
    fn proof32_password_to_punch_in_is_form() {
        check(
            &[
                "password to punch in is purplemonkey".into(),
                "the password to punch in is purplemonkey".into(),
                "pin to punch in is purplemonkey".into(),
                "passphrase to punch in is purplemonkey".into(),
            ],
            &["password to punch in is required".into()],
        );
    }

    #[test]
    fn proof32_log_in_by_punching_in_form() {
        check(
            &[
                "log in by punching in purplemonkey".into(),
                "sign in by punching in purplemonkey".into(),
            ],
            &[
                "log in by punching in your email".into(),
                "sign in by punching in carefully".into(),
            ],
        );
    }

    #[test]
    fn proof32_unlock_by_punching_in_form() {
        check(
            &[
                "unlock by punching in purplemonkey".into(),
                "unlock it by punching in purplemonkey".into(),
            ],
            &[
                "unlock by punching in your email".into(),
                "unlock by punching in carefully".into(),
            ],
        );
    }

    #[test]
    fn proof32_log_in_by_keying_in_the_pin_form() {
        check(
            &[
                "log in by keying in the pin purplemonkey".into(),
                "sign in by keying in the passcode purplemonkey".into(),
                "log in by punching in the code purplemonkey".into(),
            ],
            &["log in by keying in the pin required".into()],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof32_glued_patient_record_number_label() {
        check(
            &[
                "patient-record-number is purplemonkey".into(),
                "patient_record_number is purplemonkey".into(),
                "patient record number is purplemonkey".into(),
            ],
            &[
                "patient-record-number is required".into(),
                "patient-record-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof32_glued_insurance_policy_number_label() {
        check(
            &[
                "insurance-policy-number is purplemonkey".into(),
                "insurance_policy_number is purplemonkey".into(),
                "insurance policy number is purplemonkey".into(),
            ],
            &[
                "insurance-policy-number is required".into(),
                "insurance-policy-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof32_glued_loyalty_card_number_label() {
        check(
            &[
                "loyalty-card-number is purplemonkey".into(),
                "loyalty_card_number is purplemonkey".into(),
                "loyalty card number is purplemonkey".into(),
            ],
            &[
                "loyalty-card-number is required".into(),
                "loyalty-card-number is expired".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof32_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof32_export_import_persist_withhold_shape() {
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
    fn proof32_bundle_template_redact_transform_refuse_shape() {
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
    fn proof32_agent_dlp_search_mask_shape() {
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
    fn proof32_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof32_history_add_flags_and_masks_shape() {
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
    fn proof32_vcard_parse_warns_deathdate_deathplace() {
        vcard_warns("DEATHDATE:20261201T120000Z\r\n");
        vcard_warns("DEATHPLACE:Springfield\r\n");
    }

    #[test]
    fn proof32_vcard_parse_warns_language_class() {
        vcard_warns("LANGUAGE:en\r\n");
        vcard_warns("CLASS:PRIVATE\r\n");
    }

    #[test]
    fn proof32_icalendar_event_participant_location_type_warn() {
        for extra in [
            "PARTICIPANT:https://example.com/ada\r\n",
            "LOCATION-TYPE:hotel\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof32_icalendar_event_virtual_location_warns() {
        let e = crate::cards::parse_icalendar(&ics(
            "VIRTUAL-LOCATION:https://example.com/room\r\n",
        ))
        .unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VIRTUAL-LOCATION")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof32_icalendar_calendar_level_calendar_address_warns() {
        let e = crate::cards::parse_icalendar(&calendar_level(
            "CALENDAR-ADDRESS:mailto:team@example.com\r\n",
        ))
        .unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("CALENDAR-ADDRESS")),
            "{:?}",
            e.warnings
        );
    }
}
