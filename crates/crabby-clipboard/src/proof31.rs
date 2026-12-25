//! Proof/depth round 31 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-30. Seeded first:
//! the tests below failed on proof30 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock by using the
//! pin X`, `enter X when it asks for it`, `password to key
//! in is X`, `log in by typing in X`, `unlock by typing in
//! X`), glued identifier labels (`medical-record-number`,
//! `insurance-member-id`, `gift-card-number`), plus
//! card/calendar false-ready shapes (unmodelled vCard
//! CONTACT-URI/PRONOUNS/SOCIALPROFILE/CREATED/GRAMGENDER/
//! BIRTHPLACE dropped silently, calendar-level
//! LAST-MODIFIED/UID/CATEGORIES ignored silently, and
//! event ACKNOWLEDGED/PROXIMITY dropped silently).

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
        "enter purplemonkey when it asks for it".into()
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
    fn proof31_unlock_by_using_the_pin_form() {
        check(
            &[
                "unlock by using the pin purplemonkey".into(),
                "unlock by entering the pin purplemonkey".into(),
                "unlock by typing the passcode purplemonkey".into(),
                "unlock it by using the code purplemonkey".into(),
            ],
            &["unlock by using the pin required".into()],
        );
    }

    #[test]
    fn proof31_enter_when_it_asks_for_it_form() {
        check(
            &[
                "enter purplemonkey when it asks for it".into(),
                "type purplemonkey when it asks for it".into(),
                "use purplemonkey when it prompts for it".into(),
            ],
            &[
                "enter it when it asks for it".into(),
                "type carefully when it asks for it".into(),
            ],
        );
    }

    #[test]
    fn proof31_password_to_key_in_is_form() {
        check(
            &[
                "password to key in is purplemonkey".into(),
                "the password to key in is purplemonkey".into(),
                "pin to key in is purplemonkey".into(),
                "passphrase to key in is purplemonkey".into(),
            ],
            &["password to key in is required".into()],
        );
    }

    #[test]
    fn proof31_log_in_by_typing_in_form() {
        check(
            &[
                "log in by typing in purplemonkey".into(),
                "sign in by typing in purplemonkey".into(),
                "log in by keying in purplemonkey".into(),
                "sign in by entering in purplemonkey".into(),
            ],
            &[
                "log in by typing in your email".into(),
                "sign in by typing in carefully".into(),
            ],
        );
    }

    #[test]
    fn proof31_unlock_by_typing_in_form() {
        check(
            &[
                "unlock by typing in purplemonkey".into(),
                "unlock by keying in purplemonkey".into(),
                "unlock it by entering in purplemonkey".into(),
            ],
            &[
                "unlock by typing in your email".into(),
                "unlock by typing in carefully".into(),
            ],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof31_glued_medical_record_number_label() {
        check(
            &[
                "medical-record-number is purplemonkey".into(),
                "medical_record_number is purplemonkey".into(),
                "medical record number is purplemonkey".into(),
            ],
            &[
                "medical-record-number is required".into(),
                "medical-record-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof31_glued_insurance_member_id_label() {
        check(
            &[
                "insurance-member-id is purplemonkey".into(),
                "insurance_member_id is purplemonkey".into(),
                "insurance member id is purplemonkey".into(),
            ],
            &[
                "insurance-member-id is required".into(),
                "insurance-member-id is pending".into(),
            ],
        );
    }

    #[test]
    fn proof31_glued_gift_card_number_label() {
        check(
            &[
                "gift-card-number is purplemonkey".into(),
                "gift_card_number is purplemonkey".into(),
                "gift card number is purplemonkey".into(),
            ],
            &[
                "gift-card-number is required".into(),
                "gift-card-number is expired".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof31_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof31_export_import_persist_withhold_shape() {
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
    fn proof31_bundle_template_redact_transform_refuse_shape() {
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
    fn proof31_agent_dlp_search_mask_shape() {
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
    fn proof31_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof31_history_add_flags_and_masks_shape() {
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
    fn proof31_vcard_parse_warns_contact_uri_pronouns() {
        vcard_warns("CONTACT-URI:https://example.com/contact\r\n");
        vcard_warns("PRONOUNS:she/her\r\n");
    }

    #[test]
    fn proof31_vcard_parse_warns_socialprofile_created() {
        vcard_warns("SOCIALPROFILE:https://example.com/ada\r\n");
        vcard_warns("CREATED:20261201T120000Z\r\n");
    }

    #[test]
    fn proof31_vcard_parse_warns_gramgender_birthplace() {
        vcard_warns("GRAMGENDER:feminine\r\n");
        vcard_warns("BIRTHPLACE:Springfield\r\n");
    }

    #[test]
    fn proof31_icalendar_calendar_level_last_modified_uid_warn() {
        for extra in ["LAST-MODIFIED:20261201T120000Z\r\n", "UID:calendar-1\r\n"] {
            let e = crate::cards::parse_icalendar(&calendar_level(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof31_icalendar_calendar_level_categories_warns() {
        let e = crate::cards::parse_icalendar(&calendar_level("CATEGORIES:team,ops\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("CATEGORIES")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof31_icalendar_event_acknowledged_proximity_warn() {
        for extra in ["ACKNOWLEDGED:20261201T120000Z\r\n", "PROXIMITY:DEPART\r\n"] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }
}
