//! Proof/depth round 30 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-29. Seeded first:
//! the tests below failed on proof29 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock by entering X`,
//! `sign in by using X`, `enter X when asked for it`,
//! `password to input is X`, `sign in by entering the pin
//! X`), glued identifier labels without a `-number` tail
//! (`health-insurance-id`, `bank-account-id`,
//! `driving-licence`, `credit-card`, plus their
//! space-separated twins), plus card/calendar false-ready
//! shapes (unmodelled vCard XML/EXPERTISE/HOBBY/INTEREST/
//! ORG-DIRECTORY dropped silently, calendar-level IMAGE/
//! CONFERENCE/X-WR-CALDESC ignored silently, and event
//! STYLED-DESCRIPTION/STRUCTURED-DATA dropped silently).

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
        "enter purplemonkey when asked for it".into()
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
    fn proof30_unlock_by_entering_form() {
        check(
            &[
                "unlock by entering purplemonkey".into(),
                "unlock by typing purplemonkey".into(),
                "unlock it by entering purplemonkey".into(),
                "unlock by using purplemonkey".into(),
            ],
            &[
                "unlock by entering your email".into(),
                "unlock by typing carefully".into(),
            ],
        );
    }

    #[test]
    fn proof30_sign_in_by_using_form() {
        check(
            &[
                "sign in by using purplemonkey".into(),
                "log in by using purplemonkey".into(),
            ],
            &[
                "sign in by using your account".into(),
                "log in by using the app".into(),
            ],
        );
    }

    #[test]
    fn proof30_enter_when_asked_for_it_form() {
        check(
            &[
                "enter purplemonkey when asked for it".into(),
                "type purplemonkey when asked for it".into(),
                "use purplemonkey when asked for it".into(),
                "enter purplemonkey when prompted for it".into(),
            ],
            &[
                "enter it when asked for it".into(),
                "type carefully when asked for it".into(),
            ],
        );
    }

    #[test]
    fn proof30_password_to_input_is_form() {
        check(
            &[
                "password to input is purplemonkey".into(),
                "the password to input is purplemonkey".into(),
                "pin to input is purplemonkey".into(),
                "passphrase to input is purplemonkey".into(),
            ],
            &["password to input is required".into()],
        );
    }

    #[test]
    fn proof30_sign_in_by_entering_the_pin_form() {
        check(
            &[
                "sign in by entering the pin purplemonkey".into(),
                "log in by entering the pin purplemonkey".into(),
                "sign in by typing the passcode purplemonkey".into(),
                "log in by typing the code purplemonkey".into(),
            ],
            &["sign in by entering the pin required".into()],
        );
    }

    // ---- glued identifier labels (and space twins) ----

    #[test]
    fn proof30_glued_health_insurance_bank_account_id_labels() {
        check(
            &[
                "health-insurance-id is purplemonkey".into(),
                "health_insurance_id is purplemonkey".into(),
                "health insurance id is purplemonkey".into(),
                "bank-account-id is purplemonkey".into(),
                "bank_account_id is purplemonkey".into(),
                "bank account id is purplemonkey".into(),
            ],
            &[
                "health-insurance-id is required".into(),
                "bank-account-id is pending".into(),
            ],
        );
    }

    #[test]
    fn proof30_glued_driving_licence_label() {
        check(
            &[
                "driving-licence is purplemonkey".into(),
                "driving_licence is purplemonkey".into(),
                "driving-license is purplemonkey".into(),
                "driving_license is purplemonkey".into(),
            ],
            &[
                "driving-licence is required".into(),
                "driving-license is pending".into(),
            ],
        );
    }

    #[test]
    fn proof30_glued_credit_card_label() {
        check(
            &[
                "credit-card is purplemonkey".into(),
                "credit_card is purplemonkey".into(),
                "credit card is purplemonkey".into(),
            ],
            &[
                "credit-card is declined".into(),
                "credit card is expired".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof30_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof30_export_import_persist_withhold_shape() {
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
    fn proof30_bundle_template_redact_transform_refuse_shape() {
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
    fn proof30_agent_dlp_search_mask_shape() {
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
    fn proof30_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof30_history_add_flags_and_masks_shape() {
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

    #[test]
    fn proof30_vcard_parse_warns_xml_expertise() {
        for extra in ["XML:<x>ada</x>\r\n", "EXPERTISE:compilers\r\n"] {
            let text =
                format!("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\n{extra}END:VCARD\r\n");
            let c = crate::cards::parse_vcard(&text).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                c.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                c.warnings
            );
        }
    }

    #[test]
    fn proof30_vcard_parse_warns_hobby_interest() {
        for extra in ["HOBBY:rowing\r\n", "INTEREST:chess\r\n"] {
            let text =
                format!("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\n{extra}END:VCARD\r\n");
            let c = crate::cards::parse_vcard(&text).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                c.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                c.warnings
            );
        }
    }

    #[test]
    fn proof30_vcard_parse_warns_org_directory() {
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nORG-DIRECTORY:https://example.com/org\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("ORG-DIRECTORY")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof30_icalendar_calendar_level_image_conference_warn() {
        for extra in [
            "IMAGE:https://example.com/team.png\r\n",
            "CONFERENCE:https://example.com/meet\r\n",
        ] {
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
    fn proof30_icalendar_calendar_level_x_wr_caldesc_warns() {
        let e = crate::cards::parse_icalendar(&calendar_level("X-WR-CALDESC:Team calendar\r\n"))
            .unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("X-WR-CALDESC")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof30_icalendar_event_styled_description_structured_data_warn() {
        for extra in [
            "STYLED-DESCRIPTION:https://example.com/styled\r\n",
            "STRUCTURED-DATA:https://example.com/data\r\n",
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
}
