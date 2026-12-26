//! Proof/depth round 29 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-28. Seeded first:
//! the tests below failed on proof28 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock using X`,
//! `sign in by entering X`, `enter X when it asks`,
//! `log in using the pin X`, `password to type is X`),
//! three-part glued identifier labels
//! (`driving-licence-number`, `health-insurance-number`,
//! `bank-account-number`, `social-security-number`, …),
//! plus card/calendar false-ready shapes (unmodelled vCard
//! CATEGORIES/REV/UID/PRODID/FBURL/CALADRURI/CALURI
//! dropped silently, calendar-level DESCRIPTION/SOURCE/
//! COLOR/REFRESH-INTERVAL/URL ignored silently, event
//! COLOR/IMAGE/CONFERENCE dropped silently, and a
//! VAVAILABILITY component absorbed silently).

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
        "enter purplemonkey when it asks".into()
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
    fn proof29_unlock_using_form() {
        check(
            &[
                "unlock using purplemonkey".into(),
                "unlock it using purplemonkey".into(),
            ],
            &[
                "unlock using your fingerprint".into(),
                "unlock it using the app".into(),
            ],
        );
    }

    #[test]
    fn proof29_sign_in_by_entering_form() {
        check(
            &[
                "sign in by entering purplemonkey".into(),
                "log in by entering purplemonkey".into(),
                "sign in by typing purplemonkey".into(),
                "log in by typing purplemonkey".into(),
            ],
            &[
                "sign in by entering your email".into(),
                "log in by typing carefully".into(),
            ],
        );
    }

    #[test]
    fn proof29_enter_when_it_asks_form() {
        check(
            &[
                "enter purplemonkey when it asks".into(),
                "type purplemonkey when it asks".into(),
                "use purplemonkey when it asks".into(),
                "enter purplemonkey when it prompts".into(),
            ],
            &[
                "enter it when it asks".into(),
                "type carefully when it asks".into(),
            ],
        );
    }

    #[test]
    fn proof29_log_in_using_the_pin_form() {
        check(
            &[
                "log in using the pin purplemonkey".into(),
                "sign in using the pin purplemonkey".into(),
                "log in using the passcode purplemonkey".into(),
                "sign in using the code purplemonkey".into(),
            ],
            &["log in using the pin required".into()],
        );
    }

    #[test]
    fn proof29_password_to_type_is_form() {
        check(
            &[
                "password to type is purplemonkey".into(),
                "the password to type is purplemonkey".into(),
                "pin to type is purplemonkey".into(),
                "passphrase to type is purplemonkey".into(),
            ],
            &["password to type is required".into()],
        );
    }

    // ---- three-part glued identifier labels ----

    #[test]
    fn proof29_glued_driving_licence_health_insurance_labels() {
        check(
            &[
                "driving-licence-number is purplemonkey".into(),
                "driving_licence_number is purplemonkey".into(),
                "driving-license-number is purplemonkey".into(),
                "health-insurance-number is purplemonkey".into(),
                "health_insurance_number is purplemonkey".into(),
            ],
            &[
                "driving-licence-number is required".into(),
                "health-insurance-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof29_glued_bank_account_social_security_labels() {
        check(
            &[
                "bank-account-number is purplemonkey".into(),
                "bank_account_number is purplemonkey".into(),
                "social-security-number is purplemonkey".into(),
                "social_security_number is purplemonkey".into(),
            ],
            &[
                "bank-account-number is required".into(),
                "social-security-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof29_glued_national_insurance_credit_card_labels() {
        check(
            &[
                "national-insurance-number is purplemonkey".into(),
                "national_insurance_number is purplemonkey".into(),
                "credit-card-number is purplemonkey".into(),
                "credit_card_number is purplemonkey".into(),
            ],
            &[
                "national-insurance-number is required".into(),
                "credit-card-number is pending".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof29_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof29_export_import_persist_withhold_shape() {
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
    fn proof29_bundle_template_redact_transform_refuse_shape() {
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
    fn proof29_agent_dlp_search_mask_shape() {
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
    fn proof29_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof29_history_add_flags_and_masks_shape() {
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
    fn proof29_vcard_parse_warns_categories_rev_uid_prodid() {
        for extra in [
            "CATEGORIES:friends,work\r\n",
            "REV:20261201T120000Z\r\n",
            "UID:urn:uuid:ada-example\r\n",
            "PRODID:-//Example//Card//EN\r\n",
        ] {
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
    fn proof29_vcard_parse_warns_fburl_caladruri_caluri() {
        for extra in [
            "FBURL:https://example.com/ada/freebusy\r\n",
            "CALADRURI:https://example.com/ada/cal\r\n",
            "CALURI:https://example.com/ada/calendar\r\n",
        ] {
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
    fn proof29_icalendar_calendar_level_description_source_warn() {
        for extra in [
            "DESCRIPTION:Team calendar\r\n",
            "SOURCE:https://example.com/team.ics\r\n",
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
    fn proof29_icalendar_calendar_level_color_refresh_url_warn() {
        for extra in [
            "COLOR:turquoise\r\n",
            "REFRESH-INTERVAL;VALUE=DURATION:P1D\r\n",
            "URL:https://example.com/team\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&calendar_level(extra)).unwrap();
            let name = extra.split([':', ';']).next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof29_icalendar_event_color_image_conference_warn() {
        for extra in [
            "COLOR:turquoise\r\n",
            "IMAGE:https://example.com/event.png\r\n",
            "CONFERENCE:https://example.com/meet\r\n",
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
    fn proof29_icalendar_vavailability_component_warns() {
        // A VAVAILABILITY beside the VEVENT is a whole
        // availability block the model does not carry;
        // absorbing it silently loses it on render.
        let text = calendar_level(
            "BEGIN:VAVAILABILITY\r\nUID:a1\r\nSUMMARY:Working hours\r\nEND:VAVAILABILITY\r\n",
        );
        let e = crate::cards::parse_icalendar(&text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VAVAILABILITY")),
            "{:?}",
            e.warnings
        );
    }
}
