//! Proof/depth round 26 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-25. Seeded first:
//! the tests below failed on proof25 code before the fixes.
//!
//! Gaps: more password verb forms (`password needed is X`,
//! `enter X when prompted`, `sign/log in using X`, `type X
//! to log in`, `use X to sign in`, `password to use is X`),
//! hyphenated/underscored identifier labels (`patient-id`,
//! `booking-reference`, `session_id`, `case_number`, …),
//! plus card/calendar false-ready shapes (content before
//! BEGIN:VCALENDAR ignored silently, VALUE parameter on
//! DTSTAMP contradicting its shape, vCard content both
//! before and after the envelope reporting only one side,
//! unmodelled vCard PHOTO/KEY and iCalendar URL/PRIORITY/
//! SEQUENCE/CREATED/LAST-MODIFIED dropped silently, empty
//! EMAIL/URL kept as contact points render then refused,
//! and a duplicate calendar VERSION silently overwriting).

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
        "password needed is purplemonkey".into()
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
    fn proof26_password_needed_and_to_use_forms() {
        check(
            &[
                "password needed is purplemonkey".into(),
                "the password needed is purplemonkey".into(),
                "password to use is purplemonkey".into(),
                "the password to use is purplemonkey".into(),
                "pin needed is purplemonkey".into(),
            ],
            &[
                "password needed is required".into(),
                "the password to use is unknown".into(),
            ],
        );
    }

    #[test]
    fn proof26_enter_when_prompted_form() {
        check(
            &[
                "enter purplemonkey when prompted".into(),
                "type purplemonkey when prompted".into(),
            ],
            &["enter it when prompted".into()],
        );
    }

    #[test]
    fn proof26_sign_in_using_forms() {
        check(
            &[
                "sign in using purplemonkey".into(),
                "log in using purplemonkey".into(),
                "sign in with the password purplemonkey".into(),
            ],
            &[
                "sign in using google".into(),
                "log in using your account".into(),
            ],
        );
    }

    #[test]
    fn proof26_type_or_use_to_log_in_forms() {
        check(
            &[
                "type purplemonkey to log in".into(),
                "enter purplemonkey to sign in".into(),
                "use purplemonkey to sign in".into(),
                "use purplemonkey to log in".into(),
            ],
            &[
                "type carefully to log in".into(),
                "use care to sign in".into(),
            ],
        );
    }

    // ---- hyphenated / underscored identifier labels ----

    #[test]
    fn proof26_hyphenated_identifier_labels() {
        check(
            &[
                "patient-id is purplemonkey".into(),
                "booking-reference is purplemonkey".into(),
                "student-number is purplemonkey".into(),
                "nhs-number is purplemonkey".into(),
                "device-id is purplemonkey".into(),
                "frequent-flyer-number is purplemonkey".into(),
                "session-id is purplemonkey".into(),
            ],
            &[
                "patient-id is required".into(),
                "booking-reference is pending".into(),
            ],
        );
    }

    #[test]
    fn proof26_underscored_identifier_labels() {
        check(
            &[
                "patient_id is purplemonkey".into(),
                "booking_reference is purplemonkey".into(),
                "case_number is purplemonkey".into(),
                "session_id is purplemonkey".into(),
                "device_id is purplemonkey".into(),
                "student_number is purplemonkey".into(),
            ],
            &[
                "patient_id is required".into(),
                "case_number is closed".into(),
            ],
        );
    }

    #[test]
    fn proof26_hyphenated_auth_labels() {
        check(
            &[
                "safe-combination is purplemonkey".into(),
                "access-pass is purplemonkey".into(),
                "guest-pass is purplemonkey".into(),
                "birth-date is purplemonkey".into(),
                "social-security is purplemonkey".into(),
            ],
            &[
                "access-pass is required".into(),
                "birth-date is required".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof26_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof26_export_import_persist_withhold_shape() {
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
    fn proof26_bundle_template_redact_transform_refuse_shape() {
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
    fn proof26_agent_dlp_search_mask_shape() {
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
    fn proof26_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof26_history_add_flags_and_masks_shape() {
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

    #[test]
    fn proof26_icalendar_content_before_begin_warns() {
        // Proof25 warned on content after END:VCALENDAR;
        // content before BEGIN vanishes just as silently.
        let text = format!("SUMMARY:Leading\r\n{}", ics(""));
        let e = crate::cards::parse_icalendar(&text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("before")),
            "{:?}",
            e.warnings
        );
        let e = crate::cards::parse_icalendar(&ics("")).unwrap();
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
    }

    #[test]
    fn proof26_icalendar_dtstamp_value_param_mismatch_warns() {
        // VALUE=DATE on DTSTAMP contradicts the UTC
        // date-time it carries (proof25 covered DTSTART).
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP;VALUE=DATE:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VALUE")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof26_vcard_content_both_sides_warns_both() {
        // One shared warning flag meant content both
        // before and after the envelope reported one side.
        let text = "FN:Eve Example\r\nBEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\nFN:Eve Example\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("before")),
            "{:?}",
            c.warnings
        );
        assert!(
            c.warnings.iter().any(|w| w.contains("after")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof26_vcard_parse_warns_photo_key() {
        for extra in [
            "PHOTO:https://example.com/ada.jpg\r\n",
            "KEY:https://example.com/ada.asc\r\n",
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
    fn proof26_icalendar_parse_warns_url_priority_sequence() {
        for extra in [
            "URL:https://example.com/meet\r\n",
            "PRIORITY:1\r\n",
            "SEQUENCE:3\r\n",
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
    fn proof26_icalendar_parse_warns_created_last_modified() {
        for extra in [
            "CREATED:20261201T110000Z\r\n",
            "LAST-MODIFIED:20261201T113000Z\r\n",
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
    fn proof26_vcard_empty_email_not_a_contact_point() {
        // As empty TEL in proof25: kept today, then render
        // refuses the card parse accepted.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEMAIL:\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(c.emails.is_empty(), "{c:?}");
        assert!(
            c.warnings.iter().any(|w| w.contains("EMAIL")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof26_vcard_empty_url_not_a_contact_point() {
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nURL:\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(c.urls.is_empty(), "{c:?}");
        assert!(
            c.warnings.iter().any(|w| w.contains("URL")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof26_icalendar_duplicate_version_warns() {
        // A second calendar VERSION silently overwrites
        // the first; singleton event properties already
        // warn on duplicates.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VERSION")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof26_icalendar_second_begin_vcalendar_warns() {
        // A nested/second BEGIN:VCALENDAR inside the
        // envelope is silently absorbed today.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VCALENDAR")),
            "{:?}",
            e.warnings
        );
    }
}
