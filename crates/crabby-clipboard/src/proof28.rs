//! Proof/depth round 28 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-27. Seeded first:
//! the tests below failed on proof27 code before the fixes.
//!
//! Gaps: more password verb forms (`password you need:
//! X`, `enter X at the prompt`, `log in with the pin X`,
//! `password to enter is X`, `enter X into the password
//! field`, `enter X if asked`, `enter X to get in`), more glued identifier labels (`loyalty-number`,
//! `voter-id`, `membership-number`, `customer-number`,
//! `license-number`, …), plus card/calendar false-ready
//! shapes (unmodelled vCard LANG/GENDER/SOURCE/KIND/
//! MEMBER/RELATED/LOGO/SOUND dropped silently, iCalendar
//! CONTACT/REQUEST-STATUS dropped silently, calendar-level
//! X-WR-TIMEZONE/X-WR-CALNAME/PRODID/NAME ignored silently,
//! TZID on EXDATE/RDATE/RECURRENCE-ID discarded silently,
//! VALUE/TZID loss on CREATED/LAST-MODIFIED, and VTODO/
//! VJOURNAL/VFREEBUSY components absorbed silently).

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
        "enter purplemonkey at the prompt".into()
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
    fn proof28_password_you_need_colon_form() {
        check(
            &[
                "password you need: purplemonkey".into(),
                "the password you need: purplemonkey".into(),
                "passphrase you need: purplemonkey".into(),
                "pin you need: purplemonkey".into(),
            ],
            &[
                "password you need to reset it".into(),
                "the password you need is required".into(),
            ],
        );
    }

    #[test]
    fn proof28_enter_at_the_prompt_form() {
        check(
            &[
                "enter purplemonkey at the prompt".into(),
                "type purplemonkey at the prompt".into(),
                "use purplemonkey at the prompt".into(),
            ],
            &[
                "enter it at the prompt".into(),
                "type carefully at the prompt".into(),
            ],
        );
    }

    #[test]
    fn proof28_log_in_with_the_pin_form() {
        check(
            &[
                "log in with the pin purplemonkey".into(),
                "sign in with the pin purplemonkey".into(),
                "log in with the passcode purplemonkey".into(),
                "sign in with the code purplemonkey".into(),
            ],
            &["log in with the pin required".into()],
        );
    }

    #[test]
    fn proof28_password_to_enter_is_form() {
        check(
            &[
                "password to enter is purplemonkey".into(),
                "the password to enter is purplemonkey".into(),
                "pin to enter is purplemonkey".into(),
                "passphrase to enter is purplemonkey".into(),
            ],
            &["password to enter is required".into()],
        );
    }

    #[test]
    fn proof28_enter_into_password_field_form() {
        check(
            &[
                "enter purplemonkey into the password field".into(),
                "type purplemonkey into the password box".into(),
                "enter purplemonkey in the password field".into(),
                "type purplemonkey in the password box".into(),
            ],
            &[
                "enter it into the password field".into(),
                "type carefully in the password box".into(),
            ],
        );
    }

    #[test]
    fn proof28_enter_if_asked_form() {
        check(
            &[
                "enter purplemonkey if asked".into(),
                "type purplemonkey if asked".into(),
                "enter purplemonkey if prompted".into(),
                "use purplemonkey if prompted".into(),
            ],
            &["enter it if asked".into()],
        );
    }

    #[test]
    fn proof28_enter_to_get_in_form() {
        check(
            &[
                "enter purplemonkey to get in".into(),
                "type purplemonkey to get in".into(),
                "use purplemonkey to get in".into(),
            ],
            &[
                "enter it to get in".into(),
                "type carefully to get in".into(),
            ],
        );
    }

    // ---- hyphenated / underscored identifier labels ----

    #[test]
    fn proof28_glued_loyalty_voter_membership_labels() {
        check(
            &[
                "loyalty-number is purplemonkey".into(),
                "loyalty_number is purplemonkey".into(),
                "voter-id is purplemonkey".into(),
                "voter_id is purplemonkey".into(),
                "membership-number is purplemonkey".into(),
                "membership_number is purplemonkey".into(),
            ],
            &[
                "loyalty-number is required".into(),
                "voter-id is pending".into(),
            ],
        );
    }

    #[test]
    fn proof28_glued_customer_member_insurance_badge_labels() {
        check(
            &[
                "customer-number is purplemonkey".into(),
                "customer_number is purplemonkey".into(),
                "member-number is purplemonkey".into(),
                "member_number is purplemonkey".into(),
                "insurance-number is purplemonkey".into(),
                "badge-number is purplemonkey".into(),
            ],
            &[
                "customer-number is required".into(),
                "member-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof28_glued_visa_permit_registration_serial_labels() {
        check(
            &[
                "visa-number is purplemonkey".into(),
                "permit-number is purplemonkey".into(),
                "registration-number is purplemonkey".into(),
                "serial-number is purplemonkey".into(),
                "staff-number is purplemonkey".into(),
                "medicare-number is purplemonkey".into(),
            ],
            &[
                "visa-number is required".into(),
                "serial-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof28_glued_taxpayer_employer_student_license_labels() {
        check(
            &[
                "taxpayer-id is purplemonkey".into(),
                "employer-id is purplemonkey".into(),
                "student-id is purplemonkey".into(),
                "license-number is purplemonkey".into(),
                "licence-number is purplemonkey".into(),
                "driver-license is purplemonkey".into(),
            ],
            &[
                "taxpayer-id is required".into(),
                "license-number is pending".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof28_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof28_export_import_persist_withhold_shape() {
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
    fn proof28_bundle_template_redact_transform_refuse_shape() {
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
    fn proof28_agent_dlp_search_mask_shape() {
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
    fn proof28_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof28_history_add_flags_and_masks_shape() {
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
    fn proof28_vcard_parse_warns_lang_gender_source_kind() {
        for extra in [
            "LANG:en\r\n",
            "GENDER:F\r\n",
            "SOURCE:https://example.com/ada.vcf\r\n",
            "KIND:individual\r\n",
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
    fn proof28_vcard_parse_warns_member_related_logo_sound() {
        for extra in [
            "MEMBER:urn:uuid:ada-example\r\n",
            "RELATED:urn:uuid:ada-example\r\n",
            "LOGO:https://example.com/logo.png\r\n",
            "SOUND:https://example.com/name.wav\r\n",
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
    fn proof28_icalendar_parse_warns_contact_request_status() {
        // CONTACT is the RFC 5545 singular spelling
        // (proof27 covered the CONTACTS variant).
        for extra in [
            "CONTACT:ada@example.com\r\n",
            "REQUEST-STATUS:2.0;Success\r\n",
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
    fn proof28_icalendar_calendar_level_x_wr_warns() {
        for extra in [
            "X-WR-TIMEZONE:Europe/London\r\n",
            "X-WR-CALNAME:Team calendar\r\n",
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
    fn proof28_icalendar_calendar_level_prodid_name_warn() {
        for extra in [
            "PRODID:-//Example//Calendar//EN\r\n",
            "NAME:Team calendar\r\n",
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
    fn proof28_icalendar_tzid_on_exdate_rdate_recurrence_warns() {
        // EXDATE/RDATE/RECURRENCE-ID warn as unmodelled,
        // but a TZID naming a zone the model does not
        // carry is a second, distinct loss (as DTSTART
        // in proof24 and DTSTAMP in proof27).
        for extra in [
            "EXDATE;TZID=Europe/London:20261221T150000\r\n",
            "RDATE;TZID=Europe/London:20261221T150000\r\n",
            "RECURRENCE-ID;TZID=Europe/London:20261220T150000\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains("TZID")),
                "{extra}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof28_icalendar_created_last_modified_value_tzid_warn() {
        // CREATED/LAST-MODIFIED are date-valued
        // unmodelled properties: a VALUE parameter
        // contradicting the shape, or a TZID, is a
        // second loss beyond the property itself.
        for extra in [
            "CREATED;VALUE=DATE:20261201T120000Z\r\n",
            "LAST-MODIFIED;VALUE=DATE:20261201T120000Z\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains("VALUE")),
                "{extra}: {:?}",
                e.warnings
            );
        }
        for extra in [
            "CREATED;TZID=Europe/London:20261201T120000\r\n",
            "LAST-MODIFIED;TZID=Europe/London:20261201T120000\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains("TZID")),
                "{extra}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof28_icalendar_vtodo_component_warns() {
        // A VTODO beside the VEVENT is a whole task the
        // model does not carry; absorbing it silently
        // loses it on render.
        let text = calendar_level("BEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Book flights\r\nEND:VTODO\r\n");
        let e = crate::cards::parse_icalendar(&text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VTODO")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof28_icalendar_vjournal_vfreebusy_components_warn() {
        for component in ["VJOURNAL", "VFREEBUSY"] {
            let text = calendar_level(&format!(
                "BEGIN:{component}\r\nUID:x1\r\nSUMMARY:Notes\r\nEND:{component}\r\n"
            ));
            let e = crate::cards::parse_icalendar(&text).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(component)),
                "{component}: {:?}",
                e.warnings
            );
        }
    }
}
