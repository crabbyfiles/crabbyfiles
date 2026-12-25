//! Proof/depth round 27 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-26. Seeded first:
//! the tests below failed on proof26 code before the fixes.
//!
//! Gaps: more password verb forms (`password is needed:
//! X`, `password required is X`, `enter X to unlock`,
//! `sign in via X`, `enter X when asked`), more glued
//! identifier labels (`member-id`, `claim-number`,
//! `sort-code`, `tax-id`, …), plus card/calendar
//! false-ready shapes (unmodelled vCard NICKNAME/TZ/ROLE/
//! IMPP and iCalendar CATEGORIES/RESOURCES/CONTACTS/
//! COMMENT/ATTACH/RELATED-TO/PERCENT-COMPLETE dropped
//! silently, TZID on DTSTAMP, VALUE parameter on
//! EXDATE/RDATE/RECURRENCE-ID contradicting its shape,
//! nested BEGIN:VCARD / BEGIN:VEVENT absorbed silently,
//! a VTIMEZONE component and calendar-level METHOD/
//! CALSCALE ignored silently, and duplicate END:VCARD /
//! END:VEVENT absorbed silently).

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
        "enter purplemonkey to unlock".into()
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
    fn proof27_password_is_needed_colon_form() {
        check(
            &[
                "password is needed: purplemonkey".into(),
                "passphrase is needed: purplemonkey".into(),
                "pin is needed: purplemonkey".into(),
                "password is required: purplemonkey".into(),
            ],
            &[
                "password is needed".into(),
                "password is required".into(),
                "password is needed for login".into(),
            ],
        );
    }

    #[test]
    fn proof27_password_required_is_form() {
        check(
            &[
                "password required is purplemonkey".into(),
                "the password required is purplemonkey".into(),
                "pin required is purplemonkey".into(),
                "passphrase required is purplemonkey".into(),
            ],
            &[
                "password required is required".into(),
                "the password required is unknown".into(),
            ],
        );
    }

    #[test]
    fn proof27_enter_to_unlock_form() {
        check(
            &[
                "enter purplemonkey to unlock".into(),
                "type purplemonkey to unlock".into(),
                "use purplemonkey to unlock".into(),
            ],
            &[
                "type carefully to unlock".into(),
                "enter it to unlock".into(),
            ],
        );
    }

    #[test]
    fn proof27_sign_in_via_form() {
        check(
            &[
                "sign in via purplemonkey".into(),
                "log in via purplemonkey".into(),
            ],
            &[
                "sign in via google".into(),
                "sign in via microsoft".into(),
                "log in via facebook".into(),
            ],
        );
    }

    #[test]
    fn proof27_enter_when_asked_form() {
        check(
            &[
                "enter purplemonkey when asked".into(),
                "type purplemonkey when asked".into(),
            ],
            &["enter it when asked".into()],
        );
    }

    // ---- hyphenated / underscored identifier labels ----

    #[test]
    fn proof27_hyphenated_identifier_labels() {
        check(
            &[
                "member-id is purplemonkey".into(),
                "claim-number is purplemonkey".into(),
                "account-number is purplemonkey".into(),
                "policy-number is purplemonkey".into(),
                "ticket-number is purplemonkey".into(),
                "confirmation-number is purplemonkey".into(),
                "employee-id is purplemonkey".into(),
            ],
            &[
                "member-id is required".into(),
                "claim-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof27_underscored_identifier_labels() {
        check(
            &[
                "member_id is purplemonkey".into(),
                "claim_number is purplemonkey".into(),
                "account_number is purplemonkey".into(),
                "policy_number is purplemonkey".into(),
                "ticket_number is purplemonkey".into(),
                "employee_id is purplemonkey".into(),
            ],
            &[
                "member_id is required".into(),
                "claim_number is closed".into(),
            ],
        );
    }

    #[test]
    fn proof27_glued_financial_labels() {
        check(
            &[
                "sort-code is 12-34-56".into(),
                "sort_code is 12-34-56".into(),
                "routing-number is purplemonkey".into(),
                "passport-number is purplemonkey".into(),
                "tax-id is purplemonkey".into(),
                "card-number is purplemonkey".into(),
                "national-insurance is purplemonkey".into(),
                "bank-account is purplemonkey".into(),
            ],
            &[
                "sort-code is required".into(),
                "tax-id is required".into(),
                "bank-account is overdrawn".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof27_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof27_export_import_persist_withhold_shape() {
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
    fn proof27_bundle_template_redact_transform_refuse_shape() {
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
    fn proof27_agent_dlp_search_mask_shape() {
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
    fn proof27_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof27_history_add_flags_and_masks_shape() {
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
    fn proof27_vcard_parse_warns_nickname_tz_role_impp() {
        for extra in [
            "NICKNAME:Ada\r\n",
            "TZ:Europe/London\r\n",
            "ROLE:Engineer\r\n",
            "IMPP:xmpp:ada@example.com\r\n",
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
    fn proof27_icalendar_parse_warns_categories_resources_contacts_comment() {
        for extra in [
            "CATEGORIES:WORK\r\n",
            "RESOURCES:Room 3\r\n",
            "CONTACTS:ada@example.com\r\n",
            "COMMENT:bring notes\r\n",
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
    fn proof27_icalendar_parse_warns_attach_related_percent() {
        for extra in [
            "ATTACH:https://example.com/agenda.pdf\r\n",
            "RELATED-TO:u0\r\n",
            "PERCENT-COMPLETE:50\r\n",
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
    fn proof27_icalendar_dtstamp_tzid_warns() {
        // DTSTAMP must be UTC; a TZID parameter naming a
        // zone the model does not carry is silently
        // discarded today (DTSTART/DTEND already warn).
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP;TZID=Europe/London:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("TZID")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof27_icalendar_exdate_rdate_value_mismatch_warns() {
        // EXDATE/RDATE warn as unmodelled, but a VALUE
        // parameter contradicting the value shape is a
        // second, distinct loss (as DTSTART in proof25).
        for extra in [
            "EXDATE;VALUE=DATE:20261221T150000Z\r\n",
            "RDATE;VALUE=DATE-TIME:20261221\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains("VALUE")),
                "{extra}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof27_icalendar_recurrence_id_value_mismatch_warns() {
        let e =
            crate::cards::parse_icalendar(&ics("RECURRENCE-ID;VALUE=DATE:20261220T150000Z\r\n"))
                .unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VALUE")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof27_vcard_nested_begin_warns() {
        // A second BEGIN:VCARD inside the envelope (not
        // after END, which proof25 covered) is absorbed.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nBEGIN:VCARD\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings
                .iter()
                .any(|w| w.contains("nested") || w.contains("additional")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof27_icalendar_nested_begin_vevent_warns() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nBEGIN:VEVENT\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings
                .iter()
                .any(|w| w.contains("nested") || w.contains("additional")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof27_icalendar_vtimezone_component_warns() {
        // A VTIMEZONE defines the zone floating times
        // mean; dropping it silently moves the event.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/London\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VTIMEZONE")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof27_icalendar_calendar_level_method_calscale_warn() {
        for extra in ["METHOD:REQUEST\r\n", "CALSCALE:GREGORIAN\r\n"] {
            let text = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{extra}BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            let e = crate::cards::parse_icalendar(&text).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof27_vcard_duplicate_end_warns() {
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("END:VCARD")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof27_icalendar_duplicate_end_vevent_warns() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("END:VEVENT")),
            "{:?}",
            e.warnings
        );
    }
}
