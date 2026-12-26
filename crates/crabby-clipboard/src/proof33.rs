//! Proof/depth round 33 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-32. Seeded first:
//! the tests below failed on proof31 code before the fixes.
//!
//! Gaps: more password verb forms (`unlock by tapping in
//! X`, `log in by tapping in X`, `password to type in is
//! X`, `type the pin X to unlock`, `unlock it using the
//! pin X`, `enter X if it asks you`), glued identifier
//! labels (`court-case-number`, `gift-card-code`,
//! `security-question-answer`, `date-of-birth`,
//! `two-factor-secret`), plus card/calendar false-ready
//! shapes (unmodelled vCard MAILER/SORT-STRING/LABEL/
//! PROFILE dropped silently, event LINK/REFID dropped
//! silently, VLOCATION/VRESOURCE components absorbed
//! silently, and calendar-level CREATED ignored silently).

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
        "unlock by tapping in purplemonkey".into()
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
    fn proof33_unlock_by_tapping_in_form() {
        check(
            &[
                "unlock by tapping in purplemonkey".into(),
                "unlock it by tapping in purplemonkey".into(),
                "unlock by tapping in the pin purplemonkey".into(),
            ],
            &[
                "unlock by tapping in your email".into(),
                "unlock by tapping in carefully".into(),
            ],
        );
    }

    #[test]
    fn proof33_log_in_by_tapping_in_form() {
        check(
            &[
                "log in by tapping in purplemonkey".into(),
                "sign in by tapping in purplemonkey".into(),
                "log in by tapping in the passcode purplemonkey".into(),
            ],
            &[
                "log in by tapping in your email".into(),
                "sign in by tapping in carefully".into(),
            ],
        );
    }

    #[test]
    fn proof33_password_to_type_in_is_form() {
        check(
            &[
                "password to type in is purplemonkey".into(),
                "the password to type in is purplemonkey".into(),
                "pin to type in is purplemonkey".into(),
                "passphrase to enter in is purplemonkey".into(),
            ],
            &["password to type in is required".into()],
        );
    }

    #[test]
    fn proof33_type_the_pin_to_unlock_form() {
        check(
            &[
                "type the pin purplemonkey to unlock".into(),
                "enter the code purplemonkey to log in".into(),
                "type the passcode purplemonkey to sign in".into(),
            ],
            &["type the pin required to unlock".into()],
        );
    }

    #[test]
    fn proof33_unlock_it_using_the_pin_form() {
        check(
            &[
                "unlock it using the pin purplemonkey".into(),
                "unlock using the passcode purplemonkey".into(),
                "unlock it using the code purplemonkey".into(),
            ],
            &["unlock it using the pin required".into()],
        );
    }

    #[test]
    fn proof33_enter_if_it_asks_you_form() {
        check(
            &[
                "enter purplemonkey if it asks you".into(),
                "type purplemonkey if it prompts you".into(),
                "use purplemonkey if it asks you for it".into(),
            ],
            &[
                "enter it if it asks you".into(),
                "type carefully if it asks you".into(),
            ],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof33_glued_court_case_number_label() {
        check(
            &[
                "court-case-number is purplemonkey".into(),
                "court_case_number is purplemonkey".into(),
                "court case number is purplemonkey".into(),
            ],
            &[
                "court-case-number is required".into(),
                "court-case-number is pending".into(),
            ],
        );
    }

    #[test]
    fn proof33_glued_gift_card_code_label() {
        check(
            &[
                "gift-card-code is purplemonkey".into(),
                "gift_card_code is purplemonkey".into(),
                "gift card code is purplemonkey".into(),
            ],
            &[
                "gift-card-code is required".into(),
                "gift-card-code is expired".into(),
            ],
        );
    }

    #[test]
    fn proof33_glued_security_question_answer_label() {
        check(
            &[
                "security-question-answer is purplemonkey".into(),
                "security_question_answer is purplemonkey".into(),
                "security question answer is purplemonkey".into(),
            ],
            &["security-question-answer is required".into()],
        );
    }

    #[test]
    fn proof33_glued_date_of_birth_label() {
        check(
            &[
                "date-of-birth is purplemonkey".into(),
                "date_of_birth is purplemonkey".into(),
                "date of birth is purplemonkey".into(),
            ],
            &["date-of-birth is required".into()],
        );
    }

    #[test]
    fn proof33_glued_two_factor_secret_label() {
        check(
            &[
                "two-factor-secret is purplemonkey".into(),
                "two_factor_secret is purplemonkey".into(),
                "two factor secret is purplemonkey".into(),
            ],
            &["two-factor-secret is required".into()],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof33_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof33_export_import_persist_withhold_shape() {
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
    fn proof33_bundle_template_redact_transform_refuse_shape() {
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
    fn proof33_agent_dlp_search_mask_shape() {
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
    fn proof33_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof33_history_add_flags_and_masks_shape() {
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
    fn proof33_vcard_parse_warns_mailer_sort_string() {
        vcard_warns("MAILER:Example Mail\r\n");
        vcard_warns("SORT-STRING:Example\r\n");
    }

    #[test]
    fn proof33_vcard_parse_warns_label_profile() {
        vcard_warns("LABEL:Springfield\r\n");
        vcard_warns("PROFILE:VCARD\r\n");
    }

    #[test]
    fn proof33_icalendar_event_link_refid_warn() {
        for extra in ["LINK:https://example.com/ada\r\n", "REFID:example-ref\r\n"] {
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
    fn proof33_icalendar_vlocation_vresource_components_warn() {
        for comp in ["VLOCATION", "VRESOURCE"] {
            let text = calendar_level(&format!("BEGIN:{comp}\r\nUID:side-1\r\nEND:{comp}\r\n"));
            let e = crate::cards::parse_icalendar(&text).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(comp)),
                "{comp}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof33_icalendar_calendar_level_created_warns() {
        let e =
            crate::cards::parse_icalendar(&calendar_level("CREATED:20261201T120000Z\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("CREATED")),
            "{:?}",
            e.warnings
        );
    }
}
