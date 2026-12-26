//! Proof/depth round 35 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-34. Seeded first:
//! the tests below failed on proof34 code before the fixes.
//!
//! Gaps: verb forms with no credential noun (`unlock by
//! tapping X`, `log in by tapping X`, `enter X if prompted
//! for it`), glued labels (`mother-maiden-name`,
//! `maiden-name`, `security-answer`, `recovery-email`),
//! plus card/calendar false-ready shapes (unmodelled vCard
//! CAPURI/JSPROP dropped silently and calendar-level
//! X-WR-RELCALID / other X-WR variants ignored silently).
//! Checked and already covered, so not seeded: EXPERTISE
//! (incl. parameterised/grouped forms, proof30), DEATHPLACE
//! (proof32), event TRANSP, and `password to tap is X`
//! (proof34). CAPURI was noted as covered in proof34 but
//! was in fact missing from the warn list.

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
        "unlock by tapping purplemonkey".into()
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
    fn proof35_unlock_by_tapping_value_form() {
        check(
            &[
                "unlock by tapping purplemonkey".into(),
                "unlock it by tapping purplemonkey".into(),
            ],
            &[
                "unlock by tapping carefully".into(),
                "unlock by tapping fingerprint".into(),
                "unlock by tapping settings".into(),
            ],
        );
    }

    #[test]
    fn proof35_log_in_by_tapping_value_form() {
        check(
            &[
                "log in by tapping purplemonkey".into(),
                "sign in by tapping purplemonkey".into(),
            ],
            &[
                "log in by tapping carefully".into(),
                "log in by tapping google".into(),
                "sign in by tapping microsoft".into(),
            ],
        );
    }

    #[test]
    fn proof35_enter_if_prompted_for_it_form() {
        check(
            &[
                "enter purplemonkey if prompted for it".into(),
                "type purplemonkey if asked for it".into(),
                "use purplemonkey if prompted for it".into(),
            ],
            &[
                "enter it if prompted for it".into(),
                "type carefully if prompted for it".into(),
            ],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof35_glued_mother_maiden_name_label() {
        check(
            &[
                "mother-maiden-name is purplemonkey".into(),
                "mother_maiden_name is purplemonkey".into(),
                "mothers-maiden-name is purplemonkey".into(),
                "mother maiden name is purplemonkey".into(),
            ],
            &["mother-maiden-name is required".into()],
        );
    }

    #[test]
    fn proof35_glued_maiden_name_label() {
        check(
            &[
                "maiden-name is purplemonkey".into(),
                "maiden_name is purplemonkey".into(),
                "maiden name is purplemonkey".into(),
            ],
            &[
                "maiden-name is required".into(),
                "maiden-name field is optional".into(),
            ],
        );
    }

    #[test]
    fn proof35_glued_security_answer_label() {
        check(
            &[
                "security-answer is purplemonkey".into(),
                "security_answer is purplemonkey".into(),
                "security answer is purplemonkey".into(),
            ],
            &[
                "security-answer is required".into(),
                "security-answer policy for staff".into(),
            ],
        );
    }

    #[test]
    fn proof35_glued_recovery_email_label() {
        check(
            &[
                "recovery-email is purplemonkey@example.com".into(),
                "recovery_email is purplemonkey@example.com".into(),
                "recovery email is purplemonkey@example.com".into(),
            ],
            &[
                "recovery-email is required".into(),
                "recovery email is required".into(),
                "recovery-email field is optional".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof35_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof35_encoded_glued_and_tapping_shapes() {
        let sens: Vec<String> = [
            "maiden-name is purplemonkey",
            "security-answer is purplemonkey",
            "recovery-email is purplemonkey@example.com",
            "log in by tapping purplemonkey",
            "enter purplemonkey if prompted for it",
        ]
        .iter()
        .map(|t| crate::transform::base64_encode(t.as_bytes()))
        .collect();
        check(&sens, &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof35_export_import_persist_withhold_shape() {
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
    fn proof35_bundle_template_redact_transform_refuse_shape() {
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
    fn proof35_agent_dlp_search_mask_shape() {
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
    fn proof35_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof35_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("purplemonkey"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- card / calendar parse+render false-ready ----

    fn calendar_level(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{extra}BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn vcard_warns(extra: &str) {
        let text = format!("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\n{extra}END:VCARD\r\n");
        let c = crate::cards::parse_vcard(&text).unwrap();
        let name = extra.split([':', ';']).next().unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains(name)),
            "{name}: {:?}",
            c.warnings
        );
    }

    #[test]
    fn proof35_vcard_parse_warns_capuri() {
        vcard_warns("CAPURI:https://example.com/capabilities\r\n");
    }

    #[test]
    fn proof35_vcard_parse_warns_jsprop() {
        vcard_warns("JSPROP:example\r\n");
    }

    #[test]
    fn proof35_icalendar_calendar_level_x_wr_relcalid_warns() {
        let e =
            crate::cards::parse_icalendar(&calendar_level("X-WR-RELCALID:example-id\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("X-WR-RELCALID")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof35_icalendar_calendar_level_x_wr_variant_warns() {
        // Any calendar-level X-WR-* property is dropped by
        // render, not just the three named variants.
        for extra in [
            "X-WR-CALCOLOR:blue\r\n",
            "X-WR-EXAMPLE;VALUE=TEXT:example\r\n",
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
}
