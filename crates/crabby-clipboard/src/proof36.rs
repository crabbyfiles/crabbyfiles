//! Proof/depth round 36 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-35. Seeded first:
//! the tests below failed on proof35 code before the fixes.
//!
//! Gaps (proof35 leads first): verb forms `unlock by
//! pressing X`, `log/sign in by pressing X`, `tap/press X
//! to unlock` with no pin noun; glued labels
//! `backup-email` / `alternate-email`; calendar-level event
//! properties (DTSTART/SUMMARY/STATUS/RRULE at calendar
//! level) dropped silently; event-level X-WR-* and generic
//! X-* properties at either level dropped silently.
//! Checked and already covered, so not seeded: VALARM
//! nested components (proof18, deliberately silent) and
//! vCard X-* properties (existing card fixture expects no
//! warning).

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
        "unlock by pressing purplemonkey".into()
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
    fn proof36_unlock_by_pressing_value_form() {
        check(
            &[
                "unlock by pressing purplemonkey".into(),
                "unlock it by pressing purplemonkey".into(),
            ],
            &[
                "unlock by pressing carefully".into(),
                "unlock by pressing fingerprint".into(),
                "unlock by pressing settings".into(),
            ],
        );
    }

    #[test]
    fn proof36_log_in_by_pressing_value_form() {
        check(
            &[
                "log in by pressing purplemonkey".into(),
                "sign in by pressing purplemonkey".into(),
            ],
            &[
                "log in by pressing carefully".into(),
                "log in by pressing google".into(),
                "sign in by pressing microsoft".into(),
            ],
        );
    }

    #[test]
    fn proof36_tap_press_value_to_unlock_form() {
        check(
            &[
                "tap purplemonkey to unlock".into(),
                "press purplemonkey to unlock".into(),
                "tap purplemonkey to log in".into(),
                "press purplemonkey to sign in".into(),
            ],
            &[
                "tap here to unlock".into(),
                "tap carefully to unlock".into(),
                "press here to log in".into(),
            ],
        );
    }

    // ---- glued identifier labels ----

    #[test]
    fn proof36_glued_backup_email_label() {
        check(
            &[
                "backup-email is purplemonkey@example.com".into(),
                "backup_email is purplemonkey@example.com".into(),
                "backup email is purplemonkey@example.com".into(),
            ],
            &[
                "backup-email is required".into(),
                "backup email is required".into(),
                "backup-email field is optional".into(),
            ],
        );
    }

    #[test]
    fn proof36_glued_alternate_email_label() {
        check(
            &[
                "alternate-email is purplemonkey@example.com".into(),
                "alternate_email is purplemonkey@example.com".into(),
                "alternate email is purplemonkey@example.com".into(),
            ],
            &[
                "alternate-email is required".into(),
                "alternate email is required".into(),
                "alternate-email field is optional".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof36_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof36_encoded_glued_and_pressing_shapes() {
        let sens: Vec<String> = [
            "backup-email is purplemonkey@example.com",
            "alternate-email is purplemonkey@example.com",
            "log in by pressing purplemonkey",
            "tap purplemonkey to unlock",
        ]
        .iter()
        .map(|t| crate::transform::base64_encode(t.as_bytes()))
        .collect();
        check(&sens, &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof36_export_import_persist_withhold_shape() {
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
    fn proof36_bundle_template_redact_transform_refuse_shape() {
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
    fn proof36_agent_dlp_search_mask_shape() {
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
    fn proof36_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof36_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("purplemonkey"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- calendar parse false-ready ----

    fn calendar_level(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{extra}BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn event_level(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn warns(text: &str, extra: &str) {
        let e = crate::cards::parse_icalendar(text).unwrap();
        let name = extra.split([':', ';']).next().unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains(name)),
            "{name}: {:?}",
            e.warnings
        );
    }

    #[test]
    fn proof36_icalendar_calendar_level_event_props_warn() {
        // Event properties at calendar level are dropped by
        // render, not modelled anywhere.
        for extra in [
            "DTSTART:20261221T150000Z\r\n",
            "DTSTART;TZID=Europe/London:20261221T150000\r\n",
            "SUMMARY:Calendar summary\r\n",
            "STATUS:CANCELLED\r\n",
            "RRULE:FREQ=DAILY\r\n",
        ] {
            warns(&calendar_level(extra), extra);
        }
    }

    #[test]
    fn proof36_icalendar_event_level_x_wr_warns() {
        for extra in [
            "X-WR-CALCOLOR:blue\r\n",
            "X-WR-EXAMPLE;VALUE=TEXT:example\r\n",
        ] {
            warns(&event_level(extra), extra);
        }
    }

    #[test]
    fn proof36_icalendar_generic_x_props_warn() {
        // Any X-* property at either level is dropped by
        // render, not just the X-WR family.
        warns(&calendar_level("X-EXAMPLE:example\r\n"), "X-EXAMPLE");
        warns(&event_level("X-EXAMPLE:example\r\n"), "X-EXAMPLE");
    }
}
