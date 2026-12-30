//! GUI chrome localization (En/Fr/De/Es), same convention as
//! Task Manager: chrome strings localized, notification content
//! (app names, titles, bodies) never translated. Partial by
//! design — status/detail prose stays English until the suite
//! shares a string catalog; labelled in docs/backlog.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // Bounded prefix scan only: a valid long BCP-47/POSIX
        // tag (`fr-FR-u-ca-buddhist`, `fr_FR.UTF-8`) parses by
        // its primary subtag, while a hostile megabyte value is
        // never trimmed, lowercased, or scanned whole. Only the
        // first 64 bytes are examined; surrounding ASCII
        // whitespace (an env-value slip) is tolerated inside
        // that window, and the examined suffix must be plain
        // tag characters, so `fr-\u{202e}...` cannot smuggle a
        // bidi/control payload past as a French tag.
        let head = &s.as_bytes()[..s.len().min(64)];
        let head = std::str::from_utf8(head).unwrap_or("");
        let head = head.trim_matches(|c: char| matches!(c, ' ' | '\t'));
        let mut primary_end = head.len();
        for (i, c) in head.char_indices() {
            if matches!(c, '-' | '_' | '.') {
                primary_end = i;
                break;
            }
            if !c.is_ascii_alphabetic() {
                return None;
            }
        }
        if primary_end == head.len() && s.len() > 64 {
            // No separator inside the window: the primary
            // subtag itself is over-long, not a language.
            return None;
        }
        if !head[primary_end..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        let primary = &head[..primary_end];
        if primary.len() != 2 {
            return None;
        }
        match primary.to_ascii_lowercase().as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    /// Tab labels: inbox, history, apps, platform.
    pub fn tabs(self) -> [&'static str; 4] {
        match self {
            Locale::En => ["Inbox", "History", "Apps", "Platform"],
            Locale::Fr => ["Boîte", "Historique", "Applications", "Plateforme"],
            Locale::De => ["Posteingang", "Verlauf", "Apps", "Plattform"],
            Locale::Es => ["Bandeja", "Historial", "Aplicaciones", "Plataforma"],
        }
    }
    /// Translate a chrome key. Unknown keys surface sanitized
    /// (never a wrong known string): control/bidi/invisible
    /// characters are stripped and the copy is capped, so a
    /// hostile key cannot forge a chrome line. Known strings
    /// are borrowed, the unknown key is copied.
    pub fn t(self, key: &str) -> std::borrow::Cow<'static, str> {
        let (en, fr, de, es) = match key {
            "notifications" => (
                "Notifications",
                "Notifications",
                "Benachrichtigungen",
                "Notificaciones",
            ),
            "focus_mode" => (
                "Focus mode",
                "Mode concentration",
                "Fokusmodus",
                "Modo de concentración",
            ),
            "off" => ("Off", "Désactivé", "Aus", "Desactivado"),
            "do_not_disturb" => (
                "Do not disturb",
                "Ne pas déranger",
                "Nicht stören",
                "No molestar",
            ),
            "focus" => ("Focus", "Concentration", "Fokus", "Concentración"),
            "quiet_hours" => (
                "Quiet hours",
                "Heures silencieuses",
                "Ruhezeiten",
                "Horas de silencio",
            ),
            "send_test" => (
                "Send test",
                "Envoyer un test",
                "Test senden",
                "Enviar prueba",
            ),
            "mark_all_read" => (
                "Mark all read",
                "Tout marquer comme lu",
                "Alle als gelesen markieren",
                "Marcar todo como leído",
            ),
            "clear_all" => ("Clear all", "Tout effacer", "Alle löschen", "Borrar todo"),
            "unread" => ("unread", "non lues", "ungelesen", "sin leer"),
            "dismiss" => ("Dismiss", "Ignorer", "Verwerfen", "Descartar"),
            "snooze" => (
                "Snooze 15m",
                "Reporter 15 min",
                "15 Min. schlummern",
                "Posponer 15 min",
            ),
            "allowed" => ("Allowed", "Autorisées", "Erlaubt", "Permitidas"),
            "banners" => ("Banners", "Bannières", "Banner", "Avisos"),
            "in_focus" => (
                "In Focus",
                "En concentration",
                "Im Fokus",
                "En concentración",
            ),
            "keep_history" => ("History", "Historique", "Verlauf", "Historial"),
            "digest" => ("Digest", "Résumé", "Zusammenfassung", "Resumen"),
            "sound" => ("Sound", "Son", "Ton", "Sonido"),
            "show_digest_now" => (
                "Show digest now",
                "Afficher le résumé",
                "Zusammenfassung zeigen",
                "Mostrar resumen ahora",
            ),
            "unknown_app" => (
                "Unknown app",
                "Application inconnue",
                "Unbekannte App",
                "Aplicación desconocida",
            ),
            "untitled_notification" => (
                "Untitled notification",
                "Notification sans titre",
                "Benachrichtigung ohne Titel",
                "Notificación sin título",
            ),
            _ => return std::borrow::Cow::Owned(crate::model::sanitize_text(key, 64, false)),
        };
        std::borrow::Cow::Borrowed(match self {
            Locale::En => en,
            Locale::Fr => fr,
            Locale::De => de,
            Locale::Es => es,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_parse_and_translate_chrome() {
        assert_eq!(Locale::parse("fr-FR"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de_DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
        assert_eq!(Locale::parse(&"fr".repeat(10_000)), None);
        for loc in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            assert_eq!(loc.tabs().len(), 4);
            assert!(!loc.t("do_not_disturb").is_empty());
        }
        assert_eq!(Locale::Fr.tabs()[1], "Historique");
        assert_ne!(Locale::De.t("clear_all"), Locale::En.t("clear_all"));
        // Unknown keys are verbatim in every locale, never a
        // misleading known string; empty stays empty.
        for loc in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            assert_eq!(loc.t("no_such_key"), "no_such_key");
            assert_eq!(loc.t(""), "");
            assert_eq!(loc.t("Focus Mode"), "Focus Mode");
        }
    }

    #[test]
    fn parse_is_bounded_and_unknown_keys_cannot_spoof_chrome() {
        // Long valid tags parse by primary subtag; env slips
        // (whitespace, POSIX suffix) are tolerated.
        assert_eq!(
            Locale::parse("fr-FR-u-ca-buddhist-x-private"),
            Some(Locale::Fr)
        );
        assert_eq!(Locale::parse(" fr_FR.UTF-8 "), Some(Locale::Fr));
        assert_eq!(Locale::parse("DE"), Some(Locale::De));
        assert_eq!(
            Locale::parse(&format!("es-{}", "x".repeat(10_000))),
            Some(Locale::Es)
        );
        // Over-long primary subtag, digits, controls, and bidi
        // in the examined suffix all refuse; hostile length is
        // never scanned whole.
        assert_eq!(Locale::parse(&"fr".repeat(10_000)), None);
        assert_eq!(Locale::parse("f1"), None);
        assert_eq!(Locale::parse("fra"), None);
        assert_eq!(Locale::parse("fr-\u{202e}evil"), None);
        assert_eq!(Locale::parse("fr\n"), None);
        assert_eq!(Locale::parse(""), None);
        assert_eq!(Locale::parse("C"), None);
        // Unknown keys are sanitized and capped, never a
        // forged multi-line/bidi chrome string.
        let forged = Locale::En.t("window: Notifications\nswitch: Focus\u{202e}");
        assert!(!forged.contains('\n'), "{forged}");
        assert!(!forged.contains('\u{202e}'), "{forged}");
        assert!(Locale::En.t(&"k".repeat(10_000)).chars().count() <= 64);
        assert_eq!(Locale::En.t("dismiss\u{200b}"), "dismiss");
    }
}
