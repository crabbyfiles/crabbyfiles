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
        if s.len() > 16 {
            return None; // bounded: never lowercase hostile input whole
        }
        match s.to_ascii_lowercase().split(['-', '_']).next()? {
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
    /// Translate a chrome key. Unknown keys surface verbatim
    /// (never a wrong known string, never leaked): known
    /// strings are borrowed, the unknown key is copied.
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
            _ => return std::borrow::Cow::Owned(key.chars().take(64).collect::<String>()),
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
}
