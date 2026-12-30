//! Minimal UI-string localization (En/Fr/De/Es) for Event Viewer
//! chrome labels. Event messages themselves are never translated —
//! they are evidence. Unknown locales fall back to English.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // Bounded: never lowercase an unbounded hostile string.
        if s.len() > 64 {
            return None;
        }
        // Exact locale shape: lang[-_]REGION[.codeset][@modifier].
        // Padding or a garbage suffix is not a locale.
        if s.trim() != s
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        {
            return None;
        }
        let (main, modifier) = match s.split_once('@') {
            // Modifier is a word (euro, latin, ...): letters
            // only, so `fr@1` / `fr@euro.utf8` fail closed.
            Some((m, mo))
                if !mo.is_empty()
                    && mo.len() <= 16
                    && mo.bytes().all(|b| b.is_ascii_alphabetic()) =>
            {
                (m, Some(mo))
            }
            Some(_) => return None,
            None => (s, None),
        };
        let _ = modifier;
        let (main, codeset) = match main.split_once('.') {
            // Codeset (UTF-8, ISO8859-1, ...): starts
            // alphanumeric, no leading/trailing/double '-'.
            Some((m, cs))
                if !cs.is_empty()
                    && cs.len() <= 16
                    && cs.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                    && cs.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
                    && !cs.contains("--")
                    && cs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                (m, Some(cs))
            }
            Some(_) => return None,
            None => (main, None),
        };
        let _ = codeset;
        let mut parts = main.split(['-', '_']);
        let lang = parts.next()?;
        if lang.len() < 2 || lang.len() > 3 || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if let Some(region) = parts.next() {
            // Region is ISO alpha-2 or UN M.49 numeric-3
            // (es-419); `en-1`, `en-12345678`, `en-a1` are
            // not locales and must not resolve as English-
            // by-accident while claiming a region.
            let region_ok = (region.len() == 2 && region.bytes().all(|b| b.is_ascii_alphabetic()))
                || (region.len() == 3 && region.bytes().all(|b| b.is_ascii_digit()));
            if !region_ok || parts.next().is_some() {
                return None;
            }
        }
        match lang.to_ascii_lowercase().as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    /// Resolve from locale variables in precedence order
    /// `CRABBY_EV_LOCALE` > `LC_ALL` > `LC_MESSAGES` > `LANG`.
    /// The first non-empty value decides outright (POSIX locale
    /// semantics): `C`/`POSIX`/unknown resolve to English and do
    /// NOT fall through to a lower-precedence variable.
    #[cfg(test)]
    fn resolve<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> Locale {
        Locale::resolve_os(values.into_iter().map(|v| v.map(std::ffi::OsString::from)))
    }
    /// The one resolution implementation (the &str form above
    /// is a test shim over it, so they cannot drift).
    /// var_os: a set-but-non-UTF-8 variable is present and
    /// decisive (resolves to English), not "unset" falling
    /// through to a lower-precedence locale. Whitespace-only
    /// counts as unset; padded-but-nonempty is decisive and
    /// fails parse, resolving to English.
    fn resolve_os(values: impl IntoIterator<Item = Option<std::ffi::OsString>>) -> Locale {
        for value in values {
            if let Some(v) = value {
                if v.to_str().is_some_and(|t| t.trim().is_empty()) {
                    continue;
                }
                return v.to_str().and_then(Locale::parse).unwrap_or(Locale::En);
            }
        }
        Locale::En
    }
    pub fn from_env() -> Locale {
        Locale::resolve_os(
            ["CRABBY_EV_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG"]
                .into_iter()
                .map(std::env::var_os),
        )
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    Title,
    Sources,
    Levels,
    Search,
    Refresh,
    Export,
    ClearView,
    EventDetail,
    NoEvents,
    SavedViews,
    Follow,
    Following,
    Time,
    Level,
    Provider,
    Message,
}

pub fn tr(locale: Locale, msg: Msg) -> &'static str {
    use Locale::*;
    use Msg::*;
    match (locale, msg) {
        (En, Title) => "Event Viewer",
        (Fr, Title) => "Observateur d'événements",
        (De, Title) => "Ereignisanzeige",
        (Es, Title) => "Visor de eventos",
        (En, Sources) => "SOURCES",
        (Fr, Sources) => "SOURCES",
        (De, Sources) => "QUELLEN",
        (Es, Sources) => "ORÍGENES",
        (En, Levels) => "LEVELS",
        (Fr, Levels) => "NIVEAUX",
        (De, Levels) => "STUFEN",
        (Es, Levels) => "NIVELES",
        (En, Search) => "Search events",
        (Fr, Search) => "Rechercher",
        (De, Search) => "Ereignisse suchen",
        (Es, Search) => "Buscar eventos",
        (En, Refresh) => "Refresh",
        (Fr, Refresh) => "Actualiser",
        (De, Refresh) => "Aktualisieren",
        (Es, Refresh) => "Actualizar",
        (En, Export) => "Export",
        (Fr, Export) => "Exporter",
        (De, Export) => "Exportieren",
        (Es, Export) => "Exportar",
        (En, ClearView) => "Clear view",
        (Fr, ClearView) => "Effacer la vue",
        (De, ClearView) => "Ansicht leeren",
        (Es, ClearView) => "Borrar vista",
        (En, EventDetail) => "EVENT DETAIL",
        (Fr, EventDetail) => "DÉTAIL DE L'ÉVÉNEMENT",
        (De, EventDetail) => "EREIGNISDETAILS",
        (Es, EventDetail) => "DETALLE DEL EVENTO",
        (En, NoEvents) => "No events match the current filter.",
        (Fr, NoEvents) => "Aucun événement ne correspond au filtre.",
        (De, NoEvents) => "Keine Ereignisse entsprechen dem Filter.",
        (Es, NoEvents) => "Ningún evento coincide con el filtro.",
        (En, SavedViews) => "SAVED VIEWS",
        (Fr, SavedViews) => "VUES ENREGISTRÉES",
        (De, SavedViews) => "GESPEICHERTE ANSICHTEN",
        (Es, SavedViews) => "VISTAS GUARDADAS",
        (En, Follow) => "Follow",
        (Fr, Follow) => "Suivre",
        (De, Follow) => "Folgen",
        (Es, Follow) => "Seguir",
        (En, Following) => "Following",
        (Fr, Following) => "Suivi actif",
        (De, Following) => "Folgt",
        (Es, Following) => "Siguiendo",
        (En, Time) => "Time",
        (Fr, Time) => "Heure",
        (De, Time) => "Zeit",
        (Es, Time) => "Hora",
        (En, Level) => "Level",
        (Fr, Level) => "Niveau",
        (De, Level) => "Stufe",
        (Es, Level) => "Nivel",
        (En, Provider) => "Provider",
        (Fr, Provider) => "Fournisseur",
        (De, Provider) => "Anbieter",
        (Es, Provider) => "Proveedor",
        (En, Message) => "Message",
        (Fr, Message) => "Message",
        (De, Message) => "Nachricht",
        (Es, Message) => "Mensaje",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_fallback() {
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
        assert_ne!(tr(Locale::Fr, Msg::Title), tr(Locale::En, Msg::Title));
        for l in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            assert!(!tr(l, Msg::NoEvents).is_empty());
        }
    }

    #[test]
    fn first_non_empty_variable_decides() {
        // Order: CRABBY_EV_LOCALE, LC_ALL, LC_MESSAGES, LANG.
        let r = |v: [Option<&str>; 4]| Locale::resolve(v);
        assert_eq!(r([Some("fr"), Some("de"), None, None]), Locale::Fr);
        assert_eq!(
            r([Some(""), Some("de"), Some("fr"), Some("es")]),
            Locale::De
        );
        assert_eq!(r([None, Some("  "), Some("fr"), Some("es")]), Locale::Fr);
        assert_eq!(r([None, None, None, Some("es_ES.UTF-8")]), Locale::Es);
        assert_eq!(r([None, None, None, None]), Locale::En);
        // C/POSIX/unknown decide as English; no fall-through to
        // a lower-precedence variable that names a real locale.
        for v in ["C", "C.UTF-8", "POSIX", "xx_YY", "klingon"] {
            assert_eq!(
                r([None, Some(v), Some("fr"), Some("fr")]),
                Locale::En,
                "{v}"
            );
            assert_eq!(r([Some(v), Some("fr"), None, None]), Locale::En, "{v}");
        }
    }

    #[test]
    fn parse_fail_closed_shapes() {
        for ok in [
            "en",
            "fr_FR.UTF-8",
            "de-DE",
            "es-419",
            "fr_FR.ISO8859-1@euro",
            "EN_us",
            "fr@euro",
        ] {
            assert!(Locale::parse(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            " fr",
            "fr ",
            "fr\u{202e}",
            "english",
            "e",
            "en-1",
            "en-1234",
            "en-12345678",
            "en-a1",
            "de-Latn",
            "fr--FR",
            "fr-",
            "-FR",
            "fr_FR.",
            "fr_FR.UTF--8",
            "fr_FR.-UTF8",
            "fr_FR.UTF8-",
            "fr@1",
            "fr@euro.utf8",
            "fr@@euro",
            "fr_FR.UTF-8@",
            "zh-Hans-CN",
            "C",
            "POSIX",
        ] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse(&"f".repeat(100)), None);
    }

    #[test]
    fn resolve_os_non_utf8_and_padded_are_decisive() {
        use std::ffi::OsString;
        let r = |v: Vec<Option<OsString>>| Locale::resolve_os(v);
        // Padded value decides as English, no fall-through.
        assert_eq!(r(vec![Some(" fr".into()), Some("de".into())]), Locale::En);
        // Whitespace-only is unset and falls through.
        assert_eq!(r(vec![Some("  ".into()), Some("de".into())]), Locale::De);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![0xff, 0xfe]);
            assert_eq!(r(vec![Some(bad), Some("fr".into())]), Locale::En);
        }
    }

    #[test]
    fn translations_complete_and_clean() {
        let msgs = [
            Msg::Title,
            Msg::Sources,
            Msg::Levels,
            Msg::Search,
            Msg::Refresh,
            Msg::Export,
            Msg::ClearView,
            Msg::EventDetail,
            Msg::NoEvents,
            Msg::SavedViews,
            Msg::Follow,
            Msg::Following,
            Msg::Time,
            Msg::Level,
            Msg::Provider,
            Msg::Message,
        ];
        for l in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            for m in msgs {
                let t = tr(l, m);
                assert!(!t.is_empty(), "{l:?} {m:?}");
                assert!(t.chars().all(|c| !c.is_control()), "{l:?} {m:?} {t:?}");
            }
        }
        // Non-English chrome actually differs where translated.
        assert_ne!(tr(Locale::De, Msg::Refresh), tr(Locale::En, Msg::Refresh));
        assert_ne!(tr(Locale::Es, Msg::Export), tr(Locale::En, Msg::Export));
    }
}
