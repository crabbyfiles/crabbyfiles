//! Recovery UI strings, En/Fr/De/Es. Labels only: model/detail
//! text from providers stays English (named limit in README).

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

/// Set-but-non-UTF8 counts as set-but-unparseable at its
/// precedence level (LC_ALL=C\xff must override LANG),
/// never as unset.
fn env_locale_var(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| {
        v.into_string()
            .unwrap_or_else(|_| "\u{0}non-utf8".to_string())
    })
}

impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // Well-formed shape only: lang[-_]region[.codeset]
        // [@modifier], every part non-empty and in its
        // charset. Splitting on the first separator accepted
        // any trailing junk ("de-", "de@", "fr-<snowman>").
        if s.is_empty() || s.len() > 64 || !s.is_ascii() {
            return None;
        }
        let (rest, modifier) = match s.split_once('@') {
            Some((r, m)) => (r, Some(m)),
            None => (s, None),
        };
        if modifier.is_some_and(|m| {
            m.is_empty()
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return None;
        }
        let (base, codeset) = match rest.split_once('.') {
            Some((r, c)) => (r, Some(c)),
            None => (rest, None),
        };
        if codeset.is_some_and(|c| {
            c.is_empty()
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return None;
        }
        // Subtags after the language, BCP 47 order with POSIX
        // "_" separators allowed: [script] [region] [variant...]
        // [extension...] [x-private...]. A script subtag
        // ("fr-Latn-FR", "de_Latn_DE") names the same language;
        // treating "Latn" as a malformed region silently fell
        // back to English. The glibc variant spelling
        // ("en_US_POSIX", "ca_ES_valencia") is a variant here.
        let mut subtags = base.split(['-', '_']);
        let lang = subtags.next().unwrap_or("");
        let rest: Vec<&str> = subtags.collect();
        let alnum = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric());
        let is_script = |t: &str| t.len() == 4 && t.bytes().all(|b| b.is_ascii_alphabetic());
        let is_region = |t: &str| {
            (t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()))
                || (t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()))
        };
        let is_variant = |t: &str| {
            alnum(t)
                && ((5..=8).contains(&t.len())
                    || (t.len() == 4
                        && t.as_bytes()[0].is_ascii_digit()
                        && t[1..].bytes().all(|b| b.is_ascii_alphanumeric())))
        };
        let mut i = 0;
        if rest.get(i).is_some_and(|t| is_script(t)) {
            i += 1;
        }
        let mut region_seen = false;
        if rest.get(i).is_some_and(|t| is_region(t)) {
            region_seen = true;
            i += 1;
        }
        // Variants: BCP 47 spellings, plus the short alphabetic
        // glibc variant ("en_US_POSIX" is 5, "ca_ES_valencia" 8;
        // a 2..=4 alpha tail after a region is the legacy form).
        let mut seen_variant = false;
        while let Some(t) = rest.get(i) {
            let glibc_variant = region_seen
                && (2..=8).contains(&t.len())
                && t.bytes().all(|b| b.is_ascii_alphabetic());
            if is_variant(t) || (glibc_variant && !seen_variant) {
                seen_variant = true;
                i += 1;
            } else {
                break;
            }
        }
        // Extensions: a singleton (not "x") plus 2..=8-char
        // subtags ("en-Latn-US-u-ca-gregory"); then optional
        // private use ("x-..."). Anything else is trailing junk.
        while let Some(t) = rest.get(i) {
            if t.eq_ignore_ascii_case("x") {
                i += 1;
                let start = i;
                while rest.get(i).is_some_and(|t| alnum(t) && t.len() <= 8) {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                break;
            }
            if t.len() != 1 || !alnum(t) {
                return None;
            }
            i += 1;
            let start = i;
            while rest
                .get(i)
                .is_some_and(|t| (2..=8).contains(&t.len()) && alnum(t))
            {
                i += 1;
            }
            if i == start {
                return None;
            }
        }
        if i != rest.len() {
            return None;
        }
        match lang.to_ascii_lowercase().as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    /// System locale only (LC_ALL/LC_MESSAGES/LANG), for
    /// callers that layer explicit/persisted choices above it.
    pub fn from_system_env() -> Locale {
        Self::from_vars(
            None,
            env_locale_var("LC_ALL").as_deref(),
            env_locale_var("LANGUAGE").as_deref(),
            env_locale_var("LC_MESSAGES").as_deref(),
            env_locale_var("LANG").as_deref(),
        )
    }
    pub fn from_env() -> Locale {
        Self::from_vars(
            env_locale_var("CRABBY_RECOVERY_LOCALE").as_deref(),
            env_locale_var("LC_ALL").as_deref(),
            env_locale_var("LANGUAGE").as_deref(),
            env_locale_var("LC_MESSAGES").as_deref(),
            env_locale_var("LANG").as_deref(),
        )
    }

    /// Precedence: explicit override, then LC_ALL, then
    /// LANGUAGE (the gettext priority list), then LC_MESSAGES
    /// (these are UI messages), then LANG — the POSIX/glibc
    /// category order.
    /// A set-but-unparseable LC_ALL (C, POSIX, an unsupported
    /// language) decides English — POSIX locale precedence says
    /// it overrides LANGUAGE/LANG, so falling through would
    /// resurrect a language the user explicitly turned off.
    /// LANGUAGE is a colon-separated priority list: the first
    /// supported entry wins, unsupported entries are skipped,
    /// and an all-unsupported list falls through to
    /// LC_MESSAGES/LANG (glibc behaviour). An unparseable
    /// Crabby override is ignored in favour of the system vars
    /// (the CLI/env entry point validates it strictly instead).
    fn from_vars(
        override_: Option<&str>,
        lc_all: Option<&str>,
        language: Option<&str>,
        lc_messages: Option<&str>,
        lang: Option<&str>,
    ) -> Locale {
        if let Some(l) = override_.and_then(Locale::parse) {
            return l;
        }
        if let Some(v) = lc_all.filter(|v| !v.is_empty()) {
            return Locale::parse(v).unwrap_or(Locale::En);
        }
        if let Some(list) = language.filter(|v| !v.is_empty()) {
            for entry in list.split(':').take(16) {
                if let Some(l) = Locale::parse(entry) {
                    return l;
                }
            }
        }
        for v in [lc_messages, lang] {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                return Locale::parse(v).unwrap_or(Locale::En);
            }
        }
        Locale::En
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Points,
    Backup,
    Startup,
    Reset,
    Drive,
    Providers,
    Disabled,
    CreatePoint,
    RestoreSelected,
    PlanDrive,
    WriteDrive,
    ResetDisabled,
    Refresh,
    Close,
    ReadOnlyScan,
    SampleData,
    AuditEntries,
    Health,
    Recommendations,
    RetentionPlan,
    ExportInventory,
}

pub fn tr(locale: Locale, key: Key) -> &'static str {
    use Key::*;
    use Locale::*;
    match (locale, key) {
        (En, Points) => "Restore points",
        (Fr, Points) => "Points de restauration",
        (De, Points) => "Wiederherstellungspunkte",
        (Es, Points) => "Puntos de restauración",
        (En, Backup) => "Backup status",
        (Fr, Backup) => "État de la sauvegarde",
        (De, Backup) => "Sicherungsstatus",
        (Es, Backup) => "Estado de la copia",
        (En, Startup) => "Startup repair",
        (Fr, Startup) => "Réparation du démarrage",
        (De, Startup) => "Startreparatur",
        (Es, Startup) => "Reparación de inicio",
        (En, Reset) => "System reset",
        (Fr, Reset) => "Réinitialisation",
        (De, Reset) => "System zurücksetzen",
        (Es, Reset) => "Restablecer sistema",
        (En, Drive) => "Recovery drive",
        (Fr, Drive) => "Lecteur de récupération",
        (De, Drive) => "Wiederherstellungslaufwerk",
        (Es, Drive) => "Unidad de recuperación",
        (En, Providers) => "PROVIDERS",
        (Fr, Providers) => "FOURNISSEURS",
        (De, Providers) => "ANBIETER",
        (Es, Providers) => "PROVEEDORES",
        (En, Disabled) => "DISABLED",
        (Fr, Disabled) => "DÉSACTIVÉ",
        (De, Disabled) => "DEAKTIVIERT",
        (Es, Disabled) => "DESACTIVADO",
        (En, CreatePoint) => "Create restore point…",
        (Fr, CreatePoint) => "Créer un point…",
        (De, CreatePoint) => "Punkt erstellen…",
        (Es, CreatePoint) => "Crear punto…",
        (En, RestoreSelected) => "Restore selected",
        (Fr, RestoreSelected) => "Restaurer la sélection",
        (De, RestoreSelected) => "Auswahl wiederherstellen",
        (Es, RestoreSelected) => "Restaurar selección",
        (En, PlanDrive) => "Plan recovery drive…",
        (Fr, PlanDrive) => "Planifier le lecteur…",
        (De, PlanDrive) => "Laufwerk planen…",
        (Es, PlanDrive) => "Planificar unidad…",
        (En, WriteDrive) => "Write drive",
        (Fr, WriteDrive) => "Écrire le lecteur",
        (De, WriteDrive) => "Laufwerk schreiben",
        (Es, WriteDrive) => "Escribir unidad",
        (En, ResetDisabled) => "Reset (disabled)",
        (Fr, ResetDisabled) => "Réinitialiser (désactivé)",
        (De, ResetDisabled) => "Zurücksetzen (deaktiviert)",
        (Es, ResetDisabled) => "Restablecer (desactivado)",
        (En, Refresh) => "Refresh",
        (Fr, Refresh) => "Actualiser",
        (De, Refresh) => "Aktualisieren",
        (Es, Refresh) => "Actualizar",
        (En, Close) => "Close",
        (Fr, Close) => "Fermer",
        (De, Close) => "Schließen",
        (Es, Close) => "Cerrar",
        (En, ReadOnlyScan) => {
            "Read-only scan complete. Restore, reset and drive writes are disabled in this build."
        }
        (Fr, ReadOnlyScan) => {
            "Analyse en lecture seule terminée. Restauration, réinitialisation et écriture désactivées."
        }
        (De, ReadOnlyScan) => {
            "Nur-Lese-Prüfung fertig. Wiederherstellung, Zurücksetzen und Schreiben sind deaktiviert."
        }
        (Es, ReadOnlyScan) => {
            "Análisis de solo lectura completo. Restauración, restablecimiento y escritura desactivados."
        }
        (En, SampleData) => {
            "Sample data (--demo): not read from this machine. Destructive actions stay disabled."
        }
        (Fr, SampleData) => {
            "Données d'exemple (--demo) : pas lues sur cette machine. Actions destructives désactivées."
        }
        (De, SampleData) => {
            "Beispieldaten (--demo): nicht von diesem Rechner. Destruktive Aktionen bleiben deaktiviert."
        }
        (Es, SampleData) => {
            "Datos de ejemplo (--demo): no leídos de esta máquina. Acciones destructivas desactivadas."
        }
        (En, AuditEntries) => "audit entries",
        (Fr, AuditEntries) => "entrées d'audit",
        (De, AuditEntries) => "Audit-Einträge",
        (Es, AuditEntries) => "entradas de auditoría",
        (En, Health) => "Recovery health",
        (Fr, Health) => "Santé de la récupération",
        (De, Health) => "Wiederherstellungszustand",
        (Es, Health) => "Salud de recuperación",
        (En, Recommendations) => "Recommendations",
        (Fr, Recommendations) => "Recommandations",
        (De, Recommendations) => "Empfehlungen",
        (Es, Recommendations) => "Recomendaciones",
        (En, RetentionPlan) => "Retention plan",
        (Fr, RetentionPlan) => "Plan de rétention",
        (De, RetentionPlan) => "Aufbewahrungsplan",
        (Es, RetentionPlan) => "Plan de retención",
        (En, ExportInventory) => "Export inventory",
        (Fr, ExportInventory) => "Exporter l'inventaire",
        (De, ExportInventory) => "Inventar exportieren",
        (Es, ExportInventory) => "Exportar inventario",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locale_parse_and_strings() {
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
        for l in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            assert!(!tr(l, Key::Points).is_empty());
            assert_eq!(Locale::parse(l.code()), Some(l));
        }
        assert_ne!(tr(Locale::Fr, Key::Reset), tr(Locale::En, Key::Reset));
        // LC_ALL=C/POSIX overrides LANG instead of falling through.
        assert_eq!(
            Locale::from_vars(
                None,
                Some("C.UTF-8"),
                None,
                Some("fr_FR.UTF-8"),
                Some("fr_FR.UTF-8")
            ),
            Locale::En
        );
        assert_eq!(
            Locale::from_vars(None, Some("de_DE.UTF-8"), None, None, Some("fr_FR.UTF-8")),
            Locale::De
        );
        assert_eq!(
            Locale::from_vars(Some("es"), Some("de_DE.UTF-8"), None, None, None),
            Locale::Es
        );
        assert_eq!(
            Locale::from_vars(Some("bogus"), None, None, None, Some("fr_FR.UTF-8")),
            Locale::Fr
        );
        // LC_MESSAGES beats LANG; LC_ALL=C beats both.
        assert_eq!(
            Locale::from_vars(None, None, None, Some("fr_FR.UTF-8"), Some("de_DE.UTF-8")),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_vars(None, Some("C"), None, Some("fr_FR.UTF-8"), None),
            Locale::En
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_locale_encoding_and_modifier_suffixes() {
        assert_eq!(Locale::parse("fr@euro"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de.UTF-8"), Some(Locale::De));
        assert_eq!(Locale::parse("es_ES.UTF-8@valencia"), Some(Locale::Es));
        assert_eq!(Locale::parse("C.UTF-8"), None);
        assert_eq!(Locale::parse("fr\tevil"), None);
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_locale_shape_not_trailing_junk() {
        // Splitting on the first separator accepted any junk
        // after it: "de-", "de@", "fr-<snowman>" all named a
        // language. Only a well-formed locale shape does.
        for bad in [
            "de-",
            "de_",
            "de@",
            "de.",
            "de..UTF-8",
            "fr-\u{2603}",
            "es_ES@",
            "de_DE.UTF-8@euro@x",
            "de_DE.UTF-8@",
            "fr_FR.UTF-8 ",
            " fr_FR.UTF-8",
        ] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse("es_ES.UTF-8@valencia"), Some(Locale::Es));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    #[test]
    fn script_subtag_locales_parse() {
        // BCP 47 lang-script-region (and the POSIX "_" spelling)
        // names the language; "Latn" is not a malformed region.
        assert_eq!(Locale::parse("fr-Latn-FR"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de_Latn_DE.UTF-8"), Some(Locale::De));
        assert_eq!(Locale::parse("es-Latn-419"), Some(Locale::Es));
        assert_eq!(Locale::parse("en-Latn-US"), Some(Locale::En));
        assert_eq!(Locale::parse("fr-Latn"), Some(Locale::Fr));
        assert_eq!(Locale::parse("en-Latn-US-u-ca-gregory"), Some(Locale::En));
        assert_eq!(Locale::parse("de-DE-1996"), Some(Locale::De));
        assert_eq!(Locale::parse("en_US_POSIX"), Some(Locale::En));
        for bad in [
            "fr-Latn-FRA",
            "fr--FR",
            "fr-Latn-Latn",
            "fr-TOOLONGSUBTAG",
            "fr-abc",
            "fr-Latn-FR-u",
            "fr-Latn-FR-x",
        ] {
            assert_eq!(Locale::parse(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    #[test]
    fn non_utf8_lc_all_decides() {
        // The sentinel env_locale_var produces for
        // set-but-non-UTF8 values is unparseable and
        // overrides LANG at its precedence level.
        assert_eq!(
            Locale::from_vars(None, Some("\u{0}non-utf8"), None, None, Some("fr_FR.UTF-8")),
            Locale::En
        );
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn whitespace_lc_all_decides_english() {
        assert_eq!(
            Locale::from_vars(None, Some("  "), None, None, Some("fr_FR.UTF-8")),
            Locale::En
        );
        assert_eq!(
            Locale::from_vars(None, Some(""), None, None, Some("fr_FR.UTF-8")),
            Locale::Fr
        );
    }
}

#[cfg(test)]
mod recovery_depth2_tests {
    use super::*;

    #[test]
    fn language_priority_list_and_lc_all_precedence() {
        // LANGUAGE beats LC_MESSAGES/LANG; first supported wins.
        assert_eq!(
            Locale::from_vars(None, None, Some("de:fr"), Some("fr_FR.UTF-8"), None),
            Locale::De
        );
        // Unsupported entries are skipped, not decisive.
        assert_eq!(
            Locale::from_vars(
                None,
                None,
                Some("xx:es_ES.UTF-8"),
                None,
                Some("fr_FR.UTF-8")
            ),
            Locale::Es
        );
        // All-unsupported LANGUAGE falls through to LANG.
        assert_eq!(
            Locale::from_vars(None, None, Some("xx:yy"), None, Some("fr_FR.UTF-8")),
            Locale::Fr
        );
        // LC_ALL=C disables LANGUAGE (glibc: C locale ignores it).
        assert_eq!(
            Locale::from_vars(None, Some("C"), Some("de"), None, Some("de_DE.UTF-8")),
            Locale::En
        );
        // LC_ALL language beats LANGUAGE.
        assert_eq!(
            Locale::from_vars(None, Some("fr_FR.UTF-8"), Some("de"), None, None),
            Locale::Fr
        );
        // Empty LANGUAGE is unset.
        assert_eq!(
            Locale::from_vars(None, None, Some(""), None, Some("de_DE.UTF-8")),
            Locale::De
        );
    }
}
