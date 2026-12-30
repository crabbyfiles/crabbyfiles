//! Security Center UI string catalog: English source strings with
//! Spanish, French and German translations for the window chrome
//! (title, page names, category/status labels, header notes).
//! Probe detail/evidence text stays English — it names files,
//! commands and config keys that must match the system verbatim —
//! and that limit is stated in docs/SECURITY_CENTER.md. A partial
//! catalog that is honest beats machine-mangled evidence text.
//!
//! Locale resolution: `--locale`, then `CRABBY_LOCALE`, then
//! `LC_ALL`, then `LC_MESSAGES` (the POSIX category for UI
//! message language, which outranks the generic `LANG`), then
//! `LANG`, reduced to the primary language subtag. Surrounding
//! whitespace in a tag or environment value is ignored.
//! Unknown locales fall back to English.

use crate::{Category, Status};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Es,
    Fr,
    De,
}

impl Locale {
    pub const ALL: [Locale; 4] = [Locale::En, Locale::Es, Locale::Fr, Locale::De];

    pub fn from_tag(tag: &str) -> Locale {
        // Environment values and `--locale` arguments routinely
        // carry stray whitespace (" fr_FR.UTF-8 "); it is not
        // part of the tag and must not defeat resolution.
        let tag = tag.trim();
        if tag.len() > 64 {
            return Locale::En;
        }
        // POSIX/C locale means untranslated English.
        if matches!(tag, "C" | "POSIX" | "C.UTF-8" | "C.utf8") {
            return Locale::En;
        }
        let primary = tag
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "es" => Locale::Es,
            "fr" => Locale::Fr,
            "de" => Locale::De,
            _ => Locale::En,
        }
    }

    pub fn from_env() -> Locale {
        Self::from_env_pairs(
            std::env::var_os("CRABBY_LOCALE"),
            std::env::var_os("LC_ALL"),
            std::env::var_os("LC_MESSAGES"),
            std::env::var_os("LANG"),
        )
    }

    /// Pure resolver for tests. `None` = unset; a set but
    /// non-UTF-8 value decides at its precedence level
    /// (English) instead of falling through, and an explicit
    /// C/POSIX/en app override decides English rather than
    /// deferring to the system locale.
    pub fn from_env_pairs(
        app: Option<std::ffi::OsString>,
        lc_all: Option<std::ffi::OsString>,
        lc_messages: Option<std::ffi::OsString>,
        lang: Option<std::ffi::OsString>,
    ) -> Locale {
        if let Some(value) = app {
            let Ok(value) = value.into_string() else {
                return Locale::En;
            };
            let value = value.trim();
            if !value.is_empty() {
                if matches!(value, "C" | "POSIX" | "C.UTF-8" | "C.utf8") {
                    return Locale::En;
                }
                // Oversized tags decide English here; extracting
                // a known primary subtag from one must not mint
                // that language (from_tag caps at 64).
                if value.len() > 64 {
                    return Locale::En;
                }
                let primary = value
                    .split(['-', '_', '.', '@'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(primary.as_str(), "en" | "es" | "fr" | "de") {
                    return Locale::from_tag(value);
                }
                // Unknown app tag: fall back to system vars.
            }
        }
        for value in [lc_all, lc_messages, lang] {
            let Some(value) = value else { continue };
            let Ok(value) = value.into_string() else {
                return Locale::En;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            return Locale::from_tag(value);
        }
        Locale::En
    }

    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Es => "es",
            Locale::Fr => "fr",
            Locale::De => "de",
        }
    }
}

/// One catalog row: (key, en, es, fr, de).
const CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    (
        "title",
        "Crabby Security Center",
        "Centro de seguridad Crabby",
        "Centre de sécurité Crabby",
        "Crabby Sicherheitscenter",
    ),
    (
        "page.overview",
        "Overview",
        "Resumen",
        "Aperçu",
        "Übersicht",
    ),
    (
        "page.scan",
        "Scan & quarantine",
        "Análisis y cuarentena",
        "Analyse et quarantaine",
        "Scan & Quarantäne",
    ),
    (
        "page.privacy",
        "Privacy",
        "Privacidad",
        "Confidentialité",
        "Datenschutz",
    ),
    (
        "page.agent",
        "Agent API & audit",
        "API de agente y auditoría",
        "API agent et audit",
        "Agenten-API & Audit",
    ),
    (
        "page.vault",
        "Vault & sign-in",
        "Bóveda e inicio de sesión",
        "Coffre et connexion",
        "Tresor & Anmeldung",
    ),
    (
        "not_antivirus",
        "Not an antivirus.",
        "No es un antivirus.",
        "Pas un antivirus.",
        "Kein Antivirus.",
    ),
    (
        "verified_note",
        "Verified status, honestly labeled.",
        "Estado verificado, etiquetado con honestidad.",
        "État vérifié, étiqueté honnêtement.",
        "Geprüfter Status, ehrlich gekennzeichnet.",
    ),
    (
        "about",
        "What this tool does",
        "Qué hace esta herramienta",
        "Ce que fait cet outil",
        "Was dieses Tool tut",
    ),
    (
        "refresh",
        "Re-check",
        "Volver a comprobar",
        "Revérifier",
        "Erneut prüfen",
    ),
    (
        "read_only_probes",
        "read-only probes",
        "sondas de solo lectura",
        "sondes en lecture seule",
        "schreibgeschützte Prüfungen",
    ),
    (
        "status.protected",
        "Protected",
        "Protegido",
        "Protégé",
        "Geschützt",
    ),
    (
        "status.attention",
        "Needs attention",
        "Necesita atención",
        "Attention requise",
        "Aufmerksamkeit nötig",
    ),
    (
        "status.at_risk",
        "At risk",
        "En riesgo",
        "À risque",
        "Gefährdet",
    ),
    (
        "status.unknown",
        "Not verified",
        "No verificado",
        "Non vérifié",
        "Nicht verifiziert",
    ),
    (
        "status.not_available",
        "Not available",
        "No disponible",
        "Non disponible",
        "Nicht verfügbar",
    ),
    (
        "category.firewall",
        "Firewall",
        "Cortafuegos",
        "Pare-feu",
        "Firewall",
    ),
    (
        "category.updates",
        "System updates",
        "Actualizaciones del sistema",
        "Mises à jour système",
        "Systemupdates",
    ),
    (
        "category.disk-encryption",
        "Disk encryption",
        "Cifrado de disco",
        "Chiffrement du disque",
        "Festplattenverschlüsselung",
    ),
    (
        "category.account",
        "Account sign-in",
        "Inicio de sesión de cuenta",
        "Connexion au compte",
        "Kontoanmeldung",
    ),
    (
        "category.app-permissions",
        "App permissions",
        "Permisos de aplicaciones",
        "Autorisations des apps",
        "App-Berechtigungen",
    ),
    (
        "category.agent-api",
        "Agent API access",
        "Acceso a la API de agente",
        "Accès API agent",
        "Agenten-API-Zugriff",
    ),
    (
        "category.malware-scan",
        "Malware scanning",
        "Análisis de malware",
        "Analyse antimalware",
        "Malware-Scan",
    ),
    (
        "category.kernel-hardening",
        "Kernel hardening",
        "Endurecimiento del kernel",
        "Durcissement du noyau",
        "Kernel-Härtung",
    ),
    (
        "category.backup",
        "Backup",
        "Copia de seguridad",
        "Sauvegarde",
        "Sicherung",
    ),
    (
        "subtitle.overview",
        "What read-only probes verified on this device, and what they could not.",
        "Lo que las sondas verificaron en este dispositivo y lo que no pudieron.",
        "Ce que les sondes ont vérifié sur cet appareil, et ce qu'elles n'ont pas pu.",
        "Was Prüfungen auf diesem Gerät verifiziert haben und was nicht.",
    ),
    (
        "subtitle.scan",
        "Hash and quarantine files. Scanning happens only with a real engine.",
        "Hash y cuarentena de archivos. El análisis solo ocurre con un motor real.",
        "Hachage et quarantaine. L'analyse exige un vrai moteur.",
        "Dateien hashen und isolieren. Scans nur mit echter Engine.",
    ),
    (
        "subtitle.privacy",
        "Crabby privacy promises and toggles. System settings are labeled as models.",
        "Promesas y ajustes de privacidad. Los ajustes del sistema son modelos.",
        "Engagements et réglages de confidentialité. Les réglages système sont des modèles.",
        "Datenschutzversprechen und Schalter. Systemeinstellungen sind Modelle.",
    ),
    (
        "subtitle.agent",
        "Deny-by-default agent scopes. Every decision lands in the audit log.",
        "Alcances de agente denegados por defecto. Cada decisión se audita.",
        "Portées agent refusées par défaut. Chaque décision est auditée.",
        "Agentenbereiche standardmäßig verweigert. Jede Entscheidung wird protokolliert.",
    ),
    (
        "subtitle.vault",
        "Encrypted password vault, authenticator codes and passkeys, honestly labeled.",
        "Bóveda cifrada, códigos de autenticación y passkeys, con etiquetas honestas.",
        "Coffre chiffré, codes d'authentification et passkeys, étiquetés honnêtement.",
        "Verschlüsselter Tresor, Authentifizierungscodes und Passkeys, ehrlich gekennzeichnet.",
    ),
    (
        "totp.enroll",
        "Enroll TOTP",
        "Registrar TOTP",
        "Enregistrer TOTP",
        "TOTP registrieren",
    ),
    (
        "totp.verify",
        "Verify code",
        "Verificar código",
        "Vérifier le code",
        "Code prüfen",
    ),
    (
        "totp.entry_id",
        "Vault entry ID",
        "ID de la entrada",
        "ID de l'entrée",
        "Eintrags-ID",
    ),
    (
        "totp.master_password",
        "Master password",
        "Contraseña maestra",
        "Mot de passe maître",
        "Master-Passwort",
    ),
    (
        "totp.code",
        "TOTP code",
        "Código TOTP",
        "Code TOTP",
        "TOTP-Code",
    ),
    ("totp.cancel", "Cancel", "Cancelar", "Annuler", "Abbrechen"),
    // Vault dialog chrome (buttons and field labels). The
    // explanatory copy around them stays English, like the
    // probe detail text; see the module docs.
    (
        "vault.create",
        "Create vault",
        "Crear bóveda",
        "Créer le coffre",
        "Tresor erstellen",
    ),
    (
        "vault.unlock",
        "Unlock vault",
        "Desbloquear bóveda",
        "Déverrouiller le coffre",
        "Tresor entsperren",
    ),
    (
        "vault.unlocked",
        "Vault unlocked",
        "Bóveda desbloqueada",
        "Coffre déverrouillé",
        "Tresor entsperrt",
    ),
    (
        "vault.lock",
        "Lock vault",
        "Bloquear bóveda",
        "Verrouiller le coffre",
        "Tresor sperren",
    ),
    ("vault.close", "Close", "Cerrar", "Fermer", "Schließen"),
    (
        "vault.add_entry",
        "Add entry",
        "Añadir entrada",
        "Ajouter une entrée",
        "Eintrag hinzufügen",
    ),
    (
        "vault.save_entry",
        "Save entry",
        "Guardar entrada",
        "Enregistrer l'entrée",
        "Eintrag speichern",
    ),
    (
        "vault.reveal",
        "Reveal secret",
        "Mostrar secreto",
        "Afficher le secret",
        "Geheimnis anzeigen",
    ),
    (
        "vault.hide",
        "Hide secret",
        "Ocultar secreto",
        "Masquer le secret",
        "Geheimnis ausblenden",
    ),
    (
        "vault.edit",
        "Edit entry",
        "Editar entrada",
        "Modifier l'entrée",
        "Eintrag bearbeiten",
    ),
    ("vault.delete", "Delete", "Eliminar", "Supprimer", "Löschen"),
    (
        "vault.delete_entry",
        "Delete entry",
        "Eliminar entrada",
        "Supprimer l'entrée",
        "Eintrag löschen",
    ),
    (
        "vault.keep_entry",
        "Keep entry",
        "Conservar entrada",
        "Conserver l'entrée",
        "Eintrag behalten",
    ),
    (
        "vault.confirm_password",
        "Confirm master password",
        "Confirmar contraseña maestra",
        "Confirmer le mot de passe maître",
        "Master-Passwort bestätigen",
    ),
    (
        "vault.entry_title",
        "Entry title",
        "Título de la entrada",
        "Titre de l'entrée",
        "Eintragstitel",
    ),
    (
        "vault.username",
        "Username",
        "Nombre de usuario",
        "Nom d'utilisateur",
        "Benutzername",
    ),
    (
        "vault.secret",
        "Entry secret",
        "Secreto de la entrada",
        "Secret de l'entrée",
        "Eintragsgeheimnis",
    ),
];

pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    for (k, en, es, fr, de) in CATALOG {
        if *k == key {
            return match locale {
                Locale::En => en,
                Locale::Es => es,
                Locale::Fr => fr,
                Locale::De => de,
            };
        }
    }
    key
}

pub fn status_label(locale: Locale, status: Status) -> &'static str {
    tr(
        locale,
        match status {
            Status::Protected => "status.protected",
            Status::Attention => "status.attention",
            Status::AtRisk => "status.at_risk",
            Status::Unknown => "status.unknown",
            Status::NotAvailable => "status.not_available",
        },
    )
}

pub fn category_label(locale: Locale, category: Category) -> &'static str {
    // Category ids are the catalog suffixes by construction; the
    // match keeps that honest if a category is ever renamed.
    tr(
        locale,
        match category {
            Category::Firewall => "category.firewall",
            Category::Updates => "category.updates",
            Category::DiskEncryption => "category.disk-encryption",
            Category::Account => "category.account",
            Category::AppPermissions => "category.app-permissions",
            Category::AgentApi => "category.agent-api",
            Category::MalwareScan => "category.malware-scan",
            Category::KernelHardening => "category.kernel-hardening",
            Category::Backup => "category.backup",
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_complete_all_locales() {
        for (key, en, es, fr, de) in CATALOG {
            for text in [en, es, fr, de] {
                assert!(!text.trim().is_empty(), "{key} has an empty translation");
            }
            // Non-English chrome must actually be translated, except
            // proper nouns that stay identical (Firewall in German).
            if *key != "category.firewall" {
                assert_ne!(es, en, "{key} es == en");
                assert_ne!(fr, en, "{key} fr == en");
            }
        }
        // Every category and status resolves in every locale.
        for locale in Locale::ALL {
            for cat in Category::ALL {
                assert!(!category_label(locale, cat).starts_with("category."));
            }
            for st in [
                Status::Protected,
                Status::Attention,
                Status::AtRisk,
                Status::Unknown,
                Status::NotAvailable,
            ] {
                assert!(!status_label(locale, st).starts_with("status."));
            }
        }
    }

    #[test]
    fn catalog_keys_unique_and_resolve_all_locales() {
        let mut keys: Vec<&str> = CATALOG.iter().map(|(key, ..)| *key).collect();
        keys.sort_unstable();
        for pair in keys.windows(2) {
            assert_ne!(pair[0], pair[1], "duplicate catalog key {}", pair[0]);
        }
        // Every key resolves to its catalog text in every locale
        // (never the key itself, which is the missing-key fallback).
        for (key, en, es, fr, de) in CATALOG {
            assert_eq!(tr(Locale::En, *key), *en, "{key} en");
            assert_eq!(tr(Locale::Es, *key), *es, "{key} es");
            assert_eq!(tr(Locale::Fr, *key), *fr, "{key} fr");
            assert_eq!(tr(Locale::De, *key), *de, "{key} de");
            for locale in Locale::ALL {
                assert_ne!(tr(locale, *key), *key, "{key} unresolved in {locale:?}");
            }
        }
    }

    #[test]
    fn locale_parsing_and_fallback() {
        assert_eq!(Locale::from_tag("fr_FR.UTF-8"), Locale::Fr);
        assert_eq!(Locale::from_tag("es-419"), Locale::Es);
        assert_eq!(Locale::from_tag("de"), Locale::De);
        assert_eq!(Locale::from_tag("pt-BR"), Locale::En);
        assert_eq!(Locale::from_tag(""), Locale::En);
        // Surrounding whitespace is not part of the tag.
        assert_eq!(Locale::from_tag("  fr_FR.UTF-8  "), Locale::Fr);
        assert_eq!(Locale::from_tag("\tes-419\n"), Locale::Es);
        assert_eq!(Locale::from_tag(" C.UTF-8 "), Locale::En);
        assert_eq!(Locale::from_tag("   "), Locale::En);
        assert_eq!(tr(Locale::Fr, "page.privacy"), "Confidentialité");
        assert_eq!(tr(Locale::En, "no.such.key"), "no.such.key");
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    use std::ffi::OsString;
    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }
    #[test]
    fn explicit_c_locale_decides_english() {
        assert_eq!(
            Locale::from_env_pairs(os("C"), os("fr_FR.UTF-8"), None, None),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_pairs(os("POSIX"), os("fr_FR.UTF-8"), None, None),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_pairs(
                os(&format!("fr-{}", "x".repeat(100))),
                os("de_DE.UTF-8"),
                None,
                None
            ),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_pairs(None, os("fr_FR.UTF-8"), None, os("de_DE.UTF-8")),
            Locale::Fr
        );
    }
    #[cfg(unix)]
    #[test]
    fn non_utf8_locale_decides_at_its_level() {
        use std::os::unix::ffi::OsStringExt;
        let bad = Some(OsString::from_vec(vec![0xff]));
        assert_eq!(
            Locale::from_env_pairs(None, bad, None, os("fr_FR.UTF-8")),
            Locale::En
        );
    }
}

#[cfg(test)]
mod security8_tests {
    use super::*;

    #[test]
    fn hostile_locale_tags_fail_closed_to_english() {
        for bad in [
            "fr\u{202e}",
            "fr\u{200b}",
            "f\u{200b}r",
            "\u{feff}fr",
            "fr/FR",
            "fr:FR",
            "fr FR",
            "\u{ff46}\u{ff52}", // fullwidth fr homoglyphs
            "fra",
            "fr\u{0}",
        ] {
            assert_eq!(Locale::from_tag(bad), Locale::En, "{bad:?}");
        }
        // Legitimate forms still resolve.
        assert_eq!(Locale::from_tag("FR_fr.UTF-8@euro"), Locale::Fr);
        assert_eq!(Locale::from_tag("de-DE-u-co-phonebk"), Locale::De);
        assert_eq!(Locale::from_tag("es_419"), Locale::Es);
        assert_eq!(Locale::from_tag("C.UTF-8@euro"), Locale::En);
        assert_eq!(Locale::from_tag("POSIX.UTF-8"), Locale::En);
        for locale in Locale::ALL {
            assert_eq!(Locale::from_tag(locale.code()), locale);
        }
    }

    #[test]
    fn catalog_strings_carry_no_spoofing_characters() {
        for (key, en, es, fr, de) in CATALOG {
            assert!(key.len() <= 64 && key.is_ascii(), "{key}");
            for text in [en, es, fr, de] {
                assert!(text.chars().count() <= 200, "{key} oversized");
                assert_eq!(text.trim(), *text, "{key} padded");
                assert!(
                    !text.chars().any(|c| c.is_control()
                        || matches!(c,
                            '\u{200b}'..='\u{200f}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2060}'..='\u{2064}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{feff}'
                            | '\u{2028}' | '\u{2029}')),
                    "{key} carries a control/bidi/format character"
                );
                // No format placeholders: catalog text is drawn
                // verbatim and must never look like a template.
                assert!(!text.contains('{') && !text.contains('}'), "{key}");
            }
        }
    }
}
