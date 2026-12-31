//! Whole-bundle additions: preferences persistence, i18n labels,
//! inventory export, and a semantic accessibility model.
//! Pure Rust, no dependencies. Honest limits: i18n covers chrome
//! labels only (device/driver names are OS data, never translated);
//! export is a point-in-time snapshot of live enumeration.

use crate::{category_counts, diagnose, Category, Device, Severity, Status};
use std::path::PathBuf;

// ---------- locale / i18n (chrome labels) ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}
impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        if s.len() > 64 {
            return None;
        }
        // Strip encoding/modifier suffixes ("en_US.UTF-8",
        // "de_DE@euro", "C.UTF-8") before taking the language.
        let lower = s.to_ascii_lowercase();
        let base = lower.split(['.', '@']).next()?;
        match base.split(['-', '_']).next()? {
            "en" | "c" | "posix" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        foundation::i18n::locale_code(match self {
            Locale::En => 0,
            Locale::Fr => 1,
            Locale::De => 2,
            Locale::Es => 3,
        })
    }
    pub fn from_env() -> Locale {
        // Bounded env read: a mega-value is not cloned whole
        // just for parse() to refuse it by length. An over-long
        // set value still decides (English), it does not fall
        // through to the next variable.
        fn bounded(name: &str) -> Option<String> {
            let v = std::env::var_os(name)?;
            if v.len() > 64 {
                // Deciding sentinel (English), distinct from a
                // genuinely empty value, which falls through.
                return Some("C".to_string());
            }
            v.into_string().ok()
        }
        Self::from_env_values(
            bounded("CRABBY_LOCALE").as_deref(),
            bounded("LC_ALL").as_deref(),
            bounded("LANG").as_deref(),
        )
    }
    /// Precedence: `LC_ALL` wins over the app override and
    /// `LANG` (POSIX); the first set (non-empty) variable
    /// decides, so an invalid `CRABBY_LOCALE` yields English
    /// rather than silently falling through to `LANG`, and
    /// `C`/`POSIX` mean English.
    fn from_env_values(crabby: Option<&str>, lc_all: Option<&str>, lang: Option<&str>) -> Locale {
        for v in [lc_all, crabby, lang] {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                return Locale::parse(v).unwrap_or(Locale::En);
            }
        }
        Locale::En
    }
    pub fn tr(self, key: &'static str) -> &'static str {
        // (en, fr, de, es)
        let row = match key {
            "title" => (
                "Device Manager",
                "Gestionnaire de périphériques",
                "Geräte-Manager",
                "Administrador de dispositivos",
            ),
            "search" => (
                "Search devices",
                "Rechercher des périphériques",
                "Geräte suchen",
                "Buscar dispositivos",
            ),
            "refresh" => ("Refresh", "Actualiser", "Aktualisieren", "Actualizar"),
            "rescan" => (
                "Scan for hardware changes",
                "Rechercher le matériel",
                "Hardware suchen",
                "Buscar hardware",
            ),
            "problems_only" => (
                "Problems only",
                "Problèmes uniquement",
                "Nur Probleme",
                "Solo problemas",
            ),
            "export" => (
                "Export inventory",
                "Exporter l'inventaire",
                "Inventar exportieren",
                "Exportar inventario",
            ),
            "enable" => ("Enable", "Activer", "Aktivieren", "Habilitar"),
            "disable" => ("Disable", "Désactiver", "Deaktivieren", "Deshabilitar"),
            "uninstall" => ("Uninstall", "Désinstaller", "Deinstallieren", "Desinstalar"),
            "update_driver" => (
                "Update driver",
                "Mettre à jour le pilote",
                "Treiber aktualisieren",
                "Actualizar controlador",
            ),
            "properties" => ("Properties", "Propriétés", "Eigenschaften", "Propiedades"),
            "no_match" => (
                "No devices match your search or category.",
                "Aucun périphérique ne correspond.",
                "Keine Geräte entsprechen der Suche.",
                "Ningún dispositivo coincide.",
            ),
            "working" => ("Working", "Fonctionnel", "Funktioniert", "Funciona"),
            "no_driver" => (
                "No driver",
                "Aucun pilote",
                "Kein Treiber",
                "Sin controlador",
            ),
            "disabled" => ("Disabled", "Désactivé", "Deaktiviert", "Deshabilitado"),
            "unknown" => ("Unknown", "Inconnu", "Unbekannt", "Desconocido"),
            "all_devices" => (
                "All devices",
                "Tous les périphériques",
                "Alle Geräte",
                "Todos los dispositivos",
            ),
            _ => return key, // unknown keys surface verbatim (visible bug, not silent blank)
        };
        match self {
            Locale::En => row.0,
            Locale::Fr => row.1,
            Locale::De => row.2,
            Locale::Es => row.3,
        }
    }
    pub fn category(self, c: Category) -> &'static str {
        if self == Locale::En {
            return c.short_label();
        }
        let row = match c {
            Category::Processors => ("Processeurs", "Prozessoren", "Procesadores"),
            Category::Display => ("Affichage", "Anzeige", "Pantalla"),
            Category::Network => ("Réseau", "Netzwerk", "Red"),
            Category::Storage => ("Stockage", "Speicher", "Almacenamiento"),
            Category::Usb => ("USB", "USB", "USB"),
            Category::Input => ("Entrée", "Eingabe", "Entrada"),
            Category::Audio => ("Audio", "Audio", "Audio"),
            Category::Power => ("Alimentation", "Energie", "Energía"),
            Category::System => ("Système", "System", "Sistema"),
            Category::Firmware => ("Micrologiciel", "Firmware", "Firmware"),
            Category::Other => ("Autres", "Andere", "Otros"),
        };
        match self {
            Locale::Fr => row.0,
            Locale::De => row.1,
            Locale::Es => row.2,
            Locale::En => unreachable!(),
        }
    }
    pub fn status(self, s: Status) -> &'static str {
        self.tr(match s {
            Status::Working => "working",
            Status::NoDriver => "no_driver",
            Status::Disabled => "disabled",
            Status::Unknown => "unknown",
        })
    }
}

// ---------- preferences persistence ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub theme: String,
    pub locale: Locale,
    pub category: Option<Category>,
    pub problems_only: bool,
}
impl Default for Prefs {
    fn default() -> Self {
        Self {
            theme: "glass".into(),
            locale: Locale::En,
            category: None,
            problems_only: false,
        }
    }
}
impl Prefs {
    pub fn serialize(&self) -> String {
        format!(
            "# crabby-devmgr preferences v1\ntheme={}\nlocale={}\ncategory={}\nproblems_only={}\n",
            match self.theme.as_str() {
                t @ ("light" | "dark" | "glass") => t,
                _ => "glass",
            },
            self.locale.code(),
            self.category
                .map(|c| c.short_label().to_ascii_lowercase())
                .unwrap_or_else(|| "all".into()),
            self.problems_only
        )
    }
    pub fn parse(text: &str) -> Prefs {
        // First occurrence of each key wins: appended lines cannot
        // rewrite earlier prefs. Invalid values are ignored, never
        // coerced (junk problems_only must not flip the flag off, a
        // bogus category must not widen to "all").
        // Oversized input defaults whole: a truncated prefix must
        // not parse as if it were the complete prefs file.
        if text.len() > 64 * 1024 {
            return Prefs::default();
        }
        let mut p = Prefs::default();
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            // Exact writer shape only: no surrounding whitespace,
            // BOM or spaces around '=' are silently repaired.
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            // Only a valid value consumes the key: an invalid
            // first occurrence must not block a later valid one,
            // while the first valid value still wins.
            let valid = matches!(
                (k, v),
                ("theme", "light" | "dark" | "glass")
                    | ("locale", "en" | "fr" | "de" | "es")
                    | ("category", "all")
                    | ("problems_only", "true" | "false")
            ) || (k == "category"
                && Category::all()
                    .iter()
                    .any(|c| c.short_label().to_ascii_lowercase() == v));
            if !valid || seen.contains(&k) {
                continue;
            }
            seen.push(k);
            match (k, v) {
                ("theme", v @ ("light" | "dark" | "glass")) => p.theme = v.into(),
                ("locale", v @ ("en" | "fr" | "de" | "es")) => {
                    if let Some(l) = Locale::parse(v) {
                        p.locale = l;
                    }
                }
                ("category", "all") => p.category = None,
                ("category", v)
                    if Category::all()
                        .iter()
                        .any(|c| c.short_label().to_ascii_lowercase() == v) =>
                {
                    if let Some(c) = Category::parse(v) {
                        p.category = Some(c);
                    }
                }
                ("problems_only", "true") => p.problems_only = true,
                ("problems_only", "false") => p.problems_only = false,
                _ => {}
            }
        }
        p
    }
    pub fn path_from_env() -> Option<PathBuf> {
        Self::path_from_values(
            std::env::var_os("CRABBY_DEVMGR_PREFS").as_deref(),
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }
    /// An explicit override must be absolute and name exactly
    /// `devmgr.conf`; an invalid explicit override yields `None`
    /// (no silent fallback to XDG/HOME, which would read/write a
    /// different file than the operator named). The XDG/HOME
    /// fallback likewise requires absolute bases: a relative one
    /// would resolve against the cwd, where a planted prefs file
    /// could be read (and overwritten on save).
    fn path_from_values(
        override_path: Option<&std::ffi::OsStr>,
        xdg: Option<&std::ffi::OsStr>,
        home: Option<&std::ffi::OsStr>,
    ) -> Option<PathBuf> {
        if let Some(p) = override_path {
            let p = PathBuf::from(p);
            return (p.is_absolute()
                && p.file_name().and_then(|n| n.to_str()) == Some("devmgr.conf"))
            .then_some(p);
        }
        let base = xdg
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                home.map(PathBuf::from)
                    .filter(|h| h.is_absolute())
                    .map(|h| h.join(".config"))
            })?;
        Some(base.join("crabby/devmgr.conf"))
    }
    pub fn load() -> Prefs {
        // Bounded load: a hostile/huge prefs file must not be read whole.
        // Parent components must not be symlinks (same rule as
        // save): a redirected parent reads a different file.
        Self::path_from_env()
            .filter(|p| {
                let mut cur = std::path::PathBuf::new();
                if let Some(dir) = p.parent() {
                    for comp in dir.components() {
                        cur.push(comp);
                        if std::fs::symlink_metadata(&cur)
                            .is_ok_and(|md| md.file_type().is_symlink())
                        {
                            return false;
                        }
                    }
                }
                true
            })
            .and_then(|p| {
                // Open once, no-follow + non-blocking, fstat the
                // handle: check-then-open let a FIFO swap hang the
                // load and a symlink swap redirect it.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                    let f = std::fs::OpenOptions::new()
                        .read(true)
                        // Shared flag values: the Linux O_NONBLOCK
                        // value is O_EXCL on macOS/BSD.
                        .custom_flags(crate::libc_o_nofollow() | crate::libc_o_nonblock())
                        .open(&p)
                        .ok()?;
                    let md = f.metadata().ok()?;
                    if !md.is_file() || md.nlink() > 1 {
                        return None;
                    }
                    Some(f)
                }
                #[cfg(not(unix))]
                {
                    let md = std::fs::symlink_metadata(&p).ok()?;
                    if !md.is_file() {
                        return None;
                    }
                    std::fs::File::open(p).ok()
                }
            })
            .and_then(|f| {
                use std::io::Read;
                let mut buf = Vec::new();
                f.take(64 * 1024 + 1).read_to_end(&mut buf).ok()?;
                String::from_utf8(buf).ok()
            })
            .map(|t| Prefs::parse(&t))
            .unwrap_or_default()
    }
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = Self::path_from_env() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no absolute prefs path resolved",
            ));
        };
        self.save_to(&path)
    }
    fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            // Refuse symlinked parent components (redirected write).
            let mut cur = std::path::PathBuf::new();
            for comp in dir.components() {
                cur.push(comp);
                if let Ok(md) = std::fs::symlink_metadata(&cur) {
                    if md.file_type().is_symlink() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "prefs parent is a symlink",
                        ));
                    }
                }
            }
            // Create missing components 0700 on Unix (existing
            // directories keep their permissions).
            let mut cur = std::path::PathBuf::new();
            for comp in dir.components() {
                cur.push(comp);
                match std::fs::symlink_metadata(&cur) {
                    Ok(md) => {
                        if md.file_type().is_symlink() || !md.is_dir() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "prefs parent is not a directory",
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let mut builder = std::fs::DirBuilder::new();
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirBuilderExt;
                            builder.mode(0o700);
                        }
                        match builder.create(&cur) {
                            Ok(()) => {}
                            // Lost a race with another creator:
                            // accept only a real directory.
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                let md = std::fs::symlink_metadata(&cur)?;
                                if md.file_type().is_symlink() || !md.is_dir() {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::PermissionDenied,
                                        "prefs parent is not a directory",
                                    ));
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if let Ok(md) = std::fs::symlink_metadata(&path) {
            if !md.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "prefs destination is not a regular file",
                ));
            }
            // Refuse a hardlinked destination, consistently with
            // load(): another name for the same inode must not be
            // silently detached/replaced.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if md.nlink() > 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "prefs destination is hardlinked",
                    ));
                }
            }
        }
        // Unique create_new temp (never follow a planted symlink), 0600,
        // fsync before rename so a crash cannot leave a torn prefs file.
        // Less predictable temp suffix: pid + wall-clock nanos +
        // a process-wide counter (create_new still guards races).
        static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut last_err = None;
        for n in 0..100u32 {
            let counter = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = path.with_extension(format!(
                "conf.tmp-{}-{nanos}-{counter}-{n}",
                std::process::id()
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&tmp) {
                Ok(mut f) => {
                    use std::io::Write;
                    let r = f
                        .write_all(self.serialize().as_bytes())
                        .and_then(|()| f.sync_all());
                    drop(f);
                    if let Err(e) = r {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                    let r = std::fs::rename(&tmp, &path).inspect_err(|_| {
                        let _ = std::fs::remove_file(&tmp);
                    });
                    #[cfg(unix)]
                    if r.is_ok() {
                        if let Some(d) = path.parent() {
                            if let Ok(f) = std::fs::File::open(d) {
                                let _ = f.sync_all();
                            }
                        }
                    }
                    return r;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "prefs temp name exhausted",
            )
        }))
    }
}

// ---------- problem filter / health ----------
pub fn is_problem(d: &Device) -> bool {
    diagnose(d).severity >= Severity::Warning
}
pub fn problem_devices(devices: &[Device]) -> Vec<&Device> {
    devices.iter().filter(|d| is_problem(d)).collect()
}

/// Redact a device field for display, *before* capping: capping
/// first can split a secret (MAC/serial) at the cap boundary and
/// leak its prefix, since the truncated shape no longer matches.
/// The binary crate renders manufacturer/location/property rows
/// through this (the library's `display_*` covers name/id/driver).
pub fn redacted_display_field(d: &Device, field: &str) -> String {
    crate::sanitize_untrusted(&crate::redact_device_field(d, field), 256)
}

// ---------- export ----------
fn csv_field(s: &str) -> String {
    // Strip control/bidi/format chars and cap the field (with a
    // truncation marker): device/manufacturer names are OS data,
    // and importers strip those chars before deciding a cell is
    // a formula, so the formula probe runs on the stripped text
    // (leading whitespace incl. NBSP looked past; `|` starts a
    // formula in some importers too).
    let stripped = crate::inventory::export_field(s);
    let guarded = if stripped.trim_start().starts_with(['=', '+', '-', '@', '|']) {
        format!("'{stripped}")
    } else {
        stripped
    };
    // RFC 4180 quoting; leading/trailing whitespace is quoted too
    // so it survives parsers that trim unquoted fields.
    if guarded.contains([',', '"', ';'])
        || guarded.starts_with(char::is_whitespace)
        || guarded.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}
pub fn export_csv(devices: &[Device]) -> String {
    let batch = crate::devices_redactor(devices.iter());
    let mut out =
        String::from("id,name,category,status,manufacturer,driver,bus,location,severity\n");
    for d in devices.iter().take(crate::inventory::EXPORT_MAX_ROWS) {
        // Redact the whole field before export_field caps it: a
        // secret straddling the old 2048 sanitize cap leaked its
        // prefix (the truncated shape no longer redacted).
        let f = |v: &str| csv_field(&crate::inventory::export_field(&batch.redact(v)));
        let fields = [
            csv_field(&crate::inventory::export_field(&batch.redact_id(&d.id))),
            f(&d.name),
            csv_field(d.category.short_label()),
            csv_field(d.status.short_label()),
            f(d.manufacturer.as_deref().unwrap_or("")),
            f(d.driver.as_deref().unwrap_or("")),
            f(&d.bus),
            f(&d.location),
            csv_field(diagnose(d).severity.label()),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    if devices.len() > crate::inventory::EXPORT_MAX_ROWS {
        out.push_str(&format!(
            "# truncated: omitted {} rows\n",
            devices.len() - crate::inventory::EXPORT_MAX_ROWS
        ));
    }
    out
}
pub fn export_text(devices: &[Device]) -> String {
    // Diagnose only the exported rows; the header says so when
    // the inventory is truncated.
    let exported = devices.len().min(crate::inventory::EXPORT_MAX_ROWS);
    let problems = problem_devices(&devices[..exported]).len();
    let mut out = if exported < devices.len() {
        format!(
            "Crabby Device Manager inventory\n{} devices ({} exported), {} needing attention among exported\n\n",
            devices.len(),
            exported,
            problems
        )
    } else {
        format!(
            "Crabby Device Manager inventory\n{} devices, {} needing attention\n\n",
            devices.len(),
            problems
        )
    };
    // Counts describe the exported rows, matching the header;
    // counting all devices made rows sum past the exported total.
    for (cat, n) in category_counts(&devices[..exported]) {
        out.push_str(&format!("{}: {n}\n", cat.label()));
    }
    out.push('\n');
    let batch = crate::devices_redactor(devices.iter());
    for d in devices.iter().take(crate::inventory::EXPORT_MAX_ROWS) {
        // Same shape as Device::summary, but each field is
        // redacted whole before any cap: summary() caps name/
        // driver at 512 before this batch redactor ever saw
        // them, splitting secrets at the boundary.
        let field = |v: &str| crate::sanitize_untrusted(&batch.redact(v), 512);
        let summary = format!(
            "{} [{}] {} \u{2014} driver: {}",
            field(&d.name),
            d.category.short_label(),
            d.status.label(),
            field(d.driver.as_deref().unwrap_or("none"))
        );
        let truncated = summary.chars().count() > 512;
        let capped = crate::sanitize_untrusted(&summary, 512);
        out.push_str(&capped);
        if truncated {
            out.push_str(crate::inventory::TRUNCATION_MARKER);
        }
        out.push('\n');
    }
    if devices.len() > crate::inventory::EXPORT_MAX_ROWS {
        out.push_str(&format!(
            "[truncated: omitted {} devices]\n",
            devices.len() - crate::inventory::EXPORT_MAX_ROWS
        ));
    }
    out
}

// ---------- accessibility model ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub selected: bool,
    pub level: usize,
}
pub fn accessibility_tree(
    devices: &[Device],
    category: Option<Category>,
    selected: Option<&str>,
    locale: Locale,
) -> Vec<A11yNode> {
    let mut out = vec![A11yNode {
        role: "window",
        label: locale.tr("title").into(),
        selected: false,
        level: 0,
    }];
    out.push(A11yNode {
        role: "searchbox",
        label: locale.tr("search").into(),
        selected: false,
        level: 1,
    });
    out.push(A11yNode {
        role: "treeitem",
        label: format!("{} ({})", locale.tr("all_devices"), devices.len()),
        selected: category.is_none(),
        level: 1,
    });
    // Counts describe the exported rows, matching the header;
    // counting all devices made rows sum past the exported total.
    for (cat, n) in category_counts(devices) {
        out.push(A11yNode {
            role: "treeitem",
            label: format!("{} ({n})", locale.category(cat)),
            selected: category == Some(cat),
            level: 1,
        });
    }
    let batch = crate::devices_redactor(devices.iter());
    let selected_count = selected
        .map(|sel| devices.iter().filter(|x| x.id == sel).count())
        .unwrap_or(0);
    let mut shown = 0usize;
    let mut omitted = 0usize;
    for d in devices {
        if category.map_or(false, |c| c != d.category) {
            continue;
        }
        if shown >= crate::inventory::EXPORT_MAX_ROWS {
            omitted += 1;
            continue;
        }
        shown += 1;
        out.push(A11yNode {
            role: "listitem",
            label: format!(
                "{}, {}, driver {}",
                crate::sanitize_untrusted(&batch.redact(&d.name), 256),
                locale.status(d.status),
                crate::sanitize_untrusted(
                    &batch.redact(d.driver.as_deref().unwrap_or("none")),
                    256,
                )
            ),
            // Duplicate ids: none is "the" selected device.
            selected: selected == Some(d.id.as_str()) && selected_count == 1,
            level: 2,
        });
    }
    if omitted > 0 {
        out.push(A11yNode {
            role: "note",
            label: format!("[truncated: omitted {omitted} devices]"),
            selected: false,
            level: 2,
        });
    }
    out
}
pub fn announcement(d: &Device, locale: Locale) -> String {
    format!(
        "{} — {}, {}",
        crate::sanitize_untrusted(&crate::redact_device_field(d, &d.name), 256),
        locale.status(d.status),
        crate::sanitize_untrusted(&crate::redact_device_field(d, &diagnose(d).headline), 256,)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dev(id: &str, status: Status) -> Device {
        Device {
            id: id.into(),
            name: format!("Dev, \"{id}\""),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: None,
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: "dark".into(),
            locale: Locale::Fr,
            category: Some(Category::Usb),
            problems_only: true,
        };
        assert_eq!(Prefs::parse(&p.serialize()), p);
        assert_eq!(
            Prefs::parse("junk\ntheme=neon\nlocale=xx\n"),
            Prefs::default()
        );
    }
    #[test]
    fn i18n_labels_and_fallback() {
        assert_eq!(Locale::Fr.tr("title"), "Gestionnaire de périphériques");
        assert_eq!(Locale::De.category(Category::Network), "Netzwerk");
        assert_eq!(Locale::parse("fr-FR"), Some(Locale::Fr));
        assert_eq!(Locale::En.tr("no_such_key"), "no_such_key");
    }
    #[test]
    fn export_csv_escapes_and_text_counts() {
        let ds = vec![
            dev("pci:1", Status::NoDriver),
            dev("pci:2", Status::Working),
        ];
        let csv = export_csv(&ds);
        assert!(csv.starts_with("id,name,"));
        assert!(csv.contains("\"Dev, \"\"pci:1\"\"\""), "{csv}");
        assert!(export_text(&ds).contains("2 devices"));
        // Formula-injection guard + CR quoting.
        let mut evil = dev("pci:3", Status::Working);
        evil.name = "=2+5".into();
        evil.manufacturer = Some("@SUM(A1)".into());
        evil.location = "a\rb".into();
        let csv = export_csv(&[evil]);
        assert!(csv.contains("'=2+5"), "{csv}");
        assert!(csv.contains("'@SUM(A1)"), "{csv}");
        // Control chars are stripped, never emitted raw.
        assert!(csv.contains(",ab,"), "{csv}");
        assert!(!csv.contains('\r'), "{csv:?}");
        // Whitespace/control-prefixed formulas are guarded too
        // (control chars stripped before the probe).
        for evil_name in [" =cmd", "\t=cmd", "\r=cmd"] {
            let mut evil = dev("pci:4", Status::Working);
            evil.name = evil_name.into();
            let csv = export_csv(&[evil]);
            assert!(csv.contains("'"), "{evil_name:?} in {csv:?}");
            assert!(
                !csv.contains(",=cmd") && !csv.contains(", =cmd"),
                "{evil_name:?} in {csv:?}"
            );
        }
    }
    #[test]
    fn problems_and_a11y_tree() {
        let ds = vec![dev("pci:1", Status::NoDriver)];
        assert_eq!(problem_devices(&ds).len(), 1);
        let tree = accessibility_tree(&ds, None, Some("pci:1"), Locale::En);
        assert!(tree.iter().any(|n| n.role == "listitem" && n.selected));
        assert!(announcement(&ds[0], Locale::En).contains("No driver"));
    }
    #[test]
    fn proof38_prefs_first_wins_exact_values() {
        let p = Prefs::parse("theme=dark\ntheme=light\nproblems_only=true\nproblems_only=junk\ncategory=usb\ncategory=bogus\nlocale=fr\nlocale=de\n");
        assert_eq!(p.theme, "dark");
        assert!(p.problems_only, "junk must not flip problems_only off");
        assert_eq!(p.category, Some(Category::Usb));
        assert_eq!(p.locale, Locale::Fr);
        let p = Prefs::parse("problems_only=yes\ncategory=bogus\n");
        assert!(!p.problems_only);
        assert_eq!(p.category, None);
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    #[test]
    fn proof72_prefs_exact_writer_shape() {
        for bad in [
            " theme=dark\n",
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            "\u{feff}theme=dark\n",
            "theme=dark\u{200b}\n",
            "locale=fr-FR\n",
            "locale=FR\n",
        ] {
            assert_eq!(Prefs::parse(bad), Prefs::default(), "{bad:?}");
        }
        // Oversized input defaults whole: no partial-prefix parse.
        let big = format!("theme=dark\n{}", "#".repeat(70_000));
        assert_eq!(Prefs::parse(&big), Prefs::default());
        assert_eq!(Prefs::parse("theme=dark\nlocale=fr\n").theme, "dark");
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;
    #[test]
    fn csv_formula_format_char_and_pipe_guarded() {
        for s in ["\u{200b}=cmd", "\u{feff}=cmd", "|cmd", " =cmd"] {
            let cell = csv_field(s);
            assert!(cell.contains('\''), "{s:?} -> {cell}");
            assert!(
                !cell.contains('\u{200b}') && !cell.contains('\u{feff}'),
                "{s:?} -> {cell:?}"
            );
        }
    }
    #[test]
    fn theme_injection_not_serialized() {
        let p = Prefs {
            theme: "dark\nproblems_only=true".into(),
            ..Default::default()
        };
        let s = p.serialize();
        assert!(
            s.contains("theme=glass\n") && s.contains("problems_only=false"),
            "{s}"
        );
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;
    use std::ffi::OsStr;

    fn dev(id: &str, status: Status) -> Device {
        Device {
            id: id.into(),
            name: format!("Dev {id}"),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: None,
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn prefs_override_basename_and_no_fallback() {
        // Exact basename required.
        assert_eq!(
            Prefs::path_from_values(
                Some(OsStr::new("/tmp/x/devmgr.conf")),
                Some(OsStr::new("/cfg")),
                None
            ),
            Some(PathBuf::from("/tmp/x/devmgr.conf"))
        );
        for bad in [
            "/tmp/x/other.conf",
            "/tmp/x/devmgr.conf.bak",
            "/tmp/x/DEVMGR.CONF",
            "relative/devmgr.conf",
            "/tmp/x/authorized_keys",
            "",
        ] {
            // Invalid explicit override: None, no XDG fallback.
            assert_eq!(
                Prefs::path_from_values(Some(OsStr::new(bad)), Some(OsStr::new("/cfg")), None),
                None,
                "{bad}"
            );
        }
        assert_eq!(
            Prefs::path_from_values(None, Some(OsStr::new("/cfg")), None),
            Some(PathBuf::from("/cfg/crabby/devmgr.conf"))
        );
    }

    #[test]
    fn locale_precedence_first_set_decides() {
        // LC_ALL wins over CRABBY_LOCALE and LANG.
        assert_eq!(
            Locale::from_env_values(Some("fr"), Some("de"), Some("es")),
            Locale::De
        );
        // C/POSIX mean English and do not fall through.
        assert_eq!(
            Locale::from_env_values(Some("fr"), Some("C"), Some("de")),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_values(None, Some("POSIX"), Some("fr")),
            Locale::En
        );
        assert_eq!(Locale::parse("C.UTF-8"), Some(Locale::En));
        // Invalid CRABBY_LOCALE decides (English), no fallthrough.
        assert_eq!(
            Locale::from_env_values(Some("xx"), None, Some("fr")),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_values(Some("fr"), None, Some("de")),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_env_values(None, None, Some("es_ES.UTF-8")),
            Locale::Es
        );
    }

    #[test]
    fn prefs_invalid_first_value_does_not_consume_key() {
        let p = Prefs::parse(
            "theme=neon\ntheme=dark\nproblems_only=junk\nproblems_only=true\ncategory=bogus\ncategory=usb\nlocale=xx\nlocale=fr\n",
        );
        assert_eq!(p.theme, "dark");
        assert!(p.problems_only);
        assert_eq!(p.category, Some(Category::Usb));
        assert_eq!(p.locale, Locale::Fr);
        // First valid still wins over later valid.
        assert_eq!(Prefs::parse("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn export_and_a11y_caps_with_truncation_markers() {
        let many: Vec<Device> = (0..crate::inventory::EXPORT_MAX_ROWS + 2)
            .map(|i| dev(&format!("pci:{i}"), Status::Working))
            .collect();
        let csv = export_csv(&many);
        assert!(csv.contains("# truncated: omitted 2 rows"));
        assert_eq!(csv.lines().count(), crate::inventory::EXPORT_MAX_ROWS + 2);
        let text = export_text(&many);
        assert!(text.contains("[truncated: omitted 2 devices]"), "text tail");
        let tree = accessibility_tree(&many, None, None, Locale::En);
        assert!(
            tree.iter()
                .any(|n| n.label.contains("[truncated: omitted 2 devices]")),
            "a11y truncation node"
        );
        // Field cap in CSV.
        let mut long = dev("pci:1", Status::Working);
        long.name = "x".repeat(600);
        let csv = export_csv(&[long]);
        assert!(csv.contains("[truncated]"));
        assert!(!csv.contains(&"x".repeat(600)));
        // win: serial redacted in bundle CSV too.
        let mut w = dev("win:USB\\VID_1\\SECRET123", Status::Working);
        w.name = "SECRET123".into();
        assert!(!export_csv(&[w]).contains("SECRET123"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prefs_save_dir_mode_and_hardlink_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "crabby-devmgr-prefs-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir = base.join("a/b");
        let path = dir.join("devmgr.conf");
        let prefs = Prefs {
            theme: "dark".into(),
            ..Default::default()
        };
        prefs.save_to(&path).expect("save");
        // Created directories are 0700.
        for d in [&base, &base.join("a"), &dir] {
            let mode = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{d:?}");
        }
        assert_eq!(
            Prefs::parse(&std::fs::read_to_string(&path).unwrap()),
            prefs
        );
        // No temp file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // Hardlinked destination is refused, like load().
        std::fs::hard_link(&path, dir.join("alias.conf")).unwrap();
        assert!(prefs.save_to(&path).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod redact_before_cap_tests {
    use super::*;
    fn dev(name: String) -> Device {
        Device {
            id: "pci:1".into(),
            name,
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: vec![("Serial".into(), "SECRET-SERIAL-1234".into())],
        }
    }
    #[test]
    fn secret_straddling_cap_is_masked_whole() {
        // MAC starts just before the 256-char a11y/announcement
        // cap: cap-first leaked "AA:BB:CC" (truncated shape).
        let d = dev(format!("{} AA:BB:CC:DD:EE:FF", "x".repeat(248)));
        let tree = accessibility_tree(std::slice::from_ref(&d), None, None, Locale::En);
        assert!(tree.iter().all(|n| !n.label.contains("AA:BB")), "{tree:?}");
        let a = announcement(&d, Locale::En);
        assert!(!a.contains("AA:BB"), "{a}");
        // Serial quoted across the cap, and in a display field.
        let d = dev(format!("{} SECRET-SERIAL-1234", "y".repeat(248)));
        assert!(!announcement(&d, Locale::En).contains("SECRET"));
        assert!(!redacted_display_field(&d, &d.name).contains("SECRET"));
        // export_text summary cap (512) likewise.
        let d = dev(format!("{} AA:BB:CC:DD:EE:FF", "z".repeat(500)));
        let text = export_text(&[d]);
        assert!(!text.contains("AA:BB"), "{text}");
        // CSV: secret straddling the old 2048 pre-redact cap.
        let mut d = dev("NIC".into());
        d.location = format!("{} AA:BB:CC:DD:EE:FF", "w".repeat(2044));
        assert!(!export_csv(&[d]).contains("AA:BB"));
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    #[test]
    fn locale_env_precedence_and_bounds() {
        // Empty falls through; a set invalid/over-long value decides.
        assert_eq!(
            Locale::from_env_values(Some("fr"), Some(""), Some("de")),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_env_values(Some("fr"), Some(&"x".repeat(100)), Some("de")),
            Locale::En
        );
        assert_eq!(Locale::parse(&"f".repeat(100)), None);
    }
}

#[cfg(test)]
mod supplement_tests {
    use super::*;

    #[test]
    fn supplement_sink_parity_export_a11y_display() {
        let mut d = Device {
            id: "usb:1".into(),
            name: "Hub".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: None,
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        };
        d.name = "bindpw=plainsecret".into();
        d.manufacturer = Some("Acme".into());
        d.location = "Port 1".into();
        for out in [
            export_csv(std::slice::from_ref(&d)),
            export_text(std::slice::from_ref(&d)),
            redacted_display_field(&d, &d.name),
            announcement(&d, Locale::En),
        ] {
            assert!(!out.contains("plainsecret"), "{out}");
            assert!(out.contains("[redacted]"), "{out}");
        }
        let tree = accessibility_tree(std::slice::from_ref(&d), None, None, Locale::En);
        assert!(
            tree.iter().all(|n| !n.label.contains("plainsecret")),
            "{tree:?}"
        );
        // Benign device fields stand exact in every sink.
        let mut benign = Device {
            id: "usb:1".into(),
            name: "Hub".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: None,
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        };
        benign.name = "secret-menu hub".into();
        benign.location = "Port 1".into();
        assert!(export_csv(std::slice::from_ref(&benign)).contains("secret-menu hub"));
        assert_eq!(
            redacted_display_field(&benign, &benign.name),
            "secret-menu hub"
        );
        // Supplement2 classes judge alike in every sink:
        // spaced identity label, @-joined and marker-glued
        // alphabetic tails, query neighbour restored.
        for (name, leaked) in [
            ("login correcthorse", "correcthorse"),
            ("colleague@correcthorse", "correcthorse"),
            ("[redacted]correcthorse", "correcthorse"),
            ("bindpw-plainsecret?y=2", "plainsecret"),
        ] {
            d.name = name.into();
            for out in [
                export_csv(std::slice::from_ref(&d)),
                export_text(std::slice::from_ref(&d)),
                redacted_display_field(&d, &d.name),
                announcement(&d, Locale::En),
            ] {
                assert!(!out.contains(leaked), "{name} -> {out}");
                assert!(out.contains("[redacted]"), "{name} -> {out}");
            }
            let tree = accessibility_tree(std::slice::from_ref(&d), None, None, Locale::En);
            assert!(
                tree.iter().all(|n| !n.label.contains(leaked)),
                "{name} -> {tree:?}"
            );
        }
        d.name = "bindpw-plainsecret?y=2".into();
        assert!(redacted_display_field(&d, &d.name).ends_with("?y=2"));
        // Benign neighbours exact in display/export.
        for name in ["bindpw menu", "token ring", "user@example.com"] {
            benign.name = name.into();
            assert_eq!(redacted_display_field(&benign, &benign.name), name);
            assert!(export_csv(std::slice::from_ref(&benign)).contains(name));
        }
        // Supplement3 classes judge alike in every sink:
        // encoded/fullwidth/entity joiner alphabetic
        // tails and identity assignment/colon forms mask
        // in display, display_name, bundle CSV+text,
        // device JSON, announcement, accessibility and
        // inventory CSV+JSON; benign encoded email and
        // identity topic neighbours stand exact.
        for name in [
            "colleague%40correcthorse",
            "colleague＠correcthorse",
            "colleague&#64;correcthorse",
            "colleague&commat;correcthorse",
            "colleague%2Dcorrecthorse",
            "colleague－correcthorse",
            "login=correcthorse",
            "login = correcthorse",
            "login:correcthorse",
            "username=correcthorse",
            "username = correcthorse",
            "username:correcthorse",
        ] {
            d.name = name.into();
            for out in [
                export_csv(std::slice::from_ref(&d)),
                export_text(std::slice::from_ref(&d)),
                redacted_display_field(&d, &d.name),
                d.display_name(),
                crate::device_to_json(&d),
                announcement(&d, Locale::En),
                crate::inventory::export_inventory_csv(std::slice::from_ref(&d)),
                crate::inventory::export_inventory_json(std::slice::from_ref(&d)),
            ] {
                assert!(!out.contains("correcthorse"), "{name} -> {out}");
                assert!(out.contains("[redacted]"), "{name} -> {out}");
            }
            let tree = accessibility_tree(std::slice::from_ref(&d), None, None, Locale::En);
            assert!(
                tree.iter().all(|n| !n.label.contains("correcthorse")),
                "{name} -> {tree:?}"
            );
        }
        // Supplement5 classes judge alike in every
        // sink: spaced unterminated legacy-entity
        // joiner, glued digit-bearing tail and
        // person-role identity label mask in display,
        // export, announcement and accessibility;
        // benign twins stand exact.
        for (name, leaked) in [
            ("colleague&commat correcthorse", "correcthorse"),
            ("login&equals correcthorse", "correcthorse"),
            ("passwordhunter2", "hunter2"),
            ("password123456", "123456"),
            ("operator=correcthorse", "correcthorse"),
            ("owner correcthorse", "correcthorse"),
        ] {
            d.name = name.into();
            for out in [
                export_csv(std::slice::from_ref(&d)),
                export_text(std::slice::from_ref(&d)),
                redacted_display_field(&d, &d.name),
                announcement(&d, Locale::En),
            ] {
                assert!(!out.contains(leaked), "{name} -> {out}");
                assert!(out.contains("[redacted]"), "{name} -> {out}");
            }
            let tree = accessibility_tree(std::slice::from_ref(&d), None, None, Locale::En);
            assert!(
                tree.iter().all(|n| !n.label.contains(leaked)),
                "{name} -> {tree:?}"
            );
        }
        for name in [
            "user%40example.com",
            "user＠example.com",
            "username=menu",
            "secret%2Dmenu",
            "colleague&commat menu",
            "operator=menu",
            "password2024",
        ] {
            benign.name = name.into();
            assert_eq!(redacted_display_field(&benign, &benign.name), name);
            assert_eq!(benign.display_name(), name);
            assert!(export_csv(std::slice::from_ref(&benign)).contains(name));
            assert!(crate::device_to_json(&benign).contains(name));
            assert!(
                crate::inventory::export_inventory_csv(std::slice::from_ref(&benign))
                    .contains(name)
            );
            assert!(
                crate::inventory::export_inventory_json(std::slice::from_ref(&benign))
                    .contains(name)
            );
        }
    }
}
