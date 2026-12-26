//! Bundle completeness: preferences persistence, CSV export, health
//! summary and UI labels in four locales. Pure logic, no deps.

use crate::{Counts, Service, ServiceState, Startup, StateFilter, ThemeChoice};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

pub fn parse_locale(s: &str) -> Option<Locale> {
    // Shape-checked: `en-`, `en--US` and `-en` are not locales a
    // system reports; accepting them let a truncated/garbled
    // persisted value silently select a language. A suffix such
    // as `_US.UTF-8` or `@euro` is a real locale spelling.
    let (lang, rest) = match s.find(['-', '_']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    if let Some(rest) = rest {
        // Segment shape: non-empty alphanumeric segments joined by
        // single separators, at most one codeset '.' before at
        // most one modifier '@'. `en_US..UTF-8`, `fr-FR@` and
        // `en_US@euro.UTF-8` are not locales a system reports.
        let mut dots = 0;
        let mut ats = 0;
        let mut prev_sep = true; // rest must start alphanumeric
        let mut ok = !rest.is_empty();
        for c in rest.chars() {
            if c.is_ascii_alphanumeric() {
                prev_sep = false;
            } else if matches!(c, '-' | '_' | '.' | '@') {
                if prev_sep {
                    ok = false;
                    break;
                }
                prev_sep = true;
                match c {
                    '.' => {
                        dots += 1;
                        if dots > 1 || ats > 0 {
                            ok = false;
                            break;
                        }
                    }
                    '@' => {
                        ats += 1;
                        if ats > 1 {
                            ok = false;
                            break;
                        }
                    }
                    _ => {}
                }
            } else {
                ok = false;
                break;
            }
        }
        if !ok || prev_sep {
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

impl Locale {
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
}

pub struct Labels {
    pub running: &'static str,
    pub stopped: &'static str,
    pub failed: &'static str,
    pub enabled_boot: &'static str,
    pub search: &'static str,
    pub service: &'static str,
    pub status: &'static str,
    pub startup: &'static str,
    pub dependencies: &'static str,
    pub no_matches: &'static str,
    pub no_selection: &'static str,
    pub refresh: &'static str,
}

pub fn labels(locale: Locale) -> Labels {
    match locale {
        Locale::En => Labels {
            running: "RUNNING",
            stopped: "STOPPED",
            failed: "FAILED",
            enabled_boot: "ENABLED AT BOOT",
            search: "Search name or description…",
            service: "Service",
            status: "Status",
            startup: "Startup",
            dependencies: "Dependencies",
            no_matches: "No services match",
            no_selection: "No service selected",
            refresh: "Refresh",
        },
        Locale::Fr => Labels {
            running: "EN COURS",
            stopped: "ARRÊTÉS",
            failed: "EN ÉCHEC",
            enabled_boot: "ACTIVÉS AU DÉMARRAGE",
            search: "Rechercher un nom ou une description…",
            service: "Service",
            status: "État",
            startup: "Démarrage",
            dependencies: "Dépendances",
            no_matches: "Aucun service ne correspond",
            no_selection: "Aucun service sélectionné",
            refresh: "Actualiser",
        },
        Locale::De => Labels {
            running: "LAUFEND",
            stopped: "GESTOPPT",
            failed: "FEHLGESCHLAGEN",
            enabled_boot: "BEIM BOOT AKTIVIERT",
            search: "Name oder Beschreibung suchen…",
            service: "Dienst",
            status: "Status",
            startup: "Starttyp",
            dependencies: "Abhängigkeiten",
            no_matches: "Keine Dienste gefunden",
            no_selection: "Kein Dienst ausgewählt",
            refresh: "Aktualisieren",
        },
        Locale::Es => Labels {
            running: "EN EJECUCIÓN",
            stopped: "DETENIDOS",
            failed: "CON ERRORES",
            enabled_boot: "ACTIVADOS AL ARRANCAR",
            search: "Buscar nombre o descripción…",
            service: "Servicio",
            status: "Estado",
            startup: "Inicio",
            dependencies: "Dependencias",
            no_matches: "Ningún servicio coincide",
            no_selection: "Ningún servicio seleccionado",
            refresh: "Actualizar",
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub theme: Option<ThemeChoice>,
    pub filter: StateFilter,
    pub query: String,
    pub selected: Option<String>,
    pub locale: Locale,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            theme: None,
            filter: StateFilter::All,
            query: String::new(),
            selected: None,
            locale: Locale::En,
        }
    }
}

pub fn filter_name(f: StateFilter) -> &'static str {
    match f {
        StateFilter::All => "all",
        StateFilter::Running => "running",
        StateFilter::Stopped => "stopped",
        StateFilter::Failed => "failed",
        StateFilter::Enabled => "enabled",
        StateFilter::Disabled => "disabled",
    }
}

pub fn parse_filter(s: &str) -> Option<StateFilter> {
    StateFilter::ALL.into_iter().find(|f| filter_name(*f) == s)
}

/// Extended invisible/format set (proof57/64 parity): soft hyphen,
/// ALM, Khmer inherent, MVS, ZW/bidi, invisible operators and
/// deprecated formats, braille/Hangul blanks, interlinear
/// annotation and tag characters. None render as themselves, so
/// keeping them only lets hostile text spoof a clean identity.
pub(crate) fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
                            | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}'
                            | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                            | '\u{110bd}' | '\u{110cd}'
                            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}'
                            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                            | '\u{ffa0}' | '\u{feff}' | '\u{fff9}'..='\u{fffc}'
                            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                            | '\u{e0000}'..='\u{e007f}'
                            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

pub(crate) fn sanitize_text(s: &str, cap: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(cap)
        .collect()
}

pub fn serialize_prefs(p: &Prefs) -> String {
    let theme = match p.theme {
        Some(ThemeChoice::Light) => "light",
        Some(ThemeChoice::Dark) => "dark",
        Some(ThemeChoice::Glass) => "glass",
        None => "",
    };
    format!(
        "# crabby-services preferences\ntheme={theme}\nfilter={}\nlocale={}\nquery={}\nselected={}\n",
        filter_name(p.filter),
        p.locale.code(),
        sanitize_text(&p.query, 200),
        // A selected id that is not a valid service id (or would
        // truncate into a different one) is dropped, not persisted.
        p.selected
            .as_deref()
            .filter(|s| crate::validate_service_id(s).is_ok())
            .unwrap_or(""),
    )
}

pub fn parse_prefs(text: &str) -> Prefs {
    let mut p = Prefs::default();
    // Exact writer grammar (proof147): `key=value` LF lines, no
    // trim repair. A padded/NBSP/CRLF line does not claim its key,
    // so it cannot mask the real line; an exact key with a padded
    // or non-writer value claims the key (first-wins anti-spoof)
    // but mints no verdict. Query is data, so its edge spaces are
    // preserved exactly as the writer emitted them.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for line in text.split('\n').take(1024) {
        if line.contains('\r') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if !matches!(k, "theme" | "filter" | "locale" | "query" | "selected") || !seen.insert(k) {
            continue;
        }
        match k {
            "theme" => {
                p.theme = match v {
                    "light" => Some(ThemeChoice::Light),
                    "dark" => Some(ThemeChoice::Dark),
                    "glass" => Some(ThemeChoice::Glass),
                    _ => None,
                }
            }
            "filter" => {
                if let Some(f) = parse_filter(v) {
                    p.filter = f;
                }
            }
            "locale" => {
                p.locale = match v {
                    "fr" => Locale::Fr,
                    "de" => Locale::De,
                    "es" => Locale::Es,
                    _ => Locale::En,
                }
            }
            "query" => p.query = sanitize_text(v, 200),
            "selected" if !v.is_empty() => {
                // Exact valid id only: a path/flag-shaped or
                // over-long value must not truncate into a
                // different service selection.
                if crate::validate_service_id(v).is_ok() {
                    p.selected = Some(v.to_string());
                }
            }
            _ => {}
        }
    }
    p
}

pub fn prefs_path() -> Option<std::path::PathBuf> {
    prefs_path_from(
        std::env::var("CRABBY_SERVICES_PREFS").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

/// Absolute paths only (proof36): a relative
/// `CRABBY_SERVICES_PREFS` resolved against cwd, so a
/// planted prefs file in the launch directory was read —
/// and save_prefs would write there. Empty is not a path.
fn prefs_path_from(env: Option<&str>, home: Option<&str>) -> Option<std::path::PathBuf> {
    if let Some(p) = env.filter(|p| !p.is_empty()) {
        let p = std::path::PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    let home = std::path::PathBuf::from(home?);
    if !home.is_absolute() {
        return None;
    }
    Some(home.join(".config/crabby-services/prefs.txt"))
}

/// Prefs files are a few hundred bytes of writer output; anything
/// past this is not ours to load or to clobber.
const PREFS_MAX_BYTES: usize = 64 * 1024;

/// Read at most `PREFS_MAX_BYTES + 1` bytes from an existing prefs
/// file (the `+1` lets callers tell "exactly at the cap" from
/// "over it" without ever loading an unbounded file). The final
/// component is never followed: `O_NOFOLLOW | O_NONBLOCK` on Unix
/// (house pattern, raw values — no libc dep) closes the
/// check-then-open race for a swapped-in symlink, and keeps a
/// swapped-in FIFO from blocking the open; the opened handle is
/// fstat-checked regular before any byte is read. Non-Unix relies
/// on the `symlink_metadata` pre-check, which narrows but does not
/// eliminate the race.
fn read_prefs_bounded(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "preferences path is not a regular file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW | O_NONBLOCK: Linux/Android vs macOS/BSD.
        // The Linux O_NONBLOCK value is O_EXCL on macOS, so
        // using it there would make a FIFO block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "preferences path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take(PREFS_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

/// Does this existing file parse as Crabby Services preferences?
/// Judged on the writer grammar, not on `parse_prefs` output: a
/// default-valued prefs file parses to `Prefs::default()` yet is
/// recognisably ours, while `foo=bar` also parses to the default
/// and is not. Every non-empty line must be the header or a known
/// key carrying a writer-shaped value, each key at most once.
fn looks_like_prefs(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if text.contains('\r') {
        return false;
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut recognised = false;
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        if line == "# crabby-services preferences" {
            if !seen.insert(line) {
                return false;
            }
            recognised = true;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return false;
        };
        if !seen.insert(k) {
            return false;
        }
        let valid = match k {
            "theme" => matches!(v, "" | "light" | "dark" | "glass"),
            "filter" => parse_filter(v).is_some(),
            "locale" => matches!(v, "en" | "fr" | "de" | "es"),
            // The writer sanitises and caps the query; a value
            // it could not have emitted is not our file.
            "query" => sanitize_text(v, 200) == v,
            "selected" => v.is_empty() || crate::validate_service_id(v).is_ok(),
            _ => false,
        };
        if !valid {
            return false;
        }
        recognised = true;
    }
    recognised
}

/// Save-side guard: an existing prefs path may only be replaced
/// when it is missing, empty, or recognisably our prefs. A
/// non-empty foreign file is refused whatever it contains — an
/// `=` in it or a size past the read cap does not make it ours —
/// and a read failure is a refusal, never a silent pass.
fn check_existing_prefs(path: &std::path::Path) -> Result<(), String> {
    let existing = match read_prefs_bounded(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "refusing to overwrite preferences path {}: {e}",
                path.display()
            ))
        }
    };
    if existing.len() > PREFS_MAX_BYTES {
        return Err(
            "refusing to overwrite an oversized file that does not look like Crabby Services preferences"
                .into(),
        );
    }
    if !existing.is_empty() && !looks_like_prefs(&existing) {
        return Err(
            "refusing to overwrite a file that does not look like Crabby Services preferences"
                .into(),
        );
    }
    Ok(())
}

/// Every existing ancestor of `path` must be a real directory,
/// not a symlink: save refused a symlinked parent chain, but
/// load read through one, so `~/.config/crabby-services -> /else`
/// supplied prefs from a directory the user never chose.
fn prefs_parent_chain_ok(path: &std::path::Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() || !md.is_dir() {
                return false;
            }
        }
    }
    true
}

pub fn load_prefs() -> Prefs {
    let Some(path) = prefs_path() else {
        return Prefs::default();
    };
    load_prefs_at(&path)
}

fn load_prefs_at(path: &std::path::Path) -> Prefs {
    if !prefs_parent_chain_ok(path) {
        return Prefs::default();
    }
    // No-follow bounded read, strict UTF-8, writer grammar:
    // a foreign/binary file with embedded writer-shaped lines
    // must not supply prefs through the tolerant parser.
    match read_prefs_bounded(path) {
        Ok(buf) if buf.len() <= PREFS_MAX_BYTES && looks_like_prefs(&buf) => {
            match std::str::from_utf8(&buf) {
                Ok(text) => parse_prefs(text),
                Err(_) => Prefs::default(),
            }
        }
        _ => Prefs::default(),
    }
}

pub fn save_prefs(p: &Prefs) -> Result<(), String> {
    let path = prefs_path().ok_or("no HOME for preferences")?;
    // Refuse a symlinked parent component chain tail: writing
    // through ~/.config/crabby-services -> elsewhere would drop
    // the prefs file (and rename over a file) in a directory the
    // user never chose. Existing parents must be real dirs.
    if let Some(parent) = path.parent() {
        if !prefs_parent_chain_ok(&path) {
            return Err("refusing to save preferences through a symlinked directory".into());
        }
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        // Re-check the whole chain after creation: an ancestor
        // swapped between the first check and create_dir_all
        // redirects where the directory (and rename) lands.
        if !prefs_parent_chain_ok(&path) {
            return Err("preferences directory is not a real directory".into());
        }
    }
    // Never rename over an existing non-regular file, and never
    // clobber a regular file that is not recognisably ours when
    // the env override points somewhere unexpected: an existing
    // non-empty file must parse as prefs, whatever it contains
    // and however large it is (bounded read, no-follow).
    check_existing_prefs(&path)?;
    // Atomic save via unique create_new temp (0600 on Unix) + fsync +
    // rename: never follows a symlink at the prefs path.
    use std::io::Write;
    let parent = path.parent().ok_or("prefs path has no parent")?;
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".prefs.tmp-{}-{nonce}-{attempt}",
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
                let write = f
                    .write_all(serialize_prefs(p).as_bytes())
                    .and_then(|_| f.sync_all());
                drop(f);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.to_string());
                }
                // Re-run the guard immediately before the rename:
                // a foreign file swapped in while the temp was
                // written must not be clobbered either.
                if let Err(e) = check_existing_prefs(&path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if !prefs_parent_chain_ok(&path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err("preferences directory is not a real directory".into());
                }
                let renamed = std::fs::rename(&tmp, &path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                });
                if renamed.is_ok() {
                    // Durable rename: fsync the directory.
                    if let Ok(dir) = std::fs::File::open(parent) {
                        let _ = dir.sync_all();
                    }
                }
                return renamed;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = e.to_string(),
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!("could not create prefs temp file: {last_err}"))
}

fn csv_field(s: &str) -> String {
    // Strip terminal-escape/control and bidi chars (keeping the
    // structural \t/\r/\n, which quoting below neutralises) so an
    // exported CSV cannot inject escapes when viewed in a terminal.
    let cleaned: String = s
        .chars()
        .filter(|c| matches!(c, '\t' | '\r' | '\n') || (!c.is_control() && !is_format_char(*c)))
        .take(4096)
        .collect();
    let s = &cleaned;
    // Formula-injection guard: spreadsheet apps execute leading
    // = + - @ as formulas, and importers may trim leading
    // whitespace (spaces, tabs, CR) first — so `" =cmd"`,
    // `"\t=cmd"` and `"\r=cmd"` are guarded like `"=cmd"`.
    // (BOM/zero-width/bidi prefixes are already stripped by the
    // cleaning above.) The same applies after a delimiter an
    // importer might split on instead of the comma — `;` in
    // semicolon-locale spreadsheets, tab in a paste, `|` in
    // pipe-delimited imports, CR/LF as a record break: `x;=cmd`
    // must not mint a formula cell when split there, so each
    // dangerous segment gets the apostrophe text marker at its
    // start, not just the field as a whole.
    let mut guarded = String::with_capacity(s.len() + 1);
    let mut segment_start = true;
    let mut rest = s.as_str();
    while !rest.is_empty() {
        if segment_start
            && rest
                .trim_start_matches(char::is_whitespace)
                .starts_with(['=', '+', '-', '@', '|'])
        {
            guarded.push('\'');
        }
        segment_start = false;
        let mut chars = rest.char_indices();
        let (_, c) = chars.next().unwrap();
        let next = chars.next().map(|(i, _)| i).unwrap_or(rest.len());
        guarded.push(c);
        if matches!(c, ',' | ';' | '\t' | '\r' | '\n' | '|') {
            segment_start = true;
        }
        rest = &rest[next..];
    }
    // RFC 4180 quoting, extended to the alternate delimiters
    // above so `;`/tab stay inside this field under those
    // importers too; leading/trailing whitespace is quoted so it
    // survives parsers that trim unquoted fields, and a bare CR
    // can never split the record.
    if guarded.contains([',', '"', '\n', '\r', ';', '\t', '|'])
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn export_csv(services: &[Service]) -> String {
    let mut out = String::from(
        "id,name,description,state,startup,load_state,active_state,sub_state,main_pid,backend,launchd_domain\n",
    );
    for s in services {
        let state = s.state.label().to_ascii_lowercase();
        let startup = s.startup.label().to_ascii_lowercase();
        let pid = s.main_pid.map(|p| p.to_string()).unwrap_or_default();
        let domain = s.launchd_domain.map(|d| d.label()).unwrap_or_default();
        let name = crate::unitfiles::redact_free_text(&s.name);
        let description = crate::unitfiles::redact_free_text(&s.description);
        let id = crate::unitfiles::redact_free_text(&s.id);
        let load_state = crate::unitfiles::redact_free_text(&s.load_state);
        let active_state = crate::unitfiles::redact_free_text(&s.active_state);
        let sub_state = crate::unitfiles::redact_free_text(&s.sub_state);
        let row: [&str; 11] = [
            &id,
            &name,
            &description,
            &state,
            &startup,
            &load_state,
            &active_state,
            &sub_state,
            &pid,
            s.backend.label(),
            &domain,
        ];
        out.push_str(
            &row.iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Unix seconds the underlying list was captured (0 = unknown);
    /// `health()` stamps computation time, AgentApi overwrites with
    /// its list capture time.
    pub captured_at: i64,
    pub counts: Counts,
    pub unknown: usize,
    pub masked: usize,
    pub verdict: String,
}

pub fn health(services: &[Service]) -> Health {
    let counts = crate::counts(services);
    let unknown = services
        .iter()
        .filter(|s| s.state == ServiceState::Unknown)
        .count();
    let masked = services
        .iter()
        .filter(|s| s.startup == Startup::Masked)
        .count();
    let verdict = if services.is_empty() {
        "no services discovered".to_string()
    } else if counts.failed > 0 {
        format!("{} failed service(s) need attention", counts.failed)
    } else if unknown > 0 {
        format!("no failures known; {unknown} service(s) have unknown state (offline listing)")
    } else if services
        .iter()
        .any(|s| matches!(s.state, ServiceState::Starting | ServiceState::Stopping))
    {
        "no failures known; some services are still starting/stopping".to_string()
    } else {
        // Not "all healthy": stopped/paused/masked services are in
        // this list too, and state alone does not prove health.
        "no failed or unknown-state services".to_string()
    };
    Health {
        captured_at: crate::now_unix_secs(),
        counts,
        unknown,
        masked,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_services;

    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: Some(ThemeChoice::Dark),
            filter: StateFilter::Failed,
            query: "ssh".into(),
            selected: Some("sshd.service".into()),
            locale: Locale::Fr,
        };
        assert_eq!(parse_prefs(&serialize_prefs(&p)), p);
        let g = parse_prefs("theme=neon\nfilter=bogus\nlocale=xx\njunk\n");
        assert_eq!(g, Prefs::default());
    }

    #[test]
    fn proof95_extended_format_set_complete() {
        // Canonical extended set (proof93/94 parity): services
        // missed Mongolian separators other than 180E, the
        // object-replacement char and tag-plane start.
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{fffc}',
            '\u{e0000}',
        ] {
            assert!(is_format_char(c), "U+{:04X} not format", c as u32);
            assert_eq!(
                sanitize_text(&format!("a{c}b"), 16),
                "ab",
                "sanitize U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn proof36_prefs_path_absolute_only() {
        assert_eq!(prefs_path_from(Some("prefs.txt"), Some("/home/u")), None);
        assert_eq!(prefs_path_from(Some(""), Some("relative")), None);
        assert!(prefs_path_from(Some("/x/prefs.txt"), None).is_some());
        assert!(prefs_path_from(None, Some("/home/u")).is_some());
    }

    #[test]
    fn csv_escapes_and_health() {
        let mut svcs = demo_services();
        svcs[0].description = "a, \"quoted\" desc".into();
        let csv = export_csv(&svcs);
        assert!(csv.starts_with("id,name,"));
        assert!(csv.contains("\"a, \"\"quoted\"\" desc\""));
        svcs[1].description = "=2+2".into();
        assert!(export_csv(&svcs).contains("'=2+2"));
        // Whitespace-prefixed formulas + embedded CR quoting.
        // Tab/CR are delimiters too, so the segment after them
        // gets its own apostrophe: a tab-split of `'\t=cmd`
        // would otherwise still mint a formula cell.
        for (evil, guarded) in [
            (" =cmd", "\"' =cmd\""),
            ("\t=cmd", "\"'\t'=cmd\""),
            ("\r=cmd", "\"'\r'=cmd\""),
        ] {
            svcs[1].description = evil.into();
            let csv = export_csv(&svcs);
            assert!(csv.contains(guarded), "{evil:?} in {csv:?}");
        }
        svcs[1].description = "a\rb".into();
        assert!(export_csv(&svcs).contains("\"a\rb\""));
        let h = health(&svcs);
        assert_eq!(h.counts.total, svcs.len());
        assert!(h.verdict.contains("failed"));
        assert_eq!(health(&[]).verdict, "no services discovered");
    }

    #[test]
    fn health_and_csv_not_false_ready() {
        let mut svcs = demo_services();
        for s in &mut svcs {
            s.state = ServiceState::Stopped;
        }
        assert!(
            !health(&svcs)
                .verdict
                .contains("all discovered services healthy"),
            "{}",
            health(&svcs).verdict
        );
        svcs[0].description = "\u{feff}=cmd".into();
        assert!(
            export_csv(&svcs).contains("'=cmd"),
            "BOM stripped, formula guarded"
        );
        svcs[0].description = "\u{1b}[31mred".into();
        assert!(!export_csv(&svcs).contains('\u{1b}'));
        let p = parse_prefs("theme=dark\ntheme=light\nquery=first\nquery=second\n");
        assert_eq!(p.theme, Some(ThemeChoice::Dark));
        assert_eq!(p.query, "first");
    }

    #[test]
    fn locales_parse_and_differ() {
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
        assert_eq!(parse_locale("de_DE"), Some(Locale::De));
        assert_eq!(parse_locale("pt"), None);
        assert_ne!(labels(Locale::Fr).running, labels(Locale::En).running);
        assert_ne!(
            labels(Locale::Es).dependencies,
            labels(Locale::De).dependencies
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_prefs_selected_and_locale_shape() {
        assert_eq!(parse_prefs("selected=../../etc\n").selected, None);
        assert_eq!(parse_prefs("selected=-evil.service\n").selected, None);
        let long = format!("selected={}.service\n", "a".repeat(300));
        assert_eq!(parse_prefs(&long).selected, None);
        assert_eq!(
            parse_prefs("selected=sshd.service\n").selected.as_deref(),
            Some("sshd.service")
        );
        let p = Prefs {
            selected: Some("../../etc".into()),
            ..Prefs::default()
        };
        assert!(serialize_prefs(&p).contains("selected=\n"));
        assert_eq!(parse_locale("en-"), None);
        assert_eq!(parse_locale("en--US"), None);
        assert_eq!(parse_locale("-en"), None);
        assert_eq!(parse_locale("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
    }

    #[test]
    fn proof49_sanitize_format_chars_and_csv_formula() {
        assert_eq!(sanitize_text("a\u{200b}b\u{2060}c\u{200e}d", 64), "abcd");
        let mut svcs = crate::demo_services();
        svcs[0].description = "\u{2060}=cmd".into();
        assert!(export_csv(&svcs).contains("'=cmd"), "{}", export_csv(&svcs));
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_sanitize_extended_invisible_and_csv() {
        // Extended invisible/format set (proof57 parity): ALM, MVS,
        // invisible operators/deprecated formats, interlinear
        // annotation, Hangul/braille blanks, Khmer inherent, tags.
        let s = "a\u{061c}b\u{180e}c\u{2061}d\u{206a}e\u{fff9}f\u{3164}g\u{ffa0}h\u{2800}i\u{17b4}j\u{e0041}k\u{00ad}l";
        assert_eq!(sanitize_text(s, 64), "abcdefghijkl");
        let mut svcs = crate::demo_services();
        svcs[0].description = "\u{061c}\u{2061}=cmd".into();
        assert!(export_csv(&svcs).contains("'=cmd"), "{}", export_csv(&svcs));
        assert_eq!(crate::sanitize_untrusted(s, 64), "abcdefghijkl");
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_extended_format_set_parity() {
        let s =
            "a\u{34f}b\u{115f}c\u{1160}d\u{2028}e\u{2029}f\u{fe0f}g\u{1bca0}h\u{1d173}i\u{e0100}j";
        assert_eq!(sanitize_text(s, 64), "abcdefghij");
        let p = parse_prefs(&format!("query={s}\n"));
        assert_eq!(p.query, "abcdefghij");
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_char('a')));
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_prefs_exact_writer_grammar_no_trim_repair() {
        // Non-canonical key lines do not claim the key; the real
        // writer-shaped line that follows still counts.
        let p = parse_prefs(
            " theme=dark\ntheme=light\n\ttheme=glass\nfilter=running\nlocale=de\nselected=dbus.service\n",
        );
        assert_eq!(p.theme, Some(ThemeChoice::Light));
        // Exact key with a padded / non-writer value claims the key
        // (first-wins anti-spoof) but mints no verdict.
        let p = parse_prefs("theme= dark\ntheme=light\nfilter= failed\nfilter=running\nlocale=fr-FR\nlocale=de\nselected= sshd.service\nselected=dbus.service\n");
        assert_eq!(p.theme, None);
        assert_eq!(p.filter, StateFilter::All);
        assert_eq!(p.locale, Locale::En);
        assert_eq!(p.selected, None);
        // Uppercase theme is not the writer spelling.
        assert_eq!(parse_prefs("theme=DARK\ntheme=light\n").theme, None);
        // CRLF is not the writer line ending; it does not claim.
        let p = parse_prefs("theme=dark\r\ntheme=light\nquery=ssh\r\nquery=dbus\n");
        assert_eq!(p.theme, Some(ThemeChoice::Light));
        assert_eq!(p.query, "dbus");
        // NBSP padding is not repaired into a key or value.
        let p = parse_prefs("\u{a0}theme=dark\ntheme=glass\n");
        assert_eq!(p.theme, Some(ThemeChoice::Glass));
        // Query is data: writer-preserved edge spaces round-trip.
        assert_eq!(parse_prefs("query= ssh \n").query, " ssh ");
        let p = Prefs {
            query: " ssh ".into(),
            ..Prefs::default()
        };
        assert_eq!(parse_prefs(&serialize_prefs(&p)).query, " ssh ");
    }

    #[test]
    fn proof147_locale_rest_segment_shape() {
        for bad in [
            "fr-FR@",
            "en_US.",
            "en_US..UTF-8",
            "en-@US",
            "en_US@euro@x",
            "en_US@euro.UTF-8",
            "en_US.UTF-8.",
            "en_US-",
            "en_US_",
        ] {
            assert_eq!(parse_locale(bad), None, "{bad}");
        }
        assert_eq!(parse_locale("en_US.UTF-8@euro"), Some(Locale::En));
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
        assert_eq!(parse_locale("de_DE"), Some(Locale::De));
        assert_eq!(parse_locale("es-419"), Some(Locale::Es));
    }
}

#[cfg(test)]
mod resume_guard_tests {
    use super::*;

    fn temp_base(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "crabby-services-bundle-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn prefs_overwrite_guard_refuses_foreign_regardless_of_equals_or_size() {
        // Writer output is recognised even when every value is
        // the default (parse_prefs alone cannot tell it from
        // garbage), and a subset of writer lines is ours too.
        assert!(looks_like_prefs(
            serialize_prefs(&Prefs::default()).as_bytes()
        ));
        assert!(looks_like_prefs(b"theme=dark\nfilter=failed\n"));
        assert!(looks_like_prefs(b"# crabby-services preferences\n"));
        // Foreign content is not prefs: an '=' does not make it
        // ours, and neither do padded/non-writer values, unknown
        // keys, duplicates, CRLF or non-UTF8.
        for foreign in [
            &b"foo=bar\n"[..],
            b"theme=neon\n",
            b"theme= dark\n",
            b"theme=dark\ntheme=light\n",
            b"theme=dark\r\n",
            b"just some text\n",
            b"\xff\xfe theme=dark\n",
            b"\n\n",
        ] {
            assert!(!looks_like_prefs(foreign), "{foreign:?}");
        }

        let base = temp_base("prefs-guard");
        let path = base.join("prefs.txt");
        // Missing and empty are replaceable.
        assert!(check_existing_prefs(&path).is_ok());
        std::fs::write(&path, b"").unwrap();
        assert!(check_existing_prefs(&path).is_ok());
        // Our own default-valued prefs are replaceable.
        std::fs::write(&path, serialize_prefs(&Prefs::default())).unwrap();
        assert!(check_existing_prefs(&path).is_ok());
        // A foreign file containing '=' is refused, intact.
        std::fs::write(&path, b"api_key=secret\n").unwrap();
        assert!(check_existing_prefs(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"api_key=secret\n");
        // Oversized is refused on a bounded read (cap + 1), not
        // loaded whole and not waved through for its size.
        std::fs::write(&path, vec![b'x'; PREFS_MAX_BYTES + 100_000]).unwrap();
        assert_eq!(
            read_prefs_bounded(&path).unwrap().len(),
            PREFS_MAX_BYTES + 1
        );
        assert!(check_existing_prefs(&path).is_err());
        // Non-regular is refused.
        assert!(check_existing_prefs(&base).is_err());
        assert!(read_prefs_bounded(&base).is_err());
        #[cfg(unix)]
        {
            // A symlinked prefs path is never read through, even
            // when the target is genuine prefs.
            let target = base.join("real-prefs.txt");
            std::fs::write(&target, serialize_prefs(&Prefs::default())).unwrap();
            let link = base.join("link-prefs.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(read_prefs_bounded(&link).is_err());
            assert!(check_existing_prefs(&link).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn csv_quotes_semicolon_tab_and_guards_formula_after_delimiters() {
        let mut svcs = crate::demo_services();
        // ';' and tab stay inside the field under alternate
        // delimiter importers.
        svcs[0].description = "a;b".into();
        assert!(
            export_csv(&svcs).contains("\"a;b\""),
            "{}",
            export_csv(&svcs)
        );
        svcs[0].description = "a\tb".into();
        assert!(
            export_csv(&svcs).contains("\"a\tb\""),
            "{}",
            export_csv(&svcs)
        );
        // A formula after a delimiter gets the apostrophe marker
        // at its segment start, so splitting there cannot mint
        // a formula cell.
        for (evil, guarded) in [
            ("x;=cmd", "\"x;'=cmd\""),
            ("x; =cmd", "\"x;' =cmd\""),
            ("x\t+cmd", "\"x\t'+cmd\""),
            ("x,@cmd", "\"x,'@cmd\""),
            ("x\n-cmd", "\"x\n'-cmd\""),
            ("x|=cmd", "\"x|'=cmd\""),
        ] {
            svcs[0].description = evil.into();
            let csv = export_csv(&svcs);
            assert!(csv.contains(guarded), "{evil:?} in {csv:?}");
        }
        // Ordinary delimiter text is quoted but not apostrophised.
        svcs[0].description = "a; b".into();
        let csv = export_csv(&svcs);
        assert!(csv.contains("\"a; b\"") && !csv.contains("';"), "{csv:?}");
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    #[test]
    fn prefs_load_refuses_foreign_and_binary() {
        let base =
            std::env::temp_dir().join(format!("crabby-services5-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("prefs.txt");
        std::fs::write(&path, "theme=dark\nforeign=1\n").unwrap();
        assert_eq!(load_prefs_at(&path), Prefs::default());
        std::fs::write(&path, b"# crabby-services preferences\ntheme=dark\n\xff\n").unwrap();
        assert_eq!(load_prefs_at(&path), Prefs::default());
        std::fs::write(&path, "# crabby-services preferences\ntheme=dark\n").unwrap();
        assert_eq!(load_prefs_at(&path).theme, Some(ThemeChoice::Dark));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn prefs_load_refuses_symlinked_parent() {
        let base = std::env::temp_dir().join(format!(
            "crabby-services5-prefs-link-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(
            real.join("prefs.txt"),
            "# crabby-services preferences\ntheme=dark\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
        assert_eq!(
            load_prefs_at(&base.join("link/prefs.txt")),
            Prefs::default()
        );
        assert!(!prefs_parent_chain_ok(&base.join("link/prefs.txt")));
        let _ = std::fs::remove_dir_all(&base);
    }
}
