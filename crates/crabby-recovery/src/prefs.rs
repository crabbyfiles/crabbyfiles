//! Persisted Recovery preferences: theme, last section, locale.
//! Plain key=value under the per-user state dir; corruption in
//! one line never loses the rest, unknown keys are ignored.

use std::path::PathBuf;

use crate::i18n::Locale;
use crate::{Section, ThemeChoice};

#[derive(Clone, PartialEq, Eq)]
pub struct Prefs {
    pub theme: ThemeChoice,
    pub section: Section,
    pub locale: Locale,
    /// Unknown `key=value` lines from a newer/other writer,
    /// preserved verbatim (bounded, safe spelling only) so a
    /// save by this build never silently drops them.
    pub extra: Vec<String>,
}

impl std::fmt::Debug for Prefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Extra lines are preserved verbatim for round-trip
        // and can carry secret values (token=...): Debug
        // shows keys only, never values.
        let mut extra: Vec<String> = self
            .extra
            .iter()
            .take(64)
            .map(|line| match line.split_once('=') {
                Some((k, _)) => format!("{}=[redacted]", k.chars().take(64).collect::<String>()),
                None => "[redacted]".to_string(),
            })
            .collect();
        if self.extra.len() > 64 {
            extra.push("...[truncated]".to_string());
        }
        f.debug_struct("Prefs")
            .field("theme", &self.theme)
            .field("section", &self.section)
            .field("locale", &self.locale)
            .field("extra", &extra)
            .finish()
    }
}

/// A preserved unknown-key line: bounded, plainly spelled,
/// and not a spelling of a known key.
fn valid_extra_line(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once('=')?;
    let key_ok = !k.is_empty()
        && k.len() <= 64
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !matches!(
            k.to_ascii_lowercase().as_str(),
            "theme" | "section" | "locale"
        );
    let value_ok = v.len() <= 512
        && v.chars()
            .all(|c| !c.is_control() && !crate::is_format_char(c));
    (key_ok && value_ok).then_some((k, v))
}

/// Identity of a possibly-malformed key spelling for
/// ambiguity purposes: padding/BOM stripped, case folded.
/// `Theme`, ` theme` and `future ` name the same key as
/// their canonical spelling, so they poison it instead of
/// being ignored beside a canonical line. Returns None for
/// spellings that name no plausible key at all.
fn normalized_key(k: &str) -> Option<String> {
    let trimmed = k.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: ThemeChoice::Glass,
            section: Section::Points,
            locale: Locale::En,
            extra: Vec::new(),
        }
    }
}

impl Prefs {
    pub fn parse(text: &str) -> Prefs {
        let mut p = Prefs::default();
        if text.len() > 64 * 1024 {
            return p;
        }
        // No BOM repair: serialize() never emits one, so a
        // BOM-prefixed first line is not a writer line and
        // must not be stripped into an applied key.
        // A duplicated key with conflicting (or valid-then-
        // invalid) values is ambiguous evidence: that key
        // falls back to its default instead of last-wins.
        // Identical duplicates are not a conflict.
        fn fold<T: PartialEq + Copy>(
            slot: &mut T,
            seen: &mut Option<Option<T>>,
            parsed: Option<T>,
            default: T,
        ) {
            match seen {
                None => {
                    *seen = Some(parsed);
                    if let Some(v) = parsed {
                        *slot = v;
                    }
                }
                Some(first) if *first == parsed => {}
                Some(_) => *slot = default,
            }
        }
        let (mut theme_seen, mut section_seen, mut locale_seen) = (None, None, None);
        // HashSet, not Vec: a crafted 64 KiB prefs file of
        // minimal distinct poisoned keys otherwise makes
        // every contains() scan quadratic in key count.
        let mut extra_conflicted: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // A malformed/case-variant/bare spelling of a key is
        // ambiguous evidence for that key: it poisons the
        // key to its default (known) or drops it (unknown),
        // instead of being ignored beside a canonical line
        // that then wins unopposed. Some(None) is the poison
        // sentinel fold() conflicts every later value with.
        macro_rules! poison_key {
            ($norm:ident) => {
                match $norm.as_str() {
                    "theme" => {
                        p.theme = ThemeChoice::Glass;
                        theme_seen = Some(None);
                    }
                    "section" => {
                        p.section = Section::Points;
                        section_seen = Some(None);
                    }
                    "locale" => {
                        p.locale = Locale::En;
                        locale_seen = Some(None);
                    }
                    _ => {
                        if let Some(pos) = p.extra.iter().position(|l| {
                            l.split_once('=').map(|(ek, _)| ek.to_ascii_lowercase())
                                == Some($norm.clone())
                        }) {
                            p.extra.remove(pos);
                        }
                        extra_conflicted.insert($norm.clone());
                    }
                }
            };
        }
        // Exact writer spelling `key=value` per line: trim()
        // (and lines() eating CR) repaired padded/NBSP/CRLF
        // spellings into applied preferences. split('\n')
        // keeps a CR in the value, where it fails to parse.
        for line in text.split('\n') {
            let Some((k, v)) = line.split_once('=') else {
                if let Some(norm) = normalized_key(line) {
                    poison_key!(norm);
                }
                continue;
            };
            // Exact writer values only: CLI/env leniency
            // (parse_theme/Section::parse case-folding and
            // restore/boot aliases, Locale::parse region/
            // codeset spellings) must not repair persisted
            // values serialize() never emits.
            match (k, v) {
                ("theme", v) => fold(
                    &mut p.theme,
                    &mut theme_seen,
                    match v {
                        "light" => Some(ThemeChoice::Light),
                        "dark" => Some(ThemeChoice::Dark),
                        "glass" => Some(ThemeChoice::Glass),
                        _ => None,
                    },
                    ThemeChoice::Glass,
                ),
                ("section", v) => fold(
                    &mut p.section,
                    &mut section_seen,
                    match v {
                        "points" => Some(Section::Points),
                        "backup" => Some(Section::Backup),
                        "startup" => Some(Section::Startup),
                        "reset" => Some(Section::Reset),
                        "drive" => Some(Section::Drive),
                        _ => None,
                    },
                    Section::Points,
                ),
                ("locale", v) => fold(
                    &mut p.locale,
                    &mut locale_seen,
                    match v {
                        "en" => Some(Locale::En),
                        "fr" => Some(Locale::Fr),
                        "de" => Some(Locale::De),
                        "es" => Some(Locale::Es),
                        _ => None,
                    },
                    Locale::En,
                ),
                _ => {
                    // Preserve unknown keys for round-trip, but
                    // only a bounded, plainly-spelled line: a
                    // hostile prefs file must not make save()
                    // write back control/format characters or
                    // unbounded lines. Anything else naming a
                    // plausible key poisons that key.
                    // Unknown-key identity is case-folded:
                    // Future=1 beside future=2 is one ambiguous
                    // key, not two preserved lines a future
                    // case-insensitive reader could split on.
                    if let Some((ek, _)) = valid_extra_line(line) {
                        let norm = ek.to_ascii_lowercase();
                        if extra_conflicted.contains(&norm) {
                            // Poisoned earlier; stays dropped.
                        } else if let Some(pos) = p.extra.iter().position(|l| {
                            l.split_once('=').map(|(x, _)| x.to_ascii_lowercase())
                                == Some(norm.clone())
                        }) {
                            if p.extra[pos] != line {
                                p.extra.remove(pos);
                                extra_conflicted.insert(norm);
                            }
                        } else if p.extra.len() < 64
                            && p.extra.iter().map(|l| l.len()).sum::<usize>() + line.len()
                                <= 16 * 1024
                        {
                            p.extra.push(line.to_string());
                        }
                    } else if let Some(norm) = normalized_key(k) {
                        poison_key!(norm);
                    }
                }
            }
        }
        p
    }

    pub fn serialize(&self) -> String {
        let theme = match self.theme {
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::Glass => "glass",
        };
        let section = match self.section {
            Section::Points => "points",
            Section::Backup => "backup",
            Section::Startup => "startup",
            Section::Reset => "reset",
            Section::Drive => "drive",
        };
        let mut out = format!(
            "theme={theme}\nsection={section}\nlocale={}\n",
            self.locale.code()
        );
        // Re-validate extras at write time: a programmatically
        // built Prefs must not inject extra lines (in
        // particular a second theme=/section=/locale= line),
        // and ambiguous duplicates drop both spellings
        // instead of first-wins. Identity is case-folded and
        // an invalid/malformed spelling poisons its key,
        // exactly as in parse(). Examination is capped so a
        // huge programmatic vec cannot make serialize scan
        // unboundedly; at most 64 lines / 16 KiB are written,
        // the same caps parse() admits (round-trip stable).
        // Index map + poisoned set: linear scans over both
        // were quadratic in the examined-entry count.
        let mut seen: Vec<(String, &str)> = Vec::new();
        let mut seen_index: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in self.extra.iter().take(4096) {
            if let Some((k, _)) = valid_extra_line(line) {
                let norm = k.to_ascii_lowercase();
                let existing = seen_index.get(&norm).map(|&i| seen[i].1);
                match existing {
                    Some(first) if first != line.as_str() => {
                        poisoned.insert(norm);
                    }
                    Some(_) => {}
                    None => {
                        seen_index.insert(norm.clone(), seen.len());
                        seen.push((norm, line.as_str()));
                    }
                }
            } else {
                let key_part = line.split_once('=').map(|(k, _)| k).unwrap_or(line);
                if let Some(norm) = normalized_key(key_part) {
                    poisoned.insert(norm);
                }
            }
        }
        let mut written = 0usize;
        let mut extra_bytes = 0usize;
        for (norm, line) in &seen {
            if written >= 64 || poisoned.contains(norm) {
                continue;
            }
            if extra_bytes + line.len() > 16 * 1024 {
                continue;
            }
            extra_bytes += line.len();
            written += 1;
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn path() -> Option<PathBuf> {
        Self::resolve_path(
            std::env::var_os("CRABBY_RECOVERY_PREFS"),
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("HOME"),
        )
    }

    /// Absolute paths only: a relative override or HOME would
    /// resolve under the session cwd, so prefs would be read
    /// from and written to whatever directory the app happened
    /// to launch in.
    fn resolve_path(
        env_prefs: Option<std::ffi::OsString>,
        xdg_state: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
    ) -> Option<PathBuf> {
        // Absolute and traversal-free: a '..' component would
        // let the resolved prefs land outside the named tree
        // (and alias past the symlink-component check).
        // Caps apply to the final joined path, so bases
        // reserve room for the components appended below;
        // a base must also name a real directory (XDG or
        // HOME of "/" would create state in the root).
        let usable = |p: &PathBuf, max_components: usize, max_len: usize| {
            // Length/component caps: an env path with tens
            // of thousands of components must not become a
            // huge mkdirat tree on save.
            p.as_os_str().len() <= max_len
                && p.components().count() <= max_components
                && p.is_absolute()
                && p.components()
                    .any(|c| matches!(c, std::path::Component::Normal(_)))
                && !p.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                && !p
                    .to_string_lossy()
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
        };
        if let Some(p) = env_prefs.map(PathBuf::from) {
            // An explicit override that is relative refuses
            // outright instead of silently writing the default
            // location the caller did not name. It must also
            // name a prefs.txt file: save rename-replaces its
            // target, so an env pointing at a config/autostart
            // file would overwrite it on window close.
            // Exact suffix, as the final component: not
            // `notprefs.txt`, `prefs.txt.bak`, `PREFS.TXT`, a
            // trailing `/.` (CurDir, refused by usable: it
            // would make save create a prefs.txt *directory*
            // and write inside it), or a bare `/prefs.txt` in
            // the root directory.
            // Raw spelling too: components() normalizes `.`
            // away, so `/x/prefs.txt/.` would otherwise pass.
            let raw_ok = p
                .to_str()
                .map(|s| {
                    (s.ends_with("/prefs.txt") || s.ends_with("\\prefs.txt"))
                        && !s.contains("/./")
                        && !s.contains("\\.\\")
                })
                .unwrap_or(false);
            let named_prefs = raw_ok
                && p.file_name().map(|n| n == "prefs.txt").unwrap_or(false)
                && p.parent()
                    .map(|parent| {
                        parent
                            .components()
                            .any(|c| matches!(c, std::path::Component::Normal(_)))
                    })
                    .unwrap_or(false);
            return if usable(&p, 64, 4096) && named_prefs {
                Some(p)
            } else {
                None
            };
        }
        let base = xdg_state
            .map(PathBuf::from)
            .filter(|p| usable(p, 62, 4096 - 32))
            .or_else(|| {
                home.map(PathBuf::from)
                    .filter(|p| usable(p, 60, 4096 - 64))
                    .map(|h| h.join(".local/state"))
            })?;
        Some(base.join("crabby-recovery").join("prefs.txt"))
    }

    pub fn load() -> Prefs {
        let Some(path) = Self::path() else {
            return Prefs::default();
        };
        Self::load_from(&path)
    }

    #[allow(unreachable_code)]
    fn load_from(path: &std::path::Path) -> Prefs {
        use std::io::Read;
        // Parity with save: a relative/traversing path or a
        // symlinked parent component is never read through.
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Prefs::default();
        }
        // Fd-relative load (Linux/Android/macOS): parent
        // components are pinned by fd, so a component swapped
        // for a symlink after any check cannot redirect the
        // read. Path-based fallback elsewhere.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            return fdio::load(path);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        if let Some(parent) = path.parent() {
            if check_parent_components(parent).is_err() {
                return Prefs::default();
            }
        }
        // Bounded load: an oversized or non-UTF8 prefs file is
        // ignored (defaults), never read whole into memory. A
        // symlinked prefs file is not read through (save
        // refuses it too, so load must not trust a target
        // save would never write), and a fifo at the
        // prefs path refuses instead of blocking on open.
        // Defaults cover every refusal.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
            // Linux/Android vs macOS/BSD, as in crabby-login.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x0004;
            options.custom_flags(flags);
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            // Final parent dir: ours and not group/world
            // writable, or another local user controls what
            // we read. (Ancestors like /tmp are not ours to
            // judge; the fd path pins them against swaps.)
            match std::fs::metadata(parent) {
                Ok(m) if m.is_dir() && owner_mode_ok(&m) => {}
                _ => return Prefs::default(),
            }
        }
        let Ok(file) = options.open(path) else {
            return Prefs::default();
        };
        let Ok(meta) = file.metadata() else {
            return Prefs::default();
        };
        if !meta.is_file() {
            return Prefs::default();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 || !owner_mode_ok(&meta) {
                return Prefs::default();
            }
        }
        let mut buf = Vec::new();
        if file.take(64 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 {
            return Prefs::default();
        }
        String::from_utf8(buf)
            .map(|t| Prefs::parse(&t))
            .unwrap_or_default()
    }

    /// Best-effort save; failure is reported, never fatal.
    /// Atomic: unique create_new temp (0600 on Unix) + fsync +
    /// rename, so a crash cannot leave a torn file. An
    /// existing destination that is not a plain, singly-linked,
    /// own, non-world-writable regular file (symlink,
    /// fifo, directory, hardlink, foreign-owned) refuses
    /// outright instead of being rename-replaced. A
    /// symlinked or non-directory component of the parent path
    /// refuses before anything is created: rename would
    /// otherwise land the prefs inside the link target.
    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no state directory available")?;
        self.save_to(&path)
    }

    /// Unknown keys already on disk survive a save even when
    /// this Prefs was built fresh (not loaded): merge the
    /// existing file's preserved lines into what is written.
    fn with_existing_extras(&self, path: &std::path::Path) -> Prefs {
        let mut merged = self.clone();
        // Identity is case-folded, and the 64 cap counts
        // distinct valid self keys: 64 invalid/duplicate
        // programmatic extras must not crowd out every
        // preserved on-disk key.
        let self_keys: Vec<String> = self
            .extra
            .iter()
            .take(4096)
            .filter_map(|l| normalized_key(l.split_once('=').map(|(k, _)| k).unwrap_or(l)))
            .collect();
        let mut valid_keys: Vec<String> = Vec::new();
        for line in self.extra.iter().take(4096) {
            if let Some((k, _)) = valid_extra_line(line) {
                let norm = k.to_ascii_lowercase();
                if !valid_keys.contains(&norm) {
                    valid_keys.push(norm);
                }
            }
        }
        let mut merged_count = valid_keys.len();
        for line in Self::load_from(path).extra {
            let Some((k, _)) = valid_extra_line(&line) else {
                continue;
            };
            let norm = k.to_ascii_lowercase();
            if !self_keys.contains(&norm) && merged_count < 64 {
                merged_count += 1;
                merged.extra.push(line);
            }
        }
        merged
    }

    #[allow(unreachable_code, unused_variables)]
    fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err("prefs path is not absolute".to_string());
        }
        let parent = path.parent().ok_or("prefs path has no parent")?;
        // Oversized/non-UTF8 existing prefs are another
        // writer's data load() could not read: refuse to
        // rename-replace (destroy) them on save.
        if let Ok(md) = std::fs::symlink_metadata(path) {
            if md.is_file() && !md.file_type().is_symlink() {
                use std::io::Read;
                // O_NOFOLLOW|O_NONBLOCK: a file swapped for a
                // symlink/FIFO after the metadata check must
                // refuse, never block or be read through.
                let mut options = std::fs::OpenOptions::new();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    let flags = 0o400000 | 0o4000;
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    let flags = 0x0100 | 0x0004;
                    options.custom_flags(flags);
                }
                let opened = options.open(path).and_then(|f| {
                    if !f.metadata()?.is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "not a regular file",
                        ));
                    }
                    let mut buf = Vec::new();
                    f.take(64 * 1024 + 1).read_to_end(&mut buf)?;
                    Ok(buf)
                });
                match opened {
                    Ok(buf) if buf.len() > 64 * 1024 || std::str::from_utf8(&buf).is_err() => {
                        return Err(
                            "existing prefs file is oversized or not UTF-8; refusing to overwrite it"
                                .to_string(),
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return Err(format!(
                            "existing prefs file is unreadable ({e}); refusing to overwrite it"
                        ));
                    }
                }
            }
        }
        // Fd-relative save: temp creation and rename happen
        // inside the pinned parent directory (renameat), so a
        // parent component swapped after a check cannot
        // redirect the write into a link target.
        let merged = self.with_existing_extras(path);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            return fdio::save(path, &merged.serialize());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        check_parent_components(parent)?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        // Re-check after creation: a component swapped for a
        // symlink between the preflight and mkdir must not
        // redirect the temp+rename either.
        check_parent_components(parent)?;
        #[cfg(unix)]
        {
            let dir_meta = std::fs::metadata(parent).map_err(|e| e.to_string())?;
            if !dir_meta.is_dir() || !owner_mode_ok(&dir_meta) {
                return Err("prefs directory is foreign-owned or world-writable".to_string());
            }
        }
        // Refuse a non-regular / foreign destination before
        // creating anything; rename must not replace it.
        match std::fs::symlink_metadata(path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err("refusing non-regular prefs destination".to_string());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if md.nlink() != 1 || !owner_mode_ok(&md) {
                        return Err(
                            "refusing hard-linked, foreign-owned or world-writable prefs destination"
                                .to_string(),
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot inspect prefs destination: {e}")),
        }
        let mut attempt = 0u32;
        let (tmp, mut file) = loop {
            let cand = parent.join(format!(".prefs.txt.tmp-{}-{attempt}", std::process::id()));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&cand) {
                Ok(f) => break (cand, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        let result = (|| -> Result<(), String> {
            file.write_all(merged.serialize().as_bytes())
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);
            std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
            // Fsync the parent so the rename itself is durable.
            #[cfg(unix)]
            {
                let dir = std::fs::File::open(parent).map_err(|e| e.to_string())?;
                dir.sync_all().map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

/// Owner/mode gate for the prefs file and its final parent
/// directory: owned by our effective uid and not world-writable.
/// (Group-writable is a common umask-002 default and
/// readable-by-others is tolerated for compatibility;
/// world-writable is an integrity hole
/// another local user could use to steer this app. New files
/// are still created 0600, new dirs 0700.)
#[cfg(unix)]
fn owner_mode_ok(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    meta.uid() == unsafe { geteuid() } && meta.mode() & 0o002 == 0
}

/// Fd-relative prefs IO (house pattern from crabby-lock):
/// parent components opened relative to a pinned fd with
/// O_NOFOLLOW|O_DIRECTORY, temp created O_EXCL in the pinned
/// dir, renameat over the prefs name. No check-then-use by
/// path. openat/mkdirat/renameat/unlinkat are libc OS-API
/// declarations; no new dep.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod fdio {
    use super::Prefs;
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path, PathBuf};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0o100;
        pub const O_EXCL: i32 = 0o200;
        pub const O_NONBLOCK: i32 = 0o4000;
        pub const O_DIRECTORY: i32 = 0o200_000;
        pub const O_NOFOLLOW: i32 = 0o400_000;
        pub const O_CLOEXEC: i32 = 0o2_000_000;
    }
    #[cfg(target_os = "macos")]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0x200;
        pub const O_EXCL: i32 = 0x800;
        pub const O_NONBLOCK: i32 = 0x4;
        pub const O_DIRECTORY: i32 = 0x10_0000;
        pub const O_NOFOLLOW: i32 = 0x100;
        pub const O_CLOEXEC: i32 = 0x100_0000;
    }
    use flags::*;

    extern "C" {
        fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32) -> i32;
        fn fchmodat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32, flags: i32) -> i32;
        fn renameat(
            olddirfd: i32,
            oldpath: *const std::ffi::c_char,
            newdirfd: i32,
            newpath: *const std::ffi::c_char,
        ) -> i32;
        fn unlinkat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32) -> i32;
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "prefs path contains NUL"))
    }

    fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let cname = c_name(name)?;
        // SAFETY: cname valid for the call; dir is a live fd.
        let fd = unsafe { openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            // ELOOP from O_NOFOLLOW: name it for callers/tests.
            if matches!(e.raw_os_error(), Some(40) | Some(62)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "prefs directory component is a symlink",
                ));
            }
            return Err(e);
        }
        // SAFETY: fd just returned by openat, owned by nobody else.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn canonical_macos_parent(parent: &Path) -> PathBuf {
        if cfg!(target_os = "macos") {
            for (link, target) in [
                ("/tmp", "/private/tmp"),
                ("/var", "/private/var"),
                ("/etc", "/private/etc"),
            ] {
                if let Ok(rest) = parent.strip_prefix(link) {
                    return Path::new(target).join(rest);
                }
            }
        }
        parent.to_path_buf()
    }

    /// Gate for fchmodat-by-name: only a plain directory
    /// we own (and, for the stranded-dir repair, only a
    /// mode-000 one) may be chmodded. Without this, any
    /// EACCES component -- an intentionally read-only or
    /// setgid shared dir -- would be rewritten to 0700,
    /// and a component swapped for a symlink would chmod
    /// its target. The metadata lookup is by path, so a
    /// swap between gate and fchmodat in a writable parent
    /// remains a named residual race; the gate removes the
    /// non-race cases.
    fn own_dir(path: &Path, mode_zero_only: bool) -> bool {
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                m.is_dir()
                    && !m.file_type().is_symlink()
                    && super::owner_mode_ok(&m)
                    && (!mode_zero_only || m.mode() & 0o777 == 0)
            }
            Err(_) => false,
        }
    }

    fn open_parent(parent: &Path, create: bool) -> io::Result<File> {
        let parent = canonical_macos_parent(parent);
        let mut cur = File::open("/")?;
        let mut cur_path = PathBuf::from("/");
        for comp in parent.components() {
            let name = match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "prefs path component refused",
                    ))
                }
            };
            let mut created = false;
            if create {
                let cname = c_name(name)?;
                // SAFETY: as open_at; EEXIST verified by the
                // no-follow open below.
                let rc = unsafe { mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o700) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(17) {
                        return Err(err);
                    }
                } else {
                    created = true;
                }
            }
            let prev = cur.try_clone()?;
            let candidate = cur_path.join(name);
            if created {
                if !own_dir(&candidate, false) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "prefs directory component changed during creation",
                    ));
                }
                // mkdirat mode is umask-masked: under
                // umask 0700/0777 the new dir is mode 000
                // and opening it would fail before any
                // corrective chmod, stranding it forever.
                // fchmodat through the pinned parent first.
                let cname = c_name(name)?;
                // SAFETY: parent fd pinned, name validated.
                let rc = unsafe { fchmodat(prev.as_raw_fd(), cname.as_ptr(), 0o700, 0) };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            cur = match open_at(
                &cur,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            ) {
                Ok(dir) => dir,
                Err(e) if e.raw_os_error() == Some(13) => {
                    // Mode-000 directory stranded by an
                    // earlier restrictive-umask save: repair
                    // through the pinned parent (fails for
                    // foreign-owned dirs) and retry once.
                    // Only a mode-000 dir we own qualifies:
                    // other EACCES causes keep their mode.
                    if !own_dir(&candidate, true) {
                        return Err(e);
                    }
                    let cname = c_name(name)?;
                    // SAFETY: as above.
                    let rc = unsafe { fchmodat(prev.as_raw_fd(), cname.as_ptr(), 0o700, 0) };
                    if rc != 0 {
                        return Err(e);
                    }
                    open_at(
                        &prev,
                        name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                        0,
                    )?
                }
                Err(e) => {
                    // Linux reports ENOTDIR for
                    // O_DIRECTORY|O_NOFOLLOW on a symlink.
                    return Err(if e.raw_os_error() == Some(20) {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "prefs directory component is a symlink",
                        )
                    } else {
                        e
                    });
                }
            };
            cur_path = candidate;
            if created {
                // mkdirat mode is umask-masked; guarantee
                // 0700 on the directory we just created, and
                // fsync the parent so the new directory entry
                // itself is durable.
                use std::os::unix::fs::PermissionsExt;
                cur.set_permissions(std::fs::Permissions::from_mode(0o700))?;
                prev.sync_all()?;
            }
        }
        Ok(cur)
    }

    pub fn load(path: &Path) -> Prefs {
        let (Some(parent), Some(file)) = (path.parent(), path.file_name()) else {
            return Prefs::default();
        };
        let Ok(dir) = open_parent(parent, false) else {
            return Prefs::default();
        };
        // Final parent dir owner/mode, judged on the pinned fd.
        match dir.metadata() {
            Ok(m) if m.is_dir() && super::owner_mode_ok(&m) => {}
            _ => return Prefs::default(),
        }
        let Ok(handle) = open_at(
            &dir,
            file,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) else {
            return Prefs::default();
        };
        let Ok(meta) = handle.metadata() else {
            return Prefs::default();
        };
        if !meta.is_file() || meta.nlink() != 1 || !super::owner_mode_ok(&meta) {
            return Prefs::default();
        }
        let mut buf = Vec::new();
        if (&handle).take(64 * 1024 + 1).read_to_end(&mut buf).is_err()
            || buf.len() > 64 * 1024
            || buf.len() as u64 != meta.len()
        {
            return Prefs::default();
        }
        String::from_utf8(buf)
            .map(|t| Prefs::parse(&t))
            .unwrap_or_default()
    }

    pub fn save(path: &Path, text: &str) -> Result<(), String> {
        let (parent, file) = match (path.parent(), path.file_name()) {
            (Some(p), Some(f)) => (p, f),
            _ => return Err("prefs path has no file name".into()),
        };
        let dir = open_parent(parent, true).map_err(|e| e.to_string())?;
        match dir.metadata() {
            Ok(m) if m.is_dir() && super::owner_mode_ok(&m) => {}
            _ => return Err("prefs directory is foreign-owned or world-writable".into()),
        }
        // Refuse a non-regular / foreign destination before
        // creating the temp: rename must not replace a
        // symlink, fifo, directory, hardlink or another
        // user's file. O_NOFOLLOW makes a symlink fail the
        // open; O_NONBLOCK keeps a fifo from hanging it.
        // (A swap between this check and renameat can still
        // be replaced, never followed: named residual race.)
        match open_at(
            &dir,
            file,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(handle) => {
                let meta = handle.metadata().map_err(|e| e.to_string())?;
                if !meta.is_file() {
                    return Err("refusing non-regular prefs destination".into());
                }
                if meta.nlink() != 1 || !super::owner_mode_ok(&meta) {
                    return Err(
                        "refusing hard-linked, foreign-owned or world-writable prefs destination"
                            .into(),
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "refusing non-regular or unreadable prefs destination: {e}"
                ))
            }
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0..16u32 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(
                ".prefs.txt.tmp-{}-{nonce}-{seq}-{attempt}",
                std::process::id()
            );
            let tmp = OsStr::new(&tmp_name);
            match open_at(
                &dir,
                tmp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600,
            ) {
                Ok(mut handle) => {
                    // Guarantee 0600 regardless of umask
                    // (open mode is masked by it; umask 0777
                    // would otherwise save an unreadable file
                    // and report success).
                    use std::os::unix::fs::PermissionsExt;
                    let result = handle
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .and_then(|()| handle.write_all(text.as_bytes()))
                        .and_then(|()| handle.sync_all());
                    drop(handle);
                    let result = result.and_then(|()| {
                        let c_tmp = c_name(tmp)?;
                        let c_file = c_name(file)?;
                        // SAFETY: valid names; pinned dir fd.
                        let rc = unsafe {
                            renameat(
                                dir.as_raw_fd(),
                                c_tmp.as_ptr(),
                                dir.as_raw_fd(),
                                c_file.as_ptr(),
                            )
                        };
                        if rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        dir.sync_all()
                    });
                    if let Err(e) = result {
                        if let Ok(c_tmp) = c_name(tmp) {
                            // SAFETY: unlinkat in pinned dir
                            // names only our temp entry.
                            unsafe { unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
                        }
                        return Err(e.to_string());
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("temp prefs file exists".into())
    }
}

/// Every existing component of `parent` must be a plain
/// directory. macOS's own /tmp, /var and /etc links to their
/// canonical /private targets are exempt so state under a
/// runner temp dir keeps working.
fn check_parent_components(parent: &std::path::Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue; // not created yet; create_dir_all makes it
        };
        if md.file_type().is_symlink() {
            if is_macos_canonical_link(&cur) {
                continue;
            }
            return Err(format!(
                "prefs directory component is a symlink: {}",
                cur.display()
            ));
        }
        if !md.is_dir() {
            return Err(format!(
                "prefs directory component is not a directory: {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

fn is_macos_canonical_link(path: &std::path::Path) -> bool {
    // macOS only: on Linux a planted /tmp -> private/tmp link is
    // exactly the symlink escape this check exists to refuse.
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/tmp"), Some("private/tmp"))
            | (Some("/var"), Some("private/var"))
            | (Some("/etc"), Some("private/etc"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefs_roundtrip_and_corruption() {
        let p = Prefs {
            theme: ThemeChoice::Dark,
            section: Section::Drive,
            locale: Locale::Fr,
            extra: vec!["future=1".to_string()],
        };
        assert_eq!(Prefs::parse(&p.serialize()), p);
        let messy = "theme=dark\ngarbage line\nsection=nope\nlocale=de\nfuture=1\n";
        let q = Prefs::parse(messy);
        assert_eq!(q.theme, ThemeChoice::Dark);
        assert_eq!(q.section, Section::Points);
        assert_eq!(q.locale, Locale::De);
        // proof158: a BOM is not stripped into a writer key.
        assert_eq!(
            Prefs::parse("\u{feff}theme=dark\n").theme,
            ThemeChoice::Glass
        );
    }

    #[test]
    fn resolve_path_absolute_only() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        #[cfg(not(windows))]
        let (abs, home) = ("/abs/prefs.txt", "/home/u");
        #[cfg(windows)]
        let (abs, home) = (r"C:\abs\prefs.txt", r"C:\home\u");
        // Relative override and relative HOME are ignored, never
        // resolved under the session cwd.
        assert_eq!(
            Prefs::resolve_path(os("rel/prefs.txt"), None, os("relhome")),
            None
        );
        assert_eq!(
            Prefs::resolve_path(os(abs), None, None),
            Some(PathBuf::from(abs))
        );
        assert_eq!(
            Prefs::resolve_path(None, os("relstate"), os(home)),
            Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("crabby-recovery")
                    .join("prefs.txt")
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_dir() {
        let base =
            std::env::temp_dir().join(format!("crabby-recovery-prefs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "keep").unwrap();
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby-recovery")).unwrap();
        let p = Prefs::default();
        let err = p
            .save_to(&state.join("crabby-recovery").join("prefs.txt"))
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Nothing written through the link.
        assert!(!victim.join("prefs.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep"
        );
        // A symlinked prefs file itself refuses on save: it
        // is neither followed nor rename-replaced.
        let plain = base.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::os::unix::fs::symlink(victim.join("keep.txt"), plain.join("prefs.txt")).unwrap();
        assert!(p.save_to(&plain.join("prefs.txt")).is_err());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep"
        );
        assert!(std::fs::symlink_metadata(plain.join("prefs.txt"))
            .unwrap()
            .file_type()
            .is_symlink());
        // A plain destination in a plain parent saves fine.
        std::fs::remove_file(plain.join("prefs.txt")).unwrap();
        p.save_to(&plain.join("prefs.txt")).unwrap();
        assert_eq!(
            Prefs::parse(&std::fs::read_to_string(plain.join("prefs.txt")).unwrap()),
            p
        );
        // Relative destination refuses outright.
        assert!(p.save_to(std::path::Path::new("rel/prefs.txt")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlinked_and_fifo_prefs() {
        let base =
            std::env::temp_dir().join(format!("crabby-recovery-prefs-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Marked prefs at the link target: load must not trust
        // a target save would never write.
        let target = base.join("target.txt");
        std::fs::write(&target, "theme=dark\nsection=reset\n").unwrap();
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(Prefs::load_from(&link), Prefs::default());
        // A fifo prefs file loads as defaults, never blocks.
        let fifo = base.join("fifo.txt");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert_eq!(Prefs::load_from(&fifo), Prefs::default());
        // A plain prefs file still loads.
        assert_eq!(Prefs::load_from(&target).theme, ThemeChoice::Dark);
        // Symlinked parent: load parity with save (defaults).
        let linkdir = base.join("linkdir");
        std::os::unix::fs::symlink(&base, &linkdir).unwrap();
        assert_eq!(
            Prefs::load_from(&linkdir.join("target.txt")),
            Prefs::default()
        );
        // Relative path loads as defaults.
        assert_eq!(
            Prefs::load_from(std::path::Path::new("rel/prefs.txt")),
            Prefs::default()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_duplicate_conflicting_keys_fall_back_to_default() {
        // Last-wins on a duplicated key is ambiguous evidence:
        // the conflicting key falls back to its default, other
        // keys still apply, identical duplicates are fine.
        let p = Prefs::parse("theme=dark\ntheme=light\nsection=drive\nlocale=fr\nlocale=de\n");
        assert_eq!(p.theme, ThemeChoice::Glass);
        assert_eq!(p.section, Section::Drive);
        assert_eq!(p.locale, Locale::En);
        // Valid then invalid (or the reverse) is still a conflict.
        assert_eq!(
            Prefs::parse("theme=dark\ntheme=bogus\n").theme,
            ThemeChoice::Glass
        );
        assert_eq!(
            Prefs::parse("section=bogus\nsection=reset\n").section,
            Section::Points
        );
        // Identical duplicates are not conflicts; proof158:
        // case/region-variant spellings are not writer values,
        // so they conflict with the canonical duplicate.
        let p = Prefs::parse("theme=dark\ntheme=dark\nlocale=fr\nlocale=fr\n");
        assert_eq!(p.theme, ThemeChoice::Dark);
        assert_eq!(p.locale, Locale::Fr);
        let p = Prefs::parse("theme=dark\ntheme=DARK\nlocale=fr\nlocale=fr_FR.UTF-8\n");
        assert_eq!(p.theme, ThemeChoice::Glass);
        assert_eq!(p.locale, Locale::En);
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_prefs_parent_traversal_refused() {
        #[cfg(not(windows))]
        {
            let os = |s: &str| Some(std::ffi::OsString::from(s));
            assert_eq!(
                Prefs::resolve_path(os("/tmp/../etc/prefs.txt"), None, None),
                None
            );
            assert_eq!(Prefs::resolve_path(None, os("/tmp/../etc"), None), None);
            assert!(Prefs::default()
                .save_to(std::path::Path::new("/tmp/../etc/prefs.txt"))
                .is_err());
            assert_eq!(
                Prefs::load_from(std::path::Path::new("/tmp/../etc/prefs.txt")),
                Prefs::default()
            );
        }
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_prefs_exact_key_value_spelling() {
        // trim() on key and value (plus lines() eating CR)
        // repaired padded/NBSP/CRLF spellings the writer never
        // emits into applied preferences.
        assert_eq!(Prefs::parse("theme=dark\n").theme, ThemeChoice::Dark);
        for text in [
            "theme = dark\n",
            " theme=dark\n",
            "theme=dark \n",
            "theme=dark\r\n",
            "\u{a0}theme=dark\n",
            "theme=\u{a0}dark\n",
            "\ttheme=dark\n",
        ] {
            assert_eq!(Prefs::parse(text).theme, ThemeChoice::Glass, "{text:?}");
        }
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_prefs_exact_writer_values_and_no_bom_repair() {
        // serialize() emits exact lower-case theme/section and
        // Locale::code(), with no BOM. CLI/env leniency
        // (case-folding, section aliases restore/boot, locale
        // region/codeset spellings) must not repair persisted
        // values, and a BOM must not be stripped into a key.
        let p = Prefs::parse("theme=dark\nsection=drive\nlocale=fr\n");
        assert_eq!(p.theme, ThemeChoice::Dark);
        assert_eq!(p.section, Section::Drive);
        assert_eq!(p.locale, Locale::Fr);
        for text in ["theme=DARK\n", "theme=Dark\n", "\u{feff}theme=dark\n"] {
            assert_eq!(Prefs::parse(text).theme, ThemeChoice::Glass, "{text:?}");
        }
        for text in ["section=restore\n", "section=boot\n", "section=DRIVE\n"] {
            assert_eq!(Prefs::parse(text).section, Section::Points, "{text:?}");
        }
        for text in ["locale=FR\n", "locale=fr-FR\n", "locale=fr_FR.UTF-8\n"] {
            assert_eq!(Prefs::parse(text).locale, Locale::En, "{text:?}");
        }
        // An alias duplicate is now a conflicting duplicate,
        // not an identical one: the key falls back to default.
        assert_eq!(
            Prefs::parse("theme=dark\ntheme=DARK\n").theme,
            ThemeChoice::Glass
        );
        assert_eq!(
            Prefs::parse("locale=fr\nlocale=fr_FR.UTF-8\n").locale,
            Locale::En
        );
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn unknown_keys_preserved_known_injection_refused() {
        let p = Prefs::parse(
            "theme=dark\nfuture=1\nother.key=hello world\nfuture=1\nbad key=x\nevil=\u{1b}[31m\n",
        );
        assert_eq!(p.extra, vec!["future=1", "other.key=hello world"]);
        let round = Prefs::parse(&p.serialize());
        assert_eq!(round, p);
        // Programmatic extras cannot inject a known key.
        let mut q = Prefs::default();
        q.extra = vec!["theme=dark".into(), "ok=1".into(), "x=y\ntheme=dark".into()];
        let parsed = Prefs::parse(&q.serialize());
        assert_eq!(parsed.theme, ThemeChoice::Glass);
        assert_eq!(parsed.extra, vec!["ok=1"]);
    }

    #[test]
    fn env_override_exact_prefs_txt_suffix() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        #[cfg(not(windows))]
        {
            assert!(Prefs::resolve_path(os("/abs/dir/prefs.txt"), None, None).is_some());
            for bad in [
                "/abs/dir/notprefs.txt",
                "/abs/dir/prefs.txt.bak",
                "/abs/dir/PREFS.TXT",
                "/abs/dir/prefs.txt/.",
                "/abs/./prefs.txt",
                "/prefs.txt",
                "/abs/dir/prefs",
            ] {
                assert_eq!(Prefs::resolve_path(os(bad), None, None), None, "{bad}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_mode_and_nonregular_destination() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-recovery-prefs-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dest = base.join("prefs.txt");
        // Unknown keys on disk survive a fresh-Prefs save.
        std::fs::write(&dest, "theme=dark\nfuture=keepme\n").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut p = Prefs::default();
        p.theme = ThemeChoice::Light;
        p.save_to(&dest).unwrap();
        let text = std::fs::read_to_string(&dest).unwrap();
        assert!(text.contains("theme=light"), "{text}");
        assert!(text.contains("future=keepme"), "{text}");
        // Group/world-writable prefs: load defaults, save refuses.
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(Prefs::load_from(&dest), Prefs::default());
        assert!(p.save_to(&dest).is_err());
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Hard-linked destination refuses; alias untouched.
        let alias = base.join("alias.txt");
        std::fs::hard_link(&dest, &alias).unwrap();
        assert!(p.save_to(&dest).is_err());
        std::fs::remove_file(&alias).unwrap();
        // Directory destination refuses.
        let dir_dest = base.join("dirprefs.txt");
        std::fs::create_dir(&dir_dest).unwrap();
        assert!(p.save_to(&dir_dest).is_err());
        assert!(dir_dest.is_dir());
        // World-writable final parent: load defaults, save refuses.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(Prefs::load_from(&dest), Prefs::default());
        assert!(p.save_to(&dest).is_err());
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    #[test]
    fn unknown_conflicts_drop_and_unreadable_existing_preserved() {
        let p = Prefs::parse("future=1\nfuture=2\nother=3\n");
        assert_eq!(p.extra, vec!["other=3"]);
        let dir = std::env::temp_dir().join(format!("crabby-prefs5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        std::fs::write(&path, vec![0xffu8; 100]).unwrap();
        assert!(Prefs::default().save_to(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xffu8; 100]);
        std::fs::write(&path, "x".repeat(70 * 1024)).unwrap();
        assert!(Prefs::default().save_to(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap().len(), 70 * 1024);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    #[test]
    fn prefs_path_caps() {
        let deep = format!("/{}/prefs.txt", vec!["a"; 100].join("/"));
        assert_eq!(Prefs::resolve_path(Some(deep.into()), None, None), None);
        let long = format!("/{}/prefs.txt", "a".repeat(5000));
        assert_eq!(Prefs::resolve_path(Some(long.into()), None, None), None);
        assert!(Prefs::resolve_path(Some("/tmp/x/prefs.txt".into()), None, None).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_prefs_named_and_mode000_dir_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-prefs6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        std::fs::write(&path, "theme=dark\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root can still read mode-000; only assert the
        // honest label when the read actually fails.
        if std::fs::File::open(&path).is_err() {
            let err = Prefs::default().save_to(&path).unwrap_err();
            assert!(err.contains("unreadable"), "{err}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Stranded mode-000 prefs directory is repaired.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
        let dest = sub.join("prefs.txt");
        let saved = Prefs::default().save_to(&dest);
        if std::fs::metadata(&sub)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0)
            == 0o700
        {
            assert!(saved.is_ok(), "{saved:?}");
        }
        let _ = std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn case_variant_and_unsafe_duplicate_extras_drop() {
        let p = Prefs::parse("Theme=dark\nSECTION=reset\nfuture=1\nfuture=\u{1b}evil\nother=3\n");
        assert_eq!(p.extra, vec!["other=3"]);
        let mut q = Prefs::default();
        q.extra = vec!["Theme=dark".into()];
        assert!(!q.serialize().contains("Theme"));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn debug_redacts_extra_values() {
        let p = Prefs::parse("theme=dark\ntoken=SECRETVALUE\nfuture=1\n");
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("SECRETVALUE"), "{dbg}");
        assert!(dbg.contains("token=[redacted]"), "{dbg}");
    }

    #[test]
    fn malformed_known_spellings_poison_the_key() {
        // A case-variant/padded/bare known-key spelling
        // beside a canonical line is ambiguous evidence:
        // the key falls back to default either order.
        for text in [
            "theme=dark\nTheme=light\n",
            "Theme=light\ntheme=dark\n",
            "theme=dark\n theme=light\n",
            "theme=dark\ntheme\n",
            "section=drive\nSECTION=reset\n",
            "locale=fr\nlocale \n",
        ] {
            let p = Prefs::parse(text);
            assert_eq!(p.theme, ThemeChoice::Glass, "{text:?}");
            assert_eq!(p.section, Section::Points, "{text:?}");
            assert_eq!(p.locale, Locale::En, "{text:?}");
        }
        // Canonical-only still applies.
        assert_eq!(Prefs::parse("theme=dark\n").theme, ThemeChoice::Dark);
    }

    #[test]
    fn extra_identity_case_folded_and_serialize_drops_conflicts() {
        // Case-variant unknown keys are one ambiguous key.
        let p = Prefs::parse("Future=1\nfuture=2\nother=3\n");
        assert_eq!(p.extra, vec!["other=3"]);
        let p = Prefs::parse("future=1\nFuture=\u{1b}evil\nother=3\n");
        assert_eq!(p.extra, vec!["other=3"]);
        let p = Prefs::parse("future =2\nfuture=1\nother=3\n");
        assert_eq!(p.extra, vec!["other=3"]);
        // Programmatic conflicting duplicates drop both,
        // identical duplicates dedup, invalid poisons.
        let mut q = Prefs::default();
        q.extra = vec![
            "future=1".into(),
            "future=2".into(),
            "same=1".into(),
            "same=1".into(),
            "bad=1".into(),
            "bad=\u{1b}".into(),
            "ok=1".into(),
        ];
        let parsed = Prefs::parse(&q.serialize());
        assert_eq!(parsed.extra, vec!["same=1", "ok=1"]);
        // Identical duplicates do not crowd out later keys.
        let mut q = Prefs::default();
        q.extra = vec!["same=1".to_string(); 100];
        q.extra.push("later=1".into());
        assert!(q.serialize().contains("later=1"));
    }

    #[test]
    fn extra_byte_cap_round_trips() {
        // Extras admitted by parse at the byte cap must not
        // be dropped by serialize (caps are aligned).
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!("k{i}={}\n", "v".repeat(500)));
        }
        let p = Prefs::parse(&text);
        let total: usize = p.extra.iter().map(|l| l.len()).sum();
        assert!(total <= 16 * 1024, "{total}");
        assert_eq!(Prefs::parse(&p.serialize()).extra, p.extra);
    }

    #[test]
    fn resolve_path_base_must_name_a_directory() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        #[cfg(not(windows))]
        {
            // XDG/HOME of "/" would create state in the root.
            assert_eq!(Prefs::resolve_path(None, os("/"), None), None);
            assert_eq!(Prefs::resolve_path(None, None, os("/")), None);
            assert!(Prefs::resolve_path(None, os("/home/u/.local/state"), None).is_some());
            // Base caps reserve room for appended components.
            let deep_xdg = format!("/{}", vec!["a"; 63].join("/"));
            assert_eq!(Prefs::resolve_path(None, Some(deep_xdg.into()), None), None);
        }
    }

    #[test]
    fn chief1241_prefs_many_poisoned_keys_stay_correct() {
        // Thousands of distinct malformed unknown keys (the
        // quadratic shape) plus one valid extra and a
        // poisoned-then-valid key: semantics unchanged.
        let mut text = String::from("theme=dark\n");
        for i in 0..4000 {
            text.push_str(&format!("key{i}\n"));
        }
        text.push_str("future=1\npoisoned\npoisoned=2\n");
        let p = Prefs::parse(&text);
        assert_eq!(p.theme, ThemeChoice::Dark);
        assert_eq!(p.extra, vec!["future=1".to_string()]);
        // Serialize with many programmatic extras incl. a
        // conflicting duplicate: both spellings drop, order
        // of the rest is preserved, output stays capped.
        let mut p = Prefs::default();
        for i in 0..2000 {
            p.extra.push(format!("extra{i}=v{i}"));
        }
        p.extra.push("extra7=conflict".to_string());
        let out = p.serialize();
        assert!(!out.contains("extra7="), "{out}");
        assert!(out.contains("extra0=v0\n"));
        assert!(out.lines().count() <= 3 + 64);
    }
}
