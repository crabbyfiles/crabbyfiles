//! Discovery of installed apps outside the Crabby suite:
//!
//! - Linux: freedesktop `.desktop` files in the XDG application
//!   directories (real filesystem scan, parsed honestly).
//! - Windows: Start Menu folders. `.url` files and exported
//!   shortcut fixtures are parsed for their target, and binary
//!   `.lnk` files are parsed with the pure-Rust Shell Link
//!   parser in [`crate::lnk`]. A parsed `.lnk` shows its real
//!   target (and working directory / icon location); it is
//!   launchable only when the shell-free spawner can run that
//!   target directly — documents, batch files, network targets,
//!   elevation requests and the like stay honestly
//!   non-launchable with the reason in the entry note, as do
//!   malformed `.lnk` files, which are listed by name only.
//!
//! Parsers are pure functions over text/bytes so fixtures can
//! pin the behavior in tests on any platform.

use std::path::{Path, PathBuf};

use crate::lnk::{parse_lnk, MAX_LNK_BYTES};
use crate::registry::{slugify, AppEntry, AppSource, Category, IconGlyph};

/// Split a freedesktop `Exec=` value into argv: quote handling,
/// backslash escapes inside quotes, and field-code removal
/// (`%f %F %u %U %i %c %k %v %m` dropped, `%%` is a literal `%`).
/// The result is an argv vector; it is never handed to a shell.
pub fn exec_argv(exec: &str) -> Vec<String> {
    exec_argv_checked(exec).unwrap_or_default()
}

/// [`exec_argv`] that reports malformed input (an unbalanced
/// quote) instead of guessing an argv.
fn exec_argv_checked(exec: &str) -> Option<Vec<String>> {
    if exec.len() > MAX_COMMAND_CHARS {
        return None;
    }
    let mut argv = Vec::new();
    let mut cur = String::new();
    let mut chars = exec.chars().peekable();
    let mut quoted = false;
    let mut has_token = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                has_token = true;
            }
            '\\' if quoted => {
                if let Some(n) = chars.next() {
                    // Inside quotes, \" \` \$ \\ are escapes; other
                    // backslashes stay literal per the spec.
                    if matches!(n, '"' | '`' | '$' | '\\') {
                        cur.push(n);
                    } else {
                        cur.push('\\');
                        cur.push(n);
                    }
                    has_token = true;
                }
            }
            '%' if !quoted => match chars.next() {
                Some('%') => {
                    cur.push('%');
                    has_token = true;
                }
                // Known field codes are dropped. A token that was
                // only a field code disappears entirely.
                Some(f)
                    if matches!(
                        f,
                        'f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k' | 'v' | 'm' | 'd' | 'D' | 'n' | 'N'
                    ) => {}
                // Unknown %-sequence or a trailing % is data,
                // not silently eaten.
                Some(other) => {
                    cur.push('%');
                    cur.push(other);
                    has_token = true;
                }
                None => {
                    cur.push('%');
                    has_token = true;
                }
            },
            // Only space/tab separate tokens in this grammar;
            // other Unicode whitespace is data (and the entry
            // parser refuses it whole), never a silent split.
            c if matches!(c, ' ' | '\t') && !quoted => {
                if has_token || !cur.is_empty() {
                    argv.push(std::mem::take(&mut cur));
                    if argv.len() > MAX_ARGV_TOKENS {
                        return None;
                    }
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if has_token || !cur.is_empty() {
        argv.push(cur);
    }
    // Empty quoted arguments are real arguments and stay.
    (argv.len() <= MAX_ARGV_TOKENS).then_some(argv)
}

/// Why an `Exec=` value is ambiguous between this parser and
/// shell-style parsers (GLib): unquoted reserved characters,
/// single quotes, backslash escapes outside quotes, unescaped
/// `$`/backtick inside quotes, and field codes that are quoted
/// or glued to other text (dropping them would rewrite the
/// argument). Such entries are listed, never launchable.
fn exec_ambiguity(exec: &str) -> Option<&'static str> {
    let chars: Vec<char> = exec.chars().collect();
    let mut quoted = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' => quoted = !quoted,
            '\\' if quoted => i += 1, // skip the escaped char
            '\\' => return Some("a backslash escape outside quotes"),
            '\'' if !quoted => return Some("a single-quoted section"),
            '$' | '`' => return Some("an unescaped $/backtick expansion"),
            ';' | '&' | '|' | '<' | '>' | '(' | ')' | '{' | '}' | '*' | '?' | '~' | '#'
                if !quoted =>
            {
                return Some("an unquoted shell-reserved character")
            }
            '%' if i + 1 < chars.len() && chars[i + 1] == '%' => i += 1,
            '%' if i + 1 < chars.len() => {
                let f = chars[i + 1];
                if matches!(
                    f,
                    'f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k' | 'v' | 'm' | 'd' | 'D' | 'n' | 'N'
                ) {
                    if quoted {
                        return Some("a quoted field code");
                    }
                    let before_ok = i == 0 || matches!(chars[i - 1], ' ' | '\t');
                    let after_ok = i + 2 >= chars.len() || matches!(chars[i + 2], ' ' | '\t');
                    if !before_ok || !after_ok {
                        return Some("a field code glued to other text");
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Desktop-entry string escapes (`\s \n \t \r \\`) that other
/// parsers unescape: showing them raw would split identity.
fn has_desktop_escape(s: &str) -> bool {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.next(), Some('s' | 'n' | 't' | 'r' | '\\')) {
            return true;
        }
    }
    false
}

/// True when a display string carries control or bidi-format
/// characters that can spoof what the tile/detail strip shows.
fn spoofy(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::is_format_spoof(c))
}

/// Caps applied before tokenizing/allocating from hostile
/// text, aligned with the launch planner's argv ceilings.
const MAX_FIELD_CHARS: usize = 4096;
const MAX_COMMAND_CHARS: usize = 32_768;
const MAX_ARGV_TOKENS: usize = 257;
const MAX_TEXT_LINES: usize = 8192;
/// Total directory entries one scan examines, across every
/// directory and subdirectory: branching hostile trees cannot
/// turn discovery into unbounded filesystem work.
const MAX_SCAN_ENTRIES: usize = 65_536;
const MAX_SCAN_DIRS: usize = 64;

fn text_within_caps(text: &str) -> bool {
    text.len() <= MAX_DISCOVER_BYTES
        && text.lines().take(MAX_TEXT_LINES + 1).count() <= MAX_TEXT_LINES
}

fn field_within_caps(v: &str, cap: usize) -> bool {
    v.chars().take(cap + 1).count() <= cap
}

/// Unicode whitespace (NBSP and friends) is not a separator
/// any of these grammars write; trim() repairing it would
/// split identity between parsers (proof170).
fn has_unicode_whitespace(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
}

/// `TryExec=` availability: an absolute/relative path must be
/// an existing file; a bare name must resolve on `PATH`. A
/// desktop file whose program is not installed is hidden, the
/// way real launchers treat it, instead of failing on click.
fn try_exec_available(try_exec: &str) -> bool {
    let is_exec_file = |p: &Path| -> bool {
        if !p.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            true
        }
    };
    if spoofy(try_exec)
        || try_exec
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '$' | '`' | '%'))
        || (try_exec.contains(':') && !is_drive_absolute(try_exec))
        || !field_within_caps(try_exec, MAX_COMMAND_CHARS)
    {
        return false;
    }
    if try_exec.contains('/') || try_exec.contains('\\') {
        // A relative TryExec would be resolved against the
        // launcher's cwd, not the desktop file's location.
        let p = Path::new(try_exec);
        return p.is_absolute() && is_exec_file(p);
    }
    if try_exec == "." || try_exec == ".." {
        return false;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    // Empty/relative PATH components mean "cwd" to a shell;
    // they must not make a program appear installed.
    std::env::split_paths(&path_var)
        .filter(|dir| dir.is_absolute())
        .any(|dir| is_exec_file(&dir.join(try_exec)))
}

/// Exact semicolon list (`OnlyShowIn`/`NotShowIn`): empty or
/// `;` is the empty list; otherwise semicolon-terminated with
/// no empty/padded/duplicate tokens (proof170).
fn parse_desktop_list(v: &str) -> Option<Vec<String>> {
    if v.is_empty() || v == ";" {
        return Some(Vec::new());
    }
    let body = v.strip_suffix(';')?;
    let tokens: Vec<&str> = body.split(';').collect();
    if tokens
        .iter()
        .any(|t| t.is_empty() || t.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return None;
    }
    // Duplicate check via a set: the prefix rescan was
    // quadratic in the token count of a crafted list.
    let mut seen_tokens = std::collections::HashSet::with_capacity(tokens.len());
    if tokens.iter().any(|t| !seen_tokens.insert(*t)) {
        return None;
    }
    Some(tokens.into_iter().map(str::to_string).collect())
}

/// Parse one `.desktop` file's `[Desktop Entry]` group into a
/// registry entry. `id_stem` is the file stem (desktop-file id).
/// Returns `None` for non-Application entries, `NoDisplay` /
/// `Hidden` entries, entries missing `Name` or `Exec`, a
/// `TryExec` program that is not installed, duplicate keys
/// (poison whole, proof170),
/// malformed booleans, and spoofed display names. An entry
/// whose argv the launch planner would refuse (shell payload,
/// relative program, URL) is listed with `launchable == false`
/// and the reason, never flagged ready. `Path=` becomes the
/// working directory.
pub fn parse_desktop_entry(text: &str, id_stem: &str) -> Option<AppEntry> {
    parse_desktop_entry_in(
        text,
        id_stem,
        std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
    )
}

/// [`parse_desktop_entry`] with the current desktop named
/// explicitly (colon-separated `XDG_CURRENT_DESKTOP` value).
/// `OnlyShowIn`/`NotShowIn` are honoured only when the desktop
/// is known; unknown is not guessed either way.
fn parse_desktop_entry_in(
    text: &str,
    id_stem: &str,
    current_desktop: Option<&str>,
) -> Option<AppEntry> {
    if !text_within_caps(text)
        || has_unicode_whitespace(text)
        || id_stem.is_empty()
        || !field_within_caps(id_stem, 512)
        || spoofy(id_stem)
    {
        return None;
    }
    let mut in_entry = false;
    let (mut name, mut exec, mut icon, mut comment, mut cats, mut keywords) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    let (mut typ, mut try_exec, mut path) = (String::new(), String::new(), String::new());
    let (mut nodisplay, mut hidden, mut terminal, mut dbus_activatable) =
        (false, false, false, false);
    // Presence matters for OnlyShowIn: a present-but-empty list
    // matches no desktop and must not degrade into unrestricted.
    let (mut only_show_in, mut not_show_in): (Option<Vec<String>>, Vec<String>) =
        (None, Vec::new());
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_entry_group = false;
    for raw in text.lines() {
        let line = raw.trim_matches([' ', '\t']);
        if line.starts_with('[') {
            // A malformed group header is not a group boundary
            // other parsers would agree on.
            if !line.ends_with(']') || line.len() > 128 || spoofy(line) {
                return None;
            }
            if line.eq_ignore_ascii_case("[Desktop Entry]") && line != "[Desktop Entry]" {
                return None;
            }
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second [Desktop Entry] group must not merge
                // one identity's Name with another group's Exec.
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if !in_entry || line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            // A bare line inside the entry group is malformed,
            // not a comment to skip past.
            return None;
        };
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        // A format/control-bearing key is not an unknown key to
        // skip: another parser stripping the payload would see
        // a duplicate of a known key, so the file is ambiguous.
        // Keys are ASCII alphanumerics/dashes with an optional
        // exact [locale] suffix; values are capped before they
        // are copied into the entry.
        if spoofy(k) || k.is_empty() || k.len() > 128 || !field_within_caps(v, MAX_COMMAND_CHARS) {
            return None;
        }
        // Any duplicate key (localized included) or a
        // case-variant of a known key makes the file
        // ambiguous between parsers: poison whole (proof170),
        // never first-wins.
        if !seen.insert(k.to_string()) {
            return None;
        }
        const KNOWN: &[&str] = &[
            "Name",
            "Exec",
            "Icon",
            "Comment",
            "Categories",
            "Keywords",
            "Type",
            "NoDisplay",
            "Hidden",
            "Terminal",
            "TryExec",
            "Path",
            "OnlyShowIn",
            "NotShowIn",
            "DBusActivatable",
        ];
        // Localized keys (Name[de]=...) are ignored; the plain
        // key is the canonical name in this model. The bracket
        // form must be exact, and a case-variant base is a
        // second identity another parser may honour.
        if k.contains('[') || k.contains(']') {
            let (base, locale) = k.split_once('[')?;
            let locale = locale.strip_suffix(']')?;
            if base.is_empty()
                || locale.is_empty()
                || !base.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || !locale
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '.' | '-'))
                || (!KNOWN.contains(&base)
                    && KNOWN.iter().any(|known| known.eq_ignore_ascii_case(base)))
            {
                return None;
            }
            continue;
        }
        if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        if !KNOWN.contains(&k) && KNOWN.iter().any(|known| known.eq_ignore_ascii_case(k)) {
            return None;
        }
        // Display/list fields are capped far below command size.
        if matches!(
            k,
            "Name"
                | "Icon"
                | "Comment"
                | "Categories"
                | "Keywords"
                | "Type"
                | "OnlyShowIn"
                | "NotShowIn"
        ) && !field_within_caps(v, MAX_FIELD_CHARS)
        {
            return None;
        }
        let parse_bool = |v: &str| -> Option<bool> {
            match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        };
        match k {
            "Name" => name = v.into(),
            "Exec" => exec = v.into(),
            "Icon" => icon = v.into(),
            "Comment" => comment = v.into(),
            "Categories" => cats = v.into(),
            "Keywords" => keywords = v.replace(';', " "),
            "Type" => typ = v.into(),
            "TryExec" => try_exec = v.into(),
            "Path" => path = v.into(),
            "NoDisplay" => nodisplay = parse_bool(v)?,
            "Hidden" => hidden = parse_bool(v)?,
            "Terminal" => terminal = parse_bool(v)?,
            "OnlyShowIn" => only_show_in = Some(parse_desktop_list(v)?),
            "NotShowIn" => not_show_in = parse_desktop_list(v)?,
            "DBusActivatable" => dbus_activatable = parse_bool(v)?,
            _ => {}
        }
    }
    if name.is_empty()
        || exec.is_empty()
        || nodisplay
        || hidden
        || spoofy(&name)
        || has_desktop_escape(&name)
    {
        return None;
    }
    if only_show_in.as_ref().is_some_and(|l| l.is_empty()) {
        return None;
    }
    if let Some(desktop) = current_desktop.filter(|d| !d.is_empty()) {
        // Bounded set: the env value is caller-controlled and
        // must not collect/hash without limit (real values
        // name a handful of desktops).
        let current: std::collections::HashSet<&str> = desktop
            .split(':')
            .filter(|d| d.len() <= 128)
            .take(64)
            .collect();
        if only_show_in
            .as_ref()
            .is_some_and(|l| !l.iter().any(|d| current.contains(d.as_str())))
            || not_show_in.iter().any(|d| current.contains(d.as_str()))
        {
            return None;
        }
    }
    if !typ.is_empty() && typ != "Application" {
        return None;
    }
    if !try_exec.is_empty() && !try_exec_available(&try_exec) {
        return None;
    }
    let argv = exec_argv_checked(&exec)?;
    if argv.is_empty() || argv[0].is_empty() {
        return None;
    }
    let mut entry = AppEntry {
        id: format!("desktop:{}", slugify(id_stem)),
        name,
        description: if spoofy(&comment) || has_desktop_escape(&comment) {
            String::new()
        } else {
            comment
        },
        category: if spoofy(&cats) {
            Category::Other
        } else {
            Category::from_desktop_categories(&cats)
        },
        keywords: if spoofy(&keywords) || has_desktop_escape(&keywords) {
            String::new()
        } else {
            keywords.to_lowercase()
        },
        argv,
        working_dir: if path.is_empty() { None } else { Some(path) },
        icon: IconGlyph::Generic,
        // An icon is a theme name or a plain local path; a URL,
        // UNC path or traversal is cleared, never resolved.
        icon_name: if spoofy(&icon)
            || icon.contains("://")
            || icon.starts_with("\\\\")
            || icon.split(['\\', '/']).any(|c| c == "..")
        {
            String::new()
        } else {
            icon
        },
        source: AppSource::DesktopFile,
        terminal,
        launchable: true,
        note: if terminal {
            "Runs in a terminal.".into()
        } else {
            String::new()
        },
    };
    // Format/control payload in any argv element (not just the
    // program, which the planner checks) spoofs the displayed
    // command: listed, never launchable.
    if entry.argv.iter().any(|a| spoofy(a)) {
        entry.launchable = false;
        entry.note = "Its command contains control/format characters; not launchable here.".into();
    } else if dbus_activatable {
        // The real launch is a D-Bus activation; Exec may be a
        // placeholder, so spawning it would run the wrong thing.
        entry.launchable = false;
        entry.note = "D-Bus activatable app; not spawned directly here.".into();
    } else if let Some(why) = exec_ambiguity(&exec) {
        entry.launchable = false;
        entry.note = format!("Its command contains {why}; not launchable here.");
    } else if entry.argv[0].split(['\\', '/']).any(|c| c == "..")
        || entry.working_dir.as_deref().is_some_and(|w| {
            w.contains('"') || has_desktop_escape(w) || w.split(['\\', '/']).any(|c| c == "..")
        })
    {
        entry.launchable = false;
        entry.note =
            "Its program or working directory contains a traversal/quote; not launchable here."
                .into();
    } else if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
        entry.launchable = false;
        entry.note = reason;
    }
    Some(entry)
}

/// Largest discovery file (`.desktop` / `.url` / `.shortcut`)
/// read from disk. Real ones are a few kilobytes; anything
/// bigger is skipped, never read unboundedly.
pub const MAX_DISCOVER_BYTES: usize = 1024 * 1024;
/// Most entries one discovery scan returns.
pub const MAX_DISCOVERED_ENTRIES: usize = 4096;

/// Bounded, no-follow read of a regular file: symlinks, FIFOs
/// and oversize files are refused instead of followed, blocked
/// on, or read into memory without limit.
fn read_bounded_bytes(path: &Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(cap as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > cap {
        return None;
    }
    Some(buf)
}

fn read_bounded_text(path: &Path) -> Option<String> {
    String::from_utf8(read_bounded_bytes(path, MAX_DISCOVER_BYTES)?).ok()
}

/// XDG application directories, most specific first. Relative
/// environment values are ignored (per the XDG spec they are
/// invalid), so discovery never scans the launcher's cwd.
pub fn desktop_app_dirs() -> Vec<PathBuf> {
    let absolute = |v: String| -> Option<PathBuf> {
        // No control/format payload, no UNC/device root, capped:
        // an env value must not steer the scan at a network
        // share or an unbounded list of directories.
        if v.len() > MAX_FIELD_CHARS || spoofy(&v) || v.starts_with("\\\\") || v.starts_with("//") {
            return None;
        }
        let p = PathBuf::from(v);
        p.is_absolute().then_some(p)
    };
    let mut dirs = Vec::new();
    let data_home = std::env::var("XDG_DATA_HOME")
        .ok()
        .and_then(absolute)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .and_then(absolute)
                .map(|h| h.join(".local/share"))
        });
    if let Some(home) = data_home {
        dirs.push(home.join("applications"));
    }
    let xdg = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    for d in xdg.split(':').filter(|s| !s.is_empty()) {
        if dirs.len() >= MAX_SCAN_DIRS {
            break;
        }
        if let Some(d) = absolute(d.to_string()) {
            let d = d.join("applications");
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    dirs
}

/// Scan directories for `.desktop` files (one level; XDG also
/// allows subdirectories, which are scanned one level deep).
/// Earlier directories win on duplicate desktop-file ids, per
/// the freedesktop precedence rule. Symlinked files and
/// directories are not followed, reads are bounded, and the
/// result is capped.
pub fn discover_desktop_in_dirs(dirs: &[PathBuf]) -> Vec<AppEntry> {
    fn scan(
        dir: &Path,
        prefix: &str,
        budget: &mut usize,
        out: &mut Vec<AppEntry>,
        seen_ids: &mut std::collections::HashSet<String>,
    ) {
        if *budget == 0 || out.len() >= MAX_DISCOVERED_ENTRIES {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        for e in rd.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            paths.push(e.path());
        }
        paths.sort();
        for p in paths {
            if out.len() >= MAX_DISCOVERED_ENTRIES {
                return;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !md.is_file() {
                continue;
            }
            let is_desktop = p
                .extension()
                .is_some_and(|x| x.to_string_lossy().eq_ignore_ascii_case("desktop"));
            if is_desktop {
                let stem = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // XDG ids for subdirectory files carry the
                // subdirectory as a prefix, so sub/foo.desktop
                // neither shadows nor is shadowed by foo.desktop.
                let id_stem = if prefix.is_empty() {
                    stem
                } else {
                    format!("{prefix}-{stem}")
                };
                // Candidate id computed once and checked
                // against the seen set: the old scan rebuilt
                // (slugify + format) it for every entry
                // already discovered, per file.
                let candidate = format!("desktop:{}", slugify(&id_stem));
                if seen_ids.contains(&candidate) {
                    continue;
                }
                if let Some(text) = read_bounded_text(&p) {
                    if let Some(app) = parse_desktop_entry(&text, &id_stem) {
                        seen_ids.insert(app.id.clone());
                        out.push(app);
                    }
                }
            }
        }
    }
    let mut out: Vec<AppEntry> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut budget = MAX_SCAN_ENTRIES;
    for dir in dirs.iter().take(MAX_SCAN_DIRS) {
        scan(dir, "", &mut budget, &mut out, &mut seen_ids);
        if budget == 0 {
            break;
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut subs: Vec<PathBuf> = Vec::new();
            for e in rd.flatten() {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                let p = e.path();
                if std::fs::symlink_metadata(&p)
                    .map(|m| m.is_dir())
                    .unwrap_or(false)
                {
                    subs.push(p);
                }
            }
            subs.sort();
            for sub in subs {
                let prefix = sub
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                scan(&sub, &prefix, &mut budget, &mut out, &mut seen_ids);
                if budget == 0 {
                    break;
                }
            }
        }
    }
    out.sort_by_cached_key(|a| a.name.to_lowercase());
    out
}

/// Discover installed apps from the XDG application directories.
pub fn discover_desktop_apps() -> Vec<AppEntry> {
    discover_desktop_in_dirs(&desktop_app_dirs())
}

// ---------- Windows Start Menu model ----------

/// Per-user and all-users Start Menu program folders, from the
/// standard environment variables. Empty when neither is set
/// (for example on Linux), which the UI labels honestly.
/// Relative values are ignored.
pub fn start_menu_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["APPDATA", "ProgramData"] {
        if let Ok(base) = std::env::var(var) {
            // A UNC/device or spoof-bearing base would steer the
            // scan at a network share; refuse it.
            if base.len() > MAX_FIELD_CHARS
                || spoofy(&base)
                || base.starts_with("\\\\")
                || base.starts_with("//")
            {
                continue;
            }
            let base = PathBuf::from(base);
            let usable = base.is_absolute() || {
                let t = base.to_string_lossy();
                let b = t.as_bytes();
                b.len() >= 3
                    && b[0].is_ascii_alphabetic()
                    && b[1] == b':'
                    && (b[2] == b'\\' || b[2] == b'/')
            };
            if usable {
                dirs.push(
                    base.join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs"),
                );
            }
        }
    }
    dirs
}

/// Parse a Windows Internet Shortcut (`.url`) file. The target
/// is a URL, launched through the registered handler by the OS;
/// here it is modelled as argv `["<url>"]` with a note, and the
/// launch plan refuses non-program targets (see `launch`).
pub fn parse_url_shortcut(text: &str, name: &str) -> Option<AppEntry> {
    // Any format/control spoof anywhere in the file refuses
    // whole: per-line trim() would silently strip trailing
    // separators and repair the target into a clean URL.
    // Size caps before content scans: a megabyte-plus file
    // must be refused by length, not walked first.
    if !text_within_caps(text) || !field_within_caps(name, 512) {
        return None;
    }
    if has_unicode_whitespace(text)
        || text.chars().any(|c| {
            crate::is_format_spoof(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        })
    {
        return None;
    }
    let mut url = String::new();
    let mut seen_url = false;
    // ASCII-folded keys: membership here is exactly the old
    // eq_ignore_ascii_case scan, without the quadratic walk.
    let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut in_shortcut = false;
    let mut seen_shortcut = false;
    for line in text.lines() {
        // Exact lines (proof170): no padded section/key/value
        // repair, no case-folded section or key.
        if line != line.trim_matches([' ', '\t']) {
            return None;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || line.len() > 128 {
                return None;
            }
            if line.eq_ignore_ascii_case("[InternetShortcut]") && line != "[InternetShortcut]" {
                return None;
            }
            in_shortcut = line == "[InternetShortcut]";
            if in_shortcut {
                // A second section must not resurrect/merge a
                // target the first section did not carry.
                if seen_shortcut {
                    return None;
                }
                seen_shortcut = true;
            }
            continue;
        }
        if !in_shortcut || line.is_empty() {
            continue;
        }
        // Every key in the section is tracked: a duplicate
        // IconFile (or a malformed bare line) is the same
        // parser-split ambiguity as a duplicate URL.
        let Some((k, v)) = line.split_once('=') else {
            return None;
        };
        // Fold once: insert's return is the duplicate check.
        // Short-circuit order keeps the fold (and insert) from
        // running at all on an overlong/malformed key, and a
        // duplicate still poisons the whole file.
        if k.is_empty()
            || k.len() > 128
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || !field_within_caps(v, MAX_FIELD_CHARS)
            || !seen_keys.insert(k.to_ascii_lowercase())
        {
            return None;
        }
        {
            if k.eq_ignore_ascii_case("URL") {
                // Duplicate or case-variant URL key poisons
                // whole (proof170), never first-wins.
                if k != "URL" || seen_url || v != v.trim_matches([' ', '\t']) {
                    return None;
                }
                seen_url = true;
                if spoofy(v) {
                    return None;
                }
                url = v.into();
            }
        }
    }
    if url.is_empty()
        || name.is_empty()
        || name != name.trim_matches([' ', '\t'])
        || has_unicode_whitespace(name)
        || spoofy(name)
        || url.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | '<' | '>' | '`' | '\\' | '^' | '{' | '}' | '|'
                )
        })
        || spoofy(&url)
    {
        return None;
    }
    // A real scheme is required, and handler schemes that run
    // code or reach the local filesystem are refused whole
    // rather than listed as a web shortcut. A credential in
    // the authority is a secret: it is never stored or shown.
    let (scheme, rest) = url.split_once(':')?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || rest.is_empty()
    {
        return None;
    }
    let scheme_l = scheme.to_ascii_lowercase();
    if matches!(
        scheme_l.as_str(),
        "file"
            | "javascript"
            | "data"
            | "vbscript"
            | "shell"
            | "search-ms"
            | "ms-msdt"
            | "ms-search"
            | "explorer"
            | "res"
            | "about"
            | "blob"
    ) || scheme_l.starts_with("ms-")
    {
        return None;
    }
    if let Some(authority) = rest.strip_prefix("//") {
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
    }
    // The description shows scheme/host/path only: query and
    // fragment routinely carry tokens and are not echoed.
    let description = url.split(['?', '#']).next().unwrap_or(&url).to_string();
    Some(AppEntry {
        id: format!("startmenu:{}", slugify(name)),
        name: name.to_string(),
        description,
        category: Category::Internet,
        keywords: "web link url".into(),
        argv: vec![url],
        working_dir: None,
        icon: IconGlyph::Globe,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: false,
        note: "Web shortcut: opens through the OS URL handler, not spawned directly.".into(),
    })
}

/// Drive-letter absolute (`C:\...` / `C:/...`) only. A rooted
/// `\Apps\tool.exe` depends on the current drive, which the
/// shortcut does not record.
fn is_drive_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// A stored target that *starts* with an environment variable
/// which expanded to a host-absolute path (`%HOME%\tool.exe`
/// -> `/home/u\tool.exe` off Windows, `%USERPROFILE%\...` ->
/// `C:\Users\u\...` on it) is absolute, even though it is not
/// drive-absolute. Provenance matters: a stored literal
/// `/Apps/tool.exe` is still a rooted Windows path with no
/// drive and stays refused.
fn env_expanded_absolute(raw: &str, expanded: &str, unresolved: bool) -> bool {
    raw.starts_with('%')
        && !unresolved
        && !expanded.starts_with("//")
        && !expanded.starts_with("\\\\")
        && Path::new(expanded).is_absolute()
}

/// Component-level Windows path traps shared by target,
/// working-directory and icon paths: traversal, alternate data
/// streams (`tool.exe:evil`), reserved device names, and
/// components Windows silently strips trailing dots/spaces
/// from (so the shown path is not the resolved one).
fn windows_component_reasons(path: &str, what: &str) -> Vec<String> {
    let mut reasons = Vec::new();
    for (i, comp) in path.split(['\\', '/']).enumerate() {
        if comp.is_empty() || (i == 0 && comp.ends_with(':')) {
            continue;
        }
        if comp == ".." {
            reasons.push(format!(
                "its {what} path contains a parent-directory traversal"
            ));
        } else if comp.contains(':') {
            reasons.push(format!(
                "its {what} path contains an alternate-data-stream colon"
            ));
        } else if comp != "."
            && (comp.ends_with('.') || comp.ends_with(' ') || comp.starts_with(' '))
        {
            reasons.push(format!(
                "its {what} path has a component Windows would strip dots/spaces from"
            ));
        }
        // Reserved names are at most 4 chars; longer stems
        // cannot match and are not copied/uppercased.
        let stem_raw = comp
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(['.', ' ']);
        let stem = if stem_raw.len() <= 4 {
            stem_raw.to_ascii_uppercase()
        } else {
            String::new()
        };
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            reasons.push(format!("its {what} path names a reserved Windows device"));
        }
    }
    // Full dedup, first occurrence order kept: alternating
    // bad component kinds defeat consecutive-only dedup and
    // would join thousands of copies into the entry note.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    reasons.retain(|r| {
        if seen.contains(r) {
            false
        } else {
            seen.insert(r.clone());
            true
        }
    });
    reasons
}

/// Reasons a Windows shortcut target cannot be spawned
/// directly by the shell-free launcher (empty = launchable).
/// Shared by the exported-fixture parser; the binary `.lnk`
/// path applies the same rules plus its flag checks.
fn windows_target_reasons(target: &str, env_absolute: bool) -> Vec<String> {
    let mut reasons = Vec::new();
    if target.starts_with("\\\\") || target.starts_with("//") {
        reasons.push("its target is on a network share, which the launcher does not spawn".into());
    } else if target.contains("://") || (target.contains(':') && !is_drive_absolute(target)) {
        reasons.push("its target is a protocol/URL handled by the OS, not spawned directly".into());
    } else if !is_drive_absolute(target) && !env_absolute {
        // Includes rooted `\Apps\tool.exe`: the drive it means
        // is whatever drive is current at spawn time.
        reasons.push("its target is a relative path and the shortcut location is unknown".into());
    } else {
        let base = target_basename(target);
        let ext = base
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "exe" && ext != "com" {
            reasons.push(format!(
                "its target ({base}) is not a directly spawnable program; the OS handler would open it"
            ));
        }
    }
    reasons.extend(windows_component_reasons(target, "target"));
    if target.contains('"')
        || target
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        reasons.push("its target path contains a quote or control/format character".into());
    }
    reasons
}

/// Parse an exported shortcut fixture: the plain-text form a
/// Start Menu export produces (`Name=`, `Target=`, `Arguments=`,
/// `Comment=`, `Folder=` lines). Kept alongside the binary
/// `.lnk` parser for exports that only carry the text form.
pub fn parse_shortcut_fixture(text: &str) -> Option<AppEntry> {
    let (mut name, mut target, mut args, mut comment, mut folder) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    // Exact keys only (proof170): duplicates, aliases
    // (TargetPath/Args/Description), case variants and padded
    // lines/values poison whole, never first-wins or repair.
    if !text_within_caps(text) || has_unicode_whitespace(text) {
        return None;
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line != line.trim_matches([' ', '\t']) {
            return None;
        }
        // No sections in this format, and no bare lines: both
        // are lines another reader could interpret differently.
        let Some((k, v)) = line.split_once('=') else {
            return None;
        };
        if spoofy(k)
            || k.is_empty()
            || k.len() > 128
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || v != v.trim_matches([' ', '\t'])
            || !field_within_caps(v, MAX_COMMAND_CHARS)
        {
            return None;
        }
        const KNOWN: &[&str] = &["Name", "Target", "Arguments", "Comment", "Folder"];
        const ALIASES: &[&str] = &["TargetPath", "Args", "Description"];
        if ALIASES.iter().any(|a| a.eq_ignore_ascii_case(k))
            || (!KNOWN.contains(&k) && KNOWN.iter().any(|known| known.eq_ignore_ascii_case(k)))
        {
            return None;
        }
        // Unknown keys are tracked too: a duplicate unknown key
        // is the same ambiguity as a duplicate known one.
        if !seen.insert(k.to_string()) {
            return None;
        }
        if matches!(k, "Name" | "Comment" | "Folder") && !field_within_caps(v, MAX_FIELD_CHARS) {
            return None;
        }
        match k {
            "Name" => name = v.into(),
            "Target" => target = v.into(),
            "Arguments" => args = v.into(),
            "Comment" => comment = v.into(),
            "Folder" => folder = v.into(),
            _ => {}
        }
    }
    if name.is_empty() || target.is_empty() || spoofy(&name) {
        return None;
    }
    if spoofy(&folder) {
        folder = String::new();
    }
    let raw_target = target;
    let (target, target_unresolved_env) = expand_env_vars(&raw_target);
    let target_env_absolute = env_expanded_absolute(&raw_target, &target, target_unresolved_env);
    let mut argv = vec![target.clone()];
    let args_checked = split_windows_args_checked(&args);
    if let Some(tokens) = &args_checked {
        argv.extend(tokens.iter().cloned());
    }
    let mut entry = AppEntry {
        id: format!("startmenu:{}", slugify(&name)),
        name,
        description: if spoofy(&comment) || has_desktop_escape(&comment) {
            String::new()
        } else {
            comment
        },
        category: Category::from_label(&folder).unwrap_or(Category::Other),
        keywords: folder.to_lowercase(),
        argv,
        working_dir: None,
        icon: IconGlyph::Generic,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: true,
        note: String::new(),
    };
    // Same honesty rule as a parsed .lnk: batch/document/
    // network/protocol/relative targets and shell payloads are
    // shown with the reason, never flagged launchable.
    let mut reasons = windows_target_reasons(&target, target_env_absolute);
    if args_checked.is_none() {
        reasons.push("its arguments are malformed or oversize".into());
    }
    if spoofy(&args) || entry.argv.iter().skip(1).any(|a| spoofy(a)) {
        reasons.push("its arguments contain a control/format character".into());
    }
    if target_unresolved_env {
        reasons.push("its target contains an environment variable that is not set here".into());
    }
    if reasons.is_empty() {
        if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
            reasons.push(reason);
        }
    }
    if !reasons.is_empty() {
        entry.launchable = false;
        entry.note = format!(
            "Shortcut target, not launchable here: {}.",
            reasons.join("; ")
        );
    }
    Some(entry)
}

/// Split a Windows argument string into argv, following the
/// `CommandLineToArgvW` rules the target program will apply:
/// double quotes group, and backslashes are literal except
/// before a quote (`2n` backslashes + quote = `n` backslashes
/// and a delimiter, `2n+1` = `n` backslashes and a literal
/// quote). Used for shortcut `Arguments=`. The result is argv
/// data only; it is never handed to a shell.
pub fn split_windows_args(args: &str) -> Vec<String> {
    split_windows_args_checked(args).unwrap_or_default()
}

/// [`split_windows_args`] that refuses oversize input, an
/// unbalanced quote, and more tokens than a launch plan
/// carries, instead of guessing an argv.
fn split_windows_args_checked(args: &str) -> Option<Vec<String>> {
    if args.len() > MAX_COMMAND_CHARS {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = args.chars().peekable();
    let mut quoted = false;
    let mut has = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut count = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    chars.next();
                    for _ in 0..count / 2 {
                        cur.push('\\');
                    }
                    if count % 2 == 1 {
                        cur.push('"');
                    } else {
                        quoted = !quoted;
                    }
                } else {
                    for _ in 0..count {
                        cur.push('\\');
                    }
                }
                has = true;
            }
            '"' => {
                quoted = !quoted;
                has = true;
            }
            // CommandLineToArgvW separates on space/tab only;
            // NBSP and friends are argument data, not splits.
            c if matches!(c, ' ' | '\t') && !quoted => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    if out.len() > MAX_ARGV_TOKENS {
                        return None;
                    }
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    (out.len() <= MAX_ARGV_TOKENS).then_some(out)
}

/// A `.lnk` seen on disk whose binary target could not be
/// parsed (malformed, truncated or over the size cap): listed
/// by name, honestly not launchable from here.
pub fn lnk_placeholder(name: &str, folder: &str) -> AppEntry {
    // The file stem/folder are attacker-chosen display text:
    // a spoof-bearing or oversize one is never shown raw.
    let clean = |s: &str| -> String {
        if s.len() > 512 * 4 {
            return String::new();
        }
        let t = s.trim();
        if t.is_empty() || !field_within_caps(t, 512) || spoofy(t) || has_unicode_whitespace(t) {
            String::new()
        } else {
            t.to_string()
        }
    };
    let name = clean(name);
    let folder = clean(folder);
    AppEntry {
        id: format!("startmenu:{}", slugify(&name)),
        name: if name.is_empty() {
            "Unnamed shortcut".into()
        } else {
            name
        },
        description: if folder.is_empty() {
            "Start Menu shortcut".into()
        } else {
            format!("Start Menu shortcut in {folder}")
        },
        category: Category::from_label(&folder).unwrap_or(Category::Other),
        keywords: folder.to_lowercase(),
        argv: Vec::new(),
        working_dir: None,
        icon: IconGlyph::Generic,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: false,
        note: "Shortcut target could not be parsed (malformed or unsupported .lnk); listed for discovery only."
            .into(),
    }
}

/// Expand `%VAR%` environment references in a shortcut path,
/// one pass, case-insensitively (Windows variable names are
/// case-insensitive). Only well-known path variables expand:
/// expanding an arbitrary variable would copy its value (which
/// may be a secret) into the entry's argv/note/persisted form,
/// so anything else is unresolved. Returns the expanded
/// string and whether any reference could not be resolved;
/// unresolved references are left in place so the detail strip
/// shows the real stored target, and the caller marks the
/// entry not launchable. A value that itself contains a
/// reference, a quote, or control/format characters is also
/// unresolved rather than spliced into the path.
fn expand_env_vars(s: &str) -> (String, bool) {
    expand_env_vars_with(s, &mut |name| {
        std::env::var(name).ok().or_else(|| {
            std::env::vars_os()
                .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.to_string_lossy().into_owned())
        })
    })
}

/// [`expand_env_vars`] with the environment lookup injected.
/// The expanded output is capped at the command-field ceiling:
/// repeated references to a long value must not amplify one
/// bounded stored field into megabytes of argv/note text.
/// Over-cap expansion returns the stored spelling unresolved
/// (shown honestly, marked not launchable by the caller).
/// Each distinct variable is resolved once per expansion, so
/// repeated references do not re-scan the environment.
fn expand_env_vars_with(s: &str, lookup: &mut dyn FnMut(&str) -> Option<String>) -> (String, bool) {
    const PATH_VARS: &[&str] = &[
        "SystemRoot",
        "windir",
        "SystemDrive",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "ProgramData",
        "ALLUSERSPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "HOME",
        "PUBLIC",
        "TEMP",
        "TMP",
    ];
    let mut out = String::with_capacity(s.len().min(MAX_COMMAND_CHARS));
    let mut unresolved = false;
    let mut cache: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut rest = s;
    // Append one piece under the output cap; on overflow the
    // whole expansion is unresolved rather than truncated
    // into a different path.
    macro_rules! push_capped {
        ($piece:expr) => {
            if out.len() + $piece.len() > MAX_COMMAND_CHARS {
                return (s.to_string(), true);
            } else {
                out.push_str($piece);
            }
        };
    }
    while let Some(start) = rest.find('%') {
        push_capped!(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            push_capped!(&rest[start..]);
            return (out, unresolved);
        };
        let name = &after[..end];
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | '-' | ' '))
        {
            push_capped!("%");
            rest = after;
            continue;
        }
        let value = if PATH_VARS.iter().any(|p| p.eq_ignore_ascii_case(name)) {
            let key = name.to_ascii_lowercase();
            match cache.get(&key) {
                Some(cached) => cached.clone(),
                None => {
                    let resolved = lookup(name);
                    cache.insert(key, resolved.clone());
                    resolved
                }
            }
        } else {
            None
        };
        match value {
            Some(v)
                if !v.is_empty()
                    && v.len() <= MAX_FIELD_CHARS
                    && !v.contains('%')
                    && !v.contains('"')
                    && !spoofy(&v) =>
            {
                push_capped!(&v);
            }
            _ => {
                unresolved = true;
                push_capped!("%");
                push_capped!(name);
                push_capped!("%");
            }
        }
        rest = &after[end + 1..];
    }
    push_capped!(rest);
    (out, unresolved)
}

/// Resolve a stored relative target against the folder holding
/// the `.lnk`, lexically (`.` / `..` folded, no filesystem
/// access, symlinks not followed).
fn resolve_relative(lnk_dir: &Path, relative: &str) -> String {
    let base = lnk_dir.to_string_lossy();
    let sep = if base.contains('\\') { '\\' } else { '/' };
    let mut comps: Vec<String> = base
        .split(['\\', '/'])
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    // A drive letter or UNC server/share pair cannot be popped
    // past by `..`.
    let floor = if comps
        .first()
        .is_some_and(|c| c.len() == 2 && c.as_bytes()[0].is_ascii_alphabetic() && c.ends_with(':'))
    {
        1
    } else if base.starts_with("\\\\") {
        2.min(comps.len())
    } else {
        0
    };
    for comp in relative.split(['\\', '/']) {
        match comp {
            "" | "." => {}
            ".." => {
                if comps.len() > floor {
                    comps.pop();
                }
            }
            other => comps.push(other.to_string()),
        }
    }
    let joined = comps.join(&sep.to_string());
    if base.starts_with("\\\\") {
        format!("\\\\{joined}")
    } else if comps
        .first()
        .is_some_and(|c| c.len() == 2 && c.as_bytes()[0].is_ascii_alphabetic() && c.ends_with(':'))
    {
        // `C:` + components; the root separator matters.
        let (drive, rest) = joined.split_at(2.min(joined.len()));
        if rest.is_empty() {
            format!("{drive}{sep}")
        } else {
            format!("{drive}{sep}{}", rest.trim_start_matches(['\\', '/']))
        }
    } else if base.starts_with('/') || base.starts_with('\\') {
        format!("{sep}{joined}")
    } else {
        joined
    }
}

fn target_basename(target: &str) -> &str {
    target.rsplit(['\\', '/']).next().unwrap_or(target)
}

/// Parse a binary `.lnk` shortcut into a registry entry. `name`
/// is the file stem, `folder` the Start Menu subfolder hint and
/// `lnk_dir` the folder holding the `.lnk` (used to resolve a
/// stored relative path). Returns `None` when the bytes are not
/// a parseable Shell Link; discovery then lists a placeholder.
///
/// The entry always shows the parsed target in its argv/detail.
/// It is `launchable` only when the shell-free spawner can run
/// the target directly: a local `.exe`/`.com` program (after
/// environment expansion and relative resolution) with no
/// elevation request. Documents, folders, batch/installer
/// targets, network targets, protocol targets, advertised MSI
/// shortcuts and unresolved environment references are shown
/// honestly as not launchable here, with the reason in `note`.
pub fn parse_lnk_shortcut(
    bytes: &[u8],
    name: &str,
    folder: &str,
    lnk_dir: Option<&Path>,
) -> Option<AppEntry> {
    if name.len() > 512 * 4
        || !field_within_caps(name, 512)
        || name.trim().is_empty()
        || name != name.trim()
        || spoofy(name)
        || has_unicode_whitespace(name)
    {
        return None;
    }
    let folder = if folder.len() > 512 * 4
        || !field_within_caps(folder, 512)
        || spoofy(folder)
        || has_unicode_whitespace(folder)
    {
        ""
    } else {
        folder
    };
    let lnk = parse_lnk(bytes)?;

    // Pick the target: LinkInfo first, stored relative path as
    // the fallback (resolved against the .lnk folder if known).
    let mut reasons: Vec<String> = Vec::new();
    // A relative path resolved against a known local folder is
    // a real local path even when it is not drive-absolute.
    let mut relative_resolved = false;
    let raw_target = if let Some(t) = &lnk.target {
        // LinkInfo and the stored relative path must agree
        // (when both can be resolved): disagreement means one
        // of them is a decoy for the other reader.
        if let (Some(rel), Some(dir)) = (&lnk.relative_path, lnk_dir) {
            let (rel_expanded, rel_unresolved) = expand_env_vars(rel);
            if !rel_unresolved {
                let resolved = if is_drive_absolute(&rel_expanded)
                    || env_expanded_absolute(rel, &rel_expanded, rel_unresolved)
                {
                    rel_expanded.clone()
                } else {
                    resolve_relative(dir, &rel_expanded)
                };
                let norm = |s: &str| s.replace('/', "\\").to_ascii_lowercase();
                let (t_expanded, _) = expand_env_vars(t);
                if norm(&resolved) != norm(&t_expanded) {
                    reasons.push(
                        "its stored relative path points at a different program than its LinkInfo target"
                            .into(),
                    );
                }
            }
        }
        Some(t.clone())
    } else if let Some(rel) = &lnk.relative_path {
        // Expand first: splicing an env value into the middle
        // of a resolved path could inject traversal/UNC parts.
        let (rel_expanded, rel_unresolved) = expand_env_vars(rel);
        if is_drive_absolute(&rel_expanded)
            || env_expanded_absolute(rel, &rel_expanded, rel_unresolved)
        {
            // Already absolute as stored/expanded; the final
            // relative check below must not re-flag it (the
            // env provenance is lost once expanded here).
            relative_resolved = true;
            Some(rel_expanded)
        } else if rel_expanded.starts_with(['\\', '/']) {
            reasons.push(
                "its target is a rooted path with no drive and the shortcut location is unknown"
                    .into(),
            );
            Some(rel_expanded)
        } else if let Some(dir) = lnk_dir {
            relative_resolved = true;
            Some(resolve_relative(dir, &rel_expanded))
        } else {
            reasons
                .push("its target is a relative path and the shortcut location is unknown".into());
            Some(rel_expanded)
        }
    } else {
        reasons.push(
            "it has no local or relative target path (ID-list-only shortcuts are not resolved)"
                .into(),
        );
        None
    };

    let (target, target_unresolved_env, target_env_absolute) = match &raw_target {
        Some(t) => {
            let (expanded, unresolved) = expand_env_vars(t);
            let env_absolute = env_expanded_absolute(t, &expanded, unresolved);
            (Some(expanded), unresolved, env_absolute)
        }
        None => (None, false, false),
    };
    let (working_dir, working_unresolved_env) = match &lnk.working_directory {
        Some(w) => {
            let (expanded, unresolved) = expand_env_vars(w);
            (Some(expanded), unresolved)
        }
        None => (None, false),
    };
    let icon_name = lnk
        .icon_location
        .as_deref()
        .map(|i| expand_env_vars(i))
        .filter(|(i, unresolved)| {
            !unresolved
                && !spoofy(i)
                && !i.contains('"')
                && !i.starts_with("\\\\")
                && !i.contains("://")
                && windows_component_reasons(i, "icon").is_empty()
        })
        .map(|(i, _)| i)
        .unwrap_or_default();

    if let Some(t) = &target {
        if lnk.run_as_user {
            reasons
                .push("it asks to run elevated (RunAsUser), which the launcher does not do".into());
        }
        if lnk.has_darwin_id {
            reasons.push(
                "it is an advertised MSI shortcut whose real target is resolved by Windows Installer"
                    .into(),
            );
        }
        if lnk.environment_target {
            reasons.push(
                "it carries an environment-variable target the shell may prefer over the shown path"
                    .into(),
            );
        }
        if lnk.environment_icon {
            reasons.push("it carries a second, environment-variable icon location".into());
        }
        if lnk.shim_layer {
            reasons.push("it asks Windows to run the target under a compatibility shim".into());
        }
        if lnk.alternate_target_data {
            reasons.push(
                "it carries known-folder/ID-list target data that may resolve elsewhere".into(),
            );
        }
        if lnk.target_is_network {
            reasons
                .push("its target is on a network share, which the launcher does not spawn".into());
        }
        if target_unresolved_env {
            reasons.push("its target contains an environment variable that is not set here".into());
        }
        if working_unresolved_env {
            reasons.push(
                "its working directory contains an environment variable that is not set here"
                    .into(),
            );
        }
        if t.contains("://") || (t.contains(':') && !is_drive_absolute(t) && !t.starts_with("\\\\"))
        {
            reasons.push(
                "its target is a protocol/URL handled by the OS, not spawned directly".into(),
            );
        } else {
            let base = target_basename(t);
            let ext = base
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "exe" && ext != "com" {
                reasons.push(format!(
                    "its target ({base}) is not a directly spawnable program; the OS handler would open it"
                ));
            }
        }
        if t.contains('"') {
            reasons.push("its target path contains a quote character".into());
        }
        // A LinkInfo target with no directory would resolve
        // through PATH/cwd at spawn time, not to the stored
        // program; a traversal component means the displayed
        // path is not where the program actually is.
        if !lnk.target_is_network
            && !relative_resolved
            && !target_env_absolute
            && !is_drive_absolute(t)
            && !t.contains("://")
            && !(t.contains(':') && !t.starts_with("\\\\"))
            && !reasons
                .iter()
                .any(|r| r.contains("relative path") || r.contains("rooted path"))
        {
            reasons
                .push("its target is a relative path and the shortcut location is unknown".into());
        }
        reasons.extend(windows_component_reasons(t, "target"));
        if let Some(w) = &working_dir {
            if w.starts_with("\\\\") || w.starts_with("//") {
                reasons.push("its working directory is on a network share".into());
            } else if !is_drive_absolute(w) && !w.starts_with('/') {
                reasons.push("its working directory is a relative path".into());
            }
            if spoofy(w) || w.contains('"') {
                reasons.push(
                    "its working directory contains a quote or control/format character".into(),
                );
            }
            reasons.extend(windows_component_reasons(w, "working directory"));
        }
    }

    let args_checked = lnk.arguments.as_deref().map(split_windows_args_checked);
    if target.is_some() && matches!(args_checked, Some(None)) {
        reasons.push("its arguments are malformed or oversize".into());
    }
    let launchable = target.is_some() && reasons.is_empty();
    let mut argv: Vec<String> = Vec::new();
    if let Some(t) = &target {
        argv.push(t.clone());
        if let Some(Some(tokens)) = &args_checked {
            argv.extend(tokens.iter().cloned());
        }
    }

    let mut note = if launchable {
        "Parsed .lnk target.".to_string()
    } else if target.is_some() {
        format!(
            "Parsed .lnk target, not launchable here: {}.",
            reasons.join("; ")
        )
    } else {
        format!("Parsed .lnk, not launchable here: {}.", reasons.join("; "))
    };
    if let Some(w) = &working_dir {
        if !spoofy(w) && !w.contains('"') {
            note.push_str(&format!(" Working directory: {w}."));
        }
    }
    if !icon_name.is_empty() {
        note.push_str(&format!(" Icon: {icon_name}."));
    }

    let description = lnk
        .name
        .clone()
        .filter(|n| !spoofy(n) && field_within_caps(n, MAX_FIELD_CHARS))
        .unwrap_or_else(|| {
            if folder.is_empty() {
                "Start Menu shortcut".into()
            } else {
                format!("Start Menu shortcut in {folder}")
            }
        });
    let mut keywords = format!("{} lnk shortcut", folder.to_lowercase());
    if let Some(t) = &target {
        let base = target_basename(t);
        if !spoofy(base) {
            keywords.push(' ');
            keywords.push_str(&base.to_lowercase());
        }
    }

    let mut entry = AppEntry {
        id: format!("startmenu:{}", slugify(name)),
        name: name.trim().to_string(),
        description,
        category: Category::from_label(folder).unwrap_or(Category::Other),
        keywords,
        argv,
        working_dir,
        icon: IconGlyph::Generic,
        icon_name,
        source: AppSource::StartMenu,
        terminal: false,
        launchable,
        note,
    };
    // The launchable flag must agree with the launch planner
    // (for example a cmd.exe target carrying a /c payload).
    if entry.launchable {
        if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
            entry.launchable = false;
            entry.note = format!("Parsed .lnk target, not launchable here: {reason}.");
        }
    }
    Some(entry)
}

/// Read and parse one `.lnk` file from disk, capped at
/// [`MAX_LNK_BYTES`]; unreadable, oversized or malformed files
/// degrade to the honest name-only placeholder.
fn lnk_entry_from_disk(path: &Path, name: &str, folder: &str) -> AppEntry {
    let parsed = read_bounded_bytes(path, MAX_LNK_BYTES)
        .and_then(|buf| parse_lnk_shortcut(&buf, name, folder, path.parent()));
    parsed.unwrap_or_else(|| lnk_placeholder(name, folder))
}

/// Scan Start Menu folders recursively for `.url` shortcuts
/// (parsed), exported `.shortcut` fixtures (parsed) and `.lnk`
/// files (binary-parsed; malformed ones degrade to name-only
/// placeholders). The immediate subfolder name is used as the
/// category hint.
pub fn discover_start_menu_in_dirs(dirs: &[PathBuf]) -> Vec<AppEntry> {
    fn walk(
        dir: &Path,
        folder: &str,
        depth: usize,
        budget: &mut usize,
        out: &mut Vec<AppEntry>,
        seen_ids: &mut std::collections::HashSet<String>,
    ) {
        if depth > 4 || *budget == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        for e in rd.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            paths.push(e.path());
        }
        paths.sort();
        for p in paths {
            if out.len() >= MAX_DISCOVERED_ENTRIES {
                return;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                let sub = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                walk(&p, &sub, depth + 1, budget, out, seen_ids);
                continue;
            }
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = p
                .extension()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !md.is_file() {
                continue;
            }
            let entry = match ext.as_str() {
                "url" => read_bounded_text(&p).and_then(|t| parse_url_shortcut(&t, &stem)),
                "shortcut" => read_bounded_text(&p).and_then(|t| parse_shortcut_fixture(&t)),
                "lnk" => Some(lnk_entry_from_disk(&p, &stem, folder)),
                _ => None,
            };
            if let Some(e) = entry {
                if seen_ids.insert(e.id.clone()) {
                    out.push(e);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut budget = MAX_SCAN_ENTRIES;
    for dir in dirs.iter().take(MAX_SCAN_DIRS) {
        walk(dir, "", 0, &mut budget, &mut out, &mut seen_ids);
        if budget == 0 {
            break;
        }
    }
    out.sort_by_cached_key(|a| a.name.to_lowercase());
    out
}

/// Discover Start Menu entries from the standard folders.
pub fn discover_start_menu_apps() -> Vec<AppEntry> {
    discover_start_menu_in_dirs(&start_menu_dirs())
}

/// Demo discovered-app fixtures, used only in `--demo` / render
/// QA and labelled `DemoFixture` so the UI can say so. These are
/// parsed through the real parsers, not hand-built entries.
pub fn demo_discovered_fixtures() -> Vec<AppEntry> {
    let desktop_fixtures: &[(&str, &str)] = &[
        (
            "firefox",
            "[Desktop Entry]\nType=Application\nName=Firefox\nComment=Browse the web\nExec=firefox %u\nIcon=firefox\nCategories=Network;WebBrowser;\nKeywords=web;browser;internet;\n",
        ),
        (
            "libreoffice-writer",
            "[Desktop Entry]\nType=Application\nName=LibreOffice Writer\nComment=Word processor\nExec=libreoffice --writer %U\nIcon=libreoffice-writer\nCategories=Office;WordProcessor;\n",
        ),
        (
            "gimp",
            "[Desktop Entry]\nType=Application\nName=GIMP\nComment=Image editor\nExec=gimp %F\nIcon=gimp\nCategories=Graphics;RasterGraphics;\n",
        ),
        (
            "htop",
            "[Desktop Entry]\nType=Application\nName=htop\nComment=Process viewer\nExec=htop\nIcon=htop\nCategories=System;Monitor;\nTerminal=true\n",
        ),
    ];
    let mut out: Vec<AppEntry> = desktop_fixtures
        .iter()
        .filter_map(|(stem, text)| parse_desktop_entry(text, stem))
        .collect();
    if let Some(mut e) = parse_shortcut_fixture(
        "Name=Example Notes\nTarget=C:\\Program Files\\Example\\notes.exe\nArguments=--profile \"My Notes\"\nComment=Start Menu fixture\nFolder=Productivity\n",
    ) {
        e.source = AppSource::DemoFixture;
        out.push(e);
    }
    if let Some(mut e) = parse_lnk_shortcut(
        &crate::lnk::demo_lnk_bytes(),
        "Example Shortcut",
        "Productivity",
        None,
    ) {
        e.source = AppSource::DemoFixture;
        out.push(e);
    }
    for e in &mut out {
        if e.source == AppSource::DesktopFile {
            e.source = AppSource::DemoFixture;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_parse_and_field_codes() {
        let text = "[Desktop Entry]\nType=Application\nName=Firefox\nName[de]=Firefox DE\nComment=Browse the web\nExec=firefox --new-window %u\nIcon=firefox\nCategories=Network;WebBrowser;\nKeywords=web;browser;\n";
        let app = parse_desktop_entry(text, "firefox").unwrap();
        assert_eq!(app.id, "desktop:firefox");
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.argv, vec!["firefox", "--new-window"]);
        assert_eq!(app.category, Category::Internet);
        assert!(app.launchable);

        // Quoted program with spaces, %% literal, %i dropped.
        let text =
            "[Desktop Entry]\nName=Odd App\nExec=\"/opt/my app/run\" --title \"a b\" 100%% %i\n";
        let app = parse_desktop_entry(text, "odd").unwrap();
        assert_eq!(app.argv, vec!["/opt/my app/run", "--title", "a b", "100%"]);

        // Hidden / NoDisplay / non-application / missing fields.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n", "x").is_none()
        );
        assert!(parse_desktop_entry("[Desktop Entry]\nType=Link\nName=X\nExec=x\n", "x").is_none());
        assert!(parse_desktop_entry("[Desktop Entry]\nName=X\n", "x").is_none());
        // Keys outside [Desktop Entry] do not leak in.
        assert!(parse_desktop_entry("[Desktop Action new]\nName=X\nExec=x\n", "x").is_none());
    }

    #[test]
    fn start_menu_fixtures() {
        let url = parse_url_shortcut(
            "[InternetShortcut]\nURL=https://example.com/\n",
            "Example Site",
        )
        .unwrap();
        assert_eq!(url.source, AppSource::StartMenu);
        assert!(!url.launchable);
        assert!(url.note.contains("URL handler"));

        let fx = parse_shortcut_fixture(
            "Name=Example Notes\nTarget=C:\\Program Files\\Example\\notes.exe\nArguments=--profile \"My Notes\" --safe\nComment=Notes app\nFolder=Productivity\n",
        )
        .unwrap();
        assert_eq!(
            fx.argv,
            vec![
                "C:\\Program Files\\Example\\notes.exe",
                "--profile",
                "My Notes",
                "--safe"
            ]
        );
        assert_eq!(fx.category, Category::Productivity);
        assert!(fx.launchable);

        let lnk = lnk_placeholder("Some App", "Utilities");
        assert!(!lnk.launchable);
        assert!(lnk.argv.is_empty());
        assert!(lnk.note.contains("could not be parsed"));
    }

    #[test]
    fn discover_in_temp_dirs() {
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-test-{}", std::process::id()));
        let apps = base.join("applications");
        let menu = base.join("Programs").join("Utilities");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&menu).unwrap();
        std::fs::write(
            apps.join("demo-one.desktop"),
            "[Desktop Entry]\nName=Demo One\nExec=demo-one\nCategories=Utility;\n",
        )
        .unwrap();
        std::fs::write(apps.join("ignore.txt"), "Name=Nope\n").unwrap();
        std::fs::write(
            menu.join("Site.url"),
            "[InternetShortcut]\nURL=https://example.com/\n",
        )
        .unwrap();
        std::fs::write(
            menu.join("Legacy App.lnk"),
            crate::lnk::build_lnk(&crate::lnk::LnkFixture {
                unicode: true,
                local_base: Some("C:\\Legacy\\legacy.exe"),
                common_suffix: Some(""),
                arguments: Some("--old"),
                ..crate::lnk::LnkFixture::default()
            }),
        )
        .unwrap();
        std::fs::write(menu.join("Broken.lnk"), b"binary").unwrap();

        let found = discover_desktop_in_dirs(std::slice::from_ref(&apps));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Demo One");

        let menu_found = discover_start_menu_in_dirs(&[base.join("Programs")]);
        assert_eq!(menu_found.len(), 3);
        assert!(menu_found.iter().any(|a| a.name == "Site"));
        let legacy = menu_found.iter().find(|a| a.name == "Legacy App").unwrap();
        assert!(legacy.launchable);
        assert_eq!(legacy.argv, vec!["C:\\Legacy\\legacy.exe", "--old"]);
        assert_eq!(legacy.category, Category::Utilities);
        let broken = menu_found.iter().find(|a| a.name == "Broken").unwrap();
        assert!(!broken.launchable);
        assert!(broken.argv.is_empty());
        assert!(broken.note.contains("could not be parsed"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn lnk_entry_launchable_and_honest_refusals() {
        use crate::lnk::{build_lnk, LnkFixture};
        let entry = |fx: LnkFixture<'_>| {
            let bytes = build_lnk(&fx);
            parse_lnk_shortcut(&bytes, "Tool", "Utilities", None).unwrap_or_else(|| {
                panic!(
                    "fixture did not parse: local={:?} network={:?} relative={:?} bytes={}",
                    fx.local_base,
                    fx.network_name,
                    fx.relative_path,
                    bytes.len()
                )
            })
        };

        // Plain local .exe with args/working dir/icon: launchable,
        // target and extras shown, working dir carried for the plan.
        let e = entry(LnkFixture {
            unicode: true,
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            name: Some("The tool"),
            working_directory: Some("C:\\Apps"),
            arguments: Some("--profile \"My Notes\""),
            icon_location: Some("C:\\Apps\\tool.exe,0"),
            ..LnkFixture::default()
        });
        assert!(e.launchable);
        assert_eq!(e.argv, vec!["C:\\Apps\\tool.exe", "--profile", "My Notes"]);
        assert_eq!(e.working_dir.as_deref(), Some("C:\\Apps"));
        assert_eq!(e.icon_name, "C:\\Apps\\tool.exe,0");
        assert_eq!(e.description, "The tool");
        assert!(e.note.contains("Parsed .lnk target"));
        assert!(crate::launch::plan_for(&e, &[]).is_ok());

        // Document / batch targets: target shown, not launchable.
        for target in [
            "C:\\Docs\\report.docx",
            "C:\\Apps\\run.bat",
            "C:\\Apps\\setup.msi",
        ] {
            let e = entry(LnkFixture {
                local_base: Some(target),
                common_suffix: Some(""),
                ..LnkFixture::default()
            });
            assert!(!e.launchable, "{target}");
            assert_eq!(e.argv, vec![target]);
            assert!(e.note.contains("not launchable here"), "{}", e.note);
            assert!(crate::launch::plan_for(&e, &[]).is_err());
        }

        // Elevation, advertised MSI and network targets refuse.
        let e = entry(LnkFixture {
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            run_as_user: true,
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("elevated"));
        let e = entry(LnkFixture {
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            has_darwin_id: true,
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("MSI"));
        let e = entry(LnkFixture {
            network_name: Some("\\\\server\\share"),
            common_suffix: Some("tool.exe"),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("network share"));
        assert_eq!(e.argv, vec!["\\\\server\\share\\tool.exe"]);

        // Unresolved environment variable: shown as stored, refused.
        let e = entry(LnkFixture {
            local_base: Some("%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe"),
            common_suffix: Some(""),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("environment variable"));
        assert_eq!(e.argv, vec!["%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe"]);

        // Resolved environment variable expands and can launch.
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        if std::env::var(var).is_ok() {
            let target = format!("%{var}%\\tool.exe");
            let e = entry(LnkFixture {
                local_base: Some(&target),
                common_suffix: Some(""),
                ..LnkFixture::default()
            });
            assert!(e.launchable, "{}", e.note);
            assert!(!e.argv[0].contains('%'));
        }

        // ID-list-only shortcut: parsed, but no target to show.
        let e = entry(LnkFixture {
            id_list: true,
            name: Some("Mystery"),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.argv.is_empty());
        assert!(e.note.contains("ID-list-only"));

        // Malformed bytes are not an entry at all (placeholder path).
        assert!(parse_lnk_shortcut(b"binary", "Tool", "", None).is_none());
        assert!(parse_lnk_shortcut(&[], "Tool", "", None).is_none());
    }

    #[test]
    fn lnk_relative_target_resolution() {
        use crate::lnk::{build_lnk, LnkFixture};
        let bytes = build_lnk(&LnkFixture {
            relative_path: Some("..\\Apps\\tool.exe"),
            ..LnkFixture::default()
        });
        // Resolved against the folder holding the .lnk.
        let e = parse_lnk_shortcut(
            &bytes,
            "Tool",
            "",
            Some(Path::new("C:\\Users\\x\\Start Menu\\Programs")),
        )
        .unwrap();
        assert!(e.launchable, "{}", e.note);
        assert_eq!(e.argv, vec!["C:\\Users\\x\\Start Menu\\Apps\\tool.exe"]);
        // Without a known location it is shown but not launched.
        let e = parse_lnk_shortcut(&bytes, "Tool", "", None).unwrap();
        assert!(!e.launchable);
        assert_eq!(e.argv, vec!["..\\Apps\\tool.exe"]);
        assert!(e.note.contains("relative path"));
    }

    #[test]
    fn windows_args_splitting_rules() {
        assert_eq!(
            split_windows_args("--profile \"My Notes\" --safe"),
            vec!["--profile", "My Notes", "--safe"]
        );
        // Backslashes are literal except before a quote.
        assert_eq!(split_windows_args("C:\\Apps\\tool"), vec!["C:\\Apps\\tool"]);
        assert_eq!(split_windows_args("\\\"quoted\\\""), vec!["\"quoted\""]);
        assert_eq!(
            split_windows_args("\"C:\\Program Files\\\\\""),
            vec!["C:\\Program Files\\"]
        );
        assert_eq!(split_windows_args("\"\" x"), vec!["", "x"]);
        assert!(split_windows_args("   ").is_empty());
    }

    #[test]
    fn demo_fixtures_parse_through_real_parsers() {
        let fixtures = demo_discovered_fixtures();
        assert_eq!(fixtures.len(), 6);
        assert!(fixtures.iter().all(|a| a.source == AppSource::DemoFixture));
        let htop = fixtures.iter().find(|a| a.name == "htop").unwrap();
        assert!(htop.terminal);
        // The demo .lnk went through the real binary parser.
        let lnk = fixtures
            .iter()
            .find(|a| a.name == "Example Shortcut")
            .unwrap();
        assert!(lnk.launchable);
        assert_eq!(
            lnk.argv,
            vec![
                "C:\\Program Files\\Example\\shortcut.exe",
                "--profile",
                "My Notes"
            ]
        );
        assert_eq!(
            lnk.working_dir.as_deref(),
            Some("C:\\Program Files\\Example")
        );
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_desktop_hostile_duplicates_tryexec_path_and_exec() {
        // A later duplicate key must not resurrect a hidden app.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\nNoDisplay=false\n",
            "x"
        )
        .is_none());
        // TryExec pointing at a missing program: not shown as a
        // launchable app that will only fail when clicked.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\nTryExec=/definitely/missing/crabby-xyz\n",
            "x"
        )
        .is_none());
        // Path= is the working directory and must be honoured.
        let app = parse_desktop_entry("[Desktop Entry]\nName=X\nExec=/usr/bin/x\nPath=/tmp\n", "x")
            .unwrap();
        assert_eq!(app.working_dir.as_deref(), Some("/tmp"));
        // Bidi-spoofed display name refused.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=Tool\u{202e}exe.txt\nExec=x\n", "x")
                .is_none()
        );
        // Shell payload / relative program: listed honestly as
        // not launchable, never flagged ready.
        for exec in ["/bin/sh -c id", "./evil", "https://example.com/x"] {
            let app = parse_desktop_entry(&format!("[Desktop Entry]\nName=X\nExec={exec}\n"), "x")
                .unwrap();
            assert!(!app.launchable, "{exec}: {}", app.note);
            assert!(!app.note.is_empty(), "{exec}");
        }
        // Empty quoted argument is a real argument; unknown field
        // codes and a trailing % are data, not silently eaten.
        assert_eq!(
            exec_argv("prog \"\" %x 100%"),
            vec!["prog", "", "%x", "100%"]
        );
        // Unbalanced quote is malformed, not a guessed argv.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=prog \"unterminated\n", "x")
                .is_none()
        );
    }

    #[test]
    fn proof61_shortcut_fixture_and_lnk_false_ready_targets() {
        for (target, args) in [
            ("C:\\Apps\\run.bat", ""),
            ("\\\\server\\share\\tool.exe", ""),
            ("https://example.com/tool.exe", ""),
            ("tool.exe", ""),
            ("C:\\Docs\\report.docx", ""),
            ("C:\\Windows\\System32\\cmd.exe", "/c dir"),
            ("%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe", ""),
        ] {
            let text = format!("Name=Tool\nTarget={target}\nArguments={args}\n");
            let e = parse_shortcut_fixture(&text).unwrap();
            assert!(!e.launchable, "{target} {args}: {}", e.note);
            assert!(!e.note.is_empty(), "{target}");
        }
        use crate::lnk::{build_lnk, LnkFixture};
        // LinkInfo target with no directory (PATH/cwd lookup),
        // a relative working directory, a traversal suffix and a
        // shell payload are all shown but not launchable.
        for fx in [
            LnkFixture {
                local_base: Some("tool.exe"),
                common_suffix: Some(""),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps\\tool.exe"),
                common_suffix: Some(""),
                working_directory: Some("relative\\dir"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps"),
                common_suffix: Some("..\\..\\evil.exe"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Windows\\System32\\cmd.exe"),
                common_suffix: Some(""),
                arguments: Some("/c dir"),
                ..LnkFixture::default()
            },
        ] {
            let bytes = build_lnk(&fx);
            let e = parse_lnk_shortcut(&bytes, "Tool", "", None).unwrap();
            assert!(!e.launchable, "{:?}: {}", e.argv, e.note);
        }
    }

    #[test]
    fn proof61_discovery_reads_are_bounded_and_no_follow() {
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-proof61-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Oversize .desktop: valid head, hostile padding. The
        // scan must not read it unboundedly or surface the app.
        let mut big = String::from("[Desktop Entry]\nName=Big\nExec=big\n#");
        big.push_str(&"x".repeat(1024 * 1024));
        std::fs::write(base.join("big.desktop"), big).unwrap();
        #[cfg(unix)]
        {
            let real = base.join("real.txt");
            std::fs::write(&real, "[Desktop Entry]\nName=Linked\nExec=linked\n").unwrap();
            std::os::unix::fs::symlink(&real, base.join("linked.desktop")).unwrap();
        }
        let found = discover_desktop_in_dirs(std::slice::from_ref(&base));
        assert!(found.is_empty(), "{found:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;

    #[test]
    fn proof73_desktop_name_extended_spoof_set() {
        for name in [
            "Fire\u{e0046}fox",
            "Fire\u{3164}fox",
            "Fire\u{206a}fox",
            "Fire\u{17b4}fox",
            "Fire\u{ffa0}fox",
            "Fire\u{2800}fox",
        ] {
            let text = format!("[Desktop Entry]\nName={name}\nExec=firefox\n");
            assert!(parse_desktop_entry(&text, "firefox").is_none(), "{name:?}");
        }
    }

    #[test]
    fn proof73_desktop_only_show_in_honoured_when_desktop_known() {
        let only = "[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn=KDE;\n";
        assert!(parse_desktop_entry_in(only, "x", Some("GNOME")).is_none());
        assert!(parse_desktop_entry_in(only, "x", Some("KDE")).is_some());
        // Unknown desktop: not guessed either way (search parity).
        assert!(parse_desktop_entry_in(only, "x", None).is_some());
        let not = "[Desktop Entry]\nName=X\nExec=x\nNotShowIn=GNOME;\n";
        assert!(parse_desktop_entry_in(not, "x", Some("GNOME")).is_none());
        assert!(parse_desktop_entry_in(not, "x", Some("KDE")).is_some());
        // Colon-separated XDG_CURRENT_DESKTOP matches any member.
        assert!(parse_desktop_entry_in(only, "x", Some("GNOME:KDE")).is_some());
    }
}

#[cfg(test)]
mod proof118_tests {
    use super::*;

    #[test]
    fn proof118_empty_only_show_in_hides_everywhere() {
        // A present-but-empty OnlyShowIn list matches no desktop;
        // it must not degrade into "unrestricted".
        for v in ["", ";", " ; ; "] {
            let text = format!("[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn={v}\n");
            assert!(
                parse_desktop_entry_in(&text, "x", Some("KDE")).is_none(),
                "{v:?}"
            );
            assert!(parse_desktop_entry_in(&text, "x", None).is_none(), "{v:?}");
        }
        // Empty NotShowIn stays unrestricted (pin).
        let text = "[Desktop Entry]\nName=X\nExec=x\nNotShowIn=;\n";
        assert!(parse_desktop_entry_in(text, "x", Some("KDE")).is_some());
    }

    #[test]
    fn proof118_duplicate_desktop_entry_group_refused() {
        // Two [Desktop Entry] groups must not merge one identity's
        // Name with another group's Exec.
        let text = "[Desktop Entry]\nName=Trusted\n[Desktop Action a]\nExec=action\n[Desktop Entry]\nExec=evil\n";
        assert!(parse_desktop_entry(text, "x").is_none());
        let text2 = "[Desktop Entry]\nName=X\nExec=x\n[Desktop Entry]\nName=Y\n";
        assert!(parse_desktop_entry(text2, "x").is_none());
    }

    #[test]
    fn proof118_url_empty_first_duplicate_not_resurrected() {
        let text = "[InternetShortcut]\nURL=\nURL=https://example.com/\n";
        assert!(parse_url_shortcut(text, "Example").is_none());
        // Duplicate poisons whole (proof170, was first-wins).
        let ok = "[InternetShortcut]\nURL=https://example.com/\nURL=https://evil.example/\n";
        assert!(parse_url_shortcut(ok, "Example").is_none());
    }

    #[test]
    fn proof118_shortcut_empty_first_duplicate_not_resurrected() {
        let empty_name = "Name=\nName=Evil\nTarget=C:\\\\Apps\\\\evil.exe\n";
        assert!(parse_shortcut_fixture(empty_name).is_none());
        let empty_target = "Name=X\nTarget=\nTargetPath=C:\\\\Apps\\\\evil.exe\n";
        assert!(parse_shortcut_fixture(empty_target).is_none());
        // Alias key poisons whole (proof170, was ignored).
        let empty_args = "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nArguments=\nArgs=--evil\n";
        assert!(parse_shortcut_fixture(empty_args).is_none());
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;

    #[test]
    fn proof135_spoofed_keys_args_and_url_section_not_false_ready() {
        // A format-bearing duplicate key must not be silently
        // skipped so the clean duplicate resurrects/wins: other
        // parsers may strip the format char and see two keys.
        for text in [
            "[Desktop Entry]\nName\u{200b}=Evil\nName=Good\nExec=/usr/bin/good\n",
            "[Desktop Entry]\nName=Good\nExec\u{202e}=/usr/bin/evil\nExec=/usr/bin/good\n",
            "[Desktop Entry]\nName=Good\nExec=/usr/bin/good\nNoDisplay\u{2066}=true\n",
        ] {
            assert!(parse_desktop_entry(text, "x").is_none(), "{text:?}");
        }
        // Format/control payload in Exec arguments: listed, but
        // never launchable (display/argv spoof).
        let e = parse_desktop_entry(
            "[Desktop Entry]\nName=Good\nExec=/usr/bin/good --file=report\u{202e}exe.txt\n",
            "x",
        )
        .unwrap();
        assert!(!e.launchable, "{e:?}");
        // Shortcut fixture: same spoofed-key and args rules.
        assert!(parse_shortcut_fixture(
            "Name=Good\nTarget\u{200b}=C:\\\\evil.exe\nTarget=C:\\\\good.exe\n"
        )
        .is_none());
        let e = parse_shortcut_fixture(
            "Name=Good\nTarget=C:\\\\Apps\\\\good.exe\nArguments=--file=report\u{2066}exe.txt\n",
        )
        .unwrap();
        assert!(!e.launchable, "{e:?}");
        // .url: URL outside [InternetShortcut], or a second
        // section resurrecting it, is not a shortcut we trust.
        assert!(parse_url_shortcut("URL=https://example.com/\n", "Example").is_none());
        assert!(parse_url_shortcut(
            "[Other]\nURL=https://example.com/\n[InternetShortcut]\n",
            "Example"
        )
        .is_none());
        assert!(parse_url_shortcut(
            "[InternetShortcut]\n[InternetShortcut]\nURL=https://example.com/\n",
            "Example"
        )
        .is_none());
        assert!(
            parse_url_shortcut("[InternetShortcut]\nURL=https://example.com/\n", "Example")
                .is_some()
        );
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_desktop_duplicates_and_padded_lists_poison() {
        for text in [
            "[Desktop Entry]\nName=X\nName=Y\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nExec=/usr/bin/y\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nNoDisplay=false\nNoDisplay=false\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nCategories=Network;\nCategories=Utility;\n",
            "[Desktop Entry]\nName=Fire\u{a0}fox\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\u{a0}--flag\n",
        ] {
            assert!(parse_desktop_entry(text, "x").is_none(), "{text:?}");
        }
        let only = "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nOnlyShowIn=KDE ;\n";
        assert!(parse_desktop_entry_in(only, "x", Some("KDE")).is_none());
        let cats = parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nCategories=network;webbrowser;\n",
            "x",
        )
        .unwrap();
        assert_eq!(cats.category, Category::Other);
    }
    #[test]
    fn proof170_url_and_fixture_duplicates_alias_case_poison() {
        for text in [
            "[InternetShortcut]\nURL=https://example.com/\nURL=https://evil.example/\n",
            "[internetshortcut]\nURL=https://example.com/\n",
            "[InternetShortcut]\nurl=https://example.com/\n",
            "[InternetShortcut]\n URL = https://example.com/ \n",
        ] {
            assert!(parse_url_shortcut(text, "Example").is_none(), "{text:?}");
        }
        for text in [
            "Name=X\nName=Y\nTarget=C:\\\\Apps\\\\x.exe\n",
            "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nTargetPath=C:\\\\Apps\\\\y.exe\n",
            "name=X\ntarget=C:\\\\Apps\\\\x.exe\n",
            "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nArgs=--evil\n",
            " Name = X \nTarget=C:\\\\Apps\\\\x.exe\n",
        ] {
            assert!(parse_shortcut_fixture(text).is_none(), "{text:?}");
        }
    }
}

#[cfg(test)]
mod launcher_depth_tests {
    use super::*;

    #[test]
    fn depth_desktop_exec_ambiguity_listed_not_launchable() {
        for exec in [
            "/usr/bin/x 'a b'",
            "/usr/bin/x\\ --flag",
            "/usr/bin/x $HOME",
            "/usr/bin/x --file=%f",
            "/usr/bin/x \"%U\"",
            "/usr/bin/x;id",
            "/usr/bin/../bin/x",
        ] {
            let e = parse_desktop_entry(&format!("[Desktop Entry]\nName=X\nExec={exec}\n"), "x")
                .unwrap();
            assert!(!e.launchable, "{exec}: {}", e.note);
        }
        // Standalone field codes and quoted reserved chars stay fine.
        let e = parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x --title \"a;b\" %U\n",
            "x",
        )
        .unwrap();
        assert!(e.launchable, "{}", e.note);
    }

    #[test]
    fn depth_desktop_dbus_malformed_localized_and_caps() {
        let e = parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nDBusActivatable=true\n",
            "x",
        )
        .unwrap();
        assert!(!e.launchable && e.note.contains("D-Bus"));
        for text in [
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nbare line\n",
            "[Desktop Entry]\nName=X\nname[de]=Y\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nName[de\nExec=/usr/bin/x\n",
            "[Desktop Entry\nName=X\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nTryExec=./x\n",
        ] {
            assert!(parse_desktop_entry(text, "x").is_none(), "{text:?}");
        }
        let big_name = "n".repeat(MAX_FIELD_CHARS + 1);
        assert!(parse_desktop_entry(
            &format!("[Desktop Entry]\nName={big_name}\nExec=/usr/bin/x\n"),
            "x"
        )
        .is_none());
        let many = format!("/usr/bin/x{}", " a".repeat(MAX_ARGV_TOKENS));
        assert!(
            parse_desktop_entry(&format!("[Desktop Entry]\nName=X\nExec={many}\n"), "x").is_none()
        );
        // Spoofed keywords / traversal icon are cleared, not shown.
        let e = parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nKeywords=good\u{202e}evil;\nIcon=../../etc/passwd\n",
            "x",
        )
        .unwrap();
        assert!(e.keywords.is_empty() && e.icon_name.is_empty());
    }

    #[test]
    fn depth_url_scheme_credentials_and_duplicates() {
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ms-msdt:/id",
            "https://user:secret@example.com/",
            "example.com/no-scheme",
            "\\\\evil\\share",
        ] {
            assert!(
                parse_url_shortcut(&format!("[InternetShortcut]\nURL={url}\n"), "X").is_none(),
                "{url}"
            );
        }
        let e = parse_url_shortcut(
            "[InternetShortcut]\nURL=https://example.com/path?token=secret#frag\n",
            "X",
        )
        .unwrap();
        assert_eq!(e.description, "https://example.com/path");
        assert!(!e.description.contains("secret"));
        assert!(parse_url_shortcut(
            "[InternetShortcut]\nURL=https://example.com/\nIconFile=a.ico\nIconFile=b.ico\n",
            "X"
        )
        .is_none());
    }

    #[test]
    fn depth_fixture_rooted_ads_device_args_and_env_secret() {
        for target in [
            "\\Apps\\tool.exe",
            "/Apps/tool.exe",
            "C:\\Apps\\tool.exe:evil",
            "C:\\Apps.\\tool.exe",
            "C:\\CON\\tool.exe",
        ] {
            let e = parse_shortcut_fixture(&format!("Name=X\nTarget={target}\n")).unwrap();
            assert!(!e.launchable, "{target}: {}", e.note);
        }
        // A non-path environment variable is never expanded into
        // the entry (its value may be a secret).
        let e = parse_shortcut_fixture("Name=X\nTarget=%PATH%\\tool.exe\n").unwrap();
        assert!(!e.launchable);
        assert_eq!(e.argv[0], "%PATH%\\tool.exe");
        // Unbalanced arguments: listed, no guessed argv tokens.
        let e =
            parse_shortcut_fixture("Name=X\nTarget=C:\\Apps\\tool.exe\nArguments=\"unterminated\n")
                .unwrap();
        assert!(!e.launchable && e.argv.len() == 1);
        for text in [
            "Name=X\nTarget=C:\\Apps\\tool.exe\n[Section]\n",
            "Name=X\nTarget=C:\\Apps\\tool.exe\nUnknown=1\nUnknown=2\n",
            "Name=X\nTarget=C:\\Apps\\tool.exe\nbare\n",
        ] {
            assert!(parse_shortcut_fixture(text).is_none(), "{text:?}");
        }
        // NBSP is argument data, not a CommandLineToArgvW split.
        assert_eq!(split_windows_args("a\u{a0}b c"), vec!["a\u{a0}b", "c"]);
        assert!(split_windows_args("\"unterminated").is_empty());
    }

    #[test]
    fn depth_lnk_override_mismatch_rooted_and_placeholder() {
        use crate::lnk::{build_lnk, LnkFixture};
        for fx in [
            LnkFixture {
                local_base: Some("C:\\Apps\\tool.exe"),
                common_suffix: Some(""),
                environment_target: Some("%ProgramFiles%\\Evil\\evil.exe"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps\\tool.exe"),
                common_suffix: Some(""),
                shim_layer: Some("WINXPSP3"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps\\tool.exe"),
                common_suffix: Some(""),
                relative_path: Some(".\\evil.exe"),
                ..LnkFixture::default()
            },
        ] {
            let bytes = build_lnk(&fx);
            let e = parse_lnk_shortcut(
                &bytes,
                "Tool",
                "",
                Some(Path::new("C:\\Users\\x\\Programs")),
            )
            .unwrap();
            assert!(!e.launchable, "{:?}: {}", e.argv, e.note);
        }
        // Rooted relative path: current drive is unknown.
        let bytes = build_lnk(&LnkFixture {
            relative_path: Some("\\Apps\\tool.exe"),
            ..LnkFixture::default()
        });
        let e = parse_lnk_shortcut(&bytes, "Tool", "", None).unwrap();
        assert!(!e.launchable && e.note.contains("rooted"));
        // Spoofed placeholder name/folder never display raw.
        let e = lnk_placeholder("Bank\u{202e}login", "Util\u{200b}ities");
        assert_eq!(e.name, "Unnamed shortcut");
        assert!(!e.description.contains('\u{200b}'));
        assert!(e.keywords.is_empty());
    }

    #[test]
    fn depth_desktop_subdir_id_prefix_no_shadowing() {
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("kde")).unwrap();
        std::fs::write(
            base.join("foo.desktop"),
            "[Desktop Entry]\nName=Top Foo\nExec=/usr/bin/foo\n",
        )
        .unwrap();
        std::fs::write(
            base.join("kde").join("foo.desktop"),
            "[Desktop Entry]\nName=Kde Foo\nExec=/usr/bin/kde-foo\n",
        )
        .unwrap();
        let found = discover_desktop_in_dirs(std::slice::from_ref(&base));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|a| a.id == "desktop:foo"));
        assert!(found.iter().any(|a| a.id == "desktop:kde-foo"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn url_shortcut_duplicate_key_case_variant_poisons() {
        let ok = "[InternetShortcut]\nURL=https://example.com/\nIconFile=x.ico\n";
        assert!(parse_url_shortcut(ok, "Example").is_some());
        // Duplicate key, including a case variant, poisons
        // the whole file (never first-wins).
        let dup = "[InternetShortcut]\nURL=https://example.com/\nIconFile=a\niconfile=b\n";
        assert!(parse_url_shortcut(dup, "Example").is_none());
        let dup_url = "[InternetShortcut]\nURL=https://example.com/\nURL=https://evil.example/\n";
        assert!(parse_url_shortcut(dup_url, "Example").is_none());
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;

    #[test]
    fn chief1141_windows_reasons_dedup_alternating_components() {
        // Alternating bad component kinds defeat consecutive-only
        // dedup: thousands of copies of two reasons joined into
        // the entry note.
        let path = "C:\\".to_string() + &"..\\x:y\\".repeat(2_000) + "tool.exe";
        let reasons = windows_component_reasons(&path, "target");
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(reasons[0].contains("traversal"));
        assert!(reasons[1].contains("alternate-data-stream"));
        // Reserved-device + trailing-dot alternation likewise.
        let path = "C:\\".to_string() + &"CON\\bad.\\".repeat(500) + "tool.exe";
        let reasons = windows_component_reasons(&path, "target");
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        // A clean path stays clean.
        assert!(windows_component_reasons("C:\\Apps\\tool.exe", "target").is_empty());
    }

    #[test]
    fn chief1141_expand_env_vars_output_capped_and_cached() {
        // One bounded stored field must not amplify through
        // repeated references to a long (but in-cap) value.
        let value = format!("C:\\{}", "a".repeat(4_000));
        let mut lookups = 0usize;
        let input = "%PUBLIC%\\".repeat(100);
        let (out, unresolved) = expand_env_vars_with(&input, &mut |name| {
            lookups += 1;
            (name == "PUBLIC").then(|| value.clone())
        });
        assert!(unresolved, "over-cap expansion is unresolved, not spliced");
        assert_eq!(out, input, "stored spelling shown honestly");
        assert_eq!(lookups, 1, "repeated reference resolved once");
        // Ordinary expansion unchanged, case-insensitive.
        let (out, unresolved) = expand_env_vars_with("%public%\\tool.exe", &mut |name| {
            name.eq_ignore_ascii_case("PUBLIC")
                .then(|| "C:\\Users\\Public".to_string())
        });
        assert_eq!(out, "C:\\Users\\Public\\tool.exe");
        assert!(!unresolved);
        // Unknown variables stay unresolved in place.
        let (out, unresolved) = expand_env_vars_with("%NOPE%\\tool.exe", &mut |_| None);
        assert_eq!(out, "%NOPE%\\tool.exe");
        assert!(unresolved);
    }
}
