//! Saved views: named, persisted filter presets (source, levels,
//! query, provider, time window, sort). Plain-text format, one
//! `key=value` per line inside `[view]` blocks, so users can inspect
//! and hand-edit. Writes are atomic (temp file + rename) and never
//! touch OS logs — this is viewer state only.

use std::path::{Path, PathBuf};

use crate::analytics::EventSort;
use crate::{Filter, Level, LevelSet};

pub const MAX_VIEWS: usize = 64;
pub const MAX_NAME: usize = 64;
pub const MAX_FIELD: usize = 512;
pub const MAX_VIEWS_BYTES: u64 = 256 * 1024;

/// Folded identity for view names: Unicode lowercase, common
/// Latin accents decomposed to their base letter, combining
/// marks dropped, Unicode spaces folded to ASCII space. Thus
/// composed/decomposed "Café", "Änderung"/"änderung" and
/// NBSP-spaced names are one identity, not lookalike twins.
pub fn view_name_key(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        if ('\u{0300}'..='\u{036f}').contains(&c) {
            continue;
        }
        if c.is_whitespace() {
            out.push(' ');
            continue;
        }
        for lc in c.to_lowercase() {
            out.push(match lc {
                'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
                'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
                'ď' | 'đ' => 'd',
                'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
                'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
                'ĥ' | 'ħ' => 'h',
                'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
                'ĵ' => 'j',
                'ķ' => 'k',
                'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
                'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
                'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
                'ŕ' | 'ŗ' | 'ř' => 'r',
                'ś' | 'ŝ' | 'ş' | 'š' => 's',
                'ţ' | 'ť' | 'ŧ' => 't',
                'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
                'ý' | 'ÿ' | 'ŷ' => 'y',
                'ź' | 'ż' | 'ž' => 'z',
                'æ' => 'æ',
                'ß' => 'ß',
                other => other,
            });
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn same_view_name(a: &str, b: &str) -> bool {
    view_name_key(a) == view_name_key(b)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedView {
    pub name: String,
    pub source: Option<String>,
    pub filter: Filter,
    pub sort: EventSort,
}

impl SavedView {
    pub fn new(
        name: &str,
        source: Option<String>,
        filter: Filter,
        sort: EventSort,
    ) -> Result<Self, String> {
        // ASCII padding only, extended format set, and no silent
        // repair: an over-long field, unknown level bits, or an
        // inverted time window is refused, never truncated/masked
        // into a different view than the one requested.
        let name = name.trim_matches(|c| c == ' ' || c == '\t');
        // Unicode edge whitespace (NBSP, U+2000, ...) survives the
        // ASCII trim, serializes, then parse_views' Unicode trim
        // check poisons the block: save-then-unloadable. Refuse.
        if name.trim() != name {
            return Err("view name has edge whitespace".into());
        }
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return Err(format!("view name must be 1..={MAX_NAME} characters"));
        }
        let bad_text = |v: &str| {
            v.chars().any(|c| {
                c.is_control()
                    || (c as u32 & 0xffff) >= 0xfffe
                    || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{110bd}' | '\u{110cd}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
            })
        };
        if bad_text(name) || name.contains(['[', ']']) {
            return Err("view name contains illegal characters".into());
        }
        let check_field = |v: &str| -> Result<String, String> {
            if v.trim() != v {
                return Err("view field has edge whitespace".into());
            }
            if v.trim().is_empty() {
                // Empty optional (source=/provider=) round-trips
                // into an unknown-source hard error at apply time
                // instead of meaning "any". Refuse, don't repair.
                return Err("view field must not be empty".into());
            }
            if v.chars().count() > MAX_FIELD || bad_text(v) {
                return Err(format!(
                    "view field must be at most {MAX_FIELD} clean characters"
                ));
            }
            Ok(v.to_string())
        };
        if filter.levels.0 & !0b1_1111 != 0 {
            return Err("view levels contain unknown level bits".into());
        }
        if let (Some(from), Some(to)) = (filter.from_key, filter.to_key) {
            if from > to {
                return Err("view time window is inverted (from after to)".into());
            }
        }
        let mut filter = filter;
        if filter.query.chars().count() > MAX_FIELD || bad_text(&filter.query) {
            return Err(format!(
                "view field must be at most {MAX_FIELD} clean characters"
            ));
        }
        filter.provider = filter.provider.as_deref().map(check_field).transpose()?;
        filter.source = filter.source.as_deref().map(check_field).transpose()?;
        Ok(SavedView {
            name: name.to_string(),
            source: source.as_deref().map(check_field).transpose()?,
            filter,
            sort,
        })
    }

    /// One-line summary for lists/agent output. Fields are
    /// public, so a hand-built view may carry hostile text:
    /// every field is sanitized, capped and flattened here so
    /// the summary is always exactly one clean line.
    pub fn summary(&self) -> String {
        fn clean(s: &str, cap: usize) -> String {
            crate::sanitize_log_text(s, cap)
                .chars()
                .map(|c| {
                    if matches!(c, '\n' | '\r' | '\t') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect()
        }
        let levels: Vec<&str> = Level::ALL
            .iter()
            .filter(|l| self.filter.levels.contains(**l))
            .map(|l| l.label())
            .collect();
        // Every free-text field Debug-quoted: an unquoted provider
        // like `x sort=Severity` minted a second apparent sort=
        // field in list/agent output.
        format!(
            "{:?}: source={} filter_source={} levels={} query={:?} provider={} sort={} from={:?} to={:?}",
            clean(&self.name, MAX_NAME),
            self.source.as_deref().map(|s| format!("{:?}", clean(s, MAX_FIELD))).unwrap_or_else(|| "<any>".into()),
            self.filter.source.as_deref().map(|s| format!("{:?}", clean(s, MAX_FIELD))).unwrap_or_else(|| "<any>".into()),
            if levels.is_empty() {
                "none".into()
            } else {
                levels.join("+")
            },
            clean(&self.filter.query, MAX_FIELD),
            self.filter.provider.as_deref().map(|s| format!("{:?}", clean(s, MAX_FIELD))).unwrap_or_else(|| "<any>".into()),
            self.sort.label(), self.filter.from_key, self.filter.to_key,
        )
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of `esc`: only `\\`, `\n`, `\r` decode. A foreign
/// escape (`\q`) or trailing backslash is malformed, never an
/// identity rewrite of the stored value.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Canonical decimal: optional `-`, digits, no `+`, no leading zeros,
/// no `-0`. `serialize_views` only ever writes this form.
fn canonical_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Serialize validated views. Fallible: more than MAX_VIEWS,
/// duplicate folded names, or a hand-built view that fails
/// `SavedView::new` is an error, never silent truncation,
/// masking, or an unloadable file.
pub fn serialize_views(views: &[SavedView]) -> Result<String, String> {
    if views.len() > MAX_VIEWS {
        return Err(format!("saved-view limit ({MAX_VIEWS}) exceeded"));
    }
    let mut normalized: Vec<SavedView> = Vec::with_capacity(views.len());
    for v in views {
        let v = SavedView::new(&v.name, v.source.clone(), v.filter.clone(), v.sort)?;
        if normalized.iter().any(|x| same_view_name(&x.name, &v.name)) {
            return Err(format!("duplicate saved view name {:?}", v.name));
        }
        normalized.push(v);
    }
    let mut out = String::from("# Crabby Event Viewer saved views v1\n");
    for v in &normalized {
        out.push_str("[view]\n");
        out.push_str(&format!("name={}\n", esc(&v.name)));
        if let Some(s) = &v.source {
            out.push_str(&format!("source={}\n", esc(s)));
        }
        // The filter's own source restriction is distinct from
        // the view's source and must round-trip, not vanish.
        if let Some(s) = &v.filter.source {
            out.push_str(&format!("filter_source={}\n", esc(s)));
        }
        out.push_str(&format!("levels={}\n", v.filter.levels.0));
        if !v.filter.query.is_empty() {
            out.push_str(&format!("query={}\n", esc(&v.filter.query)));
        }
        if let Some(p) = &v.filter.provider {
            out.push_str(&format!("provider={}\n", esc(p)));
        }
        if let Some(f) = v.filter.from_key {
            out.push_str(&format!("from={f}\n"));
        }
        if let Some(t) = v.filter.to_key {
            out.push_str(&format!("to={t}\n"));
        }
        out.push_str(&format!("sort={}\n", v.sort.label()));
    }
    Ok(out)
}

/// Tolerant parse: malformed blocks/keys are skipped, never fatal;
/// duplicate names keep the first. Returns (views, skipped_blocks).
pub fn parse_views(text: &str) -> (Vec<SavedView>, usize) {
    if text.len() as u64 > MAX_VIEWS_BYTES {
        return (Vec::new(), 1);
    }
    let mut views: Vec<SavedView> = Vec::new();
    let mut header_seen = false;
    let mut skipped = 0usize;
    // (name, source, filter, sort, seen keys, malformed)
    type Cur = (String, Option<String>, Filter, EventSort, Vec<String>, bool);
    let mut cur: Option<Cur> = None;
    let flush = |cur: &mut Option<Cur>, views: &mut Vec<SavedView>, skipped: &mut usize| {
        if let Some((name, source, filter, sort, seen, bad)) = cur.take() {
            // Writer blocks always carry name+levels+sort: a
            // truncated block is malformed, not a default view.
            let complete = ["name", "levels", "sort"]
                .iter()
                .all(|k| seen.iter().any(|x| x == k));
            match SavedView::new(&name, source, filter, sort) {
                Ok(v)
                    if !bad
                        && complete
                        && !views
                            .iter()
                            .any(|x: &SavedView| same_view_name(&x.name, &v.name))
                        && views.len() < MAX_VIEWS =>
                {
                    views.push(v)
                }
                _ => *skipped += 1,
            }
        }
    };
    for line in text.split('\n') {
        // Exact writer grammar: LF lines, no trim repair. A
        // padded/NBSP/CRLF line poisons its block (or, before any
        // block, is skipped as junk that mints nothing).
        if line.contains('\r') {
            if let Some((.., bad)) = cur.as_mut() {
                *bad = true;
            } else if !line.is_empty() {
                skipped += 1;
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            // Only the writer's exact v1 header is a comment;
            // any other #-line is foreign content a save would
            // silently drop, so it counts as skipped/malformed.
            if line != "# Crabby Event Viewer saved views v1" || cur.is_some() || header_seen {
                skipped += 1;
            } else {
                header_seen = true;
            }
            continue;
        }
        if line == "[view]" {
            flush(&mut cur, &mut views, &mut skipped);
            cur = Some((
                String::new(),
                None,
                Filter::default(),
                EventSort::Newest,
                Vec::new(),
                false,
            ));
            continue;
        }
        let Some((k, val)) = line.split_once('=') else {
            // Junk line inside a block poisons it; outside any
            // block it is foreign content (a notes file pointed
            // at the views path loaded as Ok([]) and a later
            // save clobbered it). Count it skipped so strict
            // load refuses.
            if let Some((.., bad)) = cur.as_mut() {
                *bad = true;
            } else {
                skipped += 1;
            }
            continue;
        };
        let Some((name, source, filter, sort, seen, bad)) = cur.as_mut() else {
            skipped += 1;
            continue;
        };
        // Exact keys, no duplicates, no unknown keys: a second
        // occurrence or foreign key poisons the block rather
        // than first-wins/defaulting into a different view.
        // Malformed values likewise skip the whole block.
        if k.trim() != k
            || seen.iter().any(|x| x == k)
            || !matches!(
                k,
                "name"
                    | "source"
                    | "filter_source"
                    | "levels"
                    | "query"
                    | "provider"
                    | "from"
                    | "to"
                    | "sort"
            )
        {
            *bad = true;
            continue;
        }
        seen.push(k.to_string());
        // Writer never pads name/numeric/sort values (name is
        // trimmed on construction); padded spellings poison.
        // Free-text fields may legitimately carry edge spaces.
        if matches!(k, "name" | "levels" | "from" | "to" | "sort") && val.trim() != val {
            *bad = true;
            continue;
        }
        match k {
            "name" => match unesc(val) {
                Some(v) => *name = v,
                None => *bad = true,
            },
            "source" => match unesc(val) {
                Some(v) => *source = Some(v),
                None => *bad = true,
            },
            "filter_source" => match unesc(val) {
                Some(v) => filter.source = Some(v),
                None => *bad = true,
            },
            "levels" => match canonical_i64(val) {
                Some(n) if (0..=31).contains(&n) => filter.levels = LevelSet(n as u8),
                _ => *bad = true,
            },
            "query" => match unesc(val) {
                Some(v) => filter.query = v,
                None => *bad = true,
            },
            "provider" => match unesc(val) {
                Some(v) => filter.provider = Some(v),
                None => *bad = true,
            },
            "from" => match canonical_i64(val) {
                Some(n) => filter.from_key = Some(n),
                None => *bad = true,
            },
            "to" => match canonical_i64(val) {
                Some(n) => filter.to_key = Some(n),
                None => *bad = true,
            },
            "sort" => match EventSort::parse(val) {
                Some(v) => *sort = v,
                None => *bad = true,
            },
            _ => {}
        }
    }
    flush(&mut cur, &mut views, &mut skipped);
    (views, skipped)
}

/// Default state path: `$CRABBY_EV_VIEWS`, else
/// `$XDG_CONFIG_HOME/crabby/eventviewer-views.txt`, else
/// `$HOME/.config/crabby/eventviewer-views.txt`.
/// Fallible path resolution: a set-but-invalid selector
/// (relative, empty, non-UTF-8) is a hard error, never a silent
/// fallback to the real store — that fallback defeated exactly
/// the test/demo isolation the variable was set for.
pub fn default_views_path_checked() -> Result<Option<PathBuf>, String> {
    fn selector(var: &str) -> Result<Option<PathBuf>, String> {
        match std::env::var_os(var) {
            None => Ok(None),
            Some(v) => {
                let p = PathBuf::from(v);
                // Absolute only: a relative path resolves against
                // the cwd, where a planted views file could be
                // read/overwritten. Non-UTF-8 is not repaired.
                if p.is_absolute() && p.to_str().is_some() {
                    Ok(Some(p))
                } else {
                    Err(format!(
                        "{var} is set but is not an absolute UTF-8 path; refusing to fall back"
                    ))
                }
            }
        }
    }
    if let Some(p) = selector("CRABBY_EV_VIEWS")? {
        return Ok(Some(p));
    }
    if let Some(x) = selector("XDG_CONFIG_HOME")? {
        return Ok(Some(x.join("crabby/eventviewer-views.txt")));
    }
    Ok(selector("HOME")?.map(|h| h.join(".config/crabby/eventviewer-views.txt")))
}

pub fn default_views_path() -> Option<PathBuf> {
    default_views_path_checked().ok().flatten()
}

/// Effective uid on Unix (no libc crate; the symbol is in the
/// system C library every Unix target already links).
#[cfg(unix)]
fn euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

/// On Unix the views file and its parent directory must belong
/// to the effective user and not be group/world-writable:
/// otherwise another local user could plant or rewrite views
/// that this process then trusts (and a later save would
/// launder them into an owner-only file).
#[cfg(unix)]
fn check_owner_mode(meta: &std::fs::Metadata, what: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    if meta.uid() != euid() {
        return Err(format!(
            "saved views {} is not owned by the current user; refusing",
            what.display()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "saved views {} is group/world-writable; refusing",
            what.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_parent(path: &Path) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat saved views parent {}: {e}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "saved views parent {} is not a plain directory",
            parent.display()
        ));
    }
    check_owner_mode(&meta, parent)?;
    Ok((meta.dev(), meta.ino()))
}

pub fn load_views(path: &Path) -> Result<Vec<SavedView>, String> {
    use std::io::Read;
    // Open once, nonblocking + no-follow on Unix, fstat the fd:
    // metadata-then-open let a FIFO swap hang the load and a
    // symlink swap read a different file than was checked.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000 | 0o400000; // O_NONBLOCK|O_NOFOLLOW
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004 | 0x0100;
        opts.custom_flags(flags);
    }
    let f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read saved views {}: {e}", path.display())),
    };
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read saved views {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "saved views {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        check_owner_mode(&meta, path)?;
        check_parent(path)?;
    }
    if meta.len() > MAX_VIEWS_BYTES {
        return Err(format!(
            "saved views {} exceeds {MAX_VIEWS_BYTES} bytes; refusing to load",
            path.display()
        ));
    }
    let mut text = String::new();
    // Read MAX+1: growth past the cap refuses, never truncates.
    f.take(MAX_VIEWS_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read saved views {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_VIEWS_BYTES {
        return Err(format!(
            "saved views {} exceeds {MAX_VIEWS_BYTES} bytes; refusing to load",
            path.display()
        ));
    }
    // A foreign file (notes, another app's config) must refuse,
    // not load as an empty list a later save replaces. The
    // writer always emits the v1 header as the first line.
    if text.lines().next() != Some("# Crabby Event Viewer saved views v1") {
        return Err(format!(
            "saved views {} has no Crabby v1 header; refusing to load or replace a foreign file",
            path.display()
        ));
    }
    let (views, skipped) = parse_views(&text);
    if skipped > 0 {
        // A partially-parseable file must surface as an error,
        // never as a shorter view list: a caller that then saves
        // would silently clobber the skipped blocks for good.
        return Err(format!(
            "saved views {} has {skipped} malformed/duplicate block(s); refusing to load a partial list",
            path.display()
        ));
    }
    Ok(views)
}

/// Atomic save: write sibling temp file, rename over target.
pub fn save_views(path: &Path, views: &[SavedView]) -> Result<(), String> {
    // Revalidate AND serialize the normalized views: public
    // fields let hand-built views bypass SavedView::new (a
    // padded name would serialize into a block parse_views then
    // poisons). Case-insensitive duplicates are refused rather
    // than written into a file whose load would skip one.
    if views.len() > MAX_VIEWS {
        return Err(format!("saved-view limit ({MAX_VIEWS}) exceeded"));
    }
    let mut normalized: Vec<SavedView> = Vec::with_capacity(views.len());
    for v in views {
        let v = SavedView::new(&v.name, v.source.clone(), v.filter.clone(), v.sort)?;
        if normalized
            .iter()
            .any(|x: &SavedView| same_view_name(&x.name, &v.name))
        {
            return Err(format!("duplicate saved view name {:?}", v.name));
        }
        normalized.push(v);
    }
    // Serialize and size-check before creating anything: an
    // oversize save must leave no temp file behind (repeated
    // leaks exhausted the temp-name space and DoSed saving).
    let serialized = serialize_views(&normalized)?;
    if serialized.len() as u64 > MAX_VIEWS_BYTES {
        return Err(format!(
            "saved views serialize to {} bytes, over the {MAX_VIEWS_BYTES} load cap; refusing to replace a loadable file with an unloadable one",
            serialized.len()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            // Newly created parents are owner-only (0700) on
            // Unix, not umask-default world-readable.
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    // An existing target must parse strictly as our format
    // before it is replaced: save alone (no prior load) must
    // not clobber a foreign/malformed file.
    if path.exists() {
        load_views(path)?;
    }
    #[cfg(unix)]
    let parent_id = {
        let id = check_parent(path)?;
        // An existing target must be ours and not group/world-
        // writable, and never a symlink (load refuses those;
        // save must not launder one into a regular file).
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "saved views {} is not a regular file; refusing to replace it",
                        path.display()
                    ));
                }
                check_owner_mode(&meta, path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
        }
        id
    };
    // Unique create_new temp (never follow a planted symlink at a
    // predictable path), owner-only on Unix, fsync before rename.
    let mut tmp = path.with_extension("txt.tmp");
    let mut file = None;
    for n in 0..100u32 {
        tmp = path.with_extension(format!("txt.tmp.{}-{n}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        }
    }
    let mut file =
        file.ok_or_else(|| format!("cannot create temp file beside {}", path.display()))?;
    use std::io::Write;
    if let Err(e) = file
        .write_all(serialized.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", tmp.display()));
    }
    drop(file);
    // Re-check the parent right before the rename: it must not
    // have been swapped for a foreign/writable directory while
    // the temp file was being written.
    #[cfg(unix)]
    match check_parent(path) {
        Ok(id) if id == parent_id => {}
        Ok(_) => {
            let _ = std::fs::remove_file(&tmp);
            return Err("saved views parent changed during save; refusing".into());
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {e}", path.display()));
    }
    // Parent fsync so the rename survives a crash (Unix).
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// Insert or replace by name (case-insensitive); enforces MAX_VIEWS.
/// The incoming view is revalidated/normalized first (public
/// fields can bypass `SavedView::new`); on error `views` is
/// left unchanged.
pub fn upsert_view(views: &mut Vec<SavedView>, view: SavedView) -> Result<(), String> {
    let view = SavedView::new(&view.name, view.source, view.filter, view.sort)?;
    if let Some(slot) = views
        .iter_mut()
        .find(|v| same_view_name(&v.name, &view.name))
    {
        *slot = view;
        return Ok(());
    }
    if views.len() >= MAX_VIEWS {
        return Err(format!("saved-view limit ({MAX_VIEWS}) reached"));
    }
    views.push(view);
    Ok(())
}

pub fn delete_view(views: &mut Vec<SavedView>, name: &str) -> bool {
    let before = views.len();
    views.retain(|v| !same_view_name(&v.name, name));
    views.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SavedView {
        SavedView::new(
            "Errors only",
            Some("journal".into()),
            Filter {
                query: "sshd failed".into(),
                levels: LevelSet::at_least(Level::Error),
                source: None,
                provider: Some("sshd".into()),
                from_key: Some(100),
                to_key: Some(200),
            },
            EventSort::Oldest,
        )
        .unwrap()
    }

    #[test]
    fn round_trip() {
        let views = vec![sample()];
        let (back, skipped) = parse_views(&serialize_views(&views).unwrap());
        assert_eq!(skipped, 0);
        assert_eq!(back, views);
    }

    #[test]
    fn tolerant_parse_skips_bad_and_dupes() {
        // Unknown key poisons its block (proof150 exact grammar).
        let text = "[view]\nname=\n[view]\nname=Ok\nlevels=31\nsort=Newest first\n[view]\nname=ok\n[view]\nname=Masked\nlevels=99\n";
        let (views, skipped) = parse_views(text);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].filter.levels.0, 0b1_1111);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn name_validation_and_upsert_delete() {
        assert!(SavedView::new("  ", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("[x]", None, Filter::default(), EventSort::Newest).is_err());
        let mut views = vec![sample()];
        let mut v2 = sample();
        v2.filter.query = "changed".into();
        upsert_view(&mut views, v2).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].filter.query, "changed");
        assert!(delete_view(&mut views, "errors ONLY"));
        assert!(!delete_view(&mut views, "errors only"));
    }

    #[test]
    fn oversized_views_file_refused_and_fields_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-views-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("views.txt");
        std::fs::write(&path, "x".repeat((MAX_VIEWS_BYTES + 1) as usize)).unwrap();
        assert!(load_views(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(SavedView::new(
            "Ok",
            Some("s".repeat(5000)),
            Filter {
                query: "q".repeat(5000),
                ..Default::default()
            },
            EventSort::Newest,
        )
        .is_err());
        assert!(SavedView::new(
            "bad\u{202e}name",
            None,
            Filter::default(),
            EventSort::Newest
        )
        .is_err());
    }

    #[test]
    fn file_save_load_atomic() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-views-{}", std::process::id()));
        let path = dir.join("views.txt");
        save_views(&path, &[sample()]).unwrap();
        assert_eq!(load_views(&path).unwrap(), vec![sample()]);
        assert!(std::fs::read_dir(&dir).unwrap().count() == 1);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_views(&path).unwrap().is_empty());
    }
    #[test]
    fn proof38_strict_escapes_first_wins_canonical() {
        // Foreign escape must not launder identity (name "a\qb" != "aqb").
        let (v, skipped) = parse_views("[view]\nname=a\\qb\n");
        assert!(v.is_empty() && skipped == 1, "{v:?}");
        let (v, _) = parse_views("[view]\nname=Ok\\\n");
        assert!(v.is_empty(), "trailing backslash refused: {v:?}");
        // Duplicate keys poison the block (proof150): appended
        // lines cannot rewrite, and first-wins mints no identity.
        let (v, skipped) = parse_views("[view]\nname=First\nname=Second\nquery=keep\nquery=evil\nlevels=1\nlevels=31\nsort=oldest\nsort=newest\n");
        assert!(v.is_empty() && skipped == 1, "{v:?}");
        // Non-canonical numerics / bad sort skip the block.
        for bad in [
            "levels=+1",
            "levels=01",
            "from=+1",
            "from=001",
            "from=-0",
            "to= 1x",
            "sort=bogus",
        ] {
            let (v, skipped) = parse_views(&format!("[view]\nname=Ok\n{bad}\n"));
            assert!(v.is_empty() && skipped == 1, "{bad}: {v:?}");
        }
        // Format-char name spoofing refused.
        assert!(SavedView::new("a\u{200b}b", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("a\u{2060}b", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("a\u{00ad}b", None, Filter::default(), EventSort::Newest).is_err());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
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
            assert!(
                SavedView::new(
                    &format!("a{c}b"),
                    None,
                    Filter::default(),
                    EventSort::Newest
                )
                .is_err(),
                "{c:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_views_exact_writer_grammar() {
        // No trim repair: padded/NBSP/CRLF lines, keys or values poison.
        for text in [
            " [view]\nname=Ok\n",
            "[view] \nname=Ok\n",
            "\u{00a0}[view]\nname=Ok\n",
            "[view]\r\nname=Ok\r\n",
            "[view]\n name=Ok\n",
            "[view]\nname =Ok\n",
            "[view]\nname= Ok\n",
            "[view]\nname=Ok \n",
            "[view]\nname=\u{00a0}Ok\n",
        ] {
            let (v, skipped) = parse_views(text);
            assert!(v.is_empty(), "{text:?}: {v:?} skipped={skipped}");
        }
        // Unknown keys, junk lines and duplicate keys poison the block.
        for text in [
            "[view]\nname=Ok\nbogus=x\n",
            "[view]\nname=Ok\njunkline\n",
            "[view]\nname=First\nname=Second\n",
            "[view]\nname=Ok\nlevels=1\nlevels=31\n",
            "name=Ok\n[view]\nname=Real\n",
        ] {
            let (v, _) = parse_views(text);
            assert!(v.iter().all(|x| x.name == "Real"), "{text:?}: {v:?}");
            if !text.contains("Real") {
                assert!(v.is_empty(), "{text:?}: {v:?}");
            }
        }
        // Writer output and comment/blank lines still parse.
        let (v, skipped) = parse_views(
            "# Crabby Event Viewer saved views v1\n\n[view]\nname=Ok\nlevels=31\nsort=Newest first\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(skipped, 0);
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_sort_exact_writer_label() {
        for (val, ok) in [
            ("Newest first", true),
            ("Oldest first", true),
            ("Severity", true),
            ("Provider", true),
            ("newest", false),
            ("newest first", false),
            ("NEWEST FIRST", false),
            ("oldest", false),
        ] {
            let (v, _) = parse_views(&format!("[view]\nname=Ok\nlevels=31\nsort={val}\n"));
            assert_eq!(!v.is_empty(), ok, "{val:?}");
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-ev-views-hard-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn view(name: &str) -> SavedView {
        SavedView::new(name, None, Filter::default(), EventSort::Newest).unwrap()
    }

    #[test]
    fn filter_source_round_trips_distinctly() {
        let v = SavedView::new(
            "Scoped",
            Some("journal".into()),
            Filter {
                source: Some("file:/var/log/syslog".into()),
                ..Default::default()
            },
            EventSort::Newest,
        )
        .unwrap();
        let text = serialize_views(std::slice::from_ref(&v)).unwrap();
        assert!(
            text.contains("filter_source=file:/var/log/syslog\n"),
            "{text}"
        );
        let (back, skipped) = parse_views(&text);
        assert_eq!(skipped, 0);
        assert_eq!(back, vec![v]);
    }

    #[test]
    fn load_refuses_partial_list_and_save_normalizes() {
        let dir = tmpdir("partial");
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("views.txt");
        // One good block + one malformed: load must error, not
        // hand back a shorter list a later save would clobber with.
        std::fs::write(
            &path,
            "# Crabby Event Viewer saved views v1\n[view]\nname=Good\nlevels=31\nsort=Newest first\n[view]\nname=Bad\nlevels=99\nsort=Newest first\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_views(&path).is_err());
        // Save over the malformed file refuses (no clobber).
        assert!(save_views(&path, &[view("Two")]).is_err());
        // Hand-built padded name: save serializes the normalized
        // view, so the file loads back instead of poisoning.
        let path = dir.join("views2.txt");
        let mut padded = view("Padded");
        padded.name = "  Padded  ".into();
        save_views(&path, &[padded]).unwrap();
        assert_eq!(load_views(&path).unwrap(), vec![view("Padded")]);
        // Case-insensitive duplicates refused, file untouched.
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(save_views(&path, &[view("Dup"), view("dup")]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_revalidates_and_summary_is_one_clean_line() {
        let mut views = vec![view("Keep")];
        let mut bad = view("Keep");
        bad.name = "bad\u{fff9}name".into();
        assert!(upsert_view(&mut views, bad).is_err());
        assert_eq!(views, vec![view("Keep")], "unchanged on error");
        for c in ['\u{fff9}', '\u{fffb}'] {
            assert!(
                SavedView::new(
                    &format!("a{c}b"),
                    None,
                    Filter::default(),
                    EventSort::Newest
                )
                .is_err(),
                "{c:?}"
            );
        }
        let mut hostile = view("Ok");
        hostile.name = "evil\nfake: source=x".repeat(20);
        hostile.filter.query = "q\t[31m\u{202e}".into();
        let summary = hostile.summary();
        assert!(
            !summary.contains(['\n', '\r', '\t', '\u{202e}']),
            "{summary:?}"
        );
        assert!(summary.chars().count() < 400, "{summary:?}");
    }

    #[cfg(unix)]
    #[test]
    fn parent_created_0700_and_writable_parent_or_file_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tmpdir("modes");
        let path = dir.join("nested/views.txt");
        save_views(&path, &[view("One")]).unwrap();
        for d in [&dir, &dir.join("nested")] {
            let mode = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", d.display());
        }
        // Group/world-writable file: load and save both refuse.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_views(&path).is_err());
        assert!(save_views(&path, &[view("Two")]).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Group/world-writable parent: load and save both refuse.
        let parent = dir.join("nested");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(load_views(&path).is_err());
        assert!(save_views(&path, &[view("Two")]).is_err());
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(load_views(&path).unwrap(), vec![view("One")]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
