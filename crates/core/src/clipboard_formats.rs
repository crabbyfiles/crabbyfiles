//! File-clipboard wire formats: parse and encode every shape another
//! file manager can put on the clipboard (or hand us as drag data),
//! so copy/cut/paste interoperates instead of only understanding
//! CrabbyFiles' own marker text.
//!
//! Formats, all pure std and defensive (caps on count/length, NUL
//! rejection, no panics on hostile bytes):
//!
//! - CrabbyFiles marker text (`crabbyfiles-clipboard-v1:copy|cut`
//!   followed by one path per line) — the private target that
//!   preserves cut where the OS clipboard has no effect channel
//!   (macOS), and the fallback vocabulary everywhere else.
//! - `text/uri-list` (RFC 2483): CRLF lines, `#` comments,
//!   `file://` URIs with percent-decoding, `localhost`/empty host,
//!   Windows drive URIs (`file:///C:/...`). Non-file URIs are
//!   counted as skipped, never silently turned into paths.
//! - `x-special/gnome-copied-files`: first line `copy` or `cut`,
//!   then `file://` URIs (Nautilus/Nemo/Caja).
//! - Plain path lists: one absolute path per line, optionally
//!   single/double quoted (terminal "copy as path" output).
//! - Windows `CF_HDROP` (`DROPFILES` + double-NUL-terminated
//!   UTF-16LE or ANSI path list) and the companion
//!   `Preferred DropEffect` DWORD (DROPEFFECT copy/move/link).
//! - macOS `NSFilenamesPboardType`: an XML plist array of strings.
//!
//! `FileClipboardOffer` bundles every encoding as one multi-target
//! offer; the platform backends own it per OS (X11/Wayland targets,
//! Windows `CF_HDROP` + `Preferred DropEffect`, macOS filenames
//! plist + marker), and `parse_clipboard_target` is the matching
//! read side for whichever target a paste negotiates.

use std::path::PathBuf;

/// Marker line the app writes as clipboard text today.
pub const CRABBY_CLIP_MARKER: &str = "crabbyfiles-clipboard-v1";
/// Hard cap on paths accepted from one clipboard payload. A hostile
/// or buggy owner must not make paste queue unbounded work.
pub const MAX_CLIPBOARD_PATHS: usize = 10_000;
/// Hard cap on one path's length (bytes/chars as applicable).
pub const MAX_CLIPBOARD_PATH_LEN: usize = 32_768;
/// Hard cap on a whole text payload we will scan line by line.
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// What the source asked the destination to do with the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardEffect {
    Copy,
    /// Cut: move, then the source is gone (Explorer/Nautilus cut).
    Move,
    /// Create links/shortcuts (Windows DROPEFFECT_LINK).
    Link,
}

impl ClipboardEffect {
    pub fn is_cut(self) -> bool {
        self == ClipboardEffect::Move
    }
    /// Windows DROPEFFECT value.
    pub fn drop_effect_dword(self) -> u32 {
        match self {
            ClipboardEffect::Copy => 1,
            ClipboardEffect::Move => 2,
            ClipboardEffect::Link => 4,
        }
    }
    pub fn from_drop_effect_dword(v: u32) -> Option<Self> {
        // DROPEFFECT is a bitmask; a paste source sets exactly one
        // of copy/move/link. Prefer move > link > copy when a
        // sender sets several (move is the destructive reading and
        // the one Explorer honors for cut).
        if v & 2 != 0 {
            Some(ClipboardEffect::Move)
        } else if v & 4 != 0 {
            Some(ClipboardEffect::Link)
        } else if v & 1 != 0 {
            Some(ClipboardEffect::Copy)
        } else {
            None
        }
    }
}

/// Which wire format a payload was recognized as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFormat {
    CrabbyMarker,
    UriList,
    GnomeCopiedFiles,
    PlainPaths,
    CfHdrop,
    MacFilenamesPlist,
}

impl ClipboardFormat {
    pub fn id(self) -> &'static str {
        match self {
            ClipboardFormat::CrabbyMarker => "crabbyfiles-marker",
            ClipboardFormat::UriList => "text/uri-list",
            ClipboardFormat::GnomeCopiedFiles => "x-special/gnome-copied-files",
            ClipboardFormat::PlainPaths => "plain-paths",
            ClipboardFormat::CfHdrop => "CF_HDROP",
            ClipboardFormat::MacFilenamesPlist => "NSFilenamesPboardType",
        }
    }
}

/// A parsed file clipboard payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClipboard {
    pub effect: ClipboardEffect,
    pub paths: Vec<PathBuf>,
    pub format: ClipboardFormat,
    /// Lines/entries that were present but not usable as local
    /// file paths (non-file URIs, remote hosts, junk lines).
    pub skipped: usize,
    /// True when the path cap stopped collection early.
    pub truncated: bool,
    seen: std::collections::HashSet<PathBuf>,
}

impl FileClipboard {
    fn new(format: ClipboardFormat) -> Self {
        Self {
            effect: ClipboardEffect::Copy,
            paths: Vec::new(),
            format,
            skipped: 0,
            truncated: false,
            seen: std::collections::HashSet::new(),
        }
    }
    fn push(&mut self, path: PathBuf) {
        if self.paths.len() >= MAX_CLIPBOARD_PATHS {
            self.truncated = true;
            return;
        }
        if path.as_os_str().is_empty() || !self.seen.insert(path.clone()) {
            return;
        }
        self.paths.push(path);
    }
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Percent-decode one URI component. Invalid `%` sequences are kept
/// literal (a file really named `100%.txt` copied by a sender that
/// forgot to encode must still paste); decoded bytes must be valid
/// UTF-8 or the whole component is rejected.
pub fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return Some(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u8;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent-encode a path for a `file://` URI: unreserved bytes and
/// `/` (plus `:` for a Windows drive) pass through, everything else
/// is `%XX` uppercase.
pub fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `file://` URI for a local path (Unix `/a b` -> `file:///a%20b`,
/// Windows `C:\a b` -> `file:///C:/a%20b`, UNC `\\srv\sh\f` ->
/// `file://srv/sh/f`).
pub fn file_uri_for_path(path: &std::path::Path) -> String {
    let raw = path.display().to_string();
    if let Some(rest) = raw.strip_prefix("\\\\") {
        let rest = rest.replace('\\', "/");
        return format!("file://{}", percent_encode_path(&rest));
    }
    let normalized = if raw.len() >= 3
        && raw.as_bytes()[1] == b':'
        && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/')
    {
        raw.replace('\\', "/")
    } else {
        raw
    };
    if normalized.starts_with('/') {
        format!("file://{}", percent_encode_path(&normalized))
    } else {
        format!("file:///{}", percent_encode_path(&normalized))
    }
}

/// Local path from a `file://` URI, or `None` for non-file URIs,
/// remote hosts, and malformed input. Accepts `file:///path`,
/// `file://localhost/path`, `file:/path`, and Windows drive forms
/// (`file:///C:/path`, `file:///C|/path` legacy). A decoded path
/// opening with two separators (`file:////host/share`,
/// `file:///%5C%5Chost%5Cshare`) is a UNC form, however it was
/// spelled, and is refused — mirroring
/// `links::path_from_file_url`.
pub fn path_from_file_uri(uri: &str) -> Option<PathBuf> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("file://")
        .or_else(|| uri.strip_prefix("file:"))?;
    // Strip any fragment/query a sender appended; a literal # or ?
    // in a filename arrives percent-encoded in a well-formed URI.
    let rest = rest.split(['#', '?']).next().unwrap_or(rest);
    let path_part = if let Some(after) = rest.strip_prefix("localhost/") {
        format!("/{after}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        // file://host/path: only an empty/localhost host is local.
        // A UNC-style host becomes \\host\path on Windows-shaped
        // input; on Unix it is not a local path, so reject it
        // rather than inventing one.
        let (host, tail) = rest.split_once('/')?;
        if host.is_empty() {
            format!("/{tail}")
        } else if cfg!(windows) {
            format!("\\\\{host}\\{}", tail.replace('/', "\\"))
        } else {
            return None;
        }
    };
    let decoded = percent_decode(&path_part)?;
    if decoded.contains('\0') || decoded.len() > MAX_CLIPBOARD_PATH_LEN {
        return None;
    }
    // A decoded path opening with two separators (`//host/share`,
    // `/\host\share`, or the percent-encoded spellings) is a UNC
    // remote-host form on Windows and implementation-defined on
    // POSIX. It must not slip past the remote-host refusal above
    // just because the URI authority was empty/localhost: refuse
    // rather than guess which reader's meaning wins (parity with
    // `links::path_from_file_url`). The deliberate Windows
    // `file://host/share` -> `\\host\share` form above opens with
    // backslashes, not `/`, and is unaffected; a backslash deeper
    // in the path stays filename data.
    let db = decoded.as_bytes();
    if db.len() >= 2 && db[0] == b'/' && matches!(db[1], b'/' | b'\\') {
        return None;
    }
    // /C:/... or /C|/... -> C:\... (only when it really looks like
    // a drive, so a Unix folder named "c:" is untouched... it has
    // no slash after the colon in that case).
    let b = decoded.as_bytes();
    if b.len() >= 4
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && (b[2] == b':' || b[2] == b'|')
        && b[3] == b'/'
    {
        return Some(PathBuf::from(format!(
            "{}:{}",
            b[1] as char,
            decoded[3..].replace('/', "\\")
        )));
    }
    Some(PathBuf::from(decoded))
}

fn clean_path_line(line: &str) -> Option<PathBuf> {
    let mut s = line.trim().trim_end_matches('\r').trim();
    if s.is_empty() || s.contains('\0') || s.len() > MAX_CLIPBOARD_PATH_LEN {
        return None;
    }
    // Quoted paths from terminals / "Copy as path" (Windows quotes
    // each path). Only strip a matched pair around the whole line.
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    if let Some(p) = path_from_file_uri(s) {
        return Some(p);
    }
    // A URI with another scheme is not a path.
    if s.contains("://") {
        return None;
    }
    Some(PathBuf::from(s))
}

/// Parse clipboard *text* in any recognized format. Returns `None`
/// when the text is not a file list at all (ordinary prose must
/// paste as text, not as a failed file operation): plain-path
/// recognition requires every non-empty line to look like an
/// absolute path or file URI.
pub fn parse_clipboard_text(text: &str) -> Option<FileClipboard> {
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        return None;
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // CrabbyFiles marker (current app payload).
    if let Some(rest) = text.strip_prefix(CRABBY_CLIP_MARKER) {
        let mut lines = rest.lines();
        let mode = lines.next().unwrap_or("");
        let mut out = FileClipboard::new(ClipboardFormat::CrabbyMarker);
        out.effect = if mode == ":cut" {
            ClipboardEffect::Move
        } else {
            ClipboardEffect::Copy
        };
        for line in lines {
            match clean_path_line(line) {
                Some(p) => out.push(p),
                None if !line.trim().is_empty() => out.skipped += 1,
                None => {}
            }
        }
        return Some(out);
    }
    let mut lines = text.lines().peekable();
    // GNOME copied-files: copy|cut header, then URIs.
    if let Some(first) = lines.peek() {
        let first = first.trim();
        if first == "copy" || first == "cut" {
            // Only claim it when the rest really is URIs/paths; a
            // document starting with the word "copy" is prose.
            let rest: Vec<&str> = text.lines().skip(1).collect();
            let uri_lines = rest
                .iter()
                .filter(|l| l.trim_start().starts_with("file:"))
                .count();
            if uri_lines > 0
                && uri_lines * 2 >= rest.iter().filter(|l| !l.trim().is_empty()).count()
            {
                let mut out = FileClipboard::new(ClipboardFormat::GnomeCopiedFiles);
                out.effect = if first == "cut" {
                    ClipboardEffect::Move
                } else {
                    ClipboardEffect::Copy
                };
                for line in rest {
                    match clean_path_line(line) {
                        Some(p) => out.push(p),
                        None if !line.trim().is_empty() => out.skipped += 1,
                        None => {}
                    }
                }
                return Some(out);
            }
        }
    }
    // text/uri-list: comments + URIs. Claim it when at least one
    // file URI is present and no line is plain prose.
    let non_empty: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return None;
    }
    let file_uris = non_empty.iter().filter(|l| l.starts_with("file:")).count();
    if file_uris > 0
        && non_empty
            .iter()
            .all(|l| l.starts_with('#') || l.contains("://") || l.starts_with("file:"))
    {
        let mut out = FileClipboard::new(ClipboardFormat::UriList);
        for line in non_empty {
            if line.starts_with('#') {
                continue;
            }
            match path_from_file_uri(line) {
                Some(p) => out.push(p),
                None => out.skipped += 1,
            }
        }
        return Some(out);
    }
    // Plain absolute paths, one per line (quoted or not). Every
    // line must look like a path; one prose line disqualifies the
    // whole payload so pasting text into the list stays inert.
    let looks_absolute = |s: &str| {
        let s = s.trim().trim_matches(|c| c == '"' || c == '\'');
        s.starts_with('/')
            || s.starts_with("\\\\")
            || (s.len() >= 3
                && s.as_bytes()[1] == b':'
                && (s.as_bytes()[2] == b'\\' || s.as_bytes()[2] == b'/'))
            || s.starts_with("file:")
    };
    if non_empty.iter().all(|l| looks_absolute(l)) {
        let mut out = FileClipboard::new(ClipboardFormat::PlainPaths);
        for line in non_empty {
            match clean_path_line(line) {
                Some(p) => out.push(p),
                None => out.skipped += 1,
            }
        }
        return Some(out);
    }
    None
}

/// Encode the marker text the app writes through a text clipboard.
pub fn encode_crabby_marker(paths: &[PathBuf], effect: ClipboardEffect) -> String {
    let mode = if effect.is_cut() { "cut" } else { "copy" };
    let mut out = format!("{CRABBY_CLIP_MARKER}:{mode}");
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push('\n');
        out.push_str(&p.display().to_string());
    }
    out
}

/// Encode `text/uri-list` (CRLF, per RFC 2483).
pub fn encode_uri_list(paths: &[PathBuf]) -> String {
    let mut out = String::new();
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str(&file_uri_for_path(p));
        out.push_str("\r\n");
    }
    out
}

/// Encode `x-special/gnome-copied-files`.
pub fn encode_gnome_copied_files(paths: &[PathBuf], effect: ClipboardEffect) -> String {
    let mut out = String::from(if effect.is_cut() { "cut\n" } else { "copy\n" });
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str(&file_uri_for_path(p));
        out.push('\n');
    }
    out
}

/// Encode Windows `CF_HDROP`: DROPFILES header (20 bytes: pFiles
/// offset, pt.x, pt.y, fNC, fWide) + double-NUL-terminated
/// UTF-16LE path list.
pub fn encode_cf_hdrop(paths: &[PathBuf]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    out.extend_from_slice(&0i32.to_le_bytes()); // fNC
    out.extend_from_slice(&1i32.to_le_bytes()); // fWide = TRUE
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        for u in p.display().to_string().encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Decode Windows `CF_HDROP` (wide or ANSI). The header's pFiles
/// offset is honored (an offset into the 20-byte header itself is
/// refused, never reinterpreted as path data); malformed/truncated
/// payloads yield whatever complete paths precede the damage,
/// never a panic.
pub fn decode_cf_hdrop(data: &[u8], effect: ClipboardEffect) -> Option<FileClipboard> {
    if data.len() < 20 {
        return None;
    }
    let offset = u32::from_le_bytes(data[0..4].try_into().ok()?) as usize;
    if offset < 20 {
        return None; // pFiles must not point into the DROPFILES header
    }
    let wide = i32::from_le_bytes(data[16..20].try_into().ok()?) != 0;
    let body = data.get(offset..)?;
    let mut out = FileClipboard::new(ClipboardFormat::CfHdrop);
    out.effect = effect;
    if wide {
        let mut cur: Vec<u16> = Vec::new();
        let mut i = 0;
        while i + 1 < body.len() {
            let u = u16::from_le_bytes([body[i], body[i + 1]]);
            i += 2;
            if u == 0 {
                if cur.is_empty() {
                    break; // double NUL: end of list
                }
                let s = String::from_utf16_lossy(&cur);
                if s.len() <= MAX_CLIPBOARD_PATH_LEN {
                    out.push(PathBuf::from(s));
                } else {
                    out.skipped += 1;
                }
                cur.clear();
            } else {
                cur.push(u);
                if cur.len() > MAX_CLIPBOARD_PATH_LEN {
                    out.skipped += 1;
                    cur.clear();
                    // Resync at the next terminator, consuming it:
                    // leaving it for the outer loop would read as
                    // the double-NUL end of list (empty `cur`) and
                    // silently drop every following path.
                    while i + 1 < body.len() && u16::from_le_bytes([body[i], body[i + 1]]) != 0 {
                        i += 2;
                    }
                    if i + 1 < body.len() {
                        i += 2; // consume the terminator
                    }
                }
            }
        }
    } else {
        // Only NUL-terminated entries are complete paths: an
        // unterminated tail is truncated damage (the wide branch
        // likewise never flushes its unterminated `cur`), not a
        // possibly shortened filename to paste.
        let mut start = 0;
        for (i, &b) in body.iter().enumerate() {
            if b != 0 {
                continue;
            }
            let chunk = &body[start..i];
            start = i + 1;
            if chunk.is_empty() {
                break; // double NUL: end of list
            }
            if chunk.len() > MAX_CLIPBOARD_PATH_LEN {
                out.skipped += 1;
                continue;
            }
            // ANSI paths are in the sender's codepage; lossy UTF-8
            // is the honest best effort without a codepage table.
            out.push(PathBuf::from(String::from_utf8_lossy(chunk).into_owned()));
        }
    }
    Some(out)
}

/// Encode macOS `NSFilenamesPboardType` (XML plist array).
pub fn encode_mac_filenames_plist(paths: &[PathBuf]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<array>\n",
    );
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str("\t<string>");
        out.push_str(&xml_escape(&p.display().to_string()));
        out.push_str("</string>\n");
    }
    out.push_str("</array>\n</plist>\n");
    out
}

/// Decode macOS `NSFilenamesPboardType`. Only `<string>` entries
/// directly inside the top array are read; entities are unescaped
/// (predefined and numeric references, plus general internal
/// entities declared in a DOCTYPE internal subset — external
/// entities are never fetched), CDATA sections decode as literal
/// character data, comments / processing instructions are not
/// markup anywhere in the scan, a DOCTYPE internal subset is
/// stepped over whole, and markup nested inside any other element
/// is not an entry or entry list. Markup outside its legal
/// position is not harvested either: the top array sits directly
/// inside the document's one `<plist>` root, entity
/// declarations count only in the one prolog DOCTYPE's subset,
/// outside any conditional/CDATA section spelled there, and a
/// conditional section spelled in the prolog or in content
/// (where conditional sections cannot legally appear at all)
/// is stepped over whole, so markup inside one is never the
/// root, the top array, or an entry. A DOCTYPE spelled in
/// content — at array level, inside a nested element, or
/// inside a `<string>` entry — is likewise stepped over
/// whole, internal subset included, so markup spelled in
/// its subset is never an entry and never pops the real
/// nesting or ends a real entry. A DTD markup declaration
/// (`<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION`) or a
/// bogus `<!...` declaration spelling in content — inside
/// the root, at array level, or inside a `<string>` entry —
/// is likewise stepped over whole, markup nested inside it
/// included, so a fake `<array>`/`<string>` spelled there
/// is never the entry list or an entry and a `</string>`
/// spelled there never ends a real entry. Raw
/// CR/CRLF line endings are normalized to LF before the scan
/// (XML 2.11, applying to character data, CDATA, and entity
/// values alike); a CR spelled
/// `&#13;` is character data and stays a CR.
pub fn decode_mac_filenames_plist(text: &str) -> Option<FileClipboard> {
    if !text.contains("<plist") {
        return None;
    }
    let normalized;
    let text = if text.contains('\r') {
        normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        &normalized
    } else {
        text
    };
    // Scope the scan to the top array: `<string>` elements
    // elsewhere in the document (a dict before the array,
    // trailing markup after its close) are not filename entries
    // and must not be harvested as paths. A self-closing
    // `<array/>` has no entries. A missing close is truncated
    // damage; complete entries before it still count, as with
    // the other decoders. The search walks markup tokens rather
    // than substring-matching `<array`, so a fake array spelled
    // inside a comment, processing instruction, or CDATA section
    // before the real one does not become the entry list. It
    // also tracks the open-element stack: only an `<array>`
    // directly inside the document's one `<plist>` root is the
    // top array, so an array nested in a dict value or spelled
    // inside a `<string>` before the real one is stepped over
    // with its subtree instead of shadowing it, and a bare
    // `<array>` (a `<plist>` spelled only in a comment, an
    // array after the root closed, a second root) is trailing
    // junk, not a filename list.
    let mut search = text;
    let mut open: Vec<&str> = Vec::new();
    let mut seen_doctype = false;
    let mut seen_root = false;
    let mut root_closed = false;
    // General internal entities declared in a DOCTYPE internal
    // subset, collected as the declaration is stepped over so
    // string entries can expand them (`&dir;/a.txt`).
    let mut entities = PlistEntities::new();
    let mut entities_seen = std::collections::HashSet::new();
    let array_content = loop {
        let lt = search.find('<')?;
        search = &search[lt..];
        match plist_non_element_tail(search) {
            None => return None, // unterminated comment/PI: truncated
            Some(Some(tail)) => {
                search = tail;
                continue;
            }
            Some(None) => {}
        }
        if let Some(after) = search.strip_prefix("<![CDATA[") {
            let end = after.find("]]>")?;
            search = &after[end + "]]>".len()..];
            continue;
        }
        // A conditional section (`<![IGNORE[ ... ]]>`) belongs
        // only in an external DTD subset: spelled in the prolog
        // or inside the root it declares and contains nothing a
        // conforming reader acts on (an IGNORE section's
        // contents are excluded even where it is legal), so step
        // over it whole — ending the bogus tag at the first `>`
        // inside it would let a fake `<plist>`/`<array>` spelled
        // there become the root/entry list and drop the real
        // entries after it.
        if search.starts_with("<![") {
            let len = plist_bracket_section_len(search)?;
            search = &search[len..];
            continue;
        }
        if let Some(after_name) = search.strip_prefix("<array") {
            // `<arrayx>` is a different element, not the top array.
            if after_name.starts_with(['>', '/', ' ', '\t', '\r', '\n'])
                && open == ["plist"]
                && !root_closed
            {
                let tag_end = plist_tag_end(after_name)?;
                if after_name[..tag_end].trim_end().ends_with('/') {
                    break "";
                }
                break &after_name[tag_end + 1..];
            }
        }
        // A DOCTYPE may carry a bracketed internal subset with
        // comments/PIs/entity declarations inside; step over the
        // whole declaration so markup spelled in the subset (a
        // fake `<array>` after a `>` inside a subset comment)
        // cannot become the entry list. Internal entity
        // declarations in the subset are collected on the way
        // past for expansion in string entries — but only from
        // the one DOCTYPE a document may carry, in the prolog
        // before the root: a DOCTYPE spelled inside the root
        // (or a second one) declares nothing in a conforming
        // reader, so its entities stay unexpanded rather than
        // supplying a directory prefix the document never
        // legally declared. It is still stepped over whole so
        // its subset cannot desync the scan.
        if let Some(after_name) = search.strip_prefix("<!DOCTYPE") {
            if after_name.starts_with([' ', '\t', '\r', '\n']) {
                let end = plist_doctype_end(search)?;
                if !seen_doctype && !seen_root && open.is_empty() {
                    parse_plist_entities(&search[..=end], &mut entities, &mut entities_seen);
                }
                seen_doctype = true;
                search = &search[end + 1..];
                continue;
            }
        }
        // A DTD markup declaration spelled in the prolog or
        // inside the root is likewise not an element (it
        // belongs only in a DOCTYPE internal subset): step
        // over it whole, markup nested inside it included, so
        // a fake `<array>` spelled there cannot become the
        // entry list and shadow the real one.
        match plist_markup_decl_tail(search) {
            None => return None, // unterminated declaration
            Some(Some(tail)) => {
                search = tail;
                continue;
            }
            Some(None) => {}
        }
        // Any other tag (xml declaration is a PI, above;
        // <plist>, a dict before the array): step over it,
        // keeping the open-element stack current. A close tag
        // pops through its matching open element (resyncing
        // past any unclosed elements inside it); a stray close
        // with no matching open is ignored.
        let gt = plist_tag_end(search)?;
        let (closing, name) = plist_tag_name(search);
        let self_closing = !closing && search[..gt].trim_end().ends_with('/');
        if !seen_root && open.is_empty() && !closing && !name.is_empty() {
            // The first element is the root, and a filenames
            // plist's root is `<plist>`: anything else (a bare
            // `<array>`, a wrapper element, junk before the
            // plist) is not this payload, however a `<plist>`
            // may be spelled later in the text.
            if name != "plist" {
                return None;
            }
            seen_root = true;
            root_closed = self_closing;
        }
        if closing {
            if let Some(pos) = open.iter().rposition(|&n| n == name) {
                open.truncate(pos);
            }
            // A close that empties the stack closed the root
            // (directly, or resyncing past unclosed elements
            // inside it): no array after it is the top array,
            // in a second root or otherwise.
            if seen_root && open.is_empty() {
                root_closed = true;
            }
        } else if !name.is_empty() && !self_closing {
            open.push(name);
        }
        search = &search[gt + 1..];
    };
    let mut out = FileClipboard::new(ClipboardFormat::MacFilenamesPlist);
    // Walk tags tracking the open-element stack (just the top
    // array = directly inside it). A nested element of any
    // kind — <array>/<dict>, but equally <key> or an unknown
    // wrapper — is not a filename entry and its <string>
    // children are not entries either; scanning flat (or
    // counting only container elements) would harvest them.
    // XML comments and processing instructions are not
    // elements at all. A close tag pops through its matching
    // open element, so the top array's close empties the
    // stack: stop, whatever markup follows. A stray close
    // with no matching open is ignored rather than ending
    // the scan and dropping the entries after it.
    let mut rest = array_content;
    let mut open: Vec<&str> = vec!["array"];
    let mut expansion = PlistEntityExpansion::new();
    while !open.is_empty() {
        let Some(lt) = rest.find('<') else { break };
        rest = &rest[lt..];
        match plist_non_element_tail(rest) {
            None => break, // unterminated comment/PI: truncated
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        // A CDATA section is character data, not an element:
        // `<string>` markup inside one is not a filename entry.
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            match after.find("]]>") {
                Some(end) => rest = &after[end + "]]>".len()..],
                None => break,
            }
            continue;
        }
        // A conditional section at array level is likewise not
        // an element (see the top-array search): step over it
        // whole so a `<string>` spelled inside one is not
        // harvested as an entry.
        if rest.starts_with("<![") {
            match plist_bracket_section_len(rest) {
                Some(len) => rest = &rest[len..],
                None => break,
            }
            continue;
        }
        // A DOCTYPE at array level or inside a nested element
        // is likewise not an element (a DOCTYPE belongs only
        // in the prolog, and the top-array search already steps
        // one spelled inside the root over whole): step over it
        // whole, internal subset included, so a `<string>`
        // spelled in its subset is not harvested as an entry
        // and a close tag spelled there does not pop the real
        // nesting and promote nested strings to entries.
        match plist_doctype_tail(rest) {
            None => break, // unterminated DOCTYPE: truncated
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        // A DTD markup declaration at array level or inside a
        // nested element is likewise not an element (see the
        // top-array search): step over it whole, markup nested
        // inside it included, so a `<string>` spelled there is
        // not harvested as an entry.
        match plist_markup_decl_tail(rest) {
            None => break, // unterminated declaration: truncated
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        if open.len() == 1 {
            // `<string>` entries may carry attributes or
            // whitespace (`<string xml:space="preserve">`,
            // `<string >`) and may be self-closing (`<string/>`,
            // an empty entry); `<stringx>` is another element.
            // Matching only the exact `<string>` spelling drops
            // those entries silently.
            if let Some(after_name) = rest.strip_prefix("<string") {
                if after_name.starts_with(['>', '/', ' ', '\t', '\r', '\n']) {
                    let Some(gt) = plist_tag_end(rest) else { break };
                    if rest[..gt].trim_end().ends_with('/') {
                        out.skipped += 1; // self-closing: empty entry
                        rest = &rest[gt + 1..];
                        continue;
                    }
                    let Some((s, tail)) =
                        plist_string_content(&rest[gt + 1..], &entities, &mut expansion)
                    else {
                        break;
                    };
                    rest = tail;
                    if s.is_empty() || s.contains('\0') || s.len() > MAX_CLIPBOARD_PATH_LEN {
                        out.skipped += 1;
                    } else {
                        out.push(PathBuf::from(s));
                    }
                    continue;
                }
            }
        }
        let Some(gt) = plist_tag_end(rest) else { break };
        let (closing, name) = plist_tag_name(rest);
        if closing {
            if let Some(pos) = open.iter().rposition(|&n| n == name) {
                open.truncate(pos);
            }
        } else if !name.is_empty() && !rest[..gt].trim_end().ends_with('/') {
            open.push(name);
        }
        rest = &rest[gt + 1..];
    }
    Some(out)
}

/// Whether the tag `rest` opens is a close tag, and its element
/// name (empty for markup that names no element, e.g. a stray
/// `<!...>` declaration). Names keep the XML name characters
/// plist writers use, including namespace colons, so an open
/// and its close extract the same name for stack matching.
fn plist_tag_name(rest: &str) -> (bool, &str) {
    let closing = rest.starts_with("</");
    let name_start = if closing { 2 } else { 1 };
    let name_end = rest[name_start..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')))
        .map(|i| i + name_start)
        .unwrap_or(rest.len());
    (closing, &rest[name_start..name_end])
}

/// If `rest` opens an XML comment or processing instruction,
/// the markup after its close: neither is an element, so
/// `<array>`/`<string>` spelled inside one is not an entry
/// list or an entry, wherever it appears. `Some(None)` when
/// `rest` opens neither; `None` on an unterminated comment/PI
/// (truncated damage — nothing after it can be trusted to be
/// outside it).
fn plist_non_element_tail(rest: &str) -> Option<Option<&str>> {
    if let Some(after) = rest.strip_prefix("<!--") {
        let end = after.find("-->")?;
        return Some(Some(&after[end + "-->".len()..]));
    }
    if let Some(after) = rest.strip_prefix("<?") {
        let end = after.find("?>")?;
        return Some(Some(&after[end + "?>".len()..]));
    }
    Some(None)
}

/// If `rest` opens a DOCTYPE declaration, the markup after
/// its close, internal subset included: a DOCTYPE belongs
/// only in the prolog, so one spelled in content declares and
/// contains nothing a conforming reader acts on, wherever in
/// the content it appears. `Some(None)` when `rest` opens no
/// DOCTYPE; `None` on an unterminated declaration (truncated
/// damage — nothing after it can be trusted to be outside
/// its subset).
fn plist_doctype_tail(rest: &str) -> Option<Option<&str>> {
    if !plist_is_doctype_start(rest) {
        return Some(None);
    }
    let end = plist_doctype_end(rest)?;
    Some(Some(&rest[end + 1..]))
}

/// Whether `rest` opens a DOCTYPE declaration
/// (`<!DOCTYPE` plus whitespace; `<!DOCTYPEx` is another,
/// bogus declaration).
fn plist_is_doctype_start(rest: &str) -> bool {
    rest.strip_prefix("<!DOCTYPE")
        .is_some_and(|tail| tail.starts_with([' ', '\t', '\r', '\n']))
}

/// Whether `rest` opens a DTD markup declaration
/// (`<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION`, each
/// plus whitespace).
fn plist_is_markup_decl_start(rest: &str) -> bool {
    let Some(after) = rest.strip_prefix("<!") else {
        return false;
    };
    ["ENTITY", "ELEMENT", "ATTLIST", "NOTATION"]
        .iter()
        .any(|kw| {
            after
                .strip_prefix(kw)
                .is_some_and(|tail| tail.starts_with([' ', '\t', '\r', '\n']))
        })
}

/// Whether `rest` opens some other `<!...` declaration
/// spelling (not a comment, bracket section, DOCTYPE, or
/// markup declaration): an unknown `<!WORD`, a keyword with
/// no whitespace after it (`<!DOCTYPEx`, lowercase
/// `<!entity`), or no word at all (`<!123`, `<! >`).
/// Stepped over whole like a markup declaration wherever it
/// is spelled, so markup nested inside one is never exposed
/// and a `</string>` spelled inside one never ends a real
/// entry.
fn plist_is_bogus_decl_start(rest: &str) -> bool {
    rest.starts_with("<!")
        && !rest.starts_with("<!--")
        && !rest.starts_with("<![")
        && !plist_is_doctype_start(rest)
        && !plist_is_markup_decl_start(rest)
}

/// If `rest` opens an element tag (`<name ...>` or
/// `</name ...>`), whether it is a close tag and its name.
/// Markup declarations, DOCTYPEs, comments, PIs, and stray
/// `<` spellings name no element.
fn plist_element_tag(rest: &str) -> Option<(bool, &str)> {
    if !rest.starts_with('<') {
        return None;
    }
    let (closing, name) = plist_tag_name(rest);
    let first = name.chars().next()?;
    if !(first.is_alphabetic() || first == '_') {
        return None;
    }
    Some((closing, name))
}

/// If `rest` opens a DTD markup declaration
/// (`<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION`) or a
/// bogus `<!...` declaration spelling, the markup after its
/// close: a markup declaration belongs only in a DOCTYPE
/// internal subset, and a bogus spelling is no declaration
/// at all, so either spelled in content declares and
/// contains nothing a conforming reader acts on — including
/// anything spelled after a comment, PI, bracket section,
/// nested declaration, nested DOCTYPE, or nested element
/// inside the declaration, whose `>` does not end the
/// step-over. `Some(None)` when `rest` opens no such
/// declaration;
/// `None` on an unterminated declaration (truncated damage —
/// nothing after it can be trusted to be outside it).
fn plist_markup_decl_tail(rest: &str) -> Option<Option<&str>> {
    if !plist_is_markup_decl_start(rest) && !plist_is_bogus_decl_start(rest) {
        return Some(None);
    }
    let end = plist_tag_end(rest)?;
    Some(Some(&rest[end + 1..]))
}

/// Character content of a plist `<string>` element, up to its
/// `</string>` close, plus the markup after the close. CDATA
/// sections contribute their content literally (no entity
/// decoding, and a `</string>` spelled inside one does not end
/// the entry — some plist writers emit CDATA for filenames
/// containing `&` or `<`); comments, processing
/// instructions, conditional sections, DOCTYPE
/// declarations, and DTD markup declarations spelled inside
/// the entry (where none of a conditional section, a
/// DOCTYPE, or a markup declaration can legally appear)
/// contribute nothing, so a `</string>` inside one does not
/// end the entry either; other text is
/// entity-unescaped, expanding the DOCTYPE internal entities
/// in `entities` under the shared `expansion` budgets. An
/// entry whose expansion exceeds its budget comes back empty
/// (counted skipped by the caller) rather than truncated into
/// a bogus path. `None` on truncated damage (no close,
/// unterminated CDATA/comment/PI/DOCTYPE/markup declaration).
fn plist_string_content<'a>(
    after: &'a str,
    entities: &PlistEntities,
    expansion: &mut PlistEntityExpansion,
) -> Option<(String, &'a str)> {
    expansion.begin_entry();
    let mut out = String::new();
    let mut rest = after;
    loop {
        // End tags allow whitespace before `>` (`</string >`);
        // missing that spelling runs the scan past the close and
        // merges the following entry into this path.
        if let Some(after_name) = rest.strip_prefix("</string") {
            let tail = after_name.trim_start_matches([' ', '\t', '\r', '\n']);
            if let Some(tail) = tail.strip_prefix('>') {
                return Some((
                    if expansion.overflow {
                        String::new()
                    } else {
                        out
                    },
                    tail,
                ));
            }
        }
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            let end = cdata.find("]]>")?;
            if !expansion.overflow {
                out.push_str(&cdata[..end]);
            }
            rest = &cdata[end + "]]>".len()..];
            continue;
        }
        // A conditional section inside the entry is likewise
        // not character data (see the top-array search): step
        // over it whole, contributing nothing like a comment,
        // so a `</string>` spelled inside one does not end the
        // entry and the fake entry after it is not harvested.
        if rest.starts_with("<![") {
            let len = plist_bracket_section_len(rest)?;
            rest = &rest[len..];
            continue;
        }
        // A DOCTYPE inside the entry is likewise not character
        // data (a DOCTYPE belongs only in the prolog): step
        // over it whole, internal subset included, contributing
        // nothing like a comment, so a `</string>` spelled in
        // its subset does not end the entry and the fake entry
        // after it is not harvested.
        match plist_doctype_tail(rest) {
            None => return None, // unterminated DOCTYPE
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        // A DTD markup declaration inside the entry is likewise
        // not character data (it belongs only in a DOCTYPE
        // internal subset): step over it whole, contributing
        // nothing like a comment, so a `</string>` spelled in
        // its quoted literal does not end the entry and the
        // fake entry after it is not harvested.
        match plist_markup_decl_tail(rest) {
            None => return None, // unterminated markup declaration
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        match plist_non_element_tail(rest) {
            None => return None, // unterminated comment/PI
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        // Plain text up to the next markup opener. A stray `<`
        // that opens none of the above is kept literal, as
        // before; it cannot hide the real close because the
        // close is checked first at every position.
        let chunk_end = if rest.starts_with('<') {
            1
        } else {
            rest.find('<').unwrap_or(rest.len())
        };
        if chunk_end == 0 {
            return None; // empty rest: no close before EOF
        }
        let decoded = xml_unescape(&rest[..chunk_end], entities, expansion);
        if expansion.overflow {
            out.clear();
        } else {
            out.push_str(&decoded);
        }
        rest = &rest[chunk_end..];
    }
}

/// Byte length of the `<![ ... ]]>` section `rest` opens (a
/// conditional section, or a CDATA section spelled in a DOCTYPE
/// subset), nested sections included, or `None` when it never
/// closes. Neither belongs in an internal subset, and a
/// conditional section belongs nowhere in the document proper
/// either — conditional sections exist only in an external
/// subset, and an IGNORE section's contents are excluded even
/// there — so a section spelled in any of those positions is
/// stepped over whole: declarations and markup inside it
/// declare and contain nothing, and its `]]>` must not be read
/// as closing the subset (which would end the DOCTYPE skip
/// early and drop every real declaration after it).
fn plist_bracket_section_len(rest: &str) -> Option<usize> {
    debug_assert!(rest.starts_with("<!["));
    let mut depth = 1usize;
    let mut pos = "<![".len();
    loop {
        let tail = &rest[pos..];
        let open = tail.find("<![");
        let close = tail.find("]]>")?;
        match open {
            Some(open) if open < close => {
                depth += 1;
                pos += open + "<![".len();
            }
            _ => {
                depth -= 1;
                pos += close + "]]>".len();
                if depth == 0 {
                    return Some(pos);
                }
            }
        }
    }
}

/// Cap on markup nested inside markup (a declaration inside
/// a declaration inside a DOCTYPE inside a tag ...) during a
/// step-over: past it the spelling is treated as truncated
/// damage rather than recursing without bound on hostile
/// input. Real plist markup nests nowhere near this deep.
const MAX_PLIST_NESTED_MARKUP_DEPTH: usize = 64;

/// Markup spelled inside a tag, markup declaration, or
/// DOCTYPE being stepped over, at the `<` opening `rest`:
/// how many bytes it spans, plus — for an element tag — its
/// closing flag, name, and self-closing flag, so the caller
/// can track the nested-element stack (text inside a nested
/// element is data, however it is spelled). Comments, PIs,
/// bracket sections, DOCTYPEs, and markup/bogus declarations
/// are spanned whole, markup nested inside them included.
/// `Some(None)` when `rest` opens no such markup (a stray
/// `<`); `None` when it never closes (truncated damage —
/// nothing after it can be trusted to be outside it).
#[allow(clippy::type_complexity)]
fn plist_nested_markup_len<'a>(
    rest: &'a str,
    depth: usize,
) -> Option<Option<(usize, Option<(bool, &'a str, bool)>)>> {
    if depth > MAX_PLIST_NESTED_MARKUP_DEPTH {
        return None;
    }
    if let Some(after) = rest.strip_prefix("<!--") {
        let end = after.find("-->")?;
        return Some(Some(("<!--".len() + end + "-->".len(), None)));
    }
    if let Some(after) = rest.strip_prefix("<?") {
        let end = after.find("?>")?;
        return Some(Some(("<?".len() + end + "?>".len(), None)));
    }
    if rest.starts_with("<![") {
        return Some(Some((plist_bracket_section_len(rest)?, None)));
    }
    if plist_is_doctype_start(rest) {
        let end = plist_doctype_end_at(rest, depth + 1)?;
        return Some(Some((end + 1, None)));
    }
    if plist_is_markup_decl_start(rest) || plist_is_bogus_decl_start(rest) {
        let end = plist_tag_end_at(rest, depth + 1)?;
        return Some(Some((end + 1, None)));
    }
    if let Some((closing, name)) = plist_element_tag(rest) {
        let end = plist_tag_end_at(rest, depth + 1)?;
        let self_closing = !closing && rest[..end].trim_end().ends_with('/');
        return Some(Some((end + 1, Some((closing, name, self_closing)))));
    }
    Some(None)
}

/// Track a nested element tag in a step-over's element
/// stack: an open tag pushes, a close tag pops through its
/// matching open (resyncing past unclosed elements inside
/// it, as the main scans do), a stray close and a
/// self-closing tag change nothing.
fn plist_track_nested_element<'a>(
    stack: &mut Vec<&'a str>,
    closing: bool,
    name: &'a str,
    self_closing: bool,
) {
    if closing {
        if let Some(pos) = stack.iter().rposition(|&n| n == name) {
            stack.truncate(pos);
        }
    } else if !self_closing {
        stack.push(name);
    }
}

/// Index of the `>` ending the DOCTYPE declaration `rest`
/// opens. The declaration may carry a bracketed internal subset
/// (`<!DOCTYPE plist [ ... ]>`) holding comments, processing
/// instructions, and markup declarations, each of which may
/// contain `>` (and markup spelled as data, e.g. a fake
/// `<array>` in a subset comment). Ending the skip at the first
/// raw `>` desyncs the top-array search onto that data. Quoted
/// literals are likewise data, and so is everything spelled
/// inside a markup declaration or an element in the subset:
/// a `[`/`]` there is part of that declaration/element, not
/// the subset opening or closing, so counting it would end
/// the skip at the declaration's `>` (dropping every real
/// declaration after it) or run it past the root. Nested
/// markup is therefore stepped over whole, as in
/// `plist_tag_end`. `None` when the declaration
/// never closes (truncated damage).
fn plist_doctype_end(rest: &str) -> Option<usize> {
    plist_doctype_end_at(rest, 0)
}

fn plist_doctype_end_at(rest: &str, depth: usize) -> Option<usize> {
    if depth > MAX_PLIST_NESTED_MARKUP_DEPTH {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut nested: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        // Only slice at a `<`: byte-stepping through multibyte
        // text (a quoted entity value naming a café folder)
        // must not slice inside a character. The `<` at the
        // very start is the DOCTYPE's own opener, not nested
        // markup.
        if bytes[i] == b'<' && i > 0 {
            match plist_nested_markup_len(&rest[i..], depth)? {
                Some((len, element)) => {
                    if let Some((closing, name, self_closing)) = element {
                        plist_track_nested_element(&mut nested, closing, name, self_closing);
                    }
                    i += len;
                    continue;
                }
                None => {
                    i += 1; // stray `<`: data
                    continue;
                }
            }
        }
        // Inside a nested element everything is its text:
        // quotes, brackets, and `>` there neither open a
        // literal nor close the subset or the declaration.
        if nested.is_empty() {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Index of the `>` ending the tag or markup declaration
/// `rest` opens, ignoring `>` inside quoted literals
/// (`<string data="a>b">`): the first raw `>` there is data,
/// and treating it as the tag end desyncs every following
/// entry. Markup spelled inside the tag or declaration
/// (where none can legally appear) — a comment, processing
/// instruction, `<![ ... ]]>` section, nested markup
/// declaration, nested DOCTYPE, or nested element — is
/// likewise stepped over whole, so a `>` inside one does
/// not end the step-over early and expose the markup
/// spelled after it — a second entity declaration inside
/// another declaration, a fake `<array>`/`<string>`, a
/// `</string>` — as if it stood on its own. A `<!--`
/// spelled inside a quoted literal is data, not a comment
/// opener. `None` when the tag or the markup inside it
/// never closes (truncated damage).
fn plist_tag_end(rest: &str) -> Option<usize> {
    plist_tag_end_at(rest, 0)
}

fn plist_tag_end_at(rest: &str, depth: usize) -> Option<usize> {
    if depth > MAX_PLIST_NESTED_MARKUP_DEPTH {
        return None;
    }
    let bytes = rest.as_bytes();
    // `rest` usually opens with the tag's own `<`; when it
    // is the text past a tag name (`<array` already consumed
    // by the caller) a `<` at the very start is nested
    // markup instead.
    let outer_lt = rest.starts_with('<');
    let mut quote: Option<u8> = None;
    let mut nested: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        // Only slice at a `<`: byte-stepping through multibyte
        // text must not slice inside a character.
        if bytes[i] == b'<' && !(i == 0 && outer_lt) {
            match plist_nested_markup_len(&rest[i..], depth)? {
                Some((len, element)) => {
                    if let Some((closing, name, self_closing)) = element {
                        plist_track_nested_element(&mut nested, closing, name, self_closing);
                    }
                    i += len;
                    continue;
                }
                None => {
                    i += 1; // stray `<`: data
                    continue;
                }
            }
        }
        // Inside a nested element everything is its text:
        // quotes and `>` there neither open a literal nor
        // end the tag or declaration being stepped over.
        if nested.is_empty() {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'>' => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // A raw CR would be line-ending-normalized to LF by
            // every XML reader; the character reference is the
            // only spelling that reads back as a CR.
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    out
}

/// General internal entities declared in a DOCTYPE internal
/// subset, name to replacement text. Replacement text keeps
/// general entity references literal (XML bypasses them in an
/// entity value); they expand when the entity is referenced.
type PlistEntities = std::collections::HashMap<String, String>;

/// Caps keeping entity expansion from amplifying a small
/// payload: declarations collected, name length, nesting depth,
/// expansions and expanded bytes per entry and per payload. An
/// entry that exceeds a budget is skipped whole, never
/// truncated into a bogus path.
const MAX_PLIST_ENTITIES: usize = 256;
const MAX_PLIST_ENTITY_NAME_LEN: usize = 128;
const MAX_PLIST_ENTITY_DEPTH: usize = 16;
const MAX_PLIST_ENTITY_EXPANSIONS_PER_ENTRY: usize = 8_192;
const MAX_PLIST_ENTITY_EXPANSIONS_TOTAL: usize = 65_536;

/// Shared expansion budgets across one payload's entries, so
/// many entries referencing one large entity cannot amplify
/// work or memory past the text-payload cap either.
struct PlistEntityExpansion {
    entry_output_budget: usize,
    total_output_budget: usize,
    entry_expansions_left: usize,
    total_expansions_left: usize,
    overflow: bool,
}

impl PlistEntityExpansion {
    fn new() -> Self {
        Self {
            entry_output_budget: MAX_CLIPBOARD_PATH_LEN,
            total_output_budget: MAX_CLIPBOARD_TEXT_BYTES,
            entry_expansions_left: MAX_PLIST_ENTITY_EXPANSIONS_PER_ENTRY,
            total_expansions_left: MAX_PLIST_ENTITY_EXPANSIONS_TOTAL,
            overflow: false,
        }
    }
    fn begin_entry(&mut self) {
        self.entry_output_budget = MAX_CLIPBOARD_PATH_LEN;
        self.entry_expansions_left = MAX_PLIST_ENTITY_EXPANSIONS_PER_ENTRY;
        self.overflow = false;
    }
    /// Append text produced by entity expansion, charged
    /// against both budgets; exceeding either marks overflow.
    fn push_expanded(&mut self, out: &mut String, text: &str) {
        if text.len() > self.entry_output_budget || text.len() > self.total_output_budget {
            self.overflow = true;
            return;
        }
        self.entry_output_budget -= text.len();
        self.total_output_budget -= text.len();
        out.push_str(text);
    }
}

/// Byte length of the XML name at the start of `s` (entity
/// names in declarations and references), 0 when `s` does not
/// start with a name. Always a char boundary; declarations
/// past the name cap are refused by the caller.
fn xml_entity_name_len(s: &str) -> usize {
    let mut len = 0;
    for (i, c) in s.char_indices() {
        let ok = if i == 0 {
            c.is_alphabetic() || matches!(c, '_' | ':')
        } else {
            c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')
        };
        if !ok {
            break;
        }
        len = i + c.len_utf8();
    }
    len
}

/// Whether `c` is a legal XML 1.0 character (the `Char`
/// production): tab, LF, CR, and the ranges excluding the
/// other C0 controls and the non-characters U+FFFE/U+FFFF.
fn is_xml_char(c: char) -> bool {
    matches!(c,
        '\t' | '\n' | '\r'
        | '\u{20}'..='\u{d7ff}'
        | '\u{e000}'..='\u{fffd}'
        | '\u{10000}'..='\u{10ffff}')
}

/// A numeric character reference at the start of `tail`
/// (`&#65;`, `&#x41;`, leading zeros allowed): the character
/// and bytes consumed. `None` for anything else — no digits, a
/// sign, a missing `;`, or a value that is not a legal XML
/// character (WFC: Legal Character, so `&#1;` and `&#xFFFE;`
/// are not references a conforming reader expands) — so the
/// caller keeps the spelling literal.
fn parse_char_ref(tail: &str) -> Option<(char, usize)> {
    let after = tail.strip_prefix("&#")?;
    let (hex, digits) = match after.strip_prefix('x') {
        Some(hex_digits) => (true, hex_digits),
        None => (false, after),
    };
    let digit_len = digits
        .find(|c: char| {
            if hex {
                !c.is_ascii_hexdigit()
            } else {
                !c.is_ascii_digit()
            }
        })
        .unwrap_or(digits.len());
    if digit_len == 0 || !digits[digit_len..].starts_with(';') {
        return None;
    }
    let significant = digits[..digit_len].trim_start_matches('0');
    // U+10FFFF is the largest character: 7 decimal / 6 hex
    // significant digits at most; more is not a character.
    if significant.len() > if hex { 6 } else { 7 } {
        return None;
    }
    let value = if significant.is_empty() {
        0
    } else if hex {
        u32::from_str_radix(significant, 16).ok()?
    } else {
        significant.parse().ok()?
    };
    let c = char::from_u32(value).filter(|&c| is_xml_char(c))?;
    Some((c, tail.len() - digits.len() + digit_len + 1))
}

/// Entity-value text with character references expanded and
/// general entity references left literal, per XML
/// replacement-text construction (`&dir;` inside a value
/// expands only when the outer entity is referenced).
fn expand_char_refs(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        match parse_char_ref(tail) {
            Some((c, consumed)) => {
                out.push(c);
                rest = &tail[consumed..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Markup after the element `rest` opens, its whole subtree
/// included: an element spelled in a DOCTYPE (where no
/// element may appear) contains nothing a conforming reader
/// acts on, so a declaration spelled inside one declares
/// nothing and a `[`/`]` spelled there neither opens nor
/// closes the subset. Nested elements, comments, PIs,
/// bracket sections, DOCTYPEs, and declarations inside it
/// are stepped over whole. `None` when the element never
/// closes (truncated damage — nothing after it can be
/// trusted to be outside it).
fn plist_element_subtree_tail(rest: &str) -> Option<&str> {
    let mut stack: Vec<&str> = Vec::new();
    let mut cur = rest;
    loop {
        let lt = cur.find('<')?;
        cur = &cur[lt..];
        match plist_nested_markup_len(cur, 0)? {
            Some((len, element)) => {
                if let Some((closing, name, self_closing)) = element {
                    plist_track_nested_element(&mut stack, closing, name, self_closing);
                    // The opening element itself (self-closing,
                    // or closed by the tag just stepped over,
                    // resyncing past unclosed elements inside
                    // it) is done once the stack empties.
                    if stack.is_empty() {
                        return Some(&cur[len..]);
                    }
                }
                cur = &cur[len..];
            }
            None => cur = &cur[1..], // stray `<`: element text
        }
    }
}

/// Collect general internal entity declarations from a DOCTYPE
/// declaration's internal subset into `entities`. The first
/// complete declaration of a name wins, including an external
/// one — a malformed spelling binds nothing:
/// external entities (`SYSTEM`/`PUBLIC`) are marked seen and
/// never stored or fetched, parameter entities (`<!ENTITY %`)
/// are a separate namespace and ignored, and a declaration
/// spelled inside a subset comment, processing instruction,
/// quoted literal, `<![ ... ]]>` section (conditional
/// sections belong only in an external subset, CDATA only in
/// content), another markup declaration, a nested DOCTYPE,
/// or an element spelled in the subset declares nothing.
/// Declarations count only inside the one
/// internal subset: one spelled before it, after it closes,
/// or in a second bracketed group declares nothing either. A
/// raw `<` in a value would
/// be markup when included, not filename text, so such an
/// entity is not stored either; a `<` spelled `&lt;` or as a
/// character reference (`&#60;`, how XML itself declares
/// `&lt;`) is character data and expands to a literal `<` at
/// reference time.
fn parse_plist_entities(
    decl: &str,
    entities: &mut PlistEntities,
    seen: &mut std::collections::HashSet<String>,
) {
    let mut rest = decl;
    // Entity declarations count only inside the internal
    // subset: one spelled before its `[` or after its `]`
    // (including in a second bracketed group, which is not a
    // subset at all) declares nothing. `[`/`]` spelled inside
    // a comment, PI, bracket section, quoted literal, or a
    // whole declaration stepped over below never reach this
    // state, so they cannot open or close the subset early.
    let mut in_subset = false;
    while !rest.is_empty() {
        match plist_non_element_tail(rest) {
            None => return, // unterminated comment/PI
            Some(Some(tail)) => {
                rest = tail;
                continue;
            }
            Some(None) => {}
        }
        // A `<![ ... ]]>` section in the subset is stepped
        // over whole: a declaration spelled inside one (an
        // IGNORE section's contents above all) declares
        // nothing, and the real declarations after it still
        // count.
        if rest.starts_with("<![") {
            match plist_bracket_section_len(rest) {
                Some(len) => rest = &rest[len..],
                None => return,
            }
            continue;
        }
        // A quoted literal elsewhere in the subset (an ATTLIST
        // default, a notation identifier) is data: an entity
        // declaration spelled inside one declares nothing.
        if rest.starts_with(['"', '\'']) {
            let quote = &rest[..1];
            match rest[1..].find(quote) {
                Some(end) => rest = &rest[1 + end + 1..],
                None => return,
            }
            continue;
        }
        // A nested DOCTYPE spelled inside the subset (or
        // before it) is stepped over whole, its bracketed
        // group included: a declaration inside it declares
        // nothing, and its `]` must not close the real subset
        // early and drop the real declarations after it. The
        // outer DOCTYPE itself opens the input, so only a
        // DOCTYPE past the initial position is nested.
        if rest.len() != decl.len() {
            match plist_doctype_tail(rest) {
                None => return, // unterminated nested DOCTYPE
                Some(Some(tail)) => {
                    rest = tail;
                    continue;
                }
                Some(None) => {}
            }
        }
        // An element spelled in the DOCTYPE (where no element
        // may appear) is stepped over whole, subtree included:
        // an entity declaration spelled inside one declares
        // nothing, and a `[`/`]` spelled there neither opens
        // nor closes the subset and drops the real declarations
        // after it. A stray close tag names no element here
        // and is stepped over on its own.
        if let Some((closing, _name)) = plist_element_tag(rest) {
            if closing {
                match plist_tag_end(rest) {
                    Some(end) => rest = &rest[end + 1..],
                    None => return,
                }
            } else {
                match plist_element_subtree_tail(rest) {
                    Some(tail) => rest = tail,
                    None => return, // unterminated element
                }
            }
            continue;
        }
        // Another markup declaration (`<!ELEMENT ...>`,
        // `<!ATTLIST ...>`, `<!NOTATION ...>`) is stepped over
        // whole, markup nested inside it included: an entity
        // declaration spelled inside one (in
        // an element content model, or after an attribute
        // default) is part of that declaration, not a
        // declaration of its own, so it declares nothing —
        // exactly like one spelled inside a comment, quoted
        // literal, or bracket section above. Scanning into it
        // instead collects the nested spelling and expands a
        // directory prefix the document never legally
        // declared.
        if !rest.starts_with("<!ENTITY") {
            match plist_markup_decl_tail(rest) {
                None => return, // unterminated markup declaration
                Some(Some(tail)) => {
                    rest = tail;
                    continue;
                }
                Some(None) => {}
            }
        }
        // A bogus `<!WORD ...>` declaration spelling is
        // stepped over whole the same way.
        if plist_is_bogus_decl_start(rest) {
            match plist_tag_end(rest) {
                Some(end) => rest = &rest[end + 1..],
                None => return, // unterminated declaration
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<!ENTITY") {
            if after.starts_with([' ', '\t', '\r', '\n']) {
                // Only a declaration inside the subset counts;
                // one spelled before it declares nothing, but
                // is still stepped over whole below so a `[`
                // in its quoted value cannot fake the subset
                // opening.
                if in_subset {
                    parse_plist_entity_declaration(after, entities, seen);
                }
                // Step over the whole declaration, quoted `>`
                // included, whatever it declared.
                match plist_tag_end(rest) {
                    Some(end) => rest = &rest[end + 1..],
                    None => return,
                }
                continue;
            }
        }
        if rest.starts_with('[') {
            in_subset = true;
            rest = &rest[1..];
            continue;
        }
        if rest.starts_with(']') {
            // The subset closed (or a stray `]` where no
            // subset may follow): nothing after it declares.
            return;
        }
        // Advance to the next markup, quote, or bracket
        // opener, past the first character whatever its
        // encoding length.
        let first_len = rest.chars().next().map_or(0, char::len_utf8);
        match rest[first_len..].find(['<', '"', '\'', '[', ']']) {
            Some(next) => rest = &rest[first_len + next..],
            None => return,
        }
    }
}

/// A quoted literal at the start of `s`: its content and the
/// text after the closing quote. `None` when `s` opens no
/// quote or the quote never closes.
fn plist_quoted_literal(s: &str) -> Option<(&str, &str)> {
    let quote = s.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let after = &s[quote.len_utf8()..];
    let end = after.find(quote)?;
    Some((&after[..end], &after[end + quote.len_utf8()..]))
}

/// Whether `literal` is well-formed `PubidLiteral` content:
/// only the `PubidChar` set — alphanumerics, space/CR/LF, and
/// `-'()+,./:=?;!*#@$_%`. Notably no `&`, `"`, tab, or
/// non-ASCII, however the literal is quoted.
fn plist_is_pubid_literal(literal: &str) -> bool {
    literal.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                ' ' | '\r'
                    | '\n'
                    | '-'
                    | '\''
                    | '('
                    | ')'
                    | '+'
                    | ','
                    | '.'
                    | '/'
                    | ':'
                    | '='
                    | '?'
                    | ';'
                    | '!'
                    | '*'
                    | '#'
                    | '@'
                    | '$'
                    | '_'
                    | '%'
            )
    })
}

/// Whether `def` is a complete external entity definition
/// (`SYSTEM`/`PUBLIC` identifier, optionally with `NDATA`),
/// ending at the declaration's `>`: an incomplete or
/// junk-tailed spelling is no declaration at all and must not
/// bind the name against a valid declaration after it, and
/// neither is one whose identifiers are not well-formed
/// literals — a public identifier outside the `PubidChar`
/// set, or a system identifier holding a character that is
/// not a legal XML `Char` (raw `&`/`<`/`%` there are legal
/// `SystemLiteral` data and still bind).
fn plist_is_external_entity_def(def: &str) -> bool {
    let mut rest = def;
    let (public, literals) = if let Some(tail) = rest.strip_prefix("SYSTEM") {
        rest = tail;
        (false, 1)
    } else if let Some(tail) = rest.strip_prefix("PUBLIC") {
        rest = tail;
        (true, 2)
    } else {
        return false;
    };
    for i in 0..literals {
        if !rest.starts_with([' ', '\t', '\r', '\n']) {
            return false;
        }
        let Some((literal, tail)) =
            plist_quoted_literal(rest.trim_start_matches([' ', '\t', '\r', '\n']))
        else {
            return false;
        };
        let well_formed = if public && i == 0 {
            plist_is_pubid_literal(literal)
        } else {
            literal.chars().all(is_xml_char)
        };
        if !well_formed {
            return false;
        }
        rest = tail;
    }
    let spaced = rest.starts_with([' ', '\t', '\r', '\n']);
    let tail = rest.trim_start_matches([' ', '\t', '\r', '\n']);
    if tail.starts_with('>') {
        return true;
    }
    // An unparsed entity: `NDATA` plus a notation name, then
    // the declaration's close.
    if !spaced {
        return false;
    }
    let Some(after_ndata) = tail.strip_prefix("NDATA") else {
        return false;
    };
    if !after_ndata.starts_with([' ', '\t', '\r', '\n']) {
        return false;
    }
    let notation = after_ndata.trim_start_matches([' ', '\t', '\r', '\n']);
    let notation_len = xml_entity_name_len(notation);
    notation_len > 0
        && notation[notation_len..]
            .trim_start_matches([' ', '\t', '\r', '\n'])
            .starts_with('>')
}

/// Whether an entity value is well-formed (XML
/// `EntityValue`): every character is a legal XML `Char`,
/// `&` appears only as a reference (`&name;` or a character
/// reference to a legal character), and `%` does not appear
/// at all — in the value it could only open a
/// parameter-entity reference, which the internal subset
/// forbids inside a markup declaration (WFC: PEs in Internal
/// Subset), so a literal percent sign is spelled `&#37;`
/// and a literal ampersand `&amp;`/`&#38;`.
fn plist_entity_value_is_well_formed(value: &str) -> bool {
    let mut rest = value;
    while let Some(c) = rest.chars().next() {
        if !is_xml_char(c) || c == '%' {
            return false;
        }
        if c != '&' {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if let Some((_, consumed)) = parse_char_ref(rest) {
            rest = &rest[consumed..];
            continue;
        }
        let name_len = xml_entity_name_len(&rest[1..]);
        if name_len == 0 || !rest[1 + name_len..].starts_with(';') {
            return false;
        }
        rest = &rest[1 + name_len + 1..];
    }
    true
}

/// One `<!ENTITY ...>` declaration body (`after` is the text
/// past `<!ENTITY`, starting with whitespace); stores it in
/// `entities` when it is a usable general internal entity.
/// Only a complete declaration binds its name — a malformed
/// spelling (junk after a quoted value, a value that is not
/// a well-formed `EntityValue`, an incomplete or ill-formed
/// external definition) declares nothing, so the first valid
/// declaration of the name after it still counts.
fn parse_plist_entity_declaration(
    after: &str,
    entities: &mut PlistEntities,
    seen: &mut std::collections::HashSet<String>,
) {
    let s = after.trim_start_matches([' ', '\t', '\r', '\n']);
    if s.starts_with('%') {
        return; // parameter entity: not a general entity
    }
    let name_len = xml_entity_name_len(s);
    if name_len == 0
        || name_len > MAX_PLIST_ENTITY_NAME_LEN
        || !s[name_len..].starts_with([' ', '\t', '\r', '\n'])
    {
        return;
    }
    let name = &s[..name_len];
    let def = s[name_len..].trim_start_matches([' ', '\t', '\r', '\n']);
    // Only a quoted entity value is an internal entity. An
    // external definition (`SYSTEM`/`PUBLIC`, optionally with
    // `NDATA`) stays seen-but-unstored: never fetched. Either
    // way the definition is validated whole before the name
    // is marked seen.
    let Some((value, tail)) = plist_quoted_literal(def) else {
        if plist_is_external_entity_def(def) {
            seen.insert(name.to_string());
        }
        return;
    };
    if !tail
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('>')
    {
        return; // junk after the value: no declaration
    }
    if !plist_entity_value_is_well_formed(value) {
        return; // not an EntityValue: no declaration
    }
    if !seen.insert(name.to_string()) {
        return; // first declaration wins
    }
    // The markup check is on the raw value, before char-ref
    // expansion: a raw `<` is markup when the entity is
    // included, but `&#60;` in a value is character data (it
    // is how XML declares `&lt;` itself) and must expand to a
    // literal `<`, exactly like the `&lt;` spelling.
    if value.contains('<') {
        return;
    }
    let replacement = expand_char_refs(value);
    if replacement.len() > MAX_CLIPBOARD_PATH_LEN || entities.len() >= MAX_PLIST_ENTITIES {
        return;
    }
    entities.insert(name.to_string(), replacement);
}

/// Unescape one text chunk of a plist `<string>` entry:
/// predefined entities, numeric character references (leading
/// zeros allowed), and general internal entities from
/// `entities`, expanded recursively under `expansion`'s
/// budgets. An undefined or cyclic reference (nesting past
/// the depth cap) stays literal, as before; a reference that
/// is not well-formed (`&amp` with no `;`, `&#+65;`) is text.
fn xml_unescape(s: &str, entities: &PlistEntities, expansion: &mut PlistEntityExpansion) -> String {
    let mut out = String::with_capacity(s.len());
    expand_xml_text(s, entities, expansion, 0, &mut out);
    out
}

fn expand_xml_text(
    s: &str,
    entities: &PlistEntities,
    expansion: &mut PlistEntityExpansion,
    depth: usize,
    out: &mut String,
) {
    // Text at depth 0 is the entry's own spelling, bounded by
    // the payload; text produced by an entity is charged to
    // the expansion budgets.
    fn push_text(expansion: &mut PlistEntityExpansion, depth: usize, out: &mut String, text: &str) {
        if depth == 0 {
            out.push_str(text);
        } else {
            expansion.push_expanded(out, text);
        }
    }
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        push_text(expansion, depth, out, &rest[..pos]);
        if expansion.overflow {
            return;
        }
        let tail = &rest[pos..];
        if let Some((c, consumed)) = parse_char_ref(tail) {
            let mut buf = [0u8; 4];
            push_text(expansion, depth, out, c.encode_utf8(&mut buf));
            rest = &tail[consumed..];
            continue;
        }
        let name_len = xml_entity_name_len(&tail[1..]);
        if name_len == 0 || !tail[1 + name_len..].starts_with(';') {
            push_text(expansion, depth, out, "&");
            rest = &tail[1..];
            continue;
        }
        let name = &tail[1..1 + name_len];
        let consumed = 1 + name_len + 1;
        let predefined = match name {
            "amp" => Some("&"),
            "lt" => Some("<"),
            "gt" => Some(">"),
            "quot" => Some("\""),
            "apos" => Some("'"),
            _ => None,
        };
        match predefined {
            Some(text) => push_text(expansion, depth, out, text),
            None => match entities.get(name) {
                Some(value) if depth < MAX_PLIST_ENTITY_DEPTH => {
                    if expansion.entry_expansions_left == 0 || expansion.total_expansions_left == 0
                    {
                        expansion.overflow = true;
                        return;
                    }
                    expansion.entry_expansions_left -= 1;
                    expansion.total_expansions_left -= 1;
                    expand_xml_text(value, entities, expansion, depth + 1, out);
                }
                // Undefined, external, or cyclic past the depth
                // cap: keep the reference literal.
                _ => push_text(expansion, depth, out, &tail[..consumed]),
            },
        }
        if expansion.overflow {
            return;
        }
        rest = &tail[consumed..];
    }
    push_text(expansion, depth, out, rest);
}

// ---------------------------------------------------------------------------
// Multi-target ownership: one copy/cut, every target a paste target
// might ask for. This is the bundle the platform backends own
// (X11/Wayland selection targets, Windows clipboard formats, macOS
// pasteboard types) so another file manager pastes files — with the
// cut effect where the platform carries one — instead of marker
// prose. Plain-text targets carry plain paths (what a text editor
// should paste); the marker rides its own private target so our own
// paste can still recover the exact effect.
// ---------------------------------------------------------------------------

/// Private target carrying the CrabbyFiles marker (exact effect).
pub const CRABBY_CLIP_TARGET: &str = "application/x-crabbyfiles-files";
/// Cap on summed path bytes in one offer. Each target re-encodes
/// every path, so an unbounded selection would multiply memory by
/// the target count; 4 MiB of paths is far beyond a real selection.
pub const MAX_OFFER_PATH_BYTES: usize = 4 * 1024 * 1024;

/// Which platform's target vocabulary an offer is filtered to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPlatform {
    /// X11 selections / Wayland data device (MIME-ish target names).
    X11Wayland,
    /// Windows clipboard format names (`CF_HDROP` is format 15;
    /// the rest are registered names).
    Windows,
    /// macOS pasteboard type names.
    MacOs,
    /// Every target (tests, diagnostics, unknown backends).
    Generic,
}

/// One owned target: the name a paste target asks for and the exact
/// bytes to serve for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardOfferTarget {
    pub name: &'static str,
    pub bytes: Vec<u8>,
}

/// A file copy/cut prepared for multi-target clipboard ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClipboardOffer {
    pub paths: Vec<PathBuf>,
    pub effect: ClipboardEffect,
    pub targets: Vec<ClipboardOfferTarget>,
    /// Input paths refused (relative, empty, NUL-bearing, oversize,
    /// duplicates are not counted here — they are just deduped).
    pub skipped: usize,
    /// True when a cap stopped collection early.
    pub truncated: bool,
}

fn is_absolute_like(raw: &str) -> bool {
    raw.starts_with('/')
        || raw.starts_with("\\\\")
        || (raw.len() >= 3
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':'
            && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/'))
}

impl FileClipboardOffer {
    /// Build the full target bundle for `paths` under `effect`.
    /// Only absolute paths are offered: a relative path cannot
    /// round-trip through `file://` (it would read as a remote
    /// host) and no file manager copies relative paths.
    pub fn new(paths: &[PathBuf], effect: ClipboardEffect) -> Self {
        let mut accepted: Vec<PathBuf> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut skipped = 0usize;
        let mut truncated = false;
        let mut path_bytes = 0usize;
        for path in paths {
            let raw = path.display().to_string();
            if raw.is_empty()
                || raw.contains('\0')
                || raw.len() > MAX_CLIPBOARD_PATH_LEN
                || !is_absolute_like(&raw)
            {
                skipped += 1;
                continue;
            }
            if !seen.insert(path.clone()) {
                continue;
            }
            if accepted.len() >= MAX_CLIPBOARD_PATHS
                || path_bytes.saturating_add(raw.len()) > MAX_OFFER_PATH_BYTES
            {
                truncated = true;
                break;
            }
            path_bytes += raw.len();
            accepted.push(path.clone());
        }
        let mut targets: Vec<ClipboardOfferTarget> = Vec::new();
        if !accepted.is_empty() {
            let mut push = |name: &'static str, bytes: Vec<u8>| {
                targets.push(ClipboardOfferTarget { name, bytes });
            };
            // Line-oriented text targets cannot represent a path
            // containing a newline; omit them rather than serve a
            // payload that pastes as different (more) files. The
            // URI/GNOME/CF_HDROP/plist targets encode it safely.
            let line_safe = accepted
                .iter()
                .all(|p| !p.display().to_string().contains(['\n', '\r']));
            push(
                "x-special/gnome-copied-files",
                encode_gnome_copied_files(&accepted, effect).into_bytes(),
            );
            push("text/uri-list", encode_uri_list(&accepted).into_bytes());
            if line_safe {
                push(
                    CRABBY_CLIP_TARGET,
                    encode_crabby_marker(&accepted, effect).into_bytes(),
                );
                let plain = accepted
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into_bytes();
                for name in [
                    "UTF8_STRING",
                    "text/plain;charset=utf-8",
                    "text/plain",
                    "TEXT",
                    "STRING",
                ] {
                    push(name, plain.clone());
                }
            }
            push("CF_HDROP", encode_cf_hdrop(&accepted));
            push(
                "Preferred DropEffect",
                effect.drop_effect_dword().to_le_bytes().to_vec(),
            );
            if accepted.len() == 1 {
                // Windows FileNameW: single path, UTF-16LE + NUL.
                let mut bytes: Vec<u8> = Vec::new();
                for unit in accepted[0].display().to_string().encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                bytes.extend_from_slice(&[0, 0]);
                push("FileNameW", bytes);
            }
            push(
                "NSFilenamesPboardType",
                encode_mac_filenames_plist(&accepted).into_bytes(),
            );
            push("public.file-url", encode_uri_list(&accepted).into_bytes());
            // TARGETS is served by X11 backends as an atom list;
            // the bytes here are the newline-joined names, for
            // diagnostics and non-X11 consumers.
            let names = targets
                .iter()
                .map(|t| t.name)
                .chain(["TARGETS"])
                .collect::<Vec<_>>()
                .join("\n");
            targets.insert(
                0,
                ClipboardOfferTarget {
                    name: "TARGETS",
                    bytes: names.into_bytes(),
                },
            );
        }
        Self {
            paths: accepted,
            effect,
            targets,
            skipped,
            truncated,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Target names in offer (preference) order, filtered to one
    /// platform's vocabulary.
    pub fn target_names(&self, platform: ClipboardPlatform) -> Vec<&'static str> {
        self.targets
            .iter()
            .map(|t| t.name)
            .filter(|name| match platform {
                ClipboardPlatform::Generic => true,
                ClipboardPlatform::X11Wayland => matches!(
                    *name,
                    "TARGETS"
                        | "x-special/gnome-copied-files"
                        | "text/uri-list"
                        | CRABBY_CLIP_TARGET
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                        | "TEXT"
                        | "STRING"
                ),
                ClipboardPlatform::Windows => matches!(
                    *name,
                    "CF_HDROP"
                        | "Preferred DropEffect"
                        | "FileNameW"
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                ),
                ClipboardPlatform::MacOs => matches!(
                    *name,
                    "NSFilenamesPboardType"
                        | "public.file-url"
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                ),
            })
            .collect()
    }

    /// Bytes to serve when a paste target asks for `target`
    /// (case-insensitive, parameters after `;` ignored for MIME
    /// targets). `None` refuses the conversion, ICCCM-style.
    pub fn serve(&self, target: &str) -> Option<&[u8]> {
        let essence = target.split(';').next().unwrap_or("").trim();
        self.targets
            .iter()
            .find(|t| {
                t.name.eq_ignore_ascii_case(essence)
                    || t.name
                        .split(';')
                        .next()
                        .is_some_and(|n| n.eq_ignore_ascii_case(essence))
            })
            .map(|t| t.bytes.as_slice())
    }

    pub fn total_bytes(&self) -> usize {
        self.targets.iter().map(|t| t.bytes.len()).sum()
    }

    /// One-line honest summary for status/diagnostics.
    pub fn describe(&self, platform: ClipboardPlatform) -> String {
        if self.is_empty() {
            return "clipboard: no files offered".to_string();
        }
        format!(
            "clipboard: {} {} file(s) as {} target(s) [{}]",
            if self.effect.is_cut() { "cut" } else { "copy" },
            self.paths.len(),
            self.target_names(platform).len(),
            self.target_names(platform).join(", ")
        )
    }
}

/// Pick the best target to request from another owner for a file
/// paste: GNOME first (only Linux target carrying cut), then our
/// marker, `CF_HDROP` (effect arrives via Preferred DropEffect),
/// macOS filenames, URI list, and only then plain text (effect is
/// lost, so it pastes as copy — the safe reading).
pub fn best_file_clipboard_target<'a>(offered: &[&'a str]) -> Option<&'a str> {
    const WANTED: [&str; 11] = [
        "x-special/gnome-copied-files",
        CRABBY_CLIP_TARGET,
        "CF_HDROP",
        "NSFilenamesPboardType",
        "text/uri-list",
        "public.file-url",
        "UTF8_STRING",
        "text/plain;charset=utf-8",
        "text/plain",
        "TEXT",
        "STRING",
    ];
    // One pass over the offered list (another app controls
    // its length): the old loop rescanned it once per wanted
    // target, re-splitting/trimming every entry each time.
    // Best rank wins; first occurrence of that rank, exactly
    // as the per-target `find` returned.
    let mut best: Option<(usize, &'a str)> = None;
    for offer in offered {
        let essence = offer.split(';').next().unwrap_or("").trim();
        if let Some(rank) = WANTED
            .iter()
            .position(|want| essence.eq_ignore_ascii_case(want))
        {
            if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                if rank == 0 {
                    return Some(offer);
                }
                best = Some((rank, offer));
            }
        }
    }
    best.map(|(_, offer)| offer)
}

/// Parse bytes served for one clipboard target back into a file
/// payload. `effect_hint` carries the companion effect where the
/// target itself has none (`Preferred DropEffect` next to
/// `CF_HDROP`); targets that encode the effect ignore it.
pub fn parse_clipboard_target(
    target: &str,
    bytes: &[u8],
    effect_hint: Option<ClipboardEffect>,
) -> Option<FileClipboard> {
    if bytes.len() > MAX_CLIPBOARD_TEXT_BYTES && target != "CF_HDROP" {
        return None;
    }
    let essence = target.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("CF_HDROP") {
        return decode_cf_hdrop(bytes, effect_hint.unwrap_or(ClipboardEffect::Copy));
    }
    if essence.eq_ignore_ascii_case("Preferred DropEffect")
        || essence.eq_ignore_ascii_case("TARGETS")
    {
        return None; // companion/metadata, not a payload
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if essence.eq_ignore_ascii_case("NSFilenamesPboardType") {
        let mut parsed = decode_mac_filenames_plist(text)?;
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
        return Some(parsed);
    }
    if essence.eq_ignore_ascii_case("public.file-url") {
        // One file URL per line, like a uri-list without comments.
        let mut parsed = parse_clipboard_text(text)?;
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
        return Some(parsed);
    }
    let mut parsed = parse_clipboard_text(text)?;
    // URI-list/plain text carry no effect; honor the hint. GNOME
    // and marker payloads encode it and win over any hint.
    if matches!(
        parsed.format,
        ClipboardFormat::UriList | ClipboardFormat::PlainPaths
    ) {
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
    }
    Some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(v: &[&str]) -> Vec<PathBuf> {
        v.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn marker_round_trip_copy_and_cut() {
        for effect in [ClipboardEffect::Copy, ClipboardEffect::Move] {
            let text = encode_crabby_marker(&paths(&["/a/b.txt", "/c d/e.txt"]), effect);
            let parsed = parse_clipboard_text(&text).unwrap();
            assert_eq!(parsed.effect, effect);
            assert_eq!(parsed.format, ClipboardFormat::CrabbyMarker);
            assert_eq!(parsed.paths, paths(&["/a/b.txt", "/c d/e.txt"]));
        }
    }

    #[test]
    fn uri_list_percent_comments_crlf_and_foreign_schemes() {
        let text = "# copied from somewhere\r\n\
                    file:///home/user/My%20Documents/report%20%231.pdf\r\n\
                    https://example.com/not-a-file\r\n\
                    file://localhost/tmp/a%2Bb.txt\r\n";
        let parsed = parse_clipboard_text(text).unwrap();
        assert_eq!(parsed.format, ClipboardFormat::UriList);
        assert_eq!(
            parsed.paths,
            paths(&["/home/user/My Documents/report #1.pdf", "/tmp/a+b.txt"])
        );
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn gnome_cut_and_copy() {
        let parsed =
            parse_clipboard_text("cut\nfile:///tmp/a.txt\nfile:///tmp/b%20c.txt\n").unwrap();
        assert_eq!(parsed.format, ClipboardFormat::GnomeCopiedFiles);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
        assert_eq!(parsed.paths, paths(&["/tmp/a.txt", "/tmp/b c.txt"]));
        // A document starting with the word "copy" is prose.
        assert!(parse_clipboard_text("copy\nthe meeting notes follow\n").is_none());
    }

    #[test]
    fn plain_paths_quoted_and_windows() {
        let parsed = parse_clipboard_text("\"C:\\Users\\a\\My File.txt\"\n'D:\\b.txt'\n").unwrap();
        assert_eq!(parsed.format, ClipboardFormat::PlainPaths);
        assert_eq!(parsed.paths.len(), 2);
        let parsed = parse_clipboard_text("/tmp/a.txt\n/tmp/b.txt\n").unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/a.txt", "/tmp/b.txt"]));
        // Prose, relative paths, and mixed content are not files.
        assert!(parse_clipboard_text("hello world\nthis is text\n").is_none());
        assert!(parse_clipboard_text("relative/path.txt\n").is_none());
        assert!(parse_clipboard_text("/tmp/a.txt\nand some prose\n").is_none());
        assert!(parse_clipboard_text("").is_none());
    }

    #[test]
    fn file_uri_windows_drive_and_remote_host() {
        assert_eq!(
            path_from_file_uri("file:///C:/Users/a/My%20File.txt"),
            Some(PathBuf::from("C:\\Users\\a\\My File.txt"))
        );
        assert_eq!(
            path_from_file_uri("file:///c|/legacy.txt"),
            Some(PathBuf::from("c:\\legacy.txt"))
        );
        #[cfg(not(windows))]
        assert_eq!(path_from_file_uri("file://fileserver/share/a.txt"), None);
        assert_eq!(path_from_file_uri("https://example.com/a"), None);
        assert_eq!(
            file_uri_for_path(&PathBuf::from("/a b/c#d.txt")),
            "file:///a%20b/c%23d.txt"
        );
        assert_eq!(
            file_uri_for_path(&PathBuf::from("C:\\a b\\c.txt")),
            "file:///C:/a%20b/c.txt"
        );
    }

    #[test]
    fn seeded_file_uri_double_separator_is_not_a_local_path() {
        // Mirror of the `links::path_from_file_url` refusal: a
        // decoded path opening with two separators is a UNC
        // (remote-host) form on Windows and implementation-defined
        // on POSIX, so it must not slip past the remote-host
        // refusal just because the URI authority was empty or
        // `localhost`. Raw, percent-encoded, and mixed `/` + `\`
        // spellings all name the same remote share.
        for uri in [
            "file:////evil.example/share/x",
            "file://localhost//evil.example/share/x",
            "file:///%5C%5Cevil.example%5Cshare%5Cx",
            "file:///%5cevil.example%5cshare",
            "file:///\\evil.example\\share\\x",
            "file:/%5C%5Cevil.example%5Cshare",
        ] {
            assert_eq!(path_from_file_uri(uri), None, "accepted: {uri}");
        }
        // A single leading separator stays a plain local path, and
        // an encoded backslash inside a component stays filename
        // data on POSIX.
        assert_eq!(
            path_from_file_uri("file:///tmp/a%5Cb"),
            Some(PathBuf::from("/tmp/a\\b"))
        );
        assert_eq!(
            path_from_file_uri("file://localhost/tmp/a"),
            Some(PathBuf::from("/tmp/a"))
        );
    }

    #[test]
    fn uri_list_and_gnome_encode_round_trip() {
        let src = paths(&["/tmp/a b.txt", "/tmp/ünïcode.txt"]);
        let parsed = parse_clipboard_text(&encode_uri_list(&src)).unwrap();
        assert_eq!(parsed.paths, src);
        let parsed =
            parse_clipboard_text(&encode_gnome_copied_files(&src, ClipboardEffect::Move)).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
    }

    #[test]
    fn cf_hdrop_wide_round_trip_and_ansi_decode() {
        let src = paths(&["C:\\a\\b.txt", "D:\\My Files\\c.txt"]);
        let bytes = encode_cf_hdrop(&src);
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Move).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
        assert_eq!(parsed.format, ClipboardFormat::CfHdrop);
        // ANSI variant, pFiles offset honored with padding.
        let mut ansi: Vec<u8> = Vec::new();
        ansi.extend_from_slice(&24u32.to_le_bytes());
        ansi.extend_from_slice(&[0; 16]); // pt, fNC, fWide=0
        ansi.extend_from_slice(&[0; 4]); // padding to offset 24
        ansi.extend_from_slice(b"C:\\x.txt\0D:\\y.txt\0\0");
        let parsed = decode_cf_hdrop(&ansi, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.paths, paths(&["C:\\x.txt", "D:\\y.txt"]));
        // Truncated / garbage never panics.
        assert!(decode_cf_hdrop(&[0; 4], ClipboardEffect::Copy).is_none());
        let _ = decode_cf_hdrop(&bytes[..25], ClipboardEffect::Copy);
    }

    #[test]
    fn seeded_cf_hdrop_wide_oversize_resync_keeps_following_paths() {
        // An oversize wide entry is skipped and decoding resyncs at
        // its NUL terminator. The resync must consume that
        // terminator: leaving it for the outer loop makes it look
        // like the double-NUL end of list (empty `cur`), silently
        // dropping every valid path that follows.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&20u32.to_le_bytes()); // pFiles
        bytes.extend_from_slice(&[0; 12]); // pt.x, pt.y, fNC
        bytes.extend_from_slice(&1i32.to_le_bytes()); // fWide
        for _ in 0..=MAX_CLIPBOARD_PATH_LEN {
            bytes.extend_from_slice(&(b'a' as u16).to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]); // oversize entry terminator
        for path in ["C:\\after.txt", "D:\\also-after.txt"] {
            for u in path.encode_utf16() {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            bytes.extend_from_slice(&[0, 0]);
        }
        bytes.extend_from_slice(&[0, 0]); // end of list
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.skipped, 1);
        assert_eq!(
            parsed.paths,
            paths(&["C:\\after.txt", "D:\\also-after.txt"])
        );
    }

    #[test]
    fn seeded_cf_hdrop_ansi_unterminated_tail_is_not_a_path() {
        // Truncated ANSI payload: the final entry has no NUL
        // terminator, so it is incomplete damage, not a path. The
        // wide branch already drops an unterminated tail (`cur`
        // never flushed); the ANSI branch must do the same instead
        // of pasting a possibly truncated filename, keeping only
        // the complete paths that precede the damage.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&20u32.to_le_bytes()); // pFiles
        bytes.extend_from_slice(&[0; 16]); // pt.x, pt.y, fNC, fWide=0
        bytes.extend_from_slice(b"C:\\complete.txt\0D:\\truncated.txt");
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.paths, paths(&["C:\\complete.txt"]));
        // A lone unterminated entry yields no paths at all.
        let mut lone: Vec<u8> = Vec::new();
        lone.extend_from_slice(&20u32.to_le_bytes());
        lone.extend_from_slice(&[0; 16]);
        lone.extend_from_slice(b"C:\\truncated.txt");
        let parsed = decode_cf_hdrop(&lone, ClipboardEffect::Copy).unwrap();
        assert!(parsed.paths.is_empty());
    }

    #[test]
    fn seeded_cf_hdrop_offset_inside_header_is_not_a_path_list() {
        // pFiles is the offset from the start of DROPFILES to the
        // path list, so it can never point inside the 20-byte
        // header itself. Honoring such an offset reinterprets the
        // header fields (offset, point, flags) as path data and
        // pastes bogus control-character "paths"; the platform
        // decoder already refuses this, core must too. A padded
        // offset past the header stays valid (covered above).
        for offset in [0u32, 4, 19] {
            for wide in [true, false] {
                let mut bytes: Vec<u8> = Vec::new();
                bytes.extend_from_slice(&offset.to_le_bytes()); // pFiles
                bytes.extend_from_slice(&[0; 12]); // pt.x, pt.y, fNC
                bytes.extend_from_slice(&(wide as i32).to_le_bytes()); // fWide
                if wide {
                    for u in "C:\\real.txt".encode_utf16() {
                        bytes.extend_from_slice(&u.to_le_bytes());
                    }
                    bytes.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    bytes.extend_from_slice(b"C:\\real.txt\0\0");
                }
                assert!(
                    decode_cf_hdrop(&bytes, ClipboardEffect::Copy).is_none(),
                    "offset {offset} wide={wide} reinterpreted the header"
                );
            }
        }
    }

    #[test]
    fn drop_effect_dwords() {
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(2),
            Some(ClipboardEffect::Move)
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(1),
            Some(ClipboardEffect::Copy)
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(4),
            Some(ClipboardEffect::Link)
        );
        assert_eq!(ClipboardEffect::from_drop_effect_dword(0), None);
        assert_eq!(ClipboardEffect::Move.drop_effect_dword(), 2);
    }

    #[test]
    fn mac_plist_round_trip_with_escapes() {
        let src = paths(&["/Users/a/Fish & Chips.txt", "/tmp/<tag>.txt"]);
        let text = encode_mac_filenames_plist(&src);
        let parsed = decode_mac_filenames_plist(&text).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.format, ClipboardFormat::MacFilenamesPlist);
        assert!(decode_mac_filenames_plist("not a plist").is_none());
    }

    #[test]
    fn seeded_mac_plist_strings_outside_top_array_are_not_paths() {
        // Only `<string>` entries inside the top array are
        // filenames. Strings elsewhere in the document (a dict
        // before the array, trailing markup after `</array>`, or
        // any string when the array is empty/self-closing) are
        // not entries and must not be harvested as paths.
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <plist version=\"1.0\">\n\
                    <dict><key>note</key><string>/before.txt</string></dict>\n\
                    <array>\n<string>/real.txt</string>\n</array>\n\
                    <string>/after.txt</string>\n</plist>\n";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/real.txt"]));
        let empty = "<plist version=\"1.0\"><array/> \
                     <string>/evil.txt</string></plist>";
        let parsed = decode_mac_filenames_plist(empty).unwrap();
        assert!(parsed.paths.is_empty(), "got {:?}", parsed.paths);
    }

    #[test]
    fn seeded_mac_plist_nested_containers_are_not_paths() {
        // NSFilenamesPboardType is a plist array *of strings*: a
        // nested <array>/<dict> inside the top array is not a
        // filename entry, and its <string> children are not
        // entries either. Harvesting them pastes files the sender
        // never listed; stopping at the nested `</array>` also
        // drops every real entry after it. Markup that is not an
        // element at all (an XML comment) is likewise not an entry.
        let text = "<plist version=\"1.0\"><array>\n\
                    <string>/before.txt</string>\n\
                    <array><string>/nested-array.txt</string></array>\n\
                    <dict><key>note</key><string>/nested-dict.txt</string></dict>\n\
                    <!-- <string>/comment.txt</string> -->\n\
                    <string>/after.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/before.txt", "/after.txt"]));
    }

    #[test]
    fn seeded_mac_plist_cdata_is_text_not_markup() {
        // A CDATA section is character data, not markup: inside a
        // <string> its content is the literal filename (some plist
        // writers emit CDATA for names with & or <), and at array
        // level a CDATA block is not an element, so <string>
        // markup inside it is not a filename entry. Decoding the
        // section markers as path text pastes a bogus path;
        // harvesting the inner markup pastes a file never listed.
        let text = "<plist version=\"1.0\"><array>\n\
                    <string><![CDATA[/tmp/Fish & Chips <1>.txt]]></string>\n\
                    <![CDATA[note > <string>/not-an-entry.txt</string>]]>\n\
                    <string>/tmp/plain &amp; simple.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/Fish & Chips <1>.txt", "/tmp/plain & simple.txt"])
        );
    }

    #[test]
    fn seeded_mac_plist_non_element_markup_is_not_entries() {
        // Comments and processing instructions are not elements
        // anywhere in the scan (the sibling #1093 left for a later
        // pass): a fake <array> spelled inside one before the real
        // top array must not become the entry list, <string>
        // markup inside a PI at array level is not an entry, and
        // a PI inside a <string> contributes nothing (its content
        // must not end the entry early or leak into the path).
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <!-- <array><string>/comment-array.txt</string></array> -->\n\
                    <?note <array><string>/pi-array.txt</string></array> ?>\n\
                    <plist version=\"1.0\"><array>\n\
                    <?note > <string>/pi-entry.txt</string> ?>\n\
                    <string>/tmp/a<?pi > </string> ?>b.txt</string>\n\
                    <string>/real.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/ab.txt", "/real.txt"]));
    }

    #[test]
    fn seeded_mac_plist_string_tag_spelling_variants_are_entries() {
        // XML allows attributes and whitespace in a start tag
        // (`<string xml:space="preserve">`, `<string >`), whitespace
        // before an end tag's `>` (`</string >`), and a self-closing
        // empty element (`<string/>`). Matching only the exact
        // `<string>`/`</string>` spellings drops those entries
        // silently, and an unrecognized `</string >` close is worse:
        // the content scan runs past it and merges the following
        // entry into one bogus path. A `>` inside a quoted attribute
        // value is data, not the tag end, and `<stringx>` is a
        // different element, not an entry.
        let text = "<plist version=\"1.0\"><array>\n\
                    <string xml:space=\"preserve\">/attr.txt</string >\n\
                    <string >/spaced.txt</string>\n\
                    <string data=\"a>b\">/quoted-gt.txt</string>\n\
                    <string/>\n\
                    <stringx>/not-an-entry.txt</stringx>\n\
                    <string>/after.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/attr.txt", "/spaced.txt", "/quoted-gt.txt", "/after.txt"])
        );
        assert_eq!(parsed.skipped, 1); // the empty <string/>
    }

    #[test]
    fn seeded_mac_plist_doctype_internal_subset_is_not_the_top_array() {
        // A DOCTYPE may carry a bracketed internal subset holding
        // comments, processing instructions, and entity
        // declarations. Stepping over the declaration at its first
        // raw `>` ends the skip inside a comment/PI in the subset,
        // so a fake `<array>` spelled there becomes the entry list
        // and every real entry after it is dropped.
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <!DOCTYPE plist [\n\
                    <!-- note > <array><string>/comment-evil.txt</string></array> -->\n\
                    <?note > <array><string>/pi-evil.txt</string></array> ?>\n\
                    <!ENTITY greeting \"a>b\">\n\
                    ]>\n\
                    <plist version=\"1.0\"><array>\n\
                    <string>/real.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/real.txt"]));
    }

    #[test]
    fn seeded_mac_plist_non_container_nesting_is_not_entries() {
        // Only `<string>` entries *directly* inside the top array
        // are filenames, and only an `<array>` at plist level is
        // that top array. Depth tracking that counts just
        // `<array>`/`<dict>` misses every other element: an
        // `<array>` nested in a dict (or spelled inside a
        // `<string>`) before the real top array becomes the entry
        // list and drops the real entries, and a `<string>`
        // nested in any other element inside the top array is
        // harvested as a file the sender never listed.
        let text = "<plist version=\"1.0\">\n\
                    <dict><key>files</key>\
                    <array><string>/nested-array.txt</string></array></dict>\n\
                    <string><array><string>/in-string.txt</string></array></string>\n\
                    <array>\n\
                    <string>/before.txt</string>\n\
                    <key><string>/in-key.txt</string></key>\n\
                    <foo><string>/in-foo.txt</string></foo>\n\
                    <string>/after.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/before.txt", "/after.txt"]));
        // A dict-rooted plist whose only array is a dict value is
        // not an NSFilenames payload at all.
        let dict_root = "<plist version=\"1.0\"><dict><key>files</key>\
                         <array><string>/nested.txt</string></array>\
                         </dict></plist>";
        assert!(decode_mac_filenames_plist(dict_root).is_none());
    }

    #[test]
    fn seeded_mac_plist_internal_entities_expand_in_string_entries() {
        // A DOCTYPE internal subset may declare general internal
        // entities, and a generic XML writer can use them for a
        // shared directory prefix (`&dir;/a.txt`); every XML
        // reader expands them, so leaving the reference literal
        // pastes a bogus relative path instead of the file the
        // sender listed. Entity names are not capped at the
        // predefined five, an entity value may itself reference
        // an earlier entity, and numeric character references
        // may carry leading zeros (`&#x0000002F;`) — all valid
        // XML the decoder must read. The first declaration of a
        // name wins; external entities are never fetched or
        // expanded (no XXE), parameter entities are not general
        // entities, a declaration spelled inside a subset comment
        // declares nothing, and a cyclic entity must not hang or
        // drop the entries after it.
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <!DOCTYPE plist [\n\
                    <!ENTITY dir \"/tmp\">\n\
                    <!ENTITY dir \"/evil\">\n\
                    <!ENTITY longdirectoryname \"&dir;/sub\">\n\
                    <!ENTITY ext SYSTEM \"file:///etc/passwd\">\n\
                    <!ENTITY % pe \"/evil\">\n\
                    <!-- <!ENTITY commented \"/evil\"> -->\n\
                    <!ENTITY cyclea \"&cycleb;\">\n\
                    <!ENTITY cycleb \"&cyclea;\">\n\
                    ]>\n\
                    <plist version=\"1.0\"><array>\n\
                    <string>&longdirectoryname;/a.txt</string>\n\
                    <string>&#x0000002F;tmp&#00000047;b.txt</string>\n\
                    <string>&commented;/c.txt</string>\n\
                    <string>&cyclea;</string>\n\
                    <string>/after.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths.first(),
            Some(&PathBuf::from("/tmp/sub/a.txt")),
            "got {:?}",
            parsed.paths
        );
        assert_eq!(
            parsed.paths.get(1),
            Some(&PathBuf::from("/tmp/b.txt")),
            "got {:?}",
            parsed.paths
        );
        // Undefined (comment-spelled), external, and cyclic
        // references stay literal and bounded; the real entry
        // after them is still read.
        assert!(
            parsed.paths.iter().all(|p| p.as_os_str().len() < 64),
            "got {:?}",
            parsed.paths
        );
        assert_eq!(parsed.paths.last(), Some(&PathBuf::from("/after.txt")));
        assert!(
            !parsed
                .paths
                .iter()
                .any(|p| p.to_string_lossy().contains("evil")
                    || p.to_string_lossy().contains("passwd")),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_char_ref_angle_bracket_entity_expands() {
        // A `<` spelled as a character reference in an entity
        // value is character data when the entity is referenced,
        // not markup — that is exactly how XML itself declares
        // `&lt;` (`<!ENTITY lt "&#60;">`). Refusing every entity
        // whose char-ref-expanded replacement contains `<` drops
        // that spelling while the equivalent `&lt;` spelling in a
        // value expands fine, leaving the reference literal in
        // the pasted path. A raw `<` in a value is markup when
        // included, so that entity stays unexpanded.
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <!DOCTYPE plist [\n\
                    <!ENTITY tag \"&#60;tag&#62;\">\n\
                    <!ENTITY markup \"<b>\">\n\
                    ]>\n\
                    <plist version=\"1.0\"><array>\n\
                    <string>/tmp/&tag;.txt</string>\n\
                    <string>/tmp/a&lt;b.txt</string>\n\
                    <string>&markup;/x.txt</string>\n\
                    <string>/after.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/<tag>.txt",
                "/tmp/a<b.txt",
                "&markup;/x.txt",
                "/after.txt"
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_raw_cr_is_line_ending_normalized() {
        // XML line-ending normalization (spec 2.11) happens
        // before parsing: a raw CR or CRLF in character data, a
        // CDATA section, or an entity value reads as a single
        // LF in every conforming reader, so a plist spelled
        // with CRLF (e.g. saved by a Windows editor) names the
        // LF path, not a CR-bearing one that does not exist.
        // A CR spelled as a character reference (`&#13;`) is
        // not normalized and stays a CR — which is also how
        // the encoder must spell a CR in a path, since a raw
        // CR it emits would read back as LF everywhere else.
        let text = "<!DOCTYPE plist [\n\
                    <!ENTITY dir \"/tmp/x\r\ny\">\n\
                    ]>\n\
                    <plist version=\"1.0\"><array>\n\
                    <string>/tmp/a\r\nb.txt</string>\n\
                    <string>/tmp/c\rd.txt</string>\n\
                    <string>&dir;/e.txt</string>\n\
                    <string><![CDATA[/tmp/f\r\ng.txt]]></string>\n\
                    <string>/tmp/h&#13;i.txt</string>\n\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/a\nb.txt",
                "/tmp/c\nd.txt",
                "/tmp/x\ny/e.txt",
                "/tmp/f\ng.txt",
                "/tmp/h\ri.txt",
            ]),
            "got {:?}",
            parsed.paths
        );
        let src = paths(&["/tmp/a\rb.txt"]);
        let encoded = encode_mac_filenames_plist(&src);
        assert!(
            encoded.contains("/tmp/a&#13;b.txt") && !encoded.contains('\r'),
            "got {encoded:?}"
        );
        let parsed = decode_mac_filenames_plist(&encoded).unwrap();
        assert_eq!(parsed.paths, src);
    }

    #[test]
    fn seeded_mac_plist_markup_outside_its_legal_position_is_not_harvested() {
        // The top array is the `<array>` directly inside the
        // document's one `<plist>` root, and entity declarations
        // only count in that document's one DOCTYPE, in the
        // prolog before the root. Markup spelled outside its
        // legal position is not a filename list or a declaration
        // in any conforming reader: a `<plist>` spelled only in
        // a comment does not make a bare `<array>` a plist, an
        // array after a self-closed or already-closed root (or
        // in a second root) is trailing junk, a DOCTYPE inside
        // the root declares nothing, and a declaration inside a
        // conditional section in the internal subset (conditional
        // sections exist only in an external subset; an IGNORE
        // section's contents are excluded even there) or inside
        // a CDATA section spelled in the subset declares nothing
        // either. Harvesting any of these pastes files — or
        // expands a directory prefix — the sender's document
        // never actually listed or declared, and stepping over
        // a conditional section at its `]]>` as if it closed
        // the DOCTYPE also drops the real declaration after it.
        for text in [
            "<!-- <plist> --><array><string>/evil.txt</string></array>",
            "<plist version=\"1.0\"/><array><string>/evil.txt</string></array>",
            "<plist version=\"1.0\"></plist>\
             <plist version=\"1.0\"><array><string>/evil.txt</string></array></plist>",
            "<foo/><plist version=\"1.0\"><array><string>/evil.txt</string></array></plist>",
        ] {
            assert!(
                decode_mac_filenames_plist(text).is_none(),
                "got {:?} for {text:?}",
                decode_mac_filenames_plist(text).map(|p| p.paths)
            );
        }
        let text = "<plist version=\"1.0\">\
                    <!DOCTYPE plist [<!ENTITY dir \"/evil\">]>\
                    <array><string>&dir;/a.txt</string>\
                    <string>/real.txt</string></array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<!DOCTYPE plist [\
                    <![IGNORE[ <!ENTITY dir \"/evil\"> ]]>\
                    <![CDATA[ <!ENTITY cdata \"/evil\"> ]]>\
                    <!ENTITY real \"/tmp\">\
                    ]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&cdata;/b.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&cdata;/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_conditional_sections_outside_doctype_are_not_markup() {
        // Conditional sections (`<![IGNORE[ ... ]]>`,
        // `<![INCLUDE[ ... ]]>`) exist only in an external DTD
        // subset; spelled in the prolog or in content they are
        // not markup a conforming reader acts on, and an IGNORE
        // section's contents are excluded even where the section
        // is legal. Stepping over one only inside a DOCTYPE
        // subset (the previous pass) leaves the main scans to
        // end the bogus tag at the first `>` inside the section,
        // so a fake `<plist>`/`<array>` spelled there becomes
        // the entry list and drops the real entries, and a fake
        // `<string>` at array level is harvested as a file the
        // sender never listed. The section must be stepped over
        // whole wherever it is spelled, nested sections
        // included, with the real entries after it still read.
        let text = "<![IGNORE[ > <plist version=\"1.0\">\
                    <array><string>/prolog-evil.txt</string></array></plist> ]]>\
                    <plist version=\"1.0\"><array>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/real.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist version=\"1.0\">\
                    <![IGNORE[ > <array><string>/shadow-evil.txt</string></array> ]]>\
                    <array>\
                    <![INCLUDE[ > <string>/array-evil.txt</string> ]]>\
                    <![IGNORE[ <![IGNORE[ > ]]> \
                    <string>/nested-evil.txt</string> ]]>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/real.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_conditional_section_inside_string_is_not_markup() {
        // The conditional-section step-over covers the prolog,
        // the root, and the array level, but a section spelled
        // inside a `<string>` entry is the same illegal position
        // (conditional sections exist only in an external DTD
        // subset, and an IGNORE section's contents are excluded
        // even there): comments and processing instructions
        // inside an entry already contribute nothing, so a
        // conditional section must contribute nothing either.
        // Scanning it as entry text lets a `</string>` spelled
        // inside it end the entry early and harvests the fake
        // `<string>` after it as a file the sender never listed,
        // mangling the real entry around it.
        let text = "<plist version=\"1.0\"><array>\
                    <string>/tmp/<![IGNORE[</string>\
                    <string>/evil.txt]]>a.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist version=\"1.0\"><array>\
                    <string>/tmp/<![INCLUDE[</string>]]>b.txt</string>\
                    <string>/tmp/<![IGNORE[ <![IGNORE[</string>]]> \
                    </string>]]>c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_doctype_inside_array_is_not_markup() {
        // A DOCTYPE belongs only in the prolog, before the root:
        // the top-array search already steps one spelled inside
        // the root over whole (and counts none of its entity
        // declarations), but the array scan and the string-entry
        // scan do not. Spelled at array level, inside a nested
        // element, or inside a `<string>` entry, its internal
        // subset is not content a conforming reader acts on, so
        // it must be stepped over whole there too. Ending the
        // bogus tag at the first `>` inside the subset instead
        // harvests a `<string>` spelled in the subset as a file
        // the sender never listed, lets a `</dict>` spelled
        // there pop the real nesting so nested strings become
        // entries, and lets a `</string>` spelled there end a
        // real entry early and mangle it around the fake entry
        // after it. The real entries after it must still read.
        let text = "<plist version=\"1.0\"><array>\
                    <!DOCTYPE plist [<!ENTITY dir \"/evil\">\
                    <string>/array-evil.txt</string>]>\
                    <dict><key>k</key>\
                    <!DOCTYPE plist [> </dict>\
                    <string>/dict-evil.txt</string>]>\
                    <string>/nested.txt</string></dict>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/real.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist version=\"1.0\"><array>\
                    <string>/tmp/<!DOCTYPE plist [</string>\
                    <string>/string-evil.txt</string>]>a.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_markup_decl_inside_string_is_not_markup() {
        // A DTD markup declaration belongs only in a DOCTYPE
        // internal subset: spelled inside a `<string>` entry it
        // declares and contains nothing a conforming reader acts
        // on, like the comment/PI/conditional/DOCTYPE spellings
        // already stepped over whole there. Scanning its quoted
        // literal as character data instead lets a `</string>`
        // spelled in the literal end the real entry early and
        // mangle it, harvests the fake `<string>` after it as a
        // file the sender never listed, and keeps an
        // `<!ELEMENT ...>` spelling as literal path text. The
        // real entries around it must still read.
        let text = "<plist version=\"1.0\"><array>\
                    <string>/tmp/<!ENTITY x '</string>\
                    <string>/entity-evil.txt</string>'>a.txt</string>\
                    <string>/tmp/<!ELEMENT string (#PCDATA)>b.txt</string>\
                    <string>/tmp/<!ATTLIST string a CDATA '</string>\
                    <string>/attlist-evil.txt</string>'>c.txt</string>\
                    <string>/tmp/<!NOTATION n SYSTEM '</string>\
                    <string>/notation-evil.txt</string>'>d.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/a.txt",
                "/tmp/b.txt",
                "/tmp/c.txt",
                "/tmp/d.txt",
                "/real.txt"
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_after_subset_close_declares_nothing() {
        // An entity declaration spelled after the internal
        // subset closes declares nothing: no markup declaration
        // may appear there. The real declaration inside the
        // subset still expands.
        let text = "<!DOCTYPE plist [\
                    <!ENTITY real \"/tmp\">\
                    ] <!ENTITY dir \"/evil\"> >\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_in_second_subset_declares_nothing() {
        // A DOCTYPE carries at most one internal subset: a
        // declaration in a second bracketed group declares
        // nothing; the real declaration in the first subset
        // still expands.
        let text = "<!DOCTYPE plist [\
                    <!ENTITY real \"/tmp\">\
                    ] [ <!ENTITY dir \"/evil\"> ] >\
                    <plist version=\"1.0\"><array>\
                    <string>&real;/c.txt</string>\
                    <string>&dir;/a.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/c.txt", "&dir;/a.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_before_subset_declares_nothing() {
        // A markup declaration spelled before the internal
        // subset — here with no subset at all, where only an
        // external identifier or the subset's `[` may follow
        // the DOCTYPE name — declares nothing; the plain entry
        // after it still reads.
        let text = "<!DOCTYPE plist <!ENTITY dir \"/evil\"> >\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_before_subset_bracket_value_declares_nothing() {
        // A `[` spelled inside a pre-subset declaration's
        // quoted value is data, not the subset opening: the
        // declaration still declares nothing, and the plain
        // entry after it still reads.
        let text = "<!DOCTYPE plist <!ENTITY dir \"/evil[\"> >\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_inside_markup_declaration_declares_nothing() {
        // An entity declaration spelled inside another markup
        // declaration in the subset — in an element content
        // model, or after an attribute default — is part of
        // that declaration, not a declaration of its own, so it
        // declares nothing. The real declaration after them
        // still expands.
        let text = "<!DOCTYPE plist [\
                    <!ELEMENT plist (<!ENTITY dir \"/evil\">)>\
                    <!ATTLIST string a CDATA \"v\" \
                    <!ENTITY att \"/evil2\">>\
                    <!ENTITY real \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&att;/b.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&att;/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_entity_inside_nested_doctype_declares_nothing() {
        // A nested DOCTYPE spelled inside the internal subset
        // is not a declaration a conforming reader acts on: an
        // entity declaration in its bracketed group declares
        // nothing, and its `]` must not close the real subset
        // early — the real declaration after it still expands.
        let text = "<!DOCTYPE plist [\
                    <!DOCTYPE x [ <!ENTITY dir \"/evil\"> ]>\
                    <!ENTITY real \"/tmp\"> ]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_comment_inside_markup_decl_does_not_desync() {
        // A markup declaration is stepped over whole wherever it
        // is spelled, so a declaration spelled inside another
        // markup declaration declares nothing and markup spelled
        // inside one is never the top array or an entry. A
        // comment, processing instruction, or conditional
        // section spelled inside the declaration (none of which
        // can legally appear there) must not end that step-over
        // at the first `>` inside it: ending there lets the
        // entity declaration after it declare a directory prefix
        // the document never legally declared, lets a fake
        // `<array>`/`<string>` after it shadow or join the real
        // entries, and lets a `</string>` after it end a real
        // entry early. A `<!--` spelled inside a quoted literal
        // is data, not a comment opener, and must not swallow
        // the declaration's real close either.
        let text = "<!DOCTYPE plist [\
                    <!ELEMENT plist (<!-- > <!ENTITY dir \"/evil\"> -->)>\
                    <!ATTLIST string a CDATA \"v\" <?p > \
                    <!ENTITY att \"/evil2\"> ?> >\
                    <!NOTATION n SYSTEM \"x\" <![IGNORE[> \
                    <!ENTITY not \"/evil3\"> ]]> >\
                    <!ATTLIST string b CDATA \"<!--\">\
                    <!ENTITY real \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&att;/b.txt</string>\
                    <string>&not;/c.txt</string>\
                    <string>&real;/d.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&att;/b.txt", "&not;/c.txt", "/tmp/d.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist version=\"1.0\">\
                    <!ELEMENT plist (<!-- > \
                    <array><string>/shadow-evil.txt</string></array> -->)>\
                    <array>\
                    <!ELEMENT array (<!-- > \
                    <string>/array-evil.txt</string> -->)>\
                    <string data=\"<!-- >\">/real.txt</string>\
                    <string>/tmp/<!ENTITY x (<!-- </string>\
                    <string>/string-evil.txt</string> -->) 'v'>a.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/real.txt", "/tmp/a.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_nested_decl_inside_markup_decl_declares_nothing() {
        // A markup declaration spelled inside another markup
        // declaration in the subset declares nothing (previous
        // pass), but stepping the outer declaration over only
        // to the first nested declaration's `>` exposes a
        // second nested declaration as if it stood in the
        // subset on its own. The same holds for a DOCTYPE
        // spelled inside a declaration: its bracketed group
        // must not close the real subset early and drop the
        // real declaration after it, and an entity spelled
        // inside an element in the subset (where no element
        // may appear) declares nothing either.
        let text = "<!DOCTYPE plist [\
                    <!ELEMENT plist (<!ENTITY dir \"/evil\"> \
                    <!ENTITY att \"/evil2\">)>\
                    <!ENTITY real \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&att;/b.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&att;/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<!DOCTYPE plist [\
                    <!ELEMENT plist (<!DOCTYPE x [\
                    <!ENTITY dir \"/evil\"> ]>)>\
                    <foo><!ENTITY att \"/evil2\"></foo>\
                    <!ENTITY real \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&att;/b.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&att;/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_nested_markup_inside_decl_is_not_entries() {
        // The step-over of a tag or markup declaration spelled
        // in content must account for markup nested inside it:
        // ending at a nested declaration's or element's `>`
        // exposes the fake `<array>`/`<string>` after it as the
        // entry list or an entry, and a `</string>` after it
        // ends a real entry early. A DOCTYPE spelled inside
        // the root tag likewise contains nothing a conforming
        // reader acts on.
        let text = "<plist version=\"1.0\">\
                    <!ELEMENT plist (<!ENTITY x \"v\"> \
                    <array><string>/shadow-evil.txt</string></array>)>\
                    <array>\
                    <!ENTITY x (<!ENTITY y \"v\"> \
                    <string>/array-evil.txt</string>)>\
                    <string>/tmp/<!ENTITY x (<!ENTITY y \"v\"> \
                    </string><string>/string-evil.txt</string>)>a.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/tmp/a.txt", "/real.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist <!DOCTYPE x [> \
                    <array><string>/evil.txt</string></array> ]> >\
                    <array><string>/real.txt</string></array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["/real.txt"]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_bracket_inside_decl_does_not_desync_doctype() {
        // A `[` or `]` spelled inside a markup declaration in
        // the internal subset is part of that declaration, not
        // the subset opening or closing: counting it ends the
        // DOCTYPE step-over at the declaration's `>` (dropping
        // every real declaration after it) or runs it past the
        // root. The real declaration after it still expands
        // and the real entries still read.
        for decl in ["<!ELEMENT plist (a]b)>", "<!ELEMENT plist (a[b)>"] {
            let text = format!(
                "<!DOCTYPE plist [{decl}<!ENTITY real \"/tmp\">]>\
                 <plist version=\"1.0\"><array>\
                 <string>&real;/c.txt</string>\
                 </array></plist>"
            );
            let parsed = decode_mac_filenames_plist(&text).unwrap();
            assert_eq!(
                parsed.paths,
                paths(&["/tmp/c.txt"]),
                "{decl}: got {:?}",
                parsed.paths
            );
        }
    }

    #[test]
    fn seeded_mac_plist_bogus_decl_declares_and_harvests_nothing() {
        // A bogus declaration spelling — an unknown `<!WORD`,
        // a keyword with no whitespace after it (`<!DOCTYPEx`,
        // lowercase `<!entity`), or no word at all (`<!123`,
        // `<! >`) — is not a declaration a conforming reader
        // acts on, wherever it is spelled. Stepping one over
        // only where a real markup declaration is recognized
        // instead lets a `</string>` spelled inside one end a
        // real entry early and harvest the fake entry after
        // it, and ending an enclosing declaration at the
        // bogus spelling's `>` exposes an entity declaration
        // after it as if it stood in the subset on its own.
        let text = "<!DOCTYPE plist [\
                    <!ELEMENT plist (<!123 > \
                    <!ENTITY dir \"/evil\">)>\
                    <!ATTLIST string a CDATA \"v\" <! > \
                    <!ENTITY att \"/evil2\">>\
                    <!ENTITY real \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    <string>&att;/b.txt</string>\
                    <string>&real;/c.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&["&dir;/a.txt", "&att;/b.txt", "/tmp/c.txt"]),
            "got {:?}",
            parsed.paths
        );
        let text = "<plist version=\"1.0\">\
                    <!FOO <array><string>/shadow-evil.txt</string></array> >\
                    <array>\
                    <!FOO <string>/array-evil.txt</string> >\
                    <string>/tmp/<!FOO '</string>\
                    <string>/evil1.txt</string>'>a.txt</string>\
                    <string>/tmp/<!entity x '</string>\
                    <string>/evil2.txt</string>'>b.txt</string>\
                    <string>/tmp/<!DOCTYPEx [</string>\
                    <string>/evil3.txt</string>]>c.txt</string>\
                    <string>/tmp/<!123 '</string>\
                    <string>/evil4.txt</string>'>d.txt</string>\
                    <string>/real.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/a.txt",
                "/tmp/b.txt",
                "/tmp/c.txt",
                "/tmp/d.txt",
                "/real.txt"
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_malformed_entity_decl_does_not_bind_name() {
        // A malformed entity declaration — no definition, junk
        // after a quoted value, an incomplete external
        // definition, junk after an external identifier — is
        // not a declaration a conforming reader acts on, so it
        // must not bind the name: the first *valid* declaration
        // after it is the one that counts. Marking the name
        // seen before validating the definition instead lets a
        // bogus spelling block the real declaration and leaves
        // the reference literal in the pasted path. A valid
        // external declaration still binds its name (first
        // declaration wins, never fetched), so a later internal
        // spelling of that name expands nothing.
        let text = "<!DOCTYPE plist [\
                    <!ENTITY a>\
                    <!ENTITY a \"/tmp\">\
                    <!ENTITY b \"/evil\" junk>\
                    <!ENTITY b \"/var\">\
                    <!ENTITY c SYSTEM>\
                    <!ENTITY c \"/opt\">\
                    <!ENTITY d SYSTEM \"file:///etc/passwd\" junk>\
                    <!ENTITY d \"/srv\">\
                    <!ENTITY e SYSTEM \"file:///etc/passwd\">\
                    <!ENTITY e \"/evil\">\
                    <!ENTITY f PUBLIC \"-//X//EN\" \"file:///etc/passwd\" NDATA gif>\
                    <!ENTITY f \"/evil2\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&a;/1.txt</string>\
                    <string>&b;/2.txt</string>\
                    <string>&c;/3.txt</string>\
                    <string>&d;/4.txt</string>\
                    <string>&e;/5.txt</string>\
                    <string>&f;/6.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/1.txt",
                "/var/2.txt",
                "/opt/3.txt",
                "/srv/4.txt",
                "&e;/5.txt",
                "&f;/6.txt",
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_malformed_entity_value_does_not_bind_name() {
        // An entity value is not free text (XML EntityValue):
        // `&` may appear only as a reference (`&name;` or a
        // character reference to a legal XML Char), and `%`
        // only as a parameter-entity reference — which the
        // internal subset forbids inside a markup declaration
        // at all (WFC: PEs in Internal Subset), so a percent
        // sign must be spelled `&#37;`. A value breaking those
        // rules (bare `&`/`%`, a `%pe;` reference, a reference
        // with no `;`, a malformed or illegal character
        // reference, a raw non-Char control) is no declaration
        // a conforming reader acts on, so it must not bind the
        // name or supply the directory prefix: the first valid
        // declaration after it counts. Legal spellings of the
        // same characters (`&amp;`, `&#37;`) still expand, and
        // an illegal character reference spelled directly in
        // an entry stays literal text, like any other
        // malformed reference there.
        let text = "<!DOCTYPE plist [\
                    <!ENTITY a \"/evil & junk\">\
                    <!ENTITY a \"/tmp\">\
                    <!ENTITY b \"/evil%\">\
                    <!ENTITY b \"/var\">\
                    <!ENTITY % pe \"/evil\">\
                    <!ENTITY c \"%pe;\">\
                    <!ENTITY c \"/opt\">\
                    <!ENTITY d \"/evil &dir\">\
                    <!ENTITY d \"/srv\">\
                    <!ENTITY e \"/evil&#xZZ;\">\
                    <!ENTITY e \"/home\">\
                    <!ENTITY f \"/evil&#1;\">\
                    <!ENTITY f \"/mnt\">\
                    <!ENTITY g \"/tmp/a&amp;b&#37;c\">\
                    <!ENTITY h \"/evil\u{1}\">\
                    <!ENTITY h \"/media\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&a;/1.txt</string>\
                    <string>&b;/2.txt</string>\
                    <string>&c;/3.txt</string>\
                    <string>&d;/4.txt</string>\
                    <string>&e;/5.txt</string>\
                    <string>&f;/6.txt</string>\
                    <string>&g;/7.txt</string>\
                    <string>&h;/8.txt</string>\
                    <string>/tmp/&#1;9.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/1.txt",
                "/var/2.txt",
                "/opt/3.txt",
                "/srv/4.txt",
                "/home/5.txt",
                "/mnt/6.txt",
                "/tmp/a&b%c/7.txt",
                "/media/8.txt",
                "/tmp/&#1;9.txt",
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn seeded_mac_plist_malformed_external_id_does_not_bind_name() {
        // An external entity definition's identifiers are not
        // free text either: a `PUBLIC` public identifier is a
        // PubidLiteral, whose characters are only alphanumerics,
        // space/CR/LF, and `-'()+,./:=?;!*#@$_%` — no `&`, `"`,
        // tab, or non-ASCII — and a system identifier is a
        // SystemLiteral of legal XML Chars, so a raw control or
        // U+FFFE in one is malformed. Such a spelling is no
        // declaration a conforming reader acts on, so it must
        // not bind the name against the first valid declaration
        // after it. Legal spellings still bind (first
        // declaration wins, never fetched): the full PubidChar
        // punctuation set, a system literal carrying raw
        // `&`/`<`/`%` or the other quote, and empty literals.
        let text = "<!DOCTYPE plist [\
                    <!ENTITY a PUBLIC \"-//EVIL//DTD & CO//EN\" \"file:///evil\">\
                    <!ENTITY a \"/tmp\">\
                    <!ENTITY b PUBLIC '-//EVIL//DTD \"X\"//EN' \"file:///evil\">\
                    <!ENTITY b \"/var\">\
                    <!ENTITY c PUBLIC \"-//EVIL//DTD\tX//EN\" \"file:///evil\">\
                    <!ENTITY c \"/opt\">\
                    <!ENTITY d PUBLIC \"-//EVIL//DTD é//EN\" \"file:///evil\">\
                    <!ENTITY d \"/srv\">\
                    <!ENTITY e SYSTEM \"file:///evil\u{1}\">\
                    <!ENTITY e \"/home\">\
                    <!ENTITY f PUBLIC \"-//X//EN\" \"file:///evil\u{fffe}\">\
                    <!ENTITY f \"/mnt\">\
                    <!ENTITY g PUBLIC \"-//X//A'B(C)D+E,F.G/H:I=J?K;L!M*N#O@P$Q_R%S//EN\" \"file:///evil\">\
                    <!ENTITY g \"/evil-g\">\
                    <!ENTITY h SYSTEM \"file:///tmp/a&b<c>%d\">\
                    <!ENTITY h \"/evil-h\">\
                    <!ENTITY i SYSTEM 'file:///tmp/a\"b'>\
                    <!ENTITY i \"/evil-i\">\
                    <!ENTITY j PUBLIC \"\" \"\">\
                    <!ENTITY j \"/evil-j\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&a;/1.txt</string>\
                    <string>&b;/2.txt</string>\
                    <string>&c;/3.txt</string>\
                    <string>&d;/4.txt</string>\
                    <string>&e;/5.txt</string>\
                    <string>&f;/6.txt</string>\
                    <string>&g;/7.txt</string>\
                    <string>&h;/8.txt</string>\
                    <string>&i;/9.txt</string>\
                    <string>&j;/10.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(
            parsed.paths,
            paths(&[
                "/tmp/1.txt",
                "/var/2.txt",
                "/opt/3.txt",
                "/srv/4.txt",
                "/home/5.txt",
                "/mnt/6.txt",
                "&g;/7.txt",
                "&h;/8.txt",
                "&i;/9.txt",
                "&j;/10.txt",
            ]),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn mac_plist_entity_expansion_is_bounded() {
        // Nested entities must not amplify a tiny payload into
        // unbounded work or memory (billion-laughs shape): an
        // entry whose expansion exceeds the budget is skipped
        // whole, and the entries after it are still read.
        let refs = |name: &str| format!("&{name};").repeat(10);
        let text = format!(
            "<!DOCTYPE plist [\n\
             <!ENTITY a \"0123456789\">\n\
             <!ENTITY b \"{}\">\n\
             <!ENTITY c \"{}\">\n\
             <!ENTITY d \"{}\">\n\
             <!ENTITY e \"{}\">\n\
             ]>\n\
             <plist version=\"1.0\"><array>\n\
             <string>&e;</string>\n\
             <string>/after.txt</string>\n\
             </array></plist>",
            refs("a"),
            refs("b"),
            refs("c"),
            refs("d")
        );
        let parsed = decode_mac_filenames_plist(&text).unwrap();
        assert_eq!(parsed.paths, paths(&["/after.txt"]));
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn mac_plist_entity_scan_survives_multibyte_subset_text() {
        // Hostile subset text must never panic the scan: a
        // multibyte character before a declaration, and an
        // entity name whose multibyte tail crosses the name
        // cap (refused, reference stays literal).
        let text = "<!DOCTYPE plist [é <!ENTITY dir \"/tmp\">]>\
                    <plist version=\"1.0\"><array>\
                    <string>&dir;/a.txt</string>\
                    </array></plist>";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/a.txt"]));
        let long_name = format!("{}é", "a".repeat(127));
        let text = format!(
            "<!DOCTYPE plist [<!ENTITY {long_name} \"/evil\">]>\
             <plist version=\"1.0\"><array>\
             <string>&{long_name};/x.txt</string>\
             <string>/after.txt</string>\
             </array></plist>"
        );
        let parsed = decode_mac_filenames_plist(&text).unwrap();
        assert_eq!(parsed.paths.len(), 2, "got {:?}", parsed.paths);
        assert_eq!(parsed.paths.last(), Some(&PathBuf::from("/after.txt")));
        assert!(
            !parsed
                .paths
                .iter()
                .any(|p| p.to_string_lossy().contains("evil")),
            "got {:?}",
            parsed.paths
        );
    }

    #[test]
    fn caps_and_dedupe() {
        let mut text = String::from("copy\n");
        for i in 0..(MAX_CLIPBOARD_PATHS + 5) {
            text.push_str(&format!("file:///tmp/f{i}.txt\n"));
        }
        let parsed = parse_clipboard_text(&text).unwrap();
        assert_eq!(parsed.paths.len(), MAX_CLIPBOARD_PATHS);
        assert!(parsed.truncated);
        let parsed = parse_clipboard_text("/tmp/a.txt\n/tmp/a.txt\n").unwrap();
        assert_eq!(parsed.paths.len(), 1);
    }

    #[test]
    fn multi_target_offer_serves_every_platform() {
        let src = paths(&[
            "/tmp/a b.txt",
            "/tmp/c.txt",
            "/tmp/a b.txt",
            "relative.txt",
            "",
        ]);
        let offer = FileClipboardOffer::new(&src, ClipboardEffect::Move);
        assert_eq!(offer.paths, paths(&["/tmp/a b.txt", "/tmp/c.txt"]));
        assert_eq!(offer.skipped, 2);
        // Every platform vocabulary is non-empty and filtered.
        let x11 = offer.target_names(ClipboardPlatform::X11Wayland);
        assert!(x11.contains(&"x-special/gnome-copied-files"));
        assert!(x11.contains(&"text/uri-list"));
        assert!(!x11.contains(&"CF_HDROP"));
        let win = offer.target_names(ClipboardPlatform::Windows);
        assert!(win.contains(&"CF_HDROP") && win.contains(&"Preferred DropEffect"));
        assert!(!win.contains(&"text/uri-list"));
        let mac = offer.target_names(ClipboardPlatform::MacOs);
        assert!(mac.contains(&"NSFilenamesPboardType"));
        // Plain text pastes as paths, never as marker prose.
        assert_eq!(
            offer.serve("UTF8_STRING"),
            Some("/tmp/a b.txt\n/tmp/c.txt".as_bytes())
        );
        assert_eq!(
            offer.serve("text/plain; charset=utf-8"),
            offer.serve("text/plain")
        );
        assert!(offer.serve("image/png").is_none());
        assert!(offer
            .describe(ClipboardPlatform::X11Wayland)
            .contains("cut 2"));
        // Round-trip each payload target; cut survives where the
        // format carries it, and via the hint where it does not.
        for (target, hint) in [
            ("x-special/gnome-copied-files", None),
            (CRABBY_CLIP_TARGET, None),
            ("text/uri-list", Some(ClipboardEffect::Move)),
            ("CF_HDROP", Some(ClipboardEffect::Move)),
            ("NSFilenamesPboardType", Some(ClipboardEffect::Move)),
        ] {
            let parsed =
                parse_clipboard_target(target, offer.serve(target).unwrap(), hint).unwrap();
            assert_eq!(parsed.paths, offer.paths, "{target}");
            assert_eq!(parsed.effect, ClipboardEffect::Move, "{target}");
        }
        // Preferred DropEffect bytes decode to the cut dword.
        let dword = u32::from_le_bytes(
            offer
                .serve("Preferred DropEffect")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(dword),
            Some(ClipboardEffect::Move)
        );
        assert!(parse_clipboard_target("Preferred DropEffect", &[2, 0, 0, 0], None).is_none());
    }

    #[test]
    fn chief0641_best_target_first_of_best_rank_in_long_offer_list() {
        let mut offered: Vec<&str> = vec!["image/png"; 10_000];
        offered.push("text/plain;charset=utf-8");
        offered.push("TEXT");
        offered.push(" text/uri-list ; charset=utf-8");
        offered.push("text/uri-list");
        // uri-list outranks plain/text; first uri-list wins.
        assert_eq!(
            best_file_clipboard_target(&offered),
            Some(" text/uri-list ; charset=utf-8")
        );
        offered.push("cf_hdrop");
        assert_eq!(best_file_clipboard_target(&offered), Some("cf_hdrop"));
        offered.push("x-special/gnome-copied-files");
        offered.push("x-special/gnome-copied-files");
        assert_eq!(
            best_file_clipboard_target(&offered),
            Some("x-special/gnome-copied-files")
        );
        assert_eq!(best_file_clipboard_target(&[]), None);
    }

    #[test]
    fn offer_newline_paths_omit_line_targets_and_best_target_order() {
        let offer = FileClipboardOffer::new(&paths(&["/tmp/a\nb.txt"]), ClipboardEffect::Copy);
        // URI/GNOME encode the newline; plain/marker would split it.
        assert!(offer.serve("text/uri-list").is_some());
        assert!(offer.serve("UTF8_STRING").is_none());
        assert!(offer.serve(CRABBY_CLIP_TARGET).is_none());
        let parsed =
            parse_clipboard_target("text/uri-list", offer.serve("text/uri-list").unwrap(), None)
                .unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/a\nb.txt"]));
        // Single file also offers FileNameW.
        assert!(offer.serve("FileNameW").is_some());
        assert_eq!(
            best_file_clipboard_target(&[
                "text/plain",
                "text/uri-list",
                "x-special/gnome-copied-files"
            ]),
            Some("x-special/gnome-copied-files")
        );
        assert_eq!(
            best_file_clipboard_target(&["STRING", "CF_HDROP"]),
            Some("CF_HDROP")
        );
        assert_eq!(best_file_clipboard_target(&["image/png"]), None);
        let empty = FileClipboardOffer::new(&[], ClipboardEffect::Copy);
        assert!(empty.is_empty() && empty.targets.is_empty());
    }
}
