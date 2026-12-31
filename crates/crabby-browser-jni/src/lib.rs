//! Android JNI bridge for Crabby Browser.
//!
//! The Kotlin shell (`android/browser/`) owns Android UI, lifecycle,
//! permissions and HTTP fetching; this crate owns parsing and the
//! bounded mobile JavaScript slice. It runs the *same* pure-Rust
//! engine the desktop browser runs (`crabby_browser::engine::
//! parse_html` + `crabby_browser::js`) and returns a reader
//! extraction: title, readable text blocks, resolved links and a
//! script report. No WebView and no third-party JS engine.
//!
//! Mobile JS slice: inline classic scripts plus external classic
//! scripts the shell fetched under its redirect/LAN/cleartext
//! policy, in document order, under tight count/size/step/time
//! caps. Scripts can mutate the DOM before reader extraction and
//! use console/timers/promises/events; they get no JS-initiated
//! network, storage, cookies, service worker, dialogs, history or
//! navigation. Modules and dynamic import are not in this slice.
//!
//! Surface (Kotlin: `NativeEngine.kt`, `ByteArray` in/out, `null`
//! on any failure):
//! - `nativeNormalize(input) -> url` — omnibox text to a URL
//!   (bare host gets https, anything else becomes a search).
//! - `nativeScriptPlan(envelope) -> (index "\t" url "\n")*` —
//!   external classic scripts for the shell to fetch.
//! - `nativeReaderWithScripts(envelope + external scripts) ->
//!   title "\n" body "\n\u{1}LINKS\u{1}\n" links
//!   "\n\u{1}SCRIPTS\u{1}\n" report`
//! - `nativeReader(url + "\n" + html)` — legacy reader-only path.
//! - `nativeDisplayList(envelope + viewport trailer) -> CBDL1`
//!   — rendered mode: external CSS + mobile JS + desktop
//!   engine layout converted to the shell's display list
//!   (see `display_list` module and RENDERING.md).
//! - Persistent page session (see `session` module for the
//!   `CBSS1` frame protocol): `nativeSessionLoad(envelope +
//!   viewport trailer)`, `nativeSessionRender(id + trailer)`,
//!   `nativeSessionClick(id + f32 x + f32 y)`,
//!   `nativeSessionDispatch(id + lp event + lp pathCsv +
//!   lp key + u8 hasValue [+ lp value])`,
//!   `nativeSessionSetInput(id + lp pathCsv + lp value +
//!   u8 mode)`, `nativeSessionTick(id)`,
//!   `nativeSessionClose(id)`. All integers big-endian, `lp`
//!   is u32 length-prefixed UTF-8, ids are u64. Each returns
//!   a `CBSS1` frame whose tail is a fresh CBDL1 list when
//!   `repaint=1`. The DOM/JS runtime stays alive between
//!   calls, so click/input/timer mutations repaint.
//! - `nativeVersion()`
//!
//! The envelope is length-prefixed binary (`CBJS1` magic, u32
//! big-endian lengths): page URL, response security headers,
//! HTML, and for the reader call each supplied external script
//! (index, final URL, error, response headers, raw bytes). Raw
//! bytes let Rust verify SRI before decoding. Every length is
//! bounds-checked; malformed input returns `null`, never a
//! partial parse.
//!
//! JNI is called through the stable `JNINativeInterface` vtable
//! (indices per the JNI spec, same technique as
//! `crabby-nearby-jni`): ExceptionOccurred 15, ExceptionClear 17,
//! DeleteLocalRef 23, GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208. No external
//! dependencies.

pub mod display_list;
pub mod session;

use crabby_browser::engine::{parse_html, Document, Node};
use crabby_browser::js::{
    mobile_script_plan, run_document_scripts_mobile, MobileExternalScript, MobileScriptLimits,
    MobileScriptPlanEntry, ScriptReport,
};
pub use display_list::{display_list_from_html, Viewport};
pub use session::{HitInfo, HitKind, InputMode, PageSession, SessionFrame, SessionHost};
use std::ffi::c_void;

/// Hard cap on HTML accepted from the shell (bytes). The shell
/// caps the fetch lower; this is the parser-side refusal bound.
pub const MAX_HTML_BYTES: usize = 4 * 1024 * 1024;
/// Reader body cap (chars) so a hostile page cannot make the
/// shell allocate unbounded text.
pub const MAX_BODY_CHARS: usize = 200_000;
pub const MAX_LINKS: usize = 500;
/// Envelope caps. HTML and script bytes dominate; headers and
/// URLs are small by construction in the shell and refused
/// here if a hostile/buggy caller exceeds them.
pub const MAX_ENVELOPE_BYTES: usize = MAX_HTML_BYTES + 1024 * 1024 + 2 * 1024 * 1024;
const MAX_URL_BYTES: usize = 8192;
const MAX_HEADER_COUNT: usize = 32;
const MAX_HEADER_NAME_BYTES: usize = 128;
const MAX_HEADER_VALUE_BYTES: usize = 64 * 1024;
const MAX_EXTERNAL_SCRIPTS: usize = 64;

/// Omnibox normalization: explicit scheme passes through, a
/// bare host (contains a dot, no spaces) gets https, anything
/// else is a search query. Returns empty for empty input.
pub fn normalize_url(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }
    // Scheme check is case-insensitive; only http/https (and the
    // shell's about:home) pass. Any other explicit scheme
    // (file:, javascript:, data:, ftp:, ...) is refused with an
    // empty result so the shell shows an error instead of
    // fetching or searching it.
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        let scheme_len = s.find("://").unwrap_or(0);
        return format!("{}{}", &lower[..scheme_len], &s[scheme_len..]);
    }
    if lower == "about:home" {
        return "about:home".to_string();
    }
    if has_explicit_scheme(s) {
        return String::new();
    }
    let hostish =
        !s.contains(char::is_whitespace) && (s.contains('.') || s.starts_with("localhost"));
    if hostish {
        return format!("https://{s}");
    }
    let mut q = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                q.push(b as char)
            }
            b' ' => q.push('+'),
            _ => q.push_str(&format!("%{b:02X}")),
        }
    }
    format!("https://html.duckduckgo.com/html/?q={q}")
}

/// True for `scheme:...` where scheme is a valid URI scheme and
/// the colon comes before any `/`, `?` or `#` (so `example.com:8080`
/// host:port and `example.com/path` are not schemes).
fn has_explicit_scheme(s: &str) -> bool {
    let mut chars = s.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for (i, c) in chars {
        if c == ':' {
            // host:port (digits after colon, dot before) is not a scheme.
            let before = &s[..i];
            let after = &s[i + 1..];
            if before.contains('.') && after.chars().next().is_some_and(|d| d.is_ascii_digit()) {
                return false;
            }
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

/// Strip control characters (including the reader protocol's
/// `\u{1}`/`\t`/`\n` delimiters) so page-controlled title, link
/// text or href can never inject fake protocol rows.
fn sanitize(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate(cleaned.trim(), max_chars)
}

/// Href variant: whitespace/control removed outright (a URL
/// containing them is malformed, not space-padded).
fn sanitize_href(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    truncate(&cleaned, 2048)
}

fn resolve_href(base: &str, href: &str) -> Option<String> {
    let h = href.trim();
    if h.is_empty() || h.starts_with('#') {
        return None;
    }
    let lower = h.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        let scheme_len = h.find("://").unwrap_or(0);
        return Some(format!("{}{}", &lower[..scheme_len], &h[scheme_len..]));
    }
    if has_explicit_scheme(h) {
        // javascript:, data:, file:, mailto:, ... never become links.
        return None;
    }
    // Origin of base: scheme://authority
    let scheme_end = base.find("://")?;
    let rest = &base[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let origin = &base[..scheme_end + 3 + authority_end];
    if let Some(stripped) = h.strip_prefix("//") {
        let scheme = &base[..scheme_end];
        return Some(format!("{scheme}://{stripped}"));
    }
    if h.starts_with('/') {
        return Some(format!("{origin}{}", remove_dot_segments(h)));
    }
    if let Some(query) = h.strip_prefix('?') {
        // Query-only reference: same path, new query.
        let path = base.split(['?', '#']).next().unwrap_or(base);
        return Some(format!("{path}?{query}"));
    }
    // Relative to the base's directory, with ./ and ../ resolved.
    let base_path = base.split(['?', '#']).next().unwrap_or(base);
    let dir_end = base_path
        .rfind('/')
        .map(|i| i + 1)
        .unwrap_or(base_path.len());
    let merged = format!("{}{}", &base_path[..dir_end], h);
    // Keep origin intact; normalize only the path portion.
    let path_start = origin.len();
    if merged.len() > path_start {
        Some(format!(
            "{}{}",
            &merged[..path_start],
            remove_dot_segments(&merged[path_start..])
        ))
    } else {
        Some(merged)
    }
}

/// RFC 3986 dot-segment removal for a path (query/fragment kept).
fn remove_dot_segments(path: &str) -> String {
    let (path, suffix) = match path.find(['?', '#']) {
        Some(i) => (&path[..i], &path[i..]),
        None => (path, ""),
    };
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    let mut joined = out.join("/");
    if (path.ends_with("/.") || path.ends_with("/..")) && !joined.ends_with('/') {
        joined.push('/');
    }
    format!("{joined}{suffix}")
}

const SKIP_TAGS: &[&str] = &[
    "script", "style", "noscript", "svg", "nav", "header", "footer", "form", "button", "iframe",
    "select", "textarea",
];
const BLOCK_TAGS: &[&str] = &[
    "p",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "li",
    "blockquote",
    "pre",
    "td",
    "th",
    "figcaption",
    "summary",
];

/// External classic scripts the shell should fetch for this
/// page, after response security headers (CSP etc.) are
/// applied. Empty when CSP forbids scripts or none qualify.
pub fn script_plan(
    html: &str,
    url: &str,
    headers: &[(String, String)],
) -> Vec<MobileScriptPlanEntry> {
    let mut doc = parse_html(html, url);
    doc.apply_response_security_headers(headers);
    mobile_script_plan(&doc, MobileScriptLimits::default())
}

/// Reader extraction with the mobile JS slice: apply response
/// security headers, run bounded inline + shell-supplied
/// external classic scripts, then extract from the mutated DOM
/// so script-driven title/text/link changes are reflected.
/// The script report (counts, bounded console, bounded errors)
/// is appended after a `\u{1}SCRIPTS\u{1}` marker.
pub fn reader_extract_with_scripts(
    html: &str,
    url: &str,
    headers: &[(String, String)],
    external: &[MobileExternalScript],
) -> String {
    let mut doc = parse_html(html, url);
    doc.apply_response_security_headers(headers);
    let report = run_document_scripts_mobile(&mut doc, external, MobileScriptLimits::default());
    let mut out = reader_extract_doc(&doc, url);
    append_script_report(&mut out, &report);
    out
}

fn append_script_report(out: &mut String, report: &ScriptReport) {
    out.push_str("\n\u{1}SCRIPTS\u{1}\n");
    out.push_str(&format!(
        "{}\t{}\t{}\n",
        report.ran, report.failed, report.skipped
    ));
    for line in report.console.iter().take(20) {
        out.push_str("console\t");
        out.push_str(&sanitize(line, 500));
        out.push('\n');
    }
    for line in report.errors.iter().take(20) {
        out.push_str("error\t");
        out.push_str(&sanitize(line, 500));
        out.push('\n');
    }
}

/// Reader extraction from parsed DOM. Iterative walk (hostile
/// nesting must not overflow the stack), bounded output.
pub fn reader_extract(html: &str, url: &str) -> String {
    let doc = parse_html(html, url);
    reader_extract_doc(&doc, url)
}

fn reader_extract_doc(doc: &Document, url: &str) -> String {
    let title = if doc.title.trim().is_empty() {
        sanitize(url, 300)
    } else {
        sanitize(&doc.title, 300)
    };
    let mut blocks: Vec<String> = Vec::new();
    let mut links: Vec<(String, String)> = Vec::new();
    let mut body_chars = 0usize;
    // Stack of (node, inside_skipped_subtree).
    let mut stack: Vec<(&Node, bool)> = vec![];
    for child in doc.root.children.iter().rev() {
        stack.push((child, false));
    }
    while let Some((node, skipped)) = stack.pop() {
        let Node::Element(el) = node else { continue };
        let skip = skipped || SKIP_TAGS.contains(&el.tag.as_str());
        if !skip && el.tag == "a" && links.len() < MAX_LINKS {
            if let Some(href) = el.attr("href") {
                if let Some(abs) = resolve_href(&doc.base_url, href) {
                    let text = collapse(&el.text_content());
                    if !text.is_empty() {
                        links.push((sanitize(&text, 120), sanitize_href(&abs)));
                    }
                }
            }
        }
        if !skip && BLOCK_TAGS.contains(&el.tag.as_str()) && body_chars < MAX_BODY_CHARS {
            let text = collapse(&el.text_content());
            if text.chars().count() >= 2 {
                let prefix = match el.tag.as_str() {
                    "h1" => "# ",
                    "h2" => "## ",
                    "h3" | "h4" | "h5" | "h6" => "### ",
                    "li" => "• ",
                    "blockquote" => "> ",
                    _ => "",
                };
                // Hard cap: truncate this block to the remaining
                // budget before pushing (a single huge <pre> must
                // not blow past MAX_BODY_CHARS).
                let budget = MAX_BODY_CHARS - body_chars;
                let text = truncate(&text, budget.saturating_sub(prefix.chars().count()));
                body_chars += prefix.chars().count() + text.chars().count();
                blocks.push(format!("{prefix}{text}"));
                // Block consumed as text; still descend for links.
            }
        }
        for child in el.children.iter().rev() {
            stack.push((child, skip));
        }
    }
    // Dedupe consecutive identical blocks (nested block tags).
    blocks.dedup();
    let mut out = title;
    out.push('\n');
    out.push_str(&blocks.join("\n\n"));
    out.push_str("\n\u{1}LINKS\u{1}\n");
    let mut seen = std::collections::HashSet::new();
    for (text, href) in links {
        if seen.insert(href.clone()) {
            // Already sanitized at collection; sanitize again at
            // emission so the protocol invariant holds locally.
            out.push_str(&sanitize(&text, 120));
            out.push('\t');
            out.push_str(&sanitize_href(&href));
            out.push('\n');
        }
    }
    out
}

fn collapse(s: &str) -> String {
    // Control characters become spaces first: page text must
    // never carry the reader protocol's \u{1} marker into the
    // body and inject fake LINKS/SCRIPTS sections.
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

pub fn version_string() -> String {
    format!(
        "crabby-browser-jni {} (pure-Rust engine, reader + bounded mobile JS + CBDL1 rendering + persistent page session)",
        env!("CARGO_PKG_VERSION")
    )
}

// ---------------------------------------------------------- envelope

struct Envelope {
    url: String,
    headers: Vec<(String, String)>,
    html: String,
    external: Vec<MobileExternalScript>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn field(&mut self, cap: usize) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > cap {
            return None;
        }
        self.take(len)
    }
    fn text(&mut self, cap: usize) -> Option<String> {
        std::str::from_utf8(self.field(cap)?)
            .ok()
            .map(|s| s.to_string())
    }
    fn headers(&mut self) -> Option<Vec<(String, String)>> {
        let count = self.u32()? as usize;
        if count > MAX_HEADER_COUNT {
            return None;
        }
        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let name = self.text(MAX_HEADER_NAME_BYTES)?;
            let value = self.text(MAX_HEADER_VALUE_BYTES)?;
            headers.push((name, value));
        }
        Some(headers)
    }
}

/// Parse the shell envelope. `with_external` selects the
/// reader form (external script records follow the HTML);
/// the plan form must end exactly after the HTML. Trailing
/// bytes are refused in both forms.
fn parse_envelope(bytes: &[u8], with_external: bool) -> Option<Envelope> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return None;
    }
    let mut cur = Cursor { bytes, pos: 0 };
    if cur.take(5)? != b"CBJS1" {
        return None;
    }
    let url = cur.text(MAX_URL_BYTES)?;
    let headers = cur.headers()?;
    let html = cur.text(MAX_HTML_BYTES)?;
    let mut external = Vec::new();
    if with_external {
        let limits = MobileScriptLimits::default();
        let count = cur.u32()? as usize;
        if count > MAX_EXTERNAL_SCRIPTS {
            return None;
        }
        let mut total_script_bytes = 0usize;
        for _ in 0..count {
            let index = cur.u32()? as usize;
            if index > 100_000 {
                return None;
            }
            let final_url = cur.text(MAX_URL_BYTES)?;
            let error_text = cur.text(1024)?;
            let script_headers = cur.headers()?;
            let script_bytes = cur.field(limits.max_script_bytes)?.to_vec();
            total_script_bytes = total_script_bytes.checked_add(script_bytes.len())?;
            if total_script_bytes > limits.max_total_script_bytes {
                return None;
            }
            external.push(MobileExternalScript {
                index,
                final_url,
                bytes: script_bytes,
                error: if error_text.is_empty() {
                    None
                } else {
                    Some(error_text)
                },
                headers: script_headers,
            });
        }
    }
    if cur.pos != bytes.len() {
        return None;
    }
    Some(Envelope {
        url,
        headers,
        html,
        external,
    })
}

fn script_plan_envelope(bytes: &[u8]) -> Option<String> {
    let env = parse_envelope(bytes, false)?;
    let plan = script_plan(&env.html, &env.url, &env.headers);
    let mut out = String::new();
    for entry in plan {
        out.push_str(&entry.index.to_string());
        out.push('\t');
        out.push_str(&sanitize_href(&entry.url));
        out.push('\n');
    }
    Some(out)
}

fn reader_envelope(bytes: &[u8]) -> Option<String> {
    let env = parse_envelope(bytes, true)?;
    Some(reader_extract_with_scripts(
        &env.html,
        &env.url,
        &env.headers,
        &env.external,
    ))
}

/// Rendered mode: CBJS1 envelope (with external scripts,
/// exactly as the reader call) plus a 9-byte trailer —
/// f32 BE viewportCssWidth, f32 BE devicePixelRatio, u8 dark.
/// Returns CBDL1 bytes, or None to refuse (shell shows the
/// reader). Trailer is split off before envelope parsing so
/// the envelope's exact-end rule still holds for its prefix.
fn display_list_envelope(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 9 || bytes.len() > MAX_ENVELOPE_BYTES + 9 {
        return None;
    }
    let (envelope, trailer) = bytes.split_at(bytes.len() - 9);
    let css_width = f32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let dpr = f32::from_be_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let dark = match trailer[8] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let viewport = Viewport::new(css_width, dpr, dark)?;
    let env = parse_envelope(envelope, true)?;
    // display_list_from_html runs the pipeline on its own
    // big-stack thread (layout recursion vs JNI stack).
    display_list_from_html(
        &env.html,
        &env.url,
        &env.headers,
        &env.external,
        viewport,
        true,
    )
}

// ---------------------------------------------------------- page session

/// Concurrent persistent sessions. The shell is single-tab
/// today; the cap bounds retained DOM/JS state if it grows
/// tabs and forgets to close.
const MAX_SESSIONS: usize = 4;

fn session_registry() -> &'static std::sync::Mutex<std::collections::HashMap<u64, SessionHost>> {
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, SessionHost>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn next_session_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Load a persistent session from the same bytes as
/// `nativeDisplayList` (CBJS1 envelope + viewport trailer).
/// Returns the encoded CBSS1 load frame (header carries the
/// new session id), or None to refuse.
fn session_load_envelope(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 9 || bytes.len() > MAX_ENVELOPE_BYTES + 9 {
        return None;
    }
    {
        let registry = session_registry().lock().ok()?;
        if registry.len() >= MAX_SESSIONS {
            return None;
        }
    }
    let (envelope, trailer) = bytes.split_at(bytes.len() - 9);
    let viewport = parse_viewport_trailer(trailer)?;
    let env = parse_envelope(envelope, true)?;
    let (host, frame) =
        SessionHost::load(env.html, env.url, env.headers, env.external, viewport, true)?;
    let id = next_session_id();
    {
        let mut registry = session_registry().lock().ok()?;
        if registry.len() >= MAX_SESSIONS {
            return None; // host drops: thread closes
        }
        registry.insert(id, host);
    }
    Some(frame.encode(id))
}

fn parse_viewport_trailer(trailer: &[u8]) -> Option<Viewport> {
    if trailer.len() != 9 {
        return None;
    }
    let css_width = f32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let dpr = f32::from_be_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let dark = match trailer[8] {
        0 => false,
        1 => true,
        _ => return None,
    };
    Viewport::new(css_width, dpr, dark)
}

fn split_session_id(bytes: &[u8]) -> Option<(u64, &[u8])> {
    if bytes.len() < 8 {
        return None;
    }
    let id = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    Some((id, &bytes[8..]))
}

/// Run one interaction against a registered session and
/// encode its frame. Calls serialize on the registry lock;
/// the session thread itself never calls back into JNI.
fn with_session(id: u64, f: impl FnOnce(&SessionHost) -> Option<SessionFrame>) -> Option<Vec<u8>> {
    let registry = session_registry().lock().ok()?;
    let host = registry.get(&id)?;
    let frame = f(host)?;
    Some(frame.encode(id))
}

fn session_render_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, trailer) = split_session_id(bytes)?;
    let viewport = parse_viewport_trailer(trailer)?;
    with_session(id, |host| host.render(viewport))
}

fn session_click_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, rest) = split_session_id(bytes)?;
    if rest.len() != 8 {
        return None;
    }
    let x = f32::from_be_bytes(rest[..4].try_into().ok()?);
    let y = f32::from_be_bytes(rest[4..].try_into().ok()?);
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    with_session(id, |host| host.click_at(x, y))
}

fn session_dispatch_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, rest) = split_session_id(bytes)?;
    let mut cur = Cursor {
        bytes: rest,
        pos: 0,
    };
    let event = cur.text(64)?;
    // Event names are shell-chosen identifiers, never page
    // data; refuse anything outside the identifier shape.
    if event.is_empty()
        || !event
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let path = session::parse_path_csv(&cur.text(4096)?)?;
    let key = cur.text(64)?;
    let has_value = cur.take(1)?[0];
    let value = match has_value {
        0 => None,
        1 => Some(cur.text(session::MAX_INPUT_VALUE_BYTES)?),
        _ => return None,
    };
    if cur.pos != rest.len() {
        return None;
    }
    with_session(id, |host| {
        host.dispatch(
            path,
            event,
            if key.is_empty() { None } else { Some(key) },
            value,
        )
    })
}

fn session_set_input_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, rest) = split_session_id(bytes)?;
    let mut cur = Cursor {
        bytes: rest,
        pos: 0,
    };
    let path = session::parse_path_csv(&cur.text(4096)?)?;
    let value = cur.text(session::MAX_INPUT_VALUE_BYTES)?;
    let mode = match cur.take(1)?[0] {
        0 => InputMode::None,
        1 => InputMode::Input,
        2 => InputMode::InputChange,
        3 => InputMode::Change,
        _ => return None,
    };
    if cur.pos != rest.len() {
        return None;
    }
    with_session(id, |host| host.set_input(path, value, mode))
}

fn session_tick_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, rest) = split_session_id(bytes)?;
    if !rest.is_empty() {
        return None;
    }
    with_session(id, |host| host.tick())
}

fn session_close_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (id, rest) = split_session_id(bytes)?;
    if !rest.is_empty() {
        return None;
    }
    let host = {
        let mut registry = session_registry().lock().ok()?;
        registry.remove(&id)?
    };
    host.close();
    Some(b"ok".to_vec())
}

// ------------------------------------------------------------------ JNI

type JNIEnv = *mut c_void;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type JSize = i32;

const IDX_EXCEPTION_OCCURRED: usize = 15;
const IDX_EXCEPTION_CLEAR: usize = 17;
const IDX_DELETE_LOCAL_REF: usize = 23;
const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;

unsafe fn vtable_fn<T>(env: JNIEnv, index: usize) -> Option<T> {
    if env.is_null() {
        return None;
    }
    let vtable = *(env as *const *const *const c_void);
    if vtable.is_null() {
        return None;
    }
    let slot = *vtable.add(index);
    if slot.is_null() {
        return None;
    }
    Some(std::mem::transmute_copy(&slot))
}

/// Returns true if a Java exception is pending (and clears it).
unsafe fn take_exception(env: JNIEnv) -> bool {
    if let Some(occurred) =
        vtable_fn::<unsafe extern "system" fn(JNIEnv) -> JObject>(env, IDX_EXCEPTION_OCCURRED)
    {
        let ex = occurred(env);
        if !ex.is_null() {
            if let Some(clear) =
                vtable_fn::<unsafe extern "system" fn(JNIEnv)>(env, IDX_EXCEPTION_CLEAR)
            {
                clear(env);
            }
            if let Some(del) =
                vtable_fn::<unsafe extern "system" fn(JNIEnv, JObject)>(env, IDX_DELETE_LOCAL_REF)
            {
                del(env, ex);
            }
            return true;
        }
    }
    false
}

unsafe fn read_bytes(env: JNIEnv, array: JByteArray, cap: usize) -> Option<Vec<u8>> {
    if array.is_null() {
        return None;
    }
    let get_len = vtable_fn::<unsafe extern "system" fn(JNIEnv, JByteArray) -> JSize>(
        env,
        IDX_GET_ARRAY_LENGTH,
    )?;
    let len = get_len(env, array);
    if take_exception(env) || len < 0 || len as usize > cap {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        let get_region = vtable_fn::<
            unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *mut u8),
        >(env, IDX_GET_BYTE_ARRAY_REGION)?;
        get_region(env, array, 0, len, buf.as_mut_ptr());
        if take_exception(env) {
            // Failed region read must not surface as zero-filled input.
            return None;
        }
    }
    Some(buf)
}

unsafe fn write_bytes(env: JNIEnv, bytes: &[u8]) -> JByteArray {
    let Some(new_array) = vtable_fn::<unsafe extern "system" fn(JNIEnv, JSize) -> JByteArray>(
        env,
        IDX_NEW_BYTE_ARRAY,
    ) else {
        return std::ptr::null_mut();
    };
    let array = new_array(env, bytes.len() as JSize);
    if array.is_null() || take_exception(env) {
        return std::ptr::null_mut();
    }
    if !bytes.is_empty() {
        let Some(set_region) = vtable_fn::<
            unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
        >(env, IDX_SET_BYTE_ARRAY_REGION) else {
            return std::ptr::null_mut();
        };
        set_region(env, array, 0, bytes.len() as JSize, bytes.as_ptr());
        if take_exception(env) {
            return std::ptr::null_mut();
        }
    }
    array
}

fn run(input: &[u8], f: impl FnOnce(&str) -> String) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(input).ok()?;
    // Panic boundary: a parser panic on hostile HTML must return
    // null to Kotlin, never unwind across extern "system".
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(text))) {
        Ok(out) => Some(out.into_bytes()),
        Err(_) => None,
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeNormalize(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, 8192) else {
        return std::ptr::null_mut();
    };
    match run(&bytes, normalize_url) {
        Some(out) => write_bytes(env, &out),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeReader(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, MAX_HTML_BYTES + 8192) else {
        return std::ptr::null_mut();
    };
    let out = run(&bytes, |text| {
        let (url, html) = text.split_once('\n').unwrap_or(("", text));
        if html.len() > MAX_HTML_BYTES {
            return String::new();
        }
        reader_extract(html, url)
    });
    match out {
        Some(bytes) if !bytes.is_empty() => write_bytes(env, &bytes),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeScriptPlan(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, MAX_ENVELOPE_BYTES) else {
        return std::ptr::null_mut();
    };
    // Panic boundary, same as every entry point: hostile HTML
    // must return null to Kotlin, never unwind across JNI.
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        script_plan_envelope(&bytes)
    }));
    match out {
        Ok(Some(text)) => write_bytes(env, text.as_bytes()),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeReaderWithScripts(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, MAX_ENVELOPE_BYTES) else {
        return std::ptr::null_mut();
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader_envelope(&bytes)));
    match out {
        Ok(Some(text)) if !text.is_empty() => write_bytes(env, text.as_bytes()),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeDisplayList(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, MAX_ENVELOPE_BYTES + 9) else {
        return std::ptr::null_mut();
    };
    // Panic boundary, same as every entry point: hostile HTML
    // must return null to Kotlin, never unwind across JNI.
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        display_list_envelope(&bytes)
    }));
    match out {
        Ok(Some(list)) if !list.is_empty() => write_bytes(env, &list),
        _ => std::ptr::null_mut(),
    }
}

/// Shared session-entrypoint body: read bytes, run the
/// byte-protocol handler behind a panic boundary, write the
/// encoded CBSS1 frame (or null on refusal/failure).
unsafe fn session_jni(
    env: JNIEnv,
    input: JByteArray,
    cap: usize,
    handler: fn(&[u8]) -> Option<Vec<u8>>,
) -> JByteArray {
    let Some(bytes) = read_bytes(env, input, cap) else {
        return std::ptr::null_mut();
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(&bytes)));
    match out {
        Ok(Some(frame)) if !frame.is_empty() => write_bytes(env, &frame),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionLoad(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(env, input, MAX_ENVELOPE_BYTES + 9, session_load_envelope)
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionRender(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(env, input, 64, session_render_bytes)
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionClick(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(env, input, 64, session_click_bytes)
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionDispatch(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(
        env,
        input,
        session::MAX_INPUT_VALUE_BYTES + 8192,
        session_dispatch_bytes,
    )
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionSetInput(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(
        env,
        input,
        session::MAX_INPUT_VALUE_BYTES + 8192,
        session_set_input_bytes,
    )
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionTick(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(env, input, 64, session_tick_bytes)
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeSessionClose(
    env: JNIEnv,
    _this: JObject,
    input: JByteArray,
) -> JByteArray {
    session_jni(env, input, 64, session_close_bytes)
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_browser_NativeEngine_nativeVersion(
    env: JNIEnv,
    _this: JObject,
) -> JByteArray {
    match std::panic::catch_unwind(version_string) {
        Ok(v) => write_bytes(env, v.as_bytes()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cases() {
        assert_eq!(normalize_url("example.com"), "https://example.com");
        assert_eq!(normalize_url("https://a.b/c"), "https://a.b/c");
        assert_eq!(
            normalize_url("rust browser"),
            "https://html.duckduckgo.com/html/?q=rust+browser"
        );
        assert_eq!(normalize_url("  "), "");
    }

    #[test]
    fn reader_extracts_title_blocks_links() {
        let html = "<html><head><title>Hi &amp; bye</title></head><body>\
            <nav><a href='/skip'>nav</a></nav><h1>Head</h1>\
            <p>First para with <a href='/x'>a link</a>.</p>\
            <script>evil()</script><p>Second.</p></body></html>";
        let out = reader_extract(html, "https://example.com/dir/page");
        assert!(out.starts_with("Hi & bye\n"), "{out}");
        assert!(out.contains("# Head"), "{out}");
        assert!(out.contains("First para"), "{out}");
        assert!(!out.contains("evil"), "{out}");
        assert!(out.contains("a link\thttps://example.com/x"), "{out}");
        assert!(!out.contains("/skip"), "{out}");
    }

    #[test]
    fn normalize_scheme_policy() {
        assert_eq!(
            normalize_url("HTTPS://Example.com/x"),
            "https://Example.com/x"
        );
        assert_eq!(normalize_url("file:///etc/passwd"), "");
        assert_eq!(normalize_url("javascript:alert(1)"), "");
        assert_eq!(normalize_url("JaVaScRiPt:alert(1)"), "");
        assert_eq!(normalize_url("data:text/html,hi"), "");
        assert_eq!(
            normalize_url("example.com:8080/x"),
            "https://example.com:8080/x"
        );
        assert_eq!(normalize_url("about:home"), "about:home");
        assert_eq!(normalize_url("about:config"), "");
    }

    #[test]
    fn reader_protocol_injection_and_hard_cap() {
        // Title/href carrying protocol delimiters must not inject rows.
        let html = "<html><head><title>Hi\n\u{1}LINKS\u{1}\nFake\thttps://evil.example</title></head>            <body><p>Body text here.</p>            <a href='https://ok.example/\nFake\thttps://evil.example'>good</a>            <a href='JaVaScRiPt:alert(1)'>bad</a></body></html>";
        let out = reader_extract(html, "https://example.com/");
        assert_eq!(out.matches("\u{1}LINKS\u{1}").count(), 1, "{out}");
        assert!(!out.contains("\nFake\t"), "{out}");
        assert!(!out.to_ascii_lowercase().contains("javascript:"), "{out}");
        // Single huge block is truncated to the hard cap.
        let big = format!("<title>t</title><pre>{}</pre>", "x".repeat(600_000));
        let out = reader_extract(&big, "https://example.com/");
        assert!(out.chars().count() <= MAX_BODY_CHARS + 64, "{}", out.len());
    }

    #[test]
    fn resolve_href_query_and_dot_segments() {
        assert_eq!(
            resolve_href("https://a.example/dir/page?old=1", "?new=2").as_deref(),
            Some("https://a.example/dir/page?new=2")
        );
        assert_eq!(
            resolve_href("https://a.example/dir/sub/page", "../up").as_deref(),
            Some("https://a.example/dir/up")
        );
        assert_eq!(resolve_href("https://a.example/", "data:text/html,x"), None);
    }

    #[test]
    fn hostile_deep_nesting_does_not_overflow() {
        let mut html = String::from("<title>t</title>");
        for _ in 0..5000 {
            html.push_str("<div>");
        }
        html.push_str("<p>deep</p>");
        // Must return (parser may cap depth and drop the text);
        // the point is no stack overflow / panic on hostile input.
        let out = reader_extract(&html, "https://example.com/");
        assert!(out.starts_with('t'));
    }

    fn envelope(
        url: &str,
        headers: &[(&str, &str)],
        html: &str,
        external: Option<&[MobileExternalScript]>,
    ) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        fn header_list(out: &mut Vec<u8>, headers: &[(&str, &str)]) {
            out.extend_from_slice(&(headers.len() as u32).to_be_bytes());
            for (name, value) in headers {
                field(out, name.as_bytes());
                field(out, value.as_bytes());
            }
        }
        let mut out = b"CBJS1".to_vec();
        field(&mut out, url.as_bytes());
        header_list(&mut out, headers);
        field(&mut out, html.as_bytes());
        if let Some(external) = external {
            out.extend_from_slice(&(external.len() as u32).to_be_bytes());
            for script in external {
                out.extend_from_slice(&(script.index as u32).to_be_bytes());
                field(&mut out, script.final_url.as_bytes());
                field(&mut out, script.error.as_deref().unwrap_or("").as_bytes());
                let headers: Vec<(&str, &str)> = script
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.as_str()))
                    .collect();
                header_list(&mut out, &headers);
                field(&mut out, &script.bytes);
            }
        }
        out
    }

    #[test]
    fn mobile_js_dom_mutation_reflected_in_reader() {
        let html = "<html><head><title>Before</title>\
            <script src=\"/lib.js\"></script></head><body>\
            <h1 id=\"h\">before</h1><p id=\"p\">old text</p>\
            <script>document.title = 'After';\
              document.getElementById('h').textContent = window.__lib;\
              const a = document.createElement('a');\
              a.href = '/next'; a.textContent = 'next page';\
              document.body.appendChild(a);\
              console.log('reader console');</script></body></html>";
        let url = "https://example.com/page";
        let plan_bytes = envelope(url, &[], html, None);
        let plan = script_plan_envelope(&plan_bytes).expect("plan");
        assert_eq!(plan, "0\thttps://example.com/lib.js\n");
        let external = vec![MobileExternalScript {
            index: 0,
            final_url: "https://example.com/lib.js".into(),
            bytes: b"window.__lib = 'external headline';".to_vec(),
            error: None,
            headers: vec![("content-type".into(), "text/javascript".into())],
        }];
        let out = reader_envelope(&envelope(url, &[], html, Some(&external)))
            .expect("reader with scripts");
        assert!(out.starts_with("After\n"), "{out}");
        assert!(out.contains("# external headline"), "{out}");
        assert!(out.contains("next page\thttps://example.com/next"), "{out}");
        assert!(out.contains("\u{1}SCRIPTS\u{1}\n2\t0\t0\n"), "{out}");
        assert!(out.contains("console\tlog: reader console"), "{out}");
    }

    #[test]
    fn mobile_js_no_network_and_error_isolation_in_reader() {
        let html = "<title>t</title><p id=\"x\">before</p><p id=\"y\">waiting</p>\
            <script>fetch('https://evil.example/').catch(() => {\
              document.getElementById('x').textContent = 'fetch blocked';\
            }); localStorage.setItem('k', 'v');</script>\
            <script>document.getElementById('y').textContent = 'recovered';</script>";
        let out = reader_extract_with_scripts(html, "https://example.com/", &[], &[]);
        // localStorage is undefined in the sandbox, so script 1
        // fails after queueing the fetch rejection; the
        // microtask and script 2 still run.
        assert!(out.contains("fetch blocked"), "{out}");
        assert!(out.contains("recovered"), "{out}");
        assert!(out.contains("\u{1}SCRIPTS\u{1}\n1\t1\t0\n"), "{out}");
    }

    #[test]
    fn envelope_rejects_malformed_input() {
        assert!(script_plan_envelope(b"").is_none());
        assert!(script_plan_envelope(b"CBJS1").is_none());
        assert!(reader_envelope(b"XXXXX123456").is_none());
        let mut good = envelope("https://example.com/", &[], "<title>t</title>", Some(&[]));
        assert!(reader_envelope(&good).is_some());
        good.push(0);
        assert!(reader_envelope(&good).is_none(), "trailing bytes refused");
        // Plan form must not carry external records.
        let plan_form = envelope("https://example.com/", &[], "<title>t</title>", Some(&[]));
        assert!(script_plan_envelope(&plan_form).is_none());
        // Oversized field length refused without allocation.
        let mut hostile = b"CBJS1".to_vec();
        hostile.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(reader_envelope(&hostile).is_none());
    }

    #[test]
    fn display_list_envelope_trailer() {
        let html = "<title>Hi</title><h1>Head</h1><p>Body text here.</p>";
        let mut bytes = envelope("https://example.com/", &[], html, Some(&[]));
        bytes.extend_from_slice(&390.0f32.to_be_bytes());
        bytes.extend_from_slice(&2.625f32.to_be_bytes());
        bytes.push(0);
        let out = display_list_envelope(&bytes).expect("cbdl1");
        assert_eq!(&out[..5], b"CBDL1");
        // Bad dark byte / bad width / missing trailer refuse.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 7;
        assert!(display_list_envelope(&bad).is_none());
        let mut bad = envelope("https://example.com/", &[], html, Some(&[]));
        bad.extend_from_slice(&f32::NAN.to_be_bytes());
        bad.extend_from_slice(&2.0f32.to_be_bytes());
        bad.push(1);
        assert!(display_list_envelope(&bad).is_none());
        assert!(display_list_envelope(b"CBJS1").is_none());
    }

    fn frame_header(frame: &[u8]) -> (String, &[u8]) {
        assert_eq!(&frame[..5], b"CBSS1");
        let len = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]) as usize;
        (
            String::from_utf8(frame[9..9 + len].to_vec()).unwrap(),
            &frame[9 + len..],
        )
    }

    fn header_value<'a>(header: &'a str, key: &str) -> &'a str {
        header
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("no {key} in {header}"))
    }

    #[test]
    fn session_protocol_load_tick_close() {
        let html = "<title>Session</title><p id=\"out\">waiting</p>\
            <script>setTimeout(() => {\
              document.getElementById('out').textContent = 'ticked';\
            }, 30);</script>";
        let mut bytes = envelope("https://example.com/", &[], html, Some(&[]));
        bytes.extend_from_slice(&390.0f32.to_be_bytes());
        bytes.extend_from_slice(&2.0f32.to_be_bytes());
        bytes.push(0);
        let frame = session_load_envelope(&bytes).expect("session load");
        let (header, tail) = frame_header(&frame);
        assert_eq!(header_value(&header, "repaint"), "1");
        assert_eq!(header_value(&header, "scripts"), "1,0,0");
        assert_eq!(header_value(&header, "pending_timers"), "1");
        assert_eq!(&tail[..5], b"CBDL1");
        let id: u64 = header_value(&header, "session").parse().unwrap();
        let id_bytes = id.to_be_bytes();

        // Tick before due: no repaint, empty tail.
        let frame = session_tick_bytes(&id_bytes).expect("tick");
        let (header, tail) = frame_header(&frame);
        assert_eq!(header_value(&header, "repaint"), "0");
        assert!(tail.is_empty());

        std::thread::sleep(std::time::Duration::from_millis(60));
        let frame = session_tick_bytes(&id_bytes).expect("tick due");
        let (header, tail) = frame_header(&frame);
        assert_eq!(header_value(&header, "repaint"), "1");
        assert_eq!(header_value(&header, "pending_timers"), "0");
        assert_eq!(header_value(&header, "next_timer_ms"), "-1");
        assert!(tail.windows(6).any(|w| w == b"ticked"));

        // Resize re-renders; malformed calls refuse.
        let mut render = id_bytes.to_vec();
        render.extend_from_slice(&360.0f32.to_be_bytes());
        render.extend_from_slice(&2.0f32.to_be_bytes());
        render.push(1);
        assert!(session_render_bytes(&render).is_some());
        assert!(session_click_bytes(&id_bytes).is_none());
        assert!(session_tick_bytes(&[0u8; 4]).is_none());
        assert!(session_dispatch_bytes(&id_bytes).is_none());

        assert_eq!(session_close_bytes(&id_bytes).unwrap(), b"ok");
        assert!(
            session_tick_bytes(&id_bytes).is_none(),
            "closed session gone"
        );
        assert!(session_close_bytes(&id_bytes).is_none());
    }

    #[test]
    fn csp_header_gates_plan_and_inline() {
        let html = "<title>t</title><p id=\"x\">before</p>\
            <script src=\"/a.js\"></script>\
            <script>document.getElementById('x').textContent = 'ran';</script>";
        let headers = vec![(
            "content-security-policy".to_string(),
            "script-src 'none'".to_string(),
        )];
        assert!(script_plan(html, "https://example.com/", &headers).is_empty());
        let out = reader_extract_with_scripts(html, "https://example.com/", &headers, &[]);
        assert!(!out.contains("ran"), "{out}");
        assert!(out.contains("before"), "{out}");
    }
}
