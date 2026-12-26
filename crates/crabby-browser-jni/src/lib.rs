//! Android JNI bridge for Crabby Browser.
//!
//! The Kotlin shell (`android/browser/`) owns Android UI, lifecycle,
//! permissions and the HTTP fetch; this crate owns parsing. It runs
//! the *same* pure-Rust engine the desktop browser runs
//! (`crabby_browser::engine::parse_html`) and returns a reader
//! extraction: title, readable text blocks and resolved links.
//! No WebView, no JavaScript on Android yet — that limit is stated
//! in the app UI, not hidden.
//!
//! Surface (Kotlin: `NativeEngine.kt`, `ByteArray` in/out, `null`
//! on any failure):
//! - `nativeNormalize(input) -> url` — omnibox text to a URL
//!   (bare host gets https, anything else becomes a search).
//! - `nativeReader(url + "\n" + html) -> title "\n" body
//!   "\n\u{1}LINKS\u{1}\n" (text "\t" href "\n")*`
//! - `nativeVersion() -> "crabby-browser-jni 0.2.0 ..."`
//!
//! JNI is called through the stable `JNINativeInterface` vtable
//! (indices per the JNI spec, same technique as
//! `crabby-nearby-jni`): ExceptionOccurred 15, ExceptionClear 17,
//! DeleteLocalRef 23, GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208. No external
//! dependencies.

use crabby_browser::engine::{parse_html, Node};
use std::ffi::c_void;

/// Hard cap on HTML accepted from the shell (bytes). The shell
/// caps the fetch lower; this is the parser-side refusal bound.
pub const MAX_HTML_BYTES: usize = 4 * 1024 * 1024;
/// Reader body cap (chars) so a hostile page cannot make the
/// shell allocate unbounded text.
pub const MAX_BODY_CHARS: usize = 200_000;
pub const MAX_LINKS: usize = 500;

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

/// Reader extraction from parsed DOM. Iterative walk (hostile
/// nesting must not overflow the stack), bounded output.
pub fn reader_extract(html: &str, url: &str) -> String {
    let doc = parse_html(html, url);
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
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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
        "crabby-browser-jni {} (pure-Rust engine, reader slice)",
        env!("CARGO_PKG_VERSION")
    )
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
}
