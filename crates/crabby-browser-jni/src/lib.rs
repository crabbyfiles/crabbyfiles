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
    if s.starts_with("https://") || s.starts_with("http://") || s.starts_with("about:") {
        return s.to_string();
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
    format!("https://duckduckgo.com/html/?q={q}")
}

fn resolve_href(base: &str, href: &str) -> Option<String> {
    let h = href.trim();
    if h.is_empty() || h.starts_with('#') || h.starts_with("javascript:") {
        return None;
    }
    if h.starts_with("https://") || h.starts_with("http://") {
        return Some(h.to_string());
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
        return Some(format!("{origin}{h}"));
    }
    // Relative to the base's directory.
    let dir_end = base.rfind('/').map(|i| i + 1).unwrap_or(base.len());
    Some(format!("{}{}", &base[..dir_end], h))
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
        url.to_string()
    } else {
        doc.title.trim().to_string()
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
                        links.push((truncate(&text, 120), abs));
                    }
                }
            }
        }
        if !skip && BLOCK_TAGS.contains(&el.tag.as_str()) && body_chars < MAX_BODY_CHARS {
            let text = collapse(&el.text_content());
            if text.chars().count() >= 2 {
                body_chars += text.chars().count();
                let prefix = match el.tag.as_str() {
                    "h1" => "# ",
                    "h2" => "## ",
                    "h3" | "h4" | "h5" | "h6" => "### ",
                    "li" => "• ",
                    "blockquote" => "> ",
                    _ => "",
                };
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
            out.push_str(&text.replace(['\t', '\n'], " "));
            out.push('\t');
            out.push_str(&href);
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

unsafe fn clear_exception(env: JNIEnv) {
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
        }
    }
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
    if len < 0 || len as usize > cap {
        clear_exception(env);
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        let get_region = vtable_fn::<
            unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *mut u8),
        >(env, IDX_GET_BYTE_ARRAY_REGION)?;
        get_region(env, array, 0, len, buf.as_mut_ptr());
        clear_exception(env);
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
    if array.is_null() {
        clear_exception(env);
        return array;
    }
    if !bytes.is_empty() {
        let Some(set_region) = vtable_fn::<
            unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
        >(env, IDX_SET_BYTE_ARRAY_REGION) else {
            return std::ptr::null_mut();
        };
        set_region(env, array, 0, bytes.len() as JSize, bytes.as_ptr());
        clear_exception(env);
    }
    array
}

fn run(input: &[u8], f: impl FnOnce(&str) -> String) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(input).ok()?;
    Some(f(text).into_bytes())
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
    write_bytes(env, version_string().as_bytes())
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
            "https://duckduckgo.com/html/?q=rust+browser"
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
