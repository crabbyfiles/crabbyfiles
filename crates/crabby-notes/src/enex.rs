//! Evernote ENEX import/export.
//!
//! ENEX is the export format every Evernote user migrating to
//! Crabby Notes arrives with: one XML document (`<en-export>`)
//! holding `<note>` elements whose `<content>` is ENML (an XHTML
//! subset) in CDATA, plus `<resource>` attachments as base64.
//! This module parses that format into the note model (ENML
//! converted to the markdown body Crabby Notes stores), writes
//! resources into an attachment folder on import, and exports
//! notes back to ENEX so the migration is reversible.
//!
//! Hostile-input posture, same as the rest of the crate: the
//! input is an untrusted file. The XML reader is a small
//! purpose-built tokenizer (no dependency) that
//!
//! - never fetches an external DTD/entity and rejects internal
//!   `<!ENTITY ...>` declarations outright (entity-expansion /
//!   "billion laughs" is impossible: only the five predefined
//!   XML entities and bounded numeric character references
//!   decode, anything else is a named error);
//! - caps total bytes, note/resource counts, per-resource and
//!   aggregate decoded resource bytes, ENML size, element depth
//!   and attribute count/size before allocating against them;
//! - validates base64 strictly (alphabet, padding placement)
//!   with the decoded size precomputed against the cap;
//! - drops `javascript:`/`data:` and other non-http(s)/mailto
//!   link targets during ENML conversion, and strips
//!   script/style subtrees instead of carrying them into a note;
//! - escapes ENML plain text so it cannot inject markdown
//!   block/inline constructs (headings, checkboxes, quotes,
//!   tables, autolinks) into the stored body, and writes
//!   attachment embeds in a destination form Notes' own
//!   markdown parser reads back as the exact path (deduped
//!   names contain spaces and parens);
//! - names every dropped or truncated field (bad dates,
//!   unsafe source-url, over-cap title/tags, unsupported
//!   resource encoding/MIME) in the import warnings instead
//!   of losing it silently.
//!
//! The `<en-media hash="...">` reference inside ENML names its
//! resource by MD5 of the resource bytes (that is the ENEX
//! format's own identifier). The MD5 below exists only to match
//! those references to resources on import/export; it is never
//! used for integrity or security (attachment integrity is
//! SHA-256, see [`crate::attachments`]).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;

use crate::attachments::{markdown_destination, safe_file_name, sha256_hex, FileNameDeduper};
use crate::markdown::{parse_markdown, Block, Span};
use crate::model::{
    civil_from_unix, normalize_tag, unix_from_civil, Attachment, Id, Note, Reminder, Store,
};
use crate::persist::{
    check_store_fits, has_multiple_links, import_into_indexed, open_regular, safe_attachment_rel,
    ImportIndexes, ImportedAttachment, ImportedNote,
};

/// Largest ENEX document accepted in one parse.
pub const MAX_ENEX_BYTES: usize = 128 * 1024 * 1024;
/// Most notes in one ENEX document.
pub const MAX_ENEX_NOTES: usize = 10_000;
/// Most resources attached to one note.
pub const MAX_ENEX_RESOURCES_PER_NOTE: usize = 256;
/// Largest single decoded resource.
pub const MAX_ENEX_RESOURCE_BYTES: usize = 64 * 1024 * 1024;
/// Largest aggregate decoded resource bytes in one document.
pub const MAX_ENEX_TOTAL_RESOURCE_BYTES: usize = 512 * 1024 * 1024;
/// Largest ENML content of one note.
pub const MAX_ENML_BYTES: usize = 16 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_ELEMENTS: usize = 2_000_000;
/// Most text runs / skipped constructs (comments, PIs,
/// CDATA, DOCTYPE) in one document. These bypassed the
/// element cap: `<!---->a` repeated turned 8 input bytes
/// into a DOM text child each, ~16M children from a
/// 128 MiB file. Adjacent text also coalesces in the DOM.
const MAX_XML_TEXT_EVENTS: usize = 2_000_000;
const MAX_ATTRS_PER_ELEMENT: usize = 64;
const MAX_ATTR_BYTES: usize = 16 * 1024;
const MAX_TITLE_BYTES: usize = 4_096;
const MAX_TAGS_PER_NOTE: usize = 256;
/// Most existing names read from the attachment folder before
/// an import. The folder is caller-chosen and can hold anything;
/// collecting it unbounded (then scanning it per resource) let
/// a huge folder exhaust memory/time before the first note.
const MAX_ATTACHMENT_DIR_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnexError {
    TooLarge(String),
    Format(String),
    Io(String),
}

impl fmt::Display for EnexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnexError::TooLarge(m) => write!(f, "ENEX too large: {m}"),
            EnexError::Format(m) => write!(f, "invalid ENEX: {m}"),
            EnexError::Io(m) => write!(f, "ENEX import I/O: {m}"),
        }
    }
}
impl std::error::Error for EnexError {}

fn fmt_err(msg: impl Into<String>) -> EnexError {
    EnexError::Format(msg.into())
}

/// One attachment resource from an ENEX note, bytes decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnexResource {
    /// Safe on-disk file name (path components stripped).
    pub file_name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes` (integrity record for the store).
    pub sha256_hex: String,
    /// MD5 hex of `bytes`: the ENEX `<en-media hash>` identity.
    pub md5_hex: String,
}

/// One note from an ENEX document, body already converted from
/// ENML to Crabby markdown. Resource embeds in the body point at
/// `attachments/<file_name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnexNote {
    pub title: String,
    pub body_markdown: String,
    pub tags: Vec<String>,
    pub created_at: Option<i64>,
    pub updated_at: Option<i64>,
    pub source_url: Option<String>,
    /// Pending reminder (`reminder-time` with no done time).
    pub reminder: Option<Reminder>,
    pub resources: Vec<EnexResource>,
}

/// A parsed ENEX document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnexImport {
    pub notes: Vec<EnexNote>,
    /// Non-fatal losses, named (e.g. a resource with an
    /// unsupported encoding was skipped, never silently).
    pub warnings: Vec<String>,
}

/// Most ENEX warnings kept verbatim, and most total
/// bytes of kept warnings. The count cap alone did not
/// bound bytes: warnings interpolate attacker text (the
/// note title, up to 4 KiB before `{:?}` escaping, and
/// formerly the raw mime/encoding at document size), so
/// kept warnings could reach a large multiple of the
/// count cap. A hostile document within every other
/// cap (10k notes x 256 bad resources) could mint
/// millions of them -- tens of GB of formatted strings
/// from a 128 MiB input. Past either cap, warnings are
/// counted, not kept (past the count cap they are not
/// even formatted), and one summary entry names the
/// suppressed count; small inputs keep their exact
/// warning text and order. Unbounded interpolated
/// strings are snippet-truncated at their sites (see
/// [`warn_snippet`]) so formatting one warning cannot
/// itself allocate at document size.
const MAX_ENEX_WARNINGS: usize = 1_000;
const MAX_ENEX_WARNING_BYTES: usize = 4 * 1024 * 1024;

/// Bound an attacker-controlled string interpolated into
/// a warning/error: exact up to 128 bytes, then a
/// char-boundary prefix plus an ellipsis marker.
fn warn_snippet(s: &str) -> std::borrow::Cow<'_, str> {
    const MAX_SNIPPET_BYTES: usize = 128;
    if s.len() <= MAX_SNIPPET_BYTES {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut end = MAX_SNIPPET_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    std::borrow::Cow::Owned(format!("{}...", &s[..end]))
}

#[derive(Default)]
struct WarningBudget {
    kept: Vec<String>,
    kept_bytes: usize,
    suppressed: usize,
    bytes_exhausted: bool,
}

impl WarningBudget {
    fn push(&mut self, make: impl FnOnce() -> String) {
        // Past either cap, count without formatting: the
        // byte cap can bind long before the count cap, and
        // formatting every dropped warning is the churn
        // this budget exists to prevent.
        if self.bytes_exhausted || self.kept.len() >= MAX_ENEX_WARNINGS {
            self.suppressed += 1;
            return;
        }
        let warning = make();
        if self.kept_bytes.saturating_add(warning.len()) > MAX_ENEX_WARNING_BYTES {
            self.bytes_exhausted = true;
            self.suppressed += 1;
            return;
        }
        self.kept_bytes += warning.len();
        self.kept.push(warning);
    }

    fn finish(mut self) -> Vec<String> {
        if self.suppressed > 0 {
            self.kept.push(format!(
                "{} further ENEX warnings suppressed",
                self.suppressed
            ));
        }
        self.kept
    }
}

// ---------- minimal bounded XML tokenizer ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlEvent {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
    },
    End {
        name: String,
    },
    Text(String),
}

struct XmlReader<'a> {
    src: &'a str,
    pos: usize,
    elements: usize,
    text_events: usize,
    /// Synthetic `End` queued by a self-closing tag.
    pending_end: Option<String>,
}

impl<'a> XmlReader<'a> {
    fn new(src: &'a str) -> Self {
        XmlReader {
            src,
            pos: 0,
            elements: 0,
            text_events: 0,
            pending_end: None,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    /// Decode predefined + numeric entities; reject everything
    /// else. Bounded: output is at most ~4x input for numeric
    /// refs and the caller caps input size.
    fn decode_entities(raw: &str) -> Result<String, EnexError> {
        if !raw.contains('&') {
            return Ok(raw.to_string());
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(idx) = rest.find('&') {
            out.push_str(&rest[..idx]);
            let after = &rest[idx + 1..];
            let semi = after
                .find(';')
                .filter(|&i| i <= 10)
                .ok_or_else(|| fmt_err("unterminated entity reference"))?;
            let ent = &after[..semi];
            // Five predefined XML entities plus a fixed table
            // of common HTML entities Evernote emits in ENML
            // (&nbsp; above all). A fixed table cannot expand:
            // each reference decodes to exactly one character.
            let named = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                "ndash" => Some('\u{2013}'),
                "mdash" => Some('\u{2014}'),
                "hellip" => Some('\u{2026}'),
                "lsquo" => Some('\u{2018}'),
                "rsquo" => Some('\u{2019}'),
                "ldquo" => Some('\u{201c}'),
                "rdquo" => Some('\u{201d}'),
                "bull" => Some('\u{2022}'),
                "middot" => Some('\u{b7}'),
                "copy" => Some('\u{a9}'),
                "reg" => Some('\u{ae}'),
                "trade" => Some('\u{2122}'),
                "deg" => Some('\u{b0}'),
                "plusmn" => Some('\u{b1}'),
                "times" => Some('\u{d7}'),
                "divide" => Some('\u{f7}'),
                "laquo" => Some('\u{ab}'),
                "raquo" => Some('\u{bb}'),
                "eacute" => Some('\u{e9}'),
                "egrave" => Some('\u{e8}'),
                "agrave" => Some('\u{e0}'),
                "ccedil" => Some('\u{e7}'),
                "uuml" => Some('\u{fc}'),
                "ouml" => Some('\u{f6}'),
                "auml" => Some('\u{e4}'),
                "szlig" => Some('\u{df}'),
                _ => None,
            };
            match named {
                Some(ch) => out.push(ch),
                None => {
                    let code = if let Some(hex) =
                        ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16)
                    } else if let Some(dec) = ent.strip_prefix('#') {
                        dec.parse::<u32>()
                    } else {
                        return Err(fmt_err(format!("unsupported entity &{ent};")));
                    }
                    .map_err(|_| fmt_err(format!("bad character reference &{ent};")))?;
                    // XML 1.0 valid chars only; no NUL/controls
                    // smuggled into titles or bodies.
                    let ch = char::from_u32(code)
                        .filter(|c| {
                            matches!(c, '\t' | '\n' | '\r') || (*c >= '\u{20}' && *c != '\u{7f}')
                        })
                        .ok_or_else(|| fmt_err(format!("invalid XML character &{ent};")))?;
                    out.push(ch);
                }
            }
            rest = &after[semi + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn count_text_event(&mut self) -> Result<(), EnexError> {
        self.text_events += 1;
        if self.text_events > MAX_XML_TEXT_EVENTS {
            return Err(EnexError::TooLarge(format!(
                "more than {MAX_XML_TEXT_EVENTS} XML text/comment events"
            )));
        }
        Ok(())
    }

    /// Next event, or `None` at end of input. Comments, processing
    /// instructions and a plain DOCTYPE are skipped; a DOCTYPE
    /// with an internal subset declaring entities is rejected.
    fn next_event(&mut self) -> Result<Option<XmlEvent>, EnexError> {
        if let Some(end) = self.take_pending_end() {
            return Ok(Some(end));
        }
        loop {
            if self.pos >= self.src.len() {
                return Ok(None);
            }
            let rest = self.rest();
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                let raw = &rest[..end];
                if raw.contains("]]>") {
                    return Err(fmt_err("stray CDATA terminator in text"));
                }
                self.pos += end;
                self.count_text_event()?;
                return Ok(Some(XmlEvent::Text(Self::decode_entities(raw)?)));
            }
            if let Some(after) = rest.strip_prefix("<!--") {
                let end = after
                    .find("-->")
                    .ok_or_else(|| fmt_err("unterminated XML comment"))?;
                self.pos += 4 + end + 3;
                self.count_text_event()?;
                continue;
            }
            if let Some(after) = rest.strip_prefix("<![CDATA[") {
                let end = after
                    .find("]]>")
                    .ok_or_else(|| fmt_err("unterminated CDATA section"))?;
                let text = after[..end].to_string();
                self.pos += 9 + end + 3;
                self.count_text_event()?;
                return Ok(Some(XmlEvent::Text(text)));
            }
            if rest.starts_with("<!DOCTYPE") || rest.starts_with("<!doctype") {
                // Scan to the closing '>', tracking an internal
                // subset in [ ... ]. Entity declarations inside
                // are the expansion attack; reject them by name.
                let mut depth_bracket = 0i32;
                let mut i = 0usize;
                let bytes = rest.as_bytes();
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'[' => depth_bracket += 1,
                        b']' => depth_bracket -= 1,
                        b'>' if depth_bracket <= 0 => {
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if !closed {
                    return Err(fmt_err("unterminated DOCTYPE"));
                }
                let decl = &rest[..=i];
                // Case-insensitive: `<!EnTiTy` declares entities
                // to a lenient reader just the same.
                let declares_entity = decl
                    .as_bytes()
                    .windows(8)
                    .any(|w| w.eq_ignore_ascii_case(b"<!ENTITY"));
                if declares_entity {
                    return Err(fmt_err("DOCTYPE entity declarations are not accepted"));
                }
                self.pos += i + 1;
                self.count_text_event()?;
                continue;
            }
            if rest.starts_with("<!") {
                return Err(fmt_err("unsupported XML declaration"));
            }
            if let Some(after) = rest.strip_prefix("<?") {
                let end = after
                    .find("?>")
                    .ok_or_else(|| fmt_err("unterminated processing instruction"))?;
                self.pos += 2 + end + 2;
                self.count_text_event()?;
                continue;
            }
            // A real tag: find its '>' respecting quoted attrs.
            let mut i = 1usize;
            let bytes = rest.as_bytes();
            let mut quote: Option<u8> = None;
            let mut closed = false;
            while i < bytes.len() {
                match (quote, bytes[i]) {
                    (Some(q), b) if b == q => quote = None,
                    (Some(_), _) => {}
                    (None, b'"' | b'\'') => quote = Some(bytes[i]),
                    (None, b'>') => {
                        closed = true;
                        break;
                    }
                    (None, b'<') => return Err(fmt_err("stray '<' inside tag")),
                    _ => {}
                }
                i += 1;
            }
            if !closed {
                return Err(fmt_err("unterminated tag"));
            }
            let inner = &rest[1..i];
            self.pos += i + 1;
            self.elements += 1;
            if self.elements > MAX_XML_ELEMENTS {
                return Err(EnexError::TooLarge(format!(
                    "more than {MAX_XML_ELEMENTS} XML elements"
                )));
            }
            if let Some(name) = inner.strip_prefix('/') {
                let name = name.trim();
                if name.is_empty() || name.contains(char::is_whitespace) {
                    return Err(fmt_err("malformed end tag"));
                }
                return Ok(Some(XmlEvent::End {
                    name: name.to_ascii_lowercase(),
                }));
            }
            let (inner, self_closing) = match inner.strip_suffix('/') {
                Some(stripped) => (stripped, true),
                None => (inner, false),
            };
            let (name, attrs) = parse_tag_inner(inner)?;
            let name = name.to_ascii_lowercase();
            if self_closing {
                // Emit Start now and queue the End by rewinding:
                // simplest correct route is a synthetic end tag
                // handled by the caller via a pending slot.
                self.pending_end = Some(name.clone());
            }
            return Ok(Some(XmlEvent::Start { name, attrs }));
        }
    }
}

impl<'a> XmlReader<'a> {
    fn take_pending_end(&mut self) -> Option<XmlEvent> {
        self.pending_end.take().map(|name| XmlEvent::End { name })
    }
}

fn parse_tag_inner(inner: &str) -> Result<(String, Vec<(String, String)>), EnexError> {
    let inner = inner.trim();
    let name_end = inner
        .find(|c: char| c.is_whitespace())
        .unwrap_or(inner.len());
    let name = &inner[..name_end];
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
    {
        return Err(fmt_err(format!(
            "malformed element name {:?}",
            warn_snippet(name)
        )));
    }
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut rest = inner[name_end..].trim_start();
    while !rest.is_empty() {
        if attrs.len() >= MAX_ATTRS_PER_ELEMENT {
            return Err(EnexError::TooLarge(
                "too many attributes on one element".into(),
            ));
        }
        let eq = rest
            .find('=')
            .ok_or_else(|| fmt_err("attribute without value"))?;
        let attr_name = rest[..eq].trim().to_ascii_lowercase();
        if attr_name.is_empty()
            || !attr_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
        {
            return Err(fmt_err("malformed attribute name"));
        }
        let after_eq = rest[eq + 1..].trim_start();
        let quote = after_eq
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| fmt_err("attribute value must be quoted"))?;
        let value_start = quote.len_utf8();
        let value_end = after_eq[value_start..]
            .find(quote)
            .ok_or_else(|| fmt_err("unterminated attribute value"))?;
        let raw_value = &after_eq[value_start..value_start + value_end];
        if raw_value.contains('<') {
            return Err(fmt_err("raw '<' in attribute value"));
        }
        if raw_value.len() > MAX_ATTR_BYTES {
            return Err(EnexError::TooLarge("attribute value too large".into()));
        }
        let value = XmlReader::decode_entities(raw_value)?;
        // Duplicate attributes are malformed XML; first-wins
        // would let a second href/hash hide behind the first
        // for one reader and win for another.
        if attrs.iter().any(|(n, _)| n == &attr_name) {
            return Err(fmt_err(format!(
                "duplicate attribute {:?}",
                warn_snippet(&attr_name)
            )));
        }
        attrs.push((attr_name, value));
        rest = after_eq[value_start + value_end + quote.len_utf8()..].trim_start();
    }
    Ok((name.to_string(), attrs))
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

// ---------- bounded DOM over the tokenizer ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Child {
    Elem(Node),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Child>,
}

impl Node {
    fn child_elems(&self, name: &str) -> impl Iterator<Item = &Node> + '_ {
        let name = name.to_string();
        self.children.iter().filter_map(move |c| match c {
            Child::Elem(n) if n.name == name => Some(n),
            _ => None,
        })
    }
    fn first(&self, name: &str) -> Option<&Node> {
        self.child_elems(name).next()
    }
    /// Concatenated direct text (CDATA included).
    fn text(&self) -> String {
        let mut out = String::new();
        for c in &self.children {
            if let Child::Text(t) = c {
                out.push_str(t);
            }
        }
        out
    }
    fn attr(&self, name: &str) -> Option<&str> {
        attr(&self.attrs, name)
    }
}

fn parse_dom(src: &str) -> Result<Node, EnexError> {
    // Real exports may carry a UTF-8 BOM; it is not content.
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut reader = XmlReader::new(src);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    while let Some(event) = reader.next_event()? {
        match event {
            XmlEvent::Start { name, attrs } => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(EnexError::TooLarge(format!(
                        "XML nested deeper than {MAX_XML_DEPTH}"
                    )));
                }
                stack.push(Node {
                    name,
                    attrs,
                    children: Vec::new(),
                });
            }
            XmlEvent::End { name } => {
                let node = stack.pop().ok_or_else(|| {
                    fmt_err(format!("end tag </{}> without start", warn_snippet(&name)))
                })?;
                if node.name != name {
                    return Err(fmt_err(format!(
                        "mismatched end tag </{}> for <{}>",
                        warn_snippet(&name),
                        warn_snippet(&node.name)
                    )));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Child::Elem(node)),
                    None => {
                        if root.is_some() {
                            return Err(fmt_err("more than one root element"));
                        }
                        root = Some(node);
                    }
                }
            }
            XmlEvent::Text(text) => {
                if let Some(parent) = stack.last_mut() {
                    // Coalesce with the previous text child:
                    // comment/CDATA splits must not multiply
                    // DOM nodes for one logical text run.
                    match parent.children.last_mut() {
                        Some(Child::Text(prev)) => prev.push_str(&text),
                        _ => parent.children.push(Child::Text(text)),
                    }
                } else if !text.trim().is_empty() {
                    return Err(fmt_err("text outside the root element"));
                }
            }
        }
    }
    if !stack.is_empty() {
        return Err(fmt_err(format!(
            "unclosed element <{}>",
            warn_snippet(&stack.last().unwrap().name)
        )));
    }
    root.ok_or_else(|| fmt_err("empty XML document"))
}

// ---------- base64 (strict, size precomputed) ----------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_value(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict base64 decode: ASCII whitespace is ignored (ENEX wraps
/// lines), padding only as a final `=`/`==`, decoded size is
/// checked against `max_bytes` before allocating the output.
fn base64_decode_capped(text: &str, max_bytes: usize) -> Result<Vec<u8>, EnexError> {
    let cleaned: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(fmt_err("base64 length is not a multiple of 4"));
    }
    let padding = cleaned.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return Err(fmt_err("base64 has excess padding"));
    }
    let decoded_len = cleaned.len() / 4 * 3 - padding;
    if decoded_len > max_bytes {
        return Err(EnexError::TooLarge(format!(
            "decoded resource exceeds {max_bytes} bytes"
        )));
    }
    let mut out = Vec::with_capacity(decoded_len);
    for (i, quad) in cleaned.chunks_exact(4).enumerate() {
        let last = (i + 1) * 4 == cleaned.len();
        let mut vals = [0u32; 4];
        for (j, &b) in quad.iter().enumerate() {
            if b == b'=' {
                if !last || j < 4 - padding {
                    return Err(fmt_err("base64 padding in the middle of the data"));
                }
                vals[j] = 0;
            } else {
                vals[j] = b64_value(b).ok_or_else(|| fmt_err("invalid base64 character"))?;
            }
        }
        let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((triple >> 16) as u8);
        if !(last && padding == 2) {
            out.push((triple >> 8) as u8);
        }
        if !(last && padding >= 1) {
            out.push(triple as u8);
        }
    }
    debug_assert_eq!(out.len(), decoded_len);
    Ok(out)
}

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut vals = [0u8; 3];
        vals[..chunk.len()].copy_from_slice(chunk);
        let triple = (u32::from(vals[0]) << 16) | (u32::from(vals[1]) << 8) | u32::from(vals[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((triple >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---------- MD5 (ENEX resource identity only, not security) ----------

/// MD5 hex digest, solely to match `<en-media hash="...">`
/// references to resources the way the ENEX format names them.
/// Never use for integrity: that is SHA-256 in this crate.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for block in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

// ---------- ENEX dates: yyyyMMddTHHmmssZ ----------

fn parse_enex_date(text: &str) -> Option<i64> {
    let t = text.trim();
    let b = t.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let num =
        |from: usize, len: usize| -> Option<i64> { t.get(from..from + len)?.parse::<i64>().ok() };
    let (year, month, day) = (num(0, 4)?, num(4, 2)?, num(6, 2)?);
    let (hh, mm, ss) = (num(9, 2)?, num(11, 2)?, num(13, 2)?);
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    unix_from_civil(year, month as u32, day as u32, hh * 3600 + mm * 60 + ss)
}

fn format_enex_date(unix: i64) -> String {
    let (year, month, day, secs) = civil_from_unix(unix);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ---------- ENML -> markdown ----------

fn escape_md_text(text: &str, out: &mut String) {
    for c in text.chars() {
        // Inline constructs: emphasis/code/link brackets, the
        // `<https://...>` autolink opener, and the table cell
        // separator. Block constructs are handled per line by
        // `escape_block_leading`.
        if matches!(c, '\\' | '`' | '*' | '_' | '[' | ']' | '~' | '<' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
}

/// Escape a line-leading markdown block construct in plain
/// text (`# heading`, `- [x] todo`, `> quote`, `1. ordered`,
/// `---`/`===` rule/setext) so ENML text stays a paragraph
/// when the stored body is parsed back. Only the construct
/// character is escaped; the line stays readable.
fn escape_block_leading(line: &str) -> String {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let indent = &line[..line.len() - trimmed.len()];
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    let ordered_punct = {
        let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
        (digits > 0
            && matches!(trimmed[digits..].chars().next(), Some('.' | ')'))
            && trimmed[digits + 1..].starts_with(char::is_whitespace))
        .then_some(digits)
    };
    if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(char::is_whitespace) {
        format!("{indent}\\{}", &trimmed[..])
    } else if trimmed.starts_with('>')
        || (matches!(trimmed.chars().next(), Some('-' | '+'))
            && trimmed[1..].starts_with(char::is_whitespace))
        || (!trimmed.is_empty()
            && trimmed
                .chars()
                .all(|c| c == trimmed.chars().next().unwrap())
            && (trimmed.starts_with('=') || (trimmed.len() >= 2 && trimmed.starts_with('-'))))
    {
        format!("{indent}\\{trimmed}")
    } else if let Some(digits) = ordered_punct {
        format!(
            "{indent}{}\\{}{}",
            &trimmed[..digits],
            &trimmed[digits..digits + 1],
            &trimmed[digits + 1..]
        )
    } else {
        line.to_string()
    }
}

/// `escape_block_leading` on every line of a plain-text block
/// (a `<br/>` can put a construct at the start of a later line).
fn escape_text_block(text: &str) -> String {
    text.lines()
        .map(escape_block_leading)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Escape block constructs on continuation lines only: the
/// first line already sits behind a generated marker
/// (heading/list), later lines start fresh blocks.
fn escape_continuation_lines(text: &str) -> String {
    match text.split_once('\n') {
        Some((first, rest)) => format!("{first}\n{}", escape_text_block(rest)),
        None => text.to_string(),
    }
}

fn safe_link_target(href: &str) -> Option<String> {
    let href = href.trim();
    // Bound before copying: an uncapped source-url was
    // lowercased, percent-encoded, then appended twice to
    // the note body, expanding a bounded ENEX into
    // hundreds of MiB of retained markdown. Matches the
    // markdown link-destination cap.
    if href.len() > 8192 {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    if (lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:"))
        && !href
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\u{7f}')
    {
        // Percent-encode everything that would break out of a
        // markdown `(destination)` or a table cell: parens end
        // the destination, a trailing backslash escapes the
        // closing paren, brackets/angle brackets/backtick/quote
        // and `|` corrupt link, label, or table structure.
        let mut out = String::with_capacity(href.len());
        for c in href.chars() {
            match c {
                '(' => out.push_str("%28"),
                ')' => out.push_str("%29"),
                '<' => out.push_str("%3C"),
                '>' => out.push_str("%3E"),
                '[' => out.push_str("%5B"),
                ']' => out.push_str("%5D"),
                '\\' => out.push_str("%5C"),
                '|' => out.push_str("%7C"),
                '`' => out.push_str("%60"),
                '"' => out.push_str("%22"),
                '\'' => out.push_str("%27"),
                _ => out.push(c),
            }
        }
        Some(out)
    } else {
        None
    }
}

/// Render inline children of `node` to markdown. `resources`
/// resolves `<en-media>` by MD5 hash to an attachment embed.
/// First resource per md5 hash wins, exactly as the old
/// per-embed linear `find` resolved duplicate hashes;
/// indexing once per note keeps a note with many embeds
/// and many resources from rescanning resources per embed.
type ResourceIndex<'a> = HashMap<&'a str, &'a EnexResource>;

fn render_inline(node: &Node, resources: &ResourceIndex<'_>, out: &mut String) {
    for child in &node.children {
        match child {
            Child::Text(t) => {
                // Collapse runs of whitespace (ENML pretty-print
                // indentation is not content).
                let mut last_space = out.ends_with([' ', '\n']);
                for c in t.chars() {
                    if c.is_whitespace() {
                        if !last_space {
                            out.push(' ');
                            last_space = true;
                        }
                    } else {
                        let mut buf = String::new();
                        escape_md_text(&c.to_string(), &mut buf);
                        out.push_str(&buf);
                        last_space = false;
                    }
                }
            }
            Child::Elem(el) => render_inline_elem(el, resources, out),
        }
    }
}

fn render_inline_elem(el: &Node, resources: &ResourceIndex<'_>, out: &mut String) {
    match el.name.as_str() {
        "script" | "style" | "head" | "title" => {}
        "br" => out.push('\n'),
        "b" | "strong" => wrap_inline(el, resources, out, "**"),
        "i" | "em" => wrap_inline(el, resources, out, "*"),
        "s" | "strike" | "del" => wrap_inline(el, resources, out, "~~"),
        "code" => {
            let mut inner = String::new();
            collect_text(el, &mut inner);
            let inner = inner.trim();
            if !inner.is_empty() {
                out.push('`');
                out.push_str(&inner.replace('`', "'"));
                out.push('`');
            }
        }
        "a" => {
            let mut inner = String::new();
            render_inline(el, resources, &mut inner);
            let inner = inner.trim().to_string();
            match el.attr("href").and_then(safe_link_target) {
                Some(href) if !inner.is_empty() => {
                    out.push_str(&format!("[{inner}]({href})"));
                }
                Some(href) => out.push_str(&format!("[{href}]({href})")),
                None => out.push_str(&inner),
            }
        }
        "en-media" => {
            if let Some(embed) = media_embed(el, resources) {
                out.push_str(&embed);
            }
        }
        "en-todo" => {
            let checked = el
                .attr("checked")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            out.push_str(if checked { "- [x] " } else { "- [ ] " });
        }
        "img" => {
            let alt = el.attr("alt").unwrap_or("image");
            match el.attr("src").and_then(safe_link_target) {
                Some(src) => {
                    let mut label = String::new();
                    escape_md_text(alt, &mut label);
                    out.push_str(&format!("![{label}]({src})"));
                }
                None => escape_md_text(alt, out),
            }
        }
        // span/font/u/sub/sup/small and anything unknown: keep
        // the text, drop the presentation.
        _ => render_inline(el, resources, out),
    }
}

fn wrap_inline(el: &Node, resources: &ResourceIndex<'_>, out: &mut String, marker: &str) {
    let mut inner = String::new();
    render_inline(el, resources, &mut inner);
    let inner = inner.trim();
    if !inner.is_empty() {
        out.push_str(marker);
        out.push_str(inner);
        out.push_str(marker);
    }
}

fn collect_text(node: &Node, out: &mut String) {
    for child in &node.children {
        match child {
            Child::Text(t) => out.push_str(t),
            Child::Elem(el) if el.name == "br" => out.push('\n'),
            Child::Elem(el) if !matches!(el.name.as_str(), "script" | "style") => {
                collect_text(el, out)
            }
            Child::Elem(_) => {}
        }
    }
}

fn media_embed(el: &Node, resources: &ResourceIndex<'_>) -> Option<String> {
    let hash = el.attr("hash")?.to_ascii_lowercase();
    let res = resources.get(hash.as_str()).copied()?;
    let mut label = String::new();
    escape_md_text(&res.file_name, &mut label);
    let dest = markdown_destination(&format!("attachments/{}", res.file_name));
    if res.mime.starts_with("image/") {
        Some(format!("![{label}]({dest})"))
    } else {
        Some(format!("[{label}]({dest})"))
    }
}

/// Render block-level children, appending markdown blocks
/// separated by blank lines.
fn render_blocks(node: &Node, resources: &ResourceIndex<'_>, out: &mut String, list_depth: usize) {
    for child in &node.children {
        match child {
            Child::Text(t) => {
                if !t.trim().is_empty() {
                    let mut line = String::new();
                    escape_md_text(t.trim(), &mut line);
                    push_block(out, &escape_text_block(&line));
                }
            }
            Child::Elem(el) => render_block_elem(el, resources, out, list_depth),
        }
    }
}

fn push_block(out: &mut String, block: &str) {
    let block = block.trim_matches('\n');
    if block.trim().is_empty() {
        return;
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push_str("\n\n");
    }
    out.push_str(block);
    out.push('\n');
}

fn render_block_elem(
    el: &Node,
    resources: &ResourceIndex<'_>,
    out: &mut String,
    list_depth: usize,
) {
    match el.name.as_str() {
        "script" | "style" | "head" => {}
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = el.name[1..].parse::<usize>().unwrap_or(1);
            let mut inner = String::new();
            render_inline(el, resources, &mut inner);
            let inner = escape_continuation_lines(inner.trim());
            if !inner.is_empty() {
                push_block(out, &format!("{} {inner}", "#".repeat(level)));
            }
        }
        "p" | "div" | "section" | "article" | "en-note" | "body" | "html" => {
            // A div wrapping blocks recurses; a div of inline
            // content is a paragraph (the common Evernote shape).
            let has_block_child = el
                .children
                .iter()
                .any(|c| matches!(c, Child::Elem(e) if is_block_elem(&e.name)));
            if has_block_child {
                render_blocks(el, resources, out, list_depth);
            } else {
                let mut inner = String::new();
                render_inline(el, resources, &mut inner);
                push_block(out, &escape_text_block(inner.trim()));
            }
        }
        "blockquote" => {
            let mut inner = String::new();
            render_blocks(el, resources, &mut inner, 0);
            if inner.trim().is_empty() {
                render_inline(el, resources, &mut inner);
            }
            let quoted: Vec<String> = inner
                .trim()
                .lines()
                .map(|l| {
                    if l.is_empty() {
                        ">".into()
                    } else {
                        format!("> {l}")
                    }
                })
                .collect();
            push_block(out, &quoted.join("\n"));
        }
        "pre" => {
            let mut text = String::new();
            collect_text(el, &mut text);
            let text = text.trim_matches('\n');
            if !text.is_empty() {
                push_block(out, &format!("```\n{}\n```", text.replace("```", "` ` `")));
            }
        }
        "hr" => push_block(out, "---"),
        "ul" | "ol" => {
            let mut lines = String::new();
            render_list(el, resources, &mut lines, list_depth, el.name == "ol");
            push_block(out, &lines);
        }
        "table" => {
            if let Some(table) = render_table(el, resources) {
                push_block(out, &table);
            }
        }
        "en-media" => {
            if let Some(embed) = media_embed(el, resources) {
                push_block(out, &embed);
            }
        }
        _ => {
            // Unknown container: recurse so nested content is
            // not lost; pure inline falls back to a paragraph.
            if el
                .children
                .iter()
                .any(|c| matches!(c, Child::Elem(e) if is_block_elem(&e.name)))
            {
                render_blocks(el, resources, out, list_depth);
            } else {
                let mut inner = String::new();
                render_inline(el, resources, &mut inner);
                push_block(out, &escape_text_block(inner.trim()));
            }
        }
    }
}

fn is_block_elem(name: &str) -> bool {
    matches!(
        name,
        "p" | "div"
            | "section"
            | "article"
            | "blockquote"
            | "pre"
            | "ul"
            | "ol"
            | "table"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "hr"
            | "en-note"
    )
}

fn render_list(
    list: &Node,
    resources: &ResourceIndex<'_>,
    out: &mut String,
    depth: usize,
    ordered: bool,
) {
    let mut number = 1u64;
    for item in list.child_elems("li") {
        let indent = "  ".repeat(depth.min(16));
        // Checkbox items: en-todo as a direct child.
        let todo = item.first("en-todo");
        let mut inner = String::new();
        for child in &item.children {
            match child {
                Child::Elem(e) if e.name == "ul" || e.name == "ol" => {}
                Child::Elem(e) if e.name == "en-todo" => {}
                Child::Elem(e) => render_inline_elem(e, resources, &mut inner),
                Child::Text(t) => {
                    let mut tmp = Node {
                        name: "x".into(),
                        attrs: vec![],
                        children: vec![Child::Text(t.clone())],
                    };
                    render_inline(&tmp, resources, &mut inner);
                    tmp.children.clear();
                }
            }
        }
        let inner = escape_continuation_lines(inner.trim());
        let marker = match todo {
            Some(t)
                if t.attr("checked")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")) =>
            {
                "- [x]".to_string()
            }
            Some(_) => "- [ ]".to_string(),
            None if ordered => format!("{number}."),
            None => "-".to_string(),
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("{indent}{marker} {}", inner.as_str()));
        number += 1;
        for child in &item.children {
            if let Child::Elem(e) = child {
                if e.name == "ul" || e.name == "ol" {
                    let mut nested = String::new();
                    render_list(e, resources, &mut nested, depth + 1, e.name == "ol");
                    if !nested.is_empty() {
                        out.push('\n');
                        out.push_str(&nested);
                    }
                }
            }
        }
    }
}

fn render_table(table: &Node, resources: &ResourceIndex<'_>) -> Option<String> {
    fn rows(node: &Node, out: &mut Vec<Vec<String>>, resources: &ResourceIndex<'_>) {
        for child in &node.children {
            if let Child::Elem(el) = child {
                match el.name.as_str() {
                    "tr" => {
                        let mut row = Vec::new();
                        for cell in el.children.iter().filter_map(|c| match c {
                            Child::Elem(e) if e.name == "td" || e.name == "th" => Some(e),
                            _ => None,
                        }) {
                            let mut inner = String::new();
                            render_inline(cell, resources, &mut inner);
                            row.push(inner.trim().replace('\n', " "));
                        }
                        if !row.is_empty() {
                            out.push(row);
                        }
                    }
                    "thead" | "tbody" | "tfoot" => rows(el, out, resources),
                    _ => {}
                }
            }
        }
    }
    let mut all = Vec::new();
    rows(table, &mut all, resources);
    if all.is_empty() {
        return None;
    }
    let width = all.iter().map(|r| r.len()).max().unwrap_or(0).min(64);
    if width == 0 {
        return None;
    }
    let mut out = String::new();
    for (i, row) in all.iter().take(10_000).enumerate() {
        let mut cells: Vec<String> = row.iter().take(width).cloned().collect();
        cells.resize(width, String::new());
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
        if i == 0 {
            out.push_str(&format!("|{}|\n", " --- |".repeat(width)));
        }
    }
    Some(out.trim_end().to_string())
}

/// Convert one note's ENML content to markdown. Malformed ENML
/// degrades to its text with a named warning (migration should
/// not lose a note to one bad tag), never to raw markup.
fn enml_to_markdown(
    content: &str,
    resources: &[EnexResource],
    warnings: &mut WarningBudget,
    title: &str,
) -> String {
    let title = warn_snippet(title);
    let title = title.as_ref();
    if content.len() > MAX_ENML_BYTES {
        warnings.push(|| format!("note {title:?}: ENML over {MAX_ENML_BYTES} bytes, truncated"));
    }
    // Truncation may split a UTF-8 char; back off to a boundary
    // *before* slicing — slicing at the raw byte cap first
    // panics when a multibyte char straddles it.
    let mut end = content.len().min(MAX_ENML_BYTES);
    while end > 0 && !content.is_char_boundary(end) {
        end -= 1;
    }
    let content = &content[..end];
    match parse_dom(content) {
        Ok(root) => {
            let mut out = String::new();
            let mut index: ResourceIndex<'_> = HashMap::new();
            for resource in resources {
                index.entry(resource.md5_hex.as_str()).or_insert(resource);
            }
            render_blocks(&root, &index, &mut out, 0);
            out.trim().to_string()
        }
        Err(e) => {
            warnings.push(|| {
                format!(
                    "note {title:?}: ENML not parseable ({}); kept as plain text",
                    warn_snippet(match &e {
                        EnexError::TooLarge(m) | EnexError::Format(m) | EnexError::Io(m) => m,
                    })
                )
            });
            // Strip tags with the tokenizer, best effort.
            // Script/style/head/title subtrees are dropped even
            // here, the recovered text is markdown-escaped like
            // any other ENML text, and markup-only content
            // yields an empty body — never the raw ENML, which
            // would smuggle live markup into the stored note.
            let mut reader = XmlReader::new(content);
            let mut text = String::new();
            let mut suppressed = 0usize;
            loop {
                match reader.next_event() {
                    Ok(Some(XmlEvent::Start { name, .. }))
                        if matches!(name.as_str(), "script" | "style" | "head" | "title") =>
                    {
                        suppressed += 1;
                    }
                    Ok(Some(XmlEvent::End { name }))
                        if matches!(name.as_str(), "script" | "style" | "head" | "title") =>
                    {
                        suppressed = suppressed.saturating_sub(1);
                    }
                    Ok(Some(XmlEvent::Text(t))) if suppressed == 0 => {
                        text.push_str(&t);
                        text.push('\n');
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            let mut escaped = String::new();
            escape_md_text(text.trim(), &mut escaped);
            escape_text_block(&escaped)
        }
    }
}

// ---------- ENEX parse ----------

fn trunc_bytes(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

fn valid_mime(s: &str) -> bool {
    s.len() <= 128
        && s.split_once('/').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && !b.contains('/')
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-/".contains(&c))
        })
}

/// Parse an ENEX document. Structural problems (not ENEX,
/// malformed XML, entity declarations, cap breaches) are named
/// errors and nothing is returned; per-note losses that real
/// exports contain (unsupported resource encoding, unparseable
/// ENML, bad dates) degrade with entries in
/// [`EnexImport::warnings`].
pub fn parse_enex(text: &str) -> Result<EnexImport, EnexError> {
    if text.len() > MAX_ENEX_BYTES {
        return Err(EnexError::TooLarge(format!(
            "document exceeds {MAX_ENEX_BYTES} bytes"
        )));
    }
    let root = parse_dom(text)?;
    if root.name != "en-export" && root.name != "note" {
        return Err(fmt_err(format!(
            "root element <{}> is not <en-export>",
            warn_snippet(&root.name)
        )));
    }
    let note_nodes: Vec<&Node> = if root.name == "note" {
        vec![&root]
    } else {
        root.child_elems("note").collect()
    };
    if note_nodes.len() > MAX_ENEX_NOTES {
        return Err(EnexError::TooLarge(format!(
            "more than {MAX_ENEX_NOTES} notes"
        )));
    }
    let mut import = EnexImport::default();
    let mut warnings = WarningBudget::default();
    let mut total_resource_bytes: usize = 0;
    for note in note_nodes {
        let raw_title = note
            .first("title")
            .map(|n| n.text().trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "Untitled note".to_string());
        if raw_title.len() > MAX_TITLE_BYTES {
            warnings.push(|| format!("note title over {MAX_TITLE_BYTES} bytes, truncated"));
        }
        let title = trunc_bytes(raw_title, MAX_TITLE_BYTES);
        let title_warn = warn_snippet(&title);
        // Cap before collecting: millions of <tag> elements
        // built every String before truncation. One sentinel
        // past the cap keeps the warning below accurate.
        let mut tags: Vec<String> = note
            .child_elems("tag")
            .take(MAX_TAGS_PER_NOTE + 1)
            .map(|n| normalize_tag(&n.text()))
            .filter(|t| !t.is_empty())
            .collect();
        tags.sort();
        tags.dedup();
        if tags.len() > MAX_TAGS_PER_NOTE {
            warnings.push(|| {
                format!("note {title_warn:?}: more than {MAX_TAGS_PER_NOTE} tags, extras dropped")
            });
            tags.truncate(MAX_TAGS_PER_NOTE);
        }
        let mut date_field = |name: &str| -> Option<i64> {
            let node = note.first(name)?;
            let parsed = parse_enex_date(&node.text());
            if parsed.is_none() {
                warnings.push(|| format!("note {title_warn:?}: {name} date unparseable, dropped"));
            }
            parsed
        };
        let created_at = date_field("created");
        let updated_at = date_field("updated");
        let attrs = note.first("note-attributes");
        let source_url = attrs
            .and_then(|a| a.first("source-url"))
            .map(|n| n.text().trim().to_string())
            .filter(|u| !u.is_empty())
            .and_then(|u| {
                let safe = safe_link_target(&u);
                if safe.is_none() {
                    warnings.push(|| {
                        format!("note {title_warn:?}: source-url dropped (not http/https/mailto)")
                    });
                }
                safe
            });
        let reminder = attrs.and_then(|a| {
            let node = a.first("reminder-time")?;
            let Some(at) = parse_enex_date(&node.text()) else {
                warnings
                    .push(|| format!("note {title_warn:?}: reminder-time unparseable, dropped"));
                return None;
            };
            let done = a.first("reminder-done-time").is_some();
            if done {
                None
            } else if !crate::model::valid_reminder_at(at) {
                warnings
                    .push(|| format!("note {title_warn:?}: reminder-time out of range, dropped"));
                None
            } else {
                Some(Reminder {
                    at,
                    done: false,
                    repeat: None,
                })
            }
        });

        // Resources first: ENML embeds resolve against them.
        let resource_nodes: Vec<&Node> = note.child_elems("resource").collect();
        if resource_nodes.len() > MAX_ENEX_RESOURCES_PER_NOTE {
            return Err(EnexError::TooLarge(format!(
                "note {title_warn:?} has more than {MAX_ENEX_RESOURCES_PER_NOTE} resources"
            )));
        }
        let mut resources: Vec<EnexResource> = Vec::new();
        let mut used_names = FileNameDeduper::new();
        for (idx, res) in resource_nodes.iter().enumerate() {
            let mime = match res.first("mime") {
                Some(n) => {
                    let raw = n.text().trim().to_ascii_lowercase();
                    if valid_mime(&raw) {
                        raw
                    } else {
                        warnings.push(|| {
                            format!(
                                "note {title_warn:?}: resource {} mime {:?} invalid, \
                             recorded as application/octet-stream",
                                idx + 1,
                                warn_snippet(&raw)
                            )
                        });
                        "application/octet-stream".to_string()
                    }
                }
                None => "application/octet-stream".to_string(),
            };
            let Some(data) = res.first("data") else {
                warnings.push(|| {
                    format!(
                        "note {title_warn:?}: resource {} has no data, skipped",
                        idx + 1
                    )
                });
                continue;
            };
            let encoding = data.attr("encoding").unwrap_or("base64");
            if !encoding.eq_ignore_ascii_case("base64") {
                warnings.push(|| {
                    format!(
                        "note {title_warn:?}: resource {} encoding {:?} unsupported, skipped",
                        idx + 1,
                        warn_snippet(encoding)
                    )
                });
                continue;
            }
            let bytes = base64_decode_capped(&data.text(), MAX_ENEX_RESOURCE_BYTES)?;
            total_resource_bytes = total_resource_bytes.saturating_add(bytes.len());
            if total_resource_bytes > MAX_ENEX_TOTAL_RESOURCE_BYTES {
                return Err(EnexError::TooLarge(format!(
                    "aggregate resources exceed {MAX_ENEX_TOTAL_RESOURCE_BYTES} bytes"
                )));
            }
            let raw_name = res
                .first("resource-attributes")
                .and_then(|a| a.first("file-name"))
                .map(|n| n.text().trim().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| {
                    let ext = mime.rsplit('/').next().unwrap_or("bin");
                    format!("attachment-{}.{}", idx + 1, ext.replace('+', "-"))
                });
            let file_name = used_names.allocate(&safe_file_name(&raw_name));
            resources.push(EnexResource {
                sha256_hex: sha256_hex(&bytes),
                md5_hex: md5_hex(&bytes),
                file_name,
                mime,
                bytes,
            });
        }

        let content = note.first("content").map(|n| n.text()).unwrap_or_default();
        let mut body = enml_to_markdown(&content, &resources, &mut warnings, &title);
        if let Some(url) = &source_url {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(&format!("Source: [{url}]({url})"));
        }
        import.notes.push(EnexNote {
            title,
            body_markdown: body,
            tags,
            created_at,
            updated_at,
            source_url,
            reminder,
            resources,
        });
    }
    import.warnings = warnings.finish();
    Ok(import)
}

/// Outcome of [`import_enex_to_dir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnexImportReport {
    pub note_ids: Vec<Id>,
    pub resources_written: usize,
    pub resource_bytes: u64,
    pub warnings: Vec<String>,
}

/// Rewrite `attachments/<old>` embed destinations to the
/// names actually written, in one left-to-right pass. A naive
/// per-resource `str::replace` rescans its own output: when
/// one rename lands on another resource's original name, the
/// second replace rewrites the first embed too and both end
/// up pointing at the wrong file. Handles both the plain and
/// angle-bracket destination forms; replacement destinations
/// use whichever form the final name needs.
fn rewrite_attachment_embeds(body: &str, renames: &[(String, String)]) -> String {
    if renames.is_empty() {
        return body.to_string();
    }
    // First rename wins (as the linear find did); indexed so
    // a body full of embeds x many renames is not quadratic.
    let mut rename_by_old: HashMap<&str, &str> = HashMap::new();
    for (old, final_name) in renames {
        rename_by_old
            .entry(old.as_str())
            .or_insert(final_name.as_str());
    }
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    loop {
        // One scan for the shared opener instead of two
        // finds: when only one destination form appears, the
        // other find rescanned to end-of-body per embed,
        // quadratic in embed count. Earliest opener wins,
        // exactly as the two-find form chose; a "](" that
        // opens neither form is skipped one byte at a time
        // so overlapping openers are still found.
        let mut search_from = 0;
        let (idx, angle_form) = loop {
            let Some(rel) = rest[search_from..].find("](") else {
                break (usize::MAX, false);
            };
            let at = search_from + rel;
            let after = &rest[at + 2..];
            if after.starts_with("attachments/") {
                break (at, false);
            }
            if after.starts_with("<attachments/") {
                break (at, true);
            }
            search_from = at + 1;
        };
        if idx == usize::MAX {
            break;
        }
        let name_start = idx
            + if angle_form {
                "](<attachments/".len()
            } else {
                "](attachments/".len()
            };
        let tail = &rest[name_start..];
        let terminator = if angle_form { ">)" } else { ")" };
        let Some(end) = tail.find(terminator) else {
            break;
        };
        let name = &tail[..end];
        match rename_by_old.get(name) {
            Some(final_name) => {
                out.push_str(&rest[..idx]);
                out.push_str("](");
                out.push_str(&markdown_destination(&format!("attachments/{final_name}")));
                out.push(')');
                rest = &tail[end + terminator.len()..];
            }
            None => {
                // Not a renamed embed: copy through the opener
                // and keep scanning after it.
                out.push_str(&rest[..name_start]);
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Names already in `attachment_dir`, capped at `cap` entries:
/// over the cap the import refuses before touching the store,
/// rather than collecting (and then scanning) an unbounded
/// directory listing. An unreadable folder reads as empty, as
/// before: the first write then surfaces the real I/O error.
fn taken_attachment_names(attachment_dir: &Path, cap: usize) -> Result<HashSet<String>, EnexError> {
    let mut taken = HashSet::new();
    let Ok(entries) = std::fs::read_dir(attachment_dir) else {
        return Ok(taken);
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        if taken.len() >= cap {
            return Err(EnexError::TooLarge(format!(
                "attachment folder {} has more than {cap} entries; refusing to import into it",
                attachment_dir.display()
            )));
        }
        taken.insert(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(taken)
}

/// One ENEX note prepared for import: final (deduped)
/// resource names allocated, body embeds rewritten to
/// them, and the exact [`ImportedNote`] plus hash stamps
/// the real import will apply. Preparing everything up
/// front lets the store-fit preflight apply the import to
/// a cloned store and check the actual post-apply state
/// before any file is written.
struct PreparedEnexNote {
    imported: ImportedNote,
    resources: Vec<PreparedEnexResource>,
    /// (rel path, sha, mime) stamps for the imported
    /// attachment records.
    hashes: Vec<(String, String, String)>,
    created_at: Option<i64>,
    updated_at: Option<i64>,
}

struct PreparedEnexResource {
    final_name: String,
    bytes: Vec<u8>,
}

/// Apply one prepared note to `store`: insert it, then
/// stamp the integrity hash / true MIME and the ENEX
/// timestamps. Shared by the preflight projection (on a
/// clone) and the real import so the two cannot drift.
fn apply_prepared_enex_note(
    store: &mut Store,
    imported: ImportedNote,
    hashes: &[(String, String, String)],
    created_at: Option<i64>,
    updated_at: Option<i64>,
    now: i64,
    indexes: &mut ImportIndexes,
) -> Id {
    let id = import_into_indexed(store, imported, now, indexes);
    // import_into_indexed registers metadata; stamp the
    // integrity hash and true MIME from the resource bytes.
    let note_pos = indexes.note_position(id).unwrap_or(store.notes.len() - 1);
    let stored = &mut store.notes[note_pos];
    // First hash wins (as the linear find did), indexed
    // so attachments x hashes is not quadratic.
    let mut hash_by_rel: HashMap<&str, (&str, &str)> = HashMap::new();
    for (rel, sha, mime) in hashes {
        hash_by_rel
            .entry(rel.as_str())
            .or_insert((sha.as_str(), mime.as_str()));
    }
    for att in &mut stored.attachments {
        if let Some((sha, mime)) = hash_by_rel.get(att.relative_path.as_str()) {
            att.sha256_hex = Some((*sha).to_string());
            att.mime = (*mime).to_string();
        }
    }
    if let Some(created) = created_at {
        stored.created_at = created;
    }
    if let Some(updated) = updated_at {
        stored.updated_at = updated.max(stored.created_at);
    }
    id
}

/// Parse `text` and import every note into `store`, writing
/// resource bytes under `attachment_dir` — the store's
/// `attachments/` folder, matching the `attachments/<name>`
/// relative paths recorded on the notes (created if needed;
/// files are never overwritten, name collisions suffix, and the
/// body embed is rewritten to the name actually written).
/// Attachment records carry the SHA-256 of the written bytes.
/// The document is fully parsed and validated before the store
/// or disk is touched; a disk failure mid-import returns the
/// error with earlier notes already imported (named in the
/// error), never a silent partial.
pub fn import_enex_to_dir(
    store: &mut Store,
    text: &str,
    notebook_name: Option<&str>,
    attachment_dir: &Path,
    now: i64,
) -> Result<EnexImportReport, EnexError> {
    let parsed = parse_enex(text)?;
    let incoming_resources: usize = parsed.notes.iter().map(|n| n.resources.len()).sum();
    // Prepare every note before touching the store or
    // disk. A missing attachment folder reads as empty
    // here and is created below, after the preflight.
    let mut taken = FileNameDeduper::from_taken(taken_attachment_names(
        attachment_dir,
        MAX_ATTACHMENT_DIR_ENTRIES,
    )?);
    let mut prepared: Vec<PreparedEnexNote> = Vec::with_capacity(parsed.notes.len());
    for note in parsed.notes {
        let mut imported_attachments: Vec<ImportedAttachment> = Vec::new();
        let mut hashes: Vec<(String, String, String)> = Vec::new();
        let mut renames: Vec<(String, String)> = Vec::new();
        let mut resources: Vec<PreparedEnexResource> = Vec::new();
        for res in note.resources {
            let final_name = taken.allocate(&res.file_name);
            if final_name != res.file_name {
                renames.push((res.file_name.clone(), final_name.clone()));
            }
            let rel = format!("attachments/{final_name}");
            imported_attachments.push(ImportedAttachment {
                relative_path: rel.clone(),
                size_bytes: res.bytes.len() as u64,
                mime: res.mime.clone(),
            });
            hashes.push((rel, res.sha256_hex, res.mime));
            resources.push(PreparedEnexResource {
                final_name,
                bytes: res.bytes,
            });
        }
        let body = rewrite_attachment_embeds(&note.body_markdown, &renames);
        prepared.push(PreparedEnexNote {
            imported: ImportedNote {
                title: note.title,
                body,
                notebook_name: notebook_name.map(str::to_string),
                tags: note.tags,
                pinned: false,
                archived: false,
                created_at: note.created_at,
                updated_at: note.updated_at,
                attachments: imported_attachments,
                reminder: note.reminder,
            },
            resources,
            hashes,
            created_at: note.created_at,
            updated_at: note.updated_at,
        });
    }
    // Store-fit preflight on the actual post-apply state:
    // apply the prepared import to a clone and check every
    // aggregate cap (notebooks/notes/revisions/
    // attachments/serialized bytes) on the result, before
    // writing any file. Counting only existing-plus-
    // incoming notes/attachments missed a new notebook at
    // the notebook cap, the existing revision count, and
    // the serialized size of the imported bodies/tags/
    // attachment records (hash stamps included) — each
    // used to write the resource files and only fail at
    // save time, leaving an unsavable store. A notebook
    // name that reuses an existing notebook (case variant
    // included) creates nothing and fits at the cap.
    {
        let mut projected = store.clone();
        let mut indexes = ImportIndexes::new(&projected);
        for note in &prepared {
            apply_prepared_enex_note(
                &mut projected,
                note.imported.clone(),
                &note.hashes,
                note.created_at,
                note.updated_at,
                now,
                &mut indexes,
            );
        }
        if let Err(over) = check_store_fits(&projected) {
            return Err(EnexError::TooLarge(format!(
                "import of {} notes / {incoming_resources} resources would exceed store caps ({over}); nothing imported",
                prepared.len()
            )));
        }
    }
    std::fs::create_dir_all(attachment_dir)
        .map_err(|e| EnexError::Io(format!("create {}: {e}", attachment_dir.display())))?;
    let mut report = EnexImportReport {
        warnings: parsed.warnings,
        ..Default::default()
    };
    // Batch import indexes, extended as imports append
    // (see persist): per-note store scans were quadratic.
    // A pre-existing duplicate id still resolves first.
    let mut indexes = ImportIndexes::new(store);
    for note in prepared {
        for res in &note.resources {
            let path = attachment_dir.join(&res.final_name);
            write_new_private(&path, &res.bytes).map_err(|e| {
                EnexError::Io(format!(
                    "writing {} after {} note(s) imported: {e}",
                    path.display(),
                    report.note_ids.len()
                ))
            })?;
            report.resources_written += 1;
            report.resource_bytes += res.bytes.len() as u64;
        }
        let id = apply_prepared_enex_note(
            store,
            note.imported,
            &note.hashes,
            note.created_at,
            note.updated_at,
            now,
            &mut indexes,
        );
        report.note_ids.push(id);
    }
    Ok(report)
}

fn write_new_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

// ---------- ENEX export ----------

fn xml_escape(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
}

fn spans_to_enml(
    spans: &[Span],
    note: &Note,
    media: &HashMap<&str, (&str, &str)>,
    out: &mut String,
) {
    for span in spans {
        if span.image {
            // Attachment image -> en-media by MD5 identity.
            // (Indexed by the caller; the previous form also
            // cloned the link string for every image span.)
            if let Some((hash, mime)) = media.get(span.link.as_deref().unwrap_or_default()) {
                let mut mime_e = String::new();
                xml_escape(mime, &mut mime_e);
                out.push_str(&format!("<en-media type=\"{mime_e}\" hash=\"{hash}\"/>"));
                continue;
            }
        }
        let mut inner = String::new();
        xml_escape(&span.text, &mut inner);
        if span.code {
            inner = format!("<code>{inner}</code>");
        }
        if span.bold {
            inner = format!("<b>{inner}</b>");
        }
        if span.italic {
            inner = format!("<i>{inner}</i>");
        }
        if span.strike {
            inner = format!("<s>{inner}</s>");
        }
        if let Some(link) = &span.link {
            if let Some((hash, mime)) = media.get(link.as_str()) {
                let mut mime_e = String::new();
                xml_escape(mime, &mut mime_e);
                out.push_str(&format!("<en-media type=\"{mime_e}\" hash=\"{hash}\"/>"));
                continue;
            }
            if let Some(safe) = safe_link_target(link) {
                let mut href = String::new();
                xml_escape(&safe, &mut href);
                inner = format!("<a href=\"{href}\">{inner}</a>");
            }
        }
        let _ = note;
        out.push_str(&inner);
    }
}

fn markdown_to_enml(note: &Note, media: &[(String, String, String)]) -> String {
    // First media entry wins (as the linear find did),
    // indexed once for every span in the note.
    let mut media_by_rel: HashMap<&str, (&str, &str)> = HashMap::new();
    for (rel, hash, mime) in media {
        media_by_rel
            .entry(rel.as_str())
            .or_insert((hash.as_str(), mime.as_str()));
    }
    let media = &media_by_rel;
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE en-note SYSTEM \"http://xml.evernote.com/pub/enml2.dtd\">\n<en-note>",
    );
    for block in parse_markdown(&note.body) {
        match block {
            Block::Heading { level, spans } => {
                out.push_str(&format!("<h{}>", level.clamp(1, 6)));
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str(&format!("</h{}>", level.clamp(1, 6)));
            }
            Block::Paragraph { spans } => {
                out.push_str("<div>");
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str("</div>");
            }
            Block::Bullet { depth, spans } => {
                out.push_str(&"<ul>".repeat(depth + 1));
                out.push_str("<li>");
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str("</li>");
                out.push_str(&"</ul>".repeat(depth + 1));
            }
            Block::Ordered { depth, spans, .. } => {
                out.push_str(&"<ol>".repeat(depth + 1));
                out.push_str("<li>");
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str("</li>");
                out.push_str(&"</ol>".repeat(depth + 1));
            }
            Block::Checkbox { checked, spans, .. } => {
                out.push_str(&format!(
                    "<div><en-todo checked=\"{}\"/>",
                    if checked { "true" } else { "false" }
                ));
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str("</div>");
            }
            Block::Code { text, .. } => {
                out.push_str("<pre>");
                xml_escape(&text, &mut out);
                out.push_str("</pre>");
            }
            Block::Quote { spans } => {
                out.push_str("<blockquote>");
                spans_to_enml(&spans, note, media, &mut out);
                out.push_str("</blockquote>");
            }
            Block::Table {
                header,
                aligns: _,
                rows,
            } => {
                out.push_str("<table><tr>");
                for cell in &header {
                    out.push_str("<th>");
                    spans_to_enml(cell, note, media, &mut out);
                    out.push_str("</th>");
                }
                out.push_str("</tr>");
                for row in &rows {
                    out.push_str("<tr>");
                    for cell in row {
                        out.push_str("<td>");
                        spans_to_enml(cell, note, media, &mut out);
                        out.push_str("</td>");
                    }
                    out.push_str("</tr>");
                }
                out.push_str("</table>");
            }
            Block::Image { alt, src, .. } => {
                if let Some((hash, mime)) = media.get(src.as_str()) {
                    let mut mime_e = String::new();
                    xml_escape(mime, &mut mime_e);
                    out.push_str(&format!(
                        "<div><en-media type=\"{mime_e}\" hash=\"{hash}\"/></div>"
                    ));
                } else if let Some(safe) = safe_link_target(&src) {
                    let mut href = String::new();
                    xml_escape(&safe, &mut href);
                    let mut alt_e = String::new();
                    xml_escape(&alt, &mut alt_e);
                    out.push_str(&format!("<div><img src=\"{href}\" alt=\"{alt_e}\"/></div>"));
                }
            }
            Block::Rule => out.push_str("<hr/>"),
        }
    }
    out.push_str("</en-note>");
    out
}

/// Read one attachment's bytes for ENEX export from the store
/// folder `base`, symlink-safely: the recorded relative path
/// must stay inside `base` (no absolute or `..` components on
/// either separator), every component below `base` must be a
/// real directory / regular file (a planted symlink — file or
/// intermediate folder — is refused, so an export can never
/// embed bytes from outside the store; a hardlinked attachment
/// is refused too -- its link count must be 1 (Unix `nlink`,
/// Windows handle query), checked on the opened handle so a
/// swap cannot race it, since a hard link is the same escape
/// with no symlink to spot), and the
/// read itself is
/// capped at [`MAX_ENEX_RESOURCE_BYTES`] via `take`, so a file
/// that grows or is swapped after the metadata check is never
/// materialised without bound. `None` = export without the
/// resource (the caller names it in the export warnings).
pub fn read_export_attachment(base: &Path, att: &Attachment) -> Option<Vec<u8>> {
    if att
        .relative_path
        .split(['/', '\\'])
        .any(|part| part == "..")
    {
        return None;
    }
    let rel = safe_attachment_rel(&att.relative_path)?;
    let mut path = base.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        path.push(comp.as_os_str());
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if comps.peek().is_some() {
            if !meta.is_dir() {
                return None;
            }
        } else if !meta.is_file() || meta.len() > MAX_ENEX_RESOURCE_BYTES as u64 {
            return None;
        }
    }
    let file = open_regular(&path, false).ok()?;
    // Hardlink escape: the inode checked is the inode read
    // (Unix nlink / Windows handle link count).
    if has_multiple_links(&file) {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_ENEX_RESOURCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() <= MAX_ENEX_RESOURCE_BYTES).then_some(buf)
}

/// Export notes as an ENEX document. `read_attachment` supplies
/// bytes for a note's attachments (host reads its attachment
/// folder; see [`read_export_attachment`]); attachments whose
/// bytes are unavailable are exported as body references only
/// and named in the returned warnings. Embedded resources are
/// capped per resource ([`MAX_ENEX_RESOURCE_BYTES`]) and in
/// aggregate ([`MAX_ENEX_TOTAL_RESOURCE_BYTES`], the same bound
/// import enforces, so an export is always re-importable);
/// over-cap resources are skipped and named in the warnings,
/// never embedded partially. Trashed notes are the caller's
/// choice: pass only the notes to export.
pub fn export_enex(
    notes: &[&Note],
    export_date_unix: i64,
    read_attachment: &dyn Fn(&Attachment) -> Option<Vec<u8>>,
) -> (String, Vec<String>) {
    export_enex_capped(
        notes,
        export_date_unix,
        MAX_ENEX_TOTAL_RESOURCE_BYTES,
        read_attachment,
    )
}

fn export_enex_capped(
    notes: &[&Note],
    export_date_unix: i64,
    total_resource_cap: usize,
    read_attachment: &dyn Fn(&Attachment) -> Option<Vec<u8>>,
) -> (String, Vec<String>) {
    let mut warnings = WarningBudget::default();
    let mut total_resource_bytes: usize = 0;
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE en-export SYSTEM \"http://xml.evernote.com/pub/evernote-export4.dtd\">\n",
    );
    out.push_str(&format!(
        "<en-export export-date=\"{}\" application=\"Crabby Notes\" version=\"1\">\n",
        format_enex_date(export_date_unix)
    ));
    for note in notes {
        // Resolve attachment bytes first: ENML media references
        // need their MD5 identities.
        let mut media: Vec<(String, String, String)> = Vec::new(); // (relative_path, md5, mime)
        let mut resources: Vec<(&Attachment, Vec<u8>)> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();
        for att in &note.attachments {
            match read_attachment(att) {
                Some(bytes) if bytes.len() > MAX_ENEX_RESOURCE_BYTES => warnings.push(|| {
                    format!(
                        "note {:?}: attachment {} over the {MAX_ENEX_RESOURCE_BYTES}-byte \
                     ENEX resource cap, exported without resource",
                        warn_snippet(note.display_title()),
                        warn_snippet(&att.file_name)
                    )
                }),
                Some(bytes) => {
                    let hash = md5_hex(&bytes);
                    if seen_hashes.contains(&hash) {
                        // Already embedded for this note: the
                        // reference costs no extra resource bytes.
                        media.push((att.relative_path.clone(), hash, att.mime.clone()));
                    } else if total_resource_bytes.saturating_add(bytes.len()) > total_resource_cap
                    {
                        warnings.push(|| {
                            format!(
                                "note {:?}: attachment {} over the {total_resource_cap}-byte \
                             aggregate ENEX resource cap, exported without resource",
                                warn_snippet(note.display_title()),
                                warn_snippet(&att.file_name)
                            )
                        });
                    } else {
                        total_resource_bytes += bytes.len();
                        seen_hashes.insert(hash.clone());
                        media.push((att.relative_path.clone(), hash, att.mime.clone()));
                        resources.push((att, bytes));
                    }
                }
                None => warnings.push(|| {
                    format!(
                        "note {:?}: attachment {} bytes unavailable, exported without resource",
                        warn_snippet(note.display_title()),
                        warn_snippet(&att.file_name)
                    )
                }),
            }
        }
        out.push_str("<note><title>");
        xml_escape(note.display_title(), &mut out);
        out.push_str("</title><content><![CDATA[");
        let enml = markdown_to_enml(note, &media);
        // CDATA cannot contain "]]>"; split it the standard way.
        out.push_str(&enml.replace("]]>", "]]]]><![CDATA[>"));
        out.push_str("]]></content>");
        out.push_str(&format!(
            "<created>{}</created><updated>{}</updated>",
            format_enex_date(note.created_at),
            format_enex_date(note.updated_at)
        ));
        for tag in &note.tags {
            out.push_str("<tag>");
            xml_escape(tag, &mut out);
            out.push_str("</tag>");
        }
        if let Some(reminder) = &note.reminder {
            out.push_str("<note-attributes>");
            out.push_str(&format!(
                "<reminder-time>{}</reminder-time>",
                format_enex_date(reminder.at)
            ));
            if reminder.done {
                out.push_str(&format!(
                    "<reminder-done-time>{}</reminder-done-time>",
                    format_enex_date(reminder.at)
                ));
            }
            out.push_str("</note-attributes>");
        }
        for (att, bytes) in &resources {
            out.push_str("<resource><data encoding=\"base64\">");
            out.push_str(&base64_encode(bytes));
            out.push_str("</data><mime>");
            xml_escape(&att.mime, &mut out);
            out.push_str("</mime><resource-attributes><file-name>");
            xml_escape(&att.file_name, &mut out);
            out.push_str("</file-name></resource-attributes></resource>");
        }
        out.push_str("</note>\n");
    }
    out.push_str("</en-export>\n");
    (out, warnings.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_enex() -> String {
        // Resource bytes "PNGDATA" and their MD5, computed by the
        // module under test only for fixture construction; the
        // MD5 itself is pinned by RFC 1321 vectors below.
        let bytes = b"PNGDATA";
        let hash = md5_hex(bytes);
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE en-export SYSTEM "http://xml.evernote.com/pub/evernote-export4.dtd">
<en-export export-date="20261219T120000Z" application="Evernote" version="10">
<note><title>Trip &amp; Plan</title>
<content><![CDATA[<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note><h1>Heading</h1><div>Book <b>flights</b> and <i>hotels</i> &#8212; see <a href="https://example.com/x">site</a> <a href="javascript:alert(1)">bad</a></div>
<div><en-todo checked="true"/>passport</div>
<div><en-todo/>visa</div>
<ul><li>one<ul><li>nested</li></ul></li><li>two</li></ul>
<table><tr><th>City</th><th>Days</th></tr><tr><td>Lisbon</td><td>3</td></tr></table>
<div><en-media type="image/png" hash="{hash}"/></div>
<script>alert(1)</script>
</en-note>]]></content>
<created>20261201T090000Z</created><updated>20261210T100000Z</updated>
<tag>Travel</tag><tag>2026 plans</tag>
<note-attributes><source-url>https://example.com/source</source-url>
<reminder-time>20261225T090000Z</reminder-time></note-attributes>
<resource><data encoding="base64">{}</data><mime>image/png</mime>
<resource-attributes><file-name>../../evil/map.png</file-name></resource-attributes></resource>
</note>
<note><title>Plain</title><content><![CDATA[<en-note><div>hello</div></en-note>]]></content>
<created>20261202T090000Z</created><updated>20261202T090000Z</updated></note>
</en-export>"#,
            base64_encode(bytes)
        )
    }

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        assert_eq!(
            md5_hex(&vec![b'a'; 1_000_000]),
            "7707d6ae4e027c70eea2a935c2296f21"
        );
    }

    #[test]
    fn base64_strict_and_capped() {
        assert_eq!(base64_decode_capped("aGVsbG8=", 100).unwrap(), b"hello");
        assert_eq!(base64_decode_capped("aGVs\nbG8=", 100).unwrap(), b"hello");
        assert!(base64_decode_capped("aGVsbG8", 100).is_err(), "length");
        assert!(
            base64_decode_capped("aG=sbG8=", 100).is_err(),
            "mid padding"
        );
        assert!(base64_decode_capped("aGVsbG8=", 4).is_err(), "cap");
        assert!(base64_decode_capped("####", 100).is_err(), "alphabet");
        for n in 0..64usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37) as u8).collect();
            assert_eq!(
                base64_decode_capped(&base64_encode(&data), 1024).unwrap(),
                data
            );
        }
    }

    #[test]
    fn parse_enex_full_note() {
        let import = parse_enex(&sample_enex()).unwrap();
        assert_eq!(import.notes.len(), 2);
        let note = &import.notes[0];
        assert_eq!(note.title, "Trip & Plan");
        assert_eq!(
            note.tags,
            vec!["2026-plans".to_string(), "travel".to_string()]
        );
        assert!(note.created_at.is_some() && note.updated_at > note.created_at);
        assert_eq!(
            note.source_url.as_deref(),
            Some("https://example.com/source")
        );
        assert!(note.reminder.is_some(), "pending reminder mapped");
        let body = &note.body_markdown;
        assert!(body.contains("# Heading"), "{body}");
        assert!(body.contains("**flights**"), "{body}");
        assert!(body.contains("*hotels*"), "{body}");
        assert!(body.contains("[site](https://example.com/x)"), "{body}");
        assert!(!body.contains("javascript:"), "unsafe link dropped: {body}");
        assert!(body.contains("- [x] passport"), "{body}");
        assert!(body.contains("- [ ] visa"), "{body}");
        assert!(body.contains("- one"), "{body}");
        assert!(body.contains("  - nested"), "{body}");
        assert!(body.contains("| City | Days |"), "{body}");
        assert!(body.contains("| Lisbon | 3 |"), "{body}");
        assert!(!body.contains("alert"), "script stripped: {body}");
        // Resource: traversal name sanitised, embed resolved by hash.
        assert_eq!(note.resources.len(), 1);
        assert_eq!(note.resources[0].file_name, "map.png");
        assert_eq!(note.resources[0].bytes, b"PNGDATA");
        assert!(body.contains("![map.png](attachments/map.png)"), "{body}");
        assert!(
            body.contains("Source: [https://example.com/source]"),
            "{body}"
        );
        assert_eq!(import.notes[1].body_markdown, "hello");
    }

    #[test]
    fn hostile_enex_rejected() {
        // Entity expansion declaration.
        let laughs = r#"<?xml version="1.0"?>
<!DOCTYPE en-export [<!ENTITY a "xxxxxxxxxx"><!ENTITY b "&a;&a;&a;">]>
<en-export><note><title>&b;</title></note></en-export>"#;
        assert!(parse_enex(laughs).is_err());
        // Unknown entity.
        assert!(parse_enex("<en-export><note><title>&nope;</title></note></en-export>").is_err());
        // Control character reference.
        assert!(parse_enex("<en-export><note><title>&#0;</title></note></en-export>").is_err());
        // Mismatched tags / wrong root / unclosed.
        assert!(parse_enex("<en-export><note></en-export>").is_err());
        assert!(parse_enex("<html><body>x</body></html>").is_err());
        assert!(parse_enex("<en-export><note>").is_err());
        // Depth bomb.
        let deep = format!(
            "<en-export>{}</en-export>",
            "<div>".repeat(200) + &"</div>".repeat(200)
        );
        assert!(parse_enex(&deep).is_err());
        // Bad base64 resource is an error, not a silent skip.
        let bad_b64 = "<en-export><note><title>t</title><resource>\
            <data encoding=\"base64\">####</data><mime>image/png</mime></resource></note></en-export>";
        assert!(parse_enex(bad_b64).is_err());
    }

    #[test]
    fn import_to_dir_writes_and_dedupes() {
        let dir = std::env::temp_dir().join(format!("crabby-enex-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Pre-existing collision: map.png already there.
        std::fs::write(dir.join("map.png"), b"old").unwrap();
        let mut store = Store::new();
        let report = import_enex_to_dir(
            &mut store,
            &sample_enex(),
            Some("Evernote"),
            &dir,
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(report.note_ids.len(), 2);
        assert_eq!(report.resources_written, 1);
        assert_eq!(
            std::fs::read(dir.join("map.png")).unwrap(),
            b"old",
            "never overwritten"
        );
        assert_eq!(std::fs::read(dir.join("map (2).png")).unwrap(), b"PNGDATA");
        let note = store.note(report.note_ids[0]).unwrap();
        assert_eq!(note.title, "Trip & Plan");
        assert!(
            note.body.contains("attachments/map (2).png"),
            "embed rewritten: {}",
            note.body
        );
        assert_eq!(note.attachments.len(), 1);
        assert_eq!(note.attachments[0].relative_path, "attachments/map (2).png");
        assert_eq!(
            note.attachments[0].sha256_hex.as_deref(),
            Some(sha256_hex(b"PNGDATA").as_str())
        );
        assert_eq!(note.attachments[0].mime, "image/png");
        assert!(note.reminder.is_some());
        assert!(store.notebooks.iter().any(|n| n.name == "Evernote"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn taken_attachment_names_refuses_over_cap_folder() {
        let dir = std::env::temp_dir().join(format!("crabby-enex-cap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["a.png", "b.png", "c.png"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        assert_eq!(taken_attachment_names(&dir, 3).unwrap().len(), 3);
        let err = taken_attachment_names(&dir, 2).unwrap_err();
        assert!(matches!(err, EnexError::TooLarge(_)), "{err}");
        // Missing folder still reads as empty (write surfaces it).
        assert!(taken_attachment_names(&dir.join("nope"), 2)
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_round_trips_through_parse() {
        let mut store = Store::new();
        let id = store.create_note(
            "Round <Trip>",
            "# Head\n\nSome **bold** text and [link](https://example.com).\n\n- [x] done\n- [ ] todo\n\n![map.png](attachments/map.png)",
            None,
            1_767_000_000,
        );
        store.add_tag(id, "travel", 1_767_000_000);
        store.add_attachment(id, "map.png", 7, None, "attachments/map.png", 1_767_000_000);
        let note = store.note(id).unwrap().clone();
        let (enex, warnings) = export_enex(&[&note], 1_800_000_000, &|_| Some(b"PNGDATA".to_vec()));
        assert!(warnings.is_empty(), "{warnings:?}");
        let back = parse_enex(&enex).unwrap();
        assert_eq!(back.notes.len(), 1);
        let back = &back.notes[0];
        assert_eq!(back.title, "Round <Trip>");
        assert_eq!(back.tags, vec!["travel".to_string()]);
        assert!(
            back.body_markdown.contains("# Head"),
            "{}",
            back.body_markdown
        );
        assert!(
            back.body_markdown.contains("**bold**"),
            "{}",
            back.body_markdown
        );
        assert!(
            back.body_markdown.contains("- [x] done"),
            "{}",
            back.body_markdown
        );
        assert!(
            back.body_markdown.contains("- [ ] todo"),
            "{}",
            back.body_markdown
        );
        assert_eq!(back.resources.len(), 1);
        assert_eq!(back.resources[0].bytes, b"PNGDATA");
        assert!(
            back.body_markdown
                .contains("![map.png](attachments/map.png)"),
            "{}",
            back.body_markdown
        );
        assert_eq!(back.created_at, Some(note.created_at));
    }

    #[test]
    fn chief0741_enex_warnings_budget_caps_amplification() {
        // 20 notes x 256 resources, each invalid-mime and
        // dataless (2 warnings each, title interpolated):
        // kept warnings cap at MAX_ENEX_WARNINGS plus one
        // exact suppressed-count summary.
        let title = "t".repeat(4_000);
        let mut doc = String::from("<en-export>");
        for _ in 0..20 {
            doc.push_str(&format!(
                "<note><title>{title}</title><content><![CDATA[<en-note/>]]></content>"
            ));
            for _ in 0..256 {
                doc.push_str("<resource><mime>!</mime></resource>");
            }
            doc.push_str("</note>");
        }
        doc.push_str("</en-export>");
        let import = parse_enex(&doc).unwrap();
        assert_eq!(import.notes.len(), 20);
        assert_eq!(import.warnings.len(), MAX_ENEX_WARNINGS + 1);
        assert_eq!(
            import.warnings.last().map(String::as_str),
            Some("9240 further ENEX warnings suppressed")
        );
        assert!(import.warnings[0].contains("resource 1 mime"));
        // Small input: exact warnings, no summary.
        let doc = "<en-export><note><title>t</title><content><![CDATA[<en-note/>]]></content>                   <resource><mime>!</mime></resource></note></en-export>";
        let import = parse_enex(doc).unwrap();
        assert_eq!(import.warnings.len(), 2, "{:?}", import.warnings);
    }

    #[test]
    fn chief1011_enex_warning_bytes_bounded_and_snippets() {
        // Huge raw mime / encoding are snippet-truncated
        // in warnings instead of copied at document size.
        let mime = "x".repeat(1_000_000);
        let encoding = "y".repeat(10_000);
        let doc = format!(
            "<en-export><note><title>t</title><content><![CDATA[<en-note/>]]></content>\
             <resource><mime>{mime}</mime></resource>\
             <resource><mime>image/png</mime><data encoding=\"{encoding}\">AAAA</data></resource>\
             </note></en-export>"
        );
        let import = parse_enex(&doc).unwrap();
        assert_eq!(import.warnings.len(), 3, "{:?}", import.warnings);
        for warning in &import.warnings {
            assert!(warning.len() < 512, "warning {} bytes", warning.len());
        }
        assert!(import.warnings[0].contains("..."), "{}", import.warnings[0]);
        assert!(import.warnings[2].contains("..."), "{}", import.warnings[2]);
        // Byte budget binds before the count cap when
        // titles debug-escape large: 3 notes x 256
        // resources x 2 warnings, title 4,000 backslashes
        // (8,000 bytes once escaped) per warning.
        let title = "\\".repeat(4_000);
        let mut doc = String::from("<en-export>");
        for _ in 0..3 {
            doc.push_str(&format!(
                "<note><title>{title}</title><content><![CDATA[<en-note/>]]></content>"
            ));
            for _ in 0..256 {
                doc.push_str("<resource><mime>!</mime></resource>");
            }
            doc.push_str("</note>");
        }
        doc.push_str("</en-export>");
        let import = parse_enex(&doc).unwrap();
        let total_bytes: usize = import.warnings.iter().map(String::len).sum();
        assert!(
            total_bytes <= MAX_ENEX_WARNING_BYTES + 64,
            "kept warning bytes {total_bytes}"
        );
        // Titles are snippeted, so warnings stay small and
        // the count cap binds; kept bytes stay bounded.
        assert_eq!(import.warnings.len(), MAX_ENEX_WARNINGS + 1);
        for warning in &import.warnings {
            assert!(warning.len() < 512, "warning {} bytes", warning.len());
        }
        let suppressed = 3 * 256 * 2 - (import.warnings.len() - 1);
        assert_eq!(
            import.warnings.last().map(String::as_str),
            Some(format!("{suppressed} further ENEX warnings suppressed").as_str())
        );
        // Past the byte cap, warnings are counted without
        // formatting: make() must not run again.
        let mut budget = WarningBudget::default();
        let calls = std::cell::Cell::new(0usize);
        for _ in 0..10 {
            budget.push(|| {
                calls.set(calls.get() + 1);
                "x".repeat(MAX_ENEX_WARNING_BYTES)
            });
        }
        assert_eq!(calls.get(), 2);
        assert_eq!(budget.suppressed, 9);
        // Export warnings snippet-truncate a crafted
        // store's huge title and file name.
        let mut store = Store::new();
        let id = store.create_note(&"t".repeat(100_000), "body", None, 1_767_000_000);
        store.add_attachment(
            id,
            &"f".repeat(100_000),
            4,
            None,
            "attachments/f.png",
            1_767_000_000,
        );
        let note = store.note(id).unwrap().clone();
        let (_enex, warnings) = export_enex(&[&note], 1_800_000_000, &|_| None);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].len() < 512,
            "warning {} bytes",
            warnings[0].len()
        );
        assert!(warnings[0].contains("..."), "{}", warnings[0]);
    }

    #[test]
    fn enml_html_entities_and_export_mime() {
        // Real Evernote ENML uses &nbsp; etc.; a fixed entity
        // table decodes them instead of losing the note to the
        // plain-text fallback.
        let doc = "<en-export><note><title>t</title><content><![CDATA[\
            <en-note><div>caf&eacute;&nbsp;&mdash; ok</div></en-note>]]></content></note></en-export>";
        let import = parse_enex(doc).unwrap();
        assert!(import.warnings.is_empty(), "{:?}", import.warnings);
        assert!(
            import.notes[0].body_markdown.contains("café"),
            "{}",
            import.notes[0].body_markdown
        );
        assert!(import.notes[0].body_markdown.contains('\u{2014}'));
        // Export carries the attachment's real MIME on en-media.
        let mut store = Store::new();
        let id = store.create_note("t", "![a.jpg](attachments/a.jpg)", None, 1_767_000_000);
        store.add_attachment(id, "a.jpg", 3, None, "attachments/a.jpg", 1_767_000_000);
        let note = store.note(id).unwrap().clone();
        let (enex, _) = export_enex(&[&note], 1_800_000_000, &|_| Some(b"jpg".to_vec()));
        assert!(enex.contains("<en-media type=\"image/jpeg\""), "{enex}");
    }

    #[test]
    fn enex_dates_round_trip_and_validate() {
        assert_eq!(parse_enex_date("19700101T000000Z"), Some(0));
        assert_eq!(format_enex_date(0), "19700101T000000Z");
        for t in [1_767_000_000i64, 1_800_000_000, 951_782_400] {
            assert_eq!(parse_enex_date(&format_enex_date(t)), Some(t));
        }
        assert_eq!(parse_enex_date("20261301T000000Z"), None, "month 13");
        assert_eq!(parse_enex_date("20260230T000000Z"), None, "Feb 30");
        assert_eq!(parse_enex_date("20261201T250000Z"), None, "hour 25");
        assert_eq!(parse_enex_date("garbage"), None);
    }

    #[test]
    fn enml_text_does_not_inject_markdown_constructs() {
        let doc = "<en-export><note><title>t</title><content><![CDATA[<en-note>\
            <div># not a heading</div><div>- [x] not a todo</div>\
            <div>&gt; not a quote</div><div>1. not ordered</div>\
            <div>---</div><div>&lt;https://example.com&gt;</div>\
            <div>hello<br/># still text</div>\
            </en-note>]]></content></note></en-export>";
        let import = parse_enex(doc).unwrap();
        let body = &import.notes[0].body_markdown;
        for block in parse_markdown(body) {
            assert!(
                matches!(block, Block::Paragraph { .. }),
                "ENML text injected a block construct: {block:?}\n{body}"
            );
        }
        assert!(body.contains("\\# not a heading"), "{body}");
        assert!(body.contains("\\- \\[x\\] not a todo"), "{body}");
        assert!(body.contains("\\> not a quote"), "{body}");
        assert!(body.contains("1\\. not ordered"), "{body}");
        assert!(body.contains("\\<https://example.com>"), "{body}");
        assert!(body.contains("\\# still text"), "{body}");
    }

    #[test]
    fn malformed_enml_fallback_never_returns_raw_markup() {
        let doc = "<en-export><note><title>t</title><content><![CDATA[\
            <en-note><script>alert(1)</script><div># kept text\
            ]]></content></note></en-export>";
        let import = parse_enex(doc).unwrap();
        let body = &import.notes[0].body_markdown;
        assert!(body.contains("kept text"), "{body}");
        assert!(!body.contains("alert"), "script text kept: {body}");
        assert!(!body.contains('<'), "raw markup kept: {body}");
        assert!(body.contains("\\# kept text"), "{body}");
        assert_eq!(import.warnings.len(), 1, "{:?}", import.warnings);

        let only_markup = "<en-export><note><title>t</title><content><![CDATA[\
            <script src=\"https://example.com/x.js\">\
            ]]></content></note></en-export>";
        let import = parse_enex(only_markup).unwrap();
        assert_eq!(import.notes[0].body_markdown, "", "markup-only ENML");
    }

    #[test]
    fn media_embed_with_spaced_name_parses_back_exactly() {
        let bytes = b"IMG";
        let hash = md5_hex(bytes);
        let doc = format!(
            "<en-export><note><title>t</title><content><![CDATA[<en-note>\
             <div><en-media type=\"image/png\" hash=\"{hash}\"/></div></en-note>]]>\
             </content><resource><data encoding=\"base64\">{}</data>\
             <mime>image/png</mime><resource-attributes>\
             <file-name>my map.png</file-name></resource-attributes>\
             </resource></note></en-export>",
            base64_encode(bytes)
        );
        let import = parse_enex(&doc).unwrap();
        let body = &import.notes[0].body_markdown;
        assert_eq!(
            crate::attachments::referenced_paths(body),
            vec!["attachments/my map.png".to_string()],
            "{body}"
        );
    }

    #[test]
    fn duplicate_resource_hash_first_resource_wins_embed() {
        // Two resources with identical bytes (same md5) but
        // different names: the embed resolves to the first,
        // as the old linear find did.
        let bytes = b"IMG";
        let hash = md5_hex(bytes);
        let doc = format!(
            "<en-export><note><title>t</title><content><![CDATA[<en-note>\
             <div><en-media type=\"image/png\" hash=\"{hash}\"/></div></en-note>]]>\
             </content>\
             <resource><data encoding=\"base64\">{0}</data><mime>image/png</mime>\
             <resource-attributes><file-name>first.png</file-name></resource-attributes></resource>\
             <resource><data encoding=\"base64\">{0}</data><mime>image/png</mime>\
             <resource-attributes><file-name>second.png</file-name></resource-attributes></resource>\
             </note></en-export>",
            base64_encode(bytes)
        );
        let import = parse_enex(&doc).unwrap();
        let body = &import.notes[0].body_markdown;
        assert!(body.contains("attachments/first.png"), "{body}");
        assert!(!body.contains("second.png"), "{body}");
    }

    #[test]
    fn import_rename_rewrites_embed_to_written_file() {
        let (a, b) = (b"AAAA".as_slice(), b"BBBB".as_slice());
        let doc = format!(
            "<en-export><note><title>t</title><content><![CDATA[<en-note>\
             <div><en-media type=\"image/png\" hash=\"{}\"/></div>\
             <div><en-media type=\"image/png\" hash=\"{}\"/></div></en-note>]]>\
             </content>\
             <resource><data encoding=\"base64\">{}</data><mime>image/png</mime>\
             <resource-attributes><file-name>a.png</file-name></resource-attributes></resource>\
             <resource><data encoding=\"base64\">{}</data><mime>image/png</mime>\
             <resource-attributes><file-name>a -2-.png</file-name></resource-attributes></resource>\
             </note></en-export>",
            md5_hex(a),
            md5_hex(b),
            base64_encode(a),
            base64_encode(b)
        );
        let dir = std::env::temp_dir().join(format!("crabby-enex-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.png"), b"old").unwrap();
        let mut store = Store::new();
        let report = import_enex_to_dir(&mut store, &doc, None, &dir, 1_800_000_000).unwrap();
        let note = store.note(report.note_ids[0]).unwrap();
        assert_eq!(
            crate::attachments::referenced_paths(&note.body),
            vec![
                "attachments/a (2).png".to_string(),
                "attachments/a -2-.png".to_string()
            ],
            "{}",
            note.body
        );
        assert_eq!(std::fs::read(dir.join("a (2).png")).unwrap(), a);
        assert_eq!(std::fs::read(dir.join("a -2-.png")).unwrap(), b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropped_or_truncated_fields_are_named_in_warnings() {
        let tags: String = (0..300).map(|i| format!("<tag>t{i}</tag>")).collect();
        let doc = format!(
            "<en-export><note><title>{}</title>\
             <created>not-a-date</created><updated>20261301T000000Z</updated>{tags}\
             <note-attributes><source-url>javascript:alert(1)</source-url>\
             <reminder-time>bogus</reminder-time></note-attributes>\
             </note></en-export>",
            "x".repeat(5_000)
        );
        let import = parse_enex(&doc).unwrap();
        let warnings = import.warnings.join("\n");
        for named in [
            "title",
            "created",
            "updated",
            "tag",
            "source-url",
            "reminder-time",
        ] {
            assert!(
                warnings.contains(named),
                "no warning naming {named}: {warnings}"
            );
        }
        assert_eq!(import.notes[0].source_url, None);
        assert!(import.notes[0].reminder.is_none());
    }

    #[test]
    fn xml_exactness_bom_duplicate_attrs_and_entity_case() {
        let bom = "\u{feff}<en-export><note><title>t</title></note></en-export>";
        assert_eq!(parse_enex(bom).unwrap().notes.len(), 1, "BOM accepted");
        let dup = "<en-export><note><title>t</title><content><![CDATA[<en-note>\
            <div><a href=\"https://example.com\" href=\"javascript:alert(1)\">x</a></div>\
            </en-note>]]></content></note></en-export>";
        // Duplicate attributes are malformed XML; the note degrades
        // with a warning and no javascript: target survives.
        let import = parse_enex(dup).unwrap();
        assert!(!import.notes[0].body_markdown.contains("javascript:"));
        assert_eq!(import.warnings.len(), 1, "{:?}", import.warnings);
        let dup_outer = "<en-export version=\"1\" version=\"2\"></en-export>";
        assert!(parse_enex(dup_outer).is_err(), "duplicate attribute");
        let mixed = "<!DOCTYPE en-export [<!EnTiTy a \"x\">]><en-export></en-export>";
        assert!(parse_enex(mixed).is_err(), "mixed-case ENTITY");
        let raw_lt = "<en-export note=\"a<b\"></en-export>";
        assert!(parse_enex(raw_lt).is_err(), "raw < in attribute");
    }

    #[test]
    fn export_attachment_reader_refuses_symlinks_traversal_and_oversize() {
        let dir =
            std::env::temp_dir().join(format!("crabby-enex-export-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let base = dir.join("store");
        std::fs::create_dir_all(base.join("attachments")).unwrap();
        std::fs::write(base.join("attachments/real.png"), b"PNGDATA").unwrap();
        std::fs::write(dir.join("secret.txt"), b"secret").unwrap();
        let att = |rel: &str| Attachment {
            id: 1,
            file_name: "x.png".into(),
            mime: "image/png".into(),
            size_bytes: 7,
            sha256_hex: None,
            relative_path: rel.into(),
        };
        assert_eq!(
            read_export_attachment(&base, &att("attachments/real.png")),
            Some(b"PNGDATA".to_vec())
        );
        // Traversal / absolute recorded paths never escape the store.
        assert_eq!(read_export_attachment(&base, &att("../secret.txt")), None);
        assert_eq!(
            read_export_attachment(&base, &att("attachments/../../secret.txt")),
            None
        );
        assert_eq!(
            read_export_attachment(&base, &att(dir.join("secret.txt").to_str().unwrap())),
            None
        );
        // Oversized regular file (sparse) is refused, not read whole.
        let big = std::fs::File::create(base.join("attachments/big.png")).unwrap();
        big.set_len(MAX_ENEX_RESOURCE_BYTES as u64 + 1).unwrap();
        drop(big);
        assert_eq!(
            read_export_attachment(&base, &att("attachments/big.png")),
            None
        );
        #[cfg(unix)]
        {
            // A planted symlink (file or intermediate dir) must not
            // let an export embed bytes from outside the store.
            std::os::unix::fs::symlink(dir.join("secret.txt"), base.join("attachments/link.png"))
                .unwrap();
            assert_eq!(
                read_export_attachment(&base, &att("attachments/link.png")),
                None
            );
            std::os::unix::fs::symlink(&dir, base.join("linked")).unwrap();
            assert_eq!(
                read_export_attachment(&base, &att("linked/secret.txt")),
                None
            );
        }
        #[cfg(any(unix, windows))]
        {
            // A hardlink to a file outside the store is the same
            // escape with no symlink to spot: refused by link
            // count on the opened handle (Unix nlink, Windows
            // GetFileInformationByHandle).
            std::fs::hard_link(dir.join("secret.txt"), base.join("attachments/hard.png")).unwrap();
            assert_eq!(
                read_export_attachment(&base, &att("attachments/hard.png")),
                None
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_aggregate_resource_cap_skips_with_warning() {
        let mut store = Store::new();
        let id = store.create_note(
            "t",
            "![a](attachments/a.png)\n\n![b](attachments/b.png)",
            None,
            1_767_000_000,
        );
        store.add_attachment(id, "a.png", 4, None, "attachments/a.png", 1_767_000_000);
        store.add_attachment(id, "b.png", 4, None, "attachments/b.png", 1_767_000_000);
        let note = store.note(id).unwrap().clone();
        // Cap fits one 4-byte resource, not both distinct ones.
        let (enex, warnings) = export_enex_capped(&[&note], 1_800_000_000, 4, &|att| {
            Some(if att.file_name == "a.png" {
                b"AAAA".to_vec()
            } else {
                b"BBBB".to_vec()
            })
        });
        assert!(enex.contains(&base64_encode(b"AAAA")), "{enex}");
        assert!(!enex.contains(&base64_encode(b"BBBB")), "{enex}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("b.png"), "{warnings:?}");
        // No dangling en-media reference for the skipped resource.
        assert!(!enex.contains(&md5_hex(b"BBBB")), "{enex}");
    }

    #[test]
    fn enml_truncation_never_splits_a_multibyte_char() {
        // Place a 2-byte char so it straddles the byte cap:
        // it starts at MAX_ENML_BYTES - 1, so slicing at the
        // cap itself would land inside it and panic.
        let prefix = "<en-note><div>";
        let filler = MAX_ENML_BYTES - 1 - prefix.len();
        let mut content = String::with_capacity(MAX_ENML_BYTES + 32);
        content.push_str(prefix);
        content.extend(std::iter::repeat_n('a', filler));
        content.push('é');
        content.push_str("</div></en-note>");
        assert!(content.len() > MAX_ENML_BYTES);
        assert!(!content.is_char_boundary(MAX_ENML_BYTES));

        let mut warnings = WarningBudget::default();
        let body = enml_to_markdown(&content, &[], &mut warnings, "big");
        let warnings = warnings.finish();
        // Truncation is named; the now-unclosed markup also
        // degrades to plain text with its own named warning.
        assert!(
            warnings.iter().any(|w| w.contains("truncated")),
            "{warnings:?}"
        );
        // The straddling char is dropped whole, never half-kept,
        // and the kept text survives up to the cap.
        assert!(!body.contains('é'));
        assert!(body.len() <= MAX_ENML_BYTES, "{}", body.len());
        assert!(body.starts_with("aaaa"), "{}", &body[..16.min(body.len())]);
    }

    #[test]
    fn safe_link_destination_encodes_markdown_breakers() {
        let doc = "<en-export><note><title>t</title><content><![CDATA[<en-note>\
            <div><a href=\"https://example.com/a|b\\c[d]\">x</a></div>\
            </en-note>]]></content></note></en-export>";
        let import = parse_enex(doc).unwrap();
        let body = &import.notes[0].body_markdown;
        assert!(
            body.contains("https://example.com/a%7Cb%5Cc%5Bd%5D"),
            "{body}"
        );
        assert!(!body.contains('|'), "{body}");
    }

    #[test]
    fn rewrite_attachment_embeds_forms_and_overlaps_pinned() {
        let renames = vec![
            ("a.png".to_string(), "a-1.png".to_string()),
            ("b.png".to_string(), "b-1.png".to_string()),
            // Duplicate old name: first rename wins.
            ("a.png".to_string(), "a-2.png".to_string()),
        ];
        // Plain and angle forms, earliest first; unrenamed
        // embeds and non-embed links pass through untouched.
        let body = "![x](attachments/a.png) ![y](<attachments/b.png>) \
                    ![z](attachments/c.png) [w](https://example.com/)";
        assert_eq!(
            rewrite_attachment_embeds(body, &renames),
            "![x](attachments/a-1.png) ![y](attachments/b-1.png) \
             ![z](attachments/c.png) [w](https://example.com/)"
        );
        // A "](" that opens neither form does not hide a
        // later (or overlapping) real opener.
        let body = "[a](other) ]](attachments/a.png) ](x](attachments/b.png)";
        assert_eq!(
            rewrite_attachment_embeds(body, &renames),
            "[a](other) ]](attachments/a-1.png) ](x](attachments/b-1.png)"
        );
        // Unterminated embed: left as-is.
        let body = "![x](attachments/a.png";
        assert_eq!(rewrite_attachment_embeds(body, &renames), body);
        assert_eq!(rewrite_attachment_embeds(body, &[]), body);
    }

    #[test]
    fn remy_2543_enex_new_notebook_at_cap_refuses_existing_fits() {
        // The old preflight counted only notes/attachments,
        // so importing into a brand-new notebook at the
        // notebook cap wrote the resource files, created
        // notebook cap+1, and only failed at save. The
        // post-apply projection refuses before writing
        // anything; naming an existing notebook (case
        // variant) creates nothing and fits at the cap.
        use crate::persist::MAX_NOTEBOOKS;
        let dir = std::env::temp_dir().join(format!("crabby-enex-remy2543-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::new();
        store.create_notebook("Evernote", 0x2f6fed);
        for i in 1..MAX_NOTEBOOKS {
            store.create_notebook(&format!("nb{i}"), 0);
        }
        assert_eq!(store.notebooks.len(), MAX_NOTEBOOKS);
        let err = import_enex_to_dir(
            &mut store,
            &sample_enex(),
            Some("Brand New"),
            &dir,
            1_800_000_000,
        )
        .unwrap_err();
        assert!(matches!(err, EnexError::TooLarge(_)), "{err}");
        assert!(err.to_string().contains("notebooks"), "{err}");
        assert!(store.notes.is_empty(), "nothing imported");
        assert_eq!(store.notebooks.len(), MAX_NOTEBOOKS);
        assert!(!dir.join("map.png").exists(), "no resource written");

        let report = import_enex_to_dir(
            &mut store,
            &sample_enex(),
            Some("evernote"),
            &dir,
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(report.note_ids.len(), 2);
        assert_eq!(report.resources_written, 1);
        assert_eq!(store.notebooks.len(), MAX_NOTEBOOKS, "existing reused");
        assert!(dir.join("map.png").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dom_text_events_capped_and_coalesced() {
        // Adjacent text split by a comment is one DOM child.
        let root = parse_dom("<r>a<!--x-->b</r>").unwrap();
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.text(), "ab");
        // Comment+text flood past the text-event cap is
        // refused instead of building millions of children.
        let flood = format!("<r>{}</r>", "<!---->a".repeat(MAX_XML_TEXT_EVENTS / 2 + 1));
        assert!(matches!(parse_dom(&flood), Err(EnexError::TooLarge(_))));
        // Over-long link targets / source URLs are dropped
        // before copying, benign ones kept.
        assert!(safe_link_target("https://example.com/x").is_some());
        let huge = format!("https://example.com/{}", "a".repeat(8192));
        assert!(safe_link_target(&huge).is_none());
    }
}
