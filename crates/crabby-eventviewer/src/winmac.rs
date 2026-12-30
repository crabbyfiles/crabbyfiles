//! Windows Event Log (wevtapi) + macOS unified log (`log show`)
//! backends.
//!
//! Windows reads channels through direct FFI declarations against
//! `wevtapi` (`EvtQuery` / `EvtNext` / `EvtRender` with
//! `EvtRenderEventXml`; no crates, no C compiled) and parses the
//! rendered event XML. Note: `EvtRenderEventXml` yields the structured
//! `<Event>` document, not the localized human message (that needs a
//! publisher-metadata render), so the message is assembled from
//! `<RenderingInfo><Message>` when present, else the `<EventData>`
//! fields — the raw XML is always kept in `Event::raw`.
//!
//! macOS runs `log show --style ndjson --last 10m` with an argument
//! vector and parses the JSON lines.
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and parser-tested on Linux, but **not yet
//! run on real Windows/macOS hardware**. The Security channel and
//! parts of the unified log need elevation/privacy approval; those
//! failures surface as errors, never as an empty-but-fine list.

use crate::{Event, Level};

// ---------- time helpers ----------

/// Days since 1970-01-01 for a civil date (Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y.clamp(0, 9999);
    let m = m.clamp(1, 12);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    let d = d.clamp(1, dim);
    foundation::time::days_from_civil(y, m, d)
}

/// Parse an ISO-8601-ish timestamp ("2026-12-15T21:33:33.1234567Z",
/// "2026-12-15 21:33:33.123456-0800") to epoch seconds. An explicit
/// offset is required: a naive value (or `-00:00`, ISO's "offset
/// unknown" spelling) has no known epoch and is never dressed up
/// as UTC. Pre-1970 / post-9999 epochs are likewise `None`.
pub fn parse_iso8601_epoch(s: &str) -> Option<i64> {
    // No trim repair: padded values are not exporter output.
    if s.len() < 19 || s.len() > 64 || !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        let f = s.get(a..z)?;
        if !f.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        f.parse().ok()
    };
    let y = num(0, 4)?;
    let mo = num(5, 7)? as u32;
    let d = num(8, 10)? as u32;
    let h = num(11, 13)?;
    let mi = num(14, 16)?;
    let sec = num(17, 19)?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if d == 0 || d > dim {
        return None;
    }
    let mut epoch = days_from_civil(y, mo, d)
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + sec)?;
    // Tail grammar, exactly: ["." digits] ("Z" | ("+"|"-") HH [":"] MM | "")
    let mut tail = &s[19..];
    if let Some(frac) = tail.strip_prefix('.') {
        let digits = frac.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        tail = &frac[digits..];
    }
    if tail.is_empty() {
        // Naive timestamp: offset unknown, do not invent UTC.
        return None;
    }
    if tail == "Z" {
        return (0..=253_402_300_799).contains(&epoch).then_some(epoch);
    }
    let (sign, off) = tail.split_at(1);
    if sign != "+" && sign != "-" {
        return None;
    }
    let (oh, om) = if off.len() == 5 && off.as_bytes()[2] == b':' {
        (off.get(0..2)?, off.get(3..5)?)
    } else if off.len() == 4 {
        (off.get(0..2)?, off.get(2..4)?)
    } else {
        return None;
    };
    if !oh.bytes().chain(om.bytes()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let oh: i64 = oh.parse().ok()?;
    let om: i64 = om.parse().ok()?;
    // Real UTC offsets run -12:00..=+14:00; -00:00 means the
    // offset is unknown, not that it is zero.
    if (sign == "-" && oh == 0 && om == 0)
        || om > 59
        || (sign == "+" && (oh > 14 || (oh == 14 && om > 0)))
        || (sign == "-" && (oh > 12 || (oh == 12 && om > 0)))
    {
        return None;
    }
    let delta = oh * 3600 + om * 60;
    epoch = if sign == "+" {
        epoch.checked_sub(delta)?
    } else {
        epoch.checked_add(delta)?
    };
    (0..=253_402_300_799).contains(&epoch).then_some(epoch)
}

// ---------- Windows event XML parser ----------

fn xml_bad_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || c.is_control() && !matches!(c, '\t' | '\n' | '\r')
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{110bd}' | '\u{110cd}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}' | '\u{fffe}' | '\u{ffff}')
}

pub fn xml_unescape(s: &str) -> String {
    fn push_sanitized(out: &mut String, text: &str) {
        // Literal format/bidi/control chars are sanitized exactly
        // like entity-decoded ones; only the encoding differs.
        for c in text.chars() {
            out.push(if xml_bad_char(c) { '\u{fffd}' } else { c });
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        push_sanitized(&mut out, &rest[..at]);
        // An entity is short and contains no whitespace/markup;
        // anything else is literal text, not a far-away ';' match.
        // Windowed search only: scanning to a far-away ';' for
        // every '&' made unescaping quadratic on '&'-dense text.
        let window_end = (at + 33).min(rest.len());
        let semi = rest.as_bytes()[at..window_end]
            .iter()
            .position(|&b| b == b';')
            .filter(|&e| {
                e <= 32
                    && rest[at + 1..at + e]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '#')
            });
        let Some(end) = semi else {
            out.push('&');
            rest = &rest[at + 1..];
            continue;
        };
        let entity = &rest[at + 1..at + end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                match u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|c| !xml_bad_char(*c))
                {
                    Some(c) => out.push(c),
                    None => out.push('\u{fffd}'),
                }
            }
            _ if entity.starts_with('#') => {
                match entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|c| !xml_bad_char(*c))
                {
                    Some(c) => out.push(c),
                    None => out.push('\u{fffd}'),
                }
            }
            // Unknown entities are malformed XML, not literal text.
            _ => out.push('\u{fffd}'),
        }
        rest = &rest[at + end + 1..];
    }
    push_sanitized(&mut out, rest);
    out
}

/// Cap + sanitize an untrusted field for display/export.
/// Control/ESC/bidi/format chars become U+FFFD (via the crate
/// sanitizer); single-line fields also lose CR/LF/TAB so a value
/// cannot forge extra log lines. Truncation is marked with `…`,
/// never silent, and the result is at most `max_chars` chars.
fn cap_sanitize(text: &str, max_chars: usize, single_line: bool) -> String {
    cap_sanitize_marker(text, max_chars, single_line, "…")
}

fn cap_sanitize_marker(text: &str, max_chars: usize, single_line: bool, marker: &str) -> String {
    if max_chars == 0 {
        return String::new();
    }
    // One extra char of headroom detects truncation.
    let cleaned = crate::sanitize_log_text(text, max_chars + 1);
    let cleaned: String = if single_line {
        cleaned
            .chars()
            .map(|c| {
                if matches!(c, '\n' | '\t' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect()
    } else {
        cleaned
    };
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let marker_chars = marker.chars().count().min(max_chars);
    let keep = max_chars - marker_chars;
    let mut out: String = cleaned.chars().take(keep).collect();
    out.extend(marker.chars().take(marker_chars));
    out
}

/// Identity text (provider/channel/field name) exactly as a real
/// exporter writes it: unpadded, with at least one visible char,
/// and no control/format/replacement chars. A format-only or
/// newline-bearing value must not be laundered by sanitizing into
/// a plausible-looking identity (`\u{200b}` -> `\u{fffd}`,
/// `"Real\nSpoof"` -> `"Real Spoof"`); it is unknown instead.
/// Only the plain space may appear as whitespace.
fn clean_identity(v: &str) -> bool {
    !v.is_empty()
        && v.trim() == v
        && v.chars().any(|c| c != ' ')
        && v.chars().all(|c| {
            c == ' '
                || (!c.is_whitespace() && !c.is_control() && !xml_bad_char(c) && c != '\u{fffd}')
        })
}

/// One element found by the structural XML scanner below.
struct XmlElem {
    name: String,
    /// (attribute name, raw still-escaped value) in document order.
    attrs: Vec<(String, String)>,
    parent: Option<usize>,
    /// Byte range of the inner content (between `>` and `</name>`).
    inner: (usize, usize),
    self_closing: bool,
}

impl XmlElem {
    /// Attribute value, unescaped. A duplicate attribute poisons
    /// the value: neither occurrence is trusted.
    fn attr(&self, name: &str) -> Option<String> {
        let mut found: Option<&str> = None;
        for (k, v) in &self.attrs {
            if k == name {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
        found.map(xml_unescape)
    }
}

/// Structural scan of one XML document: exactly one root element
/// spanning the whole input, balanced tags, quote-aware attribute
/// values. Comments and CDATA are recognised as non-markup, so a
/// `<Provider>` spelled inside a comment, CDATA section, attribute
/// value or `UserData` payload never counts as an identity
/// element. DOCTYPE / processing instructions / spliced second
/// roots / mismatched closes reject the document outright:
/// `EvtRenderEventXml` emits one plain `<Event>` document, and
/// anything else is not repaired into an event.
fn scan_xml(xml: &str) -> Option<Vec<XmlElem>> {
    const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
    const MAX_XML_ELEMS: usize = 65_536;
    const MAX_XML_DEPTH: usize = 64;
    if xml.len() > MAX_XML_BYTES || xml.is_empty() {
        return None;
    }
    let bytes = xml.as_bytes();
    let mut elems: Vec<XmlElem> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut root_seen = false;
    let mut i = 0usize;
    let name_ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':');
    while i < bytes.len() {
        if bytes[i] != b'<' {
            // Text run up to the next markup. Non-whitespace text
            // outside the root is spliced junk, not a document.
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            if stack.is_empty() && !xml[start..i].trim().is_empty() {
                return None;
            }
            // "]]>" is only legal as a CDATA terminator.
            if xml[start..i].contains("]]>") {
                return None;
            }
            continue;
        }
        if xml[i..].starts_with("<!--") {
            let end = xml[i + 4..].find("-->")? + i + 4;
            // "--" inside a comment (or a trailing "-") is not
            // well-formed XML, however the terminator is spelled.
            let body = &xml[i + 4..end];
            if body.contains("--") || body.ends_with('-') {
                return None;
            }
            i = end + 3;
            continue;
        }
        if xml[i..].starts_with("<![CDATA[") {
            if stack.is_empty() {
                return None;
            }
            let end = xml[i + 9..].find("]]>")? + i + 9;
            i = end + 3;
            continue;
        }
        if xml[i..].starts_with("<!") || xml[i..].starts_with("<?") {
            return None;
        }
        if xml[i..].starts_with("</") {
            let mut j = i + 2;
            let name_start = j;
            while j < bytes.len() && name_ok(bytes[j]) {
                j += 1;
            }
            if j == name_start {
                return None;
            }
            let name = &xml[name_start..j];
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] != b'>' {
                return None;
            }
            let open_idx = stack.pop()?;
            if elems[open_idx].name != name {
                return None;
            }
            elems[open_idx].inner.1 = i;
            i = j + 1;
            continue;
        }
        // Opening / self-closing tag.
        let mut j = i + 1;
        let name_start = j;
        while j < bytes.len() && name_ok(bytes[j]) {
            j += 1;
        }
        if j == name_start
            || j - name_start > 256
            || !(bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_')
        {
            return None;
        }
        let name = xml[name_start..j].to_string();
        let mut attrs: Vec<(String, String)> = Vec::new();
        let self_closing;
        loop {
            let ws_start = j;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            let had_ws = j > ws_start;
            if j >= bytes.len() {
                return None;
            }
            if bytes[j] == b'>' {
                self_closing = false;
                j += 1;
                break;
            }
            if bytes[j] == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'>' {
                self_closing = true;
                j += 2;
                break;
            }
            // Attribute: name = quoted value, tokenized so an
            // XName= never supplies Name= and a quoted '>' or
            // '<Provider>' inside the value is not markup.
            // Attributes are whitespace-separated and start like
            // element names: `Name='A'Guid='x'` / `1Name=` are
            // not exporter output, not a tag to repair.
            if !had_ws {
                return None;
            }
            let attr_start = j;
            while j < bytes.len() && name_ok(bytes[j]) {
                j += 1;
            }
            if j == attr_start
                || !(bytes[attr_start].is_ascii_alphabetic() || bytes[attr_start] == b'_')
            {
                return None;
            }
            let attr_name = xml[attr_start..j].to_string();
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] != b'=' {
                return None;
            }
            j += 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j >= bytes.len() || !matches!(bytes[j], b'\'' | b'"') {
                return None;
            }
            let quote = bytes[j];
            j += 1;
            let value_start = j;
            // A '<' inside a quoted value is value text, never
            // markup (identity spelled there must not count).
            while j < bytes.len() && bytes[j] != quote {
                j += 1;
            }
            if j >= bytes.len() {
                return None;
            }
            if attrs.len() >= 64 || attr_name.len() > 256 || j - value_start > 65_536 {
                return None;
            }
            attrs.push((attr_name, xml[value_start..j].to_string()));
            j += 1;
        }
        if elems.len() >= MAX_XML_ELEMS || stack.len() >= MAX_XML_DEPTH {
            return None;
        }
        let parent = stack.last().copied();
        if parent.is_none() {
            // Exactly one root, starting at byte 0.
            if root_seen || i != 0 {
                return None;
            }
            root_seen = true;
        }
        elems.push(XmlElem {
            name,
            attrs,
            parent,
            inner: (j, j),
            self_closing,
        });
        let idx = elems.len() - 1;
        if !self_closing {
            stack.push(idx);
        }
        i = j;
    }
    if !stack.is_empty() || !root_seen {
        return None;
    }
    // The root must end exactly at the end of input (a spliced
    // trailing document/comment/text already failed above, but a
    // self-closing root or trailing whitespace is not an
    // EvtRender document either).
    if elems[0].self_closing || !xml.ends_with(&format!("</{}>", elems[0].name)) {
        return None;
    }
    Some(elems)
}

/// Direct children of `parent` named `name`, in document order.
fn xml_children<'a>(elems: &'a [XmlElem], parent: usize, name: &str) -> Vec<(usize, &'a XmlElem)> {
    elems
        .iter()
        .enumerate()
        .filter(|(_, e)| e.parent == Some(parent) && e.name == name)
        .collect()
}

/// The singleton direct child named `name`; a duplicate poisons
/// the field (first-wins must not mint identity).
fn xml_singleton<'a>(
    elems: &'a [XmlElem],
    parent: usize,
    name: &str,
) -> Option<(usize, &'a XmlElem)> {
    let kids = xml_children(elems, parent, name);
    (kids.len() == 1).then(|| kids[0])
}

/// Text content of an element with no element children: CDATA
/// sections are literal text, other text is entity-unescaped,
/// comments contribute nothing. `None` when the element wraps
/// nested markup (a spoofing shape for identity/message fields).
fn xml_elem_text(xml: &str, elem: &XmlElem, has_children: bool) -> Option<String> {
    if has_children {
        return None;
    }
    if elem.self_closing {
        return Some(String::new());
    }
    let inner = &xml[elem.inner.0..elem.inner.1];
    let mut out = String::with_capacity(inner.len());
    // Single linear scan: searching for both `<!--` and
    // `<![CDATA[` from the current position on every segment
    // rescanned the tail each time, so comment-dense text
    // (no CDATA anywhere) was quadratic. Whichever opener
    // comes first still owns its content: a `<![CDATA[`
    // spelled inside a comment is comment data, and a
    // `<!--` inside CDATA is literal text.
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut text_start = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if inner[i..].starts_with("<!--") {
            out.push_str(&xml_unescape(&inner[text_start..i]));
            let after = i + 4;
            let end = inner[after..].find("-->")? + after;
            i = end + 3;
            text_start = i;
        } else if inner[i..].starts_with("<![CDATA[") {
            out.push_str(&xml_unescape(&inner[text_start..i]));
            let after = i + 9;
            let end = inner[after..].find("]]>")? + after;
            // CDATA is literal text: entities are NOT decoded
            // (that falsified the message); only bad chars are
            // sanitized.
            out.extend(
                inner[after..end]
                    .chars()
                    .map(|c| if xml_bad_char(c) { '\u{fffd}' } else { c }),
            );
            i = end + 3;
            text_start = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&xml_unescape(&inner[text_start..]));
    Some(out)
}

/// Windows event Level: 0 LogAlways, 1 Critical, 2 Error, 3 Warning,
/// 4 Information, 5 Verbose.
pub fn windows_level(code: u32) -> Level {
    match code {
        4 => Level::Info,
        // 0 LogAlways: severity unknown, not Info.
        0 => Level::Warn,
        1 => Level::Critical,
        2 => Level::Error,
        3 => Level::Warn,
        5 => Level::Debug,
        // Unknown codes are not evidence of "information".
        _ => Level::Warn,
    }
}

/// Parse one `EvtRenderEventXml` document into an [`Event`].
///
/// Identity fields (provider, EventID, level, time, pid, channel)
/// come only from direct children of the singleton `<System>`
/// element. The same tags spelled inside `UserData`/`EventData`
/// payloads, CDATA, comments or attribute values are data, not
/// identity, and never count toward duplicate-singleton
/// poisoning. Every emitted field is capped and sanitized;
/// unknown time uses the `sort_key = -1` sentinel (never a load
/// index masquerading as an epoch).
pub fn parse_windows_event_xml(xml: &str, source_id: &str, id: u64) -> Option<Event> {
    let elems = scan_xml(xml)?;
    if elems[0].name != "Event" {
        return None;
    }
    let mut has_children = vec![false; elems.len()];
    for e in &elems {
        if let Some(parent) = e.parent {
            has_children[parent] = true;
        }
    }
    let text_of = |idx: usize, elem: &XmlElem| xml_elem_text(xml, elem, has_children[idx]);
    // Identity fields: single literal text run only. Comments,
    // CDATA and character references must not mint identity
    // (<EventID>2<!--x-->3</EventID>, &#50;, <![CDATA[1]]>).
    let literal_of = |idx: usize, elem: &XmlElem| -> Option<String> {
        if has_children[idx] || elem.self_closing {
            return None;
        }
        let inner = &xml[elem.inner.0..elem.inner.1];
        if inner.contains('<') || inner.contains('&') {
            return None;
        }
        Some(inner.to_string())
    };
    let literal_attr = |elem: &XmlElem, name: &str| -> Option<String> {
        let mut found: Option<&str> = None;
        for (k, v) in &elem.attrs {
            if k == name {
                if found.is_some() || v.contains('&') {
                    return None;
                }
                found = Some(v);
            }
        }
        found.map(|v| v.to_string())
    };
    // Identity scope: the singleton <System> direct child of the
    // root. No/duplicate System = no identity, honest defaults.
    let system = xml_singleton(&elems, 0, "System").map(|(idx, _)| idx);
    let sys_child = |name: &str| system.and_then(|sys| xml_singleton(&elems, sys, name));

    let provider = sys_child("Provider")
        .and_then(|(_, e)| literal_attr(e, "Name"))
        .filter(|v| clean_identity(v))
        .map(|v| cap_sanitize(&v, 256, true))
        .unwrap_or_else(|| "Windows (unknown provider)".into());
    // EventID/Level are canonical numerals exactly as written:
    // padded, signed, leading-zero or oversized spellings mint no id.
    let canonical_num = |name: &str| {
        sys_child(name)
            .and_then(|(idx, e)| literal_of(idx, e))
            .filter(|v| {
                !v.is_empty()
                    && v.bytes().all(|c| c.is_ascii_digit())
                    && !(v.len() > 1 && v.starts_with('0'))
                    && v.parse::<u32>().is_ok()
            })
    };
    let event_id = canonical_num("EventID").unwrap_or_default();
    let level = canonical_num("Level")
        .and_then(|v| v.parse::<u32>().ok())
        .map(windows_level)
        .unwrap_or(Level::Warn);
    let time_raw = sys_child("TimeCreated")
        .and_then(|(_, e)| literal_attr(e, "SystemTime"))
        .unwrap_or_default();
    let epoch = parse_iso8601_epoch(&time_raw);
    let pid = sys_child("Execution")
        .and_then(|(_, e)| literal_attr(e, "ProcessID"))
        .and_then(|v| crate::canonical_pid(&v));
    // No trim repair: a padded/control-bearing channel is not
    // canonical exporter output and mints no channel identity.
    let channel = sys_child("Channel")
        .and_then(|(idx, e)| literal_of(idx, e))
        .filter(|v| clean_identity(v))
        .map(|v| cap_sanitize(&v, 256, true))
        .unwrap_or_default();

    // Message: RenderingInfo/Message (direct children only) when
    // the publisher supplied it, else the EventData/UserData
    // <Data> fields joined, else a structural summary.
    let rendering_count = xml_children(&elems, 0, "RenderingInfo").len();
    let container_count = elems
        .iter()
        .filter(|e| e.parent == Some(0) && matches!(e.name.as_str(), "EventData" | "UserData"))
        .count();
    let ambiguous = rendering_count > 1
        || container_count > 1
        || xml_singleton(&elems, 0, "RenderingInfo")
            .is_some_and(|(ri, _)| xml_children(&elems, ri, "Message").len() > 1);
    // A present-but-unusable Message (nested markup / empty) that
    // falls back to EventData is disclosed, not silently swapped.
    let rendering_unusable = !ambiguous
        && xml_singleton(&elems, 0, "RenderingInfo").is_some_and(|(ri, _)| {
            xml_singleton(&elems, ri, "Message")
                .is_some_and(|(idx, e)| text_of(idx, e).is_none_or(|m| m.trim().is_empty()))
        });
    let rendering_message = if ambiguous {
        Some("\u{2026}(ambiguous duplicate RenderingInfo/EventData/UserData refused)".to_string())
    } else {
        xml_singleton(&elems, 0, "RenderingInfo")
            .and_then(|(ri, _)| xml_singleton(&elems, ri, "Message"))
            .and_then(|(idx, e)| text_of(idx, e))
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
    };
    let message = rendering_message
        .or_else(|| {
            const MAX_DATA_FIELDS: usize = 12;
            let mut fields: Vec<String> = Vec::new();
            let mut omitted = 0usize;
            let mut nested = 0usize;
            let containers = elems
                .iter()
                .filter(|e| {
                    e.parent == Some(0) && matches!(e.name.as_str(), "EventData" | "UserData")
                })
                .count();
            if containers > 1 {
                // Duplicate data containers are spliced identity:
                // refuse the payload rather than merging blocks.
                fields.push("\u{2026}(duplicate EventData/UserData containers refused)".into());
            }
            // Single pass over elements: rescanning all elems
            // per container was quadratic on many-container docs.
            for (di, data) in elems.iter().enumerate() {
                if containers > 1 {
                    break;
                }
                if data.name != "Data" {
                    continue;
                }
                let Some(ci) = data.parent else { continue };
                let container = &elems[ci];
                if container.parent != Some(0)
                    || !matches!(container.name.as_str(), "EventData" | "UserData")
                {
                    continue;
                }
                {
                    let Some(raw_value) = text_of(di, data) else {
                        nested += 1;
                        continue;
                    };
                    let value = raw_value.trim();
                    if value.is_empty() {
                        continue;
                    }
                    if fields.len() >= MAX_DATA_FIELDS {
                        omitted += 1;
                        continue;
                    }
                    // Values are always quoted (spaces/equals in a
                    // value cannot forge extra fields) and capped
                    // with a truncation marker.
                    let value = cap_sanitize(value, 1024, false)
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('\n', "\\n")
                        .replace('\t', "\\t");
                    let name = data
                        .attr("Name")
                        .filter(|n| clean_identity(n))
                        .map(|n| cap_sanitize(&n, 128, true));
                    fields.push(match name {
                        Some(n)
                            if n.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                            }) =>
                        {
                            format!("{n}=\"{value}\"")
                        }
                        Some(n) => format!(
                            "\"{}\"=\"{value}\"",
                            n.replace('\\', "\\\\").replace('"', "\\\"")
                        ),
                        None => format!("\"{value}\""),
                    });
                }
            }
            if rendering_unusable {
                fields.push("\u{2026}(RenderingInfo Message unrendered)".into());
            }
            if nested > 0 {
                fields.push(format!(
                    "\u{2026}({nested} nested Data value(s) unrendered)"
                ));
            }
            // Provider-defined payloads are disclosed, not
            // silently lost: non-Data UserData/EventData children
            // and unknown root payload elements (DebugData &c.).
            // Names past the first 8 are counted, not dropped.
            let disclose = |label: &str, names: Vec<String>, total: usize| {
                if total == 0 {
                    None
                } else if total > names.len() {
                    Some(format!(
                        "\u{2026}(unrendered {label} payload: {}, +{} more)",
                        names.join(", "),
                        total - names.len()
                    ))
                } else {
                    Some(format!(
                        "\u{2026}(unrendered {label} payload: {})",
                        names.join(", ")
                    ))
                }
            };
            for (label, pred) in [("UserData", 0u8), ("EventData", 1u8), ("root", 2u8)] {
                let mut names: Vec<String> = Vec::new();
                let mut total = 0usize;
                for e in &elems {
                    let hit = match pred {
                        0 => {
                            e.parent.is_some_and(|pi| {
                                elems[pi].parent == Some(0) && elems[pi].name == "UserData"
                            }) && e.name != "Data"
                        }
                        1 => {
                            e.parent.is_some_and(|pi| {
                                elems[pi].parent == Some(0) && elems[pi].name == "EventData"
                            }) && e.name != "Data"
                        }
                        _ => {
                            e.parent == Some(0)
                                && !matches!(
                                    e.name.as_str(),
                                    "System" | "RenderingInfo" | "EventData" | "UserData"
                                )
                        }
                    };
                    if hit {
                        total += 1;
                        if names.len() < 8 {
                            names.push(cap_sanitize(&e.name, 64, true));
                        }
                    }
                }
                if let Some(note) = disclose(label, names, total) {
                    fields.push(note);
                }
            }
            if omitted > 0 {
                fields.push(format!("…(+{omitted} more fields)"));
            }
            (!fields.is_empty()).then(|| fields.join(" "))
        })
        .unwrap_or_else(|| {
            format!(
                "Event {event_id} from {provider}{}",
                if channel.is_empty() {
                    String::new()
                } else {
                    format!(" ({channel})")
                }
            )
        });
    let message = if event_id.is_empty() {
        message
    } else {
        format!("[{event_id}] {message}")
    };
    Some(Event {
        id,
        time: match epoch {
            Some(e) => crate::format_epoch_utc(e),
            None => cap_sanitize(&time_raw, 128, true),
        },
        sort_key: epoch.unwrap_or(-1),
        level,
        source: cap_sanitize(source_id, 256, true),
        provider,
        pid,
        message: cap_sanitize(&message, crate::MAX_EVENT_MESSAGE_CHARS, false),
        raw: cap_sanitize_marker(xml, crate::MAX_EVENT_RAW_CHARS, false, "\n…[truncated]"),
    })
}

// ---------- macOS unified log parser ----------

/// `log show` messageType -> Level. Values seen in ndjson:
/// "Default", "Info", "Debug", "Error", "Fault".
pub fn mac_log_level(message_type: &str) -> Level {
    match message_type {
        "Fault" => Level::Critical,
        "Error" => Level::Error,
        "Debug" => Level::Debug,
        "Default" | "Info" => Level::Info,
        // Unknown/case-variant types are not evidence of "info".
        _ => Level::Warn,
    }
}

/// Parse `log show --style ndjson` output (one JSON object per line).
/// Reuses the crate's minimal JSON field extraction.
///
/// Bounded by a ring buffer: at most 20,000 events are retained
/// and they are the *newest* ones (the tail of the stream), not
/// the oldest 20,000 with the recent past silently dropped.
/// A missing/unknown `messageType` is `Warn`, never inferred from
/// message keywords. Unknown time uses `sort_key = -1`.
pub fn parse_mac_log_ndjson(text: &str, source_id: &str) -> Vec<Event> {
    parse_mac_log_ndjson_report(text, source_id).events
}

/// Mac parse result with dropped-data accounting: callers can
/// distinguish a complete parse from a truncated one.
#[derive(Clone, Default, PartialEq)]
pub struct MacParseReport {
    pub events: Vec<Event>,
    pub malformed_lines: usize,
    pub oversized_lines: usize,
    pub empty_message_lines: usize,
    pub ring_dropped: usize,
    pub input_truncated: bool,
}

/// Debug must not echo log content: events carry message/raw
/// text (which may hold secrets), so only counts are shown.
impl std::fmt::Debug for MacParseReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacParseReport")
            .field("events", &format_args!("<{} events>", self.events.len()))
            .field("malformed_lines", &self.malformed_lines)
            .field("oversized_lines", &self.oversized_lines)
            .field("empty_message_lines", &self.empty_message_lines)
            .field("ring_dropped", &self.ring_dropped)
            .field("input_truncated", &self.input_truncated)
            .finish()
    }
}

pub fn parse_mac_log_ndjson_report(text: &str, source_id: &str) -> MacParseReport {
    const MAX_MAC_EVENTS: usize = 20_000;
    const MAX_MAC_LINES: usize = 1_000_000;
    let mut report = MacParseReport::default();
    let mut out: std::collections::VecDeque<Event> =
        std::collections::VecDeque::with_capacity(MAX_MAC_EVENTS.min(1024));
    // split, not lines(): lines() strips a trailing CR and would
    // repair CRLF input into canonical ndjson `log show` never
    // emits; a CR-terminated line is malformed, counted below.
    for (line_no, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            // Includes the split artifact after a final newline.
            continue;
        }
        if line_no >= MAX_MAC_LINES {
            report.input_truncated = true;
            break;
        }
        if line.len() > 1_048_576 {
            report.oversized_lines += 1;
            continue;
        }
        if !line.starts_with('{') || !line.ends_with('}') {
            report.malformed_lines += 1;
            continue;
        }
        // One scan for every field.
        let Some(fields) = crate::json_fields_text(
            line,
            &[
                "eventMessage",
                "messageType",
                "timestamp",
                "subsystem",
                "process",
                "processID",
            ],
        ) else {
            report.malformed_lines += 1;
            continue;
        };
        let mut fields = fields.into_iter();
        let message = fields
            .next()
            .flatten()
            .and_then(|(v, is_str)| is_str.then_some(v));
        let Some(message) = message else {
            report.empty_message_lines += 1;
            continue;
        };
        let message = cap_sanitize(&message, crate::MAX_EVENT_MESSAGE_CHARS, false);
        if message.trim().is_empty() {
            report.empty_message_lines += 1;
            continue;
        }
        let message_type = fields
            .next()
            .flatten()
            .and_then(|(v, is_str)| is_str.then_some(v))
            .unwrap_or_default();
        let timestamp = fields
            .next()
            .flatten()
            .and_then(|(v, is_str)| is_str.then_some(v))
            .unwrap_or_default();
        let epoch = parse_iso8601_epoch(&timestamp);
        let subsystem = fields
            .next()
            .flatten()
            .and_then(|(v, is_str)| is_str.then_some(v));
        let process = fields
            .next()
            .flatten()
            .and_then(|(v, is_str)| is_str.then_some(v));
        // Padded / format-bearing subsystem or process mints no
        // provider identity (JSON decoding already turned format
        // chars into U+FFFD, which clean_identity rejects).
        let provider = subsystem
            .filter(|s| clean_identity(s))
            .or_else(|| process.filter(|s| clean_identity(s)))
            .unwrap_or_else(|| "macOS (unknown provider)".into());
        let pid = fields
            .next()
            .flatten()
            .and_then(|(v, _)| crate::canonical_pid(&v));
        if out.len() >= MAX_MAC_EVENTS {
            out.pop_front();
            report.ring_dropped += 1;
        }
        out.push_back(Event {
            id: 0,
            time: match epoch {
                Some(e) => crate::format_epoch_utc(e),
                None => cap_sanitize(&timestamp, 128, true),
            },
            sort_key: epoch.unwrap_or(-1),
            level: mac_log_level(&message_type),
            source: cap_sanitize(source_id, 256, true),
            provider: cap_sanitize(&provider, 256, true),
            pid,
            message,
            raw: cap_sanitize_marker(
                line,
                crate::MAX_EVENT_RAW_CHARS,
                false,
                "\n\u{2026}[truncated]",
            ),
        });
    }
    report.events = out.into_iter().collect();
    for (i, e) in report.events.iter_mut().enumerate() {
        e.id = i as u64;
    }
    report
}

// ---------- execution ----------

#[cfg(target_os = "macos")]
pub(crate) fn load_mac_unified(limit: usize) -> Result<Vec<Event>, String> {
    if limit == 0 || limit > 20_000 {
        return Err("invalid macOS unified log limit".into());
    }
    // `log show` has no count limit; bound by time window and keep
    // the newest `limit`. 10 minutes of unified log is already a lot.
    let out = crate::run_bounded_cmd(
        "log",
        &["show", "--style", "ndjson", "--last", "10m", "--info"],
        std::time::Duration::from_secs(30),
        16 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run log: {e}"))?;
    if out.timed_out {
        return Err("log show timed out after 30s".into());
    }
    if out.truncated {
        return Err("log show output truncated at capture cap; refusing partial log".into());
    }
    if !out.status.success() {
        let err = cap_sanitize(String::from_utf8_lossy(&out.stderr).trim(), 512, true);
        return Err(if err.is_empty() {
            format!("log show exited with {}", out.status)
        } else {
            format!("log show: {err}")
        });
    }
    // Lossy UTF-8 would mint events from corrupted bytes; and a
    // parse with malformed/oversized/truncated lines is a partial
    // log, refused like the Windows partial scan, never shown as
    // a complete-but-shorter list.
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| "log show output was not valid UTF-8; refusing partial log".to_string())?;
    let report = parse_mac_log_ndjson_report(text, "mac:unified");
    if report.malformed_lines > 0 || report.oversized_lines > 0 || report.input_truncated {
        return Err(format!(
            "log show output incomplete ({} malformed, {} oversized{}); refusing partial log",
            report.malformed_lines,
            report.oversized_lines,
            if report.input_truncated {
                ", input truncated"
            } else {
                ""
            }
        ));
    }
    let mut events = report.events;
    if events.len() > limit {
        events.drain(..events.len() - limit);
        for (i, e) in events.iter_mut().enumerate() {
            e.id = i as u64;
        }
    }
    Ok(events)
}

#[cfg(windows)]
mod ffi {
    pub type EvtHandle = isize;
    pub const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
    pub const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
    pub const EVT_RENDER_EVENT_XML: u32 = 1;
    pub const ERROR_NO_MORE_ITEMS: u32 = 259;
    pub const ERROR_ACCESS_DENIED: u32 = 5;

    #[link(name = "wevtapi")]
    extern "system" {
        pub fn EvtQuery(
            session: EvtHandle,
            path: *const u16,
            query: *const u16,
            flags: u32,
        ) -> EvtHandle;
        pub fn EvtNext(
            result_set: EvtHandle,
            event_array_size: u32,
            event_array: *mut EvtHandle,
            timeout: u32,
            flags: u32,
            returned: *mut u32,
        ) -> i32;
        pub fn EvtRender(
            context: EvtHandle,
            fragment: EvtHandle,
            flags: u32,
            buffer_size: u32,
            buffer: *mut u8,
            buffer_used: *mut u32,
            property_count: *mut u32,
        ) -> i32;
        pub fn EvtClose(object: EvtHandle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
struct EvtGuard(ffi::EvtHandle);

#[cfg(windows)]
impl Drop for EvtGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { ffi::EvtClose(self.0) };
        }
    }
}

#[cfg(windows)]
fn render_event_xml(event: ffi::EvtHandle) -> Option<String> {
    let mut used: u32 = 0;
    let mut props: u32 = 0;
    unsafe {
        ffi::EvtRender(
            0,
            event,
            ffi::EVT_RENDER_EVENT_XML,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut props,
        );
    }
    if used == 0 || used > 4_194_304 {
        return None;
    }
    let mut buf = vec![0u8; used as usize];
    let ok = unsafe {
        ffi::EvtRender(
            0,
            event,
            ffi::EVT_RENDER_EVENT_XML,
            used,
            buf.as_mut_ptr(),
            &mut used,
            &mut props,
        )
    };
    if ok == 0 {
        return None;
    }
    // The second render must fit the buffer it was sized for,
    // be whole UTF-16 units, and hold at most one trailing NUL:
    // truncating at an interior NUL or lossy-replacing unpaired
    // surrogates would mint an event from corrupted bytes.
    if used as usize > buf.len() || used % 2 != 0 {
        return None;
    }
    let wide: Vec<u16> = buf[..used as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let wide = match wide.split_last() {
        Some((&0, rest)) => rest,
        _ => &wide[..],
    };
    if wide.contains(&0) {
        return None;
    }
    String::from_utf16(wide).ok()
}

/// Read the newest `limit` events from a channel, oldest first.
#[cfg(windows)]
pub(crate) fn load_windows_channel(channel: &str, limit: usize) -> Result<Vec<Event>, String> {
    // Embedded NUL would truncate the channel actually queried
    // while errors retained the full misleading string.
    if channel.is_empty()
        || channel.len() > 256
        || channel
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof_char(c))
        || limit == 0
        || limit > 20_000
    {
        return Err("invalid Windows event channel or limit".into());
    }
    let channel_display = cap_sanitize(channel, 256, true);
    let path = wide(channel);
    let query = wide("*");
    let result_set = unsafe {
        ffi::EvtQuery(
            0,
            path.as_ptr(),
            query.as_ptr(),
            ffi::EVT_QUERY_CHANNEL_PATH | ffi::EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if result_set == 0 {
        let code = unsafe { ffi::GetLastError() };
        return Err(if code == ffi::ERROR_ACCESS_DENIED {
            format!(
                "EvtQuery({channel_display}): access denied (Win32 error 5). \
                 The {channel_display} channel usually needs administrator privileges."
            )
        } else {
            format!("EvtQuery({channel_display}) failed (Win32 error {code})")
        });
    }
    let _guard = EvtGuard(result_set);
    let source_id = format!("win:{channel}");
    let mut newest_first: Vec<Event> = Vec::new();
    let mut scanned = 0usize;
    let mut incomplete = false;
    let mut retained_bytes = 0usize;
    while newest_first.len() < limit {
        // Unrenderable/unparseable events must not scan the
        // whole channel looking for `limit` good ones.
        if scanned > limit.saturating_mul(4).saturating_add(1024) {
            incomplete = true;
            break;
        }
        let want = (limit - newest_first.len()).min(64) as u32;
        let mut handles = vec![0isize; want as usize];
        let mut returned: u32 = 0;
        let ok =
            unsafe { ffi::EvtNext(result_set, want, handles.as_mut_ptr(), 0, 0, &mut returned) };
        if ok == 0 {
            let code = unsafe { ffi::GetLastError() };
            if code == ffi::ERROR_NO_MORE_ITEMS {
                break;
            }
            if newest_first.is_empty() {
                return Err(format!(
                    "EvtNext({channel_display}) failed (Win32 error {code})"
                ));
            }
            incomplete = true;
            break;
        }
        // Unchecked FFI count must not panic the slice, and
        // duplicate/zero handles must not double-close.
        if returned > want {
            return Err(format!(
                "EvtNext({channel_display}) returned {returned} handles for {want} requested"
            ));
        }
        let mut seen_handles = std::collections::HashSet::new();
        scanned = scanned.saturating_add(returned as usize);
        for &handle in &handles[..returned as usize] {
            if handle == 0 || !seen_handles.insert(handle) {
                incomplete = true;
                continue;
            }
            let _event_guard = EvtGuard(handle);
            match render_event_xml(handle)
                .and_then(|xml| parse_windows_event_xml(&xml, &source_id, 0))
            {
                Some(ev) => {
                    retained_bytes =
                        retained_bytes.saturating_add(ev.message.len() + ev.raw.len() + 256);
                    if retained_bytes > 64 * 1024 * 1024 {
                        incomplete = true;
                        break;
                    }
                    newest_first.push(ev);
                }
                None => incomplete = true,
            }
        }
        if returned == 0 {
            // Success with zero handles is not ERROR_NO_MORE_ITEMS;
            // treating it as end-of-channel would present a
            // partial scan as complete.
            incomplete = true;
        }
        if incomplete {
            break;
        }
    }
    if incomplete {
        return Err(format!("EvtNext({channel_display}) partial scan: unrenderable/truncated events; refusing partial channel"));
    }
    newest_first.reverse();
    for (i, e) in newest_first.iter_mut().enumerate() {
        e.id = i as u64;
    }
    Ok(newest_first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof116_pid_canonical_spellings() {
        for bad in ["+123", "0123", "123 "] {
            let xml = format!(
                "<Event><System><Provider Name=\"P\"/><EventID>1</EventID><Level>4</Level><Execution ProcessID=\"{bad}\"/></System></Event>"
            );
            assert_eq!(
                parse_windows_event_xml(&xml, "s", 0).unwrap().pid,
                None,
                "{bad:?}"
            );
            let line = format!(
                "{{\"eventMessage\":\"hi\",\"messageType\":\"Info\",\"processID\":\"{bad}\"}}"
            );
            assert_eq!(parse_mac_log_ndjson(&line, "s")[0].pid, None, "{bad:?}");
        }
        let xml = "<Event><System><Provider Name=\"P\"/><EventID>1</EventID><Level>4</Level><Execution ProcessID=\"123\"/></System></Event>";
        assert_eq!(parse_windows_event_xml(xml, "s", 0).unwrap().pid, Some(123));
        let line = "{\"eventMessage\":\"hi\",\"messageType\":\"Info\",\"processID\":123}";
        assert_eq!(parse_mac_log_ndjson(line, "s")[0].pid, Some(123));
    }

    #[test]
    fn iso8601_parsing() {
        // 2026-12-15T21:33:33Z
        assert_eq!(
            parse_iso8601_epoch("2026-12-15T21:33:33.1234567Z"),
            Some(days_from_civil(2026, 12, 15) * 86_400 + 21 * 3600 + 33 * 60 + 33)
        );
        assert_eq!(parse_iso8601_epoch("1970-01-01T00:00:00Z"), Some(0));
        // -0800 means local is 8h behind UTC.
        assert_eq!(
            parse_iso8601_epoch("1970-01-01 00:00:00.000000-0800"),
            Some(8 * 3600)
        );
        assert_eq!(parse_iso8601_epoch("nope"), None);
    }

    #[test]
    fn windows_event_xml_fixture() {
        let xml = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
<System><Provider Name='Microsoft-Windows-Service Control Manager' Guid='{x}'/>\
<EventID Qualifiers='16384'>7036</EventID><Version>0</Version><Level>4</Level>\
<Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords>\
<TimeCreated SystemTime='2026-12-15T21:33:33.1234567Z'/>\
<EventRecordID>12345</EventRecordID><Correlation/>\
<Execution ProcessID='812' ThreadID='900'/><Channel>System</Channel>\
<Computer>DESKTOP-1</Computer><Security/></System>\
<EventData><Data Name='param1'>Print Spooler</Data>\
<Data Name='param2'>running</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "win:System", 7).unwrap();
        assert_eq!(ev.id, 7);
        assert_eq!(ev.provider, "Microsoft-Windows-Service Control Manager");
        assert_eq!(ev.level, Level::Info);
        assert_eq!(ev.pid, Some(812));
        assert!(ev.message.contains("[7036]"), "{}", ev.message);
        assert!(
            ev.message.contains("param1=\"Print Spooler\""),
            "{}",
            ev.message
        );
        assert_eq!(ev.time, "2026-12-15 21:33:33 UTC");

        // RenderingInfo message wins when present; entities decode.
        let xml2 = "<Event><System><Provider Name='App'/><EventID>1000</EventID>\
<Level>2</Level><TimeCreated SystemTime='2026-12-15T22:00:00Z'/>\
<Channel>Application</Channel></System>\
<RenderingInfo><Message>Faulting &amp; failing &lt;app&gt;</Message></RenderingInfo></Event>";
        let ev2 = parse_windows_event_xml(xml2, "win:Application", 0).unwrap();
        assert_eq!(ev2.level, Level::Error);
        assert!(
            ev2.message.contains("Faulting & failing <app>"),
            "{}",
            ev2.message
        );

        assert!(parse_windows_event_xml("not xml", "win:System", 0).is_none());
        assert_eq!(windows_level(1), Level::Critical);
        assert_eq!(windows_level(3), Level::Warn);
        assert_eq!(windows_level(5), Level::Debug);
    }

    #[test]
    fn mac_ndjson_fixture() {
        let text = "\
{\"timestamp\":\"2026-12-15 21:33:33.123456-0500\",\"messageType\":\"Error\",\"eventMessage\":\"disk write failed\",\"subsystem\":\"com.apple.kernel\",\"process\":\"kernel\",\"processID\":0}
{\"timestamp\":\"2026-12-15 21:34:00.000000-0500\",\"messageType\":\"Info\",\"eventMessage\":\"started \\\"ok\\\"\",\"subsystem\":\"com.example.app\",\"processID\":4242}
not json
";
        let events = parse_mac_log_ndjson(text, "mac:unified");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level, Level::Error);
        assert_eq!(events[0].provider, "com.apple.kernel");
        assert_eq!(events[0].message, "disk write failed");
        assert_eq!(events[1].level, Level::Info);
        assert_eq!(events[1].pid, Some(4242));
        assert!(events[1].sort_key > events[0].sort_key);
        assert_eq!(mac_log_level("Fault"), Level::Critical);
        assert_eq!(mac_log_level("Debug"), Level::Debug);
    }
}

#[cfg(test)]
mod chunk3_iso_tests {
    use super::parse_iso8601_epoch;
    #[test]
    fn iso8601_range_and_overflow_validation() {
        assert!(parse_iso8601_epoch("2026-12-15T21:33:33Z").is_some());
        assert!(parse_iso8601_epoch("2024-02-29T00:00:00Z").is_some());
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T00:60:00Z",
            "1969-12-31T23:59:59Z",
            "9999-12-31T23:59:59+99:99",
            "2026/12/15T21:33:33Z",
            "2026-12-15T21:33:33+123456789",
        ] {
            assert!(parse_iso8601_epoch(bad).is_none(), "{bad}");
        }
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_iso8601_tail_strict() {
        for bad in [
            "2026-12-15T21:33:33junk",
            "2026-12-15T21:33:33.123junkZ",
            "2026-12-15T21:33:33ZZZ",
            "2026-12-15T21:33:33+0a5:00",
            "2026-12-15T21:33:33+05:0",
            "2026-12-15T21:33:33+14:01",
            "2026-12-15T21:33:60Z",
            "2026-12-15T21:33:33+05:00junk",
            "\u{a0}2026-12-15T21:33:33Z",
        ] {
            assert_eq!(parse_iso8601_epoch(bad), None, "{bad}");
        }
        assert!(parse_iso8601_epoch("2026-12-15T21:33:33.123+05:30").is_some());
        assert!(parse_iso8601_epoch("2026-12-15 21:33:33-0800").is_some());
    }
    #[test]
    fn proof55_xml_spoof_and_entities() {
        // Suffix-attr / tag-name spoofs must not supply provider/level.
        let xml = "<Event><System><ProviderEvil Name='Spoof'/><Provider XName='Spoof2' Name='Real'/><EventID>1</EventID><Level>2</Level></System></Event>";
        let ev = parse_windows_event_xml(xml, "win:System", 0).unwrap();
        assert_eq!(ev.provider, "Real");
        assert_eq!(ev.level, Level::Error);
        // Unknown level code must not downgrade to Info.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>99</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().level,
            Level::Warn
        );
        // Numeric entities: control/format dropped to replacement, never raw.
        let out = xml_unescape("a&#0;b&#x202e;c&#xZZ;d");
        assert!(!out.contains('\0') && !out.contains('\u{202e}'), "{out:?}");
        assert!(out.contains('\u{fffd}'), "{out:?}");
    }
    #[test]
    fn proof55_mac_level_unknown_not_info() {
        assert_eq!(mac_log_level("fault"), Level::Warn);
        assert_eq!(mac_log_level("Fault "), Level::Warn);
        assert_eq!(mac_log_level("Info"), Level::Info);
        assert_eq!(mac_log_level("Default"), Level::Info);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_xml_numeric_entity_canonical_format_set() {
        for ent in [
            "&#x34f;",
            "&#x180b;",
            "&#x115f;",
            "&#xfffc;",
            "&#xe0001;",
            "&#x2028;",
        ] {
            let out = xml_unescape(&format!("a{ent}b"));
            assert_eq!(out, "a\u{fffd}b", "{ent} -> {out:?}");
        }
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for hex in [
            "13430", "1343f", "fdd0", "fdef", "fff0", "fff8", "fffe", "ffff", "1fffe", "10ffff",
        ] {
            assert_eq!(xml_unescape(&format!("a&#x{hex};b")), "a\u{fffd}b", "{hex}");
        }
    }
}

#[cfg(test)]
mod proof132_tests {
    use super::*;

    #[test]
    fn proof132_root_and_duplicate_singletons() {
        // <EventEvil>/<EventData> alone is not an EvtRender document.
        for bad in [
            "<EventEvil><System><Level>2</Level></System></EventEvil>",
            "<EventData><Data Name='x'>y</Data></EventData>",
            "<Event><System><Level>2</Level></System>",
            "junk<Event><System><Level>2</Level></System></Event>",
            "<Event><System><Level>2</Level></System></Event>junk",
        ] {
            assert!(parse_windows_event_xml(bad, "s", 0).is_none(), "{bad}");
        }
        // Conflicting duplicate singleton fields poison that field:
        // first-wins must not mint provider/level/pid/time identity.
        let xml = "<Event><System><Provider Name='Real'/><Provider Name='Spoof'/>\
<EventID>1</EventID><Level>4</Level><Level>1</Level>\
<TimeCreated SystemTime='2026-12-15T21:33:33Z'/>\
<TimeCreated SystemTime='1970-01-01T00:00:00Z'/>\
<Execution ProcessID='111'/><Execution ProcessID='222'/>\
<Channel>System</Channel><Channel>Security</Channel></System></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert_eq!(ev.provider, "Windows (unknown provider)");
        assert_eq!(ev.level, Level::Warn);
        assert_eq!(ev.pid, None);
        assert_eq!(ev.time, "");
        assert!(!ev.message.contains("Security"), "{}", ev.message);
        // Duplicate attribute on one tag poisons it too.
        let xml = "<Event><System><Provider Name='Real' Name='Spoof'/>\
<EventID>1</EventID><Level>4</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().provider,
            "Windows (unknown provider)"
        );
    }

    #[test]
    fn proof132_literal_format_unknown_entity_cdata_quoted_gt() {
        // Literal (non-entity) format/bidi chars are sanitized exactly
        // like entity-decoded ones; unknown entities are not verbatim.
        assert_eq!(xml_unescape("a\u{202e}b\u{034f}c"), "a\u{fffd}b\u{fffd}c");
        assert_eq!(xml_unescape("a&nosuchentity;b"), "a\u{fffd}b");
        assert_eq!(xml_unescape("a & b"), "a & b");
        // CDATA message content is text, not markup, still sanitized.
        let xml =
            "<Event><System><Provider Name='A'/><EventID>7</EventID><Level>2</Level></System>\
<RenderingInfo><Message><![CDATA[fault <x> & \u{202e}spoof]]></Message></RenderingInfo></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(
            ev.message.contains("fault <x> & \u{fffd}spoof"),
            "{}",
            ev.message
        );
        // '>' inside a quoted attribute value does not end the tag.
        let xml = "<Event><System><Provider Name='A>B'/><EventID>7</EventID><Level>2</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().provider,
            "A>B"
        );
        // <DataEvil> mints no field; real <Data> still does.
        let xml =
            "<Event><System><Provider Name='A'/><EventID>7</EventID><Level>4</Level></System>\
<EventData><DataEvil Name='x'>spoof</DataEvil><Data Name='y'>real</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(ev.message.contains("y=\"real\""), "{}", ev.message);
        assert!(!ev.message.contains("spoof"), "{}", ev.message);
    }

    #[test]
    fn proof132_event_id_canonical_and_padded_timestamp() {
        for bad_id in ["+7", "007", "7 ", " 7", "7\u{202e}", "4294967296", ""] {
            let xml = format!(
                "<Event><System><Provider Name='A'/><EventID>{bad_id}</EventID><Level>4</Level></System></Event>"
            );
            let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
            assert!(
                !ev.message.contains(&format!("[{bad_id}]")),
                "{bad_id:?} {}",
                ev.message
            );
            assert!(!ev.message.contains('\u{202e}'), "{}", ev.message);
        }
        let xml = "<Event><System><Provider Name='A'/><EventID>0</EventID><Level>4</Level></System></Event>";
        assert!(parse_windows_event_xml(xml, "s", 0)
            .unwrap()
            .message
            .contains("[0]"));
        // Padded timestamps are not canonical exporter output.
        assert_eq!(parse_iso8601_epoch(" 2026-12-15T21:33:33Z"), None);
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33Z "), None);
        assert_eq!(parse_iso8601_epoch("\t2026-12-15T21:33:33Z"), None);
    }

    #[test]
    fn proof132_mac_ndjson_canonical_lines() {
        let good = "{\"timestamp\":\"2026-12-15 21:33:33.123456-0500\",\"messageType\":\"Error\",\"eventMessage\":\"boom\",\"subsystem\":\"com.example\",\"processID\":42}";
        assert_eq!(parse_mac_log_ndjson(good, "s").len(), 1);
        for bad in [
            format!(" {good}"),
            format!("{good} "),
            format!("{good}junk"),
            good.trim_end_matches('}').to_string(),
            format!("{good}\r\r"),
        ] {
            assert!(parse_mac_log_ndjson(&bad, "s").is_empty(), "{bad:?}");
        }
        // A key spelled inside a string value mints nothing: only a
        // real top-level messageType sets the level.
        let spoof =
            "{\"eventMessage\":\"x \\\"messageType\\\":\\\"Fault\\\" y\",\"messageType\":\"Info\"}";
        assert_eq!(parse_mac_log_ndjson(spoof, "s")[0].level, Level::Info);
        let spoof_only = "{\"eventMessage\":\"x \\\"messageType\\\":\\\"Fault\\\" y\"}";
        assert_ne!(
            parse_mac_log_ndjson(spoof_only, "s")[0].level,
            Level::Critical
        );
        // \u-escaped format chars in message/provider are sanitized.
        let fmt = "{\"eventMessage\":\"a\\u202eb\",\"messageType\":\"Info\",\"subsystem\":\"com\\u034f.example\"}";
        let ev = &parse_mac_log_ndjson(fmt, "s")[0];
        assert_eq!(ev.message, "a\u{fffd}b");
        // Format-bearing provider mints no identity (depth-2).
        assert_eq!(ev.provider, "macOS (unknown provider)");
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    #[test]
    fn identity_scoped_to_system_ignoring_payload_comment_cdata_attr() {
        // Provider/Level spelled in UserData, a comment, CDATA and
        // an attribute value are data, not identity, and do not
        // poison the real System singletons by duplication.
        let xml = "<Event note=\"<Provider Name='AttrSpoof'/>\"><System>\
<Provider Name='Real'/><EventID>7</EventID><Level>2</Level>\
<TimeCreated SystemTime='2026-12-15T21:33:33Z'/><Channel>System</Channel></System>\
<!-- <Provider Name='CommentSpoof'/><Level>1</Level> -->\
<UserData><Provider Name='PayloadSpoof'/><Level>1</Level>\
<Data Name='x'><![CDATA[<Provider Name='CdataSpoof'/>]]></Data></UserData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert_eq!(ev.provider, "Real");
        assert_eq!(ev.level, Level::Error);
        // Identity only in UserData mints no identity at all.
        let xml = "<Event><UserData><Provider Name='Spoof'/><Level>1</Level></UserData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert_eq!(ev.provider, "Windows (unknown provider)");
        assert_eq!(ev.level, Level::Warn);
        assert_eq!(ev.sort_key, -1);
    }

    #[test]
    fn spliced_documents_rejected() {
        for bad in [
            "<Event><System/></Event><Event><System/></Event>",
            "<Event><System/></Event><!-- tail -->",
            "<!DOCTYPE Event><Event><System/></Event>",
            "<?xml version='1.0'?><Event><System/></Event>",
            "<Event><System></Event></System>",
            "<Event><System/></Event> ",
            " <Event><System/></Event>",
        ] {
            assert!(parse_windows_event_xml(bad, "s", 0).is_none(), "{bad}");
        }
    }

    #[test]
    fn windows_fields_capped_sanitized_data_quoted() {
        let long_provider = "P".repeat(400);
        let xml = format!(
            "<Event><System><Provider Name='{long_provider}'/><EventID>1</EventID>\
<Level>4</Level><Channel>Chan\nnel\u{1b}[31m</Channel></System></Event>"
        );
        let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
        assert_eq!(ev.provider.chars().count(), 256);
        assert!(ev.provider.ends_with('…'));
        assert!(!ev.message.contains('\n') && !ev.message.contains('\u{1b}'));

        // Data values are quoted, capped with a marker, and
        // fields past the cap are disclosed as omitted.
        let mut data = String::new();
        for i in 0..15 {
            data.push_str(&format!("<Data Name='f{i}'>value {i} = x</Data>"));
        }
        let xml = format!(
            "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System>\
<EventData>{data}</EventData></Event>"
        );
        let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
        assert!(ev.message.contains("f0=\"value 0 = x\""), "{}", ev.message);
        assert!(ev.message.contains("…(+3 more fields)"), "{}", ev.message);

        let big = "x".repeat(70_000);
        let xml = format!(
            "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System>\
<RenderingInfo><Message>{big}</Message></RenderingInfo></Event>"
        );
        let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
        assert!(ev.message.chars().count() <= crate::MAX_EVENT_MESSAGE_CHARS);
        assert!(ev.message.ends_with('…'));
        assert!(ev.raw.chars().count() <= crate::MAX_EVENT_RAW_CHARS);
        assert!(ev.raw.ends_with("[truncated]"));

        // Invalid time: capped/sanitized display, sentinel sort key.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level>\
<TimeCreated SystemTime='not\ntime\u{1b}[31m'/></System></Event>";
        let ev = parse_windows_event_xml(xml, "s", 9).unwrap();
        assert_eq!(ev.sort_key, -1);
        assert!(!ev.time.contains('\n') && !ev.time.contains('\u{1b}'));
    }

    #[test]
    fn xml_unescape_amp_dense_no_far_semicolon() {
        let input = format!("{}; &amp; {}", "&".repeat(10_000), "x".repeat(10_000));
        let out = xml_unescape(&input);
        assert!(out.starts_with(&"&".repeat(9_999)));
        assert!(out.contains("& x"));
    }

    #[test]
    fn mac_ring_keeps_newest_missing_type_warns() {
        let mut text = String::new();
        for i in 0..20_005 {
            text.push_str(&format!(
                "{{\"messageType\":\"Info\",\"eventMessage\":\"msg{i}\"}}\n"
            ));
        }
        let events = parse_mac_log_ndjson(&text, "s");
        assert_eq!(events.len(), 20_000);
        assert_eq!(events[0].message, "msg5");
        assert_eq!(events[19_999].message, "msg20004");
        assert_eq!(events[0].id, 0);
        assert_eq!(events[19_999].id, 19_999);

        // Missing messageType is Warn, never keyword-inferred.
        let ev = parse_mac_log_ndjson("{\"eventMessage\":\"fatal error failure\"}", "s");
        assert_eq!(ev[0].level, Level::Warn);
        assert_eq!(ev[0].sort_key, -1);
        // Provider/time newlines cannot forge lines.
        let line = "{\"eventMessage\":\"hi\",\"subsystem\":\"com.example\\nspoof\\u001b[31m\",\"timestamp\":\"bad\\ntime\"}";
        let ev = parse_mac_log_ndjson(line, "s");
        assert!(!ev[0].provider.contains('\n') && !ev[0].provider.contains('\u{1b}'));
        assert!(!ev[0].time.contains('\n'));
        assert_eq!(ev[0].sort_key, -1);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn depth2_comment_cdata_ownership_and_xml_grammar() {
        // CDATA spelled inside a comment is comment data: it mints
        // no message text and leaks no comment tail.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><RenderingInfo><Message>real<!-- <![CDATA[spoof]]> tail --></Message></RenderingInfo></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(ev.message.contains("real"), "{}", ev.message);
        assert!(!ev.message.contains("spoof"), "{}", ev.message);
        assert!(!ev.message.contains("tail"), "{}", ev.message);
        // Comment spelled inside CDATA is literal text.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><RenderingInfo><Message><![CDATA[a<!--b-->c]]></Message></RenderingInfo></Event>";
        assert!(parse_windows_event_xml(xml, "s", 0)
            .unwrap()
            .message
            .contains("a<!--b-->c"));
        for bad in [
            // "--" inside a comment / trailing "-".
            "<Event><System/><!-- a -- b --></Event>",
            "<Event><System/><!-- a ---></Event>",
            // "]]>" outside CDATA.
            "<Event><System/><EventData><Data>x]]>y</Data></EventData></Event>",
            // Attributes need whitespace separation and a name start.
            "<Event><System><Provider Name='A'Guid='x'/></System></Event>",
            "<Event><System><Provider 1Name='A'/></System></Event>",
            "<Event><System><Provider -Name='A'/></System></Event>",
        ] {
            assert!(parse_windows_event_xml(bad, "s", 0).is_none(), "{bad}");
        }
        // Oversized element name is capped like attribute names.
        let long = "A".repeat(300);
        let xml = format!("<Event><System/><{long}/></Event>");
        assert!(parse_windows_event_xml(&xml, "s", 0).is_none());
    }

    #[test]
    fn depth2_identity_not_laundered_by_sanitizing() {
        for provider in ["\u{200b}", "\u{202e}", "Real\nSpoof", "Real\tSpoof", " "] {
            let xml = format!(
                "<Event><System><Provider Name='{provider}'/><EventID>1</EventID><Level>4</Level></System></Event>"
            );
            assert_eq!(
                parse_windows_event_xml(&xml, "s", 0).unwrap().provider,
                "Windows (unknown provider)",
                "{provider:?}"
            );
        }
        // Padded / format channel mints no channel in the summary.
        for channel in [" System ", "\u{200b}", "Sys\ntem"] {
            let xml = format!(
                "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level><Channel>{channel}</Channel></System></Event>"
            );
            let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
            assert!(!ev.message.contains('('), "{channel:?} {}", ev.message);
        }
        // Format-bearing Data name is unnamed, value still quoted.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><EventData><Data Name='a\u{200b}b'>v</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(ev.message.contains("\"v\""), "{}", ev.message);
        assert!(!ev.message.contains('\u{fffd}'), "{}", ev.message);
        // Mac: padded/format subsystem falls back to process, then
        // to unknown; neither is trim/sanitize-repaired.
        let line =
            "{\"eventMessage\":\"hi\",\"subsystem\":\" com.example \",\"process\":\"realproc\"}";
        assert_eq!(parse_mac_log_ndjson(line, "s")[0].provider, "realproc");
        let line = "{\"eventMessage\":\"hi\",\"subsystem\":\"\\u200b\",\"process\":\"a\\nb\"}";
        assert_eq!(
            parse_mac_log_ndjson(line, "s")[0].provider,
            "macOS (unknown provider)"
        );
    }

    #[test]
    fn depth2_payload_disclosure_counts() {
        // Unknown root payload + non-Data EventData children are
        // disclosed; names past 8 are counted.
        let mut user = String::new();
        for i in 0..10 {
            user.push_str(&format!("<F{i}>v</F{i}>"));
        }
        let xml = format!(
            "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><DebugData><Line>x</Line></DebugData><UserData>{user}</UserData></Event>"
        );
        let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
        assert!(
            ev.message.contains("unrendered root payload: DebugData"),
            "{}",
            ev.message
        );
        assert!(ev.message.contains("+2 more"), "{}", ev.message);
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><EventData><Data Name='x'>1</Data><Extra>y</Extra></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(
            ev.message.contains("unrendered EventData payload: Extra"),
            "{}",
            ev.message
        );
        // Present-but-nested RenderingInfo Message falling back to
        // EventData is disclosed.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>4</Level></System><RenderingInfo><Message><b>nested</b></Message></RenderingInfo><EventData><Data Name='x'>1</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(ev.message.contains("x=\"1\""), "{}", ev.message);
        assert!(
            ev.message.contains("RenderingInfo Message unrendered"),
            "{}",
            ev.message
        );
    }

    #[test]
    fn depth2_mac_crlf_malformed_and_report_debug_redacted() {
        let good = "{\"eventMessage\":\"secret-token-value\",\"messageType\":\"Info\"}";
        let report = parse_mac_log_ndjson_report(&format!("{good}\r\n{good}\n"), "s");
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.malformed_lines, 1);
        let dbg = format!("{report:?}");
        assert!(!dbg.contains("secret-token-value"), "{dbg}");
        assert!(dbg.contains("<1 events>"), "{dbg}");
        assert!(dbg.contains("malformed_lines: 1"), "{dbg}");
    }

    #[test]
    fn depth2_iso_unknown_offset_not_utc() {
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33-00:00"), None);
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33-0000"), None);
        assert!(parse_iso8601_epoch("2026-12-15T21:33:33+00:00").is_some());
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33"), None);
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;

    fn text(inner: &str) -> Option<String> {
        let xml = format!("<Data>{inner}</Data>");
        let elem = XmlElem {
            name: "Data".into(),
            attrs: Vec::new(),
            parent: None,
            inner: (6, 6 + inner.len()),
            self_closing: false,
        };
        xml_elem_text(&xml, &elem, false)
    }

    #[test]
    fn xml_elem_text_comment_cdata_ownership_linear_scan() {
        // CDATA spelled inside a comment is comment data.
        assert_eq!(text("a<!-- <![CDATA[secret]]> -->b").as_deref(), Some("ab"));
        // Comment spelled inside CDATA is literal text.
        assert_eq!(
            text("a<![CDATA[<!--x-->]]>b").as_deref(),
            Some("a<!--x-->b")
        );
        // Comment-dense text with no CDATA anywhere (the old
        // two-search loop rescanned the tail per comment).
        let dense = "<!--x-->y".repeat(20_000);
        assert_eq!(text(&dense).as_deref(), Some("y".repeat(20_000).as_str()));
        // Unterminated comment/CDATA still refuse.
        assert_eq!(text("a<!-- never closed"), None);
        assert_eq!(text("a<![CDATA[never closed"), None);
        // Stray '<' is literal text, entities still decode.
        assert_eq!(text("a &lt; b < c").as_deref(), Some("a < b < c"));
    }
}
