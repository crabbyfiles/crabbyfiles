//! `@font-face` parsing, matching, fetching and decoding.
//! See `WEBFONTS.md` for the full design and honest limits.
//!
//! What is real today: `@font-face` rules are parsed out of
//! inline and external stylesheets into [`FontFace`] records,
//! `Document::load_webfonts` fetches WOFF/TTF/OTF sources as
//! subresources (caps, cookies/cache via the engine fetch),
//! [`decode_to_sfnt`] unwraps WOFF (zlib tables via the own
//! inflate in [`crate::gzip`]) and passes TTF/OTF/TTC through,
//! and the decoded face is handed to `crabby-text`. Layout
//! measures with the loaded face and `Paint::Text` carries its
//! index so the shell rasterizes the same face it measured.
//! What is *not* done yet: WOFF2 (needs Brotli -- see
//! WEBFONTS.md), `local(...)` resolution, and CORS enforcement
//! for cross-origin fonts. Those fail honestly into the
//! fallback stack with a page note; nothing pretends otherwise.

use std::sync::Arc;

/// One `@font-face` rule.
#[derive(Clone, Debug, PartialEq)]
pub struct FontFace {
    /// Family name as declared (unquoted, whitespace-collapsed).
    pub family: String,
    /// `src:` candidates in authored order.
    pub sources: Vec<FontSource>,
    /// Weight range (min, max); single weights have min == max.
    /// `normal` = 400, `bold` = 700.
    pub weight: (u16, u16),
    pub italic: bool,
    /// `font-display` value (`auto` when absent).
    pub display: String,
    /// `unicode-range` intervals; empty means all codepoints.
    pub unicode_ranges: Vec<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FontSource {
    /// `url(...)` target, unresolved (resolve against the
    /// stylesheet/document base at load time).
    pub url: Option<String>,
    /// `local(...)` family name.
    pub local: Option<String>,
    /// `format(...)` hint, lowercased (`woff2`, `woff`,
    /// `truetype`, `opentype`, ...).
    pub format: Option<String>,
}

impl FontFace {
    /// Whether this face serves `family` at `weight`/`italic`
    /// for codepoint `ch` (unicode-range check).
    pub fn matches(&self, family: &str, weight: u16, italic: bool, ch: char) -> bool {
        if !self.family.eq_ignore_ascii_case(family.trim()) {
            return false;
        }
        if self.italic != italic {
            // An italic request can use an upright face with
            // synthetic oblique; the reverse is not acceptable.
            if !(italic && !self.italic) {
                return false;
            }
        }
        let _ = weight; // weight is a ranking signal, see score()
                        // Cap the scan even for a directly constructed
                        // face: parsing caps ranges at MAX_UNICODE_RANGES,
                        // but the fields are public, and an uncapped list
                        // made matching chars x ranges. Ranges past the
                        // cap match nothing (fail-closed).
        self.unicode_ranges.is_empty()
            || self
                .unicode_ranges
                .iter()
                .take(MAX_UNICODE_RANGES)
                .any(|(lo, hi)| *lo <= ch as u32 && ch as u32 <= *hi)
    }

    /// Ranking score for matching: lower is better. Exact style
    /// beats synthetic, then closest weight.
    pub fn score(&self, weight: u16, italic: bool) -> u32 {
        let style_penalty = if self.italic == italic { 0 } else { 10_000 };
        let weight_distance = if weight < self.weight.0 {
            self.weight.0 - weight
        } else if weight > self.weight.1 {
            weight - self.weight.1
        } else {
            0
        };
        style_penalty + weight_distance as u32
    }

    /// The source a loader should try first. Until a Brotli
    /// decoder lands (see WEBFONTS.md), WOFF2 cannot be decoded
    /// by the own-code stack, so decodable formats rank ahead of
    /// it even when the author listed WOFF2 first -- most sites
    /// list WOFF/TTF fallbacks after WOFF2, and using them is
    /// strictly better than no webfont at all.
    pub fn preferred_source(&self) -> Option<&FontSource> {
        // Same direct-construction cap as `matches`.
        self.sources
            .iter()
            .take(MAX_FONT_SOURCES)
            .min_by_key(|source| source_rank(source))
    }

    /// All sources in loader try-order (stable within a rank, so
    /// authored order breaks ties). The loader walks this list
    /// until one source fetches and decodes.
    pub fn sources_by_preference(&self) -> Vec<&FontSource> {
        let mut sources: Vec<&FontSource> = self.sources.iter().take(MAX_FONT_SOURCES).collect();
        sources.sort_by_key(|source| source_rank(source));
        sources
    }
}

fn source_rank(source: &FontSource) -> u8 {
    if source.local.is_some() {
        return 0; // already on the system: free (not resolved yet)
    }
    match source.format.as_deref() {
        Some("truetype") | Some("opentype") => 1,
        Some("woff") => 2,
        Some("woff2") => 4,
        Some(_) => 5,
        // No hint: guess from the extension (query/fragment cut).
        None => match source
            .url
            .as_deref()
            .map(|url| url.split(['?', '#']).next().unwrap_or(url))
            .and_then(|url| url.rsplit('.').next())
            .map(|ext| ext.to_ascii_lowercase())
            .as_deref()
        {
            Some("ttf") | Some("otf") => 1,
            Some("woff") => 2,
            Some("woff2") => 4,
            _ => 3,
        },
    }
}

/// Caps for the fetch/decode slice (see WEBFONTS.md security
/// rules). Encoded bytes per face, faces per document, and the
/// decoded SFNT size a WOFF may expand to.
pub const MAX_WEBFONT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WEBFONTS: usize = 16;
/// Unicode ranges per face. Uncapped, a stylesheet could
/// carry 100k singleton ranges and `matches()` scans them
/// per codepoint (chars x ranges). Real faces declare a
/// handful; past this the rule keeps the first ranges.
pub const MAX_UNICODE_RANGES: usize = 1024;
/// `src:` candidates per face (the loader tries each).
pub const MAX_FONT_SOURCES: usize = 32;
/// Parts examined per `unicode-range` / `src:` value.
/// The valid-item caps above do not bound work when the
/// value is millions of *invalid* parts: each was split,
/// allocated and scanned. Past this many examined parts
/// the rest are ignored fail-closed (a real face declares
/// a handful of ranges/sources, far under either cap).
pub const MAX_FONT_VALUE_PARTS_EXAMINED: usize = 4096;
/// Families kept from one `font-family` stack. Matching
/// walks families x faces, so an uncapped page-supplied
/// stack amplified per codepoint; real stacks name a
/// handful. Later families are ignored fail-closed.
pub const MAX_FONT_FAMILIES: usize = 64;
pub const MAX_SFNT_BYTES: usize = 8 * 1024 * 1024;

/// A fetched, decoded webfont ready for layout/paint. Document
/// scoped: dropped with the tab's document, never installed or
/// persisted.
#[derive(Clone)]
pub struct LoadedFace {
    /// The `@font-face` rule this came from.
    pub face: FontFace,
    /// Decoded font (shared; paint carries an index into the
    /// document's `webfonts` vec, the shell resolves it here).
    pub font: Arc<crabby_text::Font>,
    /// Resolved URL the bytes came from (`data:` truncated).
    pub source_url: String,
    /// Container actually decoded: `woff`, `truetype`,
    /// `opentype` or `collection`, sniffed from magic bytes --
    /// never trusted from the `format()` hint or content type.
    pub format: &'static str,
}

impl std::fmt::Debug for LoadedFace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedFace")
            .field("family", &self.face.family)
            .field("weight", &self.face.weight)
            .field("italic", &self.face.italic)
            .field("source_url", &self.source_url)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// Sniff + decode font bytes to SFNT bytes `crabby_text::Font`
/// can load. WOFF is unwrapped (zlib tables inflated with the
/// own DEFLATE, directory rebuilt, `head` checksum adjustment
/// recomputed); TTF/OTF/TTC pass through unchanged; WOFF2 is an
/// honest error until a Brotli decoder lands. The `format()`
/// hint is deliberately not an input: magic bytes decide, so a
/// mislabeled or hostile payload cannot steer the decoder.
pub fn decode_to_sfnt(bytes: &[u8]) -> Result<(Vec<u8>, &'static str), String> {
    if bytes.len() > MAX_SFNT_BYTES {
        return Err(format!(
            "font is {} bytes, over the {MAX_SFNT_BYTES}-byte decoded cap",
            bytes.len()
        ));
    }
    let magic = bytes.get(..4).ok_or("font payload too short")?;
    match magic {
        b"wOFF" => Ok((decode_woff(bytes)?, "woff")),
        b"wOF2" => Err(
            "WOFF2 needs a Brotli decoder, which the engine does not have yet (WEBFONTS.md)".into(),
        ),
        [0x00, 0x01, 0x00, 0x00] | b"true" | b"typ1" => Ok((bytes.to_vec(), "truetype")),
        b"OTTO" => Ok((bytes.to_vec(), "opentype")),
        b"ttcf" => Ok((bytes.to_vec(), "collection")),
        _ => Err("unrecognized font container (not WOFF/TTF/OTF/TTC)".into()),
    }
}

fn be_u16(bytes: &[u8], off: usize) -> Result<u16, String> {
    bytes
        .get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or_else(|| "truncated WOFF".to_string())
}

fn be_u32(bytes: &[u8], off: usize) -> Result<u32, String> {
    bytes
        .get(off..off + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "truncated WOFF".to_string())
}

/// SFNT table checksum: sum of big-endian u32 words, table
/// zero-padded to a multiple of four.
fn sfnt_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        sum = sum.wrapping_add(u32::from_be_bytes(word));
    }
    sum
}

/// WOFF 1.0 (W3C REC): 44-byte header, 20-byte table directory
/// entries, each table zlib-compressed or stored. Reassembles
/// the SFNT the tables came from. Metadata/private blocks are
/// ignored (never interpreted). All lengths are bounds-checked
/// against the payload and the decoded-size cap before any
/// allocation sized by them.
fn decode_woff(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 44 {
        return Err("truncated WOFF header".into());
    }
    let flavor = &bytes[4..8];
    let declared_len = be_u32(bytes, 8)? as usize;
    if declared_len != bytes.len() {
        return Err(format!(
            "WOFF length field {declared_len} != payload {}",
            bytes.len()
        ));
    }
    let num_tables = be_u16(bytes, 12)? as usize;
    if num_tables == 0 || num_tables > 256 {
        return Err(format!("implausible WOFF table count {num_tables}"));
    }
    let total_sfnt = be_u32(bytes, 16)? as usize;
    if total_sfnt > MAX_SFNT_BYTES {
        return Err(format!(
            "WOFF expands to {total_sfnt} bytes, over the {MAX_SFNT_BYTES}-byte cap"
        ));
    }
    let dir_end = 44usize
        .checked_add(num_tables * 20)
        .ok_or("WOFF directory overflow")?;
    if dir_end > bytes.len() {
        return Err("truncated WOFF table directory".into());
    }
    struct Table {
        tag: [u8; 4],
        data: Vec<u8>,
        checksum: u32,
    }
    let mut tables: Vec<Table> = Vec::with_capacity(num_tables);
    let mut decoded_total = 12 + num_tables * 16;
    for i in 0..num_tables {
        let entry = 44 + i * 20;
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&bytes[entry..entry + 4]);
        let offset = be_u32(bytes, entry + 4)? as usize;
        let comp_len = be_u32(bytes, entry + 8)? as usize;
        let orig_len = be_u32(bytes, entry + 12)? as usize;
        let orig_checksum = be_u32(bytes, entry + 16)?;
        if comp_len > orig_len {
            return Err("WOFF table compressed length exceeds original".into());
        }
        decoded_total = decoded_total
            .checked_add(orig_len.div_ceil(4) * 4)
            .ok_or("WOFF decoded size overflow")?;
        if decoded_total > MAX_SFNT_BYTES {
            return Err("WOFF tables expand past the decoded cap".into());
        }
        let raw = bytes
            .get(offset..offset.checked_add(comp_len).ok_or("WOFF table overflow")?)
            .ok_or("WOFF table points past end of payload")?;
        let data = if comp_len == orig_len {
            raw.to_vec()
        } else {
            let inflated = crate::gzip::unzlib(raw, orig_len)
                .map_err(|e| format!("WOFF table {} inflate: {e}", tag_text(&tag)))?;
            if inflated.len() != orig_len {
                return Err(format!(
                    "WOFF table {} inflated to {} bytes, directory says {orig_len}",
                    tag_text(&tag),
                    inflated.len()
                ));
            }
            inflated
        };
        // The directory checksum is over the *original* table
        // (with head's checkSumAdjustment zeroed, per spec).
        let mut check_data = data.clone();
        if &tag == b"head" && check_data.len() >= 12 {
            check_data[8..12].copy_from_slice(&[0, 0, 0, 0]);
        }
        if sfnt_checksum(&check_data) != orig_checksum {
            return Err(format!("WOFF table {} checksum mismatch", tag_text(&tag)));
        }
        tables.push(Table {
            tag,
            data,
            checksum: orig_checksum,
        });
    }
    // Rebuild the SFNT: offset table + directory + 4-aligned
    // tables. searchRange/entrySelector/rangeShift follow the
    // OpenType spec formulas.
    let max_pow2 = (usize::BITS - 1 - num_tables.leading_zeros()) as usize;
    let search_range = (1usize << max_pow2) * 16;
    let mut out: Vec<u8> = Vec::with_capacity(decoded_total);
    out.extend_from_slice(flavor);
    out.extend_from_slice(&(num_tables as u16).to_be_bytes());
    out.extend_from_slice(&(search_range as u16).to_be_bytes());
    out.extend_from_slice(&(max_pow2 as u16).to_be_bytes());
    out.extend_from_slice(&((num_tables * 16 - search_range) as u16).to_be_bytes());
    let mut table_offset = 12 + num_tables * 16;
    let mut head_offset: Option<usize> = None;
    for table in &tables {
        out.extend_from_slice(&table.tag);
        out.extend_from_slice(&table.checksum.to_be_bytes());
        out.extend_from_slice(&(table_offset as u32).to_be_bytes());
        out.extend_from_slice(&(table.data.len() as u32).to_be_bytes());
        if &table.tag == b"head" {
            head_offset = Some(table_offset);
        }
        table_offset += table.data.len().div_ceil(4) * 4;
    }
    for table in &tables {
        let mut data = table.data.clone();
        if &table.tag == b"head" && data.len() >= 12 {
            // Zeroed for the whole-font checksum, set below.
            data[8..12].copy_from_slice(&[0, 0, 0, 0]);
        }
        out.extend_from_slice(&data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    if let Some(head) = head_offset {
        if head + 12 <= out.len() {
            let adjustment = 0xB1B0_AFBAu32.wrapping_sub(sfnt_checksum(&out));
            out[head + 8..head + 12].copy_from_slice(&adjustment.to_be_bytes());
        }
    }
    Ok(out)
}

fn tag_text(tag: &[u8; 4]) -> String {
    tag.iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Pick the best face for a family stack: first family with any
/// matching face wins (CSS font matching), best score within it.
pub fn match_font<'a>(
    faces: &'a [FontFace],
    families: &[String],
    weight: u16,
    italic: bool,
    ch: char,
) -> Option<&'a FontFace> {
    for family in families {
        let best = faces
            .iter()
            .filter(|face| face.matches(family, weight, italic, ch))
            .min_by_key(|face| face.score(weight, italic));
        if best.is_some() {
            return best;
        }
    }
    None
}

/// Parse a `font-family` value into the family stack
/// (`"Helvetica Neue", Arial, sans-serif` -> three names).
pub fn parse_font_family_list(value: &str) -> Vec<String> {
    split_top_level_capped(value, ',', MAX_FONT_VALUE_PARTS_EXAMINED)
        .iter()
        .map(|part| unquote(part.trim()))
        .filter(|name| !name.is_empty())
        .take(MAX_FONT_FAMILIES)
        .collect()
}

/// Build a [`FontFace`] from `@font-face` declarations
/// (name/value pairs, names lowercased). Returns `None` without
/// a family or any source -- such a rule can never load.
pub fn font_face_from_declarations(decls: &[(String, String)]) -> Option<FontFace> {
    let get = |name: &str| {
        decls
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let family = unquote(get("font-family")?.trim());
    if family.is_empty() {
        return None;
    }
    let sources = parse_src(get("src")?);
    if sources.is_empty() {
        return None;
    }
    let weight = get("font-weight")
        .map(parse_weight_range)
        .unwrap_or((400, 400));
    let italic = matches!(
        get("font-style")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("italic") | Some("oblique")
    ) || get("font-style")
        .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("oblique"));
    let display = get("font-display")
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| {
            matches!(
                v.as_str(),
                "auto" | "block" | "swap" | "fallback" | "optional"
            )
        })
        .unwrap_or_else(|| "auto".into());
    let unicode_ranges = get("unicode-range")
        .map(parse_unicode_ranges)
        .unwrap_or_default();
    Some(FontFace {
        family,
        sources,
        weight,
        italic,
        display,
        unicode_ranges,
    })
}

fn parse_weight_range(value: &str) -> (u16, u16) {
    // Only the first two numbers are ever used; collecting
    // every token (lowercasing each) made a hostile
    // font-weight value allocate proportional to its full
    // length. Examine at most the shared parts cap and
    // stop after two numbers.
    let numbers: Vec<u16> = value
        .split_whitespace()
        .take(MAX_FONT_VALUE_PARTS_EXAMINED)
        .filter_map(|token| {
            if token.eq_ignore_ascii_case("normal") {
                Some(400)
            } else if token.eq_ignore_ascii_case("bold") {
                Some(700)
            } else {
                token.parse::<u16>().ok()
            }
        })
        .take(2)
        .collect();
    match numbers.as_slice() {
        [single] => (*single, *single),
        [lo, hi, ..] => (*lo.min(hi), *lo.max(hi)),
        _ => (400, 400),
    }
}

fn parse_unicode_ranges(value: &str) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for part in value.split(',').take(MAX_FONT_VALUE_PARTS_EXAMINED) {
        if out.len() >= MAX_UNICODE_RANGES {
            break;
        }
        let part = part.trim();
        // Longest valid part is `U+10FFFF-10FFFF`; a
        // longer part cannot parse, so skip it without
        // allocating an uppercased copy of it.
        if part.len() > 32 {
            continue;
        }
        let part = part.to_ascii_uppercase();
        let Some(hex) = part.strip_prefix("U+") else {
            continue;
        };
        if let Some((lo, hi)) = hex.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (u32::from_str_radix(lo, 16), u32::from_str_radix(hi, 16)) {
                out.push((lo, hi));
            }
        } else if hex.contains('?') {
            // Wildcard form U+4?? means U+400..U+4FF.
            let lo = u32::from_str_radix(&hex.replace('?', "0"), 16).unwrap_or(0);
            let hi = u32::from_str_radix(&hex.replace('?', "F"), 16).unwrap_or(0);
            out.push((lo, hi));
        } else if let Ok(single) = u32::from_str_radix(hex, 16) {
            out.push((single, single));
        }
    }
    out
}

/// Parse a `src:` value: comma-separated `local(...)` /
/// `url(...) format(...)` candidates. Commas inside parentheses
/// or quotes (data: URLs) do not split.
pub fn parse_src(value: &str) -> Vec<FontSource> {
    // Examined-part cap: splitting allocated one String
    // per candidate before the valid-source cap applied,
    // so millions of invalid candidates were all built.
    split_top_level_capped(value, ',', MAX_FONT_VALUE_PARTS_EXAMINED)
        .iter()
        .filter_map(|candidate| {
            let candidate = candidate.trim();
            let mut source = FontSource {
                url: None,
                local: None,
                format: None,
            };
            let mut rest = candidate;
            // A candidate needs at most url/local/format
            // groups; cap the group walk so one candidate
            // carrying 100k `(...)` groups stays bounded.
            let mut groups = 0usize;
            while let Some(open) = rest.find('(') {
                groups += 1;
                if groups > 16 {
                    break;
                }
                let name = rest[..open]
                    .trim()
                    .rsplit(|c: char| c.is_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let Some(close) = matching_paren(rest, open) else {
                    break;
                };
                let inner = unquote(rest[open + 1..close].trim());
                match name.as_str() {
                    "url" => source.url = Some(inner),
                    "local" => source.local = Some(inner),
                    "format" => source.format = Some(inner.to_ascii_lowercase()),
                    _ => {}
                }
                rest = &rest[close + 1..];
            }
            if source.url.is_some() || source.local.is_some() {
                Some(source)
            } else {
                None
            }
        })
        .take(MAX_FONT_SOURCES)
        .collect()
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    for (i, &byte) in bytes.iter().enumerate().skip(open) {
        match quote {
            Some(q) => {
                if byte == q {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            },
        }
    }
    None
}

/// Split at top-level separators, returning at most
/// `max_parts` parts and stopping the scan there: the
/// remainder is not examined at all, so a value with
/// millions of parts costs only the examined prefix.
fn split_top_level_capped(value: &str, separator: char, max_parts: usize) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for ch in value.chars() {
        if parts.len() >= max_parts {
            return parts;
        }
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '(' => {
                    depth += 1;
                    current.push(ch);
                }
                ')' => {
                    depth -= 1;
                    current.push(ch);
                }
                c if c == separator && depth == 0 => {
                    parts.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    let unquoted = if text.len() >= 2
        && ((text.starts_with('"') && text.ends_with('"'))
            || (text.starts_with('\'') && text.ends_with('\'')))
    {
        &text[1..text.len() - 1]
    } else {
        text
    };
    unquoted.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// WOFF fixture: the embedded OFL fallback TTF
/// (`crates/text/assets/`, see its LICENSE.txt) with each table
/// zlib-compressed into a WOFF container.
#[cfg(test)]
pub(crate) const TEST_WOFF: &[u8] = include_bytes!("../tests/fixtures/crabby-fallback-sans.woff");
#[cfg(test)]
pub(crate) const TEST_TTF: &[u8] = include_bytes!("../../text/assets/crabby-fallback-sans.ttf");

#[cfg(test)]
mod tests {
    use super::*;

    fn decls(css: &str) -> Vec<(String, String)> {
        crate::engine::parse_declarations(css)
    }

    #[test]
    fn parses_google_fonts_style_rule() {
        let face = font_face_from_declarations(&decls(
            "font-family: 'Inter'; font-style: normal; font-weight: 100 900; \
             font-display: swap; \
             src: url(https://fonts.gstatic.com/s/inter/v13/UcCO3FwrK3iLTeHuS_fvQtMwCp50KnMw2boKoduKmMEVuLyfAZ9hiA.woff2) format('woff2'); \
             unicode-range: U+0000-00FF, U+0131, U+4??;",
        ))
        .unwrap();
        assert_eq!(face.family, "Inter");
        assert_eq!(face.weight, (100, 900));
        assert!(!face.italic);
        assert_eq!(face.display, "swap");
        assert_eq!(face.sources.len(), 1);
        assert_eq!(face.sources[0].format.as_deref(), Some("woff2"));
        assert!(face.matches("inter", 700, false, 'A'));
        assert!(!face.matches("Inter", 700, false, '\u{4e2d}'));
        assert!(face.matches("Inter", 700, false, '\u{0410}'));
    }

    #[test]
    fn src_candidates_and_preferred_source() {
        let face = font_face_from_declarations(&decls(
            "font-family: Crab; \
             src: local('Crab Regular'), url(crab.woff2) format('woff2'), \
                  url(crab.woff) format('woff'), url(crab.ttf) format('truetype');",
        ))
        .unwrap();
        assert_eq!(face.sources.len(), 4);
        // local() wins; without it, decodable formats beat woff2.
        assert_eq!(
            face.preferred_source().unwrap().local.as_deref(),
            Some("Crab Regular")
        );
        let face = font_face_from_declarations(&decls(
            "font-family: Crab; src: url(crab.woff2) format('woff2'), url(crab.woff) format('woff');",
        ))
        .unwrap();
        assert_eq!(
            face.preferred_source().unwrap().url.as_deref(),
            Some("crab.woff")
        );
    }

    #[test]
    fn family_list_and_matching() {
        assert_eq!(
            parse_font_family_list("\"Helvetica Neue\", Arial, sans-serif"),
            vec!["Helvetica Neue", "Arial", "sans-serif"]
        );
        let faces = vec![
            font_face_from_declarations(&decls(
                "font-family: Crab; font-weight: 400; src: url(a.woff);",
            ))
            .unwrap(),
            font_face_from_declarations(&decls(
                "font-family: Crab; font-weight: 700; src: url(b.woff);",
            ))
            .unwrap(),
        ];
        let families = vec!["Missing".to_string(), "Crab".to_string()];
        let best = match_font(&faces, &families, 700, false, 'x').unwrap();
        assert_eq!(best.weight, (700, 700));
        assert!(match_font(&faces, &["Nope".into()], 400, false, 'x').is_none());
    }

    #[test]
    fn incomplete_rules_are_dropped() {
        assert!(font_face_from_declarations(&decls("src: url(a.woff);")).is_none());
        assert!(font_face_from_declarations(&decls("font-family: Crab;")).is_none());
    }

    #[test]
    fn woff_decodes_to_loadable_sfnt() {
        let (sfnt, format) = decode_to_sfnt(TEST_WOFF).unwrap();
        assert_eq!(format, "woff");
        // Whole-font checksum magic holds after adjustment.
        assert_eq!(sfnt_checksum(&sfnt), 0xB1B0_AFBA);
        let font = crabby_text::Font::load(sfnt).unwrap();
        let reference = crabby_text::Font::load(TEST_TTF.to_vec()).unwrap();
        assert_eq!(font.family_name(), reference.family_name());
        assert!(font.has_glyph('A'));
        assert_eq!(
            font.measure("Crabby", 16.0),
            reference.measure("Crabby", 16.0)
        );
    }

    #[test]
    fn ttf_passthrough_and_woff2_honest_error() {
        let (sfnt, format) = decode_to_sfnt(TEST_TTF).unwrap();
        assert_eq!(format, "truetype");
        assert_eq!(sfnt, TEST_TTF);
        let mut woff2 = TEST_WOFF.to_vec();
        woff2[..4].copy_from_slice(b"wOF2");
        let err = decode_to_sfnt(&woff2).unwrap_err();
        assert!(err.contains("Brotli"), "{err}");
        assert!(decode_to_sfnt(b"not a font at all").is_err());
        assert!(decode_to_sfnt(b"wO").is_err());
    }

    #[test]
    fn corrupt_woff_is_rejected_not_panicking() {
        // Truncations at every structural boundary.
        for cut in [10, 43, 44, 100, TEST_WOFF.len() / 2, TEST_WOFF.len() - 1] {
            assert!(decode_to_sfnt(&TEST_WOFF[..cut]).is_err(), "cut {cut}");
        }
        // Corrupt a table payload byte: inflate or checksum
        // must catch it.
        let mut bad = TEST_WOFF.to_vec();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xFF;
        assert!(decode_to_sfnt(&bad).is_err());
        // Implausible table count.
        let mut bad = TEST_WOFF.to_vec();
        bad[12..14].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert!(decode_to_sfnt(&bad).is_err());
    }

    #[test]
    fn chief0641b_unicode_ranges_and_sources_capped() {
        let ranges = (0..5000)
            .map(|i| format!("U+{:X}", 0x100 + i))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_unicode_ranges(&ranges).len(), MAX_UNICODE_RANGES);
        assert_eq!(
            parse_unicode_ranges("U+0-FF, U+4??"),
            vec![(0, 0xff), (0x400, 0x4ff)]
        );
        let src = (0..200)
            .map(|i| format!("url(f{i}.woff)"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_src(&src).len(), MAX_FONT_SOURCES);
    }

    #[test]
    fn chief0711_invalid_parts_examined_cap_and_direct_face_caps() {
        // Millions of invalid parts: only the examined
        // prefix is scanned, so a valid item past it is
        // ignored fail-closed instead of forcing a full
        // scan/allocation of every invalid part.
        let mut ranges = "junk,".repeat(MAX_FONT_VALUE_PARTS_EXAMINED);
        ranges.push_str("U+41");
        assert!(parse_unicode_ranges(&ranges).is_empty());
        assert_eq!(parse_unicode_ranges("junk,U+41"), vec![(0x41, 0x41)]);
        // Over-long range parts are skipped, not copied.
        let long = format!("U+{},U+42", "F".repeat(100_000));
        assert_eq!(parse_unicode_ranges(&long), vec![(0x42, 0x42)]);
        let mut src = "junk,".repeat(MAX_FONT_VALUE_PARTS_EXAMINED);
        src.push_str("url(late.woff)");
        assert!(parse_src(&src).is_empty());
        assert_eq!(parse_src("junk,url(ok.woff)").len(), 1);
        // Family stack capped.
        let families = (0..10_000)
            .map(|i| format!("Fam{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_font_family_list(&families).len(), MAX_FONT_FAMILIES);
        // Directly constructed face: ranges/sources past
        // the parse caps are not scanned.
        let face = FontFace {
            family: "X".into(),
            sources: (0..10_000)
                .map(|i| FontSource {
                    url: Some(format!("f{i}.woff2")),
                    local: None,
                    format: Some("woff2".into()),
                })
                .collect(),
            weight: (400, 400),
            italic: false,
            display: "auto".into(),
            unicode_ranges: {
                let mut ranges = vec![(0, 0); MAX_UNICODE_RANGES];
                ranges.push((0x41, 0x41));
                ranges
            },
        };
        assert!(!face.matches("X", 400, false, 'A'));
        assert_eq!(face.sources_by_preference().len(), MAX_FONT_SOURCES);
        assert!(face.preferred_source().is_some());
    }

    #[test]
    fn chief0841_weight_range_bounded_scan() {
        assert_eq!(parse_weight_range("100 900"), (100, 900));
        assert_eq!(parse_weight_range("bold"), (700, 700));
        assert_eq!(parse_weight_range("BOLD normal"), (400, 700));
        // Numbers past the examined-parts cap are not
        // scanned for; the value degrades to the default.
        let hostile = format!("{}100 900", "junk ".repeat(MAX_FONT_VALUE_PARTS_EXAMINED));
        assert_eq!(parse_weight_range(&hostile), (400, 400));
        // Extra numbers after the first two change nothing.
        let many = format!("100 900 {}", "400 ".repeat(100_000));
        assert_eq!(parse_weight_range(&many), (100, 900));
    }
}
