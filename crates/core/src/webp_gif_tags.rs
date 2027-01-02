//! WebP and GIF embedded-metadata editing behind the
//! Properties dispatch ([`crate::properties`]), written from
//! the container specs — no external parser, pure `std`.
//!
//! Field mapping (Details [`TagField`] -> container):
//!
//! - WebP: Title/Artist/Year/Comment live in the `EXIF`
//!   chunk with the same TIFF mapping JPEG uses (`XPTitle` /
//!   `ImageDescription`, `XPAuthor` / `Artist`,
//!   `DateTimeOriginal`, `XPComment` / `UserComment`); all
//!   eight fields live in the `XMP ` chunk (`dc:title`,
//!   `dc:creator`, `dc:description`, `xmp:CreateDate`, plus
//!   `xmpDM:album`/`trackNumber`/`genre`/`composer` for the
//!   fields EXIF cannot hold). Reads prefer EXIF for the
//!   four shared fields and fill gaps from XMP
//!   (`photoshop:Headline`/`DateCreated` are read fallbacks,
//!   dropped on rewrite so they cannot resurrect). Editing
//!   keeps every existing container in sync for the edited
//!   fields; unedited fields stay in their own container
//!   (reads merge, so an oversized EXIF value is never
//!   silently truncated by an unrelated edit — read values
//!   cap at 4096 chars and a seeded XMP copy carries the
//!   capped form while the EXIF entry stays byte-exact).
//!   A bare file
//!   gains an `EXIF` chunk for EXIF fields and an `XMP `
//!   chunk only when a field EXIF cannot hold is set (seeded
//!   with the full desired state). Creating metadata in a
//!   simple `VP8 `/`VP8L` file converts it to extended
//!   `VP8X` form (canvas from the bitstream header, feature
//!   flags recomputed from chunk presence, `EXIF`/`XMP `
//!   after the image data). Unknown chunks, `ANIM`/`ANMF`
//!   animation data and bytes past a sane declared RIFF end
//!   are preserved byte-exact (pad bytes normalize to zero,
//!   as in WAV). Metadata inside an `ANMF` frame payload is
//!   not claimed. Duplicate `EXIF`/`XMP ` chunks that
//!   disagree, truncated chunks, a declared RIFF size past
//!   the file, a missing image chunk, and oversized or
//!   non-UTF-8 XMP refuse rewrites by name; reads stay
//!   lenient and surface what is whole.
//! - GIF: Comment lives in the comment extension
//!   (`0x21 0xFE`, sub-blocks of at most 255 bytes); all
//!   eight fields live in the XMP application extension
//!   (`XMP Data`/`XMP`, raw packet plus the 258-byte magic
//!   trailer; the sub-blocked form some writers produce is
//!   also read, whatever its first sub-block size, as is a
//!   whitespace-prefixed raw packet). Reads prefer the
//!   comment extension for Comment and fill gaps from XMP.
//!   Editing keeps both in sync (a comment past the
//!   4096-char read cap seeds the capped form into XMP
//!   while the comment extension stays byte-exact;
//!   duplicate comment extensions that disagree refuse an
//!   edit that does not itself touch Comment, and a GIF
//!   with no image descriptor refuses edits); a bare file
//!   gains a comment extension for a
//!   Comment-only edit and an XMP extension when any other
//!   field is set (seeded with the full desired state), and
//!   a GIF87a header is upgraded to GIF89a when an extension
//!   is created. Image descriptors, LZW sub-blocks, graphic
//!   control, `NETSCAPE2.0`/`ANIMEXTS` and unknown
//!   extensions are preserved byte-exact, as are bytes past
//!   the trailer. Truncated sub-blocks, a missing trailer,
//!   an unknown block introducer, disagreeing duplicate XMP
//!   extensions and oversized/non-UTF-8 XMP refuse rewrites
//!   by name.
//!
//! `Track` totals (`N/M`) and Track values past the u32
//! range `xmpDM:trackNumber` can round-trip refuse in both
//! formats. Year must be a real `YYYY[-MM[-DD]]` date in
//! both; an impossible XMP date (Feb 30) reads as year-only
//! rather than poisoning unrelated edits, and an unedited
//! CreateDate stamp keeps its time of day across sync edits.
//!
//! Privacy strip follows the JPEG semantics: EXIF strip
//! removes the metadata containers (WebP `EXIF`+`XMP `, GIF
//! XMP), comments strip removes only the comment spellings
//! (refusing when a container cannot be checked), and
//! all-tags strip additionally removes the ICC profile
//! (WebP `ICCP`, GIF `ICCRGBG1012`) and, for GIF, comment
//! and plain-text extensions. `VP8X` feature flags are
//! recomputed from chunk presence (ICC/EXIF/XMP, alpha from
//! `ALPH`/VP8L-alpha including inside `ANMF`, animation
//! from `ANIM`/`ANMF`) on every `VP8X` copy. Container
//! strip deliberately does not validate image structure:
//! removing metadata from a malformed file must stay
//! possible even when editing it would refuse.

use std::borrow::Cow;

use crate::properties::{
    exif_tiff_apply, exif_tiff_fields, exif_tiff_has_comment_payload, xmp_packet_fields,
    xmp_packet_rewrite, PropertiesError, PropertiesResult, StripOptions, TagEdit, TagField,
    TagFormat, TagSet, MAX_XMP_PACKET_BYTES,
};

const FIELD_ORDER: [TagField; 8] = [
    TagField::Title,
    TagField::Artist,
    TagField::Album,
    TagField::Year,
    TagField::Track,
    TagField::Genre,
    TagField::Composer,
    TagField::Comment,
];
/// Fields with an EXIF home (the JPEG set).
const EXIF_FIELDS: [TagField; 4] = [
    TagField::Title,
    TagField::Artist,
    TagField::Year,
    TagField::Comment,
];
/// Cap on WebP chunks / GIF blocks walked: empty chunks must
/// not amplify a hostile file into unbounded allocations.
/// GIF gets the same 100k cap as WebP chunks (a minimal GIF
/// extension block is 3 bytes, so a ~300 KiB hostile file
/// already reaches it; the previous 1,000,000 let a ~3 MiB
/// file force a million block allocations). Lenient
/// read/preview parses additionally skip copying unmanaged
/// block bytes, so the cap there bounds only the block
/// table, not per-block heap copies. A real animation past
/// 100k blocks refuses rewrites by name.
const MAX_WEBP_CHUNKS: usize = 100_000;
const MAX_GIF_BLOCKS: usize = 100_000;
/// Comment payload retained for reading (values are capped
/// at 4096 chars on display; the raw block is preserved
/// byte-exact regardless).
const MAX_GIF_COMMENT_READ: usize = 64 * 1024;

fn invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(msg.into())
}

fn unsupported(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Unsupported(msg.into())
}

/// Bounded, printable label for a chunk id in error strings:
/// printable ASCII passes, anything else renders as hex.
fn id_label(id: &[u8; 4]) -> String {
    if id.iter().all(|b| (0x20..0x7F).contains(b)) {
        std::str::from_utf8(id).unwrap_or("").to_string()
    } else {
        format!("0x{:02X}{:02X}{:02X}{:02X}", id[0], id[1], id[2], id[3])
    }
}

/// Merge two field lists: `primary` wins, `fallback` fills
/// gaps, result in Details field order.
fn merge_fields(
    primary: Vec<(TagField, String)>,
    fallback: Vec<(TagField, String)>,
) -> Vec<(TagField, String)> {
    let mut out: Vec<(TagField, String)> = Vec::new();
    for field in FIELD_ORDER {
        let value = primary
            .iter()
            .chain(fallback.iter())
            .find(|(f, _)| *f == field)
            .map(|(_, v)| v.clone());
        if let Some(value) = value {
            out.push((field, value));
        }
    }
    out
}

/// Desired field state after applying `edits` to `current`.
fn desired_state(current: &[(TagField, String)], edits: &[TagEdit]) -> Vec<(TagField, String)> {
    let mut out: Vec<(TagField, String)> = current.to_vec();
    for edit in edits {
        out.retain(|(f, _)| *f != edit.field);
        if let Some(value) = &edit.value {
            out.push((edit.field, value.clone()));
        }
    }
    merge_fields(out, Vec::new())
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Format-level edit validation shared by WebP and GIF:
/// Track totals have no XMP home, Year must be a real date.
fn validate_edits(edits: &[TagEdit], format: &str) -> PropertiesResult<()> {
    for edit in edits {
        let Some(value) = &edit.value else { continue };
        match edit.field {
            TagField::Track if value.contains('/') => {
                return Err(unsupported(format!(
                    "{format} Track total (N/M) editing (xmpDM:trackNumber holds a bare \
                     integer; set the track number alone)"
                )));
            }
            TagField::Track
                if value.is_empty()
                    || value.len() > 10
                    || !value.bytes().all(|c| c.is_ascii_digit())
                    || value.parse::<u32>().is_err() =>
            {
                // Refuse anything xmpDM:trackNumber cannot
                // round-trip (the reader drops non-u32 values
                // as absent, so writing one would silently
                // lose the edit).
                return Err(invalid(format!(
                    "Track for {format} must be a bare integer that fits u32 \
                     (xmpDM:trackNumber), got {value:?}"
                )));
            }
            TagField::Year => {
                let parts: Vec<&str> = value.split('-').collect();
                let num = |s: &str, digits: usize| -> Option<u32> {
                    if s.len() == digits && s.bytes().all(|c| c.is_ascii_digit()) {
                        s.parse().ok()
                    } else {
                        None
                    }
                };
                let ok = parts.len() <= 3
                    && num(parts[0], 4).is_some_and(|y| y >= 1)
                    && parts
                        .get(1)
                        .is_none_or(|s| num(s, 2).is_some_and(|m| (1..=12).contains(&m)))
                    && parts.get(2).is_none_or(|s| {
                        let year = num(parts[0], 4).unwrap_or(0);
                        let month = parts.get(1).and_then(|m| num(m, 2)).unwrap_or(1);
                        num(s, 2).is_some_and(|d| d >= 1 && d <= days_in_month(year, month))
                    });
                if !ok {
                    return Err(invalid(format!(
                        "Year for {format} must be YYYY[-MM[-DD]] with a real date, got {value:?}"
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// --- WebP ------------------------------------------------------------------

struct WebpChunk<'a> {
    id: [u8; 4],
    /// Borrowed from the input file on parse, owned only
    /// for chunks a rewrite creates/replaces: parsing never
    /// copies a chunk body, so an oversized EXIF/XMP chunk
    /// is refused by its size cap before any copy of it
    /// exists (and image chunks are never duplicated).
    body: Cow<'a, [u8]>,
}

struct WebpFile<'a> {
    chunks: Vec<WebpChunk<'a>>,
    /// Bytes after the last whole chunk: any partial chunk
    /// header inside the RIFF container (lenient reads only),
    /// then everything past the declared RIFF end, verbatim.
    trailing: Cow<'a, [u8]>,
    /// How many of `trailing`'s bytes sat past the declared
    /// RIFF end; the recomputed RIFF size excludes exactly
    /// those, so a trailer stays outside the container.
    outside_riff_len: usize,
}

/// Walk the top-level chunks. Strict mode (rewrites) refuses
/// a declared RIFF size past the file, a chunk whose body
/// runs past its bound, and a partial chunk header inside
/// the container; lenient mode (reads/preview) stops at the
/// first incomplete chunk and keeps what was whole. Bytes
/// past a sane declared RIFF end are trailing verbatim in
/// both modes, never walked.
fn parse_webp<'a>(data: &'a [u8], strict: bool) -> PropertiesResult<WebpFile<'a>> {
    if data.len() < 12 || !data.starts_with(b"RIFF") || &data[8..12] != b"WEBP" {
        return Err(invalid("not a WebP (RIFF/WEBP) file"));
    }
    let declared = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if declared < 4 {
        if strict {
            return Err(invalid(format!(
                "WebP declared RIFF size {declared} is smaller than the WEBP form type; \
                 refusing to rewrite"
            )));
        }
        // Lenient: walk the whole file.
        return parse_webp_chunks(data, data.len(), 0, false);
    }
    let riff_end = 8usize.checked_add(declared);
    match riff_end {
        Some(end) if end <= data.len() => parse_webp_chunks(data, end, data.len() - end, strict),
        _ => {
            if strict {
                return Err(invalid(format!(
                    "WebP declared RIFF size {declared} runs past the end of the file \
                     ({} bytes); refusing to rewrite a truncated WebP",
                    data.len()
                )));
            }
            parse_webp_chunks(data, data.len(), 0, false)
        }
    }
}

fn parse_webp_chunks<'a>(
    data: &'a [u8],
    limit: usize,
    outside_riff_len: usize,
    strict: bool,
) -> PropertiesResult<WebpFile<'a>> {
    let mut chunks = Vec::new();
    let mut pos = 12usize;
    // Set when a final odd chunk's zero pad byte sits just
    // past the declared RIFF end: that byte is the pad, not
    // trailer, so a rewrite consumes it into the container
    // instead of adding a fresh pad ahead of it and growing
    // the file. A nonzero byte there is trailer and stays.
    let mut pad_past_riff = false;
    while pos + 8 <= limit {
        let id: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let body_range = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len).map(|end| (start, end)))
            .filter(|(_, end)| *end <= limit);
        let Some((body_start, body_end)) = body_range else {
            if strict {
                return Err(invalid(format!(
                    "WebP chunk {} declares {len} bytes past the end of the RIFF \
                     container; refusing to rewrite a truncated WebP",
                    id_label(&id)
                )));
            }
            break;
        };
        chunks.push(WebpChunk {
            id,
            body: Cow::Borrowed(&data[body_start..body_end]),
        });
        if chunks.len() > MAX_WEBP_CHUNKS {
            return Err(invalid("implausible WebP chunk count"));
        }
        // Chunks are word-aligned: an odd body carries one pad
        // byte, which a file ending exactly at the body may omit.
        pos = body_end + (len % 2);
        if pos > limit {
            pos = limit;
            pad_past_riff = len % 2 == 1 && data.get(limit) == Some(&0);
        }
    }
    if strict && pos < limit {
        return Err(invalid(format!(
            "WebP RIFF container has {} trailing byte(s) that are not a whole chunk; \
             refusing to rewrite",
            limit - pos
        )));
    }
    let (trailing, outside_riff_len) = if pad_past_riff && pos == limit {
        (
            Cow::Borrowed(&data[limit + 1..]),
            outside_riff_len.saturating_sub(1),
        )
    } else {
        (Cow::Borrowed(&data[pos..]), outside_riff_len)
    };
    Ok(WebpFile {
        chunks,
        trailing,
        outside_riff_len,
    })
}

fn write_webp(webp: &WebpFile) -> PropertiesResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&[0; 4]); // RIFF size, filled below
    out.extend_from_slice(b"WEBP");
    for chunk in &webp.chunks {
        out.extend_from_slice(&chunk.id);
        out.extend_from_slice(&(chunk.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&chunk.body);
        if chunk.body.len() % 2 == 1 {
            out.push(0);
        }
    }
    out.extend_from_slice(&webp.trailing);
    let riff_len = out.len() - 8 - webp.outside_riff_len;
    if riff_len > u32::MAX as usize {
        return Err(invalid("WebP file too large for RIFF size field"));
    }
    out[4..8].copy_from_slice(&(riff_len as u32).to_le_bytes());
    Ok(out)
}

/// The single body for a metadata chunk id, refusing
/// duplicate copies that disagree (identical duplicates
/// consolidate on rewrite).
fn webp_unique_body<'w, 'a: 'w>(
    webp: &'w WebpFile<'a>,
    id: &[u8; 4],
) -> PropertiesResult<Option<&'w [u8]>> {
    let mut bodies = webp
        .chunks
        .iter()
        .filter(|c| &c.id == id)
        .map(|c| c.body.as_ref());
    let first = bodies.next();
    if let Some(first) = first {
        if bodies.any(|b| b != first) {
            return Err(unsupported(format!(
                "WebP with duplicate {} chunks that disagree; refusing to guess which \
                 is authoritative",
                id_label(id)
            )));
        }
    }
    Ok(first)
}

fn webp_fields(webp: &WebpFile) -> Vec<(TagField, String)> {
    // Reads are lenient: first copy of each container wins,
    // corrupt/oversized containers simply contribute nothing.
    let exif = webp
        .chunks
        .iter()
        .find(|c| &c.id == b"EXIF")
        .and_then(|c| exif_tiff_fields(&c.body))
        .unwrap_or_default();
    let xmp = webp
        .chunks
        .iter()
        .find(|c| &c.id == b"XMP ")
        .and_then(|c| xmp_packet_fields(&c.body))
        .unwrap_or_default();
    merge_fields(exif, xmp)
}

pub(crate) fn read_webp_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let webp = parse_webp(data, false)?;
    Ok(TagSet {
        format: TagFormat::WebP,
        fields: webp_fields(&webp),
    })
}

/// Lenient tag fields for the preview pane: whole chunks
/// from the bytes held, never an error.
pub(crate) fn webp_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    match parse_webp(data, false) {
        Ok(webp) => webp_fields(&webp),
        Err(_) => Vec::new(),
    }
}

/// Structural checks before a WebP rewrite: a real image
/// chunk must be present and any `VP8X` must be the single
/// first chunk with its 10-byte body.
fn webp_validate_structure(webp: &WebpFile) -> PropertiesResult<()> {
    let Some(first) = webp.chunks.first() else {
        return Err(unsupported(
            "WebP with no chunks (no image data); refusing to rewrite",
        ));
    };
    if !matches!(&first.id, b"VP8 " | b"VP8L" | b"VP8X") {
        return Err(unsupported(format!(
            "WebP first chunk {} is not VP8 /VP8L/VP8X; refusing to rewrite",
            id_label(&first.id)
        )));
    }
    let vp8x_count = webp.chunks.iter().filter(|c| &c.id == b"VP8X").count();
    if vp8x_count > 1 {
        return Err(unsupported(
            "WebP with duplicate VP8X chunks; refusing to rewrite",
        ));
    }
    if vp8x_count == 1 && &first.id != b"VP8X" {
        return Err(unsupported(
            "WebP VP8X chunk is not first; refusing to rewrite",
        ));
    }
    if &first.id == b"VP8X" && first.body.len() != 10 {
        return Err(invalid(format!(
            "WebP VP8X chunk is {} bytes, not the specified 10; refusing to rewrite",
            first.body.len()
        )));
    }
    let has_image = webp
        .chunks
        .iter()
        .any(|c| matches!(&c.id, b"VP8 " | b"VP8L" | b"ANMF"));
    if !has_image {
        return Err(unsupported(
            "WebP with no VP8 /VP8L/ANMF image data chunk; refusing to rewrite",
        ));
    }
    Ok(())
}

/// Canvas dimensions (and alpha use) from a simple-format
/// bitstream header, for the `VP8X` conversion.
fn webp_bitstream_dimensions(chunk: &WebpChunk) -> PropertiesResult<(u32, u32, bool)> {
    match &chunk.id {
        b"VP8 " => {
            let body = &chunk.body;
            // Frame tag (bit 0 = frame type, 0 = key frame),
            // start code, then 14-bit width/height.
            if body.len() < 10 || body[0] & 1 != 0 || &body[3..6] != b"\x9d\x01\x2a" {
                return Err(unsupported(
                    "WebP VP8 chunk is not a key frame with a readable header; \
                     refusing to convert it to extended format",
                ));
            }
            let width = u16::from_le_bytes([body[6], body[7]]) as u32 & 0x3FFF;
            let height = u16::from_le_bytes([body[8], body[9]]) as u32 & 0x3FFF;
            if width == 0 || height == 0 {
                return Err(unsupported(
                    "WebP VP8 header declares a zero dimension; refusing to convert \
                     it to extended format",
                ));
            }
            Ok((width, height, false))
        }
        b"VP8L" => {
            let body = &chunk.body;
            // Signature byte, then LSB-first: 14-bit width-1,
            // 14-bit height-1, alpha-used bit, 3 version bits
            // (must be zero).
            if body.len() < 5 || body[0] != 0x2F {
                return Err(unsupported(
                    "WebP VP8L chunk has no readable lossless header; refusing to \
                     convert it to extended format",
                ));
            }
            let bits = u32::from_le_bytes(body[1..5].try_into().unwrap());
            if bits >> 29 != 0 {
                return Err(unsupported(
                    "WebP VP8L header carries a nonzero version; refusing to convert \
                     it to extended format",
                ));
            }
            let width = (bits & 0x3FFF) + 1;
            let height = ((bits >> 14) & 0x3FFF) + 1;
            let alpha = bits & (1 << 28) != 0;
            Ok((width, height, alpha))
        }
        _ => Err(unsupported(
            "WebP image chunk is not VP8 /VP8L; refusing to convert it to extended format",
        )),
    }
}

const VP8X_FLAG_ICC: u8 = 0x20;
const VP8X_FLAG_ALPHA: u8 = 0x10;
const VP8X_FLAG_EXIF: u8 = 0x08;
const VP8X_FLAG_XMP: u8 = 0x04;
const VP8X_FLAG_ANIMATION: u8 = 0x02;

/// Insert a `VP8X` chunk when metadata is being created in
/// a simple-format file. Canvas comes from the bitstream
/// header; alpha/animation/ICC presence is carried over.
fn webp_ensure_vp8x(webp: &mut WebpFile) -> PropertiesResult<()> {
    if webp.chunks.first().is_some_and(|c| &c.id == b"VP8X") {
        return Ok(());
    }
    let (width, height, alpha) = webp_bitstream_dimensions(&webp.chunks[0])?;
    let mut flags = 0u8;
    if alpha {
        flags |= VP8X_FLAG_ALPHA;
    }
    if webp.chunks.iter().any(|c| &c.id == b"ALPH") {
        flags |= VP8X_FLAG_ALPHA;
    }
    if webp
        .chunks
        .iter()
        .any(|c| &c.id == b"ANIM" || &c.id == b"ANMF")
    {
        flags |= VP8X_FLAG_ANIMATION;
    }
    let mut body = vec![flags, 0, 0, 0];
    body.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
    body.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
    webp.chunks.insert(
        0,
        WebpChunk {
            id: *b"VP8X",
            body: Cow::Owned(body),
        },
    );
    Ok(())
}

/// Alpha evidence in one image payload: `Some(true)` when
/// an `ALPH` chunk or a VP8L alpha-used bit is present,
/// `Some(false)` when every image chunk is readable and
/// none carries alpha, `None` when a header is too short or
/// an `ANMF` sub-chunk walk cannot complete (absence cannot
/// be proven, so the existing flag bit is kept).
fn webp_alpha_evidence(webp: &WebpFile) -> Option<bool> {
    fn vp8l_alpha(body: &[u8]) -> Option<bool> {
        if body.len() < 5 || body[0] != 0x2F {
            return None;
        }
        let bits = u32::from_le_bytes(body[1..5].try_into().unwrap());
        Some(bits & (1 << 28) != 0)
    }
    let mut unknown = false;
    for chunk in &webp.chunks {
        match &chunk.id {
            b"ALPH" => return Some(true),
            b"VP8L" => match vp8l_alpha(&chunk.body) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => unknown = true,
            },
            b"ANMF" => {
                // 16-byte frame header, then sub-chunks
                // (ALPH / VP8 / VP8L) in chunk form.
                let mut pos = 16usize;
                if chunk.body.len() < pos {
                    unknown = true;
                    continue;
                }
                while pos + 8 <= chunk.body.len() {
                    let id: [u8; 4] = chunk.body[pos..pos + 4].try_into().unwrap();
                    let len = u32::from_le_bytes(chunk.body[pos + 4..pos + 8].try_into().unwrap())
                        as usize;
                    let Some(end) = pos
                        .checked_add(8)
                        .and_then(|start| start.checked_add(len))
                        .filter(|end| *end <= chunk.body.len())
                    else {
                        unknown = true;
                        break;
                    };
                    match &id {
                        b"ALPH" => return Some(true),
                        b"VP8L" => match vp8l_alpha(&chunk.body[pos + 8..end]) {
                            Some(true) => return Some(true),
                            Some(false) => {}
                            None => unknown = true,
                        },
                        _ => {}
                    }
                    pos = end + (len % 2);
                }
                if pos < chunk.body.len()
                    && pos + 8 > chunk.body.len()
                    && chunk.body.len() - pos > 1
                {
                    // Leftover bytes that are not a whole
                    // sub-chunk (a lone pad byte is fine).
                    unknown = true;
                }
            }
            _ => {}
        }
    }
    if unknown {
        None
    } else {
        Some(false)
    }
}

/// Recompute the feature bits from chunk presence on every
/// `VP8X` copy (a duplicate VP8X must not keep a stale flag
/// after strip; edits refuse duplicates earlier): ICC/EXIF/
/// XMP from their chunks, animation from `ANIM`/`ANMF`
/// presence (set and cleared), alpha from `ALPH`/VP8L-alpha
/// evidence (kept when evidence is unreadable). Reserved
/// bits are kept.
fn webp_finalize_flags(webp: &mut WebpFile) {
    let has = |id: &[u8; 4]| webp.chunks.iter().any(|c| &c.id == id);
    let (icc, exif, xmp) = (has(b"ICCP"), has(b"EXIF"), has(b"XMP "));
    let animation = has(b"ANIM") || has(b"ANMF");
    let alpha = webp_alpha_evidence(webp);
    for vp8x in webp.chunks.iter_mut().filter(|c| &c.id == b"VP8X") {
        if let Some(flags) = vp8x.body.to_mut().first_mut() {
            *flags &= !(VP8X_FLAG_ICC | VP8X_FLAG_EXIF | VP8X_FLAG_XMP | VP8X_FLAG_ANIMATION);
            if icc {
                *flags |= VP8X_FLAG_ICC;
            }
            if exif {
                *flags |= VP8X_FLAG_EXIF;
            }
            if xmp {
                *flags |= VP8X_FLAG_XMP;
            }
            if animation {
                *flags |= VP8X_FLAG_ANIMATION;
            }
            match alpha {
                Some(true) => *flags |= VP8X_FLAG_ALPHA,
                Some(false) => *flags &= !VP8X_FLAG_ALPHA,
                None => {}
            }
        }
    }
}

/// Effective EXIF edits seeding a newly created EXIF
/// container with the desired state for its four fields.
/// (An existing container receives only the fields the user
/// actually edited, so unedited entries — including values
/// past the read cap — stay byte-exact.)
fn exif_seed_edits(desired: &[(TagField, String)], edits: &[TagEdit]) -> Vec<TagEdit> {
    EXIF_FIELDS
        .iter()
        .map(|field| match desired.iter().find(|(f, _)| f == field) {
            // An EXIF stamp is always a full date: seeding a
            // year-only / year-month Year the user did not
            // edit would invent a month/day and change the
            // precision reads report. Partial Years stay in
            // XMP until the user edits Year itself.
            Some((_, value))
                if *field == TagField::Year
                    && value.len() < 10
                    && !edits.iter().any(|e| e.field == TagField::Year) =>
            {
                TagEdit::remove(*field)
            }
            Some((_, value)) => TagEdit::set(*field, value.clone()),
            None => TagEdit::remove(*field),
        })
        .collect()
}

/// Splice replacement metadata into the chunk list without
/// cloning an unchanged container: `Some(body)` replaces
/// every copy of that chunk (appended after the image data,
/// EXIF then XMP), `Some(None)` removes every copy, and
/// `None` keeps the existing chunk in place, consolidating
/// identical duplicates to the first copy. Existing bodies
/// are only ever borrowed before this point, so the
/// metadata size caps are checked before any copy of an
/// oversized EXIF/XMP body could be made.
fn webp_replace_metadata(
    webp: &mut WebpFile,
    new_exif: Option<Option<Vec<u8>>>,
    new_xmp: Option<Option<Vec<u8>>>,
    ensure_vp8x: bool,
) -> PropertiesResult<()> {
    let mut kept_exif = false;
    let mut kept_xmp = false;
    webp.chunks.retain(|c| {
        if &c.id == b"EXIF" {
            if new_exif.is_some() || kept_exif {
                return false;
            }
            kept_exif = true;
        }
        if &c.id == b"XMP " {
            if new_xmp.is_some() || kept_xmp {
                return false;
            }
            kept_xmp = true;
        }
        true
    });
    let creates = matches!(&new_exif, Some(Some(_))) || matches!(&new_xmp, Some(Some(_)));
    if ensure_vp8x && (kept_exif || kept_xmp || creates) {
        webp_ensure_vp8x(webp)?;
    }
    if let Some(Some(body)) = new_exif {
        webp.chunks.push(WebpChunk {
            id: *b"EXIF",
            body: Cow::Owned(body),
        });
    }
    if let Some(Some(body)) = new_xmp {
        webp.chunks.push(WebpChunk {
            id: *b"XMP ",
            body: Cow::Owned(body),
        });
    }
    webp_finalize_flags(webp);
    Ok(())
}

pub(crate) fn edit_webp(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    validate_edits(edits, "WebP")?;
    let mut webp = parse_webp(data, true)?;
    webp_validate_structure(&webp)?;
    // Borrowed, not cloned: exif_tiff_apply /
    // xmp_packet_rewrite check their size caps on the slice
    // before copying anything.
    let exif_existing = webp_unique_body(&webp, b"EXIF")?;
    let xmp_existing = webp_unique_body(&webp, b"XMP ")?;
    let desired = desired_state(&webp_fields(&webp), edits);
    let year_edited = edits.iter().any(|e| e.field == TagField::Year);

    let touches_exif = edits.iter().any(|e| EXIF_FIELDS.contains(&e.field));
    let sets_exif = edits
        .iter()
        .any(|e| EXIF_FIELDS.contains(&e.field) && e.value.is_some());
    let sets_xmp_only = edits
        .iter()
        .any(|e| !EXIF_FIELDS.contains(&e.field) && e.value.is_some());

    // EXIF container: when present and an EXIF field is
    // edited, apply only the edited fields (unedited entries
    // stay byte-exact); create seeded with the full desired
    // state when an EXIF field is set on a file without one.
    // An Album-only edit never touches (or is blocked by) a
    // corrupt or oversized EXIF chunk.
    let new_exif: Option<Option<Vec<u8>>> = if exif_existing.is_some() && touches_exif {
        let edited: Vec<TagEdit> = edits
            .iter()
            .filter(|e| EXIF_FIELDS.contains(&e.field))
            .cloned()
            .collect();
        Some(exif_tiff_apply(exif_existing, &edited, "WebP")?)
    } else if exif_existing.is_none() && sets_exif {
        Some(exif_tiff_apply(
            None,
            &exif_seed_edits(&desired, edits),
            "WebP",
        )?)
    } else {
        None
    };
    // XMP container: any edit keeps an existing packet in
    // sync; a packet is created only for fields EXIF cannot
    // hold, seeded with the full desired state.
    let new_xmp: Option<Option<Vec<u8>>> = if xmp_existing.is_some() {
        Some(Some(xmp_packet_rewrite(
            xmp_existing,
            &desired,
            "WebP",
            year_edited,
        )?))
    } else if sets_xmp_only {
        Some(Some(xmp_packet_rewrite(
            None,
            &desired,
            "WebP",
            year_edited,
        )?))
    } else {
        None
    };
    if new_exif.is_none() && new_xmp.is_none() {
        // Removal-only edit with no container to remove from.
        return Ok(data.to_vec());
    }
    webp_replace_metadata(&mut webp, new_exif, new_xmp, true)?;
    write_webp(&webp)
}

pub(crate) fn strip_webp(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if options.exif || options.all_tags {
        // Container removal needs no metadata parse: duplicate
        // or corrupt copies go too, so a privacy strip never
        // claims success while a copy survives.
        let mut webp = parse_webp(data, true)?;
        let count =
            |webp: &WebpFile, id: &[u8; 4]| webp.chunks.iter().filter(|c| &c.id == id).count();
        let (exif_n, xmp_n, icc_n) = (
            count(&webp, b"EXIF"),
            count(&webp, b"XMP "),
            count(&webp, b"ICCP"),
        );
        // Every VP8X copy counts: a duplicate second VP8X
        // keeping a stale metadata flag after the chunks go
        // is still a stale flag to clear.
        let stale_flags = webp
            .chunks
            .iter()
            .filter(|c| &c.id == b"VP8X")
            .filter_map(|c| c.body.first().copied())
            .any(|flags| {
                flags & (VP8X_FLAG_EXIF | VP8X_FLAG_XMP) != 0
                    || (options.all_tags && flags & VP8X_FLAG_ICC != 0)
            });
        let drop_icc = options.all_tags && icc_n > 0;
        if exif_n == 0 && xmp_n == 0 && !drop_icc && !stale_flags {
            return Ok(data.to_vec());
        }
        webp.chunks.retain(|c| {
            &c.id != b"EXIF" && &c.id != b"XMP " && !(options.all_tags && &c.id == b"ICCP")
        });
        webp_finalize_flags(&mut webp);
        let name = |label: &str, n: usize| {
            if n > 1 {
                format!("{label} ({n} chunks)")
            } else {
                label.to_string()
            }
        };
        if exif_n > 0 {
            removed.push(name("WebP EXIF chunk", exif_n));
        }
        if xmp_n > 0 {
            removed.push(name("WebP XMP chunk", xmp_n));
        }
        if drop_icc {
            removed.push(name("WebP ICCP (ICC profile) chunk", icc_n));
        }
        if exif_n == 0 && xmp_n == 0 && !drop_icc && stale_flags {
            removed.push("WebP VP8X metadata feature flags".to_string());
        }
        return write_webp(&webp);
    }
    // Comments only: remove the comment spellings from both
    // containers. A container that cannot be checked refuses
    // by name rather than claiming the comment is gone.
    let mut webp = parse_webp(data, true)?;
    // Borrowed slices: caps are checked before any copy.
    let exif_existing = webp_unique_body(&webp, b"EXIF")?;
    let xmp_existing = webp_unique_body(&webp, b"XMP ")?;
    if exif_existing.is_none() && xmp_existing.is_none() {
        return Ok(data.to_vec());
    }
    let desired: Vec<(TagField, String)> = webp_fields(&webp)
        .into_iter()
        .filter(|(f, _)| *f != TagField::Comment)
        .collect();
    let mut new_exif: Option<Option<Vec<u8>>> = None;
    if let Some(body) = exif_existing {
        // Judged by comment-entry presence across the whole
        // TIFF graph, not by a decoded value in the
        // canonical IFD: an undefined-charset UserComment,
        // a wrong-type XPComment, or a comment tag in the
        // chain/another sub-IFD decodes to nothing yet must
        // not survive a claimed strip. A corrupt/oversized
        // chunk (None) attempts the removal and refuses by
        // name below.
        match exif_tiff_has_comment_payload(body) {
            Some(false) => {}
            _ => {
                // exif_tiff_apply returns None when the last
                // entry went; that drops the chunk.
                new_exif = Some(
                    exif_tiff_apply(Some(body), &[TagEdit::remove(TagField::Comment)], "WebP")
                        .map_err(|e| {
                            unsupported(format!(
                                "WebP comments strip cannot check the EXIF chunk ({e}); \
                             strip EXIF or all tags to remove the chunk"
                            ))
                        })?,
                );
            }
        }
    }
    let mut new_xmp: Option<Option<Vec<u8>>> = None;
    if let Some(body) = xmp_existing {
        match xmp_packet_fields(body) {
            Some(fields) if !fields.iter().any(|(f, _)| *f == TagField::Comment) => {}
            _ => {
                new_xmp = Some(Some(
                    xmp_packet_rewrite(Some(body), &desired, "WebP", false).map_err(|e| {
                        unsupported(format!(
                            "WebP comments strip cannot check the XMP chunk ({e}); \
                             strip EXIF or all tags to remove the chunk"
                        ))
                    })?,
                ));
            }
        }
    }
    if new_exif.is_none() && new_xmp.is_none() {
        return Ok(data.to_vec());
    }
    webp_replace_metadata(&mut webp, new_exif, new_xmp, false)?;
    removed.push("WebP comment (EXIF XPComment/UserComment, XMP dc:description)".to_string());
    write_webp(&webp)
}

// --- GIF -------------------------------------------------------------------

const GIF_XMP_ID: &[u8; 11] = b"XMP DataXMP";
const GIF_ICC_ID: &[u8; 11] = b"ICCRGBG1012";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GifBlockKind {
    Image,
    Extension { label: u8, app: Option<[u8; 11]> },
}

struct GifBlock {
    kind: GifBlockKind,
    /// The block's exact bytes, introducer through terminator.
    raw: Vec<u8>,
    /// Comment extension payload (bounded copy for reading).
    comment: Option<Vec<u8>>,
    /// XMP packet when this is the XMP application extension;
    /// empty with `xmp_oversized` set when past the cap.
    xmp: Option<Vec<u8>>,
    xmp_oversized: bool,
}

impl GifBlock {
    fn is_comment(&self) -> bool {
        matches!(self.kind, GifBlockKind::Extension { label: 0xFE, .. })
    }
    fn is_xmp(&self) -> bool {
        self.xmp.is_some()
    }
    fn is_icc(&self) -> bool {
        matches!(
            self.kind,
            GifBlockKind::Extension { label: 0xFF, app: Some(app) } if &app == GIF_ICC_ID
        )
    }
    fn is_plain_text(&self) -> bool {
        matches!(self.kind, GifBlockKind::Extension { label: 0x01, .. })
    }
}

struct GifFile {
    /// Header + logical screen descriptor + global colour
    /// table, verbatim.
    header: Vec<u8>,
    version87: bool,
    blocks: Vec<GifBlock>,
    /// Bytes past the trailer, verbatim.
    trailing: Vec<u8>,
}

/// The 258-byte XMP magic trailer: `0x01`, `0xFF` down to
/// `0x00`, then the block terminator. A reader walking the
/// raw packet as sub-blocks lands in the ramp and is carried
/// to the terminator.
fn gif_xmp_trailer() -> Vec<u8> {
    let mut trailer = Vec::with_capacity(258);
    trailer.push(0x01);
    trailer.extend((0..=255u8).rev());
    trailer.push(0x00);
    trailer
}

/// When `payload` is nothing but filler a comment value
/// trim would drop (NULs and Unicode whitespace, including
/// the multi-byte forms), the byte count to keep: a
/// trailing incomplete UTF-8 sequence is kept so a filler
/// character split across the collect cap or a sub-block
/// boundary still completes on the next piece. `None` when
/// the payload carries real content.
fn gif_filler_keep(payload: &[u8]) -> Option<usize> {
    let (text, keep) = match std::str::from_utf8(payload) {
        Ok(text) => (text, 0),
        Err(e) if e.error_len().is_none() => {
            // Incomplete sequence at the end.
            let valid = e.valid_up_to();
            (
                std::str::from_utf8(&payload[..valid]).ok()?,
                payload.len() - valid,
            )
        }
        Err(_) => return None,
    };
    text.chars()
        .all(|c| c == '\0' || c.is_whitespace())
        .then_some(keep)
}

/// Walk a sub-block chain starting at `pos` (first length
/// byte). Returns the end offset (past the zero terminator)
/// and up to `collect_cap` payload bytes. `None` when the
/// chain is truncated. With `skip_leading_filler`, leading
/// NUL/whitespace payload is walked past before collecting
/// starts, so a comment padded with a hundred kilobytes of
/// NULs -- or of non-ASCII whitespace, whose multi-byte
/// forms the byte-wise skip cannot see -- cannot shield
/// its real text from the bounded collect (the value trim
/// drops that filler anyway): a collect that fills with
/// nothing but filler is discarded and refilled from where
/// it stopped, however many times that takes.
fn gif_walk_subblocks(
    data: &[u8],
    mut pos: usize,
    collect_cap: usize,
    skip_leading_filler: bool,
) -> Option<(usize, Vec<u8>)> {
    let mut payload = Vec::new();
    let mut collecting = !skip_leading_filler;
    // Set once a full collect is judged to carry real
    // content: the payload never changes after that, so
    // re-running the filler scan for every later sub-block
    // would only repeat the same verdict at full-scan cost
    // per sub-block (a filler-plus-real collect followed by
    // many 1-byte sub-blocks is otherwise quadratic). The
    // leading-filler skip below must not re-arm collecting
    // once this is set.
    let mut collect_done = false;
    loop {
        let len = *data.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            return Some((pos, payload));
        }
        let end = pos.checked_add(len).filter(|end| *end <= data.len())?;
        let mut from = pos;
        if !collecting && !collect_done {
            while from < end
                && (data[from] == 0 || data[from].is_ascii_whitespace() || data[from] == 0x0B)
            {
                from += 1;
            }
            collecting = from < end;
        }
        while collecting && !collect_done && from < end {
            if payload.len() < collect_cap {
                let take = (collect_cap - payload.len()).min(end - from);
                payload.extend_from_slice(&data[from..from + take]);
                from += take;
                continue;
            }
            // Collect full with more payload behind it: only
            // an all-filler collect may be discarded and
            // refilled; real content keeps the cap as before.
            match skip_leading_filler
                .then(|| gif_filler_keep(&payload))
                .flatten()
            {
                Some(keep) => {
                    payload.drain(..payload.len() - keep);
                }
                None => {
                    collect_done = true;
                    collecting = false;
                    break;
                }
            }
        }
        pos = end;
    }
}

/// Find the XMP magic trailer at or after `from`; returns
/// its start offset. Scans for the `01 FF FE` ramp head and
/// verifies the whole sequence, so the search stays linear.
fn gif_find_xmp_trailer(data: &[u8], from: usize) -> Option<usize> {
    let trailer = gif_xmp_trailer();
    let mut pos = from;
    while pos + trailer.len() <= data.len() {
        match data[pos..].windows(3).position(|w| w == [0x01, 0xFF, 0xFE]) {
            Some(at) => {
                let start = pos + at;
                if start + trailer.len() > data.len() {
                    return None;
                }
                if data[start..start + trailer.len()] == trailer[..] {
                    return Some(start);
                }
                pos = start + 1;
            }
            None => return None,
        }
    }
    None
}

/// Whether a byte span looks like the start of an XMP
/// packet: optional BOM/whitespace, then `<`.
fn gif_packet_like(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    if rest.starts_with(&[0xEF, 0xBB, 0xBF]) {
        rest = &rest[3..];
    }
    rest.iter()
        .take(64)
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .is_some_and(|b| *b == b'<')
}

/// Parse one extension block at `pos` (the `0x21` byte).
/// Returns the block and the offset past it, or `None` when
/// truncated (strict callers turn that into a named refusal).
/// `keep_raw` is false on lenient read/preview parses: the
/// block bytes are not copied, only the bounded comment/XMP
/// payloads a read surfaces, so tiny hostile blocks cannot
/// amplify into per-block heap copies.
fn gif_parse_extension(data: &[u8], pos: usize, keep_raw: bool) -> Option<(GifBlock, usize)> {
    let label = *data.get(pos + 1)?;
    let raw_of = |end: usize| {
        if keep_raw {
            data[pos..end].to_vec()
        } else {
            Vec::new()
        }
    };
    // XMP application extension: raw packet + magic trailer
    // (the spec form), or a normal sub-block chain from some
    // writers. The forms are told apart by content, not by
    // the first byte alone: a sub-blocked packet whose first
    // sub-block is exactly 60 bytes starts with `<`, and a
    // raw packet may start with whitespace/BOM. A raw
    // candidate with no magic trailer falls back to the
    // sub-block walk, accepted only when the collected
    // payload itself looks like a packet.
    if label == 0xFF
        && data.get(pos + 2) == Some(&11)
        && data.get(pos + 3..pos + 14) == Some(&GIF_XMP_ID[..])
    {
        let start = pos + 14;
        data.get(start)?;
        let raw_candidate = gif_packet_like(&data[start..]);
        if raw_candidate {
            if let Some(trailer_at) = gif_find_xmp_trailer(data, start) {
                let end = trailer_at + 258;
                // Length-check before copying: an oversized
                // packet is never materialized (the empty
                // form plus the flag is stored; the raw block
                // is still preserved for container strip).
                let oversized = trailer_at - start > MAX_XMP_PACKET_BYTES;
                return Some((
                    GifBlock {
                        kind: GifBlockKind::Extension {
                            label,
                            app: Some(*GIF_XMP_ID),
                        },
                        raw: raw_of(end),
                        comment: None,
                        xmp: Some(if oversized {
                            Vec::new()
                        } else {
                            data[start..trailer_at].to_vec()
                        }),
                        xmp_oversized: oversized,
                    },
                    end,
                ));
            }
        }
        let (end, mut payload) =
            gif_walk_subblocks(data, start, MAX_XMP_PACKET_BYTES + 258, false)?;
        let trailer = gif_xmp_trailer();
        if payload.ends_with(&trailer) {
            payload.truncate(payload.len() - trailer.len());
        }
        if raw_candidate && !gif_packet_like(&payload) {
            return None;
        }
        let oversized = payload.len() > MAX_XMP_PACKET_BYTES;
        return Some((
            GifBlock {
                kind: GifBlockKind::Extension {
                    label,
                    app: Some(*GIF_XMP_ID),
                },
                raw: raw_of(end),
                comment: None,
                xmp: Some(if oversized { Vec::new() } else { payload }),
                xmp_oversized: oversized,
            },
            end,
        ));
    }
    let collect_cap = match label {
        0xFE => MAX_GIF_COMMENT_READ,
        0xFF => 11, // application identifier + auth code
        _ => 0,
    };
    let (end, payload) = gif_walk_subblocks(data, pos + 2, collect_cap, label == 0xFE)?;
    let app = if label == 0xFF && payload.len() == 11 {
        let mut id = [0u8; 11];
        id.copy_from_slice(&payload);
        Some(id)
    } else {
        None
    };
    Some((
        GifBlock {
            kind: GifBlockKind::Extension { label, app },
            raw: raw_of(end),
            comment: (label == 0xFE).then_some(payload),
            xmp: None,
            xmp_oversized: false,
        },
        end,
    ))
}

/// Walk the GIF block stream. Strict mode (rewrites) refuses
/// truncated blocks, a missing trailer and unknown block
/// introducers by name and keeps every block's raw bytes;
/// lenient mode (reads/preview) keeps the whole blocks
/// before the damage but copies no unmanaged block bytes or
/// trailing bytes, only bounded comment/XMP payloads.
fn parse_gif(data: &[u8], strict: bool) -> PropertiesResult<GifFile> {
    let version87 = if data.starts_with(b"GIF87a") {
        true
    } else if data.starts_with(b"GIF89a") {
        false
    } else {
        return Err(invalid("not a GIF87a/GIF89a file"));
    };
    if data.len() < 13 {
        return Err(invalid("truncated GIF header / logical screen descriptor"));
    }
    let packed = data[10];
    let gct_len = if packed & 0x80 != 0 {
        3usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    let header_end = 13 + gct_len;
    if header_end > data.len() {
        return Err(invalid("truncated GIF global colour table"));
    }
    let mut blocks = Vec::new();
    let mut pos = header_end;
    let mut trailing: Vec<u8> = Vec::new();
    let mut saw_trailer = false;
    while pos < data.len() {
        match data[pos] {
            0x3B => {
                saw_trailer = true;
                if strict {
                    trailing = data[pos + 1..].to_vec();
                }
                break;
            }
            0x2C => {
                // Image descriptor (9 bytes), optional local
                // colour table, LZW minimum code size byte,
                // then the image data sub-blocks.
                let descriptor = data.get(pos + 1..pos + 10);
                let Some(descriptor) = descriptor else {
                    if strict {
                        return Err(invalid(
                            "truncated GIF image descriptor; refusing to rewrite",
                        ));
                    }
                    break;
                };
                let lct_len = if descriptor[8] & 0x80 != 0 {
                    3usize << ((descriptor[8] & 0x07) + 1)
                } else {
                    0
                };
                let data_at = pos + 10 + lct_len + 1;
                if data_at > data.len() {
                    if strict {
                        return Err(invalid("truncated GIF image data; refusing to rewrite"));
                    }
                    break;
                }
                match gif_walk_subblocks(data, data_at, 0, false) {
                    Some((end, _)) => {
                        blocks.push(GifBlock {
                            kind: GifBlockKind::Image,
                            raw: if strict {
                                data[pos..end].to_vec()
                            } else {
                                Vec::new()
                            },
                            comment: None,
                            xmp: None,
                            xmp_oversized: false,
                        });
                        pos = end;
                    }
                    None => {
                        if strict {
                            return Err(invalid(
                                "truncated GIF image data sub-blocks; refusing to rewrite",
                            ));
                        }
                        break;
                    }
                }
            }
            0x21 => match gif_parse_extension(data, pos, strict) {
                Some((block, end)) => {
                    blocks.push(block);
                    pos = end;
                }
                None => {
                    if strict {
                        let label = data.get(pos + 1).copied().unwrap_or(0);
                        return Err(invalid(format!(
                            "truncated GIF extension 0x21 0x{label:02X} (or XMP extension \
                             without its magic trailer); refusing to rewrite"
                        )));
                    }
                    break;
                }
            },
            other => {
                if strict {
                    return Err(invalid(format!(
                        "unknown GIF block introducer 0x{other:02X} at offset {pos}; \
                         refusing to rewrite"
                    )));
                }
                break;
            }
        }
        if blocks.len() > MAX_GIF_BLOCKS {
            if strict {
                return Err(invalid(format!(
                    "GIF block count past the {MAX_GIF_BLOCKS}-block limit; \
                     refusing to rewrite"
                )));
            }
            break;
        }
    }
    if strict && !saw_trailer {
        return Err(invalid(
            "GIF has no trailer (0x3B); refusing to rewrite a truncated GIF",
        ));
    }
    Ok(GifFile {
        header: data[..header_end].to_vec(),
        version87,
        blocks,
        trailing,
    })
}

fn write_gif(gif: &GifFile) -> Vec<u8> {
    let mut out = gif.header.clone();
    for block in &gif.blocks {
        out.extend_from_slice(&block.raw);
    }
    out.push(0x3B);
    out.extend_from_slice(&gif.trailing);
    out
}

fn gif_comment_block(value: &str) -> GifBlock {
    let bytes = value.as_bytes();
    let mut raw = vec![0x21, 0xFE];
    for chunk in bytes.chunks(255) {
        raw.push(chunk.len() as u8);
        raw.extend_from_slice(chunk);
    }
    raw.push(0x00);
    GifBlock {
        kind: GifBlockKind::Extension {
            label: 0xFE,
            app: None,
        },
        raw,
        comment: Some(bytes.to_vec()),
        xmp: None,
        xmp_oversized: false,
    }
}

fn gif_xmp_block(packet: &[u8]) -> GifBlock {
    let mut raw = vec![0x21, 0xFF, 11];
    raw.extend_from_slice(GIF_XMP_ID);
    raw.extend_from_slice(packet);
    raw.extend_from_slice(&gif_xmp_trailer());
    GifBlock {
        kind: GifBlockKind::Extension {
            label: 0xFF,
            app: Some(*GIF_XMP_ID),
        },
        raw,
        comment: None,
        xmp: Some(packet.to_vec()),
        xmp_oversized: false,
    }
}

fn gif_comment_value(payload: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(payload);
    let text = text.trim_matches('\0').trim();
    if text.is_empty() {
        None
    } else {
        Some(text.chars().take(4096).collect())
    }
}

fn gif_fields(gif: &GifFile) -> Vec<(TagField, String)> {
    let comment = gif
        .blocks
        .iter()
        .filter_map(|b| b.comment.as_deref())
        .find_map(gif_comment_value);
    let xmp = gif
        .blocks
        .iter()
        .find(|b| b.is_xmp() && !b.xmp_oversized)
        .and_then(|b| b.xmp.as_deref())
        .and_then(xmp_packet_fields)
        .unwrap_or_default();
    let primary: Vec<(TagField, String)> = comment
        .map(|value| vec![(TagField::Comment, value)])
        .unwrap_or_default();
    merge_fields(primary, xmp)
}

pub(crate) fn read_gif_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let gif = parse_gif(data, false)?;
    Ok(TagSet {
        format: TagFormat::Gif,
        fields: gif_fields(&gif),
    })
}

/// Lenient tag fields for the preview pane.
pub(crate) fn gif_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    match parse_gif(data, false) {
        Ok(gif) => gif_fields(&gif),
        Err(_) => Vec::new(),
    }
}

/// The single XMP packet (borrowed; caps were checked
/// before the packet was materialized), refusing oversized
/// packets and duplicate copies that disagree.
fn gif_unique_xmp(gif: &GifFile) -> PropertiesResult<Option<&[u8]>> {
    let mut packets = gif.blocks.iter().filter(|b| b.is_xmp());
    let Some(first) = packets.next() else {
        return Ok(None);
    };
    if first.xmp_oversized || packets.clone().any(|b| b.xmp_oversized) {
        return Err(unsupported(format!(
            "GIF XMP packet is past the {MAX_XMP_PACKET_BYTES}-byte rewrite limit; \
             refusing to rewrite it"
        )));
    }
    let packet = first.xmp.as_deref().unwrap_or_default();
    if packets.any(|b| b.xmp.as_deref() != Some(packet)) {
        return Err(unsupported(
            "GIF with duplicate XMP application extensions that disagree; refusing \
             to guess which is authoritative",
        ));
    }
    Ok(Some(packet))
}

pub(crate) fn edit_gif(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    validate_edits(edits, "GIF")?;
    let mut gif = parse_gif(data, true)?;
    if !gif.blocks.iter().any(|b| b.kind == GifBlockKind::Image) {
        return Err(unsupported(
            "GIF with no image descriptor; refusing to rewrite",
        ));
    }
    let xmp_existing = gif_unique_xmp(&gif)?;
    let desired = desired_state(&gif_fields(&gif), edits);
    let year_edited = edits.iter().any(|e| e.field == TagField::Year);

    let comment_touched = edits.iter().any(|e| e.field == TagField::Comment);
    if !comment_touched {
        // Duplicate comment extensions that disagree are the
        // same ambiguity as duplicate XMP copies: refuse
        // rather than sync one and leave a stale secret in
        // the other. Editing/removing Comment collapses
        // them, and comments strip removes every copy.
        // Compare the full collected text, not the
        // 4096-char display value: duplicates differing
        // only past that cap still disagree.
        let mut values = gif
            .blocks
            .iter()
            .filter(|b| b.is_comment())
            .filter_map(|b| {
                b.comment.as_deref().and_then(|payload| {
                    let text = String::from_utf8_lossy(payload);
                    let text = text.trim_matches('\0').trim();
                    (!text.is_empty()).then(|| text.to_string())
                })
            });
        if let Some(first) = values.next() {
            if values.any(|v| v != first) {
                return Err(unsupported(
                    "GIF with duplicate comment extensions that disagree; refusing \
                     to guess which is authoritative (edit or remove Comment to \
                     collapse them)",
                ));
            }
        }
    }
    let sets_non_comment = edits
        .iter()
        .any(|e| e.field != TagField::Comment && e.value.is_some());
    let had_comment = gif.blocks.iter().any(|b| b.is_comment());
    let had_xmp = xmp_existing.is_some();

    // Comment extension: created/replaced/removed exactly
    // when Comment is edited (all copies collapse to one).
    let new_comment: Option<Option<GifBlock>> = if comment_touched {
        Some(
            desired
                .iter()
                .find(|(f, _)| *f == TagField::Comment)
                .map(|(_, value)| gif_comment_block(value)),
        )
    } else {
        None
    };
    // XMP extension: any edit keeps an existing packet in
    // sync; a packet is created when a field other than
    // Comment is set, seeded with the full desired state.
    let new_xmp: Option<GifBlock> = if had_xmp {
        Some(gif_xmp_block(&xmp_packet_rewrite(
            xmp_existing,
            &desired,
            "GIF",
            year_edited,
        )?))
    } else if sets_non_comment {
        Some(gif_xmp_block(&xmp_packet_rewrite(
            None,
            &desired,
            "GIF",
            year_edited,
        )?))
    } else {
        None
    };
    if new_comment.is_none() && new_xmp.is_none() {
        return Ok(data.to_vec());
    }
    let creates_extension = (new_comment.as_ref().is_some_and(|c| c.is_some()) && !had_comment)
        || (new_xmp.is_some() && !had_xmp);
    let mut new_comment = new_comment;
    let mut new_xmp = new_xmp;
    // Every duplicate XMP copy is dropped when replacing,
    // not just the first: an identical second copy left
    // behind would keep the old values (and brick the next
    // edit as a disagreeing duplicate).
    let replacing_xmp = new_xmp.is_some() && had_xmp;
    let mut blocks: Vec<GifBlock> = Vec::with_capacity(gif.blocks.len() + 2);
    for block in gif.blocks.into_iter() {
        if block.is_comment() && comment_touched {
            if let Some(Some(comment)) = new_comment.take() {
                blocks.push(comment);
            }
            continue;
        }
        if block.is_xmp() && replacing_xmp {
            if let Some(xmp) = new_xmp.take() {
                blocks.push(xmp);
            }
            continue;
        }
        if block.kind == GifBlockKind::Image {
            // Fresh metadata goes before the first frame.
            if let Some(xmp) = new_xmp.take() {
                blocks.push(xmp);
            }
            if let Some(Some(comment)) = new_comment.take() {
                blocks.push(comment);
            }
        }
        blocks.push(block);
    }
    if let Some(xmp) = new_xmp.take() {
        blocks.push(xmp);
    }
    if let Some(Some(comment)) = new_comment.take() {
        blocks.push(comment);
    }
    gif.blocks = blocks;
    if creates_extension && gif.version87 {
        // Extensions are a GIF89a feature.
        gif.header[..6].copy_from_slice(b"GIF89a");
    }
    Ok(write_gif(&gif))
}

pub(crate) fn strip_gif(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if options.exif || options.all_tags {
        // Container removal needs no metadata parse.
        let mut gif = parse_gif(data, true)?;
        let count = |gif: &GifFile, pred: fn(&GifBlock) -> bool| {
            gif.blocks.iter().filter(|b| pred(b)).count()
        };
        let xmp_n = count(&gif, GifBlock::is_xmp);
        let comment_n = count(&gif, GifBlock::is_comment);
        let icc_n = count(&gif, GifBlock::is_icc);
        let plain_n = count(&gif, GifBlock::is_plain_text);
        let drop_comment = options.all_tags && comment_n > 0;
        let drop_icc = options.all_tags && icc_n > 0;
        let drop_plain = options.all_tags && plain_n > 0;
        if xmp_n == 0 && !drop_comment && !drop_icc && !drop_plain {
            return Ok(data.to_vec());
        }
        gif.blocks.retain(|b| {
            !b.is_xmp()
                && !(options.all_tags && (b.is_comment() || b.is_icc() || b.is_plain_text()))
        });
        let name = |label: &str, n: usize| {
            if n > 1 {
                format!("{label} ({n} blocks)")
            } else {
                label.to_string()
            }
        };
        if xmp_n > 0 {
            removed.push(name("GIF XMP application extension", xmp_n));
        }
        if drop_comment {
            removed.push(name("GIF comment extension", comment_n));
        }
        if drop_icc {
            removed.push(name("GIF ICC profile application extension", icc_n));
        }
        if drop_plain {
            removed.push(name("GIF plain text extension", plain_n));
        }
        return Ok(write_gif(&gif));
    }
    // Comments only: comment extensions plus the XMP
    // description, refusing when the XMP cannot be checked.
    let mut gif = parse_gif(data, true)?;
    let xmp_existing = gif_unique_xmp(&gif)?;
    let had_comment = gif.blocks.iter().any(|b| b.is_comment());
    let xmp_has_comment = match xmp_existing {
        None => false,
        Some(packet) => match xmp_packet_fields(packet) {
            Some(fields) => fields.iter().any(|(f, _)| *f == TagField::Comment),
            None => {
                return Err(unsupported(
                    "GIF comments strip cannot check the XMP extension (not UTF-8, \
                     oversized, or cannot be scanned completely); strip EXIF or all \
                     tags to remove it",
                ));
            }
        },
    };
    if !had_comment && !xmp_has_comment {
        return Ok(data.to_vec());
    }
    let desired: Vec<(TagField, String)> = gif_fields(&gif)
        .into_iter()
        .filter(|(f, _)| *f != TagField::Comment)
        .collect();
    let mut new_xmp: Option<GifBlock> = None;
    if xmp_has_comment {
        new_xmp = Some(gif_xmp_block(
            &xmp_packet_rewrite(xmp_existing, &desired, "GIF", false).map_err(|e| {
                unsupported(format!(
                    "GIF comments strip cannot check the XMP extension ({e}); strip \
                     EXIF or all tags to remove it"
                ))
            })?,
        ));
    }
    // Drop every XMP copy when replacing: a privacy strip
    // must not claim the comment is gone while an identical
    // duplicate packet still carries it.
    let replacing_xmp = new_xmp.is_some();
    let mut blocks: Vec<GifBlock> = Vec::with_capacity(gif.blocks.len());
    for block in gif.blocks.into_iter() {
        if block.is_comment() {
            continue;
        }
        if block.is_xmp() && replacing_xmp {
            if let Some(xmp) = new_xmp.take() {
                blocks.push(xmp);
            }
            continue;
        }
        blocks.push(block);
    }
    gif.blocks = blocks;
    removed.push("GIF comment (comment extension, XMP dc:description)".to_string());
    Ok(write_gif(&gif))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::properties::read_tags_from_bytes;

    // --- fixture builders ---------------------------------------------

    fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body_len: usize = chunks.iter().map(|c| c.len()).sum();
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&((4 + body_len) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }

    fn vp8_body(width: u16, height: u16) -> Vec<u8> {
        let mut body = vec![0x10, 0x00, 0x00]; // key frame tag
        body.extend_from_slice(b"\x9d\x01\x2a");
        body.extend_from_slice(&width.to_le_bytes());
        body.extend_from_slice(&height.to_le_bytes());
        body.extend_from_slice(&[0xAB; 24]); // frame payload
        body
    }

    fn vp8l_body(width: u32, height: u32, alpha: bool) -> Vec<u8> {
        let bits = (width - 1) | ((height - 1) << 14) | if alpha { 1 << 28 } else { 0 };
        let mut body = vec![0x2F];
        body.extend_from_slice(&bits.to_le_bytes());
        body.extend_from_slice(&[0xCD; 17]);
        body
    }

    fn vp8x_body(flags: u8, width: u32, height: u32) -> Vec<u8> {
        let mut body = vec![flags, 0, 0, 0];
        body.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
        body.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
        body
    }

    fn simple_webp() -> Vec<u8> {
        webp(&[chunk(b"VP8 ", &vp8_body(320, 240))])
    }

    fn extended_webp() -> Vec<u8> {
        // VP8X (alpha+ICC) + ICCP + ALPH + VP8 + unknown.
        webp(&[
            chunk(
                b"VP8X",
                &vp8x_body(VP8X_FLAG_ALPHA | VP8X_FLAG_ICC, 320, 240),
            ),
            chunk(b"ICCP", b"fake-icc-profile"),
            chunk(b"ALPH", &[0x01, 0x02, 0x03]),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"zzzz", b"unknown-keep-me"),
        ])
    }

    fn animated_webp() -> Vec<u8> {
        let mut anmf = vec![0u8; 16]; // frame header
        anmf.extend_from_slice(&chunk(b"VP8 ", &vp8_body(64, 64)));
        webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_ANIMATION, 64, 64)),
            chunk(b"ANIM", &[0, 0, 0, 255, 0, 0]),
            chunk(b"ANMF", &anmf),
            chunk(b"ANMF", &anmf),
        ])
    }

    fn xmp_packet(title: &str) -> Vec<u8> {
        format!(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
             <rdf:Description rdf:about=\"\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
             xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\">\
             <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{title}</rdf:li></rdf:Alt></dc:title>\
             <dc:creator><rdf:Seq><rdf:li>Packet Artist</rdf:li></rdf:Seq></dc:creator>\
             <photoshop:Headline>Stale Headline</photoshop:Headline>\
             </rdf:Description></rdf:RDF></x:xmpmeta>"
        )
        .into_bytes()
    }

    fn gif_header(version: &[u8; 6]) -> Vec<u8> {
        // 2x2, global colour table of 2 entries.
        let mut out = version.to_vec();
        out.extend_from_slice(&[2, 0, 2, 0, 0x80, 0, 0]);
        out.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        out
    }

    fn gif_image(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x2C, 0, 0, 0, 0, 2, 0, 2, 0, 0];
        out.push(2); // LZW minimum code size
        for part in payload.chunks(255) {
            out.push(part.len() as u8);
            out.extend_from_slice(part);
        }
        out.push(0);
        out
    }

    fn gif_gce() -> Vec<u8> {
        vec![0x21, 0xF9, 4, 0x04, 10, 0, 0, 0]
    }

    fn gif_netscape() -> Vec<u8> {
        let mut out = vec![0x21, 0xFF, 11];
        out.extend_from_slice(b"NETSCAPE2.0");
        out.extend_from_slice(&[3, 1, 0, 0, 0]);
        out
    }

    fn gif_comment_ext(text: &[u8]) -> Vec<u8> {
        let mut out = vec![0x21, 0xFE];
        for part in text.chunks(255) {
            out.push(part.len() as u8);
            out.extend_from_slice(part);
        }
        out.push(0);
        out
    }

    fn gif_xmp_ext(packet: &[u8]) -> Vec<u8> {
        let mut out = vec![0x21, 0xFF, 11];
        out.extend_from_slice(GIF_XMP_ID);
        out.extend_from_slice(packet);
        out.extend_from_slice(&gif_xmp_trailer());
        out
    }

    fn plain_gif() -> Vec<u8> {
        let mut out = gif_header(b"GIF89a");
        out.extend_from_slice(&gif_image(&[0x44, 0x01]));
        out.push(0x3B);
        out
    }

    fn animated_gif() -> Vec<u8> {
        let mut out = gif_header(b"GIF89a");
        out.extend_from_slice(&gif_netscape());
        out.extend_from_slice(&gif_gce());
        out.extend_from_slice(&gif_image(&[0x44, 0x01]));
        out.extend_from_slice(&gif_gce());
        out.extend_from_slice(&gif_image(&[0x55, 0x02, 0x03]));
        out.push(0x3B);
        out
    }

    fn set(field: TagField, value: &str) -> TagEdit {
        TagEdit::set(field, value)
    }

    // --- WebP ----------------------------------------------------------

    #[test]
    fn webp_simple_convert_and_roundtrip() {
        let original = simple_webp();
        let tags = read_tags_from_bytes(&original).unwrap();
        assert_eq!(tags.format, TagFormat::WebP);
        assert!(tags.fields.is_empty());

        let edited = edit_webp(
            &original,
            &[
                set(TagField::Title, "Harbour"),
                set(TagField::Artist, "Ada"),
                set(TagField::Year, "2024-05-01"),
                set(TagField::Comment, "note"),
            ],
        )
        .unwrap();
        // Converted to extended form: VP8X first with EXIF
        // flag + canvas, image chunk byte-exact, EXIF last.
        let parsed = parse_webp(&edited, true).unwrap();
        assert_eq!(&parsed.chunks[0].id, b"VP8X");
        assert_eq!(parsed.chunks[0].body[0] & VP8X_FLAG_EXIF, VP8X_FLAG_EXIF);
        assert_eq!(parsed.chunks[0].body[0] & VP8X_FLAG_XMP, 0);
        assert_eq!(&parsed.chunks[0].body[4..7], &[0x3F, 0x01, 0x00]); // 320-1
        assert_eq!(&parsed.chunks[1].id, b"VP8 ");
        assert_eq!(
            parsed.chunks[1].body.as_ref(),
            vp8_body(320, 240).as_slice()
        );
        assert_eq!(&parsed.chunks[2].id, b"EXIF");

        let tags = read_webp_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Harbour"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
        assert_eq!(tags.get(TagField::Year), Some("2024-05-01"));
        assert_eq!(tags.get(TagField::Comment), Some("note"));

        // Removal drops the EXIF chunk and clears the flag,
        // keeping the (valid) VP8X shell.
        let cleared = edit_webp(
            &edited,
            &[
                TagEdit::remove(TagField::Title),
                TagEdit::remove(TagField::Artist),
                TagEdit::remove(TagField::Year),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        let parsed = parse_webp(&cleared, true).unwrap();
        assert!(parsed.chunks.iter().all(|c| &c.id != b"EXIF"));
        assert_eq!(parsed.chunks[0].body[0] & VP8X_FLAG_EXIF, 0);
        assert!(read_webp_tags(&cleared).unwrap().fields.is_empty());
    }

    #[test]
    fn webp_vp8l_alpha_flag_on_convert() {
        let original = webp(&[chunk(b"VP8L", &vp8l_body(17, 9, true))]);
        let edited = edit_webp(&original, &[set(TagField::Album, "Lossless")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        assert_eq!(&parsed.chunks[0].id, b"VP8X");
        let flags = parsed.chunks[0].body[0];
        assert_eq!(flags & VP8X_FLAG_ALPHA, VP8X_FLAG_ALPHA);
        assert_eq!(flags & VP8X_FLAG_XMP, VP8X_FLAG_XMP);
        assert_eq!(&parsed.chunks[0].body[4..7], &[16, 0, 0]);
        assert_eq!(&parsed.chunks[0].body[7..10], &[8, 0, 0]);
        // Album has no EXIF home: XMP only, no EXIF chunk.
        assert!(parsed.chunks.iter().any(|c| &c.id == b"XMP "));
        assert!(parsed.chunks.iter().all(|c| &c.id != b"EXIF"));
        assert_eq!(
            read_webp_tags(&edited).unwrap().get(TagField::Album),
            Some("Lossless")
        );
    }

    #[test]
    fn webp_extended_preserves_unknown_and_icc() {
        let original = extended_webp();
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let ids: Vec<&[u8; 4]> = parsed.chunks.iter().map(|c| &c.id).collect();
        assert_eq!(
            ids,
            vec![b"VP8X", b"ICCP", b"ALPH", b"VP8 ", b"zzzz", b"EXIF"]
        );
        assert_eq!(parsed.chunks[1].body.as_ref(), b"fake-icc-profile");
        assert_eq!(parsed.chunks[4].body.as_ref(), b"unknown-keep-me");
        let flags = parsed.chunks[0].body[0];
        assert_eq!(
            flags & (VP8X_FLAG_ALPHA | VP8X_FLAG_ICC | VP8X_FLAG_EXIF),
            VP8X_FLAG_ALPHA | VP8X_FLAG_ICC | VP8X_FLAG_EXIF
        );
    }

    #[test]
    fn webp_xmp_read_edit_sync_and_headline_drop() {
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &xmp_packet("Packet Title")),
        ]);
        let tags = read_webp_tags(&original).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Packet Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Packet Artist"));

        // Editing Title creates EXIF and rewrites XMP so the
        // stale dc:title and photoshop:Headline cannot win.
        let edited = edit_webp(&original, &[set(TagField::Title, "New Title")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let xmp = parsed.chunks.iter().find(|c| &c.id == b"XMP ").unwrap();
        let packet = String::from_utf8_lossy(&xmp.body);
        assert!(packet.contains("New Title"), "{packet}");
        assert!(!packet.contains("Packet Title"), "{packet}");
        assert!(!packet.contains("Stale Headline"), "{packet}");
        // Artist seeded into the new EXIF from the packet.
        let tags = read_webp_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Packet Artist"));
        let flags = parsed.chunks[0].body[0];
        assert_eq!(
            flags & (VP8X_FLAG_EXIF | VP8X_FLAG_XMP),
            VP8X_FLAG_EXIF | VP8X_FLAG_XMP
        );
    }

    #[test]
    fn webp_all_fields_via_xmp() {
        let edited = edit_webp(
            &simple_webp(),
            &[
                set(TagField::Title, "T"),
                set(TagField::Album, "Al"),
                set(TagField::Track, "3"),
                set(TagField::Genre, "Jazz"),
                set(TagField::Composer, "Comp"),
            ],
        )
        .unwrap();
        let tags = read_webp_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Album), Some("Al"));
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));
        assert_eq!(tags.get(TagField::Composer), Some("Comp"));
        // Track total refuses by name.
        let err = edit_webp(&simple_webp(), &[set(TagField::Track, "3/12")]).unwrap_err();
        assert!(err.to_string().contains("Track total"), "{err}");
        // Impossible year refuses by name.
        let err = edit_webp(&simple_webp(), &[set(TagField::Year, "2024-02-30")]).unwrap_err();
        assert!(err.to_string().contains("real date"), "{err}");
    }

    #[test]
    fn webp_animated_metadata_after_frames() {
        let original = animated_webp();
        let edited = edit_webp(&original, &[set(TagField::Comment, "loop")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let ids: Vec<&[u8; 4]> = parsed.chunks.iter().map(|c| &c.id).collect();
        assert_eq!(ids, vec![b"VP8X", b"ANIM", b"ANMF", b"ANMF", b"EXIF"]);
        assert_eq!(
            parsed.chunks[0].body[0] & VP8X_FLAG_ANIMATION,
            VP8X_FLAG_ANIMATION
        );
        assert_eq!(
            read_webp_tags(&edited).unwrap().get(TagField::Comment),
            Some("loop")
        );
    }

    #[test]
    fn webp_trailing_bytes_carried_verbatim() {
        let mut original = simple_webp();
        original.extend_from_slice(b"TRAILER!");
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        assert!(edited.ends_with(b"TRAILER!"));
        // RIFF size excludes the trailer; a second edit sees
        // the same shape.
        let declared = u32::from_le_bytes(edited[4..8].try_into().unwrap()) as usize;
        assert_eq!(8 + declared, edited.len() - 8);
        let again = edit_webp(&edited, &[set(TagField::Title, "U")]).unwrap();
        assert!(again.ends_with(b"TRAILER!"));
        assert_eq!(
            read_webp_tags(&again).unwrap().get(TagField::Title),
            Some("U")
        );
    }

    #[test]
    fn webp_strip_semantics() {
        let original = edit_webp(
            &extended_webp(),
            &[
                set(TagField::Title, "T"),
                set(TagField::Comment, "secret"),
                set(TagField::Album, "Al"),
            ],
        )
        .unwrap();
        // Comments only: comment gone, title/album/ICC stay.
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &original,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let tags = read_webp_tags(&stripped).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Album), Some("Al"));
        assert_eq!(removed.len(), 1);
        // EXIF strip: both containers gone, ICC kept, flags clear.
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &original,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_webp(&stripped, true).unwrap();
        assert!(parsed
            .chunks
            .iter()
            .all(|c| &c.id != b"EXIF" && &c.id != b"XMP "));
        assert!(parsed.chunks.iter().any(|c| &c.id == b"ICCP"));
        assert_eq!(
            parsed.chunks[0].body[0] & (VP8X_FLAG_EXIF | VP8X_FLAG_XMP),
            0
        );
        assert_eq!(removed.len(), 2);
        // All tags: ICC goes too.
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &original,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_webp(&stripped, true).unwrap();
        assert!(parsed.chunks.iter().all(|c| &c.id != b"ICCP"));
        assert_eq!(parsed.chunks[0].body[0] & VP8X_FLAG_ICC, 0);
        assert_eq!(removed.len(), 3);
        // Nothing to strip: byte-identical, nothing reported.
        let mut removed = Vec::new();
        let same = strip_webp(
            &simple_webp(),
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(same, simple_webp());
        assert!(removed.is_empty());
    }

    #[test]
    fn webp_hostile_shapes_refuse_by_name() {
        // Declared RIFF size past the file.
        let mut bad = simple_webp();
        bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = edit_webp(&bad, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(
            err.to_string().contains("past the end of the file"),
            "{err}"
        );
        // Reads stay lenient.
        assert!(read_webp_tags(&bad).is_ok());
        // Truncated chunk body.
        let mut bad = simple_webp();
        bad.truncate(bad.len() - 5);
        let err = edit_webp(&bad, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err}");
        // Duplicate EXIF copies that disagree.
        let exif_a = exif_tiff_apply(None, &[set(TagField::Title, "A")], "WebP")
            .unwrap()
            .unwrap();
        let exif_b = exif_tiff_apply(None, &[set(TagField::Title, "B")], "WebP")
            .unwrap()
            .unwrap();
        let dup = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif_a),
            chunk(b"EXIF", &exif_b),
        ]);
        let err = edit_webp(&dup, &[set(TagField::Title, "C")]).unwrap_err();
        assert!(err.to_string().contains("duplicate EXIF"), "{err}");
        // Identical duplicates consolidate.
        let dup_same = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif_a),
            chunk(b"EXIF", &exif_a),
        ]);
        let edited = edit_webp(&dup_same, &[set(TagField::Artist, "Ada")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        assert_eq!(parsed.chunks.iter().filter(|c| &c.id == b"EXIF").count(), 1);
        // No image chunk.
        let no_image = webp(&[chunk(b"VP8X", &vp8x_body(0, 10, 10))]);
        let err = edit_webp(&no_image, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("no VP8"), "{err}");
        // Non-UTF-8 XMP blocks an edit that must sync it, but
        // an EXIF strip still removes the chunk.
        let bad_xmp = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &[0xFF, 0xFE, 0x00]),
        ]);
        let err = edit_webp(&bad_xmp, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("not UTF-8"), "{err}");
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &bad_xmp,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(parse_webp(&stripped, true)
            .unwrap()
            .chunks
            .iter()
            .all(|c| &c.id != b"XMP "));
    }

    #[test]
    fn webp_removal_only_on_bare_file_is_identity() {
        let original = simple_webp();
        let out = edit_webp(&original, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert_eq!(out, original);
    }

    // --- GIF -----------------------------------------------------------

    #[test]
    fn gif_comment_roundtrip_and_subblocks() {
        let original = plain_gif();
        let tags = read_tags_from_bytes(&original).unwrap();
        assert_eq!(tags.format, TagFormat::Gif);
        assert!(tags.fields.is_empty());

        let long = "x".repeat(600);
        let edited = edit_gif(&original, &[set(TagField::Comment, &long)]).unwrap();
        // Sub-blocks capped at 255: 600 = 255 + 255 + 90.
        let parsed = parse_gif(&edited, true).unwrap();
        let comment = parsed.blocks.iter().find(|b| b.is_comment()).unwrap();
        assert_eq!(comment.raw[2], 255);
        assert_eq!(comment.raw[2 + 1 + 255], 255);
        assert_eq!(comment.raw[2 + 2 * (1 + 255)], 90);
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Comment),
            Some(long.as_str())
        );
        // Comment-only edit creates no XMP.
        assert!(parsed.blocks.iter().all(|b| !b.is_xmp()));
        // Image block byte-exact.
        assert!(edited
            .windows(gif_image(&[0x44, 0x01]).len())
            .any(|w| w == gif_image(&[0x44, 0x01]).as_slice()));

        let cleared = edit_gif(&edited, &[TagEdit::remove(TagField::Comment)]).unwrap();
        assert_eq!(cleared, original);
    }

    #[test]
    fn gif_xmp_create_sync_and_trailer() {
        let original = animated_gif();
        let edited = edit_gif(
            &original,
            &[
                set(TagField::Title, "Loop"),
                set(TagField::Artist, "Ada"),
                set(TagField::Comment, "note"),
                set(TagField::Album, "Al"),
            ],
        )
        .unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        // NETSCAPE loop and both frames preserved.
        assert!(edited
            .windows(gif_netscape().len())
            .any(|w| w == gif_netscape().as_slice()));
        assert_eq!(
            parsed
                .blocks
                .iter()
                .filter(|b| b.kind == GifBlockKind::Image)
                .count(),
            2
        );
        // XMP block carries the exact magic trailer.
        let xmp = parsed.blocks.iter().find(|b| b.is_xmp()).unwrap();
        assert!(xmp.raw.ends_with(&gif_xmp_trailer()));
        let tags = read_gif_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Loop"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
        assert_eq!(tags.get(TagField::Comment), Some("note"));
        assert_eq!(tags.get(TagField::Album), Some("Al"));

        // A later Comment edit syncs the XMP description.
        let edited = edit_gif(&edited, &[set(TagField::Comment, "changed")]).unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        let packet = String::from_utf8_lossy(
            parsed
                .blocks
                .iter()
                .find(|b| b.is_xmp())
                .unwrap()
                .xmp
                .as_deref()
                .unwrap(),
        );
        assert!(packet.contains("changed"), "{packet}");
        assert!(!packet.contains(">note<"), "{packet}");
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Comment),
            Some("changed")
        );
    }

    #[test]
    fn gif_reads_existing_comment_and_xmp() {
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(b"hello gif"));
        original.extend_from_slice(&gif_xmp_ext(&xmp_packet("Packet Title")));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        original.extend_from_slice(b"trailing");
        let tags = read_gif_tags(&original).unwrap();
        assert_eq!(tags.get(TagField::Comment), Some("hello gif"));
        assert_eq!(tags.get(TagField::Title), Some("Packet Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Packet Artist"));
        // Trailing bytes past the trailer survive an edit.
        let edited = edit_gif(&original, &[set(TagField::Genre, "Jazz")]).unwrap();
        assert!(edited.ends_with(b"trailing"));
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Genre),
            Some("Jazz")
        );
    }

    #[test]
    fn gif_subblocked_xmp_read() {
        // Some writers store the packet as normal sub-blocks.
        let packet = xmp_packet("Sub Blocked");
        let mut ext = vec![0x21, 0xFF, 11];
        ext.extend_from_slice(GIF_XMP_ID);
        for part in packet.chunks(200) {
            ext.push(part.len() as u8);
            ext.extend_from_slice(part);
        }
        ext.push(0);
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&ext);
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Title),
            Some("Sub Blocked")
        );
        // Editing rewrites it in the canonical raw+trailer form.
        let edited = edit_gif(&original, &[set(TagField::Title, "Canonical")]).unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        let xmp = parsed.blocks.iter().find(|b| b.is_xmp()).unwrap();
        assert!(xmp.raw.ends_with(&gif_xmp_trailer()));
    }

    #[test]
    fn gif87a_upgrades_on_extension_create() {
        let mut original = gif_header(b"GIF87a");
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        let edited = edit_gif(&original, &[set(TagField::Comment, "hi")]).unwrap();
        assert!(edited.starts_with(b"GIF89a"));
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Comment),
            Some("hi")
        );
    }

    #[test]
    fn gif_strip_semantics() {
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_netscape());
        original.extend_from_slice(&gif_comment_ext(b"secret"));
        let mut icc = vec![0x21, 0xFF, 11];
        icc.extend_from_slice(GIF_ICC_ID);
        icc.extend_from_slice(&[3, 1, 2, 3, 0]);
        original.extend_from_slice(&icc);
        original.extend_from_slice(&gif_xmp_ext(&xmp_packet("T")));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);

        // Comments only: comment ext gone, XMP title stays.
        let mut removed = Vec::new();
        let stripped = strip_gif(
            &original,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_gif(&stripped, true).unwrap();
        assert!(parsed.blocks.iter().all(|b| !b.is_comment()));
        assert!(parsed.blocks.iter().any(|b| b.is_xmp()));
        assert_eq!(removed.len(), 1);
        // EXIF strip: XMP gone, comment + ICC stay.
        let mut removed = Vec::new();
        let stripped = strip_gif(
            &original,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_gif(&stripped, true).unwrap();
        assert!(parsed.blocks.iter().all(|b| !b.is_xmp()));
        assert!(parsed.blocks.iter().any(|b| b.is_comment()));
        assert!(parsed.blocks.iter().any(|b| b.is_icc()));
        // All tags: everything metadata-shaped goes, loop stays.
        let mut removed = Vec::new();
        let stripped = strip_gif(
            &original,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_gif(&stripped, true).unwrap();
        assert!(parsed
            .blocks
            .iter()
            .all(|b| !b.is_xmp() && !b.is_comment() && !b.is_icc()));
        assert!(stripped
            .windows(gif_netscape().len())
            .any(|w| w == gif_netscape().as_slice()));
        assert_eq!(removed.len(), 3);
        // Nothing to strip: identity.
        let mut removed = Vec::new();
        let same = strip_gif(
            &plain_gif(),
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(same, plain_gif());
        assert!(removed.is_empty());
    }

    #[test]
    fn gif_hostile_shapes_refuse_by_name() {
        // Missing trailer.
        let mut bad = plain_gif();
        bad.pop();
        let err = edit_gif(&bad, &[set(TagField::Comment, "x")]).unwrap_err();
        assert!(err.to_string().contains("no trailer"), "{err}");
        assert!(read_gif_tags(&bad).is_ok());
        // Truncated sub-block.
        let mut bad = gif_header(b"GIF89a");
        bad.extend_from_slice(&[0x21, 0xFE, 200, b'a', b'b']);
        let err = edit_gif(&bad, &[set(TagField::Comment, "x")]).unwrap_err();
        assert!(err.to_string().contains("truncated GIF extension"), "{err}");
        // Unknown block introducer.
        let mut bad = gif_header(b"GIF89a");
        bad.extend_from_slice(&[0x99, 0x3B]);
        let err = edit_gif(&bad, &[set(TagField::Comment, "x")]).unwrap_err();
        assert!(
            err.to_string().contains("unknown GIF block introducer"),
            "{err}"
        );
        // XMP without magic trailer.
        let mut bad = gif_header(b"GIF89a");
        bad.extend_from_slice(&[0x21, 0xFF, 11]);
        bad.extend_from_slice(GIF_XMP_ID);
        bad.extend_from_slice(b"<x:xmpmeta>no trailer");
        bad.push(0x3B);
        let err = edit_gif(&bad, &[set(TagField::Title, "x")]).unwrap_err();
        assert!(err.to_string().contains("magic trailer"), "{err}");
        // Duplicate XMP copies that disagree.
        let mut dup = gif_header(b"GIF89a");
        dup.extend_from_slice(&gif_xmp_ext(&xmp_packet("A")));
        dup.extend_from_slice(&gif_xmp_ext(&xmp_packet("B")));
        dup.extend_from_slice(&gif_image(&[0x44, 0x01]));
        dup.push(0x3B);
        let err = edit_gif(&dup, &[set(TagField::Title, "C")]).unwrap_err();
        assert!(err.to_string().contains("duplicate XMP"), "{err}");
        // Track total refuses by name.
        let err = edit_gif(&plain_gif(), &[set(TagField::Track, "1/9")]).unwrap_err();
        assert!(err.to_string().contains("Track total"), "{err}");
    }

    #[test]
    fn gif_removal_only_on_bare_file_is_identity() {
        let original = plain_gif();
        let out = edit_gif(&original, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert_eq!(out, original);
    }

    // --- hostile sweeps --------------------------------------------------

    #[test]
    fn truncation_sweeps_never_panic() {
        let webp = edit_webp(
            &extended_webp(),
            &[set(TagField::Title, "T"), set(TagField::Album, "Al")],
        )
        .unwrap();
        let gif = edit_gif(
            &animated_gif(),
            &[set(TagField::Title, "T"), set(TagField::Comment, "c")],
        )
        .unwrap();
        for len in 0..=webp.len() {
            let prefix = &webp[..len];
            let _ = read_webp_tags(prefix);
            let _ = webp_tag_fields(prefix);
            let _ = edit_webp(prefix, &[set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_webp(
                prefix,
                StripOptions {
                    all_tags: true,
                    comments: true,
                    exif: true,
                },
                &mut removed,
            );
        }
        for len in 0..=gif.len() {
            let prefix = &gif[..len];
            let _ = read_gif_tags(prefix);
            let _ = gif_tag_fields(prefix);
            let _ = edit_gif(prefix, &[set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_gif(
                prefix,
                StripOptions {
                    all_tags: true,
                    comments: true,
                    exif: true,
                },
                &mut removed,
            );
        }
    }

    #[test]
    fn byte_mutation_sweeps_never_panic() {
        let webp = edit_webp(&simple_webp(), &[set(TagField::Title, "T")]).unwrap();
        let gif = edit_gif(&plain_gif(), &[set(TagField::Comment, "c")]).unwrap();
        for at in 0..webp.len() {
            let mut mutated = webp.clone();
            mutated[at] ^= 0xFF;
            let _ = read_webp_tags(&mutated);
            let _ = edit_webp(&mutated, &[set(TagField::Artist, "A")]);
            let mut removed = Vec::new();
            let _ = strip_webp(
                &mutated,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            );
        }
        for at in 0..gif.len() {
            let mut mutated = gif.clone();
            mutated[at] ^= 0xFF;
            let _ = read_gif_tags(&mutated);
            let _ = edit_gif(&mutated, &[set(TagField::Title, "T")]);
            let mut removed = Vec::new();
            let _ = strip_gif(
                &mutated,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            );
        }
    }
    // --- review-fix regressions ---------------------------------------

    fn packet_with(body: &str) -> Vec<u8> {
        format!(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
             <rdf:Description rdf:about=\"\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
             xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
             xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\">\
             {body}</rdf:Description></rdf:RDF></x:xmpmeta>"
        )
        .into_bytes()
    }

    #[test]
    fn gif_duplicate_identical_xmp_consolidates_edit_and_strip() {
        // Two identical XMP extensions (Title + secret
        // description): an edit must replace both copies, and
        // a comments strip must not leave the secret behind.
        let packet = packet_with(
            "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Old</rdf:li></rdf:Alt></dc:title>\
             <dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">secret-desc</rdf:li></rdf:Alt></dc:description>",
        );
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_xmp_ext(&packet));
        original.extend_from_slice(&gif_xmp_ext(&packet));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);

        let edited = edit_gif(&original, &[set(TagField::Title, "New")]).unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        assert_eq!(parsed.blocks.iter().filter(|b| b.is_xmp()).count(), 1);
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Title),
            Some("New")
        );
        // The next edit is not bricked by a disagreeing copy.
        let again = edit_gif(&edited, &[set(TagField::Title, "Newer")]).unwrap();
        assert_eq!(
            read_gif_tags(&again).unwrap().get(TagField::Title),
            Some("Newer")
        );

        let mut removed = Vec::new();
        let stripped = strip_gif(
            &original,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(
            !stripped
                .windows(b"secret-desc".len())
                .any(|w| w == b"secret-desc"),
            "duplicate XMP copy survived comments strip"
        );
        assert_eq!(
            read_gif_tags(&stripped).unwrap().get(TagField::Title),
            Some("Old")
        );
        assert_eq!(removed.len(), 1);
    }

    #[test]
    fn nested_headline_packet_is_linear_and_fallbacks_work() {
        // Thousands of nested unclosed Headline elements with
        // no dc:title: the fallback shares the budgeted parse,
        // so this returns instead of rescanning per element.
        let mut packet = String::from(
            "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\">\
             <rdf:Description rdf:about=\"\">",
        );
        for _ in 0..20_000 {
            packet.push_str("<photoshop:Headline>");
        }
        packet.push_str("</rdf:Description></rdf:RDF>");
        let fields = xmp_packet_fields(packet.as_bytes()).unwrap();
        assert!(fields.iter().all(|(f, _)| *f != TagField::Title));

        // Element and attribute fallback forms still read.
        let packet = packet_with(
            "<photoshop:Headline>Headline Title</photoshop:Headline>\
             <photoshop:DateCreated>2019-03-04T05:06:07Z</photoshop:DateCreated>",
        );
        let fields = xmp_packet_fields(&packet).unwrap();
        assert!(fields.contains(&(TagField::Title, "Headline Title".to_string())));
        assert!(fields.contains(&(TagField::Year, "2019-03-04".to_string())));
        let packet = packet_with("");
        let packet = String::from_utf8(packet)
            .unwrap()
            .replace(
                "rdf:about=\"\"",
                "rdf:about=\"\" photoshop:Headline=\"Attr Title\"",
            )
            .into_bytes();
        let fields = xmp_packet_fields(&packet).unwrap();
        assert!(fields.contains(&(TagField::Title, "Attr Title".to_string())));
    }

    #[test]
    fn webp_oversized_exif_title_capped_not_bricking_or_truncated() {
        // A 5000-char EXIF Title (past the 4096-char read cap)
        // reads capped, seeds a bounded XMP on an Album edit,
        // and is not truncated in EXIF by unrelated edits.
        let long_title = "T".repeat(5000);
        let exif = exif_tiff_apply(None, &[set(TagField::Title, &long_title)], "WebP")
            .unwrap()
            .unwrap();
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
        ]);
        let tags = read_webp_tags(&original).unwrap();
        assert_eq!(tags.get(TagField::Title).unwrap().chars().count(), 4096);

        let edited = edit_webp(&original, &[set(TagField::Album, "Al")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let xmp = parsed.chunks.iter().find(|c| &c.id == b"XMP ").unwrap();
        assert!(xmp.body.len() <= MAX_XMP_PACKET_BYTES);
        // EXIF chunk byte-exact: the full title survives.
        let exif_after = parsed.chunks.iter().find(|c| &c.id == b"EXIF").unwrap();
        assert_eq!(exif_after.body.as_ref(), exif.as_slice());
        // A second edit is not refused by our own packet.
        let again = edit_webp(&edited, &[set(TagField::Genre, "Jazz")]).unwrap();
        assert_eq!(
            read_webp_tags(&again).unwrap().get(TagField::Genre),
            Some("Jazz")
        );
        // An unrelated EXIF-field edit also preserves it.
        let artist = edit_webp(&original, &[set(TagField::Artist, "Ada")]).unwrap();
        let parsed = parse_webp(&artist, true).unwrap();
        let exif_after = parsed.chunks.iter().find(|c| &c.id == b"EXIF").unwrap();
        assert!(exif_after.body.len() > 10_000, "{}", exif_after.body.len());
        assert_eq!(
            read_webp_tags(&artist).unwrap().get(TagField::Artist),
            Some("Ada")
        );
    }

    #[test]
    fn xmp_impossible_date_degrades_and_track_range_refuses() {
        // Feb 30 reads as year-only in both formats and does
        // not block an unrelated edit.
        let packet = packet_with("<xmp:CreateDate>2024-02-30T10:00:00Z</xmp:CreateDate>");
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        assert_eq!(
            read_webp_tags(&original).unwrap().get(TagField::Year),
            Some("2024")
        );
        let edited = edit_webp(&original, &[set(TagField::Artist, "Ada")]).unwrap();
        assert_eq!(
            read_webp_tags(&edited).unwrap().get(TagField::Year),
            Some("2024")
        );
        let mut gif = gif_header(b"GIF89a");
        gif.extend_from_slice(&gif_xmp_ext(&packet));
        gif.extend_from_slice(&gif_image(&[0x44, 0x01]));
        gif.push(0x3B);
        assert_eq!(
            read_gif_tags(&gif).unwrap().get(TagField::Year),
            Some("2024")
        );
        let edited = edit_gif(&gif, &[set(TagField::Artist, "Ada")]).unwrap();
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Year),
            Some("2024")
        );

        // Track past u32 refuses by name in both formats; the
        // u32 maximum round-trips.
        for err in [
            edit_webp(&simple_webp(), &[set(TagField::Track, "999999999999")]).unwrap_err(),
            edit_gif(&plain_gif(), &[set(TagField::Track, "4294967296")]).unwrap_err(),
        ] {
            assert!(err.to_string().contains("fits u32"), "{err}");
        }
        let edited = edit_webp(&simple_webp(), &[set(TagField::Track, "4294967295")]).unwrap();
        assert_eq!(
            read_webp_tags(&edited).unwrap().get(TagField::Track),
            Some("4294967295")
        );
    }

    #[test]
    fn webp_vp8x_flags_recomputed_from_chunks() {
        // Flags 0x00 with ALPH + ANIM + ANMF: an edit sets
        // alpha + animation (and EXIF) from chunk presence.
        let mut anmf = vec![0u8; 16];
        anmf.extend_from_slice(&chunk(b"VP8 ", &vp8_body(64, 64)));
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(0, 64, 64)),
            chunk(b"ALPH", &[0x01, 0x02]),
            chunk(b"ANIM", &[0, 0, 0, 255, 0, 0]),
            chunk(b"ANMF", &anmf),
        ]);
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let flags = parsed.chunks[0].body[0];
        assert_eq!(
            flags & (VP8X_FLAG_ALPHA | VP8X_FLAG_ANIMATION | VP8X_FLAG_EXIF),
            VP8X_FLAG_ALPHA | VP8X_FLAG_ANIMATION | VP8X_FLAG_EXIF
        );

        // Stale alpha/animation bits clear when no chunk
        // carries them.
        let original = webp(&[
            chunk(
                b"VP8X",
                &vp8x_body(VP8X_FLAG_ALPHA | VP8X_FLAG_ANIMATION, 320, 240),
            ),
            chunk(b"VP8 ", &vp8_body(320, 240)),
        ]);
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        assert_eq!(
            parsed.chunks[0].body[0] & (VP8X_FLAG_ALPHA | VP8X_FLAG_ANIMATION),
            0
        );

        // Alpha carried inside an ANMF frame (VP8L alpha bit)
        // sets the flag.
        let mut anmf = vec![0u8; 16];
        anmf.extend_from_slice(&chunk(b"VP8L", &vp8l_body(64, 64, true)));
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(0, 64, 64)),
            chunk(b"ANIM", &[0, 0, 0, 255, 0, 0]),
            chunk(b"ANMF", &anmf),
        ]);
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        assert_eq!(parsed.chunks[0].body[0] & VP8X_FLAG_ALPHA, VP8X_FLAG_ALPHA);

        // Duplicate VP8X: EXIF strip clears the stale flag on
        // every copy.
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(0, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
        ]);
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &original,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let parsed = parse_webp(&stripped, true).unwrap();
        assert!(parsed
            .chunks
            .iter()
            .filter(|c| &c.id == b"VP8X")
            .all(|c| c.body[0] & VP8X_FLAG_EXIF == 0));
    }

    #[test]
    fn gif_oversized_raw_xmp_and_block_cap() {
        // Raw XMP past the packet cap: lenient read surfaces
        // nothing, edit refuses by name, container strip
        // still removes the block.
        let mut packet =
            packet_with("<dc:title><rdf:Alt><rdf:li>Big</rdf:li></rdf:Alt></dc:title>");
        packet.resize(MAX_XMP_PACKET_BYTES + 1, b' ');
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_xmp_ext(&packet));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert!(read_gif_tags(&original).unwrap().fields.is_empty());
        let err = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("rewrite limit"), "{err}");
        let mut removed = Vec::new();
        let stripped = strip_gif(
            &original,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(parse_gif(&stripped, true)
            .unwrap()
            .blocks
            .iter()
            .all(|b| !b.is_xmp()));

        // Empty comment extensions past the block cap refuse
        // rewrites by name; lenient reads stay bounded.
        let mut flood = gif_header(b"GIF89a");
        for _ in 0..=MAX_GIF_BLOCKS {
            flood.extend_from_slice(&[0x21, 0xFE, 0x00]);
        }
        flood.extend_from_slice(&gif_image(&[0x44, 0x01]));
        flood.push(0x3B);
        let err = edit_gif(&flood, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("block count"), "{err}");
        assert!(read_gif_tags(&flood).is_ok());
    }

    #[test]
    fn gif_duplicate_comments_and_no_image() {
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(b"first"));
        original.extend_from_slice(&gif_comment_ext(b"second-secret"));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        // Unrelated edit refuses; touching Comment collapses.
        let err = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("duplicate comment"), "{err}");
        let edited = edit_gif(&original, &[set(TagField::Comment, "one")]).unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        assert_eq!(parsed.blocks.iter().filter(|b| b.is_comment()).count(), 1);
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Comment),
            Some("one")
        );

        // No image descriptor: edits refuse, container strip
        // still removes metadata.
        let mut no_image = gif_header(b"GIF89a");
        no_image.extend_from_slice(&gif_xmp_ext(&xmp_packet("T")));
        no_image.push(0x3B);
        let err = edit_gif(&no_image, &[set(TagField::Title, "X")]).unwrap_err();
        assert!(err.to_string().contains("no image descriptor"), "{err}");
        let mut removed = Vec::new();
        let stripped = strip_gif(
            &no_image,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(parse_gif(&stripped, true)
            .unwrap()
            .blocks
            .iter()
            .all(|b| !b.is_xmp()));
    }

    #[test]
    fn gif_xmp_forms_and_comment_filler() {
        // Sub-blocked XMP whose first sub-block is exactly 60
        // bytes (starts with '<' on the wire) still reads.
        let packet = xmp_packet("Sixty");
        let mut ext = vec![0x21, 0xFF, 11];
        ext.extend_from_slice(GIF_XMP_ID);
        ext.push(60);
        ext.extend_from_slice(&packet[..60]);
        for part in packet[60..].chunks(200) {
            ext.push(part.len() as u8);
            ext.extend_from_slice(part);
        }
        ext.push(0);
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&ext);
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Title),
            Some("Sixty")
        );

        // Whitespace-prefixed raw packet with magic trailer.
        let mut raw_packet = b"  \n".to_vec();
        raw_packet.extend_from_slice(&xmp_packet("Spaced"));
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_xmp_ext(&raw_packet));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Title),
            Some("Spaced")
        );

        // NUL filler cannot shield a comment from read/sync.
        let mut comment = vec![0u8; 100_000];
        comment.extend_from_slice(b"hello filler");
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(&comment));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Comment),
            Some("hello filler")
        );
        let edited = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap();
        assert_eq!(
            read_gif_tags(&edited).unwrap().get(TagField::Comment),
            Some("hello filler")
        );

        // Long comment divergence pinned: the comment block
        // stays byte-exact, the XMP copy carries the capped
        // form.
        let long_comment = "c".repeat(5000);
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(long_comment.as_bytes()));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        let edited = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap();
        let parsed = parse_gif(&edited, true).unwrap();
        let comment_block = parsed.blocks.iter().find(|b| b.is_comment()).unwrap();
        assert_eq!(comment_block.raw, gif_comment_ext(long_comment.as_bytes()));
        let packet = String::from_utf8_lossy(
            parsed
                .blocks
                .iter()
                .find(|b| b.is_xmp())
                .unwrap()
                .xmp
                .as_deref()
                .unwrap(),
        );
        assert!(packet.contains(&"c".repeat(4096)), "capped copy seeded");
        assert!(!packet.contains(&"c".repeat(4097)), "copy is capped");
    }

    #[test]
    fn create_date_stamp_preserved_until_year_edited() {
        let packet = packet_with(
            "<dc:title><rdf:Alt><rdf:li>Stamped</rdf:li></rdf:Alt></dc:title>\
             <xmp:CreateDate>2024-05-01T13:45:30Z</xmp:CreateDate>",
        );
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        // Unrelated edit keeps the full stamp.
        let edited = edit_webp(&original, &[set(TagField::Artist, "Ada")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let body = String::from_utf8_lossy(
            &parsed
                .chunks
                .iter()
                .find(|c| &c.id == b"XMP ")
                .unwrap()
                .body,
        );
        assert!(body.contains("2024-05-01T13:45:30Z"), "{body}");
        // Editing Year replaces it at date precision.
        let edited = edit_webp(&original, &[set(TagField::Year, "2025")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let body = String::from_utf8_lossy(
            &parsed
                .chunks
                .iter()
                .find(|c| &c.id == b"XMP ")
                .unwrap()
                .body,
        );
        assert!(
            body.contains("<xmp:CreateDate>2025</xmp:CreateDate>"),
            "{body}"
        );
        assert!(!body.contains("13:45:30"), "{body}");
    }

    #[test]
    fn webp_odd_pad_past_riff_end_does_not_grow() {
        // Final odd chunk, zero pad byte just past the
        // declared RIFF end: rewrites consume it as the pad
        // instead of growing the file each time.
        let mut original = webp(&[
            chunk(b"VP8X", &vp8x_body(0, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"zzzz", b"odd"),
        ]);
        // chunk() already appended the pad inside the RIFF;
        // shrink the declared size so the pad sits outside.
        let declared = u32::from_le_bytes(original[4..8].try_into().unwrap());
        original[4..8].copy_from_slice(&(declared - 1).to_le_bytes());
        let edited = edit_webp(&original, &[set(TagField::Title, "T")]).unwrap();
        let again = edit_webp(&edited, &[set(TagField::Title, "U")]).unwrap();
        assert_eq!(edited.len(), again.len());
        assert_eq!(
            read_webp_tags(&again).unwrap().get(TagField::Title),
            Some("U")
        );
    }
    #[test]
    fn incomplete_xmp_scan_refuses_edit_and_strip_both_formats() {
        // A packet the tag scan cannot finish -- tag cap
        // reached with managed properties past it, or an
        // unterminated comment swallowing them -- must fail
        // closed: edits refuse by name instead of silently
        // losing the value, and comments strip refuses
        // instead of claiming a surviving description gone.
        let mut capped = "<a/>".repeat(70_000);
        capped.push_str(
            "<dc:title><rdf:Alt><rdf:li>OldSecret</rdf:li></rdf:Alt></dc:title>\
             <dc:description><rdf:Alt><rdf:li>secret-desc</rdf:li></rdf:Alt></dc:description>",
        );
        let shapes = [
            packet_with(&capped),
            packet_with(
                "<dc:title><rdf:Alt><rdf:li>Old</rdf:li></rdf:Alt></dc:title>\
                 <!-- unclosed \
                 <dc:description><rdf:Alt><rdf:li>secret-desc</rdf:li></rdf:Alt></dc:description>",
            ),
            packet_with(
                "<![CDATA[unclosed \
                 <dc:description><rdf:Alt><rdf:li>secret-desc</rdf:li></rdf:Alt></dc:description>",
            ),
        ];
        for packet in &shapes {
            assert!(xmp_packet_fields(packet).is_none());
            // GIF: edit and comments strip both refuse.
            let mut gif = gif_header(b"GIF89a");
            gif.extend_from_slice(&gif_xmp_ext(packet));
            gif.extend_from_slice(&gif_image(&[0x44, 0x01]));
            gif.push(0x3B);
            let err = edit_gif(&gif, &[set(TagField::Title, "New")]).unwrap_err();
            assert!(
                err.to_string().contains("cannot be scanned completely"),
                "{err}"
            );
            let mut removed = Vec::new();
            let err = strip_gif(
                &gif,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("cannot check the XMP extension"),
                "{err}"
            );
            assert!(removed.is_empty());
            // WebP: same refusals.
            let webp_file = webp(&[
                chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
                chunk(b"VP8 ", &vp8_body(320, 240)),
                chunk(b"XMP ", packet),
            ]);
            let err = edit_webp(&webp_file, &[set(TagField::Title, "New")]).unwrap_err();
            assert!(
                err.to_string().contains("cannot be scanned completely"),
                "{err}"
            );
            let mut removed = Vec::new();
            let err = strip_webp(
                &webp_file,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("cannot be scanned completely"),
                "{err}"
            );
            assert!(removed.is_empty());
            // Container strip still removes the packet whole.
            let mut removed = Vec::new();
            let stripped = strip_webp(
                &webp_file,
                StripOptions {
                    exif: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .unwrap();
            assert!(!stripped
                .windows(b"secret-desc".len())
                .any(|w| w == b"secret-desc"));
        }
    }

    /// Hand-built little-endian TIFF with duplicate managed
    /// entries: IFD0 entries plus an optional Exif sub-IFD.
    fn tiff_with_duplicates(ifd0: &[(u16, u16, Vec<u8>)], exif: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
        let ifd_len = |n: usize| 2 + 12 * n + 4;
        let ifd0_count = ifd0.len() + usize::from(!exif.is_empty());
        let data_start = 8 + ifd_len(ifd0_count);
        let overflow: usize = ifd0
            .iter()
            .map(|(_, _, v)| {
                if v.len() > 4 {
                    v.len() + (v.len() % 2)
                } else {
                    0
                }
            })
            .sum();
        let exif_at = data_start + overflow;
        let mut out = Vec::new();
        out.extend_from_slice(b"II*\0");
        out.extend_from_slice(&8u32.to_le_bytes());
        let write_ifd = |out: &mut Vec<u8>,
                         entries: &[(u16, u16, Vec<u8>)],
                         extra: Option<(u16, u32)>,
                         data_at: usize| {
            let count = entries.len() + usize::from(extra.is_some());
            out.extend_from_slice(&(count as u16).to_le_bytes());
            let mut cursor = data_at;
            let mut blobs: Vec<u8> = Vec::new();
            for (tag, ty, value) in entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&ty.to_le_bytes());
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                if value.len() <= 4 {
                    let mut inline = value.clone();
                    inline.resize(4, 0);
                    out.extend_from_slice(&inline);
                } else {
                    out.extend_from_slice(&(cursor as u32).to_le_bytes());
                    cursor += value.len() + (value.len() % 2);
                    blobs.extend_from_slice(value);
                    if value.len() % 2 == 1 {
                        blobs.push(0);
                    }
                }
            }
            if let Some((tag, target)) = extra {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&4u16.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&target.to_le_bytes());
            }
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&blobs);
        };
        write_ifd(
            &mut out,
            ifd0,
            (!exif.is_empty()).then_some((0x8769, exif_at as u32)),
            data_start,
        );
        if !exif.is_empty() {
            let exif_data_at = exif_at + ifd_len(exif.len());
            write_ifd(&mut out, exif, None, exif_data_at);
        }
        out
    }

    fn xp_bytes(text: &str) -> Vec<u8> {
        let mut out: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn duplicate_managed_exif_entries_do_not_shadow_strip() {
        // First XPComment empty, second carrying the secret,
        // plus an XMP description: read surfaces the secret
        // and comments strip really removes every copy.
        let exif = tiff_with_duplicates(
            &[
                (0x9C9C, 1, vec![0, 0]),
                (0x9C9C, 1, xp_bytes("exif-secret")),
            ],
            &[],
        );
        let packet = packet_with(
            "<dc:description><rdf:Alt><rdf:li>xmp-secret</rdf:li></rdf:Alt></dc:description>",
        );
        let original = webp(&[
            chunk(
                b"VP8X",
                &vp8x_body(VP8X_FLAG_EXIF | VP8X_FLAG_XMP, 320, 240),
            ),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
            chunk(b"XMP ", &packet),
        ]);
        assert_eq!(
            read_webp_tags(&original).unwrap().get(TagField::Comment),
            Some("exif-secret")
        );
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &original,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed.len(), 1);
        assert!(
            !stripped
                .windows(xp_bytes("exif-secret").len())
                .any(|w| w == xp_bytes("exif-secret")),
            "duplicate XPComment survived comments strip"
        );
        assert!(!stripped
            .windows(b"xmp-secret".len())
            .any(|w| w == b"xmp-secret"));
        assert_eq!(
            read_webp_tags(&stripped).unwrap().get(TagField::Comment),
            None
        );

        // Same class across the other managed tags: first
        // copy empty/unparseable, second copy real.
        let fields = exif_tiff_fields(&tiff_with_duplicates(
            &[
                (0x9C9B, 1, vec![0, 0]), // XPTitle empty
                (0x9C9B, 1, xp_bytes("Dup Title")),
                (0x010E, 2, b"\0".to_vec()), // ImageDescription empty
                (0x010E, 2, b"Legacy Title\0".to_vec()),
                (0x9C9D, 1, vec![0, 0]), // XPAuthor empty
                (0x9C9D, 1, xp_bytes("Dup Artist")),
                (0x013B, 2, b"\0".to_vec()), // Artist empty
                (0x013B, 2, b"Legacy Artist\0".to_vec()),
            ],
            &[
                (0x9286, 7, b"ASCII\0\0\0\0".to_vec()), // UserComment empty
                (0x9286, 7, b"ASCII\0\0\0dup user comment\0".to_vec()),
                (0x9003, 2, b"0000:00:00 00:00:00\0".to_vec()),
                (0x9003, 2, b"2020:03:04 01:02:03\0".to_vec()),
            ],
        ))
        .unwrap();
        assert!(fields.contains(&(TagField::Title, "Dup Title".to_string())));
        assert!(fields.contains(&(TagField::Artist, "Dup Artist".to_string())));
        assert!(fields.contains(&(TagField::Comment, "dup user comment".to_string())));
        assert!(fields.contains(&(TagField::Year, "2020-03-04".to_string())));
        // CreateDate duplicates when DateTimeOriginal absent,
        // and the legacy ASCII fallbacks behind empty XP
        // copies.
        let fields = exif_tiff_fields(&tiff_with_duplicates(
            &[
                (0x9C9B, 1, vec![0, 0]),
                (0x010E, 2, b"\0".to_vec()),
                (0x010E, 2, b"Legacy Title\0".to_vec()),
                (0x9C9D, 1, vec![0, 0]),
                (0x013B, 2, b"Legacy Artist\0".to_vec()),
            ],
            &[
                (0x9004, 2, b"\0".to_vec()),
                (0x9004, 2, b"2018:06:07 08:09:10\0".to_vec()),
            ],
        ))
        .unwrap();
        assert!(fields.contains(&(TagField::Title, "Legacy Title".to_string())));
        assert!(fields.contains(&(TagField::Artist, "Legacy Artist".to_string())));
        assert!(fields.contains(&(TagField::Year, "2018-06-07".to_string())));
    }

    #[test]
    fn gif_filler_ascii_whitespace_and_duplicate_comment_tail() {
        // Vertical-tab / form-feed filler cannot shield a
        // comment from the bounded collect either.
        let mut comment = vec![0x0Bu8; 50_000];
        comment.extend_from_slice(&[0x0C; 50_000]);
        comment.extend_from_slice(b"hello filler");
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(&comment));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Comment),
            Some("hello filler")
        );

        // Duplicate comments differing only past the
        // 4096-char display cap still disagree on an
        // unrelated edit.
        let first = "c".repeat(5000);
        let mut second = "c".repeat(4999);
        second.push('d');
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&gif_comment_ext(first.as_bytes()));
        original.extend_from_slice(&gif_comment_ext(second.as_bytes()));
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        let err = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap_err();
        assert!(err.to_string().contains("disagree"), "{err}");
    }

    #[test]
    fn impossible_time_create_date_not_preserved() {
        // Real date, impossible time: an unrelated sync edit
        // degrades the stamp to the date instead of writing
        // the impossible time back verbatim.
        let packet = packet_with(
            "<dc:title><rdf:Alt><rdf:li>Stamped</rdf:li></rdf:Alt></dc:title>\
             <xmp:CreateDate>2024-02-29T25:99:99Z</xmp:CreateDate>",
        );
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let edited = edit_webp(&original, &[set(TagField::Artist, "Ada")]).unwrap();
        let parsed = parse_webp(&edited, true).unwrap();
        let body = String::from_utf8_lossy(
            &parsed
                .chunks
                .iter()
                .find(|c| &c.id == b"XMP ")
                .unwrap()
                .body,
        );
        assert!(body.contains("2024-02-29"), "{body}");
        assert!(!body.contains("25:99:99"), "{body}");
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn unclosed_managed_xmp_refuses_edit_and_strip_both_formats() {
        // A managed element with no matching close: its text
        // must not survive a rewrite/strip that claims the
        // property replaced or removed, in either format.
        let packet = packet_with("<dc:description>secret-desc");
        assert!(xmp_packet_fields(&packet).is_none());
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let mut removed = Vec::new();
        let err = strip_webp(
            &webp_file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot be scanned completely"),
            "{err}"
        );
        assert!(removed.is_empty());
        let err = edit_webp(&webp_file, &[set(TagField::Title, "New")]).unwrap_err();
        assert!(
            err.to_string().contains("cannot be scanned completely"),
            "{err}"
        );
        // Container strip still removes the packet whole.
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &webp_file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(!contains_bytes(&stripped, b"secret-desc"));

        let mut gif = gif_header(b"GIF89a");
        gif.extend_from_slice(&gif_xmp_ext(&packet));
        gif.extend_from_slice(&gif_image(&[0x44, 0x01]));
        gif.push(0x3B);
        let mut removed = Vec::new();
        let err = strip_gif(
            &gif,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot check the XMP extension"),
            "{err}"
        );
        assert!(removed.is_empty());
        let err = edit_gif(&gif, &[set(TagField::Title, "New")]).unwrap_err();
        assert!(
            err.to_string().contains("cannot be scanned completely"),
            "{err}"
        );

        // Unclosed title edited to a new value refuses too,
        // rather than leaving the old text as bare text.
        let packet = packet_with("<dc:title>OldSecret");
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let err = edit_webp(&webp_file, &[set(TagField::Title, "New")]).unwrap_err();
        assert!(
            err.to_string().contains("cannot be scanned completely"),
            "{err}"
        );

        // Neighbours: an unclosed photoshop mirror still
        // reads as the Title fallback, but a rewrite (where
        // mirrors are managed removals) refuses; an
        // attribute-form description on an unclosed
        // Description has an exact span and strips cleanly;
        // an RDF element that never closes refuses instead
        // of being replaced by a fresh packet that would
        // discard unknown properties.
        let packet = packet_with("<photoshop:Headline>Headline Secret");
        let fields = xmp_packet_fields(&packet).unwrap();
        assert!(fields.contains(&(TagField::Title, "Headline Secret".to_string())));
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        assert!(edit_webp(&webp_file, &[set(TagField::Title, "New")]).is_err());

        let packet = b"<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" \
            xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
            dc:description=\"attr-secret\"></rdf:RDF>"
            .to_vec();
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let mut removed = Vec::new();
        let stripped = strip_webp(
            &webp_file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed.len(), 1);
        assert!(!contains_bytes(&stripped, b"attr-secret"));

        let packet = b"<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" \
            xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <dc:description>secret-desc</dc:description>\
            <dc:subject>unknown-keep</dc:subject>"
            .to_vec();
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let mut removed = Vec::new();
        assert!(strip_webp(
            &webp_file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .is_err());
        assert!(removed.is_empty());
    }

    #[test]
    fn budget_shielded_xmp_description_refuses_strip_and_edit() {
        // Eight nested managed wrappers around a long
        // description exhaust the element-value work budget
        // before the description is evaluated. The skip
        // must report incompleteness: a comments strip must
        // not claim the shielded description gone, and an
        // unrelated edit must not silently drop it.
        let wrappers = [
            "dc:title",
            "dc:creator",
            "pdf:Keywords",
            "xmp:CreateDate",
            "xmpDM:album",
            "xmpDM:trackNumber",
            "xmpDM:composer",
            "xmpDM:artist",
        ];
        let mut body = String::new();
        for wrapper in wrappers {
            body.push_str(&format!("<{wrapper}>"));
        }
        body.push_str("<dc:description>");
        body.push_str(&"f".repeat(70_000));
        body.push_str("secret-desc</dc:description>");
        for wrapper in wrappers.iter().rev() {
            body.push_str(&format!("</{wrapper}>"));
        }
        let packet = packet_with(&body);
        assert!(packet.len() < MAX_XMP_PACKET_BYTES);
        assert!(xmp_packet_fields(&packet).is_none());

        let exif = exif_tiff_apply(None, &[set(TagField::Comment, "exif comment")], "WebP")
            .unwrap()
            .unwrap();
        let webp_file = webp(&[
            chunk(
                b"VP8X",
                &vp8x_body(VP8X_FLAG_EXIF | VP8X_FLAG_XMP, 320, 240),
            ),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
            chunk(b"XMP ", &packet),
        ]);
        let mut removed = Vec::new();
        let err = strip_webp(
            &webp_file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot be scanned completely"),
            "{err}"
        );
        assert!(removed.is_empty());
        assert!(edit_webp(&webp_file, &[set(TagField::Artist, "Ada")]).is_err());

        let mut gif = gif_header(b"GIF89a");
        gif.extend_from_slice(&gif_comment_ext(b"gif comment"));
        gif.extend_from_slice(&gif_xmp_ext(&packet));
        gif.extend_from_slice(&gif_image(&[0x44, 0x01]));
        gif.push(0x3B);
        let mut removed = Vec::new();
        let err = strip_gif(
            &gif,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot check the XMP extension"),
            "{err}"
        );
        assert!(removed.is_empty());
        assert!(edit_gif(&gif, &[set(TagField::Artist, "Ada")]).is_err());

        // The same nesting at a size the budget covers
        // still refuses: each wrapper's value is its inner
        // text, so seeding a strip from the parsed fields
        // would migrate the description text into the
        // wrapper fields and write it back as e.g. Title
        // while claiming the comment removed.
        let mut body = String::new();
        for wrapper in wrappers {
            body.push_str(&format!("<{wrapper}>"));
        }
        body.push_str("<dc:description>secret-desc</dc:description>");
        for wrapper in wrappers.iter().rev() {
            body.push_str(&format!("</{wrapper}>"));
        }
        let packet = packet_with(&body);
        assert!(xmp_packet_fields(&packet).is_none());
        let webp_file = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_XMP, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"XMP ", &packet),
        ]);
        let mut removed = Vec::new();
        assert!(strip_webp(
            &webp_file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .is_err());
        assert!(removed.is_empty());
    }

    /// Little-endian TIFF whose IFD0 is empty and chains to
    /// an IFD1 carrying `entries`.
    fn tiff_with_chain(entries: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
        let ifd1_at = 8 + 2 + 4;
        let data_at = ifd1_at + 2 + 12 * entries.len() + 4;
        let mut out = Vec::new();
        out.extend_from_slice(b"II*\0");
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // IFD0: no entries
        out.extend_from_slice(&(ifd1_at as u32).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut cursor = data_at;
        let mut blobs: Vec<u8> = Vec::new();
        for (tag, ty, value) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            if value.len() <= 4 {
                let mut inline = value.clone();
                inline.resize(4, 0);
                out.extend_from_slice(&inline);
            } else {
                out.extend_from_slice(&(cursor as u32).to_le_bytes());
                cursor += value.len() + (value.len() % 2);
                blobs.extend_from_slice(value);
                if value.len() % 2 == 1 {
                    blobs.push(0);
                }
            }
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&blobs);
        out
    }

    #[test]
    fn exif_comment_presence_across_tiff_graph_strip() {
        // Managed comment entries that do not decode, or sit
        // outside their canonical IFD, must not survive a
        // claimed comments strip.
        let packet = packet_with(
            "<dc:description><rdf:Alt><rdf:li>xmp-secret</rdf:li></rdf:Alt></dc:description>",
        );
        let mut undefined_charset = vec![0u8; 8];
        undefined_charset.extend_from_slice(b"exif-secret");
        let mut nul_unit_first = vec![0u8, 0];
        nul_unit_first.extend_from_slice(&xp_bytes("exif-secret"));
        // GPS sub-IFD carrying a UserComment.
        let gps_tiff = {
            let gps_at = 8 + 2 + 12 + 4;
            let comment = b"ASCII\0\0\0exif-secret\0".to_vec();
            let data_at = gps_at + 2 + 12 + 4;
            let mut out = Vec::new();
            out.extend_from_slice(b"II*\0");
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&0x8825u16.to_le_bytes()); // GPS pointer
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&(gps_at as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&0x9286u16.to_le_bytes()); // UserComment
            out.extend_from_slice(&7u16.to_le_bytes());
            out.extend_from_slice(&(comment.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data_at as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&comment);
            out
        };
        let shapes: Vec<Vec<u8>> = vec![
            // Undefined-charset UserComment (spec-allowed).
            tiff_with_duplicates(&[], &[(0x9286, 7, undefined_charset)]),
            // Wrong-type XPComment (ASCII instead of BYTE).
            tiff_with_duplicates(&[(0x9C9C, 2, b"exif-secret\0".to_vec())], &[]),
            // XPComment text after a leading NUL unit.
            tiff_with_duplicates(&[(0x9C9C, 1, nul_unit_first)], &[]),
            // XPComment in the IFD0 chain IFD (IFD1).
            tiff_with_chain(&[(0x9C9C, 1, xp_bytes("exif-secret"))]),
            // UserComment in the GPS sub-IFD.
            gps_tiff,
        ];
        for exif in shapes {
            let original = webp(&[
                chunk(
                    b"VP8X",
                    &vp8x_body(VP8X_FLAG_EXIF | VP8X_FLAG_XMP, 320, 240),
                ),
                chunk(b"VP8 ", &vp8_body(320, 240)),
                chunk(b"EXIF", &exif),
                chunk(b"XMP ", &packet),
            ]);
            let mut removed = Vec::new();
            let stripped = strip_webp(
                &original,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .unwrap();
            assert_eq!(removed.len(), 1);
            assert!(
                !contains_bytes(&stripped, b"exif-secret")
                    && !contains_bytes(&stripped, &xp_bytes("exif-secret")),
                "undecodable/non-canonical EXIF comment survived strip"
            );
            assert!(!contains_bytes(&stripped, b"xmp-secret"));
            assert_eq!(
                read_webp_tags(&stripped).unwrap().get(TagField::Comment),
                None
            );
        }

        // Empty comment entries carry no payload: strip is
        // a byte-identical no-op claiming nothing.
        let exif = tiff_with_duplicates(&[(0x9C9C, 1, vec![0, 0])], &[]);
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
        ]);
        let mut removed = Vec::new();
        let same = strip_webp(
            &original,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(same, original);
        assert!(removed.is_empty());

        // Edits purge managed copies outside the canonical
        // IFD too: a chain-IFD title/comment cannot outlive
        // the field being replaced, and a canonical
        // CreateDate is kept in step with a Year edit.
        let exif = tiff_with_chain(&[
            (0x9C9B, 1, xp_bytes("Old Chain Title")),
            (0x9C9C, 1, xp_bytes("old chain comment")),
        ]);
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
        ]);
        let edited = edit_webp(
            &original,
            &[
                set(TagField::Title, "New Title"),
                set(TagField::Comment, "new comment"),
            ],
        )
        .unwrap();
        assert!(!contains_bytes(&edited, &xp_bytes("Old Chain Title")));
        assert!(!contains_bytes(&edited, &xp_bytes("old chain comment")));
        let tags = read_webp_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Comment), Some("new comment"));

        let exif = tiff_with_duplicates(&[], &[(0x9004, 2, b"2018:06:07 08:09:10\0".to_vec())]);
        let original = webp(&[
            chunk(b"VP8X", &vp8x_body(VP8X_FLAG_EXIF, 320, 240)),
            chunk(b"VP8 ", &vp8_body(320, 240)),
            chunk(b"EXIF", &exif),
        ]);
        let edited = edit_webp(&original, &[set(TagField::Year, "2025")]).unwrap();
        assert!(!contains_bytes(&edited, b"2018:06:07"));
        assert!(contains_bytes(&edited, b"2025:06:07 08:09:10"));
        assert_eq!(
            read_webp_tags(&edited).unwrap().get(TagField::Year),
            Some("2025-06-07")
        );
    }

    #[test]
    fn conflicting_namespace_declarations_refuse_rewrite_and_strip() {
        // dc declared to a wrong URI at the root and
        // correctly on the inner Description (or the
        // reverse): the flat scan cannot judge the
        // description's namespace, so it fails closed
        // instead of letting a strip claim it gone.
        for packet in [
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://example.invalid/wrong\">\
             <rdf:Description rdf:about=\"\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
             <dc:description>secret-desc</dc:description>\
             </rdf:Description></rdf:RDF></x:xmpmeta>",
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
             <rdf:Description rdf:about=\"\" \
             xmlns:dc=\"http://example.invalid/wrong\">\
             <dc:description>secret-desc</dc:description>\
             </rdf:Description></rdf:RDF></x:xmpmeta>",
        ] {
            let packet = packet.as_bytes();
            assert!(xmp_packet_fields(packet).is_none());
            let exif = exif_tiff_apply(None, &[set(TagField::Comment, "exif comment")], "WebP")
                .unwrap()
                .unwrap();
            let webp_file = webp(&[
                chunk(
                    b"VP8X",
                    &vp8x_body(VP8X_FLAG_EXIF | VP8X_FLAG_XMP, 320, 240),
                ),
                chunk(b"VP8 ", &vp8_body(320, 240)),
                chunk(b"EXIF", &exif),
                chunk(b"XMP ", packet),
            ]);
            let mut removed = Vec::new();
            assert!(strip_webp(
                &webp_file,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .is_err());
            assert!(removed.is_empty());
            let mut gif = gif_header(b"GIF89a");
            gif.extend_from_slice(&gif_comment_ext(b"gif comment"));
            gif.extend_from_slice(&gif_xmp_ext(packet));
            gif.extend_from_slice(&gif_image(&[0x44, 0x01]));
            gif.push(0x3B);
            let mut removed = Vec::new();
            assert!(strip_gif(
                &gif,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                &mut removed,
            )
            .is_err());
            assert!(removed.is_empty());
        }

        // Redeclaring a prefix to the same URI is harmless.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
             <rdf:Description rdf:about=\"\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
             <dc:description>secret-desc</dc:description>\
             </rdf:Description></rdf:RDF>";
        assert!(xmp_packet_fields(packet.as_bytes())
            .unwrap()
            .contains(&(TagField::Comment, "secret-desc".to_string())));
    }

    #[test]
    fn gif_unicode_whitespace_filler_cannot_shield_comment() {
        // Non-ASCII whitespace filler past the bounded
        // collect: NBSP (2-byte), ideographic space
        // (3-byte), and em space (3-byte, split across the
        // 64 KiB collect cap) all trim away, so the real
        // text behind them must still read and sync.
        for filler in [
            "\u{a0}".repeat(50_000),
            "\u{3000}".repeat(30_000),
            "\u{2003}".repeat(30_000),
        ] {
            let comment = format!("{filler}hello filler");
            let mut original = gif_header(b"GIF89a");
            original.extend_from_slice(&gif_comment_ext(comment.as_bytes()));
            original.extend_from_slice(&gif_image(&[0x44, 0x01]));
            original.push(0x3B);
            assert_eq!(
                read_gif_tags(&original).unwrap().get(TagField::Comment),
                Some("hello filler")
            );
            let edited = edit_gif(&original, &[set(TagField::Title, "T")]).unwrap();
            assert_eq!(
                read_gif_tags(&edited).unwrap().get(TagField::Comment),
                Some("hello filler")
            );
        }
    }

    #[test]
    fn gif_filler_plus_real_collect_with_long_tail_stays_bounded() {
        // Filler plus real content filling the 64 KiB collect
        // exactly (32,767 NBSP + "xy"), then a long tail of
        // 1-byte sub-blocks. The filler verdict for a full
        // collect must be remembered once, not rescanned per
        // tail sub-block; the value still reads as the real
        // content at the end of the collect.
        let mut comment = "\u{a0}".repeat(32_767).into_bytes();
        comment.extend_from_slice(b"xy");
        assert_eq!(comment.len(), MAX_GIF_COMMENT_READ);
        let mut original = gif_header(b"GIF89a");
        original.extend_from_slice(&[0x21, 0xFE]);
        for part in comment.chunks(255) {
            original.push(part.len() as u8);
            original.extend_from_slice(part);
        }
        for _ in 0..20_000 {
            original.extend_from_slice(&[1, b'z']);
        }
        original.push(0);
        original.extend_from_slice(&gif_image(&[0x44, 0x01]));
        original.push(0x3B);
        assert_eq!(
            read_gif_tags(&original).unwrap().get(TagField::Comment),
            Some("xy")
        );
    }
}
