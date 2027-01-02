//! ASF/WMA/WMV embedded-metadata editing: the Content
//! Description + Extended Content Description objects (plus
//! Header Extension Metadata / Metadata Library records)
//! Explorer's Details pane edits, written from the ASF object
//! structure — no external parser, pure `std`.
//!
//! Field mapping ([`TagField`] -> ASF):
//! Title = Content Description title, Artist = Content
//! Description author (`WM/AlbumArtist` read fallback, kept
//! when Artist is set, dropped when Artist is removed),
//! Comment = Content Description description, Album =
//! `WM/AlbumTitle`, Year = `WM/Year`, Track =
//! `WM/TrackNumber` (legacy zero-based `WM/Track` read as
//! track+1), Genre = `WM/Genre` (`WM/GenreID` dropped on
//! edit so it cannot resurrect), Composer = `WM/Composer`.
//! Plain-name aliases other encoders write (`Title`,
//! `Author`, `Album`, `Date`, `Genre`, `Composer`,
//! `Description`, `Comment`, ...) are read as fallbacks and
//! dropped when their field is edited. Whole-file
//! (stream-number 0) Metadata / Metadata Library records for
//! an edited field are likewise dropped so a stale copy
//! cannot shadow the new value; per-stream records and every
//! unknown object/record are preserved byte-exact.
//!
//! Rewrites rebuild only the Header Object. Existing Padding
//! absorbs the size delta when it can, so the Data Object
//! usually stays at the same offset; when the header must
//! grow or shrink, the File Properties file-size field is
//! patched to the new length and the data/index bytes after
//! the header are carried over byte-exact (ASF indexes count
//! packets, not byte offsets). Padding payloads are zeroed
//! on every rewrite so a previous editor's left-behind tag
//! copy in padding is not recoverable.
//!
//! Shapes whose rewrite cannot be kept honest refuse with a
//! typed error instead of guessing: a Digital Signature
//! object (it signs the header), content-encryption objects
//! (DRM-protected files), broadcast files, duplicate
//! Content Description / Extended Content Description /
//! File Properties / Header Extension objects, a declared
//! file size that disagrees with the actual length, a
//! missing or truncated Data Object, malformed tag objects
//! (descriptor counts, name/value lengths or trailing bytes
//! that do not add up), a nested Header Extension, a known
//! tag object outside its canonical child list (all-tags
//! strip drops those copies instead), and a Marker object
//! when the header size would change (marker offsets cannot
//! be re-based honestly). Reads stay available for
//! signed/encrypted files and take the first duplicate.
//!
//! Privacy strip: all-tags removes the Content Description,
//! Extended Content Description, Metadata, Metadata
//! Library, Content Branding, Script Command and Marker
//! objects from either child list and zeroes padding;
//! comments strip clears the
//! description and drops comment-named records in every
//! object; EXIF strip drops `WM/Picture` records (the only
//! place EXIF-bearing image bytes hide in ASF). Strip is
//! judged on object/record existence, never on whether a
//! value still decodes.

use crate::properties::{
    PropertiesError, PropertiesResult, StripOptions, TagEdit, TagField, TagFormat, TagSet,
};

/// Cap on objects walked in the Header Object / Header
/// Extension. Real files carry a handful; a hostile count
/// must not turn a tag read into an unbounded loop.
const MAX_OBJECTS: usize = 4096;
/// Cap on descriptors/records parsed in one tag object.
const MAX_RECORDS: usize = 65_535;
/// Cap on Metadata / Metadata Library records parsed across
/// every such object in one rewrite validation. The
/// per-object cap alone would let thousands of extension
/// objects multiply the retained record set.
const MAX_TOTAL_METADATA_RECORDS: usize = 65_535;
/// Longest attribute name decoded for classification.
/// Longer names are preserved raw and never match a field.
const MAX_NAME_BYTES: usize = 512;
/// Longest text value decoded for a field, mirroring the
/// other formats' value bound with slack for UTF-16.
const MAX_TEXT_BYTES: usize = 128 * 1024;

/// ASF GUIDs are stored with their first three groups
/// little-endian.
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

const GUID_HEADER: [u8; 16] = guid(
    0x75B22630,
    0x668E,
    0x11CF,
    [0xA6, 0xD9, 0, 0xAA, 0, 0x62, 0xCE, 0x6C],
);
const GUID_DATA: [u8; 16] = guid(
    0x75B22636,
    0x668E,
    0x11CF,
    [0xA6, 0xD9, 0, 0xAA, 0, 0x62, 0xCE, 0x6C],
);
const GUID_FILE_PROPERTIES: [u8; 16] = guid(
    0x8CABDCA1,
    0xA947,
    0x11CF,
    [0x8E, 0xE4, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65],
);
const GUID_STREAM_PROPERTIES: [u8; 16] = guid(
    0xB7DC0791,
    0xA9B7,
    0x11CF,
    [0x8E, 0xE6, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65],
);
const GUID_HEADER_EXTENSION: [u8; 16] = guid(
    0x5FBF03B5,
    0xA92E,
    0x11CF,
    [0x8E, 0xE3, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65],
);
const GUID_CONTENT_DESCRIPTION: [u8; 16] = guid(
    0x75B22633,
    0x668E,
    0x11CF,
    [0xA6, 0xD9, 0, 0xAA, 0, 0x62, 0xCE, 0x6C],
);
const GUID_EXTENDED_CONTENT_DESCRIPTION: [u8; 16] = guid(
    0xD2D0A440,
    0xE307,
    0x11D2,
    [0x97, 0xF0, 0, 0xA0, 0xC9, 0x5E, 0xA8, 0x50],
);
const GUID_CONTENT_BRANDING: [u8; 16] = guid(
    0x2211B3FA,
    0xBD23,
    0x11D2,
    [0xB4, 0xB7, 0, 0xA0, 0xC9, 0x55, 0xFC, 0x6E],
);
const GUID_CONTENT_ENCRYPTION: [u8; 16] = guid(
    0x2211B3FB,
    0xBD23,
    0x11D2,
    [0xB4, 0xB7, 0, 0xA0, 0xC9, 0x55, 0xFC, 0x6E],
);
const GUID_EXTENDED_CONTENT_ENCRYPTION: [u8; 16] = guid(
    0x298AE614,
    0x2622,
    0x4C17,
    [0xB9, 0x35, 0xDA, 0xE0, 0x7E, 0xE9, 0x28, 0x9C],
);
const GUID_DIGITAL_SIGNATURE: [u8; 16] = guid(
    0x2211B3FC,
    0xBD23,
    0x11D2,
    [0xB4, 0xB7, 0, 0xA0, 0xC9, 0x55, 0xFC, 0x6E],
);
const GUID_PADDING: [u8; 16] = guid(
    0x1806D474,
    0xCADF,
    0x4509,
    [0xA4, 0xBA, 0x9A, 0xAB, 0xCB, 0x96, 0xAA, 0xE8],
);
const GUID_SCRIPT_COMMAND: [u8; 16] = guid(
    0x1EFB1A30,
    0x0B62,
    0x11D0,
    [0xA3, 0x9B, 0, 0xA0, 0xC9, 0x03, 0x48, 0xF6],
);
const GUID_MARKER: [u8; 16] = guid(
    0xF487CD01,
    0xA951,
    0x11CF,
    [0x8E, 0xE6, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65],
);
const GUID_METADATA: [u8; 16] = guid(
    0xC5F8CBEA,
    0x5BAF,
    0x4877,
    [0x84, 0x67, 0xAA, 0x8C, 0x44, 0xFA, 0x4C, 0xCA],
);
const GUID_METADATA_LIBRARY: [u8; 16] = guid(
    0x44231C94,
    0x9498,
    0x49D1,
    [0xA1, 0x41, 0x1D, 0x13, 0x4E, 0x45, 0x70, 0x54],
);
const GUID_ADVANCED_CONTENT_ENCRYPTION: [u8; 16] = guid(
    0x43058533,
    0x6981,
    0x49E6,
    [0x9B, 0x74, 0xAD, 0x12, 0xCB, 0x86, 0xD5, 0x8C],
);
const GUID_HEADER_EXTENSION_RESERVED: [u8; 16] = guid(
    0xABD3D211,
    0xA9BA,
    0x11CF,
    [0x8E, 0xE6, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65],
);
const GUID_AUDIO_MEDIA: [u8; 16] = guid(
    0xF8699E40,
    0x5B4D,
    0x11CF,
    [0xA8, 0xFD, 0, 0x80, 0x5F, 0x5C, 0x44, 0x2B],
);
const GUID_VIDEO_MEDIA: [u8; 16] = guid(
    0xBC19EFC0,
    0x5B4D,
    0x11CF,
    [0xA8, 0xFD, 0, 0x80, 0x5F, 0x5C, 0x44, 0x2B],
);

/// True when `data` starts with the ASF Header Object GUID
/// (WMA/WMV/ASF all share the container).
pub(crate) fn is_asf(data: &[u8]) -> bool {
    data.len() >= 16 && data[..16] == GUID_HEADER
}

fn invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(msg.into())
}

fn unsupported(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Unsupported(msg.into())
}

fn u16le(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64le(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Decode a UTF-16LE ASF string: lossy on unpaired
/// surrogates, trailing NULs and surrounding whitespace
/// trimmed. Odd trailing bytes are ignored here; strict
/// rewrite parsing refuses them by name before rebuilding.
fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_matches('\0')
        .trim()
        .to_string()
}

fn encode_utf16_nul(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 2 + 2);
    for unit in value.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// One ASF object: GUID + u64 size (24-byte header) at
/// `start`, `size` bytes total.
#[derive(Debug, Clone, Copy)]
struct ObjRef {
    guid: [u8; 16],
    start: usize,
    size: usize,
}

impl ObjRef {
    fn end(&self) -> usize {
        self.start + self.size
    }
    fn body<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.start + 24..self.end()]
    }
}

/// Strict object walk of `data[start..end]`: every object
/// must declare at least the 24-byte header and fit inside
/// the range, with no trailing bytes.
fn parse_objects(
    data: &[u8],
    start: usize,
    end: usize,
    what: &str,
) -> PropertiesResult<Vec<ObjRef>> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if out.len() >= MAX_OBJECTS {
            return Err(invalid(format!(
                "ASF {what} declares more than {MAX_OBJECTS} objects"
            )));
        }
        if end - pos < 24 {
            return Err(invalid(format!(
                "ASF {what} has {} trailing bytes after its last object",
                end - pos
            )));
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[pos..pos + 16]);
        let size = u64le(data, pos + 16).unwrap_or(0);
        if size < 24 {
            return Err(invalid(format!(
                "ASF {what} object at offset {pos} declares size {size} (below the 24-byte object header)"
            )));
        }
        let size = usize::try_from(size).map_err(|_| {
            invalid(format!(
                "ASF {what} object at offset {pos} declares an oversized length"
            ))
        })?;
        if size > end - pos {
            return Err(invalid(format!(
                "ASF {what} object at offset {pos} declares {size} bytes, past the end of its container"
            )));
        }
        out.push(ObjRef {
            guid,
            start: pos,
            size,
        });
        pos += size;
    }
    Ok(out)
}

/// Lenient object walk for reads/preview: stop at the first
/// malformed or truncated object and keep what parsed.
fn parse_objects_lenient(data: &[u8], start: usize, end: usize) -> Vec<ObjRef> {
    let end = end.min(data.len());
    let mut out = Vec::new();
    let mut pos = start;
    while pos + 24 <= end && out.len() < MAX_OBJECTS {
        let size = match u64le(data, pos + 16).and_then(|s| usize::try_from(s).ok()) {
            Some(s) if s >= 24 && s <= end - pos => s,
            _ => break,
        };
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[pos..pos + 16]);
        out.push(ObjRef {
            guid,
            start: pos,
            size,
        });
        pos += size;
    }
    out
}

struct Parsed {
    header_size: usize,
    declared_count: u32,
    children: Vec<ObjRef>,
    /// Index into `children` of the (first) Header Extension
    /// object and its child objects, when present.
    extension: Option<(usize, Vec<ObjRef>)>,
}

impl Parsed {
    fn find(&self, guid: &[u8; 16]) -> Option<&ObjRef> {
        self.children.iter().find(|c| &c.guid == guid)
    }
    fn count(&self, guid: &[u8; 16]) -> usize {
        self.children.iter().filter(|c| &c.guid == guid).count()
    }
    fn extension_children(&self) -> &[ObjRef] {
        match &self.extension {
            Some((_, children)) => children,
            None => &[],
        }
    }
}

/// Parse the Header Object strictly: it must fit inside
/// `data` and its children must tile it exactly. The Header
/// Extension's children are walked strictly too when the
/// extension object itself is well-formed enough to locate
/// them; deeper shape checks live in `validate_rewrite`.
fn parse_header(data: &[u8]) -> PropertiesResult<Parsed> {
    if !is_asf(data) {
        return Err(invalid("not an ASF file (no Header Object GUID)"));
    }
    if data.len() < 30 {
        return Err(invalid("ASF Header Object is truncated"));
    }
    let header_size = u64le(data, 16).unwrap_or(0);
    if header_size < 30 {
        return Err(invalid(format!(
            "ASF Header Object declares size {header_size} (below its 30-byte fixed part)"
        )));
    }
    let header_size = usize::try_from(header_size)
        .map_err(|_| invalid("ASF Header Object declares an oversized length"))?;
    if header_size > data.len() {
        return Err(invalid(format!(
            "ASF Header Object declares {header_size} bytes but the file is {} bytes (truncated)",
            data.len()
        )));
    }
    let declared_count = u32le(data, 24).unwrap_or(0);
    let children = parse_objects(data, 30, header_size, "header")?;
    let extension = children
        .iter()
        .position(|c| c.guid == GUID_HEADER_EXTENSION)
        .map(|idx| {
            let ext = children[idx];
            // Extension data follows the 22-byte reserved
            // block after the object header.
            let kids = if ext.size >= 46 {
                parse_objects(data, ext.start + 46, ext.end(), "header extension")
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            (idx, kids)
        });
    Ok(Parsed {
        header_size,
        declared_count,
        children,
        extension,
    })
}

// --- Content Description -------------------------------------------

/// The five Content Description slots, raw bytes kept so
/// untouched slots (copyright, rating) survive a rewrite
/// byte-exact.
#[derive(Debug, Clone, Default)]
struct ContentDescription {
    slots: [Vec<u8>; 5],
}

const CD_TITLE: usize = 0;
const CD_AUTHOR: usize = 1;
const CD_DESCRIPTION: usize = 3;

fn parse_content_description(
    data: &[u8],
    obj: &ObjRef,
    strict: bool,
) -> PropertiesResult<ContentDescription> {
    let body = obj.body(data);
    if body.len() < 10 {
        return Err(invalid(
            "ASF Content Description object is shorter than its five length fields",
        ));
    }
    let mut lens = [0usize; 5];
    for (i, len) in lens.iter_mut().enumerate() {
        *len = u16le(body, i * 2).unwrap_or(0) as usize;
    }
    let total: usize = lens.iter().sum();
    if total > body.len() - 10 {
        return Err(invalid(format!(
            "ASF Content Description strings declare {total} bytes but the object holds {}",
            body.len() - 10
        )));
    }
    if strict && total != body.len() - 10 {
        return Err(invalid(format!(
            "ASF Content Description object has {} trailing bytes after its strings",
            body.len() - 10 - total
        )));
    }
    if strict && lens.iter().any(|len| len % 2 != 0) {
        return Err(invalid(
            "ASF Content Description string has an odd byte length (not UTF-16)",
        ));
    }
    let mut slots: [Vec<u8>; 5] = Default::default();
    let mut pos = 10;
    for (i, len) in lens.iter().enumerate() {
        slots[i] = body[pos..pos + len].to_vec();
        pos += len;
    }
    Ok(ContentDescription { slots })
}

impl ContentDescription {
    fn text(&self, slot: usize) -> String {
        decode_utf16(&self.slots[slot])
    }
    fn set_text(&mut self, slot: usize, value: Option<&str>) {
        self.slots[slot] = match value {
            Some(v) => encode_utf16_nul(v),
            None => Vec::new(),
        };
    }
    fn all_empty(&self) -> bool {
        self.slots.iter().all(|s| s.is_empty())
    }
    fn build(&self) -> Vec<u8> {
        let body_len = 10 + self.slots.iter().map(|s| s.len()).sum::<usize>();
        let mut out = Vec::with_capacity(24 + body_len);
        out.extend_from_slice(&GUID_CONTENT_DESCRIPTION);
        out.extend_from_slice(&((24 + body_len) as u64).to_le_bytes());
        for slot in &self.slots {
            out.extend_from_slice(&(slot.len() as u16).to_le_bytes());
        }
        for slot in &self.slots {
            out.extend_from_slice(slot);
        }
        out
    }
}

// --- Attribute records (Extended Content Description,
//     Metadata, Metadata Library) ------------------------------------

/// How an attribute name relates to a Details field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameKind {
    /// The canonical name this editor writes.
    Canonical,
    /// A plain-name alias other encoders write; read as a
    /// fallback, dropped when the field is edited.
    Alias,
    /// `WM/AlbumArtist`: Artist read fallback, kept on set,
    /// dropped on remove.
    AlbumArtist,
    /// `WM/GenreID`: dropped when Genre is edited.
    GenreId,
    /// Legacy zero-based `WM/Track`: read as track+1,
    /// dropped when Track is edited.
    LegacyTrack,
}

/// The name another reader can surface: a leading BOM is
/// not part of the attribute name, and a C-string reader
/// stops at an interior NUL. Judging the raw decoded name
/// would let `WM/Picture\0junk` survive a privacy strip
/// while such a reader still sees the picture record.
fn normalized_name(name: &str) -> &str {
    let name = name.trim_start_matches('\u{feff}');
    let name = name.split('\0').next().unwrap_or(name);
    name.trim()
}

fn classify_name(name: &str) -> Option<(TagField, NameKind)> {
    // Attribute names are case-insensitive in practice;
    // encoders disagree on casing (ffmpeg writes lowercase).
    let lower = normalized_name(name).to_ascii_lowercase();
    Some(match lower.as_str() {
        "title" | "wm/title" => (TagField::Title, NameKind::Alias),
        "author" | "artist" | "wm/author" | "wm/artist" => (TagField::Artist, NameKind::Alias),
        "wm/albumartist" => (TagField::Artist, NameKind::AlbumArtist),
        "wm/albumtitle" => (TagField::Album, NameKind::Canonical),
        "album" | "wm/album" => (TagField::Album, NameKind::Alias),
        "wm/year" => (TagField::Year, NameKind::Canonical),
        "year" | "date" | "wm/date" => (TagField::Year, NameKind::Alias),
        "wm/tracknumber" => (TagField::Track, NameKind::Canonical),
        "tracknumber" | "track" => (TagField::Track, NameKind::Alias),
        "wm/track" => (TagField::Track, NameKind::LegacyTrack),
        "wm/genre" => (TagField::Genre, NameKind::Canonical),
        "genre" => (TagField::Genre, NameKind::Alias),
        "wm/genreid" => (TagField::Genre, NameKind::GenreId),
        "wm/composer" => (TagField::Composer, NameKind::Canonical),
        "composer" => (TagField::Composer, NameKind::Alias),
        "description" | "comment" | "wm/description" | "wm/comment" | "wm/comments" => {
            (TagField::Comment, NameKind::Alias)
        }
        _ => return None,
    })
}

/// Canonical Extended Content Description name written for
/// fields that live there. Title/Artist/Comment live in the
/// Content Description object instead.
fn canonical_name(field: TagField) -> Option<&'static str> {
    Some(match field {
        TagField::Album => "WM/AlbumTitle",
        TagField::Year => "WM/Year",
        TagField::Track => "WM/TrackNumber",
        TagField::Genre => "WM/Genre",
        TagField::Composer => "WM/Composer",
        TagField::Title | TagField::Artist | TagField::Comment => return None,
    })
}

fn is_picture_name(name: &str) -> bool {
    normalized_name(name).eq_ignore_ascii_case("WM/Picture")
}

/// One attribute record, located by byte range so untouched
/// records (cover art, custom attributes) are copied
/// byte-exact on rewrite.
#[derive(Debug, Clone)]
struct Record {
    start: usize,
    end: usize,
    /// Field classification judged once at parse time from
    /// the decoded name (`None` when the name is too long to
    /// classify; such records are preserved untouched), so
    /// field collection and strip filters never re-lowercase
    /// every name for every field.
    classified: Option<(TagField, NameKind)>,
    /// `WM/Picture` judgement, likewise made once.
    picture: bool,
    value_type: u16,
    value_start: usize,
    value_len: usize,
    /// Stream number for Metadata/Library records (0 = whole
    /// file); always 0 for Extended Content Description.
    stream: u16,
}

impl Record {
    fn classified(&self) -> Option<(TagField, NameKind)> {
        self.classified
    }
    /// Decoded field value, when the record carries text or
    /// a number this editor understands. Binary/bool/GUID
    /// values and oversized text are not field values.
    fn text_value(&self, data: &[u8]) -> Option<String> {
        let value = data.get(self.value_start..self.value_start + self.value_len)?;
        let text = match self.value_type {
            0 => {
                if self.value_len > MAX_TEXT_BYTES {
                    return None;
                }
                decode_utf16(value)
            }
            3 if self.value_len == 4 => u32le(value, 0)?.to_string(),
            5 if self.value_len == 2 => u16le(value, 0)?.to_string(),
            4 if self.value_len == 8 => u64le(value, 0)?.to_string(),
            _ => return None,
        };
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }
}

/// Parse an Extended Content Description object body:
/// u16 count, then name/type/value descriptors with u16
/// lengths. Strict mode requires the descriptors to tile
/// the object exactly and the count to match; lenient mode
/// keeps the records that parse.
fn parse_ecd_records(data: &[u8], obj: &ObjRef, strict: bool) -> PropertiesResult<Vec<Record>> {
    let body_start = obj.start + 24;
    let body = obj.body(data);
    if body.len() < 2 {
        return Err(invalid(
            "ASF Extended Content Description object is shorter than its descriptor count",
        ));
    }
    let declared = u16le(body, 0).unwrap_or(0) as usize;
    let mut records = Vec::new();
    let mut pos = body_start + 2;
    let end = obj.end();
    while pos < end {
        if records.len() >= MAX_RECORDS {
            return Err(invalid(
                "ASF Extended Content Description declares too many descriptors",
            ));
        }
        let record_start = pos;
        let parsed = (|| -> Option<Record> {
            let name_len = u16le(data, pos)? as usize;
            let name_start = pos.checked_add(2)?;
            let type_at = name_start.checked_add(name_len)?;
            let value_type = u16le(data, type_at)?;
            let value_len = u16le(data, type_at + 2)? as usize;
            let value_start = type_at.checked_add(4)?;
            let record_end = value_start.checked_add(value_len)?;
            if record_end > end {
                return None;
            }
            let name = if name_len <= MAX_NAME_BYTES {
                Some(decode_utf16(&data[name_start..name_start + name_len]))
            } else {
                None
            };
            let classified = name.as_deref().and_then(classify_name);
            let picture = name.as_deref().map(is_picture_name).unwrap_or(false);
            pos = record_end;
            Some(Record {
                start: record_start,
                end: record_end,
                classified,
                picture,
                value_type,
                value_start,
                value_len,
                stream: 0,
            })
        })();
        match parsed {
            Some(record) => records.push(record),
            None => {
                if strict {
                    return Err(invalid(
                        "ASF Extended Content Description descriptor lengths do not add up",
                    ));
                }
                break;
            }
        }
    }
    if strict && records.len() != declared {
        return Err(invalid(format!(
            "ASF Extended Content Description declares {declared} descriptors but {} parse",
            records.len()
        )));
    }
    Ok(records)
}

/// Parse a Metadata / Metadata Library object body: u16
/// count, then records of language/reserved u16, stream u16,
/// name length u16, type u16, value length u32, name, value.
fn parse_metadata_records(
    data: &[u8],
    obj: &ObjRef,
    strict: bool,
    what: &str,
) -> PropertiesResult<Vec<Record>> {
    let body_start = obj.start + 24;
    let body = obj.body(data);
    if body.len() < 2 {
        return Err(invalid(format!(
            "ASF {what} object is shorter than its record count"
        )));
    }
    let declared = u16le(body, 0).unwrap_or(0) as usize;
    let mut records = Vec::new();
    let mut pos = body_start + 2;
    let end = obj.end();
    while pos < end {
        if records.len() >= MAX_RECORDS {
            return Err(invalid(format!("ASF {what} declares too many records")));
        }
        let record_start = pos;
        let parsed = (|| -> Option<Record> {
            let stream = u16le(data, pos + 2)?;
            let name_len = u16le(data, pos + 4)? as usize;
            let value_type = u16le(data, pos + 6)?;
            let value_len = u32le(data, pos + 8)? as usize;
            let name_start = pos.checked_add(12)?;
            let value_start = name_start.checked_add(name_len)?;
            let record_end = value_start.checked_add(value_len)?;
            if record_end > end {
                return None;
            }
            let name = if name_len <= MAX_NAME_BYTES {
                Some(decode_utf16(&data[name_start..name_start + name_len]))
            } else {
                None
            };
            let classified = name.as_deref().and_then(classify_name);
            let picture = name.as_deref().map(is_picture_name).unwrap_or(false);
            pos = record_end;
            Some(Record {
                start: record_start,
                end: record_end,
                classified,
                picture,
                value_type,
                value_start,
                value_len,
                stream,
            })
        })();
        match parsed {
            Some(record) => records.push(record),
            None => {
                if strict {
                    return Err(invalid(format!("ASF {what} record lengths do not add up")));
                }
                break;
            }
        }
    }
    if strict && records.len() != declared {
        return Err(invalid(format!(
            "ASF {what} declares {declared} records but {} parse",
            records.len()
        )));
    }
    Ok(records)
}

fn build_ecd_object(data: &[u8], kept: &[&Record], added: &[(TagField, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&((kept.len() + added.len()) as u16).to_le_bytes());
    for record in kept {
        body.extend_from_slice(&data[record.start..record.end]);
    }
    for (field, value) in added {
        let name = canonical_name(*field).unwrap_or("");
        let name_bytes = encode_utf16_nul(name);
        let value_bytes = encode_utf16_nul(value);
        body.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(&name_bytes);
        body.extend_from_slice(&0u16.to_le_bytes()); // Unicode string
        body.extend_from_slice(&(value_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(&value_bytes);
    }
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&GUID_EXTENDED_CONTENT_DESCRIPTION);
    out.extend_from_slice(&((24 + body.len()) as u64).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_metadata_object(data: &[u8], obj: &ObjRef, kept: &[&Record]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(kept.len() as u16).to_le_bytes());
    for record in kept {
        body.extend_from_slice(&data[record.start..record.end]);
    }
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&obj.guid);
    out.extend_from_slice(&((24 + body.len()) as u64).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

// --- Reading ---------------------------------------------------------

/// Best value for one field from a record list, honouring
/// canonical > alias > special-fallback precedence and
/// first-record-wins within a kind. `whole_file_only`
/// restricts Metadata/Library records to stream 0.
fn record_field_value(
    data: &[u8],
    records: &[Record],
    field: TagField,
    whole_file_only: bool,
) -> Option<String> {
    let kinds = [
        NameKind::Canonical,
        NameKind::Alias,
        NameKind::AlbumArtist,
        NameKind::GenreId,
        NameKind::LegacyTrack,
    ];
    for kind in kinds {
        for record in records {
            if whole_file_only && record.stream != 0 {
                continue;
            }
            if record.classified() != Some((field, kind)) {
                continue;
            }
            let Some(value) = record.text_value(data) else {
                continue;
            };
            match kind {
                NameKind::GenreId => {
                    // "(17)"-style numeric genre ids are not a
                    // displayable genre; a plain name is.
                    let trimmed = value.trim();
                    let parenthesized_number = trimmed.starts_with('(')
                        && trimmed.ends_with(')')
                        && trimmed[1..trimmed.len() - 1]
                            .bytes()
                            .all(|b| b.is_ascii_digit());
                    if parenthesized_number || trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    return Some(value);
                }
                NameKind::LegacyTrack => {
                    // WM/Track counts from zero.
                    if let Ok(n) = value.trim().parse::<u64>() {
                        if let Some(plus) = n.checked_add(1) {
                            return Some(plus.to_string());
                        }
                    }
                    return Some(value);
                }
                _ => return Some(value),
            }
        }
    }
    None
}

fn collect_fields(data: &[u8], parsed: &Parsed) -> Vec<(TagField, String)> {
    let cd = parsed
        .find(&GUID_CONTENT_DESCRIPTION)
        .and_then(|obj| parse_content_description(data, obj, false).ok());
    let ecd = parsed
        .find(&GUID_EXTENDED_CONTENT_DESCRIPTION)
        .and_then(|obj| parse_ecd_records(data, obj, false).ok())
        .unwrap_or_default();
    let mut metadata: Vec<Record> = Vec::new();
    for obj in parsed.extension_children() {
        if obj.guid == GUID_METADATA || obj.guid == GUID_METADATA_LIBRARY {
            let what = if obj.guid == GUID_METADATA {
                "Metadata"
            } else {
                "Metadata Library"
            };
            if let Ok(records) = parse_metadata_records(data, obj, false, what) {
                metadata.extend(records);
            }
        }
    }
    let cd_text = |slot: usize| -> Option<String> {
        let text = cd.as_ref().map(|c| c.text(slot)).unwrap_or_default();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    };
    let mut fields = Vec::new();
    for field in [
        TagField::Title,
        TagField::Artist,
        TagField::Album,
        TagField::Year,
        TagField::Track,
        TagField::Genre,
        TagField::Composer,
        TagField::Comment,
    ] {
        let from_cd = match field {
            TagField::Title => cd_text(CD_TITLE),
            TagField::Artist => cd_text(CD_AUTHOR),
            TagField::Comment => cd_text(CD_DESCRIPTION),
            _ => None,
        };
        let value = from_cd
            .or_else(|| record_field_value(data, &ecd, field, false))
            .or_else(|| record_field_value(data, &metadata, field, true));
        if let Some(value) = value {
            fields.push((field, value));
        }
    }
    fields
}

pub(crate) fn read_asf_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let parsed = parse_header(data)?;
    Ok(TagSet {
        format: TagFormat::Asf,
        fields: collect_fields(data, &parsed),
    })
}

/// Lenient tag fields for preview: works on a truncated
/// head (the header may run past the bytes held), keeping
/// whatever complete objects fit.
pub(crate) fn asf_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let Some(parsed) = parse_header_lenient(data) else {
        return Vec::new();
    };
    collect_fields(data, &parsed)
}

fn parse_header_lenient(data: &[u8]) -> Option<Parsed> {
    if !is_asf(data) || data.len() < 30 {
        return None;
    }
    let declared = u64le(data, 16).unwrap_or(0);
    let header_size = usize::try_from(declared).unwrap_or(usize::MAX);
    let end = header_size.min(data.len());
    if end < 30 {
        return None;
    }
    let children = parse_objects_lenient(data, 30, end);
    let extension = children
        .iter()
        .position(|c| c.guid == GUID_HEADER_EXTENSION)
        .map(|idx| {
            let ext = children[idx];
            let kids = if ext.size >= 46 {
                parse_objects_lenient(data, ext.start + 46, ext.end())
            } else {
                Vec::new()
            };
            (idx, kids)
        });
    Some(Parsed {
        header_size: end,
        declared_count: u32le(data, 24).unwrap_or(0),
        children,
        extension,
    })
}

/// Stream/duration summary for preview, from the File
/// Properties and Stream Properties objects in the head.
pub(crate) struct AsfPreview {
    pub kind: &'static str,
    pub duration_secs: Option<f64>,
    pub max_bitrate_bps: Option<u32>,
    pub channels: Option<u16>,
    pub sample_rate_hz: Option<u32>,
    pub dimensions: Option<(u32, u32)>,
}

pub(crate) fn asf_preview(data: &[u8]) -> Option<AsfPreview> {
    let parsed = parse_header_lenient(data)?;
    let mut preview = AsfPreview {
        kind: "ASF media",
        duration_secs: None,
        max_bitrate_bps: None,
        channels: None,
        sample_rate_hz: None,
        dimensions: None,
    };
    let mut has_audio = false;
    let mut has_video = false;
    for child in &parsed.children {
        let body = child.body(data);
        if child.guid == GUID_FILE_PROPERTIES && body.len() >= 80 {
            let play_duration = u64le(body, 40).unwrap_or(0);
            let preroll_ms = u64le(body, 56).unwrap_or(0);
            let flags = u32le(body, 64).unwrap_or(0);
            // Broadcast files carry no valid durations.
            if flags & 1 == 0 && play_duration > 0 {
                let secs = play_duration as f64 / 10_000_000.0 - preroll_ms as f64 / 1000.0;
                if secs > 0.0 && secs < 7.0 * 24.0 * 3600.0 {
                    preview.duration_secs = Some(secs);
                }
            }
            let bitrate = u32le(body, 76).unwrap_or(0);
            if bitrate > 0 {
                preview.max_bitrate_bps = Some(bitrate);
            }
        } else if child.guid == GUID_STREAM_PROPERTIES && body.len() >= 54 {
            let stream_type: [u8; 16] = body[..16].try_into().unwrap_or([0; 16]);
            let type_specific_len = u32le(body, 40).unwrap_or(0) as usize;
            let specific = body
                .get(54..54 + type_specific_len.min(body.len() - 54))
                .unwrap_or(&[]);
            if stream_type == GUID_AUDIO_MEDIA {
                has_audio = true;
                // WAVEFORMATEX: codec, channels, samples/sec.
                if preview.channels.is_none() && specific.len() >= 8 {
                    let channels = u16le(specific, 2).unwrap_or(0);
                    let rate = u32le(specific, 4).unwrap_or(0);
                    if channels > 0 && channels <= 64 {
                        preview.channels = Some(channels);
                    }
                    if rate >= 1_000 && rate <= 768_000 {
                        preview.sample_rate_hz = Some(rate);
                    }
                }
            } else if stream_type == GUID_VIDEO_MEDIA {
                has_video = true;
                // Encoded image width/height lead the video
                // type-specific data.
                if preview.dimensions.is_none() && specific.len() >= 8 {
                    let w = u32le(specific, 0).unwrap_or(0);
                    let h = u32le(specific, 4).unwrap_or(0);
                    if w > 0 && h > 0 && w <= 100_000 && h <= 100_000 {
                        preview.dimensions = Some((w, h));
                    }
                }
            }
        }
    }
    preview.kind = if has_video {
        "ASF video"
    } else if has_audio {
        "ASF audio"
    } else {
        "ASF media"
    };
    Some(preview)
}

// --- Rewriting -------------------------------------------------------

#[derive(Debug, Clone)]
enum ChildPlan {
    Keep,
    Replace(Vec<u8>),
    Drop,
}

impl ChildPlan {
    fn is_keep(&self) -> bool {
        matches!(self, ChildPlan::Keep)
    }
}

/// Tag objects strict-parsed for a rewrite, so malformed
/// copies cannot hide a stale value past an edit/strip.
struct Validated {
    cd: Option<ContentDescription>,
    ecd_records: Vec<Record>,
    ext_children: Vec<ObjRef>,
    /// (index into ext_children, object, records)
    metadata: Vec<(usize, ObjRef, Vec<Record>)>,
}

/// Display name for every object a privacy strip owns,
/// wherever it sits. `None` for structural/unknown objects.
fn tag_object_name(guid: &[u8; 16]) -> Option<&'static str> {
    Some(match *guid {
        GUID_CONTENT_DESCRIPTION => "Content Description",
        GUID_EXTENDED_CONTENT_DESCRIPTION => "Extended Content Description",
        GUID_METADATA => "Metadata",
        GUID_METADATA_LIBRARY => "Metadata Library",
        GUID_CONTENT_BRANDING => "Content Branding",
        GUID_SCRIPT_COMMAND => "Script Command",
        GUID_MARKER => "Marker",
        _ => return None,
    })
}

/// Whether a known tag object sits in the child list the
/// ASF structure assigns it: Content Description, Extended
/// Content Description, Content Branding, Script Command
/// and Marker at header top level; Metadata and Metadata
/// Library inside the Header Extension.
fn tag_object_canonical(guid: &[u8; 16], in_extension: bool) -> bool {
    match *guid {
        GUID_METADATA | GUID_METADATA_LIBRARY => in_extension,
        GUID_CONTENT_DESCRIPTION
        | GUID_EXTENDED_CONTENT_DESCRIPTION
        | GUID_CONTENT_BRANDING
        | GUID_SCRIPT_COMMAND
        | GUID_MARKER => !in_extension,
        _ => true,
    }
}

/// `all_tags_strip` may drop known tag objects from either
/// child list, so non-canonical placement is fine there.
/// Every other rewrite edits only the canonical copies, so
/// a non-canonical tag object would keep a stale value past
/// a reported edit/strip and refuses by name instead.
fn validate_rewrite(
    data: &[u8],
    parsed: &Parsed,
    all_tags_strip: bool,
) -> PropertiesResult<Validated> {
    if parsed.declared_count as usize != parsed.children.len() {
        return Err(invalid(format!(
            "ASF Header Object declares {} child objects but {} parse",
            parsed.declared_count,
            parsed.children.len()
        )));
    }
    for (guid, name) in [
        (GUID_CONTENT_DESCRIPTION, "Content Description"),
        (
            GUID_EXTENDED_CONTENT_DESCRIPTION,
            "Extended Content Description",
        ),
        (GUID_FILE_PROPERTIES, "File Properties"),
        (GUID_HEADER_EXTENSION, "Header Extension"),
    ] {
        if parsed.count(&guid) > 1 {
            return Err(unsupported(format!(
                "ASF file carries more than one {name} object; refusing to guess which copy other players read"
            )));
        }
    }
    // Header Extension shape, strict.
    let mut ext_children: Vec<ObjRef> = Vec::new();
    if let Some((idx, _)) = &parsed.extension {
        let ext = parsed.children[*idx];
        if ext.size < 46 {
            return Err(invalid(
                "ASF Header Extension object is shorter than its reserved block",
            ));
        }
        let body = ext.body(data);
        if body[..16] != GUID_HEADER_EXTENSION_RESERVED {
            return Err(unsupported(
                "ASF Header Extension reserved GUID is not the standard value; refusing rewrite",
            ));
        }
        if u16le(body, 16) != Some(6) {
            return Err(unsupported(
                "ASF Header Extension reserved field is not 6; refusing rewrite",
            ));
        }
        let ext_data_size = u32le(body, 18).unwrap_or(0) as usize;
        if ext_data_size != ext.size - 46 {
            return Err(invalid(format!(
                "ASF Header Extension declares {ext_data_size} bytes of extension data but holds {}",
                ext.size - 46
            )));
        }
        ext_children = parse_objects(data, ext.start + 46, ext.end(), "header extension")?;
    }
    // Signed/encrypted headers cannot be rewritten honestly.
    let all_objects = parsed.children.iter().chain(ext_children.iter());
    for obj in all_objects {
        if obj.guid == GUID_DIGITAL_SIGNATURE {
            return Err(unsupported(
                "ASF file carries a Digital Signature object over its header; refusing to invalidate it",
            ));
        }
        if obj.guid == GUID_CONTENT_ENCRYPTION
            || obj.guid == GUID_EXTENDED_CONTENT_ENCRYPTION
            || obj.guid == GUID_ADVANCED_CONTENT_ENCRYPTION
        {
            return Err(unsupported(
                "ASF file is content-encrypted (DRM); refusing to rewrite its header",
            ));
        }
    }
    if ext_children
        .iter()
        .any(|obj| obj.guid == GUID_HEADER_EXTENSION)
    {
        return Err(unsupported(
            "ASF Header Extension contains a nested Header Extension object; refusing rewrite rather than guess which copy other players read",
        ));
    }
    if !all_tags_strip {
        for (obj, in_extension) in parsed
            .children
            .iter()
            .map(|obj| (obj, false))
            .chain(ext_children.iter().map(|obj| (obj, true)))
        {
            if let Some(name) = tag_object_name(&obj.guid) {
                if !tag_object_canonical(&obj.guid, in_extension) {
                    let place = if in_extension {
                        "inside the Header Extension"
                    } else {
                        "at header top level"
                    };
                    return Err(unsupported(format!(
                        "ASF {name} object sits {place}, outside its canonical location; refusing rewrite rather than leave a stale copy other players may read (all-tags strip removes it)"
                    )));
                }
            }
        }
    }
    // File Properties: exactly one, standard size, not
    // broadcast, declared size honest.
    let file_props = parsed
        .find(&GUID_FILE_PROPERTIES)
        .ok_or_else(|| unsupported("ASF file has no File Properties object; refusing rewrite"))?;
    if file_props.size != 104 {
        return Err(unsupported(format!(
            "ASF File Properties object is {} bytes, not the standard 104; refusing rewrite",
            file_props.size
        )));
    }
    let fp_body = file_props.body(data);
    let flags = u32le(fp_body, 64).unwrap_or(0);
    if flags & 1 != 0 {
        return Err(unsupported(
            "ASF broadcast file (no fixed length); refusing to rewrite its header",
        ));
    }
    let declared_size = u64le(fp_body, 16).unwrap_or(0);
    if declared_size != 0 && declared_size != data.len() as u64 {
        return Err(invalid(format!(
            "ASF File Properties declares a file size of {declared_size} bytes but the file is {} bytes (truncated or appended data); refusing rewrite",
            data.len()
        )));
    }
    // A Data Object must follow the header: a header-only
    // file has no media to preserve and refuses by name.
    {
        let rest = &data[parsed.header_size..];
        if rest.len() < 24 || rest[..16] != GUID_DATA {
            return Err(unsupported(
                "no ASF Data Object follows the header; refusing rewrite",
            ));
        }
        let data_size = u64le(rest, 16).unwrap_or(0);
        if data_size < 50 {
            return Err(invalid(format!(
                "ASF Data Object declares size {data_size} (below its 50-byte fixed part)"
            )));
        }
        if data_size > rest.len() as u64 {
            return Err(invalid(format!(
                "ASF Data Object declares {data_size} bytes but only {} remain (truncated)",
                rest.len()
            )));
        }
    }
    // All-tags strip drops whole tag objects by GUID, so it
    // neither needs nor should be blocked by their record
    // contents. Other rewrites strict-parse every canonical
    // tag object so malformed copies cannot hide stale
    // values.
    let cd = if all_tags_strip {
        None
    } else {
        match parsed.find(&GUID_CONTENT_DESCRIPTION) {
            Some(obj) => Some(parse_content_description(data, obj, true)?),
            None => None,
        }
    };
    let ecd_records = if all_tags_strip {
        Vec::new()
    } else {
        match parsed.find(&GUID_EXTENDED_CONTENT_DESCRIPTION) {
            Some(obj) => parse_ecd_records(data, obj, true)?,
            None => Vec::new(),
        }
    };
    let mut metadata = Vec::new();
    let mut total_metadata_records = 0usize;
    for (idx, obj) in ext_children.iter().enumerate() {
        if all_tags_strip {
            break;
        }
        if obj.guid == GUID_METADATA || obj.guid == GUID_METADATA_LIBRARY {
            let what = if obj.guid == GUID_METADATA {
                "Metadata"
            } else {
                "Metadata Library"
            };
            let records = parse_metadata_records(data, obj, true, what)?;
            total_metadata_records = total_metadata_records.saturating_add(records.len());
            if total_metadata_records > MAX_TOTAL_METADATA_RECORDS {
                return Err(invalid(format!(
                    "ASF Metadata objects declare more than {MAX_TOTAL_METADATA_RECORDS} records in total; refusing rewrite"
                )));
            }
            metadata.push((idx, *obj, records));
        }
    }
    Ok(Validated {
        cd,
        ecd_records,
        ext_children,
        metadata,
    })
}

fn zeroed_padding(size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[..16].copy_from_slice(&GUID_PADDING);
    out[16..24].copy_from_slice(&(size as u64).to_le_bytes());
    out
}

struct Rewriter {
    plans: Vec<ChildPlan>,
    inserts: Vec<Vec<u8>>,
    ext_plans: Vec<ChildPlan>,
}

impl Rewriter {
    fn new(data: &[u8], parsed: &Parsed, validated: &Validated) -> Rewriter {
        // Zero any Header Extension padding payload on every
        // rewrite (left-behind tag copies are not kept).
        let ext_plans = validated
            .ext_children
            .iter()
            .map(|obj| {
                if obj.guid == GUID_PADDING && obj.body(data).iter().any(|b| *b != 0) {
                    ChildPlan::Replace(zeroed_padding(obj.size))
                } else {
                    ChildPlan::Keep
                }
            })
            .collect();
        Rewriter {
            plans: vec![ChildPlan::Keep; parsed.children.len()],
            inserts: Vec::new(),
            ext_plans,
        }
    }

    fn set_content_description(&mut self, parsed: &Parsed, state: &ContentDescription) {
        let existing = parsed
            .children
            .iter()
            .position(|c| c.guid == GUID_CONTENT_DESCRIPTION);
        if state.all_empty() {
            if let Some(idx) = existing {
                self.plans[idx] = ChildPlan::Drop;
            }
        } else if let Some(idx) = existing {
            self.plans[idx] = ChildPlan::Replace(state.build());
        } else {
            self.inserts.push(state.build());
        }
    }

    fn set_ecd(
        &mut self,
        data: &[u8],
        parsed: &Parsed,
        kept: &[&Record],
        added: &[(TagField, &str)],
    ) -> PropertiesResult<()> {
        if kept.len() + added.len() > MAX_RECORDS {
            return Err(unsupported(
                "ASF Extended Content Description descriptor count would overflow",
            ));
        }
        let existing = parsed
            .children
            .iter()
            .position(|c| c.guid == GUID_EXTENDED_CONTENT_DESCRIPTION);
        if kept.is_empty() && added.is_empty() {
            if let Some(idx) = existing {
                self.plans[idx] = ChildPlan::Drop;
            }
        } else if let Some(idx) = existing {
            self.plans[idx] = ChildPlan::Replace(build_ecd_object(data, kept, added));
        } else {
            self.inserts.push(build_ecd_object(data, kept, added));
        }
        Ok(())
    }

    /// Drop Metadata/Library records the filter rejects;
    /// objects whose record set changes are rebuilt with the
    /// surviving records byte-exact.
    fn filter_metadata(
        &mut self,
        data: &[u8],
        validated: &Validated,
        mut keep: impl FnMut(&Record) -> bool,
    ) {
        for (idx, obj, records) in &validated.metadata {
            let kept: Vec<&Record> = records.iter().filter(|r| keep(r)).collect();
            if kept.len() != records.len() {
                self.ext_plans[*idx] = ChildPlan::Replace(build_metadata_object(data, obj, &kept));
            }
        }
    }

    fn finish(
        mut self,
        data: &[u8],
        parsed: &Parsed,
        validated: &Validated,
    ) -> PropertiesResult<Vec<u8>> {
        if let Some((ext_idx, _)) = &parsed.extension {
            if self.ext_plans.iter().any(|p| !p.is_keep()) {
                let ext = parsed.children[*ext_idx];
                let mut body = Vec::new();
                for (obj, plan) in validated.ext_children.iter().zip(self.ext_plans.iter()) {
                    match plan {
                        ChildPlan::Keep => body.extend_from_slice(&data[obj.start..obj.end()]),
                        ChildPlan::Replace(bytes) => body.extend_from_slice(bytes),
                        ChildPlan::Drop => {}
                    }
                }
                let mut out = Vec::with_capacity(46 + body.len());
                out.extend_from_slice(&data[ext.start..ext.start + 46]);
                let total = 46 + body.len();
                out[16..24].copy_from_slice(&(total as u64).to_le_bytes());
                out[24 + 18..24 + 22].copy_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&body);
                self.plans[*ext_idx] = ChildPlan::Replace(out);
            }
        }
        assemble(data, parsed, &self.plans, &self.inserts)
    }
}

/// Rebuild the file: new Header Object (padding absorbing
/// the delta when it can, payload zeroed), File Properties
/// size patched, everything after the old header byte-exact.
fn assemble(
    data: &[u8],
    parsed: &Parsed,
    plans: &[ChildPlan],
    inserts: &[Vec<u8>],
) -> PropertiesResult<Vec<u8>> {
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut padding_at: Option<usize> = None;
    let mut file_props_item: Option<usize> = None;
    let mut marker_kept = false;
    for (obj, plan) in parsed.children.iter().zip(plans.iter()) {
        if obj.guid == GUID_PADDING {
            if padding_at.is_none() {
                padding_at = Some(items.len());
            }
            continue;
        }
        match plan {
            ChildPlan::Drop => {}
            ChildPlan::Keep => {
                if obj.guid == GUID_FILE_PROPERTIES {
                    file_props_item = Some(items.len());
                }
                if obj.guid == GUID_MARKER {
                    marker_kept = true;
                }
                items.push(data[obj.start..obj.end()].to_vec());
            }
            ChildPlan::Replace(bytes) => items.push(bytes.clone()),
        }
    }
    let insert_at = padding_at.unwrap_or(items.len());
    for (i, insert) in inserts.iter().enumerate() {
        items.insert(insert_at + i, insert.clone());
    }
    if let Some(idx) = file_props_item {
        if idx >= insert_at {
            file_props_item = Some(idx + inserts.len());
        }
    }
    let padding_at = padding_at.map(|at| at + inserts.len());
    let base_size = 30 + items.iter().map(|i| i.len()).sum::<usize>();
    let new_header_size = if base_size < parsed.header_size {
        let pad = parsed.header_size - base_size;
        if pad >= 24 {
            let at = padding_at.unwrap_or(items.len());
            items.insert(at, zeroed_padding(pad));
            if let Some(idx) = file_props_item {
                if idx >= at {
                    file_props_item = Some(idx + 1);
                }
            }
            parsed.header_size
        } else {
            // A padding object needs 24 bytes; a smaller
            // remainder cannot be filled honestly, so the
            // header shrinks by that remainder.
            base_size
        }
    } else {
        base_size
    };
    if marker_kept && new_header_size != parsed.header_size {
        return Err(unsupported(
            "ASF file carries a Marker object and the header size would change; marker packet offsets cannot be re-based honestly, refusing rewrite",
        ));
    }
    let new_total = new_header_size + (data.len() - parsed.header_size);
    if let Some(idx) = file_props_item {
        let item = &mut items[idx];
        if item.len() >= 48 {
            item[40..48].copy_from_slice(&(new_total as u64).to_le_bytes());
        }
    }
    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&GUID_HEADER);
    out.extend_from_slice(&(new_header_size as u64).to_le_bytes());
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    out.push(data[28]);
    out.push(data[29]);
    for item in &items {
        out.extend_from_slice(item);
    }
    debug_assert_eq!(out.len(), new_header_size);
    out.extend_from_slice(&data[parsed.header_size..]);
    Ok(out)
}

fn padding_has_nonzero(data: &[u8], parsed: &Parsed, validated: &Validated) -> bool {
    parsed
        .children
        .iter()
        .chain(validated.ext_children.iter())
        .any(|obj| obj.guid == GUID_PADDING && obj.body(data).iter().any(|b| *b != 0))
}

pub(crate) fn edit_asf(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let parsed = parse_header(data)?;
    let validated = validate_rewrite(data, &parsed, false)?;
    let mut rewriter = Rewriter::new(data, &parsed, &validated);

    let artist_removed = edits
        .iter()
        .any(|e| e.field == TagField::Artist && e.value.is_none());
    let edited = |field: TagField| edits.iter().any(|e| e.field == field);
    // A record for an edited field is dropped (canonical,
    // alias, genre-id and legacy spellings alike) so no stale
    // copy survives; WM/AlbumArtist survives an Artist set
    // and goes only when Artist is removed.
    let record_dropped = |record: &Record| -> bool {
        match record.classified() {
            Some((field, NameKind::AlbumArtist)) => field == TagField::Artist && artist_removed,
            Some((field, _)) => edited(field),
            None => false,
        }
    };

    // Content Description fields.
    let mut cd_state = validated.cd.clone().unwrap_or_default();
    let mut cd_dirty = false;
    for edit in edits {
        let slot = match edit.field {
            TagField::Title => Some(CD_TITLE),
            TagField::Artist => Some(CD_AUTHOR),
            TagField::Comment => Some(CD_DESCRIPTION),
            _ => None,
        };
        if let Some(slot) = slot {
            cd_state.set_text(slot, edit.value.as_deref());
            cd_dirty = true;
        }
    }
    if cd_dirty {
        rewriter.set_content_description(&parsed, &cd_state);
    }

    // Extended Content Description fields.
    let kept: Vec<&Record> = validated
        .ecd_records
        .iter()
        .filter(|r| !record_dropped(r))
        .collect();
    let added: Vec<(TagField, &str)> = edits
        .iter()
        .filter(|e| canonical_name(e.field).is_some())
        .filter_map(|e| e.value.as_deref().map(|v| (e.field, v)))
        .collect();
    if kept.len() != validated.ecd_records.len() || !added.is_empty() {
        rewriter.set_ecd(data, &parsed, &kept, &added)?;
    }

    // Whole-file Metadata/Library copies of edited fields go;
    // per-stream records are not Details fields and stay.
    rewriter.filter_metadata(data, &validated, |record| {
        record.stream != 0 || !record_dropped(record)
    });

    rewriter.finish(data, &parsed, &validated)
}

pub(crate) fn strip_asf(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    let parsed = parse_header(data)?;
    let validated = validate_rewrite(data, &parsed, options.all_tags)?;
    let mut rewriter = Rewriter::new(data, &parsed, &validated);
    let had_nonzero_padding = padding_has_nonzero(data, &parsed, &validated);

    if options.all_tags {
        // Every known tag object drops from either child
        // list: a non-canonical copy is still a tag copy.
        for (idx, obj) in parsed.children.iter().enumerate() {
            if let Some(name) = tag_object_name(&obj.guid) {
                rewriter.plans[idx] = ChildPlan::Drop;
                removed.push(format!("ASF {name} object"));
            }
        }
        for (idx, obj) in validated.ext_children.iter().enumerate() {
            if let Some(name) = tag_object_name(&obj.guid) {
                rewriter.ext_plans[idx] = ChildPlan::Drop;
                removed.push(format!("ASF {name} object"));
            }
        }
    } else {
        let is_comment =
            |record: &Record| matches!(record.classified(), Some((TagField::Comment, _)));
        let is_picture = |record: &Record| record.picture;
        // One pass over each record list, so comments+EXIF
        // strip together cannot resurrect each other's drops.
        let drop_record = |record: &Record| {
            (options.comments && is_comment(record)) || (options.exif && is_picture(record))
        };
        let mut comment_touched = false;
        if options.comments {
            if let Some(cd) = &validated.cd {
                if !cd.slots[CD_DESCRIPTION].is_empty() {
                    let mut state = cd.clone();
                    state.set_text(CD_DESCRIPTION, None);
                    rewriter.set_content_description(&parsed, &state);
                    comment_touched = true;
                }
            }
        }
        let kept: Vec<&Record> = validated
            .ecd_records
            .iter()
            .filter(|r| !drop_record(r))
            .collect();
        if kept.len() != validated.ecd_records.len() {
            if validated
                .ecd_records
                .iter()
                .any(|r| options.comments && is_comment(r))
            {
                comment_touched = true;
            }
            rewriter.set_ecd(data, &parsed, &kept, &[])?;
        }
        let mut picture_touched = validated
            .ecd_records
            .iter()
            .any(|r| options.exif && is_picture(r));
        rewriter.filter_metadata(data, &validated, |record| {
            if drop_record(record) {
                if options.comments && is_comment(record) {
                    comment_touched = true;
                }
                if options.exif && is_picture(record) {
                    picture_touched = true;
                }
                false
            } else {
                true
            }
        });
        if comment_touched {
            removed.push(
                "ASF comment (Content Description description / comment attributes)".to_string(),
            );
        }
        if picture_touched {
            removed.push("ASF WM/Picture attribute".to_string());
        }
    }
    if had_nonzero_padding {
        removed.push("ASF padding payload (zeroed)".to_string());
    }
    rewriter.finish(data, &parsed, &validated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::properties::{
        batch_edit_tags, edit_tags, read_tags, read_tags_from_bytes, strip_metadata, TagEditOptions,
    };

    fn object(guid: [u8; 16], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + body.len());
        out.extend_from_slice(&guid);
        out.extend_from_slice(&((24 + body.len()) as u64).to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn file_properties() -> Vec<u8> {
        // File ID, file size (patched by `assemble_fixture`),
        // creation date, packet count, play/send duration,
        // preroll, flags (seekable), min/max packet, bitrate.
        let mut body = vec![0u8; 80];
        body[40..48].copy_from_slice(&204_000_000u64.to_le_bytes()); // 20.4 s
        body[56..64].copy_from_slice(&1000u64.to_le_bytes()); // preroll ms
        body[64..68].copy_from_slice(&2u32.to_le_bytes()); // seekable
        body[76..80].copy_from_slice(&128_000u32.to_le_bytes());
        object(GUID_FILE_PROPERTIES, &body)
    }

    fn audio_stream() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&GUID_AUDIO_MEDIA);
        body.extend_from_slice(&[0u8; 16]); // error correction type
        body.extend_from_slice(&0u64.to_le_bytes()); // time offset
                                                     // WAVEFORMATEX: WMA codec, 2 channels, 44100 Hz.
        let mut specific = Vec::new();
        specific.extend_from_slice(&0x161u16.to_le_bytes());
        specific.extend_from_slice(&2u16.to_le_bytes());
        specific.extend_from_slice(&44_100u32.to_le_bytes());
        specific.extend_from_slice(&16_000u32.to_le_bytes());
        specific.extend_from_slice(&1u16.to_le_bytes());
        specific.extend_from_slice(&16u16.to_le_bytes());
        specific.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(specific.len() as u32).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // error-correction len
        body.extend_from_slice(&1u16.to_le_bytes()); // stream number 1
        body.extend_from_slice(&0u32.to_le_bytes()); // reserved
        body.extend_from_slice(&specific);
        object(GUID_STREAM_PROPERTIES, &body)
    }

    fn content_description(
        title: &str,
        author: &str,
        copyright: &str,
        description: &str,
        rating: &str,
    ) -> Vec<u8> {
        let state = ContentDescription {
            slots: [
                encode_utf16_nul(title),
                encode_utf16_nul(author),
                encode_utf16_nul(copyright),
                encode_utf16_nul(description),
                encode_utf16_nul(rating),
            ],
        };
        state.build()
    }

    fn ecd_record(name: &str, value_type: u16, value: &[u8]) -> Vec<u8> {
        let name_bytes = encode_utf16_nul(name);
        let mut out = Vec::new();
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&name_bytes);
        out.extend_from_slice(&value_type.to_le_bytes());
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn ecd_text(name: &str, value: &str) -> Vec<u8> {
        ecd_record(name, 0, &encode_utf16_nul(value))
    }

    fn extended_content_description(records: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(records.len() as u16).to_le_bytes());
        for record in records {
            body.extend_from_slice(record);
        }
        object(GUID_EXTENDED_CONTENT_DESCRIPTION, &body)
    }

    fn metadata_record(stream: u16, name: &str, value: &str) -> Vec<u8> {
        let name_bytes = encode_utf16_nul(name);
        let value_bytes = encode_utf16_nul(value);
        let mut out = Vec::new();
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved/language
        out.extend_from_slice(&stream.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Unicode
        out.extend_from_slice(&(value_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&name_bytes);
        out.extend_from_slice(&value_bytes);
        out
    }

    fn header_extension(children: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&GUID_HEADER_EXTENSION_RESERVED);
        body.extend_from_slice(&6u16.to_le_bytes());
        let data_len: usize = children.iter().map(|c| c.len()).sum();
        body.extend_from_slice(&(data_len as u32).to_le_bytes());
        for child in children {
            body.extend_from_slice(child);
        }
        object(GUID_HEADER_EXTENSION, &body)
    }

    fn metadata_object(guid: [u8; 16], records: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(records.len() as u16).to_le_bytes());
        for record in records {
            body.extend_from_slice(record);
        }
        object(guid, &body)
    }

    fn padding(payload: &[u8]) -> Vec<u8> {
        object(GUID_PADDING, payload)
    }

    const DATA_PAYLOAD: &[u8] = b"\x82\x00\x00packet-bytes-not-to-touch\xff\x00\x11";
    const TRAILER: &[u8] = b"index-or-trailer-bytes";

    /// Header + Data Object + trailer, File Properties size
    /// patched to the true length.
    fn assemble_fixture(children: &[Vec<u8>]) -> Vec<u8> {
        let header_len = 30 + children.iter().map(|c| c.len()).sum::<usize>();
        let mut data_body = Vec::new();
        data_body.extend_from_slice(&[0u8; 16]); // file ID
        data_body.extend_from_slice(&1u64.to_le_bytes()); // packets
        data_body.extend_from_slice(&[1, 1]); // reserved
        data_body.extend_from_slice(DATA_PAYLOAD);
        let data_object = object(GUID_DATA, &data_body);
        let total = header_len + data_object.len() + TRAILER.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&GUID_HEADER);
        out.extend_from_slice(&(header_len as u64).to_le_bytes());
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        out.extend_from_slice(&[1, 2]);
        for child in children {
            let mut child = child.clone();
            if child[..16] == GUID_FILE_PROPERTIES {
                child[40..48].copy_from_slice(&(total as u64).to_le_bytes());
            }
            out.extend_from_slice(&child);
        }
        out.extend_from_slice(&data_object);
        out.extend_from_slice(TRAILER);
        out
    }

    fn full_fixture() -> Vec<u8> {
        assemble_fixture(&[
            file_properties(),
            audio_stream(),
            header_extension(&[metadata_object(
                GUID_METADATA,
                &[
                    metadata_record(0, "WM/AlbumTitle", "Stale Metadata Album"),
                    metadata_record(1, "WM/AlbumTitle", "Stream Album"),
                ],
            )]),
            content_description("Old Title", "Old Author", "(c) 1999", "Old note", "5"),
            extended_content_description(&[
                ecd_text("WM/AlbumTitle", "Old Album"),
                ecd_text("WM/Year", "1999"),
                ecd_record("WM/TrackNumber", 3, &3u32.to_le_bytes()),
                ecd_text("WM/Genre", "Rock"),
                ecd_text("WM/Composer", "Old Composer"),
                ecd_text("WM/AlbumArtist", "Album Artist"),
                ecd_record("WM/Picture", 1, b"\x03\x05\x00\x00\x00jpegbytes"),
                ecd_text("Custom/Thing", "keepme"),
            ]),
            padding(&[0xAB; 512]),
        ])
    }

    fn padding_payloads_zeroed(data: &[u8]) -> bool {
        let parsed = parse_header(data).unwrap();
        parsed
            .children
            .iter()
            .filter(|c| c.guid == GUID_PADDING)
            .all(|c| c.body(data).iter().all(|b| *b == 0))
    }

    fn tail(data: &[u8]) -> &[u8] {
        // Everything from the Data Object on.
        let header_size = u64le(data, 16).unwrap() as usize;
        &data[header_size..]
    }

    #[test]
    fn read_all_fields_with_precedence() {
        let data = full_fixture();
        let tags = read_asf_tags(&data).unwrap();
        assert_eq!(tags.format, TagFormat::Asf);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Old Author"));
        // ECD canonical beats the Metadata-object copy.
        assert_eq!(tags.get(TagField::Album), Some("Old Album"));
        assert_eq!(tags.get(TagField::Year), Some("1999"));
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Genre), Some("Rock"));
        assert_eq!(tags.get(TagField::Composer), Some("Old Composer"));
        assert_eq!(tags.get(TagField::Comment), Some("Old note"));
        // Dispatch agrees.
        assert_eq!(read_tags_from_bytes(&data).unwrap(), tags);
    }

    #[test]
    fn read_fallbacks_album_artist_legacy_track_aliases() {
        let data = assemble_fixture(&[
            file_properties(),
            audio_stream(),
            extended_content_description(&[
                ecd_text("WM/AlbumArtist", "Only Album Artist"),
                ecd_text("WM/Track", "0"),
                ecd_text("album", "lowercase album"),
                ecd_text("date", "2001"),
                ecd_text("WM/GenreID", "(17)"),
            ]),
        ]);
        let tags = read_asf_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Artist), Some("Only Album Artist"));
        // Legacy WM/Track counts from zero.
        assert_eq!(tags.get(TagField::Track), Some("1"));
        assert_eq!(tags.get(TagField::Album), Some("lowercase album"));
        assert_eq!(tags.get(TagField::Year), Some("2001"));
        // Numeric genre id is not a displayable genre.
        assert_eq!(tags.get(TagField::Genre), None);
    }

    #[test]
    fn edit_all_fields_preserves_unknown_and_media() {
        let data = full_fixture();
        let out = edit_asf(
            &data,
            &[
                TagEdit::set(TagField::Title, "New Title"),
                TagEdit::set(TagField::Artist, "New Author"),
                TagEdit::set(TagField::Album, "New Album"),
                TagEdit::set(TagField::Year, "2024"),
                TagEdit::set(TagField::Track, "7/12"),
                TagEdit::set(TagField::Genre, "Jazz"),
                TagEdit::set(TagField::Composer, "New Composer"),
                TagEdit::set(TagField::Comment, "New note"),
            ],
        )
        .unwrap();
        let tags = read_asf_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Artist), Some("New Author"));
        assert_eq!(tags.get(TagField::Album), Some("New Album"));
        assert_eq!(tags.get(TagField::Year), Some("2024"));
        assert_eq!(tags.get(TagField::Track), Some("7/12"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));
        assert_eq!(tags.get(TagField::Composer), Some("New Composer"));
        assert_eq!(tags.get(TagField::Comment), Some("New note"));
        // Padding absorbed the delta: header size and the
        // Data Object offset are unchanged, media+trailer
        // byte-exact.
        assert_eq!(u64le(&out, 16), u64le(&data, 16));
        assert_eq!(tail(&out), tail(&data));
        // Copyright/rating, album artist, picture and the
        // custom attribute survived; the stale whole-file
        // Metadata album copy is gone, the per-stream one
        // stays.
        let text = String::from_utf16_lossy(
            &out.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        assert!(text.contains("(c) 1999"));
        assert!(text.contains("Album Artist"));
        assert!(text.contains("keepme"));
        assert!(text.contains("Stream Album"));
        assert!(!text.contains("Stale Metadata Album"));
        assert!(out.windows(9).any(|w| w == b"jpegbytes"));
        // Padding payload was zeroed, not left recoverable.
        assert!(padding_payloads_zeroed(&out));
    }

    #[test]
    fn edit_creates_objects_and_remove_drops_aliases() {
        let bare = assemble_fixture(&[file_properties(), audio_stream()]);
        let out = edit_asf(
            &bare,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Album, "Created Album"),
            ],
        )
        .unwrap();
        let tags = read_asf_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Created"));
        assert_eq!(tags.get(TagField::Album), Some("Created Album"));
        assert_eq!(tail(&out), tail(&bare));
        // File Properties size tracks the new length.
        let parsed = parse_header(&out).unwrap();
        let fp = parsed.find(&GUID_FILE_PROPERTIES).unwrap();
        assert_eq!(u64le(fp.body(&out), 16), Some(out.len() as u64));

        // Removing Artist drops the album-artist fallback and
        // plain-name aliases so nothing resurrects.
        let aliased = assemble_fixture(&[
            file_properties(),
            content_description("", "Author", "", "", ""),
            extended_content_description(&[
                ecd_text("Author", "Alias Author"),
                ecd_text("WM/AlbumArtist", "Album Artist"),
                ecd_text("WM/Track", "2"),
                ecd_text("WM/GenreID", "Rock"),
            ]),
        ]);
        let out = edit_asf(
            &aliased,
            &[
                TagEdit::remove(TagField::Artist),
                TagEdit::set(TagField::Track, "5"),
                TagEdit::set(TagField::Genre, "Blues"),
            ],
        )
        .unwrap();
        let tags = read_asf_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Artist), None);
        assert_eq!(tags.get(TagField::Track), Some("5"));
        assert_eq!(tags.get(TagField::Genre), Some("Blues"));
        let text = String::from_utf16_lossy(
            &out.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        assert!(!text.contains("Album Artist"));
        assert!(!text.contains("Alias Author"));
    }

    #[test]
    fn header_grows_past_padding_and_shrinks_back() {
        let data = assemble_fixture(&[
            file_properties(),
            content_description("T", "", "", "", ""),
            padding(&[0; 32]),
        ]);
        let long_title = "x".repeat(500);
        let out = edit_asf(&data, &[TagEdit::set(TagField::Title, &long_title)]).unwrap();
        assert!(u64le(&out, 16).unwrap() > u64le(&data, 16).unwrap());
        assert_eq!(tail(&out), tail(&data));
        assert_eq!(
            read_asf_tags(&out).unwrap().get(TagField::Title),
            Some(long_title.as_str())
        );
        let parsed = parse_header(&out).unwrap();
        let fp = parsed.find(&GUID_FILE_PROPERTIES).unwrap();
        assert_eq!(u64le(fp.body(&out), 16), Some(out.len() as u64));
        // The grown file still edits (declared size honest).
        let back = edit_asf(&out, &[TagEdit::set(TagField::Title, "T")]).unwrap();
        assert_eq!(
            read_asf_tags(&back).unwrap().get(TagField::Title),
            Some("T")
        );
        assert_eq!(tail(&back), tail(&data));
    }

    #[test]
    fn padding_before_stream_and_file_properties_stays_honest() {
        // Padding first, then Stream Properties, then File
        // Properties: the padding-absorbed rewrite re-inserts
        // Padding ahead of both, so the File Properties size
        // patch must follow the shifted index instead of
        // landing in the stream object.
        let stream = audio_stream();
        let data = assemble_fixture(&[
            padding(&[0xAB; 512]),
            stream.clone(),
            file_properties(),
            content_description("Old Title", "", "", "", ""),
        ]);
        let out = edit_asf(&data, &[TagEdit::set(TagField::Title, "New")]).unwrap();
        assert_eq!(u64le(&out, 16), u64le(&data, 16));
        assert_eq!(tail(&out), tail(&data));
        assert_eq!(
            read_asf_tags(&out).unwrap().get(TagField::Title),
            Some("New")
        );
        assert!(padding_payloads_zeroed(&out));
        let parsed = parse_header(&out).unwrap();
        let stream_obj = parsed.find(&GUID_STREAM_PROPERTIES).unwrap();
        assert_eq!(&out[stream_obj.start..stream_obj.end()], stream.as_slice());
        let fp = parsed.find(&GUID_FILE_PROPERTIES).unwrap();
        assert_eq!(u64le(fp.body(&out), 16), Some(out.len() as u64));

        // Padding directly before File Properties: the size
        // patch must not land in the zeroed padding payload.
        let data = assemble_fixture(&[
            padding(&[0xCD; 512]),
            file_properties(),
            content_description("Old Title", "", "", "", ""),
        ]);
        let out = edit_asf(&data, &[TagEdit::set(TagField::Title, "New")]).unwrap();
        assert!(padding_payloads_zeroed(&out));
        let parsed = parse_header(&out).unwrap();
        let fp = parsed.find(&GUID_FILE_PROPERTIES).unwrap();
        assert_eq!(u64le(fp.body(&out), 16), Some(out.len() as u64));
    }

    #[test]
    fn wm_artist_description_and_obscured_names_classify() {
        let data = assemble_fixture(&[
            file_properties(),
            extended_content_description(&[
                ecd_text("WM/Artist", "Alias Artist"),
                ecd_text("WM/Description", "Alias note"),
                ecd_record("WM/Picture\0junk", 1, b"jpegbytes"),
                ecd_text("\u{feff}WM/Genre", "Jazz"),
            ]),
        ]);
        let tags = read_asf_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Artist), Some("Alias Artist"));
        assert_eq!(tags.get(TagField::Comment), Some("Alias note"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));

        // Editing Artist/Comment drops the WM/ aliases, and
        // EXIF strip drops the interior-NUL picture record a
        // C-string reader would surface as WM/Picture.
        let out = edit_asf(
            &data,
            &[
                TagEdit::remove(TagField::Artist),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        let tags = read_asf_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Artist), None);
        assert_eq!(tags.get(TagField::Comment), None);
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: true,
                comments: false,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        assert!(!out.windows(9).any(|w| w == b"jpegbytes"));
        assert!(removed.iter().any(|r| r.contains("WM/Picture")));
    }

    #[test]
    fn noncanonical_tag_objects_refuse_edit_and_drop_on_all_tags() {
        // Metadata at header top level and Content
        // Description inside the Header Extension: neither
        // is where readers canonically look, so an edit or
        // partial strip refuses by name rather than leave a
        // stale copy, while all-tags strip drops both.
        let data = assemble_fixture(&[
            file_properties(),
            metadata_object(
                GUID_METADATA,
                &[metadata_record(0, "WM/AlbumTitle", "Top Album")],
            ),
            header_extension(&[content_description("Hidden", "", "", "", "")]),
            content_description("Visible", "", "", "", ""),
        ]);
        let err = edit_asf(&data, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Metadata object sits at header top level"),
            "{err}"
        );
        let mut removed = Vec::new();
        let err = strip_asf(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("outside its canonical location"), "{err}");

        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        assert!(read_asf_tags(&out).unwrap().fields.is_empty());
        let text = String::from_utf16_lossy(
            &out.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        assert!(!text.contains("Top Album"));
        assert!(!text.contains("Hidden"));
        assert!(removed.iter().any(|r| r.contains("Metadata object")));
        assert!(removed
            .iter()
            .any(|r| r.contains("Content Description object")));
        assert_eq!(tail(&out), tail(&data));

        // A nested Header Extension refuses every rewrite.
        let nested = assemble_fixture(&[
            file_properties(),
            header_extension(&[header_extension(&[])]),
        ]);
        let err = edit_asf(&nested, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("nested Header Extension"), "{err}");
        let mut removed = Vec::new();
        assert!(strip_asf(
            &nested,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .is_err());
    }

    #[test]
    fn aggregate_metadata_record_cap_refuses_rewrite() {
        // Each object is under the per-object cap; together
        // they pass the aggregate cap.
        let records = vec![metadata_record(0, "X", ""); 40_000];
        let data = assemble_fixture(&[
            file_properties(),
            header_extension(&[
                metadata_object(GUID_METADATA, &records),
                metadata_object(GUID_METADATA_LIBRARY, &records),
            ]),
        ]);
        let err = edit_asf(&data, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("records in total"), "{err}");
        // All-tags strip drops the objects whole without
        // parsing their records, so the cap does not block it.
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        assert!(removed.iter().any(|r| r.contains("Metadata object")));
        assert_eq!(tail(&out), tail(&data));
    }

    #[test]
    fn strip_all_comments_and_exif() {
        let data = full_fixture();
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        assert!(read_asf_tags(&out).unwrap().fields.is_empty());
        assert_eq!(tail(&out), tail(&data));
        assert!(removed
            .iter()
            .any(|r| r.contains("Content Description object")));
        assert!(removed.iter().any(|r| r.contains("Metadata object")));
        assert!(removed.iter().any(|r| r.contains("padding")));
        assert!(padding_payloads_zeroed(&out));
        let text = String::from_utf16_lossy(
            &out.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        assert!(!text.contains("Stream Album"));
        assert!(!text.contains("keepme"));

        // Comments only: description cleared, other fields stay.
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        let tags = read_asf_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(removed.len(), 2); // comment + padding zeroed

        // EXIF only: WM/Picture goes, tags stay.
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: true,
                comments: false,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        assert!(!out.windows(9).any(|w| w == b"jpegbytes"));
        assert_eq!(
            read_asf_tags(&out).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        assert!(removed.iter().any(|r| r.contains("WM/Picture")));

        // Comments+EXIF together drop both, neither resurrects.
        let mut removed = Vec::new();
        let out = strip_asf(
            &data,
            StripOptions {
                exif: true,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(read_asf_tags(&out).unwrap().get(TagField::Comment), None);
        assert!(!out.windows(9).any(|w| w == b"jpegbytes"));
    }

    #[test]
    fn rewrite_refusals_by_name() {
        let edit = [TagEdit::set(TagField::Title, "X")];
        // Digital signature.
        let signed = assemble_fixture(&[
            file_properties(),
            object(GUID_DIGITAL_SIGNATURE, &[2, 0, 0, 0, 0, 0, 0, 0]),
        ]);
        let err = edit_asf(&signed, &edit).unwrap_err().to_string();
        assert!(err.contains("Digital Signature"), "{err}");
        // Reads still work on signed files.
        assert!(read_asf_tags(&signed).is_ok());
        // Content encryption.
        let encrypted =
            assemble_fixture(&[file_properties(), object(GUID_CONTENT_ENCRYPTION, &[0; 16])]);
        let err = edit_asf(&encrypted, &edit).unwrap_err().to_string();
        assert!(err.contains("content-encrypted"), "{err}");
        // Duplicate Content Description.
        let dup = assemble_fixture(&[
            file_properties(),
            content_description("A", "", "", "", ""),
            content_description("B", "", "", "", ""),
        ]);
        let err = edit_asf(&dup, &edit).unwrap_err().to_string();
        assert!(err.contains("more than one Content Description"), "{err}");
        assert_eq!(read_asf_tags(&dup).unwrap().get(TagField::Title), Some("A"));
        // Duplicate Extended Content Description.
        let dup = assemble_fixture(&[
            file_properties(),
            extended_content_description(&[ecd_text("WM/Genre", "Rock")]),
            extended_content_description(&[ecd_text("WM/Genre", "Jazz")]),
        ]);
        let err = edit_asf(&dup, &edit).unwrap_err().to_string();
        assert!(
            err.contains("more than one Extended Content Description"),
            "{err}"
        );
        // No File Properties.
        let bare = assemble_fixture(&[audio_stream()]);
        let err = edit_asf(&bare, &edit).unwrap_err().to_string();
        assert!(err.contains("no File Properties"), "{err}");
        // Declared file size disagrees.
        let mut wrong_size = full_fixture();
        let parsed = parse_header(&wrong_size).unwrap();
        let fp_at = parsed.find(&GUID_FILE_PROPERTIES).unwrap().start;
        wrong_size[fp_at + 40..fp_at + 48].copy_from_slice(&999_999u64.to_le_bytes());
        let err = edit_asf(&wrong_size, &edit).unwrap_err().to_string();
        assert!(err.contains("declares a file size"), "{err}");
        // Broadcast flag.
        let mut broadcast = full_fixture();
        broadcast[fp_at + 24 + 64] = 1;
        let err = edit_asf(&broadcast, &edit).unwrap_err().to_string();
        assert!(err.contains("broadcast"), "{err}");
        // Marker object + header growth.
        let marked = assemble_fixture(&[
            file_properties(),
            object(GUID_MARKER, &[0; 32]),
            content_description("T", "", "", "", ""),
        ]);
        let long = "y".repeat(400);
        let err = edit_asf(&marked, &[TagEdit::set(TagField::Title, &long)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("Marker"), "{err}");
        // Same-size edit with a marker is fine (padding absorbs).
        let marked_padded = assemble_fixture(&[
            file_properties(),
            object(GUID_MARKER, &[0; 32]),
            content_description("T", "", "", "", ""),
            padding(&[0; 512]),
        ]);
        assert!(edit_asf(&marked_padded, &edit).is_ok());
    }

    #[test]
    fn malformed_inputs_refuse_without_panic() {
        let edit = [TagEdit::set(TagField::Title, "X")];
        // Header size past EOF / absurd.
        let mut data = full_fixture();
        data[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(read_asf_tags(&data).is_err());
        assert!(edit_asf(&data, &edit).is_err());
        // Child object size below the object header.
        let mut data = full_fixture();
        data[30 + 16..30 + 24].copy_from_slice(&10u64.to_le_bytes());
        assert!(edit_asf(&data, &edit).is_err());
        // Header child count mismatch.
        let mut data = full_fixture();
        data[24..28].copy_from_slice(&99u32.to_le_bytes());
        let err = edit_asf(&data, &edit).unwrap_err().to_string();
        assert!(err.contains("child objects"), "{err}");
        // ECD descriptor count mismatch.
        let bad_ecd = {
            let mut body = Vec::new();
            body.extend_from_slice(&5u16.to_le_bytes());
            body.extend_from_slice(&ecd_text("WM/Genre", "Rock"));
            object(GUID_EXTENDED_CONTENT_DESCRIPTION, &body)
        };
        let data = assemble_fixture(&[file_properties(), bad_ecd]);
        let err = edit_asf(&data, &edit).unwrap_err().to_string();
        assert!(err.contains("descriptors"), "{err}");
        // ECD value length past the object.
        let bad_record = {
            let mut record = ecd_text("WM/Genre", "Rock");
            let len_at = record.len() - 12;
            record[len_at..len_at + 2].copy_from_slice(&60_000u16.to_le_bytes());
            extended_content_description(&[record])
        };
        let data = assemble_fixture(&[file_properties(), bad_record]);
        assert!(edit_asf(&data, &edit).is_err());
        // Metadata record value length past the object.
        let bad_meta = {
            let mut record = metadata_record(0, "WM/Genre", "Rock");
            record[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
            header_extension(&[metadata_object(GUID_METADATA, &[record])])
        };
        let data = assemble_fixture(&[file_properties(), bad_meta]);
        assert!(edit_asf(&data, &edit).is_err());
        // Content Description strings past the object.
        let bad_cd = {
            let mut body = vec![0u8; 10];
            body[0..2].copy_from_slice(&60_000u16.to_le_bytes());
            object(GUID_CONTENT_DESCRIPTION, &body)
        };
        let data = assemble_fixture(&[file_properties(), bad_cd]);
        assert!(edit_asf(&data, &edit).is_err());
        // Truncated Data Object.
        let mut data = full_fixture();
        let header_size = u64le(&data, 16).unwrap() as usize;
        data[header_size + 16..header_size + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(edit_asf(&data, &edit).is_err());
        // No Data Object after the header.
        let mut data = full_fixture();
        data[header_size] ^= 0xFF;
        let err = edit_asf(&data, &edit).unwrap_err().to_string();
        assert!(err.contains("Data Object"), "{err}");
        // Header-only file: nothing follows the header, so
        // there is no Data Object at all. Patch the declared
        // file size to the truncated length so the Data
        // Object check is the one that fires; reads still work.
        let mut data = full_fixture();
        data.truncate(header_size);
        let parsed = parse_header(&data).unwrap();
        let fp_at = parsed.find(&GUID_FILE_PROPERTIES).unwrap().start;
        data[fp_at + 40..fp_at + 48].copy_from_slice(&(header_size as u64).to_le_bytes());
        assert!(read_asf_tags(&data).is_ok());
        let err = edit_asf(&data, &edit).unwrap_err().to_string();
        assert!(err.contains("Data Object"), "{err}");
        // Header Extension reserved GUID wrong.
        let bad_ext = {
            let mut ext = header_extension(&[]);
            ext[24] ^= 0xFF;
            ext
        };
        let data = assemble_fixture(&[file_properties(), bad_ext]);
        let err = edit_asf(&data, &edit).unwrap_err().to_string();
        assert!(err.contains("Header Extension"), "{err}");
        // Tiny inputs never panic the lenient paths.
        for len in 0..64 {
            let data = &full_fixture()[..len.min(full_fixture().len())];
            let _ = asf_tag_fields(data);
            let _ = asf_preview(data);
            let _ = read_asf_tags(data);
        }
    }

    #[test]
    fn truncation_and_mutation_never_panic() {
        let data = full_fixture();
        let edit = [TagEdit::set(TagField::Title, "X")];
        for len in 0..data.len() {
            let head = &data[..len];
            let _ = read_asf_tags(head);
            let _ = edit_asf(head, &edit);
            let mut removed = Vec::new();
            let _ = strip_asf(
                head,
                StripOptions {
                    exif: true,
                    comments: true,
                    all_tags: true,
                },
                &mut removed,
            );
            let _ = asf_tag_fields(head);
            let _ = asf_preview(head);
        }
        for at in (0..data.len()).step_by(7) {
            for flip in [0xFFu8, 0x80, 0x01] {
                let mut mutated = data.clone();
                mutated[at] ^= flip;
                let _ = read_asf_tags(&mutated);
                let _ = edit_asf(&mutated, &edit);
                let mut removed = Vec::new();
                let _ = strip_asf(
                    &mutated,
                    StripOptions {
                        exif: true,
                        comments: true,
                        all_tags: false,
                    },
                    &mut removed,
                );
                let _ = asf_tag_fields(&mutated);
                let _ = asf_preview(&mutated);
            }
        }
    }

    #[test]
    fn dispatch_edit_batch_strip_on_disk() {
        let dir = crate::entry::testutil::TempDir::new("asf-dispatch");
        let a = dir.write("song.wma", &full_fixture());
        let b = dir.write("clip.wmv", &full_fixture());
        assert_eq!(read_tags(&a).unwrap().format, TagFormat::Asf);
        let report = edit_tags(
            &a,
            &[TagEdit::set(TagField::Title, "On Disk")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Asf);
        assert_eq!(read_tags(&a).unwrap().get(TagField::Title), Some("On Disk"));
        let batch = batch_edit_tags(
            &[a.clone(), b.clone()],
            &[TagEdit::set(TagField::Genre, "Folk")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        let strip = strip_metadata(
            &b,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.format, TagFormat::Asf);
        assert!(!strip.removed.is_empty());
        assert!(read_tags(&b).unwrap().fields.is_empty());
    }

    #[test]
    fn preview_summary_and_fields() {
        let data = full_fixture();
        let preview = asf_preview(&data).unwrap();
        assert_eq!(preview.kind, "ASF audio");
        assert_eq!(preview.channels, Some(2));
        assert_eq!(preview.sample_rate_hz, Some(44_100));
        assert_eq!(preview.max_bitrate_bps, Some(128_000));
        let secs = preview.duration_secs.unwrap();
        assert!((secs - 19.4).abs() < 0.01, "{secs}");
        let fields = asf_tag_fields(&data);
        assert!(fields
            .iter()
            .any(|(f, v)| *f == TagField::Title && v == "Old Title"));
        // Truncated head still yields what fits, no panic.
        let _ = asf_tag_fields(&data[..200]);
        assert!(asf_preview(b"not asf at all........").is_none());
    }
}
