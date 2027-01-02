//! ZIP-container document core-properties editing: OOXML
//! (`docProps/core.xml`, docx/xlsx/pptx family), ODF
//! (`meta.xml`, odt/ods/odp family) and EPUB (the OPF package
//! document named by `META-INF/container.xml`), written from
//! the ZIP and XML structures — no external parser, pure
//! `std` plus this crate's own inflate/deflate/CRC-32.
//!
//! Field mapping (element -> [`TagField`], matched by
//! namespace URI + local name among the metadata parent's
//! direct children, never by prefix spelling):
//!
//! - OOXML core properties: `dc:title` Title, `dc:creator`
//!   Artist, `dc:subject` Album, `dcterms:created` Year,
//!   `cp:keywords` Genre, `dc:description` Comment.
//!   Track/Composer have no core-properties equivalent and
//!   refuse by name.
//! - ODF `office:meta`: `dc:title` Title, `dc:creator`
//!   Artist, `dc:subject` Album, `meta:creation-date` Year,
//!   `meta:keyword` Genre (repeatable: setting writes the
//!   first, removing drops all), `dc:description` Comment.
//!   Track/Composer refuse by name.
//! - EPUB OPF `metadata`: `dc:title` Title, `dc:creator`
//!   Artist (repeatable), `dc:date` Year, `dc:subject`
//!   Genre (repeatable), `dc:contributor` Composer
//!   (repeatable), `dc:description` Comment. Album/Track
//!   refuse by name (series membership is not a Dublin Core
//!   element).
//!
//! Year reads as the leading four digits of a stored
//! value whose whole shape is a valid ISO date/datetime
//! (a stored month 13 or Feb 30 reads as no year, never a
//! fabricated one); a year-only edit splices into a valid
//! stored ISO date/datetime so its month/day/time tail
//! survives (Feb 29 clamps to Feb 28 in a non-leap target
//! year, like the PDF year edit), and a non-ISO or
//! impossible stored value is replaced by a fresh date
//! instead of being spliced into another impossible one.
//! EPUB Dublin Core matches both namespaced and
//! un-namespaced copies together, so a sloppy duplicate
//! cannot survive an edit or strip; value-carrying
//! attributes (`opf:file-as`, subject authority/term),
//! refining `meta` elements and HTML-style name/content
//! `meta` duplicates (fields and strip extras alike) are
//! scrubbed with the element they describe. OOXML part
//! names match ASCII case-insensitively (OPC readers
//! resolve `DocProps/Core.xml`), two case-variant copies
//! of one part refuse as duplicates, and a package
//! relationship or content-type declaration identifying
//! a core/app/custom metadata part anywhere other than
//! its canonical `docProps/` name refuses by name rather
//! than stranding the declared copy. Repeatable
//! elements keep their extra copies when a field is set
//! (multi-author books stay multi-author) and lose every
//! copy when it is removed, so a removed value cannot
//! resurrect from the second copy. Single-value elements
//! consolidate duplicates on edit.
//!
//! Rewrites rebuild the archive entry by entry: every
//! untouched entry's local header, name, extra fields and
//! compressed payload (plus its data descriptor when one is
//! present) are copied byte-exact, central-directory records
//! are copied with only the local-header offset patched,
//! and the edited metadata entry keeps its name, extra
//! fields and DOS timestamp with fresh CRC/sizes (stored
//! stays stored, deflate stays deflate). Entry order —
//! local and central, which may differ — is preserved, so
//! an EPUB/ODF `mimetype` entry stays first and stored.
//! Shapes whose bytes cannot be kept honest refuse rewrites
//! with a typed error instead of guessing: ZIP64 structures
//! or saturated fields, multi-disk archives, encrypted
//! entries, a self-extracting prefix, gaps between entries
//! or before the central directory (a digital-signature
//! sector or a previous editor's left-behind copy could
//! hide there), local/central header disagreement,
//! duplicate metadata entries (a stale copy must never
//! survive a strip), and metadata XML that is oversized,
//! carries a DOCTYPE (entity-expansion surface), uses an
//! encoding other than UTF-8/UTF-16, or nests/floods past
//! the caps below. Reads stay available for several of
//! these (ZIP64, gaps, multi-rendition EPUB reads its
//! primary OPF) because reading cannot strand a stale copy.
//!
//! A missing metadata part is created when the package
//! structure allows it honestly: OOXML gains
//! `docProps/core.xml` plus its `[Content_Types].xml`
//! override and `_rels/.rels` relationship, ODF gains
//! `meta.xml` plus its `META-INF/manifest.xml` file entry.
//! An EPUB without a resolvable OPF is refused — the OPF
//! is the book's spine, not an optional tag block.
//!
//! Privacy strip: comments drop the description element in
//! every dialect (Word document comments in
//! `word/comments.xml` are document content, not metadata,
//! and are untouched). There is no EXIF in core properties,
//! so the EXIF scope is an honest no-op (embedded images
//! are not rewritten). All-tags additionally removes the
//! mapped fields and the personal extras each dialect
//! carries (`cp:lastModifiedBy`/`cp:category`, app.xml
//! Company/Manager, custom.xml properties, ODF
//! initial-creator/printed-by/user-defined fields, EPUB
//! publisher/rights/source/relation/coverage and
//! `calibre:` library meta) and clears the ZIP archive
//! comment. Elements a format requires for validity keep
//! their element with emptied text (EPUB `dc:title`);
//! EPUB `dc:identifier`/`dc:language` and the EPUB 3
//! `dcterms:modified` meta are structural and stay.

use crate::properties::{
    PropertiesError, PropertiesResult, StripOptions, TagEdit, TagField, TagFormat, TagSet,
};

/// Cap on central-directory entries scanned or rewritten.
/// Real documents carry at most thousands of parts; the
/// count is also bounded by the directory size itself
/// before this cap is consulted.
const MAX_ENTRIES: usize = 262_144;
/// Cap on one metadata XML part, decoded. Core properties
/// are a few KiB in the wild; the cap is enforced on the
/// declared uncompressed size before inflate and again
/// while inflating, so a lying header cannot expand past
/// it in memory.
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
/// Cap on XML elements in one metadata part.
const MAX_ELEMENTS: usize = 65_536;
/// Cap on XML nesting depth in one metadata part.
const MAX_DEPTH: usize = 128;
/// Cap on attributes on one XML element.
const MAX_ATTRS: usize = 256;
/// Cap on one decoded field value, mirroring the other
/// formats' value bound.
const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Cap on one namespace URI. Real URIs are tens of bytes;
/// without a cap a multi-megabyte URI redeclared at every
/// nesting level makes scope handling quadratic in the
/// part size (see the persistent scope chain below).
const MAX_NS_URI_BYTES: usize = 2_048;

const NS_DC: &str = "http://purl.org/dc/elements/1.1/";
const NS_CP: &str = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties";
const NS_DCTERMS: &str = "http://purl.org/dc/terms/";
const NS_OFFICE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const NS_META: &str = "urn:oasis:names:tc:opendocument:xmlns:meta:1.0";
const NS_OPF: &str = "http://www.idpf.org/2007/opf";
const NS_CONTAINER: &str = "urn:oasis:names:tc:opendocument:xmlns:container";
const NS_MANIFEST: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const NS_CONTENT_TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const NS_RELATIONSHIPS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const NS_EXTENDED_PROPS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties";
const NS_CUSTOM_PROPS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties";

fn invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(format!("ZIP document: {}", msg.into()))
}

fn unsupported(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Unsupported(format!("ZIP document: {}", msg.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Ooxml,
    Odf,
    Epub,
}

impl Dialect {
    fn format(self) -> TagFormat {
        match self {
            Dialect::Ooxml => TagFormat::Ooxml,
            Dialect::Odf => TagFormat::Odf,
            Dialect::Epub => TagFormat::Epub,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Dialect::Ooxml => "OOXML",
            Dialect::Odf => "ODF",
            Dialect::Epub => "EPUB",
        }
    }
}

/// One mapped element: namespace URI, local name, the prefix
/// written when the element must be created, and whether
/// the dialect legitimately repeats it.
#[derive(Debug, Clone, Copy)]
struct FieldElement {
    ns: &'static str,
    local: &'static str,
    prefix: &'static str,
    repeatable: bool,
}

fn field_element(dialect: Dialect, field: TagField) -> Option<FieldElement> {
    let el = |ns, local, prefix, repeatable| {
        Some(FieldElement {
            ns,
            local,
            prefix,
            repeatable,
        })
    };
    match (dialect, field) {
        (_, TagField::Title) => el(NS_DC, "title", "dc", false),
        (Dialect::Epub, TagField::Artist) => el(NS_DC, "creator", "dc", true),
        (_, TagField::Artist) => el(NS_DC, "creator", "dc", false),
        (Dialect::Ooxml | Dialect::Odf, TagField::Album) => el(NS_DC, "subject", "dc", false),
        (Dialect::Ooxml, TagField::Year) => el(NS_DCTERMS, "created", "dcterms", false),
        (Dialect::Odf, TagField::Year) => el(NS_META, "creation-date", "meta", false),
        (Dialect::Epub, TagField::Year) => el(NS_DC, "date", "dc", false),
        (Dialect::Ooxml, TagField::Genre) => el(NS_CP, "keywords", "cp", false),
        (Dialect::Odf, TagField::Genre) => el(NS_META, "keyword", "meta", true),
        (Dialect::Epub, TagField::Genre) => el(NS_DC, "subject", "dc", true),
        (Dialect::Epub, TagField::Composer) => el(NS_DC, "contributor", "dc", true),
        (_, TagField::Comment) => el(NS_DC, "description", "dc", false),
        _ => None,
    }
}

const ALL_FIELDS: [TagField; 8] = [
    TagField::Title,
    TagField::Artist,
    TagField::Album,
    TagField::Year,
    TagField::Track,
    TagField::Genre,
    TagField::Composer,
    TagField::Comment,
];

// ---------------------------------------------------------------------------
// ZIP layout
// ---------------------------------------------------------------------------

fn u16le(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

fn u32le(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *data.get(at)?,
        *data.get(at + 1)?,
        *data.get(at + 2)?,
        *data.get(at + 3)?,
    ]))
}

#[derive(Debug, Clone)]
struct EntryLayout {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: usize,
    /// Span of the central-directory record.
    central: (usize, usize),
    /// Span of local header + name + extra.
    local_header: (usize, usize),
    /// Span of the compressed payload.
    payload: (usize, usize),
    /// Span of the data descriptor after the payload, when
    /// flag bit 3 is set (empty otherwise).
    descriptor: (usize, usize),
    /// A ZIP64 extra field (0x0001) sits in either header.
    zip64_extra: bool,
}

impl EntryLayout {
    fn encrypted(&self) -> bool {
        self.flags & 0x0001 != 0 || self.flags & 0x0040 != 0 || self.method == 99
    }
    fn local_end(&self) -> usize {
        self.descriptor.1.max(self.payload.1)
    }
}

#[derive(Debug)]
struct ZipLayout {
    entries: Vec<EntryLayout>,
    comment: (usize, usize),
}

impl ZipLayout {
    fn find(&self, name: &[u8]) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name == name)
            .map(|(i, _)| i)
            .collect()
    }
    fn unique(&self, name: &[u8]) -> PropertiesResult<Option<usize>> {
        let hits = self.find(name);
        match hits.len() {
            0 => Ok(None),
            1 => Ok(Some(hits[0])),
            _ => Err(invalid(format!(
                "duplicate {} entries; refusing to guess which copy is authoritative",
                String::from_utf8_lossy(name)
            ))),
        }
    }
    /// Like [`Self::unique`] but ASCII case-insensitive, for
    /// OOXML part names: OPC readers resolve part names
    /// case-insensitively, so a `DocProps/Core.xml` copy is
    /// the core part (edited in place under its own name)
    /// and an exact plus a case-variant copy are duplicates
    /// that must refuse rather than let one survive a strip.
    fn unique_ascii_ci(&self, name: &[u8]) -> PropertiesResult<Option<usize>> {
        let hits: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name.eq_ignore_ascii_case(name))
            .map(|(i, _)| i)
            .collect();
        match hits.len() {
            0 => Ok(None),
            1 => Ok(Some(hits[0])),
            _ => Err(invalid(format!(
                "duplicate {} entries (case variants count); refusing to guess which copy is authoritative",
                String::from_utf8_lossy(name)
            ))),
        }
    }
}

/// Walk an extra-field block, validating TLV bounds, and
/// report whether a ZIP64 field (0x0001) is present.
fn extra_has_zip64(extra: &[u8]) -> PropertiesResult<bool> {
    let mut at = 0usize;
    let mut zip64 = false;
    while at < extra.len() {
        if at + 4 > extra.len() {
            return Err(invalid("truncated extra field"));
        }
        let id = u16le(extra, at).unwrap();
        let len = u16le(extra, at + 2).unwrap() as usize;
        if at + 4 + len > extra.len() {
            return Err(invalid("extra field overruns its header"));
        }
        if id == 0x0001 {
            zip64 = true;
        }
        at += 4 + len;
    }
    Ok(zip64)
}

/// Parse the archive structure. `for_rewrite` additionally
/// requires the strict tiling a byte-exact rebuild needs;
/// reads tolerate gaps and ZIP64.
fn parse_zip(data: &[u8], for_rewrite: bool) -> PropertiesResult<ZipLayout> {
    if data.len() < 22 {
        return Err(invalid("too small for a ZIP archive"));
    }
    // End Of Central Directory: scan the last 64 KiB +
    // comment, requiring the comment to end exactly at EOF
    // so a signature inside entry payload cannot win.
    let search_start = data.len().saturating_sub(22 + 65_536);
    let mut eocd = None;
    for i in (search_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(data, i + 20).unwrap() as usize;
            if i + 22 + comment_len == data.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| invalid("end of central directory not found"))?;
    let disk = u16le(data, eocd + 4).unwrap();
    let cd_disk = u16le(data, eocd + 6).unwrap();
    let count_disk = u16le(data, eocd + 8).unwrap() as u64;
    let mut total = u16le(data, eocd + 10).unwrap() as u64;
    let mut cd_size = u32le(data, eocd + 12).unwrap() as u64;
    let mut cd_offset = u32le(data, eocd + 16).unwrap() as u64;
    let comment_len = u16le(data, eocd + 20).unwrap() as usize;
    let mut zip64 = total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
    // A ZIP64 locator immediately before the EOCD marks the
    // archive ZIP64 even when classic fields are unsaturated.
    if eocd >= 20 && &data[eocd - 20..eocd - 16] == b"PK\x06\x07" {
        zip64 = true;
    }
    if zip64 {
        // Resolve through the locator + record for reads;
        // rewrites refuse below once the layout is known.
        if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" {
            return Err(invalid("ZIP64 locator not found"));
        }
        let locator = eocd - 20;
        if u32le(data, locator + 4) != Some(0) || u32le(data, locator + 16) != Some(1) {
            return Err(unsupported("multi-disk ZIP archive"));
        }
        let record_offset = u64::from_le_bytes(
            data[locator + 8..locator + 16]
                .try_into()
                .map_err(|_| invalid("ZIP64 record offset"))?,
        );
        let record = usize::try_from(record_offset).map_err(|_| invalid("ZIP64 record offset"))?;
        if data.get(record..record + 4) != Some(b"PK\x06\x06".as_slice()) {
            return Err(invalid("ZIP64 record not found"));
        }
        let record_size = u64::from_le_bytes(
            data.get(record + 4..record + 12)
                .ok_or_else(|| invalid("ZIP64 record truncated"))?
                .try_into()
                .unwrap(),
        );
        if record_size < 44
            || record_offset
                .checked_add(12)
                .and_then(|v| v.checked_add(record_size))
                .is_none_or(|end| end > locator as u64)
        {
            return Err(invalid("ZIP64 record truncated"));
        }
        let field = |at: usize| -> PropertiesResult<u64> {
            Ok(u64::from_le_bytes(
                data.get(record + at..record + at + 8)
                    .ok_or_else(|| invalid("ZIP64 record truncated"))?
                    .try_into()
                    .unwrap(),
            ))
        };
        if field(24)? != field(32)? {
            return Err(unsupported("multi-disk ZIP archive"));
        }
        if total == 0xFFFF {
            total = field(32)?;
        }
        if cd_size == 0xFFFF_FFFF {
            cd_size = field(40)?;
        }
        if cd_offset == 0xFFFF_FFFF {
            cd_offset = field(48)?;
        }
        if for_rewrite {
            return Err(unsupported(
                "ZIP64 document packages are read-only here; refusing to rewrite",
            ));
        }
    } else if disk != 0 || cd_disk != 0 || count_disk != total {
        return Err(unsupported("multi-disk ZIP archive"));
    }
    let cd_offset = usize::try_from(cd_offset).map_err(|_| invalid("directory offset"))?;
    let cd_size = usize::try_from(cd_size).map_err(|_| invalid("directory size"))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|end| *end <= eocd)
        .ok_or_else(|| invalid("central directory past end of file"))?;
    if for_rewrite && cd_end != eocd {
        return Err(unsupported(
            "bytes between the central directory and the end record (signature sector?) are not rewritten",
        ));
    }
    // Every central record occupies at least 46 bytes inside
    // the declared directory, so a larger count is hostile;
    // refusing here bounds the allocation by the input size.
    if total > (cd_size / 46) as u64 || total > MAX_ENTRIES as u64 {
        return Err(invalid("entry count past the bounded limit"));
    }
    let total = total as usize;
    let mut entries = Vec::with_capacity(total);
    let mut pos = cd_offset;
    for _ in 0..total {
        if pos + 46 > cd_end || data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return Err(invalid("bad central directory signature"));
        }
        let flags = u16le(data, pos + 8).unwrap();
        let method = u16le(data, pos + 10).unwrap();
        let crc = u32le(data, pos + 16).unwrap();
        let mut compressed = u32le(data, pos + 20).unwrap() as u64;
        let mut uncompressed = u32le(data, pos + 24).unwrap() as u64;
        let name_len = u16le(data, pos + 28).unwrap() as usize;
        let extra_len = u16le(data, pos + 30).unwrap() as usize;
        let entry_comment_len = u16le(data, pos + 32).unwrap() as usize;
        let disk_start = u16le(data, pos + 34).unwrap();
        let mut local_offset = u32le(data, pos + 42).unwrap() as u64;
        let record_end = pos + 46 + name_len + extra_len + entry_comment_len;
        if record_end > cd_end {
            return Err(invalid("truncated central directory entry"));
        }
        let name = data[pos + 46..pos + 46 + name_len].to_vec();
        let extra = &data[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let central_zip64 = extra_has_zip64(extra)?;
        if compressed == 0xFFFF_FFFF
            || uncompressed == 0xFFFF_FFFF
            || local_offset == 0xFFFF_FFFF
            || disk_start == 0xFFFF
        {
            // Saturated classic fields resolve through the
            // ZIP64 extra in spec order (uncompressed,
            // compressed, local offset, disk) for reads.
            let mut at = 0usize;
            let mut values: Vec<u64> = Vec::new();
            while at + 4 <= extra.len() {
                let id = u16le(extra, at).unwrap();
                let len = u16le(extra, at + 2).unwrap() as usize;
                if id == 0x0001 {
                    let body = &extra[at + 4..at + 4 + len];
                    let mut b = 0usize;
                    while b + 8 <= body.len() {
                        values.push(u64::from_le_bytes(body[b..b + 8].try_into().unwrap()));
                        b += 8;
                    }
                }
                at += 4 + len;
            }
            let mut next = values.iter();
            if uncompressed == 0xFFFF_FFFF {
                uncompressed = *next
                    .next()
                    .ok_or_else(|| invalid("ZIP64 extra missing uncompressed size"))?;
            }
            if compressed == 0xFFFF_FFFF {
                compressed = *next
                    .next()
                    .ok_or_else(|| invalid("ZIP64 extra missing compressed size"))?;
            }
            if local_offset == 0xFFFF_FFFF {
                local_offset = *next
                    .next()
                    .ok_or_else(|| invalid("ZIP64 extra missing local offset"))?;
            }
            if for_rewrite {
                return Err(unsupported(
                    "ZIP64 document packages are read-only here; refusing to rewrite",
                ));
            }
        } else if disk_start != 0 {
            return Err(unsupported("multi-disk ZIP archive"));
        }
        entries.push(EntryLayout {
            name,
            flags,
            method,
            crc,
            compressed,
            uncompressed,
            local_offset: usize::try_from(local_offset)
                .map_err(|_| invalid("local header offset"))?,
            central: (pos, record_end),
            local_header: (0, 0),
            payload: (0, 0),
            descriptor: (0, 0),
            zip64_extra: central_zip64,
        });
        pos = record_end;
    }
    if pos != cd_end {
        return Err(invalid("central directory size mismatch"));
    }
    // Resolve each local header against its central record.
    for entry in &mut entries {
        let at = entry.local_offset;
        if at + 30 > cd_offset || data.get(at..at + 4) != Some(b"PK\x03\x04".as_slice()) {
            return Err(invalid("bad local header signature"));
        }
        let local_flags = u16le(data, at + 6).unwrap();
        let local_method = u16le(data, at + 8).unwrap();
        let local_crc = u32le(data, at + 14).unwrap();
        let local_compressed = u32le(data, at + 18).unwrap() as u64;
        let local_uncompressed = u32le(data, at + 22).unwrap() as u64;
        let name_len = u16le(data, at + 26).unwrap() as usize;
        let extra_len = u16le(data, at + 28).unwrap() as usize;
        let header_end = at + 30 + name_len + extra_len;
        if header_end > cd_offset {
            return Err(invalid("truncated local header"));
        }
        if data[at + 30..at + 30 + name_len] != entry.name[..] {
            return Err(invalid("local and central entry names disagree"));
        }
        if local_method != entry.method {
            return Err(invalid("local and central compression methods disagree"));
        }
        if (local_flags ^ entry.flags) & 0x0041 != 0 {
            return Err(invalid("local and central encryption flags disagree"));
        }
        let descriptor_flag = entry.flags & 0x0008 != 0;
        if !descriptor_flag
            && (local_crc != entry.crc
                || (local_compressed != entry.compressed && local_compressed != 0xFFFF_FFFF)
                || (local_uncompressed != entry.uncompressed && local_uncompressed != 0xFFFF_FFFF))
        {
            return Err(invalid("local and central sizes disagree"));
        }
        let local_zip64 = extra_has_zip64(&data[at + 30 + name_len..header_end])?;
        entry.zip64_extra = entry.zip64_extra || local_zip64;
        let compressed =
            usize::try_from(entry.compressed).map_err(|_| invalid("compressed size"))?;
        let payload_end = header_end
            .checked_add(compressed)
            .filter(|end| *end <= cd_offset)
            .ok_or_else(|| invalid("entry payload past the central directory"))?;
        entry.local_header = (at, header_end);
        entry.payload = (header_end, payload_end);
        entry.descriptor = (payload_end, payload_end);
    }
    // Data descriptors: length is whatever tiles up to the
    // next local header (or the central directory) in a
    // rewrite; for reads, validate the canonical forms when
    // they fit. Descriptor values must match the central
    // record either way.
    let mut by_offset: Vec<usize> = (0..entries.len()).collect();
    by_offset.sort_by_key(|&i| entries[i].local_offset);
    for (rank, &i) in by_offset.iter().enumerate() {
        let next_start = by_offset
            .get(rank + 1)
            .map(|&j| entries[j].local_offset)
            .unwrap_or(cd_offset);
        let entry = &mut entries[i];
        if entry.flags & 0x0008 != 0 {
            let start = entry.payload.1;
            // Optional signature, then 4-byte or 8-byte
            // (ZIP64) fields. A CRC whose bytes happen to
            // equal the signature is tried both ways; the
            // tiling length decides when rewriting.
            let sig_len = if data.get(start..start + 4) == Some(b"PK\x07\x08".as_slice()) {
                4
            } else {
                0
            };
            let mut matched = None;
            'outer: for skip in [sig_len, 0] {
                let at = start + skip;
                for width in [4usize, 8] {
                    let end = at + width * 3;
                    if end > cd_offset {
                        continue;
                    }
                    let read = |k: usize| -> u64 {
                        if width == 4 {
                            u32le(data, at + k * 4).unwrap() as u64
                        } else {
                            u64::from_le_bytes(data[at + k * 8..at + k * 8 + 8].try_into().unwrap())
                        }
                    };
                    if read(0) == entry.crc as u64
                        && read(1) == entry.compressed
                        && read(2) == entry.uncompressed
                    {
                        matched = Some(end);
                        break 'outer;
                    }
                }
                if skip == 0 {
                    break;
                }
            }
            let end = matched.ok_or_else(|| {
                invalid("data descriptor values disagree with the central directory")
            })?;
            if for_rewrite && end != next_start {
                return Err(unsupported("gap after a data descriptor is not rewritten"));
            }
            entry.descriptor = (start, end);
        } else if for_rewrite && entry.payload.1 != next_start {
            return Err(unsupported("gap between entries is not rewritten"));
        }
    }
    if for_rewrite {
        match by_offset.first() {
            Some(&first) if entries[first].local_offset == 0 => {}
            Some(_) => {
                return Err(unsupported(
                    "self-extracting prefix before the first entry is not rewritten",
                ))
            }
            None => {}
        }
        if entries.iter().any(|e| e.encrypted()) {
            return Err(unsupported(
                "encrypted entries present; refusing to rewrite the package",
            ));
        }
    }
    Ok(ZipLayout {
        entries,
        comment: (eocd + 22, eocd + 22 + comment_len),
    })
}

/// True when `data` is a ZIP-container document this module
/// handles, and which dialect. Name-based and bounded: the
/// central directory is walked with the same caps as a
/// read, so a plain ZIP (or a truncated head) is not
/// claimed. Content checks (mimetype bytes, container.xml)
/// happen in the read/edit paths.
pub(crate) fn detect_zip_doc(data: &[u8]) -> Option<TagFormat> {
    if !(data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08"))
    {
        return None;
    }
    let layout = parse_zip(data, false).ok()?;
    dialect_of(&layout).ok().flatten().map(|d| d.format())
}

/// Which dialect the entry names declare. Hybrid packages
/// claiming two dialects refuse: editing one copy while
/// another reader sees the other is exactly the stale-copy
/// failure this series refuses.
fn dialect_of(layout: &ZipLayout) -> PropertiesResult<Option<Dialect>> {
    let has = |name: &[u8]| layout.entries.iter().any(|e| e.name == name);
    let has_ci = |name: &[u8]| {
        layout
            .entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(name))
    };
    let ooxml = has_ci(b"docProps/core.xml")
        || (has_ci(b"[Content_Types].xml")
            && (has_ci(b"word/document.xml")
                || has_ci(b"xl/workbook.xml")
                || has_ci(b"ppt/presentation.xml")
                || has_ci(b"visio/document.xml")));
    let odf = has(b"mimetype") && has(b"meta.xml");
    let odf_no_meta =
        has(b"mimetype") && has(b"META-INF/manifest.xml") && !has(b"META-INF/container.xml");
    let epub = has(b"mimetype") && has(b"META-INF/container.xml");
    let claims = [ooxml, odf || odf_no_meta, epub]
        .iter()
        .filter(|c| **c)
        .count();
    if claims > 1 {
        return Err(invalid(
            "package claims more than one document dialect (OOXML/ODF/EPUB markers together)",
        ));
    }
    Ok(if ooxml {
        Some(Dialect::Ooxml)
    } else if odf || odf_no_meta {
        Some(Dialect::Odf)
    } else if epub {
        Some(Dialect::Epub)
    } else {
        None
    })
}

/// Read one entry's decoded bytes under a hard cap, with
/// CRC verification. Declared size is checked before
/// inflate; inflate is capped while decoding.
fn read_entry_capped(data: &[u8], entry: &EntryLayout, cap: usize) -> PropertiesResult<Vec<u8>> {
    if entry.encrypted() {
        return Err(unsupported(format!(
            "{} is encrypted",
            String::from_utf8_lossy(&entry.name)
        )));
    }
    if entry.uncompressed > cap as u64 {
        return Err(invalid(format!(
            "{} declares {} uncompressed bytes, past the {cap}-byte metadata limit",
            String::from_utf8_lossy(&entry.name),
            entry.uncompressed
        )));
    }
    let payload = &data[entry.payload.0..entry.payload.1];
    let out = match entry.method {
        0 => {
            if entry.compressed != entry.uncompressed {
                return Err(invalid("stored entry size mismatch"));
            }
            payload.to_vec()
        }
        8 => crate::archive::inflate_capped(payload, cap as u64)
            .map_err(|e| invalid(format!("cannot inflate metadata part: {e}")))?,
        method => {
            return Err(unsupported(format!(
                "metadata part uses compression method {method}"
            )))
        }
    };
    if out.len() as u64 != entry.uncompressed {
        return Err(invalid("uncompressed size mismatch"));
    }
    if crate::archive::crc32(&out) != entry.crc {
        return Err(invalid("CRC mismatch in metadata part"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Bounded XML editing (span-preserving)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct XmlAttr {
    qname: String,
    prefix: Option<String>,
    local: String,
    value: String,
    /// Resolved namespace URI for a prefixed attribute
    /// (`None` for unprefixed and `xmlns` attributes; the
    /// default namespace never applies to attributes).
    /// `Rc` so resolving against a long URI is a pointer
    /// bump, not a copy per attribute.
    ns: Option<std::rc::Rc<str>>,
    /// Span of the attribute including its leading
    /// whitespace, for value-carrier scrubbing.
    span: (usize, usize),
}

#[derive(Debug, Clone)]
struct XmlElem {
    qname: String,
    local: String,
    ns: Option<std::rc::Rc<str>>,
    attrs: Vec<XmlAttr>,
    /// Whole element span.
    span: (usize, usize),
    /// Inner-content span (empty for self-closing).
    inner: (usize, usize),
    parent: Option<usize>,
    self_closing: bool,
    /// Namespace declarations this element itself makes
    /// (prefix -> URI, "" = default), in document order.
    /// The full scope is the persistent chain of own
    /// declarations up the parent links, resolved by
    /// walking ancestors: retaining a merged scope vector
    /// per element made retained memory quadratic at the
    /// caps (a near-256-declaration root scope re-cloned
    /// into tens of thousands of declaring siblings), even
    /// with `Rc` pairs. Own declarations only keeps total
    /// retained scope memory O(input).
    own_decls: Vec<(std::rc::Rc<str>, std::rc::Rc<str>)>,
    /// Declarations in scope here (own plus ancestors'),
    /// for the scope cap without materializing the chain.
    scope_len: usize,
}

#[derive(Debug)]
struct XmlDoc {
    text: String,
    elems: Vec<XmlElem>,
    root: usize,
    /// Span of the `encoding="..."` value in the XML
    /// declaration, when one is present.
    decl_encoding: Option<(usize, usize)>,
    had_declaration: bool,
    transcoded: bool,
}

impl XmlDoc {
    fn children_of(&self, parent: usize) -> Vec<usize> {
        self.elems
            .iter()
            .enumerate()
            .filter(|(_, e)| e.parent == Some(parent))
            .map(|(i, _)| i)
            .collect()
    }
    /// Decoded text of an element: character data and CDATA
    /// concatenated, child elements' text included (a title
    /// split by a stray inline element still reads whole),
    /// entity references decoded. Bounded by MAX_VALUE_BYTES.
    fn elem_text(&self, idx: usize) -> PropertiesResult<String> {
        let elem = &self.elems[idx];
        if elem.self_closing {
            return Ok(String::new());
        }
        let raw = &self.text[elem.inner.0..elem.inner.1];
        let mut out = String::new();
        let mut rest = raw;
        loop {
            match rest.find('<') {
                None => {
                    out.push_str(&decode_entities(rest)?);
                    break;
                }
                Some(at) => {
                    out.push_str(&decode_entities(&rest[..at])?);
                    let tail = &rest[at..];
                    if let Some(cdata) = tail.strip_prefix("<![CDATA[") {
                        let end = cdata
                            .find("]]>")
                            .ok_or_else(|| invalid("unterminated CDATA section"))?;
                        out.push_str(&cdata[..end]);
                        rest = &cdata[end + 3..];
                    } else if tail.starts_with("<!--") {
                        let end = tail
                            .find("-->")
                            .ok_or_else(|| invalid("unterminated XML comment"))?;
                        rest = &tail[end + 3..];
                    } else {
                        // A child tag: skip to its '>' (attribute
                        // values were validated at parse time, so
                        // a raw '>' inside quotes cannot appear
                        // before the tag end in a way that loses
                        // text — quotes are scanned properly).
                        let end =
                            scan_tag_end(tail).ok_or_else(|| invalid("unterminated XML tag"))?;
                        rest = &tail[end..];
                    }
                }
            }
            if out.len() > MAX_VALUE_BYTES {
                return Err(invalid("metadata value past the bounded limit"));
            }
        }
        if out.len() > MAX_VALUE_BYTES {
            return Err(invalid("metadata value past the bounded limit"));
        }
        Ok(out)
    }
}

/// Offset just past the `>` closing the tag at the start of
/// `tail`, honoring quoted attribute values.
fn scan_tag_end(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    let mut quote = 0u8;
    for (i, &b) in bytes.iter().enumerate() {
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i + 1);
        }
    }
    None
}

/// Decode the five predefined entities and numeric
/// character references. Anything else is refused: with no
/// DOCTYPE there is no other legal entity, and guessing at
/// one is how expansion attacks start.
fn decode_entities(raw: &str) -> PropertiesResult<String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let semi = tail
            .find(';')
            .filter(|&s| s <= 10)
            .ok_or_else(|| invalid("unterminated entity reference"))?;
        let name = &tail[..semi];
        match name {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(hex) = name.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = name.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                let ch = code
                    .and_then(char::from_u32)
                    .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                    .ok_or_else(|| invalid("unknown or invalid entity reference"))?;
                out.push(ch);
            }
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Decode a metadata part to UTF-8 text. UTF-8 and UTF-16
/// (either endian, BOM or declaration) are supported; any
/// other declared encoding refuses rather than guessing a
/// code page. A DOCTYPE anywhere refuses: core properties
/// never need one and it is the entity-expansion surface.
fn decode_xml(bytes: &[u8]) -> PropertiesResult<(String, bool)> {
    if bytes.len() > MAX_XML_BYTES {
        return Err(invalid("metadata part past the bounded limit"));
    }
    let (text, transcoded) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (decode_utf16(&bytes[2..], true)?, true)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (decode_utf16(&bytes[2..], false)?, true)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (
            String::from_utf8(bytes[3..].to_vec())
                .map_err(|_| invalid("metadata part is not valid UTF-8"))?,
            false,
        )
    } else if bytes.len() >= 4 && bytes[0] == b'<' && bytes[1] == 0 {
        // UTF-16LE without BOM: "<?xml" pattern.
        (decode_utf16(bytes, true)?, true)
    } else if bytes.len() >= 4 && bytes[0] == 0 && bytes[1] == b'<' {
        (decode_utf16(bytes, false)?, true)
    } else {
        (
            String::from_utf8(bytes.to_vec())
                .map_err(|_| invalid("metadata part is not valid UTF-8"))?,
            false,
        )
    };
    if text.len() > MAX_XML_BYTES {
        return Err(invalid("metadata part past the bounded limit"));
    }
    // Declared encoding must agree with what was decoded.
    if let Some(declared) = declared_encoding(&text) {
        let lower = declared.to_ascii_lowercase();
        let ok = if transcoded {
            lower.starts_with("utf-16") || lower == "ucs-2"
        } else {
            matches!(lower.as_str(), "utf-8" | "us-ascii" | "ascii")
        };
        if !ok {
            return Err(unsupported(format!(
                "metadata part declares encoding {declared:?}; only UTF-8/UTF-16 are edited"
            )));
        }
    }
    Ok((text, transcoded))
}

fn decode_utf16(bytes: &[u8], little: bool) -> PropertiesResult<String> {
    if bytes.len() % 2 != 0 {
        return Err(invalid("odd-length UTF-16 metadata part"));
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(if little {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        });
    }
    let text = String::from_utf16(&units)
        .map_err(|_| invalid("metadata part has unpaired UTF-16 surrogates"))?;
    Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string())
}

/// The `encoding="..."` value of a leading XML declaration.
fn declared_encoding(text: &str) -> Option<String> {
    let head = text.strip_prefix("<?xml")?;
    let end = head.find("?>")?;
    let decl = &head[..end];
    let at = decl.find("encoding")?;
    let rest = decl[at + "encoding".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let value = &rest[1..];
    let close = value.find(quote)?;
    Some(value[..close].to_string())
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') || b >= 0x80
}

/// Parse XML into a span-preserving element list. Linear
/// scan, capped element count/depth/attributes; mismatched
/// tags, duplicate attributes, undeclared prefixes and
/// DOCTYPE refuse. Text outside the root must be
/// whitespace, comments or processing instructions.
fn parse_xml(bytes: &[u8]) -> PropertiesResult<XmlDoc> {
    let (text, transcoded) = decode_xml(bytes)?;
    let b = text.as_bytes();
    let mut elems: Vec<XmlElem> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut root: Option<usize> = None;
    let mut decl_encoding = None;
    let mut had_declaration = false;
    let mut pos = 0usize;
    let err = |msg: &str| invalid(msg.to_string());
    while pos < b.len() {
        if b[pos] != b'<' {
            // Character data up to the next markup.
            let next = text[pos..].find('<').map(|o| pos + o).unwrap_or(b.len());
            let chunk = &text[pos..next];
            if chunk.contains("]]>") {
                return Err(err("stray ]]> in character data"));
            }
            // Entity references must be well-formed wherever
            // they appear, not only in fields we read.
            if chunk.contains('&') {
                decode_entities(chunk)?;
            }
            if stack.is_empty() && !chunk.trim().is_empty() {
                return Err(err("character data outside the root element"));
            }
            pos = next;
            continue;
        }
        if text[pos..].starts_with("<!--") {
            let end = text[pos + 4..]
                .find("-->")
                .map(|o| pos + 4 + o + 3)
                .ok_or_else(|| err("unterminated XML comment"))?;
            pos = end;
            continue;
        }
        if text[pos..].starts_with("<![CDATA[") {
            if stack.is_empty() {
                return Err(err("CDATA outside the root element"));
            }
            let end = text[pos + 9..]
                .find("]]>")
                .map(|o| pos + 9 + o + 3)
                .ok_or_else(|| err("unterminated CDATA section"))?;
            pos = end;
            continue;
        }
        if text[pos..].starts_with("<!") {
            return Err(unsupported(
                "metadata part carries a DOCTYPE or other <! declaration; refusing to parse it",
            ));
        }
        if text[pos..].starts_with("<?") {
            let end = text[pos + 2..]
                .find("?>")
                .map(|o| pos + 2 + o + 2)
                .ok_or_else(|| err("unterminated processing instruction"))?;
            let pi_name: String = text[pos + 2..end.saturating_sub(2)]
                .chars()
                .take_while(|c| !c.is_whitespace())
                .collect();
            if pi_name.eq_ignore_ascii_case("xml") && pos != 0 {
                return Err(err("XML declaration not at the start of the part"));
            }
            if pos == 0 && text.starts_with("<?xml") {
                had_declaration = true;
                // Locate the encoding value span for patching
                // after a UTF-16 transcode.
                let decl = &text[..end];
                if let Some(at) = decl.find("encoding") {
                    let rest = &decl[at + "encoding".len()..];
                    if let Some(eq) = rest.find('=') {
                        let after = &rest[eq + 1..];
                        let lead = after.len() - after.trim_start().len();
                        let quoted = &after[lead..];
                        if quoted.starts_with('"') || quoted.starts_with('\'') {
                            let q = quoted.as_bytes()[0] as char;
                            if let Some(close) = quoted[1..].find(q) {
                                let value_start = at + "encoding".len() + eq + 1 + lead + 1;
                                decl_encoding = Some((value_start, value_start + close));
                            }
                        }
                    }
                }
            }
            pos = end;
            continue;
        }
        if text[pos..].starts_with("</") {
            // End tag.
            let name_start = pos + 2;
            let mut at = name_start;
            while at < b.len() && (is_name_char(b[at]) || b[at] == b':') {
                at += 1;
            }
            let qname = &text[name_start..at];
            let mut scan = at;
            while scan < b.len() && matches!(b[scan], b' ' | b'\t' | b'\r' | b'\n') {
                scan += 1;
            }
            if scan >= b.len() || b[scan] != b'>' || qname.is_empty() {
                return Err(err("malformed end tag"));
            }
            let open = stack
                .pop()
                .ok_or_else(|| err("end tag without a start tag"))?;
            if elems[open].qname != qname {
                return Err(err("mismatched end tag"));
            }
            elems[open].inner.1 = pos;
            elems[open].span.1 = scan + 1;
            pos = scan + 1;
            continue;
        }
        // Start tag.
        if elems.len() >= MAX_ELEMENTS {
            return Err(err("metadata part has too many elements"));
        }
        if stack.len() >= MAX_DEPTH {
            return Err(err("metadata part nests too deeply"));
        }
        let name_start = pos + 1;
        if name_start >= b.len() || !is_name_start(b[name_start]) {
            return Err(err("malformed start tag"));
        }
        let mut at = name_start;
        while at < b.len() && (is_name_char(b[at]) || b[at] == b':') {
            at += 1;
        }
        let qname = text[name_start..at].to_string();
        let (prefix, local) = split_qname(&qname)?;
        let mut attrs: Vec<XmlAttr> = Vec::new();
        let mut self_closing = false;
        loop {
            let ws_start = at;
            while at < b.len() && matches!(b[at], b' ' | b'\t' | b'\r' | b'\n') {
                at += 1;
            }
            if at >= b.len() {
                return Err(err("unterminated start tag"));
            }
            if text[at..].starts_with("/>") {
                self_closing = true;
                at += 2;
                break;
            }
            if b[at] == b'>' {
                at += 1;
                break;
            }
            if at == ws_start {
                return Err(err("attributes must be whitespace-separated"));
            }
            if attrs.len() >= MAX_ATTRS {
                return Err(err("element has too many attributes"));
            }
            if !is_name_start(b[at]) {
                return Err(err("malformed attribute name"));
            }
            let attr_start = at;
            while at < b.len() && (is_name_char(b[at]) || b[at] == b':') {
                at += 1;
            }
            let attr_qname = text[attr_start..at].to_string();
            let (attr_prefix, attr_local) = split_qname(&attr_qname)?;
            while at < b.len() && matches!(b[at], b' ' | b'\t' | b'\r' | b'\n') {
                at += 1;
            }
            if at >= b.len() || b[at] != b'=' {
                return Err(err("attribute without a value"));
            }
            at += 1;
            while at < b.len() && matches!(b[at], b' ' | b'\t' | b'\r' | b'\n') {
                at += 1;
            }
            if at >= b.len() || (b[at] != b'"' && b[at] != b'\'') {
                return Err(err("attribute value must be quoted"));
            }
            let quote = b[at] as char;
            let value_start = at + 1;
            let value_end = text[value_start..]
                .find(quote)
                .map(|o| value_start + o)
                .ok_or_else(|| err("unterminated attribute value"))?;
            let raw_value = &text[value_start..value_end];
            if raw_value.contains('<') {
                return Err(err("raw < in attribute value"));
            }
            let value = decode_entities(raw_value)?;
            if attrs.iter().any(|a: &XmlAttr| a.qname == attr_qname) {
                return Err(err("duplicate attribute"));
            }
            attrs.push(XmlAttr {
                qname: attr_qname,
                prefix: attr_prefix,
                local: attr_local,
                value,
                ns: None,
                span: (ws_start, value_end + 1),
            });
            at = value_end + 1;
        }
        // Namespace scope: this element's own
        // xmlns/xmlns:prefix declarations, chained to the
        // parent's through the parent link (see own_decls).
        let parent_scope_len = stack.last().map(|&p| elems[p].scope_len).unwrap_or(0);
        let own_decls: Vec<(std::rc::Rc<str>, std::rc::Rc<str>)> = attrs
            .iter()
            .filter_map(|attr| {
                if attr.qname == "xmlns" {
                    Some((
                        std::rc::Rc::from(""),
                        std::rc::Rc::from(attr.value.as_str()),
                    ))
                } else if attr.prefix.as_deref() == Some("xmlns") {
                    Some((
                        std::rc::Rc::from(attr.local.as_str()),
                        std::rc::Rc::from(attr.value.as_str()),
                    ))
                } else {
                    None
                }
            })
            .collect();
        if own_decls
            .iter()
            .any(|(prefix, _)| &**prefix == "xml" || &**prefix == "xmlns")
        {
            return Err(err("reserved namespace prefix redeclared"));
        }
        if own_decls
            .iter()
            .any(|(_, uri)| uri.len() > MAX_NS_URI_BYTES)
        {
            return Err(err("namespace URI past the bounded limit"));
        }
        if parent_scope_len + own_decls.len() > 256 {
            return Err(err("too many namespace declarations in scope"));
        }
        let scope_len = parent_scope_len + own_decls.len();
        // Innermost binding wins: own declarations last
        // first, then each ancestor's, walking parent links.
        // The walk is bounded by the 256-declaration scope
        // cap, and a prefix declared on this element (the
        // flood shape) resolves in its own declarations.
        let lookup = |want: &str| -> Option<std::rc::Rc<str>> {
            if let Some((_, uri)) = own_decls.iter().rev().find(|(d, _)| &**d == want) {
                return (!uri.is_empty()).then(|| uri.clone());
            }
            let mut ancestor = stack.last().copied();
            while let Some(idx) = ancestor {
                if let Some((_, uri)) = elems[idx]
                    .own_decls
                    .iter()
                    .rev()
                    .find(|(d, _)| &**d == want)
                {
                    return (!uri.is_empty()).then(|| uri.clone());
                }
                ancestor = elems[idx].parent;
            }
            None
        };
        let ns = match &prefix {
            Some(p) if p == "xml" => {
                Some(std::rc::Rc::from("http://www.w3.org/XML/1998/namespace"))
            }
            Some(p) => Some(lookup(p).ok_or_else(|| err("undeclared namespace prefix"))?),
            None => lookup(""),
        };
        // Prefixed attributes must also resolve (xmlns and
        // xml excepted); record the resolved URI so later
        // passes match attributes by namespace, not spelling.
        for attr in &mut attrs {
            if let Some(p) = &attr.prefix {
                if p == "xml" {
                    attr.ns = Some(std::rc::Rc::from("http://www.w3.org/XML/1998/namespace"));
                } else if p != "xmlns" {
                    attr.ns = Some(
                        lookup(p).ok_or_else(|| err("undeclared attribute namespace prefix"))?,
                    );
                }
            }
        }
        let parent = stack.last().copied();
        if parent.is_none() {
            if root.is_some() {
                return Err(err("more than one root element"));
            }
            root = Some(elems.len());
        }
        let idx = elems.len();
        elems.push(XmlElem {
            qname,
            local,
            ns,
            attrs,
            span: (pos, at),
            inner: (at, at),
            parent,
            self_closing,
            own_decls,
            scope_len,
        });
        if !self_closing {
            stack.push(idx);
        }
        pos = at;
    }
    if !stack.is_empty() {
        return Err(err("unclosed element at end of metadata part"));
    }
    let root = root.ok_or_else(|| err("metadata part has no root element"))?;
    Ok(XmlDoc {
        text,
        elems,
        root,
        decl_encoding,
        had_declaration,
        transcoded,
    })
}

fn split_qname(qname: &str) -> PropertiesResult<(Option<String>, String)> {
    match qname.split_once(':') {
        Some((prefix, local)) => {
            if prefix.is_empty()
                || local.is_empty()
                || local.contains(':')
                || !is_name_start(prefix.as_bytes()[0])
                || !is_name_start(local.as_bytes()[0])
            {
                return Err(invalid("malformed qualified name"));
            }
            Ok((Some(prefix.to_string()), local.to_string()))
        }
        None => Ok((None, qname.to_string())),
    }
}

/// One span replacement against the decoded XML text.
struct Replacement {
    span: (usize, usize),
    text: String,
}

/// Apply non-overlapping replacements in one pass. Spans
/// must not overlap; insertions at the same offset keep
/// their given order.
fn apply_replacements(text: &str, mut replacements: Vec<Replacement>) -> String {
    replacements.sort_by_key(|r| (r.span.0, r.span.1));
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for r in replacements {
        debug_assert!(r.span.0 >= at, "overlapping XML replacements");
        if r.span.0 < at {
            continue;
        }
        out.push_str(&text[at..r.span.0]);
        out.push_str(&r.text);
        at = r.span.1;
    }
    out.push_str(&text[at..]);
    out
}

/// Prefix effectively bound to `ns` in the element's
/// scope, if any. The empty string means the default
/// namespace. A prefix rebound closer in (at the metadata
/// parent, say) to a different URI does not count: the
/// outer binding it shadows would resolve inserted
/// elements to the wrong namespace, silently.
/// Declarations in scope at `idx`, innermost first,
/// walking the persistent own-declaration chain up the
/// parent links. Bounded by the 256-declaration scope cap.
fn scope_chain<'a>(
    doc: &'a XmlDoc,
    idx: usize,
) -> impl Iterator<Item = &'a (std::rc::Rc<str>, std::rc::Rc<str>)> {
    let mut chain: Vec<&'a (std::rc::Rc<str>, std::rc::Rc<str>)> = Vec::new();
    let mut at = Some(idx);
    while let Some(i) = at {
        chain.extend(doc.elems[i].own_decls.iter().rev());
        at = doc.elems[i].parent;
    }
    chain.into_iter()
}

fn prefix_for_ns(doc: &XmlDoc, idx: usize, ns: &str) -> Option<String> {
    let mut shadowed: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (prefix, uri) in scope_chain(doc, idx) {
        if !shadowed.insert(&**prefix) {
            continue;
        }
        if &**uri == ns {
            return Some(prefix.to_string());
        }
    }
    None
}

/// Effective binding of `prefix` in the element's scope:
/// the innermost declaration wins.
fn effective_binding<'a>(doc: &'a XmlDoc, idx: usize, prefix: &str) -> Option<&'a str> {
    scope_chain(doc, idx)
        .find(|(declared, _)| &**declared == prefix)
        .map(|(_, uri)| &**uri)
}

// ---------------------------------------------------------------------------
// Package interpretation
// ---------------------------------------------------------------------------

struct Package {
    dialect: Dialect,
    /// Entry index of the metadata part, when present.
    meta_entry: Option<usize>,
    /// Entry name to create the metadata part under.
    meta_name: &'static [u8],
    /// More than one EPUB rendition: reads use the primary
    /// OPF, rewrites refuse.
    multi_rendition: bool,
}

fn check_mimetype(data: &[u8], layout: &ZipLayout, dialect: Dialect) -> PropertiesResult<()> {
    let Some(idx) = layout.unique(b"mimetype")? else {
        return Ok(());
    };
    let content = read_entry_capped(data, &layout.entries[idx], 256)?;
    let text = String::from_utf8_lossy(&content);
    let text = text.trim();
    let ok = match dialect {
        Dialect::Odf => text.starts_with("application/vnd.oasis.opendocument."),
        Dialect::Epub => text == "application/epub+zip",
        Dialect::Ooxml => true,
    };
    if !ok {
        return Err(unsupported(format!(
            "mimetype entry does not declare a {} package",
            dialect.name()
        )));
    }
    Ok(())
}

/// Percent-decode a container.xml rootfile path, refusing
/// anything that could escape the package.
fn decode_package_path(raw: &str) -> PropertiesResult<Vec<u8>> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err(invalid("container.xml rootfile path is empty or overlong"));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw
                .get(i + 1..i + 3)
                .ok_or_else(|| invalid("bad percent escape in rootfile path"))?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| invalid("bad percent escape in rootfile path"))?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    if out.starts_with(b"/")
        || out.contains(&b'\\')
        || out.contains(&0)
        || out
            .split(|b| *b == b'/')
            .any(|part| part == b".." || part == b".")
    {
        return Err(invalid("container.xml rootfile path escapes the package"));
    }
    Ok(out)
}

/// The OOXML metadata parts this module edits, by every
/// declaration form that can point at them: (label,
/// canonical part name, package relationship type,
/// content type). OPC identifies these parts by their
/// relationship/content-type declaration, not by fixed
/// name alone, so a declaration pointing anywhere else
/// must be judged before the fixed-name part is read,
/// edited or stripped — otherwise the declared part
/// keeps the old values while the edit reports success.
const OOXML_DECLARED_PARTS: &[(&str, &[u8], &str, &str)] = &[
    (
        "core-properties",
        b"docProps/core.xml",
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
        "application/vnd.openxmlformats-package.core-properties+xml",
    ),
    (
        "extended-properties",
        b"docProps/app.xml",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties",
        "application/vnd.openxmlformats-officedocument.extended-properties+xml",
    ),
    (
        "custom-properties",
        b"docProps/custom.xml",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties",
        "application/vnd.openxmlformats-officedocument.custom-properties+xml",
    ),
];

/// Normalize a declared part target (relationship Target
/// or content-type PartName) to a package part name:
/// leading slash stripped, percent-decoded, `.` segments
/// dropped, anything escaping the package refused. Part
/// names then compare case-insensitively, as OPC readers
/// resolve them.
fn normalize_declared_target(raw: &str) -> PropertiesResult<Vec<u8>> {
    let raw = raw.trim();
    let raw = raw.strip_prefix('/').unwrap_or(raw);
    // Drop literal `.` segments before decoding; encoded
    // dot segments still refuse inside decode_package_path.
    let cleaned: Vec<&str> = raw.split('/').filter(|seg| *seg != ".").collect();
    decode_package_path(&cleaned.join("/"))
}

/// Refuse by name when a package relationship or
/// content-type declaration identifies a metadata part
/// somewhere other than the canonical part this module
/// edits (core/app/custom alike, judged together). A
/// declaration part that is absent declares nothing; one
/// whose root is not the declaration root is not a
/// declaration readers would follow and is left to the
/// creation path's stricter check.
fn check_ooxml_declared_parts(data: &[u8], layout: &ZipLayout) -> PropertiesResult<()> {
    fn attr<'a>(elem: &'a XmlElem, name: &str) -> Option<&'a str> {
        elem.attrs
            .iter()
            .find(|a| a.local == name && a.prefix.is_none())
            .map(|a| a.value.as_str())
    }
    let refuse = |label: &str, canonical: &[u8], declared: &str| {
        unsupported(format!(
            "package declares its {label} part at {declared:?}, not {};              refusing to read/edit/strip a different part and strand the declared copy",
            String::from_utf8_lossy(canonical)
        ))
    };
    if let Some(idx) = layout.unique_ascii_ci(b"_rels/.rels")? {
        let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
        let doc = parse_xml(&bytes).map_err(|e| {
            unsupported(format!(
                "_rels/.rels cannot be judged for declared metadata parts: {e}"
            ))
        })?;
        let root = &doc.elems[doc.root];
        if root.local == "Relationships"
            && matches!(root.ns.as_deref(), Some(NS_RELATIONSHIPS) | None)
        {
            for child in doc.children_of(doc.root) {
                let elem = &doc.elems[child];
                if elem.local != "Relationship"
                    || !matches!(elem.ns.as_deref(), Some(NS_RELATIONSHIPS) | None)
                {
                    continue;
                }
                let Some(rel_type) = attr(elem, "Type") else {
                    continue;
                };
                let Some((label, canonical, _, _)) = OOXML_DECLARED_PARTS
                    .iter()
                    .find(|(_, _, declared_type, _)| *declared_type == rel_type)
                else {
                    continue;
                };
                if attr(elem, "TargetMode").is_some_and(|m| m.eq_ignore_ascii_case("External")) {
                    return Err(refuse(label, canonical, attr(elem, "Target").unwrap_or("")));
                }
                let target = attr(elem, "Target")
                    .ok_or_else(|| refuse(label, canonical, "(relationship without a Target)"))?;
                let normalized = normalize_declared_target(target)
                    .map_err(|_| refuse(label, canonical, target))?;
                if !normalized.eq_ignore_ascii_case(canonical) {
                    return Err(refuse(label, canonical, target));
                }
            }
        }
    }
    if let Some(idx) = layout.unique_ascii_ci(b"[Content_Types].xml")? {
        let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
        let doc = parse_xml(&bytes).map_err(|e| {
            unsupported(format!(
                "[Content_Types].xml cannot be judged for declared metadata parts: {e}"
            ))
        })?;
        let root = &doc.elems[doc.root];
        if root.local == "Types" && matches!(root.ns.as_deref(), Some(NS_CONTENT_TYPES) | None) {
            for child in doc.children_of(doc.root) {
                let elem = &doc.elems[child];
                if !matches!(elem.local.as_str(), "Override" | "Default")
                    || !matches!(elem.ns.as_deref(), Some(NS_CONTENT_TYPES) | None)
                {
                    continue;
                }
                let Some(content_type) = attr(elem, "ContentType") else {
                    continue;
                };
                // MIME types compare case-insensitively and
                // may carry parameters.
                let mime = content_type
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let Some((label, canonical, _, _)) = OOXML_DECLARED_PARTS
                    .iter()
                    .find(|(_, _, _, declared_mime)| *declared_mime == mime)
                else {
                    continue;
                };
                if elem.local == "Default" {
                    // A default would type every part with
                    // that extension as the metadata part.
                    return Err(refuse(
                        label,
                        canonical,
                        &format!(
                            "(content-type Default for extension {:?})",
                            attr(elem, "Extension").unwrap_or("")
                        ),
                    ));
                }
                let part_name = attr(elem, "PartName")
                    .ok_or_else(|| refuse(label, canonical, "(Override without a PartName)"))?;
                let normalized = normalize_declared_target(part_name)
                    .map_err(|_| refuse(label, canonical, part_name))?;
                if !normalized.eq_ignore_ascii_case(canonical) {
                    return Err(refuse(label, canonical, part_name));
                }
            }
        }
    }
    Ok(())
}

fn interpret(data: &[u8], layout: &ZipLayout) -> PropertiesResult<Package> {
    let dialect = dialect_of(layout)?
        .ok_or_else(|| unsupported("ZIP archive is not an OOXML, ODF or EPUB document package"))?;
    check_mimetype(data, layout, dialect)?;
    match dialect {
        Dialect::Ooxml => {
            check_ooxml_declared_parts(data, layout)?;
            Ok(Package {
                dialect,
                meta_entry: layout.unique_ascii_ci(b"docProps/core.xml")?,
                meta_name: b"docProps/core.xml",
                multi_rendition: false,
            })
        }
        Dialect::Odf => Ok(Package {
            dialect,
            meta_entry: layout.unique(b"meta.xml")?,
            meta_name: b"meta.xml",
            multi_rendition: false,
        }),
        Dialect::Epub => {
            let container_idx = layout
                .unique(b"META-INF/container.xml")?
                .ok_or_else(|| invalid("EPUB without META-INF/container.xml"))?;
            let bytes = read_entry_capped(data, &layout.entries[container_idx], MAX_XML_BYTES)?;
            let doc = parse_xml(&bytes)?;
            let root = &doc.elems[doc.root];
            if root.local != "container" || root.ns.as_deref() != Some(NS_CONTAINER) {
                return Err(invalid("container.xml root is not ocf:container"));
            }
            let rootfiles = doc
                .children_of(doc.root)
                .into_iter()
                .find(|&i| {
                    doc.elems[i].local == "rootfiles"
                        && doc.elems[i].ns.as_deref() == Some(NS_CONTAINER)
                })
                .ok_or_else(|| invalid("container.xml has no rootfiles"))?;
            let mut paths = Vec::new();
            for child in doc.children_of(rootfiles) {
                let elem = &doc.elems[child];
                if elem.local == "rootfile" && elem.ns.as_deref() == Some(NS_CONTAINER) {
                    let full_path = elem
                        .attrs
                        .iter()
                        .find(|a| a.local == "full-path" && a.prefix.is_none())
                        .map(|a| a.value.clone())
                        .ok_or_else(|| invalid("rootfile without full-path"))?;
                    paths.push(decode_package_path(&full_path)?);
                }
            }
            if paths.is_empty() {
                return Err(invalid("container.xml names no rootfile"));
            }
            let meta_entry = layout
                .unique(&paths[0])?
                .ok_or_else(|| invalid("container.xml rootfile is not in the package"))?;
            Ok(Package {
                dialect,
                meta_entry: Some(meta_entry),
                meta_name: b"",
                multi_rendition: paths.len() > 1,
            })
        }
    }
}

/// The element whose direct children carry the fields, plus
/// a creation plan when that parent itself is missing
/// (ODF `office:meta`, EPUB `metadata`).
enum MetaParent {
    Present(usize),
    /// Insert this element (qname, ns, prefix) inside the
    /// root at the given offset, then fields inside it.
    Create {
        qname: String,
        ns: &'static str,
        prefix: &'static str,
        insert_at: usize,
        /// Insert before this existing child instead of at
        /// the root's inner end (EPUB metadata precedes
        /// manifest/spine).
        before: Option<usize>,
    },
}

fn meta_parent(doc: &XmlDoc, dialect: Dialect) -> PropertiesResult<MetaParent> {
    let root = &doc.elems[doc.root];
    match dialect {
        Dialect::Ooxml => {
            if root.local != "coreProperties" || root.ns.as_deref() != Some(NS_CP) {
                return Err(invalid("docProps/core.xml root is not cp:coreProperties"));
            }
            Ok(MetaParent::Present(doc.root))
        }
        Dialect::Odf => {
            if root.local != "document-meta" || root.ns.as_deref() != Some(NS_OFFICE) {
                return Err(invalid("meta.xml root is not office:document-meta"));
            }
            let parents: Vec<usize> = doc
                .children_of(doc.root)
                .into_iter()
                .filter(|&i| {
                    doc.elems[i].local == "meta" && doc.elems[i].ns.as_deref() == Some(NS_OFFICE)
                })
                .collect();
            if parents.len() > 1 {
                // A second office:meta would keep its fields
                // past a reported edit/strip of the first:
                // refuse by name, like duplicate parts.
                return Err(invalid("meta.xml has duplicate office:meta elements"));
            }
            match parents.first().copied() {
                Some(idx) => Ok(MetaParent::Present(idx)),
                None => Ok(MetaParent::Create {
                    qname: "office:meta".to_string(),
                    ns: NS_OFFICE,
                    prefix: "office",
                    insert_at: root.inner.1,
                    before: None,
                }),
            }
        }
        Dialect::Epub => {
            if root.local != "package" || !matches!(root.ns.as_deref(), Some(NS_OPF) | None) {
                return Err(invalid("OPF root is not package"));
            }
            // EPUB 2 OPFs sometimes leave metadata children
            // un-namespaced under a namespaced root; the
            // metadata element itself is in the OPF namespace
            // or none.
            let parents: Vec<usize> = doc
                .children_of(doc.root)
                .into_iter()
                .filter(|&i| {
                    doc.elems[i].local == "metadata"
                        && matches!(doc.elems[i].ns.as_deref(), Some(NS_OPF) | None)
                })
                .collect();
            if parents.len() > 1 {
                return Err(invalid("OPF has duplicate metadata elements"));
            }
            match parents.first().copied() {
                Some(idx) => Ok(MetaParent::Present(idx)),
                None => {
                    let before = doc
                        .children_of(doc.root)
                        .into_iter()
                        .find(|&i| matches!(doc.elems[i].local.as_str(), "manifest" | "spine"));
                    Ok(MetaParent::Create {
                        qname: "metadata".to_string(),
                        ns: NS_OPF,
                        prefix: "",
                        insert_at: root.inner.1,
                        before,
                    })
                }
            }
        }
    }
}

/// Children matching (ns, local). EPUB metadata children
/// may be un-namespaced in sloppy EPUB 2 files, so EPUB
/// Dublin Core matches namespaced and un-namespaced copies
/// together, in document order: accepting the
/// un-namespaced copy only when no namespaced one exists
/// let a duplicate survive edits and strips.
fn dc_aware_matches(
    doc: &XmlDoc,
    parent: usize,
    dialect: Dialect,
    ns: &str,
    local: &str,
) -> Vec<usize> {
    doc.children_of(parent)
        .into_iter()
        .filter(|&i| {
            doc.elems[i].local == local
                && (doc.elems[i].ns.as_deref() == Some(ns)
                    || (dialect == Dialect::Epub && ns == NS_DC && doc.elems[i].ns.is_none()))
        })
        .collect()
}

/// Field elements under the metadata parent.
fn field_matches(doc: &XmlDoc, parent: usize, dialect: Dialect, spec: FieldElement) -> Vec<usize> {
    dc_aware_matches(doc, parent, dialect, spec.ns, spec.local)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// A stored date/datetime split into validated parts:
/// (year, month, day, time tail including its `T`).
/// `None` for anything that is not a real ISO calendar
/// date with a real ISO time tail — month 13, Feb 30,
/// hour 99, a space separator, a trailing junk suffix —
/// so such a value is never read as a year nor spliced
/// into another impossible date.
fn parse_iso_date(text: &str) -> Option<(u32, u32, u32, &str)> {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let slice = b.get(range)?;
        if slice.iter().all(|c| c.is_ascii_digit()) {
            std::str::from_utf8(slice).ok()?.parse().ok()
        } else {
            None
        }
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let tail = &text[10..];
    if tail.is_empty() {
        return Some((year, month, day, tail));
    }
    // Time tail: Thh:mm[:ss[.fraction]] with an optional
    // Z or ±hh:mm / ±hhmm / ±hh offset, nothing else.
    let t = tail.as_bytes();
    if t.len() < 6 || t[0] != b'T' || t[3] != b':' {
        return None;
    }
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    if hour > 23 || minute > 59 {
        return None;
    }
    let mut at = 16usize;
    if at < b.len() && b[at] == b':' {
        let second = digits(at + 1..at + 3)?;
        if second > 59 {
            return None;
        }
        at += 3;
        if at < b.len() && (b[at] == b'.' || b[at] == b',') {
            let frac_start = at + 1;
            let mut frac_end = frac_start;
            while frac_end < b.len() && b[frac_end].is_ascii_digit() {
                frac_end += 1;
            }
            if frac_end == frac_start {
                return None;
            }
            at = frac_end;
        }
    }
    if at == b.len() {
        return Some((year, month, day, tail));
    }
    match b[at] {
        b'Z' if at + 1 == b.len() => Some((year, month, day, tail)),
        b'+' | b'-' => {
            let rest = &text[at + 1..];
            let rb = rest.as_bytes();
            let ok = match rb.len() {
                2 => digits(at + 1..at + 3).is_some_and(|h| h <= 23),
                4 => {
                    digits(at + 1..at + 3).is_some_and(|h| h <= 23)
                        && digits(at + 3..at + 5).is_some_and(|m| m <= 59)
                }
                5 => {
                    rb[2] == b':'
                        && digits(at + 1..at + 3).is_some_and(|h| h <= 23)
                        && digits(at + 4..at + 6).is_some_and(|m| m <= 59)
                }
                _ => false,
            };
            if ok {
                Some((year, month, day, tail))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Leading `YYYY` of a stored date/datetime, when the
/// stored shape is a plausible ISO value: `YYYY`,
/// `YYYY-MM` (real month), or a full valid date/datetime.
/// Anything else reads as no year rather than a
/// fabricated one.
fn stored_year(text: &str) -> Option<String> {
    let text = text.trim();
    let b = text.as_bytes();
    if b.len() < 4 || !b[..4].iter().all(|c| c.is_ascii_digit()) || &text[..4] == "0000" {
        return None;
    }
    let ok = match b.len() {
        4 => true,
        7 => {
            b[4] == b'-'
                && b[5..7].iter().all(|c| c.is_ascii_digit())
                && (1..=12).contains(&text[5..7].parse::<u32>().unwrap_or(0))
        }
        _ => parse_iso_date(text).is_some(),
    };
    if ok {
        Some(text[..4].to_string())
    } else {
        None
    }
}

/// The date/datetime text to store for a Year edit: splice
/// into a valid stored ISO value (preserving its time
/// tail, clamping a day the target month lacks), else
/// construct a fresh value in the dialect's usual shape.
/// The edit itself must be canonical `YYYY[-MM[-DD]]`
/// with a real calendar date; loose shapes (`99`,
/// `2024-2-5`, `+2024`) refuse instead of being stored.
fn year_value(dialect: Dialect, edit: &str, existing: Option<&str>) -> PropertiesResult<String> {
    let edit = edit.trim();
    let parts: Vec<&str> = edit.split('-').collect();
    if parts.len() > 3 {
        return Err(invalid(format!("bad year value {edit:?}")));
    }
    let canonical =
        |part: &str, width: usize| part.len() == width && part.bytes().all(|c| c.is_ascii_digit());
    if !canonical(parts[0], 4) {
        return Err(invalid(format!("bad year value {edit:?}")));
    }
    let year = parts[0];
    let year_num: u32 = year.parse().unwrap();
    if year_num == 0 {
        return Err(invalid(format!("bad year value {edit:?}")));
    }
    let month = parts.get(1).copied();
    let month_num = match month {
        Some(m) if canonical(m, 2) => Some(
            m.parse::<u32>()
                .ok()
                .filter(|m| (1..=12).contains(m))
                .ok_or_else(|| invalid(format!("bad month in year value {edit:?}")))?,
        ),
        Some(_) => return Err(invalid(format!("bad month in year value {edit:?}"))),
        None => None,
    };
    let day = parts.get(2).copied();
    if let Some(d) = day {
        if !canonical(d, 2) {
            return Err(invalid(format!("bad day in year value {edit:?}")));
        }
        let day_num: u32 = d.parse().unwrap();
        if day_num == 0 || day_num > days_in_month(year_num, month_num.unwrap_or(1)) {
            return Err(invalid(format!("bad day in year value {edit:?}")));
        }
    }
    if let Some(existing) = existing {
        let existing = existing.trim();
        if let Some((_, stored_month, stored_day, tail)) = parse_iso_date(existing) {
            let out_month = month_num.unwrap_or(stored_month);
            let out_day = match day {
                Some(d) => d.parse::<u32>().unwrap(),
                // Clamp, never manufacture: Feb 29 spliced
                // into a non-leap year lands on Feb 28.
                None => stored_day.min(days_in_month(year_num, out_month)),
            };
            return Ok(format!("{year}-{out_month:02}-{out_day:02}{tail}"));
        }
    }
    Ok(match dialect {
        Dialect::Epub => edit.to_string(),
        _ => format!(
            "{}-{}-{}T00:00:00Z",
            year,
            month.unwrap_or("01"),
            day.unwrap_or("01")
        ),
    })
}

fn read_fields(
    doc: &XmlDoc,
    dialect: Dialect,
    parent: usize,
) -> PropertiesResult<Vec<(TagField, String)>> {
    let mut fields = Vec::new();
    for field in ALL_FIELDS {
        let Some(spec) = field_element(dialect, field) else {
            continue;
        };
        let hits = field_matches(doc, parent, dialect, spec);
        let Some(&first) = hits.first() else {
            continue;
        };
        let value = doc.elem_text(first)?;
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }
        if field == TagField::Year {
            if let Some(year) = stored_year(&value) {
                fields.push((field, year));
            }
        } else {
            fields.push((field, value));
        }
    }
    Ok(fields)
}

pub(crate) fn read_zip_doc_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let layout = parse_zip(data, false)?;
    let package = interpret(data, &layout)?;
    let Some(entry_idx) = package.meta_entry else {
        // A valid package with no metadata part yet reads as
        // an empty tag set, like a bare MP3.
        return Ok(TagSet {
            format: package.dialect.format(),
            fields: Vec::new(),
        });
    };
    let bytes = read_entry_capped(data, &layout.entries[entry_idx], MAX_XML_BYTES)?;
    let doc = parse_xml(&bytes)?;
    let fields = match meta_parent(&doc, package.dialect)? {
        MetaParent::Present(parent) => read_fields(&doc, package.dialect, parent)?,
        MetaParent::Create { .. } => Vec::new(),
    };
    Ok(TagSet {
        format: package.dialect.format(),
        fields,
    })
}

// ---------------------------------------------------------------------------
// XML field editing
// ---------------------------------------------------------------------------

/// One refining `<meta refines="#id" property="...">`
/// carrier, indexed by the id it refines.
struct RefiningMeta {
    idx: usize,
    /// Whether `property` is one of the value-carrying
    /// refinements scrubbed on a set (file-as /
    /// alternate-script / authority / term). Classified
    /// once from the attribute slice: retaining the owned
    /// property string per refines token let one meta
    /// with many tokens and a long property value retain
    /// a copy of that value per token.
    value_carrying: bool,
}

/// EPUB `<meta>` value-carriers under one metadata parent,
/// indexed once per edit/strip: refining meta by refined
/// id, HTML-style name/content meta by canonical name.
/// Building this per hit (a full child scan plus a fresh
/// allocation each time) made scrubbing quadratic on
/// repeatable-element floods inside the element cap.
struct EpubCarriers {
    refining: std::collections::HashMap<String, Vec<RefiningMeta>>,
    html: std::collections::HashMap<String, Vec<usize>>,
}

/// Canonical HTML-style meta name for carrier judgement:
/// case/whitespace-insensitive, `dc.`/`dcterms.` (or colon)
/// prefixes stripped, so `DC.Creator`, `dc:creator` and
/// `creator` are the same carrier category.
fn canonical_meta_name(name: &str) -> String {
    // Advance a slice past each prefix and allocate once
    // at the end: copying the remaining string per prefix
    // made a name repeating "dc." a million times (inside
    // the part cap) copy on the order of a terabyte.
    let mut rest = name.trim();
    loop {
        let bytes = rest.as_bytes();
        let prefix_len = if bytes.len() > 3
            && bytes[..2].eq_ignore_ascii_case(b"dc")
            && matches!(bytes[2], b'.' | b':')
        {
            3
        } else if bytes.len() > 8
            && bytes[..7].eq_ignore_ascii_case(b"dcterms")
            && matches!(bytes[7], b'.' | b':')
        {
            8
        } else {
            break;
        };
        rest = &rest[prefix_len..];
    }
    // One allocation: ASCII-lowercase, colon to dot. Byte
    // transforms of ASCII bytes keep valid UTF-8 valid.
    let bytes: Vec<u8> = rest
        .bytes()
        .map(|b| {
            if b == b':' {
                b'.'
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect();
    String::from_utf8(bytes).unwrap_or_default()
}

/// Accumulates replacements against one XML document,
/// including namespace declarations that created elements
/// need on the root.
struct XmlEditor<'a> {
    doc: &'a XmlDoc,
    replacements: Vec<Replacement>,
    /// (prefix, uri) declarations to add to the root start
    /// tag, deduplicated.
    root_decls: Vec<(String, String)>,
    /// Children queued for a self-closing parent, combined
    /// into one expansion at finish: one replacement per
    /// inserted field over the same parent span would keep
    /// only the first and silently drop the rest.
    pending_inserts: Vec<(usize, Vec<String>)>,
    /// Attribute indices to drop at finish, by element
    /// (value-carrying attributes scrubbed with an edit).
    /// Indexed by element so a flood of drops stays linear
    /// in finish/set_element_text instead of rescanning
    /// every drop per element.
    attr_drops: std::collections::HashMap<usize, Vec<usize>>,
    /// Elements removed or expanded wholesale; their
    /// attribute drops are subsumed. Hash set: deduping
    /// removals by scanning accumulated replacements was
    /// quadratic on repeatable-element floods.
    wholesale: std::collections::HashSet<usize>,
    /// Replacement index per targeted element, so a batch
    /// that targets one element twice (set then remove,
    /// remove then set, set then set) resolves last-wins
    /// by overwriting instead of stacking overlapping
    /// spans whose first copy silently wins.
    elem_replacement: std::collections::HashMap<usize, usize>,
    /// Cached EPUB carrier index for one metadata parent.
    epub_carriers: Option<(usize, std::rc::Rc<EpubCarriers>)>,
    /// HTML meta names already scrubbed in this edit, so
    /// repeat hits do not re-walk the same carrier list.
    scrubbed_html_names: std::collections::HashSet<&'static str>,
    /// (refined id, remove-mode) pairs already scrubbed.
    scrubbed_refines: std::collections::HashSet<(String, bool)>,
}

impl<'a> XmlEditor<'a> {
    fn new(doc: &'a XmlDoc) -> Self {
        XmlEditor {
            doc,
            replacements: Vec::new(),
            root_decls: Vec::new(),
            pending_inserts: Vec::new(),
            attr_drops: std::collections::HashMap::new(),
            wholesale: std::collections::HashSet::new(),
            elem_replacement: std::collections::HashMap::new(),
            epub_carriers: None,
            scrubbed_html_names: std::collections::HashSet::new(),
            scrubbed_refines: std::collections::HashSet::new(),
        }
    }

    /// The EPUB carrier index for `parent`, built once and
    /// cached for the rest of this edit/strip.
    fn epub_carriers(&mut self, parent: usize) -> std::rc::Rc<EpubCarriers> {
        if let Some((cached_parent, carriers)) = &self.epub_carriers {
            if *cached_parent == parent {
                return carriers.clone();
            }
        }
        let mut carriers = EpubCarriers {
            refining: std::collections::HashMap::new(),
            html: std::collections::HashMap::new(),
        };
        for child in self.doc.children_of(parent) {
            let meta = &self.doc.elems[child];
            if meta.local != "meta" || !matches!(meta.ns.as_deref(), Some(NS_OPF) | None) {
                continue;
            }
            let attr_value = |name: &str| {
                meta.attrs
                    .iter()
                    .find(|a| a.local == name && a.prefix.is_none())
                    .map(|a| a.value.as_str())
            };
            if let Some(refs) = attr_value("refines") {
                let property = attr_value("property").unwrap_or("");
                let property_local = property.rsplit(':').next().unwrap_or(property);
                let value_carrying = matches!(
                    property_local,
                    "file-as" | "alternate-script" | "authority" | "term"
                );
                // Dedupe tokens for this meta: a short token
                // repeated hundreds of thousands of times
                // must not mint an index entry per repeat.
                // Distinct-token bytes are bounded by the
                // attribute itself, so retained memory stays
                // O(input).
                let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
                for token in refs.split_whitespace() {
                    if let Some(id) = token.strip_prefix('#') {
                        if !seen.insert(id) {
                            continue;
                        }
                        carriers
                            .refining
                            .entry(id.to_string())
                            .or_default()
                            .push(RefiningMeta {
                                idx: child,
                                value_carrying,
                            });
                    }
                }
            }
            if let (Some(name), Some(_)) = (attr_value("name"), attr_value("content")) {
                carriers
                    .html
                    .entry(canonical_meta_name(name))
                    .or_default()
                    .push(child);
            }
        }
        let carriers = std::rc::Rc::new(carriers);
        self.epub_carriers = Some((parent, carriers.clone()));
        carriers
    }

    /// Qualified name for a created element in `ns`, reusing
    /// an effectively in-scope prefix at `parent` when one
    /// exists and otherwise declaring a fresh prefix on the
    /// root. `shadow` lists bindings a created intermediate
    /// parent will declare (they override `parent`'s scope
    /// for the inserted element). A candidate prefix bound
    /// at `parent` to a different URI — the metadata parent
    /// rebinding `dc` to something else — is never reused
    /// or redeclared on the root, where the parent's
    /// rebinding would shadow it and the edit would
    /// silently land in the wrong namespace.
    fn qname_for(
        &mut self,
        parent: usize,
        ns: &str,
        local: &str,
        canonical_prefix: &str,
    ) -> String {
        self.qname_for_shadowed(parent, ns, local, canonical_prefix, &[])
    }

    fn qname_for_shadowed(
        &mut self,
        parent: usize,
        ns: &str,
        local: &str,
        canonical_prefix: &str,
        shadow: &[(&str, &str)],
    ) -> String {
        let effective = |candidate: &str| -> Option<String> {
            if let Some((_, uri)) = shadow.iter().rev().find(|(p, _)| *p == candidate) {
                return Some(uri.to_string());
            }
            effective_binding(self.doc, parent, candidate).map(str::to_string)
        };
        // Reuse a prefix already effectively bound to `ns`:
        // shadow bindings first, then the parent's scope
        // innermost-out, skipping shadowed prefixes.
        for (prefix, uri) in shadow.iter().rev() {
            if *uri == ns {
                return if prefix.is_empty() {
                    local.to_string()
                } else {
                    format!("{prefix}:{local}")
                };
            }
        }
        if shadow.is_empty() {
            if let Some(prefix) = prefix_for_ns(self.doc, parent, ns) {
                if prefix.is_empty() {
                    return local.to_string();
                }
                return format!("{prefix}:{local}");
            }
        } else {
            let mut seen: std::collections::HashSet<&str> =
                shadow.iter().map(|(p, _)| *p).collect();
            for (prefix, uri) in scope_chain(self.doc, parent) {
                if !seen.insert(&**prefix) {
                    continue;
                }
                if &**uri == ns {
                    return if prefix.is_empty() {
                        local.to_string()
                    } else {
                        format!("{prefix}:{local}")
                    };
                }
            }
        }
        // Declare a fresh prefix on the root. It must be
        // unbound (or bound to `ns`) at the insertion point,
        // not merely at the root, or an intermediate
        // rebinding shadows the declaration.
        let base = if canonical_prefix.is_empty() {
            "ns"
        } else {
            canonical_prefix
        };
        let mut prefix = base.to_string();
        let mut counter = 1u32;
        loop {
            let bound_elsewhere = effective(&prefix).is_some_and(|uri| uri != ns)
                || self
                    .root_decls
                    .iter()
                    .any(|(p, uri)| p == &prefix && uri != ns);
            if !bound_elsewhere {
                break;
            }
            counter += 1;
            prefix = format!("{base}{counter}");
        }
        if !self
            .root_decls
            .iter()
            .any(|(p, uri)| p == &prefix && uri == ns)
        {
            self.root_decls.push((prefix.clone(), ns.to_string()));
        }
        format!("{prefix}:{local}")
    }

    /// Drop one attribute (by element/attribute index) at
    /// finish; a whole-element removal or expansion of the
    /// same element subsumes it.
    fn drop_attr(&mut self, elem: usize, attr: usize) {
        let drops = self.attr_drops.entry(elem).or_default();
        if !drops.contains(&attr) {
            drops.push(attr);
        }
    }

    /// Record the replacement targeting one element,
    /// overwriting any earlier replacement for it.
    fn replace_element(&mut self, idx: usize, span: (usize, usize), text: String) {
        match self.elem_replacement.get(&idx) {
            Some(&at) => self.replacements[at] = Replacement { span, text },
            None => {
                self.elem_replacement.insert(idx, self.replacements.len());
                self.replacements.push(Replacement { span, text });
            }
        }
    }

    fn set_element_text(&mut self, idx: usize, value: &str) {
        let elem = &self.doc.elems[idx];
        if !elem.self_closing && !self.wholesale.contains(&idx) {
            self.replace_element(idx, elem.inner, escape_text(value));
            return;
        }
        // Expand/reconstruct the whole element: a
        // self-closing element, or one an earlier edit in
        // this batch removed/expanded (last edit wins).
        // Attribute bytes are preserved except scrubbed
        // value-carriers.
        let raw_open = if elem.self_closing {
            let raw = &self.doc.text[elem.span.0..elem.span.1];
            raw.strip_suffix("/>").unwrap_or(raw).trim_end()
        } else {
            &self.doc.text[elem.span.0..elem.inner.0]
        };
        let mut open = raw_open.to_string();
        self.wholesale.insert(idx);
        let mut drops: Vec<(usize, usize)> = self
            .attr_drops
            .get(&idx)
            .map(|attrs| {
                attrs
                    .iter()
                    .map(|a| {
                        let span = elem.attrs[*a].span;
                        (span.0 - elem.span.0, span.1 - elem.span.0)
                    })
                    .collect()
            })
            .unwrap_or_default();
        drops.sort_unstable_by(|a, b| b.cmp(a));
        for (from, to) in drops {
            if to <= open.len() {
                open.replace_range(from..to, "");
            }
        }
        let text = if elem.self_closing {
            format!("{open}>{}</{}>", escape_text(value), elem.qname)
        } else {
            // `open` already ends with the start tag's '>'.
            format!("{open}{}</{}>", escape_text(value), elem.qname)
        };
        self.replace_element(idx, elem.span, text);
    }

    fn remove_element(&mut self, idx: usize) {
        // Several scrubs can nominate the same carrier
        // element; removing it twice would overlap spans.
        // A removal after a set of the same element in one
        // batch overwrites that set (last edit wins).
        self.wholesale.insert(idx);
        self.replace_element(idx, self.doc.elems[idx].span, String::new());
    }

    /// Insert a new child element just before the parent's
    /// inner end (expanding a self-closing parent).
    fn insert_child(
        &mut self,
        parent: usize,
        ns: &str,
        local: &str,
        canonical_prefix: &str,
        value: &str,
    ) {
        let qname = self.qname_for(parent, ns, local, canonical_prefix);
        let elem = format!("<{qname}>{}</{qname}>", escape_text(value));
        self.insert_raw_child(parent, &elem);
    }

    fn insert_raw_child(&mut self, parent: usize, raw: &str) {
        let parent_elem = &self.doc.elems[parent];
        if parent_elem.self_closing {
            // Queue: several fields inserted into one
            // self-closing parent expand it once, together.
            match self.pending_inserts.iter_mut().find(|(p, _)| *p == parent) {
                Some((_, queued)) => queued.push(raw.to_string()),
                None => self.pending_inserts.push((parent, vec![raw.to_string()])),
            }
        } else {
            self.replacements.push(Replacement {
                span: (parent_elem.inner.1, parent_elem.inner.1),
                text: raw.to_string(),
            });
        }
    }

    /// Finish: fold in root namespace declarations and the
    /// UTF-8 declaration patch after a transcode, then apply.
    fn finish(mut self) -> Vec<u8> {
        // Expand each self-closing parent once with every
        // queued child, in insertion order.
        for (parent, queued) in std::mem::take(&mut self.pending_inserts) {
            self.wholesale.insert(parent);
            let parent_elem = &self.doc.elems[parent];
            let raw_open = &self.doc.text[parent_elem.span.0..parent_elem.span.1];
            let open = raw_open.strip_suffix("/>").unwrap_or(raw_open).trim_end();
            self.replacements.push(Replacement {
                span: parent_elem.span,
                text: format!("{open}>{}</{}>", queued.concat(), parent_elem.qname),
            });
        }
        // Attribute drops, unless the element itself is
        // removed or expanded wholesale (which subsumes
        // them; set_element_text already omitted them from
        // a self-closing expansion's open tag).
        for (elem_idx, attr_indices) in std::mem::take(&mut self.attr_drops) {
            if self.wholesale.contains(&elem_idx) {
                continue;
            }
            for attr_idx in attr_indices {
                self.replacements.push(Replacement {
                    span: self.doc.elems[elem_idx].attrs[attr_idx].span,
                    text: String::new(),
                });
            }
        }
        if !self.root_decls.is_empty() {
            let root = &self.doc.elems[self.doc.root];
            // Insert declarations just before the root start
            // tag's closing bracket (or `/>`).
            let tag_end = root.inner.0;
            let insert_at = if root.self_closing {
                // inner.0 sits past `/>`; step back over it
                // and any whitespace before it.
                let mut at = tag_end - 2;
                while at > root.span.0 && matches!(self.doc.text.as_bytes()[at - 1], b' ' | b'\t') {
                    at -= 1;
                }
                at
            } else {
                tag_end - 1
            };
            let decls: String = self
                .root_decls
                .iter()
                .map(|(prefix, uri)| {
                    if prefix.is_empty() {
                        format!(" xmlns=\"{}\"", escape_attr(uri))
                    } else {
                        format!(" xmlns:{prefix}=\"{}\"", escape_attr(uri))
                    }
                })
                .collect();
            // A self-closing root being expanded by
            // insert_raw_child already has a replacement over
            // its whole span; declarations must ride inside
            // that replacement instead of overlapping it.
            let expanded = self.replacements.iter_mut().find(|r| r.span == root.span);
            match expanded {
                Some(replacement) => {
                    // Insert at the end of the original open
                    // tag (attribute values may contain '>').
                    let raw_open = &self.doc.text[root.span.0..root.span.1];
                    let open_len = raw_open
                        .strip_suffix("/>")
                        .unwrap_or(raw_open)
                        .trim_end()
                        .len();
                    replacement.text.insert_str(open_len, &decls);
                }
                None => self.replacements.push(Replacement {
                    span: (insert_at, insert_at),
                    text: decls,
                }),
            }
        }
        if self.doc.transcoded {
            match self.doc.decl_encoding {
                Some(span) => self.replacements.push(Replacement {
                    span,
                    text: "UTF-8".to_string(),
                }),
                None if !self.doc.had_declaration => {
                    self.replacements.push(Replacement {
                        span: (0, 0),
                        text: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
                    });
                }
                None => {}
            }
        }
        apply_replacements(&self.doc.text, self.replacements).into_bytes()
    }
}

/// Apply field edits to one metadata document. Returns the
/// new XML bytes.
fn edit_meta_xml(doc: &XmlDoc, dialect: Dialect, edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    // Refuse unrepresentable fields before touching bytes.
    for edit in edits {
        if field_element(dialect, edit.field).is_none() {
            return Err(unsupported(format!(
                "{} core properties have no {} equivalent",
                dialect.name(),
                edit.field.label()
            )));
        }
    }
    let mut editor = XmlEditor::new(doc);
    match meta_parent(doc, dialect)? {
        MetaParent::Present(parent) => {
            apply_field_edits(&mut editor, doc, dialect, parent, edits)?;
        }
        MetaParent::Create {
            qname,
            ns,
            prefix,
            insert_at,
            before,
        } => {
            // Only setting edits need the parent created.
            let sets: Vec<&TagEdit> = edits.iter().filter(|e| e.value.is_some()).collect();
            if sets.is_empty() {
                return Ok(editor.finish());
            }
            // A default-namespace parent (EPUB metadata)
            // only inherits the root's default when that
            // default already is the parent namespace; a
            // prefix bound to it elsewhere does not make an
            // unprefixed element resolve there. Otherwise
            // declare the namespace on the created element,
            // which then shadows the default for its fields.
            let declares_default =
                prefix.is_empty() && effective_binding(doc, doc.root, "") != Some(ns);
            let shadow: &[(&str, &str)] = if declares_default { &[("", ns)] } else { &[] };
            let mut inner = String::new();
            for edit in &sets {
                let spec = field_element(dialect, edit.field).unwrap();
                let value = stored_value(dialect, edit, None)?;
                // Field elements live inside the created
                // parent; their prefixes resolve at the root
                // as shadowed by the created parent.
                let field_qname =
                    editor.qname_for_shadowed(doc.root, spec.ns, spec.local, spec.prefix, shadow);
                inner.push_str(&format!(
                    "<{field_qname}>{}</{field_qname}>",
                    escape_text(&value)
                ));
            }
            let parent_qname = if prefix.is_empty() {
                if declares_default {
                    format!("{qname} xmlns=\"{}\"", escape_attr(ns))
                } else {
                    qname.clone()
                }
            } else {
                editor.qname_for(doc.root, ns, qname.split(':').nth(1).unwrap(), prefix)
            };
            // The closing tag must use the same qualified
            // name as the opening tag (minus any xmlns
            // declaration just added).
            let close_qname = parent_qname
                .split(' ')
                .next()
                .unwrap_or(&parent_qname)
                .to_string();
            let raw = format!("<{parent_qname}>{inner}</{close_qname}>");
            match before {
                Some(child) => {
                    let at = doc.elems[child].span.0;
                    editor.replacements.push(Replacement {
                        span: (at, at),
                        text: raw,
                    });
                }
                None => {
                    let root = &doc.elems[doc.root];
                    if root.self_closing {
                        editor.insert_raw_child(doc.root, &raw);
                    } else {
                        editor.replacements.push(Replacement {
                            span: (insert_at, insert_at),
                            text: raw,
                        });
                    }
                }
            }
        }
    }
    Ok(editor.finish())
}

fn stored_value(
    dialect: Dialect,
    edit: &TagEdit,
    existing: Option<&str>,
) -> PropertiesResult<String> {
    let value = edit.value.as_deref().unwrap_or("");
    if edit.field == TagField::Year {
        year_value(dialect, value, existing)
    } else {
        Ok(value.to_string())
    }
}

/// How an element's value is leaving: replaced (`Set`, the
/// element stays with a new value) or removed outright.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScrubMode {
    Set,
    Remove,
}

/// HTML-style meta names (canonical form, see
/// `canonical_meta_name`) that duplicate a mapped EPUB
/// field's value in `content`. Judged by the field being
/// edited/stripped, across spellings: `dc.creator` and
/// `author` are the same carrier as `dc:creator`.
fn epub_field_meta_names(field: TagField) -> &'static [&'static str] {
    match field {
        TagField::Title => &["title"],
        TagField::Artist => &["author", "creator"],
        TagField::Genre => &["keywords", "subject"],
        TagField::Year => &["date", "created"],
        TagField::Comment => &["description"],
        TagField::Composer => &["contributor"],
        _ => &[],
    }
}

/// Same judgement for the EPUB strip extras (by Dublin
/// Core local name): a `<meta name="publisher"
/// content="...">` duplicate must not survive the strip
/// that removes `dc:publisher`, and likewise rights
/// (also spelled copyright), source, relation, coverage,
/// type and format.
fn epub_extra_meta_names(local: &str) -> &'static [&'static str] {
    match local {
        "publisher" => &["publisher"],
        "rights" => &["rights", "copyright"],
        "source" => &["source"],
        "relation" => &["relation"],
        "coverage" => &["coverage"],
        "type" => &["type"],
        "format" => &["format"],
        _ => &[],
    }
}

/// Every canonical HTML-style meta name an all-tags strip
/// clears, mapped fields and extras together, so a
/// duplicate whose field element was absent is still
/// judged by the same table as one whose element existed.
const EPUB_STRIP_META_NAMES: &[&str] = &[
    "title",
    "author",
    "creator",
    "keywords",
    "subject",
    "date",
    "created",
    "description",
    "contributor",
    "publisher",
    "rights",
    "copyright",
    "source",
    "relation",
    "coverage",
    "type",
    "format",
];

/// Scrub value-carriers that would otherwise keep an old
/// EPUB value alive past an edit/strip of `hit`, judged
/// by the field/extra being edited (`meta_names`) across
/// every carrier form together: the element's
/// `opf:file-as` / `opf:authority` / `opf:term` attributes,
/// refining `meta` elements naming its `id` (the
/// value-carrying refinements file-as/alternate-script/
/// authority/term on a set — authority/term are the
/// refining twins of the subject attributes — and every
/// refinement on a removal, since a dangling refinement
/// of a removed element is still the old value), and
/// HTML-style `<meta name="..." content="...">` duplicates.
/// Carrier lookup goes through the editor's once-built
/// index, never a per-hit child scan. Call before
/// `set_element_text` so a self-closing expansion omits
/// the dropped attributes.
fn scrub_epub_value_carriers(
    editor: &mut XmlEditor,
    doc: &XmlDoc,
    parent: usize,
    meta_names: &'static [&'static str],
    hit: usize,
    mode: ScrubMode,
) {
    let elem = &doc.elems[hit];
    for (attr_idx, attr) in elem.attrs.iter().enumerate() {
        let value_carrier = matches!(attr.local.as_str(), "file-as" | "authority" | "term")
            && matches!(attr.ns.as_deref(), Some(NS_OPF) | None);
        if value_carrier {
            editor.drop_attr(hit, attr_idx);
        }
    }
    let id = elem
        .attrs
        .iter()
        .find(|a| a.local == "id" && a.prefix.is_none())
        .map(|a| a.value.clone());
    let carriers = editor.epub_carriers(parent);
    if let Some(id) = id {
        let remove_mode = mode == ScrubMode::Remove;
        let already = editor.scrubbed_refines.contains(&(id.clone(), true))
            || editor.scrubbed_refines.contains(&(id.clone(), remove_mode));
        if !already {
            editor.scrubbed_refines.insert((id.clone(), remove_mode));
            if let Some(metas) = carriers.refining.get(&id) {
                for meta in metas {
                    if meta.idx == hit {
                        continue;
                    }
                    if remove_mode || meta.value_carrying {
                        editor.remove_element(meta.idx);
                    }
                }
            }
        }
    }
    scrub_epub_html_meta(editor, parent, meta_names);
}

/// Scrub HTML-style `<meta name="..." content="...">`
/// duplicates of the judged field, with no field element
/// required: setting/removing a field whose element is
/// absent (or a comments strip with no description
/// element) must not leave the old value in `content`
/// while reporting success. Returns how many meta
/// elements were newly scrubbed.
fn scrub_epub_html_meta(
    editor: &mut XmlEditor,
    parent: usize,
    meta_names: &'static [&'static str],
) -> usize {
    let carriers = editor.epub_carriers(parent);
    let mut scrubbed = 0usize;
    for name in meta_names {
        if !editor.scrubbed_html_names.insert(name) {
            continue;
        }
        if let Some(metas) = carriers.html.get(*name) {
            for &meta in metas {
                editor.remove_element(meta);
                scrubbed += 1;
            }
        }
    }
    scrubbed
}

fn apply_field_edits(
    editor: &mut XmlEditor,
    doc: &XmlDoc,
    dialect: Dialect,
    parent: usize,
    edits: &[TagEdit],
) -> PropertiesResult<()> {
    for edit in edits {
        let spec = field_element(dialect, edit.field).unwrap();
        if dialect == Dialect::Epub {
            // Even with no field element hit: an HTML-style
            // meta duplicate must not survive the set/remove
            // that reports the field handled.
            scrub_epub_html_meta(editor, parent, epub_field_meta_names(edit.field));
        }
        let hits = field_matches(doc, parent, dialect, spec);
        match &edit.value {
            Some(_) => {
                if let Some(&first) = hits.first() {
                    let existing = doc.elem_text(first).ok();
                    let value = stored_value(dialect, edit, existing.as_deref())?;
                    if dialect == Dialect::Epub {
                        scrub_epub_value_carriers(
                            editor,
                            doc,
                            parent,
                            epub_field_meta_names(edit.field),
                            first,
                            ScrubMode::Set,
                        );
                    }
                    editor.set_element_text(first, &value);
                    if !spec.repeatable {
                        for &extra in &hits[1..] {
                            if dialect == Dialect::Epub {
                                scrub_epub_value_carriers(
                                    editor,
                                    doc,
                                    parent,
                                    epub_field_meta_names(edit.field),
                                    extra,
                                    ScrubMode::Remove,
                                );
                            }
                            editor.remove_element(extra);
                        }
                    }
                } else {
                    let value = stored_value(dialect, edit, None)?;
                    editor.insert_child(parent, spec.ns, spec.local, spec.prefix, &value);
                }
            }
            None => {
                for &hit in &hits {
                    if dialect == Dialect::Epub {
                        scrub_epub_value_carriers(
                            editor,
                            doc,
                            parent,
                            epub_field_meta_names(edit.field),
                            hit,
                            ScrubMode::Remove,
                        );
                    }
                    editor.remove_element(hit);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strip
// ---------------------------------------------------------------------------

/// Personal/extra elements removed on an all-tags strip,
/// beyond the mapped fields: (ns, local, report label).
fn strip_extras(dialect: Dialect) -> &'static [(&'static str, &'static str, &'static str)] {
    match dialect {
        Dialect::Ooxml => &[
            (NS_CP, "lastModifiedBy", "last modified by"),
            (NS_CP, "category", "category"),
            (NS_CP, "contentStatus", "content status"),
            (NS_CP, "revision", "revision"),
            (NS_DCTERMS, "modified", "modified date"),
            (NS_DC, "identifier", "identifier"),
            (NS_DC, "language", "language"),
        ],
        Dialect::Odf => &[
            (NS_META, "initial-creator", "initial creator"),
            (NS_META, "printed-by", "printed by"),
            (NS_META, "print-date", "print date"),
            (NS_DC, "date", "modified date"),
            (NS_META, "editing-cycles", "editing cycles"),
            (NS_META, "editing-duration", "editing duration"),
            (NS_META, "generator", "generator"),
            (NS_META, "user-defined", "user-defined field"),
            (NS_META, "template", "template"),
            (NS_DC, "language", "language"),
        ],
        Dialect::Epub => &[
            (NS_DC, "publisher", "publisher"),
            (NS_DC, "rights", "rights"),
            (NS_DC, "source", "source"),
            (NS_DC, "relation", "relation"),
            (NS_DC, "coverage", "coverage"),
            (NS_DC, "type", "type"),
            (NS_DC, "format", "format"),
        ],
    }
}

/// Strip one metadata document. Returns new bytes and the
/// report labels of what was removed/emptied. Judged on
/// element existence, never on whether a value decodes.
fn strip_meta_xml(
    doc: &XmlDoc,
    dialect: Dialect,
    options: StripOptions,
) -> PropertiesResult<(Vec<u8>, Vec<String>)> {
    let mut removed = Vec::new();
    let mut editor = XmlEditor::new(doc);
    let MetaParent::Present(parent) = meta_parent(doc, dialect)? else {
        return Ok((editor.finish(), removed));
    };
    if options.comments || options.all_tags {
        let spec = field_element(dialect, TagField::Comment).unwrap();
        let hits = field_matches(doc, parent, dialect, spec);
        // The HTML-style description duplicate is judged
        // even when no description element exists, on the
        // comments path as well as all-tags.
        let html_scrubbed = if dialect == Dialect::Epub {
            scrub_epub_html_meta(
                &mut editor,
                parent,
                epub_field_meta_names(TagField::Comment),
            )
        } else {
            0
        };
        if !hits.is_empty() || html_scrubbed > 0 {
            for &hit in &hits {
                if dialect == Dialect::Epub {
                    scrub_epub_value_carriers(
                        &mut editor,
                        doc,
                        parent,
                        epub_field_meta_names(TagField::Comment),
                        hit,
                        ScrubMode::Remove,
                    );
                }
                editor.remove_element(hit);
            }
            removed.push(format!("{} description/comment", dialect.name()));
        }
    }
    if options.all_tags {
        for field in ALL_FIELDS {
            if field == TagField::Comment {
                continue;
            }
            let Some(spec) = field_element(dialect, field) else {
                continue;
            };
            let hits = field_matches(doc, parent, dialect, spec);
            if hits.is_empty() {
                continue;
            }
            if dialect == Dialect::Epub && field == TagField::Title {
                // dc:title is required for a valid EPUB:
                // empty it rather than removing the element.
                // Its file-as/refining carriers empty with it.
                for &hit in &hits {
                    scrub_epub_value_carriers(
                        &mut editor,
                        doc,
                        parent,
                        epub_field_meta_names(field),
                        hit,
                        ScrubMode::Set,
                    );
                    editor.set_element_text(hit, "");
                }
                removed.push("EPUB title (emptied; element is required)".to_string());
            } else {
                for &hit in &hits {
                    if dialect == Dialect::Epub {
                        scrub_epub_value_carriers(
                            &mut editor,
                            doc,
                            parent,
                            epub_field_meta_names(field),
                            hit,
                            ScrubMode::Remove,
                        );
                    }
                    editor.remove_element(hit);
                }
                removed.push(format!("{} {}", dialect.name(), field.label()));
            }
        }
        for (ns, local, label) in strip_extras(dialect) {
            let hits = dc_aware_matches(doc, parent, dialect, ns, local);
            if !hits.is_empty() {
                for &hit in &hits {
                    if dialect == Dialect::Epub {
                        scrub_epub_value_carriers(
                            &mut editor,
                            doc,
                            parent,
                            epub_extra_meta_names(local),
                            hit,
                            ScrubMode::Remove,
                        );
                    }
                    editor.remove_element(hit);
                }
                removed.push(format!("{} {label}", dialect.name()));
            }
        }
        if dialect == Dialect::Epub {
            // Calibre library meta (series, rating, timestamps
            // of the owner's library) is personal data in an
            // otherwise structural metadata block.
            let mut calibre = 0usize;
            for child in doc.children_of(parent) {
                let elem = &doc.elems[child];
                if elem.local == "meta"
                    && elem.attrs.iter().any(|a| {
                        a.local == "name" && a.value.to_ascii_lowercase().starts_with("calibre:")
                    })
                {
                    editor.remove_element(child);
                    calibre += 1;
                }
            }
            if calibre > 0 {
                removed.push("EPUB calibre library meta".to_string());
            }
            // HTML-style meta duplicates whose field/extra
            // element was absent (so no scrub above saw
            // them) still carry the stripped values in
            // `content`. Same carrier table as the scrubs,
            // through the same once-built index.
            let carriers = editor.epub_carriers(parent);
            let mut html_meta = 0usize;
            for name in EPUB_STRIP_META_NAMES {
                if let Some(metas) = carriers.html.get(*name) {
                    for &meta in metas {
                        editor.remove_element(meta);
                        html_meta += 1;
                    }
                }
            }
            if html_meta > 0 {
                removed.push("EPUB meta name/content duplicates".to_string());
            }
        }
    }
    Ok((editor.finish(), removed))
}

/// OOXML side parts cleared on an all-tags strip:
/// `docProps/app.xml` Company/Manager and every
/// `docProps/custom.xml` property. A part that cannot be
/// parsed refuses the strip rather than surviving it.
fn strip_ooxml_side_parts(
    data: &[u8],
    layout: &ZipLayout,
    changes: &mut Vec<(usize, Vec<u8>)>,
    removed: &mut Vec<String>,
) -> PropertiesResult<()> {
    if let Some(idx) = layout.unique_ascii_ci(b"docProps/app.xml")? {
        let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
        let doc = parse_xml(&bytes)?;
        let root = &doc.elems[doc.root];
        if root.local != "Properties"
            || !matches!(root.ns.as_deref(), Some(NS_EXTENDED_PROPS) | None)
        {
            return Err(invalid("docProps/app.xml root is not Properties"));
        }
        let mut editor = XmlEditor::new(&doc);
        let mut hit_any = false;
        for child in doc.children_of(doc.root) {
            if matches!(doc.elems[child].local.as_str(), "Company" | "Manager") {
                editor.remove_element(child);
                hit_any = true;
            }
        }
        if hit_any {
            changes.push((idx, editor.finish()));
            removed.push("OOXML app properties (company/manager)".to_string());
        }
    }
    if let Some(idx) = layout.unique_ascii_ci(b"docProps/custom.xml")? {
        let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
        let doc = parse_xml(&bytes)?;
        let root = &doc.elems[doc.root];
        if root.local != "Properties" || !matches!(root.ns.as_deref(), Some(NS_CUSTOM_PROPS) | None)
        {
            return Err(invalid("docProps/custom.xml root is not Properties"));
        }
        let children = doc.children_of(doc.root);
        if !children.is_empty() {
            let mut editor = XmlEditor::new(&doc);
            for child in children {
                editor.remove_element(child);
            }
            changes.push((idx, editor.finish()));
            removed.push("OOXML custom properties".to_string());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Archive rebuild
// ---------------------------------------------------------------------------

/// One entry's new content: replace an existing entry's
/// decoded bytes, or create a new entry.
enum EntryChange {
    Replace(usize, Vec<u8>),
    Create(&'static [u8], Vec<u8>),
}

/// Rebuild the archive with the given entry changes,
/// preserving every untouched byte. `clear_comment` drops
/// the archive comment (all-tags strip).
fn rebuild(
    data: &[u8],
    layout: &ZipLayout,
    changes: Vec<EntryChange>,
    clear_comment: bool,
) -> PropertiesResult<Vec<u8>> {
    if data.len() > u32::MAX as usize {
        return Err(unsupported("package too large to rewrite without ZIP64"));
    }
    // Resolve each change to (entry index or new name, new
    // decoded bytes, method, payload).
    struct Prepared {
        index: Option<usize>,
        name: Vec<u8>,
        method: u16,
        crc: u32,
        uncompressed: usize,
        payload: Vec<u8>,
    }
    let mut prepared: Vec<Prepared> = Vec::new();
    for change in changes {
        let (index, name, content, keep_method) = match change {
            EntryChange::Replace(idx, content) => {
                let entry = &layout.entries[idx];
                if entry.zip64_extra {
                    return Err(unsupported(
                        "metadata part carries a ZIP64 extra field; refusing to rewrite",
                    ));
                }
                (Some(idx), entry.name.clone(), content, entry.method)
            }
            EntryChange::Create(name, content) => (None, name.to_vec(), content, 8),
        };
        if content.len() > MAX_XML_BYTES {
            return Err(invalid("rewritten metadata part past the bounded limit"));
        }
        // Stored stays stored, deflate stays deflate; a
        // created part deflates. Either way the choice is
        // deterministic, so edit(edit(x)) is byte-stable.
        let (method, payload) = match keep_method {
            0 => (0, content.clone()),
            8 => (8, crate::archive::deflate(&content)),
            method => {
                return Err(unsupported(format!(
                    "metadata part uses compression method {method}"
                )))
            }
        };
        prepared.push(Prepared {
            index,
            name,
            method,
            crc: crate::archive::crc32(&content),
            uncompressed: content.len(),
            payload,
        });
    }
    let replacement_for = |idx: usize| prepared.iter().find(|p| p.index == Some(idx));

    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut new_offsets: Vec<usize> = vec![0; layout.entries.len()];
    // Local entries in file order (central order may differ
    // and is preserved separately below).
    let mut by_offset: Vec<usize> = (0..layout.entries.len()).collect();
    by_offset.sort_by_key(|&i| layout.entries[i].local_offset);
    for &idx in &by_offset {
        let entry = &layout.entries[idx];
        new_offsets[idx] = out.len();
        match replacement_for(idx) {
            None => {
                out.extend_from_slice(&data[entry.local_header.0..entry.local_end()]);
            }
            Some(change) => {
                // Local header copied with flags (descriptor
                // bit cleared: sizes now live in the header),
                // method, CRC and sizes patched; version,
                // timestamp, name and extra bytes verbatim.
                let mut header = data[entry.local_header.0..entry.local_header.1].to_vec();
                let flags = entry.flags & !0x0008;
                header[6..8].copy_from_slice(&flags.to_le_bytes());
                header[8..10].copy_from_slice(&change.method.to_le_bytes());
                header[14..18].copy_from_slice(&change.crc.to_le_bytes());
                header[18..22].copy_from_slice(&(change.payload.len() as u32).to_le_bytes());
                header[22..26].copy_from_slice(&(change.uncompressed as u32).to_le_bytes());
                out.extend_from_slice(&header);
                out.extend_from_slice(&change.payload);
            }
        }
    }
    // Created entries append after the last local entry.
    let mut created_offsets: Vec<usize> = Vec::new();
    for change in prepared.iter().filter(|p| p.index.is_none()) {
        created_offsets.push(out.len());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&change.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // DOS time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // DOS date 1980-01-01
        out.extend_from_slice(&change.crc.to_le_bytes());
        out.extend_from_slice(&(change.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(change.uncompressed as u32).to_le_bytes());
        out.extend_from_slice(&(change.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(&change.name);
        out.extend_from_slice(&change.payload);
    }
    // Central directory in its original order, records
    // copied with offset (and, for replaced entries, flags/
    // method/CRC/sizes) patched.
    let cd_start = out.len();
    for (idx, entry) in layout.entries.iter().enumerate() {
        let mut record = data[entry.central.0..entry.central.1].to_vec();
        record[42..46].copy_from_slice(&(new_offsets[idx] as u32).to_le_bytes());
        if let Some(change) = replacement_for(idx) {
            let flags = entry.flags & !0x0008;
            record[8..10].copy_from_slice(&flags.to_le_bytes());
            record[10..12].copy_from_slice(&change.method.to_le_bytes());
            record[16..20].copy_from_slice(&change.crc.to_le_bytes());
            record[20..24].copy_from_slice(&(change.payload.len() as u32).to_le_bytes());
            record[24..28].copy_from_slice(&(change.uncompressed as u32).to_le_bytes());
        }
        out.extend_from_slice(&record);
    }
    let mut created_iter = created_offsets.iter();
    for change in prepared.iter().filter(|p| p.index.is_none()) {
        let offset = *created_iter.next().unwrap();
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&change.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&change.crc.to_le_bytes());
        out.extend_from_slice(&(change.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(change.uncompressed as u32).to_le_bytes());
        out.extend_from_slice(&(change.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(&change.name);
    }
    let cd_size = out.len() - cd_start;
    let total = layout.entries.len() + prepared.iter().filter(|p| p.index.is_none()).count();
    if total > 0xFFFF || cd_start > u32::MAX as usize || cd_size > u32::MAX as usize {
        return Err(unsupported("rewritten package would need ZIP64"));
    }
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(total as u16).to_le_bytes());
    out.extend_from_slice(&(total as u16).to_le_bytes());
    out.extend_from_slice(&(cd_size as u32).to_le_bytes());
    out.extend_from_slice(&(cd_start as u32).to_le_bytes());
    if clear_comment {
        out.extend_from_slice(&0u16.to_le_bytes());
    } else {
        let comment = &data[layout.comment.0..layout.comment.1];
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Creating a missing metadata part
// ---------------------------------------------------------------------------

fn fresh_core_xml(dialect: Dialect, edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut fields = String::new();
    for edit in edits.iter().filter(|e| e.value.is_some()) {
        let spec = field_element(dialect, edit.field).unwrap();
        let value = stored_value(dialect, edit, None)?;
        fields.push_str(&format!(
            "<{prefix}:{local}>{value}</{prefix}:{local}>",
            prefix = spec.prefix,
            local = spec.local,
            value = escape_text(&value)
        ));
    }
    Ok(match dialect {
        Dialect::Ooxml => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
             <cp:coreProperties \
             xmlns:cp=\"{NS_CP}\" \
             xmlns:dc=\"{NS_DC}\" \
             xmlns:dcterms=\"{NS_DCTERMS}\" \
             xmlns:dcmitype=\"http://purl.org/dc/dcmitype/\" \
             xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
             {fields}</cp:coreProperties>"
        )
        .into_bytes(),
        Dialect::Odf => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <office:document-meta \
             xmlns:office=\"{NS_OFFICE}\" \
             xmlns:meta=\"{NS_META}\" \
             xmlns:dc=\"{NS_DC}\" \
             office:version=\"1.2\">\
             <office:meta>{fields}</office:meta></office:document-meta>"
        )
        .into_bytes(),
        Dialect::Epub => unreachable!("EPUB metadata part is never created"),
    })
}

/// Patch `[Content_Types].xml` + `_rels/.rels` so a created
/// `docProps/core.xml` is a declared part. Existing
/// declarations are left alone.
fn ooxml_creation_changes(
    data: &[u8],
    layout: &ZipLayout,
    changes: &mut Vec<EntryChange>,
) -> PropertiesResult<()> {
    let content_types_idx = layout
        .unique_ascii_ci(b"[Content_Types].xml")?
        .ok_or_else(|| unsupported("OOXML package without [Content_Types].xml"))?;
    let bytes = read_entry_capped(data, &layout.entries[content_types_idx], MAX_XML_BYTES)?;
    let doc = parse_xml(&bytes)?;
    let root = &doc.elems[doc.root];
    if root.local != "Types" || root.ns.as_deref() != Some(NS_CONTENT_TYPES) {
        return Err(invalid("[Content_Types].xml root is not Types"));
    }
    let declared = doc.children_of(doc.root).into_iter().any(|i| {
        let elem = &doc.elems[i];
        elem.local == "Override"
            && elem.attrs.iter().any(|a| {
                a.local == "PartName" && a.value.eq_ignore_ascii_case("/docProps/core.xml")
            })
    });
    if !declared {
        let mut editor = XmlEditor::new(&doc);
        let qname = editor.qname_for(doc.root, NS_CONTENT_TYPES, "Override", "");
        editor.insert_raw_child(
            doc.root,
            &format!(
                "<{qname} PartName=\"/docProps/core.xml\" \
                 ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>"
            ),
        );
        changes.push(EntryChange::Replace(content_types_idx, editor.finish()));
    }
    let rels_idx = layout
        .unique_ascii_ci(b"_rels/.rels")?
        .ok_or_else(|| unsupported("OOXML package without _rels/.rels"))?;
    let bytes = read_entry_capped(data, &layout.entries[rels_idx], MAX_XML_BYTES)?;
    let doc = parse_xml(&bytes)?;
    let root = &doc.elems[doc.root];
    if root.local != "Relationships" || root.ns.as_deref() != Some(NS_RELATIONSHIPS) {
        return Err(invalid("_rels/.rels root is not Relationships"));
    }
    const CORE_REL: &str =
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
    let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut declared = false;
    for child in doc.children_of(doc.root) {
        let elem = &doc.elems[child];
        if elem.local != "Relationship" {
            continue;
        }
        if let Some(id) = elem.attrs.iter().find(|a| a.local == "Id") {
            ids.insert(id.value.clone());
        }
        if elem
            .attrs
            .iter()
            .any(|a| a.local == "Type" && a.value == CORE_REL)
        {
            declared = true;
        }
    }
    if !declared {
        if ids.len() > MAX_ELEMENTS {
            return Err(invalid("too many package relationships"));
        }
        let mut n = ids.len() + 1;
        let fresh = loop {
            let candidate = format!("rId{n}");
            if !ids.contains(candidate.as_str()) {
                break candidate;
            }
            n += 1;
        };
        let mut editor = XmlEditor::new(&doc);
        let qname = editor.qname_for(doc.root, NS_RELATIONSHIPS, "Relationship", "");
        editor.insert_raw_child(
            doc.root,
            &format!("<{qname} Id=\"{fresh}\" Type=\"{CORE_REL}\" Target=\"docProps/core.xml\"/>"),
        );
        changes.push(EntryChange::Replace(rels_idx, editor.finish()));
    }
    Ok(())
}

/// Patch `META-INF/manifest.xml` so a created `meta.xml`
/// is a declared part.
fn odf_creation_changes(
    data: &[u8],
    layout: &ZipLayout,
    changes: &mut Vec<EntryChange>,
) -> PropertiesResult<()> {
    let manifest_idx = layout
        .unique(b"META-INF/manifest.xml")?
        .ok_or_else(|| unsupported("ODF package without META-INF/manifest.xml"))?;
    let bytes = read_entry_capped(data, &layout.entries[manifest_idx], MAX_XML_BYTES)?;
    let doc = parse_xml(&bytes)?;
    let root = &doc.elems[doc.root];
    if root.local != "manifest" || root.ns.as_deref() != Some(NS_MANIFEST) {
        return Err(invalid(
            "META-INF/manifest.xml root is not manifest:manifest",
        ));
    }
    let declared = doc.children_of(doc.root).into_iter().any(|i| {
        let elem = &doc.elems[i];
        elem.local == "file-entry"
            && elem
                .attrs
                .iter()
                .any(|a| a.local == "full-path" && a.value == "meta.xml")
    });
    if !declared {
        let mut editor = XmlEditor::new(&doc);
        let qname = editor.qname_for(doc.root, NS_MANIFEST, "file-entry", "manifest");
        // Attribute names live in the manifest namespace too.
        let attr_prefix = qname
            .split_once(':')
            .map(|(p, _)| format!("{p}:"))
            .unwrap_or_default();
        editor.insert_raw_child(
            doc.root,
            &format!(
                "<{qname} {attr_prefix}full-path=\"meta.xml\" {attr_prefix}media-type=\"text/xml\"/>"
            ),
        );
        changes.push(EntryChange::Replace(manifest_idx, editor.finish()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Edit / strip entry points
// ---------------------------------------------------------------------------

pub(crate) fn edit_zip_doc(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let layout = parse_zip(data, true)?;
    let package = interpret(data, &layout)?;
    if package.multi_rendition {
        return Err(unsupported(
            "EPUB with multiple renditions; refusing to edit only the primary OPF",
        ));
    }
    // Refuse unrepresentable fields even when the metadata
    // part would be created or the edit is a removal.
    for edit in edits {
        if field_element(package.dialect, edit.field).is_none() {
            return Err(unsupported(format!(
                "{} core properties have no {} equivalent",
                package.dialect.name(),
                edit.field.label()
            )));
        }
    }
    let mut changes: Vec<EntryChange> = Vec::new();
    match package.meta_entry {
        Some(idx) => {
            let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
            let doc = parse_xml(&bytes)?;
            let new_xml = edit_meta_xml(&doc, package.dialect, edits)?;
            if new_xml == bytes {
                return Ok(data.to_vec());
            }
            changes.push(EntryChange::Replace(idx, new_xml));
        }
        None => {
            if edits.iter().all(|e| e.value.is_none()) {
                return Ok(data.to_vec());
            }
            match package.dialect {
                Dialect::Ooxml => ooxml_creation_changes(data, &layout, &mut changes)?,
                Dialect::Odf => odf_creation_changes(data, &layout, &mut changes)?,
                Dialect::Epub => return Err(invalid("EPUB without a package document")),
            }
            changes.push(EntryChange::Create(
                package.meta_name,
                fresh_core_xml(package.dialect, edits)?,
            ));
        }
    }
    rebuild(data, &layout, changes, false)
}

pub(crate) fn strip_zip_doc(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.comments && !options.all_tags {
        // EXIF scope only: no EXIF lives in core properties,
        // and embedded images are not rewritten. Honest
        // no-op, matching the ID3 EXIF scope.
        return Ok(data.to_vec());
    }
    let layout = parse_zip(data, true)?;
    let package = interpret(data, &layout)?;
    if package.multi_rendition {
        return Err(unsupported(
            "EPUB with multiple renditions; refusing to strip only the primary OPF",
        ));
    }
    let mut changes: Vec<EntryChange> = Vec::new();
    let mut side_changes: Vec<(usize, Vec<u8>)> = Vec::new();
    if let Some(idx) = package.meta_entry {
        let bytes = read_entry_capped(data, &layout.entries[idx], MAX_XML_BYTES)?;
        let doc = parse_xml(&bytes)?;
        let (new_xml, mut labels) = strip_meta_xml(&doc, package.dialect, options)?;
        if new_xml != bytes {
            changes.push(EntryChange::Replace(idx, new_xml));
            removed.append(&mut labels);
        }
    }
    if options.all_tags && package.dialect == Dialect::Ooxml {
        strip_ooxml_side_parts(data, &layout, &mut side_changes, removed)?;
        for (idx, bytes) in side_changes {
            changes.push(EntryChange::Replace(idx, bytes));
        }
    }
    let clear_comment = options.all_tags && layout.comment.1 > layout.comment.0;
    if changes.is_empty() && !clear_comment {
        return Ok(data.to_vec());
    }
    if clear_comment {
        removed.push("ZIP archive comment".to_string());
    }
    rebuild(data, &layout, changes, clear_comment)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{list_zip, read_zip_entry, ZipWriter};

    fn zip_of(parts: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut writer = ZipWriter::new();
        for (name, content, compress) in parts {
            writer.add_file(name, content, *compress);
        }
        writer.finish()
    }

    struct RawPart {
        name: &'static str,
        content: Vec<u8>,
        compress: bool,
        descriptor: bool,
        flags_extra: u16,
        gap_after: usize,
    }

    fn raw_part(name: &'static str, content: &[u8]) -> RawPart {
        RawPart {
            name,
            content: content.to_vec(),
            compress: true,
            descriptor: false,
            flags_extra: 0,
            gap_after: 0,
        }
    }

    /// Hand-built archive for shapes ZipWriter will not emit
    /// (data descriptors, gaps, encryption flags, comments).
    fn raw_zip(parts: &[RawPart], comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for part in parts {
            let offset = out.len();
            let crc = crate::archive::crc32(&part.content);
            let (method, payload) = if part.compress {
                (8u16, crate::archive::deflate(&part.content))
            } else {
                (0u16, part.content.clone())
            };
            let flags = 0x0800 | part.flags_extra | if part.descriptor { 0x0008 } else { 0 };
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x0021u16.to_le_bytes());
            let (lcrc, lcomp, luncomp) = if part.descriptor {
                (0, 0, 0)
            } else {
                (crc, payload.len() as u32, part.content.len() as u32)
            };
            out.extend_from_slice(&lcrc.to_le_bytes());
            out.extend_from_slice(&lcomp.to_le_bytes());
            out.extend_from_slice(&luncomp.to_le_bytes());
            out.extend_from_slice(&(part.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(part.name.as_bytes());
            out.extend_from_slice(&payload);
            if part.descriptor {
                out.extend_from_slice(b"PK\x07\x08");
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(&(part.content.len() as u32).to_le_bytes());
            }
            out.extend(std::iter::repeat_n(0u8, part.gap_after));
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0x0021u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(part.content.len() as u32).to_le_bytes());
            central.extend_from_slice(&(part.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(offset as u32).to_le_bytes());
            central.extend_from_slice(part.name.as_bytes());
        }
        let cd_offset = out.len();
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(parts.len() as u16).to_le_bytes());
        out.extend_from_slice(&(parts.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    fn entry_bytes(data: &[u8], name: &str) -> Vec<u8> {
        let entries = list_zip(data).unwrap();
        let entry = entries.iter().find(|e| e.name == name).unwrap();
        read_zip_entry(data, entry).unwrap()
    }

    const CORE_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>Old Title</dc:title><dc:subject>Reports</dc:subject><dc:creator>Old Author</dc:creator><cp:keywords>alpha; beta</cp:keywords><dc:description>old comment</dc:description><cp:lastModifiedBy>Old Author</cp:lastModifiedBy><cp:revision>3</cp:revision><dcterms:created xsi:type="dcterms:W3CDTF">2019-05-06T07:08:09Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2020-01-02T03:04:05Z</dcterms:modified></cp:coreProperties>"#;

    fn docx_fixture() -> Vec<u8> {
        zip_of(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#,
                true,
            ),
            ("word/document.xml", b"<w:document>body</w:document>", true),
            ("docProps/core.xml", CORE_XML, true),
            (
                "docProps/app.xml",
                br#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>Acme</Company><Manager>Boss</Manager><Pages>2</Pages></Properties>"#,
                true,
            ),
            (
                "docProps/custom.xml",
                br#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"><property name="Secret"><vt:lpwstr xmlns:vt="urn:x">hunter2</vt:lpwstr></property></Properties>"#,
                true,
            ),
            ("word/media/image1.bin", &[0x89, 0x50, 1, 2, 3, 0, 255], false),
        ])
    }

    #[test]
    fn ooxml_read_edit_strip_preserves_parts() {
        let data = docx_fixture();
        assert_eq!(detect_zip_doc(&data), Some(TagFormat::Ooxml));
        let tags = read_zip_doc_tags(&data).unwrap();
        assert_eq!(tags.format, TagFormat::Ooxml);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Old Author"));
        assert_eq!(tags.get(TagField::Album), Some("Reports"));
        assert_eq!(tags.get(TagField::Year), Some("2019"));
        assert_eq!(tags.get(TagField::Genre), Some("alpha; beta"));
        assert_eq!(tags.get(TagField::Comment), Some("old comment"));

        let edits = [
            TagEdit::set(TagField::Title, "New & <Title>"),
            TagEdit::set(TagField::Artist, "New Author"),
            TagEdit::set(TagField::Year, "2024"),
            TagEdit::remove(TagField::Comment),
        ];
        let edited = edit_zip_doc(&data, &edits).unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New & <Title>"));
        assert_eq!(tags.get(TagField::Artist), Some("New Author"));
        assert_eq!(tags.get(TagField::Year), Some("2024"));
        assert_eq!(tags.get(TagField::Comment), None);
        // Year splice kept the stored month/day/time tail.
        let core = String::from_utf8(entry_bytes(&edited, "docProps/core.xml")).unwrap();
        assert!(core.contains("2024-05-06T07:08:09Z"), "{core}");
        assert!(core.contains("New &amp; &lt;Title&gt;"), "{core}");
        // Untouched parts byte-identical, unknown binary too.
        for name in [
            "word/document.xml",
            "word/media/image1.bin",
            "[Content_Types].xml",
        ] {
            assert_eq!(
                entry_bytes(&data, name),
                entry_bytes(&edited, name),
                "{name}"
            );
        }
        // Idempotent: the same edit again changes nothing.
        let again = edit_zip_doc(&edited, &edits).unwrap();
        assert_eq!(again, edited);
        // Unrepresentable fields refuse by name.
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Track, "1")]).is_err());
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Composer, "X")]).is_err());

        // Comments strip drops only the description.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        let tags = read_zip_doc_tags(&stripped).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(removed.len(), 1);

        // EXIF strip is an honest no-op.
        let mut removed = Vec::new();
        let same = strip_zip_doc(
            &data,
            StripOptions {
                exif: true,
                comments: false,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(same, data);
        assert!(removed.is_empty());

        // All-tags strip clears core fields, lastModifiedBy,
        // app Company/Manager and custom properties.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let tags = read_zip_doc_tags(&stripped).unwrap();
        assert!(tags.fields.is_empty(), "{tags:?}");
        let core = String::from_utf8(entry_bytes(&stripped, "docProps/core.xml")).unwrap();
        assert!(!core.contains("Old Author"), "{core}");
        let app = String::from_utf8(entry_bytes(&stripped, "docProps/app.xml")).unwrap();
        assert!(!app.contains("Acme") && !app.contains("Boss"), "{app}");
        assert!(app.contains("<Pages>2</Pages>"), "{app}");
        let custom = String::from_utf8(entry_bytes(&stripped, "docProps/custom.xml")).unwrap();
        assert!(!custom.contains("hunter2"), "{custom}");
        assert!(!removed.is_empty());
        // Stripping again is a no-op.
        let mut removed2 = Vec::new();
        let again = strip_zip_doc(
            &stripped,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed2,
        )
        .unwrap();
        assert_eq!(again, stripped);
    }

    #[test]
    fn ooxml_create_missing_core() {
        let data = zip_of(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
                true,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                true,
            ),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        let tags = read_zip_doc_tags(&data).unwrap();
        assert!(tags.fields.is_empty());
        // Removal-only edit on a package without core.xml is
        // a no-op, not a creation.
        let same = edit_zip_doc(&data, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert_eq!(same, data);

        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Year, "2023-04-05"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Created"));
        assert_eq!(tags.get(TagField::Year), Some("2023"));
        let types = String::from_utf8(entry_bytes(&edited, "[Content_Types].xml")).unwrap();
        assert!(types.contains("/docProps/core.xml"), "{types}");
        let rels = String::from_utf8(entry_bytes(&edited, "_rels/.rels")).unwrap();
        assert!(rels.contains("metadata/core-properties"), "{rels}");
        assert!(rels.contains("Id=\"rId2\""), "{rels}");
        // Re-editing the same values is byte-stable.
        let again = edit_zip_doc(
            &edited,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Year, "2023-04-05"),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
    }

    const META_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" office:version="1.2"><office:meta><meta:generator>LibreOffice/7</meta:generator><dc:title>ODF Title</dc:title><dc:creator>ODF Author</dc:creator><meta:initial-creator>First Author</meta:initial-creator><meta:keyword>one</meta:keyword><meta:keyword>two</meta:keyword><meta:creation-date>2018-03-04T05:06:07</meta:creation-date><dc:date>2021-01-01T00:00:00</dc:date><dc:description>odf comment</dc:description><meta:user-defined meta:name="Secret">hunter2</meta:user-defined><meta:document-statistic meta:page-count="3"/></office:meta></office:document-meta>"#;

    fn odt_fixture() -> Vec<u8> {
        zip_of(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text", false),
            ("content.xml", b"<office:document-content/>", true),
            ("meta.xml", META_XML, true),
            (
                "META-INF/manifest.xml",
                br#"<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/></manifest:manifest>"#,
                true,
            ),
        ])
    }

    #[test]
    fn odf_read_edit_strip() {
        let data = odt_fixture();
        assert_eq!(detect_zip_doc(&data), Some(TagFormat::Odf));
        let tags = read_zip_doc_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("ODF Title"));
        assert_eq!(tags.get(TagField::Artist), Some("ODF Author"));
        assert_eq!(tags.get(TagField::Genre), Some("one"));
        assert_eq!(tags.get(TagField::Year), Some("2018"));

        // Setting Genre writes the first keyword, keeps the
        // second; removing Genre drops both.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Genre, "zero")]).unwrap();
        let meta = String::from_utf8(entry_bytes(&edited, "meta.xml")).unwrap();
        assert!(meta.contains(">zero<") && meta.contains(">two<"), "{meta}");
        let edited = edit_zip_doc(&data, &[TagEdit::remove(TagField::Genre)]).unwrap();
        let meta = String::from_utf8(entry_bytes(&edited, "meta.xml")).unwrap();
        assert!(!meta.contains("keyword"), "{meta}");
        // mimetype stays first and stored.
        let entries = list_zip(&edited).unwrap();
        assert_eq!(entries[0].name, "mimetype");
        assert_eq!(entries[0].method, 0);
        assert_eq!(entries[0].local_header_offset, 0);

        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let meta = String::from_utf8(entry_bytes(&stripped, "meta.xml")).unwrap();
        assert!(!meta.contains("hunter2"), "{meta}");
        assert!(!meta.contains("First Author"), "{meta}");
        assert!(!meta.contains("LibreOffice"), "{meta}");
        // Document statistics are structural, kept.
        assert!(meta.contains("document-statistic"), "{meta}");
        assert!(read_zip_doc_tags(&stripped).unwrap().fields.is_empty());
    }

    #[test]
    fn odf_create_missing_meta() {
        let data = zip_of(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text", false),
            ("content.xml", b"<office:document-content/>", true),
            (
                "META-INF/manifest.xml",
                br#"<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/></manifest:manifest>"#,
                true,
            ),
        ]);
        assert_eq!(detect_zip_doc(&data), Some(TagFormat::Odf));
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Made")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Made")
        );
        let manifest = String::from_utf8(entry_bytes(&edited, "META-INF/manifest.xml")).unwrap();
        assert!(manifest.contains("full-path=\"meta.xml\""), "{manifest}");
    }

    const OPF: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" unique-identifier="BookID" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="BookID">urn:uuid:1234</dc:identifier><dc:title>Book Title</dc:title><dc:language>en</dc:language><dc:creator>First Author</dc:creator><dc:creator>Second Author</dc:creator><dc:subject>Fiction</dc:subject><dc:subject>Classics</dc:subject><dc:contributor>Editor Person</dc:contributor><dc:publisher>Publisher Co</dc:publisher><dc:date>2015-06-07</dc:date><dc:description>book comment</dc:description><meta name="calibre:series" content="My Series"/><meta property="dcterms:modified">2020-01-01T00:00:00Z</meta></metadata><manifest/><spine/></package>"#;

    fn epub_fixture() -> Vec<u8> {
        zip_of(&[
            ("mimetype", b"application/epub+zip", false),
            (
                "META-INF/container.xml",
                br#"<?xml version="1.0"?><container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#,
                true,
            ),
            ("OEBPS/content.opf", OPF, true),
            ("OEBPS/chapter1.xhtml", b"<html><body>hi</body></html>", true),
        ])
    }

    #[test]
    fn epub_read_edit_strip() {
        let data = epub_fixture();
        assert_eq!(detect_zip_doc(&data), Some(TagFormat::Epub));
        let tags = read_zip_doc_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Book Title"));
        assert_eq!(tags.get(TagField::Artist), Some("First Author"));
        assert_eq!(tags.get(TagField::Genre), Some("Fiction"));
        assert_eq!(tags.get(TagField::Composer), Some("Editor Person"));
        assert_eq!(tags.get(TagField::Year), Some("2015"));

        // Setting Artist keeps the second creator; removing
        // Artist drops both so it cannot resurrect.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "Lead")]).unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "OEBPS/content.opf")).unwrap();
        assert!(
            opf.contains(">Lead<") && opf.contains("Second Author"),
            "{opf}"
        );
        let edited = edit_zip_doc(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "OEBPS/content.opf")).unwrap();
        assert!(!opf.contains("creator"), "{opf}");
        // Album/Track refuse by name.
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Album, "S")]).is_err());
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Track, "1")]).is_err());
        // Idempotent.
        let edits = [TagEdit::set(TagField::Title, "Retitled")];
        let once = edit_zip_doc(&data, &edits).unwrap();
        assert_eq!(edit_zip_doc(&once, &edits).unwrap(), once);

        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf = String::from_utf8(entry_bytes(&stripped, "OEBPS/content.opf")).unwrap();
        assert!(!opf.contains("Book Title"), "{opf}");
        assert!(opf.contains("<dc:title></dc:title>"), "{opf}");
        assert!(!opf.contains("calibre"), "{opf}");
        assert!(!opf.contains("Publisher Co"), "{opf}");
        // Structural identity stays.
        assert!(opf.contains("urn:uuid:1234"), "{opf}");
        assert!(opf.contains("<dc:language>en</dc:language>"), "{opf}");
        assert!(read_zip_doc_tags(&stripped).unwrap().fields.is_empty());
    }

    #[test]
    fn plain_zip_and_hybrids_not_claimed_or_refused() {
        let plain = zip_of(&[
            ("hello.txt", b"hi", true),
            ("dir/data.bin", &[1, 2, 3], false),
        ]);
        assert_eq!(detect_zip_doc(&plain), None);
        assert!(read_zip_doc_tags(&plain).is_err());

        // OOXML + EPUB markers together: hybrid refuses.
        let hybrid = zip_of(&[
            ("mimetype", b"application/epub+zip", false),
            ("META-INF/container.xml", b"<container/>", true),
            ("docProps/core.xml", CORE_XML, true),
        ]);
        assert!(read_zip_doc_tags(&hybrid).is_err());

        // Wrong mimetype content refuses.
        let wrong = zip_of(&[
            ("mimetype", b"text/plain", false),
            ("meta.xml", META_XML, true),
        ]);
        assert!(read_zip_doc_tags(&wrong).is_err());
    }

    #[test]
    fn hostile_packages_refuse_without_panic() {
        let data = docx_fixture();
        // Truncations at every length: never panic.
        for len in 0..data.len() {
            let _ = read_zip_doc_tags(&data[..len]);
            let _ = detect_zip_doc(&data[..len]);
        }
        // Byte flips across the archive: never panic.
        for at in (0..data.len()).step_by(7) {
            let mut mutated = data.clone();
            mutated[at] ^= 0xFF;
            let _ = read_zip_doc_tags(&mutated);
            let _ = edit_zip_doc(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_zip_doc(
                &mutated,
                StripOptions {
                    exif: false,
                    comments: true,
                    all_tags: true,
                },
                &mut removed,
            );
        }
    }

    #[test]
    fn duplicate_and_encrypted_and_gap_refusals() {
        // Duplicate core.xml: ambiguous, refuse read + edit.
        let dup = zip_of(&[
            ("docProps/core.xml", CORE_XML, true),
            ("docProps/core.xml", CORE_XML, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert!(read_zip_doc_tags(&dup).is_err());
        assert!(edit_zip_doc(&dup, &[TagEdit::set(TagField::Title, "X")]).is_err());

        // Encrypted sibling part: reads work, rewrites refuse.
        let mut secret = raw_part("word/document.xml", b"<w:document/>");
        secret.flags_extra = 0x0001;
        let encrypted = raw_zip(&[raw_part("docProps/core.xml", CORE_XML), secret], b"");
        assert!(read_zip_doc_tags(&encrypted).is_ok());
        assert!(edit_zip_doc(&encrypted, &[TagEdit::set(TagField::Title, "X")]).is_err());

        // Gap between entries: reads work, rewrites refuse.
        let mut gapped = raw_part("word/document.xml", b"<w:document/>");
        gapped.gap_after = 16;
        let gap = raw_zip(&[gapped, raw_part("docProps/core.xml", CORE_XML)], b"");
        assert!(read_zip_doc_tags(&gap).is_ok());
        assert!(edit_zip_doc(&gap, &[TagEdit::set(TagField::Title, "X")]).is_err());
    }

    #[test]
    fn data_descriptor_and_comment_preserved() {
        let mut doc = raw_part(
            "word/document.xml",
            b"<w:document>descriptor body</w:document>",
        );
        doc.descriptor = true;
        let data = raw_zip(
            &[doc, raw_part("docProps/core.xml", CORE_XML)],
            b"archive note",
        );
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Kept")]).unwrap();
        // Descriptor bytes survive verbatim.
        let needle = b"PK\x07\x08";
        assert!(edited.windows(4).any(|w| w == needle));
        assert_eq!(
            entry_bytes(&edited, "word/document.xml"),
            b"<w:document>descriptor body</w:document>"
        );
        // Edit preserves the archive comment; all-tags strip
        // clears it.
        assert!(edited.ends_with(b"archive note"));
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &edited,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        assert!(!stripped.ends_with(b"archive note"));
        assert!(removed.iter().any(|r| r.contains("archive comment")));
    }

    #[test]
    fn zip64_reads_but_refuses_rewrite() {
        let mut writer = ZipWriter::new();
        writer.set_force_zip64(true);
        writer.add_file("docProps/core.xml", CORE_XML, true);
        writer.add_file("word/document.xml", b"<w:document/>", true);
        let data = writer.finish();
        assert_eq!(
            read_zip_doc_tags(&data).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "X")]).is_err());
    }

    #[test]
    fn hostile_xml_refusals() {
        let with_core = |core: Vec<u8>| {
            zip_of(&[
                ("docProps/core.xml", &core, true),
                ("word/document.xml", b"<w:document/>", true),
            ])
        };
        // DOCTYPE / entity expansion surface.
        let doctype = br#"<?xml version="1.0"?><!DOCTYPE cp:coreProperties [<!ENTITY x "boom">]><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>&x;</dc:title></cp:coreProperties>"#.to_vec();
        assert!(read_zip_doc_tags(&with_core(doctype)).is_err());
        // Unknown entity in a field.
        let entity = br#"<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>&nope;</dc:title></cp:coreProperties>"#.to_vec();
        assert!(read_zip_doc_tags(&with_core(entity)).is_err());
        // Deep nesting flood.
        let mut deep = String::from(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\">",
        );
        for _ in 0..200 {
            deep.push_str("<a>");
        }
        for _ in 0..200 {
            deep.push_str("</a>");
        }
        deep.push_str("</cp:coreProperties>");
        assert!(read_zip_doc_tags(&with_core(deep.into_bytes())).is_err());
        // Element flood.
        let mut flood = String::from(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\">",
        );
        for _ in 0..70_000 {
            flood.push_str("<a/>");
        }
        flood.push_str("</cp:coreProperties>");
        assert!(read_zip_doc_tags(&with_core(flood.into_bytes())).is_err());
        // Oversized declared metadata part.
        let mut big = String::from(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>",
        );
        big.push_str(&"a".repeat(5 * 1024 * 1024));
        big.push_str("</dc:title></cp:coreProperties>");
        assert!(read_zip_doc_tags(&with_core(big.into_bytes())).is_err());
        // Mismatched tags / undeclared prefix / wrong root.
        assert!(read_zip_doc_tags(&with_core(
            b"<cp:coreProperties><dc:title>x</cp:coreProperties>".to_vec()
        ))
        .is_err());
        assert!(read_zip_doc_tags(&with_core(br##"<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title>x</dc:title></cp:coreProperties>"##.to_vec())).is_err());
        assert!(read_zip_doc_tags(&with_core(b"<other/>".to_vec())).is_err());
        // CRC corruption in the metadata part.
        let mut corrupt = with_core(CORE_XML.to_vec());
        let at = corrupt.len() / 2;
        corrupt[at] ^= 0xFF;
        let _ = read_zip_doc_tags(&corrupt); // may hit another part; must not panic
    }

    #[test]
    fn utf16_and_prefix_spelling() {
        // UTF-16LE core.xml with a non-canonical dc prefix.
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dublin=\"http://purl.org/dc/elements/1.1/\"><dublin:title>Wide Title</dublin:title></cp:coreProperties>";
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let data = zip_of(&[
            ("docProps/core.xml", &utf16, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert_eq!(
            read_zip_doc_tags(&data).unwrap().get(TagField::Title),
            Some("Wide Title")
        );
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "Narrow"),
                TagEdit::set(TagField::Artist, "Someone"),
            ],
        )
        .unwrap();
        let core = entry_bytes(&edited, "docProps/core.xml");
        let core = String::from_utf8(core).unwrap();
        assert!(core.contains("encoding=\"UTF-8\""), "{core}");
        // Created element reuses the in-scope dublin prefix.
        assert!(
            core.contains("<dublin:creator>Someone</dublin:creator>"),
            "{core}"
        );
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Artist),
            Some("Someone")
        );
        // Second edit byte-stable.
        let again = edit_zip_doc(
            &edited,
            &[
                TagEdit::set(TagField::Title, "Narrow"),
                TagEdit::set(TagField::Artist, "Someone"),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
    }

    #[test]
    fn impossible_year_and_self_closing_root() {
        let data = docx_fixture();
        for bad in ["2024-13-01", "2024-02-30", "2023-02-29", "2024-00-10"] {
            assert!(
                edit_zip_doc(&data, &[TagEdit::set(TagField::Year, bad)]).is_err(),
                "{bad}"
            );
        }
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Year, "2024-02-29")]).is_ok());
        // Self-closing core root with a '>' inside an
        // attribute value: created fields and namespace
        // declarations must land inside the open tag.
        let core = br##"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" note="a>b"/>"##;
        let data = zip_of(&[
            ("docProps/core.xml", core, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Born")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Born")
        );
        let core = String::from_utf8(entry_bytes(&edited, "docProps/core.xml")).unwrap();
        assert!(core.contains("note=\"a>b\""), "{core}");
    }

    #[test]
    fn epub_missing_metadata_element_created() {
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><manifest/><spine/></package>"##;
        let data = zip_of(&[
            ("mimetype", b"application/epub+zip", false),
            (
                "META-INF/container.xml",
                br##"<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="content.opf"/></rootfiles></container>"##,
                true,
            ),
            ("content.opf", opf, true),
        ]);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Inserted")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Inserted")
        );
        // metadata precedes manifest in the package.
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(
            opf.find("metadata").unwrap() < opf.find("manifest").unwrap(),
            "{opf}"
        );
    }

    #[test]
    fn epub_container_path_escape_refused() {
        let data = zip_of(&[
            ("mimetype", b"application/epub+zip", false),
            (
                "META-INF/container.xml",
                br##"<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="../evil.opf"/></rootfiles></container>"##,
                true,
            ),
            ("evil.opf", OPF, true),
        ]);
        assert!(read_zip_doc_tags(&data).is_err());
    }
    #[test]
    fn namespace_scope_long_uris_stay_bounded() {
        // A root scope carrying many long URIs plus
        // thousands of declaring children: scope extension
        // clones Rc pointers, not URI bytes, so this stays
        // linear instead of quadratic in scope size.
        let mut core = String::from(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"",
        );
        for i in 0..60 {
            core.push_str(&format!(" xmlns:p{i}=\"urn:{}{i}\"", "x".repeat(990)));
        }
        core.push_str("><dc:title>Scoped</dc:title>");
        for _ in 0..3_000 {
            core.push_str("<a xmlns:q=\"urn:q\"/>");
        }
        core.push_str("</cp:coreProperties>");
        let data = zip_of(&[
            ("docProps/core.xml", core.as_bytes(), true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert_eq!(
            read_zip_doc_tags(&data).unwrap().get(TagField::Title),
            Some("Scoped")
        );
        // One URI past the cap refuses by name instead of
        // being cloned through every scope.
        let long = format!(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:big=\"urn:{}\"/>",
            "y".repeat(3_000)
        );
        let data = zip_of(&[
            ("docProps/core.xml", long.as_bytes(), true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert!(read_zip_doc_tags(&data).is_err());
    }

    fn epub_with_opf(opf: &[u8]) -> Vec<u8> {
        zip_of(&[
            ("mimetype", b"application/epub+zip", false),
            (
                "META-INF/container.xml",
                br##"<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="content.opf"/></rootfiles></container>"##,
                true,
            ),
            ("content.opf", opf, true),
        ])
    }

    #[test]
    fn epub_un_namespaced_dc_duplicate_does_not_survive() {
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="2.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>Namespaced</dc:title><title xmlns="">Plain Dup</title><dc:creator>First</dc:creator><creator xmlns="">Plain Creator</creator><dc:publisher>Pub</dc:publisher><publisher xmlns="">Plain Pub</publisher></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        // Setting the (single-value) title consolidates both
        // copies; removing the (repeatable) artist drops both.
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "New"),
                TagEdit::remove(TagField::Artist),
            ],
        )
        .unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf.contains("Plain Dup"), "{opf}");
        assert!(!opf.contains("Plain Creator"), "{opf}");
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("New")
        );
        // All-tags strip empties both titles and drops the
        // un-namespaced publisher extra too.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf.contains("Plain"), "{opf}");
        assert!(!opf.contains("Namespaced"), "{opf}");
        assert!(read_zip_doc_tags(&stripped).unwrap().fields.is_empty());
    }

    #[test]
    fn prefix_rebinding_at_metadata_parent_does_not_swallow_edits() {
        // dc is Dublin Core at the root but rebound to an
        // unrelated URI at the metadata parent: inserted
        // fields must not use the shadowed prefix.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" xmlns:dc="http://purl.org/dc/elements/1.1/" unique-identifier="id" version="3.0"><metadata xmlns:dc="urn:evil"><dc:identifier id="id">urn:x</dc:identifier></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "Inserted"),
                TagEdit::set(TagField::Artist, "Someone"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Inserted"));
        assert_eq!(tags.get(TagField::Artist), Some("Someone"));
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf.contains("<dc:title>"), "{opf}");
        // Same shape in OOXML: the core root itself rebinds dc.
        let core = br##"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="urn:evil"/>"##;
        let data = zip_of(&[
            ("docProps/core.xml", core, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Born")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Born")
        );
        // Created EPUB metadata under a root whose default
        // namespace is Dublin Core: the created parent
        // declares the OPF default, so fields need a real
        // prefix, not the bare local name.
        let opf = br##"<?xml version="1.0"?><opf:package xmlns:opf="http://www.idpf.org/2007/opf" xmlns="http://purl.org/dc/elements/1.1/" unique-identifier="id" version="3.0"><opf:manifest/><opf:spine/></opf:package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Shadowed")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Shadowed")
        );
    }

    #[test]
    fn ooxml_case_variant_core_part_is_the_core_part() {
        let data = zip_of(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("word/document.xml", b"<w:document/>", true),
            ("DocProps/Core.XML", CORE_XML, true),
            (
                "DocProps/App.xml",
                br##"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>Acme</Company></Properties>"##,
                true,
            ),
        ]);
        assert_eq!(detect_zip_doc(&data), Some(TagFormat::Ooxml));
        assert_eq!(
            read_zip_doc_tags(&data).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "Variant")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            Some("Variant")
        );
        // Edited in place under its own name; no second,
        // exact-case copy is created beside it.
        let names: Vec<String> = list_zip(&edited)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.iter().any(|n| n == "DocProps/Core.XML"), "{names:?}");
        assert!(!names.iter().any(|n| n == "docProps/core.xml"), "{names:?}");
        // All-tags strip reaches the case-variant side part.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let app = String::from_utf8(entry_bytes(&stripped, "DocProps/App.xml")).unwrap();
        assert!(!app.contains("Acme"), "{app}");
        assert!(read_zip_doc_tags(&stripped).unwrap().fields.is_empty());
        // Exact plus case-variant copies are duplicates:
        // read, edit and strip all refuse.
        let dup = zip_of(&[
            ("docProps/core.xml", CORE_XML, true),
            ("DOCPROPS/CORE.XML", CORE_XML, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert!(read_zip_doc_tags(&dup).is_err());
        assert!(edit_zip_doc(&dup, &[TagEdit::set(TagField::Title, "X")]).is_err());
        let mut removed = Vec::new();
        assert!(strip_zip_doc(
            &dup,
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
    fn year_splice_never_manufactures_impossible_dates() {
        let with_created = |created: &str| {
            let core = format!(
                "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\"><dc:title>T</dc:title><dcterms:created>{created}</dcterms:created></cp:coreProperties>"
            );
            zip_of(&[
                ("docProps/core.xml", core.as_bytes(), true),
                ("word/document.xml", b"<w:document/>", true),
            ])
        };
        let core_text =
            |data: &[u8]| String::from_utf8(entry_bytes(data, "docProps/core.xml")).unwrap();
        // Feb 29 spliced into a non-leap year clamps.
        let data = with_created("2020-02-29T07:08:09Z");
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Year, "2023")]).unwrap();
        assert!(core_text(&edited).contains("2023-02-28T07:08:09Z"));
        // Month-only edit onto a 31st clamps to the month.
        let data = with_created("2020-01-31T00:00:00Z");
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Year, "2024-02")]).unwrap();
        assert!(core_text(&edited).contains("2024-02-29T00:00:00Z"));
        // Impossible or non-ISO stored values are replaced
        // fresh, never spliced, and read as no year.
        for stored in [
            "2019-13-40T00:00:00Z",
            "2019-02-30",
            "2019-05-06T99:99:99Z",
            "2019-05-06 07:08:09",
            "2019/05/06",
            "20190506",
        ] {
            let data = with_created(stored);
            assert_eq!(
                read_zip_doc_tags(&data).unwrap().get(TagField::Year),
                None,
                "{stored}"
            );
            let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Year, "2024")]).unwrap();
            assert!(
                core_text(&edited).contains("2024-01-01T00:00:00Z"),
                "{stored}: {}",
                core_text(&edited)
            );
        }
        // Loose edit shapes refuse instead of being stored.
        let data = with_created("2020-01-01T00:00:00Z");
        for bad in [
            "99",
            "10000",
            "+2024",
            "0000",
            "2024-2-05",
            "2024-02-5",
            "2024-2",
        ] {
            assert!(
                edit_zip_doc(&data, &[TagEdit::set(TagField::Year, bad)]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn epub_attribute_carried_values_are_scrubbed() {
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" xmlns:opf="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title id="t1" opf:file-as="Sorted Title">Old Title</dc:title><meta refines="#t1" property="file-as">Sorted Title</meta><dc:creator id="c1" opf:file-as="Author, Old" opf:role="aut">Old Author</dc:creator><meta refines="#c1" property="file-as">Author, Old</meta><meta refines="#c1" property="alternate-script" xml:lang="ja">Old Script</meta><meta refines="#c1" property="role" scheme="marc:relators">aut</meta><meta name="author" content="Old Author"/><dc:subject opf:authority="BISAC" opf:term="FIC000000">Fiction</dc:subject></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        // Setting the artist drops its file-as attribute,
        // refining file-as/alternate-script meta and the
        // HTML-style author meta; the role refinement (not
        // a value) stays.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "New Author")]).unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf.contains("Old Author"), "{opf}");
        assert!(!opf.contains("Author, Old"), "{opf}");
        assert!(!opf.contains("Old Script"), "{opf}");
        assert!(opf.contains("property=\"role\""), "{opf}");
        assert!(opf.contains("opf:role=\"aut\""), "{opf}");
        // Removing the artist drops every refinement of it.
        let edited = edit_zip_doc(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf.contains("#c1"), "{opf}");
        assert!(!opf.contains("Old Author"), "{opf}");
        // All-tags strip empties the title and its carriers,
        // and drops subject authority/term with the subject.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf.contains("Sorted Title"), "{opf}");
        assert!(!opf.contains("Old Title"), "{opf}");
        assert!(!opf.contains("FIC000000"), "{opf}");
        assert!(!opf.contains("Old Author"), "{opf}");
        // A self-closing creator expands without file-as.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" xmlns:opf="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>T</dc:title><dc:creator id="c1" opf:file-as="Author, Old"/></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "New")]).unwrap();
        let opf = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf.contains("Author, Old"), "{opf}");
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Artist),
            Some("New")
        );
    }

    #[test]
    fn self_closing_metadata_parent_keeps_every_inserted_field() {
        // EPUB: self-closing metadata, four inserted fields.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"/><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "T"),
                TagEdit::set(TagField::Artist, "A"),
                TagEdit::set(TagField::Genre, "G"),
                TagEdit::set(TagField::Comment, "C"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Artist), Some("A"));
        assert_eq!(tags.get(TagField::Genre), Some("G"));
        assert_eq!(tags.get(TagField::Comment), Some("C"));
        // ODF: self-closing office:meta.
        let meta = br##"<?xml version="1.0"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta/></office:document-meta>"##;
        let data = zip_of(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                false,
            ),
            ("meta.xml", meta, true),
        ]);
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "T"),
                TagEdit::set(TagField::Artist, "A"),
                TagEdit::set(TagField::Genre, "G"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Artist), Some("A"));
        assert_eq!(tags.get(TagField::Genre), Some("G"));
        // OOXML: self-closing core root, fields across two
        // namespaces (dc declared on the root by the edit).
        let core = br##"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"/>"##;
        let data = zip_of(&[
            ("docProps/core.xml", core, true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "T"),
                TagEdit::set(TagField::Artist, "A"),
                TagEdit::set(TagField::Genre, "G"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Artist), Some("A"));
        assert_eq!(tags.get(TagField::Genre), Some("G"));
    }

    #[test]
    fn ooxml_declared_metadata_part_elsewhere_refuses() {
        const CORE_REL: &str =
            "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
        const CORE_MIME: &str = "application/vnd.openxmlformats-package.core-properties+xml";
        let make = |rels: &str, types: &str, with_core: bool| {
            let rels_xml = format!(
                "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{rels}</Relationships>"
            );
            let types_xml = format!(
                "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">{types}</Types>"
            );
            let mut parts: Vec<(&str, &[u8], bool)> = vec![
                ("[Content_Types].xml", types_xml.as_bytes(), true),
                ("_rels/.rels", rels_xml.as_bytes(), true),
                ("word/document.xml", b"<w:document/>", true),
                ("props/my-core.xml", CORE_XML, true),
            ];
            if with_core {
                parts.push(("docProps/core.xml", CORE_XML, true));
            }
            zip_of(&parts)
        };
        let strip = |data: &[u8]| {
            let mut removed = Vec::new();
            strip_zip_doc(
                data,
                StripOptions {
                    exif: false,
                    comments: false,
                    all_tags: true,
                },
                &mut removed,
            )
        };
        // Relationship + override declare the core part at
        // props/my-core.xml, no docProps/core.xml: read,
        // edit and strip all refuse by name instead of
        // reading empty / creating a second core part /
        // stranding the declared title.
        let data = make(
            &format!(
                "<Relationship Id=\"rId1\" Type=\"{CORE_REL}\" Target=\"props/my-core.xml\"/>"
            ),
            &format!("<Override PartName=\"/props/my-core.xml\" ContentType=\"{CORE_MIME}\"/>"),
            false,
        );
        let err = read_zip_doc_tags(&data).unwrap_err().to_string();
        assert!(err.contains("core-properties"), "{err}");
        assert!(err.contains("props/my-core.xml"), "{err}");
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "New")]).is_err());
        assert!(strip(&data).is_err());
        // Both parts present: the declared copy would still
        // survive an edit of the fixed-name part.
        let data = make(
            &format!(
                "<Relationship Id=\"rId1\" Type=\"{CORE_REL}\" Target=\"props/my-core.xml\"/>"
            ),
            "",
            true,
        );
        assert!(read_zip_doc_tags(&data).is_err());
        assert!(strip(&data).is_err());
        // The app/custom side parts are judged the same
        // way, by relationship or by override alone.
        let data = make(
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"props/my-app.xml\"/>",
            "",
            true,
        );
        let err = strip(&data).unwrap_err().to_string();
        assert!(err.contains("extended-properties"), "{err}");
        let data = make(
            "",
            "<Override PartName=\"/props/my-custom.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.custom-properties+xml\"/>",
            true,
        );
        let err = strip(&data).unwrap_err().to_string();
        assert!(err.contains("custom-properties"), "{err}");
        // An external target is elsewhere even when it
        // spells the canonical name.
        let data = make(
            &format!("<Relationship Id=\"rId1\" Type=\"{CORE_REL}\" Target=\"docProps/core.xml\" TargetMode=\"External\"/>"),
            "",
            true,
        );
        assert!(read_zip_doc_tags(&data).is_err());
        // A content-type Default typing every xml part as
        // core-properties declares metadata everywhere.
        let data = make(
            "",
            &format!("<Default Extension=\"xml\" ContentType=\"{CORE_MIME}\"/>"),
            true,
        );
        assert!(read_zip_doc_tags(&data).is_err());
        // Canonical declarations in their legitimate
        // spellings still read: leading slash, percent
        // encoding, case-variant PartName.
        for target in [
            "/docProps/core.xml",
            "docProps%2Fcore.xml",
            "./docProps/core.xml",
        ] {
            let data = make(
                &format!("<Relationship Id=\"rId1\" Type=\"{CORE_REL}\" Target=\"{target}\"/>"),
                &format!("<Override PartName=\"/DOCPROPS/CORE.XML\" ContentType=\"{CORE_MIME}\"/>"),
                true,
            );
            assert_eq!(
                read_zip_doc_tags(&data).unwrap().get(TagField::Title),
                Some("Old Title"),
                "{target}"
            );
        }
    }

    #[test]
    fn namespace_scope_cap_corner_stays_bounded() {
        // Root scope at 255 declarations plus 60,000
        // declaring siblings (scope 256, inside the element
        // and size caps): retained scope is each element's
        // own declarations chained to its parent, so this
        // completes instead of retaining a 256-pair vector
        // per sibling.
        let mut core = String::from(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"",
        );
        for i in 0..253 {
            core.push_str(&format!(" xmlns:p{i}=\"urn:p{i}\""));
        }
        core.push_str("><dc:title>Corner</dc:title>");
        for _ in 0..60_000 {
            core.push_str("<a xmlns:q=\"urn:q\"/>");
        }
        core.push_str("</cp:coreProperties>");
        let data = zip_of(&[
            ("docProps/core.xml", core.as_bytes(), true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert_eq!(
            read_zip_doc_tags(&data).unwrap().get(TagField::Title),
            Some("Corner")
        );
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "Someone")]).unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Artist),
            Some("Someone")
        );
    }

    #[test]
    fn repeatable_element_floods_stay_linear() {
        // EPUB: 20,000 creators each with a file-as
        // attribute and a refining file-as meta. Scrubbing
        // goes through the once-built carrier index and
        // hash-deduped removals, not a child scan and a
        // replacement scan per hit.
        let mut opf = String::from(
            "<?xml version=\"1.0\"?><package xmlns=\"http://www.idpf.org/2007/opf\" xmlns:opf=\"http://www.idpf.org/2007/opf\" unique-identifier=\"id\" version=\"3.0\"><metadata xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:identifier id=\"id\">urn:x</dc:identifier><dc:title>T</dc:title>",
        );
        for i in 0..20_000 {
            opf.push_str(&format!(
                "<dc:creator id=\"c{i}\" opf:file-as=\"Secret{i}\">Author{i}</dc:creator>"
            ));
        }
        for i in 0..20_000 {
            opf.push_str(&format!(
                "<meta refines=\"#c{i}\" property=\"file-as\">Secret{i}</meta>"
            ));
        }
        opf.push_str("</metadata><manifest/><spine/></package>");
        let data = epub_with_opf(opf.as_bytes());
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf.contains("Secret"), "flood carrier survived strip");
        assert!(!opf.contains("dc:creator"), "flood creator survived strip");
        // ODF: 60,000 keywords removed by one strip.
        let mut meta = String::from(
            "<?xml version=\"1.0\"?><office:document-meta xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" xmlns:meta=\"urn:oasis:names:tc:opendocument:xmlns:meta:1.0\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><office:meta><dc:title>T</dc:title>",
        );
        for _ in 0..60_000 {
            meta.push_str("<meta:keyword>SecretKw</meta:keyword>");
        }
        meta.push_str("</office:meta></office:document-meta>");
        let data = zip_of(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                false,
            ),
            ("meta.xml", meta.as_bytes(), true),
        ]);
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let meta = String::from_utf8(entry_bytes(&stripped, "meta.xml")).unwrap();
        assert!(!meta.contains("SecretKw"), "keyword flood survived strip");
        // OOXML custom.xml: 30,000 properties (60,000
        // elements with their value children) removed by
        // the side-part strip.
        let mut custom = String::from(
            "<?xml version=\"1.0\"?><Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/custom-properties\">",
        );
        for _ in 0..30_000 {
            custom.push_str("<property name=\"k\"><vt:lpwstr xmlns:vt=\"urn:x\">SecretCustom</vt:lpwstr></property>");
        }
        custom.push_str("</Properties>");
        let data = zip_of(&[
            ("docProps/core.xml", CORE_XML, true),
            ("docProps/custom.xml", custom.as_bytes(), true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let custom = String::from_utf8(entry_bytes(&stripped, "docProps/custom.xml")).unwrap();
        assert!(
            !custom.contains("SecretCustom"),
            "custom flood survived strip"
        );
    }

    #[test]
    fn epub_carrier_neighbours_are_judged_together() {
        // Strip extras and mapped fields alike: HTML-style
        // meta duplicates (plain, dc.-prefixed, colon and
        // copyright spellings) and refining authority/term
        // twins are the same carriers as the elements.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" xmlns:opf="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>T</dc:title><dc:creator>Old Author</dc:creator><meta name="dc.creator" content="SecretCreator"/><dc:subject id="s1" opf:authority="BISAC" opf:term="FIC1">Fiction</dc:subject><meta refines="#s1" property="authority">SecretAuthority</meta><meta refines="#s1" property="term">SecretTerm</meta><meta name="subject" content="SecretSubject"/><dc:publisher>Pub</dc:publisher><meta name="publisher" content="SecretPub"/><meta name="dc.publisher" content="SecretPub2"/><dc:rights>Rights</dc:rights><meta name="copyright" content="SecretRights"/><meta name="DC.Rights" content="SecretRights2"/><dc:source>Src</dc:source><meta name="source" content="SecretSource"/><dc:relation>Rel</dc:relation><meta name="dc:relation" content="SecretRelation"/><dc:coverage>Cov</dc:coverage><meta name="coverage" content="SecretCoverage"/><dc:type>Text</dc:type><meta name="dc.type" content="SecretType"/><dc:format>EPUB</dc:format><meta name="format" content="SecretFormat"/></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        // Setting Genre drops the subject attributes and
        // their refining-meta twins together.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Genre, "Poetry")]).unwrap();
        let opf_text = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf_text.contains("SecretAuthority"), "{opf_text}");
        assert!(!opf_text.contains("SecretTerm"), "{opf_text}");
        assert!(!opf_text.contains("FIC1"), "{opf_text}");
        assert!(!opf_text.contains("SecretSubject"), "{opf_text}");
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Genre),
            Some("Poetry")
        );
        // Setting Artist drops the dc.creator HTML meta.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "New")]).unwrap();
        let opf_text = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf_text.contains("SecretCreator"), "{opf_text}");
        // All-tags strip leaves no Secret carrier in any
        // form, extras included.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf_text = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf_text.contains("Secret"), "{opf_text}");
        assert!(read_zip_doc_tags(&stripped).unwrap().fields.is_empty());
        // Extras absent as elements: their HTML meta
        // duplicates still strip.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>T</dc:title><meta name="publisher" content="SecretPub"/><meta name="copyright" content="SecretRights"/><meta name="dc.source" content="SecretSource"/><meta name="relation" content="SecretRelation"/><meta name="coverage" content="SecretCoverage"/><meta name="subject" content="SecretSubject"/></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf_text = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf_text.contains("Secret"), "{opf_text}");
        assert!(
            removed.iter().any(|r| r.contains("meta name/content")),
            "{removed:?}"
        );
    }

    #[test]
    fn batch_targeting_one_element_twice_is_last_wins() {
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>Old</dc:title><dc:creator/></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::set(TagField::Title, "First"),
                TagEdit::remove(TagField::Title),
            ],
        )
        .unwrap();
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Title),
            None
        );
        let edited = edit_zip_doc(
            &data,
            &[
                TagEdit::remove(TagField::Title),
                TagEdit::set(TagField::Title, "Back"),
                TagEdit::set(TagField::Artist, "One"),
                TagEdit::set(TagField::Artist, "Two"),
            ],
        )
        .unwrap();
        let tags = read_zip_doc_tags(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Back"));
        assert_eq!(tags.get(TagField::Artist), Some("Two"));
    }

    #[test]
    fn carrier_index_construction_stays_linear_on_hostile_attributes() {
        assert_eq!(canonical_meta_name("DC:dc.DCTERMS:Creator"), "creator");
        // A meta name repeating the dc. prefix 200,000 times
        // and a refining meta repeating one refines token
        // 100,000 times beside a 100 KiB property value, both
        // inside the part cap: index construction advances
        // slices, classifies the property once and dedupes
        // tokens, so this completes instead of copying /
        // retaining gigabytes.
        let mut opf = String::from(
            "<?xml version=\"1.0\"?><package xmlns=\"http://www.idpf.org/2007/opf\" unique-identifier=\"id\" version=\"3.0\"><metadata xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:identifier id=\"id\">urn:x</dc:identifier><dc:title>T</dc:title><dc:creator id=\"a\">Author</dc:creator><meta name=\"",
        );
        for _ in 0..200_000 {
            opf.push_str("dc.");
        }
        opf.push_str("creator\" content=\"SecretPrefix\"/><meta refines=\"");
        for _ in 0..100_000 {
            opf.push_str("#a ");
        }
        opf.push_str("\" property=\"");
        opf.push_str(&"x".repeat(100_000));
        opf.push_str(":file-as\">SecretRefining</meta></metadata><manifest/><spine/></package>");
        let data = epub_with_opf(opf.as_bytes());
        // Set mode: the long property still classifies as
        // the value-carrying file-as refinement.
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "New")]).unwrap();
        let opf_text = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf_text.contains("Secret"), "hostile carrier survived set");
        // All-tags strip builds the index unconditionally.
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        let opf_text = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(
            !opf_text.contains("Secret"),
            "hostile carrier survived strip"
        );
    }

    #[test]
    fn epub_html_meta_scrubbed_without_field_element() {
        // No dc:creator / dc:description elements: the
        // HTML-style duplicates are still judged on set,
        // remove and the comments-only strip.
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>T</dc:title><meta name="author" content="SecretAuthor"/><meta name="dc.creator" content="SecretCreator"/><meta name="description" content="SecretDescription"/></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        let edited = edit_zip_doc(&data, &[TagEdit::set(TagField::Artist, "New")]).unwrap();
        let opf_text = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf_text.contains("SecretAuthor"), "{opf_text}");
        assert!(!opf_text.contains("SecretCreator"), "{opf_text}");
        assert_eq!(
            read_zip_doc_tags(&edited).unwrap().get(TagField::Artist),
            Some("New")
        );
        let edited = edit_zip_doc(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        let opf_text = String::from_utf8(entry_bytes(&edited, "content.opf")).unwrap();
        assert!(!opf_text.contains("SecretAuthor"), "{opf_text}");
        assert!(!opf_text.contains("SecretCreator"), "{opf_text}");
        let mut removed = Vec::new();
        let stripped = strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        let opf_text = String::from_utf8(entry_bytes(&stripped, "content.opf")).unwrap();
        assert!(!opf_text.contains("SecretDescription"), "{opf_text}");
        assert!(
            removed.iter().any(|r| r.contains("description/comment")),
            "{removed:?}"
        );
    }

    #[test]
    fn duplicate_metadata_parent_refuses() {
        // A second office:meta / metadata parent would keep
        // its fields past a reported edit/strip of the
        // first, so read/edit/strip all refuse by name.
        let meta = br##"<?xml version="1.0"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:title>First</dc:title></office:meta><office:meta><dc:title>SecretSecond</dc:title></office:meta></office:document-meta>"##;
        let data = zip_of(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                false,
            ),
            ("meta.xml", meta, true),
        ]);
        assert!(read_zip_doc_tags(&data).is_err());
        assert!(edit_zip_doc(&data, &[TagEdit::set(TagField::Title, "New")]).is_err());
        let mut removed = Vec::new();
        assert!(strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .is_err());
        let opf = br##"<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>First</dc:title></metadata><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>SecretSecond</dc:creator></metadata><manifest/><spine/></package>"##;
        let data = epub_with_opf(opf);
        assert!(read_zip_doc_tags(&data).is_err());
        assert!(edit_zip_doc(&data, &[TagEdit::remove(TagField::Artist)]).is_err());
        let mut removed = Vec::new();
        assert!(strip_zip_doc(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .is_err());
    }
}
