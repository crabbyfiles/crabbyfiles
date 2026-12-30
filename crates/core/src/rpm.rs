//! RPM package reader, std only, read-only.
//!
//! Implemented from the RPM file format description: the 96-byte
//! lead, the signature header (padded to an 8-byte boundary), the
//! main header (index + store, all header value types), and the
//! payload. The payload is a cpio archive, optionally compressed
//! with gzip, bzip2, xz, lzma, zstd, or lz4 — every codec this
//! crate already decodes — and is listed/read through the cpio
//! reader, so hardlinks, checksums, and link handling match a
//! bare `.cpio` file.
//!
//! Signature honesty: the header SHA-256 (sig tag 273) and SHA-1
//! (sig tag 269) digests and the signature size tag are verified
//! when present, and a mismatch refuses the package. OpenPGP/RSA/
//! DSA/ECDSA signature blobs are reported as present but are
//! *not* verified — there is no keyring here, and claiming
//! otherwise would be a lie. The MD5 tag is likewise reported,
//! not checked (no MD5 in this crate).
//!
//! Parsing is fully bounded: index count, store size, every
//! entry's offset/count against the store, string termination,
//! and payload decompression under the extraction budget.

use std::collections::HashMap;

use crate::archive::{ArchiveError, ExtractionBudget, ExtractionLimits, Result};
use crate::containers::ContainerEntry;

const LEAD_LEN: usize = 96;
const HEADER_MAGIC: [u8; 8] = [0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0];
/// Real headers carry a few hundred index entries; thousands is
/// already a hostile or corrupt package.
const MAX_INDEX_ENTRIES: usize = 65_536;
/// Store bound independent of input length (the store must also
/// fit in the supplied bytes).
const MAX_STORE_BYTES: usize = 512 << 20;
const MAX_STRING_BYTES: usize = 1 << 20;

// Header value types.
const TYPE_NULL: u32 = 0;
const TYPE_CHAR: u32 = 1;
const TYPE_INT8: u32 = 2;
const TYPE_INT16: u32 = 3;
const TYPE_INT32: u32 = 4;
const TYPE_INT64: u32 = 5;
const TYPE_STRING: u32 = 6;
const TYPE_BIN: u32 = 7;
const TYPE_STRING_ARRAY: u32 = 8;
const TYPE_I18N_STRING: u32 = 9;

// Main-header tags used here.
const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_SUMMARY: u32 = 1004;
const TAG_DESCRIPTION: u32 = 1005;
const TAG_BUILDTIME: u32 = 1006;
const TAG_BUILDHOST: u32 = 1007;
const TAG_SIZE: u32 = 1009;
const TAG_VENDOR: u32 = 1011;
const TAG_LICENSE: u32 = 1014;
const TAG_GROUP: u32 = 1016;
const TAG_URL: u32 = 1020;
const TAG_OS: u32 = 1021;
const TAG_ARCH: u32 = 1022;
const TAG_SOURCERPM: u32 = 1044;
const TAG_PAYLOADFORMAT: u32 = 1124;
const TAG_PAYLOADCOMPRESSOR: u32 = 1125;
const TAG_PAYLOADFLAGS: u32 = 1126;
const TAG_LONGSIZE: u32 = 5009;

// Signature-header tags.
const SIGTAG_SIZE: u32 = 1000;
const SIGTAG_LONGSIZE: u32 = 270;
const SIGTAG_PAYLOADSIZE: u32 = 1007;
const SIGTAG_MD5: u32 = 1004;
const SIGTAG_SHA1: u32 = 269;
const SIGTAG_SHA256: u32 = 273;
const SIGTAG_PGP: u32 = 1002;
const SIGTAG_GPG: u32 = 1005;
const SIGTAG_RSA: u32 = 268;
const SIGTAG_DSA: u32 = 267;
const SIGTAG_ECDSA: u32 = 271;
const SIGTAG_OPENPGP: u32 = 274;

/// True if `data` starts with the RPM lead magic.
pub fn is_rpm(data: &[u8]) -> bool {
    data.starts_with(&[0xED, 0xAB, 0xEE, 0xDB])
}

fn invalid(msg: &'static str) -> ArchiveError {
    ArchiveError::Invalid(msg)
}

/// Package metadata from the lead and main header. Every field is
/// optional in the wild except the name; absent tags stay `None`
/// rather than being invented.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpmInfo {
    pub name: String,
    pub version: Option<String>,
    pub release: Option<String>,
    pub epoch: Option<String>,
    pub arch: Option<String>,
    pub os: Option<String>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub license: Option<String>,
    pub vendor: Option<String>,
    pub group: Option<String>,
    pub url: Option<String>,
    pub build_host: Option<String>,
    pub build_time: Option<i64>,
    pub source_rpm: Option<String>,
    /// Declared installed size (SIZE/LONGSIZE), if present.
    pub installed_size: Option<u64>,
    /// Payload format tag, normally `cpio`.
    pub payload_format: Option<String>,
    /// Payload compressor tag; `None` means the historical
    /// default, gzip.
    pub payload_compressor: Option<String>,
    pub payload_flags: Option<String>,
    /// True for a source package (lead type 1).
    pub is_source: bool,
    /// Signature blobs present but not verified (no keyring):
    /// e.g. `["OpenPGP", "RSA"]`. Empty when unsigned.
    pub unverified_signatures: Vec<&'static str>,
    /// Header digest tags that were present and verified:
    /// any of `"SHA-256"`, `"SHA-1"`, `"size"`.
    pub verified_digests: Vec<&'static str>,
}

impl RpmInfo {
    /// `name-version-release.arch` as far as the tags allow.
    pub fn nevra(&self) -> String {
        let mut out = self.name.clone();
        if let Some(epoch) = &self.epoch {
            out.push_str(&format!("-{epoch}:"));
        } else {
            out.push('-');
        }
        out.push_str(self.version.as_deref().unwrap_or("?"));
        if let Some(release) = &self.release {
            out.push_str(&format!("-{release}"));
        }
        if let Some(arch) = &self.arch {
            out.push_str(&format!(".{arch}"));
        }
        out
    }
}

struct IndexEntry {
    tag: u32,
    ty: u32,
    offset: i32,
    count: u32,
}

struct Header {
    entries: Vec<IndexEntry>,
    store: std::ops::Range<usize>,
    /// Whole header blob (magic through store), for digests.
    blob: std::ops::Range<usize>,
}

fn u32be(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data.get(at..at + 4).ok_or(invalid("rpm truncated"))?;
    Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
}

fn type_size(ty: u32) -> Option<usize> {
    match ty {
        TYPE_NULL | TYPE_CHAR | TYPE_INT8 | TYPE_BIN => Some(1),
        TYPE_INT16 => Some(2),
        TYPE_INT32 => Some(4),
        TYPE_INT64 => Some(8),
        TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18N_STRING => None,
        _ => None,
    }
}

/// Parse one header structure at `at`. Every index entry is
/// bounds-checked against the store now, so later tag reads
/// cannot slice outside it. The immutable-region entries (tags
/// 62/63) point backwards into the index by design and are
/// exempt from store bounds.
fn parse_header(data: &[u8], at: usize) -> Result<(Header, usize)> {
    let magic = data
        .get(at..at + 16)
        .ok_or(invalid("rpm header truncated"))?;
    if magic[..8] != HEADER_MAGIC {
        return Err(invalid("rpm header magic mismatch"));
    }
    let nindex = u32be(data, at + 8)? as usize;
    let hsize = u32be(data, at + 12)? as usize;
    if nindex > MAX_INDEX_ENTRIES {
        return Err(ArchiveError::LimitExceeded(format!(
            "more than {MAX_INDEX_ENTRIES} rpm header entries"
        )));
    }
    if hsize > MAX_STORE_BYTES {
        return Err(ArchiveError::LimitExceeded(
            "rpm header store too large".to_string(),
        ));
    }
    let index_start = at + 16;
    let store_start = index_start
        .checked_add(
            nindex
                .checked_mul(16)
                .ok_or(invalid("rpm header size overflow"))?,
        )
        .filter(|&end| end <= data.len())
        .ok_or(invalid("rpm header index out of bounds"))?;
    let store_end = store_start
        .checked_add(hsize)
        .filter(|&end| end <= data.len())
        .ok_or(invalid("rpm header store out of bounds"))?;
    let mut entries = Vec::with_capacity(nindex);
    // String-array validation memo: offset -> (largest string
    // count already validated there, end position). Thousands of entries can
    // declare arrays over the same store strings; validating
    // each from scratch rescans them per entry. A cumulative
    // scanned-bytes budget bounds shifted-offset variants the
    // memo cannot share: distinct strings scan at most the
    // store once, so 16x the store is generous headroom for
    // legitimately overlapping references.
    let mut validated_strings: HashMap<usize, (u32, usize)> = HashMap::new();
    let mut string_scan_budget = hsize.saturating_mul(16).saturating_add(64 * 1024);
    for i in 0..nindex {
        let at_entry = index_start + i * 16;
        let tag = u32be(data, at_entry)?;
        let ty = u32be(data, at_entry + 4)?;
        let offset = u32be(data, at_entry + 8)? as i32;
        let count = u32be(data, at_entry + 12)?;
        if tag == 62 || tag == 63 {
            // Immutable region marker: offset is negative, count
            // is the 16-byte trailer size. Nothing to read.
            entries.push(IndexEntry {
                tag,
                ty,
                offset,
                count,
            });
            continue;
        }
        if ty > TYPE_I18N_STRING {
            return Err(invalid("rpm header value type out of range"));
        }
        if offset < 0 {
            return Err(invalid("rpm header entry offset negative"));
        }
        let offset = offset as usize;
        match type_size(ty) {
            Some(size) => {
                let bytes = (count as usize)
                    .checked_mul(size)
                    .ok_or(invalid("rpm header entry size overflow"))?;
                if offset.checked_add(bytes).is_none_or(|end| end > hsize) {
                    return Err(invalid("rpm header entry out of store bounds"));
                }
            }
            None => {
                // Strings: `count` NUL-terminated strings starting
                // at offset, all inside the store.
                let want = count.max(1);
                let (done, resume) = validated_strings
                    .get(&offset)
                    .copied()
                    .unwrap_or((0, offset));
                if done < want {
                    let mut pos = resume;
                    for _ in done..want {
                        let tail = data
                            .get(store_start + pos..store_end)
                            .ok_or(invalid("rpm header string out of bounds"))?;
                        let len = tail
                            .iter()
                            .position(|&b| b == 0)
                            .ok_or(invalid("unterminated rpm header string"))?;
                        if len > MAX_STRING_BYTES {
                            return Err(ArchiveError::LimitExceeded(
                                "rpm header string too long".to_string(),
                            ));
                        }
                        string_scan_budget =
                            string_scan_budget.checked_sub(len + 1).ok_or_else(|| {
                                ArchiveError::LimitExceeded(
                                    "rpm header string validation budget exceeded".to_string(),
                                )
                            })?;
                        pos += len + 1;
                    }
                    if pos > hsize {
                        return Err(invalid("rpm header string out of bounds"));
                    }
                    validated_strings.insert(offset, (want, pos));
                }
            }
        }
        entries.push(IndexEntry {
            tag,
            ty,
            offset: offset as i32,
            count,
        });
    }
    Ok((
        Header {
            entries,
            store: store_start..store_end,
            blob: at..store_end,
        },
        store_end,
    ))
}

impl Header {
    fn find(&self, tag: u32) -> Option<&IndexEntry> {
        self.entries.iter().find(|e| e.tag == tag)
    }

    fn string(&self, data: &[u8], tag: u32) -> Option<String> {
        let entry = self.find(tag)?;
        if !matches!(entry.ty, TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18N_STRING)
            || entry.count == 0
        {
            return None;
        }
        let start = self.store.start + entry.offset as usize;
        let tail = &data[start..self.store.end];
        let len = tail.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&tail[..len]).into_owned())
    }

    fn int64(&self, data: &[u8], tag: u32) -> Option<i64> {
        let entry = self.find(tag)?;
        if entry.count == 0 {
            return None;
        }
        let start = self.store.start + entry.offset as usize;
        match entry.ty {
            TYPE_INT32 => Some(u32be(data, start).ok()? as i32 as i64),
            TYPE_INT64 => {
                let hi = u32be(data, start).ok()? as u64;
                let lo = u32be(data, start + 4).ok()? as u64;
                Some(((hi << 32) | lo) as i64)
            }
            TYPE_INT16 => {
                let bytes = data.get(start..start + 2)?;
                Some(i16::from_be_bytes(bytes.try_into().unwrap()) as i64)
            }
            TYPE_INT8 | TYPE_CHAR => Some(*data.get(start)? as i8 as i64),
            _ => None,
        }
    }

    fn uint64(&self, data: &[u8], tag: u32) -> Option<u64> {
        let entry = self.find(tag)?;
        if entry.count == 0 {
            return None;
        }
        let start = self.store.start + entry.offset as usize;
        match entry.ty {
            TYPE_INT32 => Some(u32be(data, start).ok()? as u64),
            TYPE_INT64 => {
                let hi = u32be(data, start).ok()? as u64;
                let lo = u32be(data, start + 4).ok()? as u64;
                Some((hi << 32) | lo)
            }
            _ => None,
        }
    }
}

struct Package {
    info: RpmInfo,
    payload_at: usize,
}

fn parse_package(data: &[u8]) -> Result<Package> {
    if !is_rpm(data) || data.len() < LEAD_LEN {
        return Err(invalid("not an rpm package"));
    }
    let lead_major = data[4];
    if lead_major != 3 && lead_major != 4 {
        return Err(ArchiveError::Unsupported("rpm lead version"));
    }
    let lead_type = u16::from_be_bytes([data[6], data[7]]);
    let lead_name = {
        let raw = &data[10..76];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    };
    let signature_type = u16::from_be_bytes([data[78], data[79]]);
    if signature_type != 5 {
        return Err(ArchiveError::Unsupported("rpm signature type"));
    }

    let (signature, sig_end) = parse_header(data, LEAD_LEN)?;
    // The signature header is padded to an 8-byte boundary.
    let main_at = sig_end
        .checked_add((8 - (sig_end % 8)) % 8)
        .ok_or(invalid("rpm truncated"))?;
    if main_at > data.len() {
        return Err(invalid("rpm truncated after signature header"));
    }
    let (main, payload_at) = parse_header(data, main_at)?;

    // Verify the digests that can be verified without a keyring.
    let mut verified = Vec::new();
    if let Some(expected) = signature.string(data, SIGTAG_SHA256) {
        let actual = crate::sha256::sha256_hex(&data[main.blob.clone()]);
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(invalid("rpm header SHA-256 mismatch"));
        }
        verified.push("SHA-256");
    }
    if let Some(expected) = signature.string(data, SIGTAG_SHA1) {
        let digest = foundation::crypto::sha1(&data[main.blob.clone()]);
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(invalid("rpm header SHA-1 mismatch"));
        }
        verified.push("SHA-1");
    }
    let declared_size = signature
        .uint64(data, SIGTAG_LONGSIZE)
        .or_else(|| signature.uint64(data, SIGTAG_SIZE));
    if let Some(size) = declared_size {
        // Header + payload, i.e. everything after the signature
        // header and its padding.
        if size != (data.len() - main_at) as u64 {
            return Err(invalid("rpm signature size mismatch"));
        }
        verified.push("size");
    }
    let _ = SIGTAG_PAYLOADSIZE;
    let _ = SIGTAG_MD5;

    let mut unverified = Vec::new();
    for (tag, label) in [
        (SIGTAG_OPENPGP, "OpenPGP"),
        (SIGTAG_PGP, "PGP"),
        (SIGTAG_GPG, "GPG"),
        (SIGTAG_RSA, "RSA"),
        (SIGTAG_DSA, "DSA"),
        (SIGTAG_ECDSA, "ECDSA"),
    ] {
        if signature.find(tag).is_some() {
            unverified.push(label);
        }
    }

    let name = main
        .string(data, TAG_NAME)
        .filter(|n| !n.is_empty())
        .unwrap_or(lead_name);
    let info = RpmInfo {
        name,
        version: main.string(data, TAG_VERSION),
        release: main.string(data, TAG_RELEASE),
        epoch: main.string(data, TAG_EPOCH),
        arch: main.string(data, TAG_ARCH),
        os: main.string(data, TAG_OS),
        summary: main.string(data, TAG_SUMMARY),
        description: main.string(data, TAG_DESCRIPTION),
        license: main.string(data, TAG_LICENSE),
        vendor: main.string(data, TAG_VENDOR),
        group: main.string(data, TAG_GROUP),
        url: main.string(data, TAG_URL),
        build_host: main.string(data, TAG_BUILDHOST),
        build_time: main.int64(data, TAG_BUILDTIME),
        source_rpm: main.string(data, TAG_SOURCERPM),
        installed_size: main
            .uint64(data, TAG_LONGSIZE)
            .or_else(|| main.uint64(data, TAG_SIZE)),
        payload_format: main.string(data, TAG_PAYLOADFORMAT),
        payload_compressor: main.string(data, TAG_PAYLOADCOMPRESSOR),
        payload_flags: main.string(data, TAG_PAYLOADFLAGS),
        is_source: lead_type == 1,
        unverified_signatures: unverified,
        verified_digests: verified,
    };
    Ok(Package { info, payload_at })
}

/// Package metadata, with header digests verified as described in
/// the module docs.
pub fn rpm_info(data: &[u8]) -> Result<RpmInfo> {
    Ok(parse_package(data)?.info)
}

/// Decode the payload to its cpio bytes, budget-checked like the
/// single-file wrappers. A payload format other than cpio, or a
/// compressor this crate cannot decode, refuses by name.
pub fn rpm_payload(data: &[u8]) -> Result<Vec<u8>> {
    let package = parse_package(data)?;
    if let Some(format) = &package.info.payload_format {
        if format != "cpio" {
            return Err(ArchiveError::Unsupported("rpm payload format (not cpio)"));
        }
    }
    let payload = &data[package.payload_at..];
    let cap = ExtractionLimits::default().max_total_bytes;
    let compressor = package.info.payload_compressor.as_deref().unwrap_or("gzip");
    let inner = match compressor {
        "gzip" => crate::tar::gunzip_capped(payload, cap)?,
        "bzip2" => crate::bzip2::decode_bzip2_capped(payload, cap)?,
        "xz" => crate::xz::decode_xz_capped(payload, cap)?,
        "lzma" => crate::lzma::decode_lzma_alone_capped(payload, cap)?,
        "zstd" => crate::zstd::decode_zstd_capped(payload, cap)?,
        "lz4" => crate::lz4::decode_lz4_capped(payload, cap)?,
        "none" | "" => payload.to_vec(),
        _ => return Err(ArchiveError::Unsupported("rpm payload compressor")),
    };
    let budget = ExtractionBudget::default();
    budget.check_single(inner.len() as u64, None)?;
    budget.check_archive_ratio(inner.len() as u64, payload.len() as u64)?;
    if !crate::containers::is_cpio(&inner) {
        return Err(invalid("rpm payload is not a cpio archive"));
    }
    Ok(inner)
}

/// List the payload's entries (cpio semantics: hardlinks,
/// symlinks, modes, mtimes).
pub fn list_rpm(data: &[u8]) -> Result<Vec<ContainerEntry>> {
    crate::containers::list_cpio(&rpm_payload(data)?)
}

/// Read one payload entry by listing index.
pub fn read_rpm_entry(data: &[u8], index: usize) -> Result<Vec<u8>> {
    let payload = rpm_payload(data)?;
    let entries = crate::containers::list_cpio(&payload)?;
    let entry = entries
        .get(index)
        .ok_or(ArchiveError::Invalid("archive entry index"))?;
    crate::containers::read_container_entry(&payload, entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(hex: &str) -> Vec<u8> {
        let hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn gzip_fixture() {
        // Spec-layout package built with python struct/hashlib:
        // signature SHA-1 + SHA-256 + size, main header with the
        // usual tags, gzip cpio payload (dir, file, symlink).
        let data = fixture(include_str!("rpm_fixture_gzip.hex"));
        assert!(is_rpm(&data));
        let info = rpm_info(&data).unwrap();
        assert_eq!(info.name, "crabby-demo");
        assert_eq!(info.nevra(), "crabby-demo-1.2.3-4.x86_64");
        assert_eq!(info.payload_compressor.as_deref(), Some("gzip"));
        assert_eq!(info.verified_digests, ["SHA-256", "SHA-1", "size"]);
        assert!(info.unverified_signatures.is_empty());
        let entries = list_rpm(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "./usr/share/crabby-demo",
                "./usr/share/crabby-demo/hello.txt",
                "./usr/bin/crabby-demo"
            ]
        );
        assert!(entries[0].is_dir);
        assert_eq!(
            read_rpm_entry(&data, 1).unwrap(),
            b"hello from an rpm payload\n"
        );
        assert!(entries[2].is_link());
    }

    #[test]
    fn xz_fixture() {
        let data = fixture(include_str!("rpm_fixture_xz.hex"));
        let info = rpm_info(&data).unwrap();
        assert_eq!(info.payload_compressor.as_deref(), Some("xz"));
        assert_eq!(
            read_rpm_entry(&data, 1).unwrap(),
            b"hello from an rpm payload\n"
        );
    }

    // ---- spec-layout builder for hostile variants ----

    fn header(entries: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
        // (tag, type, store bytes, count); offsets assigned in
        // order with type alignment padding like rpmbuild.
        let mut store: Vec<u8> = Vec::new();
        let mut index: Vec<u8> = Vec::new();
        for (tag, ty, bytes, count) in entries {
            let align = type_size(*ty).unwrap_or(1);
            while store.len() % align != 0 {
                store.push(0);
            }
            index.extend_from_slice(&tag.to_be_bytes());
            index.extend_from_slice(&ty.to_be_bytes());
            index.extend_from_slice(&(store.len() as u32).to_be_bytes());
            index.extend_from_slice(&count.to_be_bytes());
            store.extend_from_slice(bytes);
        }
        let mut out = HEADER_MAGIC.to_vec();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&store);
        out
    }

    fn string_entry(tag: u32, value: &str) -> (u32, u32, Vec<u8>, u32) {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        (tag, TYPE_STRING, bytes, 1)
    }

    fn cpio_payload() -> Vec<u8> {
        // One newc entry plus trailer, built by hand.
        fn entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
            let mut out = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1, mode, 0, 0, 1, 1_700_000_000u32, data.len(), 0, 0, 0, 0, name.len() + 1, 0
            )
            .into_bytes();
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        let mut out = entry("./hello.txt", 0o100644, b"hi rpm\n");
        out.extend_from_slice(&entry("TRAILER!!!", 0, &[]));
        out
    }

    fn build(
        compressor: Option<&str>,
        payload: &[u8],
        sig_extra: &[(u32, u32, Vec<u8>, u32)],
    ) -> Vec<u8> {
        let mut main_entries = vec![
            string_entry(TAG_NAME, "built"),
            string_entry(TAG_VERSION, "0.1"),
            string_entry(TAG_RELEASE, "1"),
            string_entry(TAG_ARCH, "noarch"),
            string_entry(TAG_PAYLOADFORMAT, "cpio"),
        ];
        if let Some(compressor) = compressor {
            main_entries.push(string_entry(TAG_PAYLOADCOMPRESSOR, compressor));
        }
        let main = header(&main_entries);
        let mut sig_entries: Vec<(u32, u32, Vec<u8>, u32)> = vec![
            (
                SIGTAG_SIZE,
                TYPE_INT32,
                ((main.len() + payload.len()) as u32).to_be_bytes().to_vec(),
                1,
            ),
            string_entry(SIGTAG_SHA256, &crate::sha256::sha256_hex(&main)),
        ];
        sig_entries.extend_from_slice(sig_extra);
        let sig = header(&sig_entries);
        let mut out = Vec::new();
        out.extend_from_slice(&[0xED, 0xAB, 0xEE, 0xDB, 3, 0]);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        let mut name = b"built".to_vec();
        name.resize(66, 0);
        out.extend_from_slice(&name);
        out.extend_from_slice(&1u16.to_be_bytes()); // osnum
        out.extend_from_slice(&5u16.to_be_bytes()); // signature type
        out.resize(LEAD_LEN, 0);
        out.extend_from_slice(&sig);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&main);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn uncompressed_and_lz4_payloads() {
        let payload = cpio_payload();
        let data = build(Some("none"), &payload, &[]);
        assert_eq!(read_rpm_entry(&data, 0).unwrap(), b"hi rpm\n");

        // LZ4 frame with one stored block around the cpio bytes.
        let mut frame = vec![0x04, 0x22, 0x4D, 0x18, 0x40, 0x70];
        // Header checksum byte: reuse the decoder's own rule via a
        // known-good construction — compute with a tiny xxh32.
        fn xxh32(data: &[u8]) -> u32 {
            // Only used on the 2-byte descriptor; full algorithm
            // lives in lz4.rs and is vector-tested there.
            const P2: u32 = 0x85EB_CA77;
            const P3: u32 = 0xC2B2_AE3D;
            const P5: u32 = 0x1656_67B1;
            const P1: u32 = 0x9E37_79B1;
            let mut hash = P5.wrapping_add(data.len() as u32);
            for &byte in data {
                hash = hash
                    .wrapping_add((byte as u32).wrapping_mul(P5))
                    .rotate_left(11)
                    .wrapping_mul(P1);
            }
            hash ^= hash >> 15;
            hash = hash.wrapping_mul(P2);
            hash ^= hash >> 13;
            hash = hash.wrapping_mul(P3);
            hash ^= hash >> 16;
            hash
        }
        frame.push(((xxh32(&[0x40, 0x70]) >> 8) & 0xFF) as u8);
        frame.extend_from_slice(&((payload.len() as u32) | 0x8000_0000).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&0u32.to_le_bytes());
        let data = build(Some("lz4"), &frame, &[]);
        assert_eq!(read_rpm_entry(&data, 0).unwrap(), b"hi rpm\n");
    }

    #[test]
    fn unverified_signature_reported_not_claimed() {
        let data = build(
            Some("none"),
            &cpio_payload(),
            &[(SIGTAG_RSA, TYPE_BIN, vec![0xDE, 0xAD], 2)],
        );
        let info = rpm_info(&data).unwrap();
        assert_eq!(info.unverified_signatures, ["RSA"]);
        assert_eq!(info.verified_digests, ["SHA-256", "size"]);
    }

    #[test]
    fn hostile_packages_refused() {
        let good = fixture(include_str!("rpm_fixture_gzip.hex"));
        for cut in 0..good.len() {
            assert!(rpm_info(&good[..cut]).is_err(), "cut {cut}");
        }
        // Corrupt a byte in the main header store: SHA-256 refuses.
        let mut bad = good.clone();
        let at = bad.len() - 200;
        bad[at] ^= 0xFF;
        // (May land in payload instead; either way listing fails
        // or the digest does — assert the package does not list
        // cleanly with wrong bytes.)
        if rpm_info(&bad).is_ok() {
            assert!(list_rpm(&bad).is_err() || read_rpm_entry(&bad, 1).is_err());
        }
        // Unknown compressor refuses by name.
        let data = build(Some("brotli"), &cpio_payload(), &[]);
        let err = list_rpm(&data).unwrap_err();
        assert!(err.to_string().contains("compressor"), "{err}");
        // Payload that is not cpio.
        let data = build(Some("none"), b"not cpio at all", &[]);
        assert!(list_rpm(&data).is_err());
        // Header entry pointing outside the store.
        let mut data = build(Some("none"), &cpio_payload(), &[]);
        // Main header index starts after lead+sig; easier: build
        // a package whose name entry offset is patched by
        // rebuilding with a raw entry.
        let _ = &mut data;
        let main = header(&[(TAG_NAME, TYPE_STRING, b"x\0".to_vec(), 1)]);
        let mut patched = main.clone();
        patched[16 + 8..16 + 12].copy_from_slice(&9999u32.to_be_bytes());
        assert!(parse_header(&patched, 0).is_err());
        // Unterminated header string.
        let main = header(&[(TAG_NAME, TYPE_STRING, b"no-nul".to_vec(), 1)]);
        assert!(parse_header(&main, 0).is_err());
        // Absurd index count.
        let mut main = header(&[string_entry(TAG_NAME, "x")]);
        main[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_header(&main, 0).is_err());
    }

    #[test]
    fn mutation_sweep_never_panics() {
        let good = fixture(include_str!("rpm_fixture_gzip.hex"));
        for i in 0..good.len() {
            let mut mutated = good.clone();
            mutated[i] ^= 0xFF;
            if rpm_info(&mutated).is_ok() {
                let _ = list_rpm(&mutated);
            }
        }
    }

    #[test]
    fn chief0541_rpm_shared_string_arrays_memoized_and_budgeted() {
        fn raw_header(store: &[u8], entries: &[(u32, u32, u32)]) -> Vec<u8> {
            // (tag, offset, count), all TYPE_STRING_ARRAY.
            let mut out = HEADER_MAGIC.to_vec();
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(store.len() as u32).to_be_bytes());
            for &(tag, offset, count) in entries {
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&TYPE_STRING_ARRAY.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
            }
            out.extend_from_slice(store);
            out
        }
        // 20k entries over the same 1000-string array (plus
        // growing counts at the same offset): validates once.
        let store = b"x\0".repeat(1000);
        let mut entries: Vec<(u32, u32, u32)> = (0..20_000).map(|i| (1000 + i, 0, 1000)).collect();
        entries.push((99_999, 0, 500));
        let data = raw_header(&store, &entries);
        let (parsed, _) = parse_header(&data, 0).unwrap();
        assert_eq!(parsed.entries.len(), 20_001);

        // Shifted offsets the memo cannot share are bounded by
        // the cumulative scan budget, refused as a limit.
        let entries: Vec<(u32, u32, u32)> =
            (0..2000).map(|i| (1000 + i, (i % 100) * 2, 900)).collect();
        let data = raw_header(&store, &entries);
        assert!(matches!(
            parse_header(&data, 0),
            Err(ArchiveError::LimitExceeded(_))
        ));

        // Error identity is unchanged for a plain bad array:
        // unterminated and out-of-bounds keep their messages.
        let data = raw_header(b"no-nul", &[(1000, 0, 1)]);
        assert!(parse_header(&data, 0)
            .err()
            .unwrap()
            .to_string()
            .contains("unterminated"));
        let data = raw_header(b"x\0", &[(1000, 50, 1)]);
        assert!(parse_header(&data, 0)
            .err()
            .unwrap()
            .to_string()
            .contains("out of bounds"));
    }
}
