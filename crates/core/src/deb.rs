//! Debian package (`.deb`) reader, std only, read-only.
//!
//! A `.deb` is an `ar` archive whose first member is
//! `debian-binary` (format version, `2.0`), followed by a
//! `control.tar.*` member (package metadata: `control`,
//! `md5sums`, `conffiles`, maintainer scripts, ...) and a
//! `data.tar.*` member (the payload file tree). Both tar members
//! may be uncompressed or gzip/bzip2/xz/lzma/zstd compressed —
//! every codec this crate already decodes — and the payload is
//! listed/read/extracted through the tar reader, so sparse files,
//! modes, and mtimes match a bare `.tar`.
//!
//! Honesty rules, mirroring the RPM reader: maintainer scripts
//! are listed by name and *never* executed; `_gpg*` signature
//! members are reported as present but not verified (no keyring
//! here); `md5sums` entries can be verified against the payload
//! on request ([`verify_deb_md5sums`]) — MD5 is a corruption
//! check, not a signature, and is labelled as such. Unknown
//! extra members are reported, not silently dropped, and a
//! second control/data member refuses the package rather than
//! picking one.
//!
//! Parsing is fully bounded: member count, control-tar size,
//! control-file size, field count/length, and payload
//! decompression under the extraction budget. Package, version,
//! and architecture strings are validated against the Debian
//! policy character sets so a hostile control file cannot smuggle
//! terminal escapes or path separators into downstream consumers.

use crate::archive::{ArchiveError, ExtractionBudget, ExtractionLimits, Result};
use crate::containers::{list_ar, read_container_entry, ContainerEntry};
use crate::tar::TarEntry;

/// Real packages have 3 members plus at most a few signature
/// members; dozens is a hostile or corrupt package.
const MAX_MEMBERS: usize = 64;
/// The control tar holds metadata and scripts only. 64 MiB is
/// far beyond any real package and bounds script-bomb input.
const MAX_CONTROL_TAR_BYTES: u64 = 64 << 20;
const MAX_CONTROL_FILE_BYTES: u64 = 4 << 20;
const MAX_FIELDS: usize = 256;
const MAX_FIELD_BYTES: usize = 256 << 10;
const MAX_MD5SUMS_LINES: usize = 100_000;

fn invalid(msg: &'static str) -> ArchiveError {
    ArchiveError::Invalid(msg)
}

/// True if `data` is an `ar` archive whose first member is
/// `debian-binary`, as the deb format requires. Cheap header
/// check only; full validation happens in [`deb_info`].
pub fn is_deb(data: &[u8]) -> bool {
    // ar global magic (8) + first member header (60): the name
    // field is 16 bytes, space-padded, GNU names end in '/'.
    if data.len() < 8 + 60 || !data.starts_with(b"!<arch>\n") {
        return false;
    }
    let name = &data[8..24];
    name.starts_with(b"debian-binary/ ") || name.starts_with(b"debian-binary  ")
}

/// Package metadata from the `control` file and member layout.
/// Optional fields stay `None` rather than being invented.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebInfo {
    /// `debian-binary` contents, e.g. `"2.0"`.
    pub format_version: String,
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub maintainer: Option<String>,
    pub section: Option<String>,
    pub priority: Option<String>,
    pub source: Option<String>,
    pub homepage: Option<String>,
    /// Short (first-line) description.
    pub description: Option<String>,
    /// Long description with continuation markers resolved
    /// (` .` becomes a blank line), excluding the short line.
    pub long_description: Option<String>,
    pub depends: Option<String>,
    pub pre_depends: Option<String>,
    pub recommends: Option<String>,
    pub suggests: Option<String>,
    pub conflicts: Option<String>,
    pub breaks: Option<String>,
    pub replaces: Option<String>,
    pub provides: Option<String>,
    pub essential: bool,
    pub multi_arch: Option<String>,
    /// `Installed-Size`, in KiB as stored.
    pub installed_size_kib: Option<u64>,
    /// Compression of the data member: `"xz"`, `"gzip"`, ... or
    /// `"none"`.
    pub data_compression: &'static str,
    pub control_compression: &'static str,
    /// File names inside the control tar (`control`, `md5sums`,
    /// `postinst`, ...), sorted as stored.
    pub control_files: Vec<String>,
    /// Maintainer scripts present (`preinst`, `postinst`,
    /// `prerm`, `postrm`). Listed only; never executed.
    pub maintainer_scripts: Vec<String>,
    /// Paths from `conffiles`, if present.
    pub conffiles: Vec<String>,
    pub has_md5sums: bool,
    /// `_gpg*` signature members present but not verified (no
    /// keyring): member names, e.g. `["_gpgorigin"]`.
    pub unverified_signatures: Vec<String>,
    /// Members that are neither debian-binary/control/data nor
    /// a known signature member. Reported, not interpreted.
    pub unknown_members: Vec<String>,
}

impl DebInfo {
    /// `package_version_architecture` as in the conventional
    /// `.deb` file name.
    pub fn file_stem(&self) -> String {
        format!("{}_{}_{}", self.package, self.version, self.architecture)
    }
}

/// Result of checking `md5sums` against the payload. MD5 here
/// detects corruption only; it is not a signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebMd5Report {
    /// Entries whose payload file was found and hashed.
    pub checked: usize,
    /// Payload paths whose MD5 does not match `md5sums`.
    pub mismatched: Vec<String>,
    /// `md5sums` paths with no regular file in the payload.
    pub missing: Vec<String>,
}

impl DebMd5Report {
    pub fn is_clean(&self) -> bool {
        self.mismatched.is_empty() && self.missing.is_empty()
    }
}

struct Members {
    format_version: String,
    control: (Vec<u8>, &'static str),
    data: (Vec<u8>, &'static str),
    unverified_signatures: Vec<String>,
    unknown_members: Vec<String>,
}

/// Split a `control.tar.xz`-style member name into (kind,
/// compression). `None` for names that are not a tar member.
fn tar_member(name: &str) -> Option<(&str, &'static str)> {
    for kind in ["control", "data"] {
        if let Some(rest) = name.strip_prefix(kind) {
            return match rest {
                ".tar" => Some((kind, "none")),
                ".tar.gz" => Some((kind, "gzip")),
                ".tar.bz2" => Some((kind, "bzip2")),
                ".tar.xz" => Some((kind, "xz")),
                ".tar.lzma" => Some((kind, "lzma")),
                ".tar.zst" => Some((kind, "zstd")),
                _ if rest.starts_with(".tar.") => Some((kind, "unknown")),
                _ => None,
            };
        }
    }
    None
}

fn decode_tar_member(bytes: &[u8], compression: &str, cap: u64) -> Result<Vec<u8>> {
    let limit = ExtractionLimits::default().max_total_bytes.min(cap);
    let inner = match compression {
        "none" => bytes.to_vec(),
        "gzip" => crate::tar::gunzip_capped(bytes, limit)?,
        "bzip2" => crate::bzip2::decode_bzip2_capped(bytes, limit)?,
        "xz" => crate::xz::decode_xz_capped(bytes, limit)?,
        "lzma" => crate::lzma::decode_lzma_alone_capped(bytes, limit)?,
        "zstd" => crate::zstd::decode_zstd_capped(bytes, limit)?,
        _ => return Err(ArchiveError::Unsupported("deb member compression")),
    };
    if inner.len() as u64 > cap {
        return Err(ArchiveError::LimitExceeded(format!(
            "deb tar member exceeds {cap} byte limit"
        )));
    }
    let budget = ExtractionBudget::default();
    budget.check_single(inner.len() as u64, None)?;
    budget.check_archive_ratio(inner.len() as u64, bytes.len() as u64)?;
    if !inner.is_empty() && !crate::tar::looks_like_tar(&inner) {
        return Err(invalid("deb member is not a tar archive"));
    }
    Ok(inner)
}

fn parse_members(data: &[u8]) -> Result<Members> {
    if !is_deb(data) {
        return Err(invalid("not a deb package"));
    }
    let entries: Vec<ContainerEntry> = list_ar(data)?;
    if entries.len() > MAX_MEMBERS {
        return Err(ArchiveError::LimitExceeded(format!(
            "more than {MAX_MEMBERS} deb members"
        )));
    }
    let mut format_version: Option<String> = None;
    let mut control: Option<(Vec<u8>, &'static str)> = None;
    let mut payload: Option<(Vec<u8>, &'static str)> = None;
    let mut unverified_signatures = Vec::new();
    let mut unknown_members = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let name = entry.name.as_str();
        if name == "debian-binary" {
            if index != 0 || format_version.is_some() {
                return Err(invalid("deb debian-binary must be the first member"));
            }
            let raw = read_container_entry(data, entry)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| invalid("deb format version not UTF-8"))?
                .trim();
            // Only the 2.x format exists; a future major version
            // must refuse by name, not be parsed as 2.0.
            let mut parts = text.split('.');
            let major = parts.next().unwrap_or("");
            let minor = parts.next().unwrap_or("");
            if major != "2"
                || minor.is_empty()
                || !minor.bytes().all(|b| b.is_ascii_digit())
                || parts.next().is_some()
            {
                return Err(ArchiveError::Unsupported("deb format version (not 2.x)"));
            }
            format_version = Some(text.to_string());
        } else if let Some((kind, compression)) = tar_member(name) {
            if compression == "unknown" {
                return Err(ArchiveError::Unsupported("deb member compression"));
            }
            let slot = if kind == "control" {
                &mut control
            } else {
                &mut payload
            };
            if slot.is_some() {
                return Err(invalid("duplicate deb control/data member"));
            }
            let raw = read_container_entry(data, entry)?;
            let cap = if kind == "control" {
                MAX_CONTROL_TAR_BYTES
            } else {
                u64::MAX
            };
            *slot = Some((decode_tar_member(&raw, compression, cap)?, compression));
        } else if name.starts_with("_gpg") {
            unverified_signatures.push(name.to_string());
        } else {
            unknown_members.push(name.to_string());
        }
    }
    Ok(Members {
        format_version: format_version.ok_or(invalid("deb missing debian-binary"))?,
        control: control.ok_or(invalid("deb missing control member"))?,
        data: payload.ok_or(invalid("deb missing data member"))?,
        unverified_signatures,
        unknown_members,
    })
}

/// One file from the control tar, by base name.
fn control_file<'a>(entries: &'a [TarEntry], tar: &'a [u8], base: &str) -> Result<Option<Vec<u8>>> {
    for entry in entries {
        let name = entry.name.trim_start_matches("./");
        if name == base && !entry.is_dir() {
            if entry.size > MAX_CONTROL_FILE_BYTES {
                return Err(ArchiveError::LimitExceeded(format!(
                    "deb control file {base} exceeds {MAX_CONTROL_FILE_BYTES} byte limit"
                )));
            }
            return Ok(Some(crate::tar::read_tar_entry(tar, entry)?));
        }
    }
    Ok(None)
}

/// Parse a deb822 control file into (field, value) pairs with
/// continuation lines joined by '\n' and ` .` blank lines
/// resolved. Field names are lower-cased; duplicates refuse.
fn parse_control(text: &str) -> Result<Vec<(String, String)>> {
    if text
        .chars()
        .any(|c| (c as u32) < 0x20 && c != '\n' && c != '\t')
    {
        return Err(invalid("deb control file has control characters"));
    }
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.is_empty() {
            // A blank line ends the (single) control paragraph;
            // trailing content would be a second paragraph,
            // which a binary package control file must not have.
            if lines.any(|l| !l.is_empty()) {
                return Err(invalid("deb control file has a second paragraph"));
            }
            break;
        }
        if let Some(rest) = line.strip_prefix([' ', '\t']) {
            let Some((_, value)) = fields.last_mut() else {
                return Err(invalid("deb control continuation before any field"));
            };
            value.push('\n');
            value.push_str(if rest == "." { "" } else { rest });
            if value.len() > MAX_FIELD_BYTES {
                return Err(ArchiveError::LimitExceeded(
                    "deb control field too large".into(),
                ));
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(invalid("deb control line without field name"));
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(invalid("deb control field name"));
        }
        if fields.len() >= MAX_FIELDS {
            return Err(ArchiveError::LimitExceeded(
                "too many deb control fields".into(),
            ));
        }
        let key = name.to_ascii_lowercase();
        if fields.iter().any(|(k, _)| *k == key) {
            return Err(invalid("duplicate deb control field"));
        }
        let value = value.strip_prefix(' ').unwrap_or(value);
        if value.len() > MAX_FIELD_BYTES {
            return Err(ArchiveError::LimitExceeded(
                "deb control field too large".into(),
            ));
        }
        fields.push((key, value.to_string()));
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.trim().is_empty())
}

/// Debian policy character sets, so metadata is safe to show in
/// a terminal, a file name, or a path.
fn validate_package(name: &str) -> Result<()> {
    if name.len() < 2
        || !name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        })
    {
        return Err(invalid("deb package name"));
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<()> {
    if version.is_empty()
        || !version.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b':' | b'~'))
    {
        return Err(invalid("deb package version"));
    }
    Ok(())
}

fn validate_architecture(arch: &str) -> Result<()> {
    if arch.is_empty()
        || arch.len() > 64
        || !arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid("deb architecture"));
    }
    Ok(())
}

struct Parsed {
    info: DebInfo,
    payload_tar: Vec<u8>,
    md5sums: Option<Vec<u8>>,
}

fn parse_package(data: &[u8]) -> Result<Parsed> {
    let members = parse_members(data)?;
    let (control_tar, control_compression) = &members.control;
    let control_entries = crate::tar::list_tar(control_tar)?;
    let mut control_files = Vec::new();
    let mut maintainer_scripts = Vec::new();
    for entry in &control_entries {
        if entry.is_dir() {
            continue;
        }
        let name = entry.name.trim_start_matches("./");
        if name.is_empty() || name.contains('/') {
            continue;
        }
        control_files.push(name.to_string());
        if matches!(name, "preinst" | "postinst" | "prerm" | "postrm") {
            maintainer_scripts.push(name.to_string());
        }
    }
    let control_raw = control_file(&control_entries, control_tar, "control")?
        .ok_or(invalid("deb control tar has no control file"))?;
    let control_text =
        std::str::from_utf8(&control_raw).map_err(|_| invalid("deb control file not UTF-8"))?;
    let fields = parse_control(control_text)?;
    let package = field(&fields, "package")
        .ok_or(invalid("deb control missing Package"))?
        .trim()
        .to_string();
    validate_package(&package)?;
    let version = field(&fields, "version")
        .ok_or(invalid("deb control missing Version"))?
        .trim()
        .to_string();
    validate_version(&version)?;
    let architecture = field(&fields, "architecture")
        .ok_or(invalid("deb control missing Architecture"))?
        .trim()
        .to_string();
    validate_architecture(&architecture)?;
    let description_raw = field(&fields, "description");
    let (description, long_description) = match description_raw {
        Some(raw) => {
            let mut lines = raw.lines();
            let short = lines.next().unwrap_or("").trim().to_string();
            let long: Vec<&str> = lines.collect();
            (
                Some(short),
                if long.is_empty() {
                    None
                } else {
                    Some(long.join("\n"))
                },
            )
        }
        None => (None, None),
    };
    let conffiles = match control_file(&control_entries, control_tar, "conffiles")? {
        Some(raw) => {
            let text = std::str::from_utf8(&raw).map_err(|_| invalid("deb conffiles not UTF-8"))?;
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        }
        None => Vec::new(),
    };
    let md5sums = control_file(&control_entries, control_tar, "md5sums")?;
    let info = DebInfo {
        format_version: members.format_version,
        package,
        version,
        architecture,
        maintainer: field(&fields, "maintainer").map(str::to_string),
        section: field(&fields, "section").map(str::to_string),
        priority: field(&fields, "priority").map(str::to_string),
        source: field(&fields, "source").map(str::to_string),
        homepage: field(&fields, "homepage").map(str::to_string),
        description,
        long_description,
        depends: field(&fields, "depends").map(str::to_string),
        pre_depends: field(&fields, "pre-depends").map(str::to_string),
        recommends: field(&fields, "recommends").map(str::to_string),
        suggests: field(&fields, "suggests").map(str::to_string),
        conflicts: field(&fields, "conflicts").map(str::to_string),
        breaks: field(&fields, "breaks").map(str::to_string),
        replaces: field(&fields, "replaces").map(str::to_string),
        provides: field(&fields, "provides").map(str::to_string),
        essential: field(&fields, "essential")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes")),
        multi_arch: field(&fields, "multi-arch").map(str::to_string),
        installed_size_kib: field(&fields, "installed-size").and_then(|v| v.trim().parse().ok()),
        data_compression: members.data.1,
        control_compression: *control_compression,
        control_files,
        maintainer_scripts,
        conffiles,
        has_md5sums: md5sums.is_some(),
        unverified_signatures: members.unverified_signatures,
        unknown_members: members.unknown_members,
    };
    Ok(Parsed {
        info,
        payload_tar: members.data.0,
        md5sums,
    })
}

/// Package metadata, with member layout validated as described
/// in the module docs.
pub fn deb_info(data: &[u8]) -> Result<DebInfo> {
    Ok(parse_package(data)?.info)
}

/// Decode the payload to its tar bytes, budget-checked like the
/// single-file wrappers.
pub fn deb_payload(data: &[u8]) -> Result<Vec<u8>> {
    Ok(parse_package(data)?.payload_tar)
}

/// List the payload's entries (tar semantics: symlinks,
/// hardlinks, sparse files, modes, mtimes).
pub fn list_deb(data: &[u8]) -> Result<Vec<TarEntry>> {
    crate::tar::list_tar(&deb_payload(data)?)
}

/// Read one payload entry by listing index.
pub fn read_deb_entry(data: &[u8], index: usize) -> Result<Vec<u8>> {
    let payload = deb_payload(data)?;
    let entries = crate::tar::list_tar(&payload)?;
    let entry = entries
        .get(index)
        .ok_or(ArchiveError::Invalid("archive entry index"))?;
    crate::tar::read_tar_entry(&payload, entry)
}

/// Verify `md5sums` against the payload, if the package carries
/// one (`Ok(None)` when it does not). Corruption check only —
/// see the module docs.
pub fn verify_deb_md5sums(data: &[u8]) -> Result<Option<DebMd5Report>> {
    let parsed = parse_package(data)?;
    let Some(raw) = parsed.md5sums else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&raw).map_err(|_| invalid("deb md5sums not UTF-8"))?;
    let mut expected: Vec<(String, String)> = Vec::new();
    // Duplicate detection by set, not a rescan per line: a
    // hostile md5sums at the 100k-line cap must not make
    // verification quadratic. The error still fires at the
    // first duplicate line, after that line's own validation.
    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        if expected.len() >= MAX_MD5SUMS_LINES {
            return Err(ArchiveError::LimitExceeded(
                "too many deb md5sums entries".into(),
            ));
        }
        // "<32 hex>  <path>" (two spaces, or " *" for binary).
        let Some((hash, path)) = line.split_at_checked(32) else {
            return Err(invalid("deb md5sums line"));
        };
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("deb md5sums hash"));
        }
        let path = path
            .strip_prefix("  ")
            .or_else(|| path.strip_prefix(" *"))
            .ok_or(invalid("deb md5sums separator"))?;
        let path = path.trim_start_matches("./");
        if path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|p| p == "..")
            || path.chars().any(|c| (c as u32) < 0x20)
        {
            return Err(invalid("deb md5sums path"));
        }
        if !seen_paths.insert(path.to_string()) {
            return Err(invalid("duplicate deb md5sums path"));
        }
        expected.push((hash.to_ascii_lowercase(), path.to_string()));
    }
    let entries = crate::tar::list_tar(&parsed.payload_tar)?;
    // First eligible payload entry per normalized path,
    // indexed once instead of rescanning (and re-trimming)
    // the whole listing per expected path. `or_insert`
    // keeps first-eligible-wins, exactly the old `find`.
    let mut first_file: std::collections::HashMap<&str, &TarEntry> =
        std::collections::HashMap::new();
    for entry in &entries {
        if !entry.is_dir() && entry.kind == crate::tar::TarKind::File {
            first_file
                .entry(entry.name.trim_start_matches("./"))
                .or_insert(entry);
        }
    }
    let mut report = DebMd5Report::default();
    for (hash, path) in expected {
        let found = first_file.get(path.as_str()).copied();
        match found {
            Some(entry) => {
                let bytes = crate::tar::read_tar_entry(&parsed.payload_tar, entry)?;
                report.checked += 1;
                if crate::sha256::to_hex(&crate::smb::md5(&bytes)) != hash {
                    report.mismatched.push(path);
                }
            }
            None => report.missing.push(path),
        }
    }
    Ok(Some(report))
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

    /// Build a deb in memory: ar(debian-binary, control.tar,
    /// data.tar) with uncompressed tars, for hostile variants.
    fn build_deb(control: &str, payload: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cw = crate::tar::TarWriter::new();
        cw.add_file("./control", control.as_bytes(), 0o644, 0);
        let control_tar = cw.finish();
        let mut dw = crate::tar::TarWriter::new();
        for (name, bytes) in payload {
            dw.add_file(name, bytes, 0o644, 0);
        }
        let data_tar = dw.finish();
        let mut out = b"!<arch>\n".to_vec();
        for (name, bytes) in [
            ("debian-binary", &b"2.0\n"[..]),
            ("control.tar", &control_tar[..]),
            ("data.tar", &data_tar[..]),
        ] {
            out.extend_from_slice(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                    0,
                    0,
                    0,
                    0o100644,
                    bytes.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(bytes);
            if bytes.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    const CONTROL: &str = "Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: Demo\n";

    #[test]
    fn dpkg_deb_xz_fixture() {
        // Built with dpkg-deb -Zxz (control+data xz): conffiles,
        // md5sums, postinst, payload symlink.
        let data = fixture(include_str!("deb_fixture_xz.hex"));
        assert!(is_deb(&data));
        let info = deb_info(&data).unwrap();
        assert_eq!(info.format_version, "2.0");
        assert_eq!(info.file_stem(), "crabby-demo_1.2.3-4_amd64");
        assert_eq!(
            info.maintainer.as_deref(),
            Some("Crabby Demo Team <demo@example.invalid>")
        );
        assert_eq!(
            info.depends.as_deref(),
            Some("libc6 (>= 2.36), libssl3 | libssl1.1")
        );
        assert_eq!(info.installed_size_kib, Some(42));
        assert_eq!(info.data_compression, "xz");
        assert_eq!(info.control_compression, "xz");
        assert_eq!(info.maintainer_scripts, ["postinst"]);
        assert_eq!(info.conffiles, ["/etc/crabby-demo/demo.conf"]);
        assert!(info.has_md5sums);
        assert!(info.unverified_signatures.is_empty());
        assert!(info.unknown_members.is_empty());
        assert_eq!(
            info.description.as_deref(),
            Some("Demo package for the CrabbyFiles deb reader")
        );
        assert_eq!(
            info.long_description.as_deref(),
            Some("A longer description line.\n\nSecond paragraph after a blank line.")
        );
        let entries = list_deb(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"./usr/share/crabby-demo/hello.txt"),
            "{names:?}"
        );
        let hello = names
            .iter()
            .position(|n| *n == "./usr/share/crabby-demo/hello.txt")
            .unwrap();
        assert_eq!(
            read_deb_entry(&data, hello).unwrap(),
            b"hello from a deb payload\n"
        );
        let link = entries
            .iter()
            .find(|e| e.name == "./usr/bin/crabby-demo-hello")
            .unwrap();
        assert_eq!(link.kind, crate::tar::TarKind::Symlink);
        let report = verify_deb_md5sums(&data).unwrap().unwrap();
        assert_eq!(report.checked, 3);
        assert!(report.is_clean(), "{report:?}");
    }

    #[test]
    fn dpkg_deb_zstd_fixture() {
        let data = fixture(include_str!("deb_fixture_zst.hex"));
        let info = deb_info(&data).unwrap();
        assert_eq!(info.data_compression, "zstd");
        assert_eq!(info.package, "crabby-demo");
        assert!(verify_deb_md5sums(&data).unwrap().unwrap().is_clean());
    }

    #[test]
    fn uncompressed_members_and_facade() {
        let data = build_deb(CONTROL, &[("./usr/share/demo/a.txt", b"alpha")]);
        let info = deb_info(&data).unwrap();
        assert_eq!(info.data_compression, "none");
        assert!(!info.has_md5sums);
        assert_eq!(verify_deb_md5sums(&data).unwrap(), None);
        // Facade lists the payload, not the three ar members.
        let entries = crate::archive::list_archive(&data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "./usr/share/demo/a.txt");
        assert_eq!(
            crate::archive::read_archive_entry(&data, 0).unwrap(),
            b"alpha"
        );
        let dir = std::env::temp_dir().join(format!("crabby-deb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let written = crate::archive::extract_archive(&data, &dir).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(
            std::fs::read(dir.join("usr/share/demo/a.txt")).unwrap(),
            b"alpha"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_packages_refused() {
        // Not a deb at all / plain ar library.
        assert!(!is_deb(b"!<arch>\nfoo.o/          "));
        assert!(deb_info(b"!<arch>\n").is_err());
        // Bad package name (path separator smuggling), missing
        // fields, duplicate field, continuation-first.
        for control in [
            "Package: ../evil\nVersion: 1.0\nArchitecture: all\n",
            "Package: Demo\nVersion: 1.0\nArchitecture: all\n",
            "Version: 1.0\nArchitecture: all\n",
            "Package: demo\nArchitecture: all\n",
            "Package: demo\nVersion: x1\nArchitecture: all\n",
            "Package: demo\nVersion: 1.0\nArchitecture: ../all\n",
            "Package: demo\nPackage: demo2\nVersion: 1.0\nArchitecture: all\n",
            " orphan continuation\nPackage: demo\nVersion: 1.0\nArchitecture: all\n",
            "Package demo\nVersion: 1.0\nArchitecture: all\n",
        ] {
            let data = build_deb(control, &[("./a", b"x")]);
            assert!(deb_info(&data).is_err(), "accepted: {control:?}");
        }
        // Truncation and mutation sweeps must never panic.
        let good = fixture(include_str!("deb_fixture_xz.hex"));
        for cut in (0..good.len()).step_by(37) {
            let _ = deb_info(&good[..cut]);
            let _ = list_deb(&good[..cut]);
        }
        for i in (0..good.len()).step_by(53) {
            let mut mutated = good.clone();
            mutated[i] ^= 0xFF;
            let _ = deb_info(&mutated);
            let _ = verify_deb_md5sums(&mutated);
        }
    }

    #[test]
    fn md5sums_mismatch_and_missing_reported() {
        // Control tar with md5sums naming a wrong hash and a
        // file that is not in the payload.
        let mut cw = crate::tar::TarWriter::new();
        cw.add_file("./control", CONTROL.as_bytes(), 0o644, 0);
        cw.add_file(
            "./md5sums",
            b"00000000000000000000000000000000  usr/share/demo/a.txt\n\
              d41d8cd98f00b204e9800998ecf8427e  usr/share/demo/gone.txt\n",
            0o644,
            0,
        );
        let control_tar = cw.finish();
        let mut dw = crate::tar::TarWriter::new();
        dw.add_file("./usr/share/demo/a.txt", b"alpha", 0o644, 0);
        let data_tar = dw.finish();
        let mut out = b"!<arch>\n".to_vec();
        for (name, bytes) in [
            ("debian-binary", &b"2.0\n"[..]),
            ("control.tar", &control_tar[..]),
            ("data.tar", &data_tar[..]),
        ] {
            out.extend_from_slice(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                    0,
                    0,
                    0,
                    0o100644,
                    bytes.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(bytes);
            if bytes.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        let report = verify_deb_md5sums(&out).unwrap().unwrap();
        assert_eq!(report.checked, 1);
        assert_eq!(report.mismatched, ["usr/share/demo/a.txt"]);
        assert_eq!(report.missing, ["usr/share/demo/gone.txt"]);
        assert!(!report.is_clean());
    }

    #[test]
    fn md5sums_indexed_lookup_semantics() {
        // Build a deb whose payload has a symlink and a
        // duplicate file at the md5sums path: the first
        // eligible regular file wins, exactly the old find.
        let build = |md5sums: &[u8]| -> Vec<u8> {
            let mut cw = crate::tar::TarWriter::new();
            cw.add_file("./control", CONTROL.as_bytes(), 0o644, 0);
            cw.add_file("./md5sums", md5sums, 0o644, 0);
            let control_tar = cw.finish();
            let mut dw = crate::tar::TarWriter::new();
            dw.add_symlink("./usr/share/demo/a.txt", "elsewhere", 0);
            dw.add_file("./usr/share/demo/a.txt", b"alpha", 0o644, 0);
            dw.add_file("./usr/share/demo/a.txt", b"beta!", 0o644, 0);
            dw.add_file("./usr/share/demo/b.txt", b"bravo", 0o644, 0);
            let data_tar = dw.finish();
            let mut out = b"!<arch>\n".to_vec();
            for (name, bytes) in [
                ("debian-binary", &b"2.0\n"[..]),
                ("control.tar", &control_tar[..]),
                ("data.tar", &data_tar[..]),
            ] {
                out.extend_from_slice(
                    format!(
                        "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                        0,
                        0,
                        0,
                        0o100644,
                        bytes.len()
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(bytes);
                if bytes.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        };
        let md5 = |bytes: &[u8]| crate::sha256::to_hex(&crate::smb::md5(bytes));
        // Order preserved across missing/mismatched; case
        // variants are distinct paths (A.txt is missing).
        let sums = format!(
            "{}  usr/share/demo/gone.txt\n{}  usr/share/demo/b.txt\n{}  usr/share/demo/a.txt\n{}  usr/share/demo/A.txt\n",
            md5(b"gone"),
            md5(b"wrong"),
            md5(b"alpha"),
            md5(b"alpha"),
        );
        let report = verify_deb_md5sums(&build(sums.as_bytes()))
            .unwrap()
            .unwrap();
        assert_eq!(report.checked, 2);
        assert_eq!(report.mismatched, ["usr/share/demo/b.txt"]);
        assert_eq!(
            report.missing,
            ["usr/share/demo/gone.txt", "usr/share/demo/A.txt"]
        );
        // Duplicate expected path refused, including the
        // "./"-spelled twin of an earlier line.
        let dup = format!(
            "{}  usr/share/demo/a.txt\n{}  ./usr/share/demo/a.txt\n",
            md5(b"alpha"),
            md5(b"alpha"),
        );
        assert!(verify_deb_md5sums(&build(dup.as_bytes())).is_err());
        // Empty md5sums verifies clean with nothing checked.
        let report = verify_deb_md5sums(&build(b"")).unwrap().unwrap();
        assert_eq!(report.checked, 0);
        assert!(report.is_clean());
    }
}
