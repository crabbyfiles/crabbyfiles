//! TAR (ustar / pax / GNU) and gzip support, std only.
//!
//! Reader handles:
//! - ustar prefix-split long names, GNU longname/longlink (`L`/`K`) entries
//! - pax extended headers (`x`, plus global `g`): `path`, `linkpath`,
//!   `size`, `mtime` (fractional seconds truncated to whole seconds)
//! - GNU base-256 numeric fields (large sizes, negative mtimes)
//! - sparse files, reconstructed to their real size: GNU old format
//!   (typeflag `S`, including extension headers), pax `GNU.sparse` 0.0
//!   (`offset`/`numbytes` pairs), 0.1 (`GNU.sparse.map`), and 1.0
//!   (sparse map stored at the start of the file data)
//! - header checksum verification (unsigned and legacy signed variants)
//!
//! Writer emits ustar, using the prefix field for long names when a clean
//! split exists and a pax extended header otherwise (also for sizes or
//! mtimes that do not fit the octal fields).
//!
//! Extraction is zip-slip safe via [`crate::archive::contained_join`]
//! (pre-existing symlinks inside the destination are refused, not
//! followed) and bounded by [`crate::archive::ExtractionLimits`]. Only
//! regular files and directories are created; symlinks, hardlinks,
//! devices, and fifos are skipped rather than created (a deliberate
//! safety choice, mirroring ZIP extraction rejecting symlinks). File
//! modes are applied masked to `0o777` on Unix, after the entry's
//! mtime is restored (directories stamp deepest-first once all
//! children exist); see [`crate::archive::ExtractionReport`] for
//! how inexact stamps are reported. TAR carries an mtime field on
//! every entry, so it is always restored — including 0, which
//! writers also use for "unknown" and which therefore extracts as
//! the Unix epoch, matching GNU tar.
//!
//! Gzip uses the DEFLATE codec from [`crate::archive`]; multi-member
//! streams are concatenated and each member's CRC-32/ISIZE trailer is
//! verified.
//!
//! Writing comes in two forms: [`TarWriter`] collects entries in
//! memory and finishes to a `Vec<u8>` (handy for `.deb` payloads and
//! fixtures), while [`TarStreamWriter`] streams each entry from a
//! reader straight to any [`Write`] sink. [`GzipWriter`] is the
//! matching streaming gzip sink: it buffers at most 1 MiB and emits
//! each full buffer as one gzip member, so
//! `TarStreamWriter<GzipWriter<BufWriter<File>>>` writes a `.tar.gz`
//! of any size in bounded memory.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::archive::{
    crc32, create_contained_dir, deflate_level, inflate_consumed_capped, open_contained_file,
    prepare_dest, safe_join, ArchiveError, ExtractionBudget, ExtractionLimits, ExtractionReport,
    MtimeRestorer, Result,
};

const BLOCK: usize = 512;
/// Cap for reconstructing a sparse file in memory via `read_tar_entry`.
/// Extraction to disk seeks instead and is bounded by
/// [`ExtractionLimits`] (total bytes / entry count / sparse ratio).
const MAX_IN_MEMORY: u64 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Other(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarEntry {
    pub name: String,
    pub kind: TarKind,
    /// Real (reconstructed) size for files; 0 for most non-files.
    pub size: u64,
    pub mode: u32,
    pub mtime: i64,
    pub link_name: Option<String>,
    /// Offset of the stored data within the archive slice passed to
    /// [`list_tar`]. For sparse files this points at the first chunk.
    pub data_offset: usize,
    /// Bytes stored in the archive for this entry's data (chunk bytes
    /// only for sparse files, excluding any sparse map).
    pub stored_size: u64,
    /// Sparse map as `(offset, length)` chunks, if sparse.
    pub sparse: Option<Vec<(u64, u64)>>,
}

impl TarEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == TarKind::Dir
    }
}

// ---------- numeric fields ----------

/// Parse a tar numeric field: octal ASCII, or GNU base-256 when the high
/// bit of the first byte is set (two's complement, big-endian).
fn parse_number(field: &[u8]) -> Result<i128> {
    if field.is_empty() {
        return Ok(0);
    }
    if field[0] & 0x80 != 0 {
        // Base-256. First byte 0x80 = positive, 0xFF = negative.
        let mut value: i128 = if field[0] & 0x40 != 0 { -1 } else { 0 };
        value = (value << 7) | (field[0] & 0x7F) as i128;
        for &b in &field[1..] {
            value = (value << 8) | b as i128;
        }
        return Ok(value);
    }
    let mut value: i128 = 0;
    let mut seen_digit = false;
    for &b in field {
        match b {
            b'0'..=b'7' => {
                value = value * 8 + (b - b'0') as i128;
                seen_digit = true;
            }
            b' ' | 0 => {
                if seen_digit {
                    break;
                }
            }
            _ => return Err(ArchiveError::Invalid("tar numeric field not octal")),
        }
    }
    Ok(value)
}

fn parse_u64(field: &[u8]) -> Result<u64> {
    let v = parse_number(field)?;
    u64::try_from(v).map_err(|_| ArchiveError::Invalid("tar numeric field negative"))
}

fn parse_string(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn header_checksum_ok(block: &[u8]) -> bool {
    let stored = match parse_number(&block[148..156]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut unsigned: i128 = 0;
    let mut signed: i128 = 0;
    for (i, &b) in block.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += b as i128;
        signed += b as i8 as i128;
    }
    stored == unsigned || stored == signed
}

/// Heuristic for format detection: ustar magic, or a valid header checksum
/// on the first block (pre-POSIX v7 archives have no magic).
pub fn looks_like_tar(data: &[u8]) -> bool {
    if data.len() < BLOCK {
        return false;
    }
    let magic = &data[257..263];
    if magic == b"ustar\0" || magic == b"ustar " {
        return true;
    }
    data[..BLOCK].iter().any(|&b| b != 0) && header_checksum_ok(&data[..BLOCK])
}

// ---------- pax records ----------

fn parse_pax(data: &[u8]) -> Result<Vec<(String, String)>> {
    let mut records = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        // "<len> <key>=<value>\n" where len covers the whole record.
        let space = data[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or(ArchiveError::Invalid("pax record missing length"))?;
        let len_str = std::str::from_utf8(&data[pos..pos + space])
            .map_err(|_| ArchiveError::Invalid("pax record length not utf-8"))?;
        let len: usize = len_str
            .parse()
            .map_err(|_| ArchiveError::Invalid("pax record length not a number"))?;
        if len <= space + 1 || pos + len > data.len() || data[pos + len - 1] != b'\n' {
            return Err(ArchiveError::Invalid("pax record truncated"));
        }
        let body = &data[pos + space + 1..pos + len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or(ArchiveError::Invalid("pax record missing '='"))?;
        records.push((
            String::from_utf8_lossy(&body[..eq]).into_owned(),
            String::from_utf8_lossy(&body[eq + 1..]).into_owned(),
        ));
        pos += len;
    }
    Ok(records)
}

fn pax_get<'a>(records: &'a [(String, String)], key: &str) -> Option<&'a str> {
    records
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Indexed form of a global (`g`) pax header. A hostile archive can
/// pair one huge global header with many entries; cloning and
/// rescanning every record per entry amplifies it quadratically, so
/// the global records are indexed once (last record wins, matching
/// `pax_get`) and only the ordered sparse 0.0 pairs are retained.
#[derive(Default)]
struct GlobalPax {
    scalars: std::collections::HashMap<String, String>,
    sparse_seq: Vec<(String, String)>,
}

impl GlobalPax {
    fn from_records(records: Vec<(String, String)>) -> Self {
        let mut global = GlobalPax::default();
        for (k, v) in records {
            if k == "GNU.sparse.offset" || k == "GNU.sparse.numbytes" {
                global.sparse_seq.push((k.clone(), v.clone()));
            }
            global.scalars.insert(k, v);
        }
        global
    }
}

/// Effective pax view for one entry: per-file records override the
/// indexed global header, without cloning either.
struct EffectivePax<'a> {
    global: &'a GlobalPax,
    pending: &'a [(String, String)],
}

impl EffectivePax<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        pax_get(self.pending, key).or_else(|| self.global.scalars.get(key).map(String::as_str))
    }
    fn from_global(&self, key: &str) -> bool {
        pax_get(self.pending, key).is_none() && self.global.scalars.contains_key(key)
    }
    fn has_sparse_offset(&self) -> bool {
        self.global.scalars.contains_key("GNU.sparse.offset")
            || self.pending.iter().any(|(k, _)| k == "GNU.sparse.offset")
    }
    /// Sparse 0.0 offset/numbytes records in effective order:
    /// global pairs first, then per-file pairs.
    fn sparse_records(&self) -> impl Iterator<Item = &(String, String)> {
        self.global.sparse_seq.iter().chain(
            self.pending
                .iter()
                .filter(|(k, _)| k == "GNU.sparse.offset" || k == "GNU.sparse.numbytes"),
        )
    }
}

// ---------- reader ----------

struct Pending {
    long_name: Option<String>,
    long_link: Option<String>,
    pax: Vec<(String, String)>,
}

pub fn list_tar(data: &[u8]) -> Result<Vec<TarEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut global_pax = GlobalPax::default();
    // Cumulative budget for sparse 0.0 offset/numbytes records
    // examined across the whole listing. A global header's pairs
    // are re-expanded into every entry's sparse map, so one huge
    // global header plus many zero-size entries would otherwise
    // retain entries x pairs tuples (and rescan them) from a
    // small archive. Per-file records are proportional to the
    // archive itself (each record is >20 bytes on disk), so
    // scaling with the input size never refuses them; only
    // global re-expansion can exhaust this.
    let mut sparse_records_left = (data.len() / 8).max(65_536);
    // Same cumulative idea for the other global re-expansions:
    // a global GNU.sparse.map is reparsed/retained per entry and
    // global path/linkpath cloned per entry. Charge map numbers
    // and cloned global name bytes against an input-scaled
    // budget; per-file values are already proportional.
    let mut global_expansion_left = data.len().saturating_mul(4).max(1 << 20);
    // Lazily computed last nonzero offset, so a run of zero blocks
    // does not rescan the whole tail per block (quadratic on a
    // hostile mostly-zero archive).
    let mut last_nonzero: Option<Option<usize>> = None;
    let mut pending = Pending {
        long_name: None,
        long_link: None,
        pax: Vec::new(),
    };

    loop {
        if pos + BLOCK > data.len() {
            // Clean EOF (possibly without the two zero end blocks).
            // `pos` can sit past the end when the final entry's data
            // padding is truncated away; that remainder is empty.
            if data.get(pos..).unwrap_or(&[]).iter().all(|&b| b == 0) {
                break;
            }
            return Err(ArchiveError::Invalid("tar truncated in header"));
        }
        let block = &data[pos..pos + BLOCK];
        if block.iter().all(|&b| b == 0) {
            let last = *last_nonzero.get_or_insert_with(|| data.iter().rposition(|&b| b != 0));
            if last.map_or(true, |last| last < pos) {
                break;
            }
            // Lone zero block with more data after it: skip and continue.
            pos += BLOCK;
            continue;
        }
        if !header_checksum_ok(block) {
            return Err(ArchiveError::Invalid("tar header checksum mismatch"));
        }

        let typeflag = block[156];
        let header_size = parse_u64(&block[124..136])?;
        let data_start = pos + BLOCK;
        let data_end = data_start
            .checked_add(header_size as usize)
            .filter(|&e| e <= data.len())
            .ok_or(ArchiveError::Invalid("tar truncated in file data"))?;
        let next = data_start + (header_size as usize).div_ceil(BLOCK) * BLOCK;

        match typeflag {
            b'x' => {
                pending.pax = parse_pax(&data[data_start..data_end])?;
                pos = next;
                continue;
            }
            b'g' => {
                global_pax = GlobalPax::from_records(parse_pax(&data[data_start..data_end])?);
                pos = next;
                continue;
            }
            b'L' | b'N' => {
                pending.long_name = Some(parse_string(&data[data_start..data_end]));
                pos = next;
                continue;
            }
            b'K' => {
                pending.long_link = Some(parse_string(&data[data_start..data_end]));
                pos = next;
                continue;
            }
            b'V' => {
                // Volume header: not a file.
                pos = next;
                continue;
            }
            _ => {}
        }

        // Effective pax records: global first, per-file overrides,
        // viewed without cloning the global header per entry.
        let pax = EffectivePax {
            global: &global_pax,
            pending: &pending.pax,
        };

        let mut name = parse_string(&block[0..100]);
        let magic = &block[257..263];
        if (magic == b"ustar\0" || magic == b"ustar ") && block[345] != 0 {
            let prefix = parse_string(&block[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        if let Some(long) = pending.long_name.take() {
            name = long;
        }
        if let Some(path) = pax.get("path") {
            if pax.from_global("path") {
                global_expansion_left =
                    global_expansion_left
                        .checked_sub(path.len())
                        .ok_or_else(|| {
                            ArchiveError::LimitExceeded(
                                "tar global pax expansion budget exceeded".to_string(),
                            )
                        })?;
            }
            name = path.to_string();
        }

        let mut link_name = {
            let l = parse_string(&block[157..257]);
            if l.is_empty() {
                None
            } else {
                Some(l)
            }
        };
        if let Some(long) = pending.long_link.take() {
            link_name = Some(long);
        }
        if let Some(linkpath) = pax.get("linkpath") {
            if pax.from_global("linkpath") {
                global_expansion_left = global_expansion_left
                    .checked_sub(linkpath.len())
                    .ok_or_else(|| {
                        ArchiveError::LimitExceeded(
                            "tar global pax expansion budget exceeded".to_string(),
                        )
                    })?;
            }
            link_name = Some(linkpath.to_string());
        }

        let mode = parse_u64(&block[100..108])? as u32;
        let mut mtime = parse_number(&block[136..148])? as i64;
        if let Some(m) = pax.get("mtime") {
            if let Ok(f) = m.parse::<f64>() {
                mtime = f.trunc() as i64;
            }
        }

        let mut size = header_size;
        if let Some(s) = pax.get("size") {
            size = s
                .parse()
                .map_err(|_| ArchiveError::Invalid("pax size not a number"))?;
        }

        let kind = match typeflag {
            b'0' | 0 | b'7' | b'S' => TarKind::File,
            b'5' | b'D' => TarKind::Dir,
            b'2' => TarKind::Symlink,
            b'1' => TarKind::Hardlink,
            b'3' => TarKind::CharDevice,
            b'4' => TarKind::BlockDevice,
            b'6' => TarKind::Fifo,
            other => TarKind::Other(other),
        };
        let kind = if kind == TarKind::File && name.ends_with('/') {
            TarKind::Dir
        } else {
            kind
        };

        // Sparse handling. `entry_data_offset`/`stored_size` describe the
        // chunk bytes; `next` above already skips the full stored data.
        let mut entry_data_offset = data_start;
        let mut stored_size = header_size;
        let mut sparse: Option<Vec<(u64, u64)>> = None;

        if typeflag == b'S' {
            // GNU old sparse: 4 map entries in the header at 386, then
            // optional extension blocks (21 entries each) before the data.
            let mut map = Vec::new();
            let read_map = |hdr: &[u8], count: usize, map: &mut Vec<(u64, u64)>| -> Result<()> {
                for i in 0..count {
                    let off = parse_u64(&hdr[386 + i * 24..386 + i * 24 + 12])?;
                    let len = parse_u64(&hdr[386 + i * 24 + 12..386 + i * 24 + 24])?;
                    if len > 0 {
                        map.push((off, len));
                    }
                }
                Ok(())
            };
            read_map(block, 4, &mut map)?;
            let real_size = parse_u64(&block[483..495])?;
            let mut ext_pos = data_start;
            let mut is_extended = block[482] != 0;
            while is_extended {
                let ext = data
                    .get(ext_pos..ext_pos + BLOCK)
                    .ok_or(ArchiveError::Invalid("tar truncated in sparse extension"))?;
                for i in 0..21 {
                    let off = parse_u64(&ext[i * 24..i * 24 + 12])?;
                    let len = parse_u64(&ext[i * 24 + 12..i * 24 + 24])?;
                    if len > 0 {
                        map.push((off, len));
                    }
                }
                is_extended = ext[504] != 0;
                ext_pos += BLOCK;
            }
            entry_data_offset = ext_pos;
            size = real_size;
            stored_size = sparse_stored_size(&map)?;
            sparse = Some(map);
            entries.push(TarEntry {
                name,
                kind,
                size,
                mode,
                mtime,
                link_name,
                data_offset: entry_data_offset,
                stored_size,
                sparse,
            });
            pending.pax.clear();
            // Data follows any extension blocks.
            pos = entry_data_offset + (header_size as usize).div_ceil(BLOCK) * BLOCK;
            continue;
        }

        if let Some(major) = pax.get("GNU.sparse.major") {
            match major {
                "1" => {
                    // Map is text at the start of the data, padded to a
                    // 512 boundary: count, then offset/length lines.
                    if let Some(n) = pax.get("GNU.sparse.name") {
                        name = n.to_string();
                    }
                    if let Some(r) = pax.get("GNU.sparse.realsize") {
                        size = r
                            .parse()
                            .map_err(|_| ArchiveError::Invalid("sparse realsize"))?;
                    }
                    let map = parse_sparse_map_text(&data[data_start..data_end])?;
                    let map_bytes = sparse_map_text_len(&data[data_start..data_end])?;
                    entry_data_offset = data_start + map_bytes.div_ceil(BLOCK) * BLOCK;
                    stored_size = sparse_stored_size(&map)?;
                    sparse = Some(map);
                }
                _ => {
                    return Err(ArchiveError::Unsupported("GNU.sparse major version"));
                }
            }
        } else if pax.get("GNU.sparse.map").is_some() {
            // 0.1: map in pax header, data is just the chunks.
            if let Some(n) = pax.get("GNU.sparse.name") {
                name = n.to_string();
            }
            if let Some(r) = pax.get("GNU.sparse.size") {
                size = r
                    .parse()
                    .map_err(|_| ArchiveError::Invalid("sparse size"))?;
            }
            let map_str = pax.get("GNU.sparse.map").unwrap();
            if pax.from_global("GNU.sparse.map") {
                global_expansion_left = global_expansion_left
                    .checked_sub(map_str.len())
                    .ok_or_else(|| {
                        ArchiveError::LimitExceeded(
                            "tar global pax expansion budget exceeded".to_string(),
                        )
                    })?;
            }
            let nums: Vec<u64> = map_str
                .split(',')
                .map(|s| s.trim().parse())
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| ArchiveError::Invalid("GNU.sparse.map"))?;
            if nums.len() % 2 != 0 {
                return Err(ArchiveError::Invalid("GNU.sparse.map odd length"));
            }
            let map: Vec<(u64, u64)> = nums.chunks(2).map(|c| (c[0], c[1])).collect();
            stored_size = sparse_stored_size(&map)?;
            sparse = Some(map);
        } else if pax.has_sparse_offset() {
            // 0.0: repeated offset/numbytes record pairs.
            if let Some(r) = pax.get("GNU.sparse.size") {
                size = r
                    .parse()
                    .map_err(|_| ArchiveError::Invalid("sparse size"))?;
            }
            let mut map = Vec::new();
            let mut cur_off: Option<u64> = None;
            for (k, v) in pax.sparse_records() {
                if sparse_records_left == 0 {
                    return Err(ArchiveError::LimitExceeded(
                        "tar sparse 0.0 record expansion budget exceeded".to_string(),
                    ));
                }
                sparse_records_left -= 1;
                match k.as_str() {
                    "GNU.sparse.offset" => {
                        cur_off = Some(
                            v.parse()
                                .map_err(|_| ArchiveError::Invalid("sparse offset"))?,
                        );
                    }
                    "GNU.sparse.numbytes" => {
                        let len: u64 = v
                            .parse()
                            .map_err(|_| ArchiveError::Invalid("sparse numbytes"))?;
                        let off = cur_off
                            .take()
                            .ok_or(ArchiveError::Invalid("sparse numbytes without offset"))?;
                        if len > 0 {
                            map.push((off, len));
                        }
                    }
                    _ => {}
                }
            }
            stored_size = sparse_stored_size(&map)?;
            sparse = Some(map);
        }

        entries.push(TarEntry {
            name,
            kind,
            size,
            mode,
            mtime,
            link_name,
            data_offset: entry_data_offset,
            stored_size,
            sparse,
        });
        pending.pax.clear();
        pos = next;
    }
    Ok(entries)
}

/// Total stored chunk bytes of a sparse map. Chunk lengths
/// are hostile u64s; a plain sum overflowed at list time
/// (panic in debug, wrap past the extraction ratio budget
/// in release).
fn sparse_stored_size(map: &[(u64, u64)]) -> Result<u64> {
    map.iter()
        .try_fold(0u64, |a, &(_, len)| a.checked_add(len))
        .ok_or(ArchiveError::Invalid("sparse stored size overflow"))
}

fn sparse_map_text_len(data: &[u8]) -> Result<usize> {
    // Lines: count, then 2*count numbers. Return bytes through the last
    // newline of the map.
    let mut lines = 0usize;
    let mut needed = 1usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines += 1;
            if lines == 1 {
                let count: usize = std::str::from_utf8(&data[..i])
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .ok_or(ArchiveError::Invalid("sparse map count"))?;
                needed = count
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(1))
                    .ok_or(ArchiveError::Invalid("sparse map count"))?;
            }
            if lines == needed {
                return Ok(i + 1);
            }
        }
    }
    Err(ArchiveError::Invalid("sparse map truncated"))
}

fn parse_sparse_map_text(data: &[u8]) -> Result<Vec<(u64, u64)>> {
    let len = sparse_map_text_len(data)?;
    let text = std::str::from_utf8(&data[..len])
        .map_err(|_| ArchiveError::Invalid("sparse map not utf-8"))?;
    let mut nums = text.lines().map(|l| l.trim().parse::<u64>());
    let count = nums
        .next()
        .ok_or(ArchiveError::Invalid("sparse map empty"))?
        .map_err(|_| ArchiveError::Invalid("sparse map count"))?;
    let mut map = Vec::new();
    for _ in 0..count {
        let off = nums
            .next()
            .ok_or(ArchiveError::Invalid("sparse map truncated"))?
            .map_err(|_| ArchiveError::Invalid("sparse map offset"))?;
        let len = nums
            .next()
            .ok_or(ArchiveError::Invalid("sparse map truncated"))?
            .map_err(|_| ArchiveError::Invalid("sparse map length"))?;
        if len > 0 {
            map.push((off, len));
        }
    }
    Ok(map)
}

pub fn read_tar_entry(data: &[u8], entry: &TarEntry) -> Result<Vec<u8>> {
    if entry.kind != TarKind::File {
        return Err(ArchiveError::Invalid("tar entry is not a regular file"));
    }
    if entry.size > MAX_IN_MEMORY {
        return Err(ArchiveError::Unsupported(
            "tar entry too large to read into memory; extract instead",
        ));
    }
    match &entry.sparse {
        None => {
            let end = entry
                .data_offset
                .checked_add(entry.size as usize)
                .filter(|&e| e <= data.len())
                .ok_or(ArchiveError::Invalid("tar truncated in file data"))?;
            Ok(data[entry.data_offset..end].to_vec())
        }
        Some(map) => {
            let mut out = vec![0u8; entry.size as usize];
            let mut src = entry.data_offset;
            for &(off, len) in map {
                let src_end = src
                    .checked_add(len as usize)
                    .filter(|&e| e <= data.len())
                    .ok_or(ArchiveError::Invalid("tar truncated in sparse data"))?;
                let dst_start = usize::try_from(off)
                    .map_err(|_| ArchiveError::Invalid("sparse chunk past end of file"))?;
                let dst_end = off
                    .checked_add(len)
                    .and_then(|end| usize::try_from(end).ok())
                    .filter(|&end| end <= out.len())
                    .ok_or(ArchiveError::Invalid("sparse chunk past end of file"))?;
                out[dst_start..dst_end].copy_from_slice(&data[src..src_end]);
                src = src_end;
            }
            Ok(out)
        }
    }
}

/// [`extract_tar_with_report`] discarding the modification-time
/// warnings; prefer the report form where a status/result is shown.
pub fn extract_tar(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    Ok(extract_tar_with_report(data, dest)?.written)
}

/// Extract regular files and directories under `dest`, restoring
/// each entry's mtime. Symlinks, hardlinks, devices, and fifos are
/// skipped, never created (see module docs), so they are not
/// stamped either.
pub fn extract_tar_with_report(data: &[u8], dest: &Path) -> Result<ExtractionReport> {
    extract_tar_progress_with_report(data, dest, &mut |_, _| true)
}

/// [`extract_tar_with_report`] with progress and cooperative
/// cancellation between entries (see
/// [`crate::archive::ExtractProgress`]). Sparse entries count
/// their full logical size. Cancelling stops before the next
/// entry; files already written remain and are counted in
/// [`ArchiveError::Cancelled`].
pub fn extract_tar_progress_with_report(
    data: &[u8],
    dest: &Path,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = list_tar(data)?;
    // Pre-pass: unsafe names and the bomb budget (sparse entries are
    // ratio-checked against their stored chunk bytes, so a tiny
    // sparse map cannot `set_len` gigabytes) before writing anything.
    let mut budget = ExtractionBudget::default();
    for entry in &entries {
        match entry.kind {
            TarKind::Dir => {
                safe_join(dest, &entry.name)?;
                budget.check_entry(0, Some(0))?;
            }
            TarKind::File => {
                safe_join(dest, &entry.name)?;
                budget.check_entry(entry.size, Some(entry.stored_size))?;
            }
            _ => {}
        }
    }
    let total: u64 = entries
        .iter()
        .filter(|e| e.kind == TarKind::File)
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    for entry in &entries {
        match entry.kind {
            TarKind::Dir => {
                let path = create_contained_dir(&dest, &entry.name)?;
                mtimes.dir(&path, Some(entry.mtime));
            }
            TarKind::File => {
                if !progress(done, total) {
                    return Err(ArchiveError::Cancelled {
                        written: written.len(),
                    });
                }
                let (path, mut file) = open_contained_file(&dest, &entry.name)?;
                match &entry.sparse {
                    None => {
                        let end = entry
                            .data_offset
                            .checked_add(entry.size as usize)
                            .filter(|&e| e <= data.len())
                            .ok_or(ArchiveError::Invalid("tar truncated in file data"))?;
                        file.write_all(&data[entry.data_offset..end])?;
                    }
                    Some(map) => {
                        file.set_len(entry.size)?;
                        let mut src = entry.data_offset;
                        for &(off, len) in map {
                            let src_end = src
                                .checked_add(len as usize)
                                .filter(|&e| e <= data.len())
                                .ok_or(ArchiveError::Invalid("tar truncated in sparse data"))?;
                            if off.checked_add(len).is_none_or(|end| end > entry.size) {
                                return Err(ArchiveError::Invalid("sparse chunk past end of file"));
                            }
                            file.seek(SeekFrom::Start(off))?;
                            file.write_all(&data[src..src_end])?;
                            src = src_end;
                        }
                    }
                }
                // Stamp before applying the stored mode: a
                // read-only mode must not block the stamp. The
                // sparse set_len/writes above are done, and chmod
                // does not change mtime.
                drop(file);
                mtimes.file(&path, Some(entry.mtime));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = entry.mode & 0o777;
                    if mode != 0 {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
                    }
                }
                written.push(path);
                done = done.saturating_add(entry.size);
            }
            _ => {
                // Links/devices/fifos: deliberately not created.
            }
        }
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

// ---------- writer ----------

enum TarItem {
    File {
        name: String,
        data: Vec<u8>,
        mode: u32,
        mtime: i64,
    },
    Dir {
        name: String,
        mode: u32,
        mtime: i64,
    },
    Symlink {
        name: String,
        target: String,
        mtime: i64,
    },
}

#[derive(Default)]
pub struct TarWriter {
    items: Vec<TarItem>,
}

impl TarWriter {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add_file(&mut self, name: &str, data: &[u8], mode: u32, mtime: i64) {
        self.items.push(TarItem::File {
            name: name.to_string(),
            data: data.to_vec(),
            mode,
            mtime,
        });
    }
    pub fn add_dir(&mut self, name: &str, mode: u32, mtime: i64) {
        let mut n = name.to_string();
        if !n.ends_with('/') {
            n.push('/');
        }
        self.items.push(TarItem::Dir {
            name: n,
            mode,
            mtime,
        });
    }
    pub fn add_symlink(&mut self, name: &str, target: &str, mtime: i64) {
        self.items.push(TarItem::Symlink {
            name: name.to_string(),
            target: target.to_string(),
            mtime,
        });
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out = Vec::new();
        for item in &self.items {
            let (name, size, typeflag, mode, mtime, link, payload): (
                &str,
                u64,
                u8,
                u32,
                i64,
                &str,
                &[u8],
            ) = match item {
                TarItem::File {
                    name,
                    data,
                    mode,
                    mtime,
                } => (name, data.len() as u64, b'0', *mode, *mtime, "", data),
                TarItem::Dir { name, mode, mtime } => (name, 0, b'5', *mode, *mtime, "", &[]),
                TarItem::Symlink {
                    name,
                    target,
                    mtime,
                } => (name, 0, b'2', 0o777, *mtime, target, &[]),
            };
            write_header(&mut out, name, size, typeflag, mode, mtime, link);
            out.extend_from_slice(payload);
            let pad = (BLOCK - payload.len() % BLOCK) % BLOCK;
            out.resize(out.len() + pad, 0);
        }
        out.resize(out.len() + 2 * BLOCK, 0);
        // Pad to the traditional 10240-byte record size.
        let rem = out.len() % 10240;
        if rem != 0 {
            out.resize(out.len() + (10240 - rem), 0);
        }
        out
    }
}

/// Streaming tar writer: each entry is written to the inner sink as
/// it is added, so file contents are copied from a reader in bounded
/// chunks instead of being collected in memory (contrast
/// [`TarWriter`], which stays for in-memory payloads such as `.deb`
/// members and test fixtures).
///
/// Headers are byte-identical to [`TarWriter`]'s (same ustar/pax
/// rules via `write_header`); [`TarStreamWriter::finish`] appends
/// the two zero end blocks and pads to the traditional 10240-byte
/// record size, exactly like [`TarWriter::finish`].
///
/// After any error the stream is poisoned — a partial entry may
/// already be on the sink — so callers should discard the output
/// (the app compresses to a temp file and renames only on success).
pub struct TarStreamWriter<W: Write> {
    inner: W,
    /// Bytes handed to `inner` so far; drives the record padding in
    /// `finish`. Only counted after a successful write.
    written: u64,
}

impl<W: Write> TarStreamWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// The inner writer, without writing the end blocks or record
    /// padding (the result is a truncated archive; `finish` is the
    /// normal way out).
    pub fn into_inner(self) -> W {
        self.inner
    }

    fn write_counted(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    fn write_entry_header(
        &mut self,
        name: &str,
        size: u64,
        typeflag: u8,
        mode: u32,
        mtime: i64,
        link: &str,
    ) -> std::io::Result<()> {
        // Bounded: one ustar block plus at most a small pax header.
        let mut header = Vec::new();
        write_header(&mut header, name, size, typeflag, mode, mtime, link);
        self.write_counted(&header)
    }

    /// Stream one regular file: header for `size` bytes, then exactly
    /// `size` bytes copied from `reader`, then 512-byte padding.
    /// Returns the number of content bytes copied (always `size` on
    /// success). A reader that ends early — the file shrank between
    /// sizing and reading — is an [`std::io::ErrorKind::InvalidData`]
    /// error rather than a silently short entry; bytes beyond
    /// `size` are left unread (the file grew; the header already
    /// promised `size`).
    pub fn add_file_reader(
        &mut self,
        name: &str,
        size: u64,
        reader: &mut dyn Read,
        mode: u32,
        mtime: i64,
    ) -> std::io::Result<u64> {
        self.write_entry_header(name, size, b'0', mode, mtime, "")?;
        let copied = std::io::copy(&mut reader.take(size), &mut self.inner)?;
        self.written += copied;
        if copied != size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "tar entry {name:?} shrank while reading: header promised {size} bytes, reader gave {copied}"
                ),
            ));
        }
        let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        if pad > 0 {
            self.write_counted(&[0u8; BLOCK][..pad as usize])?;
        }
        Ok(copied)
    }

    /// [`TarStreamWriter::add_file_reader`] for an in-memory slice.
    pub fn add_file(
        &mut self,
        name: &str,
        data: &[u8],
        mode: u32,
        mtime: i64,
    ) -> std::io::Result<()> {
        let mut slice = data;
        self.add_file_reader(name, data.len() as u64, &mut slice, mode, mtime)?;
        Ok(())
    }

    pub fn add_dir(&mut self, name: &str, mode: u32, mtime: i64) -> std::io::Result<()> {
        let mut n = name.to_string();
        if !n.ends_with('/') {
            n.push('/');
        }
        self.write_entry_header(&n, 0, b'5', mode, mtime, "")
    }

    pub fn add_symlink(&mut self, name: &str, target: &str, mtime: i64) -> std::io::Result<()> {
        self.write_entry_header(name, 0, b'2', 0o777, mtime, target)
    }

    /// Write the two zero end blocks, pad to a 10240-byte record,
    /// flush, and return the inner writer (so a wrapping
    /// [`GzipWriter`] can then be finished in turn).
    pub fn finish(mut self) -> std::io::Result<W> {
        self.write_counted(&[0u8; 2 * BLOCK])?;
        let rem = self.written % 10240;
        if rem != 0 {
            let pad = (10240 - rem) as usize;
            self.write_counted(&vec![0u8; pad])?;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

fn write_octal(field: &mut [u8], value: u64) {
    let s = format!("{:0width$o}", value, width = field.len() - 1);
    field[..s.len()].copy_from_slice(s.as_bytes());
    field[s.len()] = 0;
}

fn fits_octal(value: u64, field_len: usize) -> bool {
    value < 8u64.pow((field_len - 1) as u32)
}

/// Split `name` into ustar (prefix, name) if a clean split exists.
fn split_prefix(name: &str) -> Option<(&str, &str)> {
    if name.len() <= 100 {
        return Some(("", name));
    }
    // Find a '/' such that prefix <= 155 and rest <= 100.
    for (i, b) in name.bytes().enumerate() {
        if b == b'/' && i <= 155 && name.len() - i - 1 <= 100 && name.len() - i - 1 > 0 {
            return Some((&name[..i], &name[i + 1..]));
        }
    }
    None
}

fn pax_record(out: &mut Vec<u8>, key: &str, value: &str) {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    while len.to_string().len() + body.len() != len {
        len = len.to_string().len() + body.len();
    }
    out.extend_from_slice(len.to_string().as_bytes());
    out.extend_from_slice(body.as_bytes());
}

fn write_header(
    out: &mut Vec<u8>,
    name: &str,
    size: u64,
    typeflag: u8,
    mode: u32,
    mtime: i64,
    link: &str,
) {
    // Decide what needs a pax extended header.
    let mut pax = Vec::new();
    let (prefix, short_name) = match split_prefix(name) {
        Some((p, n)) => (p.to_string(), n.to_string()),
        None => {
            pax_record(&mut pax, "path", name);
            (String::new(), name.chars().take(100).collect())
        }
    };
    let short_link = if link.len() <= 100 {
        link.to_string()
    } else {
        pax_record(&mut pax, "linkpath", link);
        link.chars().take(100).collect()
    };
    let size_field_ok = fits_octal(size, 12);
    if !size_field_ok {
        pax_record(&mut pax, "size", &size.to_string());
    }
    let mtime_field_ok = mtime >= 0 && fits_octal(mtime as u64, 12);
    if !mtime_field_ok {
        pax_record(&mut pax, "mtime", &mtime.to_string());
    }

    if !pax.is_empty() {
        // Pax header entry itself is a plain ustar header named after the
        // file, in the conventional PaxHeaders directory.
        let base = name.rsplit('/').next().unwrap_or(name);
        let pax_name = format!("./PaxHeaders/{base}");
        let pax_name = if pax_name.len() <= 100 {
            pax_name
        } else {
            "./PaxHeaders/pax".to_string()
        };
        write_ustar_header(out, "", &pax_name, pax.len() as u64, b'x', 0o644, 0, "");
        out.extend_from_slice(&pax);
        let pad = (BLOCK - pax.len() % BLOCK) % BLOCK;
        out.resize(out.len() + pad, 0);
    }

    write_ustar_header(
        out,
        &prefix,
        &short_name,
        if size_field_ok { size } else { 0 },
        typeflag,
        mode,
        if mtime_field_ok { mtime } else { 0 },
        &short_link,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_ustar_header(
    out: &mut Vec<u8>,
    prefix: &str,
    name: &str,
    size: u64,
    typeflag: u8,
    mode: u32,
    mtime: i64,
    link: &str,
) {
    let mut h = [0u8; BLOCK];
    let name_b = name.as_bytes();
    h[..name_b.len().min(100)].copy_from_slice(&name_b[..name_b.len().min(100)]);
    write_octal(&mut h[100..108], mode as u64);
    write_octal(&mut h[108..116], 0); // uid
    write_octal(&mut h[116..124], 0); // gid
    write_octal(&mut h[124..136], size);
    write_octal(&mut h[136..148], mtime.max(0) as u64);
    h[148..156].fill(b' ');
    h[156] = typeflag;
    let link_b = link.as_bytes();
    h[157..157 + link_b.len().min(100)].copy_from_slice(&link_b[..link_b.len().min(100)]);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let prefix_b = prefix.as_bytes();
    h[345..345 + prefix_b.len().min(155)].copy_from_slice(&prefix_b[..prefix_b.len().min(155)]);
    let checksum: u32 = h.iter().map(|&b| b as u32).sum();
    let s = format!("{checksum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    out.extend_from_slice(&h);
}

/// Write `files` as a plain tar at `path` (mode `0o644`, mtime 0),
/// streaming through [`TarStreamWriter`] so the archive itself is
/// never materialized in memory.
pub fn write_tar_file(path: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    let file = fs::File::create(path)?;
    let mut writer = TarStreamWriter::new(std::io::BufWriter::new(file));
    for (name, data) in files {
        writer.add_file(name, data, 0o644, 0)?;
    }
    let mut sink = writer.finish()?;
    sink.flush()?;
    Ok(())
}

// ---------- gzip ----------

struct GzipHeader {
    header_len: usize,
    filename: Option<String>,
    mtime: u32,
}

fn parse_gzip_header(data: &[u8]) -> Result<GzipHeader> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B {
        return Err(ArchiveError::Invalid("not gzip data"));
    }
    if data[2] != 8 {
        return Err(ArchiveError::Unsupported("gzip compression method"));
    }
    let flags = data[3];
    if flags & 0xE0 != 0 {
        return Err(ArchiveError::Invalid("gzip reserved flag bits set"));
    }
    let mtime = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let mut pos = 10;
    if flags & 0x04 != 0 {
        // FEXTRA
        let xlen = u16::from_le_bytes([
            *data
                .get(pos)
                .ok_or(ArchiveError::Invalid("gzip truncated"))?,
            *data
                .get(pos + 1)
                .ok_or(ArchiveError::Invalid("gzip truncated"))?,
        ]) as usize;
        pos += 2 + xlen;
    }
    let mut filename = None;
    for bit in [0x08u8, 0x10] {
        // FNAME, then FCOMMENT: NUL-terminated Latin-1.
        if flags & bit != 0 {
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                return Err(ArchiveError::Invalid("gzip truncated in header string"));
            }
            if bit == 0x08 {
                filename = Some(
                    data[start..pos]
                        .iter()
                        .map(|&b| b as char)
                        .collect::<String>(),
                );
            }
            pos += 1;
        }
    }
    if flags & 0x02 != 0 {
        // FHCRC: low 16 bits of the header CRC-32.
        let stored = u16::from_le_bytes([
            *data
                .get(pos)
                .ok_or(ArchiveError::Invalid("gzip truncated"))?,
            *data
                .get(pos + 1)
                .ok_or(ArchiveError::Invalid("gzip truncated"))?,
        ]);
        if stored != (crc32(&data[..pos]) & 0xFFFF) as u16 {
            return Err(ArchiveError::Invalid("gzip header crc mismatch"));
        }
        pos += 2;
    }
    if pos > data.len() {
        return Err(ArchiveError::Invalid("gzip truncated"));
    }
    Ok(GzipHeader {
        header_len: pos,
        filename,
        mtime,
    })
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 8
}

/// Filename stored in the first gzip member's header, if any.
pub fn gzip_filename(data: &[u8]) -> Option<String> {
    parse_gzip_header(data).ok().and_then(|h| h.filename)
}

/// Modification time stored in the first gzip member's header
/// (0 means "not recorded").
pub fn gzip_mtime(data: &[u8]) -> Option<u32> {
    parse_gzip_header(data).ok().map(|h| h.mtime)
}

pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    gunzip_capped(data, ExtractionLimits::default().max_total_bytes)
}

/// [`gunzip`] with a hard cap on total decompressed bytes across all
/// members, enforced during inflate.
pub fn gunzip_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let header = parse_gzip_header(&data[pos..])?;
        let body_start = pos + header.header_len;
        let remaining = max_output.saturating_sub(out.len() as u64);
        let (chunk, consumed) = inflate_consumed_capped(&data[body_start..], remaining)?;
        let trailer = body_start + consumed;
        let trailer_bytes = data
            .get(trailer..trailer + 8)
            .ok_or(ArchiveError::Invalid("gzip truncated in trailer"))?;
        let expected_crc = u32::from_le_bytes(trailer_bytes[0..4].try_into().unwrap());
        let expected_size = u32::from_le_bytes(trailer_bytes[4..8].try_into().unwrap());
        let actual_crc = crc32(&chunk);
        if actual_crc != expected_crc {
            return Err(ArchiveError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        if chunk.len() as u64 % (1 << 32) != expected_size as u64 {
            return Err(ArchiveError::Invalid("gzip size mismatch"));
        }
        out.extend_from_slice(&chunk);
        pos = trailer + 8;
        if pos >= data.len() {
            break;
        }
        // Another member must follow; trailing garbage is an error.
        if !is_gzip(&data[pos..]) {
            return Err(ArchiveError::Invalid("garbage after gzip member"));
        }
    }
    Ok(out)
}

pub fn gzip(data: &[u8], mtime: u32, filename: Option<&str>) -> Vec<u8> {
    gzip_level(data, mtime, filename, 6)
}

/// [`gzip`] at a DEFLATE effort level (see
/// [`crate::archive::deflate_level`]); XFL marks level 9 / 1
/// the way zlib does.
pub fn gzip_level(data: &[u8], mtime: u32, filename: Option<&str>, level: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x1F, 0x8B, 8]);
    out.push(if filename.is_some() { 0x08 } else { 0 });
    out.extend_from_slice(&mtime.to_le_bytes());
    out.push(match level {
        9.. => 2,
        0..=1 => 4,
        _ => 0,
    }); // XFL
    out.push(255); // OS = unknown
    if let Some(name) = filename {
        // Header strings are Latin-1; replace anything outside it.
        for ch in name.chars() {
            out.push(if (ch as u32) < 256 && ch != '\0' {
                ch as u8
            } else {
                b'?'
            });
        }
        out.push(0);
    }
    out.extend_from_slice(&deflate_level(data, level));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&((data.len() as u64 % (1u64 << 32)) as u32).to_le_bytes());
    out
}

/// Uncompressed bytes buffered per gzip member by [`GzipWriter`].
/// Each member is compressed with [`gzip_level`], whose DEFLATE
/// tables scale with the input, so this cap is what bounds the
/// streaming writer's memory (plus one compressed member).
const GZIP_MEMBER_BYTES: usize = 1 << 20;

/// Streaming gzip writer: buffers up to 1 MiB of input, then emits
/// it as one complete gzip member (via [`gzip_level`]) to the inner
/// sink. Multi-member output is standard gzip — [`gunzip`] and
/// external tools concatenate members transparently — and the
/// filename, when given, is stored in the first member only, as
/// with a single-member stream.
///
/// Nothing is written for empty input until
/// [`GzipWriter::finish`], which emits exactly one empty member;
/// a stream whose input ends exactly on a member boundary gets no
/// trailing empty member. [`Write::flush`] only flushes the inner
/// sink — it never cuts a member short — so member boundaries stay
/// at 1 MiB regardless of how the caller chunks or flushes.
pub struct GzipWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
    mtime: u32,
    filename: Option<String>,
    level: u8,
    wrote_member: bool,
}

impl<W: Write> GzipWriter<W> {
    /// Level 6 (the [`gzip`] default).
    pub fn new(inner: W, mtime: u32, filename: Option<&str>) -> Self {
        Self::with_level(inner, mtime, filename, 6)
    }

    pub fn with_level(inner: W, mtime: u32, filename: Option<&str>, level: u8) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(GZIP_MEMBER_BYTES),
            mtime,
            filename: filename.map(str::to_string),
            level,
            wrote_member: false,
        }
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Compress the buffered bytes as one member. Caller guarantees
    /// the buffer is full, or that this is the final (possibly
    /// empty, possibly only) member.
    fn emit_member(&mut self) -> std::io::Result<()> {
        let filename = if self.wrote_member {
            None
        } else {
            self.filename.as_deref()
        };
        let member = gzip_level(&self.buf, self.mtime, filename, self.level);
        self.inner.write_all(&member)?;
        self.buf.clear();
        self.wrote_member = true;
        Ok(())
    }

    /// Emit the buffered remainder as the final member (one empty
    /// member when nothing was ever written), flush, and return the
    /// inner writer.
    pub fn finish(mut self) -> std::io::Result<W> {
        if !self.buf.is_empty() || !self.wrote_member {
            self.emit_member()?;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for GzipWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        // Slice large writes through the fixed buffer so a single
        // huge `write` never grows it past one member.
        while !data.is_empty() {
            let room = GZIP_MEMBER_BYTES - self.buf.len();
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == GZIP_MEMBER_BYTES {
                self.emit_member()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Deliberately does not emit a partial member (see the
        // type docs); only the inner sink is flushed.
        self.inner.flush()
    }
}

pub fn list_tar_gz(data: &[u8]) -> Result<Vec<TarEntry>> {
    list_tar(&gunzip(data)?)
}

pub fn extract_tar_gz(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    extract_tar(&gunzip(data)?, dest)
}

/// [`extract_tar_with_report`] over a gzip-wrapped tar. The gzip
/// wrapper's own header mtime is not an entry time and is ignored;
/// the tar entries' mtimes are restored.
pub fn extract_tar_gz_with_report(data: &[u8], dest: &Path) -> Result<ExtractionReport> {
    extract_tar_with_report(&gunzip(data)?, dest)
}

/// [`extract_tar_gz_with_report`] with progress and
/// cancellation (see [`extract_tar_progress_with_report`]);
/// the gzip unwrap itself is one in-memory step before the
/// first progress call.
pub fn extract_tar_gz_progress_with_report(
    data: &[u8],
    dest: &Path,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    extract_tar_progress_with_report(&gunzip(data)?, dest, progress)
}

/// Write `files` as a `.tar.gz` at `path` (mode `0o644`, mtime 0),
/// streaming tar bytes through [`GzipWriter`] into the file so
/// neither the tar nor the gzip output is materialized in memory.
pub fn write_tar_gz_file(path: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    let file = fs::File::create(path)?;
    let gzip = GzipWriter::new(std::io::BufWriter::new(file), 0, None);
    let mut writer = TarStreamWriter::new(gzip);
    for (name, data) in files {
        writer.add_file(name, data, 0o644, 0)?;
    }
    let gzip = writer.finish()?;
    let mut sink = gzip.finish()?;
    sink.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|c| {
                let s = std::str::from_utf8(c).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-tar-test-{}-{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn check_standard_fixture(data: &[u8]) {
        let entries = list_tar(data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"hello.txt"), "{names:?}");
        assert!(names.contains(&"dir/nested/data.bin"), "{names:?}");
        assert!(names.contains(&"dir/empty.txt"), "{names:?}");
        assert!(names.contains(&"ünïcodé-名前.txt"), "{names:?}");
        let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
        assert_eq!(hello.kind, TarKind::File);
        assert_eq!(hello.mtime, 1_700_000_000);
        assert_eq!(hello.mode & 0o777, 0o644);
        assert_eq!(
            read_tar_entry(data, hello).unwrap(),
            b"Hello, unify explorer!\n".repeat(10)
        );
        let bin = entries
            .iter()
            .find(|e| e.name == "dir/nested/data.bin")
            .unwrap();
        let expect: Vec<u8> = (0..256).map(|i| i as u8).collect::<Vec<_>>().repeat(4);
        assert_eq!(read_tar_entry(data, bin).unwrap(), expect);
        let link = entries.iter().find(|e| e.name == "link.txt").unwrap();
        assert_eq!(link.kind, TarKind::Symlink);
        assert_eq!(link.link_name.as_deref(), Some("hello.txt"));
        assert!(entries
            .iter()
            .any(|e| e.is_dir() && e.name.starts_with("dir")));
    }

    #[test]
    fn chief0211_global_pax_indexed_and_zero_blocks_skipped() {
        fn append(out: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
            write_ustar_header(out, "", name, payload.len() as u64, typeflag, 0o644, 0, "");
            out.extend_from_slice(payload);
            let pad = (BLOCK - payload.len() % BLOCK) % BLOCK;
            out.resize(out.len() + pad, 0);
        }
        // Global header: last mtime wins, a large comment record is
        // indexed once instead of cloned per entry.
        let mut global = Vec::new();
        pax_record(&mut global, "mtime", "111");
        pax_record(&mut global, "comment", &"x".repeat(8192));
        pax_record(&mut global, "mtime", "112");
        let mut data = Vec::new();
        append(&mut data, "global", b'g', &global);
        append(&mut data, "a.txt", b'0', b"a");
        // Per-file pax overrides the global value.
        let mut local = Vec::new();
        pax_record(&mut local, "mtime", "222");
        append(&mut data, "pax", b'x', &local);
        append(&mut data, "b.txt", b'0', b"b");
        // Lone zero blocks mid-archive are skipped; trailing zero
        // blocks end the listing (without rescanning the tail).
        data.resize(data.len() + BLOCK * 3, 0);
        append(&mut data, "c.txt", b'0', b"c");
        data.resize(data.len() + BLOCK * 64, 0);
        let entries = list_tar(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt"]);
        assert_eq!(entries[0].mtime, 112);
        assert_eq!(entries[1].mtime, 222);
        assert_eq!(entries[2].mtime, 112);
    }

    #[test]
    fn chief0211_global_sparse_pairs_ordered_and_expansion_bounded() {
        fn append(out: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
            write_ustar_header(out, "", name, payload.len() as u64, typeflag, 0o644, 0, "");
            out.extend_from_slice(payload);
            let pad = (BLOCK - payload.len() % BLOCK) % BLOCK;
            out.resize(out.len() + pad, 0);
        }
        // Small case: global sparse 0.0 pairs keep order, per-file
        // pairs append after them, and a later entry reuses only
        // the global pairs.
        let mut global = Vec::new();
        pax_record(&mut global, "GNU.sparse.size", "100");
        pax_record(&mut global, "GNU.sparse.offset", "0");
        pax_record(&mut global, "GNU.sparse.numbytes", "2");
        pax_record(&mut global, "GNU.sparse.offset", "10");
        pax_record(&mut global, "GNU.sparse.numbytes", "3");
        let mut data = Vec::new();
        append(&mut data, "global", b'g', &global);
        let mut local = Vec::new();
        pax_record(&mut local, "GNU.sparse.offset", "20");
        pax_record(&mut local, "GNU.sparse.numbytes", "1");
        append(&mut data, "pax", b'x', &local);
        append(&mut data, "a.bin", b'0', b"abcdef");
        append(&mut data, "b.bin", b'0', b"ghijk");
        let entries = list_tar(&data).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].size, 100);
        assert_eq!(entries[0].sparse, Some(vec![(0, 2), (10, 3), (20, 1)]));
        assert_eq!(entries[0].stored_size, 6);
        assert_eq!(entries[1].sparse, Some(vec![(0, 2), (10, 3)]));
        assert_eq!(entries[1].stored_size, 5);

        // Hostile case: ~20k zero-length global pairs re-expanded
        // over 10k zero-size entries must be refused by the
        // cumulative budget, not retained/scanned per entry.
        let mut global = Vec::new();
        pax_record(&mut global, "GNU.sparse.size", "1000000");
        for _ in 0..20_000 {
            pax_record(&mut global, "GNU.sparse.offset", "0");
            pax_record(&mut global, "GNU.sparse.numbytes", "0");
        }
        let mut data = Vec::new();
        append(&mut data, "global", b'g', &global);
        for i in 0..10_000 {
            append(&mut data, &format!("f{i}"), b'0', b"");
        }
        assert!(matches!(
            list_tar(&data),
            Err(ArchiveError::LimitExceeded(_))
        ));
    }

    #[test]
    fn python_ustar_and_pax_fixtures() {
        // Generated with Python tarfile (USTAR_FORMAT / PAX_FORMAT).
        check_standard_fixture(&fixture(include_str!("tar_fixture_ustar.hex")));
        check_standard_fixture(&fixture(include_str!("tar_fixture_pax.hex")));
    }

    #[test]
    fn long_names_pax_and_gnu() {
        let long = format!("{}/{}/deep.txt", "a".repeat(60), "b".repeat(60));
        for hex in [
            include_str!("tar_fixture_pax_long.hex"),
            include_str!("tar_fixture_gnu_long.hex"),
        ] {
            let data = fixture(hex);
            let entries = list_tar(&data).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, long);
            assert_eq!(
                read_tar_entry(&data, &entries[0]).unwrap(),
                b"long path content"
            );
        }
    }

    #[test]
    fn sparse_all_formats() {
        // GNU 'S', pax GNU.sparse 1.0, and pax 0.0; each verified readable
        // by GNU tar and Python tarfile before embedding.
        for hex in [
            include_str!("tar_fixture_gnu_sparse.hex"),
            include_str!("tar_fixture_pax_sparse.hex"),
            include_str!("tar_fixture_pax_sparse0.hex"),
        ] {
            let data = fixture(hex);
            let entries = list_tar(&data).unwrap();
            assert_eq!(entries.len(), 1, "{entries:?}");
            let e = &entries[0];
            assert_eq!(e.name, "sparse.bin");
            assert_eq!(e.size, 200_004);
            assert!(e.sparse.is_some());
            let content = read_tar_entry(&data, e).unwrap();
            assert_eq!(content.len(), 200_004);
            assert_eq!(&content[..5], b"START");
            assert_eq!(&content[200_000..], b"END!");
            assert!(content[5..200_000].iter().all(|&b| b == 0));
            // Extraction seeks rather than materializing zeros.
            let dir = tempdir("sparse");
            let written = extract_tar(&data, &dir).unwrap();
            assert_eq!(written.len(), 1);
            let on_disk = fs::read(&written[0]).unwrap();
            assert_eq!(on_disk, content);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn gzip_fixtures() {
        // Python gzip module output.
        let tgz = fixture(include_str!("tar_fixture_ustar_gz.hex"));
        assert_eq!(gzip_filename(&tgz).as_deref(), Some("ustar.tar"));
        let entries = list_tar_gz(&tgz).unwrap();
        assert!(entries.iter().any(|e| e.name == "hello.txt"));

        let plain = fixture(include_str!("tar_fixture_plain_gz.hex"));
        assert_eq!(gzip_filename(&plain).as_deref(), Some("plain.txt"));
        assert_eq!(gunzip(&plain).unwrap(), b"plain gzip content ".repeat(20));

        let multi = fixture(include_str!("tar_fixture_multi_gz.hex"));
        assert_eq!(gunzip(&multi).unwrap(), b"first-second");
    }

    #[test]
    fn gzip_roundtrip_and_corruption() {
        for data in [&b""[..], b"x", &vec![7u8; 100_000][..]] {
            let packed = gzip(data, 1_700_000_000, Some("f.bin"));
            assert_eq!(gunzip(&packed).unwrap(), data);
            assert_eq!(gzip_filename(&packed).as_deref(), Some("f.bin"));
        }
        let mut packed = gzip(b"hello world hello", 0, None);
        let n = packed.len();
        packed[n - 8] ^= 0xFF; // corrupt CRC
        assert!(matches!(
            gunzip(&packed),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        assert!(gunzip(b"not gzip").is_err());
        let mut trailing = gzip(b"abc", 0, None);
        trailing.extend_from_slice(b"junk");
        assert!(gunzip(&trailing).is_err());
    }

    #[test]
    fn writer_roundtrip() {
        let long = format!("{}/{}/deep.txt", "x".repeat(80), "y".repeat(80));
        let prefixable = format!("{}/{}.txt", "d".repeat(60), "f".repeat(60));
        let mut w = TarWriter::new();
        w.add_dir("docs", 0o755, 1_700_000_000);
        w.add_file(
            "docs/readme.txt",
            b"hello tar ".repeat(30).as_slice(),
            0o644,
            1_700_000_000,
        );
        w.add_file(&long, b"long", 0o600, -100); // pax path + negative mtime
        w.add_file(&prefixable, b"prefix", 0o644, 0); // ustar prefix split
        w.add_file("empty", b"", 0o644, 0);
        w.add_symlink("link", "docs/readme.txt", 0);
        let tar = w.finish();
        assert_eq!(tar.len() % 10240, 0);
        let entries = list_tar(&tar).unwrap();
        assert_eq!(entries.len(), 6);
        let by_name = |n: &str| entries.iter().find(|e| e.name == n).unwrap();
        assert!(by_name("docs/").is_dir());
        assert_eq!(
            read_tar_entry(&tar, by_name("docs/readme.txt")).unwrap(),
            b"hello tar ".repeat(30)
        );
        assert_eq!(by_name(&long).mtime, -100);
        assert_eq!(by_name(&long).mode & 0o777, 0o600);
        assert_eq!(
            read_tar_entry(&tar, by_name(&prefixable)).unwrap(),
            b"prefix"
        );
        assert_eq!(by_name("link").kind, TarKind::Symlink);
        assert_eq!(
            by_name("link").link_name.as_deref(),
            Some("docs/readme.txt")
        );

        // tar.gz roundtrip through the same writer.
        let packed = gzip(&tar, 0, None);
        assert_eq!(list_tar_gz(&packed).unwrap().len(), 6);
    }

    /// Walk a gzip stream member by member: `(filename, uncompressed
    /// length)` per member, verifying each trailer via the same
    /// inflate the reader uses.
    fn gzip_members(data: &[u8]) -> Vec<(Option<String>, usize)> {
        let mut members = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let header = parse_gzip_header(&data[pos..]).unwrap();
            let body = pos + header.header_len;
            let (chunk, consumed) = inflate_consumed_capped(&data[body..], u64::MAX).unwrap();
            members.push((header.filename, chunk.len()));
            pos = body + consumed + 8; // CRC-32 + ISIZE trailer
        }
        members
    }

    /// Deterministic, compressible payload: a 4 KiB xorshift block
    /// repeated, so multi-megabyte fixtures deflate quickly.
    fn chief1611_payload(len: usize) -> Vec<u8> {
        let mut block = Vec::with_capacity(4096);
        let mut state: u32 = 0x2545_F491;
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            block.push((state >> 24) as u8);
        }
        block.repeat(len.div_ceil(4096))[..len].to_vec()
    }

    #[test]
    fn chief1611_tar_stream_roundtrip_matches_tar_writer() {
        let long = format!("{}/{}/deep.txt", "x".repeat(80), "y".repeat(80));
        let mut streamed = TarStreamWriter::new(Vec::new());
        streamed.add_dir("docs", 0o755, 1_700_000_000).unwrap();
        let readme = b"hello tar ".repeat(30);
        let mut readme_reader: &[u8] = &readme;
        assert_eq!(
            streamed
                .add_file_reader(
                    "docs/readme.txt",
                    readme.len() as u64,
                    &mut readme_reader,
                    0o644,
                    1_700_000_000,
                )
                .unwrap(),
            readme.len() as u64
        );
        streamed.add_file(&long, b"long", 0o600, -100).unwrap();
        streamed.add_file("empty", b"", 0o644, 0).unwrap();
        streamed.add_symlink("link", "docs/readme.txt", 0).unwrap();
        let tar = streamed.finish().unwrap();
        assert_eq!(tar.len() % 10240, 0);

        // Byte-identical to the collecting writer for the same items.
        let mut collected = TarWriter::new();
        collected.add_dir("docs", 0o755, 1_700_000_000);
        collected.add_file("docs/readme.txt", &readme, 0o644, 1_700_000_000);
        collected.add_file(&long, b"long", 0o600, -100);
        collected.add_file("empty", b"", 0o644, 0);
        collected.add_symlink("link", "docs/readme.txt", 0);
        assert_eq!(tar, collected.finish());

        let entries = list_tar(&tar).unwrap();
        assert_eq!(entries.len(), 5);
        let by_name = |n: &str| entries.iter().find(|e| e.name == n).unwrap();
        assert!(by_name("docs/").is_dir());
        assert_eq!(
            read_tar_entry(&tar, by_name("docs/readme.txt")).unwrap(),
            readme
        );
        assert_eq!(by_name("empty").size, 0);
        assert!(read_tar_entry(&tar, by_name("empty")).unwrap().is_empty());
        assert_eq!(by_name("link").kind, TarKind::Symlink);
        assert_eq!(
            by_name("link").link_name.as_deref(),
            Some("docs/readme.txt")
        );
    }

    #[test]
    fn chief1611_tar_stream_shrink_mid_read_errors() {
        // Reader shorter than the declared size: hard error, not a
        // silently short entry.
        let mut w = TarStreamWriter::new(Vec::new());
        let mut short: &[u8] = b"0123456789";
        let err = w
            .add_file_reader("shrunk.bin", 100, &mut short, 0o644, 0)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("shrunk"), "{err}");

        // Reader longer than declared: exactly `size` bytes are
        // taken and the next entry stays intact.
        let mut w = TarStreamWriter::new(Vec::new());
        let mut long: &[u8] = b"abcdef";
        assert_eq!(
            w.add_file_reader("grew.bin", 3, &mut long, 0o644, 0)
                .unwrap(),
            3
        );
        w.add_file("next.txt", b"next", 0o644, 0).unwrap();
        let tar = w.finish().unwrap();
        let entries = list_tar(&tar).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(read_tar_entry(&tar, &entries[0]).unwrap(), b"abc");
        assert_eq!(read_tar_entry(&tar, &entries[1]).unwrap(), b"next");
    }

    #[test]
    fn chief1611_gzip_writer_empty_large_and_filename() {
        // Empty input: exactly one empty member.
        let packed = GzipWriter::new(Vec::new(), 0, Some("empty.tar"))
            .finish()
            .unwrap();
        assert_eq!(gzip_members(&packed), [(Some("empty.tar".to_string()), 0)]);
        assert!(gunzip(&packed).unwrap().is_empty());

        // One write larger than a member: sliced through the buffer,
        // filename in the first member only, exact roundtrip.
        let data = chief1611_payload(GZIP_MEMBER_BYTES + GZIP_MEMBER_BYTES / 2);
        let mut w = GzipWriter::new(Vec::new(), 1_700_000_000, Some("big.tar"));
        w.write_all(&data).unwrap();
        // flush must not cut a member short.
        w.flush().unwrap();
        let packed = w.finish().unwrap();
        assert_eq!(
            gzip_members(&packed),
            [
                (Some("big.tar".to_string()), GZIP_MEMBER_BYTES),
                (None, GZIP_MEMBER_BYTES / 2),
            ]
        );
        assert_eq!(gunzip(&packed).unwrap(), data);
        assert_eq!(gzip_filename(&packed).as_deref(), Some("big.tar"));

        // Input ending exactly on a member boundary: no trailing
        // empty member.
        let exact = chief1611_payload(GZIP_MEMBER_BYTES);
        let mut w = GzipWriter::new(Vec::new(), 0, None);
        w.write_all(&exact).unwrap();
        let packed = w.finish().unwrap();
        assert_eq!(gzip_members(&packed), [(None, GZIP_MEMBER_BYTES)]);
        assert_eq!(gunzip(&packed).unwrap(), exact);
    }

    #[test]
    fn chief1611_tar_gz_streaming_multi_member_roundtrip() {
        // >1 MiB file (plus an empty one) streamed reader -> tar ->
        // gzip members -> sink, never materializing the archive.
        let big = chief1611_payload(2 * GZIP_MEMBER_BYTES + 12345);
        let mut tar = TarStreamWriter::new(GzipWriter::new(Vec::new(), 0, None));
        tar.add_dir("bundle", 0o755, 1_700_000_000).unwrap();
        let mut big_reader: &[u8] = &big;
        assert_eq!(
            tar.add_file_reader(
                "bundle/big.bin",
                big.len() as u64,
                &mut big_reader,
                0o640,
                1_700_000_001,
            )
            .unwrap(),
            big.len() as u64
        );
        tar.add_file("bundle/empty", b"", 0o644, 0).unwrap();
        let packed = tar.finish().unwrap().finish().unwrap();

        // Multi-member, every member but the last exactly 1 MiB of
        // tar bytes, concatenating to the collecting writer's tar.
        let mut collected = TarWriter::new();
        collected.add_dir("bundle", 0o755, 1_700_000_000);
        collected.add_file("bundle/big.bin", &big, 0o640, 1_700_000_001);
        collected.add_file("bundle/empty", b"", 0o644, 0);
        let expected_tar = collected.finish();
        let members = gzip_members(&packed);
        assert!(members.len() >= 3, "{members:?}");
        assert!(members[..members.len() - 1]
            .iter()
            .all(|(_, len)| *len == GZIP_MEMBER_BYTES));
        assert_eq!(
            members.iter().map(|(_, len)| len).sum::<usize>(),
            expected_tar.len()
        );
        assert_eq!(gunzip(&packed).unwrap(), expected_tar);

        let entries = list_tar_gz(&packed).unwrap();
        assert_eq!(entries.len(), 3);
        let dir = tempdir("chief1611-stream");
        let written = extract_tar_gz(&packed, &dir).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(fs::read(dir.join("bundle/big.bin")).unwrap(), big);
        assert!(fs::read(dir.join("bundle/empty")).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1611_write_tar_files_streaming_roundtrip() {
        let dir = tempdir("chief1611-write-files");
        let big = chief1611_payload(GZIP_MEMBER_BYTES + 777);
        let files: [(&str, &[u8]); 3] = [("a.txt", b"alpha"), ("big.bin", &big), ("empty", b"")];

        let tar_path = dir.join("out.tar");
        write_tar_file(&tar_path, &files).unwrap();
        let tar = fs::read(&tar_path).unwrap();
        assert_eq!(tar.len() % 10240, 0);
        let entries = list_tar(&tar).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(read_tar_entry(&tar, &entries[1]).unwrap(), big);

        let tgz_path = dir.join("out.tar.gz");
        write_tar_gz_file(&tgz_path, &files).unwrap();
        let packed = fs::read(&tgz_path).unwrap();
        assert!(gzip_members(&packed).len() >= 2);
        assert_eq!(gunzip(&packed).unwrap(), tar);
        assert_eq!(list_tar_gz(&packed).unwrap().len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_and_slip_safety() {
        let data = fixture(include_str!("tar_fixture_ustar.hex"));
        let dir = tempdir("extract");
        let written = extract_tar(&data, &dir).unwrap();
        // 4 regular files; symlink skipped, not created.
        assert_eq!(written.len(), 4);
        assert!(!dir.join("link.txt").exists());
        assert_eq!(
            fs::read(dir.join("hello.txt")).unwrap(),
            b"Hello, unify explorer!\n".repeat(10)
        );
        let _ = fs::remove_dir_all(&dir);

        let mut w = TarWriter::new();
        w.add_file("../evil.txt", b"pwned", 0o644, 0);
        w.add_file("/abs.txt", b"pwned", 0o644, 0);
        let tar = w.finish();
        let dir = tempdir("slip");
        assert!(matches!(
            extract_tar(&tar, &dir),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!dir.parent().unwrap().join("evil.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_tar_rejected() {
        assert_eq!(list_tar(&[]).unwrap().len(), 0);
        assert_eq!(list_tar(&[0u8; 1024]).unwrap().len(), 0);
        assert!(list_tar(b"short").is_err());
        let mut data = fixture(include_str!("tar_fixture_ustar.hex"));
        data[10] ^= 0xFF; // break first header checksum
        assert!(list_tar(&data).is_err());
        let truncated = &fixture(include_str!("tar_fixture_ustar.hex"))[..600];
        assert!(list_tar(truncated).is_err());
        assert!(looks_like_tar(&fixture(include_str!(
            "tar_fixture_ustar.hex"
        ))));
        assert!(!looks_like_tar(b"PK\x03\x04 rest of a zip file........"));
    }

    fn mtime_of(path: &Path) -> i64 {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }

    #[test]
    fn extract_restores_mtimes() {
        // Nested dirs, odd second, 1960, a read-only file (stamp
        // must land before the mode is applied), and a symlink
        // entry that stays uncreated and unstamped.
        let mut w = TarWriter::new();
        w.add_dir("a", 0o755, 1_600_000_000);
        w.add_dir("a/b", 0o755, 1_650_000_001);
        w.add_file("a/b/odd.txt", b"odd", 0o644, 1_709_251_199);
        w.add_file("a/old.txt", b"old", 0o644, -301_233_599); // 1960
        w.add_file("readonly.txt", b"ro", 0o444, 1_700_000_001);
        w.add_symlink("link.txt", "a/b/odd.txt", 1_600_000_000);
        let tar = w.finish();
        for (tag, data) in [("tar", tar.clone()), ("tar-gz", gzip(&tar, 0, None))] {
            let dir = tempdir(&format!("mtime-{tag}"));
            let report = if tag == "tar" {
                extract_tar_with_report(&data, &dir).unwrap()
            } else {
                extract_tar_gz_with_report(&data, &dir).unwrap()
            };
            assert_eq!(report.written.len(), 3, "{tag}");
            assert_eq!(
                report.mtimes_restored, 5,
                "{tag}: {:?}",
                report.mtime_warnings
            );
            assert!(report.mtime_warnings.is_empty(), "{tag}");
            assert_eq!(mtime_of(&dir.join("a")), 1_600_000_000, "{tag}");
            assert_eq!(mtime_of(&dir.join("a/b")), 1_650_000_001, "{tag}");
            assert_eq!(mtime_of(&dir.join("a/b/odd.txt")), 1_709_251_199, "{tag}");
            assert_eq!(mtime_of(&dir.join("a/old.txt")), -301_233_599, "{tag}");
            assert_eq!(mtime_of(&dir.join("readonly.txt")), 1_700_000_001, "{tag}");
            assert!(!dir.join("link.txt").exists(), "{tag}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(dir.join("readonly.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o444, "{tag}");
                // Restore writability for cleanup on strict setups.
                let _ = fs::set_permissions(
                    dir.join("readonly.txt"),
                    fs::Permissions::from_mode(0o644),
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn extract_extreme_mtimes_exact_or_reported() {
        // Year 9999 and year 1336: filesystems differ, so either
        // the exact time lands or the report names the clamp and
        // the applied value matches what is on disk. Never a
        // silent claim.
        for (tag, requested) in [("far", 253_402_300_799i64), ("ancient", -20_000_000_000)] {
            let mut w = TarWriter::new();
            w.add_file("f.txt", b"x", 0o644, requested);
            let dir = tempdir(&format!("mtime-{tag}"));
            let report = extract_tar_with_report(&w.finish(), &dir).unwrap();
            let on_disk = mtime_of(&dir.join("f.txt"));
            if on_disk == requested {
                assert_eq!(report.mtimes_restored, 1, "{tag}");
                assert!(report.mtime_warnings.is_empty(), "{tag}");
            } else {
                assert_eq!(report.mtimes_restored, 0, "{tag}");
                assert_eq!(report.mtime_warnings.len(), 1, "{tag}");
                assert_eq!(report.mtime_warnings[0].requested_unix, requested, "{tag}");
                assert_eq!(
                    report.mtime_warnings[0].applied_unix,
                    Some(on_disk),
                    "{tag}"
                );
                assert!(report.mtime_warning_summary().is_some(), "{tag}");
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn chief1011_sparse_overflow_refused() {
        // Stored-size sum overflow at list time.
        assert!(sparse_stored_size(&[(0, u64::MAX), (0, 1)]).is_err());
        assert_eq!(sparse_stored_size(&[(0, 3), (9, 4)]).unwrap(), 7);
        // Sparse map text count whose 2*count+1 overflows.
        let text = format!("{}\n0\n1\n", usize::MAX);
        assert!(sparse_map_text_len(text.as_bytes()).is_err());
        // Chunk offset+length overflow in read: hand-built
        // entry with a wrapping chunk must error, not panic
        // slicing the output.
        let entry = TarEntry {
            name: "x".into(),
            kind: TarKind::File,
            size: 16,
            mode: 0o644,
            mtime: 0,
            link_name: None,
            data_offset: 0,
            stored_size: 2,
            sparse: Some(vec![(u64::MAX - 1, 2)]),
        };
        assert!(read_tar_entry(b"ab", &entry).is_err());
    }
}
