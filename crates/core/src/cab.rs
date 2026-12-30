//! Microsoft Cabinet (`.cab`) reader, std only, read-only.
//!
//! Implemented from the Microsoft Cabinet SDK format description:
//! `CFHEADER` (with reserve-area and previous/next-cabinet fields),
//! `CFFOLDER` compression folders, `CFFILE` entries (DOS date/time,
//! attributes, UTF-8 or legacy 8-bit names), and `CFDATA` blocks
//! with the cabinet XOR checksum verified when present.
//!
//! Folder compression: stored (type 0) and MSZIP (type 1, raw
//! DEFLATE blocks whose dictionary is the previous block's output)
//! are decoded. Quantum (type 2) and LZX (type 3) folders list
//! their entries and refuse reads by name — never a silent empty
//! file. Files continued across cabinets (`iFolder` 0xFFFD..=
//! 0xFFFF) likewise list and refuse: this reader opens one cabinet,
//! it does not go looking for its siblings on disk.
//!
//! Parsing is fully bounded (entry count, name length, block and
//! folder extents against the cabinet length) and every declared
//! size is checked before any slice or allocation is taken from it.

use crate::archive::{dos_datetime_to_unix, inflate_with_dictionary, ArchiveError, Result};

/// Cap on listed entries, matching the other container readers.
const MAX_CAB_ENTRIES: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;
/// Uncompressed size of one CFDATA block (the format's block size;
/// the final block of a folder may be short).
const MAX_BLOCK_UNCOMPRESSED: usize = 32_768;
/// Default folder-stream cap, matching the single-file decoders.
const MAX_FOLDER_STREAM: u64 = 4 << 30;

const FLAG_PREV_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE_PRESENT: u16 = 0x0004;

const ATTR_DIRECTORY: u16 = 0x0010;
const ATTR_NAME_UTF8: u16 = 0x0080;

/// True if `data` starts with the cabinet signature.
pub fn is_cab(data: &[u8]) -> bool {
    data.starts_with(b"MSCF")
}

fn invalid(msg: &'static str) -> ArchiveError {
    ArchiveError::Invalid(msg)
}

/// Folder compression kind, from `CFFOLDER.typeCompress` low bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CabCompression {
    Stored,
    Mszip,
    Quantum,
    Lzx,
    Unknown(u16),
}

impl CabCompression {
    pub fn label(self) -> &'static str {
        match self {
            CabCompression::Stored => "stored",
            CabCompression::Mszip => "MSZIP",
            CabCompression::Quantum => "Quantum",
            CabCompression::Lzx => "LZX",
            CabCompression::Unknown(_) => "unknown",
        }
    }

    fn decodable(self) -> bool {
        matches!(self, CabCompression::Stored | CabCompression::Mszip)
    }
}

/// One listed cabinet entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CabEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    /// DOS attribute bits as stored (read-only/hidden/system/
    /// directory/archive/executable/UTF-8-name).
    pub attribs: u16,
    /// Folder index, or `None` for a file continued across
    /// cabinets (listed, never read from this cabinet alone).
    pub folder: Option<usize>,
    /// Offset of the file within its folder's uncompressed stream.
    pub folder_offset: u64,
    pub compression: CabCompression,
    /// Human-readable listing detail (compression, continuation).
    pub detail: String,
}

impl CabEntry {
    /// Why this entry cannot be read here, if it cannot.
    pub fn unsupported_reason(&self) -> Option<&'static str> {
        if self.folder.is_none() {
            return Some("file continued across cabinets");
        }
        match self.compression {
            CabCompression::Quantum => Some("Quantum-compressed cabinet folder"),
            CabCompression::Lzx => Some("LZX-compressed cabinet folder"),
            CabCompression::Unknown(_) => Some("unknown cabinet compression"),
            CabCompression::Stored | CabCompression::Mszip => None,
        }
    }
}

struct Folder {
    compression: CabCompression,
    /// (header offset, data offset, cbData, cbUncomp) per CFDATA.
    blocks: Vec<(usize, usize, usize, usize)>,
    stream_len: u64,
}

struct Cabinet {
    folders: Vec<Folder>,
    entries: Vec<CabEntry>,
}

fn u16le(data: &[u8], at: usize) -> Result<u16> {
    let bytes = data.get(at..at + 2).ok_or(invalid("cabinet truncated"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32le(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data.get(at..at + 4).ok_or(invalid("cabinet truncated"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// Read a NUL-terminated string at `pos`, advancing past the NUL.
/// Bounded by `limit` and the name cap; a missing terminator is an
/// error, never a silent truncation.
fn read_asciiz(data: &[u8], pos: &mut usize, limit: usize) -> Result<Vec<u8>> {
    let start = *pos;
    let end = data
        .get(start..limit)
        .ok_or(invalid("cabinet truncated"))?
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)
        .ok_or(invalid("unterminated cabinet string"))?;
    if end - start > MAX_NAME_BYTES {
        return Err(ArchiveError::LimitExceeded(
            "cabinet name too long".to_string(),
        ));
    }
    let bytes = data[start..end].to_vec();
    *pos = end + 1;
    Ok(bytes)
}

/// The cabinet checksum: XOR of little-endian u32 words, the final
/// partial word padded with zero bytes in its high positions.
fn cab_checksum(data: &[u8], seed: u32) -> u32 {
    let mut checksum = seed;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        checksum ^= u32::from_le_bytes(chunk.try_into().unwrap());
    }
    let mut partial = 0u32;
    for (i, &byte) in chunks.remainder().iter().enumerate() {
        partial |= (byte as u32) << (8 * i);
    }
    checksum ^ partial
}

fn parse_cabinet(data: &[u8]) -> Result<Cabinet> {
    if !is_cab(data) || data.len() < 36 {
        return Err(invalid("not a cabinet file"));
    }
    let cb_cabinet = u32le(data, 8)? as usize;
    // The declared cabinet size bounds every structure. A cabinet
    // claiming more bytes than were supplied is truncated (or the
    // first volume of a set read alone); trailing bytes past the
    // declared size are not part of this cabinet.
    let limit = if cb_cabinet == 0 {
        data.len()
    } else if cb_cabinet <= data.len() {
        cb_cabinet
    } else {
        return Err(invalid("cabinet truncated"));
    };
    let coff_files = u32le(data, 16)? as usize;
    let version_major = data[25];
    if version_major != 1 {
        return Err(ArchiveError::Unsupported("cabinet format version"));
    }
    let c_folders = u16le(data, 26)? as usize;
    let c_files = u16le(data, 28)? as usize;
    let flags = u16le(data, 30)?;
    if c_files > MAX_CAB_ENTRIES {
        return Err(ArchiveError::LimitExceeded(format!(
            "more than {MAX_CAB_ENTRIES} cabinet entries"
        )));
    }

    let mut pos = 36usize;
    let (mut reserve_folder, mut reserve_data) = (0usize, 0usize);
    if flags & FLAG_RESERVE_PRESENT != 0 {
        let reserve_header = u16le(data, pos)? as usize;
        reserve_folder = *data.get(pos + 2).ok_or(invalid("cabinet truncated"))? as usize;
        reserve_data = *data.get(pos + 3).ok_or(invalid("cabinet truncated"))? as usize;
        pos = pos
            .checked_add(4 + reserve_header)
            .filter(|&end| end <= limit)
            .ok_or(invalid("cabinet reserve area out of bounds"))?;
    }
    // Previous/next cabinet + disk names: read past them (bounded),
    // never followed.
    if flags & FLAG_PREV_CABINET != 0 {
        read_asciiz(data, &mut pos, limit)?;
        read_asciiz(data, &mut pos, limit)?;
    }
    if flags & FLAG_NEXT_CABINET != 0 {
        read_asciiz(data, &mut pos, limit)?;
        read_asciiz(data, &mut pos, limit)?;
    }

    // Every CFDATA block carries an 8-byte header inside the
    // cabinet and real folders partition the blocks, so the total
    // block count across all folders is bounded by limit/8. Without
    // this, overlapping folder chains (every folder pointing at the
    // same blocks) amplify a small cabinet into billions of
    // retained block tuples.
    let max_total_blocks = limit / 8 + 1;
    let mut total_blocks = 0usize;
    let mut folders = Vec::new();
    for _ in 0..c_folders {
        let coff_cab_start = u32le(data, pos)? as usize;
        let c_cfdata = u16le(data, pos + 4)? as usize;
        let type_compress = u16le(data, pos + 6)?;
        pos = pos
            .checked_add(8 + reserve_folder)
            .filter(|&end| end <= limit)
            .ok_or(invalid("cabinet folder table out of bounds"))?;
        total_blocks = total_blocks.checked_add(c_cfdata).ok_or_else(|| {
            ArchiveError::LimitExceeded("cabinet data block count overflow".to_string())
        })?;
        if total_blocks > max_total_blocks {
            return Err(ArchiveError::LimitExceeded(format!(
                "more than {max_total_blocks} cabinet data blocks"
            )));
        }
        let compression = match type_compress & 0x000F {
            0 => CabCompression::Stored,
            1 => CabCompression::Mszip,
            2 => CabCompression::Quantum,
            3 => CabCompression::Lzx,
            other => CabCompression::Unknown(other),
        };
        // Walk the folder's CFDATA blocks now so listing validates
        // every extent; decoding later re-walks nothing.
        let mut blocks = Vec::new();
        let mut stream_len: u64 = 0;
        let mut block_pos = coff_cab_start;
        for _ in 0..c_cfdata {
            let cb_data = u16le(data, block_pos + 4)? as usize;
            let cb_uncomp = u16le(data, block_pos + 6)? as usize;
            if cb_uncomp > MAX_BLOCK_UNCOMPRESSED && compression.decodable() {
                return Err(invalid("cabinet block larger than 32 KiB uncompressed"));
            }
            let data_start = block_pos
                .checked_add(8 + reserve_data)
                .filter(|&start| start <= limit)
                .ok_or(invalid("cabinet data block out of bounds"))?;
            let data_end = data_start
                .checked_add(cb_data)
                .filter(|&end| end <= limit)
                .ok_or(invalid("cabinet data block out of bounds"))?;
            blocks.push((block_pos, data_start, cb_data, cb_uncomp));
            stream_len = stream_len
                .checked_add(cb_uncomp as u64)
                .ok_or(invalid("cabinet folder size overflow"))?;
            block_pos = data_end;
        }
        folders.push(Folder {
            compression,
            blocks,
            stream_len,
        });
    }

    if coff_files > limit {
        return Err(invalid("cabinet file table out of bounds"));
    }
    let mut entries = Vec::new();
    let mut pos = coff_files;
    for _ in 0..c_files {
        let cb_file = u32le(data, pos)? as u64;
        let uoff_folder_start = u32le(data, pos + 4)? as u64;
        let i_folder = u16le(data, pos + 8)?;
        let date = u16le(data, pos + 10)?;
        let time = u16le(data, pos + 12)?;
        let attribs = u16le(data, pos + 14)?;
        pos += 16;
        let raw_name = read_asciiz(data, &mut pos, limit)?;
        if raw_name.is_empty() || raw_name.contains(&0) {
            return Err(invalid("empty cabinet entry name"));
        }
        let name = if attribs & ATTR_NAME_UTF8 != 0 {
            String::from_utf8_lossy(&raw_name).into_owned()
        } else {
            // Legacy 8-bit names are in the producing system's code
            // page, which the format does not record; Latin-1 keeps
            // every byte distinct instead of guessing a code page.
            raw_name.iter().map(|&b| b as char).collect()
        };
        if name.chars().any(|c| c.is_control()) {
            return Err(invalid("control character in cabinet entry name"));
        }
        let (folder, compression, detail) = match i_folder {
            0xFFFD => (
                None,
                CabCompression::Stored,
                "continued from previous cabinet",
            ),
            0xFFFE => (None, CabCompression::Stored, "continued in next cabinet"),
            0xFFFF => (None, CabCompression::Stored, "continued across cabinets"),
            index if (index as usize) < folders.len() => {
                let folder = &folders[index as usize];
                // The entry must lie inside its folder's stream;
                // checked at list time so a listing never promises
                // bytes the folder does not contain.
                let end = uoff_folder_start
                    .checked_add(cb_file)
                    .ok_or(invalid("cabinet entry size overflow"))?;
                if end > folder.stream_len {
                    return Err(invalid("cabinet entry extends past its folder"));
                }
                (
                    Some(index as usize),
                    folder.compression,
                    folder.compression.label(),
                )
            }
            _ => return Err(invalid("cabinet entry folder index out of range")),
        };
        let is_dir = attribs & ATTR_DIRECTORY != 0 || name.ends_with('\\') || name.ends_with('/');
        entries.push(CabEntry {
            name,
            size: cb_file,
            is_dir,
            modified_unix: dos_datetime_to_unix(time, date),
            attribs,
            folder,
            folder_offset: uoff_folder_start,
            compression,
            detail: detail.to_string(),
        });
    }
    Ok(Cabinet { folders, entries })
}

/// List a cabinet's entries.
pub fn list_cab(data: &[u8]) -> Result<Vec<CabEntry>> {
    Ok(parse_cabinet(data)?.entries)
}

/// Decode one folder's uncompressed stream, stopping once `upto`
/// bytes are available when given (entry reads need not decode the
/// rest of a large folder). Checksums are verified for every block
/// actually decoded.
fn decode_folder(
    data: &[u8],
    cabinet: &Cabinet,
    folder_index: usize,
    upto: Option<u64>,
) -> Result<Vec<u8>> {
    let folder = cabinet
        .folders
        .get(folder_index)
        .ok_or(invalid("cabinet folder index out of range"))?;
    if !folder.compression.decodable() {
        return Err(ArchiveError::Unsupported(match folder.compression {
            CabCompression::Quantum => "Quantum-compressed cabinet folder",
            CabCompression::Lzx => "LZX-compressed cabinet folder",
            _ => "unknown cabinet compression",
        }));
    }
    let target = upto.unwrap_or(folder.stream_len).min(folder.stream_len);
    if target > MAX_FOLDER_STREAM {
        return Err(ArchiveError::LimitExceeded(format!(
            "cabinet folder stream exceeds {MAX_FOLDER_STREAM} bytes"
        )));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut previous_block: Vec<u8> = Vec::new();
    for &(header_at, data_at, cb_data, cb_uncomp) in &folder.blocks {
        if out.len() as u64 >= target {
            break;
        }
        let block_data = &data[data_at..data_at + cb_data];
        let stored_checksum = u32le(data, header_at)?;
        if stored_checksum != 0 {
            // Checksum covers the CFDATA header (checksum field
            // zeroed, reserve area included) then the block data.
            let mut header = data[header_at..data_at].to_vec();
            header[0..4].copy_from_slice(&0u32.to_le_bytes());
            let actual = cab_checksum(block_data, cab_checksum(&header, 0));
            if actual != stored_checksum {
                return Err(invalid("cabinet data block checksum mismatch"));
            }
        }
        let decoded = match folder.compression {
            CabCompression::Stored => {
                if cb_data != cb_uncomp {
                    return Err(invalid("stored cabinet block size mismatch"));
                }
                block_data.to_vec()
            }
            CabCompression::Mszip => {
                if !block_data.starts_with(b"CK") {
                    return Err(invalid("MSZIP block missing CK signature"));
                }
                let decoded =
                    inflate_with_dictionary(&block_data[2..], &previous_block, cb_uncomp as u64)?;
                if decoded.len() != cb_uncomp {
                    return Err(invalid("MSZIP block size mismatch"));
                }
                decoded
            }
            _ => unreachable!("decodable checked above"),
        };
        previous_block = decoded.clone();
        out.extend_from_slice(&decoded);
    }
    if (out.len() as u64) < target {
        return Err(invalid("cabinet folder stream truncated"));
    }
    Ok(out)
}

/// Read one entry's bytes. The entry is re-validated against the
/// cabinet as parsed now, so a hand-built or stale entry cannot
/// slice outside its folder.
pub fn read_cab_entry(data: &[u8], entry: &CabEntry) -> Result<Vec<u8>> {
    if let Some(reason) = entry.unsupported_reason() {
        return Err(ArchiveError::Unsupported(reason));
    }
    let folder_index = entry.folder.ok_or(invalid("cabinet entry has no folder"))?;
    let cabinet = parse_cabinet(data)?;
    let end = entry
        .folder_offset
        .checked_add(entry.size)
        .ok_or(invalid("cabinet entry size overflow"))?;
    let stream = decode_folder(data, &cabinet, folder_index, Some(end))?;
    let start = usize::try_from(entry.folder_offset)
        .map_err(|_| invalid("cabinet entry offset out of range"))?;
    let end = usize::try_from(end).map_err(|_| invalid("cabinet entry offset out of range"))?;
    stream
        .get(start..end)
        .map(|bytes| bytes.to_vec())
        .ok_or(invalid("cabinet entry extends past its folder"))
}

/// Decode a whole folder stream (extraction decodes each folder
/// once and slices its entries from the result).
pub(crate) fn decode_cab_folder(data: &[u8], folder_index: usize) -> Result<Vec<u8>> {
    let cabinet = parse_cabinet(data)?;
    decode_folder(data, &cabinet, folder_index, None)
}

/// Decode a folder stream only up to `upto` bytes (extraction
/// needs no more than its furthest referencing entry end).
pub(crate) fn decode_cab_folder_upto(
    data: &[u8],
    folder_index: usize,
    upto: u64,
) -> Result<Vec<u8>> {
    let cabinet = parse_cabinet(data)?;
    decode_folder(data, &cabinet, folder_index, Some(upto))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::crc32;

    fn fixture(hex: &str) -> Vec<u8> {
        let hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn stored_fixture() {
        // Built with a spec-layout writer (python struct): stored
        // folder, backslash path, UTF-8 name flag, DOS date/time,
        // CFDATA checksum present.
        let data = fixture(include_str!("cab_fixture_stored.hex"));
        assert!(is_cab(&data));
        let entries = list_cab(&data).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "docs\\readme.txt");
        assert_eq!(entries[0].compression, CabCompression::Stored);
        assert_eq!(entries[1].name, "café.bin");
        assert_eq!(
            read_cab_entry(&data, &entries[0]).unwrap(),
            b"stored cabinet file\n"
        );
        assert_eq!(
            read_cab_entry(&data, &entries[1]).unwrap(),
            (0..=255u8).collect::<Vec<_>>()
        );
        // 2023-11-14 22:13:20 UTC-naive.
        assert_eq!(entries[0].modified_unix, Some(1_700_000_000));
    }

    #[test]
    fn mszip_fixture_dictionary_chaining() {
        // MSZIP folder spanning two blocks; the second block was
        // deflated with the first block as preset dictionary
        // (zlib), so it only decodes with dictionary chaining.
        let data = fixture(include_str!("cab_fixture_mszip.hex"));
        let entries = list_cab(&data).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].compression, CabCompression::Mszip);
        let big = read_cab_entry(&data, &entries[0]).unwrap();
        assert_eq!(big.len(), 40_000);
        let expected: Vec<u8> = (0..40_000usize)
            .map(|i| ((i * 7 + i / 97) % 256) as u8)
            .collect();
        assert_eq!(big, expected);
        assert_eq!(
            read_cab_entry(&data, &entries[1]).unwrap(),
            b"second file in mszip folder\n"
        );
        let stream = decode_cab_folder(&data, 0).unwrap();
        assert_eq!(crc32(&stream), 0x59EF_80E8);
    }

    /// Minimal cabinet builder for hostile variants.
    fn build(
        folder_type: u16,
        files: &[(&[u8], u32, u32, u16, u16)],
        blocks: &[(&[u8], u16)],
        flags: u16,
        extra_header: &[u8],
    ) -> Vec<u8> {
        let files_off = 36 + extra_header.len() + 8;
        let files_len: usize = files.iter().map(|f| 16 + f.0.len() + 1).sum();
        let data_off = files_off + files_len;
        let total = data_off + blocks.iter().map(|b| 8 + b.0.len()).sum::<usize>();
        let mut out = Vec::new();
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(files_off as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[3, 1]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(extra_header);
        out.extend_from_slice(&(data_off as u32).to_le_bytes());
        out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
        out.extend_from_slice(&folder_type.to_le_bytes());
        for (name, size, uoff, i_folder, attribs) in files {
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&uoff.to_le_bytes());
            out.extend_from_slice(&i_folder.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes()); // 1980-01-01
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&attribs.to_le_bytes());
            out.extend_from_slice(name);
            out.push(0);
        }
        for (payload, uncomp) in blocks {
            let header = {
                let mut h = 0u32.to_le_bytes().to_vec();
                h.extend_from_slice(&(payload.len() as u16).to_le_bytes());
                h.extend_from_slice(&uncomp.to_le_bytes());
                h
            };
            let checksum = cab_checksum(payload, cab_checksum(&header, 0));
            out.extend_from_slice(&checksum.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            out.extend_from_slice(&uncomp.to_le_bytes());
            out.extend_from_slice(payload);
        }
        out
    }

    #[test]
    fn reserve_and_prev_next_fields() {
        // Reserve present: cbCFHeader=2, cbCFFolder=0, cbCFData=0,
        // two reserve bytes; then prev/next names.
        let mut extra = Vec::new();
        extra.extend_from_slice(&2u16.to_le_bytes());
        extra.extend_from_slice(&[0, 0]);
        extra.extend_from_slice(&[0xAA, 0xBB]);
        extra.extend_from_slice(b"prev.cab\0disk1\0next.cab\0disk3\0");
        let flags = FLAG_RESERVE_PRESENT | FLAG_PREV_CABINET | FLAG_NEXT_CABINET;
        let data = build(
            0,
            &[(b"a.txt", 3, 0, 0, 0x20)],
            &[(b"abc", 3)],
            flags,
            &extra,
        );
        let entries = list_cab(&data).unwrap();
        assert_eq!(read_cab_entry(&data, &entries[0]).unwrap(), b"abc");
    }

    #[test]
    fn quantum_lzx_and_continued_list_but_refuse() {
        for (folder_type, needle) in [(2u16, "Quantum"), (3, "LZX"), (9, "unknown")] {
            let data = build(
                folder_type,
                &[(b"a.txt", 3, 0, 0, 0x20)],
                &[(b"abc", 3)],
                0,
                &[],
            );
            let entries = list_cab(&data).unwrap();
            assert_eq!(entries.len(), 1);
            let err = read_cab_entry(&data, &entries[0]).unwrap_err();
            assert!(err.to_string().contains(needle), "{err}");
        }
        for i_folder in [0xFFFDu16, 0xFFFE, 0xFFFF] {
            let data = build(
                0,
                &[(b"a.txt", 3, 0, i_folder, 0x20)],
                &[(b"abc", 3)],
                0,
                &[],
            );
            let entries = list_cab(&data).unwrap();
            assert!(entries[0].folder.is_none());
            assert!(read_cab_entry(&data, &entries[0]).is_err());
        }
    }

    #[test]
    fn hostile_cabinets_refused() {
        let good = fixture(include_str!("cab_fixture_stored.hex"));
        for cut in 0..good.len() {
            assert!(list_cab(&good[..cut]).is_err(), "cut {cut}");
        }
        // Checksum corruption in block data.
        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let entries = list_cab(&bad).unwrap();
        assert!(read_cab_entry(&bad, &entries[1]).is_err());
        // Entry extending past its folder stream.
        let data = build(0, &[(b"a.txt", 99, 0, 0, 0x20)], &[(b"abc", 3)], 0, &[]);
        assert!(list_cab(&data).is_err());
        // Folder index out of range.
        let data = build(0, &[(b"a.txt", 3, 0, 7, 0x20)], &[(b"abc", 3)], 0, &[]);
        assert!(list_cab(&data).is_err());
        // Stored block with cbData != cbUncomp.
        let data = build(0, &[(b"a.txt", 2, 0, 0, 0x20)], &[(b"abc", 2)], 0, &[]);
        let entries = list_cab(&data).unwrap();
        assert!(read_cab_entry(&data, &entries[0]).is_err());
        // MSZIP block without CK signature.
        let data = build(1, &[(b"a.txt", 3, 0, 0, 0x20)], &[(b"abc", 3)], 0, &[]);
        let entries = list_cab(&data).unwrap();
        assert!(read_cab_entry(&data, &entries[0]).is_err());
        // Control character in a name.
        let data = build(0, &[(b"a\x01b.txt", 3, 0, 0, 0x20)], &[(b"abc", 3)], 0, &[]);
        assert!(list_cab(&data).is_err());
        // Declared cabinet size beyond the supplied bytes.
        let mut bad = good.clone();
        bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(list_cab(&bad).is_err());
    }

    #[test]
    fn chief0211_overlapping_folder_block_chains_refused() {
        // 64 folders all pointing at the same 64-block chain: the
        // claimed total (4096 blocks) far exceeds what the cabinet
        // bytes can partition (limit/8), so listing refuses instead
        // of retaining thousands of duplicate block tuples.
        let folders = 64u16;
        let blocks = 64u16;
        let data_off = 36 + folders as usize * 8;
        let total = data_off + blocks as usize * 8;
        let mut data = vec![0u8; total];
        data[0..4].copy_from_slice(b"MSCF");
        data[8..12].copy_from_slice(&(total as u32).to_le_bytes());
        data[16..20].copy_from_slice(&(total as u32).to_le_bytes()); // coffFiles
        data[24] = 3;
        data[25] = 1;
        data[26..28].copy_from_slice(&folders.to_le_bytes());
        // cFiles = 0, flags = 0.
        for i in 0..folders as usize {
            let at = 36 + i * 8;
            data[at..at + 4].copy_from_slice(&(data_off as u32).to_le_bytes());
            data[at + 4..at + 6].copy_from_slice(&blocks.to_le_bytes());
        }
        let err = list_cab(&data).unwrap_err();
        assert!(err.to_string().contains("data blocks"), "{err}");
    }

    #[test]
    fn mutation_sweep_never_panics() {
        for fixture_hex in [
            include_str!("cab_fixture_stored.hex"),
            include_str!("cab_fixture_mszip.hex"),
        ] {
            let good = fixture(fixture_hex);
            for i in 0..good.len() {
                let mut mutated = good.clone();
                mutated[i] ^= 0xFF;
                if let Ok(entries) = list_cab(&mutated) {
                    for entry in &entries {
                        let _ = read_cab_entry(&mutated, entry);
                    }
                }
            }
        }
    }

    #[test]
    fn chief1011_cab_folder_upto() {
        let data = fixture(include_str!("cab_fixture_stored.hex"));
        let entries = list_cab(&data).unwrap();
        let end = entries[0].folder_offset + entries[0].size;
        let stream = decode_cab_folder_upto(&data, 0, end).unwrap();
        // Block-granular: at least the needed end, never more
        // than the whole folder.
        assert!(stream.len() as u64 >= end);
        assert_eq!(
            &stream[..end as usize],
            read_cab_entry(&data, &entries[0]).unwrap().as_slice()
        );
        assert!(decode_cab_folder(&data, 0).unwrap().len() as u64 >= end);
    }
}
