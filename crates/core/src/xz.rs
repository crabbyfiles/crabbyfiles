//! xz container reader and writer, std only.
//!
//! Parses the full stream structure: stream header, blocks (header
//! with filter chain, compressed data, padding, integrity check),
//! index, and stream footer, including concatenated streams with
//! stream padding. Integrity checks are verified: none, CRC-32,
//! CRC-64 (XZ polynomial) and SHA-256, as are header/index/footer
//! CRC-32s, index records against the actual blocks, and the footer
//! backward size against the index length.
//!
//! Filters: LZMA2 and Delta are decoded; BCJ branch filters and any
//! other filter ID are reported as [`ArchiveError::Unsupported`]
//! rather than guessed at. (LZMA1 is not a valid filter inside .xz;
//! it is available raw via [`crate::lzma`].)

use crate::archive::{crc32, ArchiveError, Result};
use crate::lzma::{decode_lzma2_capped, encode_lzma2, lzma2_dict_prop};
use crate::sha256::sha256;

const MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FILTER_DELTA: u64 = 0x03;
/// Cumulative decoded-output cap across blocks and concatenated
/// streams, mirroring the other single-file decoders.
const MAX_OUTPUT: u64 = 4 << 30;
const FILTER_LZMA2: u64 = 0x21;

pub fn is_xz(data: &[u8]) -> bool {
    data.len() >= 12 && data[..6] == MAGIC
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Check {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl Check {
    fn from_flags(flags: [u8; 2]) -> Result<Self> {
        if flags[0] != 0 || flags[1] & 0xF0 != 0 {
            return Err(ArchiveError::Invalid("xz stream flags reserved bits"));
        }
        match flags[1] & 0x0F {
            0 => Ok(Check::None),
            1 => Ok(Check::Crc32),
            4 => Ok(Check::Crc64),
            10 => Ok(Check::Sha256),
            _ => Err(ArchiveError::Unsupported("xz check type")),
        }
    }
    fn size(self) -> usize {
        match self {
            Check::None => 0,
            Check::Crc32 => 4,
            Check::Crc64 => 8,
            Check::Sha256 => 32,
        }
    }
    fn verify(self, data: &[u8], stored: &[u8]) -> Result<()> {
        let ok = match self {
            Check::None => true,
            Check::Crc32 => stored == crc32(data).to_le_bytes(),
            Check::Crc64 => stored == crc64(data).to_le_bytes(),
            Check::Sha256 => stored == sha256(data),
        };
        if ok {
            Ok(())
        } else {
            Err(ArchiveError::Invalid("xz integrity check mismatch"))
        }
    }
}

// CRC-64/XZ: reflected polynomial 0xC96C5795D7870F42, init/xor-out
// all ones (same parameters as the xz check field).
const fn make_crc64_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xC96C_5795_D787_0F42 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC64_TABLE: [u64; 256] = make_crc64_table();

fn crc64(data: &[u8]) -> u64 {
    let mut crc = u64::MAX;
    for &b in data {
        crc = CRC64_TABLE[((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ u64::MAX
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or(ArchiveError::Invalid("xz truncated"))?;
        self.pos += 1;
        Ok(b)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or(ArchiveError::Invalid("xz truncated"))?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    /// xz variable-length integer: 7 bits per byte, little-endian
    /// groups, at most 9 bytes, canonical (top group nonzero).
    fn varint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        for i in 0..9 {
            let b = self.byte()?;
            if i == 8 && b > 1 {
                return Err(ArchiveError::Invalid("xz varint overflow"));
            }
            value |= ((b & 0x7F) as u64) << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    return Err(ArchiveError::Invalid("xz varint not canonical"));
                }
                return Ok(value);
            }
        }
        Err(ArchiveError::Invalid("xz varint too long"))
    }
}

struct Filter {
    id: u64,
    props: Vec<u8>,
}

/// Apply one filter in the decoding direction. `cap` is an upper
/// bound on this filter's output (the tighter of the declared
/// block uncompressed size and the remaining cumulative cap);
/// exact-size verification happens on the final block output.
fn apply_filter(filter: &Filter, input: &[u8], cap: u64) -> Result<(Vec<u8>, usize)> {
    match filter.id {
        FILTER_LZMA2 => {
            if filter.props.len() != 1 {
                return Err(ArchiveError::Invalid("xz lzma2 filter properties"));
            }
            decode_lzma2_capped(input, Some(filter.props[0]), cap)
        }
        FILTER_DELTA => {
            if filter.props.len() != 1 {
                return Err(ArchiveError::Invalid("xz delta filter properties"));
            }
            let dist = filter.props[0] as usize + 1;
            let mut out = Vec::with_capacity(input.len());
            for (i, &b) in input.iter().enumerate() {
                let prev = if i >= dist { out[i - dist] } else { 0 };
                out.push(b.wrapping_add(prev));
            }
            Ok((out, input.len()))
        }
        _ => Err(ArchiveError::Unsupported("xz filter")),
    }
}

struct BlockRecord {
    unpadded_size: u64,
    uncompressed_size: u64,
}

/// Decode one xz stream starting at `pos`; returns decoded bytes and
/// the position just past the stream footer.
fn decode_stream(data: &[u8], start: usize, max_output: u64) -> Result<(Vec<u8>, usize)> {
    let mut cur = Cursor { data, pos: start };
    if cur.bytes(6)? != MAGIC {
        return Err(ArchiveError::Invalid("xz magic"));
    }
    let flags: [u8; 2] = cur.bytes(2)?.try_into().unwrap();
    let header_crc = u32::from_le_bytes(cur.bytes(4)?.try_into().unwrap());
    if crc32(&flags) != header_crc {
        return Err(ArchiveError::Invalid("xz stream header crc mismatch"));
    }
    let check = Check::from_flags(flags)?;

    let mut out = Vec::new();
    let mut records: Vec<BlockRecord> = Vec::new();
    loop {
        let indicator = *data
            .get(cur.pos)
            .ok_or(ArchiveError::Invalid("xz truncated"))?;
        if indicator == 0 {
            break; // index follows
        }
        // Block header.
        let header_size = (indicator as usize + 1) * 4;
        let header_start = cur.pos;
        let header = cur.bytes(header_size)?;
        let stored_crc = u32::from_le_bytes(header[header_size - 4..].try_into().unwrap());
        if crc32(&header[..header_size - 4]) != stored_crc {
            return Err(ArchiveError::Invalid("xz block header crc mismatch"));
        }
        let mut hc = Cursor {
            data: &header[..header_size - 4],
            pos: 1,
        };
        let block_flags = hc.byte()?;
        if block_flags & 0x3C != 0 {
            return Err(ArchiveError::Invalid("xz block flags reserved bits"));
        }
        let num_filters = (block_flags & 0x03) as usize + 1;
        let compressed_size = if block_flags & 0x80 != 0 {
            Some(hc.varint()?)
        } else {
            None
        };
        let uncompressed_size = if block_flags & 0x40 != 0 {
            Some(hc.varint()?)
        } else {
            None
        };
        let mut filters = Vec::new();
        for _ in 0..num_filters {
            let id = hc.varint()?;
            let props_size = hc.varint()? as usize;
            let props = hc.bytes(props_size)?.to_vec();
            filters.push(Filter { id, props });
        }
        // Remaining header bytes are zero padding.
        while hc.pos < hc.data.len() {
            if hc.byte()? != 0 {
                return Err(ArchiveError::Invalid("xz block header padding nonzero"));
            }
        }
        debug_assert_eq!(cur.pos, header_start + header_size);

        // Compressed data: slice it when the size is known, else let
        // the outermost filter (last listed) report consumption.
        let data_start = cur.pos;
        let available = &data[data_start..];
        let input: &[u8] = match compressed_size {
            Some(size) => {
                let size = usize::try_from(size)
                    .map_err(|_| ArchiveError::Invalid("xz compressed size overflow"))?;
                available
                    .get(..size)
                    .ok_or(ArchiveError::Invalid("xz truncated"))?
            }
            None => available,
        };
        if uncompressed_size.is_some_and(|size| size > max_output.saturating_sub(out.len() as u64))
        {
            return Err(ArchiveError::LimitExceeded(
                "xz output exceeds limit".to_string(),
            ));
        }
        // Decode filters in reverse listing order. Every filter
        // gets the tighter of the declared block uncompressed
        // size and the remaining cumulative cap as an output
        // upper bound, so an over-cap block is refused during
        // decoding instead of after materializing against the
        // decoder's multi-GiB default; the exact declared size
        // is verified on the final block output below. (All
        // supported filters are length-preserving or the
        // compressor itself, so the bound is valid at each
        // stage.)
        let remaining_cap = max_output.saturating_sub(out.len() as u64);
        let filter_cap = uncompressed_size
            .map(|size| size.min(remaining_cap))
            .unwrap_or(remaining_cap);
        let mut current: Vec<u8> = Vec::new();
        let mut consumed = 0usize;
        for (i, filter) in filters.iter().rev().enumerate() {
            if i == 0 {
                let (decoded, used) = apply_filter(filter, input, filter_cap)?;
                current = decoded;
                consumed = used;
            } else {
                let (decoded, _) = apply_filter(filter, &current, filter_cap)?;
                current = decoded;
            }
        }
        if let Some(size) = compressed_size {
            if consumed as u64 != size {
                return Err(ArchiveError::Invalid(
                    "xz compressed size does not match filter output",
                ));
            }
        }
        if let Some(size) = uncompressed_size {
            if current.len() as u64 != size {
                return Err(ArchiveError::Invalid("xz uncompressed size mismatch"));
            }
        }
        cur.pos = data_start + consumed;
        // Block padding to a multiple of four, then the check field.
        let padding = (4 - (consumed % 4)) % 4;
        if cur.bytes(padding)?.iter().any(|&b| b != 0) {
            return Err(ArchiveError::Invalid("xz block padding nonzero"));
        }
        if current.len() as u64 > remaining_cap {
            return Err(ArchiveError::LimitExceeded(
                "xz output exceeds limit".to_string(),
            ));
        }
        let stored_check = cur.bytes(check.size())?;
        check.verify(&current, stored_check)?;
        records.push(BlockRecord {
            unpadded_size: (header_size + consumed + check.size()) as u64,
            uncompressed_size: current.len() as u64,
        });
        out.extend_from_slice(&current);
    }

    // Index.
    let index_start = cur.pos;
    if cur.byte()? != 0 {
        return Err(ArchiveError::Invalid("xz index indicator"));
    }
    let num_records = cur.varint()?;
    if num_records != records.len() as u64 {
        return Err(ArchiveError::Invalid("xz index record count mismatch"));
    }
    for record in &records {
        let unpadded = cur.varint()?;
        let uncompressed = cur.varint()?;
        if unpadded != record.unpadded_size || uncompressed != record.uncompressed_size {
            return Err(ArchiveError::Invalid("xz index record mismatch"));
        }
    }
    while (cur.pos - index_start) % 4 != 0 {
        if cur.byte()? != 0 {
            return Err(ArchiveError::Invalid("xz index padding nonzero"));
        }
    }
    let index_crc = u32::from_le_bytes(cur.bytes(4)?.try_into().unwrap());
    if crc32(&data[index_start..cur.pos - 4]) != index_crc {
        return Err(ArchiveError::Invalid("xz index crc mismatch"));
    }
    let index_size = cur.pos - index_start;

    // Stream footer.
    let footer_crc = u32::from_le_bytes(cur.bytes(4)?.try_into().unwrap());
    let footer_body = cur.bytes(6)?;
    if crc32(footer_body) != footer_crc {
        return Err(ArchiveError::Invalid("xz stream footer crc mismatch"));
    }
    let backward_size = u32::from_le_bytes(footer_body[..4].try_into().unwrap()) as usize;
    if (backward_size + 1) * 4 != index_size {
        return Err(ArchiveError::Invalid("xz backward size mismatch"));
    }
    if footer_body[4..6] != flags {
        return Err(ArchiveError::Invalid("xz footer flags mismatch"));
    }
    if cur.bytes(2)? != b"YZ" {
        return Err(ArchiveError::Invalid("xz footer magic"));
    }
    Ok((out, cur.pos))
}

/// Decode an xz file: one or more concatenated streams separated by
/// stream padding (zero bytes, multiple of four).
pub fn decode_xz(data: &[u8]) -> Result<Vec<u8>> {
    decode_xz_capped(data, MAX_OUTPUT)
}

/// [`decode_xz`] with a cumulative output cap enforced across
/// blocks and concatenated streams (a declared block size past
/// the remaining cap refuses before that block decodes).
pub fn decode_xz_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    if !is_xz(data) {
        return Err(ArchiveError::Invalid("not an xz stream"));
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let remaining = max_output.saturating_sub(out.len() as u64);
        let (decoded, next) = decode_stream(data, pos, remaining)?;
        out.extend_from_slice(&decoded);
        pos = next;
        // Stream padding.
        let pad_start = pos;
        while pos < data.len() && data[pos] == 0 {
            pos += 1;
        }
        if (pos - pad_start) % 4 != 0 {
            return Err(ArchiveError::Invalid("xz stream padding not multiple of 4"));
        }
    }
    Ok(out)
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Encode `data` as a single-stream .xz file: one block with a
/// single LZMA2 filter (see [`encode_lzma2`]), CRC-32 integrity
/// check, index and footer. Empty input is a block-less stream,
/// as liblzma writes it. With `compress == false` the LZMA2
/// payload is uncompressed chunks (Store tier: valid xz, no
/// compression claimed). `dict_size` is rounded up to the next
/// LZMA2 dictionary property step and recorded in the filter
/// properties, so decoders enforce the same window.
pub fn encode_xz(data: &[u8], dict_size: u32, compress: bool) -> Result<Vec<u8>> {
    let flags = [0u8, 1u8]; // check type 1 = CRC-32
    let mut out = Vec::with_capacity(data.len() / 2 + 128);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    let mut records: Vec<(u64, u64)> = Vec::new();
    if !data.is_empty() {
        let payload = encode_lzma2(data, dict_size, compress)?;
        // Block header: flags (both sizes present, one filter),
        // compressed/uncompressed sizes, filter id + properties,
        // zero padding to a multiple of four, header CRC-32. The
        // leading indicator byte encodes the header size.
        let mut header = vec![0u8, 0xC0];
        push_varint(&mut header, payload.len() as u64);
        push_varint(&mut header, data.len() as u64);
        push_varint(&mut header, FILTER_LZMA2);
        push_varint(&mut header, 1);
        header.push(lzma2_dict_prop(dict_size));
        while (header.len() + 4) % 4 != 0 {
            header.push(0);
        }
        header[0] = ((header.len() + 4) / 4 - 1) as u8;
        let header_crc = crc32(&header);
        header.extend_from_slice(&header_crc.to_le_bytes());
        let unpadded = (header.len() + payload.len() + 4) as u64;
        out.extend_from_slice(&header);
        out.extend_from_slice(&payload);
        // Block padding: stream header (12) and block header are
        // multiples of four, so aligning `out` aligns the payload.
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&crc32(data).to_le_bytes());
        records.push((unpadded, data.len() as u64));
    }

    // Index: indicator, record count, (unpadded, uncompressed)
    // pairs, padding to a multiple of four, CRC-32.
    let index_start = out.len();
    out.push(0);
    push_varint(&mut out, records.len() as u64);
    for (unpadded, uncompressed) in &records {
        push_varint(&mut out, *unpadded);
        push_varint(&mut out, *uncompressed);
    }
    while (out.len() - index_start) % 4 != 0 {
        out.push(0);
    }
    let index_crc = crc32(&out[index_start..]);
    out.extend_from_slice(&index_crc.to_le_bytes());
    let index_size = out.len() - index_start;

    // Stream footer: CRC-32 of the next six bytes, backward size
    // (index size / 4 - 1), stream flags, "YZ".
    let mut footer_body = Vec::with_capacity(6);
    footer_body.extend_from_slice(&((index_size / 4 - 1) as u32).to_le_bytes());
    footer_body.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&footer_body).to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;

    fn fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn text() -> Vec<u8> {
        b"Hello hello hello, unify explorer! ".repeat(50)
    }

    fn bin_data() -> Vec<u8> {
        let mut v: Vec<u8> = (0..5000u32)
            .map(|i| ((i * i + i / 7) % 256) as u8)
            .collect();
        v.extend_from_slice(&[0u8; 1000]);
        for _ in 0..4 {
            v.extend(0..=255u8);
        }
        v
    }

    #[test]
    fn crc64_known_vector() {
        assert_eq!(crc64(b"123456789"), 0x995D_C9BB_DF19_39FA);
        assert_eq!(crc64(b""), 0);
    }

    #[test]
    fn check_variants() {
        // Python lzma FORMAT_XZ with each check type.
        assert_eq!(
            decode_xz(&fixture(include_str!("xz_fixture_crc64.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_xz(&fixture(include_str!("xz_fixture_crc32.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_xz(&fixture(include_str!("xz_fixture_none.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_xz(&fixture(include_str!("xz_fixture_sha256.hex"))).unwrap(),
            bin_data()
        );
        assert_eq!(
            decode_xz(&fixture(include_str!("xz_fixture_empty.hex"))).unwrap(),
            b""
        );
    }

    #[test]
    fn delta_filter_chain() {
        // Delta (dist 4) + LZMA2 filter chain over binary data.
        let data = fixture(include_str!("xz_fixture_delta.hex"));
        assert_eq!(decode_xz(&data).unwrap(), bin_data());
    }

    #[test]
    fn concatenated_and_multiblock() {
        let data = fixture(include_str!("xz_fixture_concat.hex"));
        let mut expect = b"first stream\n".repeat(10);
        expect.extend_from_slice(&b"second stream\n".repeat(10));
        assert_eq!(decode_xz(&data).unwrap(), expect);

        // xz CLI --block-size=1000000 over 2.6 MB: three blocks.
        let data = fixture(include_str!("xz_fixture_multiblock.hex"));
        let out = decode_xz(&data).unwrap();
        assert_eq!(out.len(), 2_600_000);
        assert_eq!(
            sha256_hex(&out),
            "fcf1c9b1156372572fb7d959237b1af22bf7a6562720424ae26b72a017916d14"
        );
    }

    #[test]
    fn encode_round_trip() {
        for data in [
            Vec::new(),
            b"x".to_vec(),
            text(),
            bin_data(),
            text().repeat(200),
        ] {
            for compress in [true, false] {
                let enc = encode_xz(&data, 1 << 23, compress).unwrap();
                assert!(is_xz(&enc));
                assert_eq!(decode_xz(&enc).unwrap(), data, "compress={compress}");
                // Tampering with the check field is caught.
                if !data.is_empty() {
                    let mut bad = enc.clone();
                    let n = bad.len();
                    bad[n - 20] ^= 0xFF;
                    assert!(decode_xz(&bad).is_err());
                }
            }
        }
        let enc = encode_xz(&text().repeat(200), 1 << 23, true).unwrap();
        assert!(enc.len() < text().len() * 2);
        let stored = encode_xz(&text(), 1 << 23, false).unwrap();
        assert!(stored.len() > text().len());
        assert!(stored.len() < text().len() + 128);
    }

    #[test]
    fn corrupt_inputs_error_not_panic() {
        assert!(!is_xz(b"not xz at all"));
        assert!(decode_xz(b"not xz at all").is_err());
        let data = fixture(include_str!("xz_fixture_crc64.hex"));
        assert!(decode_xz(&data[..data.len() - 5]).is_err());
        // Flip a byte in the compressed data.
        let mut bad = data.clone();
        bad[30] ^= 0xFF;
        assert!(decode_xz(&bad).is_err());
        // Flip a byte in the check field (just before the index).
        let mut bad = data.clone();
        let n = bad.len();
        bad[n - 30] ^= 0xFF;
        assert!(decode_xz(&bad).is_err());
        // Flip a footer byte.
        let mut bad = data.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert!(decode_xz(&bad).is_err());
        // Trailing garbage after the stream.
        let mut bad = data.clone();
        bad.extend_from_slice(b"junk");
        assert!(decode_xz(&bad).is_err());
    }

    #[test]
    fn chief1011_xz_cumulative_cap() {
        let one = encode_xz(b"hello hello hello", 1 << 20, true).unwrap();
        assert_eq!(decode_xz_capped(&one, 17).unwrap(), b"hello hello hello");
        assert!(decode_xz_capped(&one, 16).is_err());
        let mut two = one.clone();
        two.extend_from_slice(&one);
        assert!(decode_xz_capped(&two, 20).is_err());
        assert_eq!(decode_xz_capped(&two, 34).unwrap().len(), 34);
    }

    #[test]
    fn chief1111_xz_cap_binds_unknown_size_block() {
        // Capped decode refuses past the cap even though the
        // block's declared sizes are not trusted to do it.
        let data = encode_xz(&vec![b'x'; 100_000], 1 << 20, true).unwrap();
        assert!(decode_xz_capped(&data, 99_999).is_err());
        assert_eq!(decode_xz_capped(&data, 100_000).unwrap().len(), 100_000);
    }
}
