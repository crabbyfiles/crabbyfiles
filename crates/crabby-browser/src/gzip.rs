//! Own pure-Rust DEFLATE (RFC 1951) inflate plus the gzip
//! (RFC 1952) and zlib (RFC 1950) wrappers, so the engine can
//! send `Accept-Encoding: gzip, deflate` and decode what real
//! servers return. No external crate, no C library.
//!
//! A gzip stream is a series of members (RFC 1952 section 2.2):
//! concatenated members -- as produced by appending gzip files,
//! log rotation, proxies that re-gzip, and blocked formats such
//! as BGZF -- decode as the concatenation of their plaintexts,
//! each member's header CRC (FHCRC, when present), CRC32 and
//! ISIZE verified, trailing garbage after the last member
//! refused rather than ignored. Output is capped by the caller
//! across all members together (zip-bomb guard), and there is
//! no compressor here --
//! the browser only ever inflates response bodies. zlib preset
//! dictionaries (RFC 1950 FDICT) decode when the caller supplies
//! the dictionary the stream's DICTID names; the HTTP layer has
//! no dictionary source (no shared-dictionary negotiation), so
//! an FDICT response body still fails there, with an error that
//! names the required DICTID instead of a generic refusal.

/// Inflate a raw DEFLATE stream. `max_output` is a hard cap:
/// exceeding it is an error, never a silent truncation.
pub fn inflate(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    inflate_with_dictionary(data, max_output, &[])
}

/// Inflate a raw DEFLATE stream whose back-references may reach
/// into `dictionary`, the preset dictionary the stream was
/// compressed against. Only the dictionary's last 32 KiB can be
/// addressed by DEFLATE distances, so only that tail seeds the
/// sliding window; it is history, not output, and does not
/// count against `max_output`.
pub fn inflate_with_dictionary(
    data: &[u8],
    max_output: usize,
    dictionary: &[u8],
) -> Result<Vec<u8>, String> {
    Ok(inflate_with_dictionary_consumed(data, max_output, dictionary)?.0)
}

/// [`inflate_with_dictionary`] plus the number of input bytes
/// the DEFLATE stream occupied, rounded up to the byte boundary
/// where the stream ended. Wrapper formats (gzip members) need
/// this to find their trailer and whatever follows it; bytes
/// past the final block are not consumed or validated here.
fn inflate_with_dictionary_consumed(
    data: &[u8],
    max_output: usize,
    dictionary: &[u8],
) -> Result<(Vec<u8>, usize), String> {
    let history = &dictionary[dictionary.len().saturating_sub(32 * 1024)..];
    let mut reader = BitReader::new(data);
    let mut out: Vec<u8> = history.to_vec();
    let base_len = out.len();
    loop {
        let final_block = reader.bits(1)?;
        let block_type = reader.bits(2)?;
        match block_type {
            0 => {
                reader.align_to_byte();
                let len = reader.u16_le()? as usize;
                let nlen = reader.u16_le()?;
                if len != (!nlen & 0xffff) as usize {
                    return Err("stored DEFLATE block LEN/NLEN mismatch".into());
                }
                for _ in 0..len {
                    out.push(reader.byte()?);
                    check_cap(out.len() - base_len, max_output)?;
                }
            }
            1 => {
                let (lit, dist) = fixed_tables();
                inflate_block(&mut reader, lit, dist, &mut out, base_len, max_output)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &lit, &dist, &mut out, base_len, max_output)?;
            }
            _ => return Err("reserved DEFLATE block type".into()),
        }
        if final_block == 1 {
            break;
        }
    }
    // The seeded dictionary is history, not output. The bit
    // reader never prefetches past the byte holding the final
    // block's last bit (its buffered remainder is that byte's
    // padding), so `pos` is exactly the stream's byte length.
    let consumed = reader.pos - (reader.bit_len as usize / 8);
    Ok((out.split_off(base_len), consumed))
}

/// Decode a gzip stream: one or more concatenated members
/// (RFC 1952), each with optional FEXTRA/FNAME/FCOMMENT/FHCRC
/// header fields and a CRC32 + ISIZE trailer, all verified.
/// The plaintext is the concatenation of the members' plaintexts
/// and `max_output` caps that total, enforced during inflate so
/// a later member cannot push the sum past the cap. Anything
/// after the final member that is not another member is an
/// error, never silently ignored or truncated away.
pub fn gunzip(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Err("not a gzip stream".into());
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut member = 0usize;
    while pos < data.len() {
        member += 1;
        // A member boundary is exact: what follows a member is
        // either the next member's magic or garbage. Naming the
        // garbage case separately keeps a truncated or padded
        // body from reading as a fresh stream that merely has a
        // bad header.
        if member > 1 && !data[pos..].starts_with(&[0x1f, 0x8b]) {
            return Err(format!("trailing garbage after gzip member {}", member - 1));
        }
        let header_len = parse_gzip_header(&data[pos..])
            .map_err(|err| format!("gzip member {member}: {err}"))?;
        let body_start = pos + header_len;
        let remaining = max_output.saturating_sub(out.len());
        let (chunk, consumed) =
            inflate_with_dictionary_consumed(&data[body_start..], remaining, &[])
                .map_err(|err| format!("gzip member {member}: {err}"))?;
        let trailer_start = body_start + consumed;
        let trailer = data
            .get(trailer_start..trailer_start + 8)
            .ok_or_else(|| format!("gzip member {member}: truncated gzip trailer"))?;
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_len = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if crc32(&chunk) != expected_crc {
            return Err(format!("gzip member {member}: gzip CRC32 mismatch"));
        }
        if chunk.len() as u64 & 0xffff_ffff != expected_len as u64 {
            return Err(format!("gzip member {member}: gzip ISIZE mismatch"));
        }
        out.extend_from_slice(&chunk);
        // header_len >= 10 and the trailer is 8 bytes, so this
        // always advances even for an empty member: the loop is
        // bounded by the input length however many members a
        // hostile body concatenates.
        pos = trailer_start + 8;
    }
    Ok(out)
}

/// Parse one gzip member header at the start of `data`,
/// returning its length in bytes. FEXTRA/FNAME/FCOMMENT are
/// skipped with bounds checks and FHCRC, when present, is
/// verified against the header bytes it covers (RFC 1952
/// section 2.3.1: the two least significant bytes of the
/// header's CRC32) instead of being trusted.
fn parse_gzip_header(data: &[u8]) -> Result<usize, String> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b {
        return Err("not a gzip stream".into());
    }
    if data[2] != 8 {
        return Err(format!(
            "gzip compression method {} is not DEFLATE",
            data[2]
        ));
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        return Err("gzip header has reserved flag bits set".into());
    }
    // MTIME (4 bytes), XFL and OS carry nothing decoding needs.
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        // FEXTRA: XLEN little-endian, then that many bytes.
        let xlen_bytes = data.get(pos..pos + 2).ok_or("truncated gzip FEXTRA")?;
        let xlen = u16::from_le_bytes([xlen_bytes[0], xlen_bytes[1]]) as usize;
        pos += 2;
        if pos + xlen > data.len() {
            return Err("truncated gzip FEXTRA".into());
        }
        pos += xlen;
    }
    for flag in [0x08u8, 0x10] {
        // FNAME, FCOMMENT: NUL-terminated, in that order.
        if flags & flag != 0 {
            match data[pos..].iter().position(|&b| b == 0) {
                Some(end) => pos += end + 1,
                None => return Err("truncated gzip header string".into()),
            }
        }
    }
    if flags & 0x02 != 0 {
        // FHCRC covers every header byte before it.
        let hcrc_bytes = data.get(pos..pos + 2).ok_or("truncated gzip FHCRC")?;
        let expected = u16::from_le_bytes([hcrc_bytes[0], hcrc_bytes[1]]);
        if crc32(&data[..pos]) as u16 != expected {
            return Err("gzip header CRC (FHCRC) mismatch".into());
        }
        pos += 2;
    }
    Ok(pos)
}

/// Parsed zlib header (RFC 1950): where the DEFLATE body starts,
/// and the preset dictionary the stream names, if any.
struct ZlibHeader {
    body_start: usize,
    /// DICTID: the Adler-32 of the required preset dictionary,
    /// present only when the FDICT flag is set.
    dictionary_id: Option<u32>,
}

fn parse_zlib_header(data: &[u8]) -> Result<ZlibHeader, String> {
    if data.len() < 2 {
        return Err("truncated zlib stream".into());
    }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0f != 8 {
        return Err("zlib compression method is not DEFLATE".into());
    }
    if cmf >> 4 > 7 {
        // CINFO above 7 (a window over 32 KiB) is not allowed
        // by RFC 1950. A smaller declared window is not used to
        // shrink the history: DEFLATE distances are already
        // bounded at 32 KiB, and real-world encoders do not
        // always declare the window they used.
        return Err("zlib window size (CINFO over 7) is not allowed".into());
    }
    if (cmf as u16 * 256 + flg as u16) % 31 != 0 {
        return Err("zlib header check failed".into());
    }
    if flg & 0x20 != 0 {
        // FDICT: a 4-byte big-endian DICTID follows the header.
        if data.len() < 6 {
            return Err("truncated zlib preset dictionary ID".into());
        }
        let dictionary_id = u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
        Ok(ZlibHeader {
            body_start: 6,
            dictionary_id: Some(dictionary_id),
        })
    } else {
        Ok(ZlibHeader {
            body_start: 2,
            dictionary_id: None,
        })
    }
}

/// The preset dictionary a zlib stream requires, as its DICTID
/// (the dictionary's Adler-32), or `None` when the stream needs
/// no dictionary. Lets a caller look the dictionary up by ID
/// before decoding with [`unzlib_with_dictionary`].
pub fn zlib_preset_dictionary_id(data: &[u8]) -> Result<Option<u32>, String> {
    Ok(parse_zlib_header(data)?.dictionary_id)
}

/// Decode a zlib stream (2-byte header, DEFLATE body, Adler-32
/// trailer verified). This is what HTTP `Content-Encoding:
/// deflate` means in practice, though some servers send raw
/// DEFLATE instead -- the caller falls back to [`inflate`].
/// A stream compressed against a preset dictionary (FDICT)
/// fails here naming the required DICTID; supply the dictionary
/// through [`unzlib_with_dictionary`].
pub fn unzlib(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    unzlib_with_dictionary(data, max_output, None)
}

/// [`unzlib`] with a caller-supplied preset dictionary. When the
/// stream sets FDICT, `dictionary` must be present and its
/// Adler-32 (over the whole dictionary, however long) must
/// equal the stream's DICTID, or decoding is refused before any
/// output is produced. When the stream sets no FDICT the
/// dictionary is unused and ignored.
pub fn unzlib_with_dictionary(
    data: &[u8],
    max_output: usize,
    dictionary: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if data.len() < 6 {
        return Err("truncated zlib stream".into());
    }
    let header = parse_zlib_header(data)?;
    if header.body_start + 4 > data.len() {
        return Err("truncated zlib stream".into());
    }
    let history: &[u8] = match header.dictionary_id {
        Some(dictionary_id) => {
            let dictionary = dictionary.ok_or_else(|| {
                format!(
                    "zlib stream requires a preset dictionary \
                     (DICTID {dictionary_id:#010x}) but none was supplied"
                )
            })?;
            let supplied_id = adler32(dictionary);
            if supplied_id != dictionary_id {
                return Err(format!(
                    "zlib preset dictionary mismatch: stream DICTID \
                     {dictionary_id:#010x}, supplied dictionary \
                     Adler-32 {supplied_id:#010x}"
                ));
            }
            dictionary
        }
        None => &[],
    };
    let out = inflate_with_dictionary(
        &data[header.body_start..data.len() - 4],
        max_output,
        history,
    )?;
    let trailer = &data[data.len() - 4..];
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected {
        return Err("zlib Adler-32 mismatch".into());
    }
    Ok(out)
}

/// Decode one HTTP `Content-Encoding` token. `identity` passes
/// through; unknown encodings are an honest error.
pub fn decode_content_encoding(
    encoding: &str,
    body: &[u8],
    max_output: usize,
) -> Result<Vec<u8>, String> {
    decode_content_encoding_with_dictionary(encoding, body, max_output, None)
}

/// [`decode_content_encoding`] with a caller-supplied preset
/// dictionary for `deflate` bodies: it seeds a zlib FDICT
/// stream (after DICTID verification) or a raw DEFLATE stream.
/// gzip and identity have no preset-dictionary mechanism, so
/// the dictionary is ignored for them. The engine's HTTP fetch
/// path supplies no dictionary (nothing negotiates one), so an
/// FDICT response surfaces the missing-dictionary error naming
/// the DICTID rather than being masked by the raw-DEFLATE
/// fallback some servers require.
pub fn decode_content_encoding_with_dictionary(
    encoding: &str,
    body: &[u8],
    max_output: usize,
    dictionary: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let encoding = encoding.trim();
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        // The cap binds identity too: returning an
        // over-cap copy defeated the caller's memory guard.
        check_cap(body.len(), max_output)?;
        return Ok(body.to_vec());
    }
    if encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip") {
        return gunzip(body, max_output);
    }
    match encoding.to_ascii_lowercase().as_str() {
        // RFC 9110 says deflate = zlib; some servers send raw.
        // A stream that names a preset dictionary is unambiguously
        // zlib, so its missing/mismatched-dictionary error is
        // reported as-is instead of falling back to raw inflate
        // over the wrapper bytes.
        "deflate" => match unzlib_with_dictionary(body, max_output, dictionary) {
            Ok(out) => Ok(out),
            Err(err) if matches!(zlib_preset_dictionary_id(body), Ok(Some(_))) => Err(err),
            Err(_) => inflate_with_dictionary(body, max_output, dictionary.unwrap_or(&[])),
        },
        other => Err(format!(
            "server sent Content-Encoding: {other}; only gzip/deflate decoding is in the engine"
        )),
    }
}

fn check_cap(produced: usize, max_output: usize) -> Result<(), String> {
    if produced > max_output {
        Err(format!(
            "decompressed body exceeds the {max_output}-byte engine cap"
        ))
    } else {
        Ok(())
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_len: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bit_buf: 0,
            bit_len: 0,
        }
    }
    fn bits(&mut self, count: u32) -> Result<u32, String> {
        while self.bit_len < count {
            let byte = *self.data.get(self.pos).ok_or("truncated DEFLATE stream")?;
            self.pos += 1;
            self.bit_buf |= (byte as u32) << self.bit_len;
            self.bit_len += 8;
        }
        let value = self.bit_buf & ((1u32 << count) - 1);
        self.bit_buf >>= count;
        self.bit_len -= count;
        Ok(value)
    }
    fn align_to_byte(&mut self) {
        let drop = self.bit_len % 8;
        self.bit_buf >>= drop;
        self.bit_len -= drop;
    }
    fn byte(&mut self) -> Result<u8, String> {
        debug_assert_eq!(self.bit_len % 8, 0);
        if self.bit_len >= 8 {
            Ok(self.bits(8)? as u8)
        } else {
            let byte = *self.data.get(self.pos).ok_or("truncated DEFLATE stream")?;
            self.pos += 1;
            Ok(byte)
        }
    }
    fn u16_le(&mut self) -> Result<u16, String> {
        let lo = self.byte()? as u16;
        let hi = self.byte()? as u16;
        Ok(lo | (hi << 8))
    }
}

/// Canonical Huffman decode table: counts per code length plus
/// symbols sorted by code (the classic zlib puff.c layout).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("Huffman code length over 15".into());
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // Reject over-subscribed codes; allow the single-code and
        // empty cases DEFLATE permits for distance tables.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err("over-subscribed Huffman code".into());
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman code in DEFLATE stream".into())
    }
}

/// Fixed-Huffman tables, built once: rebuilding them per
/// block let a stream of empty fixed blocks (10 bits each,
/// zero output) force two allocations plus table scans per
/// block -- amplification `max_output` cannot bound.
fn fixed_tables() -> &'static (Huffman, Huffman) {
    static TABLES: std::sync::OnceLock<(Huffman, Huffman)> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut lit_lengths = [0u8; 288];
        lit_lengths[0..144].fill(8);
        lit_lengths[144..256].fill(9);
        lit_lengths[256..280].fill(7);
        lit_lengths[280..288].fill(8);
        let dist_lengths = [5u8; 32];
        (
            Huffman::new(&lit_lengths).expect("fixed literal table"),
            Huffman::new(&dist_lengths).expect("fixed distance table"),
        )
    })
}

fn dynamic_tables(reader: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = reader.bits(5)? as usize + 257;
    let hdist = reader.bits(5)? as usize + 1;
    let hclen = reader.bits(4)? as usize + 4;
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = [0u8; 19];
    for &slot in ORDER.iter().take(hclen) {
        code_lengths[slot] = reader.bits(3)? as u8;
    }
    let code_table = Huffman::new(&code_lengths)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let symbol = code_table.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[i] = symbol as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err("repeat code with no previous length".into());
                }
                let prev = lengths[i - 1];
                let repeat = 3 + reader.bits(2)? as usize;
                if i + repeat > total {
                    return Err("code length repeat overflows table".into());
                }
                lengths[i..i + repeat].fill(prev);
                i += repeat;
            }
            17 => {
                let repeat = 3 + reader.bits(3)? as usize;
                if i + repeat > total {
                    return Err("code length repeat overflows table".into());
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + reader.bits(7)? as usize;
                if i + repeat > total {
                    return Err("code length repeat overflows table".into());
                }
                i += repeat;
            }
            _ => return Err("bad code-length symbol".into()),
        }
    }
    if lengths[256] == 0 {
        return Err("dynamic table has no end-of-block code".into());
    }
    Ok((
        Huffman::new(&lengths[..hlit])?,
        Huffman::new(&lengths[hlit..])?,
    ))
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// `out` may start with `base_len` bytes of preset-dictionary
/// history: back-references may reach into it (including copies
/// that overlap from the dictionary tail into fresh output),
/// but it is not produced output and never counts to the cap.
fn inflate_block(
    reader: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    base_len: usize,
    max_output: usize,
) -> Result<(), String> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => {
                out.push(symbol as u8);
                check_cap(out.len() - base_len, max_output)?;
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let length = LENGTH_BASE[idx] + reader.bits(LENGTH_EXTRA[idx])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return Err("invalid DEFLATE distance code".into());
                }
                let distance =
                    DIST_BASE[dist_symbol] + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                if distance > out.len() {
                    return Err("DEFLATE distance reaches before output start".into());
                }
                let start = out.len() - distance;
                // Chunked copy of the (possibly overlapping)
                // back-reference: each chunk may extend into
                // bytes this same copy just produced, which is
                // exactly the periodic extension DEFLATE means.
                let mut remaining = length;
                while remaining > 0 {
                    let available = out.len() - start;
                    let take = remaining.min(available);
                    out.extend_from_within(start..start + take);
                    remaining -= take;
                }
                check_cap(out.len() - base_len, max_output)?;
            }
            _ => return Err("invalid DEFLATE literal/length code".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_encoding_names_fold_case_and_space() {
        assert_eq!(
            decode_content_encoding_with_dictionary(" Identity ", b"hi", 10, None).unwrap(),
            b"hi"
        );
        assert!(
            decode_content_encoding_with_dictionary("BR", b"hi", 10, None)
                .unwrap_err()
                .contains("br")
        );
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const PLAIN: &[u8] = b"Crabby Browser gzip slice: the quick brown crab jumps over \
        the lazy tide pool. Crabby Browser gzip slice: the quick brown crab jumps \
        over the lazy tide pool. Crabby Browser gzip slice: the quick brown crab \
        jumps over the lazy tide pool. Crabby Browser gzip slice: the quick brown \
        crab jumps over the lazy tide pool. Crabby Browser gzip slice: the quick \
        brown crab jumps over the lazy tide pool. Crabby Browser gzip slice: the \
        quick brown crab jumps over the lazy tide pool. Crabby Browser gzip slice: \
        the quick brown crab jumps over the lazy tide pool. Crabby Browser gzip \
        slice: the quick brown crab jumps over the lazy tide pool. ";

    #[test]
    fn gunzip_dynamic_huffman_vector() {
        // Produced by Python gzip.compress(level=9, mtime=0).
        let gz = unhex(
            "1f8b0800000000000203edccc91180201005d1547e0406e05122019cd2517490450ba217333\
             000ceddf554d0c6144c419e48014b658fe8d8d288b412aecc768769f5846d2bb67cf808b9db\
             fb75a76b41e299e045dc00d5b9cefde15e1f9943f078020000",
        );
        assert_eq!(PLAIN.len(), 632);
        assert_eq!(gunzip(&gz, 1 << 20).unwrap(), PLAIN);
    }

    #[test]
    fn unzlib_and_raw_deflate_vectors() {
        let zl = unhex(
            "78daedccc91180201005d1547e0406e05122019cd2517490450ba217333000ceddf554d0c6144\
             c419e48014b658fe8d8d288b412aecc768769f5846d2bb67cf808b9dbfb75a76b41e299e045dc00\
             d5b9cefde15e1751e499",
        );
        assert_eq!(unzlib(&zl, 1 << 20).unwrap(), PLAIN);
        assert_eq!(
            decode_content_encoding("deflate", &zl[2..zl.len() - 4], 1 << 20).unwrap(),
            PLAIN,
            "raw-deflate fallback"
        );
    }

    #[test]
    fn stored_block_and_identity() {
        let zl = unhex("7801011200edff68656c6c6f2073746f72656420776f726c6442da070e");
        assert_eq!(unzlib(&zl, 1024).unwrap(), b"hello stored world");
        assert_eq!(
            decode_content_encoding("identity", b"plain", 1024).unwrap(),
            b"plain"
        );
        assert!(decode_content_encoding("br", b"x", 1024).is_err());
    }

    #[test]
    fn corrupt_and_capped_streams_are_refused() {
        let mut gz = unhex(
            "1f8b0800000000000203edccc91180201005d1547e0406e05122019cd2517490450ba217333\
             000ceddf554d0c6144c419e48014b658fe8d8d288b412aecc768769f5846d2bb67cf808b9db\
             fb75a76b41e299e045dc00d5b9cefde15e1f9943f078020000",
        );
        assert!(gunzip(&gz, 100).is_err(), "output cap");
        let last = gz.len() - 5;
        gz[last] ^= 0xff; // corrupt CRC32
        assert!(gunzip(&gz, 1 << 20).is_err(), "CRC check");
        assert!(gunzip(b"not gzip at all......", 1024).is_err());
        assert!(inflate(&[0xff, 0xff, 0xff], 1024).is_err());
    }

    // Preset-dictionary fixtures produced by Python zlib
    // (compressobj(level=9, zdict=...)); the plaintext below is
    // mostly back-references into the dictionary, so it cannot
    // decode without it. Dictionary Adler-32 = 0x54461f73.
    const DICT: &[u8] =
        b"The quick brown crab jumps over the lazy tide pool. Crabby Browser preset dictionary: ";
    const DICT_PLAIN: &[u8] = b"The quick brown crab jumps over the lazy tide pool. \
        Crabby Browser preset dictionary: the quick brown crab jumps over the lazy \
        tide pool again and again.";
    const DICT_ZLIB: &str = "78f954461f730ba189a925249baa90989e9899a79098970261e90100d6f237be";

    // Multi-member fixtures built with Python zlib raw DEFLATE
    // (compressobj(wbits=-15)) wrapped by hand per RFC 1952, and
    // cross-checked with gzip.decompress over the concatenation:
    // member 1 carries FEXTRA (a BGZF-style BC subfield) +
    // FNAME + FCOMMENT + FHCRC, member 2 is empty, member 3 is
    // a stored (level 0) block. Plaintexts: "first member:
    // hello crabby. " x4, "", "second real member!" x10.
    const MEMBER1: &str = "1f8b081e0000000000ff080042430400ffff0000706167652e68746d6c00\
        726f756e642074656e0007764bcb2c2a2e51c84dcd4d4a2db252c848cdc9c957482e4a4c4aaad45348a3811c0051975b5d70000000";
    const MEMBER_EMPTY: &str = "1f8b08000000000000ff03000000000000000000";
    const MEMBER3: &str = "1f8b08000000000000ff01be0041ff7365636f6e64207265616c206d656d62657221\
        7365636f6e64207265616c206d656d626572217365636f6e64207265616c206d656d62657221\
        7365636f6e64207265616c206d656d626572217365636f6e64207265616c206d656d62657221\
        7365636f6e64207265616c206d656d626572217365636f6e64207265616c206d656d62657221\
        7365636f6e64207265616c206d656d626572217365636f6e64207265616c206d656d62657221\
        7365636f6e64207265616c206d656d62657221e74b60bfbe000000";

    fn multi_member() -> Vec<u8> {
        let mut gz = unhex(MEMBER1);
        gz.extend_from_slice(&unhex(MEMBER_EMPTY));
        gz.extend_from_slice(&unhex(MEMBER3));
        gz
    }

    fn multi_plain() -> Vec<u8> {
        let mut plain = b"first member: hello crabby. ".repeat(4);
        plain.extend_from_slice(&b"second real member!".repeat(10));
        plain
    }

    #[test]
    fn gunzip_multi_member_concatenation() {
        let gz = multi_member();
        let plain = multi_plain();
        assert_eq!(plain.len(), 302);
        assert_eq!(gunzip(&gz, 1 << 20).unwrap(), plain);
        // The Content-Encoding path the engine fetch uses.
        assert_eq!(
            decode_content_encoding("gzip", &gz, 1 << 20).unwrap(),
            plain
        );
        // Each member also stands alone, empty one included.
        assert_eq!(gunzip(&unhex(MEMBER_EMPTY), 0).unwrap(), b"");
        assert_eq!(
            gunzip(&unhex(MEMBER3), 1 << 20).unwrap(),
            b"second real member!".repeat(10)
        );
        // Order is the stream order, not sorted or deduplicated.
        let mut swapped = unhex(MEMBER3);
        swapped.extend_from_slice(&unhex(MEMBER1));
        let mut swapped_plain = b"second real member!".repeat(10);
        swapped_plain.extend_from_slice(&b"first member: hello crabby. ".repeat(4));
        assert_eq!(gunzip(&swapped, 1 << 20).unwrap(), swapped_plain);
    }

    #[test]
    fn gunzip_multi_member_cap_is_across_members() {
        let gz = multi_member();
        // Exactly the total passes; one byte under refuses even
        // though every single member fits under that cap alone
        // (largest member is 190 bytes), so the cap is enforced
        // on the running total during inflate, not per member.
        assert_eq!(gunzip(&gz, 302).unwrap(), multi_plain());
        let err = gunzip(&gz, 301).unwrap_err();
        assert!(err.contains("member 3") && err.contains("cap"), "{err}");
        assert!(gunzip(&gz, 112).is_err(), "first member alone is 112");
    }

    #[test]
    fn gunzip_multi_member_malformed() {
        let gz = multi_member();
        // Trailing garbage after the final member, including a
        // lone magic prefix and zero padding, is refused.
        for tail in [&b"garbage"[..], &[0x1f][..], &[0u8; 8][..]] {
            let mut bad = gz.clone();
            bad.extend_from_slice(tail);
            let err = gunzip(&bad, 1 << 20).unwrap_err();
            assert!(err.contains("trailing garbage"), "{err}");
        }
        // Second member truncated at every stage: header, body
        // and trailer cuts all refuse instead of returning the
        // first member's plaintext as if complete.
        let first = unhex(MEMBER1);
        let third = unhex(MEMBER3);
        for cut in [1, 9, 10, 15, third.len() - 8, third.len() - 1] {
            let mut bad = first.clone();
            bad.extend_from_slice(&third[..cut]);
            assert!(
                gunzip(&bad, 1 << 20).is_err(),
                "second member cut at {cut} must refuse"
            );
        }
        // Corrupt CRC32 / ISIZE in the last member names it.
        let mut bad_crc = gz.clone();
        let n = bad_crc.len();
        bad_crc[n - 8] ^= 0xff;
        let err = gunzip(&bad_crc, 1 << 20).unwrap_err();
        assert!(err.contains("member 3") && err.contains("CRC32"), "{err}");
        let mut bad_isize = gz.clone();
        bad_isize[n - 1] ^= 0xff;
        let err = gunzip(&bad_isize, 1 << 20).unwrap_err();
        assert!(err.contains("member 3") && err.contains("ISIZE"), "{err}");
        // Reserved flag bits in a later member refuse.
        let mut bad_flags = first.clone();
        let mut reserved = third.clone();
        reserved[3] = 0xe0;
        bad_flags.extend_from_slice(&reserved);
        let err = gunzip(&bad_flags, 1 << 20).unwrap_err();
        assert!(
            err.contains("member 2") && err.contains("reserved"),
            "{err}"
        );
        // Empty input is not a zero-member stream.
        assert!(gunzip(&[], 1024).is_err());
    }

    #[test]
    fn gunzip_fhcrc_is_verified() {
        // MEMBER1's FHCRC sits right after the FCOMMENT NUL;
        // flipping a covered header byte (the filename) or the
        // FHCRC itself must refuse, where the old decoder
        // skipped the field unverified.
        let member = unhex(MEMBER1);
        assert!(gunzip(&member, 1 << 20).is_ok());
        // "page.html" starts at offset 20 (10 header + 2 XLEN +
        // 8 FEXTRA); its bytes are covered by FHCRC.
        let mut bad_name = member.clone();
        bad_name[20] ^= 0x01;
        let err = gunzip(&bad_name, 1 << 20).unwrap_err();
        assert!(err.contains("FHCRC"), "{err}");
        // FHCRC itself: header is 10 + 2 + 8 + 10 + 10 = 40
        // bytes before it (FNAME/FCOMMENT include their NULs).
        let mut bad_hcrc = member;
        bad_hcrc[40] ^= 0xff;
        let err = gunzip(&bad_hcrc, 1 << 20).unwrap_err();
        assert!(err.contains("FHCRC"), "{err}");
    }

    #[test]
    fn gunzip_truncation_prefixes_never_panic_or_partially_succeed() {
        // Every proper prefix of a multi-member stream either
        // ends exactly on a member boundary (and then decodes
        // to that prefix of the plaintext) or is refused; it
        // must never panic or return a partial member.
        let gz = multi_member();
        let boundaries = [
            (unhex(MEMBER1).len(), 112usize),
            (unhex(MEMBER1).len() + unhex(MEMBER_EMPTY).len(), 112),
            (gz.len(), 302),
        ];
        for cut in 0..gz.len() {
            match gunzip(&gz[..cut], 1 << 20) {
                Ok(out) => {
                    let want = boundaries
                        .iter()
                        .find(|(at, _)| *at == cut)
                        .unwrap_or_else(|| panic!("prefix {cut} decoded off-boundary"));
                    assert_eq!(out.len(), want.1, "prefix {cut}");
                    assert_eq!(out, multi_plain()[..want.1], "prefix {cut}");
                }
                Err(_) => assert!(
                    !boundaries.iter().any(|(at, _)| *at == cut),
                    "boundary prefix {cut} must decode"
                ),
            }
        }
    }

    #[test]
    fn zlib_preset_dictionary_round_trip() {
        let zl = unhex(DICT_ZLIB);
        assert_eq!(adler32(DICT), 0x5446_1f73);
        assert_eq!(zlib_preset_dictionary_id(&zl).unwrap(), Some(0x5446_1f73));
        assert_eq!(
            unzlib_with_dictionary(&zl, 1 << 20, Some(DICT)).unwrap(),
            DICT_PLAIN
        );
        // The dictionary is history, not output: a cap of exactly
        // the plaintext length passes, one byte less refuses.
        assert_eq!(
            unzlib_with_dictionary(&zl, DICT_PLAIN.len(), Some(DICT)).unwrap(),
            DICT_PLAIN
        );
        assert!(unzlib_with_dictionary(&zl, DICT_PLAIN.len() - 1, Some(DICT)).is_err());
        // Content-Encoding wiring, with and without a dictionary.
        assert_eq!(
            decode_content_encoding_with_dictionary("deflate", &zl, 1 << 20, Some(DICT)).unwrap(),
            DICT_PLAIN
        );
        let err = decode_content_encoding("deflate", &zl, 1 << 20).unwrap_err();
        assert!(
            err.contains("preset dictionary") && err.contains("0x54461f73"),
            "missing dictionary must be named, not masked by the raw fallback: {err}"
        );
    }

    #[test]
    fn zlib_preset_dictionary_absent_or_mismatched_is_refused() {
        let zl = unhex(DICT_ZLIB);
        let err = unzlib(&zl, 1 << 20).unwrap_err();
        assert!(err.contains("none was supplied"), "{err}");
        let err = unzlib_with_dictionary(&zl, 1 << 20, Some(b"wrong dictionary")).unwrap_err();
        assert!(
            err.contains("mismatch") && err.contains("0x54461f73"),
            "{err}"
        );
        let err = decode_content_encoding_with_dictionary(
            "deflate",
            &zl,
            1 << 20,
            Some(b"wrong dictionary"),
        )
        .unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
        // A dictionary supplied for a stream that needs none is
        // ignored, and such a stream reports no DICTID.
        let plain_zl = unhex("7801011200edff68656c6c6f2073746f72656420776f726c6442da070e");
        assert_eq!(zlib_preset_dictionary_id(&plain_zl).unwrap(), None);
        assert_eq!(
            unzlib_with_dictionary(&plain_zl, 1024, Some(DICT)).unwrap(),
            b"hello stored world"
        );
    }

    #[test]
    fn zlib_preset_dictionary_variants() {
        // Stored-block body under FDICT (Python level=0, zdict=DICT):
        // no back-reference into the dictionary, but the flag and
        // DICTID still gate decoding.
        let stored = unhex(
            "783f54461f73012200ddff73746f726564206279746573206e6f7420696e2064696374696f6e6172792078797ae45e0d22",
        );
        assert_eq!(
            unzlib_with_dictionary(&stored, 1024, Some(DICT)).unwrap(),
            b"stored bytes not in dictionary xyz"
        );
        assert!(unzlib(&stored, 1024).is_err());

        // Small declared window (CINFO=1, 512 bytes; Python
        // wbits=9, zdict below): header 18 f2, DICTID e8e93531.
        let small_dict = b"abcdefghijklmnopqrstuvwxyz0123456789 ".repeat(4);
        let small = unhex("18f2e8e93531a39a220001af1a79");
        assert_eq!(
            unzlib_with_dictionary(&small, 1024, Some(&small_dict)).unwrap(),
            b"abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789"
        );

        // Dictionary longer than the 32 KiB window (48,048 bytes;
        // Python zdict): DICTID covers the whole dictionary while
        // only its tail can seed the window, and the plaintext
        // back-references that tail.
        let mut long_dict = b"0123456789abcdef".repeat(3000);
        long_dict.extend_from_slice(b"TAILMARKER-abcdefghijklmnopqrstuvwxyz-0123456789");
        let long = unhex("78f9021b6fe02355bd02c91a52f35200ee70225c");
        assert_eq!(zlib_preset_dictionary_id(&long).unwrap(), Some(0x021b_6fe0));
        assert_eq!(
            unzlib_with_dictionary(&long, 1024, Some(&long_dict)).unwrap(),
            b"TAILMARKER-abcdefghijklmnopqrstuvwxyz-0123456789 \
              TAILMARKER-abcdefghijklmnopqrstuvwxyz-0123456789 end"
        );

        // Spec-built FDICT stream naming the empty dictionary
        // (DICTID = Adler-32 of "" = 1, stored body): Python
        // never emits FDICT for an empty zdict, but the format
        // allows it and a supplied empty dictionary must match.
        let empty =
            unhex("78bb00000001011700e8ff656d7074792064696374696f6e6172792073747265616d6e2f0932");
        assert_eq!(zlib_preset_dictionary_id(&empty).unwrap(), Some(1));
        assert_eq!(
            unzlib_with_dictionary(&empty, 1024, Some(b"")).unwrap(),
            b"empty dictionary stream"
        );
        assert!(unzlib(&empty, 1024).is_err());
    }

    #[test]
    fn raw_deflate_with_dictionary() {
        // The DICT_ZLIB body without its wrapper (Python
        // wbits=-15, zdict=DICT): raw DEFLATE carries no DICTID,
        // so the caller-supplied dictionary is trusted as-is.
        let raw = unhex("0ba189a925249baa90989e9899a79098970261e90100");
        assert_eq!(
            inflate_with_dictionary(&raw, 1 << 20, DICT).unwrap(),
            DICT_PLAIN
        );
        assert!(inflate(&raw, 1 << 20).is_err(), "no history to reach into");
        assert_eq!(
            decode_content_encoding_with_dictionary("deflate", &raw, 1 << 20, Some(DICT)).unwrap(),
            DICT_PLAIN,
            "raw body plus supplied dictionary via Content-Encoding"
        );
    }

    #[test]
    fn zlib_preset_dictionary_malformed_headers() {
        let zl = unhex(DICT_ZLIB);
        // DICTID cut short, and header + DICTID with no body/trailer.
        assert!(zlib_preset_dictionary_id(&zl[..4]).is_err());
        assert!(unzlib_with_dictionary(&zl[..8], 1024, Some(DICT)).is_err());
        // CINFO over 7 is refused even with a valid header check
        // (0x88 0x3b: CM=8, CINFO=8, FDICT set, FCHECK valid).
        let mut bad_window = zl.clone();
        bad_window[0] = 0x88;
        bad_window[1] = 0x3b;
        let err = unzlib_with_dictionary(&bad_window, 1024, Some(DICT)).unwrap_err();
        assert!(err.contains("CINFO"), "{err}");
        // Corrupt Adler-32 trailer still refuses with a dictionary.
        let mut bad_trailer = zl;
        let last = bad_trailer.len() - 1;
        bad_trailer[last] ^= 0xff;
        assert!(unzlib_with_dictionary(&bad_trailer, 1 << 20, Some(DICT)).is_err());
    }

    #[test]
    fn chief0641b_identity_cap_and_empty_fixed_blocks() {
        // Identity honors max_output like every other path.
        assert_eq!(
            decode_content_encoding("identity", b"abc", 3).unwrap(),
            b"abc"
        );
        assert!(decode_content_encoding("identity", b"abcd", 3).is_err());
        assert!(decode_content_encoding("", b"abcd", 3).is_err());
        // Many empty fixed-Huffman blocks decode to empty
        // (tables built once, not per block). Bit-packed:
        // non-final fixed block with only end-of-block is
        // bits 0,01 then EOB code 0000000 (7 bits).
        let mut bits: Vec<bool> = Vec::new();
        for _ in 0..100_000 {
            bits.extend([false, true, false]);
            bits.extend([false; 7]);
        }
        bits.extend([true, true, false]);
        bits.extend([false; 7]);
        let mut bytes = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                bytes[i / 8] |= 1 << (i % 8);
            }
        }
        assert_eq!(inflate(&bytes, 1024).unwrap(), Vec::<u8>::new());
        // Fixed tables are the same instance across calls.
        assert!(std::ptr::eq(fixed_tables(), fixed_tables()));
    }
}
