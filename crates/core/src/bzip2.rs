//! bzip2 decoder, std only. No encoder.
//!
//! Implemented from the bzip2 format as documented by the reference
//! implementation's `compress.c`/`decompress.c` structure:
//! - Stream header `BZh[1-9]` (block size 100k-900k), concatenated
//!   multi-stream files (as produced by `bzip2` on appended archives and
//!   accepted by Python's `bz2` module)
//! - Block header magic `0x314159265359` (pi digits), end-of-stream magic
//!   `0x177245385090` (sqrt(pi) digits)
//! - Per-block CRC-32 (non-reflected, polynomial 0x04C11DB7) and the
//!   combined stream CRC, both verified
//! - Symbol map (16 groups of 16), Huffman groups (2-6) with selectors
//!   coded as unary move-to-front indices, code lengths 1-20 coded as a
//!   5-bit start plus delta bits
//! - RUNA/RUNB zero-run coding of the move-to-front values, inverse
//!   Burrows-Wheeler transform, and the final RLE stage (a run of four
//!   identical bytes followed by an extra-count byte)
//!
//! Not supported, reported as [`ArchiveError::Unsupported`]: the obsolete
//! "randomised" block flag (only produced by bzip2 < 0.9.5, 1999).
//! Trailing garbage after the final stream is an error; trailing zero
//! bytes are tolerated as padding (some containers pad to a block size).

use crate::archive::{ArchiveError, Result};

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
/// Refuse to materialize more than this (mirrors the LZMA decoder cap).
const MAX_OUTPUT: usize = 4 << 30;

/// True if `data` starts with a bzip2 stream header (`BZh` + level digit).
pub fn is_bzip2(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..3] == b"BZh" && (b'1'..=b'9').contains(&data[3])
}

// ---------- bzip2 CRC-32 (MSB-first, poly 0x04C11DB7, init 0) ----------

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
            k += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = make_crc_table();

struct BzCrc(u32);
impl BzCrc {
    fn new() -> Self {
        Self(0xFFFF_FFFF)
    }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc = (crc << 8) ^ CRC_TABLE[(((crc >> 24) as u8) ^ b) as usize];
        }
        self.0 = crc;
    }
    fn finish(&self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

// ---------- MSB-first bit reader ----------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    /// Bits accumulated but not yet consumed, right-aligned.
    acc: u64,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            acc: 0,
            nbits: 0,
        }
    }

    fn bits(&mut self, n: u32) -> Result<u32> {
        while self.nbits < n {
            if self.pos >= self.data.len() {
                return Err(ArchiveError::Invalid("bzip2 stream truncated"));
            }
            self.acc = (self.acc << 8) | self.data[self.pos] as u64;
            self.pos += 1;
            self.nbits += 8;
        }
        self.nbits -= n;
        let v = (self.acc >> self.nbits) & ((1u64 << n) - 1);
        self.acc &= (1u64 << self.nbits) - 1;
        Ok(v as u32)
    }

    fn bit(&mut self) -> Result<u32> {
        self.bits(1)
    }

    /// Byte offset just past the last consumed bit, rounded up.
    fn byte_pos(&self) -> usize {
        self.pos - (self.nbits / 8) as usize
    }
}

// ---------- Huffman ----------

struct Huffman {
    /// Canonical decoding tables: for each code length, the first code
    /// value and the index of the first symbol with that length.
    min_len: u32,
    max_len: u32,
    counts: [u32; 21],
    first_code: [u32; 21],
    first_index: [u32; 21],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u32; 21];
        for &l in lengths {
            if l > 20 {
                return Err(ArchiveError::Invalid("bzip2 huffman code too long"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let min_len = (1..=20).find(|&l| counts[l] > 0).unwrap_or(0) as u32;
        let max_len = (1..=20).rev().find(|&l| counts[l] > 0).unwrap_or(0) as u32;
        if max_len == 0 {
            return Err(ArchiveError::Invalid("bzip2 empty huffman table"));
        }
        // Over-subscription check (Kraft), tolerating the incomplete codes
        // bzip2 legitimately emits (a group may not use every symbol).
        let mut left: i64 = 1;
        for len in 1..=20usize {
            left <<= 1;
            left -= counts[len] as i64;
            if left < 0 {
                return Err(ArchiveError::Invalid("bzip2 over-subscribed huffman code"));
            }
        }
        let mut first_code = [0u32; 21];
        let mut first_index = [0u32; 21];
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=20usize {
            first_code[len] = code;
            first_index[len] = index;
            index += counts[len];
            code = (code + counts[len]) << 1;
        }
        // Symbols sorted by (length, symbol) for canonical assignment.
        let mut symbols = Vec::with_capacity(lengths.len());
        for len in 1..=20u8 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l == len {
                    symbols.push(sym as u16);
                }
            }
        }
        Ok(Self {
            min_len,
            max_len,
            counts,
            first_code,
            first_index,
            symbols,
        })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16> {
        let mut code = br.bits(self.min_len)?;
        let mut len = self.min_len;
        loop {
            let count = self.counts[len as usize];
            if count > 0 && code >= self.first_code[len as usize] {
                let offset = code - self.first_code[len as usize];
                if offset < count {
                    return Ok(self.symbols[(self.first_index[len as usize] + offset) as usize]);
                }
            }
            if len >= self.max_len {
                return Err(ArchiveError::Invalid("bzip2 bad huffman code"));
            }
            code = (code << 1) | br.bit()?;
            len += 1;
        }
    }
}

// ---------- block decoding ----------

/// Decode one block, appending to `out`. Returns the block CRC.
fn decode_block(
    br: &mut BitReader,
    block_size: usize,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<u32> {
    let stored_crc = br.bits(32)?;
    if br.bit()? != 0 {
        return Err(ArchiveError::Unsupported("bzip2 randomised block"));
    }
    let orig_ptr = br.bits(24)? as usize;

    // Symbol map: 16 group bits, then 16 bits per used group.
    let mut used = [false; 256];
    let mut n_in_use = 0usize;
    let groups = br.bits(16)?;
    for g in 0..16 {
        if groups & (0x8000 >> g) != 0 {
            let bits = br.bits(16)?;
            for i in 0..16 {
                if bits & (0x8000 >> i) != 0 {
                    used[g * 16 + i] = true;
                    n_in_use += 1;
                }
            }
        }
    }
    if n_in_use == 0 {
        return Err(ArchiveError::Invalid("bzip2 block with no symbols"));
    }
    let alpha_size = n_in_use + 2;
    let eob = n_in_use + 1;

    let n_groups = br.bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err(ArchiveError::Invalid("bzip2 huffman group count"));
    }
    let n_selectors = br.bits(15)? as usize;
    if n_selectors == 0 {
        return Err(ArchiveError::Invalid("bzip2 selector count"));
    }
    // Selectors: unary-coded move-to-front indices into the group list.
    let mut selector_mtf: Vec<usize> = (0..n_groups).collect();
    let mut selectors = Vec::with_capacity(n_selectors);
    for _ in 0..n_selectors {
        let mut idx = 0usize;
        while br.bit()? != 0 {
            idx += 1;
            if idx >= n_groups {
                return Err(ArchiveError::Invalid("bzip2 selector out of range"));
            }
        }
        let group = selector_mtf[idx];
        selector_mtf.remove(idx);
        selector_mtf.insert(0, group);
        selectors.push(group);
    }

    // Huffman code lengths per group.
    let mut tables = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut lengths = vec![0u8; alpha_size];
        // One 5-bit starting length per group; each symbol's length is
        // delta-coded from the previous symbol's length.
        let mut cur = br.bits(5)? as i32;
        for len in lengths.iter_mut() {
            while br.bit()? != 0 {
                cur += if br.bit()? == 0 { 1 } else { -1 };
                if !(1..=20).contains(&cur) {
                    return Err(ArchiveError::Invalid("bzip2 huffman length"));
                }
            }
            if !(1..=20).contains(&cur) {
                return Err(ArchiveError::Invalid("bzip2 huffman length"));
            }
            *len = cur as u8;
        }
        tables.push(Huffman::new(&lengths)?);
    }

    // Decode symbols into the BWT buffer, expanding RUNA/RUNB zero runs.
    // `mtf` holds the byte values present, in move-to-front order.
    let mut mtf: Vec<u8> = (0..256).filter(|&i| used[i]).map(|i| i as u8).collect();
    let mut bwt: Vec<u8> = Vec::with_capacity(block_size.min(1 << 20));
    let mut selector_idx = 0usize;
    let mut group_left = 0usize;
    let mut table = &tables[selectors[0]];
    let mut run: usize = 0;
    let mut run_base: usize = 1;
    loop {
        if group_left == 0 {
            if selector_idx >= n_selectors {
                return Err(ArchiveError::Invalid("bzip2 ran out of selectors"));
            }
            table = &tables[selectors[selector_idx]];
            selector_idx += 1;
            group_left = 50;
        }
        group_left -= 1;
        let sym = table.decode(br)? as usize;
        if sym == eob {
            break;
        }
        if sym <= 1 {
            // RUNA (0) contributes 1*base, RUNB (1) contributes 2*base,
            // where base doubles per run symbol (bijective base-2).
            run += (sym + 1) * run_base;
            run_base <<= 1;
            if run > block_size {
                return Err(ArchiveError::Invalid("bzip2 run exceeds block size"));
            }
            continue;
        }
        if run > 0 {
            let byte = mtf[0];
            if bwt.len() + run > block_size {
                return Err(ArchiveError::Invalid("bzip2 block overflow"));
            }
            bwt.resize(bwt.len() + run, byte);
            run = 0;
            run_base = 1;
        }
        let idx = sym - 1;
        if idx >= mtf.len() {
            return Err(ArchiveError::Invalid("bzip2 symbol out of range"));
        }
        let byte = mtf[idx];
        mtf.remove(idx);
        mtf.insert(0, byte);
        if bwt.len() >= block_size {
            return Err(ArchiveError::Invalid("bzip2 block overflow"));
        }
        bwt.push(byte);
    }
    if run > 0 {
        let byte = mtf[0];
        if bwt.len() + run > block_size {
            return Err(ArchiveError::Invalid("bzip2 block overflow"));
        }
        bwt.resize(bwt.len() + run, byte);
    }

    let n = bwt.len();
    if n == 0 {
        if stored_crc != 0 {
            return Err(ArchiveError::CrcMismatch {
                expected: stored_crc,
                actual: 0,
            });
        }
        return Ok(stored_crc);
    }
    if orig_ptr >= n {
        return Err(ArchiveError::Invalid("bzip2 origin pointer out of range"));
    }

    // Inverse BWT: counting sort gives, for each position in the sorted
    // column, the position of the next character in the original string.
    let mut counts = [0u32; 256];
    for &b in &bwt {
        counts[b as usize] += 1;
    }
    let mut starts = [0u32; 256];
    let mut sum = 0u32;
    for i in 0..256 {
        starts[i] = sum;
        sum += counts[i];
    }
    let mut next = vec![0u32; n];
    let mut seen = [0u32; 256];
    for (i, &b) in bwt.iter().enumerate() {
        next[(starts[b as usize] + seen[b as usize]) as usize] = i as u32;
        seen[b as usize] += 1;
    }
    // Walk the chain from orig_ptr, applying the final RLE stage on the
    // fly: four identical bytes are followed by an extra-count byte.
    let start_len = out.len();
    let mut crc = BzCrc::new();
    let mut pos = orig_ptr;
    let mut remaining = n;
    let take = |pos: &mut usize, remaining: &mut usize| -> u8 {
        *pos = next[*pos] as usize;
        *remaining -= 1;
        bwt[*pos]
    };
    while remaining > 0 {
        let byte = take(&mut pos, &mut remaining);
        out.push(byte);
        let mut run_len = 1;
        while run_len < 4 && remaining > 0 {
            // Peek at the next byte without consuming it if it differs.
            let peek = bwt[next[pos] as usize];
            if peek != byte {
                break;
            }
            take(&mut pos, &mut remaining);
            out.push(byte);
            run_len += 1;
        }
        if run_len == 4 {
            if remaining == 0 {
                return Err(ArchiveError::Invalid("bzip2 truncated rle count"));
            }
            let extra = take(&mut pos, &mut remaining) as usize;
            if out.len() + extra > max_output {
                return Err(ArchiveError::Invalid("bzip2 output too large"));
            }
            out.resize(out.len() + extra, byte);
        }
        if out.len() > max_output {
            return Err(ArchiveError::Invalid("bzip2 output too large"));
        }
    }
    crc.update(&out[start_len..]);
    let actual = crc.finish();
    if actual != stored_crc {
        return Err(ArchiveError::CrcMismatch {
            expected: stored_crc,
            actual,
        });
    }
    Ok(stored_crc)
}

/// Decode one bzip2 stream starting at `data` (which must start with the
/// `BZh` header), appending to `out`. Returns bytes consumed, including
/// the end-of-stream magic and combined CRC, rounded up to a byte.
fn decode_stream(data: &[u8], out: &mut Vec<u8>, max_output: usize) -> Result<usize> {
    if !is_bzip2(data) {
        return Err(ArchiveError::Invalid("bzip2 header"));
    }
    let block_size = (data[3] - b'0') as usize * 100_000;
    let mut br = BitReader::new(&data[4..]);
    let mut combined_crc: u32 = 0;
    loop {
        let magic = ((br.bits(24)? as u64) << 24) | br.bits(24)? as u64;
        if magic == EOS_MAGIC {
            let stored = br.bits(32)?;
            if stored != combined_crc {
                return Err(ArchiveError::CrcMismatch {
                    expected: stored,
                    actual: combined_crc,
                });
            }
            return Ok(4 + br.byte_pos());
        }
        if magic != BLOCK_MAGIC {
            return Err(ArchiveError::Invalid("bzip2 block magic"));
        }
        let block_crc = decode_block(&mut br, block_size, out, max_output)?;
        combined_crc = ((combined_crc << 1) | (combined_crc >> 31)) ^ block_crc;
    }
}

/// Decode a complete bzip2 file, including concatenated streams.
/// Trailing zero padding is tolerated; other trailing bytes are an error.
pub fn decode_bzip2(data: &[u8]) -> Result<Vec<u8>> {
    decode_bzip2_capped(data, MAX_OUTPUT as u64)
}

/// [`decode_bzip2`] with the output cap enforced during
/// decoding, so callers with a smaller member/entry budget
/// never materialize the full multi-GiB default first.
pub fn decode_bzip2_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    if !is_bzip2(data) {
        return Err(ArchiveError::Invalid("bzip2 header"));
    }
    let max_output = usize::try_from(max_output.min(MAX_OUTPUT as u64)).unwrap_or(MAX_OUTPUT);
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data[pos..].iter().all(|&b| b == 0) {
            break; // zero padding
        }
        pos += decode_stream(&data[pos..], &mut out, max_output)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn lcg(n: usize) -> Vec<u8> {
        let mut x: u32 = 12345;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1103515245).wrapping_add(12345) & 0x7fff_ffff;
                (x >> 16) as u8
            })
            .collect()
    }

    fn text() -> Vec<u8> {
        let mut v = b"The quick brown fox jumps over the lazy dog. ".repeat(200);
        v.extend(b"Pack my box with five dozen liquor jugs!\n".repeat(50));
        v
    }

    fn big() -> Vec<u8> {
        (0..300_000usize)
            .map(|i| {
                if i % 7 == 0 {
                    65 + ((i / 4096) % 26) as u8
                } else {
                    ((i / 977 + (i % 251)) & 0xff) as u8
                }
            })
            .collect()
    }

    fn skew() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..200usize {
            v.resize(v.len() + 3000 / (i + 1) + 1, i as u8);
        }
        v
    }

    fn runs() -> Vec<u8> {
        let mut v = vec![b'A'; 10_000];
        v.resize(v.len() + 5_000, b'B');
        v.extend(b"AB".repeat(3000));
        v
    }

    #[test]
    fn crc_known_vector() {
        // bzip2's CRC of "123456789" (same polynomial as CRC-32/BZIP2 in
        // the CRC catalogue, check value 0xFC891918).
        let mut crc = BzCrc::new();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xFC89_1918);
    }

    #[test]
    fn python_fixtures() {
        // All fixtures produced by Python's bz2 module.
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_text.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_text1.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_rand.hex"))).unwrap(),
            lcg(5000)
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_big.hex"))).unwrap(),
            big()
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_skew.hex"))).unwrap(),
            skew()
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_small.hex"))).unwrap(),
            b"hello zstd/bzip2 world\n"
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_empty.hex"))).unwrap(),
            b""
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_runs.hex"))).unwrap(),
            runs()
        );
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_multi.hex"))).unwrap(),
            b"first stream\nsecond stream\n"
        );
        // 250 KB at level 1: multiple 100k blocks, combined CRC checked.
        assert_eq!(
            decode_bzip2(&fixture(include_str!("bzip2_fixture_multiblock.hex"))).unwrap(),
            b"multi-block bzip2 payload, block size one hundred k. ".repeat(5000)
        );
    }

    #[test]
    fn corrupt_inputs_error_not_panic() {
        let good = fixture(include_str!("bzip2_fixture_text.hex"));
        assert!(decode_bzip2(b"").is_err());
        assert!(decode_bzip2(b"BZh0").is_err());
        assert!(decode_bzip2(b"not bzip2 at all").is_err());
        for cut in [4, 10, 50, good.len() - 1] {
            assert!(decode_bzip2(&good[..cut]).is_err(), "truncated at {cut}");
        }
        // Flipping a payload byte must be caught (CRC or structure).
        let mut bad = good.clone();
        bad[40] ^= 0xFF;
        assert!(decode_bzip2(&bad).is_err());
        // Trailing garbage is an error, zero padding is not.
        let mut padded = good.clone();
        padded.extend([0u8; 16]);
        assert_eq!(decode_bzip2(&padded).unwrap(), text());
        let mut garbage = good;
        garbage.extend(b"junk");
        assert!(decode_bzip2(&garbage).is_err());
        // Deterministic mutations never panic.
        let base = fixture(include_str!("bzip2_fixture_skew.hex"));
        let mut state = 0x1234_5678u32;
        for _ in 0..2000 {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            let mut m = base.clone();
            let i = (state >> 8) as usize % m.len();
            m[i] ^= (state >> 24) as u8 | 1;
            let _ = decode_bzip2(&m);
        }
    }

    #[test]
    fn chief1011_bzip2_capped() {
        let data = fixture(include_str!("bzip2_fixture_text.hex"));
        assert!(decode_bzip2_capped(&data, 16).is_err());
        assert_eq!(decode_bzip2_capped(&data, 1 << 20).unwrap(), text());
    }
}
