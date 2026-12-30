//! Zstandard (zstd) decoder, std only. No encoder.
//!
//! Implemented from RFC 8878:
//! - Frames: magic, frame header (window descriptor, dictionary ID,
//!   frame content size, content checksum flag), concatenated frames,
//!   skippable frames
//! - Blocks: raw, RLE, and compressed (literals section + sequences
//!   section), block maximum size enforcement
//! - Literals: raw, RLE, Huffman-compressed (1 or 4 streams, jump
//!   table), treeless (reusing the previous block's Huffman tree);
//!   Huffman tree descriptions with weights sent directly (4-bit) or
//!   FSE-compressed with two interleaved states
//! - Sequences: predefined / RLE / FSE-compressed / repeat distribution
//!   modes for literal-length, offset, and match-length codes, repeat
//!   offsets with the literals-length-zero shift rule
//! - FSE (tANS) table descriptions and decoding, Huffman prefix codes
//!   up to 11 bits, xxHash-64 content checksum verification
//!
//! Not supported, reported as [`ArchiveError::Unsupported`]: frames
//! requiring a dictionary (nonzero dictionary ID). Window sizes are not
//! allocated up front; output is capped at 4 GiB like the other decoders.

use crate::archive::{ArchiveError, Result};

const MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MIN: u32 = 0x184D_2A50;
const SKIPPABLE_MAX: u32 = 0x184D_2A5F;
const MAX_OUTPUT: usize = 4 << 30;
const BLOCK_MAX_CAP: usize = 128 * 1024;

/// True if `data` starts with a zstd frame or skippable-frame magic.
pub fn is_zstd(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    magic == MAGIC || (SKIPPABLE_MIN..=SKIPPABLE_MAX).contains(&magic)
}

fn invalid(msg: &'static str) -> ArchiveError {
    ArchiveError::Invalid(msg)
}

// ---------- xxHash-64 (for the content checksum) ----------

fn xxh64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    fn round(acc: u64, input: u64) -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    }
    fn merge(acc: u64, val: u64) -> u64 {
        let val = round(0, val);
        (acc ^ val).wrapping_mul(P1).wrapping_add(P4)
    }
    let len = data.len();
    let mut pos = 0usize;
    let mut hash: u64;
    if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while pos + 32 <= len {
            let lane =
                |i: usize| u64::from_le_bytes(data[pos + i..pos + i + 8].try_into().unwrap());
            v1 = round(v1, lane(0));
            v2 = round(v2, lane(8));
            v3 = round(v3, lane(16));
            v4 = round(v4, lane(24));
            pos += 32;
        }
        hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        hash = merge(hash, v1);
        hash = merge(hash, v2);
        hash = merge(hash, v3);
        hash = merge(hash, v4);
    } else {
        hash = seed.wrapping_add(P5);
    }
    hash = hash.wrapping_add(len as u64);
    while pos + 8 <= len {
        let k = round(
            0,
            u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()),
        );
        hash ^= k;
        hash = hash.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        pos += 8;
    }
    if pos + 4 <= len {
        hash ^=
            (u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as u64).wrapping_mul(P1);
        hash = hash.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        pos += 4;
    }
    while pos < len {
        hash ^= (data[pos] as u64).wrapping_mul(P5);
        hash = hash.rotate_left(11).wrapping_mul(P1);
        pos += 1;
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 32;
    hash
}

// ---------- bit readers ----------

/// Forward LSB-first reader, used for FSE table descriptions.
struct FwdBits<'a> {
    data: &'a [u8],
    bitpos: usize,
}

impl<'a> FwdBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bitpos: 0 }
    }
    fn read(&mut self, n: u32) -> Result<u32> {
        if self.bitpos + n as usize > self.data.len() * 8 {
            return Err(invalid("zstd fse table truncated"));
        }
        let mut v = 0u32;
        for i in 0..n {
            let p = self.bitpos + i as usize;
            if self.data[p / 8] >> (p % 8) & 1 != 0 {
                v |= 1 << i;
            }
        }
        self.bitpos += n as usize;
        Ok(v)
    }
    fn byte_pos(&self) -> usize {
        self.bitpos.div_ceil(8)
    }
}

/// Reverse reader for FSE/Huffman bitstreams. The stream's last byte
/// carries a padding flag: its highest set bit marks the end of the
/// useful bits. `pos` is the number of useful bits remaining; reading
/// `n` bits extracts the little-endian value stored in the top `n` of
/// those bits (the order the encoder wrote them).
struct RevBits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> RevBits<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let last = *data.last().ok_or(invalid("zstd empty bitstream"))?;
        if last == 0 {
            return Err(invalid("zstd bitstream missing end mark"));
        }
        let flag_bit = 7 - last.leading_zeros() as usize;
        Ok(Self {
            data,
            pos: (data.len() - 1) * 8 + flag_bit,
        })
    }

    fn bit_at(&self, p: usize) -> u32 {
        (self.data[p / 8] >> (p % 8) & 1) as u32
    }

    /// Read `n` bits as a little-endian value. Reading past the start
    /// yields zero bits for the missing part and reports overflow,
    /// matching the FSE weights termination rule; callers that must not
    /// overflow check the flag.
    fn read(&mut self, n: u32) -> (u32, bool) {
        let n = n as usize;
        let overflow = n > self.pos;
        let start = self.pos.saturating_sub(n);
        let mut v = 0u32;
        for i in 0..n {
            let p = start + i;
            if p < self.pos && self.bit_at(p) != 0 {
                v |= 1 << i;
            }
        }
        self.pos = start;
        (v, overflow)
    }

    fn read_exact(&mut self, n: u32) -> Result<u32> {
        let (v, overflow) = self.read(n);
        if overflow {
            return Err(invalid("zstd bitstream overrun"));
        }
        Ok(v)
    }

    /// Peek the next `n` bits with the first-read bit most significant
    /// (Huffman code order), zero-padding past the stream start.
    fn peek_msb(&self, n: u32) -> u32 {
        let mut v = 0u32;
        for i in 0..n as usize {
            v <<= 1;
            if i < self.pos {
                v |= self.bit_at(self.pos - 1 - i);
            }
        }
        v
    }
}

// ---------- FSE ----------

#[derive(Clone)]
struct FseCell {
    symbol: u16,
    num_bits: u32,
    baseline: u32,
}

#[derive(Clone)]
struct FseTable {
    accuracy_log: u32,
    cells: Vec<FseCell>,
}

impl FseTable {
    /// Build a decoding table from normalized counts (sum of absolute
    /// values must be `1 << accuracy_log`; -1 means "less than 1").
    fn from_counts(counts: &[i16], accuracy_log: u32) -> Result<Self> {
        let table_size = 1usize << accuracy_log;
        let total: i32 = counts.iter().map(|&c| (c as i32).abs()).sum();
        if total != table_size as i32 {
            return Err(invalid("zstd fse counts do not sum to table size"));
        }
        // Assign symbols to cells: -1 counts take cells from the end,
        // the rest are spread by the step rule.
        let mut cell_symbol: Vec<Option<u16>> = vec![None; table_size];
        let mut high = table_size;
        for (sym, &c) in counts.iter().enumerate() {
            if c == -1 {
                high -= 1;
                cell_symbol[high] = Some(sym as u16);
            }
        }
        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mask = table_size - 1;
        let mut pos = 0usize;
        for (sym, &c) in counts.iter().enumerate() {
            if c > 0 {
                for _ in 0..c {
                    while cell_symbol[pos].is_some() {
                        pos = (pos + step) & mask;
                    }
                    cell_symbol[pos] = Some(sym as u16);
                    pos = (pos + step) & mask;
                }
            }
        }
        // Per symbol, states in natural order get num_bits/baseline:
        // the lowest states read one extra bit.
        if cell_symbol.iter().any(|s| s.is_none()) {
            return Err(invalid("zstd fse table has unassigned cells"));
        }
        let mut cells: Vec<FseCell> = cell_symbol
            .iter()
            .map(|s| FseCell {
                symbol: s.unwrap_or(0),
                num_bits: 0,
                baseline: 0,
            })
            .collect();
        for (sym, &c) in counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            let count = c.unsigned_abs() as usize;
            let states: Vec<usize> = (0..table_size)
                .filter(|&i| cell_symbol[i] == Some(sym as u16))
                .collect();
            debug_assert_eq!(states.len(), count);
            // min_bits = accuracy_log - ceil(log2(count))
            let ceil_log2 = if count <= 1 {
                0
            } else {
                32 - (count as u32 - 1).leading_zeros()
            };
            let min_bits = accuracy_log - ceil_log2;
            let num_max = (1usize << ceil_log2) - count;
            for (i, &state) in states.iter().enumerate() {
                if i < num_max {
                    cells[state].num_bits = min_bits + 1;
                    cells[state].baseline =
                        (((count - num_max) << min_bits) + (i << (min_bits + 1))) as u32;
                } else {
                    cells[state].num_bits = min_bits;
                    cells[state].baseline = ((i - num_max) << min_bits) as u32;
                }
            }
        }
        Ok(Self {
            accuracy_log,
            cells,
        })
    }

    /// Parse an FSE table description from the front of `data`.
    /// Returns the table and bytes consumed.
    fn parse(data: &[u8], max_symbol: u16, max_accuracy_log: u32) -> Result<(Self, usize)> {
        let mut br = FwdBits::new(data);
        let accuracy_log = br.read(4)? + 5;
        if accuracy_log > max_accuracy_log {
            return Err(invalid("zstd fse accuracy log too large"));
        }
        let mut remaining: i32 = (1 << accuracy_log) + 1;
        let mut threshold: i32 = 1 << accuracy_log;
        let mut nb_bits: u32 = accuracy_log + 1;
        let mut counts: Vec<i16> = Vec::new();
        while remaining > 1 {
            if counts.len() > max_symbol as usize {
                return Err(invalid("zstd fse too many symbols"));
            }
            while threshold > remaining {
                threshold >>= 1;
                nb_bits -= 1;
            }
            // Value in [0, remaining]; small values use one fewer bit.
            let max_short = 2 * threshold - 1 - remaining;
            let low = br.read(nb_bits - 1)? as i32;
            let value = if low < max_short {
                low
            } else {
                let high_bit = br.read(1)? as i32;
                let y = low | (high_bit << (nb_bits - 1));
                if y >= threshold {
                    y - max_short
                } else {
                    y
                }
            };
            let count = value - 1;
            remaining -= count.abs();
            if remaining < 1 {
                return Err(invalid("zstd fse counts exceed table size"));
            }
            counts.push(count as i16);
            if count == 0 {
                // 2-bit repeat flags for following zero counts.
                loop {
                    let repeat = br.read(2)? as usize;
                    for _ in 0..repeat {
                        counts.push(0);
                        if counts.len() > max_symbol as usize + 1 {
                            return Err(invalid("zstd fse too many symbols"));
                        }
                    }
                    if repeat < 3 {
                        break;
                    }
                }
            }
        }
        if counts.iter().filter(|&&c| c != 0).count() < 2 {
            return Err(invalid("zstd fse table with fewer than two symbols"));
        }
        let table = Self::from_counts(&counts, accuracy_log)?;
        Ok((table, br.byte_pos()))
    }
}

/// A sequence-code distribution: an FSE table or a single repeated symbol.
#[derive(Clone)]
enum SeqTable {
    Fse(FseTable),
    Rle(u16),
}

impl SeqTable {
    fn accuracy_log(&self) -> u32 {
        match self {
            SeqTable::Fse(t) => t.accuracy_log,
            SeqTable::Rle(_) => 0,
        }
    }
}

struct SeqState {
    state: usize,
}

impl SeqState {
    fn symbol(&self, table: &SeqTable) -> u16 {
        match table {
            SeqTable::Fse(t) => t.cells[self.state].symbol,
            SeqTable::Rle(s) => *s,
        }
    }
    fn update(&mut self, table: &SeqTable, br: &mut RevBits) -> Result<()> {
        if let SeqTable::Fse(t) = table {
            let cell = &t.cells[self.state];
            let v = br.read_exact(cell.num_bits)?;
            self.state = (cell.baseline + v) as usize;
        }
        Ok(())
    }
}

// ---------- Huffman ----------

#[derive(Clone)]
struct HuffmanTable {
    max_bits: u32,
    /// Lookup by top `max_bits` bits: (symbol, code length).
    lookup: Vec<(u8, u8)>,
}

impl HuffmanTable {
    fn from_weights(weights: &[u8]) -> Result<Self> {
        // Deduce the last symbol's weight by completing the sum of
        // 2^(weight-1) to the next power of two.
        let sum: u32 = weights
            .iter()
            .filter(|&&w| w > 0)
            .map(|&w| 1u32 << (w - 1))
            .sum();
        if sum == 0 {
            return Err(invalid("zstd huffman tree with no symbols"));
        }
        let total = sum.next_power_of_two();
        let total = if total == sum { total * 2 } else { total };
        let max_bits = total.trailing_zeros();
        if max_bits > 11 {
            return Err(invalid("zstd huffman code too long"));
        }
        let last_contrib = total - sum;
        if !last_contrib.is_power_of_two() {
            return Err(invalid("zstd huffman weights do not complete"));
        }
        let last_weight = (last_contrib.trailing_zeros() + 1) as u8;
        let mut all_weights: Vec<u8> = weights.to_vec();
        all_weights.push(last_weight);
        if all_weights.len() > 256 {
            return Err(invalid("zstd huffman too many symbols"));
        }
        // Code lengths and canonical codes: within a length, natural
        // symbol order; shorter codes are the high values.
        let mut lengths = [0u32; 256];
        let mut counts = [0u32; 12];
        for (sym, &w) in all_weights.iter().enumerate() {
            if w > 0 {
                if w as u32 > max_bits {
                    return Err(invalid("zstd huffman weight exceeds tree depth"));
                }
                lengths[sym] = max_bits + 1 - w as u32;
                counts[lengths[sym] as usize] += 1;
            }
        }
        let mut first_code = [0u32; 12];
        for len in (1..max_bits as usize).rev() {
            first_code[len] = (first_code[len + 1] + counts[len + 1]) >> 1;
        }
        let mut next_code = first_code;
        let mut lookup = vec![(0u8, 0u8); 1usize << max_bits];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let code = next_code[len as usize];
                next_code[len as usize] += 1;
                let shift = max_bits - len;
                let start = (code << shift) as usize;
                for entry in &mut lookup[start..start + (1usize << shift)] {
                    *entry = (sym as u8, len as u8);
                }
            }
        }
        Ok(Self { max_bits, lookup })
    }

    /// Parse a Huffman tree description; returns table + bytes consumed.
    fn parse(data: &[u8]) -> Result<(Self, usize)> {
        let header = *data.first().ok_or(invalid("zstd huffman header missing"))?;
        let weights: Vec<u8>;
        let consumed: usize;
        if header >= 128 {
            let n = (header - 127) as usize;
            let bytes = n.div_ceil(2);
            if data.len() < 1 + bytes {
                return Err(invalid("zstd huffman weights truncated"));
            }
            let mut w = Vec::with_capacity(n);
            for i in 0..n {
                let byte = data[1 + i / 2];
                w.push(if i % 2 == 0 { byte >> 4 } else { byte & 0x0F });
            }
            weights = w;
            consumed = 1 + bytes;
        } else {
            let stream_len = header as usize;
            if data.len() < 1 + stream_len {
                return Err(invalid("zstd huffman weights truncated"));
            }
            let stream = &data[1..1 + stream_len];
            // FSE table description, then a two-state FSE bitstream.
            let (table, table_bytes) = FseTable::parse(stream, 11, 6)?;
            if table_bytes > stream_len {
                return Err(invalid("zstd huffman weights table overrun"));
            }
            let mut br = RevBits::new(&stream[table_bytes..])?;
            let mut state1 = br.read_exact(table.accuracy_log)? as usize;
            let mut state2 = br.read_exact(table.accuracy_log)? as usize;
            let mut w: Vec<u8> = Vec::new();
            loop {
                if w.len() > 255 {
                    return Err(invalid("zstd huffman too many weights"));
                }
                w.push(table.cells[state1].symbol as u8);
                let cell = &table.cells[state1];
                let (v, overflow) = br.read(cell.num_bits);
                state1 = (cell.baseline + v) as usize;
                if overflow {
                    w.push(table.cells[state2].symbol as u8);
                    break;
                }
                if w.len() > 255 {
                    return Err(invalid("zstd huffman too many weights"));
                }
                w.push(table.cells[state2].symbol as u8);
                let cell = &table.cells[state2];
                let (v, overflow) = br.read(cell.num_bits);
                state2 = (cell.baseline + v) as usize;
                if overflow {
                    w.push(table.cells[state1].symbol as u8);
                    break;
                }
            }
            weights = w;
            consumed = 1 + stream_len;
        }
        Ok((Self::from_weights(&weights)?, consumed))
    }

    fn decode_stream(&self, data: &[u8], regen_size: usize, out: &mut Vec<u8>) -> Result<()> {
        if regen_size == 0 {
            return Ok(());
        }
        let mut br = RevBits::new(data)?;
        for _ in 0..regen_size {
            let peek = br.peek_msb(self.max_bits) as usize;
            let (symbol, len) = self.lookup[peek];
            if len == 0 || len as usize > br.pos {
                return Err(invalid("zstd huffman stream corrupt"));
            }
            br.pos -= len as usize;
            out.push(symbol);
        }
        if br.pos != 0 {
            return Err(invalid("zstd huffman stream not fully consumed"));
        }
        Ok(())
    }
}

// ---------- literals section ----------

struct FrameState {
    window_size: u64,
    block_max: usize,
    huffman: Option<HuffmanTable>,
    ll_table: Option<SeqTable>,
    of_table: Option<SeqTable>,
    ml_table: Option<SeqTable>,
    repeat_offsets: [u64; 3],
}

/// Decode the literals section at the front of `block`.
/// Returns (literals, bytes consumed from block).
fn decode_literals(block: &[u8], state: &mut FrameState) -> Result<(Vec<u8>, usize)> {
    let first = *block
        .first()
        .ok_or(invalid("zstd literals header missing"))?;
    let block_type = first & 3;
    let size_format = (first >> 2) & 3;
    let le = |bytes: &[u8]| -> u64 {
        bytes
            .iter()
            .enumerate()
            .map(|(i, &b)| (b as u64) << (8 * i))
            .sum()
    };
    match block_type {
        0 | 1 => {
            // Raw or RLE literals.
            let (regen, header_len) = match size_format {
                0 | 2 => ((first >> 3) as usize, 1),
                1 => {
                    if block.len() < 2 {
                        return Err(invalid("zstd literals header truncated"));
                    }
                    (((first >> 4) as usize) | ((block[1] as usize) << 4), 2)
                }
                _ => {
                    if block.len() < 3 {
                        return Err(invalid("zstd literals header truncated"));
                    }
                    (
                        ((first >> 4) as usize)
                            | ((block[1] as usize) << 4)
                            | ((block[2] as usize) << 12),
                        3,
                    )
                }
            };
            if regen > state.block_max {
                return Err(invalid("zstd literals exceed block maximum"));
            }
            if block_type == 0 {
                if block.len() < header_len + regen {
                    return Err(invalid("zstd raw literals truncated"));
                }
                Ok((
                    block[header_len..header_len + regen].to_vec(),
                    header_len + regen,
                ))
            } else {
                if block.len() < header_len + 1 {
                    return Err(invalid("zstd rle literals truncated"));
                }
                Ok((vec![block[header_len]; regen], header_len + 1))
            }
        }
        _ => {
            // Compressed or treeless Huffman literals.
            let (header_len, size_bits, streams) = match size_format {
                0 => (3, 10, 1),
                1 => (3, 10, 4),
                2 => (4, 14, 4),
                _ => (5, 18, 4),
            };
            if block.len() < header_len {
                return Err(invalid("zstd literals header truncated"));
            }
            let v = le(&block[..header_len]);
            let mask = (1u64 << size_bits) - 1;
            let regen = ((v >> 4) & mask) as usize;
            let compressed = ((v >> (4 + size_bits)) & mask) as usize;
            if regen > state.block_max {
                return Err(invalid("zstd literals exceed block maximum"));
            }
            if block.len() < header_len + compressed {
                return Err(invalid("zstd literals section truncated"));
            }
            let content = &block[header_len..header_len + compressed];
            let (table, streams_data) = if block_type == 2 {
                let (table, tree_len) = HuffmanTable::parse(content)?;
                if tree_len > compressed {
                    return Err(invalid("zstd huffman tree overrun"));
                }
                state.huffman = Some(table.clone());
                (table, &content[tree_len..])
            } else {
                let table = state
                    .huffman
                    .clone()
                    .ok_or(invalid("zstd treeless literals without a tree"))?;
                (table, content)
            };
            let mut literals = Vec::with_capacity(regen);
            if streams == 1 {
                table.decode_stream(streams_data, regen, &mut literals)?;
            } else {
                if streams_data.len() < 6 {
                    return Err(invalid("zstd literals jump table truncated"));
                }
                let s1 = u16::from_le_bytes([streams_data[0], streams_data[1]]) as usize;
                let s2 = u16::from_le_bytes([streams_data[2], streams_data[3]]) as usize;
                let s3 = u16::from_le_bytes([streams_data[4], streams_data[5]]) as usize;
                let total = streams_data.len() - 6;
                if s1 + s2 + s3 > total {
                    return Err(invalid("zstd literals stream sizes overrun"));
                }
                let s4 = total - s1 - s2 - s3;
                let sizes = [s1, s2, s3, s4];
                let per_stream = regen.div_ceil(4);
                let mut offset = 6;
                for (i, &size) in sizes.iter().enumerate() {
                    let stream_regen = if i < 3 {
                        per_stream
                    } else {
                        regen - 3 * per_stream
                    };
                    table.decode_stream(
                        &streams_data[offset..offset + size],
                        stream_regen,
                        &mut literals,
                    )?;
                    offset += size;
                }
            }
            if literals.len() != regen {
                return Err(invalid("zstd literals size mismatch"));
            }
            Ok((literals, header_len + compressed))
        }
    }
}

// ---------- sequences section ----------

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u32; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const LL_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

fn predefined_ll() -> SeqTable {
    SeqTable::Fse(FseTable::from_counts(&LL_DEFAULT, 6).expect("default ll distribution"))
}
fn predefined_ml() -> SeqTable {
    SeqTable::Fse(FseTable::from_counts(&ML_DEFAULT, 6).expect("default ml distribution"))
}
fn predefined_of() -> SeqTable {
    SeqTable::Fse(FseTable::from_counts(&OF_DEFAULT, 5).expect("default of distribution"))
}

/// Resolve one symbol type's table from its compression mode, consuming
/// any table description from `data`. Returns (table, bytes consumed).
fn seq_table(
    mode: u8,
    data: &[u8],
    max_symbol: u16,
    max_accuracy_log: u32,
    predefined: fn() -> SeqTable,
    previous: &Option<SeqTable>,
) -> Result<(SeqTable, usize)> {
    match mode {
        0 => Ok((predefined(), 0)),
        1 => {
            let symbol = *data.first().ok_or(invalid("zstd rle symbol missing"))? as u16;
            if symbol > max_symbol {
                return Err(invalid("zstd sequence code out of range"));
            }
            Ok((SeqTable::Rle(symbol), 1))
        }
        2 => {
            let (table, consumed) = FseTable::parse(data, max_symbol, max_accuracy_log)?;
            Ok((SeqTable::Fse(table), consumed))
        }
        _ => {
            let table = previous
                .clone()
                .ok_or(invalid("zstd repeat mode without previous table"))?;
            Ok((table, 0))
        }
    }
}

/// Execute a compressed block: literals + sequences appended to `out`
/// (frame-relative positions start at `frame_start`).
fn decode_compressed_block(
    block: &[u8],
    state: &mut FrameState,
    out: &mut Vec<u8>,
    frame_start: usize,
    max_output: usize,
) -> Result<()> {
    let block_start_len = out.len();
    let (literals, literals_len) = decode_literals(block, state)?;
    let section = &block[literals_len..];
    let byte0 = *section
        .first()
        .ok_or(invalid("zstd sequences header missing"))?;
    let (n_sequences, header_len) = if byte0 == 0 {
        (0usize, 1usize)
    } else if byte0 < 128 {
        (byte0 as usize, 1)
    } else if byte0 < 255 {
        if section.len() < 2 {
            return Err(invalid("zstd sequences header truncated"));
        }
        ((((byte0 - 128) as usize) << 8) + section[1] as usize, 2)
    } else {
        if section.len() < 3 {
            return Err(invalid("zstd sequences header truncated"));
        }
        (
            section[1] as usize + ((section[2] as usize) << 8) + 0x7F00,
            3,
        )
    };
    if n_sequences == 0 {
        if section.len() != 1 {
            return Err(invalid("zstd trailing bytes in sequences section"));
        }
        out.extend_from_slice(&literals);
        return check_block_size(out.len() - block_start_len, state);
    }
    if section.len() < header_len + 1 {
        return Err(invalid("zstd sequences modes missing"));
    }
    let modes = section[header_len];
    if modes & 3 != 0 {
        return Err(invalid("zstd sequences reserved bits set"));
    }
    let mut pos = header_len + 1;
    let (ll_table, used) = seq_table(
        modes >> 6,
        &section[pos..],
        35,
        9,
        predefined_ll,
        &state.ll_table,
    )?;
    pos += used;
    let (of_table, used) = seq_table(
        (modes >> 4) & 3,
        &section[pos..],
        31,
        8,
        predefined_of,
        &state.of_table,
    )?;
    pos += used;
    let (ml_table, used) = seq_table(
        (modes >> 2) & 3,
        &section[pos..],
        52,
        9,
        predefined_ml,
        &state.ml_table,
    )?;
    pos += used;
    // Tables become the repeat-mode tables for the next block (repeat
    // mode itself leaves them unchanged, which storing the same table
    // back also achieves).
    state.ll_table = Some(ll_table.clone());
    state.of_table = Some(of_table.clone());
    state.ml_table = Some(ml_table.clone());

    let mut br = RevBits::new(&section[pos..])?;
    let mut ll_state = SeqState {
        state: br.read_exact(ll_table.accuracy_log())? as usize,
    };
    let mut of_state = SeqState {
        state: br.read_exact(of_table.accuracy_log())? as usize,
    };
    let mut ml_state = SeqState {
        state: br.read_exact(ml_table.accuracy_log())? as usize,
    };

    let mut lit_pos = 0usize;
    for i in 0..n_sequences {
        let ll_code = ll_state.symbol(&ll_table) as usize;
        let of_code = of_state.symbol(&of_table) as u32;
        let ml_code = ml_state.symbol(&ml_table) as usize;
        if ll_code > 35 || ml_code > 52 || of_code > 31 {
            return Err(invalid("zstd sequence code out of range"));
        }
        // Extra bits are read offset, then match length, then literals.
        let offset_value = (1u64 << of_code) + br.read_exact(of_code)? as u64;
        let match_length = ML_BASE[ml_code] as usize + br.read_exact(ML_BITS[ml_code])? as usize;
        let literals_length = LL_BASE[ll_code] as usize + br.read_exact(LL_BITS[ll_code])? as usize;

        if lit_pos + literals_length > literals.len() {
            return Err(invalid("zstd sequence literals overrun"));
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + literals_length]);
        lit_pos += literals_length;

        // Resolve the offset, applying repeat-offset rules.
        let reps = &mut state.repeat_offsets;
        let offset: u64 = if offset_value > 3 {
            let offset = offset_value - 3;
            reps[2] = reps[1];
            reps[1] = reps[0];
            reps[0] = offset;
            offset
        } else if literals_length == 0 {
            match offset_value {
                1 => {
                    let offset = reps[1];
                    reps[1] = reps[0];
                    reps[0] = offset;
                    offset
                }
                2 => {
                    let offset = reps[2];
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = offset;
                    offset
                }
                _ => {
                    // offset_value == 3, literals_length == 0: new offset.
                    let offset = reps[0]
                        .checked_sub(1)
                        .filter(|&o| o > 0)
                        .ok_or(invalid("zstd repeat offset underflow"))?;
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = offset;
                    offset
                }
            }
        } else {
            match offset_value {
                1 => reps[0],
                2 => {
                    let offset = reps[1];
                    reps[1] = reps[0];
                    reps[0] = offset;
                    offset
                }
                _ => {
                    let offset = reps[2];
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = offset;
                    offset
                }
            }
        };
        if offset == 0 || offset > state.window_size {
            return Err(invalid("zstd offset beyond window"));
        }
        let offset = offset as usize;
        if offset > out.len() - frame_start {
            return Err(invalid("zstd offset beyond decoded data"));
        }
        if out.len() + match_length > max_output {
            return Err(invalid("zstd output too large"));
        }
        // Byte-by-byte copy handles overlapping matches.
        let mut src = out.len() - offset;
        for _ in 0..match_length {
            let b = out[src];
            out.push(b);
            src += 1;
        }
        if out.len() - block_start_len > state.block_max {
            return Err(invalid("zstd block exceeds maximum size"));
        }

        if i + 1 < n_sequences {
            ll_state.update(&ll_table, &mut br)?;
            ml_state.update(&ml_table, &mut br)?;
            of_state.update(&of_table, &mut br)?;
        }
    }
    if br.pos != 0 {
        return Err(invalid("zstd sequences bitstream not fully consumed"));
    }
    out.extend_from_slice(&literals[lit_pos..]);
    check_block_size(out.len() - block_start_len, state)
}

fn check_block_size(size: usize, state: &FrameState) -> Result<()> {
    if size > state.block_max {
        return Err(invalid("zstd block exceeds maximum size"));
    }
    Ok(())
}

// ---------- frames ----------

fn decode_frame(data: &[u8], out: &mut Vec<u8>, max_output: usize) -> Result<usize> {
    // Caller verified the magic.
    let mut pos = 4usize;
    let descriptor = *data
        .get(pos)
        .ok_or(invalid("zstd frame header truncated"))?;
    pos += 1;
    if descriptor & 0x08 != 0 {
        return Err(invalid("zstd reserved frame header bit set"));
    }
    let fcs_flag = descriptor >> 6;
    let single_segment = descriptor & 0x20 != 0;
    let checksum_flag = descriptor & 0x04 != 0;
    let dict_flag = descriptor & 0x03;

    let mut window_size: u64 = 0;
    if !single_segment {
        let wd = *data
            .get(pos)
            .ok_or(invalid("zstd window descriptor missing"))?;
        pos += 1;
        let window_log = 10 + (wd >> 3) as u32;
        let window_base = 1u64 << window_log;
        window_size = window_base + (window_base / 8) * (wd & 7) as u64;
    }
    let dict_size = [0usize, 1, 2, 4][dict_flag as usize];
    if data.len() < pos + dict_size {
        return Err(invalid("zstd dictionary id truncated"));
    }
    let dict_id: u64 = data[pos..pos + dict_size]
        .iter()
        .enumerate()
        .map(|(i, &b)| (b as u64) << (8 * i))
        .sum();
    pos += dict_size;
    if dict_id != 0 {
        return Err(ArchiveError::Unsupported("zstd dictionary frame"));
    }
    let fcs_size = match fcs_flag {
        0 => {
            if single_segment {
                1
            } else {
                0
            }
        }
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if data.len() < pos + fcs_size {
        return Err(invalid("zstd frame content size truncated"));
    }
    let content_size: Option<u64> = if fcs_size == 0 {
        None
    } else {
        let mut v: u64 = data[pos..pos + fcs_size]
            .iter()
            .enumerate()
            .map(|(i, &b)| (b as u64) << (8 * i))
            .sum();
        if fcs_size == 2 {
            v += 256;
        }
        Some(v)
    };
    pos += fcs_size;
    if single_segment {
        window_size = content_size.unwrap_or(0);
    }
    if let Some(size) = content_size {
        if size > max_output.saturating_sub(out.len()) as u64 {
            return Err(invalid("zstd content too large"));
        }
    }

    let frame_start = out.len();
    let mut state = FrameState {
        window_size,
        block_max: (window_size.min(BLOCK_MAX_CAP as u64)) as usize,
        huffman: None,
        ll_table: None,
        of_table: None,
        ml_table: None,
        repeat_offsets: [1, 4, 8],
    };
    // A zero window (empty single-segment frame) still allows an empty
    // block; block_max of 0 enforces that.
    loop {
        if data.len() < pos + 3 {
            return Err(invalid("zstd block header truncated"));
        }
        let header =
            data[pos] as u32 | ((data[pos + 1] as u32) << 8) | ((data[pos + 2] as u32) << 16);
        pos += 3;
        let last = header & 1 != 0;
        let block_type = (header >> 1) & 3;
        let block_size = (header >> 3) as usize;
        match block_type {
            0 => {
                // Raw block.
                if block_size > state.block_max {
                    return Err(invalid("zstd block exceeds maximum size"));
                }
                if data.len() < pos + block_size {
                    return Err(invalid("zstd raw block truncated"));
                }
                out.extend_from_slice(&data[pos..pos + block_size]);
                pos += block_size;
            }
            1 => {
                // RLE block: one byte repeated block_size times.
                if block_size > state.block_max {
                    return Err(invalid("zstd block exceeds maximum size"));
                }
                let byte = *data.get(pos).ok_or(invalid("zstd rle block truncated"))?;
                pos += 1;
                out.resize(out.len() + block_size, byte);
            }
            2 => {
                if data.len() < pos + block_size {
                    return Err(invalid("zstd compressed block truncated"));
                }
                decode_compressed_block(
                    &data[pos..pos + block_size],
                    &mut state,
                    out,
                    frame_start,
                    max_output,
                )?;
                pos += block_size;
            }
            _ => return Err(invalid("zstd reserved block type")),
        }
        if out.len() > max_output {
            return Err(invalid("zstd output too large"));
        }
        if last {
            break;
        }
    }
    if let Some(size) = content_size {
        if (out.len() - frame_start) as u64 != size {
            return Err(invalid("zstd content size mismatch"));
        }
    }
    if checksum_flag {
        if data.len() < pos + 4 {
            return Err(invalid("zstd content checksum truncated"));
        }
        let stored = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let actual = (xxh64(&out[frame_start..], 0) & 0xFFFF_FFFF) as u32;
        if stored != actual {
            return Err(ArchiveError::CrcMismatch {
                expected: stored,
                actual,
            });
        }
    }
    Ok(pos)
}

/// Decode a complete zstd stream, including concatenated and skippable
/// frames. Trailing garbage is an error.
pub fn decode_zstd(data: &[u8]) -> Result<Vec<u8>> {
    decode_zstd_capped(data, MAX_OUTPUT as u64)
}

/// [`decode_zstd`] with the cumulative output cap enforced
/// during decoding (declared frame sizes past the remaining
/// cap refuse before their blocks decode).
pub fn decode_zstd_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(invalid("zstd empty input"));
    }
    let max_output = usize::try_from(max_output.min(MAX_OUTPUT as u64)).unwrap_or(MAX_OUTPUT);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if data.len() - pos < 4 {
            return Err(invalid("zstd trailing bytes"));
        }
        let magic = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        if (SKIPPABLE_MIN..=SKIPPABLE_MAX).contains(&magic) {
            if data.len() < pos + 8 {
                return Err(invalid("zstd skippable frame truncated"));
            }
            let size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if data.len() < pos + 8 + size {
                return Err(invalid("zstd skippable frame truncated"));
            }
            pos += 8 + size;
        } else if magic == MAGIC {
            pos += decode_frame(&data[pos..], &mut out, max_output)?;
        } else {
            return Err(invalid("zstd frame magic"));
        }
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
    fn xxh64_known_vectors() {
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
    }

    #[test]
    fn libzstd_fixtures() {
        // All fixtures produced by libzstd 1.5.5 via ZSTD_compress2.
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_text.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_text19.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_rand.hex"))).unwrap(),
            lcg(5000)
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_big.hex"))).unwrap(),
            big()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_big19.hex"))).unwrap(),
            big()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_skew.hex"))).unwrap(),
            skew()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_small.hex"))).unwrap(),
            b"hello zstd/bzip2 world\n"
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_empty.hex"))).unwrap(),
            b""
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_runs.hex"))).unwrap(),
            runs()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_zeros.hex"))).unwrap(),
            vec![0u8; 70_000]
        );
        // Content checksum flag set; xxHash-64 verified.
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_checksum.hex"))).unwrap(),
            text()
        );
        // No frame content size in the header.
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_nocsize.hex"))).unwrap(),
            text()
        );
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_big22.hex"))).unwrap(),
            big()
        );
        // Match referencing data ~310 KB back (large offset code).
        let mut longdist: Vec<u8> = (0..=255u8).collect::<Vec<_>>().repeat(400);
        longdist.extend(b"filler!".repeat(30_000));
        longdist.extend((0..=255u8).collect::<Vec<_>>().repeat(400));
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_longdist.hex"))).unwrap(),
            longdist
        );
        // Concatenated frames with a skippable frame between them.
        assert_eq!(
            decode_zstd(&fixture(include_str!("zstd_fixture_concat.hex"))).unwrap(),
            b"frame one\nframe two\n"
        );
    }

    #[test]
    fn corrupt_inputs_error_not_panic() {
        let good = fixture(include_str!("zstd_fixture_text.hex"));
        assert!(decode_zstd(b"").is_err());
        assert!(decode_zstd(b"not zstd at all").is_err());
        for cut in [4, 6, 20, good.len() - 1] {
            assert!(decode_zstd(&good[..cut]).is_err(), "truncated at {cut}");
        }
        let mut garbage = good.clone();
        garbage.extend(b"junk");
        assert!(decode_zstd(&garbage).is_err());
        // Checksum fixture with a flipped checksum byte must fail.
        let mut bad = fixture(include_str!("zstd_fixture_checksum.hex"));
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert!(decode_zstd(&bad).is_err());
        // Deterministic mutations never panic.
        let base = fixture(include_str!("zstd_fixture_skew.hex"));
        let mut state = 0x8765_4321u32;
        for _ in 0..2000 {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            let mut m = base.clone();
            let i = (state >> 8) as usize % m.len();
            m[i] ^= (state >> 24) as u8 | 1;
            let _ = decode_zstd(&m);
        }
        // Mutations of a larger frame (sequences/FSE paths).
        let base = fixture(include_str!("zstd_fixture_big.hex"));
        for _ in 0..500 {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            let mut m = base.clone();
            let i = (state >> 8) as usize % m.len();
            m[i] ^= (state >> 24) as u8 | 1;
            let _ = decode_zstd(&m);
        }
    }

    #[test]
    fn chief1011_zstd_capped() {
        let data = fixture(include_str!("zstd_fixture_text.hex"));
        assert!(decode_zstd_capped(&data, 16).is_err());
        assert_eq!(decode_zstd_capped(&data, 1 << 20).unwrap(), text());
    }
}
