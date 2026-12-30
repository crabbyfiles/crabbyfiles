//! LZMA1 decoder + encoder and LZMA2 decoder, std only.
//!
//! Implemented from the LZMA specification (range coder, probability
//! model with literal/match/rep states, length and distance slot
//! coders) and the LZMA2 chunk format as used by 7z and xz:
//!
//! - [`decode_lzma`]: raw LZMA1 stream with 5-byte properties
//!   (lc/lp/pb + dictionary size), decoded to a known size or to the
//!   end marker when the size is unknown.
//! - [`decode_lzma_alone`]: legacy `.lzma` container (13-byte header).
//! - [`decode_lzma2`]: LZMA2 chunk stream: uncompressed chunks,
//!   dictionary/state/property resets, compressed chunks sharing one
//!   dictionary. A state reset resets the probability model, state
//!   machine and rep distances but keeps the dictionary (verified
//!   against liblzma with crafted chunks).
//! - [`encode_lzma`]: raw LZMA1 stream (greedy hash-chain match
//!   finder, literal and new-match symbols only — no rep matches,
//!   no optimal parsing, so ratios trail a full LZMA encoder such
//!   as 7-Zip's or liblzma's; it is a correct, spec-shaped stream,
//!   not a ratio claim). With an end marker it is self-terminating;
//!   without one the decoder must know the unpacked size, which is
//!   how the 7z writer uses it.
//! - [`encode_lzma2`]: LZMA2 chunk stream over [`encode_lzma`]
//!   (each compressed chunk resets dictionary/state/properties,
//!   so chunks are independent; incompressible spans fall back
//!   to uncompressed chunks and never grow past chunk overhead).
//!
//! Corrupt input (bad properties, truncated stream, distance beyond
//! the dictionary history, end marker before the expected size) is
//! reported as [`ArchiveError::Invalid`], never a panic. Output is
//! capped at 4 GiB to bound memory on hostile input.

use crate::archive::{ArchiveError, Result};

const PROB_INIT: u16 = 1024;
const PROB_TOTAL_BITS: u32 = 11;
const PROB_MOVE_BITS: u32 = 5;
const NUM_STATES: usize = 12;
const NUM_POS_STATES: usize = 16; // 1 << pb, pb <= 4
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_LEN_TO_POS_STATES: usize = 4;
const MAX_OUTPUT: u64 = 4 << 30;

/// LZMA properties: literal context bits, literal position bits,
/// position bits, and dictionary size in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LzmaProps {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dict_size: u32,
}

impl LzmaProps {
    /// Decode the packed lc/lp/pb byte: `(pb * 5 + lp) * 9 + lc`.
    pub fn from_byte(byte: u8, dict_size: u32) -> Result<Self> {
        if byte > 224 {
            return Err(ArchiveError::Invalid("lzma properties byte"));
        }
        let lc = byte % 9;
        let rest = byte / 9;
        let lp = rest % 5;
        let pb = rest / 5;
        if lc + lp > 4 {
            return Err(ArchiveError::Invalid("lzma lc+lp too large"));
        }
        Ok(Self {
            lc,
            lp,
            pb,
            dict_size,
        })
    }

    /// Parse the 5-byte property block used by 7z and `.lzma`:
    /// one lc/lp/pb byte plus little-endian dictionary size.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 {
            return Err(ArchiveError::Invalid("lzma properties truncated"));
        }
        let dict_size = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        Self::from_byte(bytes[0], dict_size)
    }

    /// The usual default properties (lc=3, lp=0, pb=2) with an
    /// 8 MiB dictionary, matching the common preset-6 shape.
    pub fn default_props() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            dict_size: 1 << 23,
        }
    }

    /// Packed lc/lp/pb byte, inverse of [`Self::from_byte`].
    /// Callers must keep `lc <= 4`, `lp <= 4`, `lc + lp <= 4` and
    /// `pb <= 4`; [`encode_lzma`] validates this and errors instead
    /// of emitting a stream no decoder would accept.
    pub fn byte(&self) -> u8 {
        (self.pb * 5 + self.lp) * 9 + self.lc
    }

    /// The 5-byte property block used by 7z and `.lzma`.
    pub fn to_bytes(&self) -> [u8; 5] {
        let mut out = [0u8; 5];
        out[0] = self.byte();
        out[1..].copy_from_slice(&self.dict_size.to_le_bytes());
        out
    }

    fn validate(&self) -> Result<()> {
        if self.lc > 4 || self.lp > 4 || self.lc + self.lp > 4 || self.pb > 4 {
            return Err(ArchiveError::Invalid("lzma properties out of range"));
        }
        Ok(())
    }

    /// Dictionary size as the decoder applies it (0 means 4 KiB).
    fn effective_dict(&self) -> usize {
        if self.dict_size == 0 {
            4096
        } else {
            self.dict_size as usize
        }
    }
}

/// Dictionary size for an LZMA2 dictionary-size property byte
/// (7z coder properties and the xz LZMA2 filter properties).
///
/// Encoding: property `p` in `0..=39` means
/// `(2 | (p & 1)) << (p / 2 + 11)` bytes (4 KiB, 6 KiB, 8 KiB,
/// 12 KiB, …, 3 GiB); property 40 means `0xFFFF_FFFF` (4 GiB − 1).
/// Properties 41..=255 are reserved and invalid — including
/// `0xFF`, which is *not* an alias for the maximum (verified
/// against liblzma through Python's `lzma` module: an xz stream
/// patched to property 40 decodes, 41 and 0xFF are rejected).
pub fn lzma2_dict_size(prop: u8) -> Result<u32> {
    if prop > 40 {
        return Err(ArchiveError::Invalid("lzma2 dictionary size property"));
    }
    if prop == 40 {
        return Ok(u32::MAX);
    }
    Ok((2 | (prop as u32 & 1)) << (prop as u32 / 2 + 11))
}

// ---------- range decoder ----------

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        // First byte is always zero in a valid stream; the first
        // five bytes prime the code value.
        if data.len() < 5 {
            return Err(ArchiveError::Invalid("lzma stream truncated"));
        }
        if data[0] != 0 {
            return Err(ArchiveError::Invalid("lzma stream first byte nonzero"));
        }
        let mut code = 0u32;
        for &b in &data[..5] {
            code = (code << 8) | b as u32;
        }
        Ok(Self {
            data,
            pos: 5,
            range: u32::MAX,
            code,
        })
    }

    fn normalize(&mut self) -> Result<()> {
        if self.range < (1 << 24) {
            let b = *self
                .data
                .get(self.pos)
                .ok_or(ArchiveError::Invalid("lzma stream truncated"))?;
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | b as u32;
        }
        Ok(())
    }

    fn bit(&mut self, prob: &mut u16) -> Result<u32> {
        let bound = (self.range >> PROB_TOTAL_BITS) * *prob as u32;
        let bit = if self.code < bound {
            self.range = bound;
            *prob += ((1 << PROB_TOTAL_BITS) - *prob) >> PROB_MOVE_BITS;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> PROB_MOVE_BITS;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    /// Binary-tree decode of `bits` bits; `probs` is indexed from 1.
    fn bittree(&mut self, probs: &mut [u16], bits: u32) -> Result<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) + self.bit(&mut probs[m])? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }

    /// Reverse (LSB-first) binary-tree decode starting at `offset`.
    fn rev_bittree(&mut self, probs: &mut [u16], offset: usize, bits: u32) -> Result<u32> {
        let mut m = 1usize;
        let mut value = 0u32;
        for i in 0..bits {
            let bit = self.bit(&mut probs[offset + m])?;
            m = (m << 1) + bit as usize;
            value |= bit << i;
        }
        Ok(value)
    }

    fn direct_bits(&mut self, bits: u32) -> Result<u32> {
        let mut value = 0u32;
        for _ in 0..bits {
            self.range >>= 1;
            value <<= 1;
            if self.code >= self.range {
                self.code -= self.range;
                value |= 1;
            }
            self.normalize()?;
        }
        Ok(value)
    }
}

// ---------- probability model ----------

struct LenProbs {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES],
    mid: [[u16; 8]; NUM_POS_STATES],
    high: [u16; 256],
}

impl LenProbs {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_POS_STATES],
            mid: [[PROB_INIT; 8]; NUM_POS_STATES],
            high: [PROB_INIT; 256],
        }
    }
    fn decode(&mut self, rc: &mut RangeDecoder, pos_state: usize) -> Result<u32> {
        if rc.bit(&mut self.choice)? == 0 {
            rc.bittree(&mut self.low[pos_state], 3)
        } else if rc.bit(&mut self.choice2)? == 0 {
            Ok(8 + rc.bittree(&mut self.mid[pos_state], 3)?)
        } else {
            Ok(16 + rc.bittree(&mut self.high, 8)?)
        }
    }
}

struct Probs {
    is_match: [u16; NUM_STATES * NUM_POS_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep_long: [u16; NUM_STATES * NUM_POS_STATES],
    pos_slot: [[u16; 64]; NUM_LEN_TO_POS_STATES],
    spec_pos: [u16; 128],
    align: [u16; 16],
    len: LenProbs,
    rep_len: LenProbs,
    literal: Vec<u16>,
}

impl Probs {
    fn new(lc: u8, lp: u8) -> Self {
        Self {
            is_match: [PROB_INIT; NUM_STATES * NUM_POS_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep_long: [PROB_INIT; NUM_STATES * NUM_POS_STATES],
            pos_slot: [[PROB_INIT; 64]; NUM_LEN_TO_POS_STATES],
            spec_pos: [PROB_INIT; 128],
            align: [PROB_INIT; 16],
            len: LenProbs::new(),
            rep_len: LenProbs::new(),
            literal: vec![PROB_INIT; 0x300 << (lc + lp)],
        }
    }
    fn reset(&mut self, lc: u8, lp: u8) {
        *self = Self::new(lc, lp);
    }
}

// ---------- decoder core (dictionary + state) ----------

struct Core {
    props: LzmaProps,
    probs: Probs,
    state: u32,
    reps: [u32; 4],
    out: Vec<u8>,
    /// Offset in `out` where the current dictionary history starts.
    dict_start: usize,
}

impl Core {
    fn new(props: LzmaProps) -> Self {
        Self {
            probs: Probs::new(props.lc, props.lp),
            props,
            state: 0,
            reps: [0; 4],
            out: Vec::new(),
            dict_start: 0,
        }
    }

    fn reset_state(&mut self, props: Option<LzmaProps>) {
        if let Some(p) = props {
            self.props = p;
        }
        self.probs.reset(self.props.lc, self.props.lp);
        self.state = 0;
        self.reps = [0; 4];
    }

    fn reset_dict(&mut self) {
        self.dict_start = self.out.len();
    }

    /// Bytes of dictionary history available for matches.
    fn available(&self) -> usize {
        let hist = self.out.len() - self.dict_start;
        let dict = if self.props.dict_size == 0 {
            4096
        } else {
            self.props.dict_size as usize
        };
        hist.min(dict)
    }

    /// Position within the (circular) dictionary, for pos_state and
    /// literal position contexts.
    fn dict_pos(&self) -> usize {
        let pos = self.out.len() - self.dict_start;
        let dict = if self.props.dict_size == 0 {
            4096
        } else {
            self.props.dict_size as usize
        };
        pos % dict
    }

    fn copy_match(&mut self, len: usize, rep: u32) -> Result<()> {
        if rep as usize >= self.available() {
            return Err(ArchiveError::Invalid("lzma distance beyond dictionary"));
        }
        let dist = rep as usize + 1;
        let start = self.out.len() - dist;
        if dist >= len {
            self.out.extend_from_within(start..start + len);
        } else {
            for i in 0..len {
                let b = self.out[start + i];
                self.out.push(b);
            }
        }
        Ok(())
    }

    /// Decode one LZMA stream segment into `out`, stopping at
    /// `target` total output length when given, else at the end
    /// marker. Returns bytes consumed from `input`.
    fn decode(&mut self, input: &[u8], target: Option<usize>) -> Result<usize> {
        self.decode_inner(input, target, true)
    }

    /// Like [`Core::decode`] with `cap` as an upper bound rather
    /// than an exact size: decoding runs to the end marker and
    /// refuses as soon as output would pass `cap` (materializing
    /// at most `cap + 1` bytes).
    fn decode_capped(&mut self, input: &[u8], cap: usize) -> Result<usize> {
        self.decode_inner(input, Some(cap), false)
    }

    fn decode_inner(&mut self, input: &[u8], target: Option<usize>, exact: bool) -> Result<usize> {
        if let Some(t) = target {
            if exact && self.out.len() >= t {
                return Ok(0);
            }
            if t as u64 > MAX_OUTPUT {
                return Err(ArchiveError::Unsupported("lzma output too large"));
            }
        }
        let mut rc = RangeDecoder::new(input)?;
        let lc = self.props.lc as u32;
        let lp_mask = (1usize << self.props.lp) - 1;
        let pb_mask = (1usize << self.props.pb) - 1;
        loop {
            if let Some(t) = target {
                if exact && self.out.len() >= t {
                    break;
                }
                if !exact && self.out.len() > t {
                    return Err(ArchiveError::LimitExceeded(
                        "lzma output exceeds limit".to_string(),
                    ));
                }
            } else if self.out.len() as u64 >= MAX_OUTPUT {
                return Err(ArchiveError::Unsupported("lzma output too large"));
            }
            let dict_pos = self.dict_pos();
            let pos_state = dict_pos & pb_mask;
            let state = self.state as usize;
            if rc.bit(&mut self.probs.is_match[(state << 4) + pos_state])? == 0 {
                // Literal.
                let prev = if self.out.len() > self.dict_start {
                    *self.out.last().unwrap()
                } else {
                    0
                };
                let lit_state = ((dict_pos & lp_mask) << lc) + (prev as usize >> (8 - lc));
                let base = 0x300 * lit_state;
                let mut symbol = 1usize;
                if self.state >= 7 {
                    // Matched literal: bits are coded against the byte
                    // at the current rep distance until they diverge.
                    let rep = self.reps[0] as usize;
                    if rep >= self.available() {
                        return Err(ArchiveError::Invalid("lzma distance beyond dictionary"));
                    }
                    let mut match_byte = self.out[self.out.len() - rep - 1];
                    loop {
                        let match_bit = (match_byte >> 7) as usize;
                        match_byte <<= 1;
                        let bit = rc.bit(
                            &mut self.probs.literal[base + 0x100 + (match_bit << 8) + symbol],
                        )? as usize;
                        symbol = (symbol << 1) | bit;
                        if match_bit != bit || symbol >= 0x100 {
                            break;
                        }
                    }
                }
                while symbol < 0x100 {
                    let bit = rc.bit(&mut self.probs.literal[base + symbol])? as usize;
                    symbol = (symbol << 1) | bit;
                }
                self.out.push(symbol as u8);
                if !exact {
                    if let Some(t) = target {
                        if self.out.len() > t {
                            return Err(ArchiveError::LimitExceeded(
                                "lzma output exceeds limit".to_string(),
                            ));
                        }
                    }
                }
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
                continue;
            }
            // Match or rep match.
            let len: usize;
            if rc.bit(&mut self.probs.is_rep[state])? == 1 {
                if self.available() == 0 {
                    return Err(ArchiveError::Invalid(
                        "lzma rep match with empty dictionary",
                    ));
                }
                if rc.bit(&mut self.probs.is_rep_g0[state])? == 0 {
                    if rc.bit(&mut self.probs.is_rep_long[(state << 4) + pos_state])? == 0 {
                        // Short rep: one byte at rep0.
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let rep = self.reps[0];
                        self.copy_match(1, rep)?;
                        if !exact {
                            if let Some(t) = target {
                                if self.out.len() > t {
                                    return Err(ArchiveError::LimitExceeded(
                                        "lzma output exceeds limit".to_string(),
                                    ));
                                }
                            }
                        }
                        continue;
                    }
                    // Long rep at rep0.
                } else {
                    // Long rep at rep1/rep2/rep3: rotate it to rep0.
                    let idx = if rc.bit(&mut self.probs.is_rep_g1[state])? == 0 {
                        1
                    } else if rc.bit(&mut self.probs.is_rep_g2[state])? == 0 {
                        2
                    } else {
                        3
                    };
                    let dist = self.reps[idx];
                    for i in (1..=idx).rev() {
                        self.reps[i] = self.reps[i - 1];
                    }
                    self.reps[0] = dist;
                }
                len = self.probs.rep_len.decode(&mut rc, pos_state)? as usize + 2;
                self.state = if self.state < 7 { 8 } else { 11 };
            } else {
                // New match: length, then distance slot + spec bits.
                len = self.probs.len.decode(&mut rc, pos_state)? as usize + 2;
                let len_slot = (len - 2).min(NUM_LEN_TO_POS_STATES - 1);
                let slot = rc.bittree(&mut self.probs.pos_slot[len_slot], 6)?;
                let rep = if slot < 4 {
                    slot
                } else {
                    let num_direct = (slot >> 1) - 1;
                    let base = (2 + (slot & 1)) << num_direct;
                    if slot >= END_POS_MODEL_INDEX {
                        let high = rc.direct_bits(num_direct - 4)?;
                        let low = rc.rev_bittree(&mut self.probs.align, 0, 4)?;
                        base + (high << 4) + low
                    } else {
                        base + rc.rev_bittree(
                            &mut self.probs.spec_pos,
                            (base - slot) as usize,
                            num_direct,
                        )?
                    }
                };
                if rep == u32::MAX {
                    // End marker.
                    if exact {
                        if let Some(t) = target {
                            if self.out.len() < t {
                                return Err(ArchiveError::Invalid(
                                    "lzma end marker before expected size",
                                ));
                            }
                        }
                    }
                    break;
                }
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                self.reps[0] = rep;
                self.state = if self.state < 7 { 7 } else { 10 };
            }
            if let Some(t) = target {
                if self.out.len() + len > t {
                    return Err(if exact {
                        ArchiveError::Invalid("lzma output exceeds expected size")
                    } else {
                        ArchiveError::LimitExceeded("lzma output exceeds limit".to_string())
                    });
                }
            }
            let rep = self.reps[0];
            self.copy_match(len, rep)?;
        }
        Ok(rc.pos)
    }
}

// ---------- range encoder ----------

struct RangeEncoder {
    out: Vec<u8>,
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
        }
    }

    fn shift_low(&mut self) {
        if self.low < 0xFF00_0000 || (self.low >> 32) != 0 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }

    fn normalize(&mut self) {
        if self.range < (1 << 24) {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn bit(&mut self, prob: &mut u16, bit: u32) {
        let bound = (self.range >> PROB_TOTAL_BITS) * *prob as u32;
        if bit == 0 {
            self.range = bound;
            *prob += ((1 << PROB_TOTAL_BITS) - *prob) >> PROB_MOVE_BITS;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *prob -= *prob >> PROB_MOVE_BITS;
        }
        self.normalize();
    }

    /// Binary-tree encode of `bits` bits (MSB first); `probs` is
    /// indexed from 1, mirroring [`RangeDecoder::bittree`].
    fn bittree(&mut self, probs: &mut [u16], bits: u32, value: u32) {
        let mut m = 1usize;
        for i in (0..bits).rev() {
            let bit = (value >> i) & 1;
            self.bit(&mut probs[m], bit);
            m = (m << 1) | bit as usize;
        }
    }

    /// Reverse (LSB-first) binary-tree encode starting at `offset`.
    fn rev_bittree(&mut self, probs: &mut [u16], offset: usize, bits: u32, value: u32) {
        let mut m = 1usize;
        for i in 0..bits {
            let bit = (value >> i) & 1;
            self.bit(&mut probs[offset + m], bit);
            m = (m << 1) | bit as usize;
        }
    }

    fn direct_bits(&mut self, bits: u32, value: u32) {
        for i in (0..bits).rev() {
            self.range >>= 1;
            if (value >> i) & 1 == 1 {
                self.low += self.range as u64;
            }
            self.normalize();
        }
    }

    fn flush(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

fn encode_len(rc: &mut RangeEncoder, probs: &mut LenProbs, pos_state: usize, value: u32) {
    // `value` is len - 2, in 0..=271 (match lengths 2..=273).
    if value < 8 {
        rc.bit(&mut probs.choice, 0);
        rc.bittree(&mut probs.low[pos_state], 3, value);
    } else if value < 16 {
        rc.bit(&mut probs.choice, 1);
        rc.bit(&mut probs.choice2, 0);
        rc.bittree(&mut probs.mid[pos_state], 3, value - 8);
    } else {
        rc.bit(&mut probs.choice, 1);
        rc.bit(&mut probs.choice2, 1);
        rc.bittree(&mut probs.high, 8, value - 16);
    }
}

/// Distance slot for a `rep` value (distance - 1), and the base
/// `rep` of that slot. Slot 63 covers the end marker (`u32::MAX`).
fn distance_slot(rep: u32) -> (u32, u32) {
    if rep < 4 {
        return (rep, rep);
    }
    for slot in 4..=63u32 {
        let num_direct = (slot >> 1) - 1;
        let base = ((2 + (slot & 1)) as u64) << num_direct;
        if (rep as u64) < base + (1u64 << num_direct) {
            return (slot, base as u32);
        }
    }
    unreachable!("slot 63 covers every u32 rep")
}

// ---------- encoder core ----------

struct Encoder {
    props: LzmaProps,
    probs: Probs,
    rc: RangeEncoder,
    state: u32,
    reps: [u32; 4],
}

impl Encoder {
    fn new(props: LzmaProps) -> Self {
        Self {
            probs: Probs::new(props.lc, props.lp),
            props,
            rc: RangeEncoder::new(),
            state: 0,
            reps: [0; 4],
        }
    }

    fn pos_state(&self, pos: usize) -> usize {
        let dict_pos = pos % self.props.effective_dict();
        dict_pos & ((1usize << self.props.pb) - 1)
    }

    fn literal(&mut self, data: &[u8], pos: usize) {
        let pos_state = self.pos_state(pos);
        let state = self.state as usize;
        self.rc
            .bit(&mut self.probs.is_match[(state << 4) + pos_state], 0);
        let lc = self.props.lc as u32;
        let lp_mask = (1usize << self.props.lp) - 1;
        let dict_pos = pos % self.props.effective_dict();
        let prev = if pos > 0 { data[pos - 1] } else { 0 };
        let lit_state = ((dict_pos & lp_mask) << lc) + (prev as usize >> (8 - lc));
        let base = 0x300 * lit_state;
        let byte = data[pos];
        let mut symbol = 1usize;
        let mut shift = 7u32; // next bit of `byte` to code, MSB first
        if self.state >= 7 {
            // Matched literal, mirroring the decoder: bits are coded
            // against the byte at the current rep distance until
            // they diverge.
            let mut match_byte = data[pos - self.reps[0] as usize - 1];
            loop {
                let match_bit = (match_byte >> 7) as u32;
                match_byte <<= 1;
                let bit = ((byte >> shift) & 1) as u32;
                shift = shift.wrapping_sub(1);
                self.rc.bit(
                    &mut self.probs.literal[base + 0x100 + ((match_bit as usize) << 8) + symbol],
                    bit,
                );
                symbol = (symbol << 1) | bit as usize;
                if match_bit != bit || symbol >= 0x100 {
                    break;
                }
            }
        }
        while symbol < 0x100 {
            let bit = ((byte >> shift) & 1) as u32;
            shift = shift.wrapping_sub(1);
            self.rc.bit(&mut self.probs.literal[base + symbol], bit);
            symbol = (symbol << 1) | bit as usize;
        }
        self.state = match self.state {
            0..=3 => 0,
            4..=9 => self.state - 3,
            _ => self.state - 6,
        };
    }

    /// New match (never a rep match) of `len` bytes at distance
    /// `dist`, or the end marker when `rep` is `u32::MAX`.
    fn match_symbol(&mut self, pos: usize, len: usize, rep: u32) {
        let pos_state = self.pos_state(pos);
        let state = self.state as usize;
        self.rc
            .bit(&mut self.probs.is_match[(state << 4) + pos_state], 1);
        self.rc.bit(&mut self.probs.is_rep[state], 0);
        encode_len(&mut self.rc, &mut self.probs.len, pos_state, len as u32 - 2);
        let len_slot = (len - 2).min(NUM_LEN_TO_POS_STATES - 1);
        let (slot, base) = distance_slot(rep);
        self.rc.bittree(&mut self.probs.pos_slot[len_slot], 6, slot);
        if slot >= 4 {
            let num_direct = (slot >> 1) - 1;
            let value = rep - base;
            if slot >= END_POS_MODEL_INDEX {
                self.rc.direct_bits(num_direct - 4, value >> 4);
                self.rc
                    .rev_bittree(&mut self.probs.align, 0, 4, value & 0xF);
            } else {
                self.rc.rev_bittree(
                    &mut self.probs.spec_pos,
                    (base - slot) as usize,
                    num_direct,
                    value,
                );
            }
        }
        self.reps[3] = self.reps[2];
        self.reps[2] = self.reps[1];
        self.reps[1] = self.reps[0];
        self.reps[0] = rep;
        self.state = if self.state < 7 { 7 } else { 10 };
    }
}

/// Encode `data` as a raw LZMA1 stream for `props` (the properties
/// themselves are not written; containers carry them separately —
/// see [`LzmaProps::to_bytes`]).
///
/// With `end_marker`, the stream is self-terminating and decodes
/// without a known size ([`decode_lzma`] with `None`). Without it,
/// the decoder must be told the unpacked size, as in a 7z folder;
/// the stream is then a few bytes shorter. Either form also
/// decodes when the size is known.
///
/// Greedy hash-chain parsing with literal/new-match symbols only:
/// correct and reasonably compact on repetitive data, but no rep
/// matches and no optimal parsing, so expect larger output than a
/// full LZMA encoder on general data. Incompressible data grows
/// slightly (range-coded literals plus flush bytes); callers that
/// must not grow data compare lengths and store instead, as the 7z
/// writer does.
pub fn encode_lzma(data: &[u8], props: &LzmaProps, end_marker: bool) -> Result<Vec<u8>> {
    props.validate()?;
    if data.len() > u32::MAX as usize {
        return Err(ArchiveError::Unsupported("lzma input too large"));
    }
    let dict_limit = props.effective_dict();
    let mut enc = Encoder::new(*props);

    // Hash chains over 3-byte sequences: `head` is the newest
    // position with a given hash, `prev` links to the previous one.
    const HASH_BITS: u32 = 16;
    fn hash3(data: &[u8], pos: usize) -> usize {
        let v = (data[pos] as u32) << 16 | (data[pos + 1] as u32) << 8 | data[pos + 2] as u32;
        (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
    }
    let mut head = vec![u32::MAX; 1 << HASH_BITS];
    let mut prev = vec![u32::MAX; data.len()];
    let insert = |head: &mut [u32], prev: &mut [u32], pos: usize| {
        if pos + 3 <= data.len() {
            let h = hash3(data, pos);
            prev[pos] = head[h];
            head[h] = pos as u32;
        }
    };

    const MAX_MATCH: usize = 273;
    const MAX_CHAIN: usize = 128;
    let mut pos = 0usize;
    while pos < data.len() {
        // Longest match at `pos` within the dictionary window.
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= data.len() {
            let max_len = MAX_MATCH.min(data.len() - pos);
            let mut cand = head[hash3(data, pos)];
            let mut attempts = 0usize;
            while cand != u32::MAX && attempts < MAX_CHAIN {
                let c = cand as usize;
                let dist = pos - c;
                if dist > dict_limit {
                    break; // chain is newest-first: older only farther
                }
                attempts += 1;
                // Only a candidate matching past `best_len` can win.
                if best_len < max_len
                    && (best_len < 3 || data[c + best_len] == data[pos + best_len])
                {
                    let mut len = 0usize;
                    while len < max_len && data[c + len] == data[pos + len] {
                        len += 1;
                    }
                    if len > best_len {
                        best_len = len;
                        best_dist = dist;
                        if len >= max_len {
                            break;
                        }
                    }
                }
                cand = prev[c];
            }
        }
        // A 3-byte match at a large distance costs more range-coded
        // bits than three literals; longer matches always pay.
        if best_len >= 4 || (best_len == 3 && best_dist <= 4096) {
            enc.match_symbol(pos, best_len, best_dist as u32 - 1);
            for p in pos..pos + best_len {
                insert(&mut head, &mut prev, p);
            }
            pos += best_len;
        } else {
            enc.literal(data, pos);
            insert(&mut head, &mut prev, pos);
            pos += 1;
        }
    }
    if end_marker {
        // End marker: a match whose distance is u32::MAX.
        enc.match_symbol(pos, 2, u32::MAX);
    }
    Ok(enc.rc.flush())
}

/// Encode `data` as a legacy `.lzma` file: 5-byte properties,
/// 8-byte unknown size, then an end-marker-terminated stream.
/// Inverse of [`decode_lzma_alone`].
pub fn encode_lzma_alone(data: &[u8], props: &LzmaProps) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 2 + 18);
    out.extend_from_slice(&props.to_bytes());
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out.extend_from_slice(&encode_lzma(data, props, true)?);
    Ok(out)
}

// ---------- public entry points ----------

/// Decode a raw LZMA1 stream. With `expected_size`, decoding stops
/// after that many bytes (end marker optional); without it, decoding
/// runs to the end marker.
pub fn decode_lzma(props: &LzmaProps, input: &[u8], expected_size: Option<u64>) -> Result<Vec<u8>> {
    Ok(decode_lzma_consumed(props, input, expected_size)?.0)
}

/// Like [`decode_lzma`], also returning input bytes consumed.
pub fn decode_lzma_consumed(
    props: &LzmaProps,
    input: &[u8],
    expected_size: Option<u64>,
) -> Result<(Vec<u8>, usize)> {
    let mut core = Core::new(*props);
    if let Some(size) = expected_size {
        if size > MAX_OUTPUT {
            return Err(ArchiveError::Unsupported("lzma output too large"));
        }
        core.out.reserve(size.min(64 << 20) as usize);
    }
    let consumed = core.decode(input, expected_size.map(|s| s as usize))?;
    Ok((core.out, consumed))
}

/// Decode a legacy `.lzma` file: 5-byte properties, dictionary size,
/// 8-byte uncompressed size (all-ones for unknown), then the stream.
pub fn decode_lzma_alone(data: &[u8]) -> Result<Vec<u8>> {
    decode_lzma_alone_capped(data, MAX_OUTPUT)
}

/// [`decode_lzma_alone`] with the output cap enforced during
/// decoding. A declared size past the cap refuses up front
/// (and is then decoded exactly); an unknown size decodes
/// against the cap as an upper bound, so over-cap output is
/// refused after materializing at most cap+1 bytes and an
/// exactly-at-cap stream must still reach its end marker.
pub fn decode_lzma_alone_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    if data.len() < 13 {
        return Err(ArchiveError::Invalid("lzma alone header truncated"));
    }
    let props = LzmaProps::parse(&data[..5])?;
    let size = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let max_output = max_output.min(MAX_OUTPUT);
    if size != u64::MAX && size > max_output {
        return Err(ArchiveError::LimitExceeded(
            "lzma output exceeds limit".to_string(),
        ));
    }
    if size == u64::MAX {
        let mut core = Core::new(props);
        core.decode_capped(&data[13..], max_output as usize)?;
        return Ok(core.out);
    }
    decode_lzma(&props, &data[13..], Some(size))
}

/// Decode an LZMA2 chunk stream. `dict_prop` is the dictionary-size
/// property byte from the container (7z coder properties / xz filter
/// properties, see [`lzma2_dict_size`]); pass `None` when the
/// container does not carry one (raw LZMA2), in which case a large
/// dictionary is assumed. The dictionary size is enforced as the
/// match window: a match distance beyond it is
/// [`ArchiveError::Invalid`] even when the output history is longer,
/// and dictionary/state/property reset sequencing follows the
/// format rules (first chunk and first compressed chunk after an
/// uncompressed chunk must reset the dictionary).
/// Returns the decoded bytes and input bytes consumed (including the
/// terminating zero control byte when present).
pub fn decode_lzma2(
    input: &[u8],
    dict_prop: Option<u8>,
    expected_size: Option<u64>,
) -> Result<(Vec<u8>, usize)> {
    decode_lzma2_inner(input, dict_prop, expected_size.map(|size| (size, true)))
}

/// [`decode_lzma2`] with `max_output` as an upper bound instead
/// of an exact size: decoding runs to the terminating control
/// byte and refuses as soon as a chunk would pass the cap, so
/// unknown-size containers bind their budget during decoding.
pub(crate) fn decode_lzma2_capped(
    input: &[u8],
    dict_prop: Option<u8>,
    max_output: u64,
) -> Result<(Vec<u8>, usize)> {
    decode_lzma2_inner(input, dict_prop, Some((max_output.min(MAX_OUTPUT), false)))
}

fn decode_lzma2_inner(
    input: &[u8],
    dict_prop: Option<u8>,
    limit: Option<(u64, bool)>,
) -> Result<(Vec<u8>, usize)> {
    let (expected_size, exact) = match limit {
        Some((size, exact)) => (Some(size), exact),
        None => (None, true),
    };
    if let Some(size) = expected_size {
        if size > MAX_OUTPUT {
            return Err(ArchiveError::Unsupported("lzma output too large"));
        }
    }
    let dict_size = match dict_prop {
        Some(p) => lzma2_dict_size(p)?,
        None => u32::MAX,
    };
    // Placeholder properties until the first compressed chunk carries
    // real ones; uncompressed chunks may precede it.
    let mut core = Core::new(LzmaProps {
        lc: 3,
        lp: 0,
        pb: 2,
        dict_size,
    });
    if let Some(size) = expected_size {
        // An exact size is a trustworthy reservation hint; a cap
        // is not, so reserve only a small prefix for it.
        let hint = if exact { 64 << 20 } else { 64 << 10 };
        core.out.reserve(size.min(hint) as usize);
    }
    let mut have_props = false;
    // Reset sequencing (liblzma-verified): the first chunk must
    // reset the dictionary (uncompressed control 0x01, or a
    // compressed chunk with reset indicator 3), and the first
    // compressed chunk after any uncompressed chunk must likewise
    // reset dictionary + state + properties. Uncompressed chunks
    // after the first may use either control byte.
    let mut first_chunk = true;
    let mut dict_reset_required = true;
    let mut pos = 0usize;
    loop {
        if exact {
            if let Some(size) = expected_size {
                if core.out.len() as u64 >= size {
                    // Consume the terminator if it is next.
                    if input.get(pos) == Some(&0) {
                        pos += 1;
                    }
                    break;
                }
            }
        }
        let control = *input
            .get(pos)
            .ok_or(ArchiveError::Invalid("lzma2 stream truncated"))?;
        pos += 1;
        match control {
            0x00 => break,
            0x01 | 0x02 => {
                if first_chunk && control == 0x02 {
                    return Err(ArchiveError::Invalid(
                        "lzma2 first chunk must reset dictionary",
                    ));
                }
                first_chunk = false;
                dict_reset_required = true;
                let size = read_u16be(input, pos)? as usize + 1;
                pos += 2;
                let end = pos
                    .checked_add(size)
                    .filter(|&e| e <= input.len())
                    .ok_or(ArchiveError::Invalid("lzma2 stream truncated"))?;
                if let Some(expected) = expected_size {
                    if core.out.len() as u64 + size as u64 > expected {
                        return Err(if exact {
                            ArchiveError::Invalid("lzma2 output exceeds expected size")
                        } else {
                            ArchiveError::LimitExceeded("lzma output exceeds limit".to_string())
                        });
                    }
                } else if core.out.len() as u64 + size as u64 > MAX_OUTPUT {
                    return Err(ArchiveError::Unsupported("lzma output too large"));
                }
                if control == 0x01 {
                    core.reset_dict();
                }
                core.out.extend_from_slice(&input[pos..end]);
                pos = end;
            }
            0x80..=0xFF => {
                let unpacked =
                    (((control & 0x1F) as usize) << 16) + read_u16be(input, pos)? as usize + 1;
                let packed = read_u16be(input, pos + 2)? as usize + 1;
                pos += 4;
                let reset = (control >> 5) & 0x03;
                if dict_reset_required && reset != 3 {
                    return Err(ArchiveError::Invalid("lzma2 chunk must reset dictionary"));
                }
                first_chunk = false;
                dict_reset_required = false;
                let mut new_props = None;
                if reset >= 2 {
                    let byte = *input
                        .get(pos)
                        .ok_or(ArchiveError::Invalid("lzma2 stream truncated"))?;
                    pos += 1;
                    new_props = Some(LzmaProps::from_byte(byte, dict_size)?);
                }
                let end = pos
                    .checked_add(packed)
                    .filter(|&e| e <= input.len())
                    .ok_or(ArchiveError::Invalid("lzma2 stream truncated"))?;
                if !have_props && new_props.is_none() {
                    return Err(ArchiveError::Invalid(
                        "lzma2 compressed chunk before properties",
                    ));
                }
                if reset >= 1 {
                    core.reset_state(new_props);
                    have_props = true;
                }
                if reset == 3 {
                    core.reset_dict();
                }
                if let Some(expected) = expected_size {
                    if core.out.len() as u64 + unpacked as u64 > expected {
                        return Err(if exact {
                            ArchiveError::Invalid("lzma2 output exceeds expected size")
                        } else {
                            ArchiveError::LimitExceeded("lzma output exceeds limit".to_string())
                        });
                    }
                }
                let target = core.out.len() + unpacked;
                core.decode(&input[pos..end], Some(target))?;
                pos = end;
            }
            _ => return Err(ArchiveError::Invalid("lzma2 control byte")),
        }
    }
    if let Some(expected) = expected_size {
        if exact && core.out.len() as u64 != expected {
            return Err(ArchiveError::Invalid("lzma2 output size mismatch"));
        }
        if !exact && core.out.len() as u64 > expected {
            return Err(ArchiveError::LimitExceeded(
                "lzma output exceeds limit".to_string(),
            ));
        }
    }
    Ok((core.out, pos))
}

/// Smallest LZMA2 dictionary-size property byte whose dictionary
/// holds `dict_size` bytes (inverse of [`lzma2_dict_size`]).
pub fn lzma2_dict_prop(dict_size: u32) -> u8 {
    (0..=40)
        .find(|&p| lzma2_dict_size(p).unwrap_or(0) >= dict_size)
        .unwrap_or(40)
}

/// Encode `data` as an LZMA2 chunk stream (terminated by the zero
/// control byte), inverse of [`decode_lzma2`].
///
/// Compressed chunks carry reset indicator 3 (dictionary + state
/// + properties) and are encoded independently with
/// [`encode_lzma`] (no end marker: the chunk header carries the
/// unpacked size), so a chunk never references history before
/// itself — slightly worse ratios than a shared-dictionary
/// encoder across chunk boundaries, in exchange for bounded,
/// independently verifiable chunks. A span whose compressed form
/// would not shrink it is emitted as uncompressed chunks instead,
/// so output grows by at most the chunk headers. With
/// `compress == false` everything is uncompressed chunks (the
/// Store tier: a valid stream, honestly uncompressed).
pub fn encode_lzma2(data: &[u8], dict_size: u32, compress: bool) -> Result<Vec<u8>> {
    // Chunk limits from the header fields: unpacked <= 2 MiB
    // (21 bits; spans here cap at 1 MiB), packed <= 64 KiB
    // (16 bits), uncompressed chunk payload <= 64 KiB.
    const MAX_PACKED: usize = 1 << 16;
    let props = LzmaProps {
        lc: 3,
        lp: 0,
        pb: 2,
        dict_size: dict_size.max(4096),
    };
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    let mut pos = 0usize;
    let mut first = true;
    while pos < data.len() {
        let mut emitted = false;
        if compress {
            // Largest span (halving from 1 MiB) whose compressed
            // form fits the 16-bit packed field and shrinks it.
            let mut span = (data.len() - pos).min(1 << 20);
            loop {
                let packed = encode_lzma(&data[pos..pos + span], &props, false)?;
                if packed.len() <= MAX_PACKED && packed.len() < span {
                    let unpacked = span - 1;
                    // Control: LZMA chunk, reset 3, unpacked high bits.
                    out.push(0xE0 | ((unpacked >> 16) as u8 & 0x1F));
                    out.extend_from_slice(&((unpacked & 0xFFFF) as u16).to_be_bytes());
                    out.extend_from_slice(&((packed.len() - 1) as u16).to_be_bytes());
                    out.push(props.byte());
                    out.extend_from_slice(&packed);
                    pos += span;
                    first = false;
                    emitted = true;
                    break;
                }
                if span <= 4096 {
                    break; // fall through to uncompressed chunk
                }
                span /= 2;
            }
        }
        if emitted {
            continue;
        }
        let span = (data.len() - pos).min(MAX_PACKED);
        // 0x01 = uncompressed + dictionary reset (required for
        // the first chunk); 0x02 = uncompressed, keep dictionary.
        // A compressed chunk after either resets fully anyway.
        out.push(if first { 0x01 } else { 0x02 });
        out.extend_from_slice(&((span - 1) as u16).to_be_bytes());
        out.extend_from_slice(&data[pos..pos + span]);
        pos += span;
        first = false;
    }
    out.push(0x00);
    Ok(out)
}

fn read_u16be(data: &[u8], pos: usize) -> Result<u16> {
    let bytes = data
        .get(pos..pos + 2)
        .ok_or(ArchiveError::Invalid("lzma2 stream truncated"))?;
    Ok(u16::from_be_bytes(bytes.try_into().unwrap()))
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
    fn lzma2_encode_round_trip() {
        // Compressible, incompressible (deterministic LCG bytes),
        // mixed, empty, and multi-chunk (>64 KiB packed cap forces
        // span halving; >1 MiB forces several chunks).
        let mut lcg = 0x1234_5678u32;
        let random: Vec<u8> = (0..200_000)
            .map(|_| {
                lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (lcg >> 24) as u8
            })
            .collect();
        let mut mixed = text().repeat(40);
        mixed.extend_from_slice(&random[..50_000]);
        mixed.extend_from_slice(&text().repeat(40));
        for data in [
            Vec::new(),
            b"x".to_vec(),
            text(),
            bin_data(),
            random.clone(),
            mixed,
            b"abcd".repeat(400_000),
        ] {
            for compress in [true, false] {
                let enc = encode_lzma2(&data, 1 << 23, compress).unwrap();
                let prop = lzma2_dict_prop(1 << 23);
                let (dec, used) = decode_lzma2(&enc, Some(prop), Some(data.len() as u64)).unwrap();
                assert_eq!(dec, data, "compress={compress} len={}", data.len());
                assert_eq!(used, enc.len());
                if !compress {
                    assert!(enc.len() <= data.len() + data.len() / 65536 * 3 + 4);
                }
            }
        }
        // Compressible data really shrinks; incompressible data
        // grows by at most chunk headers.
        let enc = encode_lzma2(&text().repeat(100), 1 << 23, true).unwrap();
        assert!(enc.len() < text().len());
        let enc = encode_lzma2(&random, 1 << 23, true).unwrap();
        assert!(enc.len() <= random.len() + random.len() / 65536 * 3 + 64);
        assert_eq!(lzma2_dict_prop(4096), 0);
        assert_eq!(lzma2_dict_prop(1 << 23), 22);
        assert_eq!(lzma2_dict_prop(u32::MAX), 40);
    }

    #[test]
    fn props_parsing() {
        let p = LzmaProps::from_byte(0x5D, 1 << 23).unwrap();
        assert_eq!((p.lc, p.lp, p.pb), (3, 0, 2));
        assert!(LzmaProps::from_byte(225, 0).is_err());
        // lc=4, lp=1 -> lc+lp=5 invalid: byte = (0*5+1)*9+4 = 13
        assert!(LzmaProps::from_byte(13, 0).is_err());
        assert_eq!(lzma2_dict_size(0).unwrap(), 4096);
        assert_eq!(lzma2_dict_size(22).unwrap(), 8 << 20);
        assert_eq!(lzma2_dict_size(40).unwrap(), u32::MAX);
        assert!(lzma2_dict_size(41).is_err());
    }

    #[test]
    fn lzma2_dict_prop_table() {
        // Spot values cross-checked against liblzma (Python `lzma`
        // FORMAT_XZ filter property bytes for exact dictionary
        // sizes: 4096->0, 6144->1, 8192->2, 12288->3, 1 MiB->16,
        // 8 MiB->22, 64 MiB->28, 1 GiB->36).
        let spots: [(u8, u32); 12] = [
            (0, 4096),
            (1, 6144),
            (2, 8192),
            (3, 12288),
            (4, 16384),
            (10, 128 << 10),
            (16, 1 << 20),
            (17, 3 << 19),
            (22, 8 << 20),
            (28, 64 << 20),
            (36, 1 << 30),
            (39, 3 << 30),
        ];
        for (prop, size) in spots {
            assert_eq!(lzma2_dict_size(prop).unwrap(), size, "prop {prop}");
        }
        // Whole range is strictly increasing; 40 is 4 GiB - 1.
        let mut prev = 0;
        for prop in 0..=40u8 {
            let size = lzma2_dict_size(prop).unwrap();
            assert!(size > prev, "prop {prop}");
            prev = size;
        }
        assert_eq!(prev, 0xFFFF_FFFF);
        // 41..=255 reserved, including 0xFF (not a max alias).
        for prop in [41u8, 42, 100, 254, 255] {
            assert!(lzma2_dict_size(prop).is_err(), "prop {prop}");
            assert!(decode_lzma2(&[0x00], Some(prop), None).is_err());
        }
        assert_eq!(decode_lzma2(&[0x00], Some(40), None).unwrap().0, b"");
    }

    /// Wrap a raw LZMA1 payload (no end marker) as a single
    /// dictionary/state/property-reset LZMA2 compressed chunk.
    fn lzma2_wrap(payload: &[u8], unpacked: usize) -> Vec<u8> {
        let mut out = vec![0xE0 | (((unpacked - 1) >> 16) as u8 & 0x1F)];
        out.extend_from_slice(&((unpacked - 1) as u16).to_be_bytes());
        out.extend_from_slice(&((payload.len() - 1) as u16).to_be_bytes());
        out.push(0x5D); // lc=3 lp=0 pb=2
        out.extend_from_slice(payload);
        out.push(0x00);
        out
    }

    #[test]
    fn lzma2_dictionary_window_enforced() {
        // Incompressible prefix + repeat of its start, so the only
        // long match is at distance == prefix length. Encoded with
        // a 1 MiB dictionary; the same chunk stream must then
        // decode or fail purely by the container dictionary
        // property (liblzma behaves identically on the equivalent
        // Python-encoded stream: dict 4096 rejects a distance-6000
        // match, 6144 accepts).
        let make = |prefix_len: usize, repeat: usize| {
            let mut state = 12345u32;
            let prefix: Vec<u8> = (0..prefix_len)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7FFF_FFFF;
                    (state >> 16) as u8
                })
                .collect();
            let mut data = prefix.clone();
            data.extend_from_slice(&prefix[..repeat]);
            let props = LzmaProps {
                dict_size: 1 << 20,
                ..LzmaProps::default_props()
            };
            let payload = encode_lzma(&data, &props, false).unwrap();
            (data.clone(), lzma2_wrap(&payload, data.len()))
        };

        // Distance exactly == dictionary size (4096) is in window.
        let (data, stream) = make(4096, 500);
        assert_eq!(decode_lzma2(&stream, Some(0), None).unwrap().0, data);
        // Distance 4097 exceeds the 4 KiB window but fits 6 KiB.
        let (data, stream) = make(4097, 500);
        assert!(decode_lzma2(&stream, Some(0), None).is_err());
        assert_eq!(decode_lzma2(&stream, Some(1), None).unwrap().0, data);
        // Distance 6000: rejected at 4 KiB, accepted at 6 KiB,
        // at the maximum property, and with no property (raw).
        let (data, stream) = make(6000, 2000);
        assert!(decode_lzma2(&stream, Some(0), None).is_err());
        assert_eq!(decode_lzma2(&stream, Some(1), None).unwrap().0, data);
        assert_eq!(decode_lzma2(&stream, Some(40), None).unwrap().0, data);
        assert_eq!(decode_lzma2(&stream, None, None).unwrap().0, data);
    }

    #[test]
    fn lzma2_reset_sequencing() {
        // Rules verified against liblzma (Python FORMAT_RAW LZMA2):
        // first chunk must reset the dictionary, and the first
        // compressed chunk after an uncompressed chunk must reset
        // dictionary + state + properties.
        let raw2 = fixture(include_str!("lzma_fixture_raw2.hex"));
        assert_eq!(raw2[0], 0xE0); // reset indicator 3
        let body = &raw2[..raw2.len() - 1]; // strip terminator
        let uncomp = |control: u8, data: &[u8]| {
            let mut v = vec![control];
            v.extend_from_slice(&((data.len() - 1) as u16).to_be_bytes());
            v.extend_from_slice(data);
            v
        };

        // First compressed chunk without dictionary reset.
        let mut bad = raw2.clone();
        bad[0] = 0xC0; // reset indicator 2: state + properties only
        assert!(decode_lzma2(&bad, None, None).is_err());
        // First uncompressed chunk without dictionary reset.
        let mut bad = uncomp(0x02, b"abc");
        bad.push(0x00);
        assert!(decode_lzma2(&bad, None, None).is_err());
        // Uncompressed, then compressed without dictionary reset.
        let mut bad = uncomp(0x01, b"abc");
        bad.push(0xC0);
        bad.extend_from_slice(&raw2[1..]);
        assert!(decode_lzma2(&bad, None, None).is_err());
        // Compressed, uncompressed, then reset-2 compressed.
        let mut bad = body.to_vec();
        bad.extend_from_slice(&uncomp(0x02, b"xyz"));
        bad.push(0xC0);
        bad.extend_from_slice(&raw2[1..]);
        assert!(decode_lzma2(&bad, None, None).is_err());

        // Valid sequences: uncompressed chunks (either control
        // after the first) followed by a reset-3 compressed chunk,
        // and compressed -> uncompressed -> reset-3 compressed.
        let mut good = uncomp(0x01, b"abc");
        good.extend_from_slice(&uncomp(0x02, b"def"));
        good.extend_from_slice(&raw2);
        let (out, consumed) = decode_lzma2(&good, None, None).unwrap();
        assert_eq!(&out[..6], b"abcdef");
        assert_eq!(&out[6..], text().as_slice());
        assert_eq!(consumed, good.len());

        let mut good = body.to_vec();
        good.extend_from_slice(&uncomp(0x02, b"xyz"));
        good.extend_from_slice(&raw2);
        let (out, _) = decode_lzma2(&good, None, None).unwrap();
        assert_eq!(out.len(), text().len() * 2 + 3);
    }

    #[test]
    fn alone_preset_and_custom() {
        // Python lzma FORMAT_ALONE, preset 6 (unknown size in header,
        // end marker terminates).
        let data = fixture(include_str!("lzma_fixture_alone.hex"));
        assert_eq!(decode_lzma_alone(&data).unwrap(), text());
        // Custom lc=0 lp=2 pb=0, 64 KiB dictionary, binary data.
        let data = fixture(include_str!("lzma_fixture_alone_custom.hex"));
        let out = decode_lzma_alone(&data).unwrap();
        assert_eq!(out.len(), 7024);
        assert_eq!(
            sha256_hex(&out),
            "8537fe68d3fdc9ce7106cb8886ec9335bf47a425f95744d9f6896a3af18f4a40"
        );
        assert_eq!(out, bin_data());
    }

    #[test]
    fn raw_lzma1_known_and_unknown_size() {
        let data = fixture(include_str!("lzma_fixture_raw1.hex"));
        let props = LzmaProps::from_byte(0x5D, 1 << 23).unwrap();
        assert_eq!(
            decode_lzma(&props, &data, Some(text().len() as u64)).unwrap(),
            text()
        );
        // End marker present in the raw stream.
        assert_eq!(decode_lzma(&props, &data, None).unwrap(), text());
        // Wrong expected size is an error, not wrong output.
        assert!(decode_lzma(&props, &data, Some(10)).is_err());
        assert!(decode_lzma(&props, &data, Some(99999)).is_err());
    }

    #[test]
    fn lzma2_small_and_resets() {
        let data = fixture(include_str!("lzma_fixture_raw2.hex"));
        let (out, consumed) = decode_lzma2(&data, None, Some(text().len() as u64)).unwrap();
        assert_eq!(out, text());
        assert_eq!(consumed, data.len());
        let (out, _) = decode_lzma2(&data, Some(22), None).unwrap();
        assert_eq!(out, text());

        // State reset chunk (crafted, liblzma-verified): fresh
        // probability model, matches reference the prior dictionary.
        let data = fixture(include_str!("lzma_fixture_raw2_statereset.hex"));
        let data1 = b"hello world, hello unify! ".repeat(100);
        let mut expect = data1.clone();
        expect.extend_from_slice(&(data1.repeat(2))[..5000]);
        let (out, consumed) = decode_lzma2(&data, None, None).unwrap();
        assert_eq!(out, expect);
        assert_eq!(consumed, data.len());

        // Property reset chunk (lc=0 lp=2 pb=0), literal payload.
        let data = fixture(include_str!("lzma_fixture_raw2_propsreset.hex"));
        let mut expect = data1.clone();
        expect.extend_from_slice(
            b"Props reset chunk with literal data! 12345 "
                .repeat(3)
                .as_slice(),
        );
        let (out, _) = decode_lzma2(&data, None, None).unwrap();
        assert_eq!(out, expect);

        // Dictionary reset mid-stream (two streams concatenated).
        let data = fixture(include_str!("lzma_fixture_raw2_dictreset.hex"));
        let mut expect = b"alpha ".repeat(100);
        expect.extend_from_slice(b"beta ".repeat(100).as_slice());
        let (out, _) = decode_lzma2(&data, Some(12), None).unwrap();
        assert_eq!(out, expect);
    }

    #[test]
    fn lzma2_multi_chunk_and_flush() {
        // 2.6 MB unpacked across two chunks (second chunk no reset).
        let data = fixture(include_str!("lzma_fixture_raw2_multi.hex"));
        let (out, consumed) = decode_lzma2(&data, Some(18), Some(2_600_000)).unwrap();
        assert_eq!(out.len(), 2_600_000);
        assert_eq!(consumed, data.len());
        assert_eq!(
            sha256_hex(&out),
            "fcf1c9b1156372572fb7d959237b1af22bf7a6562720424ae26b72a017916d14"
        );
        // Sync-flush chunk boundaries from liblzma.
        let data = fixture(include_str!("lzma_fixture_raw2_flush.hex"));
        let (out, _) = decode_lzma2(&data, Some(16), None).unwrap();
        assert_eq!(out.len(), 59524);
        assert_eq!(
            sha256_hex(&out),
            "b941b58904d3e929af17f24db1e7069b73f30a8bc05305a3604fdfd5c59418fb"
        );
        let mut expect = text().repeat(20);
        expect.extend_from_slice(&bin_data());
        expect.extend_from_slice(&text().repeat(10));
        assert_eq!(out, expect);
    }

    #[test]
    fn corrupt_inputs_error_not_panic() {
        let props = LzmaProps::from_byte(0x5D, 1 << 23).unwrap();
        assert!(decode_lzma(&props, b"", None).is_err());
        assert!(decode_lzma(&props, &[0xFF; 32], None).is_err());
        let data = fixture(include_str!("lzma_fixture_raw1.hex"));
        assert!(decode_lzma(&props, &data[..10], None).is_err());
        assert!(decode_lzma_alone(b"short").is_err());
        let mut bad = fixture(include_str!("lzma_fixture_alone.hex"));
        bad[0] = 0xFF; // invalid props byte
        assert!(decode_lzma_alone(&bad).is_err());
        // LZMA2: bad control byte, truncated chunk, bad dict prop,
        // compressed chunk before any properties.
        assert!(decode_lzma2(&[0x03, 0, 0], None, None).is_err());
        assert!(decode_lzma2(&[0xE0, 0x00], None, None).is_err());
        assert!(decode_lzma2(&[0x00], Some(41), None).is_err());
        assert!(decode_lzma2(&[0x80, 0, 0, 0, 5, 0, 1, 2, 3, 4, 5, 0], None, None).is_err());
        // Uncompressed chunks only.
        let (out, consumed) =
            decode_lzma2(&[0x01, 0, 2, b'a', b'b', b'c', 0x00], None, None).unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(consumed, 7);
    }

    #[test]
    fn encode_roundtrip_empty_small_repetitive() {
        let props = LzmaProps::default_props();
        assert_eq!(props.byte(), 0x5D);
        assert_eq!(LzmaProps::parse(&props.to_bytes()).unwrap(), props);
        let noise: Vec<u8> = {
            let mut state = 0x1234_5678u32;
            (0..4096)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect()
        };
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"ab".to_vec(),
            b"abc".to_vec(),
            b"aaaa".to_vec(),
            b"hello hello hello".to_vec(),
            text(),
            bin_data(),
            vec![0u8; 10_000],
            b"abc".repeat(5000),
            // Match crossing the 273-byte length cap repeatedly, and
            // a literal right after a match (matched-literal path).
            b"pattern!".repeat(2000),
            {
                let mut v = b"0123456789".repeat(100);
                v.extend_from_slice(b"X0123456789Y");
                v.extend_from_slice(&b"0123456789".repeat(100));
                v
            },
            noise,
            (0..=255u8).collect::<Vec<_>>().repeat(40),
        ];
        for data in &cases {
            for end_marker in [true, false] {
                let encoded = encode_lzma(data, &props, end_marker).unwrap();
                assert_eq!(encoded[0], 0, "first range-coder byte is zero");
                // Known size decodes either form.
                assert_eq!(
                    decode_lzma(&props, &encoded, Some(data.len() as u64)).unwrap(),
                    *data,
                    "len {} end_marker={end_marker}",
                    data.len()
                );
                if end_marker {
                    assert_eq!(
                        decode_lzma(&props, &encoded, None).unwrap(),
                        *data,
                        "len {} unknown size",
                        data.len()
                    );
                }
            }
            assert_eq!(
                decode_lzma_alone(&encode_lzma_alone(data, &props).unwrap()).unwrap(),
                *data
            );
        }
        // Repetitive data must actually shrink, substantially.
        let encoded = encode_lzma(&text(), &props, true).unwrap();
        assert!(
            encoded.len() < text().len() / 10,
            "text {} -> {}",
            text().len(),
            encoded.len()
        );
        let encoded = encode_lzma(&vec![0u8; 10_000], &props, false).unwrap();
        assert!(encoded.len() < 100, "zeros -> {}", encoded.len());
    }

    #[test]
    fn encode_custom_props_and_small_dictionary() {
        // Non-default lc/lp/pb and a 4 KiB dictionary: matches must
        // stay inside the window even when a longer match exists
        // farther back (decoder would reject the distance).
        let props = LzmaProps {
            lc: 0,
            lp: 2,
            pb: 0,
            dict_size: 4096,
        };
        let mut data = b"far away pattern ".repeat(10);
        data.extend_from_slice(&bin_data());
        data.extend_from_slice(&b"far away pattern ".repeat(10));
        for end_marker in [true, false] {
            let encoded = encode_lzma(&data, &props, end_marker).unwrap();
            assert_eq!(
                decode_lzma(&props, &encoded, Some(data.len() as u64)).unwrap(),
                data
            );
            if end_marker {
                assert_eq!(decode_lzma(&props, &encoded, None).unwrap(), data);
            }
        }
        // Every valid lc/lp/pb combination round-trips a small input.
        for lc in 0..=4u8 {
            for lp in 0..=(4 - lc) {
                for pb in [0u8, 2, 4] {
                    let p = LzmaProps {
                        lc,
                        lp,
                        pb,
                        dict_size: 1 << 16,
                    };
                    let encoded = encode_lzma(&text(), &p, true).unwrap();
                    assert_eq!(decode_lzma(&p, &encoded, None).unwrap(), text());
                }
            }
        }
        // Invalid properties are refused, not encoded.
        for p in [
            LzmaProps {
                lc: 4,
                lp: 1,
                pb: 2,
                dict_size: 4096,
            },
            LzmaProps {
                lc: 3,
                lp: 0,
                pb: 5,
                dict_size: 4096,
            },
        ] {
            assert!(encode_lzma(b"data", &p, true).is_err());
        }
    }

    #[test]
    fn mutations_never_panic() {
        // Deterministic single-byte mutations and truncations of real
        // streams: every call must return Ok or Err, never panic.
        let alone = fixture(include_str!("lzma_fixture_alone.hex"));
        let raw2 = fixture(include_str!("lzma_fixture_raw2.hex"));
        let xz = fixture(include_str!("xz_fixture_crc64.hex"));
        let mut state = 0x1234_5678u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..2000 {
            let (src, kind) = match next() % 3 {
                0 => (&alone, 0),
                1 => (&raw2, 1),
                _ => (&xz, 2),
            };
            let mut mutated = src.clone();
            let idx = (next() as usize) % mutated.len();
            mutated[idx] ^= (next() % 255 + 1) as u8;
            if next() % 4 == 0 {
                mutated.truncate((next() as usize) % (mutated.len() + 1));
            }
            match kind {
                0 => {
                    let _ = decode_lzma_alone(&mutated);
                }
                1 => {
                    let _ = decode_lzma2(&mutated, None, None);
                    let _ = decode_lzma2(&mutated, Some(22), Some(1750));
                }
                _ => {
                    let _ = crate::xz::decode_xz(&mutated);
                }
            }
        }
    }

    #[test]
    fn chief1111_lzma_alone_capped() {
        let props = LzmaProps {
            lc: 3,
            lp: 0,
            pb: 2,
            dict_size: 1 << 20,
        };
        let data = encode_lzma_alone(&vec![b'y'; 50_000], &props).unwrap();
        assert!(decode_lzma_alone_capped(&data, 49_999).is_err());
        assert_eq!(
            decode_lzma_alone_capped(&data, 50_000).unwrap().len(),
            50_000
        );
        assert_eq!(decode_lzma_alone(&data).unwrap().len(), 50_000);
    }
}
