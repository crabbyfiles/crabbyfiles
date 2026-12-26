//! QR Code generation from scratch (ISO/IEC 18004), std only.
//!
//! Scope: byte mode, error-correction level M, versions 1-10 (auto-selected
//! smallest that fits; max payload 213 bytes at version 10-M). That covers
//! pairing payloads (device name, fingerprint, address, PIN) with room to
//! spare. Reed-Solomon over GF(256) with primitive polynomial 0x11D,
//! block interleaving, all 8 masks evaluated with the spec penalty rules.
//!
//! Not implemented: other ECC levels, numeric/alphanumeric/kanji modes,
//! versions above 10, Micro QR, structured append. Generation only; there
//! is no decoder (pairing is verified by the Noise handshake + PIN, the QR
//! just carries the rendezvous data).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    /// Payload does not fit version 10-M byte mode (213 bytes).
    TooLong { len: usize, max: usize },
}
impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { len, max } => {
                write!(
                    f,
                    "payload of {len} bytes exceeds QR version 10-M byte capacity ({max})"
                )
            }
        }
    }
}
impl std::error::Error for QrError {}

/// Per-version ECC-M block table:
/// (total codewords, ECC codewords per block, group-1 blocks,
///  group-1 data codewords each, group-2 blocks, group-2 data codewords).
const ECC_M: [(usize, usize, usize, usize, usize, usize); 10] = [
    (26, 10, 1, 16, 0, 0),   // V1
    (44, 16, 1, 28, 0, 0),   // V2
    (70, 26, 1, 44, 0, 0),   // V3
    (100, 18, 2, 32, 0, 0),  // V4
    (134, 24, 2, 43, 0, 0),  // V5
    (172, 16, 4, 27, 0, 0),  // V6
    (196, 18, 4, 31, 0, 0),  // V7
    (242, 22, 2, 38, 2, 39), // V8
    (292, 22, 3, 36, 2, 37), // V9
    (346, 26, 4, 43, 1, 44), // V10
];
const REMAINDER_BITS: [usize; 10] = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0];
const ALIGNMENT_CENTERS: [&[usize]; 10] = [
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
];

fn data_codewords(version: usize) -> usize {
    let (_, _, g1, d1, g2, d2) = ECC_M[version - 1];
    g1 * d1 + g2 * d2
}

/// Byte-mode payload capacity of a version at ECC M. The character-count
/// field is 8 bits for versions 1-9 and 16 bits for version 10.
/// Versions outside the supported 1..=10 range have no capacity and
/// return 0 rather than panicking on the block-table index.
pub fn byte_capacity(version: usize) -> usize {
    if !(1..=10).contains(&version) {
        return 0;
    }
    let header_bits = 4 + if version >= 10 { 16 } else { 8 };
    (data_codewords(version) * 8 - header_bits) / 8
}

pub const MAX_PAYLOAD: usize = 213; // byte_capacity(10)

/// A finished QR symbol: `size` x `size` modules, row-major, `true` = dark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    size: usize,
    mask: u8,
    modules: Vec<bool>,
}

impl QrCode {
    pub fn version(&self) -> u8 {
        self.version
    }
    pub fn size(&self) -> usize {
        self.size
    }
    pub fn mask(&self) -> u8 {
        self.mask
    }
    /// Module at (x, y); out-of-range reads as light (quiet zone).
    pub fn get(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 || x as usize >= self.size || y as usize >= self.size {
            return false;
        }
        self.modules[y as usize * self.size + x as usize]
    }
    pub fn modules(&self) -> &[bool] {
        &self.modules
    }
    /// Standalone SVG with a quiet-zone border, for docs/sharing.
    /// `scale` is clamped to 1..=128 and `border` to 0..=64 before
    /// any dimension arithmetic, so extreme caller values can
    /// neither overflow nor produce an unbounded document.
    pub fn to_svg(&self, scale: usize, border: usize) -> String {
        let scale = scale.clamp(1, 128);
        let border = border.min(64);
        let dim = (self.size + border * 2) * scale;
        let mut out = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{dim}\" height=\"{dim}\" viewBox=\"0 0 {dim} {dim}\">\
             <rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\""
        );
        for y in 0..self.size {
            for x in 0..self.size {
                if self.get(x as i32, y as i32) {
                    out.push_str(&format!(
                        "M{} {}h{}v{}h-{}z",
                        (x + border) * scale,
                        (y + border) * scale,
                        scale,
                        scale,
                        scale
                    ));
                }
            }
        }
        out.push_str("\"/></svg>");
        out
    }
}

/// Encode bytes in byte mode at ECC M, smallest fitting version 1-10.
pub fn encode(data: &[u8]) -> Result<QrCode, QrError> {
    let version = (1..=10)
        .find(|&v| data.len() <= byte_capacity(v))
        .ok_or(QrError::TooLong {
            len: data.len(),
            max: MAX_PAYLOAD,
        })?;
    let data_cw = make_data_codewords(data, version);
    let all_cw = add_ecc_and_interleave(&data_cw, version);
    Ok(draw_symbol(&all_cw, version))
}

pub fn encode_text(text: &str) -> Result<QrCode, QrError> {
    encode(text.as_bytes())
}

// ---- bitstream ------------------------------------------------------------

struct BitBuffer {
    bits: Vec<bool>,
}
impl BitBuffer {
    fn push(&mut self, value: u32, len: usize) {
        for i in (0..len).rev() {
            self.bits.push((value >> i) & 1 != 0);
        }
    }
}

fn make_data_codewords(data: &[u8], version: usize) -> Vec<u8> {
    let capacity_bits = data_codewords(version) * 8;
    let mut bb = BitBuffer { bits: Vec::new() };
    bb.push(0b0100, 4); // byte mode
    bb.push(data.len() as u32, if version >= 10 { 16 } else { 8 });
    for &b in data {
        bb.push(b as u32, 8);
    }
    // Terminator + byte alignment + pad bytes 0xEC/0x11 alternating.
    let terminator = (capacity_bits - bb.bits.len()).min(4);
    bb.push(0, terminator);
    while bb.bits.len() % 8 != 0 {
        bb.push(0, 1);
    }
    let mut pad = 0xECu32;
    while bb.bits.len() < capacity_bits {
        bb.push(pad, 8);
        pad ^= 0xEC ^ 0x11;
    }
    bb.bits
        .chunks_exact(8)
        .map(|chunk| chunk.iter().fold(0u8, |acc, &bit| (acc << 1) | bit as u8))
        .collect()
}

// ---- Reed-Solomon over GF(256), poly 0x11D, generator 2 -------------------

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut z = 0u8;
    for _ in 0..8 {
        z = (z << 1) ^ if z >> 7 != 0 { 0x1D } else { 0 };
        if y >> 7 != 0 {
            z ^= x;
        }
        y <<= 1;
    }
    let _ = &mut x;
    z
}

/// Generator polynomial coefficients (highest degree first, leading 1
/// omitted) for `degree` ECC codewords.
fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut result = vec![0u8; degree];
    result[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            result[j] = gf_mul(result[j], root) ^ if j + 1 < degree { result[j + 1] } else { 0 };
        }
        root = gf_mul(root, 0x02);
    }
    result
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; divisor.len()];
    for &b in data {
        let factor = b ^ result.remove(0);
        result.push(0);
        for (i, &coef) in divisor.iter().enumerate() {
            result[i] ^= gf_mul(coef, factor);
        }
    }
    result
}

fn add_ecc_and_interleave(data: &[u8], version: usize) -> Vec<u8> {
    let (_, ecc_len, g1, d1, g2, d2) = ECC_M[version - 1];
    let divisor = rs_divisor(ecc_len);
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0;
    for (count, len) in [(g1, d1), (g2, d2)] {
        for _ in 0..count {
            let block_data = &data[pos..pos + len];
            pos += len;
            let mut block = block_data.to_vec();
            block.extend_from_slice(&rs_remainder(block_data, &divisor));
            blocks.push(block);
        }
    }
    // Interleave data codewords column-wise, then ECC codewords.
    let mut out = Vec::with_capacity(ECC_M[version - 1].0);
    let max_data = d1.max(d2);
    for i in 0..max_data {
        for (bi, block) in blocks.iter().enumerate() {
            let data_len = if bi < g1 { d1 } else { d2 };
            if i < data_len {
                out.push(block[i]);
            }
        }
    }
    for i in 0..ecc_len {
        for (bi, block) in blocks.iter().enumerate() {
            let data_len = if bi < g1 { d1 } else { d2 };
            out.push(block[data_len + i]);
        }
    }
    debug_assert_eq!(out.len(), ECC_M[version - 1].0);
    out
}

// ---- symbol drawing ---------------------------------------------------------

struct Canvas {
    size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}
impl Canvas {
    fn new(version: usize) -> Self {
        let size = version * 4 + 17;
        Self {
            size,
            modules: vec![false; size * size],
            function: vec![false; size * size],
        }
    }
    fn set_function(&mut self, x: i32, y: i32, dark: bool) {
        if x >= 0 && y >= 0 && (x as usize) < self.size && (y as usize) < self.size {
            let idx = y as usize * self.size + x as usize;
            self.modules[idx] = dark;
            self.function[idx] = true;
        }
    }
    fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }
}

fn draw_function_patterns(c: &mut Canvas, version: usize) {
    // Timing patterns (finders overwrite their parts below).
    for i in 0..c.size as i32 {
        let dark = i % 2 == 0;
        c.set_function(6, i, dark);
        c.set_function(i, 6, dark);
    }
    // Finder patterns with separators.
    let size = c.size as i32;
    for (cx, cy) in [(3, 3), (size - 4, 3), (3, size - 4)] {
        for dy in -4..=4i32 {
            for dx in -4..=4i32 {
                let dist = dx.abs().max(dy.abs());
                c.set_function(cx + dx, cy + dy, dist != 2 && dist != 4);
            }
        }
    }
    // Alignment patterns (skipping the three finder corners).
    let centers = ALIGNMENT_CENTERS[version - 1];
    for (i, &cy) in centers.iter().enumerate() {
        for (j, &cx) in centers.iter().enumerate() {
            let corner = (i == 0 && j == 0)
                || (i == 0 && j == centers.len() - 1)
                || (i == centers.len() - 1 && j == 0);
            if corner {
                continue;
            }
            for dy in -2..=2i32 {
                for dx in -2..=2i32 {
                    let dist = dx.abs().max(dy.abs());
                    c.set_function(cx as i32 + dx, cy as i32 + dy, dist != 1);
                }
            }
        }
    }
    // Reserve format information (drawn for real once the mask is known)
    // and draw version information for version >= 7.
    draw_format_bits(c, 0);
    if version >= 7 {
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = (version as u32) << 12 | rem;
        for i in 0..18 {
            let dark = (bits >> i) & 1 != 0;
            let a = c.size as i32 - 11 + (i % 3) as i32;
            let b = (i / 3) as i32;
            c.set_function(a, b, dark);
            c.set_function(b, a, dark);
        }
    }
}

/// 15-bit format information for ECC level M (indicator bits 00).
fn format_bits(mask: u8) -> u32 {
    let data = mask as u32; // (0b00 << 3) | mask
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | rem) ^ 0x5412
}

fn draw_format_bits(c: &mut Canvas, mask: u8) {
    let bits = format_bits(mask);
    let bit = |i: u32| (bits >> i) & 1 != 0;
    let size = c.size as i32;
    // First copy, around the top-left finder.
    for i in 0..6 {
        c.set_function(8, i, bit(i as u32));
    }
    c.set_function(8, 7, bit(6));
    c.set_function(8, 8, bit(7));
    c.set_function(7, 8, bit(8));
    for i in 9..15 {
        c.set_function(14 - i, 8, bit(i as u32));
    }
    // Second copy, split along the other two finders.
    for i in 0..8 {
        c.set_function(size - 1 - i, 8, bit(i as u32));
    }
    for i in 8..15 {
        c.set_function(8, size - 15 + i, bit(i as u32));
    }
    c.set_function(8, size - 8, true); // dark module
}

fn mask_condition(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (x / 3 + y / 2) % 2 == 0,
        5 => {
            let p = x * y;
            p % 2 + p % 3 == 0
        }
        6 => {
            let p = x * y;
            (p % 2 + p % 3) % 2 == 0
        }
        _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
    }
}

fn apply_mask(c: &mut Canvas, mask: u8) {
    for y in 0..c.size {
        for x in 0..c.size {
            let idx = y * c.size + x;
            if !c.function[idx] && mask_condition(mask, x, y) {
                c.modules[idx] = !c.modules[idx];
            }
        }
    }
}

fn draw_codewords(c: &mut Canvas, data: &[u8], version: usize) {
    let total_bits = data.len() * 8 + REMAINDER_BITS[version - 1];
    let mut i = 0usize; // bit index
    let size = c.size as i32;
    let mut right = size - 1;
    while right >= 1 {
        if right == 6 {
            right = 5; // skip vertical timing column
        }
        for vert in 0..size {
            for j in 0..2 {
                let x = right - j;
                let upward = (right + 1) & 2 == 0;
                let y = if upward { size - 1 - vert } else { vert };
                let idx = y as usize * c.size + x as usize;
                if !c.function[idx] && i < total_bits {
                    let dark = i < data.len() * 8 && (data[i / 8] >> (7 - i % 8)) & 1 != 0;
                    c.modules[idx] = dark;
                    i += 1;
                }
            }
        }
        right -= 2;
    }
    debug_assert_eq!(i, total_bits);
}

// ---- mask penalty evaluation (spec rules 1-4) -------------------------------

fn penalty_score(c: &Canvas) -> i32 {
    let size = c.size;
    let mut score = 0i32;
    // Rule 1: runs of >= 5 same-color modules in rows and columns.
    for y in 0..size {
        score += run_penalty((0..size).map(|x| c.get(x, y)));
    }
    for x in 0..size {
        score += run_penalty((0..size).map(|y| c.get(x, y)));
    }
    // Rule 2: 2x2 blocks of the same color.
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let v = c.get(x, y);
            if v == c.get(x + 1, y) && v == c.get(x, y + 1) && v == c.get(x + 1, y + 1) {
                score += 3;
            }
        }
    }
    // Rule 3: finder-like patterns 10111010000 / 00001011101.
    const PATTERN_A: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const PATTERN_B: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for y in 0..size {
        for x in 0..=size.saturating_sub(11) {
            let row: Vec<bool> = (0..11).map(|i| c.get(x + i, y)).collect();
            if row == PATTERN_A || row == PATTERN_B {
                score += 40;
            }
            let col: Vec<bool> = (0..11).map(|i| c.get(y, x + i)).collect();
            if col == PATTERN_A || col == PATTERN_B {
                score += 40;
            }
        }
    }
    // Rule 4: deviation of the dark-module ratio from 50%.
    let dark = c.modules.iter().filter(|&&m| m).count() as i64;
    let total = (size * size) as i64;
    let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
    if k > 0 {
        score += (k * 10) as i32;
    }
    score
}

fn run_penalty(modules: impl Iterator<Item = bool>) -> i32 {
    let mut score = 0;
    let mut run_color = None;
    let mut run_len = 0i32;
    for m in modules {
        if Some(m) == run_color {
            run_len += 1;
        } else {
            if run_len >= 5 {
                score += 3 + (run_len - 5);
            }
            run_color = Some(m);
            run_len = 1;
        }
    }
    if run_len >= 5 {
        score += 3 + (run_len - 5);
    }
    score
}

fn draw_symbol(data: &[u8], version: usize) -> QrCode {
    let mut best: Option<(i32, u8, Canvas)> = None;
    for mask in 0..8u8 {
        let mut c = Canvas::new(version);
        draw_function_patterns(&mut c, version);
        draw_codewords(&mut c, data, version);
        apply_mask(&mut c, mask);
        draw_format_bits(&mut c, mask);
        let score = penalty_score(&c);
        if best.as_ref().map(|(s, _, _)| score < *s).unwrap_or(true) {
            best = Some((score, mask, c));
        }
    }
    let (_, mask, canvas) = best.unwrap();
    QrCode {
        version: version as u8,
        size: canvas.size,
        mask,
        modules: canvas.modules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities_and_version_selection() {
        // Known byte-mode ECC-M capacities.
        let expected = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213];
        for v in 1..=10 {
            assert_eq!(byte_capacity(v), expected[v - 1], "version {v}");
            let qr = encode(&vec![b'a'; expected[v - 1]]).unwrap();
            assert_eq!(qr.version(), v as u8);
            assert_eq!(qr.size(), v * 4 + 17);
        }
        assert_eq!(MAX_PAYLOAD, 213);
        // Out-of-range versions report no capacity, never panic.
        assert_eq!(byte_capacity(0), 0);
        assert_eq!(byte_capacity(11), 0);
        assert_eq!(byte_capacity(usize::MAX), 0);
        assert!(matches!(
            encode(&vec![b'a'; 214]),
            Err(QrError::TooLong { len: 214, max: 213 })
        ));
        assert_eq!(encode(b"").unwrap().version(), 1);
        assert_eq!(encode(b"HELLO WORLD").unwrap().version(), 1);
    }

    #[test]
    fn data_codewords_known_vector() {
        // "HELLO WORLD" byte mode, version 1-M: mode 0100, count 00001011,
        // ASCII bytes, terminator, EC/11 padding. Hand-derived from spec.
        let cw = make_data_codewords(b"HELLO WORLD", 1);
        assert_eq!(
            cw,
            vec![
                0x40, 0xB4, 0x84, 0x54, 0xC4, 0xC4, 0xF2, 0x05, 0x74, 0xF5, 0x24, 0xC4, 0x40, 0xEC,
                0x11, 0xEC
            ]
        );
    }

    #[test]
    fn format_and_version_info_known_answers() {
        // Format information table, ECC M (spec): mask 0..7.
        let expected = [
            0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0,
        ];
        for mask in 0..8u8 {
            assert_eq!(format_bits(mask), expected[mask as usize], "mask {mask}");
        }
        // Version information (spec) for versions 7-10, via a drawn symbol:
        // read the 18 bits back from the bottom-left block.
        let expected_version = [0x07C94u32, 0x085BC, 0x09A99, 0x0A4D3];
        for (i, v) in (7..=10usize).enumerate() {
            let qr = encode(&vec![b'x'; byte_capacity(v)]).unwrap();
            let mut bits = 0u32;
            for j in 0..18 {
                if qr.get((j / 3) as i32, qr.size() as i32 - 11 + (j % 3) as i32) {
                    bits |= 1 << j;
                }
            }
            assert_eq!(bits, expected_version[i], "version {v}");
        }
    }

    #[test]
    fn gf_and_rs_syndrome() {
        assert_eq!(gf_mul(0x02, 0x80), 0x1D); // x^8 mod 0x11D
        assert_eq!(gf_mul(0x53, 0xCA), 0x8F);
        // Generator-polynomial coefficients as alpha exponents (spec
        // tables): degree 7 and degree 10.
        let alpha_pow = |e: usize| {
            let mut v = 1u8;
            for _ in 0..e {
                v = gf_mul(v, 0x02);
            }
            v
        };
        let d7: Vec<u8> = [87, 229, 146, 149, 238, 102, 21]
            .iter()
            .map(|&e| alpha_pow(e))
            .collect();
        assert_eq!(rs_divisor(7), d7);
        let d10: Vec<u8> = [251, 67, 46, 61, 118, 70, 64, 94, 32, 45]
            .iter()
            .map(|&e| alpha_pow(e))
            .collect();
        assert_eq!(rs_divisor(10), d10);
    }

    #[test]
    fn function_patterns_present() {
        let qr = encode(b"crabby-share pairing test").unwrap();
        let s = qr.size() as i32;
        // Finder centers and corners dark, separators light.
        for (cx, cy) in [(3, 3), (s - 4, 3), (3, s - 4)] {
            assert!(qr.get(cx, cy));
            assert!(qr.get(cx - 3, cy - 3));
            assert!(!qr.get(cx - 2, cy - 2));
        }
        assert!(!qr.get(7, 0)); // separator
        assert!(qr.get(6, 8)); // timing (even)
        assert!(!qr.get(6, 9)); // timing (odd) — format column is x=8, timing x=6
        assert!(qr.get(8, s - 8)); // dark module
                                   // Quiet zone reads light.
        assert!(!qr.get(-1, -1));
        assert!(!qr.get(s, s));
    }

    /// Independent inverse: unmask, read codewords back out of the matrix
    /// in zigzag order, deinterleave, verify each block's RS syndrome is
    /// zero and the payload round-trips. Catches placement/mask/interleave
    /// mistakes that pure structural checks would miss.
    fn decode_inverse(qr: &QrCode) -> Vec<u8> {
        let version = qr.version() as usize;
        let size = qr.size();
        // Rebuild the function-module map the same way the spec defines it.
        let mut probe = Canvas::new(version);
        draw_function_patterns(&mut probe, version);
        let mut bits: Vec<bool> = Vec::new();
        let s = size as i32;
        let mut right = s - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vert in 0..s {
                for j in 0..2 {
                    let x = right - j;
                    let upward = (right + 1) & 2 == 0;
                    let y = if upward { s - 1 - vert } else { vert };
                    let idx = y as usize * size + x as usize;
                    if !probe.function[idx] {
                        let mut dark = qr.get(x, y);
                        if mask_condition(qr.mask(), x as usize, y as usize) {
                            dark = !dark;
                        }
                        bits.push(dark);
                    }
                }
            }
            right -= 2;
        }
        let total_cw = ECC_M[version - 1].0;
        assert_eq!(bits.len(), total_cw * 8 + REMAINDER_BITS[version - 1]);
        assert!(
            bits[total_cw * 8..].iter().all(|&b| !b),
            "remainder bits zero"
        );
        let codewords: Vec<u8> = bits[..total_cw * 8]
            .chunks_exact(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b as u8))
            .collect();
        // Deinterleave into blocks.
        let (_, ecc_len, g1, d1, g2, d2) = ECC_M[version - 1];
        let nblocks = g1 + g2;
        let mut blocks: Vec<Vec<u8>> = vec![Vec::new(); nblocks];
        let mut pos = 0;
        for i in 0..d1.max(d2) {
            for (bi, block) in blocks.iter_mut().enumerate() {
                let data_len = if bi < g1 { d1 } else { d2 };
                if i < data_len {
                    block.push(codewords[pos]);
                    pos += 1;
                }
            }
        }
        for _ in 0..ecc_len {
            for block in blocks.iter_mut() {
                block.push(codewords[pos]);
                pos += 1;
            }
        }
        assert_eq!(pos, total_cw);
        // Syndrome: remainder of (data+ecc) divided by generator is zero.
        let divisor = rs_divisor(ecc_len);
        let mut data = Vec::new();
        for (bi, block) in blocks.iter().enumerate() {
            assert_eq!(
                rs_remainder(block, &divisor),
                vec![0u8; ecc_len],
                "block {bi} syndrome"
            );
            let data_len = if bi < g1 { d1 } else { d2 };
            data.extend_from_slice(&block[..data_len]);
        }
        // Parse byte-mode segment.
        let bit = |i: usize| (data[i / 8] >> (7 - i % 8)) & 1;
        let mode = (0..4).fold(0u32, |a, i| (a << 1) | bit(i) as u32);
        assert_eq!(mode, 0b0100);
        let count_bits = if version >= 10 { 16 } else { 8 };
        let count = (0..count_bits).fold(0usize, |a, i| (a << 1) | bit(4 + i) as usize);
        (0..count)
            .map(|i| (0..8).fold(0u8, |a, j| (a << 1) | bit(4 + count_bits + i * 8 + j)))
            .collect()
    }

    #[test]
    fn roundtrip_all_versions() {
        for v in 1..=10usize {
            let payload: Vec<u8> = (0..byte_capacity(v))
                .map(|i| (i * 37 + v * 11) as u8)
                .collect();
            let qr = encode(&payload).unwrap();
            assert_eq!(qr.version(), v as u8);
            assert_eq!(decode_inverse(&qr), payload, "version {v}");
        }
        for payload in [
            &b""[..],
            b"a",
            b"HELLO WORLD",
            b"crabby-share://pair?name=Roshan-PC&fp=3f9a-c41d-77e0-1b2c&pin=123456&addr=192.168.1.42:48123&v=2",
        ] {
            let qr = encode(payload).unwrap();
            assert_eq!(decode_inverse(&qr), payload);
        }
        // Deterministic: same input, same symbol (mask choice included).
        assert_eq!(
            encode(b"deterministic").unwrap(),
            encode(b"deterministic").unwrap()
        );
    }

    #[test]
    fn svg_output() {
        let qr = encode(b"svg").unwrap();
        let svg = qr.to_svg(4, 2);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("fill=\"#000000\""));
        assert!(svg.ends_with("</svg>"));
        // Extreme scale/border clamp instead of overflowing: the
        // result equals the explicit maximum (scale 128, border 64)
        // and stays bounded.
        let huge = qr.to_svg(usize::MAX, usize::MAX);
        assert_eq!(huge, qr.to_svg(128, 64));
        let dim = (qr.size() + 64 * 2) * 128;
        assert!(huge.contains(&format!("width=\"{dim}\"")));
        assert!(huge.len() < 1_000_000);
        // Scale 0 clamps up to 1 rather than collapsing the symbol.
        assert_eq!(qr.to_svg(0, 0), qr.to_svg(1, 0));
    }
}
