//! Colour management + image metadata planning: bounded ICC
//! profile header/tag-table parsing, rendering intents,
//! naive-CMYK soft-proof simulation with gamut reporting, and
//! bounded JPEG-segment / EXIF-TIFF metadata summaries
//! (`codecs` already inspects PNG metadata; EXIF payloads
//! were presence-only there).
//!
//! Everything parses untrusted bytes defensively: checked
//! offsets, capped counts, no unwraps on input data. Pure
//! Rust, no new dependencies.
//!
//! Honest limits: ICC parsing is a *summary* (header + tag
//! table), not a transform engine — no LUT evaluation; the
//! soft proof is a naive sRGB<->CMYK round trip with total-ink
//! limiting, useful for spotting oversaturated colours, not a
//! press-accurate proof; EXIF reads IFD0's common tags only.

use crate::canvas::{blend_over, clamp_or, Canvas};

/// Largest ICC profile accepted for parsing.
pub const MAX_ICC_BYTES: usize = 16 * 1024 * 1024;
/// Most ICC tags listed.
pub const MAX_ICC_TAGS: usize = 256;
/// Largest metadata blob (JPEG/EXIF) scanned.
pub const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
/// Most JPEG segments listed.
pub const MAX_METADATA_ITEMS: usize = 1_024;
/// Most EXIF IFD entries scanned.
pub const MAX_EXIF_ENTRIES: usize = 512;
/// Longest metadata string kept (chars).
pub const MAX_METADATA_STRING_CHARS: usize = 256;
/// Most pixels one soft-proof/gamut pass processes. A
/// consistent canvas can be 8192x8192 (67M px); sibling
/// modules cap canvas passes at 16.7M px.
pub const MAX_COLOR_MGMT_PIXELS: usize = 16_777_216;

fn canvas_ok(canvas: &Canvas) -> bool {
    crate::imaging::is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_COLOR_MGMT_PIXELS
}

/// ICC rendering intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderingIntent {
    Perceptual,
    RelativeColorimetric,
    Saturation,
    AbsoluteColorimetric,
}

impl RenderingIntent {
    pub fn label(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "perceptual",
            RenderingIntent::RelativeColorimetric => "relative-colorimetric",
            RenderingIntent::Saturation => "saturation",
            RenderingIntent::AbsoluteColorimetric => "absolute-colorimetric",
        }
    }

    pub fn from_label(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "perceptual" => Some(RenderingIntent::Perceptual),
            "relative" | "relative-colorimetric" => Some(RenderingIntent::RelativeColorimetric),
            "saturation" => Some(RenderingIntent::Saturation),
            "absolute" | "absolute-colorimetric" => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }

    /// ICC header intent code (0..=3).
    pub fn code(self) -> u32 {
        match self {
            RenderingIntent::Perceptual => 0,
            RenderingIntent::RelativeColorimetric => 1,
            RenderingIntent::Saturation => 2,
            RenderingIntent::AbsoluteColorimetric => 3,
        }
    }

    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(RenderingIntent::Perceptual),
            1 => Some(RenderingIntent::RelativeColorimetric),
            2 => Some(RenderingIntent::Saturation),
            3 => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn signature(bytes: &[u8], at: usize) -> Option<String> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(
        b.iter()
            .map(|&c| {
                if (0x20..=0x7e).contains(&c) {
                    c as char
                } else {
                    '?'
                }
            })
            .collect(),
    )
}

/// One ICC tag-table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IccTag {
    pub signature: String,
    pub offset: u32,
    pub size: u32,
}

/// Summary of an ICC profile: header fields + tag table.
#[derive(Clone, Debug, PartialEq)]
pub struct IccSummary {
    /// Declared profile size from the header.
    pub declared_size: u32,
    /// Actual byte length handed to the parser.
    pub actual_size: usize,
    pub version_major: u8,
    pub version_minor: u8,
    /// e.g. "mntr" (monitor), "prtr" (printer), "scnr".
    pub device_class: String,
    /// e.g. "RGB ", "CMYK", "GRAY".
    pub color_space: String,
    /// Profile connection space, usually "XYZ " or "Lab ".
    pub pcs: String,
    pub creator: String,
    pub rendering_intent: Option<RenderingIntent>,
    pub tags: Vec<IccTag>,
}

impl IccSummary {
    pub fn has_tag(&self, signature: &str) -> bool {
        self.tags.iter().any(|t| t.signature == signature)
    }

    /// True when the profile claims to be an RGB display
    /// profile — the common case for an embedded PNG/JPEG ICC.
    pub fn is_rgb_display(&self) -> bool {
        self.device_class == "mntr" && self.color_space.trim() == "RGB"
    }
}

/// MD5 (RFC 1321), for the ICC profile-ID fingerprint.
/// No dependency for one 16-byte digest.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, word) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Internal structure of a known ICC tag element type
/// (proof32): the type signature alone certifies nothing
/// — an XYZ element with no whole XYZNumber, a curv whose
/// count runs past the element, an mluc record pointing
/// outside, or an mft2 whose grid cannot fit are corrupt
/// however well they frame. Private types pass (forward
/// compat); a private tag carrying a standard type must
/// still carry that type whole.
fn icc_element_ok(element: &[u8], device_channels: usize) -> bool {
    let ty = &element[..4];
    let u32_at = |at: usize| -> Option<u32> {
        element
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u16_at = |at: usize| -> Option<u16> {
        element
            .get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    // Exact size, allowing zero padding to a 4-byte edge.
    let exact = |want: usize| {
        element.len() >= want && element.len() < want + 4 && element[want..].iter().all(|&b| b == 0)
    };
    // A 3x3 s15Fixed16 matrix is a real transform
    // (proof36, like the mAB matrix in proof35): not
    // all-zero (that collapses every colour to one
    // point) and entries bounded — colour matrices live
    // near unity, not at 100x.
    let matrix_ok = |at: usize| -> bool {
        let values: Vec<i32> = (0..9)
            .filter_map(|i| u32_at(at + i * 4).map(|v| v as i32))
            .collect();
        values.len() == 9
            && values.iter().any(|&v| v != 0)
            && values.iter().all(|&v| v.unsigned_abs() <= 8 << 16)
    };
    let xyz_ok = |at: usize| -> bool {
        // One XYZNumber: non-negative s15Fixed16
        // components, not all zero.
        let parts: Vec<i32> = (0..3)
            .filter_map(|i| u32_at(at + i * 4).map(|v| v as i32))
            .collect();
        parts.len() == 3 && parts.iter().all(|&v| v >= 0) && parts.iter().any(|&v| v > 0)
    };
    match ty {
        b"XYZ " => {
            element.len() >= 20
                && (element.len() - 8) % 12 == 0
                && (0..(element.len() - 8) / 12).all(|i| xyz_ok(8 + i * 12))
        }
        b"curv" => {
            let Some(count) = u32_at(8) else { return false };
            let count = count as usize;
            if !exact(12 + 2 * count) {
                return false;
            }
            match count {
                0 => true, // identity
                1 => u16_at(12).is_some_and(|gamma| gamma > 0),
                _ => (0..count - 1)
                    .all(|i| u16_at(12 + 2 * i).unwrap_or(0) <= u16_at(14 + 2 * i).unwrap_or(0)),
            }
        }
        b"para" => {
            let (Some(func), Some(reserved)) = (u16_at(8), u16_at(10)) else {
                return false;
            };
            let params = match func {
                0 => 1,
                1 => 3,
                2 => 4,
                3 => 5,
                4 => 7,
                _ => return false,
            };
            reserved == 0
                && exact(12 + 4 * params)
                && u32_at(12).is_some_and(|gamma| gamma as i32 > 0)
        }
        b"text" => {
            // Non-empty printable ASCII, one NUL, then only
            // zero padding.
            let body = &element[8..];
            match body.iter().position(|&b| b == 0) {
                Some(nul) => {
                    nul > 0
                        && body[..nul].iter().all(|&b| (0x20..=0x7e).contains(&b))
                        && body[nul..].iter().all(|&b| b == 0)
                }
                None => false,
            }
        }
        b"desc" => {
            // textDescriptionType: ASCII count+string,
            // Unicode code+count+string, Mac code+count+
            // 67-byte name. Every count must fit.
            let Some(ascii_count) = u32_at(8).map(|v| v as usize) else {
                return false;
            };
            if ascii_count == 0 {
                return false;
            }
            let ascii_end = 12usize.saturating_add(ascii_count);
            let Some(ascii) = element.get(12..ascii_end) else {
                return false;
            };
            if ascii.last() != Some(&0)
                || ascii[..ascii.len() - 1]
                    .iter()
                    .any(|&b| !(0x20..=0x7e).contains(&b))
            {
                return false;
            }
            let Some(unicode_count) = u32_at(ascii_end + 4).map(|v| v as usize) else {
                return false;
            };
            let mac_at = ascii_end + 8 + 2 * unicode_count;
            let Some(&mac_count) = element.get(mac_at + 2) else {
                return false;
            };
            mac_count <= 67 && exact(mac_at + 3 + 67)
        }
        b"mluc" => {
            let (Some(count), Some(record_size)) = (u32_at(8), u32_at(12)) else {
                return false;
            };
            if count == 0 || count > 256 || record_size != 12 {
                return false;
            }
            let records_end = 16 + 12 * count as usize;
            if records_end > element.len() {
                return false;
            }
            let mut seen: Vec<&[u8]> = Vec::new();
            for i in 0..count as usize {
                let at = 16 + i * 12;
                let lang_country = &element[at..at + 4];
                if seen.contains(&lang_country) {
                    return false;
                }
                seen.push(lang_country);
                let (Some(len), Some(off)) = (u32_at(at + 4), u32_at(at + 8)) else {
                    return false;
                };
                let (len, off) = (len as usize, off as usize);
                if !lang_country.iter().all(|&b| b.is_ascii_alphabetic())
                    || len == 0
                    || len % 2 != 0
                    || off < records_end
                    || off.checked_add(len).is_none_or(|end| end > element.len())
                {
                    return false;
                }
                // UTF-16BE, no lone surrogates or NULs.
                let units: Vec<u16> = element[off..off + len]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                if units.contains(&0) || char::decode_utf16(units).any(|r| r.is_err()) {
                    return false;
                }
            }
            true
        }
        b"sf32" => exact(44) && matrix_ok(8),
        b"sig " => exact(12) && element[8..12].iter().all(|&b| (0x20..=0x7e).contains(&b)),
        b"meas" => {
            // Observer, XYZ, geometry, flare (u16Fixed16
            // <= 1), illuminant type.
            exact(36)
                && u32_at(8).is_some_and(|v| v <= 2)
                && xyz_ok(12)
                && u32_at(24).is_some_and(|v| v <= 2)
                && u32_at(28).is_some_and(|v| v <= 0x0001_0000)
                && u32_at(32).is_some_and(|v| v <= 8)
        }
        b"view" => exact(36) && xyz_ok(8) && xyz_ok(20) && u32_at(32).is_some_and(|v| v <= 8),
        b"mft1" | b"mft2" => {
            if element.len() < 48 {
                return false;
            }
            let (input, output, grid) = (
                element[8] as usize,
                element[9] as usize,
                element[10] as usize,
            );
            if input == 0
                || input > 15
                || output == 0
                || output > 15
                || grid < 2
                || element[11] != 0
            {
                return false;
            }
            let Some(clut) = grid
                .checked_pow(input as u32)
                .and_then(|cells| cells.checked_mul(output))
            else {
                return false;
            };
            let want = if ty == b"mft1" {
                48usize
                    .checked_add(input * 256)
                    .and_then(|v| v.checked_add(clut))
                    .and_then(|v| v.checked_add(output * 256))
            } else {
                let (Some(in_entries), Some(out_entries)) = (u16_at(48), u16_at(50)) else {
                    return false;
                };
                if in_entries < 2 || out_entries < 2 {
                    return false;
                }
                52usize
                    .checked_add(input * in_entries as usize * 2)
                    .and_then(|v| v.checked_add(clut * 2))
                    .and_then(|v| v.checked_add(output * out_entries as usize * 2))
            };
            // The matrix at 12..48 is a real transform
            // (proof36), not a zero/huge collapse.
            want.is_some_and(|want| exact(want)) && matrix_ok(12)
        }
        b"mAB " | b"mBA " => {
            // Header: channels, reserved, offsets to B
            // curves / matrix / M curves / CLUT / A curves.
            // At depth (proof33): a curve slot holds an
            // array of one whole curve per channel (B/M:
            // output, A: input), the CLUT holds its full
            // grid data and no grid points for absent
            // channels, and sub-element extents are whole,
            // aligned, inside and non-overlapping.
            if element.len() < 32
                || element[8] == 0
                || element[8] > 15
                || element[9] == 0
                || element[9] > 15
            {
                return false;
            }
            if u16_at(10) != Some(0) {
                return false;
            }
            let (input, output) = (element[8] as usize, element[9] as usize);
            // One whole curv/para sub-element at `at`;
            // returns its padded extent end.
            let curve_end = |at: usize| -> Option<usize> {
                let sub = element.get(at..)?;
                if sub.len() < 8 || sub[4..8] != [0, 0, 0, 0] {
                    return None;
                }
                let size = match &sub[..4] {
                    b"curv" => {
                        let count = u32::from_be_bytes(sub.get(8..12)?.try_into().ok()?) as usize;
                        12usize.checked_add(count.checked_mul(2)?)?
                    }
                    b"para" => {
                        let func = u16::from_be_bytes(sub.get(8..10)?.try_into().ok()?);
                        let params = match func {
                            0 => 1,
                            1 => 3,
                            2 => 4,
                            3 => 5,
                            4 => 7,
                            _ => return None,
                        };
                        12 + 4 * params
                    }
                    _ => return None,
                };
                let padded = size.checked_add(3)? & !3;
                let slice = element.get(at..at.checked_add(padded)?)?;
                if slice[size..].iter().any(|&b| b != 0) || !icc_element_ok(slice, device_channels)
                {
                    return None;
                }
                Some(at + padded)
            };
            let mut extents: Vec<(usize, usize)> = Vec::new();
            for i in 0..5 {
                let Some(off) = u32_at(12 + i * 4).map(|v| v as usize) else {
                    return false;
                };
                if off == 0 {
                    continue;
                }
                if off < 32 || off % 4 != 0 || off + 8 > element.len() {
                    return false;
                }
                let end = match i {
                    0 | 2 | 4 => {
                        let channels = if i == 4 { input } else { output };
                        let mut at = off;
                        for _ in 0..channels {
                            match curve_end(at) {
                                Some(next) => at = next,
                                None => return false,
                            }
                        }
                        at
                    }
                    3 => {
                        // CLUT: 16 grid bytes, precision,
                        // 3 padding bytes, then grid data.
                        let Some(grid) = element.get(off..off + 16) else {
                            return false;
                        };
                        if grid[..input].iter().any(|&g| g < 2)
                            || grid[input..].iter().any(|&g| g != 0)
                        {
                            return false;
                        }
                        let Some(&precision) = element.get(off + 16) else {
                            return false;
                        };
                        if precision != 1 && precision != 2 {
                            return false;
                        }
                        if element.get(off + 17..off + 20) != Some(&[0, 0, 0][..]) {
                            return false;
                        }
                        let cells = grid[..input]
                            .iter()
                            .try_fold(1usize, |acc, &g| acc.checked_mul(g as usize));
                        let Some(data) = cells
                            .and_then(|c| c.checked_mul(output))
                            .and_then(|c| c.checked_mul(precision as usize))
                        else {
                            return false;
                        };
                        match off.checked_add(20).and_then(|v| v.checked_add(data)) {
                            Some(end) if end <= element.len() => end,
                            _ => return false,
                        }
                    }
                    _ => {
                        // Matrix: 12 s15Fixed16 values (3x3 +
                        // offsets). A real transform
                        // (proof35): the 3x3 is not all zero
                        // (that collapses every colour to the
                        // offset point) and entries are
                        // bounded — colour matrices live near
                        // unity, not at 100x.
                        if off + 48 > element.len() {
                            return false;
                        }
                        let values: Vec<i32> = (0..12)
                            .filter_map(|k| u32_at(off + k * 4).map(|v| v as i32))
                            .collect();
                        if values.len() != 12
                            || values[..9].iter().all(|&v| v == 0)
                            || values.iter().any(|&v| v.unsigned_abs() > 8 << 16)
                        {
                            return false;
                        }
                        off + 48
                    }
                };
                if extents.iter().any(|&(a, b)| off < b && a < end) {
                    return false;
                }
                extents.push((off, end));
            }
            // The element holds exactly its declared
            // sub-elements (proof35): every byte outside
            // the header and the extents is zero padding,
            // not unclaimed junk a reader must guess at.
            !extents.is_empty()
                && (32..element.len())
                    .all(|at| element[at] == 0 || extents.iter().any(|&(a, b)| at >= a && at < b))
        }
        b"ncl2" => {
            // Vendor flag, colour count, 32-byte prefix
            // and suffix, then one record per colour
            // (proof33): 32-byte name, 3 PCS coordinates,
            // and one device coordinate per device
            // channel. A header claiming colours whose
            // records are absent is not a named-colour
            // table.
            if element.len() < 80 {
                return false;
            }
            let name_ok = |name: &[u8]| {
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                name[..end].iter().all(|&b| (0x20..=0x7e).contains(&b))
                    && name[end..].iter().all(|&b| b == 0)
            };
            let Some(count) = u32_at(12).map(|v| v as usize) else {
                return false;
            };
            let record = 38 + 2 * device_channels;
            let want = count.checked_mul(record).and_then(|v| v.checked_add(80));
            u32_at(8).is_some_and(|v| v <= 1)
                && count >= 1
                && name_ok(&element[16..48])
                && name_ok(&element[48..80])
                && want.is_some_and(|want| exact(want))
                && (0..count).all(|i| {
                    let at = 80 + i * record;
                    name_ok(&element[at..at + 32])
                })
        }
        _ => true,
    }
}

/// Honest element bytes for a tag type, for test
/// fixtures across the proof rounds (proof32): profiles
/// in tests must carry whole elements, not type
/// signatures over zero bytes.
#[cfg(test)]
pub(crate) fn icc_test_element(ty: &[u8; 4]) -> Vec<u8> {
    let mut b = ty.to_vec();
    b.extend_from_slice(&[0; 4]);
    match ty {
        b"desc" => {
            b.extend_from_slice(&5u32.to_be_bytes());
            b.extend_from_slice(b"Crab\0");
            b.extend_from_slice(&[0; 8]); // Unicode code + count
            b.extend_from_slice(&[0; 3]); // Mac code + count
            b.extend_from_slice(&[0u8; 67]);
        }
        b"text" => b.extend_from_slice(b"Crab\0"),
        b"XYZ " => {
            for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        b"curv" => {
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(&0x0233u16.to_be_bytes());
        }
        b"mft2" => {
            b.extend_from_slice(&[3, 3, 2, 0]);
            for i in 0..9 {
                let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
                b.extend_from_slice(&v.to_be_bytes());
            }
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&vec![0u8; (3 * 2 + 8 * 3 + 3 * 2) * 2]);
        }
        b"ncl2" => {
            b.extend_from_slice(&[0; 4]); // vendor flag
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(&[0u8; 64]); // prefix + suffix
                                             // One whole record (proof33): name, PCS and
                                             // RGB device coordinates.
            let mut name = [0u8; 32];
            name[..4].copy_from_slice(b"Crab");
            b.extend_from_slice(&name);
            b.extend_from_slice(&[0; 12]);
        }
        b"para" => {
            b.extend_from_slice(&[0; 4]); // function 0, reserved
            b.extend_from_slice(&0x0002_3333u32.to_be_bytes());
        }
        b"mluc" => {
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(&12u32.to_be_bytes());
            b.extend_from_slice(b"enUS");
            b.extend_from_slice(&8u32.to_be_bytes());
            b.extend_from_slice(&28u32.to_be_bytes());
            for u in "Crab".encode_utf16() {
                b.extend_from_slice(&u.to_be_bytes());
            }
        }
        b"sf32" => {
            for i in 0..9 {
                let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        b"sig " => b.extend_from_slice(b"CRT "),
        b"meas" => {
            b.extend_from_slice(&1u32.to_be_bytes());
            for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                b.extend_from_slice(&v.to_be_bytes());
            }
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&1u32.to_be_bytes());
        }
        b"view" => {
            for _ in 0..2 {
                for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                    b.extend_from_slice(&v.to_be_bytes());
                }
            }
            b.extend_from_slice(&1u32.to_be_bytes());
        }
        b"mft1" => {
            b.extend_from_slice(&[3, 3, 2, 0]);
            // Identity matrix (proof36: a zero matrix is
            // not an honest LUT element).
            for i in 0..9 {
                let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
                b.extend_from_slice(&v.to_be_bytes());
            }
            b.extend_from_slice(&vec![0u8; 3 * 256 + 8 * 3 + 3 * 256]);
        }
        b"mAB " | b"mBA " => {
            b.extend_from_slice(&[3, 3, 0, 0]);
            b.extend_from_slice(&32u32.to_be_bytes());
            b.extend_from_slice(&[0; 16]);
            // B-curve array: one curve per output channel
            // (proof33).
            for _ in 0..3 {
                b.extend_from_slice(&icc_test_element(b"curv"));
            }
        }
        _ => b.extend_from_slice(&[0; 8]),
    }
    while b.len() % 4 != 0 {
        b.push(0);
    }
    b
}

/// The profile's own description strings (desc ASCII
/// and/or mluc records), for checking an embedding
/// container's claimed profile name against the profile
/// it actually carries (proof33). Empty when no desc tag
/// can be read; callers run `parse_icc` first.
pub(crate) fn icc_descriptions(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(count) = be_u32(bytes, 128).map(|v| v as usize) else {
        return out;
    };
    for i in 0..count.min(MAX_ICC_TAGS) {
        let at = 132 + i * 12;
        if bytes.get(at..at + 4) != Some(b"desc") {
            continue;
        }
        let (Some(offset), Some(size)) = (be_u32(bytes, at + 4), be_u32(bytes, at + 8)) else {
            continue;
        };
        let Some(element) = bytes.get(offset as usize..(offset + size) as usize) else {
            continue;
        };
        match element.get(..4) {
            Some(b"desc") => {
                if let Some(n) = be_u32(element, 8).map(|v| v as usize) {
                    if let Some(text) = element.get(12..12 + n.saturating_sub(1)) {
                        out.push(String::from_utf8_lossy(text).into_owned());
                    }
                }
            }
            Some(b"mluc") => {
                let records = be_u32(element, 8).unwrap_or(0) as usize;
                for r in 0..records.min(256) {
                    let rec = 16 + r * 12;
                    let (Some(len), Some(off)) =
                        (be_u32(element, rec + 4), be_u32(element, rec + 8))
                    else {
                        continue;
                    };
                    if let Some(raw) = element.get(off as usize..(off + len) as usize) {
                        let units: Vec<u16> = raw
                            .chunks_exact(2)
                            .map(|c| u16::from_be_bytes([c[0], c[1]]))
                            .collect();
                        if let Ok(text) = String::from_utf16(&units) {
                            out.push(text);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Honest mntr/RGB test profile (desc "Crab") built from
/// whole elements, for embedding fixtures (proof33).
#[cfg(test)]
pub(crate) fn icc_test_profile() -> Vec<u8> {
    let tags: [(&[u8; 4], &[u8; 4]); 9] = [
        (b"desc", b"desc"),
        (b"cprt", b"text"),
        (b"wtpt", b"XYZ "),
        (b"rXYZ", b"XYZ "),
        (b"gXYZ", b"XYZ "),
        (b"bXYZ", b"XYZ "),
        (b"rTRC", b"curv"),
        (b"gTRC", b"curv"),
        (b"bTRC", b"curv"),
    ];
    let elements: Vec<Vec<u8>> = tags.iter().map(|(_, ty)| icc_test_element(ty)).collect();
    let table_end = 132 + tags.len() * 12;
    let mut offsets = Vec::new();
    let mut at = table_end;
    for element in &elements {
        offsets.push(at);
        at += element.len();
    }
    let mut b = vec![0u8; at];
    let size = b.len() as u32;
    b[0..4].copy_from_slice(&size.to_be_bytes());
    b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes());
    b[12..16].copy_from_slice(b"mntr");
    b[16..20].copy_from_slice(b"RGB ");
    b[20..24].copy_from_slice(b"XYZ ");
    b[36..40].copy_from_slice(b"acsp");
    for (i, v) in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d]
        .iter()
        .enumerate()
    {
        b[68 + i * 4..72 + i * 4].copy_from_slice(&v.to_be_bytes());
    }
    b[80..84].copy_from_slice(b"CRAB");
    b[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
    for (i, (sig, _)) in tags.iter().enumerate() {
        let entry = 132 + i * 12;
        b[entry..entry + 4].copy_from_slice(*sig);
        b[entry + 4..entry + 8].copy_from_slice(&(offsets[i] as u32).to_be_bytes());
        b[entry + 8..entry + 12].copy_from_slice(&(elements[i].len() as u32).to_be_bytes());
        b[offsets[i]..offsets[i] + elements[i].len()].copy_from_slice(&elements[i]);
    }
    b
}

/// Complete DQT (0, 1) + DHT (DC/AC 0, 1) table segments
/// for JPEG fixtures (proof33: scans must name defined
/// tables, so honest fixtures carry them).
#[cfg(test)]
pub(crate) fn jpeg_test_tables() -> Vec<u8> {
    let seg = |marker: u8, payload: &[u8]| {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    };
    let mut dqt = Vec::new();
    for id in [0u8, 1] {
        dqt.push(id);
        dqt.extend_from_slice(&[16u8; 64]);
    }
    let mut dht = Vec::new();
    for id in [0x00u8, 0x10, 0x01, 0x11] {
        dht.push(id);
        let mut counts = [0u8; 16];
        counts[0] = 1;
        dht.extend_from_slice(&counts);
        dht.push(0);
    }
    [seg(0xdb, &dqt), seg(0xc4, &dht)].concat()
}

/// Parse an ICC profile summary. Requires the 128-byte header
/// and the `acsp` signature at offset 36; the tag table (when
/// present) must fit inside the buffer and every tag's data
/// range must too. Truncated/hostile tables are errors, never
/// panics.
pub fn parse_icc(bytes: &[u8]) -> Result<IccSummary, String> {
    if bytes.len() > MAX_ICC_BYTES {
        return Err("ICC profile too large".into());
    }
    if bytes.len() < 128 {
        return Err("ICC profile shorter than its 128-byte header".into());
    }
    if signature(bytes, 36).as_deref() != Some("acsp") {
        return Err("missing ICC 'acsp' signature".into());
    }
    let declared_size = be_u32(bytes, 0).ok_or("truncated ICC header")?;
    // The size field is the profile length: a mismatch
    // means truncation or trailing junk, and a profile
    // without even a tag-count word is not a profile.
    if declared_size as usize != bytes.len() || bytes.len() < 132 {
        return Err("ICC declared size does not match the profile length".into());
    }
    // Tag elements are 4-byte aligned and padded, so a
    // profile whose size is not a multiple of 4 is
    // truncated or carries trailing junk (proof29).
    if declared_size % 4 != 0 {
        return Err("ICC profile size is not 4-byte aligned".into());
    }
    let version = be_u32(bytes, 8).ok_or("truncated ICC header")?;
    let intent_code = be_u32(bytes, 64).ok_or("truncated ICC header")?;
    // An out-of-range intent mapped to None was
    // indistinguishable from absent, and non-printable
    // signatures collapsed distinct values onto "????"
    // (proof round 11).
    if intent_code > 3 {
        return Err("ICC rendering intent code is outside 0..=3".into());
    }
    let printable_sig = |at: usize| {
        bytes
            .get(at..at + 4)
            .is_some_and(|b| b.iter().all(|c| (0x20..=0x7e).contains(c)))
    };
    if !printable_sig(12) || !printable_sig(16) || !printable_sig(20) {
        return Err("ICC header signature is not printable ASCII".into());
    }
    if !printable_sig(80) && bytes.get(80..84) != Some(&[0, 0, 0, 0]) {
        return Err("ICC creator signature is not printable ASCII".into());
    }
    // CMM signature, same rule as creator (proof27);
    // all-zero is the honest absent.
    if !printable_sig(4) && bytes.get(4..8) != Some(&[0, 0, 0, 0]) {
        return Err("ICC CMM signature is not printable ASCII".into());
    }
    // Platform (40), manufacturer (48) and model (52)
    // signatures follow the same printable-or-zero rule
    // (proof29).
    for at in [40usize, 48, 52] {
        if !printable_sig(at) && bytes.get(at..at + 4) != Some(&[0, 0, 0, 0]) {
            return Err("ICC header signature is not printable ASCII".into());
        }
    }
    // Flags (44): only bits 0-1 are defined. Attributes
    // (56, u64): only bits 0-3. Reserved bits set means a
    // future/foreign profile this reader cannot honour
    // (proof29).
    let flags = be_u32(bytes, 44).ok_or("truncated ICC header")?;
    if flags & !0b11 != 0 {
        return Err("ICC profile flags have reserved bits set".into());
    }
    let attributes = u64::from_be_bytes(bytes[56..64].try_into().unwrap());
    if attributes & !0b1111 != 0 {
        return Err("ICC device attributes have reserved bits set".into());
    }
    // The PCS illuminant is D50 by definition: XYZ
    // (0.9642, 1.0, 0.8249) in s15Fixed16 (proof29).
    let illuminant: Vec<u32> = (0..3)
        .map(|i| be_u32(bytes, 68 + i * 4).unwrap_or(0))
        .collect();
    if illuminant != [0x0000_f6d6, 0x0001_0000, 0x0000_d32d] {
        return Err("ICC PCS illuminant is not D50".into());
    }
    // Creation date (six BE u16 at 24..36): all-zero is
    // "unknown"; anything else must be a real calendar
    // date/time, not e.g. 2023-02-29 (proof27).
    {
        let fields: Vec<u16> = (0..6)
            .map(|i| u16::from_be_bytes([bytes[24 + i * 2], bytes[25 + i * 2]]))
            .collect();
        if fields.iter().any(|&v| v != 0) {
            let (year, month, day, hour, minute, second) = (
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
            );
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let days = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 60 {
                return Err("ICC creation date is not a calendar date".into());
            }
        }
    }
    // Header semantics (proof24): a nonsense version,
    // unknown class/space/PCS signatures, or a nonzero
    // reserved tail is not a profile a transform could
    // use, however printable its bytes are.
    let version_major = bytes[8];
    // Byte 9 is two BCD digits (minor, bugfix); only
    // real ICC versions certify: 2.1, 4.0..=4.4, 5.0
    // (proof27: 4.15 / 5.9 / bugfix 0xF passed before).
    let (minor, bugfix) = (bytes[9] >> 4, bytes[9] & 0x0f);
    let known_version =
        bugfix <= 9 && matches!((version_major, minor), (2, 1) | (4, 0..=4) | (5, 0));
    if !known_version || bytes[10] != 0 || bytes[11] != 0 {
        return Err("ICC version is not a known ICC version".into());
    }
    const DEVICE_CLASSES: [&[u8; 4]; 7] = [
        b"mntr", b"prtr", b"scnr", b"link", b"spac", b"abst", b"nmcl",
    ];
    const COLOR_SPACES: [&[u8; 4]; 25] = [
        b"RGB ", b"CMYK", b"GRAY", b"XYZ ", b"Lab ", b"Luv ", b"YCbr", b"Yxy ", b"HSV ", b"HLS ",
        b"CMY ", b"2CLR", b"3CLR", b"4CLR", b"5CLR", b"6CLR", b"7CLR", b"8CLR", b"9CLR", b"ACLR",
        b"BCLR", b"CCLR", b"DCLR", b"ECLR", b"FCLR",
    ];
    if !DEVICE_CLASSES.contains(&&bytes[12..16].try_into().unwrap())
        || !COLOR_SPACES.contains(&&bytes[16..20].try_into().unwrap())
        || !matches!(&bytes[20..24], b"XYZ " | b"Lab ")
    {
        return Err("ICC device class/colour space/PCS signature is unknown".into());
    }
    // A monitor profile is RGB or GRAY; a CMYK "monitor"
    // is not a display profile however printable its
    // signatures are (proof27).
    if &bytes[12..16] == b"mntr" && !matches!(&bytes[16..20], b"RGB " | b"GRAY") {
        return Err("ICC monitor profile colour space is not RGB/GRAY".into());
    }
    if bytes[100..128].iter().any(|&b| b != 0) {
        return Err("ICC reserved header bytes are not zero".into());
    }

    let mut tags = Vec::new();
    if bytes.len() >= 132 {
        let count = be_u32(bytes, 128).ok_or("truncated ICC tag table")? as usize;
        if count == 0 {
            // A profile with no tags defines no transform
            // (proof24).
            return Err("ICC profile has no tags".into());
        }
        if count > MAX_ICC_TAGS {
            return Err(format!("ICC tag count {count} over cap {MAX_ICC_TAGS}"));
        }
        let table_end = 132usize
            .checked_add(count.checked_mul(12).ok_or("ICC tag table overflow")?)
            .ok_or("ICC tag table overflow")?;
        if table_end > bytes.len() {
            return Err("ICC tag table runs past the profile".into());
        }
        for i in 0..count {
            let at = 132 + i * 12;
            if !printable_sig(at) {
                return Err("ICC tag signature is not printable ASCII".into());
            }
            let sig = signature(bytes, at).ok_or("truncated ICC tag")?;
            // Duplicate signatures: readers disagree on
            // which entry wins (proof round 11).
            if tags.iter().any(|t: &IccTag| t.signature == sig) {
                return Err(format!("duplicate ICC tag {sig:?}"));
            }
            let offset = be_u32(bytes, at + 4).ok_or("truncated ICC tag")?;
            let size = be_u32(bytes, at + 8).ok_or("truncated ICC tag")?;
            let end = (offset as u64)
                .checked_add(size as u64)
                .ok_or("ICC tag overflow")?;
            if end > bytes.len() as u64 {
                return Err(format!("ICC tag {sig:?} data runs past the profile"));
            }
            // Tag data lives after the tag table; pointing
            // into the header/table (or nowhere, size 0 with
            // a wild offset) is corrupt, not a shared tag.
            // Every tag element carries an 8-byte type
            // signature + reserved word; a smaller element
            // defines nothing (proof27).
            if size < 8 || (offset as usize) < table_end {
                return Err(format!("ICC tag {sig:?} points into the header/table"));
            }
            if offset % 4 != 0 {
                return Err(format!("ICC tag {sig:?} offset is not 4-byte aligned"));
            }
            // Every tag element starts with a type signature
            // and a reserved word that must be zero; an
            // element without them defines nothing a reader
            // could dispatch on (proof29).
            if !printable_sig(offset as usize)
                || bytes.get(offset as usize + 4..offset as usize + 8) != Some(&[0, 0, 0, 0])
            {
                return Err(format!("ICC tag {sig:?} element header is invalid"));
            }
            // A known tag's element type must be the type
            // that tag is defined to carry (proof31): a
            // wtpt pointing at a desc element is not a
            // white point, however well it frames. Private
            // tags may carry private types. A shared
            // element must satisfy every tag sharing it,
            // since each tag is checked against it.
            let element_type = &bytes[offset as usize..offset as usize + 4];
            let type_ok = match sig.as_str() {
                "desc" | "targ" => matches!(element_type, b"desc" | b"mluc"),
                "cprt" => matches!(element_type, b"text" | b"mluc"),
                "wtpt" | "bkpt" | "rXYZ" | "gXYZ" | "bXYZ" | "lumi" => element_type == b"XYZ ",
                "rTRC" | "gTRC" | "bTRC" | "kTRC" | "gamt" => {
                    matches!(element_type, b"curv" | b"para")
                }
                "A2B0" | "A2B1" | "A2B2" | "B2A0" | "B2A1" | "B2A2" => {
                    matches!(element_type, b"mft1" | b"mft2" | b"mAB " | b"mBA ")
                }
                "ncl2" => element_type == b"ncl2",
                "chad" => element_type == b"sf32",
                "tech" => element_type == b"sig ",
                "meas" => element_type == b"meas",
                "view" => element_type == b"view",
                _ => true,
            };
            if !type_ok {
                return Err(format!(
                    "ICC tag {sig:?} element type does not match the tag"
                ));
            }
            // The element's internal structure must be
            // whole for its type (proof32).
            let device_channels = match &bytes[16..20] {
                b"GRAY" => 1,
                b"CMYK" | b"4CLR" => 4,
                b"2CLR" => 2,
                b"5CLR" => 5,
                b"6CLR" => 6,
                b"7CLR" => 7,
                b"8CLR" => 8,
                b"9CLR" => 9,
                b"ACLR" => 10,
                b"BCLR" => 11,
                b"CCLR" => 12,
                b"DCLR" => 13,
                b"ECLR" => 14,
                b"FCLR" => 15,
                _ => 3,
            };
            if !icc_element_ok(
                &bytes[offset as usize..(offset + size) as usize],
                device_channels,
            ) {
                return Err(format!("ICC tag {sig:?} element structure is invalid"));
            }
            // Distinct tags may share one identical element,
            // but a partial overlap (or containment at a
            // different size) leaves readers disagreeing on
            // the element boundaries (proof29).
            for prev in &tags {
                let (prev_end, end) = (
                    prev.offset as u64 + prev.size as u64,
                    offset as u64 + size as u64,
                );
                let overlaps = (offset as u64) < prev_end && (prev.offset as u64) < end;
                let identical = prev.offset == offset && prev.size == size;
                if overlaps && !identical {
                    return Err(format!("ICC tag {sig:?} partially overlaps another tag"));
                }
            }
            tags.push(IccTag {
                signature: sig,
                offset,
                size,
            });
        }
        // Required-tag sets per device class (proof30): a
        // desc-only "monitor profile" defines no transform
        // a reader could apply, however well it frames.
        // desc/cprt everywhere; wtpt for the device/space
        // classes; a real transform — matrix/TRC tags or
        // A2B0 for input/display, both directions for
        // output/space, A2B0 for link/abstract, ncl2 for
        // named colour.
        let has = |sig: &str| tags.iter().any(|t| t.signature == sig);
        let class = &bytes[12..16];
        let space = &bytes[16..20];
        let matrix_transform = if space == b"RGB " {
            ["rXYZ", "gXYZ", "bXYZ", "rTRC", "gTRC", "bTRC"]
                .iter()
                .all(|sig| has(sig))
        } else if space == b"GRAY" {
            has("kTRC")
        } else {
            false
        };
        let required_ok = has("desc")
            && has("cprt")
            && match class {
                b"mntr" | b"scnr" => has("wtpt") && (has("A2B0") || matrix_transform),
                b"prtr" | b"spac" => has("wtpt") && has("A2B0") && has("B2A0"),
                b"link" | b"abst" => has("A2B0"),
                b"nmcl" => has("ncl2"),
                _ => false,
            };
        if !required_ok {
            return Err("ICC profile is missing required tags for its device class".into());
        }
    }

    // Profile ID (84..100): all-zero is absent; anything
    // else is the MD5 fingerprint of the whole profile
    // with flags (44..48), rendering intent (64..68) and
    // the ID itself zeroed. Arbitrary nonzero bytes claim
    // an identity the profile does not have (proof31).
    if bytes[84..100].iter().any(|&b| b != 0) {
        let mut zeroed = bytes.to_vec();
        zeroed[44..48].fill(0);
        zeroed[64..68].fill(0);
        zeroed[84..100].fill(0);
        if md5(&zeroed) != bytes[84..100] {
            return Err("ICC profile ID is not the profile MD5 fingerprint".into());
        }
    }

    Ok(IccSummary {
        declared_size,
        actual_size: bytes.len(),
        version_major: (version >> 24) as u8,
        version_minor: ((version >> 20) & 0x0f) as u8,
        device_class: signature(bytes, 12).unwrap_or_default(),
        color_space: signature(bytes, 16).unwrap_or_default(),
        pcs: signature(bytes, 20).unwrap_or_default(),
        // The all-zero creator is absent, not "????".
        creator: if bytes.get(80..84) == Some(&[0, 0, 0, 0]) {
            String::new()
        } else {
            signature(bytes, 80).unwrap_or_default()
        },
        rendering_intent: RenderingIntent::from_code(intent_code),
        tags,
    })
}

/// Naive sRGB -> CMYK (each 0..=1). Black maps to K=1.
fn naive_cmyk(color: u32) -> (f32, f32, f32, f32) {
    let r = ((color >> 16) & 0xff) as f32 / 255.0;
    let g = ((color >> 8) & 0xff) as f32 / 255.0;
    let b = (color & 0xff) as f32 / 255.0;
    let k = 1.0 - r.max(g).max(b);
    if k >= 1.0 {
        return (0.0, 0.0, 0.0, 1.0);
    }
    let d = 1.0 - k;
    ((1.0 - r - k) / d, (1.0 - g - k) / d, (1.0 - b - k) / d, k)
}

/// Naive CMYK -> sRGB ARGB with the given alpha byte.
fn naive_srgb(c: f32, m: f32, y: f32, k: f32, alpha: u32) -> u32 {
    let chan = |v: f32| -> u32 {
        let v = clamp_or(v, 0.0, 1.0, 0.0);
        let k = clamp_or(k, 0.0, 1.0, 0.0);
        ((1.0 - v) * (1.0 - k) * 255.0).round() as u32
    };
    ((alpha & 0xff) << 24) | (chan(c) << 16) | (chan(m) << 8) | chan(y)
}

/// Total ink coverage 0..=4 for a colour's naive CMYK.
/// A fully transparent pixel lays down no ink: its stored
/// RGB is invisible and must not report an ink load.
pub fn naive_total_ink(color: u32) -> f32 {
    // Ink scales with alpha: an alpha-1 black lays down
    // almost nothing, not a full K plate (proof26).
    let alpha = (color >> 24) as f32 / 255.0;
    if alpha == 0.0 {
        return 0.0;
    }
    let (c, m, y, k) = naive_cmyk(color);
    (c + m + y + k) * alpha
}

fn valid_ink_limit(ink_limit: f32) -> bool {
    (1.0..=4.0).contains(&ink_limit)
}

/// Simulate one pixel through a CMYK soft proof: convert,
/// scale CMY down proportionally when total ink exceeds
/// `ink_limit` (1..=4; outside it the pixel is returned
/// unchanged rather than proofed at a clamped/defaulted
/// limit, proof24), convert back. Intent adjusts
/// the simulation slightly: Saturation boosts saturation
/// before conversion, Perceptual compresses towards mid-grey
/// by 5%, colorimetric intents pass through. Alpha preserved;
/// fully transparent pixels canonicalise to transparent
/// black (their stored RGB is not a colour to proof).
pub fn soft_proof_pixel(color: u32, intent: RenderingIntent, ink_limit: f32) -> u32 {
    let alpha = (color >> 24) & 0xff;
    if alpha == 0 {
        return 0;
    }
    if !valid_ink_limit(ink_limit) {
        return color;
    }
    let limit = ink_limit;
    let prepared = match intent {
        RenderingIntent::Saturation => {
            // Push each channel away from the mean by 10%.
            let (r, g, b) = (
                ((color >> 16) & 0xff) as f32,
                ((color >> 8) & 0xff) as f32,
                (color & 0xff) as f32,
            );
            let mean = (r + g + b) / 3.0;
            let push = |v: f32| (mean + (v - mean) * 1.1).clamp(0.0, 255.0).round() as u32;
            (alpha << 24) | (push(r) << 16) | (push(g) << 8) | push(b)
        }
        RenderingIntent::Perceptual => {
            let grey = 0xff80_8080;
            crate::canvas::lerp_color(color, grey, 0.05)
        }
        _ => color,
    };
    let (mut c, mut m, mut y, k) = naive_cmyk(prepared);
    let ink = c + m + y + k;
    if ink > limit {
        let cmy = c + m + y;
        if cmy > 0.0 {
            let scale = ((limit - k).max(0.0)) / cmy;
            c *= scale;
            m *= scale;
            y *= scale;
        }
    }
    naive_srgb(c, m, y, k, alpha)
}

/// Apply [`soft_proof_pixel`] to every pixel; returns how
/// many changed. Inconsistent canvases are left alone.
pub fn apply_soft_proof(canvas: &mut Canvas, intent: RenderingIntent, ink_limit: f32) -> usize {
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        return 0;
    }
    let mut changed = 0;
    for px in &mut canvas.pixels {
        let proofed = soft_proof_pixel(*px, intent, ink_limit);
        if proofed != *px {
            *px = proofed;
            changed += 1;
        }
    }
    changed
}

/// Gamut summary for a canvas under an ink limit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GamutReport {
    pub total_pixels: u64,
    /// Pixels whose naive total ink exceeds the limit (and
    /// which are at least half opaque).
    pub out_of_gamut: u64,
    pub max_ink: f32,
    pub ink_limit: f32,
}

impl GamutReport {
    pub fn out_fraction(&self) -> f32 {
        if self.total_pixels == 0 {
            0.0
        } else {
            // Fields are pub: a forged report cannot claim
            // a fraction past 1.
            (self.out_of_gamut as f64 / self.total_pixels as f64).min(1.0) as f32
        }
    }
}

pub fn gamut_report(canvas: &Canvas, ink_limit: f32) -> GamutReport {
    let mut report = GamutReport {
        total_pixels: 0,
        out_of_gamut: 0,
        max_ink: 0.0,
        ink_limit,
    };
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        // Zeroed refusal, like an inconsistent canvas; the
        // limit reported is the one asked for, not a
        // clamped substitute (proof24).
        return report;
    }
    let limit = ink_limit;
    for &px in &canvas.pixels {
        report.total_pixels += 1;
        if (px >> 24) & 0xff < 128 {
            continue;
        }
        let ink = naive_total_ink(px);
        report.max_ink = report.max_ink.max(ink);
        if ink > limit {
            report.out_of_gamut += 1;
        }
    }
    report
}

/// A same-size mask canvas: opaque magenta where the source
/// is out of gamut, transparent elsewhere (the classic gamut
/// warning overlay). `None` for an inconsistent canvas.
pub fn gamut_warning_mask(canvas: &Canvas, ink_limit: f32) -> Option<Canvas> {
    // Full consistency, not just buffer length: Canvas::new
    // clamps dimensions, so a 10000x1 hand-built canvas
    // would otherwise yield a silently truncated 8192x1 mask.
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        return None;
    }
    let limit = ink_limit;
    let mut mask = Canvas::new(canvas.width, canvas.height, 0);
    for (dst, &src) in mask.pixels.iter_mut().zip(&canvas.pixels) {
        if (src >> 24) & 0xff >= 128 && naive_total_ink(src) > limit {
            *dst = 0xffff_00ff;
        }
    }
    Some(mask)
}

/// Composite the gamut warning over a copy of the canvas
/// (50% magenta), leaving the original untouched.
pub fn gamut_warning_overlay(canvas: &Canvas, ink_limit: f32) -> Option<Canvas> {
    let mask = gamut_warning_mask(canvas, ink_limit)?;
    let mut out = canvas.clone();
    for (dst, &m) in out.pixels.iter_mut().zip(&mask.pixels) {
        if m != 0 {
            *dst = blend_over(*dst, 0x80ff_00ff);
        }
    }
    Some(out)
}

// ----------------------------------------------------------------
// Metadata: PNG chunks, JPEG segments, EXIF
// ----------------------------------------------------------------

/// One JPEG marker segment (APPn/COM carry metadata).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JpegSegment {
    /// Marker byte after 0xFF, e.g. 0xE1 for APP1 (EXIF/XMP).
    pub marker: u8,
    /// Segment length including its 2 length bytes (0 for
    /// standalone markers like RSTn/SOI/EOI).
    pub length: u16,
}

impl JpegSegment {
    pub fn label(&self) -> String {
        match self.marker {
            0xD8 => "SOI".into(),
            0xD9 => "EOI".into(),
            0xDA => "SOS".into(),
            0xDB => "DQT".into(),
            0xC4 => "DHT".into(),
            0xFE => "COM".into(),
            0xE0..=0xEF => format!("APP{}", self.marker - 0xE0),
            0xC8 => "JPG".into(),
            0xCC => "DAC".into(),
            0xC0..=0xCF => format!("SOF{}", self.marker - 0xC0),
            other => format!("FF{other:02X}"),
        }
    }

    pub fn is_metadata(&self) -> bool {
        (0xE0..=0xEF).contains(&self.marker) || self.marker == 0xFE
    }
}

/// Progressive completeness (proof31): every frame
/// component has an initial DC scan and initial AC
/// coverage of coefficients 1..=63.
fn jpeg_progressive_complete(sof_ids: &[u8], dc_done: &[u8], ac_mask: &[(u8, u64)]) -> bool {
    // Bits 1..=63 set.
    const FULL_AC: u64 = u64::MAX << 1;
    !sof_ids.is_empty()
        && sof_ids.iter().all(|id| {
            dc_done.contains(id)
                && ac_mask
                    .iter()
                    .find(|(cid, _)| cid == id)
                    .is_some_and(|(_, mask)| *mask == FULL_AC)
        })
}

/// XMP packet well-formedness (proof35): the APP1 packet
/// is one XML document whose root is xmpmeta or RDF.
/// Bounded tokenizer: no DOCTYPE (the entity-expansion
/// surface), only the five predefined entities and valid
/// character references, quoted non-duplicate attributes,
/// matched tags, depth/element caps. A namespace header
/// over garbage is not metadata a reader could use.
fn xmp_packet_ok(packet: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(packet) else {
        return false;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return false;
    }
    // Entity/character references in a text or attribute
    // run: predefined names or a valid scalar only.
    let refs_ok = |run: &str| -> bool {
        let mut rest = run;
        while let Some(at) = rest.find('&') {
            let Some(end) = rest[at..].find(';') else {
                return false;
            };
            let name = &rest[at + 1..at + end];
            let ok = match name {
                "amp" | "lt" | "gt" | "quot" | "apos" => true,
                _ => {
                    let scalar = if let Some(hex) = name.strip_prefix("#x") {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = name.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        None
                    };
                    scalar
                        .and_then(char::from_u32)
                        .is_some_and(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                }
            };
            if !ok {
                return false;
            }
            rest = &rest[at + end + 1..];
        }
        true
    };
    let name_ok = |name: &str| -> bool {
        let mut chars = name.chars();
        chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
            && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            && !name.starts_with(':')
            && !name.ends_with(':')
            && name.matches(':').count() <= 1
    };
    let bytes = text.as_bytes();
    let mut at = 0usize;
    let mut stack: Vec<&str> = Vec::new();
    let mut root_seen = false;
    let mut elements = 0usize;
    while at < bytes.len() {
        if bytes[at] != b'<' {
            let end = text[at..].find('<').map_or(bytes.len(), |i| at + i);
            let run = &text[at..end];
            if run.contains("]]>") || !refs_ok(run) {
                return false;
            }
            // Character data lives inside the root only.
            if stack.is_empty() && !run.trim().is_empty() {
                return false;
            }
            at = end;
            continue;
        }
        let rest = &text[at..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            let Some(end) = comment.find("-->") else {
                return false;
            };
            if comment[..end].contains("--") {
                return false;
            }
            at += 4 + end + 3;
            continue;
        }
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            if stack.is_empty() {
                return false;
            }
            let Some(end) = cdata.find("]]>") else {
                return false;
            };
            at += 9 + end + 3;
            continue;
        }
        if rest.starts_with("<!") {
            // DOCTYPE and friends: refused, not expanded.
            return false;
        }
        if let Some(pi) = rest.strip_prefix("<?") {
            let Some(end) = pi.find("?>") else {
                return false;
            };
            let target = pi[..end].split_whitespace().next().unwrap_or("");
            if !name_ok(target) || target.eq_ignore_ascii_case("xml") && at != 0 {
                return false;
            }
            at += 2 + end + 2;
            continue;
        }
        // A start, empty-element or end tag: find its '>'
        // honouring quoted attribute values.
        let mut i = at + 1;
        let mut quote = 0u8;
        while i < bytes.len() {
            match (quote, bytes[i]) {
                (0, b'"' | b'\'') => quote = bytes[i],
                (q, b) if b == q => quote = 0,
                (0, b'>') => break,
                (0, b'<') => return false,
                _ => {}
            }
            i += 1;
        }
        if i >= bytes.len() || quote != 0 {
            return false;
        }
        let tag = &text[at + 1..i];
        at = i + 1;
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim_end();
            if !name_ok(name) || stack.pop() != Some(name) {
                return false;
            }
            continue;
        }
        let (tag, self_closing) = match tag.strip_suffix('/') {
            Some(stripped) => (stripped, true),
            None => (tag, false),
        };
        let mut parts = tag.splitn(2, |c: char| c.is_whitespace());
        let name = parts.next().unwrap_or("");
        if !name_ok(name) {
            return false;
        }
        // Attributes: name = "value" pairs, no duplicates,
        // no raw '<' (already excluded) or bare '&'.
        let mut attrs: Vec<&str> = Vec::new();
        let mut rest = parts.next().unwrap_or("").trim_start();
        while !rest.is_empty() {
            let Some(eq) = rest.find('=') else {
                return false;
            };
            let attr = rest[..eq].trim_end();
            if !name_ok(attr) || attrs.contains(&attr) {
                return false;
            }
            attrs.push(attr);
            rest = rest[eq + 1..].trim_start();
            let Some(&q) = rest.as_bytes().first() else {
                return false;
            };
            if q != b'"' && q != b'\'' {
                return false;
            }
            let Some(end) = rest[1..].find(q as char) else {
                return false;
            };
            if rest[1..1 + end].contains('<') || !refs_ok(&rest[1..1 + end]) {
                return false;
            }
            rest = rest[1 + end + 1..].trim_start();
        }
        elements += 1;
        if elements > 4096 || stack.len() >= 64 {
            return false;
        }
        if stack.is_empty() {
            if root_seen {
                return false; // a second root
            }
            root_seen = true;
            let local = name.rsplit(':').next().unwrap_or(name);
            if local != "xmpmeta" && local != "RDF" {
                return false;
            }
        }
        if !self_closing {
            stack.push(name);
        }
    }
    root_seen && stack.is_empty()
}

/// The main packet's `xmpNote:HasExtendedXMP` GUID
/// (proof36): attribute- or element-form declarations
/// must name one 32-hex GUID. A malformed or conflicting
/// declaration is an error, not an absent one; a mere
/// mention in character data declares nothing.
fn xmp_declared_extended_guid(packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let text = std::str::from_utf8(packet).unwrap_or("");
    let mut declared: Option<Vec<u8>> = None;
    let mut rest = text;
    while let Some(at) = rest.find("HasExtendedXMP") {
        let before = &rest[..at];
        let after = rest[at + "HasExtendedXMP".len()..].trim_start();
        rest = &rest[at + "HasExtendedXMP".len()..];
        // A closing tag declares nothing.
        if let Some(lt) = before.rfind('<') {
            let between = &before[lt + 1..];
            if between.starts_with('/')
                && between[1..]
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            {
                continue;
            }
        }
        let value = if let Some(eq) = after.strip_prefix('=') {
            let eq = eq.trim_start();
            let Some(&quote) = eq.as_bytes().first() else {
                continue;
            };
            if quote != b'"' && quote != b'\'' {
                continue;
            }
            let Some(end) = eq[1..].find(quote as char) else {
                continue;
            };
            &eq[1..1 + end]
        } else if let Some(body) = after.strip_prefix('>') {
            let Some(end) = body.find('<') else {
                continue;
            };
            body[..end].trim()
        } else {
            continue;
        };
        if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("JPEG XMP HasExtendedXMP GUID is not 32 hex chars".into());
        }
        let guid = value.to_ascii_lowercase().into_bytes();
        match &declared {
            None => declared = Some(guid),
            Some(seen) if *seen != guid => {
                return Err("JPEG XMP HasExtendedXMP declarations conflict".into());
            }
            _ => {}
        }
    }
    Ok(declared)
}

/// Extended-XMP completeness and agreement (proof35,
/// proof36): chunks sharing one GUID/full-length must
/// tile the extended packet exactly, the GUID must be
/// the one the main packet declares (and a declaration
/// must have its extension), and the reassembled
/// packet is itself well-formed XMP — a partial,
/// undeclared or garbage extension is not metadata.
fn validate_extended_xmp(
    chunks: &Option<(Vec<u8>, u32, Vec<(u32, Vec<u8>)>)>,
    declared: &Option<Vec<u8>>,
) -> Result<(), String> {
    let Some((guid, full, ranges)) = chunks else {
        return if declared.is_some() {
            Err("JPEG XMP HasExtendedXMP declaration has no extended packet".into())
        } else {
            Ok(())
        };
    };
    match declared {
        None => return Err("JPEG extended XMP is not declared by the main packet".into()),
        Some(want) if !guid.eq_ignore_ascii_case(want) => {
            return Err("JPEG extended XMP GUID does not match the main packet".into());
        }
        _ => {}
    }
    let mut sorted: Vec<&(u32, Vec<u8>)> = ranges.iter().collect();
    sorted.sort_by_key(|(offset, _)| *offset);
    let mut packet = Vec::new();
    for (offset, data) in sorted {
        if *offset as usize != packet.len() {
            return Err("JPEG extended XMP chunks do not tile the packet".into());
        }
        packet.extend_from_slice(data);
    }
    if packet.len() != *full as usize {
        return Err("JPEG extended XMP packet is incomplete".into());
    }
    if !xmp_packet_ok(&packet) {
        return Err("JPEG extended XMP packet is not well-formed XMP".into());
    }
    Ok(())
}

/// Whether an EXIF TIFF block carries a thumbnail
/// (proof36): a JPEGInterchangeFormat pair in IFD0 or
/// a next-IFD, or strip/tile image data in a next-IFD
/// (the thumbnail IFD). Callers run `parse_exif_tiff`
/// first; reads stay checked regardless.
fn exif_has_thumbnail(bytes: &[u8]) -> bool {
    let little = match &bytes[..2.min(bytes.len())] {
        b"II" => true,
        b"MM" => false,
        _ => return false,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b = bytes.get(at..at.checked_add(2)?)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b = bytes.get(at..at.checked_add(4)?)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    let mut ifd = u32_at(4).unwrap_or(0) as usize;
    let mut first = true;
    for _ in 0..65 {
        if ifd == 0 {
            return false;
        }
        let Some(count) = u16_at(ifd).map(|v| v as usize) else {
            return false;
        };
        for i in 0..count {
            let Some(tag) = u16_at(ifd + 2 + i * 12) else {
                return false;
            };
            if tag == 0x0201 || (!first && matches!(tag, 0x0111 | 0x0144)) {
                return true;
            }
        }
        first = false;
        let Some(next) = u32_at(ifd + 2 + count * 12) else {
            return false;
        };
        ifd = next as usize;
    }
    false
}

/// Photoshop APP13 image-resource records (proof36):
/// after the `Photoshop 3.0\0` header, whole `8BIM`
/// records (id, Pascal name padded to an even field,
/// size, data padded to even) tile the segment exactly.
/// A header over truncated records is not Photoshop
/// metadata a reader could use.
fn photoshop_irb_ok(records: &[u8]) -> bool {
    if records.is_empty() {
        return false;
    }
    let mut at = 0usize;
    while at < records.len() {
        // Signature, resource id, name-length byte.
        if records.get(at..at + 4) != Some(b"8BIM".as_slice()) || at + 7 > records.len() {
            return false;
        }
        let name_len = records[at + 6] as usize;
        let name_field = if name_len == 0 {
            2
        } else {
            (1 + name_len + 1) & !1
        };
        let size_at = at + 6 + name_field;
        let Some(size) = records
            .get(size_at..size_at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        else {
            return false;
        };
        let data_at = size_at + 4;
        let padded = size + (size % 2);
        if data_at
            .checked_add(padded)
            .is_none_or(|end| end > records.len())
        {
            return false;
        }
        at = data_at + padded;
    }
    at == records.len()
}

/// APP2 ICC completeness + payload (proof34): the set
/// must be whole, and reassembled by sequence number it
/// must be a profile `parse_icc` accepts — a complete
/// sequence of garbage is not a colour profile.
fn validate_jpeg_icc(icc_chunks: &Option<(u8, Vec<(u8, Vec<u8>)>)>) -> Result<(), String> {
    let Some((count, chunks)) = icc_chunks else {
        return Ok(());
    };
    if chunks.len() != *count as usize {
        return Err("JPEG ICC APP2 sequence is incomplete".into());
    }
    let total: usize = chunks.iter().map(|(_, data)| data.len()).sum();
    if total > MAX_ICC_BYTES {
        return Err("JPEG ICC APP2 profile is too large".into());
    }
    let mut profile = Vec::with_capacity(total);
    for seq in 1..=*count {
        let (_, data) = chunks
            .iter()
            .find(|(seen, _)| *seen == seq)
            .ok_or("JPEG ICC APP2 sequence is incomplete")?;
        profile.extend_from_slice(data);
    }
    parse_icc(&profile).map_err(|e| format!("JPEG ICC APP2 profile is invalid: {e}"))?;
    Ok(())
}

/// List JPEG segments up to SOS (scan data is not walked).
/// Bounded and checked against truncation. Embedded
/// thumbnails (EXIF, JFXX) recurse into this reader, so
/// nesting depth is capped (proof36): a thumbnail
/// inside a thumbnail inside ... is hostile framing,
/// not an image.
pub fn list_jpeg_segments(bytes: &[u8]) -> Result<Vec<JpegSegment>, String> {
    thread_local! {
        static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    let depth = DEPTH.with(|d| d.get());
    if depth >= 8 {
        return Err("JPEG embedded thumbnails nest too deeply".into());
    }
    DEPTH.with(|d| d.set(depth + 1));
    let result = list_jpeg_segments_inner(bytes);
    DEPTH.with(|d| d.set(depth));
    result
}

fn list_jpeg_segments_inner(bytes: &[u8]) -> Result<Vec<JpegSegment>, String> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err("JPEG too large to scan".into());
    }
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("not a JPEG (missing SOI)".into());
    }
    let mut segments = vec![JpegSegment {
        marker: 0xD8,
        length: 0,
    }];
    // Semantic state (proof29): one frame, unique table
    // ids, one JFIF header, one Exif/XMP APP1.
    let mut seen_sof = false;
    let mut sof_marker = 0u8;
    let mut sof_height = 0u16;
    let mut sof_precision = 0u8;
    let mut seen_dnl = false;
    let mut sof_ids: Vec<u8> = Vec::new();
    let mut seen_jfif = false;
    let mut jfif_thumbnail = false;
    let mut seen_jfxx = false;
    // One thumbnail across carriers (proof36): JFIF,
    // JFXX and EXIF thumbnails do not coexist.
    let mut exif_thumbnail = false;
    // Progressive multi-scan state (proof31): scans seen,
    // initial DC components, initial AC coefficient masks,
    // and whether DRI was set since the last scan (tables
    // and restart interval may be redefined between scans).
    let mut scan_count = 0usize;
    let mut dc_done: Vec<u8> = Vec::new();
    let mut ac_mask: Vec<(u8, u64)> = Vec::new();
    let mut dri_since_scan = false;
    let mut seen_exif_app1 = false;
    let mut seen_xmp_app1 = false;
    let mut dqt_ids: Vec<u8> = Vec::new();
    let mut dht_ids: Vec<u8> = Vec::new();
    // Tables actually defined (proof33): dqt_ids/dht_ids
    // reset between progressive scans for duplicate
    // detection, but a defined table stays defined (and
    // may be redefined) for later scans. SOF component
    // quantiser selectors are checked against these at
    // each scan.
    let mut defined_dqt: Vec<u8> = Vec::new();
    let mut defined_dht: Vec<u8> = Vec::new();
    let mut sof_quants: Vec<(u8, u8)> = Vec::new();
    // Restart interval (proof30): unique DRI, and restart
    // markers in the scan only when one is set.
    let mut restart_interval: Option<u16> = None;
    // APP2 ICC_PROFILE sequence state (proof30, payload
    // proof34): (declared chunk count, (sequence, bytes)
    // chunks seen). The reassembled payload must be a
    // profile parse_icc accepts.
    let mut icc_chunks: Option<(u8, Vec<(u8, Vec<u8>)>)> = None;
    // Extended-XMP state (proof35, proof36): (GUID,
    // full length, (offset, data) chunks) tiling one
    // packet, plus the GUID the main packet declares.
    let mut extended_xmp: Option<(Vec<u8>, u32, Vec<(u32, Vec<u8>)>)> = None;
    let mut xmp_declared_guid: Option<Vec<u8>> = None;
    let mut at = 2usize;
    loop {
        if segments.len() >= MAX_METADATA_ITEMS {
            return Err("too many JPEG segments".into());
        }
        // Markers may be preceded by fill 0xFF bytes.
        if bytes.get(at) != Some(&0xFF) {
            return Err(format!("expected JPEG marker at {at}"));
        }
        while bytes.get(at + 1) == Some(&0xFF) {
            at += 1;
        }
        let marker = *bytes.get(at + 1).ok_or("truncated JPEG marker")?;
        if marker == 0x00 || marker == 0xD8 {
            return Err(format!("unexpected JPEG marker FF{marker:02X}"));
        }
        if marker == 0xD9 {
            if at + 2 != bytes.len() {
                return Err("trailing bytes after JPEG EOI".into());
            }
            validate_jpeg_icc(&icc_chunks)?;
            validate_extended_xmp(&extended_xmp, &xmp_declared_guid)?;
            if seen_sof
                && sof_marker == 0xC2
                && !jpeg_progressive_complete(&sof_ids, &dc_done, &ac_mask)
            {
                return Err("JPEG progressive frame is incomplete".into());
            }
            if seen_sof && sof_height == 0 && !seen_dnl {
                return Err("JPEG zero-height frame has no DNL".into());
            }
            // A frame with no scan is not an image
            // (proof33); SOI+EOI claims no frame and stays
            // the pinned minimal Ok.
            if seen_sof && scan_count == 0 {
                return Err("JPEG frame has no scan".into());
            }
            segments.push(JpegSegment { marker, length: 0 });
            return Ok(segments);
        }
        // Arithmetic conditioning (DAC), hierarchical
        // DHP/EXP, JPG/JPGn and reserved markers have no
        // Huffman-frame semantics this reader can certify
        // (proof32); DNL only follows the first scan.
        if marker == 0xCC
            || marker == 0xDE
            || marker == 0xDF
            || marker == 0xC8
            || (0xF0..=0xFD).contains(&marker)
            || (0x02..=0xBF).contains(&marker)
        {
            return Err(format!("unsupported JPEG marker FF{marker:02X}"));
        }
        if marker == 0xDC {
            return Err("JPEG DNL segment does not follow the first scan".into());
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            // Restart/TEM markers only occur inside scan
            // data; before SOS they are corrupt (proof24).
            return Err(format!("JPEG restart/TEM marker FF{marker:02X} before SOS"));
        }
        let hi = *bytes.get(at + 2).ok_or("truncated JPEG segment")? as u16;
        let lo = *bytes.get(at + 3).ok_or("truncated JPEG segment")? as u16;
        let length = (hi << 8) | lo;
        if length < 2 {
            return Err("JPEG segment length under 2".into());
        }
        let next = at
            .checked_add(2)
            .and_then(|v| v.checked_add(length as usize))
            .ok_or("JPEG segment overflow")?;
        if next > bytes.len() {
            return Err(format!("JPEG segment FF{marker:02X} runs past the file"));
        }
        // Segment lengths must match marker semantics
        // (proof29): a DQT/DHT/SOF/SOS whose length
        // disagrees with its own header is not a segment
        // a decoder could use, however well it frames.
        let payload = &bytes[at + 4..next];
        // Differential/hierarchical (SOF5/6/7) and
        // arithmetic (SOF9/10/11/13/14/15) frames are not
        // Huffman frames this reader can certify (proof32).
        if matches!(marker, 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            return Err(format!("unsupported JPEG frame marker FF{marker:02X}"));
        }
        let is_sof = matches!(marker, 0xC0..=0xC3);
        if is_sof {
            if seen_sof {
                return Err("JPEG has more than one frame (SOF)".into());
            }
            seen_sof = true;
            sof_marker = marker;
            if payload.len() < 6 {
                return Err("JPEG SOF segment is truncated".into());
            }
            let precision = payload[0];
            let height = u16::from_be_bytes([payload[1], payload[2]]);
            let width = u16::from_be_bytes([payload[3], payload[4]]);
            let components = payload[5] as usize;
            // Baseline (SOF0) is 8-bit only; extended /
            // progressive (SOF1/SOF2) allow 8 or 12
            // (proof30).
            let precision_ok = match marker {
                0xC0 => precision == 8,
                0xC1 | 0xC2 => matches!(precision, 8 | 12),
                // Lossless precision is 2..=16 (proof32).
                _ => (2..=16).contains(&precision),
            };
            sof_height = height;
            sof_precision = precision;
            // Height 0 is defined later by DNL (proof32);
            // width has no such escape.
            if !precision_ok
                || width == 0
                || !(1..=4).contains(&components)
                || payload.len() != 6 + 3 * components
            {
                return Err("JPEG SOF header is inconsistent".into());
            }
            let mut sampling_sum = 0usize;
            for i in 0..components {
                let (id, sampling, quant) =
                    (payload[6 + 3 * i], payload[7 + 3 * i], payload[8 + 3 * i]);
                if sof_ids.contains(&id)
                    || sampling >> 4 == 0
                    || sampling >> 4 > 4
                    || sampling & 0x0f == 0
                    || sampling & 0x0f > 4
                    || quant > 3
                {
                    return Err("JPEG SOF component spec is inconsistent".into());
                }
                sampling_sum += (sampling >> 4) as usize * (sampling & 0x0f) as usize;
                sof_ids.push(id);
                sof_quants.push((id, quant));
            }
            // The interleaved MCU holds at most 10 blocks.
            if sampling_sum > 10 {
                return Err("JPEG SOF sampling factors exceed the MCU limit".into());
            }
        }
        match marker {
            0xDB => {
                // DQT: whole 65-byte (8-bit) or 129-byte
                // (16-bit) tables, unique ids.
                let mut rest = payload;
                if rest.is_empty() {
                    return Err("JPEG DQT segment is empty".into());
                }
                while !rest.is_empty() {
                    let (precision, id) = (rest[0] >> 4, rest[0] & 0x0f);
                    let table = match precision {
                        0 => 65,
                        1 => 129,
                        _ => return Err("JPEG DQT precision is invalid".into()),
                    };
                    if id > 3 || rest.len() < table {
                        return Err("JPEG DQT table is truncated".into());
                    }
                    if dqt_ids.contains(&id) {
                        return Err("JPEG has a duplicate DQT table id".into());
                    }
                    dqt_ids.push(id);
                    if !defined_dqt.contains(&id) {
                        defined_dqt.push(id);
                    }
                    // A zero quantiser divides by zero in
                    // every decoder (proof30).
                    let values = &rest[1..table];
                    let zero = if precision == 0 {
                        values.contains(&0)
                    } else {
                        values.chunks_exact(2).any(|v| v == [0, 0])
                    };
                    if zero {
                        return Err("JPEG DQT table has a zero quantiser".into());
                    }
                    rest = &rest[table..];
                }
            }
            0xC4 => {
                // DHT: class/id, 16 counts, that many symbols.
                let mut rest = payload;
                if rest.is_empty() {
                    return Err("JPEG DHT segment is empty".into());
                }
                while !rest.is_empty() {
                    if rest.len() < 17 {
                        return Err("JPEG DHT table is truncated".into());
                    }
                    let (class, id) = (rest[0] >> 4, rest[0] & 0x0f);
                    if class > 1 || id > 3 {
                        return Err("JPEG DHT class/id is invalid".into());
                    }
                    if dht_ids.contains(&rest[0]) {
                        return Err("JPEG has a duplicate DHT table id".into());
                    }
                    dht_ids.push(rest[0]);
                    if !defined_dht.contains(&rest[0]) {
                        defined_dht.push(rest[0]);
                    }
                    let symbols: usize = rest[1..17].iter().map(|&c| c as usize).sum();
                    if symbols > 256 || rest.len() < 17 + symbols {
                        return Err("JPEG DHT symbol counts do not match its length".into());
                    }
                    // A real Huffman table (proof30): at
                    // least one code, Kraft sum within the
                    // code space, no duplicate symbols, DC
                    // symbols are magnitude categories
                    // 0..=11 and AC size nibbles are <= 10
                    // (0x00 EOB / 0xF0 ZRL excepted by their
                    // zero size).
                    let kraft: u32 = rest[1..17]
                        .iter()
                        .enumerate()
                        .map(|(i, &c)| (c as u32) << (15 - i))
                        .sum();
                    let table_symbols = &rest[17..17 + symbols];
                    let mut seen_symbols: Vec<u8> = Vec::new();
                    let symbol_bad = table_symbols.iter().any(|&s| {
                        let dup = seen_symbols.contains(&s);
                        seen_symbols.push(s);
                        dup || (class == 0 && s > 11) || (class == 1 && s & 0x0f > 10)
                    });
                    if symbols == 0 || kraft > 1 << 16 || symbol_bad {
                        return Err("JPEG DHT table is not a valid Huffman table".into());
                    }
                    rest = &rest[17 + symbols..];
                }
            }
            0xDA => {
                if payload.is_empty() {
                    return Err("JPEG SOS segment is truncated".into());
                }
                // A scan needs its frame, and this reader
                // certifies one complete scan: every frame
                // component, once, with in-range Huffman
                // selectors (proof30).
                if !seen_sof {
                    return Err("JPEG SOS segment has no preceding frame".into());
                }
                validate_jpeg_icc(&icc_chunks)?;
                validate_extended_xmp(&extended_xmp, &xmp_declared_guid)?;
                let components = payload[0] as usize;
                // Sequential: one scan, every component.
                // Progressive (proof31): many scans, each a
                // subset of the frame.
                if !(1..=4).contains(&components)
                    || payload.len() != 4 + 2 * components
                    || (sof_marker != 0xC2 && components != sof_ids.len())
                    || (sof_marker != 0xC2 && scan_count > 0)
                {
                    return Err("JPEG SOS header is inconsistent".into());
                }
                let mut ids: Vec<u8> = Vec::new();
                for i in 0..components {
                    let (id, tables) = (payload[1 + 2 * i], payload[2 + 2 * i]);
                    if ids.contains(&id)
                        || !sof_ids.contains(&id)
                        || tables >> 4 > 3
                        || tables & 0x0f > 3
                        // Lossless scans use only the DC
                        // table selector (proof32).
                        || (sof_marker == 0xC3 && tables & 0x0f != 0)
                    {
                        return Err("JPEG SOS component spec is inconsistent".into());
                    }
                    ids.push(id);
                }
                // Spectral parameters: sequential scans are
                // Ss=0, Se=63, Ah=Al=0. Progressive scans
                // (proof31) are DC (Ss=Se=0, interleaved) or
                // AC (Ss>=1, one component, Ss<=Se<=63);
                // successive-approximation refinement steps
                // Al = Ah - 1.
                let (ss, se, ah_al) = (
                    payload[1 + 2 * components],
                    payload[2 + 2 * components],
                    payload[3 + 2 * components],
                );
                let (ah, al) = (ah_al >> 4, ah_al & 0x0f);
                let params_ok = if sof_marker == 0xC3 {
                    // Lossless (proof32): Ss is the
                    // predictor 1..=7, Se=0, Ah=0, Al the
                    // point transform under the precision.
                    (1..=7).contains(&ss) && se == 0 && ah == 0 && al < sof_precision
                } else if sof_marker == 0xC2 {
                    ah <= 13
                        && al <= 13
                        && (ah == 0 || al + 1 == ah)
                        && if ss == 0 {
                            se == 0
                        } else {
                            components == 1 && ss <= se && se <= 63
                        }
                } else {
                    ss == 0 && se == 63 && ah_al == 0
                };
                if !params_ok {
                    return Err("JPEG SOS spectral parameters are inconsistent".into());
                }
                // Table-reference completeness (proof33):
                // every selector this scan actually uses
                // names a table defined before the scan.
                // Sequential scans use both Huffman tables;
                // progressive DC/AC scans use one (the other
                // nibble is unused); lossless uses DC only
                // and no quantiser table.
                for i in 0..components {
                    let (id, tables) = (payload[1 + 2 * i], payload[2 + 2 * i]);
                    if sof_marker != 0xC3 {
                        let quant = sof_quants
                            .iter()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, q)| *q)
                            .unwrap_or(0xff);
                        if !defined_dqt.contains(&quant) {
                            return Err("JPEG scan names an undefined quantiser table".into());
                        }
                    }
                    let (dc, ac) = (tables >> 4, tables & 0x0f);
                    let need_dc = sof_marker != 0xC2 || ss == 0;
                    let need_ac = match sof_marker {
                        0xC2 => ss != 0,
                        0xC3 => false,
                        _ => true,
                    };
                    if (need_dc && !defined_dht.contains(&dc))
                        || (need_ac && !defined_dht.contains(&(0x10 | ac)))
                    {
                        return Err("JPEG scan names an undefined Huffman table".into());
                    }
                }
                scan_count += 1;
                // Initial (Ah=0) scans count toward
                // progressive completeness; refinement scans
                // refine coverage they do not create.
                if sof_marker == 0xC2 && ah == 0 {
                    if ss == 0 {
                        for id in &ids {
                            if !dc_done.contains(id) {
                                dc_done.push(*id);
                            }
                        }
                    } else {
                        let entry = match ac_mask.iter_mut().find(|(cid, _)| *cid == ids[0]) {
                            Some(entry) => entry,
                            None => {
                                ac_mask.push((ids[0], 0));
                                ac_mask.last_mut().unwrap()
                            }
                        };
                        for coeff in ss..=se {
                            entry.1 |= 1u64 << coeff;
                        }
                    }
                }
            }
            0xDD => {
                if payload.len() != 2 {
                    return Err("JPEG DRI segment is not one restart interval".into());
                }
                // Unique before a scan; redefinable
                // between progressive scans (proof31).
                if dri_since_scan {
                    return Err("JPEG has more than one restart interval".into());
                }
                dri_since_scan = true;
                restart_interval = Some(u16::from_be_bytes([payload[0], payload[1]]));
            }
            0xE0 => {
                // APP0 is the JFIF/JFXX header; an anonymous
                // APP0 or a self-contradictory JFIF header
                // (units, density, thumbnail size) is corrupt.
                if payload.starts_with(b"JFXX\0") {
                    // Extension header (proof31): follows
                    // the JFIF header, once, and its
                    // thumbnail is structurally whole —
                    // 0x10 a complete embedded JPEG, 0x11 a
                    // palette thumbnail (768-byte palette +
                    // w*h indices), 0x13 an RGB thumbnail
                    // (w*h*3). Anything else is a thumbnail
                    // no reader could render.
                    if !seen_jfif || seen_jfxx {
                        return Err("JPEG JFXX header does not follow JFIF once".into());
                    }
                    // One thumbnail (proof35): a JFIF header
                    // already carrying thumbnail pixels and a
                    // JFXX thumbnail leave readers disagreeing
                    // which thumbnail is the thumbnail.
                    if jfif_thumbnail {
                        return Err("JPEG has both JFIF and JFXX thumbnails".into());
                    }
                    if exif_thumbnail {
                        return Err("JPEG has both EXIF and JFXX thumbnails".into());
                    }
                    seen_jfxx = true;
                    let thumb_ok = match payload.get(5) {
                        Some(0x10) => {
                            // A whole embedded JPEG
                            // (proof36), like the EXIF
                            // thumbnail: SOI/EOI around
                            // garbage is not a thumbnail.
                            list_jpeg_segments(&payload[6..]).is_ok()
                        }
                        Some(0x11) => {
                            payload.len() >= 8
                                && payload[6] > 0
                                && payload[7] > 0
                                && payload.len()
                                    == 8 + 768 + payload[6] as usize * payload[7] as usize
                        }
                        Some(0x13) => {
                            payload.len() >= 8
                                && payload[6] > 0
                                && payload[7] > 0
                                && payload.len()
                                    == 8 + payload[6] as usize * payload[7] as usize * 3
                        }
                        _ => false,
                    };
                    if !thumb_ok {
                        return Err("JPEG JFXX thumbnail is inconsistent".into());
                    }
                } else if payload.starts_with(b"JFIF\0") {
                    if seen_jfif {
                        return Err("JPEG has more than one JFIF header".into());
                    }
                    seen_jfif = true;
                    if payload.len() < 14 {
                        return Err("JPEG JFIF header is truncated".into());
                    }
                    let (major, minor, units) = (payload[5], payload[6], payload[7]);
                    let x_density = u16::from_be_bytes([payload[8], payload[9]]);
                    let y_density = u16::from_be_bytes([payload[10], payload[11]]);
                    let thumb = payload[12] as usize * payload[13] as usize * 3;
                    // JFIF versions are 1.0, 1.1 and 1.2; a
                    // thumbnail has both dimensions or
                    // neither (proof35).
                    if major != 1
                        || minor > 2
                        || (payload[12] == 0) != (payload[13] == 0)
                        || units > 2
                        || x_density == 0
                        || y_density == 0
                        || payload.len() != 14 + thumb
                    {
                        return Err("JPEG JFIF header is inconsistent".into());
                    }
                    jfif_thumbnail = payload[12] > 0;
                    if jfif_thumbnail && exif_thumbnail {
                        return Err("JPEG has both EXIF and JFIF thumbnails".into());
                    }
                } else {
                    return Err("JPEG APP0 segment is not a JFIF/JFXX header".into());
                }
            }
            0xE1 => {
                // APP1 Exif/XMP headers must carry the block
                // they announce, once (proof29).
                if let Some(tiff) = payload.strip_prefix(b"Exif\0\0") {
                    if seen_exif_app1 {
                        return Err("JPEG has more than one Exif APP1 segment".into());
                    }
                    seen_exif_app1 = true;
                    parse_exif_tiff(tiff).map_err(|e| format!("JPEG Exif APP1 is invalid: {e}"))?;
                    exif_thumbnail = exif_has_thumbnail(tiff);
                    if exif_thumbnail && (jfif_thumbnail || seen_jfxx) {
                        return Err(
                            "JPEG has both an EXIF thumbnail and a JFIF/JFXX thumbnail".into()
                        );
                    }
                } else if let Some(packet) = payload.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0")
                {
                    if seen_xmp_app1 {
                        return Err("JPEG has more than one XMP APP1 segment".into());
                    }
                    seen_xmp_app1 = true;
                    // The packet is a well-formed XML
                    // document with an xmpmeta/RDF root
                    // (proof35), not arbitrary bytes behind
                    // a namespace header.
                    if !xmp_packet_ok(packet) {
                        return Err("JPEG XMP APP1 packet is not well-formed XMP".into());
                    }
                    xmp_declared_guid = xmp_declared_extended_guid(packet)?;
                } else if let Some(rest) =
                    payload.strip_prefix(b"http://ns.adobe.com/xmp/extension/\0")
                {
                    // Extended XMP (proof35): 32-hex GUID,
                    // full packet length, chunk offset, then
                    // data; it extends a main packet that
                    // precedes it, and the chunks tile the
                    // extended packet (checked at SOS/EOI).
                    if !seen_xmp_app1 {
                        return Err("JPEG extended XMP has no main XMP packet".into());
                    }
                    if rest.len() < 41 {
                        return Err("JPEG extended XMP chunk is truncated".into());
                    }
                    let (guid, tail) = rest.split_at(32);
                    if !guid.iter().all(|b| b.is_ascii_hexdigit()) {
                        return Err("JPEG extended XMP GUID is not 32 hex chars".into());
                    }
                    let full = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
                    let offset = u32::from_be_bytes([tail[4], tail[5], tail[6], tail[7]]);
                    let data = &tail[8..];
                    if full == 0
                        || data.is_empty()
                        || offset >= full
                        || offset as u64 + data.len() as u64 > full as u64
                    {
                        return Err("JPEG extended XMP chunk is inconsistent".into());
                    }
                    match &mut extended_xmp {
                        None => {
                            extended_xmp =
                                Some((guid.to_vec(), full, vec![(offset, data.to_vec())]))
                        }
                        Some((seen_guid, seen_full, ranges)) => {
                            if seen_guid != guid || *seen_full != full {
                                return Err("JPEG extended XMP chunks disagree".into());
                            }
                            ranges.push((offset, data.to_vec()));
                        }
                    }
                } else {
                    // APP1 is Exif/XMP/extended-XMP; an
                    // anonymous payload is a block no reader
                    // can dispatch on (proof35).
                    return Err("JPEG APP1 segment is not Exif/XMP".into());
                }
            }
            0xE2 => {
                // APP2 ICC_PROFILE chunks (proof30): the
                // sequence/count bytes must form one
                // complete, consistent set by SOS/EOI; a
                // partial profile is not a profile. The
                // payload itself must parse (proof34), and
                // it must arrive before the first scan —
                // a profile after image data has started
                // is not the frame's profile.
                if let Some(rest) = payload.strip_prefix(b"ICC_PROFILE\0") {
                    if scan_count > 0 {
                        return Err("JPEG ICC APP2 profile follows the first scan".into());
                    }
                    if rest.len() < 3 {
                        return Err("JPEG ICC APP2 chunk is truncated".into());
                    }
                    let (seq, count) = (rest[0], rest[1]);
                    if count == 0 || seq == 0 || seq > count {
                        return Err("JPEG ICC APP2 sequence is inconsistent".into());
                    }
                    match &mut icc_chunks {
                        None => icc_chunks = Some((count, vec![(seq, rest[2..].to_vec())])),
                        Some((declared, seen)) => {
                            if *declared != count
                                || seen.iter().any(|(seen_seq, _)| *seen_seq == seq)
                            {
                                return Err("JPEG ICC APP2 sequence is inconsistent".into());
                            }
                            seen.push((seq, rest[2..].to_vec()));
                        }
                    }
                } else if !payload.starts_with(b"MP Extension\0") && !payload.starts_with(b"FPXR\0")
                {
                    // APP2 is ICC_PROFILE, MP Extension or
                    // FlashPix; anonymous payloads are not
                    // certified (proof35).
                    return Err("JPEG APP2 segment is not a known APP2 block".into());
                }
            }
            0xEE => {
                // Adobe APP14 (proof30): version 100 and a
                // transform of 0 (CMYK/RGB), 1 (YCbCr) or
                // 2 (YCCK); anything else mislabels the
                // colour transform a decoder would apply.
                if payload.starts_with(b"Adobe") {
                    if payload.len() != 12 || payload[5..7] != [0, 100] || payload[11] > 2 {
                        return Err("JPEG Adobe APP14 header is inconsistent".into());
                    }
                } else {
                    // APP14 is the Adobe transform block; an
                    // anonymous payload mislabels nothing a
                    // reader could apply (proof35).
                    return Err("JPEG APP14 segment is not an Adobe header".into());
                }
            }
            0xFE => {
                // COM carries a text comment (proof35):
                // non-empty UTF-8 without controls (tab and
                // newlines aside), not binary behind a
                // comment marker.
                let text = std::str::from_utf8(payload).unwrap_or("");
                if payload.is_empty()
                    || text.is_empty()
                    || text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                {
                    return Err("JPEG COM segment is not text".into());
                }
            }
            _ => {
                // APP3-APP13/APP15 are vendor space
                // (proof36): anonymous vendor blocks pass,
                // but an empty APPn certifies nothing, a
                // known block identifier in the wrong APPn
                // is a block no reader dispatches to, and
                // a claimed Photoshop APP13 carries whole
                // 8BIM records.
                if (0xE3..=0xEF).contains(&marker) {
                    if payload.is_empty() {
                        return Err("JPEG APPn segment is empty".into());
                    }
                    const KNOWN: &[(&[u8], u8)] = &[
                        (b"JFIF\0", 0xE0),
                        (b"JFXX\0", 0xE0),
                        (b"Exif\0\0", 0xE1),
                        (b"http://ns.adobe.com/xap/1.0/\0", 0xE1),
                        (b"http://ns.adobe.com/xmp/extension/\0", 0xE1),
                        (b"ICC_PROFILE\0", 0xE2),
                        (b"MP Extension\0", 0xE2),
                        (b"FPXR\0", 0xE2),
                        (b"Photoshop 3.0\0", 0xED),
                    ];
                    let adobe_transform = payload.len() == 12
                        && payload.starts_with(b"Adobe")
                        && payload[5..7] == [0, 100];
                    if adobe_transform
                        || KNOWN
                            .iter()
                            .any(|(id, home)| *home != marker && payload.starts_with(id))
                    {
                        return Err("JPEG known APPn block is in the wrong APPn segment".into());
                    }
                    if marker == 0xED {
                        if let Some(records) = payload.strip_prefix(b"Photoshop 3.0\0") {
                            if !photoshop_irb_ok(records) {
                                return Err("JPEG Photoshop APP13 records are not whole".into());
                            }
                        }
                    }
                }
            }
        }
        segments.push(JpegSegment { marker, length });
        at = next;
        if marker == 0xDA {
            // Entropy data follows, but a truncated scan
            // (no EOI) is not a complete JPEG to certify
            // (proof24). Walk it honouring byte stuffing
            // (FF00) and restart markers; require at least
            // one entropy byte and a final EOI.
            let mut i = at;
            let mut entropy = 0usize;
            let mut restarts = 0usize;
            let mut after_dnl = false;
            loop {
                let Some(&b) = bytes.get(i) else {
                    return Err("JPEG scan is truncated (no EOI)".into());
                };
                if b != 0xFF {
                    if after_dnl {
                        return Err("JPEG entropy data after DNL".into());
                    }
                    entropy += 1;
                    i += 1;
                    continue;
                }
                let Some(&m) = bytes.get(i + 1) else {
                    return Err("JPEG scan is truncated (no EOI)".into());
                };
                match m {
                    0x00 => {
                        entropy += 1;
                        i += 2;
                    }
                    0xFF => i += 1, // fill byte
                    0xD0..=0xD7 => {
                        // Restart markers only occur when a
                        // restart interval is set, cycling
                        // RST0..RST7 from RST0 (proof30).
                        if restart_interval.is_none_or(|interval| interval == 0) {
                            return Err("JPEG restart marker with no restart interval".into());
                        }
                        if m != 0xD0 + (restarts % 8) as u8 {
                            return Err("JPEG restart markers are out of sequence".into());
                        }
                        restarts += 1;
                        i += 2;
                    }
                    0xDC => {
                        // DNL (proof32): immediately after
                        // the first scan, once, only for a
                        // zero-height frame, defining a
                        // nonzero line count.
                        if sof_height != 0 || seen_dnl || scan_count != 1 || entropy == 0 {
                            return Err("JPEG DNL segment is out of place".into());
                        }
                        let len = match (bytes.get(i + 2), bytes.get(i + 3)) {
                            (Some(&hi), Some(&lo)) => ((hi as usize) << 8) | lo as usize,
                            _ => return Err("JPEG DNL segment is truncated".into()),
                        };
                        if len != 4 || i + 2 + len > bytes.len() {
                            return Err("JPEG DNL segment is not one line count".into());
                        }
                        let lines = u16::from_be_bytes([bytes[i + 4], bytes[i + 5]]);
                        if lines == 0 {
                            return Err("JPEG DNL line count is zero".into());
                        }
                        seen_dnl = true;
                        segments.push(JpegSegment {
                            marker: 0xDC,
                            length: 4,
                        });
                        i += 2 + len;
                        if sof_marker == 0xC2 {
                            // More progressive scans follow.
                            at = i;
                            dqt_ids.clear();
                            dht_ids.clear();
                            dri_since_scan = false;
                            break;
                        }
                        after_dnl = true;
                    }
                    0xD9 => {
                        if entropy == 0 {
                            return Err("JPEG scan has no entropy data".into());
                        }
                        if sof_height == 0 && !seen_dnl {
                            return Err("JPEG zero-height frame has no DNL".into());
                        }
                        if i + 2 != bytes.len() {
                            return Err("trailing bytes after JPEG EOI".into());
                        }
                        validate_jpeg_icc(&icc_chunks)?;
                        validate_extended_xmp(&extended_xmp, &xmp_declared_guid)?;
                        // EOI certifies a complete frame: a
                        // progressive file missing DC or AC
                        // coverage is truncated, not done
                        // (proof31).
                        if sof_marker == 0xC2
                            && !jpeg_progressive_complete(&sof_ids, &dc_done, &ac_mask)
                        {
                            return Err("JPEG progressive frame is incomplete".into());
                        }
                        return Ok(segments);
                    }
                    _ => {
                        // Between progressive scans, segment
                        // markers resume the segment walk
                        // (proof31): tables/restart interval
                        // may be redefined, restart sequences
                        // reset. Sequential scans end at EOI.
                        if sof_marker != 0xC2 {
                            return Err(format!("unexpected JPEG marker FF{m:02X} in scan data"));
                        }
                        if entropy == 0 {
                            return Err("JPEG scan has no entropy data".into());
                        }
                        at = i;
                        dqt_ids.clear();
                        dht_ids.clear();
                        dri_since_scan = false;
                        break;
                    }
                }
            }
        }
    }
}

/// Common EXIF IFD0 fields, when present.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExifSummary {
    pub make: Option<String>,
    pub model: Option<String>,
    pub software: Option<String>,
    pub datetime: Option<String>,
    pub orientation: Option<u16>,
    pub x_resolution: Option<f32>,
    pub y_resolution: Option<f32>,
    /// Total IFD0 entries seen (including unrecognised tags).
    pub entry_count: usize,
    pub little_endian: bool,
}

/// `YYYY:MM:DD HH:MM:SS` with in-range fields.
fn valid_exif_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 19
        || b[4] != b':'
        || b[7] != b':'
        || b[10] != b' '
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let num = |at: usize| -> Option<u32> {
        let (hi, lo) = (b[at], b[at + 1]);
        if hi.is_ascii_digit() && lo.is_ascii_digit() {
            Some((hi - b'0') as u32 * 10 + (lo - b'0') as u32)
        } else {
            None
        }
    };
    let year = std::str::from_utf8(&b[..4])
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    match (year, num(5), num(8), num(11), num(14), num(17)) {
        (Some(year), Some(mo), Some(d), Some(h), Some(mi), Some(sec)) => {
            // A real calendar date (proof24): February 31
            // and year zero never happened. The all-zero
            // "unknown" spelling is handled by the caller.
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let days_in_month = match mo {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            year >= 1
                && (1..=12).contains(&mo)
                && d >= 1
                && d <= days_in_month
                && h <= 23
                && mi <= 59
                && sec <= 60
        }
        _ => false,
    }
}

/// Which IFD `validate_exif_ifd` is checking: known-tag
/// semantics differ between the Exif and GPS sub-IFDs
/// (proof31); next-IFD links carry no sub-IFD semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExifIfdKind {
    Next,
    Exif,
    Gps,
    Interop,
}

/// Known Exif/GPS sub-IFD tags carry fixed types, counts
/// and value ranges (proof31): an ExifVersion of "9999",
/// a GPS latitude of 91 degrees or an exposure rational
/// with a zero denominator is corrupt, not a well-framed
/// entry to certify. Unknown tags pass (forward compat).
fn validate_exif_sub_tag(
    kind: ExifIfdKind,
    tag: u16,
    ty: u16,
    count: u32,
    raw: &[u8],
    little: bool,
) -> Result<(), String> {
    let err = |what: &str| Err(format!("EXIF tag {tag:#06x} {what}"));
    let short = |raw: &[u8]| -> u16 {
        if little {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            u16::from_be_bytes([raw[0], raw[1]])
        }
    };
    let rational = |raw: &[u8], i: usize| -> (u32, u32) {
        let read = |b: &[u8]| {
            if little {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        (
            read(&raw[i * 8..i * 8 + 4]),
            read(&raw[i * 8 + 4..i * 8 + 8]),
        )
    };
    match kind {
        ExifIfdKind::Exif => match tag {
            // ExposureTime / FNumber: one positive rational.
            0x829a | 0x829d => {
                if ty != 5 || count != 1 {
                    return err("is not one RATIONAL");
                }
                let (num, den) = rational(raw, 0);
                if num == 0 || den == 0 {
                    return err("rational is not positive");
                }
            }
            // ExposureProgram: SHORT 0..=8.
            0x8822 => {
                if ty != 3 || count != 1 || short(raw) > 8 {
                    return err("is not a SHORT program in 0..=8");
                }
            }
            // ISOSpeedRatings: SHORT(s), none zero.
            0x8827 => {
                if ty != 3 || count == 0 || raw.chunks_exact(2).any(|c| short(c) == 0) {
                    return err("is not nonzero SHORT rating(s)");
                }
            }
            // ExifVersion: UNDEFINED 4, a real version.
            0x9000 => {
                if ty != 7
                    || count != 4
                    || !matches!(
                        raw,
                        b"0210" | b"0220" | b"0230" | b"0231" | b"0232" | b"0300"
                    )
                {
                    return err("is not a known ExifVersion");
                }
            }
            // DateTimeOriginal / Digitized: ASCII 20, a
            // real datetime or the all-zero unknown.
            0x9003 | 0x9004 => {
                if ty != 2 || count != 20 || raw[19] != 0 {
                    return err("is not ASCII 20");
                }
                let text = std::str::from_utf8(&raw[..19]).unwrap_or("");
                if text != "0000:00:00 00:00:00" && !valid_exif_datetime(text) {
                    return err("is not a valid datetime");
                }
            }
            // ComponentsConfiguration: UNDEFINED 4, values
            // 0..=6, the nonzero ones distinct, at least
            // three components named.
            0x9101 => {
                let named: Vec<u8> = raw.iter().copied().filter(|&v| v != 0).collect();
                let mut distinct = named.clone();
                distinct.sort_unstable();
                distinct.dedup();
                if ty != 7
                    || count != 4
                    || raw.iter().any(|&v| v > 6)
                    || named.len() < 3
                    || distinct.len() != named.len()
                {
                    return err("is not a component configuration");
                }
            }
            // Flash: SHORT, bits 0..=6 defined.
            0x9209 => {
                if ty != 3 || count != 1 || short(raw) & !0x7f != 0 {
                    return err("has reserved Flash bits set");
                }
            }
            // FlashpixVersion: UNDEFINED 4, "0100".
            0xa000 => {
                if ty != 7 || count != 4 || raw != b"0100" {
                    return err("is not FlashpixVersion 0100");
                }
            }
            // PixelX/YDimension: SHORT or LONG, nonzero.
            0xa002 | 0xa003 => {
                let value = match (ty, count) {
                    (3, 1) => short(raw) as u32,
                    (4, 1) => {
                        if little {
                            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
                        } else {
                            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                        }
                    }
                    _ => return err("is not one SHORT/LONG dimension"),
                };
                if value == 0 {
                    return err("dimension is zero");
                }
            }
            // FocalLengthIn35mmFilm: one SHORT (0 = unknown).
            0xa405 => {
                if ty != 3 || count != 1 {
                    return err("is not one SHORT");
                }
            }
            // MakerNote: UNDEFINED, non-empty (proof32;
            // its proprietary interior is the maker's).
            0x927c => {
                if ty != 7 || count == 0 {
                    return err("is not non-empty UNDEFINED");
                }
            }
            // UserComment: UNDEFINED with an 8-byte charset
            // prefix (proof32).
            0x9286 => {
                if ty != 7
                    || count < 8
                    || !matches!(
                        &raw[..8],
                        b"ASCII\0\0\0" | b"JIS\0\0\0\0\0" | b"UNICODE\0" | b"\0\0\0\0\0\0\0\0"
                    )
                {
                    return err("has no known charset prefix");
                }
            }
            // ColorSpace: SHORT 1 (sRGB) or 0xFFFF
            // (uncalibrated) (proof32).
            0xa001 => {
                if ty != 3 || count != 1 || !matches!(short(raw), 1 | 0xffff) {
                    return err("is not a ColorSpace value");
                }
            }
            // FileSource / SceneType: UNDEFINED 1, the DSC
            // / directly-photographed values (proof32).
            0xa300 | 0xa301 => {
                let want = if tag == 0xa300 { 3 } else { 1 };
                if ty != 7 || count != 1 || raw[0] != want {
                    return err("is not its fixed UNDEFINED value");
                }
            }
            // CFAPattern: repeat dims (SHORTs) then that
            // many pattern bytes, colours 0..=6 (proof32).
            0xa302 => {
                if ty != 7 || count < 4 {
                    return err("is not a CFA pattern");
                }
                let (h, v) = (short(raw) as usize, short(&raw[2..]) as usize);
                if h == 0
                    || v == 0
                    || count as usize != 4 + h * v
                    || raw[4..].iter().any(|&c| c > 6)
                {
                    return err("CFA dims do not match its bytes");
                }
            }
            // Interoperability pointer: one LONG offset;
            // the target IFD is validated by the caller
            // (proof32).
            0xa005 => {
                if ty != 4 || count != 1 {
                    return err("is not one LONG offset");
                }
            }
            // Fixed-range SHORT enumerations (proof32):
            // metering, light source, sensing method,
            // custom rendered, exposure mode, white
            // balance, scene capture, gain control,
            // contrast/saturation/sharpness, subject
            // distance range.
            0x9207 | 0x9208 | 0xa217 | 0xa401 | 0xa402 | 0xa403 | 0xa406 | 0xa407 | 0xa408
            | 0xa409 | 0xa40a | 0xa40c => {
                let ok = match tag {
                    0x9207 => short(raw) <= 6 || short(raw) == 255,
                    0x9208 => short(raw) <= 24 || short(raw) == 255,
                    0xa217 => matches!(short(raw), 1..=5 | 7 | 8),
                    0xa401 | 0xa403 => short(raw) <= 1,
                    0xa402 | 0xa408 | 0xa409 | 0xa40a => short(raw) <= 2,
                    0xa406 | 0xa40c => short(raw) <= 3,
                    _ => short(raw) <= 4, // gain control
                };
                if ty != 3 || count != 1 || !ok {
                    return err("SHORT value is out of range");
                }
            }
            // FocalLength: one positive RATIONAL (proof32).
            0x920a => {
                if ty != 5 || count != 1 {
                    return err("is not one RATIONAL");
                }
                let (num, den) = rational(raw, 0);
                if num == 0 || den == 0 {
                    return err("rational is not positive");
                }
            }
            // Signed rationals (shutter/aperture/brightness/
            // exposure bias/max aperture is unsigned):
            // SRATIONAL with a nonzero denominator.
            0x9201 | 0x9202 | 0x9203 | 0x9204 => {
                if ty != 10 || count != 1 || rational(raw, 0).1 == 0 {
                    return err("is not one SRATIONAL");
                }
            }
            _ => {}
        },
        ExifIfdKind::Gps => match tag {
            // GPSVersionID: BYTE 4, 2.x.0.0.
            0x0000 => {
                if ty != 1 || count != 4 || raw[0] != 2 || raw[1] > 3 || raw[2] != 0 || raw[3] != 0
                {
                    return err("is not a GPSVersionID");
                }
            }
            // LatitudeRef / LongitudeRef: ASCII 2.
            0x0001 | 0x0003 => {
                let ok = if tag == 0x0001 {
                    matches!(raw, b"N\0" | b"S\0")
                } else {
                    matches!(raw, b"E\0" | b"W\0")
                };
                if ty != 2 || count != 2 || !ok {
                    return err("is not a hemisphere reference");
                }
            }
            // Latitude / Longitude: 3 rationals, degrees
            // within the pole/antimeridian, minutes and
            // seconds under 60.
            0x0002 | 0x0004 => {
                if ty != 5 || count != 3 {
                    return err("is not 3 RATIONALs");
                }
                let max_deg: u64 = if tag == 0x0002 { 90 } else { 180 };
                let parts: Vec<(u64, u64)> = (0..3)
                    .map(|i| {
                        let (num, den) = rational(raw, i);
                        (num as u64, den as u64)
                    })
                    .collect();
                if parts.iter().any(|&(_, den)| den == 0)
                    || parts[0].0 > max_deg * parts[0].1
                    || (parts[0].0 == max_deg * parts[0].1 && (parts[1].0 != 0 || parts[2].0 != 0))
                    || parts[1].0 >= 60 * parts[1].1
                    || parts[2].0 >= 60 * parts[2].1
                {
                    return err("coordinate is out of range");
                }
            }
            // AltitudeRef: BYTE 0 (sea level) or 1 (below).
            0x0005 => {
                if ty != 1 || count != 1 || raw[0] > 1 {
                    return err("is not an altitude reference");
                }
            }
            // Altitude: one rational, denominator nonzero.
            0x0006 => {
                if ty != 5 || count != 1 || rational(raw, 0).1 == 0 {
                    return err("is not one RATIONAL altitude");
                }
            }
            // TimeStamp: 3 rationals, a time of day (a
            // leap second of 60 is honest).
            0x0007 => {
                if ty != 5 || count != 3 {
                    return err("is not 3 RATIONALs");
                }
                let parts: Vec<(u64, u64)> = (0..3)
                    .map(|i| {
                        let (num, den) = rational(raw, i);
                        (num as u64, den as u64)
                    })
                    .collect();
                if parts.iter().any(|&(_, den)| den == 0)
                    || parts[0].0 >= 24 * parts[0].1
                    || parts[1].0 >= 60 * parts[1].1
                    || parts[2].0 > 60 * parts[2].1
                {
                    return err("timestamp is out of range");
                }
            }
            // Status / MeasureMode: ASCII 2 (proof32).
            0x0009 | 0x000a => {
                let ok = if tag == 0x0009 {
                    matches!(raw, b"A\0" | b"V\0")
                } else {
                    matches!(raw, b"2\0" | b"3\0")
                };
                if ty != 2 || count != 2 || !ok {
                    return err("is not its ASCII value");
                }
            }
            // DOP / positioning error: one RATIONAL with a
            // nonzero denominator (proof32).
            0x000b | 0x001f => {
                if ty != 5 || count != 1 || rational(raw, 0).1 == 0 {
                    return err("is not one RATIONAL");
                }
            }
            // Speed/track/direction/bearing/distance refs
            // (proof32): K/M/N for speed and distance,
            // T/M for bearings.
            0x000c | 0x001b => {
                if ty != 2 || count != 2 || !matches!(raw, b"K\0" | b"M\0" | b"N\0") {
                    return err("is not a K/M/N reference");
                }
            }
            0x000e | 0x0010 | 0x0019 => {
                if ty != 2 || count != 2 || !matches!(raw, b"T\0" | b"M\0") {
                    return err("is not a T/M reference");
                }
            }
            // Speed / destination distance: one RATIONAL.
            0x000d | 0x001c => {
                if ty != 5 || count != 1 || rational(raw, 0).1 == 0 {
                    return err("is not one RATIONAL");
                }
            }
            // Track / image direction / destination
            // bearing: one RATIONAL under 360 degrees.
            0x000f | 0x0011 | 0x001a => {
                if ty != 5 || count != 1 {
                    return err("is not one RATIONAL");
                }
                let (num, den) = rational(raw, 0);
                if den == 0 || num as u64 >= 360 * den as u64 {
                    return err("bearing is out of range");
                }
            }
            // Destination latitude/longitude refs and
            // coordinates follow the position rules.
            0x0013 | 0x0015 => {
                let ok = if tag == 0x0013 {
                    matches!(raw, b"N\0" | b"S\0")
                } else {
                    matches!(raw, b"E\0" | b"W\0")
                };
                if ty != 2 || count != 2 || !ok {
                    return err("is not a hemisphere reference");
                }
            }
            0x0014 | 0x0016 => {
                if ty != 5 || count != 3 {
                    return err("is not 3 RATIONALs");
                }
                let max_deg: u64 = if tag == 0x0014 { 90 } else { 180 };
                let parts: Vec<(u64, u64)> = (0..3)
                    .map(|i| {
                        let (num, den) = rational(raw, i);
                        (num as u64, den as u64)
                    })
                    .collect();
                if parts.iter().any(|&(_, den)| den == 0)
                    || parts[0].0 > max_deg * parts[0].1
                    || (parts[0].0 == max_deg * parts[0].1 && (parts[1].0 != 0 || parts[2].0 != 0))
                    || parts[1].0 >= 60 * parts[1].1
                    || parts[2].0 >= 60 * parts[2].1
                {
                    return err("coordinate is out of range");
                }
            }
            // Differential: SHORT 0/1 (proof32).
            0x001e => {
                if ty != 3 || count != 1 || short(raw) > 1 {
                    return err("is not a SHORT 0/1");
                }
            }
            // DateStamp: ASCII 11, YYYY:MM:DD + NUL, a
            // real calendar date.
            0x001d => {
                if ty != 2 || count != 11 || raw[10] != 0 {
                    return err("is not ASCII 11");
                }
                let text = std::str::from_utf8(&raw[..10]).unwrap_or("");
                let stamp = format!("{text} 00:00:00");
                if !valid_exif_datetime(&stamp) {
                    return err("is not a valid date");
                }
            }
            _ => {}
        },
        ExifIfdKind::Interop => match tag {
            // InteroperabilityIndex: ASCII 4 (proof32).
            0x0001 => {
                if ty != 2 || count != 4 || !matches!(raw, b"R98\0" | b"THM\0" | b"R03\0") {
                    return err("is not an InteroperabilityIndex");
                }
            }
            // InteroperabilityVersion: UNDEFINED 4, "0100".
            0x0002 => {
                if ty != 7 || count != 4 || raw != b"0100" {
                    return err("is not InteroperabilityVersion 0100");
                }
            }
            // RelatedImageWidth/Length: SHORT or LONG,
            // nonzero.
            0x1001 | 0x1002 => {
                let value = match (ty, count) {
                    (3, 1) => short(raw) as u32,
                    (4, 1) => {
                        if little {
                            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
                        } else {
                            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                        }
                    }
                    _ => return err("is not one SHORT/LONG dimension"),
                };
                if value == 0 {
                    return err("dimension is zero");
                }
            }
            _ => {}
        },
        ExifIfdKind::Next => {}
    }
    Ok(())
}

/// Image-structure tags shared by IFD0 and the
/// next-IFD (thumbnail) chain (proof33): dimensions,
/// bits/samples, compression, photometric, planar and
/// YCbCr tags, strip and JPEG-thumbnail pointers carry
/// fixed types and value ranges when present. Unknown
/// tags pass (forward compat). Pairing/range rules that
/// need sibling tags live in `validate_exif_pairing`.
fn validate_exif_structure_tag(
    tag: u16,
    ty: u16,
    count: u32,
    raw: &[u8],
    little: bool,
) -> Result<(), String> {
    let err = |what: &str| Err(format!("EXIF tag {tag:#06x} {what}"));
    let short = |raw: &[u8]| -> u16 {
        if little {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            u16::from_be_bytes([raw[0], raw[1]])
        }
    };
    let long = |raw: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        } else {
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
        }
    };
    let dim = |ty: u16, count: u32, raw: &[u8]| -> Option<u32> {
        match (ty, count) {
            (3, 1) => Some(short(raw) as u32),
            (4, 1) => Some(long(raw)),
            _ => None,
        }
    };
    match tag {
        // ImageWidth / ImageLength / RowsPerStrip /
        // TileWidth / TileLength (proof34): one
        // SHORT/LONG, nonzero.
        0x0100 | 0x0101 | 0x0116 | 0x0142 | 0x0143 => {
            if dim(ty, count, raw).is_none_or(|v| v == 0) {
                return err("is not one nonzero SHORT/LONG dimension");
            }
        }
        // BitsPerSample: SHORT(s), each a real depth.
        0x0102 => {
            if ty != 3 || count == 0 || raw.chunks_exact(2).any(|c| !(1..=32).contains(&short(c))) {
                return err("is not SHORT bit depth(s) in 1..=32");
            }
        }
        // Compression: a known TIFF scheme (1 none, 5 LZW,
        // 6/7 JPEG, 32773 PackBits, ...).
        0x0103 => {
            if ty != 3 || count != 1 || !matches!(short(raw), 1..=9 | 32773 | 32809 | 34712 | 34887)
            {
                return err("is not a known Compression value");
            }
        }
        // PhotometricInterpretation: known colour model.
        0x0106 => {
            if ty != 3
                || count != 1
                || !matches!(
                    short(raw),
                    0..=6 | 8 | 9 | 10 | 32803 | 32844 | 32845 | 34892
                )
            {
                return err("is not a known PhotometricInterpretation");
            }
        }
        // StripOffsets / StripByteCounts / TileOffsets /
        // TileByteCounts (proof34): SHORT/LONG array
        // (pairing and ranges checked by the caller).
        0x0111 | 0x0117 | 0x0144 | 0x0145 => {
            if !matches!(ty, 3 | 4) || count == 0 {
                return err("is not a SHORT/LONG array");
            }
        }
        // SamplesPerPixel: one SHORT, at least one sample.
        0x0115 => {
            if ty != 3 || count != 1 || short(raw) == 0 || short(raw) > 15 {
                return err("is not a SHORT sample count in 1..=15");
            }
        }
        // PlanarConfiguration: chunky or planar.
        0x011c => {
            if ty != 3 || count != 1 || !matches!(short(raw), 1 | 2) {
                return err("is not PlanarConfiguration 1/2");
            }
        }
        // Predictor: none / horizontal / floating point.
        0x013d => {
            if ty != 3 || count != 1 || !matches!(short(raw), 1..=3) {
                return err("is not a Predictor in 1..=3");
            }
        }
        // YCbCrSubSampling: horizontal 1/2/4, vertical 1/2.
        0x0212 => {
            if ty != 3
                || count != 2
                || !matches!(short(raw), 1 | 2 | 4)
                || !matches!(short(&raw[2..]), 1 | 2)
            {
                return err("is not a YCbCr subsampling pair");
            }
        }
        // YCbCrPositioning: centred or co-sited.
        0x0213 => {
            if ty != 3 || count != 1 || !matches!(short(raw), 1 | 2) {
                return err("is not YCbCrPositioning 1/2");
            }
        }
        // ReferenceBlackWhite: 6 rationals, real
        // denominators.
        0x0214 => {
            if ty != 5 || count != 6 {
                return err("is not 6 RATIONALs");
            }
            if (0..6).any(|i| long(&raw[i * 8 + 4..i * 8 + 8]) == 0) {
                return err("rational denominator is zero");
            }
        }
        // SampleFormat (proof34): SHORT(s), each unsigned
        // (1), signed (2) or IEEE float (3); count vs
        // SamplesPerPixel checked by the caller.
        0x0153 => {
            if ty != 3 || count == 0 || raw.chunks_exact(2).any(|c| !(1..=3).contains(&short(c))) {
                return err("is not SHORT SampleFormat value(s) in 1..=3");
            }
        }
        // ASCII structure tags (proof34): ImageDescription,
        // Make, Model, Software, DateTime, Artist,
        // HostComputer, Copyright. Same rules IFD0 known
        // tags already had, now in every IFD that carries
        // them: printable ASCII, no junk after the NUL,
        // present-but-blank is not a value, length capped.
        0x010e | 0x010f | 0x0110 | 0x0131 | 0x0132 | 0x013b | 0x013c | 0x8298 => {
            if ty != 2 || count == 0 || raw.len() > MAX_METADATA_STRING_CHARS + 1 {
                return err("is not capped ASCII text");
            }
            let text: &[u8] = match raw.iter().position(|&b| b == 0) {
                Some(nul) => {
                    if raw[nul + 1..].iter().any(|&b| b != 0) {
                        return err("has junk after its NUL terminator");
                    }
                    &raw[..nul]
                }
                None => raw,
            };
            if text.iter().any(|&b| !(0x20..=0x7e).contains(&b)) || text.iter().all(|&b| b == b' ')
            {
                return err("ASCII value is not printable text");
            }
        }
        // JPEGInterchangeFormat / Length: one LONG each
        // (pairing and the embedded JPEG checked by the
        // caller).
        0x0201 | 0x0202 => {
            if ty != 4 || count != 1 {
                return err("is not one LONG");
            }
        }
        _ => {}
    }
    Ok(())
}

/// Sibling-tag rules for one IFD (proof33, extended
/// proof34): BitsPerSample/SampleFormat counts match
/// SamplesPerPixel, StripOffsets/StripByteCounts and
/// TileOffsets/TileByteCounts pair up with ranges inside
/// the block (strips and tiles do not both claim the
/// image; strip/tile counts match the declared
/// geometry), and JPEGInterchangeFormat/Length pair up
/// around a whole embedded JPEG. `forbidden` ranges
/// (header, IFD0, this IFD) may not be aliased by
/// strip/tile/thumbnail data.
fn validate_exif_pairing(
    bytes: &[u8],
    little: bool,
    entries: &[(u16, u16, u32, Vec<u8>)],
    forbidden: &[(usize, usize)],
) -> Result<(), String> {
    let find = |tag: u16| entries.iter().find(|e| e.0 == tag);
    let values = |entry: &(u16, u16, u32, Vec<u8>)| -> Vec<u64> {
        let raw = &entry.3;
        if entry.1 == 3 {
            raw.chunks_exact(2)
                .map(|c| {
                    if little {
                        u16::from_le_bytes([c[0], c[1]]) as u64
                    } else {
                        u16::from_be_bytes([c[0], c[1]]) as u64
                    }
                })
                .collect()
        } else {
            raw.chunks_exact(4)
                .map(|c| {
                    if little {
                        u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64
                    } else {
                        u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64
                    }
                })
                .collect()
        }
    };
    if let (Some(bps), Some(spp)) = (find(0x0102), find(0x0115)) {
        if bps.2 != values(spp)[0] as u32 {
            return Err("EXIF BitsPerSample count does not match SamplesPerPixel".into());
        }
    }
    if let (Some(format), Some(spp)) = (find(0x0153), find(0x0115)) {
        if format.2 != values(spp)[0] as u32 {
            return Err("EXIF SampleFormat count does not match SamplesPerPixel".into());
        }
    }
    // One dimension tag's value, when present and whole.
    let dim =
        |tag: u16| -> Option<u64> { find(tag).and_then(|entry| values(entry).first().copied()) };
    // PlanarConfiguration 2 stores one strip/tile set per
    // sample; chunky (or undeclared) stores one set.
    let planes = if dim(0x011c) == Some(2) {
        dim(0x0115).unwrap_or(1)
    } else {
        1
    };
    let range_ok = |offset: u64, len: u64| -> bool {
        let (offset, len) = (offset as usize, len as usize);
        len > 0
            && offset >= 8
            && offset
                .checked_add(len)
                .is_some_and(|end| end <= bytes.len())
            && forbidden
                .iter()
                .all(|&(a, b)| offset >= b || offset + len <= a)
    };
    // Strip and tile data ranges, paired and in-block.
    let data_ranges =
        |offsets_tag: u16, counts_tag: u16, what: &str| -> Result<Option<usize>, String> {
            match (find(offsets_tag), find(counts_tag)) {
                (Some(offsets), Some(counts)) => {
                    let (offsets, counts) = (values(offsets), values(counts));
                    if offsets.len() != counts.len()
                        || offsets.iter().zip(&counts).any(|(&o, &c)| !range_ok(o, c))
                    {
                        return Err(format!("EXIF {what} offsets/byte counts are inconsistent"));
                    }
                    Ok(Some(offsets.len()))
                }
                (None, None) => Ok(None),
                _ => Err(format!("EXIF {what} offsets/byte counts are not paired")),
            }
        };
    let strips = data_ranges(0x0111, 0x0117, "strip")?;
    let tiles = data_ranges(0x0144, 0x0145, "tile")?;
    if strips.is_some() && tiles.is_some() {
        return Err("EXIF image data is both strips and tiles".into());
    }
    // Declared geometry fixes the strip/tile count
    // (proof34): a count that cannot cover the image is
    // a truncated image, an excess is unclaimed data.
    if let (Some(strips), Some(height), Some(rows)) = (strips, dim(0x0101), dim(0x0116)) {
        if rows > 0 && strips as u64 != height.div_ceil(rows) * planes {
            return Err("EXIF strip count does not match RowsPerStrip geometry".into());
        }
    }
    if let (Some(tiles), Some(width), Some(height), Some(tile_w), Some(tile_h)) =
        (tiles, dim(0x0100), dim(0x0101), dim(0x0142), dim(0x0143))
    {
        if tile_w > 0
            && tile_h > 0
            && tiles as u64 != width.div_ceil(tile_w) * height.div_ceil(tile_h) * planes
        {
            return Err("EXIF tile count does not match tile geometry".into());
        }
    }
    match (find(0x0201), find(0x0202)) {
        (Some(format), Some(length)) => {
            let (offset, len) = (values(format)[0], values(length)[0]);
            if !range_ok(offset, len) {
                return Err("EXIF thumbnail JPEG range is inconsistent".into());
            }
            let thumb = &bytes[offset as usize..(offset + len) as usize];
            list_jpeg_segments(thumb)
                .map_err(|e| format!("EXIF thumbnail is not a whole JPEG: {e}"))?;
        }
        (None, None) => {}
        _ => return Err("EXIF JPEGInterchangeFormat/Length are not paired".into()),
    }
    Ok(())
}

/// Validate one non-IFD0 IFD (next-IFD chain link or
/// Exif/GPS sub-IFD) the way IFD0 entries are validated:
/// non-empty, ascending tags, real types, values inside
/// the block without aliasing the header, IFD0 or this
/// IFD's own framing, word-aligned external offsets and
/// zero inline padding (proof30; proof27/29 checked
/// framing only, so corrupt entries certified). Returns
/// the IFD's next-offset word.
fn validate_exif_ifd(
    bytes: &[u8],
    little: bool,
    ifd0: (usize, usize),
    at: usize,
    kind: ExifIfdKind,
) -> Result<u32, String> {
    let u16_at = |p: usize| -> Option<u16> {
        let b = bytes.get(p..p.checked_add(2)?)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |p: usize| -> Option<u32> {
        let b = bytes.get(p..p.checked_add(4)?)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    let type_size = |t: u16| -> Option<usize> {
        match t {
            1 | 2 | 6 | 7 => Some(1),
            3 | 8 => Some(2),
            4 | 9 | 11 => Some(4),
            5 | 10 | 12 => Some(8),
            _ => None,
        }
    };
    let count = u16_at(at).ok_or("EXIF IFD offset out of range")? as usize;
    if count == 0 || count > MAX_EXIF_ENTRIES {
        return Err("EXIF IFD has no entries or too many".into());
    }
    let entries_end = at
        .checked_add(2)
        .and_then(|v| v.checked_add(count.checked_mul(12)?))
        .ok_or("EXIF IFD overflow")?;
    let next = u32_at(entries_end).ok_or("EXIF IFD missing next-offset word")?;
    let frame = (at, entries_end + 4);
    let aliases =
        |offset: usize, end: usize, range: (usize, usize)| offset < range.1 && end > range.0;
    let mut previous_tag: Option<u16> = None;
    let mut seen_tags: Vec<u16> = Vec::new();
    // Structure entries for sibling pairing (proof33).
    let mut structure: Vec<(u16, u16, u32, Vec<u8>)> = Vec::new();
    for i in 0..count {
        let entry = at + 2 + i * 12;
        let tag = u16_at(entry).ok_or("truncated EXIF entry")?;
        if previous_tag.is_some_and(|prev| tag <= prev) {
            return Err("EXIF IFD entries are not in ascending tag order".into());
        }
        previous_tag = Some(tag);
        let ty = u16_at(entry + 2).ok_or("truncated EXIF entry")?;
        let n = u32_at(entry + 4).ok_or("truncated EXIF entry")? as usize;
        let total = type_size(ty)
            .and_then(|s| s.checked_mul(n))
            .ok_or_else(|| format!("EXIF tag {tag:#06x} has an invalid type/count"))?;
        if total <= 4 {
            if total < 4
                && bytes
                    .get(entry + 8 + total..entry + 12)
                    .is_some_and(|pad| pad.iter().any(|&b| b != 0))
            {
                return Err(format!("EXIF tag {tag:#06x} inline padding is not zero"));
            }
        } else {
            let offset = u32_at(entry + 8).ok_or("truncated EXIF entry")? as usize;
            let end = offset.checked_add(total).ok_or("EXIF value overflow")?;
            if offset < 8
                || offset % 2 != 0
                || end > bytes.len()
                || aliases(offset, end, ifd0)
                || aliases(offset, end, frame)
            {
                return Err(format!("EXIF tag {tag:#06x} value runs past the block"));
            }
        }
        // Known sub-IFD tag semantics (proof31).
        seen_tags.push(tag);
        if kind == ExifIfdKind::Next {
            // Thumbnail-chain IFDs carry image-structure
            // tags with IFD0 semantics (proof33), plus
            // orientation/resolution values.
            let raw: &[u8] = if total <= 4 {
                &bytes[entry + 8..entry + 8 + total]
            } else {
                let offset = u32_at(entry + 8).ok_or("truncated EXIF entry")? as usize;
                &bytes[offset..offset + total]
            };
            validate_exif_structure_tag(tag, ty, n as u32, raw, little)?;
            match tag {
                0x0112 => {
                    if ty != 3 || n != 1 {
                        return Err("EXIF thumbnail orientation is outside 1..=8".into());
                    }
                    let v = if little {
                        u16::from_le_bytes([raw[0], raw[1]])
                    } else {
                        u16::from_be_bytes([raw[0], raw[1]])
                    };
                    if !(1..=8).contains(&v) {
                        return Err("EXIF thumbnail orientation is outside 1..=8".into());
                    }
                }
                0x011a | 0x011b => {
                    if ty != 5 || n != 1 {
                        return Err(format!("EXIF tag {tag:#06x} is not one positive RATIONAL"));
                    }
                    let read = |b: &[u8]| {
                        if little {
                            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                        } else {
                            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                        }
                    };
                    if read(&raw[..4]) == 0 || read(&raw[4..8]) == 0 {
                        return Err(format!("EXIF tag {tag:#06x} is not one positive RATIONAL"));
                    }
                }
                0x0128 => {
                    if ty != 3 || n != 1 {
                        return Err("EXIF thumbnail resolution unit is outside 1..=3".into());
                    }
                    let v = if little {
                        u16::from_le_bytes([raw[0], raw[1]])
                    } else {
                        u16::from_be_bytes([raw[0], raw[1]])
                    };
                    if !(1..=3).contains(&v) {
                        return Err("EXIF thumbnail resolution unit is outside 1..=3".into());
                    }
                }
                _ => {}
            }
            structure.push((tag, ty, n as u32, raw.to_vec()));
        }
        if kind != ExifIfdKind::Next {
            let raw: &[u8] = if total <= 4 {
                &bytes[entry + 8..entry + 8 + total]
            } else {
                let offset = u32_at(entry + 8).ok_or("truncated EXIF entry")? as usize;
                &bytes[offset..offset + total]
            };
            validate_exif_sub_tag(kind, tag, ty, n as u32, raw, little)?;
            // The Interoperability pointer (proof32) must
            // frame a real IFD outside the header, IFD0
            // and this IFD, with validated entries and no
            // onward chain — like the Exif/GPS pointers.
            if kind == ExifIfdKind::Exif && tag == 0xa005 {
                let target = u32_at(entry + 8).ok_or("truncated EXIF entry")? as usize;
                if target < 8
                    || target % 2 != 0
                    || (ifd0.0..ifd0.1).contains(&target)
                    || (frame.0..frame.1).contains(&target)
                {
                    return Err("EXIF Interoperability IFD does not frame a complete IFD".into());
                }
                let interop_next =
                    validate_exif_ifd(bytes, little, ifd0, target, ExifIfdKind::Interop)?;
                if interop_next != 0 {
                    return Err("EXIF Interoperability IFD chains onward".into());
                }
            }
        }
    }
    if kind == ExifIfdKind::Next {
        validate_exif_pairing(bytes, little, &structure, &[(0, 8), ifd0, frame])?;
    }
    // A GPS coordinate without its hemisphere ref (or a
    // ref without its coordinate) is half a position
    // (proof31).
    if kind == ExifIfdKind::Gps {
        for (ref_tag, coord_tag) in [
            (0x0001u16, 0x0002u16),
            (0x0003, 0x0004),
            (0x000c, 0x000d),
            (0x000e, 0x000f),
            (0x0010, 0x0011),
            (0x0013, 0x0014),
            (0x0015, 0x0016),
            (0x0019, 0x001a),
            (0x001b, 0x001c),
        ] {
            if seen_tags.contains(&ref_tag) != seen_tags.contains(&coord_tag) {
                return Err("GPS value and its reference are not paired".into());
            }
        }
    }
    Ok(next)
}

/// Parse an EXIF TIFF block (the bytes after `Exif\0\0` in a
/// JPEG APP1, or a raw TIFF header). IFD0 only; every offset
/// and count is checked against the buffer.
pub fn parse_exif_tiff(bytes: &[u8]) -> Result<ExifSummary, String> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err("EXIF block too large".into());
    }
    if bytes.len() < 8 {
        return Err("EXIF block shorter than a TIFF header".into());
    }
    let little = match &bytes[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return Err("bad TIFF byte-order mark".into()),
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b = bytes.get(at..at.checked_add(2)?)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b = bytes.get(at..at.checked_add(4)?)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    if u16_at(2) != Some(42) {
        return Err("bad TIFF magic (expected 42)".into());
    }
    let ifd0 = u32_at(4).ok_or("truncated TIFF header")? as usize;
    if ifd0 < 8 {
        return Err("EXIF IFD0 offset points into the TIFF header".into());
    }
    // TIFF offsets are word-aligned (proof29).
    if ifd0 % 2 != 0 {
        return Err("EXIF IFD0 offset is not word-aligned".into());
    }
    let count = u16_at(ifd0).ok_or("IFD0 offset out of range")? as usize;
    if count == 0 {
        // An empty IFD certifies an all-absent summary,
        // like the zero-tag ICC / empty eXIf refusals
        // (proof27).
        return Err("EXIF IFD0 has no entries".into());
    }
    if count > MAX_EXIF_ENTRIES {
        return Err(format!("EXIF entry count {count} over cap"));
    }
    let entries_end = ifd0
        .checked_add(2)
        .and_then(|v| v.checked_add(count.checked_mul(12)?))
        .ok_or("EXIF IFD overflow")?;
    if entries_end > bytes.len() {
        return Err("EXIF IFD runs past the block".into());
    }
    // The next-IFD offset word must also be present and,
    // when nonzero, point inside the block (a cycle back
    // to IFD0 is a classic hostile TIFF).
    let next_ifd = u32_at(entries_end).ok_or("EXIF IFD missing next-offset word")? as usize;
    // Walk the whole next-IFD chain (proof30): every link
    // is a real IFD with validated entries, and the chain
    // cannot cycle back to IFD0 or itself. The visited
    // cap bounds a hostile chain of distinct offsets.
    {
        let mut visited: Vec<usize> = vec![ifd0];
        let mut cur = next_ifd;
        while cur != 0 {
            if cur % 2 != 0 {
                return Err("EXIF next-IFD offset is not word-aligned".into());
            }
            if cur < 8
                || cur >= bytes.len()
                || (ifd0..entries_end + 4).contains(&cur)
                || visited.contains(&cur)
                || visited.len() > 64
            {
                return Err("EXIF next-IFD offset out of range".into());
            }
            visited.push(cur);
            cur = validate_exif_ifd(
                bytes,
                little,
                (ifd0, entries_end + 4),
                cur,
                ExifIfdKind::Next,
            )? as usize;
        }
    }

    // Value bytes for an entry: inline when they fit in the
    // 4-byte field, else at the pointed-to offset.
    let type_size = |t: u16| -> Option<usize> {
        match t {
            1 | 2 | 6 | 7 => Some(1),
            3 | 8 => Some(2),
            4 | 9 | 11 => Some(4),
            5 | 10 | 12 => Some(8),
            _ => None,
        }
    };
    let value_bytes = |entry_at: usize| -> Option<&[u8]> {
        let ty = u16_at(entry_at + 2)?;
        let n = u32_at(entry_at + 4)? as usize;
        let total = type_size(ty)?.checked_mul(n)?;
        if total <= 4 {
            bytes.get(entry_at + 8..entry_at + 8 + total)
        } else {
            let offset = u32_at(entry_at + 8)? as usize;
            // External values live outside the header and
            // IFD0; aliasing either decodes framing bytes
            // as a value (proof27). TIFF value offsets are
            // word-aligned (proof29).
            let end = offset.checked_add(total)?;
            if offset < 8 || offset % 2 != 0 || (offset < entries_end + 4 && end > ifd0) {
                return None;
            }
            bytes.get(offset..end)
        }
    };
    let ascii = |entry_at: usize| -> Option<String> {
        let raw = value_bytes(entry_at)?;
        let text: String = raw
            .iter()
            .take_while(|&&b| b != 0)
            .take(MAX_METADATA_STRING_CHARS)
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '?'
                }
            })
            .collect();
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };
    let rational = |entry_at: usize| -> Option<f32> {
        let raw = value_bytes(entry_at)?;
        if raw.len() < 8 {
            return None;
        }
        let read = |b: &[u8]| -> u32 {
            if little {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        let (num, den) = (read(&raw[..4]), read(&raw[4..8]));
        if den == 0 {
            None
        } else {
            Some(num as f32 / den as f32)
        }
    };

    let mut summary = ExifSummary {
        entry_count: count,
        little_endian: little,
        ..ExifSummary::default()
    };
    let mut seen_known: Vec<u16> = Vec::new();
    let mut seen_tags: Vec<u16> = Vec::new();
    let mut previous_tag: Option<u16> = None;
    let mut structure: Vec<(u16, u16, u32, Vec<u8>)> = Vec::new();
    for i in 0..count {
        let at = ifd0 + 2 + i * 12;
        let tag = match u16_at(at) {
            Some(t) => t,
            None => continue,
        };
        // TIFF requires IFD entries in ascending tag
        // order; readers binary-search by it (proof27).
        if previous_tag.is_some_and(|prev| tag <= prev) {
            return Err("EXIF IFD entries are not in ascending tag order".into());
        }
        previous_tag = Some(tag);
        // Every entry, known or not, must name a real type
        // whose value fits the block; unknown entries were
        // never examined, so type 99 / count u32::MAX
        // certified as a parsed entry (proof26). Duplicate
        // tags refuse for unknown tags too.
        if seen_tags.contains(&tag) {
            return Err(format!("duplicate EXIF tag {tag:#06x}"));
        }
        seen_tags.push(tag);
        if value_bytes(at).is_none() {
            return Err(format!("EXIF tag {tag:#06x} value runs past the block"));
        }
        // Inline values are left-justified in the 4-byte
        // field; junk in the padding half is a second,
        // contradictory value readers may pick up (proof29).
        {
            let ty = u16_at(at + 2).unwrap_or(0);
            let n = u32_at(at + 4).unwrap_or(0) as usize;
            if let Some(total) = type_size(ty).and_then(|s| s.checked_mul(n)) {
                if total < 4
                    && bytes
                        .get(at + 8 + total..at + 12)
                        .is_some_and(|pad| pad.iter().any(|&b| b != 0))
                {
                    return Err(format!("EXIF tag {tag:#06x} inline padding is not zero"));
                }
            }
        }
        // Known tags have fixed types; a Make stored as
        // SHORTs or an Orientation as ASCII is corrupt, and
        // a duplicate known tag must not silently overwrite
        // (or erase) the first value.
        let want_type = match tag {
            0x010F | 0x0110 | 0x0131 | 0x0132 => Some(2u16), // ASCII
            0x0112 | 0x0128 => Some(3),                      // SHORT
            0x011A | 0x011B => Some(5),                      // RATIONAL
            // Exif/GPS sub-IFD pointers are LONG offsets
            // (proof29: previously waved through unchecked).
            0x8769 | 0x8825 => Some(4),
            _ => None,
        };
        if let Some(want) = want_type {
            if seen_known.contains(&tag) {
                return Err(format!("duplicate EXIF tag {tag:#06x}"));
            }
            seen_known.push(tag);
            if u16_at(at + 2) != Some(want) {
                return Err(format!("EXIF tag {tag:#06x} has the wrong type"));
            }
            // Counts and termination are part of the
            // value (proof round 11): orientation/rational
            // count != 1 was first-wins or absent-looking,
            // a zero denominator read as absent, and ASCII
            // junk after an embedded NUL was discarded.
            let count = u32_at(at + 4).ok_or("truncated EXIF entry")?;
            let raw = value_bytes(at).ok_or("EXIF value runs past the block")?;
            match want {
                2 => {
                    if count == 0 || raw.len() > MAX_METADATA_STRING_CHARS + 1 {
                        return Err(format!("EXIF tag {tag:#06x} ASCII count is invalid"));
                    }
                    if let Some(nul) = raw.iter().position(|&b| b == 0) {
                        if raw[nul + 1..].iter().any(|&b| b != 0) {
                            return Err(format!(
                                "EXIF tag {tag:#06x} has junk after its NUL terminator"
                            ));
                        }
                    }
                    // ASCII means printable ASCII: non-printable
                    // or UTF-8 bytes were lossy-decoded to '?'
                    // and reported as the camera's name, and a
                    // present-but-empty/blank value read as
                    // absent (proof29).
                    let text: &[u8] = match raw.iter().position(|&b| b == 0) {
                        Some(nul) => &raw[..nul],
                        None => raw,
                    };
                    if text.iter().any(|&b| !(0x20..=0x7e).contains(&b))
                        || text.iter().all(|&b| b == b' ')
                    {
                        return Err(format!(
                            "EXIF tag {tag:#06x} ASCII value is not printable text"
                        ));
                    }
                }
                3 | 5 => {
                    if count != 1 {
                        return Err(format!("EXIF tag {tag:#06x} count is not 1"));
                    }
                    if want == 5 {
                        let read = |b: &[u8]| {
                            if little {
                                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                            } else {
                                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                            }
                        };
                        let (num, den) = (read(&raw[..4]), read(&raw[4..8]));
                        if den == 0 {
                            return Err(format!("EXIF tag {tag:#06x} denominator is zero"));
                        }
                        if num == 0 {
                            return Err(format!(
                                "EXIF tag {tag:#06x} resolution numerator is zero"
                            ));
                        }
                    }
                    // ResolutionUnit: 1 = none, 2 = inch,
                    // 3 = centimetre; anything else leaves
                    // the resolutions uninterpretable (proof29).
                    if tag == 0x0128 {
                        let v = if little {
                            u16::from_le_bytes([raw[0], raw[1]])
                        } else {
                            u16::from_be_bytes([raw[0], raw[1]])
                        };
                        if !(1..=3).contains(&v) {
                            return Err(format!("EXIF resolution unit {v} is outside 1..=3"));
                        }
                    }
                }
                4 => {
                    // Sub-IFD pointer: one LONG offset to a
                    // complete IFD outside the header/IFD0,
                    // word-aligned (proof29), with validated
                    // entries and a zero next pointer — an
                    // Exif/GPS sub-IFD does not chain
                    // (proof30).
                    if count != 1 {
                        return Err(format!("EXIF tag {tag:#06x} count is not 1"));
                    }
                    let target = u32_at(at + 8).ok_or("truncated EXIF entry")? as usize;
                    if target < 8 || target % 2 != 0 || (ifd0..entries_end + 4).contains(&target) {
                        return Err(format!(
                            "EXIF tag {tag:#06x} sub-IFD does not frame a complete IFD"
                        ));
                    }
                    let kind = if tag == 0x8769 {
                        ExifIfdKind::Exif
                    } else {
                        ExifIfdKind::Gps
                    };
                    let sub_next =
                        validate_exif_ifd(bytes, little, (ifd0, entries_end + 4), target, kind)?;
                    if sub_next != 0 {
                        return Err(format!("EXIF tag {tag:#06x} sub-IFD chains onward"));
                    }
                }
                _ => {}
            }
        }
        // Image-structure tags (proof33) validate when
        // present; sibling pairing runs after the loop.
        {
            let ty = u16_at(at + 2).unwrap_or(0);
            let n = u32_at(at + 4).unwrap_or(0);
            let raw = value_bytes(at).ok_or("EXIF value runs past the block")?;
            validate_exif_structure_tag(tag, ty, n, raw, little)?;
            structure.push((tag, ty, n, raw.to_vec()));
        }
        match tag {
            0x010F => summary.make = ascii(at),
            0x0110 => summary.model = ascii(at),
            0x0112 => {
                // Orientation is 1..=8; anything else is
                // corrupt, not absent (proof27).
                let raw = value_bytes(at).ok_or("EXIF value runs past the block")?;
                let v = if raw.len() >= 2 {
                    if little {
                        u16::from_le_bytes([raw[0], raw[1]])
                    } else {
                        u16::from_be_bytes([raw[0], raw[1]])
                    }
                } else {
                    0
                };
                if !(1..=8).contains(&v) {
                    return Err(format!("EXIF orientation {v} is outside 1..=8"));
                }
                summary.orientation = Some(v);
            }
            0x011A => summary.x_resolution = rational(at),
            0x011B => summary.y_resolution = rational(at),
            0x0131 => summary.software = ascii(at),
            0x0132 => {
                // A DateTime that is not a date is corrupt,
                // not a string to report verbatim; the
                // all-zero spelling is the honest "unknown"
                // and reads as absent (proof round 11).
                summary.datetime = match ascii(at) {
                    None => None,
                    Some(s) if s == "0000:00:00 00:00:00" => None,
                    Some(s) if valid_exif_datetime(&s) => Some(s),
                    Some(_) => return Err("EXIF DateTime is not a valid date".into()),
                };
            }
            _ => {}
        }
    }
    validate_exif_pairing(
        bytes,
        little,
        &structure,
        &[(0, 8), (ifd0, entries_end + 4)],
    )?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_icc() -> Vec<u8> {
        let mut b = vec![0u8; 132 + 9 * 12 + 9 * 1664];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes()); // v4.3
        b[12..16].copy_from_slice(b"mntr");
        b[16..20].copy_from_slice(b"RGB ");
        b[20..24].copy_from_slice(b"XYZ ");
        b[36..40].copy_from_slice(b"acsp");
        // D50 PCS illuminant + tag element header (proof29).
        for (i, v) in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d]
            .iter()
            .enumerate()
        {
            b[68 + i * 4..72 + i * 4].copy_from_slice(&v.to_be_bytes());
        }
        b[64..68].copy_from_slice(&1u32.to_be_bytes()); // relative
        b[80..84].copy_from_slice(b"CRAB");
        // Required mntr/RGB tag set (proof30), each tag
        // with its own element of the type that tag
        // carries (proof31).
        b[128..132].copy_from_slice(&9u32.to_be_bytes());
        for (i, (sig, ty)) in [
            (b"desc" as &[u8; 4], b"desc" as &[u8; 4]),
            (b"cprt", b"text"),
            (b"wtpt", b"XYZ "),
            (b"rXYZ", b"XYZ "),
            (b"gXYZ", b"XYZ "),
            (b"bXYZ", b"XYZ "),
            (b"rTRC", b"curv"),
            (b"gTRC", b"curv"),
            (b"bTRC", b"curv"),
        ]
        .iter()
        .enumerate()
        {
            let at = 132 + i * 12;
            let off = 240 + i * 1664;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&(off as u32).to_be_bytes());
            let element = crate::color_mgmt::icc_test_element(ty);
            b[at + 8..at + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            b[off..off + element.len()].copy_from_slice(&element);
        }
        b
    }

    #[test]
    fn icc_summary_parses() {
        let icc = parse_icc(&fake_icc()).unwrap();
        assert_eq!(icc.version_major, 4);
        assert_eq!(icc.version_minor, 3);
        assert!(icc.is_rgb_display());
        assert_eq!(
            icc.rendering_intent,
            Some(RenderingIntent::RelativeColorimetric)
        );
        assert!(icc.has_tag("desc"));
        assert_eq!(icc.creator, "CRAB");
    }

    #[test]
    fn icc_refusals() {
        assert!(parse_icc(&[]).is_err());
        assert!(parse_icc(&[0u8; 200]).is_err()); // no acsp
        let mut bad = fake_icc();
        bad[128..132].copy_from_slice(&9999u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err());
        let mut bad2 = fake_icc();
        bad2[136..140].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_icc(&bad2).is_err());
        // Header-only profile (no tag table) is refused:
        // declared size no longer matches / no tag count.
        let mut head = fake_icc();
        head.truncate(128);
        assert!(parse_icc(&head).is_err());
    }

    #[test]
    fn intent_labels_round_trip() {
        for intent in [
            RenderingIntent::Perceptual,
            RenderingIntent::RelativeColorimetric,
            RenderingIntent::Saturation,
            RenderingIntent::AbsoluteColorimetric,
        ] {
            assert_eq!(RenderingIntent::from_label(intent.label()), Some(intent));
            assert_eq!(RenderingIntent::from_code(intent.code()), Some(intent));
        }
        assert_eq!(RenderingIntent::from_code(9), None);
        assert_eq!(RenderingIntent::from_label("vivid"), None);
    }

    #[test]
    fn cmyk_round_trip_and_ink() {
        assert_eq!(naive_cmyk(0xff00_0000), (0.0, 0.0, 0.0, 1.0));
        assert_eq!(naive_cmyk(0xffff_ffff), (0.0, 0.0, 0.0, 0.0));
        let (c, m, y, k) = naive_cmyk(0xffff_0000); // red
        assert_eq!((c, k), (0.0, 0.0));
        assert!((m - 1.0).abs() < 0.01 && (y - 1.0).abs() < 0.01);
        assert_eq!(naive_srgb(c, m, y, k, 0xff), 0xffff_0000);
        assert!((naive_total_ink(0xffff_0000) - 2.0).abs() < 0.01);
        assert_eq!(naive_total_ink(0xffff_ffff), 0.0);
    }

    #[test]
    fn soft_proof_limits_ink_and_preserves_alpha() {
        // Pure blue-ish saturated colour: high ink.
        let saturated = 0xff00_00ff;
        let proofed = soft_proof_pixel(saturated, RenderingIntent::RelativeColorimetric, 1.0);
        assert!(
            naive_total_ink(proofed) <= 1.05,
            "{}",
            naive_total_ink(proofed)
        );
        assert_eq!(proofed >> 24, 0xff);
        // Fully transparent canonicalises (proof round 8):
        // stored RGB is not a colour to proof.
        assert_eq!(
            soft_proof_pixel(0x0012_3456, RenderingIntent::Perceptual, 2.0),
            0
        );
        // Generous limit: colorimetric proof is identity-ish.
        assert_eq!(
            soft_proof_pixel(0xff80_4020, RenderingIntent::AbsoluteColorimetric, 4.0),
            0xff80_4020
        );
    }

    #[test]
    fn gamut_report_and_mask() {
        let mut c = Canvas::new(4, 1, 0xffff_ffff);
        c.pixels[0] = 0xffff_0000; // ink 2
        c.pixels[1] = 0xff00_00ff; // ink 2
        c.pixels[2] = 0x00ff_0000; // transparent: ignored
        let report = gamut_report(&c, 1.5);
        assert_eq!(report.total_pixels, 4);
        assert_eq!(report.out_of_gamut, 2);
        assert_eq!(report.out_fraction(), 0.5);
        let mask = gamut_warning_mask(&c, 1.5).unwrap();
        assert_eq!(mask.pixels[0], 0xffff_00ff);
        assert_eq!(mask.pixels[3], 0);
        let overlay = gamut_warning_overlay(&c, 1.5).unwrap();
        assert_ne!(overlay.pixels[0], c.pixels[0]);
        assert_eq!(overlay.pixels[3], c.pixels[3]);

        let mut broken = Canvas::new(4, 4, 0);
        broken.pixels.clear();
        assert_eq!(gamut_report(&broken, 3.0).total_pixels, 0);
        assert!(gamut_warning_mask(&broken, 3.0).is_none());
        assert_eq!(
            apply_soft_proof(&mut broken, RenderingIntent::Perceptual, 3.0),
            0
        );
    }

    #[test]
    fn jpeg_segments_listed_until_sos() {
        let mut b = vec![0xFF, 0xD8]; // SOI
                                      // JFIF APP0 (proof29: anonymous APP0 refuses).
        b.extend([0xFF, 0xE0, 0, 16]);
        b.extend(b"JFIF\0");
        b.extend([1, 1, 0]);
        b.extend(1u16.to_be_bytes());
        b.extend(1u16.to_be_bytes());
        b.extend([0, 0]);
        // XMP APP1 (proof35: anonymous APP1 refuses).
        b.extend([0xFF, 0xE1, 0, 43]);
        b.extend(b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>");
        b.extend_from_slice(&jpeg_test_tables());
        // SOF0: 8-bit 16x16, 3 components (proof30: a
        // scan needs its frame).
        b.extend([0xFF, 0xC0, 0, 17, 8, 0, 16, 0, 16, 3]);
        b.extend([1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        // SOS: 3 components, length 6 + 2*3 (proof29).
        b.extend([0xFF, 0xDA, 0, 12]);
        b.extend([3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]);
        b.extend([0x11, 0x22, 0xFF, 0xD9]); // scan data + EOI (unwalked)
        let segs = list_jpeg_segments(&b).unwrap();
        let labels: Vec<String> = segs.iter().map(|s| s.label()).collect();
        assert_eq!(labels, ["SOI", "APP0", "APP1", "DQT", "DHT", "SOF0", "SOS"]);
        assert!(segs[1].is_metadata() && segs[2].is_metadata());
        assert!(!segs[3].is_metadata());

        assert!(list_jpeg_segments(b"\x89PNG").is_err());
        assert!(list_jpeg_segments(&[0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF]).is_err());
        assert!(list_jpeg_segments(&[0xFF, 0xD8, 0x00]).is_err());
    }

    fn fake_exif() -> Vec<u8> {
        // Little-endian TIFF, IFD0 with Make (offset), Model
        // (inline-ish offset), Orientation (inline short),
        // XResolution (rational at offset).
        let mut b = Vec::new();
        b.extend(b"II");
        b.extend(42u16.to_le_bytes());
        b.extend(8u32.to_le_bytes()); // IFD0 at 8
                                      // Entries: count, then 4 entries, then next-IFD 0.
        let entries_at = 8;
        let data_at = entries_at + 2 + 4 * 12 + 4;
        let make = b"Crabby\0";
        let model = b"PaintCam 9\0";
        // External values are word-aligned (proof29): pad
        // after each odd-length ASCII value.
        let make_off = data_at;
        let model_off = make_off + make.len() + 1;
        let xres_off = model_off + model.len() + 1;
        b.extend(4u16.to_le_bytes());
        let entry = |b: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: [u8; 4]| {
            b.extend(tag.to_le_bytes());
            b.extend(ty.to_le_bytes());
            b.extend(count.to_le_bytes());
            b.extend(value);
        };
        entry(
            &mut b,
            0x010F,
            2,
            make.len() as u32,
            (make_off as u32).to_le_bytes(),
        );
        entry(
            &mut b,
            0x0110,
            2,
            model.len() as u32,
            (model_off as u32).to_le_bytes(),
        );
        let mut orient = [0u8; 4];
        orient[..2].copy_from_slice(&6u16.to_le_bytes());
        entry(&mut b, 0x0112, 3, 1, orient);
        entry(&mut b, 0x011A, 5, 1, (xres_off as u32).to_le_bytes());
        b.extend(0u32.to_le_bytes()); // next IFD
        b.extend(make);
        b.push(0);
        b.extend(model);
        b.push(0);
        b.extend(300u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b
    }

    #[test]
    fn exif_summary_parses() {
        let exif = parse_exif_tiff(&fake_exif()).unwrap();
        assert!(exif.little_endian);
        assert_eq!(exif.entry_count, 4);
        assert_eq!(exif.make.as_deref(), Some("Crabby"));
        assert_eq!(exif.model.as_deref(), Some("PaintCam 9"));
        assert_eq!(exif.orientation, Some(6));
        assert_eq!(exif.x_resolution, Some(300.0));
        assert_eq!(exif.datetime, None);
    }

    #[test]
    fn exif_refusals() {
        assert!(parse_exif_tiff(&[]).is_err());
        assert!(parse_exif_tiff(b"ZZ\x2a\0\0\0\0\0").is_err());
        let mut bad = fake_exif();
        bad[2] = 43; // magic
        assert!(parse_exif_tiff(&bad).is_err());
        let mut bad2 = fake_exif();
        bad2[4..8].copy_from_slice(&u32::MAX.to_le_bytes()); // IFD offset
        assert!(parse_exif_tiff(&bad2).is_err());
        let mut truncated = fake_exif();
        truncated.truncate(20);
        assert!(parse_exif_tiff(&truncated).is_err());
    }
}
