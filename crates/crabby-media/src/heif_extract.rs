//! HEIF/AVIF primary-item extraction seam.
//!
//! This module extracts the *coded* primary image item from a
//! HEIC/HEIF/AVIF still image: its item type, declared
//! dimensions (`ispe`), codec configuration (`hvcC` for HEVC,
//! `av1C` for AV1) and the coded bytes located through `iloc`.
//!
//! It deliberately does **not** decode pixels. There is no
//! HEVC or AV1 decoder in the tree yet (see
//! `docs/HEIC_AVIF_DECODE.md` for the staged plan and honest
//! size estimates); the viewer keeps its named refusal for
//! these formats until a decoder lands. What this seam gives
//! that future decoder is a validated, bounded hand-off:
//! brand-checked container, exact box walks, capped counts,
//! in-bounds extents, and a strictly parsed codec
//! configuration record.
//!
//! Scope limits, stated plainly:
//! - Only `iloc` construction method 0 (file offsets) with
//!   data-reference index 0 is extracted. Method 1 (`idat`)
//!   and method 2 (item references) are refused, not guessed.
//! - A `grid` primary item returns its grid payload as the
//!   coded bytes with no codec config; tile items named by
//!   its `dimg` references are not extracted in this slice.
//! - Container *validation* (the fail-closed HEIF walk in
//!   [`crate::track`]) is not duplicated here; extraction is
//!   strict about everything it reads, but a file this module
//!   accepts has not passed that full walk.

/// Hard cap on extracted coded bytes. A still image larger
/// than this is refused rather than allocated.
pub const MAX_CODED_BYTES: usize = 64 * 1024 * 1024;
const MAX_ITEMS: u64 = 4096;
const MAX_EXTENTS: u64 = 256;
const MAX_PROPERTIES: usize = 1024;

/// Codec of the primary image item, from its `iinf` item
/// type. `Grid` is a derived item whose tiles carry the
/// actual codec; see the module scope limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeifCodec {
    Hevc,
    Av1,
    Grid,
}

/// Parsed `hvcC` (HEVCDecoderConfigurationRecord). Only the
/// fields a future decoder needs to size itself are decoded;
/// the parameter-set arrays are validated structurally
/// (counts, lengths, exact consumption) and kept raw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HvccConfig {
    pub profile_space: u8,
    pub tier_flag: bool,
    pub profile_idc: u8,
    pub profile_compatibility_flags: u32,
    pub constraint_indicator_flags: [u8; 6],
    pub level_idc: u8,
    pub min_spatial_segmentation_idc: u16,
    pub parallelism_type: u8,
    pub chroma_format_idc: u8,
    pub bit_depth_luma_minus8: u8,
    pub bit_depth_chroma_minus8: u8,
    pub avg_frame_rate: u16,
    pub constant_frame_rate: u8,
    pub num_temporal_layers: u8,
    pub temporal_id_nested: bool,
    pub length_size_minus_one: u8,
    /// (array_completeness, nal_unit_type, NAL unit bytes)
    pub arrays: Vec<(bool, u8, Vec<Vec<u8>>)>,
    /// The record exactly as stored, for the future decoder.
    pub raw: Vec<u8>,
}

/// Parsed `av1C` (AV1CodecConfigurationRecord).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Av1cConfig {
    pub seq_profile: u8,
    pub seq_level_idx_0: u8,
    pub seq_tier_0: bool,
    pub high_bitdepth: bool,
    pub twelve_bit: bool,
    pub monochrome: bool,
    pub chroma_subsampling_x: bool,
    pub chroma_subsampling_y: bool,
    pub chroma_sample_position: u8,
    pub initial_presentation_delay_minus_one: Option<u8>,
    /// `configOBUs` exactly as stored (usually the sequence
    /// header OBU), for the future decoder.
    pub config_obus: Vec<u8>,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecConfig {
    Hevc(HvccConfig),
    Av1(Av1cConfig),
}

/// The extracted primary image item. `coded` is the
/// concatenation of its `iloc` extents in order; for a
/// `grid` item it is the grid payload, not tile data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimaryItem {
    pub item_id: u32,
    pub codec: HeifCodec,
    /// Declared `ispe` dimensions, when the item carries an
    /// associated `ispe` property.
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub config: Option<CodecConfig>,
    pub coded: Vec<u8>,
}

/// One ISOBMFF box at `at`, bounded by `end`: type, payload
/// start, end offset. Overrunning or undersized boxes are
/// refused, not clamped (same rule as the track walk).
fn bx(data: &[u8], at: usize, end: usize) -> Option<(&[u8], usize, usize)> {
    let size32 = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
    let kind = data.get(at + 4..at + 8)?;
    let (header, box_end) = if size32 == 1 {
        let large = u64::from_be_bytes(data.get(at + 8..at + 16)?.try_into().ok()?);
        (16usize, at.checked_add(usize::try_from(large).ok()?)?)
    } else if size32 == 0 {
        (8usize, end)
    } else {
        (8usize, at.checked_add(size32)?)
    };
    if box_end > end || box_end < at + header {
        return None;
    }
    Some((kind, at + header, box_end))
}

/// Child boxes of a container payload, exact walk: trailing
/// bytes that are not a whole box refuse the container.
fn children(data: &[u8], mut at: usize, end: usize) -> Option<Vec<(&[u8], usize, usize)>> {
    let mut out = Vec::new();
    while at < end {
        let (kind, payload, box_end) = bx(data, at, end)?;
        out.push((kind, payload, box_end));
        at = box_end;
    }
    if at != end || out.len() > MAX_PROPERTIES {
        return None;
    }
    Some(out)
}

fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    foundation::checksum::be_u16(data, at)
}

fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    foundation::checksum::be_u32(data, at)
}

/// Whether the `ftyp` major/compatible brands name a
/// HEIC/HEIF/AVIF still image. Major brand decides first;
/// a video brand claiming image compatibility is not a
/// still image.
fn still_image_brand(data: &[u8]) -> bool {
    let Some((kind, payload, box_end)) = bx(data, 0, data.len()) else {
        return false;
    };
    if kind != b"ftyp" || box_end - payload < 8 || (box_end - payload - 8) % 4 != 0 {
        return false;
    }
    let major = &data[payload..payload + 4];
    let compat = &data[payload + 8..box_end];
    let has = |brands: &[&[u8; 4]]| {
        compat
            .chunks_exact(4)
            .any(|brand| brands.iter().any(|b| brand == *b))
    };
    const HEIC: &[&[u8; 4]] = &[
        b"heic", b"heix", b"hevc", b"heim", b"heis", b"hevm", b"hevs",
    ];
    if major == b"avif" || major == b"avis" || HEIC.iter().any(|b| major == *b) {
        true
    } else if major == b"mif1" || major == b"mif2" || major == b"msf1" {
        has(&[b"avif", b"avis"]) || has(HEIC)
    } else {
        false
    }
}

/// Strict `hvcC` parse: version 1 only, reserved bits as
/// specified, parameter-set arrays bounded and consumed
/// exactly. Trailing bytes refuse the record.
pub fn parse_hvcc(raw: &[u8]) -> Option<HvccConfig> {
    if raw.len() < 23 || raw[0] != 1 {
        return None;
    }
    let profile = raw[1];
    let segmentation = be_u16(raw, 13)?;
    if segmentation >> 12 != 0b1111
        || raw[15] >> 2 != 0b111111
        || raw[16] >> 2 != 0b111111
        || raw[17] >> 3 != 0b11111
        || raw[18] >> 3 != 0b11111
    {
        return None; // reserved bits are all-ones in hvcC
    }
    let flags = raw[21];
    let num_arrays = raw[22] as usize;
    let mut at = 23usize;
    let mut arrays = Vec::new();
    for _ in 0..num_arrays {
        let head = *raw.get(at)?;
        if head & 0x40 != 0 {
            return None; // reserved bit
        }
        let completeness = head & 0x80 != 0;
        let nal_type = head & 0x3f;
        let count = be_u16(raw, at + 1)? as usize;
        at += 3;
        let mut nalus = Vec::new();
        for _ in 0..count {
            let len = be_u16(raw, at)? as usize;
            at += 2;
            nalus.push(raw.get(at..at + len)?.to_vec());
            at += len;
        }
        arrays.push((completeness, nal_type, nalus));
    }
    if at != raw.len() {
        return None;
    }
    Some(HvccConfig {
        profile_space: profile >> 6,
        tier_flag: profile & 0x20 != 0,
        profile_idc: profile & 0x1f,
        profile_compatibility_flags: be_u32(raw, 2)?,
        constraint_indicator_flags: raw[6..12].try_into().ok()?,
        level_idc: raw[12],
        min_spatial_segmentation_idc: segmentation & 0x0fff,
        parallelism_type: raw[15] & 0x03,
        chroma_format_idc: raw[16] & 0x03,
        bit_depth_luma_minus8: raw[17] & 0x07,
        bit_depth_chroma_minus8: raw[18] & 0x07,
        avg_frame_rate: be_u16(raw, 19)?,
        constant_frame_rate: flags >> 6,
        num_temporal_layers: (flags >> 3) & 0x07,
        temporal_id_nested: flags & 0x04 != 0,
        length_size_minus_one: flags & 0x03,
        arrays,
        raw: raw.to_vec(),
    })
}

/// Strict `av1C` parse: marker/version, reserved bits zero,
/// everything after the 4-byte header is `configOBUs`.
pub fn parse_av1c(raw: &[u8]) -> Option<Av1cConfig> {
    if raw.len() < 4 || raw[0] != 0x81 {
        return None; // marker 1, version 1
    }
    if raw[3] >> 5 != 0 {
        return None; // reserved
    }
    let delay_present = raw[3] & 0x10 != 0;
    if !delay_present && raw[3] & 0x0f != 0 {
        return None; // reserved when no delay is stated
    }
    Some(Av1cConfig {
        seq_profile: raw[1] >> 5,
        seq_level_idx_0: raw[1] & 0x1f,
        seq_tier_0: raw[2] & 0x80 != 0,
        high_bitdepth: raw[2] & 0x40 != 0,
        twelve_bit: raw[2] & 0x20 != 0,
        monochrome: raw[2] & 0x10 != 0,
        chroma_subsampling_x: raw[2] & 0x08 != 0,
        chroma_subsampling_y: raw[2] & 0x04 != 0,
        chroma_sample_position: raw[2] & 0x03,
        initial_presentation_delay_minus_one: delay_present.then_some(raw[3] & 0x0f),
        config_obus: raw[4..].to_vec(),
        raw: raw.to_vec(),
    })
}

struct IlocEntry {
    item_id: u32,
    construction: u16,
    data_reference: u16,
    extents: Vec<(u64, u64)>, // (offset, length), base applied
}

/// `iloc` versions 0-2, exact consumption, capped counts.
/// Field sizes are 0/4/8 only, matching the track walk.
fn parse_iloc(data: &[u8], payload: usize, end: usize) -> Option<Vec<IlocEntry>> {
    let version = *data.get(payload)?;
    if version > 2 || end - payload < 6 || data[payload + 1..payload + 4] != [0, 0, 0] {
        return None;
    }
    let mut at = payload + 4;
    let read = |data: &[u8], at: &mut usize, n: usize| -> Option<u64> {
        if n > 8 || *at + n > end {
            return None;
        }
        let mut value = 0u64;
        for i in 0..n {
            value = (value << 8) | data[*at + i] as u64;
        }
        *at += n;
        Some(value)
    };
    let sizes = *data.get(at)?;
    at += 1;
    let (offset_size, length_size) = ((sizes >> 4) as usize, (sizes & 0x0f) as usize);
    let sizes2 = *data.get(at)?;
    at += 1;
    let base_offset_size = (sizes2 >> 4) as usize;
    let index_size = if version == 0 {
        if sizes2 & 0x0f != 0 {
            return None;
        }
        0
    } else {
        (sizes2 & 0x0f) as usize
    };
    if [offset_size, length_size, base_offset_size, index_size]
        .iter()
        .any(|n| !matches!(n, 0 | 4 | 8))
    {
        return None;
    }
    let item_count = if version == 2 {
        read(data, &mut at, 4)?
    } else {
        read(data, &mut at, 2)?
    };
    if item_count > MAX_ITEMS {
        return None;
    }
    let mut items = Vec::new();
    for _ in 0..item_count {
        let item_id = if version == 2 {
            read(data, &mut at, 4)? as u32
        } else {
            read(data, &mut at, 2)? as u32
        };
        if items.iter().any(|e: &IlocEntry| e.item_id == item_id) {
            return None;
        }
        let construction = if version == 0 {
            0
        } else {
            read(data, &mut at, 2)? as u16
        };
        if construction > 2 {
            return None;
        }
        let data_reference = read(data, &mut at, 2)? as u16;
        let base_offset = read(data, &mut at, base_offset_size)?;
        let extent_count = read(data, &mut at, 2)?;
        if extent_count > MAX_EXTENTS {
            return None;
        }
        let mut extents = Vec::new();
        for _ in 0..extent_count {
            if index_size > 0 && read(data, &mut at, index_size)? == 0 {
                return None; // extent_index 0 is reserved
            }
            let offset = base_offset.checked_add(read(data, &mut at, offset_size)?)?;
            let length = read(data, &mut at, length_size)?;
            extents.push((offset, length));
        }
        items.push(IlocEntry {
            item_id,
            construction,
            data_reference,
            extents,
        });
    }
    if at != end {
        return None;
    }
    Some(items)
}

/// Item types from `iinf`/`infe` (versions 2 and 3, the
/// forms that carry an item type).
fn parse_iinf(data: &[u8], payload: usize, end: usize) -> Option<Vec<(u32, [u8; 4])>> {
    let version = *data.get(payload)?;
    if end - payload < 6 {
        return None;
    }
    let (count, mut at) = if version == 0 {
        (be_u16(data, payload + 4)? as u64, payload + 6)
    } else {
        (be_u32(data, payload + 4)? as u64, payload + 8)
    };
    if count > MAX_ITEMS {
        return None;
    }
    let mut types = Vec::new();
    for (kind, p, e) in children(data, at, end)? {
        if kind != b"infe" || e - p < 4 {
            continue;
        }
        let infe_version = data[p];
        let (item_id, type_at) = match infe_version {
            2 => (be_u16(data, p + 4)? as u32, p + 8),
            3 => (be_u32(data, p + 4)?, p + 8),
            _ => continue,
        };
        let item_type: [u8; 4] = data.get(type_at..type_at + 4)?.try_into().ok()?;
        types.push((item_id, item_type));
        at = e;
    }
    let _ = at;
    Some(types)
}

/// Property associations from `ipma`: item_id -> 1-based
/// property indices into `ipco`.
fn parse_ipma(data: &[u8], payload: usize, end: usize) -> Option<Vec<(u32, Vec<usize>)>> {
    let version = *data.get(payload)?;
    let flags = (data[payload + 1] as u32) << 16
        | (data[payload + 2] as u32) << 8
        | data[payload + 3] as u32;
    let wide_index = flags & 1 != 0;
    let mut at = payload + 4;
    let entry_count = be_u32(data, at)? as u64;
    at += 4;
    if entry_count > MAX_ITEMS {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..entry_count {
        let item_id = if version < 1 {
            let id = be_u16(data, at)? as u32;
            at += 2;
            id
        } else {
            let id = be_u32(data, at)?;
            at += 4;
            id
        };
        let assoc_count = *data.get(at)? as usize;
        at += 1;
        let mut indices = Vec::new();
        for _ in 0..assoc_count {
            let index = if wide_index {
                let v = be_u16(data, at)? & 0x7fff;
                at += 2;
                v as usize
            } else {
                let v = *data.get(at)? & 0x7f;
                at += 1;
                v as usize
            };
            if index == 0 {
                return None; // property indices are 1-based
            }
            indices.push(index);
        }
        out.push((item_id, indices));
    }
    if at != end {
        return None;
    }
    Some(out)
}

/// Extract the primary image item from a HEIC/HEIF/AVIF
/// still image. `None` for anything outside the stated
/// scope — never a partial or guessed extraction.
pub fn extract_primary_item(data: &[u8]) -> Option<PrimaryItem> {
    if !still_image_brand(data) {
        return None;
    }
    let top = children(data, 0, data.len())?;
    let (_, meta_payload, meta_end) = *top.iter().find(|(k, ..)| *k == b"meta")?;
    if meta_end - meta_payload < 4 {
        return None;
    }
    // meta is a full box: version/flags precede its children.
    let meta = children(data, meta_payload + 4, meta_end)?;

    let mut primary_id: Option<u32> = None;
    let mut iloc: Vec<IlocEntry> = Vec::new();
    let mut item_types: Vec<(u32, [u8; 4])> = Vec::new();
    let mut properties: Vec<(&[u8], usize, usize)> = Vec::new();
    let mut associations: Vec<(u32, Vec<usize>)> = Vec::new();

    for (kind, payload, end) in &meta {
        match *kind {
            b"pitm" => {
                let version = *data.get(*payload)?;
                primary_id = Some(match version {
                    0 => be_u16(data, payload + 4)? as u32,
                    1 => be_u32(data, payload + 4)?,
                    _ => return None,
                });
            }
            b"iloc" => iloc = parse_iloc(data, *payload, *end)?,
            b"iinf" => item_types = parse_iinf(data, *payload, *end)?,
            b"iprp" => {
                for (k, p, e) in children(data, *payload, *end)? {
                    match k {
                        b"ipco" => properties = children(data, p, e)?,
                        b"ipma" => associations = parse_ipma(data, p, e)?,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let item_id = primary_id?;
    let codec = match item_types.iter().find(|(id, _)| *id == item_id)?.1 {
        t if &t == b"hvc1" => HeifCodec::Hevc,
        t if &t == b"av01" => HeifCodec::Av1,
        t if &t == b"grid" => HeifCodec::Grid,
        _ => return None,
    };

    let entry = iloc.iter().find(|e| e.item_id == item_id)?;
    if entry.construction != 0 || entry.data_reference != 0 {
        return None; // idat / item-reference construction: refused
    }
    if entry.extents.is_empty() {
        return None;
    }
    let mut coded = Vec::new();
    for (offset, length) in &entry.extents {
        let (offset, length) = (
            usize::try_from(*offset).ok()?,
            usize::try_from(*length).ok()?,
        );
        if length == 0 || coded.len() + length > MAX_CODED_BYTES {
            return None;
        }
        coded.extend_from_slice(data.get(offset..offset + length)?);
    }

    let mut width = None;
    let mut height = None;
    let mut config = None;
    if let Some((_, indices)) = associations.iter().find(|(id, _)| *id == item_id) {
        for index in indices {
            let (kind, payload, end) = properties.get(index - 1)?;
            match *kind {
                b"ispe" => {
                    if end - payload != 12 {
                        return None;
                    }
                    width = Some(be_u32(data, payload + 4)?);
                    height = Some(be_u32(data, payload + 8)?);
                    if width == Some(0) || height == Some(0) {
                        return None;
                    }
                }
                b"hvcC" if codec == HeifCodec::Hevc => {
                    config = Some(CodecConfig::Hevc(parse_hvcc(&data[*payload..*end])?));
                }
                b"av1C" if codec == HeifCodec::Av1 => {
                    config = Some(CodecConfig::Av1(parse_av1c(&data[*payload..*end])?));
                }
                _ => {}
            }
        }
    }
    // A coded item without its codec configuration is not a
    // usable hand-off; grid payloads carry none by design.
    if codec != HeifCodec::Grid && config.is_none() {
        return None;
    }

    Some(PrimaryItem {
        item_id,
        codec,
        width,
        height,
        config,
        coded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    fn full_bx(kind: &[u8; 4], version: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, 0];
        body.extend_from_slice(payload);
        bx(kind, &body)
    }

    fn hvcc() -> Vec<u8> {
        let mut r = vec![1u8, 0x01]; // version, profile_idc 1
        r.extend_from_slice(&0x6000_0000u32.to_be_bytes());
        r.extend_from_slice(&[0x90, 0, 0, 0, 0, 0]);
        r.push(93); // level
        r.extend_from_slice(&0xf000u16.to_be_bytes());
        r.extend_from_slice(&[0xfc, 0xfd, 0xf8, 0xf8]);
        r.extend_from_slice(&0u16.to_be_bytes());
        r.push(0x0f); // temporal layers 1, nested, length_size 4
        r.push(1); // one array
        r.push(0xa0); // complete, NAL type 32 (VPS)
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&3u16.to_be_bytes());
        r.extend_from_slice(&[0x40, 0x01, 0x0c]);
        r
    }

    fn av1c() -> Vec<u8> {
        vec![0x81, 0x20, 0x00, 0x00, 0x0a, 0x0b] // profile 1, level 0, OBUs
    }

    /// Minimal still image: ftyp + meta(pitm, iinf, iprp, iloc)
    /// + mdat holding `coded`. iloc extent offset is patched
    /// once the layout is known (two-pass, same length).
    fn still(
        major: &[u8; 4],
        item_type: &[u8; 4],
        config_kind: &[u8; 4],
        config: &[u8],
        coded: &[u8],
    ) -> Vec<u8> {
        let build = |extent_offset: u32| -> Vec<u8> {
            let mut ftyp = Vec::new();
            ftyp.extend_from_slice(major);
            ftyp.extend_from_slice(&0u32.to_be_bytes());
            ftyp.extend_from_slice(major);
            ftyp.extend_from_slice(b"mif1");

            let pitm = full_bx(b"pitm", 0, &1u16.to_be_bytes());
            let mut infe_body = Vec::new();
            infe_body.extend_from_slice(&1u16.to_be_bytes());
            infe_body.extend_from_slice(&0u16.to_be_bytes());
            infe_body.extend_from_slice(item_type);
            infe_body.push(0);
            let infe = full_bx(b"infe", 2, &infe_body);
            let mut iinf_body = 1u16.to_be_bytes().to_vec();
            iinf_body.extend_from_slice(&infe);
            let iinf = full_bx(b"iinf", 0, &iinf_body);

            let mut ispe_body = Vec::new();
            ispe_body.extend_from_slice(&640u32.to_be_bytes());
            ispe_body.extend_from_slice(&480u32.to_be_bytes());
            let ispe = full_bx(b"ispe", 0, &ispe_body);
            let cfg = bx(config_kind, config);
            let mut ipco_body = ispe;
            ipco_body.extend_from_slice(&cfg);
            let ipco = bx(b"ipco", &ipco_body);
            let mut ipma_body = Vec::new();
            ipma_body.extend_from_slice(&1u32.to_be_bytes());
            ipma_body.extend_from_slice(&1u16.to_be_bytes());
            ipma_body.push(2); // two associations
            ipma_body.push(0x81); // essential, property 1 (ispe)
            ipma_body.push(0x82); // essential, property 2 (config)
            let ipma = full_bx(b"ipma", 0, &ipma_body);
            let mut iprp_body = ipco;
            iprp_body.extend_from_slice(&ipma);
            let iprp = bx(b"iprp", &iprp_body);

            let mut iloc_body = vec![0x44, 0x00]; // offset/length 4, base/index 0
            iloc_body.extend_from_slice(&1u16.to_be_bytes()); // one item
            iloc_body.extend_from_slice(&1u16.to_be_bytes()); // item_id
            iloc_body.extend_from_slice(&0u16.to_be_bytes()); // data ref
            iloc_body.extend_from_slice(&1u16.to_be_bytes()); // one extent
            iloc_body.extend_from_slice(&extent_offset.to_be_bytes());
            iloc_body.extend_from_slice(&(coded.len() as u32).to_be_bytes());
            let iloc = full_bx(b"iloc", 0, &iloc_body);

            let mut meta_body = pitm;
            meta_body.extend_from_slice(&iinf);
            meta_body.extend_from_slice(&iprp);
            meta_body.extend_from_slice(&iloc);
            let meta = full_bx(b"meta", 0, &meta_body);

            let mut out = bx(b"ftyp", &ftyp);
            out.extend_from_slice(&meta);
            out.extend_from_slice(&bx(b"mdat", coded));
            out
        };
        let probe = build(0);
        let mdat_payload = probe.len() - coded.len();
        build(mdat_payload as u32)
    }

    #[test]
    fn extracts_hevc_primary_item() {
        let coded = [0, 0, 0, 2, 0x26, 0x01, 0xaa, 0xbb];
        let file = still(b"heic", b"hvc1", b"hvcC", &hvcc(), &coded);
        let item = extract_primary_item(&file).expect("extract");
        assert_eq!(item.codec, HeifCodec::Hevc);
        assert_eq!((item.width, item.height), (Some(640), Some(480)));
        assert_eq!(item.coded, coded);
        match item.config {
            Some(CodecConfig::Hevc(cfg)) => {
                assert_eq!(cfg.profile_idc, 1);
                assert_eq!(cfg.level_idc, 93);
                assert_eq!(cfg.length_size_minus_one, 3);
                assert_eq!(cfg.arrays.len(), 1);
                assert_eq!(cfg.arrays[0].1, 32);
            }
            other => panic!("config {other:?}"),
        }
    }

    #[test]
    fn extracts_av1_primary_item() {
        let coded = [0x12, 0x00, 0x0a, 0x0b];
        let file = still(b"avif", b"av01", b"av1C", &av1c(), &coded);
        let item = extract_primary_item(&file).expect("extract");
        assert_eq!(item.codec, HeifCodec::Av1);
        assert_eq!(item.coded, coded);
        match item.config {
            Some(CodecConfig::Av1(cfg)) => {
                assert_eq!(cfg.seq_profile, 1);
                assert_eq!(cfg.config_obus, [0x0a, 0x0b]);
            }
            other => panic!("config {other:?}"),
        }
    }

    #[test]
    fn refuses_out_of_scope_and_hostile_inputs() {
        let coded = [1u8, 2, 3, 4];
        // Video brand is not a still image.
        let file = still(b"isom", b"hvc1", b"hvcC", &hvcc(), &coded);
        assert!(extract_primary_item(&file).is_none());
        // Truncated file / extent past EOF.
        let file = still(b"heic", b"hvc1", b"hvcC", &hvcc(), &coded);
        assert!(extract_primary_item(&file[..file.len() - 2]).is_none());
        // Corrupt hvcC reserved bits.
        let mut bad = hvcc();
        bad[15] = 0;
        let file = still(b"heic", b"hvc1", b"hvcC", &bad, &coded);
        assert!(extract_primary_item(&file).is_none());
        // Missing codec config association target type.
        let file = still(b"heic", b"hvc1", b"free", &hvcc(), &coded);
        assert!(extract_primary_item(&file).is_none());
        // Empty and garbage inputs.
        assert!(extract_primary_item(&[]).is_none());
        assert!(extract_primary_item(b"not a heif file at all").is_none());
    }

    #[test]
    fn truncation_and_mutation_never_panic() {
        let file = still(b"heic", b"hvc1", b"hvcC", &hvcc(), &[1, 2, 3, 4, 5, 6]);
        for end in 0..file.len() {
            let _ = extract_primary_item(&file[..end]);
        }
        for at in 0..file.len() {
            for flip in [0x00u8, 0xff, 0x80] {
                let mut mutated = file.clone();
                mutated[at] = flip;
                let _ = extract_primary_item(&mutated);
            }
        }
    }

    #[test]
    fn config_parsers_are_strict() {
        assert!(parse_hvcc(&hvcc()).is_some());
        let mut trailing = hvcc();
        trailing.push(0);
        assert!(parse_hvcc(&trailing).is_none());
        assert!(parse_hvcc(&hvcc()[..10]).is_none());
        assert!(parse_av1c(&av1c()).is_some());
        assert!(parse_av1c(&[0x80, 0x20, 0, 0]).is_none()); // marker/version
        assert!(parse_av1c(&[0x81, 0x20, 0, 0x01]).is_none()); // reserved
        assert!(parse_av1c(&[0x81, 0x20, 0]).is_none());
    }
}
