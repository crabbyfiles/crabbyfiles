//! OpenType shaping basics (std only, from the OpenType spec):
//!
//! - GSUB ligature substitution (lookup type 4) for `liga`/`rlig`/`ccmp`
//!   features: e.g. f+i -> fi, emoji ZWJ sequences -> single glyph.
//! - GSUB single substitution (lookup type 1) for Arabic positional forms
//!   (`isol`/`init`/`medi`/`fina`, see `complex`) and Indic reordering
//!   basics (pre-base matra, reph).
//! - Kerning from the legacy `kern` table (format 0) and GPOS PairPos
//!   (lookup type 2, formats 1 and 2) under the `kern` feature.
//!
//! This is deliberately a subset: no contextual/chaining lookups, no
//! mark attachment, no script-specific reordering (see `bidi` for levels).

use std::collections::HashMap;

use crate::complex::{arabic_forms, indic_reorder, is_arabic, is_indic};
use crate::font::{Font, GlyphId};

fn u16be(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn i16be(data: &[u8], off: usize) -> Option<i16> {
    u16be(data, off).map(|v| v as i16)
}

/// Coverage table -> glyphs in coverage order.
/// Caps against hostile GSUB/GPOS expansion (coverage ranges and
/// class-pair products can otherwise allocate gigabytes from a
/// small table). Real fonts stay far below these.
const MAX_COVERAGE: usize = 65_536;
const MAX_KERN_PAIRS: usize = 262_144;
const MAX_LIGATURES: usize = 65_536;

fn parse_coverage(data: &[u8], off: usize) -> Vec<GlyphId> {
    let mut glyphs = Vec::new();
    match u16be(data, off) {
        Some(1) => {
            if let Some(count) = u16be(data, off + 2) {
                for i in 0..count as usize {
                    if let Some(g) = u16be(data, off + 4 + i * 2) {
                        glyphs.push(g);
                    }
                }
            }
        }
        Some(2) => {
            if let Some(count) = u16be(data, off + 2) {
                for i in 0..count as usize {
                    let rec = off + 4 + i * 6;
                    if let (Some(start), Some(end)) = (u16be(data, rec), u16be(data, rec + 2)) {
                        for g in start..=end {
                            if glyphs.len() >= MAX_COVERAGE {
                                return glyphs;
                            }
                            glyphs.push(g);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    glyphs
}

/// Feature tag -> lookup indices, from a GSUB/GPOS header.
/// Layout: version(4) scriptList(2) featureList(2) lookupList(2).
fn feature_lookups(table: &[u8], wanted: &[[u8; 4]]) -> Vec<usize> {
    let mut out = Vec::new();
    let Some(feature_list) = u16be(table, 6).map(|v| v as usize) else {
        return out;
    };
    let Some(count) = u16be(table, feature_list) else {
        return out;
    };
    for i in 0..(count as usize).min(4096) {
        let rec = feature_list + 2 + i * 6;
        let Some(tag) = table.get(rec..rec + 4) else {
            continue;
        };
        if !wanted.iter().any(|w| w == tag) {
            continue;
        }
        let Some(feature_off) = u16be(table, rec + 4).map(|v| feature_list + v as usize) else {
            continue;
        };
        // Feature: params(2) lookupIndexCount(2) indices...
        if let Some(n) = u16be(table, feature_off + 2) {
            for j in 0..(n as usize).min(4096) {
                if let Some(idx) = u16be(table, feature_off + 4 + j * 2) {
                    if !out.contains(&(idx as usize)) {
                        out.push(idx as usize);
                    }
                }
            }
        }
    }
    out
}

/// Subtable offsets for a lookup of the given type.
fn lookup_subtables(table: &[u8], lookup_index: usize, wanted_type: u16) -> Vec<usize> {
    let mut out = Vec::new();
    let Some(lookup_list) = u16be(table, 8).map(|v| v as usize) else {
        return out;
    };
    let Some(lookup_off) =
        u16be(table, lookup_list + 2 + lookup_index * 2).map(|v| lookup_list + v as usize)
    else {
        return out;
    };
    if u16be(table, lookup_off) != Some(wanted_type) {
        return out;
    }
    if let Some(n) = u16be(table, lookup_off + 4) {
        for i in 0..(n as usize).min(4096) {
            if let Some(off) = u16be(table, lookup_off + 6 + i * 2) {
                out.push(lookup_off + off as usize);
            }
        }
    }
    out
}

/// Ligature map: component glyph sequence -> ligature glyph.
fn parse_gsub_ligatures(font: &Font) -> HashMap<Vec<GlyphId>, GlyphId> {
    let mut map = HashMap::new();
    let Some(gsub) = font.table_data(b"GSUB") else {
        return map;
    };
    for lookup in feature_lookups(gsub, &[*b"liga", *b"rlig", *b"ccmp"]) {
        for sub in lookup_subtables(gsub, lookup, 4) {
            // LigatureSubst format 1: format(2) coverage(2) setCount(2) sets...
            if u16be(gsub, sub) != Some(1) {
                continue;
            }
            let Some(cov_off) = u16be(gsub, sub + 2).map(|v| sub + v as usize) else {
                continue;
            };
            let coverage = parse_coverage(gsub, cov_off);
            let Some(set_count) = u16be(gsub, sub + 4) else {
                continue;
            };
            for i in 0..(set_count as usize).min(coverage.len()) {
                let first = coverage[i];
                let Some(set_off) = u16be(gsub, sub + 6 + i * 2).map(|v| sub + v as usize) else {
                    continue;
                };
                let Some(lig_count) = u16be(gsub, set_off) else {
                    continue;
                };
                for j in 0..lig_count as usize {
                    let Some(lig_off) =
                        u16be(gsub, set_off + 2 + j * 2).map(|v| set_off + v as usize)
                    else {
                        continue;
                    };
                    // Ligature: glyph(2) componentCount(2) components[1..]
                    let (Some(lig_glyph), Some(comp_count)) =
                        (u16be(gsub, lig_off), u16be(gsub, lig_off + 2))
                    else {
                        continue;
                    };
                    if comp_count < 2 || comp_count > 32 || map.len() >= MAX_LIGATURES {
                        continue;
                    }
                    let mut seq = vec![first];
                    let mut ok = true;
                    for k in 0..comp_count as usize - 1 {
                        match u16be(gsub, lig_off + 4 + k * 2) {
                            Some(g) => seq.push(g),
                            None => ok = false,
                        }
                    }
                    if ok {
                        map.entry(seq).or_insert(lig_glyph);
                    }
                }
            }
        }
    }
    map
}

/// GSUB single substitutions (lookup type 1, formats 1 and 2) for one
/// feature: glyph -> replacement glyph.
fn parse_gsub_single(font: &Font, feature: [u8; 4]) -> HashMap<GlyphId, GlyphId> {
    let mut map = HashMap::new();
    let Some(gsub) = font.table_data(b"GSUB") else {
        return map;
    };
    for lookup in feature_lookups(gsub, &[feature]) {
        for sub in lookup_subtables(gsub, lookup, 1) {
            let Some(cov_off) = u16be(gsub, sub + 2).map(|v| sub + v as usize) else {
                continue;
            };
            let coverage = parse_coverage(gsub, cov_off);
            match u16be(gsub, sub) {
                Some(1) => {
                    // DeltaGlyphID added modulo 65536.
                    if let Some(delta) = i16be(gsub, sub + 4) {
                        for g in coverage {
                            map.entry(g).or_insert(g.wrapping_add(delta as u16));
                        }
                    }
                }
                Some(2) => {
                    if let Some(count) = u16be(gsub, sub + 4) {
                        for i in 0..(count as usize).min(coverage.len()) {
                            if let Some(repl) = u16be(gsub, sub + 6 + i * 2) {
                                map.entry(coverage[i]).or_insert(repl);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    map
}

/// Legacy kern table, format 0 subtables.
fn parse_kern_table(font: &Font, map: &mut HashMap<(GlyphId, GlyphId), i16>) {
    // (length validation inside)
    let Some(kern) = font.table_data(b"kern") else {
        return;
    };
    // Version 0 (u16) or 1.0 (u32, Apple). Handle version 0.
    if u16be(kern, 0) != Some(0) {
        return;
    }
    let Some(n_tables) = u16be(kern, 2) else {
        return;
    };
    let mut pos = 4usize;
    for _ in 0..n_tables {
        let (Some(length), Some(coverage)) = (u16be(kern, pos + 2), u16be(kern, pos + 4)) else {
            return;
        };
        if length < 6 || pos + length as usize > kern.len() {
            return;
        }
        let format = coverage >> 8;
        if format == 0 {
            if let Some(n_pairs) = u16be(kern, pos + 6) {
                let fits = (length as usize).saturating_sub(14) / 6;
                for i in 0..(n_pairs as usize).min(fits) {
                    let rec = pos + 14 + i * 6;
                    if let (Some(l), Some(r), Some(v)) =
                        (u16be(kern, rec), u16be(kern, rec + 2), i16be(kern, rec + 4))
                    {
                        if map.len() < MAX_KERN_PAIRS {
                            map.entry((l, r)).or_insert(v);
                        }
                    }
                }
            }
        }
        pos += length as usize;
    }
}

/// Size in bytes of a GPOS value record for a value format.
fn value_record_size(format: u16) -> usize {
    format.count_ones() as usize * 2
}

/// xAdvance field of a value record (field order: xPla, yPla, xAdv, yAdv,
/// xPlaDev, yPlaDev, xAdvDev, yAdvDev).
fn value_x_advance(data: &[u8], off: usize, format: u16) -> i16 {
    if format & 0x0004 == 0 {
        return 0;
    }
    let preceding = (format & 0x0003).count_ones() as usize;
    i16be(data, off + preceding * 2).unwrap_or(0)
}

/// GPOS PairPos (lookup type 2), formats 1 and 2.
fn parse_gpos_kerning(font: &Font, map: &mut HashMap<(GlyphId, GlyphId), i16>) {
    let Some(gpos) = font.table_data(b"GPOS") else {
        return;
    };
    for lookup in feature_lookups(gpos, &[*b"kern"]) {
        for sub in lookup_subtables(gpos, lookup, 2) {
            let Some(format) = u16be(gpos, sub) else {
                continue;
            };
            let Some(cov_off) = u16be(gpos, sub + 2).map(|v| sub + v as usize) else {
                continue;
            };
            let coverage = parse_coverage(gpos, cov_off);
            let (Some(vf1), Some(vf2)) = (u16be(gpos, sub + 4), u16be(gpos, sub + 6)) else {
                continue;
            };
            let (size1, size2) = (value_record_size(vf1), value_record_size(vf2));
            match format {
                1 => {
                    let Some(set_count) = u16be(gpos, sub + 8) else {
                        continue;
                    };
                    for i in 0..(set_count as usize).min(coverage.len()) {
                        let first = coverage[i];
                        let Some(set_off) = u16be(gpos, sub + 10 + i * 2).map(|v| sub + v as usize)
                        else {
                            continue;
                        };
                        let Some(pair_count) = u16be(gpos, set_off) else {
                            continue;
                        };
                        for j in 0..pair_count as usize {
                            let rec = set_off + 2 + j * (2 + size1 + size2);
                            if let Some(second) = u16be(gpos, rec) {
                                let adj = value_x_advance(gpos, rec + 2, vf1);
                                if adj != 0 && map.len() < MAX_KERN_PAIRS {
                                    map.entry((first, second)).or_insert(adj);
                                }
                            }
                        }
                    }
                }
                2 => {
                    // classDef1(2) classDef2(2) class1Count(2) class2Count(2) records...
                    let (Some(cd1), Some(cd2)) = (
                        u16be(gpos, sub + 8).map(|v| sub + v as usize),
                        u16be(gpos, sub + 10).map(|v| sub + v as usize),
                    ) else {
                        continue;
                    };
                    let (Some(c1_count), Some(c2_count)) =
                        (u16be(gpos, sub + 12), u16be(gpos, sub + 14))
                    else {
                        continue;
                    };
                    if (c1_count as usize)
                        .checked_mul(c2_count as usize)
                        .map_or(true, |n| n > 4_194_304)
                    {
                        continue;
                    }
                    let class1 = parse_class_def(gpos, cd1);
                    let class2 = parse_class_def(gpos, cd2);
                    let records = sub + 16;
                    let record_size = size1 + size2;
                    // Expand only pairs where first glyph is in coverage.
                    let mut by_class2: HashMap<u16, Vec<GlyphId>> = HashMap::new();
                    for (g, c) in &class2 {
                        by_class2.entry(*c).or_default().push(*g);
                    }
                    for &first in &coverage {
                        let c1 = class1.get(&first).copied().unwrap_or(0) as usize;
                        if c1 >= c1_count as usize {
                            continue;
                        }
                        for c2 in 0..c2_count as usize {
                            let rec = records + (c1 * c2_count as usize + c2) * record_size;
                            let adj = value_x_advance(gpos, rec, vf1);
                            if adj == 0 {
                                continue;
                            }
                            if let Some(seconds) = by_class2.get(&(c2 as u16)) {
                                for &second in seconds {
                                    if map.len() >= MAX_KERN_PAIRS {
                                        return;
                                    }
                                    map.entry((first, second)).or_insert(adj);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// ClassDef table (formats 1 and 2) -> glyph -> class.
fn parse_class_def(data: &[u8], off: usize) -> HashMap<GlyphId, u16> {
    let mut map = HashMap::new();
    match u16be(data, off) {
        Some(1) => {
            if let (Some(start), Some(count)) = (u16be(data, off + 2), u16be(data, off + 4)) {
                for i in 0..count as usize {
                    if let Some(class) = u16be(data, off + 6 + i * 2) {
                        if class != 0 {
                            if let Some(g) = start.checked_add(i as u16) {
                                map.insert(g, class);
                            }
                        }
                    }
                }
            }
        }
        Some(2) => {
            if let Some(count) = u16be(data, off + 2) {
                for i in 0..count as usize {
                    let rec = off + 4 + i * 6;
                    if let (Some(start), Some(end), Some(class)) =
                        (u16be(data, rec), u16be(data, rec + 2), u16be(data, rec + 4))
                    {
                        if class != 0 {
                            for g in start..=end {
                                if map.len() >= MAX_COVERAGE {
                                    return map;
                                }
                                map.insert(g, class);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    map
}

/// One shaped glyph: cluster = byte index of its first source char.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShapedGlyph {
    pub glyph: GlyphId,
    pub cluster: usize,
    /// Advance including kerning adjustment, in font units.
    pub x_advance: f32,
    /// Kerning adjustment applied after this glyph, in font units.
    pub kern: f32,
}

/// Shaping tables extracted from a font (ligatures + kerning pairs).
#[derive(Debug, Default)]
pub struct Shaper {
    ligatures: HashMap<Vec<GlyphId>, GlyphId>,
    max_ligature_len: usize,
    kerning: HashMap<(GlyphId, GlyphId), i16>,
    /// Arabic positional-form substitutions by feature tag.
    forms: HashMap<[u8; 4], HashMap<GlyphId, GlyphId>>,
}

impl Shaper {
    pub fn from_font(font: &Font) -> Self {
        let ligatures = parse_gsub_ligatures(font);
        let max_ligature_len = ligatures.keys().map(|k| k.len()).max().unwrap_or(0);
        let mut kerning = HashMap::new();
        // GPOS is authoritative in OpenType; legacy kern fills gaps.
        parse_gpos_kerning(font, &mut kerning);
        parse_kern_table(font, &mut kerning);
        let mut forms = HashMap::new();
        // Arabic positional forms plus every other single-subst
        // feature the font advertises (smcp, tnum, onum, salt...),
        // discoverable via features()/apply_single()/shape_with_features().
        let mut wanted: Vec<[u8; 4]> = vec![*b"isol", *b"init", *b"medi", *b"fina"];
        if let Some(gsub) = font.table_data(b"GSUB") {
            if let Some(feature_list) = u16be(gsub, 6).map(|v| v as usize) {
                if let Some(count) = u16be(gsub, feature_list) {
                    for i in 0..(count as usize).min(512) {
                        let rec = feature_list + 2 + i * 6;
                        if let Some(tag) = gsub.get(rec..rec + 4) {
                            let tag: [u8; 4] = tag.try_into().unwrap();
                            if !wanted.contains(&tag) {
                                wanted.push(tag);
                            }
                        }
                    }
                }
            }
        }
        for feature in wanted {
            let map = parse_gsub_single(font, feature);
            if !map.is_empty() {
                forms.insert(feature, map);
            }
        }
        Self {
            ligatures,
            max_ligature_len,
            kerning,
            forms,
        }
    }

    pub fn ligature_count(&self) -> usize {
        self.ligatures.len()
    }
    pub fn kerning_pair_count(&self) -> usize {
        self.kerning.len()
    }
    pub fn kern_pair(&self, left: GlyphId, right: GlyphId) -> i16 {
        self.kerning.get(&(left, right)).copied().unwrap_or(0)
    }
    pub fn ligature(&self, sequence: &[GlyphId]) -> Option<GlyphId> {
        self.ligatures.get(sequence).copied()
    }

    /// Single-substitution result for a feature (e.g. Arabic `init` form
    /// of a glyph), if the font provides one.
    pub fn single_subst(&self, feature: [u8; 4], glyph: GlyphId) -> Option<GlyphId> {
        self.forms.get(&feature)?.get(&glyph).copied()
    }

    /// True if the font has Arabic positional-form substitutions.
    pub fn has_arabic_forms(&self) -> bool {
        self.forms
            .keys()
            .any(|f| matches!(f, b"isol" | b"init" | b"medi" | b"fina"))
    }
    /// Single-substitution features available, sorted.
    pub fn features(&self) -> Vec<[u8; 4]> {
        let mut tags: Vec<[u8; 4]> = self.forms.keys().copied().collect();
        tags.sort_unstable();
        tags
    }
    /// Apply a single-substitution feature to glyph ids in place;
    /// returns how many glyphs changed.
    pub fn apply_single(&self, feature: [u8; 4], glyphs: &mut [GlyphId]) -> usize {
        let Some(map) = self.forms.get(&feature) else {
            return 0;
        };
        let mut changed = 0;
        for g in glyphs.iter_mut() {
            if let Some(repl) = map.get(g) {
                *g = *repl;
                changed += 1;
            }
        }
        changed
    }

    /// Shape text: complex-script preprocessing (Arabic positional forms,
    /// Indic reordering) -> cmap -> ligature substitution (longest match)
    /// -> kerning. Clusters are byte indices into `text`.
    pub fn shape(&self, font: &Font, text: &str) -> Vec<ShapedGlyph> {
        self.shape_with_features(font, text, &[])
    }

    /// Like [`Shaper::shape`], additionally applying the named
    /// single-substitution features (e.g. `*b"smcp"`, `*b"tnum"`)
    /// before ligature substitution. Unknown features are ignored;
    /// Arabic positional features are always applied as needed and
    /// need not be listed.
    pub fn shape_with_features(
        &self,
        font: &Font,
        text: &str,
        features: &[[u8; 4]],
    ) -> Vec<ShapedGlyph> {
        let chars: Vec<(char, usize)> = text.char_indices().map(|(i, c)| (c, i)).collect();
        // Indic visual reordering (i-matra / reph) at character level.
        let chars = if chars.iter().any(|(c, _)| is_indic(*c)) {
            indic_reorder(&chars)
        } else {
            chars
        };
        let mut glyphs: Vec<(GlyphId, usize)> =
            chars.iter().map(|&(c, i)| (font.glyph_id(c), i)).collect();
        // Parallel contiguous ids so ligature lookup can borrow
        // `&ids[i..i + len]` as the hash-map key. The old form
        // allocated a fresh `Vec<GlyphId>` for every position
        // and every candidate length tried.
        let mut ids: Vec<GlyphId> = glyphs.iter().map(|g| g.0).collect();
        // Arabic positional forms via GSUB single substitution.
        if !self.forms.is_empty() && chars.iter().any(|(c, _)| is_arabic(*c)) {
            let plain: Vec<char> = chars.iter().map(|c| c.0).collect();
            for (idx, form) in arabic_forms(&plain).into_iter().enumerate() {
                if let Some(form) = form {
                    if let Some(repl) = self.single_subst(form.feature(), glyphs[idx].0) {
                        glyphs[idx].0 = repl;
                        ids[idx] = repl;
                    }
                }
            }
        }
        for feature in features {
            if !matches!(feature, b"isol" | b"init" | b"medi" | b"fina") {
                if let Some(map) = self.forms.get(feature) {
                    for (g, id) in glyphs.iter_mut().zip(ids.iter_mut()) {
                        if let Some(repl) = map.get(&g.0) {
                            g.0 = *repl;
                            *id = *repl;
                        }
                    }
                }
            }
        }
        let mut substituted: Vec<(GlyphId, usize)> = Vec::with_capacity(glyphs.len());
        let mut i = 0;
        while i < glyphs.len() {
            let mut matched = None;
            if self.max_ligature_len >= 2 {
                let max = self.max_ligature_len.min(glyphs.len() - i);
                for len in (2..=max).rev() {
                    if let Some(lig) = self.ligatures.get(&ids[i..i + len]) {
                        matched = Some((*lig, len));
                        break;
                    }
                }
            }
            match matched {
                Some((lig, len)) => {
                    substituted.push((lig, glyphs[i].1));
                    i += len;
                }
                None => {
                    substituted.push(glyphs[i]);
                    i += 1;
                }
            }
        }
        let mut out = Vec::with_capacity(substituted.len());
        for (idx, &(glyph, cluster)) in substituted.iter().enumerate() {
            let kern = substituted
                .get(idx + 1)
                .map(|&(next, _)| self.kern_pair(glyph, next) as f32)
                .unwrap_or(0.0);
            out.push(ShapedGlyph {
                glyph,
                cluster,
                x_advance: font.advance(glyph) + kern,
                kern,
            });
        }
        out
    }

    /// Shaped width in pixels at `pixel_size`.
    pub fn measure_shaped(&self, font: &Font, text: &str, pixel_size: f32) -> f32 {
        if !pixel_size.is_finite() || pixel_size <= 0.0 {
            return 0.0;
        }
        let scale = pixel_size / font.units_per_em() as f32;
        self.shape(font, text)
            .iter()
            .map(|g| g.x_advance)
            .sum::<f32>()
            * scale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_dejavu() -> Option<Font> {
        let bytes = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").ok()?;
        Font::load(bytes).ok()
    }

    #[test]
    fn dejavu_has_ligatures_and_kerning() {
        let Some(font) = load_dejavu() else { return };
        let shaper = Shaper::from_font(&font);
        assert!(
            shaper.ligature_count() > 0,
            "expected GSUB ligatures in DejaVu"
        );
        assert!(
            shaper.kerning_pair_count() > 0,
            "expected kern/GPOS pairs in DejaVu"
        );
        // fi ligature: shaping "fi" yields fewer glyphs than 2 if present.
        let f = font.glyph_id('f');
        let i = font.glyph_id('i');
        if let Some(lig) = shaper.ligature(&[f, i]) {
            let shaped = shaper.shape(&font, "fi");
            assert_eq!(shaped.len(), 1);
            assert_eq!(shaped[0].glyph, lig);
            assert_eq!(shaped[0].cluster, 0);
        }
        // Shaping plain text preserves clusters and advances.
        let shaped = shaper.shape(&font, "Hello");
        assert_eq!(shaped.len(), 5);
        assert_eq!(shaped[4].cluster, 4);
        // Kerning never widens "AV" beyond unkerned sum (kern is <= 0 there
        // in DejaVu; at minimum shaped measure is finite and positive).
        let kerned = shaper.measure_shaped(&font, "AVATAR", 16.0);
        let plain = font.measure("AVATAR", 16.0);
        assert!(
            kerned > 0.0 && kerned <= plain + 0.01,
            "kerned {kerned} plain {plain}"
        );
    }

    #[test]
    fn arabic_positional_forms_with_real_font() {
        let Ok(bytes) = std::fs::read("/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf")
        else {
            return;
        };
        let font = Font::load(bytes).unwrap();
        let shaper = Shaper::from_font(&font);
        assert!(
            shaper.has_arabic_forms(),
            "Noto Sans Arabic has init/medi/fina"
        );
        let beh = font.glyph_id('\u{0628}');
        assert_ne!(beh, 0);
        // Isolated beh vs initial beh (beh+beh) vs final beh.
        let iso = shaper.shape(&font, "\u{0628}");
        let pair = shaper.shape(&font, "\u{0628}\u{0628}");
        assert_eq!(pair.len(), 2);
        assert_ne!(pair[0].glyph, iso[0].glyph, "initial form differs");
        assert_ne!(pair[1].glyph, iso[0].glyph, "final form differs");
        assert_ne!(pair[0].glyph, pair[1].glyph);
        // Medial: beh beh beh middle differs from initial/final.
        let triple = shaper.shape(&font, "\u{0628}\u{0628}\u{0628}");
        assert_ne!(triple[1].glyph, triple[0].glyph);
        assert_ne!(triple[1].glyph, triple[2].glyph);
        // Lam-alef ligature collapses to one glyph (rlig).
        let lam_alef = shaper.shape(&font, "\u{0644}\u{0627}");
        assert_eq!(lam_alef.len(), 1, "lam-alef ligature: {lam_alef:?}");
    }

    #[test]
    fn coverage_and_class_def_parsing() {
        // Coverage format 2: ranges 10..=12, 20..=20.
        let mut cov = Vec::new();
        cov.extend_from_slice(&2u16.to_be_bytes());
        cov.extend_from_slice(&2u16.to_be_bytes());
        for (s, e, idx) in [(10u16, 12u16, 0u16), (20, 20, 3)] {
            cov.extend_from_slice(&s.to_be_bytes());
            cov.extend_from_slice(&e.to_be_bytes());
            cov.extend_from_slice(&idx.to_be_bytes());
        }
        assert_eq!(parse_coverage(&cov, 0), vec![10, 11, 12, 20]);
        // ClassDef format 1.
        let mut cd = Vec::new();
        cd.extend_from_slice(&1u16.to_be_bytes());
        cd.extend_from_slice(&5u16.to_be_bytes());
        cd.extend_from_slice(&3u16.to_be_bytes());
        for c in [0u16, 2, 2] {
            cd.extend_from_slice(&c.to_be_bytes());
        }
        let map = parse_class_def(&cd, 0);
        assert_eq!(map.get(&6), Some(&2));
        assert_eq!(map.get(&5), None);
    }

    #[test]
    fn value_record_x_advance() {
        // format 0x0005 = xPlacement + xAdvance present.
        let mut rec = Vec::new();
        rec.extend_from_slice(&10i16.to_be_bytes());
        rec.extend_from_slice(&(-80i16).to_be_bytes());
        assert_eq!(value_x_advance(&rec, 0, 0x0005), -80);
        assert_eq!(value_x_advance(&rec, 0, 0x0001), 0);
        assert_eq!(value_record_size(0x0005), 4);
    }
    #[test]
    fn hostile_shaping_tables_bounded() {
        // Coverage format 2 with many full ranges: capped.
        let mut cov = Vec::new();
        cov.extend_from_slice(&2u16.to_be_bytes());
        cov.extend_from_slice(&100u16.to_be_bytes());
        for _ in 0..100 {
            cov.extend_from_slice(&0u16.to_be_bytes());
            cov.extend_from_slice(&u16::MAX.to_be_bytes());
            cov.extend_from_slice(&0u16.to_be_bytes());
        }
        assert!(parse_coverage(&cov, 0).len() <= MAX_COVERAGE);
        // Random table soup never panics the parsers.
        let mut state = 3u32;
        for _ in 0..100 {
            let data: Vec<u8> = (0..512)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = parse_coverage(&data, 0);
            let _ = parse_class_def(&data, 0);
            let _ = feature_lookups(&data, &[*b"liga"]);
        }
    }
}
