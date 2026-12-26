//! Proof round 32: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-31,
//! taking up the proof31 candidate list):
//! - ICC: a known tag element's *internal* structure is
//!   whole — XYZ numbers, curve counts, parametric
//!   function/params, desc/text/mluc payloads, sf32/sig/
//!   meas/view fixed layouts, mft1/mft2 LUT sizes from
//!   their headers, mAB/mBA sub-element offsets, ncl2
//!   header — not just a type signature over zero bytes;
//! - EXIF: the Interoperability sub-IFD (0xA005) is a
//!   real IFD with known-tag semantics, MakerNote is
//!   UNDEFINED, UserComment carries a charset prefix,
//!   FileSource/SceneType/ColorSpace/SensingMethod/
//!   CFAPattern and friends carry their fixed values,
//!   and the remaining GPS tags (status/measure/DOP,
//!   speed/track/direction/bearing/distance refs and
//!   ranges, destination coordinates, differential,
//!   positioning error) are validated and paired;
//! - JPEG: DNL defines the line count only for a
//!   zero-height frame, immediately after the first
//!   scan, once, with a nonzero count; arithmetic,
//!   hierarchical/differential and reserved markers are
//!   refused rather than certified as Huffman frames;
//!   lossless (SOF3) scans carry predictor/point-
//!   transform parameters, not sequential ones;
//! - dither: error diffusion works in display space —
//!   error landing on a semi-transparent pixel is scaled
//!   by its alpha before choosing a palette colour, and
//!   the preview reports display error and counts only
//!   fully opaque pixels as opaque.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::color_mgmt::{list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::pro_tools::{dither_preview, quantize_dithered, DitherMethod};

    // --- ICC element internal structure ---

    fn elem(ty: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut b = ty.to_vec();
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn desc_elem() -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&5u32.to_be_bytes()); // ASCII count incl NUL
        p.extend_from_slice(b"Crab\0");
        p.extend_from_slice(&0u32.to_be_bytes()); // Unicode code
        p.extend_from_slice(&0u32.to_be_bytes()); // Unicode count
        p.extend_from_slice(&0u16.to_be_bytes()); // Mac script code
        p.push(0); // Mac name count
        p.extend_from_slice(&[0u8; 67]);
        elem(b"desc", &p)
    }

    fn text_elem() -> Vec<u8> {
        elem(b"text", b"Crab\0")
    }

    fn xyz_elem() -> Vec<u8> {
        let mut p = Vec::new();
        for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
            p.extend_from_slice(&v.to_be_bytes());
        }
        elem(b"XYZ ", &p)
    }

    fn curv_elem() -> Vec<u8> {
        let mut p = 1u32.to_be_bytes().to_vec(); // one entry: gamma
        p.extend_from_slice(&0x0233u16.to_be_bytes()); // 2.2 u8Fixed8
        elem(b"curv", &p)
    }

    fn mluc_elem() -> Vec<u8> {
        let text: Vec<u8> = "Crab"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_be_bytes()); // records
        p.extend_from_slice(&12u32.to_be_bytes()); // record size
        p.extend_from_slice(b"enUS");
        p.extend_from_slice(&(text.len() as u32).to_be_bytes());
        p.extend_from_slice(&28u32.to_be_bytes()); // string offset in element
        p.extend_from_slice(&text);
        elem(b"mluc", &p)
    }

    fn mft2_elem() -> Vec<u8> {
        let mut p = vec![3u8, 3, 2, 0]; // in, out, grid, pad
        for i in 0..9 {
            let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
            p.extend_from_slice(&v.to_be_bytes()); // matrix
        }
        p.extend_from_slice(&2u16.to_be_bytes()); // input entries
        p.extend_from_slice(&2u16.to_be_bytes()); // output entries
                                                  // input tables 3*2, CLUT 2^3*3, output tables 3*2 (u16s)
        p.extend_from_slice(&vec![0u8; (3 * 2 + 8 * 3 + 3 * 2) * 2]);
        elem(b"mft2", &p)
    }

    /// mntr/RGB profile; `extra` tags appended to the
    /// required matrix set, `patch` replaces one required
    /// tag's element.
    fn icc(extra: &[(&[u8; 4], Vec<u8>)], patch: Option<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        let mut tags: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"desc", desc_elem()),
            (b"cprt", text_elem()),
            (b"wtpt", xyz_elem()),
            (b"rXYZ", xyz_elem()),
            (b"gXYZ", xyz_elem()),
            (b"bXYZ", xyz_elem()),
            (b"rTRC", curv_elem()),
            (b"gTRC", curv_elem()),
            (b"bTRC", curv_elem()),
        ];
        if let Some((sig, element)) = patch {
            for tag in &mut tags {
                if tag.0 == sig {
                    tag.1 = element.clone();
                }
            }
        }
        tags.extend(extra.iter().cloned());
        let table_end = 132 + tags.len() * 12;
        let mut offsets = Vec::new();
        let mut at = table_end;
        for (_, element) in &tags {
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
        for (i, (sig, element)) in tags.iter().enumerate() {
            let entry = 132 + i * 12;
            b[entry..entry + 4].copy_from_slice(*sig);
            b[entry + 4..entry + 8].copy_from_slice(&(offsets[i] as u32).to_be_bytes());
            b[entry + 8..entry + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            b[offsets[i]..offsets[i] + element.len()].copy_from_slice(element);
        }
        b
    }

    #[test]
    fn proof32_icc_xyz_element_structure() {
        // Honest elements parse (guard inside a seeded
        // test, so the seed count is all-failing).
        assert!(parse_icc(&icc(&[], None)).is_ok());
        assert!(parse_icc(&icc(&[(b"A2B0", mft2_elem())], None)).is_ok());
        assert!(parse_icc(&icc(&[], Some((b"desc", mluc_elem())))).is_ok());
        // 16-byte XYZ element: no whole XYZNumber.
        let short = elem(b"XYZ ", &[0u8; 8]);
        assert!(
            parse_icc(&icc(&[], Some((b"wtpt", short)))).is_err(),
            "truncated XYZ element certified"
        );
        // Negative tristimulus component.
        let mut p = Vec::new();
        for v in [0xffff_0000u32, 0x0001_0000, 0] {
            p.extend_from_slice(&v.to_be_bytes());
        }
        assert!(
            parse_icc(&icc(&[], Some((b"rXYZ", elem(b"XYZ ", &p))))).is_err(),
            "negative XYZ component certified"
        );
        // All-zero white point is no white point.
        let zero = elem(b"XYZ ", &[0u8; 12]);
        assert!(
            parse_icc(&icc(&[], Some((b"wtpt", zero)))).is_err(),
            "zero XYZ element certified"
        );
    }

    #[test]
    fn proof32_icc_curve_element_structure() {
        // Count says 256 entries, element holds none.
        let lying = elem(b"curv", &256u32.to_be_bytes());
        assert!(
            parse_icc(&icc(&[], Some((b"rTRC", lying)))).is_err(),
            "curv count past element certified"
        );
        // Gamma of zero.
        let mut p = 1u32.to_be_bytes().to_vec();
        p.extend_from_slice(&0u16.to_be_bytes());
        assert!(
            parse_icc(&icc(&[], Some((b"rTRC", elem(b"curv", &p))))).is_err(),
            "zero-gamma curv certified"
        );
        // Table curve must not run backwards.
        let mut p = 3u32.to_be_bytes().to_vec();
        for v in [0u16, 0x8000, 0x4000] {
            p.extend_from_slice(&v.to_be_bytes());
        }
        assert!(
            parse_icc(&icc(&[], Some((b"rTRC", elem(b"curv", &p))))).is_err(),
            "non-monotonic curv certified"
        );
        // Identity (count 0) and honest table parse.
        let identity = elem(b"curv", &0u32.to_be_bytes());
        assert!(parse_icc(&icc(&[], Some((b"rTRC", identity)))).is_ok());
    }

    #[test]
    fn proof32_icc_para_element_structure() {
        let para = |func: u16, params: &[u32]| {
            let mut p = func.to_be_bytes().to_vec();
            p.extend_from_slice(&0u16.to_be_bytes());
            for v in params {
                p.extend_from_slice(&v.to_be_bytes());
            }
            elem(b"para", &p)
        };
        assert!(parse_icc(&icc(&[], Some((b"rTRC", para(0, &[0x0002_3333]))))).is_ok());
        // Unknown function type, missing gamma, zero
        // gamma, and a type-3 curve short one parameter
        // (g,a,b,c,d is five).
        for bad in [
            para(5, &[0x0002_3333]),
            para(0, &[]),
            para(0, &[0]),
            para(3, &[0x0002_3333, 0, 0, 0]),
        ] {
            assert!(
                parse_icc(&icc(&[], Some((b"rTRC", bad)))).is_err(),
                "bad para element certified"
            );
        }
        // Reserved word nonzero.
        let mut p = 0u16.to_be_bytes().to_vec();
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0x0002_3333u32.to_be_bytes());
        assert!(
            parse_icc(&icc(&[], Some((b"rTRC", elem(b"para", &p))))).is_err(),
            "para reserved word certified"
        );
    }

    #[test]
    fn proof32_icc_desc_text_element_structure() {
        // desc whose ASCII count runs past the element.
        let mut p = 999u32.to_be_bytes().to_vec();
        p.extend_from_slice(b"Crab\0");
        assert!(
            parse_icc(&icc(&[], Some((b"desc", elem(b"desc", &p))))).is_err(),
            "desc ASCII count past element certified"
        );
        // desc with no Mac tail (truncated fixed part).
        let mut p = 5u32.to_be_bytes().to_vec();
        p.extend_from_slice(b"Crab\0");
        p.extend_from_slice(&[0u8; 8]);
        assert!(
            parse_icc(&icc(&[], Some((b"desc", elem(b"desc", &p))))).is_err(),
            "truncated desc element certified"
        );
        // text with no NUL terminator / empty text.
        assert!(
            parse_icc(&icc(&[], Some((b"cprt", elem(b"text", b"Crab"))))).is_err(),
            "unterminated text element certified"
        );
        assert!(
            parse_icc(&icc(&[], Some((b"cprt", elem(b"text", b"\0"))))).is_err(),
            "empty text element certified"
        );
    }

    #[test]
    fn proof32_icc_mluc_element_structure() {
        let mluc = |count: u32, rec_size: u32, lang: &[u8; 4], len: u32, off: u32, body: &[u8]| {
            let mut p = Vec::new();
            p.extend_from_slice(&count.to_be_bytes());
            p.extend_from_slice(&rec_size.to_be_bytes());
            p.extend_from_slice(lang);
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(&off.to_be_bytes());
            p.extend_from_slice(body);
            elem(b"mluc", &p)
        };
        let body: Vec<u8> = "Crab"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        for bad in [
            mluc(0, 12, b"enUS", 8, 28, &body),       // no records
            mluc(1, 16, b"enUS", 8, 28, &body),       // record size is 12
            mluc(1, 12, b"enUS", 8, 999, &body),      // string past element
            mluc(1, 12, b"enUS", 7, 28, &body),       // odd UTF-16 length
            mluc(1, 12, b"\x01\x02US", 8, 28, &body), // language not ASCII
            mluc(1, 12, b"enUS", 8, 16, &body),       // string aliases records
        ] {
            assert!(
                parse_icc(&icc(&[], Some((b"desc", bad)))).is_err(),
                "bad mluc element certified"
            );
        }
        // Lone surrogate in the string.
        let lone = [0xd8u8, 0x00, 0x00, 0x41];
        assert!(
            parse_icc(&icc(
                &[],
                Some((b"desc", mluc(1, 12, b"enUS", 4, 28, &lone)))
            ))
            .is_err(),
            "mluc lone surrogate certified"
        );
    }

    #[test]
    fn proof32_icc_fixed_layout_elements() {
        // chad sf32 is exactly 9 s15Fixed16.
        let identity: Vec<u8> = (0..9)
            .flat_map(|i| {
                let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
                v.to_be_bytes()
            })
            .collect();
        assert!(parse_icc(&icc(&[(b"chad", elem(b"sf32", &identity))], None)).is_ok());
        assert!(
            parse_icc(&icc(&[(b"chad", elem(b"sf32", &[0u8; 8]))], None)).is_err(),
            "short sf32 certified"
        );
        // tech sig is one printable signature.
        assert!(parse_icc(&icc(&[(b"tech", elem(b"sig ", b"CRT "))], None)).is_ok());
        assert!(
            parse_icc(&icc(&[(b"tech", elem(b"sig ", &[0, 1, 2, 3]))], None)).is_err(),
            "non-printable sig value certified"
        );
        assert!(
            parse_icc(&icc(&[(b"tech", elem(b"sig ", b"CRT"))], None)).is_err(),
            "short sig element certified"
        );
    }

    #[test]
    fn proof32_icc_meas_view_elements() {
        let meas = |observer: u32, geometry: u32, flare: u32, illuminant: u32| {
            let mut p = observer.to_be_bytes().to_vec();
            for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                p.extend_from_slice(&v.to_be_bytes());
            }
            p.extend_from_slice(&geometry.to_be_bytes());
            p.extend_from_slice(&flare.to_be_bytes());
            p.extend_from_slice(&illuminant.to_be_bytes());
            elem(b"meas", &p)
        };
        assert!(parse_icc(&icc(&[(b"meas", meas(1, 1, 0, 1))], None)).is_ok());
        for bad in [
            meas(9, 1, 0, 1),
            meas(1, 9, 0, 1),
            meas(1, 1, 0x0002_0000, 1),
            meas(1, 1, 0, 99),
        ] {
            assert!(
                parse_icc(&icc(&[(b"meas", bad)], None)).is_err(),
                "bad meas element certified"
            );
        }
        let view = |illuminant: u32| {
            let mut p = Vec::new();
            for _ in 0..2 {
                for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                    p.extend_from_slice(&v.to_be_bytes());
                }
            }
            p.extend_from_slice(&illuminant.to_be_bytes());
            elem(b"view", &p)
        };
        assert!(parse_icc(&icc(&[(b"view", view(1))], None)).is_ok());
        assert!(
            parse_icc(&icc(&[(b"view", view(99))], None)).is_err(),
            "view illuminant type 99 certified"
        );
        assert!(
            parse_icc(&icc(&[(b"view", elem(b"view", &[0u8; 8]))], None)).is_err(),
            "short view element certified"
        );
    }

    #[test]
    fn proof32_icc_lut_element_structure() {
        // mft2 header claims a grid the element cannot hold.
        let mut big = mft2_elem();
        big[10] = 16; // grid points: CLUT alone is 16^3*3*2
        assert!(
            parse_icc(&icc(&[(b"A2B0", big)], None)).is_err(),
            "mft2 grid past element certified"
        );
        // Zero channels / grid of 1.
        let mut zero = mft2_elem();
        zero[8] = 0;
        assert!(
            parse_icc(&icc(&[(b"A2B0", zero)], None)).is_err(),
            "mft2 zero input channels certified"
        );
        let mut grid1 = mft2_elem();
        grid1[10] = 1;
        assert!(
            parse_icc(&icc(&[(b"A2B0", grid1)], None)).is_err(),
            "mft2 grid of 1 certified"
        );
        // mft1 exact size from header.
        let mft1 = |extra: usize| {
            let mut p = vec![3u8, 3, 2, 0];
            // Identity matrix (proof36: zero is not a
            // real LUT transform).
            for i in 0..9 {
                let v: u32 = if i % 4 == 0 { 0x0001_0000 } else { 0 };
                p.extend_from_slice(&v.to_be_bytes());
            }
            p.extend_from_slice(&vec![0u8; 3 * 256 + 8 * 3 + 3 * 256 + extra]);
            elem(b"mft1", &p)
        };
        assert!(parse_icc(&icc(&[(b"A2B0", mft1(0))], None)).is_ok());
        assert!(
            parse_icc(&icc(&[(b"A2B0", mft1(4))], None)).is_err(),
            "mft1 trailing junk certified"
        );
    }

    #[test]
    fn proof32_icc_mab_element_structure() {
        // mAB header: in/out channels, reserved, 5 offsets.
        // B-curve offset points at a curv sub-element.
        let mab = |offsets: [u32; 5], tail: &[u8]| {
            let mut p = vec![3u8, 3, 0, 0];
            for off in offsets {
                p.extend_from_slice(&off.to_be_bytes());
            }
            p.extend_from_slice(tail);
            elem(b"mAB ", &p)
        };
        let curve = curv_elem();
        // B-curve array: one per output channel (proof33).
        let curves = [curve.clone(), curve.clone(), curve.clone()].concat();
        assert!(parse_icc(&icc(&[(b"A2B0", mab([32, 0, 0, 0, 0], &curves))], None)).is_ok());
        for bad in [
            mab([0, 0, 0, 0, 0], &curve),        // no processing elements
            mab([999, 0, 0, 0, 0], &curve),      // offset past element
            mab([33, 0, 0, 0, 0], &curve),       // unaligned offset
            mab([32, 0, 0, 0, 32], &curve),      // two elements share offset
            mab([32, 0, 0, 0, 0], &text_elem()), // B curve is not a curve
        ] {
            assert!(
                parse_icc(&icc(&[(b"A2B0", bad)], None)).is_err(),
                "bad mAB element certified"
            );
        }
    }

    #[test]
    fn proof32_icc_ncl2_element_structure() {
        let ncl2 = |vendor: u32, count: u32| {
            let mut p = vendor.to_be_bytes().to_vec();
            p.extend_from_slice(&count.to_be_bytes());
            p.extend_from_slice(&[0u8; 64]); // prefix + suffix
                                             // One whole record per declared colour
                                             // (proof33): name + PCS + RGB device coords.
            for _ in 0..count {
                p.extend_from_slice(&[0u8; 44]);
            }
            elem(b"ncl2", &p)
        };
        assert!(parse_icc(&icc(&[(b"ncl2", ncl2(0, 1))], None)).is_ok());
        assert!(
            parse_icc(&icc(&[(b"ncl2", elem(b"ncl2", &[0u8; 8]))], None)).is_err(),
            "short ncl2 certified"
        );
        assert!(
            parse_icc(&icc(&[(b"ncl2", ncl2(0, 0))], None)).is_err(),
            "ncl2 with no named colours certified"
        );
        assert!(
            parse_icc(&icc(&[(b"ncl2", ncl2(7, 1))], None)).is_err(),
            "ncl2 vendor flag 7 certified"
        );
    }

    // --- EXIF Interop / MakerNote / more tags ---

    fn exif(entries: &[(u16, u16, u32, [u8; 4])], extra: &[u8], next: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(value);
        }
        b.extend_from_slice(&next.to_le_bytes());
        b.extend_from_slice(extra);
        b
    }

    enum V {
        I([u8; 4]),
        X(Vec<u8>),
    }

    /// Sub-IFD bytes placed at `base`; external values
    /// follow the IFD framing.
    fn sub_at(base: usize, entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        let frame = 2 + entries.len() * 12 + 4;
        let mut ext_at = base + frame;
        let mut ext: Vec<u8> = Vec::new();
        let mut b = Vec::new();
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            match value {
                V::I(bytes) => b.extend_from_slice(bytes),
                V::X(bytes) => {
                    b.extend_from_slice(&(ext_at as u32).to_le_bytes());
                    ext.extend_from_slice(bytes);
                    ext_at += bytes.len();
                    if ext_at % 2 != 0 {
                        ext.push(0);
                        ext_at += 1;
                    }
                }
            }
        }
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&ext);
        b
    }

    fn sub(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        sub_at(26, entries)
    }

    fn in_exif(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        exif(&[(0x8769, 4, 1, 26u32.to_le_bytes())], &sub(entries), 0)
    }

    fn in_gps(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        exif(&[(0x8825, 4, 1, 26u32.to_le_bytes())], &sub(entries), 0)
    }

    /// Exif IFD whose only entry is the Interop pointer,
    /// with the Interop IFD right after it.
    fn in_interop(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        // Exif IFD at 26, one entry: frame is 18 bytes.
        let interop_at = 26 + 18;
        let mut extra = sub(&[(0xa005, 4, 1, V::I((interop_at as u32).to_le_bytes()))]);
        extra.extend_from_slice(&sub_at(interop_at, entries));
        exif(&[(0x8769, 4, 1, 26u32.to_le_bytes())], &extra, 0)
    }

    fn rationals(pairs: &[(u32, u32)]) -> V {
        let mut bytes = Vec::new();
        for (num, den) in pairs {
            bytes.extend_from_slice(&num.to_le_bytes());
            bytes.extend_from_slice(&den.to_le_bytes());
        }
        V::X(bytes)
    }

    fn short(v: u16) -> V {
        V::I([v as u8, (v >> 8) as u8, 0, 0])
    }

    #[test]
    fn proof32_exif_interop_ifd_validated() {
        let ok = in_interop(&[
            (0x0001, 2, 4, V::I(*b"R98\0")),
            (0x0002, 7, 4, V::I(*b"0100")),
        ]);
        assert!(parse_exif_tiff(&ok).is_ok(), "honest Interop IFD refused");
        for bad in [
            vec![(0x0001u16, 2u16, 4u32, V::I(*b"XYZ\0"))],
            vec![(0x0001, 7, 4, V::I(*b"R98\0"))], // UNDEFINED, not ASCII
            vec![(0x0002, 7, 4, V::I(*b"0200"))],
            vec![(0x1001, 4, 1, V::I(0u32.to_le_bytes()))], // zero width
            vec![(0x1002, 2, 4, V::I(*b"4000"))],
        ] {
            assert!(
                parse_exif_tiff(&in_interop(&bad)).is_err(),
                "bad Interop entry certified"
            );
        }
        // Pointer into the TIFF header / IFD0 / itself.
        for target in [0u32, 8, 26, 9999] {
            let bad = in_exif(&[(0xa005, 4, 1, V::I(target.to_le_bytes()))]);
            assert!(
                parse_exif_tiff(&bad).is_err(),
                "Interop pointer {target} certified"
            );
        }
        // Pointer stored as SHORT.
        let bad = in_exif(&[(0xa005, 3, 1, short(44))]);
        assert!(
            parse_exif_tiff(&bad).is_err(),
            "SHORT Interop pointer certified"
        );
    }

    #[test]
    fn proof32_exif_makernote_and_usercomment() {
        assert!(parse_exif_tiff(&in_exif(&[(0x927c, 7, 8, V::X(b"MakerXYZ".to_vec()))])).is_ok());
        for bad in [
            (0x927cu16, 2u16, 8u32, V::X(b"MakerXYZ".to_vec())), // ASCII
            (0x927c, 7, 0, V::I([0; 4])),                        // empty
        ] {
            assert!(
                parse_exif_tiff(&in_exif(&[bad])).is_err(),
                "bad MakerNote certified"
            );
        }
        let comment = |prefix: &[u8; 8]| {
            let mut bytes = prefix.to_vec();
            bytes.extend_from_slice(b"hello");
            (0x9286u16, 7u16, bytes.len() as u32, V::X(bytes))
        };
        assert!(parse_exif_tiff(&in_exif(&[comment(b"ASCII\0\0\0")])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[comment(b"UNICODE\0")])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[comment(&[0; 8])])).is_ok());
        assert!(
            parse_exif_tiff(&in_exif(&[comment(b"EBCDIC\0\0")])).is_err(),
            "UserComment charset certified"
        );
        // Shorter than the 8-byte charset prefix.
        assert!(
            parse_exif_tiff(&in_exif(&[(0x9286, 7, 4, V::I(*b"hi\0\0"))])).is_err(),
            "short UserComment certified"
        );
    }

    #[test]
    fn proof32_exif_fixed_value_tags() {
        // FileSource / SceneType: UNDEFINED 1, values 3 / 1.
        assert!(parse_exif_tiff(&in_exif(&[(0xa300, 7, 1, V::I([3, 0, 0, 0]))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0xa300, 7, 1, V::I([1, 0, 0, 0]))])).is_err());
        assert!(parse_exif_tiff(&in_exif(&[(0xa301, 7, 1, V::I([1, 0, 0, 0]))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0xa301, 7, 1, V::I([2, 0, 0, 0]))])).is_err());
        // ColorSpace: SHORT 1 or 0xFFFF.
        assert!(parse_exif_tiff(&in_exif(&[(0xa001, 3, 1, short(1))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0xa001, 3, 1, short(0xffff))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0xa001, 3, 1, short(2))])).is_err());
        // SensingMethod / metering / light source / scene
        // capture / exposure mode / white balance ranges.
        for (tag, ok_v, bad_v) in [
            (0xa217u16, 2u16, 6u16),
            (0x9207, 5, 7),
            (0x9208, 24, 25),
            (0xa406, 3, 4),
            (0xa402, 2, 3),
            (0xa403, 1, 2),
            (0xa401, 1, 2),
            (0xa407, 4, 5),
            (0xa408, 2, 3),
            (0xa40c, 3, 4),
        ] {
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 3, 1, short(ok_v))])).is_ok(),
                "tag {tag:#x} value {ok_v} refused"
            );
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 3, 1, short(bad_v))])).is_err(),
                "tag {tag:#x} value {bad_v} certified"
            );
        }
    }

    #[test]
    fn proof32_exif_cfa_pattern_and_rationals() {
        // 2x2 RGGB: dims as SHORTs then 4 pattern bytes.
        let mut cfa = Vec::new();
        cfa.extend_from_slice(&2u16.to_le_bytes());
        cfa.extend_from_slice(&2u16.to_le_bytes());
        cfa.extend_from_slice(&[0, 1, 1, 2]);
        assert!(parse_exif_tiff(&in_exif(&[(0xa302, 7, 8, V::X(cfa.clone()))])).is_ok());
        let mut short_cfa = cfa.clone();
        short_cfa.truncate(7);
        assert!(
            parse_exif_tiff(&in_exif(&[(0xa302, 7, 7, V::X(short_cfa))])).is_err(),
            "CFAPattern short of its dims certified"
        );
        let mut bad_cfa = cfa;
        bad_cfa[4] = 9; // no such CFA colour
        assert!(
            parse_exif_tiff(&in_exif(&[(0xa302, 7, 8, V::X(bad_cfa))])).is_err(),
            "CFAPattern colour 9 certified"
        );
        // FocalLength positive rational; ApertureValue
        // signed rational with nonzero denominator.
        assert!(parse_exif_tiff(&in_exif(&[(0x920a, 5, 1, rationals(&[(50, 1)]))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0x920a, 5, 1, rationals(&[(0, 1)]))])).is_err());
        assert!(parse_exif_tiff(&in_exif(&[(0x920a, 5, 1, rationals(&[(50, 0)]))])).is_err());
        let srational = |num: i32, den: i32| {
            let mut bytes = num.to_le_bytes().to_vec();
            bytes.extend_from_slice(&den.to_le_bytes());
            V::X(bytes)
        };
        assert!(parse_exif_tiff(&in_exif(&[(0x9202, 10, 1, srational(4, 1))])).is_ok());
        assert!(parse_exif_tiff(&in_exif(&[(0x9202, 10, 1, srational(4, 0))])).is_err());
        assert!(parse_exif_tiff(&in_exif(&[(0x9202, 5, 1, rationals(&[(4, 1)]))])).is_err());
    }

    #[test]
    fn proof32_gps_status_measure_dop() {
        assert!(parse_exif_tiff(&in_gps(&[(0x0009, 2, 2, V::I([b'A', 0, 0, 0]))])).is_ok());
        assert!(parse_exif_tiff(&in_gps(&[(0x0009, 2, 2, V::I([b'X', 0, 0, 0]))])).is_err());
        assert!(parse_exif_tiff(&in_gps(&[(0x000a, 2, 2, V::I([b'3', 0, 0, 0]))])).is_ok());
        assert!(parse_exif_tiff(&in_gps(&[(0x000a, 2, 2, V::I([b'4', 0, 0, 0]))])).is_err());
        assert!(parse_exif_tiff(&in_gps(&[(0x000b, 5, 1, rationals(&[(3, 2)]))])).is_ok());
        assert!(parse_exif_tiff(&in_gps(&[(0x000b, 5, 1, rationals(&[(3, 0)]))])).is_err());
        // Differential / positioning error.
        assert!(parse_exif_tiff(&in_gps(&[(0x001e, 3, 1, short(1))])).is_ok());
        assert!(parse_exif_tiff(&in_gps(&[(0x001e, 3, 1, short(2))])).is_err());
        assert!(parse_exif_tiff(&in_gps(&[(0x001f, 5, 1, rationals(&[(5, 1)]))])).is_ok());
        assert!(parse_exif_tiff(&in_gps(&[(0x001f, 5, 1, rationals(&[(5, 0)]))])).is_err());
    }

    #[test]
    fn proof32_gps_speed_track_direction() {
        // Ref + value pairs with in-range values.
        let pair = |ref_tag: u16, ref_v: u8, val_tag: u16, num: u32| {
            in_gps(&[
                (ref_tag, 2, 2, V::I([ref_v, 0, 0, 0])),
                (val_tag, 5, 1, rationals(&[(num, 1)])),
            ])
        };
        assert!(parse_exif_tiff(&pair(0x000c, b'K', 0x000d, 60)).is_ok());
        assert!(parse_exif_tiff(&pair(0x000c, b'X', 0x000d, 60)).is_err());
        assert!(parse_exif_tiff(&pair(0x000e, b'T', 0x000f, 359)).is_ok());
        assert!(parse_exif_tiff(&pair(0x000e, b'T', 0x000f, 360)).is_err());
        assert!(parse_exif_tiff(&pair(0x0010, b'M', 0x0011, 180)).is_ok());
        assert!(parse_exif_tiff(&pair(0x0010, b'K', 0x0011, 180)).is_err());
        assert!(parse_exif_tiff(&pair(0x0019, b'T', 0x001a, 90)).is_ok());
        assert!(parse_exif_tiff(&pair(0x0019, b'T', 0x001a, 720)).is_err());
        assert!(parse_exif_tiff(&pair(0x001b, b'N', 0x001c, 12)).is_ok());
        assert!(parse_exif_tiff(&pair(0x001b, b'T', 0x001c, 12)).is_err());
        // Half a pair is not a measurement.
        assert!(
            parse_exif_tiff(&in_gps(&[(0x000d, 5, 1, rationals(&[(60, 1)]))])).is_err(),
            "GPS speed without ref certified"
        );
        assert!(
            parse_exif_tiff(&in_gps(&[(0x000e, 2, 2, V::I([b'T', 0, 0, 0]))])).is_err(),
            "GPS track ref without track certified"
        );
    }

    #[test]
    fn proof32_gps_destination_coordinates() {
        let dest = in_gps(&[
            (0x0013, 2, 2, V::I([b'N', 0, 0, 0])),
            (0x0014, 5, 3, rationals(&[(37, 1), (46, 1), (30, 1)])),
            (0x0015, 2, 2, V::I([b'W', 0, 0, 0])),
            (0x0016, 5, 3, rationals(&[(122, 1), (25, 1), (0, 1)])),
        ]);
        assert!(parse_exif_tiff(&dest).is_ok(), "honest destination refused");
        let bad = in_gps(&[
            (0x0013, 2, 2, V::I([b'E', 0, 0, 0])),
            (0x0014, 5, 3, rationals(&[(37, 1), (46, 1), (30, 1)])),
        ]);
        assert!(
            parse_exif_tiff(&bad).is_err(),
            "DestLatitudeRef E certified"
        );
        let unpaired = in_gps(&[(0x0014, 5, 3, rationals(&[(37, 1), (46, 1), (30, 1)]))]);
        assert!(
            parse_exif_tiff(&unpaired).is_err(),
            "destination latitude without ref certified"
        );
        let over = in_gps(&[
            (0x0015, 2, 2, V::I([b'E', 0, 0, 0])),
            (0x0016, 5, 3, rationals(&[(181, 1), (0, 1), (0, 1)])),
        ]);
        assert!(
            parse_exif_tiff(&over).is_err(),
            "destination longitude 181 certified"
        );
    }

    // --- JPEG DNL / arithmetic / hierarchical / lossless ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn sof(marker: u8, height: u16, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut p = vec![8u8];
        p.extend_from_slice(&height.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(comps.len() as u8);
        for (id, sampling, quant) in comps {
            p.extend_from_slice(&[*id, *sampling, *quant]);
        }
        seg(marker, &p)
    }

    fn sof0() -> Vec<u8> {
        sof(0xc0, 16, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)])
    }

    fn sos(comps: &[(u8, u8)], params: [u8; 3], scan: &[u8]) -> Vec<u8> {
        let mut p = vec![comps.len() as u8];
        for (id, tables) in comps {
            p.extend_from_slice(&[*id, *tables]);
        }
        p.extend_from_slice(&params);
        let mut b = seg(0xda, &p);
        b.extend_from_slice(scan);
        b
    }

    fn sos_ok() -> Vec<u8> {
        sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0x22, 0xff, 0xd9],
        )
    }

    fn jpeg(parts: &[Vec<u8>]) -> Vec<u8> {
        // Honest fixtures carry the tables their scans
        // name (proof33).
        let mut b = vec![0xff, 0xd8];
        b.extend_from_slice(&crate::color_mgmt::jpeg_test_tables());
        for part in parts {
            b.extend_from_slice(part);
        }
        b
    }

    fn dnl(lines: u16) -> Vec<u8> {
        seg(0xdc, &lines.to_be_bytes())
    }

    #[test]
    fn proof32_jpeg_dnl_defines_zero_height() {
        // Zero-height frame + DNL after the scan + EOI.
        let zero = sof(0xc0, 0, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)]);
        let scan = sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0x22],
        );
        let mut file = jpeg(&[zero.clone(), scan.clone()]);
        file.extend_from_slice(&dnl(16));
        file.extend_from_slice(&[0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&file).is_ok(),
            "zero-height frame with DNL refused"
        );
        // Zero height with no DNL: height never defined.
        let mut file = jpeg(&[zero.clone(), scan.clone()]);
        file.extend_from_slice(&[0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&file).is_err(),
            "zero-height frame without DNL certified"
        );
        // DNL of zero lines defines nothing.
        let mut file = jpeg(&[zero, scan]);
        file.extend_from_slice(&dnl(0));
        file.extend_from_slice(&[0xff, 0xd9]);
        assert!(list_jpeg_segments(&file).is_err(), "DNL 0 certified");
    }

    #[test]
    fn proof32_jpeg_dnl_out_of_place() {
        // DNL before SOS, and DNL for a frame whose height
        // is already known, are both corrupt.
        assert!(
            list_jpeg_segments(&jpeg(&[sof0(), dnl(16), sos_ok()])).is_err(),
            "DNL before SOS certified"
        );
        let scan = sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0x22],
        );
        let mut file = jpeg(&[sof0(), scan]);
        file.extend_from_slice(&dnl(16));
        file.extend_from_slice(&[0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&file).is_err(),
            "DNL for known-height frame certified"
        );
        // Wrong-length DNL.
        let zero = sof(0xc0, 0, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)]);
        let scan = sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0x22],
        );
        let mut file = jpeg(&[zero, scan]);
        file.extend_from_slice(&seg(0xdc, &[0, 16, 0]));
        file.extend_from_slice(&[0xff, 0xd9]);
        assert!(list_jpeg_segments(&file).is_err(), "3-byte DNL certified");
    }

    #[test]
    fn proof32_jpeg_arithmetic_and_hierarchical_refused() {
        // Arithmetic (SOF9/10/11), differential/hierarchical
        // (SOF5/6/7, DHP, EXP) and DAC conditioning are not
        // Huffman frames this reader can certify.
        for marker in [0xc5u8, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf] {
            let frame = sof(marker, 16, &[(1, 0x11, 0)]);
            let scan = sos(&[(1, 0x00)], [0, 63, 0], &[0x11, 0xff, 0xd9]);
            assert!(
                list_jpeg_segments(&jpeg(&[frame, scan])).is_err(),
                "SOF marker {marker:#x} certified"
            );
        }
        for marker in [0xccu8, 0xde, 0xdf] {
            assert!(
                list_jpeg_segments(&jpeg(&[seg(marker, &[0, 0]), sof0(), sos_ok()])).is_err(),
                "marker {marker:#x} certified"
            );
        }
    }

    #[test]
    fn proof32_jpeg_reserved_markers_refused() {
        // JPG (0xC8), JPGn (0xF0..=0xFD) and reserved
        // 0x02..=0xBF markers have no segment semantics a
        // decoder could honour.
        for marker in [0xc8u8, 0xf0, 0xfd, 0x02, 0xbf] {
            assert!(
                list_jpeg_segments(&jpeg(&[seg(marker, &[0, 0]), sof0(), sos_ok()])).is_err(),
                "reserved marker {marker:#x} certified"
            );
        }
    }

    #[test]
    fn proof32_jpeg_lossless_scan_parameters() {
        // SOF3 lossless: SOS Ss is the predictor (1..=7),
        // Se=0, Ah=0, Al the point transform.
        let frame = sof(0xc3, 16, &[(1, 0x11, 0)]);
        let scan = sos(&[(1, 0x00)], [1, 0, 0], &[0x11, 0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&jpeg(&[frame.clone(), scan])).is_ok(),
            "honest lossless scan refused"
        );
        for params in [[0u8, 63, 0], [8, 0, 0], [1, 63, 0], [1, 0, 0x10], [1, 0, 8]] {
            let scan = sos(&[(1, 0x00)], params, &[0x11, 0xff, 0xd9]);
            assert!(
                list_jpeg_segments(&jpeg(&[frame.clone(), scan])).is_err(),
                "lossless params {params:?} certified"
            );
        }
        // AC table selector nibble is unused in lossless.
        let scan = sos(&[(1, 0x01)], [1, 0, 0], &[0x11, 0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&jpeg(&[frame, scan])).is_err(),
            "lossless AC selector certified"
        );
    }

    // --- dither semi-transparent canvas pixels ---

    #[test]
    fn proof32_dither_error_on_semi_pixel_is_display_space() {
        // Pixel 0 opaque grey 160 snaps to white, diffusing
        // -47.5 (SierraLite half) onto pixel 1. Pixel 1 is
        // alpha-64 grey 200: in display space that error is
        // -47.5/0.25 of straight range, enough to snap it
        // to black; treating the error as straight-space
        // leaves it white and the composite too bright.
        let mut c = Canvas::new(2, 1, 0);
        c.pixels[0] = 0xffa0_a0a0;
        c.pixels[1] = 0x40c8_c8c8;
        quantize_dithered(
            &mut c,
            &[0xff00_0000, 0xffff_ffff],
            DitherMethod::SierraLite,
            1.0,
            false,
        );
        assert_eq!(c.pixels[0], 0xffff_ffff);
        assert_eq!(
            c.pixels[1], 0x4000_0000,
            "semi pixel ignored display-space error"
        );
    }

    #[test]
    fn proof32_dither_preview_semi_pixel_display_error() {
        // Alpha-128 black forced to white: display error
        // over white is ~128, not the straight 255, and a
        // semi-transparent pixel is not opaque.
        let c = Canvas::new(1, 1, 0x8000_0000);
        let preview = dither_preview(&c, &[0xffff_ffff], DitherMethod::Atkinson, 1.0)
            .expect("preview refused");
        assert_eq!(preview.opaque_pixels, 0, "semi pixel counted opaque");
        assert!(
            (preview.mean_abs_error - 127.5).abs() < 1.0,
            "mean_abs_error {} is not display error",
            preview.mean_abs_error
        );
    }
}
