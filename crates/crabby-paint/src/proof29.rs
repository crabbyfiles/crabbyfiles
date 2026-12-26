//! Proof round 29: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-28,
//! taking up the proof27 candidate list):
//! - ICC: the PCS illuminant is D50, header signature
//!   fields are printable-or-zero, flag/attribute reserved
//!   bits are zero, tag elements carry a printable type
//!   signature and a zero reserved word, distinct tags do
//!   not partially overlap (identical sharing stays legal),
//!   and the profile size is 4-byte aligned;
//! - EXIF: ASCII values are printable (not lossy `?`),
//!   a present-but-empty ASCII value is corrupt rather
//!   than absent, ResolutionUnit and the Exif/GPS sub-IFD
//!   pointers are validated like other known tags, value
//!   offsets are word-aligned, and inline value padding
//!   is zero;
//! - JPEG: segment lengths match their marker semantics
//!   (DQT/DHT/SOF/SOS/DRI), there is one frame, table ids
//!   do not repeat, a JFIF APP0 header is self-consistent,
//!   and an Exif/XMP APP1 header is well-formed and unique;
//! - PNG: eXIf carries a TIFF header, compressed iCCP /
//!   zTXt payloads carry a zlib header, pHYs aspect values
//!   are non-zero, and sRGB does not contradict gAMA/cHRM;
//! - LUT/palette/poisson false-ready: a refused LUT does
//!   not apply as `Some(0)` or export as NaN text, cube
//!   titles refuse instead of truncating, a forged
//!   oversize palette does not nearest/quantize by
//!   truncation, GPL names refuse instead of truncating,
//!   and a matte does not assert foreground where the
//!   canvas pixel is transparent.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::lut3d::{parse_cube, Lut3d, LutMethod};
    use crate::palette::{Palette, MAX_PALETTE_COLORS};
    use crate::poisson::{alpha_matte, composite_matte, Trimap};

    // --- ICC ---

    fn icc(tags: &[(&[u8; 4], u32, u32)]) -> Vec<u8> {
        // Required mntr/RGB tag set (proof30): append
        // any missing required tags with their own
        // elements (proof31 element types), shifting
        // supplied offsets past the grown table. An
        // empty tag list stays empty.
        const REQUIRED: [&[u8; 4]; 9] = [
            b"desc", b"cprt", b"wtpt", b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC",
        ];
        let mut all: Vec<(&[u8; 4], u32, u32)> = tags.to_vec();
        if !tags.is_empty() {
            let missing: Vec<&[u8; 4]> = REQUIRED
                .iter()
                .filter(|req| !tags.iter().any(|(sig, _, _)| *sig == **req))
                .copied()
                .collect();
            let shift = missing.len() as u32 * 12;
            for entry in &mut all {
                entry.1 += shift;
            }
            let table_end = 132 + (all.len() + missing.len()) as u32 * 12;
            for (i, req) in missing.iter().enumerate() {
                all.push((req, table_end + 1664 + i as u32 * 1664, 16));
            }
        }
        let tags = &all[..];
        let table_end = 132 + tags.len() * 12;
        let mut b = vec![0u8; table_end + 1664 + tags.len() * 1664];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes());
        b[12..16].copy_from_slice(b"mntr");
        b[16..20].copy_from_slice(b"RGB ");
        b[20..24].copy_from_slice(b"XYZ ");
        b[36..40].copy_from_slice(b"acsp");
        // PCS illuminant: D50 (0.9642, 1.0, 0.8249) s15Fixed16.
        for (i, v) in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d]
            .iter()
            .enumerate()
        {
            b[68 + i * 4..72 + i * 4].copy_from_slice(&v.to_be_bytes());
        }
        b[80..84].copy_from_slice(b"CRAB");
        b[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        for (i, (sig, off, sz)) in tags.iter().enumerate() {
            let at = 132 + i * 12;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&off.to_be_bytes());
            b[at + 8..at + 12].copy_from_slice(&sz.to_be_bytes());
            // Tag element header: type signature + reserved 0.
            let off = *off as usize;
            if off + 8 <= b.len() {
                // Element type the tag carries (proof31).
                let ty: &[u8; 4] = match *sig {
                    b"desc" => b"desc",
                    b"cprt" => b"text",
                    b"wtpt" | b"rXYZ" | b"gXYZ" | b"bXYZ" => b"XYZ ",
                    b"rTRC" | b"gTRC" | b"bTRC" => b"curv",
                    _ => b"desc",
                };
                let element = crate::color_mgmt::icc_test_element(ty);
                b[at + 8..at + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
                if off + element.len() <= b.len() {
                    b[off..off + element.len()].copy_from_slice(&element);
                }
            }
        }
        b
    }

    #[test]
    fn proof29_icc_illuminant_must_be_d50() {
        assert!(parse_icc(&icc(&[(b"desc", 144, 16)])).is_ok());
        for at in [68usize, 72, 76] {
            let mut bad = icc(&[(b"desc", 144, 16)]);
            bad[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
            assert!(parse_icc(&bad).is_err(), "illuminant word at {at} zeroed");
        }
        // D65-ish illuminant is not the PCS illuminant.
        let mut d65 = icc(&[(b"desc", 144, 16)]);
        d65[68..72].copy_from_slice(&0x0000_f351u32.to_be_bytes());
        assert!(parse_icc(&d65).is_err(), "non-D50 illuminant certified");
    }

    #[test]
    fn proof29_icc_header_signatures_printable_or_zero() {
        // Platform (40), manufacturer (48), model (52) follow
        // the CMM/creator rule from proof27.
        for at in [40usize, 48, 52] {
            let mut bad = icc(&[(b"desc", 144, 16)]);
            bad[at..at + 4].copy_from_slice(&[0, 1, 2, 3]);
            assert!(parse_icc(&bad).is_err(), "signature at {at} non-printable");
            let mut ok = icc(&[(b"desc", 144, 16)]);
            ok[at..at + 4].copy_from_slice(b"CRAB");
            assert!(parse_icc(&ok).is_ok(), "printable signature at {at}");
        }
    }

    #[test]
    fn proof29_icc_flags_attributes_reserved_bits_zero() {
        // Flags (44): bits 0-1 defined. Attributes (56, u64):
        // bits 0-3 defined. Anything else is reserved.
        let mut bad = icc(&[(b"desc", 144, 16)]);
        bad[44..48].copy_from_slice(&4u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err(), "reserved flag bit certified");
        let mut bad = icc(&[(b"desc", 144, 16)]);
        bad[56..64].copy_from_slice(&16u64.to_be_bytes());
        assert!(parse_icc(&bad).is_err(), "reserved attribute bit certified");
        let mut ok = icc(&[(b"desc", 144, 16)]);
        ok[44..48].copy_from_slice(&3u32.to_be_bytes());
        ok[56..64].copy_from_slice(&15u64.to_be_bytes());
        assert!(
            parse_icc(&ok).is_ok(),
            "defined flag/attribute bits refused"
        );
    }

    #[test]
    fn proof29_icc_tag_element_header_validated() {
        let mut bad = icc(&[(b"desc", 144, 16)]);
        bad[240..244].copy_from_slice(&[0, 1, 2, 3]);
        assert!(parse_icc(&bad).is_err(), "tag type signature non-printable");
        let mut bad = icc(&[(b"desc", 144, 16)]);
        bad[244..248].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err(), "tag reserved word nonzero");
    }

    #[test]
    fn proof29_icc_tag_partial_overlap_refuses_sharing_ok() {
        // Identical element shared by two tags of the
        // same element type is legal ICC; desc/wtpt
        // sharing one element cannot satisfy both tags'
        // types and refuses (proof31).
        assert!(
            parse_icc(&icc(&[(b"rXYZ", 156, 16), (b"gXYZ", 156, 16)])).is_ok(),
            "shared tag element refused"
        );
        assert!(
            parse_icc(&icc(&[(b"desc", 156, 16), (b"wtpt", 156, 16)])).is_err(),
            "desc/wtpt sharing one element certified"
        );
        // Partial overlap: readers disagree on the element.
        assert!(
            parse_icc(&icc(&[(b"desc", 156, 16), (b"wtpt", 164, 16)])).is_err(),
            "partially overlapping tags certified"
        );
        // Containment with a different size is not sharing.
        assert!(
            parse_icc(&icc(&[(b"desc", 156, 32), (b"wtpt", 156, 16)])).is_err(),
            "contained tag certified"
        );
    }

    #[test]
    fn proof29_icc_profile_size_aligned() {
        let mut bad = icc(&[(b"desc", 144, 16)]);
        bad.push(0);
        let size = bad.len() as u32;
        bad[0..4].copy_from_slice(&size.to_be_bytes());
        assert!(parse_icc(&bad).is_err(), "unaligned profile size certified");
    }

    // --- EXIF ---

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

    fn extra_offset(entries: usize) -> [u8; 4] {
        ((8 + 2 + entries * 12 + 4) as u32).to_le_bytes()
    }

    #[test]
    fn proof29_exif_ascii_must_be_printable() {
        for raw in [&b"Ca\x01non\0"[..], b"Caf\xc3\xa9\0", b"Canon\x7f\0"] {
            let bytes = exif(&[(0x010f, 2, raw.len() as u32, extra_offset(1))], raw, 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "non-printable ASCII {raw:?} lossy-decoded"
            );
        }
        let ok = exif(&[(0x010f, 2, 6, extra_offset(1))], b"Canon\0", 0);
        assert_eq!(parse_exif_tiff(&ok).unwrap().make.as_deref(), Some("Canon"));
    }

    #[test]
    fn proof29_exif_empty_ascii_is_corrupt_not_absent() {
        // Count 1, just the NUL: present but empty.
        let bytes = exif(&[(0x010f, 2, 1, [0, 0, 0, 0])], &[], 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "empty Make read as absent"
        );
        // Whitespace-only trims to absent the same way.
        let bytes = exif(&[(0x010f, 2, 3, [b' ', b' ', 0, 0])], &[], 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "blank Make read as absent"
        );
    }

    #[test]
    fn proof29_exif_resolution_unit_validated() {
        for (ty, count, value) in [
            (3u16, 1u32, [7u8, 0, 0, 0]), // unit outside 1..=3
            (3, 1, [0, 0, 0, 0]),
            (4, 1, [2, 0, 0, 0]), // wrong type
            (3, 2, [2, 0, 3, 0]), // count 2
        ] {
            let bytes = exif(&[(0x0128, ty, count, value)], &[], 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "ResolutionUnit ty{ty} count{count} {value:?} certified"
            );
        }
        for unit in [1u8, 2, 3] {
            let bytes = exif(&[(0x0128, 3, 1, [unit, 0, 0, 0])], &[], 0);
            assert!(parse_exif_tiff(&bytes).is_ok(), "unit {unit} refused");
        }
    }

    #[test]
    fn proof29_exif_sub_ifd_pointers_validated() {
        // A complete sub-IFD in extra: count 1, one entry, next 0.
        let mut sub = Vec::new();
        sub.extend_from_slice(&1u16.to_le_bytes());
        sub.extend_from_slice(&0x9000u16.to_le_bytes());
        sub.extend_from_slice(&7u16.to_le_bytes());
        sub.extend_from_slice(&4u32.to_le_bytes());
        sub.extend_from_slice(b"0232");
        sub.extend_from_slice(&0u32.to_le_bytes());
        for tag in [0x8769u16, 0x8825] {
            let ok = exif(&[(tag, 4, 1, extra_offset(1))], &sub, 0);
            assert!(parse_exif_tiff(&ok).is_ok(), "sub-IFD {tag:#x} refused");
            // Pointer into the header / past the block / wrong
            // type / wrong count are corrupt, not ignored.
            for (ty, count, value) in [
                (4u16, 1u32, 0u32.to_le_bytes()),
                (4, 1, 9999u32.to_le_bytes()),
                (3, 1, [26, 0, 0, 0]),
                (4, 2, extra_offset(1)),
            ] {
                let bad = exif(&[(tag, ty, count, value)], &sub, 0);
                assert!(
                    parse_exif_tiff(&bad).is_err(),
                    "sub-IFD {tag:#x} ty{ty} count{count} certified"
                );
            }
            // Target that cannot frame an IFD.
            let bad = exif(&[(tag, 4, 1, extra_offset(1))], &[0u8; 3], 0);
            assert!(
                parse_exif_tiff(&bad).is_err(),
                "truncated sub-IFD {tag:#x} certified"
            );
        }
    }

    #[test]
    fn proof29_exif_offsets_word_aligned() {
        // External value at an odd offset (pad byte first).
        let odd = (8 + 2 + 12 + 4 + 1) as u32;
        let mut extra = vec![0u8];
        extra.extend_from_slice(b"Canon\0");
        let bytes = exif(&[(0x010f, 2, 6, odd.to_le_bytes())], &extra, 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "odd value offset certified"
        );
        // IFD0 itself at an odd offset.
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&9u32.to_le_bytes());
        b.push(0);
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0x0112u16.to_le_bytes());
        b.extend_from_slice(&3u16.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&[6, 0, 0, 0]);
        b.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_exif_tiff(&b).is_err(), "odd IFD0 offset certified");
    }

    #[test]
    fn proof29_exif_inline_padding_zero() {
        // Orientation SHORT with junk in the padding half.
        let bytes = exif(&[(0x0112, 3, 1, [6, 0, 0x99, 0x99])], &[], 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "inline padding junk certified"
        );
        // Unknown BYTE tag, count 1, junk padding.
        let bytes = exif(&[(0x9999, 1, 1, [7, 0x99, 0, 0])], &[], 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "unknown-tag padding junk certified"
        );
        let ok = exif(&[(0x0112, 3, 1, [6, 0, 0, 0])], &[], 0);
        assert!(parse_exif_tiff(&ok).is_ok());
    }

    // --- JPEG ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn jfif_app0() -> Vec<u8> {
        let mut p = b"JFIF\0".to_vec();
        p.extend_from_slice(&[1, 1, 0]); // version 1.1, units 0
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&[0, 0]); // no thumbnail
        seg(0xe0, &p)
    }

    fn dqt(id: u8) -> Vec<u8> {
        let mut p = vec![id];
        p.extend_from_slice(&[16u8; 64]);
        seg(0xdb, &p)
    }

    fn sof0() -> Vec<u8> {
        let mut p = vec![8u8];
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(3);
        p.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        seg(0xc0, &p)
    }

    fn dht(id: u8) -> Vec<u8> {
        let mut p = vec![id];
        let mut counts = [0u8; 16];
        counts[0] = 1;
        p.extend_from_slice(&counts);
        p.push(0);
        seg(0xc4, &p)
    }

    fn sos_and_scan() -> Vec<u8> {
        let mut b = seg(0xda, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
        b.extend_from_slice(&[0x11, 0x22, 0xff, 0xd9]);
        b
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

    #[test]
    fn proof29_jpeg_segment_length_semantics() {
        let good = jpeg(&[jfif_app0(), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&good).is_ok(), "honest JPEG refused");
        // DQT payload not a whole number of 65-byte tables.
        let bad = jpeg(&[seg(0xdb, &[0u8; 10]), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&bad).is_err(), "short DQT certified");
        // DHT symbol counts do not sum to the payload.
        let mut p = vec![0u8];
        let mut counts = [0u8; 16];
        counts[0] = 5;
        p.extend_from_slice(&counts);
        p.push(0);
        let bad = jpeg(&[seg(0xc4, &p), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "DHT count mismatch certified"
        );
        // SOF length disagrees with its component count, and
        // zero-height frame.
        let mut p = vec![8u8];
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(3);
        p.extend_from_slice(&[1, 0x22, 0]);
        let bad = jpeg(&[seg(0xc0, &p), sos_and_scan()]);
        assert!(list_jpeg_segments(&bad).is_err(), "truncated SOF certified");
        let mut p = vec![8u8];
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(1);
        p.extend_from_slice(&[1, 0x11, 0]);
        let bad = jpeg(&[seg(0xc0, &p), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "zero-height SOF certified"
        );
        // SOS length disagrees with its component count.
        let mut bad = jpeg(&[sof0(), seg(0xda, &[3, 1, 0])]);
        bad.extend_from_slice(&[0x11, 0xff, 0xd9]);
        assert!(list_jpeg_segments(&bad).is_err(), "truncated SOS certified");
        // DRI is exactly one u16.
        let bad = jpeg(&[seg(0xdd, &[0, 1, 2]), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&bad).is_err(), "oversize DRI certified");
    }

    #[test]
    fn proof29_jpeg_one_frame_unique_tables() {
        let bad = jpeg(&[sof0(), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&bad).is_err(), "two frames certified");
        let bad = jpeg(&[dqt(0), dqt(0), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate DQT id certified"
        );
        let bad = jpeg(&[dht(0x00), dht(0x00), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate DHT id certified"
        );
        // Distinct table ids are fine.
        let ok = jpeg(&[sof0(), sos_and_scan()]); // injected tables: distinct ids
        assert!(list_jpeg_segments(&ok).is_ok(), "distinct tables refused");
    }

    #[test]
    fn proof29_jpeg_jfif_app0_consistent() {
        // APP0 that is neither JFIF nor JFXX.
        let bad = jpeg(&[seg(0xe0, &[0u8; 14]), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "anonymous APP0 certified"
        );
        // Thumbnail dimensions claim bytes the segment lacks.
        let mut p = b"JFIF\0".to_vec();
        p.extend_from_slice(&[1, 1, 1]);
        p.extend_from_slice(&72u16.to_be_bytes());
        p.extend_from_slice(&72u16.to_be_bytes());
        p.extend_from_slice(&[4, 4]); // 4x4 thumbnail, no bytes follow
        let bad = jpeg(&[seg(0xe0, &p), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "JFIF thumbnail overrun certified"
        );
        // Zero density / unknown units.
        for (units, density) in [(3u8, 72u16), (1, 0)] {
            let mut p = b"JFIF\0".to_vec();
            p.extend_from_slice(&[1, 1, units]);
            p.extend_from_slice(&density.to_be_bytes());
            p.extend_from_slice(&density.to_be_bytes());
            p.extend_from_slice(&[0, 0]);
            let bad = jpeg(&[seg(0xe0, &p), sof0(), sos_and_scan()]);
            assert!(
                list_jpeg_segments(&bad).is_err(),
                "JFIF units{units} density{density} certified"
            );
        }
        // Two JFIF headers.
        let bad = jpeg(&[jfif_app0(), jfif_app0(), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate JFIF certified"
        );
    }

    #[test]
    fn proof29_jpeg_app1_exif_xmp_headers() {
        let exif_app1 = |tiff: &[u8]| {
            let mut p = b"Exif\0\0".to_vec();
            p.extend_from_slice(tiff);
            seg(0xe1, &p)
        };
        let tiff = exif(&[(0x0112, 3, 1, [6, 0, 0, 0])], &[], 0);
        let ok = jpeg(&[jfif_app0(), exif_app1(&tiff), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&ok).is_ok(), "honest Exif APP1 refused");
        // Exif header with no TIFF block behind it.
        let bad = jpeg(&[exif_app1(b"ZZZZ"), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "bogus Exif APP1 certified"
        );
        // Two Exif APP1 segments: readers disagree.
        let bad = jpeg(&[exif_app1(&tiff), exif_app1(&tiff), sof0(), sos_and_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate Exif certified"
        );
        // XMP namespace header with no packet behind it.
        let mut p = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        let bad = jpeg(&[seg(0xe1, &p), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&bad).is_err(), "empty XMP certified");
        p.extend_from_slice(b"<x:xmpmeta/>");
        let ok = jpeg(&[seg(0xe1, &p), sof0(), sos_and_scan()]);
        assert!(list_jpeg_segments(&ok).is_ok(), "honest XMP refused");
    }

    // --- PNG ---

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &byte in bytes {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_with(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        for chunk in chunks {
            png.extend(chunk.iter());
        }
        png.extend(png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, 8, 6, false),
        ));
        png.extend(png_chunk(b"IEND", &[]));
        png
    }

    #[test]
    fn proof29_png_exif_chunk_carries_tiff_header() {
        let tiff = exif(&[(0x0112, 3, 1, [6, 0, 0, 0])], &[], 0);
        assert!(parse_png_metadata(&png_with(&[png_chunk(b"eXIf", &tiff)])).is_ok());
        for bad in [&b"ZZZZZZZZ"[..], b"Exif\0\0II*\0", b"II*\0"] {
            assert!(
                parse_png_metadata(&png_with(&[png_chunk(b"eXIf", bad)])).is_err(),
                "eXIf {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof29_png_compressed_payloads_carry_zlib_header() {
        // iCCP payload that is not a zlib stream.
        let bad = png_with(&[png_chunk(b"iCCP", b"name\0\0\x00\x00\x00")]);
        assert!(parse_png_metadata(&bad).is_err(), "non-zlib iCCP certified");
        let ok = png_with(&[png_chunk(b"iCCP", &crate::codecs::iccp_test_payload())]);
        assert!(parse_png_metadata(&ok).is_ok(), "honest iCCP refused");
        // zTXt payload likewise.
        let bad = png_with(&[png_chunk(b"zTXt", b"Key\0\0\x00\x00\x00")]);
        assert!(parse_png_metadata(&bad).is_err(), "non-zlib zTXt certified");
        let mut ztxt = b"Key\0\0".to_vec();
        ztxt.extend(crate::codecs::zlib_test_stream(b"hello"));
        let ok = png_with(&[png_chunk(b"zTXt", &ztxt)]);
        assert!(parse_png_metadata(&ok).is_ok(), "zlib zTXt refused");
        // Compressed iTXt payload likewise.
        let bad = png_with(&[png_chunk(b"iTXt", b"Key\0\x01\0en\0Key\0\x00\x00\x00")]);
        assert!(parse_png_metadata(&bad).is_err(), "non-zlib iTXt certified");
    }

    #[test]
    fn proof29_png_phys_aspect_nonzero() {
        // Unit 0: values are an aspect ratio; zero is not one.
        let mut phys = Vec::new();
        phys.extend_from_slice(&0u32.to_be_bytes());
        phys.extend_from_slice(&1u32.to_be_bytes());
        phys.push(0);
        assert!(
            parse_png_metadata(&png_with(&[png_chunk(b"pHYs", &phys)])).is_err(),
            "zero pHYs aspect certified"
        );
        let mut phys = Vec::new();
        phys.extend_from_slice(&1u32.to_be_bytes());
        phys.extend_from_slice(&1u32.to_be_bytes());
        phys.push(0);
        assert!(parse_png_metadata(&png_with(&[png_chunk(b"pHYs", &phys)])).is_ok());
    }

    #[test]
    fn proof29_png_srgb_does_not_contradict_gama_chrm() {
        // sRGB chunk pins gAMA to 45455 and cHRM to the sRGB
        // primaries; a contradictory pair describes two
        // different colour spaces at once.
        let bad = png_with(&[
            png_chunk(b"gAMA", &100_000u32.to_be_bytes()),
            png_chunk(b"sRGB", &[0]),
        ]);
        assert!(
            parse_png_metadata(&bad).is_err(),
            "sRGB + gAMA 1.0 certified"
        );
        let ok = png_with(&[
            png_chunk(b"gAMA", &45_455u32.to_be_bytes()),
            png_chunk(b"sRGB", &[0]),
        ]);
        assert!(parse_png_metadata(&ok).is_ok(), "sRGB + gAMA 45455 refused");
        // Order swapped is the same contradiction.
        let bad = png_with(&[
            png_chunk(b"sRGB", &[0]),
            png_chunk(b"gAMA", &100_000u32.to_be_bytes()),
        ]);
        assert!(
            parse_png_metadata(&bad).is_err(),
            "gAMA after sRGB certified"
        );
    }

    #[test]
    fn proof29_png_itxt_language_tag_grammar() {
        // The language field is a BCP-47 tag (or empty); junk
        // there is not a language to report the text under.
        for lang in [&b"123!!"[..], b"en--US", b"e", b"en_US"] {
            let mut data = b"Key\0\x00\0".to_vec();
            data.extend_from_slice(lang);
            data.extend_from_slice(b"\0Key\0Hello");
            assert!(
                parse_png_metadata(&png_with(&[png_chunk(b"iTXt", &data)])).is_err(),
                "iTXt language {lang:?} certified"
            );
        }
        for lang in [&b""[..], b"en", b"fr-FR", b"de-CH-1901"] {
            let mut data = b"Key\0\x00\0".to_vec();
            data.extend_from_slice(lang);
            data.extend_from_slice(b"\0Key\0Hello");
            assert!(
                parse_png_metadata(&png_with(&[png_chunk(b"iTXt", &data)])).is_ok(),
                "iTXt language {lang:?} refused"
            );
        }
    }

    // --- LUT ---

    fn refused_lut() -> Lut3d {
        Lut3d::identity(2).blended(f32::NAN)
    }

    #[test]
    fn proof29_lut_refused_apply_canvas_is_none_unmutated() {
        let mut canvas = Canvas::new(2, 2, 0xff10_2030);
        let before = canvas.pixels.clone();
        assert_eq!(
            refused_lut().apply_canvas(&mut canvas, 1.0, LutMethod::Trilinear),
            None,
            "refused LUT applied as Some(0)"
        );
        assert_eq!(canvas.pixels, before);
    }

    #[test]
    fn proof29_lut_apply_canvas_strength_refuses() {
        let lut = Lut3d::from_fn(2, |[r, g, b]| [b, g, r]);
        for strength in [f32::NAN, -0.5, 1.5, f32::INFINITY] {
            let mut canvas = Canvas::new(2, 2, 0xff10_2030);
            let before = canvas.pixels.clone();
            assert_eq!(
                lut.apply_canvas(&mut canvas, strength, LutMethod::Trilinear),
                None,
                "strength {strength} clamped on fallible surface"
            );
            assert_eq!(canvas.pixels, before);
        }
        let mut canvas = Canvas::new(2, 2, 0xff10_2030);
        assert_eq!(
            lut.apply_canvas(&mut canvas, 1.0, LutMethod::Trilinear),
            Some(4)
        );
    }

    #[test]
    fn proof29_lut_refused_exports_empty_sentinel() {
        assert_eq!(refused_lut().to_cube_string(), "", "NaN cube exported");
        assert!(!Lut3d::identity(2).to_cube_string().is_empty());
    }

    #[test]
    fn proof29_cube_title_refuses_instead_of_truncating() {
        let rows = "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        let long = "x".repeat(129);
        let text = format!("TITLE \"{long}\"\nLUT_3D_SIZE 2\n{rows}");
        assert!(parse_cube(&text).is_err(), "overlong TITLE truncated");
        let exact = "x".repeat(128);
        let text = format!("TITLE \"{exact}\"\nLUT_3D_SIZE 2\n{rows}");
        assert!(parse_cube(&text).is_ok(), "128-char TITLE refused");
    }

    // --- palette ---

    #[test]
    fn proof29_palette_nearest_oversize_refuses() {
        let mut colors = vec![0xff00_0000; MAX_PALETTE_COLORS + 1];
        colors[MAX_PALETTE_COLORS] = 0xffff_0000;
        let forged = Palette {
            name: "x".into(),
            colors,
        };
        assert_eq!(
            forged.nearest(0xffff_0000),
            None,
            "nearest truncated the oversize palette"
        );
    }

    #[test]
    fn proof29_palette_quantize_oversize_refuses_unmutated() {
        let mut colors = vec![0xff00_0000; MAX_PALETTE_COLORS + 1];
        colors[MAX_PALETTE_COLORS] = 0xffff_0000;
        let forged = Palette {
            name: "x".into(),
            colors,
        };
        let mut canvas = Canvas::new(2, 2, 0xffff_0000);
        let before = canvas.pixels.clone();
        assert_eq!(canvas.quantize_to_palette(&forged, false), 0);
        assert_eq!(canvas.pixels, before, "oversize palette painted");
    }

    #[test]
    fn proof29_gpl_name_refuses_instead_of_truncating() {
        let long = "x".repeat(129);
        let text = format!("GIMP Palette\nName: {long}\n255 0 0\n");
        assert!(
            Palette::from_gpl(&text).is_err(),
            "overlong GPL name truncated"
        );
        // Invisible format characters in the name are not
        // silently stripped into a different identity.
        let text = "GIMP Palette\nName: a\u{200b}b\n255 0 0\n";
        assert!(
            Palette::from_gpl(text).is_err(),
            "invisible GPL name stripped"
        );
        let exact = "x".repeat(128);
        let text = format!("GIMP Palette\nName: {exact}\n255 0 0\n");
        assert!(
            Palette::from_gpl(&text).is_ok(),
            "128-char GPL name refused"
        );
    }

    // --- poisson matte ---

    #[test]
    fn proof29_alpha_matte_foreground_must_be_visible() {
        // Definite foreground on a transparent pixel asserts
        // alpha 1 where the canvas says there is nothing.
        let c = Canvas::from_pixels(2, 1, vec![0x00ff_0000, 0xff00_0000]).unwrap();
        assert!(
            alpha_matte(&c, &[Trimap::Foreground, Trimap::Background], 10).is_none(),
            "foreground asserted on transparent pixel"
        );
        // Opaque foreground / background (the photo case) and
        // transparent background stay legal.
        let c = Canvas::from_pixels(2, 1, vec![0xffff_0000, 0x0000_0000]).unwrap();
        assert!(alpha_matte(&c, &[Trimap::Foreground, Trimap::Background], 10).is_some());
    }

    #[test]
    fn proof29_composite_matte_alpha_must_not_invent_foreground() {
        // Matte alpha 1 over a transparent pixel would
        // fabricate a black foreground from stored RGB.
        let c = Canvas::from_pixels(1, 1, vec![0x00ff_0000]).unwrap();
        assert!(
            composite_matte(&c, &[1.0], 0xffffffff, 0xff00_0000).is_none(),
            "matte invented foreground from transparent pixel"
        );
        // Alpha 0 over the same pixel is just the background.
        let out = composite_matte(&c, &[0.0], 0xffffffff, 0xff00_0000).unwrap();
        assert_eq!(out.pixels[0], 0xffffffff);
    }
}
