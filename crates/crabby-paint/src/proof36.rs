//! Proof round 36: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-35,
//! taking up the proof35 candidate list):
//! - JPEG XMP: extended-XMP chunks agree with the main
//!   packet's `xmpNote:HasExtendedXMP` GUID — an extension
//!   the main packet does not declare, a declaration with
//!   no extension behind it, or two GUIDs naming different
//!   packets leave readers disagreeing which metadata is
//!   the metadata; the reassembled extended packet is
//!   itself well-formed XMP, not tiled garbage;
//! - JPEG thumbnails: one thumbnail per file across all
//!   three carriers — an EXIF thumbnail (IFD1
//!   JPEGInterchangeFormat) plus a JFIF or JFXX thumbnail
//!   is two thumbnails, and a JFXX embedded-JPEG thumbnail
//!   is a whole JPEG, not SOI/EOI around garbage;
//! - JPEG APP3-APP13/APP15: vendor space stays vendor
//!   space, but an empty APPn certifies nothing, a known
//!   block identifier (JFIF/Exif/XMP/ICC_PROFILE/
//!   Photoshop/Adobe transform) in the wrong APPn is a
//!   block no reader dispatches to, and a claimed
//!   Photoshop APP13 carries whole 8BIM image-resource
//!   records tiling the segment;
//! - ICC mft1/mft2/sf32: the 3x3 matrix is a real
//!   transform (not all-zero, entries bounded), like the
//!   mAB matrix in proof35 — a zero LUT/chad matrix
//!   collapses every colour to one point;
//! - PNG text: one keyword (per language for iTXt) names
//!   one value — duplicate-keyword chunks carrying
//!   different text leave readers disagreeing which value
//!   the keyword has; identical duplicates and distinct
//!   keywords/languages stay honest.

#[cfg(test)]
mod tests {
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{list_jpeg_segments, parse_icc};

    // --- JPEG builders ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn sof0() -> Vec<u8> {
        let mut p = vec![8u8];
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(3);
        p.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        seg(0xc0, &p)
    }

    fn sos_ok() -> Vec<u8> {
        let mut b = seg(0xda, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
        b.extend_from_slice(&[0x11, 0x22, 0xff, 0xd9]);
        b
    }

    fn jpeg(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        b.extend_from_slice(&crate::color_mgmt::jpeg_test_tables());
        for part in parts {
            b.extend_from_slice(part);
        }
        b
    }

    fn jpeg_with(extra: Vec<u8>) -> Vec<u8> {
        jpeg(&[extra, sof0(), sos_ok()])
    }

    fn xmp_app1(packet: &[u8]) -> Vec<u8> {
        let mut p = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        p.extend_from_slice(packet);
        seg(0xe1, &p)
    }

    fn jfif(thumb_w: u8, thumb_h: u8) -> Vec<u8> {
        let mut p = b"JFIF\0".to_vec();
        p.extend_from_slice(&[1, 2, 0]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&[thumb_w, thumb_h]);
        p.extend(vec![0x40u8; thumb_w as usize * thumb_h as usize * 3]);
        seg(0xe0, &p)
    }

    fn jfxx_rgb() -> Vec<u8> {
        let mut p = b"JFXX\0".to_vec();
        p.push(0x13);
        p.extend_from_slice(&[1, 1, 0x10, 0x20, 0x30]);
        seg(0xe0, &p)
    }

    // --- XMP HasExtendedXMP agreement ---

    const GUID: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn main_xmp_declaring(guid: &str) -> Vec<u8> {
        let packet = format!(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\">\
             <rdf:Description rdf:about=\"\" xmpNote:HasExtendedXMP=\"{guid}\"/>\
             </rdf:RDF></x:xmpmeta>"
        );
        xmp_app1(packet.as_bytes())
    }

    fn extended_xmp(guid: &[u8], data: &[u8]) -> Vec<u8> {
        let mut p = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
        p.extend_from_slice(guid);
        p.extend_from_slice(&(data.len() as u32).to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(data);
        seg(0xe1, &p)
    }

    #[test]
    fn proof36_xmp_extended_guid_must_match_main_declaration() {
        let ext = extended_xmp(GUID, b"<rdf:RDF/>");
        // Main packet declares a different GUID than the
        // extension chunks carry.
        let mismatch = jpeg(&[
            main_xmp_declaring("fedcba9876543210fedcba9876543210"),
            ext.clone(),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&mismatch).is_err(),
            "extended XMP GUID disagreeing with main packet certified"
        );
        // Main packet declares nothing: the extension is
        // undeclared metadata no conforming reader joins.
        let undeclared = jpeg(&[xmp_app1(b"<x:xmpmeta/>"), ext, sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&undeclared).is_err(),
            "undeclared extended XMP certified"
        );
    }

    #[test]
    fn proof36_xmp_declaration_without_extension_refused() {
        // A HasExtendedXMP declaration with no extension
        // behind it promises metadata that is not there.
        let dangling = jpeg(&[
            main_xmp_declaring("0123456789abcdef0123456789abcdef"),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&dangling).is_err(),
            "dangling HasExtendedXMP declaration certified"
        );
        // A declaration that is not a 32-hex GUID names no
        // packet an extension could carry.
        let malformed = jpeg(&[main_xmp_declaring("not-a-guid"), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&malformed).is_err(),
            "malformed HasExtendedXMP GUID certified"
        );
        // Two declarations naming different GUIDs.
        let packet = "<x:xmpmeta><rdf:RDF \
            xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\">\
            <rdf:Description rdf:about=\"\" \
            xmpNote:HasExtendedXMP=\"0123456789abcdef0123456789abcdef\"/>\
            <rdf:Description rdf:about=\"\" \
            xmpNote:HasExtendedXMP=\"fedcba9876543210fedcba9876543210\"/>\
            </rdf:RDF></x:xmpmeta>";
        let conflicting = jpeg(&[
            xmp_app1(packet.as_bytes()),
            extended_xmp(GUID, b"<rdf:RDF/>"),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&conflicting).is_err(),
            "conflicting HasExtendedXMP declarations certified"
        );
    }

    #[test]
    fn proof36_xmp_extended_honest_agreement_accepted() {
        // Guard: attribute-form declaration matching the
        // extension GUID (hex case aside), and the
        // element-form declaration.
        let attr = jpeg(&[
            main_xmp_declaring("0123456789ABCDEF0123456789ABCDEF"),
            extended_xmp(GUID, b"<rdf:RDF/>"),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&attr).is_ok(),
            "honest HasExtendedXMP agreement refused"
        );
        let packet = "<x:xmpmeta><rdf:RDF \
            xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\">\
            <rdf:Description rdf:about=\"\">\
            <xmpNote:HasExtendedXMP>0123456789abcdef0123456789abcdef</xmpNote:HasExtendedXMP>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        let element = jpeg(&[
            xmp_app1(packet.as_bytes()),
            extended_xmp(GUID, b"<rdf:RDF/>"),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&element).is_ok(),
            "element-form HasExtendedXMP agreement refused"
        );
    }

    #[test]
    fn proof36_extended_xmp_packet_must_be_xmp() {
        // Chunks tiling garbage exactly is still garbage:
        // the extended packet is an XMP packet.
        for data in [&b"not xml at all!!"[..], b"<x/>", b"<html><body/></html>"] {
            let bytes = jpeg(&[
                main_xmp_declaring("0123456789abcdef0123456789abcdef"),
                extended_xmp(GUID, data),
                sof0(),
                sos_ok(),
            ]);
            assert!(
                list_jpeg_segments(&bytes).is_err(),
                "non-XMP extended packet certified: {:?}",
                String::from_utf8_lossy(data)
            );
        }
    }

    // --- EXIF / JFIF / JFXX thumbnail agreement ---

    fn exif_app1(with_thumbnail: bool) -> Vec<u8> {
        // IFD0: Orientation only (ends at 26). Optional
        // IFD1 at 26: JPEGInterchangeFormat/Length pair
        // (30 bytes, ends at 56) around a whole thumbnail
        // JPEG.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&0x0112u16.to_le_bytes());
        tiff.extend_from_slice(&3u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&[6, 0, 0, 0]);
        tiff.extend_from_slice(&(if with_thumbnail { 26 } else { 0 } as u32).to_le_bytes());
        if with_thumbnail {
            let thumb = jpeg(&[sof0(), sos_ok()]);
            tiff.extend_from_slice(&2u16.to_le_bytes());
            for (tag, value) in [(0x0201u16, 56u32), (0x0202, thumb.len() as u32)] {
                tiff.extend_from_slice(&tag.to_le_bytes());
                tiff.extend_from_slice(&4u16.to_le_bytes());
                tiff.extend_from_slice(&1u32.to_le_bytes());
                tiff.extend_from_slice(&value.to_le_bytes());
            }
            tiff.extend_from_slice(&0u32.to_le_bytes());
            tiff.extend_from_slice(&thumb);
        }
        let mut p = b"Exif\0\0".to_vec();
        p.extend_from_slice(&tiff);
        seg(0xe1, &p)
    }

    #[test]
    fn proof36_exif_thumbnail_conflicts_jfif() {
        // JFIF thumbnail pixels and an EXIF thumbnail:
        // readers disagree which one is the thumbnail,
        // whichever segment order they arrive in.
        let jfif_first = jpeg(&[jfif(1, 1), exif_app1(true), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&jfif_first).is_err(),
            "JFIF + EXIF double thumbnail certified"
        );
        let exif_first = jpeg(&[exif_app1(true), jfif(1, 1), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&exif_first).is_err(),
            "EXIF + JFIF double thumbnail certified"
        );
    }

    #[test]
    fn proof36_exif_thumbnail_conflicts_jfxx() {
        let both = jpeg(&[jfif(0, 0), jfxx_rgb(), exif_app1(true), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&both).is_err(),
            "JFXX + EXIF double thumbnail certified"
        );
        let exif_first = jpeg(&[exif_app1(true), jfif(0, 0), jfxx_rgb(), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&exif_first).is_err(),
            "EXIF + JFXX double thumbnail certified"
        );
    }

    #[test]
    fn proof36_single_thumbnail_sources_accepted() {
        // Guard: each carrier alone, and EXIF without a
        // thumbnail beside a JFIF thumbnail.
        for parts in [
            vec![jfif(0, 0), exif_app1(true), sof0(), sos_ok()],
            vec![jfif(1, 1), exif_app1(false), sof0(), sos_ok()],
            vec![jfif(0, 0), jfxx_rgb(), exif_app1(false), sof0(), sos_ok()],
        ] {
            assert!(
                list_jpeg_segments(&jpeg(&parts)).is_ok(),
                "single-thumbnail JPEG refused"
            );
        }
    }

    #[test]
    fn proof36_jfxx_embedded_jpeg_must_be_whole() {
        let jfxx_jpeg = |body: &[u8]| {
            let mut p = b"JFXX\0".to_vec();
            p.push(0x10);
            p.extend_from_slice(body);
            seg(0xe0, &p)
        };
        // SOI/EOI framing around garbage is not a JPEG
        // thumbnail a reader could render.
        let garbage = jpeg(&[
            jfif(0, 0),
            jfxx_jpeg(&[0xff, 0xd8, 0x11, 0x22, 0xff, 0xd9]),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&garbage).is_err(),
            "JFXX garbage embedded JPEG certified"
        );
        let honest = jpeg(&[
            jfif(0, 0),
            jfxx_jpeg(&jpeg(&[sof0(), sos_ok()])),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&honest).is_ok(),
            "honest JFXX embedded JPEG refused"
        );
    }

    // --- APP3-APP13/APP15 known blocks ---

    #[test]
    fn proof36_appn_empty_or_misplaced_known_block_refused() {
        // Empty vendor APPn segments certify nothing.
        for marker in [0xe3u8, 0xe9, 0xef] {
            assert!(
                list_jpeg_segments(&jpeg_with(seg(marker, &[]))).is_err(),
                "empty APP{} certified",
                marker - 0xe0
            );
        }
        // A known block identifier in the wrong APPn:
        // readers dispatch on marker + identifier, so the
        // block is either invisible or misread.
        let adobe = [b"Adobe".as_slice(), &[0, 100, 0, 0, 0, 0, 1]].concat();
        for bad in [
            seg(0xe3, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0"),
            seg(0xe5, b"Exif\0\0II*\0\x08\0\0\0"),
            seg(0xe4, b"ICC_PROFILE\0\x01\x01garbage"),
            seg(0xe6, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>"),
            seg(0xec, b"Photoshop 3.0\0garbage"),
            seg(0xe3, &adobe),
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(bad)).is_err(),
                "misplaced known APPn block certified"
            );
        }
        // Guard: an anonymous vendor block in vendor space
        // is still the vendor's business.
        assert!(
            list_jpeg_segments(&jpeg_with(seg(0xe5, b"VendorBlock\0\x01\x02\x03"))).is_ok(),
            "anonymous vendor APP5 refused"
        );
    }

    fn photoshop_app13(records: &[u8]) -> Vec<u8> {
        let mut p = b"Photoshop 3.0\0".to_vec();
        p.extend_from_slice(records);
        seg(0xed, &p)
    }

    fn irb_record(id: u16, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut b = b"8BIM".to_vec();
        b.extend_from_slice(&id.to_be_bytes());
        // Pascal name, padded to an even field size; an
        // empty name is two zero bytes.
        if name.is_empty() {
            b.extend_from_slice(&[0, 0]);
        } else {
            b.push(name.len() as u8);
            b.extend_from_slice(name);
            if (1 + name.len()) % 2 != 0 {
                b.push(0);
            }
        }
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        if data.len() % 2 != 0 {
            b.push(0);
        }
        b
    }

    #[test]
    fn proof36_photoshop_app13_irb_records_whole() {
        let honest = photoshop_app13(&irb_record(0x0404, b"", &[1, 2, 3]));
        assert!(
            list_jpeg_segments(&jpeg_with(honest)).is_ok(),
            "honest Photoshop APP13 refused"
        );
        let named = photoshop_app13(
            &[
                irb_record(0x03ed, b"res", &[9, 9]),
                irb_record(0x0404, b"", &[1]),
            ]
            .concat(),
        );
        assert!(
            list_jpeg_segments(&jpeg_with(named)).is_ok(),
            "named-record Photoshop APP13 refused"
        );
        // Header with no records, a truncated record, a
        // record whose size overruns the segment, a wrong
        // record signature, and odd data missing its pad.
        let mut overrun = irb_record(0x0404, b"", &[1, 2, 3]);
        overrun.truncate(overrun.len() - 2);
        let mut wrong_sig = irb_record(0x0404, b"", &[1, 2]);
        wrong_sig[0] = b'X';
        let mut unpadded = irb_record(0x0404, b"", &[1, 2, 3]);
        unpadded.pop();
        for bad in [
            photoshop_app13(&[]),
            photoshop_app13(b"8BIM\x04"),
            photoshop_app13(&overrun),
            photoshop_app13(&wrong_sig),
            photoshop_app13(&unpadded),
            photoshop_app13(b"garbage records"),
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(bad)).is_err(),
                "malformed Photoshop APP13 certified"
            );
        }
    }

    // --- ICC mft / sf32 matrices ---

    fn icc_elem(ty: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut b = ty.to_vec();
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn curv_elem() -> Vec<u8> {
        let mut p = 1u32.to_be_bytes().to_vec();
        p.extend_from_slice(&0x0233u16.to_be_bytes());
        icc_elem(b"curv", &p)
    }

    fn icc_profile(extra: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let desc = {
            let mut p = 5u32.to_be_bytes().to_vec();
            p.extend_from_slice(b"Crab\0");
            p.extend_from_slice(&[0; 8]);
            p.extend_from_slice(&[0; 3]);
            p.extend_from_slice(&[0u8; 67]);
            icc_elem(b"desc", &p)
        };
        let xyz = {
            let mut p = Vec::new();
            for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
                p.extend_from_slice(&v.to_be_bytes());
            }
            icc_elem(b"XYZ ", &p)
        };
        let mut tags: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"desc", desc),
            (b"cprt", icc_elem(b"text", b"Crab\0")),
            (b"wtpt", xyz.clone()),
            (b"rXYZ", xyz.clone()),
            (b"gXYZ", xyz.clone()),
            (b"bXYZ", xyz),
            (b"rTRC", curv_elem()),
            (b"gTRC", curv_elem()),
            (b"bTRC", curv_elem()),
        ];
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

    fn matrix_bytes(matrix: [i32; 9]) -> Vec<u8> {
        matrix.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn identity() -> [i32; 9] {
        let mut m = [0i32; 9];
        m[0] = 0x0001_0000;
        m[4] = 0x0001_0000;
        m[8] = 0x0001_0000;
        m
    }

    fn huge() -> [i32; 9] {
        let mut m = identity();
        m[0] = 100 << 16;
        m
    }

    #[test]
    fn proof36_icc_mft1_matrix_real() {
        let mft1 = |matrix: [i32; 9]| {
            let mut p = vec![3u8, 3, 2, 0];
            p.extend_from_slice(&matrix_bytes(matrix));
            p.extend_from_slice(&vec![0u8; 3 * 256 + 8 * 3 + 3 * 256]);
            icc_elem(b"mft1", &p)
        };
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mft1(identity()))])).is_ok(),
            "identity mft1 matrix refused"
        );
        for bad in [[0i32; 9], huge()] {
            assert!(
                parse_icc(&icc_profile(&[(b"A2B0", mft1(bad))])).is_err(),
                "zero/huge mft1 matrix certified"
            );
        }
    }

    #[test]
    fn proof36_icc_mft2_matrix_real() {
        let mft2 = |matrix: [i32; 9]| {
            let mut p = vec![3u8, 3, 2, 0];
            p.extend_from_slice(&matrix_bytes(matrix));
            p.extend_from_slice(&2u16.to_be_bytes());
            p.extend_from_slice(&2u16.to_be_bytes());
            p.extend_from_slice(&vec![0u8; (3 * 2 + 8 * 3 + 3 * 2) * 2]);
            icc_elem(b"mft2", &p)
        };
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mft2(identity()))])).is_ok(),
            "identity mft2 matrix refused"
        );
        for bad in [[0i32; 9], huge()] {
            assert!(
                parse_icc(&icc_profile(&[(b"A2B0", mft2(bad))])).is_err(),
                "zero/huge mft2 matrix certified"
            );
        }
    }

    #[test]
    fn proof36_icc_sf32_matrix_real() {
        // chad is a chromatic-adaptation matrix: zero
        // collapses, 100x explodes, identity is honest.
        assert!(
            parse_icc(&icc_profile(&[(
                b"chad",
                icc_elem(b"sf32", &matrix_bytes(identity()))
            )]))
            .is_ok(),
            "identity sf32 matrix refused"
        );
        for bad in [[0i32; 9], huge()] {
            assert!(
                parse_icc(&icc_profile(&[(
                    b"chad",
                    icc_elem(b"sf32", &matrix_bytes(bad))
                )]))
                .is_err(),
                "zero/huge sf32 matrix certified"
            );
        }
    }

    // --- PNG text duplicate keywords ---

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

    fn png_with_text(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        for chunk in chunks {
            png.extend(chunk);
        }
        png.extend(png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, 8, 6, false),
        ));
        png.extend(png_chunk(b"IEND", &[]));
        png
    }

    fn text_chunk(keyword: &str, value: &str) -> Vec<u8> {
        png_chunk(b"tEXt", format!("{keyword}\0{value}").as_bytes())
    }

    fn ztext_chunk(keyword: &str, value: &str) -> Vec<u8> {
        let mut data = format!("{keyword}\0\0").into_bytes();
        data.extend(crate::codecs::zlib_test_stream(value.as_bytes()));
        png_chunk(b"zTXt", &data)
    }

    fn itext_chunk(keyword: &str, lang: &str, value: &str) -> Vec<u8> {
        let mut data = format!("{keyword}\0").into_bytes();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(format!("{lang}\0{keyword}\0{value}").as_bytes());
        png_chunk(b"iTXt", &data)
    }

    #[test]
    fn proof36_png_text_duplicate_keyword_conflict() {
        // Same keyword, different values: first-wins and
        // last-wins readers report different titles.
        let dup = png_with_text(&[text_chunk("Title", "Crab"), text_chunk("Title", "Lobster")]);
        assert!(
            parse_png_metadata(&dup).is_err(),
            "duplicate tEXt keyword with conflicting values certified"
        );
        // The conflict crosses chunk types: tEXt vs zTXt
        // is still one keyword with two values.
        let cross = png_with_text(&[text_chunk("Title", "Crab"), ztext_chunk("Title", "Lobster")]);
        assert!(
            parse_png_metadata(&cross).is_err(),
            "tEXt/zTXt keyword conflict certified"
        );
    }

    #[test]
    fn proof36_png_itxt_duplicate_language_conflict() {
        let dup = png_with_text(&[
            itext_chunk("Title", "en", "Crab"),
            itext_chunk("Title", "en", "Lobster"),
        ]);
        assert!(
            parse_png_metadata(&dup).is_err(),
            "duplicate iTXt keyword+language conflict certified"
        );
        // An iTXt with no language is the same slot as a
        // tEXt of that keyword.
        let cross = png_with_text(&[
            text_chunk("Title", "Crab"),
            itext_chunk("Title", "", "Lobster"),
        ]);
        assert!(
            parse_png_metadata(&cross).is_err(),
            "tEXt/iTXt keyword conflict certified"
        );
    }

    #[test]
    fn proof36_png_text_distinct_entries_accepted() {
        // Guard: identical duplicates agree with
        // themselves; distinct keywords, distinct
        // languages (translations), and case-distinct
        // keywords are distinct entries.
        let identical = png_with_text(&[text_chunk("Title", "Crab"), text_chunk("Title", "Crab")]);
        assert!(
            parse_png_metadata(&identical).is_ok(),
            "identical duplicate tEXt refused"
        );
        let distinct = png_with_text(&[
            text_chunk("Title", "Crab"),
            text_chunk("Author", "Remy"),
            text_chunk("title", "lowercase is another keyword"),
            itext_chunk("Title", "en", "Crab"),
            itext_chunk("Title", "fr", "Crabe"),
        ]);
        assert!(
            parse_png_metadata(&distinct).is_ok(),
            "distinct PNG text entries refused"
        );
    }
}
