//! Proof round 35: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-34,
//! taking up the proof34 candidate list):
//! - JPEG XMP: the APP1 packet is a well-formed XML
//!   document with an xmpmeta/RDF root (bounded, no
//!   DOCTYPE/entities, no duplicate/unquoted attributes,
//!   one root) — a namespace header over garbage is not
//!   metadata; extended-XMP APP1 segments carry their
//!   GUID/full-length/offset header and extend a main
//!   packet that is actually present;
//! - JPEG APPn/COM: JFIF version/thumbnail dimensions are
//!   self-consistent and a JFIF thumbnail and a JFXX
//!   thumbnail do not both claim the thumbnail; APP1 is
//!   Exif/XMP/extended-XMP, APP2 is ICC_PROFILE/MPF, APP14
//!   is Adobe (anonymous known-marker payloads are not
//!   certified), and COM carries text, not binary;
//! - ICC mAB/mBA: the matrix is a real transform (not
//!   all-zero, entries bounded) and the element holds
//!   exactly its declared sub-elements — nonzero gaps or
//!   trailing junk inside the element are not padding;
//! - PNG sPLT: entries name distinct colours and at
//!   least one frequency is nonzero — a suggested
//!   palette suggesting the same colour twice, or
//!   nothing at all, is not a palette.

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

    fn jfif(minor: u8, thumb_w: u8, thumb_h: u8) -> Vec<u8> {
        let mut p = b"JFIF\0".to_vec();
        p.extend_from_slice(&[1, minor, 0]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&[thumb_w, thumb_h]);
        p.extend(vec![0x40u8; thumb_w as usize * thumb_h as usize * 3]);
        seg(0xe0, &p)
    }

    // --- XMP packet well-formedness ---

    #[test]
    fn proof35_xmp_garbage_packet_refused() {
        for packet in [
            &b"not xml at all"[..],
            b"{\"json\":true}",
            b"<html><body>x</body></html>",
            b"<x:xmpmeta>text only, no rdf</x:xmpmeta>trailing",
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(xmp_app1(packet))).is_err(),
                "garbage XMP packet certified: {:?}",
                String::from_utf8_lossy(packet)
            );
        }
    }

    #[test]
    fn proof35_xmp_unclosed_or_mismatched_refused() {
        for packet in [
            &b"<x:xmpmeta><rdf:RDF></x:xmpmeta>"[..],
            b"<x:xmpmeta><rdf:RDF>",
            b"<x:xmpmeta></rdf:RDF></x:xmpmeta>",
            b"</x:xmpmeta>",
            b"<x:xmpmeta><rdf:Description/></x:xmpmeta",
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(xmp_app1(packet))).is_err(),
                "unclosed/mismatched XMP certified: {:?}",
                String::from_utf8_lossy(packet)
            );
        }
    }

    #[test]
    fn proof35_xmp_doctype_and_entities_refused() {
        // DOCTYPE/internal entities are the expansion-attack
        // surface; undefined entity references are not XML.
        let doctype = b"<!DOCTYPE x [<!ENTITY a \"xxxxxxxxxx\">]><x:xmpmeta>&a;</x:xmpmeta>";
        let undef = b"<x:xmpmeta><rdf:RDF>&nosuch;</rdf:RDF></x:xmpmeta>";
        let bare = b"<x:xmpmeta><rdf:RDF>fish & chips</rdf:RDF></x:xmpmeta>";
        for packet in [&doctype[..], undef, bare] {
            assert!(
                list_jpeg_segments(&jpeg_with(xmp_app1(packet))).is_err(),
                "entity-bearing XMP certified"
            );
        }
    }

    #[test]
    fn proof35_xmp_attribute_syntax_refused() {
        for packet in [
            &b"<x:xmpmeta a=\"1\" a=\"2\"/>"[..], // duplicate attribute
            b"<x:xmpmeta a=1/>",                  // unquoted value
            b"<x:xmpmeta a=\"<\"/>",              // raw < in value
            b"<x:xmpmeta a/>",                    // valueless attribute
            b"<x:xmpmeta =\"1\"/>",               // nameless attribute
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(xmp_app1(packet))).is_err(),
                "bad-attribute XMP certified: {:?}",
                String::from_utf8_lossy(packet)
            );
        }
    }

    #[test]
    fn proof35_xmp_encoding_and_roots_refused() {
        let non_utf8 = b"<x:xmpmeta>\xff\xfe</x:xmpmeta>".to_vec();
        let control = b"<x:xmpmeta>\x01</x:xmpmeta>".to_vec();
        for packet in [
            non_utf8,
            control,
            b"text<x:xmpmeta/>".to_vec(),
            b"<x:xmpmeta/><x:xmpmeta/>".to_vec(),
            b"<x:xmpmeta/>junk".to_vec(),
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(xmp_app1(&packet))).is_err(),
                "encoding/root-violating XMP certified"
            );
        }
    }

    #[test]
    fn proof35_xmp_honest_packets_accepted() {
        // Guard: xpacket-wrapped RDF, bare RDF root, and the
        // self-closing form proof29 pinned.
        let wrapped = b"<?xpacket begin=\"\xef\xbb\xbf\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\
            <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Crab &amp; Co</rdf:li></rdf:Alt></dc:title>\
            </rdf:Description></rdf:RDF></x:xmpmeta>\
            <?xpacket end=\"w\"?>";
        assert!(
            list_jpeg_segments(&jpeg_with(xmp_app1(wrapped))).is_ok(),
            "honest xpacket XMP refused"
        );
        assert!(
            list_jpeg_segments(&jpeg_with(xmp_app1(b"<rdf:RDF/>"))).is_ok(),
            "bare RDF root refused"
        );
        assert!(
            list_jpeg_segments(&jpeg_with(xmp_app1(b"<x:xmpmeta/>"))).is_ok(),
            "self-closing xmpmeta refused"
        );
    }

    fn extended_xmp(guid: &[u8], full: u32, offset: u32, data: &[u8]) -> Vec<u8> {
        let mut p = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
        p.extend_from_slice(guid);
        p.extend_from_slice(&full.to_be_bytes());
        p.extend_from_slice(&offset.to_be_bytes());
        p.extend_from_slice(data);
        seg(0xe1, &p)
    }

    #[test]
    fn proof35_extended_xmp_needs_main_packet() {
        // A well-formed extension chunk with no main XMP
        // packet to extend is orphaned metadata.
        let guid = b"0123456789abcdef0123456789abcdef";
        let orphan = jpeg(&[extended_xmp(guid, 10, 0, b"<rdf:RDF/>"), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&orphan).is_err(),
            "orphan extended XMP certified"
        );
        // With a main packet first declaring the GUID
        // (proof36), the same chunk is honest.
        let main = b"<x:xmpmeta><rdf:RDF \
            xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\">\
            <rdf:Description rdf:about=\"\" \
            xmpNote:HasExtendedXMP=\"0123456789abcdef0123456789abcdef\"/>\
            </rdf:RDF></x:xmpmeta>";
        let ok = jpeg(&[
            xmp_app1(main),
            extended_xmp(guid, 10, 0, b"<rdf:RDF/>"),
            sof0(),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&ok).is_ok(),
            "honest extended XMP refused"
        );
    }

    #[test]
    fn proof35_extended_xmp_header_whole() {
        let guid = b"0123456789abcdef0123456789abcdef";
        for bad in [
            extended_xmp(b"short", 4, 0, b"<x/>"), // GUID not 32 hex chars
            extended_xmp(&[b'z'; 32], 4, 0, b"<x/>"), // GUID not hex
            extended_xmp(guid, 0, 0, b"<x/>"),     // zero full length
            extended_xmp(guid, 4, 4, b"<x/>"),     // offset at/past full length
            extended_xmp(guid, 3, 0, b"<x/>"),     // chunk overruns full length
            extended_xmp(guid, 4, 0, b""),         // no data
        ] {
            let bytes = jpeg(&[xmp_app1(b"<x:xmpmeta/>"), bad, sof0(), sos_ok()]);
            assert!(
                list_jpeg_segments(&bytes).is_err(),
                "malformed extended XMP certified"
            );
        }
    }

    // --- JFIF / APPn / COM ---

    #[test]
    fn proof35_jfif_version_and_thumbnail_dims() {
        assert!(list_jpeg_segments(&jpeg_with(jfif(1, 0, 0))).is_ok());
        assert!(list_jpeg_segments(&jpeg_with(jfif(2, 2, 1))).is_ok());
        for bad in [
            jfif(99, 0, 0), // no JFIF 1.99
            jfif(1, 0, 3),  // thumbnail height with no width
            jfif(1, 3, 0),  // thumbnail width with no height
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(bad)).is_err(),
                "inconsistent JFIF header certified"
            );
        }
    }

    #[test]
    fn proof35_jfif_and_jfxx_thumbnails_conflict() {
        // JFXX RGB thumbnail after a JFIF header that already
        // carries its own thumbnail: two thumbnails, readers
        // disagree which one is the thumbnail.
        let mut p = b"JFXX\0".to_vec();
        p.push(0x13);
        p.extend_from_slice(&[1, 1]);
        p.extend_from_slice(&[0x10, 0x20, 0x30]);
        let both = jpeg(&[jfif(2, 1, 1), seg(0xe0, &p), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&both).is_err(),
            "JFIF+JFXX double thumbnail certified"
        );
        let jfxx_only = jpeg(&[jfif(2, 0, 0), seg(0xe0, &p), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&jfxx_only).is_ok(),
            "JFXX-only thumbnail refused"
        );
    }

    #[test]
    fn proof35_anonymous_app1_app2_app14_refused() {
        for bad in [
            seg(0xe1, b"SomeCameraVendorBlock\0garbage"),
            seg(0xe2, b"NotAProfileBlock\0garbage"),
            seg(0xee, b"NotAdobeBlock\0garbage"),
        ] {
            assert!(
                list_jpeg_segments(&jpeg_with(bad)).is_err(),
                "anonymous known-marker APPn certified"
            );
        }
    }

    #[test]
    fn proof35_jpeg_comment_is_text() {
        assert!(
            list_jpeg_segments(&jpeg_with(seg(0xfe, b"a crab comment"))).is_ok(),
            "honest COM refused"
        );
        for bad in [&b"bin\0ary"[..], b"ctrl\x01char", b"not \xff utf8", b""] {
            assert!(
                list_jpeg_segments(&jpeg_with(seg(0xfe, bad))).is_err(),
                "binary COM certified"
            );
        }
    }

    // --- ICC mAB matrix / element exactness ---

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

    /// mAB with B curves at 32 and a matrix at `matrix_at`
    /// (0 = absent), tail bytes after the header.
    fn mab_with_matrix(matrix: [i32; 12]) -> Vec<u8> {
        let curve = curv_elem();
        let curves = [curve.clone(), curve.clone(), curve].concat();
        let matrix_at = 32 + curves.len() as u32;
        let m_curves_at = matrix_at + 48;
        let mut p = vec![3u8, 3, 0, 0];
        for off in [32, matrix_at, m_curves_at, 0, 0] {
            p.extend_from_slice(&off.to_be_bytes());
        }
        p.extend_from_slice(&curves);
        for v in matrix {
            p.extend_from_slice(&v.to_be_bytes());
        }
        let curve = curv_elem();
        p.extend_from_slice(&[curve.clone(), curve.clone(), curve].concat());
        icc_elem(b"mAB ", &p)
    }

    #[test]
    fn proof35_icc_mab_matrix_not_zero() {
        // Identity 3x3 + zero offsets is honest.
        let mut identity = [0i32; 12];
        identity[0] = 0x0001_0000;
        identity[4] = 0x0001_0000;
        identity[8] = 0x0001_0000;
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_with_matrix(identity))])).is_ok(),
            "identity mAB matrix refused"
        );
        // All-zero collapses every colour to one point.
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_with_matrix([0; 12]))])).is_err(),
            "all-zero mAB matrix certified"
        );
        // Zero 3x3 with nonzero offsets is still a collapse.
        let mut offsets_only = [0i32; 12];
        offsets_only[9] = 0x0001_0000;
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_with_matrix(offsets_only))])).is_err(),
            "offset-only mAB matrix certified"
        );
    }

    #[test]
    fn proof35_icc_mab_matrix_entries_bounded() {
        let mut huge = [0i32; 12];
        huge[0] = 100 << 16; // 100.0 in s15Fixed16
        huge[4] = 0x0001_0000;
        huge[8] = 0x0001_0000;
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_with_matrix(huge))])).is_err(),
            "huge mAB matrix entry certified"
        );
        let mut huge_offset = [0i32; 12];
        huge_offset[0] = 0x0001_0000;
        huge_offset[4] = 0x0001_0000;
        huge_offset[8] = 0x0001_0000;
        huge_offset[11] = -100 << 16;
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_with_matrix(huge_offset))])).is_err(),
            "huge mAB matrix offset certified"
        );
    }

    fn mab_b_curves(tail: &[u8]) -> Vec<u8> {
        let mut p = vec![3u8, 3, 0, 0];
        for off in [32u32, 0, 0, 0, 0] {
            p.extend_from_slice(&off.to_be_bytes());
        }
        p.extend_from_slice(tail);
        icc_elem(b"mAB ", &p)
    }

    #[test]
    fn proof35_icc_mab_trailing_junk_refused() {
        let curve = curv_elem();
        let curves = [curve.clone(), curve.clone(), curve].concat();
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_b_curves(&curves))])).is_ok(),
            "exact mAB element refused"
        );
        let mut junk = curves.clone();
        junk.extend_from_slice(&[0xab; 16]);
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_b_curves(&junk))])).is_err(),
            "mAB trailing junk certified"
        );
        // Zero padding to the 4-byte edge stays honest.
        let mut padded = curves;
        padded.extend_from_slice(&[0; 4]);
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", mab_b_curves(&padded))])).is_ok(),
            "mAB zero padding refused"
        );
    }

    #[test]
    fn proof35_icc_mab_nonzero_gap_refused() {
        // B curves pushed to offset 48 with junk in the gap.
        let curve = curv_elem();
        let curves = [curve.clone(), curve.clone(), curve].concat();
        let mut p = vec![3u8, 3, 0, 0];
        for off in [48u32, 0, 0, 0, 0] {
            p.extend_from_slice(&off.to_be_bytes());
        }
        p.extend_from_slice(&[0xcd; 16]);
        p.extend_from_slice(&curves);
        let junk_gap = icc_elem(b"mAB ", &p);
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", junk_gap)])).is_err(),
            "mAB nonzero gap certified"
        );
        // A zero gap is alignment padding, still honest.
        let mut p = vec![3u8, 3, 0, 0];
        for off in [48u32, 0, 0, 0, 0] {
            p.extend_from_slice(&off.to_be_bytes());
        }
        p.extend_from_slice(&[0; 16]);
        p.extend_from_slice(&curves);
        let zero_gap = icc_elem(b"mAB ", &p);
        assert!(
            parse_icc(&icc_profile(&[(b"A2B0", zero_gap)])).is_ok(),
            "mAB zero gap refused"
        );
    }

    // --- PNG sPLT entry honesty ---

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

    fn png_with_splt(splt: Vec<u8>) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        png.extend(splt);
        png.extend(png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, 8, 6, false),
        ));
        png.extend(png_chunk(b"IEND", &[]));
        png
    }

    fn splt(depth: u8, entries: &[(u16, u16, u16, u16, u32)]) -> Vec<u8> {
        let mut data = b"pal\0".to_vec();
        data.push(depth);
        for (r, g, b, a, freq) in entries {
            if depth == 16 {
                for v in [r, g, b, a] {
                    data.extend_from_slice(&v.to_be_bytes());
                }
            } else {
                data.extend_from_slice(&[*r as u8, *g as u8, *b as u8, *a as u8]);
            }
            data.extend_from_slice(&freq.to_be_bytes());
        }
        png_chunk(b"sPLT", &data)
    }

    #[test]
    fn proof35_png_splt_duplicate_colour_refused() {
        let dup8 = splt(8, &[(255, 0, 0, 255, 10), (255, 0, 0, 255, 5)]);
        assert!(
            parse_png_metadata(&png_with_splt(dup8)).is_err(),
            "sPLT duplicate colour certified"
        );
        let dup16 = splt(16, &[(65535, 0, 0, 65535, 10), (65535, 0, 0, 65535, 10)]);
        assert!(
            parse_png_metadata(&png_with_splt(dup16)).is_err(),
            "16-bit sPLT duplicate colour certified"
        );
        // Same RGB at a different alpha is a different colour.
        let ok = splt(8, &[(255, 0, 0, 255, 10), (255, 0, 0, 128, 5)]);
        assert!(
            parse_png_metadata(&png_with_splt(ok)).is_ok(),
            "distinct-alpha sPLT refused"
        );
    }

    #[test]
    fn proof35_png_splt_zero_frequencies_refused() {
        let zero = splt(8, &[(255, 0, 0, 255, 0), (0, 0, 255, 255, 0)]);
        assert!(
            parse_png_metadata(&png_with_splt(zero)).is_err(),
            "all-zero-frequency sPLT certified"
        );
        // A zero-frequency tail entry after real entries is
        // still a listed colour; only all-zero is empty.
        let ok = splt(8, &[(255, 0, 0, 255, 10), (0, 0, 255, 255, 0)]);
        assert!(
            parse_png_metadata(&png_with_splt(ok)).is_ok(),
            "sPLT with zero-frequency tail refused"
        );
    }
}
