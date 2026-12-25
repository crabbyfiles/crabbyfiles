//! Proof/depth round 34: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from
//! proof33 (PNG joined PNM/GIF/BMP/SVG under the
//! audit): JPEG is the next metadata-payload format
//! to join. Its coding-structure audit errors all
//! rendered as clean stills -- a second SOF, a
//! standalone RSTn between segments, a reserved
//! marker, redefined DQT/DRI, an unreferenced table,
//! a misplaced DNL, JFIF/JFXX/Adobe header lies.
//! The metadata payload itself stays exempt, as it
//! must: bad or duplicated EXIF/XMP, an XMP
//! extension carrier, duplicated Photoshop/IRB, and
//! the whole ICC family (short or sequence-broken
//! APP2 ICC_PROFILE sets -- shapes real encoders
//! produce), keep decoding while the audit names
//! them, so IRB/ICC handling is not regressed.
//! Trailing bytes after EOI stay tolerated at
//! audit-warning parity (proof30).

#[cfg(test)]
mod tests {
    fn assert_audit_error(name: &str, data: &[u8]) {
        assert!(
            crate::hostile::audit_image(data).has_errors(),
            "{name}: audit must error (fixture sanity): {}",
            crate::hostile::audit_image(data).summary()
        );
    }
    fn assert_refused(name: &str, data: &[u8]) {
        assert_audit_error(name, data);
        assert!(
            crate::decode_still(data).is_err(),
            "{name}: decode_still must refuse, got {:?}",
            crate::decode_still(data).map(|img| (img.width, img.height))
        );
    }
    fn assert_decodes(name: &str, data: &[u8]) {
        assert!(
            crate::decode_still(data).is_ok(),
            "{name}: control must decode: {:?}",
            crate::decode_still(data).err()
        );
    }
    /// Audit errors, but the payload is metadata the
    /// still decoder must not refuse over.
    fn assert_exempt(name: &str, data: &[u8]) {
        assert_audit_error(name, data);
        assert_decodes(name, data);
    }
    fn assert_clean(name: &str, data: &[u8]) {
        assert!(
            !crate::hostile::audit_image(data).has_errors(),
            "{name}: must audit clean: {}",
            crate::hostile::audit_image(data).summary()
        );
        assert_decodes(name, data);
    }

    fn base() -> Vec<u8> {
        crate::encode_jpeg(&crate::synthetic_photo(1, 8, 8), 85)
    }
    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    /// Insert raw bytes just after SOI.
    fn after_soi(raw: &[u8]) -> Vec<u8> {
        let mut out = base();
        out.splice(2..2, raw.iter().copied());
        out
    }
    /// (start, end) of the first segment with `marker`,
    /// walking headers only (stops at SOS).
    fn find(data: &[u8], marker: u8) -> (usize, usize) {
        let mut pos = 2usize;
        loop {
            assert_eq!(data[pos], 0xFF, "marker prefix at {pos}");
            let m = data[pos + 1];
            let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            if m == marker {
                return (pos, pos + 2 + len);
            }
            assert_ne!(m, 0xDA, "marker {marker:02X} not before SOS");
            pos += 2 + len;
        }
    }
    /// Insert raw bytes just before SOS.
    fn before_sos(raw: &[u8]) -> Vec<u8> {
        let mut out = base();
        let (sos, _) = find(&out, 0xDA);
        out.splice(sos..sos, raw.iter().copied());
        out
    }

    #[test]
    fn jpeg_coding_structure_refused() {
        assert_clean("jpeg clean", &base());
        assert_clean("jpeg comment", &after_soi(&segment(0xFE, b"hello")));
        // Warning parity (proof30): trailing bytes
        // after EOI stay tolerated.
        let mut trailing = base();
        trailing.extend(b"trailing");
        assert_decodes("jpeg trailing after eoi", &trailing);

        // A second frame header redefines geometry
        // mid-stream; decoders disagree first vs last.
        let data = base();
        let (sof, sof_end) = find(&data, 0xC0);
        let mut dup_sof = data.clone();
        dup_sof.splice(sof_end..sof_end, data[sof..sof_end].iter().copied());
        assert_refused("jpeg duplicate sof", &dup_sof);
        // Standalone RSTn/TEM between segments.
        assert_refused("jpeg rst outside scan", &after_soi(&[0xFF, 0xD0]));
        assert_refused("jpeg tem outside scan", &after_soi(&[0xFF, 0x01]));
        // Reserved markers are not image data.
        assert_refused("jpeg reserved marker", &after_soi(&segment(0xF0, b"xy")));
        assert_refused("jpeg reserved jpg", &after_soi(&segment(0xC8, b"xy")));
    }

    #[test]
    fn jpeg_segment_discipline_refused() {
        // DNL outside its one legal position.
        assert_refused(
            "jpeg bad dnl",
            &before_sos(&segment(0xDC, &1u16.to_be_bytes())),
        );
        // A second DRI redefines the restart interval.
        let mut dri = segment(0xDD, &0u16.to_be_bytes());
        dri.extend(segment(0xDD, &0u16.to_be_bytes()));
        assert_refused("jpeg dri redefined", &before_sos(&dri));
        // Past the segment walk cap the audit is
        // incomplete, not clean.
        let mut many = Vec::new();
        for _ in 0..4100 {
            many.extend(segment(0xFE, b"x"));
        }
        assert_refused("jpeg many segments", &after_soi(&many));
    }

    #[test]
    fn jpeg_table_lies_refused() {
        // DQT redefined with different values: scans
        // before/after disagree about the picture.
        let data = base();
        let (dqt, dqt_end) = find(&data, 0xDB);
        let mut redefined = data[dqt..dqt_end].to_vec();
        let last = redefined.len() - 1;
        redefined[last] = redefined[last].wrapping_add(1).max(1);
        let mut out = data.clone();
        out.splice(dqt_end..dqt_end, redefined.iter().copied());
        assert_refused("jpeg dqt redefined", &out);
        // An identical redefinition is legal.
        let mut same = data.clone();
        same.splice(dqt_end..dqt_end, data[dqt..dqt_end].iter().copied());
        assert_clean("jpeg dqt identical", &same);
        // A defined table no scan references is
        // unaccounted payload.
        let mut extra = data[dqt..dqt_end].to_vec();
        extra[4] = (extra[4] & 0xF0) | 3;
        assert_refused("jpeg unreferenced dqt", &before_sos(&extra));
        // Zero quantizer.
        let mut zero = data.clone();
        zero[dqt + 5] = 0;
        assert_refused("jpeg zero quantizer", &zero);
    }

    #[test]
    fn jpeg_header_claims_refused() {
        // JFIF: bad shape, duplicated, after coding.
        let mut jfif = b"JFIF\0".to_vec();
        jfif.extend([2, 0, 0, 0, 1, 0, 1, 0, 0]);
        assert_refused("jpeg bad jfif", &after_soi(&segment(0xE0, &jfif)));
        let mut good_jfif = b"JFIF\0".to_vec();
        good_jfif.extend([1, 1, 0, 0, 1, 0, 1, 0, 0]);
        let mut two = segment(0xE0, &good_jfif);
        two.extend(segment(0xE0, &good_jfif));
        assert_refused("jpeg duplicate jfif", &after_soi(&two));
        assert_refused(
            "jpeg jfif after coding",
            &before_sos(&segment(0xE0, &good_jfif)),
        );
    }

    #[test]
    fn jpeg_jfxx_adobe_claims_refused() {
        // JFXX with no preceding JFIF (inserted first).
        let mut jfxx = b"JFXX\0".to_vec();
        jfxx.extend([0x10, 0, 0]);
        assert_refused("jpeg jfxx without jfif", &after_soi(&segment(0xE0, &jfxx)));
        // Adobe APP14 is a colour-interpretation claim:
        // bad transform, duplicated, mismatched count.
        let adobe = |transform: u8| {
            let mut body = b"Adobe".to_vec();
            body.extend([0, 100, 0, 0, 0, 0, transform]);
            segment(0xEE, &body)
        };
        assert_clean("jpeg adobe ycbcr", &after_soi(&adobe(1)));
        assert_refused("jpeg bad adobe", &after_soi(&adobe(9)));
        let mut two_adobe = adobe(1);
        two_adobe.extend(adobe(1));
        assert_refused("jpeg duplicate adobe", &after_soi(&two_adobe));
        assert_refused("jpeg adobe mismatch", &after_soi(&adobe(2)));
    }

    #[test]
    fn jpeg_metadata_payload_exempt() {
        // Metadata payload errors keep decoding; the
        // audit (and the metadata readers) name them.
        // The refused fixture at the end is what makes
        // this test fail pre-fix.
        let exif = segment(0xE1, b"Exif\0\0not tiff at all......");
        assert_exempt("jpeg exif bad", &after_soi(&exif));
        let mut two_exif = exif.clone();
        two_exif.extend(exif.iter().copied());
        assert_exempt("jpeg duplicate exif", &after_soi(&two_exif));
        let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp.extend(b"not xml at all");
        let xmp = segment(0xE1, &xmp);
        assert_exempt("jpeg xmp bad", &after_soi(&xmp));
        let mut two_xmp = xmp.clone();
        two_xmp.extend(xmp.iter().copied());
        assert_exempt("jpeg duplicate xmp", &after_soi(&two_xmp));
        let mut ext = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
        ext.extend(b"extension payload");
        assert_exempt("jpeg xmp extension", &after_soi(&segment(0xE1, &ext)));
        // Photoshop IRB: duplicated carrier exempt.
        let irb = segment(0xED, b"Photoshop 3.0\0irb payload");
        assert_decodes("jpeg irb", &after_soi(&irb));
        let mut two_irb = irb.clone();
        two_irb.extend(irb.iter().copied());
        assert_exempt("jpeg duplicate irb", &after_soi(&two_irb));
        // ICC family stays exempt (the colour reader
        // owns the verdict).
        assert_exempt(
            "jpeg icc short",
            &after_soi(&segment(0xE2, b"ICC_PROFILE\0\x01")),
        );
        assert_exempt(
            "jpeg icc bad sequence",
            &after_soi(&segment(0xE2, b"ICC_PROFILE\0\x02\x01garbagegarbage")),
        );
        // Coding structure is not metadata payload.
        assert_refused("jpeg rst outside scan again", &after_soi(&[0xFF, 0xD3]));
    }
}
