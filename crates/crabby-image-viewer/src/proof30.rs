//! Proof/depth round 30: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from proof29
//! (GIF/BMP trailing bytes): the render decoder still claimed
//! clean stills for containers the audit errors on and
//! strip/embed refuse -- PNM raster lies (trailing samples,
//! samples over maxval, a CRLF separator that shifts every
//! sample, a comment where the single raster separator
//! belongs), a GIF with no trailer, BMP header size fields
//! that disagree with the file, a PNG with no IEND, a JPEG
//! with no EOI, and a WebP whose RIFF size / chunk tiling
//! does not account for the file. Landing merge note: main's
//! later canonical render rules (proof42/91) supersede the
//! original proof30 tolerances -- bytes after PNG IEND /
//! JPEG EOI now refuse in the render decoder, a JFIF APP0
//! must be the first JPEG segment, and PNM header numbers
//! are canonical decimal (no leading zeros, whitespace after
//! the magic). The audit-side proof30 fixes stand (leading
//! zeros and a comment after the PNM magic audit clean, not
//! unknown-format / bad-header), so those shapes now audit
//! clean but refuse to decode; flagged as a chief-call.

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
            "{name}: clean control must decode: {:?}",
            crate::decode_still(data).err()
        );
    }

    // ------------------------------------------------ seeded: PNM
    #[test]
    fn pnm_raster_lies_refused() {
        assert_decodes("ppm clean", b"P6\n1 1\n255\n\xff\x00\x00");
        assert_decodes("pgm 16-bit clean", b"P5\n1 1\n65535\n\x80\x00");
        assert_decodes("p3 comment clean", b"P3\n1 1\n255\n255 #c\n0 0");
        assert_decodes("p2 trailing comment clean", b"P2\n1 1\n255\n7\n# done\n");
        // Trailing payload after the raster / sample list.
        assert_refused("ppm trailing", b"P6\n1 1\n255\n\xff\x00\x00JUNKJUNK");
        assert_refused("pgm trailing", b"P5\n1 1\n255\n\x80JUNK");
        assert_refused("pgm 16-bit trailing", b"P5\n1 1\n65535\n\x80\x00X");
        assert_refused("p3 trailing sample", b"P3\n1 1\n255\n255 0 0 99");
        assert_refused("p2 trailing junk", b"P2\n1 1\n255\n7 junk");
        // Samples over maxval render clamped/shifted, not refused.
        assert_refused("ppm over maxval", b"P6\n1 1\n100\n\xff\x00\x00");
        assert_refused(
            "ppm 2-byte over maxval",
            b"P6\n1 1\n256\n\x01\x01\x00\x00\x00\x00",
        );
        assert_refused("p3 over maxval", b"P3\n1 1\n15\n15 0 16");
        // CRLF is two separator bytes: the render decoder
        // eats one and shifts every sample by one byte.
        assert_refused("ppm crlf separator", b"P6\r\n1 1\r\n255\r\n\xff\x00\x00");
        // A comment where the single whitespace separator
        // belongs shifts the raster the same way.
        assert_refused("ppm comment separator", b"P6\n1 1\n255 #c\n\xff\x00\x00");
        assert_refused("ppm extra blank line", b"P6\n1 1\n255\n\n\xff\x00\x00");
    }

    #[test]
    fn pnm_audit_false_errors() {
        // Leading zeros are legal decimal tokens; the audit
        // token cap rejected the width outright. Main's
        // canonical render parser (proof42) refuses leading
        // zeros, so this audits clean but does not decode.
        let zeros = b"P6\n00000000001 1\n255\n\xff\x00\x00";
        assert!(
            crate::decode_still(zeros).is_err(),
            "ppm leading zeros: canonical render must refuse"
        );
        assert!(
            !crate::hostile::audit_image(zeros).has_errors(),
            "leading-zero width must audit clean: {}",
            crate::hostile::audit_image(zeros).summary()
        );
        // A comment directly after the magic: audit_pnm
        // accepts it, but audit_image dispatch demanded
        // whitespace and reported unknown-format. Main's
        // render parser likewise demands whitespace after
        // the magic, so this audits clean but does not decode.
        let comment = b"P6# c\n1 1\n255\n\xff\x00\x00";
        assert!(
            crate::decode_still(comment).is_err(),
            "ppm comment after magic: canonical render must refuse"
        );
        assert!(
            !crate::hostile::audit_image(comment).has_errors(),
            "comment-after-magic must audit clean: {}",
            crate::hostile::audit_image(comment).summary()
        );
        // Overflow tokens stay errors, leading zeros or not.
        assert_audit_error(
            "ppm huge width token",
            b"P6\n99999999999999999999 1\n255\n\x00\x00\x00",
        );
    }

    // ------------------------------------------------ seeded: GIF trailer
    #[test]
    fn gif_missing_trailer_refused() {
        let gif: Vec<u8> = vec![
            b'G', b'I', b'F', b'8', b'9', b'a', 1, 0, 1, 0, 0x80, 0, 0, 0, 0, 0, 255, 255, 255,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B,
        ];
        assert_decodes("gif clean", &gif);
        assert_refused("gif no trailer", &gif[..gif.len() - 1]);
    }

    // ------------------------------------------------ seeded: BMP header lies
    fn bmp24(size_field: u32, reserved: [u8; 4], img_size: u32) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(b"BM");
        d.extend(size_field.to_le_bytes());
        d.extend(reserved);
        d.extend(54u32.to_le_bytes());
        d.extend(40u32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1u16.to_le_bytes());
        d.extend(24u16.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        d.extend(img_size.to_le_bytes());
        d.resize(54, 0);
        d.extend([0u8, 0, 255, 0]);
        d
    }

    #[test]
    fn bmp_header_size_lies_refused() {
        assert_decodes("bmp clean", &bmp24(58, [0; 4], 4));
        // bfSize 0 and biSizeImage 0 are the legal
        // "unspecified" forms for uncompressed BMP.
        assert_decodes("bmp size fields zero", &bmp24(0, [0; 4], 0));
        assert_refused("bmp bfSize too small", &bmp24(10, [0; 4], 4));
        assert_refused("bmp bfSize too large", &bmp24(99999, [0; 4], 4));
        assert_refused("bmp reserved nonzero", &bmp24(58, [1, 0, 0, 0], 4));
        assert_refused("bmp biSizeImage lie", &bmp24(58, [0; 4], 999));
    }

    // ------------------------------------------------ seeded: PNG IEND
    #[test]
    fn png_missing_iend_refused() {
        let png = crate::hostile::seed_png(2, 2, false);
        assert_decodes("png clean", &png);
        assert_refused("png no iend", &png[..png.len() - 12]);
        let mut partial = png[..png.len() - 12].to_vec();
        partial.extend([0u8; 5]);
        assert_refused("png partial chunk after idat", &partial);
        // Bytes after IEND: audit warning only, but main's
        // canonical render decoder (proof42) refuses trailing
        // data, superseding the original proof30 tolerance.
        let mut trailing = png.clone();
        trailing.extend(b"JUNKJUNK");
        assert!(
            crate::decode_still(&trailing).is_err(),
            "png trailing after iend: canonical render must refuse"
        );
    }

    // ------------------------------------------------ seeded: JPEG EOI
    #[test]
    fn jpeg_missing_eoi_refused() {
        // Clean control is the plain encoder output (JFIF
        // APP0 first): seed_jpeg_with_exif puts EXIF APP1
        // before APP0, which main's canonical render decoder
        // (proof91) refuses outright.
        let jpg = crate::encode_jpeg(&crate::synthetic_photo(3, 16, 12), 85);
        assert_decodes("jpeg clean", &jpg);
        assert_refused("jpeg no eoi", &jpg[..jpg.len() - 2]);
        let mut lone_ff = jpg[..jpg.len() - 2].to_vec();
        lone_ff.push(0xFF);
        assert_refused("jpeg lone ff at end", &lone_ff);
        // Bytes after EOI: audit warning only, but main's
        // canonical render decoder refuses garbage after EOI,
        // superseding the original proof30 tolerance.
        let mut trailing = jpg.clone();
        trailing.extend(b"JUNKJUNK");
        assert!(
            crate::decode_still(&trailing).is_err(),
            "jpeg trailing after eoi: canonical render must refuse"
        );
    }

    // ------------------------------------------------ seeded: WebP RIFF accounting
    #[test]
    fn webp_riff_accounting_refused() {
        let webp = crate::hostile::seed_webp_container();
        assert_decodes("webp clean", &webp);
        // RIFF size 0 is the streaming-writer placeholder
        // every other surface accepts (proof27).
        let mut riff0 = webp.clone();
        riff0[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_decodes("webp riff size zero", &riff0);
        let mut trailing = webp.clone();
        trailing.extend(b"JUNK");
        assert_refused("webp trailing bytes", &trailing);
        let mut trailing_zero = webp.clone();
        trailing_zero.push(0);
        assert_refused("webp one trailing zero", &trailing_zero);
        for (name, delta) in [("webp riff size +4", 4i64), ("webp riff size -4", -4)] {
            let mut w = webp.clone();
            let cur = u32::from_le_bytes(w[4..8].try_into().unwrap()) as i64;
            w[4..8].copy_from_slice(&((cur + delta) as u32).to_le_bytes());
            assert_refused(name, &w);
        }
        // RIFF size extended to cover a partial zero chunk:
        // the chunk walk no longer tiles the file.
        let mut partial = webp.clone();
        partial.extend([0u8; 4]);
        let riff = u32::from_le_bytes(partial[4..8].try_into().unwrap()) + 4;
        partial[4..8].copy_from_slice(&riff.to_le_bytes());
        assert_refused("webp partial trailing chunk", &partial);
    }
}
