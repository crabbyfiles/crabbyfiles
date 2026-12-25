//! Proof/depth round 31: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from proof30:
//! the animation preflight and the audit refuse GIF
//! extension/GCE/loop/header lies and BMP padding/palette/
//! gap/header-claim lies, but the render still decoder
//! claimed them as clean stills.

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

    // ------------------------------------------------ GIF fixtures
    // 1x1 GIF89a, 2-entry GCT, one image, trailer. The image
    // descriptor starts at 19, the trailer is the last byte.
    fn gif_base() -> Vec<u8> {
        vec![
            b'G', b'I', b'F', b'8', b'9', b'a', 1, 0, 1, 0, 0x80, 0, 0, 0, 0, 0, 255, 255, 255,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B,
        ]
    }
    fn gif_before_image(block: &[u8]) -> Vec<u8> {
        let base = gif_base();
        let mut d = base[..19].to_vec();
        d.extend(block);
        d.extend(&base[19..]);
        d
    }
    fn gif_after_image(block: &[u8]) -> Vec<u8> {
        let base = gif_base();
        let mut d = base[..base.len() - 1].to_vec();
        d.extend(block);
        d.push(0x3B);
        d
    }
    fn gce(packed: u8, trans_index: u8) -> Vec<u8> {
        vec![0x21, 0xF9, 4, packed, 0, 0, trans_index, 0]
    }
    fn netscape(id_byte: u8) -> Vec<u8> {
        let mut d = vec![0x21, 0xFF, 11];
        d.extend(b"NETSCAPE2.0");
        d.extend([3, id_byte, 0, 0, 0]);
        d
    }

    #[test]
    fn gif_extension_lies_refused() {
        assert_decodes("gif clean", &gif_base());
        // Comment extension is a defined, inert block.
        assert_decodes(
            "gif comment clean",
            &gif_before_image(&[0x21, 0xFE, 2, b'h', b'i', 0]),
        );
        assert_refused(
            "gif unknown extension",
            &gif_before_image(&[0x21, 0x99, 1, b'A', 0]),
        );
        assert_refused(
            "gif bad app extension size",
            &gif_before_image(&[0x21, 0xFF, 5, 1, 2, 3, 4, 5, 0]),
        );
        assert_refused(
            "gif bad plaintext size",
            &gif_before_image(&[0x21, 0x01, 5, 1, 2, 3, 4, 5, 0]),
        );
        // Plain-text grid wider than the logical screen.
        let mut grid = vec![0x21, 0x01, 12, 0, 0, 0, 0, 5, 0, 1, 0, 1, 1, 0, 1];
        grid.extend([1, b'A', 0]);
        assert_refused(
            "gif plaintext grid outside screen",
            &gif_before_image(&grid),
        );
        // Plain-text fg naming no GCT entry.
        let mut grid = vec![0x21, 0x01, 12, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 7, 1];
        grid.extend([1, b'A', 0]);
        assert_refused("gif plaintext fg outside gct", &gif_before_image(&grid));
    }

    #[test]
    fn gif_gce_lies_refused() {
        assert_decodes("gif gce disposal 2 clean", &gif_before_image(&gce(0x08, 0)));
        assert_decodes(
            "gif gce transparency clean",
            &gif_before_image(&gce(0x01, 1)),
        );
        assert_refused("gif bad disposal", &gif_before_image(&gce(0x1C, 0)));
        assert_refused("gif gce reserved bits", &gif_before_image(&gce(0xE0, 0)));
        assert_refused(
            "gif gce index without flag",
            &gif_before_image(&gce(0x00, 1)),
        );
        assert_refused(
            "gif transparent index outside table",
            &gif_before_image(&gce(0x01, 5)),
        );
        let mut dup = gce(0x08, 0);
        dup.extend(gce(0x08, 0));
        assert_refused("gif duplicate gce", &gif_before_image(&dup));
        assert_refused("gif dangling gce", &gif_after_image(&gce(0x08, 0)));
        assert_refused(
            "gif bad gce size",
            &gif_before_image(&[0x21, 0xF9, 3, 0, 0, 0, 0]),
        );
        assert_refused(
            "gif gce extra sub-blocks",
            &gif_before_image(&[0x21, 0xF9, 4, 0x08, 0, 0, 0, 1, b'X', 0]),
        );
    }

    #[test]
    fn gif_loop_extension_lies_refused() {
        assert_decodes("gif netscape clean", &gif_before_image(&netscape(1)));
        assert_refused("gif netscape bad id byte", &gif_before_image(&netscape(9)));
        let mut dup = netscape(1);
        dup.extend(netscape(1));
        assert_refused("gif duplicate netscape", &gif_before_image(&dup));
        assert_refused("gif netscape after frame", &gif_after_image(&netscape(1)));
    }

    #[test]
    fn gif_87a_extensions_refused() {
        let mut plain = gif_base();
        plain[3..6].copy_from_slice(b"87a");
        assert_decodes("gif87a plain clean", &plain);
        let mut comment = gif_before_image(&[0x21, 0xFE, 2, b'h', b'i', 0]);
        comment[3..6].copy_from_slice(b"87a");
        assert_refused("gif87a comment extension", &comment);
        let mut with_gce = gif_before_image(&gce(0x08, 0));
        with_gce[3..6].copy_from_slice(b"87a");
        assert_refused("gif87a gce", &with_gce);
    }

    #[test]
    fn gif_header_descriptor_lies_refused() {
        let mut bg = gif_base();
        bg[11] = 5; // background index past the 2-entry GCT
        assert_refused("gif background outside gct", &bg);
        let mut desc_reserved = gif_base();
        desc_reserved[28] = 0x18; // image descriptor reserved bits
        assert_refused("gif descriptor reserved bits", &desc_reserved);
        let mut lct_size = gif_base();
        lct_size[28] = 0x07; // LCT size bits, no LCT
        assert_refused("gif lct size without lct", &lct_size);
        let mut lct_sort = gif_base();
        lct_sort[28] = 0x20; // sort flag, no LCT
        assert_refused("gif sort without lct", &lct_sort);
        // No colour table at all: packed 0, no GCT bytes.
        let base = gif_base();
        let mut no_table = base[..10].to_vec();
        no_table.extend([0, 0, 0]);
        no_table.extend(&base[19..]);
        assert_refused("gif no colour table", &no_table);
        // GCT size bits with no GCT; image carries an LCT.
        let mut size_no_gct = base[..10].to_vec();
        size_no_gct.extend([0x01, 0, 0]);
        let mut img = base[19..].to_vec();
        img[9] = 0x80; // LCT present, 2 entries
        size_no_gct.extend(&img[..10]);
        size_no_gct.extend([0, 0, 0, 255, 255, 255]);
        size_no_gct.extend(&img[10..]);
        assert_refused("gif gct size without gct", &size_no_gct);
        // Background index with no GCT (image has an LCT).
        let mut bg_no_gct = size_no_gct.clone();
        bg_no_gct[10] = 0;
        bg_no_gct[11] = 1;
        assert_refused("gif background without gct", &bg_no_gct);
        // Unknown block introducer before the trailer.
        assert_refused("gif unknown block", &gif_after_image(&[0x77]));
        // No image descriptor at all.
        let mut no_images = gif_base()[..19].to_vec();
        no_images.push(0x3B);
        assert_refused("gif no images", &no_images);
    }

    #[test]
    fn gif_lzw_lies_refused() {
        let mut bad_min = gif_base();
        bad_min[29] = 9; // LZW minimum code size
        assert_refused("gif bad lzw min code", &bad_min);
        let mut empty = gif_base();
        empty[30] = 0; // empty image data sub-block
        assert_refused("gif empty image data", &empty);
        // Extra zero byte inside the image-data sub-block,
        // past the LZW EOI code.
        let base = gif_base();
        let mut extra = base[..30].to_vec();
        extra.extend([3, 0x44, 0x01, 0x00, 0, 0x3B]);
        assert_refused("gif lzw trailing byte after eoi", &extra);
    }

    // ------------------------------------------------ BMP fixtures
    fn bmp24() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(b"BM");
        d.extend(58u32.to_le_bytes());
        d.extend([0u8; 4]);
        d.extend(54u32.to_le_bytes());
        d.extend(40u32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1u16.to_le_bytes());
        d.extend(24u16.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        d.extend(4u32.to_le_bytes());
        d.resize(54, 0);
        d.extend([0u8, 0, 255, 0]);
        d
    }
    // 8bpp 1x1, 2-entry palette (colors_used=2).
    fn bmp8() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(b"BM");
        d.extend(66u32.to_le_bytes());
        d.extend([0u8; 4]);
        d.extend(62u32.to_le_bytes());
        d.extend(40u32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1i32.to_le_bytes());
        d.extend(1u16.to_le_bytes());
        d.extend(8u16.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        d.extend(4u32.to_le_bytes());
        d.extend(0u32.to_le_bytes()); // ppm x
        d.extend(0u32.to_le_bytes()); // ppm y
        d.extend(2u32.to_le_bytes()); // colors_used
        d.extend(0u32.to_le_bytes()); // clr_important
        d.extend([0u8, 0, 0, 0]); // palette 0
        d.extend([255u8, 255, 255, 0]); // palette 1
        d.extend([1u8, 0, 0, 0]); // pixel + padding
        d
    }

    #[test]
    fn bmp_padding_palette_lies_refused() {
        assert_decodes("bmp24 clean", &bmp24());
        assert_decodes("bmp8 clean", &bmp8());
        let mut row_pad = bmp24();
        row_pad[57] = 0xFF; // row padding byte
        assert_refused("bmp row padding nonzero", &row_pad);
        let mut pal_reserved = bmp8();
        pal_reserved[57] = 0xFF; // palette entry 0 reserved byte
        assert_refused("bmp palette reserved nonzero", &pal_reserved);
        let mut index_oor = bmp8();
        index_oor[62] = 5; // pixel index past the 2-entry palette
        assert_refused("bmp palette index out of range", &index_oor);
        let mut pad8 = bmp8();
        pad8[63] = 0xFF; // 8bpp row padding
        assert_refused("bmp8 row padding nonzero", &pad8);
    }

    #[test]
    fn bmp_gap_overlap_refused() {
        // Unaccounted gap between header and pixel array.
        let base = bmp24();
        let mut gap = base[..54].to_vec();
        gap.extend([9u8; 4]);
        gap.extend(&base[54..]);
        gap[2..6].copy_from_slice(&62u32.to_le_bytes());
        gap[10..14].copy_from_slice(&58u32.to_le_bytes());
        assert_refused("bmp pixel array gap", &gap);
        // Pixel array offset back into the header.
        let mut overlap = bmp24();
        overlap[10..14].copy_from_slice(&20u32.to_le_bytes());
        assert_refused("bmp pixel array overlaps header", &overlap);
    }

    #[test]
    fn bmp_header_claim_lies_refused() {
        let mut top_down = bmp24();
        top_down[22..26].copy_from_slice(&(-1i32).to_le_bytes());
        assert_decodes("bmp top-down clean", &top_down);
        let mut planes = bmp24();
        planes[26..28].copy_from_slice(&2u16.to_le_bytes());
        assert_refused("bmp planes 2", &planes);
        let mut colors = bmp24();
        colors[46..50].copy_from_slice(&5u32.to_le_bytes());
        assert_refused("bmp colors_used at 24bpp", &colors);
        let mut important = bmp8();
        important[50..54].copy_from_slice(&3u32.to_le_bytes());
        assert_refused("bmp clr_important past palette", &important);
        let mut ppm = bmp24();
        ppm[38..42].copy_from_slice(&(-1i32).to_le_bytes());
        assert_refused("bmp negative ppm", &ppm);
        let mut neg_width = bmp24();
        neg_width[18..22].copy_from_slice(&(-1i32).to_le_bytes());
        assert_refused("bmp negative width", &neg_width);
    }

    #[test]
    fn bmp_v2_v5_claim_lies_refused() {
        // BITMAPV2 (dib 52) with a nonzero mask under BI_RGB.
        let mut v2 = Vec::new();
        v2.extend(b"BM");
        v2.extend(70u32.to_le_bytes());
        v2.extend([0u8; 4]);
        v2.extend(66u32.to_le_bytes());
        v2.extend(52u32.to_le_bytes());
        v2.extend(1i32.to_le_bytes());
        v2.extend(1i32.to_le_bytes());
        v2.extend(1u16.to_le_bytes());
        v2.extend(24u16.to_le_bytes());
        v2.extend(0u32.to_le_bytes());
        v2.extend(4u32.to_le_bytes());
        v2.resize(66, 0);
        v2.extend([0u8, 0, 255, 0]);
        assert_decodes("bmp v2 clean", &v2);
        let mut masks = v2.clone();
        masks[54..58].copy_from_slice(&0x00FF0000u32.to_le_bytes());
        assert_refused("bmp v2 masks under bi_rgb", &masks);

        // BITMAPV5 (dib 124), sRGB CSType, no profile.
        let mut v5 = Vec::new();
        v5.extend(b"BM");
        v5.extend(142u32.to_le_bytes());
        v5.extend([0u8; 4]);
        v5.extend(138u32.to_le_bytes());
        v5.extend(124u32.to_le_bytes());
        v5.extend(1i32.to_le_bytes());
        v5.extend(1i32.to_le_bytes());
        v5.extend(1u16.to_le_bytes());
        v5.extend(24u16.to_le_bytes());
        v5.extend(0u32.to_le_bytes());
        v5.extend(4u32.to_le_bytes());
        v5.resize(138, 0);
        v5[70..74].copy_from_slice(b"sRGB");
        v5.extend([0u8, 0, 255, 0]);
        assert_decodes("bmp v5 srgb clean", &v5);
        let mut bad_cstype = v5.clone();
        bad_cstype[70..74].copy_from_slice(b"XXXX");
        assert_refused("bmp v5 bad cstype", &bad_cstype);
        let mut bad_intent = v5.clone();
        bad_intent[122..126].copy_from_slice(&3u32.to_le_bytes());
        assert_refused("bmp v5 bad intent", &bad_intent);
        let mut reserved = v5.clone();
        reserved[134..138].copy_from_slice(&1u32.to_le_bytes());
        assert_refused("bmp v5 reserved nonzero", &reserved);
        let mut gamma = v5.clone();
        gamma[110..114].copy_from_slice(&(-1i32).to_le_bytes());
        assert_refused("bmp v5 negative gamma", &gamma);
        let mut profile_unexpected = v5.clone();
        profile_unexpected[130..134].copy_from_slice(&4u32.to_le_bytes());
        assert_refused("bmp v5 profile under srgb", &profile_unexpected);
    }
}
