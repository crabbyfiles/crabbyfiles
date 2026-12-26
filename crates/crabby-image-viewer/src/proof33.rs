//! Proof/depth round 33: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from
//! proof32 (SVG joined PNM/GIF/BMP under the audit):
//! PNG is the first metadata-payload format to join.
//! Its critical-chunk, colour-description, palette /
//! transparency, IDAT-exactness and APNG-structure
//! audit errors all rendered as clean stills -- a
//! second IHDR, an unknown critical chunk, a zero or
//! duplicated gAMA, tRNS after IDAT, IDAT separated
//! by a text chunk, an acTL after IDAT. The metadata
//! payload itself stays exempt, as it must: bad or
//! duplicated tIME/pHYs/text/eXIf/XMP/sPLT chunks,
//! and the whole ICC family (bad, duplicated or
//! late iCCP, iCCP beside sRGB/cICP -- shapes real
//! encoders produce), keep decoding while the audit
//! names them, so IRB/ICC handling is not regressed.
//! Trailing bytes after IEND and a nonempty IEND are
//! refused by main's canonical render decoder, which
//! superseded the original proof30 tolerance.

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

    fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }
    fn ihdr(w: u32, h: u32, bd: u8, ct: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([bd, ct, 0, 0, 0]);
        chunk(b"IHDR", &body)
    }
    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01, 0x01];
        out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16 | a).to_be_bytes()));
        out
    }
    fn png(before: Vec<Vec<u8>>, after: Vec<Vec<u8>>) -> Vec<u8> {
        png_ct(6, before, after)
    }
    fn png_ct(ct: u8, before: Vec<Vec<u8>>, after: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(ihdr(1, 1, 8, ct));
        for c in before {
            out.extend(c);
        }
        let raw: &[u8] = match ct {
            2 => &[0, 255, 0, 0],
            3 => &[0, 0],
            0 => &[0, 128],
            _ => &[0, 255, 0, 0, 255],
        };
        out.extend(chunk(b"IDAT", &stored_zlib(raw)));
        for c in after {
            out.extend(c);
        }
        out.extend(chunk(b"IEND", b""));
        out
    }

    #[test]
    fn png_critical_chunk_structure_refused() {
        assert_clean("png clean", &png(vec![], vec![]));
        // Unknown ancillary chunks are skippable by spec.
        assert_clean(
            "png unknown ancillary",
            &png(vec![chunk(b"abCD", b"xy")], vec![]),
        );
        // Main's canonical render decoder refuses trailing
        // bytes and a nonempty IEND, superseding the
        // original proof30 tolerance (audit stays warning
        // parity for trailing bytes).
        let mut trailing = png(vec![], vec![]);
        trailing.extend(b"trailing");
        assert!(
            crate::decode_still(&trailing).is_err(),
            "png trailing after iend: canonical render must refuse"
        );
        let mut nonempty = png(vec![], vec![]);
        nonempty.truncate(nonempty.len() - 12);
        nonempty.extend(chunk(b"IEND", b"junk"));
        assert!(
            crate::decode_still(&nonempty).is_err(),
            "png nonempty iend: canonical render must refuse"
        );

        assert_refused("png duplicate ihdr", &png(vec![ihdr(1, 1, 8, 6)], vec![]));
        assert_refused(
            "png unknown critical",
            &png(vec![chunk(b"ABCD", b"xy")], vec![]),
        );
        assert_refused(
            "png bad chunk type",
            &png(vec![chunk(b"ab1D", b"xy")], vec![]),
        );
        assert_refused(
            "png reserved-bit chunk type",
            &png(vec![chunk(b"aBcD", b"xy")], vec![]),
        );
        let mut not_first = vec![137, 80, 78, 71, 13, 10, 26, 10];
        not_first.extend(chunk(b"tEXt", b"k\0v"));
        not_first.extend(ihdr(1, 1, 8, 6));
        not_first.extend(chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        not_first.extend(chunk(b"IEND", b""));
        assert_refused("png ihdr not first", &not_first);
    }

    #[test]
    fn png_colour_description_refused_icc_exempt() {
        // ICC family stays exempt (real encoders emit
        // iCCP beside sRGB; the colour reader owns the
        // verdict), as do the colour conflicts.
        assert_exempt(
            "png bad iccp",
            &png(vec![chunk(b"iCCP", b"name\0\0garbagegarbage")], vec![]),
        );
        assert_exempt(
            "png iccp after idat",
            &png(vec![], vec![chunk(b"iCCP", b"name\0\0garbage")]),
        );
        assert_exempt(
            "png duplicate iccp",
            &png(
                vec![chunk(b"iCCP", b"a\0\0junk"), chunk(b"iCCP", b"b\0\0junk")],
                vec![],
            ),
        );
        assert_exempt(
            "png iccp beside srgb",
            &png(
                vec![chunk(b"sRGB", &[0]), chunk(b"iCCP", b"a\0\0junk")],
                vec![],
            ),
        );
        assert_exempt(
            "png cicp beside srgb",
            &png(
                vec![chunk(b"cICP", &[9, 13, 0, 1]), chunk(b"sRGB", &[0])],
                vec![],
            ),
        );

        assert_refused(
            "png gama short",
            &png(vec![chunk(b"gAMA", &[0, 1, 2])], vec![]),
        );
        assert_refused(
            "png gama zero",
            &png(vec![chunk(b"gAMA", &0u32.to_be_bytes())], vec![]),
        );
        assert_refused(
            "png duplicate gama",
            &png(
                vec![
                    chunk(b"gAMA", &45455u32.to_be_bytes()),
                    chunk(b"gAMA", &100000u32.to_be_bytes()),
                ],
                vec![],
            ),
        );
        assert_refused(
            "png gama after idat",
            &png(vec![], vec![chunk(b"gAMA", &45455u32.to_be_bytes())]),
        );
        assert_refused(
            "png srgb bad intent",
            &png(vec![chunk(b"sRGB", &[9])], vec![]),
        );
        assert_refused(
            "png duplicate srgb",
            &png(vec![chunk(b"sRGB", &[0]), chunk(b"sRGB", &[1])], vec![]),
        );
        assert_refused(
            "png srgb after idat",
            &png(vec![], vec![chunk(b"sRGB", &[0])]),
        );
        assert_refused(
            "png chrm short",
            &png(vec![chunk(b"cHRM", &[0; 10])], vec![]),
        );
        assert_refused(
            "png chrm zero chromaticities",
            &png(vec![chunk(b"cHRM", &[0; 32])], vec![]),
        );
        assert_refused(
            "png cicp bad primaries",
            &png(vec![chunk(b"cICP", &[3, 13, 0, 1])], vec![]),
        );
        assert_refused(
            "png duplicate cicp",
            &png(
                vec![
                    chunk(b"cICP", &[9, 13, 0, 1]),
                    chunk(b"cICP", &[9, 13, 0, 1]),
                ],
                vec![],
            ),
        );
    }

    #[test]
    fn png_palette_transparency_refused() {
        // A suggested PLTE beside RGBA is legal.
        assert_clean(
            "png suggested plte rgba",
            &png(vec![chunk(b"PLTE", &[255, 0, 0])], vec![]),
        );
        assert_refused(
            "png plte after idat",
            &png_ct(
                3,
                vec![chunk(b"PLTE", &[255, 0, 0])],
                vec![chunk(b"PLTE", &[0, 255, 0])],
            ),
        );
        assert_refused(
            "png duplicate plte",
            &png_ct(
                3,
                vec![chunk(b"PLTE", &[255, 0, 0]), chunk(b"PLTE", &[0, 255, 0])],
                vec![],
            ),
        );
        assert_refused(
            "png plte grayscale",
            &png_ct(0, vec![chunk(b"PLTE", &[255, 0, 0])], vec![]),
        );
        let mut too_many = vec![137, 80, 78, 71, 13, 10, 26, 10];
        too_many.extend(ihdr(1, 1, 1, 3));
        too_many.extend(chunk(b"PLTE", &[255, 0, 0, 0, 255, 0, 0, 0, 255]));
        too_many.extend(chunk(b"IDAT", &stored_zlib(&[0, 0])));
        too_many.extend(chunk(b"IEND", b""));
        assert_refused("png plte too many entries", &too_many);
        assert_refused(
            "png trns forbidden rgba",
            &png(vec![chunk(b"tRNS", &[0, 0])], vec![]),
        );
        assert_refused(
            "png trns after idat",
            &png_ct(2, vec![], vec![chunk(b"tRNS", &[0, 255, 0, 0, 0, 0])]),
        );
        assert_refused(
            "png trns before plte",
            &png_ct(
                3,
                vec![chunk(b"tRNS", &[128]), chunk(b"PLTE", &[255, 0, 0])],
                vec![],
            ),
        );
        assert_refused(
            "png duplicate trns",
            &png_ct(
                2,
                vec![
                    chunk(b"tRNS", &[0, 1, 0, 2, 0, 3]),
                    chunk(b"tRNS", &[0, 1, 0, 2, 0, 3]),
                ],
                vec![],
            ),
        );
        assert_refused(
            "png bkgd bad length",
            &png(vec![chunk(b"bKGD", &[0, 1])], vec![]),
        );
        assert_refused(
            "png bkgd after idat",
            &png(vec![], vec![chunk(b"bKGD", &[0, 255, 0, 0, 0, 0])]),
        );
        assert_refused(
            "png bkgd before plte",
            &png_ct(
                3,
                vec![chunk(b"bKGD", &[0]), chunk(b"PLTE", &[255, 0, 0])],
                vec![],
            ),
        );
        assert_refused(
            "png hist without plte",
            &png(vec![chunk(b"hIST", &[0, 1])], vec![]),
        );
        assert_refused(
            "png sbit past depth",
            &png(vec![chunk(b"sBIT", &[9, 9, 9, 9])], vec![]),
        );
        assert_refused(
            "png sbit after idat",
            &png(vec![], vec![chunk(b"sBIT", &[8, 8, 8, 8])]),
        );
    }

    #[test]
    fn png_idat_exactness_refused() {
        // An empty IDAT beside a real one is legal.
        let mut empty = vec![137, 80, 78, 71, 13, 10, 26, 10];
        empty.extend(ihdr(1, 1, 8, 6));
        empty.extend(chunk(b"IDAT", b""));
        empty.extend(chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        empty.extend(chunk(b"IEND", b""));
        assert_clean("png empty idat plus idat", &empty);

        let mut split = vec![137, 80, 78, 71, 13, 10, 26, 10];
        split.extend(ihdr(1, 1, 8, 6));
        let z = stored_zlib(&[0, 255, 0, 0, 255]);
        split.extend(chunk(b"IDAT", &z[..5]));
        split.extend(chunk(b"tEXt", b"k\0v"));
        split.extend(chunk(b"IDAT", &z[5..]));
        split.extend(chunk(b"IEND", b""));
        assert_refused("png idat not consecutive", &split);

        let mut junk = vec![137, 80, 78, 71, 13, 10, 26, 10];
        junk.extend(ihdr(1, 1, 8, 6));
        let mut z = stored_zlib(&[0, 255, 0, 0, 255]);
        z.extend(b"junkjunk");
        junk.extend(chunk(b"IDAT", &z));
        junk.extend(chunk(b"IEND", b""));
        assert_refused("png idat trailing zlib junk", &junk);
    }

    #[test]
    fn png_apng_structure_refused_in_still() {
        // A valid one-frame APNG still decodes.
        let mut fctl = vec![0u8; 26];
        fctl[4..8].copy_from_slice(&1u32.to_be_bytes());
        fctl[8..12].copy_from_slice(&1u32.to_be_bytes());
        fctl[20..22].copy_from_slice(&1u16.to_be_bytes());
        fctl[22..24].copy_from_slice(&30u16.to_be_bytes());
        assert_clean(
            "png valid apng",
            &png(
                vec![
                    chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
                    chunk(b"fcTL", &fctl),
                ],
                vec![],
            ),
        );
        assert_refused(
            "png actl after idat",
            &png(vec![], vec![chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0])]),
        );
        assert_refused(
            "png fctl without actl",
            &png(vec![chunk(b"fcTL", &[0; 26])], vec![]),
        );
        assert_refused(
            "png duplicate actl",
            &png(
                vec![
                    chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
                    chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
                ],
                vec![],
            ),
        );
        assert_refused(
            "png actl zero frames",
            &png(vec![chunk(b"acTL", &[0, 0, 0, 0, 0, 0, 0, 0])], vec![]),
        );
        assert_refused(
            "png orphan fdat",
            &png(vec![], vec![chunk(b"fdAT", &[0, 0, 0, 1, 120, 156])]),
        );
    }

    #[test]
    fn png_metadata_payload_exempt() {
        // Metadata payload errors keep decoding; the
        // audit (and the metadata readers) name them.
        // The refused fixture at the end is what makes
        // this test fail pre-fix.
        assert_exempt(
            "png bad time",
            &png(
                vec![chunk(b"tIME", &[0x07, 0xe8, 13, 40, 25, 61, 61])],
                vec![],
            ),
        );
        assert_exempt(
            "png duplicate time",
            &png(
                vec![
                    chunk(b"tIME", &[0x07, 0xe8, 1, 1, 0, 0, 0]),
                    chunk(b"tIME", &[0x07, 0xe8, 1, 2, 0, 0, 0]),
                ],
                vec![],
            ),
        );
        assert_exempt(
            "png phys bad unit",
            &png(
                vec![chunk(b"pHYs", &[0, 0, 0x0e, 0xc2, 0, 0, 0x0e, 0xc2, 9])],
                vec![],
            ),
        );
        assert_exempt(
            "png phys after idat",
            &png(
                vec![],
                vec![chunk(b"pHYs", &[0, 0, 0x0e, 0xc2, 0, 0, 0x0e, 0xc2, 1])],
            ),
        );
        assert_exempt(
            "png text no nul",
            &png(vec![chunk(b"tEXt", b"keywordonly")], vec![]),
        );
        assert_exempt(
            "png ztxt bad zlib",
            &png(vec![chunk(b"zTXt", b"key\0\0notzlib")], vec![]),
        );
        assert_exempt(
            "png itxt bad flag",
            &png(vec![chunk(b"iTXt", b"key\0\x02en\0trans\0text")], vec![]),
        );
        assert_exempt(
            "png exif bad",
            &png(vec![chunk(b"eXIf", b"not tiff at all......")], vec![]),
        );
        assert_exempt(
            "png exif after idat",
            &png(vec![], vec![chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0")]),
        );
        assert_exempt(
            "png duplicate exif",
            &png(
                vec![
                    chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0"),
                    chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0"),
                ],
                vec![],
            ),
        );
        assert_exempt(
            "png xmp duplicate carrier",
            &png(
                vec![
                    chunk(
                        b"iTXt",
                        b"XML:com.adobe.xmp\0\0\0\0\0<x:xmpmeta></x:xmpmeta>",
                    ),
                    chunk(
                        b"iTXt",
                        b"XML:com.adobe.xmp\0\0\0\0\0<x:xmpmeta></x:xmpmeta>",
                    ),
                ],
                vec![],
            ),
        );
        assert_exempt(
            "png xmp bad packet",
            &png(
                vec![chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0not xml at all")],
                vec![],
            ),
        );
        assert_exempt(
            "png splt duplicate name",
            &png(
                vec![
                    chunk(b"sPLT", b"pal\0\x08\xff\x00\x00\xff\x00\x01"),
                    chunk(b"sPLT", b"pal\0\x08\x00\xff\x00\xff\x00\x01"),
                ],
                vec![],
            ),
        );
        assert_exempt(
            "png splt after idat",
            &png(
                vec![],
                vec![chunk(b"sPLT", b"pal\0\x08\xff\x00\x00\xff\x00\x01")],
            ),
        );
        assert_exempt(
            "png mdcv bad length",
            &png(vec![chunk(b"mDCv", &[0; 10])], vec![]),
        );
        assert_exempt(
            "png clli inverted",
            &png(vec![chunk(b"cLLI", &[0, 0, 0, 1, 0, 0, 0, 2])], vec![]),
        );
        assert_exempt(
            "png offs after idat",
            &png(vec![], vec![chunk(b"oFFs", &[0, 0, 0, 1, 0, 0, 0, 1, 0])]),
        );
        // Colour description is not metadata payload.
        assert_refused(
            "png gama after plte",
            &png_ct(
                3,
                vec![
                    chunk(b"PLTE", &[255, 0, 0]),
                    chunk(b"gAMA", &45455u32.to_be_bytes()),
                ],
                vec![],
            ),
        );
    }
}
