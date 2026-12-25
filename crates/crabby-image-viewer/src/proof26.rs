//! Proof/depth round 26: hostile / false-ready depth.

#[cfg(test)]
mod tests {
    // ------------------------------------------------ helpers
    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    fn jpeg_tail() -> Vec<Vec<u8>> {
        let mut dqt = vec![0u8];
        dqt.extend([16u8; 64]);
        let dht = |id: u8| {
            let mut b = vec![id, 1];
            b.extend([0u8; 15]);
            b.push(0);
            seg(0xC4, &b)
        };
        let mut sof = vec![8u8];
        sof.extend(8u16.to_be_bytes());
        sof.extend(8u16.to_be_bytes());
        sof.extend([1, 1, 0x11, 0]);
        let mut scan = seg(0xDA, &[1, 1, 0, 0, 63, 0]);
        scan.push(0x11);
        vec![seg(0xDB, &dqt), dht(0), dht(0x10), seg(0xC0, &sof), scan]
    }
    fn jpeg(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for p in parts {
            out.extend(p);
        }
        out.extend([0xFF, 0xD9]);
        out
    }
    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }
    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01, 0x01];
        out.extend((raw.len() as u16).to_le_bytes());
        out.extend((!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend(((b << 16) | a).to_be_bytes());
        out
    }
    fn ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([8, 2, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }
    fn packet(descriptions: &str) -> String {
        format!(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
             xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\
             {descriptions}</rdf:RDF></x:xmpmeta>"
        )
    }
    fn title_desc(title: &str) -> String {
        format!("<rdf:Description><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{title}</rdf:li></rdf:Alt></dc:title></rdf:Description>")
    }
    fn title_packet(title: &str) -> String {
        packet(&title_desc(title))
    }
    fn xmp_itxt(packet: &[u8]) -> Vec<u8> {
        let mut body = b"XML:com.adobe.xmp\0".to_vec();
        body.extend([0, 0, 0, 0]);
        body.extend_from_slice(packet);
        png_chunk(b"iTXt", &body)
    }
    fn png_wrap(chunks: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        for c in chunks {
            out.extend(c);
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }
    fn rgb_png(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = vec![ihdr(1, 1)];
        chunks.extend(extra);
        chunks.push(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        png_wrap(chunks)
    }
    fn webp_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend((body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }
    fn webp_wrap(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = Vec::new();
        for p in parts {
            chunks.extend(p);
        }
        let mut out = b"RIFF".to_vec();
        out.extend(((4 + chunks.len()) as u32).to_le_bytes());
        out.extend(b"WEBP");
        out.extend(chunks);
        out
    }
    fn vp8x(flags: u8, w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        body[4..7].copy_from_slice(&(w - 1).to_le_bytes()[..3]);
        body[7..10].copy_from_slice(&(h - 1).to_le_bytes()[..3]);
        webp_chunk(b"VP8X", &body)
    }
    fn vp8l(w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0x2F];
        let bits = (w - 1) | ((h - 1) << 14);
        body.extend(bits.to_le_bytes());
        webp_chunk(b"VP8L", &body)
    }
    fn webp_xmp() -> Vec<u8> {
        webp_chunk(b"XMP ", title_packet("T").as_bytes())
    }
    fn title_meta() -> crate::XmpMetadata {
        crate::XmpMetadata {
            title: Some("N".into()),
            ..Default::default()
        }
    }

    // ------------------------------------------------ seeded
    #[test]
    fn webp_canvas_mismatch_strip_embed_refuse() {
        // VP8X canvas 8x4 over a 4x4 VP8L: audit errors and
        // the reader gate voids XMP, but strip certified the
        // mismatch and embed wrote a packet that does not
        // read back (found by cross-check sweep, seed 0x26).
        let data = webp_wrap(vec![vp8x(0x04, 8, 4), vp8l(4, 4), webp_xmp()]);
        assert!(crate::hostile::audit_image(&data).has_errors());
        assert_eq!(crate::xmp_metadata(&data).title, None);
        assert!(crate::strip_metadata(&data, true).is_err(), "strip");
        assert!(crate::embed_xmp(&data, &title_meta()).is_err(), "embed");
        // Guard: matching canvas still strips/embeds/reads.
        let ok = webp_wrap(vec![vp8x(0x04, 4, 4), vp8l(4, 4), webp_xmp()]);
        assert!(crate::strip_metadata(&ok, true).is_ok());
        let (tagged, _) = crate::embed_xmp(&ok, &title_meta()).unwrap();
        assert_eq!(crate::xmp_metadata(&tagged).title.as_deref(), Some("N"));
    }

    #[test]
    fn png_duplicate_ihdr_reader_voids() {
        // Second IHDR (9x9) after the real 1x1: strip/embed/
        // audit refuse, the metadata reader claimed the title.
        let data = png_wrap(vec![
            ihdr(1, 1),
            ihdr(9, 9),
            xmp_itxt(title_packet("T").as_bytes()),
            png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])),
        ]);
        assert!(crate::hostile::audit_image(&data).has_errors());
        assert!(crate::strip_metadata(&data, true).is_err());
        assert_eq!(crate::xmp_metadata(&data).title, None);
        // Guard: single IHDR reads.
        let ok = rgb_png(vec![xmp_itxt(title_packet("T").as_bytes())]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn webp_reader_gate_flag_and_order_parity() {
        // Audit errors the reader gate ignored: ALPH beside
        // VP8L, VP8X reserved bytes/flag bits, EXIF/XMP
        // before the image chunk, and VP8X flags claiming
        // chunks that are absent (or vice versa). Every one
        // claimed the XMP title.
        let mut reserved = vp8x(0x04, 1, 1);
        reserved[9] = 0xFF;
        let exif = webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "alph-vp8l",
                webp_wrap(vec![
                    vp8x(0x14, 1, 1),
                    webp_chunk(b"ALPH", &[0, 0, 0, 0]),
                    vp8l(1, 1),
                    webp_xmp(),
                ]),
            ),
            (
                "vp8x-reserved-bytes",
                webp_wrap(vec![reserved, vp8l(1, 1), webp_xmp()]),
            ),
            (
                "vp8x-reserved-flags",
                webp_wrap(vec![vp8x(0x04 | 0x80, 1, 1), vp8l(1, 1), webp_xmp()]),
            ),
            (
                "xmp-before-image",
                webp_wrap(vec![vp8x(0x04, 1, 1), webp_xmp(), vp8l(1, 1)]),
            ),
            (
                "exif-before-image",
                webp_wrap(vec![vp8x(0x0C, 1, 1), exif, vp8l(1, 1), webp_xmp()]),
            ),
            (
                "anim-flag-no-anim",
                webp_wrap(vec![vp8x(0x06, 1, 1), vp8l(1, 1), webp_xmp()]),
            ),
            (
                "icc-flag-no-iccp",
                webp_wrap(vec![vp8x(0x24, 1, 1), vp8l(1, 1), webp_xmp()]),
            ),
            (
                "exif-flag-no-exif",
                webp_wrap(vec![vp8x(0x0C, 1, 1), vp8l(1, 1), webp_xmp()]),
            ),
            (
                "alpha-flag-no-alpha",
                webp_wrap(vec![vp8x(0x14, 1, 1), vp8l(1, 1), webp_xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert!(
                crate::hostile::audit_image(&data).has_errors(),
                "{name}: audit must error (fixture sanity)"
            );
            assert_eq!(crate::xmp_metadata(&data).title, None, "{name}");
        }
        // Guard: well-formed extended WebP still reads.
        let ok = webp_wrap(vec![vp8x(0x04, 1, 1), vp8l(1, 1), webp_xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn pfm_audit_no_panic_at_eof() {
        // Scale token ending exactly at EOF with zero
        // geometry: audit sliced past the end and panicked.
        for data in [
            &b"PF\n0 0\n-1.0"[..],
            b"Pf\n0 5\n1.0",
            b"PF\n5 0\n-1.0",
            b"PF\n0 0\n-1.0\n",
        ] {
            let report = crate::hostile::audit_pfm(data);
            assert!(report.has_errors(), "{data:?}");
            assert!(crate::decode_pfm(data).is_err(), "{data:?}");
        }
    }

    #[test]
    fn png_duplicate_xmp_carriers_audit_errors() {
        // Two XMP iTXt carriers: the reader voids the packet
        // as ambiguous, audit reported info only.
        let data = rgb_png(vec![
            xmp_itxt(title_packet("One").as_bytes()),
            xmp_itxt(title_packet("Two").as_bytes()),
        ]);
        assert_eq!(crate::xmp_metadata(&data).title, None);
        assert!(
            crate::hostile::audit_image(&data).has_errors(),
            "duplicate XMP carriers must audit as error: {}",
            crate::hostile::audit_image(&data).summary()
        );
        // Guard: one carrier audits without errors.
        let ok = rgb_png(vec![xmp_itxt(title_packet("One").as_bytes())]);
        assert!(!crate::hostile::audit_image(&ok).has_errors());
    }

    #[test]
    fn jpeg_xmp_extension_carrier_audit_errors() {
        // Main packet + extension APP1: the reader voids the
        // whole packet, audit saw no finding at all.
        let mut main_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        main_body.extend(title_packet("Main").as_bytes());
        let ext_packet = title_packet("Ext");
        let mut ext_body = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
        ext_body.extend(b"0123456789abcdef0123456789abcdef");
        ext_body.extend((ext_packet.len() as u32).to_be_bytes());
        ext_body.extend(0u32.to_be_bytes());
        ext_body.extend(ext_packet.as_bytes());
        let mut parts = vec![seg(0xE1, &main_body), seg(0xE1, &ext_body)];
        parts.extend(jpeg_tail());
        let data = jpeg(parts);
        assert_eq!(crate::xmp_metadata(&data).title, None);
        assert!(
            crate::hostile::audit_image(&data).has_errors(),
            "extension carrier must audit as error: {}",
            crate::hostile::audit_image(&data).summary()
        );
        // Extension alone likewise.
        let mut parts = vec![seg(0xE1, &ext_body)];
        parts.extend(jpeg_tail());
        let data = jpeg(parts);
        assert!(crate::hostile::audit_image(&data).has_errors());
        // Guard: main packet alone audits clean and reads.
        let mut parts = vec![seg(0xE1, &main_body)];
        parts.extend(jpeg_tail());
        let data = jpeg(parts);
        assert!(!crate::hostile::audit_image(&data).has_errors());
        assert_eq!(crate::xmp_metadata(&data).title.as_deref(), Some("Main"));
    }

    #[test]
    fn bmp_audit_palette_loop_bounded() {
        // biClrUsed = 0xFFFFFFFF at bpp 8: the palette
        // reserved-byte loop iterated the raw count over a
        // 54-byte file (~4.3 billion failing reads).
        let mut bmp = vec![0u8; 54];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&54u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&1i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&8u16.to_le_bytes());
        bmp[46..50].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let start = std::time::Instant::now();
        let report = crate::hostile::audit_bmp(&bmp);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(report.has_errors());
    }

    #[test]
    fn gif_audit_clear_code_spam_bounded() {
        // 1x1 GIF whose LZW stream is ~1 MiB of repeated
        // clear codes: audit rebuilt a fresh 256-entry
        // dictionary per clear code.
        let mut gif = b"GIF89a".to_vec();
        gif.extend(1u16.to_le_bytes());
        gif.extend(1u16.to_le_bytes());
        gif.extend([0x80, 0, 0]); // GCT present, 2 entries
        gif.extend([0, 0, 0, 255, 255, 255]);
        gif.push(0x2C);
        gif.extend([0, 0, 0, 0]);
        gif.extend(1u16.to_le_bytes());
        gif.extend(1u16.to_le_bytes());
        gif.push(0);
        gif.push(8); // min code size 8, clear = 256 (9 bits)
                     // Pack 9-bit clear codes LSB-first.
        let mut stream = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for _ in 0..900_000 {
            acc |= 256u32 << bits;
            bits += 9;
            while bits >= 8 {
                stream.push(acc as u8);
                acc >>= 8;
                bits -= 8;
            }
        }
        if bits > 0 {
            stream.push(acc as u8);
        }
        for block in stream.chunks(255) {
            gif.push(block.len() as u8);
            gif.extend_from_slice(block);
        }
        gif.push(0);
        gif.push(0x3B);
        let start = std::time::Instant::now();
        let report = crate::hostile::audit_gif(&gif);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "clear-code spam audit took {:?}",
            start.elapsed()
        );
        assert!(report.has_errors());
    }

    #[test]
    fn blit_into_overcap_framebuffer_no_panic() {
        // Framebuffer::new past the render cap has empty
        // storage but reports its claimed dims; blit
        // indexed pixels[i] and panicked.
        let mut fb = render::Framebuffer::new(20_000, 20_000);
        let img = render::Image::new(2, 2, vec![0xFFFF_0000; 4]);
        let vp = foundation::Rect::new(0.0, 0.0, 100.0, 100.0);
        let t = crate::ViewTransform::fit(vp, 2, 2, crate::Rotation::Deg0);
        crate::blit_transformed(&mut fb, &img, vp, &t, 1.0);
        crate::blit_fit(&mut fb, &img, vp, 1.0, false);
    }
}
