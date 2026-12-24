//! Proof/depth round 27: hostile / false-ready depth.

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
    fn jpeg_xmp() -> Vec<u8> {
        let mut body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        body.extend(title_packet("T").as_bytes());
        seg(0xE1, &body)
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
    fn ihdr_ct(w: u32, h: u32, depth: u8, ct: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([depth, ct, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }
    fn ihdr(w: u32, h: u32) -> Vec<u8> {
        ihdr_ct(w, h, 8, 2)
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
    fn title_packet(title: &str) -> String {
        packet(&format!("<rdf:Description><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{title}</rdf:li></rdf:Alt></dc:title></rdf:Description>"))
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
    fn idat_rgb() -> Vec<u8> {
        png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0]))
    }
    fn rgb_png(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = vec![ihdr(1, 1)];
        chunks.extend(extra);
        chunks.push(idat_rgb());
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
    fn vp8(w: u16, h: u16) -> Vec<u8> {
        let mut body = vec![0x30, 0, 0, 0x9D, 0x01, 0x2A];
        body.extend(w.to_le_bytes());
        body.extend(h.to_le_bytes());
        body.push(0);
        webp_chunk(b"VP8 ", &body)
    }
    fn webp_xmp() -> Vec<u8> {
        webp_chunk(b"XMP ", title_packet("T").as_bytes())
    }
    fn webp_exif() -> Vec<u8> {
        webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0")
    }
    fn anim() -> Vec<u8> {
        webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0])
    }
    fn anmf(subs: Vec<Vec<u8>>) -> Vec<u8> {
        anmf_flags(subs, 0)
    }
    fn anmf_flags(subs: Vec<Vec<u8>>, flags: u8) -> Vec<u8> {
        // 1x1 frame at (0,0), duration 100.
        let mut body = vec![0u8; 16];
        body[12] = 100;
        body[15] = flags;
        for s in subs {
            body.extend(s);
        }
        webp_chunk(b"ANMF", &body)
    }
    fn alph() -> Vec<u8> {
        webp_chunk(b"ALPH", &[0, 0x40])
    }
    fn assert_void(name: &str, data: &[u8]) {
        assert!(
            crate::hostile::audit_image(data).has_errors(),
            "{name}: audit must error (fixture sanity): {}",
            crate::hostile::audit_image(data).summary()
        );
        assert_eq!(crate::xmp_metadata(data).title, None, "{name}");
    }

    // ------------------------------------------------ seeded: WebP gate
    #[test]
    fn webp_alph_placement_and_shape_reader_voids() {
        // ALPH after the VP8 image, malformed ALPH header
        // before it, duplicate ALPH: audit errors, the
        // reader claimed the XMP title.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "alph-after-vp8",
                webp_wrap(vec![vp8x(0x14, 1, 1), vp8(1, 1), alph(), webp_xmp()]),
            ),
            (
                "alph-malformed",
                webp_wrap(vec![
                    vp8x(0x14, 1, 1),
                    webp_chunk(b"ALPH", &[0xFF, 0x40]),
                    vp8(1, 1),
                    webp_xmp(),
                ]),
            ),
            (
                "alph-empty",
                webp_wrap(vec![
                    vp8x(0x14, 1, 1),
                    webp_chunk(b"ALPH", &[]),
                    vp8(1, 1),
                    webp_xmp(),
                ]),
            ),
            (
                "alph-duplicate",
                webp_wrap(vec![
                    vp8x(0x14, 1, 1),
                    alph(),
                    alph(),
                    vp8(1, 1),
                    webp_xmp(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        // Guard: ALPH before VP8 reads.
        let ok = webp_wrap(vec![vp8x(0x14, 1, 1), alph(), vp8(1, 1), webp_xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn webp_duplicate_singletons_reader_voids() {
        // Duplicate EXIF / ANIM beside a valid XMP: audit
        // errors (webp-duplicate-chunk), reader claimed.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "dup-anim",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    anim(),
                    anim(),
                    anmf(vec![vp8l(1, 1)]),
                    webp_xmp(),
                ]),
            ),
            (
                "empty-exif",
                webp_wrap(vec![
                    vp8x(0x0C, 1, 1),
                    vp8l(1, 1),
                    webp_chunk(b"EXIF", &[]),
                    webp_xmp(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = webp_wrap(vec![vp8x(0x0C, 1, 1), vp8l(1, 1), webp_exif(), webp_xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn webp_anim_structure_reader_voids() {
        // ANIM beside a still, ANIM with no frames beside
        // a still, bad ANIM length, ANIM after ANMF,
        // metadata between frames.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "anim-beside-still",
                webp_wrap(vec![vp8x(0x06, 1, 1), anim(), vp8l(1, 1), webp_xmp()]),
            ),
            (
                "anim-bad-length",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    webp_chunk(b"ANIM", &[0, 0, 0]),
                    anmf(vec![vp8l(1, 1)]),
                    webp_xmp(),
                ]),
            ),
            (
                "anim-after-anmf",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    anmf(vec![vp8l(1, 1)]),
                    anim(),
                    webp_xmp(),
                ]),
            ),
            (
                "xmp-between-frames",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    anim(),
                    anmf(vec![vp8l(1, 1)]),
                    webp_xmp(),
                    anmf(vec![vp8l(1, 1)]),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = webp_wrap(vec![
            vp8x(0x06, 1, 1),
            anim(),
            anmf(vec![vp8l(1, 1)]),
            webp_xmp(),
        ]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn webp_anmf_subchunk_structure_reader_voids() {
        // Duplicate ALPH, ALPH after
        // frame image, ALPH beside frame VP8L, malformed
        // frame ALPH, reserved ANMF flags.
        let frame =
            |subs: Vec<Vec<u8>>| webp_wrap(vec![vp8x(0x16, 1, 1), anim(), anmf(subs), webp_xmp()]);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("anmf-dup-alph", frame(vec![alph(), alph(), vp8(1, 1)])),
            ("anmf-alph-after-image", frame(vec![vp8(1, 1), alph()])),
            ("anmf-alph-beside-vp8l", frame(vec![alph(), vp8l(1, 1)])),
            (
                "anmf-alph-malformed",
                frame(vec![webp_chunk(b"ALPH", &[0xFF, 0x40]), vp8(1, 1)]),
            ),
            (
                "anmf-reserved-flags",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    anim(),
                    anmf_flags(vec![vp8l(1, 1)], 0xFC),
                    webp_xmp(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = frame(vec![alph(), vp8(1, 1)]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn webp_chunk_framing_reader_voids() {
        // Nonzero pad byte and a non-printable FourCC
        // unknown chunk before the image.
        let mut padded = vp8x(0x04, 1, 1);
        padded.extend(webp_chunk(b"JUNK", &[1, 2, 3]));
        let last = padded.len() - 1;
        padded[last] = 0xFF; // pad byte
        padded.extend(vp8l(1, 1));
        padded.extend(webp_xmp());
        let mut out = b"RIFF".to_vec();
        out.extend(((4 + padded.len()) as u32).to_le_bytes());
        out.extend(b"WEBP");
        out.extend(padded);
        assert_void("nonzero-pad", &out);

        let bad_fourcc = webp_wrap(vec![
            vp8x(0x04, 1, 1),
            webp_chunk(&[0x01, b'A', b'B', b'C'], &[0, 0]),
            vp8l(1, 1),
            webp_xmp(),
        ]);
        assert_void("bad-fourcc", &bad_fourcc);
    }

    // ------------------------------------------------ seeded: PNG gate
    #[test]
    fn png_ancillary_placement_reader_voids() {
        // eXIf / bKGD / hIST after IDAT, sBIT after PLTE:
        // audit errors, reader claimed the title.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "exif-after-idat",
                png_wrap(vec![
                    ihdr(1, 1),
                    xmp(),
                    idat_rgb(),
                    png_chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0"),
                ]),
            ),
            (
                "bkgd-after-idat",
                png_wrap(vec![
                    ihdr(1, 1),
                    xmp(),
                    idat_rgb(),
                    png_chunk(b"bKGD", &[0, 0, 0, 0, 0, 0]),
                ]),
            ),
            (
                "hist-after-idat",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    xmp(),
                    png_chunk(b"IDAT", &stored_zlib(&[0, 0])),
                    png_chunk(b"hIST", &[0, 1]),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = rgb_png(vec![xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn png_plte_shape_reader_voids() {
        // PLTE in a grayscale image, PLTE after IDAT in
        // RGB, duplicate PLTE in RGB.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "plte-in-gray",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 0),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    xmp(),
                    png_chunk(b"IDAT", &stored_zlib(&[0, 128])),
                ]),
            ),
            (
                "plte-after-idat-rgb",
                png_wrap(vec![
                    ihdr(1, 1),
                    xmp(),
                    idat_rgb(),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                ]),
            ),
            (
                "plte-duplicate-rgb",
                rgb_png(vec![
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"PLTE", &[0, 255, 0]),
                    xmp(),
                ]),
            ),
            (
                "plte-bad-length-rgb",
                rgb_png(vec![png_chunk(b"PLTE", &[255, 0]), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_apng_structure_reader_voids() {
        // acTL after IDAT / duplicate / zero frames,
        // fcTL without acTL, orphan fdAT.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let actl = |frames: u32| {
            let mut b = frames.to_be_bytes().to_vec();
            b.extend(0u32.to_be_bytes());
            png_chunk(b"acTL", &b)
        };
        let fctl = || {
            let mut b = vec![0u8; 26];
            b[4..8].copy_from_slice(&1u32.to_be_bytes());
            b[8..12].copy_from_slice(&1u32.to_be_bytes());
            png_chunk(b"fcTL", &b)
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "actl-after-idat",
                png_wrap(vec![ihdr(1, 1), xmp(), idat_rgb(), actl(1)]),
            ),
            ("actl-duplicate", rgb_png(vec![actl(1), actl(1), xmp()])),
            ("actl-zero-frames", rgb_png(vec![actl(0), xmp()])),
            ("fctl-without-actl", rgb_png(vec![fctl(), xmp()])),
            (
                "orphan-fdat",
                png_wrap(vec![
                    ihdr(1, 1),
                    xmp(),
                    idat_rgb(),
                    png_chunk(b"fdAT", &[0, 0, 0, 1, 0x78, 0x01]),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_ancillary_values_reader_voids() {
        // sRGB intent > 3, pHYs unit > 1, invalid tIME,
        // tRNS with an alpha channel, unknown critical
        // chunk.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "srgb-intent-9",
                rgb_png(vec![png_chunk(b"sRGB", &[9]), xmp()]),
            ),
            (
                "phys-unit-2",
                rgb_png(vec![
                    png_chunk(b"pHYs", &[0, 0, 0x0E, 0xC4, 0, 0, 0x0E, 0xC4, 2]),
                    xmp(),
                ]),
            ),
            (
                "time-invalid",
                rgb_png(vec![
                    png_chunk(b"tIME", &[0x07, 0xE8, 13, 40, 25, 61, 61]),
                    xmp(),
                ]),
            ),
            (
                "trns-with-alpha",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 6),
                    png_chunk(b"tRNS", &[0, 0]),
                    xmp(),
                    png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])),
                ]),
            ),
            (
                "unknown-critical",
                rgb_png(vec![png_chunk(b"ABCD", &[0, 0]), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_split_idat_reader_voids() {
        // IDAT, tEXt, IDAT: audit errors
        // (png-idat-not-consecutive); reader inflates the
        // concatenation and claimed the title.
        let stream = stored_zlib(&[0, 255, 0, 0]);
        let (a, b) = stream.split_at(6);
        let data = png_wrap(vec![
            ihdr(1, 1),
            xmp_itxt(title_packet("T").as_bytes()),
            png_chunk(b"IDAT", a),
            png_chunk(b"tEXt", b"Comment\0hi"),
            png_chunk(b"IDAT", b),
        ]);
        assert_void("split-idat", &data);
    }

    // ------------------------------------------------ seeded: JPEG gate
    #[test]
    fn jpeg_app0_and_dac_reader_voids() {
        // Duplicate JFIF, malformed JFIF, duplicate JFXX,
        // DAC in a Huffman process: audit errors, reader
        // claimed the title.
        let jfif = |thumb: &[u8]| {
            let mut b = b"JFIF\0\x01\x01\0\0\x01\0\x01".to_vec();
            b.extend(thumb);
            seg(0xE0, &b)
        };
        let jfxx = || seg(0xE0, b"JFXX\0\x10");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "dup-jfif",
                jpeg({
                    let mut p = vec![jfif(&[0, 0]), jfif(&[0, 0]), jpeg_xmp()];
                    p.extend(jpeg_tail());
                    p
                }),
            ),
            (
                "bad-jfif-thumb",
                jpeg({
                    // Thumbnail 4x4 declared, no thumbnail bytes.
                    let mut p = vec![jfif(&[4, 4]), jpeg_xmp()];
                    p.extend(jpeg_tail());
                    p
                }),
            ),
            (
                "dup-jfxx",
                jpeg({
                    let mut p = vec![jfif(&[0, 0]), jfxx(), jfxx(), jpeg_xmp()];
                    p.extend(jpeg_tail());
                    p
                }),
            ),
            (
                "dac-in-huffman",
                jpeg({
                    let mut p = vec![jpeg_xmp(), seg(0xCC, &[0, 0])];
                    p.extend(jpeg_tail());
                    p
                }),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = jpeg({
            let mut p = vec![jfif(&[0, 0]), jpeg_xmp()];
            p.extend(jpeg_tail());
            p
        });
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }
    // ------------------------------------------------ seeded: amplification
    fn zlib_zeros(n: usize) -> Vec<u8> {
        // Fixed-Huffman deflate: literal 0, then length-258 /
        // distance-1 repeats, end-of-block. ~13 bits per 258
        // zero bytes.
        struct Bits {
            out: Vec<u8>,
            acc: u32,
            n: u32,
        }
        impl Bits {
            fn push(&mut self, code: u32, len: u32) {
                // Huffman codes are written MSB-first into an
                // LSB-first bit stream.
                let rev = code.reverse_bits() >> (32 - len);
                self.acc |= rev << self.n;
                self.n += len;
                while self.n >= 8 {
                    self.out.push(self.acc as u8);
                    self.acc >>= 8;
                    self.n -= 8;
                }
            }
            fn raw(&mut self, value: u32, len: u32) {
                self.acc |= value << self.n;
                self.n += len;
                while self.n >= 8 {
                    self.out.push(self.acc as u8);
                    self.acc >>= 8;
                    self.n -= 8;
                }
            }
        }
        let mut bits = Bits {
            out: vec![0x78, 0x01],
            acc: 0,
            n: 0,
        };
        bits.raw(1, 1); // BFINAL
        bits.raw(1, 2); // BTYPE=fixed
        bits.push(0b0011_0000, 8); // literal 0
        let mut left = n - 1;
        while left >= 258 {
            bits.push(0b1100_0101, 8); // length code 285 = 258
            bits.push(0, 5); // distance code 0 = 1
            left -= 258;
        }
        for _ in 0..left {
            bits.push(0b0011_0000, 8);
        }
        bits.push(0, 7); // end of block (256)
        if bits.n > 0 {
            bits.out.push(bits.acc as u8);
        }
        // Adler-32 of n zero bytes: a=1, b=n.
        let adler = (((n as u64 % 65521) as u32) << 16) | 1;
        bits.out.extend(adler.to_be_bytes());
        bits.out
    }

    #[test]
    fn png_aggregate_ancillary_inflate_bounded() {
        // 24 zTXt chunks each inflating to the 16 MiB
        // per-chunk cap: audit inflated every one
        // (384 MiB of churn from a ~2.5 MB file) with no
        // aggregate budget.
        let stream = zlib_zeros(16 * 1024 * 1024);
        let mut chunks = vec![ihdr(1, 1)];
        for i in 0..24 {
            let mut body = format!("K{i}\0").into_bytes();
            body.push(0);
            body.extend_from_slice(&stream);
            chunks.push(png_chunk(b"zTXt", &body));
        }
        chunks.push(idat_rgb());
        let data = png_wrap(chunks);
        let start = std::time::Instant::now();
        let report = crate::hostile::audit_png(&data);
        // Pre-fix ~19 s; one budgeted 16 MiB inflate in a
        // debug build is ~2 s, so the bound sits between.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(6),
            "aggregate ancillary inflate audit took {:?}",
            start.elapsed()
        );
        assert!(
            report.has_errors(),
            "over-budget ancillary inflate must error"
        );
    }

    #[test]
    fn tiff_shared_strip_arrays_across_ifds_bounded() {
        // 512 chained IFDs all pointing at the same
        // 40k-entry strip offset/count arrays: the
        // per-IFD dedup set let every IFD push 40k
        // extents again (20M extents, cloned and sorted
        // in the cross-checks) from a ~400 KB file.
        let strips = 40_000u32;
        let pages = 512u32;
        // Layout: header(8) | offsets array | counts array |
        // IFDs (4 entries each: 256,257,273,279).
        let off_at = 8u32;
        let cnt_at = off_at + strips * 4;
        let ifd_at = cnt_at + strips * 4;
        let ifd_size = 2 + 4 * 12 + 4;
        let mut data = Vec::new();
        data.extend(b"II*\0");
        data.extend(ifd_at.to_le_bytes());
        for i in 0..strips {
            data.extend((i * 2).to_le_bytes()); // distinct offsets
        }
        for _ in 0..strips {
            data.extend(1u32.to_le_bytes());
        }
        for page in 0..pages {
            data.extend(4u16.to_le_bytes());
            let entry = |data: &mut Vec<u8>, tag: u16, typ: u16, n: u32, v: u32| {
                data.extend(tag.to_le_bytes());
                data.extend(typ.to_le_bytes());
                data.extend(n.to_le_bytes());
                data.extend(v.to_le_bytes());
            };
            entry(&mut data, 256, 4, 1, 1);
            entry(&mut data, 257, 4, 1, 1);
            entry(&mut data, 273, 4, strips, off_at);
            entry(&mut data, 279, 4, strips, cnt_at);
            let next = if page + 1 < pages {
                ifd_at + (page + 1) * ifd_size
            } else {
                0
            };
            data.extend(next.to_le_bytes());
        }
        let start = std::time::Instant::now();
        let report = crate::hostile::audit_tiff(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "shared strip arrays audit took {:?}",
            start.elapsed()
        );
        let _ = report;
    }
    // ------------------------------------------------ seeded: gate leftovers
    #[test]
    fn webp_gate_leftovers_reader_voids() {
        // ANMF without ANIM (flag clear), EXIF between
        // frames, unknown ANMF sub-chunk, ANMF sub-chunk
        // nonzero pad, malformed EXIF payload, duplicate
        // and late ICCP: audit errors, reader claimed.
        let mut odd_alph = webp_chunk(b"ALPH", &[0, 0x40, 0x40]);
        let last = odd_alph.len() - 1;
        odd_alph[last] = 0xFF; // sub-chunk pad byte
        let iccp = || webp_chunk(b"ICCP", &[0, 0, 0, 0]);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "anmf-without-anim",
                webp_wrap(vec![vp8x(0x04, 1, 1), anmf(vec![vp8l(1, 1)]), webp_xmp()]),
            ),
            (
                "exif-between-frames",
                webp_wrap(vec![
                    vp8x(0x0E, 1, 1),
                    anim(),
                    anmf(vec![vp8l(1, 1)]),
                    webp_exif(),
                    anmf(vec![vp8l(1, 1)]),
                    webp_xmp(),
                ]),
            ),
            (
                "anmf-unknown-subchunk",
                webp_wrap(vec![
                    vp8x(0x06, 1, 1),
                    anim(),
                    anmf(vec![webp_chunk(b"EXIF", b"II*\0"), vp8l(1, 1)]),
                    webp_xmp(),
                ]),
            ),
            (
                "anmf-subchunk-nonzero-pad",
                webp_wrap(vec![
                    vp8x(0x16, 1, 1),
                    anim(),
                    anmf(vec![odd_alph, vp8(1, 1)]),
                    webp_xmp(),
                ]),
            ),
            (
                "exif-malformed-payload",
                webp_wrap(vec![
                    vp8x(0x0C, 1, 1),
                    vp8l(1, 1),
                    webp_chunk(b"EXIF", b"junkjunk"),
                    webp_xmp(),
                ]),
            ),
            (
                "iccp-duplicate",
                webp_wrap(vec![
                    vp8x(0x24, 1, 1),
                    iccp(),
                    iccp(),
                    vp8l(1, 1),
                    webp_xmp(),
                ]),
            ),
            (
                "iccp-after-image",
                webp_wrap(vec![vp8x(0x24, 1, 1), vp8l(1, 1), iccp(), webp_xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_singleton_crc_and_type_reader_voids() {
        // Duplicate gAMA, gAMA with a bad CRC, short gAMA,
        // gAMA after IDAT, reserved-bit
        // and non-alphabetic chunk types.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let gama = || png_chunk(b"gAMA", &45455u32.to_be_bytes());
        let mut bad_crc = gama();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xFF;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("gama-duplicate", rgb_png(vec![gama(), gama(), xmp()])),
            ("gama-bad-crc", rgb_png(vec![bad_crc, xmp()])),
            (
                "gama-short",
                rgb_png(vec![png_chunk(b"gAMA", &[0, 0, 1]), xmp()]),
            ),
            (
                "gama-after-idat",
                png_wrap(vec![ihdr(1, 1), xmp(), idat_rgb(), gama()]),
            ),
            (
                "reserved-bit-type",
                rgb_png(vec![png_chunk(b"abcD", &[0, 0]), xmp()]),
            ),
            (
                "nonalpha-type",
                rgb_png(vec![png_chunk(b"a1BC", &[0, 0]), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = rgb_png(vec![gama(), xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn png_apng_depth_reader_voids() {
        // fcTL frame outside the canvas, sequence gap,
        // acTL frame count disagreeing with fcTL count,
        // fdAT payload not inflating to the frame.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let actl = |frames: u32| {
            let mut b = frames.to_be_bytes().to_vec();
            b.extend(0u32.to_be_bytes());
            png_chunk(b"acTL", &b)
        };
        let fctl = |seq: u32, w: u32, h: u32| {
            let mut b = vec![0u8; 26];
            b[0..4].copy_from_slice(&seq.to_be_bytes());
            b[4..8].copy_from_slice(&w.to_be_bytes());
            b[8..12].copy_from_slice(&h.to_be_bytes());
            png_chunk(b"fcTL", &b)
        };
        let fdat = |seq: u32, raw: &[u8]| {
            let mut b = seq.to_be_bytes().to_vec();
            b.extend(stored_zlib(raw));
            png_chunk(b"fdAT", &b)
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "fctl-outside-canvas",
                png_wrap(vec![ihdr(1, 1), actl(1), fctl(0, 9, 9), xmp(), idat_rgb()]),
            ),
            (
                "apng-sequence-gap",
                png_wrap(vec![
                    ihdr(1, 1),
                    actl(2),
                    fctl(0, 1, 1),
                    xmp(),
                    idat_rgb(),
                    fctl(7, 1, 1),
                    fdat(8, &[0, 0, 255, 0]),
                ]),
            ),
            (
                "actl-count-mismatch",
                png_wrap(vec![ihdr(1, 1), actl(5), fctl(0, 1, 1), xmp(), idat_rgb()]),
            ),
            (
                "fdat-bad-inflate",
                png_wrap(vec![
                    ihdr(1, 1),
                    actl(2),
                    fctl(0, 1, 1),
                    xmp(),
                    idat_rgb(),
                    fctl(1, 1, 1),
                    fdat(2, &[0, 1]),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn jpeg_coding_structure_reader_voids() {
        // Duplicate SOF component id, zero sampling, zero
        // quantizer, DQT redefinition, duplicate SOS
        // component, bad spectral selection, DRI wrong
        // length, JFIF after DQT, JFXX without JFIF,
        // malformed EXIF APP1 beside valid XMP.
        let dqt = |v: u8| {
            let mut b = vec![0u8];
            b.extend([v; 64]);
            seg(0xDB, &b)
        };
        let dht = |id: u8| {
            let mut b = vec![id, 1];
            b.extend([0u8; 15]);
            b.push(0);
            seg(0xC4, &b)
        };
        let sof = |comps: &[(u8, u8, u8)]| {
            let mut b = vec![8u8];
            b.extend(8u16.to_be_bytes());
            b.extend(8u16.to_be_bytes());
            b.push(comps.len() as u8);
            for &(id, sampling, q) in comps {
                b.extend([id, sampling, q]);
            }
            seg(0xC0, &b)
        };
        let sos = |comps: &[(u8, u8)], ss: u8| {
            let mut b = vec![comps.len() as u8];
            for &(id, sel) in comps {
                b.extend([id, sel]);
            }
            b.extend([ss, 63, 0]);
            let mut s = seg(0xDA, &b);
            s.push(0x11);
            s
        };
        let jfif = || seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let base = |sof_seg: Vec<u8>, sos_seg: Vec<u8>| {
            jpeg(vec![
                jpeg_xmp(),
                dqt(16),
                dht(0),
                dht(0x10),
                sof_seg,
                sos_seg,
            ])
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "sof-duplicate-component",
                base(sof(&[(1, 0x11, 0), (1, 0x11, 0)]), sos(&[(1, 0)], 0)),
            ),
            (
                "sof-zero-sampling",
                base(sof(&[(1, 0x00, 0)]), sos(&[(1, 0)], 0)),
            ),
            (
                "dqt-zero-quantizer",
                jpeg(vec![
                    jpeg_xmp(),
                    dqt(0),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
            (
                "dqt-redefined",
                jpeg(vec![
                    jpeg_xmp(),
                    dqt(16),
                    dqt(8),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
            (
                "sos-duplicate-component",
                base(sof(&[(1, 0x11, 0)]), sos(&[(1, 0), (1, 0)], 0)),
            ),
            (
                "sos-bad-spectral",
                base(sof(&[(1, 0x11, 0)]), sos(&[(1, 0)], 5)),
            ),
            (
                "dri-wrong-length",
                jpeg(vec![
                    jpeg_xmp(),
                    seg(0xDD, &[0, 1, 0]),
                    dqt(16),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
            (
                "jfif-after-dqt",
                jpeg(vec![
                    jpeg_xmp(),
                    dqt(16),
                    jfif(),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
            (
                "jfxx-without-jfif",
                jpeg(vec![
                    seg(0xE0, b"JFXX\0\x10"),
                    jpeg_xmp(),
                    dqt(16),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
            (
                "exif-malformed-beside-xmp",
                jpeg(vec![
                    seg(0xE1, b"Exif\0\0junkjunk"),
                    jpeg_xmp(),
                    dqt(16),
                    dht(0),
                    dht(0x10),
                    sof(&[(1, 0x11, 0)]),
                    sos(&[(1, 0)], 0),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = base(sof(&[(1, 0x11, 0)]), sos(&[(1, 0)], 0));
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    fn tiff(entries: &[(u16, u16, u32, u32)], next: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, ty, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(ty.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out.extend_from_slice(tail);
        out
    }
    fn tiff_xmp(entries_extra: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        // Geometry + strip + XMP tag 700, plus caller
        // entries inserted before tag 700 (caller keeps
        // tag order unless probing order itself).
        let pkt = title_packet("T");
        let n = 5 + entries_extra.len();
        let strip_at = (8 + 2 + n * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let mut entries = vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (273, 4, 1, strip_at),
            (279, 4, 1, 4),
        ];
        entries.extend_from_slice(entries_extra);
        entries.push((700, 1, pkt.len() as u32, xmp_at));
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        tiff(&entries, next, &tail)
    }

    #[test]
    fn tiff_gate_parity_reader_voids() {
        // Next-IFD cycle / outside file, duplicate
        // non-geometry tag, out-of-order entries,
        // zero-count width evading the duplicate check,
        // unknown field type.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("next-ifd-cycle", tiff_xmp(&[], 8)),
            ("next-ifd-outside", tiff_xmp(&[], 999_999)),
            (
                "duplicate-make",
                tiff_xmp(&[(271, 2, 2, 0x0041), (271, 2, 2, 0x0042)], 0),
            ),
            ("unknown-field-type", tiff_xmp(&[(271, 99, 1, 0)], 0)),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        // Out-of-order: 700 before 256 (hand-built).
        let pkt = title_packet("T");
        let strip_at = (8 + 2 + 5 * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        let data = tiff(
            &[
                (700, 1, pkt.len() as u32, xmp_at),
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, 4),
            ],
            0,
            &tail,
        );
        assert_void("entries-out-of-order", &data);
        // Zero-count width before the real width.
        let data = tiff(
            &[
                (256, 4, 0, 0),
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, (8 + 2 + 6 * 12 + 4) as u32),
                (279, 4, 1, 4),
                (700, 1, pkt.len() as u32, (8 + 2 + 6 * 12 + 4 + 4) as u32),
            ],
            0,
            &tail,
        );
        assert_void("zero-count-width", &data);
        // Guard: clean TIFF reads.
        let ok = tiff_xmp(&[], 0);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }
    #[test]
    fn webp_riff_size_zero_audit_agrees() {
        // RIFF size 0 is the streaming placeholder the
        // reader, strip, and embed all accept when the
        // chunks tile the file exactly; audit alone
        // called it hostile.
        let mut data = webp_wrap(vec![vp8x(0x04, 1, 1), vp8l(1, 1), webp_xmp()]);
        data[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(crate::xmp_metadata(&data).title.as_deref(), Some("T"));
        assert!(crate::strip_metadata(&data, true).is_ok());
        assert!(
            !crate::hostile::audit_image(&data).has_errors(),
            "size-0 RIFF with exact tiling must audit clean: {}",
            crate::hostile::audit_image(&data).summary()
        );
        // A nonzero wrong size still errors.
        let mut bad = webp_wrap(vec![vp8x(0x04, 1, 1), vp8l(1, 1), webp_xmp()]);
        bad[4..8].copy_from_slice(&4u32.to_le_bytes());
        assert!(crate::hostile::audit_image(&bad).has_errors());
    }

    #[test]
    fn png_splt_duplicate_name_reader_voids() {
        let splt = || {
            let mut body = b"pal\0".to_vec();
            body.push(8);
            body.extend([255, 0, 0, 255, 0, 1]);
            png_chunk(b"sPLT", &body)
        };
        let data = rgb_png(vec![splt(), splt(), xmp_itxt(title_packet("T").as_bytes())]);
        assert_void("splt-duplicate-name", &data);
    }

    #[test]
    fn apng_aggregate_ancillary_inflate_bounded() {
        // Same 24x16 MiB zTXt pile as the audit seed, but
        // in a playable APNG: the animation decoder walked
        // every ancillary chunk through the unbudgeted
        // per-chunk check, so playback inflated 384 MiB
        // from a ~2.5 MB file.
        let stream = zlib_zeros(16 * 1024 * 1024);
        let actl = {
            let mut b = 2u32.to_be_bytes().to_vec();
            b.extend(0u32.to_be_bytes());
            png_chunk(b"acTL", &b)
        };
        let fctl = |seq: u32| {
            let mut b = vec![0u8; 26];
            b[0..4].copy_from_slice(&seq.to_be_bytes());
            b[4..8].copy_from_slice(&1u32.to_be_bytes());
            b[8..12].copy_from_slice(&1u32.to_be_bytes());
            png_chunk(b"fcTL", &b)
        };
        let mut fdat_body = 2u32.to_be_bytes().to_vec();
        fdat_body.extend_from_slice(&stored_zlib(&[0, 255, 0, 0]));
        let mut chunks = vec![ihdr(1, 1), actl, fctl(0), idat_rgb(), fctl(1)];
        chunks.push(png_chunk(b"fdAT", &fdat_body));
        for i in 0..24 {
            let mut body = format!("K{i}\0").into_bytes();
            body.push(0);
            body.extend_from_slice(&stream);
            chunks.push(png_chunk(b"zTXt", &body));
        }
        let data = png_wrap(chunks);
        let start = std::time::Instant::now();
        let anim = crate::anim::decode_animation(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(6),
            "aggregate ancillary inflate decode took {:?}",
            start.elapsed()
        );
        assert!(anim.is_none(), "over-budget ancillary inflate must refuse");
    }
}
